"""Tests for Cisco NX-OS view.py ConfigViewInterfaceCiscoNXOS and HConfigViewCiscoNXOS classes."""

from collections.abc import Callable
from ipaddress import IPv4Address, IPv4Interface

import pytest

from hier_config import (
    HConfig,
    InterfaceBundleViewMixin,
    InterfaceNACViewMixin,
    InterfacePhysicalViewMixin,
    InterfaceVlanViewMixin,
    Platform,
    get_hconfig_view,
)
from hier_config.platforms.cisco_nxos.view import ConfigViewInterfaceCiscoNXOS
from hier_config.platforms.models import InterfaceDot1qMode, Vlan
from hier_config.platforms.view_base import HConfigViewBase


def _view(text: str = "") -> HConfigViewBase:
    return get_hconfig_view(HConfig.from_text(Platform.CISCO_NXOS, text))


def _iface_view(text: str, name: str = "Ethernet1/1") -> ConfigViewInterfaceCiscoNXOS:
    iv = _view(text).interface_view_by_name(name)
    assert isinstance(iv, ConfigViewInterfaceCiscoNXOS)
    return iv


def test_capabilities() -> None:
    """NX-OS interface views support bundles and VLANs but not NAC or physical."""
    iv = _iface_view("interface Ethernet1/1")
    assert isinstance(iv, InterfaceBundleViewMixin)
    assert isinstance(iv, InterfaceVlanViewMixin)
    assert not isinstance(iv, InterfaceNACViewMixin)
    assert not isinstance(iv, InterfacePhysicalViewMixin)


_IFACE_CASES: tuple[
    tuple[str, str, Callable[[ConfigViewInterfaceCiscoNXOS], object], object], ...
] = (
    (
        "interface Ethernet1/1\n  channel-group 10 mode active",
        "Ethernet1/1",
        lambda iv: iv.bundle_id,
        "10",
    ),
    ("interface Ethernet1/1", "Ethernet1/1", lambda iv: iv.bundle_id, None),
    (
        "interface Ethernet1/1\n  channel-group 10 mode active",
        "Ethernet1/1",
        lambda iv: iv.bundle_name,
        "port-channel10",
    ),
    (
        (
            "interface port-channel10\n"
            "interface Ethernet1/1\n  channel-group 10 mode active\n"
            "interface Ethernet1/2\n  channel-group 10 mode active\n"
            "interface Ethernet1/3\n  channel-group 20 mode active"
        ),
        "port-channel10",
        lambda iv: list(iv.bundle_member_interfaces),
        ["Ethernet1/1", "Ethernet1/2"],
    ),
    (
        "interface Ethernet1/1",
        "Ethernet1/1",
        lambda iv: list(iv.bundle_member_interfaces),
        [],
    ),
    (
        "interface Ethernet1/1\n  description Uplink to Core",
        "Ethernet1/1",
        lambda iv: iv.description,
        "Uplink to Core",
    ),
    ("interface Ethernet1/1", "Ethernet1/1", lambda iv: iv.description, ""),
    ("interface Ethernet1/1", "Ethernet1/1", lambda iv: iv.enabled, True),
    (
        "interface Ethernet1/2\n  shutdown",
        "Ethernet1/2",
        lambda iv: iv.enabled,
        False,
    ),
    ("interface Ethernet1/1", "Ethernet1/1", lambda iv: iv.ipv4_interface, None),
    (
        "interface Ethernet1/1\n  ip address 10.1.1.1 255.255.255.0",
        "Ethernet1/1",
        lambda iv: list(iv.ipv4_interfaces),
        [IPv4Interface("10.1.1.1/24")],
    ),
    (
        "interface Ethernet1/1\n  ip address 10.1.1.1/24",
        "Ethernet1/1",
        lambda iv: iv.ipv4_interface,
        IPv4Interface("10.1.1.1/24"),
    ),
    (
        "interface Ethernet1/1\n  ip address dhcp",
        "Ethernet1/1",
        lambda iv: list(iv.ipv4_interfaces),
        [],
    ),
    ("interface port-channel10", "port-channel10", lambda iv: iv.is_bundle, True),
    ("interface Ethernet1/1", "Ethernet1/1", lambda iv: iv.is_bundle, False),
    ("interface loopback0", "loopback0", lambda iv: iv.is_loopback, True),
    ("interface Ethernet1/1", "Ethernet1/1", lambda iv: iv.is_loopback, False),
    (
        "interface Ethernet1/1.100",
        "Ethernet1/1.100",
        lambda iv: iv.is_subinterface,
        True,
    ),
    ("interface Ethernet1/1", "Ethernet1/1", lambda iv: iv.is_subinterface, False),
    ("interface vlan100", "vlan100", lambda iv: iv.is_svi, True),
    ("interface Ethernet1/1", "Ethernet1/1", lambda iv: iv.is_svi, False),
    ("interface Ethernet1/10", "Ethernet1/10", lambda iv: iv.name, "Ethernet1/10"),
    (
        "interface Ethernet1/1.100\n  encapsulation dot1q 100",
        "Ethernet1/1.100",
        lambda iv: iv.native_vlan,
        100,
    ),
    (
        "interface Ethernet1/1\n  no switchport",
        "Ethernet1/1",
        lambda iv: iv.native_vlan,
        None,
    ),
    (
        (
            "interface Ethernet1/1\n  switchport mode trunk\n"
            "  switchport trunk native vlan 999"
        ),
        "Ethernet1/1",
        lambda iv: iv.native_vlan,
        999,
    ),
    (
        "interface Ethernet1/1\n  switchport mode trunk",
        "Ethernet1/1",
        lambda iv: iv.native_vlan,
        None,
    ),
    (
        "interface Ethernet1/1\n  switchport access vlan 50",
        "Ethernet1/1",
        lambda iv: (iv.native_vlan, iv.dot1q_mode),
        (50, InterfaceDot1qMode.ACCESS),
    ),
    ("interface Ethernet1/1", "Ethernet1/1", lambda iv: iv.native_vlan, 1),
    ("interface Ethernet3/25", "Ethernet3/25", lambda iv: iv.number, "3/25"),
    (
        "interface Ethernet1/1.200",
        "Ethernet1/1.200",
        lambda iv: iv.parent_name,
        "Ethernet1/1",
    ),
    ("interface Ethernet1/1", "Ethernet1/1", lambda iv: iv.parent_name, None),
    ("interface Ethernet2/48", "Ethernet2/48", lambda iv: iv.port_number, 48),
    ("interface Ethernet1/5.300", "Ethernet1/5.300", lambda iv: iv.port_number, 5),
    (
        "interface Ethernet1/1.999",
        "Ethernet1/1.999",
        lambda iv: iv.subinterface_number,
        999,
    ),
    (
        "interface Ethernet1/1",
        "Ethernet1/1",
        lambda iv: iv.subinterface_number,
        None,
    ),
    (
        "interface Ethernet1/1\n  switchport mode trunk",
        "Ethernet1/1",
        lambda iv: (iv.tagged_all, iv.dot1q_mode),
        (True, InterfaceDot1qMode.TAGGED_ALL),
    ),
    (
        (
            "interface Ethernet1/1\n  switchport mode trunk\n"
            "  switchport trunk allowed vlan 10,20,30-32"
        ),
        "Ethernet1/1",
        lambda iv: (iv.tagged_vlans, iv.tagged_all, iv.dot1q_mode),
        ((10, 20, 30, 31, 32), False, InterfaceDot1qMode.TAGGED),
    ),
    ("interface Ethernet1/1", "Ethernet1/1", lambda iv: iv.tagged_vlans, ()),
    (
        "interface Ethernet1/1\n  vrf member RED",
        "Ethernet1/1",
        lambda iv: iv.vrf,
        "RED",
    ),
    ("interface Ethernet1/2", "Ethernet1/2", lambda iv: iv.vrf, ""),
    ("interface port-channel10\n", "port-channel10", lambda iv: iv.port_number, 10),
)


@pytest.mark.parametrize(("text", "name", "getter", "expected"), _IFACE_CASES)
def test_interface_view_properties(
    text: str,
    name: str,
    getter: Callable[[ConfigViewInterfaceCiscoNXOS], object],
    expected: object,
) -> None:
    """Verify ConfigViewInterfaceCiscoNXOS properties across config variants."""
    assert getter(_iface_view(text, name)) == expected


_DEVICE_CASES: tuple[tuple[str, Callable[[HConfigViewBase], object], object], ...] = (
    ("hostname NEXUS-CORE-01", lambda v: v.hostname, "nexus-core-01"),
    ("", lambda v: v.hostname, None),
    (
        "interface Ethernet1/1\ninterface Ethernet1/2",
        lambda v: v.interface_names_mentioned,
        frozenset({"Ethernet1/1", "Ethernet1/2"}),
    ),
    (
        "interface Ethernet1/1\ninterface Ethernet1/2\ninterface loopback0",
        lambda v: {iv.name for iv in v.interface_views},
        {"Ethernet1/1", "Ethernet1/2", "loopback0"},
    ),
    (
        "interface Ethernet1/1\ninterface Ethernet1/2\ninterface port-channel1",
        lambda v: len(list(v.interfaces)),
        3,
    ),
    (
        "ip route 0.0.0.0/0 192.0.2.254",
        lambda v: v.ipv4_default_gw,
        IPv4Address("192.0.2.254"),
    ),
    ("", lambda v: v.ipv4_default_gw, None),
    (
        'snmp-server location "Data Center 1"',
        lambda v: v.location,
        "Data Center 1",
    ),
    ("", lambda v: v.location, ""),
    ("", lambda v: list(v.stack_members), []),
    (
        (
            "vlan 10\n  name PROD\nvlan 20\n"
            "interface Ethernet1/1\n  switchport access vlan 30"
        ),
        lambda v: (list(v.vlans), v.vlan_ids),
        (
            [
                Vlan(id=10, name="PROD"),
                Vlan(id=20, name=None),
                Vlan(id=30, name=None),
            ],
            frozenset({10, 20, 30}),
        ),
    ),
)


@pytest.mark.parametrize(("text", "getter", "expected"), _DEVICE_CASES)
def test_device_view_properties(
    text: str,
    getter: Callable[[HConfigViewBase], object],
    expected: object,
) -> None:
    """Verify HConfigViewCiscoNXOS device-level properties."""
    assert getter(_view(text)) == expected
