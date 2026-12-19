"""Tests for Arista EOS view.py ConfigViewInterfaceAristaEOS and HConfigViewAristaEOS classes."""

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
from hier_config.platforms.arista_eos.view import ConfigViewInterfaceAristaEOS
from hier_config.platforms.models import InterfaceDot1qMode, Vlan
from hier_config.platforms.view_base import HConfigViewBase


def _view(text: str = "") -> HConfigViewBase:
    return get_hconfig_view(HConfig.from_text(Platform.ARISTA_EOS, text))


def _iface_view(text: str, name: str = "Ethernet1") -> ConfigViewInterfaceAristaEOS:
    iv = _view(text).interface_view_by_name(name)
    assert isinstance(iv, ConfigViewInterfaceAristaEOS)
    return iv


def test_capabilities() -> None:
    """EOS interface views support bundles and VLANs but not NAC or physical."""
    iv = _iface_view("interface Ethernet1")
    assert isinstance(iv, InterfaceBundleViewMixin)
    assert isinstance(iv, InterfaceVlanViewMixin)
    assert not isinstance(iv, InterfaceNACViewMixin)
    assert not isinstance(iv, InterfacePhysicalViewMixin)


_IFACE_CASES: tuple[
    tuple[str, str, Callable[[ConfigViewInterfaceAristaEOS], object], object], ...
] = (
    (
        "interface Ethernet1\n  channel-group 5 mode active",
        "Ethernet1",
        lambda iv: (iv.bundle_id, iv.bundle_name),
        ("5", "Port-Channel5"),
    ),
    ("interface Ethernet1", "Ethernet1", lambda iv: iv.bundle_id, None),
    (
        (
            "interface Port-Channel5\n"
            "interface Ethernet1\n  channel-group 5 mode active\n"
            "interface Ethernet2\n  channel-group 5 mode active\n"
            "interface Ethernet3\n  channel-group 6 mode active"
        ),
        "Port-Channel5",
        lambda iv: list(iv.bundle_member_interfaces),
        ["Ethernet1", "Ethernet2"],
    ),
    (
        "interface Ethernet1",
        "Ethernet1",
        lambda iv: list(iv.bundle_member_interfaces),
        [],
    ),
    ("interface Port-Channel5", "Port-Channel5", lambda iv: iv.is_bundle, True),
    ("interface Ethernet1", "Ethernet1", lambda iv: iv.is_bundle, False),
    (
        "interface Ethernet1\n  description Uplink to Spine",
        "Ethernet1",
        lambda iv: iv.description,
        "Uplink to Spine",
    ),
    ("interface Ethernet1", "Ethernet1", lambda iv: iv.description, ""),
    ("interface Ethernet1", "Ethernet1", lambda iv: iv.enabled, True),
    ("interface Ethernet2\n  shutdown", "Ethernet2", lambda iv: iv.enabled, False),
    (
        "interface Ethernet1\n  ip address 10.1.1.1/24",
        "Ethernet1",
        lambda iv: list(iv.ipv4_interfaces),
        [IPv4Interface("10.1.1.1/24")],
    ),
    (
        "interface Ethernet1\n  ip address 10.1.1.1 255.255.255.0",
        "Ethernet1",
        lambda iv: iv.ipv4_interface,
        IPv4Interface("10.1.1.1/24"),
    ),
    (
        "interface Ethernet1\n  ip address dhcp",
        "Ethernet1",
        lambda iv: list(iv.ipv4_interfaces),
        [],
    ),
    ("interface Loopback0", "Loopback0", lambda iv: iv.is_loopback, True),
    ("interface Ethernet1", "Ethernet1", lambda iv: iv.is_loopback, False),
    ("interface Vlan100", "Vlan100", lambda iv: iv.is_svi, True),
    ("interface Ethernet1", "Ethernet1", lambda iv: iv.is_svi, False),
    (
        "interface Ethernet3/25",
        "Ethernet3/25",
        lambda iv: (iv.name, iv.number, iv.port_number),
        ("Ethernet3/25", "3/25", 25),
    ),
    (
        "interface Ethernet1.100",
        "Ethernet1.100",
        lambda iv: (iv.is_subinterface, iv.parent_name, iv.subinterface_number),
        (True, "Ethernet1", 100),
    ),
    (
        "interface Ethernet1.100\n  encapsulation dot1q vlan 100",
        "Ethernet1.100",
        lambda iv: iv.native_vlan,
        100,
    ),
    (
        "interface Ethernet1\n  no switchport",
        "Ethernet1",
        lambda iv: iv.native_vlan,
        None,
    ),
    (
        (
            "interface Ethernet1\n  switchport mode trunk\n"
            "  switchport trunk native vlan 999"
        ),
        "Ethernet1",
        lambda iv: iv.native_vlan,
        999,
    ),
    (
        "interface Ethernet1\n  switchport mode trunk",
        "Ethernet1",
        lambda iv: (iv.native_vlan, iv.tagged_all, iv.dot1q_mode),
        (None, True, InterfaceDot1qMode.TAGGED_ALL),
    ),
    (
        "interface Ethernet1\n  switchport access vlan 50",
        "Ethernet1",
        lambda iv: (iv.native_vlan, iv.dot1q_mode),
        (50, InterfaceDot1qMode.ACCESS),
    ),
    ("interface Ethernet1", "Ethernet1", lambda iv: iv.native_vlan, 1),
    (
        (
            "interface Ethernet1\n  switchport mode trunk\n"
            "  switchport trunk allowed vlan 10,20,30-32"
        ),
        "Ethernet1",
        lambda iv: (iv.tagged_vlans, iv.tagged_all, iv.dot1q_mode),
        ((10, 20, 30, 31, 32), False, InterfaceDot1qMode.TAGGED),
    ),
    ("interface Ethernet1", "Ethernet1", lambda iv: iv.tagged_vlans, ()),
    ("interface Ethernet1\n  vrf RED", "Ethernet1", lambda iv: iv.vrf, "RED"),
    (
        "interface Ethernet2\n  vrf forwarding BLUE",
        "Ethernet2",
        lambda iv: iv.vrf,
        "BLUE",
    ),
    ("interface Ethernet3", "Ethernet3", lambda iv: iv.vrf, ""),
    (
        "interface Port-Channel10\n",
        "Port-Channel10",
        lambda iv: iv.port_number,
        10,
    ),
)


@pytest.mark.parametrize(("text", "name", "getter", "expected"), _IFACE_CASES)
def test_interface_view_properties(
    text: str,
    name: str,
    getter: Callable[[ConfigViewInterfaceAristaEOS], object],
    expected: object,
) -> None:
    """Verify ConfigViewInterfaceAristaEOS properties across config variants."""
    assert getter(_iface_view(text, name)) == expected


_DEVICE_CASES: tuple[tuple[str, Callable[[HConfigViewBase], object], object], ...] = (
    (
        "interface Port-Channel5\ninterface Ethernet1",
        lambda v: [iv.name for iv in v.bundle_interface_views],
        ["Port-Channel5"],
    ),
    ("hostname ARISTA-LEAF-01", lambda v: v.hostname, "arista-leaf-01"),
    ("", lambda v: v.hostname, None),
    (
        "interface Ethernet1\ninterface Ethernet2",
        lambda v: v.interface_names_mentioned,
        frozenset({"Ethernet1", "Ethernet2"}),
    ),
    (
        "interface Ethernet1\ninterface Ethernet2\ninterface Management1",
        lambda v: len(list(v.interface_views)),
        3,
    ),
    (
        "interface Ethernet1\ninterface Ethernet2",
        lambda v: len(list(v.interfaces)),
        2,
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
            "interface Ethernet1\n  switchport access vlan 30"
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
    """Verify HConfigViewAristaEOS device-level properties."""
    assert getter(_view(text)) == expected
