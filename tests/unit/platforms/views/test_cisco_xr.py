"""Tests for Cisco IOS-XR view.py ConfigViewInterfaceCiscoIOSXR and HConfigViewCiscoIOSXR classes."""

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
from hier_config.platforms.cisco_xr.view import ConfigViewInterfaceCiscoIOSXR
from hier_config.platforms.models import Vlan
from hier_config.platforms.view_base import HConfigViewBase


def _view(text: str = "") -> HConfigViewBase:
    return get_hconfig_view(HConfig.from_text(Platform.CISCO_XR, text))


def _iface_view(
    text: str, name: str = "GigabitEthernet0/0/0/1"
) -> ConfigViewInterfaceCiscoIOSXR:
    iv = _view(text).interface_view_by_name(name)
    assert isinstance(iv, ConfigViewInterfaceCiscoIOSXR)
    return iv


def test_capabilities() -> None:
    """IOS XR interface views support bundles and VLANs but not NAC or physical."""
    iv = _iface_view("interface GigabitEthernet0/0/0/1")
    assert isinstance(iv, InterfaceBundleViewMixin)
    assert isinstance(iv, InterfaceVlanViewMixin)
    assert not isinstance(iv, InterfaceNACViewMixin)
    assert not isinstance(iv, InterfacePhysicalViewMixin)


_IFACE_CASES: tuple[
    tuple[str, str, Callable[[ConfigViewInterfaceCiscoIOSXR], object], object], ...
] = (
    (
        "interface GigabitEthernet0/0/0/1\n  bundle id 42 mode active",
        "GigabitEthernet0/0/0/1",
        lambda iv: (iv.bundle_id, iv.bundle_name),
        ("42", "Bundle-Ether42"),
    ),
    (
        "interface GigabitEthernet0/0/0/1",
        "GigabitEthernet0/0/0/1",
        lambda iv: (iv.bundle_id, iv.bundle_name),
        (None, None),
    ),
    (
        (
            "interface Bundle-Ether42\n"
            "interface GigabitEthernet0/0/0/1\n  bundle id 42 mode active\n"
            "interface GigabitEthernet0/0/0/2\n  bundle id 42 mode active\n"
            "interface GigabitEthernet0/0/0/3\n  bundle id 43 mode active"
        ),
        "Bundle-Ether42",
        lambda iv: list(iv.bundle_member_interfaces),
        ["GigabitEthernet0/0/0/1", "GigabitEthernet0/0/0/2"],
    ),
    (
        "interface GigabitEthernet0/0/0/1",
        "GigabitEthernet0/0/0/1",
        lambda iv: list(iv.bundle_member_interfaces),
        [],
    ),
    ("interface Bundle-Ether42", "Bundle-Ether42", lambda iv: iv.is_bundle, True),
    (
        "interface GigabitEthernet0/0/0/1",
        "GigabitEthernet0/0/0/1",
        lambda iv: iv.is_bundle,
        False,
    ),
    (
        "interface GigabitEthernet0/0/0/1\n  description Uplink",
        "GigabitEthernet0/0/0/1",
        lambda iv: iv.description,
        "Uplink",
    ),
    (
        "interface GigabitEthernet0/0/0/1",
        "GigabitEthernet0/0/0/1",
        lambda iv: iv.description,
        "",
    ),
    (
        "interface GigabitEthernet0/0/0/1",
        "GigabitEthernet0/0/0/1",
        lambda iv: iv.enabled,
        True,
    ),
    (
        "interface GigabitEthernet0/0/0/2\n  shutdown",
        "GigabitEthernet0/0/0/2",
        lambda iv: iv.enabled,
        False,
    ),
    (
        "interface GigabitEthernet0/0/0/1\n  ipv4 address 10.1.1.1 255.255.255.0",
        "GigabitEthernet0/0/0/1",
        lambda iv: list(iv.ipv4_interfaces),
        [IPv4Interface("10.1.1.1/24")],
    ),
    (
        "interface GigabitEthernet0/0/0/1\n  ipv4 address 10.1.1.1/24",
        "GigabitEthernet0/0/0/1",
        lambda iv: iv.ipv4_interface,
        IPv4Interface("10.1.1.1/24"),
    ),
    (
        "interface GigabitEthernet0/0/0/1\n  ipv4 address 10.1.1.1 /24",
        "GigabitEthernet0/0/0/1",
        lambda iv: iv.ipv4_interface,
        IPv4Interface("10.1.1.1/24"),
    ),
    (
        "interface GigabitEthernet0/0/0/1\n  ipv4 address dhcp",
        "GigabitEthernet0/0/0/1",
        lambda iv: list(iv.ipv4_interfaces),
        [],
    ),
    ("interface Loopback0", "Loopback0", lambda iv: iv.is_loopback, True),
    (
        "interface GigabitEthernet0/0/0/1",
        "GigabitEthernet0/0/0/1",
        lambda iv: (iv.is_loopback, iv.is_svi),
        (False, False),
    ),
    (
        "interface GigabitEthernet0/1/2/3",
        "GigabitEthernet0/1/2/3",
        lambda iv: (iv.name, iv.number, iv.port_number),
        ("GigabitEthernet0/1/2/3", "0/1/2/3", 3),
    ),
    (
        "interface GigabitEthernet0/0/0/1.100",
        "GigabitEthernet0/0/0/1.100",
        lambda iv: (iv.is_subinterface, iv.parent_name, iv.subinterface_number),
        (True, "GigabitEthernet0/0/0/1", 100),
    ),
    (
        "interface GigabitEthernet0/0/0/1",
        "GigabitEthernet0/0/0/1",
        lambda iv: (iv.is_subinterface, iv.parent_name, iv.subinterface_number),
        (False, None, None),
    ),
    (
        "interface GigabitEthernet0/0/0/1.100\n  encapsulation dot1q 100",
        "GigabitEthernet0/0/0/1.100",
        lambda iv: iv.native_vlan,
        100,
    ),
    (
        "interface GigabitEthernet0/0/0/1",
        "GigabitEthernet0/0/0/1",
        lambda iv: (iv.native_vlan, iv.tagged_all, iv.tagged_vlans, iv.dot1q_mode),
        (None, False, (), None),
    ),
    (
        "interface GigabitEthernet0/0/0/1\n  vrf RED",
        "GigabitEthernet0/0/0/1",
        lambda iv: iv.vrf,
        "RED",
    ),
    (
        "interface GigabitEthernet0/0/0/2",
        "GigabitEthernet0/0/0/2",
        lambda iv: iv.vrf,
        "",
    ),
    (
        "interface Bundle-Ether10\n",
        "Bundle-Ether10",
        lambda iv: iv.port_number,
        10,
    ),
)


@pytest.mark.parametrize(("text", "name", "getter", "expected"), _IFACE_CASES)
def test_interface_view_properties(
    text: str,
    name: str,
    getter: Callable[[ConfigViewInterfaceCiscoIOSXR], object],
    expected: object,
) -> None:
    """Verify ConfigViewInterfaceCiscoIOSXR properties across config variants."""
    assert getter(_iface_view(text, name)) == expected


_DEVICE_CASES: tuple[tuple[str, Callable[[HConfigViewBase], object], object], ...] = (
    (
        "interface Bundle-Ether42\ninterface GigabitEthernet0/0/0/1",
        lambda v: [iv.name for iv in v.bundle_interface_views],
        ["Bundle-Ether42"],
    ),
    ("hostname XR-PE-01", lambda v: v.hostname, "xr-pe-01"),
    ("", lambda v: v.hostname, None),
    (
        "interface GigabitEthernet0/0/0/1\ninterface Bundle-Ether42",
        lambda v: v.interface_names_mentioned,
        frozenset({"GigabitEthernet0/0/0/1", "Bundle-Ether42"}),
    ),
    (
        (
            "interface GigabitEthernet0/0/0/1\n"
            "interface GigabitEthernet0/0/0/2\ninterface Loopback0"
        ),
        lambda v: len(list(v.interface_views)),
        3,
    ),
    (
        "interface GigabitEthernet0/0/0/1\ninterface GigabitEthernet0/0/0/2",
        lambda v: len(list(v.interfaces)),
        2,
    ),
    (
        "router static\n  address-family ipv4 unicast\n    0.0.0.0/0 192.0.2.254",
        lambda v: v.ipv4_default_gw,
        IPv4Address("192.0.2.254"),
    ),
    ("", lambda v: v.ipv4_default_gw, None),
    (
        "router static\n  address-family ipv4 unicast\n    10.0.0.0/8 192.0.2.1",
        lambda v: v.ipv4_default_gw,
        None,
    ),
    (
        'snmp-server location "Data Center 1"',
        lambda v: v.location,
        "Data Center 1",
    ),
    ("", lambda v: v.location, ""),
    ("", lambda v: list(v.stack_members), []),
    (
        (
            "interface GigabitEthernet0/0/0/1.100\n  encapsulation dot1q 100\n"
            "interface GigabitEthernet0/0/0/1.200\n  encapsulation dot1q 200\n"
            "interface GigabitEthernet0/0/0/2.100\n  encapsulation dot1q 100"
        ),
        lambda v: (list(v.vlans), v.vlan_ids),
        (
            [Vlan(id=100, name=None), Vlan(id=200, name=None)],
            frozenset({100, 200}),
        ),
    ),
)


@pytest.mark.parametrize(("text", "getter", "expected"), _DEVICE_CASES)
def test_device_view_properties(
    text: str,
    getter: Callable[[HConfigViewBase], object],
    expected: object,
) -> None:
    """Verify HConfigViewCiscoIOSXR device-level properties."""
    assert getter(_view(text)) == expected
