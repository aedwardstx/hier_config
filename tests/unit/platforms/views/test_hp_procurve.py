"""Tests for HP Procurve view.py ConfigViewInterfaceHPProcurve and HConfigViewHPProcurve classes."""

from collections.abc import Callable
from ipaddress import IPv4Address, IPv4Interface

import pytest

from hier_config import HConfig, Platform, get_hconfig_view
from hier_config.platforms.hp_procurve.view import ConfigViewInterfaceHPProcurve
from hier_config.platforms.models import InterfaceDuplex, StackMember
from hier_config.platforms.view_base import HConfigViewBase


def _view(text: str = "") -> HConfigViewBase:
    return get_hconfig_view(HConfig.from_text(Platform.HP_PROCURVE, text))


def _iface_view(text: str, name: str = "1/1") -> ConfigViewInterfaceHPProcurve:
    iv = _view(text).interface_view_by_name(name)
    assert isinstance(iv, ConfigViewInterfaceHPProcurve)
    return iv


_IFACE_CASES: tuple[
    tuple[str, str, Callable[[ConfigViewInterfaceHPProcurve], object], object], ...
] = (
    (
        "interface 1/45\ntrunk 1/45,2/45 trk1 trunk",
        "1/45",
        lambda iv: iv.bundle_id,
        "1",
    ),
    ("interface 1/1", "1/1", lambda iv: iv.bundle_id, None),
    (
        "interface Trk1\ntrunk 1/45,2/45 trk1 trunk",
        "Trk1",
        lambda iv: set(iv.bundle_member_interfaces),
        {"1/45", "2/45"},
    ),
    (
        "interface Trk1",
        "Trk1",
        lambda iv: tuple(iv.bundle_member_interfaces),
        (),
    ),
    (
        "interface 1/1",
        "1/1",
        lambda iv: tuple(iv.bundle_member_interfaces),
        (),
    ),
    (
        "interface 1/1\ntrunk 1/1-2 trk1 lacp",
        "1/1",
        lambda iv: iv.bundle_name,
        "Trk1",
    ),
    ("interface 1/1", "1/1", lambda iv: iv.bundle_name, None),
    (
        'interface 1/1\n  name "uplink port"',
        "1/1",
        lambda iv: iv.description,
        "uplink port",
    ),
    ("interface 1/1", "1/1", lambda iv: iv.description, ""),
    ("interface 1/1", "1/1", lambda iv: iv.duplex, InterfaceDuplex.AUTO),
    ("interface 1/1", "1/1", lambda iv: iv.enabled, True),
    ("interface 1/1\n  disable", "1/1", lambda iv: iv.enabled, False),
    (
        "interface 1/1\naaa port-access authenticator 1/1",
        "1/1",
        lambda iv: iv.has_nac,
        True,
    ),
    (
        "interface 1/1\naaa port-access mac-based 1/1",
        "1/1",
        lambda iv: iv.has_nac,
        True,
    ),
    ("interface 1/1", "1/1", lambda iv: iv.has_nac, False),
    ("interface 1/1", "1/1", lambda iv: iv.ipv4_interface, None),
    (
        "vlan 10\n  ip address 10.1.1.1 255.255.255.0",
        "vlan 10",
        lambda iv: list(iv.ipv4_interfaces),
        [IPv4Interface("10.1.1.1/24")],
    ),
    (
        "vlan 10\n  ip address dhcp-bootp",
        "vlan 10",
        lambda iv: list(iv.ipv4_interfaces),
        [],
    ),
    ("interface Trk1", "Trk1", lambda iv: iv.is_bundle, True),
    ("interface 1/1", "1/1", lambda iv: iv.is_bundle, False),
    ("interface Loopback0", "Loopback0", lambda iv: iv.is_loopback, True),
    ("interface 1/1", "1/1", lambda iv: iv.is_loopback, False),
    ("interface 1/1.100", "1/1.100", lambda iv: iv.is_subinterface, True),
    ("interface 1/1", "1/1", lambda iv: iv.is_subinterface, False),
    (
        "vlan 10\n  ip address 10.1.1.1 255.255.255.0",
        "vlan 10",
        lambda iv: iv.is_svi,
        True,
    ),
    ("interface 1/1", "1/1", lambda iv: iv.is_svi, False),
    ("interface 2/10", "2/10", lambda iv: iv.module_number, 2),
    ("interface Trk1", "Trk1", lambda iv: iv.module_number, None),
    (
        "interface 1/1\naaa port-access 1/1 controlled-direction in",
        "1/1",
        lambda iv: iv.nac_control_direction_in,
        True,
    ),
    ("interface 1/1", "1/1", lambda iv: iv.nac_control_direction_in, False),
    ("interface 1/1", "1/1", lambda iv: iv.nac_host_mode, None),
    (
        "interface 1/1\naaa port-access 1/1 auth-order mac-based authenticator",
        "1/1",
        lambda iv: iv.nac_mab_first,
        True,
    ),
    ("interface 1/1", "1/1", lambda iv: iv.nac_mab_first, False),
    (
        "interface 1/1\naaa port-access authenticator 1/1 client-limit 5",
        "1/1",
        lambda iv: iv.nac_max_dot1x_clients,
        5,
    ),
    ("interface 1/1", "1/1", lambda iv: iv.nac_max_dot1x_clients, 1),
    (
        "interface 1/1\naaa port-access mac-based 1/1 addr-limit 10",
        "1/1",
        lambda iv: iv.nac_max_mab_clients,
        10,
    ),
    ("interface 1/1", "1/1", lambda iv: iv.nac_max_mab_clients, 1),
    ("interface 1/1", "1/1", lambda iv: iv.name, "1/1"),
    (
        "vlan 10\n  ip address 10.1.1.1 255.255.255.0",
        "vlan 10",
        lambda iv: iv.name,
        "vlan 10",
    ),
    (
        "interface 1/1\n  untagged vlan 100",
        "1/1",
        lambda iv: iv.native_vlan,
        100,
    ),
    ("interface 1/1", "1/1", lambda iv: iv.native_vlan, None),
    ("interface 1/10", "1/10", lambda iv: iv.number, "1/10"),
    ("interface 1/1.100", "1/1.100", lambda iv: iv.parent_name, "1/1"),
    ("interface 1/1", "1/1", lambda iv: iv.parent_name, None),
    ("interface 1/1", "1/1", lambda iv: iv.poe, True),
    (
        "interface 1/1\n  no power-over-ethernet",
        "1/1",
        lambda iv: iv.poe,
        False,
    ),
    ("interface 2/15", "2/15", lambda iv: iv.port_number, 15),
    ("interface 1/5.100", "1/5.100", lambda iv: iv.port_number, 5),
    ("interface 1/1", "1/1", lambda iv: iv.speed, None),
    ("interface 1/1.200", "1/1.200", lambda iv: iv.subinterface_number, 200),
    ("interface 1/1", "1/1", lambda iv: iv.subinterface_number, None),
    ("interface 1/1", "1/1", lambda iv: iv.tagged_all, False),
    (
        "interface 1/1\n  tagged vlan 10\n  tagged vlan 20",
        "1/1",
        lambda iv: iv.tagged_vlans,
        (10, 20),
    ),
    ("interface 1/1", "1/1", lambda iv: iv.tagged_vlans, ()),
    ("interface 1/1", "1/1", lambda iv: iv.vrf, ""),
)


@pytest.mark.parametrize(("text", "name", "getter", "expected"), _IFACE_CASES)
def test_interface_view_properties(
    text: str,
    name: str,
    getter: Callable[[ConfigViewInterfaceHPProcurve], object],
    expected: object,
) -> None:
    """Verify ConfigViewInterfaceHPProcurve properties across config variants."""
    assert getter(_iface_view(text, name)) == expected


_DEVICE_CASES: tuple[tuple[str, Callable[[HConfigViewBase], object], object], ...] = (
    ('hostname "SWITCH01"', lambda v: v.hostname, "switch01"),
    ("", lambda v: v.hostname, None),
    (
        "ip default-gateway 192.168.1.1",
        lambda v: v.ipv4_default_gw,
        IPv4Address("192.168.1.1"),
    ),
    ("", lambda v: v.ipv4_default_gw, None),
    (
        'snmp-server location "Building A, Floor 2"',
        lambda v: v.location,
        "Building A, Floor 2",
    ),
    ("", lambda v: v.location, ""),
    (
        (
            'stacking\n  member 1 type "JL123" mac-address abc123-def456\n'
            '  member 2 type "JL456" mac-address xyz789-uvw012'
        ),
        lambda v: list(v.stack_members),
        [
            StackMember(id=1, priority=255, mac_address="abc123-def456", model="JL123"),
            StackMember(id=2, priority=254, mac_address="xyz789-uvw012", model="JL456"),
        ],
    ),
    ("", lambda v: list(v.stack_members), []),
    ("interface 1/1\ninterface 2/2", lambda v: len(list(v.interfaces)), 2),
    (
        "interface 1/1\nvlan 10\n  ip address 10.1.1.1 255.255.255.0",
        lambda v: {iv.name for iv in v.interface_views},
        {"1/1", "vlan 10"},
    ),
)


@pytest.mark.parametrize(("text", "getter", "expected"), _DEVICE_CASES)
def test_device_view_properties(
    text: str,
    getter: Callable[[HConfigViewBase], object],
    expected: object,
) -> None:
    """Verify HConfigViewHPProcurve device-level properties."""
    assert getter(_view(text)) == expected


def test_interface_names_mentioned() -> None:
    """Test interface_names_mentioned includes all interfaces."""
    view = _view(
        "interface 1/1\n"
        "interface 2/5\n"
        "aaa port-access authenticator 1/10\n"
        "aaa port-access mac-based 2/15\n"
        "aaa port-access 3/20 controlled-direction in"
    )
    assert {"1/1", "2/5", "1/10", "2/15", "3/20"} <= set(view.interface_names_mentioned)


@pytest.mark.parametrize(
    ("text", "expected_vlans"),
    (
        (
            'vlan 10\n  name "Data"\nvlan 20\n  name "Voice"',
            {(10, "Data"), (20, "Voice")},
        ),
        ("vlan 10-12", {(10, None), (11, None), (12, None)}),
        (
            "interface 1/1\n  tagged vlan 100\n  untagged vlan 50",
            {(50, None), (100, None)},
        ),
    ),
)
def test_vlans(text: str, expected_vlans: set[tuple[int, str | None]]) -> None:
    """Test vlans yields explicit, range-expanded, and interface-referenced VLANs."""
    vlans = list(_view(text).vlans)
    for vid, vname in expected_vlans:
        if vname is None:
            assert any(v.id == vid for v in vlans)
        else:
            assert any(v.id == vid and v.name == vname for v in vlans)
