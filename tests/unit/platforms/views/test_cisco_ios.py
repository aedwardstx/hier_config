"""Tests for Cisco IOS view.py ConfigViewInterfaceCiscoIOS and HConfigViewCiscoIOS classes."""

from collections.abc import Callable
from ipaddress import IPv4Address

import pytest

from hier_config import HConfig, Platform, get_hconfig_view
from hier_config.platforms.cisco_ios.view import ConfigViewInterfaceCiscoIOS
from hier_config.platforms.models import InterfaceDuplex, NACHostMode, StackMember
from hier_config.platforms.view_base import HConfigViewBase


def _view(text: str = "") -> HConfigViewBase:
    return get_hconfig_view(HConfig.from_text(Platform.CISCO_IOS, text))


def _iface_view(
    text: str, name: str = "GigabitEthernet0/0"
) -> ConfigViewInterfaceCiscoIOS:
    iv = _view(text).interface_view_by_name(name)
    assert isinstance(iv, ConfigViewInterfaceCiscoIOS)
    return iv


_IFACE_CASES: tuple[
    tuple[str, str, Callable[[ConfigViewInterfaceCiscoIOS], object], object], ...
] = (
    (
        "interface GigabitEthernet0/0\n  channel-group 10 mode active",
        "GigabitEthernet0/0",
        lambda iv: iv.bundle_id,
        "10",
    ),
    (
        "interface GigabitEthernet0/0",
        "GigabitEthernet0/0",
        lambda iv: iv.bundle_id,
        None,
    ),
    (
        (
            "interface Port-channel10\n"
            "interface GigabitEthernet0/0\n  channel-group 10 mode active\n"
            "interface GigabitEthernet0/1\n  channel-group 10 mode active\n"
            "interface GigabitEthernet0/2\n  channel-group 20 mode active"
        ),
        "Port-channel10",
        lambda iv: list(iv.bundle_member_interfaces),
        ["GigabitEthernet0/0", "GigabitEthernet0/1"],
    ),
    (
        "interface GigabitEthernet0/0",
        "GigabitEthernet0/0",
        lambda iv: list(iv.bundle_member_interfaces),
        [],
    ),
    (
        "interface Port-channel10",
        "Port-channel10",
        lambda iv: iv.is_bundle,
        True,
    ),
    (
        "interface GigabitEthernet0/0",
        "GigabitEthernet0/0",
        lambda iv: iv.is_bundle,
        False,
    ),
    (
        "interface GigabitEthernet0/0\n  channel-group 5 mode active",
        "GigabitEthernet0/0",
        lambda iv: iv.bundle_name,
        "Port-channel5",
    ),
    (
        "interface GigabitEthernet0/0",
        "GigabitEthernet0/0",
        lambda iv: iv.bundle_name,
        None,
    ),
    (
        "interface GigabitEthernet0/0\n  description Uplink to Core",
        "GigabitEthernet0/0",
        lambda iv: iv.description,
        "Uplink to Core",
    ),
    (
        "interface GigabitEthernet0/0",
        "GigabitEthernet0/0",
        lambda iv: iv.description,
        "",
    ),
    (
        "interface GigabitEthernet0/0",
        "GigabitEthernet0/0",
        lambda iv: iv.duplex,
        InterfaceDuplex.AUTO,
    ),
    (
        "interface GigabitEthernet0/0",
        "GigabitEthernet0/0",
        lambda iv: iv.enabled,
        True,
    ),
    (
        "interface GigabitEthernet0/0\n  shutdown",
        "GigabitEthernet0/0",
        lambda iv: iv.enabled,
        False,
    ),
    (
        "interface GigabitEthernet0/0\n  authentication port-control auto",
        "GigabitEthernet0/0",
        lambda iv: iv.has_nac,
        True,
    ),
    (
        "interface GigabitEthernet0/0\n  mab",
        "GigabitEthernet0/0",
        lambda iv: iv.has_nac,
        True,
    ),
    (
        "interface GigabitEthernet0/0",
        "GigabitEthernet0/0",
        lambda iv: iv.has_nac,
        False,
    ),
    (
        "interface GigabitEthernet0/0",
        "GigabitEthernet0/0",
        lambda iv: iv.ipv4_interface,
        None,
    ),
    (
        "interface GigabitEthernet0/0\n  authentication control-direction in",
        "GigabitEthernet0/0",
        lambda iv: iv.nac_control_direction_in,
        True,
    ),
    (
        "interface GigabitEthernet0/0",
        "GigabitEthernet0/0",
        lambda iv: iv.nac_control_direction_in,
        False,
    ),
    (
        "interface GigabitEthernet0/0\n  authentication host-mode multi-auth",
        "GigabitEthernet0/0",
        lambda iv: iv.nac_host_mode,
        NACHostMode.MULTI_AUTH,
    ),
    (
        "interface GigabitEthernet0/0\n  authentication host-mode multi-domain",
        "GigabitEthernet0/0",
        lambda iv: iv.nac_host_mode,
        NACHostMode.MULTI_DOMAIN,
    ),
    (
        "interface GigabitEthernet0/0\n  authentication host-mode multi-host",
        "GigabitEthernet0/0",
        lambda iv: iv.nac_host_mode,
        NACHostMode.MULTI_HOST,
    ),
    (
        "interface GigabitEthernet0/0\n  authentication host-mode single-host",
        "GigabitEthernet0/0",
        lambda iv: iv.nac_host_mode,
        NACHostMode.SINGLE_HOST,
    ),
    (
        "interface GigabitEthernet0/0",
        "GigabitEthernet0/0",
        lambda iv: iv.nac_host_mode,
        None,
    ),
    (
        "interface GigabitEthernet0/0\n  authentication order mab dot1x",
        "GigabitEthernet0/0",
        lambda iv: iv.nac_mab_first,
        True,
    ),
    (
        "interface GigabitEthernet0/0",
        "GigabitEthernet0/0",
        lambda iv: iv.nac_mab_first,
        False,
    ),
    (
        "interface GigabitEthernet0/0",
        "GigabitEthernet0/0",
        lambda iv: iv.nac_max_dot1x_clients,
        None,
    ),
    (
        "interface GigabitEthernet0/0",
        "GigabitEthernet0/0",
        lambda iv: iv.nac_max_mab_clients,
        None,
    ),
    (
        "interface GigabitEthernet0/0.100\n  encapsulation dot1Q 50",
        "GigabitEthernet0/0.100",
        lambda iv: iv.native_vlan,
        50,
    ),
    (
        "interface GigabitEthernet0/0\n  no switchport",
        "GigabitEthernet0/0",
        lambda iv: iv.native_vlan,
        None,
    ),
    (
        (
            "interface GigabitEthernet0/0\n  switchport mode trunk\n"
            "  switchport trunk native vlan 999"
        ),
        "GigabitEthernet0/0",
        lambda iv: iv.native_vlan,
        999,
    ),
    (
        "interface GigabitEthernet0/0\n  switchport mode trunk",
        "GigabitEthernet0/0",
        lambda iv: iv.native_vlan,
        None,
    ),
    (
        "interface GigabitEthernet0/0\n  switchport access vlan 50",
        "GigabitEthernet0/0",
        lambda iv: iv.native_vlan,
        50,
    ),
    (
        "interface GigabitEthernet0/0",
        "GigabitEthernet0/0",
        lambda iv: iv.native_vlan,
        1,
    ),
    ("interface GigabitEthernet0/0", "GigabitEthernet0/0", lambda iv: iv.poe, True),
    (
        "interface GigabitEthernet0/0\n  power inline never",
        "GigabitEthernet0/0",
        lambda iv: iv.poe,
        False,
    ),
    (
        "interface GigabitEthernet0/0\n  speed 1000",
        "GigabitEthernet0/0",
        lambda iv: iv.speed,
        (1000,),
    ),
    (
        "interface GigabitEthernet0/0\n  switchport mode trunk",
        "GigabitEthernet0/0",
        lambda iv: iv.tagged_all,
        True,
    ),
    (
        "interface GigabitEthernet0/0",
        "GigabitEthernet0/0",
        lambda iv: iv.tagged_all,
        False,
    ),
    (
        "interface GigabitEthernet0/0\n  switchport trunk allowed vlan 10,20,30-35",
        "GigabitEthernet0/0",
        lambda iv: iv.tagged_vlans,
        (10, 20, 30, 31, 32, 33, 34, 35),
    ),
    (
        "interface GigabitEthernet0/0",
        "GigabitEthernet0/0",
        lambda iv: iv.tagged_vlans,
        (),
    ),
    (
        "interface GigabitEthernet0/0\n  ip vrf forwarding MGMT",
        "GigabitEthernet0/0",
        lambda iv: iv.vrf,
        "MGMT",
    ),
    ("interface GigabitEthernet0/0", "GigabitEthernet0/0", lambda iv: iv.vrf, ""),
    (
        "interface Port-channel10\n",
        "Port-channel10",
        lambda iv: iv.port_number,
        10,
    ),
)


@pytest.mark.parametrize(("text", "name", "getter", "expected"), _IFACE_CASES)
def test_interface_view_properties(
    text: str,
    name: str,
    getter: Callable[[ConfigViewInterfaceCiscoIOS], object],
    expected: object,
) -> None:
    """Verify ConfigViewInterfaceCiscoIOS properties across config variants."""
    assert getter(_iface_view(text, name)) == expected


_DEVICE_CASES: tuple[tuple[str, Callable[[HConfigViewBase], object], object], ...] = (
    (
        "interface Port-channel10\ninterface GigabitEthernet0/0",
        lambda v: [iv.name for iv in v.bundle_interface_views],
        ["Port-channel10"],
    ),
    ("hostname ROUTER-01", lambda v: v.hostname, "router-01"),
    ("", lambda v: v.hostname, None),
    (
        "interface GigabitEthernet0/0\ninterface GigabitEthernet0/1",
        lambda v: (
            {"GigabitEthernet0/0", "GigabitEthernet0/1"}
            <= set(v.interface_names_mentioned)
        ),
        True,
    ),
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
        "switch 1 provision ws-c3850-24p\nswitch 2 provision ws-c3850-24p",
        lambda v: list(v.stack_members),
        [
            StackMember(id=1, priority=255, mac_address=None, model="ws-c3850-24p"),
            StackMember(id=2, priority=254, mac_address=None, model="ws-c3850-24p"),
        ],
    ),
)


@pytest.mark.parametrize(("text", "getter", "expected"), _DEVICE_CASES)
def test_device_view_properties(
    text: str,
    getter: Callable[[HConfigViewBase], object],
    expected: object,
) -> None:
    """Verify HConfigViewCiscoIOS device-level properties."""
    assert getter(_view(text)) == expected


@pytest.mark.parametrize(
    ("text", "expected_vlans"),
    (
        ("vlan 10\n  name Data\nvlan 20\n  name Voice", {(10, "Data"), (20, "Voice")}),
        ("interface GigabitEthernet0/0\n  switchport access vlan 100", {(100, None)}),
    ),
)
def test_vlans(text: str, expected_vlans: set[tuple[int, str | None]]) -> None:
    """Test vlans yields explicit and interface-referenced VLANs."""
    vlans = list(_view(text).vlans)
    for vid, vname in expected_vlans:
        if vname is None:
            assert any(v.id == vid for v in vlans)
        else:
            assert any(v.id == vid and v.name == vname for v in vlans)
