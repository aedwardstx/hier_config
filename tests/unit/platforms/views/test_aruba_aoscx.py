"""Tests for Aruba AOS-CX config views."""

from collections.abc import Callable
from ipaddress import IPv4Address, IPv4Interface

import pytest

from hier_config import HConfig, Platform, get_hconfig_view
from hier_config.platforms.aruba_aoscx.view import ConfigViewInterfaceArubaAOSCX
from hier_config.platforms.models import InterfaceDot1qMode, InterfaceDuplex, Vlan
from hier_config.platforms.view_base import HConfigViewBase


def _view(config_text: str = "") -> HConfigViewBase:
    return get_hconfig_view(HConfig.from_text(Platform.ARUBA_AOSCX, config_text))


def _iface(view: HConfigViewBase, name: str) -> ConfigViewInterfaceArubaAOSCX:
    iv = view.interface_view_by_name(name)
    assert isinstance(iv, ConfigViewInterfaceArubaAOSCX)
    return iv


_IFACE_CASES: tuple[
    tuple[str, str, Callable[[ConfigViewInterfaceArubaAOSCX], object], object], ...
] = (
    (
        (
            "interface 1/1/1\n    description Uplink to Core\n    no shutdown\n"
            "    vlan trunk native 10\n    vlan trunk allowed 20,21,26\n    vrf attach CUSTOMER\n"
        ),
        "1/1/1",
        lambda iv: (
            iv.description,
            iv.enabled,
            iv.native_vlan,
            iv.tagged_vlans,
            iv.vrf,
            iv.dot1q_mode,
        ),
        (
            "Uplink to Core",
            True,
            10,
            (20, 21, 26),
            "CUSTOMER",
            InterfaceDot1qMode.TAGGED,
        ),
    ),
    (
        "interface 1/1/2\n    shutdown\n    vlan access 25\n",
        "1/1/2",
        lambda iv: (iv.enabled, iv.native_vlan, iv.dot1q_mode),
        (False, 25, InterfaceDot1qMode.ACCESS),
    ),
    (
        "interface 1/1/3\n    description unconfigured\n",
        "1/1/3",
        lambda iv: iv.enabled,
        False,
    ),
    (
        "interface 1/1/1\n    vlan trunk allowed 10\n    vlan trunk allowed 10-12-13\n",
        "1/1/1",
        lambda iv: iv.tagged_vlans,
        (10,),
    ),
    (
        "interface vlan 25\n    ip address 10.25.0.1/24\n",
        "vlan 25",
        lambda iv: (iv.is_svi, list(iv.ipv4_interfaces)),
        (True, [IPv4Interface("10.25.0.1/24")]),
    ),
    (
        "interface 1/1/1\n",
        "1/1/1",
        lambda iv: (
            iv.duplex,
            iv.speed,
            iv.poe,
            iv.nac_max_dot1x_clients,
            iv.nac_max_mab_clients,
        ),
        (InterfaceDuplex.AUTO, None, True, None, None),
    ),
)


@pytest.mark.parametrize(("config_text", "name", "getter", "expected"), _IFACE_CASES)
def test_interface_view_properties(
    config_text: str,
    name: str,
    getter: Callable[[ConfigViewInterfaceArubaAOSCX], object],
    expected: object,
) -> None:
    assert getter(_iface(_view(config_text), name)) == expected


def test_device_and_bundle_views() -> None:
    assert _view("hostname CX-LEAF-01\n").hostname == "cx-leaf-01"
    assert _view(
        "interface 1/1/1\n    vlan trunk allowed 10\n    vlan trunk allowed 10-12-13\n"
    ).vlan_ids == frozenset({10})
    assert _view("ip route 0.0.0.0/0 10.25.0.254\n").ipv4_default_gw == IPv4Address(
        "10.25.0.254"
    )
    assert list(
        _view(
            "vlan 20\n    name SERVERS\ninterface 1/1/1\n    vlan trunk allowed 25\ninterface 1/1/2\n    vlan access 30\n"
        ).vlans
    ) == [Vlan(id=20, name="SERVERS"), Vlan(id=25, name=None), Vlan(id=30, name=None)]

    v1 = _view(
        "interface lag 48\n    description UPLINK LAG\ninterface 1/1/47\n    lag 48\ninterface 1/1/48\n    lag 48\n"
    )
    b1, m1 = _iface(v1, "lag 48"), _iface(v1, "1/1/47")
    assert (
        b1.is_bundle,
        b1.bundle_id,
        tuple(b1.bundle_member_interfaces),
        m1.bundle_name,
        m1.parent_name,
    ) == (
        True,
        "48",
        ("1/1/47", "1/1/48"),
        "lag 48",
        "lag 48",
    )

    v2 = _view(
        "interface lag 1 multi-chassis\n    description Test-Server\ninterface 1/1/1\n    lag 1\n"
    )
    b2, m2 = _iface(v2, "lag 1 multi-chassis"), _iface(v2, "1/1/1")
    assert (
        b2.is_bundle,
        b2.bundle_id,
        b2.bundle_name,
        tuple(b2.bundle_member_interfaces),
        m2.bundle_id,
        m2.parent_name,
    ) == (
        True,
        "1",
        "lag 1",
        ("1/1/1",),
        "1",
        "lag 1",
    )
