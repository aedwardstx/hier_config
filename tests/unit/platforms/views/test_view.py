"""Tests for view_base.py ConfigViewInterfaceBase and HConfigViewBase classes."""

from collections.abc import Callable

import pytest

from hier_config import HConfig, Platform, get_hconfig_view
from hier_config.platforms.models import InterfaceDot1qMode
from hier_config.platforms.view_base import (
    ConfigViewInterfaceBase,
    HConfigViewBase,
    InterfaceBundleViewMixin,
    InterfaceNACViewMixin,
    InterfacePhysicalViewMixin,
    InterfaceVlanViewMixin,
)


def _ios_view(text: str = "") -> HConfigViewBase:
    return get_hconfig_view(HConfig.from_text(Platform.CISCO_IOS, text))


@pytest.mark.parametrize(
    ("text", "expected"),
    (
        (
            (
                "interface GigabitEthernet0/0\n  switchport mode trunk\n"
                "  switchport trunk allowed vlan 10,20"
            ),
            InterfaceDot1qMode.TAGGED,
        ),
        (
            "interface GigabitEthernet0/0\n  switchport\n  switchport mode access",
            InterfaceDot1qMode.ACCESS,
        ),
        ("interface GigabitEthernet0/0\n  no switchport", None),
    ),
)
def test_interface_dot1q_mode(text: str, expected: InterfaceDot1qMode | None) -> None:
    """Test dot1q_mode across trunk, access, and routed interfaces."""
    iv = _ios_view(text).interface_view_by_name("GigabitEthernet0/0")
    assert isinstance(iv, InterfaceVlanViewMixin)
    assert iv.dot1q_mode == expected


_VIEW_BASE_CASES: tuple[
    tuple[str, Callable[[HConfigViewBase], object], object], ...
] = (
    (
        "interface GigabitEthernet0/0",
        lambda v: v.interface_view_by_name("NonExistent0/0"),
        None,
    ),
    (
        (
            "interface GigabitEthernet0/0\ninterface GigabitEthernet0/1\n"
            "interface Port-channel1"
        ),
        lambda v: set(v.interfaces_names),
        {"GigabitEthernet0/0", "GigabitEthernet0/1", "Port-channel1"},
    ),
    (
        "interface Port-channel1\ninterface Loopback0",
        lambda v: list(v.module_numbers),
        [],
    ),
    (
        (
            "interface GigabitEthernet1/0/1\ninterface GigabitEthernet1/0/2\n"
            "interface GigabitEthernet2/0/1"
        ),
        lambda v: list(v.module_numbers),
        [1, 2],
    ),
    (
        (
            "interface GigabitEthernet1/0/1\ninterface GigabitEthernet2/0/1\n"
            "interface GigabitEthernet3/0/1"
        ),
        lambda v: list(v.module_numbers),
        [1, 2, 3],
    ),
    ("vlan 10\nvlan 20\nvlan 30", lambda v: v.vlan_ids, frozenset({10, 20, 30})),
)


@pytest.mark.parametrize(("text", "getter", "expected"), _VIEW_BASE_CASES)
def test_hconfig_view_base_properties(
    text: str,
    getter: Callable[[HConfigViewBase], object],
    expected: object,
) -> None:
    """Test HConfigViewBase helper properties."""
    assert getter(_ios_view(text)) == expected


def test_interface_base_helpers() -> None:
    """Test ipv4_interface, is_subinterface, and platform bundle membership."""
    iv = _ios_view("interface GigabitEthernet0/0").interface_view_by_name(
        "GigabitEthernet0/0"
    )
    assert iv is not None
    assert iv.ipv4_interface is None

    sub = _ios_view("interface GigabitEthernet0/0.100").interface_view_by_name(
        "GigabitEthernet0/0.100"
    )
    assert sub is not None
    assert sub.is_subinterface is True

    bundle = _ios_view(
        "interface Port-channel10\n description not-a-bundle-command\n"
    ).interface_view_by_name("Port-channel10")
    assert bundle is not None
    assert bundle.is_bundle
    assert bundle.bundle_id is None
    assert not tuple(bundle.bundle_member_interfaces)


@pytest.mark.parametrize(
    ("cls", "attrs"),
    (
        (
            ConfigViewInterfaceBase,
            (
                "description",
                "enabled",
                "ipv4_interfaces",
                "is_loopback",
                "is_svi",
                "name",
                "number",
                "port_number",
                "vrf",
            ),
        ),
        (
            InterfaceBundleViewMixin,
            ("bundle_id", "bundle_member_interfaces", "bundle_name", "is_bundle"),
        ),
        (
            InterfaceVlanViewMixin,
            ("dot1q_mode", "native_vlan", "tagged_all", "tagged_vlans"),
        ),
        (
            InterfaceNACViewMixin,
            (
                "has_nac",
                "nac_control_direction_in",
                "nac_host_mode",
                "nac_mab_first",
                "nac_max_dot1x_clients",
                "nac_max_mab_clients",
            ),
        ),
        (InterfacePhysicalViewMixin, ("duplex", "module_number", "poe", "speed")),
        (
            HConfigViewBase,
            (
                "dot1q_mode_from_vlans",
                "hostname",
                "interface_names_mentioned",
                "interface_views",
                "interfaces",
                "ipv4_default_gw",
                "location",
                "stack_members",
                "vlans",
            ),
        ),
    ),
)
def test_interface_view_abstract_properties_coverage(
    cls: type[object], attrs: tuple[str, ...]
) -> None:
    """Test that abstract properties are defined on the base and the mixins."""
    for attr in attrs:
        assert hasattr(cls, attr)


@pytest.mark.parametrize(
    ("untagged", "tagged", "tagged_all", "expected"),
    (
        (10, (20,), True, InterfaceDot1qMode.TAGGED_ALL),
        (None, (20, 30), False, InterfaceDot1qMode.TAGGED),
        (10, (20, 30), False, InterfaceDot1qMode.TAGGED),
        (10, (), False, InterfaceDot1qMode.ACCESS),
        (None, (), False, None),
    ),
)
def test_dot1q_mode_from_vlans(
    untagged: int | None,
    tagged: tuple[int, ...],
    *,
    tagged_all: bool,
    expected: InterfaceDot1qMode | None,
) -> None:
    """Verify dot1q_mode_from_vlans precedence (#228)."""
    assert (
        _ios_view().dot1q_mode_from_vlans(
            untagged_vlan=untagged, tagged_vlans=tagged, tagged_all=tagged_all
        )
        == expected
    )


def test_dot1q_mode_from_vlans_available_on_all_views() -> None:
    """Every platform view shares the base implementation (#228)."""
    for platform in (
        Platform.ARISTA_EOS,
        Platform.CISCO_IOS,
        Platform.CISCO_NXOS,
        Platform.CISCO_XR,
        Platform.HP_PROCURVE,
    ):
        view = get_hconfig_view(HConfig.from_text(platform))
        assert view.dot1q_mode_from_vlans(untagged_vlan=1) == InterfaceDot1qMode.ACCESS
