"""Shared helpers for platform configuration view unit tests."""

from __future__ import annotations

from typing import TYPE_CHECKING, TypeVar

from hier_config import (
    HConfig,
    InterfaceBundleViewMixin,
    InterfaceNACViewMixin,
    InterfacePhysicalViewMixin,
    InterfaceVlanViewMixin,
    Platform,
    get_hconfig_view,
)

if TYPE_CHECKING:
    from hier_config.platforms.view_base import ConfigViewInterface, HConfigViewBase

_IfaceT = TypeVar("_IfaceT", bound="ConfigViewInterface")


def make_view(platform: Platform, text: str = "") -> HConfigViewBase:
    """Build an ``HConfigViewBase`` for ``platform`` from raw config ``text``."""
    return get_hconfig_view(HConfig.from_text(platform, text))


def make_iface_view(
    platform: Platform,
    iface_cls: type[_IfaceT],
    text: str,
    name: str,
) -> _IfaceT:
    """Look up ``name`` in ``make_view(platform, text)`` and verify its type."""
    iv = make_view(platform, text).interface_view_by_name(name)
    assert isinstance(iv, iface_cls)
    return iv


def assert_bundle_vlan_only(iv: object) -> None:
    """Assert an interface view supports bundles and VLANs but not NAC or physical."""
    assert isinstance(iv, InterfaceBundleViewMixin)
    assert isinstance(iv, InterfaceVlanViewMixin)
    assert not isinstance(iv, InterfaceNACViewMixin)
    assert not isinstance(iv, InterfacePhysicalViewMixin)
