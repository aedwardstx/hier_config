"""Unit tests for the vendor-neutral `NeutralConfig` Python facade."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, cast

import pytest

import hier_config
from hier_config import (
    HConfig,
    HierConfigError,
    NeutralConfig,
    Platform,
    UnmodeledResidualError,
)
from hier_config.exceptions import (
    UnmodeledResidualError as ExceptionsUnmodeledResidualError,
)
from hier_config.neutral import NeutralConfig as NeutralFacade
from hier_config.neutral import UnmodeledResidualError as NeutralUnmodeledResidualError

if TYPE_CHECKING:
    from collections.abc import Callable


def test_neutral_exports_share_native_identity() -> None:
    """Public re-exports resolve to the exact native extension classes."""
    assert hier_config.NeutralConfig is NeutralFacade
    assert (
        hier_config.UnmodeledResidualError
        is NeutralUnmodeledResidualError
        is ExceptionsUnmodeledResidualError
    )
    assert issubclass(UnmodeledResidualError, HierConfigError)


def test_neutral_ios_same_vendor_roundtrip_with_residuals() -> None:
    """Same-vendor IOS round-trip preserves both modeled and residual commands."""
    source = HConfig.from_lines(
        Platform.CISCO_IOS,
        (
            "hostname edge-rtr1",
            "ntp server 10.0.0.1",
            "interface Gi0/1",
            " description Uplink",
            " ip address 192.0.2.1 255.255.255.0",
            " storm-control broadcast level 10.00",
            " no shutdown",
        ),
    )

    neutral = NeutralConfig.from_hconfig(source)

    assert neutral.hostname == "edge-rtr1"
    assert neutral.source_platform is Platform.CISCO_IOS
    assert neutral.has_residuals is True

    residual = neutral.residual_config
    assert isinstance(residual, HConfig)
    residual_lines = residual.to_lines()
    assert "ntp server 10.0.0.1" in residual_lines
    assert "interface GigabitEthernet0/1" in residual_lines
    assert "  storm-control broadcast level 10.00" in residual_lines

    # Mutating the returned residual HConfig must not corrupt NeutralConfig state.
    residual.add_child("banner motd ^mutated^")
    assert "banner motd ^mutated^" not in neutral.residual_config.to_lines()

    rendered = neutral.to_hconfig(Platform.CISCO_IOS)
    rendered_lines = rendered.to_lines()
    assert "hostname edge-rtr1" in rendered_lines
    assert "ntp server 10.0.0.1" in rendered_lines
    assert "interface GigabitEthernet0/1" in rendered_lines
    assert "  storm-control broadcast level 10.00" in rendered_lines

    rendered_via_str = neutral.to_hconfig("cisco_ios")
    assert rendered_via_str.to_lines() == rendered_lines

    audited_target, dropped = neutral.to_hconfig_with_audit(Platform.CISCO_IOS)
    assert audited_target.to_lines() == rendered_lines
    assert dropped is None


def test_neutral_cross_vendor_residual_free_translation() -> None:
    """Residual-free configs translate cleanly across Tier-1 platforms."""
    source = HConfig.from_lines(
        Platform.CISCO_IOS,
        (
            "hostname core-1",
            "interface GigabitEthernet0/1",
            " description Core Link",
            " ip address 10.1.0.1 255.255.255.0",
            " no shutdown",
        ),
    )

    neutral = NeutralConfig.from_hconfig(source)
    assert neutral.has_residuals is False
    assert neutral.residual_config.to_lines() == ()

    eos = neutral.to_hconfig(Platform.ARISTA_EOS)
    assert isinstance(eos, HConfig)
    assert "hostname core-1" in eos.to_lines()

    junos = neutral.to_hconfig(Platform.JUNIPER_JUNOS)
    assert isinstance(junos, HConfig)
    assert any("core-1" in line for line in junos.to_lines())

    eos_audited, dropped = neutral.to_hconfig_with_audit(Platform.ARISTA_EOS)
    assert eos_audited.to_lines() == eos.to_lines()
    assert dropped is None


def test_neutral_cross_vendor_strict_vs_audit_residuals() -> None:
    """Cross-vendor rendering fails closed under strict=True and audits under strict=False."""
    source = HConfig.from_lines(
        Platform.CISCO_IOS,
        (
            "hostname branch-1",
            "enable secret 5 $1$secret$hashvalue",
            "ntp server 198.51.100.10",
        ),
    )
    neutral = NeutralConfig.from_hconfig(source)
    assert neutral.has_residuals is True

    with pytest.raises(UnmodeledResidualError) as exc_info:
        neutral.to_hconfig(Platform.ARISTA_EOS)
    assert "$1$secret$hashvalue" not in str(exc_info.value)

    eos_dropped = neutral.to_hconfig(Platform.ARISTA_EOS, strict=False)
    assert "hostname branch-1" in eos_dropped.to_lines()
    assert "ntp server 198.51.100.10" not in eos_dropped.to_lines()

    eos_audited, dropped = neutral.to_hconfig_with_audit(Platform.ARISTA_EOS)
    assert eos_audited.to_lines() == eos_dropped.to_lines()
    assert dropped is not None
    assert isinstance(dropped, HConfig)
    assert "ntp server 198.51.100.10" in dropped.to_lines()


def test_neutral_eos_and_junos_lowering() -> None:
    """Arista EOS and Juniper Junos configs lower with accurate metadata."""
    eos_src = HConfig.from_lines(
        Platform.ARISTA_EOS,
        ("hostname eos-leaf1",),
    )
    eos_neutral = NeutralConfig.from_hconfig(eos_src)
    assert eos_neutral.hostname == "eos-leaf1"
    assert eos_neutral.source_platform is Platform.ARISTA_EOS

    junos_src = HConfig.from_lines(
        Platform.JUNIPER_JUNOS,
        ("set system host-name junos-gw1",),
    )
    junos_neutral = NeutralConfig.from_hconfig(junos_src)
    assert junos_neutral.hostname == "junos-gw1"
    assert junos_neutral.source_platform is Platform.JUNIPER_JUNOS


def test_neutral_to_json_and_repr() -> None:
    """JSON serialization and repr expose expected neutral metadata."""
    source = HConfig.from_lines(Platform.CISCO_IOS, ("hostname json-rtr",))
    neutral = NeutralConfig.from_hconfig(source)

    payload = json.loads(neutral.to_json())
    assert payload["model"]["hostname"] == "json-rtr"
    assert "residual" in payload

    payload_secrets = json.loads(neutral.to_json(include_secrets=True))
    assert payload_secrets["model"]["hostname"] == "json-rtr"

    rendered_repr = repr(neutral)
    assert "NeutralConfig(" in rendered_repr
    assert "json-rtr" in rendered_repr
    assert "cisco_ios" in rendered_repr


def test_neutral_generic_roundtrip_and_invalid_args() -> None:
    """Platform.GENERIC round-trips cleanly while invalid arguments raise errors."""
    generic = HConfig.from_lines(Platform.GENERIC, ("hostname gen1",))
    generic_neutral = NeutralConfig.from_hconfig(generic)
    assert generic_neutral.source_platform is Platform.GENERIC
    rendered_generic = generic_neutral.to_hconfig(Platform.GENERIC)
    assert "hostname gen1" in rendered_generic.to_lines()

    ios = HConfig.from_lines(Platform.CISCO_IOS, ("hostname rtr1",))
    neutral = NeutralConfig.from_hconfig(ios)

    with pytest.raises(ValueError, match="unknown platform"):
        neutral.to_hconfig("not_a_real_platform")

    bad_to_hconfig = cast("Callable[[object], object]", neutral.to_hconfig)
    with pytest.raises(TypeError, match="expected Platform enum or str"):
        bad_to_hconfig(123)
