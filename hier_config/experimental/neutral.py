"""Vendor-neutral configuration facade backed by ``hier_config_ir``."""

from __future__ import annotations

from hier_config._hier_config_rust import NeutralConfig, UnmodeledResidualError

__all__ = ("NeutralConfig", "UnmodeledResidualError")
