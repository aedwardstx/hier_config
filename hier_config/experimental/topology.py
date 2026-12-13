"""Multi-device network topology snapshot facade backed by ``hier_config_topology``."""

from __future__ import annotations

from hier_config._hier_config_rust import NetworkSnapshot

__all__ = ("NetworkSnapshot",)
