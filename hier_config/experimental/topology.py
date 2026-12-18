"""Multi-device network topology snapshot facades backed by ``hier_config_topology``."""

from __future__ import annotations

from hier_config._hier_config_rust import LazySnapshot, NetworkSnapshot

__all__ = ("LazySnapshot", "NetworkSnapshot")
