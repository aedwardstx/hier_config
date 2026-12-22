"""Warning machinery for ``hier_config.experimental`` preview APIs."""

from __future__ import annotations

import os
import warnings


class HierConfigExperimentalWarning(FutureWarning):
    """Emitted once when importing preview network-analysis APIs."""


_SILENCE_ENV_VAR = "HIER_CONFIG_SILENCE_EXPERIMENTAL"
_SILENCE_TRUTHY_VALUES = frozenset({"1", "true", "yes"})
_EXPERIMENTAL_WARNING_MESSAGE = (
    "hier_config.experimental exposes preview vendor-neutral IR, topology, "
    "dataplane, and network-verification APIs whose signatures and behavior "
    "may change across minor 4.x releases. Silence this warning via "
    "warnings.filterwarnings('ignore', category=HierConfigExperimentalWarning) "
    "or HIER_CONFIG_SILENCE_EXPERIMENTAL=1."
)


def emit_experimental_warning(*, stacklevel: int = 3) -> None:
    """Emit :class:`HierConfigExperimentalWarning` unless silenced by env var."""
    raw = os.environ.get(_SILENCE_ENV_VAR, "").strip().lower()
    if raw in _SILENCE_TRUTHY_VALUES:
        return
    warnings.warn(
        _EXPERIMENTAL_WARNING_MESSAGE,
        category=HierConfigExperimentalWarning,
        stacklevel=stacklevel,
    )


emit_experimental_warning(stacklevel=4)

__all__ = ("HierConfigExperimentalWarning", "emit_experimental_warning")
