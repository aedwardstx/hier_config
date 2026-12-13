"""Unit tests for the ``hier_config.experimental`` namespace and warning contract."""

from __future__ import annotations

import subprocess  # ruff: ignore[suspicious-subprocess-import]
import sys
import warnings
from typing import TYPE_CHECKING

import hier_config
from hier_config.experimental import HierConfigExperimentalWarning
from hier_config.experimental._warnings import emit_experimental_warning

if TYPE_CHECKING:
    import pytest


def test_root_package_does_not_export_experimental_symbols() -> None:
    """Root ``hier_config`` keeps preview analysis types out of its public surface."""
    for name in (
        "NeutralConfig",
        "NetworkSnapshot",
        "NetworkAuditSuite",
        "AnswerTable",
        "Flow",
        "Trace",
        "UnmodeledResidualError",
    ):
        assert name not in hier_config.__all__
        assert not hasattr(hier_config, name)


def test_root_import_does_not_load_experimental_submodule() -> None:
    """Importing ``hier_config`` alone never imports ``hier_config.experimental``."""
    code = (
        "import sys, hier_config; assert 'hier_config.experimental' not in sys.modules"
    )
    proc = subprocess.run(  # ruff: ignore[subprocess-without-shell-equals-true]
        [sys.executable, "-c", code],
        check=False,
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, proc.stderr


def test_experimental_warning_is_future_warning_and_emitted_on_import(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Importing ``hier_config.experimental`` emits ``HierConfigExperimentalWarning``."""
    assert issubclass(HierConfigExperimentalWarning, FutureWarning)
    monkeypatch.delenv("HIER_CONFIG_SILENCE_EXPERIMENTAL", raising=False)

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always", HierConfigExperimentalWarning)
        emit_experimental_warning(stacklevel=2)

    experimental_warnings = [
        item
        for item in caught
        if issubclass(item.category, HierConfigExperimentalWarning)
    ]
    assert len(experimental_warnings) == 1
    assert "hier_config.experimental" in str(experimental_warnings[0].message)


def test_experimental_warning_can_be_silenced_via_env_var(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Setting ``HIER_CONFIG_SILENCE_EXPERIMENTAL=1`` suppresses the warning."""
    monkeypatch.setenv("HIER_CONFIG_SILENCE_EXPERIMENTAL", "1")
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always", HierConfigExperimentalWarning)
        emit_experimental_warning(stacklevel=2)
    assert not caught
