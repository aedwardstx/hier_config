"""Integration tests executing the standalone network-analysis example demos."""

from __future__ import annotations

import importlib.util
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

if TYPE_CHECKING:
    from collections.abc import Callable

EXAMPLES_DIR = Path(__file__).resolve().parents[2] / "examples"


def _load_demo_main(filename: str) -> Callable[[], None]:
    path = EXAMPLES_DIR / filename
    spec = importlib.util.spec_from_file_location(path.stem, path)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    entrypoint: Callable[[], None] = module.main
    return entrypoint


@pytest.mark.parametrize(
    "script_name",
    (
        "demo_01_multivendor_reachability_and_change_impact.py",
        "demo_02_l2_stp_firewall_and_vip_load_balancer.py",
        "demo_03_linux_tc_nfv_service_chain_and_sdwan.py",
    ),
)
def test_example_demo_runs_cleanly(
    script_name: str,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Each standalone demo script executes end-to-end with zero assertion failures."""
    main_fn = _load_demo_main(script_name)
    main_fn()
    captured = capsys.readouterr()
    assert "[PASS]" in captured.out
