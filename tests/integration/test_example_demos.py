"""Integration tests executing the standalone network-analysis example demos."""

from __future__ import annotations

import importlib.util
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

if TYPE_CHECKING:
    from collections.abc import Callable

EXAMPLES_DIR = Path(__file__).resolve().parents[2] / "examples"


def _load_demo_main(relative_path: str) -> Callable[[], None]:
    path = EXAMPLES_DIR / relative_path
    module_name = f"example_{path.parent.name}"
    spec = importlib.util.spec_from_file_location(module_name, path)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    entrypoint: Callable[[], None] = module.main
    return entrypoint


@pytest.mark.parametrize(
    "script_path",
    (
        "01_multivendor_change_impact/run.py",
        "02_l2_stp_firewall_and_vip_lb/run.py",
        "03_linux_qos_nfv_and_sdwan/run.py",
        "04_lazy_scale_acl_audit_and_policy_path/run.py",
        "05_site_symmetry_resiliency_and_bgp_security/run.py",
        "06_multi_vendor_intent_fabric/run.py",
    ),
)
def test_example_demo_runs_cleanly(
    script_path: str,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Each self-contained scenario script executes end-to-end with zero failures."""
    main_fn = _load_demo_main(script_path)
    main_fn()
    captured = capsys.readouterr()
    assert "[PASS]" in captured.out
