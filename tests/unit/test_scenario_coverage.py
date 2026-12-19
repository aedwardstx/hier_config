"""Unit tests for the Rust scenario-only line coverage floor checker."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING

from scripts.check_scenario_coverage import (
    COMBINED_AGGREGATE_FLOOR,
    COMBINED_CRATE_FLOORS,
    PURE_AGGREGATE_FLOOR,
    PURE_CRATE_FLOORS,
    CrateCounts,
    evaluate_coverage,
    format_report,
    main,
    parse_llvm_cov_json,
)

if TYPE_CHECKING:
    from pathlib import Path


def _make_payload(crate_pcts: dict[str, tuple[int, int]]) -> str:
    files = [
        {
            "filename": f"/repo/crates/{crate}/src/lib.rs",
            "summary": {
                "lines": {"covered": covered, "count": total},
                "functions": {"covered": 10, "count": 10},
            },
        }
        for crate, (covered, total) in crate_pcts.items()
    ]
    return json.dumps({"data": [{"files": files}]})


def test_parse_and_evaluate_pure_passing() -> None:
    """Pure mode passes when aggregate and every modeling crate meet floors."""
    payload = _make_payload(
        {
            "hier_config_cloud": (925, 1000),
            "hier_config_codecs": (870, 1000),
            "hier_config_dataplane": (810, 1000),
            "hier_config_ir": (740, 1000),
            "hier_config_questions": (765, 1000),
            "hier_config_topology": (815, 1000),
        }
    )
    by_crate = parse_llvm_cov_json(payload)
    evaluation = evaluate_coverage(by_crate, mode="pure")
    assert evaluation.passed
    assert evaluation.aggregate_floor == PURE_AGGREGATE_FLOOR
    assert set(evaluation.crate_floors) == set(PURE_CRATE_FLOORS)
    report = format_report(evaluation)
    assert "TOTAL" in report
    assert "FAIL" not in report


def test_evaluate_pure_fails_on_per_crate_regression() -> None:
    """A single crate dropping below its floor fails even if aggregate passes."""
    by_crate = {
        "hier_config_cloud": CrateCounts(950, 1000, 10, 10),
        "hier_config_codecs": CrateCounts(900, 1000, 10, 10),
        "hier_config_dataplane": CrateCounts(850, 1000, 10, 10),
        "hier_config_ir": CrateCounts(700, 1000, 10, 10),  # below 72.6%
        "hier_config_questions": CrateCounts(850, 1000, 10, 10),
        "hier_config_topology": CrateCounts(850, 1000, 10, 10),
    }
    evaluation = evaluate_coverage(by_crate, mode="pure")
    assert not evaluation.passed
    assert any("hier_config_ir" in msg for msg in evaluation.failures)


def test_evaluate_combined_detects_missing_crate() -> None:
    """Missing expected crates are reported as failures."""
    by_crate = {
        crate: CrateCounts(950, 1000, 10, 10)
        for crate in COMBINED_CRATE_FLOORS
        if crate != "hier_config_simd"
    }
    evaluation = evaluate_coverage(by_crate, mode="combined")
    assert not evaluation.passed
    assert evaluation.aggregate_floor == COMBINED_AGGREGATE_FLOOR
    assert any("hier_config_simd" in msg for msg in evaluation.failures)


def test_cli_main_with_input_file_and_override(tmp_path: Path) -> None:
    """CLI entrypoint reads --input JSON and honors --aggregate-floor."""
    report_path = tmp_path / "cov.json"
    report_path.write_text(
        _make_payload(
            {
                "hier_config_cloud": (925, 1000),
                "hier_config_codecs": (870, 1000),
                "hier_config_dataplane": (810, 1000),
                "hier_config_ir": (740, 1000),
                "hier_config_questions": (765, 1000),
                "hier_config_topology": (815, 1000),
            }
        ),
        encoding="utf-8",
    )
    assert main(["--mode", "pure", "--input", str(report_path)]) == 0
    assert (
        main(
            [
                "--mode",
                "pure",
                "--input",
                str(report_path),
                "--aggregate-floor",
                "99.0",
            ]
        )
        == 1
    )
