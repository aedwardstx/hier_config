"""Unit tests for the Rust scenario-only line coverage floor checker."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING

from scripts.check_scenario_coverage import (
    BEHAVIORAL_AGGREGATE_FLOOR,
    BEHAVIORAL_CRATE_FLOORS,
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

_BEHAVIORAL_PASSING: dict[str, tuple[int, int]] = {
    "hier_config_cloud": (950, 1000),
    "hier_config_dataplane": (920, 1000),
    "hier_config_ir": (920, 1000),
    "hier_config_questions": (920, 1000),
    "hier_config_topology": (930, 1000),
}

_PURE_PASSING: dict[str, tuple[int, int]] = {
    **_BEHAVIORAL_PASSING,
    "hier_config_codecs": (930, 1000),
}


def _make_payload(crate_pcts: dict[str, tuple[int, int]]) -> str:
    return json.dumps(
        {
            "data": [
                {
                    "files": [
                        {
                            "filename": f"/repo/crates/{crate}/src/lib.rs",
                            "summary": {
                                "lines": {"covered": covered, "count": total},
                                "functions": {"covered": 10, "count": 10},
                            },
                        }
                        for crate, (covered, total) in crate_pcts.items()
                    ]
                }
            ]
        }
    )


def test_parse_evaluate_and_cli(tmp_path: Path) -> None:
    beh_payload = _make_payload(_BEHAVIORAL_PASSING)
    ev_beh = evaluate_coverage(parse_llvm_cov_json(beh_payload), mode="behavioral")
    assert ev_beh.passed
    assert ev_beh.aggregate_floor == BEHAVIORAL_AGGREGATE_FLOOR
    assert set(ev_beh.crate_floors) == set(BEHAVIORAL_CRATE_FLOORS)
    assert "hier_config_codecs" not in ev_beh.crate_floors

    payload = _make_payload(_PURE_PASSING)
    ev = evaluate_coverage(parse_llvm_cov_json(payload), mode="pure")
    assert ev.passed
    assert ev.aggregate_floor == PURE_AGGREGATE_FLOOR
    assert set(ev.crate_floors) == set(PURE_CRATE_FLOORS)
    report = format_report(ev)
    assert "TOTAL" in report
    assert "FAIL" not in report

    regressed = {
        k: CrateCounts(500 if k == "hier_config_ir" else c, t, 10, 10)
        for k, (c, t) in _PURE_PASSING.items()
    }
    ev_fail = evaluate_coverage(regressed, mode="pure")
    assert not ev_fail.passed
    assert any("hier_config_ir" in msg for msg in ev_fail.failures)

    missing = {
        c: CrateCounts(950, 1000, 10, 10)
        for c in COMBINED_CRATE_FLOORS
        if c != "hier_config_server"
    }
    ev_comb = evaluate_coverage(missing, mode="combined")
    assert not ev_comb.passed
    assert ev_comb.aggregate_floor == COMBINED_AGGREGATE_FLOOR
    assert {"hier_config_server", "hier_config_viz"} <= set(COMBINED_CRATE_FLOORS)
    assert any("hier_config_server" in msg for msg in ev_comb.failures)

    beh_path = tmp_path / "beh.json"
    beh_path.write_text(beh_payload, encoding="utf-8")
    assert main(["--mode", "behavioral", "--input", str(beh_path)]) == 0

    report_path = tmp_path / "cov.json"
    report_path.write_text(payload, encoding="utf-8")
    assert main(["--mode", "pure", "--input", str(report_path)]) == 0
    assert (
        main(
            ["--mode", "pure", "--input", str(report_path), "--aggregate-floor", "99.0"]
        )
        == 1
    )
