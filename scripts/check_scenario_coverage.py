#!/usr/bin/env python3
"""Enforce aggregate and per-crate Rust scenario-only line coverage floors.

Reads the JSON output of ``cargo llvm-cov report --json --summary-only`` from
stdin (or ``--input``) and verifies both the aggregate line coverage floor and
every per-crate floor for the requested mode:

- ``behavioral``: Vendor-neutral behavioral JSON scenarios
  (``behavioral_scenarios``) across the 5 core behavioral crates
  (``hier_config_cloud``, ``hier_config_dataplane``, ``hier_config_ir``,
  ``hier_config_questions``, and ``hier_config_topology``).
- ``pure``: ``behavioral_scenarios`` + ``declarative_scenarios`` across the 6
  network-modeling crates (adding ``hier_config_codecs``).
- ``combined``: ``pure`` + ``engine_and_api_invariants`` + service/visualization
  suites across all 10 production Rust crates (adding ``hier_config_core``,
  ``hier_config_simd``, ``hier_config_server``, and ``hier_config_viz``).
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Literal, cast

Mode = Literal["behavioral", "pure", "combined"]

# Floors ratcheted ~0.6-0.8% below measured baselines for deterministic CI.
BEHAVIORAL_AGGREGATE_FLOOR: float = 90.5
BEHAVIORAL_CRATE_FLOORS: dict[str, float] = {
    "hier_config_cloud": 92.8,
    "hier_config_dataplane": 90.5,
    "hier_config_ir": 90.5,
    "hier_config_questions": 90.5,
    "hier_config_topology": 88.6,
}

PURE_AGGREGATE_FLOOR: float = 91.5
PURE_CRATE_FLOORS: dict[str, float] = {
    "hier_config_cloud": 93.6,
    "hier_config_codecs": 91.0,
    "hier_config_dataplane": 90.0,
    "hier_config_ir": 90.0,
    "hier_config_questions": 91.0,
    "hier_config_topology": 90.0,
}

COMBINED_AGGREGATE_FLOOR: float = 90.0
COMBINED_CRATE_FLOORS: dict[str, float] = {
    "hier_config_cloud": 93.6,
    "hier_config_codecs": 91.2,
    "hier_config_core": 91.5,
    "hier_config_dataplane": 90.0,
    "hier_config_ir": 88.4,
    "hier_config_questions": 90.8,
    "hier_config_server": 67.0,
    "hier_config_simd": 77.6,
    "hier_config_topology": 91.8,
    "hier_config_viz": 81.6,
}

_MODE_FLOORS: dict[Mode, tuple[float, dict[str, float]]] = {
    "behavioral": (BEHAVIORAL_AGGREGATE_FLOOR, BEHAVIORAL_CRATE_FLOORS),
    "pure": (PURE_AGGREGATE_FLOOR, PURE_CRATE_FLOORS),
    "combined": (COMBINED_AGGREGATE_FLOOR, COMBINED_CRATE_FLOORS),
}


@dataclass(frozen=True)
class CrateCounts:
    """Covered and total executable line/function counts for one crate."""

    lines_covered: int
    lines_total: int
    funcs_covered: int
    funcs_total: int

    @property
    def line_pct(self) -> float:
        """Line coverage percentage (0.0 when no executable lines exist)."""
        if self.lines_total == 0:
            return 0.0
        return 100.0 * self.lines_covered / self.lines_total

    @property
    def func_pct(self) -> float:
        """Function coverage percentage (0.0 when no functions exist)."""
        if self.funcs_total == 0:
            return 0.0
        return 100.0 * self.funcs_covered / self.funcs_total


@dataclass(frozen=True)
class CoverageEvaluation:
    """Evaluated per-crate and aggregate coverage against configured floors."""

    mode: Mode
    aggregate_floor: float
    crate_floors: dict[str, float]
    by_crate: dict[str, CrateCounts]
    total: CrateCounts
    failures: tuple[str, ...]

    @property
    def passed(self) -> bool:
        """Whether aggregate and every per-crate floor passed."""
        return not self.failures


def _extract_crate_name(filename: str) -> str | None:
    normalized = filename.replace("\\", "/")
    marker = "crates/"
    idx = normalized.find(marker)
    if idx < 0:
        return None
    rest = normalized[idx + len(marker) :]
    parts = rest.split("/", 1)
    return parts[0] if parts and parts[0] else None


def _as_dict(value: object, context: str) -> dict[str, object]:
    if not isinstance(value, dict):
        msg = f"Expected JSON object for {context}"
        raise TypeError(msg)
    typed = cast("dict[object, object]", value)
    return {str(k): v for k, v in typed.items()}


def _as_list(value: object, context: str) -> list[object]:
    if not isinstance(value, list):
        msg = f"Expected JSON list for {context}"
        raise TypeError(msg)
    return cast("list[object]", value)


def _as_int(value: object, context: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        msg = f"Expected integer for {context}"
        raise TypeError(msg)
    return value


def parse_llvm_cov_json(payload: str) -> dict[str, CrateCounts]:
    """Aggregate per-crate line and function counts from ``llvm-cov --json``."""
    raw: object = json.loads(payload)
    root = _as_dict(raw, "root")
    data_list = _as_list(root.get("data"), "data")
    if not data_list:
        msg = "Expected non-empty 'data' list in llvm-cov JSON report"
        raise ValueError(msg)
    first_entry = _as_dict(data_list[0], "data[0]")
    files = _as_list(first_entry.get("files"), "files")

    accum: dict[str, list[int]] = defaultdict(lambda: [0, 0, 0, 0])
    for item in files:
        file_obj = _as_dict(item, "files[]")
        filename = file_obj.get("filename")
        if not isinstance(filename, str):
            continue
        crate = _extract_crate_name(filename)
        if crate is None:
            continue
        summary = _as_dict(file_obj.get("summary"), f"summary({filename})")
        lines = _as_dict(summary.get("lines"), f"lines({filename})")
        funcs = _as_dict(summary.get("functions"), f"functions({filename})")
        bucket = accum[crate]
        bucket[0] += _as_int(lines.get("covered"), f"lines.covered({filename})")
        bucket[1] += _as_int(lines.get("count"), f"lines.count({filename})")
        bucket[2] += _as_int(funcs.get("covered"), f"functions.covered({filename})")
        bucket[3] += _as_int(funcs.get("count"), f"functions.count({filename})")

    return {
        crate: CrateCounts(
            lines_covered=counts[0],
            lines_total=counts[1],
            funcs_covered=counts[2],
            funcs_total=counts[3],
        )
        for crate, counts in sorted(accum.items())
    }


def evaluate_coverage(
    by_crate: dict[str, CrateCounts],
    *,
    mode: Mode,
    aggregate_floor_override: float | None = None,
) -> CoverageEvaluation:
    """Compare measured per-crate and aggregate line coverage against floors."""
    default_agg, mode_crates = _MODE_FLOORS[mode]
    aggregate_floor = (
        default_agg if aggregate_floor_override is None else aggregate_floor_override
    )
    crate_floors = dict(mode_crates)

    total = CrateCounts(
        lines_covered=sum(c.lines_covered for c in by_crate.values()),
        lines_total=sum(c.lines_total for c in by_crate.values()),
        funcs_covered=sum(c.funcs_covered for c in by_crate.values()),
        funcs_total=sum(c.funcs_total for c in by_crate.values()),
    )

    failures: list[str] = []
    if total.lines_total == 0:
        failures.append("No executable lines found in llvm-cov report.")
    elif total.line_pct < aggregate_floor:
        failures.append(
            f"Aggregate ({mode}) line coverage {total.line_pct:.2f}% "
            f"is below floor {aggregate_floor:.2f}%."
        )

    for crate, floor in sorted(crate_floors.items()):
        counts = by_crate.get(crate)
        if counts is None or counts.lines_total == 0:
            failures.append(
                f"Expected crate '{crate}' missing from llvm-cov report "
                f"(floor {floor:.2f}%)."
            )
            continue
        if counts.line_pct < floor:
            failures.append(
                f"Crate '{crate}' line coverage {counts.line_pct:.2f}% "
                f"is below floor {floor:.2f}%."
            )

    return CoverageEvaluation(
        mode=mode,
        aggregate_floor=aggregate_floor,
        crate_floors=crate_floors,
        by_crate=by_crate,
        total=total,
        failures=tuple(failures),
    )


def format_report(evaluation: CoverageEvaluation) -> str:
    """Format a concise per-crate and aggregate coverage table."""
    lines = [
        f"Scenario coverage report ({evaluation.mode}):",
        (
            f"{'Crate':<26} {'Lines':>16} {'Line%':>8} "
            f"{'Floor':>8} {'Func%':>8} {'Status':>8}"
        ),
        "-" * 78,
    ]
    all_crates = sorted(set(evaluation.by_crate) | set(evaluation.crate_floors))
    for crate in all_crates:
        counts = evaluation.by_crate.get(crate)
        floor = evaluation.crate_floors.get(crate)
        if counts is None:
            floor_str = f"{floor:7.2f}%" if floor is not None else "       -"
            lines.append(
                f"{crate:<26} {'0/0':>16} {'0.00%':>8} "
                f"{floor_str} {'0.00%':>8} {'MISSING':>8}"
            )
            continue
        ratio = f"{counts.lines_covered}/{counts.lines_total}"
        if floor is None:
            floor_str = "       -"
            status = "INFO"
        else:
            floor_str = f"{floor:7.2f}%"
            status = "PASS" if counts.line_pct >= floor else "FAIL"
        lines.append(
            f"{crate:<26} {ratio:>16} {counts.line_pct:7.2f}% "
            f"{floor_str} {counts.func_pct:7.2f}% {status:>8}"
        )

    total = evaluation.total
    total_ratio = f"{total.lines_covered}/{total.lines_total}"
    agg_status = (
        "PASS"
        if total.lines_total > 0 and total.line_pct >= evaluation.aggregate_floor
        else "FAIL"
    )
    total_line = (
        f"{'TOTAL':<26} {total_ratio:>16} {total.line_pct:7.2f}% "
        f"{evaluation.aggregate_floor:7.2f}% {total.func_pct:7.2f}% {agg_status:>8}"
    )
    lines.extend(("-" * 78, total_line, ""))
    return "\n".join(lines)


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Enforce aggregate and per-crate Rust scenario coverage floors."
    )
    parser.add_argument(
        "--mode",
        choices=("behavioral", "pure", "combined"),
        required=True,
        help=(
            "Coverage mode: 'behavioral' (5 core crates), 'pure' (6 modeling crates), "
            "or 'combined' (all 10 production crates)."
        ),
    )
    parser.add_argument(
        "--aggregate-floor",
        type=float,
        default=None,
        help="Optional override for the aggregate line coverage floor.",
    )
    parser.add_argument(
        "--input",
        type=Path,
        default=None,
        help="Optional path to llvm-cov JSON file (defaults to stdin).",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for scenario coverage floor enforcement."""
    args = _parse_args(argv)
    payload = (
        args.input.read_text(encoding="utf-8")
        if args.input is not None
        else sys.stdin.read()
    )
    if not payload.strip():
        sys.stderr.write("Error: empty llvm-cov JSON input.\n")
        return 1

    by_crate = parse_llvm_cov_json(payload)
    evaluation = evaluate_coverage(
        by_crate,
        mode=args.mode,
        aggregate_floor_override=args.aggregate_floor,
    )
    sys.stdout.write(format_report(evaluation))
    if not evaluation.passed:
        for failure in evaluation.failures:
            sys.stderr.write(f"FAIL: {failure}\n")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
