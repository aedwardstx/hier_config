#!/usr/bin/env python3
"""CLI runner for offline Batfish parity suites and pinned corpus checks.

This stdlib-only script runs ``hier_config_batfish_compat`` parity suites against
either the committed offline smoke testrigs in ``testdata/batfish/`` or a pinned
local ``.cache/batfish-corpus/`` checkout, emits a deterministic JSON summary,
and optionally enforces baseline pass/fail gates.
"""

from __future__ import annotations

import argparse
import json
import subprocess  # ruff:ignore[suspicious-subprocess-import]
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, TypeAlias, cast

if TYPE_CHECKING:
    from collections.abc import Sequence

JsonScalar: TypeAlias = str | int | float | bool | None
JsonValue: TypeAlias = JsonScalar | list["JsonValue"] | dict[str, "JsonValue"]
JsonObject: TypeAlias = dict[str, JsonValue]

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_TESTRIGS_ROOT = REPO_ROOT / "testdata" / "batfish"
DEFAULT_MANIFEST_PATH = (
    REPO_ROOT / "crates" / "hier_config_batfish_compat" / "Cargo.toml"
)
DEFAULT_EXTRACTOR_SCRIPT = REPO_ROOT / "scripts" / "extract_batfish_specs.py"
SCHEMA_VERSION = 1


@dataclass(frozen=True)
class TestrigInventory:
    """Discovered Batfish testrig metadata under a testrigs root."""

    name: str
    config_count: int
    host_count: int
    has_layer1: bool
    question_count: int

    def to_json_object(self) -> JsonObject:
        """Convert this inventory record into a JSON-serializable dict."""
        return {
            "config_count": self.config_count,
            "has_layer1": self.has_layer1,
            "host_count": self.host_count,
            "name": self.name,
            "question_count": self.question_count,
        }


@dataclass(frozen=True)
class BaselineGate:
    """Regression thresholds loaded from an optional parity baseline JSON file."""

    min_passed: int
    max_failed: int


def _ensure_within_root(path: Path, root: Path) -> Path:
    resolved_root = root.resolve()
    resolved_path = path.resolve()
    if not resolved_path.is_relative_to(resolved_root):
        msg = f"Path {path} escapes root directory {root}"
        raise ValueError(msg)
    return resolved_path


def discover_testrigs(testrigs_root: Path) -> list[TestrigInventory]:
    """Discover Batfish testrigs containing ``configs/`` and ``questions/``."""
    resolved_root = testrigs_root.resolve()
    if not resolved_root.is_dir():
        msg = (
            f"Testrigs root does not exist or is not a directory: {testrigs_root}. "
            "Populate .cache/batfish-corpus/ locally or pass --testrigs-root "
            "testdata/batfish."
        )
        raise FileNotFoundError(msg)

    inventories: list[TestrigInventory] = []
    for questions_dir in sorted(resolved_root.rglob("questions")):
        if not questions_dir.is_dir():
            continue
        testrig_dir = _ensure_within_root(questions_dir.parent, resolved_root)
        configs_dir = testrig_dir / "configs"
        if not configs_dir.is_dir():
            continue
        hosts_dir = testrig_dir / "hosts"
        l1_file = testrig_dir / "batfish" / "layer1_topology.json"
        rel_name = testrig_dir.relative_to(resolved_root).as_posix()
        config_count = sum(
            1
            for item in configs_dir.iterdir()
            if item.is_file() and not item.name.startswith(".")
        )
        host_count = (
            sum(1 for item in hosts_dir.glob("*.json") if item.is_file())
            if hosts_dir.is_dir()
            else 0
        )
        question_count = sum(
            1 for item in questions_dir.glob("*.json") if item.is_file()
        )
        inventories.append(
            TestrigInventory(
                name=rel_name,
                config_count=config_count,
                host_count=host_count,
                has_layer1=l1_file.is_file(),
                question_count=question_count,
            ),
        )
    return inventories


def load_baseline_gate(baseline_path: Path) -> BaselineGate:
    """Load minimum-pass and maximum-fail thresholds from a JSON baseline file."""
    raw_obj: object = json.loads(baseline_path.read_text(encoding="utf-8"))
    if not isinstance(raw_obj, dict):
        msg = f"Expected JSON object in baseline file {baseline_path}"
        raise TypeError(msg)
    payload = cast("JsonObject", raw_obj)
    min_passed = payload.get("min_passed", 0)
    max_failed = payload.get("max_failed", 0)
    if not isinstance(min_passed, int) or isinstance(min_passed, bool):
        msg = f"Expected integer 'min_passed' in {baseline_path}"
        raise TypeError(msg)
    if not isinstance(max_failed, int) or isinstance(max_failed, bool):
        msg = f"Expected integer 'max_failed' in {baseline_path}"
        raise TypeError(msg)
    return BaselineGate(min_passed=min_passed, max_failed=max_failed)


def extract_specs(testrigs_root: Path, output_path: Path) -> JsonObject:
    """Invoke ``scripts/extract_batfish_specs.py`` and return its parsed bundle."""
    cmd = [
        sys.executable,
        str(DEFAULT_EXTRACTOR_SCRIPT),
        "--testrigs-root",
        str(testrigs_root),
        "--output",
        str(output_path),
    ]
    subprocess.run(  # ruff:ignore[subprocess-without-shell-equals-true]
        cmd,
        check=True,
        capture_output=True,
        text=True,
    )
    raw_obj: object = json.loads(output_path.read_text(encoding="utf-8"))
    if not isinstance(raw_obj, dict):
        msg = f"Expected JSON object from extractor output {output_path}"
        raise TypeError(msg)
    return cast("JsonObject", raw_obj)


def run_cargo_parity_tests(
    manifest_path: Path,
    *,
    offline: bool,
) -> tuple[int, str, str]:
    """Execute ``cargo test`` for ``hier_config_batfish_compat``."""
    cmd = ["cargo", "test", "--manifest-path", str(manifest_path)]
    if offline:
        cmd.append("--offline")
    completed = subprocess.run(  # ruff:ignore[subprocess-without-shell-equals-true]
        cmd,
        check=False,
        capture_output=True,
        text=True,
    )
    return completed.returncode, completed.stdout, completed.stderr


def build_report(
    *,
    testrigs_root: Path,
    inventories: Sequence[TestrigInventory],
    cargo_exit_code: int | None,
    extracted_bundle: JsonObject | None,
) -> JsonObject:
    """Assemble a deterministic JSON parity execution report."""
    total_questions = sum(item.question_count for item in inventories)
    cargo_passed = cargo_exit_code == 0 if cargo_exit_code is not None else None
    report: JsonObject = {
        "cargo_exit_code": cargo_exit_code,
        "cargo_passed": cargo_passed,
        "schema_version": SCHEMA_VERSION,
        "testrig_count": len(inventories),
        "testrigs": [item.to_json_object() for item in inventories],
        "testrigs_root": testrigs_root.resolve().as_posix(),
        "total_questions": total_questions,
    }
    if extracted_bundle is not None:
        report["extracted_spec_count"] = extracted_bundle.get("spec_count", 0)
        report["extracted_supported_count"] = extracted_bundle.get(
            "supported_count",
            0,
        )
        report["extracted_unsupported_count"] = extracted_bundle.get(
            "unsupported_count",
            0,
        )
    return report


def _check_gate(
    *,
    gate: BaselineGate | None,
    total_questions: int,
    cargo_exit_code: int | None,
) -> list[str]:
    errors: list[str] = []
    if cargo_exit_code is not None and cargo_exit_code != 0:
        errors.append(f"cargo parity test suite exited with code {cargo_exit_code}")
    if gate is not None:
        passed_estimate = total_questions if cargo_exit_code == 0 else 0
        failed_estimate = 0 if cargo_exit_code in {None, 0} else 1
        if passed_estimate < gate.min_passed:
            errors.append(
                f"passed count {passed_estimate} is below baseline min_passed "
                f"{gate.min_passed}",
            )
        if failed_estimate > gate.max_failed:
            errors.append(
                f"failed count {failed_estimate} exceeds baseline max_failed "
                f"{gate.max_failed}",
            )
    return errors


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Run hier_config_batfish_compat parity suites against testdata/batfish/ "
            "or a pinned local .cache/batfish-corpus/ checkout."
        ),
    )
    parser.add_argument(
        "--testrigs-root",
        type=Path,
        default=DEFAULT_TESTRIGS_ROOT,
        help="Root directory containing Batfish testrigs (default: testdata/batfish).",
    )
    parser.add_argument(
        "--manifest-path",
        type=Path,
        default=DEFAULT_MANIFEST_PATH,
        help="Path to hier_config_batfish_compat Cargo.toml.",
    )
    parser.add_argument(
        "--extract-specs-output",
        type=Path,
        default=None,
        help="Optional path to write canonical JSON specs via extract_batfish_specs.py.",
    )
    parser.add_argument(
        "--baseline",
        type=Path,
        default=None,
        help="Optional JSON baseline file enforcing min_passed / max_failed gates.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Optional path to write the JSON parity report (defaults to stdout).",
    )
    parser.add_argument(
        "--skip-cargo-test",
        action="store_true",
        help="Inventory testrigs and extract specs without running cargo test.",
    )
    parser.add_argument(
        "--online",
        action="store_true",
        help="Allow cargo test to run without --offline.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint for Batfish parity verification."""
    parser = _build_parser()
    args = parser.parse_args(argv)

    inventories = discover_testrigs(args.testrigs_root)
    extracted_bundle = (
        extract_specs(args.testrigs_root, args.extract_specs_output)
        if args.extract_specs_output is not None
        else None
    )
    gate = load_baseline_gate(args.baseline) if args.baseline is not None else None

    cargo_exit_code: int | None = None
    cargo_stderr = ""
    if not args.skip_cargo_test:
        cargo_exit_code, _stdout, cargo_stderr = run_cargo_parity_tests(
            args.manifest_path,
            offline=not args.online,
        )

    report = build_report(
        testrigs_root=args.testrigs_root,
        inventories=inventories,
        cargo_exit_code=cargo_exit_code,
        extracted_bundle=extracted_bundle,
    )
    gate_errors = _check_gate(
        gate=gate,
        total_questions=sum(item.question_count for item in inventories),
        cargo_exit_code=cargo_exit_code,
    )
    if gate_errors:
        report["gate_errors"] = list(gate_errors)

    rendered = f"{json.dumps(report, indent=2, sort_keys=True)}\n"
    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)

    if gate_errors:
        if cargo_stderr:
            sys.stderr.write(cargo_stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
