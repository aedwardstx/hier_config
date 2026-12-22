#!/usr/bin/env python3
"""CLI runner for offline Batfish parity suites and pinned corpus checks."""

from __future__ import annotations

import argparse
import subprocess  # ruff:ignore[suspicious-subprocess-import]
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import TYPE_CHECKING

from scripts._common import JsonObject, emit_json, ensure_within_root, load_json_object

if TYPE_CHECKING:
    from collections.abc import Sequence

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
        return dict(asdict(self))


@dataclass(frozen=True)
class BaselineGate:
    """Regression thresholds loaded from an optional parity baseline JSON file."""

    min_passed: int
    max_failed: int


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
        testrig_dir = ensure_within_root(questions_dir.parent, resolved_root)
        configs_dir = testrig_dir / "configs"
        if not configs_dir.is_dir():
            continue
        hosts_dir = testrig_dir / "hosts"
        inventories.append(
            TestrigInventory(
                name=testrig_dir.relative_to(resolved_root).as_posix(),
                config_count=sum(
                    1
                    for item in configs_dir.iterdir()
                    if item.is_file() and not item.name.startswith(".")
                ),
                host_count=sum(1 for item in hosts_dir.glob("*.json") if item.is_file())
                if hosts_dir.is_dir()
                else 0,
                has_layer1=(testrig_dir / "batfish" / "layer1_topology.json").is_file(),
                question_count=sum(
                    1 for item in questions_dir.glob("*.json") if item.is_file()
                ),
            ),
        )
    return inventories


def load_baseline_gate(baseline_path: Path) -> BaselineGate:
    """Load minimum-pass and maximum-fail thresholds from a JSON baseline file."""
    payload = load_json_object(baseline_path, "baseline file")
    vals: list[int] = []
    for key in ("min_passed", "max_failed"):
        val = payload.get(key, 0)
        if not isinstance(val, int) or isinstance(val, bool):
            msg = f"Expected integer {key!r} in {baseline_path}"
            raise TypeError(msg)
        vals.append(val)
    return BaselineGate(min_passed=vals[0], max_failed=vals[1])


def extract_specs(testrigs_root: Path, output_path: Path) -> JsonObject:
    """Invoke ``scripts/extract_batfish_specs.py`` and return its parsed bundle."""
    subprocess.run(  # ruff:ignore[subprocess-without-shell-equals-true]
        [
            sys.executable,
            str(DEFAULT_EXTRACTOR_SCRIPT),
            "--testrigs-root",
            str(testrigs_root),
            "--output",
            str(output_path),
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    return load_json_object(output_path, "extractor output")


def run_cargo_parity_tests(
    manifest_path: Path,
    *,
    offline: bool,
) -> tuple[int, str, str]:
    """Execute ``cargo test`` for ``hier_config_batfish_compat``."""
    cmd = [
        "cargo",
        "test",
        "--manifest-path",
        str(manifest_path),
        *(["--offline"] if offline else []),
    ]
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
    report: JsonObject = {
        "cargo_exit_code": cargo_exit_code,
        "cargo_passed": cargo_exit_code == 0 if cargo_exit_code is not None else None,
        "schema_version": SCHEMA_VERSION,
        "testrig_count": len(inventories),
        "testrigs": [item.to_json_object() for item in inventories],
        "testrigs_root": testrigs_root.resolve().as_posix(),
        "total_questions": sum(item.question_count for item in inventories),
    }
    if extracted_bundle is not None:
        for src, dst in (
            ("spec_count", "extracted_spec_count"),
            ("supported_count", "extracted_supported_count"),
            ("unsupported_count", "extracted_unsupported_count"),
        ):
            report[dst] = extracted_bundle.get(src, 0)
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
    args = _build_parser().parse_args(argv)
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

    emit_json(report, args.output)
    if gate_errors:
        if cargo_stderr:
            sys.stderr.write(cargo_stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
