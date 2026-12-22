#!/usr/bin/env python3
"""Enforce maximum source-file and per-crate ``src/`` line counts.

Scans all ``.rs``, ``.py``, ``.ts``, and ``.tsx`` files under ``crates/``,
``hier_config/``, ``tests/``, and ``scripts/`` while skipping build, cache,
dependency, and generated directories. Also sums ``crates/*/src/**/*.rs`` per
crate against ``--max-crate-lines``. Exits with code 1 and prints every
offending ``(line_count, path)`` sorted descending if any file or crate exceeds
its ceiling.
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Sequence

DEFAULT_MAX_LINES = 4500
DEFAULT_MAX_CRATE_LINES = 35000

SCAN_ROOTS: tuple[str, ...] = (
    "crates",
    "hier_config",
    "tests",
    "scripts",
)

SCAN_EXTENSIONS: frozenset[str] = frozenset({".rs", ".py", ".ts", ".tsx"})

SKIP_DIR_NAMES: frozenset[str] = frozenset(
    {
        "target",
        "node_modules",
        ".venv",
        "__pycache__",
    },
)

SKIP_SUBPATHS: tuple[str, ...] = (
    "assets/dist",
    "web/src/generated",
)


def _is_skipped_dir(rel_posix: str, dirname: str) -> bool:
    if dirname in SKIP_DIR_NAMES:
        return True
    candidate = f"{rel_posix}/{dirname}" if rel_posix else dirname
    return any(
        candidate == subpath or candidate.endswith(f"/{subpath}")
        for subpath in SKIP_SUBPATHS
    )


def count_lines(path: Path) -> int:
    """Count lines in ``path`` without decoding file contents."""
    with path.open("rb") as handle:
        return sum(1 for _ in handle)


def find_oversized_files(
    repo_root: Path,
    *,
    max_lines: int = DEFAULT_MAX_LINES,
) -> list[tuple[int, str]]:
    """Return ``(line_count, rel_posix_path)`` for every file exceeding ``max_lines``."""
    offenders: list[tuple[int, str]] = []
    for root_name in SCAN_ROOTS:
        scan_root = repo_root / root_name
        if not scan_root.is_dir():
            continue
        for dirpath, dirnames, filenames in os.walk(scan_root):
            current_dir = Path(dirpath)
            rel_dir = current_dir.relative_to(repo_root).as_posix()
            dirnames[:] = sorted(d for d in dirnames if not _is_skipped_dir(rel_dir, d))
            for filename in sorted(filenames):
                file_path = current_dir / filename
                if file_path.suffix not in SCAN_EXTENSIONS:
                    continue
                line_count = count_lines(file_path)
                if line_count > max_lines:
                    rel_path = file_path.relative_to(repo_root).as_posix()
                    offenders.append((line_count, rel_path))
    offenders.sort(key=lambda item: (-item[0], item[1]))
    return offenders


def find_oversized_crates(
    repo_root: Path,
    *,
    max_crate_lines: int = DEFAULT_MAX_CRATE_LINES,
) -> list[tuple[int, str]]:
    """Return ``(total_lines, 'crates/<name>/src')`` for crates exceeding ``max_crate_lines``."""
    crates_dir = repo_root / "crates"
    if not crates_dir.is_dir():
        return []
    offenders: list[tuple[int, str]] = []
    for crate_dir in sorted(crates_dir.iterdir()):
        src_dir = crate_dir / "src"
        if not crate_dir.is_dir() or not src_dir.is_dir():
            continue
        total_lines = 0
        for dirpath, dirnames, filenames in os.walk(src_dir):
            current_dir = Path(dirpath)
            rel_dir = current_dir.relative_to(repo_root).as_posix()
            dirnames[:] = sorted(d for d in dirnames if not _is_skipped_dir(rel_dir, d))
            for filename in sorted(filenames):
                file_path = current_dir / filename
                if file_path.suffix == ".rs":
                    total_lines += count_lines(file_path)
        if total_lines > max_crate_lines:
            rel_src = src_dir.relative_to(repo_root).as_posix()
            offenders.append((total_lines, rel_src))
    offenders.sort(key=lambda item: (-item[0], item[1]))
    return offenders


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Fail if any scanned source file or crate src/ tree exceeds its line ceiling."
        ),
    )
    parser.add_argument(
        "--max-lines",
        type=int,
        default=DEFAULT_MAX_LINES,
        help=f"Maximum allowed lines per file (default: {DEFAULT_MAX_LINES}).",
    )
    parser.add_argument(
        "--max-crate-lines",
        type=int,
        default=DEFAULT_MAX_CRATE_LINES,
        help=(
            "Maximum allowed total lines across crates/*/src/**/*.rs per crate "
            f"(default: {DEFAULT_MAX_CRATE_LINES})."
        ),
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=None,
        help="Repository root to scan (defaults to the repo containing this script).",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint for the max-file-lines and max-crate-lines lint gate."""
    args = _build_parser().parse_args(argv)
    repo_root = (
        args.root.resolve()
        if args.root is not None
        else Path(__file__).resolve().parents[1]
    )
    max_lines: int = args.max_lines
    max_crate_lines: int = args.max_crate_lines
    file_offenders = find_oversized_files(repo_root, max_lines=max_lines)
    crate_offenders = find_oversized_crates(
        repo_root,
        max_crate_lines=max_crate_lines,
    )
    if file_offenders:
        sys.stderr.write(
            f"Found {len(file_offenders)} file(s) exceeding {max_lines} lines:\n",
        )
        for line_count, rel_path in file_offenders:
            sys.stderr.write(f"({line_count}, {rel_path!r})\n")
    if crate_offenders:
        sys.stderr.write(
            f"Found {len(crate_offenders)} crate src/ tree(s) exceeding "
            f"{max_crate_lines} lines:\n",
        )
        for line_count, rel_src in crate_offenders:
            sys.stderr.write(f"({line_count}, {rel_src!r})\n")
    return 1 if (file_offenders or crate_offenders) else 0


if __name__ == "__main__":
    raise SystemExit(main())
