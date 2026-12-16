#!/usr/bin/env python3
"""Static decision-hygiene guardrail for Tier A Rust crates.

Enforces Phase 2 MC/DC decision-hygiene rules so oversized compound boolean
predicates and logically coupled redundant conditions cannot silently reappear:

1. Cap compound boolean predicates (`if`, `else if`, `return`, `let`) at at
   most 5 atomic boolean conditions (`<= 4` `&&`/`||` operators) per statement.
2. Forbid coupled redundant `!<x>.is_empty() && <x>.iter().any(...)` or
   `!<x>.is_empty() && <x>.contains(...)` checks where `(False, True)` is
   logically impossible.
"""

from __future__ import annotations

import re
import sys
from dataclasses import dataclass
from pathlib import Path

MAX_ATOMIC_CONDITIONS = 5

TIER_A_SRC_DIRS: tuple[str, ...] = (
    "crates/hier_config_dataplane/src",
    "crates/hier_config_questions/src",
    "crates/hier_config_topology/src",
)

_COUPLED_RE = re.compile(
    r"!\s*([\w.]+)\.is_empty\(\)\s*&&\s*\1\.(?:iter\(\)\.any|contains)\(",
)
_STRING_LIT_RE = re.compile(r'"(?:\\.|[^"\\])*"')
_BOOL_OP_RE = re.compile(r"&&|\|\|")
_STATEMENT_PREFIXES: tuple[str, ...] = (
    "if ",
    "else if ",
    "} else if ",
    "return ",
    "let ",
)
_IF_LET_PREFIXES: tuple[str, ...] = (
    "if let ",
    "else if let ",
    "} else if let ",
)


@dataclass(frozen=True)
class HygieneViolation:
    """Single decision-hygiene violation in a Rust source file."""

    path: str
    line: int
    rule: str
    detail: str

    def format(self) -> str:
        """Render a concise one-line diagnostic."""
        return f"{self.path}:{self.line}: [{self.rule}] {self.detail}"


def _strip_test_module(lines: list[str]) -> list[str]:
    for idx, line in enumerate(lines):
        if line.strip() == "#[cfg(test)]":
            return lines[:idx]
    return lines


def _strip_line_comment(line: str) -> str:
    in_str = False
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_str:
            escaped = True
            continue
        if ch == '"':
            in_str = not in_str
            continue
        if not in_str and ch == "/" and idx + 1 < len(line) and line[idx + 1] == "/":
            return line[:idx]
    return line


def check_source(path: str, source: str) -> list[HygieneViolation]:
    """Check one Rust source string for decision-hygiene violations."""
    violations: list[HygieneViolation] = []
    src_lines = _strip_test_module(source.splitlines())
    src_text = "\n".join(src_lines)

    for match in _COUPLED_RE.finditer(src_text):
        line_no = src_text[: match.start()].count("\n") + 1
        violations.append(
            HygieneViolation(
                path=path,
                line=line_no,
                rule="coupled-condition",
                detail=(
                    f"redundant `!{match.group(1)}.is_empty() &&` before "
                    f"`{match.group(1)}.iter().any/contains(...)`"
                ),
            ),
        )

    idx = 0
    while idx < len(src_lines):
        stripped = _strip_line_comment(src_lines[idx]).strip()
        if stripped.startswith(_STATEMENT_PREFIXES) and not stripped.startswith(
            _IF_LET_PREFIXES,
        ):
            buf = [stripped]
            end_idx = idx + 1
            while (
                end_idx < len(src_lines)
                and not buf[-1].endswith(("{", ";"))
                and end_idx - idx < 25
            ):
                buf.append(_strip_line_comment(src_lines[end_idx]).strip())
                end_idx += 1
            joined = " ".join(buf)
            cleaned = _STRING_LIT_RE.sub('""', joined)
            op_count = len(_BOOL_OP_RE.findall(cleaned))
            cond_count = op_count + 1
            if cond_count > MAX_ATOMIC_CONDITIONS:
                violations.append(
                    HygieneViolation(
                        path=path,
                        line=idx + 1,
                        rule="max-conditions",
                        detail=(
                            f"compound predicate has {cond_count} atomic conditions "
                            f"(max {MAX_ATOMIC_CONDITIONS}): {cleaned[:90]}"
                        ),
                    ),
                )
            idx = end_idx
        else:
            idx += 1

    return violations


def check_repo(repo_root: Path) -> list[HygieneViolation]:
    """Scan all Tier A Rust source directories under `repo_root`."""
    violations: list[HygieneViolation] = []
    for rel_dir in TIER_A_SRC_DIRS:
        root = repo_root / rel_dir
        if not root.is_dir():
            continue
        for rs_file in sorted(root.rglob("*.rs")):
            rel_path = rs_file.relative_to(repo_root).as_posix()
            violations.extend(
                check_source(rel_path, rs_file.read_text(encoding="utf-8")),
            )
    return violations


def main() -> int:
    """Run decision-hygiene checks across Tier A crates."""
    repo_root = Path(__file__).resolve().parents[1]
    violations = check_repo(repo_root)
    if violations:
        for item in violations:
            sys.stderr.write(f"{item.format()}\n")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
