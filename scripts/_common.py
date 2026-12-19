"""Shared JSON, path-safety, and process helpers for repository scripts."""

from __future__ import annotations

import json
import re
import sys
from typing import TYPE_CHECKING, TypeAlias, cast

if TYPE_CHECKING:
    from pathlib import Path

JsonScalar: TypeAlias = bool | int | float | str | None
JsonValue: TypeAlias = JsonScalar | list["JsonValue"] | dict[str, "JsonValue"]
JsonObject: TypeAlias = dict[str, JsonValue]

_TIME_L_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"^\s*(\d+)\s+maximum resident set size\s*$", re.MULTILINE),
    re.compile(r"^\s*(\d+)\s+peak memory footprint\s*$", re.MULTILINE),
    re.compile(r"^\s*(\d+)\s+instructions retired\s*$", re.MULTILINE),
)


def ensure_within_root(path: Path, root: Path) -> Path:
    """Resolve ``path`` and verify it stays inside ``root``."""
    resolved_root = root.resolve()
    resolved_path = path.resolve()
    if not resolved_path.is_relative_to(resolved_root):
        msg = f"Path {path} escapes root directory {root}"
        raise ValueError(msg)
    return resolved_path


def load_json_object(path: Path, label: str = "") -> JsonObject:
    """Load a UTF-8 JSON file and verify its root is an object."""
    raw: object = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        prefix = f"{label} " if label else ""
        msg = f"Expected JSON object in {prefix}{path}"
        raise TypeError(msg)
    return cast("JsonObject", raw)


def emit_json(
    payload: object, output: Path | None = None, *, sort_keys: bool = True
) -> None:
    """Serialize ``payload`` as pretty JSON to ``output`` or stdout."""
    rendered = f"{json.dumps(payload, indent=2, sort_keys=sort_keys)}\n"
    if output is not None:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)


def parse_time_l_metrics(stderr_text: str) -> tuple[int, int, int]:
    """Extract ``(max_rss_bytes, peak_footprint_bytes, instructions_retired)``."""
    vals = [
        int(m.group(1)) if (m := pat.search(stderr_text)) else 0
        for pat in _TIME_L_PATTERNS
    ]
    return vals[0], vals[1], vals[2]
