"""Zero-dependency ANSI-colored terminal presenter & shared helpers for examples."""

from __future__ import annotations

import json
import os
import re
import time
from typing import TYPE_CHECKING, cast

if TYPE_CHECKING:
    from collections.abc import Sequence
    from pathlib import Path

os.environ.setdefault("HIER_CONFIG_SILENCE_EXPERIMENTAL", "1")
_USE_COLOR = "NO_COLOR" not in os.environ
_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")


def _c(code: str, text: str) -> str:
    return f"\x1b[{code}m{text}\x1b[0m" if _USE_COLOR else text


def bold(text: str) -> str:
    return _c("1", text)


def dim(text: str) -> str:
    return _c("2", text)


def cyan(text: str) -> str:
    return _c("96", text)


def blue(text: str) -> str:
    return _c("94", text)


def green(text: str) -> str:
    return _c("92", text)


def yellow(text: str) -> str:
    return _c("93", text)


def red(text: str) -> str:
    return _c("91", text)


def magenta(text: str) -> str:
    return _c("95", text)


def _vis_len(text: str) -> int:
    return len(_ANSI_RE.sub("", text))


def ms_since(start_ns: int) -> float:
    return (time.perf_counter_ns() - start_ns) / 1_000_000.0


def _pill(elapsed_ms: float | None) -> str:
    return "" if elapsed_ms is None else f"  {dim(f'({elapsed_ms:.2f} ms)')}"


def _box_line(border_fn: object, inner: int, text: str, styled: str) -> None:
    fn = cast("object", border_fn)
    pad = " " * max(0, inner - _vis_len(text) - 2)
    bar = fn("│")  # type: ignore[operator]
    print(f"{bar}  {styled}{pad}{bar}")


def banner(title: str, subtitle: str, topology_lines: Sequence[str] = ()) -> None:
    width = max(
        76,
        _vis_len(title) + 6,
        _vis_len(subtitle) + 6,
        *(len(line) + 6 for line in topology_lines),
    )
    inner = width - 2
    print()
    print(cyan(f"╭{'─' * inner}╮"))
    _box_line(cyan, inner, title, bold(cyan(title)))
    _box_line(cyan, inner, subtitle, dim(subtitle))
    if topology_lines:
        print(cyan(f"├{'─' * inner}┤"))
        for line in topology_lines:
            _box_line(cyan, inner, line, blue(line))
    print(cyan(f"╰{'─' * inner}╯"))


def step(num: int, title: str) -> None:
    label = f" {num:02d} · {title} "
    rule_len = max(4, 76 - len(label) - 3)
    print(f"\n{cyan('━━━')}{bold(cyan(label))}{cyan('━' * rule_len)}")


def _status(tag: str, detail: str, ms: float | None) -> None:
    print(f"  {tag} {detail}{_pill(ms)}")


def ok(detail: str, *, ms: float | None = None) -> None:
    _status(bold(green("[PASS]")), detail, ms)


def warn(detail: str, *, ms: float | None = None) -> None:
    _status(bold(yellow("[WARN]")), detail, ms)


def fail(detail: str, *, ms: float | None = None) -> None:
    _status(bold(red("[FAIL]")), detail, ms)


def info(detail: str, *, ms: float | None = None) -> None:
    _status(bold(blue("[INFO]")), detail, ms)


def verdict_line(label: str, verdict: str) -> None:
    badges = {
        "proven": bold(green("[PROVEN]")),
        "conditional": bold(yellow("[CONDITIONAL]")),
    }
    print(f"  {badges.get(verdict.lower(), bold(red('[UNVERIFIABLE]')))} {label}")


def hydration_gauge(hydrated: int, total: int, note: str) -> None:
    bar_width = 16
    filled = round((hydrated / total) * bar_width) if total > 0 else 0
    bar = green("█" * filled) + dim("░" * (bar_width - filled))
    unread = max(0, total - hydrated)
    print(
        f"  {bold(magenta('[LAZY]'))} [{bar}] {bold(f'{hydrated}/{total}')} devices hydrated "
        f"({green(f'{unread} unread on disk')}) — {dim(note)}",
    )


def table(
    headers: Sequence[str],
    rows: Sequence[Sequence[object]],
    *,
    title: str | None = None,
) -> None:
    str_rows = [[str(cell) for cell in row] for row in rows]
    widths = [len(h) for h in headers]
    for row in str_rows:
        for i, cell in enumerate(row):
            widths[i] = max(widths[i], _vis_len(cell))
    if title:
        print(f"  {bold(title)}")
    bar = dim("│")
    for border in ("┌" + "┬".join("─" * (w + 2) for w in widths) + "┐",):
        print(f"  {dim(border)}")
    hdr_cells = [
        f" {bold(cyan(h))}{' ' * (widths[i] - len(h) + 1)}"
        for i, h in enumerate(headers)
    ]
    print(f"  {bar}{bar.join(hdr_cells)}{bar}")
    print(f"  {dim('├' + '┼'.join('─' * (w + 2) for w in widths) + '┤')}")
    if not str_rows:
        empty_w = sum(w + 2 for w in widths) + max(0, len(widths) - 1)
        print(f"  {bar} {dim('(no rows)')}{' ' * max(0, empty_w - 10)}{bar}")
    else:
        for row in str_rows:
            cells = [
                f" {cell}{' ' * max(0, widths[i] - _vis_len(cell) + 1)}"
                for i, cell in enumerate(row)
            ]
            print(f"  {bar}{bar.join(cells)}{bar}")
    print(f"  {dim('└' + '┴'.join('─' * (w + 2) for w in widths) + '┘')}")


def cli_block(title: str, cli_text: str) -> None:
    print(f"  {bold(title)}")
    for line in cli_text.strip().splitlines():
        stripped = line.lstrip()
        styled = (
            red(f"- {line}")
            if stripped.startswith(("no ", "delete "))
            else green(f"+ {line}")
        )
        print(f"    {styled}")


def footer(scenario_name: str, total_ms: float) -> None:
    msg = f"[PASS] {scenario_name} completed cleanly in {total_ms:.2f} ms"
    inner = max(76, len(msg) + 6) - 2
    print()
    print(green(f"╭{'─' * inner}╮"))
    _box_line(green, inner, msg, bold(green(msg)))
    print(green(f"╰{'─' * inner}╯\n"))


def load_layer1(snap: object, scenario_dir: Path) -> None:
    """Load ``layer1_topology.json`` edges into ``snap``."""
    doc = cast(
        "dict[str, list[dict[str, dict[str, str]]]]",
        json.loads((scenario_dir / "layer1_topology.json").read_text(encoding="utf-8")),
    )
    for edge in doc["edges"]:
        n1, n2 = edge["node1"], edge["node2"]
        snap.add_layer1_edge(n1["node"], n1["interface"], n2["node"], n2["interface"])  # type: ignore[attr-defined]


def short_val(val: object, max_len: int = 44) -> str:
    s = "-" if val is None else str(val)
    return s if len(s) <= max_len else f"{s[: max_len - 3]}..."


def semantic_diff_table(
    diff: object,
    headers: Sequence[str],
    *,
    title: str,
    after_style: object = cyan,
    limit: int | None = None,
) -> None:
    entries = diff.entries[:limit] if limit is not None else diff.entries  # type: ignore[attr-defined]
    rows = [
        [
            e.path,
            e.change_kind,
            dim(short_val(e.before)),
            after_style(short_val(e.after)),
        ]  # type: ignore[operator]
        for e in entries
    ]
    table(headers, rows, title=title)
