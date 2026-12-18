"""Zero-dependency ANSI-colored terminal presenter for ``hier_config`` examples.

Renders crisp Unicode box-drawing banners, ASCII topology maps, aligned tables,
lazy hydration gauges, syntax-highlighted CLI remediation blocks, and timing
pills while honoring the ``NO_COLOR`` environment variable.
"""

from __future__ import annotations

import os
import re
import time
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Sequence

os.environ.setdefault("HIER_CONFIG_SILENCE_EXPERIMENTAL", "1")
_USE_COLOR = "NO_COLOR" not in os.environ
_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")


def _c(code: str, text: str) -> str:
    if not _USE_COLOR:
        return text
    return f"\x1b[{code}m{text}\x1b[0m"


def bold(text: str) -> str:
    """Style ``text`` as bold."""
    return _c("1", text)


def dim(text: str) -> str:
    """Style ``text`` as dimmed."""
    return _c("2", text)


def cyan(text: str) -> str:
    """Style ``text`` in bright cyan."""
    return _c("96", text)


def blue(text: str) -> str:
    """Style ``text`` in bright blue."""
    return _c("94", text)


def green(text: str) -> str:
    """Style ``text`` in bright green."""
    return _c("92", text)


def yellow(text: str) -> str:
    """Style ``text`` in bright yellow."""
    return _c("93", text)


def red(text: str) -> str:
    """Style ``text`` in bright red."""
    return _c("91", text)


def magenta(text: str) -> str:
    """Style ``text`` in bright magenta."""
    return _c("95", text)


def _vis_len(text: str) -> int:
    return len(_ANSI_RE.sub("", text))


def ms_since(start_ns: int) -> float:
    """Return elapsed milliseconds since ``start_ns``."""
    return (time.perf_counter_ns() - start_ns) / 1_000_000.0


def _timing_pill(elapsed_ms: float | None) -> str:
    if elapsed_ms is None:
        return ""
    return f"  {dim(f'({elapsed_ms:.2f} ms)')}"


def banner(title: str, subtitle: str, topology_lines: Sequence[str] = ()) -> None:
    """Print a prominent colored scenario banner with optional ASCII topology."""
    width = max(
        76,
        _vis_len(title) + 6,
        _vis_len(subtitle) + 6,
        *(len(line) + 6 for line in topology_lines),
    )
    inner = width - 2
    print()
    print(cyan(f"╭{'─' * inner}╮"))
    pad_t = inner - _vis_len(title) - 2
    print(f"{cyan('│')}  {bold(cyan(title))}{' ' * max(0, pad_t)}{cyan('│')}")
    pad_s = inner - _vis_len(subtitle) - 2
    print(f"{cyan('│')}  {dim(subtitle)}{' ' * max(0, pad_s)}{cyan('│')}")
    if topology_lines:
        print(cyan(f"├{'─' * inner}┤"))
        for line in topology_lines:
            pad_l = inner - len(line) - 2
            print(f"{cyan('│')}  {blue(line)}{' ' * max(0, pad_l)}{cyan('│')}")
    print(cyan(f"╰{'─' * inner}╯"))


def step(num: int, title: str) -> None:
    """Print a numbered narrative step header."""
    label = f" {num:02d} · {title} "
    rule_len = max(4, 76 - len(label) - 3)
    print(f"\n{cyan('━━━')}{bold(cyan(label))}{cyan('━' * rule_len)}")


def ok(detail: str, *, ms: float | None = None) -> None:
    """Print a green ``[PASS]`` line."""
    print(f"  {bold(green('[PASS]'))} {detail}{_timing_pill(ms)}")


def warn(detail: str, *, ms: float | None = None) -> None:
    """Print a yellow ``[WARN]`` line."""
    print(f"  {bold(yellow('[WARN]'))} {detail}{_timing_pill(ms)}")


def fail(detail: str, *, ms: float | None = None) -> None:
    """Print a red ``[FAIL]`` line."""
    print(f"  {bold(red('[FAIL]'))} {detail}{_timing_pill(ms)}")


def info(detail: str, *, ms: float | None = None) -> None:
    """Print a blue ``[INFO]`` line."""
    print(f"  {bold(blue('[INFO]'))} {detail}{_timing_pill(ms)}")


def verdict_line(label: str, verdict: str) -> None:
    """Print a color-coded epistemic verdict badge."""
    lower = verdict.lower()
    if lower == "proven":
        badge = bold(green("[PROVEN]"))
    elif lower == "conditional":
        badge = bold(yellow("[CONDITIONAL]"))
    else:
        badge = bold(red("[UNVERIFIABLE]"))
    print(f"  {badge} {label}")


def hydration_gauge(hydrated: int, total: int, note: str) -> None:
    """Render a visual lazy-hydration bar showing unread devices saved."""
    bar_width = 16
    filled = round((hydrated / total) * bar_width) if total > 0 else 0
    bar = green("█" * filled) + dim("░" * (bar_width - filled))
    unread = max(0, total - hydrated)
    print(
        f"  {bold(magenta('[LAZY]'))} [{bar}] "
        f"{bold(f'{hydrated}/{total}')} devices hydrated "
        f"({green(f'{unread} unread on disk')}) — {dim(note)}",
    )


def table(
    headers: Sequence[str],
    rows: Sequence[Sequence[object]],
    *,
    title: str | None = None,
) -> None:
    """Render a clean Unicode box-drawn table."""
    str_rows = [[str(cell) for cell in row] for row in rows]
    widths = [len(h) for h in headers]
    for row in str_rows:
        for i, cell in enumerate(row):
            widths[i] = max(widths[i], _vis_len(cell))

    if title:
        print(f"  {bold(title)}")
    top = "┌" + "┬".join("─" * (w + 2) for w in widths) + "┐"
    mid = "├" + "┼".join("─" * (w + 2) for w in widths) + "┤"
    bot = "└" + "┴".join("─" * (w + 2) for w in widths) + "┘"
    print(f"  {dim(top)}")
    hdr_cells = [
        f" {bold(cyan(h))}{' ' * (widths[i] - len(h) + 1)}"
        for i, h in enumerate(headers)
    ]
    print(f"  {dim('│')}{dim('│').join(hdr_cells)}{dim('│')}")
    print(f"  {dim(mid)}")
    if not str_rows:
        empty_w = sum(w + 2 for w in widths) + max(0, len(widths) - 1)
        msg = "(no rows)"
        print(f"  {dim('│')} {dim(msg)}{' ' * max(0, empty_w - len(msg) - 1)}{dim('│')}")
    else:
        for row in str_rows:
            cells = [
                f" {cell}{' ' * max(0, widths[i] - _vis_len(cell) + 1)}"
                for i, cell in enumerate(row)
            ]
            print(f"  {dim('│')}{dim('│').join(cells)}{dim('│')}")
    print(f"  {dim(bot)}")


def cli_block(title: str, cli_text: str) -> None:
    """Render syntax-colored vendor remediation / rollback CLI."""
    print(f"  {bold(title)}")
    for line in cli_text.strip().splitlines():
        stripped = line.lstrip()
        if stripped.startswith("no ") or stripped.startswith("delete "):
            print(f"    {red('- ' + line)}")
        else:
            print(f"    {green('+ ' + line)}")


def footer(scenario_name: str, total_ms: float) -> None:
    """Print a crisp completion summary banner."""
    msg = f"[PASS] {scenario_name} completed cleanly in {total_ms:.2f} ms"
    width = max(76, len(msg) + 6)
    inner = width - 2
    pad = inner - len(msg) - 2
    print()
    print(green(f"╭{'─' * inner}╮"))
    print(f"{green('│')}  {bold(green(msg))}{' ' * max(0, pad)}{green('│')}")
    print(green(f"╰{'─' * inner}╯"))
    print()
