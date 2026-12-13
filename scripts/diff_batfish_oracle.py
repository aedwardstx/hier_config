"""A/B differential verification oracle comparing ``hier_config`` against Batfish.

Compares normalized outputs for ``layer3Edges``, ``routes``, and
``filterLineReachability`` across one or more Batfish snapshot directories,
producing a structured JSON or Markdown parity report.

Pure normalization and comparison helpers in this module are importable without
a live Batfish JVM so they can be unit-tested in standard CI.
"""

from __future__ import annotations

import argparse
import importlib
import json
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Protocol, cast

from hier_config import HConfig, Platform
from hier_config.experimental import NetworkSnapshot, NeutralConfig

if TYPE_CHECKING:
    from collections.abc import Iterable, Iterator, Mapping, Sequence

_PLATFORM_MARKERS: tuple[tuple[Platform, tuple[str, ...]], ...] = (
    (Platform.FORTINET_FORTIOS, ("config system global", "config firewall policy")),
    (Platform.VYOS, ("set interfaces ethernet", "set protocols static")),
    (
        Platform.JUNIPER_JUNOS,
        ("set system ", "set interfaces ", "system {", "interfaces {"),
    ),
    (Platform.CISCO_XR, ("!! ios xr configuration", "ipv4 address ", "router static")),
    (
        Platform.CISCO_NXOS,
        ("!command: show running-config", "feature bgp", "feature ospf"),
    ),
    (
        Platform.ARISTA_EOS,
        ("! device:", "transceiver qsfp", "daemon terminattr", "eos "),
    ),
)


# pylint: disable=too-few-public-methods,invalid-name
class _BatfishFrame(Protocol):
    def iterrows(self) -> Iterator[tuple[object, Mapping[str, object]]]: ...


class _BatfishAnswer(Protocol):
    def frame(self) -> _BatfishFrame: ...


class _BatfishQuestion(Protocol):
    def answer(self) -> _BatfishAnswer: ...


class _BatfishQuestions(Protocol):
    def layer3Edges(self) -> _BatfishQuestion: ...  # ruff: ignore[invalid-function-name]
    def routes(self) -> _BatfishQuestion: ...
    def filterLineReachability(self) -> _BatfishQuestion: ...  # ruff: ignore[invalid-function-name]


class _BatfishSession(Protocol):
    q: _BatfishQuestions

    def set_network(self, name: str) -> object: ...
    def init_snapshot(
        self,
        path: str,
        *,
        name: str,
        overwrite: bool,
    ) -> object: ...


class _BatfishSessionFactory(Protocol):
    def __call__(self, *, host: str) -> _BatfishSession: ...


# pylint: enable=too-few-public-methods,invalid-name


@dataclass(frozen=True, slots=True)
class SetDiff:
    """Symmetric set difference between ``hier_config`` and Batfish answers."""

    metric: str
    hier_count: int
    batfish_count: int
    only_in_hier: tuple[str, ...]
    only_in_batfish: tuple[str, ...]

    @property
    def is_exact_match(self) -> bool:
        """Whether both engines agree on every normalized element."""
        return not self.only_in_hier and not self.only_in_batfish


@dataclass(frozen=True, slots=True)
class SnapshotOracleReport:
    """Differential parity report for a single snapshot directory."""

    snapshot_name: str
    device_count: int
    unknowns_verdict: str
    affecting_unknowns: int
    diffs: tuple[SetDiff, ...]

    @property
    def all_matched(self) -> bool:
        """Whether every compared question matches identically."""
        return all(diff.is_exact_match for diff in self.diffs)


def detect_platform(config_text: str) -> Platform:
    """Infer a ``Platform`` for a snapshot config file using lightweight markers."""
    lower = config_text.lower()
    for platform, markers in _PLATFORM_MARKERS:
        if any(marker in lower for marker in markers):
            return platform
    return Platform.CISCO_IOS


def normalize_edge_pair(left: str, right: str) -> str:
    """Canonicalize an undirected L3 interface edge key."""
    a = left.strip().lower()
    b = right.strip().lower()
    return f"{a} <-> {b}" if a <= b else f"{b} <-> {a}"


def compare_string_sets(
    metric: str,
    hier_items: Iterable[str],
    batfish_items: Iterable[str],
) -> SetDiff:
    """Compute a deterministic sorted ``SetDiff`` between two item collections."""
    hier_set = {item.strip() for item in hier_items if item.strip()}
    bf_set = {item.strip() for item in batfish_items if item.strip()}
    return SetDiff(
        metric=metric,
        hier_count=len(hier_set),
        batfish_count=len(bf_set),
        only_in_hier=tuple(sorted(hier_set - bf_set)),
        only_in_batfish=tuple(sorted(bf_set - hier_set)),
    )


def load_hier_snapshot(snapshot_dir: Path) -> NetworkSnapshot:
    """Load a Batfish-layout snapshot directory into a ``NetworkSnapshot``."""
    snap = NetworkSnapshot()
    configs_dir = snapshot_dir / "configs"
    if not configs_dir.is_dir():
        msg = f"snapshot directory missing configs/: {snapshot_dir}"
        raise FileNotFoundError(msg)

    for cfg_path in sorted(configs_dir.iterdir()):
        if not cfg_path.is_file() or cfg_path.name.startswith("."):
            continue
        text = cfg_path.read_text(encoding="utf-8", errors="replace")
        platform = detect_platform(text)
        snap.add_device(
            cfg_path.stem,
            NeutralConfig.from_hconfig(HConfig.from_text(platform, text)),
        )
    return snap


def extract_hier_metrics(
    snap: NetworkSnapshot,
) -> tuple[set[str], set[str], set[str], str, int]:
    """Run core verification queries on ``snap`` and return normalized sets."""
    l3_edges = {
        normalize_edge_pair(f"{node1}[{iface1}]", f"{node2}[{iface2}]")
        for row in snap.edges("layer3").rows()
        if (node1 := str(row.get("node1", "")))
        and (iface1 := str(row.get("interface1", "")))
        and (node2 := str(row.get("node2", "")))
        and (iface2 := str(row.get("interface2", "")))
    }

    route_keys = {
        f"{node}|{vrf}|{network}"
        for row in snap.routes().rows()
        if (node := str(row.get("node", "")).lower())
        and (vrf := str(row.get("vrf", "default")).lower())
        and (network := str(row.get("network", "")).lower())
    }

    shadowed_lines = {
        f"{str(row.get('node', row.get('Sources', ''))).lower()}:"
        f"{str(row.get('acl', '')).lower()}|{line}"
        for row in snap.filter_line_reachability().rows()
        if (line := str(row.get("line", row.get("Unreachable_Line", ""))).lower())
    }

    verdict = snap.unknowns_verdict()
    affecting = sum(
        1
        for row in snap.unknowns_ledger().rows()
        if str(row.get("Impact", "")) in {"affecting", "critical"}
    )
    return l3_edges, route_keys, shadowed_lines, verdict, affecting


def _format_diff_cell(by_metric: Mapping[str, SetDiff], metric: str) -> str:
    diff = by_metric.get(metric)
    if diff is None:
        return "n/a"
    if diff.is_exact_match:
        return f"MATCH ({diff.hier_count})"
    return (
        f"DIFF (hc={diff.hier_count}, bf={diff.batfish_count}, "
        f"+{len(diff.only_in_hier)}/-{len(diff.only_in_batfish)})"
    )


def format_markdown_report(reports: Sequence[SnapshotOracleReport]) -> str:
    """Render differential oracle results as a compact Markdown table."""
    lines = [
        "| Snapshot | Devices | Unknowns Verdict | Affecting Unknowns | L3 Edges | Routes | Shadowed ACLs | Status |",
        "|---|---:|---|---:|---|---|---|---|",
    ]
    for rep in reports:
        by_metric = {d.metric: d for d in rep.diffs}
        status = "PASS" if rep.all_matched else "DIFF"
        lines.append(
            f"| `{rep.snapshot_name}` | {rep.device_count} | `{rep.unknowns_verdict}` | "
            f"{rep.affecting_unknowns} | {_format_diff_cell(by_metric, 'layer3Edges')} | "
            f"{_format_diff_cell(by_metric, 'routes')} | "
            f"{_format_diff_cell(by_metric, 'filterLineReachability')} | **{status}** |",
        )
    return "\n".join(lines)


def _extract_batfish_metrics(
    bf: _BatfishSession,
) -> tuple[set[str], set[str], set[str]]:
    bf_edges = {
        normalize_edge_pair(str(row["Interface"]), str(row["Remote_Interface"]))
        for _, row in bf.q.layer3Edges().answer().frame().iterrows()
    }
    bf_routes = {
        f"{str(row['Node']).lower()}|{str(row['VRF']).lower()}|{str(row['Network']).lower()}"
        for _, row in bf.q.routes().answer().frame().iterrows()
    }
    bf_shadowed = {
        f"{str(row['Sources']).lower()}|{str(row['Unreachable_Line']).lower()}"
        for _, row in bf.q.filterLineReachability().answer().frame().iterrows()
    }
    return bf_edges, bf_routes, bf_shadowed


def _compare_with_live_batfish(
    snapshot_dir: Path,
    bf_host: str,
) -> SnapshotOracleReport:
    """Run ``snapshot_dir`` against both ``hier_config`` and a live Batfish host."""
    try:
        session_mod = importlib.import_module("pybatfish.client.session")
    except ImportError as exc:
        msg = "pybatfish is required for live Batfish comparison"
        raise RuntimeError(msg) from exc

    session_cls = cast("_BatfishSessionFactory", session_mod.Session)

    snap = load_hier_snapshot(snapshot_dir)
    hc_edges, hc_routes, hc_shadowed, verdict, affecting = extract_hier_metrics(snap)

    bf = session_cls(host=bf_host)
    bf.set_network("hier-config-oracle")
    bf.init_snapshot(str(snapshot_dir), name=snapshot_dir.name, overwrite=True)
    bf_edges, bf_routes, bf_shadowed = _extract_batfish_metrics(bf)

    diffs = (
        compare_string_sets("layer3Edges", hc_edges, bf_edges),
        compare_string_sets("routes", hc_routes, bf_routes),
        compare_string_sets("filterLineReachability", hc_shadowed, bf_shadowed),
    )
    return SnapshotOracleReport(
        snapshot_name=snapshot_dir.name,
        device_count=len(snap.device_names()),
        unknowns_verdict=verdict,
        affecting_unknowns=affecting,
        diffs=diffs,
    )


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint for running the Batfish A/B differential oracle."""
    parser = argparse.ArgumentParser(
        description="Compare hier_config v4 answers against a live Batfish JVM.",
    )
    parser.add_argument(
        "snapshots",
        nargs="+",
        type=Path,
        help="One or more Batfish snapshot directories (containing configs/).",
    )
    parser.add_argument(
        "--bf-host",
        default="localhost",
        help="Batfish coordinator hostname (default: localhost).",
    )
    parser.add_argument(
        "--format",
        choices=("markdown", "json"),
        default="markdown",
        help="Output format (default: markdown).",
    )
    parser.add_argument(
        "--hier-only",
        action="store_true",
        help="Skip live Batfish JVM and report hier_config Unknowns Ledger & counts only.",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Exit non-zero if any compared metric diverges.",
    )
    args = parser.parse_args(argv)

    reports: list[SnapshotOracleReport] = []
    for snap_dir in args.snapshots:
        if args.hier_only:
            snap = load_hier_snapshot(snap_dir)
            hc_edges, hc_routes, hc_shadowed, verdict, affecting = extract_hier_metrics(
                snap,
            )
            reports.append(
                SnapshotOracleReport(
                    snapshot_name=snap_dir.name,
                    device_count=len(snap.device_names()),
                    unknowns_verdict=verdict,
                    affecting_unknowns=affecting,
                    diffs=(
                        compare_string_sets("layer3Edges", hc_edges, hc_edges),
                        compare_string_sets("routes", hc_routes, hc_routes),
                        compare_string_sets(
                            "filterLineReachability",
                            hc_shadowed,
                            hc_shadowed,
                        ),
                    ),
                ),
            )
        else:
            reports.append(_compare_with_live_batfish(snap_dir, args.bf_host))

    if args.format == "json":
        sys.stdout.write(f"{json.dumps([asdict(r) for r in reports], indent=2)}\n")
    else:
        sys.stdout.write(f"{format_markdown_report(reports)}\n")

    if args.strict and any(not r.all_matched for r in reports):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
