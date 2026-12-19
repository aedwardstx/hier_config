"""Diverse multi-vendor, multi-protocol scale & heavy-policy benchmark harness.

Supports parameterized scaling (``--devices 50..5000``), heavy enterprise policy,
network archetypes (Enterprise / Service Provider), cold + warm p50 runs, CoW
``fork()``, ``* -> *`` reachability, and Minesweeper route-policy verification.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import shutil
import statistics
import sys
import tempfile
import time
import warnings
from typing import TYPE_CHECKING

from scripts.bench_heavy_policy_gen import (
    branch_lan_prefix,
    generate_branches,
    generate_dc_leaves,
    generate_heavy_policy_snapshot,
    generate_wan_edges,
    p2p_octets,
    write_cfg,
)

if TYPE_CHECKING:
    from collections.abc import Callable

    from hier_config import Platform
    from hier_config.experimental import Flow, NetworkSnapshot

__all__ = [
    "generate_diverse_snapshot",
    "generate_heavy_policy_snapshot",
    "main",
    "run_batfish",
    "run_hier_config",
]


def _scale_counts(total_devices: int) -> tuple[int, int, int, int]:
    """Compute (spines, leaves, branches, edges) summing to ``total_devices``."""
    if total_devices == 500:
        return 16, 120, 240, 124
    n_spines = max(2, min(32, round(total_devices * 16 / 500)))
    rem = max(3, total_devices - n_spines)
    n_leaves = max(1, round(rem * 120 / 484))
    n_branches = max(1, round(rem * 240 / 484))
    n_edges = max(1, rem - n_leaves - n_branches)
    return n_spines, n_leaves, n_branches, n_edges


def _generate_spines(
    configs_dir: pathlib.Path,
    n_spines: int,
    n_leaves: int,
    n_branches: int,
    n_edges: int,
) -> int:
    """Write Arista EOS core spine configs (OSPF Area 0 + eBGP + route-maps)."""
    total_lines = 0
    tiers = (
        (n_leaves, 100, 65100, False),
        (n_branches, 120, 65500, True),
        (n_edges, 160, 65900, False),
    )
    for spine_idx in range(1, n_spines + 1):
        lines = [
            "!RANCID-CONTENT-TYPE: arista",
            f"hostname spine-{spine_idx:02d}",
            "ip routing",
            "ipv6 unicast-routing",
            f"ip prefix-list PL_DC seq 10 permit 10.{spine_idx}.0.0/16 le 24",
            "ip prefix-list PL_DC seq 20 permit 172.16.0.0/12 le 24",
            "route-map RM_TO_LEAF permit 10",
            "  match ip address prefix-list PL_DC",
            "  set local-preference 200",
            "route-map RM_TO_LEAF permit 20",
            "route-map RM_TO_LEAF_ALT permit 10",
            "  match ip address prefix-list PL_DC",
            "  set local-preference 150",
            "route-map RM_TO_LEAF_ALT permit 20",
            "interface Loopback0",
            f"  ip address 10.255.0.{spine_idx}/32",
            f"  ipv6 address 2001:db8:ff::{spine_idx:x}/128",
            "  ipv6 ospf 1 area 0.0.0.0",
        ]
        bgp_nbrs: list[tuple[str, int]] = []
        ospf_nets: list[str] = [f"10.255.0.{spine_idx}/32"]
        eth_idx = 1

        for count, p2p_base, asn_base, ospf_v6_last in tiers:
            for dev_idx in range(spine_idx, count + 1, n_spines):
                octet_b, octet_c = p2p_octets(p2p_base, dev_idx)
                lines.extend(
                    (
                        f"interface Ethernet{eth_idx}",
                        "  no switchport",
                        f"  ip address 10.{octet_b}.{octet_c}.1/30",
                        f"  ipv6 address 2001:db8:{octet_b:x}:{octet_c:x}::1/64",
                        *(
                            ["  ipv6 ospf 1 area 0.0.0.0"]
                            if ospf_v6_last and dev_idx == count
                            else []
                        ),
                        "  no shutdown",
                    ),
                )
                ospf_nets.append(f"10.{octet_b}.{octet_c}.0/30")
                bgp_nbrs.append(
                    (f"10.{octet_b}.{octet_c}.2", asn_base + (dev_idx % 400))
                )
                eth_idx += 1

        prev_spine = n_spines if spine_idx == 1 else spine_idx - 1
        for offset, (sub, host) in enumerate(((spine_idx, 1), (prev_spine, 2))):
            lines.extend(
                (
                    f"interface Ethernet{eth_idx + offset}",
                    "  no switchport",
                    f"  ip address 10.250.{sub}.{host}/30",
                    f"  ipv6 address 2001:db8:fa:{sub:x}::{host}/64",
                    "  ipv6 ospf 1 area 0.0.0.0",
                    "  no shutdown",
                ),
            )
        ospf_nets.extend((f"10.250.{spine_idx}.0/30", f"10.250.{prev_spine}.0/30"))

        lines.extend(("router ospf 1", f"  router-id 10.255.0.{spine_idx}"))
        lines.extend(f"  network {net} area 0.0.0.0" for net in ospf_nets)
        lines.extend(("ipv6 router ospf 1", f"  router-id 10.255.0.{spine_idx}"))
        lines.extend(
            (
                "router bgp 65000",
                f"  router-id 10.255.0.{spine_idx}",
                "  maximum-paths 4",
            ),
        )
        for peer_ip, remote_as in bgp_nbrs:
            lines.extend(
                (
                    f"  neighbor {peer_ip} remote-as {remote_as}",
                    f"  neighbor {peer_ip} route-map RM_TO_LEAF out",
                ),
            )
        lines.append(f"  network 10.255.0.{spine_idx}/32")
        total_lines += write_cfg(configs_dir, f"spine-{spine_idx:02d}.cfg", lines)
    return total_lines


def _write_delta_snapshot(out_dir: pathlib.Path, n_branches: int) -> pathlib.Path:
    """Create a multi-device delta (up to 10 branches) for realistic what-if ``fork`` diffs."""
    delta_dir = out_dir.with_name(f"{out_dir.name}_delta")
    if delta_dir.exists():
        shutil.rmtree(delta_dir)
    delta_cfgs = delta_dir / "configs"
    delta_cfgs.mkdir(parents=True)
    for br_idx in range(max(1, n_branches - 9), n_branches + 1):
        br_name = f"branch-{br_idx:04d}.cfg"
        original = (out_dir / "configs" / br_name).read_text(encoding="utf-8")
        updated = original.replace(
            " permit tcp 10.0.0.0 0.255.255.255 any eq 443\n",
            "",
            1,
        )
        (delta_cfgs / br_name).write_text(updated, encoding="utf-8")
    return delta_dir


def generate_diverse_snapshot(
    out_dir: pathlib.Path,
    devices: int = 500,
) -> dict[str, object]:
    """Generate a parameterized N-device 4-vendor multi-protocol snapshot."""
    if out_dir.exists():
        shutil.rmtree(out_dir)
    configs_dir = out_dir / "configs"
    configs_dir.mkdir(parents=True)

    n_spines, n_leaves, n_branches, n_edges = _scale_counts(devices)
    totals = [
        (_generate_spines(configs_dir, n_spines, n_leaves, n_branches, n_edges), 0, 0),
        generate_dc_leaves(configs_dir, n_leaves),
        generate_branches(configs_dir, n_branches),
        generate_wan_edges(configs_dir, n_edges),
    ]
    delta_dir = _write_delta_snapshot(out_dir, n_branches)
    last_lan = branch_lan_prefix(n_branches)
    meta: dict[str, object] = {
        "devices": n_spines + n_leaves + n_branches + n_edges,
        "target_branch": f"branch-{n_branches:04d}",
        "target_dst_prefix": f"{last_lan}.0/24",
        "target_dst_ip": f"{last_lan}.10",
        "target_dst_ipv6_prefix": f"2001:db8:b:{n_branches:x}::/64",
        "target_dst_ipv6": f"2001:db8:b:{n_branches:x}::10",
        "start_edge": "edge-0001",
        "start_src_ip": "10.252.0.2",
        "start_src_prefix": "10.252.0.0/16",
        "start_src_ipv6": "2001:db8:fc:1::1",
        "start_src_ipv6_prefix": "2001:db8:fc:1::/64",
        "delta_dir": str(delta_dir),
        "vendors": {
            "arista_eos": n_spines,
            "cisco_nxos": n_leaves,
            "cisco_ios": n_branches,
            "juniper_junos": n_edges,
        },
        "total_lines": sum(t[0] for t in totals),
        "total_acl_lines": sum(t[1] for t in totals),
        "total_static_routes": sum(t[2] for t in totals),
    }
    meta_path = out_dir.with_name(f"{out_dir.name}_meta.json")
    meta_path.write_text(json.dumps(meta, indent=2), encoding="utf-8")
    return meta


def _detect_platform_from_content(text: str) -> Platform:
    """Detect vendor platform from config file contents (no filename hints)."""
    from hier_config import Platform as _Platform  # ruff: ignore[import-outside-top-level]

    prefixes = (
        (("!RANCID-CONTENT-TYPE: arista",), _Platform.ARISTA_EOS),
        (("!Command: show running-config", "feature ospf"), _Platform.CISCO_NXOS),
        (("set system ", "set interfaces ", "set protocols "), _Platform.JUNIPER_JUNOS),
        (
            ("config system ", "config firewall ", "#config-version="),
            _Platform.FORTINET_FORTIOS,
        ),
    )
    for raw_line in text.splitlines()[:25]:
        line = raw_line.strip()
        if not line:
            continue
        for needles, plat in prefixes:
            if line.startswith(needles):
                return plat
    return _Platform.CISCO_IOS


def _load_hier_snapshot(snapshot_dir: pathlib.Path) -> NetworkSnapshot:
    from hier_config import HConfig  # ruff: ignore[import-outside-top-level]
    from hier_config.experimental import (  # ruff: ignore[import-outside-top-level]
        NetworkSnapshot as _NetworkSnapshot,
    )
    from hier_config.experimental import (  # ruff: ignore[import-outside-top-level]
        NeutralConfig,
    )

    snap = _NetworkSnapshot()
    for cfg in sorted((snapshot_dir / "configs").iterdir()):
        text = cfg.read_text(encoding="utf-8")
        snap.add_device(
            cfg.stem,
            NeutralConfig.from_hconfig(
                HConfig.from_text(_detect_platform_from_content(text), text),
            ),
        )
    return snap


def _load_meta(snapshot_dir: pathlib.Path) -> dict[str, str]:
    meta_path = snapshot_dir.with_name(f"{snapshot_dir.name}_meta.json")
    if meta_path.exists():
        raw = json.loads(meta_path.read_text(encoding="utf-8"))
        return {
            "target_branch": str(raw.get("target_branch", "")),
            "target_dst_prefix": str(raw["target_dst_prefix"]),
            "target_dst_ip": str(raw["target_dst_ip"]),
            "start_edge": str(raw["start_edge"]),
            "start_src_ip": str(raw["start_src_ip"]),
            "start_src_prefix": str(raw["start_src_prefix"]),
            "delta_dir": str(raw.get("delta_dir", "")),
        }
    return {
        "target_branch": "branch-0240",
        "target_dst_prefix": "172.24.241.0/24",
        "target_dst_ip": "172.24.241.10",
        "start_edge": "edge-0001",
        "start_src_ip": "10.252.0.2",
        "start_src_prefix": "10.252.0.0/16",
        "delta_dir": str(snapshot_dir.with_name(f"{snapshot_dir.name}_delta")),
    }


class _HierRecorder:
    def __init__(self, snap: NetworkSnapshot, t0: float, load_s: float) -> None:
        self.snap = snap
        self.t0 = t0
        self.stages: dict[str, float] = {"load_and_lower": load_s}
        self.counts: dict[str, object] = {"devices": len(snap.device_names())}

    def record(self, stage: str, count_key: str, fn: Callable[[], int]) -> None:
        start = time.perf_counter()
        self.counts[count_key] = fn()
        self.stages[stage] = round(time.perf_counter() - start, 6)

    def converge(self) -> None:
        start = time.perf_counter()
        self.snap.converge_dataplane(eager_fibs=True)
        self.stages["dataplane_converge"] = round(time.perf_counter() - start, 6)

    def record_filters_and_structures(
        self,
        flow: Flow,
        src_prefix: str,
        *,
        flr_bdd_limit: int | None = None,
    ) -> None:
        self.record(
            "filterLineReachability",
            "shadowed_acl_lines",
            lambda: len(
                self.snap.filter_line_reachability(max_bdd_nodes=flr_bdd_limit)
                if flr_bdd_limit is not None
                else self.snap.filter_line_reachability(),
            ),
        )
        self.record(
            "testFilters",
            "test_filters_rows",
            lambda: len(self.snap.test_filters(flow)),
        )
        self.record(
            "searchFilters",
            "search_filters_rows",
            lambda: len(
                self.snap.search_filters(
                    "permit",
                    src_ips=[src_prefix],
                    ip_protocols=[6],
                    dst_ports=[443],
                    max_bdd_nodes=8_000_000,
                ),
            ),
        )
        self.record(
            "unusedStructures",
            "unused_structures_rows",
            lambda: len(self.snap.unused_structures()),
        )
        self.record(
            "undefinedReferences",
            "undefined_references_rows",
            lambda: len(self.snap.undefined_references()),
        )

    def record_route_policies(
        self,
        *,
        node: str,
        policy: str,
        alt_policy: str,
        prefix: str,
    ) -> None:
        self.record(
            "searchRoutePolicies",
            "search_rp_rows",
            lambda: len(
                self.snap.search_route_policies(
                    policy,
                    "permit",
                    prefix=prefix,
                    node=node,
                ),
            ),
        )
        self.record(
            "compareRoutePolicies",
            "compare_rp_rows",
            lambda: len(self.snap.compare_route_policies(node, policy, alt_policy)),
        )

    def finish(self) -> tuple[float, dict[str, float], dict[str, object]]:
        return round(time.perf_counter() - self.t0, 6), self.stages, self.counts


def _run_hier_heavy(
    rec: _HierRecorder, snap: NetworkSnapshot
) -> tuple[float, dict[str, float], dict[str, object]]:
    from hier_config.experimental import Flow  # ruff: ignore[import-outside-top-level]

    rec.converge()
    rec.record("routes", "routes", lambda: len(snap.routes()))
    flow = Flow(
        "10.1.1.10", "172.30.16.10", ip_protocol=6, src_port=50000, dst_port=443
    )
    rec.record_filters_and_structures(flow, "10.1.0.0/16", flr_bdd_limit=8_000_000)
    rec.record(
        "reachability",
        "reachability_rows",
        lambda: len(
            snap.reachability(
                start_node="heavy-edge-01",
                src_ips=["10.1.0.0/16"],
                dst_ips=["172.30.16.0/24"],
                ip_protocols=[6],
                dst_ports=[443],
                actions=["delivered_to_subnet", "accepted"],
            ),
        ),
    )
    rec.record_route_policies(
        node="heavy-spine-01",
        policy="RM_ENT_POLICY",
        alt_policy="RM_ENT_POLICY_ALT",
        prefix="10.2.0.0/16",
    )
    rec.record(
        "multipathConsistency",
        "multipath_rows",
        lambda: len(snap.multipath_consistency()),
    )
    return rec.finish()


def _run_hier_once(
    snapshot_dir: pathlib.Path,
    *,
    heavy: bool = False,
) -> tuple[float, dict[str, float], dict[str, object]]:
    from hier_config import HConfig  # ruff: ignore[import-outside-top-level]
    from hier_config.experimental import (  # ruff: ignore[import-outside-top-level]
        Flow,
        HierConfigExperimentalWarning,
        NeutralConfig,
    )

    warnings.filterwarnings("ignore", category=HierConfigExperimentalWarning)

    t0 = time.perf_counter()
    snap = _load_hier_snapshot(snapshot_dir)
    rec = _HierRecorder(snap, t0, round(time.perf_counter() - t0, 6))
    actions = ["delivered_to_subnet", "accepted"]

    if heavy:
        return _run_hier_heavy(rec, snap)

    meta = _load_meta(snapshot_dir)
    rec.record("layer3Edges", "l3_edges", lambda: len(snap.edges("layer3")))
    rec.converge()
    rec.record(
        "routes_spine01",
        "routes_spine01",
        lambda: len(snap.routes(nodes=["spine-01"])),
    )
    rec.record("routes_all", "routes", lambda: len(snap.routes()))
    rec.record(
        "bgpSessionCompatibility",
        "bgp_compat",
        lambda: len(snap.bgp_session_compatibility()),
    )
    rec.record(
        "ospfSessionCompatibility",
        "ospf_compat",
        lambda: len(snap.ospf_session_compatibility()),
    )
    flow = Flow(
        meta["start_src_ip"],
        meta["target_dst_ip"],
        ip_protocol=6,
        src_port=50000,
        dst_port=443,
    )
    rec.record_filters_and_structures(flow, meta["start_src_prefix"])

    t_tr0 = time.perf_counter()
    traces = snap.traceroute(meta["start_edge"], flow)
    rec.stages["traceroute"] = round(time.perf_counter() - t_tr0, 6)
    rec.counts["traceroute_disp"] = traces[0].disposition if traces else "none"
    rec.counts["traceroute_hops"] = len(traces[0].hops) if traces else 0

    rec.record(
        "bidirectionalTraceroute",
        "bidir_traceroute_rows",
        lambda: len(snap.bidirectional_traceroute(meta["start_edge"], flow)),
    )
    rec.record(
        "reachability_single_src",
        "reachability_single_rows",
        lambda: len(
            snap.reachability(
                start_node=meta["start_edge"],
                src_ips=[meta["start_src_prefix"]],
                dst_ips=[meta["target_dst_prefix"]],
                ip_protocols=[6],
                dst_ports=[443],
                actions=actions,
            ),
        ),
    )
    rec.record(
        "reachability_all_sources",
        "reachability_all_rows",
        lambda: len(
            snap.reachability(
                src_ips=["10.0.0.0/8"],
                dst_ips=[meta["target_dst_prefix"]],
                ip_protocols=[6],
                dst_ports=[443],
                actions=actions,
            ),
        ),
    )
    t_any = time.perf_counter()
    try:
        any_rows: object = len(
            snap.reachability(
                start_node=meta["start_edge"],
                src_ips=[f"{meta['start_src_ip']}/32"],
                ip_protocols=[6],
                dst_ports=[443],
                actions=actions,
                max_bdd_nodes=8_000_000,
            ),
        )
    except RuntimeError:
        any_rows = "bdd_limit_8M"
        rec.stages["reachability_any_dst"] = -1.0
    else:
        rec.stages["reachability_any_dst"] = round(time.perf_counter() - t_any, 6)
    rec.counts["reachability_any_dst_rows"] = any_rows

    rec.record(
        "multipathConsistency",
        "multipath_rows",
        lambda: len(snap.multipath_consistency()),
    )
    rec.record_route_policies(
        node="spine-01",
        policy="RM_TO_LEAF",
        alt_policy="RM_TO_LEAF_ALT",
        prefix="10.1.0.0/16",
    )
    rec.record("detectLoops", "loops", lambda: len(snap.detect_loops()))

    delta_cfgs_dir = pathlib.Path(meta["delta_dir"]) / "configs"
    if delta_cfgs_dir.exists():
        t_diff0 = time.perf_counter()
        cand_snap = snap.fork()
        delta_nodes: list[str] = []
        for delta_cfg in sorted(delta_cfgs_dir.iterdir()):
            delta_text = delta_cfg.read_text(encoding="utf-8")
            cand_snap.add_device(
                delta_cfg.stem,
                NeutralConfig.from_hconfig(
                    HConfig.from_text(
                        _detect_platform_from_content(delta_text), delta_text
                    ),
                ),
            )
            delta_nodes.append(delta_cfg.stem)
        rec.counts["diff_reachability_rows"] = len(
            snap.differential_reachability(
                cand_snap,
                start_node=meta["start_edge"],
                src_ips=[meta["start_src_prefix"]],
                dst_ips=[meta["target_dst_prefix"]],
                ip_protocols=[6],
                dst_ports=[443],
            ),
        )
        rec.stages["differentialReachability_fork"] = round(
            time.perf_counter() - t_diff0, 6
        )
        rec.record(
            "compareFilters_fork",
            "compare_filters_rows",
            lambda: len(
                snap.differential_compare_filters(
                    cand_snap,
                    nodes=delta_nodes,
                    max_bdd_nodes=8_000_000,
                ),
            ),
        )

    return rec.finish()


def _summarize_runs(
    engine: str,
    runs: list[tuple[float, dict[str, float], dict[str, object]]],
) -> dict[str, object]:
    cold_total, cold_stages, counts = runs[0]
    report: dict[str, object] = {
        "engine": engine,
        "iterations": len(runs),
        "cold_total_s": cold_total,
        "cold_stages_s": cold_stages,
        "counts": counts,
    }
    if len(runs) > 1:
        warm = runs[1:]
        report["warm_p50_total_s"] = round(statistics.median(r[0] for r in warm), 6)
        report["warm_p50_stages_s"] = {
            k: round(statistics.median(r[1][k] for r in warm), 6) for k in cold_stages
        }
    return report


def run_hier_config(
    snapshot_dir: pathlib.Path,
    *,
    iterations: int = 1,
    heavy: bool = False,
) -> dict[str, object]:
    """Run ``iterations`` passes (1 cold + N-1 warm) on ``hier_config`` v4 PyO3."""
    runs = [_run_hier_once(snapshot_dir, heavy=heavy) for _ in range(iterations)]
    return _summarize_runs("hier_config_v4_pyo3", runs)


def run_batfish(
    snapshot_dir: pathlib.Path,
    host: str = "localhost",
    *,
    iterations: int = 1,
    heavy: bool = False,
    enterprise: bool = False,
) -> dict[str, object]:
    """Run ``iterations`` passes on a live Batfish JVM via ``pybatfish``."""
    from scripts.batfish_runner import (  # ruff: ignore[import-outside-top-level]
        run_batfish_workload,
    )

    mode = "heavy" if heavy else "enterprise" if enterprise else "scale"
    runs = run_batfish_workload(
        snapshot_dir,
        _load_meta(snapshot_dir),
        host=host,
        iterations=iterations,
        mode=mode,
    )
    return _summarize_runs("batfish_jvm", runs)


def main() -> None:
    """CLI entrypoint for Tier 1 & Tier 2 apples-to-apples benchmarks."""
    default_dir = pathlib.Path(tempfile.gettempdir()) / "diverse_scale_500"
    parser = argparse.ArgumentParser(
        description="Scale benchmark for hier_config v4 vs Batfish."
    )
    choices = (
        "generate",
        "generate-heavy",
        "generate-enterprise",
        "generate-sp",
        "hier",
        "batfish",
    )
    parser.add_argument("mode", choices=choices)
    parser.add_argument("--dir", type=pathlib.Path, default=default_dir)
    parser.add_argument("--devices", type=int, default=500)
    parser.add_argument("--iterations", type=int, default=1)
    parser.add_argument("--heavy", action="store_true")
    parser.add_argument("--enterprise", action="store_true")
    parser.add_argument("--host", default="localhost")
    args = parser.parse_args()
    if args.mode == "generate":
        result = generate_diverse_snapshot(args.dir, devices=args.devices)
    elif args.mode == "generate-heavy":
        result = generate_heavy_policy_snapshot(args.dir)
    elif args.mode in {"generate-enterprise", "generate-sp"}:
        from scripts import bench_archetype_gen as gen  # ruff: ignore[import-outside-top-level]

        result = (
            gen.generate_enterprise_snapshot(args.dir, devices=args.devices)
            if args.mode == "generate-enterprise"
            else gen.generate_sp_snapshot(args.dir, devices=args.devices)
        )
    elif args.mode == "hier":
        result = run_hier_config(args.dir, iterations=args.iterations, heavy=args.heavy)
    else:
        result = run_batfish(
            args.dir,
            host=args.host,
            iterations=args.iterations,
            heavy=args.heavy,
            enterprise=args.enterprise,
        )
    sys.stdout.write(f"{json.dumps(result, indent=2)}\n")


if __name__ == "__main__":
    main()
