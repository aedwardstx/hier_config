"""Diverse multi-vendor, multi-protocol scale & heavy-policy benchmark harness.

Implements Tier 1 & Tier 2 apples-to-apples benchmarks between ``hier_config`` v4
(``hier_config.experimental``) and a live Batfish JVM (``pybatfish`` or single-JVM
native ``-cmdfile``):

- Parameterized scaling curve: ``--devices 50|200|500|1000|2500|5000``
- Heavy Enterprise Policy workload: 2,000-line ACLs with nested object-groups,
  stateful security zones, and deep multi-clause BGP route-maps (``generate-heavy``)
- Cold Pass 1 + Warm C2-JIT p50 iterations (``--iterations N``)
- Incremental ``fork_snapshot`` (Batfish) vs ``O(1)`` CoW ``snap.fork()`` (``hier_config``)
- Unconstrained destination reachability (``* -> *``), ``multipathConsistency``,
  and Minesweeper symbolic route-policy analysis (``searchRoutePolicies`` /
  ``compareRoutePolicies``).
"""

from __future__ import annotations

import argparse
import importlib
import json
import pathlib
import shutil
import statistics
import sys
import tempfile
import time
import warnings
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Callable

    from hier_config import Platform
    from hier_config.experimental import NetworkSnapshot


def _time_stage(fn: Callable[[], int]) -> tuple[float, int]:
    start = time.perf_counter()
    count = fn()
    return round(time.perf_counter() - start, 4), count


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


def _leaf_p2p(leaf_idx: int) -> tuple[int, int]:
    return 100 + (leaf_idx // 64), (leaf_idx % 64) * 4


def _branch_p2p(branch_idx: int) -> tuple[int, int]:
    return 120 + (branch_idx // 64), (branch_idx % 64) * 4


def _edge_p2p(edge_idx: int) -> tuple[int, int]:
    return 160 + (edge_idx // 64), (edge_idx % 64) * 4


def _branch_lan_prefix(branch_idx: int) -> str:
    octet_b = (
        24 + (branch_idx // 250)
        if branch_idx < 1500
        else 40 + ((branch_idx - 1500) // 250)
    )
    return f"172.{octet_b}.{branch_idx % 250 + 1}"


def _generate_spines(
    configs_dir: pathlib.Path,
    n_spines: int,
    n_leaves: int,
    n_branches: int,
    n_edges: int,
) -> int:
    """Write Arista EOS core spine configs (OSPF Area 0 + eBGP + route-maps)."""
    total_lines = 0
    for spine_idx in range(1, n_spines + 1):
        lines = [
            "!RANCID-CONTENT-TYPE: arista",
            f"hostname spine-{spine_idx:02d}",
            "ip routing",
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
        ]
        bgp_nbrs: list[tuple[str, int]] = []
        ospf_nets: list[str] = [f"10.255.0.{spine_idx}/32"]
        eth_idx = 1

        for leaf_idx in range(spine_idx, n_leaves + 1, n_spines):
            octet_b, octet_c = _leaf_p2p(leaf_idx)
            lines.extend(
                [
                    f"interface Ethernet{eth_idx}",
                    "  no switchport",
                    f"  ip address 10.{octet_b}.{octet_c}.1/30",
                    "  no shutdown",
                ],
            )
            ospf_nets.append(f"10.{octet_b}.{octet_c}.0/30")
            bgp_nbrs.append((f"10.{octet_b}.{octet_c}.2", 65100 + (leaf_idx % 400)))
            eth_idx += 1

        for branch_idx in range(spine_idx, n_branches + 1, n_spines):
            octet_b, octet_c = _branch_p2p(branch_idx)
            lines.extend(
                [
                    f"interface Ethernet{eth_idx}",
                    "  no switchport",
                    f"  ip address 10.{octet_b}.{octet_c}.1/30",
                    "  no shutdown",
                ],
            )
            ospf_nets.append(f"10.{octet_b}.{octet_c}.0/30")
            bgp_nbrs.append((f"10.{octet_b}.{octet_c}.2", 65500 + (branch_idx % 400)))
            eth_idx += 1

        for edge_idx in range(spine_idx, n_edges + 1, n_spines):
            octet_b, octet_c = _edge_p2p(edge_idx)
            lines.extend(
                [
                    f"interface Ethernet{eth_idx}",
                    "  no switchport",
                    f"  ip address 10.{octet_b}.{octet_c}.1/30",
                    "  no shutdown",
                ],
            )
            ospf_nets.append(f"10.{octet_b}.{octet_c}.0/30")
            bgp_nbrs.append((f"10.{octet_b}.{octet_c}.2", 65900 + (edge_idx % 400)))
            eth_idx += 1

        prev_spine = n_spines if spine_idx == 1 else spine_idx - 1
        lines.extend(
            [
                f"interface Ethernet{eth_idx}",
                "  no switchport",
                f"  ip address 10.250.{spine_idx}.1/30",
                "  no shutdown",
                f"interface Ethernet{eth_idx + 1}",
                "  no switchport",
                f"  ip address 10.250.{prev_spine}.2/30",
                "  no shutdown",
            ],
        )
        ospf_nets.extend([f"10.250.{spine_idx}.0/30", f"10.250.{prev_spine}.0/30"])

        lines.extend(["router ospf 1", f"  router-id 10.255.0.{spine_idx}"])
        lines.extend(f"  network {net} area 0.0.0.0" for net in ospf_nets)
        lines.extend(
            [
                "router bgp 65000",
                f"  router-id 10.255.0.{spine_idx}",
                "  maximum-paths 4",
            ],
        )
        for peer_ip, remote_as in bgp_nbrs:
            lines.extend(
                [
                    f"  neighbor {peer_ip} remote-as {remote_as}",
                    f"  neighbor {peer_ip} route-map RM_TO_LEAF out",
                ],
            )
        lines.append(f"  network 10.255.0.{spine_idx}/32")

        text = "\n".join((*lines, ""))
        (configs_dir / f"spine-{spine_idx:02d}.cfg").write_text(text, encoding="utf-8")
        total_lines += text.count("\n")
    return total_lines


def _generate_dc_leaves(
    configs_dir: pathlib.Path,
    n_leaves: int,
) -> tuple[int, int, int]:
    """Write Cisco NX-OS DC leaf configs (VRFs, eBGP, OSPF, shadowed ACLs)."""
    total_lines = 0
    total_acls = 0
    total_routes = 0
    for leaf_idx in range(1, n_leaves + 1):
        octet_b, octet_c = _leaf_p2p(leaf_idx)
        lan_base = f"172.{16 + (leaf_idx // 250)}.{leaf_idx % 250 + 1}"
        lines = [
            "!Command: show running-config",
            f"hostname dc-leaf-{leaf_idx:04d}",
            "feature ospf",
            "feature bgp",
            "vrf context CORP",
            "vrf context DMZ",
            "ip access-list LEAF_IN",
            "  10 permit tcp 10.0.0.0/8 any eq 443",
            "  20 permit tcp 10.0.0.0/8 any eq 80",
            "  30 permit tcp 10.0.0.0/8 any eq 22",
        ]
        lines.extend(
            f"  {rule_i * 10} permit tcp 172.16.{rule_i}.0/24 any eq {8000 + rule_i}"
            for rule_i in range(4, 19)
        )
        lines.extend(
            [
                "  190 deny tcp 10.1.0.0/16 any eq 443",
                "  200 permit ip any any",
                "interface loopback0",
                f"  ip address 10.254.{leaf_idx // 250}.{leaf_idx % 250 + 1}/32",
                "  ip router ospf 1 area 0.0.0.0",
                "interface Ethernet1/1",
                "  no switchport",
                f"  ip address 10.{octet_b}.{octet_c}.2/30",
                "  ip router ospf 1 area 0.0.0.0",
                "  ip access-group LEAF_IN in",
                "  no shutdown",
                "interface Ethernet1/2",
                "  no switchport",
                f"  ip address {lan_base}.1/24",
                "  ip router ospf 1 area 0.0.0.0",
                "  no shutdown",
            ],
        )
        total_acls += 20
        for route_i in range(1, 11):
            lines.append(
                f"ip route 192.{168 + (leaf_idx // 250)}.{leaf_idx % 250 + 1}.{route_i * 16}/28 {lan_base}.254",
            )
            total_routes += 1
        lines.extend(
            [
                "router ospf 1",
                f"  router-id 10.254.{leaf_idx // 250}.{leaf_idx % 250 + 1}",
                f"router bgp {65100 + (leaf_idx % 400)}",
                f"  router-id 10.254.{leaf_idx // 250}.{leaf_idx % 250 + 1}",
                f"  neighbor 10.{octet_b}.{octet_c}.1",
                "    remote-as 65000",
                "    address-family ipv4 unicast",
                "  address-family ipv4 unicast",
                f"    network {lan_base}.0/24",
            ],
        )
        text = "\n".join((*lines, ""))
        (configs_dir / f"dc-leaf-{leaf_idx:04d}.cfg").write_text(text, encoding="utf-8")
        total_lines += text.count("\n")
    return total_lines, total_acls, total_routes


def _generate_branches(
    configs_dir: pathlib.Path,
    n_branches: int,
) -> tuple[int, int, int]:
    from scripts.bench_heavy_policy_gen import (  # ruff: ignore[import-outside-top-level]
        generate_branches,
    )

    return generate_branches(configs_dir, n_branches)


def _generate_wan_edges(
    configs_dir: pathlib.Path,
    n_edges: int,
) -> tuple[int, int, int]:
    from scripts.bench_heavy_policy_gen import (  # ruff: ignore[import-outside-top-level]
        generate_wan_edges,
    )

    return generate_wan_edges(configs_dir, n_edges)


def _write_delta_snapshot(out_dir: pathlib.Path, last_branch_name: str) -> pathlib.Path:
    """Create a 1-file delta directory for incremental ``fork_snapshot`` / CoW diff."""
    delta_dir = out_dir.with_name(f"{out_dir.name}_delta")
    if delta_dir.exists():
        shutil.rmtree(delta_dir)
    delta_cfgs = delta_dir / "configs"
    delta_cfgs.mkdir(parents=True)
    src_cfg = out_dir / "configs" / f"{last_branch_name}.cfg"
    original = src_cfg.read_text(encoding="utf-8")
    updated = original.replace(
        " permit tcp 10.0.0.0 0.255.255.255 any eq 443\n",
        "",
        1,
    )
    (delta_cfgs / f"{last_branch_name}.cfg").write_text(updated, encoding="utf-8")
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
        _generate_dc_leaves(configs_dir, n_leaves),
        _generate_branches(configs_dir, n_branches),
        _generate_wan_edges(configs_dir, n_edges),
    ]
    last_branch_name = f"branch-{n_branches:04d}"
    delta_dir = _write_delta_snapshot(out_dir, last_branch_name)
    meta: dict[str, object] = {
        "devices": n_spines + n_leaves + n_branches + n_edges,
        "target_branch": last_branch_name,
        "target_dst_prefix": f"{_branch_lan_prefix(n_branches)}.0/24",
        "target_dst_ip": f"{_branch_lan_prefix(n_branches)}.10",
        "start_edge": "edge-0001",
        "start_src_ip": "10.252.0.2",
        "start_src_prefix": "10.252.0.0/16",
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


def generate_heavy_policy_snapshot(out_dir: pathlib.Path) -> dict[str, object]:
    """Delegate Heavy Enterprise Policy snapshot generation to ``bench_heavy_policy_gen``."""
    from scripts.bench_heavy_policy_gen import (  # ruff: ignore[import-outside-top-level]
        generate_heavy_policy_snapshot as _gen,
    )

    return _gen(out_dir)


def _detect_platform_from_content(text: str) -> Platform:
    """Detect vendor platform from config file contents (no filename hints)."""
    from hier_config import Platform as _Platform  # ruff: ignore[import-outside-top-level]

    for raw_line in text.splitlines()[:25]:
        line = raw_line.strip()
        if not line:
            continue
        if line.startswith("!RANCID-CONTENT-TYPE: arista"):
            return _Platform.ARISTA_EOS
        if line.startswith(("!Command: show running-config", "feature ospf")):
            return _Platform.CISCO_NXOS
        if line.startswith(("set system ", "set interfaces ", "set protocols ")):
            return _Platform.JUNIPER_JUNOS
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
            "target_branch": str(raw["target_branch"]),
            "target_dst_prefix": str(raw["target_dst_prefix"]),
            "target_dst_ip": str(raw["target_dst_ip"]),
            "start_edge": str(raw["start_edge"]),
            "start_src_ip": str(raw["start_src_ip"]),
            "start_src_prefix": str(raw["start_src_prefix"]),
            "delta_dir": str(raw["delta_dir"]),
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


def _run_hier_heavy(
    snap: NetworkSnapshot,
    t0: float,
    stages: dict[str, float],
    counts: dict[str, object],
) -> tuple[float, dict[str, float], dict[str, object]]:
    from hier_config.experimental import Flow  # ruff: ignore[import-outside-top-level]

    stages["converge_plus_routes"], counts["routes"] = _time_stage(
        lambda: len(snap.routes()),
    )
    stages["filterLineReachability"], counts["shadowed_acl_lines"] = _time_stage(
        lambda: len(snap.filter_line_reachability(max_bdd_nodes=8_000_000)),
    )
    flow = Flow(
        "10.1.1.10", "172.30.16.10", ip_protocol=6, src_port=50000, dst_port=443
    )
    stages["testFilters"], counts["test_filters_rows"] = _time_stage(
        lambda: len(snap.test_filters(flow)),
    )
    stages["reachability"], counts["reachability_rows"] = _time_stage(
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
    stages["searchRoutePolicies"], counts["search_rp_rows"] = _time_stage(
        lambda: len(
            snap.search_route_policies(
                "RM_ENT_POLICY",
                "permit",
                prefix="10.2.0.0/16",
                node="heavy-spine-01",
            ),
        ),
    )
    stages["compareRoutePolicies"], counts["compare_rp_rows"] = _time_stage(
        lambda: len(
            snap.compare_route_policies(
                "heavy-spine-01",
                "RM_ENT_POLICY",
                "RM_ENT_POLICY_ALT",
            ),
        ),
    )
    stages["multipathConsistency"], counts["multipath_rows"] = _time_stage(
        lambda: len(snap.multipath_consistency()),
    )
    return round(time.perf_counter() - t0, 4), stages, counts


def _try_hier_any_dst(
    snap: NetworkSnapshot, meta: dict[str, str]
) -> tuple[float, object]:
    t0 = time.perf_counter()
    try:
        rows = len(
            snap.reachability(
                start_node=meta["start_edge"],
                src_ips=[f"{meta['start_src_ip']}/32"],
                ip_protocols=[6],
                dst_ports=[443],
                actions=["delivered_to_subnet", "accepted"],
                max_bdd_nodes=8_000_000,
            ),
        )
    except RuntimeError:
        return -1.0, "bdd_limit_8M"
    return round(time.perf_counter() - t0, 4), rows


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
    stages: dict[str, float] = {"load_and_lower": round(time.perf_counter() - t0, 4)}
    counts: dict[str, object] = {"devices": len(snap.device_names())}

    if heavy:
        return _run_hier_heavy(snap, t0, stages, counts)

    meta = _load_meta(snapshot_dir)
    stages["layer3Edges"], counts["l3_edges"] = _time_stage(
        lambda: len(snap.edges("layer3")),
    )
    stages["converge_plus_routes_spine01"], counts["routes_spine01"] = _time_stage(
        lambda: len(snap.routes(nodes=["spine-01"])),
    )
    stages["routes_all"], counts["routes"] = _time_stage(lambda: len(snap.routes()))
    stages["bgpSessionCompatibility"], counts["bgp_compat"] = _time_stage(
        lambda: len(snap.bgp_session_compatibility()),
    )
    stages["ospfSessionCompatibility"], counts["ospf_compat"] = _time_stage(
        lambda: len(snap.ospf_session_compatibility()),
    )
    stages["filterLineReachability"], counts["shadowed_acl_lines"] = _time_stage(
        lambda: len(snap.filter_line_reachability()),
    )

    flow = Flow(
        meta["start_src_ip"],
        meta["target_dst_ip"],
        ip_protocol=6,
        src_port=50000,
        dst_port=443,
    )
    stages["testFilters"], counts["test_filters_rows"] = _time_stage(
        lambda: len(snap.test_filters(flow)),
    )

    t_tr0 = time.perf_counter()
    traces = snap.traceroute(meta["start_edge"], flow)
    stages["traceroute"] = round(time.perf_counter() - t_tr0, 4)
    counts["traceroute_disp"] = traces[0].disposition if traces else "none"
    counts["traceroute_hops"] = len(traces[0].hops) if traces else 0

    stages["bidirectionalTraceroute"], counts["bidir_traceroute_rows"] = _time_stage(
        lambda: len(snap.bidirectional_traceroute(meta["start_edge"], flow)),
    )
    stages["reachability_single_src"], counts["reachability_single_rows"] = _time_stage(
        lambda: len(
            snap.reachability(
                start_node=meta["start_edge"],
                src_ips=[meta["start_src_prefix"]],
                dst_ips=[meta["target_dst_prefix"]],
                ip_protocols=[6],
                dst_ports=[443],
                actions=["delivered_to_subnet", "accepted"],
            ),
        ),
    )
    stages["reachability_all_sources"], counts["reachability_all_rows"] = _time_stage(
        lambda: len(
            snap.reachability(
                src_ips=["10.0.0.0/8"],
                dst_ips=[meta["target_dst_prefix"]],
                ip_protocols=[6],
                dst_ports=[443],
                actions=["delivered_to_subnet", "accepted"],
            ),
        ),
    )
    stages["reachability_any_dst"], counts["reachability_any_dst_rows"] = (
        _try_hier_any_dst(snap, meta)
    )
    stages["multipathConsistency"], counts["multipath_rows"] = _time_stage(
        lambda: len(snap.multipath_consistency()),
    )
    stages["searchRoutePolicies"], counts["search_rp_rows"] = _time_stage(
        lambda: len(
            snap.search_route_policies(
                "RM_TO_LEAF",
                "permit",
                prefix="10.1.0.0/16",
                node="spine-01",
            ),
        ),
    )
    stages["compareRoutePolicies"], counts["compare_rp_rows"] = _time_stage(
        lambda: len(
            snap.compare_route_policies(
                "spine-01",
                "RM_TO_LEAF",
                "RM_TO_LEAF_ALT",
            ),
        ),
    )
    stages["detectLoops"], counts["loops"] = _time_stage(
        lambda: len(snap.detect_loops()),
    )

    delta_cfg = (
        pathlib.Path(meta["delta_dir"]) / "configs" / f"{meta['target_branch']}.cfg"
    )
    if delta_cfg.exists():
        t_diff0 = time.perf_counter()
        cand_snap = snap.fork()
        delta_text = delta_cfg.read_text(encoding="utf-8")
        cand_snap.add_device(
            meta["target_branch"],
            NeutralConfig.from_hconfig(
                HConfig.from_text(
                    _detect_platform_from_content(delta_text), delta_text
                ),
            ),
        )
        diff_rows = len(
            snap.differential_reachability(
                cand_snap,
                start_node=meta["start_edge"],
                src_ips=[meta["start_src_prefix"]],
                dst_ips=[meta["target_dst_prefix"]],
                ip_protocols=[6],
                dst_ports=[443],
            ),
        )
        stages["differentialReachability_fork"] = round(
            time.perf_counter() - t_diff0, 4
        )
        counts["diff_reachability_rows"] = diff_rows

    return round(time.perf_counter() - t0, 4), stages, counts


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
        report["warm_p50_total_s"] = round(statistics.median(r[0] for r in warm), 4)
        report["warm_p50_stages_s"] = {
            k: round(statistics.median(r[1][k] for r in warm), 4) for k in cold_stages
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


def _run_batfish_once(  # ruff: ignore[too-many-arguments]
    bf_session: object,
    header_constraints_cls: object,
    bgp_constraints_cls: object,
    snapshot_dir: pathlib.Path,
    snap_name: str,
    *,
    heavy: bool = False,
) -> tuple[float, dict[str, float], dict[str, object]]:
    bf: object = bf_session
    t0 = time.perf_counter()
    bf.init_snapshot(str(snapshot_dir), name=snap_name, overwrite=True)  # type: ignore[attr-defined]
    stages: dict[str, float] = {"init_snapshot": round(time.perf_counter() - t0, 4)}
    counts: dict[str, object] = {}

    if heavy:
        t_dp0 = time.perf_counter()
        bf.generate_dataplane()  # type: ignore[attr-defined]
        stages["dataplane_converge"] = round(time.perf_counter() - t_dp0, 4)
        stages["routes"], counts["routes"] = _time_stage(
            lambda: len(bf.q.routes().answer().frame()),  # type: ignore[attr-defined]
        )
        stages["filterLineReachability"], counts["shadowed_acl_lines"] = _time_stage(
            lambda: len(bf.q.filterLineReachability().answer().frame()),  # type: ignore[attr-defined]
        )
        stages["testFilters"], counts["test_filters_rows"] = _time_stage(
            lambda: len(
                bf.q.testFilters(  # type: ignore[attr-defined]
                    headers=header_constraints_cls(  # type: ignore[operator]
                        srcIps="10.1.1.10",
                        dstIps="172.30.16.10",
                        ipProtocols=["TCP"],
                        srcPorts="50000",
                        dstPorts="443",
                    ),
                )
                .answer()
                .frame(),
            ),
        )
        stages["reachability"], counts["reachability_rows"] = _time_stage(
            lambda: len(
                bf.q.reachability(  # type: ignore[attr-defined]
                    pathConstraints={"startLocation": "heavy-edge-01"},
                    headers=header_constraints_cls(  # type: ignore[operator]
                        srcIps="10.1.0.0/16",
                        dstIps="172.30.16.0/24",
                        ipProtocols=["TCP"],
                        dstPorts="443",
                    ),
                    actions="SUCCESS",
                )
                .answer()
                .frame(),
            ),
        )
        stages["searchRoutePolicies"], counts["search_rp_rows"] = _time_stage(
            lambda: len(
                bf.q.searchRoutePolicies(  # type: ignore[attr-defined]
                    nodes="heavy-spine-01",
                    policies="RM_ENT_POLICY",
                    action="permit",
                    inputConstraints=bgp_constraints_cls(prefix=["10.2.0.0/16"]),  # type: ignore[operator]
                )
                .answer()
                .frame(),
            ),
        )
        stages["compareRoutePolicies"], counts["compare_rp_rows"] = _time_stage(
            lambda: len(
                bf.q.compareRoutePolicies(  # type: ignore[attr-defined]
                    nodes="heavy-spine-01",
                    policy="RM_ENT_POLICY",
                    referencePolicy="RM_ENT_POLICY_ALT",
                )
                .answer(snapshot=snap_name, reference_snapshot=snap_name)
                .frame(),
            ),
        )
        stages["multipathConsistency"], counts["multipath_rows"] = _time_stage(
            lambda: len(bf.q.multipathConsistency().answer().frame()),  # type: ignore[attr-defined]
        )
        return round(time.perf_counter() - t0, 4), stages, counts

    meta = _load_meta(snapshot_dir)
    stages["layer3Edges"], counts["l3_edges"] = _time_stage(
        lambda: len(bf.q.layer3Edges().answer().frame()),  # type: ignore[attr-defined]
    )
    t_dp0 = time.perf_counter()
    bf.generate_dataplane()  # type: ignore[attr-defined]
    stages["dataplane_converge"] = round(time.perf_counter() - t_dp0, 4)

    stages["routes_spine01"], counts["routes_spine01"] = _time_stage(
        lambda: len(bf.q.routes(nodes="spine-01").answer().frame()),  # type: ignore[attr-defined]
    )
    stages["routes_all"], counts["routes"] = _time_stage(
        lambda: len(bf.q.routes().answer().frame()),  # type: ignore[attr-defined]
    )
    stages["bgpSessionCompatibility"], counts["bgp_compat"] = _time_stage(
        lambda: len(bf.q.bgpSessionCompatibility().answer().frame()),  # type: ignore[attr-defined]
    )
    stages["ospfSessionCompatibility"], counts["ospf_compat"] = _time_stage(
        lambda: len(bf.q.ospfSessionCompatibility().answer().frame()),  # type: ignore[attr-defined]
    )
    stages["filterLineReachability"], counts["shadowed_acl_lines"] = _time_stage(
        lambda: len(bf.q.filterLineReachability().answer().frame()),  # type: ignore[attr-defined]
    )
    stages["testFilters"], counts["test_filters_rows"] = _time_stage(
        lambda: len(
            bf.q.testFilters(  # type: ignore[attr-defined]
                headers=header_constraints_cls(  # type: ignore[operator]
                    srcIps=meta["start_src_ip"],
                    dstIps=meta["target_dst_ip"],
                    ipProtocols=["TCP"],
                    srcPorts="50000",
                    dstPorts="443",
                ),
            )
            .answer()
            .frame(),
        ),
    )

    stages["traceroute"], counts["traceroute_rows"] = _time_stage(
        lambda: len(
            bf.q.traceroute(  # type: ignore[attr-defined]
                startLocation=meta["start_edge"],
                headers=header_constraints_cls(  # type: ignore[operator]
                    srcIps=meta["start_src_ip"],
                    dstIps=meta["target_dst_ip"],
                    ipProtocols=["TCP"],
                    srcPorts="50000",
                    dstPorts="443",
                ),
            )
            .answer()
            .frame(),
        ),
    )

    stages["bidirectionalTraceroute"], counts["bidir_traceroute_rows"] = _time_stage(
        lambda: len(
            bf.q.bidirectionalTraceroute(  # type: ignore[attr-defined]
                startLocation=meta["start_edge"],
                headers=header_constraints_cls(  # type: ignore[operator]
                    srcIps=meta["start_src_ip"],
                    dstIps=meta["target_dst_ip"],
                    ipProtocols=["TCP"],
                    srcPorts="50000",
                    dstPorts="443",
                ),
            )
            .answer()
            .frame(),
        ),
    )
    stages["reachability_single_src"], counts["reachability_single_rows"] = _time_stage(
        lambda: len(
            bf.q.reachability(  # type: ignore[attr-defined]
                pathConstraints={"startLocation": meta["start_edge"]},
                headers=header_constraints_cls(  # type: ignore[operator]
                    srcIps=meta["start_src_prefix"],
                    dstIps=meta["target_dst_prefix"],
                    ipProtocols=["TCP"],
                    dstPorts="443",
                ),
                actions="SUCCESS",
            )
            .answer()
            .frame(),
        ),
    )
    stages["reachability_all_sources"], counts["reachability_all_rows"] = _time_stage(
        lambda: len(
            bf.q.reachability(  # type: ignore[attr-defined]
                headers=header_constraints_cls(  # type: ignore[operator]
                    srcIps="10.0.0.0/8",
                    dstIps=meta["target_dst_prefix"],
                    ipProtocols=["TCP"],
                    dstPorts="443",
                ),
                actions="SUCCESS",
            )
            .answer()
            .frame(),
        ),
    )
    stages["reachability_any_dst"], counts["reachability_any_dst_rows"] = _time_stage(
        lambda: len(
            bf.q.reachability(  # type: ignore[attr-defined]
                pathConstraints={"startLocation": meta["start_edge"]},
                headers=header_constraints_cls(  # type: ignore[operator]
                    srcIps=meta["start_src_ip"],
                    ipProtocols=["TCP"],
                    dstPorts="443",
                ),
                actions="SUCCESS",
            )
            .answer()
            .frame(),
        ),
    )
    stages["multipathConsistency"], counts["multipath_rows"] = _time_stage(
        lambda: len(bf.q.multipathConsistency().answer().frame()),  # type: ignore[attr-defined]
    )
    stages["searchRoutePolicies"], counts["search_rp_rows"] = _time_stage(
        lambda: len(
            bf.q.searchRoutePolicies(  # type: ignore[attr-defined]
                nodes="spine-01",
                policies="RM_TO_LEAF",
                action="permit",
                inputConstraints=bgp_constraints_cls(prefix=["10.1.0.0/16"]),  # type: ignore[operator]
            )
            .answer()
            .frame(),
        ),
    )
    stages["compareRoutePolicies"], counts["compare_rp_rows"] = _time_stage(
        lambda: len(
            bf.q.compareRoutePolicies(  # type: ignore[attr-defined]
                nodes="spine-01",
                policy="RM_TO_LEAF",
                referencePolicy="RM_TO_LEAF_ALT",
            )
            .answer(snapshot=snap_name, reference_snapshot=snap_name)
            .frame(),
        ),
    )
    stages["detectLoops"], counts["loops"] = _time_stage(
        lambda: len(bf.q.detectLoops().answer().frame()),  # type: ignore[attr-defined]
    )

    delta_dir = pathlib.Path(meta["delta_dir"])
    if delta_dir.exists():
        fork_name = f"{snap_name}_fork"
        stages["differentialReachability_fork"], counts["diff_reachability_rows"] = (
            _time_stage(
                lambda: (
                    bf.fork_snapshot(  # type: ignore[attr-defined]
                        base_name=snap_name,
                        name=fork_name,
                        add_files=str(delta_dir),
                        overwrite=True,
                    ),
                    len(
                        bf.q.differentialReachability(  # type: ignore[attr-defined]
                            pathConstraints={"startLocation": meta["start_edge"]},
                            headers=header_constraints_cls(  # type: ignore[operator]
                                srcIps=meta["start_src_prefix"],
                                dstIps=meta["target_dst_prefix"],
                                ipProtocols=["TCP"],
                                dstPorts="443",
                            ),
                        )
                        .answer(snapshot=fork_name, reference_snapshot=snap_name)
                        .frame(),
                    ),
                )[1],
            )
        )

    return round(time.perf_counter() - t0, 4), stages, counts


def run_batfish(
    snapshot_dir: pathlib.Path,
    host: str = "localhost",
    *,
    iterations: int = 1,
    heavy: bool = False,
) -> dict[str, object]:
    """Run ``iterations`` passes on a live Batfish JVM via ``pybatfish``."""
    session_mod = importlib.import_module("pybatfish.client.session")
    datamodel_mod = importlib.import_module("pybatfish.datamodel")
    route_mod = importlib.import_module("pybatfish.datamodel.route")

    bf_session = session_mod.Session(host=host)
    bf_session.set_network(f"bench-{snapshot_dir.name}")
    runs = [
        _run_batfish_once(
            bf_session,
            datamodel_mod.HeaderConstraints,
            route_mod.BgpRouteConstraints,
            snapshot_dir,
            f"snap_{i}",
            heavy=heavy,
        )
        for i in range(iterations)
    ]
    return _summarize_runs("batfish_jvm", runs)


def main() -> None:
    """CLI entrypoint for Tier 1 & Tier 2 apples-to-apples benchmarks."""
    default_dir = pathlib.Path(tempfile.gettempdir()) / "diverse_scale_500"
    parser = argparse.ArgumentParser(
        description="Tier 1 & Tier 2 scale + heavy-policy benchmark for hier_config v4 vs Batfish.",
    )
    parser.add_argument(
        "mode",
        choices=("generate", "generate-heavy", "hier", "batfish"),
    )
    parser.add_argument("--dir", type=pathlib.Path, default=default_dir)
    parser.add_argument("--devices", type=int, default=500)
    parser.add_argument("--iterations", type=int, default=1)
    parser.add_argument("--heavy", action="store_true")
    parser.add_argument("--host", default="localhost")
    args = parser.parse_args()

    if args.mode == "generate":
        result = generate_diverse_snapshot(args.dir, devices=args.devices)
    elif args.mode == "generate-heavy":
        result = generate_heavy_policy_snapshot(args.dir)
    elif args.mode == "hier":
        result = run_hier_config(
            args.dir,
            iterations=args.iterations,
            heavy=args.heavy,
        )
    else:
        result = run_batfish(
            args.dir,
            host=args.host,
            iterations=args.iterations,
            heavy=args.heavy,
        )

    sys.stdout.write(f"{json.dumps(result, indent=2)}\n")


if __name__ == "__main__":
    main()
