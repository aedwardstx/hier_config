"""Diverse 500-device multi-vendor, multi-protocol scale benchmark harness.

Generates a reproducible 500-device 4-vendor (Arista EOS, Cisco NX-OS, Cisco IOS,
Juniper Junos) enterprise topology with OSPF, eBGP, EIGRP, VRFs, route-maps,
prefix-lists, NAT, shadowed ACLs/firewall filters, and static routes, then runs
an identical 9-stage verification workload against either ``hier_config`` v4
(``hier_config.experimental``) or a live Batfish JVM (``pybatfish``).

Usage::

    uv run --no-sync scripts/bench_diverse_scale.py generate --dir /tmp/diverse_scale_500
    /usr/bin/time -l uv run --no-sync scripts/bench_diverse_scale.py hier --dir /tmp/diverse_scale_500
    /usr/bin/time -l .cache/batfish-jvm/venv/bin/python scripts/bench_diverse_scale.py batfish --dir /tmp/diverse_scale_500
"""

from __future__ import annotations

import argparse
import importlib
import json
import pathlib
import shutil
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


def _generate_spines(configs_dir: pathlib.Path) -> int:
    """Write 16 Arista EOS core spine configs (OSPF Area 0 + eBGP + route-maps)."""
    total_lines = 0
    for spine_idx in range(1, 17):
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
            "interface Loopback0",
            f"  ip address 10.255.0.{spine_idx}/32",
        ]
        bgp_nbrs: list[tuple[str, int]] = []
        ospf_nets: list[str] = [f"10.255.0.{spine_idx}/32"]
        eth_idx = 1

        leaf_start = (spine_idx - 1) * 8 + 1
        leaf_end = min(120, spine_idx * 8)
        for leaf_idx in range(leaf_start, leaf_end + 1):
            octet_b = 100 + (leaf_idx // 64)
            octet_c = (leaf_idx % 64) * 4
            lines.extend(
                [
                    f"interface Ethernet{eth_idx}",
                    "  no switchport",
                    f"  ip address 10.{octet_b}.{octet_c}.1/30",
                    "  no shutdown",
                ],
            )
            ospf_nets.append(f"10.{octet_b}.{octet_c}.0/30")
            bgp_nbrs.append((f"10.{octet_b}.{octet_c}.2", 65100 + leaf_idx))
            eth_idx += 1

        branch_start = (spine_idx - 1) * 15 + 1
        branch_end = min(240, spine_idx * 15)
        for branch_idx in range(branch_start, branch_end + 1):
            octet_b = 110 + (branch_idx // 64)
            octet_c = (branch_idx % 64) * 4
            lines.extend(
                [
                    f"interface Ethernet{eth_idx}",
                    "  no switchport",
                    f"  ip address 10.{octet_b}.{octet_c}.1/30",
                    "  no shutdown",
                ],
            )
            ospf_nets.append(f"10.{octet_b}.{octet_c}.0/30")
            bgp_nbrs.append((f"10.{octet_b}.{octet_c}.2", 65300 + branch_idx))
            eth_idx += 1

        edge_start = (spine_idx - 1) * 8 + 1
        edge_end = min(124, spine_idx * 8)
        for edge_idx in range(edge_start, edge_end + 1):
            octet_b = 120 + (edge_idx // 64)
            octet_c = (edge_idx % 64) * 4
            lines.extend(
                [
                    f"interface Ethernet{eth_idx}",
                    "  no switchport",
                    f"  ip address 10.{octet_b}.{octet_c}.1/30",
                    "  no shutdown",
                ],
            )
            ospf_nets.append(f"10.{octet_b}.{octet_c}.0/30")
            bgp_nbrs.append((f"10.{octet_b}.{octet_c}.2", 65600 + edge_idx))
            eth_idx += 1

        prev_spine = 16 if spine_idx == 1 else spine_idx - 1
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


def _generate_dc_leaves(configs_dir: pathlib.Path) -> tuple[int, int, int]:
    """Write 120 Cisco NX-OS DC leaf configs (VRFs, eBGP, OSPF, shadowed ACLs)."""
    total_lines = 0
    total_acls = 0
    total_routes = 0
    for leaf_idx in range(1, 121):
        octet_b = 100 + (leaf_idx // 64)
        octet_c = (leaf_idx % 64) * 4
        lines = [
            "!Command: show running-config",
            f"hostname dc-leaf-{leaf_idx:03d}",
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
                f"  ip address 172.20.{leaf_idx}.1/24",
                "  ip router ospf 1 area 0.0.0.0",
                "  no shutdown",
            ],
        )
        total_acls += 20
        for route_i in range(1, 11):
            lines.append(
                f"ip route 192.168.{leaf_idx}.{route_i * 16}/28 172.20.{leaf_idx}.254",
            )
            total_routes += 1
        lines.extend(
            [
                "router ospf 1",
                f"  router-id 10.254.{leaf_idx // 250}.{leaf_idx % 250 + 1}",
                f"router bgp {65100 + leaf_idx}",
                f"  router-id 10.254.{leaf_idx // 250}.{leaf_idx % 250 + 1}",
                f"  neighbor 10.{octet_b}.{octet_c}.1",
                "    remote-as 65000",
                "    address-family ipv4 unicast",
                "  address-family ipv4 unicast",
                f"    network 172.20.{leaf_idx}.0/24",
            ],
        )
        text = "\n".join((*lines, ""))
        (configs_dir / f"dc-leaf-{leaf_idx:03d}.cfg").write_text(text, encoding="utf-8")
        total_lines += text.count("\n")
    return total_lines, total_acls, total_routes


def _generate_branches(configs_dir: pathlib.Path) -> tuple[int, int, int]:
    """Write 240 Cisco IOS branch configs (OSPF, eBGP, EIGRP, NAT, shadowed ACLs)."""
    total_lines = 0
    total_acls = 0
    total_routes = 0
    for branch_idx in range(1, 241):
        octet_b = 110 + (branch_idx // 64)
        octet_c = (branch_idx % 64) * 4
        lines = [
            f"hostname branch-{branch_idx:03d}",
            "ip access-list extended BRANCH_EDGE_IN",
            " permit tcp 10.0.0.0 0.255.255.255 any eq 443",
            " permit tcp 10.0.0.0 0.255.255.255 any eq 80",
            " permit icmp any any",
        ]
        lines.extend(
            f" permit udp 10.{rule_i}.0.0 0.0.255.255 any eq {5000 + rule_i}"
            for rule_i in range(1, 20)
        )
        lines.extend(
            [
                " deny tcp 10.10.0.0 0.0.255.255 any eq 443",
                " deny ip any any",
                "interface Loopback0",
                f" ip address 10.253.{branch_idx // 250}.{branch_idx % 250 + 1} 255.255.255.255",
                "interface GigabitEthernet0/0",
                f" ip address 10.{octet_b}.{octet_c}.2 255.255.255.252",
                " ip access-group BRANCH_EDGE_IN in",
                " ip nat outside",
                " no shutdown",
                "interface GigabitEthernet0/1",
                f" ip address 172.24.{branch_idx}.1 255.255.255.0",
                " ip nat inside",
                " no shutdown",
                f"ip nat inside source static 172.24.{branch_idx}.10 198.51.100.{branch_idx % 250 + 1}",
                f"ip route 172.25.{branch_idx}.0 255.255.255.0 Null0",
            ],
        )
        total_acls += 24
        for route_i in range(1, 11):
            lines.append(
                f"ip route 172.26.{branch_idx}.{route_i * 16} 255.255.255.240 172.24.{branch_idx}.254",
            )
            total_routes += 1
        lines.extend(
            [
                "router ospf 1",
                f" router-id 10.253.{branch_idx // 250}.{branch_idx % 250 + 1}",
                f" network 10.{octet_b}.{octet_c}.0 0.0.0.3 area 0",
                f" network 172.24.{branch_idx}.0 0.0.0.255 area 0",
                "router eigrp 100",
                f" network 172.24.{branch_idx}.0 0.0.0.255",
                f"router bgp {65300 + branch_idx}",
                f" bgp router-id 10.253.{branch_idx // 250}.{branch_idx % 250 + 1}",
                f" neighbor 10.{octet_b}.{octet_c}.1 remote-as 65000",
                f" network 172.24.{branch_idx}.0 mask 255.255.255.0",
            ],
        )
        text = "\n".join((*lines, ""))
        (configs_dir / f"branch-{branch_idx:03d}.cfg").write_text(
            text,
            encoding="utf-8",
        )
        total_lines += text.count("\n")
    return total_lines, total_acls, total_routes


def _generate_wan_edges(configs_dir: pathlib.Path) -> tuple[int, int, int]:
    """Write 124 Juniper Junos set-format WAN edge configs."""
    total_lines = 0
    total_acls = 0
    total_routes = 0
    for edge_idx in range(1, 125):
        octet_b = 120 + (edge_idx // 64)
        octet_c = (edge_idx % 64) * 4
        lines = [
            f"set system host-name edge-{edge_idx:03d}",
            f"set interfaces lo0 unit 0 family inet address 10.252.0.{edge_idx}/32",
            f"set interfaces ge-0/0/0 unit 0 family inet address 10.{octet_b}.{octet_c}.2/30",
            "set interfaces ge-0/0/0 unit 0 family inet filter input EDGE_FILTER",
            f"set interfaces ge-0/0/1 unit 0 family inet address 172.30.{edge_idx}.1/24",
            f"set routing-options router-id 10.252.0.{edge_idx}",
            f"set routing-options autonomous-system {65600 + edge_idx}",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/0.0",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/1.0",
            "set protocols bgp group EBGP type external",
            f"set protocols bgp group EBGP neighbor 10.{octet_b}.{octet_c}.1 peer-as 65000",
            "set firewall family inet filter EDGE_FILTER term allow-https from protocol tcp",
            "set firewall family inet filter EDGE_FILTER term allow-https from destination-port 443",
            "set firewall family inet filter EDGE_FILTER term allow-https then accept",
            "set firewall family inet filter EDGE_FILTER term allow-icmp from protocol icmp",
            "set firewall family inet filter EDGE_FILTER term allow-icmp then accept",
            "set firewall family inet filter EDGE_FILTER term shadow-https from source-address 10.0.0.0/8",
            "set firewall family inet filter EDGE_FILTER term shadow-https from protocol tcp",
            "set firewall family inet filter EDGE_FILTER term shadow-https from destination-port 443",
            "set firewall family inet filter EDGE_FILTER term shadow-https then discard",
            "set firewall family inet filter EDGE_FILTER term default-allow then accept",
        ]
        total_acls += 4
        for route_i in range(1, 11):
            lines.append(
                f"set routing-options static route 172.31.{edge_idx}.{route_i * 16}/28 "
                f"next-hop 172.30.{edge_idx}.254",
            )
            total_routes += 1
        text = "\n".join((*lines, ""))
        (configs_dir / f"edge-{edge_idx:03d}.cfg").write_text(text, encoding="utf-8")
        total_lines += text.count("\n")
    return total_lines, total_acls, total_routes


def _write_candidate_snapshot(out_dir: pathlib.Path) -> pathlib.Path:
    """Create a sibling candidate snapshot with branch-240 HTTPS permit removed."""
    cand_dir = out_dir.with_name(f"{out_dir.name}_candidate")
    if cand_dir.exists():
        shutil.rmtree(cand_dir)
    shutil.copytree(out_dir, cand_dir)
    branch_240 = cand_dir / "configs" / "branch-240.cfg"
    original = branch_240.read_text(encoding="utf-8")
    updated = original.replace(
        " permit tcp 10.0.0.0 0.255.255.255 any eq 443\n",
        "",
        1,
    )
    branch_240.write_text(updated, encoding="utf-8")
    return cand_dir


def generate_diverse_500_snapshot(out_dir: pathlib.Path) -> dict[str, object]:
    """Generate a 500-device 4-vendor (EOS, NX-OS, IOS, Junos) multi-protocol snapshot."""
    if out_dir.exists():
        shutil.rmtree(out_dir)
    configs_dir = out_dir / "configs"
    configs_dir.mkdir(parents=True)

    spine_lines = _generate_spines(configs_dir)
    leaf_lines, leaf_acls, leaf_routes = _generate_dc_leaves(configs_dir)
    branch_lines, branch_acls, branch_routes = _generate_branches(configs_dir)
    edge_lines, edge_acls, edge_routes = _generate_wan_edges(configs_dir)
    cand_dir = _write_candidate_snapshot(out_dir)

    return {
        "devices": 500,
        "candidate_dir": str(cand_dir),
        "vendors": {
            "arista_eos": 16,
            "cisco_nxos": 120,
            "cisco_ios": 240,
            "juniper_junos": 124,
        },
        "total_lines": spine_lines + leaf_lines + branch_lines + edge_lines,
        "total_acl_lines": leaf_acls + branch_acls + edge_acls,
        "total_static_routes": leaf_routes + branch_routes + edge_routes,
    }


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


def run_hier_config(
    snapshot_dir: pathlib.Path,
    *,
    skip_detect_loops: bool = False,
) -> dict[str, object]:
    """Run the 14-stage apples-to-apples suite on ``hier_config`` v4 PyO3."""
    from hier_config.experimental import (  # ruff: ignore[import-outside-top-level]
        Flow,
        HierConfigExperimentalWarning,
    )

    warnings.filterwarnings("ignore", category=HierConfigExperimentalWarning)

    t0 = time.perf_counter()
    snap = _load_hier_snapshot(snapshot_dir)
    stages: dict[str, float | None] = {
        "load_and_lower": round(time.perf_counter() - t0, 4),
    }
    counts: dict[str, object] = {"devices": len(snap.device_names())}

    stages["layer3Edges"], counts["l3_edges"] = _time_stage(
        lambda: len(snap.edges("layer3")),
    )
    # Filtered single-node routes() triggers full 500-device dataplane convergence
    # while returning only spine-01's RIB (separating convergence from 347k-row dump).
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
        "10.252.0.1",
        "172.24.240.10",
        ip_protocol=6,
        src_port=50000,
        dst_port=443,
    )
    stages["testFilters"], counts["test_filters_rows"] = _time_stage(
        lambda: len(snap.test_filters(flow)),
    )

    t_tr0 = time.perf_counter()
    traces = snap.traceroute("edge-001", flow)
    stages["traceroute"] = round(time.perf_counter() - t_tr0, 4)
    counts["traceroute_rows"] = len(traces)
    counts["traceroute_disp"] = traces[0].disposition if traces else "none"
    counts["traceroute_hops"] = len(traces[0].hops) if traces else 0

    stages["bidirectionalTraceroute"], counts["bidir_traceroute_rows"] = _time_stage(
        lambda: len(snap.bidirectional_traceroute("edge-001", flow)),
    )

    stages["reachability_single_src"], counts["reachability_single_rows"] = _time_stage(
        lambda: len(
            snap.reachability(
                start_node="edge-001",
                src_ips=["10.252.0.0/16"],
                dst_ips=["172.24.240.0/24"],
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
                dst_ips=["172.24.240.0/24"],
                ip_protocols=[6],
                dst_ports=[443],
                actions=["delivered_to_subnet", "accepted"],
            ),
        ),
    )

    if skip_detect_loops:
        stages["detectLoops"] = None
        counts["loops"] = None
    else:
        stages["detectLoops"], counts["loops"] = _time_stage(
            lambda: len(snap.detect_loops()),
        )

    cand_dir = snapshot_dir.with_name(f"{snapshot_dir.name}_candidate")
    if cand_dir.exists():
        t_diff0 = time.perf_counter()
        cand_snap = _load_hier_snapshot(cand_dir)
        diff_rows = len(
            snap.differential_reachability(
                cand_snap,
                start_node="edge-001",
                src_ips=["10.252.0.0/16"],
                dst_ips=["172.24.240.0/24"],
                ip_protocols=[6],
                dst_ports=[443],
            ),
        )
        stages["differentialReachability"] = round(time.perf_counter() - t_diff0, 4)
        counts["diff_reachability_rows"] = diff_rows

    return {
        "engine": "hier_config_v4_pyo3",
        "total_s": round(time.perf_counter() - t0, 4),
        "stages_s": stages,
        "counts": counts,
    }


def run_batfish(
    snapshot_dir: pathlib.Path,
    host: str = "localhost",
) -> dict[str, object]:
    """Run the matching 14-stage apples-to-apples suite on a live Batfish JVM."""
    session_mod = importlib.import_module("pybatfish.client.session")
    datamodel_mod = importlib.import_module("pybatfish.datamodel")
    header_constraints_cls = datamodel_mod.HeaderConstraints

    bf_session = session_mod.Session(host=host)
    bf_session.set_network("diverse-scale-500")

    t0 = time.perf_counter()
    bf_session.init_snapshot(str(snapshot_dir), name="diverse500", overwrite=True)
    stages: dict[str, float] = {
        "init_snapshot": round(time.perf_counter() - t0, 4),
    }
    counts: dict[str, object] = {}

    stages["layer3Edges"], counts["l3_edges"] = _time_stage(
        lambda: len(bf_session.q.layer3Edges().answer().frame()),
    )
    t_dp0 = time.perf_counter()
    bf_session.generate_dataplane()
    stages["dataplane_converge"] = round(time.perf_counter() - t_dp0, 4)

    stages["routes_spine01"], counts["routes_spine01"] = _time_stage(
        lambda: len(bf_session.q.routes(nodes="spine-01").answer().frame()),
    )
    stages["routes_all"], counts["routes"] = _time_stage(
        lambda: len(bf_session.q.routes().answer().frame()),
    )
    stages["bgpSessionCompatibility"], counts["bgp_compat"] = _time_stage(
        lambda: len(bf_session.q.bgpSessionCompatibility().answer().frame()),
    )
    stages["ospfSessionCompatibility"], counts["ospf_compat"] = _time_stage(
        lambda: len(bf_session.q.ospfSessionCompatibility().answer().frame()),
    )
    stages["filterLineReachability"], counts["shadowed_acl_lines"] = _time_stage(
        lambda: len(bf_session.q.filterLineReachability().answer().frame()),
    )
    stages["testFilters"], counts["test_filters_rows"] = _time_stage(
        lambda: len(
            bf_session.q.testFilters(
                headers=header_constraints_cls(
                    srcIps="10.252.0.1",
                    dstIps="172.24.240.10",
                    ipProtocols=["TCP"],
                    srcPorts="50000",
                    dstPorts="443",
                ),
            )
            .answer()
            .frame(),
        ),
    )

    t_tr0 = time.perf_counter()
    tr_df = (
        bf_session.q.traceroute(
            startLocation="edge-001",
            headers=header_constraints_cls(
                srcIps="10.252.0.1",
                dstIps="172.24.240.10",
                ipProtocols=["TCP"],
                srcPorts="50000",
                dstPorts="443",
            ),
        )
        .answer()
        .frame()
    )
    stages["traceroute"] = round(time.perf_counter() - t_tr0, 4)
    counts["traceroute_rows"] = len(tr_df)
    if len(tr_df) > 0 and len(tr_df["Traces"].iloc[0]) > 0:
        first_trace = tr_df["Traces"].iloc[0][0]
        counts["traceroute_disp"] = str(first_trace.disposition)
        counts["traceroute_hops"] = len(first_trace.hops)

    stages["bidirectionalTraceroute"], counts["bidir_traceroute_rows"] = _time_stage(
        lambda: len(
            bf_session.q.bidirectionalTraceroute(
                startLocation="edge-001",
                headers=header_constraints_cls(
                    srcIps="10.252.0.1",
                    dstIps="172.24.240.10",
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
            bf_session.q.reachability(
                pathConstraints={"startLocation": "edge-001"},
                headers=header_constraints_cls(
                    srcIps="10.252.0.0/16",
                    dstIps="172.24.240.0/24",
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
            bf_session.q.reachability(
                headers=header_constraints_cls(
                    srcIps="10.0.0.0/8",
                    dstIps="172.24.240.0/24",
                    ipProtocols=["TCP"],
                    dstPorts="443",
                ),
                actions="SUCCESS",
            )
            .answer()
            .frame(),
        ),
    )
    stages["detectLoops"], counts["loops"] = _time_stage(
        lambda: len(bf_session.q.detectLoops().answer().frame()),
    )

    cand_dir = snapshot_dir.with_name(f"{snapshot_dir.name}_candidate")
    if cand_dir.exists():
        t_diff0 = time.perf_counter()
        bf_session.init_snapshot(
            str(cand_dir),
            name="diverse500_candidate",
            overwrite=True,
        )
        diff_df = (
            bf_session.q.differentialReachability(
                pathConstraints={"startLocation": "edge-001"},
                headers=header_constraints_cls(
                    srcIps="10.252.0.0/16",
                    dstIps="172.24.240.0/24",
                    ipProtocols=["TCP"],
                    dstPorts="443",
                ),
            )
            .answer(snapshot="diverse500_candidate", reference_snapshot="diverse500")
            .frame()
        )
        stages["differentialReachability"] = round(time.perf_counter() - t_diff0, 4)
        counts["diff_reachability_rows"] = len(diff_df)

    return {
        "engine": "batfish_jvm",
        "total_s": round(time.perf_counter() - t0, 4),
        "stages_s": stages,
        "counts": counts,
    }


def main() -> None:
    """CLI entrypoint for generating and running the 500-device diverse benchmark."""
    default_dir = pathlib.Path(tempfile.gettempdir()) / "diverse_scale_500"
    parser = argparse.ArgumentParser(
        description="Diverse 500-device 4-vendor benchmark for hier_config v4 vs Batfish.",
    )
    parser.add_argument("mode", choices=("generate", "hier", "batfish"))
    parser.add_argument(
        "--dir",
        type=pathlib.Path,
        default=default_dir,
        help=f"Snapshot directory (default: {default_dir})",
    )
    parser.add_argument(
        "--host",
        default="localhost",
        help="Batfish coordinator hostname (batfish mode only)",
    )
    parser.add_argument(
        "--skip-detect-loops",
        action="store_true",
        help="Skip detectLoops in hier mode (for isolating stages 1-8)",
    )
    args = parser.parse_args()

    if args.mode == "generate":
        result = generate_diverse_500_snapshot(args.dir)
    elif args.mode == "hier":
        result = run_hier_config(
            args.dir,
            skip_detect_loops=args.skip_detect_loops,
        )
    else:
        result = run_batfish(args.dir, host=args.host)

    sys.stdout.write(f"{json.dumps(result, indent=2)}\n")


if __name__ == "__main__":
    main()
