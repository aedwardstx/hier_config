"""Demo 1: Multi-Vendor Topology, Remediation/future() & Change-Impact Verification.

Builds a 3-vendor OSPF fabric (Cisco IOS ``leaf-a`` -> Arista EOS ``core-spine`` ->
Juniper Junos ``edge-z``) connecting System A (``192.0.2.10``) to System Z
(``198.51.100.10``), prints stage-by-stage loading/convergence/verification telemetry,
demonstrates lossless vendor residual preservation, and verifies reachability
before and after:

1. An ACL lockdown applied via ``HConfig.remediation()`` + ``HConfig.future()``
   blocking TCP/443 while keeping TCP/80 permitted.
2. An OSPF transit-network withdrawal on ``core-spine`` removing
   ``198.51.100.0/24`` from ``leaf-a``'s RIB.
"""

from __future__ import annotations

import time

from hier_config import HConfig, Platform
from hier_config.experimental import (
    Flow,
    NetworkAuditSuite,
    NetworkSnapshot,
    NeutralConfig,
    assert_all_flows_accepted,
)

LEAF_A_RUNNING = """\
hostname leaf-a
service timestamps debug datetime msec
interface GigabitEthernet0/0
 ip address 192.0.2.1 255.255.255.128
 no shutdown
!
interface GigabitEthernet0/1
 ip address 192.0.2.129 255.255.255.252
 no shutdown
!
router ospf 1
 network 192.0.2.0 0.0.0.127 area 0
 network 192.0.2.128 0.0.0.3 area 0
"""

LEAF_A_LOCKDOWN = """\
hostname leaf-a
service timestamps debug datetime msec
ip access-list extended BLOCK_HTTPS
 10 deny tcp 192.0.2.0 0.0.0.127 198.51.100.0 0.0.0.255 eq 443
 20 permit ip any any
!
interface GigabitEthernet0/0
 ip address 192.0.2.1 255.255.255.128
 ip access-group BLOCK_HTTPS in
 no shutdown
!
interface GigabitEthernet0/1
 ip address 192.0.2.129 255.255.255.252
 no shutdown
!
router ospf 1
 network 192.0.2.0 0.0.0.127 area 0
 network 192.0.2.128 0.0.0.3 area 0
"""

CORE_SPINE_RUNNING = """\
hostname core-spine
interface Ethernet1
 no switchport
 ip address 192.0.2.130/30
 no shutdown
!
interface Ethernet2
 no switchport
 ip address 203.0.113.1/30
 no shutdown
!
router ospf 1
 network 192.0.2.128/30 area 0.0.0.0
 network 203.0.113.0/30 area 0.0.0.0
"""

CORE_SPINE_UPLINK_SHUT = """\
hostname core-spine
interface Ethernet1
 no switchport
 ip address 192.0.2.130/30
 no shutdown
!
interface Ethernet2
 no switchport
 ip address 203.0.113.1/30
 no shutdown
!
router ospf 1
 network 192.0.2.128/30 area 0.0.0.0
"""

EDGE_Z_RUNNING = """\
set system host-name edge-z
set interfaces ge-0/0/0 unit 0 family inet address 203.0.113.2/30
set interfaces ge-0/0/1 unit 0 family inet address 198.51.100.1/24
set protocols ospf area 0.0.0.0 interface ge-0/0/0.0
set protocols ospf area 0.0.0.0 interface ge-0/0/1.0
"""


def _ms(start_ns: int) -> float:
    return (time.perf_counter_ns() - start_ns) / 1_000_000.0


def _build_snapshot(
    leaf_a: HConfig,
    core_spine: HConfig,
    edge_z: HConfig,
) -> NetworkSnapshot:
    snap = NetworkSnapshot()
    snap.add_hconfig("leaf-a", leaf_a)
    snap.add_hconfig("core-spine", core_spine)
    snap.add_hconfig("edge-z", edge_z)
    snap.add_layer1_edge("host-a", "eth0", "leaf-a", "GigabitEthernet0/0")
    snap.add_layer1_edge("leaf-a", "GigabitEthernet0/1", "core-spine", "Ethernet1")
    snap.add_layer1_edge("core-spine", "Ethernet2", "edge-z", "ge-0/0/0.0")
    snap.add_layer1_edge("edge-z", "ge-0/0/1.0", "host-z", "eth0")
    snap.add_host(
        "host-a",
        interface="eth0",
        ipv4_addresses=["192.0.2.10/25"],
        gateway_ipv4="192.0.2.1",
    )
    snap.add_host(
        "host-z",
        interface="eth0",
        ipv4_addresses=["198.51.100.10/24"],
        gateway_ipv4="198.51.100.1",
    )
    return snap


def _verify_residual_preservation(leaf_a: HConfig) -> None:
    t0 = time.perf_counter_ns()
    neutral_leaf = NeutralConfig.from_hconfig(leaf_a)
    assert neutral_leaf.has_residuals is True
    roundtripped = neutral_leaf.to_hconfig(Platform.CISCO_IOS)
    assert "service timestamps debug datetime msec" in roundtripped.to_lines()
    eos_rendered, dropped_residuals = neutral_leaf.to_hconfig_with_audit(
        Platform.ARISTA_EOS,
    )
    assert dropped_residuals is not None
    assert len(eos_rendered.to_lines()) > 0
    print(f"\n[Stage 1] Parse, Lower & Lossless Residual Round-Trip ({_ms(t0):.2f} ms)")
    print(
        f"  - leaf-a (CISCO_IOS): {len(leaf_a.to_lines())} CLI lines -> "
        f"NeutralConfig + residual ('service timestamps debug datetime msec' preserved)",
    )
    print(
        f"  - Cross-vendor audit render (CISCO_IOS -> ARISTA_EOS): "
        f"{len(eos_rendered.to_lines())} EOS lines emitted, "
        f"{len(dropped_residuals.to_lines())} vendor-specific residual line(s) flagged",
    )


def _print_topology_and_routes(baseline: NetworkSnapshot) -> None:
    t0 = time.perf_counter_ns()
    l3_edges = baseline.edges("layer3").rows()
    verdict = baseline.unknowns_verdict()
    unknowns = baseline.unknowns_ledger().rows()
    print(
        f"\n[Stage 2] Topology Synthesis & Unknowns Ledger ({_ms(t0):.2f} ms)",
    )
    print(
        f"  - Devices loaded: {baseline.device_names()} + hosts ['host-a', 'host-z']",
    )
    print(
        f"  - Synthesized L3 adjacencies: {len(l3_edges)} directed edges "
        f"({len(l3_edges) // 2} bidirectional links)",
    )
    seen_pairs: set[tuple[str, str]] = set()
    for row in l3_edges:
        left = f"{row['node1']}[{row['interface1']}] ({row['ip1']})"
        right = f"{row['node2']}[{row['interface2']}] ({row['ip2']})"
        pair = (min(left, right), max(left, right))
        if pair not in seen_pairs:
            seen_pairs.add(pair)
            print(f"      {pair[0]}  <->  {pair[1]}")
    print(
        f"  - Unknowns Ledger verdict: '{verdict}' "
        f"({len(unknowns)} residual entry/entries inspected)",
    )

    t1 = time.perf_counter_ns()
    routes = baseline.routes().rows()
    ospf_routes = [r for r in routes if r["protocol"] == "ospf"]
    print(f"\n[Stage 3] Control-Plane OSPF Convergence ({_ms(t1):.2f} ms)")
    print(
        f"  - Converged RIB entries: {len(routes)} total "
        f"({len(ospf_routes)} learned via OSPF)",
    )
    for row in ospf_routes:
        print(
            f"      {row['node']:10s}  {row['network']:16s}  "
            f"via {row['next_hop_ip']} ({row['next_hop_interface']}) "
            f"[AD={row['admin_distance']}, metric={row['metric']}]",
        )


def _verify_acl_lockdown(
    baseline: NetworkSnapshot,
    leaf_a: HConfig,
    core_spine: HConfig,
    edge_z: HConfig,
    https_flow: Flow,
) -> None:
    t0 = time.perf_counter_ns()
    http_flow = Flow(
        "192.0.2.10",
        "198.51.100.10",
        ip_protocol=6,
        src_port=51001,
        dst_port=80,
    )
    leaf_a_intended = HConfig.from_text(Platform.CISCO_IOS, LEAF_A_LOCKDOWN)
    remediation = leaf_a.remediation(leaf_a_intended)
    after_acl = _build_snapshot(leaf_a.future(remediation), core_spine, edge_z)
    diff = baseline.differential_reachability(
        after_acl,
        start_node="host-a",
        dst_ips=["198.51.100.10/32"],
        ip_protocols=[6],
        dst_ports=[443],
    )
    assert any(row["change"] == "decreased" for row in diff.rows())
    https_trace = after_acl.traceroute("host-a", https_flow)[0]
    http_trace = after_acl.traceroute("host-a", http_flow)[0]
    assert https_trace.disposition == "denied_in"
    assert http_trace.disposition == "accepted"

    (
        NetworkAuditSuite()
        .assert_network_cannot_reach(
            "https_blocked_after_acl",
            "192.0.2.0/25",
            "198.51.100.0/24",
            ip_protocols=[6],
            dst_ports=[443],
        )
        .assert_network_can_reach(
            "http_still_allowed",
            "192.0.2.0/25",
            "198.51.100.0/24",
            ip_protocols=[6],
            dst_ports=[80],
        )
        .evaluate(after_acl)
        .raise_for_failure()
    )
    print(
        f"\n[Stage 5] Modification 1: ACL Lockdown via remediation() + future() "
        f"({_ms(t0):.2f} ms)",
    )
    print("  - Minimal Cisco IOS remediation generated for leaf-a:")
    for line in remediation.to_lines():
        print(f"      {line}")
    print(
        f"  - HTTPS (TCP/443): {https_trace.disposition.upper()} at "
        f"{' -> '.join(https_trace.hops)}",
    )
    print(
        f"  - HTTP  (TCP/80):  {http_trace.disposition.upper()} via "
        f"{' -> '.join(http_trace.hops)}",
    )
    print(
        f"  - Symbolic differential_reachability(): {len(diff)} regression row(s) "
        f"(change=decreased)",
    )
    print("  [PASS] Audit confirmed HTTPS blocked while HTTP remains permitted")


def _verify_uplink_withdrawal(
    leaf_a: HConfig,
    core_spine: HConfig,
    edge_z: HConfig,
    https_flow: Flow,
) -> None:
    t0 = time.perf_counter_ns()
    spine_intended = HConfig.from_text(Platform.ARISTA_EOS, CORE_SPINE_UPLINK_SHUT)
    spine_rem = core_spine.remediation(spine_intended)
    after_shut = _build_snapshot(leaf_a, core_spine.future(spine_rem), edge_z)

    shut_trace = after_shut.traceroute("host-a", https_flow)[0]
    assert shut_trace.disposition == "no_route"
    (
        NetworkAuditSuite()
        .assert_network_cannot_reach(
            "unreachable_after_uplink_shutdown",
            "192.0.2.0/25",
            "198.51.100.0/24",
        )
        .evaluate(after_shut)
        .raise_for_failure()
    )
    print(
        f"\n[Stage 6] Modification 2: OSPF Transit Withdrawal on core-spine "
        f"({_ms(t0):.2f} ms)",
    )
    print("  - Minimal Arista EOS remediation generated for core-spine:")
    for line in spine_rem.to_lines():
        print(f"      {line}")
    print(
        f"  - HTTPS (TCP/443): {shut_trace.disposition.upper()} at "
        f"{' -> '.join(shut_trace.hops)}",
    )
    print(
        "  [PASS] 198.51.100.0/24 withdrawn from leaf-a RIB -> no_route verified",
    )


def main() -> None:
    """Run the multi-vendor reachability and change-impact demonstration."""
    total_start = time.perf_counter_ns()
    print("=== Demo 1: Multi-Vendor Reachability & Change-Impact Verification ===")

    leaf_a = HConfig.from_text(Platform.CISCO_IOS, LEAF_A_RUNNING)
    core_spine = HConfig.from_text(Platform.ARISTA_EOS, CORE_SPINE_RUNNING)
    edge_z = HConfig.from_text(Platform.JUNIPER_JUNOS, EDGE_Z_RUNNING)
    _verify_residual_preservation(leaf_a)

    baseline = _build_snapshot(leaf_a, core_spine, edge_z)
    _print_topology_and_routes(baseline)

    t_base = time.perf_counter_ns()
    https_flow = Flow(
        "192.0.2.10",
        "198.51.100.10",
        ip_protocol=6,
        src_port=51000,
        dst_port=443,
    )
    baseline_traces = baseline.traceroute("host-a", https_flow)
    assert len(baseline_traces) == 1
    assert baseline_traces[0].disposition == "accepted"
    assert_all_flows_accepted(
        baseline.traceroute_table("host-a", https_flow),
    ).raise_for_failure()

    (
        NetworkAuditSuite()
        .assert_network_can_reach(
            "system_a_reaches_system_z_https",
            "192.0.2.0/25",
            "198.51.100.0/24",
            ip_protocols=[6],
            dst_ports=[443],
        )
        .assert_ospf_adjacency(
            "ospf_leaf_core",
            "leaf-a",
            "core-spine",
            expected_area=0,
        )
        .assert_ospf_adjacency(
            "ospf_core_edge",
            "core-spine",
            "edge-z",
            expected_area=0,
        )
        .assert_no_forwarding_loops("no_loops")
        .evaluate(baseline)
        .raise_for_failure()
    )
    print(
        f"\n[Stage 4] Baseline Traceroute & Symbolic Audit Suite "
        f"({_ms(t_base):.2f} ms)",
    )
    print(
        f"  - Path: {' -> '.join(baseline_traces[0].hops)} "
        f"=> {baseline_traces[0].disposition.upper()}",
    )
    print(
        "  [PASS] 4/4 audit assertions passed "
        "(HTTPS reachability, 2x OSPF area 0 adjacencies, loop-free)",
    )

    _verify_acl_lockdown(baseline, leaf_a, core_spine, edge_z, https_flow)
    _verify_uplink_withdrawal(leaf_a, core_spine, edge_z, https_flow)
    print(f"\n=== Completed Demo 1 in {_ms(total_start):.2f} ms total ===")


if __name__ == "__main__":
    main()
