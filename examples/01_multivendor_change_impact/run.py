"""Scenario 01: Multi-Vendor OSPF Fabric, Lazy Loading & Zero-Risk Change Impact.

Loads a 4-device multi-vendor repository (Cisco IOS ``leaf-a``, Arista EOS
``core-spine``, Juniper Junos ``edge-z``, plus an unrelated remote site
``branch-lon``) via ``Network.open()`` — lazy by default — and demonstrates:

1. Zero-upfront-parse repository discovery (0/4 devices hydrated on open).
2. Lossless vendor residual round-trip & cross-vendor audit render (IOS -> EOS).
3. Scoped Tier 1/2 L3 adjacency synthesis, OSPF RIB inspection, and concrete
   packet tracing while keeping ``branch-lon`` completely unread on disk.
4. Copy-on-Write ``stage_cli()`` ACL lockdown with symbolic
   ``diff_reachability()``, ``FlowChangeRecord`` diagnostics, ``NetworkAuditSuite``,
   and minimal Cisco IOS remediation + rollback CLI generation.
5. Copy-on-Write ``stage_cli()`` OSPF transit withdrawal on ``core-spine`` with
   Arista EOS remediation CLI and ``NO_ROUTE`` verification.
"""

from __future__ import annotations

import sys
import time
from pathlib import Path

SCENARIO_DIR = Path(__file__).resolve().parent
EXAMPLES_DIR = SCENARIO_DIR.parent
if str(EXAMPLES_DIR) not in sys.path:
    sys.path.insert(0, str(EXAMPLES_DIR))

import _ui as ui  # noqa: E402
from hier_config import Platform  # noqa: E402
from hier_config.experimental import (  # noqa: E402
    Network,
    NetworkAuditSuite,
    Packet,
    Traffic,
    Verdict,
)

TOPOLOGY_ART = (
    "  [Cisco IOS]               [Arista EOS]              [Juniper Junos]",
    "  leaf-a (Gi0/0: .2.1) ───▶ core-spine (Eth1/Eth2) ──▶ edge-z (ge-0/0/1: .100.1)",
    "  192.0.2.0/25              192.0.2.128/30             203.0.113.0/30  198.51.100.0/24",
    "                                                                        (branch-lon unread)",
)


def main() -> None:
    """Run Scenario 01: Multi-vendor OSPF fabric & zero-risk change impact."""
    t_total = time.perf_counter_ns()
    ui.banner(
        "01 · Multi-Vendor Fabric, Lazy Loading & Zero-Risk Change Verification",
        "Cisco IOS + Arista EOS + Juniper Junos · Network.open() · CoW stage_cli() · Symbolic Diff",
        TOPOLOGY_ART,
    )

    # ── Step 1: Lazy directory open ──────────────────────────────────────────
    ui.step(1, "Open Multi-Vendor Config Repository (Lazy by Default)")
    t0 = time.perf_counter_ns()
    net = Network.open(SCENARIO_DIR)
    stats0 = net.stats()
    assert len(net) == 4
    assert stats0.hydrated_devices == 0
    assert "branch-lon" in net
    ui.ok(
        f"Indexed {len(net)} devices from {ui.cyan(SCENARIO_DIR.name + '/configs/')} "
        f"+ {ui.cyan('layer1_topology.json')} without parsing a single config",
        ms=ui.ms_since(t0),
    )
    ui.hydration_gauge(
        stats0.hydrated_devices,
        stats0.total_devices,
        "zero disk reads until first query",
    )

    # ── Step 2: Lossless vendor residual round-trip & cross-vendor audit ─────
    ui.step(2, "Lossless Residual Preservation & Cross-Vendor Audit (IOS -> EOS)")
    t1 = time.perf_counter_ns()
    leaf = net["leaf-a"]
    neutral_leaf = leaf.model
    assert neutral_leaf.has_residuals is True
    roundtripped = neutral_leaf.to_hconfig(Platform.CISCO_IOS)
    assert "service timestamps debug datetime msec" in roundtripped.to_lines()
    eos_rendered, dropped = neutral_leaf.to_hconfig_with_audit(Platform.ARISTA_EOS)
    assert dropped is not None
    ui.ok(
        f"Cisco IOS round-trip preserved vendor residual "
        f"{ui.yellow('service timestamps debug datetime msec')}",
        ms=ui.ms_since(t1),
    )
    ui.info(
        f"Cross-vendor render (CISCO_IOS -> ARISTA_EOS): "
        f"{ui.bold(str(len(eos_rendered.to_lines())))} EOS lines emitted, "
        f"{ui.yellow(str(len(dropped.to_lines())))} IOS-only residual line(s) audited",
    )

    # ── Step 3: Scoped L3 topology, OSPF sessions & concrete trace ───────────
    ui.step(3, "Scoped Control-Plane Convergence & Baseline HTTPS Trace")
    t2 = time.perf_counter_ns()
    l3_links = net.topology.layer3_links(["leaf-a", "core-spine", "edge-z"])
    ospf_sessions = net.routing.ospf_sessions(["leaf-a", "core-spine", "edge-z"])
    https_pkt = Packet.tcp("192.0.2.10", "198.51.100.10", dport=443)
    base_trace = net["leaf-a"].trace(https_pkt, interface="GigabitEthernet0/0")
    assert base_trace.accepted
    assert not net["branch-lon"].is_hydrated
    stats1 = net.stats()

    seen_pairs: set[tuple[str, str]] = set()
    link_rows: list[list[str]] = []
    for link in l3_links:
        left = f"{link.node1}:{link.interface1} ({link.ip1})"
        right = f"{link.node2}:{link.interface2} ({link.ip2})"
        pair = (min(left, right), max(left, right))
        if pair not in seen_pairs:
            seen_pairs.add(pair)
            link_rows.append([pair[0], "<->", pair[1], link.prefix])
    ui.table(
        ["Endpoint A", "Link", "Endpoint B", "Subnet"],
        link_rows,
        title="Synthesized Multi-Vendor Layer 3 Adjacencies",
    )

    ospf_rows = [
        [
            str(r.get("node", "")),
            str(r.get("interface", "")),
            str(r.get("remote_node", "")),
            str(r.get("remote_interface", "")),
            f"Area {r.get('area', 0)}",
            ui.green(str(r.get("status", "")).upper()),
        ]
        for r in ospf_sessions.rows()
        if str(r.get("status", "")).lower() == "unique_match"
    ]
    ui.table(
        [
            "Local Device",
            "Interface",
            "Remote Device",
            "Remote Iface",
            "Area",
            "Status",
        ],
        ospf_rows,
        title="OSPF Session Compatibility (Tier 1 Scoped)",
    )
    ui.ok(
        f"Baseline HTTPS (TCP/443): {ui.cyan(' -> '.join(base_trace.traces[0].hops))} "
        f"=> {ui.bold(ui.green(base_trace.traces[0].disposition.upper()))}",
        ms=ui.ms_since(t2),
    )
    ui.verdict_line(
        "Path-scoped epistemic verdict (residuals audited, routing/ACL modeled)",
        base_trace.verdict.value,
    )
    ui.hydration_gauge(
        stats1.hydrated_devices,
        stats1.total_devices,
        "branch-lon stayed completely unread on disk!",
    )

    # ── Step 4: Copy-on-Write ACL Lockdown + Symbolic Differential Proof ─────
    ui.step(4, "Candidate 1: CoW ACL Lockdown, Symbolic Diff & Remediation CLI")
    t3 = time.perf_counter_ns()
    lockdown_cfg = (SCENARIO_DIR / "intended" / "leaf-a-lockdown.cfg").read_text(
        encoding="utf-8",
    )
    staged_acl = net.stage({"leaf-a": lockdown_cfg})
    workflow = staged_acl.remediations()["leaf-a"]

    # Symbolic differential reachability: TCP/443 must regress, TCP/80 must stay intact
    https_diff = staged_acl.diff_reachability(
        Traffic.tcp(dport=443, src="192.0.2.0/25", dst="198.51.100.0/24"),
    )
    http_diff = staged_acl.diff_reachability(
        Traffic.tcp(dport=80, src="192.0.2.0/25", dst="198.51.100.0/24"),
    )
    assert https_diff.has_regressions
    http_diff.assert_no_regressions()

    after_https = staged_acl.trace(
        "leaf-a",
        https_pkt,
        interface="GigabitEthernet0/0",
    )
    after_http = staged_acl.trace(
        "leaf-a",
        Packet.tcp("192.0.2.10", "198.51.100.10", dport=80),
        interface="GigabitEthernet0/0",
    )
    assert after_https.traces[0].disposition == "denied_out"
    assert after_http.accepted
    assert not net["branch-lon"].is_hydrated

    # Formal audit suite directly on the staged candidate
    audit_report = staged_acl.audit(
        NetworkAuditSuite()
        .assert_ospf_adjacency(
            "ospf_leaf_core", "leaf-a", "core-spine", expected_area=0
        )
        .assert_ospf_adjacency(
            "ospf_core_edge", "core-spine", "edge-z", expected_area=0
        )
        .assert_no_forwarding_loops("loop_free_fabric"),
    )
    audit_report.raise_for_failure()

    ui.cli_block(
        "Minimal Cisco IOS Remediation CLI (leaf-a):",
        workflow.remediation_config_filtered_text((), ()),
    )
    ui.cli_block(
        "Auto-Generated Rollback CLI (leaf-a):",
        workflow.rollback_config_filtered_text((), ()),
    )
    diff_rows = [
        [
            c.start_location,
            c.flow,
            ui.green(c.reference_disposition),
            ui.red(c.candidate_disposition),
            ui.yellow("REGRESSED"),
        ]
        for c in https_diff.regressions
    ]
    ui.table(
        ["Start", "Flow Space", "Baseline", "Candidate", "Delta"],
        diff_rows,
        title="Symbolic diff_reachability() — FlowChangeRecord Diagnostics",
    )
    ui.ok(
        f"HTTPS (TCP/443) => {ui.red(after_https.traces[0].disposition.upper())} | "
        f"HTTP (TCP/80) => {ui.green(after_http.traces[0].disposition.upper())} "
        f"(0 regressions on TCP/80, 3/3 audit checks passed)",
        ms=ui.ms_since(t3),
    )

    # ── Step 5: Copy-on-Write Incremental CLI Patch on Arista EOS ────────────
    ui.step(5, "Candidate 2: Incremental Arista EOS CLI Patch via stage_cli()")
    t4 = time.perf_counter_ns()
    staged_withdraw = net.stage_cli(
        {"core-spine": "router ospf 1\n no network 203.0.113.0/30 area 0.0.0.0"},
    )
    spine_wf = staged_withdraw.remediations()["core-spine"]
    shut_trace = staged_withdraw.trace(
        "leaf-a",
        https_pkt,
        interface="GigabitEthernet0/0",
    )
    assert shut_trace.traces[0].disposition == "no_route"
    assert isinstance(net["core-spine"].unknowns_verdict(), Verdict)

    ui.cli_block(
        "Minimal Arista EOS Remediation CLI (core-spine):",
        spine_wf.remediation_config_filtered_text((), ()),
    )
    ui.ok(
        f"Withdrawing 203.0.113.0/30 from OSPF on core-spine flipped leaf-a -> "
        f"198.51.100.10 to {ui.red(shut_trace.traces[0].disposition.upper())} at "
        f"{ui.cyan(' -> '.join(shut_trace.traces[0].hops))}",
        ms=ui.ms_since(t4),
    )

    ui.footer("Scenario 01 (Multi-Vendor Fabric & Change Impact)", ui.ms_since(t_total))


if __name__ == "__main__":
    main()
