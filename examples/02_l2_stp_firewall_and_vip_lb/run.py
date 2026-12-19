"""Scenario 02: L2 RSTP Ring Failover, Stateful Zone Firewall & VIP Load Balancer.

Loads a 3-switch Cisco IOS RSTP ring (``sw1``, ``sw2``, ``sw3``), a zone-based
stateful firewall (``fw1``: ``TRUST`` -> ``DMZ``), a VIP load balancer (``lb1``:
``198.51.100.100:443`` -> IP-SLA tracked backends ``host-z1`` / ``host-z2``),
and ``layer1_topology.json`` from disk, demonstrating:

1. RSTP/STP root election (``sw1``) and loop-breaking port blocking.
2. Zone-based stateful firewall policy and VIP backend pool health inspection.
3. Bidirectional stateful traceroute (both VIP backends accepted) vs. unsolicited
   ``DMZ -> TRUST`` return rejection.
4. L2 trunk shutdown (``sw1:Gi0/2``) with minimal Cisco IOS remediation CLI
   proving automatic RSTP failover without losing VIP reachability.
5. Firewall policy tightening (``TRUST -> DMZ`` deny) and backend IP-SLA health
   tracker failure proving clean fail-closed behavior.
"""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path
from typing import cast

SCENARIO_DIR = Path(__file__).resolve().parent
EXAMPLES_DIR = SCENARIO_DIR.parent
if str(EXAMPLES_DIR) not in sys.path:
    sys.path.insert(0, str(EXAMPLES_DIR))

import _ui as ui  # noqa: E402
from hier_config import HConfig, Platform  # noqa: E402
from hier_config.experimental import (  # noqa: E402
    NetworkSnapshot,
    NeutralConfig,
    Packet,
)

TOPOLOGY_ART = (
    "                 ┌──── sw2 (prio 16384) ────┐",
    "                 │ Gi0/1              Gi0/2 │",
    "  host-a ──▶ sw3 ┴──────────────────────────┴ sw1 (ROOT 4096) ──▶ fw1 (TRUST→DMZ) ──▶ lb1 (VIP .100:443)",
    "  .2.20      (prio 32768)  Gi0/2 ══ Gi0/2                         port1 / port2        ├─▶ host-z1 (:8443)",
    "                                                                                       └─▶ host-z2 (:8443)",
)


def _load_snapshot(
    *,
    sw1_override: HConfig | None = None,
    permit_https: bool = True,
    backends_healthy: bool = True,
) -> NetworkSnapshot:
    configs = SCENARIO_DIR / "configs"
    snap = NetworkSnapshot()
    sw1 = sw1_override or HConfig.from_text(
        Platform.CISCO_IOS,
        (configs / "sw1.cfg").read_text(encoding="utf-8"),
    )
    snap.add_hconfig("sw1", sw1)
    snap.add_hconfig(
        "sw2",
        HConfig.from_text(
            Platform.CISCO_IOS,
            (configs / "sw2.cfg").read_text(encoding="utf-8"),
        ),
    )
    snap.add_hconfig(
        "sw3",
        HConfig.from_text(
            Platform.CISCO_IOS,
            (configs / "sw3.cfg").read_text(encoding="utf-8"),
        ),
    )

    fw_model = cast(
        "dict[str, object]",
        json.loads((configs / "fw1.json").read_text(encoding="utf-8")),
    )
    if not permit_https:
        sec = cast("dict[str, object]", fw_model["security"])
        policies = cast("list[dict[str, object]]", sec["zone_policies"])
        policies[0]["action"] = "deny"
    snap.add_device("fw1", NeutralConfig.from_json(json.dumps(fw_model)))

    lb_model = cast(
        "dict[str, object]",
        json.loads((configs / "lb1.json").read_text(encoding="utf-8")),
    )
    if not backends_healthy:
        routing = cast("dict[str, object]", lb_model["routing"])
        trackers = cast("dict[str, dict[str, object]]", routing["track_objects"])
        for tracker in trackers.values():
            tracker["default_up"] = False
    snap.add_device("lb1", NeutralConfig.from_json(json.dumps(lb_model)))

    l1_doc = cast(
        "dict[str, list[dict[str, dict[str, str]]]]",
        json.loads((SCENARIO_DIR / "layer1_topology.json").read_text(encoding="utf-8")),
    )
    for edge in l1_doc["edges"]:
        n1, n2 = edge["node1"], edge["node2"]
        snap.add_layer1_edge(n1["node"], n1["interface"], n2["node"], n2["interface"])

    snap.add_host(
        "host-a",
        interface="eth0",
        ipv4_addresses=["192.0.2.20/25"],
        gateway_ipv4="192.0.2.1",
    )
    snap.add_host(
        "host-z1",
        interface="eth0",
        ipv4_addresses=["203.0.113.11/24"],
        gateway_ipv4="203.0.113.1",
    )
    snap.add_host(
        "host-z2",
        interface="eth0",
        ipv4_addresses=["203.0.113.12/24"],
        gateway_ipv4="203.0.113.1",
    )
    return snap


def main() -> None:
    """Run Scenario 02: L2 RSTP ring failover, stateful firewall & VIP LB."""
    t_total = time.perf_counter_ns()
    ui.banner(
        "02 · L2 RSTP Ring Failover, Stateful Zone Firewall & VIP Load Balancer",
        "Cisco IOS RSTP · Stateful TRUST→DMZ Firewall · IP-SLA Tracked VIP Pool · Failover Proofs",
        TOPOLOGY_ART,
    )

    # ── Step 1: Load mixed CLI + JSON topology from disk ─────────────────────
    ui.step(1, "Load 3-Switch IOS Ring, Firewall & VIP Load Balancer from Disk")
    t0 = time.perf_counter_ns()
    baseline = _load_snapshot()
    verdict = baseline.unknowns_verdict()
    ui.ok(
        f"Loaded {len(baseline.device_names())} network devices "
        f"({', '.join(baseline.device_names())}) + 3 hosts from "
        f"{ui.cyan(SCENARIO_DIR.name + '/configs/')}",
        ms=ui.ms_since(t0),
    )
    ui.verdict_line("Baseline topology epistemic verdict", verdict)

    # ── Step 2: RSTP root election & loop pruning ────────────────────────────
    ui.step(2, "RSTP/STP Root Election & Loop Pruning (VLAN 10)")
    t1 = time.perf_counter_ns()
    stp_base = baseline.stp_topology(vlans=[10])
    assert all(row["root_bridge"] == "sw1" for row in stp_base.rows())
    blocked = [row for row in stp_base.rows() if row["role"] == "blocked"]
    assert len(blocked) == 1

    stp_rows = []
    for row in stp_base.rows():
        role = str(row["role"])
        role_styled = (
            ui.yellow(role.upper()) if role == "blocked" else ui.green(role.upper())
        )
        fwd_styled = ui.green("YES") if row["forwarding"] else ui.red("BLOCKED")
        stp_rows.append(
            [
                str(row["node"]),
                str(row["interface"]),
                role_styled,
                fwd_styled,
                str(row["root_bridge"]),
            ],
        )
    ui.table(
        ["Switch", "Interface", "STP Role", "Forwarding", "Root Bridge"],
        stp_rows,
        title="Converged RSTP Port States (VLAN 10)",
    )
    blocked_port = f"{blocked[0]['node']}:{blocked[0]['interface']}"
    ui.ok(
        f"Root={ui.bold('sw1')} elected; loop broken by blocking "
        f"{ui.yellow(blocked_port)}",
        ms=ui.ms_since(t1),
    )

    # ── Step 3: Firewall zone policy & VIP pool inspection ───────────────────
    ui.step(3, "Inspect Stateful Firewall Zone Policy & VIP Load Balancer")
    t2 = time.perf_counter_ns()
    zones = baseline.zone_policies(nodes=["fw1"])
    vips = baseline.virtual_servers(nodes=["lb1"], vips=["198.51.100.100"])
    vip_row = vips.rows()[0]
    assert vip_row["healthy_members"] == 2

    zone_rows = [
        [
            str(r["node"]),
            str(r["rule_name"]),
            f"{r['src_zones']} -> {r['dst_zones']}",
            ui.green(str(r["action"]).upper())
            if r["action"] == "permit"
            else ui.red(str(r["action"]).upper()),
            ui.cyan("STATEFUL") if r["stateful"] else "STATELESS",
        ]
        for r in zones.rows()
    ]
    ui.table(
        ["Firewall", "Policy Rule", "Zones", "Action", "Mode"],
        zone_rows,
        title="Zone-Based Firewall Policy Matrix (fw1)",
    )
    ui.table(
        ["Load Balancer", "VIP", "Pool", "Healthy Backends", "SNAT"],
        [
            [
                str(vip_row["node"]),
                f"{vip_row['vip']}:{vip_row['vip_port']}",
                str(vip_row["pool"]),
                ui.green(f"{vip_row['healthy_members']}/2 UP"),
                str(vip_row["snat"]),
            ],
        ],
        title="Active VIP Virtual Server (lb1)",
    )
    ui.ok("Zone policy & VIP pool verified", ms=ui.ms_since(t2))

    # ── Step 4: Stateful bidirectional traceroute vs unsolicited DMZ->TRUST ──
    ui.step(4, "Stateful Bidirectional Traceroute vs. Unsolicited Return")
    t3 = time.perf_counter_ns()
    https_to_vip = Packet.tcp(
        "192.0.2.20",
        "198.51.100.100",
        dport=443,
        sport=52000,
        flags="S",
    ).to_flow()
    bidir = baseline.bidirectional_traceroute("host-a", https_to_vip)
    assert len(bidir) == 2
    assert all(row["bidirectional_success"] is True for row in bidir.rows())

    unsolicited = Packet.tcp(
        "198.51.100.2",
        "192.0.2.20",
        dport=443,
        sport=52001,
        flags="S",
    ).to_flow()
    unsolicited_trace = baseline.traceroute("lb1", unsolicited)[0]
    assert unsolicited_trace.disposition == "denied_out"

    bidir_rows = [
        [
            f"VIP Branch #{idx}",
            ui.green(str(r["forward_disposition"]).upper()),
            ui.green(str(r["reverse_disposition"]).upper()),
            ui.bold(ui.green("PASS")),
        ]
        for idx, r in enumerate(bidir.rows(), start=1)
    ]
    bidir_rows.append(
        [
            "Unsolicited DMZ -> TRUST",
            ui.red(unsolicited_trace.disposition.upper()),
            dim_na := ui.dim("n/a"),
            ui.bold(ui.green("BLOCKED")),
        ],
    )
    _ = dim_na
    ui.table(
        ["Probe", "Forward", "Reverse (Stateful)", "Verdict"],
        bidir_rows,
        title="Bidirectional Stateful Verification",
    )
    ui.ok(
        "Both VIP backends pass bidirectionally; unsolicited DMZ -> TRUST denied at fw1",
        ms=ui.ms_since(t3),
    )

    # ── Step 5: L2 Trunk Failure -> RSTP automatic failover ──────────────────
    ui.step(5, "What-If A: L2 Trunk Shutdown (sw1:Gi0/2) -> Automatic RSTP Failover")
    t4 = time.perf_counter_ns()
    sw1_text = (SCENARIO_DIR / "configs" / "sw1.cfg").read_text(encoding="utf-8")
    sw1_base = HConfig.from_text(Platform.CISCO_IOS, sw1_text)
    sw1_intended = HConfig.from_text(
        Platform.CISCO_IOS,
        sw1_text.replace(
            "interface GigabitEthernet0/2\n"
            " switchport mode trunk\n"
            " switchport trunk allowed vlan 10\n"
            " no shutdown",
            "interface GigabitEthernet0/2\n"
            " switchport mode trunk\n"
            " switchport trunk allowed vlan 10\n"
            " shutdown",
        ),
    )
    rem_cli = sw1_base.remediation(sw1_intended)
    after_l2_fail = _load_snapshot(sw1_override=sw1_intended)
    stp_fail = after_l2_fail.stp_topology(vlans=[10])
    assert all(row["forwarding"] is True for row in stp_fail.rows())
    failover_traces = after_l2_fail.traceroute("host-a", https_to_vip)
    assert len(failover_traces) == 2
    assert all(t.disposition == "accepted" for t in failover_traces)

    ui.cli_block("Injected L2 Failure CLI (sw1):", "\n".join(rem_cli.to_lines()))
    ui.ok(
        f"RSTP unblocked backup port ({len(stp_fail)} active ports, all forwarding=True); "
        f"both VIP backends remain {ui.green('ACCEPTED')} via "
        f"{ui.cyan(' -> '.join(failover_traces[0].hops))}",
        ms=ui.ms_since(t4),
    )

    # ── Step 6: Firewall Lockdown & Backend Health Failure ───────────────────
    ui.step(6, "What-If B: Firewall Lockdown & Backend IP-SLA Health Failure")
    t5 = time.perf_counter_ns()
    after_fw_lock = _load_snapshot(permit_https=False)
    fw_trace = after_fw_lock.traceroute("host-a", https_to_vip)[0]
    assert fw_trace.disposition == "denied_out"

    after_health_fail = _load_snapshot(backends_healthy=False)
    degraded_vips = after_health_fail.virtual_servers(nodes=["lb1"])
    assert degraded_vips.rows()[0]["healthy_members"] == 0
    health_traces = after_health_fail.traceroute("host-a", https_to_vip)
    assert all(not t.is_accepted for t in health_traces)

    ui.table(
        ["Failure Scenario", "Path / State", "Disposition"],
        [
            [
                "Firewall TRUST -> DMZ deny",
                " -> ".join(fw_trace.hops),
                ui.red(fw_trace.disposition.upper()),
            ],
            [
                "IP-SLA Health Trackers Down",
                f"web-vip healthy_members={degraded_vips.rows()[0]['healthy_members']}/2",
                ui.red(health_traces[0].disposition.upper()),
            ],
        ],
        title="Fail-Closed Security & Health-Check Verification",
    )
    ui.ok(
        "Firewall tightening and backend health failure both fail closed cleanly",
        ms=ui.ms_since(t5),
    )

    ui.footer("Scenario 02 (L2 RSTP, Stateful Firewall & VIP LB)", ui.ms_since(t_total))


if __name__ == "__main__":
    main()
