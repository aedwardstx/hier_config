"""Scenario 03: Linux Host Traffic Control (tc / ip rule), SD-WAN SLA & Inline NFV IPS.

Loads a Linux host (``configs/linux-a.conf`` parsed via
``NeutralConfig.from_linux_text()``), two SD-WAN overlay edges
(``sdwan1`` / ``sdwan2``), a transparent bump-in-the-wire L2 NFV IPS
(``nfv-ips1``), and ``layer1_topology.json`` from disk, demonstrating:

1. Linux ``tc`` HTB QoS classification comparing EF voice (DSCP 46 -> class 1:10,
   100 Mbps) vs. best-effort traffic (DSCP 0 -> class 1:20, 10 Mbps).
2. SD-WAN SLA path steering (DSCP 46 -> ``mpls`` via ``voice-policy``) and
   transparent L2 NFV service-chain inspection.
3. Baseline end-to-end tracing across the bump-in-the-wire IPS for both HTTPS
   (TCP/443) and C2 (TCP/4444).
4. Zero-router-edit inline IPS blocking of TCP/4444 while preserving TCP/443.
5. Local Linux ``ip rule blackhole`` quarantine dropping traffic on ``linux-a``
   before a single packet leaves ``eth0``.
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
from hier_config.experimental import (  # noqa: E402
    NetworkSnapshot,
    NeutralConfig,
    Packet,
)

TOPOLOGY_ART = (
    "  [Linux HTB + ip rule]    [SD-WAN Site 100]     [L2 NFV IPS Wire]     [SD-WAN Site 200]",
    "  linux-a (192.0.2.10) ──▶ sdwan1 (MPLS/SLA) ──▶ nfv-ips1 (eth1↔eth2) ──▶ sdwan2 ──▶ host-z",
    "  tc class 1:10 (100M)     voice-policy EF=46    rewrite_dscp=46         site 200    198.51.100.50",
)


def _load_snapshot(
    *,
    linux_config_path: Path | None = None,
    block_c2_port: bool = False,
) -> NetworkSnapshot:
    configs = SCENARIO_DIR / "configs"
    linux_path = linux_config_path or (configs / "linux-a.conf")
    snap = NetworkSnapshot()
    snap.add_device(
        "linux-a",
        NeutralConfig.from_linux_text(linux_path.read_text(encoding="utf-8")),
    )
    snap.add_device(
        "sdwan1",
        NeutralConfig.from_json((configs / "sdwan1.json").read_text(encoding="utf-8")),
    )
    snap.add_device(
        "sdwan2",
        NeutralConfig.from_json((configs / "sdwan2.json").read_text(encoding="utf-8")),
    )

    nfv_model = cast(
        "dict[str, object]",
        json.loads((configs / "nfv-ips1.json").read_text(encoding="utf-8")),
    )
    if block_c2_port:
        nfv_model["security"] = {
            "ipv4_acls": {
                "IPS_BLOCK_C2": {
                    "name": "IPS_BLOCK_C2",
                    "lines": [
                        {
                            "name": "drop-c2-4444",
                            "sequence": 10,
                            "action": "deny",
                            "protocol": "tcp",
                            "dst_ports": [{"start": 4444, "end": 4444}],
                        },
                        {
                            "name": "allow-rest",
                            "sequence": 20,
                            "action": "permit",
                            "protocol": "any",
                        },
                    ],
                },
            },
        }
        switching = cast("dict[str, object]", nfv_model["switching"])
        bridges = cast("list[dict[str, object]]", switching["transparent_bridges"])
        bridges[0]["inline_acl"] = "IPS_BLOCK_C2"
    snap.add_device("nfv-ips1", NeutralConfig.from_json(json.dumps(nfv_model)))

    l1_doc = cast(
        "dict[str, list[dict[str, dict[str, str]]]]",
        json.loads((SCENARIO_DIR / "layer1_topology.json").read_text(encoding="utf-8")),
    )
    for edge in l1_doc["edges"]:
        n1, n2 = edge["node1"], edge["node2"]
        snap.add_layer1_edge(n1["node"], n1["interface"], n2["node"], n2["interface"])

    snap.add_host(
        "host-z",
        interface="eth0",
        ipv4_addresses=["198.51.100.50/24"],
        gateway_ipv4="198.51.100.1",
    )
    return snap


def main() -> None:
    """Run Scenario 03: Linux tc QoS, SD-WAN SLA & transparent NFV IPS."""
    t_total = time.perf_counter_ns()
    ui.banner(
        "03 · Linux tc QoS, SD-WAN SLA Overlay & Transparent L2 NFV IPS",
        "NeutralConfig.from_linux_text() · HTB QoS · SD-WAN Color Steering · Inline Bump-in-the-Wire",
        TOPOLOGY_ART,
    )

    # ── Step 1: Parse Linux netlink/tc + SD-WAN + NFV from disk ──────────────
    ui.step(1, "Parse Linux Host, SD-WAN Overlay & Transparent NFV IPS from Disk")
    t0 = time.perf_counter_ns()
    baseline = _load_snapshot()
    linux_lines = (SCENARIO_DIR / "configs" / "linux-a.conf").read_text(
        encoding="utf-8",
    ).strip().splitlines()
    ui.ok(
        f"Parsed {len(linux_lines)} Linux ip/tc lines + 3 structured appliances "
        f"({', '.join(baseline.device_names())}) from {ui.cyan(SCENARIO_DIR.name + '/configs/')}",
        ms=ui.ms_since(t0),
    )
    ui.verdict_line("Baseline service-chain epistemic verdict", baseline.unknowns_verdict())

    # ── Step 2: Linux tc QoS, SD-WAN SLA & NFV chain tables ──────────────────
    ui.step(2, "Inspect Linux tc HTB QoS, SD-WAN SLA Steering & NFV Wire")
    t1 = time.perf_counter_ns()
    qos_ef = baseline.linux_tc_qos(
        "linux-a",
        "eth0",
        "192.0.2.10",
        "198.51.100.50",
        protocol="tcp",
        dst_port=443,
        dscp=46,
    ).rows()[0]
    qos_be = baseline.linux_tc_qos(
        "linux-a",
        "eth0",
        "192.0.2.10",
        "198.51.100.50",
        protocol="tcp",
        dst_port=443,
        dscp=0,
    ).rows()[0]
    ef_rate = qos_ef["rate_bps"]
    be_rate = qos_be["rate_bps"]
    assert qos_ef["class_handle"] == "1:10"
    assert isinstance(ef_rate, int) and ef_rate == 100_000_000
    assert qos_be["class_handle"] == "1:20"
    assert isinstance(be_rate, int) and be_rate == 10_000_000

    sdwan_row = baseline.sdwan_paths(
        src_nodes=["sdwan1"],
        dst_nodes=["sdwan2"],
        dst_ip="198.51.100.50",
        dscp=46,
    ).rows()[0]
    assert sdwan_row["selected_color"] == "mpls"

    nfv_table = baseline.nfv_chains(nodes=["nfv-ips1"])
    assert len(nfv_table) == 2

    ui.table(
        ["Traffic Class", "DSCP", "HTB Class", "Guaranteed Rate", "Priority"],
        [
            [
                ui.green("Voice / EF (0xb8)"),
                "46",
                str(qos_ef["class_handle"]),
                ui.bold(f"{ef_rate // 1_000_000} Mbps"),
                "1 (high)",
            ],
            [
                ui.dim("Best-Effort Default"),
                "0",
                str(qos_be["class_handle"]),
                f"{be_rate // 1_000_000} Mbps",
                "2 (default)",
            ],
        ],
        title="Linux Kernel tc HTB Classification on linux-a:eth0",
    )
    ui.table(
        ["Layer", "Component", "Policy / Chain", "Result"],
        [
            [
                "SD-WAN Overlay",
                "sdwan1 -> sdwan2",
                str(sdwan_row["policy_name"]),
                ui.green(f"selected_color={sdwan_row['selected_color']}"),
            ],
            [
                "L2 NFV Bridge",
                "nfv-ips1 (eth1 <-> eth2)",
                "ips-wire (fail_open=False)",
                ui.cyan(f"{len(nfv_table)} directional paths, rewrite_dscp=46"),
            ],
        ],
        title="Overlay & Inline Service-Chain Posture",
    )
    ui.ok("QoS, SD-WAN SLA & transparent NFV wire verified", ms=ui.ms_since(t1))

    # ── Step 3: Baseline End-to-End Trace ────────────────────────────────────
    ui.step(3, "Baseline End-to-End Trace Through Transparent NFV Wire")
    t2 = time.perf_counter_ns()
    https_flow = Packet.tcp("192.0.2.10", "198.51.100.50", dport=443, sport=53000).to_flow()
    c2_flow = Packet.tcp("192.0.2.10", "198.51.100.50", dport=4444, sport=53001).to_flow()
    base_https = baseline.traceroute("linux-a", https_flow)[0]
    base_c2 = baseline.traceroute("linux-a", c2_flow)[0]
    assert base_https.disposition == "accepted"
    assert base_c2.disposition == "accepted"
    assert "nfv-ips1(default)" in base_https.hops

    ui.table(
        ["Flow", "Traversed Hops", "Disposition"],
        [
            ["HTTPS (TCP/443)", " -> ".join(base_https.hops), ui.green(base_https.disposition.upper())],
            ["C2    (TCP/4444)", " -> ".join(base_c2.hops), ui.yellow(base_c2.disposition.upper())],
        ],
        title="Baseline Data-Plane Traces",
    )
    ui.ok(
        "Both flows traverse bump-in-the-wire nfv-ips1 cleanly before lockdown",
        ms=ui.ms_since(t2),
    )

    # ── Step 4: Inline NFV IPS Lockdown (Zero Router Edits) ──────────────────
    ui.step(4, "What-If A: Transparent NFV IPS Inline ACL (Zero Router Edits)")
    t3 = time.perf_counter_ns()
    after_ips = _load_snapshot(block_c2_port=True)
    ips_c2 = after_ips.traceroute("linux-a", c2_flow)[0]
    ips_https = after_ips.traceroute("linux-a", https_flow)[0]
    assert ips_c2.disposition == "denied_in"
    assert "nfv-ips1(default)" in ips_c2.hops
    assert ips_https.disposition == "accepted"

    ui.table(
        ["Flow", "Traversed Hops", "Disposition"],
        [
            ["C2    (TCP/4444)", " -> ".join(ips_c2.hops), ui.red(ips_c2.disposition.upper())],
            ["HTTPS (TCP/443)", " -> ".join(ips_https.hops), ui.green(ips_https.disposition.upper())],
        ],
        title="Post-IPS Inline ACL Verification (IPS_BLOCK_C2 on nfv-ips1)",
    )
    ui.ok(
        "Inline IPS dropped TCP/4444 at L2 wire without touching router IPs; TCP/443 intact",
        ms=ui.ms_since(t3),
    )

    # ── Step 5: Linux Local ip rule Blackhole Quarantine ─────────────────────
    ui.step(5, "What-If B: Linux Local ip rule Blackhole Quarantine")
    t4 = time.perf_counter_ns()
    after_quar = _load_snapshot(
        linux_config_path=SCENARIO_DIR / "intended" / "linux-a-quarantine.conf",
    )
    quar_trace = after_quar.traceroute("linux-a", https_flow)[0]
    assert quar_trace.disposition == "null_routed"

    ui.cli_block(
        "Injected Linux Policy-Routing Rule (linux-a):",
        "ip rule add pref 50 to 198.51.100.0/24 blackhole",
    )
    ui.ok(
        f"TCP/443 => {ui.red(quar_trace.disposition.upper())} locally at "
        f"{ui.cyan(' -> '.join(quar_trace.hops))} before leaving eth0",
        ms=ui.ms_since(t4),
    )

    ui.footer("Scenario 03 (Linux tc QoS, SD-WAN & NFV IPS)", ui.ms_since(t_total))


if __name__ == "__main__":
    main()
