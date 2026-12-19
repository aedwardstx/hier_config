"""Scenario 08: Cross-Vendor Config Conversion & Closed-Loop Equivalence Proof.

Ingests a realistic multi-feature Cisco IOS router (``edge-01``), converts it to
**Arista EOS** (and **Juniper Junos**) via ``DeviceConfig.translate_to()``, and
proves:

1. Fail-closed strict safety: ``translate_to(..., audit=False)`` blocks silent
   drops of unmodeled Cisco IOS residual commands.
2. Audited translation (``audit=True``) with explicit ``interface_map`` produces
   a structured ``TranslationReport`` (interface renames, safe drops, manual
   reviews, dropped residual lines) and clean target CLI.
3. Vendor-independent ``semantic_diff()`` compares pre- and post-translation
   intent after re-ingesting the translated Arista EOS config.
4. **Closed-Loop Dataplane Equivalence:** Builds both pre-migration (Cisco IOS)
   and post-migration (Arista EOS) ``Network`` topologies with ``core-peer``,
   verifying identical OSPF adjacencies, HTTPS acceptance, and Telnet ACL denial.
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
    DeviceConfig,
    Network,
    NetworkAuditSuite,
    Packet,
)

TOPOLOGY_ART = (
    "  BEFORE: [Cisco IOS] edge-01 (Gi0/0) ────▶ [Arista EOS] core-peer (Eth1)",
    "             Gi0/1: 192.0.2.1/24 (CORP_INGRESS)      Lo0: 198.51.100.10/32",
    "                             │  translate_to(ARISTA_EOS)",
    "                             ▼",
    "  AFTER:  [Arista EOS] edge-01 (Eth1) ────▶ [Arista EOS] core-peer (Eth1)",
    "             Eth2: 192.0.2.1/24 (CORP_INGRESS)       Lo0: 198.51.100.10/32",
)


def main() -> None:
    """Run Scenario 08: Cross-vendor config conversion & equivalence proof."""
    t_total = time.perf_counter_ns()
    ui.banner(
        "08 · Cross-Vendor Config Conversion & Closed-Loop Equivalence Proof",
        "Cisco IOS -> Arista EOS & Juniper Junos · translate_to() · semantic_diff() · Dataplane Proof",
        TOPOLOGY_ART,
    )

    # ── Step 1: Ingest Cisco IOS config into 3-Ring DeviceConfig ─────────────
    ui.step(1, "Ingest Source Cisco IOS Configuration into DeviceConfig")
    t0 = time.perf_counter_ns()
    ios_text = (SCENARIO_DIR / "configs" / "edge-cisco-ios.cfg").read_text(
        encoding="utf-8"
    )
    core_text = (SCENARIO_DIR / "configs" / "core-peer-eos.cfg").read_text(
        encoding="utf-8"
    )
    ios_device = DeviceConfig.from_text(
        Platform.CISCO_IOS, ios_text, retain_residual=True
    )
    assert ios_device.hostname == "edge-01"
    assert ios_device.has_residuals
    residual_lines = ios_device.residual_config.to_lines()
    ui.ok(
        f"Lowered Cisco IOS {ui.cyan('edge-01')}: "
        f"{len(ios_device.neutral.interfaces)} interfaces modeled, "
        f"{ui.yellow(str(len(residual_lines)))} IOS-only residual line(s) retained",
        ms=ui.ms_since(t0),
    )

    # ── Step 2: Fail-closed strict mode vs audited cross-vendor translation ──
    ui.step(2, "Fail-Closed Strict Check & Audited Translation (IOS -> EOS & Junos)")
    t1 = time.perf_counter_ns()
    eos_iface_map = {
        "GigabitEthernet0/0": "Ethernet1",
        "GigabitEthernet0/1": "Ethernet2",
        "Loopback0": "Loopback0",
    }
    strict_blocked = False
    try:
        ios_device.translate_to(
            Platform.ARISTA_EOS,
            interface_map=eos_iface_map,
            audit=False,
        )
    except ValueError as err:
        strict_blocked = True
        ui.ok(f"Strict mode failed closed as expected: {ui.dim(str(err))}")
    assert strict_blocked

    eos_result = ios_device.translate_to(
        Platform.ARISTA_EOS,
        interface_map=eos_iface_map,
        audit=True,
    )
    junos_result = ios_device.translate_to(
        Platform.JUNIPER_JUNOS,
        interface_map={
            "GigabitEthernet0/0": "ge-0/0/0",
            "GigabitEthernet0/1": "ge-0/0/1",
            "Loopback0": "lo0",
        },
        audit=True,
    )

    eos_text = str(eos_result["rendered_text"])
    junos_text = str(junos_result["rendered_text"])
    renames = eos_result["interface_renames"]
    assert isinstance(renames, dict)
    dropped = eos_result["dropped_residual_lines"]
    assert isinstance(dropped, list)
    assert len(dropped) >= 1

    rename_rows = [[src, "->", dst] for src, dst in renames.items()]
    ui.table(
        ["Cisco IOS Source", "Map", "Arista EOS Target"],
        rename_rows,
        title="Deterministic Interface Rewrite Table",
    )
    report_rows = [
        ["Source Platform", str(eos_result["source_platform"])],
        ["Target Platform", str(eos_result["target_platform"])],
        ["Rendered EOS Lines", str(len(eos_text.splitlines()))],
        ["Rendered Junos Lines", str(len(junos_text.splitlines()))],
        ["Dropped IOS Residuals", ", ".join(str(x) for x in dropped)],
    ]
    ui.table(
        ["Translation Metric", "Value"], report_rows, title="TranslationReport Summary"
    )
    ui.cli_block(
        "Translated Arista EOS Config Preview (first 20 lines):",
        "\n".join(eos_text.splitlines()[:20]),
    )
    ui.ok(
        "Translated edge-01 cleanly to Arista EOS and Juniper Junos", ms=ui.ms_since(t1)
    )

    # ── Step 3: Re-ingest EOS & inspect vendor-independent semantic_diff ─────
    ui.step(3, "Re-Ingest Translated EOS Config & Compute semantic_diff()")
    t2 = time.perf_counter_ns()
    eos_device = DeviceConfig.from_text(
        Platform.ARISTA_EOS, eos_text, retain_residual=True
    )
    assert not eos_device.neutral.undefined_references()
    diff = ios_device.neutral.semantic_diff(eos_device.neutral)

    def _short(val: object) -> str:
        s = "-" if val is None else str(val)
        return s if len(s) <= 44 else f"{s[:41]}..."

    diff_rows = [
        [e.path, e.change_kind, ui.dim(_short(e.before)), ui.cyan(_short(e.after))]
        for e in diff.entries[:8]
    ]
    ui.table(
        ["IR Path", "Change", "Cisco IOS (Before)", "Arista EOS (After)"],
        diff_rows,
        title=f"semantic_diff() Summary ({len(diff)} total entries; showing interface/platform deltas)",
    )
    ui.ok(
        f"Re-ingested Arista EOS config with 0 undefined references ({len(diff)} semantic diff entries audited)",
        ms=ui.ms_since(t2),
    )

    # ── Step 4: Closed-loop dataplane & ACL equivalence proof ────────────────
    ui.step(4, "Closed-Loop Dataplane Reachability & ACL Equivalence Proof")
    t3 = time.perf_counter_ns()
    net_before = Network.from_configs(
        {
            "edge-01": f"!RANCID-CONTENT-TYPE: cisco\n{ios_text}",
            "core-peer": f"!RANCID-CONTENT-TYPE: arista\n{core_text}",
        }
    )
    net_before.topology.add_layer1_edge(
        "edge-01", "GigabitEthernet0/0", "core-peer", "Ethernet1"
    )
    net_after = Network.from_configs(
        {
            "edge-01": f"!RANCID-CONTENT-TYPE: arista\n{eos_text}",
            "core-peer": f"!RANCID-CONTENT-TYPE: arista\n{core_text}",
        }
    )
    net_after.topology.add_layer1_edge("edge-01", "Ethernet1", "core-peer", "Ethernet1")

    https_pkt = Packet.tcp("192.0.2.50", "198.51.100.10", dport=443)
    telnet_pkt = Packet.tcp("192.0.2.50", "198.51.100.10", dport=23)

    before_https = net_before["edge-01"].trace(
        https_pkt, interface="GigabitEthernet0/1"
    )
    after_https = net_after["edge-01"].trace(https_pkt, interface="Ethernet2")
    before_telnet = net_before["edge-01"].trace(
        telnet_pkt, interface="GigabitEthernet0/1"
    )
    after_telnet = net_after["edge-01"].trace(telnet_pkt, interface="Ethernet2")

    assert before_https.accepted and after_https.accepted
    assert (
        before_telnet.traces[0].disposition
        == after_telnet.traces[0].disposition
        == "denied_in"
    )

    # Run identical formal audit suite on both before & after networks
    for label, net in (
        ("Before (Cisco IOS)", net_before),
        ("After (Arista EOS)", net_after),
    ):
        suite = (
            NetworkAuditSuite()
            .assert_ospf_adjacency(
                "ospf_edge_core", "edge-01", "core-peer", expected_area=0
            )
            .assert_no_forwarding_loops("loop_free")
            .assert_zero_undefined_references("zero_undef")
            .assert_network_can_reach(
                "lan_https_to_core",
                "192.0.2.0/24",
                "198.51.100.10/32",
                ip_protocols=[6],
                dst_ports=[443],
            )
            .assert_network_cannot_reach(
                "lan_telnet_blocked",
                "192.0.2.0/24",
                "198.51.100.10/32",
                ip_protocols=[6],
                dst_ports=[23],
            )
        )
        rep = net.audit(suite)
        rep.raise_for_failure()
        total = rep.passed_count + rep.failed_count
        ui.ok(f"{label}: all {rep.passed_count}/{total} audit assertions passed")

    equiv_rows = [
        [
            "HTTPS (TCP/443)",
            ui.green(before_https.traces[0].disposition.upper()),
            ui.green(after_https.traces[0].disposition.upper()),
            ui.green("EQUIVALENT"),
        ],
        [
            "Telnet (TCP/23)",
            ui.red(before_telnet.traces[0].disposition.upper()),
            ui.red(after_telnet.traces[0].disposition.upper()),
            ui.green("EQUIVALENT"),
        ],
    ]
    ui.table(
        ["Probe Flow", "Cisco IOS (Before)", "Arista EOS (After)", "Equivalence"],
        equiv_rows,
        title="Closed-Loop Dataplane & ACL Equivalence Proof",
    )
    ui.ok(
        "100% dataplane reachability & ACL equivalence proven before vs. after migration",
        ms=ui.ms_since(t3),
    )

    ui.footer("Scenario 08 (Cross-Vendor Config Conversion)", ui.ms_since(t_total))


if __name__ == "__main__":
    main()
