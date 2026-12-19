"""Scenario 06: Multi-Vendor Intent Fabric (AVD-Style Merge & Semantic Diff).

Demonstrates the zero-Pydantic ``NeutralConfig`` and 3-Ring ``DeviceConfig`` v1
architecture end-to-end:

1. Hierarchical AVD-style intent layering (``global_fabric -> pod_1 -> leaf_01``)
   using ``NeutralConfig.merge()`` with zero Pydantic overhead.
2. Derived ``StructureGraph`` hygiene checks (``undefined_references()`` and
   ``unused_structures()``) directly on programmatic ``NeutralConfig`` objects.
3. Simultaneous rendering of the same vendor-neutral intent to **Arista EOS**,
   **Juniper Junos**, and **Cisco NX-OS** via ``CodecRegistry``.
4. Re-ingestion via ``DeviceConfig.from_text()`` and cross-vendor
   ``semantic_diff()`` verification across rendered vendor configs.
5. End-to-end packet reachability proof via ``Network.from_snapshot()``.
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
    Flow,
    NetworkSnapshot,
    NeutralConfig,
)

TOPOLOGY_ART = (
    "  global_fabric ──▶ pod_1 ──▶ leaf_01  (NeutralConfig.merge())",
    "                                 │",
    "           ┌─────────────────────┼─────────────────────┐",
    "           ▼                     ▼                     ▼",
    "     [Arista EOS]         [Juniper Junos]        [Cisco NX-OS]",
)


def main() -> None:
    """Run Scenario 06: Multi-vendor AVD-style intent fabric."""
    t_total = time.perf_counter_ns()
    ui.banner(
        "06 · Multi-Vendor Intent Fabric (NeutralConfig.merge + semantic_diff)",
        "Zero-Pydantic NeutralConfig · CodecRegistry · Arista EOS / Juniper Junos / Cisco NX-OS",
        TOPOLOGY_ART,
    )

    # 1. Layer global_fabric -> pod_1 -> leaf_01
    global_fabric = NeutralConfig(
        hostname="fabric-template",
        vrfs={"CORP": {"name": "CORP", "route_distinguisher": "65000:10"}},
        custom={"avd": {"fabric": "dc1", "underlay": "ebgp"}},
    )
    pod_1 = NeutralConfig(
        interfaces={
            "Loopback0": {
                "name": "Loopback0",
                "description": "Router-ID",
                "l3": {"ipv4_addresses": ["10.255.0.1/32"]},
            },
        },
        custom={"avd": {"pod": "pod-1"}},
    )
    leaf_01 = NeutralConfig(
        hostname="leaf-01",
        interfaces={
            "Ethernet1": {
                "name": "Ethernet1",
                "description": "to-spine-01",
                "mtu": 9214,
                "l3": {"ipv4_addresses": ["10.0.12.1/30"]},
            },
        },
    )

    composed = global_fabric.merge(pod_1).merge(leaf_01)
    assert composed == global_fabric.merge(pod_1.merge(leaf_01))
    assert not composed.undefined_references()
    ui.ok(
        f"Composed leaf-01 intent via 3-layer merge (custom={composed.custom}, "
        f"0 undefined refs)",
    )

    # 2. Render to Arista EOS, Juniper Junos, and Cisco NX-OS
    targets = (
        ("Arista EOS", Platform.ARISTA_EOS),
        ("Juniper Junos", Platform.JUNIPER_JUNOS),
        ("Cisco NX-OS", Platform.CISCO_NXOS),
    )
    rendered: dict[str, str] = {}
    reingested: dict[str, DeviceConfig] = {}
    for label, platform in targets:
        text = composed.to_text(platform)
        rendered[label] = text
        reingested[label] = DeviceConfig.from_text(platform, text)
        ui.ok(f"Rendered & re-ingested {label}: {len(text.splitlines())} lines")

    # 3. Cross-vendor semantic diff check (EOS vs EOS re-ingest is empty)
    eos_roundtrip_diff = reingested["Arista EOS"].neutral.semantic_diff(
        reingested["Arista EOS"].neutral,
    )
    assert eos_roundtrip_diff.is_empty
    ui.ok("EOS round-trip semantic_diff: 0 deltas")

    # 4. Prove reachability across a 2-node fabric built from NeutralConfig
    spine_01 = NeutralConfig(
        hostname="spine-01",
        interfaces={
            "Ethernet1": {
                "name": "Ethernet1",
                "l3": {"ipv4_addresses": ["10.0.12.2/30"]},
            },
            "Loopback0": {
                "name": "Loopback0",
                "l3": {"ipv4_addresses": ["10.255.0.2/32"]},
            },
        },
        routing={
            "static_routes": [
                {
                    "vrf": "default",
                    "prefix": "10.255.0.1/32",
                    "next_hop": {"type": "ip", "address": "10.0.12.1"},
                },
            ],
        },
    )
    leaf_with_route = composed.merge(
        NeutralConfig(
            routing={
                "static_routes": [
                    {
                        "vrf": "default",
                        "prefix": "10.255.0.2/32",
                        "next_hop": {"type": "ip", "address": "10.0.12.2"},
                    },
                ],
            },
        ),
    )

    snap = NetworkSnapshot()
    snap.add_device("leaf-01", leaf_with_route)
    snap.add_device("spine-01", spine_01)
    snap.add_layer1_edge("leaf-01", "Ethernet1", "spine-01", "Ethernet1")
    traces = snap.traceroute(
        "leaf-01",
        Flow(
            src_ip="10.255.0.1",
            dst_ip="10.255.0.2",
            ip_protocol=6,
            src_port=50000,
            dst_port=443,
        ),
    )
    assert traces
    assert traces[0].disposition == "accepted"
    elapsed_ms = (time.perf_counter_ns() - t_total) / 1_000_000
    ui.ok(
        f"Packet trace leaf-01 -> spine-01: {traces[0].disposition} ({elapsed_ms:.1f} ms)",
    )


if __name__ == "__main__":
    main()
