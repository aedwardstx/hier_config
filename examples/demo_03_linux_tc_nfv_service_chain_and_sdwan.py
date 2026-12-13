"""Demo 3: Linux Host Traffic Control (tc / ip rule), Inline L2 NFV Chaining & SD-WAN.

Connects System A (Linux host ``linux-a`` parsed via
``NeutralConfig.from_linux_text()``) -> SD-WAN Edge (``sdwan1``) ->
Transparent Bump-in-the-Wire L2 NFV IPS (``nfv-ips1``) -> Remote SD-WAN Edge
(``sdwan2``) -> System Z (``host-z``, ``198.51.100.50``).

Prints incremental stage-by-stage loading, Linux ``tc`` HTB QoS classification,
SD-WAN SLA path selection, transparent NFV chain traversal, inline IPS blocking,
and local Linux ``ip rule`` quarantine telemetry.
"""

from __future__ import annotations

import json
import time

from hier_config.experimental import Flow, NetworkSnapshot, NeutralConfig

LINUX_A_BASELINE = """\
ip addr add 192.0.2.10/24 dev eth0
ip route add 198.51.100.0/24 via 192.0.2.1 dev eth0
ip rule add pref 100 from 192.0.2.0/24 lookup main
tc qdisc add dev eth0 root handle 1: htb default 20
tc class add dev eth0 parent 1: classid 1:10 htb rate 100mbit ceil 200mbit prio 1
tc class add dev eth0 parent 1: classid 1:20 htb rate 10mbit prio 2
tc filter add dev eth0 protocol ip parent 1: prio 1 flower ip_tos 0xb8 classid 1:10
"""

LINUX_A_QUARANTINE = (
    "ip rule add pref 50 to 198.51.100.0/24 blackhole\n" + LINUX_A_BASELINE
)


def _ms(start_ns: int) -> float:
    return (time.perf_counter_ns() - start_ns) / 1_000_000.0


def _build_sdwan1() -> NeutralConfig:
    model = {
        "hostname": "sdwan1",
        "interfaces": {
            "eth0": {
                "name": "eth0",
                "enabled": True,
                "ipv4_addresses": ["192.0.2.1/24"],
            },
            "eth1": {
                "name": "eth1",
                "enabled": True,
                "ipv4_addresses": ["203.0.113.1/30"],
            },
        },
        "static_routes": [
            {
                "vrf": "default",
                "prefix": "198.51.100.0/24",
                "next_hop": {"type": "ip", "address": "203.0.113.2"},
            },
        ],
        "sdwan_overlay": {
            "site_id": 100,
            "system_ip": "192.0.2.1",
            "tunnel_colors": {"eth1": "mpls", "eth2": "biz-internet"},
            "sla_classes": {
                "voice": {
                    "name": "voice",
                    "max_latency_ms": 50,
                    "max_loss_pct_x100": 100,
                    "max_jitter_ms": 15,
                },
            },
            "path_policies": [
                {
                    "name": "voice-policy",
                    "sla_class": "voice",
                    "match_dscp": 46,
                    "preferred_colors": ["mpls"],
                    "backup_colors": ["biz-internet"],
                },
            ],
        },
    }
    return NeutralConfig.from_json(json.dumps(model))


def _build_sdwan2() -> NeutralConfig:
    model = {
        "hostname": "sdwan2",
        "interfaces": {
            "eth0": {
                "name": "eth0",
                "enabled": True,
                "ipv4_addresses": ["203.0.113.2/30"],
            },
            "eth1": {
                "name": "eth1",
                "enabled": True,
                "ipv4_addresses": ["198.51.100.1/24"],
            },
        },
        "static_routes": [
            {
                "vrf": "default",
                "prefix": "192.0.2.0/24",
                "next_hop": {"type": "ip", "address": "203.0.113.1"},
            },
        ],
        "sdwan_overlay": {
            "site_id": 200,
            "system_ip": "198.51.100.1",
            "tunnel_colors": {"eth0": "mpls", "eth2": "biz-internet"},
            "sla_classes": {
                "voice": {
                    "name": "voice",
                    "max_latency_ms": 50,
                    "max_loss_pct_x100": 100,
                    "max_jitter_ms": 15,
                },
            },
        },
    }
    return NeutralConfig.from_json(json.dumps(model))


def _build_nfv_ips(*, block_c2_port: bool) -> NeutralConfig:
    acls: dict[str, object] = {}
    inline_acl: str | None = None
    if block_c2_port:
        inline_acl = "IPS_BLOCK_C2"
        acls[inline_acl] = {
            "name": inline_acl,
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
        }
    model = {
        "hostname": "nfv-ips1",
        "interfaces": {
            "eth1": {"name": "eth1", "enabled": True},
            "eth2": {"name": "eth2", "enabled": True},
        },
        "ipv4_acls": acls,
        "transparent_bridges": [
            {
                "name": "ips-wire",
                "ingress_iface": "eth1",
                "egress_iface": "eth2",
                "inline_acl": inline_acl,
                "rewrite_dscp": 46,
                "fail_open": False,
            },
        ],
    }
    return NeutralConfig.from_json(json.dumps(model))


def _build_snapshot(
    *,
    linux_text: str = LINUX_A_BASELINE,
    block_c2_port: bool = False,
) -> NetworkSnapshot:
    snap = NetworkSnapshot()
    snap.add_device("linux-a", NeutralConfig.from_linux_text(linux_text))
    snap.add_device("sdwan1", _build_sdwan1())
    snap.add_device("nfv-ips1", _build_nfv_ips(block_c2_port=block_c2_port))
    snap.add_device("sdwan2", _build_sdwan2())

    snap.add_layer1_edge("linux-a", "eth0", "sdwan1", "eth0")
    snap.add_layer1_edge("sdwan1", "eth1", "nfv-ips1", "eth1")
    snap.add_layer1_edge("nfv-ips1", "eth2", "sdwan2", "eth0")
    snap.add_layer1_edge("sdwan2", "eth1", "host-z", "eth0")

    snap.add_host(
        "host-z",
        interface="eth0",
        ipv4_addresses=["198.51.100.50/24"],
        gateway_ipv4="198.51.100.1",
    )
    return snap


def _inspect_baseline_policies(baseline: NetworkSnapshot) -> None:
    t_inspect = time.perf_counter_ns()
    qos_ef = baseline.linux_tc_qos(
        "linux-a",
        "eth0",
        "192.0.2.10",
        "198.51.100.50",
        protocol="tcp",
        dst_port=443,
        dscp=46,
    )
    qos_row = qos_ef.rows()[0]
    rate_bps = qos_row["rate_bps"]
    assert qos_row["class_handle"] == "1:10"
    assert isinstance(rate_bps, int)
    assert rate_bps == 100_000_000

    sdwan_table = baseline.sdwan_paths(
        src_nodes=["sdwan1"],
        dst_nodes=["sdwan2"],
        dst_ip="198.51.100.50",
        dscp=46,
    )
    assert len(sdwan_table) == 1
    sdwan_row = sdwan_table.rows()[0]
    assert sdwan_row["selected_color"] == "mpls"

    nfv_table = baseline.nfv_chains(nodes=["nfv-ips1"])
    assert len(nfv_table) == 2
    print(
        f"\n[Stage 2] Inspect Linux tc QoS, SD-WAN SLA & NFV Chain "
        f"({_ms(t_inspect):.2f} ms)",
    )
    print(
        f"  - linux_tc_qos(EF DSCP=46): class={qos_row['class_handle']} "
        f"rate={rate_bps // 1_000_000} Mbps",
    )
    print(
        f"  - sdwan_paths(sdwan1 -> sdwan2, DSCP=46): "
        f"selected_color='{sdwan_row['selected_color']}' "
        f"(policy='{sdwan_row['policy_name']}')",
    )
    print(
        f"  - nfv_chains(nfv-ips1): {len(nfv_table)} directional bridge entries "
        "(chain='ips-wire', eth1 <-> eth2, rewrite_dscp=46)",
    )


def _verify_modifications(https_flow: Flow, c2_flow: Flow) -> None:
    # Modification A: Transparent NFV IPS blocks TCP/4444 without touching router IPs
    t_ips = time.perf_counter_ns()
    after_ips = _build_snapshot(block_c2_port=True)
    ips_c2 = after_ips.traceroute("linux-a", c2_flow)
    assert ips_c2[0].disposition == "denied_in"
    assert "nfv-ips1(default)" in ips_c2[0].hops
    ips_https = after_ips.traceroute("linux-a", https_flow)
    assert ips_https[0].disposition == "accepted"
    print(
        f"\n[Stage 4] Modification A: Transparent NFV IPS Inline ACL "
        f"({_ms(t_ips):.2f} ms)",
    )
    print("  - Applied inline ACL 'IPS_BLOCK_C2' on nfv-ips1 (zero router edits)")
    print(
        f"  - TCP/4444: {' -> '.join(ips_c2[0].hops)} "
        f"=> {ips_c2[0].disposition.upper()}",
    )
    print(
        f"  - TCP/443:  {' -> '.join(ips_https[0].hops)} "
        f"=> {ips_https[0].disposition.upper()}",
    )
    print("  [PASS] Inline IPS dropped TCP/4444 while preserving TCP/443")

    # Modification B: Linux local ip rule blackhole quarantines 198.51.100.0/24
    t_quar = time.perf_counter_ns()
    after_quarantine = _build_snapshot(linux_text=LINUX_A_QUARANTINE)
    quarantine_traces = after_quarantine.traceroute("linux-a", https_flow)
    assert quarantine_traces[0].disposition == "null_routed"
    print(
        f"\n[Stage 5] Modification B: Linux Local ip rule Quarantine "
        f"({_ms(t_quar):.2f} ms)",
    )
    print("  - Injected: 'ip rule add pref 50 to 198.51.100.0/24 blackhole'")
    print(
        f"  - TCP/443:  {' -> '.join(quarantine_traces[0].hops)} "
        f"=> {quarantine_traces[0].disposition.upper()}",
    )
    print("  [PASS] Traffic dropped locally on linux-a before leaving eth0")


def main() -> None:
    """Run the Linux tc/ip rule, SD-WAN, and transparent NFV IPS demonstration."""
    total_start = time.perf_counter_ns()
    print("=== Demo 3: Linux tc QoS, SD-WAN Overlay & Transparent NFV IPS ===")

    t_load = time.perf_counter_ns()
    baseline = _build_snapshot()
    linux_line_count = len(LINUX_A_BASELINE.strip().splitlines())
    print(
        f"\n[Stage 1] Parse Linux Host, SD-WAN Edges & Inline NFV IPS "
        f"({_ms(t_load):.2f} ms)",
    )
    print(
        f"  - linux-a parsed via NeutralConfig.from_linux_text(): "
        f"{linux_line_count} ip/tc lines (HTB root 1:, 2 classes, flower EF filter)",
    )
    print(
        f"  - Snapshot devices: {baseline.device_names()} + host ['host-z'] "
        f"| Unknowns Ledger verdict: '{baseline.unknowns_verdict()}'",
    )

    _inspect_baseline_policies(baseline)

    t_base = time.perf_counter_ns()
    https_flow = Flow(
        "192.0.2.10",
        "198.51.100.50",
        ip_protocol=6,
        src_port=53000,
        dst_port=443,
    )
    c2_flow = Flow(
        "192.0.2.10",
        "198.51.100.50",
        ip_protocol=6,
        src_port=53001,
        dst_port=4444,
    )
    base_https = baseline.traceroute("linux-a", https_flow)
    assert base_https[0].disposition == "accepted"
    assert "nfv-ips1(default)" in base_https[0].hops
    base_c2 = baseline.traceroute("linux-a", c2_flow)
    assert base_c2[0].disposition == "accepted"
    print(f"\n[Stage 3] Baseline End-to-End Traceroute ({_ms(t_base):.2f} ms)")
    print(
        f"  - TCP/443:  {' -> '.join(base_https[0].hops)} "
        f"=> {base_https[0].disposition.upper()}",
    )
    print(
        f"  - TCP/4444: {' -> '.join(base_c2[0].hops)} "
        f"=> {base_c2[0].disposition.upper()}",
    )
    print("  [PASS] Both flows traverse transparent NFV bump-in-the-wire cleanly")

    _verify_modifications(https_flow, c2_flow)
    print(f"\n=== Completed Demo 3 in {_ms(total_start):.2f} ms total ===")


if __name__ == "__main__":
    main()
