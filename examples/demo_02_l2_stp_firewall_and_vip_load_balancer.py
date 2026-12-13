"""Demo 2: L2 STP Ring Failover, Stateful Zone Firewall & VIP Load Balancing.

Connects System A (``192.0.2.20``) across a 3-switch RSTP/STP Layer 2 ring
(``sw1``, ``sw2``, ``sw3``) -> Zone-Based Stateful Firewall (``fw1``,
``TRUST`` -> ``DMZ``) -> VIP Load Balancer (``lb1``, VIP ``198.51.100.100:443``)
-> backend servers System Z1 (``203.0.113.11``) and System Z2 (``203.0.113.12``).

Prints incremental stage-by-stage telemetry covering loading, STP election,
stateful zone/VIP tables, bidirectional traces, L2 failover, firewall lockdown,
and backend health-tracker failure.
"""

from __future__ import annotations

import json
import time

from hier_config import HConfig, Platform
from hier_config.experimental import Flow, NetworkSnapshot, NeutralConfig

SW1_BASE = """\
hostname sw1
spanning-tree mode rapid-pvst
spanning-tree vlan 10 priority 4096
vlan 10
 name users
interface GigabitEthernet0/1
 switchport mode trunk
 switchport trunk allowed vlan 10
 no shutdown
!
interface GigabitEthernet0/2
 switchport mode trunk
 switchport trunk allowed vlan 10
 no shutdown
!
interface GigabitEthernet0/3
 no switchport
 ip address 192.0.2.129 255.255.255.252
 no shutdown
!
interface Vlan10
 ip address 192.0.2.1 255.255.255.128
 no shutdown
!
ip route 198.51.100.0 255.255.255.0 192.0.2.130
"""

SW1_LINK_FAIL = SW1_BASE.replace(
    "interface GigabitEthernet0/2\n switchport mode trunk\n switchport trunk allowed vlan 10\n no shutdown",
    "interface GigabitEthernet0/2\n switchport mode trunk\n switchport trunk allowed vlan 10\n shutdown",
)

SW2_BASE = """\
hostname sw2
spanning-tree mode rapid-pvst
spanning-tree vlan 10 priority 16384
vlan 10
 name users
interface GigabitEthernet0/1
 switchport mode trunk
 switchport trunk allowed vlan 10
 no shutdown
!
interface GigabitEthernet0/2
 switchport mode trunk
 switchport trunk allowed vlan 10
 no shutdown
"""

SW3_BASE = """\
hostname sw3
spanning-tree mode rapid-pvst
spanning-tree vlan 10 priority 32768
vlan 10
 name users
interface GigabitEthernet0/1
 switchport mode trunk
 switchport trunk allowed vlan 10
 no shutdown
!
interface GigabitEthernet0/2
 switchport mode trunk
 switchport trunk allowed vlan 10
 no shutdown
!
interface GigabitEthernet0/3
 switchport mode access
 switchport access vlan 10
 no shutdown
"""


def _ms(start_ns: int) -> float:
    return (time.perf_counter_ns() - start_ns) / 1_000_000.0


def _build_firewall(*, permit_https: bool) -> NeutralConfig:
    action = "permit" if permit_https else "deny"
    model = {
        "hostname": "fw1",
        "interfaces": {
            "port1": {
                "name": "port1",
                "enabled": True,
                "ipv4_addresses": ["192.0.2.130/30"],
            },
            "port2": {
                "name": "port2",
                "enabled": True,
                "ipv4_addresses": ["198.51.100.1/24"],
            },
        },
        "static_routes": [
            {
                "vrf": "default",
                "prefix": "192.0.2.0/25",
                "next_hop": {"type": "ip", "address": "192.0.2.129"},
            },
            {
                "vrf": "default",
                "prefix": "198.51.100.100/32",
                "next_hop": {"type": "ip", "address": "198.51.100.2"},
            },
        ],
        "security_zones": {
            "TRUST": {"name": "TRUST", "interfaces": ["port1"]},
            "DMZ": {"name": "DMZ", "interfaces": ["port2"]},
        },
        "zone_policies": [
            {
                "name": "trust-to-dmz-https",
                "src_zones": ["TRUST"],
                "dst_zones": ["DMZ"],
                "src_prefixes": ["192.0.2.0/25"],
                "dst_prefixes": ["198.51.100.0/24"],
                "protocols": ["tcp"],
                "dst_ports": [{"start": 443, "end": 443}],
                "applications": ["HTTPS"],
                "action": action,
                "stateful": True,
                "log": True,
            },
            {
                "name": "dmz-to-trust-deny",
                "src_zones": ["DMZ"],
                "dst_zones": ["TRUST"],
                "action": "deny",
                "stateful": True,
                "log": True,
            },
        ],
    }
    return NeutralConfig.from_json(json.dumps(model))


def _build_load_balancer(*, backends_healthy: bool) -> NeutralConfig:
    model = {
        "hostname": "lb1",
        "interfaces": {
            "Ethernet1": {
                "name": "Ethernet1",
                "enabled": True,
                "ipv4_addresses": ["198.51.100.2/24"],
            },
            "Ethernet2": {
                "name": "Ethernet2",
                "enabled": True,
                "ipv4_addresses": ["203.0.113.1/24"],
            },
        },
        "static_routes": [
            {
                "vrf": "default",
                "prefix": "192.0.2.0/25",
                "next_hop": {"type": "ip", "address": "198.51.100.1"},
            },
        ],
        "track_objects": {
            "1": {
                "id": 1,
                "kind": {
                    "type": "ip_sla_reachability",
                    "sla_id": 1,
                    "target": "203.0.113.11",
                },
                "default_up": backends_healthy,
            },
            "2": {
                "id": 2,
                "kind": {
                    "type": "ip_sla_reachability",
                    "sla_id": 2,
                    "target": "203.0.113.12",
                },
                "default_up": backends_healthy,
            },
        },
        "lb_pools": {
            "web-pool": {
                "name": "web-pool",
                "algorithm": "least_connections",
                "health_monitor": "https",
                "members": [
                    {
                        "address": "203.0.113.11",
                        "port": 8443,
                        "weight": 1,
                        "enabled": True,
                        "track_id": 1,
                    },
                    {
                        "address": "203.0.113.12",
                        "port": 8443,
                        "weight": 1,
                        "enabled": True,
                        "track_id": 2,
                    },
                ],
            },
        },
        "virtual_servers": {
            "web-vip": {
                "name": "web-vip",
                "vrf": "default",
                "vip": "198.51.100.100",
                "vip_port": 443,
                "protocol": 6,
                "pool_name": "web-pool",
                "snat": "automap",
                "enabled": True,
            },
        },
    }
    return NeutralConfig.from_json(json.dumps(model))


def _build_snapshot(
    *,
    sw1_text: str = SW1_BASE,
    permit_https: bool = True,
    backends_healthy: bool = True,
) -> NetworkSnapshot:
    snap = NetworkSnapshot()
    snap.add_hconfig("sw1", HConfig.from_text(Platform.CISCO_IOS, sw1_text))
    snap.add_hconfig("sw2", HConfig.from_text(Platform.CISCO_IOS, SW2_BASE))
    snap.add_hconfig("sw3", HConfig.from_text(Platform.CISCO_IOS, SW3_BASE))
    snap.add_device("fw1", _build_firewall(permit_https=permit_https))
    snap.add_device("lb1", _build_load_balancer(backends_healthy=backends_healthy))

    # 3-switch L2 STP ring
    snap.add_layer1_edge("sw1", "GigabitEthernet0/1", "sw2", "GigabitEthernet0/1")
    snap.add_layer1_edge("sw2", "GigabitEthernet0/2", "sw3", "GigabitEthernet0/1")
    snap.add_layer1_edge("sw1", "GigabitEthernet0/2", "sw3", "GigabitEthernet0/2")
    # Host A on sw3 access port, L3 path sw1 -> fw1 -> lb1 -> backends
    snap.add_layer1_edge("host-a", "eth0", "sw3", "GigabitEthernet0/3")
    snap.add_layer1_edge("sw1", "GigabitEthernet0/3", "fw1", "port1")
    snap.add_layer1_edge("fw1", "port2", "lb1", "Ethernet1")
    snap.add_layer1_edge("lb1", "Ethernet2", "host-z1", "eth0")
    snap.add_layer1_edge("lb1", "Ethernet2", "host-z2", "eth0")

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


def _verify_modifications(https_to_vip: Flow) -> None:
    # Modification A: Shut down active sw1:Gi0/2 trunk -> STP unblocks backup port
    t0 = time.perf_counter_ns()
    after_l2_fail = _build_snapshot(sw1_text=SW1_LINK_FAIL)
    stp_fail = after_l2_fail.stp_topology(vlans=[10])
    assert all(row["forwarding"] is True for row in stp_fail.rows())
    failover_traces = after_l2_fail.traceroute("host-a", https_to_vip)
    assert len(failover_traces) == 2
    assert all(t.disposition == "accepted" for t in failover_traces)
    print(
        f"\n[Stage 5] Modification A: L2 Trunk Shutdown (sw1:Gi0/2) ({_ms(t0):.2f} ms)",
    )
    print(
        f"  - Reconverged STP ports ({len(stp_fail)} active): all forwarding=True "
        "(backup port automatically unblocked)",
    )
    print(
        f"  - Failover traces: {len(failover_traces)} ECMP/VIP branches, "
        f"all ACCEPTED via {' -> '.join(failover_traces[0].hops)}",
    )
    print("  [PASS] Ring failover preserved end-to-end VIP reachability")

    # Modification B1: Tighten firewall zone policy to deny TRUST -> DMZ
    t1 = time.perf_counter_ns()
    after_fw_lock = _build_snapshot(permit_https=False)
    fw_trace = after_fw_lock.traceroute("host-a", https_to_vip)[0]
    assert fw_trace.disposition == "denied_out"
    print(
        f"\n[Stage 6] Modification B1: Firewall Lockdown (TRUST -> DMZ deny) "
        f"({_ms(t1):.2f} ms)",
    )
    print(
        f"  - Path: {' -> '.join(fw_trace.hops)} => {fw_trace.disposition.upper()}",
    )
    print("  [PASS] Firewall policy tightening flipped VIP access to denied_out")

    # Modification B2: Mark backend health trackers down
    t2 = time.perf_counter_ns()
    after_health_fail = _build_snapshot(backends_healthy=False)
    degraded_vips = after_health_fail.virtual_servers(nodes=["lb1"])
    assert degraded_vips.rows()[0]["healthy_members"] == 0
    health_fail_traces = after_health_fail.traceroute("host-a", https_to_vip)
    assert all(not t.is_accepted for t in health_fail_traces)
    print(
        f"\n[Stage 7] Modification B2: Backend IP-SLA Health Trackers Down "
        f"({_ms(t2):.2f} ms)",
    )
    print(
        f"  - VIP web-vip healthy_members={degraded_vips.rows()[0]['healthy_members']}/2 "
        f"=> disposition={health_fail_traces[0].disposition.upper()}",
    )
    print("  [PASS] Unhealthy backend pool cleanly fails closed")


def _verify_baseline_policy_and_traces(
    baseline: NetworkSnapshot,
    https_to_vip: Flow,
) -> None:
    t_sec = time.perf_counter_ns()
    zones = baseline.zone_policies(
        nodes=["fw1"],
        src_zones=["TRUST"],
        dst_zones=["DMZ"],
    )
    assert len(zones) == 1
    assert zones.rows()[0]["action"] == "permit"
    vips = baseline.virtual_servers(nodes=["lb1"], vips=["198.51.100.100"])
    assert len(vips) == 1
    vip_row = vips.rows()[0]
    assert vip_row["healthy_members"] == 2
    print(
        f"\n[Stage 3] Firewall Zone Policies & VIP Pool Inspection "
        f"({_ms(t_sec):.2f} ms)",
    )
    print(
        f"  - fw1 policy: TRUST -> DMZ rule '{zones.rows()[0]['rule_name']}' "
        f"action={zones.rows()[0]['action']} stateful={zones.rows()[0]['stateful']}",
    )
    print(
        f"  - lb1 VIP: {vip_row['vip']}:{vip_row['vip_port']} -> pool "
        f"'{vip_row['pool']}' ({vip_row['healthy_members']} healthy backends, "
        f"snat={vip_row['snat']})",
    )

    t_trace = time.perf_counter_ns()
    bidir = baseline.bidirectional_traceroute("host-a", https_to_vip)
    assert len(bidir) == 2
    assert all(row["bidirectional_success"] is True for row in bidir.rows())
    unsolicited = Flow(
        "198.51.100.2",
        "192.0.2.20",
        ip_protocol=6,
        src_port=52001,
        dst_port=443,
        tcp_flags=2,
    )
    unsolicited_trace = baseline.traceroute("lb1", unsolicited)[0]
    assert unsolicited_trace.disposition == "denied_out"
    print(
        f"\n[Stage 4] Stateful Bidirectional Traceroute vs. Unsolicited Return "
        f"({_ms(t_trace):.2f} ms)",
    )
    for idx, row in enumerate(bidir.rows(), start=1):
        print(
            f"  - VIP branch {idx}: forward={row['forward_disposition']} | "
            f"reverse={row['reverse_disposition']} | "
            f"bidirectional_success={row['bidirectional_success']}",
        )
    print(
        f"  - Unsolicited DMZ -> TRUST probe: "
        f"{unsolicited_trace.disposition.upper()} at "
        f"{' -> '.join(unsolicited_trace.hops)}",
    )
    print("  [PASS] Stateful return accepted; unsolicited DMZ -> TRUST denied")


def main() -> None:
    """Run the L2 STP ring failover, stateful firewall, and VIP LB demonstration."""
    total_start = time.perf_counter_ns()
    print("=== Demo 2: L2 STP Ring Failover, Stateful Firewall & VIP Load Balancer ===")

    t_load = time.perf_counter_ns()
    baseline = _build_snapshot()
    verdict = baseline.unknowns_verdict()
    print(
        f"\n[Stage 1] Load 3-Switch IOS Ring, Firewall & VIP LB ({_ms(t_load):.2f} ms)"
    )
    print(
        f"  - Devices loaded: {baseline.device_names()} "
        "+ hosts ['host-a', 'host-z1', 'host-z2']",
    )
    print("  - Physical L1 links wired: 8 (3-switch ring + access/FW/LB/backends)")
    print(f"  - Unknowns Ledger verdict: '{verdict}'")

    t_stp = time.perf_counter_ns()
    stp_base = baseline.stp_topology(vlans=[10])
    assert all(row["root_bridge"] == "sw1" for row in stp_base.rows())
    blocked_base = [row for row in stp_base.rows() if row["role"] == "blocked"]
    assert len(blocked_base) == 1
    print(f"\n[Stage 2] RSTP/STP Root Election & Loop Pruning ({_ms(t_stp):.2f} ms)")
    for row in stp_base.rows():
        print(
            f"      {row['node']:4s} {row['interface']:18s} "
            f"role={row['role']:10s} forwarding={row['forwarding']} "
            f"(root={row['root_bridge']})",
        )
    print(
        f"  [PASS] Root=sw1 elected; loop prevented by blocking "
        f"{blocked_base[0]['node']}:{blocked_base[0]['interface']}",
    )

    https_to_vip = Flow(
        "192.0.2.20",
        "198.51.100.100",
        ip_protocol=6,
        src_port=52000,
        dst_port=443,
        tcp_flags=2,
    )
    _verify_baseline_policy_and_traces(baseline, https_to_vip)
    _verify_modifications(https_to_vip)
    print(f"\n=== Completed Demo 2 in {_ms(total_start):.2f} ms total ===")


if __name__ == "__main__":
    main()
