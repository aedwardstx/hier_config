"""Demo 2: L2 STP Ring Failover, Stateful Zone Firewall & VIP Load Balancing.

Connects System A (``192.0.2.20``) across a 3-switch RSTP/STP Layer 2 ring
(``sw1``, ``sw2``, ``sw3``) -> Zone-Based Stateful Firewall (``fw1``,
``TRUST`` -> ``DMZ``) -> VIP Load Balancer (``lb1``, VIP ``198.51.100.100:443``)
-> backend servers System Z1 (``203.0.113.11``) and System Z2 (``203.0.113.12``).

Demonstrates:
1. ``stp_topology()`` root bridge election and loop-preventing blocked port, plus
   Modification A (trunk shutdown) causing STP reconvergence while preserving
   end-to-end VIP reachability.
2. ``zone_policies()`` + ``bidirectional_traceroute()`` proving stateful return
   traffic succeeds while unsolicited DMZ -> TRUST traffic is denied.
3. ``virtual_servers()`` + Modification B (firewall lockdown and backend
   health-check tracker failure) flipping VIP reachability from accepted to
   unreachable.
"""

from __future__ import annotations

import json

from hier_config import Flow, HConfig, NetworkSnapshot, NeutralConfig, Platform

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
    after_l2_fail = _build_snapshot(sw1_text=SW1_LINK_FAIL)
    stp_fail = after_l2_fail.stp_topology(vlans=[10])
    assert all(row["forwarding"] is True for row in stp_fail.rows())
    failover_traces = after_l2_fail.traceroute("host-a", https_to_vip)
    assert len(failover_traces) == 2
    assert all(t.disposition == "accepted" for t in failover_traces)
    print(
        "[PASS] Modification A (L2 trunk shutdown): STP reconverged, backup port "
        "unblocked, host-a -> VIP remains accepted",
    )

    # Modification B1: Tighten firewall zone policy to deny TRUST -> DMZ
    after_fw_lock = _build_snapshot(permit_https=False)
    assert (
        after_fw_lock.traceroute("host-a", https_to_vip)[0].disposition == "denied_out"
    )
    print(
        "[PASS] Modification B1 (firewall lockdown): host-a -> VIP flipped to denied_out"
    )

    # Modification B2: Mark backend health trackers down
    after_health_fail = _build_snapshot(backends_healthy=False)
    degraded_vips = after_health_fail.virtual_servers(nodes=["lb1"])
    assert degraded_vips.rows()[0]["healthy_members"] == 0
    health_fail_traces = after_health_fail.traceroute("host-a", https_to_vip)
    assert all(not t.is_accepted for t in health_fail_traces)
    print(
        "[PASS] Modification B2 (backend health trackers down): healthy_members=0, "
        f"host-a -> VIP disposition={health_fail_traces[0].disposition}",
    )


def main() -> None:
    """Run the L2 STP ring failover, stateful firewall, and VIP LB demonstration."""
    print("=== Demo 2: L2 STP Ring Failover, Stateful Firewall & VIP Load Balancer ===")

    baseline = _build_snapshot()
    stp_base = baseline.stp_topology(vlans=[10])
    assert all(row["root_bridge"] == "sw1" for row in stp_base.rows())
    blocked_base = [row for row in stp_base.rows() if row["role"] == "blocked"]
    assert len(blocked_base) == 1
    print(
        f"[PASS] STP baseline: root=sw1, loop-preventing blocked port="
        f"{blocked_base[0]['node']}:{blocked_base[0]['interface']}",
    )

    zones = baseline.zone_policies(
        nodes=["fw1"], src_zones=["TRUST"], dst_zones=["DMZ"]
    )
    assert len(zones) == 1
    assert zones.rows()[0]["action"] == "permit"

    vips = baseline.virtual_servers(nodes=["lb1"], vips=["198.51.100.100"])
    assert len(vips) == 1
    assert vips.rows()[0]["healthy_members"] == 2
    print(
        "[PASS] Firewall zone_policies() and VIP virtual_servers() (2/2 healthy) verified"
    )

    https_to_vip = Flow(
        "192.0.2.20",
        "198.51.100.100",
        ip_protocol=6,
        src_port=52000,
        dst_port=443,
        tcp_flags=2,
    )
    bidir = baseline.bidirectional_traceroute("host-a", https_to_vip)
    assert len(bidir) == 2
    assert all(row["bidirectional_success"] is True for row in bidir.rows())
    print(
        "[PASS] Stateful bidirectional_traceroute: host-a -> VIP 198.51.100.100:443 "
        "balanced across both backends with stateful return accepted",
    )

    unsolicited = Flow(
        "198.51.100.2",
        "192.0.2.20",
        ip_protocol=6,
        src_port=52001,
        dst_port=443,
        tcp_flags=2,
    )
    assert baseline.traceroute("lb1", unsolicited)[0].disposition == "denied_out"
    print("[PASS] Unsolicited DMZ -> TRUST traffic denied_out by stateful firewall")

    _verify_modifications(https_to_vip)


if __name__ == "__main__":
    main()
