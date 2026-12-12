"""Demo 1: Multi-Vendor Topology, Remediation/future() & Change-Impact Verification.

Builds a 3-vendor OSPF fabric (Cisco IOS ``leaf-a`` -> Arista EOS ``core-spine`` ->
Juniper Junos ``edge-z``) connecting System A (``192.0.2.10``) to System Z
(``198.51.100.10``), demonstrates lossless vendor residual preservation, and
verifies reachability before and after:

1. An ACL lockdown applied via ``HConfig.remediation()`` + ``HConfig.future()``
   blocking TCP/443 while keeping TCP/80 permitted.
2. An uplink shutdown on ``core-spine`` withdrawing ``198.51.100.0/24``.
"""

from __future__ import annotations

from hier_config import (
    Flow,
    HConfig,
    NetworkAuditSuite,
    NetworkSnapshot,
    NeutralConfig,
    Platform,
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
    neutral_leaf = NeutralConfig.from_hconfig(leaf_a)
    assert neutral_leaf.has_residuals is True
    roundtripped = neutral_leaf.to_hconfig(Platform.CISCO_IOS)
    assert "service timestamps debug datetime msec" in roundtripped.to_lines()
    eos_rendered, dropped_residuals = neutral_leaf.to_hconfig_with_audit(
        Platform.ARISTA_EOS,
    )
    assert dropped_residuals is not None
    assert len(eos_rendered.to_lines()) > 0
    print(
        "[PASS] Lossless residual preservation & cross-vendor audit rendering verified",
    )


def _verify_acl_lockdown(
    baseline: NetworkSnapshot,
    leaf_a: HConfig,
    core_spine: HConfig,
    edge_z: HConfig,
    https_flow: Flow,
) -> None:
    http_flow = Flow(
        "192.0.2.10",
        "198.51.100.10",
        ip_protocol=6,
        src_port=51001,
        dst_port=80,
    )
    leaf_a_intended = HConfig.from_text(Platform.CISCO_IOS, LEAF_A_LOCKDOWN)
    after_acl = _build_snapshot(
        leaf_a.future(leaf_a.remediation(leaf_a_intended)),
        core_spine,
        edge_z,
    )
    diff = baseline.differential_reachability(
        after_acl,
        start_node="host-a",
        dst_ips=["198.51.100.10/32"],
        ip_protocols=[6],
        dst_ports=[443],
    )
    assert any(row["change"] == "decreased" for row in diff.rows())
    assert after_acl.traceroute("host-a", https_flow)[0].disposition == "denied_in"
    assert after_acl.traceroute("host-a", http_flow)[0].disposition == "accepted"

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
        "[PASS] Modification 1 (ACL lockdown): HTTPS denied_in, HTTP accepted, "
        f"differential_reachability flagged {len(diff)} regression row(s)",
    )


def main() -> None:
    """Run the multi-vendor reachability and change-impact demonstration."""
    print("=== Demo 1: Multi-Vendor Reachability & Change-Impact Verification ===")

    leaf_a = HConfig.from_text(Platform.CISCO_IOS, LEAF_A_RUNNING)
    core_spine = HConfig.from_text(Platform.ARISTA_EOS, CORE_SPINE_RUNNING)
    edge_z = HConfig.from_text(Platform.JUNIPER_JUNOS, EDGE_Z_RUNNING)
    _verify_residual_preservation(leaf_a)

    baseline = _build_snapshot(leaf_a, core_spine, edge_z)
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
        f"[PASS] Baseline: host-a -> host-z HTTPS accepted via {baseline_traces[0].hops}",
    )

    _verify_acl_lockdown(baseline, leaf_a, core_spine, edge_z, https_flow)

    # Modification 2: Withdraw OSPF transit link on core-spine via remediation/future
    spine_intended = HConfig.from_text(Platform.ARISTA_EOS, CORE_SPINE_UPLINK_SHUT)
    spine_future = core_spine.future(core_spine.remediation(spine_intended))
    after_shut = _build_snapshot(leaf_a, spine_future, edge_z)

    assert after_shut.traceroute("host-a", https_flow)[0].disposition == "no_route"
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
        "[PASS] Modification 2 (routing withdrawal): 198.51.100.0/24 withdrawn -> no_route",
    )


if __name__ == "__main__":
    main()
