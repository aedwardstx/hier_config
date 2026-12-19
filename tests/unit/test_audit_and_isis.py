"""Unit tests for `NetworkAuditSuite`, `AuditReport`, `AuditFinding`, and IS-IS/BGP/OSPF sessions."""

from __future__ import annotations

import json

import pytest

from hier_config import HConfig, Platform
from hier_config import experimental as hier_experimental
from hier_config.experimental import (
    AuditFinding,
    AuditReport,
    NetworkAuditSuite,
    NetworkSnapshot,
)
from hier_config.experimental.questions import AuditFinding as QuestionsAuditFinding
from hier_config.experimental.questions import AuditReport as QuestionsAuditReport
from hier_config.experimental.questions import (
    NetworkAuditSuite as QuestionsNetworkAuditSuite,
)


def _isis_reachability_snapshot(*, block_z: bool = False) -> NetworkSnapshot:
    r1 = HConfig.from_lines(
        Platform.CISCO_IOS,
        (
            "hostname r1",
            "interface Loopback0",
            " ip address 192.0.2.1 255.255.255.128",
            " ip router isis",
            " no shutdown",
            "interface GigabitEthernet0/0",
            " ip address 192.0.2.253 255.255.255.252",
            " ip router isis",
            " isis network point-to-point",
            " no shutdown",
            "router isis",
            " net 49.0001.0000.0000.0001.00",
            " is-type level-1-2",
            " passive-interface Loopback0",
        ),
    )
    r2_lines = [
        "hostname r2",
        "ip access-list extended EDGE_IN",
        " deny ip 192.0.2.0 0.0.0.127 203.0.113.0 0.0.0.255",
        *([" deny ip 192.0.2.0 0.0.0.127 198.51.100.0 0.0.0.255"] if block_z else []),
        " permit ip any any",
        "interface Loopback0",
        " ip address 198.51.100.1 255.255.255.0",
        " ip router isis",
        " no shutdown",
        "interface Loopback1",
        " ip address 203.0.113.1 255.255.255.0",
        " ip router isis",
        " no shutdown",
        "interface GigabitEthernet0/0",
        " ip address 192.0.2.254 255.255.255.252",
        " ip access-group EDGE_IN in",
        " ip router isis",
        " isis network point-to-point",
        " no shutdown",
        "router isis",
        " net 49.0001.0000.0000.0002.00",
        " is-type level-1-2",
        " passive-interface Loopback0",
        " passive-interface Loopback1",
    ]
    snap = NetworkSnapshot()
    snap.add_hconfig("r1", r1)
    snap.add_hconfig("r2", HConfig.from_lines(Platform.CISCO_IOS, tuple(r2_lines)))
    snap.add_layer1_edge("r1", "GigabitEthernet0/0", "r2", "GigabitEthernet0/0")
    return snap


def _bgp_ospf_router(
    name: str, ips: tuple[str, str], bgp: tuple[int, str, int]
) -> HConfig:
    lo_ip, gi_ip = ips
    asn, peer_ip, peer_asn = bgp
    return HConfig.from_lines(
        Platform.CISCO_IOS,
        (
            f"hostname {name}",
            "interface Loopback0",
            f" ip address {lo_ip} 255.255.255.255",
            " no shutdown",
            "interface GigabitEthernet0/0",
            f" ip address {gi_ip} 255.255.255.252",
            " no shutdown",
            "router ospf 1",
            " network 198.51.100.0 0.0.0.3 area 0",
            f"router bgp {asn}",
            f" neighbor {peer_ip} remote-as {peer_asn}",
        ),
    )


def _bgp_and_ospf_snapshot() -> NetworkSnapshot:
    snap = NetworkSnapshot()
    snap.add_hconfig(
        "r1",
        _bgp_ospf_router(
            "r1", ("192.0.2.1", "198.51.100.1"), (65001, "198.51.100.2", 65002)
        ),
    )
    snap.add_hconfig(
        "r2",
        _bgp_ospf_router(
            "r2", ("203.0.113.1", "198.51.100.2"), (65002, "198.51.100.1", 65001)
        ),
    )
    snap.add_layer1_edge("r1", "GigabitEthernet0/0", "r2", "GigabitEthernet0/0")
    return snap


def _eos_leaf(
    name: str, ips: tuple[str, str, str], prio: int, mlag_peer: str
) -> HConfig:
    lo, vtep_peer, svi = ips
    return HConfig.from_lines(
        Platform.ARISTA_EOS,
        (
            f"hostname {name}",
            "vlan 10",
            "interface Loopback1",
            f" ip address {lo}/32",
            "interface Vxlan1",
            " vxlan source-interface Loopback1",
            " vxlan udp-port 4789",
            " vxlan vlan 10 vni 10010",
            f" vxlan flood vtep {vtep_peer}",
            "interface Vlan10",
            f" ip address {svi}/24",
            " vrrp 10 ipv4 198.51.100.1",
            f" vrrp 10 priority-level {prio}",
            "mlag configuration",
            " domain-id LEAF_PAIR",
            " local-interface Vlan4094",
            f" peer-address {mlag_peer}",
            " peer-link Port-Channel100",
        ),
    )


def test_audit_exports_share_native_identity() -> None:
    assert hier_experimental.NetworkAuditSuite is QuestionsNetworkAuditSuite
    assert hier_experimental.AuditReport is QuestionsAuditReport
    assert hier_experimental.AuditFinding is QuestionsAuditFinding


def test_isis_questions_and_reachability_audit_suite() -> None:
    snap = _isis_reachability_snapshot()
    isis_edges = snap.isis_edges()
    assert isis_edges.question == "isis_edges"
    assert len(isis_edges) == 2
    assert any(
        r["node"] == "r1" and r["remote_node"] == "r2" and r["level"] == "level_1_2"
        for r in isis_edges.rows()
    )
    assert len(snap.isis_edges(nodes=["r1"])) == 1
    isis_compat = snap.isis_session_compatibility(nodes=["r1"])
    assert isis_compat.question == "isis_session_compatibility"
    assert any(
        r["node"] == "r1" and r["remote_node"] == "r2" and r["status"] == "UNIQUE_MATCH"
        for r in isis_compat.rows()
    )

    suite = (
        NetworkAuditSuite(max_hops=16, max_bdd_nodes=100_000)
        .assert_network_can_reach(
            "net_a_reaches_net_z",
            "192.0.2.0/25",
            "198.51.100.0/24",
            ip_protocols=[6],
            dst_ports=[443],
            require_all_headers=True,
        )
        .assert_network_cannot_reach(
            "net_a_isolated_from_net_x", "192.0.2.0/25", "203.0.113.0/24"
        )
        .assert_isis_adjacency("r1_r2_isis", "r1", "r2", expected_level="level_1_2")
        .assert_l3_adjacency("r1_r2_l3", "r1", "r2")
        .assert_no_protocol_adjacency("no_bgp", "bgp", "r1", "r2")
        .assert_no_forwarding_loops("no_loops")
        .assert_multipath_consistency("ecmp_consistent", "device:r1", "198.51.100.0/24")
        .assert_no_shadowed_acls("no_shadowed_acls")
        .assert_zero_undefined_references("no_undef_refs")
    )
    assert len(suite) == 9
    assert "NetworkAuditSuite(assertions=9)" in repr(suite)

    report = suite.evaluate(snap)
    assert isinstance(report, AuditReport)
    assert report.all_passed is True
    assert bool(report) is True
    assert (report.passed_count, report.failed_count, len(report)) == (9, 0, 9)
    assert "AuditReport(passed_count=9, failed_count=0)" in repr(report)
    assert "9 passed, 0 failed" in str(report)
    report.raise_for_failure()

    can_reach = report.finding("net_a_reaches_net_z")
    assert isinstance(can_reach, AuditFinding)
    assert can_reach.name == "net_a_reaches_net_z"
    assert can_reach.passed is True
    assert bool(can_reach) is True
    assert can_reach.summary
    assert can_reach.witness_flow is not None
    assert can_reach.witness_flow.dst_port == 443
    assert can_reach.witness_trace is not None
    assert can_reach.witness_trace.is_successful is True
    assert "[PASS] net_a_reaches_net_z" in str(can_reach)
    assert "AuditFinding(name='net_a_reaches_net_z'" in repr(can_reach)
    assert json.loads(can_reach.to_json())["name"] == "net_a_reaches_net_z"
    assert json.loads(report.to_json())["passed_count"] == 9
    assert report.finding("nonexistent") is None


def test_bgp_and_ospf_sessions_and_audit_adjacencies() -> None:
    snap = _bgp_and_ospf_snapshot()
    for method, node in (
        ("bgp_session_compatibility", "r1"),
        ("ospf_session_compatibility", "r2"),
    ):
        tbl = getattr(snap, method)()
        assert tbl.question == method
        assert len(tbl) == 2
        assert all(row["status"] == "UNIQUE_MATCH" for row in tbl.rows())
        assert len(getattr(snap, method)(nodes=[node])) == 1

    report = (
        NetworkAuditSuite()
        .assert_bgp_adjacency("r1_r2_bgp", "r1", "r2", expected_as_pair=(65001, 65002))
        .assert_ospf_adjacency("r1_r2_ospf", "r1", "r2", expected_area=0)
        .assert_no_protocol_adjacency("no_isis", "isis", "r1", "r2")
        .evaluate(snap)
    )
    assert report.all_passed is True
    assert report.passed_count == 3


def test_audit_differential_regression_and_failure_reporting() -> None:
    reference = _isis_reachability_snapshot(block_z=False)
    suite = NetworkAuditSuite().assert_no_connectivity_regression(
        "protect_a_to_z", [("192.0.2.0/25", "198.51.100.0/24")]
    )
    assert (
        suite.evaluate_differential(
            reference, _isis_reachability_snapshot(block_z=False)
        ).all_passed
        is True
    )

    broken_report = suite.evaluate_differential(
        reference, _isis_reachability_snapshot(block_z=True)
    )
    assert broken_report.all_passed is False
    assert bool(broken_report) is False
    assert broken_report.failed_count == 1
    finding = broken_report.finding("protect_a_to_z")
    assert finding is not None
    assert finding.passed is False
    assert finding.witness_flow is not None
    with pytest.raises(AssertionError, match="protect_a_to_z"):
        broken_report.raise_for_failure()


def test_audit_selector_variants_and_validation_errors() -> None:
    snap = _isis_reachability_snapshot()
    report = (
        NetworkAuditSuite()
        .assert_network_can_reach(
            "vrf_to_net", "vrf:r1:default", "network:198.51.100.0/24"
        )
        .assert_network_can_reach("iface_to_ip", "iface:r1:Loopback0", "198.51.100.1")
        .evaluate(snap)
    )
    assert report.all_passed is True
    with pytest.raises(ValueError, match="invalid endpoint selector"):
        NetworkAuditSuite().assert_network_can_reach(
            "bad", "not-a-selector", "192.0.2.0/24"
        )
    with pytest.raises(ValueError, match="unknown IS-IS level"):
        NetworkAuditSuite().assert_isis_adjacency(
            "bad_lvl", "r1", "r2", expected_level="level_3"
        )
    with pytest.raises(ValueError, match="unknown adjacency protocol"):
        NetworkAuditSuite().assert_no_protocol_adjacency("bad_proto", "rip", "r1", "r2")


def test_snapshot_batfish_rib_and_ip_owner_questions() -> None:
    snap = _bgp_and_ospf_snapshot()
    owners = snap.ip_owners()
    assert owners.question == "ip_owners"
    assert any(
        row["node"] == "r1" and row["ip"] == "192.0.2.1" for row in owners.rows()
    )
    lpm = snap.lpm_routes("198.51.100.2", node="r1", vrf="default")
    assert lpm.question == "lpm_routes"
    assert len(lpm) >= 1
    assert all(row["node"] == "r1" and row["vrf"] == "default" for row in lpm.rows())
    with pytest.raises(ValueError, match="invalid IP address"):
        snap.lpm_routes("not-an-ip")
    bgp_rib = snap.bgp_rib()
    assert bgp_rib.question == "bgp_rib"
    assert "status" in bgp_rib.columns()
    filtered_bgp = snap.bgp_rib(node="r1", vrf="default")
    assert filtered_bgp.question == "bgp_rib"
    assert all(
        row["node"] == "r1" and row["vrf"] == "default" for row in filtered_bgp.rows()
    )


def test_snapshot_evpn_vxlan_mlag_fhrp_and_ipsec_questions() -> None:
    snap = NetworkSnapshot()
    snap.add_hconfig(
        "leaf1",
        _eos_leaf(
            "leaf1", ("192.0.2.11", "192.0.2.12", "198.51.100.2"), 120, "203.0.113.2"
        ),
    )
    snap.add_hconfig(
        "leaf2",
        _eos_leaf(
            "leaf2", ("192.0.2.12", "192.0.2.11", "198.51.100.3"), 100, "203.0.113.1"
        ),
    )

    assert (snap.vxlan_edges().question, len(snap.vxlan_edges())) == ("vxlan_edges", 2)
    vnis = snap.vxlan_vni_properties()
    assert (vnis.question, len(vnis)) == ("vxlan_vni_properties", 2)
    assert all(row["vni"] == 10010 for row in vnis.rows())
    evpn = snap.evpn_rib(node="leaf1")
    assert evpn.question == "evpn_rib"
    assert "route_type" in evpn.columns()
    mlag = snap.mlag_properties()
    assert (mlag.question, len(mlag)) == ("mlag_properties", 2)
    assert all(row["domain_id"] == "LEAF_PAIR" for row in mlag.rows())
    fhrp = snap.vrrp_hsrp_properties()
    assert (fhrp.question, len(fhrp)) == ("vrrp_hsrp_properties", 2)
    assert any(
        row["node"] == "leaf1" and row["is_active"] is True for row in fhrp.rows()
    )
    ipsec = snap.ipsec_edges()
    assert ipsec.question == "ipsec_edges"
    assert "is_ipsec" in ipsec.columns()
