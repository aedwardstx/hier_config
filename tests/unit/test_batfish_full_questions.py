"""Smoke tests for full Batfish-parity PyO3 FFI veneers on ``NetworkSnapshot``.

Exercises EIGRP/RIP convergence, Minesweeper symbolic route-policy verification,
loop and multipath consistency detection, ACL comparison and line matching,
prefix tracing, introspection/outlier/same-name diagnostics, and Batfish
specifier resolution strictly using RFC 5737 documentation IP ranges.
"""

from __future__ import annotations

import pytest

from hier_config import HConfig, Platform
from hier_config.experimental import AnswerTable, NetworkSnapshot


def test_eigrp_edges_and_rip_routes_ffi() -> None:
    """EIGRP adjacencies and RIP route convergence are exposed via FFI."""
    r1 = HConfig.from_lines(
        Platform.CISCO_IOS,
        (
            "hostname r1",
            "interface Loopback0",
            " ip address 198.51.100.1 255.255.255.255",
            " no shutdown",
            "interface GigabitEthernet0/0",
            " ip address 192.0.2.1 255.255.255.252",
            " no shutdown",
            "router eigrp 100",
            " network 192.0.2.0 0.0.0.3",
            " network 198.51.100.1 0.0.0.0",
            " no auto-summary",
        ),
    )
    r2 = HConfig.from_lines(
        Platform.CISCO_IOS,
        (
            "hostname r2",
            "interface Loopback0",
            " ip address 198.51.100.2 255.255.255.255",
            " no shutdown",
            "interface GigabitEthernet0/0",
            " ip address 192.0.2.2 255.255.255.252",
            " no shutdown",
            "router eigrp 100",
            " network 192.0.2.0 0.0.0.3",
            " network 198.51.100.2 0.0.0.0",
            " no auto-summary",
        ),
    )
    snap = NetworkSnapshot()
    snap.add_hconfig("r1", r1)
    snap.add_hconfig("r2", r2)
    snap.add_layer1_edge("r1", "GigabitEthernet0/0", "r2", "GigabitEthernet0/0")

    edges = snap.eigrp_edges()
    assert isinstance(edges, AnswerTable)
    assert edges.question == "eigrp_edges"
    assert len(edges) == 2
    assert all(row["ASN"] == 100 for row in edges.rows())

    eigrp_routes = snap.routes(protocols=["eigrp"])
    assert any(
        row["node"] == "r1" and row["network"] == "198.51.100.2/32"
        for row in eigrp_routes.rows()
    )

    rip1 = HConfig.from_lines(
        Platform.CISCO_IOS,
        (
            "hostname rip1",
            "interface Loopback0",
            " ip address 203.0.113.1 255.255.255.255",
            " no shutdown",
            "interface GigabitEthernet0/0",
            " ip address 192.0.2.5 255.255.255.252",
            " no shutdown",
            "router rip",
            " version 2",
            " network 192.0.2.0",
            " network 203.0.113.0",
            " no auto-summary",
        ),
    )
    rip2 = HConfig.from_lines(
        Platform.CISCO_IOS,
        (
            "hostname rip2",
            "interface Loopback0",
            " ip address 203.0.113.2 255.255.255.255",
            " no shutdown",
            "interface GigabitEthernet0/0",
            " ip address 192.0.2.6 255.255.255.252",
            " no shutdown",
            "router rip",
            " version 2",
            " network 192.0.2.0",
            " network 203.0.113.0",
            " no auto-summary",
        ),
    )
    rip_snap = NetworkSnapshot()
    rip_snap.add_hconfig("rip1", rip1)
    rip_snap.add_hconfig("rip2", rip2)
    rip_snap.add_layer1_edge(
        "rip1",
        "GigabitEthernet0/0",
        "rip2",
        "GigabitEthernet0/0",
    )
    rip_routes = rip_snap.routes(protocols=["rip"])
    assert any(
        row["node"] == "rip1" and row["network"] == "203.0.113.2/32"
        for row in rip_routes.rows()
    )


def test_minesweeper_route_policy_verification_ffi() -> None:
    """Minesweeper search_route_policies() and compare_route_policies() work via FFI."""
    r1 = HConfig.from_lines(
        Platform.CISCO_IOS,
        (
            "hostname r1",
            "ip prefix-list CUST seq 10 permit 198.51.100.0/24 le 25",
            "route-map POL_A permit 10",
            " match ip address prefix-list CUST",
            " set local-preference 200",
            "route-map POL_B permit 10",
            " match ip address prefix-list CUST",
            " set local-preference 200",
            "route-map POL_C permit 10",
            " match ip address prefix-list CUST",
            " set local-preference 150",
        ),
    )
    snap = NetworkSnapshot()
    snap.add_hconfig("r1", r1)

    search = snap.search_route_policies(
        "POL_A",
        action="permit",
        prefix="198.51.100.0/24",
        min_prefix_len=24,
        max_prefix_len=25,
        node="r1",
    )
    assert isinstance(search, AnswerTable)
    assert search.question == "search_route_policies"
    assert len(search) == 1
    assert search.rows()[0]["Action"] == "PERMIT"

    equiv = snap.compare_route_policies("r1", "POL_A", "POL_B")
    assert equiv.question == "compare_route_policies"
    assert len(equiv) == 0

    diff = snap.compare_route_policies(
        "r1",
        "POL_A",
        "POL_C",
        prefix="198.51.100.0/24",
    )
    assert len(diff) == 1
    assert diff.rows()[0]["Node"] == "r1"

    with pytest.raises(ValueError, match="route policy action"):
        snap.search_route_policies("POL_A", action="bogus")


def test_detect_loops_and_multipath_consistency_ffi() -> None:
    """detect_loops() catches static loops and multipath_consistency() catches ECMP drift."""
    loop_r1 = HConfig.from_lines(
        Platform.CISCO_IOS,
        (
            "hostname r1",
            "interface GigabitEthernet0/0",
            " ip address 192.0.2.1 255.255.255.252",
            " no shutdown",
            "ip route 203.0.113.0 255.255.255.0 192.0.2.2",
        ),
    )
    loop_r2 = HConfig.from_lines(
        Platform.CISCO_IOS,
        (
            "hostname r2",
            "interface GigabitEthernet0/0",
            " ip address 192.0.2.2 255.255.255.252",
            " no shutdown",
            "ip route 203.0.113.0 255.255.255.0 192.0.2.1",
        ),
    )
    loop_snap = NetworkSnapshot()
    loop_snap.add_hconfig("r1", loop_r1)
    loop_snap.add_hconfig("r2", loop_r2)
    loop_snap.add_layer1_edge("r1", "GigabitEthernet0/0", "r2", "GigabitEthernet0/0")

    loops = loop_snap.detect_loops()
    assert loops.question == "detect_loops"
    assert len(loops) >= 1

    # ECMP multipath inconsistency: r1 load-balances to r2 and r3; r3 denies traffic
    src = HConfig.from_lines(
        Platform.CISCO_IOS,
        (
            "hostname src",
            "interface GigabitEthernet0/0",
            " ip address 192.0.2.1 255.255.255.252",
            " no shutdown",
            "interface GigabitEthernet0/1",
            " ip address 192.0.2.5 255.255.255.252",
            " no shutdown",
            "ip route 198.51.100.1 255.255.255.255 192.0.2.2",
            "ip route 198.51.100.1 255.255.255.255 192.0.2.6",
        ),
    )
    ok_hop = HConfig.from_lines(
        Platform.CISCO_IOS,
        (
            "hostname ok_hop",
            "interface GigabitEthernet0/0",
            " ip address 192.0.2.2 255.255.255.252",
            " no shutdown",
            "interface Loopback0",
            " ip address 198.51.100.1 255.255.255.255",
            " no shutdown",
        ),
    )
    deny_hop = HConfig.from_lines(
        Platform.CISCO_IOS,
        (
            "hostname deny_hop",
            "ip access-list extended BLOCK_ALL",
            " deny ip any any",
            "interface GigabitEthernet0/0",
            " ip address 192.0.2.6 255.255.255.252",
            " ip access-group BLOCK_ALL in",
            " no shutdown",
            "interface Loopback0",
            " ip address 198.51.100.1 255.255.255.255",
            " no shutdown",
        ),
    )
    ecmp_snap = NetworkSnapshot()
    ecmp_snap.add_hconfig("src", src)
    ecmp_snap.add_hconfig("ok_hop", ok_hop)
    ecmp_snap.add_hconfig("deny_hop", deny_hop)
    ecmp_snap.add_layer1_edge(
        "src",
        "GigabitEthernet0/0",
        "ok_hop",
        "GigabitEthernet0/0",
    )
    ecmp_snap.add_layer1_edge(
        "src",
        "GigabitEthernet0/1",
        "deny_hop",
        "GigabitEthernet0/0",
    )

    mp = ecmp_snap.multipath_consistency()
    assert mp.question == "multipath_consistency"
    assert len(mp) >= 1


def test_compare_filters_find_matching_and_prefix_tracer_ffi() -> None:
    """compare_filters(), find_matching_filter_lines(), and prefix_tracer() work."""
    r1 = HConfig.from_lines(
        Platform.CISCO_IOS,
        (
            "hostname r1",
            "ip access-list extended ACL_A",
            " permit tcp any 198.51.100.0 0.0.0.255 eq 443",
            " deny ip any any",
            "ip access-list extended ACL_B",
            " permit tcp any 198.51.100.0 0.0.0.255 eq 80",
            " deny ip any any",
            "interface Loopback0",
            " ip address 198.51.100.1 255.255.255.255",
            " no shutdown",
        ),
    )
    snap = NetworkSnapshot()
    snap.add_hconfig("r1", r1)

    cmp_table = snap.compare_filters("r1", "ACL_A", "ACL_B")
    assert cmp_table.question == "compare_filters"
    assert len(cmp_table) >= 1

    matching = snap.find_matching_filter_lines(
        node="r1",
        filter_name="ACL_A",
        dst_ips=["198.51.100.10/32"],
        ip_protocols=[6],
        dst_ports=[443],
        action="permit",
    )
    assert matching.question == "find_matching_filter_lines"
    assert len(matching) == 1

    traced = snap.prefix_tracer("198.51.100.1/32")
    assert traced.question == "prefix_tracer"
    assert len(traced) >= 1
    assert traced.rows()[0]["Node"] == "r1"

    with pytest.raises(ValueError, match="ACL action"):
        snap.find_matching_filter_lines(action="invalid")


def test_introspection_outliers_and_specifiers_ffi() -> None:
    """Introspection, outliers, same-name comparison, and specifiers work via FFI."""
    r1 = HConfig.from_lines(
        Platform.CISCO_IOS,
        (
            "hostname r1",
            "ip access-list extended EDGE_IN",
            " permit tcp any 198.51.100.0 0.0.0.255 eq 443",
            "interface GigabitEthernet0/0",
            " mtu 9000",
            " ip address 192.0.2.1 255.255.255.252",
            " ip access-group EDGE_IN in",
            " no shutdown",
        ),
    )
    r2 = HConfig.from_lines(
        Platform.CISCO_IOS,
        (
            "hostname r2",
            "ip access-list extended EDGE_IN",
            " permit tcp any 198.51.100.0 0.0.0.255 eq 443",
            "interface GigabitEthernet0/0",
            " mtu 9000",
            " ip address 192.0.2.2 255.255.255.252",
            " ip access-group EDGE_IN in",
            " no shutdown",
        ),
    )
    r3 = HConfig.from_lines(
        Platform.CISCO_IOS,
        (
            "hostname r3",
            "ip access-list extended EDGE_IN",
            " deny ip any any",
            "interface GigabitEthernet0/0",
            " mtu 1500",
            " ip address 192.0.2.6 255.255.255.252",
            " no shutdown",
        ),
    )
    snap = NetworkSnapshot()
    snap.add_hconfig("r1", r1)
    snap.add_hconfig("r2", r2)
    snap.add_hconfig("r3", r3)

    parse_status = snap.file_parse_status()
    assert parse_status.question == "file_parse_status"
    assert len(parse_status) == 3

    node_props = snap.node_properties()
    assert node_props.question == "node_properties"
    assert len(node_props) == 3

    defined = snap.defined_structures()
    assert defined.question == "defined_structures"
    assert len(defined) >= 3

    referenced = snap.referenced_structures()
    assert referenced.question == "referenced_structures"
    assert len(referenced) >= 2

    outliers = snap.outliers()
    assert outliers.question == "outliers"
    assert any(row["node"] == "r3" for row in outliers.rows())

    same_name = snap.compare_same_name()
    assert same_name.question == "compare_same_name"
    assert len(same_name) >= 1

    resolved_nodes = snap.resolve_node_specifier(r"/r.*/ \ r3")
    assert resolved_nodes.question == "resolve_node_specifier"
    assert [row["node"] for row in resolved_nodes.rows()] == ["r1", "r2"]

    resolved_ifaces = snap.resolve_interface_specifier("r1[/Gi.*/]")
    assert resolved_ifaces.question == "resolve_interface_specifier"
    assert len(resolved_ifaces) == 1

    with pytest.raises(ValueError, match="specifier"):
        snap.resolve_node_specifier("")
