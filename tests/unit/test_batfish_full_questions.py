"""Smoke tests for full Batfish-parity PyO3 FFI veneers on ``NetworkSnapshot``."""

from __future__ import annotations

import pytest

from hier_config import HConfig, Platform
from hier_config.experimental import AnswerTable, NetworkSnapshot


def _ios(lines: tuple[str, ...]) -> HConfig:
    return HConfig.from_lines(Platform.CISCO_IOS, lines)


def _pair_snapshot(
    a_name: str, a_lines: tuple[str, ...], b_name: str, b_lines: tuple[str, ...]
) -> NetworkSnapshot:
    snap = NetworkSnapshot()
    snap.add_hconfig(a_name, _ios(a_lines))
    snap.add_hconfig(b_name, _ios(b_lines))
    snap.add_layer1_edge(a_name, "GigabitEthernet0/0", b_name, "GigabitEthernet0/0")
    return snap


def test_eigrp_edges_and_rip_routes_ffi() -> None:
    def _eigrp_rtr(name: str, lo: str, gi: str) -> tuple[str, ...]:
        return (
            f"hostname {name}",
            "interface Loopback0",
            f" ip address {lo} 255.255.255.255",
            " no shutdown",
            "interface GigabitEthernet0/0",
            f" ip address {gi} 255.255.255.252",
            " no shutdown",
            "router eigrp 100",
            " network 192.0.2.0 0.0.0.3",
            f" network {lo} 0.0.0.0",
            " no auto-summary",
        )

    snap = _pair_snapshot(
        "r1",
        _eigrp_rtr("r1", "198.51.100.1", "192.0.2.1"),
        "r2",
        _eigrp_rtr("r2", "198.51.100.2", "192.0.2.2"),
    )
    edges = snap.eigrp_edges()
    assert isinstance(edges, AnswerTable)
    assert (edges.question, len(edges)) == ("eigrp_edges", 2)
    assert all(row["ASN"] == 100 for row in edges.rows())
    assert any(
        r["node"] == "r1" and r["network"] == "198.51.100.2/32"
        for r in snap.routes(protocols=["eigrp"]).rows()
    )

    def _rip_rtr(name: str, lo: str, gi: str) -> tuple[str, ...]:
        return (
            f"hostname {name}",
            "interface Loopback0",
            f" ip address {lo} 255.255.255.255",
            " no shutdown",
            "interface GigabitEthernet0/0",
            f" ip address {gi} 255.255.255.252",
            " no shutdown",
            "router rip",
            " version 2",
            " network 192.0.2.0",
            " network 203.0.113.0",
            " no auto-summary",
        )

    rip_snap = _pair_snapshot(
        "rip1",
        _rip_rtr("rip1", "203.0.113.1", "192.0.2.5"),
        "rip2",
        _rip_rtr("rip2", "203.0.113.2", "192.0.2.6"),
    )
    assert any(
        r["node"] == "rip1" and r["network"] == "203.0.113.2/32"
        for r in rip_snap.routes(protocols=["rip"]).rows()
    )


def test_minesweeper_route_policy_verification_ffi() -> None:
    snap = NetworkSnapshot()
    snap.add_hconfig(
        "r1",
        _ios(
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
            )
        ),
    )
    search = snap.search_route_policies(
        "POL_A",
        action="permit",
        prefix="198.51.100.0/24",
        min_prefix_len=24,
        max_prefix_len=25,
        node="r1",
    )
    assert isinstance(search, AnswerTable)
    assert (search.question, len(search), search.rows()[0]["Action"]) == (
        "search_route_policies",
        1,
        "PERMIT",
    )
    equiv = snap.compare_route_policies("r1", "POL_A", "POL_B")
    assert (equiv.question, len(equiv)) == ("compare_route_policies", 0)
    diff = snap.compare_route_policies("r1", "POL_A", "POL_C", prefix="198.51.100.0/24")
    assert (len(diff), diff.rows()[0]["Node"]) == (1, "r1")
    with pytest.raises(ValueError, match="route policy action"):
        snap.search_route_policies("POL_A", action="bogus")


def test_detect_loops_and_multipath_consistency_ffi() -> None:
    loop_snap = _pair_snapshot(
        "r1",
        (
            "hostname r1",
            "interface GigabitEthernet0/0",
            " ip address 192.0.2.1 255.255.255.252",
            " no shutdown",
            "ip route 203.0.113.0 255.255.255.0 192.0.2.2",
        ),
        "r2",
        (
            "hostname r2",
            "interface GigabitEthernet0/0",
            " ip address 192.0.2.2 255.255.255.252",
            " no shutdown",
            "ip route 203.0.113.0 255.255.255.0 192.0.2.1",
        ),
    )
    loops = loop_snap.detect_loops()
    assert loops.question == "detect_loops"
    assert len(loops) >= 1

    ecmp_snap = NetworkSnapshot()
    ecmp_snap.add_hconfig(
        "src",
        _ios(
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
            )
        ),
    )
    ecmp_snap.add_hconfig(
        "ok_hop",
        _ios(
            (
                "hostname ok_hop",
                "interface GigabitEthernet0/0",
                " ip address 192.0.2.2 255.255.255.252",
                " no shutdown",
                "interface Loopback0",
                " ip address 198.51.100.1 255.255.255.255",
                " no shutdown",
            )
        ),
    )
    ecmp_snap.add_hconfig(
        "deny_hop",
        _ios(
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
            )
        ),
    )
    ecmp_snap.add_layer1_edge(
        "src", "GigabitEthernet0/0", "ok_hop", "GigabitEthernet0/0"
    )
    ecmp_snap.add_layer1_edge(
        "src", "GigabitEthernet0/1", "deny_hop", "GigabitEthernet0/0"
    )
    mp = ecmp_snap.multipath_consistency()
    assert mp.question == "multipath_consistency"
    assert len(mp) >= 1


def test_compare_filters_find_matching_and_prefix_tracer_ffi() -> None:
    snap = NetworkSnapshot()
    snap.add_hconfig(
        "r1",
        _ios(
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
            )
        ),
    )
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
    assert (matching.question, len(matching)) == ("find_matching_filter_lines", 1)
    traced = snap.prefix_tracer("198.51.100.1/32")
    assert traced.question == "prefix_tracer"
    assert len(traced) >= 1
    assert traced.rows()[0]["Node"] == "r1"
    with pytest.raises(ValueError, match="ACL action"):
        snap.find_matching_filter_lines(action="invalid")


def test_introspection_outliers_and_specifiers_ffi() -> None:
    def _edge(name: str, acl_line: str, mtu: int, ip: str, *, bind: bool) -> HConfig:
        lines = [
            f"hostname {name}",
            "ip access-list extended EDGE_IN",
            f" {acl_line}",
            "interface GigabitEthernet0/0",
            f" mtu {mtu}",
            f" ip address {ip} 255.255.255.252",
            *([" ip access-group EDGE_IN in"] if bind else []),
            " no shutdown",
        ]
        return _ios(tuple(lines))

    snap = NetworkSnapshot()
    snap.add_hconfig(
        "r1",
        _edge(
            "r1",
            "permit tcp any 198.51.100.0 0.0.0.255 eq 443",
            9000,
            "192.0.2.1",
            bind=True,
        ),
    )
    snap.add_hconfig(
        "r2",
        _edge(
            "r2",
            "permit tcp any 198.51.100.0 0.0.0.255 eq 443",
            9000,
            "192.0.2.2",
            bind=True,
        ),
    )
    snap.add_hconfig(
        "r3", _edge("r3", "deny ip any any", 1500, "192.0.2.6", bind=False)
    )

    assert (snap.file_parse_status().question, len(snap.file_parse_status())) == (
        "file_parse_status",
        3,
    )
    assert (snap.node_properties().question, len(snap.node_properties())) == (
        "node_properties",
        3,
    )
    assert (
        snap.defined_structures().question,
        len(snap.defined_structures()) >= 3,
    ) == ("defined_structures", True)
    assert (
        snap.referenced_structures().question,
        len(snap.referenced_structures()) >= 2,
    ) == ("referenced_structures", True)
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
    assert (resolved_ifaces.question, len(resolved_ifaces)) == (
        "resolve_interface_specifier",
        1,
    )
    with pytest.raises(ValueError, match="specifier"):
        snap.resolve_node_specifier("")
