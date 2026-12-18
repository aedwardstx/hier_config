"""Unit tests for the ergonomic `Network`, `Packet`, `Traffic`, `QueryResult`, and `StagedNetwork` API."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING

import pytest

from hier_config import HConfig, Platform
from hier_config.experimental import (
    Network,
    NetworkAuditSuite,
    NeutralConfig,
    Packet,
    PolicyPathResult,
    QueryResult,
    ReachabilityDiff,
    TraceResult,
    Traffic,
)

if TYPE_CHECKING:
    from pathlib import Path


def _sample_configs() -> dict[str, str]:
    return {
        "r1": (
            "hostname r1\n"
            "interface Loopback0\n"
            " ip address 10.10.1.1 255.255.255.255\n"
            " no shutdown\n"
            "interface GigabitEthernet0/0\n"
            " ip address 10.10.0.1 255.255.255.252\n"
            " no shutdown\n"
            "router bgp 65001\n"
            " neighbor 10.10.0.2 remote-as 65002\n"
            " network 10.10.1.0 mask 255.255.255.0\n"
        ),
        "r2": (
            "hostname r2\n"
            "interface Loopback0\n"
            " ip address 10.10.2.1 255.255.255.255\n"
            " no shutdown\n"
            "interface GigabitEthernet0/0\n"
            " ip address 10.10.0.2 255.255.255.252\n"
            " no shutdown\n"
            "interface GigabitEthernet0/1\n"
            " ip address 10.10.2.1 255.255.255.0\n"
            " no shutdown\n"
            "router bgp 65002\n"
            " neighbor 10.10.0.1 remote-as 65001\n"
            " network 10.10.2.0 mask 255.255.255.0\n"
        ),
        "fw-01": (
            "hostname fw-01\n"
            "ip access-list extended EDGE_IN\n"
            " permit ip any any\n"
            " deny tcp any any eq 23\n"
            "ip access-list extended UNUSED_ACL\n"
            " permit ip 10.99.0.0 0.0.0.255 any\n"
            "interface GigabitEthernet0/0\n"
            " ip address 10.10.2.2 255.255.255.0\n"
            " ip access-group EDGE_IN in\n"
            " no shutdown\n"
        ),
        "isolated-b": (
            "hostname isolated-b\n"
            "interface GigabitEthernet0/0\n"
            " ip address 10.200.0.1 255.255.255.252\n"
            " no shutdown\n"
        ),
    }


def test_packet_and_traffic_builders() -> None:
    """Packet and Traffic construct concrete Flows and symbolic constraints cleanly."""
    tcp = Packet.tcp("10.10.1.1", "10.10.2.10", 443, flags="SA")
    tcp_flow = tcp.to_flow()
    assert tcp_flow.ip_protocol == 6
    assert tcp_flow.dst_port == 443
    assert tcp_flow.tcp_flags == 0x12

    udp = Packet.udp("10.10.1.1", "10.10.2.10", 53, sport=51000)
    udp_flow = udp.to_flow()
    assert udp_flow.ip_protocol == 17
    assert udp_flow.src_port == 51000
    assert udp_flow.dst_port == 53

    icmp = Packet.icmp("10.10.1.1", "10.10.2.10")
    icmp_flow = icmp.to_flow()
    assert icmp_flow.ip_protocol == 1
    assert icmp_flow.icmp_type == 8

    t_tcp = Traffic.tcp(src="10.10.1.0/24", dst="10.10.2.0/24", dport=[443, 8443])
    assert t_tcp.ip_protocols == (6,)
    assert t_tcp.dst_ports == (443, 8443)
    assert Traffic.udp(dport=53).ip_protocols == (17,)
    assert Traffic.icmp(dst="10.10.2.0/24").ip_protocols == (1,)
    assert not Traffic.any(dst="10.10.2.0/24").ip_protocols


def _write_snapshot_dir(tmp_path: Path) -> Path:
    configs_dir = tmp_path / "configs"
    configs_dir.mkdir()
    for name, raw in _sample_configs().items():
        (configs_dir / f"{name}.cfg").write_text(raw, encoding="utf-8")
    return tmp_path


def test_network_open_device_handle_security_and_hygiene(
    tmp_path: Path,
) -> None:
    """Network.open loads lazily and supports DeviceHandle, globs, and QueryResult."""
    net = Network.open(_write_snapshot_dir(tmp_path))
    assert net.device_names == ("fw-01", "isolated-b", "r1", "r2")
    assert net.stats().hydrated_devices == 0

    fw = net["fw-01"]
    assert fw.name == "fw-01"
    assert not fw.is_hydrated
    assert len(fw.hconfig.to_lines()) > 0
    assert fw.view.hostname == "fw-01"
    assert fw.model.hostname == "fw-01"
    assert fw.unknowns_verdict() in {"proven", "conditional", "unverifiable"}
    assert len(fw.unknowns().columns()) >= 1
    assert not net.is_hydrated("isolated-b")

    with pytest.raises(KeyError, match="unknown device"):
        _ = net["does-not-exist"]

    shadows = net.security.shadowed_rules(nodes="fw-*")
    assert isinstance(shadows, QueryResult)
    assert len(shadows) == 1
    assert shadows[0].node == "fw-01"
    assert shadows[0].filter_name == "EDGE_IN"
    assert shadows[0].unreachable_line_index == 1
    assert shadows[0].blocking_lines == (0,)
    assert len(json.loads(shadows.to_json())) == 1
    assert shadows.to_table() is not None
    assert len(shadows.filter(lambda r: r.node == "fw-01")) == 1
    with pytest.raises(AssertionError, match="expected 0 records"):
        shadows.assert_empty()

    pkt = Packet.tcp("10.10.1.1", "10.10.2.10", 443, flags="")
    assert len(net.security.test_filter(pkt, nodes="fw-01", filter_name="EDGE_IN")) >= 1
    assert (
        len(
            net.security.search_filters(
                Traffic.tcp(dport=443),
                nodes="fw-01",
                filter_name="EDGE_IN",
            ),
        )
        >= 1
    )
    assert isinstance(net.security.nat_rules(nodes="fw-01").rows(), list)

    unused = net.hygiene.unused_structures(nodes="fw-01")
    assert any(item.structure_name == "UNUSED_ACL" for item in unused)
    assert len(net.hygiene.defined_structures(nodes="fw-01")) >= 2
    net.hygiene.undefined_references(nodes="fw-01").assert_empty()
    assert net.hygiene.unknowns_verdict(nodes="fw-01") in {
        "proven",
        "conditional",
        "unverifiable",
    }
    assert isinstance(net.hygiene.unknowns(nodes="fw-01").rows(), list)
    assert not net.is_hydrated("isolated-b")


def test_network_open_routing_topology_and_dataplane(
    tmp_path: Path,
) -> None:
    """Routing, topology, and dataplane tiers hydrate only demanded devices."""
    net = Network.open(_write_snapshot_dir(tmp_path))

    bgp = net.routing.bgp_sessions(nodes="r1")
    assert len(bgp) == 1
    bgp.assert_all(lambda s: s.is_established)
    assert bgp[0].remote_node == "r2"

    links = net.topology.layer3_links(nodes="r1")
    assert len(links) >= 1
    assert links[0].prefix == "10.10.0.0/30"
    assert len(net.topology.interfaces(nodes="r1")) >= 1
    assert isinstance(net.topology.stp(nodes="r1").rows(), list)
    assert not net.is_hydrated("isolated-b")

    pkt = Packet.tcp("10.10.1.1", "10.10.2.10", 443, flags="")
    trace_res = net.trace("r1", pkt)
    assert isinstance(trace_res, TraceResult)
    assert len(trace_res) >= 1
    assert trace_res.verdict in {"proven", "conditional", "unverifiable"}
    assert len(trace_res.to_table()) >= 1
    assert isinstance(trace_res.unknowns.rows(), list)

    pp = net.policy_path("r1", pkt)
    assert isinstance(pp, PolicyPathResult)
    assert pp.forward_path_count >= 1
    assert "forward_paths" in pp.to_dict()

    # Lazy NetworkAuditSuite: scoped BGP assertion leaves isolated-b unhydrated!
    suite = NetworkAuditSuite().assert_bgp_adjacency("r1-r2", "r1", "r2")
    audit_report = net.audit(suite)
    assert audit_report.all_passed
    assert not net.is_hydrated("isolated-b")

    # Expanded lazy parity queries
    assert len(net.hygiene.node_properties(nodes="r1")) >= 1
    assert len(net.topology.ip_owners(nodes="r1")) >= 1
    assert isinstance(net.security.zone_policies(nodes="r1").rows(), list)
    assert isinstance(net.routing.isis_sessions(nodes="r1").rows(), list)
    assert not net.is_hydrated("isolated-b")

    reach_tbl = net.reachability(
        Traffic.tcp(dst="10.10.2.0/24", dport=443),
        start="r1",
    )
    assert len(reach_tbl) >= 1
    assert not net.is_hydrated("isolated-b")

    routes = net.routing.routes(nodes=["r1", "r2"])
    assert any(r.network == "10.10.2.0/24" for r in routes)
    assert len(net["r1"].lpm("10.10.2.10")) >= 1
    assert len(net.routing.ospf_sessions(nodes="r1")) == 0
    assert len(net.routing.loops()) == 0
    assert len(net.topology.site_symmetry()) >= 1
    assert isinstance(net.topology.resiliency().rows(), list)
    assert net.stats().hydrated_devices == 4


def test_cow_lazy_stage_stage_cli_and_remediations(tmp_path: Path) -> None:
    """stage() and stage_cli() are CoW lazy, support Traffic diffs, and emit remediations."""
    cfgs = _sample_configs()
    file_paths: list[Path] = []
    for name, raw in cfgs.items():
        p = tmp_path / f"{name}.cfg"
        p.write_text(raw, encoding="utf-8")
        file_paths.append(p)

    net_files = Network.from_files(file_paths)
    assert len(net_files.device_names) == 4

    # CoW lazy stage_cli: reads ONLY fw-01; isolated-b stays completely unhydrated!
    staged_cli = net_files.stage_cli(
        {"fw-01": "no ip access-list extended UNUSED_ACL\n"},
    )
    assert staged_cli.network.stats().hydrated_devices == 0
    staged_cli.network.hygiene.unused_structures(nodes="fw-01").filter(
        lambda s: s.structure_name == "UNUSED_ACL",
    ).assert_empty()
    assert not staged_cli.network.is_hydrated("isolated-b")
    assert not net_files.is_hydrated("isolated-b")
    cli_plans = staged_cli.remediations()
    assert (
        "no ip access-list extended UNUSED_ACL" in cli_plans["fw-01"].remediation_text()
    )

    intended_fw = (
        "hostname fw-01\n"
        "ip access-list extended EDGE_IN\n"
        " permit tcp any any eq 443\n"
        " deny ip any any\n"
        "interface GigabitEthernet0/0\n"
        " ip address 10.10.2.2 255.255.255.0\n"
        " ip access-group EDGE_IN in\n"
        " no shutdown\n"
    )
    # Stage NeutralConfig directly and verify scoped diff_reachability leaves isolated-b unhydrated!
    neutral_fw = NeutralConfig.from_hconfig(
        HConfig.from_text(Platform.CISCO_IOS, intended_fw),
    )
    staged_neutral = net_files.stage({"fw-01": neutral_fw})
    staged_neutral.diff_reachability(
        Traffic.tcp(dst="10.10.2.0/24", dport=443),
    ).raise_if_regressed()
    assert not staged_neutral.network.is_hydrated("isolated-b")

    hcfg_fw = HConfig.from_text(Platform.CISCO_IOS, cfgs["fw-01"])
    net = Network.from_configs({"r1": cfgs["r1"], "r2": cfgs["r2"], "fw-01": hcfg_fw})

    staged = net.stage({"fw-01": intended_fw})
    staged.network.security.shadowed_rules(nodes="fw-01").assert_empty()

    # TCP/443 remains reachable (zero regression), while non-TCP/443 traffic is tightened
    diff_443 = staged.diff_reachability(Traffic.tcp(dst="10.10.2.0/24", dport=443))
    assert isinstance(diff_443, ReachabilityDiff)
    diff_443.raise_if_regressed()

    diff_all = staged.diff_reachability(Traffic.any(dst="10.10.2.0/24"))
    assert diff_all.has_regressions
    with pytest.raises(AssertionError, match="reachability regression"):
        diff_all.raise_if_regressed()

    plans = staged.remediations()
    assert "fw-01" in plans
    assert "no ip access-list extended UNUSED_ACL" in plans["fw-01"].remediation_text()
