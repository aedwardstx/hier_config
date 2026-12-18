"""Unit tests for the ergonomic `Network`, `Packet`, namespaces, and `StagedNetwork` API."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from hier_config import HConfig, Platform
from hier_config.experimental import (
    Network,
    Packet,
    ReachabilityDiff,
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


def test_packet_builders() -> None:
    """Packet.tcp/udp/icmp construct concrete Flows with expected protocols and flags."""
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


def test_network_open_namespaces_glob_selectors_and_typed_models(
    tmp_path: Path,
) -> None:
    """Network.open loads lazily, supports glob selectors, and returns typed models."""
    configs_dir = tmp_path / "configs"
    configs_dir.mkdir()
    for name, raw in _sample_configs().items():
        (configs_dir / f"{name}.cfg").write_text(raw, encoding="utf-8")

    net = Network.open(tmp_path)
    assert net.device_names == ("fw-01", "isolated-b", "r1", "r2")
    assert net.stats().hydrated_devices == 0

    # Security namespace with glob selector (Tier 0: hydrates only fw-01)
    shadows = net.security.shadowed_rules(nodes="fw-*")
    assert len(shadows) == 1
    assert shadows[0].node == "fw-01"
    assert shadows[0].filter_name == "EDGE_IN"
    assert shadows[0].unreachable_line_index == 1
    assert shadows[0].blocking_lines == (0,)
    assert net.stats().hydrated_devices == 1

    pkt = Packet.tcp("10.10.1.1", "10.10.2.10", 443, flags="")
    filter_res = net.security.test_filter(pkt, nodes="fw-01", filter_name="EDGE_IN")
    assert len(filter_res) >= 1

    # Hygiene namespace (Tier 0)
    unused = net.hygiene.unused_structures(nodes="fw-01")
    assert any(item.structure_name == "UNUSED_ACL" for item in unused)
    defined = net.hygiene.defined_structures(nodes="fw-01")
    assert len(defined) >= 2
    assert isinstance(net.hygiene.undefined_references(nodes="fw-01"), tuple)

    # Routing & Topology namespaces (Tier 1: isolated-b stays unread)
    bgp = net.routing.bgp_sessions(nodes="r1")
    assert len(bgp) == 1
    assert bgp[0].node == "r1"
    assert bgp[0].remote_node == "r2"
    assert bgp[0].is_established

    links = net.topology.layer3_links(nodes="r1")
    assert len(links) >= 1
    assert links[0].prefix == "10.10.0.0/30"
    assert net.stats().hydrated_devices == 3

    # Top-level trace, policy_path, reachability (Tier 2)
    trace_tbl = net.trace("r1", pkt)
    assert len(trace_tbl) >= 1
    pp = net.policy_path("r1", pkt)
    assert "forward_paths" in pp
    reach_tbl = net.reachability(start="r1", dst_ips=["10.10.2.0/24"], dst_ports=[443])
    assert len(reach_tbl) >= 1

    # Tier 3 routes, loops, ospf, site_symmetry, resiliency, preload
    routes = net.routing.routes(nodes=["r1", "r2"])
    assert any(r.network == "10.10.2.0/24" for r in routes)
    assert len(net.routing.ospf_sessions(nodes="r1")) == 0
    assert len(net.routing.loops()) == 0
    assert len(net.topology.site_symmetry()) >= 1
    assert isinstance(net.topology.resiliency().rows(), list)
    assert net.stats().hydrated_devices == 4


def test_network_from_files_from_hconfig_and_staged_remediation(tmp_path: Path) -> None:
    """Network supports from_files, HConfig inputs, staging, diffing, and remediation."""
    cfgs = _sample_configs()
    file_paths: list[Path] = []
    for name, raw in cfgs.items():
        p = tmp_path / f"{name}.cfg"
        p.write_text(raw, encoding="utf-8")
        file_paths.append(p)

    net_files = Network.from_files(file_paths)
    assert len(net_files.device_names) == 4

    hcfg_fw = HConfig.from_text(Platform.CISCO_IOS, cfgs["fw-01"])
    net = Network.from_configs({"r1": cfgs["r1"], "r2": cfgs["r2"], "fw-01": hcfg_fw})

    # Stage an updated fw-01 config that removes UNUSED_ACL and cleans up EDGE_IN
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
    staged = net.stage({"fw-01": intended_fw})
    assert staged.network.security.shadowed_rules(nodes="fw-01") == ()

    # TCP/443 remains reachable (zero regression), while non-TCP/443 traffic is tightened
    diff_443 = staged.diff_reachability(
        dst_ips=["10.10.2.0/24"],
        ip_protocols=[6],
        dst_ports=[443],
    )
    assert isinstance(diff_443, ReachabilityDiff)
    diff_443.raise_if_regressed()

    diff_all = staged.diff_reachability(dst_ips=["10.10.2.0/24"])
    assert diff_all.has_regressions
    with pytest.raises(AssertionError, match="reachability regression"):
        diff_all.raise_if_regressed()

    plans = staged.remediations()
    assert "fw-01" in plans
    assert "no ip access-list extended UNUSED_ACL" in plans["fw-01"].remediation_text()
