"""Unit tests for `NetworkSnapshot`, `Flow`, `Trace`, `AnswerTable`, and assertions."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING

import pytest

from hier_config import HConfig, Platform, WorkflowRemediation
from hier_config import experimental as hier_experimental
from hier_config.experimental import (
    AnswerTable,
    AssertionResult,
    Flow,
    LazySnapshot,
    NetworkSnapshot,
    NeutralConfig,
    Trace,
    assert_all_flows_accepted,
    assert_no_flows_accepted,
    assert_no_shadowed_filter_lines,
    assert_zero_undefined_references,
)
from hier_config.experimental.questions import AnswerTable as QuestionsAnswerTable
from hier_config.experimental.questions import (
    AssertionResult as QuestionsAssertionResult,
)
from hier_config.experimental.questions import Flow as QuestionsFlow
from hier_config.experimental.questions import Trace as QuestionsTrace
from hier_config.experimental.topology import (
    NetworkSnapshot as TopologyNetworkSnapshot,
)

if TYPE_CHECKING:
    from pathlib import Path


def _two_router_snapshot() -> NetworkSnapshot:
    """Build a two-router IOS topology with static routes and L1 wiring."""
    r1 = HConfig.from_lines(
        Platform.CISCO_IOS,
        (
            "hostname r1",
            "interface Loopback0",
            " ip address 10.255.0.1 255.255.255.255",
            " no shutdown",
            "interface GigabitEthernet0/0",
            " ip address 10.0.12.1 255.255.255.252",
            " no shutdown",
            "ip route 10.255.0.2 255.255.255.255 10.0.12.2",
        ),
    )
    r2 = HConfig.from_lines(
        Platform.CISCO_IOS,
        (
            "hostname r2",
            "interface Loopback0",
            " ip address 10.255.0.2 255.255.255.255",
            " no shutdown",
            "interface GigabitEthernet0/0",
            " ip address 10.0.12.2 255.255.255.252",
            " no shutdown",
            "ip route 10.255.0.1 255.255.255.255 10.0.12.1",
        ),
    )
    snap = NetworkSnapshot()
    snap.add_hconfig("r1", r1)
    snap.add_device("r2", NeutralConfig.from_hconfig(r2))
    snap.add_layer1_edge("r1", "GigabitEthernet0/0", "r2", "GigabitEthernet0/0")
    return snap


def test_topology_and_questions_exports_share_native_identity() -> None:
    """Public re-exports resolve to the exact native extension classes."""
    assert hier_experimental.NetworkSnapshot is TopologyNetworkSnapshot
    assert hier_experimental.Flow is QuestionsFlow
    assert hier_experimental.Trace is QuestionsTrace
    assert hier_experimental.AnswerTable is QuestionsAnswerTable
    assert hier_experimental.AssertionResult is QuestionsAssertionResult


def test_snapshot_topology_edges_and_hosts() -> None:
    """NetworkSnapshot synthesizes L1, L2, and L3 edges and registers hosts."""
    snap = _two_router_snapshot()
    snap.add_host(
        "h1",
        interface="eth0",
        ipv4_addresses=["192.0.2.10/24"],
        gateway_ipv4="192.0.2.1",
    )

    assert snap.device_names() == ["r1", "r2"]
    assert snap.host_names() == ["h1"]
    assert "NetworkSnapshot(devices=2, hosts=1)" in repr(snap)

    l1 = snap.layer1_edges()
    assert ("r1", "GigabitEthernet0/0", "r2", "GigabitEthernet0/0") in l1
    assert ("r2", "GigabitEthernet0/0", "r1", "GigabitEthernet0/0") in l1

    l2 = snap.layer2_edges()
    assert len(l2) >= 2

    l3 = snap.layer3_edges()
    assert any(
        edge[0] == "r1" and edge[3] == "r2" and edge[6] == "10.0.12.0/30" for edge in l3
    )

    edges_l3 = snap.edges("layer3")
    assert edges_l3.question == "edges_layer3"
    assert "node1" in edges_l3.columns()
    assert len(edges_l3) == len(l3)
    assert len(snap.edges("layer1")) == len(l1)
    assert len(snap.edges("layer2")) == len(l2)

    with pytest.raises(ValueError, match="unknown edge_type"):
        snap.edges("layer9")

    with pytest.raises(ValueError, match="invalid IPv4 prefix"):
        snap.add_host("bad-host", ipv4_addresses=["not-a-prefix"])


def test_flow_traceroute_and_assertions() -> None:
    """Concrete Flow tracing and flow disposition assertions work end-to-end."""
    snap = _two_router_snapshot()
    flow = Flow(
        "10.255.0.1",
        "10.255.0.2",
        ip_protocol=6,
        src_port=12345,
        dst_port=443,
        tcp_flags=2,
    )
    assert flow.src_ip == "10.255.0.1"
    assert flow.dst_ip == "10.255.0.2"
    assert flow.ip_protocol == 6
    assert flow.src_port == 12345
    assert flow.dst_port == 443
    assert flow.icmp_type == 0
    assert flow.icmp_code == 0
    assert flow.tcp_flags == 2
    assert flow == Flow(
        "10.255.0.1",
        "10.255.0.2",
        ip_protocol=6,
        src_port=12345,
        dst_port=443,
        tcp_flags=2,
    )
    assert "Flow(" in repr(flow)

    traces = snap.traceroute("r1", flow)
    assert len(traces) == 1
    trace = traces[0]
    assert isinstance(trace, Trace)
    assert trace.disposition == "accepted"
    assert trace.is_accepted is True
    assert trace.is_successful is True
    assert trace.hop_count == 2
    assert trace.hops == ["r1(default)", "r2(default)"]
    assert "Trace(" in repr(trace)
    trace_payload = json.loads(trace.to_json())
    assert trace_payload["disposition"] == "accepted"

    table = snap.traceroute_table("r1", flow)
    assert isinstance(table, AnswerTable)
    assert table.question == "traceroute"
    assert bool(table) is True
    assert len(table) == 1
    rows = table.rows()
    assert rows[0]["disposition"] == "accepted"
    table_payload = json.loads(table.to_json())
    assert table_payload["question"] == "traceroute"

    with pytest.raises(ValueError, match="invalid src_ip"):
        Flow("not-an-ip", "10.0.0.1")


def test_flow_disposition_assertions() -> None:
    """Flow disposition assertions report pass/fail status and raise on failure."""
    snap = _two_router_snapshot()
    flow = Flow("10.255.0.1", "10.255.0.2", ip_protocol=6, src_port=12345, dst_port=443)
    table = snap.traceroute_table("r1", flow)

    all_ok = assert_all_flows_accepted(table)
    assert isinstance(all_ok, AssertionResult)
    assert all_ok.passed is True
    assert bool(all_ok) is True
    assert all_ok.assertion == "assert_all_flows_accepted"
    assert "accepted" in all_ok.message
    assert all_ok.failing_rows() == []
    all_ok.raise_for_failure()
    assert "AssertionResult(" in repr(all_ok)

    no_ok = assert_no_flows_accepted(table)
    assert no_ok.passed is False
    assert bool(no_ok) is False
    assert len(no_ok.failing_rows()) == 1
    with pytest.raises(AssertionError, match="assert_no_flows_accepted"):
        no_ok.raise_for_failure()


def test_symbolic_reachability_routes_and_differential_reachability() -> None:
    """Symbolic reachability, routes, and two-snapshot differential reachability work."""
    before = _two_router_snapshot()
    reach = before.reachability(
        start_node="r1",
        dst_ips=["10.255.0.2/32"],
        ip_version=4,
    )
    assert reach.question == "reachability"
    assert assert_all_flows_accepted(reach).passed is True

    routes = before.routes(nodes=["r1"], protocols=["static"])
    assert routes.question == "routes"
    assert any(row["network"] == "10.255.0.2/32" for row in routes.rows())

    # Remove the static route on r1 in the candidate snapshot to trigger a regression.
    r1_broken = HConfig.from_lines(
        Platform.CISCO_IOS,
        (
            "hostname r1",
            "interface Loopback0",
            " ip address 10.255.0.1 255.255.255.255",
            " no shutdown",
            "interface GigabitEthernet0/0",
            " ip address 10.0.12.1 255.255.255.252",
            " no shutdown",
        ),
    )
    after = _two_router_snapshot()
    after.add_hconfig("r1", r1_broken)

    diff = before.differential_reachability(
        after,
        start_node="r1",
        dst_ips=["10.255.0.2/32"],
        ip_version=4,
    )
    assert diff.question == "differential_reachability"
    assert len(diff) >= 1
    assert any(row["change"] == "decreased" for row in diff.rows())


def test_acl_questions_and_structure_checks() -> None:
    """ACL test_filters, filter_line_reachability, undefined_references, and unused_structures."""
    cfg = HConfig.from_lines(
        Platform.CISCO_IOS,
        (
            "hostname fw1",
            "ip access-list extended WEB_IN",
            " 10 permit tcp any any eq 443",
            " 20 permit tcp 10.0.0.0 0.0.0.255 any eq 443",
            " 30 deny ip any any",
            "ip access-list extended UNUSED_ACL",
            " 10 permit ip any any",
            "interface GigabitEthernet0/0",
            " ip address 10.0.0.1 255.255.255.0",
            " ip access-group WEB_IN in",
            " ip access-group MISSING_ACL out",
            " no shutdown",
        ),
    )
    snap = NetworkSnapshot()
    snap.add_hconfig("fw1", cfg)

    https_flow = Flow(
        "10.0.0.10", "192.0.2.1", ip_protocol=6, src_port=50000, dst_port=443
    )
    tested = snap.test_filters(https_flow, nodes=["fw1"], filters=["WEB_IN"])
    assert len(tested) == 1
    assert tested.rows()[0]["action"] == "permit"

    shadowed = snap.filter_line_reachability(nodes=["fw1"], filters=["WEB_IN"])
    assert len(shadowed) >= 1
    assert assert_no_shadowed_filter_lines(shadowed).passed is False

    undef = snap.undefined_references(nodes=["fw1"])
    assert any(row["structure_name"] == "MISSING_ACL" for row in undef.rows())
    assert assert_zero_undefined_references(undef).passed is False

    unused = snap.unused_structures(nodes=["fw1"])
    assert any(row["structure_name"] == "UNUSED_ACL" for row in unused.rows())


def test_workflow_remediation_differential_reachability() -> None:
    """WorkflowRemediation.differential_reachability previews remediation blast radius."""
    running = HConfig.from_lines(
        Platform.CISCO_IOS,
        (
            "hostname r1",
            "interface Loopback0",
            " ip address 10.255.0.1 255.255.255.255",
            " no shutdown",
            "interface GigabitEthernet0/0",
            " ip address 10.0.12.1 255.255.255.252",
            " no shutdown",
            "ip route 10.255.0.2 255.255.255.255 10.0.12.2",
        ),
    )
    generated = HConfig.from_lines(
        Platform.CISCO_IOS,
        (
            "hostname r1",
            "interface Loopback0",
            " ip address 10.255.0.1 255.255.255.255",
            " no shutdown",
            "interface GigabitEthernet0/0",
            " ip address 10.0.12.1 255.255.255.252",
            " no shutdown",
        ),
    )
    context = _two_router_snapshot()
    workflow = WorkflowRemediation(running, generated)
    diff = workflow.differential_reachability(
        "r1",
        context_snapshot=context,
        dst_ips=["10.255.0.2/32"],
        ip_version=4,
    )
    assert diff.question == "differential_reachability"
    assert any(row["change"] == "decreased" for row in diff.rows())


def test_targeted_policy_questions_auto_hydrate_dormant_structures(
    tmp_path: Path,
) -> None:
    """Targeted ACL and route-policy questions auto-hydrate dormant structures."""
    ios_cfg = (
        "hostname r1\n"
        "interface GigabitEthernet0/0\n"
        " ip address 10.0.12.1 255.255.255.252\n"
        " ip access-group ACTIVE_ACL in\n"
        " no shutdown\n"
        "ip access-list extended ACTIVE_ACL\n"
        " permit tcp any any eq 443\n"
        " deny ip any any\n"
        "ip access-list extended ORPHAN_ACL\n"
        " permit tcp any any eq 8443\n"
        " deny ip any any\n"
        "route-map ORPHAN_RMAP permit 10\n"
        " set local-preference 200\n"
    )

    # 1. Auto-hydration from retained residual tree.
    snap_res = NetworkSnapshot()
    snap_res.load_devices_parallel(
        [("r1", Platform.CISCO_IOS, ios_cfg)],
        retain_residual=True,
        active_only=True,
    )
    assert snap_res.memory_stats()["dormant_structures_count"] >= 2

    flow_8443 = Flow(
        "10.0.0.10", "192.0.2.1", ip_protocol=6, src_port=50000, dst_port=8443
    )
    tested = snap_res.test_filters(flow_8443, nodes=["r1"], filters=["ORPHAN_ACL"])
    assert len(tested) == 1
    assert tested.rows()[0]["action"] == "permit"
    assert snap_res.memory_stats()["dormant_structures_count"] == 0

    compared = snap_res.compare_filters("r1", "ACTIVE_ACL", "ORPHAN_ACL")
    assert len(compared) >= 1

    # 2. Cold auto-hydration from registered DeviceSource (retain_residual=False).
    cfg_file = tmp_path / "r1.cfg"
    cfg_file.write_text(ios_cfg, encoding="utf-8")
    snap_cold = NetworkSnapshot()
    snap_cold.load_files_parallel(
        [("r1", Platform.CISCO_IOS, str(cfg_file))],
        retain_residual=False,
        active_only=True,
    )
    assert snap_cold.memory_stats()["dormant_structures_count"] >= 2

    witnesses = snap_cold.search_route_policies(
        "ORPHAN_RMAP", action="permit", node="r1"
    )
    assert len(witnesses) >= 1
    assert snap_cold.memory_stats()["dormant_structures_count"] == 0


def test_fleet_policy_interning_deduplicates_object_groups_in_place() -> None:
    """Identical object groups across devices share one interned entry in memory."""
    fw_cfg = (
        "config system global\n"
        '    set hostname "fw"\n'
        "end\n"
        "config firewall address\n"
        '    edit "NET_CORP"\n'
        "        set subnet 10.10.0.0 255.255.0.0\n"
        "    next\n"
        "end\n"
        "config firewall policy\n"
        "    edit 1\n"
        '        set srcintf "port1"\n'
        '        set dstintf "port2"\n'
        '        set srcaddr "NET_CORP"\n'
        '        set dstaddr "all"\n'
        "        set action accept\n"
        '        set service "ALL"\n'
        "    next\n"
        "end\n"
    )
    snap = NetworkSnapshot()
    snap.load_devices_parallel(
        [
            ("fw1", Platform.FORTINET_FORTIOS, fw_cfg),
            ("fw2", Platform.FORTINET_FORTIOS, fw_cfg),
        ],
        retain_residual=False,
        active_only=True,
    )
    stats = snap.memory_stats()
    assert stats["total_object_group_bindings"] >= 2
    assert stats["unique_object_groups"] == 1
    assert stats["unique_zone_policy_sets"] == 1


def test_fork_bind_and_hydrate_promotes_dormant_acl_without_mutating_parent(
    tmp_path: Path,
) -> None:
    """Binding a dormant ACL on a forked snapshot auto-hydrates and isolates parent."""
    ios_cfg = (
        "hostname fw1\n"
        "interface GigabitEthernet0/0\n"
        " ip address 192.0.2.1 255.255.255.0\n"
        " no shutdown\n"
        "interface GigabitEthernet0/1\n"
        " ip address 198.51.100.1 255.255.255.0\n"
        " no shutdown\n"
        "ip access-list extended BLOCK_HTTP\n"
        " deny tcp any any eq 80\n"
        " permit ip any any\n"
    )
    cfg_file = tmp_path / "fw1.cfg"
    cfg_file.write_text(ios_cfg, encoding="utf-8")

    parent = NetworkSnapshot()
    parent.load_files_parallel(
        [("fw1", Platform.CISCO_IOS, str(cfg_file))],
        retain_residual=False,
        active_only=True,
    )
    parent.add_host(
        "client",
        ipv4_addresses=["192.0.2.10/24"],
        gateway_ipv4="192.0.2.1",
    )
    parent.add_host(
        "server",
        ipv4_addresses=["198.51.100.10/24"],
        gateway_ipv4="198.51.100.1",
    )
    parent.add_layer1_edge("client", "eth0", "fw1", "GigabitEthernet0/0")
    parent.add_layer1_edge("server", "eth0", "fw1", "GigabitEthernet0/1")
    assert parent.memory_stats()["dormant_structures_count"] >= 1

    http_flow = Flow(
        "192.0.2.10", "198.51.100.10", ip_protocol=6, src_port=50000, dst_port=80
    )
    assert parent.traceroute("client", http_flow)[0].disposition == "accepted"

    branch = parent.fork()
    promoted = branch.bind_and_hydrate(
        "fw1", "GigabitEthernet0/0", "BLOCK_HTTP", direction="in", ip_version=4
    )
    assert promoted >= 1
    assert branch.memory_stats()["dormant_structures_count"] == 0
    assert branch.traceroute("client", http_flow)[0].disposition == "denied_in"

    # Parent snapshot remains isolated and unmodified.
    assert parent.memory_stats()["dormant_structures_count"] >= 1
    assert parent.traceroute("client", http_flow)[0].disposition == "accepted"


def test_load_gcp_json_firewalls_and_invalid_json() -> None:
    """NetworkSnapshot.load_gcp_json lowers GCP VPCs, firewalls, and VMs."""
    gcp_json = """{
        "networks": [{"name": "vpc-prod"}],
        "subnetworks": [
            {"name": "sub-app", "network": "vpc-prod", "ipCidrRange": "10.10.0.0/24"},
            {"name": "sub-db", "network": "vpc-prod", "ipCidrRange": "10.20.0.0/24"}
        ],
        "firewalls": [{
            "name": "allow-web-to-db",
            "network": "vpc-prod",
            "priority": 1000,
            "direction": "INGRESS",
            "sourceTags": ["web"],
            "targetTags": ["db"],
            "allowed": [{"ipProtocol": "tcp", "ports": ["5432"]}]
        }],
        "instances": [
            {
                "name": "vm-web",
                "subnetwork": "sub-app",
                "networkIp": "10.10.0.10",
                "tags": ["web"]
            },
            {
                "name": "vm-db",
                "subnetwork": "sub-db",
                "networkIp": "10.20.0.10",
                "tags": ["db"]
            }
        ]
    }"""

    snap = NetworkSnapshot()
    snap.load_gcp_json(gcp_json)
    assert "vpc-prod" in snap.device_names()

    pg_flow = Flow(
        "10.10.0.10", "10.20.0.10", ip_protocol=6, src_port=50000, dst_port=5432
    )
    assert snap.traceroute("vm-web", pg_flow)[0].disposition == "accepted"

    ssh_flow = Flow(
        "10.10.0.10", "10.20.0.10", ip_protocol=6, src_port=50000, dst_port=22
    )
    assert snap.traceroute("vm-web", ssh_flow)[0].disposition == "denied_out"

    with pytest.raises(ValueError, match="key must be a string"):
        snap.load_gcp_json("{invalid-json")


def test_policy_path_resiliency_control_plane_and_route_leak() -> None:
    """Exercise policy_path, resiliency, control-plane security, and route leaks."""
    snap = _two_router_snapshot()
    flow = Flow("10.255.0.1", "10.255.0.2", ip_protocol=6, src_port=50000, dst_port=443)

    path_tbl = snap.policy_path("r1", flow, bidirectional=True, max_hops=16)
    assert path_tbl.question == "policy_path"
    assert len(path_tbl) >= 1

    resiliency_tbl = snap.find_resiliency_issues(
        nodes=["r1", "r2"],
        min_bandwidth_bps=10_000_000_000,
        max_detection_ms=1_000,
        max_recovery_ms=3_000,
    )
    assert resiliency_tbl.question == "resiliency_issues"
    assert len(resiliency_tbl) >= 1

    sec_tbl = snap.control_plane_security(
        nodes=["r1", "r2"],
        require_max_prefix_on_ibgp=True,
        require_auth_on_ibgp=True,
        check_copp=True,
    )
    assert sec_tbl.question == "control_plane_security"
    assert len(sec_tbl) >= 1

    leak_tbl = snap.simulate_route_leak(
        "r1",
        scenario="rfc1918",
        prefix="10.99.0.0/16",
        origin_as=65500,
    )
    assert leak_tbl.question == "route_leak_simulation"

    default_leak = snap.simulate_route_leak(
        "r1",
        scenario="default",
        quarantine_nodes=["r1"],
    )
    assert default_leak.question == "route_leak_simulation"

    hijack_leak = snap.simulate_route_leak(
        "r1",
        scenario="hijack",
        prefix="10.255.0.2/32",
    )
    assert hijack_leak.question == "route_leak_simulation"

    with pytest.raises(ValueError, match="invalid route-leak scenario"):
        snap.simulate_route_leak("r1", scenario="bogus_scenario")


def test_site_symmetry_clusters_isomorphic_sites_and_flags_snowflake() -> None:
    """Site symmetry clusters isomorphic branches and flags structural snowflakes."""
    snap = NetworkSnapshot()
    for idx in (1, 2, 3):
        cfg = HConfig.from_lines(
            Platform.CISCO_IOS,
            (
                f"hostname site0{idx}-rtr",
                "interface Loopback0",
                f" ip address 10.255.{idx}.1 255.255.255.255",
                " no shutdown",
                "interface GigabitEthernet0/0",
                f" ip address 10.10.{idx}.1 255.255.255.252",
                " no shutdown",
            ),
        )
        snap.add_hconfig(f"site0{idx}-rtr", cfg)

    snowflake_cfg = HConfig.from_lines(
        Platform.CISCO_IOS,
        (
            "hostname site04-rtr",
            "ip access-list extended EXTRA_ACL",
            " permit tcp any any eq 443",
            "interface Loopback0",
            " ip address 10.255.4.1 255.255.255.255",
            " no shutdown",
            "interface GigabitEthernet0/0",
            " ip address 10.10.4.1 255.255.255.252",
            " ip access-group EXTRA_ACL in",
            " no shutdown",
        ),
    )
    snap.add_hconfig("site04-rtr", snowflake_cfg)

    sym_tbl = snap.site_symmetry(site_delimiter="-", snowflake_max_size=1)
    assert sym_tbl.question == "site_symmetry"
    assert len(sym_tbl) == 4
    snowflakes = [row["site"] for row in sym_tbl.rows() if row["is_snowflake"]]
    assert snowflakes == ["site04"]

    mapped_tbl = snap.site_symmetry(
        site_map={
            "site01-rtr": "branch-a",
            "site02-rtr": "branch-b",
            "site03-rtr": "branch-c",
            "site04-rtr": "branch-d",
        },
        snowflake_max_size=1,
    )
    assert len(mapped_tbl) == 4
    assert [row["site"] for row in mapped_tbl.rows() if row["is_snowflake"]] == [
        "branch-d"
    ]


def test_lazy_snapshot_demand_driven_tiers_and_parity(tmp_path: Path) -> None:
    """LazySnapshot reads only required files per tier and matches NetworkSnapshot."""
    configs_dir = tmp_path / "configs"
    configs_dir.mkdir()

    configs: dict[str, str] = {
        "r1-a": (
            "hostname r1-a\n"
            "interface GigabitEthernet0/0\n"
            " ip address 10.10.0.1 255.255.255.252\n"
            " no shutdown\n"
            "router bgp 65001\n"
            " neighbor 10.10.0.2 remote-as 65002\n"
        ),
        "r2-a": (
            "hostname r2-a\n"
            "interface GigabitEthernet0/0\n"
            " ip address 10.10.0.2 255.255.255.252\n"
            " no shutdown\n"
            "router bgp 65002\n"
            " neighbor 10.10.0.1 remote-as 65001\n"
        ),
        "fw-a": (
            "hostname fw-a\n"
            "ip access-list extended IN_ACL\n"
            " permit ip any any\n"
            " deny tcp any any eq 23\n"
            "interface GigabitEthernet0/0\n"
            " ip address 10.10.2.1 255.255.255.0\n"
            " ip access-group IN_ACL in\n"
            " no shutdown\n"
        ),
        "fw-b": (
            "hostname fw-b\n"
            "ip access-list extended SITE_B\n"
            " permit ip any any\n"
            "interface GigabitEthernet0/0\n"
            " ip address 10.20.2.1 255.255.255.0\n"
            " ip access-group SITE_B in\n"
            " no shutdown\n"
        ),
    }

    eager = NetworkSnapshot()
    for name, raw in configs.items():
        (configs_dir / f"{name}.cfg").write_text(raw, encoding="utf-8")
        eager.add_hconfig(name, HConfig.from_text(Platform.CISCO_IOS, raw))

    lazy = LazySnapshot.from_dir(str(tmp_path))
    assert lazy.device_names == ["fw-a", "fw-b", "r1-a", "r2-a"]
    assert json.loads(lazy.stats_json())["blobs_read"] == 0
    assert json.loads(lazy.stats_json())["hydrated_devices"] == 0

    # Tier 0: only fw-a is read and parsed; 0 dataplane builds.
    assert lazy.filter_line_reachability(nodes=["fw-a"]).rows() == (
        eager.filter_line_reachability(nodes=["fw-a"]).rows()
    )
    t0_stats = json.loads(lazy.stats_json())
    assert t0_stats["hydrated_devices"] == 1
    assert t0_stats["dataplane_builds"] == 0
    assert t0_stats["tier0_queries"] == 1

    # Tier 1: only Site A BGP peers (r1-a, r2-a) are hydrated; fw-b stays unread.
    assert lazy.bgp_session_compatibility(nodes=["r1-a"]).rows() == (
        eager.bgp_session_compatibility(nodes=["r1-a"]).rows()
    )
    t1_stats = json.loads(lazy.stats_json())
    assert t1_stats["hydrated_devices"] == 3
    assert t1_stats["tier1_queries"] == 1

    # Tier 3 / materialize: hydrates remaining fw-b and matches eager routes.
    assert lazy.routes().rows() == eager.routes().rows()
    full_snap = lazy.materialize()
    assert len(full_snap.device_names()) == 4

    # In-memory constructor & from_files constructor smoke check.
    lazy_mem = LazySnapshot.from_configs(configs)
    assert lazy_mem.unused_structures(nodes=["fw-b"]).rows() == (
        eager.unused_structures(nodes=["fw-b"]).rows()
    )
    lazy_files = LazySnapshot.from_files(
        [str(configs_dir / "fw-a.cfg"), str(configs_dir / "fw-b.cfg")],
    )
    assert lazy_files.device_names == ["fw-a", "fw-b"]
