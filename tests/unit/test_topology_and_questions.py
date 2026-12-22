"""Unit tests for `NetworkSnapshot`, `Flow`, `Trace`, `AnswerTable`, and assertions."""

from __future__ import annotations

import json
from concurrent.futures import ThreadPoolExecutor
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
from hier_config.experimental.network import Network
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


def _r1_config(*, with_static: bool = True) -> HConfig:
    lines = [
        "hostname r1",
        "interface Loopback0",
        " ip address 10.255.0.1 255.255.255.255",
        " no shutdown",
        "interface GigabitEthernet0/0",
        " ip address 10.0.12.1 255.255.255.252",
        " no shutdown",
        *(["ip route 10.255.0.2 255.255.255.255 10.0.12.2"] if with_static else []),
    ]
    return HConfig.from_lines(Platform.CISCO_IOS, tuple(lines))


def _two_router_snapshot() -> NetworkSnapshot:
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
    snap.add_hconfig("r1", _r1_config())
    snap.add_device("r2", NeutralConfig.from_hconfig(r2))
    snap.add_layer1_edge("r1", "GigabitEthernet0/0", "r2", "GigabitEthernet0/0")
    return snap


def test_topology_and_questions_exports_share_native_identity() -> None:
    assert hier_experimental.NetworkSnapshot is TopologyNetworkSnapshot
    assert hier_experimental.Flow is QuestionsFlow
    assert hier_experimental.Trace is QuestionsTrace
    assert hier_experimental.AnswerTable is QuestionsAnswerTable
    assert hier_experimental.AssertionResult is QuestionsAssertionResult


def test_snapshot_topology_edges_and_hosts() -> None:
    snap = _two_router_snapshot()
    snap.add_host(
        "h1",
        interface="eth0",
        ipv4_addresses=["192.0.2.10/24"],
        gateway_ipv4="192.0.2.1",
    )
    assert (snap.device_names(), snap.host_names()) == (["r1", "r2"], ["h1"])
    assert "NetworkSnapshot(devices=2, hosts=1)" in repr(snap)

    l1, l2, l3 = snap.layer1_edges(), snap.layer2_edges(), snap.layer3_edges()
    assert ("r1", "GigabitEthernet0/0", "r2", "GigabitEthernet0/0") in l1
    assert ("r2", "GigabitEthernet0/0", "r1", "GigabitEthernet0/0") in l1
    assert len(l2) >= 2
    assert any(e[0] == "r1" and e[3] == "r2" and e[6] == "10.0.12.0/30" for e in l3)

    edges_l3 = snap.edges("layer3")
    assert (edges_l3.question, "node1" in edges_l3.columns(), len(edges_l3)) == (
        "edges_layer3",
        True,
        len(l3),
    )
    assert (len(snap.edges("layer1")), len(snap.edges("layer2"))) == (len(l1), len(l2))
    with pytest.raises(ValueError, match="unknown edge_type"):
        snap.edges("layer9")
    with pytest.raises(ValueError, match="invalid IPv4 prefix"):
        snap.add_host("bad-host", ipv4_addresses=["not-a-prefix"])


def test_flow_traceroute_and_assertions() -> None:
    snap = _two_router_snapshot()
    flow = Flow(
        "10.255.0.1",
        "10.255.0.2",
        ip_protocol=6,
        src_port=12345,
        dst_port=443,
        tcp_flags=2,
    )
    assert (
        flow.src_ip,
        flow.dst_ip,
        flow.ip_protocol,
        flow.src_port,
        flow.dst_port,
        flow.icmp_type,
        flow.icmp_code,
        flow.tcp_flags,
    ) == ("10.255.0.1", "10.255.0.2", 6, 12345, 443, 0, 0, 2)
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
    assert (
        trace.disposition,
        trace.is_accepted,
        trace.is_successful,
        trace.hop_count,
        trace.hops,
    ) == ("accepted", True, True, 2, ["r1(default)", "r2(default)"])
    assert "Trace(" in repr(trace)
    assert json.loads(trace.to_json())["disposition"] == "accepted"

    table = snap.traceroute_table("r1", flow)
    assert isinstance(table, AnswerTable)
    assert (
        table.question,
        bool(table),
        len(table),
        table.rows()[0]["disposition"],
    ) == ("traceroute", True, 1, "accepted")
    assert json.loads(table.to_json())["question"] == "traceroute"
    with pytest.raises(ValueError, match="invalid src_ip"):
        Flow("not-an-ip", "10.0.0.1")

    all_ok = assert_all_flows_accepted(table)
    assert isinstance(all_ok, AssertionResult)
    assert (
        all_ok.passed,
        bool(all_ok),
        all_ok.assertion,
        "accepted" in all_ok.message,
        all_ok.failing_rows(),
    ) == (True, True, "assert_all_flows_accepted", True, [])
    all_ok.raise_for_failure()
    assert "AssertionResult(" in repr(all_ok)

    no_ok = assert_no_flows_accepted(table)
    assert (no_ok.passed, bool(no_ok), len(no_ok.failing_rows())) == (False, False, 1)
    with pytest.raises(AssertionError, match="assert_no_flows_accepted"):
        no_ok.raise_for_failure()


def test_symbolic_reachability_routes_and_differential_reachability() -> None:
    before = _two_router_snapshot()
    reach = before.reachability(
        start_node="r1", dst_ips=["10.255.0.2/32"], ip_version=4
    )
    assert (reach.question, assert_all_flows_accepted(reach).passed) == (
        "reachability",
        True,
    )
    routes = before.routes(nodes=["r1"], protocols=["static"])
    assert routes.question == "routes"
    assert any(row["network"] == "10.255.0.2/32" for row in routes.rows())

    after = _two_router_snapshot()
    after.add_hconfig("r1", _r1_config(with_static=False))
    diff = before.differential_reachability(
        after, start_node="r1", dst_ips=["10.255.0.2/32"], ip_version=4
    )
    assert (diff.question, len(diff) >= 1) == ("differential_reachability", True)
    assert any(row["change"] == "decreased" for row in diff.rows())

    wf_diff = WorkflowRemediation(
        _r1_config(), _r1_config(with_static=False)
    ).differential_reachability(
        "r1",
        context_snapshot=_two_router_snapshot(),
        dst_ips=["10.255.0.2/32"],
        ip_version=4,
    )
    assert wf_diff.question == "differential_reachability"
    assert any(row["change"] == "decreased" for row in wf_diff.rows())


def test_acl_questions_and_structure_checks() -> None:
    snap = NetworkSnapshot()
    snap.add_hconfig(
        "fw1",
        HConfig.from_lines(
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
        ),
    )
    tested = snap.test_filters(
        Flow("10.0.0.10", "192.0.2.1", ip_protocol=6, src_port=50000, dst_port=443),
        nodes=["fw1"],
        filters=["WEB_IN"],
    )
    assert (len(tested), tested.rows()[0]["action"]) == (1, "permit")
    shadowed = snap.filter_line_reachability(nodes=["fw1"], filters=["WEB_IN"])
    assert len(shadowed) >= 1
    assert assert_no_shadowed_filter_lines(shadowed).passed is False
    undef = snap.undefined_references(nodes=["fw1"])
    assert any(row["structure_name"] == "MISSING_ACL" for row in undef.rows())
    assert assert_zero_undefined_references(undef).passed is False
    assert any(
        row["structure_name"] == "UNUSED_ACL"
        for row in snap.unused_structures(nodes=["fw1"]).rows()
    )


def test_targeted_policy_questions_auto_hydrate_dormant_structures(
    tmp_path: Path,
) -> None:
    ios_cfg = (
        "hostname r1\ninterface GigabitEthernet0/0\n ip address 10.0.12.1 255.255.255.252\n"
        " ip access-group ACTIVE_ACL in\n no shutdown\nip access-list extended ACTIVE_ACL\n"
        " permit tcp any any eq 443\n deny ip any any\nip access-list extended ORPHAN_ACL\n"
        " permit tcp any any eq 8443\n deny ip any any\nroute-map ORPHAN_RMAP permit 10\n"
        " set local-preference 200\n"
    )
    snap_res = NetworkSnapshot()
    snap_res.load_devices_parallel(
        [("r1", Platform.CISCO_IOS, ios_cfg)], retain_residual=True, active_only=True
    )
    assert snap_res.memory_stats()["dormant_structures_count"] >= 2
    tested = snap_res.test_filters(
        Flow("10.0.0.10", "192.0.2.1", ip_protocol=6, src_port=50000, dst_port=8443),
        nodes=["r1"],
        filters=["ORPHAN_ACL"],
    )
    assert (
        len(tested),
        tested.rows()[0]["action"],
        snap_res.memory_stats()["dormant_structures_count"],
    ) == (1, "permit", 0)
    assert len(snap_res.compare_filters("r1", "ACTIVE_ACL", "ORPHAN_ACL")) >= 1

    cfg_file = tmp_path / "r1.cfg"
    cfg_file.write_text(ios_cfg, encoding="utf-8")
    snap_cold = NetworkSnapshot()
    snap_cold.load_files_parallel(
        [("r1", Platform.CISCO_IOS, str(cfg_file))],
        retain_residual=False,
        active_only=True,
    )
    assert snap_cold.memory_stats()["dormant_structures_count"] >= 2
    assert (
        len(snap_cold.search_route_policies("ORPHAN_RMAP", action="permit", node="r1"))
        >= 1
    )
    assert snap_cold.memory_stats()["dormant_structures_count"] == 0


def test_fleet_policy_interning_and_fork_hydration(tmp_path: Path) -> None:
    fw_cfg = (
        'config system global\n    set hostname "fw"\nend\nconfig firewall address\n'
        '    edit "NET_CORP"\n        set subnet 10.10.0.0 255.255.0.0\n    next\nend\n'
        'config firewall policy\n    edit 1\n        set srcintf "port1"\n        set dstintf "port2"\n'
        '        set srcaddr "NET_CORP"\n        set dstaddr "all"\n        set action accept\n'
        '        set service "ALL"\n    next\nend\n'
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
    assert (stats["unique_object_groups"], stats["unique_zone_policy_sets"]) == (1, 1)

    cfg_file = tmp_path / "fw1.cfg"
    cfg_file.write_text(
        "hostname fw1\ninterface GigabitEthernet0/0\n ip address 192.0.2.1 255.255.255.0\n no shutdown\n"
        "interface GigabitEthernet0/1\n ip address 198.51.100.1 255.255.255.0\n no shutdown\n"
        "ip access-list extended BLOCK_HTTP\n deny tcp any any eq 80\n permit ip any any\n",
        encoding="utf-8",
    )
    parent = NetworkSnapshot()
    parent.load_files_parallel(
        [("fw1", Platform.CISCO_IOS, str(cfg_file))],
        retain_residual=False,
        active_only=True,
    )
    parent.add_host(
        "client", ipv4_addresses=["192.0.2.10/24"], gateway_ipv4="192.0.2.1"
    )
    parent.add_host(
        "server", ipv4_addresses=["198.51.100.10/24"], gateway_ipv4="198.51.100.1"
    )
    parent.add_layer1_edge("client", "eth0", "fw1", "GigabitEthernet0/0")
    parent.add_layer1_edge("server", "eth0", "fw1", "GigabitEthernet0/1")
    assert parent.memory_stats()["dormant_structures_count"] >= 1
    http_flow = Flow(
        "192.0.2.10", "198.51.100.10", ip_protocol=6, src_port=50000, dst_port=80
    )
    assert parent.traceroute("client", http_flow)[0].disposition == "accepted"

    branch = parent.fork()
    assert (
        branch.bind_and_hydrate(
            "fw1", "GigabitEthernet0/0", "BLOCK_HTTP", direction="in", ip_version=4
        )
        >= 1
    )
    assert branch.memory_stats()["dormant_structures_count"] == 0
    assert branch.traceroute("client", http_flow)[0].disposition == "denied_in"
    assert parent.memory_stats()["dormant_structures_count"] >= 1
    assert parent.traceroute("client", http_flow)[0].disposition == "accepted"


def test_load_gcp_json_firewalls_and_invalid_json() -> None:
    gcp_json = json.dumps(
        {
            "networks": [{"name": "vpc-prod"}],
            "subnetworks": [
                {
                    "name": "sub-app",
                    "network": "vpc-prod",
                    "ipCidrRange": "10.10.0.0/24",
                },
                {
                    "name": "sub-db",
                    "network": "vpc-prod",
                    "ipCidrRange": "10.20.0.0/24",
                },
            ],
            "firewalls": [
                {
                    "name": "allow-web-to-db",
                    "network": "vpc-prod",
                    "priority": 1000,
                    "direction": "INGRESS",
                    "sourceTags": ["web"],
                    "targetTags": ["db"],
                    "allowed": [{"ipProtocol": "tcp", "ports": ["5432"]}],
                }
            ],
            "instances": [
                {
                    "name": "vm-web",
                    "subnetwork": "sub-app",
                    "networkIp": "10.10.0.10",
                    "tags": ["web"],
                },
                {
                    "name": "vm-db",
                    "subnetwork": "sub-db",
                    "networkIp": "10.20.0.10",
                    "tags": ["db"],
                },
            ],
        }
    )
    snap = NetworkSnapshot()
    snap.load_gcp_json(gcp_json)
    assert "vpc-prod" in snap.device_names()
    assert (
        snap.traceroute(
            "vm-web",
            Flow(
                "10.10.0.10", "10.20.0.10", ip_protocol=6, src_port=50000, dst_port=5432
            ),
        )[0].disposition
        == "accepted"
    )
    assert (
        snap.traceroute(
            "vm-web",
            Flow(
                "10.10.0.10", "10.20.0.10", ip_protocol=6, src_port=50000, dst_port=22
            ),
        )[0].disposition
        == "denied_out"
    )
    with pytest.raises(ValueError, match="key must be a string"):
        snap.load_gcp_json("{invalid-json")


def test_policy_path_resiliency_control_plane_route_leak_and_site_symmetry() -> None:
    snap = _two_router_snapshot()
    flow = Flow("10.255.0.1", "10.255.0.2", ip_protocol=6, src_port=50000, dst_port=443)
    for tbl, q_name in (
        (snap.policy_path("r1", flow, bidirectional=True, max_hops=16), "policy_path"),
        (
            snap.find_resiliency_issues(
                nodes=["r1", "r2"],
                min_bandwidth_bps=10_000_000_000,
                max_detection_ms=1_000,
                max_recovery_ms=3_000,
            ),
            "resiliency_issues",
        ),
        (
            snap.control_plane_security(
                nodes=["r1", "r2"],
                require_max_prefix_on_ibgp=True,
                require_auth_on_ibgp=True,
                check_copp=True,
            ),
            "control_plane_security",
        ),
    ):
        assert tbl.question == q_name
        assert len(tbl) >= 1

    assert (
        snap.simulate_route_leak(
            "r1", scenario="rfc1918", prefix="10.99.0.0/16", origin_as=65500
        ).question
        == "route_leak_simulation"
    )
    assert (
        snap.simulate_route_leak(
            "r1", scenario="default", quarantine_nodes=["r1"]
        ).question
        == "route_leak_simulation"
    )
    assert (
        snap.simulate_route_leak(
            "r1", scenario="hijack", prefix="10.255.0.2/32"
        ).question
        == "route_leak_simulation"
    )
    with pytest.raises(ValueError, match="invalid route-leak scenario"):
        snap.simulate_route_leak("r1", scenario="bogus_scenario")

    sym_snap = NetworkSnapshot()
    for idx in (1, 2, 3):
        sym_snap.add_hconfig(
            f"site0{idx}-rtr",
            HConfig.from_lines(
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
            ),
        )
    sym_snap.add_hconfig(
        "site04-rtr",
        HConfig.from_lines(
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
        ),
    )
    sym_tbl = sym_snap.site_symmetry(site_delimiter="-", snowflake_max_size=1)
    assert (sym_tbl.question, len(sym_tbl)) == ("site_symmetry", 4)
    assert [row["site"] for row in sym_tbl.rows() if row["is_snowflake"]] == ["site04"]
    mapped_tbl = sym_snap.site_symmetry(
        site_map={
            f"site0{i}-rtr": f"branch-{c}" for i, c in enumerate("abcd", start=1)
        },
        snowflake_max_size=1,
    )
    assert len(mapped_tbl) == 4
    assert [row["site"] for row in mapped_tbl.rows() if row["is_snowflake"]] == [
        "branch-d"
    ]


def test_lazy_snapshot_demand_driven_tiers_and_parity(tmp_path: Path) -> None:
    configs_dir = tmp_path / "configs"
    configs_dir.mkdir()
    configs: dict[str, str] = {
        "r1-a": "hostname r1-a\ninterface GigabitEthernet0/0\n ip address 10.10.0.1 255.255.255.252\n no shutdown\nrouter bgp 65001\n neighbor 10.10.0.2 remote-as 65002\n",
        "r2-a": "hostname r2-a\ninterface GigabitEthernet0/0\n ip address 10.10.0.2 255.255.255.252\n no shutdown\nrouter bgp 65002\n neighbor 10.10.0.1 remote-as 65001\n",
        "fw-a": "hostname fw-a\nip access-list extended IN_ACL\n permit ip any any\n deny tcp any any eq 23\ninterface GigabitEthernet0/0\n ip address 10.10.2.1 255.255.255.0\n ip access-group IN_ACL in\n no shutdown\n",
        "fw-b": "hostname fw-b\nip access-list extended SITE_B\n permit ip any any\ninterface GigabitEthernet0/0\n ip address 10.20.2.1 255.255.255.0\n ip access-group SITE_B in\n no shutdown\n",
    }
    eager = NetworkSnapshot()
    for name, raw in configs.items():
        (configs_dir / f"{name}.cfg").write_text(raw, encoding="utf-8")
        eager.add_hconfig(name, HConfig.from_text(Platform.CISCO_IOS, raw))

    lazy = LazySnapshot.from_dir(str(tmp_path))
    assert lazy.device_names == ["fw-a", "fw-b", "r1-a", "r2-a"]
    init_stats = json.loads(lazy.stats_json())
    assert (init_stats["blobs_read"], init_stats["hydrated_devices"]) == (0, 0)

    assert (
        lazy.filter_line_reachability(nodes=["fw-a"]).rows()
        == eager.filter_line_reachability(nodes=["fw-a"]).rows()
    )
    t0 = json.loads(lazy.stats_json())
    assert (t0["hydrated_devices"], t0["dataplane_builds"], t0["tier0_queries"]) == (
        1,
        0,
        1,
    )

    assert (
        lazy.bgp_session_compatibility(nodes=["r1-a"]).rows()
        == eager.bgp_session_compatibility(nodes=["r1-a"]).rows()
    )
    t1 = json.loads(lazy.stats_json())
    assert (t1["hydrated_devices"], t1["tier1_queries"]) == (3, 1)

    assert lazy.routes().rows() == eager.routes().rows()
    assert len(lazy.materialize().device_names()) == 4
    assert (
        LazySnapshot.from_configs(configs).unused_structures(nodes=["fw-b"]).rows()
        == eager.unused_structures(nodes=["fw-b"]).rows()
    )
    assert LazySnapshot.from_files(
        [str(configs_dir / "fw-a.cfg"), str(configs_dir / "fw-b.cfg")]
    ).device_names == ["fw-a", "fw-b"]


def test_lazy_snapshot_zero_reparse_model_reload_and_concurrent_threads(
    tmp_path: Path,
) -> None:
    """Verify GIL-free concurrent queries, zero-reparse DeviceHandle.model, and reload."""
    site_a = tmp_path / "site-a"
    site_a.mkdir()
    (site_a / "r1.cfg").write_text(
        "hostname r1\ninterface Loopback0\n ip address 10.10.0.1 255.255.255.255\n",
        encoding="utf-8",
    )
    (site_a / "r2.cfg").write_text(
        "hostname r2\ninterface Loopback0\n ip address 10.10.0.2 255.255.255.255\n",
        encoding="utf-8",
    )
    (tmp_path / "inventory.json").write_text(
        json.dumps({"devices": {"r1": {"platform": "CISCO_IOS", "site": "site-a"}}}),
        encoding="utf-8",
    )

    net = Network.open(tmp_path)
    assert sorted(net.device_names) == ["r1", "r2"]

    # Repeated DeviceHandle.model accesses borrow the cached Arc with blobs_read == 1.
    m1 = net["r1"].model
    m2 = net["r1"].model
    assert m1.interfaces is not None
    assert m2.interfaces is not None
    assert net.stats().blobs_read == 1

    # Concurrent ThreadPoolExecutor queries release the GIL without deadlock.
    lazy = LazySnapshot.from_dir(str(tmp_path))

    def _query(node: str) -> int:
        return len(lazy.interface_properties(nodes=[node]).rows())

    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(_query, ["r1", "r2", "r1", "r2"]))
    assert all(count >= 1 for count in results)

    cache_stats = json.loads(lazy.cache_stats_json())
    assert cache_stats["max_bytes"] > 0

    # Modify r2 on disk and call reload().
    (site_a / "r2.cfg").write_text(
        "hostname r2\ninterface Loopback0\n ip address 10.10.0.2 255.255.255.255\n"
        " description reloaded\n",
        encoding="utf-8",
    )
    reload_report = json.loads(lazy.reload())
    assert reload_report["modified"] == 1
    assert reload_report["unchanged"] == 1
