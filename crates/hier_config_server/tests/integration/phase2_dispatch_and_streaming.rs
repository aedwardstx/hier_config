//! Phase 2 TDD integration tests: `adjacency_obstructions` unification (I-01),
//! strict parameter validation & dispatch parity (I-07), secret redaction (I-09),
//! and streaming fleet assertion fixes (I-02).

use std::sync::Arc;
use std::time::{Duration, Instant};

use hier_config_questions_core::AnswerValue;
use hier_config_runtime::datasets::{LoadedDataset, load_snapshot_dir};
use hier_config_runtime::error::ServerError;
use hier_config_runtime::questions::dispatch_question;
use hier_config_server::registry::SnapshotRegistry;
use hier_config_server::streaming::{FleetScanKind, StreamingScanManager};
use serde_json::{Value, json};

fn build_healthy_two_router_dataset(id: &str) -> (tempfile::TempDir, LoadedDataset) {
    let dir = tempfile::tempdir().expect("tempdir");
    let cfg_dir = dir.path().join("configs");
    std::fs::create_dir_all(&cfg_dir).expect("mkdir configs");

    let r1_cfg = "\
hostname r1
!
interface Loopback0
 ip address 192.0.2.1 255.255.255.255
 ip router isis CORE
!
interface GigabitEthernet0/0
 ip address 10.0.12.1 255.255.255.252
 ip router isis CORE
 isis network point-to-point
!
interface Tunnel0
 ip address 172.16.0.1 255.255.255.252
 tunnel source 10.0.12.1
 tunnel destination 10.0.12.2
 tunnel mode ipsec ipv4
 tunnel protection ipsec profile PROF1
!
router ospf 1
 router-id 192.0.2.1
 passive-interface Loopback0
 network 10.0.12.0 0.0.0.3 area 0
 network 192.0.2.1 0.0.0.0 area 0
!
router isis CORE
 net 49.0001.0000.0000.0001.00
 is-type level-2-only
 passive-interface Loopback0
!
router bgp 65001
 neighbor 10.0.12.2 remote-as 65002
!
snmp-server community super-secret-ro RO
!
end
";

    let r2_cfg = "\
hostname r2
!
interface Loopback0
 ip address 192.0.2.2 255.255.255.255
 ip router isis CORE
!
interface GigabitEthernet0/0
 ip address 10.0.12.2 255.255.255.252
 ip router isis CORE
 isis network point-to-point
!
interface Tunnel0
 ip address 172.16.0.2 255.255.255.252
 tunnel source 10.0.12.2
 tunnel destination 10.0.12.1
 tunnel mode ipsec ipv4
 tunnel protection ipsec profile PROF1
!
router ospf 1
 router-id 192.0.2.2
 passive-interface Loopback0
 network 10.0.12.0 0.0.0.3 area 0
 network 192.0.2.2 0.0.0.0 area 0
!
router isis CORE
 net 49.0001.0000.0000.0002.00
 is-type level-2-only
 passive-interface Loopback0
!
router bgp 65002
 neighbor 10.0.12.1 remote-as 65001
!
end
";

    std::fs::write(cfg_dir.join("r1.cfg"), r1_cfg).expect("write r1.cfg");
    std::fs::write(cfg_dir.join("r2.cfg"), r2_cfg).expect("write r2.cfg");

    let ds = load_snapshot_dir(id, dir.path()).expect("load healthy dataset");
    (dir, ds)
}

fn build_broken_two_router_dataset(id: &str) -> (tempfile::TempDir, LoadedDataset) {
    let dir = tempfile::tempdir().expect("tempdir");
    let cfg_dir = dir.path().join("configs");
    std::fs::create_dir_all(&cfg_dir).expect("mkdir configs");

    let r1_cfg = "\
hostname r1
!
interface Loopback0
 ip address 192.0.2.1 255.255.255.255
!
interface GigabitEthernet0/0
 ip address 10.0.12.1 255.255.255.252
!
interface Tunnel0
 ip address 172.16.0.1 255.255.255.252
 tunnel source 10.0.12.1
 tunnel destination 10.0.12.2
 tunnel mode ipsec ipv4
 tunnel protection ipsec profile PROF1
!
router ospf 1
 router-id 192.0.2.1
 network 10.0.12.0 0.0.0.3 area 0
!
router bgp 65001
 neighbor 10.0.12.2 remote-as 65002
!
end
";

    // r2 has mismatched BGP AS (65999), mismatched OSPF area (51), and mismatched IPsec destination
    let r2_cfg = "\
hostname r2
!
interface Loopback0
 ip address 192.0.2.2 255.255.255.255
!
interface GigabitEthernet0/0
 ip address 10.0.12.2 255.255.255.252
!
interface Tunnel0
 ip address 172.16.0.2 255.255.255.252
 tunnel source 10.0.12.2
 tunnel destination 198.51.100.99
 tunnel mode ipsec ipv4
 tunnel protection ipsec profile PROF1
!
router ospf 1
 router-id 192.0.2.2
 network 10.0.12.0 0.0.0.3 area 51
!
router bgp 65999
 neighbor 10.0.12.1 remote-as 65001
!
end
";

    std::fs::write(cfg_dir.join("r1.cfg"), r1_cfg).expect("write r1.cfg");
    std::fs::write(cfg_dir.join("r2.cfg"), r2_cfg).expect("write r2.cfg");

    let ds = load_snapshot_dir(id, dir.path()).expect("load broken dataset");
    (dir, ds)
}

#[test]
fn adjacency_obstructions_reports_zero_rows_for_healthy_sessions_and_passive_stubs() {
    let (_dir, ds) = build_healthy_two_router_dataset("healthy-adj");

    let tbl = dispatch_question(&ds, "adjacency_obstructions", &[], &Value::Null)
        .expect("adjacency_obstructions should succeed");
    assert!(
        tbl.rows().is_empty(),
        "expected 0 obstructions for healthy BGP/OSPF/ISIS/IPsec + passive stubs, got {} row(s): {:?}",
        tbl.rows().len(),
        tbl.rows()
    );

    let col_names: Vec<&str> = tbl.columns().iter().map(|c| c.name.as_str()).collect();
    for expected in [
        "protocol",
        "node",
        "vrf",
        "interface",
        "peer",
        "obstruction_kind",
        "reason",
        "blame_device",
        "blame_interface",
        "blame_rule",
        "matched_line",
    ] {
        assert!(
            col_names.contains(&expected),
            "adjacency_obstructions missing column '{expected}'; got {col_names:?}"
        );
    }
}

#[test]
fn adjacency_obstructions_reports_genuine_failures_with_blame_columns() {
    let (_dir, ds) = build_broken_two_router_dataset("broken-adj");

    let tbl = dispatch_question(&ds, "adjacency_obstructions", &[], &Value::Null)
        .expect("adjacency_obstructions should succeed");
    assert!(
        !tbl.rows().is_empty(),
        "expected genuine BGP/OSPF/IPsec obstructions"
    );

    let protos: Vec<&str> = tbl
        .rows()
        .iter()
        .filter_map(|r| r.get("protocol").and_then(AnswerValue::as_str))
        .collect();
    assert!(
        protos.iter().any(|p| p.contains("bgp")),
        "expected BGP obstruction in {protos:?}"
    );
    assert!(
        protos.iter().any(|p| p.contains("ospf")),
        "expected OSPF obstruction in {protos:?}"
    );
    assert!(
        protos.iter().any(|p| p.contains("ipsec")),
        "expected IPsec obstruction in {protos:?}"
    );
    for row in tbl.rows() {
        let blame_dev = row
            .get("blame_device")
            .and_then(AnswerValue::as_str)
            .unwrap_or("");
        assert!(
            !blame_dev.is_empty(),
            "expected non-empty blame_device on obstruction row: {row:?}"
        );
    }
}

#[test]
fn test_filters_checked_rejects_invalid_port_protocol_combo() {
    let (_dir, ds) = build_healthy_two_router_dataset("tf-checked");

    let bad_params = json!({
        "ip_protocol": "icmp",
        "src_ip": "10.0.12.1",
        "dst_ip": "10.0.12.2",
        "src_port": 12345,
        "dst_port": 80
    });
    let err = dispatch_question(&ds, "test_filters_checked", &[], &bad_params)
        .expect_err("test_filters_checked must reject ICMP flow with ports");
    assert!(
        matches!(err, ServerError::BadRequest(_)),
        "expected BadRequest, got {err:?}"
    );
}

#[test]
fn strict_disposition_and_protocol_parsers_validate_variants() {
    let (_dir, ds) = build_healthy_two_router_dataset("strict-enums-1");

    // FlowDisposition: all 4 newly added variants must succeed
    let ok_disp = dispatch_question(
        &ds,
        "reachability",
        &[],
        &json!({
            "src_nodes": ["r1"],
            "actions": [
                "MTU_EXCEEDED",
                "MPLS_LSP_BROKEN",
                "TTL_EXCEEDED",
                "ASYMMETRIC_FIREWALL_DROP"
            ]
        }),
    );
    assert!(
        ok_disp.is_ok(),
        "expected new FlowDisposition variants to be accepted, got {ok_disp:?}"
    );
    let bad_disp = dispatch_question(
        &ds,
        "reachability",
        &[],
        &json!({
            "src_nodes": ["r1"],
            "actions": ["TOTALLY_BOGUS_DISPOSITION"]
        }),
    );
    assert!(
        matches!(bad_disp, Err(ServerError::BadRequest(_))),
        "unknown disposition must return BadRequest, got {bad_disp:?}"
    );

    // RouteProtocol: extended variants succeed, unknown fails
    let ok_proto = dispatch_question(
        &ds,
        "routes",
        &[],
        &json!({
            "protocols": [
                "ospf_inter_area",
                "ospf_e1",
                "ospf_e2",
                "evpn_type5",
                "eigrp_internal",
                "eigrp_external"
            ]
        }),
    );
    assert!(
        ok_proto.is_ok(),
        "expected all RouteProtocol variants to be accepted, got {ok_proto:?}"
    );
    let bad_proto = dispatch_question(
        &ds,
        "routes",
        &[],
        &json!({ "protocols": ["bogus_protocol"] }),
    );
    assert!(
        matches!(bad_proto, Err(ServerError::BadRequest(_))),
        "unknown route protocol must return BadRequest, got {bad_proto:?}"
    );
}

#[test]
fn strict_action_direction_and_structure_kind_parsers_validate_variants() {
    let (_dir, ds) = build_healthy_two_router_dataset("strict-enums-2");

    // AclAction
    let bad_acl = dispatch_question(&ds, "search_filters", &[], &json!({ "action": "maybe" }));
    assert!(
        matches!(bad_acl, Err(ServerError::BadRequest(_))),
        "unknown ACL action must return BadRequest, got {bad_acl:?}"
    );
    let bad_zone_acl =
        dispatch_question(&ds, "zone_policies", &[], &json!({ "action": "drop_hard" }));
    assert!(
        matches!(bad_zone_acl, Err(ServerError::BadRequest(_))),
        "unknown zone_policies action must return BadRequest, got {bad_zone_acl:?}"
    );

    // RoutePolicyAction & RoutePolicyDirection
    let bad_rp_act = dispatch_question(
        &ds,
        "search_route_policies",
        &[],
        &json!({ "action": "accept_maybe" }),
    );
    assert!(
        matches!(bad_rp_act, Err(ServerError::BadRequest(_))),
        "unknown route policy action must return BadRequest, got {bad_rp_act:?}"
    );
    let bad_rp_dir = dispatch_question(
        &ds,
        "test_route_policies",
        &[],
        &json!({ "direction": "sideways" }),
    );
    assert!(
        matches!(bad_rp_dir, Err(ServerError::BadRequest(_))),
        "unknown route policy direction must return BadRequest, got {bad_rp_dir:?}"
    );

    // StructureKind: qos_class_map, qos_policy_map, bfd_profile succeed; unknown fails
    let ok_sk = dispatch_question(
        &ds,
        "undefined_references",
        &[],
        &json!({ "structure_kinds": ["qos_class_map", "qos_policy_map", "bfd_profile"] }),
    );
    assert!(
        ok_sk.is_ok(),
        "expected new StructureKind variants to be accepted, got {ok_sk:?}"
    );
    let bad_sk = dispatch_question(
        &ds,
        "undefined_references",
        &[],
        &json!({ "structure_kinds": ["not_a_structure_kind"] }),
    );
    assert!(
        matches!(bad_sk, Err(ServerError::BadRequest(_))),
        "unknown structure_kind must return BadRequest, got {bad_sk:?}"
    );
}

#[test]
fn audit_suite_rejects_malformed_json_with_bad_request() {
    let (_dir, ds) = build_healthy_two_router_dataset("bad-audit");

    let err = dispatch_question(
        &ds,
        "audit_suite",
        &[],
        &json!({ "assertions": [{ "invalid_assertion_shape": 123 }] }),
    )
    .expect_err("malformed audit_suite JSON must return BadRequest");
    assert!(
        matches!(err, ServerError::BadRequest(_)),
        "expected BadRequest, got {err:?}"
    );
}

#[test]
fn detect_loops_multipath_and_bidirectional_forward_params() {
    let (_dir, ds) = build_healthy_two_router_dataset("fwd-params");

    // Passing max_bdd_nodes = 1 forces a BDD limit error ONLY if max_bdd_nodes is actually forwarded.
    let bidir_res = dispatch_question(
        &ds,
        "bidirectional_reachability",
        &[],
        &json!({
            "src_nodes": ["r1", "r2"],
            "require_return_success": false,
            "max_hops": 4,
            "max_bdd_nodes": 1
        }),
    );
    assert!(
        matches!(bidir_res, Err(ServerError::BadRequest(_))),
        "expected max_bdd_nodes=1 to be forwarded to bidirectional_reachability and trigger BDD limit, got {bidir_res:?}"
    );

    let mp_ok = dispatch_question(
        &ds,
        "multipath_consistency",
        &[],
        &json!({
            "nodes": ["r1"],
            "dst_prefixes": ["192.0.2.2/32"],
            "max_hops": 8,
            "max_bdd_nodes": 100_000
        }),
    );
    assert!(
        mp_ok.is_ok(),
        "multipath_consistency should succeed: {mp_ok:?}"
    );

    let loops_ok = dispatch_question(
        &ds,
        "detect_loops",
        &[],
        &json!({
            "nodes": ["r1"],
            "dst_prefixes": ["192.0.2.2/32"],
            "max_hops": 8,
            "max_bdd_nodes": 100_000
        }),
    );
    assert!(
        loops_ok.is_ok(),
        "detect_loops should succeed: {loops_ok:?}"
    );
}

#[test]
fn streaming_fleet_assertions_flags_critical_unverifiable_unknowns() {
    let dir = tempfile::tempdir().expect("tempdir");
    let cfg_dir = dir.path().join("configs");
    std::fs::create_dir_all(&cfg_dir).expect("mkdir configs");

    // `router lisp` is an unmodeled critical control-plane stanza -> Impact::Critical / Verdict::Unverifiable.
    let unk_cfg = "\
hostname r-unk
!
interface Loopback0
 ip address 192.0.2.1 255.255.255.255
!
router lisp
 locator-table default
!
end
";
    std::fs::write(cfg_dir.join("r-unk.cfg"), unk_cfg).expect("write r-unk.cfg");

    let ds = Arc::new(load_snapshot_dir("stream-unk", dir.path()).expect("load dataset"));
    let registry = Arc::new(SnapshotRegistry::new(None, None));
    let mgr = StreamingScanManager::new();

    let started = mgr.start_scan(
        Arc::clone(&registry),
        Arc::clone(&ds),
        "stream-unk".to_string(),
        FleetScanKind::Assertions,
        1,
    );

    let deadline = Instant::now() + Duration::from_secs(10);
    let final_snap = loop {
        let cur = mgr
            .get_job("stream-unk", &started.job_id)
            .expect("job should exist");
        if cur.status != "running" {
            break cur;
        }
        assert!(Instant::now() < deadline, "streaming scan timed out");
        std::thread::sleep(Duration::from_millis(15));
    };

    assert_eq!(final_snap.status, "completed");
    let resp = final_snap
        .assertions
        .expect("assertions response should be present");
    let unk_item = resp
        .assertions
        .iter()
        .find(|a| a.name.contains("Unknowns"))
        .expect("expected Unknowns assertion item");
    assert!(
        !unk_item.passed,
        "expected No Critical Unknowns assertion to FAIL on critical residual 'router lisp', got: {unk_item:?}"
    );
}
