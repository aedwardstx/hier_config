//! Phase 7 integration tests for the Unified Server Multi-Assertion Orchestrator,
//! Stage 1/Stage 2 sharing across `HygieneAccumulator` & `NetworkAuditSuite`,
//! bounded lazy connected-component cone batching (`<= 64` devices), deterministic
//! `(passed, severity_rank, original_idx)` ordering, and Stage 2 zero-row blame attribution.

use hier_config_questions_core::{AnswerColumn, AnswerColumnType, AnswerTable};
use hier_config_runtime::assertions::{
    MAX_LAZY_BATCH_DEVICES, diagnose_table_assertion_failure, evaluate_assertions_with_metrics,
    run_assertions_explicit_with_metrics,
};
use hier_config_runtime::datasets::{LoadedDataset, load_snapshot_dir};
use serde_json::json;

fn build_two_router_dataset(id: &str, mismatch_bgp_as: bool) -> (tempfile::TempDir, LoadedDataset) {
    let dir = tempfile::tempdir().expect("tempdir");
    let cfg_dir = dir.path().join("configs");
    std::fs::create_dir_all(&cfg_dir).expect("mkdir configs");

    let r2_remote_as_on_r1 = if mismatch_bgp_as { 65999 } else { 65002 };

    let r1_cfg = format!(
        "\
hostname r1
!
interface Loopback0
 ip address 192.0.2.1 255.255.255.255
!
interface GigabitEthernet0/0
 ip address 10.0.12.1 255.255.255.252
!
router ospf 1
 router-id 192.0.2.1
 passive-interface Loopback0
 network 10.0.12.0 0.0.0.3 area 0
 network 192.0.2.1 0.0.0.0 area 0
!
router bgp 65001
 bgp router-id 192.0.2.1
 neighbor 10.0.12.2 remote-as {r2_remote_as_on_r1}
 network 192.0.2.1 mask 255.255.255.255
!
end
"
    );

    let r2_cfg = "\
hostname r2
!
interface Loopback0
 ip address 192.0.2.2 255.255.255.255
!
interface GigabitEthernet0/0
 ip address 10.0.12.2 255.255.255.252
!
router ospf 1
 router-id 192.0.2.2
 passive-interface Loopback0
 network 10.0.12.0 0.0.0.3 area 0
 network 192.0.2.2 0.0.0.0 area 0
!
router bgp 65002
 bgp router-id 192.0.2.2
 neighbor 10.0.12.1 remote-as 65001
 network 192.0.2.2 mask 255.255.255.255
!
end
";

    std::fs::write(cfg_dir.join("r1.cfg"), r1_cfg).expect("write r1");
    std::fs::write(cfg_dir.join("r2.cfg"), r2_cfg).expect("write r2");

    let ds = load_snapshot_dir(id, dir.path()).expect("load_snapshot_dir");
    (dir, ds)
}

#[test]
fn server_assertions_share_stage1_and_stage2_across_hygiene_and_custom_suite() {
    let (_dir, ds) = build_two_router_dataset("shared-dag-test", false);

    // Custom suite with repeated BGP/OSPF adjacencies, hygiene checks, and same-start reachability
    // assertions that overlap with HygieneAccumulator.
    let mut assertions = Vec::new();
    for i in 0..10 {
        assertions.push(json!({
            "name": format!("bgp_ok_{i}"),
            "type": "bgp_adjacency",
            "device_a": "r1",
            "device_b": "r2",
            "expected_as_pair": [65001, 65002]
        }));
        assertions.push(json!({
            "name": format!("ospf_ok_{i}"),
            "type": "ospf_adjacency",
            "device_a": "r1",
            "device_b": "r2",
            "expected_area": 0
        }));
        assertions.push(json!({
            "name": format!("reach_r2_{i}"),
            "type": "network_can_reach",
            "src": { "type": "device", "value": "r1" },
            "dst": { "type": "network", "value": "192.0.2.2/32" },
            "headers": { "ip_protocols": [6], "dst_ports": [443 + i] }
        }));
    }
    assertions.push(json!({ "name": "no_undef", "type": "zero_undefined_references" }));
    assertions.push(json!({ "name": "no_shadow", "type": "no_shadowed_acls" }));

    let custom_suite = json!({ "assertions": assertions });
    let (resp, metrics) =
        evaluate_assertions_with_metrics(&ds, Some(&custom_suite), &[], 1).expect("eval");

    assert_eq!(metrics.cone_batches_executed, 1);
    assert_eq!(metrics.peak_batch_devices, 2);
    assert_eq!(metrics.total_assertions, resp.total);
    // All 10 same-start reachability assertions coalesce into 1 bucket!
    assert_eq!(
        metrics.reachability_buckets, 1,
        "10 same-start reachability assertions must coalesce into 1 bucket"
    );
    // Stage 1 tables computed by HygieneAccumulator are reused by custom_suite with high hit rate!
    assert!(
        metrics.shared_table_hits >= 20,
        "expected >= 20 Stage 1 shared table hits across hygiene + custom_suite, got {}",
        metrics.shared_table_hits
    );

    // Healthy BGP & OSPF (with passive Loopback0 stub) must pass in HygieneAccumulator.
    let bgp_hygiene = resp
        .assertions
        .iter()
        .find(|a| a.name == "bgp_session_compatibility")
        .expect("bgp_session_compatibility");
    assert!(bgp_hygiene.passed, "healthy BGP must pass: {bgp_hygiene:?}");

    let ospf_hygiene = resp
        .assertions
        .iter()
        .find(|a| a.name == "ospf_session_compatibility")
        .expect("ospf_session_compatibility");
    assert!(
        ospf_hygiene.passed,
        "healthy OSPF with passive Loopback0 must pass: {ospf_hygiene:?}"
    );
}

#[test]
fn stage2_zero_row_disambiguation_attaches_blame_from_adjacency_obstructions() {
    let (_dir, ds) = build_two_router_dataset("broken-bgp-blame", true);
    let snap = ds.snapshot().expect("snapshot");

    // Empty bgp_rib table triggers Stage 2 zero-row disambiguation against unified adjacency_obstructions.
    let empty_bgp_rib = AnswerTable::new(
        "bgp_rib",
        vec![AnswerColumn::new("node", AnswerColumnType::String)],
    );
    let diag = diagnose_table_assertion_failure(
        &ds,
        Some(&snap),
        "bgp_rib",
        &[],
        &empty_bgp_rib,
        0,
        true,
        "rows >= 1",
    );

    assert_eq!(diag.failure_kind, "ADJACENCY_OBSTRUCTED");
    let stage = diag.zero_row_stage.expect("zero_row_stage");
    assert_eq!(stage.stage, "adjacency_obstructed");
    assert!(
        !stage.obstructed_peers.is_empty(),
        "expected obstructed BGP peer listed"
    );
    let blame = diag
        .blame
        .expect("Stage 2 zero-row disambiguation must attach AssertionBlameLocation");
    assert!(
        blame.device == "r1" || blame.device == "r2",
        "unexpected blame device: {blame:?}"
    );
}

#[test]
fn deterministic_ordering_by_passed_severity_and_original_idx() {
    let (_dir, ds) = build_two_router_dataset("det-order-test", true);

    let custom_suite = json!({
        "assertions": [
            {
                "name": "z_fail_high",
                "severity": "high",
                "type": "bgp_adjacency",
                "device_a": "r1",
                "device_b": "r2"
            },
            {
                "name": "a_fail_critical",
                "severity": "critical",
                "type": "bgp_adjacency",
                "device_a": "r1",
                "device_b": "r2"
            },
            {
                "name": "m_fail_high_second",
                "severity": "high",
                "type": "bgp_adjacency",
                "device_a": "r1",
                "device_b": "r2"
            },
            {
                "name": "b_pass_ospf",
                "type": "ospf_adjacency",
                "device_a": "r1",
                "device_b": "r2"
            }
        ]
    });

    let (r1, _) =
        evaluate_assertions_with_metrics(&ds, Some(&custom_suite), &[], 1).expect("run 1");
    let (r2, _) =
        evaluate_assertions_with_metrics(&ds, Some(&custom_suite), &[], 1).expect("run 2");

    assert_eq!(
        serde_json::to_string(&r1).unwrap(),
        serde_json::to_string(&r2).unwrap(),
        "repeated runs must produce byte-for-byte identical AssertionsResponse"
    );

    // Failures sort BEFORE passes; critical before high; within same severity, original_idx order!
    let custom_names: Vec<&str> = r1
        .assertions
        .iter()
        .filter(|a| {
            matches!(
                a.name.as_str(),
                "z_fail_high" | "a_fail_critical" | "m_fail_high_second" | "b_pass_ospf"
            )
        })
        .map(|a| a.name.as_str())
        .collect();
    assert_eq!(
        custom_names,
        vec![
            "a_fail_critical",
            "z_fail_high",
            "m_fail_high_second",
            "b_pass_ospf"
        ],
        "expected deterministic (passed, severity_rank, original_idx) ordering"
    );
}

#[test]
fn lazy_multi_pod_fleet_executes_in_bounded_batches_with_deterministic_output() {
    let dir = tempfile::tempdir().expect("tempdir");
    let cfg_dir = dir.path().join("configs");
    std::fs::create_dir_all(&cfg_dir).expect("mkdir configs");

    // 130 minimal synthetic IOS routers (> 120 threshold -> triggers large lazy fleet path).
    for pod in 0..13u8 {
        for idx in 0..10u8 {
            let name = format!("pod{pod:02}-r{idx:02}");
            let cfg = format!(
                "\
hostname {name}
!
interface Loopback0
 ip address 10.{pod}.{idx}.1 255.255.255.255
!
end
"
            );
            std::fs::write(cfg_dir.join(format!("{name}.cfg")), cfg).expect("write cfg");
        }
    }

    let ds = load_snapshot_dir("lazy-130-fleet", dir.path()).expect("load lazy fleet");
    assert!(
        ds.is_large_lazy_fleet(),
        "130-device file-backed dir must be classified as large lazy fleet"
    );

    let custom_suite = json!({
        "assertions": [
            { "name": "no_undef_refs", "type": "zero_undefined_references" },
            { "name": "no_shadow_acls", "type": "no_shadowed_acls" }
        ]
    });

    let (resp1, metrics1) =
        run_assertions_explicit_with_metrics(&ds, Some(&custom_suite), &[], 1).expect("lazy run 1");
    let (resp2, metrics2) =
        run_assertions_explicit_with_metrics(&ds, Some(&custom_suite), &[], 1).expect("lazy run 2");

    assert!(
        metrics1.peak_batch_devices <= MAX_LAZY_BATCH_DEVICES,
        "peak_batch_devices ({}) exceeded MAX_LAZY_BATCH_DEVICES ({MAX_LAZY_BATCH_DEVICES})",
        metrics1.peak_batch_devices
    );
    assert!(
        metrics1.cone_batches_executed >= 3,
        "130 devices with cap 64 must execute in >= 3 batches, got {}",
        metrics1.cone_batches_executed
    );
    assert_eq!(metrics1, metrics2);
    assert_eq!(
        serde_json::to_string(&resp1).unwrap(),
        serde_json::to_string(&resp2).unwrap(),
        "lazy cone batching must produce byte-for-byte deterministic output"
    );
}
