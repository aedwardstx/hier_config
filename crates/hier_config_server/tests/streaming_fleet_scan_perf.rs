//! Full-fleet streaming scan performance & correctness tests for Fleet Health
//! and Assertions (including attached `embedded_audit_suite` node-scope filtering
//! and >500 finding retention).

#![forbid(unsafe_code)]

use std::fs;
use std::sync::Arc;
use std::time::{Duration, Instant};

use hier_config_server::streaming::{
    FleetScanKind, MAX_STREAMED_FINDING_ROWS, StreamingScanManager,
};
use hier_config_server::{SnapshotRegistry, load_config_dir_with_inventory};
use serde_json::json;

fn write_1024_device_fleet(root: &std::path::Path) {
    // 16 sites x 64 devices = 1,024 devices:
    // - 2 spines per site (32 total)
    // - 30 leaves per site (480 total) with eBGP peering (triggers CP security findings > 500)
    // - 32 branches per site (512 total) with untracked static routes
    for site in 1..=16_usize {
        let site_dir = root.join(format!("site{site:02}"));
        fs::create_dir_all(&site_dir).expect("mkdir site");

        for s in 1..=2_usize {
            let name = format!("site{site:02}-spine-{s:02}");
            let local_as = 65000 + site;
            let remote_as = 65100 + site;
            let cfg = format!(
                "\
version 15.2
hostname {name}
!
interface Loopback0
 ip address 10.{site}.0.{s} 255.255.255.255
!
interface GigabitEthernet0/0
 ip address 10.{site}.{s}.1 255.255.255.252
 no shutdown
!
router bgp {local_as}
 bgp router-id 10.{site}.0.{s}
 neighbor 10.{site}.{s}.2 remote-as {remote_as}
!
end
"
            );
            fs::write(site_dir.join(format!("{name}.cfg")), cfg).expect("write spine");
        }

        for l in 1..=30_usize {
            let name = format!("site{site:02}-leaf-{l:03}");
            let (eth_ip, peer_ip) = if l <= 2 {
                (format!("10.{site}.{l}.2"), format!("10.{site}.{l}.1"))
            } else {
                (
                    format!("10.{site}.{}.2", 100 + l),
                    format!("10.{site}.{}.1", 100 + l),
                )
            };
            let local_as = 65100 + site;
            let remote_as = 65000 + site;
            let cfg = format!(
                "\
version 15.2
hostname {name}
!
interface Loopback0
 ip address 10.{site}.10.{l} 255.255.255.255
!
interface GigabitEthernet0/0
 ip address {eth_ip} 255.255.255.252
 no shutdown
!
router bgp {local_as}
 bgp router-id 10.{site}.10.{l}
 neighbor {peer_ip} remote-as {remote_as}
!
end
"
            );
            fs::write(site_dir.join(format!("{name}.cfg")), cfg).expect("write leaf");
        }

        for b in 1..=32_usize {
            let name = format!("site{site:02}-br-{b:03}");
            let cfg = format!(
                "\
version 15.2
hostname {name}
!
interface Loopback0
 ip address 10.{site}.20.{b} 255.255.255.255
!
ip route 0.0.0.0 0.0.0.0 10.{site}.10.1
!
end
"
            );
            fs::write(site_dir.join(format!("{name}.cfg")), cfg).expect("write branch");
        }
    }
}

fn wait_for_scan(
    mgr: &StreamingScanManager,
    snapshot_id: &str,
    job_id: &str,
    timeout: Duration,
) -> hier_config_server::streaming::ScanJobSnapshot {
    let deadline = Instant::now() + timeout;
    loop {
        let cur = mgr
            .get_job(snapshot_id, job_id)
            .expect("scan job should exist");
        if cur.status != "running" {
            return cur;
        }
        assert!(Instant::now() < deadline, "streaming scan timed out");
        std::thread::sleep(Duration::from_millis(15));
    }
}

#[test]
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn streaming_fleet_scan_perf() {
    let dir = tempfile::tempdir().expect("tempdir");
    write_1024_device_fleet(dir.path());

    let mut ds =
        load_config_dir_with_inventory("fleet1k", dir.path(), None, None).expect("load 1k fleet");
    assert_eq!(ds.device_count(), 1_024);

    // Attach a mixed embedded audit suite: node-scoped BGP adjacency checks + fleet-wide hygiene.
    let mut embedded_assertions = Vec::new();
    for site in 1..=4_usize {
        embedded_assertions.push(json!({
            "name": format!("site{site:02}_spine_leaf_bgp"),
            "type": "bgp_adjacency",
            "category": "routing",
            "device_a": format!("site{site:02}-spine-01"),
            "device_b": format!("site{site:02}-leaf-001")
        }));
    }
    embedded_assertions.push(json!({
        "name": "fleet_zero_undefined_refs_embedded",
        "type": "zero_undefined_references",
        "category": "hygiene"
    }));
    ds.embedded_audit_suite = Some(json!({ "assertions": embedded_assertions }));

    let ds = Arc::new(ds);
    let registry = Arc::new(SnapshotRegistry::new(None, None));
    let mgr = StreamingScanManager::new();

    // 1. Full-fleet streaming Fleet Health scan on 1,024 devices.
    let t_health = Instant::now();
    let health_started = mgr.start_scan(
        Arc::clone(&registry),
        Arc::clone(&ds),
        "fleet1k".to_string(),
        FleetScanKind::FleetHealth,
        1,
    );
    let health_done = wait_for_scan(
        &mgr,
        "fleet1k",
        &health_started.job_id,
        Duration::from_secs(60),
    );
    let health_ms = t_health.elapsed().as_millis();
    assert_eq!(health_done.status, "completed");
    assert_eq!(health_done.processed, 1_024);
    assert_eq!(health_done.total, 1_024);
    assert_eq!(health_done.pct, 100);

    let fh = health_done
        .fleet_health
        .expect("fleet_health payload should be present");
    let cp_rows = fh
        .control_plane_findings
        .as_array()
        .expect("control_plane_findings array");
    let res_rows = fh
        .resiliency_issues
        .as_array()
        .expect("resiliency_issues array");
    assert!(
        cp_rows.len() > 500,
        "expected >500 control-plane findings retained (not silently capped at 500), got {}",
        cp_rows.len()
    );
    assert!(
        res_rows.len() > 500,
        "expected >500 resiliency findings retained (not silently capped at 500), got {}",
        res_rows.len()
    );
    assert_eq!(
        fh.unknowns_summary["max_streamed_finding_rows"].as_u64(),
        Some(MAX_STREAMED_FINDING_ROWS as u64)
    );
    assert_eq!(
        fh.unknowns_summary["retained_control_plane_findings"].as_u64(),
        Some(cp_rows.len() as u64)
    );

    // 2. Full-fleet streaming Assertions scan (hygiene + embedded audit suite) on 1,024 devices.
    let t_assert = Instant::now();
    let assert_started = mgr.start_scan(
        Arc::clone(&registry),
        Arc::clone(&ds),
        "fleet1k".to_string(),
        FleetScanKind::Assertions,
        1,
    );
    let assert_done = wait_for_scan(
        &mgr,
        "fleet1k",
        &assert_started.job_id,
        Duration::from_secs(60),
    );
    let assert_ms = t_assert.elapsed().as_millis();
    assert_eq!(assert_done.status, "completed");
    assert_eq!(assert_done.processed, 1_024);
    assert_eq!(assert_done.total, 1_024);
    assert_eq!(assert_done.pct, 100);

    let ar = assert_done
        .assertions
        .expect("assertions payload should be present");
    // 5 built-in hygiene checks + 5 embedded audit suite assertions = 10 total.
    assert_eq!(ar.total, 10, "expected 5 hygiene + 5 embedded assertions");
    assert_eq!(assert_done.findings_so_far, ar.failed_count);
    for site in 1..=4_usize {
        let expected_name = format!("site{site:02}_spine_leaf_bgp");
        let item = ar
            .assertions
            .iter()
            .find(|a| a.name == expected_name)
            .unwrap_or_else(|| panic!("missing embedded assertion '{expected_name}'"));
        assert!(
            item.passed,
            "expected node-scoped BGP adjacency assertion '{expected_name}' to pass, got: {item:?}"
        );
    }
    let undef_embedded = ar
        .assertions
        .iter()
        .find(|a| a.name == "fleet_zero_undefined_refs_embedded")
        .expect("missing fleet_zero_undefined_refs_embedded");
    assert!(undef_embedded.passed);

    eprintln!(
        "streaming_fleet_scan_perf (1,024 devices): fleet-health={health_ms}ms ({} res, {} cp), assertions={assert_ms}ms ({} total, {} passed)",
        res_rows.len(),
        cp_rows.len(),
        ar.total,
        ar.passed_count
    );
}
