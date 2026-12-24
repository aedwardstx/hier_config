//! End-to-end 5,000-device UI & API workflow performance regression test.
//!
//! Verifies that every interactive Studio UI workflow (Topology overview, lens/group-by
//! toggle, `CoI` drill-down, Explorer single-device inspect, hub-node Relationships drawer,
//! Assertions tab with an attached audit suite, Fleet Health, Question Workbench unscoped
//! and broad-regex queries, Reachability Studio Smart Intent Bar + trace, and Command
//! Palette device search) completes promptly with bounded hydration on a 5,000-device
//! multi-site repository.

#![forbid(unsafe_code)]
#![allow(clippy::assert_is_empty)]

use std::fs;
use std::sync::Arc;
use std::time::Instant;

use hier_config_runtime::{
    Principal, ReachabilityAnalyzeRequest, ResolveEndpointRequest, load_config_dir_with_inventory,
};
use hier_config_server::{ApplicationService, QuestionRequest, SnapshotRegistry};
use hier_config_viz::{GraphOptions, GroupBy, LayoutMode};
use serde_json::json;

fn write_5000_device_repo(root: &std::path::Path) {
    // 10 sites x 500 devices = 5,000 devices:
    // - 4 spines per site (40 total)
    // - 250 leaves per site (2,500 total)
    // - 246 branches per site (2,460 total)
    for site in 1..=10_usize {
        let site_dir = root.join(format!("site{site:02}"));
        fs::create_dir_all(&site_dir).expect("mkdir site");

        for s in 1..=4_usize {
            let name = format!("site{site:02}-spine-{s:02}");
            let cfg = format!(
                "hostname {name}\n\
                 interface Loopback0\n\
                  ip address 10.{site}.0.{s} 255.255.255.255\n\
                 interface Ethernet1\n\
                  ip address 10.{site}.{s}.1 255.255.255.252\n\
                 router bgp {}\n\
                  bgp router-id 10.{site}.0.{s}\n\
                  neighbor 10.{site}.{s}.2 remote-as {}\n",
                65000 + site,
                65100 + site
            );
            fs::write(site_dir.join(format!("{name}.cfg")), cfg).expect("write spine");
        }

        for l in 1..=250_usize {
            let name = format!("site{site:02}-leaf-{l:03}");
            let cfg = format!(
                "hostname {name}\n\
                 interface Loopback0\n\
                  ip address 10.{site}.10.{l} 255.255.255.255\n\
                 interface Ethernet1\n\
                  ip address 10.{site}.{}.2 255.255.255.252\n\
                 router bgp {}\n\
                  bgp router-id 10.{site}.10.{l}\n\
                  neighbor 10.{site}.{}.1 remote-as {}\n",
                (l % 4) + 1,
                65100 + site,
                (l % 4) + 1,
                65000 + site
            );
            fs::write(site_dir.join(format!("{name}.cfg")), cfg).expect("write leaf");
        }

        for b in 1..=246_usize {
            let name = format!("site{site:02}-br-{b:03}");
            let cfg = format!(
                "hostname {name}\n\
                 interface Loopback0\n\
                  ip address 10.{site}.20.{b} 255.255.255.255\n\
                 ip route 0.0.0.0 0.0.0.0 10.{site}.10.1\n"
            );
            fs::write(site_dir.join(format!("{name}.cfg")), cfg).expect("write branch");
        }
    }
}

#[test]
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn scale_5000_device_all_ui_workflows_stay_responsive_and_bounded() {
    let dir = tempfile::tempdir().expect("tempdir");
    write_5000_device_repo(dir.path());

    // 1. Load 5,000-device repository lazily (0 devices hydrated).
    let t_load = Instant::now();
    let mut ds =
        load_config_dir_with_inventory("fleet5k", dir.path(), None, None).expect("load 5k");
    // Attach a 25-assertion embedded suite (mirroring user server-config attached suites).
    let mut attached = Vec::new();
    for site in 1..=10_usize {
        attached.push(json!({
            "kind": "node_has_bgp_sessions",
            "name": format!("site{site:02}_bgp_present"),
            "nodes": [format!("site{site:02}-spine-01")]
        }));
    }
    ds.embedded_audit_suite = Some(json!({ "assertions": attached }));
    assert_eq!(ds.device_count(), 5_000);
    assert!(ds.is_large_lazy_fleet());
    assert_eq!(ds.lazy_stats().hydrated_devices, 0);
    let load_ms = t_load.elapsed().as_millis();
    assert!(load_ms < 10_000, "5k repo load took {load_ms} ms");

    let reg = Arc::new(SnapshotRegistry::new(None, None));
    reg.insert(ds);
    let svc = ApplicationService::new(Arc::clone(&reg));
    let admin = Principal::local_default(false);

    // 2. Topology folded overview (0 hydrated).
    let t_overview = Instant::now();
    let opts = GraphOptions::default();
    let g_overview = svc
        .get_graph(&admin, "fleet5k", &opts)
        .expect("5k overview graph");
    let overview_ms = t_overview.elapsed().as_millis();
    assert!(g_overview.auto_folded);
    assert!(g_overview.nodes.len() <= 120);
    assert_eq!(
        svc.lazy_stats(&admin, "fleet5k")
            .expect("stats")
            .hydrated_devices,
        0,
        "overview graph must hydrate 0 devices"
    );

    // Warm cached overview + GroupBy/Layout toggle.
    let t_warm = Instant::now();
    let _ = svc.get_graph(&admin, "fleet5k", &opts).expect("warm graph");
    assert!(t_warm.elapsed().as_millis() < 100, "warm graph cache miss");

    let t_toggle = Instant::now();
    let toggle_opts = GraphOptions {
        group_by: GroupBy::SitePod,
        layout_mode: Some(LayoutMode::Hierarchical),
        ..GraphOptions::default()
    };
    let _ = svc
        .get_graph(&admin, "fleet5k", &toggle_opts)
        .expect("toggle group_by");
    assert!(
        t_toggle.elapsed().as_millis() < 2_000,
        "group_by toggle too slow on 5k overview"
    );

    // 3. Assertions tab passive load WITH attached suite must stay instant (0 full-fleet convergence).
    let t_assert = Instant::now();
    let assertions_resp = svc
        .evaluate_assertions(&admin, "fleet5k", None)
        .expect("passive assertions");
    let assert_ms = t_assert.elapsed().as_millis();
    assert!(
        assert_ms < 500,
        "passive Assertions tab with attached suite took {assert_ms} ms"
    );
    assert!(
        assertions_resp
            .assertions
            .iter()
            .any(|a| a.name == "attached_assertion_suite_ready"),
        "expected attached_assertion_suite_ready summary item"
    );

    // 4. Fleet Health tab (0 hydrated).
    let t_health = Instant::now();
    let _health = svc.fleet_health(&admin, "fleet5k").expect("fleet health");
    assert!(
        t_health.elapsed().as_millis() < 500,
        "Fleet Health tab too slow on 5k"
    );

    // 5. Explorer single-device model inspect (hydrates exactly 1 device).
    let t_dev = Instant::now();
    let model = svc
        .get_device_model(&admin, "fleet5k", "site01-leaf-001")
        .expect("single device model");
    assert_eq!(model.device, "site01-leaf-001");
    assert!(
        t_dev.elapsed().as_millis() < 1_000,
        "Explorer single-device inspect took {} ms",
        t_dev.elapsed().as_millis()
    );

    // 6. Node click Relationships on a hub spine (must stay bounded & fast).
    let t_rel = Instant::now();
    let rels = svc
        .get_relationships_scoped(&admin, "fleet5k", Some("site01-spine-01"))
        .expect("spine relationships");
    let rel_ms = t_rel.elapsed().as_millis();
    assert!(
        rel_ms < 5_000,
        "hub spine Relationships drawer took {rel_ms} ms"
    );
    assert_eq!(rels.snapshot_id, "fleet5k");

    // 7. Topology CoI drill-down.
    let t_coi = Instant::now();
    let coi_opts = GraphOptions {
        coi_nodes: vec!["site01-leaf-001".to_string()],
        coi_hops: 2,
        ..GraphOptions::default()
    };
    let g_coi = svc
        .get_graph(&admin, "fleet5k", &coi_opts)
        .expect("CoI drill-down");
    let coi_ms = t_coi.elapsed().as_millis();
    assert!(!g_coi.nodes.is_empty());
    assert!(coi_ms < 5_000, "CoI drill-down took {coi_ms} ms");

    // 8. Question Workbench: node_properties, neutral_query, unscoped 0-row detect_loops, broad regex.
    let t_np = Instant::now();
    let np = svc
        .run_question(
            &admin,
            "fleet5k",
            &QuestionRequest {
                question: "node_properties".to_string(),
                nodes: Vec::new(),
                params: serde_json::Value::Null,
                ..Default::default()
            },
        )
        .expect("node_properties");
    assert!(np.row_count > 0);
    assert!(t_np.elapsed().as_millis() < 1_000);

    let t_neutral_q = Instant::now();
    let nq = svc
        .run_question(
            &admin,
            "fleet5k",
            &QuestionRequest {
                question: "neutral_query".to_string(),
                nodes: vec!["site01-leaf-.*".to_string()],
                params: json!({
                    "path": "routing.bgp_processes[*].local_as",
                    "distinct": true,
                    "max_devices": 64
                }),
                ..Default::default()
            },
        )
        .expect("neutral_query");
    assert!(nq.row_count > 0);
    assert!(
        t_neutral_q.elapsed().as_millis() < 5_000,
        "neutral_query took {} ms",
        t_neutral_q.elapsed().as_millis()
    );

    let t_loops = Instant::now();
    let _loops = svc
        .run_question(
            &admin,
            "fleet5k",
            &QuestionRequest {
                question: "detect_loops".to_string(),
                nodes: Vec::new(),
                params: serde_json::Value::Null,
                ..Default::default()
            },
        )
        .expect("unscoped detect_loops");
    assert!(
        t_loops.elapsed().as_millis() < 15_000,
        "unscoped detect_loops took {} ms",
        t_loops.elapsed().as_millis()
    );

    let t_broad = Instant::now();
    let _broad = svc
        .run_question(
            &admin,
            "fleet5k",
            &QuestionRequest {
                question: "bgp_session_compatibility".to_string(),
                nodes: vec!["site01-.*".to_string()],
                params: serde_json::Value::Null,
                ..Default::default()
            },
        )
        .expect("broad regex bgp_session_compatibility");
    assert!(
        t_broad.elapsed().as_millis() < 15_000,
        "broad regex bgp_session_compatibility took {} ms",
        t_broad.elapsed().as_millis()
    );

    // 9. Reachability Studio Smart Intent Bar: broad regex matching 500 devices must cap & stay fast.
    let t_resolve = Instant::now();
    let resolved = svc
        .resolve_endpoint(
            &admin,
            "fleet5k",
            &ResolveEndpointRequest {
                spec: "site01-.*".to_string(),
                role: Some("src".to_string()),
                vrf: None,
            },
        )
        .expect("resolve broad regex");
    let resolve_ms = t_resolve.elapsed().as_millis();
    assert!(
        resolve_ms < 5_000,
        "resolve_endpoint site01-.* took {resolve_ms} ms"
    );
    assert!(
        resolved
            .ambiguities
            .iter()
            .any(|m| m.contains("resolved first 32 anchors")),
        "expected truncation note on broad site01-.* resolution, got: {:?}",
        resolved.ambiguities
    );

    // 10. Reachability Studio trace across transit cone.
    let t_trace = Instant::now();
    let _trace = svc
        .analyze_reachability(
            &admin,
            "fleet5k",
            &ReachabilityAnalyzeRequest {
                mode: "trace".to_string(),
                src: "site01-leaf-001".to_string(),
                dst: "10.1.0.1".to_string(),
                ..ReachabilityAnalyzeRequest::default()
            },
        )
        .expect("reachability trace");
    assert!(
        t_trace.elapsed().as_millis() < 10_000,
        "reachability trace took {} ms",
        t_trace.elapsed().as_millis()
    );

    eprintln!(
        "5,000-device UI workflows: load={load_ms}ms overview={overview_ms}ms assert={assert_ms}ms rel={rel_ms}ms coi={coi_ms}ms resolve={resolve_ms}ms"
    );
}
