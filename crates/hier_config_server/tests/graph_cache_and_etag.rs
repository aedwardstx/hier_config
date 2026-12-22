//! Integration tests for Plan #6 Phase 6 (`hier_config_server`):
//! - Collision-free 128-bit HTTP `ETag` over all query parameters + `If-None-Match` -> `304 Not Modified`
//! - Two-stage `LensGraphCore` cache (`MAX_LENS_CORE_CACHE_ENTRIES = 16`, `MAX_GRAPH_CACHE_ENTRIES = 24`)
//!   accelerating `group_by` and `layout_mode` toggles + eviction on snapshot reload
//! - Scoped snapshot assembly pruning `Layer1Topology` and `hosts` to the scoped device cone

#![forbid(unsafe_code)]

mod common;

use std::collections::BTreeSet;
use std::sync::Arc;

use axum::http::{StatusCode, header};
use common::{body_text, get_resp, get_with_headers};
use hier_config_server::registry::MAX_LENS_CORE_CACHE_ENTRIES;
use hier_config_server::{
    AppState, ApplicationService, AuthConfig, MAX_GRAPH_CACHE_ENTRIES, Principal, SnapshotRegistry,
    build_router,
};
use hier_config_topology::{HostEndpoint, Layer1Edge, Layer1Topology, NodeInterface};
use hier_config_viz::{GraphOptions, GroupBy, LayoutMode, Lens};

fn load_small_dataset(reg: &SnapshotRegistry, id: &str) -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("tempdir");
    let r1 = "hostname r1\ninterface Ethernet1/1\n ip address 10.0.12.1 255.255.255.252\ninterface Ethernet1/2\n ip address 10.0.13.1 255.255.255.252\n";
    let r2 = "hostname r2\ninterface Ethernet1/1\n ip address 10.0.12.2 255.255.255.252\n";
    let r3 = "hostname r3\ninterface Ethernet1/1\n ip address 10.0.13.2 255.255.255.252\n";
    std::fs::write(dir.path().join("r1.cfg"), r1).expect("write r1");
    std::fs::write(dir.path().join("r2.cfg"), r2).expect("write r2");
    std::fs::write(dir.path().join("r3.cfg"), r3).expect("write r3");

    let mut ds = hier_config_server::load_config_dir(id.to_string(), dir.path(), None)
        .expect("load_config_dir");
    let mut l1 = Layer1Topology::new();
    l1.add_edge(Layer1Edge::new(
        NodeInterface::new("r1", "Ethernet1/1"),
        NodeInterface::new("r2", "Ethernet1/1"),
    ));
    l1.add_edge(Layer1Edge::new(
        NodeInterface::new("r2", "Ethernet1/1"),
        NodeInterface::new("r1", "Ethernet1/1"),
    ));
    l1.add_edge(Layer1Edge::new(
        NodeInterface::new("r1", "Ethernet1/2"),
        NodeInterface::new("r3", "Ethernet1/1"),
    ));
    l1.add_edge(Layer1Edge::new(
        NodeInterface::new("r3", "Ethernet1/1"),
        NodeInterface::new("r1", "Ethernet1/2"),
    ));
    ds.layer1_topology = Some(l1);
    reg.insert(ds);
    dir
}

#[tokio::test]
async fn graph_etag_varies_across_all_query_params_and_honors_if_none_match_304() {
    let reg = Arc::new(SnapshotRegistry::new(None, None));
    let _dir = load_small_dataset(&reg, "etag-ds");
    let state = Arc::new(AppState::new(
        Arc::clone(&reg),
        AuthConfig::default(),
        false,
    ));
    let app = build_router(state);

    let urls = [
        "/api/v1/snapshots/etag-ds/graph?lens=l3_routing&format=json",
        "/api/v1/snapshots/etag-ds/graph?lens=l3_routing&format=svg",
        "/api/v1/snapshots/etag-ds/graph?lens=l3_routing&format=mermaid",
        "/api/v1/snapshots/etag-ds/graph?lens=l3_routing&format=dot",
        "/api/v1/snapshots/etag-ds/graph?lens=l3_routing&format=json&compact=true",
        "/api/v1/snapshots/etag-ds/graph?lens=l3_routing&format=json&coi=r1&coi_hops=1",
        "/api/v1/snapshots/etag-ds/graph?lens=l3_routing&format=json&coi=r1&coi_hops=2",
        "/api/v1/snapshots/etag-ds/graph?lens=l3_routing&format=json&expand_cohort=site:r",
        "/api/v1/snapshots/etag-ds/graph?lens=l3_routing&format=json&condense_leaf_fans=true",
        "/api/v1/snapshots/etag-ds/graph?lens=l3_routing&format=json&group_by=site_pod",
        "/api/v1/snapshots/etag-ds/graph?lens=l3_routing&format=json&layout=organic_clustered",
    ];

    let mut seen_etags = BTreeSet::new();
    let mut first_etag = String::new();
    for (idx, url) in urls.iter().enumerate() {
        let resp = get_resp(&app, url).await;
        assert_eq!(resp.status(), StatusCode::OK, "url={url}");
        let etag = resp
            .headers()
            .get(header::ETAG)
            .expect("ETag header present")
            .to_str()
            .expect("valid ascii ETag")
            .to_string();
        assert!(
            seen_etags.insert(etag.clone()),
            "collision on ETag {etag} for {url}"
        );
        if idx == 0 {
            first_etag = etag;
        }
    }

    // Sending If-None-Match with the exact ETag returns 304 Not Modified with empty body.
    let resp_304 = get_with_headers(
        &app,
        urls[0],
        &[(header::IF_NONE_MATCH.as_str(), first_etag.as_str())],
    )
    .await;
    assert_eq!(resp_304.status(), StatusCode::NOT_MODIFIED);
    assert_eq!(
        resp_304
            .headers()
            .get(header::ETAG)
            .and_then(|v| v.to_str().ok()),
        Some(first_etag.as_str())
    );
    let body = body_text(resp_304).await;
    assert!(body.is_empty(), "304 response must have empty body");

    // Reloading snapshot bumps revision and changes ETag (so old ETag returns 200 OK).
    let _dir2 = load_small_dataset(&reg, "etag-ds");
    let resp_after_reload = get_with_headers(
        &app,
        urls[0],
        &[(header::IF_NONE_MATCH.as_str(), first_etag.as_str())],
    )
    .await;
    assert_eq!(resp_after_reload.status(), StatusCode::OK);
    let new_etag = resp_after_reload
        .headers()
        .get(header::ETAG)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_string();
    assert_ne!(new_etag, first_etag);
}

#[test]
fn two_stage_lens_core_cache_hits_on_group_by_and_layout_toggles_and_evicts_on_reload() {
    assert_eq!(MAX_LENS_CORE_CACHE_ENTRIES, 16);
    assert_eq!(MAX_GRAPH_CACHE_ENTRIES, 24);

    let reg = Arc::new(SnapshotRegistry::new(None, None));
    let _dir = load_small_dataset(&reg, "cache-ds");
    let svc = ApplicationService::new(Arc::clone(&reg));
    let principal = Principal::local_default(false);

    let base_opts = GraphOptions {
        lens: Lens::L3Routing,
        group_by: GroupBy::ArchitecturalLayer,
        layout_mode: Some(LayoutMode::Hierarchical),
        ..GraphOptions::default()
    };
    let _g0 = svc
        .get_graph(&principal, "cache-ds", &base_opts)
        .expect("initial graph");
    assert_eq!(reg.lens_core_cache_hits(), 0);
    let diag = reg.memory_diagnostics();
    assert_eq!(diag.caches.lens_core_cache, 1);
    assert_eq!(diag.limits.lens_core_cache, MAX_LENS_CORE_CACHE_ENTRIES);
    assert_eq!(diag.limits.graph_cache, MAX_GRAPH_CACHE_ENTRIES);

    // Toggling group_by and layout_mode must hit the Stage-1 LensGraphCore cache every time!
    for (gb, lm) in [
        (GroupBy::SitePod, Some(LayoutMode::Hierarchical)),
        (GroupBy::BgpAsn, Some(LayoutMode::OrganicClustered)),
        (GroupBy::Vrf, Some(LayoutMode::RadialHubSpoke)),
        (GroupBy::L2Domain, Some(LayoutMode::OrganicClustered)),
    ] {
        let opts = GraphOptions {
            group_by: gb,
            layout_mode: lm,
            ..base_opts.clone()
        };
        let g = svc
            .get_graph(&principal, "cache-ds", &opts)
            .expect("toggled graph");
        assert_eq!(g.group_by, gb);
    }
    assert_eq!(
        reg.lens_core_cache_hits(),
        4,
        "expected 4 Stage-1 LensGraphCore cache hits across group_by/layout toggles"
    );

    // Reloading the snapshot evicts the LensGraphCore cache for that snapshot.
    let _dir2 = load_small_dataset(&reg, "cache-ds");
    assert_eq!(reg.memory_diagnostics().caches.lens_core_cache, 0);
}

#[test]
fn scoped_snapshot_assembly_prunes_layer1_and_hosts_to_scoped_cone() {
    let dir = tempfile::tempdir().expect("tempdir");
    for name in ["sitea-r1", "sitea-r2", "siteb-r1", "siteb-r2"] {
        std::fs::write(
            dir.path().join(format!("{name}.cfg")),
            format!(
                "hostname {name}\ninterface Ethernet1/1\n ip address 10.1.0.1 255.255.255.252\n"
            ),
        )
        .expect("write cfg");
    }

    let reg = Arc::new(
        SnapshotRegistry::new(None, None).with_allowed_roots(vec![dir.path().to_path_buf()]),
    );
    let mut ds = (*reg
        .load_directory(
            dir.path().to_str().expect("path"),
            Some("scoped-ds".to_string()),
            None,
        )
        .expect("load_directory"))
    .clone();

    // Attach fleet-wide L1 edges & hosts spanning both sitea and siteb.
    let mut l1 = Layer1Topology::new();
    l1.add_edge(Layer1Edge::new(
        NodeInterface::new("sitea-r1", "Ethernet1/1"),
        NodeInterface::new("sitea-r2", "Ethernet1/1"),
    ));
    l1.add_edge(Layer1Edge::new(
        NodeInterface::new("siteb-r1", "Ethernet1/1"),
        NodeInterface::new("siteb-r2", "Ethernet1/1"),
    ));
    ds.layer1_topology = Some(l1);
    ds.hosts = vec![
        HostEndpoint::new("host-sitea", "eth0"),
        HostEndpoint::new("host-siteb", "eth0"),
    ];
    reg.insert(ds);

    let svc = ApplicationService::new(Arc::clone(&reg));
    let principal = Principal::local_default(false);
    let rev = reg.revision();

    // Request a regex-scoped graph matching only `^sitea-`.
    let opts = GraphOptions {
        lens: Lens::L1Interfaces,
        node_regex: Some("^sitea-".to_string()),
        ..GraphOptions::default()
    };
    let g = svc
        .get_graph(&principal, "scoped-ds", &opts)
        .expect("scoped graph");
    assert_eq!(g.nodes.len(), 2);

    // Inspect the cached scoped topology entry to verify L1 and out-of-scope hosts were pruned.
    let scoped_entry = reg
        .get_cached_scoped_topology("scoped-ds", rev, "node_regex:^sitea-")
        .expect("scoped topology cached");
    let raw_l1 = scoped_entry.0.raw_layer1().expect("pruned L1 present");
    assert!(
        raw_l1
            .edges()
            .iter()
            .all(|e| e.node1.node.starts_with("sitea-") && e.node2.node.starts_with("sitea-")),
        "expected L1 topology to be pruned strictly to sitea-*, got {:?}",
        raw_l1.edges()
    );
    assert!(
        !scoped_entry.0.hosts().contains_key("host-siteb"),
        "expected out-of-scope host-siteb to be pruned from scoped snapshot"
    );
}
