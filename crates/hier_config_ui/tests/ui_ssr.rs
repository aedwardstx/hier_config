//! SSR rendering & server-function smoke tests for `hier_config_ui`.

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::sync::Arc;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use hier_config_server::{
    AppState, AuthConfig, SnapshotRegistry, load_config_dir, load_scenario_file,
};
use hier_config_ui::{StudioQuery, build_app_router};
use http_body_util::BodyExt as _;
use tower::ServiceExt as _;

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root")
        .to_path_buf()
}

fn make_ui_state(read_only: bool) -> Arc<AppState> {
    let root = workspace_root();
    let registry = Arc::new(SnapshotRegistry::new(
        Some(root.join("examples")),
        Some(root.join("testdata/scenarios/native")),
    ));
    let ds = load_scenario_file(&root.join("testdata/scenarios/native/bgp_session_mcdc.json"))
        .expect("load scenario");
    registry.insert(ds);
    Arc::new(AppState::new(
        registry,
        AuthConfig {
            read_only,
            ..AuthConfig::default()
        },
        true,
    ))
}

async fn body_text(resp: axum::response::Response) -> String {
    let bytes = resp
        .into_body()
        .collect()
        .await
        .expect("collect")
        .to_bytes();
    String::from_utf8(bytes.to_vec()).expect("utf8")
}

#[test]
fn studio_query_round_trips_url_state() {
    let q = StudioQuery {
        snapshot: Some("scenario:bgp_session_mcdc".to_string()),
        tab: Some("topology".to_string()),
        lens: Some("epistemic_trust".to_string()),
        fold: Some(true),
        expand_cohort: Some("cohort-1".to_string()),
        coi: Some("wan-edge-1".to_string()),
        coi_hops: Some(1),
        ..StudioQuery::default()
    };
    let encoded = q.to_query_string();
    assert!(encoded.contains("snapshot=scenario:bgp_session_mcdc"));
    assert!(encoded.contains("tab=topology"));
    assert!(encoded.contains("lens=epistemic_trust"));
    assert!(encoded.contains("fold=true"));
    assert!(encoded.contains("expand_cohort=cohort-1"));
    assert!(encoded.contains("coi=wan-edge-1"));
    assert!(encoded.contains("coi_hops=1"));
}

#[tokio::test]
async fn ssr_renders_studio_chrome_drawers_health_and_zero_external_cdns() {
    let app = build_app_router(make_ui_state(false));
    let topo_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/?snapshot=scenario:bgp_session_mcdc&tab=topology&lens=l3_routing")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(topo_resp.status(), StatusCode::OK);
    let html = body_text(topo_resp).await;

    // Interactive studio chrome, drawers, modals, toolbar, and zero external CDNs
    assert!(html.contains("data-testid=\"theme-toggle\""));
    assert!(html.contains("data-testid=\"command-palette\""));
    assert!(html.contains("data-testid=\"dataset-modal\""));
    assert!(html.contains("data-testid=\"inspector-drawer\""));
    assert!(html.contains("data-testid=\"canvas-toolbar\""));
    assert!(html.contains("data-testid=\"protocol-filter-bar\""));
    assert!(html.contains("id=\"studio-graph-data\""));
    assert!(
        !html.contains("<link rel=\"stylesheet\" href=\"http"),
        "UI must not reference external CDN stylesheets"
    );
    assert!(
        !html.contains("<script src=\"http"),
        "UI must not reference external CDN scripts"
    );

    // Health tab renders executive KPI cards & structured symmetry view
    let health_resp = app
        .oneshot(
            Request::builder()
                .uri("/?snapshot=scenario:bgp_session_mcdc&tab=health")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(health_resp.status(), StatusCode::OK);
    let health_html = body_text(health_resp).await;
    assert!(
        health_html.contains("data-testid=\"fleet-kpi-grid\""),
        "expected fleet-kpi-grid; got snippet: {}",
        health_html
            .find("<main")
            .map_or("", |i| &health_html[i..health_html.len().min(i + 800)])
    );
    assert!(health_html.contains("Open Folded Canvas"));
}

#[tokio::test]
async fn ssr_empty_state_renders_welcome_cleanly() {
    let root = workspace_root();
    let empty_registry = Arc::new(SnapshotRegistry::new(
        Some(root.join("examples")),
        Some(root.join("testdata/scenarios/native")),
    ));
    let app = build_app_router(Arc::new(AppState::new(
        empty_registry,
        AuthConfig::default(),
        false,
    )));
    let resp = app
        .oneshot(
            Request::builder()
                .uri("/")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(resp.status(), StatusCode::OK);
    let html = body_text(resp).await;
    assert!(html.contains("Welcome to hier_config Studio"));
    assert!(html.contains("data-testid=\"dataset-modal\""));
}

#[tokio::test]
async fn ssr_renders_all_tabs_redacts_secrets_and_hides_mutations_in_read_only() {
    let rw_app = build_app_router(make_ui_state(false));
    let topo_resp = rw_app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/?snapshot=scenario:bgp_session_mcdc&tab=topology&lens=l3_routing")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(topo_resp.status(), StatusCode::OK);
    let topo_html = body_text(topo_resp).await;
    assert!(topo_html.contains("hier_config Studio"));
    assert!(topo_html.contains("<svg "));
    assert!(
        topo_html.contains("data-testid=\"whatif-sandbox\""),
        "RW mode should render What-If Sandbox"
    );

    // Explorer tab must redact BGP MD5 passwords
    let exp_resp = rw_app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/?snapshot=scenario:bgp_session_mcdc&tab=explorer&device=wan-edge-1")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(exp_resp.status(), StatusCode::OK);
    let exp_html = body_text(exp_resp).await;
    assert!(!exp_html.contains("bgp-md5-key-a"));
    assert!(!exp_html.contains("bgp-md5-key-b"));

    // Workbench tab must render preset queries from JSON scenario checks
    let wb_resp = rw_app
        .oneshot(
            Request::builder()
                .uri("/?snapshot=scenario:bgp_session_mcdc&tab=workbench&question=bgp_session_compatibility")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(wb_resp.status(), StatusCode::OK);
    let wb_html = body_text(wb_resp).await;
    assert!(wb_html.contains("Preset Queries from Loaded JSON Scenario"));
    assert!(wb_html.contains("UNIQUE_MATCH"));

    // Read-only mode must hide What-If Sandbox and block POST /ui/stage
    let readonly_app = build_app_router(make_ui_state(true));
    let ro_topo = readonly_app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/?snapshot=scenario:bgp_session_mcdc&tab=topology")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(ro_topo.status(), StatusCode::OK);
    let ro_html = body_text(ro_topo).await;
    assert!(ro_html.contains("data-testid=\"read-only-badge\""));
    assert!(
        !ro_html.contains("data-testid=\"whatif-sandbox\""),
        "--read-only must hide What-If Sandbox mutation controls"
    );

    let ro_stage = readonly_app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/ui/stage")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(
                    "snapshot=scenario:bgp_session_mcdc&device=wan-edge-1&cli_patch=shutdown",
                ))
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(ro_stage.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn ssr_has_zero_double_escaped_html_entities_across_all_tabs() {
    let app = build_app_router(make_ui_state(false));
    for tab in ["topology", "explorer", "workbench", "assertions", "health"] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/?snapshot=scenario:bgp_session_mcdc&tab={tab}&device=wan-edge-1"
                    ))
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("resp");
        assert_eq!(resp.status(), StatusCode::OK, "tab {tab} failed");
        let html = body_text(resp).await;
        assert!(
            !html.contains("&amp;amp;"),
            "double-escaped &amp;amp; found on tab {tab}"
        );
        assert!(
            !html.contains("&amp;lt;") && !html.contains("&amp;gt;"),
            "double-escaped angle bracket entity found on tab {tab}"
        );
        assert!(
            !html.contains("&amp;#10;"),
            "double-escaped newline entity found on tab {tab}"
        );
        if tab == "topology" {
            assert!(
                html.contains("Relationship Explorer &amp; Flow Playback"),
                "expected properly escaped single &amp; in Relationship Explorer heading"
            );
        }
    }
}

#[tokio::test]
async fn ssr_explorer_domain_tabs_switch_cleanly_without_fallback_dump() {
    let app = build_app_router(make_ui_state(false));

    // Requesting routing domain shows routing data and all 10 domain tabs
    let routing_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/?snapshot=scenario:bgp_session_mcdc&tab=explorer&device=wan-edge-1&domain=routing")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(routing_resp.status(), StatusCode::OK);
    let routing_html = body_text(routing_resp).await;
    assert!(routing_html.contains("id=\"studio-device-model-data\""));
    assert!(routing_html.contains("data-testid=\"neutral-model-explorer\""));
    for slug in [
        "system",
        "vrfs",
        "interfaces",
        "routing",
        "policy",
        "switching",
        "security",
        "overlays",
        "services",
        "management",
    ] {
        assert!(
            routing_html.contains(&format!("data-domain-tab=\"{slug}\"")),
            "missing domain tab {slug}"
        );
    }

    // Requesting an unconfigured domain (e.g. overlays) renders honest empty state instead of dumping full NeutralConfig
    let empty_dom_resp = app
        .oneshot(
            Request::builder()
                .uri("/?snapshot=scenario:bgp_session_mcdc&tab=explorer&device=wan-edge-1&domain=overlays")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(empty_dom_resp.status(), StatusCode::OK);
    let empty_dom_html = body_text(empty_dom_resp).await;
    assert!(
        empty_dom_html.contains("No &#x27;overlays&#x27; configuration modeled")
            || empty_dom_html.contains("No 'overlays' configuration modeled")
    );
    assert!(empty_dom_html.contains("Raw JSON: overlays"));
}

#[tokio::test]
async fn ssr_assertions_tab_renders_pass_fail_checklist_and_custom_audit() {
    let app = build_app_router(make_ui_state(false));
    let resp = app
        .oneshot(
            Request::builder()
                .uri("/?snapshot=scenario:bgp_session_mcdc&tab=assertions")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(resp.status(), StatusCode::OK);
    let html = body_text(resp).await;
    assert!(html.contains("data-testid=\"assertions-view\""));
    assert!(html.contains("data-testid=\"assertions-kpi-grid\""));
    assert!(html.contains("data-testid=\"assertions-list\""));
    assert!(html.contains("data-assert-filter=\"failed\""));
    assert!(html.contains("id=\"assertions-custom-form\""));
    assert!(html.contains("PASS") || html.contains("FAIL"));

    // If both failing and passing assertions exist, failing must appear BEFORE passing
    if let (Some(fail_pos), Some(pass_pos)) = (
        html.find("data-assert-passed=\"false\""),
        html.find("data-assert-passed=\"true\""),
    ) {
        assert!(
            fail_pos < pass_pos,
            "failing assertions must be floated above passing assertions"
        );
    }
}

#[tokio::test]
async fn ssr_epistemic_trust_mac_gestures_hover_overlay_and_directory_loader() {
    let rw_app = build_app_router(make_ui_state(false));
    let resp = rw_app
        .oneshot(
            Request::builder()
                .uri("/?snapshot=scenario:bgp_session_mcdc&tab=topology&lens=epistemic_trust")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(resp.status(), StatusCode::OK);
    let html = body_text(resp).await;

    // Epistemic Trust plain-English banner & legend
    assert!(html.contains("data-testid=\"epistemic-trust-banner\""));
    assert!(html.contains("What is Epistemic Trust?"));
    assert!(html.contains("NeutralConfig"));
    assert!(html.contains("ResidualConfig"));
    assert!(html.contains("Explicit L1"));
    assert!(html.contains("Inferred L3/VLAN"));

    // Canvas polish: density toggle, hover overlay, wide neutral model modal
    assert!(html.contains("data-testid=\"density-toggle\""));
    assert!(html.contains("data-testid=\"neutral-model-modal\""));
    assert!(html.contains("id=\"viz-hover-overlay\""));
    assert!(html.contains("raiseEdgeToOverlay"));

    // Mac trackpad gestures: pinch (ctrlKey / gesturechange) zooms, plain wheel pans
    assert!(html.contains("if (ev.ctrlKey)"));
    assert!(html.contains("else if (!ev.metaKey)"));
    assert!(html.contains("tx -= dx;"));
    assert!(html.contains("ty -= dy;"));
    assert!(html.contains("gesturestart"));
    assert!(html.contains("gesturechange"));

    // Generic directory loader in Dataset Switcher (RW mode)
    assert!(html.contains("data-testid=\"load-directory-form\""));
    assert!(html.contains("/api/v1/datasets/load-directory"));

    // Read-only mode must disable local directory loader cleanly
    let readonly_app = build_app_router(make_ui_state(true));
    let ro_resp = readonly_app
        .oneshot(
            Request::builder()
                .uri("/?snapshot=scenario:bgp_session_mcdc&tab=topology")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(ro_resp.status(), StatusCode::OK);
    let ro_html = body_text(ro_resp).await;
    assert!(ro_html.contains("Load Local Config Directory is disabled in --read-only mode."));
    assert!(!ro_html.contains("id=\"studio-load-dir-form\""));
}

#[tokio::test]
async fn ssr_large_1000_device_repo_renders_auto_folded_banner_hydration_pill_and_paginated_dom() {
    let repo_dir = std::env::temp_dir().join(format!(
        "hc_ui_scale_1000_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    std::fs::create_dir_all(&repo_dir).expect("mkdir temp repo");
    for i in 0..1_000_usize {
        let site = format!("site{:02}", i % 40);
        let name = format!("{site}-rtr-{i:04}");
        let ddir = repo_dir.join(&name);
        std::fs::create_dir_all(&ddir).expect("mkdir dev");
        std::fs::write(
            ddir.join("running-config"),
            format!(
                "hostname {name}\n!\ninterface Loopback0\n ip address 10.0.{}.{}/32\n!\n",
                (i / 250) + 1,
                i % 250
            ),
        )
        .expect("write cfg");
    }

    let ds = load_config_dir(
        "repo:ui_scale_1000",
        &repo_dir,
        Some("ui_scale_1000".to_string()),
    )
    .expect("load 1000-device repo");
    let registry = Arc::new(SnapshotRegistry::new(None, None));
    registry.insert(ds);
    let app = build_app_router(Arc::new(AppState::new(
        registry,
        AuthConfig::default(),
        false,
    )));

    let started = std::time::Instant::now();
    let resp = app
        .oneshot(
            Request::builder()
                .uri("/?snapshot=repo:ui_scale_1000&tab=topology")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    let elapsed = started.elapsed();
    let _ = std::fs::remove_dir_all(&repo_dir);

    assert_eq!(resp.status(), StatusCode::OK);
    let html = body_text(resp).await;
    assert!(html.contains("<svg "));
    assert!(
        html.contains("data-testid=\"large-fleet-banner\""),
        "expected large-fleet auto-fold banner"
    );
    assert!(html.contains("Showing folded fleet cohorts"));
    assert!(
        html.contains("Hydrated: 0 / 1,000 devices"),
        "expected zero-hydration pill for 1,000-device repo"
    );
    assert!(
        html.contains("data-testid=\"topology-pagination\""),
        "expected pagination controls for 1,000-device repo"
    );
    assert!(
        html.len() < 512 * 1024,
        "SSR HTML must stay bounded instead of dumping 1,000+ DOM nodes: {} bytes",
        html.len()
    );
    assert!(
        elapsed < std::time::Duration::from_secs(2),
        "SSR rendering of 1,000-device repo took too long: {elapsed:?}"
    );
}
