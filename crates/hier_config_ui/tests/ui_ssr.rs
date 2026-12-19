//! SSR rendering & server-function smoke tests for `hier_config_ui`.

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::sync::Arc;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use hier_config_server::{AppState, AuthConfig, SnapshotRegistry, load_scenario_file};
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
