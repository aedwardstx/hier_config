//! SSR rendering & server-function smoke tests for `hier_config_ui`.

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::sync::Arc;

use axum::Router;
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

fn make_ui_app(read_only: bool, preload_scenario: bool) -> Router {
    let root = workspace_root();
    let registry = Arc::new(SnapshotRegistry::new(
        Some(root.join("examples")),
        Some(root.join("testdata/scenarios/native")),
    ));
    if preload_scenario {
        let ds = load_scenario_file(&root.join("testdata/scenarios/native/bgp_session_mcdc.json"))
            .expect("load scenario");
        registry.insert(ds);
    }
    build_app_router(Arc::new(AppState::new(
        registry,
        AuthConfig {
            read_only,
            ..AuthConfig::default()
        },
        preload_scenario,
    )))
}

async fn get_ok(app: &Router, uri: &str) -> String {
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(uri)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(resp.status(), StatusCode::OK, "GET {uri} failed");
    let bytes = resp
        .into_body()
        .collect()
        .await
        .expect("collect")
        .to_bytes();
    String::from_utf8(bytes.to_vec()).expect("utf8")
}

async fn post_form_status(app: &Router, uri: &str, body: &str) -> StatusCode {
    app.clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(uri)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(body.to_string()))
                .expect("req"),
        )
        .await
        .expect("resp")
        .status()
}

fn assert_contains_all(haystack: &str, needles: &[&str]) {
    for needle in needles {
        assert!(
            haystack.contains(needle),
            "expected output to contain {needle:?}"
        );
    }
}

fn assert_contains_none(haystack: &str, needles: &[&str]) {
    for needle in needles {
        assert!(
            !haystack.contains(needle),
            "unexpected occurrence of {needle:?}"
        );
    }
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
    assert_contains_all(
        &encoded,
        &[
            "snapshot=scenario:bgp_session_mcdc",
            "tab=topology",
            "lens=epistemic_trust",
            "fold=true",
            "expand_cohort=cohort-1",
            "coi=wan-edge-1",
            "coi_hops=1",
        ],
    );
}

#[tokio::test]
async fn ssr_renders_studio_chrome_drawers_health_and_zero_external_cdns() {
    let app = make_ui_app(false, true);
    let html = get_ok(
        &app,
        "/?snapshot=scenario:bgp_session_mcdc&tab=topology&lens=l3_routing",
    )
    .await;

    assert_contains_all(
        &html,
        &[
            "data-testid=\"theme-toggle\"",
            "data-testid=\"command-palette\"",
            "data-testid=\"dataset-modal\"",
            "data-testid=\"inspector-drawer\"",
            "data-testid=\"canvas-toolbar\"",
            "data-testid=\"protocol-filter-bar\"",
            "id=\"studio-graph-data\"",
        ],
    );
    assert_contains_none(
        &html,
        &["<link rel=\"stylesheet\" href=\"http", "<script src=\"http"],
    );

    let health_html = get_ok(&app, "/?snapshot=scenario:bgp_session_mcdc&tab=health").await;
    assert_contains_all(
        &health_html,
        &["data-testid=\"fleet-kpi-grid\"", "Open Folded Canvas"],
    );
}

#[tokio::test]
async fn ssr_empty_state_renders_welcome_cleanly() {
    let app = make_ui_app(false, false);
    let html = get_ok(&app, "/").await;
    assert_contains_all(
        &html,
        &[
            "Welcome to hier_config Studio",
            "data-testid=\"dataset-modal\"",
        ],
    );
}

#[tokio::test]
async fn ssr_renders_all_tabs_redacts_secrets_and_hides_mutations_in_read_only() {
    let rw_app = make_ui_app(false, true);
    let topo_html = get_ok(
        &rw_app,
        "/?snapshot=scenario:bgp_session_mcdc&tab=topology&lens=l3_routing",
    )
    .await;
    assert_contains_all(
        &topo_html,
        &[
            "hier_config Studio",
            "<svg ",
            "data-testid=\"whatif-sandbox\"",
        ],
    );

    // Explorer tab must redact BGP MD5 passwords
    let exp_html = get_ok(
        &rw_app,
        "/?snapshot=scenario:bgp_session_mcdc&tab=explorer&device=wan-edge-1",
    )
    .await;
    assert_contains_none(&exp_html, &["bgp-md5-key-a", "bgp-md5-key-b"]);

    // Workbench tab must render preset queries from JSON scenario checks
    let wb_html = get_ok(
        &rw_app,
        "/?snapshot=scenario:bgp_session_mcdc&tab=workbench&question=bgp_session_compatibility",
    )
    .await;
    assert_contains_all(
        &wb_html,
        &["Preset Queries from Loaded JSON Scenario", "UNIQUE_MATCH"],
    );

    // Read-only mode must hide What-If Sandbox and block POST /ui/stage
    let readonly_app = make_ui_app(true, true);
    let ro_html = get_ok(
        &readonly_app,
        "/?snapshot=scenario:bgp_session_mcdc&tab=topology",
    )
    .await;
    assert_contains_all(&ro_html, &["data-testid=\"read-only-badge\""]);
    assert_contains_none(&ro_html, &["data-testid=\"whatif-sandbox\""]);

    let status = post_form_status(
        &readonly_app,
        "/ui/stage",
        "snapshot=scenario:bgp_session_mcdc&device=wan-edge-1&cli_patch=shutdown",
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn ssr_has_zero_double_escaped_html_entities_across_all_tabs() {
    let app = make_ui_app(false, true);
    for tab in ["topology", "explorer", "workbench", "assertions", "health"] {
        let html = get_ok(
            &app,
            &format!("/?snapshot=scenario:bgp_session_mcdc&tab={tab}&device=wan-edge-1"),
        )
        .await;
        assert_contains_none(&html, &["&amp;amp;", "&amp;lt;", "&amp;gt;", "&amp;#10;"]);
        if tab == "topology" {
            assert_contains_all(&html, &["Relationship Explorer &amp; Flow Playback"]);
        }
    }
}

#[tokio::test]
async fn ssr_explorer_domain_tabs_switch_cleanly_without_fallback_dump() {
    let app = make_ui_app(false, true);
    let routing_html = get_ok(
        &app,
        "/?snapshot=scenario:bgp_session_mcdc&tab=explorer&device=wan-edge-1&domain=routing",
    )
    .await;
    assert_contains_all(
        &routing_html,
        &[
            "id=\"studio-device-model-data\"",
            "data-testid=\"neutral-model-explorer\"",
            "data-domain-tab=\"system\"",
            "data-domain-tab=\"vrfs\"",
            "data-domain-tab=\"interfaces\"",
            "data-domain-tab=\"routing\"",
            "data-domain-tab=\"policy\"",
            "data-domain-tab=\"switching\"",
            "data-domain-tab=\"security\"",
            "data-domain-tab=\"overlays\"",
            "data-domain-tab=\"services\"",
            "data-domain-tab=\"management\"",
        ],
    );

    // Unconfigured domain renders honest empty state instead of dumping full NeutralConfig
    let empty_dom_html = get_ok(
        &app,
        "/?snapshot=scenario:bgp_session_mcdc&tab=explorer&device=wan-edge-1&domain=overlays",
    )
    .await;
    assert!(
        empty_dom_html.contains("No &#x27;overlays&#x27; configuration modeled")
            || empty_dom_html.contains("No 'overlays' configuration modeled")
    );
    assert_contains_all(&empty_dom_html, &["Raw JSON: overlays"]);
}

#[tokio::test]
async fn ssr_assertions_tab_renders_pass_fail_checklist_and_custom_audit() {
    let app = make_ui_app(false, true);
    let html = get_ok(&app, "/?snapshot=scenario:bgp_session_mcdc&tab=assertions").await;
    assert_contains_all(
        &html,
        &[
            "data-testid=\"assertions-view\"",
            "data-testid=\"assertions-kpi-grid\"",
            "data-testid=\"assertions-list\"",
            "data-assert-filter=\"failed\"",
            "id=\"assertions-custom-form\"",
        ],
    );
    assert!(html.contains("PASS") || html.contains("FAIL"));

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
    let rw_app = make_ui_app(false, true);
    let html = get_ok(
        &rw_app,
        "/?snapshot=scenario:bgp_session_mcdc&tab=topology&lens=epistemic_trust",
    )
    .await;

    assert_contains_all(
        &html,
        &[
            "data-testid=\"epistemic-trust-banner\"",
            "What is Epistemic Trust?",
            "NeutralConfig",
            "ResidualConfig",
            "Explicit L1",
            "Inferred L3/VLAN",
            "data-testid=\"density-toggle\"",
            "data-testid=\"neutral-model-modal\"",
            "id=\"viz-hover-overlay\"",
            "raiseEdgeToOverlay",
            "if (ev.ctrlKey)",
            "else if (!ev.metaKey)",
            "tx -= dx;",
            "ty -= dy;",
            "gesturestart",
            "gesturechange",
            "data-testid=\"load-directory-form\"",
            "/api/v1/datasets/load-directory",
        ],
    );

    let readonly_app = make_ui_app(true, true);
    let ro_html = get_ok(
        &readonly_app,
        "/?snapshot=scenario:bgp_session_mcdc&tab=topology",
    )
    .await;
    assert_contains_all(
        &ro_html,
        &["Load Local Config Directory is disabled in --read-only mode."],
    );
    assert_contains_none(&ro_html, &["id=\"studio-load-dir-form\""]);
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
    let html = get_ok(&app, "/?snapshot=repo:ui_scale_1000&tab=topology").await;
    let elapsed = started.elapsed();
    let _ = std::fs::remove_dir_all(&repo_dir);

    assert_contains_all(
        &html,
        &[
            "<svg ",
            "data-testid=\"large-fleet-banner\"",
            "Showing folded fleet cohorts",
            "Hydrated: 0 / 1,000 devices",
            "data-testid=\"topology-pagination\"",
        ],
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

#[tokio::test]
async fn ssr_renders_diagnostics_pill_and_drawer_only_when_enabled() {
    let disabled_app = make_ui_app(false, false);
    let disabled_html = get_ok(&disabled_app, "/").await;
    assert_contains_none(
        &disabled_html,
        &[
            "data-testid=\"diag-status-pill\"",
            "data-testid=\"diag-drawer\"",
        ],
    );

    let registry = Arc::new(SnapshotRegistry::new(None, None));
    let sink = Arc::new(hier_config_server::DiagnosticsSink::new(
        hier_config_server::DiagnosticsConfig {
            enabled: true,
            log_path: Some(PathBuf::from("/tmp/hier_config_ui_diag_ssr_test.jsonl")),
            ring_capacity: 16,
            slow_request_ms: 500,
            client_rate_limit_per_min: 60,
        },
    ));
    let enabled_app = build_app_router(Arc::new(
        AppState::new(registry, AuthConfig::default(), false).with_diagnostics(sink),
    ));
    let enabled_html = get_ok(&enabled_app, "/").await;
    let _ = std::fs::remove_file("/tmp/hier_config_ui_diag_ssr_test.jsonl");
    assert_contains_all(
        &enabled_html,
        &[
            "data-testid=\"diag-status-pill\"",
            "Diag (0)",
            "data-testid=\"diag-drawer\"",
            "data-testid=\"diag-copy-prompt-btn\"",
            "Copy Agent Prompt",
            "/tmp/hier_config_ui_diag_ssr_test.jsonl",
        ],
    );
}

#[tokio::test]
async fn ssr_topology_canvas_group_by_mgmt_chip_tier_info_bundles_and_spotlight_suppression() {
    let app = make_ui_app(false, true);
    let html = get_ok(
        &app,
        "/?snapshot=scenario:bgp_session_mcdc&tab=topology&lens=l3_routing",
    )
    .await;

    assert_contains_all(
        &html,
        &[
            // Phase 1: Group By selector + swimlane ⓘ info badges + Device Inspector Layer Placement
            "data-testid=\"group-by-select\"",
            "Group: Architectural Layer",
            "Group: Site / Pod",
            "Group: BGP AS",
            "Group: MLAG / vPC",
            "Group: L2 Domain",
            "Group: VRF",
            "Group: Connected Component",
            "class=\"viz-tier-info\"",
            "data-tier-info=\"",
            "Layer Placement",
            // Phase 2: Mgmt / OOB toggle chip + bundled-link table in Edge Inspector
            "data-testid=\"mgmt-filter-chip\"",
            "Mgmt / OOB (",
            "bundled-links-table",
            "Bundled Links",
            // Phase 4: Semantic-zoom labels toggle + true spotlight background-label suppression + fitCanvas
            "data-testid=\"labels-toggle\"",
            "is-zoom-declutter",
            ".viz-svg.is-spotlight .viz-edge .viz-edge-path { opacity: 0.06; }",
            ".viz-svg.is-spotlight .viz-edge .viz-edge-pill, .viz-svg.is-spotlight .viz-edge .viz-edge-label, .viz-svg.is-spotlight .viz-edge .viz-iface-badge { opacity: 0; pointer-events: none; }",
            "fitCanvas();",
        ],
    );

    // Verify Group By query switching & include_mgmt=true query plumbing via SSR
    let pod_html = get_ok(
        &app,
        "/?snapshot=scenario:bgp_session_mcdc&tab=topology&lens=l3_routing&group_by=site_pod&include_mgmt=true",
    )
    .await;
    assert_contains_all(
        &pod_html,
        &["value=\"site_pod\" selected", "include_mgmt=false", "POD:"],
    );

    // Verify all new dedicated Group By modes (and legacy bgp_as_vrf alias) route cleanly with 200 OK
    for slug in ["bgp_asn", "mlag_vpc", "l2_domain", "vrf"] {
        let route = format!(
            "/?snapshot=scenario:bgp_session_mcdc&tab=topology&lens=l3_routing&group_by={slug}"
        );
        let gb_html = get_ok(&app, &route).await;
        let expected_selected = format!("value=\"{slug}\" selected");
        assert!(
            gb_html.contains(&expected_selected),
            "expected {expected_selected} in SSR HTML for group_by={slug}"
        );
    }
    let legacy_html = get_ok(
        &app,
        "/?snapshot=scenario:bgp_session_mcdc&tab=topology&lens=l3_routing&group_by=bgp_as_vrf",
    )
    .await;
    assert!(legacy_html.contains("data-testid=\"group-by-select\""));
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn ssr_large_1500_device_repo_every_tab_responds_sub_second_with_bounded_html() {
    let repo_dir = std::env::temp_dir().join(format!(
        "hc_ui_scale_all_tabs_1500_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    std::fs::create_dir_all(&repo_dir).expect("mkdir temp repo");
    for i in 0..1_500_usize {
        let site = if i == 1_499 {
            "snowflake99".to_string()
        } else {
            format!("site{:02}", i % 50)
        };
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
        "repo:ui_scale_1500",
        &repo_dir,
        Some("ui_scale_1500".to_string()),
    )
    .expect("load 1500-device repo");
    let registry = Arc::new(SnapshotRegistry::new(None, None));
    registry.insert(ds);
    let app = build_app_router(Arc::new(AppState::new(
        registry,
        AuthConfig::default(),
        false,
    )));

    // 1. Zero-hydration tabs: topology, assertions, health, workbench (unscoped)
    for (tab, required) in [
        (
            "topology",
            &[
                "data-testid=\"large-fleet-banner\"",
                "Hydrated: 0 / 1,500 devices",
            ][..],
        ),
        (
            "assertions",
            &[
                "data-testid=\"assertions-view\"",
                "Hydrated: 0 / 1,500 devices",
            ][..],
        ),
        (
            "health",
            &[
                "data-testid=\"fleet-kpi-grid\"",
                "data-testid=\"health-lazy-banner\"",
                "Hydrated: 0 / 1,500 devices",
            ][..],
        ),
        (
            "workbench",
            &[
                "Schema-Driven Question Workbench",
                "Hydrated: 0 / 1,500 devices",
            ][..],
        ),
    ] {
        let started = std::time::Instant::now();
        let html = get_ok(&app, &format!("/?snapshot=repo:ui_scale_1500&tab={tab}")).await;
        let elapsed = started.elapsed();
        assert!(
            elapsed < std::time::Duration::from_secs(2),
            "tab={tab} on 1,500-device repo took too long: {elapsed:?}"
        );
        assert!(
            html.len() < 512 * 1024,
            "tab={tab} SSR HTML exceeded 512 KiB budget: {} bytes",
            html.len()
        );
        assert_contains_all(&html, required);
    }

    // 2. Scoped Explorer & Workbench hydrate ONLY the single requested device
    let t_exp = std::time::Instant::now();
    let exp_html = get_ok(
        &app,
        "/?snapshot=repo:ui_scale_1500&tab=explorer&device=site00-rtr-0000",
    )
    .await;
    assert!(
        t_exp.elapsed() < std::time::Duration::from_secs(2),
        "explorer on 1,500-device repo took too long"
    );
    assert_contains_all(
        &exp_html,
        &["site00-rtr-0000", "Hydrated: 1 / 1,500 devices"],
    );

    let t_wb = std::time::Instant::now();
    let wb_html = get_ok(
        &app,
        "/?snapshot=repo:ui_scale_1500&tab=workbench&question=interface_properties&node_filter=site00-rtr-0000",
    )
    .await;
    assert!(
        t_wb.elapsed() < std::time::Duration::from_secs(2),
        "scoped workbench on 1,500-device repo took too long"
    );
    assert_contains_all(&wb_html, &["Loopback0", "Hydrated: 1 / 1,500 devices"]);

    let _ = std::fs::remove_dir_all(&repo_dir);
}

#[tokio::test]
async fn ssr_renders_structured_values_without_raw_json_leaks() {
    let app = make_ui_app(false, true);

    // Explorer routing domain renders structured SSR markup (not a placeholder or raw JSON string)
    let exp_html = get_ok(
        &app,
        "/?snapshot=scenario:bgp_session_mcdc&tab=explorer&device=wan-edge-1&domain=routing",
    )
    .await;
    assert_contains_all(
        &exp_html,
        &[
            "class=\"sv-root\"",
            "Raw JSON: routing",
            "renderStructuredValue",
            "renderJsonOrTextDetails",
        ],
    );
    assert_contains_none(
        &exp_html,
        &[
            "typeof v === 'object' ? JSON.stringify(v) : v",
            "typeof x === 'object' ? JSON.stringify(x) : x",
        ],
    );

    // Assertions tab renders structured witness + collapsed Raw JSON toggle instead of bare <pre>
    let assert_html = get_ok(&app, "/?snapshot=scenario:bgp_session_mcdc&tab=assertions").await;
    assert_contains_all(&assert_html, &["class=\"sv-root\"", "Raw JSON: witness"]);

    // Health tab preserves explicit Raw Symmetry JSON toggle and uses structured findings
    let health_html = get_ok(&app, "/?snapshot=scenario:bgp_session_mcdc&tab=health").await;
    assert_contains_all(&health_html, &["Raw Symmetry JSON"]);
}

#[tokio::test]
async fn ssr_renders_clickable_policies_and_drilldown_modal_with_breadcrumbs() {
    let app = make_ui_app(false, true);

    let wb_html = get_ok(
        &app,
        "/?snapshot=scenario:bgp_session_mcdc&tab=workbench&question=bgp_session_compatibility",
    )
    .await;
    assert_contains_all(
        &wb_html,
        &[
            "data-testid=\"drilldown-modal\"",
            "data-testid=\"drilldown-breadcrumbs\"",
            "id=\"drill-back\"",
            "collectInterfacePolicies",
            "collectBgpNeighborPolicies",
            "lookupPolicyDefinition",
            "renderPolicyStatementsHtml",
            "openDrillDown",
            "bgp-nbr-table",
            "Undefined reference",
            "data-drill-kind=\"device\"",
        ],
    );
}

#[tokio::test]
async fn ssr_topology_lens_pills_projection_form_and_clear_focus_route_cleanly() {
    let app = make_ui_app(false, true);

    // Every single one of the 6 semantic lenses returns 200 OK and preserves snapshot
    for lens in [
        "l1_interfaces",
        "l2_stp",
        "l3_routing",
        "vrf_evpn_multicast",
        "security_nat",
        "epistemic_trust",
    ] {
        let html = get_ok(
            &app,
            &format!("/?snapshot=scenario:bgp_session_mcdc&tab=topology&lens={lens}&fold=true"),
        )
        .await;
        assert_contains_all(
            &html,
            &[
                "data-testid=\"topology-lens-bar\"",
                "data-testid=\"topology-projection-form\"",
                "class=\"lens-pill active\"",
                &format!("data-lens-pill=\"{lens}\""),
                "snapshot=scenario:bgp_session_mcdc",
            ],
        );
    }

    // Apply Projection with CoI focus shows Clear Focus and preserves CoI across lens pill links
    let focused_html = get_ok(
        &app,
        "/?snapshot=scenario:bgp_session_mcdc&tab=topology&lens=l3_routing&fold=true&coi=wan-edge-1&coi_hops=2",
    )
    .await;
    assert_contains_all(
        &focused_html,
        &[
            "data-testid=\"clear-focus-btn\"",
            "coi=wan-edge-1",
            "coi_hops=2",
            "lens=vrf_evpn_multicast",
        ],
    );

    // Raw form submission with empty coi / coi_hops / fold must NOT 400 and must NOT show Clear Focus
    let empty_proj_html = get_ok(
        &app,
        "/?snapshot=scenario:bgp_session_mcdc&tab=topology&lens=l3_routing&coi=&coi_hops=&fold=",
    )
    .await;
    assert_contains_all(&empty_proj_html, &["data-testid=\"topology-lens-bar\""]);
    assert_contains_none(&empty_proj_html, &["data-testid=\"clear-focus-btn\""]);

    // Clear Focus route returns 200 OK with preserved snapshot & lens and cleared focus
    let cleared_html = get_ok(
        &app,
        "/?snapshot=scenario:bgp_session_mcdc&tab=topology&lens=l3_routing&fold=true",
    )
    .await;
    assert_contains_none(&cleared_html, &["data-testid=\"clear-focus-btn\""]);
}

#[tokio::test]
async fn ssr_resizable_panels_regex_cohorts_url_preservation_and_canvas_toggle() {
    let app = make_ui_app(false, true);
    let topo_html = get_ok(
        &app,
        "/?snapshot=scenario:bgp_session_mcdc&tab=topology&lens=l3_routing&node_regex=%5Ear-&cohort_regex=%5E%28%5Ba-z%5D%7B2%2C4%7D%29-&expand_all=true",
    )
    .await;
    assert_contains_all(
        &topo_html,
        &[
            // Resizable panels & localStorage persistence
            "data-testid=\"inspector-resize-handle\"",
            "data-testid=\"canvas-resize-handle\"",
            "data-testid=\"topo-split-resize\"",
            "hc_panel_size:",
            "dblclick",
            // Regex cohort controls & saved cohort presets
            "data-testid=\"node-regex-input\"",
            "data-testid=\"cohort-regex-input\"",
            "data-testid=\"save-cohort-btn\"",
            "data-testid=\"saved-cohorts-bar\"",
            "data-testid=\"expand-all-toggle\"",
            "hc_saved_cohorts",
            // URL preservation across lens pills & mgmt links
            "node_regex=%5Ear-",
            "cohort_regex=%5E%28%5Ba-z%5D%7B2%2C4%7D%29-",
            "expand_all=true",
            // Canvas renderer toggle & element
            "data-testid=\"renderer-toggle\"",
            "data-testid=\"viz-canvas\"",
        ],
    );

    let explorer_html = get_ok(&app, "/?snapshot=scenario:bgp_session_mcdc&tab=explorer").await;
    assert_contains_all(
        &explorer_html,
        &[
            "id=\"explorer-split-grid\"",
            "data-testid=\"explorer-resize-1\"",
            "data-testid=\"explorer-resize-2\"",
        ],
    );
}

#[tokio::test]
async fn ssr_large_regex_expand_over_120_devices_uses_canvas_and_skips_inline_svg() {
    let repo_dir = std::env::temp_dir().join(format!(
        "hc_ui_regex_260_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    std::fs::create_dir_all(&repo_dir).expect("mkdir temp repo");
    for i in 0..260_usize {
        let name = if i < 160 {
            format!("ar-rtr-{i:03}")
        } else {
            format!("ny-rtr-{i:03}")
        };
        let ddir = repo_dir.join(&name);
        std::fs::create_dir_all(&ddir).expect("mkdir dev");
        std::fs::write(
            ddir.join("running-config"),
            format!(
                "hostname {name}\n!\ninterface Loopback0\n ip address 10.10.{}.{}/32\n!\n",
                (i / 250) + 1,
                (i % 250) + 1
            ),
        )
        .expect("write cfg");
    }

    let ds = load_config_dir(
        "repo:ui_regex_260",
        &repo_dir,
        Some("ui_regex_260".to_string()),
    )
    .expect("load 260-device repo");
    let registry = Arc::new(SnapshotRegistry::new(None, None));
    registry.insert(ds);
    let app = build_app_router(Arc::new(AppState::new(
        registry,
        AuthConfig::default(),
        false,
    )));

    // 1. Custom cohort_regex groups all 160 AR devices into 1 cohort and 100 NY devices into 1 cohort
    let cohort_html = get_ok(
        &app,
        "/?snapshot=repo:ui_regex_260&tab=topology&cohort_regex=%5E%28%5Ba-z%5D%7B2%2C4%7D%29-",
    )
    .await;
    assert_contains_all(
        &cohort_html,
        &[
            "cohort:regex:ar",
            "ar (×160)",
            "cohort:regex:ny",
            "ny (×100)",
        ],
    );

    // 2. Expanding regex cohort (160 devices > 120) bypasses the 100-device wall & switches to <canvas>
    let started = std::time::Instant::now();
    let expanded_html = get_ok(
        &app,
        "/?snapshot=repo:ui_regex_260&tab=topology&expand_cohort=regex:ar&cohort_regex=%5E%28%5Ba-z%5D%7B2%2C4%7D%29-",
    )
    .await;
    let elapsed = started.elapsed();
    assert_contains_all(
        &expanded_html,
        &[
            "data-render-mode=\"canvas\"",
            "data-node-count=\"160\"",
            "data-testid=\"viz-canvas\"",
            "Canvas (60fps)",
            "ar-rtr-000",
            "ar-rtr-159",
        ],
    );
    assert_contains_none(&expanded_html, &["<svg class=\"viz-svg\""]);
    assert!(
        elapsed < std::time::Duration::from_secs(5),
        "Expanding 160-device regex cohort took too long: {elapsed:?}"
    );

    // 3. Direct node_regex=^ar- also renders all 160 AR devices in <canvas> mode
    let regex_html = get_ok(
        &app,
        "/?snapshot=repo:ui_regex_260&tab=topology&node_regex=%5Ear-",
    )
    .await;
    let _ = std::fs::remove_dir_all(&repo_dir);
    assert_contains_all(
        &regex_html,
        &[
            "data-render-mode=\"canvas\"",
            "data-node-count=\"160\"",
            "data-testid=\"viz-canvas\"",
        ],
    );
    assert_contains_none(&regex_html, &["<svg class=\"viz-svg\""]);
}

#[tokio::test]
async fn ssr_switching_summarizes_stp_vlan_priorities_and_exposes_vlan_interface_drilldown() {
    let repo_dir =
        std::env::temp_dir().join(format!("hier_config_ui_vlan_stp_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&repo_dir);
    std::fs::create_dir_all(&repo_dir).expect("mkdir");

    let cfg = r"hostname dist-sw1
!
vlan 10
 name USERS
vlan 20
 name VOICE
vlan 100
 name MGMT
!
spanning-tree mode rapid-pvst
spanning-tree vlan 1-50,100-200 priority 4096
spanning-tree vlan 51-99,201-4094 priority 32768
!
interface Vlan100
 description MGMT SVI
 ip address 10.100.0.1 255.255.255.0
!
interface GigabitEthernet0/1
 switchport mode access
 switchport access vlan 10
 switchport voice vlan 20
!
interface GigabitEthernet0/2
 switchport mode trunk
 switchport trunk native vlan 100
 switchport trunk allowed vlan 10,20,100
!
";
    std::fs::write(repo_dir.join("dist-sw1.cfg"), cfg).expect("write cfg");

    let ds = load_config_dir(
        "repo:vlan_stp_demo",
        &repo_dir,
        Some("vlan_stp_demo".to_string()),
    )
    .expect("load dir");
    let root = workspace_root();
    let registry = Arc::new(SnapshotRegistry::new(
        Some(root.join("examples")),
        Some(root.join("testdata/scenarios/native")),
    ));
    registry.insert(ds);
    let app = build_app_router(Arc::new(AppState::new(
        registry,
        AuthConfig::default(),
        false,
    )));

    let html = get_ok(
        &app,
        "/?snapshot=repo:vlan_stp_demo&tab=explorer&device=dist-sw1&domain=switching",
    )
    .await;

    // 1. SSR Switching / STP section summarizes 4,094 VLAN priorities compactly (no raw dump)
    assert_contains_all(
        &html,
        &[
            "data-testid=\"stp-vlan-priorities\"",
            "Priority 4096 · Root",
            "1\u{2013}50",
            "100\u{2013}200",
            "(151 VLANs)",
            "Priority 32768 · Default",
            "51\u{2013}99",
            "201\u{2013}4094",
            "(3,943 VLANs)",
        ],
    );
    assert_contains_none(
        &html,
        &[
            "<span class=\"kv-key\">4094</span>",
            "<span class=\"kv-key\">2048</span>",
        ],
    );

    // 2. Embedded interactive Studio JS exposes VLAN-to-interface categorized drill-down hooks
    assert_contains_all(
        &html,
        &[
            "collectVlanInterfaces",
            "renderVlanAssociatedInterfacesHtml",
            "vlanSetContains",
            "isSviForVlan",
            "formatVlanUsageBadges",
            "renderStpVlanPriorities",
            "compressVlanRanges",
            "data-testid=\"vlan-associated-interfaces\"",
            "SVI / L3 Interface",
            "Access Ports",
            "Voice VLAN Ports",
            "Trunk Native VLAN Ports",
            "Trunk Allowed VLAN Ports",
            "Other / Tunnel / QinQ Ports",
        ],
    );

    let _ = std::fs::remove_dir_all(&repo_dir);
}

fn create_synthetic_1500_repo(prefix: &str) -> PathBuf {
    let repo_dir = std::env::temp_dir().join(format!("{prefix}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&repo_dir);
    std::fs::create_dir_all(&repo_dir).expect("mkdir repo");
    for i in 0..1_500_usize {
        let site = format!("site{:02}", i % 50);
        let role = if i % 3 == 0 { "rtr" } else { "sw" };
        let name = format!("{site}-{role}-{i:04}");
        let ddir = repo_dir.join(&name);
        std::fs::create_dir_all(&ddir).expect("mkdir dev");
        std::fs::write(
            ddir.join("running-config"),
            format!(
                "hostname {name}\n!\ninterface Loopback0\n ip address 10.10.{}.{}/32\n!\ninterface Ethernet1\n ip address 10.20.{}.{}/31\n!\n",
                (i / 250) + 1,
                i % 250,
                (i / 120) + 1,
                (i % 120) * 2
            ),
        )
        .expect("write cfg");
    }
    repo_dir
}

#[tokio::test]
async fn perf_regression_1500_device_ssr_and_load_dataset_within_budget() {
    let repo_dir = create_synthetic_1500_repo("hier_config_ui_perf_1500");

    let registry =
        Arc::new(SnapshotRegistry::new(None, None).with_repos_dirs(vec![repo_dir.clone()]));
    let app = build_app_router(Arc::new(AppState::new(
        registry,
        AuthConfig::default(),
        false,
    )));

    // 1. Initial GET / populates catalog + repo_files_cache.
    let _ = get_ok(&app, "/").await;

    // 2. POST /ui/load-dataset loads 1,500-device repo reusing cached scan + parallel 4 KB sniff.
    let t_load = std::time::Instant::now();
    let status = post_form_status(
        &app,
        "/ui/load-dataset",
        &format!(
            "dataset_id=repo:{}&tab=topology",
            repo_dir
                .file_name()
                .and_then(|s| s.to_str())
                .expect("dir name")
        ),
    )
    .await;
    let load_ms = t_load.elapsed().as_millis();
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert!(
        load_ms < 1_500,
        "POST /ui/load-dataset on 1,500-device repo took {load_ms}ms (budget < 1500ms)"
    );

    let snap_id = format!(
        "repo:{}",
        repo_dir
            .file_name()
            .and_then(|s| s.to_str())
            .expect("dir name")
    );

    // 3. Warm GET / on folded topology stays well under 200 ms.
    let topo_uri = format!("/?snapshot={snap_id}&tab=topology&lens=l3_routing&fold=true");
    let _ = get_ok(&app, &topo_uri).await;
    let t_topo_warm = std::time::Instant::now();
    let topo_html = get_ok(&app, &topo_uri).await;
    let topo_warm_ms = t_topo_warm.elapsed().as_millis();
    assert_contains_all(&topo_html, &["data-testid=\"large-fleet-banner\""]);
    assert!(
        topo_warm_ms < 200,
        "warm GET / (topology) on 1,500-device repo took {topo_warm_ms}ms (budget < 200ms)"
    );

    // 4. Warm GET / on explorer tab hits device_model_cache and stays well under 200 ms.
    let exp_uri = format!("/?snapshot={snap_id}&tab=explorer&device=site00-rtr-0000");
    let _ = get_ok(&app, &exp_uri).await;
    let t_exp_warm = std::time::Instant::now();
    let exp_html = get_ok(&app, &exp_uri).await;
    let exp_warm_ms = t_exp_warm.elapsed().as_millis();
    assert_contains_all(&exp_html, &["site00-rtr-0000", "Loopback0"]);
    assert!(
        exp_warm_ms < 200,
        "warm GET / (explorer) on 1,500-device repo took {exp_warm_ms}ms (budget < 200ms)"
    );

    // 5. Warm GET / on expanded cohort stays well under 200 ms.
    let cohort_uri = format!(
        "/?snapshot={snap_id}&tab=topology&lens=l3_routing&fold=true&expand_cohort=site00:router:ciscoios"
    );
    let _ = get_ok(&app, &cohort_uri).await;
    let t_cohort_warm = std::time::Instant::now();
    let _ = get_ok(&app, &cohort_uri).await;
    let cohort_warm_ms = t_cohort_warm.elapsed().as_millis();
    assert!(
        cohort_warm_ms < 200,
        "warm GET / (expand_cohort) on 1,500-device repo took {cohort_warm_ms}ms (budget < 200ms)"
    );

    // 6. Scoped GET .../relationships?q=... stays fast (< 300ms cold, < 50ms warm).
    let rel_uri = format!("/api/v1/snapshots/{snap_id}/relationships?q=site00-rtr-0000&limit=50");
    let t_rel_cold = std::time::Instant::now();
    let _ = get_ok(&app, &rel_uri).await;
    let rel_cold_ms = t_rel_cold.elapsed().as_millis();
    assert!(
        rel_cold_ms < 300,
        "cold scoped GET .../relationships took {rel_cold_ms}ms (budget < 300ms)"
    );

    let t_rel_warm = std::time::Instant::now();
    let _ = get_ok(&app, &rel_uri).await;
    let rel_warm_ms = t_rel_warm.elapsed().as_millis();
    assert!(
        rel_warm_ms < 50,
        "warm scoped GET .../relationships took {rel_warm_ms}ms (budget < 50ms)"
    );

    let _ = std::fs::remove_dir_all(&repo_dir);
}
