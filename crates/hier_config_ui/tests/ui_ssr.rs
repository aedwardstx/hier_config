//! SSR rendering & server-function smoke tests for `hier_config_ui`.

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use hier_config_runtime::{load_config_dir, load_scenario_file};
use hier_config_server::{AppState, AuthConfig, SnapshotRegistry};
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
    if read_only && preload_scenario {
        static RO_PRELOADED: std::sync::OnceLock<Router> = std::sync::OnceLock::new();
        return RO_PRELOADED
            .get_or_init(|| build_ui_app_fresh(true, true))
            .clone();
    }
    build_ui_app_fresh(read_only, preload_scenario)
}

fn build_ui_app_fresh(read_only: bool, preload_scenario: bool) -> Router {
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

fn cached_readonly_fixture_dir(
    fixture_key: &str,
    repo_dir_name: &str,
    populate: impl FnOnce(&std::path::Path),
) -> PathBuf {
    static BUILD_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    let root = workspace_root()
        .join("target")
        .join("test-fixtures")
        .join("v1");
    let key_dir = root.join(fixture_key);
    let sentinel = key_dir.join(".ready");
    let target = key_dir.join(repo_dir_name);
    if sentinel.is_file() && target.is_dir() {
        return target;
    }

    let _guard = BUILD_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if sentinel.is_file() && target.is_dir() {
        return target;
    }

    std::fs::create_dir_all(&root).expect("mkdir test-fixtures root");
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let staging = root.join(format!(
        ".staging_{fixture_key}_{}_{nanos}",
        std::process::id()
    ));
    let staging_repo = staging.join(repo_dir_name);
    std::fs::create_dir_all(&staging_repo).expect("mkdir staging repo");
    populate(&staging_repo);
    std::fs::write(staging.join(".ready"), b"ok").expect("write fixture sentinel");

    if std::fs::rename(&staging, &key_dir).is_err() {
        let _ = std::fs::remove_dir_all(&staging);
        assert!(
            sentinel.is_file() && target.is_dir(),
            "concurrent fixture build failed to materialize {}",
            target.display()
        );
    }
    target
}

fn write_synthetic_repo(
    prefix: &str,
    count: usize,
    mut make_dev: impl FnMut(usize) -> (String, String),
) -> PathBuf {
    cached_readonly_fixture_dir(prefix, prefix, |repo_dir| {
        for i in 0..count {
            let (name, cfg) = make_dev(i);
            std::fs::write(repo_dir.join(format!("{name}.cfg")), cfg).expect("write cfg");
        }
    })
}

fn shared_synthetic_1500_repo() -> PathBuf {
    static SHARED_1500: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    SHARED_1500
        .get_or_init(|| {
            write_synthetic_repo("hc_ui_shared_1500", 1_500, |i| {
                let site = if i == 1_499 {
                    "snowflake99".to_string()
                } else {
                    format!("site{:02}", i % 50)
                };
                let role = if i % 3 == 0 { "rtr" } else { "sw" };
                let name = format!("{site}-{role}-{i:04}");
                let cfg = format!(
                    "hostname {name}\n!\ninterface Loopback0\n ip address 10.10.{}.{}/32\n!\ninterface Ethernet1\n ip address 10.20.{}.{}/31\n!\n",
                    (i / 250) + 1,
                    i % 250,
                    (i / 120) + 1,
                    (i % 120) * 2
                );
                (name, cfg)
            })
        })
        .clone()
}

fn ui_app_for_registry(registry: SnapshotRegistry) -> Router {
    build_app_router(Arc::new(AppState::new(
        Arc::new(registry),
        AuthConfig::default(),
        false,
    )))
}

fn ui_app_for_repo(id: &str, label: &str, repo_dir: &std::path::Path) -> Router {
    let ds = load_config_dir(id, repo_dir, Some(label.to_string())).expect("load repo");
    let registry = SnapshotRegistry::new(None, None);
    registry.insert(ds);
    ui_app_for_registry(registry)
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
            "data-domain-tab=\"rib_fib\"",
            "data-domain-tab=\"inferred_state\"",
        ],
    );

    // Lazy RIB / FIB domain renders dedicated on-demand placeholder instead of unconfigured empty text
    let rib_html = get_ok(
        &app,
        "/?snapshot=scenario:bgp_session_mcdc&tab=explorer&device=wan-edge-1&domain=rib_fib",
    )
    .await;
    assert_contains_all(
        &rib_html,
        &[
            "data-testid=\"rib-fib-ssr-placeholder\"",
            "Loading converged RIB / FIB for wan-edge-1 on demand",
            "mountRibFibView",
        ],
    );

    // Lazy Inferred State domain renders dedicated on-demand placeholder
    let inf_html = get_ok(
        &app,
        "/?snapshot=scenario:bgp_session_mcdc&tab=explorer&device=wan-edge-1&domain=inferred_state",
    )
    .await;
    assert_contains_all(
        &inf_html,
        &[
            "data-testid=\"inferred-state-ssr-placeholder\"",
            "Loading inferred control-plane &amp; topology state for wan-edge-1 on demand",
            "mountInferredStateView",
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

    assert!(
        !html.contains("data-testid=\"epistemic-trust-banner\""),
        "Epistemic Trust explanation should be a hover tooltip, not a permanent banner"
    );
    assert_contains_all(
        &html,
        &[
            "data-testid=\"epistemic-trust-tooltip\"",
            "What is Epistemic Trust?",
            "NeutralConfig",
            "ResidualConfig",
            "Explicit L1",
            "Inferred L3/VLAN",
            "data-testid=\"density-toggle\"",
            "data-testid=\"neutral-model-modal\"",
            "id=\"viz-hover-overlay\"",
            "ctrlKey",
            "metaKey",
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
    let repo_dir = write_synthetic_repo("hc_ui_scale_1000", 1_000, |i| {
        let name = format!("site{:02}-rtr-{i:04}", i % 40);
        let cfg = format!(
            "hostname {name}\n!\ninterface Loopback0\n ip address 10.0.{}.{}/32\n!\n",
            (i / 250) + 1,
            i % 250
        );
        (name, cfg)
    });
    let app = ui_app_for_repo("repo:ui_scale_1000", "ui_scale_1000", &repo_dir);

    let started = std::time::Instant::now();
    let html = get_ok(&app, "/?snapshot=repo:ui_scale_1000&tab=topology").await;
    let elapsed = started.elapsed();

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
        html.len() < 640 * 1024,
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
            // Phase 4: Semantic-zoom labels toggle + true spotlight background-label suppression
            "data-testid=\"labels-toggle\"",
            "is-zoom-declutter",
            ".viz-svg.is-spotlight .viz-edge .viz-edge-path",
            ".viz-svg.is-spotlight .viz-edge .viz-edge-pill",
            "viz-canvas",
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
    let repo_dir = shared_synthetic_1500_repo();
    let app = ui_app_for_repo("repo:ui_scale_1500", "ui_scale_1500", &repo_dir);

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
            html.len() < 640 * 1024,
            "tab={tab} SSR HTML exceeded 640 KiB budget: {} bytes",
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
            "sv-kv",
            "raw-json-pre",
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
            "data-drill-kind",
            "bgp-nbr-table",
            "Undefined reference",
            "data-drill-kind=\"device\"",
        ],
    );
}

#[tokio::test]
async fn ssr_topology_lens_pills_projection_form_and_clear_focus_route_cleanly() {
    let app = make_ui_app(false, true);

    // Every single one of the 7 semantic lenses returns 200 OK and preserves snapshot
    for lens in [
        "l1_interfaces",
        "l2_stp",
        "l3_routing",
        "vrf_evpn_multicast",
        "security_nat",
        "epistemic_trust",
        "compliance",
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
    let repo_dir = write_synthetic_repo("hc_ui_regex_260", 260, |i| {
        let name = if i < 160 {
            format!("ar-rtr-{i:03}")
        } else {
            format!("ny-rtr-{i:03}")
        };
        let cfg = format!(
            "hostname {name}\n!\ninterface Loopback0\n ip address 10.10.{}.{}/32\n!\n",
            (i / 250) + 1,
            (i % 250) + 1
        );
        (name, cfg)
    });
    let app = ui_app_for_repo("repo:ui_regex_260", "ui_regex_260", &repo_dir);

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

#[tokio::test]
async fn perf_regression_1500_device_ssr_and_load_dataset_within_budget() {
    let repo_dir = shared_synthetic_1500_repo();
    let app = ui_app_for_registry(
        SnapshotRegistry::new(None, None).with_repos_dirs(vec![repo_dir.clone()]),
    );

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
}

#[allow(clippy::too_many_lines)]
fn synthetic_full_neutral_config() -> serde_json::Value {
    serde_json::json!({
        "system": {
            "hostname": "core-pe-1",
            "device_role": "router",
            "ip_forwarding": true
        },
        "vrfs": {
            "CUST-A": {
                "rd": "65001:100",
                "import_route_targets": ["65001:100"],
                "export_route_targets": ["65001:100"]
            }
        },
        "interfaces": {
            "Loopback0": { "enabled": true, "l3": { "ipv4_addresses": ["10.255.0.1/32"] } },
            "Ethernet1": { "enabled": true, "l3": { "vrf": "CUST-A", "ipv4_addresses": ["10.1.0.1/30"] } }
        },
        "routing": {
            "ospfv3_processes": [{ "process_id": "1", "vrf": "default", "router_id": "10.255.0.1", "address_family": "ipv6" }],
            "eigrp_processes": [{ "asn": 100, "vrf": "default", "router_id": "10.255.0.1", "wide_metrics": true }],
            "rip_processes": [{ "vrf": "default", "version": 2, "admin_distance": 120 }],
            "bfd_profiles": {
                "FAST_BFD": {
                    "name": "FAST_BFD",
                    "timers": { "desired_min_tx_ms": 50, "required_min_rx_ms": 50, "detect_multiplier": 3, "echo_mode": true },
                    "authentication_key": "<REDACTED>"
                }
            },
            "track_objects": {
                "10": {
                    "id": 10,
                    "kind": { "type": "interface_line_protocol", "interface": "Ethernet1" },
                    "default_up": true
                }
            },
            "multicast": {
                "vrfs": {
                    "default": {
                        "enabled": true,
                        "ssm_enabled": true,
                        "rp_config": { "static_rps": [{ "address": "10.255.0.254" }] }
                    }
                },
                "interfaces": {
                    "Ethernet1": { "pim_mode": "sparse", "bfd_enabled": true, "igmp_enabled": true, "igmp_version": 3 }
                },
                "mpls": { "mldp_enabled": true, "bier_domains": { "0": { "sub_domain_id": 0 } } }
            },
            "future_routing_ext": { "custom_flag": "routing_catchall_marker" }
        },
        "switching": {
            "vlans": { "100": { "name": "PROD", "state": "active" } },
            "transparent_bridges": [{
                "name": "BR-INLINE-1",
                "ingress_iface": "Ethernet1",
                "egress_iface": "Ethernet2",
                "inline_acl": "FILTER-IN",
                "vlan_filter": [100, 200],
                "rewrite_dscp": 46,
                "fail_open": true
            }],
            "future_switching_ext": { "marker": "switching_catchall_marker" }
        },
        "security": {
            "nat_pools": {
                "INET_POOL": { "name": "INET_POOL", "start_ip": "198.51.100.10", "end_ip": "198.51.100.20", "prefix_len": 24 }
            },
            "nat_rules": [{
                "name": "SNAT-OUT",
                "direction": "source",
                "kind": "dynamic",
                "pool_name": "INET_POOL",
                "overload": true
            }],
            "application_groups": {
                "WEB_APPS": { "name": "WEB_APPS", "members": ["http", "https", "quic"] }
            },
            "zone_policies": [{
                "name": "ALLOW-WEB",
                "src_zones": ["trust"],
                "dst_zones": ["untrust"],
                "applications": ["WEB_APPS"],
                "webfilter_profile": "CORP-WF",
                "action": "permit",
                "enabled": true
            }],
            "webfilter_profiles": {
                "CORP-WF": { "name": "CORP-WF", "url_filter_id": 42, "entries": [{ "url": "*.example.com", "action": "allow" }] }
            },
            "firewall_sessions": { "enabled": true, "match_return_flows": true, "pre_nat_zone_policy": false },
            "future_security_ext": { "marker": "security_catchall_marker" }
        },
        "overlays": {
            "vxlan_vnis": {
                "10100": {
                    "vni": 10100,
                    "is_l3": false,
                    "vlan": 100,
                    "vrf": "CUST-A",
                    "source_interface": "Loopback0",
                    "multicast_group": "239.1.1.100",
                    "flood_vteps": ["10.255.0.2"]
                }
            },
            "local_evpn_type2_routes": [{
                "vni": 10100,
                "mac": "00:11:22:33:44:55",
                "ip": "10.100.0.10",
                "vtep_ip": "10.255.0.1"
            }],
            "mpls": {
                "srgb": { "start": 16000, "end": 23999 },
                "srlb": { "start": 15000, "end": 15999 },
                "ldp": { "enabled": true, "router_id": "10.255.0.1", "interfaces": ["Ethernet1"] },
                "rsvp_tunnels": [{ "name": "TUN-CORE-1", "destination": "10.255.0.9", "source_interface": "Loopback0", "bandwidth_kbps": 100_000, "cspf": true, "fast_reroute": true, "enabled": true }],
                "sr_policies": [{ "name": "SR-LOW-LAT", "color": 100, "endpoint": "10.255.0.9", "binding_sid": 24001 }]
            },
            "srv6": {
                "enabled": true,
                "encap_source_address": "fc00:0:1::1",
                "locators": { "MAIN": { "name": "MAIN", "prefix": "fc00:0:1::/48", "algorithm": 0, "psp_usd": true } },
                "static_sids": [{ "sid": "fc00:0:1:e001::", "behavior": "end_dt4", "vrf": "CUST-A" }],
                "te_policies": [{ "name": "SRV6-TE-1", "color": 200, "endpoint": "fc00:0:9::1", "locator": "MAIN" }]
            },
            "sdwan_overlay": {
                "site_id": 101,
                "system_ip": "10.255.0.1",
                "topology_mode": "full_mesh",
                "path_policies": [{ "name": "VOICE-SLA", "sla_class": "LOW_JITTER", "match_dscp": 46, "preferred_colors": ["mpls"] }]
            },
            "pbr_policies": {
                "PBR-BRANCH": {
                    "name": "PBR-BRANCH",
                    "entries": [{ "sequence": 10, "match_acl": "BRANCH-TRAFFIC", "set_next_hop": "10.1.0.2", "set_next_vrf": "CUST-A" }]
                }
            },
            "future_overlays_ext": { "marker": "overlays_catchall_marker" }
        },
        "services": {
            "lb_pools": {
                "APP_POOL": {
                    "name": "APP_POOL",
                    "algorithm": "round_robin",
                    "health_monitor": "https-200",
                    "members": [{ "address": "10.10.1.10", "port": 8443, "weight": 1, "enabled": true, "track_id": 10 }]
                }
            },
            "virtual_servers": {
                "VIP_APP": {
                    "name": "VIP_APP",
                    "vrf": "CUST-A",
                    "vip": "198.51.100.50",
                    "vip_port": 443,
                    "protocol": 6,
                    "pool_name": "APP_POOL",
                    "enabled": true
                }
            },
            "qos_class_maps": {
                "CM-VOICE": {
                    "name": "CM-VOICE",
                    "match_mode": "match_any",
                    "clauses": [{ "negated": false, "criterion": { "type": "dscp", "values": [46] } }]
                }
            },
            "qos_policy_maps": {
                "PM-EGRESS": {
                    "name": "PM-EGRESS",
                    "classes": [{ "class_name": "CM-VOICE", "priority": true, "priority_kbps": 10000, "set_dscp": 46 }]
                }
            },
            "nac_global_enabled": true,
            "nac_user_roles": {
                "CORP_EMP": { "name": "CORP_EMP", "vlan_id": 100, "policy": "ALLOW-CORP", "reauth_period_secs": 3600 }
            },
            "future_services_ext": { "marker": "services_catchall_marker" }
        },
        "management": {
            "identity": { "domain_name": "corp.example", "timezone": "UTC", "motd_banner": "Authorized Only" },
            "time_and_naming": {
                "ntp_servers": [{ "address": "10.0.0.123", "source_iface": "Loopback0", "prefer": true }],
                "ntp_source_iface": "Loopback0",
                "dns_servers": [{ "address": "10.0.0.53" }]
            },
            "aaa": {
                "local_users": { "netops": { "username": "netops", "role": "network-admin", "privilege": 15, "secret": "<REDACTED>" } },
                "server_groups": { "ISE_TACACS": { "name": "ISE_TACACS", "protocol": "tacacs_plus", "source_iface": "Loopback0", "servers": [{ "address": "10.0.0.49" }] } }
            },
            "access": {
                "ssh": { "enabled": true, "version": 2, "source_iface": "Loopback0" },
                "apis": [{ "kind": "restconf", "enabled": true, "port": 443 }],
                "vty_lines": [{ "name": "0 4", "transport_input": ["ssh"], "acl_in_v4": "MGMT-VTY" }]
            },
            "observability": {
                "syslog_hosts": [{ "host": "10.0.0.514", "transport": "udp", "port": 514, "source_iface": "Loopback0" }],
                "snmp": { "contact": "noc@corp.example", "v3_enabled": true, "communities": [{ "access": "ro", "acl": "SNMP-ACL" }] },
                "flow_exporters": [{ "name": "SFLOW-1", "protocol": "sflow", "destination": "10.0.0.205", "port": 6343, "sampling_rate": 1000, "source_iface": "Loopback0" }],
                "telemetry_subscriptions": [{ "name": "GNMI-IFACES", "sample_interval_ms": 10000 }]
            },
            "copp": { "service_policy_in": "PM-EGRESS", "host_protect_acl_v4": "COPP-V4" },
            "pki": { "trustpoints": [{ "name": "CORP-CA" }], "ssl_profiles": [{ "name": "TLS-13" }] },
            "future_mgmt_ext": { "marker": "mgmt_catchall_marker" }
        },
        "dormant_structures": [
            { "kind": "ipv4_acl", "name": "UNUSED-LEGACY-ACL" },
            { "kind": "bfd_profile", "name": "FAST_BFD" }
        ],
        "secrets": {
            "bgp.neighbor.10.1.0.2.md5": "SUPER_SECRET_NEVER_LEAK_12345",
            "snmp.community.ro": "TOP_SECRET_COMMUNITY_99999"
        }
    })
}

fn render_synthetic_domain(domain: &str) -> String {
    use hier_config_runtime::{DatasetKind, Principal};
    use hier_config_server::{DeviceModelResponse, LazySnapshotStatsDto, SnapshotSummary};
    use hier_config_ui::{StudioPageData, render_studio_html};

    let snap = SnapshotSummary {
        id: "synthetic:full_neutral".to_string(),
        kind: DatasetKind::DeclarativeScenario,
        name: "full_neutral".to_string(),
        description: None,
        devices: vec!["core-pe-1".to_string()],
        host_count: 0,
        load_duration_ms: 1,
        preset_queries: Vec::new(),
        stats: LazySnapshotStatsDto {
            total_devices: 1,
            hydrated_devices: 1,
            tier0_queries: 0,
            tier1_queries: 0,
            tier2_queries: 0,
            tier3_queries: 0,
        },
        revision: 1,
    };
    let dm = DeviceModelResponse {
        snapshot_id: "synthetic:full_neutral".to_string(),
        device: "core-pe-1".to_string(),
        epistemic_verdict: "proven".to_string(),
        neutral: synthetic_full_neutral_config(),
        vendor_ext: None,
        residual_lines: Vec::new(),
        source_cli_lines: vec!["hostname core-pe-1".to_string()],
        unknowns: serde_json::json!([]),
        structure_usage: hier_config_server::DeviceStructureUsage::default(),
        section_citations: std::collections::BTreeMap::new(),
        revision: 1,
    };
    let data = StudioPageData {
        principal: Principal::local_default(false),
        read_only: false,
        diag_enabled: false,
        diag_count: 0,
        diag_log_path: None,
        query: StudioQuery {
            snapshot: Some("synthetic:full_neutral".to_string()),
            tab: Some("explorer".to_string()),
            device: Some("core-pe-1".to_string()),
            domain: Some(domain.to_string()),
            ..StudioQuery::default()
        },
        snapshots: vec![snap.clone()],
        catalog: Vec::new(),
        active_snapshot: Some(snap),
        device_model: Some(dm),
        translation: None,
        question_result: None,
        graph: None,
        trace_summary: None,
        stage_result: None,
        fleet_health: None,
        assertions: Vec::new(),
        banner: None,
    };
    render_studio_html(data)
}

#[test]
#[allow(clippy::too_many_lines)]
fn ssr_covers_all_neutral_config_domains_dormant_secrets_and_zero_drop_catchall() {
    // 1. Routing: multicast, ospfv3, eigrp, rip, bfd_profiles, track_objects + dormant + catch-all
    let routing_html = render_synthetic_domain("routing");
    assert_contains_all(
        &routing_html,
        &[
            "data-testid=\"routing-bfd-profiles\"",
            "FAST_BFD",
            "data-testid=\"routing-track-objects\"",
            "data-testid=\"routing-multicast\"",
            "data-testid=\"routing-ospfv3\"",
            "data-testid=\"routing-eigrp\"",
            "data-testid=\"routing-rip\"",
            "routing_catchall_marker",
            "data-testid=\"dormant-structures-section\"",
            "UNUSED-LEGACY-ACL",
            "data-drill-kind=\"bfd_profile\"",
        ],
    );

    // 2. Switching: transparent_bridges + catch-all
    let switching_html = render_synthetic_domain("switching");
    assert_contains_all(
        &switching_html,
        &[
            "data-testid=\"switching-transparent-bridges\"",
            "BR-INLINE-1",
            "switching_catchall_marker",
        ],
    );

    // 3. Security: nat_pools, application_groups, webfilter_profiles, firewall_sessions + catch-all
    let security_html = render_synthetic_domain("security");
    assert_contains_all(
        &security_html,
        &[
            "data-testid=\"security-nat-pools\"",
            "INET_POOL",
            "data-testid=\"security-application-groups\"",
            "WEB_APPS",
            "data-testid=\"security-webfilter-profiles\"",
            "CORP-WF",
            "data-testid=\"security-firewall-sessions\"",
            "security_catchall_marker",
        ],
    );

    // 4. Overlays: vxlan_vnis, local_evpn_type2_routes, mpls, srv6, sdwan_overlay, pbr_policies + catch-all
    let overlays_html = render_synthetic_domain("overlays");
    assert_contains_all(
        &overlays_html,
        &[
            "data-testid=\"overlays-vxlan-vnis\"",
            "10100",
            "data-testid=\"overlays-evpn-type2\"",
            "00:11:22:33:44:55",
            "data-testid=\"overlays-mpls\"",
            "TUN-CORE-1",
            "SR-LOW-LAT",
            "data-testid=\"overlays-srv6\"",
            "fc00:0:1::/48",
            "SRV6-TE-1",
            "data-testid=\"overlays-sdwan\"",
            "VOICE-SLA",
            "data-testid=\"overlays-pbr-policies\"",
            "PBR-BRANCH",
            "overlays_catchall_marker",
        ],
    );

    // 5. Services: virtual_servers, lb_pools, qos_policy_maps, qos_class_maps, nac + catch-all
    let services_html = render_synthetic_domain("services");
    assert_contains_all(
        &services_html,
        &[
            "data-testid=\"services-virtual-servers\"",
            "VIP_APP",
            "data-testid=\"services-lb-pools\"",
            "APP_POOL",
            "data-testid=\"services-qos-policy-maps\"",
            "PM-EGRESS",
            "data-testid=\"services-qos-class-maps\"",
            "CM-VOICE",
            "data-testid=\"services-nac\"",
            "NAC Global: Enabled",
            "CORP_EMP",
            "services_catchall_marker",
        ],
    );

    // 6. Management: identity, time_and_naming, aaa, access, observability, copp, pki, secrets + catch-all
    let mgmt_html = render_synthetic_domain("management");
    assert_contains_all(
        &mgmt_html,
        &[
            "data-testid=\"mgmt-identity\"",
            "corp.example",
            "data-testid=\"mgmt-time-naming\"",
            "10.0.0.123",
            "data-testid=\"mgmt-aaa\"",
            "ISE_TACACS",
            "data-testid=\"mgmt-access\"",
            "restconf",
            "data-testid=\"mgmt-observability\"",
            "SFLOW-1",
            "GNMI-IFACES",
            "data-testid=\"mgmt-copp\"",
            "COPP-V4",
            "data-testid=\"mgmt-pki\"",
            "CORP-CA",
            "data-testid=\"secrets-inventory\"",
            "bgp.neighbor.10.1.0.2.md5",
            "snmp.community.ro",
            "🔒 REDACTED",
            "mgmt_catchall_marker",
        ],
    );
    // Secrets Inventory SSR HTML MUST NEVER expose raw secret values!
    let host_start = mgmt_html
        .find("data-testid=\"secrets-inventory\"")
        .expect("secrets-inventory rendered");
    let host_end = mgmt_html
        .find("id=\"explorer-raw-json-details\"")
        .expect("raw json details");
    let secrets_slice = &mgmt_html[host_start..host_end];
    assert_contains_none(
        secrets_slice,
        &[
            "SUPER_SECRET_NEVER_LEAK_12345",
            "TOP_SECRET_COMMUNITY_99999",
        ],
    );

    // 7. Embedded JS exposes all newly clickable drill-downs + zero-double-scale SVG fix
    assert_contains_all(
        &mgmt_html,
        &[
            "\"lb_pool\"",
            "\"nat_pool\"",
            "\"app_group\"",
            "\"bfd_profile\"",
            "\"track_object\"",
            "\"vxlan_vni\"",
            "\"pbr_policy\"",
            "\"qos_class_map\"",
            "\"qos_policy_map\"",
            "dormant_structures",
            "Secrets Inventory",
            "max-width: none;",
            "max-height: none;",
            "viewBox",
        ],
    );
}

#[test]
fn studio_js_passes_node_syntax_check() {
    let tmp = std::env::temp_dir().join(format!(
        "hier_config_studio_syntax_{}.js",
        std::process::id()
    ));
    std::fs::write(&tmp, hier_config_ui::assets::STUDIO_JS).expect("write temp JS");
    let check = match std::process::Command::new("node")
        .arg("--check")
        .arg(&tmp)
        .output()
    {
        Ok(out) => out,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            let _ = std::fs::remove_file(&tmp);
            return;
        }
        Err(err) => {
            let _ = std::fs::remove_file(&tmp);
            panic!("run node --check: {err}");
        }
    };
    let _ = std::fs::remove_file(&tmp);
    assert!(
        check.status.success(),
        "STUDIO_JS failed `node --check`: {}",
        String::from_utf8_lossy(&check.stderr)
    );
}

#[tokio::test]
async fn workbench_neutral_query_controls_examples_and_ssr_execution() {
    let dir = std::env::temp_dir().join(format!("hier_config_ui_nq_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");

    std::fs::write(
        dir.join("r1.cfg"),
        "hostname r1\nntp server 192.0.2.123\ninterface Ethernet1\n   mtu 9216\n",
    )
    .expect("write r1");
    std::fs::write(
        dir.join("r2.cfg"),
        "hostname r2\nntp server 192.0.2.123\ninterface Ethernet1\n   mtu 1500\n",
    )
    .expect("write r2");

    let registry = Arc::new(SnapshotRegistry::new(None, None));
    let ds = load_config_dir("nq_ui", &dir, Some("NQ UI".to_string())).expect("load");
    registry.insert(ds);
    let app = build_app_router(Arc::new(AppState::new(
        registry,
        AuthConfig::default(),
        false,
    )));

    // 1. SSR form submit with distinct=true
    let html_distinct = get_ok(
        &app,
        "/?snapshot=nq_ui&tab=workbench&question=neutral_query&path=management.time_and_naming.ntp_servers%5B*%5D.address&distinct=true",
    )
    .await;
    assert_contains_all(
        &html_distinct,
        &[
            "id=\"nq-path\"",
            "name=\"path\"",
            "id=\"nq-filter\"",
            "name=\"value_filter\"",
            "id=\"nq-distinct\"",
            "name=\"distinct\"",
            "a.b · map.* · list[*]",
            "Group &amp; Count Distinct",
            "Distinct NTP servers across fleet",
            "Devices using a specific NTP server",
            "BGP local ASNs",
            "BGP peer remote ASNs",
            "Interfaces with jumbo MTU",
            "Inbound interface ACLs",
            "VXLAN VNIs deployed",
            "MLAG / vPC domain IDs",
            "AAA / TACACS server groups",
            "Syslog collectors",
            "Static route next-hops",
            "Dormant / unused structures",
            "192.0.2.123",
            "data-drill-kind=\"device\"",
            "data-drill-name=\"r1\"",
            "data-drill-name=\"r2\"",
        ],
    );
    assert_eq!(
        html_distinct.matches("data-nq-example=\"true\"").count(),
        12,
        "expected exactly 12 example query chips in the gallery"
    );

    // 2. SSR form submit with value_filter regex and distinct=false
    let html_filtered = get_ok(
        &app,
        "/?snapshot=nq_ui&tab=workbench&question=neutral_query&path=interfaces.*.mtu&value_filter=%5E9%5Cd%7B3%7D%24",
    )
    .await;
    assert_contains_all(
        &html_filtered,
        &["interfaces.Ethernet1.mtu", "9216", "data-drill-name=\"r1\""],
    );
    assert_contains_none(&html_filtered, &["1500"]);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn ssr_expanded_cohort_preserves_hidden_input_auto_submits_group_by_and_clears_focus() {
    let app = make_ui_app(false, true);

    // 1. Viewing an expanded cohort preserves expand_cohort in a hidden input inside the
    //    projection form, wires auto-submit on group_by/fold/expand_all, and renders a
    //    Clear Focus link that omits expand_cohort.
    let expanded_html = get_ok(
        &app,
        "/?snapshot=scenario:bgp_session_mcdc&tab=topology&lens=l3_routing&group_by=mlag_vpc&cohort_regex=%28ar-%29.*&expand_cohort=regex%3Aar-&fold=true",
    )
    .await;
    assert_contains_all(
        &expanded_html,
        &[
            "data-testid=\"topology-projection-form\"",
            "<input type=\"hidden\" name=\"expand_cohort\" value=\"regex:ar-\"",
            "data-testid=\"group-by-select\" data-auto-submit=\"true\"",
            "data-testid=\"expand-all-toggle\" data-auto-submit=\"true\"",
            "data-testid=\"clear-focus-btn\"",
        ],
    );

    // Verify the Clear Focus link specifically omits expand_cohort.
    let clear_idx = expanded_html
        .find("data-testid=\"clear-focus-btn\"")
        .expect("clear-focus-btn present");
    let clear_tag_end = expanded_html[clear_idx..]
        .find("</a>")
        .expect("closing anchor");
    let clear_snippet = &expanded_html[clear_idx..clear_idx + clear_tag_end];
    assert!(
        !clear_snippet.contains("expand_cohort"),
        "Clear Focus link must omit expand_cohort, got: {clear_snippet}"
    );

    // Verify inline Studio JS & CSS wire change auto-submit on group_by, fold, expand_all,
    // clear stale expand_cohort, and shift the center workspace left when the right drawer opens/resizes.
    assert_contains_all(
        &expanded_html,
        &[
            "select[name=\"group_by\"]",
            "input[name=\"fold\"]",
            "input[name=\"expand_all\"]",
            "requestSubmit",
            "expand_cohort",
            "--drawer-reserve-w",
            "__hcSyncDrawerReserve",
            "body.has-drawer-open .studio-main",
            "var(--drawer-reserve-w, 0px)",
        ],
    );

    // 2. Without expand_cohort active, no hidden expand_cohort input is rendered in the form.
    let overview_html = get_ok(
        &app,
        "/?snapshot=scenario:bgp_session_mcdc&tab=topology&lens=l3_routing",
    )
    .await;
    assert_contains_none(
        &overview_html,
        &["<input type=\"hidden\" name=\"expand_cohort\""],
    );
}

#[tokio::test]
async fn ssr_renders_layout_mode_selector_bundle_beta_physics_leaf_fans_and_ajax_hooks() {
    let app = make_ui_app(false, true);
    let html = get_ok(
        &app,
        "/?snapshot=scenario:bgp_session_mcdc&tab=topology&lens=l3_routing&layout=organic_clustered",
    )
    .await;
    assert_contains_all(
        &html,
        &[
            "data-testid=\"layout-mode-select\"",
            "value=\"organic_clustered\"",
            "value=\"hierarchical\"",
            "value=\"radial_hub_spoke\"",
            "data-testid=\"bundle-beta-slider\"",
            "data-testid=\"physics-pin-toggle\"",
            "Physics: Pinned",
            "select[name=\"layout\"]",
            "data-testid=\"condense-leaf-fans-toggle\"",
            "data-layout=\"organic_clustered\"",
            "__hcSwapGraphAjax",
            "history.pushState",
            "compact",
            "data-sort-dir=\"asc\"",
            "data-sort-dir=\"desc\"",
            "thead th",
            "cellIndex",
            "localeCompare",
            "Zone Policies Referencing",
            "Used By AAA Method Lists",
            "Tracked By",
            "L2 VXLAN VNIs",
            "L3 VXLAN VNIs",
            "data-toggle-unused",
            "device-unused-pill",
            "QUESTION_PARAM_SCHEMAS",
            "renderDynamicWbParams",
            "collectDynamicWbParams",
        ],
    );
}

#[allow(clippy::cognitive_complexity)]
fn validate_html5_structure_and_unique_ids(html: &str, context: &str) {
    use quick_xml::Reader;
    use quick_xml::events::Event;
    use std::collections::BTreeSet;

    const VOID_TAGS: &[&str] = &[
        "area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param",
        "source", "track", "wbr",
    ];

    // Strip raw <style>...</style> and <script ...>...</script> bodies before XML event scanning
    // so JS/CSS comparison operators (<, >) are never misread as HTML tags.
    let mut sanitized = String::with_capacity(html.len());
    let mut rest = html;
    while !rest.is_empty() {
        let next_script = rest.find("<script");
        let next_style = rest.find("<style");
        let next_raw = match (next_script, next_style) {
            (Some(a), Some(b)) => Some((a.min(b), a <= b)),
            (Some(a), None) => Some((a, true)),
            (None, Some(b)) => Some((b, false)),
            (None, None) => None,
        };
        let Some((pos, is_script)) = next_raw else {
            sanitized.push_str(rest);
            break;
        };
        sanitized.push_str(&rest[..pos]);
        let after_open = &rest[pos..];
        let close_tag = if is_script { "</script>" } else { "</style>" };
        let Some(tag_end) = after_open.find('>') else {
            panic!("{context}: unclosed <script>/<style> opening tag");
        };
        sanitized.push_str(&after_open[..=tag_end]);
        let body_and_rest = &after_open[tag_end + 1..];
        let Some(close_pos) = body_and_rest.find(close_tag) else {
            panic!("{context}: missing closing {close_tag}");
        };
        sanitized.push_str(close_tag);
        rest = &body_and_rest[close_pos + close_tag.len()..];
    }

    let mut reader = Reader::from_str(&sanitized);
    reader.config_mut().check_end_names = false;
    let mut stack: Vec<String> = Vec::new();
    let mut seen_ids: BTreeSet<String> = BTreeSet::new();

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                let name = String::from_utf8_lossy(e.name().as_ref()).to_ascii_lowercase();
                for attr in e.attributes() {
                    let attr = attr.unwrap_or_else(|err| {
                        panic!("{context}: malformed attribute on <{name}>: {err}")
                    });
                    if attr.key.as_ref().eq_ignore_ascii_case(b"id") {
                        let id_val = String::from_utf8_lossy(&attr.value).to_string();
                        if !id_val.is_empty() {
                            assert!(
                                seen_ids.insert(id_val.clone()),
                                "{context}: duplicate HTML id=\"{id_val}\" on <{name}>"
                            );
                        }
                    }
                }
                if !VOID_TAGS.contains(&name.as_str()) {
                    stack.push(name);
                }
            }
            Ok(Event::Empty(e)) => {
                let name = String::from_utf8_lossy(e.name().as_ref()).to_ascii_lowercase();
                for attr in e.attributes() {
                    let attr = attr.unwrap_or_else(|err| {
                        panic!("{context}: malformed attribute on <{name}/>: {err}")
                    });
                    if attr.key.as_ref().eq_ignore_ascii_case(b"id") {
                        let id_val = String::from_utf8_lossy(&attr.value).to_string();
                        if !id_val.is_empty() {
                            assert!(
                                seen_ids.insert(id_val.clone()),
                                "{context}: duplicate HTML id=\"{id_val}\" on <{name}/>"
                            );
                        }
                    }
                }
            }
            Ok(Event::End(e)) => {
                let name = String::from_utf8_lossy(e.name().as_ref()).to_ascii_lowercase();
                let popped = stack.pop();
                assert_eq!(
                    popped.as_deref(),
                    Some(name.as_str()),
                    "{context}: mismatched closing </{name}> (expected </{popped:?}>)"
                );
            }
            Ok(Event::Eof) => break,
            Err(err) => panic!("{context}: quick-xml structural error: {err}"),
            _ => {}
        }
    }
    assert!(
        stack.is_empty(),
        "{context}: unclosed HTML5 tags remaining at EOF: {stack:?}"
    );
}

#[tokio::test]
async fn ssr_all_tabs_pass_quick_xml_html5_structural_and_unique_id_validation() {
    let app = make_ui_app(false, true);
    for (tab, uri) in [
        (
            "topology",
            "/?snapshot=scenario:bgp_session_mcdc&tab=topology",
        ),
        (
            "explorer",
            "/?snapshot=scenario:bgp_session_mcdc&tab=explorer",
        ),
        (
            "workbench",
            "/?snapshot=scenario:bgp_session_mcdc&tab=workbench",
        ),
        (
            "assertions",
            "/?snapshot=scenario:bgp_session_mcdc&tab=assertions",
        ),
        ("health", "/?snapshot=scenario:bgp_session_mcdc&tab=health"),
    ] {
        let html = get_ok(&app, uri).await;
        validate_html5_structure_and_unique_ids(&html, &format!("tab={tab}"));
    }
}

#[tokio::test]
async fn ssr_reachability_studio_composer_and_url_deep_links() {
    let app = make_ui_app(false, true);
    let topo_html = get_ok(
        &app,
        "/?snapshot=scenario:bgp_session_mcdc&tab=topology&reach_mode=control_plane_session&reach_src=wan-edge-1&reach_dst=isp-pe-1",
    )
    .await;
    validate_html5_structure_and_unique_ids(&topo_html, "reach_studio_topology");
    assert_contains_all(
        &topo_html,
        &[
            "id=\"reachability-studio-host\"",
            "data-testid=\"reach-mode-trace\"",
            "data-testid=\"reach-mode-symbolic\"",
            "data-testid=\"reach-mode-control_plane_session\"",
            "data-testid=\"reach-mode-what_if\"",
            "value=\"wan-edge-1\"",
            "value=\"isp-pe-1\"",
            "HTTPS 443",
            "ICMPv6 PMTUD",
            "BGP TCP/179",
            "Voice DSCP EF",
            "Any IPv4+IPv6",
            "Bidirectional Return",
            "Bypass ACLs/Firewalls",
            "Alt+Click: sever node/link",
        ],
    );

    let wb_html = get_ok(
        &app,
        "/?snapshot=scenario:bgp_session_mcdc&tab=workbench&reach_mode=symbolic&reach_src=%40vrf%3ACDE",
    )
    .await;
    validate_html5_structure_and_unique_ids(&wb_html, "reach_studio_workbench");
    assert_contains_all(
        &wb_html,
        &["id=\"wb-reachability-studio-host\"", "value=\"@vrf:CDE\""],
    );
}

fn make_passing_sample_assertion(
    name: &str,
    category: &str,
    tags: &[&str],
    severity: &str,
    summary: &str,
) -> hier_config_ui::AssertionItem {
    hier_config_ui::AssertionItem {
        name: name.to_string(),
        category: category.to_string(),
        tags: tags.iter().map(|t| (*t).to_string()).collect(),
        passed: true,
        severity: severity.to_string(),
        summary: summary.to_string(),
        details: String::new(),
        expected: "ok".to_string(),
        actual: "ok".to_string(),
        diagnosis: None,
        rule: None,
    }
}

fn sample_failing_bgp_assertion() -> hier_config_ui::AssertionItem {
    use hier_config_ui::{
        AssertionBlame, AssertionFailureDiagnosis, AssertionItem, AssertionWitness,
        AssertionZeroRowStage,
    };

    AssertionItem {
        name: "bgp_multihop_copp_check".to_string(),
        category: "routing".to_string(),
        tags: vec![
            "enterprise".to_string(),
            "bgp_peering".to_string(),
            "copp_hardening".to_string(),
        ],
        passed: false,
        severity: "critical".to_string(),
        summary: "Multi-hop eBGP obstructed on Loopback0".to_string(),
        details: "0 ESTABLISHED sessions".to_string(),
        expected: ">= 1 ESTABLISHED row".to_string(),
        actual: "0 rows".to_string(),
        diagnosis: Some(AssertionFailureDiagnosis {
            failure_kind: "BLOCKED_BY_COPP_OR_LO0".to_string(),
            blame: Some(AssertionBlame {
                device: "wan-edge-1".to_string(),
                interface: Some("Loopback0".to_string()),
                vrf: Some("default".to_string()),
                rule_name: Some("PROTECT_RE".to_string()),
                rule_seq: Some("30".to_string()),
                line: Some(142),
            }),
            zero_row_stage: Some(AssertionZeroRowStage {
                stage: "adjacency_obstructed".to_string(),
                explanation: "2 BGP peers configured, 0 ESTABLISHED: blocked by PROTECT_RE seq 30"
                    .to_string(),
                obstructions: Vec::new(),
            }),
            witness: Some(AssertionWitness {
                src_node: Some("wan-edge-1".to_string()),
                src_ip: Some("10.255.0.1".to_string()),
                dst_ip: Some("10.255.0.2".to_string()),
                protocol: Some("tcp".to_string()),
                src_port: None,
                dst_port: Some(179),
                vrf: Some("default".to_string()),
                hops: Vec::new(),
            }),
            citations: vec![hier_config_ui::state::ConfigCitation {
                device: "wan-edge-1".to_string(),
                source_file: Some("configs/wan-edge-1.cfg".to_string()),
                line_start: 140,
                line_end: 142,
                stanza: "ip access-list extended PROTECT_RE\n 30 deny tcp any any eq bgp"
                    .to_string(),
            }],
        }),
        rule: None,
    }
}

fn sample_diagnosed_assertions() -> Vec<hier_config_ui::AssertionItem> {
    vec![
        sample_failing_bgp_assertion(),
        make_passing_sample_assertion(
            "sp_mpls_l3vpn_mtu",
            "fabric_overlay",
            &["service_provider", "mpls_sr_srv6", "mtu_pmtud"],
            "high",
            "3-label L3VPN clears 9216B core MPLS MTU",
        ),
        make_passing_sample_assertion(
            "campus_dc_https_reachability",
            "reachability",
            &["enterprise", "hyperscaler"],
            "high",
            "CORP host reaches DC workload TCP/443",
        ),
        make_passing_sample_assertion(
            "pci_cde_zero_trust_isolation",
            "security",
            &[
                "enterprise",
                "zero_trust",
                "firewall_acl_nat",
                "pci_cde_custom",
            ],
            "critical",
            "GUEST VRF completely isolated from PCI CDE",
        ),
        make_passing_sample_assertion(
            "clos_mlag_bfd_resiliency",
            "resiliency",
            &[
                "hyperscaler",
                "spof_blast_radius",
                "ha_mlag_fhrp",
                "bfd_recovery_slo",
            ],
            "high",
            "Zero SPOF bridges and sub-300ms BFD recovery SLO",
        ),
        make_passing_sample_assertion(
            "aws_azure_sdwan_transit",
            "cloud_wan",
            &["hyperscaler", "multi_cloud", "sdwan_wan"],
            "medium",
            "AWS Direct Connect & SD-WAN SLA compliant",
        ),
        make_passing_sample_assertion(
            "zero_undefined_references",
            "hygiene",
            &["config_epistemic"],
            "high",
            "No undefined structure references",
        ),
    ]
}

#[test]
fn ssr_assertion_failure_diagnosis_renders_blame_zero_row_and_replay_witness() {
    use hier_config_runtime::{DatasetKind, Principal};
    use hier_config_server::{LazySnapshotStatsDto, SnapshotSummary};
    use hier_config_ui::{StudioPageData, render_studio_html};

    let snap = SnapshotSummary {
        id: "scenario:behavioral/tri_domain_reference_network".to_string(),
        kind: DatasetKind::DeclarativeScenario,
        name: "tri_domain_reference_network".to_string(),
        description: None,
        devices: vec!["wan-edge-1".to_string()],
        host_count: 0,
        load_duration_ms: 5,
        preset_queries: Vec::new(),
        stats: LazySnapshotStatsDto {
            total_devices: 32,
            hydrated_devices: 32,
            tier0_queries: 0,
            tier1_queries: 0,
            tier2_queries: 0,
            tier3_queries: 0,
        },
        revision: 1,
    };
    let html = render_studio_html(StudioPageData {
        principal: Principal::local_default(false),
        read_only: false,
        diag_enabled: false,
        diag_count: 0,
        diag_log_path: None,
        query: StudioQuery {
            snapshot: Some(snap.id.clone()),
            tab: Some("assertions".to_string()),
            ..StudioQuery::default()
        },
        snapshots: vec![snap.clone()],
        catalog: Vec::new(),
        active_snapshot: Some(snap),
        device_model: None,
        translation: None,
        question_result: None,
        graph: None,
        trace_summary: None,
        stage_result: None,
        fleet_health: None,
        assertions: sample_diagnosed_assertions(),
        banner: None,
    });

    validate_html5_structure_and_unique_ids(&html, "diagnosed_assertions_tab");
    assert_contains_all(
        &html,
        &[
            "data-testid=\"assertion-diagnosis-card\"",
            "data-testid=\"assertion-failure-kind\"",
            "BLOCKED_BY_COPP_OR_LO0",
            "data-drill-kind=\"acl\"",
            "data-drill-name=\"PROTECT_RE\"",
            "data-drill-device=\"wan-edge-1\"",
            ":L142",
            "data-testid=\"zero-row-disambiguation\"",
            "adjacency_obstructed",
            "data-testid=\"replay-witness-canvas-btn\"",
            "data-replay-witness=",
            "Replay on Topology Canvas",
            // Two-Row Faceted Bar: Row 1 (7 canonical pillars + All + Failed Only + Search)
            "data-testid=\"assertions-faceted-bar\"",
            "data-testid=\"assertions-filter-row-1\"",
            "data-testid=\"assertions-search-input\"",
            "Filter assertions by name, device, tag...",
            "All (7)",
            "Failed Only (1)",
            "data-assert-filter=\"routing\">Routing (1)",
            "data-assert-filter=\"reachability\">Reachability (1)",
            "data-assert-filter=\"security\">Security (1)",
            "data-assert-filter=\"resiliency\">Resiliency (1)",
            "data-assert-filter=\"fabric_overlay\">Fabric &amp; Overlay (1)",
            "data-assert-filter=\"cloud_wan\">Cloud &amp; WAN (1)",
            "data-assert-filter=\"hygiene\">Hygiene (1)",
            // Row 2: Personas & Focus Tags with human-readable labels & live counts
            "data-testid=\"assertions-filter-row-2\"",
            "data-testid=\"assertions-persona-facets\"",
            "data-testid=\"assertions-domain-facets\"",
            "data-assert-tag=\"enterprise\">Enterprise (3)",
            "data-assert-tag=\"service_provider\">Service Provider (1)",
            "data-assert-tag=\"hyperscaler\">Hyperscaler (3)",
            "data-assert-tag=\"bgp_peering\">BGP &amp; Peering (1)",
            "data-assert-tag=\"zero_trust\">Zero-Trust (1)",
            "data-assert-tag=\"mpls_sr_srv6\">MPLS, SR-TE &amp; SRv6 (1)",
            "data-assert-tag=\"mtu_pmtud\">MTU &amp; PMTUD (1)",
            "data-assert-tag=\"bfd_recovery_slo\">BFD &amp; Recovery SLO (1)",
            "data-assert-tag=\"ha_mlag_fhrp\">HA, MLAG &amp; FHRP (1)",
            "data-assert-tag=\"spof_blast_radius\">SPOF &amp; Blast Radius (1)",
            // Title-Case fallback for custom user tags (never raw snake_case!)
            "data-assert-tag=\"pci_cde_custom\">PCI CDE Custom (1)",
            // Row-level pillar badges and tag chips
            "data-assert-tags=\"enterprise,bgp_peering,copp_hardening\"",
            "data-pillar=\"fabric_overlay\">Fabric &amp; Overlay</span>",
            "data-assert-tag-chip=\"mpls_sr_srv6\">MPLS, SR-TE &amp; SRv6</button>",
        ],
    );
}

#[tokio::test]
async fn ssr_tri_domain_assertions_tab_populates_all_seven_pillars_and_passes_html5() {
    let tri_path =
        workspace_root().join("testdata/scenarios/behavioral/tri_domain_reference_network.json");
    let tri_ds = load_scenario_file(&tri_path).expect("load tri_domain_reference_network");
    let snap_id = tri_ds.id.clone();
    let registry = SnapshotRegistry::new(None, None);
    registry.insert(tri_ds);
    let app = ui_app_for_registry(registry);

    let html = get_ok(&app, &format!("/?snapshot={snap_id}&tab=assertions")).await;
    validate_html5_structure_and_unique_ids(&html, "tri_domain_assertions_ssr");

    assert_contains_all(
        &html,
        &[
            "data-testid=\"assertions-faceted-bar\"",
            "Failed Only (0)",
            "data-assert-filter=\"routing\">Routing (",
            "data-assert-filter=\"reachability\">Reachability (",
            "data-assert-filter=\"security\">Security (",
            "data-assert-filter=\"resiliency\">Resiliency (",
            "data-assert-filter=\"fabric_overlay\">Fabric &amp; Overlay (",
            "data-assert-filter=\"cloud_wan\">Cloud &amp; WAN (",
            "data-assert-filter=\"hygiene\">Hygiene (",
            "data-assert-tag=\"enterprise\">Enterprise (",
            "data-assert-tag=\"service_provider\">Service Provider (",
            "data-assert-tag=\"hyperscaler\">Hyperscaler (",
            "data-assert-tag=\"zero_trust\">Zero-Trust (",
            "data-assert-tag=\"bgp_peering\">BGP &amp; Peering (",
            "data-assert-tag=\"mpls_sr_srv6\">MPLS, SR-TE &amp; SRv6 (",
            "data-assert-tag=\"evpn_vxlan\">EVPN &amp; VXLAN (",
            "ACL-BDD-005",
            "ACL-BDD-007",
            "data-testid=\"assertion-rule-box\"",
            "data-testid=\"assertion-witness-table\"",
            "data-open-workbench=",
            "COPP_DIST_V4",
        ],
    );
    for slug in [
        "routing",
        "reachability",
        "security",
        "resiliency",
        "fabric_overlay",
        "cloud_wan",
        "hygiene",
    ] {
        let zero_needle = format!("class=\"lens-pill is-zero\" data-assert-filter=\"{slug}\"");
        assert!(
            !html.contains(&zero_needle),
            "pillar '{slug}' must have non-zero count on tri_domain_reference_network"
        );
    }
}

fn render_custom_neutral_domain(neutral: serde_json::Value, domain: &str) -> String {
    use hier_config_runtime::{DatasetKind, Principal};
    use hier_config_server::{DeviceModelResponse, LazySnapshotStatsDto, SnapshotSummary};
    use hier_config_ui::{StudioPageData, render_studio_html};

    let snap = SnapshotSummary {
        id: "synthetic:nac_visibility".to_string(),
        kind: DatasetKind::DeclarativeScenario,
        name: "nac_visibility".to_string(),
        description: None,
        devices: vec!["access-sw-1".to_string()],
        host_count: 0,
        load_duration_ms: 1,
        preset_queries: Vec::new(),
        stats: LazySnapshotStatsDto {
            total_devices: 1,
            hydrated_devices: 1,
            tier0_queries: 0,
            tier1_queries: 0,
            tier2_queries: 0,
            tier3_queries: 0,
        },
        revision: 1,
    };
    let dm = DeviceModelResponse {
        snapshot_id: "synthetic:nac_visibility".to_string(),
        device: "access-sw-1".to_string(),
        epistemic_verdict: "proven".to_string(),
        neutral,
        vendor_ext: None,
        residual_lines: Vec::new(),
        source_cli_lines: vec!["hostname access-sw-1".to_string()],
        section_citations: std::collections::BTreeMap::new(),
        unknowns: serde_json::json!([]),
        structure_usage: hier_config_server::DeviceStructureUsage::default(),
        revision: 1,
    };
    let data = StudioPageData {
        principal: Principal::local_default(false),
        read_only: false,
        diag_enabled: false,
        diag_count: 0,
        diag_log_path: None,
        query: StudioQuery {
            snapshot: Some("synthetic:nac_visibility".to_string()),
            tab: Some("explorer".to_string()),
            device: Some("access-sw-1".to_string()),
            domain: Some(domain.to_string()),
            ..StudioQuery::default()
        },
        snapshots: vec![snap.clone()],
        catalog: Vec::new(),
        active_snapshot: Some(snap),
        device_model: Some(dm),
        translation: None,
        question_result: None,
        graph: None,
        trace_summary: None,
        stage_result: None,
        fleet_health: None,
        assertions: Vec::new(),
        banner: None,
    };
    render_studio_html(data)
}

#[test]
#[allow(clippy::too_many_lines)]
fn ssr_nac_visibility_interfaces_services_and_security_cross_links() {
    let neutral = serde_json::json!({
        "system": { "hostname": "access-sw-1", "device_role": "switch" },
        "interfaces": {
            "GigabitEthernet1/0/1": {
                "enabled": true,
                "description": "Corp Workstation Port",
                "l2": { "mode": "access", "access_vlan": 100 },
                "protocols": {
                    "nac_policy": {
                        "dot1x_enabled": true,
                        "mab_enabled": true,
                        "port_control": "auto",
                        "host_mode": "multi-auth",
                        "auth_priority": ["dot1x", "mab"],
                        "auth_order": ["dot1x", "mab"],
                        "auth_vlan": 100,
                        "unauth_vlan": 999,
                        "critical_auth_action": "CORP_EMP",
                        "server_alive_action": "reinitialize",
                        "reauth_period_secs": 3600,
                        "periodic_reauth": true,
                        "client_limit": 2
                    }
                }
            },
            "GigabitEthernet1/0/2": {
                "enabled": true,
                "description": "Plain Uplink",
                "l2": { "mode": "trunk", "native_vlan": 1 }
            }
        },
        "services": {
            "nac_global_enabled": true,
            "nac_user_roles": {
                "CORP_EMP": {
                    "name": "CORP_EMP",
                    "vlan_id": 100,
                    "policy": "ALLOW-CORP",
                    "reauth_period_secs": 3600,
                    "cached_reauth_period_secs": 1800
                }
            }
        }
    });

    // 1. Interfaces tab: NAC pills on interface row + Per-Interface NAC Policies card
    let ifaces_html = render_custom_neutral_domain(neutral.clone(), "interfaces");
    assert_contains_all(
        &ifaces_html,
        &[
            "data-testid=\"interfaces-table\"",
            "1 NAC",
            "GigabitEthernet1/0/1",
            ">802.1X</span>",
            ">MAB</span>",
            ">multi-auth</span>",
            "auth-vlan 100",
            "unauth-vlan 999",
            "data-drill-kind=\"nac_user_role\" data-drill-name=\"CORP_EMP\"",
            "data-testid=\"interfaces-nac-policies\"",
            "data-testid=\"interface-nac-policy\"",
            "3600s",
        ],
    );
    let host_start = ifaces_html
        .find("id=\"explorer-neutral-host\"")
        .expect("explorer-neutral-host present");
    let host_end = ifaces_html[host_start..]
        .find("<details")
        .map_or(ifaces_html.len(), |offset| host_start + offset);
    let rendered_host = &ifaces_html[host_start..host_end];
    assert!(
        !rendered_host.contains("{\"dot1x_enabled\"")
            && !rendered_host.contains("&quot;dot1x_enabled&quot;"),
        "must never leak raw JSON for nac_policy in rendered SSR domain host"
    );

    // 2. Services tab: global NAC card with user roles table + NAC-enabled interfaces list
    let services_html = render_custom_neutral_domain(neutral.clone(), "services");
    assert_contains_all(
        &services_html,
        &[
            "data-testid=\"services-nac\"",
            "NAC Global: Enabled",
            "1 NAC interface",
            "data-drill-kind=\"nac_user_role\" data-drill-name=\"CORP_EMP\"",
            "ALLOW-CORP",
            "data-testid=\"services-nac-interfaces\"",
            "GigabitEthernet1/0/1 (802.1X · MAB · multi-auth)",
        ],
    );

    // 3. Security tab: NAC posture cross-link banner even when neutral.security is absent
    let security_html = render_custom_neutral_domain(neutral, "security");
    assert_contains_all(
        &security_html,
        &[
            "data-testid=\"security-nac-banner\"",
            "NAC Global: Enabled",
            "1 role",
            "1 interface",
            "data-nav-domain=\"services\"",
            "data-nav-domain=\"interfaces\"",
            "data-drill-kind=\"nac_user_role\" data-drill-name=\"CORP_EMP\"",
            "data-drill-kind=\"interface\" data-drill-name=\"GigabitEthernet1/0/1\"",
        ],
    );
}
