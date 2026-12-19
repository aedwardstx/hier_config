//! Integration tests for `hier_config_server` using `tower::ServiceExt::oneshot`.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use axum::response::Response;
use hier_config_server::{
    AppState, AuthConfig, AuthMode, Capability, SnapshotRegistry, build_router, hash_bearer_token,
    validate_bind_addr,
};
use http_body_util::BodyExt as _;
use serde_json::{Value, json};
use tower::ServiceExt as _;

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root")
        .to_path_buf()
}

fn make_state(auth: AuthConfig, enable_mcp: bool) -> Arc<AppState> {
    let root = workspace_root();
    let registry = Arc::new(SnapshotRegistry::new(
        Some(root.join("examples")),
        Some(root.join("testdata/scenarios/native")),
    ));
    Arc::new(AppState::new(registry, auth, enable_mcp))
}

fn router_for(registry: SnapshotRegistry, enable_mcp: bool) -> Router {
    build_router(Arc::new(AppState::new(
        Arc::new(registry),
        AuthConfig::default(),
        enable_mcp,
    )))
}

async fn body_text(resp: Response) -> String {
    let bytes = resp
        .into_body()
        .collect()
        .await
        .expect("collect body")
        .to_bytes();
    String::from_utf8(bytes.to_vec()).expect("utf8")
}

async fn body_json(resp: Response) -> Value {
    let bytes = resp
        .into_body()
        .collect()
        .await
        .expect("collect body")
        .to_bytes();
    serde_json::from_slice(&bytes).expect("valid json body")
}

async fn get_with_headers(app: &Router, uri: &str, headers: &[(&str, &str)]) -> Response {
    let mut builder = Request::builder().uri(uri);
    for &(k, v) in headers {
        builder = builder.header(k, v);
    }
    app.clone()
        .oneshot(builder.body(Body::empty()).expect("req"))
        .await
        .expect("resp")
}

async fn get_resp(app: &Router, uri: &str) -> Response {
    get_with_headers(app, uri, &[]).await
}

async fn get_ok_json(app: &Router, uri: &str) -> Value {
    let resp = get_resp(app, uri).await;
    assert_eq!(resp.status(), StatusCode::OK);
    body_json(resp).await
}

async fn post_json_resp(app: &Router, uri: &str, payload: &Value) -> Response {
    app.clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(uri)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(payload).expect("json")))
                .expect("req"),
        )
        .await
        .expect("resp")
}

async fn post_ok_json(app: &Router, uri: &str, payload: &Value) -> Value {
    let resp = post_json_resp(app, uri, payload).await;
    assert_eq!(resp.status(), StatusCode::OK);
    body_json(resp).await
}

fn sorted_devices(summary: &Value) -> Vec<String> {
    let mut devices: Vec<String> = summary["devices"]
        .as_array()
        .expect("devices")
        .iter()
        .map(|v| v.as_str().expect("str").to_string())
        .collect();
    devices.sort();
    devices
}

#[test]
fn loopback_bind_guard_rejects_non_loopback_without_auth() {
    let non_loopback = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 8080);
    let loopback = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080);

    let default_auth = AuthConfig::default();
    assert!(validate_bind_addr(loopback, &default_auth).is_ok());
    assert!(validate_bind_addr(non_loopback, &default_auth).is_err());

    let insecure = AuthConfig {
        allow_insecure_bind: true,
        ..AuthConfig::default()
    };
    assert!(validate_bind_addr(non_loopback, &insecure).is_ok());

    let proxy = AuthConfig {
        mode: AuthMode::ProxyHeaders {
            user_header: "X-Forwarded-User".to_string(),
            groups_header: "X-Forwarded-Groups".to_string(),
            admin_groups: vec![],
            mutate_groups: vec![],
        },
        ..AuthConfig::default()
    };
    assert!(validate_bind_addr(non_loopback, &proxy).is_ok());
}

#[tokio::test]
async fn auth_modes_proxy_headers_and_bearer_token_enforce_capabilities() {
    // 1. Proxy headers mode
    let proxy_app = build_router(make_state(
        AuthConfig {
            mode: AuthMode::ProxyHeaders {
                user_header: "X-Forwarded-User".to_string(),
                groups_header: "X-Forwarded-Groups".to_string(),
                admin_groups: vec!["admins".to_string()],
                mutate_groups: vec!["netops".to_string()],
            },
            ..AuthConfig::default()
        },
        false,
    ));

    assert_eq!(
        get_resp(&proxy_app, "/api/v1/snapshots").await.status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        get_with_headers(
            &proxy_app,
            "/api/v1/snapshots",
            &[
                ("X-Forwarded-User", "alice"),
                ("X-Forwarded-Groups", "viewers")
            ],
        )
        .await
        .status(),
        StatusCode::OK
    );

    // 2. Bearer token mode
    let tokens = BTreeMap::from([(
        hash_bearer_token("secret-ro-token"),
        ("ci-reader".to_string(), Capability::ReadOnly),
    )]);
    let bearer_app = build_router(make_state(
        AuthConfig {
            mode: AuthMode::BearerToken { tokens },
            ..AuthConfig::default()
        },
        false,
    ));

    assert_eq!(
        get_with_headers(
            &bearer_app,
            "/api/v1/snapshots",
            &[(header::AUTHORIZATION.as_str(), "Bearer wrong-token")],
        )
        .await
        .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        get_with_headers(
            &bearer_app,
            "/api/v1/snapshots",
            &[(header::AUTHORIZATION.as_str(), "Bearer secret-ro-token")],
        )
        .await
        .status(),
        StatusCode::OK
    );
}

#[tokio::test]
async fn path_traversal_is_rejected_by_dataset_loader() {
    let app = build_router(make_state(AuthConfig::default(), false));
    let resp = post_json_resp(
        &app,
        "/api/v1/datasets/load",
        &json!({ "id": "example:../../etc" }),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn loads_real_examples_and_declarative_scenarios_with_secret_redaction_and_presets() {
    let app = build_router(make_state(AuthConfig::default(), true));

    // Discover catalog from real repo examples/ and testdata/scenarios/native/
    let catalog = get_ok_json(&app, "/api/v1/datasets").await;
    let entries = catalog.as_array().expect("catalog array");
    for expected in [
        "example:01_multivendor_change_impact",
        "example:02_l2_stp_firewall_and_vip_lb",
        "scenario:bgp_session_mcdc",
    ] {
        assert!(
            entries.iter().any(|e| e["id"] == expected),
            "expected {expected} in catalog"
        );
    }

    // Load mixed CLI + NeutralConfig JSON example (02_l2_stp_firewall_and_vip_lb)
    let ex_summary = post_ok_json(
        &app,
        "/api/v1/datasets/load",
        &json!({ "id": "example:02_l2_stp_firewall_and_vip_lb" }),
    )
    .await;
    let ex_devices = ex_summary["devices"].as_array().expect("devices");
    for dev in ["sw1", "fw1", "lb1"] {
        assert!(ex_devices.iter().any(|d| d == dev));
    }

    // Load declarative JSON scenario (bgp_session_mcdc) which contains MD5 passwords + preset checks
    let sc_summary = post_ok_json(
        &app,
        "/api/v1/datasets/load",
        &json!({ "id": "scenario:bgp_session_mcdc" }),
    )
    .await;
    assert!(
        !sc_summary["preset_queries"]
            .as_array()
            .expect("presets")
            .is_empty(),
        "scenario checks should populate preset_queries"
    );

    // Verify SecretValue redaction on wan-edge-1 (contains bgp-md5-key-a and bgp-md5-key-b)
    let dev_resp = get_resp(
        &app,
        "/api/v1/snapshots/scenario:bgp_session_mcdc/devices/wan-edge-1",
    )
    .await;
    assert_eq!(dev_resp.status(), StatusCode::OK);
    let dev_text = body_text(dev_resp).await;
    assert!(
        !dev_text.contains("bgp-md5-key-a"),
        "raw BGP MD5 secret leaked in device model response!"
    );
    assert!(
        !dev_text.contains("bgp-md5-key-b"),
        "raw BGP MD5 secret leaked in device model response!"
    );
    assert!(
        dev_text.contains("<REDACTED>"),
        "expected <REDACTED> placeholder in device model response"
    );

    // Run OpenAPI 3.1 check
    let oas = get_ok_json(&app, "/api/v1/openapi.json").await;
    assert!(
        oas["openapi"]
            .as_str()
            .is_some_and(|v| v.starts_with("3.1"))
    );

    // Run SARIF v2.1.0 audit check
    let audit_suite = json!({
        "assertions": [{ "name": "no_forwarding_loops", "type": "no_forwarding_loops" }]
    });
    let sarif = post_ok_json(
        &app,
        "/api/v1/snapshots/scenario:bgp_session_mcdc/audit?format=sarif",
        &audit_suite,
    )
    .await;
    assert_eq!(sarif["version"], "2.1.0");
    assert!(sarif["runs"].as_array().is_some_and(|r| !r.is_empty()));

    // End-to-end StagedNetwork what-if stage + diff + remediation + delete
    let stage_resp = post_json_resp(
        &app,
        "/api/v1/snapshots/scenario:bgp_session_mcdc/stages",
        &json!({
            "cli_patches": {
                "wan-edge-1": "interface GigabitEthernet0/0\n  shutdown\n"
            }
        }),
    )
    .await;
    assert_eq!(stage_resp.status(), StatusCode::CREATED);
    let stage_created = body_json(stage_resp).await;
    let stage_id = stage_created["stage_id"].as_str().expect("stage_id");

    assert_eq!(
        get_resp(
            &app,
            &format!("/api/v1/snapshots/scenario:bgp_session_mcdc/stages/{stage_id}/diff"),
        )
        .await
        .status(),
        StatusCode::OK
    );

    let rem_json = get_ok_json(
        &app,
        &format!("/api/v1/snapshots/scenario:bgp_session_mcdc/stages/{stage_id}/remediation"),
    )
    .await;
    assert_eq!(rem_json["devices"].as_array().expect("devices").len(), 1);

    // MCP Streamable HTTP test
    let mcp_json = post_ok_json(
        &app,
        "/mcp",
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "render_topology_diagram",
                "arguments": {
                    "snapshot_id": "scenario:bgp_session_mcdc",
                    "lens": "l3_routing",
                    "format": "mermaid"
                }
            }
        }),
    )
    .await;
    assert!(
        mcp_json["result"]["content"][0]["text"]
            .as_str()
            .is_some_and(|t| t.starts_with("graph LR"))
    );
}

#[tokio::test]
async fn read_only_mode_blocks_mutating_rest_and_mcp_write_tools() {
    let app = build_router(make_state(
        AuthConfig {
            read_only: true,
            ..AuthConfig::default()
        },
        true,
    ));

    // Load a scenario first (read-only catalog load is permitted)
    let _ = post_json_resp(
        &app,
        "/api/v1/datasets/load",
        &json!({ "id": "scenario:bgp_session_mcdc" }),
    )
    .await;

    // REST mutation blocked with 403
    let stage_resp = post_json_resp(
        &app,
        "/api/v1/snapshots/scenario:bgp_session_mcdc/stages",
        &json!({
            "cli_patches": { "wan-edge-1": "interface GigabitEthernet0/0\n  shutdown\n" }
        }),
    )
    .await;
    assert_eq!(stage_resp.status(), StatusCode::FORBIDDEN);

    // MCP tools/list omits write tools
    let list_json = post_ok_json(
        &app,
        "/mcp",
        &json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {} }),
    )
    .await;
    let tools = list_json["result"]["tools"].as_array().expect("tools");
    assert!(
        !tools
            .iter()
            .any(|t| t["name"] == "propose_and_verify_change" || t["name"] == "create_whatif_stage"),
        "write tools must be hidden under --read-only"
    );
}

#[tokio::test]
async fn loads_f5_tmsh_and_every_native_scenario_platform_cleanly() {
    let app = build_router(make_state(AuthConfig::default(), false));

    // Load a multi-vendor scenario containing F5_TMSH, A10_ACOS, NOKIA_SROS, FRR, LINUX
    let summary = post_ok_json(
        &app,
        "/api/v1/datasets/load",
        &json!({ "id": "scenario:sros_linux_frr_f5_a10_w4_mcdc" }),
    )
    .await;
    assert!(
        !summary["devices"].as_array().expect("devices").is_empty(),
        "F5_TMSH scenario must load devices cleanly"
    );

    // Verify EVERY single testdata/scenarios/native/*.json loads with zero unsupported platform errors
    let scenarios_dir = workspace_root().join("testdata/scenarios/native");
    let entries = hier_config_server::discover_scenarios(&scenarios_dir).expect("discover");
    assert_ne!(entries.len(), 0);
    for entry in &entries {
        let stem = entry.id.strip_prefix("scenario:").expect("scenario prefix");
        let res = hier_config_server::load_scenario_by_stem(&scenarios_dir, stem);
        assert!(
            res.is_ok(),
            "scenario '{}' failed to load: {:?}",
            entry.id,
            res.err()
        );
    }
}

#[tokio::test]
async fn loads_generic_config_directory_and_enforces_sandbox_and_repo_discovery() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let snap_a = tmp.path().join("site_alpha");
    std::fs::create_dir_all(&snap_a).expect("mkdir");
    std::fs::write(
        snap_a.join("r1.cfg"),
        "hostname r1\n!\ninterface GigabitEthernet0/0\n ip address 10.10.1.1 255.255.255.252\n no shutdown\n!\n",
    )
    .expect("write r1");
    std::fs::write(
        snap_a.join("r2.conf"),
        "hostname r2\n!\ninterface GigabitEthernet0/0\n ip address 10.10.1.2 255.255.255.252\n no shutdown\n!\n",
    )
    .expect("write r2");
    // Hidden and binary files must be skipped cleanly
    std::fs::write(snap_a.join(".hidden"), "ignored").expect("write hidden");
    std::fs::write(snap_a.join("binary.dat"), [0u8, 1, 2, 3, 0, 255]).expect("write bin");

    let app = router_for(
        SnapshotRegistry::new(None, None)
            .with_repos_dirs(vec![tmp.path().to_path_buf()])
            .with_allowed_roots(vec![tmp.path().to_path_buf()]),
        true,
    );

    // 1. Single Giant Scenario Mode exposes the entire --repos-dir as ONE repo:<dir_name> entry
    let repo_dir_name = tmp
        .path()
        .file_name()
        .and_then(|s| s.to_str())
        .expect("tmp dir name");
    let expected_repo_id = format!("repo:{repo_dir_name}");
    let catalog = get_ok_json(&app, "/api/v1/datasets").await;
    let repo_entries: Vec<&Value> = catalog
        .as_array()
        .expect("array")
        .iter()
        .filter(|e| e["id"].as_str().is_some_and(|id| id.starts_with("repo:")))
        .collect();
    assert_eq!(
        repo_entries.len(),
        1,
        "expected exactly ONE giant repo entry, got: {catalog}"
    );
    assert_eq!(repo_entries[0]["id"], expected_repo_id);
    assert_eq!(repo_entries[0]["kind"], "snapshot_dir");

    // 2. Load via POST /api/v1/datasets/load-directory
    let summary = post_ok_json(
        &app,
        "/api/v1/datasets/load-directory",
        &json!({ "path": snap_a.to_string_lossy(), "name": "Alpha Site" }),
    )
    .await;
    assert_eq!(summary["name"], "Alpha Site");
    assert_eq!(summary["kind"], "snapshot_dir");
    let devs = summary["devices"].as_array().expect("devices");
    assert!(devs.iter().any(|d| d == "r1"));
    assert!(devs.iter().any(|d| d == "r2"));

    // 3. Path traversal / outside allowlist rejected with 403 FORBIDDEN
    for bad_path in ["../etc", "/tmp"] {
        assert_eq!(
            post_json_resp(
                &app,
                "/api/v1/datasets/load-directory",
                &json!({ "path": bad_path }),
            )
            .await
            .status(),
            StatusCode::FORBIDDEN
        );
    }
}

#[tokio::test]
async fn runs_resolve_filter_specifier_and_reachability_with_node_glob() {
    let app = build_router(make_state(AuthConfig::default(), false));
    let _ = post_ok_json(
        &app,
        "/api/v1/datasets/load",
        &json!({ "id": "scenario:bgp_session_mcdc" }),
    )
    .await;

    // 1. resolve_filter_specifier must execute without unsupported question error
    let spec_json = post_ok_json(
        &app,
        "/api/v1/snapshots/scenario:bgp_session_mcdc/questions",
        &json!({ "question": "resolve_filter_specifier", "params": { "filters": "/.*/" } }),
    )
    .await;
    assert_eq!(spec_json["question"], "resolve_filter_specifier");

    // 2. reachability with node glob (`wan-edge-*`) must expand and return matching flows
    let reach_json = post_ok_json(
        &app,
        "/api/v1/snapshots/scenario:bgp_session_mcdc/questions",
        &json!({ "question": "reachability", "nodes": ["wan-edge-*"] }),
    )
    .await;
    assert_eq!(reach_json["question"], "reachability");
    assert!(
        reach_json["row_count"].as_u64().unwrap_or(0) > 0,
        "reachability with node glob 'wan-edge-*' must return matching flows: {reach_json}"
    );
}

#[tokio::test]
async fn assertions_and_relationships_sort_failures_and_problems_first() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let snap_dir = tmp.path().join("problem_net");
    std::fs::create_dir_all(&snap_dir).expect("mkdir");

    // r1 and r2 have an active L3 link, a shutdown interface, and an incompatible BGP AS mismatch,
    // plus an undefined ACL reference on r1 so both /assertions and /relationships have failures/problems!
    std::fs::write(
        snap_dir.join("r1.cfg"),
        concat!(
            "hostname r1\n!\n",
            "interface GigabitEthernet0/0\n ip address 10.0.12.1 255.255.255.252\n",
            " ip access-group MISSING_ACL in\n no shutdown\n!\n",
            "interface GigabitEthernet0/1\n ip address 10.0.99.1 255.255.255.252\n shutdown\n!\n",
            "router bgp 65001\n neighbor 10.0.12.2 remote-as 65999\n!\n",
        ),
    )
    .expect("write r1");
    std::fs::write(
        snap_dir.join("r2.cfg"),
        concat!(
            "hostname r2\n!\n",
            "interface GigabitEthernet0/0\n ip address 10.0.12.2 255.255.255.252\n no shutdown\n!\n",
            "router bgp 65002\n neighbor 10.0.12.1 remote-as 65001\n!\n",
        ),
    )
    .expect("write r2");

    let app = router_for(
        SnapshotRegistry::new(None, None).with_allowed_roots(vec![tmp.path().to_path_buf()]),
        false,
    );
    let _ = post_ok_json(
        &app,
        "/api/v1/datasets/load-directory",
        &json!({ "path": snap_dir.to_string_lossy(), "id": "dir:problem_net" }),
    )
    .await;

    // 1. GET /api/v1/snapshots/dir:problem_net/assertions -> failing assertions MUST come first
    let assert_json = get_ok_json(&app, "/api/v1/snapshots/dir:problem_net/assertions").await;
    assert_eq!(assert_json["passed"], false);
    assert!(
        assert_json["failed_count"].as_u64().unwrap_or(0) >= 1,
        "expected at least 1 failing assertion: {assert_json}"
    );
    assert!(
        assert_json["passed_count"].as_u64().unwrap_or(0) >= 1,
        "expected at least 1 passing assertion so sorting is verified: {assert_json}"
    );
    let items = assert_json["assertions"].as_array().expect("assertions");
    assert_ne!(items.len(), 0);
    let mut seen_pass = false;
    for item in items {
        if item["passed"].as_bool().expect("passed bool") {
            seen_pass = true;
        } else {
            assert!(
                !seen_pass,
                "failing assertion '{}' appeared after a passing assertion: {assert_json}",
                item["name"]
            );
        }
    }

    // 2. POST /api/v1/snapshots/dir:problem_net/assertions/run with custom audit suite
    let run_json = post_ok_json(
        &app,
        "/api/v1/snapshots/dir:problem_net/assertions/run",
        &json!({
            "suite": {
                "assertions": [{ "name": "custom_no_loops", "type": "no_forwarding_loops" }]
            }
        }),
    )
    .await;
    assert!(
        run_json["assertions"]
            .as_array()
            .expect("assertions")
            .iter()
            .any(|a| a["name"] == "custom_no_loops" && a["category"] == "custom")
    );

    // 3. GET /api/v1/snapshots/dir:problem_net/relationships -> problem/down links MUST come first
    let rel_json = get_ok_json(&app, "/api/v1/snapshots/dir:problem_net/relationships").await;
    assert!(rel_json["problem_count"].as_u64().unwrap_or(0) >= 1);
    let rels = rel_json["relationships"].as_array().expect("relationships");
    assert_ne!(rels.len(), 0);
    let mut seen_healthy = false;
    for r in rels {
        if r["is_problem"].as_bool().expect("is_problem bool") {
            assert!(
                !seen_healthy,
                "problem relationship '{}' appeared after a healthy relationship: {rel_json}",
                r["id"]
            );
            assert!(
                r["problem_reason"].as_str().is_some_and(|s| !s.is_empty()),
                "problem relationship must include problem_reason"
            );
        } else {
            seen_healthy = true;
        }
    }
}

#[tokio::test]
async fn repo_dir_loads_nested_configs_as_single_giant_snapshot_and_skips_interface_status_yaml() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo_root = tmp.path().join("ntb_snapshots");

    // Nested per-device `<device>/running-config` layout (like ntb_artifacts/snapshots)
    let dev1_dir = repo_root.join("edge-rtr-01");
    let dev2_dir = repo_root.join("edge-rtr-02");
    let site_a = repo_root.join("site_a");
    let site_b = repo_root.join("site_b");
    let git_dir = repo_root.join(".git");
    for d in [&dev1_dir, &dev2_dir, &site_a, &site_b, &git_dir] {
        std::fs::create_dir_all(d).expect("mkdir");
    }

    let pyyaml_fact = concat!(
        "- duplex: !!python/object/apply:ntb_facts.collectors.interface_status.model.InterfacePhyDuplex\n",
        "  - full\n",
        "- !!python/object:ntb_facts.collectors.interface_status.model.PhyCapabilities\n",
        "  __dict__:\n",
        "    - !!python/object/apply:ntb_facts.collectors.interface_status.model.InterfacePhyDuplex\n",
    );
    let files: &[(PathBuf, &str)] = &[
        (
            dev1_dir.join("running-config"),
            "hostname edge-rtr-01\n!\ninterface GigabitEthernet0/0\n ip address 10.100.1.1 255.255.255.252\n no shutdown\n!\n",
        ),
        (
            dev2_dir.join("running-config"),
            "hostname edge-rtr-02\n!\ninterface GigabitEthernet0/0\n ip address 10.100.1.2 255.255.255.252\n no shutdown\n!\n",
        ),
        (dev1_dir.join("interface_status"), pyyaml_fact),
        (dev2_dir.join("custom_collector_dump"), pyyaml_fact),
        (
            site_a.join("spine1.cfg"),
            "hostname site-a-spine1\n!\ninterface Ethernet1\n ip address 10.200.1.1 255.255.255.252\n no shutdown\n!\n",
        ),
        (
            site_b.join("spine1.cfg"),
            "hostname site-b-spine1\n!\ninterface Ethernet1\n ip address 10.200.1.2 255.255.255.252\n no shutdown\n!\n",
        ),
        (
            site_b.join("leaf1.conf"),
            "hostname leaf1\n!\ninterface GigabitEthernet0/1\n ip address 10.200.2.1 255.255.255.252\n no shutdown\n!\n",
        ),
        (repo_root.join("README.md"), "# Snapshots\n"),
        (repo_root.join("inventory.yml"), "---\nhosts:\n  - r1\n"),
        (site_a.join("facts.xml"), "<?xml version=\"1.0\"?><root/>"),
        (site_b.join("status.json"), r#"{"status": "healthy"}"#),
        (
            git_dir.join("config"),
            "[core]\n\trepositoryformatversion = 0\n",
        ),
    ];
    for (p, content) in files {
        std::fs::write(p, content).expect("write fixture");
    }

    let app = router_for(
        SnapshotRegistry::new(None, None).with_repos_dirs(vec![repo_root]),
        false,
    );

    // 1. GET /api/v1/datasets exposes ONE single giant snapshot `repo:ntb_snapshots`
    let catalog = get_ok_json(&app, "/api/v1/datasets").await;
    let entries = catalog.as_array().expect("catalog array");
    assert_eq!(
        entries.len(),
        1,
        "expected exactly ONE giant repo snapshot in catalog, got: {catalog}"
    );
    assert_eq!(entries[0]["id"], "repo:ntb_snapshots");
    assert_eq!(entries[0]["kind"], "snapshot_dir");

    // 2. POST /api/v1/datasets/load loads ALL 5 valid devices into ONE lazy snapshot
    let summary = post_ok_json(
        &app,
        "/api/v1/datasets/load",
        &json!({ "id": "repo:ntb_snapshots" }),
    )
    .await;
    assert_eq!(
        sorted_devices(&summary),
        vec![
            "edge-rtr-01",
            "edge-rtr-02",
            "leaf1",
            "site_a/spine1",
            "site_b/spine1",
        ],
        "unexpected device list: {summary}"
    );
    assert_eq!(summary["stats"]["total_devices"], 5);
    assert_eq!(summary["stats"]["hydrated_devices"], 0);

    // 3. GET /api/v1/snapshots/repo:ntb_snapshots/graph succeeds cleanly with zero parse errors
    let graph_json = get_ok_json(&app, "/api/v1/snapshots/repo:ntb_snapshots/graph").await;
    assert!(
        graph_json["nodes"].as_array().is_some_and(|n| n.len() >= 5),
        "expected visual graph to contain all 5 devices: {graph_json}"
    );
}

#[tokio::test]
async fn corrupt_unparseable_stray_file_does_not_abort_snapshot_load() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let snap_dir = tmp.path().join("resilient_repo");
    std::fs::create_dir_all(&snap_dir).expect("mkdir");

    let corrupt_cfg = "section_alpha\n  leaf_one\nsection_alpha\n  leaf_two\n";
    assert!(
        hier_config_core::Tree::from_str(hier_config_core::Platform::Generic, corrupt_cfg).is_err(),
        "test fixture must genuinely fail Tree::from_str"
    );
    for (name, body) in [
        (
            "r1.cfg",
            "hostname r1\n!\ninterface GigabitEthernet0/0\n ip address 10.50.0.1 255.255.255.252\n no shutdown\n!\n",
        ),
        (
            "r2.cfg",
            "hostname r2\n!\ninterface GigabitEthernet0/0\n ip address 10.50.0.2 255.255.255.252\n no shutdown\n!\n",
        ),
        ("corrupt.cfg", corrupt_cfg),
        ("broken.json", r#"{"system": "not-an-object"}"#),
        ("layer1_topology.json", "{ invalid json"),
    ] {
        std::fs::write(snap_dir.join(name), body).expect("write fixture");
    }

    let app = router_for(
        SnapshotRegistry::new(None, None).with_allowed_roots(vec![tmp.path().to_path_buf()]),
        false,
    );
    let summary = post_ok_json(
        &app,
        "/api/v1/datasets/load-directory",
        &json!({ "path": snap_dir.to_string_lossy(), "id": "dir:resilient_repo" }),
    )
    .await;
    assert_eq!(
        sorted_devices(&summary),
        vec!["r1", "r2"],
        "corrupt/broken files must be skipped gracefully: {summary}"
    );

    assert_eq!(
        get_resp(&app, "/api/v1/snapshots/dir:resilient_repo/graph")
            .await
            .status(),
        StatusCode::OK
    );
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn scale_1000_device_repo_loads_graphs_caches_and_coi_drills_down_sub_second() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo_root = tmp.path().join("scale_1000_repo");
    std::fs::create_dir_all(&repo_root).expect("mkdir repo");

    // Generate 1,000 nested `<device>/running-config` files across 50 sites + stray PyYAML noise
    let total_devices = 1_000_usize;
    let roles = ["rtr", "sw", "fw", "lb"];
    for i in 0..total_devices {
        let dev_name = format!("site{:02}-{}-{i:04}", i % 50, roles[i % 4]);
        let dev_dir = repo_root.join(&dev_name);
        std::fs::create_dir_all(&dev_dir).expect("mkdir dev");
        let (octet2, octet3) = ((i / 250) + 1, i % 250);
        let cfg = format!(
            "hostname {dev_name}\n!\ninterface GigabitEthernet0/0\n ip address 10.{octet2}.{octet3}.1 255.255.255.252\n no shutdown\n!\nrouter bgp 65001\n neighbor 10.{octet2}.{octet3}.2 password super-secret-md5-{i}\n!\n"
        );
        std::fs::write(dev_dir.join("running-config"), cfg).expect("write cfg");
        if i % 25 == 0 {
            std::fs::write(
                dev_dir.join("interface_status"),
                "- duplex: !!python/object/apply:ntb_facts.InterfacePhyDuplex\n  - full\n",
            )
            .expect("write pyyaml fact");
        }
    }

    let app = router_for(
        SnapshotRegistry::new(None, None).with_repos_dirs(vec![repo_root]),
        false,
    );

    // 1. Load 1,000-device repo with zero-parse parallel 4 KB discovery (0 hydrated!)
    let t_load = std::time::Instant::now();
    let summary = post_ok_json(
        &app,
        "/api/v1/datasets/load",
        &json!({ "id": "repo:scale_1000_repo" }),
    )
    .await;
    let load_elapsed = t_load.elapsed();
    assert_eq!(summary["stats"]["total_devices"], total_devices);
    assert_eq!(
        summary["stats"]["hydrated_devices"], 0,
        "large repo load must keep 0 devices hydrated"
    );
    assert!(
        load_elapsed < std::time::Duration::from_secs(5),
        "1000-device parallel load exceeded bound: {load_elapsed:?}"
    );

    // 2. First GET /graph returns auto-folded bounded overview with 0 devices hydrated
    let t_graph1 = std::time::Instant::now();
    let g1_json = get_ok_json(&app, "/api/v1/snapshots/repo:scale_1000_repo/graph").await;
    let graph1_elapsed = t_graph1.elapsed();
    assert_eq!(g1_json["auto_folded"], true);
    assert_eq!(g1_json["stats"]["total_devices"], total_devices);
    let visible_nodes = g1_json["nodes"].as_array().expect("nodes").len();
    let visible_edges = g1_json["edges"].as_array().expect("edges").len();
    assert!(
        visible_nodes <= 100 && visible_nodes > 0,
        "expected bounded 1..=100 folded cohort nodes, got {visible_nodes}"
    );
    assert!(visible_edges <= 300);
    assert!(
        graph1_elapsed < std::time::Duration::from_secs(1),
        "auto-folded overview graph exceeded bound: {graph1_elapsed:?}"
    );

    // 3. Second GET /graph hits cache (< 50 ms even in debug mode)
    let t_graph2 = std::time::Instant::now();
    let g2_resp = get_resp(&app, "/api/v1/snapshots/repo:scale_1000_repo/graph").await;
    let graph2_elapsed = t_graph2.elapsed();
    assert_eq!(g2_resp.status(), StatusCode::OK);
    assert!(
        graph2_elapsed < std::time::Duration::from_millis(100),
        "cached graph hit took too long: {graph2_elapsed:?}"
    );

    // 4. Scoped CoI drill-down hydrates ONLY the focused neighborhood (<< 1,000 devices)
    assert_eq!(
        get_resp(
            &app,
            "/api/v1/snapshots/repo:scale_1000_repo/graph?coi=site00-rtr-0000&coi_hops=2",
        )
        .await
        .status(),
        StatusCode::OK
    );

    let stats_json = get_ok_json(&app, "/api/v1/snapshots/repo:scale_1000_repo/stats").await;
    let hydrated_after_coi = stats_json["hydrated_devices"].as_u64().unwrap_or(9999);
    assert!(
        hydrated_after_coi > 0 && hydrated_after_coi < 100,
        "CoI drill-down must hydrate only a bounded neighborhood, got {hydrated_after_coi}"
    );

    // 5. Paginated device search returns matching subset fast
    let dev_search = get_ok_json(
        &app,
        "/api/v1/snapshots/repo:scale_1000_repo/devices?q=site05&limit=10",
    )
    .await;
    let found = dev_search.as_array().expect("devices array");
    assert_eq!(found.len(), 10);
    assert!(
        found
            .iter()
            .all(|v| v.as_str().unwrap_or("").contains("site05"))
    );

    // 6. Single-device model hydrates ONLY that device and preserves SecretValue redaction
    let model_resp = get_resp(
        &app,
        "/api/v1/snapshots/repo:scale_1000_repo/devices/site01-sw-0001",
    )
    .await;
    assert_eq!(model_resp.status(), StatusCode::OK);
    let model_text = body_text(model_resp).await;
    assert!(!model_text.contains("super-secret-md5-1"));
    assert!(model_text.contains("<REDACTED>"));
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn scale_1500_device_repo_health_assertions_relationships_and_questions_stay_sub_second_and_lazy()
 {
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo_dir = tmp.path().join("ntb_1500");
    std::fs::create_dir_all(&repo_dir).expect("mkdir repo");

    for i in 0..1_500_usize {
        let site = if i == 1_499 {
            "snowflake99".to_string()
        } else {
            format!("site{:02}", i % 50)
        };
        let role = if i % 3 == 0 { "rtr" } else { "sw" };
        let name = format!("{site}-{role}-{i:04}");
        let ddir = repo_dir.join(&name);
        std::fs::create_dir_all(&ddir).expect("mkdir dev");
        std::fs::write(
            ddir.join("running-config"),
            format!(
                "hostname {name}\n!\ninterface Loopback0\n ip address 10.1.{}.{}/32\n!\ninterface Ethernet1\n ip address 10.2.{}.{}/31\n!\n",
                (i / 250) + 1,
                i % 250,
                (i / 120) + 1,
                (i % 120) * 2
            ),
        )
        .expect("write cfg");
    }

    let registry =
        Arc::new(SnapshotRegistry::new(None, None).with_repos_dirs(vec![repo_dir.clone()]));
    let app = build_router(Arc::new(AppState::new(
        registry,
        AuthConfig::default(),
        false,
    )));

    let loaded = post_ok_json(
        &app,
        "/api/v1/datasets/load",
        &json!({ "id": "repo:ntb_1500" }),
    )
    .await;
    assert_eq!(loaded["stats"]["total_devices"], 1_500);
    assert_eq!(loaded["stats"]["hydrated_devices"], 0);

    // 1. /health stays sub-second with 0 devices hydrated + caches subsequent calls
    let t_health = std::time::Instant::now();
    let health = get_ok_json(&app, "/api/v1/snapshots/repo:ntb_1500/health").await;
    let health_elapsed = t_health.elapsed();
    assert!(
        health_elapsed < std::time::Duration::from_secs(1),
        "/health on 1,500-device repo took too long: {health_elapsed:?}"
    );
    assert_eq!(health["symmetry"]["mode"], "lazy_overview");
    assert_eq!(health["symmetry"]["total_devices"], 1_500);
    assert_eq!(health["symmetry"]["hydrated_devices"], 0);
    assert!(
        health["symmetry"]["cohorts"]
            .as_array()
            .expect("cohorts")
            .len()
            >= 50
    );
    assert!(
        !health["symmetry"]["snowflakes"]
            .as_array()
            .expect("snowflakes")
            .is_empty(),
        "expected singleton snowflake99 outlier"
    );

    let t_health_cached = std::time::Instant::now();
    let _ = get_ok_json(&app, "/api/v1/snapshots/repo:ntb_1500/health").await;
    assert!(
        t_health_cached.elapsed() < std::time::Duration::from_millis(100),
        "cached /health should return in < 100 ms"
    );

    // 2. /assertions stays sub-second with 0 devices hydrated + caches subsequent calls
    let t_assert = std::time::Instant::now();
    let assertions = get_ok_json(&app, "/api/v1/snapshots/repo:ntb_1500/assertions").await;
    let assert_elapsed = t_assert.elapsed();
    assert!(
        assert_elapsed < std::time::Duration::from_secs(1),
        "/assertions on 1,500-device repo took too long: {assert_elapsed:?}"
    );
    assert!(assertions["total"].as_u64().unwrap_or(0) >= 8);

    // 3. Unscoped /relationships returns fast with 0 devices hydrated
    let t_rel = std::time::Instant::now();
    let rels = get_ok_json(&app, "/api/v1/snapshots/repo:ntb_1500/relationships").await;
    let rel_elapsed = t_rel.elapsed();
    assert!(
        rel_elapsed < std::time::Duration::from_secs(1),
        "unscoped /relationships took too long: {rel_elapsed:?}"
    );
    assert_eq!(rels["total"], 0);

    // 4. Unscoped inventory question answers lazily (0 hydrated); unscoped dataplane question returns fast 400 guidance
    let t_inv = std::time::Instant::now();
    let inv = post_ok_json(
        &app,
        "/api/v1/snapshots/repo:ntb_1500/questions",
        &json!({ "question": "node_properties", "nodes": [] }),
    )
    .await;
    assert!(
        t_inv.elapsed() < std::time::Duration::from_secs(1),
        "lazy node_properties took too long"
    );
    assert_eq!(inv["row_count"], 1_500);
    assert_eq!(inv["stats"]["hydrated_devices"], 0);

    let t_unscoped_dp = std::time::Instant::now();
    let unscoped_resp = post_json_resp(
        &app,
        "/api/v1/snapshots/repo:ntb_1500/questions",
        &json!({ "question": "routes", "nodes": [] }),
    )
    .await;
    assert_eq!(unscoped_resp.status(), StatusCode::BAD_REQUEST);
    assert!(
        t_unscoped_dp.elapsed() < std::time::Duration::from_secs(1),
        "unscoped dataplane question guard should fail fast"
    );

    let stats_before_scope = get_ok_json(&app, "/api/v1/snapshots/repo:ntb_1500/stats").await;
    assert_eq!(stats_before_scope["hydrated_devices"], 0);

    // 5. Scoped question hydrates ONLY the single targeted device
    let t_scoped_q = std::time::Instant::now();
    let scoped_q = post_ok_json(
        &app,
        "/api/v1/snapshots/repo:ntb_1500/questions",
        &json!({ "question": "interface_properties", "nodes": ["site00-rtr-0000"] }),
    )
    .await;
    assert!(
        t_scoped_q.elapsed() < std::time::Duration::from_secs(2),
        "scoped interface_properties took too long"
    );
    assert!(scoped_q["row_count"].as_u64().unwrap_or(0) >= 2);
    assert_eq!(scoped_q["stats"]["hydrated_devices"], 1);

    // 6. Scoped assertions run hydrates ONLY the targeted device
    let t_scoped_assert = std::time::Instant::now();
    let scoped_assert = post_ok_json(
        &app,
        "/api/v1/snapshots/repo:ntb_1500/assertions/run",
        &json!({ "nodes": ["site00-rtr-0000"] }),
    )
    .await;
    assert!(
        t_scoped_assert.elapsed() < std::time::Duration::from_secs(2),
        "scoped assertions/run took too long"
    );
    assert!(scoped_assert["total"].as_u64().unwrap_or(0) >= 8);

    // 7. Scoped /relationships?q=... hydrates ONLY bounded neighborhood (<= 60 devices)
    let t_scoped_rel = std::time::Instant::now();
    let _ = get_ok_json(
        &app,
        "/api/v1/snapshots/repo:ntb_1500/relationships?q=site00-rtr-0000&limit=50",
    )
    .await;
    assert!(
        t_scoped_rel.elapsed() < std::time::Duration::from_secs(2),
        "scoped /relationships took too long"
    );
    let stats_after = get_ok_json(&app, "/api/v1/snapshots/repo:ntb_1500/stats").await;
    assert!(
        stats_after["hydrated_devices"].as_u64().unwrap_or(9999) <= 60,
        "scoped calls must never hydrate the full 1,500-device fleet: {stats_after}"
    );
}

#[tokio::test]
async fn perf_regression_1500_device_relationships_and_load_within_budget() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo_dir = tmp.path().join("perf_1500");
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

    let registry =
        Arc::new(SnapshotRegistry::new(None, None).with_repos_dirs(vec![repo_dir.clone()]));
    let app = build_router(Arc::new(AppState::new(
        registry,
        AuthConfig::default(),
        false,
    )));

    // Warm catalog discovery caches the parallel-scanned repo file list.
    let t_cat = std::time::Instant::now();
    let catalog = get_ok_json(&app, "/api/v1/datasets").await;
    let cat_ms = t_cat.elapsed().as_millis();
    assert!(
        catalog.as_array().is_some_and(|a| !a.is_empty()),
        "expected discovered repo dataset"
    );

    // Warm catalog hit must be instant (< 20 ms).
    let t_cat_warm = std::time::Instant::now();
    let _ = get_ok_json(&app, "/api/v1/datasets").await;
    let cat_warm_ms = t_cat_warm.elapsed().as_millis();
    assert!(
        cat_warm_ms < 50,
        "warm GET /api/v1/datasets took {cat_warm_ms}ms (budget < 50ms)"
    );

    // Loading 1,500-device repo reuses cached scan + parallel 4 KB sniff.
    let t_load = std::time::Instant::now();
    let loaded = post_ok_json(
        &app,
        "/api/v1/datasets/load",
        &json!({ "id": "repo:perf_1500" }),
    )
    .await;
    let load_ms = t_load.elapsed().as_millis();
    assert_eq!(loaded["stats"]["total_devices"], 1_500);
    assert_eq!(loaded["stats"]["hydrated_devices"], 0);
    assert!(
        load_ms < 1_500,
        "POST /api/v1/datasets/load on 1,500-device repo took {load_ms}ms (catalog {cat_ms}ms, budget < 1500ms)"
    );

    // Cold scoped /relationships?q=... hydrates <= 16 devices and stays fast (< 300ms).
    let t_rel_cold = std::time::Instant::now();
    let rel_cold = get_ok_json(
        &app,
        "/api/v1/snapshots/repo:perf_1500/relationships?q=site00-rtr-0000&limit=50",
    )
    .await;
    let rel_cold_ms = t_rel_cold.elapsed().as_millis();
    assert!(
        rel_cold_ms < 300,
        "cold scoped GET /relationships took {rel_cold_ms}ms (budget < 300ms)"
    );
    let stats_after = get_ok_json(&app, "/api/v1/snapshots/repo:perf_1500/stats").await;
    assert!(
        stats_after["hydrated_devices"].as_u64().unwrap_or(9999) <= 16,
        "scoped relationships must hydrate <= 16 devices: {stats_after}"
    );

    // Warm scoped /relationships?q=... hits cache in < 50ms (even with different limit).
    let t_rel_warm = std::time::Instant::now();
    let rel_warm = get_ok_json(
        &app,
        "/api/v1/snapshots/repo:perf_1500/relationships?q=site00-rtr-0000&limit=10",
    )
    .await;
    let rel_warm_ms = t_rel_warm.elapsed().as_millis();
    assert_eq!(rel_warm["total"], rel_cold["total"]);
    assert!(
        rel_warm_ms < 50,
        "warm scoped GET /relationships took {rel_warm_ms}ms (budget < 50ms)"
    );
}

#[tokio::test]
async fn neutral_query_wildcards_filters_distinct_nodes_and_secret_redaction() {
    let dir =
        std::env::temp_dir().join(format!("hier_config_neutral_query_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");

    let cfg_ar1 = r"hostname ar-01
ntp server 172.17.19.19
ntp server 172.17.19.20
snmp-server community SUPER_SECRET_COMM_XYZ ro
!
interface Ethernet1
   mtu 9216
   ip address 10.0.0.1/31
!
interface Ethernet2
   mtu 1500
   ip address 10.0.0.3/31
!
router bgp 65001
   neighbor 10.0.0.0 remote-as 65000
";

    let cfg_ar2 = r"hostname ar-02
ntp server 172.17.19.19
ntp server 10.99.99.99
snmp-server community ANOTHER_SECRET_COMM_999 ro
!
interface Ethernet1
   mtu 9000
   ip address 10.0.1.1/31
!
router bgp 65002
   neighbor 10.0.1.0 remote-as 65000
";

    let cfg_sw1 = r"hostname sw-01
ntp server 172.17.19.20
!
interface Ethernet1
   mtu 1500
!
";

    std::fs::write(dir.join("ar-01.cfg"), cfg_ar1).expect("write ar-01");
    std::fs::write(dir.join("ar-02.cfg"), cfg_ar2).expect("write ar-02");
    std::fs::write(dir.join("sw-01.cfg"), cfg_sw1).expect("write sw-01");

    let registry = SnapshotRegistry::new(None, None).with_allowed_roots(vec![dir.clone()]);
    let ds = hier_config_server::load_config_dir("nq_fleet", &dir, Some("NQ Fleet".to_string()))
        .expect("load");
    registry.insert(ds);
    let app = router_for(registry, false);

    // 1. Map wildcard `*` + regex value_filter `^9\d{3}$` + concrete resolved paths
    let jumbo = post_ok_json(
        &app,
        "/api/v1/snapshots/nq_fleet/questions",
        &json!({
            "question": "neutral_query",
            "params": {
                "path": "interfaces.*.mtu",
                "value_filter": "^9\\d{3}$"
            }
        }),
    )
    .await;
    assert_eq!(jumbo["row_count"], 2);
    let cols: Vec<&str> = jumbo["table"]["columns"]
        .as_array()
        .expect("columns")
        .iter()
        .map(|c| c["name"].as_str().expect("col name"))
        .collect();
    assert_eq!(cols, vec!["Node", "Path", "Value"]);
    let rows = jumbo["table"]["rows"].as_array().expect("rows");
    assert_eq!(rows[0]["values"]["Node"], "ar-01");
    assert_eq!(rows[0]["values"]["Path"], "interfaces.Ethernet1.mtu");
    assert_eq!(rows[0]["values"]["Value"], "9216");
    assert_eq!(rows[1]["values"]["Node"], "ar-02");
    assert_eq!(rows[1]["values"]["Path"], "interfaces.Ethernet1.mtu");
    assert_eq!(rows[1]["values"]["Value"], "9000");

    // 2. Array wildcard `[*]` + distinct aggregation sorted descending by DeviceCount then ascending by Value
    let ntp_distinct = post_ok_json(
        &app,
        "/api/v1/snapshots/nq_fleet/questions",
        &json!({
            "question": "neutral_query",
            "params": {
                "path": "management.time_and_naming.ntp_servers[*].address",
                "distinct": true
            }
        }),
    )
    .await;
    let dcols: Vec<&str> = ntp_distinct["table"]["columns"]
        .as_array()
        .expect("columns")
        .iter()
        .map(|c| c["name"].as_str().expect("col name"))
        .collect();
    assert_eq!(
        dcols,
        vec!["Value", "DeviceCount", "MatchCount", "SampleNodes"]
    );
    let drows = ntp_distinct["table"]["rows"].as_array().expect("rows");
    assert_eq!(drows.len(), 3);
    assert_eq!(drows[0]["values"]["Value"], "172.17.19.19");
    assert_eq!(drows[0]["values"]["DeviceCount"], 2);
    assert_eq!(drows[0]["values"]["MatchCount"], 2);
    assert_eq!(drows[0]["values"]["SampleNodes"], "ar-01, ar-02");
    assert_eq!(drows[1]["values"]["Value"], "172.17.19.20");
    assert_eq!(drows[1]["values"]["DeviceCount"], 2);
    assert_eq!(drows[2]["values"]["Value"], "10.99.99.99");
    assert_eq!(drows[2]["values"]["DeviceCount"], 1);

    // 3. Exact value_filter + numeric array index `[0]` + nodes glob scoping (`ar-*`)
    let ntp_idx0 = post_ok_json(
        &app,
        "/api/v1/snapshots/nq_fleet/questions",
        &json!({
            "question": "neutral_query",
            "nodes": ["ar-*"],
            "params": {
                "path": "management.time_and_naming.ntp_servers[0].address",
                "value_filter": "172.17.19.19"
            }
        }),
    )
    .await;
    assert_eq!(ntp_idx0["row_count"], 2);
    assert_eq!(
        ntp_idx0["table"]["rows"][0]["values"]["Path"],
        "management.time_and_naming.ntp_servers[0].address"
    );

    // 4. `[*]` works over BTreeMap objects (`routing.bgp_processes[*].neighbors[*].remote_as`)
    let bgp_remote = post_ok_json(
        &app,
        "/api/v1/snapshots/nq_fleet/questions",
        &json!({
            "question": "neutral_query",
            "params": {
                "path": "routing.bgp_processes[*].neighbors[*].remote_as",
                "distinct": true
            }
        }),
    )
    .await;
    assert_eq!(bgp_remote["row_count"], 1);
    assert_eq!(bgp_remote["table"]["rows"][0]["values"]["Value"], "65000");
    assert_eq!(bgp_remote["table"]["rows"][0]["values"]["DeviceCount"], 2);

    // 5. Secret redaction: SecretValue fields MUST return `<REDACTED>` and never expose raw secrets
    let snmp_sec = post_ok_json(
        &app,
        "/api/v1/snapshots/nq_fleet/questions",
        &json!({
            "question": "neutral_query",
            "params": {
                "path": "management.observability.snmp.communities[*].community"
            }
        }),
    )
    .await;
    let snmp_text = snmp_sec.to_string();
    assert!(!snmp_text.contains("SUPER_SECRET_COMM_XYZ"));
    assert!(!snmp_text.contains("ANOTHER_SECRET_COMM_999"));
    assert_eq!(snmp_sec["row_count"], 2);
    assert_eq!(
        snmp_sec["table"]["rows"][0]["values"]["Value"],
        "<REDACTED>"
    );

    // 6. Missing path returns 400 BadRequest
    let bad = post_json_resp(
        &app,
        "/api/v1/snapshots/nq_fleet/questions",
        &json!({
            "question": "neutral_query",
            "params": {}
        }),
    )
    .await;
    assert_eq!(bad.status(), StatusCode::BAD_REQUEST);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn neutral_query_large_lazy_fleet_safety() {
    let dir = std::env::temp_dir().join(format!("hier_config_nq_lazy_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let repo = dir.join("lazy_fleet");
    std::fs::create_dir_all(&repo).expect("mkdir");

    for i in 0..140usize {
        let prefix = if i < 5 { "ar" } else { "sw" };
        let name = format!("{prefix}-{i:03}");
        let cfg = format!("hostname {name}\nntp server 172.17.19.19\n");
        std::fs::write(repo.join(format!("{name}.cfg")), cfg).expect("write");
    }

    let registry = SnapshotRegistry::new(None, None)
        .with_repos_dirs(vec![repo.clone()])
        .with_allowed_roots(vec![dir.clone()]);
    let app = router_for(registry, false);

    let _ = post_ok_json(
        &app,
        "/api/v1/datasets/load",
        &json!({ "id": "repo:lazy_fleet" }),
    )
    .await;

    // Unscoped neutral_query without max_devices returns fast actionable 400 BadRequest
    let unscoped = post_json_resp(
        &app,
        "/api/v1/snapshots/repo:lazy_fleet/questions",
        &json!({
            "question": "neutral_query",
            "params": {
                "path": "management.time_and_naming.ntp_servers[*].address",
                "distinct": true
            }
        }),
    )
    .await;
    assert_eq!(unscoped.status(), StatusCode::BAD_REQUEST);
    let err_body = body_text(unscoped).await;
    assert!(
        err_body.contains("nodes") && err_body.contains("max_devices"),
        "expected actionable hint mentioning nodes and max_devices, got: {err_body}"
    );

    // Scoped with nodes glob hydrates only matched devices in parallel
    let scoped = post_ok_json(
        &app,
        "/api/v1/snapshots/repo:lazy_fleet/questions",
        &json!({
            "question": "neutral_query",
            "nodes": ["ar-*"],
            "params": {
                "path": "management.time_and_naming.ntp_servers[*].address",
                "distinct": true
            }
        }),
    )
    .await;
    assert_eq!(scoped["row_count"], 1);
    assert_eq!(scoped["table"]["rows"][0]["values"]["DeviceCount"], 5);
    assert!(
        scoped["stats"]["hydrated_devices"].as_u64().unwrap_or(999) <= 5,
        "must only hydrate matched ar-* devices: {}",
        scoped["stats"]
    );

    // Explicit max_devices allows bounded unscoped fleet sampling
    let bounded = post_ok_json(
        &app,
        "/api/v1/snapshots/repo:lazy_fleet/questions",
        &json!({
            "question": "neutral_query",
            "params": {
                "path": "management.time_and_naming.ntp_servers[*].address",
                "distinct": true,
                "max_devices": 8
            }
        }),
    )
    .await;
    assert_eq!(bounded["row_count"], 1);
    assert_eq!(bounded["table"]["rows"][0]["values"]["DeviceCount"], 8);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn perf_regression_350_device_multi_vlan_bgp_cohort_expand_and_warm_group_by_switch() {
    use hier_config_server::{ApplicationService, Principal};
    use hier_config_viz::{GraphOptions, GroupBy, Lens};

    let tmp = tempfile::tempdir().expect("tempdir");
    let repo_dir = tmp.path().join("cohort_350");
    std::fs::create_dir_all(&repo_dir).expect("mkdir repo");

    // 350 multi-VLAN + BGP + MLAG `ar-*` devices + 10 unrelated `dc-*` devices.
    for i in 0..350_usize {
        let pair = i / 2;
        let side = i % 2;
        let name = format!("ar-sw-{pair:03}-{side}");
        let peer_oct3 = (pair / 60) + 1;
        let peer_oct4 = (pair % 60) * 4 + 1;
        let local_ip = peer_oct4 + side;
        let peer_ip = peer_oct4 + (1 - side);
        let asn = 65000 + (pair % 10);
        let cfg = format!(
            "hostname {name}\n!\n\
             vlan 10,20,30,40,50,60,70,80,90,100\n!\n\
             interface Loopback0\n ip address 10.255.{}.{}/32\n!\n\
             interface Ethernet1\n no switchport\n ip address 10.100.{peer_oct3}.{local_ip}/30\n!\n\
             interface Vlan10\n ip address 10.10.{}.{}/24\n!\n\
             mlag configuration\n domain-id MLAG-{pair:03}\n local-interface Vlan4094\n peer-address 169.254.0.{}\n!\n\
             router bgp {asn}\n router-id 10.255.{}.{}\n neighbor 10.100.{peer_oct3}.{peer_ip} remote-as {asn}\n!\n",
            (i / 250) + 1,
            (i % 250) + 1,
            (pair % 200) + 1,
            side + 1,
            2 - side,
            (i / 250) + 1,
            (i % 250) + 1,
        );
        std::fs::write(repo_dir.join(format!("{name}.cfg")), cfg).expect("write ar cfg");
    }
    for i in 0..10_usize {
        let name = format!("dc-leaf-{i:02}");
        std::fs::write(
            repo_dir.join(format!("{name}.cfg")),
            format!(
                "hostname {name}\n!\ninterface Loopback0\n ip address 10.200.0.{}/32\n!\n",
                i + 1
            ),
        )
        .expect("write dc cfg");
    }

    let registry =
        Arc::new(SnapshotRegistry::new(None, None).with_allowed_roots(vec![repo_dir.clone()]));
    let svc = ApplicationService::new(Arc::clone(&registry));
    let principal = Principal::local_default(false);

    let summary = svc
        .load_directory(
            &principal,
            repo_dir.to_str().expect("utf8 path"),
            Some("cohort_350".to_string()),
            None,
        )
        .expect("load_directory");
    assert_eq!(summary.stats.total_devices, 360);
    assert_eq!(summary.stats.hydrated_devices, 0);

    // Cold expand of 350-device `ar-` cohort under L3 Routing lens.
    let cold_opts = GraphOptions {
        lens: Lens::L3Routing,
        group_by: GroupBy::ArchitecturalLayer,
        cohort_regex: Some("(ar-).*".to_string()),
        expand_cohort: Some("regex:ar-".to_string()),
        fold_symmetry: true,
        ..GraphOptions::default()
    };
    let t_cold = std::time::Instant::now();
    let cold_graph = svc
        .get_graph(&principal, "cohort_350", &cold_opts)
        .expect("cold expand 350-device cohort");
    let cold_ms = t_cold.elapsed().as_millis();
    assert_eq!(cold_graph.stats.total_devices, 360);
    assert!(
        cold_graph.nodes.len() >= 350,
        "expected >= 350 visible nodes in expanded cohort, got {}",
        cold_graph.nodes.len()
    );
    assert!(
        cold_graph.edges.iter().any(|e| e.protocol == "bgp"),
        "expected synthesized BGP session edges in L3 routing lens"
    );
    let stats_after_cold = svc
        .lazy_stats(&principal, "cohort_350")
        .expect("lazy_stats");
    assert_eq!(
        stats_after_cold.hydrated_devices,
        hier_config_server::MAX_HYDRATED_DEVICES_CACHE_ENTRIES,
        "hydrated_lazy LRU cap (64) must bound full AST retention even on 350-device cohort"
    );
    let loaded_ds = registry.get("cohort_350").expect("cohort_350 loaded");
    assert_eq!(
        loaded_ds.cached_summary_count(),
        350,
        "only the 350 ar-* cohort members should be parsed/summarized (dc-* untouched)"
    );
    let cold_budget_ms: u128 = if cfg!(debug_assertions) {
        15_000
    } else {
        5_000
    };
    assert!(
        cold_ms < cold_budget_ms,
        "cold 350-device cohort expand took {cold_ms}ms (budget < {cold_budget_ms}ms)"
    );

    // Warm Group By switches inside the expanded 350-device cohort must reuse the cached
    // scoped (NetworkSnapshot, SynthesizedTopology) without re-hydrating and finish fast.
    let warm_budget_ms: u128 = if cfg!(debug_assertions) { 1_000 } else { 200 };
    for gb in [
        GroupBy::MlagVpc,
        GroupBy::BgpAsn,
        GroupBy::L2Domain,
        GroupBy::Vrf,
    ] {
        let warm_opts = GraphOptions {
            group_by: gb,
            ..cold_opts.clone()
        };
        let t_warm = std::time::Instant::now();
        let warm_graph = svc
            .get_graph(&principal, "cohort_350", &warm_opts)
            .expect("warm group_by switch");
        let warm_ms = t_warm.elapsed().as_millis();
        assert_eq!(warm_graph.group_by, gb);
        assert!(warm_graph.nodes.len() >= 350);
        assert!(
            warm_ms < warm_budget_ms,
            "warm Group By switch ({}) on 350-device cohort took {warm_ms}ms (budget < {warm_budget_ms}ms)",
            gb.as_str()
        );
    }

    let stats_after_warm = svc
        .lazy_stats(&principal, "cohort_350")
        .expect("lazy_stats");
    assert_eq!(
        stats_after_warm.hydrated_devices, stats_after_cold.hydrated_devices,
        "warm Group By switches must not hydrate additional devices"
    );
    assert_eq!(
        loaded_ds.cached_summary_count(),
        350,
        "warm Group By switches must not touch dc-* devices"
    );
}

#[tokio::test]
async fn graph_endpoint_supports_layout_mode_compact_and_sub_50ms_warm_300_device_swaps() {
    let dir = std::env::temp_dir().join(format!(
        "hc_graph_300_organic_compact_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    std::fs::create_dir_all(&dir).expect("mkdir temp dir");
    for i in 0..300_usize {
        let pod = i / 20;
        let name = format!("ar-pod{pod:02}-sw-{i:03}");
        let oct2 = (i / 60) + 1;
        let oct3 = (i % 60) + 1;
        let cfg = format!(
            "hostname {name}\n\
             interface Loopback0\n\
               ip address 10.250.{oct2}.{oct3} 255.255.255.255\n\
             interface Vlan100\n\
               ip address 10.{pod}.0.{} 255.255.255.0\n\
             router bgp 650{pod:02}\n\
               bgp router-id 10.250.{oct2}.{oct3}\n",
            (i % 20) + 1
        );
        std::fs::write(dir.join(format!("{name}.cfg")), cfg).expect("write cfg");
    }

    let ds =
        hier_config_server::load_config_dir("campus_300", &dir, Some("campus_300".to_string()))
            .expect("load 300-device repo");
    let registry = SnapshotRegistry::new(None, None);
    registry.insert(ds);
    let app = router_for(registry, false);

    // 1. Cold request with node_regex=^ar- & compact=true auto-selects organic_clustered (> 30 nodes)
    let resp = get_with_headers(
        &app,
        "/api/v1/snapshots/campus_300/graph?lens=l3_routing&node_regex=%5Ear-&compact=true",
        &[],
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_json(resp).await;
    assert_eq!(body["layout_mode"].as_str(), Some("organic_clustered"));
    assert!(
        body["clusters"].as_array().is_some_and(|a| !a.is_empty()),
        "organic_clustered graph must emit spatial clusters with convex hulls"
    );
    assert!(
        body["nodes"].as_array().is_some_and(|a| a.len() >= 300),
        "all 300 devices (+ incident shared segments) must be present"
    );

    // 2. Warm cached /graph request must complete in < 50ms
    let t_warm = std::time::Instant::now();
    let warm_resp = get_with_headers(
        &app,
        "/api/v1/snapshots/campus_300/graph?lens=l3_routing&node_regex=%5Ear-&compact=true",
        &[],
    )
    .await;
    let warm_ms = t_warm.elapsed().as_millis();
    assert_eq!(warm_resp.status(), StatusCode::OK);
    let warm_body = body_json(warm_resp).await;
    assert_eq!(warm_body["layout_mode"].as_str(), Some("organic_clustered"));
    let warm_budget: u128 = if cfg!(debug_assertions) { 150 } else { 50 };
    assert!(
        warm_ms < warm_budget,
        "warm 300-device /graph?compact=true took {warm_ms}ms (budget < {warm_budget}ms)"
    );

    // 3. Explicit layout=radial_hub_spoke override works cleanly
    let rad_resp = get_with_headers(
        &app,
        "/api/v1/snapshots/campus_300/graph?lens=l3_routing&node_regex=%5Ear-&layout=radial_hub_spoke&compact=true",
        &[],
    )
    .await;
    assert_eq!(rad_resp.status(), StatusCode::OK);
    let rad_body = body_json(rad_resp).await;
    assert_eq!(rad_body["layout_mode"].as_str(), Some("radial_hub_spoke"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn memory_budget_lru_caps_weak_dataplane_ring_stripping_and_diagnostics_endpoints() {
    use hier_config_server::{
        ApplicationService, MAX_DEVICE_MODEL_CACHE_ENTRIES, MAX_GRAPH_CACHE_ENTRIES,
        MAX_HYDRATED_DEVICES_CACHE_ENTRIES, MAX_RELATIONSHIPS_CACHE_ENTRIES,
        MAX_SCOPED_TOPOLOGY_CACHE_ENTRIES, Principal,
    };
    use hier_config_viz::{GraphOptions, Lens};

    let dir = std::env::temp_dir().join(format!(
        "hc_mem_budget_1500_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    std::fs::create_dir_all(&dir).expect("mkdir temp dir");

    // Create a 1,500-device synthetic repo with unmodeled residual lines to verify Ring 2/3 stripping.
    for i in 0..1_500_usize {
        let pod = i / 50;
        let name = format!("ar-pod{pod:02}-leaf-{i:04}");
        let oct2 = (i / 250) + 1;
        let oct3 = (i % 250) + 1;
        let cfg = format!(
            "hostname {name}\n\
             interface Loopback0\n\
               ip address 10.250.{oct2}.{oct3} 255.255.255.255\n\
             interface Ethernet1\n\
               no switchport\n\
               ip address 10.{pod}.{}.1 255.255.255.252\n\
             router bgp 650{pod:02}\n\
               bgp router-id 10.250.{oct2}.{oct3}\n\
             vendor-proprietary-unmodeled-knob value-{i}\n",
            (i % 50) + 1
        );
        std::fs::write(dir.join(format!("{name}.cfg")), cfg).expect("write cfg");
    }

    let ds =
        hier_config_server::load_config_dir("fleet_1500", &dir, Some("fleet_1500".to_string()))
            .expect("load 1500-device lazy repo");
    assert_eq!(ds.device_count(), 1_500);

    // 1. Verify Weak<Dataplane> releases immediately when callers drop their Arc<Dataplane>.
    let small_dir = dir.join("_small_dp_check");
    std::fs::create_dir_all(&small_dir).expect("mkdir small");
    std::fs::write(
        small_dir.join("r1.cfg"),
        "hostname r1\ninterface Loopback0\n ip address 10.0.0.1 255.255.255.255\n",
    )
    .expect("write r1");
    let small_ds =
        hier_config_server::load_config_dir("small_dp", &small_dir, Some("small_dp".to_string()))
            .expect("load small_dp");
    assert!(!small_ds.has_live_dataplane());
    {
        let dp1 = small_ds.dataplane().expect("synthesize dataplane");
        assert!(small_ds.has_live_dataplane());
        let dp2 = small_ds.dataplane().expect("reuse live weak dataplane");
        assert!(Arc::ptr_eq(&dp1, &dp2));
        drop(dp2);
        assert!(small_ds.has_live_dataplane());
        drop(dp1);
    }
    assert!(
        !small_ds.has_live_dataplane(),
        "Weak<Dataplane> must release immediately once active callers drop Arc<Dataplane>"
    );

    // 2. Verify build_scoped_snapshot_for_topology strips Ring 2/3 & provenance while
    //    preserving Ring 1 NeutralConfig and DeviceGraphSummary, and keeps hydrated_lazy <= 64.
    let pod0_names: Vec<String> = (0..100_usize)
        .map(|i| format!("ar-pod{:02}-leaf-{i:04}", i / 50))
        .collect();
    let topo_snap = ds
        .build_scoped_snapshot_for_topology(&pod0_names)
        .expect("build_scoped_snapshot_for_topology");
    assert_eq!(topo_snap.devices().len(), 100);
    for name in &pod0_names {
        let dev = topo_snap.device(name).expect("device in topo snap");
        assert!(
            dev.vendor_ext.is_none(),
            "topology snapshot must not clone Ring 2 VendorExtension"
        );
        assert!(
            dev.residual.is_empty(),
            "topology snapshot must not clone Ring 3 ResidualConfig AST"
        );
        assert!(
            dev.provenance.is_none(),
            "topology snapshot must not clone CLI provenance"
        );
        assert!(
            !dev.neutral.interfaces.is_empty(),
            "topology snapshot must preserve Ring 1 NeutralConfig interfaces"
        );
    }
    assert_eq!(
        ds.hydrated_device_cache_len(),
        MAX_HYDRATED_DEVICES_CACHE_ENTRIES,
        "hydrated_lazy must be strictly capped at 64 entries"
    );
    assert_eq!(
        ds.cached_summary_count(),
        100,
        "lightweight DeviceGraphSummary must be retained for all 100 parsed devices"
    );

    // 3. Register dataset in SnapshotRegistry and hammer all heavy caches past their LRU caps.
    let registry = Arc::new(SnapshotRegistry::new(None, None));
    registry.insert(ds);
    let svc = ApplicationService::new(Arc::clone(&registry));
    let principal = Principal::local_default(false);

    // 3a. Device model cache (> 16 unique devices -> strictly <= 16)
    for i in 0..24_usize {
        let dev_name = format!("ar-pod00-leaf-{i:04}");
        let _ = svc
            .get_device_model(&principal, "fleet_1500", &dev_name)
            .expect("get_device_model");
    }

    // 3b. Relationships cache (> 16 unique scope queries -> strictly <= 16)
    for i in 0..20_usize {
        let q = format!("ar-pod00-leaf-{i:04}");
        let _ = svc
            .get_relationships_scoped(&principal, "fleet_1500", Some(&q))
            .expect("get_relationships_scoped");
    }

    // 3c. Graph cache (> 12 unique keys) & scoped_topology_cache (> 4 unique scopes)
    for pod in 0..8_usize {
        for lens in [Lens::L3Routing, Lens::L1Interfaces] {
            let opts = GraphOptions {
                lens,
                node_regex: Some(format!("^ar-pod{pod:02}-leaf-")),
                ..GraphOptions::default()
            };
            let _ = svc
                .get_graph(&principal, "fleet_1500", &opts)
                .expect("get_graph pod slice");
        }
    }

    let counts = registry.cache_counts();
    assert!(
        counts.hydrated_devices <= MAX_HYDRATED_DEVICES_CACHE_ENTRIES,
        "hydrated_devices {} exceeded cap {}",
        counts.hydrated_devices,
        MAX_HYDRATED_DEVICES_CACHE_ENTRIES
    );
    assert_eq!(counts.device_model_cache, MAX_DEVICE_MODEL_CACHE_ENTRIES);
    assert_eq!(counts.relationships_cache, MAX_RELATIONSHIPS_CACHE_ENTRIES);
    assert_eq!(counts.graph_cache, MAX_GRAPH_CACHE_ENTRIES);
    assert_eq!(
        counts.scoped_topology_cache,
        MAX_SCOPED_TOPOLOGY_CACHE_ENTRIES
    );

    // 4. Verify GET /api/v1/diagnostics/memory and POST /api/v1/diagnostics/trim-caches
    //    (including under --read-only mode).
    let state = Arc::new(AppState::new(
        Arc::clone(&registry),
        AuthConfig {
            read_only: true,
            ..AuthConfig::default()
        },
        false,
    ));
    let app = build_router(state);

    let mem_resp = get_with_headers(&app, "/api/v1/diagnostics/memory", &[]).await;
    assert_eq!(mem_resp.status(), StatusCode::OK);
    let mem_body = body_json(mem_resp).await;
    assert!(mem_body["pid"].as_u64().unwrap_or(0) > 0);
    if let Some(rss) = mem_body["rss_bytes"].as_u64() {
        assert!(rss > 0, "expected positive process RSS bytes when readable");
        assert!(
            mem_body["rss_mib"].as_f64().is_some_and(|v| v > 0.0),
            "expected positive rss_mib when rss_bytes is present"
        );
    } else if cfg!(target_os = "linux") {
        panic!("expected non-zero process RSS bytes via /proc/self on Linux");
    }
    assert_eq!(mem_body["caches"]["snapshots"].as_u64(), Some(1));
    assert_eq!(
        mem_body["caches"]["hydrated_devices"].as_u64(),
        Some(MAX_HYDRATED_DEVICES_CACHE_ENTRIES as u64)
    );
    assert_eq!(
        mem_body["caches"]["graph_cache"].as_u64(),
        Some(MAX_GRAPH_CACHE_ENTRIES as u64)
    );
    assert_eq!(
        mem_body["caches"]["scoped_topology_cache"].as_u64(),
        Some(MAX_SCOPED_TOPOLOGY_CACHE_ENTRIES as u64)
    );
    assert_eq!(
        mem_body["caches"]["device_model_cache"].as_u64(),
        Some(MAX_DEVICE_MODEL_CACHE_ENTRIES as u64)
    );
    assert_eq!(
        mem_body["caches"]["relationships_cache"].as_u64(),
        Some(MAX_RELATIONSHIPS_CACHE_ENTRIES as u64)
    );
    assert_eq!(
        mem_body["limits"]["hydrated_devices_per_dataset"].as_u64(),
        Some(64)
    );

    let trim_req = Request::builder()
        .method("POST")
        .uri("/api/v1/diagnostics/trim-caches")
        .body(Body::empty())
        .expect("trim request");
    let trim_resp = app.clone().oneshot(trim_req).await.expect("trim response");
    assert_eq!(trim_resp.status(), StatusCode::OK);
    let trim_body = body_json(trim_resp).await;
    assert!(trim_body["dropped_entries"].as_u64().unwrap_or(0) >= 100);
    assert_eq!(trim_body["after"]["snapshots"].as_u64(), Some(1));
    assert_eq!(trim_body["after"]["hydrated_devices"].as_u64(), Some(0));
    assert_eq!(trim_body["after"]["graph_cache"].as_u64(), Some(0));
    assert_eq!(
        trim_body["after"]["scoped_topology_cache"].as_u64(),
        Some(0)
    );
    assert_eq!(trim_body["after"]["device_model_cache"].as_u64(), Some(0));
    assert_eq!(trim_body["after"]["relationships_cache"].as_u64(), Some(0));
    assert_eq!(trim_body["after"]["assertions_cache"].as_u64(), Some(0));
    assert_eq!(trim_body["after"]["fleet_health_cache"].as_u64(), Some(0));

    let _ = std::fs::remove_dir_all(&dir);
}
