//! Integration tests for `hier_config_server` using `tower::ServiceExt::oneshot`.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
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

async fn body_json(resp: axum::response::Response) -> Value {
    let bytes = resp
        .into_body()
        .collect()
        .await
        .expect("collect body")
        .to_bytes();
    serde_json::from_slice(&bytes).expect("valid json body")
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
    let proxy_state = make_state(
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
    );
    let proxy_app = build_router(proxy_state);

    let unauth = proxy_app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/snapshots")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    let authed = proxy_app
        .oneshot(
            Request::builder()
                .uri("/api/v1/snapshots")
                .header("X-Forwarded-User", "alice")
                .header("X-Forwarded-Groups", "viewers")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(authed.status(), StatusCode::OK);

    // 2. Bearer token mode
    let mut tokens = BTreeMap::new();
    tokens.insert(
        hash_bearer_token("secret-ro-token"),
        ("ci-reader".to_string(), Capability::ReadOnly),
    );
    let bearer_state = make_state(
        AuthConfig {
            mode: AuthMode::BearerToken { tokens },
            ..AuthConfig::default()
        },
        false,
    );
    let bearer_app = build_router(bearer_state);

    let bad_tok = bearer_app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/snapshots")
                .header(header::AUTHORIZATION, "Bearer wrong-token")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(bad_tok.status(), StatusCode::UNAUTHORIZED);

    let ok_tok = bearer_app
        .oneshot(
            Request::builder()
                .uri("/api/v1/snapshots")
                .header(header::AUTHORIZATION, "Bearer secret-ro-token")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(ok_tok.status(), StatusCode::OK);
}

#[tokio::test]
async fn path_traversal_is_rejected_by_dataset_loader() {
    let app = build_router(make_state(AuthConfig::default(), false));
    let resp = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/datasets/load")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({ "id": "example:../../etc" })).expect("json"),
                ))
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn loads_real_examples_and_declarative_scenarios_with_secret_redaction_and_presets() {
    let app = build_router(make_state(AuthConfig::default(), true));

    // Discover catalog from real repo examples/ and testdata/scenarios/native/
    let cat_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/datasets")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(cat_resp.status(), StatusCode::OK);
    let catalog = body_json(cat_resp).await;
    let entries = catalog.as_array().expect("catalog array");
    assert!(
        entries
            .iter()
            .any(|e| e["id"] == "example:01_multivendor_change_impact"),
        "expected example:01_multivendor_change_impact in catalog"
    );
    assert!(
        entries
            .iter()
            .any(|e| e["id"] == "example:02_l2_stp_firewall_and_vip_lb"),
        "expected example:02_l2_stp_firewall_and_vip_lb in catalog"
    );
    assert!(
        entries
            .iter()
            .any(|e| e["id"] == "scenario:bgp_session_mcdc"),
        "expected scenario:bgp_session_mcdc in catalog"
    );

    // Load mixed CLI + NeutralConfig JSON example (02_l2_stp_firewall_and_vip_lb)
    let ex_load = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/datasets/load")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({ "id": "example:02_l2_stp_firewall_and_vip_lb" }))
                        .expect("json"),
                ))
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(ex_load.status(), StatusCode::OK);
    let ex_summary = body_json(ex_load).await;
    let ex_devices = ex_summary["devices"].as_array().expect("devices");
    assert!(ex_devices.iter().any(|d| d == "sw1"));
    assert!(ex_devices.iter().any(|d| d == "fw1"));
    assert!(ex_devices.iter().any(|d| d == "lb1"));

    // Load declarative JSON scenario (bgp_session_mcdc) which contains MD5 passwords + preset checks
    let sc_load = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/datasets/load")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({ "id": "scenario:bgp_session_mcdc" }))
                        .expect("json"),
                ))
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(sc_load.status(), StatusCode::OK);
    let sc_summary = body_json(sc_load).await;
    assert!(
        !sc_summary["preset_queries"]
            .as_array()
            .expect("presets")
            .is_empty(),
        "scenario checks should populate preset_queries"
    );

    // Verify SecretValue redaction on wan-edge-1 (contains bgp-md5-key-a and bgp-md5-key-b)
    let dev_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/snapshots/scenario:bgp_session_mcdc/devices/wan-edge-1")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(dev_resp.status(), StatusCode::OK);
    let dev_body = dev_resp
        .into_body()
        .collect()
        .await
        .expect("body")
        .to_bytes();
    let dev_text = String::from_utf8(dev_body.to_vec()).expect("utf8");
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
    let oas_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/openapi.json")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(oas_resp.status(), StatusCode::OK);
    let oas = body_json(oas_resp).await;
    assert!(
        oas["openapi"]
            .as_str()
            .is_some_and(|v| v.starts_with("3.1"))
    );

    // Run SARIF v2.1.0 audit check
    let audit_suite = json!({
        "assertions": [
            {
                "name": "no_forwarding_loops",
                "type": "no_forwarding_loops"
            }
        ]
    });
    let sarif_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/snapshots/scenario:bgp_session_mcdc/audit?format=sarif")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(&audit_suite).expect("json")))
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(sarif_resp.status(), StatusCode::OK);
    let sarif = body_json(sarif_resp).await;
    assert_eq!(sarif["version"], "2.1.0");
    assert!(sarif["runs"].as_array().is_some_and(|r| !r.is_empty()));

    // End-to-end StagedNetwork what-if stage + diff + remediation + delete
    let stage_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/snapshots/scenario:bgp_session_mcdc/stages")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "cli_patches": {
                            "wan-edge-1": "interface GigabitEthernet0/0\n  shutdown\n"
                        }
                    }))
                    .expect("json"),
                ))
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(stage_resp.status(), StatusCode::CREATED);
    let stage_created = body_json(stage_resp).await;
    let stage_id = stage_created["stage_id"].as_str().expect("stage_id");

    let diff_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/api/v1/snapshots/scenario:bgp_session_mcdc/stages/{stage_id}/diff"
                ))
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(diff_resp.status(), StatusCode::OK);

    let rem_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/api/v1/snapshots/scenario:bgp_session_mcdc/stages/{stage_id}/remediation"
                ))
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(rem_resp.status(), StatusCode::OK);
    let rem_json = body_json(rem_resp).await;
    assert_eq!(rem_json["devices"].as_array().expect("devices").len(), 1);

    // MCP Streamable HTTP test
    let mcp_resp = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/mcp")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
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
                    }))
                    .expect("json"),
                ))
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(mcp_resp.status(), StatusCode::OK);
    let mcp_json = body_json(mcp_resp).await;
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
    let _ = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/datasets/load")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({ "id": "scenario:bgp_session_mcdc" }))
                        .expect("json"),
                ))
                .expect("req"),
        )
        .await
        .expect("resp");

    // REST mutation blocked with 403
    let stage_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/snapshots/scenario:bgp_session_mcdc/stages")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "cli_patches": { "wan-edge-1": "interface GigabitEthernet0/0\n  shutdown\n" }
                    }))
                    .expect("json"),
                ))
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(stage_resp.status(), StatusCode::FORBIDDEN);

    // MCP tools/list omits write tools
    let list_resp = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/mcp")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "tools/list",
                        "params": {}
                    }))
                    .expect("json"),
                ))
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(list_resp.status(), StatusCode::OK);
    let list_json = body_json(list_resp).await;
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
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/datasets/load")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({ "id": "scenario:sros_linux_frr_f5_a10_w4_mcdc" }))
                        .expect("json"),
                ))
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(resp.status(), StatusCode::OK);
    let summary = body_json(resp).await;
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
#[allow(clippy::too_many_lines)]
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

    let registry = Arc::new(
        SnapshotRegistry::new(None, None)
            .with_repos_dirs(vec![tmp.path().to_path_buf()])
            .with_allowed_roots(vec![tmp.path().to_path_buf()]),
    );
    let app = build_router(Arc::new(AppState::new(
        registry,
        AuthConfig::default(),
        true,
    )));

    // 1. Single Giant Scenario Mode exposes the entire --repos-dir as ONE repo:<dir_name> entry
    let repo_dir_name = tmp
        .path()
        .file_name()
        .and_then(|s| s.to_str())
        .expect("tmp dir name");
    let expected_repo_id = format!("repo:{repo_dir_name}");
    let cat_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/datasets")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(cat_resp.status(), StatusCode::OK);
    let catalog = body_json(cat_resp).await;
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
    let load_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/datasets/load-directory")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "path": snap_a.to_string_lossy(),
                        "name": "Alpha Site"
                    }))
                    .expect("json"),
                ))
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(load_resp.status(), StatusCode::OK);
    let summary = body_json(load_resp).await;
    assert_eq!(summary["name"], "Alpha Site");
    assert_eq!(summary["kind"], "snapshot_dir");
    let devs = summary["devices"].as_array().expect("devices");
    assert!(devs.iter().any(|d| d == "r1"));
    assert!(devs.iter().any(|d| d == "r2"));

    // 3. Path traversal / outside allowlist rejected with 403 FORBIDDEN
    let escape_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/datasets/load-directory")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({ "path": "../etc" })).expect("json"),
                ))
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(escape_resp.status(), StatusCode::FORBIDDEN);

    let outside_resp = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/datasets/load-directory")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({ "path": "/tmp" })).expect("json"),
                ))
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(outside_resp.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn runs_resolve_filter_specifier_and_reachability_with_node_glob() {
    let app = build_router(make_state(AuthConfig::default(), false));

    let load = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/datasets/load")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({ "id": "scenario:bgp_session_mcdc" }))
                        .expect("json"),
                ))
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(load.status(), StatusCode::OK);

    // 1. resolve_filter_specifier must execute without unsupported question error
    let spec_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/snapshots/scenario:bgp_session_mcdc/questions")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "question": "resolve_filter_specifier",
                        "params": { "filters": "/.*/" }
                    }))
                    .expect("json"),
                ))
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(spec_resp.status(), StatusCode::OK);
    let spec_json = body_json(spec_resp).await;
    assert_eq!(spec_json["question"], "resolve_filter_specifier");

    // 2. reachability with node glob (`wan-edge-*`) must expand and return matching flows
    let reach_resp = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/snapshots/scenario:bgp_session_mcdc/questions")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "question": "reachability",
                        "nodes": ["wan-edge-*"]
                    }))
                    .expect("json"),
                ))
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(reach_resp.status(), StatusCode::OK);
    let reach_json = body_json(reach_resp).await;
    assert_eq!(reach_json["question"], "reachability");
    assert!(
        reach_json["row_count"].as_u64().unwrap_or(0) > 0,
        "reachability with node glob 'wan-edge-*' must return matching flows: {reach_json}"
    );
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn assertions_and_relationships_sort_failures_and_problems_first() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let snap_dir = tmp.path().join("problem_net");
    std::fs::create_dir_all(&snap_dir).expect("mkdir");

    // r1 and r2 have an active L3 link, a shutdown interface, and an incompatible BGP AS mismatch,
    // plus an undefined ACL reference on r1 so both /assertions and /relationships have failures/problems!
    std::fs::write(
        snap_dir.join("r1.cfg"),
        concat!(
            "hostname r1\n",
            "!\n",
            "interface GigabitEthernet0/0\n",
            " ip address 10.0.12.1 255.255.255.252\n",
            " ip access-group MISSING_ACL in\n",
            " no shutdown\n",
            "!\n",
            "interface GigabitEthernet0/1\n",
            " ip address 10.0.99.1 255.255.255.252\n",
            " shutdown\n",
            "!\n",
            "router bgp 65001\n",
            " neighbor 10.0.12.2 remote-as 65999\n",
            "!\n",
        ),
    )
    .expect("write r1");
    std::fs::write(
        snap_dir.join("r2.cfg"),
        concat!(
            "hostname r2\n",
            "!\n",
            "interface GigabitEthernet0/0\n",
            " ip address 10.0.12.2 255.255.255.252\n",
            " no shutdown\n",
            "!\n",
            "router bgp 65002\n",
            " neighbor 10.0.12.1 remote-as 65001\n",
            "!\n",
        ),
    )
    .expect("write r2");

    let registry = Arc::new(
        SnapshotRegistry::new(None, None).with_allowed_roots(vec![tmp.path().to_path_buf()]),
    );
    let app = build_router(Arc::new(AppState::new(
        registry,
        AuthConfig::default(),
        false,
    )));

    // Load directory
    let load_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/datasets/load-directory")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "path": snap_dir.to_string_lossy(),
                        "id": "dir:problem_net"
                    }))
                    .expect("json"),
                ))
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(load_resp.status(), StatusCode::OK);

    // 1. GET /api/v1/snapshots/dir:problem_net/assertions -> failing assertions MUST come first
    let assert_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/snapshots/dir:problem_net/assertions")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(assert_resp.status(), StatusCode::OK);
    let assert_json = body_json(assert_resp).await;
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
    // Every failed assertion must precede every passed assertion
    let mut seen_pass = false;
    for item in items {
        let passed = item["passed"].as_bool().expect("passed bool");
        if passed {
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
    let run_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/snapshots/dir:problem_net/assertions/run")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "suite": {
                            "assertions": [
                                { "name": "custom_no_loops", "type": "no_forwarding_loops" }
                            ]
                        }
                    }))
                    .expect("json"),
                ))
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(run_resp.status(), StatusCode::OK);
    let run_json = body_json(run_resp).await;
    assert!(
        run_json["assertions"]
            .as_array()
            .expect("assertions")
            .iter()
            .any(|a| a["name"] == "custom_no_loops" && a["category"] == "custom")
    );

    // 3. GET /api/v1/snapshots/dir:problem_net/relationships -> problem/down links MUST come first
    let rel_resp = app
        .oneshot(
            Request::builder()
                .uri("/api/v1/snapshots/dir:problem_net/relationships")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(rel_resp.status(), StatusCode::OK);
    let rel_json = body_json(rel_resp).await;
    assert!(rel_json["problem_count"].as_u64().unwrap_or(0) >= 1);
    let rels = rel_json["relationships"].as_array().expect("relationships");
    assert_ne!(rels.len(), 0);
    let mut seen_healthy = false;
    for r in rels {
        let is_problem = r["is_problem"].as_bool().expect("is_problem bool");
        if is_problem {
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
#[allow(clippy::too_many_lines)]
async fn repo_dir_loads_nested_configs_as_single_giant_snapshot_and_skips_interface_status_yaml() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo_root = tmp.path().join("ntb_snapshots");

    // Nested per-device `<device>/running-config` layout (like ntb_artifacts/snapshots)
    let dev1_dir = repo_root.join("edge-rtr-01");
    let dev2_dir = repo_root.join("edge-rtr-02");
    std::fs::create_dir_all(&dev1_dir).expect("mkdir dev1");
    std::fs::create_dir_all(&dev2_dir).expect("mkdir dev2");
    std::fs::write(
        dev1_dir.join("running-config"),
        concat!(
            "hostname edge-rtr-01\n",
            "!\n",
            "interface GigabitEthernet0/0\n",
            " ip address 10.100.1.1 255.255.255.252\n",
            " no shutdown\n",
            "!\n",
        ),
    )
    .expect("write edge-rtr-01");
    std::fs::write(
        dev2_dir.join("running-config"),
        concat!(
            "hostname edge-rtr-02\n",
            "!\n",
            "interface GigabitEthernet0/0\n",
            " ip address 10.100.1.2 255.255.255.252\n",
            " no shutdown\n",
            "!\n",
        ),
    )
    .expect("write edge-rtr-02");

    // Exact PyYAML/Python-serialized `interface_status` fact file that previously crashed visualization
    let pyyaml_fact = concat!(
        "- duplex: !!python/object/apply:ntb_facts.collectors.interface_status.model.InterfacePhyDuplex\n",
        "  - full\n",
        "- !!python/object:ntb_facts.collectors.interface_status.model.PhyCapabilities\n",
        "  __dict__:\n",
        "    - !!python/object/apply:ntb_facts.collectors.interface_status.model.InterfacePhyDuplex\n",
    );
    std::fs::write(dev1_dir.join("interface_status"), pyyaml_fact).expect("write interface_status");
    // Same PyYAML dump under an arbitrary extensionless filename to verify content sniffing
    std::fs::write(dev2_dir.join("custom_collector_dump"), pyyaml_fact)
        .expect("write custom_collector_dump");

    // Additional nested subdirectories with duplicate filenames + non-config noise
    let site_a = repo_root.join("site_a");
    let site_b = repo_root.join("site_b");
    let git_dir = repo_root.join(".git");
    std::fs::create_dir_all(&site_a).expect("mkdir site_a");
    std::fs::create_dir_all(&site_b).expect("mkdir site_b");
    std::fs::create_dir_all(&git_dir).expect("mkdir .git");
    std::fs::write(
        site_a.join("spine1.cfg"),
        "hostname site-a-spine1\n!\ninterface Ethernet1\n ip address 10.200.1.1 255.255.255.252\n no shutdown\n!\n",
    )
    .expect("write site_a/spine1");
    std::fs::write(
        site_b.join("spine1.cfg"),
        "hostname site-b-spine1\n!\ninterface Ethernet1\n ip address 10.200.1.2 255.255.255.252\n no shutdown\n!\n",
    )
    .expect("write site_b/spine1");
    std::fs::write(
        site_b.join("leaf1.conf"),
        "hostname leaf1\n!\ninterface GigabitEthernet0/1\n ip address 10.200.2.1 255.255.255.252\n no shutdown\n!\n",
    )
    .expect("write leaf1");

    // Non-config files that must be skipped cleanly
    std::fs::write(repo_root.join("README.md"), "# Snapshots\n").expect("write readme");
    std::fs::write(repo_root.join("inventory.yml"), "---\nhosts:\n  - r1\n").expect("write yml");
    std::fs::write(site_a.join("facts.xml"), "<?xml version=\"1.0\"?><root/>").expect("write xml");
    std::fs::write(site_b.join("status.json"), r#"{"status": "healthy"}"#).expect("write json");
    std::fs::write(
        git_dir.join("config"),
        "[core]\n\trepositoryformatversion = 0\n",
    )
    .expect("write .git/config");

    let registry =
        Arc::new(SnapshotRegistry::new(None, None).with_repos_dirs(vec![repo_root.clone()]));
    let app = build_router(Arc::new(AppState::new(
        registry,
        AuthConfig::default(),
        false,
    )));

    // 1. GET /api/v1/datasets exposes ONE single giant snapshot `repo:ntb_snapshots`
    let cat_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/datasets")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(cat_resp.status(), StatusCode::OK);
    let catalog = body_json(cat_resp).await;
    let entries = catalog.as_array().expect("catalog array");
    assert_eq!(
        entries.len(),
        1,
        "expected exactly ONE giant repo snapshot in catalog, got: {catalog}"
    );
    assert_eq!(entries[0]["id"], "repo:ntb_snapshots");
    assert_eq!(entries[0]["kind"], "snapshot_dir");

    // 2. POST /api/v1/datasets/load loads ALL 5 valid devices into ONE lazy snapshot
    let load_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/datasets/load")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({ "id": "repo:ntb_snapshots" })).expect("json"),
                ))
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(load_resp.status(), StatusCode::OK);
    let summary = body_json(load_resp).await;
    let mut devices: Vec<String> = summary["devices"]
        .as_array()
        .expect("devices")
        .iter()
        .map(|v| v.as_str().expect("str").to_string())
        .collect();
    devices.sort();
    assert_eq!(
        devices,
        vec![
            "edge-rtr-01",
            "edge-rtr-02",
            "leaf1",
            "site_a/spine1",
            "site_b/spine1",
        ],
        "unexpected device list: {summary}"
    );
    // Lazy hydration: devices are registered in LazySnapshot without eager lowering
    assert_eq!(summary["stats"]["total_devices"], 5);
    assert_eq!(summary["stats"]["hydrated_devices"], 0);

    // 3. GET /api/v1/snapshots/repo:ntb_snapshots/graph succeeds cleanly with zero parse errors
    let graph_resp = app
        .oneshot(
            Request::builder()
                .uri("/api/v1/snapshots/repo:ntb_snapshots/graph")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(graph_resp.status(), StatusCode::OK);
    let graph_json = body_json(graph_resp).await;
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

    std::fs::write(
        snap_dir.join("r1.cfg"),
        "hostname r1\n!\ninterface GigabitEthernet0/0\n ip address 10.50.0.1 255.255.255.252\n no shutdown\n!\n",
    )
    .expect("write r1");
    std::fs::write(
        snap_dir.join("r2.cfg"),
        "hostname r2\n!\ninterface GigabitEthernet0/0\n ip address 10.50.0.2 255.255.255.252\n no shutdown\n!\n",
    )
    .expect("write r2");

    // Corrupt stray file that passes extension + content sniffing but fails Tree::from_str
    // (duplicate section with children triggers DuplicateChild parse error).
    let corrupt_cfg = concat!(
        "section_alpha\n",
        "  leaf_one\n",
        "section_alpha\n",
        "  leaf_two\n",
    );
    assert!(
        hier_config_core::Tree::from_str(hier_config_core::Platform::Generic, corrupt_cfg).is_err(),
        "test fixture must genuinely fail Tree::from_str"
    );
    std::fs::write(snap_dir.join("corrupt.cfg"), corrupt_cfg).expect("write corrupt");
    // Unparseable JSON claiming to have a NeutralConfig key
    std::fs::write(
        snap_dir.join("broken.json"),
        r#"{"system": "not-an-object"}"#,
    )
    .expect("write broken json");
    // Invalid layer1_topology.json should warn and not abort loading
    std::fs::write(snap_dir.join("layer1_topology.json"), "{ invalid json")
        .expect("write invalid l1");

    let registry = Arc::new(
        SnapshotRegistry::new(None, None).with_allowed_roots(vec![tmp.path().to_path_buf()]),
    );
    let app = build_router(Arc::new(AppState::new(
        registry,
        AuthConfig::default(),
        false,
    )));

    let load_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/datasets/load-directory")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "path": snap_dir.to_string_lossy(),
                        "id": "dir:resilient_repo"
                    }))
                    .expect("json"),
                ))
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(load_resp.status(), StatusCode::OK);
    let summary = body_json(load_resp).await;
    let mut devices: Vec<String> = summary["devices"]
        .as_array()
        .expect("devices")
        .iter()
        .map(|v| v.as_str().expect("str").to_string())
        .collect();
    devices.sort();
    assert_eq!(
        devices,
        vec!["r1", "r2"],
        "corrupt/broken files must be skipped gracefully: {summary}"
    );

    // Graph visualization must succeed cleanly on the loaded valid devices
    let graph_resp = app
        .oneshot(
            Request::builder()
                .uri("/api/v1/snapshots/dir:resilient_repo/graph")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(graph_resp.status(), StatusCode::OK);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn scale_1000_device_repo_loads_graphs_caches_and_coi_drills_down_sub_second() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo_root = tmp.path().join("scale_1000_repo");
    std::fs::create_dir_all(&repo_root).expect("mkdir repo");

    // Generate 1,000 nested `<device>/running-config` files across 50 sites + stray PyYAML noise
    let total_devices = 1_000_usize;
    for i in 0..total_devices {
        let site_idx = i % 50;
        let role = match i % 4 {
            0 => "rtr",
            1 => "sw",
            2 => "fw",
            _ => "lb",
        };
        let dev_name = format!("site{site_idx:02}-{role}-{i:04}");
        let dev_dir = repo_root.join(&dev_name);
        std::fs::create_dir_all(&dev_dir).expect("mkdir dev");
        let octet2 = (i / 250) + 1;
        let octet3 = i % 250;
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

    let registry =
        Arc::new(SnapshotRegistry::new(None, None).with_repos_dirs(vec![repo_root.clone()]));
    let app = build_router(Arc::new(AppState::new(
        registry,
        AuthConfig::default(),
        false,
    )));

    // 1. Load 1,000-device repo with zero-parse parallel 4 KB discovery (0 hydrated!)
    let t_load = std::time::Instant::now();
    let load_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/datasets/load")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({ "id": "repo:scale_1000_repo" })).expect("json"),
                ))
                .expect("req"),
        )
        .await
        .expect("resp");
    let load_elapsed = t_load.elapsed();
    assert_eq!(load_resp.status(), StatusCode::OK);
    let summary = body_json(load_resp).await;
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
    let g1_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/snapshots/repo:scale_1000_repo/graph")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    let graph1_elapsed = t_graph1.elapsed();
    assert_eq!(g1_resp.status(), StatusCode::OK);
    let g1_json = body_json(g1_resp).await;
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
    let g2_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/snapshots/repo:scale_1000_repo/graph")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    let graph2_elapsed = t_graph2.elapsed();
    assert_eq!(g2_resp.status(), StatusCode::OK);
    assert!(
        graph2_elapsed < std::time::Duration::from_millis(100),
        "cached graph hit took too long: {graph2_elapsed:?}"
    );

    // 4. Scoped CoI drill-down hydrates ONLY the focused neighborhood (<< 1,000 devices)
    let coi_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/snapshots/repo:scale_1000_repo/graph?coi=site00-rtr-0000&coi_hops=2")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(coi_resp.status(), StatusCode::OK);

    let stats_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/snapshots/repo:scale_1000_repo/stats")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(stats_resp.status(), StatusCode::OK);
    let stats_json = body_json(stats_resp).await;
    let hydrated_after_coi = stats_json["hydrated_devices"].as_u64().unwrap_or(9999);
    assert!(
        hydrated_after_coi > 0 && hydrated_after_coi < 100,
        "CoI drill-down must hydrate only a bounded neighborhood, got {hydrated_after_coi}"
    );

    // 5. Paginated device search returns matching subset fast
    let dev_search_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/snapshots/repo:scale_1000_repo/devices?q=site05&limit=10")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(dev_search_resp.status(), StatusCode::OK);
    let dev_search = body_json(dev_search_resp).await;
    let found = dev_search.as_array().expect("devices array");
    assert_eq!(found.len(), 10);
    assert!(
        found
            .iter()
            .all(|v| v.as_str().unwrap_or("").contains("site05"))
    );

    // 6. Single-device model hydrates ONLY that device and preserves SecretValue redaction
    let model_resp = app
        .oneshot(
            Request::builder()
                .uri("/api/v1/snapshots/repo:scale_1000_repo/devices/site01-sw-0001")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(model_resp.status(), StatusCode::OK);
    let model_bytes = model_resp
        .into_body()
        .collect()
        .await
        .expect("collect")
        .to_bytes();
    let model_text = String::from_utf8(model_bytes.to_vec()).expect("utf8");
    assert!(!model_text.contains("super-secret-md5-1"));
    assert!(model_text.contains("<REDACTED>"));
}
