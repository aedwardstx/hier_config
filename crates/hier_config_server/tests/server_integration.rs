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
