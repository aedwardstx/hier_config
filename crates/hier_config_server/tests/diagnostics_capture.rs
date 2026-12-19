//! Integration tests for structured diagnostics & warning capture mode
//! (`DiagnosticsSink`, secret redaction, HTTP middleware, REST bundle/client/clear
//! endpoints, CLI flags, and MCP `get_diagnostics_bundle`).

#![forbid(unsafe_code)]

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use axum::response::Response;
use clap::Parser as _;
use hier_config_server::{
    AppState, AuthConfig, DiagnosticCategory, DiagnosticEvent, DiagnosticLevel, DiagnosticsConfig,
    DiagnosticsSink, ServerCli, SnapshotRegistry, build_router, load_scenario_file,
    redact_json_value, redact_text,
};
use http_body_util::BodyExt as _;
use serde_json::{Value, json};
use tempfile::tempdir;
use tower::ServiceExt as _;

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root")
        .to_path_buf()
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

async fn get_resp(app: &Router, uri: &str) -> Response {
    app.clone()
        .oneshot(
            Request::builder()
                .uri(uri)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp")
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

fn make_diag_app(log_path: PathBuf, slow_request_ms: u64, client_limit: usize) -> Router {
    let root = workspace_root();
    let registry = Arc::new(SnapshotRegistry::new(
        Some(root.join("examples")),
        Some(root.join("testdata/scenarios/native")),
    ));
    let ds = load_scenario_file(&root.join("testdata/scenarios/native/bgp_session_mcdc.json"))
        .expect("load scenario");
    registry.insert(ds);

    let cfg = DiagnosticsConfig {
        enabled: true,
        log_path: Some(log_path),
        ring_capacity: 64,
        slow_request_ms,
        client_rate_limit_per_min: client_limit,
    };
    let sink = Arc::new(DiagnosticsSink::new(cfg));
    let state =
        Arc::new(AppState::new(registry, AuthConfig::default(), true).with_diagnostics(sink));
    build_router(state)
}

#[test]
fn secret_redaction_scrubs_passwords_keys_tokens_and_json_fields() {
    let raw_text = "Authorization: Bearer super_secret_jwt_12345; \
                    snmp-server community PublicSecret99 RO; \
                    api_key=sk_live_abcdefghijklmno; \
                    username admin secret 5 $1$abc$def; \
                    password=MySuperPassword! \
                    eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NSJ9.signaturepart";

    let scrubbed = redact_text(raw_text);
    for leaked in [
        "super_secret_jwt_12345",
        "PublicSecret99",
        "sk_live_abcdefghijklmno",
        "MySuperPassword!",
        "eyJhbGciOiJIUzI1NiJ9",
    ] {
        assert!(
            !scrubbed.contains(leaked),
            "expected secret {leaked:?} to be scrubbed, got: {scrubbed}"
        );
    }
    assert!(scrubbed.contains("<REDACTED>"));

    let raw_json = json!({
        "route": "/api/v1/snapshots/demo",
        "password": "TopSecretPassword",
        "authorization": "Bearer token_xyz_999",
        "nested": {
            "snmp_community": "private_comm_1",
            "safe_note": "token=inline_secret_value ok"
        }
    });
    let redacted_json = redact_json_value(&raw_json);
    let encoded = serde_json::to_string(&redacted_json).expect("serialize");
    for leaked in [
        "TopSecretPassword",
        "token_xyz_999",
        "private_comm_1",
        "inline_secret_value",
    ] {
        assert!(
            !encoded.contains(leaked),
            "expected JSON secret {leaked:?} to be scrubbed, got: {encoded}"
        );
    }
    assert_eq!(redacted_json["route"], "/api/v1/snapshots/demo");
    assert_eq!(redacted_json["password"], "<REDACTED>");
    assert_eq!(redacted_json["nested"]["snmp_community"], "<REDACTED>");
}

fn assert_jsonl_redacted_and_valid(log_path: &std::path::Path, expected_lines: usize) {
    let raw_file = fs::read_to_string(log_path).expect("read jsonl");
    assert!(!raw_file.contains("SuperSecret"));
    assert!(!raw_file.contains("sk_live_secretkey"));
    let lines: Vec<&str> = raw_file.lines().collect();
    assert_eq!(lines.len(), expected_lines);
    for line in lines {
        let ev: DiagnosticEvent = serde_json::from_str(line).expect("valid DiagnosticEvent JSONL");
        assert_ne!(ev.fingerprint, "");
    }
}

#[test]
fn diagnostics_sink_writes_redacted_jsonl_and_ranks_pareto_groups() {
    let dir = tempdir().expect("tempdir");
    let log_path = dir.path().join("diag_test.jsonl");
    let sink = DiagnosticsSink::new(DiagnosticsConfig {
        enabled: true,
        log_path: Some(log_path.clone()),
        ring_capacity: 32,
        slow_request_ms: 500,
        client_rate_limit_per_min: 120,
    });

    for i in 1..=3 {
        let fp = sink.record(
            DiagnosticLevel::Error,
            DiagnosticCategory::QuestionError,
            Some("/api/v1/snapshots/demo/questions"),
            Some("demo"),
            &format!("Question failed on device {i} with password=SuperSecret{i}"),
            &json!({ "api_key": format!("sk_live_secretkey{i}"), "attempt": i }),
        );
        assert!(fp.is_some());
    }

    sink.record(
        DiagnosticLevel::Warn,
        DiagnosticCategory::ResidualHotspot,
        Some("/api/v1/snapshots/demo/devices/r1"),
        Some("demo"),
        "Device 'r1' has 12 residual line(s)",
        &json!({ "residual_line_count": 12 }),
    );

    let bundle = sink.agent_bundle();
    assert!(bundle.enabled);
    assert_eq!(
        (
            bundle.total_events,
            bundle.unique_fingerprints,
            bundle.groups.len()
        ),
        (4, 2, 2)
    );
    assert_eq!(
        (
            bundle.groups[0].rank,
            bundle.groups[0].count,
            bundle.groups[0].category
        ),
        (1, 3, DiagnosticCategory::QuestionError)
    );
    assert_eq!(
        (
            bundle.groups[1].rank,
            bundle.groups[1].count,
            bundle.groups[1].category
        ),
        (2, 1, DiagnosticCategory::ResidualHotspot)
    );
    assert!(bundle.markdown.contains("Pareto-Ranked Findings"));
    assert!(bundle.markdown.contains(&log_path.display().to_string()));

    assert_jsonl_redacted_and_valid(&log_path, 4);

    let cleared = sink.clear();
    assert_eq!((cleared.cleared, sink.event_count()), (4, 0));
}

async fn assert_mcp_diagnostics_bundle(app: &Router) {
    let mcp_list = post_json_resp(
        app,
        "/mcp",
        &json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {} }),
    )
    .await;
    assert_eq!(mcp_list.status(), StatusCode::OK);
    let list_json = body_json(mcp_list).await;
    let tools = list_json["result"]["tools"]
        .as_array()
        .expect("tools array");
    assert!(
        tools.iter().any(|t| t["name"] == "get_diagnostics_bundle"),
        "get_diagnostics_bundle missing from MCP tools/list"
    );

    let mcp_call = post_json_resp(
        app,
        "/mcp",
        &json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": { "name": "get_diagnostics_bundle", "arguments": {} }
        }),
    )
    .await;
    assert_eq!(mcp_call.status(), StatusCode::OK);
    let call_json = body_json(mcp_call).await;
    assert_eq!(call_json["result"]["isError"], false);
    let text = call_json["result"]["content"][0]["text"]
        .as_str()
        .expect("mcp text");
    let mcp_bundle: Value = serde_json::from_str(text).expect("mcp bundle json");
    assert_eq!(mcp_bundle["enabled"], true);
    assert!(mcp_bundle["total_events"].as_u64().unwrap_or(0) >= 5);
}

#[tokio::test]
async fn http_middleware_captures_errors_slow_requests_client_beacons_and_mcp_bundle() {
    let dir = tempdir().expect("tempdir");
    let log_path = dir.path().join("http_diag.jsonl");
    let app = make_diag_app(log_path.clone(), 0, 2);

    let r404 = get_resp(
        &app,
        "/api/v1/snapshots/does-not-exist?token=QueryLeakSecret99",
    )
    .await;
    assert_eq!(r404.status(), StatusCode::NOT_FOUND);

    let r_bad_q = post_json_resp(
        &app,
        "/api/v1/snapshots/scenario:bgp_session_mcdc/questions",
        &json!({ "question": "nonexistent_question_xyz", "nodes": [] }),
    )
    .await;
    assert_eq!(r_bad_q.status(), StatusCode::BAD_REQUEST);

    let client_payload = json!({
        "level": "error",
        "kind": "window_error",
        "route": "/?tab=topology",
        "snapshot_id": "scenario:bgp_session_mcdc",
        "message": "TypeError: cannot read property 'nodes' with Authorization: Bearer ClientSecret42",
        "source": "studio.js",
        "line": 42
    });
    let c1 =
        body_json(post_json_resp(&app, "/api/v1/diagnostics/client", &client_payload).await).await;
    let c2 =
        body_json(post_json_resp(&app, "/api/v1/diagnostics/client", &client_payload).await).await;
    let c3 =
        body_json(post_json_resp(&app, "/api/v1/diagnostics/client", &client_payload).await).await;
    assert_eq!(
        (c1["accepted"].as_bool(), c2["accepted"].as_bool()),
        (Some(true), Some(true))
    );
    assert_eq!(
        (c3["accepted"].as_bool(), c3["rate_limited"].as_bool()),
        (Some(false), Some(true))
    );

    let bundle_resp = get_resp(&app, "/api/v1/diagnostics/bundle").await;
    assert_eq!(bundle_resp.status(), StatusCode::OK);
    let bundle = body_json(bundle_resp).await;
    assert_eq!(bundle["enabled"], true);
    assert_eq!(bundle["log_path"], log_path.display().to_string());
    assert!(bundle["total_events"].as_u64().unwrap_or(0) >= 5);
    let cats = bundle["category_counts"]
        .as_object()
        .expect("category_counts");
    for expected_cat in [
        "http_error",
        "slow_request",
        "question_error",
        "client_js_error",
    ] {
        assert!(
            cats.contains_key(expected_cat),
            "missing {expected_cat} in {cats:?}"
        );
    }

    let bundle_str = serde_json::to_string(&bundle).expect("serialize bundle");
    assert!(!bundle_str.contains("QueryLeakSecret99"));
    assert!(!bundle_str.contains("ClientSecret42"));

    assert_mcp_diagnostics_bundle(&app).await;

    let clear_resp = post_json_resp(&app, "/api/v1/diagnostics/clear", &json!({})).await;
    assert_eq!(clear_resp.status(), StatusCode::OK);
    assert!(body_json(clear_resp).await["cleared"].as_u64().unwrap_or(0) >= 5);

    let disk = fs::read_to_string(&log_path).expect("read disk jsonl");
    assert!(!disk.contains("QueryLeakSecret99"));
    assert!(!disk.contains("ClientSecret42"));
    assert_ne!(disk, "");
}

#[test]
fn cli_diag_mode_and_diag_log_build_enabled_sink() {
    let dir = tempdir().expect("tempdir");
    let custom_log = dir.path().join("cli_diag.jsonl");
    let cli = ServerCli::try_parse_from([
        "hier-config-ui",
        "--diag-log",
        custom_log.to_str().expect("utf8 path"),
        "--diag-slow-ms",
        "250",
    ])
    .expect("parse cli");
    let state = cli.build_app_state().expect("build state");
    assert!(state.diagnostics.is_enabled());
    assert_eq!(state.diagnostics.slow_request_ms(), 250);
    assert_eq!(state.diagnostics.log_path(), Some(custom_log.as_path()));
    assert!(custom_log.exists());
}
