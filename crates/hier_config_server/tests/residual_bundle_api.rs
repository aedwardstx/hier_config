//! Integration tests for Wave 1.7 — Privacy-Safe Structural Residual &
//! Diagnostic Agent Bundle (`residual_agent_bundle` question,
//! `GET /api/v1/snapshots/{id}/diagnostics/residual-bundle`, and MCP
//! `export_residual_agent_bundle`).

#![forbid(unsafe_code)]

mod common;

use std::fs;
use std::sync::Arc;

use axum::Router;
use axum::http::StatusCode;
use common::{body_json, get_resp, post_json_resp};
use hier_config_server::{
    AppState, AuthConfig, DiagnosticCategory, DiagnosticLevel, DiagnosticsConfig, DiagnosticsSink,
    SUPPORTED_QUESTIONS, SnapshotRegistry, build_router, load_config_dir,
};
use serde_json::{Value, json};
use tempfile::tempdir;

fn build_multi_vendor_app(
    enable_diagnostics: bool,
) -> (Router, Arc<DiagnosticsSink>, String, tempfile::TempDir) {
    let dir = tempdir().expect("tempdir");
    let cfg_dir = dir.path().join("fleet");
    fs::create_dir_all(&cfg_dir).expect("mkdir");

    fs::write(
        cfg_dir.join("prod-nyc-ios-01.cfg"),
        "\
hostname prod-nyc-ios-01
snmp-server community CorpSecretSNMP RO
router lisp
  locator-set PROD-NYC-IOS-01
    10.99.1.1 priority 1 weight 100
ip wccp 61 redirect-list 101
",
    )
    .expect("write ios1");

    fs::write(
        cfg_dir.join("prod-sfo-ios-02.cfg"),
        "\
hostname prod-sfo-ios-02
snmp-server community CorpSecretSNMP RO
router lisp
  locator-set PROD-SFO-IOS-02
    10.99.2.1 priority 1 weight 100
ip wccp 61 redirect-list 102
",
    )
    .expect("write ios2");

    fs::write(
        cfg_dir.join("prod-dal-eos-01.eos"),
        "\
! device: prod-dal-eos-01 (Arista EOS)
hostname prod-dal-eos-01
custom-telemetry-profile prod-dal-eos-01
  endpoint 10.88.1.5
  description Acme Corp Secret Datacenter Telemetry
",
    )
    .expect("write eos");

    fs::write(
        cfg_dir.join("prod-lon-junos-01.junos"),
        "\
set system host-name prod-lon-junos-01
set protocols lisp map-server 10.77.1.1 key SuperSecretJunosKey
",
    )
    .expect("write junos");

    fs::write(
        cfg_dir.join("prod-fra-fgt-01.fgt"),
        "\
config system global
    set hostname prod-fra-fgt-01
    set alias \"Frankfurt Secret Firewall\"
end
config system custom-feature
    set remote-ip 10.66.1.1
    set token $HC_HMAC$v1:abcdef0123456789abcdef0123456789
end
",
    )
    .expect("write fgt");

    let snap_id = "fleet-residuals".to_string();
    let ds = load_config_dir(snap_id.clone(), &cfg_dir, Some("Fleet".to_string()))
        .expect("load multi-vendor directory");
    let registry = Arc::new(SnapshotRegistry::new(None, None));
    registry.insert(ds);

    let sink = if enable_diagnostics {
        Arc::new(DiagnosticsSink::new(DiagnosticsConfig {
            enabled: true,
            log_path: None,
            ring_capacity: 64,
            slow_request_ms: 500,
            client_rate_limit_per_min: 120,
        }))
    } else {
        Arc::new(DiagnosticsSink::disabled())
    };

    let state = Arc::new(
        AppState::new(registry, AuthConfig::default(), true).with_diagnostics(Arc::clone(&sink)),
    );
    (build_router(state), sink, snap_id, dir)
}

fn assert_zero_customer_leaks(payload: &str) {
    for forbidden in [
        "prod-nyc-ios-01",
        "prod-sfo-ios-02",
        "prod-dal-eos-01",
        "prod-lon-junos-01",
        "prod-fra-fgt-01",
        "10.99.1.1",
        "10.99.2.1",
        "10.88.1.5",
        "10.77.1.1",
        "10.66.1.1",
        "CorpSecretSNMP",
        "SuperSecretJunosKey",
        "Acme Corp Secret Datacenter Telemetry",
        "Frankfurt Secret Firewall",
        "$HC_HMAC$",
        "$HC_ENC$",
    ] {
        assert!(
            !payload.contains(forbidden),
            "API/MCP response leaked forbidden customer string '{forbidden}'"
        );
    }
}

#[test]
fn supported_questions_contains_residual_agent_bundle_in_sorted_order() {
    assert!(
        SUPPORTED_QUESTIONS
            .binary_search(&"residual_agent_bundle")
            .is_ok()
    );
    for pair in SUPPORTED_QUESTIONS.windows(2) {
        assert!(
            pair[0] < pair[1],
            "SUPPORTED_QUESTIONS must stay sorted: '{}' >= '{}'",
            pair[0],
            pair[1]
        );
    }
}

#[tokio::test]
async fn question_dispatch_rest_endpoint_and_mcp_tool_export_privacy_safe_bundle() {
    let (app, sink, snap_id, _dir) = build_multi_vendor_app(true);

    // Seed recent residual_hotspot and slow_request diagnostic events for this snapshot.
    sink.record(
        DiagnosticLevel::Warn,
        DiagnosticCategory::ResidualHotspot,
        Some("/api/v1/snapshots/fleet-residuals/questions"),
        Some(&snap_id),
        "Unmodeled router lisp hotspot detected",
        &json!({ "platform": "CISCO_IOS" }),
    );
    sink.record(
        DiagnosticLevel::Warn,
        DiagnosticCategory::SlowRequest,
        Some("/api/v1/snapshots/fleet-residuals/questions"),
        Some(&snap_id),
        "Slow request 750ms",
        &json!({ "elapsed_ms": 750 }),
    );

    // 1. Test `residual_agent_bundle` via POST /api/v1/snapshots/{id}/questions.
    let q_resp = post_json_resp(
        &app,
        &format!("/api/v1/snapshots/{snap_id}/questions"),
        &json!({
            "question": "residual_agent_bundle",
            "params": { "top_n": 10 }
        }),
    )
    .await;
    assert_eq!(q_resp.status(), StatusCode::OK);
    let q_json = body_json(q_resp).await;
    assert_eq!(q_json["question"], "residual_agent_bundle");
    assert!(q_json["row_count"].as_u64().unwrap_or(0) > 0);
    assert_zero_customer_leaks(&serde_json::to_string(&q_json).expect("serialize"));

    // 2. Test GET /api/v1/snapshots/{id}/diagnostics/residual-bundle with diagnostics overlay.
    let rest_resp = get_resp(
        &app,
        &format!("/api/v1/snapshots/{snap_id}/diagnostics/residual-bundle?top_n=10"),
    )
    .await;
    assert_eq!(rest_resp.status(), StatusCode::OK);
    let bundle_json = body_json(rest_resp).await;
    assert_eq!(bundle_json["schema_version"], 1);
    assert_eq!(bundle_json["privacy_audit"]["passed"], true);
    assert_eq!(
        bundle_json["diagnostics_overlay"]["diagnostics_enabled"],
        true
    );
    assert_eq!(
        bundle_json["diagnostics_overlay"]["residual_hotspot_count"],
        1
    );
    assert_eq!(bundle_json["diagnostics_overlay"]["slow_request_count"], 1);

    let clusters = bundle_json["clusters"].as_array().expect("clusters array");
    assert!(!clusters.is_empty());
    assert_eq!(clusters[0]["severity"], "critical");
    assert_zero_customer_leaks(&serde_json::to_string(&bundle_json).expect("serialize"));

    // 3. Test platform filter query param on REST endpoint.
    let filtered_resp = get_resp(
        &app,
        &format!(
            "/api/v1/snapshots/{snap_id}/diagnostics/residual-bundle?top_n=5&platform=CISCO_IOS"
        ),
    )
    .await;
    assert_eq!(filtered_resp.status(), StatusCode::OK);
    let filtered_json = body_json(filtered_resp).await;
    assert_eq!(filtered_json["platform_filter"], "CISCO_IOS");
    for c in filtered_json["clusters"].as_array().expect("clusters") {
        assert_eq!(
            c["platform"]
                .as_str()
                .expect("platform str")
                .to_ascii_uppercase(),
            "CISCO_IOS"
        );
    }

    // 4. Test MCP tools/list and tools/call in a separate test.
}

#[tokio::test]
async fn mcp_export_residual_agent_bundle_tool() {
    let (app, _sink, snap_id, _dir) = build_multi_vendor_app(false);

    // 1. Test MCP tools/list includes read-only `export_residual_agent_bundle`.
    let list_resp = post_json_resp(
        &app,
        "/mcp",
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/list",
            "params": {}
        }),
    )
    .await;
    assert_eq!(list_resp.status(), StatusCode::OK);
    let list_json = body_json(list_resp).await;
    let tools = list_json["result"]["tools"]
        .as_array()
        .expect("tools array");
    assert!(
        tools
            .iter()
            .any(|t| t["name"] == "export_residual_agent_bundle"),
        "expected export_residual_agent_bundle in MCP tools/list"
    );

    // 5. Test MCP tools/call `export_residual_agent_bundle`.
    let call_resp = post_json_resp(
        &app,
        "/mcp",
        &json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "export_residual_agent_bundle",
                "arguments": {
                    "snapshot_id": snap_id,
                    "top_n": 5
                }
            }
        }),
    )
    .await;
    assert_eq!(call_resp.status(), StatusCode::OK);
    let call_json = body_json(call_resp).await;
    assert_eq!(call_json["result"]["isError"], false);
    let text = call_json["result"]["content"][0]["text"]
        .as_str()
        .expect("MCP text content");
    assert_zero_customer_leaks(text);
    let parsed: Value = serde_json::from_str(text).expect("valid JSON bundle");
    assert_eq!(parsed["schema_version"], 1);
    assert_eq!(parsed["privacy_audit"]["passed"], true);
}
