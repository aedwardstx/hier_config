//! Integration tests for REST `POST /api/v1/credentials/{redact,scan,encrypt,decrypt}`
//! and read-only MCP `scan_credentials` tool.

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use hier_config_credentials::{CredentialService, KeyMaterial, LocalKeyedProvider};
use hier_config_runtime::{Capability, Principal};
use hier_config_server::{
    AppState, ApplicationService, AuthConfig, JsonRpcRequest, SnapshotRegistry, build_router,
    handle_mcp_request,
};
use http_body_util::BodyExt as _;
use serde_json::{Value, json};
use tower::ServiceExt as _;

const SAMPLE_CFG: &str = "\
hostname edge-1
username admin secret 0 ClearAdminPass
snmp-server community LabCommRo RO
";

async fn post_json(app: &axum::Router, uri: &str, body: Value) -> (StatusCode, Value) {
    let req = Request::builder()
        .method("POST")
        .uri(uri)
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .expect("build request");
    let resp = app.clone().oneshot(req).await.expect("oneshot");
    let status = resp.status();
    let bytes = resp
        .into_body()
        .collect()
        .await
        .expect("collect body")
        .to_bytes();
    let json_val: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, json_val)
}

fn keyed_service() -> Arc<CredentialService> {
    let key = KeyMaterial::from_bytes([0x33u8; 32]);
    Arc::new(CredentialService::with_provider(Arc::new(
        LocalKeyedProvider::from_single_key(key),
    )))
}

#[tokio::test]
async fn plain_and_readonly_rest_gates_fail_closed() {
    let registry = Arc::new(SnapshotRegistry::new(None, None));
    let plain_state = Arc::new(AppState::new(
        Arc::clone(&registry),
        AuthConfig::default(),
        false,
    ));
    let plain_app = build_router(plain_state);

    let (st_plain, red_plain) = post_json(
        &plain_app,
        "/api/v1/credentials/redact",
        json!({ "platform": "cisco_ios", "config_text": SAMPLE_CFG, "mode": "plain" }),
    )
    .await;
    assert_eq!(st_plain, StatusCode::OK);
    assert_eq!(red_plain["secrets_redacted"], 2);
    assert!(
        red_plain["redacted_text"]
            .as_str()
            .expect("redacted_text")
            .contains("<REDACTED>")
    );

    let (st_hmac, _) = post_json(
        &plain_app,
        "/api/v1/credentials/redact",
        json!({ "platform": "cisco_ios", "config_text": SAMPLE_CFG, "mode": "hmac" }),
    )
    .await;
    assert_eq!(st_hmac, StatusCode::FORBIDDEN);

    let (st_enc, _) = post_json(
        &plain_app,
        "/api/v1/credentials/encrypt",
        json!({ "platform": "cisco_ios", "config_text": SAMPLE_CFG }),
    )
    .await;
    assert_eq!(st_enc, StatusCode::FORBIDDEN);

    let (st_dec, _) = post_json(
        &plain_app,
        "/api/v1/credentials/decrypt",
        json!({ "config_text": "username admin secret $HC_ENC$v1:AAAA:BBBB" }),
    )
    .await;
    assert_eq!(st_dec, StatusCode::FORBIDDEN);

    let (st_scan, scan) = post_json(
        &plain_app,
        "/api/v1/credentials/scan",
        json!({ "platform": "cisco_ios", "config_text": SAMPLE_CFG }),
    )
    .await;
    assert_eq!(st_scan, StatusCode::OK);
    assert_eq!(scan["clean"], false);
    assert_eq!(scan["deployable"], true);
    assert_eq!(scan["raw_secret_count"], 2);

    // Read-only mode with keyring: encrypt & decrypt remain forbidden (403).
    let ro_auth = AuthConfig {
        read_only: true,
        ..AuthConfig::default()
    };
    let ro_state = Arc::new(
        AppState::new(Arc::clone(&registry), ro_auth, false).with_credentials(keyed_service()),
    );
    let ro_app = build_router(ro_state);

    let (st_ro_enc, _) = post_json(
        &ro_app,
        "/api/v1/credentials/encrypt",
        json!({ "platform": "cisco_ios", "config_text": SAMPLE_CFG }),
    )
    .await;
    assert_eq!(st_ro_enc, StatusCode::FORBIDDEN);

    let (st_ro_dec, _) = post_json(
        &ro_app,
        "/api/v1/credentials/decrypt",
        json!({ "config_text": "username admin secret $HC_ENC$v1:AAAA:BBBB" }),
    )
    .await;
    assert_eq!(st_ro_dec, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn keyed_hmac_encrypt_decrypt_roundtrip_and_tamper_rejection() {
    let registry = Arc::new(SnapshotRegistry::new(None, None));
    let keyed_state = Arc::new(
        AppState::new(Arc::clone(&registry), AuthConfig::default(), false)
            .with_credentials(keyed_service()),
    );
    let keyed_app = build_router(keyed_state);

    let (st_hmac, hmac_resp) = post_json(
        &keyed_app,
        "/api/v1/credentials/redact",
        json!({ "platform": "cisco_ios", "config_text": SAMPLE_CFG, "mode": "hmac" }),
    )
    .await;
    assert_eq!(st_hmac, StatusCode::OK);
    assert_eq!(hmac_resp["secrets_redacted"], 2);
    assert_eq!(hmac_resp["key_version"], 1);
    assert!(
        hmac_resp["redacted_text"]
            .as_str()
            .expect("hmac text")
            .contains("$HC_HMAC$v1:")
    );

    let (st_enc, enc_resp) = post_json(
        &keyed_app,
        "/api/v1/credentials/encrypt",
        json!({ "platform": "cisco_ios", "config_text": SAMPLE_CFG }),
    )
    .await;
    assert_eq!(st_enc, StatusCode::OK);
    assert_eq!(enc_resp["secrets_encrypted"], 2);
    let encrypted_text = enc_resp["encrypted_text"]
        .as_str()
        .expect("encrypted_text")
        .to_string();
    assert!(encrypted_text.contains("$HC_ENC$v1:"));

    let (st_dec, dec_resp) = post_json(
        &keyed_app,
        "/api/v1/credentials/decrypt",
        json!({ "config_text": encrypted_text }),
    )
    .await;
    assert_eq!(st_dec, StatusCode::OK);
    assert_eq!(dec_resp["secrets_decrypted"], 2);
    assert_eq!(dec_resp["decrypted_text"], SAMPLE_CFG);

    let (st_tamper, _) = post_json(
        &keyed_app,
        "/api/v1/credentials/decrypt",
        json!({ "config_text": "username admin secret $HC_ENC$v1:AAAAAAAAAAAAAAAA:BBBBBBBBBBBBBBBBBBBBBBBB" }),
    )
    .await;
    assert_eq!(st_tamper, StatusCode::BAD_REQUEST);
}

#[test]
fn mcp_exposes_readonly_scan_credentials_and_never_decryption() {
    let registry = Arc::new(SnapshotRegistry::new(None, None));
    let svc = ApplicationService::new(Arc::clone(&registry));
    let ro_principal = Principal {
        subject: "mcp-reader".to_string(),
        capability: Capability::ReadOnly,
        groups: Vec::new(),
    };

    let list_req = JsonRpcRequest {
        jsonrpc: "2.0".to_string(),
        id: Some(json!(1)),
        method: "tools/list".to_string(),
        params: json!({}),
    };
    let list_resp = handle_mcp_request(&svc, &ro_principal, &list_req);
    let tools = list_resp.result.expect("result")["tools"]
        .as_array()
        .expect("tools array")
        .clone();
    let names: Vec<&str> = tools
        .iter()
        .filter_map(|t| t.get("name").and_then(Value::as_str))
        .collect();
    assert!(names.contains(&"scan_credentials"));
    assert!(
        !names.iter().any(|n| n.contains("decrypt")),
        "MCP must never expose decryption to LLM tools"
    );

    let call_req = JsonRpcRequest {
        jsonrpc: "2.0".to_string(),
        id: Some(json!(2)),
        method: "tools/call".to_string(),
        params: json!({
            "name": "scan_credentials",
            "arguments": {
                "platform": "cisco_ios",
                "config_text": "hostname r1\nenable secret 0 MyPlainEnable\nneighbor 1.1.1.1 password $HC_HMAC$v1:0123456789abcdef0123456789abcdef\n"
            }
        }),
    };
    let call_resp = handle_mcp_request(&svc, &ro_principal, &call_req);
    let text = call_resp.result.expect("call result")["content"][0]["text"]
        .as_str()
        .expect("tool text")
        .to_string();
    let parsed: Value = serde_json::from_str(&text).expect("valid json");
    assert_eq!(parsed["clean"], false);
    assert_eq!(parsed["deployable"], false);
    assert_eq!(parsed["raw_secret_count"], 1);
    assert_eq!(parsed["placeholder_count"], 1);
    assert!(!text.contains("MyPlainEnable"));
}
