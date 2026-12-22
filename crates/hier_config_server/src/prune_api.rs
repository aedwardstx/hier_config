//! REST endpoint (`POST /api/v1/snapshots/{id}/safe-prune`) and shared service
//! helper for Automated Dead-Config & Technical-Debt Decommissioning (`Safe Prune`).

use std::sync::Arc;

use axum::Json;
use axum::extract::{Extension, Path, State};
use hier_config_compliance::{PruneCategory, SafePruneOptions, SafePruneReport, run_safe_prune};
use hier_config_runtime::{Principal, ServerError};
use serde::{Deserialize, Serialize};
#[cfg(feature = "openapi")]
use utoipa::ToSchema;

use crate::error::HttpError;
use crate::registry::AppState;
use crate::service::ApplicationService;

/// Request payload for `POST /api/v1/snapshots/{id}/safe-prune` and MCP `safe_prune`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct SafePruneRequest {
    /// Optional device name / glob filter (empty evaluates all devices in the snapshot).
    #[serde(default)]
    pub nodes: Vec<String>,
    /// Optional category filter (`unused_structures`, `shadowed_rules`, `orphan_vlans`).
    #[serde(default)]
    pub categories: Vec<String>,
    /// Optional BDD node budget override for reachability and filter-shadowing proofs.
    #[serde(default)]
    pub max_bdd_nodes: Option<usize>,
    /// Whether to fall back to per-candidate verification if a batch prune introduces a delta (default `true`).
    #[serde(default = "default_fallback")]
    pub fallback_per_candidate: bool,
}

const fn default_fallback() -> bool {
    true
}

/// Converts a [`SafePruneRequest`] into validated [`SafePruneOptions`].
///
/// # Errors
/// Returns [`ServerError::BadRequest`] if any category slug is unrecognized.
pub fn parse_safe_prune_options(req: &SafePruneRequest) -> Result<SafePruneOptions, ServerError> {
    let mut categories = Vec::with_capacity(req.categories.len());
    for raw in &req.categories {
        let parsed = PruneCategory::parse_loose(raw).ok_or_else(|| {
            ServerError::BadRequest(format!(
                "unknown safe-prune category '{raw}'; expected one of: unused_structures, shadowed_rules, orphan_vlans"
            ))
        })?;
        categories.push(parsed);
    }
    Ok(SafePruneOptions {
        node_patterns: req.nodes.clone(),
        categories,
        max_bdd_nodes: req.max_bdd_nodes,
        fallback_per_candidate: req.fallback_per_candidate,
    })
}

/// Executes `Safe Prune` against snapshot `snapshot_id` using the shared [`ApplicationService`].
///
/// # Errors
/// Returns [`ServerError::Forbidden`], [`ServerError::NotFound`], [`ServerError::BadRequest`],
/// or [`ServerError::Internal`].
pub fn run_safe_prune_for_snapshot(
    svc: &ApplicationService,
    principal: &Principal,
    snapshot_id: &str,
    req: &SafePruneRequest,
) -> Result<SafePruneReport, ServerError> {
    let options = parse_safe_prune_options(req)?;
    let ds = svc.read_dataset(principal, snapshot_id)?;
    let snapshot = ds
        .snapshot()
        .map_err(|err| ServerError::Internal(err.to_string()))?;
    run_safe_prune(&snapshot, &options).map_err(|err| ServerError::BadRequest(err.to_string()))
}

/// Axum handler for `POST /api/v1/snapshots/{id}/safe-prune`.
///
/// # Errors
/// Propagates [`ServerError`] from capability checks, snapshot lookup, or proof evaluation.
pub async fn post_safe_prune(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(id): Path<String>,
    body: Option<Json<SafePruneRequest>>,
) -> Result<Json<SafePruneReport>, HttpError> {
    let req = body.map_or_else(SafePruneRequest::default, |Json(r)| r);
    let report = run_safe_prune_for_snapshot(&state.service(), &principal, &id, &req)?;
    Ok(Json(report))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use hier_config_compliance::PruneSafetyVerdict;
    use tower::ServiceExt as _;

    use hier_config_runtime::datasets::load_snapshot_dir;
    use hier_config_runtime::questions::dispatch_question;

    use crate::auth::AuthConfig;
    use crate::http::build_router;
    use crate::mcp::{JsonRpcRequest, handle_mcp_request};
    use crate::registry::SnapshotRegistry;

    fn test_app_state() -> (Arc<AppState>, tempfile::TempDir) {
        let dir = tempfile::tempdir().expect("tempdir");
        let cfg_dir = dir.path().join("configs");
        std::fs::create_dir_all(&cfg_dir).expect("mkdir configs");
        let ios_cfg = "\
hostname r1
interface GigabitEthernet0/0
 ip address 10.0.1.1 255.255.255.0
 ip access-group LIVE_IN in
 no shutdown
ip access-list extended LIVE_IN
 permit tcp any any eq 443
 deny ip any any
ip access-list extended STALE_ACL
 permit ip 198.51.100.0 0.0.0.255 any
 deny ip any any
";
        std::fs::write(cfg_dir.join("r1.cfg"), ios_cfg).expect("write r1.cfg");
        let ds = load_snapshot_dir("test-prune", dir.path()).expect("load_snapshot_dir");
        let registry = Arc::new(SnapshotRegistry::new(None, None));
        registry.insert(ds);
        let state = Arc::new(AppState::new(registry, AuthConfig::default(), true));
        (state, dir)
    }

    #[tokio::test]
    async fn post_safe_prune_endpoint_returns_proven_safe_report() {
        let (state, _dir) = test_app_state();
        let router = build_router(state);

        let req = Request::builder()
            .method("POST")
            .uri("/api/v1/snapshots/test-prune/safe-prune")
            .header("content-type", "application/json")
            .body(Body::from(
                r#"{"nodes":["r1"],"categories":["unused_structures"]}"#,
            ))
            .expect("build request");

        let resp = router.oneshot(req).await.expect("oneshot");
        assert_eq!(resp.status(), StatusCode::OK);

        let body_bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .expect("read body");
        let report: SafePruneReport =
            serde_json::from_slice(&body_bytes).expect("decode SafePruneReport");

        assert_eq!(report.overall_verdict, PruneSafetyVerdict::ProvenSafe);
        assert_eq!(report.devices.len(), 1);
        assert_eq!(report.devices[0].node, "r1");
        assert_eq!(report.devices[0].pruned_objects_count, 1);
        assert!(!report.devices[0].remediation_lines.is_empty());
        assert!(!report.devices[0].rollback_lines.is_empty());
    }

    #[tokio::test]
    async fn post_safe_prune_rejects_unknown_category() {
        let (state, _dir) = test_app_state();
        let router = build_router(state);

        let req = Request::builder()
            .method("POST")
            .uri("/api/v1/snapshots/test-prune/safe-prune")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"categories":["bogus_category"]}"#))
            .expect("build request");

        let resp = router.oneshot(req).await.expect("oneshot");
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    #[test]
    fn mcp_tool_and_question_dispatch_safe_prune() {
        let (state, _dir) = test_app_state();
        let svc = state.service();
        let principal = Principal::local_default(false);

        // Question catalog dispatch
        let ds = svc
            .read_dataset(&principal, "test-prune")
            .expect("read dataset");
        let table = dispatch_question(
            &ds,
            "safe_prune",
            &["r1".to_string()],
            &serde_json::json!({ "categories": ["unused_structures"] }),
        )
        .expect("dispatch safe_prune");
        assert_eq!(table.rows().len(), 1);

        // MCP tool dispatch
        let rpc = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(serde_json::json!(1)),
            method: "tools/call".to_string(),
            params: serde_json::json!({
                "name": "safe_prune",
                "arguments": {
                    "snapshot_id": "test-prune",
                    "nodes": ["r1"],
                    "categories": ["unused_structures"]
                }
            }),
        };
        let resp = handle_mcp_request(&svc, &principal, &rpc);
        assert!(
            resp.error.is_none(),
            "unexpected MCP error: {:?}",
            resp.error
        );
        let result_text = resp
            .result
            .as_ref()
            .and_then(|r| r.get("content"))
            .and_then(|c| c.get(0))
            .and_then(|c| c.get("text"))
            .and_then(serde_json::Value::as_str)
            .expect("MCP content text");
        let report: SafePruneReport =
            serde_json::from_str(result_text).expect("decode MCP SafePruneReport");
        assert_eq!(report.overall_verdict, PruneSafetyVerdict::ProvenSafe);
        assert_eq!(report.total_proven_safe, 1);
    }
}
