//! REST endpoint (`POST /api/v1/snapshots/{id}/segmentation`) and shared service helper
//! for roadmap 2.11 PCI DSS v4.0.1 / Purdue zone-conduit segmentation verification.

use std::sync::Arc;

use axum::Json;
use axum::extract::{Extension, Path, State};
use std::collections::{BTreeMap, BTreeSet};

use hier_config_compliance::segmentation::{
    PciScopeReport, ScopeAssetKind, SegmentationReport, SegmentationRequest, Severity,
    ZoneConduitPolicy, build_evidence_bundle, build_prune_pack, run_pci_scope,
    run_segmentation_audit,
};
use hier_config_runtime::{Principal, ServerError};
use hier_config_viz::{ComplianceLeakPath, ComplianceNodeView, ComplianceOverlay};
use serde::{Deserialize, Serialize};
use serde_json::Value;
#[cfg(feature = "openapi")]
use utoipa::ToSchema;

use crate::error::HttpError;
use crate::registry::AppState;
use crate::service::ApplicationService;

/// Request payload for `POST /api/v1/snapshots/{id}/segmentation` and MCP
/// `segmentation_audit`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct SegmentationApiRequest {
    /// Zone/conduit policy document (`zones`, `conduits`, `default_inter_zone`, ...).
    #[cfg_attr(feature = "openapi", schema(value_type = Object))]
    pub policy: Value,
    /// Sections to compute: `audit` (default), `scope`, `prune`, `evidence`, `viz`, or `all`.
    #[serde(default)]
    pub views: Vec<String>,
    /// Evaluation date (`YYYY-MM-DD`).
    #[serde(default)]
    pub as_of: Option<String>,
    /// Restrict to these check ids.
    #[serde(default)]
    pub checks: Vec<String>,
    /// Run `N-1` failover isolation proofs.
    #[serde(default)]
    pub failover: bool,
    /// Cap on `N-1` scenarios.
    #[serde(default)]
    pub max_failure_scenarios: Option<usize>,
    /// Minimum finding severity.
    #[serde(default)]
    pub min_severity: Option<String>,
}

/// Response for `POST /api/v1/snapshots/{id}/segmentation`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct SegmentationApiResponse {
    /// `SegmentationReport` (findings, proofs, zones).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(value_type = Option<Object>))]
    pub report: Option<Value>,
    /// `PciScopeReport` (tiers, pivots, optimizer candidates).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(value_type = Option<Object>))]
    pub scope: Option<Value>,
    /// `SegmentationPrunePack`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(value_type = Option<Object>))]
    pub prune: Option<Value>,
    /// Unsigned `EvidenceBundle` (sign offline with `hcfg segmentation --sign`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(value_type = Option<Object>))]
    pub evidence: Option<Value>,
    /// `ComplianceOverlay` for the `compliance` topology lens
    /// (apply with `hier_config_viz::apply_compliance_overlay`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(value_type = Option<Object>))]
    pub viz: Option<ComplianceOverlay>,
}

/// Projects a segmentation report and PCI scope into the viz-side
/// [`ComplianceOverlay`] consumed by the `compliance` topology lens.
pub fn compliance_overlay(
    report: &SegmentationReport,
    scope: &PciScopeReport,
    policy: &ZoneConduitPolicy,
) -> ComplianceOverlay {
    let levels: BTreeMap<&str, &str> = policy
        .zones
        .iter()
        .filter_map(|z| z.effective_level().map(|l| (z.id.as_str(), l.label())))
        .collect();
    let mut nodes: BTreeMap<String, ComplianceNodeView> = BTreeMap::new();
    for asset in scope
        .assets
        .iter()
        .filter(|a| a.kind == ScopeAssetKind::Device)
    {
        let purdue: BTreeSet<&str> = asset
            .zones
            .iter()
            .filter_map(|z| levels.get(z.as_str()).copied())
            .collect();
        nodes.insert(
            asset.asset.clone(),
            ComplianceNodeView {
                node: asset.asset.clone(),
                pci_tier: Some(asset.tier.as_str().to_string()),
                purdue_levels: purdue.into_iter().map(ToString::to_string).collect(),
                zones: asset.zones.clone(),
                ..ComplianceNodeView::default()
            },
        );
    }
    let mut severities: BTreeMap<String, Severity> = BTreeMap::new();
    let mut leak_paths = Vec::new();
    for finding in &report.findings {
        let mut touched: BTreeSet<&str> = finding.device.iter().map(String::as_str).collect();
        if let Some(w) = &finding.witness {
            touched.extend(w.path.iter().map(String::as_str));
            leak_paths.push(ComplianceLeakPath {
                check: finding.check.id().to_string(),
                severity: finding.severity.as_str().to_string(),
                path: w.path.clone(),
                detail: finding.detail.clone(),
            });
        }
        for dev in touched {
            let view = nodes
                .entry(dev.to_string())
                .or_insert_with(|| ComplianceNodeView {
                    node: dev.to_string(),
                    ..ComplianceNodeView::default()
                });
            view.findings += 1;
            let sev = severities.entry(dev.to_string()).or_default();
            *sev = (*sev).max(finding.severity);
        }
    }
    for (dev, sev) in severities {
        if let Some(view) = nodes.get_mut(&dev) {
            view.max_severity = Some(sev.as_str().to_string());
        }
    }
    ComplianceOverlay {
        nodes: nodes.into_values().collect(),
        leak_paths,
    }
}

fn bad(err: impl std::fmt::Display) -> ServerError {
    ServerError::BadRequest(err.to_string())
}

fn to_value<T: Serialize>(v: &T) -> Result<Value, ServerError> {
    serde_json::to_value(v).map_err(|e| ServerError::Internal(e.to_string()))
}

/// Executes the requested segmentation views against snapshot `snapshot_id`.
///
/// # Errors
/// Returns [`ServerError::Forbidden`], [`ServerError::NotFound`],
/// [`ServerError::BadRequest`] (invalid policy/options/view), or [`ServerError::Internal`].
pub fn run_segmentation_for_snapshot(
    svc: &ApplicationService,
    principal: &Principal,
    snapshot_id: &str,
    req: &SegmentationApiRequest,
) -> Result<SegmentationApiResponse, ServerError> {
    let params = serde_json::json!({
        "policy": req.policy,
        "as_of": req.as_of,
        "checks": req.checks,
        "failover": req.failover,
        "max_failure_scenarios": req.max_failure_scenarios,
        "min_severity": req.min_severity,
    });
    let parsed = SegmentationRequest::from_params(&params).map_err(bad)?;
    let mut views: Vec<&str> = req.views.iter().map(String::as_str).collect();
    if views.is_empty() {
        views.push("audit");
    }
    if let Some(v) = views.iter().find(|v| {
        !matches!(
            **v,
            "audit" | "scope" | "prune" | "evidence" | "viz" | "all"
        )
    }) {
        return Err(bad(format!(
            "unknown segmentation view '{v}'; expected audit, scope, prune, evidence, viz, or all"
        )));
    }
    let wants = |name: &str| views.iter().any(|v| *v == name || *v == "all");
    let ds = svc.read_dataset(principal, snapshot_id)?;
    let snapshot = ds.snapshot()?;
    let mut out = SegmentationApiResponse::default();
    let needs_report = wants("audit") || wants("evidence") || wants("viz");
    let needs_scope = wants("scope") || wants("evidence") || wants("viz");
    let report = if needs_report {
        Some(run_segmentation_audit(&snapshot, &parsed.policy, &parsed.options).map_err(bad)?)
    } else {
        None
    };
    let scope = if needs_scope {
        Some(run_pci_scope(&snapshot, &parsed.policy, &parsed.options).map_err(bad)?)
    } else {
        None
    };
    if wants("audit") {
        out.report = report.as_ref().map(to_value).transpose()?;
    }
    if wants("scope") {
        out.scope = scope.as_ref().map(to_value).transpose()?;
    }
    if wants("prune") {
        let pack = build_prune_pack(&snapshot, &parsed.policy, parsed.options.as_of.as_deref())
            .map_err(bad)?;
        out.prune = Some(to_value(&pack)?);
    }
    if wants("viz")
        && let (Some(report), Some(scope)) = (&report, &scope)
    {
        out.viz = Some(compliance_overlay(report, scope, &parsed.policy));
    }
    if wants("evidence")
        && let (Some(report), Some(scope)) = (report, scope)
    {
        let bundle =
            build_evidence_bundle(&snapshot, &parsed.policy, report, scope, None).map_err(bad)?;
        out.evidence = Some(to_value(&bundle)?);
    }
    Ok(out)
}

/// Axum handler for `POST /api/v1/snapshots/{id}/segmentation`.
///
/// # Errors
/// Propagates [`ServerError`] from capability checks, snapshot lookup, or analysis.
#[cfg_attr(feature = "openapi", utoipa::path(
    post,
    path = "/api/v1/snapshots/{id}/segmentation",
    params(("id" = String, Path, description = "Snapshot identifier")),
    request_body = SegmentationApiRequest,
    responses(
        (status = 200, description = "PCI DSS / Purdue segmentation proofs, scope, prune pack, and evidence", body = SegmentationApiResponse),
        (status = 400, description = "Invalid policy, option, or view", body = hier_config_runtime::ErrorBody),
        (status = 404, description = "Unknown snapshot", body = hier_config_runtime::ErrorBody),
    ),
    tag = "Compliance"
))]
pub async fn post_segmentation(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(id): Path<String>,
    Json(req): Json<SegmentationApiRequest>,
) -> Result<Json<SegmentationApiResponse>, HttpError> {
    Ok(Json(run_segmentation_for_snapshot(
        &state.service(),
        &principal,
        &id,
        &req,
    )?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use tower::ServiceExt as _;

    use hier_config_runtime::datasets::load_snapshot_dir;

    use crate::auth::AuthConfig;
    use crate::http::build_router;
    use crate::mcp::{JsonRpcRequest, handle_mcp_request};
    use crate::registry::SnapshotRegistry;

    const POLICY: &str = r#"{"zones": [
        {"id": "CDE", "kind": "pci_cde", "selectors": ["prefix=10.10.50.0/24"]},
        {"id": "CORP", "selectors": ["prefix=10.10.10.0/24"]}]}"#;

    fn state() -> (Arc<AppState>, tempfile::TempDir) {
        let dir = tempfile::tempdir().expect("tempdir");
        let cfg_dir = dir.path().join("configs");
        std::fs::create_dir_all(&cfg_dir).expect("mkdir");
        std::fs::write(
            cfg_dir.join("store-rtr.cfg"),
            "hostname store-rtr\ninterface GigabitEthernet0/0\n ip address 10.10.50.1 255.255.255.0\n no shutdown\ninterface GigabitEthernet0/1\n ip address 10.10.10.1 255.255.255.0\n no shutdown\n",
        )
        .expect("write cfg");
        let ds = load_snapshot_dir("store", dir.path()).expect("load");
        let registry = Arc::new(SnapshotRegistry::new(None, None));
        registry.insert(ds);
        (
            Arc::new(AppState::new(registry, AuthConfig::default(), true)),
            dir,
        )
    }

    #[tokio::test]
    async fn post_segmentation_returns_leaks_scope_and_evidence() {
        let (state, _dir) = state();
        let body = format!(r#"{{"policy": {POLICY}, "as_of": "2026-06-01", "views": ["all"]}}"#);
        let req = Request::builder()
            .method("POST")
            .uri("/api/v1/snapshots/store/segmentation")
            .header("content-type", "application/json")
            .body(Body::from(body))
            .expect("request");
        let resp = build_router(state).oneshot(req).await.expect("oneshot");
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(resp.into_body(), 4 * 1024 * 1024)
            .await
            .expect("body");
        let out: Value = serde_json::from_slice(&bytes).expect("json");
        let checks: Vec<&str> = out["report"]["findings"]
            .as_array()
            .expect("findings")
            .iter()
            .filter_map(|f| f["check"].as_str())
            .collect();
        assert!(checks.contains(&"pci_inbound_contagion"), "{checks:?}");
        assert!(out["scope"]["assets"].is_array());
        assert!(out["prune"]["devices"].is_array());
        assert!(out["evidence"]["payload_sha256"].is_string());
        let overlay: ComplianceOverlay =
            serde_json::from_value(out["viz"].clone()).expect("viz overlay");
        let rtr = overlay
            .nodes
            .iter()
            .find(|n| n.node == "store-rtr")
            .expect("store-rtr overlay");
        assert!(rtr.pci_tier.is_some());
        assert!(rtr.findings > 0);
        assert!(rtr.max_severity.is_some());
    }

    #[tokio::test]
    async fn post_segmentation_rejects_bad_view_and_policy() {
        let (state, _dir) = state();
        for body in [
            format!(r#"{{"policy": {POLICY}, "views": ["bogus"]}}"#),
            r#"{"policy": {"zones": [{"id": "A", "kind": "nope"}]}}"#.to_string(),
        ] {
            let req = Request::builder()
                .method("POST")
                .uri("/api/v1/snapshots/store/segmentation")
                .header("content-type", "application/json")
                .body(Body::from(body))
                .expect("request");
            let resp = build_router(Arc::clone(&state))
                .oneshot(req)
                .await
                .expect("oneshot");
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        }
    }

    #[test]
    fn mcp_segmentation_audit_tool() {
        let (state, _dir) = state();
        let rpc = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(serde_json::json!(1)),
            method: "tools/call".to_string(),
            params: serde_json::json!({
                "name": "segmentation_audit",
                "arguments": {
                    "snapshot_id": "store",
                    "policy": serde_json::from_str::<Value>(POLICY).expect("policy"),
                    "as_of": "2026-06-01",
                    "views": ["scope"]
                }
            }),
        };
        let resp = handle_mcp_request(&state.service(), &Principal::local_default(false), &rpc);
        assert!(resp.error.is_none(), "{:?}", resp.error);
        let text = resp
            .result
            .as_ref()
            .and_then(|r| r["content"][0]["text"].as_str())
            .expect("text");
        let out: Value = serde_json::from_str(text).expect("json");
        assert!(out["scope"]["assets"].is_array());
        assert!(out.get("report").is_none());
    }
}
