//! Dedicated REST API handler and DTOs for Semantic Compliance Workflows
//! (`POST /api/v1/compliance/analyze`).

use std::collections::BTreeSet;

use axum::Json;
use axum::extract::Extension;
use hier_config_compliance::{
    ComplianceAnalyzeOptions, ComplianceRiskTier, IntermediateStepReport, ResidualDiff,
    SafeReorderingPlan, SemanticCompliancePlan, TagConfinementContract, TagConfinementReport,
    compliance_platform_slug, parse_compliance_platform,
};
use hier_config_ir::SemanticDiff;
use hier_config_questions_core::EpistemicVerdict;
use hier_config_runtime::{Capability, Principal, ServerError};
use serde::{Deserialize, Serialize};
#[cfg(feature = "openapi")]
use utoipa::ToSchema;

use crate::error::HttpError;

/// Optional tag-confinement contract attached to a compliance analysis request.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct TagConfinementContractDto {
    /// Logical tag name being audited (e.g. `"ntp"`).
    pub tag: String,
    /// Allowed `NeutralConfig` domains (when non-empty, mutations outside this set fail).
    #[serde(default)]
    pub allowed_domains: Vec<String>,
    /// Explicitly forbidden `NeutralConfig` domains.
    #[serde(default)]
    pub forbidden_domains: Vec<String>,
}

/// Request body for `POST /api/v1/compliance/analyze`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct ComplianceAnalyzeRequest {
    /// Vendor platform slug or alias (e.g. `"cisco_ios"`, `"arista_eos"`, `"juniper_junos"`).
    pub platform: String,
    /// Running configuration text (`S_0`).
    pub running_text: String,
    /// Intended target configuration text.
    pub intended_text: String,
    /// Optional include tags for tag-filtered remediation.
    #[serde(default)]
    pub include_tags: Vec<String>,
    /// Optional exclude tags for tag-filtered remediation.
    #[serde(default)]
    pub exclude_tags: Vec<String>,
    /// Enable stepwise intermediate trajectory evaluation (`S_0 -> S_1 -> ... -> S_k`).
    #[serde(default)]
    pub stepwise: bool,
    /// Enable Phase 5 topological safe reordering when hazards are detected.
    #[serde(default)]
    pub reorder: bool,
    /// Optional domain confinement contract to verify against `change_delta`.
    #[serde(default)]
    pub confinement: Option<TagConfinementContractDto>,
}

/// Structured JSON response for `POST /api/v1/compliance/analyze`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct ComplianceAnalyzeResponse {
    /// Canonical vendor platform slug.
    pub platform: String,
    /// Minimal CLI remediation lines.
    pub remediation_lines: Vec<String>,
    /// Minimal CLI rollback lines.
    pub rollback_lines: Vec<String>,
    /// Semantic diff between `running` and `future` (`running -> future`).
    #[cfg_attr(feature = "openapi", schema(value_type = Object))]
    pub change_delta: SemanticDiff,
    /// Semantic diff between `future` and `intended` (`future -> intended`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(value_type = Option<Object>))]
    pub convergence_gap: Option<SemanticDiff>,
    /// Semantic diff between `running` and `post_rollback` (`running -> post_rollback`).
    #[cfg_attr(feature = "openapi", schema(value_type = Object))]
    pub rollback_drift: SemanticDiff,
    /// Unmodeled residual delta between `running.residual` and `future.residual`.
    #[cfg_attr(feature = "openapi", schema(value_type = Object))]
    pub residual_delta: ResidualDiff,
    /// Epistemic confidence verdict (`proven`, `conditional`, `unverifiable`).
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub epistemic_verdict: EpistemicVerdict,
    /// Structured risk tier (`tier0..tier4`).
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub risk_tier: ComplianceRiskTier,
    /// Distinct mutated `NeutralConfig` domains.
    pub mutated_domains: Vec<String>,
    /// Optional tag-confinement verification report.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(value_type = Option<Object>))]
    pub confinement_report: Option<TagConfinementReport>,
    /// Optional stepwise intermediate trajectory reports (`S_0..S_k`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[cfg_attr(feature = "openapi", schema(value_type = Vec<Object>))]
    pub intermediate_steps: Vec<IntermediateStepReport>,
    /// Optional Phase 5 safe reordering plan.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(value_type = Option<Object>))]
    pub safe_reordering: Option<SafeReorderingPlan>,
}

/// Core execution logic shared by REST (`POST /api/v1/compliance/analyze`) and MCP (`analyze_compliance`).
///
/// # Errors
/// Returns [`ServerError::Forbidden`] if `principal` lacks [`Capability::ReadOnly`], or
/// [`ServerError::BadRequest`] if the platform or configuration text is invalid.
pub fn analyze_compliance(
    principal: &Principal,
    req: &ComplianceAnalyzeRequest,
) -> Result<ComplianceAnalyzeResponse, ServerError> {
    principal.require(Capability::ReadOnly)?;

    let platform = parse_compliance_platform(&req.platform)
        .map_err(|err| ServerError::BadRequest(err.to_string()))?;

    let opts = ComplianceAnalyzeOptions {
        include_tags: req.include_tags.clone(),
        exclude_tags: req.exclude_tags.clone(),
        stepwise: req.stepwise,
        reorder: req.reorder,
        ..ComplianceAnalyzeOptions::default()
    };

    let plan = SemanticCompliancePlan::analyze_with_options(
        &req.running_text,
        &req.intended_text,
        platform,
        &opts,
    )
    .map_err(|err| ServerError::BadRequest(err.to_string()))?;

    let confinement_report = req.confinement.as_ref().map(|dto| {
        let contract = TagConfinementContract {
            tag: dto.tag.clone(),
            allowed_domains: dto.allowed_domains.iter().cloned().collect::<BTreeSet<_>>(),
            forbidden_domains: dto
                .forbidden_domains
                .iter()
                .cloned()
                .collect::<BTreeSet<_>>(),
        };
        plan.verify_tag_confinement(&contract)
    });

    let mutated_domains = plan.mutated_domains().into_iter().collect();

    Ok(ComplianceAnalyzeResponse {
        platform: compliance_platform_slug(plan.platform).to_string(),
        remediation_lines: plan.remediation_lines,
        rollback_lines: plan.rollback_lines,
        change_delta: plan.change_delta,
        convergence_gap: plan.convergence_gap,
        rollback_drift: plan.rollback_drift,
        residual_delta: plan.residual_delta,
        epistemic_verdict: plan.epistemic_verdict,
        risk_tier: plan.risk_tier,
        mutated_domains,
        confinement_report,
        intermediate_steps: plan.intermediate_steps,
        safe_reordering: plan.safe_reordering,
    })
}

/// Axum handler for `POST /api/v1/compliance/analyze`.
///
/// # Errors
/// Propagates [`ServerError`] from [`analyze_compliance`].
#[cfg_attr(feature = "openapi", utoipa::path(
    post,
    path = "/api/v1/compliance/analyze",
    request_body = ComplianceAnalyzeRequest,
    responses(
        (status = 200, description = "Semantic Compliance Diamond, trajectory, and safe reordering report", body = ComplianceAnalyzeResponse),
        (status = 400, description = "Invalid platform or configuration text", body = hier_config_runtime::ErrorBody),
    ),
    tag = "Compliance"
))]
pub async fn post_compliance_analyze(
    Extension(principal): Extension<Principal>,
    Json(req): Json<ComplianceAnalyzeRequest>,
) -> Result<Json<ComplianceAnalyzeResponse>, HttpError> {
    Ok(Json(analyze_compliance(&principal, &req)?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::AuthConfig;
    use crate::http::build_router;
    use crate::registry::{AppState, SnapshotRegistry};
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use std::sync::Arc;
    use tower::ServiceExt;

    #[tokio::test]
    async fn post_compliance_analyze_endpoint_returns_diamond_and_confinement() {
        let state = Arc::new(AppState::new(
            Arc::new(SnapshotRegistry::new(None, None)),
            AuthConfig::default(),
            false,
        ));
        let app = build_router(state);

        let payload = serde_json::json!({
            "platform": "cisco_ios",
            "running_text": "hostname edge-1\nntp server 10.0.0.1\n",
            "intended_text": "hostname edge-1\nntp server 10.0.0.1\nntp server 192.0.2.123\n",
            "stepwise": true,
            "reorder": false,
            "confinement": {
                "tag": "ntp",
                "allowed_domains": ["management"],
                "forbidden_domains": ["routing", "security"]
            }
        });

        let req = Request::builder()
            .method("POST")
            .uri("/api/v1/compliance/analyze")
            .header("content-type", "application/json")
            .body(Body::from(payload.to_string()))
            .expect("build request");

        let resp = app.oneshot(req).await.expect("send request");
        assert_eq!(resp.status(), StatusCode::OK);

        let body = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .expect("read body");
        let parsed: ComplianceAnalyzeResponse =
            serde_json::from_slice(&body).expect("parse compliance response");

        assert_eq!(parsed.platform, "cisco_ios");
        assert_eq!(
            parsed.risk_tier,
            ComplianceRiskTier::Tier1ManagementCosmetic
        );
        assert_eq!(parsed.epistemic_verdict, EpistemicVerdict::Proven);
        assert!(!parsed.change_delta.is_empty());
        assert!(parsed.rollback_drift.is_empty());
        assert_eq!(
            parsed.convergence_gap.as_ref().map(SemanticDiff::is_empty),
            Some(true)
        );
        let confinement = parsed.confinement_report.expect("confinement report");
        assert!(confinement.passed);
        assert_eq!(parsed.intermediate_steps.len(), 1);
    }

    #[test]
    fn analyze_compliance_rejects_unknown_platform() {
        let principal = Principal {
            subject: "tester".to_string(),
            capability: Capability::ReadOnly,
            groups: Vec::new(),
        };
        let req = ComplianceAnalyzeRequest {
            platform: "nonexistent_os".to_string(),
            running_text: "hostname r1\n".to_string(),
            intended_text: "hostname r1\n".to_string(),
            include_tags: Vec::new(),
            exclude_tags: Vec::new(),
            stepwise: false,
            reorder: false,
            confinement: None,
        };
        let err = analyze_compliance(&principal, &req).expect_err("invalid platform");
        assert!(matches!(err, ServerError::BadRequest(_)));
    }
}
