//! Roadmap 2.11 PCI DSS / Purdue segmentation questions over the full snapshot.

use hier_config_compliance::segmentation::{
    SegmentationRequest, Severity, assert_segmentation_compliant, build_prune_pack,
    candidates_to_answer_table, findings_to_answer_table, proofs_to_answer_table,
    prune_pack_to_answer_table, run_pci_scope, run_segmentation_audit, scope_to_answer_table,
};
use hier_config_questions_core::{AnswerTable, AssertionResult};
use hier_config_topology::NetworkSnapshot;
use serde_json::Value;

use crate::error::ServerError;

/// Segmentation question slugs (each requires a `policy` parameter).
pub(super) const SEGMENTATION_QUESTIONS: &[&str] = &[
    "pci_scope",
    "scope_reduction",
    "segmentation_audit",
    "segmentation_proofs",
    "segmentation_prune_pack",
];

pub(super) fn is_segmentation_question(q: &str) -> bool {
    SEGMENTATION_QUESTIONS.contains(&q)
}

fn bad(err: impl std::fmt::Display) -> ServerError {
    ServerError::BadRequest(err.to_string())
}

/// Executes one segmentation question. Always evaluates the whole snapshot: isolation
/// proofs over a partial fleet would be unsound.
pub(super) fn dispatch_segmentation_question(
    q: &str,
    snapshot: &NetworkSnapshot,
    params: &Value,
) -> Result<AnswerTable, ServerError> {
    let req = SegmentationRequest::from_params(params).map_err(bad)?;
    match q {
        "segmentation_audit" | "segmentation_proofs" => {
            let report =
                run_segmentation_audit(snapshot, &req.policy, &req.options).map_err(bad)?;
            Ok(if q == "segmentation_audit" {
                findings_to_answer_table(&report)
            } else {
                proofs_to_answer_table(&report)
            })
        }
        "pci_scope" | "scope_reduction" => {
            let scope = run_pci_scope(snapshot, &req.policy, &req.options).map_err(bad)?;
            Ok(if q == "pci_scope" {
                scope_to_answer_table(&scope)
            } else {
                candidates_to_answer_table(&scope)
            })
        }
        "segmentation_prune_pack" => {
            let pack = build_prune_pack(snapshot, &req.policy, req.options.as_of.as_deref())
                .map_err(bad)?;
            Ok(prune_pack_to_answer_table(&pack))
        }
        other => Err(ServerError::BadRequest(format!(
            "unsupported segmentation question '{other}'"
        ))),
    }
}

/// `segmentation_compliant` assertion kind (`fail_on` severity, default `high`).
pub(super) fn segmentation_compliant(
    snapshot: &NetworkSnapshot,
    params: &Value,
) -> AssertionResult {
    const NAME: &str = "assert_segmentation_compliant";
    let fail_on = params
        .get("fail_on")
        .and_then(Value::as_str)
        .and_then(|s| s.parse::<Severity>().ok())
        .unwrap_or(Severity::High);
    match SegmentationRequest::from_params(params)
        .and_then(|req| run_segmentation_audit(snapshot, &req.policy, &req.options))
    {
        Ok(report) => assert_segmentation_compliant(&report, fail_on),
        Err(err) => AssertionResult::fail(NAME, err.to_string(), Vec::new()),
    }
}
