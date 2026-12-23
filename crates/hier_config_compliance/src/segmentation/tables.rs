//! Shared request parsing, answer tables, and assertion for every segmentation
//! surface (runtime questions, CLI, REST, MCP).

use hier_config_questions_core::{
    AnswerColumn, AnswerColumnType, AnswerRow, AnswerTable, AnswerValue, AssertionResult,
};
use serde_json::Value;

use super::prune::SegmentationPrunePack;
use super::report::{SegmentationReport, findings_to_answer_table};
use super::scope::PciScopeReport;
use super::{
    SegmentationCheck, SegmentationError, SegmentationOptions, Severity, ZoneConduitPolicy,
};

/// Parsed segmentation request (`policy` plus audit options) from a JSON params object.
#[derive(Debug, Clone)]
pub struct SegmentationRequest {
    /// Zone/conduit policy.
    pub policy: ZoneConduitPolicy,
    /// Audit options.
    pub options: SegmentationOptions,
}

fn str_list(params: &Value, key: &str) -> Vec<String> {
    match params.get(key) {
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(Value::as_str)
            .map(ToString::to_string)
            .collect(),
        Some(Value::String(s)) => s
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .collect(),
        _ => Vec::new(),
    }
}

impl SegmentationRequest {
    /// Parses `{policy, as_of, checks, failover, max_failure_scenarios, min_severity}`.
    ///
    /// `policy` may be an inline JSON object or a JSON-encoded string.
    ///
    /// # Errors
    /// Returns [`SegmentationError::Policy`] / [`SegmentationError::Analysis`] for a
    /// missing or malformed policy or unknown option values.
    pub fn from_params(params: &Value) -> Result<Self, SegmentationError> {
        let policy = match params.get("policy") {
            Some(Value::String(text)) => ZoneConduitPolicy::from_json(text)?,
            Some(v @ Value::Object(_)) => ZoneConduitPolicy::from_value(v.clone())?,
            _ => {
                return Err(SegmentationError::Analysis(
                    "segmentation questions require a 'policy' zone/conduit document \
                     (inline object or JSON string)"
                        .to_string(),
                ));
            }
        };
        let mut checks = Vec::new();
        for raw in str_list(params, "checks") {
            checks.push(raw.parse::<SegmentationCheck>().map_err(|_| {
                SegmentationError::Analysis(format!("unknown segmentation check '{raw}'"))
            })?);
        }
        let min_severity = match params.get("min_severity").and_then(Value::as_str) {
            Some(raw) => raw
                .parse::<Severity>()
                .map_err(|_| SegmentationError::Analysis(format!("unknown severity '{raw}'")))?,
            None => Severity::Info,
        };
        let options = SegmentationOptions {
            as_of: params
                .get("as_of")
                .and_then(Value::as_str)
                .map(ToString::to_string),
            checks,
            failover: params
                .get("failover")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            max_failure_scenarios: params
                .get("max_failure_scenarios")
                .and_then(Value::as_u64)
                .and_then(|v| usize::try_from(v).ok()),
            min_severity,
        };
        Ok(Self { policy, options })
    }
}

fn cols(spec: &[(&str, AnswerColumnType)]) -> Vec<AnswerColumn> {
    spec.iter()
        .map(|(n, t)| AnswerColumn::new(*n, *t))
        .collect()
}

fn list(items: &[String]) -> AnswerValue {
    AnswerValue::List(
        items
            .iter()
            .map(|s| AnswerValue::from(s.as_str()))
            .collect(),
    )
}

/// Pairwise isolation proofs as an [`AnswerTable`] (`segmentation_proofs`).
#[must_use]
pub fn proofs_to_answer_table(report: &SegmentationReport) -> AnswerTable {
    let rows = report
        .proofs
        .iter()
        .map(|p| {
            AnswerRow::new()
                .with_value("src_zone", p.src_zone.as_str())
                .with_value("dst_zone", p.dst_zone.as_str())
                .with_value("family", p.family.as_str())
                .with_value("status", p.status.as_str())
                .with_value("start_count", p.start_count)
                .with_value("witness_count", p.witness_count)
        })
        .collect();
    AnswerTable::new(
        "segmentation_proofs",
        cols(&[
            ("src_zone", AnswerColumnType::String),
            ("dst_zone", AnswerColumnType::String),
            ("family", AnswerColumnType::String),
            ("status", AnswerColumnType::String),
            ("start_count", AnswerColumnType::Integer),
            ("witness_count", AnswerColumnType::Integer),
        ]),
    )
    .with_rows(rows)
}

/// Scope classification as an [`AnswerTable`] (`pci_scope`).
#[must_use]
pub fn scope_to_answer_table(scope: &PciScopeReport) -> AnswerTable {
    let rows = scope
        .assets
        .iter()
        .map(|a| {
            let kind = match a.kind {
                super::ScopeAssetKind::Zone => "zone",
                super::ScopeAssetKind::Device => "device",
                super::ScopeAssetKind::Host => "host",
                super::ScopeAssetKind::SecurityService => "security_service",
            };
            AnswerRow::new()
                .with_value("asset", a.asset.as_str())
                .with_value("kind", kind)
                .with_value("tier", a.tier.as_str())
                .with_value("zones", list(&a.zones))
                .with_value("reasons", list(&a.reasons))
        })
        .collect();
    AnswerTable::new(
        "pci_scope",
        cols(&[
            ("asset", AnswerColumnType::String),
            ("kind", AnswerColumnType::String),
            ("tier", AnswerColumnType::String),
            ("zones", AnswerColumnType::List),
            ("reasons", AnswerColumnType::List),
        ]),
    )
    .with_rows(rows)
}

/// Ranked Scope-Reduction Optimizer candidates as an [`AnswerTable`] (`scope_reduction`).
#[must_use]
pub fn candidates_to_answer_table(scope: &PciScopeReport) -> AnswerTable {
    let rows = scope
        .candidates
        .iter()
        .map(|c| {
            AnswerRow::new()
                .with_value("rank", c.rank)
                .with_value("zone", c.zone.as_str())
                .with_value("action", c.action.as_str())
                .with_value("containment_points", list(&c.containment_points))
                .with_value("conduits", list(&c.conduits))
                .with_value("assets_removed", c.assets_removed)
                .with_value("rule_churn", c.rule_churn)
                .with_value("score_milli", c.score_milli)
                .with_value("detail", c.detail.as_str())
        })
        .collect();
    AnswerTable::new(
        "scope_reduction",
        cols(&[
            ("rank", AnswerColumnType::Integer),
            ("zone", AnswerColumnType::String),
            ("action", AnswerColumnType::String),
            ("containment_points", AnswerColumnType::List),
            ("conduits", AnswerColumnType::List),
            ("assets_removed", AnswerColumnType::Integer),
            ("rule_churn", AnswerColumnType::Integer),
            ("score_milli", AnswerColumnType::Integer),
            ("detail", AnswerColumnType::String),
        ]),
    )
    .with_rows(rows)
}

/// Prune pack as an [`AnswerTable`] (`segmentation_prune_pack`), one row per device.
#[must_use]
pub fn prune_pack_to_answer_table(pack: &SegmentationPrunePack) -> AnswerTable {
    let rows = pack
        .devices
        .iter()
        .map(|d| {
            let removed: Vec<String> = d
                .removed
                .iter()
                .map(|r| format!("{} {}[{}] ← {}", r.family, r.acl, r.index, r.conduit))
                .collect();
            AnswerRow::new()
                .with_value("device", d.device.as_str())
                .with_value("platform", d.platform.as_str())
                .with_value("removed", list(&removed))
                .with_value("remediation", list(&d.remediation))
                .with_value("rollback", list(&d.rollback))
        })
        .collect();
    AnswerTable::new(
        "segmentation_prune_pack",
        cols(&[
            ("device", AnswerColumnType::String),
            ("platform", AnswerColumnType::String),
            ("removed", AnswerColumnType::List),
            ("remediation", AnswerColumnType::List),
            ("rollback", AnswerColumnType::List),
        ]),
    )
    .with_rows(rows)
}

/// `segmentation_compliant` assertion: passes when no finding is at or above
/// `fail_on` severity (default `high`).
#[must_use]
pub fn assert_segmentation_compliant(
    report: &SegmentationReport,
    fail_on: Severity,
) -> AssertionResult {
    const NAME: &str = "assert_segmentation_compliant";
    let table = findings_to_answer_table(report);
    let failing: Vec<AnswerRow> = report
        .findings
        .iter()
        .zip(table.rows())
        .filter(|(f, _)| f.severity >= fail_on)
        .map(|(_, r)| r.clone())
        .collect();
    if failing.is_empty() {
        AssertionResult::pass(
            NAME,
            format!(
                "no segmentation findings at or above {} across {} zone-pair proofs",
                fail_on.as_str(),
                report.proofs.len()
            ),
        )
    } else {
        AssertionResult::fail(
            NAME,
            format!(
                "{} segmentation finding(s) at or above {}",
                failing.len(),
                fail_on.as_str()
            ),
            failing,
        )
    }
}
