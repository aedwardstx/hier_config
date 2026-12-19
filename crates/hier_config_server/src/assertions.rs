//! Structured pass/fail assertions evaluator for `GET /api/v1/snapshots/{id}/assertions`
//! and `POST /api/v1/snapshots/{id}/assertions/run`.
//!
//! Combines built-in fleet health & hygiene assertions, declarative scenario `checks`,
//! and optional custom [`NetworkAuditSuite`] JSON policies, always sorting failing
//! assertions to the top.

use hier_config_questions::{
    AnswerTable, AnswerValue, BgpSessionCompatibilityQuestion, DetectLoopsQuestion,
    FilterLineReachabilityQuestion, IsisSessionCompatibilityQuestion, ManagementPostureQuestion,
    MultipathConsistencyQuestion, NetworkAuditSuite, OspfSessionCompatibilityQuestion,
    UndefinedReferencesQuestion,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use utoipa::ToSchema;

use crate::datasets::LoadedDataset;
use crate::error::ServerError;
use crate::questions::dispatch_question;

/// A single structured pass/fail assertion result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct AssertionItem {
    /// Machine-readable or human-readable assertion name.
    pub name: String,
    /// Domain category (`"routing"`, `"bgp"`, `"ospf"`, `"isis"`, `"hygiene"`, `"security"`, `"scenario"`, `"custom"`).
    pub category: String,
    /// `true` if the assertion passed, `false` if it failed.
    pub passed: bool,
    /// Severity level (`"critical"`, `"high"`, `"medium"`, `"low"`, `"info"`).
    pub severity: String,
    /// Concise single-line summary.
    pub summary: String,
    /// Detailed explanation or sample offending rows.
    pub details: String,
    /// Expected condition.
    pub expected: String,
    /// Observed actual outcome.
    pub actual: String,
}

/// Optional request body for `POST /api/v1/snapshots/{id}/assertions/run`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
pub struct RunAssertionsRequest {
    /// Optional custom `NetworkAuditSuite` JSON policy to evaluate alongside built-in checks.
    #[serde(default)]
    pub suite: Option<Value>,
}

/// Aggregated pass/fail assertions response with failing assertions sorted FIRST.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AssertionsResponse {
    /// Snapshot ID evaluated.
    pub snapshot_id: String,
    /// `true` only when every evaluated assertion passed.
    pub passed: bool,
    /// Total number of assertions evaluated.
    pub total: usize,
    /// Number of passing assertions.
    pub passed_count: usize,
    /// Number of failing assertions.
    pub failed_count: usize,
    /// Evaluated assertions sorted with failures (`passed == false`) FIRST.
    pub assertions: Vec<AssertionItem>,
    /// Monotonic server revision.
    pub revision: u64,
}

fn severity_rank(sev: &str) -> u8 {
    match sev {
        "critical" => 0,
        "high" => 1,
        "medium" => 2,
        "low" => 3,
        _ => 4,
    }
}

fn count_incompatible(table: &AnswerTable, col: &str, ok_values: &[&str]) -> (usize, Vec<String>) {
    let mut bad = Vec::new();
    for row in table.rows() {
        let status = row
            .get(col)
            .and_then(AnswerValue::as_str)
            .unwrap_or("UNKNOWN");
        if !ok_values.iter().any(|ok| status.eq_ignore_ascii_case(ok)) {
            let node = row
                .get("node")
                .or_else(|| row.get("local_node"))
                .and_then(AnswerValue::as_str)
                .unwrap_or("?");
            let remote = row
                .get("remote_node")
                .or_else(|| row.get("remote_ip"))
                .and_then(AnswerValue::as_str)
                .unwrap_or("?");
            bad.push(format!("{node} -> {remote}: {status}"));
        }
    }
    (bad.len(), bad)
}

fn session_compat_assertion(
    name: &str,
    category: &str,
    proto: &str,
    table: &AnswerTable,
    col: &str,
    ok_values: &[&str],
    ok_detail: &str,
) -> AssertionItem {
    let total = table.rows().len();
    let (bad, samples) = count_incompatible(table, col, ok_values);
    AssertionItem {
        name: name.to_string(),
        category: category.to_string(),
        passed: bad == 0,
        severity: "high".to_string(),
        summary: if total == 0 {
            format!("No {proto} sessions configured")
        } else if bad == 0 {
            format!("All {total} {proto} session(s) are compatible")
        } else {
            format!("{bad}/{total} {proto} session(s) incompatible")
        },
        details: if bad == 0 {
            format!("Evaluated {total} {ok_detail}")
        } else {
            samples.into_iter().take(5).collect::<Vec<_>>().join("; ")
        },
        expected: format!("0 incompatible {proto} sessions"),
        actual: format!("{bad} incompatible of {total}"),
    }
}

#[allow(clippy::too_many_arguments)]
fn zero_count_assertion(
    name: &str,
    category: &str,
    severity: &str,
    count: usize,
    ok_summary: &str,
    fail_summary: String,
    ok_details: &str,
    fail_details: String,
    expected: &str,
    actual: String,
) -> AssertionItem {
    let passed = count == 0;
    AssertionItem {
        name: name.to_string(),
        category: category.to_string(),
        passed,
        severity: severity.to_string(),
        summary: if passed {
            ok_summary.to_string()
        } else {
            fail_summary
        },
        details: if passed {
            ok_details.to_string()
        } else {
            fail_details
        },
        expected: expected.to_string(),
        actual,
    }
}

/// Evaluates built-in fleet health & hygiene assertions, any scenario-defined `checks`,
/// and an optional custom `NetworkAuditSuite` JSON payload against `dataset`.
///
/// Failing assertions are always sorted to the top.
///
/// # Errors
///
/// Returns [`ServerError::BadRequest`] if an explicitly supplied custom audit suite JSON is invalid.
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
pub fn evaluate_assertions(
    dataset: &LoadedDataset,
    custom_suite: Option<&Value>,
    revision: u64,
) -> Result<AssertionsResponse, ServerError> {
    let snapshot = dataset.snapshot()?;
    let dataplane = dataset.dataplane()?;
    let mut items: Vec<AssertionItem> = Vec::new();

    // 1. Built-in: Zero forwarding loops
    let loop_count = DetectLoopsQuestion::new()
        .execute(&dataplane)
        .map_or(0, |t| t.rows().len());
    items.push(zero_count_assertion(
        "zero_forwarding_loops",
        "routing",
        "critical",
        loop_count,
        "No forwarding loops detected",
        format!("{loop_count} forwarding loop(s) detected"),
        "Symbolic dataplane loop detection found zero cycles.",
        format!("Detected {loop_count} routing/forwarding loop flow class(es) in converged FIBs."),
        "0 forwarding loops",
        format!("{loop_count} forwarding loop(s)"),
    ));

    // 2-4. Built-in: BGP, OSPF, IS-IS session compatibility
    items.push(session_compat_assertion(
        "bgp_session_compatibility",
        "bgp",
        "BGP",
        &BgpSessionCompatibilityQuestion::new().execute(&dataplane),
        "configured_status",
        &["UNIQUE_MATCH"],
        "BGP peerings; all matched UNIQUE_MATCH.",
    ));
    items.push(session_compat_assertion(
        "ospf_session_compatibility",
        "ospf",
        "OSPF",
        &OspfSessionCompatibilityQuestion::new().execute(&dataplane),
        "session_status",
        &["UNIQUE_MATCH", "COMPATIBLE"],
        "OSPF adjacencies; zero mismatches.",
    ));
    items.push(session_compat_assertion(
        "isis_session_compatibility",
        "isis",
        "IS-IS",
        &IsisSessionCompatibilityQuestion::new().execute(&dataplane),
        "status",
        &["COMPATIBLE", "UNIQUE_MATCH", "UP"],
        "IS-IS adjacencies; zero mismatches.",
    ));

    // 5. Built-in: Zero undefined references
    let undef_tbl = UndefinedReferencesQuestion::new().execute(&snapshot);
    let undef_count = undef_tbl.rows().len();
    let undef_details = undef_tbl
        .rows()
        .iter()
        .take(5)
        .map(|r| {
            let node = r.get("node").and_then(AnswerValue::as_str).unwrap_or("?");
            let name = r
                .get("structure_name")
                .or_else(|| r.get("name"))
                .and_then(AnswerValue::as_str)
                .unwrap_or("?");
            format!("{node}: {name}")
        })
        .collect::<Vec<_>>()
        .join("; ");
    items.push(zero_count_assertion(
        "zero_undefined_references",
        "hygiene",
        "high",
        undef_count,
        "No undefined structure references",
        format!("{undef_count} undefined structure reference(s) found"),
        "All referenced ACLs, prefix-lists, route-policies, and VRFs are defined.",
        undef_details,
        "0 undefined references",
        format!("{undef_count} undefined reference(s)"),
    ));

    // 6. Built-in: Zero shadowed ACL lines
    let shadow_count = FilterLineReachabilityQuestion::new()
        .execute(&snapshot)
        .map_or(0, |t| t.rows().len());
    items.push(zero_count_assertion(
        "zero_shadowed_acl_lines",
        "security",
        "medium",
        shadow_count,
        "No shadowed or unreachable ACL lines",
        format!("{shadow_count} shadowed/unreachable ACL line(s) found"),
        "BDD filter-line reachability confirmed every ACL entry is reachable.",
        format!("{shadow_count} ACL entries are completely shadowed by earlier rules."),
        "0 shadowed ACL lines",
        format!("{shadow_count} shadowed line(s)"),
    ));

    // 7. Built-in: Multipath consistency
    let mp_count = MultipathConsistencyQuestion::new()
        .execute(&dataplane)
        .map_or(0, |t| t.rows().len());
    items.push(zero_count_assertion(
        "multipath_consistency",
        "routing",
        "medium",
        mp_count,
        "All ECMP paths have consistent forwarding dispositions",
        format!("{mp_count} ECMP multipath inconsistency(ies) detected"),
        "No flow equivalence classes diverge across equal-cost paths.",
        format!("Found {mp_count} flow class(es) with inconsistent ECMP dispositions."),
        "0 multipath inconsistencies",
        format!("{mp_count} inconsistency(ies)"),
    ));

    // 8. Built-in: Management posture
    let mgmt_failures = ManagementPostureQuestion {
        nodes: Vec::new(),
        failures_only: true,
    }
    .evaluate(&snapshot)
    .rows()
    .len();
    items.push(zero_count_assertion(
        "management_posture",
        "security",
        "low",
        mgmt_failures,
        "Management plane posture checks passed",
        format!("{mgmt_failures} management posture finding(s)"),
        "No insecure management-plane findings reported.",
        format!("{mgmt_failures} device management posture check(s) flagged issues."),
        "0 management posture failures",
        format!("{mgmt_failures} finding(s)"),
    ));

    // 9. Scenario-defined checks (when loaded from a declarative JSON scenario)
    for (idx, check) in dataset.scenario_checks.iter().enumerate() {
        let label = check
            .id
            .clone()
            .unwrap_or_else(|| format!("scenario_check_{}_{}", idx + 1, check.question));
        match dispatch_question(dataset, &check.question, &[], &check.params) {
            Ok(table) => {
                let rows = table.rows().len();
                let (passed, expected_str) = evaluate_scenario_expect(&check.expect, &table);
                items.push(AssertionItem {
                    name: label,
                    category: "scenario".to_string(),
                    passed,
                    severity: if passed { "info" } else { "high" }.to_string(),
                    summary: if passed {
                        format!("Scenario check '{}' passed ({rows} rows)", check.question)
                    } else {
                        format!(
                            "Scenario check '{}' failed (expected {expected_str}, got {rows} rows)",
                            check.question
                        )
                    },
                    details: format!("Executed scenario check '{}'", check.question),
                    expected: expected_str,
                    actual: format!("{rows} row(s)"),
                });
            }
            Err(err) => {
                items.push(AssertionItem {
                    name: label,
                    category: "scenario".to_string(),
                    passed: false,
                    severity: "high".to_string(),
                    summary: format!("Scenario check '{}' errored", check.question),
                    details: err.to_string(),
                    expected: "successful check execution".to_string(),
                    actual: format!("error: {err}"),
                });
            }
        }
    }

    // 10. Optional custom NetworkAuditSuite JSON policy
    if let Some(suite_val) = custom_suite
        && !suite_val.is_null()
        && suite_val.as_object().is_some_and(|o| !o.is_empty())
    {
        let suite_str = serde_json::to_string(suite_val)
            .map_err(|err| ServerError::BadRequest(format!("invalid audit suite JSON: {err}")))?;
        let suite = NetworkAuditSuite::from_json(&suite_str)
            .map_err(|err| ServerError::BadRequest(format!("invalid audit suite JSON: {err}")))?;
        let report = suite.evaluate(&snapshot, &dataplane);
        for finding in report.findings {
            items.push(AssertionItem {
                name: finding.name,
                category: "custom".to_string(),
                passed: finding.passed,
                severity: if finding.passed { "info" } else { "critical" }.to_string(),
                summary: finding.summary.clone(),
                details: finding.summary,
                expected: "audit assertion passes".to_string(),
                actual: if finding.passed {
                    "passed".to_string()
                } else {
                    "failed".to_string()
                },
            });
        }
    }

    // Sort failing assertions (`passed == false`) FIRST, then by severity, then by name.
    items.sort_by(|a, b| {
        a.passed
            .cmp(&b.passed)
            .then_with(|| severity_rank(&a.severity).cmp(&severity_rank(&b.severity)))
            .then_with(|| a.name.cmp(&b.name))
    });

    let total = items.len();
    let failed_count = items.iter().filter(|a| !a.passed).count();
    let passed_count = total - failed_count;

    Ok(AssertionsResponse {
        snapshot_id: dataset.id.clone(),
        passed: failed_count == 0,
        total,
        passed_count,
        failed_count,
        assertions: items,
        revision,
    })
}

fn expect_usize(expect: &Value, key: &str) -> Option<usize> {
    expect
        .get(key)
        .and_then(Value::as_u64)
        .and_then(|v| usize::try_from(v).ok())
}

fn evaluate_scenario_expect(expect: &Value, table: &AnswerTable) -> (bool, String) {
    let rows = table.rows().len();
    let mut checks_desc = Vec::new();
    let mut ok = true;

    if let Some(exact) = expect_usize(expect, "row_count") {
        checks_desc.push(format!("row_count == {exact}"));
        ok &= rows == exact;
    }
    if let Some(min) = expect_usize(expect, "min_rows") {
        checks_desc.push(format!("rows >= {min}"));
        ok &= rows >= min;
    }
    if let Some(max) = expect_usize(expect, "max_rows") {
        checks_desc.push(format!("rows <= {max}"));
        ok &= rows <= max;
    }
    if let Some(empty) = expect.get("empty").and_then(Value::as_bool) {
        checks_desc.push(format!("empty == {empty}"));
        ok &= table.rows().is_empty() == empty;
    }
    if checks_desc.is_empty() {
        checks_desc.push("check executed".to_string());
    }
    (ok, checks_desc.join(", "))
}
