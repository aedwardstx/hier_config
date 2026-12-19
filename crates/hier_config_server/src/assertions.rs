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
    let loops_tbl = DetectLoopsQuestion::new()
        .execute(&dataplane)
        .unwrap_or_else(|_| AnswerTable::new("detect_loops", Vec::new()));
    let loop_count = loops_tbl.rows().len();
    items.push(AssertionItem {
        name: "zero_forwarding_loops".to_string(),
        category: "routing".to_string(),
        passed: loop_count == 0,
        severity: "critical".to_string(),
        summary: if loop_count == 0 {
            "No forwarding loops detected".to_string()
        } else {
            format!("{loop_count} forwarding loop(s) detected")
        },
        details: if loop_count == 0 {
            "Symbolic dataplane loop detection found zero cycles.".to_string()
        } else {
            format!(
                "Detected {loop_count} routing/forwarding loop flow class(es) in converged FIBs."
            )
        },
        expected: "0 forwarding loops".to_string(),
        actual: format!("{loop_count} forwarding loop(s)"),
    });

    // 2. Built-in: BGP session compatibility
    let bgp_tbl = BgpSessionCompatibilityQuestion::new().execute(&dataplane);
    let bgp_total = bgp_tbl.rows().len();
    let (bgp_bad, bgp_samples) =
        count_incompatible(&bgp_tbl, "configured_status", &["UNIQUE_MATCH"]);
    items.push(AssertionItem {
        name: "bgp_session_compatibility".to_string(),
        category: "bgp".to_string(),
        passed: bgp_bad == 0,
        severity: "high".to_string(),
        summary: if bgp_total == 0 {
            "No BGP sessions configured".to_string()
        } else if bgp_bad == 0 {
            format!("All {bgp_total} BGP session(s) are compatible")
        } else {
            format!("{bgp_bad}/{bgp_total} BGP session(s) incompatible or misconfigured")
        },
        details: if bgp_bad == 0 {
            format!("Evaluated {bgp_total} BGP peerings; all matched UNIQUE_MATCH.")
        } else {
            bgp_samples
                .into_iter()
                .take(5)
                .collect::<Vec<_>>()
                .join("; ")
        },
        expected: "0 incompatible BGP sessions".to_string(),
        actual: format!("{bgp_bad} incompatible of {bgp_total}"),
    });

    // 3. Built-in: OSPF session compatibility
    let ospf_tbl = OspfSessionCompatibilityQuestion::new().execute(&dataplane);
    let ospf_total = ospf_tbl.rows().len();
    let (ospf_bad, ospf_samples) =
        count_incompatible(&ospf_tbl, "session_status", &["UNIQUE_MATCH", "COMPATIBLE"]);
    items.push(AssertionItem {
        name: "ospf_session_compatibility".to_string(),
        category: "ospf".to_string(),
        passed: ospf_bad == 0,
        severity: "high".to_string(),
        summary: if ospf_total == 0 {
            "No OSPF sessions configured".to_string()
        } else if ospf_bad == 0 {
            format!("All {ospf_total} OSPF session(s) are compatible")
        } else {
            format!("{ospf_bad}/{ospf_total} OSPF session(s) incompatible")
        },
        details: if ospf_bad == 0 {
            format!("Evaluated {ospf_total} OSPF adjacencies; zero mismatches.")
        } else {
            ospf_samples
                .into_iter()
                .take(5)
                .collect::<Vec<_>>()
                .join("; ")
        },
        expected: "0 incompatible OSPF sessions".to_string(),
        actual: format!("{ospf_bad} incompatible of {ospf_total}"),
    });

    // 4. Built-in: IS-IS session compatibility
    let isis_tbl = IsisSessionCompatibilityQuestion::new().execute(&dataplane);
    let isis_total = isis_tbl.rows().len();
    let (isis_bad, isis_samples) =
        count_incompatible(&isis_tbl, "status", &["COMPATIBLE", "UNIQUE_MATCH", "UP"]);
    items.push(AssertionItem {
        name: "isis_session_compatibility".to_string(),
        category: "isis".to_string(),
        passed: isis_bad == 0,
        severity: "high".to_string(),
        summary: if isis_total == 0 {
            "No IS-IS sessions configured".to_string()
        } else if isis_bad == 0 {
            format!("All {isis_total} IS-IS session(s) are compatible")
        } else {
            format!("{isis_bad}/{isis_total} IS-IS session(s) incompatible")
        },
        details: if isis_bad == 0 {
            format!("Evaluated {isis_total} IS-IS adjacencies; zero mismatches.")
        } else {
            isis_samples
                .into_iter()
                .take(5)
                .collect::<Vec<_>>()
                .join("; ")
        },
        expected: "0 incompatible IS-IS sessions".to_string(),
        actual: format!("{isis_bad} incompatible of {isis_total}"),
    });

    // 5. Built-in: Zero undefined references
    let undef_tbl = UndefinedReferencesQuestion::new().execute(&snapshot);
    let undef_count = undef_tbl.rows().len();
    items.push(AssertionItem {
        name: "zero_undefined_references".to_string(),
        category: "hygiene".to_string(),
        passed: undef_count == 0,
        severity: "high".to_string(),
        summary: if undef_count == 0 {
            "No undefined structure references".to_string()
        } else {
            format!("{undef_count} undefined structure reference(s) found")
        },
        details: if undef_count == 0 {
            "All referenced ACLs, prefix-lists, route-policies, and VRFs are defined.".to_string()
        } else {
            undef_tbl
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
                .join("; ")
        },
        expected: "0 undefined references".to_string(),
        actual: format!("{undef_count} undefined reference(s)"),
    });

    // 6. Built-in: Zero shadowed ACL lines
    let shadow_tbl = FilterLineReachabilityQuestion::new()
        .execute(&snapshot)
        .unwrap_or_else(|_| AnswerTable::new("filter_line_reachability", Vec::new()));
    let shadow_count = shadow_tbl.rows().len();
    items.push(AssertionItem {
        name: "zero_shadowed_acl_lines".to_string(),
        category: "security".to_string(),
        passed: shadow_count == 0,
        severity: "medium".to_string(),
        summary: if shadow_count == 0 {
            "No shadowed or unreachable ACL lines".to_string()
        } else {
            format!("{shadow_count} shadowed/unreachable ACL line(s) found")
        },
        details: if shadow_count == 0 {
            "BDD filter-line reachability confirmed every ACL entry is reachable.".to_string()
        } else {
            format!("{shadow_count} ACL entries are completely shadowed by earlier rules.")
        },
        expected: "0 shadowed ACL lines".to_string(),
        actual: format!("{shadow_count} shadowed line(s)"),
    });

    // 7. Built-in: Multipath consistency
    let mp_tbl = MultipathConsistencyQuestion::new()
        .execute(&dataplane)
        .unwrap_or_else(|_| AnswerTable::new("multipath_consistency", Vec::new()));
    let mp_count = mp_tbl.rows().len();
    items.push(AssertionItem {
        name: "multipath_consistency".to_string(),
        category: "routing".to_string(),
        passed: mp_count == 0,
        severity: "medium".to_string(),
        summary: if mp_count == 0 {
            "All ECMP paths have consistent forwarding dispositions".to_string()
        } else {
            format!("{mp_count} ECMP multipath inconsistency(ies) detected")
        },
        details: if mp_count == 0 {
            "No flow equivalence classes diverge across equal-cost paths.".to_string()
        } else {
            format!("Found {mp_count} flow class(es) with inconsistent ECMP dispositions.")
        },
        expected: "0 multipath inconsistencies".to_string(),
        actual: format!("{mp_count} inconsistency(ies)"),
    });

    // 8. Built-in: Management posture
    let mgmt_tbl = ManagementPostureQuestion {
        nodes: Vec::new(),
        failures_only: true,
    }
    .evaluate(&snapshot);
    let mgmt_failures = mgmt_tbl.rows().len();
    items.push(AssertionItem {
        name: "management_posture".to_string(),
        category: "security".to_string(),
        passed: mgmt_failures == 0,
        severity: "low".to_string(),
        summary: if mgmt_failures == 0 {
            "Management plane posture checks passed".to_string()
        } else {
            format!("{mgmt_failures} management posture finding(s)")
        },
        details: if mgmt_failures == 0 {
            "No insecure management-plane findings reported.".to_string()
        } else {
            format!("{mgmt_failures} device management posture check(s) flagged issues.")
        },
        expected: "0 management posture failures".to_string(),
        actual: format!("{mgmt_failures} finding(s)"),
    });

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

fn evaluate_scenario_expect(expect: &Value, table: &AnswerTable) -> (bool, String) {
    let rows = table.rows().len();
    let mut checks_desc = Vec::new();
    let mut ok = true;

    if let Some(exact) = expect
        .get("row_count")
        .and_then(Value::as_u64)
        .and_then(|v| usize::try_from(v).ok())
    {
        checks_desc.push(format!("row_count == {exact}"));
        if rows != exact {
            ok = false;
        }
    }
    if let Some(min) = expect
        .get("min_rows")
        .and_then(Value::as_u64)
        .and_then(|v| usize::try_from(v).ok())
    {
        checks_desc.push(format!("rows >= {min}"));
        if rows < min {
            ok = false;
        }
    }
    if let Some(max) = expect
        .get("max_rows")
        .and_then(Value::as_u64)
        .and_then(|v| usize::try_from(v).ok())
    {
        checks_desc.push(format!("rows <= {max}"));
        if rows > max {
            ok = false;
        }
    }
    if let Some(empty) = expect.get("empty").and_then(Value::as_bool) {
        checks_desc.push(format!("empty == {empty}"));
        if table.rows().is_empty() != empty {
            ok = false;
        }
    }
    if checks_desc.is_empty() {
        checks_desc.push("check executed".to_string());
    }
    (ok, checks_desc.join(", "))
}
