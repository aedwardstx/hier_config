//! SARIF v2.1.0 serializer for [`AuditReport`].

use hier_config_questions::AuditReport;
use serde_json::{Value, json};

/// Converts a `hier_config_questions::AuditReport` into a standards-compliant
/// SARIF v2.1.0 JSON document suitable for GitHub Code Scanning / GitLab SAST.
pub fn audit_report_to_sarif(snapshot_id: &str, report: &AuditReport) -> Value {
    let mut rules = Vec::new();
    let mut results = Vec::new();

    for finding in &report.findings {
        let rule_id = format!("hier-config/audit/{}", finding.name);
        rules.push(json!({
            "id": rule_id,
            "name": finding.name,
            "shortDescription": {
                "text": format!("Network audit assertion '{}'", finding.name)
            },
            "properties": {
                "tags": ["network-verification", "hier_config"]
            }
        }));

        if !finding.passed {
            let level = if finding.is_soft() {
                "warning"
            } else {
                match finding.epistemic_verdict {
                    hier_config_questions_core::EpistemicVerdict::Unverifiable => "warning",
                    hier_config_questions_core::EpistemicVerdict::Proven
                    | hier_config_questions_core::EpistemicVerdict::Conditional => "error",
                }
            };
            results.push(json!({
                "ruleId": rule_id,
                "level": level,
                "message": {
                    "text": finding.summary
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": format!("snapshot://{snapshot_id}")
                            }
                        }
                    }
                ],
                "properties": {
                    "epistemicVerdict": format!("{:?}", finding.epistemic_verdict),
                    "witnessFlow": finding.witness_flow.as_ref().map(|f| format!("{f:?}")),
                }
            }));
        }
    }

    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "hier_config",
                        "version": env!("CARGO_PKG_VERSION"),
                        "informationUri": "https://hier-config.readthedocs.io/",
                        "rules": rules
                    }
                },
                "results": results
            }
        ]
    })
}
