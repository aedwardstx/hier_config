//! Semantic Compliance Workflows CLI subcommand (`hcfg compliance`).
//!
//! Runs the Compliance Diamond (`running`, `future`, `intended`, `post_rollback`),
//! optional tag-domain confinement checks, stepwise `S_0..S_k` trajectory verification,
//! and Phase 5 topological safe reordering.

use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;

use clap::{Args, ValueEnum};
use hier_config_compliance::{
    ComplianceAnalyzeOptions, SemanticCompliancePlan, TagConfinementContract,
    compliance_platform_slug, count_trajectory_hazards,
};
use serde_json::json;

use crate::error::{CliError, CliResult};
use crate::output::{OutputFormat, parse_platform, render_answer_table};

/// Output format for `hcfg compliance`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub enum ComplianceFormat {
    /// Pretty-printed JSON report (includes full diamond, trajectory, confinement, and reordering).
    #[default]
    Json,
    /// Unicode tabular summary.
    Table,
}

/// Arguments for `hcfg compliance`.
#[derive(Debug, Clone, Args)]
pub struct ComplianceArgs {
    /// Path to the running configuration file (`S_0`).
    #[arg(long = "running")]
    pub running: PathBuf,
    /// Path to the intended target configuration file.
    #[arg(long = "intended")]
    pub intended: PathBuf,
    /// Target vendor platform (e.g. `cisco_ios`, `arista_eos`, `juniper_junos`).
    #[arg(short = 'p', long = "platform")]
    pub platform: String,
    /// Optional include tags for tag-filtered remediation.
    #[arg(long = "include-tags", value_delimiter = ',')]
    pub include_tags: Vec<String>,
    /// Optional exclude tags for tag-filtered remediation.
    #[arg(long = "exclude-tags", value_delimiter = ',')]
    pub exclude_tags: Vec<String>,
    /// Evaluate stepwise intermediate trajectory `S_0 -> S_1 -> ... -> S_k`.
    #[arg(long = "stepwise")]
    pub stepwise: bool,
    /// Run Phase 5 topological safe reordering when transient hazards exist.
    #[arg(long = "reorder")]
    pub reorder: bool,
    /// Optional comma-separated list of allowed `NeutralConfig` domains for confinement checks.
    #[arg(long = "allowed-domains", value_delimiter = ',')]
    pub allowed_domains: Vec<String>,
    /// Optional comma-separated list of forbidden `NeutralConfig` domains for confinement checks.
    #[arg(long = "forbidden-domains", value_delimiter = ',')]
    pub forbidden_domains: Vec<String>,
    /// Logical tag label used when evaluating domain confinement.
    #[arg(long = "tag", default_value = "default")]
    pub tag: String,
    /// Output format (`json` or `table`).
    #[arg(long = "format", value_enum, default_value_t = ComplianceFormat::Json)]
    pub format: ComplianceFormat,
}

/// Executes `hcfg compliance`, returning rendered output string (used by CLI and unit tests).
///
/// # Errors
/// Returns [`CliError`] if files cannot be read, platform is invalid, compliance analysis
/// fails, or a confinement contract / stepwise hazard check fails.
pub fn execute_compliance(args: &ComplianceArgs) -> CliResult<String> {
    let platform = parse_platform(&args.platform)?;
    let running_text = fs::read_to_string(&args.running).map_err(|err| {
        CliError::operational(format!(
            "failed to read running config '{}': {err}",
            args.running.display()
        ))
    })?;
    let intended_text = fs::read_to_string(&args.intended).map_err(|err| {
        CliError::operational(format!(
            "failed to read intended config '{}': {err}",
            args.intended.display()
        ))
    })?;

    let opts = ComplianceAnalyzeOptions {
        include_tags: args.include_tags.clone(),
        exclude_tags: args.exclude_tags.clone(),
        stepwise: args.stepwise,
        reorder: args.reorder,
        ..ComplianceAnalyzeOptions::default()
    };

    let plan = SemanticCompliancePlan::analyze_with_options(
        &running_text,
        &intended_text,
        platform,
        &opts,
    )
    .map_err(|err| CliError::operational(err.to_string()))?;

    let confinement_report =
        if !args.allowed_domains.is_empty() || !args.forbidden_domains.is_empty() {
            let contract = TagConfinementContract {
                tag: args.tag.clone(),
                allowed_domains: args
                    .allowed_domains
                    .iter()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect::<BTreeSet<_>>(),
                forbidden_domains: args
                    .forbidden_domains
                    .iter()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect::<BTreeSet<_>>(),
            };
            Some(plan.verify_tag_confinement(&contract))
        } else {
            None
        };

    let device_label = args
        .running
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("device");

    let rendered = match args.format {
        ComplianceFormat::Table => {
            let table = plan.to_answer_table(device_label);
            render_answer_table(&table, OutputFormat::Table, "compliance")?
        }
        ComplianceFormat::Json => {
            let payload = json!({
                "device": device_label,
                "platform": compliance_platform_slug(plan.platform),
                "risk_tier": plan.risk_tier,
                "epistemic_verdict": plan.epistemic_verdict,
                "remediation_lines": plan.remediation_lines,
                "rollback_lines": plan.rollback_lines,
                "mutated_domains": plan.mutated_domains(),
                "change_delta": plan.change_delta,
                "convergence_gap": plan.convergence_gap,
                "rollback_drift": plan.rollback_drift,
                "residual_delta": plan.residual_delta,
                "confinement_report": confinement_report,
                "intermediate_steps": plan.intermediate_steps,
                "stepwise_hazard_count": count_trajectory_hazards(&plan.intermediate_steps),
                "safe_reordering": plan.safe_reordering,
            });
            serde_json::to_string_pretty(&payload)?
        }
    };

    Ok(rendered)
}

/// CLI entrypoint for `hcfg compliance`.
///
/// # Errors
/// Propagates [`CliError`] from [`execute_compliance`].
pub fn run_compliance(args: &ComplianceArgs) -> CliResult<()> {
    let output = execute_compliance(args)?;
    println!("{output}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::{Cli, Command};
    use clap::Parser;

    #[test]
    fn cli_parses_compliance_subcommand_flags() {
        let cli = Cli::try_parse_from([
            "hier-config",
            "compliance",
            "--running",
            "r1_running.cfg",
            "--intended",
            "r1_intended.cfg",
            "--platform",
            "cisco_ios",
            "--stepwise",
            "--reorder",
            "--allowed-domains",
            "management,security",
            "--format",
            "table",
        ])
        .expect("parse compliance CLI");

        match cli.command {
            Command::Compliance(args) => {
                assert_eq!(args.platform, "cisco_ios");
                assert!(args.stepwise);
                assert!(args.reorder);
                assert_eq!(args.allowed_domains, vec!["management", "security"]);
                assert_eq!(args.format, ComplianceFormat::Table);
            }
            other => panic!("expected Command::Compliance, got {other:?}"),
        }
    }

    #[test]
    fn execute_compliance_json_and_table_outputs() {
        let tmp =
            std::env::temp_dir().join(format!("hcfg_compliance_cli_test_{}", std::process::id()));
        let _ = fs::create_dir_all(&tmp);
        let running_path = tmp.join("edge1_running.cfg");
        let intended_path = tmp.join("edge1_intended.cfg");

        fs::write(&running_path, "hostname edge-1\nntp server 10.0.0.1\n").expect("write running");
        fs::write(
            &intended_path,
            "hostname edge-1\nntp server 10.0.0.1\nntp server 192.0.2.123\n",
        )
        .expect("write intended");

        let json_args = ComplianceArgs {
            running: running_path,
            intended: intended_path,
            platform: "cisco_ios".to_string(),
            include_tags: Vec::new(),
            exclude_tags: Vec::new(),
            stepwise: true,
            reorder: false,
            allowed_domains: vec!["management".to_string()],
            forbidden_domains: Vec::new(),
            tag: "ntp".to_string(),
            format: ComplianceFormat::Json,
        };
        let json_out = execute_compliance(&json_args).expect("json output");
        let val: serde_json::Value = serde_json::from_str(&json_out).expect("valid json");
        assert_eq!(val["risk_tier"], "tier1_management_cosmetic");
        assert_eq!(val["epistemic_verdict"], "proven");
        assert_eq!(val["confinement_report"]["passed"], true);

        let table_args = ComplianceArgs {
            format: ComplianceFormat::Table,
            ..json_args
        };
        let table_out = execute_compliance(&table_args).expect("table output");
        assert!(table_out.contains("tier1_management_cosmetic"));
        assert!(table_out.contains("cisco_ios"));

        let _ = fs::remove_dir_all(&tmp);
    }
}
