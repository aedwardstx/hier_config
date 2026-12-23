//! Automated Dead-Config & Technical-Debt Decommissioner (`hcfg prune`).

use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use clap::{Args, ValueEnum};
use hier_config_codecs::{detect_platform_from_text, lower_tree};
use hier_config_compliance::{
    PruneCategory, SafePruneOptions, SafePruneReport, report_to_answer_table, run_safe_prune,
};
use hier_config_core::Tree;
use hier_config_topology::NetworkSnapshot;

use crate::error::{CliError, CliResult};
use crate::output::{OutputFormat, render_answer_table};
use crate::snapshot::load_dataset;

/// Output format for `hcfg prune` (`json` or `table`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub enum PruneFormat {
    /// Unicode table summary of pruned objects and proof status.
    #[default]
    Table,
    /// Full machine-readable JSON [`SafePruneReport`].
    Json,
}

/// Arguments for `hcfg prune`.
#[derive(Debug, Clone, Args)]
#[allow(clippy::struct_excessive_bools)]
pub struct PruneArgs {
    /// Snapshot directory, flat config directory, single config file, or scenario JSON file.
    pub target: PathBuf,
    /// Filter target devices (repeatable or comma-separated globs, e.g. `--nodes leaf-*`).
    #[arg(long = "nodes", alias = "node", value_delimiter = ',')]
    pub nodes: Vec<String>,
    /// Filter prune categories (`unused_structures`, `shadowed_rules`, `orphan_vlans`).
    #[arg(long = "categories", alias = "category", value_delimiter = ',')]
    pub categories: Vec<String>,
    /// Emit minimal vendor CLI remediation commands per device.
    #[arg(long = "emit-remediation")]
    pub emit_remediation: bool,
    /// Emit exact vendor CLI rollback commands per device.
    #[arg(long = "emit-rollback")]
    pub emit_rollback: bool,
    /// Output format (`json` or `table`).
    #[arg(long = "format", alias = "output", value_enum, default_value_t = PruneFormat::Table)]
    pub format: PruneFormat,
    /// Force eager full-fleet hydration.
    #[arg(long = "eager")]
    pub eager: bool,
    /// Emit hydration stats to stderr.
    #[arg(long = "stats")]
    pub stats: bool,
}

/// Loads a snapshot from a single vendor config file, snapshot directory, flat config
/// directory, or scenario JSON file.
///
/// # Errors
/// Returns [`CliError`] on I/O or parse failures.
pub(crate) fn load_target_snapshot(
    target: &Path,
    eager: bool,
    stats: bool,
) -> CliResult<std::sync::Arc<NetworkSnapshot>> {
    let snapshot = if target.is_file()
        && target
            .extension()
            .and_then(|e| e.to_str())
            .is_none_or(|ext| !ext.eq_ignore_ascii_case("json"))
    {
        let raw = fs::read_to_string(target)?;
        let platform = detect_platform_from_text(&raw);
        let tree = Tree::from_str(platform, &raw)?;
        let dev = lower_tree(&tree)?;
        let dev_name = dev
            .neutral
            .hostname()
            .map(ToString::to_string)
            .or_else(|| {
                target
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .map(ToString::to_string)
            })
            .unwrap_or_else(|| "device".to_string());
        std::sync::Arc::new(NetworkSnapshot::new().with_device(dev_name, dev))
    } else {
        let dataset = load_dataset(target, eager, stats)?;
        dataset.snapshot()?
    };
    Ok(snapshot)
}

/// Executes `hcfg prune` and returns the structured [`SafePruneReport`].
///
/// # Errors
/// Returns [`CliError`] on I/O, parse, invalid category, or proof failure.
pub fn execute_prune(args: &PruneArgs) -> CliResult<SafePruneReport> {
    let mut categories = Vec::with_capacity(args.categories.len());
    for raw in &args.categories {
        let parsed = PruneCategory::parse_loose(raw).ok_or_else(|| {
            CliError::operational(format!(
                "unknown --categories value '{raw}'; expected unused_structures, shadowed_rules, or orphan_vlans"
            ))
        })?;
        categories.push(parsed);
    }

    let options = SafePruneOptions {
        node_patterns: args.nodes.clone(),
        categories,
        max_bdd_nodes: None,
        fallback_per_candidate: true,
    };

    let snapshot = load_target_snapshot(&args.target, args.eager, args.stats)?;

    run_safe_prune(&snapshot, &options).map_err(|err| CliError::operational(err.to_string()))
}

/// Runs the `hcfg prune` subcommand and prints formatted output to stdout.
///
/// # Errors
/// Returns [`CliError`] on I/O, parse, or proof errors.
pub fn run_prune(args: &PruneArgs) -> CliResult<()> {
    let report = execute_prune(args)?;
    let rendered = format_prune_output(&report, args)?;
    println!("{rendered}");
    Ok(())
}

/// Formats a [`SafePruneReport`] according to `args` (`json` or `table`, plus optional
/// remediation / rollback CLI sections).
///
/// # Errors
/// Returns [`CliError`] if JSON serialization or table rendering fails.
pub fn format_prune_output(report: &SafePruneReport, args: &PruneArgs) -> CliResult<String> {
    if args.format == PruneFormat::Json {
        return Ok(serde_json::to_string_pretty(report)?);
    }

    let table = report_to_answer_table(report);
    let mut out = render_answer_table(&table, OutputFormat::Table, "safe_prune")?;

    if args.emit_remediation {
        for plan in &report.devices {
            if !plan.remediation_lines.is_empty() {
                let _ = writeln!(out, "\n# Remediation ({})", plan.node);
                out.push_str(&plan.remediation_lines.join("\n"));
                out.push('\n');
            }
        }
    }

    if args.emit_rollback {
        for plan in &report.devices {
            if !plan.rollback_lines.is_empty() {
                let _ = writeln!(out, "\n# Rollback ({})", plan.node);
                out.push_str(&plan.rollback_lines.join("\n"));
                out.push('\n');
            }
        }
    }

    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser as _;
    use hier_config_compliance::PruneSafetyVerdict;

    use crate::cli::{Cli, Command};

    #[test]
    fn cli_parses_prune_flags() {
        let cli = Cli::try_parse_from([
            "hcfg",
            "prune",
            "/tmp/snap",
            "--nodes",
            "leaf-*",
            "--categories",
            "unused_structures,shadowed_rules",
            "--emit-remediation",
            "--emit-rollback",
            "--format",
            "json",
        ])
        .expect("parse prune flags");

        let Command::Prune(args) = cli.command else {
            panic!("expected Command::Prune");
        };
        assert_eq!(args.nodes, vec!["leaf-*"]);
        assert_eq!(args.categories, vec!["unused_structures", "shadowed_rules"]);
        assert!(args.emit_remediation);
        assert!(args.emit_rollback);
        assert_eq!(args.format, PruneFormat::Json);
    }

    #[test]
    fn execute_prune_on_single_ios_config_emits_remediation_and_rollback() {
        let dir = std::env::temp_dir().join(format!("hcfg_prune_cli_test_{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let cfg_path = dir.join("r1.cfg");
        let ios_cfg = "\
hostname r1
interface GigabitEthernet0/0
 ip address 10.1.1.1 255.255.255.0
 ip access-group ACTIVE_ACL in
 no shutdown
ip access-list extended ACTIVE_ACL
 permit tcp any any eq 443
 deny ip any any
ip access-list extended DEAD_ACL
 permit ip 192.0.2.0 0.0.0.255 any
";
        fs::write(&cfg_path, ios_cfg).expect("write test config");

        let args = PruneArgs {
            target: cfg_path.clone(),
            nodes: vec!["r1".to_string()],
            categories: vec!["unused_structures".to_string()],
            emit_remediation: true,
            emit_rollback: true,
            format: PruneFormat::Table,
            eager: false,
            stats: false,
        };

        let report = execute_prune(&args).expect("execute prune");
        assert_eq!(report.overall_verdict, PruneSafetyVerdict::ProvenSafe);
        assert_eq!(report.devices.len(), 1);
        assert_eq!(report.devices[0].pruned_objects_count, 1);

        let table_out = format_prune_output(&report, &args).expect("format table");
        assert!(table_out.contains("DEAD_ACL"));
        assert!(table_out.contains("# Remediation (r1)"));
        assert!(table_out.contains("# Rollback (r1)"));

        let mut json_args = args;
        json_args.format = PruneFormat::Json;
        let json_out = format_prune_output(&report, &json_args).expect("format json");
        let decoded: SafePruneReport = serde_json::from_str(&json_out).expect("decode json");
        assert_eq!(decoded.total_proven_safe, 1);

        let _ = fs::remove_file(&cfg_path);
        let _ = fs::remove_dir(&dir);
    }
}
