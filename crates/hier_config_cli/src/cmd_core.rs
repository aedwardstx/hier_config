//! Classic remediation and core commands (`remediate`, `future`, `parse`, `view`, `platforms`).

use std::fs;
use std::path::PathBuf;

use clap::{Args, ValueEnum};
use hier_config_codecs::registered_codec_ids;
use hier_config_core::remediation::{future, unified_diff};
use hier_config_core::{
    Platform, Tree, WorkflowRemediation, config_from_text, config_view, convert_to_set_commands,
};
use hier_config_questions_core::{
    AnswerColumn, AnswerColumnType, AnswerRow, AnswerTable, AnswerValue,
};
use serde_json::json;

use crate::error::{CliError, CliResult};
use crate::output::{OutputFormat, parse_platform, platform_slug, render_answer_table};

/// Remediation output format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub enum RemediateFormat {
    /// Native vendor CLI text.
    #[default]
    Cli,
    /// NETCONF `<edit-config>` XML.
    NetconfXml,
    /// gNMI / structured JSON.
    Json,
}

/// Arguments for `remediate`.
#[derive(Debug, Clone, Args)]
pub struct RemediateArgs {
    /// Target platform (e.g. `cisco_ios`, `arista_eos`, `juniper_junos`).
    #[arg(short = 'p', long = "platform")]
    pub platform: String,
    /// Path to running configuration file.
    pub running: PathBuf,
    /// Path to intended/generated configuration file.
    pub intended: PathBuf,
    /// Emit rollback configuration instead of forward remediation.
    #[arg(long = "rollback")]
    pub rollback: bool,
    /// Output encoding (`cli`, `netconf-xml`, `json`).
    #[arg(long = "format", value_enum, default_value_t = RemediateFormat::Cli)]
    pub format: RemediateFormat,
    /// Comma-separated tags to include.
    #[arg(long = "include-tags", value_delimiter = ',')]
    pub include_tags: Vec<String>,
    /// Comma-separated tags to exclude.
    #[arg(long = "exclude-tags", value_delimiter = ',')]
    pub exclude_tags: Vec<String>,
    /// Exit with code 2 if remediation/rollback is non-empty (drift check).
    #[arg(long = "check")]
    pub check: bool,
}

/// Arguments for `future`.
#[derive(Debug, Clone, Args)]
pub struct FutureArgs {
    /// Target platform.
    #[arg(short = 'p', long = "platform")]
    pub platform: String,
    /// Path to running configuration file.
    pub running: PathBuf,
    /// Path to remediation configuration file.
    pub remediation: PathBuf,
    /// Prune empty branches after applying remediation.
    #[arg(long = "prune-empty")]
    pub prune_empty: bool,
    /// Verify idempotency (applying remediation a second time yields zero diff; exits 2 if not).
    #[arg(long = "verify-idempotent")]
    pub verify_idempotent: bool,
}

/// Target format for `parse`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub enum ParseTargetFormat {
    /// Canonical hierarchical CLI text.
    #[default]
    Hierarchical,
    /// Flattened `set ...` commands.
    Set,
    /// Structured JSON lines.
    Json,
}

/// Arguments for `parse`.
#[derive(Debug, Clone, Args)]
pub struct ParseArgs {
    /// Target platform.
    #[arg(short = 'p', long = "platform")]
    pub platform: String,
    /// Input configuration file.
    pub input: PathBuf,
    /// Output representation (`hierarchical`, `set`, `json`).
    #[arg(long = "to", value_enum, default_value_t = ParseTargetFormat::Hierarchical)]
    pub to: ParseTargetFormat,
}

/// Section selector for `view`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub enum ViewSection {
    /// High-level device summary (hostname, default gateway, interface/VLAN counts).
    #[default]
    Summary,
    /// Interface table.
    Interfaces,
    /// VLAN table.
    Vlans,
}

/// Arguments for `view`.
#[derive(Debug, Clone, Args)]
pub struct ViewArgs {
    /// Target platform.
    #[arg(short = 'p', long = "platform")]
    pub platform: String,
    /// Input configuration file.
    pub input: PathBuf,
    /// Section to inspect (`summary`, `interfaces`, `vlans`).
    #[arg(long = "section", value_enum, default_value_t = ViewSection::Summary)]
    pub section: ViewSection,
    /// Output format (`auto`, `table`, `json`, `ndjson`, `csv`, `markdown`, `sarif`, `junit`).
    #[arg(long = "output", value_enum, default_value_t = OutputFormat::Auto)]
    pub output: OutputFormat,
}

/// Arguments for `platforms`.
#[derive(Debug, Clone, Copy, Args)]
pub struct PlatformsArgs {
    /// Output format (`auto`, `table`, `json`, `ndjson`, `csv`, `markdown`, `sarif`, `junit`).
    #[arg(long = "output", value_enum, default_value_t = OutputFormat::Auto)]
    pub output: OutputFormat,
}

fn parse_config_auto(platform: Platform, raw: &str) -> CliResult<Tree> {
    config_from_text(platform, raw).map_err(|err| CliError::operational(err.to_string()))
}

/// Runs `remediate`.
///
/// # Errors
/// Returns [`CliError`] on I/O, parse, format error, or exit code `2` when
/// `--check` detects drift.
pub fn run_remediate(args: &RemediateArgs) -> CliResult<()> {
    let platform = parse_platform(&args.platform)?;
    let running_raw = fs::read_to_string(&args.running)?;
    let intended_raw = fs::read_to_string(&args.intended)?;

    let running = parse_config_auto(platform, &running_raw)?;
    let intended = parse_config_auto(platform, &intended_raw)?;
    let wf = WorkflowRemediation::new(running, intended)?;

    let inc: Vec<&str> = args.include_tags.iter().map(String::as_str).collect();
    let exc: Vec<&str> = args.exclude_tags.iter().map(String::as_str).collect();

    let target_tree = if args.rollback {
        wf.rollback_config()?
    } else {
        wf.remediation_config()?
    };
    let text = if args.rollback {
        wf.rollback_text(&inc, &exc)?
    } else {
        wf.remediation_text(&inc, &exc)?
    };
    let has_drift = !text.trim().is_empty();

    match args.format {
        RemediateFormat::Cli => {
            if !text.is_empty() {
                println!("{text}");
            }
        }
        RemediateFormat::NetconfXml => {
            let xml = if !args.rollback
                && let Ok(native_xml) = wf.remediation_netconf_xml(None)
            {
                native_xml
            } else {
                let escaped = text
                    .replace('&', "&amp;")
                    .replace('<', "&lt;")
                    .replace('>', "&gt;");
                format!(
                    "<config xmlns:nc=\"urn:ietf:params:xml:ns:netconf:base:1.0\">\n  <cli platform=\"{}\">{escaped}</cli>\n</config>",
                    platform_slug(platform)
                )
            };
            println!("{xml}");
        }
        RemediateFormat::Json => {
            if !args.rollback
                && let Ok(gnmi) = wf.remediation_gnmi(None)
            {
                let payload = json!({
                    "platform": platform_slug(platform),
                    "drift": has_drift,
                    "update": gnmi.update,
                    "delete": gnmi.delete,
                });
                println!("{}", serde_json::to_string_pretty(&payload)?);
            } else {
                let lines = target_tree.lines(target_tree.root, false);
                let payload = json!({
                    "platform": platform_slug(platform),
                    "rollback": args.rollback,
                    "drift": has_drift,
                    "lines": lines,
                });
                println!("{}", serde_json::to_string_pretty(&payload)?);
            }
        }
    }

    if args.check && has_drift {
        return Err(CliError::verification(
            "configuration drift detected under --check",
        ));
    }
    Ok(())
}

/// Runs `future`.
///
/// # Errors
/// Returns [`CliError`] on I/O, parse error, or exit code `2` if `--verify-idempotent` fails.
pub fn run_future(args: &FutureArgs) -> CliResult<()> {
    let platform = parse_platform(&args.platform)?;
    let running_raw = fs::read_to_string(&args.running)?;
    let rem_raw = fs::read_to_string(&args.remediation)?;

    let running = Tree::from_str(platform, &running_raw)?;
    let rem = Tree::from_str(platform, &rem_raw)?;
    let predicted = future(&running, &rem, args.prune_empty)?;

    let lines = predicted.lines(predicted.root, false);
    if !lines.is_empty() {
        println!("{}", lines.join("\n"));
    }

    if args.verify_idempotent {
        let second = future(&predicted, &rem, args.prune_empty)?;
        let diff = unified_diff(&predicted, &second);
        if !diff.is_empty() {
            return Err(CliError::verification(format!(
                "remediation is not idempotent ({} diff line(s))",
                diff.len()
            )));
        }
    }
    Ok(())
}

/// Runs `parse`.
///
/// # Errors
/// Returns [`CliError`] on I/O or parse failure.
pub fn run_parse(args: &ParseArgs) -> CliResult<()> {
    let platform = parse_platform(&args.platform)?;
    let raw = fs::read_to_string(&args.input)?;

    match args.to {
        ParseTargetFormat::Hierarchical => {
            let tree = Tree::from_str(platform, &raw)?;
            let lines = tree.lines(tree.root, false);
            if !lines.is_empty() {
                println!("{}", lines.join("\n"));
            }
        }
        ParseTargetFormat::Set => {
            let set_text = convert_to_set_commands(&raw);
            println!("{set_text}");
        }
        ParseTargetFormat::Json => {
            let tree = Tree::from_str(platform, &raw)?;
            let lines = tree.lines(tree.root, false);
            let payload = json!({
                "platform": platform_slug(platform),
                "line_count": lines.len(),
                "lines": lines,
            });
            println!("{}", serde_json::to_string_pretty(&payload)?);
        }
    }
    Ok(())
}

/// Runs `view`.
///
/// # Errors
/// Returns [`CliError`] on I/O, parse, or rendering error.
pub fn run_view(args: &ViewArgs) -> CliResult<()> {
    let platform = parse_platform(&args.platform)?;
    let raw = fs::read_to_string(&args.input)?;
    let tree = Tree::from_str(platform, &raw)?;
    let view = config_view(&tree).ok_or_else(|| {
        CliError::operational(format!(
            "platform '{}' does not support ConfigView",
            platform_slug(platform)
        ))
    })?;

    let table = match args.section {
        ViewSection::Summary => {
            let columns = vec![
                AnswerColumn::new("platform", AnswerColumnType::String),
                AnswerColumn::new("hostname", AnswerColumnType::String),
                AnswerColumn::new("ipv4_default_gw", AnswerColumnType::String),
                AnswerColumn::new("interfaces", AnswerColumnType::Integer),
                AnswerColumn::new("vlans", AnswerColumnType::Integer),
            ];
            let mut t = AnswerTable::new("view_summary", columns);
            let mut row = AnswerRow::new();
            row.insert(
                "platform",
                AnswerValue::String(platform_slug(platform).to_string()),
            );
            row.insert(
                "hostname",
                view.hostname()
                    .map_or(AnswerValue::Null, AnswerValue::String),
            );
            row.insert(
                "ipv4_default_gw",
                view.ipv4_default_gw()
                    .map_or(AnswerValue::Null, |ip| AnswerValue::String(ip.to_string())),
            );
            row.insert(
                "interfaces",
                AnswerValue::UInt(u64::try_from(view.interface_names().len()).unwrap_or(u64::MAX)),
            );
            row.insert(
                "vlans",
                AnswerValue::UInt(u64::try_from(view.vlan_ids().len()).unwrap_or(u64::MAX)),
            );
            t.push_row(row);
            t
        }
        ViewSection::Interfaces => {
            let columns = vec![
                AnswerColumn::new("interface", AnswerColumnType::String),
                AnswerColumn::new("description", AnswerColumnType::String),
                AnswerColumn::new("enabled", AnswerColumnType::Boolean),
            ];
            let mut t = AnswerTable::new("view_interfaces", columns);
            for iv in view.interface_views() {
                let mut row = AnswerRow::new();
                row.insert("interface", AnswerValue::String(iv.name().to_string()));
                row.insert("description", AnswerValue::String(iv.description()));
                row.insert("enabled", AnswerValue::Bool(iv.enabled()));
                t.push_row(row);
            }
            t
        }
        ViewSection::Vlans => {
            let columns = vec![
                AnswerColumn::new("vlan_id", AnswerColumnType::Integer),
                AnswerColumn::new("name", AnswerColumnType::String),
            ];
            let mut t = AnswerTable::new("view_vlans", columns);
            for vlan in view.vlans() {
                let mut row = AnswerRow::new();
                row.insert("vlan_id", AnswerValue::UInt(u64::from(vlan.id)));
                row.insert(
                    "name",
                    vlan.name.map_or(AnswerValue::Null, AnswerValue::String),
                );
                t.push_row(row);
            }
            t
        }
    };

    let rendered = render_answer_table(&table, args.output, &args.input.display().to_string())?;
    print!("{rendered}");
    Ok(())
}

/// Runs `platforms`.
///
/// # Errors
/// Returns [`CliError`] if output rendering fails.
pub fn run_platforms(args: &PlatformsArgs) -> CliResult<()> {
    let columns = vec![
        AnswerColumn::new("platform", AnswerColumnType::String),
        AnswerColumn::new("kind", AnswerColumnType::String),
        AnswerColumn::new("codec_bidirectional", AnswerColumnType::Boolean),
    ];
    let mut table = AnswerTable::new("platforms", columns);

    for &platform in &Platform::ALL {
        let mut row = AnswerRow::new();
        row.insert(
            "platform",
            AnswerValue::String(platform_slug(platform).to_string()),
        );
        row.insert("kind", AnswerValue::String("core_driver".to_string()));
        row.insert(
            "codec_bidirectional",
            AnswerValue::Bool(hier_config_codecs::codec_for_platform(platform).is_some()),
        );
        table.push_row(row);
    }

    for id in registered_codec_ids() {
        let slug = id.as_str().to_string();
        if Platform::ALL.iter().any(|p| platform_slug(*p) == slug) {
            continue;
        }
        let mut row = AnswerRow::new();
        row.insert("platform", AnswerValue::String(slug));
        row.insert("kind", AnswerValue::String("extended_codec".to_string()));
        row.insert("codec_bidirectional", AnswerValue::Bool(true));
        table.push_row(row);
    }

    let rendered = render_answer_table(&table, args.output, "platforms")?;
    print!("{rendered}");
    Ok(())
}
