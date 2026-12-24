//! Policy-as-Code auditing (`audit`) and topology export (`topology`).

use std::fmt::Write as _;
use std::fs;
use std::path::PathBuf;
use std::time::Instant;

use clap::{Args, ValueEnum};
use hier_config_questions::NetworkAuditSuite;
use hier_config_questions_core::{
    AnswerColumn, AnswerColumnType, AnswerRow, AnswerTable, AnswerValue, EpistemicVerdict,
};
use serde_json::json;

use crate::error::{CliError, CliResult};
use crate::output::{OutputFormat, render_answer_table, render_audit_report};
use crate::snapshot::{emit_stats, load_dataset, load_fork_spec};

/// Arguments for `audit`.
#[derive(Debug, Clone, Args)]
pub struct AuditArgs {
    /// Snapshot directory or scenario JSON file.
    #[arg(short = 's', long = "snapshot")]
    pub snapshot: PathBuf,
    /// Optional reference (baseline) snapshot for differential audit assertions.
    #[arg(long = "reference")]
    pub reference: Option<PathBuf>,
    /// What-if `SnapshotFork` JSON file path or inline JSON (`{...}`).
    #[arg(long = "fork")]
    pub fork: Option<String>,
    /// Path to `NetworkAuditSuite` JSON policy file.
    #[arg(long = "policy")]
    pub policy: PathBuf,
    /// Exit with code 3 if the audit epistemic verdict is not `Proven`.
    #[arg(long = "require-proven")]
    pub require_proven: bool,
    /// Force eager full-fleet hydration.
    #[arg(long = "eager")]
    pub eager: bool,
    /// Emit hydration stats to stderr.
    #[arg(long = "stats")]
    pub stats: bool,
    /// Output format (`auto`, `table`, `json`, `ndjson`, `csv`, `markdown`, `sarif`, `junit`).
    #[arg(long = "output", value_enum, default_value_t = OutputFormat::Auto)]
    pub output: OutputFormat,
}

/// Export format for `topology`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub enum TopologyFormat {
    /// Summary table of L1/L3/BGP/OSPF topology edges.
    #[default]
    Summary,
    /// Mermaid `graph LR` diagram.
    Mermaid,
    /// Graphviz DOT diagram.
    Dot,
    /// Structured JSON topology summary.
    Json,
}

/// Arguments for `topology`.
#[derive(Debug, Clone, Args)]
pub struct TopologyArgs {
    /// Snapshot directory or scenario JSON file.
    #[arg(short = 's', long = "snapshot")]
    pub snapshot: PathBuf,
    /// Topology output format (`summary`, `mermaid`, `dot`, `json`).
    #[arg(long = "format", value_enum, default_value_t = TopologyFormat::Summary)]
    pub format: TopologyFormat,
    /// Output format when `--format summary` is selected.
    #[arg(long = "output", value_enum, default_value_t = OutputFormat::Auto)]
    pub output: OutputFormat,
}

/// Runs `audit`.
///
/// # Errors
/// Returns [`CliError`] with exit code `1` on I/O/parse error, `2` if any audit
/// assertion fails, or `3` if `--require-proven` is violated.
pub fn run_audit(args: &AuditArgs) -> CliResult<()> {
    let start = Instant::now();
    let policy_raw = fs::read_to_string(&args.policy)?;
    let suite: NetworkAuditSuite = serde_json::from_str(&policy_raw)?;

    let (report, stats_ds) = if args.reference.is_some() || args.fork.is_some() {
        let (baseline_ds, proposed_ds) = match (&args.reference, &args.fork) {
            (Some(ref_path), Some(fork_spec)) => {
                let baseline_ds = load_dataset(ref_path, args.eager, false)?;
                let base_cand = load_dataset(&args.snapshot, args.eager, false)?;
                let spec = load_fork_spec(fork_spec)?;
                let proposed_ds = base_cand.fork("fork", &spec)?;
                (baseline_ds, proposed_ds)
            }
            (Some(ref_path), None) => {
                let baseline_ds = load_dataset(ref_path, args.eager, false)?;
                let proposed_ds = load_dataset(&args.snapshot, args.eager, false)?;
                (baseline_ds, proposed_ds)
            }
            (None, Some(fork_spec)) => {
                let baseline_ds = load_dataset(&args.snapshot, args.eager, false)?;
                let spec = load_fork_spec(fork_spec)?;
                let proposed_ds = baseline_ds.fork("fork", &spec)?;
                (baseline_ds, proposed_ds)
            }
            (None, None) => unreachable!(),
        };
        let ref_dp = baseline_ds.dataplane()?;
        let cand_dp = proposed_ds.dataplane()?;
        let report = suite.evaluate_differential(&ref_dp, &cand_dp);
        (report, proposed_ds)
    } else {
        let dataset = load_dataset(&args.snapshot, args.eager, false)?;
        let report = if args.eager {
            let snapshot = dataset.snapshot()?;
            let dataplane = dataset.dataplane()?;
            suite.evaluate(&snapshot, &dataplane)
        } else {
            dataset.network.audit(&suite)?
        };
        (report, dataset)
    };
    if args.stats {
        emit_stats(&stats_ds, start);
    }

    let snapshot_id = args
        .snapshot
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("snapshot");
    let rendered = render_audit_report(&report, snapshot_id, args.output)?;
    print!("{rendered}");

    if !report.all_passed() {
        return Err(CliError::verification(format!(
            "audit failed: {}/{} assertion(s) failed",
            report.failed_count,
            report.findings.len()
        )));
    }
    if args.require_proven && report.epistemic_verdict != EpistemicVerdict::Proven {
        return Err(CliError::epistemic(format!(
            "epistemic gate failed: audit verdict is {:?}",
            report.epistemic_verdict
        )));
    }
    Ok(())
}

/// Runs `topology`.
///
/// # Errors
/// Returns [`CliError`] on snapshot load or serialization error.
pub fn run_topology(args: &TopologyArgs) -> CliResult<()> {
    let dataset = load_dataset(&args.snapshot, true, false)?;
    let snapshot = dataset.snapshot()?;

    let topo = snapshot.synthesize();
    let l1_edges: Vec<_> = topo
        .layer1
        .as_ref()
        .map_or_default(|l1| l1.edges().iter().cloned().collect());
    let l3_edges: Vec<_> = topo.layer3.edges().iter().cloned().collect();

    match args.format {
        TopologyFormat::Summary => {
            let table = build_topology_summary_table(&l1_edges, &l3_edges);
            let rendered =
                render_answer_table(&table, args.output, &args.snapshot.display().to_string())?;
            print!("{rendered}");
        }
        TopologyFormat::Mermaid => {
            let mut out = String::from("graph LR\n");
            for dev in snapshot.devices().keys() {
                let safe = sanitize_id(dev);
                let _ = writeln!(out, "    {safe}[\"{dev}\"]");
            }
            for edge in &l3_edges {
                let a = sanitize_id(&edge.node1.node);
                let b = sanitize_id(&edge.node2.node);
                let _ = writeln!(
                    out,
                    "    {a} -->|\"{}:{} - {}:{}\"| {b}",
                    edge.node1.node, edge.node1.interface, edge.node2.node, edge.node2.interface
                );
            }
            print!("{out}");
        }
        TopologyFormat::Dot => {
            let mut out = String::from("graph topology {\n");
            for dev in snapshot.devices().keys() {
                let _ = writeln!(out, "  \"{dev}\";");
            }
            for edge in &l3_edges {
                let _ = writeln!(
                    out,
                    "  \"{}\" -- \"{}\" [label=\"{} - {}\"];",
                    edge.node1.node, edge.node2.node, edge.node1.interface, edge.node2.interface
                );
            }
            out.push_str("}\n");
            print!("{out}");
        }
        TopologyFormat::Json => {
            let nodes: Vec<&String> = snapshot.devices().keys().collect();
            let edges: Vec<_> = l3_edges
                .iter()
                .map(|e| {
                    json!({
                        "layer": "L3",
                        "node1": e.node1.node,
                        "interface1": e.node1.interface,
                        "node2": e.node2.node,
                        "interface2": e.node2.interface,
                    })
                })
                .collect();
            let payload = json!({
                "device_count": nodes.len(),
                "devices": nodes,
                "layer1_edge_count": l1_edges.len(),
                "layer3_edge_count": l3_edges.len(),
                "edges": edges,
            });
            println!("{}", serde_json::to_string_pretty(&payload)?);
        }
    }
    Ok(())
}

fn build_topology_summary_table(
    l1_edges: &[hier_config_topology::Layer1Edge],
    l3_edges: &[hier_config_topology::Layer3Edge],
) -> AnswerTable {
    let columns = vec![
        AnswerColumn::new("layer", AnswerColumnType::String),
        AnswerColumn::new("node1", AnswerColumnType::String),
        AnswerColumn::new("interface1", AnswerColumnType::String),
        AnswerColumn::new("node2", AnswerColumnType::String),
        AnswerColumn::new("interface2", AnswerColumnType::String),
    ];
    let mut table = AnswerTable::new("topology", columns);
    for edge in l1_edges {
        let mut row = AnswerRow::new();
        row.insert("layer", AnswerValue::String("L1".to_string()));
        row.insert("node1", AnswerValue::String(edge.node1.node.clone()));
        row.insert(
            "interface1",
            AnswerValue::String(edge.node1.interface.clone()),
        );
        row.insert("node2", AnswerValue::String(edge.node2.node.clone()));
        row.insert(
            "interface2",
            AnswerValue::String(edge.node2.interface.clone()),
        );
        table.push_row(row);
    }
    for edge in l3_edges {
        let mut row = AnswerRow::new();
        row.insert("layer", AnswerValue::String("L3".to_string()));
        row.insert("node1", AnswerValue::String(edge.node1.node.clone()));
        row.insert(
            "interface1",
            AnswerValue::String(edge.node1.interface.clone()),
        );
        row.insert("node2", AnswerValue::String(edge.node2.node.clone()));
        row.insert(
            "interface2",
            AnswerValue::String(edge.node2.interface.clone()),
        );
        table.push_row(row);
    }
    table
}

fn sanitize_id(name: &str) -> String {
    name.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect()
}
