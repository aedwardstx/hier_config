//! Residual & unknowns Pareto auditing (`residuals`).

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::time::Instant;

use clap::Args;
use hier_config_auditors::{DEFAULT_RESIDUAL_BUNDLE_TOP_N, ResidualAgentBundleQuestion};
use hier_config_codecs::{detect_platform_from_text, lower_tree};
use hier_config_core::Tree;
use hier_config_questions_core::{
    AnswerColumn, AnswerColumnType, AnswerRow, AnswerTable, AnswerValue, EpistemicVerdict,
    FleetUnknownsSummaryQuestion, ResidualImpact, UnknownsLedger, classify_residual_lineage,
};
use hier_config_topology::NetworkSnapshot;

use crate::error::{CliError, CliResult};
use crate::output::{OutputFormat, parse_platform, platform_slug, render_answer_table};
use crate::snapshot::{emit_stats, load_dataset};
use crate::table_ops::{TablePostProcess, apply_table_ops};

/// Arguments for `residuals`.
#[derive(Debug, Clone, Args)]
#[allow(clippy::struct_excessive_bools)]
pub struct ResidualsArgs {
    /// Single config file or fleet/snapshot directory.
    pub target: PathBuf,
    /// Platform override for single-file mode (auto-detected if omitted).
    #[arg(short = 'p', long = "platform")]
    pub platform: Option<String>,
    /// Show only the top N residual patterns.
    #[arg(long = "top")]
    pub top: Option<usize>,
    /// Break down residual counts by platform.
    #[arg(long = "by-platform")]
    pub by_platform: bool,
    /// Include individual residual config lines (single-file mode).
    #[arg(long = "show-lines")]
    pub show_lines: bool,
    /// Emit a privacy-safe JSON diagnostic agent bundle (`ResidualAgentBundle`) for codec-gap closure.
    #[arg(long = "agent-bundle")]
    pub agent_bundle: bool,
    /// Exit with code 3 if the epistemic verdict is not `Proven`.
    #[arg(long = "require-proven")]
    pub require_proven: bool,
    /// Force eager full-fleet materialization instead of bounded streaming batches.
    #[arg(long = "eager")]
    pub eager: bool,
    /// Emit hydration stats to stderr.
    #[arg(long = "stats")]
    pub stats: bool,
    /// Output format (`auto`, `table`, `json`, `ndjson`, `csv`, `markdown`, `sarif`, `junit`).
    #[arg(long = "output", value_enum, default_value_t = OutputFormat::Auto)]
    pub output: OutputFormat,
}

/// Runs the `residuals` subcommand.
///
/// # Errors
/// Returns [`CliError`] on I/O, parse, or `--require-proven` failure (exit code 3).
pub fn run_residuals(args: &ResidualsArgs) -> CliResult<()> {
    if args.target.is_file() {
        return run_single_file_residuals(args);
    }
    run_fleet_residuals(args)
}

#[allow(clippy::too_many_lines)]
fn run_single_file_residuals(args: &ResidualsArgs) -> CliResult<()> {
    let raw = fs::read_to_string(&args.target)?;
    let platform = if let Some(p) = &args.platform {
        parse_platform(p)?
    } else {
        detect_platform_from_text(&raw)
    };
    let tree = Tree::from_str(platform, &raw)?;
    let dev = lower_tree(&tree)?;

    if args.agent_bundle {
        let dev_name = args
            .target
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("device")
            .to_string();
        let snapshot = NetworkSnapshot::new().with_device(dev_name, dev);
        return emit_agent_bundle(&snapshot, args);
    }

    let res_lines = dev.residual.tree.lines(dev.residual.tree.root, false);

    let verdict = if res_lines.is_empty() {
        EpistemicVerdict::Proven
    } else {
        let mut worst = EpistemicVerdict::Proven;
        for line in &res_lines {
            let (_, impact, _) = classify_residual_lineage(std::slice::from_ref(line));
            let line_verdict = match impact {
                ResidualImpact::Benign => EpistemicVerdict::Proven,
                ResidualImpact::Affecting => EpistemicVerdict::Conditional,
                ResidualImpact::Critical => EpistemicVerdict::Unverifiable,
            };
            if line_verdict > worst {
                worst = line_verdict;
            }
        }
        worst
    };

    let table = if args.show_lines {
        let columns = vec![
            AnswerColumn::new("platform", AnswerColumnType::String),
            AnswerColumn::new("category", AnswerColumnType::String),
            AnswerColumn::new("impact", AnswerColumnType::String),
            AnswerColumn::new("line", AnswerColumnType::String),
        ];
        let mut t = AnswerTable::new("residuals", columns);
        for line in &res_lines {
            let (cat, impact, _) = classify_residual_lineage(std::slice::from_ref(line));
            let mut row = AnswerRow::new();
            row.insert(
                "platform",
                AnswerValue::String(platform_slug(platform).to_string()),
            );
            row.insert("category", AnswerValue::String(format!("{cat:?}")));
            row.insert("impact", AnswerValue::String(format!("{impact:?}")));
            row.insert("line", AnswerValue::String(line.clone()));
            t.push_row(row);
        }
        t
    } else {
        let mut counts: BTreeMap<(String, String), usize> = BTreeMap::new();
        for line in &res_lines {
            let (cat, impact, _) = classify_residual_lineage(std::slice::from_ref(line));
            *counts
                .entry((format!("{cat:?}"), format!("{impact:?}")))
                .or_insert(0) += 1;
        }
        let columns = vec![
            AnswerColumn::new("platform", AnswerColumnType::String),
            AnswerColumn::new("category", AnswerColumnType::String),
            AnswerColumn::new("impact", AnswerColumnType::String),
            AnswerColumn::new("count", AnswerColumnType::Integer),
        ];
        let mut t = AnswerTable::new("residuals", columns);
        let mut items: Vec<_> = counts.into_iter().collect();
        items.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        for ((cat, impact), count) in items {
            let mut row = AnswerRow::new();
            row.insert(
                "platform",
                AnswerValue::String(platform_slug(platform).to_string()),
            );
            row.insert("category", AnswerValue::String(cat));
            row.insert("impact", AnswerValue::String(impact));
            row.insert(
                "count",
                AnswerValue::UInt(u64::try_from(count).unwrap_or(u64::MAX)),
            );
            t.push_row(row);
        }
        t
    };

    let table = if let Some(top) = args.top {
        apply_table_ops(
            &table,
            &TablePostProcess {
                limit: Some(top),
                ..TablePostProcess::default()
            },
        )?
    } else {
        table
    };

    let rendered = render_answer_table(&table, args.output, &args.target.display().to_string())?;
    print!("{rendered}");

    if args.require_proven && verdict != EpistemicVerdict::Proven {
        return Err(CliError::epistemic(format!(
            "epistemic gate failed: residual verdict is {verdict:?} ({} residual line(s))",
            res_lines.len()
        )));
    }
    Ok(())
}

fn run_fleet_residuals(args: &ResidualsArgs) -> CliResult<()> {
    let start = Instant::now();
    let dataset = load_dataset(&args.target, args.eager, false)?;

    if args.agent_bundle {
        let snapshot = dataset.snapshot()?;
        if args.stats {
            emit_stats(&dataset, start);
        }
        return emit_agent_bundle(&snapshot, args);
    }

    // Demand-driven bounded streaming batches (64 devices per batch) by default;
    // `--eager` opts into full materialization.
    let (table, worst_verdict, total_unknowns) = if args.eager {
        let snapshot = dataset.snapshot()?;
        let ledger = UnknownsLedger::for_snapshot(&snapshot);
        let t = if args.by_platform {
            let mut by_plat: BTreeMap<String, (usize, usize)> = BTreeMap::new();
            for dev in snapshot.devices().values() {
                let plat = dev
                    .residual
                    .source_platform
                    .map_or("unknown", platform_slug)
                    .to_string();
                let res_count = dev.residual.tree.lines(dev.residual.tree.root, false).len();
                let entry = by_plat.entry(plat).or_insert((0, 0));
                entry.0 += 1;
                entry.1 += res_count;
            }
            build_by_platform_table(by_plat)
        } else {
            FleetUnknownsSummaryQuestion::new().execute(&snapshot)
        };
        (t, ledger.verdict, ledger.entries.len())
    } else {
        stream_fleet_residuals(&dataset, args.by_platform)?
    };

    if args.stats {
        emit_stats(&dataset, start);
    }

    let table = if let Some(top) = args.top {
        apply_table_ops(
            &table,
            &TablePostProcess {
                limit: Some(top),
                ..TablePostProcess::default()
            },
        )?
    } else {
        table
    };

    let rendered = render_answer_table(&table, args.output, &args.target.display().to_string())?;
    print!("{rendered}");

    if args.require_proven && worst_verdict != EpistemicVerdict::Proven {
        return Err(CliError::epistemic(format!(
            "epistemic gate failed: fleet verdict is {worst_verdict:?} ({total_unknowns} unknown entry/entries)"
        )));
    }
    Ok(())
}

fn build_by_platform_table(by_plat: BTreeMap<String, (usize, usize)>) -> AnswerTable {
    let columns = vec![
        AnswerColumn::new("platform", AnswerColumnType::String),
        AnswerColumn::new("devices", AnswerColumnType::Integer),
        AnswerColumn::new("residual_lines", AnswerColumnType::Integer),
    ];
    let mut t = AnswerTable::new("residuals_by_platform", columns);
    let mut items: Vec<_> = by_plat.into_iter().collect();
    items.sort_by(|a, b| b.1.1.cmp(&a.1.1).then_with(|| a.0.cmp(&b.0)));
    for (plat, (devices, res_lines)) in items {
        let mut row = AnswerRow::new();
        row.insert("platform", AnswerValue::String(plat));
        row.insert(
            "devices",
            AnswerValue::UInt(u64::try_from(devices).unwrap_or(u64::MAX)),
        );
        row.insert(
            "residual_lines",
            AnswerValue::UInt(u64::try_from(res_lines).unwrap_or(u64::MAX)),
        );
        t.push_row(row);
    }
    t
}

fn stream_fleet_residuals(
    dataset: &hier_config_runtime::datasets::LoadedDataset,
    by_platform: bool,
) -> CliResult<(AnswerTable, EpistemicVerdict, usize)> {
    const STREAM_BATCH_SIZE: usize = 64;
    let names = dataset.device_names();
    let mut by_plat: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    let mut aggregated_rows: Vec<AnswerRow> = Vec::new();
    let mut worst_verdict = EpistemicVerdict::Proven;
    let mut total_unknowns = 0_usize;

    for chunk in names.chunks(STREAM_BATCH_SIZE) {
        let mut batch_snap = NetworkSnapshot::new();
        let mut batch_devs = Vec::with_capacity(chunk.len());
        for name in chunk {
            let dev = dataset.network.hydrate_single_device(name)?;
            if by_platform {
                let plat = dev
                    .residual
                    .source_platform
                    .map_or("unknown", platform_slug)
                    .to_string();
                let res_count = dev.residual.tree.lines(dev.residual.tree.root, false).len();
                let entry = by_plat.entry(plat).or_insert((0, 0));
                entry.0 += 1;
                entry.1 += res_count;
            }
            batch_devs.push((name.clone(), (*dev).clone()));
        }
        batch_snap.insert_devices(batch_devs);
        let ledger = UnknownsLedger::for_snapshot(&batch_snap);
        total_unknowns += ledger.entries.len();
        worst_verdict = match (worst_verdict, ledger.verdict) {
            (EpistemicVerdict::Unverifiable, _) | (_, EpistemicVerdict::Unverifiable) => {
                EpistemicVerdict::Unverifiable
            }
            (EpistemicVerdict::Conditional, _) | (_, EpistemicVerdict::Conditional) => {
                EpistemicVerdict::Conditional
            }
            (EpistemicVerdict::Proven, EpistemicVerdict::Proven) => EpistemicVerdict::Proven,
        };
        if !by_platform {
            let batch_table = FleetUnknownsSummaryQuestion::new().execute(&batch_snap);
            aggregated_rows.extend(batch_table.rows().iter().cloned());
        }
    }

    let table = if by_platform {
        build_by_platform_table(by_plat)
    } else {
        let empty = FleetUnknownsSummaryQuestion::new().execute(&NetworkSnapshot::new());
        let mut out = AnswerTable::new(empty.question().to_string(), empty.columns().to_vec());
        for row in aggregated_rows {
            out.push_row(row);
        }
        out
    };
    Ok((table, worst_verdict, total_unknowns))
}

fn emit_agent_bundle(snapshot: &NetworkSnapshot, args: &ResidualsArgs) -> CliResult<()> {
    let mut question = ResidualAgentBundleQuestion::new()
        .with_top_n(args.top.unwrap_or(DEFAULT_RESIDUAL_BUNDLE_TOP_N));
    if let Some(plat) = &args.platform {
        question = question.with_platform(plat);
    }
    let bundle = question.evaluate(snapshot);
    if !bundle.privacy_audit.passed {
        return Err(CliError::operational(format!(
            "privacy self-audit failed on residual agent bundle: {}",
            bundle.privacy_audit.violations.join("; ")
        )));
    }
    let json = serde_json::to_string_pretty(&bundle)?;
    println!("{json}");

    if args.require_proven && bundle.epistemic_summary.worst_verdict != EpistemicVerdict::Proven {
        return Err(CliError::epistemic(format!(
            "epistemic gate failed: bundle worst verdict is {:?} ({} cluster(s))",
            bundle.epistemic_summary.worst_verdict,
            bundle.clusters.len()
        )));
    }
    Ok(())
}
