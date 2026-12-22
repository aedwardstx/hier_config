//! Declarative scenario runner (`scenario`) with optional `LazySnapshot` parity
//! verification (`--verify-lazy-parity`).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use clap::Args;
use hier_config_questions::{
    BgpSessionCompatibilityQuestion, LazySnapshot, NodePropertiesQuestion,
};
use hier_config_questions_core::{
    AnswerColumn, AnswerColumnType, AnswerRow, AnswerTable, AnswerValue,
    InterfacePropertiesQuestion, RoutesQuestion,
};
use hier_config_runtime::assertions::evaluate_assertions;
use hier_config_runtime::datasets::{LoadedDataset, load_scenario_file};

use crate::error::{CliError, CliResult};
use crate::output::{OutputFormat, render_answer_table};

/// Arguments for `scenario`.
#[derive(Debug, Clone, Args)]
pub struct ScenarioArgs {
    /// One or more declarative scenario JSON files or directories containing `*.json` scenarios.
    #[arg(required = true, num_args = 1..)]
    pub paths: Vec<PathBuf>,
    /// Verify `LazySnapshot` query parity against eager `NetworkSnapshot` for every scenario.
    #[arg(long = "verify-lazy-parity")]
    pub verify_lazy_parity: bool,
    /// Stop execution after the first failing scenario.
    #[arg(long = "fail-fast")]
    pub fail_fast: bool,
    /// Output format (`auto`, `table`, `json`, `ndjson`, `csv`, `markdown`, `sarif`, `junit`).
    #[arg(long = "output", value_enum, default_value_t = OutputFormat::Auto)]
    pub output: OutputFormat,
}

fn expand_scenario_paths(inputs: &[PathBuf]) -> CliResult<Vec<PathBuf>> {
    let mut files = Vec::new();
    for path in inputs {
        if !path.exists() {
            return Err(CliError::operational(format!(
                "scenario path does not exist: {}",
                path.display()
            )));
        }
        if path.is_file() {
            files.push(path.clone());
        } else if path.is_dir() {
            let mut dir_entries: Vec<PathBuf> = fs::read_dir(path)?
                .filter_map(Result::ok)
                .map(|entry| entry.path())
                .filter(|p| {
                    p.is_file()
                        && p.extension()
                            .and_then(|ext| ext.to_str())
                            .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
                })
                .collect();
            dir_entries.sort();
            files.extend(dir_entries);
        }
    }
    if files.is_empty() {
        return Err(CliError::operational(
            "no scenario JSON files found in the specified path(s)",
        ));
    }
    Ok(files)
}

fn canonical_table_rows(table: &AnswerTable) -> Vec<String> {
    let mut rows: Vec<String> = table
        .rows()
        .iter()
        .map(|row| {
            let pairs: BTreeMap<&str, String> = table
                .columns()
                .iter()
                .filter_map(|col| {
                    row.get(&col.name)
                        .map(|val| (col.name.as_str(), val.to_string()))
                })
                .collect();
            serde_json::to_string(&pairs).unwrap_or_default()
        })
        .collect();
    rows.sort();
    rows
}

fn verify_lazy_parity(dataset: &LoadedDataset) -> CliResult<Result<(), String>> {
    let eager_snapshot = dataset.snapshot()?;
    let eager_dataplane = dataset.dataplane()?;

    // Build a LazySnapshot from the same device sources, plus any neutral overrides
    // for devices whose raw source is neutral JSON or has scenario extras.
    let mut cli_sources = BTreeMap::new();
    let mut neutral_overrides = BTreeMap::new();
    for (name, dev) in eager_snapshot.devices() {
        if let Some((Some(platform), text)) = dataset.raw_sources.get(name) {
            cli_sources.insert(name.clone(), (Some(*platform), text.clone()));
        } else {
            neutral_overrides.insert(name.clone(), dev.clone());
        }
    }

    let mut lazy = LazySnapshot::from_map(cli_sources);
    if let Some(l1) = &dataset.layer1_topology {
        lazy = lazy.with_layer1_topology(l1.clone());
    }
    if let Some(facts) = &dataset.operational_facts {
        lazy = lazy.with_facts(facts.clone());
    }
    if !neutral_overrides.is_empty() {
        lazy = lazy.fork_with_neutral_overrides(neutral_overrides);
    }

    let mut lazy_names = lazy.device_names();
    lazy_names.sort();
    let mut eager_names: Vec<String> = eager_snapshot.devices().keys().cloned().collect();
    eager_names.sort();
    if lazy_names != eager_names {
        return Ok(Err(format!(
            "device list mismatch: lazy={} eager={}",
            lazy_names.len(),
            eager_names.len()
        )));
    }

    let eager_nodes = NodePropertiesQuestion::new().execute(&eager_snapshot);
    let lazy_nodes = lazy.node_properties(&[])?;
    if canonical_table_rows(&lazy_nodes) != canonical_table_rows(&eager_nodes) {
        return Ok(Err(format!(
            "node_properties mismatch: lazy={} rows vs eager={} rows",
            lazy_nodes.rows().len(),
            eager_nodes.rows().len()
        )));
    }

    let eager_ifaces = InterfacePropertiesQuestion::new().execute(&eager_snapshot);
    let lazy_ifaces = lazy.interface_properties(&[])?;
    if canonical_table_rows(&lazy_ifaces) != canonical_table_rows(&eager_ifaces) {
        return Ok(Err(format!(
            "interface_properties mismatch: lazy={} rows vs eager={} rows",
            lazy_ifaces.rows().len(),
            eager_ifaces.rows().len()
        )));
    }

    let eager_bgp = BgpSessionCompatibilityQuestion::new().execute(&eager_dataplane);
    let lazy_bgp = lazy.bgp_session_compatibility(&[])?;
    if canonical_table_rows(&lazy_bgp) != canonical_table_rows(&eager_bgp) {
        return Ok(Err(format!(
            "bgp_session_compatibility mismatch: lazy={} rows vs eager={} rows",
            lazy_bgp.rows().len(),
            eager_bgp.rows().len()
        )));
    }

    let eager_routes = RoutesQuestion::new().execute(&eager_dataplane);
    let lazy_routes = lazy.routes(&[])?;
    if canonical_table_rows(&lazy_routes) != canonical_table_rows(&eager_routes) {
        return Ok(Err(format!(
            "routes mismatch: lazy={} rows vs eager={} rows",
            lazy_routes.rows().len(),
            eager_routes.rows().len()
        )));
    }

    Ok(Ok(()))
}

fn scenario_label(path: &Path) -> String {
    path.file_name()
        .and_then(|s| s.to_str())
        .map_or_else(|| path.display().to_string(), ToString::to_string)
}

/// Runs declarative JSON scenarios and optionally verifies `LazySnapshot` parity.
///
/// # Errors
/// Returns [`CliError`] with exit code `1` on I/O or JSON parse error, or exit
/// code `2` if any scenario check or lazy-parity verification fails.
pub fn run_scenario(args: &ScenarioArgs) -> CliResult<()> {
    let files = expand_scenario_paths(&args.paths)?;

    let columns = vec![
        AnswerColumn::new("scenario", AnswerColumnType::String),
        AnswerColumn::new("devices", AnswerColumnType::Integer),
        AnswerColumn::new("checks_total", AnswerColumnType::Integer),
        AnswerColumn::new("checks_passed", AnswerColumnType::Integer),
        AnswerColumn::new("checks_failed", AnswerColumnType::Integer),
        AnswerColumn::new("lazy_parity", AnswerColumnType::String),
        AnswerColumn::new("status", AnswerColumnType::String),
    ];
    let mut table = AnswerTable::new("scenario_results", columns);

    let mut total_failed_scenarios = 0_usize;
    let mut failure_details = Vec::new();

    for path in &files {
        let dataset = load_scenario_file(path)?;
        let assertions = evaluate_assertions(&dataset, None, 1)?;
        let scenario_items: Vec<_> = if dataset.scenario_checks.is_empty() {
            assertions.assertions
        } else {
            assertions
                .assertions
                .into_iter()
                .filter(|item| {
                    item.rule
                        .as_ref()
                        .is_some_and(|rule| rule.kind == "scenario_check")
                })
                .collect()
        };

        let checks_total = scenario_items.len();
        let checks_passed = scenario_items.iter().filter(|item| item.passed).count();
        let checks_failed = checks_total.saturating_sub(checks_passed);

        let (lazy_parity_label, parity_ok) = if args.verify_lazy_parity {
            match verify_lazy_parity(&dataset)? {
                Ok(()) => ("PASS".to_string(), true),
                Err(reason) => (format!("FAIL ({reason})"), false),
            }
        } else {
            ("SKIPPED".to_string(), true)
        };

        let passed = checks_failed == 0 && parity_ok;
        let label = scenario_label(path);
        if !passed {
            total_failed_scenarios += 1;
            failure_details.push(format!(
                "{label}: {checks_failed}/{checks_total} check(s) failed, lazy_parity={lazy_parity_label}"
            ));
        }

        let mut row = AnswerRow::new();
        row.insert("scenario", AnswerValue::String(label));
        row.insert(
            "devices",
            AnswerValue::UInt(u64::try_from(dataset.device_count()).unwrap_or(u64::MAX)),
        );
        row.insert(
            "checks_total",
            AnswerValue::UInt(u64::try_from(checks_total).unwrap_or(u64::MAX)),
        );
        row.insert(
            "checks_passed",
            AnswerValue::UInt(u64::try_from(checks_passed).unwrap_or(u64::MAX)),
        );
        row.insert(
            "checks_failed",
            AnswerValue::UInt(u64::try_from(checks_failed).unwrap_or(u64::MAX)),
        );
        row.insert("lazy_parity", AnswerValue::String(lazy_parity_label));
        row.insert(
            "status",
            AnswerValue::String(if passed { "PASS" } else { "FAIL" }.to_string()),
        );
        table.push_row(row);

        if args.fail_fast && !passed {
            break;
        }
    }

    let rendered = render_answer_table(&table, args.output, "scenario")?;
    print!("{rendered}");

    if total_failed_scenarios > 0 {
        return Err(CliError::verification(format!(
            "scenario runner failed: {total_failed_scenarios}/{} scenario(s) failed ({})",
            table.rows().len(),
            failure_details.join("; ")
        )));
    }
    Ok(())
}
