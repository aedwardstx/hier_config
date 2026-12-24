//! Universal Question Catalog command (`query` / `q`) backed by
//! `hier_config_runtime::questions::{SUPPORTED_QUESTIONS, dispatch_question}`.

use std::path::PathBuf;

use clap::Args;
use hier_config_questions_core::{
    AnswerColumn, AnswerColumnType, AnswerRow, AnswerTable, AnswerValue, TableDiffOptions,
};
use hier_config_runtime::questions::{
    SUPPORTED_QUESTIONS, dispatch_question, dispatch_question_differential,
};
use serde_json::{Map, Value};

use crate::error::{CliError, CliResult};
use crate::output::{OutputFormat, render_answer_table};
use crate::snapshot::{load_dataset, load_fork_spec};
use crate::table_ops::{TablePostProcess, apply_table_ops};

/// Arguments for `query` (alias `q`).
// Independent CLI flags derived by clap naturally use boolean fields.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Args)]
pub struct QueryArgs {
    /// Question name (`snake_case` or kebab-case, e.g. `node_properties` or `bgp-session-compatibility`).
    pub question: Option<String>,
    /// Snapshot directory or scenario JSON file.
    #[arg(short = 's', long = "snapshot")]
    pub snapshot: Option<PathBuf>,
    /// Reference (baseline) snapshot for differential comparison (exits with code 2 on differences).
    #[arg(long = "reference")]
    pub reference: Option<PathBuf>,
    /// What-if `SnapshotFork` JSON file path or inline JSON (`{...}`).
    ///
    /// When passed without `--reference`, compares `-s` (reference) against its fork (candidate).
    #[arg(long = "fork")]
    pub fork: Option<String>,
    /// Retain unchanged rows in differential output (default drops unchanged rows).
    #[arg(long = "include-unchanged")]
    pub include_unchanged: bool,
    /// Exclude rows whose key exists in only one snapshot during differential comparison.
    #[arg(long = "exclude-one-table-keys")]
    pub exclude_one_table_keys: bool,
    /// Assert that the post-processed query table has zero rows (exits with code 2 otherwise).
    #[arg(long = "assert-zero-results")]
    pub assert_zero_results: bool,
    /// Assert that the post-processed query table has exactly N rows (exits with code 2 otherwise).
    #[arg(long = "assert-num-results")]
    pub assert_num_results: Option<usize>,
    /// List all supported questions in the catalog.
    #[arg(long = "list")]
    pub list: bool,
    /// Describe a specific question by name.
    #[arg(long = "describe")]
    pub describe: Option<String>,
    /// Filter target nodes (repeatable or glob, e.g. `leaf*`).
    #[arg(long = "node")]
    pub nodes: Vec<String>,
    /// Question parameter in `key=value` format (repeatable).
    #[arg(long = "param")]
    pub params: Vec<String>,
    /// Raw JSON object of question parameters.
    #[arg(long = "params-json")]
    pub params_json: Option<String>,
    /// Row filter predicate (repeatable, e.g. `status != ESTABLISHED`).
    #[arg(long = "where")]
    pub where_clauses: Vec<String>,
    /// Comma-separated columns to project.
    #[arg(long = "select")]
    pub select: Vec<String>,
    /// Sort by `column`, `column:asc`, or `column:desc`.
    #[arg(long = "sort")]
    pub sort: Option<String>,
    /// Maximum number of rows to emit.
    #[arg(long = "limit")]
    pub limit: Option<usize>,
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

fn normalize_question_slug(raw: &str) -> String {
    raw.trim().to_ascii_lowercase().replace('-', "_")
}

fn build_params_json(args: &QueryArgs) -> CliResult<Value> {
    let mut map = if let Some(raw_json) = &args.params_json {
        match serde_json::from_str::<Value>(raw_json)? {
            Value::Object(m) => m,
            _ => {
                return Err(CliError::operational("--params-json must be a JSON object"));
            }
        }
    } else {
        Map::new()
    };

    for pair in &args.params {
        let Some((k, v)) = pair.split_once('=') else {
            return Err(CliError::operational(format!(
                "invalid --param '{pair}': expected key=value"
            )));
        };
        let key = k.trim().to_string();
        let val_str = v.trim();
        let val = serde_json::from_str::<Value>(val_str)
            .unwrap_or_else(|_| Value::String(val_str.to_string()));
        map.insert(key, val);
    }

    Ok(Value::Object(map))
}

fn describe_question_category(slug: &str) -> &'static str {
    if slug.starts_with("bgp_")
        || slug.starts_with("ospf_")
        || slug.starts_with("isis_")
        || slug.starts_with("eigrp_")
    {
        "routing"
    } else if slug.contains("multicast") || slug.contains("mvpn") {
        "multicast"
    } else if slug.contains("mpls") || slug.contains("srv6") || slug.contains("ti_lfa") {
        "mpls_srv6"
    } else if slug.contains("filter")
        || slug.contains("acl")
        || slug.contains("zone")
        || slug.contains("nat")
    {
        "security"
    } else if slug.contains("reachability")
        || slug.contains("traceroute")
        || slug.contains("loop")
        || slug.contains("multipath")
    {
        "dataplane"
    } else if slug.contains("evpn")
        || slug.contains("vxlan")
        || slug.contains("mlag")
        || slug.contains("stp")
        || slug.contains("vlan")
    {
        "switching_overlay"
    } else if slug.contains("unknowns")
        || slug.contains("coverage")
        || slug.contains("parse")
        || slug.contains("vi_")
    {
        "epistemic_introspection"
    } else {
        "general"
    }
}

/// Runs `query` / `q`.
///
/// # Errors
/// Returns [`CliError`] on invalid arguments, unknown question, or snapshot load error.
pub fn run_query(args: &QueryArgs) -> CliResult<()> {
    if args.list || args.describe.is_some() {
        return run_query_catalog(args);
    }

    let raw_question = args.question.as_deref().ok_or_else(|| {
        CliError::operational(
            "missing question name; pass `<QUESTION> -s <SNAPSHOT>`, `--list`, or `--describe <NAME>`",
        )
    })?;
    let snapshot_path = args.snapshot.as_deref().ok_or_else(|| {
        CliError::operational("missing `-s / --snapshot <PATH>` for query execution")
    })?;

    let slug = normalize_question_slug(raw_question);
    let params = build_params_json(args)?;
    let is_differential = args.reference.is_some() || args.fork.is_some();

    let table = if is_differential {
        execute_differential_query(args, snapshot_path, &slug, &params)?
    } else {
        let dataset = load_dataset(snapshot_path, args.eager, args.stats)?;
        dispatch_question(&dataset, &slug, &args.nodes, &params)?
    };

    let post = TablePostProcess {
        where_clauses: args.where_clauses.clone(),
        select_columns: args.select.clone(),
        sort: args.sort.clone(),
        limit: args.limit,
    };
    let processed = apply_table_ops(&table, &post)?;
    let rendered = render_answer_table(
        &processed,
        args.output,
        &snapshot_path.display().to_string(),
    )?;
    print!("{rendered}");

    let row_count = processed.rows().len();
    if args.assert_zero_results && row_count != 0 {
        return Err(CliError::verification(format!(
            "query '{slug}' expected 0 results, found {row_count}"
        )));
    }
    if let Some(expected) = args.assert_num_results
        && row_count != expected
    {
        return Err(CliError::verification(format!(
            "query '{slug}' expected {expected} result(s), found {row_count}"
        )));
    }

    if is_differential && !args.assert_zero_results && args.assert_num_results.is_none() {
        let diff_count = count_diff_rows(&processed, args.include_unchanged);
        if diff_count > 0 {
            return Err(CliError::verification(format!(
                "differential query '{slug}' found {diff_count} difference(s)"
            )));
        }
    }
    Ok(())
}

fn run_query_catalog(args: &QueryArgs) -> CliResult<()> {
    if args.list {
        let columns = vec![
            AnswerColumn::new("question", AnswerColumnType::String),
            AnswerColumn::new("category", AnswerColumnType::String),
        ];
        let mut table = AnswerTable::new("question_catalog", columns);
        for &slug in SUPPORTED_QUESTIONS {
            let mut row = AnswerRow::new();
            row.insert("question", AnswerValue::String(slug.to_string()));
            row.insert(
                "category",
                AnswerValue::String(describe_question_category(slug).to_string()),
            );
            table.push_row(row);
        }
        let post = TablePostProcess {
            where_clauses: args.where_clauses.clone(),
            select_columns: args.select.clone(),
            sort: args.sort.clone(),
            limit: args.limit,
        };
        let filtered = apply_table_ops(&table, &post)?;
        let rendered = render_answer_table(&filtered, args.output, "question_catalog")?;
        print!("{rendered}");
        return Ok(());
    }

    if let Some(target) = &args.describe {
        let slug = normalize_question_slug(target);
        if !SUPPORTED_QUESTIONS.contains(&slug.as_str()) {
            return Err(CliError::operational(format!(
                "unknown question '{target}'; run `hier-config query --list` to see all {} questions",
                SUPPORTED_QUESTIONS.len()
            )));
        }
        let columns = vec![
            AnswerColumn::new("question", AnswerColumnType::String),
            AnswerColumn::new("category", AnswerColumnType::String),
            AnswerColumn::new("usage", AnswerColumnType::String),
        ];
        let mut table = AnswerTable::new("question_describe", columns);
        let mut row = AnswerRow::new();
        row.insert("question", AnswerValue::String(slug.clone()));
        row.insert(
            "category",
            AnswerValue::String(describe_question_category(&slug).to_string()),
        );
        row.insert(
            "usage",
            AnswerValue::String(format!(
                "hier-config query {slug} -s <SNAPSHOT> [--node <GLOB>] [--param k=v]"
            )),
        );
        table.push_row(row);
        let rendered = render_answer_table(&table, args.output, &slug)?;
        print!("{rendered}");
    }
    Ok(())
}

fn execute_differential_query(
    args: &QueryArgs,
    snapshot_path: &std::path::Path,
    slug: &str,
    params: &Value,
) -> CliResult<AnswerTable> {
    let (baseline_ds, proposed_ds) = match (&args.reference, &args.fork) {
        (Some(ref_path), Some(fork_spec)) => {
            let baseline_ds = load_dataset(ref_path, args.eager, args.stats)?;
            let base_cand = load_dataset(snapshot_path, args.eager, args.stats)?;
            let spec = load_fork_spec(fork_spec)?;
            let proposed_ds = base_cand.fork("fork", &spec)?;
            (baseline_ds, proposed_ds)
        }
        (Some(ref_path), None) => {
            let baseline_ds = load_dataset(ref_path, args.eager, args.stats)?;
            let proposed_ds = load_dataset(snapshot_path, args.eager, args.stats)?;
            (baseline_ds, proposed_ds)
        }
        (None, Some(fork_spec)) => {
            let baseline_ds = load_dataset(snapshot_path, args.eager, args.stats)?;
            let spec = load_fork_spec(fork_spec)?;
            let proposed_ds = baseline_ds.fork("fork", &spec)?;
            (baseline_ds, proposed_ds)
        }
        (None, None) => unreachable!(),
    };
    let options = TableDiffOptions {
        include_one_table_keys: !args.exclude_one_table_keys,
        include_unchanged: args.include_unchanged,
        ..TableDiffOptions::default()
    };
    Ok(dispatch_question_differential(
        &baseline_ds,
        &proposed_ds,
        slug,
        &args.nodes,
        params,
        &options,
    )?)
}

fn count_diff_rows(table: &AnswerTable, include_unchanged: bool) -> usize {
    if !include_unchanged {
        return table.rows().len();
    }
    table
        .rows()
        .iter()
        .filter(|row| match row.get("changed") {
            Some(AnswerValue::Bool(changed)) => *changed,
            _ => !matches!(row.get("key_presence"), Some(AnswerValue::String(s)) if s == "both"),
        })
        .count()
}
