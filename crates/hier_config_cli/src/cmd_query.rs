//! Universal Question Catalog command (`query` / `q`) backed by
//! `hier_config_runtime::questions::{SUPPORTED_QUESTIONS, dispatch_question}`.

use std::path::PathBuf;

use clap::Args;
use hier_config_questions_core::{
    AnswerColumn, AnswerColumnType, AnswerRow, AnswerTable, AnswerValue,
};
use hier_config_runtime::questions::{SUPPORTED_QUESTIONS, dispatch_question};
use serde_json::{Map, Value};

use crate::error::{CliError, CliResult};
use crate::output::{OutputFormat, render_answer_table};
use crate::snapshot::load_dataset;
use crate::table_ops::{TablePostProcess, apply_table_ops};

/// Arguments for `query` (alias `q`).
#[derive(Debug, Clone, Args)]
pub struct QueryArgs {
    /// Question name (`snake_case` or kebab-case, e.g. `node_properties` or `bgp-session-compatibility`).
    pub question: Option<String>,
    /// Snapshot directory or scenario JSON file.
    #[arg(short = 's', long = "snapshot")]
    pub snapshot: Option<PathBuf>,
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
        return Ok(());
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
    let dataset = load_dataset(snapshot_path, args.eager, args.stats)?;
    let params = build_params_json(args)?;
    let table = dispatch_question(&dataset, &slug, &args.nodes, &params)?;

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
    Ok(())
}
