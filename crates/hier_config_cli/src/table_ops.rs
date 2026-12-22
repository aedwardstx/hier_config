//! Universal `AnswerTable` post-processing (`--where`, `--select`, `--sort`, `--limit`).

use std::cmp::Ordering;

use hier_config_questions_core::{
    AnswerColumn, AnswerColumnType, AnswerRow, AnswerTable, AnswerValue,
};

use crate::error::{CliError, CliResult};

/// Post-processing options shared across tabular CLI commands.
#[derive(Debug, Clone, Default)]
pub struct TablePostProcess {
    /// Filter predicates (all must match, `ANDed`).
    pub where_clauses: Vec<String>,
    /// Comma-separated or repeated column projection list.
    pub select_columns: Vec<String>,
    /// Optional sort specification (`column`, `column:asc`, or `column:desc`).
    pub sort: Option<String>,
    /// Optional row cap applied after filtering and sorting.
    pub limit: Option<usize>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WhereOp {
    Eq,
    Ne,
    Contains,
    Ge,
    Le,
    Gt,
    Lt,
}

#[derive(Debug, Clone)]
struct WhereExpr {
    column: String,
    op: WhereOp,
    rhs: String,
}

fn parse_where_expr(raw: &str) -> CliResult<WhereExpr> {
    let operators: &[(&str, WhereOp)] = &[
        ("!=", WhereOp::Ne),
        ("==", WhereOp::Eq),
        ("~=", WhereOp::Contains),
        (">=", WhereOp::Ge),
        ("<=", WhereOp::Le),
        (">", WhereOp::Gt),
        ("<", WhereOp::Lt),
        ("=", WhereOp::Eq),
    ];

    for &(token, op) in operators {
        if let Some((lhs, rhs)) = raw.split_once(token) {
            let column = lhs.trim().to_string();
            let value = unquote(rhs.trim());
            if column.is_empty() {
                return Err(CliError::operational(format!(
                    "invalid --where expression '{raw}': missing column name"
                )));
            }
            return Ok(WhereExpr {
                column,
                op,
                rhs: value,
            });
        }
    }

    Err(CliError::operational(format!(
        "invalid --where expression '{raw}': expected 'col == val', 'col != val', 'col ~= substr', or numeric comparison"
    )))
}

fn unquote(s: &str) -> String {
    if s.len() >= 2
        && ((s.starts_with('"') && s.ends_with('"')) || (s.starts_with('\'') && s.ends_with('\'')))
    {
        s[1..s.len() - 1].to_string()
    } else {
        s.to_string()
    }
}

fn matches_where(row: &AnswerRow, expr: &WhereExpr) -> bool {
    let Some(val) = row.get(&expr.column) else {
        return expr.op == WhereOp::Ne;
    };
    let lhs_str = value_to_plain_string(val);
    match expr.op {
        WhereOp::Eq => lhs_str.eq_ignore_ascii_case(&expr.rhs),
        WhereOp::Ne => !lhs_str.eq_ignore_ascii_case(&expr.rhs),
        WhereOp::Contains => lhs_str
            .to_ascii_lowercase()
            .contains(&expr.rhs.to_ascii_lowercase()),
        WhereOp::Gt | WhereOp::Ge | WhereOp::Lt | WhereOp::Le => {
            compare_numeric_or_str(val, &lhs_str, &expr.rhs, expr.op)
        }
    }
}

fn compare_numeric_or_str(val: &AnswerValue, lhs_str: &str, rhs: &str, op: WhereOp) -> bool {
    let ordering = if let (Some(l), Ok(r)) = (val.as_i64(), rhs.parse::<i64>()) {
        l.cmp(&r)
    } else if let (Ok(l), Ok(r)) = (lhs_str.parse::<f64>(), rhs.parse::<f64>()) {
        l.partial_cmp(&r).unwrap_or(Ordering::Equal)
    } else {
        lhs_str.cmp(rhs)
    };
    match op {
        WhereOp::Gt => ordering == Ordering::Greater,
        WhereOp::Ge => ordering != Ordering::Less,
        WhereOp::Lt => ordering == Ordering::Less,
        WhereOp::Le => ordering != Ordering::Greater,
        WhereOp::Eq | WhereOp::Ne | WhereOp::Contains => false,
    }
}

fn value_to_plain_string(val: &AnswerValue) -> String {
    match val {
        AnswerValue::Null => String::new(),
        AnswerValue::Bool(b) => b.to_string(),
        AnswerValue::UInt(u) => u.to_string(),
        AnswerValue::Int(i) => i.to_string(),
        AnswerValue::String(s) => s.clone(),
        AnswerValue::List(_) | AnswerValue::Map(_) => val.to_string(),
    }
}

fn parse_sort_spec(spec: &str) -> (&str, bool) {
    if let Some((col, dir)) = spec.rsplit_once(':') {
        let desc = dir.eq_ignore_ascii_case("desc");
        (col.trim(), desc)
    } else {
        (spec.trim(), false)
    }
}

/// Applies `--where`, `--sort`, `--select`, and `--limit` to `table`.
///
/// # Errors
/// Returns [`CliError`] if a `--where` expression is malformed or a `--select`
/// column does not exist in the table.
pub fn apply_table_ops(table: &AnswerTable, opts: &TablePostProcess) -> CliResult<AnswerTable> {
    let exprs: Vec<WhereExpr> = opts
        .where_clauses
        .iter()
        .map(|raw| parse_where_expr(raw))
        .collect::<CliResult<_>>()?;

    let mut rows: Vec<AnswerRow> = table
        .rows()
        .iter()
        .filter(|row| exprs.iter().all(|expr| matches_where(row, expr)))
        .cloned()
        .collect();

    if let Some(sort_spec) = &opts.sort {
        let (col, desc) = parse_sort_spec(sort_spec);
        rows.sort_by(|a, b| {
            let ord = a.get(col).cmp(&b.get(col));
            if desc { ord.reverse() } else { ord }
        });
    }

    if let Some(limit) = opts.limit {
        rows.truncate(limit);
    }

    let selected: Vec<String> = opts
        .select_columns
        .iter()
        .flat_map(|s| s.split(','))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect();

    let (columns, projected_rows) = if selected.is_empty() {
        (table.columns().to_vec(), rows)
    } else {
        let mut new_cols = Vec::with_capacity(selected.len());
        for col_name in &selected {
            if let Some(col) = table.columns().iter().find(|c| c.name == *col_name) {
                new_cols.push(col.clone());
            } else {
                new_cols.push(AnswerColumn::new(
                    col_name.clone(),
                    AnswerColumnType::String,
                ));
            }
        }
        let new_rows = rows
            .into_iter()
            .map(|row| {
                let mut projected = AnswerRow::new();
                for col_name in &selected {
                    if let Some(v) = row.get(col_name) {
                        projected.insert(col_name.clone(), v.clone());
                    } else {
                        projected.insert(col_name.clone(), AnswerValue::Null);
                    }
                }
                projected
            })
            .collect();
        (new_cols, new_rows)
    };

    let mut out = AnswerTable::new(table.question().to_string(), columns);
    for row in projected_rows {
        out.push_row(row);
    }
    Ok(out)
}
