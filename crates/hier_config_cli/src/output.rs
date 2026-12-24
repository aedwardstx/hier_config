//! Universal `AnswerTable` and `AuditReport` output pipeline supporting
//! `table`, `json`, `ndjson`, `csv`, `markdown`, `sarif`, and `junit`.

use std::fmt::Write as _;
use std::io::IsTerminal;

use clap::ValueEnum;
use hier_config_core::Platform;
use hier_config_questions::AuditReport;
use hier_config_questions_core::{
    AnswerColumn, AnswerColumnType, AnswerRow, AnswerTable, AnswerValue,
};
use serde_json::{Map, Value, json};

use crate::error::{CliError, CliResult};

/// Output format for tabular and audit commands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub enum OutputFormat {
    /// Unicode box-drawing table when stdout is a TTY, otherwise JSON.
    #[default]
    Auto,
    /// Unicode box-drawing table.
    Table,
    /// Pretty-printed JSON.
    Json,
    /// Newline-delimited JSON (one object per row).
    Ndjson,
    /// RFC 4180 CSV.
    Csv,
    /// GitHub-Flavored Markdown table.
    Markdown,
    /// SARIF v2.1.0 JSON.
    Sarif,
    /// `JUnit` XML.
    Junit,
}

impl OutputFormat {
    /// Resolves `Auto` to `Table` on a TTY or `Json` when piped.
    #[must_use]
    pub fn resolve_for_stdout(self) -> Self {
        match self {
            Self::Auto => {
                if std::io::stdout().is_terminal() {
                    Self::Table
                } else {
                    Self::Json
                }
            }
            other => other,
        }
    }
}

/// Parses a platform identifier (canonical name, `snake_case`, kebab-case, or short alias).
///
/// # Errors
/// Returns [`CliError`] if the platform name is unrecognized.
pub fn parse_platform(raw: &str) -> CliResult<Platform> {
    let normalized = raw.trim().to_ascii_lowercase().replace('-', "_");
    match normalized.as_str() {
        "arista_eos" | "eos" | "arista" => Ok(Platform::AristaEos),
        "aruba_aoscx" | "aoscx" | "aruba" => Ok(Platform::ArubaAoscx),
        "cisco_ios" | "ios" | "iosxe" | "cisco_iosxe" => Ok(Platform::CiscoIos),
        "cisco_nxos" | "nxos" => Ok(Platform::CiscoNxos),
        "cisco_xr" | "iosxr" | "xr" | "cisco_iosxr" => Ok(Platform::CiscoXr),
        "fortinet_fortios" | "fortios" | "fortigate" => Ok(Platform::FortinetFortios),
        "generic" => Ok(Platform::Generic),
        "hp_comware5" | "comware5" | "comware" => Ok(Platform::HpComware5),
        "hp_procurve" | "procurve" => Ok(Platform::HpProcurve),
        "huawei_vrp" | "vrp" | "huawei" => Ok(Platform::HuaweiVrp),
        "juniper_junos" | "junos" | "juniper" => Ok(Platform::JuniperJunos),
        "nokia_srl" | "srl" | "srlinux" => Ok(Platform::NokiaSrl),
        "ruckus_fastiron" | "fastiron" | "ruckus" => Ok(Platform::RuckusFastiron),
        "vyos" => Ok(Platform::Vyos),
        _ => {
            let valid: Vec<&str> = Platform::ALL.iter().map(|p| platform_slug(*p)).collect();
            Err(CliError::operational(format!(
                "unknown platform '{raw}'; valid platforms: {}",
                valid.join(", ")
            )))
        }
    }
}

/// Returns the canonical `snake_case` slug for `platform`.
pub const fn platform_slug(platform: Platform) -> &'static str {
    match platform {
        Platform::AristaEos => "arista_eos",
        Platform::ArubaAoscx => "aruba_aoscx",
        Platform::CiscoIos => "cisco_ios",
        Platform::CiscoNxos => "cisco_nxos",
        Platform::CiscoXr => "cisco_xr",
        Platform::FortinetFortios => "fortinet_fortios",
        Platform::Generic => "generic",
        Platform::HpComware5 => "hp_comware5",
        Platform::HpProcurve => "hp_procurve",
        Platform::HuaweiVrp => "huawei_vrp",
        Platform::JuniperJunos => "juniper_junos",
        Platform::NokiaSrl => "nokia_srl",
        Platform::RuckusFastiron => "ruckus_fastiron",
        Platform::Vyos => "vyos",
    }
}

/// Renders an [`AnswerTable`] in the requested [`OutputFormat`].
///
/// # Errors
/// Returns [`CliError`] if JSON serialization fails.
pub fn render_answer_table(
    table: &AnswerTable,
    format: OutputFormat,
    artifact_uri: &str,
) -> CliResult<String> {
    match format.resolve_for_stdout() {
        OutputFormat::Auto | OutputFormat::Table => Ok(render_unicode_table(table)),
        OutputFormat::Json => Ok(serde_json::to_string_pretty(table)?),
        OutputFormat::Ndjson => render_ndjson(table),
        OutputFormat::Csv => Ok(render_csv(table)),
        OutputFormat::Markdown => Ok(render_markdown(table)),
        OutputFormat::Sarif => render_table_sarif(table, artifact_uri),
        OutputFormat::Junit => Ok(render_table_junit(table)),
    }
}

/// Renders an [`AuditReport`] in the requested [`OutputFormat`].
///
/// # Errors
/// Returns [`CliError`] if JSON serialization fails.
pub fn render_audit_report(
    report: &AuditReport,
    snapshot_id: &str,
    format: OutputFormat,
) -> CliResult<String> {
    match format.resolve_for_stdout() {
        OutputFormat::Json => Ok(serde_json::to_string_pretty(report)?),
        OutputFormat::Sarif => {
            let sarif = hier_config_runtime::sarif::audit_report_to_sarif(snapshot_id, report);
            Ok(serde_json::to_string_pretty(&sarif)?)
        }
        OutputFormat::Junit => Ok(render_audit_junit(report, snapshot_id)),
        other => {
            let table = audit_report_to_table(report);
            render_answer_table(&table, other, snapshot_id)
        }
    }
}

/// Converts an [`AuditReport`] into a standard [`AnswerTable`].
#[must_use]
pub fn audit_report_to_table(report: &AuditReport) -> AnswerTable {
    let columns = vec![
        AnswerColumn::new("name", AnswerColumnType::String),
        AnswerColumn::new("passed", AnswerColumnType::Boolean),
        AnswerColumn::new("severity", AnswerColumnType::String),
        AnswerColumn::new("epistemic_verdict", AnswerColumnType::String),
        AnswerColumn::new("summary", AnswerColumnType::String),
    ];
    let mut table = AnswerTable::new("audit", columns);
    for finding in &report.findings {
        let mut row = AnswerRow::new();
        row.insert("name", AnswerValue::String(finding.name.clone()));
        row.insert("passed", AnswerValue::Bool(finding.passed));
        row.insert("severity", AnswerValue::String(finding.severity.clone()));
        row.insert(
            "epistemic_verdict",
            AnswerValue::String(format!("{:?}", finding.epistemic_verdict)),
        );
        row.insert("summary", AnswerValue::String(finding.summary.clone()));
        table.push_row(row);
    }
    table
}

fn cell_text(row: &AnswerRow, col: &str) -> String {
    match row.get(col) {
        None | Some(AnswerValue::Null) => String::new(),
        Some(AnswerValue::String(s)) => s.clone(),
        Some(v) => v.to_string(),
    }
}

fn render_unicode_table(table: &AnswerTable) -> String {
    if table.columns().is_empty() {
        return format!("(0 columns, {} rows)\n", table.rows().len());
    }

    let headers: Vec<&str> = table.columns().iter().map(|c| c.name.as_str()).collect();
    let grid: Vec<Vec<String>> = table
        .rows()
        .iter()
        .map(|row| headers.iter().map(|h| cell_text(row, h)).collect())
        .collect();

    let mut widths: Vec<usize> = headers.iter().map(|h| h.chars().count()).collect();
    for row in &grid {
        for (i, cell) in row.iter().enumerate() {
            widths[i] = widths[i].max(cell.chars().count());
        }
    }

    let mut out = String::new();
    push_border(&mut out, &widths, '┌', '┬', '┐');
    push_row(&mut out, &headers, &widths);
    push_border(&mut out, &widths, '├', '┼', '┤');
    for row in &grid {
        let refs: Vec<&str> = row.iter().map(String::as_str).collect();
        push_row(&mut out, &refs, &widths);
    }
    push_border(&mut out, &widths, '└', '┴', '┘');
    out
}

fn push_border(out: &mut String, widths: &[usize], left: char, mid: char, right: char) {
    out.push(left);
    for (idx, &w) in widths.iter().enumerate() {
        if idx > 0 {
            out.push(mid);
        }
        for _ in 0..(w + 2) {
            out.push('─');
        }
    }
    out.push(right);
    out.push('\n');
}

fn push_row(out: &mut String, cells: &[&str], widths: &[usize]) {
    out.push('│');
    for (cell, &w) in cells.iter().zip(widths.iter()) {
        let clean = cell.replace('\n', " ");
        let pad = w.saturating_sub(clean.chars().count());
        out.push(' ');
        out.push_str(&clean);
        for _ in 0..pad {
            out.push(' ');
        }
        out.push(' ');
        out.push('│');
    }
    out.push('\n');
}

fn render_ndjson(table: &AnswerTable) -> CliResult<String> {
    let mut out = String::new();
    for row in table.rows() {
        let mut obj = Map::new();
        for col in table.columns() {
            let val = row
                .get(&col.name)
                .map_or(Ok(Value::Null), serde_json::to_value)?;
            obj.insert(col.name.clone(), val);
        }
        out.push_str(&serde_json::to_string(&Value::Object(obj))?);
        out.push('\n');
    }
    Ok(out)
}

fn render_csv(table: &AnswerTable) -> String {
    let mut out = String::new();
    for (idx, col) in table.columns().iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(&csv_escape(&col.name));
    }
    out.push('\n');
    for row in table.rows() {
        for (idx, col) in table.columns().iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            out.push_str(&csv_escape(&cell_text(row, &col.name)));
        }
        out.push('\n');
    }
    out
}

fn csv_escape(s: &str) -> String {
    if s.contains(',') || s.contains('"') || s.contains('\n') || s.contains('\r') {
        let escaped = s.replace('"', "\"\"");
        format!("\"{escaped}\"")
    } else {
        s.to_string()
    }
}

fn render_markdown(table: &AnswerTable) -> String {
    if table.columns().is_empty() {
        return String::new();
    }
    let mut out = String::new();
    out.push('|');
    for col in table.columns() {
        let _ = write!(out, " {} |", col.name.replace('|', "\\|"));
    }
    out.push('\n');
    out.push('|');
    for _ in table.columns() {
        out.push_str(" --- |");
    }
    out.push('\n');
    for row in table.rows() {
        out.push('|');
        for col in table.columns() {
            let text = cell_text(row, &col.name)
                .replace('|', "\\|")
                .replace('\n', " ");
            let _ = write!(out, " {text} |");
        }
        out.push('\n');
    }
    out
}

fn render_table_sarif(table: &AnswerTable, artifact_uri: &str) -> CliResult<String> {
    let rule_id = format!("hier-config/{}", table.question());
    let results: Vec<Value> = table
        .rows()
        .iter()
        .map(|row| {
            let summary = table
                .columns()
                .iter()
                .map(|c| format!("{}={}", c.name, cell_text(row, &c.name)))
                .collect::<Vec<_>>()
                .join(", ");
            json!({
                "ruleId": rule_id,
                "level": "warning",
                "message": { "text": summary },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": artifact_uri }
                    }
                }]
            })
        })
        .collect();

    let sarif = json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "hier_config",
                    "version": env!("CARGO_PKG_VERSION"),
                    "informationUri": "https://hier-config.readthedocs.io/",
                    "rules": [{
                        "id": rule_id,
                        "name": table.question(),
                        "shortDescription": { "text": format!("hier_config question '{}'", table.question()) }
                    }]
                }
            },
            "results": results
        }]
    });
    Ok(serde_json::to_string_pretty(&sarif)?)
}

fn render_table_junit(table: &AnswerTable) -> String {
    let mut out = String::new();
    let _ = writeln!(out, r#"<?xml version="1.0" encoding="UTF-8"?>"#);
    let _ = writeln!(
        out,
        r#"<testsuite name="{}" tests="{}" failures="0">"#,
        xml_escape(table.question()),
        table.rows().len()
    );
    for (idx, row) in table.rows().iter().enumerate() {
        let name = format!("{}_{}", table.question(), idx + 1);
        let details = table
            .columns()
            .iter()
            .map(|c| format!("{}={}", c.name, cell_text(row, &c.name)))
            .collect::<Vec<_>>()
            .join(", ");
        let _ = writeln!(
            out,
            r#"  <testcase name="{}" classname="{}"><system-out>{}</system-out></testcase>"#,
            xml_escape(&name),
            xml_escape(table.question()),
            xml_escape(&details)
        );
    }
    out.push_str("</testsuite>\n");
    out
}

fn render_audit_junit(report: &AuditReport, snapshot_id: &str) -> String {
    let mut out = String::new();
    let _ = writeln!(out, r#"<?xml version="1.0" encoding="UTF-8"?>"#);
    let _ = writeln!(
        out,
        r#"<testsuite name="{}" tests="{}" failures="{}">"#,
        xml_escape(snapshot_id),
        report.findings.len(),
        report.failed_count
    );
    for finding in &report.findings {
        if finding.passed {
            let _ = writeln!(
                out,
                r#"  <testcase name="{}" classname="hier_config.audit"/>"#,
                xml_escape(&finding.name)
            );
        } else if finding.is_soft() {
            let _ = writeln!(
                out,
                r#"  <testcase name="{}" classname="hier_config.audit"><system-out>WARN (soft): {}</system-out></testcase>"#,
                xml_escape(&finding.name),
                xml_escape(&finding.summary)
            );
        } else {
            let _ = writeln!(
                out,
                r#"  <testcase name="{}" classname="hier_config.audit"><failure message="{}">{}</failure></testcase>"#,
                xml_escape(&finding.name),
                xml_escape(&finding.summary),
                xml_escape(&format!(
                    "verdict={:?} summary={}",
                    finding.epistemic_verdict, finding.summary
                ))
            );
        }
    }
    out.push_str("</testsuite>\n");
    out
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}
