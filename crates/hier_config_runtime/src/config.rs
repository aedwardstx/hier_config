//! Declarative JSON server configuration (`--config <PATH>`) and per-source
//! assertion suite catalog with hot-reload on file reads.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::RwLock;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
#[cfg(feature = "openapi")]
use utoipa::ToSchema;

use crate::assertions::{
    AssertionFailureDiagnosis, AssertionItem, AssertionRuleDto, AssertionsResponse,
    canonicalize_category_and_tags, diagnose_table_assertion_failure, run_assertions_explicit,
};
use crate::datasets::LoadedDataset;
use crate::error::ServerError;
use crate::questions::dispatch_question;

/// Top-level declarative server configuration file (`--config /path/to/server.json`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ServerConfigFile {
    /// Optional server runtime options (overridden by explicit CLI flags).
    #[serde(default)]
    pub server: ServerOptionsConfig,
    /// Optional global assertion suites available on every loaded dataset.
    #[serde(default)]
    pub assertions: GlobalAssertionsConfig,
    /// Named configuration sources (`repo`, `config_dir`, `snapshot`, `scenario`).
    #[serde(default)]
    pub sources: Vec<SourceConfigEntry>,
}

/// Optional server runtime settings inside [`ServerConfigFile`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ServerOptionsConfig {
    /// Optional bind address (e.g. `"127.0.0.1:8080"`).
    #[serde(default)]
    pub bind: Option<String>,
    /// Optional examples directory.
    #[serde(default)]
    pub examples_dir: Option<PathBuf>,
    /// Optional scenarios directory.
    #[serde(default)]
    pub scenarios_dir: Option<PathBuf>,
    /// Optional default user inventory JSON file.
    #[serde(default)]
    pub inventory: Option<PathBuf>,
    /// Enable MCP endpoint (`POST /mcp`).
    #[serde(default)]
    pub enable_mcp: Option<bool>,
    /// Enable read-only mode.
    #[serde(default)]
    pub read_only: Option<bool>,
    /// Enable diagnostics capture mode.
    #[serde(default)]
    pub diag_mode: Option<bool>,
}

/// Global assertion files / directories available across all datasets.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GlobalAssertionsConfig {
    /// Individual JSON assertion suite files.
    #[serde(default)]
    pub files: Vec<PathBuf>,
    /// Directories scanned for `*.json` assertion suite files.
    #[serde(default)]
    pub dirs: Vec<PathBuf>,
}

/// Source kind inside [`SourceConfigEntry`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceKind {
    /// Lazy giant repository directory (discovered as `repo:<dir_name>`).
    Repo,
    /// Eagerly loaded flat/nested config directory (`dir:<label>`).
    ConfigDir,
    /// Standard snapshot directory (`configs/` + optional `layer1_topology.json`).
    Snapshot,
    /// Declarative `schema_version: 1` JSON scenario file.
    Scenario,
}

/// Single named configuration source with optional inventory & attached assertion suites.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SourceConfigEntry {
    /// Optional explicit snapshot ID (defaults to `repo:<dir_name>` / `dir:<label>` / filename).
    #[serde(default)]
    pub id: Option<String>,
    /// Source kind (`repo`, `config_dir`, `snapshot`, `scenario`).
    pub kind: SourceKind,
    /// Path to the repository/directory/file (relative to the config file or absolute; `~` supported).
    pub path: PathBuf,
    /// Optional source-specific inventory JSON file.
    #[serde(default)]
    pub inventory: Option<PathBuf>,
    /// Attached JSON assertion suite files bound to this source.
    #[serde(default)]
    pub assertions: Vec<PathBuf>,
    /// Attached directories scanned for `*.json` assertion suite files bound to this source.
    #[serde(default)]
    pub assertions_dirs: Vec<PathBuf>,
}

impl ServerConfigFile {
    /// Loads and parses a [`ServerConfigFile`] from `path`, resolving all relative paths
    /// against `path`'s parent directory and expanding leading `~/`.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::BadRequest`] if the file cannot be read or parsed.
    pub fn from_file(path: &Path) -> Result<Self, ServerError> {
        let expanded = expand_tilde(path);
        let raw = std::fs::read_to_string(&expanded).map_err(|err| {
            ServerError::BadRequest(format!(
                "failed to read server config '{}': {err}",
                expanded.display()
            ))
        })?;
        let mut cfg: Self = serde_json::from_str(&raw).map_err(|err| {
            ServerError::BadRequest(format!(
                "failed to parse server config JSON '{}': {err}",
                expanded.display()
            ))
        })?;
        let base_dir = expanded
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));

        cfg.server.examples_dir = cfg
            .server
            .examples_dir
            .take()
            .map(|p| resolve_path(base_dir, &p));
        cfg.server.scenarios_dir = cfg
            .server
            .scenarios_dir
            .take()
            .map(|p| resolve_path(base_dir, &p));
        cfg.server.inventory = cfg
            .server
            .inventory
            .take()
            .map(|p| resolve_path(base_dir, &p));
        cfg.assertions.files = cfg
            .assertions
            .files
            .into_iter()
            .map(|p| resolve_path(base_dir, &p))
            .collect();
        cfg.assertions.dirs = cfg
            .assertions
            .dirs
            .into_iter()
            .map(|p| resolve_path(base_dir, &p))
            .collect();
        for src in &mut cfg.sources {
            src.path = resolve_path(base_dir, &src.path);
            src.inventory = src.inventory.take().map(|p| resolve_path(base_dir, &p));
            src.assertions = src
                .assertions
                .drain(..)
                .map(|p| resolve_path(base_dir, &p))
                .collect();
            src.assertions_dirs = src
                .assertions_dirs
                .drain(..)
                .map(|p| resolve_path(base_dir, &p))
                .collect();
        }
        Ok(cfg)
    }
}

/// Expands a leading `~/` to `$HOME/`.
#[must_use]
pub fn expand_tilde(path: &Path) -> PathBuf {
    let Some(s) = path.to_str() else {
        return path.to_path_buf();
    };
    if let Some(rest) = s.strip_prefix("~/")
        && let Ok(home) = std::env::var("HOME")
    {
        return PathBuf::from(home).join(rest);
    }
    path.to_path_buf()
}

fn resolve_path(base_dir: &Path, raw: &Path) -> PathBuf {
    let p = expand_tilde(raw);
    if p.is_absolute() { p } else { base_dir.join(p) }
}

/// Metadata summary for a single attached assertion suite file.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct AttachedSuiteInfo {
    /// Stable suite identifier (e.g. `"file:w2_prod_hygiene"`).
    pub id: String,
    /// Human-readable suite name from JSON `"name"` (or filename stem).
    pub name: String,
    /// Optional description from JSON `"description"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Number of assertions inside this suite.
    pub rule_count: usize,
    /// Scope (`"source"` or `"global"`).
    pub scope: String,
    /// Source JSON file path on disk.
    pub path: String,
}

#[derive(Debug, Clone, Default)]
struct SuiteRoots {
    files: Vec<PathBuf>,
    dirs: Vec<PathBuf>,
}

/// Live catalog of per-source and global JSON assertion suites (hot-reloaded on read).
#[derive(Debug, Default)]
pub struct AssertionSuiteCatalog {
    global: RwLock<SuiteRoots>,
    per_source: RwLock<BTreeMap<String, SuiteRoots>>,
}

impl AssertionSuiteCatalog {
    /// Creates an empty [`AssertionSuiteCatalog`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            global: RwLock::new(SuiteRoots {
                files: Vec::new(),
                dirs: Vec::new(),
            }),
            per_source: RwLock::new(BTreeMap::new()),
        }
    }

    /// Registers global assertion files and directories.
    pub fn add_global(&self, files: Vec<PathBuf>, dirs: Vec<PathBuf>) {
        if let Ok(mut g) = self.global.write() {
            g.files.extend(files);
            g.dirs.extend(dirs);
        }
    }

    /// Registers source-specific assertion files and directories bound to `snapshot_id`.
    pub fn add_for_source(&self, snapshot_id: String, files: Vec<PathBuf>, dirs: Vec<PathBuf>) {
        if files.is_empty() && dirs.is_empty() {
            return;
        }
        if let Ok(mut map) = self.per_source.write() {
            let entry = map.entry(snapshot_id).or_default();
            entry.files.extend(files);
            entry.dirs.extend(dirs);
        }
    }

    /// Lists all attached + global assertion suites available for `snapshot_id` (hot-reloading
    /// directories and JSON headers on every call).
    #[must_use]
    pub fn list_for_snapshot(&self, snapshot_id: &str) -> Vec<AttachedSuiteInfo> {
        let mut out = Vec::new();
        let mut seen_paths = BTreeSet::new();

        let source_roots = self
            .per_source
            .read()
            .ok()
            .and_then(|m| m.get(snapshot_id).cloned())
            .unwrap_or_default();
        for p in expand_suite_paths(&source_roots) {
            if seen_paths.insert(p.clone())
                && let Some(info) = inspect_suite_file(&p, "source")
            {
                out.push(info);
            }
        }

        let global_roots = self.global.read().ok().map_or_default(|g| g.clone());
        for p in expand_suite_paths(&global_roots) {
            if seen_paths.insert(p.clone())
                && let Some(info) = inspect_suite_file(&p, "global")
            {
                out.push(info);
            }
        }

        out
    }

    /// Resolves `suite_id` (or `"all"`) to the list of backing JSON file paths for `snapshot_id`.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::NotFound`] if `suite_id` is not registered for `snapshot_id`.
    pub fn resolve_suite_paths(
        &self,
        snapshot_id: &str,
        suite_id: &str,
    ) -> Result<Vec<PathBuf>, ServerError> {
        let suites = self.list_for_snapshot(snapshot_id);
        if suite_id.eq_ignore_ascii_case("all") {
            if suites.is_empty() {
                return Err(ServerError::NotFound(format!(
                    "no attached assertion suites configured for snapshot '{snapshot_id}'"
                )));
            }
            return Ok(suites.into_iter().map(|s| PathBuf::from(s.path)).collect());
        }
        suites
            .into_iter()
            .find(|s| s.id == suite_id || s.name == suite_id)
            .map(|s| vec![PathBuf::from(s.path)])
            .ok_or_else(|| {
                ServerError::NotFound(format!(
                    "assertion suite '{suite_id}' not found for snapshot '{snapshot_id}'"
                ))
            })
    }
}

fn expand_suite_paths(roots: &SuiteRoots) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    for f in &roots.files {
        if f.is_file() {
            paths.push(f.clone());
        }
    }
    for dir in &roots.dirs {
        if let Ok(rd) = std::fs::read_dir(dir) {
            let mut dir_files: Vec<PathBuf> = rd
                .filter_map(Result::ok)
                .map(|e| e.path())
                .filter(|p| {
                    p.is_file()
                        && p.extension()
                            .and_then(|e| e.to_str())
                            .is_some_and(|e| e.eq_ignore_ascii_case("json"))
                })
                .collect();
            dir_files.sort();
            paths.extend(dir_files);
        }
    }
    paths
}

fn inspect_suite_file(path: &Path, scope: &str) -> Option<AttachedSuiteInfo> {
    let raw = std::fs::read_to_string(path).ok()?;
    let val: Value = serde_json::from_str(&raw).ok()?;
    let stem = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("suite")
        .to_string();
    let name = val
        .get("name")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map_or_else(|| stem.clone(), ToString::to_string);
    let description = val
        .get("description")
        .and_then(Value::as_str)
        .map(ToString::to_string);
    let rule_count = val
        .get("assertions")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    Some(AttachedSuiteInfo {
        id: format!("file:{stem}"),
        name,
        description,
        rule_count,
        scope: scope.to_string(),
        path: path.display().to_string(),
    })
}

/// Evaluates one or more attached JSON assertion suite files against `dataset`, supporting both:
/// - Declarative `question` & `neutral_query` rules (`type: "question" | "neutral_query"`), and
/// - Native `NetworkAuditSuite` rules (`no_forwarding_loops`, `bgp_adjacency`, etc.).
///
/// # Errors
///
/// Returns [`ServerError`] if a suite file cannot be read or parsed.
#[allow(clippy::too_many_lines)]
pub fn evaluate_attached_suite_files(
    dataset: &LoadedDataset,
    suite_paths: &[PathBuf],
    override_nodes: &[String],
    revision: u64,
) -> Result<AssertionsResponse, ServerError> {
    let mut items: Vec<AssertionItem> = Vec::new();
    let mut native_assertions: Vec<Value> = Vec::new();
    let mut native_names: BTreeSet<String> = BTreeSet::new();

    for path in suite_paths {
        let raw = std::fs::read_to_string(path).map_err(|err| {
            ServerError::BadRequest(format!(
                "failed to read assertion suite '{}': {err}",
                path.display()
            ))
        })?;
        let val: Value = serde_json::from_str(&raw).map_err(|err| {
            ServerError::BadRequest(format!(
                "invalid JSON in assertion suite '{}': {err}",
                path.display()
            ))
        })?;
        let suite_name = val
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("attached_suite");
        let suite_default_nodes = parse_string_list(val.get("nodes"));

        let Some(rules) = val.get("assertions").and_then(Value::as_array) else {
            continue;
        };

        for (idx, rule) in rules.iter().enumerate() {
            let rtype = rule.get("type").and_then(Value::as_str).unwrap_or("");
            if rtype == "neutral_query" || rtype == "question" {
                let item = evaluate_declarative_rule(
                    dataset,
                    suite_name,
                    idx,
                    rule,
                    rtype,
                    &suite_default_nodes,
                    override_nodes,
                );
                items.push(item);
            } else {
                let mut cloned = rule.clone();
                let rule_name = cloned
                    .get("name")
                    .and_then(Value::as_str)
                    .map_or_else(|| format!("{suite_name}#{}", idx + 1), ToString::to_string);
                if let Some(obj) = cloned.as_object_mut()
                    && !obj.contains_key("name")
                {
                    obj.insert("name".to_string(), Value::String(rule_name.clone()));
                }
                native_names.insert(rule_name);
                native_assertions.push(cloned);
            }
        }
    }

    if !native_assertions.is_empty() {
        let native_suite = json!({
            "name": "attached_native_assertions",
            "assertions": native_assertions,
        });
        let native_resp =
            run_assertions_explicit(dataset, Some(&native_suite), override_nodes, revision)?;
        for a in native_resp.assertions {
            if native_names.contains(&a.name) {
                items.push(a);
            }
        }
    }

    // Failing assertions float to the top.
    items.sort_by(|a, b| a.passed.cmp(&b.passed).then_with(|| a.name.cmp(&b.name)));
    let total = items.len();
    let passed_count = items.iter().filter(|i| i.passed).count();
    let failed_count = total.saturating_sub(passed_count);

    Ok(AssertionsResponse {
        snapshot_id: dataset.id.clone(),
        passed: failed_count == 0,
        total,
        passed_count,
        failed_count,
        assertions: items,
        revision,
    })
}

fn parse_string_list(val: Option<&Value>) -> Vec<String> {
    match val {
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(Value::as_str)
            .map(ToString::to_string)
            .collect(),
        Some(Value::String(s)) if !s.trim().is_empty() => vec![s.trim().to_string()],
        _ => Vec::new(),
    }
}

#[allow(clippy::too_many_lines)]
fn evaluate_declarative_rule(
    dataset: &LoadedDataset,
    suite_name: &str,
    idx: usize,
    rule: &Value,
    rtype: &str,
    suite_default_nodes: &[String],
    override_nodes: &[String],
) -> AssertionItem {
    let name = rule
        .get("name")
        .and_then(Value::as_str)
        .map_or_else(|| format!("{suite_name}#{}", idx + 1), ToString::to_string);
    let raw_category = rule.get("category").and_then(Value::as_str);
    let explicit_tags = parse_string_list(rule.get("tags"));
    let severity = rule
        .get("severity")
        .and_then(Value::as_str)
        .unwrap_or("medium")
        .to_string();
    let description = rule
        .get("description")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();

    let rule_nodes = parse_string_list(rule.get("nodes"));
    let nodes: Vec<String> = if !override_nodes.is_empty() {
        override_nodes.to_vec()
    } else if !rule_nodes.is_empty() {
        rule_nodes
    } else {
        suite_default_nodes.to_vec()
    };

    let (question_name, params) = if rtype == "neutral_query" {
        let mut p = serde_json::Map::new();
        if let Some(path) = rule.get("path").and_then(Value::as_str) {
            p.insert("path".to_string(), Value::String(path.to_string()));
        }
        if let Some(vf) = rule.get("value_filter").and_then(Value::as_str) {
            p.insert("value_filter".to_string(), Value::String(vf.to_string()));
        }
        if let Some(d) = rule.get("distinct").and_then(Value::as_bool) {
            p.insert("distinct".to_string(), Value::Bool(d));
        }
        if let Some(m) = rule.get("max_devices").and_then(Value::as_u64) {
            p.insert("max_devices".to_string(), Value::from(m));
        }
        ("neutral_query".to_string(), Value::Object(p))
    } else {
        let q = rule
            .get("question")
            .and_then(Value::as_str)
            .unwrap_or("routes")
            .to_string();
        let p = rule.get("params").cloned().unwrap_or_else(|| json!({}));
        (q, p)
    };
    let (category, tags) =
        canonicalize_category_and_tags(raw_category, &question_name, &explicit_tags);

    let expect_min = rule
        .get("expect_min_rows")
        .and_then(Value::as_u64)
        .and_then(|v| usize::try_from(v).ok());
    let expect_max = rule
        .get("expect_max_rows")
        .and_then(Value::as_u64)
        .and_then(|v| usize::try_from(v).ok());

    let expected_desc = match (expect_min, expect_max) {
        (Some(lo), Some(hi)) if lo == hi => format!("exactly {lo} row(s)"),
        (Some(lo), Some(hi)) => format!("{lo}..={hi} row(s)"),
        (Some(lo), None) => format!(">= {lo} row(s)"),
        (None, Some(hi)) => format!("<= {hi} row(s)"),
        (None, None) => "0 row(s)".to_string(),
    };

    let row_filters: Vec<(String, String)> = rule
        .get("row_filter")
        .and_then(Value::as_object)
        .map_or_default(|obj| {
            obj.iter()
                .filter_map(|(k, v)| {
                    let s = match v {
                        Value::String(s) => s.clone(),
                        Value::Number(n) => n.to_string(),
                        Value::Bool(b) => b.to_string(),
                        _ => return None,
                    };
                    Some((k.clone(), s))
                })
                .collect()
        });

    match dispatch_question(dataset, &question_name, &nodes, &params) {
        Ok(tbl) => {
            let matching_rows: Vec<&hier_config_questions_core::AnswerRow> =
                if row_filters.is_empty() {
                    tbl.rows().iter().collect()
                } else {
                    tbl.rows()
                        .iter()
                        .filter(|row| row_matches_filters(row, &row_filters))
                        .collect()
                };
            let row_count = matching_rows.len();
            let passed = match (expect_min, expect_max) {
                (Some(lo), Some(hi)) => row_count >= lo && row_count <= hi,
                (Some(lo), None) => row_count >= lo,
                (None, Some(hi)) => row_count <= hi,
                (None, None) => row_count == 0,
            };
            let sample_rows: Vec<Value> = matching_rows
                .iter()
                .take(8)
                .filter_map(|r| serde_json::to_value(r).ok())
                .collect();
            let summary = if description.is_empty() {
                format!("{question_name}: {row_count} row(s) (expected {expected_desc})")
            } else {
                format!("{description} — observed {row_count} row(s)")
            };
            let expects_positive_rows = expect_min.is_some_and(|lo| lo > 0);
            let diagnosis = if passed {
                None
            } else {
                Some(diagnose_table_assertion_failure(
                    dataset,
                    None,
                    &question_name,
                    &nodes,
                    &tbl,
                    row_count,
                    expects_positive_rows,
                    &expected_desc,
                ))
            };
            let details = serde_json::to_string_pretty(&json!({
                "suite": suite_name,
                "question": question_name,
                "nodes": nodes,
                "params": params,
                "row_filter": rule.get("row_filter"),
                "total_rows": tbl.rows().len(),
                "row_count": row_count,
                "sample_rows": sample_rows,
            }))
            .unwrap_or_default();
            let sample_maps: Vec<BTreeMap<String, Value>> = sample_rows
                .iter()
                .filter_map(|v| {
                    v.as_object().map(|o| {
                        o.iter()
                            .map(|(k, val)| (k.clone(), val.clone()))
                            .collect::<BTreeMap<String, Value>>()
                    })
                })
                .collect();
            AssertionItem {
                name,
                category,
                tags,
                passed,
                severity,
                summary,
                details,
                expected: expected_desc,
                actual: format!("{row_count} row(s)"),
                diagnosis,
                rule: Some(AssertionRuleDto {
                    kind: "attached_suite".to_string(),
                    question: question_name,
                    target_nodes: nodes,
                    params,
                    expect: rule.get("expect").cloned().unwrap_or(Value::Null),
                    sample_rows: sample_maps,
                    total_rows: tbl.rows().len(),
                }),
            }
        }
        Err(err) => {
            let err_msg = err.to_string();
            AssertionItem {
                name,
                category,
                tags,
                passed: false,
                severity,
                summary: format!("Evaluation error on {question_name}: {err_msg}"),
                details: format!("Suite: {suite_name}\nNodes: {nodes:?}\nError: {err_msg}"),
                expected: expected_desc,
                actual: format!("error: {err_msg}"),
                diagnosis: Some(AssertionFailureDiagnosis {
                    failure_kind: "CHECK_EXECUTION_ERROR".to_string(),
                    blame: None,
                    zero_row_stage: None,
                    witness: None,
                    explanation: err_msg,
                    citations: Vec::new(),
                }),
                rule: Some(AssertionRuleDto {
                    kind: "attached_suite".to_string(),
                    question: question_name,
                    target_nodes: nodes,
                    params,
                    expect: rule.get("expect").cloned().unwrap_or(Value::Null),
                    sample_rows: Vec::new(),
                    total_rows: 0,
                }),
            }
        }
    }
}

fn row_matches_filters(
    row: &hier_config_questions_core::AnswerRow,
    filters: &[(String, String)],
) -> bool {
    let Ok(Value::Object(top_map)) = serde_json::to_value(row) else {
        return false;
    };
    let map = top_map
        .get("values")
        .and_then(Value::as_object)
        .unwrap_or(&top_map);
    filters.iter().all(|(col, expected)| {
        let val = map.get(col).or_else(|| {
            map.iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(col))
                .map(|(_, v)| v)
        });
        let Some(v) = val else {
            return false;
        };
        let actual = match v {
            Value::String(s) => s.clone(),
            Value::Number(n) => n.to_string(),
            Value::Bool(b) => b.to_string(),
            Value::Null => String::new(),
            other => other.to_string(),
        };
        if actual.eq_ignore_ascii_case(expected) {
            return true;
        }
        if let Some(re) = hier_config_core::regex_cache::regex(&format!("(?i){expected}")) {
            return re.is_match(&actual);
        }
        actual
            .to_ascii_lowercase()
            .contains(&expected.to_ascii_lowercase())
    })
}
