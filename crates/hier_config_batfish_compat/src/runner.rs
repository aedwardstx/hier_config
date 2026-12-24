//! Declarative Batfish ref-test runner (`questions/*.json` + `.ref` and
//! canonical JSON spec bundles) and deterministic [`ParityReport`] scoreboard.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;
use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use hier_config_dataplane::{Dataplane, FlowDisposition, StartLocation};
use hier_config_ir::{AclAction, DEFAULT_VRF, IpPrefix as IrIpPrefix, RoutePolicyContext};
use hier_config_questions::{
    BgpSessionCompatibilityQuestion, EvpnRibQuestion, IsisEdgesQuestion, VxlanEdgesQuestion,
};
use hier_config_questions_core::{
    AnswerRow, AnswerTable, AnswerValue, BgpRibQuestion, BidirectionalTracerouteQuestion,
    DifferentialReachabilityQuestion, DifferentialRoutesQuestion, EdgeType, EdgesQuestion,
    FilterLineReachabilityQuestion, HeaderConstraint, IpOwnersQuestion, IpVersion,
    LpmRoutesQuestion, QuestionError, ReachabilityQuestion, RoutePolicyDirection, RoutesQuestion,
    SearchFiltersQuestion, TableDiffOptions, TestFiltersQuestion, TestRoutePoliciesQuestion,
    TracerouteQuestion, UndefinedReferencesQuestion, UniqueIpAssignmentsQuestion,
    UnusedStructuresQuestion, diff_tables, disposition_name,
};
use hier_config_route_arena::RouteProtocol;
use hier_config_symbolic::{
    Flow, Ipv4Prefix as HsIpv4Prefix, Ipv6Prefix as HsIpv6Prefix, PortRange as HsPortRange,
    TcpFlags, test_filter,
};
use hier_config_topology::NetworkSnapshot;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::loader::{BatfishSnapshotLoader, LoadedSnapshot, SnapshotLoadConfig, SnapshotLoadError};

/// Outcome classification for a single Batfish compatibility test case.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaseStatus {
    /// Question executed and matched all expected reference assertions.
    Passed,
    /// Question executed but diverged from expected reference assertions or failed unexpectedly.
    Failed,
    /// Question class or feature is not yet modeled in this milestone.
    SkippedUnmodeled,
}

/// Execution outcome for a single Batfish ref-test or canonical spec case.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaseResult {
    /// Deterministic identifier for this test case (e.g. `testrig/question_stem`).
    pub case_id: String,
    /// Relative testrig name, if associated with a testrig directory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub testrig: Option<String>,
    /// Canonical question kind (e.g. `traceroute`, `reachability`, `routes`, `edges`).
    pub question_kind: String,
    /// Classification of the execution result.
    pub status: CaseStatus,
    /// Optional diagnostic detail for failures or skip reasons.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Aggregated pass/fail/skip counts for a suite, testrig, or question kind.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParitySummary {
    /// Total cases evaluated.
    pub total: usize,
    /// Cases classified as [`CaseStatus::Passed`].
    pub passed: usize,
    /// Cases classified as [`CaseStatus::Failed`].
    pub failed: usize,
    /// Cases classified as [`CaseStatus::SkippedUnmodeled`].
    pub skipped_unmodeled: usize,
}

impl ParitySummary {
    const fn record(&mut self, status: CaseStatus) {
        self.total += 1;
        match status {
            CaseStatus::Passed => self.passed += 1,
            CaseStatus::Failed => self.failed += 1,
            CaseStatus::SkippedUnmodeled => self.skipped_unmodeled += 1,
        }
    }
}

/// Deterministic JSON scoreboard emitted by [`BatfishRefTestRunner`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParityReport {
    /// Overall counts across all executed cases.
    pub summary: ParitySummary,
    /// Counts grouped by testrig name (deterministically ordered).
    pub by_testrig: BTreeMap<String, ParitySummary>,
    /// Counts grouped by canonical question kind (deterministically ordered).
    pub by_question: BTreeMap<String, ParitySummary>,
    /// Canonically sorted per-case results.
    pub cases: Vec<CaseResult>,
}

impl ParityReport {
    /// Builds a deterministic [`ParityReport`] from an unordered list of [`CaseResult`]s.
    pub fn from_cases(mut cases: Vec<CaseResult>) -> Self {
        cases.sort_by(|a, b| a.case_id.cmp(&b.case_id));
        let mut summary = ParitySummary::default();
        let mut by_testrig: BTreeMap<String, ParitySummary> = BTreeMap::new();
        let mut by_question: BTreeMap<String, ParitySummary> = BTreeMap::new();

        for case in &cases {
            summary.record(case.status);
            let testrig_key = case
                .testrig
                .clone()
                .unwrap_or_else(|| "standalone".to_string());
            by_testrig
                .entry(testrig_key)
                .or_default()
                .record(case.status);
            by_question
                .entry(case.question_kind.clone())
                .or_default()
                .record(case.status);
        }

        Self {
            summary,
            by_testrig,
            by_question,
            cases,
        }
    }

    /// Returns `true` when zero cases failed.
    pub const fn is_clean(&self) -> bool {
        self.summary.failed == 0
    }

    /// Serializes this [`ParityReport`] to deterministic pretty-printed JSON.
    ///
    /// # Errors
    /// Returns [`serde_json::Error`] if serialization fails.
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }
}

/// Single assertion extracted from a curated `JUnit` or `pybatfish` spec.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpecAssertion {
    /// Assertion category (e.g. `flow_disposition`, `line_action`).
    pub kind: String,
    /// Expected assertion value.
    pub value: String,
}

/// Canonical Batfish test specification produced by `scripts/extract_batfish_specs.py`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanonicalSpec {
    /// Unique deterministic spec identifier.
    pub spec_id: String,
    /// Source format (`declarative_ref`, `junit`, or `pybatfish`).
    pub source_kind: String,
    /// Relative source file path.
    pub source_path: String,
    /// Relative testrig directory name, if present.
    #[serde(default)]
    pub testrig: Option<String>,
    /// Canonical question kind (e.g. `edges`, `routes`, `traceroute`, `unsupported`).
    pub question_kind: String,
    /// Raw Batfish question class or method name.
    pub raw_question_class: String,
    /// Human-readable description.
    #[serde(default)]
    pub description: String,
    /// Whether the question is differential.
    #[serde(default)]
    pub differential: bool,
    /// Normalized question parameters.
    #[serde(default)]
    pub parameters: Map<String, Value>,
    /// Expected Batfish reference table rows.
    #[serde(default)]
    pub expected_rows: Vec<Map<String, Value>>,
    /// Optional extracted assertions.
    #[serde(default)]
    pub assertions: Vec<SpecAssertion>,
}

/// Top-level JSON bundle emitted by `scripts/extract_batfish_specs.py`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanonicalSpecBundle {
    /// Bundle schema version.
    pub schema_version: u32,
    /// Total spec count.
    #[serde(default)]
    pub spec_count: usize,
    /// Count of specs mapping to supported question kinds.
    #[serde(default)]
    pub supported_count: usize,
    /// Count of specs mapping to unsupported question kinds.
    #[serde(default)]
    pub unsupported_count: usize,
    /// Canonical test specs.
    #[serde(default)]
    pub specs: Vec<CanonicalSpec>,
}

/// Errors returned by [`BatfishRefTestRunner`] when testrig discovery or file I/O fails.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RefTestError {
    /// Snapshot loading failed.
    Snapshot(SnapshotLoadError),
    /// Filesystem I/O error.
    Io {
        /// Offending path.
        path: PathBuf,
        /// Error message.
        message: String,
    },
    /// JSON parsing error.
    Json {
        /// Offending file path.
        path: PathBuf,
        /// Error message.
        message: String,
    },
    /// Invalid testrigs root directory.
    InvalidRoot {
        /// Root path.
        path: PathBuf,
        /// Reason string.
        reason: String,
    },
    /// Underlying question engine error.
    Question(QuestionError),
}

impl fmt::Display for RefTestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Snapshot(err) => write!(f, "snapshot load error: {err}"),
            Self::Io { path, message } => {
                write!(f, "I/O error accessing '{}': {message}", path.display())
            }
            Self::Json { path, message } => {
                write!(f, "JSON parse error in '{}': {message}", path.display())
            }
            Self::InvalidRoot { path, reason } => {
                write!(f, "invalid testrigs root '{}': {reason}", path.display())
            }
            Self::Question(err) => write!(f, "question execution error: {err}"),
        }
    }
}

impl Error for RefTestError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Snapshot(err) => Some(err),
            Self::Question(err) => Some(err),
            Self::Io { .. } | Self::Json { .. } | Self::InvalidRoot { .. } => None,
        }
    }
}

impl From<SnapshotLoadError> for RefTestError {
    fn from(value: SnapshotLoadError) -> Self {
        Self::Snapshot(value)
    }
}

impl From<QuestionError> for RefTestError {
    fn from(value: QuestionError) -> Self {
        Self::Question(value)
    }
}

impl RefTestError {
    fn io(path: &Path, err: impl fmt::Display) -> Self {
        Self::Io {
            path: path.to_path_buf(),
            message: err.to_string(),
        }
    }

    fn json(path: &Path, err: impl fmt::Display) -> Self {
        Self::Json {
            path: path.to_path_buf(),
            message: err.to_string(),
        }
    }
}

type NamedSnapshotEntry = (String, Arc<(LoadedSnapshot, Dataplane)>);

/// Reusable cache of loaded Batfish snapshots and their converged [`Dataplane`]s.
///
/// Mirrors Batfish's per-snapshot `DataPlane` caching across multi-question
/// sessions without mutating the stateless [`BatfishRefTestRunner`] handle.
#[derive(Debug, Clone, Default)]
pub struct BatfishSnapshotCache {
    entries: BTreeMap<PathBuf, Arc<(LoadedSnapshot, Dataplane)>>,
}

impl BatfishSnapshotCache {
    /// Creates an empty [`BatfishSnapshotCache`].
    pub const fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
        }
    }

    /// Returns the number of cached snapshots.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if the cache contains no snapshots.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Loads and converges `snapshot_dir` on cache miss, or returns the cached
    /// `Arc<(LoadedSnapshot, Dataplane)>` on cache hit.
    ///
    /// # Errors
    /// Returns [`SnapshotLoadError`] if loading `snapshot_dir` fails.
    pub fn get_or_load(
        &mut self,
        loader: BatfishSnapshotLoader,
        snapshot_dir: &Path,
    ) -> Result<Arc<(LoadedSnapshot, Dataplane)>, SnapshotLoadError> {
        let canonical = fs::canonicalize(snapshot_dir).map_err(|err| {
            SnapshotLoadError::InvalidSnapshotRoot {
                path: snapshot_dir.to_path_buf(),
                reason: err.to_string(),
            }
        })?;
        if let Some(existing) = self.entries.get(&canonical) {
            return Ok(Arc::clone(existing));
        }
        let snap = loader.load(&canonical)?;
        let dataplane = Dataplane::from_snapshot_lazy(&snap.snapshot);
        let entry = Arc::new((snap, dataplane));
        self.entries.insert(canonical, Arc::clone(&entry));
        Ok(entry)
    }
}

/// Executes declarative Batfish `questions/*.json` + `.ref` files and canonical
/// JSON spec bundles against `hier_config_questions`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BatfishRefTestRunner {
    loader: BatfishSnapshotLoader,
}

impl BatfishRefTestRunner {
    /// Creates a [`BatfishRefTestRunner`] with default snapshot loader limits.
    pub const fn new() -> Self {
        Self {
            loader: BatfishSnapshotLoader::new(),
        }
    }

    /// Creates a [`BatfishRefTestRunner`] using custom [`SnapshotLoadConfig`] limits.
    pub const fn with_load_config(config: SnapshotLoadConfig) -> Self {
        Self {
            loader: BatfishSnapshotLoader::with_config(config),
        }
    }

    /// Returns the underlying [`BatfishSnapshotLoader`].
    pub const fn loader(&self) -> BatfishSnapshotLoader {
        self.loader
    }

    /// Executes all `questions/*.json` (+ sibling `.ref`) cases inside a single testrig directory.
    ///
    /// # Errors
    /// Returns [`RefTestError`] if the testrig snapshot or question files cannot be loaded.
    pub fn run_testrig(&self, testrig_dir: &Path) -> Result<ParityReport, RefTestError> {
        let testrig_name = testrig_dir
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("testrig")
            .to_string();
        let cases = self.run_testrig_cases(testrig_dir, &testrig_name)?;
        Ok(ParityReport::from_cases(cases))
    }

    /// Discovers and executes all Batfish testrigs under `testrigs_root`.
    ///
    /// # Errors
    /// Returns [`RefTestError`] if `testrigs_root` is invalid or any testrig fails to load.
    pub fn run_testrigs_root(&self, testrigs_root: &Path) -> Result<ParityReport, RefTestError> {
        let canonical_root = canonicalize_root(testrigs_root, true)?;
        let testrig_dirs = discover_testrigs(&canonical_root)?;
        let mut all_cases = Vec::new();
        for dir in testrig_dirs {
            let rel_name = dir
                .strip_prefix(&canonical_root)
                .unwrap_or(&dir)
                .to_string_lossy()
                .replace('\\', "/");
            all_cases.extend(self.run_testrig_cases(&dir, &rel_name)?);
        }

        Ok(ParityReport::from_cases(all_cases))
    }

    /// Loads a canonical JSON spec bundle produced by `scripts/extract_batfish_specs.py`
    /// and executes every spec against testrigs under `testrigs_root`.
    ///
    /// # Errors
    /// Returns [`RefTestError`] if `bundle_path` cannot be read or parsed, or if
    /// `testrigs_root` is invalid.
    pub fn run_spec_bundle(
        &self,
        bundle_path: &Path,
        testrigs_root: &Path,
    ) -> Result<ParityReport, RefTestError> {
        let bundle: CanonicalSpecBundle = read_json_file(bundle_path)?;
        self.run_spec_bundle_parsed(&bundle, testrigs_root)
    }

    /// Executes an already-parsed [`CanonicalSpecBundle`] against testrigs under `testrigs_root`.
    ///
    /// # Errors
    /// Returns [`RefTestError`] if `testrigs_root` is invalid or a referenced testrig
    /// cannot be loaded.
    pub fn run_spec_bundle_parsed(
        &self,
        bundle: &CanonicalSpecBundle,
        testrigs_root: &Path,
    ) -> Result<ParityReport, RefTestError> {
        let canonical_root = canonicalize_root(testrigs_root, false)?;
        let mut cache = BatfishSnapshotCache::new();
        let mut cases = Vec::with_capacity(bundle.specs.len());

        for spec in &bundle.specs {
            let Some(testrig_rel) = spec.testrig.as_deref() else {
                cases.push(skipped_case(
                    &spec.spec_id,
                    None,
                    &spec.question_kind,
                    "spec has no associated testrig directory",
                ));
                continue;
            };

            let confined_dir = self
                .loader
                .confine_path(&canonical_root, Path::new(testrig_rel))?;
            let entry = cache.get_or_load(self.loader, &confined_dir)?;
            let (loaded, dataplane) = entry.as_ref();
            cases.push(execute_case(
                &spec.spec_id,
                Some(testrig_rel.to_string()),
                &spec.question_kind,
                spec.differential,
                &spec.parameters,
                &spec.expected_rows,
                None,
                loaded,
                dataplane,
                None,
                None,
            ));
        }

        Ok(ParityReport::from_cases(cases))
    }

    /// Executes an upstream Batfish `commands` ref-test script (e.g.
    /// `tests/basic/commands`) rooted at `corpus_root`.
    ///
    /// Supports `init-snapshot`, `test [-compareall|-json] <ref> init-snapshot <dir> [name]`,
    /// and `test [-compareall|-json] <ref> [-error] get <question> [key=value, ...]`.
    ///
    /// # Errors
    /// Returns [`RefTestError`] if `corpus_root` or `commands_path` cannot be read
    /// or if a referenced snapshot fails to load.
    #[allow(clippy::too_many_lines)]
    pub fn run_commands_file(
        &self,
        commands_path: &Path,
        corpus_root: &Path,
    ) -> Result<ParityReport, RefTestError> {
        let mut cache = BatfishSnapshotCache::new();
        self.run_commands_file_with_cache(commands_path, corpus_root, &mut cache)
    }

    fn load_named_snapshot(
        &self,
        canonical_root: &Path,
        cache: &mut BatfishSnapshotCache,
        named_snapshots: &mut BTreeMap<String, NamedSnapshotEntry>,
        snapshot_rel: String,
        snapshot_name: Option<String>,
    ) -> Result<Option<NamedSnapshotEntry>, RefTestError> {
        if !canonical_root.join(&snapshot_rel).exists() {
            return Ok(None);
        }
        let confined_dir = self
            .loader
            .confine_path(canonical_root, Path::new(&snapshot_rel))?;
        let entry = cache.get_or_load(self.loader, &confined_dir)?;
        if let Some(name) = snapshot_name {
            named_snapshots.insert(name, (snapshot_rel.clone(), Arc::clone(&entry)));
        }
        Ok(Some((snapshot_rel, entry)))
    }

    fn load_optional_ref(
        &self,
        canonical_root: &Path,
        ref_path: &Path,
    ) -> Result<Option<Value>, RefTestError> {
        if !ref_path.is_file() {
            return Ok(None);
        }
        let confined_ref = self.loader.confine_path(canonical_root, ref_path)?;
        Ok(Some(load_ref_payload(&confined_ref)?))
    }

    /// Executes an upstream Batfish `commands` ref-test script reusing an explicit
    /// [`BatfishSnapshotCache`] across snapshots.
    ///
    /// # Errors
    /// Returns [`RefTestError`] if `corpus_root` or `commands_path` cannot be read
    /// or if a referenced snapshot fails to load.
    #[allow(clippy::too_many_lines)]
    pub fn run_commands_file_with_cache(
        &self,
        commands_path: &Path,
        corpus_root: &Path,
        cache: &mut BatfishSnapshotCache,
    ) -> Result<ParityReport, RefTestError> {
        let canonical_root = canonicalize_root(corpus_root, false)?;
        let cmd_full = if commands_path.is_absolute() {
            commands_path.to_path_buf()
        } else {
            canonical_root.join(commands_path)
        };
        let raw = fs::read_to_string(&cmd_full).map_err(|err| RefTestError::io(&cmd_full, err))?;

        let mut active: Option<NamedSnapshotEntry> = None;
        let mut reference: Option<NamedSnapshotEntry> = None;
        let mut named_snapshots: BTreeMap<String, NamedSnapshotEntry> = BTreeMap::new();
        let mut cases = Vec::new();

        for (line_idx, raw_line) in raw.lines().enumerate() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some(cmd) = parse_batfish_command_line(line) else {
                continue;
            };
            match cmd {
                BatfishCommand::InitSnapshot {
                    is_reference,
                    snapshot_rel,
                    snapshot_name,
                } => {
                    let loaded = self.load_named_snapshot(
                        &canonical_root,
                        cache,
                        &mut named_snapshots,
                        snapshot_rel,
                        snapshot_name,
                    )?;
                    if is_reference {
                        reference = loaded;
                    } else {
                        active = loaded;
                    }
                }
                BatfishCommand::SetReferenceSnapshot { snapshot_name } => {
                    if let Some((rel, entry)) = named_snapshots.get(&snapshot_name) {
                        reference = Some((rel.clone(), Arc::clone(entry)));
                    }
                }
                BatfishCommand::GetPojoTopology { ref_rel } => {
                    let case_id = case_id_from_ref(&ref_rel, line_idx);
                    let Some((name, entry)) = active.as_ref() else {
                        cases.push(skipped_case(
                            &case_id,
                            None,
                            "pojo_topology",
                            "no active snapshot initialized before command",
                        ));
                        continue;
                    };
                    let (loaded, dataplane) = entry.as_ref();
                    let ref_payload =
                        self.load_optional_ref(&canonical_root, &canonical_root.join(&ref_rel))?;
                    let outcome = run_pojo_topology_case(ref_payload.as_ref(), loaded, dataplane);
                    cases.push(case_result_from_outcome(
                        &case_id,
                        Some(name.clone()),
                        "pojo_topology",
                        outcome,
                    ));
                }
                BatfishCommand::TestGet {
                    ref_rel,
                    is_error,
                    question,
                    params,
                } => {
                    let case_id = case_id_from_ref(&ref_rel, line_idx);
                    let question_kind = map_question_class(&question);
                    let testrig_name = active.as_ref().map(|(name, _)| name.clone());

                    if is_error {
                        cases.push(skipped_case(
                            &case_id,
                            testrig_name,
                            question_kind,
                            "negative -error ref test",
                        ));
                        continue;
                    }
                    let Some((_, entry)) = active.as_ref() else {
                        cases.push(skipped_case(
                            &case_id,
                            None,
                            question_kind,
                            "no active snapshot initialized before command",
                        ));
                        continue;
                    };
                    let (loaded, dataplane) = entry.as_ref();
                    let differential = param_bool(&params, "differential");
                    let ref_payload =
                        self.load_optional_ref(&canonical_root, &canonical_root.join(&ref_rel))?;
                    let expected_rows =
                        ref_payload.as_ref().map_or_else(Vec::new, extract_ref_rows);

                    cases.push(execute_case(
                        &case_id,
                        testrig_name,
                        question_kind,
                        differential,
                        &params,
                        &expected_rows,
                        ref_payload.as_ref(),
                        loaded,
                        dataplane,
                        reference.as_ref().map(|(_, r)| &r.0),
                        reference.as_ref().map(|(_, r)| &r.1),
                    ));
                }
            }
        }

        Ok(ParityReport::from_cases(cases))
    }

    fn run_testrig_cases(
        &self,
        testrig_dir: &Path,
        testrig_name: &str,
    ) -> Result<Vec<CaseResult>, RefTestError> {
        let loaded = self.loader.load(testrig_dir)?;
        let dataplane = Dataplane::from_snapshot_lazy(&loaded.snapshot);
        let questions_dir = loaded.root.join("questions");
        if !questions_dir.is_dir() {
            return Ok(Vec::new());
        }
        let confined_qdir = self.loader.confine_path(&loaded.root, &questions_dir)?;

        let question_files: Vec<PathBuf> = crate::sorted_dir_entries(&confined_qdir)
            .map_err(|err| RefTestError::io(&confined_qdir, err))?
            .into_iter()
            .filter(|path| crate::has_ext(path, "json"))
            .collect();

        let mut cases = Vec::with_capacity(question_files.len());
        for q_path in question_files {
            let confined_q = self.loader.confine_path(&loaded.root, &q_path)?;
            let q_value: Value = read_json_file(&confined_q)?;
            let Some(q_obj) = q_value.as_object() else {
                return Err(RefTestError::json(
                    &confined_q,
                    "expected top-level JSON object in question file",
                ));
            };

            let raw_class = param_str(q_obj, "class").unwrap_or("unknown");
            let question_kind = map_question_class(raw_class);
            let differential = param_bool(q_obj, "differential");

            let ref_payload =
                self.load_optional_ref(&loaded.root, &confined_q.with_extension("ref"))?;
            let expected_rows = ref_payload.as_ref().map_or_else(Vec::new, extract_ref_rows);

            let stem = confined_q
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("question");
            let case_id = format!("{testrig_name}/{stem}");

            cases.push(execute_case(
                &case_id,
                Some(testrig_name.to_string()),
                question_kind,
                differential,
                q_obj,
                &expected_rows,
                ref_payload.as_ref(),
                &loaded,
                &dataplane,
                None,
                None,
            ));
        }

        Ok(cases)
    }
}

fn canonicalize_root(path: &Path, require_dir: bool) -> Result<PathBuf, RefTestError> {
    let canonical = fs::canonicalize(path).map_err(|err| RefTestError::InvalidRoot {
        path: path.to_path_buf(),
        reason: err.to_string(),
    })?;
    if require_dir && !canonical.is_dir() {
        return Err(RefTestError::InvalidRoot {
            path: canonical,
            reason: "testrigs root is not a directory".to_string(),
        });
    }
    Ok(canonical)
}

fn read_json_file<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T, RefTestError> {
    let raw = fs::read_to_string(path).map_err(|err| RefTestError::io(path, err))?;
    serde_json::from_str(&raw).map_err(|err| RefTestError::json(path, err))
}

fn discover_testrigs(canonical_root: &Path) -> Result<Vec<PathBuf>, RefTestError> {
    let mut found = Vec::new();
    let mut stack = vec![canonical_root.to_path_buf()];

    while let Some(dir) = stack.pop() {
        if dir.join("configs").is_dir() && dir.join("questions").is_dir() {
            found.push(dir);
            continue;
        }
        for path in crate::sorted_dir_entries(&dir).map_err(|err| RefTestError::io(&dir, err))? {
            if path.is_dir() {
                stack.push(path);
            }
        }
    }

    found.sort();
    Ok(found)
}

fn case_id_from_ref(ref_rel: &str, line_idx: usize) -> String {
    Path::new(ref_rel)
        .file_stem()
        .and_then(|s| s.to_str())
        .map_or_else(|| format!("line-{}", line_idx + 1), ToString::to_string)
}

fn load_ref_payload(ref_path: &Path) -> Result<Value, RefTestError> {
    read_json_file(ref_path)
}

fn extract_ref_rows(payload: &Value) -> Vec<Map<String, Value>> {
    let mut rows = Vec::new();
    let elements = payload
        .as_array()
        .or_else(|| payload.get("answerElements").and_then(Value::as_array));
    if let Some(elements) = elements {
        for element in elements {
            if let Some(raw_rows) = element.get("rows").and_then(Value::as_array) {
                rows.extend(raw_rows.iter().filter_map(Value::as_object).cloned());
            }
        }
    }
    rows
}

fn eq_without_underscores(candidate: &str, kind: &str) -> bool {
    candidate.bytes().eq(kind.bytes().filter(|&b| b != b'_'))
}

fn map_question_class(raw_class: &str) -> &'static str {
    const STANDARD_KINDS: &str = "edges routes traceroute bidirectional_traceroute reachability \
        test_filters search_filters filter_line_reachability undefined_references \
        unused_structures differential_reachability bgp_session_compatibility bgp_session_status \
        ip_owners lpm_routes test_route_policies isis_edges";
    const CUSTOM_FQCN: &[(&str, &str)] = &[
        ("ospfstatusquestionplugin$ospfstatusquestion", "ospf_status"),
        (
            "uniqueipassignmentsquestionplugin$uniqueipassignmentsquestion",
            "unique_ip_assignments",
        ),
        ("routes.bgpribquestion", "bgp_rib"),
        ("routes.evpnribquestion", "evpn_rib"),
        ("vxlanproperties.vxlanedgesquestion", "vxlan_edges"),
    ];
    let lower = raw_class.to_ascii_lowercase();
    if let Some(tail) = lower.strip_prefix("org.batfish.question.") {
        if let Some(&(_, kind)) = CUSTOM_FQCN.iter().find(|&&(t, _)| tail == t) {
            return kind;
        }
        if let Some((pkg, cls)) = tail.split_once('.')
            && cls.strip_suffix("question") == Some(pkg)
            && let Some(kind) = STANDARD_KINDS
                .split_whitespace()
                .find(|k| eq_without_underscores(pkg, k))
        {
            return kind;
        }
    }
    let base = lower.strip_suffix("question").unwrap_or(&lower);
    STANDARD_KINDS
        .split_whitespace()
        .chain(CUSTOM_FQCN.iter().map(|&(_, k)| k))
        .find(|&kind| lower == kind || eq_without_underscores(base, kind))
        .unwrap_or("unsupported")
}

#[allow(clippy::too_many_arguments)]
fn execute_case(
    case_id: &str,
    testrig: Option<String>,
    question_kind: &str,
    differential: bool,
    params: &Map<String, Value>,
    expected_rows: &[Map<String, Value>],
    ref_payload: Option<&Value>,
    loaded: &LoadedSnapshot,
    dataplane: &Dataplane,
    reference_loaded: Option<&LoadedSnapshot>,
    reference_dp: Option<&Dataplane>,
) -> CaseResult {
    let snapshot = &loaded.snapshot;
    if differential || question_kind == "differential_reachability" {
        let Some(ref_dp) = reference_dp else {
            return skipped_case(
                case_id,
                testrig,
                question_kind,
                "differential questions require two snapshots",
            );
        };
        if question_kind == "routes" {
            let outcome = run_differential_routes_case(params, expected_rows, dataplane, ref_dp);
            return case_result_from_outcome(case_id, testrig, question_kind, outcome);
        }
        if question_kind == "differential_reachability" {
            let Some(ref_loaded) = reference_loaded else {
                return skipped_case(
                    case_id,
                    testrig,
                    question_kind,
                    "differential_reachability requires reference snapshot",
                );
            };
            let outcome = run_differential_reachability_case(
                params,
                expected_rows,
                snapshot,
                &ref_loaded.snapshot,
            );
            return case_result_from_outcome(case_id, testrig, question_kind, outcome);
        }
        if let Some(outcome) = run_generic_differential_case(
            question_kind,
            params,
            expected_rows,
            loaded,
            dataplane,
            reference_loaded,
            ref_dp,
        ) {
            return case_result_from_outcome(case_id, testrig, question_kind, outcome);
        }
        return skipped_case(
            case_id,
            testrig,
            question_kind,
            "differential question kind not supported in generic diff oracle",
        );
    }

    let outcome = match question_kind {
        "edges" => run_edges_case(params, expected_rows, dataplane),
        "routes" => run_routes_case(params, expected_rows, dataplane),
        "traceroute" => run_traceroute_case(params, expected_rows, snapshot, dataplane),
        "bidirectional_traceroute" => {
            run_bidirectional_traceroute_case(params, expected_rows, snapshot, dataplane)
        }
        "reachability" => run_reachability_case(params, expected_rows, snapshot, dataplane),
        "test_filters" => run_test_filters_case(params, expected_rows, loaded),
        "search_filters" => run_search_filters_case(params, expected_rows, snapshot),
        "filter_line_reachability" => {
            run_filter_line_reachability_case(params, expected_rows, snapshot)
        }
        "undefined_references" => run_undefined_references_case(params, expected_rows, snapshot),
        "unused_structures" => run_unused_structures_case(params, expected_rows, snapshot),
        "bgp_session_status" | "bgp_session_compatibility" => {
            run_bgp_session_status_case(params, expected_rows, dataplane)
        }
        "ospf_status" => run_ospf_status_case(params, ref_payload, dataplane),
        "unique_ip_assignments" => run_unique_ip_assignments_case(ref_payload, dataplane),
        "ip_owners" => run_ip_owners_case(params, expected_rows, dataplane),
        "lpm_routes" => run_lpm_routes_case(params, expected_rows, dataplane),
        "bgp_rib" => run_bgp_rib_case(params, expected_rows, dataplane),
        "test_route_policies" => run_test_route_policies_case(params, expected_rows, snapshot),
        "isis_edges" => run_isis_edges_case(params, expected_rows, dataplane),
        "evpn_rib" => run_evpn_rib_case(params, expected_rows, dataplane),
        "vxlan_edges" => run_vxlan_edges_case(params, expected_rows, dataplane),
        _ => {
            return skipped_case(
                case_id,
                testrig,
                question_kind,
                &format!("question kind '{question_kind}' is not yet modeled"),
            );
        }
    };

    case_result_from_outcome(case_id, testrig, question_kind, outcome)
}

fn case_result_from_outcome(
    case_id: &str,
    testrig: Option<String>,
    question_kind: &str,
    outcome: Result<(), String>,
) -> CaseResult {
    let (status, detail) = match outcome {
        Ok(()) => (CaseStatus::Passed, None),
        Err(reason) => (CaseStatus::Failed, Some(reason)),
    };
    CaseResult {
        case_id: case_id.to_string(),
        testrig,
        question_kind: question_kind.to_string(),
        status,
        detail,
    }
}

fn skipped_case(
    case_id: &str,
    testrig: Option<String>,
    question_kind: &str,
    reason: &str,
) -> CaseResult {
    CaseResult {
        case_id: case_id.to_string(),
        testrig,
        question_kind: question_kind.to_string(),
        status: CaseStatus::SkippedUnmodeled,
        detail: Some(reason.to_string()),
    }
}

fn param_str<'a>(params: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
    params.get(key).and_then(Value::as_str)
}

fn param_bool(params: &Map<String, Value>, key: &str) -> bool {
    params.get(key).and_then(Value::as_bool).unwrap_or(false)
}

fn param_list(params: &Map<String, Value>, key: &str) -> Vec<String> {
    parse_filter_list(params.get(key))
}

fn check_set_eq<T: Ord>(
    label: &str,
    expected: &BTreeSet<T>,
    actual: &BTreeSet<T>,
) -> Result<(), String> {
    if actual != expected {
        let missing = expected.difference(actual).count();
        let extra = actual.difference(expected).count();
        return Err(format!("{label}: missing={missing}, extra={extra}"));
    }
    Ok(())
}

fn check_row_count(label: &str, expected: usize, actual: usize) -> Result<(), String> {
    if actual != expected {
        return Err(format!("{label}: expected {expected}, got {actual}"));
    }
    Ok(())
}

fn parse_optional_prefix(
    params: &Map<String, Value>,
    label: &str,
) -> Result<Option<IrIpPrefix>, String> {
    let Some(prefix_str) = param_str(params, "network").or_else(|| param_str(params, "prefix"))
    else {
        return Ok(None);
    };
    prefix_str
        .parse()
        .map(Some)
        .map_err(|err| format!("invalid {label} prefix '{prefix_str}': {err}"))
}

fn compare_node_vrf_network_rows(
    label: &str,
    table: &AnswerTable,
    expected_rows: &[Map<String, Value>],
) -> Result<(), String> {
    for exp in expected_rows {
        let (n, v, net) = (
            json_node_name(exp, "Node"),
            json_str(exp, "VRF"),
            json_str(exp, "Network"),
        );
        let matched = table.rows().iter().any(|act| {
            row_str(act, "node") == n
                && (v.is_empty() || row_str(act, "vrf") == v)
                && row_str(act, "network") == net
        });
        if !matched {
            return Err(format!("missing expected {label} row ({n}, {v}, {net})"));
        }
    }
    Ok(())
}

fn parse_trace_flows(
    label: &str,
    params: &Map<String, Value>,
    snapshot: &NetworkSnapshot,
) -> Result<Vec<(StartLocation, Flow)>, String> {
    let start_raw = param_str(params, "startLocation")
        .ok_or_else(|| format!("missing startLocation in {label} question"))?;
    let headers = params
        .get("headers")
        .and_then(Value::as_object)
        .ok_or_else(|| format!("missing headers object in {label} question"))?;
    resolve_start_locations(start_raw, snapshot)
        .into_iter()
        .map(|start| {
            let flow =
                parse_concrete_flow_with_snapshot(headers, Some(&start), snapshot, 17, 33434)?;
            Ok((start, flow))
        })
        .collect()
}

// ============================================================================
// Per-question translators and .ref comparators
// ============================================================================

fn run_edges_case(
    params: &Map<String, Value>,
    expected_rows: &[Map<String, Value>],
    dataplane: &Dataplane,
) -> Result<(), String> {
    let edge_type = match param_str(params, "edgeType")
        .unwrap_or("LAYER3")
        .to_ascii_uppercase()
        .as_str()
    {
        "LAYER1" => EdgeType::Layer1,
        "LAYER2" => EdgeType::Layer2,
        "LAYER3" => EdgeType::Layer3,
        other => return Err(format!("unsupported edgeType '{other}'")),
    };

    let table = EdgesQuestion::new(edge_type)
        .with_nodes(param_list(params, "nodes"))
        .execute_dataplane(dataplane);

    if expected_rows.is_empty() {
        return Ok(());
    }
    if edge_type != EdgeType::Layer3 {
        return check_row_count("edges count mismatch", expected_rows.len(), table.len());
    }
    compare_layer3_edges(&table, expected_rows)
}

fn compare_layer3_edges(
    table: &AnswerTable,
    expected_rows: &[Map<String, Value>],
) -> Result<(), String> {
    let mut expected_edges: BTreeSet<(String, String, String, String, String, String)> =
        BTreeSet::new();
    let mut expected_has_v6 = false;

    for row in expected_rows {
        let (n1, i1) = extract_interface_pair(row.get("Interface"))
            .ok_or_else(|| "missing Interface in expected edges row".to_string())?;
        let (n2, i2) = extract_interface_pair(row.get("Remote_Interface"))
            .ok_or_else(|| "missing Remote_Interface in expected edges row".to_string())?;
        let ips1 = extract_string_array(row.get("IPs"));
        let ips2 = extract_string_array(row.get("Remote_IPs"));

        for ip1 in &ips1 {
            if ip1.contains(':') {
                expected_has_v6 = true;
            }
            for ip2 in &ips2 {
                if ip2.contains(':') {
                    expected_has_v6 = true;
                }
                expected_edges.insert((
                    n1.clone(),
                    i1.to_ascii_lowercase(),
                    ip1.clone(),
                    n2.clone(),
                    i2.to_ascii_lowercase(),
                    ip2.clone(),
                ));
            }
        }
    }

    let actual_edges: BTreeSet<(String, String, String, String, String, String)> = table
        .rows()
        .iter()
        .filter_map(|row| {
            let (ip1, ip2) = (row_str(row, "ip1"), row_str(row, "ip2"));
            if !expected_has_v6 && (ip1.contains(':') || ip2.contains(':')) {
                return None;
            }
            Some((
                row_str(row, "node1").to_string(),
                row_str(row, "interface1").to_ascii_lowercase(),
                ip1.to_string(),
                row_str(row, "node2").to_string(),
                row_str(row, "interface2").to_ascii_lowercase(),
                ip2.to_string(),
            ))
        })
        .collect();

    check_set_eq("Layer3 edges mismatch", &expected_edges, &actual_edges)
}

fn run_routes_case(
    params: &Map<String, Value>,
    expected_rows: &[Map<String, Value>],
    dataplane: &Dataplane,
) -> Result<(), String> {
    let mut question = RoutesQuestion::new()
        .with_nodes(param_list(params, "nodes"))
        .with_vrfs(param_list(params, "vrfs"));

    let protocols = parse_route_protocols(params.get("protocols"))?;
    if !protocols.is_empty() {
        question = question.with_protocols(protocols);
    }
    if let Some(parsed) = parse_optional_prefix(params, "routes")? {
        question = question.with_prefix(parsed);
    }

    let table = question.execute(dataplane);
    if expected_rows.is_empty() {
        return Ok(());
    }

    compare_routes(&table, expected_rows)
}

fn compare_routes(table: &AnswerTable, expected_rows: &[Map<String, Value>]) -> Result<(), String> {
    let expected_has_v6 = expected_rows.iter().any(|row| {
        row.get("Network")
            .and_then(Value::as_str)
            .is_some_and(|net| net.contains(':'))
    });

    // Upstream Batfish `routes.ref` uses `Node: {"name": ...}` objects and includes
    // `/32` `local` interface routes that `VrfRib` models as part of `connected`.
    let is_upstream_ref = expected_rows
        .first()
        .and_then(|r| r.get("Node"))
        .is_some_and(Value::is_object);

    let filtered_expected: Vec<&Map<String, Value>> = expected_rows
        .iter()
        .filter(|exp| !(is_upstream_ref && json_str(exp, "Protocol").eq_ignore_ascii_case("local")))
        .collect();

    let actual_rows: Vec<&AnswerRow> = table
        .rows()
        .iter()
        .filter(|row| expected_has_v6 || !row_str(row, "network").contains(':'))
        .collect();

    if !is_upstream_ref {
        check_row_count(
            "routes count mismatch",
            filtered_expected.len(),
            actual_rows.len(),
        )?;
    }

    for exp in &filtered_expected {
        let (n, v, net, proto) = (
            json_node_name(exp, "Node"),
            json_str(exp, "VRF"),
            json_str(exp, "Network"),
            json_str(exp, "Protocol"),
        );
        let (nh_ip, nh_iface) = extract_expected_route_next_hop(exp);
        let matched = actual_rows.iter().any(|act| {
            row_str(act, "node") == n
                && row_str(act, "vrf") == v
                && row_str(act, "network") == net
                && matches_route_protocol(row_str(act, "protocol"), proto)
                && (is_upstream_ref || matches_route_next_hop(act, nh_ip, nh_iface))
        });
        if !matched {
            return Err(format!(
                "missing expected route ({n}, {v}, {net}, {proto}, nh_ip={nh_ip}, nh_iface={nh_iface})"
            ));
        }
    }

    Ok(())
}

fn matches_route_protocol(actual: &str, expected: &str) -> bool {
    let act = actual.to_ascii_lowercase();
    let exp = expected.to_ascii_lowercase();
    if act == exp {
        return true;
    }
    matches!(
        (act.as_str(), exp.as_str()),
        ("ebgp", "bgp")
            | ("bgp", "ebgp")
            | ("ibgp", "aggregate")
            | (
                "ospf" | "ospf_inter_area" | "ospf_e1" | "ospf_e2",
                "ospf" | "ospfe1" | "ospfe2" | "ospfia" | "ospfis"
            )
            | ("isis_l1", "isisl1" | "isis")
            | ("isis_l2", "isisl2" | "isis")
    )
}

fn extract_expected_route_next_hop(exp: &Map<String, Value>) -> (&str, &str) {
    if let Some(nh_obj) = exp.get("Next_Hop").and_then(Value::as_object) {
        let nh_type = nh_obj.get("type").and_then(Value::as_str).unwrap_or("");
        if nh_type == "discard" {
            return ("", "null_interface");
        }
        let ip = nh_obj.get("ip").and_then(Value::as_str).unwrap_or("");
        let iface = nh_obj
            .get("interface")
            .and_then(Value::as_str)
            .unwrap_or("");
        return (ip, iface);
    }
    (
        json_str(exp, "Next_Hop_IP"),
        json_str(exp, "Next_Hop_Interface"),
    )
}

fn matches_route_next_hop(act: &AnswerRow, exp_nh_ip: &str, exp_nh_iface: &str) -> bool {
    let actual_nh_ip = act.get("next_hop_ip").and_then(AnswerValue::as_str);
    let ip_ok = if exp_nh_ip.is_empty() || exp_nh_ip.starts_with("AUTO/NONE") {
        actual_nh_ip.is_none()
    } else {
        actual_nh_ip == Some(exp_nh_ip)
    };

    let actual_nh_type = row_str(act, "next_hop_type");
    let actual_nh_iface = act.get("next_hop_interface").and_then(AnswerValue::as_str);
    let iface_ok = match exp_nh_iface {
        "" => true,
        "null_interface" => actual_nh_type == "discard",
        "dynamic" => actual_nh_type == "ip" || actual_nh_type == "interface_and_ip",
        other => actual_nh_iface.is_some_and(|iface| iface.eq_ignore_ascii_case(other)),
    };

    ip_ok && iface_ok
}

fn run_traceroute_case(
    params: &Map<String, Value>,
    expected_rows: &[Map<String, Value>],
    snapshot: &NetworkSnapshot,
    dataplane: &Dataplane,
) -> Result<(), String> {
    let flows = parse_trace_flows("traceroute", params, snapshot)?;
    let mut combined_rows = Vec::new();
    let mut columns = Vec::new();
    for (start, flow) in flows {
        let table = TracerouteQuestion::new(start, flow).execute(dataplane);
        if columns.is_empty() {
            columns = table.columns().to_vec();
        }
        combined_rows.extend(table.rows().iter().cloned());
    }
    let table = AnswerTable::new("traceroute", columns).with_rows(combined_rows);
    if expected_rows.is_empty() {
        return Ok(());
    }
    compare_trace_rows(&table, expected_rows, "hops")
}

fn run_reachability_case(
    params: &Map<String, Value>,
    expected_rows: &[Map<String, Value>],
    snapshot: &NetworkSnapshot,
    dataplane: &Dataplane,
) -> Result<(), String> {
    let mut question = ReachabilityQuestion::new();

    if let Some(start_raw) = params
        .get("pathConstraints")
        .and_then(Value::as_object)
        .and_then(|pc| pc.get("startLocation"))
        .and_then(Value::as_str)
        .or_else(|| params.get("startLocation").and_then(Value::as_str))
    {
        question = question.with_start_location(parse_start_location(start_raw, snapshot));
    }

    if let Some(headers) = params.get("headers").and_then(Value::as_object) {
        question = question.with_headers(parse_header_constraint(headers)?);
    }

    if let Some(actions_val) = params.get("actions") {
        let mut actions = Vec::new();
        for item in extract_string_array(Some(actions_val)) {
            let disp = parse_disposition(&item)
                .ok_or_else(|| format!("unsupported reachability action '{item}'"))?;
            actions.push(disp);
        }
        if !actions.is_empty() {
            question = question.with_actions(actions);
        }
    }

    let table = question
        .execute(dataplane)
        .map_err(|err| format!("reachability execution error: {err}"))?;

    if expected_rows.is_empty() {
        return Ok(());
    }

    compare_trace_rows(&table, expected_rows, "sample_hops")
}

fn compare_trace_rows(
    table: &AnswerTable,
    expected_rows: &[Map<String, Value>],
    hops_column: &str,
) -> Result<(), String> {
    let mut expected_traces: Vec<(String, Vec<String>)> = Vec::new();
    let mut is_upstream_ref = false;
    for row in expected_rows {
        if let Some(traces) = row.get("Traces").and_then(Value::as_array) {
            for trace in traces {
                let disp_raw = trace
                    .get("disposition")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                let disp = parse_disposition(disp_raw)
                    .map(disposition_name)
                    .ok_or_else(|| format!("unrecognized expected disposition '{disp_raw}'"))?;
                let hops = trace
                    .get("hops")
                    .and_then(Value::as_array)
                    .map_or_default(|arr| {
                        arr.iter()
                            .filter_map(|h| {
                                let node_val = h.get("node")?;
                                if let Some(s) = node_val.as_str() {
                                    Some(s.to_string())
                                } else {
                                    is_upstream_ref = true;
                                    node_val
                                        .get("name")
                                        .and_then(Value::as_str)
                                        .map(ToString::to_string)
                                }
                            })
                            .collect::<Vec<_>>()
                    });
                expected_traces.push((disp.to_string(), hops));
            }
        }
    }

    let actual_traces: Vec<(String, Vec<String>)> = table
        .rows()
        .iter()
        .map(|row| {
            let disp = row_str(row, "disposition").to_string();
            let hops = extract_hop_nodes(row.get(hops_column));
            (disp, hops)
        })
        .collect();

    if is_upstream_ref {
        if actual_traces.is_empty() && !expected_traces.is_empty() {
            return Err("expected at least one trace, got 0".to_string());
        }
        for actual in &actual_traces {
            if !expected_traces.contains(actual) {
                return Err(format!(
                    "unexpected trace disposition='{}' hops={:?}; expected one of {:?}",
                    actual.0, actual.1, expected_traces
                ));
            }
        }
        let expected_disps: BTreeSet<&str> =
            expected_traces.iter().map(|(d, _)| d.as_str()).collect();
        let actual_disps: BTreeSet<&str> = actual_traces.iter().map(|(d, _)| d.as_str()).collect();
        if actual_disps != expected_disps {
            return Err(format!(
                "trace disposition set mismatch: expected {expected_disps:?}, got {actual_disps:?}"
            ));
        }
        return Ok(());
    }

    check_row_count(
        "trace row count mismatch",
        expected_traces.len(),
        actual_traces.len(),
    )?;

    for expected in &expected_traces {
        if !actual_traces.contains(expected) {
            return Err(format!(
                "missing expected trace disposition='{}' hops={:?}; actual={:?}",
                expected.0, expected.1, actual_traces
            ));
        }
    }

    Ok(())
}

fn run_test_filters_case(
    params: &Map<String, Value>,
    expected_rows: &[Map<String, Value>],
    loaded: &LoadedSnapshot,
) -> Result<(), String> {
    let snapshot = &loaded.snapshot;
    let headers = params
        .get("headers")
        .and_then(Value::as_object)
        .ok_or_else(|| "missing headers object in testFilters question".to_string())?;
    let flow = parse_concrete_flow_with_snapshot(headers, None, snapshot, 6, 80)?;
    let node_patterns = param_list(params, "nodes");
    let filter_patterns = param_list(params, "filters");

    let device_table = TestFiltersQuestion::new(flow).execute(snapshot);
    let mut actual_rows: Vec<(String, String, String)> = Vec::new();
    for row in device_table.rows() {
        let node = row_str(row, "node");
        let filter_name = row_str(row, "filter_name");
        if matches_batfish_pattern_list(&node_patterns, node)
            && matches_batfish_pattern_list(&filter_patterns, filter_name)
        {
            actual_rows.push((
                node.to_string(),
                filter_name.to_string(),
                row_str(row, "action").to_string(),
            ));
        }
    }

    for (host_name, host) in snapshot.hosts() {
        if !matches_batfish_pattern_list(&node_patterns, host_name) {
            continue;
        }
        let mut host_flow = flow;
        if host_flow.src_ip == IpAddr::V4(Ipv4Addr::UNSPECIFIED)
            && let Some(first_v4) = host.ipv4_addresses.first()
        {
            host_flow.src_ip = IpAddr::V4(first_v4.addr());
        }
        let extras = loaded
            .host_extra_filters
            .get(host_name)
            .map_or(&[][..], Vec::as_slice);
        let host_acls = host
            .ingress_ipv4_acl
            .iter()
            .chain(host.egress_ipv4_acl.iter())
            .chain(extras.iter());
        for acl in host_acls {
            if !matches_batfish_pattern_list(&filter_patterns, &acl.name) {
                continue;
            }
            let act_str = match test_filter(acl, host_flow).action {
                AclAction::Permit => "PERMIT",
                AclAction::Deny => "DENY",
            };
            actual_rows.push((host_name.clone(), acl.name.clone(), act_str.to_string()));
        }
    }

    check_nonempty_expected_count(
        "testFilters row count mismatch",
        expected_rows,
        actual_rows.len(),
    )?;

    for exp in expected_rows {
        let (n, f, a) = (
            json_node_name(exp, "Node"),
            json_str(exp, "Filter_Name"),
            json_str(exp, "Action"),
        );
        if !actual_rows
            .iter()
            .any(|(node, filter, act)| node == n && filter == f && act.eq_ignore_ascii_case(a))
        {
            return Err(format!("missing expected testFilters row ({n}, {f}, {a})"));
        }
    }

    Ok(())
}

fn run_bgp_session_status_case(
    params: &Map<String, Value>,
    expected_rows: &[Map<String, Value>],
    dataplane: &Dataplane,
) -> Result<(), String> {
    let node_patterns = param_list(params, "nodes");
    let remote_patterns = param_list(params, "remoteNodes");
    let table = BgpSessionCompatibilityQuestion::new().execute(dataplane);

    let actual_rows: Vec<&AnswerRow> = table
        .rows()
        .iter()
        .filter(|row| {
            let node = row_str(row, "node");
            let remote = row_str(row, "remote_node");
            matches_batfish_pattern_list(&node_patterns, node)
                && matches_batfish_pattern_list(&remote_patterns, remote)
        })
        .collect();

    check_nonempty_expected_count(
        "bgpSessionStatus row count mismatch",
        expected_rows,
        actual_rows.len(),
    )?;

    for exp in expected_rows {
        let (n, r, st) = (
            json_node_name(exp, "Node"),
            json_node_name(exp, "Remote_Node"),
            json_str(exp, "Established_Status"),
        );
        let rip = exp
            .get("Remote_IP")
            .and_then(|v| {
                v.as_str()
                    .or_else(|| v.get("value").and_then(Value::as_str))
            })
            .unwrap_or_default();
        let matched = actual_rows.iter().any(|act| {
            let s = row_str(act, "status");
            let status_ok = match st {
                "ESTABLISHED" => s == "UNIQUE_MATCH",
                "NOT_ESTABLISHED" => s != "UNIQUE_MATCH",
                other => s.eq_ignore_ascii_case(other),
            };
            row_str(act, "node") == n
                && row_str(act, "remote_node") == r
                && (rip.is_empty() || row_str(act, "remote_ip") == rip)
                && status_ok
        });
        if !matched {
            return Err(format!(
                "missing expected bgpSessionStatus row ({n} -> {r}, remote_ip={rip}, status={st})"
            ));
        }
    }

    Ok(())
}

fn run_filter_line_reachability_case(
    params: &Map<String, Value>,
    expected_rows: &[Map<String, Value>],
    snapshot: &NetworkSnapshot,
) -> Result<(), String> {
    let table = FilterLineReachabilityQuestion::new()
        .with_nodes(param_list(params, "nodes"))
        .with_filters(param_list(params, "filters"))
        .execute(snapshot)
        .map_err(|err| format!("filterLineReachability error: {err}"))?;

    check_nonempty_expected_count(
        "filterLineReachability row count mismatch",
        expected_rows,
        table.len(),
    )?;

    for exp in expected_rows {
        let sources = extract_string_array(exp.get("Sources"));
        let source = sources
            .first()
            .ok_or_else(|| "missing Sources in filterLineReachability expected row".to_string())?;
        let (exp_node, exp_filter) = source
            .split_once(':')
            .map(|(n, f)| (n.trim(), f.trim()))
            .ok_or_else(|| format!("invalid Sources entry '{source}'"))?;
        let exp_reason = json_str(exp, "Reason");

        let matched = table.rows().iter().any(|act| {
            let node_ok = row_str(act, "node") == exp_node;
            let filter_ok = row_str(act, "filter_name") == exp_filter;
            let reason_ok = match exp_reason {
                "BLOCKING_LINES" => act
                    .get("blocking_lines")
                    .and_then(AnswerValue::as_list)
                    .is_some_and(|list| !list.is_empty()),
                "INDEPENDENTLY_UNMATCHABLE" => act
                    .get("independently_unmatchable")
                    .and_then(AnswerValue::as_bool)
                    .unwrap_or(false),
                _ => true,
            };
            node_ok && filter_ok && reason_ok
        });

        if !matched {
            return Err(format!(
                "missing expected shadowed line for ({exp_node}, {exp_filter}, reason={exp_reason})"
            ));
        }
    }

    Ok(())
}

macro_rules! define_node_count_runner {
    ($fn_name:ident, $question:ident, $ctx_ty:ty, $label:literal, $check:ident) => {
        fn $fn_name(
            params: &Map<String, Value>,
            expected_rows: &[Map<String, Value>],
            ctx: &$ctx_ty,
        ) -> Result<(), String> {
            let table = $question::new()
                .with_nodes(parse_filter_list(params.get("nodes")))
                .execute(ctx);
            $check($label, expected_rows, table.len())
        }
    };
}

fn check_exact_expected_count(
    label: &str,
    expected_rows: &[Map<String, Value>],
    actual: usize,
) -> Result<(), String> {
    check_row_count(label, expected_rows.len(), actual)
}

fn check_nonempty_expected_count(
    label: &str,
    expected_rows: &[Map<String, Value>],
    actual: usize,
) -> Result<(), String> {
    if expected_rows.is_empty() {
        return Ok(());
    }
    check_row_count(label, expected_rows.len(), actual)
}

define_node_count_runner!(
    run_undefined_references_case,
    UndefinedReferencesQuestion,
    NetworkSnapshot,
    "undefinedReferences count mismatch",
    check_exact_expected_count
);
define_node_count_runner!(
    run_unused_structures_case,
    UnusedStructuresQuestion,
    NetworkSnapshot,
    "unusedStructures count mismatch",
    check_exact_expected_count
);
define_node_count_runner!(
    run_isis_edges_case,
    IsisEdgesQuestion,
    Dataplane,
    "isisEdges count mismatch",
    check_nonempty_expected_count
);
define_node_count_runner!(
    run_evpn_rib_case,
    EvpnRibQuestion,
    Dataplane,
    "evpnRib count mismatch",
    check_nonempty_expected_count
);
define_node_count_runner!(
    run_vxlan_edges_case,
    VxlanEdgesQuestion,
    Dataplane,
    "vxlanEdges count mismatch",
    check_nonempty_expected_count
);

fn run_pojo_topology_case(
    ref_payload: Option<&Value>,
    loaded: &LoadedSnapshot,
    dataplane: &Dataplane,
) -> Result<(), String> {
    let Some(payload) = ref_payload else {
        return Ok(());
    };

    let actual_nodes: BTreeSet<String> = loaded
        .snapshot
        .devices()
        .keys()
        .chain(loaded.snapshot.hosts().keys())
        .cloned()
        .collect();

    if let Some(expected_nodes) = payload.get("nodes").and_then(Value::as_array) {
        let exp_node_set: BTreeSet<String> = expected_nodes
            .iter()
            .filter_map(|n| {
                n.get("name")
                    .and_then(Value::as_str)
                    .map(ToString::to_string)
            })
            .collect();
        if actual_nodes != exp_node_set {
            let missing: Vec<_> = exp_node_set.difference(&actual_nodes).collect();
            let extra: Vec<_> = actual_nodes.difference(&exp_node_set).collect();
            return Err(format!(
                "pojo topology nodes mismatch: missing={missing:?}, extra={extra:?}"
            ));
        }
    }

    if let Some(expected_links) = payload.get("links").and_then(Value::as_array) {
        let exp_link_set: BTreeSet<(String, String)> = expected_links
            .iter()
            .filter_map(|l| {
                Some((
                    l.get("srcId")?.as_str()?.to_ascii_lowercase(),
                    l.get("dstId")?.as_str()?.to_ascii_lowercase(),
                ))
            })
            .collect();
        let actual_link_set: BTreeSet<(String, String)> = dataplane
            .topology()
            .layer3
            .edges()
            .iter()
            .map(|e| {
                (
                    format!("interface-node-{}-{}", e.node1.node, e.node1.interface)
                        .to_ascii_lowercase(),
                    format!("interface-node-{}-{}", e.node2.node, e.node2.interface)
                        .to_ascii_lowercase(),
                )
            })
            .collect();
        check_set_eq(
            "pojo topology links mismatch",
            &exp_link_set,
            &actual_link_set,
        )?;
    }

    Ok(())
}

fn payload_elements<'a>(payload: &'a Value, key: &str) -> Vec<&'a Value> {
    payload
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|elem| elem.get(key))
        .collect()
}

fn run_ospf_status_case(
    params: &Map<String, Value>,
    ref_payload: Option<&Value>,
    dataplane: &Dataplane,
) -> Result<(), String> {
    let node_patterns = param_list(params, "nodes");
    let iface_patterns = param_list(params, "interfaces");
    let status_patterns = param_list(params, "status");

    let mut actual: BTreeSet<(String, String, String)> = BTreeSet::new();
    for (node, dev) in dataplane.snapshot().devices() {
        if !matches_batfish_pattern_list(&node_patterns, node) {
            continue;
        }
        for ospf in &dev.neutral.routing.ospf_processes {
            for (iface_name, iface) in &dev.neutral.interfaces {
                if !iface.is_enabled()
                    || !matches_batfish_pattern_list(&iface_patterns, iface_name)
                    || iface.vrf().unwrap_or(DEFAULT_VRF) != ospf.vrf
                {
                    continue;
                }
                let in_ospf = ospf.interface_areas.contains_key(iface_name)
                    || iface.ipv4_addresses().iter().any(|p| {
                        ospf.networks
                            .iter()
                            .any(|n| n.prefix.canonical().contains(p.addr()))
                    });
                if !in_ospf {
                    continue;
                }
                let is_passive = ospf.passive_interfaces.contains(iface_name)
                    || (ospf.passive_interface_default
                        && !ospf.active_interfaces.contains(iface_name));
                let status_str = if is_passive {
                    "ENABLED_PASSIVE"
                } else {
                    "ENABLED_ACTIVE"
                };
                if !status_patterns.is_empty()
                    && !status_patterns.iter().any(|pat| {
                        matches_batfish_pattern(
                            &pat.to_ascii_lowercase(),
                            &status_str.to_ascii_lowercase(),
                        )
                    })
                {
                    continue;
                }
                actual.insert((node.clone(), iface_name.clone(), status_str.to_string()));
            }
        }
    }

    let Some(payload) = ref_payload else {
        return Ok(());
    };
    let expected: BTreeSet<(String, String, String)> = payload_elements(payload, "ospfStatuses")
        .into_iter()
        .filter_map(Value::as_array)
        .flatten()
        .filter_map(|entry| {
            let (host, iface) = extract_interface_pair(entry.get("interface"))?;
            let status = entry
                .get("ospfStatus")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            Some((host, iface, status))
        })
        .collect();

    if actual != expected {
        return Err(format!(
            "ospfStatus mismatch: expected={expected:?}, actual={actual:?}"
        ));
    }
    Ok(())
}

fn run_unique_ip_assignments_case(
    ref_payload: Option<&Value>,
    dataplane: &Dataplane,
) -> Result<(), String> {
    let table = UniqueIpAssignmentsQuestion::new().execute(dataplane);
    let Some(payload) = ref_payload else {
        return Ok(());
    };

    let mut expected: BTreeMap<String, BTreeSet<(String, String)>> = BTreeMap::new();
    for dups in payload_elements(payload, "duplicateIps")
        .into_iter()
        .filter_map(Value::as_object)
    {
        for (ip, arr) in dups {
            let set = arr
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|item| extract_interface_pair(Some(item)))
                .collect();
            expected.insert(ip.clone(), set);
        }
    }

    let mut actual: BTreeMap<String, BTreeSet<(String, String)>> = BTreeMap::new();
    for row in table.rows() {
        let ip = row_str(row, "ip").to_string();
        let set = match row.get("owners") {
            Some(AnswerValue::List(items)) => items
                .iter()
                .filter_map(AnswerValue::as_str)
                .filter_map(|s| {
                    let (host, rest) = s.split_once('[')?;
                    Some((host.to_string(), rest.strip_suffix(']')?.to_string()))
                })
                .collect(),
            _ => BTreeSet::new(),
        };
        actual.insert(ip, set);
    }

    if actual != expected {
        return Err(format!(
            "uniqueIpAssignments mismatch: expected={expected:?}, actual={actual:?}"
        ));
    }
    Ok(())
}

fn run_differential_routes_case(
    params: &Map<String, Value>,
    expected_rows: &[Map<String, Value>],
    dataplane: &Dataplane,
    reference_dp: &Dataplane,
) -> Result<(), String> {
    let mut question = DifferentialRoutesQuestion::new()
        .with_nodes(param_list(params, "nodes"))
        .with_vrfs(param_list(params, "vrfs"));
    let protocols = parse_route_protocols(params.get("protocols"))?;
    if !protocols.is_empty() {
        question = question.with_protocols(protocols);
    }
    if let Some(parsed) = parse_optional_prefix(params, "routes")? {
        question = question.with_prefix(parsed);
    }

    let table = question.execute(dataplane, reference_dp);
    if expected_rows.is_empty() {
        return Ok(());
    }

    for exp in expected_rows {
        let (n, v, net, pres, sp, rp) = (
            json_node_name(exp, "Node"),
            json_str(exp, "VRF"),
            json_str(exp, "Network"),
            json_str(exp, "Entry_Presence"),
            json_str(exp, "Snapshot_Protocol"),
            json_str(exp, "Reference_Protocol"),
        );
        let matched = table.rows().iter().any(|act| {
            row_str(act, "node") == n
                && row_str(act, "vrf") == v
                && row_str(act, "network") == net
                && row_str(act, "entry_presence").eq_ignore_ascii_case(pres)
                && (sp.is_empty() || matches_route_protocol(row_str(act, "snapshot_protocol"), sp))
                && (rp.is_empty() || matches_route_protocol(row_str(act, "reference_protocol"), rp))
        });
        if !matched {
            return Err(format!(
                "missing expected differential route ({n}, {v}, {net}, presence={pres}, snap_proto={sp}, ref_proto={rp}); actual_count={}",
                table.len()
            ));
        }
    }

    check_row_count(
        "differential routes count mismatch",
        expected_rows.len(),
        table.len(),
    )
}

fn run_differential_reachability_case(
    params: &Map<String, Value>,
    expected_rows: &[Map<String, Value>],
    snapshot: &NetworkSnapshot,
    reference_snapshot: &NetworkSnapshot,
) -> Result<(), String> {
    let mut question = DifferentialReachabilityQuestion::new();
    if let Some(start) = params.get("startLocation").and_then(Value::as_str) {
        question = question.with_start_location(StartLocation::node_vrf(start, DEFAULT_VRF));
    }
    if let Some(headers) = params.get("headers").and_then(Value::as_object) {
        let hc = parse_header_constraint(headers)?;
        question = question.with_headers(hc);
    }
    let table = question
        .execute_snapshots(reference_snapshot, snapshot)
        .map_err(|e| format!("differential_reachability failed: {e}"))?;
    if expected_rows.is_empty() {
        return Ok(());
    }
    check_row_count(
        "differential_reachability count mismatch",
        expected_rows.len(),
        table.len(),
    )
}

fn build_single_table_for_diff(
    question_kind: &str,
    params: &Map<String, Value>,
    loaded: Option<&LoadedSnapshot>,
    dataplane: &Dataplane,
) -> Option<AnswerTable> {
    match question_kind {
        "ip_owners" => {
            let mut q = IpOwnersQuestion::new();
            let nodes = param_list(params, "nodes");
            if !nodes.is_empty() {
                q = q.with_nodes(nodes);
            }
            Some(q.execute(dataplane))
        }
        "edges" => loaded.map(|l| EdgesQuestion::new(EdgeType::Layer3).execute(&l.snapshot)),
        "bgp_session_status" | "bgp_session_compatibility" => {
            let mut q = BgpSessionCompatibilityQuestion::new();
            let nodes = param_list(params, "nodes");
            if !nodes.is_empty() {
                q = q.with_nodes(nodes);
            }
            Some(q.execute(dataplane))
        }
        "bgp_rib" => {
            let mut q = BgpRibQuestion::new();
            let nodes = param_list(params, "nodes");
            if !nodes.is_empty() {
                q = q.with_nodes(nodes);
            }
            Some(q.execute(dataplane))
        }
        "isis_edges" => Some(IsisEdgesQuestion::new().execute(dataplane)),
        "vxlan_edges" => Some(VxlanEdgesQuestion::new().execute(dataplane)),
        "evpn_rib" => Some(EvpnRibQuestion::new().execute(dataplane)),
        "undefined_references" => {
            loaded.map(|l| UndefinedReferencesQuestion::new().execute(&l.snapshot))
        }
        "unused_structures" => loaded.map(|l| UnusedStructuresQuestion::new().execute(&l.snapshot)),
        _ => None,
    }
}

fn normalize_batfish_presence(raw: &str) -> String {
    let lower = raw.to_ascii_lowercase().replace([' ', '-'], "_");
    match lower.as_str() {
        "only_in_snapshot" | "only_in_candidate" => "only_in_candidate".to_string(),
        "only_in_reference" => "only_in_reference".to_string(),
        "in_both" | "both" => "both".to_string(),
        _ => lower,
    }
}

fn normalize_diff_column_name(raw: &str) -> String {
    if raw.eq_ignore_ascii_case("KeyPresence")
        || raw.eq_ignore_ascii_case("Entry_Presence")
        || raw.eq_ignore_ascii_case("key_presence")
    {
        return "key_presence".to_string();
    }
    let snake = raw.to_ascii_lowercase().replace('-', "_");
    if let Some(rest) = snake.strip_prefix("snapshot_") {
        return format!("candidate_{rest}");
    }
    snake
}

fn run_generic_differential_case(
    question_kind: &str,
    params: &Map<String, Value>,
    expected_rows: &[Map<String, Value>],
    loaded: &LoadedSnapshot,
    dataplane: &Dataplane,
    reference_loaded: Option<&LoadedSnapshot>,
    reference_dp: &Dataplane,
) -> Option<Result<(), String>> {
    let ref_table =
        build_single_table_for_diff(question_kind, params, reference_loaded, reference_dp)?;
    let cand_table = build_single_table_for_diff(question_kind, params, Some(loaded), dataplane)?;
    let diff = diff_tables(&ref_table, &cand_table, &TableDiffOptions::default());

    if expected_rows.is_empty() {
        return Some(Ok(()));
    }

    for exp in expected_rows {
        let matched = diff.rows().iter().any(|act| {
            exp.iter().all(|(col, val)| {
                let norm_col = normalize_diff_column_name(col);
                let exp_str = match val {
                    Value::String(s) => s.clone(),
                    Value::Object(obj) => obj
                        .get("name")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string(),
                    other => other.to_string(),
                };
                let act_str = row_str(act, &norm_col);
                if norm_col == "key_presence" {
                    act_str.eq_ignore_ascii_case(&normalize_batfish_presence(&exp_str))
                } else {
                    act_str.eq_ignore_ascii_case(&exp_str)
                }
            })
        });
        if !matched {
            return Some(Err(format!(
                "missing expected generic differential row {exp:?} for '{question_kind}'; actual_count={}",
                diff.len()
            )));
        }
    }

    Some(check_row_count(
        &format!("differential '{question_kind}' count mismatch"),
        expected_rows.len(),
        diff.len(),
    ))
}

fn run_ip_owners_case(
    params: &Map<String, Value>,
    expected_rows: &[Map<String, Value>],
    dataplane: &Dataplane,
) -> Result<(), String> {
    let table = IpOwnersQuestion::new()
        .with_nodes(param_list(params, "nodes"))
        .with_vrfs(param_list(params, "vrfs"))
        .with_duplicates_only(param_bool(params, "duplicatesOnly"))
        .execute(dataplane);
    for exp in expected_rows {
        let (n, v, iface, ip) = (
            json_node_name(exp, "Node"),
            json_str(exp, "VRF"),
            json_str(exp, "Interface"),
            json_str(exp, "IP"),
        );
        let matched = table.rows().iter().any(|act| {
            row_str(act, "node") == n
                && (v.is_empty() || row_str(act, "vrf") == v)
                && (iface.is_empty() || row_str(act, "interface").eq_ignore_ascii_case(iface))
                && row_str(act, "ip") == ip
        });
        if !matched {
            return Err(format!(
                "missing expected ipOwners row ({n}, {v}, {iface}, {ip})"
            ));
        }
    }
    Ok(())
}

fn run_lpm_routes_case(
    params: &Map<String, Value>,
    expected_rows: &[Map<String, Value>],
    dataplane: &Dataplane,
) -> Result<(), String> {
    let ip_raw = param_str(params, "ip")
        .ok_or_else(|| "missing ip parameter in lpmRoutes question".to_string())?;
    let ip: IpAddr = ip_raw
        .parse()
        .map_err(|err| format!("invalid lpmRoutes ip '{ip_raw}': {err}"))?;
    let table = LpmRoutesQuestion::new(ip)
        .with_nodes(param_list(params, "nodes"))
        .with_vrfs(param_list(params, "vrfs"))
        .execute(dataplane);
    compare_node_vrf_network_rows("lpmRoutes", &table, expected_rows)
}

fn run_bgp_rib_case(
    params: &Map<String, Value>,
    expected_rows: &[Map<String, Value>],
    dataplane: &Dataplane,
) -> Result<(), String> {
    let mut question = BgpRibQuestion::new()
        .with_nodes(param_list(params, "nodes"))
        .with_vrfs(param_list(params, "vrfs"));
    if let Some(parsed) = parse_optional_prefix(params, "bgpRib")? {
        question = question.with_prefix(parsed);
    }
    let table = question.execute(dataplane);
    compare_node_vrf_network_rows("bgpRib", &table, expected_rows)
}

fn run_test_route_policies_case(
    params: &Map<String, Value>,
    expected_rows: &[Map<String, Value>],
    snapshot: &NetworkSnapshot,
) -> Result<(), String> {
    let direction = match param_str(params, "direction")
        .unwrap_or("IN")
        .to_ascii_uppercase()
        .as_str()
    {
        "OUT" => RoutePolicyDirection::Out,
        _ => RoutePolicyDirection::In,
    };

    let input_routes = params
        .get("inputRoutes")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let first_route = input_routes.first().and_then(Value::as_object);
    let prefix_str = first_route
        .and_then(|r| param_str(r, "network"))
        .unwrap_or("192.0.2.0/24");
    let prefix: IrIpPrefix = prefix_str
        .parse()
        .map_err(|err| format!("invalid testRoutePolicies prefix '{prefix_str}': {err}"))?;
    let mut ctx = RoutePolicyContext::new(prefix);
    if let Some(r) = first_route {
        if let Some(lp) = r.get("localPreference").and_then(Value::as_u64) {
            ctx.local_preference = u32::try_from(lp).unwrap_or(u32::MAX);
        }
        if let Some(med) = r.get("metric").and_then(Value::as_u64) {
            ctx.metric = u32::try_from(med).unwrap_or(u32::MAX);
        }
        if let Some(comms) = r.get("communities").and_then(Value::as_array) {
            for c in comms.iter().filter_map(Value::as_str) {
                ctx.communities.insert(c.to_string());
            }
        }
    }

    let table = TestRoutePoliciesQuestion::new(ctx)
        .with_nodes(param_list(params, "nodes"))
        .with_policies(param_list(params, "policies"))
        .with_direction(direction)
        .execute(snapshot);
    for exp in expected_rows {
        let (n, pol, act_exp) = (
            json_node_name(exp, "Node"),
            json_str(exp, "Policy_Name"),
            json_str(exp, "Action"),
        );
        let matched = table.rows().iter().any(|act| {
            row_str(act, "node") == n
                && row_str(act, "policy_name") == pol
                && row_str(act, "action").eq_ignore_ascii_case(act_exp)
        });
        if !matched {
            return Err(format!(
                "missing expected testRoutePolicies row ({n}, {pol}, {act_exp})"
            ));
        }
    }
    Ok(())
}

fn run_search_filters_case(
    params: &Map<String, Value>,
    expected_rows: &[Map<String, Value>],
    snapshot: &NetworkSnapshot,
) -> Result<(), String> {
    let action = match param_str(params, "action")
        .unwrap_or("PERMIT")
        .to_ascii_uppercase()
        .as_str()
    {
        "DENY" => AclAction::Deny,
        _ => AclAction::Permit,
    };
    let mut question = SearchFiltersQuestion::new(action)
        .with_nodes(param_list(params, "nodes"))
        .with_filters(param_list(params, "filters"));
    if let Some(headers) = params.get("headers").and_then(Value::as_object) {
        question = question.with_headers(parse_header_constraint(headers)?);
    }
    let table = question
        .execute(snapshot)
        .map_err(|err| format!("searchFilters error: {err}"))?;
    check_nonempty_expected_count("searchFilters count mismatch", expected_rows, table.len())
}

fn run_bidirectional_traceroute_case(
    params: &Map<String, Value>,
    expected_rows: &[Map<String, Value>],
    snapshot: &NetworkSnapshot,
    dataplane: &Dataplane,
) -> Result<(), String> {
    let total_rows: usize = parse_trace_flows("bidirectionalTraceroute", params, snapshot)?
        .into_iter()
        .map(|(start, flow)| {
            BidirectionalTracerouteQuestion::new(start, flow)
                .execute(dataplane)
                .len()
        })
        .sum();
    if !expected_rows.is_empty() && total_rows == 0 {
        return Err("expected bidirectionalTraceroute rows, got 0".to_string());
    }
    Ok(())
}

// ============================================================================
// Parameter parsing helpers
// ============================================================================

fn parse_filter_list(value: Option<&Value>) -> Vec<String> {
    let items: Vec<String> = match value {
        Some(Value::String(s)) => s.split(',').map(|p| p.trim().to_string()).collect(),
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(Value::as_str)
            .map(|s| s.trim().to_string())
            .collect(),
        _ => Vec::new(),
    };
    items
        .into_iter()
        .filter(|item| !item.is_empty() && item != ".*" && item != "*")
        .collect()
}

fn parse_route_protocols(value: Option<&Value>) -> Result<Vec<RouteProtocol>, String> {
    let mut out = Vec::new();
    for raw in parse_filter_list(value) {
        match raw.to_ascii_lowercase().as_str() {
            "connected" => out.push(RouteProtocol::Connected),
            "static" => out.push(RouteProtocol::Static),
            "all" => {}
            other => return Err(format!("unsupported route protocol filter '{other}'")),
        }
    }
    Ok(out)
}

fn parse_start_location(raw: &str, snapshot: &NetworkSnapshot) -> StartLocation {
    let trimmed = raw.trim();
    if let Some((node, rest)) = trimmed.split_once('[')
        && let Some(iface) = rest.strip_suffix(']')
    {
        return StartLocation::interface(node.trim(), iface.trim());
    }
    if let Some(host) = snapshot.host(trimmed) {
        return StartLocation::node_vrf(trimmed, host.effective_vrf());
    }
    StartLocation::node_vrf(trimmed, DEFAULT_VRF)
}

fn parse_ip_protocol(raw: &str) -> Option<u8> {
    match raw.trim().to_ascii_uppercase().as_str() {
        "ICMP" => Some(1),
        "TCP" => Some(6),
        "UDP" => Some(17),
        "ICMPV6" => Some(58),
        other => other.parse::<u8>().ok(),
    }
}

fn parse_disposition(raw: &str) -> Option<FlowDisposition> {
    match raw.trim().to_ascii_uppercase().as_str() {
        "ACCEPTED" => Some(FlowDisposition::Accepted),
        "DELIVERED_TO_SUBNET" => Some(FlowDisposition::DeliveredToSubnet),
        "EXITS_NETWORK" => Some(FlowDisposition::ExitsNetwork),
        "DENIED_IN" => Some(FlowDisposition::DeniedIn),
        "DENIED_OUT" => Some(FlowDisposition::DeniedOut),
        "NO_ROUTE" => Some(FlowDisposition::NoRoute),
        "NULL_ROUTED" => Some(FlowDisposition::NullRouted),
        "NEIGHBOR_UNREACHABLE" => Some(FlowDisposition::NeighborUnreachable),
        "LOOP" => Some(FlowDisposition::Loop),
        "INSUFFICIENT_INFO" => Some(FlowDisposition::InsufficientInfo),
        _ => None,
    }
}

#[cfg(test)]
fn parse_concrete_flow(headers: &Map<String, Value>) -> Result<Flow, String> {
    build_concrete_flow(
        headers,
        parse_single_ip,
        IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        1,
        0,
        false,
    )
}

fn build_concrete_flow(
    headers: &Map<String, Value>,
    resolve_ip: impl Fn(&str) -> Result<IpAddr, String>,
    default_src_ip: IpAddr,
    default_proto: u8,
    default_dst_port: u16,
    ephemeral_src_port: bool,
) -> Result<Flow, String> {
    let dst_raw = headers
        .get("dstIps")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing dstIps in flow headers".to_string())?;
    let dst_ip = resolve_ip(dst_raw)?;
    let src_ip = match headers.get("srcIps").and_then(Value::as_str) {
        Some(raw) => resolve_ip(raw)?,
        None => default_src_ip,
    };
    let protocols = extract_string_array(headers.get("ipProtocols"));
    let src_port = parse_optional_port(headers.get("srcPorts"))?;
    let explicit_dst_port = headers.get("dstPorts");
    let dst_port = if explicit_dst_port.is_some() {
        parse_optional_port(explicit_dst_port)?
    } else if protocols.is_empty() && src_port == 0 {
        default_dst_port
    } else {
        0
    };
    let ip_protocol = if let Some(first) = protocols.first() {
        parse_ip_protocol(first).ok_or_else(|| format!("unsupported ipProtocol '{first}'"))?
    } else if src_port != 0 || explicit_dst_port.is_some() {
        6
    } else {
        default_proto
    };

    Ok(Flow {
        src_ip,
        dst_ip,
        ip_protocol,
        src_port: if ephemeral_src_port && src_port == 0 && matches!(ip_protocol, 6 | 17) {
            49152
        } else {
            src_port
        },
        dst_port,
        icmp_type: if ip_protocol == 1 { 8 } else { 0 },
        icmp_code: 0,
        tcp_flags: TcpFlags::NONE,
    })
}

fn parse_header_constraint(headers: &Map<String, Value>) -> Result<HeaderConstraint, String> {
    let mut hc = HeaderConstraint::any();
    let mut saw = (false, false);

    for (key, is_src) in [("srcIps", true), ("dstIps", false)] {
        for raw in extract_csv_values(headers.get(key)) {
            match parse_ip_or_prefix(&raw)? {
                ParsedPrefix::V4(p) => {
                    saw.0 = true;
                    hc = if is_src {
                        hc.with_src_ipv4(p)
                    } else {
                        hc.with_dst_ipv4(p)
                    };
                }
                ParsedPrefix::V6(p) => {
                    saw.1 = true;
                    hc = if is_src {
                        hc.with_src_ipv6(p)
                    } else {
                        hc.with_dst_ipv6(p)
                    };
                }
            }
        }
    }
    hc.ip_version = match saw {
        (true, false) => Some(IpVersion::V4),
        (false, true) => Some(IpVersion::V6),
        _ => None,
    };

    for raw in extract_string_array(headers.get("ipProtocols")) {
        let proto =
            parse_ip_protocol(&raw).ok_or_else(|| format!("unsupported ipProtocol '{raw}'"))?;
        hc = hc.with_ip_protocol(proto);
    }
    for raw in extract_csv_values(headers.get("srcPorts")) {
        hc = hc.with_src_port(parse_port_range(&raw)?);
    }
    for raw in extract_csv_values(headers.get("dstPorts")) {
        hc = hc.with_dst_port(parse_port_range(&raw)?);
    }

    Ok(hc)
}

enum ParsedPrefix {
    V4(HsIpv4Prefix),
    V6(HsIpv6Prefix),
}

fn parse_ip_or_prefix(raw: &str) -> Result<ParsedPrefix, String> {
    let trimmed = raw.trim();
    let (ip_part, len_part) = match trimmed.split_once('/') {
        Some((ip, len)) => (ip, Some(len)),
        None => (trimmed, None),
    };
    let ip: IpAddr = ip_part
        .parse()
        .map_err(|err| format!("invalid IP '{ip_part}': {err}"))?;
    let prefix_len = match len_part {
        Some(len) => len
            .parse::<u8>()
            .map_err(|err| format!("invalid prefix length '{len}': {err}"))?,
        None => match ip {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        },
    };
    match ip {
        IpAddr::V4(v4) => HsIpv4Prefix::new(v4, prefix_len)
            .map(ParsedPrefix::V4)
            .map_err(|err| err.to_string()),
        IpAddr::V6(v6) => HsIpv6Prefix::new(v6, prefix_len)
            .map(ParsedPrefix::V6)
            .map_err(|err| err.to_string()),
    }
}

fn parse_single_ip(raw: &str) -> Result<IpAddr, String> {
    let first = raw.split(',').next().unwrap_or(raw).trim();
    let ip_str = first.split('/').next().unwrap_or(first).trim();
    ip_str
        .parse()
        .map_err(|err| format!("invalid IP address '{raw}': {err}"))
}

fn parse_optional_port(value: Option<&Value>) -> Result<u16, String> {
    let Some(val) = value else {
        return Ok(0);
    };
    match val {
        Value::Number(num) => num
            .as_u64()
            .and_then(|n| u16::try_from(n).ok())
            .ok_or_else(|| format!("invalid port number '{num}'")),
        Value::String(s) => {
            let first = s.split(',').next().unwrap_or(s).trim();
            let start = first.split('-').next().unwrap_or(first).trim();
            start
                .parse::<u16>()
                .map_err(|err| format!("invalid port '{s}': {err}"))
        }
        _ => Ok(0),
    }
}

fn parse_port_range(raw: &str) -> Result<HsPortRange, String> {
    let trimmed = raw.trim();
    if let Some((start_str, end_str)) = trimmed.split_once('-') {
        let start: u16 = start_str
            .trim()
            .parse()
            .map_err(|err| format!("invalid port range start '{trimmed}': {err}"))?;
        let end: u16 = end_str
            .trim()
            .parse()
            .map_err(|err| format!("invalid port range end '{trimmed}': {err}"))?;
        HsPortRange::new(start, end).map_err(|err| err.to_string())
    } else {
        let port: u16 = trimmed
            .parse()
            .map_err(|err| format!("invalid port '{trimmed}': {err}"))?;
        Ok(HsPortRange::single(port))
    }
}

fn extract_csv_values(value: Option<&Value>) -> Vec<String> {
    match value {
        Some(Value::String(s)) => s
            .split(',')
            .map(str::trim)
            .filter(|part| !part.is_empty())
            .map(ToString::to_string)
            .collect(),
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(|item| match item {
                Value::String(s) => Some(s.trim().to_string()),
                Value::Number(n) => Some(n.to_string()),
                _ => None,
            })
            .collect(),
        Some(Value::Number(n)) => vec![n.to_string()],
        _ => Vec::new(),
    }
}

fn extract_string_array(value: Option<&Value>) -> Vec<String> {
    match value {
        Some(Value::String(s)) => vec![s.clone()],
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(Value::as_str)
            .map(ToString::to_string)
            .collect(),
        _ => Vec::new(),
    }
}

fn extract_interface_pair(value: Option<&Value>) -> Option<(String, String)> {
    let obj = value?.as_object()?;
    let host = obj.get("hostname")?.as_str()?.to_string();
    let iface = obj.get("interface")?.as_str()?.to_string();
    Some((host, iface))
}

fn extract_hop_nodes(value: Option<&AnswerValue>) -> Vec<String> {
    let Some(AnswerValue::List(items)) = value else {
        return Vec::new();
    };
    items
        .iter()
        .filter_map(AnswerValue::as_str)
        .map(|hop| hop.split('(').next().unwrap_or(hop).to_string())
        .collect()
}

fn row_str<'a>(row: &'a AnswerRow, column: &str) -> &'a str {
    row.get(column)
        .and_then(AnswerValue::as_str)
        .unwrap_or_default()
}

fn json_str<'a>(obj: &'a Map<String, Value>, key: &str) -> &'a str {
    obj.get(key).and_then(Value::as_str).unwrap_or_default()
}

fn json_node_name<'a>(obj: &'a Map<String, Value>, key: &str) -> &'a str {
    let Some(val) = obj.get(key) else {
        return "";
    };
    if let Some(s) = val.as_str() {
        return s;
    }
    val.get("name").and_then(Value::as_str).unwrap_or_default()
}

// ============================================================================
// Upstream Batfish `commands`-file parser & specifier resolver
// ============================================================================

enum BatfishCommand {
    InitSnapshot {
        is_reference: bool,
        snapshot_rel: String,
        snapshot_name: Option<String>,
    },
    SetReferenceSnapshot {
        snapshot_name: String,
    },
    GetPojoTopology {
        ref_rel: String,
    },
    TestGet {
        ref_rel: String,
        is_error: bool,
        question: String,
        params: Map<String, Value>,
    },
}

fn parse_init_snapshot_cmd(line: &str) -> Option<BatfishCommand> {
    let (is_reference, rest) = if let Some(rest) = line.strip_prefix("init-snapshot ") {
        (false, rest)
    } else {
        (true, line.strip_prefix("init-reference-snapshot ")?)
    };
    let mut parts = rest.split_whitespace();
    Some(BatfishCommand::InitSnapshot {
        is_reference,
        snapshot_rel: parts.next()?.to_string(),
        snapshot_name: parts.next().map(ToString::to_string),
    })
}

fn parse_batfish_command_line(line: &str) -> Option<BatfishCommand> {
    if let Some(cmd) = parse_init_snapshot_cmd(line) {
        return Some(cmd);
    }
    if let Some(rest) = line.strip_prefix("set-reference-snapshot ") {
        let name = rest.split_whitespace().next()?;
        return Some(BatfishCommand::SetReferenceSnapshot {
            snapshot_name: name.to_string(),
        });
    }

    let mut rest = line.strip_prefix("test ")?.trim_start();
    while rest.starts_with("-compareall") || rest.starts_with("-json") {
        let (_flag, after) = rest.split_once(char::is_whitespace)?;
        rest = after.trim_start();
    }

    let (ref_rel, after_ref) = rest.split_once(char::is_whitespace)?;
    let mut tail = after_ref.trim_start();

    if let Some(cmd) = parse_init_snapshot_cmd(tail) {
        return Some(cmd);
    }
    if tail == "get-pojo-topology" || tail.starts_with("get-pojo-topology ") {
        return Some(BatfishCommand::GetPojoTopology {
            ref_rel: ref_rel.to_string(),
        });
    }

    let is_error = if let Some(after_err) = tail.strip_prefix("-error") {
        tail = after_err.trim_start();
        true
    } else {
        false
    };

    let get_rest = tail.strip_prefix("get ")?.trim_start();
    let (question, params_raw) = match get_rest.split_once(char::is_whitespace) {
        Some((q, p)) => (q, p.trim()),
        None => (get_rest, ""),
    };

    let params = parse_command_kv_params(params_raw);
    Some(BatfishCommand::TestGet {
        ref_rel: ref_rel.to_string(),
        is_error,
        question: question.to_string(),
        params,
    })
}

fn parse_command_kv_params(raw: &str) -> Map<String, Value> {
    let mut map = Map::new();
    for (key, val_s) in crate::question_templates::parse_template_kv_args(raw) {
        let value = if val_s.eq_ignore_ascii_case("true") {
            Value::Bool(true)
        } else if val_s.eq_ignore_ascii_case("false") {
            Value::Bool(false)
        } else if let Ok(parsed) = serde_json::from_str::<Value>(&val_s) {
            parsed
        } else {
            Value::String(val_s.trim_matches('"').to_string())
        };
        map.insert(key, value);
    }
    map
}

fn resolve_start_locations(raw: &str, snapshot: &NetworkSnapshot) -> Vec<StartLocation> {
    let trimmed = raw.trim();
    if let Some(inner) = trimmed
        .strip_prefix("@enter(")
        .and_then(|s| s.strip_suffix(')'))
    {
        let inner = inner.trim();
        if let Some((node, rest)) = inner.split_once('[')
            && let Some(iface) = rest.strip_suffix(']')
        {
            return vec![StartLocation::interface(node.trim(), iface.trim())];
        }
        if let Some(dev) = snapshot.device(inner) {
            let ifaces: Vec<StartLocation> = dev
                .neutral
                .interfaces
                .values()
                .filter(|iface| {
                    iface.is_enabled()
                        && (!iface.ipv4_addresses().is_empty()
                            || !iface.ipv6_addresses().is_empty())
                        && !iface.name.to_ascii_lowercase().starts_with("loopback")
                })
                .map(|iface| StartLocation::interface(inner, &iface.name))
                .collect();
            if !ifaces.is_empty() {
                return ifaces;
            }
        }
        return vec![StartLocation::node_vrf(inner, DEFAULT_VRF)];
    }

    vec![parse_start_location(trimmed, snapshot)]
}

fn first_node_ip(node: &str, snapshot: &NetworkSnapshot, prefer_loopback: bool) -> Option<IpAddr> {
    if let Some(host) = snapshot.host(node) {
        if let Some(v4) = host.ipv4_addresses.first() {
            return Some(IpAddr::V4(v4.addr()));
        }
        if prefer_loopback && let Some(v6) = host.ipv6_addresses.first() {
            return Some(IpAddr::V6(v6.addr()));
        }
    }
    let dev = snapshot.device(node)?;
    if prefer_loopback
        && let Some(v4) = dev
            .neutral
            .interfaces
            .get("Loopback0")
            .and_then(|lo| lo.ipv4_addresses().first())
    {
        return Some(IpAddr::V4(v4.addr()));
    }
    dev.neutral
        .interfaces
        .values()
        .filter(|i| i.is_enabled())
        .find_map(|i| i.ipv4_addresses().first().map(|v4| IpAddr::V4(v4.addr())))
}

fn resolve_ip_specifier(raw: &str, snapshot: &NetworkSnapshot) -> Result<IpAddr, String> {
    let trimmed = raw.trim();
    parse_single_ip(trimmed)
        .ok()
        .or_else(|| first_node_ip(trimmed, snapshot, true))
        .ok_or_else(|| format!("invalid IP or node specifier '{raw}'"))
}

fn parse_concrete_flow_with_snapshot(
    headers: &Map<String, Value>,
    start: Option<&StartLocation>,
    snapshot: &NetworkSnapshot,
    default_proto: u8,
    default_dst_port: u16,
) -> Result<Flow, String> {
    build_concrete_flow(
        headers,
        |raw| resolve_ip_specifier(raw, snapshot),
        infer_src_ip(start, snapshot),
        default_proto,
        default_dst_port,
        true,
    )
}

fn infer_src_ip(start: Option<&StartLocation>, snapshot: &NetworkSnapshot) -> IpAddr {
    let resolved = match start {
        Some(StartLocation::NodeVrf { node, .. }) => first_node_ip(node, snapshot, false),
        Some(StartLocation::Interface { node, interface }) => snapshot
            .device(node)
            .and_then(|d| d.neutral.interfaces.get(interface))
            .and_then(|i| i.ipv4_addresses().first())
            .map(|v4| IpAddr::V4(v4.addr())),
        None => None,
    };
    resolved.unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
}

fn matches_batfish_pattern_list(patterns: &[String], candidate: &str) -> bool {
    if patterns.is_empty() {
        return true;
    }
    patterns
        .iter()
        .any(|pat| matches_batfish_pattern(pat, candidate))
}

fn matches_batfish_pattern(pattern: &str, candidate: &str) -> bool {
    pattern.split('|').any(|branch| {
        let trimmed = branch.trim();
        let no_prefix = trimmed.strip_prefix('^').unwrap_or(trimmed);
        let stripped = no_prefix.strip_suffix('$').unwrap_or(no_prefix);
        simple_regex_match(stripped.as_bytes(), candidate.as_bytes())
    })
}

fn simple_regex_match(pat: &[u8], text: &[u8]) -> bool {
    let (m, n) = (pat.len(), text.len());
    let mut dp = vec![vec![false; n + 1]; m + 1];
    dp[0][0] = true;

    let star_step = |i: usize| -> Option<(u8, usize)> {
        if i + 1 < m && pat[i + 1] == b'*' {
            Some((pat[i], 2))
        } else if pat[i] == b'*' {
            Some((b'.', 1))
        } else {
            None
        }
    };

    let mut pi = 0;
    while pi < m {
        let Some((_, step)) = star_step(pi) else {
            break;
        };
        dp[pi + step][0] = dp[pi][0];
        pi += step;
    }

    pi = 0;
    while pi < m {
        if let Some((token, step)) = star_step(pi) {
            for ti in 0..=n {
                if dp[pi][ti]
                    || (ti > 0 && dp[pi + step][ti - 1] && (token == b'.' || token == text[ti - 1]))
                {
                    dp[pi + step][ti] = true;
                }
            }
            pi += step;
        } else {
            let token = pat[pi];
            for ti in 1..=n {
                if dp[pi][ti - 1] && (token == b'.' || token == text[ti - 1]) {
                    dp[pi + 1][ti] = true;
                }
            }
            pi += 1;
        }
    }

    dp[m][n]
}

#[cfg(test)]
#[allow(
    clippy::cognitive_complexity,
    clippy::too_many_lines,
    reason = "table-driven runner tests exercise many comparator branches in one case"
)]
mod tests {
    use super::*;
    use crate::test_util::TempDir;
    use hier_config_questions_core::{AnswerColumn, AnswerColumnType};
    use serde_json::json;

    fn jmap(val: Value) -> Map<String, Value> {
        match val {
            Value::Object(map) => map,
            other => panic!("expected JSON object, got {other}"),
        }
    }

    fn jrows(val: Value) -> Vec<Map<String, Value>> {
        vec![jmap(val)]
    }

    fn str_table(name: &str, cols: &[&str]) -> AnswerTable {
        AnswerTable::new(
            name,
            cols.iter()
                .map(|c| AnswerColumn::new(*c, AnswerColumnType::String))
                .collect(),
        )
    }

    fn trace_table() -> AnswerTable {
        AnswerTable::new(
            "traceroute",
            vec![
                AnswerColumn::new("disposition", AnswerColumnType::String),
                AnswerColumn::new("hops", AnswerColumnType::List),
            ],
        )
    }

    #[test]
    fn ref_test_error_display_and_conversions() {
        let cases = [
            (
                RefTestError::from(SnapshotLoadError::FileLimitExceeded {
                    limit: 1,
                    attempted: 2,
                }),
                true,
                "snapshot load error",
            ),
            (
                RefTestError::from(QuestionError::InvalidParameter("bad".into())),
                true,
                "question execution error",
            ),
            (RefTestError::io(Path::new("a"), "io"), false, "I/O error"),
            (
                RefTestError::json(Path::new("b"), "json"),
                false,
                "JSON parse error",
            ),
            (
                RefTestError::InvalidRoot {
                    path: PathBuf::from("c"),
                    reason: "missing".into(),
                },
                false,
                "invalid testrigs root",
            ),
        ];
        for (err, has_source, substr) in cases {
            assert_eq!(err.source().is_some(), has_source);
            assert!(err.to_string().contains(substr), "{err}");
        }
    }

    #[test]
    fn question_class_and_protocol_parsers() {
        for (raw, expected) in [
            ("undefinedReferences", "undefined_references"),
            ("unusedStructures", "unused_structures"),
            ("differentialReachability", "differential_reachability"),
            ("bgpSessionCompatibility", "bgp_session_compatibility"),
            ("unknown.Class", "unsupported"),
        ] {
            assert_eq!(map_question_class(raw), expected);
        }

        assert_eq!(
            parse_filter_list(Some(&json!(["r1", ".*", "r2"]))),
            vec!["r1", "r2"]
        );
        assert!(parse_filter_list(Some(&json!(123))).is_empty());
        assert_eq!(
            parse_route_protocols(Some(&json!("connected,static,all"))).expect("protos"),
            vec![RouteProtocol::Connected, RouteProtocol::Static]
        );
        assert!(parse_route_protocols(Some(&json!("bgp"))).is_err());
    }

    macro_rules! check_cases {
        ($loaded:expr, $dp:expr, $ref_dp:expr; $( $kind:literal, $diff:expr, $params:expr, [$($row:expr),* $(,)?] => $ok:expr ; )*) => {{
            $(
                let rows: Vec<Map<String, Value>> = vec![$($row),*].into_iter().map(jmap).collect();
                let res = execute_case($kind, None, $kind, $diff, &jmap($params), &rows, None, $loaded, $dp, None, $ref_dp);
                let expected = if $ok { CaseStatus::Passed } else { CaseStatus::Failed };
                assert_eq!(res.status, expected, "{} (diff={}): {:?}", $kind, $diff, res.detail);
            )*
        }};
    }

    #[test]
    fn ip_protocol_and_disposition_parsers() {
        for (raw, expected) in [
            ("UDP", Some(17)),
            ("ICMPV6", Some(58)),
            ("47", Some(47)),
            ("bogus", None),
        ] {
            assert_eq!(parse_ip_protocol(raw), expected);
        }
        for name in "ACCEPTED DELIVERED_TO_SUBNET EXITS_NETWORK DENIED_IN DENIED_OUT NO_ROUTE NULL_ROUTED NEIGHBOR_UNREACHABLE LOOP INSUFFICIENT_INFO".split_whitespace() {
            assert!(parse_disposition(name).is_some(), "missing {name}");
        }
        assert!(parse_disposition("UNKNOWN").is_none());
    }

    #[test]
    fn flow_parsing_variants() {
        let flow = parse_concrete_flow(&jmap(json!({
            "dstIps": "2001:db8::2/128",
            "srcPorts": 12345,
            "dstPorts": "80-81"
        })))
        .expect("parse flow");
        assert_eq!(
            (flow.ip_protocol, flow.src_port, flow.dst_port),
            (6, 12345, 80)
        );

        let icmp =
            parse_concrete_flow(&jmap(json!({"dstIps": "192.0.2.1"}))).expect("default icmp");
        assert_eq!((icmp.ip_protocol, icmp.icmp_type), (1, 8));
    }

    #[test]
    fn header_constraint_and_error_parsing_variants() {
        let hc = parse_header_constraint(&jmap(json!({
            "srcIps": "2001:db8:1::1,2001:db8:2::/64",
            "dstIps": "2001:db8:3::1",
            "ipProtocols": "UDP",
            "srcPorts": [1000, "2000-2010"],
            "dstPorts": 53
        })))
        .expect("parse ipv6 hc");
        assert_eq!(
            (
                hc.ip_version,
                hc.src_prefixes.len(),
                hc.dst_prefixes.len(),
                hc.src_ports.len(),
                hc.dst_ports.len()
            ),
            (Some(IpVersion::V6), 2, 1, 2, 1)
        );
        assert_eq!(hc.ip_protocols, vec![17]);

        for bad in ["not-an-ip", "192.0.2.1/99"] {
            assert!(parse_ip_or_prefix(bad).is_err());
        }
        for bad in ["bad-port", "100-50"] {
            assert!(parse_port_range(bad).is_err());
        }
        assert!(parse_optional_port(Some(&json!(99999))).is_err());
        assert_eq!(parse_optional_port(Some(&json!(null))).expect("null"), 0);
        assert!(extract_csv_values(Some(&json!(true))).is_empty());
        assert!(extract_string_array(Some(&json!(42))).is_empty());
    }

    fn empty_ctx() -> (LoadedSnapshot, Dataplane) {
        let snap = NetworkSnapshot::new();
        let dp = Dataplane::from_snapshot(&snap);
        let loaded = LoadedSnapshot {
            snapshot: snap,
            root: PathBuf::new(),
            device_platforms: BTreeMap::new(),
            host_extra_filters: BTreeMap::new(),
            files_loaded: 0,
            bytes_loaded: 0,
        };
        (loaded, dp)
    }

    #[test]
    fn comparators_and_error_branches() {
        let (loaded, dp) = empty_ctx();

        check_cases!(&loaded, &dp, None;
            "edges", false, json!({"edgeType": "LAYER1"}), [] => true;
            "edges", false, json!({"edgeType": "LAYER2"}), [json!({})] => false;
            "edges", false, json!({"edgeType": "BGP"}), [] => false;
            "routes", false, json!({"network": "192.0.2.0/24"}), [] => true;
            "routes", false, json!({"network": "192.0.2.0/24"}), [json!({})] => false;
            "undefined_references", false, json!({}), [json!({})] => false;
            "unused_structures", false, json!({}), [] => true;
            "unused_structures", false, json!({}), [json!({})] => false;
        );

        let exp_trace =
            jrows(json!({"Traces": [{"disposition": "ACCEPTED", "hops": [{"node": "r1"}]}]}));
        assert!(compare_trace_rows(&trace_table(), &exp_trace, "hops").is_err());

        let runner = BatfishRefTestRunner::new();
        assert!(
            runner
                .run_testrigs_root(Path::new("/nonexistent/root"))
                .is_err()
        );
        assert!(
            runner
                .run_spec_bundle(Path::new("/nonexistent/bundle.json"), Path::new("."))
                .is_err()
        );
    }

    #[test]
    fn edge_route_filter_and_trace_mismatch_branches() {
        let empty_edges = str_table(
            "edges_layer3",
            &["node1", "interface1", "ip1", "node2", "interface2", "ip2"],
        );
        let exp_edge = jrows(json!({
            "Interface": {"hostname": "r1", "interface": "Gi0/0"},
            "Remote_Interface": {"hostname": "r2", "interface": "Gi0/0"},
            "IPs": ["2001:db8::1"],
            "Remote_IPs": ["2001:db8::2"]
        }));
        assert!(compare_layer3_edges(&empty_edges, &exp_edge).is_err());

        let one_route = str_table(
            "routes",
            &[
                "node",
                "vrf",
                "network",
                "protocol",
                "next_hop_type",
                "next_hop_ip",
                "next_hop_interface",
            ],
        )
        .with_rows(vec![
            AnswerRow::new()
                .with_value("node", "r1")
                .with_value("vrf", "default")
                .with_value("network", "192.0.2.0/24")
                .with_value("protocol", "static")
                .with_value("next_hop_type", "ip")
                .with_value("next_hop_ip", "198.51.100.1"),
        ]);
        let exp_route = jrows(json!({
            "Node": "r1", "VRF": "default", "Network": "203.0.113.0/24",
            "Protocol": "static", "Next_Hop_IP": "198.51.100.1", "Next_Hop_Interface": "dynamic"
        }));
        assert!(compare_routes(&one_route, &exp_route).is_err());

        let one_trace = trace_table().with_rows(vec![
            AnswerRow::new()
                .with_value("disposition", "no_route")
                .with_value(
                    "hops",
                    AnswerValue::List(vec![AnswerValue::from("r1(default)")]),
                ),
        ]);
        let exp_trace =
            jrows(json!({"Traces": [{"disposition": "ACCEPTED", "hops": [{"node": "r1"}]}]}));
        assert!(compare_trace_rows(&one_trace, &exp_trace, "hops").is_err());

        let (loaded, dp) = empty_ctx();
        check_cases!(&loaded, &dp, None;
            "test_filters", false, json!({"headers": {"dstIps": "192.0.2.1"}}), [] => true;
            "test_filters", false, json!({"headers": {"dstIps": "192.0.2.1"}}), [json!({})] => false;
            "filter_line_reachability", false, json!({}), [] => true;
            "filter_line_reachability", false, json!({}), [json!({})] => false;
        );
    }

    #[test]
    fn runner_handles_empty_and_malformed_question_directories() {
        let dir = TempDir::new("runner_qdir");
        fs::create_dir_all(dir.join("configs")).expect("configs");
        let runner = BatfishRefTestRunner::new();

        // Snapshot without questions/ succeeds with 0 cases.
        assert_eq!(
            runner
                .run_testrig(dir.path())
                .expect("no questions dir")
                .summary
                .total,
            0
        );

        // Passing a file as testrigs_root returns InvalidRoot.
        let file_path = dir.write("not_a_dir.json", "{ bad json");
        assert!(runner.run_testrigs_root(&file_path).is_err());
        assert!(runner.run_spec_bundle(&file_path, dir.path()).is_err());

        // Malformed question JSON and non-object question JSON return RefTestError::Json.
        for bad in ["[]", "{ invalid"] {
            dir.write("questions/bad.json", bad);
            assert!(matches!(
                runner.run_testrig(dir.path()),
                Err(RefTestError::Json { .. })
            ));
        }

        // Question without sibling .ref executes and passes.
        fs::remove_file(dir.join("questions/bad.json")).ok();
        dir.write(
            "questions/no_ref.json",
            json!({"class": "org.batfish.question.routes.RoutesQuestion", "nodes": ".*"})
                .to_string(),
        );
        assert_eq!(
            runner
                .run_testrig(dir.path())
                .expect("run without ref")
                .summary
                .passed,
            1
        );
    }

    #[test]
    fn traceroute_reachability_and_filter_edge_cases() {
        let (empty, dp) = empty_ctx();

        check_cases!(&empty, &dp, None;
            "traceroute", false, json!({}), [] => false;
            "traceroute", false, json!({"startLocation": "r1"}), [] => false;
            "traceroute", false, json!({"startLocation": "r1", "headers": {"dstIps": "192.0.2.1"}}), [] => true;
            "reachability", false, json!({"startLocation": "r1", "headers": {"dstIps": "192.0.2.1"}, "actions": ["NO_ROUTE"]}), [] => true;
            "reachability", false, json!({"startLocation": "r1", "headers": {"dstIps": "192.0.2.1"}, "actions": ["BOGUS"]}), [] => false;
            "routes", false, json!({"network": "not-a-prefix"}), [] => false;
        );

        let acl_root =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/batfish/acl_shadowing_ios");
        let loaded = BatfishSnapshotLoader::new()
            .load(&acl_root)
            .expect("load acl_shadowing_ios");
        let acl_dp = Dataplane::from_snapshot(&loaded.snapshot);

        check_cases!(&loaded, &acl_dp, None;
            "test_filters", false, json!({"nodes": "fw1-ios", "filters": "EXT_EDGE_IN", "headers": {"srcIps": "192.0.2.10", "dstIps": "203.0.113.10", "ipProtocols": ["TCP"], "dstPorts": "80"}}), [json!({"Node": "fw1-ios", "Filter_Name": "EXT_EDGE_IN", "Action": "PERMIT"})] => false;
            "filter_line_reachability", false, json!({"nodes": "fw1-ios", "filters": "STD_MGMT"}), [json!({"Sources": ["fw1-ios: STD_MGMT"], "Reason": "INDEPENDENTLY_UNMATCHABLE"})] => false;
        );
    }

    #[test]
    fn commands_parser_and_kv_params_coverage() {
        assert!(matches!(
            parse_batfish_command_line("init-snapshot networks/demo demo"),
            Some(BatfishCommand::InitSnapshot {
                is_reference: false,
                ..
            })
        ));
        assert!(matches!(
            parse_batfish_command_line("test -compareall a.ref init-snapshot networks/demo demo"),
            Some(BatfishCommand::InitSnapshot {
                is_reference: false,
                ..
            })
        ));
        assert!(matches!(
            parse_batfish_command_line("test a.ref -error get error"),
            Some(BatfishCommand::TestGet { is_error: true, .. })
        ));
        assert!(parse_batfish_command_line("add-batfish-option verbose").is_none());

        let kv = parse_command_kv_params(
            "headers={\"dstIps\": \"192.0.2.1\"}, nodes=\"as2.*\", differential=true, active=false",
        );
        assert_eq!(kv.get("differential"), Some(&Value::Bool(true)));
        assert_eq!(kv.get("active"), Some(&Value::Bool(false)));
        assert_eq!(kv.get("nodes"), Some(&json!("as2.*")));
    }

    #[test]
    fn specifiers_routes_and_pattern_matcher_coverage() {
        assert!(matches_batfish_pattern("as2.*", "as2border1"));
        assert!(!matches_batfish_pattern("as2.*", "as1border1"));
        assert!(matches_batfish_pattern("^host1$|host2", "host2"));
        assert!(matches_batfish_pattern("*passive", "ospf_passive"));
        assert!(matches_batfish_pattern_list(&[], "anything"));

        for (act, exp, ok) in [
            ("ebgp", "bgp", true),
            ("ibgp", "aggregate", true),
            ("ospf", "ospfE2", true),
            ("static", "connected", false),
        ] {
            assert_eq!(matches_route_protocol(act, exp), ok);
        }

        assert_eq!(
            extract_expected_route_next_hop(&jmap(json!({"Next_Hop": {"type": "discard"}}))),
            ("", "null_interface")
        );
        assert_eq!(
            extract_expected_route_next_hop(&jmap(json!({
                "Next_Hop": {"type": "interface", "interface": "Gi0/0", "ip": "198.51.100.2"}
            }))),
            ("198.51.100.2", "Gi0/0")
        );

        let snap = NetworkSnapshot::new();
        assert_eq!(
            resolve_start_locations("@enter(r1[Gi0/0])", &snap),
            vec![StartLocation::interface("r1", "Gi0/0")]
        );
        assert_eq!(
            resolve_start_locations("@enter(missing)", &snap),
            vec![StartLocation::node_vrf("missing", DEFAULT_VRF)]
        );
        assert!(resolve_ip_specifier("unknown-host", &snap).is_err());
    }

    #[test]
    fn newly_wired_batfish_questions_and_commands_work_offline() {
        for (raw, expected) in [
            ("ospfStatus", "ospf_status"),
            ("uniqueIpAssignments", "unique_ip_assignments"),
            ("ipOwners", "ip_owners"),
            ("lpmRoutes", "lpm_routes"),
            ("bgpRib", "bgp_rib"),
            ("testRoutePolicies", "test_route_policies"),
            ("searchFilters", "search_filters"),
            ("bidirectionalTraceroute", "bidirectional_traceroute"),
            ("isisEdges", "isis_edges"),
            ("evpnRib", "evpn_rib"),
            ("vxlanEdges", "vxlan_edges"),
        ] {
            assert_eq!(map_question_class(raw), expected);
        }

        assert!(matches!(
            parse_batfish_command_line(
                "test -compareall a.ref init-reference-snapshot networks/ref ref-name"
            ),
            Some(BatfishCommand::InitSnapshot {
                is_reference: true,
                ..
            })
        ));
        assert!(matches!(
            parse_batfish_command_line("set-reference-snapshot ref-name"),
            Some(BatfishCommand::SetReferenceSnapshot { .. })
        ));
        assert!(matches!(
            parse_batfish_command_line("test -json topology.ref get-pojo-topology"),
            Some(BatfishCommand::GetPojoTopology { .. })
        ));

        let base_dir = TempDir::new("runner_wired");
        let r1_cfg = "hostname r1\ninterface Loopback0\n ip address 198.51.100.1 255.255.255.255\ninterface GigabitEthernet0/0\n ip address 192.0.2.1 255.255.255.252\n no shutdown\nrouter ospf 1\n router-id 198.51.100.1\n passive-interface Loopback0\n network 192.0.2.0 0.0.0.3 area 0\n network 198.51.100.1 0.0.0.0 area 0\nrouter bgp 65001\n bgp router-id 198.51.100.1\n neighbor 192.0.2.2 remote-as 65002\nroute-map RM_ALLOW permit 10\n set local-preference 200\nip access-list extended EDGE_IN\n permit tcp any any eq 443\n deny ip any any\n";
        let r2_cfg = "hostname r2\ninterface Loopback0\n ip address 198.51.100.1 255.255.255.255\ninterface GigabitEthernet0/0\n ip address 192.0.2.2 255.255.255.252\n no shutdown\nrouter ospf 1\n router-id 198.51.100.2\n network 192.0.2.0 0.0.0.3 area 0\nrouter bgp 65002\n bgp router-id 198.51.100.2\n neighbor 192.0.2.1 remote-as 65001\n";
        base_dir.write_all(&[
            ("live/configs/r1.cfg", r1_cfg),
            ("live/configs/r2.cfg", r2_cfg),
            ("ref/configs/r1.cfg", r1_cfg),
            ("ref/configs/r2.cfg", r2_cfg),
            (
                "live/external_bgp_announcements.json",
                r#"{"Announcements":[{"type":"ebgp_sent","network":"203.0.113.0/24","nextHopIp":"192.0.2.2","srcIp":"192.0.2.2","dstNode":"r1","dstVrf":"default","originType":"igp","localPreference":100,"med":10,"asPath":[[65002]],"communities":[]}]}"#,
            ),
            (
                "topo.ref",
                r#"{"nodes":[{"name":"r1"},{"name":"r2"}],"links":[{"srcId":"interface-node-r1-GigabitEthernet0/0","dstId":"interface-node-r2-GigabitEthernet0/0"},{"srcId":"interface-node-r2-GigabitEthernet0/0","dstId":"interface-node-r1-GigabitEthernet0/0"}]}"#,
            ),
            (
                "ospf.ref",
                r#"[{"ospfStatuses":[{"interface":{"hostname":"r1","interface":"Loopback0"},"ospfStatus":"ENABLED_PASSIVE"}]}]"#,
            ),
            (
                "uniq.ref",
                r#"[{"duplicateIps":{"198.51.100.1":[{"hostname":"r1","interface":"Loopback0"},{"hostname":"r2","interface":"Loopback0"}]}}]"#,
            ),
            (
                "diff.ref",
                r#"[{"rows":[{"Node":{"name":"r1"},"VRF":"default","Network":"203.0.113.0/24","Entry_Presence":"Only in Snapshot","Snapshot_Protocol":"bgp"}]}]"#,
            ),
            (
                "commands",
                "init-snapshot live live-snap\ninit-reference-snapshot ref ref-snap\nset-reference-snapshot ref-snap\ntest -json topo.ref get-pojo-topology\ntest ospf.ref get ospfStatus interfaces=\"Loopback.*\", status=\".*passive\"\ntest uniq.ref get uniqueIpAssignments\ntest diff.ref get routes differential=true\ntest ipowners.ref get ipOwners nodes=\"r1\"\ntest lpm.ref get lpmRoutes ip=\"203.0.113.5\", nodes=\"r1\"\ntest bgprib.ref get bgpRib nodes=\"r1\"\ntest trp.ref get testRoutePolicies nodes=\"r1\", policies=\"RM_ALLOW\", direction=\"IN\"\ntest sf.ref get searchFilters nodes=\"r1\", filters=\"EDGE_IN\", action=\"PERMIT\"\ntest bidir.ref get bidirectionalTraceroute startLocation=\"r1\", headers={\"dstIps\": \"192.0.2.2\"}\ntest isis.ref get isisEdges\ntest evpn.ref get evpnRib\ntest vxlan.ref get vxlanEdges\n",
            ),
        ]);

        let report = BatfishRefTestRunner::new()
            .run_commands_file(&base_dir.join("commands"), base_dir.path())
            .expect("run commands");
        assert!(
            report.is_clean(),
            "expected all offline commands to pass, got: {:?}",
            report.cases
        );
        assert_eq!(report.summary.passed, 13);

        // Exercise expected-row matching and mismatch/error branches for newly wired questions.
        let loaded_live = BatfishSnapshotLoader::new()
            .load(&base_dir.join("live"))
            .expect("load live");
        let dp_live = Dataplane::from_snapshot(&loaded_live.snapshot);
        let loaded_ref = BatfishSnapshotLoader::new()
            .load(&base_dir.join("ref"))
            .expect("load ref");
        let dp_ref = Dataplane::from_snapshot(&loaded_ref.snapshot);

        for bad_topo in [
            json!({"nodes": [{"name": "r99"}]}),
            json!({"nodes": [{"name": "r1"}, {"name": "r2"}], "links": []}),
        ] {
            assert!(run_pojo_topology_case(Some(&bad_topo), &loaded_live, &dp_live).is_err());
        }
        assert!(
            run_ospf_status_case(
                &Map::new(),
                Some(&json!([{"ospfStatuses": [{"interface": {"hostname": "r9", "interface": "Lo0"}, "ospfStatus": "ENABLED_PASSIVE"}]}])),
                &dp_live,
            )
            .is_err()
        );
        assert!(
            run_unique_ip_assignments_case(
                Some(&json!([{"duplicateIps": {"192.0.2.99": []}}])),
                &dp_live,
            )
            .is_err()
        );

        let diff_row = json!({"Node": {"name": "r1"}, "VRF": "default", "Network": "203.0.113.0/24", "Entry_Presence": "Only in Snapshot", "Snapshot_Protocol": "bgp"});
        let trp_params = json!({"direction": "OUT", "inputRoutes": [{"network": "203.0.113.0/24", "localPreference": 100, "metric": 10, "communities": ["65001:1"]}]});
        let sf_params =
            json!({"action": "DENY", "headers": {"ipProtocols": ["TCP"], "dstPorts": "80"}});
        let bd_params = json!({"startLocation": "r1", "headers": {"dstIps": "192.0.2.2"}});

        check_cases!(&loaded_live, &dp_live, Some(&dp_ref);
            "routes", true, json!({}), [diff_row.clone()] => true;
            "routes", true, json!({}), [diff_row.clone(), diff_row] => false;
            "routes", true, json!({"network": "not-a-prefix"}), [] => false;
            "ip_owners", false, json!({}), [json!({"Node": "r1", "VRF": "default", "Interface": "Loopback0", "IP": "198.51.100.1"})] => true;
            "ip_owners", false, json!({}), [json!({"Node": "r1", "IP": "198.51.100.99"})] => false;
            "lpm_routes", false, json!({"ip": "203.0.113.5"}), [json!({"Node": "r1", "VRF": "default", "Network": "203.0.113.0/24"})] => true;
            "lpm_routes", false, json!({"ip": "203.0.113.5"}), [json!({"Node": "r1", "Network": "192.0.2.0/24"})] => false;
            "lpm_routes", false, json!({}), [] => false;
            "bgp_rib", false, json!({"network": "203.0.113.0/24"}), [json!({"Node": "r1", "VRF": "default", "Network": "203.0.113.0/24"})] => true;
            "bgp_rib", false, json!({"network": "203.0.113.0/24"}), [json!({"Node": "r2", "Network": "203.0.113.0/24"})] => false;
            "test_route_policies", false, trp_params.clone(), [json!({"Node": "r1", "Policy_Name": "RM_ALLOW", "Action": "PERMIT"})] => true;
            "test_route_policies", false, trp_params, [json!({"Node": "r1", "Policy_Name": "RM_ALLOW", "Action": "DENY"})] => false;
            "search_filters", false, sf_params.clone(), [json!({})] => true;
            "search_filters", false, sf_params, [json!({}), json!({})] => false;
            "bidirectional_traceroute", false, bd_params, [json!({})] => true;
            "bidirectional_traceroute", false, json!({}), [] => false;
            "isis_edges", false, json!({}), [json!({})] => false;
            "evpn_rib", false, json!({}), [json!({})] => false;
            "vxlan_edges", false, json!({}), [json!({})] => false;
        );

        // Generic table-diff oracle: ip_owners differential between ref and live.
        let ip_diff_res = execute_case(
            "generic_diff_ip_owners",
            None,
            "ip_owners",
            true,
            &Map::new(),
            &[],
            None,
            &loaded_live,
            &dp_live,
            Some(&loaded_ref),
            Some(&dp_ref),
        );
        assert_eq!(ip_diff_res.status, CaseStatus::Passed, "{ip_diff_res:?}");

        // Differential reachability oracle with two snapshots.
        let reach_diff_res = execute_case(
            "diff_reachability",
            None,
            "differential_reachability",
            true,
            &Map::new(),
            &[],
            None,
            &loaded_live,
            &dp_live,
            Some(&loaded_ref),
            Some(&dp_ref),
        );
        assert_eq!(
            reach_diff_res.status,
            CaseStatus::Passed,
            "{reach_diff_res:?}"
        );
    }
}
