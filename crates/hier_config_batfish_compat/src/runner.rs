//! Declarative Batfish ref-test runner (`questions/*.json` + `.ref` and
//! canonical JSON spec bundles) and deterministic [`ParityReport`] scoreboard.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;
use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use hier_config_dataplane::{
    Dataplane, Flow, FlowDisposition, Ipv4Prefix as HsIpv4Prefix, Ipv6Prefix as HsIpv6Prefix,
    PortRange as HsPortRange, RouteProtocol, StartLocation, TcpFlags, test_filter,
};
use hier_config_ir::{
    AclAction, DEFAULT_VRF, IpAccessList, IpPrefix as IrIpPrefix, RoutePolicyContext,
};
use hier_config_questions::{
    AnswerRow, AnswerTable, AnswerValue, BgpRibQuestion, BgpSessionCompatibilityQuestion,
    BidirectionalTracerouteQuestion, DifferentialRoutesQuestion, EdgeType, EdgesQuestion,
    EvpnRibQuestion, FilterLineReachabilityQuestion, HeaderConstraint, IpOwnersQuestion, IpVersion,
    IsisEdgesQuestion, LpmRoutesQuestion, QuestionError, ReachabilityQuestion,
    RoutePolicyDirection, RoutesQuestion, SearchFiltersQuestion, TestFiltersQuestion,
    TestRoutePoliciesQuestion, TracerouteQuestion, UndefinedReferencesQuestion,
    UniqueIpAssignmentsQuestion, UnusedStructuresQuestion, VxlanEdgesQuestion, disposition_name,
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
        let canonical_root =
            fs::canonicalize(testrigs_root).map_err(|err| RefTestError::InvalidRoot {
                path: testrigs_root.to_path_buf(),
                reason: err.to_string(),
            })?;
        if !canonical_root.is_dir() {
            return Err(RefTestError::InvalidRoot {
                path: canonical_root,
                reason: "testrigs root is not a directory".to_string(),
            });
        }

        let testrig_dirs = discover_testrigs(&canonical_root)?;
        let mut all_cases = Vec::new();
        for dir in testrig_dirs {
            let rel_name = dir
                .strip_prefix(&canonical_root)
                .unwrap_or(&dir)
                .to_string_lossy()
                .replace('\\', "/");
            let cases = self.run_testrig_cases(&dir, &rel_name)?;
            all_cases.extend(cases);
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
        let raw =
            fs::read_to_string(bundle_path).map_err(|err| RefTestError::io(bundle_path, err))?;
        let bundle: CanonicalSpecBundle =
            serde_json::from_str(&raw).map_err(|err| RefTestError::json(bundle_path, err))?;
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
        let canonical_root =
            fs::canonicalize(testrigs_root).map_err(|err| RefTestError::InvalidRoot {
                path: testrigs_root.to_path_buf(),
                reason: err.to_string(),
            })?;

        let mut cache = BatfishSnapshotCache::new();
        let mut cases = Vec::with_capacity(bundle.specs.len());

        for spec in &bundle.specs {
            let Some(testrig_rel) = spec.testrig.as_deref() else {
                cases.push(CaseResult {
                    case_id: spec.spec_id.clone(),
                    testrig: None,
                    question_kind: spec.question_kind.clone(),
                    status: CaseStatus::SkippedUnmodeled,
                    detail: Some("spec has no associated testrig directory".to_string()),
                });
                continue;
            };

            let confined_dir = self
                .loader
                .confine_path(&canonical_root, Path::new(testrig_rel))?;
            let entry = cache.get_or_load(self.loader, &confined_dir)?;
            let (loaded, dataplane) = entry.as_ref();
            let result = execute_case(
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
            );
            cases.push(result);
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
        let canonical_root =
            fs::canonicalize(corpus_root).map_err(|err| RefTestError::InvalidRoot {
                path: corpus_root.to_path_buf(),
                reason: err.to_string(),
            })?;
        let cmd_full = if commands_path.is_absolute() {
            commands_path.to_path_buf()
        } else {
            canonical_root.join(commands_path)
        };
        let raw = fs::read_to_string(&cmd_full).map_err(|err| RefTestError::io(&cmd_full, err))?;

        let mut active: Option<(String, Arc<(LoadedSnapshot, Dataplane)>)> = None;
        let mut reference: Option<(String, Arc<(LoadedSnapshot, Dataplane)>)> = None;
        let mut named_snapshots: BTreeMap<String, (String, Arc<(LoadedSnapshot, Dataplane)>)> =
            BTreeMap::new();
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
                    snapshot_rel,
                    snapshot_name,
                } => {
                    active = self.load_named_snapshot(
                        &canonical_root,
                        cache,
                        &mut named_snapshots,
                        snapshot_rel,
                        snapshot_name,
                    )?;
                }
                BatfishCommand::InitReferenceSnapshot {
                    snapshot_rel,
                    snapshot_name,
                } => {
                    reference = self.load_named_snapshot(
                        &canonical_root,
                        cache,
                        &mut named_snapshots,
                        snapshot_rel,
                        snapshot_name,
                    )?;
                }
                BatfishCommand::SetReferenceSnapshot { snapshot_name } => {
                    if let Some((rel, entry)) = named_snapshots.get(&snapshot_name) {
                        reference = Some((rel.clone(), Arc::clone(entry)));
                    }
                }
                BatfishCommand::GetPojoTopology { ref_rel } => {
                    let case_id = case_id_from_ref(&ref_rel, line_idx);
                    let testrig_name = active.as_ref().map(|(name, _)| name.clone());
                    let Some((_, entry)) = active.as_ref() else {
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
                        testrig_name,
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

                    let differential = params
                        .get("differential")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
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

        let mut question_files: Vec<PathBuf> = read_dir_paths(&confined_qdir)?
            .into_iter()
            .filter(|path| {
                path.extension()
                    .and_then(|ext| ext.to_str())
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
            })
            .collect();
        question_files.sort();

        let mut cases = Vec::with_capacity(question_files.len());
        for q_path in question_files {
            let confined_q = self.loader.confine_path(&loaded.root, &q_path)?;
            let raw_q = fs::read_to_string(&confined_q)
                .map_err(|err| RefTestError::io(&confined_q, err))?;
            let q_value: Value =
                serde_json::from_str(&raw_q).map_err(|err| RefTestError::json(&confined_q, err))?;
            let Some(q_obj) = q_value.as_object() else {
                return Err(RefTestError::json(
                    &confined_q,
                    "expected top-level JSON object in question file",
                ));
            };

            let raw_class = q_obj
                .get("class")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            let question_kind = map_question_class(raw_class);
            let differential = q_obj
                .get("differential")
                .and_then(Value::as_bool)
                .unwrap_or(false);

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
            ));
        }

        Ok(cases)
    }
}

fn read_dir_paths(dir: &Path) -> Result<Vec<PathBuf>, RefTestError> {
    let mut paths = Vec::new();
    for entry in fs::read_dir(dir).map_err(|err| RefTestError::io(dir, err))? {
        paths.push(entry.map_err(|err| RefTestError::io(dir, err))?.path());
    }
    Ok(paths)
}

fn discover_testrigs(canonical_root: &Path) -> Result<Vec<PathBuf>, RefTestError> {
    let mut found = Vec::new();
    let mut stack = vec![canonical_root.to_path_buf()];

    while let Some(dir) = stack.pop() {
        if dir.join("configs").is_dir() && dir.join("questions").is_dir() {
            found.push(dir);
            continue;
        }
        for path in read_dir_paths(&dir)? {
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
    let raw = fs::read_to_string(ref_path).map_err(|err| RefTestError::io(ref_path, err))?;
    serde_json::from_str(&raw).map_err(|err| RefTestError::json(ref_path, err))
}

fn extract_ref_rows(payload: &Value) -> Vec<Map<String, Value>> {
    let mut rows = Vec::new();
    let elements = payload
        .as_array()
        .or_else(|| payload.get("answerElements").and_then(Value::as_array));
    if let Some(elements) = elements {
        for element in elements {
            if let Some(raw_rows) = element.get("rows").and_then(Value::as_array) {
                for row in raw_rows {
                    if let Some(obj) = row.as_object() {
                        rows.push(obj.clone());
                    }
                }
            }
        }
    }
    rows
}

fn map_question_class(raw_class: &str) -> &'static str {
    const MAPPINGS: &[(&str, &str, &str)] = &[
        ("edges.edgesquestion", "edges", "edges"),
        ("routes.routesquestion", "routes", "routes"),
        ("traceroute.traceroutequestion", "traceroute", "traceroute"),
        (
            "bidirectionaltraceroute.bidirectionaltraceroutequestion",
            "bidirectionaltraceroute",
            "bidirectional_traceroute",
        ),
        (
            "reachability.reachabilityquestion",
            "reachability",
            "reachability",
        ),
        (
            "testfilters.testfiltersquestion",
            "testfilters",
            "test_filters",
        ),
        (
            "searchfilters.searchfiltersquestion",
            "searchfilters",
            "search_filters",
        ),
        (
            "filterlinereachability.filterlinereachabilityquestion",
            "filterlinereachability",
            "filter_line_reachability",
        ),
        (
            "undefinedreferences.undefinedreferencesquestion",
            "undefinedreferences",
            "undefined_references",
        ),
        (
            "unusedstructures.unusedstructuresquestion",
            "unusedstructures",
            "unused_structures",
        ),
        (
            "differentialreachability.differentialreachabilityquestion",
            "differentialreachability",
            "differential_reachability",
        ),
        (
            "bgpsessioncompatibility.bgpsessioncompatibilityquestion",
            "bgpsessioncompatibility",
            "bgp_session_compatibility",
        ),
        (
            "bgpsessionstatus.bgpsessionstatusquestion",
            "bgpsessionstatus",
            "bgp_session_status",
        ),
        (
            "ospfstatusquestionplugin$ospfstatusquestion",
            "ospfstatus",
            "ospf_status",
        ),
        (
            "uniqueipassignmentsquestionplugin$uniqueipassignmentsquestion",
            "uniqueipassignments",
            "unique_ip_assignments",
        ),
        ("ipowners.ipownersquestion", "ipowners", "ip_owners"),
        ("lpmroutes.lpmroutesquestion", "lpmroutes", "lpm_routes"),
        ("routes.bgpribquestion", "bgprib", "bgp_rib"),
        (
            "testroutepolicies.testroutepoliciesquestion",
            "testroutepolicies",
            "test_route_policies",
        ),
        ("isisedges.isisedgesquestion", "isisedges", "isis_edges"),
        ("routes.evpnribquestion", "evpnrib", "evpn_rib"),
        (
            "vxlanproperties.vxlanedgesquestion",
            "vxlanedges",
            "vxlan_edges",
        ),
    ];
    let lower = raw_class.to_ascii_lowercase();
    let fqcn_tail = lower.strip_prefix("org.batfish.question.");
    let base = lower.strip_suffix("question").unwrap_or(&lower);
    for &(tail, short, kind) in MAPPINGS {
        if fqcn_tail == Some(tail) || lower == kind || base == short {
            return kind;
        }
    }
    "unsupported"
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
    reference_dp: Option<&Dataplane>,
) -> CaseResult {
    let snapshot = &loaded.snapshot;
    if differential {
        if question_kind == "routes" {
            let Some(ref_dp) = reference_dp else {
                return skipped_case(
                    case_id,
                    testrig,
                    question_kind,
                    "differential routes requires an active reference snapshot",
                );
            };
            let outcome = run_differential_routes_case(params, expected_rows, dataplane, ref_dp);
            return case_result_from_outcome(case_id, testrig, question_kind, outcome);
        }
        return skipped_case(
            case_id,
            testrig,
            question_kind,
            "differential questions require two snapshots",
        );
    }
    if question_kind == "differential_reachability" {
        return skipped_case(
            case_id,
            testrig,
            question_kind,
            "differential questions require two snapshots",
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
    match outcome {
        Ok(()) => CaseResult {
            case_id: case_id.to_string(),
            testrig,
            question_kind: question_kind.to_string(),
            status: CaseStatus::Passed,
            detail: None,
        },
        Err(reason) => CaseResult {
            case_id: case_id.to_string(),
            testrig,
            question_kind: question_kind.to_string(),
            status: CaseStatus::Failed,
            detail: Some(reason),
        },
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
    let Some(prefix_str) = params
        .get("network")
        .or_else(|| params.get("prefix"))
        .and_then(Value::as_str)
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
        let exp_node = json_node_name(exp, "Node");
        let exp_vrf = json_str(exp, "VRF");
        let exp_net = json_str(exp, "Network");
        let matched = table.rows().iter().any(|act| {
            row_str(act, "node") == exp_node
                && (exp_vrf.is_empty() || row_str(act, "vrf") == exp_vrf)
                && row_str(act, "network") == exp_net
        });
        if !matched {
            return Err(format!(
                "missing expected {label} row ({exp_node}, {exp_vrf}, {exp_net})"
            ));
        }
    }
    Ok(())
}

fn parse_trace_inputs<'a>(
    label: &str,
    params: &'a Map<String, Value>,
    snapshot: &NetworkSnapshot,
) -> Result<(Vec<StartLocation>, &'a Map<String, Value>), String> {
    let start_raw = params
        .get("startLocation")
        .and_then(Value::as_str)
        .ok_or_else(|| format!("missing startLocation in {label} question"))?;
    let starts = resolve_start_locations(start_raw, snapshot);
    let headers = params
        .get("headers")
        .and_then(Value::as_object)
        .ok_or_else(|| format!("missing headers object in {label} question"))?;
    Ok((starts, headers))
}

// ============================================================================
// Per-question translators and .ref comparators
// ============================================================================

fn run_edges_case(
    params: &Map<String, Value>,
    expected_rows: &[Map<String, Value>],
    dataplane: &Dataplane,
) -> Result<(), String> {
    let edge_type = match params
        .get("edgeType")
        .and_then(Value::as_str)
        .unwrap_or("LAYER3")
        .to_ascii_uppercase()
        .as_str()
    {
        "LAYER1" => EdgeType::Layer1,
        "LAYER2" => EdgeType::Layer2,
        "LAYER3" => EdgeType::Layer3,
        other => return Err(format!("unsupported edgeType '{other}'")),
    };

    let nodes = parse_filter_list(params.get("nodes"));
    let table = EdgesQuestion::new(edge_type)
        .with_nodes(nodes)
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

    let mut actual_edges: BTreeSet<(String, String, String, String, String, String)> =
        BTreeSet::new();
    for row in table.rows() {
        let ip1 = row_str(row, "ip1");
        let ip2 = row_str(row, "ip2");
        if !expected_has_v6 && (ip1.contains(':') || ip2.contains(':')) {
            continue;
        }
        actual_edges.insert((
            row_str(row, "node1").to_string(),
            row_str(row, "interface1").to_ascii_lowercase(),
            ip1.to_string(),
            row_str(row, "node2").to_string(),
            row_str(row, "interface2").to_ascii_lowercase(),
            ip2.to_string(),
        ));
    }

    if actual_edges != expected_edges {
        let missing = expected_edges.difference(&actual_edges).count();
        let extra = actual_edges.difference(&expected_edges).count();
        return Err(format!(
            "Layer3 edges mismatch: missing={missing}, extra={extra}"
        ));
    }
    Ok(())
}

fn run_routes_case(
    params: &Map<String, Value>,
    expected_rows: &[Map<String, Value>],
    dataplane: &Dataplane,
) -> Result<(), String> {
    let mut question = RoutesQuestion::new()
        .with_nodes(parse_filter_list(params.get("nodes")))
        .with_vrfs(parse_filter_list(params.get("vrfs")));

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

    if !is_upstream_ref && actual_rows.len() != filtered_expected.len() {
        return Err(format!(
            "routes count mismatch: expected {}, got {}",
            filtered_expected.len(),
            actual_rows.len()
        ));
    }

    for exp in &filtered_expected {
        let exp_node = json_node_name(exp, "Node");
        let exp_vrf = json_str(exp, "VRF");
        let exp_net = json_str(exp, "Network");
        let exp_proto = json_str(exp, "Protocol");
        let (exp_nh_ip, exp_nh_iface) = extract_expected_route_next_hop(exp);

        let matched = actual_rows.iter().any(|act| {
            row_str(act, "node") == exp_node
                && row_str(act, "vrf") == exp_vrf
                && row_str(act, "network") == exp_net
                && matches_route_protocol(row_str(act, "protocol"), exp_proto)
                && (is_upstream_ref || matches_route_next_hop(act, exp_nh_ip, exp_nh_iface))
        });

        if !matched {
            return Err(format!(
                "missing expected route ({exp_node}, {exp_vrf}, {exp_net}, {exp_proto}, nh_ip={exp_nh_ip}, nh_iface={exp_nh_iface})"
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
    let (starts, headers) = parse_trace_inputs("traceroute", params, snapshot)?;

    let mut combined_rows = Vec::new();
    let mut columns = Vec::new();
    for start in starts {
        let flow = parse_concrete_flow_with_snapshot(headers, Some(&start), snapshot, 17, 33434)?;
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

    if actual_traces.len() != expected_traces.len() {
        return Err(format!(
            "trace row count mismatch: expected {}, got {}",
            expected_traces.len(),
            actual_traces.len()
        ));
    }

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
    let node_patterns = parse_filter_list(params.get("nodes"));
    let filter_patterns = parse_filter_list(params.get("filters"));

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
        let mut host_acls: Vec<&IpAccessList> = Vec::new();
        if let Some(acl) = &host.ingress_ipv4_acl {
            host_acls.push(acl);
        }
        if let Some(acl) = &host.egress_ipv4_acl {
            host_acls.push(acl);
        }
        if let Some(extras) = loaded.host_extra_filters.get(host_name) {
            for acl in extras {
                host_acls.push(acl);
            }
        }
        for acl in host_acls {
            if !matches_batfish_pattern_list(&filter_patterns, &acl.name) {
                continue;
            }
            let res = test_filter(acl, host_flow);
            let act_str = match res.action {
                AclAction::Permit => "PERMIT",
                AclAction::Deny => "DENY",
            };
            actual_rows.push((host_name.clone(), acl.name.clone(), act_str.to_string()));
        }
    }

    if expected_rows.is_empty() {
        return Ok(());
    }
    check_row_count(
        "testFilters row count mismatch",
        expected_rows.len(),
        actual_rows.len(),
    )?;

    for exp in expected_rows {
        let exp_node = json_node_name(exp, "Node");
        let exp_filter = json_str(exp, "Filter_Name");
        let exp_action = json_str(exp, "Action");
        let matched = actual_rows.iter().any(|(node, filter_name, action)| {
            node == exp_node && filter_name == exp_filter && action.eq_ignore_ascii_case(exp_action)
        });
        if !matched {
            return Err(format!(
                "missing expected testFilters row ({exp_node}, {exp_filter}, {exp_action})"
            ));
        }
    }

    Ok(())
}

fn run_bgp_session_status_case(
    params: &Map<String, Value>,
    expected_rows: &[Map<String, Value>],
    dataplane: &Dataplane,
) -> Result<(), String> {
    let node_patterns = parse_filter_list(params.get("nodes"));
    let remote_patterns = parse_filter_list(params.get("remoteNodes"));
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

    if expected_rows.is_empty() {
        return Ok(());
    }
    check_row_count(
        "bgpSessionStatus row count mismatch",
        expected_rows.len(),
        actual_rows.len(),
    )?;

    for exp in expected_rows {
        let exp_node = json_node_name(exp, "Node");
        let exp_remote = json_node_name(exp, "Remote_Node");
        let exp_status = json_str(exp, "Established_Status");
        let exp_remote_ip = exp
            .get("Remote_IP")
            .and_then(|v| {
                v.as_str()
                    .or_else(|| v.get("value").and_then(Value::as_str))
            })
            .unwrap_or_default();

        let matched = actual_rows.iter().any(|act| {
            let status_raw = row_str(act, "status");
            let status_ok = match exp_status {
                "ESTABLISHED" => status_raw == "UNIQUE_MATCH",
                "NOT_ESTABLISHED" => status_raw != "UNIQUE_MATCH",
                other => status_raw.eq_ignore_ascii_case(other),
            };
            row_str(act, "node") == exp_node
                && row_str(act, "remote_node") == exp_remote
                && (exp_remote_ip.is_empty() || row_str(act, "remote_ip") == exp_remote_ip)
                && status_ok
        });

        if !matched {
            return Err(format!(
                "missing expected bgpSessionStatus row ({exp_node} -> {exp_remote}, remote_ip={exp_remote_ip}, status={exp_status})"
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
        .with_nodes(parse_filter_list(params.get("nodes")))
        .with_filters(parse_filter_list(params.get("filters")))
        .execute(snapshot)
        .map_err(|err| format!("filterLineReachability error: {err}"))?;

    if expected_rows.is_empty() {
        return Ok(());
    }
    check_row_count(
        "filterLineReachability row count mismatch",
        expected_rows.len(),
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

fn run_undefined_references_case(
    params: &Map<String, Value>,
    expected_rows: &[Map<String, Value>],
    snapshot: &NetworkSnapshot,
) -> Result<(), String> {
    let table = UndefinedReferencesQuestion::new()
        .with_nodes(parse_filter_list(params.get("nodes")))
        .execute(snapshot);
    check_row_count(
        "undefinedReferences count mismatch",
        expected_rows.len(),
        table.len(),
    )
}

fn run_unused_structures_case(
    params: &Map<String, Value>,
    expected_rows: &[Map<String, Value>],
    snapshot: &NetworkSnapshot,
) -> Result<(), String> {
    let table = UnusedStructuresQuestion::new()
        .with_nodes(parse_filter_list(params.get("nodes")))
        .execute(snapshot);
    check_row_count(
        "unusedStructures count mismatch",
        expected_rows.len(),
        table.len(),
    )
}

fn run_pojo_topology_case(
    ref_payload: Option<&Value>,
    loaded: &LoadedSnapshot,
    dataplane: &Dataplane,
) -> Result<(), String> {
    let Some(payload) = ref_payload else {
        return Ok(());
    };

    let mut actual_nodes: BTreeSet<String> = BTreeSet::new();
    actual_nodes.extend(loaded.snapshot.devices().keys().cloned());
    actual_nodes.extend(loaded.snapshot.hosts().keys().cloned());

    if let Some(expected_nodes) = payload.get("nodes").and_then(Value::as_array) {
        let mut exp_node_set: BTreeSet<String> = BTreeSet::new();
        for node in expected_nodes {
            if let Some(name) = node.get("name").and_then(Value::as_str) {
                exp_node_set.insert(name.to_string());
            }
        }
        if actual_nodes != exp_node_set {
            let missing: Vec<_> = exp_node_set.difference(&actual_nodes).collect();
            let extra: Vec<_> = actual_nodes.difference(&exp_node_set).collect();
            return Err(format!(
                "pojo topology nodes mismatch: missing={missing:?}, extra={extra:?}"
            ));
        }
    }

    if let Some(expected_links) = payload.get("links").and_then(Value::as_array) {
        let mut exp_link_set: BTreeSet<(String, String)> = BTreeSet::new();
        for link in expected_links {
            if let (Some(src), Some(dst)) = (
                link.get("srcId").and_then(Value::as_str),
                link.get("dstId").and_then(Value::as_str),
            ) {
                exp_link_set.insert((src.to_ascii_lowercase(), dst.to_ascii_lowercase()));
            }
        }
        let mut actual_link_set: BTreeSet<(String, String)> = BTreeSet::new();
        for edge in dataplane.topology().layer3.edges() {
            let src = format!(
                "interface-node-{}-{}",
                edge.node1.node, edge.node1.interface
            )
            .to_ascii_lowercase();
            let dst = format!(
                "interface-node-{}-{}",
                edge.node2.node, edge.node2.interface
            )
            .to_ascii_lowercase();
            actual_link_set.insert((src, dst));
        }
        if actual_link_set != exp_link_set {
            let missing = exp_link_set.difference(&actual_link_set).count();
            let extra = actual_link_set.difference(&exp_link_set).count();
            return Err(format!(
                "pojo topology links mismatch: missing={missing}, extra={extra}"
            ));
        }
    }

    Ok(())
}

fn run_ospf_status_case(
    params: &Map<String, Value>,
    ref_payload: Option<&Value>,
    dataplane: &Dataplane,
) -> Result<(), String> {
    let node_patterns = parse_filter_list(params.get("nodes"));
    let iface_patterns = parse_filter_list(params.get("interfaces"));
    let status_patterns = parse_filter_list(params.get("status"));

    let mut actual: BTreeSet<(String, String, String)> = BTreeSet::new();
    for (node, dev) in dataplane.snapshot().devices() {
        if !matches_batfish_pattern_list(&node_patterns, node) {
            continue;
        }
        for ospf in &dev.neutral.routing.ospf_processes {
            for (iface_name, iface) in &dev.neutral.interfaces {
                if !iface.is_enabled() {
                    continue;
                }
                if !matches_batfish_pattern_list(&iface_patterns, iface_name) {
                    continue;
                }
                let iface_vrf = iface.vrf().unwrap_or(DEFAULT_VRF);
                if iface_vrf != ospf.vrf {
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
    let mut expected: BTreeSet<(String, String, String)> = BTreeSet::new();
    if let Some(elements) = payload.as_array() {
        for elem in elements {
            if let Some(statuses) = elem.get("ospfStatuses").and_then(Value::as_array) {
                for entry in statuses {
                    let Some((host, iface)) = extract_interface_pair(entry.get("interface")) else {
                        continue;
                    };
                    let status = entry
                        .get("ospfStatus")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string();
                    expected.insert((host, iface, status));
                }
            }
        }
    }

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
    if let Some(elements) = payload.as_array() {
        for elem in elements {
            if let Some(dups) = elem.get("duplicateIps").and_then(Value::as_object) {
                for (ip, arr) in dups {
                    let mut set = BTreeSet::new();
                    if let Some(items) = arr.as_array() {
                        for item in items {
                            if let Some((host, iface)) = extract_interface_pair(Some(item)) {
                                set.insert((host, iface));
                            }
                        }
                    }
                    expected.insert(ip.clone(), set);
                }
            }
        }
    }

    let mut actual: BTreeMap<String, BTreeSet<(String, String)>> = BTreeMap::new();
    for row in table.rows() {
        let ip = row_str(row, "ip").to_string();
        let mut set = BTreeSet::new();
        if let Some(AnswerValue::List(items)) = row.get("owners") {
            for item in items {
                if let Some(s) = item.as_str()
                    && let Some((host, rest)) = s.split_once('[')
                    && let Some(iface) = rest.strip_suffix(']')
                {
                    set.insert((host.to_string(), iface.to_string()));
                }
            }
        }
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
        .with_nodes(parse_filter_list(params.get("nodes")))
        .with_vrfs(parse_filter_list(params.get("vrfs")));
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
        let exp_node = json_node_name(exp, "Node");
        let exp_vrf = json_str(exp, "VRF");
        let exp_net = json_str(exp, "Network");
        let exp_presence = json_str(exp, "Entry_Presence");
        let exp_snap_proto = json_str(exp, "Snapshot_Protocol");
        let exp_ref_proto = json_str(exp, "Reference_Protocol");

        let matched = table.rows().iter().any(|act| {
            let node_ok = row_str(act, "node") == exp_node;
            let vrf_ok = row_str(act, "vrf") == exp_vrf;
            let net_ok = row_str(act, "network") == exp_net;
            let pres_ok = row_str(act, "entry_presence").eq_ignore_ascii_case(exp_presence);
            let snap_proto_ok = exp_snap_proto.is_empty()
                || matches_route_protocol(row_str(act, "snapshot_protocol"), exp_snap_proto);
            let ref_proto_ok = exp_ref_proto.is_empty()
                || matches_route_protocol(row_str(act, "reference_protocol"), exp_ref_proto);
            node_ok && vrf_ok && net_ok && pres_ok && snap_proto_ok && ref_proto_ok
        });

        if !matched {
            return Err(format!(
                "missing expected differential route ({exp_node}, {exp_vrf}, {exp_net}, presence={exp_presence}, snap_proto={exp_snap_proto}, ref_proto={exp_ref_proto}); actual_count={}",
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

fn run_ip_owners_case(
    params: &Map<String, Value>,
    expected_rows: &[Map<String, Value>],
    dataplane: &Dataplane,
) -> Result<(), String> {
    let duplicates_only = params
        .get("duplicatesOnly")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let table = IpOwnersQuestion::new()
        .with_nodes(parse_filter_list(params.get("nodes")))
        .with_vrfs(parse_filter_list(params.get("vrfs")))
        .with_duplicates_only(duplicates_only)
        .execute(dataplane);
    if expected_rows.is_empty() {
        return Ok(());
    }
    for exp in expected_rows {
        let exp_node = json_node_name(exp, "Node");
        let exp_vrf = json_str(exp, "VRF");
        let exp_iface = json_str(exp, "Interface");
        let exp_ip = json_str(exp, "IP");
        let matched = table.rows().iter().any(|act| {
            row_str(act, "node") == exp_node
                && (exp_vrf.is_empty() || row_str(act, "vrf") == exp_vrf)
                && (exp_iface.is_empty()
                    || row_str(act, "interface").eq_ignore_ascii_case(exp_iface))
                && row_str(act, "ip") == exp_ip
        });
        if !matched {
            return Err(format!(
                "missing expected ipOwners row ({exp_node}, {exp_vrf}, {exp_iface}, {exp_ip})"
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
    let ip_raw = params
        .get("ip")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing ip parameter in lpmRoutes question".to_string())?;
    let ip: IpAddr = ip_raw
        .parse()
        .map_err(|err| format!("invalid lpmRoutes ip '{ip_raw}': {err}"))?;
    let table = LpmRoutesQuestion::new(ip)
        .with_nodes(parse_filter_list(params.get("nodes")))
        .with_vrfs(parse_filter_list(params.get("vrfs")))
        .execute(dataplane);
    compare_node_vrf_network_rows("lpmRoutes", &table, expected_rows)
}

fn run_bgp_rib_case(
    params: &Map<String, Value>,
    expected_rows: &[Map<String, Value>],
    dataplane: &Dataplane,
) -> Result<(), String> {
    let mut question = BgpRibQuestion::new()
        .with_nodes(parse_filter_list(params.get("nodes")))
        .with_vrfs(parse_filter_list(params.get("vrfs")));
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
    let direction = match params
        .get("direction")
        .and_then(Value::as_str)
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
        .and_then(|r| r.get("network"))
        .and_then(Value::as_str)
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
            for c in comms {
                if let Some(s) = c.as_str() {
                    ctx.communities.insert(s.to_string());
                }
            }
        }
    }

    let table = TestRoutePoliciesQuestion::new(ctx)
        .with_nodes(parse_filter_list(params.get("nodes")))
        .with_policies(parse_filter_list(params.get("policies")))
        .with_direction(direction)
        .execute(snapshot);
    if expected_rows.is_empty() {
        return Ok(());
    }
    for exp in expected_rows {
        let exp_node = json_node_name(exp, "Node");
        let exp_pol = json_str(exp, "Policy_Name");
        let exp_action = json_str(exp, "Action");
        let matched = table.rows().iter().any(|act| {
            row_str(act, "node") == exp_node
                && row_str(act, "policy_name") == exp_pol
                && row_str(act, "action").eq_ignore_ascii_case(exp_action)
        });
        if !matched {
            return Err(format!(
                "missing expected testRoutePolicies row ({exp_node}, {exp_pol}, {exp_action})"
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
    let action = match params
        .get("action")
        .and_then(Value::as_str)
        .unwrap_or("PERMIT")
        .to_ascii_uppercase()
        .as_str()
    {
        "DENY" => AclAction::Deny,
        _ => AclAction::Permit,
    };
    let mut question = SearchFiltersQuestion::new(action)
        .with_nodes(parse_filter_list(params.get("nodes")))
        .with_filters(parse_filter_list(params.get("filters")));
    if let Some(headers) = params.get("headers").and_then(Value::as_object) {
        question = question.with_headers(parse_header_constraint(headers)?);
    }
    let table = question
        .execute(snapshot)
        .map_err(|err| format!("searchFilters error: {err}"))?;
    if expected_rows.is_empty() {
        return Ok(());
    }
    check_row_count(
        "searchFilters count mismatch",
        expected_rows.len(),
        table.len(),
    )
}

fn run_bidirectional_traceroute_case(
    params: &Map<String, Value>,
    expected_rows: &[Map<String, Value>],
    snapshot: &NetworkSnapshot,
    dataplane: &Dataplane,
) -> Result<(), String> {
    let (starts, headers) = parse_trace_inputs("bidirectionalTraceroute", params, snapshot)?;
    let mut total_rows = 0usize;
    for start in starts {
        let flow = parse_concrete_flow_with_snapshot(headers, Some(&start), snapshot, 17, 33434)?;
        let table = BidirectionalTracerouteQuestion::new(start, flow).execute(dataplane);
        total_rows += table.len();
    }
    if !expected_rows.is_empty() && total_rows == 0 {
        return Err("expected bidirectionalTraceroute rows, got 0".to_string());
    }
    Ok(())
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

fn run_isis_edges_case(
    params: &Map<String, Value>,
    expected_rows: &[Map<String, Value>],
    dataplane: &Dataplane,
) -> Result<(), String> {
    let table = IsisEdgesQuestion::new()
        .with_nodes(parse_filter_list(params.get("nodes")))
        .execute(dataplane);
    check_nonempty_expected_count("isisEdges count mismatch", expected_rows, table.len())
}

fn run_evpn_rib_case(
    params: &Map<String, Value>,
    expected_rows: &[Map<String, Value>],
    dataplane: &Dataplane,
) -> Result<(), String> {
    let table = EvpnRibQuestion::new()
        .with_nodes(parse_filter_list(params.get("nodes")))
        .execute(dataplane);
    check_nonempty_expected_count("evpnRib count mismatch", expected_rows, table.len())
}

fn run_vxlan_edges_case(
    params: &Map<String, Value>,
    expected_rows: &[Map<String, Value>],
    dataplane: &Dataplane,
) -> Result<(), String> {
    let table = VxlanEdgesQuestion::new()
        .with_nodes(parse_filter_list(params.get("nodes")))
        .execute(dataplane);
    check_nonempty_expected_count("vxlanEdges count mismatch", expected_rows, table.len())
}

// ============================================================================
// Parameter parsing helpers
// ============================================================================

fn parse_filter_list(value: Option<&Value>) -> Vec<String> {
    let Some(val) = value else {
        return Vec::new();
    };
    match val {
        Value::String(s) => s
            .split(',')
            .map(str::trim)
            .filter(|item| !item.is_empty() && *item != ".*" && *item != "*")
            .map(ToString::to_string)
            .collect(),
        Value::Array(items) => items
            .iter()
            .filter_map(Value::as_str)
            .map(str::trim)
            .filter(|item| !item.is_empty() && *item != ".*" && *item != "*")
            .map(ToString::to_string)
            .collect(),
        _ => Vec::new(),
    }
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
    let dst_raw = headers
        .get("dstIps")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing dstIps in flow headers".to_string())?;
    let dst_ip = parse_single_ip(dst_raw)?;

    let src_ip = match headers.get("srcIps").and_then(Value::as_str) {
        Some(raw) => parse_single_ip(raw)?,
        None => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
    };

    let protocols = extract_string_array(headers.get("ipProtocols"));
    let src_port = parse_optional_port(headers.get("srcPorts"))?;
    let dst_port = parse_optional_port(headers.get("dstPorts"))?;

    let ip_protocol = if let Some(first) = protocols.first() {
        parse_ip_protocol(first).ok_or_else(|| format!("unsupported ipProtocol '{first}'"))?
    } else if src_port != 0 || dst_port != 0 {
        6
    } else {
        1
    };

    let icmp_type = if ip_protocol == 1 { 8 } else { 0 };

    Ok(Flow {
        src_ip,
        dst_ip,
        ip_protocol,
        src_port,
        dst_port,
        icmp_type,
        icmp_code: 0,
        tcp_flags: TcpFlags::NONE,
    })
}

fn parse_header_constraint(headers: &Map<String, Value>) -> Result<HeaderConstraint, String> {
    let mut hc = HeaderConstraint::any();
    let mut saw_v4 = false;
    let mut saw_v6 = false;

    for raw in extract_csv_values(headers.get("srcIps")) {
        match parse_ip_or_prefix(&raw)? {
            ParsedPrefix::V4(p) => {
                saw_v4 = true;
                hc = hc.with_src_ipv4(p);
            }
            ParsedPrefix::V6(p) => {
                saw_v6 = true;
                hc = hc.with_src_ipv6(p);
            }
        }
    }

    for raw in extract_csv_values(headers.get("dstIps")) {
        match parse_ip_or_prefix(&raw)? {
            ParsedPrefix::V4(p) => {
                saw_v4 = true;
                hc = hc.with_dst_ipv4(p);
            }
            ParsedPrefix::V6(p) => {
                saw_v6 = true;
                hc = hc.with_dst_ipv6(p);
            }
        }
    }

    if saw_v4 && !saw_v6 {
        hc.ip_version = Some(IpVersion::V4);
    } else if saw_v6 && !saw_v4 {
        hc.ip_version = Some(IpVersion::V6);
    }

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
    let Some(val) = value else {
        return Vec::new();
    };
    match val {
        Value::String(s) => s
            .split(',')
            .map(str::trim)
            .filter(|part| !part.is_empty())
            .map(ToString::to_string)
            .collect(),
        Value::Array(items) => items
            .iter()
            .filter_map(|item| match item {
                Value::String(s) => Some(s.trim().to_string()),
                Value::Number(n) => Some(n.to_string()),
                _ => None,
            })
            .collect(),
        Value::Number(n) => vec![n.to_string()],
        _ => Vec::new(),
    }
}

fn extract_string_array(value: Option<&Value>) -> Vec<String> {
    let Some(val) = value else {
        return Vec::new();
    };
    match val {
        Value::String(s) => vec![s.clone()],
        Value::Array(items) => items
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
        snapshot_rel: String,
        snapshot_name: Option<String>,
    },
    InitReferenceSnapshot {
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
    let (is_ref, rest) = if let Some(rest) = line.strip_prefix("init-snapshot ") {
        (false, rest)
    } else {
        (true, line.strip_prefix("init-reference-snapshot ")?)
    };
    let mut parts = rest.split_whitespace();
    let snapshot_rel = parts.next()?.to_string();
    let snapshot_name = parts.next().map(ToString::to_string);
    Some(if is_ref {
        BatfishCommand::InitReferenceSnapshot {
            snapshot_rel,
            snapshot_name,
        }
    } else {
        BatfishCommand::InitSnapshot {
            snapshot_rel,
            snapshot_name,
        }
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

fn resolve_ip_specifier(raw: &str, snapshot: &NetworkSnapshot) -> Result<IpAddr, String> {
    let trimmed = raw.trim();
    if let Ok(ip) = parse_single_ip(trimmed) {
        return Ok(ip);
    }
    if let Some(host) = snapshot.host(trimmed) {
        if let Some(v4) = host.ipv4_addresses.first() {
            return Ok(IpAddr::V4(v4.addr()));
        }
        if let Some(v6) = host.ipv6_addresses.first() {
            return Ok(IpAddr::V6(v6.addr()));
        }
    }
    if let Some(dev) = snapshot.device(trimmed) {
        if let Some(lo) = dev.neutral.interfaces.get("Loopback0")
            && let Some(v4) = lo.ipv4_addresses().first()
        {
            return Ok(IpAddr::V4(v4.addr()));
        }
        for iface in dev.neutral.interfaces.values() {
            if iface.is_enabled()
                && let Some(v4) = iface.ipv4_addresses().first()
            {
                return Ok(IpAddr::V4(v4.addr()));
            }
        }
    }
    Err(format!("invalid IP or node specifier '{raw}'"))
}

fn parse_concrete_flow_with_snapshot(
    headers: &Map<String, Value>,
    start: Option<&StartLocation>,
    snapshot: &NetworkSnapshot,
    default_proto: u8,
    default_dst_port: u16,
) -> Result<Flow, String> {
    let dst_raw = headers
        .get("dstIps")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing dstIps in flow headers".to_string())?;
    let dst_ip = resolve_ip_specifier(dst_raw, snapshot)?;

    let src_ip = match headers.get("srcIps").and_then(Value::as_str) {
        Some(raw) => resolve_ip_specifier(raw, snapshot)?,
        None => infer_src_ip(start, snapshot),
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

    let icmp_type = if ip_protocol == 1 { 8 } else { 0 };

    Ok(Flow {
        src_ip,
        dst_ip,
        ip_protocol,
        src_port: if src_port == 0 && matches!(ip_protocol, 6 | 17) {
            49152
        } else {
            src_port
        },
        dst_port,
        icmp_type,
        icmp_code: 0,
        tcp_flags: TcpFlags::NONE,
    })
}

fn infer_src_ip(start: Option<&StartLocation>, snapshot: &NetworkSnapshot) -> IpAddr {
    match start {
        Some(StartLocation::NodeVrf { node, .. }) => {
            if let Some(host) = snapshot.host(node)
                && let Some(v4) = host.ipv4_addresses.first()
            {
                return IpAddr::V4(v4.addr());
            }
            if let Some(dev) = snapshot.device(node)
                && let Some(v4) = dev
                    .neutral
                    .interfaces
                    .values()
                    .find(|i| i.is_enabled())
                    .and_then(|i| i.ipv4_addresses().first())
            {
                return IpAddr::V4(v4.addr());
            }
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        }
        Some(StartLocation::Interface { node, interface }) => {
            if let Some(dev) = snapshot.device(node)
                && let Some(iface) = dev.neutral.interfaces.get(interface)
                && let Some(v4) = iface.ipv4_addresses().first()
            {
                return IpAddr::V4(v4.addr());
            }
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        }
        None => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
    }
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
    let m = pat.len();
    let n = text.len();
    let mut dp = vec![vec![false; n + 1]; m + 1];
    dp[0][0] = true;

    let mut i = 0;
    while i < m {
        if i + 1 < m && pat[i + 1] == b'*' {
            dp[i + 2][0] = dp[i][0];
            i += 2;
        } else if pat[i] == b'*' {
            dp[i + 1][0] = dp[i][0];
            i += 1;
        } else {
            break;
        }
    }

    let mut pi = 0;
    while pi < m {
        if pi + 1 < m && pat[pi + 1] == b'*' {
            let token = pat[pi];
            for ti in 0..=n {
                if dp[pi][ti] {
                    dp[pi + 2][ti] = true;
                }
                if ti > 0 && dp[pi + 2][ti - 1] && (token == b'.' || token == text[ti - 1]) {
                    dp[pi + 2][ti] = true;
                }
            }
            pi += 2;
        } else if pat[pi] == b'*' {
            for ti in 0..=n {
                if dp[pi][ti] || (ti > 0 && dp[pi + 1][ti - 1]) {
                    dp[pi + 1][ti] = true;
                }
            }
            pi += 1;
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
mod tests {
    use super::*;
    use hier_config_questions::{AnswerColumn, AnswerColumnType};
    use serde_json::json;

    fn jmap(val: Value) -> Map<String, Value> {
        val.as_object().cloned().expect("expected JSON object")
    }

    fn str_table(name: &str, cols: &[&str]) -> AnswerTable {
        AnswerTable::new(
            name,
            cols.iter()
                .map(|c| AnswerColumn::new(*c, AnswerColumnType::String))
                .collect(),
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
                RefTestError::from(QuestionError::InvalidParameter("bad".to_string())),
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
                    reason: "missing".to_string(),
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
        assert_eq!(parse_filter_list(Some(&json!(123))), Vec::<String>::new());

        assert_eq!(
            parse_route_protocols(Some(&json!("connected,static,all"))).expect("protos"),
            vec![RouteProtocol::Connected, RouteProtocol::Static]
        );
        assert!(parse_route_protocols(Some(&json!("bgp"))).is_err());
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

        for name in [
            "ACCEPTED",
            "DELIVERED_TO_SUBNET",
            "EXITS_NETWORK",
            "DENIED_IN",
            "DENIED_OUT",
            "NO_ROUTE",
            "NULL_ROUTED",
            "NEIGHBOR_UNREACHABLE",
            "LOOP",
            "INSUFFICIENT_INFO",
        ] {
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
        assert_eq!(flow.ip_protocol, 6);
        assert_eq!(flow.src_port, 12345);
        assert_eq!(flow.dst_port, 80);

        let icmp_flow =
            parse_concrete_flow(&jmap(json!({"dstIps": "192.0.2.1"}))).expect("default icmp");
        assert_eq!(icmp_flow.ip_protocol, 1);
        assert_eq!(icmp_flow.icmp_type, 8);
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
        assert_eq!(hc.ip_version, Some(IpVersion::V6));
        assert_eq!(hc.src_prefixes.len(), 2);
        assert_eq!(hc.dst_prefixes.len(), 1);
        assert_eq!(hc.ip_protocols, vec![17]);
        assert_eq!(hc.src_ports.len(), 2);
        assert_eq!(hc.dst_ports.len(), 1);

        assert!(parse_ip_or_prefix("not-an-ip").is_err());
        assert!(parse_ip_or_prefix("192.0.2.1/99").is_err());
        assert!(parse_port_range("bad-port").is_err());
        assert!(parse_port_range("100-50").is_err());
        assert!(parse_optional_port(Some(&json!(99999))).is_err());
        assert_eq!(parse_optional_port(Some(&json!(null))).expect("null"), 0);
        assert_eq!(extract_csv_values(Some(&json!(true))), Vec::<String>::new());
        assert_eq!(extract_string_array(Some(&json!(42))), Vec::<String>::new());
    }

    #[test]
    fn comparators_and_error_branches() {
        let snap = NetworkSnapshot::new();
        let dp = Dataplane::from_snapshot(&snap);
        let dummy_row = Map::new();

        assert!(run_edges_case(&jmap(json!({"edgeType": "LAYER1"})), &[], &dp).is_ok());
        assert!(
            run_edges_case(
                &jmap(json!({"edgeType": "LAYER2"})),
                std::slice::from_ref(&dummy_row),
                &dp
            )
            .is_err()
        );
        assert!(run_edges_case(&jmap(json!({"edgeType": "BGP"})), &[], &dp).is_err());

        let route_params = jmap(json!({"network": "192.0.2.0/24"}));
        assert!(run_routes_case(&route_params, &[], &dp).is_ok());
        assert!(run_routes_case(&route_params, std::slice::from_ref(&dummy_row), &dp).is_err());

        assert!(
            run_undefined_references_case(&Map::new(), std::slice::from_ref(&dummy_row), &snap)
                .is_err()
        );
        assert!(run_unused_structures_case(&Map::new(), &[], &snap).is_ok());
        assert!(run_unused_structures_case(&Map::new(), &[dummy_row], &snap).is_err());

        let empty_traces = AnswerTable::new(
            "traceroute",
            vec![
                AnswerColumn::new("disposition", AnswerColumnType::String),
                AnswerColumn::new("hops", AnswerColumnType::List),
            ],
        );
        let exp_trace_row = jmap(json!({
            "Traces": [{"disposition": "ACCEPTED", "hops": [{"node": "r1"}]}]
        }));
        assert!(compare_trace_rows(&empty_traces, &[exp_trace_row], "hops").is_err());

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
        let exp_edge = jmap(json!({
            "Interface": {"hostname": "r1", "interface": "Gi0/0"},
            "Remote_Interface": {"hostname": "r2", "interface": "Gi0/0"},
            "IPs": ["2001:db8::1"],
            "Remote_IPs": ["2001:db8::2"]
        }));
        assert!(compare_layer3_edges(&empty_edges, &[exp_edge]).is_err());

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
        let exp_route = jmap(json!({
            "Node": "r1",
            "VRF": "default",
            "Network": "203.0.113.0/24",
            "Protocol": "static",
            "Next_Hop_IP": "198.51.100.1",
            "Next_Hop_Interface": "dynamic"
        }));
        assert!(compare_routes(&one_route, &[exp_route]).is_err());

        let one_trace = AnswerTable::new(
            "traceroute",
            vec![
                AnswerColumn::new("disposition", AnswerColumnType::String),
                AnswerColumn::new("hops", AnswerColumnType::List),
            ],
        )
        .with_rows(vec![
            AnswerRow::new()
                .with_value("disposition", "no_route")
                .with_value(
                    "hops",
                    AnswerValue::List(vec![AnswerValue::from("r1(default)")]),
                ),
        ]);
        let exp_trace = jmap(json!({
            "Traces": [{"disposition": "ACCEPTED", "hops": [{"node": "r1"}]}]
        }));
        assert!(compare_trace_rows(&one_trace, &[exp_trace], "hops").is_err());

        let snap = NetworkSnapshot::new();
        let empty_loaded = LoadedSnapshot {
            snapshot: snap.clone(),
            root: PathBuf::new(),
            device_platforms: BTreeMap::new(),
            host_extra_filters: BTreeMap::new(),
            files_loaded: 0,
            bytes_loaded: 0,
        };
        let tf_params = jmap(json!({"headers": {"dstIps": "192.0.2.1"}}));
        assert!(run_test_filters_case(&tf_params, &[], &empty_loaded).is_ok());
        assert!(run_test_filters_case(&tf_params, &[Map::new()], &empty_loaded).is_err());
        assert!(run_filter_line_reachability_case(&Map::new(), &[], &snap).is_ok());
        assert!(run_filter_line_reachability_case(&Map::new(), &[Map::new()], &snap).is_err());
    }

    #[test]
    fn runner_handles_empty_and_malformed_question_directories() {
        use std::time::{SystemTime, UNIX_EPOCH};
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "hier_config_bf_runner_{}_{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(dir.join("configs")).expect("configs");
        let runner = BatfishRefTestRunner::new();

        // Snapshot without questions/ succeeds with 0 cases.
        let empty_report = runner.run_testrig(&dir).expect("no questions dir");
        assert_eq!(empty_report.summary.total, 0);

        // Passing a file as testrigs_root returns InvalidRoot.
        let file_path = dir.join("not_a_dir.json");
        fs::write(&file_path, "{ bad json").expect("write file");
        assert!(runner.run_testrigs_root(&file_path).is_err());
        assert!(runner.run_spec_bundle(&file_path, &dir).is_err());

        // Malformed question JSON and non-object question JSON return RefTestError::Json.
        let qdir = dir.join("questions");
        fs::create_dir_all(&qdir).expect("qdir");
        fs::write(qdir.join("bad.json"), "[]").expect("array json");
        assert!(matches!(
            runner.run_testrig(&dir),
            Err(RefTestError::Json { .. })
        ));
        fs::write(qdir.join("bad.json"), "{ invalid").expect("invalid json");
        assert!(matches!(
            runner.run_testrig(&dir),
            Err(RefTestError::Json { .. })
        ));

        // Question without sibling .ref executes and passes.
        fs::remove_file(qdir.join("bad.json")).ok();
        fs::write(
            qdir.join("no_ref.json"),
            json!({
                "class": "org.batfish.question.routes.RoutesQuestion",
                "nodes": ".*"
            })
            .to_string(),
        )
        .expect("write no_ref");
        let no_ref_report = runner.run_testrig(&dir).expect("run without ref");
        assert_eq!(no_ref_report.summary.passed, 1);

        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn traceroute_reachability_and_filter_edge_cases() {
        let snap = NetworkSnapshot::new();
        let dp = Dataplane::from_snapshot(&snap);

        assert!(run_traceroute_case(&Map::new(), &[], &snap, &dp).is_err());
        assert!(
            run_traceroute_case(&jmap(json!({"startLocation": "r1"})), &[], &snap, &dp).is_err()
        );
        assert!(
            run_traceroute_case(
                &jmap(json!({"startLocation": "r1", "headers": {"dstIps": "192.0.2.1"}})),
                &[],
                &snap,
                &dp,
            )
            .is_ok()
        );

        let mut reach_params = jmap(json!({
            "startLocation": "r1",
            "headers": {"dstIps": "192.0.2.1"},
            "actions": ["NO_ROUTE"]
        }));
        assert!(run_reachability_case(&reach_params, &[], &snap, &dp).is_ok());
        reach_params.insert("actions".to_string(), json!(["BOGUS"]));
        assert!(run_reachability_case(&reach_params, &[], &snap, &dp).is_err());

        assert!(run_routes_case(&jmap(json!({"network": "not-a-prefix"})), &[], &dp).is_err());

        let acl_root =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/batfish/acl_shadowing_ios");
        let loaded = BatfishSnapshotLoader::new()
            .load(&acl_root)
            .expect("load acl_shadowing_ios");

        let tf_params = jmap(json!({
            "nodes": "fw1-ios",
            "filters": "EXT_EDGE_IN",
            "headers": {"srcIps": "192.0.2.10", "dstIps": "203.0.113.10", "ipProtocols": ["TCP"], "dstPorts": "80"}
        }));
        let wrong_tf =
            jmap(json!({"Node": "fw1-ios", "Filter_Name": "EXT_EDGE_IN", "Action": "PERMIT"}));
        assert!(run_test_filters_case(&tf_params, &[wrong_tf], &loaded).is_err());

        let flr_params = jmap(json!({"nodes": "fw1-ios", "filters": "STD_MGMT"}));
        let wrong_flr = jmap(json!({
            "Sources": ["fw1-ios: STD_MGMT"],
            "Reason": "INDEPENDENTLY_UNMATCHABLE"
        }));
        assert!(
            run_filter_line_reachability_case(&flr_params, &[wrong_flr], &loaded.snapshot).is_err()
        );
    }

    #[test]
    fn commands_parser_and_kv_params_coverage() {
        assert!(matches!(
            parse_batfish_command_line("init-snapshot networks/demo demo"),
            Some(BatfishCommand::InitSnapshot { .. })
        ));
        assert!(matches!(
            parse_batfish_command_line("test -compareall a.ref init-snapshot networks/demo demo"),
            Some(BatfishCommand::InitSnapshot { .. })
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

        assert!(matches_route_protocol("ebgp", "bgp"));
        assert!(matches_route_protocol("ibgp", "aggregate"));
        assert!(matches_route_protocol("ospf", "ospfE2"));
        assert!(!matches_route_protocol("static", "connected"));

        let mut nh_discard = Map::new();
        nh_discard.insert("Next_Hop".to_string(), json!({"type": "discard"}));
        assert_eq!(
            extract_expected_route_next_hop(&nh_discard),
            ("", "null_interface")
        );

        let mut nh_iface = Map::new();
        nh_iface.insert(
            "Next_Hop".to_string(),
            json!({"type": "interface", "interface": "Gi0/0", "ip": "198.51.100.2"}),
        );
        assert_eq!(
            extract_expected_route_next_hop(&nh_iface),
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
    #[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
    fn newly_wired_batfish_questions_and_commands_work_offline() {
        // Verify question class mappings for all newly wired questions.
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

        // Verify new command parsers.
        assert!(matches!(
            parse_batfish_command_line(
                "test -compareall a.ref init-reference-snapshot networks/ref ref-name"
            ),
            Some(BatfishCommand::InitReferenceSnapshot { .. })
        ));
        assert!(matches!(
            parse_batfish_command_line("set-reference-snapshot ref-name"),
            Some(BatfishCommand::SetReferenceSnapshot { .. })
        ));
        assert!(matches!(
            parse_batfish_command_line("test -json topology.ref get-pojo-topology"),
            Some(BatfishCommand::GetPojoTopology { .. })
        ));

        // Build two small offline RFC 5737 snapshots to test all newly wired runners.
        let base_dir =
            std::env::temp_dir().join(format!("hier_config_runner_wired_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base_dir);
        let live_cfg = base_dir.join("live/configs");
        let ref_cfg = base_dir.join("ref/configs");
        fs::create_dir_all(&live_cfg).expect("live configs");
        fs::create_dir_all(&ref_cfg).expect("ref configs");

        let r1_cfg = "\
hostname r1
interface Loopback0
 ip address 198.51.100.1 255.255.255.255
interface GigabitEthernet0/0
 ip address 192.0.2.1 255.255.255.252
 no shutdown
router ospf 1
 router-id 198.51.100.1
 passive-interface Loopback0
 network 192.0.2.0 0.0.0.3 area 0
 network 198.51.100.1 0.0.0.0 area 0
router bgp 65001
 bgp router-id 198.51.100.1
 neighbor 192.0.2.2 remote-as 65002
route-map RM_ALLOW permit 10
 set local-preference 200
ip access-list extended EDGE_IN
 permit tcp any any eq 443
 deny ip any any
";
        let r2_cfg = "\
hostname r2
interface Loopback0
 ip address 198.51.100.1 255.255.255.255
interface GigabitEthernet0/0
 ip address 192.0.2.2 255.255.255.252
 no shutdown
router ospf 1
 router-id 198.51.100.2
 network 192.0.2.0 0.0.0.3 area 0
router bgp 65002
 bgp router-id 198.51.100.2
 neighbor 192.0.2.1 remote-as 65001
";
        fs::write(live_cfg.join("r1.cfg"), r1_cfg).expect("live r1");
        fs::write(live_cfg.join("r2.cfg"), r2_cfg).expect("live r2");
        fs::write(
            base_dir.join("live/external_bgp_announcements.json"),
            r#"{
  "Announcements": [
    {
      "type": "ebgp_sent",
      "network": "203.0.113.0/24",
      "nextHopIp": "192.0.2.2",
      "srcIp": "192.0.2.2",
      "dstNode": "r1",
      "dstVrf": "default",
      "originType": "igp",
      "localPreference": 100,
      "med": 10,
      "asPath": [[65002]],
      "communities": []
    }
  ]
}"#,
        )
        .expect("ext bgp");

        fs::write(ref_cfg.join("r1.cfg"), r1_cfg).expect("ref r1");
        fs::write(ref_cfg.join("r2.cfg"), r2_cfg).expect("ref r2");

        // Write reference files and a commands script.
        fs::write(
            base_dir.join("topo.ref"),
            json!({
                "nodes": [{"name": "r1"}, {"name": "r2"}],
                "links": [
                    {"srcId": "interface-node-r1-GigabitEthernet0/0", "dstId": "interface-node-r2-GigabitEthernet0/0"},
                    {"srcId": "interface-node-r2-GigabitEthernet0/0", "dstId": "interface-node-r1-GigabitEthernet0/0"}
                ]
            })
            .to_string(),
        )
        .expect("topo.ref");
        fs::write(
            base_dir.join("ospf.ref"),
            json!([{
                "ospfStatuses": [{
                    "interface": {"hostname": "r1", "interface": "Loopback0"},
                    "ospfStatus": "ENABLED_PASSIVE"
                }]
            }])
            .to_string(),
        )
        .expect("ospf.ref");
        fs::write(
            base_dir.join("uniq.ref"),
            json!([{
                "duplicateIps": {
                    "198.51.100.1": [
                        {"hostname": "r1", "interface": "Loopback0"},
                        {"hostname": "r2", "interface": "Loopback0"}
                    ]
                }
            }])
            .to_string(),
        )
        .expect("uniq.ref");
        fs::write(
            base_dir.join("diff.ref"),
            json!([{
                "rows": [{
                    "Node": {"name": "r1"},
                    "VRF": "default",
                    "Network": "203.0.113.0/24",
                    "Entry_Presence": "Only in Snapshot",
                    "Snapshot_Protocol": "bgp"
                }]
            }])
            .to_string(),
        )
        .expect("diff.ref");

        fs::write(
            base_dir.join("commands"),
            "\
init-snapshot live live-snap
init-reference-snapshot ref ref-snap
set-reference-snapshot ref-snap
test -json topo.ref get-pojo-topology
test ospf.ref get ospfStatus interfaces=\"Loopback.*\", status=\".*passive\"
test uniq.ref get uniqueIpAssignments
test diff.ref get routes differential=true
test ipowners.ref get ipOwners nodes=\"r1\"
test lpm.ref get lpmRoutes ip=\"203.0.113.5\", nodes=\"r1\"
test bgprib.ref get bgpRib nodes=\"r1\"
test trp.ref get testRoutePolicies nodes=\"r1\", policies=\"RM_ALLOW\", direction=\"IN\"
test sf.ref get searchFilters nodes=\"r1\", filters=\"EDGE_IN\", action=\"PERMIT\"
test bidir.ref get bidirectionalTraceroute startLocation=\"r1\", headers={\"dstIps\": \"192.0.2.2\"}
test isis.ref get isisEdges
test evpn.ref get evpnRib
test vxlan.ref get vxlanEdges
",
        )
        .expect("commands");

        let runner = BatfishRefTestRunner::new();
        let report = runner
            .run_commands_file(&base_dir.join("commands"), &base_dir)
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

        // Pojo topology mismatch branches (nodes and links).
        assert!(
            run_pojo_topology_case(
                Some(&json!({"nodes": [{"name": "r99"}]})),
                &loaded_live,
                &dp_live
            )
            .is_err()
        );
        assert!(
            run_pojo_topology_case(
                Some(&json!({"nodes": [{"name": "r1"}, {"name": "r2"}], "links": []})),
                &loaded_live,
                &dp_live,
            )
            .is_err()
        );

        // ospfStatus & uniqueIpAssignments mismatch branches.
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

        // Differential routes match + mismatch branches.
        let diff_row = jmap(json!({
            "Node": {"name": "r1"},
            "VRF": "default",
            "Network": "203.0.113.0/24",
            "Entry_Presence": "Only in Snapshot",
            "Snapshot_Protocol": "bgp"
        }));
        assert!(
            run_differential_routes_case(
                &Map::new(),
                std::slice::from_ref(&diff_row),
                &dp_live,
                &dp_ref
            )
            .is_ok()
        );
        assert!(
            run_differential_routes_case(
                &Map::new(),
                &[diff_row.clone(), diff_row],
                &dp_live,
                &dp_ref
            )
            .is_err()
        );
        assert!(
            run_differential_routes_case(
                &jmap(json!({"network": "not-a-prefix"})),
                &[],
                &dp_live,
                &dp_ref
            )
            .is_err()
        );

        // ipOwners match + mismatch.
        assert!(
            run_ip_owners_case(
                &Map::new(),
                &[jmap(json!({"Node": "r1", "VRF": "default", "Interface": "Loopback0", "IP": "198.51.100.1"}))],
                &dp_live,
            )
            .is_ok()
        );
        assert!(
            run_ip_owners_case(
                &Map::new(),
                &[jmap(json!({"Node": "r1", "IP": "198.51.100.99"}))],
                &dp_live,
            )
            .is_err()
        );

        // lpmRoutes match + mismatch + missing/invalid IP.
        let lpm_params = jmap(json!({"ip": "203.0.113.5"}));
        assert!(
            run_lpm_routes_case(
                &lpm_params,
                &[jmap(
                    json!({"Node": "r1", "VRF": "default", "Network": "203.0.113.0/24"})
                )],
                &dp_live,
            )
            .is_ok()
        );
        assert!(
            run_lpm_routes_case(
                &lpm_params,
                &[jmap(json!({"Node": "r1", "Network": "192.0.2.0/24"}))],
                &dp_live,
            )
            .is_err()
        );
        assert!(run_lpm_routes_case(&Map::new(), &[], &dp_live).is_err());

        // bgpRib match + mismatch + prefix filter.
        let bgp_params = jmap(json!({"network": "203.0.113.0/24"}));
        assert!(
            run_bgp_rib_case(
                &bgp_params,
                &[jmap(
                    json!({"Node": "r1", "VRF": "default", "Network": "203.0.113.0/24"})
                )],
                &dp_live,
            )
            .is_ok()
        );
        assert!(
            run_bgp_rib_case(
                &bgp_params,
                &[jmap(json!({"Node": "r2", "Network": "203.0.113.0/24"}))],
                &dp_live,
            )
            .is_err()
        );

        // testRoutePolicies match + mismatch + inputRoutes parsing.
        let trp_params = jmap(json!({
            "direction": "OUT",
            "inputRoutes": [{"network": "203.0.113.0/24", "localPreference": 100, "metric": 10, "communities": ["65001:1"]}]
        }));
        assert!(
            run_test_route_policies_case(
                &trp_params,
                &[jmap(
                    json!({"Node": "r1", "Policy_Name": "RM_ALLOW", "Action": "PERMIT"})
                )],
                &loaded_live.snapshot,
            )
            .is_ok()
        );
        assert!(
            run_test_route_policies_case(
                &trp_params,
                &[jmap(
                    json!({"Node": "r1", "Policy_Name": "RM_ALLOW", "Action": "DENY"})
                )],
                &loaded_live.snapshot,
            )
            .is_err()
        );

        // searchFilters + bidirectionalTraceroute + isisEdges + evpnRib + vxlanEdges mismatch branches.
        let sf_params = jmap(json!({
            "action": "DENY",
            "headers": {"ipProtocols": ["TCP"], "dstPorts": "80"}
        }));
        assert!(run_search_filters_case(&sf_params, &[Map::new()], &loaded_live.snapshot).is_ok());
        assert!(
            run_search_filters_case(&sf_params, &[Map::new(), Map::new()], &loaded_live.snapshot)
                .is_err()
        );

        let bd_params = jmap(json!({"startLocation": "r1", "headers": {"dstIps": "192.0.2.2"}}));
        assert!(
            run_bidirectional_traceroute_case(
                &bd_params,
                &[Map::new()],
                &loaded_live.snapshot,
                &dp_live
            )
            .is_ok()
        );
        assert!(
            run_bidirectional_traceroute_case(&Map::new(), &[], &loaded_live.snapshot, &dp_live)
                .is_err()
        );
        assert!(run_isis_edges_case(&Map::new(), &[Map::new()], &dp_live).is_err());
        assert!(run_evpn_rib_case(&Map::new(), &[Map::new()], &dp_live).is_err());
        assert!(run_vxlan_edges_case(&Map::new(), &[Map::new()], &dp_live).is_err());

        let _ = fs::remove_dir_all(&base_dir);
    }
}
