//! Bounded-RAM streaming fleet scanner & background job manager for large
//! inventories (e.g. 4,600+ devices) so Fleet Health and Assertions never
//! refuse to run due to inventory size.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Instant;

use hier_config_auditors::{ControlPlaneSecurityQuestion, ResiliencyScannerQuestion};
use hier_config_dataplane::Dataplane;
use hier_config_questions::audit::batch_planner::{SharedTableCache, SnapshotQueryIndex};
use hier_config_questions::{AuditFinding, ManagementPostureQuestion, NetworkAuditSuite};
use hier_config_questions_core::{
    UndefinedReferencesQuestion, UnknownsLedgerQuestion, UnusedStructuresQuestion,
};
use hier_config_runtime::assertions::{
    AssertionBlameLocation, AssertionFailureDiagnosis, AssertionItem, AssertionRuleDto,
    AssertionsResponse, canonicalize_category_and_tags,
};
use hier_config_runtime::datasets::LoadedDataset;
use hier_config_runtime::error::ServerError;
use hier_config_topology::NetworkSnapshot;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
#[cfg(feature = "openapi")]
use utoipa::ToSchema;

use crate::registry::SnapshotRegistry;
use crate::service::{FleetHealthResponse, build_lazy_fleet_health};

/// Streaming batch size (number of devices hydrated simultaneously per chunk).
pub const STREAMING_BATCH_SIZE: usize = 64;
/// Maximum number of individual finding rows retained per category in a full-fleet scan.
pub const MAX_STREAMED_FINDING_ROWS: usize = 5_000;
/// Maximum completed/active scan jobs kept in memory.
const MAX_RETAINED_SCAN_JOBS: usize = 16;

/// Supported background full-fleet scan kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
#[serde(rename_all = "kebab-case")]
pub enum FleetScanKind {
    /// Full-fleet streaming Fleet Health scan (resiliency, control-plane security, unknowns).
    FleetHealth,
    /// Full-fleet streaming Assertions scan (undefined refs, unused structures, unknowns, posture).
    Assertions,
}

impl FleetScanKind {
    /// Parses a URL path segment into a [`FleetScanKind`].
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::BadRequest`] if the kind is unrecognized.
    pub fn parse(raw: &str) -> Result<Self, ServerError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "fleet-health" | "fleet_health" | "health" => Ok(Self::FleetHealth),
            "assertions" | "fleet-assertions" | "fleet_assertions" => Ok(Self::Assertions),
            other => Err(ServerError::BadRequest(format!(
                "unsupported scan kind '{other}'; expected 'fleet-health' or 'assertions'"
            ))),
        }
    }

    /// Canonical slug string for API/UI display.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FleetHealth => "fleet-health",
            Self::Assertions => "assertions",
        }
    }
}

/// Live status & result snapshot for a background full-fleet scan job.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct ScanJobSnapshot {
    /// Unique job identifier.
    pub job_id: String,
    /// Target snapshot ID.
    pub snapshot_id: String,
    /// Scan kind (`"fleet-health"` or `"assertions"`).
    pub kind: String,
    /// Lifecycle status (`"running"`, `"completed"`, `"cancelled"`, `"failed"`).
    pub status: String,
    /// Number of devices processed so far.
    pub processed: usize,
    /// Total devices in the fleet.
    pub total: usize,
    /// Completion percentage (`0..=100`).
    pub pct: u8,
    /// Number of findings / failing checks accumulated so far.
    pub findings_so_far: usize,
    /// Elapsed wall-clock milliseconds since scan start.
    pub elapsed_ms: u64,
    /// Optional error message when `status == "failed"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Final [`FleetHealthResponse`] once a `fleet-health` scan completes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fleet_health: Option<FleetHealthResponse>,
    /// Final [`AssertionsResponse`] once an `assertions` scan completes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assertions: Option<AssertionsResponse>,
}

struct ScanJobState {
    created_seq: u64,
    job_id: String,
    snapshot_id: String,
    kind: FleetScanKind,
    started_at: Instant,
    total: usize,
    processed: AtomicUsize,
    findings_so_far: AtomicUsize,
    cancel: AtomicBool,
    result: RwLock<ScanJobOutcome>,
}

struct ScanJobOutcome {
    status: &'static str,
    finished_ms: Option<u64>,
    error: Option<String>,
    fleet_health: Option<FleetHealthResponse>,
    assertions: Option<AssertionsResponse>,
}

impl ScanJobState {
    fn snapshot(&self) -> ScanJobSnapshot {
        let processed = self.processed.load(Ordering::Relaxed).min(self.total);
        let findings = self.findings_so_far.load(Ordering::Relaxed);
        let pct = processed
            .saturating_mul(100)
            .checked_div(self.total)
            .map_or(100, |p| u8::try_from(p).unwrap_or(100));
        let (status, elapsed_ms, error, fleet_health, assertions) = self.result.read().map_or_else(
            |_| ("running".to_string(), 0, None, None, None),
            |r| {
                let ms = r.finished_ms.unwrap_or_else(|| {
                    u64::try_from(self.started_at.elapsed().as_millis()).unwrap_or(u64::MAX)
                });
                (
                    r.status.to_string(),
                    ms,
                    r.error.clone(),
                    r.fleet_health.clone(),
                    r.assertions.clone(),
                )
            },
        );
        ScanJobSnapshot {
            job_id: self.job_id.clone(),
            snapshot_id: self.snapshot_id.clone(),
            kind: self.kind.as_str().to_string(),
            status,
            processed,
            total: self.total,
            pct,
            findings_so_far: findings,
            elapsed_ms,
            error,
            fleet_health,
            assertions,
        }
    }
}

/// Manages bounded-RAM background fleet scans across loaded snapshots.
#[derive(Debug)]
pub struct StreamingScanManager {
    next_id: AtomicU64,
    jobs: RwLock<BTreeMap<String, Arc<ScanJobState>>>,
}

impl std::fmt::Debug for ScanJobState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScanJobState")
            .field("job_id", &self.job_id)
            .field("snapshot_id", &self.snapshot_id)
            .field("kind", &self.kind)
            .field("total", &self.total)
            .finish_non_exhaustive()
    }
}

impl Default for StreamingScanManager {
    fn default() -> Self {
        Self::new()
    }
}

impl StreamingScanManager {
    /// Creates an empty [`StreamingScanManager`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            next_id: AtomicU64::new(1),
            jobs: RwLock::new(BTreeMap::new()),
        }
    }

    /// Starts (or returns an already-running) streaming full-fleet scan job.
    pub fn start_scan(
        &self,
        registry: Arc<SnapshotRegistry>,
        dataset: Arc<LoadedDataset>,
        snapshot_id: String,
        kind: FleetScanKind,
        revision: u64,
    ) -> ScanJobSnapshot {
        // Reuse any already-running job for the same (snapshot_id, kind).
        if let Ok(guard) = self.jobs.read() {
            for job in guard.values() {
                if job.snapshot_id == snapshot_id && job.kind == kind {
                    let snap = job.snapshot();
                    if snap.status == "running" {
                        return snap;
                    }
                }
            }
        }

        let seq = self.next_id.fetch_add(1, Ordering::Relaxed);
        let job_id = format!("scan-{}-{seq}", kind.as_str());
        let device_names = dataset.device_names();
        let total = device_names.len();

        let state = Arc::new(ScanJobState {
            created_seq: seq,
            job_id: job_id.clone(),
            snapshot_id: snapshot_id.clone(),
            kind,
            started_at: Instant::now(),
            total,
            processed: AtomicUsize::new(0),
            findings_so_far: AtomicUsize::new(0),
            cancel: AtomicBool::new(false),
            result: RwLock::new(ScanJobOutcome {
                status: "running",
                finished_ms: None,
                error: None,
                fleet_health: None,
                assertions: None,
            }),
        });

        if let Ok(mut guard) = self.jobs.write() {
            evict_oldest_scan_jobs(&mut guard, MAX_RETAINED_SCAN_JOBS.saturating_sub(1));
            guard.insert(job_id, Arc::clone(&state));
        }

        let initial = state.snapshot();
        std::thread::spawn(move || match kind {
            FleetScanKind::FleetHealth => {
                run_streaming_fleet_health(
                    &registry,
                    &dataset,
                    &snapshot_id,
                    revision,
                    &device_names,
                    &state,
                );
            }
            FleetScanKind::Assertions => {
                run_streaming_fleet_assertions(
                    &registry,
                    &dataset,
                    &snapshot_id,
                    revision,
                    &device_names,
                    &state,
                );
            }
        });

        initial
    }

    /// Returns the live status snapshot for `job_id`.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::NotFound`] if the job does not exist or belongs to another snapshot.
    pub fn get_job(&self, snapshot_id: &str, job_id: &str) -> Result<ScanJobSnapshot, ServerError> {
        let guard = self
            .jobs
            .read()
            .map_err(|_| ServerError::Internal("scan manager lock poisoned".to_string()))?;
        let job = guard
            .get(job_id)
            .filter(|j| j.snapshot_id == snapshot_id)
            .ok_or_else(|| ServerError::NotFound(format!("scan job '{job_id}' not found")))?;
        Ok(job.snapshot())
    }

    /// Cancels an in-progress scan job.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::NotFound`] if the job does not exist.
    pub fn cancel_job(
        &self,
        snapshot_id: &str,
        job_id: &str,
    ) -> Result<ScanJobSnapshot, ServerError> {
        let guard = self
            .jobs
            .read()
            .map_err(|_| ServerError::Internal("scan manager lock poisoned".to_string()))?;
        let job = guard
            .get(job_id)
            .filter(|j| j.snapshot_id == snapshot_id)
            .ok_or_else(|| ServerError::NotFound(format!("scan job '{job_id}' not found")))?;
        job.cancel.store(true, Ordering::Relaxed);
        if let Ok(mut outcome) = job.result.write()
            && outcome.status == "running"
        {
            outcome.status = "cancelled";
            outcome.finished_ms =
                Some(u64::try_from(job.started_at.elapsed().as_millis()).unwrap_or(u64::MAX));
        }
        Ok(job.snapshot())
    }
}

fn run_streaming_fleet_health(
    registry: &SnapshotRegistry,
    dataset: &LoadedDataset,
    snapshot_id: &str,
    revision: u64,
    device_names: &[String],
    state: &Arc<ScanJobState>,
) {
    let mut base = build_lazy_fleet_health(snapshot_id, dataset, revision);
    let mut resiliency_rows: Vec<Value> = Vec::new();
    let mut cp_rows: Vec<Value> = Vec::new();
    let mut unknown_rows: Vec<Value> = Vec::new();
    let mut total_resiliency = 0_usize;
    let mut total_cp = 0_usize;
    let mut total_unknowns = 0_usize;

    dataset.stream_ephemeral_batches(
        device_names,
        STREAMING_BATCH_SIZE,
        &state.cancel,
        |snap, batch_len| {
            let dp = Dataplane::from_snapshot_lazy(snap);
            let (res_items, cp_items, unk_tbl) = std::thread::scope(|s| {
                let res_h = s.spawn(|| ResiliencyScannerQuestion::new().execute(&dp));
                let cp_h = s.spawn(|| ControlPlaneSecurityQuestion::new().execute(snap));
                let unk_tbl = UnknownsLedgerQuestion::new().execute(snap);
                let res_items = res_h.join().unwrap_or_default();
                let cp_items = cp_h.join().unwrap_or_default();
                (res_items, cp_items, unk_tbl)
            });

            total_resiliency += res_items.len();
            total_cp += cp_items.len();
            total_unknowns += unk_tbl.rows().len();

            append_serializable(&mut resiliency_rows, &res_items, MAX_STREAMED_FINDING_ROWS);
            append_serializable(&mut cp_rows, &cp_items, MAX_STREAMED_FINDING_ROWS);
            append_compact_answer_rows(&mut unknown_rows, &unk_tbl, MAX_STREAMED_FINDING_ROWS);

            state.processed.fetch_add(batch_len, Ordering::Relaxed);
            state
                .findings_so_far
                .store(total_resiliency + total_cp, Ordering::Relaxed);
        },
    );

    if state.cancel.load(Ordering::Relaxed) {
        return;
    }

    if let Some(obj) = base.symmetry.as_object_mut() {
        obj.insert("mode".to_string(), json!("streaming_full_fleet"));
        obj.insert("scanned_devices".to_string(), json!(device_names.len()));
    }
    let truncated = total_resiliency > resiliency_rows.len()
        || total_cp > cp_rows.len()
        || total_unknowns > unknown_rows.len();
    base.resiliency_issues = json!(resiliency_rows);
    base.control_plane_findings = json!(cp_rows);
    base.unknowns_summary = json!({
        "mode": "streaming_full_fleet",
        "scanned_devices": device_names.len(),
        "total_resiliency_findings": total_resiliency,
        "retained_resiliency_findings": resiliency_rows.len(),
        "total_control_plane_findings": total_cp,
        "retained_control_plane_findings": cp_rows.len(),
        "total_unknown_rows": total_unknowns,
        "retained_unknown_rows": unknown_rows.len(),
        "max_streamed_finding_rows": MAX_STREAMED_FINDING_ROWS,
        "truncated": truncated,
        "rows": unknown_rows,
    });

    registry.put_cached_fleet_health(snapshot_id.to_string(), revision, Arc::new(base.clone()));

    if let Ok(mut outcome) = state.result.write() {
        outcome.status = "completed";
        outcome.finished_ms =
            Some(u64::try_from(state.started_at.elapsed().as_millis()).unwrap_or(u64::MAX));
        outcome.fleet_health = Some(base);
    }
}

struct PreparedEmbeddedAssertion {
    name: String,
    raw_entry: Value,
    parsed_suite: Option<NetworkAuditSuite>,
    parse_error: Option<String>,
    raw_target_nodes: Vec<String>,
    /// `None` for fleet-wide assertions; `Some(set)` for node-scoped assertions.
    matched_devices: Option<BTreeSet<String>>,
}

fn prepare_embedded_audit_assertions(dataset: &LoadedDataset) -> Vec<PreparedEmbeddedAssertion> {
    let Some(suite_val) = dataset.embedded_audit_suite.as_ref() else {
        return Vec::new();
    };
    let Some(suite_obj) = suite_val.as_object() else {
        return Vec::new();
    };
    let Some(entries) = suite_obj.get("assertions").and_then(Value::as_array) else {
        return Vec::new();
    };

    let max_hops = suite_obj.get("max_hops").cloned();
    let max_bdd_nodes = suite_obj.get("max_bdd_nodes").cloned();
    let mut prepared = Vec::with_capacity(entries.len());

    for (idx, entry) in entries.iter().enumerate() {
        let name = entry.get("name").and_then(Value::as_str).map_or_else(
            || format!("embedded_assertion_{}", idx + 1),
            ToString::to_string,
        );
        let raw_target_nodes = extract_embedded_entry_nodes(entry);
        let matched_devices = if raw_target_nodes.is_empty() {
            None
        } else {
            let matched: BTreeSet<String> = dataset
                .match_device_names(&raw_target_nodes)
                .into_iter()
                .collect();
            Some(matched)
        };

        let (parsed_suite, parse_error) =
            match parse_single_audit_entry(entry, max_hops.as_ref(), max_bdd_nodes.as_ref()) {
                Ok(s) => (Some(s), None),
                Err(err) => (None, Some(err)),
            };

        prepared.push(PreparedEmbeddedAssertion {
            name,
            raw_entry: entry.clone(),
            parsed_suite,
            parse_error,
            raw_target_nodes,
            matched_devices,
        });
    }
    prepared
}

fn parse_single_audit_entry(
    entry: &Value,
    max_hops: Option<&Value>,
    max_bdd_nodes: Option<&Value>,
) -> Result<NetworkAuditSuite, String> {
    let build_doc = |e: Value| {
        let mut obj = serde_json::Map::new();
        obj.insert("assertions".to_string(), Value::Array(vec![e]));
        if let Some(mh) = max_hops {
            obj.insert("max_hops".to_string(), mh.clone());
        }
        if let Some(mb) = max_bdd_nodes {
            obj.insert("max_bdd_nodes".to_string(), mb.clone());
        }
        Value::Object(obj)
    };

    match serde_json::from_value::<NetworkAuditSuite>(build_doc(entry.clone())) {
        Ok(suite) => Ok(suite),
        Err(first_err) => {
            let mut stripped = entry.clone();
            let mut changed = false;
            if let Some(obj) = stripped.as_object_mut() {
                for meta_key in ["category", "severity", "tags", "description"] {
                    if obj.remove(meta_key).is_some() {
                        changed = true;
                    }
                }
            }
            if changed
                && let Ok(suite) = serde_json::from_value::<NetworkAuditSuite>(build_doc(stripped))
            {
                return Ok(suite);
            }
            Err(first_err.to_string())
        }
    }
}

fn extract_embedded_entry_nodes(entry: &Value) -> Vec<String> {
    let mut nodes = Vec::new();
    for key in ["device_a", "device_b", "node", "peer_node"] {
        if let Some(s) = entry.get(key).and_then(Value::as_str)
            && !s.is_empty()
        {
            nodes.push(s.to_string());
        }
    }
    for arr_key in ["nodes", "waypoints"] {
        if let Some(arr) = entry.get(arr_key).and_then(Value::as_array) {
            nodes.extend(
                arr.iter()
                    .filter_map(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string),
            );
        }
    }
    for ep_key in ["src", "dst"] {
        if let Some(ep) = entry.get(ep_key) {
            let ep_type = ep.get("type").and_then(Value::as_str).unwrap_or("");
            if matches!(ep_type, "device" | "device_vrf" | "interface") {
                match ep.get("value") {
                    Some(Value::String(s)) if !s.is_empty() => nodes.push(s.clone()),
                    Some(Value::Array(arr)) => {
                        if let Some(s) = arr.first().and_then(Value::as_str)
                            && !s.is_empty()
                        {
                            nodes.push(s.to_string());
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    nodes
}

fn is_out_of_cohort_summary(summary: &str) -> bool {
    summary.contains("matched no")
        || summary.contains("0 start")
        || summary.contains("resolved to 0 locations")
}

fn embedded_finding_to_item(
    prepared: &PreparedEmbeddedAssertion,
    finding: AuditFinding,
) -> AssertionItem {
    let raw_cat = prepared.raw_entry.get("category").and_then(Value::as_str);
    let raw_sev = prepared
        .raw_entry
        .get("severity")
        .and_then(Value::as_str)
        .map(ToString::to_string);
    let rtype = prepared
        .raw_entry
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or("audit_assertion")
        .to_string();
    let explicit_tags: Vec<String> = prepared
        .raw_entry
        .get("tags")
        .and_then(Value::as_array)
        .map_or_default(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(ToString::to_string)
                .collect()
        });
    let (category, tags) = canonicalize_category_and_tags(raw_cat, &rtype, &explicit_tags);
    let severity = if finding.passed {
        "info".to_string()
    } else {
        raw_sev.unwrap_or_else(|| "critical".to_string())
    };
    let diagnosis = (!finding.passed).then(|| AssertionFailureDiagnosis {
        failure_kind: "STREAMING_AUDIT_FINDING".to_string(),
        blame: prepared
            .raw_target_nodes
            .first()
            .map(|d| AssertionBlameLocation {
                device: d.clone(),
                ..AssertionBlameLocation::default()
            }),
        zero_row_stage: None,
        witness: None,
        explanation: finding.summary.clone(),
        citations: Vec::new(),
    });
    let details_json = serde_json::to_string_pretty(&json!({
        "audit_rule": prepared.raw_entry,
        "summary": finding.summary,
    }))
    .unwrap_or_else(|_| finding.summary.clone());

    AssertionItem {
        name: finding.name,
        category,
        tags,
        passed: finding.passed,
        severity,
        summary: finding.summary,
        details: details_json,
        expected: format!("audit invariant '{rtype}' passes"),
        actual: if finding.passed {
            "passed".to_string()
        } else {
            "failed".to_string()
        },
        diagnosis,
        rule: Some(AssertionRuleDto {
            kind: "audit_suite".to_string(),
            question: rtype,
            target_nodes: prepared.raw_target_nodes.clone(),
            params: prepared.raw_entry.clone(),
            expect: json!({ "invariant": "audit assertion passes" }),
            sample_rows: Vec::new(),
            total_rows: 0,
        }),
    }
}

fn merge_embedded_slot(slot: &mut Option<AssertionItem>, item: AssertionItem) {
    match slot.as_ref() {
        None => *slot = Some(item),
        Some(existing)
            if existing.passed && !item.passed && !is_out_of_cohort_summary(&item.summary) =>
        {
            *slot = Some(item);
        }
        Some(existing)
            if !existing.passed && item.passed && is_out_of_cohort_summary(&existing.summary) =>
        {
            *slot = Some(item);
        }
        _ => {}
    }
}

fn eval_embedded_on_snapshot(
    snap: &NetworkSnapshot,
    prepared: &[PreparedEmbeddedAssertion],
    applicable_indices: &[usize],
    merged: &mut [Option<AssertionItem>],
) {
    if applicable_indices.is_empty() {
        return;
    }
    let dp = Dataplane::from_snapshot_lazy(snap);
    let query_index = SnapshotQueryIndex::build(snap, Some(&dp));
    let shared_tables = SharedTableCache::new();
    for &idx in applicable_indices {
        let Some(suite) = prepared[idx].parsed_suite.as_ref() else {
            continue;
        };
        let (report, _) = suite.evaluate_with_plan(snap, &dp, &query_index, &shared_tables);
        if let Some(finding) = report.findings.into_iter().next() {
            let item = embedded_finding_to_item(&prepared[idx], finding);
            merge_embedded_slot(&mut merged[idx], item);
        }
    }
}

#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn run_streaming_fleet_assertions(
    registry: &SnapshotRegistry,
    dataset: &LoadedDataset,
    snapshot_id: &str,
    revision: u64,
    device_names: &[String],
    state: &Arc<ScanJobState>,
) {
    let mut undef_count = 0_usize;
    let mut undef_nodes: BTreeSet<String> = BTreeSet::new();
    let mut unused_count = 0_usize;
    let mut unused_nodes: BTreeSet<String> = BTreeSet::new();
    let mut unv_count = 0_usize;
    let mut unv_nodes: BTreeSet<String> = BTreeSet::new();
    let mut cp_count = 0_usize;
    let mut cp_nodes: BTreeSet<String> = BTreeSet::new();
    let mut mgmt_count = 0_usize;
    let mut mgmt_nodes: BTreeSet<String> = BTreeSet::new();

    let embedded_prepared = prepare_embedded_audit_assertions(dataset);
    let mut embedded_merged: Vec<Option<AssertionItem>> = vec![None; embedded_prepared.len()];
    let mut embedded_fully_covered: Vec<bool> = vec![false; embedded_prepared.len()];

    dataset.stream_ephemeral_batches(
        device_names,
        STREAMING_BATCH_SIZE,
        &state.cancel,
        |snap, batch_len| {
            let (undef, unused, unk, cp, mgmt) = std::thread::scope(|s| {
                let h_undef = s.spawn(|| UndefinedReferencesQuestion::new().execute(snap));
                let h_unused = s.spawn(|| UnusedStructuresQuestion::new().execute(snap));
                let h_unk = s.spawn(|| UnknownsLedgerQuestion::new().execute(snap));
                let h_cp = s.spawn(|| ControlPlaneSecurityQuestion::new().execute(snap));
                let mgmt = ManagementPostureQuestion::default().evaluate(snap);
                (
                    h_undef.join().ok(),
                    h_unused.join().ok(),
                    h_unk.join().ok(),
                    h_cp.join().unwrap_or_default(),
                    mgmt,
                )
            });

            if let Some(undef) = undef {
                undef_count += undef.rows().len();
                collect_node_col(&undef, &mut undef_nodes);
            }
            if let Some(unused) = unused {
                unused_count += unused.rows().len();
                collect_node_col(&unused, &mut unused_nodes);
            }
            if let Some(unk) = unk {
                for r in unk.rows() {
                    if is_critical_unknown_row(r) {
                        unv_count += 1;
                        if let Some(n) = extract_row_node(r) {
                            unv_nodes.insert(n);
                        }
                    }
                }
            }

            cp_count += cp.len();
            for finding in &cp {
                cp_nodes.insert(finding.node.clone());
            }

            for r in mgmt.rows() {
                let status = r
                    .get("status")
                    .or_else(|| r.get("severity"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if status.eq_ignore_ascii_case("fail")
                    || status.eq_ignore_ascii_case("warn")
                    || status.eq_ignore_ascii_case("critical")
                    || status.eq_ignore_ascii_case("high")
                {
                    mgmt_count += 1;
                    if let Some(n) = extract_row_node(r) {
                        mgmt_nodes.insert(n);
                    }
                }
            }

            // Evaluate only embedded audit assertions whose node scope intersects this batch.
            if !embedded_prepared.is_empty() {
                let mut applicable = Vec::new();
                for (idx, prep) in embedded_prepared.iter().enumerate() {
                    if prep.parsed_suite.is_none() {
                        continue;
                    }
                    match &prep.matched_devices {
                        None => applicable.push(idx),
                        Some(targets) if targets.is_empty() => {}
                        Some(targets) => {
                            let mut hits = 0_usize;
                            for d in targets {
                                if snap.device(d).is_some() {
                                    hits += 1;
                                }
                            }
                            if hits > 0 {
                                if hits == targets.len() {
                                    embedded_fully_covered[idx] = true;
                                }
                                applicable.push(idx);
                            }
                        }
                    }
                }
                eval_embedded_on_snapshot(
                    snap,
                    &embedded_prepared,
                    &applicable,
                    &mut embedded_merged,
                );
            }

            state.processed.fetch_add(batch_len, Ordering::Relaxed);
            let failing_hygiene = usize::from(undef_count > 0)
                + usize::from(unused_count > 0)
                + usize::from(unv_count > 0)
                + usize::from(cp_count > 0)
                + usize::from(mgmt_count > 0);
            let failing_embedded = embedded_merged
                .iter()
                .filter(|slot| slot.as_ref().is_some_and(|a| !a.passed))
                .count();
            state
                .findings_so_far
                .store(failing_hygiene + failing_embedded, Ordering::Relaxed);
        },
    );

    if state.cancel.load(Ordering::Relaxed) {
        return;
    }

    // For node-scoped embedded assertions whose targets spanned multiple 64-device chunks,
    // run once on a dedicated bounded ephemeral snapshot containing all target devices.
    for (idx, prep) in embedded_prepared.iter().enumerate() {
        if state.cancel.load(Ordering::Relaxed) {
            return;
        }
        if prep.parsed_suite.is_none() || embedded_fully_covered[idx] {
            continue;
        }
        if let Some(targets) = &prep.matched_devices
            && targets.len() >= 2
            && targets.len() <= STREAMING_BATCH_SIZE
        {
            let target_vec: Vec<String> = targets.iter().cloned().collect();
            if let Ok(cross_snap) = dataset.build_ephemeral_snapshot(&target_vec) {
                embedded_merged[idx] = None;
                eval_embedded_on_snapshot(
                    &cross_snap,
                    &embedded_prepared,
                    &[idx],
                    &mut embedded_merged,
                );
            }
        }
    }

    let total_devs = device_names.len();
    let mut assertions = vec![
        build_stream_assertion(
            "No Undefined References (Full Fleet)",
            "hygiene",
            &["config_epistemic"],
            "high",
            undef_count,
            &undef_nodes,
            total_devs,
        ),
        build_stream_assertion(
            "No Critical Unknowns / Unverifiable Configs (Full Fleet)",
            "hygiene",
            &["config_epistemic"],
            "critical",
            unv_count,
            &unv_nodes,
            total_devs,
        ),
        build_stream_assertion(
            "Control-Plane Security Posture (Full Fleet)",
            "security",
            &["copp_hardening", "bgp_peering"],
            "medium",
            cp_count,
            &cp_nodes,
            total_devs,
        ),
        build_stream_assertion(
            "Management-Plane Hygiene Posture (Full Fleet)",
            "hygiene",
            &["copp_hardening", "config_epistemic"],
            "medium",
            mgmt_count,
            &mgmt_nodes,
            total_devs,
        ),
        build_stream_assertion(
            "No Unused / Dormant Structures (Full Fleet)",
            "hygiene",
            &["config_epistemic"],
            "low",
            unused_count,
            &unused_nodes,
            total_devs,
        ),
    ];

    for (idx, prep) in embedded_prepared.iter().enumerate() {
        if let Some(item) = embedded_merged[idx].take() {
            assertions.push(item);
        } else if let Some(err) = &prep.parse_error {
            assertions.push(AssertionItem {
                name: prep.name.clone(),
                category: "hygiene".to_string(),
                tags: vec!["config_epistemic".to_string()],
                passed: false,
                severity: "medium".to_string(),
                summary: format!("Invalid embedded audit assertion syntax: {err}"),
                details: err.clone(),
                expected: "Valid NetworkAuditSuite assertion JSON".to_string(),
                actual: format!("Parse error: {err}"),
                diagnosis: Some(AssertionFailureDiagnosis {
                    failure_kind: "INVALID_AUDIT_ASSERTION".to_string(),
                    blame: None,
                    zero_row_stage: None,
                    witness: None,
                    explanation: err.clone(),
                    citations: Vec::new(),
                }),
                rule: None,
            });
        } else if prep
            .matched_devices
            .as_ref()
            .is_some_and(BTreeSet::is_empty)
        {
            assertions.push(AssertionItem {
                name: prep.name.clone(),
                category: "hygiene".to_string(),
                tags: vec!["config_epistemic".to_string()],
                passed: false,
                severity: "medium".to_string(),
                summary: format!(
                    "Node scope {:?} matched 0 of {total_devs} fleet devices",
                    prep.raw_target_nodes
                ),
                details: format!(
                    "Attached assertion '{}' targets {:?}, which matched 0 devices in this inventory.",
                    prep.name, prep.raw_target_nodes
                ),
                expected: ">= 1 matching target device".to_string(),
                actual: "0 matching devices".to_string(),
                diagnosis: Some(AssertionFailureDiagnosis {
                    failure_kind: "EMPTY_NODE_SCOPE".to_string(),
                    blame: None,
                    zero_row_stage: None,
                    witness: None,
                    explanation: format!(
                        "Target node scope {:?} matched 0 devices",
                        prep.raw_target_nodes
                    ),
                    citations: Vec::new(),
                }),
                rule: None,
            });
        }
    }

    // Failing assertions float to the top.
    assertions.sort_by_key(|a| a.passed);
    let passed_count = assertions.iter().filter(|a| a.passed).count();
    let failed_count = assertions.len().saturating_sub(passed_count);
    state.findings_so_far.store(failed_count, Ordering::Relaxed);

    let resp = AssertionsResponse {
        snapshot_id: snapshot_id.to_string(),
        passed: failed_count == 0,
        total: assertions.len(),
        passed_count,
        failed_count,
        assertions,
        revision,
    };

    registry.put_cached_assertions(snapshot_id.to_string(), revision, Arc::new(resp.clone()));

    if let Ok(mut outcome) = state.result.write() {
        outcome.status = "completed";
        outcome.finished_ms =
            Some(u64::try_from(state.started_at.elapsed().as_millis()).unwrap_or(u64::MAX));
        outcome.assertions = Some(resp);
    }
}

fn build_stream_assertion(
    name: &str,
    category: &str,
    tags: &[&str],
    severity: &str,
    finding_count: usize,
    nodes: &BTreeSet<String>,
    total_devices: usize,
) -> AssertionItem {
    let passed = finding_count == 0;
    let sample: Vec<&String> = nodes.iter().take(15).collect();
    let summary = if passed {
        format!("0 findings across all {total_devices} scanned devices")
    } else {
        format!(
            "{finding_count} finding(s) across {} of {total_devices} scanned devices",
            nodes.len()
        )
    };
    let details = if passed {
        format!("Full-fleet streaming scan verified all {total_devices} devices cleanly.")
    } else {
        let mut s = format!(
            "Sample affected devices ({} total): {}",
            nodes.len(),
            sample
                .iter()
                .map(|n| n.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        );
        if nodes.len() > sample.len() {
            use std::fmt::Write as _;
            let _ = write!(s, " (+{} more)", nodes.len() - sample.len());
        }
        s
    };
    let diagnosis = (!passed).then(|| AssertionFailureDiagnosis {
        failure_kind: "STREAMING_FLEET_FINDING".to_string(),
        blame: sample.first().map(|d| AssertionBlameLocation {
            device: (*d).clone(),
            ..AssertionBlameLocation::default()
        }),
        zero_row_stage: None,
        witness: None,
        explanation: summary.clone(),
        citations: Vec::new(),
    });
    AssertionItem {
        name: name.to_string(),
        category: category.to_string(),
        tags: tags.iter().map(|t| (*t).to_string()).collect(),
        passed,
        severity: severity.to_string(),
        summary,
        details,
        expected: "0 findings across full fleet".to_string(),
        actual: format!("{finding_count} finding(s) on {} device(s)", nodes.len()),
        diagnosis,
        rule: None,
    }
}

fn append_serializable<T: Serialize>(dest: &mut Vec<Value>, items: &[T], max_rows: usize) {
    for item in items {
        if dest.len() >= max_rows {
            break;
        }
        if let Ok(v) = serde_json::to_value(item) {
            dest.push(v);
        }
    }
}

fn append_compact_answer_rows(
    dest: &mut Vec<Value>,
    tbl: &hier_config_questions_core::AnswerTable,
    max_rows: usize,
) {
    const MAX_CELL_CHARS: usize = 240;
    for row in tbl.rows() {
        if dest.len() >= max_rows {
            break;
        }
        if let Ok(mut v) = serde_json::to_value(row) {
            if let Some(obj) = v.as_object_mut() {
                for val in obj.values_mut() {
                    if let Value::String(s) = val
                        && s.len() > MAX_CELL_CHARS
                    {
                        let mut end = MAX_CELL_CHARS;
                        while end > 0 && !s.is_char_boundary(end) {
                            end -= 1;
                        }
                        s.truncate(end);
                        s.push('…');
                    }
                }
            }
            dest.push(v);
        }
    }
}

fn extract_row_node(row: &hier_config_questions_core::AnswerRow) -> Option<String> {
    for key in ["node", "Node", "device", "Device", "hostname"] {
        if let Some(s) = row.get(key).and_then(|v| v.as_str())
            && !s.is_empty()
        {
            return Some(s.to_string());
        }
    }
    None
}

fn evict_oldest_scan_jobs(jobs: &mut BTreeMap<String, Arc<ScanJobState>>, max_len: usize) {
    while jobs.len() > max_len {
        if let Some(oldest_key) = jobs
            .iter()
            .min_by_key(|(_, st)| st.created_seq)
            .map(|(k, _)| k.clone())
        {
            jobs.remove(&oldest_key);
        } else {
            break;
        }
    }
}

fn is_critical_unknown_row(row: &hier_config_questions_core::AnswerRow) -> bool {
    let verdict = row
        .get("Verdict")
        .or_else(|| row.get("verdict"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let impact = row
        .get("Impact")
        .or_else(|| row.get("impact"))
        .or_else(|| row.get("Severity"))
        .or_else(|| row.get("severity"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    impact.eq_ignore_ascii_case("critical")
        || impact.eq_ignore_ascii_case("high")
        || (verdict.eq_ignore_ascii_case("unverifiable") && !impact.eq_ignore_ascii_case("benign"))
}

fn collect_node_col(tbl: &hier_config_questions_core::AnswerTable, out: &mut BTreeSet<String>) {
    for r in tbl.rows() {
        if let Some(n) = extract_row_node(r) {
            out.insert(n);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hier_config_questions_core::AnswerRow;

    fn dummy_job_state(seq: u64) -> (String, Arc<ScanJobState>) {
        let job_id = format!("scan-assertions-{seq}");
        let st = Arc::new(ScanJobState {
            created_seq: seq,
            job_id: job_id.clone(),
            snapshot_id: "snap".to_string(),
            kind: FleetScanKind::Assertions,
            started_at: Instant::now(),
            total: 1,
            processed: AtomicUsize::new(1),
            findings_so_far: AtomicUsize::new(0),
            cancel: AtomicBool::new(false),
            result: RwLock::new(ScanJobOutcome {
                status: "completed",
                finished_ms: Some(1),
                error: None,
                fleet_health: None,
                assertions: None,
            }),
        });
        (job_id, st)
    }

    #[test]
    fn evict_oldest_scan_jobs_uses_created_seq_not_lexicographical_key_order() {
        let mut jobs = BTreeMap::new();
        for seq in 1..=20_u64 {
            let (id, st) = dummy_job_state(seq);
            evict_oldest_scan_jobs(&mut jobs, MAX_RETAINED_SCAN_JOBS.saturating_sub(1));
            jobs.insert(id, st);
        }
        assert_eq!(jobs.len(), MAX_RETAINED_SCAN_JOBS);
        // Oldest jobs 1..=4 must be evicted, while 10 (lexicographically < "2") MUST be retained.
        for evicted in 1..=4_u64 {
            assert!(
                !jobs.contains_key(&format!("scan-assertions-{evicted}")),
                "expected scan-assertions-{evicted} to be evicted"
            );
        }
        for retained in 5..=20_u64 {
            assert!(
                jobs.contains_key(&format!("scan-assertions-{retained}")),
                "expected scan-assertions-{retained} to be retained"
            );
        }
    }

    #[test]
    fn is_critical_unknown_row_reads_capitalized_verdict_and_impact_with_fallbacks() {
        let crit = AnswerRow::new()
            .with_value("Verdict", "unverifiable")
            .with_value("Impact", "critical")
            .with_value("Device", "r1");
        assert!(is_critical_unknown_row(&crit));

        let unv_only = AnswerRow::new()
            .with_value("Verdict", "Unverifiable")
            .with_value("Device", "r1");
        assert!(is_critical_unknown_row(&unv_only));

        let benign_in_unv_batch = AnswerRow::new()
            .with_value("Verdict", "unverifiable")
            .with_value("Impact", "benign")
            .with_value("Device", "r2");
        assert!(!is_critical_unknown_row(&benign_in_unv_batch));

        let fallback_lower = AnswerRow::new()
            .with_value("verdict", "conditional")
            .with_value("severity", "high");
        assert!(is_critical_unknown_row(&fallback_lower));
    }
}
