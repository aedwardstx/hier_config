//! High-confidence, LLM-ready diagnostics & warning capture for `hier_config_server`
//! and `hier_config_ui`.
//!
//! When enabled (`--diag-mode` or `--diag-log <PATH>` / `HIER_CONFIG_DIAG_LOG`),
//! [`DiagnosticsSink`] retains structured [`DiagnosticEvent`] records in a bounded
//! in-memory ring buffer and appends them as newline-delimited JSON (JSONL) to disk.
//! Every recorded string and JSON context passes through mandatory secret redaction
//! before touching disk or leaving any API/MCP surface.

use std::collections::{BTreeMap, VecDeque};
use std::fmt::Write as _;
use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Write as _};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use hier_config_ir::redact_secret_line;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
#[cfg(feature = "openapi")]
use utoipa::ToSchema;

/// Default bounded in-memory ring buffer capacity.
pub const DEFAULT_RING_CAPACITY: usize = 512;

/// Default latency threshold (milliseconds) above which requests emit `slow_request`.
pub const DEFAULT_SLOW_REQUEST_MS: u64 = 500;

/// Default per-minute cap for browser-submitted `POST /api/v1/diagnostics/client` events.
pub const DEFAULT_CLIENT_RATE_LIMIT_PER_MIN: usize = 120;

const MAX_MESSAGE_LEN: usize = 1024;
const MAX_SNIPPET_LEN: usize = 512;
const REDACTED: &str = "<REDACTED>";

/// Severity level for a captured [`DiagnosticEvent`].
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticLevel {
    /// Non-fatal warning (slow request, residual hotspot, parse warning).
    Warn,
    /// Actionable error (HTTP 4xx/5xx, question failure, browser JS error).
    #[default]
    Error,
}

impl DiagnosticLevel {
    /// Stable lowercase string representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Warn => "warn",
            Self::Error => "error",
        }
    }
}

/// Structured category for a captured [`DiagnosticEvent`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticCategory {
    /// HTTP 4xx or 5xx response.
    HttpError,
    /// HTTP request exceeding the configured slow-request threshold.
    SlowRequest,
    /// Config parsing, dataset loading, or unsupported platform warning.
    ParseWarning,
    /// Unmodeled Ring 3 `ResidualConfig` hotspot or non-proven epistemic verdict.
    ResidualHotspot,
    /// Verification question execution failure.
    QuestionError,
    /// Browser `window.onerror`, `unhandledrejection`, or failed `fetch()` beacon.
    ClientJsError,
    /// General server-side warning.
    ServerWarning,
}

impl DiagnosticCategory {
    /// Stable `snake_case` identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HttpError => "http_error",
            Self::SlowRequest => "slow_request",
            Self::ParseWarning => "parse_warning",
            Self::ResidualHotspot => "residual_hotspot",
            Self::QuestionError => "question_error",
            Self::ClientJsError => "client_js_error",
            Self::ServerWarning => "server_warning",
        }
    }
}

/// Single sanitized diagnostic record written to JSONL and stored in the ring buffer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct DiagnosticEvent {
    /// Unix epoch timestamp in milliseconds.
    pub timestamp_ms: u64,
    /// Severity (`warn` or `error`).
    pub level: DiagnosticLevel,
    /// Structured diagnostic category.
    pub category: DiagnosticCategory,
    /// Optional HTTP route or browser path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route: Option<String>,
    /// Optional snapshot identifier associated with the event.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_id: Option<String>,
    /// Redacted human-readable diagnostic message.
    pub message: String,
    /// Redacted structured metadata context.
    #[serde(default)]
    pub context: serde_json::Value,
    /// Stable deduplication fingerprint (`<category>:<16-hex>`).
    pub fingerprint: String,
}

/// Configuration for [`DiagnosticsSink`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiagnosticsConfig {
    /// Whether diagnostics capture is active.
    pub enabled: bool,
    /// Optional append-only JSONL file path on disk.
    pub log_path: Option<PathBuf>,
    /// Maximum number of events kept in the in-memory ring buffer.
    pub ring_capacity: usize,
    /// Latency threshold in milliseconds for `slow_request` warnings.
    pub slow_request_ms: u64,
    /// Per-minute rate limit for `POST /api/v1/diagnostics/client`.
    pub client_rate_limit_per_min: usize,
}

impl Default for DiagnosticsConfig {
    fn default() -> Self {
        Self::disabled()
    }
}

impl DiagnosticsConfig {
    /// Returns a disabled diagnostics configuration (zero runtime overhead).
    pub const fn disabled() -> Self {
        Self {
            enabled: false,
            log_path: None,
            ring_capacity: DEFAULT_RING_CAPACITY,
            slow_request_ms: DEFAULT_SLOW_REQUEST_MS,
            client_rate_limit_per_min: DEFAULT_CLIENT_RATE_LIMIT_PER_MIN,
        }
    }

    /// Builds a [`DiagnosticsConfig`] from CLI flags / environment variables.
    ///
    /// When `diag_log` is provided, capture is enabled and writes to that path.
    /// When `diag_mode` is `true` and `diag_log` is `None`, capture is enabled and
    /// automatically selects `/tmp/hier_config_ui_diag_<pid>.jsonl` (falling back
    /// to `std::env::temp_dir()` on non-Unix systems without `/tmp`).
    pub fn from_cli(diag_mode: bool, diag_log: Option<PathBuf>, slow_request_ms: u64) -> Self {
        let log_path = diag_log.or_else(|| diag_mode.then(default_diag_log_path));
        let enabled = diag_mode || log_path.is_some();
        Self {
            enabled,
            log_path,
            ring_capacity: DEFAULT_RING_CAPACITY,
            slow_request_ms,
            client_rate_limit_per_min: DEFAULT_CLIENT_RATE_LIMIT_PER_MIN,
        }
    }
}

/// Returns the default temporary JSONL path `/tmp/hier_config_ui_diag_<pid>.jsonl`
/// (falling back to `std::env::temp_dir()` if `/tmp` does not exist).
pub fn default_diag_log_path() -> PathBuf {
    let filename = format!("hier_config_ui_diag_{}.jsonl", std::process::id());
    let unix_tmp = Path::new("/tmp");
    if unix_tmp.is_dir() {
        unix_tmp.join(filename)
    } else {
        std::env::temp_dir().join(filename)
    }
}

/// Request payload for `POST /api/v1/diagnostics/client` (browser error beacon).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct ClientDiagnosticRequest {
    /// Severity level (`warn` or `error`; defaults to `error`).
    #[serde(default)]
    pub level: Option<DiagnosticLevel>,
    /// Client event subtype (`window_error`, `unhandledrejection`, `fetch_error`).
    #[serde(default)]
    pub kind: Option<String>,
    /// Current browser path or API route.
    #[serde(default)]
    pub route: Option<String>,
    /// Active snapshot ID in the Studio UI, if any.
    #[serde(default)]
    pub snapshot_id: Option<String>,
    /// Error message or failure summary.
    pub message: String,
    /// Optional script source URL or filename.
    #[serde(default)]
    pub source: Option<String>,
    /// Optional 1-based line number.
    #[serde(default)]
    pub line: Option<u32>,
    /// Optional 1-based column number.
    #[serde(default)]
    pub column: Option<u32>,
    /// Optional stack trace snippet.
    #[serde(default)]
    pub stack: Option<String>,
    /// Optional HTTP status code (for `fetch_error`).
    #[serde(default)]
    pub status: Option<u16>,
    /// Optional additional structured context.
    #[serde(default)]
    pub context: Option<serde_json::Value>,
}

/// Response payload for `POST /api/v1/diagnostics/client`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct ClientDiagnosticResponse {
    /// `true` when the event was recorded in the diagnostics sink.
    pub accepted: bool,
    /// `true` when dropped due to per-minute client rate limiting.
    pub rate_limited: bool,
    /// Total events currently retained in the ring buffer.
    pub total_events: usize,
    /// Deduplication fingerprint assigned to the accepted event.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
}

/// Response payload for `POST /api/v1/diagnostics/clear`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct ClearDiagnosticsResponse {
    /// Number of buffered events cleared from the ring buffer.
    pub cleared: usize,
    /// Configured JSONL log file path, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_path: Option<String>,
}

/// Single Pareto-ranked group of deduplicated diagnostic events.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct DiagnosticGroup {
    /// 1-based Pareto rank (1 = highest occurrence count).
    pub rank: usize,
    /// Stable deduplication fingerprint.
    pub fingerprint: String,
    /// Total occurrences in the active capture window.
    pub count: usize,
    /// Highest severity observed in this group.
    pub level: DiagnosticLevel,
    /// Diagnostic category.
    pub category: DiagnosticCategory,
    /// Sample route where this diagnostic occurred.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sample_route: Option<String>,
    /// Sample snapshot ID associated with this group.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sample_snapshot_id: Option<String>,
    /// Representative redacted message.
    pub sample_message: String,
    /// Representative redacted context JSON.
    pub sample_context: serde_json::Value,
    /// Earliest timestamp (epoch ms) observed in this group.
    pub first_seen_ms: u64,
    /// Most recent timestamp (epoch ms) observed in this group.
    pub last_seen_ms: u64,
    /// Suggested repository file entrypoints for fixing this issue.
    pub suggested_entrypoints: Vec<String>,
}

/// Deduplicated, Pareto-ranked agent handoff bundle returned by
/// `GET /api/v1/diagnostics/bundle` and MCP `get_diagnostics_bundle`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct AgentDiagnosticsBundle {
    /// Whether diagnostics capture is enabled on this server instance.
    pub enabled: bool,
    /// Append-only JSONL file path on disk, if configured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_path: Option<String>,
    /// Total events retained in the active ring buffer.
    pub total_events: usize,
    /// Number of unique deduplicated fingerprints.
    pub unique_fingerprints: usize,
    /// Configured slow-request threshold in milliseconds.
    pub slow_request_threshold_ms: u64,
    /// Event counts keyed by [`DiagnosticCategory::as_str`].
    pub category_counts: BTreeMap<String, usize>,
    /// Pareto-ranked diagnostic groups (highest frequency first).
    pub groups: Vec<DiagnosticGroup>,
    /// Concise Markdown summary ready to paste directly into an AI coding agent.
    pub markdown: String,
}

#[derive(Debug)]
struct RingState {
    events: VecDeque<DiagnosticEvent>,
    client_timestamps: VecDeque<Instant>,
}

/// Thread-safe, non-blocking diagnostics sink with a bounded in-memory ring buffer
/// and optional append-only sanitized JSONL file writer.
#[derive(Debug)]
pub struct DiagnosticsSink {
    config: DiagnosticsConfig,
    ring: Mutex<RingState>,
    writer: Option<Mutex<BufWriter<File>>>,
}

impl DiagnosticsSink {
    /// Creates a disabled [`DiagnosticsSink`] with zero disk or capture overhead.
    pub fn disabled() -> Self {
        Self::new(DiagnosticsConfig::disabled())
    }

    /// Creates a new [`DiagnosticsSink`] from `config`, opening the append-only JSONL
    /// file eagerly when enabled and `log_path` is set.
    pub fn new(config: DiagnosticsConfig) -> Self {
        let writer = if config.enabled {
            config.log_path.as_ref().and_then(|path| {
                if let Some(parent) = path.parent()
                    && !parent.as_os_str().is_empty()
                {
                    let _ = std::fs::create_dir_all(parent);
                }
                match OpenOptions::new().create(true).append(true).open(path) {
                    Ok(file) => Some(Mutex::new(BufWriter::new(file))),
                    Err(err) => {
                        tracing::warn!(
                            path = %path.display(),
                            "failed to open diagnostics JSONL file (continuing in-memory): {err}"
                        );
                        None
                    }
                }
            })
        } else {
            None
        };

        let capacity = config.ring_capacity.max(1);
        Self {
            config,
            ring: Mutex::new(RingState {
                events: VecDeque::with_capacity(capacity.min(1024)),
                client_timestamps: VecDeque::new(),
            }),
            writer,
        }
    }

    /// Returns `true` when diagnostics capture is active.
    pub const fn is_enabled(&self) -> bool {
        self.config.enabled
    }

    /// Returns the configured JSONL log file path, if any.
    pub fn log_path(&self) -> Option<&Path> {
        self.config.log_path.as_deref()
    }

    /// Returns the configured slow-request threshold in milliseconds.
    pub const fn slow_request_ms(&self) -> u64 {
        self.config.slow_request_ms
    }

    /// Returns the number of events currently retained in the in-memory ring buffer.
    pub fn event_count(&self) -> usize {
        self.ring.lock().map_or(0, |guard| guard.events.len())
    }

    /// Records a sanitized [`DiagnosticEvent`] into the ring buffer and JSONL file.
    ///
    /// Returns the assigned deduplication fingerprint when capture is enabled, or
    /// `None` when disabled.
    pub fn record(
        &self,
        level: DiagnosticLevel,
        category: DiagnosticCategory,
        route: Option<&str>,
        snapshot_id: Option<&str>,
        message: &str,
        context: &serde_json::Value,
    ) -> Option<String> {
        if !self.config.enabled {
            return None;
        }

        let clean_route = route.map(|r| truncate_str(&redact_text(r), MAX_SNIPPET_LEN));
        let clean_snapshot = snapshot_id
            .filter(|s| !s.is_empty() && *s != "-")
            .map(|s| truncate_str(&redact_text(s), 160));
        let clean_message = truncate_str(&redact_text(message), MAX_MESSAGE_LEN);
        let clean_context = redact_json_value(context);
        let fingerprint = compute_fingerprint(category, clean_route.as_deref(), &clean_message);

        let event = DiagnosticEvent {
            timestamp_ms: now_epoch_ms(),
            level,
            category,
            route: clean_route,
            snapshot_id: clean_snapshot,
            message: clean_message,
            context: clean_context,
            fingerprint: fingerprint.clone(),
        };

        self.push_event(&event);
        self.append_jsonl(&event);
        Some(fingerprint)
    }

    /// Records a browser-submitted client diagnostic event with per-minute rate limiting.
    pub fn record_client(&self, req: &ClientDiagnosticRequest) -> ClientDiagnosticResponse {
        if !self.config.enabled {
            return ClientDiagnosticResponse {
                accepted: false,
                rate_limited: false,
                total_events: 0,
                fingerprint: None,
            };
        }

        let now = Instant::now();
        let window = Duration::from_secs(60);
        if let Ok(mut guard) = self.ring.lock() {
            while guard
                .client_timestamps
                .front()
                .is_some_and(|ts| now.duration_since(*ts) >= window)
            {
                guard.client_timestamps.pop_front();
            }
            if guard.client_timestamps.len() >= self.config.client_rate_limit_per_min {
                return ClientDiagnosticResponse {
                    accepted: false,
                    rate_limited: true,
                    total_events: guard.events.len(),
                    fingerprint: None,
                };
            }
            guard.client_timestamps.push_back(now);
        }

        let mut ctx = serde_json::Map::new();
        for (k, v) in [
            ("kind", req.kind.as_deref().map(|s| serde_json::json!(s))),
            (
                "source",
                req.source
                    .as_deref()
                    .map(|s| serde_json::json!(truncate_str(s, MAX_SNIPPET_LEN))),
            ),
            ("line", req.line.map(|v| serde_json::json!(v))),
            ("column", req.column.map(|v| serde_json::json!(v))),
            ("status", req.status.map(|v| serde_json::json!(v))),
            (
                "stack",
                req.stack
                    .as_deref()
                    .map(|s| serde_json::json!(truncate_str(s, MAX_SNIPPET_LEN))),
            ),
            ("extra", req.context.clone()),
        ] {
            if let Some(val) = v {
                ctx.insert(k.to_string(), val);
            }
        }

        let fingerprint = self.record(
            req.level.unwrap_or(DiagnosticLevel::Error),
            DiagnosticCategory::ClientJsError,
            req.route.as_deref(),
            req.snapshot_id.as_deref(),
            &req.message,
            &serde_json::Value::Object(ctx),
        );

        ClientDiagnosticResponse {
            accepted: fingerprint.is_some(),
            rate_limited: false,
            total_events: self.event_count(),
            fingerprint,
        }
    }

    fn log_path_string(&self) -> Option<String> {
        self.config
            .log_path
            .as_ref()
            .map(|p| p.display().to_string())
    }

    /// Clears the in-memory ring buffer for a fresh capture session.
    pub fn clear(&self) -> ClearDiagnosticsResponse {
        let cleared = self.ring.lock().map_or(0, |mut guard| {
            let n = guard.events.len();
            guard.events.clear();
            guard.client_timestamps.clear();
            n
        });
        ClearDiagnosticsResponse {
            cleared,
            log_path: self.log_path_string(),
        }
    }

    /// Builds a deduplicated, Pareto-ranked [`AgentDiagnosticsBundle`] with structured
    /// JSON groups and a concise Markdown handoff summary.
    pub fn agent_bundle(&self) -> AgentDiagnosticsBundle {
        let events: Vec<DiagnosticEvent> = self
            .ring
            .lock()
            .map_or_default(|guard| guard.events.iter().cloned().collect());

        let total_events = events.len();
        let mut category_counts: BTreeMap<String, usize> = BTreeMap::new();
        let mut grouped: BTreeMap<String, GroupAccumulator> = BTreeMap::new();

        for ev in events {
            *category_counts
                .entry(ev.category.as_str().to_string())
                .or_insert(0) += 1;

            grouped
                .entry(ev.fingerprint.clone())
                .and_modify(|acc| acc.merge(&ev))
                .or_insert_with(|| GroupAccumulator::new(ev));
        }

        let mut groups: Vec<DiagnosticGroup> = grouped
            .into_values()
            .map(GroupAccumulator::into_group)
            .collect();

        groups.sort_by(|a, b| {
            b.count
                .cmp(&a.count)
                .then_with(|| b.level.cmp(&a.level))
                .then_with(|| b.last_seen_ms.cmp(&a.last_seen_ms))
                .then_with(|| a.fingerprint.cmp(&b.fingerprint))
        });

        for (idx, group) in groups.iter_mut().enumerate() {
            group.rank = idx + 1;
        }

        let log_path = self.log_path_string();
        let markdown = render_bundle_markdown(
            self.config.enabled,
            log_path.as_deref(),
            total_events,
            self.config.slow_request_ms,
            &category_counts,
            &groups,
        );

        AgentDiagnosticsBundle {
            enabled: self.config.enabled,
            log_path,
            total_events,
            unique_fingerprints: groups.len(),
            slow_request_threshold_ms: self.config.slow_request_ms,
            category_counts,
            groups,
            markdown,
        }
    }

    /// Returns recent `residual_hotspot` and `slow_request` diagnostic counts
    /// associated with `snapshot_id` (plus unscoped global events) for
    /// combining with a [`hier_config_auditors::ResidualAgentBundle`].
    pub fn snapshot_diagnostic_counts(
        &self,
        snapshot_id: &str,
    ) -> hier_config_auditors::ResidualDiagnosticsOverlay {
        if !self.config.enabled {
            return hier_config_auditors::ResidualDiagnosticsOverlay::default();
        }
        let events: Vec<DiagnosticEvent> = self
            .ring
            .lock()
            .map_or_default(|guard| guard.events.iter().cloned().collect());

        let mut residual_hotspot_count = 0usize;
        let mut slow_request_count = 0usize;
        let mut total_snapshot_events = 0usize;
        let mut fingerprints = std::collections::BTreeSet::new();

        for ev in events {
            let matches_snapshot = ev
                .snapshot_id
                .as_deref()
                .is_none_or(|sid| sid == snapshot_id);
            if !matches_snapshot {
                continue;
            }
            total_snapshot_events += 1;
            match ev.category {
                DiagnosticCategory::ResidualHotspot => {
                    residual_hotspot_count += 1;
                    fingerprints.insert(ev.fingerprint);
                }
                DiagnosticCategory::SlowRequest => {
                    slow_request_count += 1;
                    fingerprints.insert(ev.fingerprint);
                }
                _ => {}
            }
        }

        hier_config_auditors::ResidualDiagnosticsOverlay {
            diagnostics_enabled: true,
            residual_hotspot_count,
            slow_request_count,
            total_snapshot_events,
            recent_fingerprints: fingerprints.into_iter().take(20).collect(),
        }
    }

    fn push_event(&self, event: &DiagnosticEvent) {
        if let Ok(mut guard) = self.ring.lock() {
            let max_cap = self.config.ring_capacity.max(1);
            while guard.events.len() >= max_cap {
                guard.events.pop_front();
            }
            guard.events.push_back(event.clone());
        }
    }

    fn append_jsonl(&self, event: &DiagnosticEvent) {
        let Some(writer_lock) = &self.writer else {
            return;
        };
        let Ok(line) = serde_json::to_string(event) else {
            return;
        };
        if let Ok(mut writer) = writer_lock.lock() {
            let _ = writeln!(writer, "{line}");
            let _ = writer.flush();
        }
    }
}

struct GroupAccumulator {
    fingerprint: String,
    count: usize,
    level: DiagnosticLevel,
    category: DiagnosticCategory,
    sample_route: Option<String>,
    sample_snapshot_id: Option<String>,
    sample_message: String,
    sample_context: serde_json::Value,
    first_seen_ms: u64,
    last_seen_ms: u64,
}

impl GroupAccumulator {
    fn new(ev: DiagnosticEvent) -> Self {
        Self {
            fingerprint: ev.fingerprint,
            count: 1,
            level: ev.level,
            category: ev.category,
            sample_route: ev.route,
            sample_snapshot_id: ev.snapshot_id,
            sample_message: ev.message,
            sample_context: ev.context,
            first_seen_ms: ev.timestamp_ms,
            last_seen_ms: ev.timestamp_ms,
        }
    }

    fn merge(&mut self, ev: &DiagnosticEvent) {
        self.count += 1;
        if ev.level > self.level {
            self.level = ev.level;
        }
        if ev.timestamp_ms < self.first_seen_ms {
            self.first_seen_ms = ev.timestamp_ms;
        }
        if ev.timestamp_ms > self.last_seen_ms {
            self.last_seen_ms = ev.timestamp_ms;
        }
        if self.sample_route.is_none() && ev.route.is_some() {
            self.sample_route.clone_from(&ev.route);
        }
        if self.sample_snapshot_id.is_none() && ev.snapshot_id.is_some() {
            self.sample_snapshot_id.clone_from(&ev.snapshot_id);
        }
    }

    fn into_group(self) -> DiagnosticGroup {
        let suggested_entrypoints = suggest_fix_entrypoints(
            self.category,
            self.sample_route.as_deref(),
            &self.sample_message,
        );
        DiagnosticGroup {
            rank: 0,
            fingerprint: self.fingerprint,
            count: self.count,
            level: self.level,
            category: self.category,
            sample_route: self.sample_route,
            sample_snapshot_id: self.sample_snapshot_id,
            sample_message: self.sample_message,
            sample_context: self.sample_context,
            first_seen_ms: self.first_seen_ms,
            last_seen_ms: self.last_seen_ms,
            suggested_entrypoints,
        }
    }
}

/// Computes a stable deduplication fingerprint (`<category>:<16-hex>`) by normalizing
/// volatile digits, IPv4 addresses, and hex tokens in the route and message.
pub fn compute_fingerprint(
    category: DiagnosticCategory,
    route: Option<&str>,
    message: &str,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(category.as_str().as_bytes());
    hasher.update(b"|");
    if let Some(r) = route {
        hasher.update(normalize_for_fingerprint(r).as_bytes());
    }
    hasher.update(b"|");
    hasher.update(normalize_for_fingerprint(message).as_bytes());
    let digest = hasher.finalize();

    let mut hex = String::with_capacity(16);
    for byte in &digest[..8] {
        let _ = write!(hex, "{byte:02x}");
    }
    format!("{}:{hex}", category.as_str())
}

fn normalize_for_fingerprint(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(256));
    let mut in_num = false;
    for ch in raw.chars().take(256) {
        if ch.is_ascii_digit() {
            if !in_num {
                out.push('N');
                in_num = true;
            }
        } else {
            in_num = false;
            out.push(ch.to_ascii_lowercase());
        }
    }
    out
}

/// Scrubs passwords, secrets, keys, tokens, SNMP communities, and `Authorization`
/// headers from arbitrary text before writing to disk or returning over API/MCP.
pub fn redact_text(input: &str) -> String {
    let mut lines_out = Vec::new();
    for line in input.lines() {
        let after_ir = redact_secret_line(line);
        let after_auth = redact_auth_headers(&after_ir);
        let after_kv = redact_kv_secrets(&after_auth);
        let after_tokens = redact_inline_tokens(&after_kv);
        lines_out.push(after_tokens);
    }
    if input.ends_with('\n') && !lines_out.is_empty() {
        let mut joined = lines_out.join("\n");
        joined.push('\n');
        joined
    } else {
        lines_out.join("\n")
    }
}

/// Recursively redacts all sensitive object keys and string values inside a JSON value.
pub fn redact_json_value(value: &serde_json::Value) -> serde_json::Value {
    match value {
        serde_json::Value::String(s) => serde_json::Value::String(redact_text(s)),
        serde_json::Value::Array(items) => {
            serde_json::Value::Array(items.iter().map(redact_json_value).collect())
        }
        serde_json::Value::Object(map) => {
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                if is_sensitive_key(k) {
                    out.insert(k.clone(), serde_json::Value::String(REDACTED.to_string()));
                } else {
                    out.insert(k.clone(), redact_json_value(v));
                }
            }
            serde_json::Value::Object(out)
        }
        other => other.clone(),
    }
}

fn is_sensitive_key(key: &str) -> bool {
    const SENSITIVE_KEYS: &[&str] = &[
        "password",
        "passwd",
        "pwd",
        "secret",
        "token",
        "api_key",
        "apikey",
        "authorization",
        "auth_header",
        "cookie",
        "set-cookie",
        "community",
        "private_key",
        "passphrase",
        "credential",
        "psk",
        "pre_shared_key",
        "bearer",
    ];
    let lower = key.to_ascii_lowercase();
    SENSITIVE_KEYS.iter().any(|needle| lower.contains(needle))
}

fn redact_auth_headers(line: &str) -> String {
    let mut current = line.to_string();
    for marker in ["authorization:", "x-api-key:", "proxy-authorization:"] {
        let lower = current.to_ascii_lowercase();
        if let Some(idx) = lower.find(marker) {
            let value_start = idx + marker.len();
            let rest = &current[value_start..];
            let end_offset = rest
                .find([',', ';', '\r', '\n', '"', '}'])
                .unwrap_or(rest.len());
            current.replace_range(
                value_start..value_start + end_offset,
                &format!(" {REDACTED}"),
            );
        }
    }

    for scheme in ["bearer ", "basic "] {
        loop {
            let lower = current.to_ascii_lowercase();
            let Some(idx) = lower.find(scheme) else {
                break;
            };
            let val_start = idx + scheme.len();
            let rest = &current[val_start..];
            let tok_start = val_start + (rest.len() - rest.trim_start().len());
            let tok_rest = &current[tok_start..];
            if tok_rest.starts_with(REDACTED) {
                break;
            }
            let tok_len = tok_rest
                .find(|c: char| {
                    c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';' | ')' | '}')
                })
                .unwrap_or(tok_rest.len());
            if tok_len == 0 {
                break;
            }
            current.replace_range(tok_start..tok_start + tok_len, REDACTED);
        }
    }

    current
}

fn redact_kv_secrets(line: &str) -> String {
    const KV_KEYS: &[&str] = &[
        "password",
        "passwd",
        "secret",
        "client_secret",
        "access_token",
        "refresh_token",
        "id_token",
        "token",
        "api_key",
        "apikey",
        "private_key",
        "passphrase",
        "community",
        "pre-shared-key",
        "preshared-key",
    ];

    let mut current = line.to_string();
    for key in KV_KEYS {
        let mut search_from = 0;
        loop {
            let lower = current.to_ascii_lowercase();
            let Some(rel_idx) = lower[search_from..].find(key) else {
                break;
            };
            let idx = search_from + rel_idx;
            let prev_ok = idx == 0
                || !current[..idx]
                    .chars()
                    .next_back()
                    .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
            let after_key = idx + key.len();
            if !prev_ok || after_key >= current.len() {
                search_from = after_key.min(current.len());
                continue;
            }

            if let Some((val_start, val_end)) = find_kv_value_span(&current, after_key) {
                if &current[val_start..val_end] != REDACTED {
                    current.replace_range(val_start..val_end, REDACTED);
                    search_from = val_start + REDACTED.len();
                    continue;
                }
                search_from = val_end;
            } else {
                search_from = after_key;
            }
        }
    }
    current
}

fn find_kv_value_span(text: &str, after_key: usize) -> Option<(usize, usize)> {
    let bytes = text.as_bytes();
    let mut pos = after_key;
    if pos < bytes.len() && matches!(bytes[pos], b'"' | b'\'') {
        pos += 1;
    }
    while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
        pos += 1;
    }
    if pos >= bytes.len() || !matches!(bytes[pos], b'=' | b':') {
        return None;
    }
    pos += 1;
    while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
        pos += 1;
    }
    if pos >= bytes.len() {
        return None;
    }

    if matches!(bytes[pos], b'"' | b'\'') {
        let quote = bytes[pos];
        let val_start = pos + 1;
        let mut end = val_start;
        while end < bytes.len() && bytes[end] != quote {
            end += 1;
        }
        return (end > val_start).then_some((val_start, end));
    }

    let val_start = pos;
    let mut end = val_start;
    while end < bytes.len() {
        let b = bytes[end];
        if b.is_ascii_whitespace() || matches!(b, b'&' | b',' | b';' | b')' | b'}' | b']' | b'"') {
            break;
        }
        end += 1;
    }
    (end > val_start).then_some((val_start, end))
}

fn redact_inline_tokens(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut first = true;
    for tok in line.split(' ') {
        if !first {
            out.push(' ');
        }
        first = false;
        let trimmed = tok.trim_matches(|c: char| matches!(c, '"' | '\'' | ',' | ';' | ')' | '}'));
        if looks_like_secret_token(trimmed) {
            out.push_str(&tok.replace(trimmed, REDACTED));
        } else {
            out.push_str(tok);
        }
    }
    out
}

fn looks_like_secret_token(tok: &str) -> bool {
    const PREFIXES: &[&str] = &["ghp_", "gho_", "ghu_", "sk_live_", "sk_test_", "AKIA"];
    if tok.len() < 12 {
        return false;
    }
    if PREFIXES.iter().any(|p| tok.starts_with(p)) {
        return true;
    }
    if tok.starts_with("sk-") && tok.len() >= 16 {
        return true;
    }
    // JWT shape: eyJ... . ... . ...
    tok.starts_with("eyJ") && tok.bytes().filter(|&b| b == b'.').count() == 2
}

fn suggest_fix_entrypoints(
    category: DiagnosticCategory,
    route: Option<&str>,
    message: &str,
) -> Vec<String> {
    let route_str = route.unwrap_or("");
    let lower_msg = message.to_ascii_lowercase();
    let mut files: Vec<&'static str> = match category {
        DiagnosticCategory::HttpError => {
            let mut v = if route_str.starts_with("/api/v1/") {
                vec![
                    "crates/hier_config_server/src/http.rs",
                    "crates/hier_config_server/src/service.rs",
                ]
            } else {
                vec![
                    "crates/hier_config_ui/src/router.rs",
                    "crates/hier_config_ui/src/views.rs",
                ]
            };
            if lower_msg.contains("auth") || lower_msg.contains("forbidden") {
                v.push("crates/hier_config_server/src/auth.rs");
            }
            v
        }
        DiagnosticCategory::SlowRequest => {
            let mut v = vec![
                "crates/hier_config_server/src/service.rs",
                "crates/hier_config_server/src/registry.rs",
            ];
            if route_str.contains("/graph") {
                v.push("crates/hier_config_viz/src/");
            }
            v
        }
        DiagnosticCategory::ParseWarning => vec![
            "crates/hier_config_server/src/datasets.rs",
            "crates/hier_config_codecs/src/platforms/",
        ],
        DiagnosticCategory::ResidualHotspot => vec![
            "crates/hier_config_codecs/src/platforms/",
            ".claude/skills/hier-config-codec-gap-audit/SKILL.md",
        ],
        DiagnosticCategory::QuestionError => vec![
            "crates/hier_config_server/src/questions.rs",
            "crates/hier_config_questions/src/",
        ],
        DiagnosticCategory::ClientJsError => vec![
            "crates/hier_config_ui/src/assets.rs",
            "crates/hier_config_ui/src/views.rs",
        ],
        DiagnosticCategory::ServerWarning => vec![
            "crates/hier_config_server/src/service.rs",
            "crates/hier_config_server/src/http.rs",
        ],
    };
    files.drain(..).map(str::to_string).collect()
}

fn render_bundle_markdown(
    enabled: bool,
    log_path: Option<&str>,
    total_events: usize,
    slow_request_ms: u64,
    category_counts: &BTreeMap<String, usize>,
    groups: &[DiagnosticGroup],
) -> String {
    let mut md = String::new();
    let _ = writeln!(md, "# hier_config Diagnostics Agent Bundle");
    let _ = writeln!(md);
    let _ = writeln!(
        md,
        "- **Capture Mode**: {}",
        if enabled { "enabled" } else { "disabled" }
    );
    if let Some(path) = log_path {
        let _ = writeln!(md, "- **Sanitized JSONL Log**: `{path}`");
    }
    let _ = writeln!(
        md,
        "- **Events Captured**: {total_events} ({} unique fingerprints, slow threshold: {slow_request_ms}ms)",
        groups.len()
    );
    if !category_counts.is_empty() {
        let breakdown = category_counts
            .iter()
            .map(|(k, v)| format!("`{k}`={v}"))
            .collect::<Vec<_>>()
            .join(", ");
        let _ = writeln!(md, "- **Categories**: {breakdown}");
    }
    let _ = writeln!(md);

    if groups.is_empty() {
        let _ = writeln!(md, "No warnings or errors captured in the active window.");
        return md;
    }

    let _ = writeln!(md, "## Pareto-Ranked Findings");
    let _ = writeln!(md);
    let _ = writeln!(
        md,
        "| Rank | Count | Level | Category | Route | Sample Message | Entrypoints |"
    );
    let _ = writeln!(
        md,
        "|-----:|------:|-------|----------|-------|----------------|-------------|"
    );

    for g in groups.iter().take(15) {
        let route = g.sample_route.as_deref().unwrap_or("-");
        let msg = truncate_str(&g.sample_message.replace(['|', '\n'], " "), 96);
        let entrypoints = g
            .suggested_entrypoints
            .iter()
            .map(|p| format!("`{p}`"))
            .collect::<Vec<_>>()
            .join(", ");
        let _ = writeln!(
            md,
            "| {} | {} | `{}` | `{}` | `{}` | {} | {} |",
            g.rank,
            g.count,
            g.level.as_str(),
            g.category.as_str(),
            route,
            msg,
            entrypoints
        );
    }

    let _ = write!(
        md,
        "\n## Next Steps for AI Coding Agent\n\n\
         1. Follow `.claude/skills/hier-config-ui-diag-triage/SKILL.md` to triage Rank #1 first.\n\
         2. Reproduce with a failing unit/integration test, fix minimally, and run `cargo test --locked -p hier_config_server -p hier_config_ui`.\n\
         3. Reset the buffer via `POST /api/v1/diagnostics/clear` and re-verify zero recurring fingerprints.\n"
    );

    md
}

fn truncate_str(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    let mut out = String::with_capacity(end + 3);
    out.push_str(&s[..end]);
    out.push_str("...");
    out
}

fn now_epoch_ms() -> u64 {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis());
    u64::try_from(millis).unwrap_or(u64::MAX)
}

/// Exact entry counts across all [`crate::registry::SnapshotRegistry`] and per-dataset caches.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct CacheCounts {
    /// Number of loaded snapshots in the registry.
    pub snapshots: usize,
    /// Total full `DeviceConfig` entries cached across all loaded datasets' `hydrated_lazy` LRU caches.
    pub hydrated_devices: usize,
    /// Total lightweight `DeviceGraphSummary` entries cached across all loaded datasets.
    pub device_graph_summaries: usize,
    /// Number of cached `VisualGraph` projections.
    pub graph_cache: usize,
    /// Number of cached Stage-1 `LensGraphCore` projections.
    #[serde(default)]
    pub lens_core_cache: usize,
    /// Number of cached scoped topology entries.
    pub scoped_topology_cache: usize,
    /// Number of cached `DeviceModelResponse` JSON DOM trees.
    pub device_model_cache: usize,
    /// Number of cached `RelationshipsResponse` entries.
    pub relationships_cache: usize,
    /// Number of cached `AssertionsResponse` entries.
    pub assertions_cache: usize,
    /// Number of cached `FleetHealthResponse` entries.
    pub fleet_health_cache: usize,
    /// Number of loaded datasets holding a materialized `NetworkSnapshot` in `snapshot_cache`.
    pub cached_snapshots: usize,
    /// Number of loaded datasets with a live `Weak<Dataplane>` reference.
    pub live_dataplanes: usize,
    /// Number of loaded datasets currently holding a materialized `FleetRoutingSkeleton`.
    #[serde(default)]
    pub routing_skeletons: usize,
    /// Total `NeutralDeviceConfig` entries currently retained across `scoped_topology_cache`.
    #[serde(default)]
    pub scoped_topology_devices: usize,
    /// Approximate heap bytes currently resident in hydrated device caches across loaded datasets.
    #[serde(default)]
    pub hydrated_cache_bytes: usize,
    /// Approximate heap bytes currently resident in secondary `Network` caches alongside `LazySnapshot`.
    #[serde(default)]
    pub network_hydrated_cache_bytes: usize,
    /// Approximate heap bytes currently resident in `scoped_topology_cache` snapshots.
    #[serde(default)]
    pub scoped_topology_cache_bytes: usize,
    /// Approximate heap bytes currently resident in full `snapshot_cache` snapshots.
    #[serde(default)]
    pub snapshot_cache_bytes: usize,
    /// Cumulative hydrated device cache hits across loaded datasets.
    #[serde(default)]
    pub cache_hits: u64,
    /// Cumulative hydrated device cache evictions across loaded datasets.
    #[serde(default)]
    pub cache_evictions: u64,
    /// Cumulative Stage-1 `LensGraphCore` cache hits across `group_by` / `layout_mode` toggles.
    #[serde(default)]
    pub lens_core_hits: u64,
    /// Cumulative Stage-2 `VisualGraph` cache hits.
    #[serde(default)]
    pub graph_cache_hits: u64,
}

/// Configured hard upper bounds for bounded LRU server caches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct CacheLimits {
    /// Legacy per-dataset count cap constant retained for `OpenAPI` wire compatibility.
    pub hydrated_devices_per_dataset: usize,
    /// Per-dataset LRU cap on lightweight `DeviceGraphSummary` records.
    #[serde(default)]
    pub device_graph_summaries_per_dataset: usize,
    /// Per-dataset byte-weighted `S3-FIFO` hydrated device cache budget in bytes.
    #[serde(default)]
    pub hydrated_cache_max_bytes: usize,
    /// Per-dataset byte budget cap on secondary `Network` cache when `LazySnapshot` is active.
    #[serde(default)]
    pub secondary_network_cache_max_bytes: usize,
    /// Registry LRU cap on `VisualGraph` projections.
    pub graph_cache: usize,
    /// Registry LRU cap on Stage-1 `LensGraphCore` projections.
    #[serde(default)]
    pub lens_core_cache: usize,
    /// Registry LRU cap on scoped topology snapshots.
    pub scoped_topology_cache: usize,
    /// Registry LRU cap on `DeviceModelResponse` JSON DOMs.
    pub device_model_cache: usize,
    /// Registry LRU cap on `RelationshipsResponse` entries.
    pub relationships_cache: usize,
    /// Registry LRU cap on `AssertionsResponse` entries.
    #[serde(default)]
    pub assertions_cache: usize,
    /// Registry LRU cap on `FleetHealthResponse` entries.
    #[serde(default)]
    pub fleet_health_cache: usize,
}

/// Live process RSS and cache telemetry returned by `GET /api/v1/diagnostics/memory`.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct MemoryDiagnosticsResponse {
    /// Current server process ID.
    pub pid: u32,
    /// Current process Resident Set Size (RSS) in bytes, if readable from the OS.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rss_bytes: Option<u64>,
    /// Current process RSS in MiB (rounded to 2 decimal places), if readable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rss_mib: Option<f64>,
    /// Exact entry counts across every server and per-dataset cache.
    pub caches: CacheCounts,
    /// Configured hard upper bounds for bounded LRU caches.
    pub limits: CacheLimits,
}

/// Result returned by `POST /api/v1/diagnostics/trim-caches`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct TrimCachesResponse {
    /// Total derived cache entries dropped across the registry and loaded datasets.
    pub dropped_entries: usize,
    /// Cache entry counts immediately before trimming.
    pub before: CacheCounts,
    /// Cache entry counts immediately after trimming.
    pub after: CacheCounts,
    /// Process RSS in bytes immediately after trimming, if readable from the OS.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rss_bytes_after: Option<u64>,
}

/// Reads the current process Resident Set Size (RSS) in bytes using purely safe Rust
/// (`#![forbid(unsafe_code)]`, zero external dependencies).
///
/// Checks Linux `/proc/self/status` (`VmRSS:`) and `/proc/self/statm` first, falling back
/// to `ps -o rss= -p <pid>` on macOS and other Unix platforms.
#[must_use]
pub fn read_process_rss_bytes() -> Option<u64> {
    if let Some(bytes) = read_proc_self_rss_bytes() {
        return Some(bytes);
    }
    read_ps_rss_bytes()
}

/// Converts an optional byte count into MiB rounded to 2 decimal places.
#[must_use]
#[allow(clippy::cast_precision_loss)]
pub fn bytes_to_mib(bytes: Option<u64>) -> Option<f64> {
    bytes.map(|b| ((b as f64 / (1024.0 * 1024.0)) * 100.0).round() / 100.0)
}

fn read_proc_self_rss_bytes() -> Option<u64> {
    if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("VmRSS:")
                && let Some(kib_str) = rest.split_whitespace().next()
                && let Ok(kib) = kib_str.parse::<u64>()
            {
                return kib.checked_mul(1024);
            }
        }
    }
    if let Ok(statm) = std::fs::read_to_string("/proc/self/statm")
        && let Some(pages_str) = statm.split_whitespace().nth(1)
        && let Ok(pages) = pages_str.parse::<u64>()
    {
        return pages.checked_mul(4096);
    }
    None
}

fn read_ps_rss_bytes() -> Option<u64> {
    let pid = std::process::id().to_string();
    let output = std::process::Command::new("ps")
        .args(["-o", "rss=", "-p", &pid])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let stdout = String::from_utf8(output.stdout).ok()?;
    let kib = stdout.trim().parse::<u64>().ok()?;
    kib.checked_mul(1024)
}
