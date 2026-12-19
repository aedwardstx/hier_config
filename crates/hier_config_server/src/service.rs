//! Transport-agnostic [`ApplicationService`] shared by REST, Leptos UI, and MCP.

use std::collections::BTreeMap;
use std::sync::Arc;

use hier_config_codecs::render_tree;
use hier_config_core::Platform;
use hier_config_ir::{NeutralConfig, RenderMode, redact_secret_line};
use hier_config_questions::{
    AuditReport, ControlPlaneSecurityQuestion, EpistemicVerdict, HeaderConstraint,
    LazySnapshotStats, NetworkAuditSuite, NodeTarget, Packet, PolicyPathReport,
    ResiliencyScannerQuestion, SiteSymmetryQuestion, UnknownsLedger, UnknownsLedgerQuestion,
};
use hier_config_viz::{
    GraphOptions, GroupBy, LARGE_FLEET_FOLD_THRESHOLD, LayoutMode, Lens, VisualGraph,
    build_base_device_nodes, build_lazy_overview_graph, build_visual_graph_from_cached,
};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::assertions::{AssertionsResponse, evaluate_assertions_scoped};
use crate::auth::{Capability, Principal};
use crate::datasets::{DatasetCatalogEntry, DatasetKind, PresetQuery};
use crate::diagnostics::DiagnosticsSink;
use crate::error::ServerError;
use crate::questions::{dispatch_question, expand_node_patterns};
use crate::registry::{GraphCacheKey, SnapshotRegistry};
use crate::relationships::{RelationshipsResponse, build_relationships_scoped};
use crate::sarif::audit_report_to_sarif;

/// Summary of a loaded snapshot returned by `list_snapshots` and `snapshot_summary`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct SnapshotSummary {
    /// Canonical snapshot identifier.
    pub id: String,
    /// Source kind.
    pub kind: DatasetKind,
    /// Human-readable name.
    pub name: String,
    /// Optional description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Sorted list of device names in this snapshot.
    pub devices: Vec<String>,
    /// Number of end-host endpoints.
    pub host_count: usize,
    /// Lazy hydration statistics.
    pub stats: LazySnapshotStatsDto,
    /// Wall-clock milliseconds spent discovering/loading this snapshot.
    #[serde(default)]
    pub load_duration_ms: u64,
    /// Preset workbench queries (from JSON scenario `checks`).
    pub preset_queries: Vec<PresetQuery>,
    /// Monotonic server revision.
    pub revision: u64,
}

/// Serializable DTO for [`LazySnapshotStats`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct LazySnapshotStatsDto {
    /// Total registered devices in the snapshot.
    pub total_devices: usize,
    /// Devices hydrated into memory so far.
    pub hydrated_devices: usize,
    /// Tier 0 node-local queries served.
    pub tier0_queries: usize,
    /// Tier 1 neighborhood queries served.
    pub tier1_queries: usize,
    /// Tier 2 path-scoped queries served.
    pub tier2_queries: usize,
    /// Tier 3 fleet-wide queries served.
    pub tier3_queries: usize,
}

impl From<LazySnapshotStats> for LazySnapshotStatsDto {
    fn from(s: LazySnapshotStats) -> Self {
        Self {
            total_devices: s.total_devices,
            hydrated_devices: s.hydrated_devices,
            tier0_queries: s.tier0_queries,
            tier1_queries: s.tier1_queries,
            tier2_queries: s.tier2_queries,
            tier3_queries: s.tier3_queries,
        }
    }
}

/// Redacted 3-Ring device model + source CLI + Unknowns Ledger response.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct DeviceModelResponse {
    /// Snapshot ID.
    pub snapshot_id: String,
    /// Device hostname.
    pub device: String,
    /// Redacted Ring 1 `NeutralConfig` JSON (`SecretValue` fields always `"<REDACTED>"`).
    pub neutral: serde_json::Value,
    /// Redacted Ring 2 `VendorExtension` JSON, if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vendor_ext: Option<serde_json::Value>,
    /// Redacted Ring 3 `ResidualConfig` CLI lines.
    pub residual_lines: Vec<String>,
    /// Redacted source CLI lines (credentials scrubbed via `redact_secret_line`).
    pub source_cli_lines: Vec<String>,
    /// Epistemic verdict (`"proven"`, `"conditional"`, `"unverifiable"`).
    pub epistemic_verdict: String,
    /// Unknowns Ledger tabular rows.
    pub unknowns: serde_json::Value,
    /// Monotonic revision.
    pub revision: u64,
}

/// Request to translate a device's Ring 1 `NeutralConfig` to another vendor platform.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct TranslateDeviceRequest {
    /// Target vendor platform name (e.g., `"ARISTA_EOS"`, `"JUNIPER_JUNOS"`, `"CISCO_IOS"`).
    pub target_platform: String,
}

/// Result of cross-vendor `translate_to()` preview.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct TranslateDeviceResponse {
    /// Source device name.
    pub device: String,
    /// Target vendor platform.
    pub target_platform: String,
    /// Redacted rendered target CLI lines.
    pub rendered_lines: Vec<String>,
    /// Any warnings emitted during rendering.
    pub warnings: Vec<String>,
}

/// Request payload for `run_question`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
pub struct QuestionRequest {
    /// Question slug (e.g. `"routes"`, `"bgp_session_compatibility"`, `"interfaces"`).
    pub question: String,
    /// Optional node filter patterns.
    #[serde(default)]
    pub nodes: Vec<String>,
    /// Optional extra parameters (e.g. `{"vrf": "default", "prefix": "10.0.0.0/8"}`).
    #[serde(default)]
    pub params: serde_json::Value,
}

/// Response payload for `run_question`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct QuestionResponse {
    /// Question slug executed.
    pub question: String,
    /// Tabular [`AnswerTable`] serialized to JSON.
    pub table: serde_json::Value,
    /// Row count convenience field.
    pub row_count: usize,
    /// Epistemic verdict for the queried nodes.
    pub epistemic_verdict: String,
    /// Updated lazy hydration statistics.
    pub stats: LazySnapshotStatsDto,
    /// Monotonic server revision.
    pub revision: u64,
}

/// Request payload for concrete packet tracing (`trace_flow` and `policy_path`).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct TraceRequest {
    /// Starting device hostname.
    pub start_node: String,
    /// Optional starting VRF (defaults to `"default"`).
    #[serde(default)]
    pub start_vrf: Option<String>,
    /// Optional ingress interface name.
    #[serde(default)]
    pub start_interface: Option<String>,
    /// Source IPv4/IPv6 address.
    pub src_ip: String,
    /// Destination IPv4/IPv6 address.
    pub dst_ip: String,
    /// Protocol (`"tcp"`, `"udp"`, `"icmp"`, default `"tcp"`).
    #[serde(default = "default_tcp")]
    pub protocol: String,
    /// Destination L4 port (default `443` for TCP/UDP).
    #[serde(default = "default_port")]
    pub dst_port: u16,
}

fn default_tcp() -> String {
    "tcp".to_string()
}

const fn default_port() -> u16 {
    443
}

/// Audit suite evaluation response including both structured JSON and SARIF v2.1.0.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AuditSuiteResponse {
    /// Snapshot ID audited.
    pub snapshot_id: String,
    /// Whether all assertions passed.
    pub passed: bool,
    /// Structured [`AuditReport`] JSON.
    pub report: serde_json::Value,
    /// Standards-compliant SARIF v2.1.0 JSON document.
    pub sarif: serde_json::Value,
    /// Monotonic revision.
    pub revision: u64,
}

/// Serializable DTO for concrete packet tracing (`trace_flow`).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct TraceReportDto {
    /// `true` when at least one ECMP trace was accepted or delivered to subnet.
    pub accepted: bool,
    /// Epistemic verdict across traversed devices.
    pub epistemic_verdict: String,
    /// Concrete ECMP forwarding traces serialized to JSON.
    pub traces: serde_json::Value,
    /// Path-scoped Unknowns Ledger table.
    pub unknowns: serde_json::Value,
    /// Tabular traceroute representation.
    pub table: serde_json::Value,
}

/// Fleet Health Dashboard aggregate response.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct FleetHealthResponse {
    /// Snapshot ID.
    pub snapshot_id: String,
    /// Bonsai-style site symmetry cohorts & snowflakes.
    pub symmetry: serde_json::Value,
    /// Zero-config resiliency issues.
    pub resiliency_issues: serde_json::Value,
    /// Control-plane security posture findings.
    pub control_plane_findings: serde_json::Value,
    /// Fleet-wide unknowns summary table.
    pub unknowns_summary: serde_json::Value,
    /// Monotonic revision.
    pub revision: u64,
}

/// Request to create an ephemeral in-memory `StagedNetwork` what-if session.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
pub struct CreateStageRequest {
    /// Incremental vendor CLI patch snippets keyed by device name (`device -> cli_patch`).
    #[serde(default)]
    pub cli_patches: BTreeMap<String, String>,
    /// Full candidate CLI overrides keyed by device name (`device -> full_config`).
    #[serde(default)]
    pub full_configs: BTreeMap<String, String>,
    /// Pre-lowered `NeutralConfig` JSON overrides keyed by device name.
    #[serde(default)]
    pub neutral_overrides: BTreeMap<String, serde_json::Value>,
}

/// Metadata returned when creating an ephemeral stage session.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct StageCreatedResponse {
    /// Stage session ID.
    pub stage_id: String,
    /// Parent snapshot ID.
    pub snapshot_id: String,
    /// Devices modified in this stage.
    pub scope_nodes: Vec<String>,
    /// Monotonic revision.
    pub revision: u64,
}

/// Differential reachability response for a staged what-if session.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct StageDiffResponse {
    /// Stage ID.
    pub stage_id: String,
    /// Total changed flow equivalence classes.
    pub changed_flow_count: usize,
    /// Number of flow classes that regressed (accepted -> dropped).
    pub dropped_count: usize,
    /// Number of newly exposed flow classes (dropped -> accepted).
    pub added_count: usize,
    /// Concrete regressed flows.
    pub regressions: Vec<FlowChangeDto>,
    /// Concrete newly exposed flows.
    pub exposures: Vec<FlowChangeDto>,
}

/// Serializable DTO for a changed flow equivalence class.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct FlowChangeDto {
    /// Originating location.
    pub start_location: String,
    /// Concrete witness flow description.
    pub flow: String,
    /// Baseline disposition.
    pub reference_disposition: String,
    /// Staged candidate disposition.
    pub candidate_disposition: String,
}

/// Closed-loop vendor CLI remediation + rollback plan for one staged device.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct DeviceRemediationDto {
    /// Device hostname.
    pub device: String,
    /// Minimal redacted remediation CLI commands.
    pub remediation_lines: Vec<String>,
    /// Minimal redacted rollback CLI commands.
    pub rollback_lines: Vec<String>,
}

/// Aggregated remediation response for a staged what-if session.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct StageRemediationResponse {
    /// Stage ID.
    pub stage_id: String,
    /// Per-device remediation and rollback plans.
    pub devices: Vec<DeviceRemediationDto>,
}

/// Transport-agnostic service facade enforcing [`Principal`] capabilities
/// and `SecretValue` redaction across REST, Leptos UI, and MCP.
#[derive(Debug, Clone)]
pub struct ApplicationService {
    registry: Arc<SnapshotRegistry>,
    diagnostics: Arc<DiagnosticsSink>,
}

impl ApplicationService {
    /// Creates a new [`ApplicationService`] backed by `registry` with diagnostics disabled.
    pub fn new(registry: Arc<SnapshotRegistry>) -> Self {
        Self {
            registry,
            diagnostics: Arc::new(DiagnosticsSink::disabled()),
        }
    }

    /// Creates a new [`ApplicationService`] backed by `registry` and a live [`DiagnosticsSink`].
    pub const fn with_diagnostics(
        registry: Arc<SnapshotRegistry>,
        diagnostics: Arc<DiagnosticsSink>,
    ) -> Self {
        Self {
            registry,
            diagnostics,
        }
    }

    /// Returns the attached [`DiagnosticsSink`].
    pub fn diagnostics(&self) -> &DiagnosticsSink {
        &self.diagnostics
    }

    /// Lists all discoverable `examples/` and `testdata/scenarios/native/*.json` datasets.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::Forbidden`] if `principal` lacks [`Capability::ReadOnly`].
    pub fn list_datasets(
        &self,
        principal: &Principal,
    ) -> Result<Vec<DatasetCatalogEntry>, ServerError> {
        principal.require(Capability::ReadOnly)?;
        Ok(self.registry.list_catalog())
    }

    /// Loads a catalog dataset on demand (`example:<dir>`, `scenario:<stem>`, or `repo:<subpath>`).
    ///
    /// # Errors
    ///
    /// Returns [`ServerError`] on insufficient permissions, sandbox violation, or parse failure.
    pub fn load_dataset(
        &self,
        principal: &Principal,
        dataset_id: &str,
    ) -> Result<SnapshotSummary, ServerError> {
        principal.require(Capability::ReadOnly)?;
        let ds = self.registry.load_catalog_dataset(dataset_id)?;
        Ok(self.build_summary(&ds))
    }

    /// Loads a generic local config directory validated against the configured sandbox allowlist.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError`] on insufficient permissions, sandbox violation, or parse failure.
    pub fn load_directory(
        &self,
        principal: &Principal,
        path: &str,
        id_override: Option<String>,
        name_override: Option<String>,
    ) -> Result<SnapshotSummary, ServerError> {
        principal.require(Capability::ReadOnly)?;
        let ds = self
            .registry
            .load_directory(path, id_override, name_override)?;
        Ok(self.build_summary(&ds))
    }

    /// Lists all currently loaded snapshots.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::Forbidden`] if `principal` lacks [`Capability::ReadOnly`].
    pub fn list_snapshots(
        &self,
        principal: &Principal,
    ) -> Result<Vec<SnapshotSummary>, ServerError> {
        principal.require(Capability::ReadOnly)?;
        Ok(self
            .registry
            .list_loaded()
            .into_iter()
            .map(|ds| self.build_summary(&ds))
            .collect())
    }

    fn read_dataset(
        &self,
        principal: &Principal,
        id: &str,
    ) -> Result<Arc<crate::datasets::LoadedDataset>, ServerError> {
        principal.require(Capability::ReadOnly)?;
        self.registry.get(id)
    }

    /// Returns detailed summary and preset queries for snapshot `id`.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::NotFound`] if `id` is not loaded.
    pub fn snapshot_summary(
        &self,
        principal: &Principal,
        id: &str,
    ) -> Result<SnapshotSummary, ServerError> {
        let ds = self.read_dataset(principal, id)?;
        Ok(self.build_summary(&ds))
    }

    /// Returns live [`LazySnapshotStatsDto`] for snapshot `id`.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::NotFound`] if `id` is not loaded.
    pub fn lazy_stats(
        &self,
        principal: &Principal,
        id: &str,
    ) -> Result<LazySnapshotStatsDto, ServerError> {
        Ok(self.read_dataset(principal, id)?.lazy_stats().into())
    }

    /// Lists sorted device names in snapshot `id`.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::NotFound`] if `id` is not loaded.
    pub fn list_devices(
        &self,
        principal: &Principal,
        id: &str,
    ) -> Result<Vec<String>, ServerError> {
        Ok(self.read_dataset(principal, id)?.device_names())
    }

    /// Lists device names in snapshot `id` with optional substring search (`q`) and pagination.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::NotFound`] if `id` is not loaded.
    pub fn list_devices_filtered(
        &self,
        principal: &Principal,
        id: &str,
        q: Option<&str>,
        offset: usize,
        limit: Option<usize>,
    ) -> Result<Vec<String>, ServerError> {
        let ds = self.read_dataset(principal, id)?;
        let needle = q
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);
        let mut names: Vec<String> = ds
            .device_names()
            .into_iter()
            .filter(|name| {
                needle
                    .as_deref()
                    .is_none_or(|n| name.to_ascii_lowercase().contains(n))
            })
            .skip(offset)
            .collect();
        if let Some(max) = limit {
            names.truncate(max);
        }
        Ok(names)
    }

    /// Returns the redacted 3-Ring device model, redacted source CLI, and Unknowns Ledger.
    ///
    /// Hydrates **only** the requested device on demand (never the full 4,600-device fleet).
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::NotFound`] if snapshot or device does not exist.
    pub fn get_device_model(
        &self,
        principal: &Principal,
        snapshot_id: &str,
        device_name: &str,
    ) -> Result<DeviceModelResponse, ServerError> {
        let ds = self.read_dataset(principal, snapshot_id)?;
        let rev = self.registry.revision();
        if let Some(cached) = self
            .registry
            .get_cached_device_model(snapshot_id, rev, device_name)
        {
            return Ok((*cached).clone());
        }
        let dev = ds.hydrate_single_device(device_name)?;

        // Always serialize with `include_secrets = false` so SecretValue is `"<REDACTED>"`.
        let redacted_json = dev.to_json(false).map_err(|err| {
            ServerError::Internal(format!("device JSON serialization failed: {err}"))
        })?;
        let parsed: serde_json::Value = serde_json::from_str(&redacted_json)
            .map_err(|err| ServerError::Internal(err.to_string()))?;

        let neutral = parsed
            .get("neutral")
            .cloned()
            .unwrap_or_else(|| serde_json::json!({}));
        let vendor_ext = parsed.get("vendor_ext").cloned();

        let residual_lines = redacted_tree_lines(&dev.residual.tree);

        let source_cli_lines: Vec<String> = ds
            .read_raw_source(device_name)
            .map_or_else(Vec::new, |raw| {
                raw.lines().map(redact_secret_line).collect()
            });

        let scoped_snap = ds.build_scoped_snapshot(&[device_name.to_string()])?;
        let ledger = UnknownsLedger::from_device(&scoped_snap, device_name);
        let unknowns_table = UnknownsLedgerQuestion::new()
            .with_nodes([device_name.to_string()])
            .execute(&scoped_snap);
        let unknowns = to_json_val(&unknowns_table)?;

        let resp = DeviceModelResponse {
            snapshot_id: snapshot_id.to_string(),
            device: device_name.to_string(),
            neutral,
            vendor_ext,
            residual_lines,
            source_cli_lines,
            epistemic_verdict: format_verdict(ledger.verdict).to_string(),
            unknowns,
            revision: rev,
        };
        self.registry.put_cached_device_model(
            snapshot_id.to_string(),
            rev,
            device_name.to_string(),
            Arc::new(resp.clone()),
        );
        Ok(resp)
    }

    /// Renders a device's Ring 1 `NeutralConfig` into a target vendor platform's CLI.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError`] if device or target platform is invalid.
    pub fn translate_device(
        &self,
        principal: &Principal,
        snapshot_id: &str,
        device_name: &str,
        req: &TranslateDeviceRequest,
    ) -> Result<TranslateDeviceResponse, ServerError> {
        let ds = self.read_dataset(principal, snapshot_id)?;
        let target = parse_platform_name(&req.target_platform)?;
        let dev = ds.hydrate_single_device(device_name)?;
        let rendered = render_tree(&dev, target, RenderMode::AuditDropResidual)
            .map_err(|err| ServerError::BadRequest(format!("translation failed: {err}")))?;
        let rendered_lines = redacted_tree_lines(&rendered.tree);
        let warnings: Vec<String> = if rendered.dropped_residual.is_some() {
            vec![
                "Unmodeled residual lines were dropped during cross-vendor translation".to_string(),
            ]
        } else {
            Vec::new()
        };

        Ok(TranslateDeviceResponse {
            device: device_name.to_string(),
            target_platform: req.target_platform.clone(),
            rendered_lines,
            warnings,
        })
    }

    /// Executes a named verification question against snapshot `snapshot_id`.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::BadRequest`] for unknown questions or invalid parameters.
    pub fn run_question(
        &self,
        principal: &Principal,
        snapshot_id: &str,
        req: &QuestionRequest,
    ) -> Result<QuestionResponse, ServerError> {
        let ds = self.read_dataset(principal, snapshot_id)?;
        let net = &*ds.network;
        let table = dispatch_question(&ds, &req.question, &req.nodes, &req.params)?;
        let row_count = table.rows().len();
        let table_json = to_json_val(&table)?;
        let verdict = if ds.is_large_lazy_fleet() {
            EpistemicVerdict::Conditional
        } else {
            let expanded_nodes = if req.nodes.is_empty() {
                Vec::new()
            } else {
                ds.snapshot().map_or_else(
                    |_| req.nodes.clone(),
                    |snap| expand_node_patterns(&snap, &req.nodes),
                )
            };
            net.hygiene()
                .unknowns_verdict(expanded_nodes)
                .unwrap_or(EpistemicVerdict::Proven)
        };

        Ok(QuestionResponse {
            question: req.question.clone(),
            table: table_json,
            row_count,
            epistemic_verdict: format_verdict(verdict).to_string(),
            stats: ds.lazy_stats().into(),
            revision: self.registry.revision(),
        })
    }

    /// Evaluates structured pass/fail assertions (built-in fleet health & hygiene,
    /// scenario-defined checks, and optional custom `NetworkAuditSuite` JSON) with
    /// failing assertions sorted FIRST.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError`] if snapshot is missing or custom suite JSON is invalid.
    pub fn evaluate_assertions(
        &self,
        principal: &Principal,
        snapshot_id: &str,
        custom_suite: Option<&serde_json::Value>,
    ) -> Result<AssertionsResponse, ServerError> {
        self.evaluate_assertions_scoped(principal, snapshot_id, custom_suite, &[])
    }

    /// Evaluates structured pass/fail assertions optionally scoped to `scope_nodes`.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError`] if snapshot is missing, scope matches nothing, or suite JSON is invalid.
    pub fn evaluate_assertions_scoped(
        &self,
        principal: &Principal,
        snapshot_id: &str,
        custom_suite: Option<&serde_json::Value>,
        scope_nodes: &[String],
    ) -> Result<AssertionsResponse, ServerError> {
        let ds = self.read_dataset(principal, snapshot_id)?;
        let rev = self.registry.revision();
        let cacheable = custom_suite.is_none() && scope_nodes.is_empty();
        if cacheable && let Some(cached) = self.registry.get_cached_assertions(snapshot_id, rev) {
            return Ok((*cached).clone());
        }
        let resp = evaluate_assertions_scoped(&ds, custom_suite, scope_nodes, rev)?;
        if cacheable {
            self.registry.put_cached_assertions(
                snapshot_id.to_string(),
                rev,
                Arc::new(resp.clone()),
            );
        }
        Ok(resp)
    }

    /// Returns rich relationship details (L3, BGP, OSPF, IS-IS, L2, STP, VLANs, LAG,
    /// VXLAN, and endpoint ACL/NAT/zone security policies) with down/mismatched
    /// relationships sorted FIRST.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError`] if snapshot is missing or hydration fails.
    pub fn get_relationships(
        &self,
        principal: &Principal,
        snapshot_id: &str,
    ) -> Result<RelationshipsResponse, ServerError> {
        self.get_relationships_scoped(principal, snapshot_id, None)
    }

    /// Returns rich relationship details optionally scoped by a device/substring filter `query`
    /// so large lazy fleets hydrate only the matched neighborhood.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError`] if snapshot is missing or hydration fails.
    pub fn get_relationships_scoped(
        &self,
        principal: &Principal,
        snapshot_id: &str,
        query: Option<&str>,
    ) -> Result<RelationshipsResponse, ServerError> {
        let ds = self.read_dataset(principal, snapshot_id)?;
        let rev = self.registry.revision();
        let scope_key = query.map_or_else(String::new, |q| q.trim().to_ascii_lowercase());
        if let Some(cached) =
            self.registry
                .get_cached_relationships_scoped(snapshot_id, rev, &scope_key)
        {
            return Ok((*cached).clone());
        }
        let resp = build_relationships_scoped(&ds, query, rev)?;
        self.registry.put_cached_relationships_scoped(
            snapshot_id.to_string(),
            rev,
            scope_key,
            Arc::new(resp.clone()),
        );
        Ok(resp)
    }

    fn prepare_trace(
        &self,
        principal: &Principal,
        snapshot_id: &str,
        req: &TraceRequest,
    ) -> Result<(Arc<crate::datasets::LoadedDataset>, NodeTarget, Packet), ServerError> {
        let ds = self.read_dataset(principal, snapshot_id)?;
        Ok((ds, build_node_target(req), build_packet(req)?))
    }

    /// Traces a concrete packet through snapshot `snapshot_id`.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError`] on invalid IP/protocol or missing snapshot.
    pub fn trace_flow(
        &self,
        principal: &Principal,
        snapshot_id: &str,
        req: &TraceRequest,
    ) -> Result<TraceReportDto, ServerError> {
        let (ds, target, packet) = self.prepare_trace(principal, snapshot_id, req)?;
        let report = ds
            .network
            .trace(target, packet)
            .map_err(|err| ServerError::BadRequest(err.to_string()))?;
        Ok(TraceReportDto {
            accepted: report.accepted,
            epistemic_verdict: format_verdict(report.verdict).to_string(),
            traces: to_json_val(&report.traces)?,
            unknowns: to_json_val(&report.unknowns)?,
            table: to_json_val(&report.table)?,
        })
    }

    /// Computes firewall policy-path awareness (enforcement points, pre/post-NAT 5-tuples,
    /// asymmetric return detection) for a concrete packet.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError`] on invalid packet parameters or missing snapshot.
    pub fn policy_path(
        &self,
        principal: &Principal,
        snapshot_id: &str,
        req: &TraceRequest,
    ) -> Result<PolicyPathReport, ServerError> {
        let (ds, target, packet) = self.prepare_trace(principal, snapshot_id, req)?;
        ds.network
            .policy_path(target, packet)
            .map_err(|err| ServerError::BadRequest(err.to_string()))
    }

    /// Runs a declarative [`NetworkAuditSuite`] JSON policy and returns both
    /// structured findings and a SARIF v2.1.0 document.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::BadRequest`] if the audit suite JSON is invalid.
    pub fn run_audit_suite(
        &self,
        principal: &Principal,
        snapshot_id: &str,
        suite_json: &str,
    ) -> Result<AuditSuiteResponse, ServerError> {
        let ds = self.read_dataset(principal, snapshot_id)?;
        let suite = NetworkAuditSuite::from_json(suite_json)
            .map_err(|err| ServerError::BadRequest(format!("invalid audit suite JSON: {err}")))?;
        let report: AuditReport = ds
            .network
            .audit(&suite)
            .map_err(|err| ServerError::BadRequest(err.to_string()))?;
        let sarif = audit_report_to_sarif(snapshot_id, &report);
        let report_val = to_json_val(&report)?;

        Ok(AuditSuiteResponse {
            snapshot_id: snapshot_id.to_string(),
            passed: report.failed_count == 0,
            report: report_val,
            sarif,
            revision: self.registry.revision(),
        })
    }

    fn scoped_snapshot_and_topology(
        &self,
        ds: &crate::datasets::LoadedDataset,
        snapshot_id: &str,
        rev: u64,
        scope_key: &str,
        build_snap: impl FnOnce() -> Result<Arc<hier_config_topology::NetworkSnapshot>, ServerError>,
    ) -> Result<Arc<crate::registry::ScopedTopologyEntry>, ServerError> {
        if let Some(cached) = self
            .registry
            .get_cached_scoped_topology(snapshot_id, rev, scope_key)
        {
            return Ok(cached);
        }
        let snap = build_snap()?;
        let topo = Arc::new(snap.synthesize());
        let mut base_nodes_vec = build_base_device_nodes(&snap);
        for node in &mut base_nodes_vec {
            if node.platform.is_none() {
                node.platform = ds
                    .device_graph_summary(&node.id)
                    .and_then(|s| s.platform.clone())
                    .or_else(|| {
                        ds.lazy_files
                            .get(&node.id)
                            .map(|e| format!("{:?}", e.platform))
                    });
            }
        }
        let base_nodes = Arc::new(base_nodes_vec);
        let entry = Arc::new((snap, topo, base_nodes));
        self.registry.put_cached_scoped_topology(
            snapshot_id.to_string(),
            rev,
            scope_key.to_string(),
            Arc::clone(&entry),
        );
        Ok(entry)
    }

    /// Projects snapshot `snapshot_id` into a [`VisualGraph`] using `hier_config_viz`.
    ///
    /// Uses the [`SnapshotRegistry`] cache for `< 5 ms` repeated requests, builds a
    /// zero-hydration folded cohort overview for large lazy fleets (`> 120` devices),
    /// and hydrates **only** the focused Cone-of-Influence or expanded cohort on drill-down.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError`] if snapshot is missing or hydration fails.
    pub fn get_graph(
        &self,
        principal: &Principal,
        snapshot_id: &str,
        opts: &GraphOptions,
    ) -> Result<VisualGraph, ServerError> {
        let ds = self.read_dataset(principal, snapshot_id)?;
        let rev = self.registry.revision();
        let cache_key = GraphCacheKey {
            snapshot_id: snapshot_id.to_string(),
            revision: rev,
            lens: opts.lens.as_str().to_string(),
            group_by: opts.group_by.as_str().to_string(),
            layout_mode: opts.layout_mode.map(|m| m.as_str().to_string()),
            include_mgmt: opts.include_mgmt,
            fold: opts.fold_symmetry,
            expand_cohort: opts.expand_cohort.clone(),
            node_regex: opts.node_regex.clone(),
            cohort_regex: opts.cohort_regex.clone(),
            expand_all: opts.expand_all,
            coi_nodes: opts.coi_nodes.clone(),
            coi_hops: opts.coi_hops,
        };
        if let Some(cached) = self.registry.get_cached_graph(&cache_key) {
            return Ok((*cached).clone());
        }

        let total_devices = ds.device_count();
        let node_regex = opts
            .node_regex
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let graph = if !ds.lazy_files.is_empty() && node_regex.is_some() {
            // Custom regex filter on a lazy fleet: hydrate ONLY matching devices in parallel (no 100-device cap).
            let pat = node_regex.unwrap_or_default();
            let scope_key = format!("node_regex:{pat}");
            let entry =
                self.scoped_snapshot_and_topology(&ds, snapshot_id, rev, &scope_key, || {
                    let matched = ds.match_devices_regex(pat);
                    ds.build_scoped_snapshot_for_topology(&matched)
                        .map(Arc::new)
                })?;
            let expanded_opts = GraphOptions {
                expand_all: true,
                fold_symmetry: false,
                ..opts.clone()
            };
            let mut g =
                build_visual_graph_from_cached(&entry.0, &entry.1, Some(&entry.2), &expanded_opts);
            g.stats.total_devices = total_devices;
            g
        } else if !ds.lazy_files.is_empty() && !opts.coi_nodes.is_empty() {
            // Scoped CoI drill-down on a lazy repo: hydrate ONLY focused device + 1-2 hop neighbors.
            let scope_key = format!("coi:{}:{}", opts.coi_nodes.join(","), opts.coi_hops);
            let entry =
                self.scoped_snapshot_and_topology(&ds, snapshot_id, rev, &scope_key, || {
                    let scoped_names = ds.expand_lazy_coi(&opts.coi_nodes, opts.coi_hops, 24);
                    ds.build_scoped_snapshot_for_topology(&scoped_names)
                        .map(Arc::new)
                })?;
            let mut g = build_visual_graph_from_cached(&entry.0, &entry.1, Some(&entry.2), opts);
            g.stats.total_devices = total_devices;
            g
        } else if !ds.lazy_files.is_empty()
            && let Some(cohort_id) = opts.expand_cohort.as_deref()
        {
            // Cohort click drill-down on a lazy fleet: hydrate ALL members of that cohort in parallel (no 100-device wall).
            let scope_key = format!(
                "cohort:{cohort_id}:{}",
                opts.cohort_regex.as_deref().unwrap_or("")
            );
            let entry =
                self.scoped_snapshot_and_topology(&ds, snapshot_id, rev, &scope_key, || {
                    let members = ds.cohort_members(cohort_id, opts.cohort_regex.as_deref(), None);
                    ds.build_scoped_snapshot_for_topology(&members)
                        .map(Arc::new)
                })?;
            let expanded_opts = GraphOptions {
                expand_cohort: None,
                expand_all: true,
                fold_symmetry: false,
                ..opts.clone()
            };
            let mut g =
                build_visual_graph_from_cached(&entry.0, &entry.1, Some(&entry.2), &expanded_opts);
            g.stats.total_devices = total_devices;
            g
        } else if !ds.lazy_files.is_empty()
            && !opts.expand_all
            && (total_devices > LARGE_FLEET_FOLD_THRESHOLD
                || opts
                    .cohort_regex
                    .as_deref()
                    .is_some_and(|s| !s.trim().is_empty()))
        {
            // Large lazy fleet overview (or custom regex cohorts): 0 devices hydrated, compact cohort cards in < 10 ms!
            let summaries = ds.lazy_device_summaries();
            build_lazy_overview_graph(&summaries, opts)
        } else {
            let entry =
                self.scoped_snapshot_and_topology(&ds, snapshot_id, rev, "__full__", || {
                    ds.snapshot()
                })?;
            build_visual_graph_from_cached(&entry.0, &entry.1, Some(&entry.2), opts)
        };

        self.registry
            .put_cached_graph(cache_key, Arc::new(graph.clone()));
        Ok(graph)
    }

    /// Computes Fleet Health Dashboard aggregates (`SiteSymmetryReport`, `ResiliencyIssue`s,
    /// `ControlPlaneSecurityFinding`s, and unknowns summary).
    ///
    /// # Errors
    ///
    /// Returns [`ServerError`] if snapshot is missing or evaluation fails.
    pub fn fleet_health(
        &self,
        principal: &Principal,
        snapshot_id: &str,
    ) -> Result<FleetHealthResponse, ServerError> {
        let ds = self.read_dataset(principal, snapshot_id)?;
        let rev = self.registry.revision();
        if let Some(cached) = self.registry.get_cached_fleet_health(snapshot_id, rev) {
            return Ok((*cached).clone());
        }

        let resp = if ds.is_large_lazy_fleet() {
            build_lazy_fleet_health(snapshot_id, &ds, rev)
        } else {
            let snap = ds.snapshot()?;
            let dp = ds.dataplane()?;
            let symmetry = SiteSymmetryQuestion::new().execute(&snap);
            let resiliency = ResiliencyScannerQuestion::new().execute(&dp);
            let cp_sec = ControlPlaneSecurityQuestion::new().execute(&snap);
            let unknowns = UnknownsLedgerQuestion::new().execute(&snap);

            let symmetry_json = serde_json::json!({
                "total_devices": symmetry.total_devices,
                "total_sites": symmetry.total_sites,
                "compression_ratio": symmetry.compression_ratio,
                "cohorts": symmetry.cohorts.iter().map(|c| serde_json::json!({
                    "cohort_id": c.cohort_id,
                    "fingerprint_hex": c.fingerprint_hex,
                    "canonical_site": c.canonical_site,
                    "members": c.members,
                    "device_count_per_site": c.device_count_per_site,
                    "is_snowflake": c.is_snowflake,
                })).collect::<Vec<_>>(),
                "snowflakes": symmetry.snowflakes.iter().map(|sf| serde_json::json!({
                    "site": sf.site,
                    "cohort_id": sf.cohort_id,
                    "fingerprint_hex": format!("{:032x}", sf.fingerprint),
                    "nearest_cohort": sf.nearest_cohort,
                    "nearest_canonical_site": sf.nearest_canonical_site,
                    "similarity": sf.similarity,
                    "missing_features": sf.missing_features,
                    "extra_features": sf.extra_features,
                })).collect::<Vec<_>>(),
            });

            FleetHealthResponse {
                snapshot_id: snapshot_id.to_string(),
                symmetry: symmetry_json,
                resiliency_issues: to_json_val(&resiliency)?,
                control_plane_findings: to_json_val(&cp_sec)?,
                unknowns_summary: to_json_val(&unknowns)?,
                revision: rev,
            }
        };

        self.registry
            .put_cached_fleet_health(snapshot_id.to_string(), rev, Arc::new(resp.clone()));
        Ok(resp)
    }

    /// Creates an ephemeral in-memory `StagedNetwork` what-if session (requires [`Capability::Mutate`]).
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::Forbidden`] under `--read-only` or `ReadOnly` principals,
    /// or [`ServerError::BadRequest`] if patches fail to parse.
    pub fn create_stage(
        &self,
        principal: &Principal,
        snapshot_id: &str,
        req: &CreateStageRequest,
    ) -> Result<StageCreatedResponse, ServerError> {
        principal.require(Capability::Mutate)?;
        let ds = self.registry.get(snapshot_id)?;
        let (staged, scope_nodes) = if !req.cli_patches.is_empty() {
            let scope: Vec<String> = req.cli_patches.keys().cloned().collect();
            let s = ds
                .network
                .stage_cli(req.cli_patches.clone())
                .map_err(|err| ServerError::BadRequest(err.to_string()))?;
            (s, scope)
        } else if !req.full_configs.is_empty() {
            let scope: Vec<String> = req.full_configs.keys().cloned().collect();
            let s = ds
                .network
                .stage(req.full_configs.clone())
                .map_err(|err| ServerError::BadRequest(err.to_string()))?;
            (s, scope)
        } else if !req.neutral_overrides.is_empty() {
            let mut overrides = BTreeMap::new();
            for (name, val) in &req.neutral_overrides {
                let neutral: NeutralConfig =
                    serde_json::from_value(val.clone()).map_err(|err| {
                        ServerError::BadRequest(format!(
                            "invalid neutral override for '{name}': {err}"
                        ))
                    })?;
                overrides.insert(
                    name.clone(),
                    hier_config_ir::DeviceConfig::from_neutral(neutral),
                );
            }
            let scope: Vec<String> = overrides.keys().cloned().collect();
            let s = ds
                .network
                .stage_neutral(overrides)
                .map_err(|err| ServerError::BadRequest(err.to_string()))?;
            (s, scope)
        } else {
            return Err(ServerError::BadRequest(
                "create_stage requires at least one entry in cli_patches, full_configs, or neutral_overrides"
                    .to_string(),
            ));
        };

        let session = self
            .registry
            .insert_stage(snapshot_id.to_string(), staged, scope_nodes)?;
        Ok(StageCreatedResponse {
            stage_id: session.id,
            snapshot_id: session.snapshot_id,
            scope_nodes: session.scope_nodes,
            revision: self.registry.revision(),
        })
    }

    /// Computes symbolic differential reachability for an active ephemeral stage session.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::NotFound`] if the stage does not exist or expired.
    pub fn stage_diff_reachability(
        &self,
        principal: &Principal,
        snapshot_id: &str,
        stage_id: &str,
    ) -> Result<StageDiffResponse, ServerError> {
        principal.require(Capability::ReadOnly)?;
        let session = self.registry.get_stage(snapshot_id, stage_id)?;
        let diff = session
            .staged
            .diff_reachability(HeaderConstraint::default())
            .map_err(|err| ServerError::Internal(err.to_string()))?;

        let map_rec = |r: hier_config_questions::FlowChangeRecord| FlowChangeDto {
            start_location: r.start_location,
            flow: r.flow,
            reference_disposition: r.reference_disposition,
            candidate_disposition: r.candidate_disposition,
        };

        Ok(StageDiffResponse {
            stage_id: stage_id.to_string(),
            changed_flow_count: diff.changed_flow_count,
            dropped_count: diff.dropped_count,
            added_count: diff.added_count,
            regressions: diff.regressions.into_iter().map(map_rec).collect(),
            exposures: diff.exposures.into_iter().map(map_rec).collect(),
        })
    }

    /// Generates redacted minimal vendor CLI remediation and rollback plans for a stage.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::NotFound`] if the stage does not exist or expired.
    pub fn stage_remediation(
        &self,
        principal: &Principal,
        snapshot_id: &str,
        stage_id: &str,
    ) -> Result<StageRemediationResponse, ServerError> {
        principal.require(Capability::ReadOnly)?;
        let session = self.registry.get_stage(snapshot_id, stage_id)?;
        let workflows = session
            .staged
            .remediations()
            .map_err(|err| ServerError::Internal(err.to_string()))?;

        let mut devices = Vec::with_capacity(workflows.len());
        for (name, wf) in workflows {
            let rem = wf
                .remediation_config()
                .map_err(|err| ServerError::Internal(err.to_string()))?;
            let rb = wf
                .rollback_config()
                .map_err(|err| ServerError::Internal(err.to_string()))?;
            devices.push(DeviceRemediationDto {
                device: name,
                remediation_lines: redacted_tree_lines(rem),
                rollback_lines: redacted_tree_lines(rb),
            });
        }

        Ok(StageRemediationResponse {
            stage_id: stage_id.to_string(),
            devices,
        })
    }

    /// Deletes an ephemeral stage session (requires [`Capability::Mutate`]).
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::Forbidden`] or [`ServerError::NotFound`].
    pub fn delete_stage(
        &self,
        principal: &Principal,
        snapshot_id: &str,
        stage_id: &str,
    ) -> Result<(), ServerError> {
        principal.require(Capability::Mutate)?;
        self.registry.remove_stage(snapshot_id, stage_id)
    }

    fn build_summary(&self, ds: &crate::datasets::LoadedDataset) -> SnapshotSummary {
        SnapshotSummary {
            id: ds.id.clone(),
            kind: ds.kind,
            name: ds.name.clone(),
            description: ds.description.clone(),
            devices: ds.device_names(),
            host_count: ds.hosts.len(),
            stats: ds.lazy_stats().into(),
            load_duration_ms: ds.load_duration_ms,
            preset_queries: ds.preset_queries.clone(),
            revision: self.registry.revision(),
        }
    }
}

pub(crate) fn to_json_val<T: Serialize>(val: &T) -> Result<serde_json::Value, ServerError> {
    serde_json::to_value(val).map_err(|err| ServerError::Internal(err.to_string()))
}

fn redacted_tree_lines(tree: &hier_config_core::Tree) -> Vec<String> {
    tree.dump_simple(false)
        .into_iter()
        .map(|line| redact_secret_line(&line))
        .collect()
}

const fn format_verdict(verdict: EpistemicVerdict) -> &'static str {
    match verdict {
        EpistemicVerdict::Proven => "proven",
        EpistemicVerdict::Conditional => "conditional",
        EpistemicVerdict::Unverifiable => "unverifiable",
    }
}

fn build_node_target(req: &TraceRequest) -> NodeTarget {
    if let Some(iface) = &req.start_interface {
        NodeTarget::interface(req.start_node.clone(), iface.clone())
    } else if let Some(vrf) = &req.start_vrf {
        NodeTarget::from((req.start_node.as_str(), vrf.as_str()))
    } else {
        NodeTarget::from(req.start_node.as_str())
    }
}

fn build_packet(req: &TraceRequest) -> Result<Packet, ServerError> {
    let proto = req.protocol.trim().to_ascii_lowercase();
    match proto.as_str() {
        "tcp" => Packet::tcp(req.src_ip.as_str(), req.dst_ip.as_str(), req.dst_port),
        "udp" => Packet::udp(req.src_ip.as_str(), req.dst_ip.as_str(), req.dst_port),
        "icmp" => Packet::icmp(req.src_ip.as_str(), req.dst_ip.as_str()),
        other => {
            return Err(ServerError::BadRequest(format!(
                "unsupported packet protocol '{other}' (expected tcp, udp, or icmp)"
            )));
        }
    }
    .map_err(|err| ServerError::BadRequest(err.to_string()))
}

fn parse_platform_name(raw: &str) -> Result<Platform, ServerError> {
    raw.trim().parse::<Platform>().map_err(|_| {
        ServerError::BadRequest(format!(
            "unsupported target platform '{}'",
            raw.trim().to_ascii_uppercase()
        ))
    })
}

fn parse_param_or_default<T>(raw: Option<&str>, default: T) -> Result<T, ServerError>
where
    T: std::str::FromStr,
    T::Err: std::fmt::Display,
{
    match raw {
        None | Some("") => Ok(default),
        Some(s) => s
            .parse::<T>()
            .map_err(|err| ServerError::BadRequest(err.to_string())),
    }
}

/// Parses a `Lens` from an optional query string parameter (defaulting to `Lens::L3Routing`).
///
/// # Errors
///
/// Returns [`ServerError::BadRequest`] if the lens string is unknown.
pub fn parse_lens_param(raw: Option<&str>) -> Result<Lens, ServerError> {
    parse_param_or_default(raw, Lens::L3Routing)
}

/// Parses a `GroupBy` from an optional query string parameter (defaulting to `GroupBy::ArchitecturalLayer`).
///
/// Supports `architectural_layer`, `site_pod`, `bgp_asn`, `mlag_vpc`, `l2_domain`, `vrf`,
/// `connected_component`, and legacy alias `bgp_as_vrf`.
///
/// # Errors
///
/// Returns [`ServerError::BadRequest`] if the `group_by` string is unknown.
pub fn parse_group_by_param(raw: Option<&str>) -> Result<GroupBy, ServerError> {
    parse_param_or_default(raw, GroupBy::ArchitecturalLayer)
}

/// Parses an optional [`LayoutMode`] from a query string parameter.
///
/// Treats `None`, `""`, and `"auto"` as `Ok(None)` (auto-selecting `OrganicClustered` for `> 30`
/// nodes and `Hierarchical` for `<= 30` nodes).
///
/// # Errors
///
/// Returns [`ServerError::BadRequest`] if the layout string is unknown.
pub fn parse_layout_mode_param(raw: Option<&str>) -> Result<Option<LayoutMode>, ServerError> {
    match raw.map(str::trim) {
        None | Some("") => Ok(None),
        Some(s) if s.eq_ignore_ascii_case("auto") => Ok(None),
        Some(s) => s
            .parse::<LayoutMode>()
            .map(Some)
            .map_err(|err| ServerError::BadRequest(err.to_string())),
    }
}

fn build_lazy_fleet_health(
    snapshot_id: &str,
    ds: &crate::datasets::LoadedDataset,
    revision: u64,
) -> FleetHealthResponse {
    const MAX_OVERVIEW_COHORTS: usize = 60;
    const MAX_OVERVIEW_MEMBERS: usize = 25;
    const MAX_OVERVIEW_SNOWFLAKES: usize = 50;

    let summaries = ds.lazy_device_summaries();
    let total_devices = summaries.len();
    let stats = ds.lazy_stats();

    let mut sites: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    let mut grouped: BTreeMap<(String, String, String), Vec<String>> = BTreeMap::new();
    for s in summaries {
        sites.insert(s.site.clone());
        let plat = s
            .platform
            .as_deref()
            .unwrap_or("generic")
            .to_ascii_lowercase();
        grouped
            .entry((s.site, s.role, plat))
            .or_default()
            .push(s.id);
    }

    let mut ranked: Vec<((String, String, String), Vec<String>)> = grouped.into_iter().collect();
    ranked.sort_by(|a, b| b.1.len().cmp(&a.1.len()).then_with(|| a.0.cmp(&b.0)));

    let has_multi_member_cohort = ranked.iter().any(|(_, m)| m.len() > 1);
    let total_cohorts = ranked.len();
    let total_sites = sites.len();
    #[allow(clippy::cast_precision_loss)]
    let compression_ratio = if total_cohorts == 0 {
        1.0
    } else {
        total_devices as f64 / total_cohorts as f64
    };

    let cohorts: Vec<serde_json::Value> = ranked
        .iter()
        .take(MAX_OVERVIEW_COHORTS)
        .map(|((site, role, plat), members)| {
            let cid = format!("{site}:{role}:{plat}");
            let is_sf = has_multi_member_cohort && members.len() == 1;
            let sample: Vec<&String> = members.iter().take(MAX_OVERVIEW_MEMBERS).collect();
            serde_json::json!({
                "cohort_id": cid,
                "canonical_site": site,
                "role": role,
                "platform": plat,
                "member_count": members.len(),
                "members": sample,
                "device_count_per_site": members.len(),
                "is_snowflake": is_sf,
            })
        })
        .collect();

    let snowflakes: Vec<serde_json::Value> = if has_multi_member_cohort {
        ranked
            .iter()
            .filter(|(_, m)| m.len() == 1)
            .take(MAX_OVERVIEW_SNOWFLAKES)
            .map(|((site, role, plat), members)| {
                serde_json::json!({
                    "site": site,
                    "cohort_id": format!("{site}:{role}:{plat}"),
                    "device": members.first(),
                    "missing_features": Vec::<String>::new(),
                    "extra_features": vec![format!("singleton {role} ({plat})")],
                })
            })
            .collect()
    } else {
        Vec::new()
    };

    let symmetry_json = serde_json::json!({
        "mode": "lazy_overview",
        "total_devices": total_devices,
        "hydrated_devices": stats.hydrated_devices,
        "total_sites": total_sites,
        "total_cohorts": total_cohorts,
        "compression_ratio": compression_ratio,
        "cohorts": cohorts,
        "snowflakes": snowflakes,
    });

    let unknowns_summary = serde_json::json!({
        "mode": "lazy_overview",
        "total_devices": total_devices,
        "hydrated_devices": stats.hydrated_devices,
        "note": "Large lazy fleet overview (0 full-fleet convergence). Expand a cohort or run a node-scoped query to inspect per-device resiliency and control-plane findings.",
    });

    FleetHealthResponse {
        snapshot_id: snapshot_id.to_string(),
        symmetry: symmetry_json,
        resiliency_issues: serde_json::json!([]),
        control_plane_findings: serde_json::json!([]),
        unknowns_summary,
        revision,
    }
}
