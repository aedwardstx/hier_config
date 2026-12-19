//! Transport-agnostic [`ApplicationService`] shared by REST, Leptos UI, and MCP.

use std::collections::BTreeMap;
use std::sync::Arc;

use hier_config_codecs::render_tree;
use hier_config_core::Platform;
use hier_config_ir::{NeutralConfig, RenderMode, redact_secret_line};
use hier_config_questions::{
    AnswerTable, AuditReport, EpistemicVerdict, HeaderConstraint, LazySnapshotStats,
    NetworkAuditSuite, NodeTarget, Packet, PolicyPathReport,
};
use hier_config_viz::{GraphOptions, Lens, VisualGraph, build_visual_graph};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::auth::{Capability, Principal};
use crate::datasets::{DatasetCatalogEntry, DatasetKind, PresetQuery};
use crate::error::ServerError;
use crate::registry::SnapshotRegistry;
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
}

impl ApplicationService {
    /// Creates a new [`ApplicationService`] backed by `registry`.
    pub const fn new(registry: Arc<SnapshotRegistry>) -> Self {
        Self { registry }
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

    /// Loads a catalog dataset on demand (`example:<dir>` or `scenario:<stem>`).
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
        principal.require(Capability::ReadOnly)?;
        let ds = self.registry.get(id)?;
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
        principal.require(Capability::ReadOnly)?;
        let ds = self.registry.get(id)?;
        Ok(ds.network.stats().into())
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
        principal.require(Capability::ReadOnly)?;
        let ds = self.registry.get(id)?;
        Ok(ds.network.device_names())
    }

    /// Returns the redacted 3-Ring device model, redacted source CLI, and Unknowns Ledger.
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
        principal.require(Capability::ReadOnly)?;
        let ds = self.registry.get(snapshot_id)?;
        let snapshot = ds
            .network
            .preload()
            .map_err(|err| ServerError::Internal(err.to_string()))?;
        let dev = snapshot.device(device_name).ok_or_else(|| {
            ServerError::NotFound(format!(
                "device '{device_name}' not found in snapshot '{snapshot_id}'"
            ))
        })?;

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

        let residual_lines: Vec<String> = dev
            .residual
            .tree
            .dump_simple(false)
            .into_iter()
            .map(|line: String| redact_secret_line(&line))
            .collect();

        let source_cli_lines: Vec<String> = if let Some((_, raw)) = ds.raw_sources.get(device_name)
        {
            raw.lines().map(redact_secret_line).collect()
        } else if let Ok(tree) = ds.network.device(device_name).hconfig() {
            tree.dump_simple(false)
                .into_iter()
                .map(|line| redact_secret_line(&line))
                .collect()
        } else {
            Vec::new()
        };

        let verdict = ds
            .network
            .device(device_name)
            .unknowns_verdict()
            .unwrap_or(EpistemicVerdict::Proven);
        let unknowns_table = ds
            .network
            .device(device_name)
            .unknowns()
            .map_err(|err| ServerError::Internal(err.to_string()))?;
        let unknowns = serde_json::to_value(&unknowns_table)
            .map_err(|err| ServerError::Internal(err.to_string()))?;

        Ok(DeviceModelResponse {
            snapshot_id: snapshot_id.to_string(),
            device: device_name.to_string(),
            neutral,
            vendor_ext,
            residual_lines,
            source_cli_lines,
            epistemic_verdict: format_verdict(verdict).to_string(),
            unknowns,
            revision: self.registry.revision(),
        })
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
        principal.require(Capability::ReadOnly)?;
        let target = parse_platform_name(&req.target_platform)?;
        let ds = self.registry.get(snapshot_id)?;
        let snapshot = ds
            .network
            .preload()
            .map_err(|err| ServerError::Internal(err.to_string()))?;
        let dev = snapshot.device(device_name).ok_or_else(|| {
            ServerError::NotFound(format!(
                "device '{device_name}' not found in snapshot '{snapshot_id}'"
            ))
        })?;
        let rendered = render_tree(dev, target, RenderMode::AuditDropResidual)
            .map_err(|err| ServerError::BadRequest(format!("translation failed: {err}")))?;
        let rendered_lines: Vec<String> = rendered
            .tree
            .dump_simple(false)
            .into_iter()
            .map(|line| redact_secret_line(&line))
            .collect();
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
        principal.require(Capability::ReadOnly)?;
        let ds = self.registry.get(snapshot_id)?;
        let net = &*ds.network;
        let nodes = req.nodes.clone();
        let table = dispatch_question(net, &req.question, &nodes, &req.params)?;
        let row_count = table.rows().len();
        let table_json =
            serde_json::to_value(&table).map_err(|err| ServerError::Internal(err.to_string()))?;
        let verdict = net
            .hygiene()
            .unknowns_verdict(nodes)
            .unwrap_or(EpistemicVerdict::Proven);

        Ok(QuestionResponse {
            question: req.question.clone(),
            table: table_json,
            row_count,
            epistemic_verdict: format_verdict(verdict).to_string(),
            stats: net.stats().into(),
            revision: self.registry.revision(),
        })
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
        principal.require(Capability::ReadOnly)?;
        let ds = self.registry.get(snapshot_id)?;
        let target = build_node_target(req);
        let packet = build_packet(req)?;
        let report = ds
            .network
            .trace(target, packet)
            .map_err(|err| ServerError::BadRequest(err.to_string()))?;
        Ok(TraceReportDto {
            accepted: report.accepted,
            epistemic_verdict: format_verdict(report.verdict).to_string(),
            traces: serde_json::to_value(&report.traces)
                .map_err(|err| ServerError::Internal(err.to_string()))?,
            unknowns: serde_json::to_value(&report.unknowns)
                .map_err(|err| ServerError::Internal(err.to_string()))?,
            table: serde_json::to_value(&report.table)
                .map_err(|err| ServerError::Internal(err.to_string()))?,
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
        principal.require(Capability::ReadOnly)?;
        let ds = self.registry.get(snapshot_id)?;
        let target = build_node_target(req);
        let packet = build_packet(req)?;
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
        principal.require(Capability::ReadOnly)?;
        let ds = self.registry.get(snapshot_id)?;
        let suite = NetworkAuditSuite::from_json(suite_json)
            .map_err(|err| ServerError::BadRequest(format!("invalid audit suite JSON: {err}")))?;
        let report: AuditReport = ds
            .network
            .audit(&suite)
            .map_err(|err| ServerError::BadRequest(err.to_string()))?;
        let sarif = audit_report_to_sarif(snapshot_id, &report);
        let report_val =
            serde_json::to_value(&report).map_err(|err| ServerError::Internal(err.to_string()))?;

        Ok(AuditSuiteResponse {
            snapshot_id: snapshot_id.to_string(),
            passed: report.failed_count == 0,
            report: report_val,
            sarif,
            revision: self.registry.revision(),
        })
    }

    /// Projects snapshot `snapshot_id` into a [`VisualGraph`] using `hier_config_viz`.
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
        principal.require(Capability::ReadOnly)?;
        let ds = self.registry.get(snapshot_id)?;
        build_visual_graph(&ds.network, opts).map_err(|err| ServerError::Internal(err.to_string()))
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
        principal.require(Capability::ReadOnly)?;
        let ds = self.registry.get(snapshot_id)?;
        let net = &*ds.network;
        let symmetry = net
            .topology()
            .site_symmetry()
            .map_err(|err| ServerError::Internal(err.to_string()))?;
        let resiliency = net
            .topology()
            .resiliency()
            .map_err(|err| ServerError::Internal(err.to_string()))?;
        let cp_sec = net
            .security()
            .control_plane()
            .map_err(|err| ServerError::Internal(err.to_string()))?;
        let unknowns = net
            .hygiene()
            .unknowns(..)
            .map_err(|err| ServerError::Internal(err.to_string()))?;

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

        Ok(FleetHealthResponse {
            snapshot_id: snapshot_id.to_string(),
            symmetry: symmetry_json,
            resiliency_issues: serde_json::to_value(&resiliency)
                .map_err(|err| ServerError::Internal(err.to_string()))?,
            control_plane_findings: serde_json::to_value(&cp_sec)
                .map_err(|err| ServerError::Internal(err.to_string()))?,
            unknowns_summary: serde_json::to_value(&unknowns)
                .map_err(|err| ServerError::Internal(err.to_string()))?,
            revision: self.registry.revision(),
        })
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
                remediation_lines: rem
                    .dump_simple(false)
                    .into_iter()
                    .map(|l| redact_secret_line(&l))
                    .collect(),
                rollback_lines: rb
                    .dump_simple(false)
                    .into_iter()
                    .map(|l| redact_secret_line(&l))
                    .collect(),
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
            devices: ds.network.device_names(),
            host_count: ds.hosts.len(),
            stats: ds.network.stats().into(),
            preset_queries: ds.preset_queries.clone(),
            revision: self.registry.revision(),
        }
    }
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
    match raw.trim().to_ascii_uppercase().as_str() {
        "ARISTA_EOS" => Ok(Platform::AristaEos),
        "ARUBA_AOSCX" => Ok(Platform::ArubaAoscx),
        "CISCO_IOS" => Ok(Platform::CiscoIos),
        "CISCO_NXOS" => Ok(Platform::CiscoNxos),
        "CISCO_XR" => Ok(Platform::CiscoXr),
        "FORTINET_FORTIOS" => Ok(Platform::FortinetFortios),
        "GENERIC" => Ok(Platform::Generic),
        "HP_COMWARE5" => Ok(Platform::HpComware5),
        "HP_PROCURVE" => Ok(Platform::HpProcurve),
        "HUAWEI_VRP" => Ok(Platform::HuaweiVrp),
        "JUNIPER_JUNOS" => Ok(Platform::JuniperJunos),
        "NOKIA_SRL" => Ok(Platform::NokiaSrl),
        "RUCKUS_FASTIRON" => Ok(Platform::RuckusFastiron),
        "VYOS" => Ok(Platform::Vyos),
        other => Err(ServerError::BadRequest(format!(
            "unsupported target platform '{other}'"
        ))),
    }
}

/// Lists all supported question names for UI autocomplete and MCP tool schemas.
pub const SUPPORTED_QUESTIONS: &[&str] = &[
    "routes",
    "bgp_session_compatibility",
    "ospf_session_compatibility",
    "isis_session_compatibility",
    "isis_edges",
    "isis_process_config",
    "bgp_rib",
    "evpn_rib",
    "eigrp_edges",
    "detect_loops",
    "multipath_consistency",
    "mpls_lfib",
    "ti_lfa_backups",
    "mpls_te_tunnels",
    "srv6_locators",
    "srv6_sid_table",
    "srv6_te_policies",
    "srv6_ti_lfa_backups",
    "multicast_rpf_audit",
    "multicast_rp_status",
    "mvpn_pmsi_status",
    "evpn_multicast_smet",
    "filter_line_reachability",
    "nat_rules",
    "zone_policies",
    "layer3_edges",
    "interface_properties",
    "stp_topology",
    "ip_owners",
    "mlag_properties",
    "vrrp_hsrp_properties",
    "ipsec_edges",
    "virtual_servers",
    "vxlan_edges",
    "sdwan_paths",
    "unused_structures",
    "undefined_references",
    "defined_structures",
    "unknowns_ledger",
    "node_properties",
    "outliers",
    "management_posture",
    "telemetry_and_flow",
    "vendor_extensions",
    "reachability",
];

fn dispatch_question(
    net: &hier_config_questions::Network,
    question: &str,
    nodes: &[String],
    params: &serde_json::Value,
) -> Result<AnswerTable, ServerError> {
    let q = question.trim().to_ascii_lowercase();
    let res = match q.as_str() {
        "routes" => net.routing().routes(nodes),
        "bgp_session_compatibility" | "bgp_sessions" => net.routing().bgp_sessions(nodes),
        "ospf_session_compatibility" | "ospf_sessions" => net.routing().ospf_sessions(nodes),
        "isis_session_compatibility" | "isis_sessions" => net.routing().isis_sessions(nodes),
        "isis_edges" => net.routing().isis_edges(nodes),
        "isis_process_config" => net.routing().isis_process_config(nodes),
        "bgp_rib" => {
            let node = params.get("node").and_then(serde_json::Value::as_str);
            let vrf = params.get("vrf").and_then(serde_json::Value::as_str);
            net.routing().bgp_rib(node, vrf)
        }
        "evpn_rib" => {
            let node = params.get("node").and_then(serde_json::Value::as_str);
            net.routing().evpn_rib(node)
        }
        "eigrp_edges" => net.routing().eigrp_edges(),
        "detect_loops" | "loops" => net.routing().loops(),
        "multipath_consistency" | "multipath" => net.routing().multipath(),
        "mpls_lfib" => net.routing().mpls_lfib(nodes),
        "ti_lfa_backups" => net.routing().ti_lfa_backups(nodes),
        "mpls_te_tunnels" => net.routing().mpls_te_tunnels(nodes),
        "srv6_locators" => net.routing().srv6_locators(nodes),
        "srv6_sid_table" => net.routing().srv6_sid_table(nodes),
        "srv6_te_policies" => net.routing().srv6_te_policies(nodes),
        "srv6_ti_lfa_backups" => net.routing().srv6_ti_lfa_backups(nodes),
        "multicast_rpf_audit" => net.routing().multicast_rpf_audit(nodes),
        "multicast_rp_status" => net.routing().multicast_rp_status(nodes),
        "mvpn_pmsi_status" => net.routing().mvpn_pmsi_status(nodes),
        "evpn_multicast_smet" => net.routing().evpn_multicast_smet(nodes),
        "filter_line_reachability" | "shadowed_rules" => net.security().shadowed_rules(nodes),
        "nat_rules" => net.security().nat_rules(nodes),
        "zone_policies" => net.security().zone_policies(nodes),
        "layer3_edges" | "l3_edges" => net.topology().layer3_edges(nodes),
        "interface_properties" | "interfaces" => net.topology().interfaces(nodes),
        "stp_topology" | "stp" => net.topology().stp(nodes),
        "ip_owners" => net.topology().ip_owners(nodes),
        "mlag_properties" | "mlag" => net.topology().mlag(nodes),
        "vrrp_hsrp_properties" | "vrrp_hsrp" => net.topology().vrrp_hsrp(nodes),
        "ipsec_edges" => net.topology().ipsec_edges(nodes),
        "virtual_servers" => net.topology().virtual_servers(nodes),
        "vxlan_edges" => net.topology().vxlan_edges(),
        "sdwan_paths" => net.topology().sdwan_paths(),
        "unused_structures" => net.hygiene().unused_structures(nodes),
        "undefined_references" => net.hygiene().undefined_references(nodes),
        "defined_structures" => net.hygiene().defined_structures(nodes),
        "unknowns_ledger" | "unknowns" => net.hygiene().unknowns(nodes),
        "node_properties" => net.hygiene().node_properties(nodes),
        "outliers" => net.hygiene().outliers(),
        "management_posture" => {
            let failures_only = params
                .get("failures_only")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
            net.hygiene().management_posture(nodes, failures_only)
        }
        "telemetry_and_flow" => net.hygiene().telemetry_and_flow(nodes),
        "vendor_extensions" => net.hygiene().vendor_extensions(nodes),
        "reachability" => {
            let start = params.get("start").and_then(serde_json::Value::as_str);
            net.reachability(start, HeaderConstraint::default())
        }
        other => {
            return Err(ServerError::BadRequest(format!(
                "unsupported question '{other}'; supported: {}",
                SUPPORTED_QUESTIONS.join(", ")
            )));
        }
    };
    res.map_err(|err| ServerError::BadRequest(err.to_string()))
}

/// Parses a `Lens` from an optional query string parameter (defaulting to `Lens::L3Routing`).
///
/// # Errors
///
/// Returns [`ServerError::BadRequest`] if the lens string is unknown.
pub fn parse_lens_param(raw: Option<&str>) -> Result<Lens, ServerError> {
    match raw {
        None | Some("") => Ok(Lens::L3Routing),
        Some(s) => s
            .parse::<Lens>()
            .map_err(|err| ServerError::BadRequest(err.to_string())),
    }
}
