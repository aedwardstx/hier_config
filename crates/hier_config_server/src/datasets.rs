//! First-class dataset loaders for:
//! 1. Standard snapshot directories (`configs/` + `layer1_topology.json` + `facts.json`)
//! 2. `examples/` self-contained multi-vendor example directories (`example:<dir>`)
//! 3. `testdata/scenarios/native/*.json` declarative JSON scenarios (`scenario:<stem>`)
//! 4. Generic local config directories and multi-snapshot repository trees (`config_dir` / `repo:<subpath>`)

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock, Weak};
use std::time::Instant;

use hier_config_cloud::{
    load_aws_json_into_snapshot, load_azure_json_into_snapshot, load_gcp_json_into_snapshot,
};
use hier_config_codecs::{
    flatten_fortimanager_all, flatten_panorama_all, lower_tree_with_opts, parse_a10_slb,
    parse_checkpoint_config, parse_cisco_asa_config, parse_f5_bigip_lb, parse_f5_tmsh_config,
    parse_fastpath_config, parse_fortimanager_adom_json, parse_frr_cumulus_sonic_config,
    parse_haproxy_lb, parse_linux_network_config, parse_mrv_config, parse_nokia_sros_config,
    parse_openconfig_json, parse_palo_alto_config, parse_palo_alto_ion_config,
    parse_panorama_export_json, preprocess_config_text,
};
use hier_config_core::{Platform, Tree};
use hier_config_dataplane::{Dataplane, StartLocation};
use hier_config_ir::{
    DeviceConfig, IpPrefix, IpProtocol, LoweringMode, LoweringOptions, MulticastActiveSource,
    NeutralConfig, NeutralDeviceConfig, PortRange as IrPortRange, SdWanOverlayConfig, StaticRoute,
    StaticRouteNextHop, TransparentBridgeChain, VendorExtension,
};
use hier_config_questions::{
    AuditReport, LazySnapshot, LazySnapshotStats, Network, NetworkAuditSuite, NodeTarget, Packet,
    PolicyPathReport, StagedNetwork, TraceReport,
};
use hier_config_questions_core::{
    cache::DEFAULT_HYDRATED_CACHE_MAX_BYTES, cache::approx_device_heap_bytes,
};
use hier_config_questions_core::{
    discovery::DetectedSourceKind, discovery::InventorySpec, discovery::LazyDeviceSource,
    discovery::discover_config_dir, discovery::hydrate_device_source_arc,
};
use hier_config_symbolic::Flow;
use hier_config_topology::{
    ExternalBgpAnnouncement, HostEndpoint, IsdbServiceEndpoint, Layer1Edge, Layer1Topology,
    NetworkSnapshot, NodeInterface, OperationalFactBundle, apply_isp_configuration_json,
};
use hier_config_viz::{
    LARGE_FLEET_FOLD_THRESHOLD, LazyDeviceSummary, extract_cohort_key, regex_matches_device,
};
use serde::{Deserialize, Serialize};
#[cfg(feature = "openapi")]
use utoipa::ToSchema;

use crate::error::ServerError;
use crate::inventory::{
    DeviceInventory, InventoryBuildResponse, InventoryDeviceEntry, classify_device_for_inventory,
    platform_canonical_name,
};
use crate::sandbox::resolve_sandboxed_path;
pub use crate::skeleton::DeviceGraphSummary;

/// Legacy per-dataset count cap constant retained for backward compatibility and `OpenAPI`
/// wire contracts. Actual hydration caching is byte-bounded via [`hier_config_questions_core::cache::SegmentedWeightCache`]
/// (`256 MiB` default, configurable via `HIER_CONFIG_HYDRATED_CACHE_MB`).
pub const MAX_HYDRATED_DEVICES_CACHE_ENTRIES: usize = 64;

/// Hard LRU upper bound for cached lightweight [`DeviceGraphSummary`] records per dataset.
pub const MAX_DEVICE_GRAPH_SUMMARIES_PER_DATASET: usize = 512;

/// Hard byte budget cap (`8 MiB`) for the secondary [`Network`] handle when a directory-backed
/// [`LoadedDataset`] already owns a primary [`LazySnapshot`] cache, preventing duplicate
/// `256 MiB` `SegmentedWeightCache` allocations on the same dataset.
pub const SECONDARY_NETWORK_CACHE_MAX_BYTES: usize = 8 * 1024 * 1024;

/// Returns the configured hydrated device cache byte budget, reading
/// `HIER_CONFIG_HYDRATED_CACHE_MB` (in MiB) or defaulting to `256 MiB`.
#[must_use]
pub fn configured_hydrated_cache_max_bytes() -> usize {
    std::env::var("HIER_CONFIG_HYDRATED_CACHE_MB")
        .ok()
        .and_then(|raw| raw.trim().parse::<usize>().ok())
        .filter(|&mb| mb > 0)
        .map_or(DEFAULT_HYDRATED_CACHE_MAX_BYTES, |mb| {
            mb.saturating_mul(1024 * 1024)
        })
}

/// Source category of a loaded or discoverable dataset.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum DatasetKind {
    /// Local snapshot or generic config directory (`configs/`, `--config-dir`, `--repos-dir`).
    SnapshotDir,
    /// Self-contained example directory under `--examples-dir` (`example:<dir>`).
    ExampleDir,
    /// Declarative `schema_version: 1` JSON scenario under `--scenarios-dir` (`scenario:<stem>`).
    DeclarativeScenario,
}

/// Scenario check definition preserved on a [`LoadedDataset`] for assertion evaluation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScenarioCheckRecord {
    /// Optional check identifier from the scenario JSON.
    #[serde(default)]
    pub id: Option<String>,
    /// Optional domain category (e.g. `"routing"`, `"security"`, `"resiliency"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category: Option<String>,
    /// Optional multi-tag persona & technical sub-domain facets.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    /// Optional severity (`"critical"`, `"high"`, `"medium"`, `"low"`, `"info"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity: Option<String>,
    /// Optional human-readable description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Question name (e.g. `"routes"`, `"assertions"`, `"audit_suite"`).
    pub question: String,
    /// Raw JSON parameters object.
    #[serde(default)]
    pub params: serde_json::Value,
    /// Raw JSON expectation object (`expect`).
    #[serde(default)]
    pub expect: serde_json::Value,
}

/// A preset question extracted from a declarative JSON scenario's `checks` array.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct PresetQuery {
    /// Human-readable label for the preset query.
    pub name: String,
    /// Canonical question identifier (e.g., `"bgp_session_compatibility"`, `"routes"`).
    pub question: String,
    /// JSON parameters object from the scenario check.
    pub params: serde_json::Value,
    /// Optional description of the expected check.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

/// Catalog entry describing a discoverable dataset on disk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct DatasetCatalogEntry {
    /// Canonical dataset/snapshot ID (`example:<dir>` or `scenario:<stem>`).
    pub id: String,
    /// Dataset kind.
    pub kind: DatasetKind,
    /// Human-readable name.
    pub name: String,
    /// Optional description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Number of devices discovered in this dataset.
    pub device_count: usize,
    /// Number of preset workbench queries (from JSON scenario `checks`).
    pub preset_count: usize,
    /// `true` when already loaded into the active `SnapshotRegistry`.
    pub loaded: bool,
}

/// Wrapper holding either a direct [`Network`] or a [`StagedNetwork`] overlay
/// (used when mixing CLI configs with pre-lowered `NeutralDeviceConfig` JSON/cloud devices).
#[derive(Debug, Clone)]
pub enum NetworkHolder {
    /// Direct lazy [`Network`].
    Direct(Arc<Network>),
    /// [`StagedNetwork`] whose `.candidate()` is the live [`Network`].
    Staged(Arc<StagedNetwork>),
}

impl NetworkHolder {
    fn from_overrides(
        net: Network,
        neutral_overrides: BTreeMap<String, NeutralDeviceConfig>,
    ) -> Result<Self, ServerError> {
        if neutral_overrides.is_empty() {
            Ok(Self::Direct(Arc::new(net)))
        } else {
            net.stage_neutral(neutral_overrides)
                .map(|s| Self::Staged(Arc::new(s)))
                .map_err(|err| ServerError::BadRequest(err.to_string()))
        }
    }
}

impl Deref for NetworkHolder {
    type Target = Network;

    fn deref(&self) -> &Self::Target {
        match self {
            Self::Direct(net) => net,
            Self::Staged(staged) => staged.candidate(),
        }
    }
}

/// Metadata for a lazy file-backed device discovered without reading or parsing its full config.
#[derive(Debug, Clone)]
pub struct LazyFileEntry {
    /// Canonical path to the configuration file on disk.
    pub path: PathBuf,
    /// Detected core platform from inventory, 4 KB sniff sample, or filename hints.
    pub platform: Platform,
    /// Inferred or inventory-supplied site/group key.
    pub site: String,
    /// Inferred or inventory-supplied device role (`"router"`, `"switch"`, etc.).
    pub role: String,
    /// `true` when `platform` came from an explicit user or sidecar `inventory.json`.
    pub inventory_pinned: bool,
}

/// A live loaded snapshot stored in [`crate::registry::SnapshotRegistry`].
#[derive(Debug, Clone)]
pub struct LoadedDataset {
    /// Canonical snapshot identifier.
    pub id: String,
    /// Origin kind.
    pub kind: DatasetKind,
    /// Human-readable display name.
    pub name: String,
    /// Optional description.
    pub description: Option<String>,
    /// Live `Send + Sync` network instance.
    pub network: NetworkHolder,
    /// Unified demand-driven [`LazySnapshot`] backing directory-loaded snapshots with
    /// byte-bounded `S3-FIFO` caching, `InventorySpec`, and `FleetRoutingSkeleton` v2.
    lazy_snapshot: Option<Arc<LazySnapshot>>,
    /// Lightweight per-device discovery sources used for cache-bypassing ephemeral streaming scans.
    lazy_sources: BTreeMap<String, LazyDeviceSource>,
    /// Preset workbench queries (populated from declarative JSON scenario `checks`).
    pub preset_queries: Vec<PresetQuery>,
    /// Scenario check definitions (with `expect` clauses) for `/assertions` evaluation.
    pub scenario_checks: Vec<ScenarioCheckRecord>,
    /// Optional embedded `NetworkAuditSuite` JSON defined inside a scenario file.
    pub embedded_audit_suite: Option<serde_json::Value>,
    /// Whether built-in fleet hygiene checks (`zero_forwarding_loops`, `bgp_session_compatibility`,
    /// etc.) should run on `/assertions` (`true` by default; `false` for scenarios with intentional
    /// negative/obstruction enclaves).
    pub builtin_hygiene_checks: bool,
    /// End-host definitions attached to the dataset (e.g., from JSON scenarios).
    pub hosts: Vec<HostEndpoint>,
    /// Optional ISP modeling JSON attached to a scenario.
    pub isp_configuration: Option<serde_json::Value>,
    /// Optional external BGP announcements attached to a scenario.
    pub external_bgp_announcements: Vec<ExternalBgpAnnouncement>,
    /// Optional FQDN -> IP prefix resolutions attached to a scenario.
    pub fqdn_resolutions: BTreeMap<String, Vec<IpPrefix>>,
    /// Optional ISDB service -> endpoint resolutions attached to a scenario.
    pub isdb_resolutions: BTreeMap<String, Vec<IsdbServiceEndpoint>>,
    /// Optional raw CLI texts keyed by device name (for provenance explorer).
    pub raw_sources: BTreeMap<String, (Option<Platform>, String)>,
    /// Lazy file-backed device catalog metadata discovered via zero-parse parallel 4 KB sniffing.
    pub lazy_files: BTreeMap<String, LazyFileEntry>,
    /// Optional explicit Layer 1 topology loaded from sidecar JSON.
    pub layer1_topology: Option<Layer1Topology>,
    /// Optional operational facts loaded from sidecar JSON.
    pub operational_facts: Option<OperationalFactBundle>,
    /// Wall-clock milliseconds taken to discover/load this dataset.
    pub load_duration_ms: u64,
    /// Canonical source path on disk, if loaded from disk.
    pub source_path: Option<PathBuf>,
    /// Bounded LRU cache of lightweight per-device topology summaries populated alongside lazy hydration.
    device_graph_summaries:
        Arc<RwLock<crate::registry::BoundedLru<String, Arc<DeviceGraphSummary>>>>,
    /// Lazily built compact fleet routing/subnet/VIP/BGP/overlay skeleton for transit cones.
    routing_skeleton: Arc<RwLock<Option<Arc<crate::skeleton::FleetRoutingSkeleton>>>>,
    /// Lazily materialized full [`NetworkSnapshot`] cache for repeated queries (trimmable).
    snapshot_cache: Arc<RwLock<Option<Arc<NetworkSnapshot>>>>,
    /// Weak-reference [`Dataplane`] cache so multi-GB dataplanes are freed immediately
    /// once active requests complete.
    dataplane_cache: Arc<RwLock<Weak<Dataplane>>>,
}

impl LoadedDataset {
    fn new(id: String, kind: DatasetKind, name: String, network: NetworkHolder) -> Self {
        Self {
            id,
            kind,
            name,
            description: None,
            network,
            lazy_snapshot: None,
            lazy_sources: BTreeMap::new(),
            preset_queries: Vec::new(),
            scenario_checks: Vec::new(),
            embedded_audit_suite: None,
            builtin_hygiene_checks: true,
            hosts: Vec::new(),
            isp_configuration: None,
            external_bgp_announcements: Vec::new(),
            fqdn_resolutions: BTreeMap::new(),
            isdb_resolutions: BTreeMap::new(),
            raw_sources: BTreeMap::new(),
            lazy_files: BTreeMap::new(),
            layer1_topology: None,
            operational_facts: None,
            load_duration_ms: 0,
            source_path: None,
            device_graph_summaries: Arc::new(RwLock::new(crate::registry::BoundedLru::new(
                MAX_DEVICE_GRAPH_SUMMARIES_PER_DATASET,
            ))),
            routing_skeleton: Arc::new(RwLock::new(None)),
            snapshot_cache: Arc::new(RwLock::new(None)),
            dataplane_cache: Arc::new(RwLock::new(Weak::new())),
        }
    }

    /// Returns the total number of registered devices in this dataset (`O(1)` for lazy repos).
    #[must_use]
    pub fn device_count(&self) -> usize {
        if !self.lazy_files.is_empty() {
            return self.lazy_files.len();
        }
        if let Some(lazy) = &self.lazy_snapshot {
            return lazy.stats().total_devices;
        }
        self.network.stats().total_devices
    }

    /// Returns `true` when this dataset is a large lazy file-backed fleet (`> 120` devices)
    /// whose full `NetworkSnapshot` has not been materialized into memory.
    #[must_use]
    pub fn is_large_lazy_fleet(&self) -> bool {
        (self.lazy_snapshot.is_some() || !self.lazy_files.is_empty())
            && !self.has_cached_snapshot()
            && self.device_count() > LARGE_FLEET_FOLD_THRESHOLD
    }

    /// Returns the number of full `DeviceConfig` ASTs currently retained in the byte-bounded
    /// `SegmentedWeightCache` for this dataset.
    #[must_use]
    pub fn hydrated_device_cache_len(&self) -> usize {
        if let Some(lazy) = &self.lazy_snapshot {
            lazy.cache().len()
        } else {
            self.network.stats().hydrated_devices
        }
    }

    /// Returns `true` when a full materialized [`NetworkSnapshot`] is cached.
    #[must_use]
    pub fn has_cached_snapshot(&self) -> bool {
        self.snapshot_cache.read().is_ok_and(|g| g.is_some())
    }

    /// Returns `true` when a [`Dataplane`] is currently live via the weak cache reference.
    #[must_use]
    pub fn has_live_dataplane(&self) -> bool {
        self.dataplane_cache
            .read()
            .ok()
            .and_then(|w| w.upgrade())
            .is_some()
    }

    /// Returns `true` when a [`crate::skeleton::FleetRoutingSkeleton`] is currently materialized.
    #[must_use]
    pub fn has_routing_skeleton(&self) -> bool {
        self.routing_skeleton.read().is_ok_and(|g| g.is_some())
    }

    /// Returns approximate heap bytes currently retained in the secondary [`Network`] cache
    /// when a primary [`LazySnapshot`] is active (always `0` when `lazy_snapshot` is `None`
    /// so bytes are never double-counted with `lazy_stats().hydrated_cache_bytes`).
    #[must_use]
    pub fn network_hydrated_cache_bytes(&self) -> usize {
        if self.lazy_snapshot.is_some() {
            self.network.stats().hydrated_cache_bytes
        } else {
            0
        }
    }

    /// Returns approximate heap bytes currently retained in `snapshot_cache`, if materialized.
    #[must_use]
    pub fn cached_snapshot_bytes(&self) -> usize {
        self.snapshot_cache
            .read()
            .ok()
            .and_then(|g| {
                g.as_ref().map(|snap| {
                    snap.devices()
                        .values()
                        .map(approx_device_heap_bytes)
                        .sum::<usize>()
                })
            })
            .unwrap_or(0)
    }

    /// Incrementally reloads on-disk config files for both the primary [`LazySnapshot`]
    /// (when present) and the secondary [`Network`] handle, clearing stale derived caches
    /// whenever files were added, removed, or modified.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::BadRequest`] if the underlying directory cannot be scanned.
    pub fn reload_lazy(
        &self,
    ) -> Result<hier_config_questions::lazy_snapshot::ReloadReport, ServerError> {
        let report = if let Some(lazy) = &self.lazy_snapshot {
            let primary = lazy
                .reload()
                .map_err(|err| ServerError::BadRequest(err.to_string()))?;
            let _ = self.network.reload();
            primary
        } else {
            self.network
                .reload()
                .map_err(|err| ServerError::BadRequest(err.to_string()))?
        };
        if report.added + report.removed + report.modified > 0 {
            self.trim_caches();
        }
        Ok(report)
    }

    /// Drops all heavy derived caches on this dataset (hydrated device cache,
    /// `device_graph_summaries`, `routing_skeleton`, `snapshot_cache`, `dataplane_cache`)
    /// while preserving lightweight `lazy_files` metadata.
    pub fn trim_caches(&self) -> usize {
        let mut dropped = 0usize;
        if let Some(lazy) = &self.lazy_snapshot {
            let before = lazy.cache().len();
            lazy.cache().clear();
            dropped += before;
        }
        if let Ok(mut g) = self.device_graph_summaries.write() {
            dropped += g.clear();
        }
        if let Ok(mut g) = self.routing_skeleton.write()
            && g.take().is_some()
        {
            dropped += 1;
        }
        if let Ok(mut g) = self.snapshot_cache.write()
            && g.take().is_some()
        {
            dropped += 1;
        }
        if let Ok(mut g) = self.dataplane_cache.write() {
            if g.upgrade().is_some() {
                dropped += 1;
            }
            *g = Weak::new();
        }
        dropped
    }

    /// Expands exact names, comma-separated lists, and `*`/`?` globs against known device
    /// names without triggering full-fleet config hydration.
    #[must_use]
    pub fn match_device_names(&self, raw_patterns: &[String]) -> Vec<String> {
        if raw_patterns.is_empty() {
            return Vec::new();
        }
        let known = self.device_names();
        let mut matched = BTreeSet::new();
        for entry in raw_patterns {
            for token in entry
                .trim()
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                crate::questions::match_single_node_token(&known, token, &mut matched);
            }
        }
        matched.into_iter().collect()
    }

    /// Returns up to `max_devices` device names matching `query` (case-insensitive substring or
    /// `*`/`?` glob) without hydrating any configs.
    #[must_use]
    pub fn match_devices_substring(&self, query: &str, max_devices: usize) -> Vec<String> {
        let trimmed = query.trim();
        if trimmed.is_empty() || max_devices == 0 {
            return Vec::new();
        }
        if trimmed.contains('*') || trimmed.contains('?') || trimmed.contains(',') {
            let mut matched = self.match_device_names(&[trimmed.to_string()]);
            matched.truncate(max_devices);
            return matched;
        }
        let needle = trimmed.to_ascii_lowercase();
        self.device_names()
            .into_iter()
            .filter(|name| name.to_ascii_lowercase().contains(&needle))
            .take(max_devices)
            .collect()
    }

    /// Returns all registered device names in deterministic sorted order.
    #[must_use]
    pub fn device_names(&self) -> Vec<String> {
        if !self.lazy_files.is_empty() {
            return self.lazy_files.keys().cloned().collect();
        }
        if let Some(lazy) = &self.lazy_snapshot {
            return lazy.device_names();
        }
        self.network.device_names()
    }

    /// Returns live [`LazySnapshotStats`] from the unified [`LazySnapshot`] / [`Network`] engine.
    #[must_use]
    pub fn lazy_stats(&self) -> LazySnapshotStats {
        if let Some(lazy) = &self.lazy_snapshot {
            let mut stats = lazy.stats();
            stats.total_devices = self.device_count();
            stats.hydrated_devices = lazy.cache().len().min(stats.total_devices);
            stats
        } else {
            self.network.stats()
        }
    }

    /// Traces a concrete packet using the unified [`LazySnapshot`] (honoring explicit
    /// `--inventory` overrides and unified byte-bounded caching) or [`Network`].
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::BadRequest`] if the start node or packet is invalid.
    pub fn trace_flow_report(
        &self,
        start: NodeTarget,
        packet: Packet,
    ) -> Result<TraceReport, ServerError> {
        if let Some(lazy) = &self.lazy_snapshot {
            let flow: Flow = packet.into_flow();
            let loc = StartLocation::from(start);
            lazy.traceroute_detailed_at_shared(loc, flow)
                .map_err(|err| ServerError::BadRequest(err.to_string()))
        } else {
            self.network
                .trace(start, packet)
                .map_err(|err| ServerError::BadRequest(err.to_string()))
        }
    }

    /// Computes firewall policy-path awareness using the unified [`LazySnapshot`] or [`Network`].
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::BadRequest`] if the start node or packet is invalid.
    pub fn policy_path_report(
        &self,
        start: NodeTarget,
        packet: Packet,
    ) -> Result<PolicyPathReport, ServerError> {
        if let Some(lazy) = &self.lazy_snapshot {
            let flow: Flow = packet.into_flow();
            let loc = StartLocation::from(start);
            lazy.policy_path_at_shared(loc, flow)
                .map_err(|err| ServerError::BadRequest(err.to_string()))
        } else {
            self.network
                .policy_path(start, packet)
                .map_err(|err| ServerError::BadRequest(err.to_string()))
        }
    }

    /// Evaluates a declarative [`NetworkAuditSuite`] using the unified [`LazySnapshot`] or [`Network`].
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::BadRequest`] if evaluation fails.
    pub fn audit_report(&self, suite: &NetworkAuditSuite) -> Result<AuditReport, ServerError> {
        if let Some(lazy) = &self.lazy_snapshot {
            lazy.evaluate_audit_shared(suite)
                .map_err(|err| ServerError::BadRequest(err.to_string()))
        } else {
            self.network
                .audit(suite)
                .map_err(|err| ServerError::BadRequest(err.to_string()))
        }
    }

    /// Returns lightweight [`LazyDeviceSummary`] records for all devices without hydrating configs.
    #[must_use]
    pub fn lazy_device_summaries(&self) -> Vec<LazyDeviceSummary> {
        let mut out: Vec<LazyDeviceSummary> = self
            .lazy_files
            .iter()
            .map(|(id, entry)| LazyDeviceSummary {
                id: id.clone(),
                platform: Some(format!("{:?}", entry.platform)),
                site: entry.site.clone(),
                role: entry.role.clone(),
            })
            .collect();
        for name in self.network.device_names() {
            if !self.lazy_files.contains_key(&name) {
                out.push(LazyDeviceSummary {
                    site: infer_site_hint(&name, None),
                    role: infer_role_hint(&name).to_string(),
                    platform: None,
                    id: name,
                });
            }
        }
        out
    }

    /// Reads raw CLI source text for a single device without hydrating the rest of the fleet.
    #[must_use]
    pub fn read_raw_source(&self, device_name: &str) -> Option<String> {
        if let Some((_, raw)) = self.raw_sources.get(device_name) {
            return Some(raw.clone());
        }
        if let Some(entry) = self.lazy_files.get(device_name) {
            return fs::read_to_string(&entry.path).ok();
        }
        self.network
            .device(device_name)
            .hconfig()
            .ok()
            .map(|tree| tree.dump_simple(false).join("\n"))
    }

    /// Hydrates ONLY a single device on demand, returning a shared `Arc<NeutralDeviceConfig>`
    /// backed by the byte-bounded `SegmentedWeightCache` (`O(1)` sharing, zero deep-clone).
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::NotFound`] if the device does not exist, or
    /// [`ServerError::BadRequest`] if the device config fails to parse.
    pub fn hydrate_single_device_arc(
        &self,
        device_name: &str,
    ) -> Result<Arc<NeutralDeviceConfig>, ServerError> {
        if let Ok(guard) = self.snapshot_cache.read()
            && let Some(snap) = guard.as_ref()
            && let Some(dev) = snap.device(device_name)
        {
            return Ok(Arc::new(dev.clone()));
        }
        if let Some(lazy) = &self.lazy_snapshot {
            let dev = lazy.hydrate_single_device(device_name).map_err(|err| {
                let msg = err.to_string();
                if msg.contains("unknown device") {
                    ServerError::NotFound(format!(
                        "device '{device_name}' not found in snapshot '{}'",
                        self.id
                    ))
                } else {
                    ServerError::BadRequest(msg)
                }
            })?;
            if let Ok(mut sum_guard) = self.device_graph_summaries.write() {
                sum_guard.insert(
                    device_name.to_string(),
                    Arc::new(DeviceGraphSummary::from_neutral(device_name, &dev)),
                );
            }
            return Ok(dev);
        }
        if let Ok(dev) = self.network.hydrate_single_device(device_name) {
            if let Ok(mut sum_guard) = self.device_graph_summaries.write() {
                sum_guard.insert(
                    device_name.to_string(),
                    Arc::new(DeviceGraphSummary::from_neutral(device_name, &dev)),
                );
            }
            return Ok(dev);
        }
        let snap = self.snapshot()?;
        snap.device(device_name)
            .cloned()
            .map(Arc::new)
            .ok_or_else(|| {
                ServerError::NotFound(format!(
                    "device '{device_name}' not found in snapshot '{}'",
                    self.id
                ))
            })
    }

    /// Hydrates ONLY a single device on demand, returning an owned [`NeutralDeviceConfig`].
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::NotFound`] if the device does not exist, or
    /// [`ServerError::BadRequest`] if the device config fails to parse.
    pub fn hydrate_single_device(
        &self,
        device_name: &str,
    ) -> Result<NeutralDeviceConfig, ServerError> {
        self.hydrate_single_device_arc(device_name)
            .map(|arc| (*arc).clone())
    }

    /// Computes a bounded Cone-of-Influence device list around `seeds` without hydrating
    /// the full 4,600-device fleet.
    #[must_use]
    pub fn expand_lazy_coi(
        &self,
        seeds: &[String],
        max_hops: usize,
        max_devices: usize,
    ) -> Vec<String> {
        let valid: BTreeSet<String> = self.device_names().into_iter().collect();
        let mut selected: BTreeSet<String> = BTreeSet::new();
        let mut queue: VecDeque<(String, usize)> = VecDeque::new();

        for seed in seeds {
            if valid.contains(seed) && selected.insert(seed.clone()) {
                queue.push_back((seed.clone(), 0));
            }
        }
        if selected.is_empty() {
            return Vec::new();
        }

        // 1. Expand along explicit Layer1Topology edges up to `max_hops`.
        if let Some(l1) = &self.layer1_topology {
            expand_l1_coi_bfs(l1, &valid, max_hops, max_devices, &mut selected, &mut queue);
        }

        // 2. If no L1 sidecar expanded the seed, include a bounded set of same-site peers
        // (preferring already-hydrated peers first to avoid cold disk/parse overhead).
        if selected.len() <= seeds.len() && !self.lazy_files.is_empty() {
            let fallback_cap = max_devices.min(12);
            let seed_sites: BTreeSet<String> = selected
                .iter()
                .filter_map(|s| self.lazy_files.get(s).map(|e| e.site.clone()))
                .collect();
            if let Some(lazy) = &self.lazy_snapshot {
                for (name, entry) in &self.lazy_files {
                    if selected.len() >= fallback_cap {
                        break;
                    }
                    if seed_sites.contains(&entry.site) && lazy.is_hydrated(name) {
                        selected.insert(name.clone());
                    }
                }
            }
            for (name, entry) in &self.lazy_files {
                if selected.len() >= fallback_cap {
                    break;
                }
                if seed_sites.contains(&entry.site) {
                    selected.insert(name.clone());
                }
            }
        }

        selected.into_iter().collect()
    }

    /// Returns (and lazily caches) the compact [`crate::skeleton::FleetRoutingSkeleton`] v2
    /// indexing IPs, connected subnets, VIPs, VRF route targets, EVPN VNIs, BGP/tunnel peers,
    /// and L1/L2/L3/overlay adjacency.
    #[must_use]
    pub fn routing_skeleton(&self) -> Arc<crate::skeleton::FleetRoutingSkeleton> {
        if let Ok(guard) = self.routing_skeleton.read()
            && let Some(skel) = guard.as_ref()
        {
            return Arc::clone(skel);
        }
        let built = if let Some(lazy) = &self.lazy_snapshot {
            lazy.skeleton()
                .unwrap_or_else(|_| Arc::new(crate::skeleton::FleetRoutingSkeleton::default()))
        } else {
            self.network
                .skeleton()
                .unwrap_or_else(|_| Arc::new(crate::skeleton::FleetRoutingSkeleton::default()))
        };
        if let Ok(mut guard) = self.routing_skeleton.write() {
            *guard = Some(Arc::clone(&built));
        }
        built
    }

    /// Resolves a raw IP address or CIDR prefix against the fleet routing skeleton without
    /// hydrating full device ASTs.
    #[must_use]
    pub fn resolve_lazy_ip_or_prefix_seeds(&self, spec: &str) -> Vec<String> {
        let trimmed = spec.trim();
        let skel = self.routing_skeleton();
        if let Ok(ip) = trimmed.parse::<IpAddr>() {
            return skel.resolve_ip_devices(ip);
        }
        if let Ok(pfx) = trimmed.parse::<IpPrefix>() {
            return skel.resolve_prefix_devices(pfx);
        }
        Vec::new()
    }

    /// Computes the **complete uncapped L1/L2/L3/BGP/VXLAN/tunnel transit cone** between
    /// `src_seeds` and `dst_seeds` / `target_ips` on a lazy repository.
    #[must_use]
    pub fn expand_transit_cone(
        &self,
        src_seeds: &[String],
        dst_seeds: &[String],
        target_ips: &[IpAddr],
    ) -> Vec<String> {
        self.routing_skeleton()
            .expand_transit_cone(src_seeds, dst_seeds, target_ips)
    }

    /// Expands `seeds` across actual L1/L2/L3/BGP/overlay neighbors up to `max_hops` with
    /// **zero artificial 16- or 60-device cap** (falling back to up to 12 same-site peers
    /// only when a seed has zero connected neighbors).
    #[must_use]
    pub fn expand_lazy_neighborhood_uncapped(
        &self,
        seeds: &[String],
        max_hops: usize,
    ) -> Vec<String> {
        // Fast path: if all seeds have zero L1 edges and we haven't built the full skeleton yet,
        // check if seeds are a single isolated lookup vs connected topology.
        let mut connected = self
            .routing_skeleton()
            .expand_neighborhood_uncapped(seeds, max_hops);
        if connected.len() <= seeds.len() && !self.lazy_files.is_empty() {
            let fallback = self.expand_lazy_coi(seeds, max_hops, 12);
            let mut merged: BTreeSet<String> = connected.into_iter().collect();
            merged.extend(fallback);
            connected = merged.into_iter().collect();
        }
        connected
    }

    /// Partitions `filter_nodes` (or all fleet devices when `None`) into connected-component /
    /// site-cohort batches for bounded-RAM fleet assertions and dataplane questions.
    #[must_use]
    pub fn partition_lazy_connected_batches(
        &self,
        filter_nodes: Option<&[String]>,
        target_batch: usize,
    ) -> Vec<Vec<String>> {
        let filter_set: Option<BTreeSet<String>> =
            filter_nodes.map(|ns| ns.iter().cloned().collect());
        let sites: BTreeMap<String, String> = self
            .lazy_files
            .iter()
            .map(|(k, v)| (k.clone(), v.site.clone()))
            .collect();
        self.routing_skeleton().partition_connected_batches(
            filter_set.as_ref(),
            &sites,
            target_batch,
        )
    }

    /// Returns all device names matching `pattern` regex (case-insensitive unless explicit
    /// `(?...)` flags are provided) without hydrating any configs.
    #[must_use]
    pub fn match_devices_regex(&self, pattern: &str) -> Vec<String> {
        let trimmed = pattern.trim();
        if trimmed.is_empty() {
            return self.device_names();
        }
        self.device_names()
            .into_iter()
            .filter(|name| regex_matches_device(trimmed, name))
            .collect()
    }

    /// Returns member device names matching a folded `cohort_id`
    /// (`"<site>:<role>:<platform>"`, `"regex:<key>"`, or `"other_fleet"`),
    /// scanning `lazy_files` directly without allocating 4,600+ summary structs.
    ///
    /// Pass `max_devices = None` to return all members without artificial caps.
    #[must_use]
    pub fn cohort_members(
        &self,
        cohort_id: &str,
        cohort_regex: Option<&str>,
        max_devices: Option<usize>,
    ) -> Vec<String> {
        let cap = max_devices.unwrap_or(usize::MAX);
        let mut out = Vec::with_capacity(cap.min(64));
        let is_other = cohort_id == "other_fleet";
        let regex_key = cohort_id.strip_prefix("regex:");
        let cregex = cohort_regex.map(str::trim).filter(|s| !s.is_empty());

        let matches_entry = |id: &str, site: &str, role: &str, plat: Option<Platform>| -> bool {
            if let Some(target_key) = regex_key {
                if let Some(pat) = cregex {
                    extract_cohort_key(pat, id).unwrap_or_else(|| "other".to_string()) == target_key
                } else {
                    site.eq_ignore_ascii_case(target_key)
                }
            } else {
                is_other || matches_cohort_id(cohort_id, site, role, plat)
            }
        };

        for (id, entry) in &self.lazy_files {
            if out.len() >= cap {
                break;
            }
            if matches_entry(id, &entry.site, &entry.role, Some(entry.platform)) {
                out.push(id.clone());
            }
        }
        if out.len() < cap && self.network.stats().total_devices > 0 {
            for name in self.network.device_names() {
                if out.len() >= cap {
                    break;
                }
                if self.lazy_files.contains_key(&name) {
                    continue;
                }
                let site = infer_site_hint(&name, None);
                let role = infer_role_hint(&name);
                if matches_entry(&name, &site, role, None) {
                    out.push(name);
                }
            }
        }
        out
    }

    /// Returns a cached lightweight [`DeviceGraphSummary`] for `device_name`, if hydrated
    /// (updating LRU recency).
    #[must_use]
    pub fn device_graph_summary(&self, device_name: &str) -> Option<Arc<DeviceGraphSummary>> {
        self.device_graph_summaries
            .write()
            .ok()
            .and_then(|mut g| g.get(&device_name.to_string()).cloned())
    }

    /// Returns the number of cached lightweight [`DeviceGraphSummary`] records.
    #[must_use]
    pub fn cached_summary_count(&self) -> usize {
        self.device_graph_summaries.read().map_or(0, |g| g.len())
    }

    /// Hydrates ONLY `device_names` (in parallel for lazy file-backed devices) and returns
    /// a scoped [`NetworkSnapshot`] without touching the rest of the fleet.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::Internal`] if hydrating non-lazy devices fails.
    pub fn build_scoped_snapshot(
        &self,
        device_names: &[String],
    ) -> Result<NetworkSnapshot, ServerError> {
        self.build_scoped_snapshot_inner(device_names, false)
    }

    /// Fast topology-projection variant of [`Self::build_scoped_snapshot`] used by live UI
    /// `/graph` requests: skips synchronous 8-driver `detect_platform_best_fit()` trial-loads
    /// when initial parsing succeeds, relying on O(1) header signature detection instead.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::Internal`] if hydrating non-lazy devices fails.
    pub fn build_scoped_snapshot_for_topology(
        &self,
        device_names: &[String],
    ) -> Result<NetworkSnapshot, ServerError> {
        self.build_scoped_snapshot_inner(device_names, true)
    }

    /// Builds an ephemeral [`NetworkSnapshot`] for `device_names` (including Layer 1 sidecars,
    /// operational facts, hosts, and scenario extras) **without** inserting newly parsed ASTs
    /// into `hydrated_lazy` or `device_graph_summaries`, so streaming fleet evaluations drop
    /// every batch's ASTs and [`Dataplane`] immediately upon completion.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::Internal`] if hydrating non-lazy devices fails.
    pub fn build_ephemeral_snapshot(
        &self,
        device_names: &[String],
    ) -> Result<NetworkSnapshot, ServerError> {
        self.assemble_devices_snapshot(device_names, false, false, true)
    }

    /// Streams `device_names` in bounded parallel batches of `batch_size`, building an ephemeral
    /// [`NetworkSnapshot`] per batch and dropping it immediately after `on_batch` returns so peak
    /// RAM stays bounded regardless of total fleet size.
    pub fn stream_ephemeral_batches(
        &self,
        device_names: &[String],
        batch_size: usize,
        cancel: &std::sync::atomic::AtomicBool,
        mut on_batch: impl FnMut(&NetworkSnapshot, usize),
    ) {
        let step = batch_size.max(1);
        for chunk in device_names.chunks(step) {
            if cancel.load(std::sync::atomic::Ordering::Relaxed) {
                break;
            }
            let snap = self
                .assemble_devices_snapshot(chunk, false, false, false)
                .unwrap_or_default();
            on_batch(&snap, chunk.len());
        }
        // Ensure streaming scans leave no lingering full snapshot or weak dataplane references.
        if self.is_large_lazy_fleet() {
            if let Ok(mut g) = self.snapshot_cache.write() {
                let _ = g.take();
            }
            if let Ok(mut g) = self.dataplane_cache.write() {
                *g = Weak::new();
            }
        }
    }

    fn build_scoped_snapshot_inner(
        &self,
        device_names: &[String],
        fast_topology: bool,
    ) -> Result<NetworkSnapshot, ServerError> {
        self.assemble_devices_snapshot(device_names, fast_topology, true, true)
    }

    #[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
    fn assemble_devices_snapshot(
        &self,
        device_names: &[String],
        fast_topology: bool,
        cache_hydrated: bool,
        attach_extras: bool,
    ) -> Result<NetworkSnapshot, ServerError> {
        let mut snap = NetworkSnapshot::new();
        let mut need_network = false;

        let map_dev_ref = |dev: &NeutralDeviceConfig| {
            if fast_topology {
                strip_for_topology_ref(dev)
            } else {
                dev.clone()
            }
        };

        if let Some(lazy) = &self.lazy_snapshot {
            let stream_large_fleet = device_names.len() > 512 && !self.lazy_sources.is_empty();
            if stream_large_fleet {
                // Stream large full-fleet hydration through a bounded pipelined channel with
                // <= 4 concurrent parsing threads directly into `NetworkSnapshot::insert_devices`.
                // Each device is interned and its duplicate heap allocations freed as soon as a
                // worker finishes it, capping un-interned devices in flight to <= 2 * workers
                // while overlapping parsing and interning with zero chunk-barrier stalls.
                const STREAM_MAX_WORKERS: usize = 4;
                let opts = LoweringOptions {
                    mode: LoweringMode::ActiveOnly,
                    retain_provenance: false,
                    retain_residual: false,
                };
                let all_sources: Vec<(&str, &LazyDeviceSource)> = device_names
                    .iter()
                    .filter_map(|name| self.lazy_sources.get(name).map(|src| (name.as_str(), src)))
                    .collect();
                let max_workers = std::thread::available_parallelism()
                    .map_or(STREAM_MAX_WORKERS, std::num::NonZeroUsize::get)
                    .clamp(1, STREAM_MAX_WORKERS)
                    .min(all_sources.len().max(1));
                let source_root = self.source_path.as_deref();
                let next_idx = std::sync::atomic::AtomicUsize::new(0);
                let (tx, rx) = std::sync::mpsc::sync_channel::<(
                    String,
                    NeutralDeviceConfig,
                    Option<(Platform, PathBuf)>,
                )>(max_workers);
                std::thread::scope(|scope| {
                    for _ in 0..max_workers {
                        let tx = tx.clone();
                        let next_idx = &next_idx;
                        let all_sources = &all_sources;
                        scope.spawn(move || {
                            loop {
                                let idx =
                                    next_idx.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                let Some(&(name, src)) = all_sources.get(idx) else {
                                    break;
                                };
                                let file_source = match (&src.kind, &src.path) {
                                    (DetectedSourceKind::CoreCli(plat), Some(p)) => {
                                        Some((*plat, p.clone()))
                                    }
                                    _ => None,
                                };
                                match hydrate_device_source_arc(src, source_root, opts) {
                                    Ok(dev_arc) => {
                                        let mut owned = if fast_topology {
                                            strip_for_topology_ref(&dev_arc)
                                        } else {
                                            Arc::try_unwrap(dev_arc)
                                                .unwrap_or_else(|a| (*a).clone())
                                        };
                                        // On large disk-backed fleets (where `DeviceSource` is
                                        // registered for on-demand single-device hydration), drop
                                        // Ring 2 `VendorExtension` alongside Ring 3 `ResidualConfig`
                                        // to eliminate ~500+ MiB of unique vendor-stanza strings.
                                        owned.vendor_ext = None;
                                        if tx.send((name.to_owned(), owned, file_source)).is_err() {
                                            break;
                                        }
                                    }
                                    Err(err) => {
                                        tracing::debug!(
                                            device = %name,
                                            error = %err,
                                            "skipping unparseable device during streamed hydration"
                                        );
                                    }
                                }
                            }
                        });
                    }
                    drop(tx);
                    for (name, owned, file_source) in rx {
                        if let Some((plat, p)) = file_source {
                            snap.set_device_source(
                                name.clone(),
                                hier_config_topology::DeviceSource::new(
                                    plat,
                                    p.to_string_lossy().into_owned(),
                                ),
                            );
                        }
                        snap.insert_devices(std::iter::once((name, owned)));
                    }
                });
            } else if cache_hydrated {
                let hydrated: Vec<(String, Arc<NeutralDeviceConfig>)> =
                    run_parallel_chunks(device_names, |chunk| {
                        let mut local = Vec::with_capacity(chunk.len());
                        for name in chunk {
                            match lazy.hydrate_single_device(name) {
                                Ok(dev) => local.push((name.clone(), dev)),
                                Err(err) => {
                                    tracing::debug!(
                                        device = %name,
                                        error = %err,
                                        "skipping unparseable device during scoped hydration"
                                    );
                                }
                            }
                        }
                        local
                    })
                    .into_iter()
                    .flatten()
                    .collect();

                if let Ok(mut sum_guard) = self.device_graph_summaries.write() {
                    for (name, dev) in &hydrated {
                        sum_guard.insert(
                            name.clone(),
                            Arc::new(DeviceGraphSummary::from_neutral(name.clone(), dev)),
                        );
                    }
                }
                snap.insert_devices(
                    hydrated
                        .into_iter()
                        .map(|(name, dev)| (name, map_dev_ref(&dev))),
                );
            } else {
                // Ephemeral streaming mode: bypass cache insertion so single-pass fleet scans
                // never evict hot Protected interactive cone entries.
                let ephemeral_sources: Vec<(String, &LazyDeviceSource)> = device_names
                    .iter()
                    .filter_map(|name| self.lazy_sources.get(name).map(|src| (name.clone(), src)))
                    .collect();
                let parsed = run_parallel_chunks(&ephemeral_sources, |chunk| {
                    let mut local = Vec::with_capacity(chunk.len());
                    for (name, src) in chunk {
                        let opts = LoweringOptions {
                            mode: LoweringMode::Full,
                            ..LoweringOptions::default()
                        };
                        match hydrate_device_source_arc(src, self.source_path.as_deref(), opts) {
                            Ok(dev) => local.push((name.clone(), dev)),
                            Err(err) => {
                                tracing::debug!(
                                    device = %name,
                                    error = %err,
                                    "skipping unparseable device during ephemeral batch"
                                );
                            }
                        }
                    }
                    local
                });
                snap.insert_devices(parsed.into_iter().flatten().map(|(name, dev)| {
                    let owned = if fast_topology {
                        strip_for_topology_ref(&dev)
                    } else {
                        Arc::try_unwrap(dev).unwrap_or_else(|a| (*a).clone())
                    };
                    (name, owned)
                }));
            }
        } else {
            need_network = true;
        }

        if need_network && self.network.stats().total_devices > 0 {
            let mut missing = Vec::new();
            for name in device_names {
                if let Ok(dev) = self.network.hydrate_single_device(name) {
                    snap = snap.with_device(name.clone(), map_dev_ref(&dev));
                } else {
                    missing.push(name);
                }
            }
            if !missing.is_empty()
                && let Ok(net_snap) = self.network.preload()
            {
                for name in missing {
                    if let Some(dev) = net_snap.device(name) {
                        snap = snap.with_device(name.clone(), map_dev_ref(dev));
                    }
                }
            }
        }

        if attach_extras {
            if let Some(l1) = &self.layer1_topology {
                snap = snap.with_layer1(l1.clone());
            }
            if let Some(facts) = &self.operational_facts {
                let _ = snap.apply_fact_bundle(facts);
            }
            for host in &self.hosts {
                snap = snap.with_host(host.clone());
            }
            apply_scenario_extras_to_snapshot(self, &mut snap)?;
        }
        snap.compact_intern_tables();
        Ok(snap)
    }

    /// Returns the cached materialized [`NetworkSnapshot`], hydrating once on first call
    /// (in parallel and resiliently skipping any stray unparseable files for lazy repos).
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::Internal`] if hydrating the underlying [`Network`] fails.
    pub fn snapshot(&self) -> Result<Arc<NetworkSnapshot>, ServerError> {
        if let Ok(guard) = self.snapshot_cache.read()
            && let Some(snap) = guard.as_ref()
        {
            return Ok(Arc::clone(snap));
        }
        let snap = if self.lazy_snapshot.is_none() && self.lazy_files.is_empty() {
            let mut s = self
                .network
                .preload()
                .map_err(|err| ServerError::Internal(err.to_string()))?;
            for host in &self.hosts {
                s = s.with_host(host.clone());
            }
            apply_scenario_extras_to_snapshot(self, &mut s)?;
            s
        } else {
            let all_names: Vec<String> = self.device_names();
            self.build_scoped_snapshot(&all_names)?
        };
        let arc = Arc::new(snap);
        if !self.is_large_lazy_fleet()
            && let Ok(mut guard) = self.snapshot_cache.write()
        {
            *guard = Some(Arc::clone(&arc));
        }
        Ok(arc)
    }

    /// Returns a converged [`Dataplane`], sharing an active instance via a weak reference
    /// (`Weak<Dataplane>`) so multi-GB allocations are freed immediately once callers drop it.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::Internal`] if snapshot hydration fails.
    pub fn dataplane(&self) -> Result<Arc<Dataplane>, ServerError> {
        if let Ok(guard) = self.dataplane_cache.read()
            && let Some(dp) = guard.upgrade()
        {
            return Ok(dp);
        }
        let snap = self.snapshot()?;
        let dp = Arc::new(Dataplane::from_snapshot_lazy(&snap));
        if let Ok(mut guard) = self.dataplane_cache.write() {
            *guard = Arc::downgrade(&dp);
        }
        Ok(dp)
    }
}

/// Clones ONLY Ring 1 `NeutralConfig` topology fields without deep-cloning Ring 2
/// (`VendorExtension`), Ring 3 (`ResidualConfig` AST), or CLI provenance.
fn strip_for_topology_ref(dev: &NeutralDeviceConfig) -> NeutralDeviceConfig {
    NeutralDeviceConfig::from_neutral(dev.neutral.clone())
}

fn matches_cohort_id(cohort_id: &str, site: &str, role: &str, platform: Option<Platform>) -> bool {
    let mut parts = cohort_id.splitn(3, ':');
    let (Some(c_site), Some(c_role), Some(c_plat)) = (parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    if c_site != site || c_role != role {
        return false;
    }
    match platform {
        Some(p) => format!("{p:?}").eq_ignore_ascii_case(c_plat),
        None => c_plat.eq_ignore_ascii_case("generic"),
    }
}

fn expand_l1_coi_bfs(
    l1: &Layer1Topology,
    valid: &BTreeSet<String>,
    max_hops: usize,
    max_devices: usize,
    selected: &mut BTreeSet<String>,
    queue: &mut VecDeque<(String, usize)>,
) {
    let mut adj: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for edge in l1.edges() {
        adj.entry(edge.node1.node.as_str())
            .or_default()
            .push(edge.node2.node.as_str());
        adj.entry(edge.node2.node.as_str())
            .or_default()
            .push(edge.node1.node.as_str());
    }
    while let Some((curr, depth)) = queue.pop_front() {
        if depth >= max_hops || selected.len() >= max_devices {
            break;
        }
        let Some(nbrs) = adj.get(curr.as_str()) else {
            continue;
        };
        for &nbr in nbrs {
            if selected.len() >= max_devices {
                break;
            }
            if valid.contains(nbr) && selected.insert(nbr.to_string()) {
                queue.push_back((nbr.to_string(), depth + 1));
            }
        }
    }
}

fn run_parallel_chunks<T: Sync, R: Send>(items: &[T], f: impl Fn(&[T]) -> R + Sync) -> Vec<R> {
    if items.is_empty() {
        return Vec::new();
    }
    if items.len() < 32 {
        return vec![f(items)];
    }
    let workers = std::thread::available_parallelism()
        .map_or(4, std::num::NonZeroUsize::get)
        .clamp(1, 4)
        .min(items.len());
    let chunk_size = items.len().div_ceil(workers);
    std::thread::scope(|scope| {
        let handles: Vec<_> = items
            .chunks(chunk_size)
            .map(|chunk| scope.spawn(|| f(chunk)))
            .collect();
        handles.into_iter().filter_map(|h| h.join().ok()).collect()
    })
}

/// Loads a standard snapshot directory (`configs/` or root + optional `layer1_topology.json`)
/// using the unified lazy engine (`0` upfront config AST parses even when `configs/` exists).
///
/// # Errors
///
/// Returns [`ServerError::BadRequest`] or [`ServerError::NotFound`] if the directory cannot be opened.
pub fn load_snapshot_dir(id: impl Into<String>, dir: &Path) -> Result<LoadedDataset, ServerError> {
    load_directory_lazy(
        id,
        dir,
        None,
        None,
        configured_hydrated_cache_max_bytes(),
        "Snapshot directory",
    )
}

fn path_ext(path: &Path) -> Option<&str> {
    path.extension().and_then(|s| s.to_str())
}

fn path_name_or<'a>(path: &'a Path, fallback: &'a str) -> &'a str {
    path.file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(fallback)
}

fn read_text_internal(path: &Path) -> Result<String, ServerError> {
    fs::read_to_string(path)
        .map_err(|err| ServerError::Internal(format!("failed to read '{}': {err}", path.display())))
}

fn find_layer1_sidecar(dir: &Path) -> Option<PathBuf> {
    ["layer1_topology.json", "topology.json"]
        .into_iter()
        .map(|name| dir.join(name))
        .find(|p| p.is_file())
}

fn is_config_cli_ext(path: &Path) -> bool {
    matches!(path_ext(path), Some("cfg" | "conf" | "txt"))
}

fn is_metadata_json(path: &Path) -> bool {
    matches!(
        path.file_name().and_then(|s| s.to_str()),
        Some(
            "layer1_topology.json"
                | "topology.json"
                | "facts.json"
                | "manifest.json"
                | "inventory.json",
        )
    )
}

fn parse_layer1_file(path: &Path) -> Result<Layer1Topology, ServerError> {
    #[derive(Deserialize)]
    struct RawEndpoint {
        node: String,
        interface: String,
    }
    #[derive(Deserialize)]
    struct RawEdge {
        node1: RawEndpoint,
        node2: RawEndpoint,
    }
    #[derive(Deserialize)]
    struct RawL1Doc {
        #[serde(default)]
        edges: Vec<RawEdge>,
    }

    let text = read_text_internal(path)?;
    let doc: RawL1Doc = serde_json::from_str(&text).map_err(|err| {
        ServerError::BadRequest(format!(
            "invalid layer1 topology JSON '{}': {err}",
            path.display()
        ))
    })?;
    let mut l1 = Layer1Topology::new();
    for edge in doc.edges {
        l1.add_edge(Layer1Edge::new(
            NodeInterface::new(edge.node1.node, edge.node1.interface),
            NodeInterface::new(edge.node2.node, edge.node2.interface),
        ));
    }
    Ok(l1)
}

fn scan_example_config_files(dir: &Path) -> Vec<PathBuf> {
    let scan_root = if dir.join("configs").is_dir() {
        dir.join("configs")
    } else {
        dir.to_path_buf()
    };
    let Ok(entries) = fs::read_dir(&scan_root) else {
        return Vec::new();
    };
    let mut files: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|path| {
            path.is_file()
                && !is_metadata_json(path)
                && (is_config_cli_ext(path) || path_ext(path) == Some("json"))
        })
        .collect();
    files.sort();
    files
}

/// Discovers self-contained example directories under `examples_root`.
///
/// # Errors
///
/// Returns [`ServerError::NotFound`] if `examples_root` cannot be read.
pub fn discover_examples(examples_root: &Path) -> Result<Vec<DatasetCatalogEntry>, ServerError> {
    let entries = fs::read_dir(examples_root).map_err(|err| {
        ServerError::NotFound(format!(
            "examples directory '{}' cannot be read: {err}",
            examples_root.display()
        ))
    })?;
    let mut catalog = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let Some(dir_name) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if dir_name.starts_with('.') || dir_name.starts_with('_') {
            continue;
        }
        let files = scan_example_config_files(&path);
        if files.is_empty() {
            continue;
        }
        catalog.push(DatasetCatalogEntry {
            id: format!("example:{dir_name}"),
            kind: DatasetKind::ExampleDir,
            name: dir_name.to_string(),
            description: Some(format!(
                "Example directory '{dir_name}' ({} config files)",
                files.len()
            )),
            device_count: files.len(),
            preset_count: 0,
            loaded: false,
        });
    }
    catalog.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(catalog)
}

/// Loads a specific example directory `dir_name` inside `examples_root` as `example:<dir_name>`.
///
/// Supports mixed vendor CLI files (`*.cfg`, `*.conf`) AND `NeutralConfig` / `DeviceConfig`
/// JSON files (such as `fw1.json`, `lb1.json`, `nfv-ips1.json`, `sdwan1.json`), plus
/// optional `layer1_topology.json` / `topology.json`.
///
/// # Errors
///
/// Returns [`ServerError`] on sandbox violation, missing directory, or parse failure.
pub fn load_example_dir(
    examples_root: &Path,
    dir_name: &str,
) -> Result<LoadedDataset, ServerError> {
    let dir = resolve_sandboxed_path(examples_root, Path::new(dir_name))?;
    if !dir.is_dir() {
        return Err(ServerError::NotFound(format!(
            "example '{dir_name}' is not a directory"
        )));
    }
    let files = scan_example_config_files(&dir);
    if files.is_empty() {
        return Err(ServerError::BadRequest(format!(
            "example '{dir_name}' contains no loadable config files"
        )));
    }

    let mut cli_configs: BTreeMap<String, String> = BTreeMap::new();
    let mut neutral_overrides: BTreeMap<String, NeutralDeviceConfig> = BTreeMap::new();
    let mut raw_sources: BTreeMap<String, (Option<Platform>, String)> = BTreeMap::new();

    for path in files {
        let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        let text = read_text_internal(&path)?;
        if path_ext(&path) == Some("json") {
            let dev_cfg = parse_neutral_json(&text, stem)?;
            raw_sources.insert(stem.to_string(), (None, text));
            neutral_overrides.insert(stem.to_string(), dev_cfg);
        } else {
            raw_sources.insert(stem.to_string(), (None, text.clone()));
            cli_configs.insert(stem.to_string(), text);
        }
    }

    let mut net = Network::from_configs(cli_configs);
    if let Some(l1_path) = find_layer1_sidecar(&dir) {
        net = net.with_layer1(parse_layer1_file(&l1_path)?);
    }

    let holder = NetworkHolder::from_overrides(net, neutral_overrides)?;
    let mut ds = LoadedDataset::new(
        format!("example:{dir_name}"),
        DatasetKind::ExampleDir,
        dir_name.to_string(),
        holder,
    );
    ds.description = Some(format!("Loaded example directory '{dir_name}'"));
    ds.raw_sources = raw_sources;
    ds.source_path = Some(dir);
    Ok(ds)
}

fn parse_neutral_json(text: &str, name: &str) -> Result<NeutralDeviceConfig, ServerError> {
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(text) {
        return parse_neutral_json_value(&val, name);
    }
    Err(ServerError::BadRequest(format!(
        "failed to parse JSON config '{name}' as valid JSON"
    )))
}

fn parse_neutral_json_value(
    val: &serde_json::Value,
    name: &str,
) -> Result<NeutralDeviceConfig, ServerError> {
    // 1. Full 3-Ring `DeviceConfig` envelope (`{ "neutral": { ... }, "vendor_ext": ... }`).
    if val.get("neutral").is_some() {
        let mut dev: DeviceConfig = serde_json::from_value(val.clone()).map_err(|err| {
            ServerError::BadRequest(format!(
                "failed to parse DeviceConfig JSON for '{name}': {err}"
            ))
        })?;
        dev.neutral.hydrate_map_keys();
        return Ok(dev);
    }

    // 2. Pure `NeutralConfig` JSON (optionally carrying an inline `"vendor_ext"` block).
    let mut neutral_val = val.clone();
    let inline_vendor_ext = neutral_val
        .as_object_mut()
        .and_then(|obj| obj.remove("vendor_ext"));
    let json_str = serde_json::to_string(&neutral_val).map_err(|err| {
        ServerError::BadRequest(format!("failed to serialize NeutralConfig '{name}': {err}"))
    })?;
    let neutral = NeutralConfig::from_json(&json_str).map_err(|err| {
        ServerError::BadRequest(format!(
            "failed to parse JSON config '{name}' as NeutralConfig or DeviceConfig: {err}"
        ))
    })?;
    let mut dev = DeviceConfig::from_neutral(neutral);
    if let Some(ve_val) = inline_vendor_ext
        && !ve_val.is_null()
    {
        let ve: VendorExtension = serde_json::from_value(ve_val).map_err(|err| {
            ServerError::BadRequest(format!(
                "failed to parse vendor_ext JSON for '{name}': {err}"
            ))
        })?;
        dev.vendor_ext = Some(Arc::new(ve));
    }
    Ok(dev)
}

fn apply_scenario_extras_to_snapshot(
    ds: &LoadedDataset,
    snap: &mut NetworkSnapshot,
) -> Result<(), ServerError> {
    if let Some(isp_val) = &ds.isp_configuration {
        let raw = serde_json::to_string(isp_val)
            .map_err(|err| ServerError::BadRequest(format!("isp_configuration error: {err}")))?;
        let _ = apply_isp_configuration_json(snap, &raw)
            .map_err(|err| ServerError::BadRequest(format!("isp_configuration error: {err}")))?;
    }
    for ann in &ds.external_bgp_announcements {
        *snap = std::mem::take(snap).with_external_bgp_announcement(ann.clone());
    }
    for (fqdn, pfxs) in &ds.fqdn_resolutions {
        *snap = std::mem::take(snap).with_fqdn_resolution(fqdn, pfxs.clone());
    }
    for (svc, eps) in &ds.isdb_resolutions {
        *snap = std::mem::take(snap).with_isdb_resolution(svc, eps.clone());
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Declarative JSON Scenario Loader (`testdata/scenarios/{native,behavioral}/*.json`)
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct ScenarioHeader {
    #[serde(default)]
    schema_version: u32,
    #[serde(default)]
    name: String,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    devices: Vec<serde_json::Value>,
    #[serde(default)]
    checks: Vec<serde_json::Value>,
    #[serde(default)]
    audit_suite: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
struct DeclarativeScenarioDoc {
    schema_version: u32,
    name: String,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    devices: Vec<ScenarioDeviceDoc>,
    #[serde(default)]
    layer1_edges: Vec<ScenarioL1EdgeDoc>,
    #[serde(default)]
    hosts: Vec<ScenarioHostDoc>,
    #[serde(default)]
    cloud: Option<ScenarioCloudDoc>,
    #[serde(default)]
    firewall_manager: Option<ScenarioFirewallManagerDoc>,
    #[serde(default)]
    isp_configuration: Option<serde_json::Value>,
    #[serde(default)]
    external_bgp_announcements: Vec<ExternalBgpAnnouncement>,
    #[serde(default)]
    fqdn_resolutions: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    isdb_resolutions: BTreeMap<String, Vec<ScenarioIsdbEndpointDoc>>,
    #[serde(default)]
    operational_facts: Option<OperationalFactBundle>,
    #[serde(default)]
    checks: Vec<ScenarioCheckRecord>,
    #[serde(default)]
    audit_suite: Option<serde_json::Value>,
    #[serde(default)]
    builtin_hygiene_checks: Option<bool>,
}

#[derive(Debug, Deserialize)]
struct ScenarioIsdbEndpointDoc {
    prefix: String,
    #[serde(default)]
    protocol: String,
    #[serde(default)]
    dst_port: Option<(u16, u16)>,
}

#[derive(Debug, Deserialize)]
struct ScenarioGeneratedStaticRoutes {
    count: usize,
    #[serde(default = "default_gen_base_ip")]
    base_ip: IpAddr,
    #[serde(default = "default_gen_prefix_len")]
    prefix_len: u8,
    next_hop: IpAddr,
    #[serde(default)]
    vrf: Option<String>,
}

const fn default_gen_base_ip() -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(10, 100, 0, 0))
}

const fn default_gen_prefix_len() -> u8 {
    24
}

#[derive(Debug, Deserialize)]
struct ScenarioActiveMulticastSource {
    #[serde(default)]
    vrf: Option<String>,
    source: IpAddr,
    group: IpAddr,
    #[serde(default)]
    ingress_iface: Option<String>,
    #[serde(default)]
    rate_kbps: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct ScenarioDeviceDoc {
    name: String,
    platform: String,
    #[serde(default)]
    config: Option<String>,
    #[serde(default)]
    config_file: Option<String>,
    #[serde(default)]
    neutral: Option<serde_json::Value>,
    #[serde(default)]
    vendor_ext: Option<serde_json::Value>,
    #[serde(default)]
    transparent_bridges: Vec<serde_json::Value>,
    #[serde(default)]
    sdwan_overlay: Option<serde_json::Value>,
    #[serde(default)]
    generated_static_routes: Vec<ScenarioGeneratedStaticRoutes>,
    #[serde(default)]
    active_multicast_sources: Vec<ScenarioActiveMulticastSource>,
}

#[derive(Debug, Deserialize)]
struct ScenarioL1EdgeDoc {
    node1: String,
    iface1: String,
    node2: String,
    iface2: String,
}

#[derive(Debug, Deserialize)]
struct ScenarioHostDoc {
    name: String,
    #[serde(default = "default_eth0")]
    interface: String,
    #[serde(default)]
    ipv4_addresses: Vec<String>,
    #[serde(default)]
    ipv6_addresses: Vec<String>,
    #[serde(default)]
    gateway_ipv4: Option<Ipv4Addr>,
    #[serde(default)]
    gateway_ipv6: Option<Ipv6Addr>,
    #[serde(default)]
    vrf: Option<String>,
}

fn default_eth0() -> String {
    "eth0".to_string()
}

#[derive(Debug, Deserialize)]
#[allow(clippy::struct_field_names)]
struct ScenarioCloudDoc {
    #[serde(default, alias = "aws")]
    aws_json: Option<serde_json::Value>,
    #[serde(default, alias = "azure")]
    azure_json: Option<serde_json::Value>,
    #[serde(default, alias = "gcp")]
    gcp_json: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
struct ScenarioFirewallManagerDoc {
    #[serde(default)]
    panorama_json: Option<serde_json::Value>,
    #[serde(default)]
    fortimanager_json: Option<serde_json::Value>,
}

fn parse_standard_platform(raw: &str) -> Option<Platform> {
    let norm = raw.trim().to_ascii_uppercase().replace('-', "_");
    match norm.as_str() {
        "CISCO_IOSXE" | "IOSXE" => Some(Platform::CiscoIos),
        "COMWARE" => Some(Platform::HpComware5),
        "SRLINUX" => Some(Platform::NokiaSrl),
        _ => norm.parse::<Platform>().ok(),
    }
}

fn parse_lb_codec(text: &str, f: fn(&str, &mut NeutralConfig)) -> NeutralDeviceConfig {
    let mut neutral = NeutralConfig::default();
    f(text, &mut neutral);
    DeviceConfig::from_neutral(neutral)
}

fn parse_standalone_codec(
    dev_name: &str,
    platform_raw: &str,
    text: &str,
) -> Result<NeutralDeviceConfig, ServerError> {
    let norm = platform_raw.trim().to_ascii_uppercase().replace('-', "_");
    let neutral_fn: Option<fn(&str) -> NeutralConfig> = match norm.as_str() {
        "CISCO_ASA" | "ASA" => Some(parse_cisco_asa_config),
        "PALO_ALTO" | "PANOS" | "PALOALTO" => Some(parse_palo_alto_config),
        "PALOALTO_ION" | "PALO_ALTO_ION" | "PRISMA_SDWAN" => Some(parse_palo_alto_ion_config),
        "CHECKPOINT" => Some(parse_checkpoint_config),
        "FRR" | "FRR_CUMULUS_SONIC" | "CUMULUS" | "SONIC" => Some(parse_frr_cumulus_sonic_config),
        "NOKIA_SROS" | "SROS" => Some(parse_nokia_sros_config),
        "F5_TMSH" => Some(parse_f5_tmsh_config),
        "FASTPATH" => Some(parse_fastpath_config),
        "MRV" => Some(parse_mrv_config),
        _ => None,
    };
    if let Some(f) = neutral_fn {
        return Ok(DeviceConfig::from_neutral(f(text)));
    }
    match norm.as_str() {
        "LINUX" => parse_linux_network_config(text)
            .map_err(|err| ServerError::BadRequest(format!("linux parse error: {err}"))),
        "OPENCONFIG" => parse_openconfig_json(dev_name, text)
            .map(DeviceConfig::from_neutral)
            .map_err(|err| ServerError::BadRequest(format!("openconfig parse error: {err}"))),
        "F5_BIGIP" | "BIGIP" => Ok(parse_lb_codec(text, parse_f5_bigip_lb)),
        "A10_SLB" | "A10_ACOS" | "A10" | "ACOS" => Ok(parse_lb_codec(text, parse_a10_slb)),
        "HAPROXY" => Ok(parse_lb_codec(text, parse_haproxy_lb)),
        "NEUTRAL" | "NEUTRAL_JSON" | "JSON" => parse_neutral_json(text, dev_name),
        other => Err(ServerError::BadRequest(format!(
            "unsupported scenario platform '{other}'"
        ))),
    }
}

fn collect_scenario_json_files_recursive(
    root: &Path,
    dir: &Path,
    depth: usize,
    out: &mut Vec<(String, PathBuf)>,
) {
    if depth > 4 {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            if let Some(name) = path.file_name().and_then(|s| s.to_str())
                && !name.starts_with('.')
                && !name.starts_with('_')
            {
                collect_scenario_json_files_recursive(root, &path, depth + 1, out);
            }
            continue;
        }
        if !path.is_file() || path_ext(&path) != Some("json") {
            continue;
        }
        let Some(file_name) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if file_name == "manifest.json" || file_name.ends_with(".override.json") {
            continue;
        }
        let rel = path.strip_prefix(root).unwrap_or(&path);
        let rel_no_ext = normalize_rel_path(&rel.with_extension(""));
        if !rel_no_ext.is_empty() {
            out.push((rel_no_ext, path));
        }
    }
}

/// Discovers declarative `schema_version: 1` JSON scenarios under `scenarios_root`
/// (including subdirectories such as `native/` and `behavioral/`).
///
/// # Errors
///
/// Returns [`ServerError::NotFound`] if `scenarios_root` cannot be read.
pub fn discover_scenarios(scenarios_root: &Path) -> Result<Vec<DatasetCatalogEntry>, ServerError> {
    if !scenarios_root.is_dir() {
        return Err(ServerError::NotFound(format!(
            "scenarios directory '{}' cannot be read",
            scenarios_root.display()
        )));
    }
    let mut candidates = Vec::new();
    collect_scenario_json_files_recursive(scenarios_root, scenarios_root, 0, &mut candidates);
    candidates.sort_by(|a, b| a.0.cmp(&b.0));

    let mut catalog = Vec::new();
    for (stem, path) in candidates {
        let Ok(text) = fs::read_to_string(&path) else {
            continue;
        };
        let Ok(header) = serde_json::from_str::<ScenarioHeader>(&text) else {
            continue;
        };
        if header.schema_version != 1 {
            continue;
        }
        let audit_count = header
            .audit_suite
            .as_ref()
            .and_then(|s| s.get("assertions"))
            .and_then(serde_json::Value::as_array)
            .map_or(0, Vec::len);
        catalog.push(DatasetCatalogEntry {
            id: format!("scenario:{stem}"),
            kind: DatasetKind::DeclarativeScenario,
            name: if header.name.is_empty() {
                stem
            } else {
                header.name
            },
            description: header.description,
            device_count: header.devices.len(),
            preset_count: header.checks.len() + audit_count,
            loaded: false,
        });
    }
    catalog.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(catalog)
}

/// Loads a declarative JSON scenario by stem inside `scenarios_root` (sandboxed),
/// supporting both top-level stems (`bgp_session_mcdc`) and subdirectory stems
/// (`behavioral/tri_domain_reference_network` or `native/bgp_session_mcdc`).
///
/// # Errors
///
/// Returns [`ServerError`] on sandbox violation, missing file, or invalid JSON schema.
pub fn load_scenario_by_stem(
    scenarios_root: &Path,
    stem: &str,
) -> Result<LoadedDataset, ServerError> {
    let clean_stem = stem
        .trim()
        .trim_end_matches(".json")
        .trim_end_matches(".JSON");
    let rel_name = format!("{clean_stem}.json");
    let resolved = match resolve_sandboxed_path(scenarios_root, Path::new(&rel_name)) {
        Ok(p) => p,
        Err(ServerError::PathSandboxViolation(msg)) => {
            return Err(ServerError::PathSandboxViolation(msg));
        }
        Err(first_err) => {
            if clean_stem.contains('/') {
                // Also support sibling `../behavioral/...` when `--scenarios-dir` was set to `testdata/scenarios/native`!
                if let Some(parent) = scenarios_root.parent()
                    && scenarios_root
                        .file_name()
                        .and_then(|s| s.to_str())
                        .is_some_and(|n| n == "native" || n == "behavioral")
                    && let Ok(p) = resolve_sandboxed_path(parent, Path::new(&rel_name))
                {
                    p
                } else {
                    return Err(first_err);
                }
            } else {
                let mut found = None;
                for sub in ["native", "behavioral"] {
                    let candidate = format!("{sub}/{clean_stem}.json");
                    if let Ok(p) = resolve_sandboxed_path(scenarios_root, Path::new(&candidate)) {
                        found = Some(p);
                        break;
                    }
                }
                found.ok_or(first_err)?
            }
        }
    };
    let mut ds = load_scenario_file(&resolved)?;
    ds.id = format!("scenario:{clean_stem}");
    Ok(ds)
}

fn load_cloud_provider<T, E: std::fmt::Display>(
    snap: &mut NetworkSnapshot,
    label: &str,
    val: Option<&serde_json::Value>,
    loader: fn(&mut NetworkSnapshot, &str) -> Result<T, E>,
) -> Result<(), ServerError> {
    let Some(v) = val else {
        return Ok(());
    };
    let s = serde_json::to_string(v)
        .map_err(|err| ServerError::BadRequest(format!("{label} json error: {err}")))?;
    loader(snap, &s)
        .map_err(|err| ServerError::BadRequest(format!("{label} cloud load error: {err}")))?;
    Ok(())
}

fn load_cloud_into_scenario(
    cloud: &ScenarioCloudDoc,
    typed_cli: &BTreeMap<String, (Platform, String)>,
    neutral_overrides: &mut BTreeMap<String, NeutralDeviceConfig>,
    raw_sources: &mut BTreeMap<String, (Option<Platform>, String)>,
    l1: &mut Layer1Topology,
    hosts: &mut Vec<HostEndpoint>,
) -> Result<(), ServerError> {
    let mut cloud_snap = if typed_cli.is_empty() {
        NetworkSnapshot::new()
    } else {
        Network::from_typed_configs(typed_cli.clone())
            .preload()
            .map_err(|err| ServerError::BadRequest(format!("scenario CLI preload error: {err}")))?
    };
    for (name, dev) in neutral_overrides.iter() {
        cloud_snap = cloud_snap.with_device(name.clone(), dev.clone());
    }
    if !l1.edges().is_empty() {
        cloud_snap = cloud_snap.with_layer1(l1.clone());
    }
    for host in hosts.iter() {
        cloud_snap = cloud_snap.with_host(host.clone());
    }

    load_cloud_provider(
        &mut cloud_snap,
        "aws",
        cloud.aws_json.as_ref(),
        load_aws_json_into_snapshot,
    )?;
    load_cloud_provider(
        &mut cloud_snap,
        "azure",
        cloud.azure_json.as_ref(),
        load_azure_json_into_snapshot,
    )?;
    load_cloud_provider(
        &mut cloud_snap,
        "gcp",
        cloud.gcp_json.as_ref(),
        load_gcp_json_into_snapshot,
    )?;

    for (name, dev) in cloud_snap.devices() {
        if !typed_cli.contains_key(name) && !neutral_overrides.contains_key(name) {
            let pretty = dev.to_json(false).unwrap_or_else(|_| "{}".to_string());
            raw_sources.insert(name.clone(), (None, pretty));
            neutral_overrides.insert(name.clone(), dev.clone());
        }
    }
    let existing_hosts: BTreeSet<String> = hosts.iter().map(|h| h.name.clone()).collect();
    for (hname, host) in cloud_snap.hosts() {
        if !existing_hosts.contains(hname) {
            hosts.push(host.clone());
        }
    }
    if let Some(cloud_l1) = cloud_snap.raw_layer1() {
        for edge in cloud_l1.edges() {
            l1.add_edge(edge.clone());
        }
    }
    Ok(())
}

fn load_fw_mgr<T, E: std::fmt::Display>(
    label: &str,
    val: Option<&serde_json::Value>,
    parse: fn(&str) -> Result<T, E>,
    flatten: fn(&T) -> Result<BTreeMap<String, NeutralDeviceConfig>, String>,
    out: &mut BTreeMap<String, NeutralDeviceConfig>,
) -> Result<(), ServerError> {
    let Some(v) = val else {
        return Ok(());
    };
    let s = serde_json::to_string(v)
        .map_err(|err| ServerError::BadRequest(format!("{label} json error: {err}")))?;
    let parsed =
        parse(&s).map_err(|err| ServerError::BadRequest(format!("{label} parse error: {err}")))?;
    out.extend(flatten(&parsed).map_err(ServerError::BadRequest)?);
    Ok(())
}

fn load_fw_manager_into_neutrals(
    fwm: &ScenarioFirewallManagerDoc,
    neutral_overrides: &mut BTreeMap<String, NeutralDeviceConfig>,
) -> Result<(), ServerError> {
    load_fw_mgr(
        "panorama",
        fwm.panorama_json.as_ref(),
        parse_panorama_export_json,
        flatten_panorama_all,
        neutral_overrides,
    )?;
    load_fw_mgr(
        "fortimanager",
        fwm.fortimanager_json.as_ref(),
        parse_fortimanager_adom_json,
        flatten_fortimanager_all,
        neutral_overrides,
    )
}

/// Loads a declarative `schema_version: 1` JSON scenario file into a live [`LoadedDataset`].
///
/// # Errors
///
/// Returns [`ServerError`] if reading or parsing the scenario fails.
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
pub fn load_scenario_file(path: &Path) -> Result<LoadedDataset, ServerError> {
    let canon = fs::canonicalize(path).map_err(|err| {
        ServerError::NotFound(format!("scenario '{}' not found: {err}", path.display()))
    })?;
    let base_dir = canon.parent().unwrap_or_else(|| Path::new("."));
    let stem = canon
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("scenario")
        .to_string();

    let text = read_text_internal(&canon)?;
    let doc: DeclarativeScenarioDoc = serde_json::from_str(&text).map_err(|err| {
        ServerError::BadRequest(format!(
            "invalid declarative scenario JSON '{}': {err}",
            canon.display()
        ))
    })?;
    if doc.schema_version != 1 {
        return Err(ServerError::BadRequest(format!(
            "unsupported scenario schema_version {} (expected 1)",
            doc.schema_version
        )));
    }

    let mut typed_cli: BTreeMap<String, (Platform, String)> = BTreeMap::new();
    let mut neutral_overrides: BTreeMap<String, NeutralDeviceConfig> = BTreeMap::new();
    let mut raw_sources: BTreeMap<String, (Option<Platform>, String)> = BTreeMap::new();

    for dev in &doc.devices {
        if let Some(neutral_val) = &dev.neutral {
            let mut parsed_dev = parse_neutral_json_value(neutral_val, &dev.name)?;
            if let Some(ve_val) = &dev.vendor_ext
                && !ve_val.is_null()
            {
                let ve: VendorExtension =
                    serde_json::from_value(ve_val.clone()).map_err(|err| {
                        ServerError::BadRequest(format!(
                            "invalid vendor_ext for device '{}': {err}",
                            dev.name
                        ))
                    })?;
                parsed_dev.vendor_ext = Some(Arc::new(ve));
            }
            apply_device_doc_extras(&mut parsed_dev, dev)?;
            let pretty = parsed_dev
                .to_json(false)
                .unwrap_or_else(|_| "{}".to_string());
            raw_sources.insert(dev.name.clone(), (None, pretty));
            neutral_overrides.insert(dev.name.clone(), parsed_dev);
            continue;
        }

        let cfg_text = match (&dev.config, &dev.config_file) {
            (Some(inline), _) => inline.clone(),
            (None, Some(rel)) => {
                let resolved = resolve_sandboxed_path(base_dir, Path::new(rel))?;
                fs::read_to_string(&resolved).map_err(|err| {
                    ServerError::Internal(format!(
                        "failed to read config_file '{}': {err}",
                        resolved.display()
                    ))
                })?
            }
            (None, None) => String::new(),
        };
        let has_extras = dev.vendor_ext.is_some()
            || !dev.transparent_bridges.is_empty()
            || dev.sdwan_overlay.is_some()
            || !dev.generated_static_routes.is_empty()
            || !dev.active_multicast_sources.is_empty();

        if let Some(plat) = parse_standard_platform(&dev.platform) {
            if has_extras {
                let pre = preprocess_config_text(plat, &cfg_text);
                let tree = Tree::from_str(plat, &pre).map_err(|err| {
                    ServerError::BadRequest(format!("failed to parse '{}': {err}", dev.name))
                })?;
                let mut lowered =
                    lower_tree_with_opts(&tree, LoweringOptions::default()).map_err(|err| {
                        ServerError::BadRequest(format!("failed to lower '{}': {err}", dev.name))
                    })?;
                apply_device_doc_extras(&mut lowered, dev)?;
                raw_sources.insert(dev.name.clone(), (Some(plat), cfg_text));
                neutral_overrides.insert(dev.name.clone(), lowered);
            } else {
                raw_sources.insert(dev.name.clone(), (Some(plat), cfg_text.clone()));
                typed_cli.insert(dev.name.clone(), (plat, cfg_text));
            }
        } else {
            let mut neutral = parse_standalone_codec(&dev.name, &dev.platform, &cfg_text)?;
            apply_device_doc_extras(&mut neutral, dev)?;
            raw_sources.insert(dev.name.clone(), (None, cfg_text));
            neutral_overrides.insert(dev.name.clone(), neutral);
        }
    }

    if let Some(fwm) = &doc.firewall_manager {
        load_fw_manager_into_neutrals(fwm, &mut neutral_overrides)?;
    }

    let mut l1 = Layer1Topology::new();
    for edge in &doc.layer1_edges {
        l1.add_edge(Layer1Edge::new(
            NodeInterface::new(edge.node1.clone(), edge.iface1.clone()),
            NodeInterface::new(edge.node2.clone(), edge.iface2.clone()),
        ));
        l1.add_edge(Layer1Edge::new(
            NodeInterface::new(edge.node2.clone(), edge.iface2.clone()),
            NodeInterface::new(edge.node1.clone(), edge.iface1.clone()),
        ));
    }

    let mut hosts: Vec<HostEndpoint> = doc
        .hosts
        .into_iter()
        .map(|h| {
            let mut ep = HostEndpoint::new(h.name, h.interface);
            for ip in h.ipv4_addresses {
                if let Ok(p) = ip.parse() {
                    ep.ipv4_addresses.push(p);
                }
            }
            for ip in h.ipv6_addresses {
                if let Ok(p) = ip.parse() {
                    ep.ipv6_addresses.push(p);
                }
            }
            ep.gateway_ipv4 = h.gateway_ipv4;
            ep.gateway_ipv6 = h.gateway_ipv6;
            ep.vrf = h.vrf;
            ep
        })
        .collect();

    if let Some(cloud) = &doc.cloud {
        load_cloud_into_scenario(
            cloud,
            &typed_cli,
            &mut neutral_overrides,
            &mut raw_sources,
            &mut l1,
            &mut hosts,
        )?;
    }

    let mut net = Network::from_typed_configs(typed_cli);
    if !l1.edges().is_empty() {
        net = net.with_layer1(l1.clone());
    }
    if let Some(facts) = doc.operational_facts {
        net = net.with_facts(facts);
    }

    let holder = NetworkHolder::from_overrides(net, neutral_overrides)?;

    let preset_queries: Vec<PresetQuery> = doc
        .checks
        .iter()
        .enumerate()
        .map(|(idx, check)| PresetQuery {
            name: check
                .id
                .clone()
                .unwrap_or_else(|| format!("Check #{}: {}", idx + 1, check.question)),
            question: check.question.clone(),
            params: check.params.clone(),
            description: check
                .description
                .clone()
                .or_else(|| Some(format!("Preset from scenario '{}'", doc.name))),
        })
        .collect();
    let scenario_checks = doc.checks;

    let mut fqdn_resolutions = BTreeMap::new();
    for (fqdn, raw_pfxs) in doc.fqdn_resolutions {
        let mut parsed = Vec::with_capacity(raw_pfxs.len());
        for raw in raw_pfxs {
            let pfx: IpPrefix = raw.parse().map_err(|err| {
                ServerError::BadRequest(format!("invalid FQDN prefix '{raw}': {err}"))
            })?;
            parsed.push(pfx);
        }
        fqdn_resolutions.insert(fqdn, parsed);
    }

    let mut isdb_resolutions = BTreeMap::new();
    for (svc, raw_eps) in doc.isdb_resolutions {
        let mut parsed = Vec::with_capacity(raw_eps.len());
        for ep in raw_eps {
            let pfx: IpPrefix = ep.prefix.parse().map_err(|err| {
                ServerError::BadRequest(format!("invalid ISDB prefix '{}': {err}", ep.prefix))
            })?;
            let proto = parse_scenario_ip_protocol(&ep.protocol);
            let dst_port = match ep.dst_port {
                Some((lo, hi)) => Some(IrPortRange::new(lo, hi).map_err(|err| {
                    ServerError::BadRequest(format!("invalid ISDB port ({lo}, {hi}): {err}"))
                })?),
                None => None,
            };
            parsed.push(IsdbServiceEndpoint::new(pfx, proto, dst_port));
        }
        isdb_resolutions.insert(svc, parsed);
    }

    let mut ds = LoadedDataset::new(
        format!("scenario:{stem}"),
        DatasetKind::DeclarativeScenario,
        if doc.name.is_empty() { stem } else { doc.name },
        holder,
    );
    ds.description = doc.description;
    ds.preset_queries = preset_queries;
    ds.scenario_checks = scenario_checks;
    ds.embedded_audit_suite = doc.audit_suite;
    ds.builtin_hygiene_checks = doc.builtin_hygiene_checks.unwrap_or(true);
    ds.hosts = hosts;
    ds.isp_configuration = doc.isp_configuration;
    ds.external_bgp_announcements = doc.external_bgp_announcements;
    ds.fqdn_resolutions = fqdn_resolutions;
    ds.isdb_resolutions = isdb_resolutions;
    ds.raw_sources = raw_sources;
    ds.source_path = Some(canon);
    Ok(ds)
}

fn parse_scenario_ip_protocol(raw: &str) -> IpProtocol {
    match raw.trim().to_ascii_lowercase().as_str() {
        "" | "any" | "ip" => IpProtocol::Any,
        "tcp" => IpProtocol::Tcp,
        "udp" => IpProtocol::Udp,
        "icmp" => IpProtocol::Icmp,
        "icmpv6" => IpProtocol::Icmpv6,
        "gre" => IpProtocol::Gre,
        "esp" => IpProtocol::Esp,
        "ah" => IpProtocol::Ah,
        "ospf" => IpProtocol::Ospf,
        other => other
            .parse::<u8>()
            .map_or(IpProtocol::Any, IpProtocol::Number),
    }
}

fn apply_device_doc_extras(
    dev: &mut NeutralDeviceConfig,
    doc: &ScenarioDeviceDoc,
) -> Result<(), ServerError> {
    if let Some(ve_val) = &doc.vendor_ext
        && !ve_val.is_null()
        && dev.vendor_ext.is_none()
    {
        let ve: VendorExtension = serde_json::from_value(ve_val.clone()).map_err(|err| {
            ServerError::BadRequest(format!("invalid vendor_ext on '{}': {err}", doc.name))
        })?;
        dev.vendor_ext = Some(Arc::new(ve));
    }
    if !doc.transparent_bridges.is_empty() {
        for v in &doc.transparent_bridges {
            let tb: TransparentBridgeChain = serde_json::from_value(v.clone()).map_err(|err| {
                ServerError::BadRequest(format!(
                    "invalid transparent_bridges on '{}': {err}",
                    doc.name
                ))
            })?;
            dev.neutral.switching_mut().transparent_bridges.push(tb);
        }
    }
    if let Some(sdwan_val) = &doc.sdwan_overlay {
        let sdwan: SdWanOverlayConfig =
            serde_json::from_value(sdwan_val.clone()).map_err(|err| {
                ServerError::BadRequest(format!("invalid sdwan_overlay on '{}': {err}", doc.name))
            })?;
        dev.neutral.overlays_mut().sdwan_overlay = Some(sdwan);
    }
    for gen_spec in &doc.generated_static_routes {
        let step_shift = match gen_spec.base_ip {
            IpAddr::V4(_) => 32u32.saturating_sub(u32::from(gen_spec.prefix_len)),
            IpAddr::V6(_) => 128u32.saturating_sub(u32::from(gen_spec.prefix_len)),
        };
        for idx in 0..gen_spec.count {
            let pfx_opt = match gen_spec.base_ip {
                IpAddr::V4(base) => {
                    let inc = u32::try_from(idx)
                        .unwrap_or(0)
                        .wrapping_shl(step_shift.min(31));
                    hier_config_ir::Ipv4Prefix::new(
                        Ipv4Addr::from_bits(base.to_bits().wrapping_add(inc)),
                        gen_spec.prefix_len,
                    )
                    .ok()
                    .map(IpPrefix::V4)
                }
                IpAddr::V6(base) => {
                    let inc = u128::try_from(idx)
                        .unwrap_or(0)
                        .wrapping_shl(step_shift.min(127));
                    hier_config_ir::Ipv6Prefix::new(
                        Ipv6Addr::from_bits(base.to_bits().wrapping_add(inc)),
                        gen_spec.prefix_len,
                    )
                    .ok()
                    .map(IpPrefix::V6)
                }
            };
            if let Some(prefix) = pfx_opt {
                let mut sr = StaticRoute::new(
                    prefix,
                    StaticRouteNextHop::Ip {
                        address: gen_spec.next_hop,
                    },
                );
                if let Some(vrf_name) = &gen_spec.vrf {
                    sr.vrf.clone_from(vrf_name);
                }
                dev.neutral.routing_mut().static_routes.push(sr);
            }
        }
    }
    for src in &doc.active_multicast_sources {
        let vrf_name = src.vrf.as_deref().unwrap_or(hier_config_ir::DEFAULT_VRF);
        dev.neutral
            .multicast_mut()
            .vrf_mut(vrf_name)
            .active_sources
            .push(MulticastActiveSource {
                source: src.source,
                group: src.group,
                ingress_iface: src.ingress_iface.clone(),
                rate_kbps: src.rate_kbps,
            });
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Generic Config-Directory & Single Giant Repository Loader
// ---------------------------------------------------------------------------

const MAX_CONFIG_FILE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_SCAN_DEPTH: usize = 12;
const SNIFF_BYTES: usize = 4096;

fn is_skipped_dir_name(name: &str) -> bool {
    const SKIP_DIRS: &[&str] = &[
        "node_modules",
        "target",
        "__pycache__",
        ".git",
        ".venv",
        "venv",
        "dist",
        "build",
    ];
    name.starts_with('.') || SKIP_DIRS.contains(&name)
}

fn is_known_operational_fact_name(stem_lower: &str) -> bool {
    const FACT_NAMES: &[&str] = &[
        "interface_status",
        "interfaces_status",
        "show_interface_status",
        "show_interfaces_status",
        "lldp",
        "lldp_neighbors",
        "lldp_neighbor",
        "show_lldp",
        "show_lldp_neighbors",
        "cdp",
        "cdp_neighbors",
        "cdp_neighbor",
        "show_cdp",
        "show_cdp_neighbors",
        "arp",
        "arp_table",
        "ip_arp",
        "show_arp",
        "show_ip_arp",
        "mac_table",
        "mac_address_table",
        "show_mac",
        "show_mac_address_table",
        "bgp_summary",
        "bgp_neighbors",
        "bgp_table",
        "show_bgp",
        "show_ip_bgp",
        "ospf_neighbors",
        "ospf_database",
        "show_ospf",
        "show_ip_ospf",
        "isis_neighbors",
        "isis_adjacencies",
        "route_table",
        "routing_table",
        "show_ip_route",
        "inventory",
        "ansible_inventory",
        "metadata",
        "meta",
        "facts",
        "device_facts",
        "network_facts",
        "collectors",
        "collector_metadata",
        "snapshot_metadata",
        "show_version",
        "transceivers",
        "optics",
        "environment",
        "sensors",
        "syslog",
        "tech_support",
        "show_tech",
        "layer1_topology",
        "topology",
        "manifest",
    ];
    let norm = stem_lower.replace('-', "_");
    FACT_NAMES.contains(&norm.as_str())
}

fn is_non_config_extension(ext_lower: &str) -> bool {
    const NON_CONFIG_EXTS: &[&str] = &[
        "yml", "yaml", "toml", "xml", "html", "htm", "xhtml", "css", "scss", "less", "md",
        "markdown", "rst", "adoc", "tex", "log", "csv", "tsv", "xls", "xlsx", "pkl", "pickle",
        "msgpack", "avro", "parquet", "db", "sqlite", "sqlite3", "sql", "ndjson", "jsonl", "png",
        "jpg", "jpeg", "gif", "svg", "ico", "webp", "bmp", "pdf", "zip", "tar", "gz", "tgz", "bz2",
        "xz", "7z", "rar", "zst", "lz4", "pyc", "pyo", "so", "dylib", "dll", "exe", "bin", "o",
        "a", "rlib", "wasm", "pcap", "pcapng", "dat", "lock", "sum", "py", "pyi", "rs", "js",
        "mjs", "cjs", "ts", "tsx", "jsx", "go", "c", "h", "cpp", "hpp", "cc", "java", "kt", "rb",
        "php", "pl", "sh", "bash", "zsh", "fish", "ps1", "bat", "cmd", "mk", "cmake", "gradle",
        "tf", "tfvars", "hcl", "j2", "jinja", "jinja2", "pem", "key", "crt", "cer", "der", "p12",
        "pfx", "pub", "bak", "orig", "swp", "swo", "tmp", "diff", "patch",
    ];
    NON_CONFIG_EXTS.contains(&ext_lower)
}

fn is_known_non_config_file(path: &Path) -> bool {
    const DOC_PREFIXES: &[&str] = &[
        "readme",
        "license",
        "changelog",
        "contributing",
        "copying",
        "notice",
    ];
    const BUILD_FILES: &[&str] = &[
        "cargo.toml",
        "cargo.lock",
        "pyproject.toml",
        "package.json",
        "package-lock.json",
        "poetry.lock",
        "uv.lock",
        "makefile",
        "dockerfile",
        "jenkinsfile",
        "vagrantfile",
        "procfile",
        "gemfile",
        "codeowners",
        "requirements.txt",
        "constraints.txt",
    ];
    if is_metadata_json(path) {
        return true;
    }
    if let Some(name) = path.file_name().and_then(|s| s.to_str()) {
        if name.starts_with('.') {
            return true;
        }
        let lower = name.to_ascii_lowercase();
        if DOC_PREFIXES.iter().any(|p| lower.starts_with(p))
            || BUILD_FILES.contains(&lower.as_str())
        {
            return true;
        }
    }
    if let Some(stem) = path.file_stem().and_then(|s| s.to_str())
        && is_known_operational_fact_name(&stem.to_ascii_lowercase())
    {
        return true;
    }
    path_ext(path).is_some_and(|ext| is_non_config_extension(&ext.to_ascii_lowercase()))
}

fn is_preferred_config_ext(path: &Path) -> bool {
    const EXTS: &[&str] = &[
        "cfg", "conf", "txt", "set", "ios", "eos", "nxos", "xr", "junos", "cli", "config",
    ];
    path_ext(path).is_some_and(|e| EXTS.contains(&e.to_ascii_lowercase().as_str()))
}

fn looks_like_non_config_sample(sample: &str) -> bool {
    const YAML_TOKENS: &[&str] = &[
        "!!python/",
        "__dict__:",
        "__state__:",
        "!!binary",
        "!!omap",
        "!!set",
    ];
    const FRONTMATTER: &[&str] = &["---\n", "---\r", "--- ", "%YAML "];
    const MARKUP_PREFIXES: &[&str] =
        &["<?xml", "<!doctype html", "<html", "<head", "<body", "<!--"];

    let trimmed = sample.trim_start_matches('\u{feff}').trim_start();
    if trimmed.is_empty()
        || YAML_TOKENS.iter().any(|t| trimmed.contains(t))
        || trimmed == "---"
        || FRONTMATTER.iter().any(|p| trimmed.starts_with(p))
        || trimmed.starts_with("#!/")
    {
        return true;
    }
    if trimmed.starts_with("- ")
        && [": ", ":\n", ":\r", "!!"]
            .iter()
            .any(|t| trimmed.contains(t))
    {
        return true;
    }
    let lower_prefix: String = trimmed
        .chars()
        .take(32)
        .map(|c| c.to_ascii_lowercase())
        .collect();
    MARKUP_PREFIXES.iter().any(|p| lower_prefix.starts_with(p))
}

fn is_candidate_config_path(path: &Path, check_contents: bool) -> bool {
    if is_known_non_config_file(path) {
        return false;
    }
    let known_or_extless = is_preferred_config_ext(path)
        || path.extension().is_none()
        || path_ext(path).is_some_and(|e| e.eq_ignore_ascii_case("json"));
    if known_or_extless {
        !check_contents || read_sniff_sample(path).is_some()
    } else {
        check_contents && read_sniff_sample(path).is_some()
    }
}

fn collect_config_files_recursive(
    dir: &Path,
    depth: usize,
    check_contents: bool,
    out: &mut Vec<PathBuf>,
) {
    if depth > MAX_SCAN_DEPTH {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };

    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        let is_dir = if ft.is_symlink() {
            path.is_dir()
        } else {
            ft.is_dir()
        };
        if is_dir {
            if let Some(name) = entry.file_name().to_str()
                && is_skipped_dir_name(name)
            {
                continue;
            }
            collect_config_files_recursive(&path, depth + 1, check_contents, out);
        } else {
            let is_file = if ft.is_symlink() {
                path.is_file()
            } else {
                ft.is_file()
            };
            if is_file && is_candidate_config_path(&path, check_contents) {
                out.push(path);
            }
        }
    }
}

fn collect_config_files_parallel(dir: &Path, check_contents: bool) -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut top_files = Vec::new();
    let mut top_dirs = Vec::new();

    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        let is_dir = if ft.is_symlink() {
            path.is_dir()
        } else {
            ft.is_dir()
        };
        if is_dir {
            if let Some(name) = entry.file_name().to_str()
                && is_skipped_dir_name(name)
            {
                continue;
            }
            top_dirs.push(path);
        } else {
            let is_file = if ft.is_symlink() {
                path.is_file()
            } else {
                ft.is_file()
            };
            if is_file && is_candidate_config_path(&path, check_contents) {
                top_files.push(path);
            }
        }
    }

    if top_dirs.len() >= 4 {
        for chunk_files in run_parallel_chunks(&top_dirs, |dirs| {
            let mut local = Vec::new();
            for sub in dirs {
                collect_config_files_recursive(sub, 1, check_contents, &mut local);
            }
            local
        }) {
            top_files.extend(chunk_files);
        }
    } else {
        for sub in &top_dirs {
            collect_config_files_recursive(sub, 1, check_contents, &mut top_files);
        }
    }

    top_files.sort();
    top_files
}

fn assign_repo_root_keys(repos_roots: &[PathBuf]) -> Vec<(String, PathBuf)> {
    let mut out = Vec::with_capacity(repos_roots.len());
    let mut used = BTreeSet::new();
    for root in repos_roots {
        let base = root
            .file_name()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("repo");
        let mut key = base.to_string();
        let mut suffix = 2usize;
        while !used.insert(key.clone()) {
            key = format!("{base}-{suffix}");
            suffix += 1;
        }
        out.push((key, root.clone()));
    }
    out
}

pub(crate) fn discover_repo_dirs_with_files(
    repos_roots: &[PathBuf],
) -> (Vec<DatasetCatalogEntry>, BTreeMap<PathBuf, Vec<PathBuf>>) {
    let mut catalog = Vec::new();
    let mut files_by_root = BTreeMap::new();

    for (repo_key, root) in assign_repo_root_keys(repos_roots) {
        if !root.is_dir() {
            continue;
        }
        let canon = fs::canonicalize(&root).unwrap_or_else(|_| root.clone());
        let files = collect_config_files_parallel(&canon, false);
        let count = files.len();
        if count == 0 {
            continue;
        }
        files_by_root.insert(canon, files);
        catalog.push(DatasetCatalogEntry {
            id: format!("repo:{repo_key}"),
            kind: DatasetKind::SnapshotDir,
            name: repo_key.clone(),
            description: Some(format!(
                "Repository directory '{repo_key}' ({count} config files)"
            )),
            device_count: count,
            preset_count: 0,
            loaded: false,
        });
    }

    catalog.sort_by(|a, b| a.id.cmp(&b.id));
    (catalog, files_by_root)
}

/// Discovers each configured `--repos-dir` root as **ONE single giant snapshot/scenario**
/// (`repo:<dir_name>`) without reading or parsing config files at startup.
///
/// All config files discovered recursively within a `--repos-dir` belong to that single
/// snapshot rather than splitting every subdirectory into a separate micro-snapshot.
#[must_use]
pub fn discover_repo_dirs(repos_roots: &[PathBuf]) -> Vec<DatasetCatalogEntry> {
    discover_repo_dirs_with_files(repos_roots).0
}

/// Loads a `repo:<dir_name>` (or explicit sandboxed `repo:<subpath>`) directory from
/// `repos_roots` as a single giant snapshot.
///
/// # Errors
///
/// Returns [`ServerError`] on sandbox violation, missing directory, or if no valid config
/// files can be loaded.
pub fn load_repo_subdir(
    repos_roots: &[PathBuf],
    rel_path: &str,
) -> Result<LoadedDataset, ServerError> {
    load_repo_subdir_with_cache(repos_roots, rel_path, None, None)
}

/// Loads a `repo:<rel_path>` dataset with an optional explicit user [`DeviceInventory`]
/// giving highest-precedence platform/site/role overrides.
///
/// # Errors
///
/// Returns [`ServerError`] on sandbox violation, missing directory, or if no valid config
/// files can be loaded.
pub fn load_repo_subdir_with_inventory(
    repos_roots: &[PathBuf],
    rel_path: &str,
    user_inventory: Option<&DeviceInventory>,
) -> Result<LoadedDataset, ServerError> {
    load_repo_subdir_with_cache(repos_roots, rel_path, None, user_inventory)
}

pub(crate) fn load_repo_subdir_with_cache(
    repos_roots: &[PathBuf],
    rel_path: &str,
    cached_files: Option<&BTreeMap<PathBuf, Vec<PathBuf>>>,
    user_inventory: Option<&DeviceInventory>,
) -> Result<LoadedDataset, ServerError> {
    load_repo_subdir_with_cache_and_budget(
        repos_roots,
        rel_path,
        cached_files,
        user_inventory,
        configured_hydrated_cache_max_bytes(),
    )
}

pub(crate) fn load_repo_subdir_with_cache_and_budget(
    repos_roots: &[PathBuf],
    rel_path: &str,
    cached_files: Option<&BTreeMap<PathBuf, Vec<PathBuf>>>,
    user_inventory: Option<&DeviceInventory>,
    cache_budget_bytes: usize,
) -> Result<LoadedDataset, ServerError> {
    if repos_roots.is_empty() {
        return Err(ServerError::BadRequest(
            "repositories directory not configured (--repos-dir)".to_string(),
        ));
    }

    // Single Giant Scenario Mode: `repo:<dir_name>` loads the entire matching `--repos-dir` root.
    for (repo_key, root) in assign_repo_root_keys(repos_roots) {
        if repo_key == rel_path && root.is_dir() {
            let _prediscovered = cached_files.and_then(|map| {
                let canon = fs::canonicalize(&root).ok()?;
                map.get(&canon).cloned()
            });
            return load_config_dir_with_budget(
                format!("repo:{rel_path}"),
                &root,
                Some(rel_path.to_string()),
                user_inventory,
                cache_budget_bytes,
            );
        }
    }

    // Backward-compatible fallback: explicit sandboxed subdirectory under any configured root.
    let mut last_err = None;
    for root in repos_roots {
        match resolve_sandboxed_path(root, Path::new(rel_path)) {
            Ok(dir) => {
                let _prediscovered = cached_files.and_then(|map| map.get(&dir).cloned());
                return load_config_dir_with_budget(
                    format!("repo:{rel_path}"),
                    &dir,
                    Some(rel_path.to_string()),
                    user_inventory,
                    cache_budget_bytes,
                );
            }
            Err(ServerError::PathSandboxViolation(msg)) => {
                return Err(ServerError::PathSandboxViolation(msg));
            }
            Err(err) => last_err = Some(err),
        }
    }
    Err(last_err.unwrap_or_else(|| {
        ServerError::NotFound(format!("repository dataset '{rel_path}' not found"))
    }))
}

fn normalize_rel_path(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

fn read_sniff_sample(path: &Path) -> Option<String> {
    let mut file = fs::File::open(path).ok()?;
    let mut buf = [0u8; SNIFF_BYTES];
    let n = file.read(&mut buf).ok()?;
    if n == 0 {
        return None;
    }
    if n == SNIFF_BYTES {
        let meta = file.metadata().ok()?;
        if !meta.is_file() || meta.len() > MAX_CONFIG_FILE_BYTES {
            return None;
        }
    }
    let sample = &buf[..n];
    if sample
        .iter()
        .any(|&b| b == 0 || (b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r' | 0x0c)))
    {
        return None;
    }
    let text = match std::str::from_utf8(sample) {
        Ok(s) => s,
        Err(err) if err.error_len().is_none() => {
            std::str::from_utf8(&sample[..err.valid_up_to()]).unwrap_or("")
        }
        Err(_) => return None,
    };
    if looks_like_non_config_sample(text) {
        return None;
    }
    Some(text.to_string())
}

fn log_skipped_file(path: &Path, dev_name: &str, reason: &str) {
    tracing::warn!(
        path = %path.display(),
        device = %dev_name,
        reason,
        "skipping non-config or unparseable file during directory load"
    );
}

fn infer_role_hint(name: &str) -> &'static str {
    const ROLES: &[(&[&str], &str)] = &[
        (&["fw", "asa", "pan", "fgt", "forti", "srx"], "firewall"),
        (&["lb", "f5", "haproxy"], "load_balancer"),
        (&["sw", "access", "leaf", "tor"], "switch"),
        (
            &[
                "rtr", "router", "spine", "core", "edge", "border", "pe", "cr",
            ],
            "router",
        ),
    ];
    let lower = name.to_ascii_lowercase();
    ROLES
        .iter()
        .find_map(|(keys, role)| keys.iter().any(|k| lower.contains(k)).then_some(*role))
        .unwrap_or("device")
}

fn infer_site_hint(dev_name: &str, rel_parent: Option<&str>) -> String {
    if let Some(parent) = rel_parent
        && !parent.is_empty()
        && !parent.eq_ignore_ascii_case("configs")
        && parent != dev_name
    {
        return parent
            .split_once('/')
            .map_or(parent, |(first, _)| first)
            .to_string();
    }
    ['/', '-', '_']
        .into_iter()
        .find_map(|sep| dev_name.split_once(sep).map(|(p, _)| p.to_string()))
        .unwrap_or_else(|| "fleet".to_string())
}

fn read_dir_sidecars(canon: &Path) -> (Option<Layer1Topology>, Option<OperationalFactBundle>) {
    let l1_opt = find_layer1_sidecar(canon).and_then(|candidate| {
        parse_layer1_file(&candidate)
            .map_err(|err| {
                log_skipped_file(
                    &candidate,
                    path_name_or(&candidate, "layer1_topology.json"),
                    &err.to_string(),
                );
            })
            .ok()
    });
    let facts_path = canon.join("facts.json");
    let facts_opt = if facts_path.is_file()
        && let Ok(facts_text) = fs::read_to_string(&facts_path)
        && let Ok(facts) = serde_json::from_str::<OperationalFactBundle>(&facts_text)
    {
        Some(facts)
    } else {
        None
    };
    (l1_opt, facts_opt)
}

/// Loads any local directory of network configuration files (`*.cfg`, `*.conf`, `*.txt`,
/// `*.set`, or UTF-8 config files) recursively as **ONE single snapshot** backed by
/// zero-parse parallel 4 KB discovery and on-demand lazy hydration (`0` devices hydrated
/// at load time).
///
/// Supports flat `<dir>/<device>.cfg` layouts, nested `<dir>/<device>/running-config`
/// layouts, and multi-subdirectory repositories with 4,600+ devices in sub-second time.
/// Automatically skips non-config files (YAML/Python dumps, operational facts, docs,
/// binaries) and logs a warning while skipping any individual file that fails to parse.
///
/// # Errors
///
/// Returns [`ServerError`] if `dir` does not exist, is not a directory, or contains no
/// loadable configuration files.
#[allow(clippy::too_many_lines)]
pub fn load_config_dir(
    id: impl Into<String>,
    dir: &Path,
    name_override: Option<String>,
) -> Result<LoadedDataset, ServerError> {
    load_config_dir_with_candidates(id, dir, name_override, None, None)
}

/// Loads a local directory of network configuration files as a single lazy snapshot,
/// applying highest-precedence platform/site/role overrides from `user_inventory`
/// (if provided) and an auto-detected `<dir>/inventory.json` sidecar (if present).
///
/// # Errors
///
/// Returns [`ServerError`] if `dir` does not exist, is not a directory, or contains no
/// loadable configuration files.
#[allow(clippy::too_many_lines)]
pub fn load_config_dir_with_inventory(
    id: impl Into<String>,
    dir: &Path,
    name_override: Option<String>,
    user_inventory: Option<&DeviceInventory>,
) -> Result<LoadedDataset, ServerError> {
    load_config_dir_with_candidates(id, dir, name_override, None, user_inventory)
}

/// Loads a local directory of network configuration files as a single lazy snapshot
/// with an explicit hydrated-device cache byte budget (overriding
/// `HIER_CONFIG_HYDRATED_CACHE_MB` and the `256 MiB` default).
///
/// # Errors
///
/// Returns [`ServerError`] if `dir` does not exist, is not a directory, or contains no
/// loadable configuration files.
pub fn load_config_dir_with_budget(
    id: impl Into<String>,
    dir: &Path,
    name_override: Option<String>,
    user_inventory: Option<&DeviceInventory>,
    cache_budget_bytes: usize,
) -> Result<LoadedDataset, ServerError> {
    load_directory_lazy(
        id,
        dir,
        name_override,
        user_inventory,
        cache_budget_bytes,
        "Config directory",
    )
}

pub(crate) fn load_config_dir_with_candidates(
    id: impl Into<String>,
    dir: &Path,
    name_override: Option<String>,
    _prediscovered_candidates: Option<Vec<PathBuf>>,
    user_inventory: Option<&DeviceInventory>,
) -> Result<LoadedDataset, ServerError> {
    load_directory_lazy(
        id,
        dir,
        name_override,
        user_inventory,
        configured_hydrated_cache_max_bytes(),
        "Config directory",
    )
}

#[allow(clippy::too_many_lines)]
fn load_directory_lazy(
    id: impl Into<String>,
    dir: &Path,
    name_override: Option<String>,
    user_inventory: Option<&DeviceInventory>,
    cache_budget_bytes: usize,
    desc_prefix: &str,
) -> Result<LoadedDataset, ServerError> {
    let started = Instant::now();
    let id = id.into();
    let canon = fs::canonicalize(dir).map_err(|err| {
        ServerError::NotFound(format!(
            "config directory '{}' cannot be opened: {err}",
            dir.display()
        ))
    })?;
    if !canon.is_dir() {
        return Err(ServerError::BadRequest(format!(
            "path '{}' is not a directory",
            canon.display()
        )));
    }

    let configs_subdir = canon.join("configs");
    let (scan_dir, parent_sidecar) = if configs_subdir.is_dir() {
        (configs_subdir, DeviceInventory::load_sidecar(&canon))
    } else {
        (canon.clone(), None)
    };
    let effective_inventory: Option<InventorySpec> = match (user_inventory, parent_sidecar) {
        (Some(u), Some(s)) => Some(InventorySpec::from(u.clone().with_fallback(s))),
        (Some(u), None) => Some(InventorySpec::from(u)),
        (None, Some(s)) => Some(InventorySpec::from(s)),
        (None, None) => None,
    };

    let report = discover_config_dir(&scan_dir, effective_inventory.as_ref()).map_err(|err| {
        ServerError::BadRequest(format!(
            "failed to scan directory '{}': {err}",
            scan_dir.display()
        ))
    })?;
    if report.sources.is_empty() {
        return Err(ServerError::BadRequest(format!(
            "directory '{}' contains no loadable config files",
            canon.display()
        )));
    }

    let validate_small_dir = report.sources.len() <= MAX_HYDRATED_DEVICES_CACHE_ENTRIES;
    let mut lazy_files: BTreeMap<String, LazyFileEntry> = BTreeMap::new();
    let mut valid_sources: BTreeMap<String, LazyDeviceSource> = BTreeMap::new();
    for (dev_name, src) in report.sources {
        let Some(path) = src.path.clone() else {
            continue;
        };
        if validate_small_dir
            && let Err(err) =
                hydrate_device_source_arc(&src, Some(&canon), LoweringOptions::default())
        {
            log_skipped_file(&path, &dev_name, &err.to_string());
            continue;
        }
        let platform = match &src.kind {
            DetectedSourceKind::CoreCli(p) | DetectedSourceKind::InlineCli { platform: p, .. } => {
                *p
            }
            DetectedSourceKind::StandaloneCli(_)
            | DetectedSourceKind::StructuredJson
            | DetectedSourceKind::PreLowered(_) => Platform::Generic,
        };
        lazy_files.insert(
            dev_name.clone(),
            LazyFileEntry {
                path,
                platform,
                site: src.site.clone(),
                role: src.role.clone(),
                inventory_pinned: src.inventory_pinned,
            },
        );
        valid_sources.insert(dev_name, src);
    }
    if lazy_files.is_empty() {
        return Err(ServerError::BadRequest(format!(
            "directory '{}' contained no parseable configuration files",
            canon.display()
        )));
    }

    let (layer1_topology, operational_facts) = read_dir_sidecars(&canon);
    let mut lazy_snap = LazySnapshot::from_dir_with_inventory(&canon, effective_inventory.as_ref())
        .map_err(|err| ServerError::BadRequest(err.to_string()))?
        .with_cache_budget_bytes(cache_budget_bytes);
    if let Some(l1) = &layer1_topology {
        lazy_snap = lazy_snap.with_layer1_topology(l1.clone());
    }
    if let Some(facts) = &operational_facts {
        lazy_snap = lazy_snap.with_facts(facts.clone());
    }

    // Cap the secondary `Network` handle's cache budget so directory-backed datasets
    // never hold two duplicate 256 MiB `SegmentedWeightCache` instances simultaneously.
    let secondary_budget = cache_budget_bytes.min(SECONDARY_NETWORK_CACHE_MAX_BYTES);
    let mut net = Network::open(&canon)
        .map_err(|err| ServerError::BadRequest(err.to_string()))?
        .with_cache_budget_bytes(secondary_budget);
    if let Some(l1) = &layer1_topology {
        net = net.with_layer1(l1.clone());
    }
    if let Some(facts) = &operational_facts {
        net = net.with_facts(facts.clone());
    }

    let name = name_override.unwrap_or_else(|| path_name_or(&canon, &id).to_string());
    let load_duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);

    let mut ds = LoadedDataset::new(
        id,
        DatasetKind::SnapshotDir,
        name,
        NetworkHolder::Direct(Arc::new(net)),
    );
    ds.lazy_snapshot = Some(Arc::new(lazy_snap));
    ds.lazy_sources = valid_sources;
    ds.description = Some(format!("{desc_prefix}: {}", canon.display()));
    ds.lazy_files = lazy_files;
    ds.layer1_topology = layer1_topology;
    ds.operational_facts = operational_facts;
    ds.load_duration_ms = load_duration_ms;
    ds.source_path = Some(canon);
    Ok(ds)
}

/// Runs parallel signature + best-fit trial-load platform detection across all
/// discovered configuration files in `dir` and returns the constructed
/// [`InventoryBuildResponse`].
///
/// # Errors
///
/// Returns [`ServerError`] if `dir` cannot be read or contains no loadable configs.
pub fn build_inventory_for_dir(
    dir: &Path,
    existing: Option<&DeviceInventory>,
    force_trial_load: bool,
) -> Result<InventoryBuildResponse, ServerError> {
    let ds = load_config_dir_with_inventory("inventory-build", dir, None, existing)?;
    ds.build_inventory(force_trial_load)
}

impl LoadedDataset {
    /// Exports the snapshot's current effective device platform/site/role mapping
    /// as a [`DeviceInventory`].
    #[must_use]
    pub fn export_inventory(&self) -> DeviceInventory {
        let mut devices = BTreeMap::new();
        for (name, entry) in &self.lazy_files {
            devices.insert(
                name.clone(),
                InventoryDeviceEntry {
                    platform: platform_canonical_name(entry.platform).to_string(),
                    site: Some(entry.site.clone()),
                    role: Some(entry.role.clone()),
                    confidence: Some(
                        if entry.inventory_pinned {
                            "user"
                        } else {
                            "auto"
                        }
                        .to_string(),
                    ),
                    residual_ratio: None,
                    reason: None,
                },
            );
        }
        for (name, (plat_opt, _)) in &self.raw_sources {
            if !devices.contains_key(name) {
                let plat = plat_opt.unwrap_or(Platform::Generic);
                devices.insert(
                    name.clone(),
                    InventoryDeviceEntry {
                        platform: platform_canonical_name(plat).to_string(),
                        site: None,
                        role: Some(infer_role_hint(name).to_string()),
                        confidence: Some("auto".to_string()),
                        residual_ratio: None,
                        reason: None,
                    },
                );
            }
        }
        DeviceInventory {
            schema_version: 1,
            default_platform: None,
            devices,
            rules: Vec::new(),
        }
    }

    /// Runs parallel signature + best-fit trial-load classification across all
    /// devices in this snapshot, returning an [`InventoryBuildResponse`].
    ///
    /// # Errors
    ///
    /// Returns [`ServerError`] if no devices can be classified.
    pub fn build_inventory(
        &self,
        force_trial_load: bool,
    ) -> Result<InventoryBuildResponse, ServerError> {
        struct BuildItem {
            name: String,
            path: Option<PathBuf>,
            hint_plat: Option<Platform>,
            site: String,
            role: String,
            pinned: bool,
        }
        let items: Vec<BuildItem> = if self.lazy_files.is_empty() {
            self.device_names()
                .into_iter()
                .map(|name| {
                    let hint_plat = self.raw_sources.get(&name).and_then(|(p, _)| *p);
                    let site = infer_site_hint(&name, None);
                    let role = infer_role_hint(&name).to_string();
                    BuildItem {
                        name,
                        path: None,
                        hint_plat,
                        site,
                        role,
                        pinned: false,
                    }
                })
                .collect()
        } else {
            self.lazy_files
                .iter()
                .map(|(name, entry)| BuildItem {
                    name: name.clone(),
                    path: Some(entry.path.clone()),
                    hint_plat: Some(entry.platform),
                    site: entry.site.clone(),
                    role: entry.role.clone(),
                    pinned: entry.inventory_pinned,
                })
                .collect()
        };

        let chunk_results = run_parallel_chunks(&items, |chunk| {
            let mut local = Vec::with_capacity(chunk.len());
            for item in chunk {
                let text_opt = if let Some(p) = &item.path {
                    fs::read_to_string(p).ok()
                } else {
                    self.read_raw_source(&item.name)
                };
                let Some(text) = text_opt else {
                    continue;
                };
                let hint = if item.pinned { item.hint_plat } else { None };
                let (entry, used_trial) = classify_device_for_inventory(
                    &text,
                    hint,
                    Some(item.site.clone()),
                    Some(item.role.clone()),
                    force_trial_load,
                );
                local.push((item.name.clone(), entry, used_trial));
            }
            local
        });

        let mut devices = BTreeMap::new();
        let mut platform_counts: BTreeMap<String, usize> = BTreeMap::new();
        let mut trial_load_count = 0_usize;
        for chunk in chunk_results {
            for (name, entry, used_trial) in chunk {
                if used_trial {
                    trial_load_count += 1;
                }
                *platform_counts.entry(entry.platform.clone()).or_insert(0) += 1;
                devices.insert(name, entry);
            }
        }

        Ok(InventoryBuildResponse {
            total_devices: devices.len(),
            trial_load_count,
            platform_counts,
            written_path: None,
            inventory: DeviceInventory {
                schema_version: 1,
                default_platform: None,
                devices,
                rules: Vec::new(),
            },
        })
    }
}
