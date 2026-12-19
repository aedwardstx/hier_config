//! First-class dataset loaders for:
//! 1. Standard snapshot directories (`configs/` + `layer1_topology.json` + `facts.json`)
//! 2. `examples/` self-contained multi-vendor example directories (`example:<dir>`)
//! 3. `testdata/scenarios/native/*.json` declarative JSON scenarios (`scenario:<stem>`)
//! 4. Generic local config directories and multi-snapshot repository trees (`config_dir` / `repo:<subpath>`)

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::io::Read;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock, Weak};
use std::time::Instant;

use hier_config_cloud::{
    load_aws_json_into_snapshot, load_azure_json_into_snapshot, load_gcp_json_into_snapshot,
};
use hier_config_codecs::{
    DetectionConfidence, HIGH_RESIDUAL_RATIO_THRESHOLD, detect_platform_best_fit,
    detect_platform_override, detect_platform_with_confidence, flatten_fortimanager_all,
    flatten_panorama_all, lower_tree_with_opts, parse_a10_slb, parse_checkpoint_config,
    parse_cisco_asa_config, parse_f5_bigip_lb, parse_f5_tmsh_config, parse_fastpath_config,
    parse_fortimanager_adom_json, parse_frr_cumulus_sonic_config, parse_haproxy_lb,
    parse_linux_network_config, parse_mrv_config, parse_nokia_sros_config, parse_openconfig_json,
    parse_palo_alto_config, parse_panorama_export_json, preprocess_config_text,
};
use hier_config_core::{Platform, Tree};
use hier_config_dataplane::Dataplane;
use hier_config_ir::{DeviceConfig, LoweringOptions, NeutralConfig, NeutralDeviceConfig};
use hier_config_questions::{LazySnapshotStats, Network, StagedNetwork};
use hier_config_topology::{
    HostEndpoint, Layer1Edge, Layer1Topology, NetworkSnapshot, NodeInterface, OperationalFactBundle,
};
use hier_config_viz::{
    LARGE_FLEET_FOLD_THRESHOLD, LazyDeviceSummary, extract_cohort_key, regex_matches_device,
};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::error::ServerError;
use crate::inventory::{
    DeviceInventory, InventoryBuildResponse, InventoryDeviceEntry, classify_device_for_inventory,
    platform_canonical_name,
};
use crate::registry::BoundedLru;
use crate::sandbox::resolve_sandboxed_path;

/// Hard per-dataset LRU upper bound on full hydrated `DeviceConfig` ASTs (Ring 1 + Ring 2 + Ring 3).
/// Evicted devices re-parse on demand in ~5 ms while lightweight [`DeviceGraphSummary`] records
/// remain cached for the entire fleet.
pub const MAX_HYDRATED_DEVICES_CACHE_ENTRIES: usize = 64;

/// Source category of a loaded or discoverable dataset.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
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

/// Lightweight per-device topology summary cached in [`LoadedDataset`] so repeated
/// graph projections, metadata lookups, and filter switches avoid re-parsing configs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceGraphSummary {
    /// Canonical device hostname.
    pub id: String,
    /// Detected platform name.
    pub platform: Option<String>,
    /// Primary BGP Autonomous System Number, if configured.
    pub bgp_as: Option<u32>,
    /// MLAG / vPC / VSX domain identifier, if configured.
    pub mlag_domain: Option<String>,
    /// Configured non-default VRF names.
    pub vrfs: Vec<String>,
    /// Interface count on this device.
    pub interface_count: usize,
    /// Number of unmodeled residual leaf lines on this device.
    pub residual_leaf_count: usize,
}

impl DeviceGraphSummary {
    fn from_neutral(id: String, dev: &NeutralDeviceConfig) -> Self {
        let bgp_as = dev
            .neutral
            .routing
            .bgp_processes
            .first()
            .map(|p| p.local_as);
        let mlag_domain = dev
            .neutral
            .mlag()
            .map(|m| m.domain_id.clone())
            .filter(|s| !s.trim().is_empty());
        let vrfs: Vec<String> = dev.neutral.vrfs.keys().cloned().collect();
        let residual_leaf_count = dev
            .residual
            .tree
            .arena
            .iter()
            .filter(|(_, n)| n.parent.is_some() && n.is_leaf())
            .count();
        Self {
            id,
            platform: Some(format!("{:?}", dev.residual.tree.driver.platform)),
            bgp_as,
            mlag_domain,
            vrfs,
            interface_count: dev.neutral.interfaces.len(),
            residual_leaf_count,
        }
    }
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
    /// Preset workbench queries (populated from declarative JSON scenario `checks`).
    pub preset_queries: Vec<PresetQuery>,
    /// Scenario check definitions (with `expect` clauses) for `/assertions` evaluation.
    pub scenario_checks: Vec<ScenarioCheckRecord>,
    /// End-host definitions attached to the dataset (e.g., from JSON scenarios).
    pub hosts: Vec<HostEndpoint>,
    /// Optional raw CLI texts keyed by device name (for provenance explorer).
    pub raw_sources: BTreeMap<String, (Option<Platform>, String)>,
    /// Lazy file-backed device catalog discovered via zero-parse parallel 4 KB sniffing.
    pub lazy_files: BTreeMap<String, LazyFileEntry>,
    /// Optional explicit Layer 1 topology loaded from sidecar JSON.
    pub layer1_topology: Option<Layer1Topology>,
    /// Optional operational facts loaded from sidecar JSON.
    pub operational_facts: Option<OperationalFactBundle>,
    /// Wall-clock milliseconds taken to discover/load this dataset.
    pub load_duration_ms: u64,
    /// Canonical source path on disk, if loaded from disk.
    pub source_path: Option<PathBuf>,
    /// Bounded LRU on-demand hydrated device cache for lazy file-backed devices (`<= 64` entries).
    hydrated_lazy: Arc<RwLock<BoundedLru<String, NeutralDeviceConfig>>>,
    /// Lightweight per-device topology summary cache populated alongside lazy hydration.
    device_graph_summaries: Arc<RwLock<BTreeMap<String, Arc<DeviceGraphSummary>>>>,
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
            preset_queries: Vec::new(),
            scenario_checks: Vec::new(),
            hosts: Vec::new(),
            raw_sources: BTreeMap::new(),
            lazy_files: BTreeMap::new(),
            layer1_topology: None,
            operational_facts: None,
            load_duration_ms: 0,
            source_path: None,
            hydrated_lazy: Arc::new(RwLock::new(BoundedLru::new(
                MAX_HYDRATED_DEVICES_CACHE_ENTRIES,
            ))),
            device_graph_summaries: Arc::new(RwLock::new(BTreeMap::new())),
            snapshot_cache: Arc::new(RwLock::new(None)),
            dataplane_cache: Arc::new(RwLock::new(Weak::new())),
        }
    }

    /// Returns the total number of registered devices in this dataset (`O(1)` for lazy repos).
    #[must_use]
    pub fn device_count(&self) -> usize {
        if self.lazy_files.is_empty() {
            self.network.stats().total_devices
        } else {
            let net_count = self.network.stats().total_devices;
            if net_count == 0 {
                self.lazy_files.len()
            } else {
                self.device_names().len()
            }
        }
    }

    /// Returns `true` when this dataset is a large lazy file-backed fleet (`> 120` devices)
    /// whose full `NetworkSnapshot` has not been materialized into memory.
    #[must_use]
    pub fn is_large_lazy_fleet(&self) -> bool {
        !self.lazy_files.is_empty()
            && !self.has_cached_snapshot()
            && self.device_count() > LARGE_FLEET_FOLD_THRESHOLD
    }

    /// Returns the number of full `DeviceConfig` ASTs currently retained in the bounded
    /// `hydrated_lazy` LRU cache (`<= MAX_HYDRATED_DEVICES_CACHE_ENTRIES`).
    #[must_use]
    pub fn hydrated_device_cache_len(&self) -> usize {
        self.hydrated_lazy.read().map_or(0, |g| g.len())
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

    /// Drops all heavy derived caches on this dataset (`hydrated_lazy`, `snapshot_cache`,
    /// `dataplane_cache`) while preserving lightweight `lazy_files` and `device_graph_summaries`.
    pub fn trim_caches(&self) -> usize {
        let mut dropped = 0usize;
        if let Ok(mut g) = self.hydrated_lazy.write() {
            dropped += g.clear();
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
                if token.contains('*') || token.contains('?') {
                    crate::questions::match_glob_against(&known, token, &mut matched);
                } else if known.iter().any(|n| n == token) {
                    matched.insert(token.to_string());
                } else {
                    let lower_tok = token.to_ascii_lowercase();
                    for name in &known {
                        if name.to_ascii_lowercase() == lower_tok {
                            matched.insert(name.clone());
                        }
                    }
                }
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
        if self.lazy_files.is_empty() {
            return self.network.device_names();
        }
        let net_names = self.network.device_names();
        if net_names.is_empty() {
            return self.lazy_files.keys().cloned().collect();
        }
        let mut merged: BTreeSet<String> = self.lazy_files.keys().cloned().collect();
        merged.extend(net_names);
        merged.into_iter().collect()
    }

    /// Returns live [`LazySnapshotStats`] combining `Network` and lazy file-backed hydration counts.
    #[must_use]
    pub fn lazy_stats(&self) -> LazySnapshotStats {
        let mut stats = self.network.stats();
        if !self.lazy_files.is_empty() {
            let lazy_hydrated = self.hydrated_lazy.read().map_or(0, |g| g.len());
            stats.total_devices = self.device_count();
            stats.hydrated_devices =
                (stats.hydrated_devices + lazy_hydrated).min(stats.total_devices);
        }
        stats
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

    /// Hydrates ONLY a single device on demand, caching the lowered [`NeutralDeviceConfig`]
    /// in the bounded LRU `hydrated_lazy` cache (`<= 64` entries).
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::NotFound`] if the device does not exist, or
    /// [`ServerError::BadRequest`] if the device config fails to parse.
    pub fn hydrate_single_device(
        &self,
        device_name: &str,
    ) -> Result<NeutralDeviceConfig, ServerError> {
        if let Ok(guard) = self.snapshot_cache.read()
            && let Some(snap) = guard.as_ref()
            && let Some(dev) = snap.device(device_name)
        {
            return Ok(dev.clone());
        }
        if let Ok(mut guard) = self.hydrated_lazy.write()
            && let Some(dev) = guard.get(&device_name.to_string())
        {
            return Ok(dev.clone());
        }
        if let Some(entry) = self.lazy_files.get(device_name) {
            let dev = hydrate_lazy_file_entry(device_name, entry, false)?;
            if let Ok(mut sum_guard) = self.device_graph_summaries.write() {
                sum_guard.insert(
                    device_name.to_string(),
                    Arc::new(DeviceGraphSummary::from_neutral(
                        device_name.to_string(),
                        &dev,
                    )),
                );
            }
            if let Ok(mut guard) = self.hydrated_lazy.write() {
                guard.insert(device_name.to_string(), dev.clone());
            }
            return Ok(dev);
        }
        let snap = self.snapshot()?;
        snap.device(device_name).cloned().ok_or_else(|| {
            ServerError::NotFound(format!(
                "device '{device_name}' not found in snapshot '{}'",
                self.id
            ))
        })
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
            if let Ok(guard) = self.hydrated_lazy.read() {
                for name in guard.keys() {
                    if selected.len() >= fallback_cap {
                        break;
                    }
                    if self
                        .lazy_files
                        .get(name)
                        .is_some_and(|entry| seed_sites.contains(&entry.site))
                    {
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

    /// Returns a cached lightweight [`DeviceGraphSummary`] for `device_name`, if hydrated.
    #[must_use]
    pub fn device_graph_summary(&self, device_name: &str) -> Option<Arc<DeviceGraphSummary>> {
        self.device_graph_summaries
            .read()
            .ok()
            .and_then(|g| g.get(device_name).cloned())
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

    #[allow(clippy::cognitive_complexity)]
    fn build_scoped_snapshot_inner(
        &self,
        device_names: &[String],
        fast_topology: bool,
    ) -> Result<NetworkSnapshot, ServerError> {
        let mut snap = NetworkSnapshot::new();
        let mut to_parse: Vec<(String, LazyFileEntry)> = Vec::new();
        let mut need_network = false;

        {
            let mut guard = self.hydrated_lazy.write().ok();
            for name in device_names {
                if let Some(dev) = guard.as_mut().and_then(|g| g.get(name)) {
                    let entry_dev = if fast_topology {
                        strip_for_topology_ref(dev)
                    } else {
                        dev.clone()
                    };
                    snap = snap.with_device(name.clone(), entry_dev);
                } else if let Some(entry) = self.lazy_files.get(name) {
                    to_parse.push((name.clone(), entry.clone()));
                } else {
                    need_network = true;
                }
            }
        }

        if !to_parse.is_empty() {
            let parsed = hydrate_lazy_batch_parallel(&to_parse, fast_topology);
            if let Ok(mut sum_guard) = self.device_graph_summaries.write() {
                for (name, dev) in &parsed {
                    sum_guard.insert(
                        name.clone(),
                        Arc::new(DeviceGraphSummary::from_neutral(name.clone(), dev)),
                    );
                }
            }
            // Only clone the trailing `MAX_HYDRATED_DEVICES_CACHE_ENTRIES` into the bounded
            // LRU cache so large cohort parses avoid wasted clones that would immediately evict.
            let keep_start = parsed
                .len()
                .saturating_sub(MAX_HYDRATED_DEVICES_CACHE_ENTRIES);
            if let Ok(mut guard) = self.hydrated_lazy.write() {
                for (name, dev) in &parsed[keep_start..] {
                    guard.insert(name.clone(), dev.clone());
                }
            }
            for (name, dev) in parsed {
                let entry_dev = if fast_topology {
                    strip_for_topology(dev)
                } else {
                    dev
                };
                snap = snap.with_device(name, entry_dev);
            }
        }

        if need_network && self.network.stats().total_devices > 0 {
            let net_snap = self
                .network
                .preload()
                .map_err(|err| ServerError::Internal(err.to_string()))?;
            for name in device_names {
                if let Some(dev) = net_snap.device(name) {
                    let entry_dev = if fast_topology {
                        strip_for_topology_ref(dev)
                    } else {
                        dev.clone()
                    };
                    snap = snap.with_device(name.clone(), entry_dev);
                }
            }
        }

        if let Some(l1) = &self.layer1_topology {
            snap = snap.with_layer1(l1.clone());
        }
        if let Some(facts) = &self.operational_facts {
            let _ = snap.apply_fact_bundle(facts);
        }
        for host in &self.hosts {
            snap = snap.with_host(host.clone());
        }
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
        let mut snap = if self.lazy_files.is_empty() {
            self.network
                .preload()
                .map_err(|err| ServerError::Internal(err.to_string()))?
        } else {
            let all_names: Vec<String> = self.device_names();
            self.build_scoped_snapshot(&all_names)?
        };
        if self.lazy_files.is_empty() {
            for host in &self.hosts {
                snap = snap.with_host(host.clone());
            }
        }
        let arc = Arc::new(snap);
        if let Ok(mut guard) = self.snapshot_cache.write() {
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
        let dp = Arc::new(Dataplane::from_snapshot(&snap));
        if let Ok(mut guard) = self.dataplane_cache.write() {
            *guard = Arc::downgrade(&dp);
        }
        Ok(dp)
    }
}

/// Strips Ring 2 (`VendorExtension`), Ring 3 (`ResidualConfig` AST), and raw CLI provenance
/// from an owned `NeutralDeviceConfig`, retaining only Ring 1 `NeutralConfig` topology fields.
fn strip_for_topology(dev: NeutralDeviceConfig) -> NeutralDeviceConfig {
    NeutralDeviceConfig::from_neutral(dev.neutral)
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

fn hydrate_lazy_file_entry(
    dev_name: &str,
    entry: &LazyFileEntry,
    fast_topology: bool,
) -> Result<NeutralDeviceConfig, ServerError> {
    let text = fs::read_to_string(&entry.path).map_err(|err| {
        ServerError::BadRequest(format!(
            "failed to read '{}' for device '{dev_name}': {err}",
            entry.path.display()
        ))
    })?;
    let preprocessed = preprocess_config_text(entry.platform, &text);
    let initial = Tree::from_str(entry.platform, &preprocessed)
        .ok()
        .and_then(|tree| lower_tree_with_opts(&tree, LoweringOptions::default()).ok());

    // In fast topology projection mode, avoid blocking live UI graph requests with synchronous
    // 8-driver `detect_platform_best_fit()` trial-loads whenever the initial parse succeeded.
    if fast_topology && let Some(dev) = initial {
        return Ok(dev);
    }

    if !entry.inventory_pinned {
        let should_try_best_fit = match &initial {
            None => true,
            Some(dev) => {
                let effective = preprocessed
                    .lines()
                    .filter(|l| {
                        let t = l.trim();
                        !t.is_empty()
                            && !t.starts_with('!')
                            && !t.starts_with(';')
                            && !t.starts_with('#')
                            && !t.eq_ignore_ascii_case("exit")
                    })
                    .count()
                    .max(1);
                let res_leaves = dev
                    .residual
                    .tree
                    .arena
                    .iter()
                    .filter(|(_, n)| n.parent.is_some() && n.is_leaf())
                    .count();
                #[allow(clippy::cast_precision_loss)]
                let ratio = res_leaves as f64 / effective as f64;
                ratio > HIGH_RESIDUAL_RATIO_THRESHOLD
            }
        };
        if should_try_best_fit {
            let high_conf_match = initial.is_some() && {
                let det = detect_platform_with_confidence(&text);
                det.confidence == DetectionConfidence::High && det.platform == entry.platform
            };
            if !high_conf_match {
                let best = detect_platform_best_fit(&text, Some(entry.platform));
                if best.platform != entry.platform {
                    tracing::info!(
                        device = %dev_name,
                        from = ?entry.platform,
                        to = ?best.platform,
                        residual_ratio = best.residual_ratio,
                        "best-fit trial-load rescued misdetected device platform during hydration"
                    );
                    let best_pre = preprocess_config_text(best.platform, &text);
                    if let Ok(tree) = Tree::from_str(best.platform, &best_pre)
                        && let Ok(dev) = lower_tree_with_opts(&tree, LoweringOptions::default())
                    {
                        return Ok(dev);
                    }
                }
            }
        }
    }

    if let Some(dev) = initial {
        return Ok(dev);
    }

    let tree = Tree::from_str(entry.platform, &preprocessed).map_err(|err| {
        ServerError::BadRequest(format!("failed to parse device '{dev_name}': {err}"))
    })?;
    lower_tree_with_opts(&tree, LoweringOptions::default()).map_err(|err| {
        ServerError::BadRequest(format!("failed to lower device '{dev_name}': {err}"))
    })
}

fn run_parallel_chunks<T: Sync, R: Send>(items: &[T], f: impl Fn(&[T]) -> R + Sync) -> Vec<R> {
    if items.is_empty() {
        return Vec::new();
    }
    let workers = std::thread::available_parallelism()
        .map_or(4, std::num::NonZeroUsize::get)
        .clamp(1, 16)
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

fn hydrate_lazy_batch_parallel(
    items: &[(String, LazyFileEntry)],
    fast_topology: bool,
) -> Vec<(String, NeutralDeviceConfig)> {
    run_parallel_chunks(items, |chunk| {
        let mut local = Vec::with_capacity(chunk.len());
        for (name, entry) in chunk {
            match hydrate_lazy_file_entry(name, entry, fast_topology) {
                Ok(dev) => local.push((name.clone(), dev)),
                Err(err) => log_skipped_file(&entry.path, name, &err.to_string()),
            }
        }
        local
    })
    .into_iter()
    .flatten()
    .collect()
}

/// Loads a standard snapshot directory (`configs/` or root + optional `layer1_topology.json`).
///
/// # Errors
///
/// Returns [`ServerError::BadRequest`] or [`ServerError::NotFound`] if the directory cannot be opened.
pub fn load_snapshot_dir(id: impl Into<String>, dir: &Path) -> Result<LoadedDataset, ServerError> {
    let id = id.into();
    let canon = fs::canonicalize(dir).map_err(|err| {
        ServerError::NotFound(format!(
            "snapshot directory '{}' cannot be opened: {err}",
            dir.display()
        ))
    })?;
    let started = Instant::now();
    let network = Network::open(&canon).map_err(|err| ServerError::BadRequest(err.to_string()))?;
    let name = path_name_or(&canon, &id).to_string();
    let load_duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);

    let mut ds = LoadedDataset::new(
        id,
        DatasetKind::SnapshotDir,
        name,
        NetworkHolder::Direct(Arc::new(network)),
    );
    ds.description = Some(format!("Snapshot directory: {}", canon.display()));
    ds.load_duration_ms = load_duration_ms;
    ds.source_path = Some(canon);
    Ok(ds)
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
    if let Ok(neutral) = serde_json::from_str::<NeutralConfig>(text) {
        return Ok(DeviceConfig::from_neutral(neutral));
    }
    serde_json::from_str::<DeviceConfig>(text).map_err(|err| {
        ServerError::BadRequest(format!(
            "failed to parse JSON config '{name}' as NeutralConfig or DeviceConfig: {err}"
        ))
    })
}

// ---------------------------------------------------------------------------
// Declarative JSON Scenario Loader (`testdata/scenarios/native/*.json`)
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
    operational_facts: Option<OperationalFactBundle>,
    #[serde(default)]
    checks: Vec<ScenarioCheckRecord>,
}

#[derive(Debug, Deserialize)]
struct ScenarioDeviceDoc {
    name: String,
    platform: String,
    #[serde(default)]
    config: Option<String>,
    #[serde(default)]
    config_file: Option<String>,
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
        "NEUTRAL_JSON" | "JSON" => parse_neutral_json(text, dev_name),
        other => Err(ServerError::BadRequest(format!(
            "unsupported scenario platform '{other}'"
        ))),
    }
}

/// Discovers declarative `schema_version: 1` JSON scenarios under `scenarios_root`.
///
/// # Errors
///
/// Returns [`ServerError::NotFound`] if `scenarios_root` cannot be read.
pub fn discover_scenarios(scenarios_root: &Path) -> Result<Vec<DatasetCatalogEntry>, ServerError> {
    let entries = fs::read_dir(scenarios_root).map_err(|err| {
        ServerError::NotFound(format!(
            "scenarios directory '{}' cannot be read: {err}",
            scenarios_root.display()
        ))
    })?;
    let mut catalog = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() || path_ext(&path) != Some("json") {
            continue;
        }
        let Some(file_name) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if file_name == "manifest.json" || file_name.ends_with(".override.json") {
            continue;
        }
        let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        let Ok(text) = fs::read_to_string(&path) else {
            continue;
        };
        let Ok(header) = serde_json::from_str::<ScenarioHeader>(&text) else {
            continue;
        };
        if header.schema_version != 1 {
            continue;
        }
        catalog.push(DatasetCatalogEntry {
            id: format!("scenario:{stem}"),
            kind: DatasetKind::DeclarativeScenario,
            name: if header.name.is_empty() {
                stem.to_string()
            } else {
                header.name
            },
            description: header.description,
            device_count: header.devices.len(),
            preset_count: header.checks.len(),
            loaded: false,
        });
    }
    catalog.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(catalog)
}

/// Loads a declarative JSON scenario by stem inside `scenarios_root` (sandboxed).
///
/// # Errors
///
/// Returns [`ServerError`] on sandbox violation, missing file, or invalid JSON schema.
pub fn load_scenario_by_stem(
    scenarios_root: &Path,
    stem: &str,
) -> Result<LoadedDataset, ServerError> {
    let rel_name = if Path::new(stem)
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
    {
        stem.to_string()
    } else {
        format!("{stem}.json")
    };
    let path = resolve_sandboxed_path(scenarios_root, Path::new(&rel_name))?;
    load_scenario_file(&path)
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

fn load_cloud_into_neutrals(
    cloud: &ScenarioCloudDoc,
    neutral_overrides: &mut BTreeMap<String, NeutralDeviceConfig>,
) -> Result<(), ServerError> {
    let mut cloud_snap = NetworkSnapshot::new();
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
        neutral_overrides.insert(name.clone(), dev.clone());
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
#[allow(clippy::too_many_lines)]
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
        if let Some(plat) = parse_standard_platform(&dev.platform) {
            raw_sources.insert(dev.name.clone(), (Some(plat), cfg_text.clone()));
            typed_cli.insert(dev.name.clone(), (plat, cfg_text));
        } else {
            let neutral = parse_standalone_codec(&dev.name, &dev.platform, &cfg_text)?;
            raw_sources.insert(dev.name.clone(), (None, cfg_text));
            neutral_overrides.insert(dev.name.clone(), neutral);
        }
    }

    if let Some(cloud) = &doc.cloud {
        load_cloud_into_neutrals(cloud, &mut neutral_overrides)?;
    }
    if let Some(fwm) = &doc.firewall_manager {
        load_fw_manager_into_neutrals(fwm, &mut neutral_overrides)?;
    }

    let mut net = Network::from_typed_configs(typed_cli);
    if !doc.layer1_edges.is_empty() {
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
        net = net.with_layer1(l1);
    }
    if let Some(facts) = doc.operational_facts {
        net = net.with_facts(facts);
    }

    let holder = NetworkHolder::from_overrides(net, neutral_overrides)?;

    let hosts = doc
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
            description: Some(format!("Preset from scenario '{}'", doc.name)),
        })
        .collect();
    let scenario_checks = doc.checks;

    let mut ds = LoadedDataset::new(
        format!("scenario:{stem}"),
        DatasetKind::DeclarativeScenario,
        if doc.name.is_empty() { stem } else { doc.name },
        holder,
    );
    ds.description = doc.description;
    ds.preset_queries = preset_queries;
    ds.scenario_checks = scenario_checks;
    ds.hosts = hosts;
    ds.raw_sources = raw_sources;
    ds.source_path = Some(canon);
    Ok(ds)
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
        "ntb_facts",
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
    if repos_roots.is_empty() {
        return Err(ServerError::BadRequest(
            "repositories directory not configured (--repos-dir)".to_string(),
        ));
    }

    // Single Giant Scenario Mode: `repo:<dir_name>` loads the entire matching `--repos-dir` root.
    for (repo_key, root) in assign_repo_root_keys(repos_roots) {
        if repo_key == rel_path && root.is_dir() {
            let prediscovered = cached_files.and_then(|map| {
                let canon = fs::canonicalize(&root).ok()?;
                map.get(&canon).cloned()
            });
            return load_config_dir_with_candidates(
                format!("repo:{rel_path}"),
                &root,
                Some(rel_path.to_string()),
                prediscovered,
                user_inventory,
            );
        }
    }

    // Backward-compatible fallback: explicit sandboxed subdirectory under any configured root.
    let mut last_err = None;
    for root in repos_roots {
        match resolve_sandboxed_path(root, Path::new(rel_path)) {
            Ok(dir) => {
                let prediscovered = cached_files.and_then(|map| map.get(&dir).cloned());
                return load_config_dir_with_candidates(
                    format!("repo:{rel_path}"),
                    &dir,
                    Some(rel_path.to_string()),
                    prediscovered,
                    user_inventory,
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

fn is_generic_config_stem(stem: &str) -> bool {
    let norm = stem.to_ascii_lowercase().replace('-', "_");
    matches!(
        norm.as_str(),
        "running_config"
            | "running"
            | "startup_config"
            | "startup"
            | "candidate_config"
            | "config"
            | "configuration"
            | "device_config"
            | "show_running_config"
            | "show_run"
            | "cli"
    )
}

fn normalize_rel_path(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

/// Computes clean, collision-free device names for all discovered config files:
/// - `<device>/running-config` -> `<device>` (when unique)
/// - `<dir>/<device>.cfg` -> `<device>` (when unique)
/// - Collisions disambiguated via `<parent>/<device>` -> `<rel_without_ext>` -> `<rel_path>`.
fn compute_device_names(scan_root: &Path, files: &[PathBuf]) -> Vec<String> {
    let mut entries: Vec<[String; 4]> = Vec::with_capacity(files.len());
    let mut counts: [BTreeMap<String, usize>; 3] = Default::default();

    for path in files {
        let stem = path_stem_or(path, "device").to_string();
        let rel = path.strip_prefix(scan_root).unwrap_or(path);
        let rel_no_ext = normalize_rel_path(&rel.with_extension(""));
        let rel_full = normalize_rel_path(rel);

        let parent = rel.parent().filter(|p| !p.as_os_str().is_empty());
        let parent_name = parent
            .and_then(|p| p.file_name())
            .and_then(|s| s.to_str())
            .filter(|&name| !name.eq_ignore_ascii_case("configs"));

        let (primary, secondary) = if is_generic_config_stem(&stem)
            && let (Some(p), Some(p_name)) = (parent, parent_name)
        {
            (p_name.to_string(), normalize_rel_path(p))
        } else {
            (stem, rel_no_ext.clone())
        };

        let cands = [primary, secondary, rel_no_ext, rel_full];
        for i in 0..3 {
            *counts[i].entry(cands[i].clone()).or_insert(0) += 1;
        }
        entries.push(cands);
    }

    entries
        .into_iter()
        .map(|cands| {
            let idx = (0..3)
                .find(|&i| counts[i].get(&cands[i]).copied() == Some(1))
                .unwrap_or(3);
            cands.into_iter().nth(idx).unwrap_or_default()
        })
        .collect()
}

const NEUTRAL_JSON_KEYS: &[&str] = &[
    "neutral",
    "vendor_ext",
    "residual",
    "provenance",
    "system",
    "vrfs",
    "interfaces",
    "routing",
    "policy",
    "switching",
    "security",
    "overlays",
    "services",
    "management",
    "custom",
    "secrets",
    "dormant_structures",
];

fn is_known_neutral_json_object(map: &serde_json::Map<String, serde_json::Value>) -> bool {
    map.keys().any(|k| NEUTRAL_JSON_KEYS.contains(&k.as_str()))
}

fn is_known_openconfig_json_object(map: &serde_json::Map<String, serde_json::Value>) -> bool {
    map.keys()
        .any(|k| k.starts_with("openconfig-") || k == "network-instances")
}

enum DetectedConfigKind {
    Core(Platform),
    Standalone(&'static str),
    Json,
}

const STANDALONE_ANY: &[(&[&str], &str)] = &[
    (
        &[
            "ltm virtual ",
            "ltm pool ",
            "ltm node ",
            "net self ",
            "sys global-settings",
        ],
        "F5_TMSH",
    ),
    (&["ASA Version "], "CISCO_ASA"),
    (
        &[
            "set deviceconfig ",
            "set rulebase ",
            "set network interface ",
        ],
        "PALO_ALTO",
    ),
    (&["add access-rule "], "CHECKPOINT"),
    (&["frr version ", "frr defaults ", "net add "], "FRR"),
    (
        &["slb server ", "slb service-group ", "slb virtual-server "],
        "A10_ACOS",
    ),
    (&["echo \"System Configuration\""], "NOKIA_SROS"),
    (
        &["auto eth", "iface eth", "tc qdisc ", "ip route add "],
        "LINUX",
    ),
];

const STANDALONE_PAIRS: &[(&str, &str, &str)] = &[
    ("nameif ", "security-level ", "CISCO_ASA"),
    ("<config ", "<devices>", "PALO_ALTO"),
    ("set interface ", "ipv4-address ", "CHECKPOINT"),
    ("configure {", "router \"Base\"", "NOKIA_SROS"),
];

#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn detect_config_kind(path: &Path, text: &str) -> DetectedConfigKind {
    let trimmed = text.trim_start_matches('\u{feff}').trim_start();
    if path_ext(path).is_some_and(|e| e.eq_ignore_ascii_case("json"))
        || trimmed.starts_with('{')
        || trimmed.starts_with('[')
    {
        return DetectedConfigKind::Json;
    }

    let lower_name = path_name_or(path, "").to_ascii_lowercase();
    let sample = if text.len() > 8192 {
        let mut end = 8192;
        while !text.is_char_boundary(end) && end > 0 {
            end -= 1;
        }
        &text[..end]
    } else {
        text
    };

    // Content heuristics for standalone codecs
    for (needles, kind) in STANDALONE_ANY {
        if needles.iter().any(|n| sample.contains(n)) {
            return DetectedConfigKind::Standalone(kind);
        }
    }
    for (a, b, kind) in STANDALONE_PAIRS {
        if sample.contains(a) && sample.contains(b) {
            return DetectedConfigKind::Standalone(kind);
        }
    }
    if (sample.contains("\nfrontend ") || sample.starts_with("frontend "))
        && (sample.contains("\nbackend ") || sample.contains("default_backend "))
    {
        return DetectedConfigKind::Standalone("HAPROXY");
    }

    // Standard core platform detection + filename hints (only on low-confidence fallback)
    let fast = detect_platform_with_confidence(sample);
    let mut plat = detect_platform_override(fast.platform, sample);
    if fast.confidence == DetectionConfidence::Low
        && matches!(plat, Platform::Generic | Platform::CiscoIos)
    {
        const NAME_HINTS: &[(&[&str], Platform)] = &[
            (&["junos", "juniper"], Platform::JuniperJunos),
            (&["eos", "arista"], Platform::AristaEos),
            (&["nxos", "nexus"], Platform::CiscoNxos),
            (&["iosxr", "cisco_xr"], Platform::CiscoXr),
            (&["fortios", "fortigate"], Platform::FortinetFortios),
            (&["vyos"], Platform::Vyos),
            (&["srl"], Platform::NokiaSrl),
            (&["aoscx", "aruba"], Platform::ArubaAoscx),
            (&["vrp", "huawei"], Platform::HuaweiVrp),
            (&["comware"], Platform::HpComware5),
            (&["procurve"], Platform::HpProcurve),
            (&["fastiron", "ruckus"], Platform::RuckusFastiron),
        ];
        if let Some((_, hint)) = NAME_HINTS
            .iter()
            .find(|(keys, _)| keys.iter().any(|k| lower_name.contains(k)))
        {
            plat = *hint;
        }
    }

    DetectedConfigKind::Core(plat)
}

fn parse_config_json_checked(dev_name: &str, text: &str) -> Option<NeutralDeviceConfig> {
    let val = serde_json::from_str::<serde_json::Value>(text).ok()?;
    let map = val.as_object()?;
    if is_known_neutral_json_object(map)
        && let Ok(dev_cfg) = parse_neutral_json(text, dev_name)
    {
        return Some(dev_cfg);
    }
    if is_known_openconfig_json_object(map)
        && let Ok(oc) = parse_openconfig_json(dev_name, text)
    {
        return Some(DeviceConfig::from_neutral(oc));
    }
    None
}

fn log_skipped_file(path: &Path, dev_name: &str, reason: &str) {
    tracing::warn!(
        path = %path.display(),
        device = %dev_name,
        reason,
        "skipping non-config or unparseable file during directory load"
    );
}

const SMALL_DIR_EAGER_VALIDATE_LIMIT: usize = 64;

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

fn read_sniff_sample(path: &Path) -> Option<String> {
    let mut file = fs::File::open(path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() == 0 || meta.len() > MAX_CONFIG_FILE_BYTES {
        return None;
    }
    let mut buf = [0u8; SNIFF_BYTES];
    let n = file.read(&mut buf).ok()?;
    if n == 0 {
        return None;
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

enum SniffedFileResult {
    CoreLazy {
        path: PathBuf,
        platform: Platform,
    },
    PreLowered {
        path: PathBuf,
        neutral: Box<NeutralDeviceConfig>,
        raw_text: String,
    },
    Skipped,
}

fn sample_might_be_neutral_or_openconfig_json(sample: &str) -> bool {
    NEUTRAL_JSON_KEYS
        .iter()
        .any(|k| sample.contains(&format!("\"{k}\"")))
        || sample.contains("\"openconfig-")
        || sample.contains("\"network-instances\"")
}

fn path_stem_or<'a>(path: &'a Path, fallback: &'a str) -> &'a str {
    path.file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(fallback)
}

fn sniff_single_candidate(path: &Path, eager_validate_core: bool) -> SniffedFileResult {
    let Some(sample) = read_sniff_sample(path) else {
        return SniffedFileResult::Skipped;
    };
    let stem = path_stem_or(path, "device");
    match detect_config_kind(path, &sample) {
        DetectedConfigKind::Json => {
            if !sample_might_be_neutral_or_openconfig_json(&sample) {
                return SniffedFileResult::Skipped;
            }
            let Ok(text) = fs::read_to_string(path) else {
                return SniffedFileResult::Skipped;
            };
            let Some(dev_cfg) = parse_config_json_checked(stem, &text) else {
                return SniffedFileResult::Skipped;
            };
            SniffedFileResult::PreLowered {
                path: path.to_path_buf(),
                neutral: Box::new(dev_cfg),
                raw_text: text,
            }
        }
        DetectedConfigKind::Standalone(plat_key) => {
            let Ok(text) = fs::read_to_string(path) else {
                return SniffedFileResult::Skipped;
            };
            match parse_standalone_codec(stem, plat_key, &text) {
                Ok(neutral) => SniffedFileResult::PreLowered {
                    path: path.to_path_buf(),
                    neutral: Box::new(neutral),
                    raw_text: text,
                },
                Err(err) => {
                    log_skipped_file(path, stem, &err.to_string());
                    SniffedFileResult::Skipped
                }
            }
        }
        DetectedConfigKind::Core(plat) => {
            if eager_validate_core {
                let Ok(text) = fs::read_to_string(path) else {
                    return SniffedFileResult::Skipped;
                };
                if text.trim().is_empty()
                    || text.contains("!!python/")
                    || text.contains("__dict__:")
                {
                    return SniffedFileResult::Skipped;
                }
                if let Err(err) = Tree::from_str(plat, &text) {
                    log_skipped_file(path, stem, &err.to_string());
                    return SniffedFileResult::Skipped;
                }
            }
            SniffedFileResult::CoreLazy {
                path: path.to_path_buf(),
                platform: plat,
            }
        }
    }
}

fn sniff_candidates_parallel(
    candidates: &[PathBuf],
    eager_validate_core: bool,
) -> (Vec<SniffedFileResult>, usize) {
    let mut accepted = Vec::with_capacity(candidates.len());
    let mut skipped = 0_usize;
    for (local_ok, local_skip) in run_parallel_chunks(candidates, |chunk| {
        let mut ok = Vec::with_capacity(chunk.len());
        let mut skip = 0_usize;
        for path in chunk {
            match sniff_single_candidate(path, eager_validate_core) {
                SniffedFileResult::Skipped => skip += 1,
                other => ok.push(other),
            }
        }
        (ok, skip)
    }) {
        accepted.extend(local_ok);
        skipped += local_skip;
    }
    (accepted, skipped)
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

#[allow(clippy::too_many_lines)]
pub(crate) fn load_config_dir_with_candidates(
    id: impl Into<String>,
    dir: &Path,
    name_override: Option<String>,
    prediscovered_candidates: Option<Vec<PathBuf>>,
    user_inventory: Option<&DeviceInventory>,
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

    // Load optional `<dir>/inventory.json` sidecar and overlay explicit `--inventory` on top.
    let sidecar_inv = DeviceInventory::load_sidecar(&canon);
    let effective_inventory: Option<DeviceInventory> = match (user_inventory, sidecar_inv) {
        (Some(u), Some(s)) => Some(u.clone().with_fallback(s)),
        (Some(u), None) => Some(u.clone()),
        (None, Some(s)) => Some(s),
        (None, None) => None,
    };

    // Step 1: Fast parallel metadata-only recursive walk (or reuse cached catalog scan).
    let candidate_paths =
        prediscovered_candidates.unwrap_or_else(|| collect_config_files_parallel(&canon, false));
    if candidate_paths.is_empty() {
        return Err(ServerError::BadRequest(format!(
            "directory '{}' contains no loadable config files",
            canon.display()
        )));
    }

    // Step 2: Parallel 4 KB sniffing via `std::thread::scope` (zero `Tree::from_str` on large repos).
    let eager_validate_core = candidate_paths.len() <= SMALL_DIR_EAGER_VALIDATE_LIMIT;
    let (sniffed, skipped_count) = sniff_candidates_parallel(&candidate_paths, eager_validate_core);
    if sniffed.is_empty() {
        return Err(ServerError::BadRequest(format!(
            "directory '{}' contained no parseable configuration files",
            canon.display()
        )));
    }

    let accepted_paths: Vec<PathBuf> = sniffed
        .iter()
        .filter_map(|item| match item {
            SniffedFileResult::CoreLazy { path, .. }
            | SniffedFileResult::PreLowered { path, .. } => Some(path.clone()),
            SniffedFileResult::Skipped => None,
        })
        .collect();
    let dev_names = compute_device_names(&canon, &accepted_paths);

    let mut lazy_files: BTreeMap<String, LazyFileEntry> = BTreeMap::new();
    let mut neutral_overrides: BTreeMap<String, NeutralDeviceConfig> = BTreeMap::new();
    let mut raw_sources: BTreeMap<String, (Option<Platform>, String)> = BTreeMap::new();

    for (item, dev_name) in sniffed.into_iter().zip(dev_names) {
        match item {
            SniffedFileResult::CoreLazy { path, platform } => {
                let rel_parent = path
                    .strip_prefix(&canon)
                    .ok()
                    .and_then(Path::parent)
                    .map(normalize_rel_path);
                let mut resolved_platform = platform;
                let mut site = infer_site_hint(&dev_name, rel_parent.as_deref());
                let mut role = infer_role_hint(&dev_name).to_string();
                let mut inventory_pinned = false;
                if let Some(inv) = &effective_inventory
                    && let Some(matched) = inv.resolve(&dev_name)
                {
                    resolved_platform = matched.platform;
                    if let Some(s) = matched.site {
                        site = s;
                    }
                    if let Some(r) = matched.role {
                        role = r;
                    }
                    inventory_pinned = true;
                }
                lazy_files.insert(
                    dev_name,
                    LazyFileEntry {
                        path,
                        platform: resolved_platform,
                        site,
                        role,
                        inventory_pinned,
                    },
                );
            }
            SniffedFileResult::PreLowered {
                neutral, raw_text, ..
            } => {
                raw_sources.insert(dev_name.clone(), (None, raw_text));
                neutral_overrides.insert(dev_name, *neutral);
            }
            SniffedFileResult::Skipped => {}
        }
    }

    if skipped_count > 0 {
        tracing::info!(
            dir = %canon.display(),
            loaded_devices = lazy_files.len() + neutral_overrides.len(),
            skipped_files = skipped_count,
            "completed parallel directory discovery with skipped non-config or unparseable files"
        );
    }

    let (layer1_topology, operational_facts) = read_dir_sidecars(&canon);
    let mut net = Network::from_typed_configs(BTreeMap::<String, (Platform, String)>::new());
    if let Some(l1) = &layer1_topology {
        net = net.with_layer1(l1.clone());
    }
    if let Some(facts) = &operational_facts {
        net = net.with_facts(facts.clone());
    }
    let holder = NetworkHolder::from_overrides(net, neutral_overrides)?;

    let name = name_override.unwrap_or_else(|| path_name_or(&canon, &id).to_string());
    let load_duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);

    let mut ds = LoadedDataset::new(id, DatasetKind::SnapshotDir, name, holder);
    ds.description = Some(format!("Config directory: {}", canon.display()));
    ds.raw_sources = raw_sources;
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
