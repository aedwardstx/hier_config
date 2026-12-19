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
use std::sync::{Arc, OnceLock, RwLock};
use std::time::Instant;

use hier_config_cloud::{
    load_aws_json_into_snapshot, load_azure_json_into_snapshot, load_gcp_json_into_snapshot,
};
use hier_config_codecs::{
    detect_platform_override, flatten_fortimanager_all, flatten_panorama_all, lower_tree_with_opts,
    parse_a10_slb, parse_checkpoint_config, parse_cisco_asa_config, parse_f5_bigip_lb,
    parse_f5_tmsh_config, parse_fastpath_config, parse_fortimanager_adom_json,
    parse_frr_cumulus_sonic_config, parse_haproxy_lb, parse_linux_network_config, parse_mrv_config,
    parse_nokia_sros_config, parse_openconfig_json, parse_palo_alto_config,
    parse_panorama_export_json,
};
use hier_config_core::{Platform, Tree};
use hier_config_dataplane::Dataplane;
use hier_config_ir::{DeviceConfig, LoweringOptions, NeutralConfig, NeutralDeviceConfig};
use hier_config_questions::{LazySnapshotStats, Network, StagedNetwork, detect_platform_from_text};
use hier_config_topology::{
    HostEndpoint, Layer1Edge, Layer1Topology, NetworkSnapshot, NodeInterface, OperationalFactBundle,
};
use hier_config_viz::LazyDeviceSummary;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::error::ServerError;
use crate::sandbox::resolve_sandboxed_path;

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
    /// Detected core platform from the 4 KB sniff sample + filename hints.
    pub platform: Platform,
    /// Inferred site/group key (from parent directory or hostname prefix).
    pub site: String,
    /// Inferred device role hint (`"router"`, `"switch"`, `"firewall"`, `"load_balancer"`, `"device"`).
    pub role: &'static str,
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
    /// On-demand hydrated device cache for lazy file-backed devices.
    hydrated_lazy: Arc<RwLock<BTreeMap<String, NeutralDeviceConfig>>>,
    /// Lazily materialized full [`NetworkSnapshot`] cache for repeated queries.
    snapshot_cache: Arc<OnceLock<Arc<NetworkSnapshot>>>,
    /// Lazily converged [`Dataplane`] cache for repeated queries.
    dataplane_cache: Arc<OnceLock<Arc<Dataplane>>>,
}

impl LoadedDataset {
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
        if !self.lazy_files.is_empty() {
            let mut out: Vec<LazyDeviceSummary> = self
                .lazy_files
                .iter()
                .map(|(id, entry)| LazyDeviceSummary {
                    id: id.clone(),
                    platform: Some(format!("{:?}", entry.platform)),
                    site: entry.site.clone(),
                    role: entry.role.to_string(),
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
            return out;
        }
        self.network
            .device_names()
            .into_iter()
            .map(|id| LazyDeviceSummary {
                site: infer_site_hint(&id, None),
                role: infer_role_hint(&id).to_string(),
                platform: None,
                id,
            })
            .collect()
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

    /// Hydrates ONLY a single device on demand, caching the lowered [`NeutralDeviceConfig`].
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::NotFound`] if the device does not exist, or
    /// [`ServerError::BadRequest`] if the device config fails to parse.
    pub fn hydrate_single_device(
        &self,
        device_name: &str,
    ) -> Result<NeutralDeviceConfig, ServerError> {
        if let Some(snap) = self.snapshot_cache.get()
            && let Some(dev) = snap.device(device_name)
        {
            return Ok(dev.clone());
        }
        if let Ok(guard) = self.hydrated_lazy.read()
            && let Some(dev) = guard.get(device_name)
        {
            return Ok(dev.clone());
        }
        if let Some(entry) = self.lazy_files.get(device_name) {
            let dev = hydrate_lazy_file_entry(device_name, entry)?;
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

        // 2. If no L1 sidecar expanded the seed, include immediate same-site peers (bounded).
        if selected.len() <= seeds.len() && !self.lazy_files.is_empty() {
            let seed_sites: BTreeSet<String> = selected
                .iter()
                .filter_map(|s| self.lazy_files.get(s).map(|e| e.site.clone()))
                .collect();
            for (name, entry) in &self.lazy_files {
                if selected.len() >= max_devices {
                    break;
                }
                if seed_sites.contains(&entry.site) {
                    selected.insert(name.clone());
                }
            }
        }

        selected.into_iter().collect()
    }

    /// Returns up to `max_devices` member device names matching a folded `cohort_id`
    /// (`"<site>:<role>:<platform>"` or `"other_fleet"`).
    #[must_use]
    pub fn cohort_members(&self, cohort_id: &str, max_devices: usize) -> Vec<String> {
        let mut out = Vec::new();
        for summary in self.lazy_device_summaries() {
            let plat = summary
                .platform
                .as_deref()
                .unwrap_or("generic")
                .to_ascii_lowercase();
            let cid = format!("{}:{}:{}", summary.site, summary.role, plat);
            if cid == cohort_id || cohort_id == "other_fleet" {
                out.push(summary.id);
                if out.len() >= max_devices {
                    break;
                }
            }
        }
        out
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
        let mut snap = NetworkSnapshot::new();
        let mut to_parse: Vec<(String, LazyFileEntry)> = Vec::new();
        let mut need_network = false;

        {
            let guard = self.hydrated_lazy.read().ok();
            for name in device_names {
                if let Some(dev) = guard.as_ref().and_then(|g| g.get(name)) {
                    snap = snap.with_device(name.clone(), dev.clone());
                } else if let Some(entry) = self.lazy_files.get(name) {
                    to_parse.push((name.clone(), entry.clone()));
                } else {
                    need_network = true;
                }
            }
        }

        if !to_parse.is_empty() {
            let parsed = hydrate_lazy_batch_parallel(&to_parse);
            if let Ok(mut guard) = self.hydrated_lazy.write() {
                for (name, dev) in &parsed {
                    guard.insert(name.clone(), dev.clone());
                }
            }
            for (name, dev) in parsed {
                snap = snap.with_device(name, dev);
            }
        }

        if need_network && self.network.stats().total_devices > 0 {
            let net_snap = self
                .network
                .preload()
                .map_err(|err| ServerError::Internal(err.to_string()))?;
            for name in device_names {
                if let Some(dev) = net_snap.device(name) {
                    snap = snap.with_device(name.clone(), dev.clone());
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
        if let Some(snap) = self.snapshot_cache.get() {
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
        let _ = self.snapshot_cache.set(Arc::clone(&arc));
        Ok(arc)
    }

    /// Returns the cached converged [`Dataplane`], synthesizing once on first call.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::Internal`] if snapshot hydration fails.
    pub fn dataplane(&self) -> Result<Arc<Dataplane>, ServerError> {
        if let Some(dp) = self.dataplane_cache.get() {
            return Ok(Arc::clone(dp));
        }
        let snap = self.snapshot()?;
        let dp = Arc::new(Dataplane::from_snapshot(&snap));
        let _ = self.dataplane_cache.set(Arc::clone(&dp));
        Ok(dp)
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
) -> Result<NeutralDeviceConfig, ServerError> {
    let text = fs::read_to_string(&entry.path).map_err(|err| {
        ServerError::BadRequest(format!(
            "failed to read '{}' for device '{dev_name}': {err}",
            entry.path.display()
        ))
    })?;
    let tree = Tree::from_str(entry.platform, &text).map_err(|err| {
        ServerError::BadRequest(format!("failed to parse device '{dev_name}': {err}"))
    })?;
    lower_tree_with_opts(&tree, LoweringOptions::default()).map_err(|err| {
        ServerError::BadRequest(format!("failed to lower device '{dev_name}': {err}"))
    })
}

fn hydrate_lazy_batch_parallel(
    items: &[(String, LazyFileEntry)],
) -> Vec<(String, NeutralDeviceConfig)> {
    if items.is_empty() {
        return Vec::new();
    }
    let worker_count = std::thread::available_parallelism()
        .map_or(4, std::num::NonZeroUsize::get)
        .clamp(1, 16)
        .min(items.len());
    let chunk_size = items.len().div_ceil(worker_count);
    let mut results = Vec::with_capacity(items.len());

    std::thread::scope(|scope| {
        let handles: Vec<_> = items
            .chunks(chunk_size)
            .map(|chunk| {
                scope.spawn(move || {
                    let mut local = Vec::with_capacity(chunk.len());
                    for (name, entry) in chunk {
                        match hydrate_lazy_file_entry(name, entry) {
                            Ok(dev) => local.push((name.clone(), dev)),
                            Err(err) => {
                                log_skipped_file(&entry.path, name, &err.to_string());
                            }
                        }
                    }
                    local
                })
            })
            .collect();
        for handle in handles {
            if let Ok(local) = handle.join() {
                results.extend(local);
            }
        }
    });
    results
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
    let name = canon
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(&id)
        .to_string();
    let load_duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);

    Ok(LoadedDataset {
        id,
        kind: DatasetKind::SnapshotDir,
        name,
        description: Some(format!("Snapshot directory: {}", canon.display())),
        network: NetworkHolder::Direct(Arc::new(network)),
        preset_queries: Vec::new(),
        scenario_checks: Vec::new(),
        hosts: Vec::new(),
        raw_sources: BTreeMap::new(),
        lazy_files: BTreeMap::new(),
        layer1_topology: None,
        operational_facts: None,
        load_duration_ms,
        source_path: Some(canon),
        hydrated_lazy: Arc::new(RwLock::new(BTreeMap::new())),
        snapshot_cache: Arc::new(OnceLock::new()),
        dataplane_cache: Arc::new(OnceLock::new()),
    })
}

fn is_config_cli_ext(path: &Path) -> bool {
    matches!(
        path.extension().and_then(|s| s.to_str()),
        Some("cfg" | "conf" | "txt")
    )
}

fn is_metadata_json(path: &Path) -> bool {
    matches!(
        path.file_name().and_then(|s| s.to_str()),
        Some("layer1_topology.json" | "topology.json" | "facts.json" | "manifest.json")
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

    let text = fs::read_to_string(path).map_err(|err| {
        ServerError::Internal(format!("failed to read '{}': {err}", path.display()))
    })?;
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
    let mut files = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() || is_metadata_json(&path) {
            continue;
        }
        let is_json = path.extension().and_then(|s| s.to_str()) == Some("json");
        if is_config_cli_ext(&path) || is_json {
            files.push(path);
        }
    }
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
        let text = fs::read_to_string(&path).map_err(|err| {
            ServerError::Internal(format!("failed to read '{}': {err}", path.display()))
        })?;
        if path.extension().and_then(|s| s.to_str()) == Some("json") {
            let dev_cfg = parse_neutral_json(&text, stem)?;
            raw_sources.insert(stem.to_string(), (None, text));
            neutral_overrides.insert(stem.to_string(), dev_cfg);
        } else {
            raw_sources.insert(stem.to_string(), (None, text.clone()));
            cli_configs.insert(stem.to_string(), text);
        }
    }

    let mut net = Network::from_configs(cli_configs);
    for l1_name in ["layer1_topology.json", "topology.json"] {
        let candidate = dir.join(l1_name);
        if candidate.is_file() {
            let l1 = parse_layer1_file(&candidate)?;
            net = net.with_layer1(l1);
            break;
        }
    }

    let holder = if neutral_overrides.is_empty() {
        NetworkHolder::Direct(Arc::new(net))
    } else {
        let staged = net
            .stage_neutral(neutral_overrides)
            .map_err(|err| ServerError::BadRequest(err.to_string()))?;
        NetworkHolder::Staged(Arc::new(staged))
    };

    Ok(LoadedDataset {
        id: format!("example:{dir_name}"),
        kind: DatasetKind::ExampleDir,
        name: dir_name.to_string(),
        description: Some(format!("Loaded example directory '{dir_name}'")),
        network: holder,
        preset_queries: Vec::new(),
        scenario_checks: Vec::new(),
        hosts: Vec::new(),
        raw_sources,
        lazy_files: BTreeMap::new(),
        layer1_topology: None,
        operational_facts: None,
        load_duration_ms: 0,
        source_path: Some(dir),
        hydrated_lazy: Arc::new(RwLock::new(BTreeMap::new())),
        snapshot_cache: Arc::new(OnceLock::new()),
        dataplane_cache: Arc::new(OnceLock::new()),
    })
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
    checks: Vec<ScenarioCheckDoc>,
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

#[derive(Debug, Deserialize)]
struct ScenarioCheckDoc {
    #[serde(default)]
    id: Option<String>,
    question: String,
    #[serde(default)]
    params: serde_json::Value,
    #[serde(default)]
    expect: serde_json::Value,
}

fn parse_standard_platform(raw: &str) -> Option<Platform> {
    let norm = raw.trim().to_ascii_uppercase().replace('-', "_");
    match norm.as_str() {
        "ARISTA_EOS" | "EOS" => Some(Platform::AristaEos),
        "ARUBA_AOSCX" | "AOSCX" => Some(Platform::ArubaAoscx),
        "CISCO_IOS" | "IOS" | "CISCO_IOSXE" | "IOSXE" => Some(Platform::CiscoIos),
        "CISCO_NXOS" | "NXOS" => Some(Platform::CiscoNxos),
        "CISCO_XR" | "IOSXR" | "IOS_XR" => Some(Platform::CiscoXr),
        "FORTINET_FORTIOS" | "FORTIOS" => Some(Platform::FortinetFortios),
        "GENERIC" => Some(Platform::Generic),
        "HP_COMWARE5" | "COMWARE" | "COMWARE5" => Some(Platform::HpComware5),
        "HP_PROCURVE" | "PROCURVE" => Some(Platform::HpProcurve),
        "HUAWEI_VRP" | "VRP" => Some(Platform::HuaweiVrp),
        "JUNIPER_JUNOS" | "JUNOS" => Some(Platform::JuniperJunos),
        "NOKIA_SRL" | "SRL" | "SRLINUX" => Some(Platform::NokiaSrl),
        "RUCKUS_FASTIRON" | "FASTIRON" => Some(Platform::RuckusFastiron),
        "VYOS" => Some(Platform::Vyos),
        _ => None,
    }
}

fn parse_standalone_codec(
    dev_name: &str,
    platform_raw: &str,
    text: &str,
) -> Result<NeutralDeviceConfig, ServerError> {
    let norm = platform_raw.trim().to_ascii_uppercase().replace('-', "_");
    match norm.as_str() {
        "LINUX" => parse_linux_network_config(text)
            .map_err(|err| ServerError::BadRequest(format!("linux parse error: {err}"))),
        "CISCO_ASA" | "ASA" => Ok(DeviceConfig::from_neutral(parse_cisco_asa_config(text))),
        "PALO_ALTO" | "PANOS" | "PALOALTO" => {
            Ok(DeviceConfig::from_neutral(parse_palo_alto_config(text)))
        }
        "CHECKPOINT" => Ok(DeviceConfig::from_neutral(parse_checkpoint_config(text))),
        "FRR" | "FRR_CUMULUS_SONIC" | "CUMULUS" | "SONIC" => Ok(DeviceConfig::from_neutral(
            parse_frr_cumulus_sonic_config(text),
        )),
        "OPENCONFIG" => parse_openconfig_json(dev_name, text)
            .map(DeviceConfig::from_neutral)
            .map_err(|err| ServerError::BadRequest(format!("openconfig parse error: {err}"))),
        "NOKIA_SROS" | "SROS" => Ok(DeviceConfig::from_neutral(parse_nokia_sros_config(text))),
        "F5_TMSH" => Ok(DeviceConfig::from_neutral(parse_f5_tmsh_config(text))),
        "F5_BIGIP" | "BIGIP" => {
            let mut neutral = NeutralConfig::default();
            parse_f5_bigip_lb(text, &mut neutral);
            Ok(DeviceConfig::from_neutral(neutral))
        }
        "A10_SLB" | "A10_ACOS" | "A10" | "ACOS" => {
            let mut neutral = NeutralConfig::default();
            parse_a10_slb(text, &mut neutral);
            Ok(DeviceConfig::from_neutral(neutral))
        }
        "HAPROXY" => {
            let mut neutral = NeutralConfig::default();
            parse_haproxy_lb(text, &mut neutral);
            Ok(DeviceConfig::from_neutral(neutral))
        }
        "FASTPATH" => Ok(DeviceConfig::from_neutral(parse_fastpath_config(text))),
        "MRV" => Ok(DeviceConfig::from_neutral(parse_mrv_config(text))),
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
        if !path.is_file() || path.extension().and_then(|s| s.to_str()) != Some("json") {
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

fn load_cloud_into_neutrals(
    cloud: &ScenarioCloudDoc,
    neutral_overrides: &mut BTreeMap<String, NeutralDeviceConfig>,
) -> Result<(), ServerError> {
    let mut cloud_snap = NetworkSnapshot::new();
    if let Some(aws) = &cloud.aws_json {
        let s = serde_json::to_string(aws)
            .map_err(|err| ServerError::BadRequest(format!("aws json error: {err}")))?;
        load_aws_json_into_snapshot(&mut cloud_snap, &s)
            .map_err(|err| ServerError::BadRequest(format!("aws cloud load error: {err}")))?;
    }
    if let Some(azure) = &cloud.azure_json {
        let s = serde_json::to_string(azure)
            .map_err(|err| ServerError::BadRequest(format!("azure json error: {err}")))?;
        load_azure_json_into_snapshot(&mut cloud_snap, &s)
            .map_err(|err| ServerError::BadRequest(format!("azure cloud load error: {err}")))?;
    }
    if let Some(gcp) = &cloud.gcp_json {
        let s = serde_json::to_string(gcp)
            .map_err(|err| ServerError::BadRequest(format!("gcp json error: {err}")))?;
        load_gcp_json_into_snapshot(&mut cloud_snap, &s)
            .map_err(|err| ServerError::BadRequest(format!("gcp cloud load error: {err}")))?;
    }
    for (name, dev) in cloud_snap.devices() {
        neutral_overrides.insert(name.clone(), dev.clone());
    }
    Ok(())
}

fn load_fw_manager_into_neutrals(
    fwm: &ScenarioFirewallManagerDoc,
    neutral_overrides: &mut BTreeMap<String, NeutralDeviceConfig>,
) -> Result<(), ServerError> {
    if let Some(pan) = &fwm.panorama_json {
        let s = serde_json::to_string(pan)
            .map_err(|err| ServerError::BadRequest(format!("panorama json error: {err}")))?;
        let export = parse_panorama_export_json(&s)
            .map_err(|err| ServerError::BadRequest(format!("panorama parse error: {err}")))?;
        let flattened = flatten_panorama_all(&export).map_err(ServerError::BadRequest)?;
        neutral_overrides.extend(flattened);
    }
    if let Some(fmg) = &fwm.fortimanager_json {
        let s = serde_json::to_string(fmg)
            .map_err(|err| ServerError::BadRequest(format!("fortimanager json error: {err}")))?;
        let adom = parse_fortimanager_adom_json(&s)
            .map_err(|err| ServerError::BadRequest(format!("fortimanager parse error: {err}")))?;
        let flattened = flatten_fortimanager_all(&adom).map_err(ServerError::BadRequest)?;
        neutral_overrides.extend(flattened);
    }
    Ok(())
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

    let text = fs::read_to_string(&canon).map_err(|err| {
        ServerError::Internal(format!("failed to read '{}': {err}", canon.display()))
    })?;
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

    let holder = if neutral_overrides.is_empty() {
        NetworkHolder::Direct(Arc::new(net))
    } else {
        let staged = net
            .stage_neutral(neutral_overrides)
            .map_err(|err| ServerError::BadRequest(err.to_string()))?;
        NetworkHolder::Staged(Arc::new(staged))
    };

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

    let mut preset_queries = Vec::with_capacity(doc.checks.len());
    let mut scenario_checks = Vec::with_capacity(doc.checks.len());
    for (idx, check) in doc.checks.into_iter().enumerate() {
        let label = check
            .id
            .clone()
            .unwrap_or_else(|| format!("Check #{}: {}", idx + 1, check.question));
        preset_queries.push(PresetQuery {
            name: label,
            question: check.question.clone(),
            params: check.params.clone(),
            description: Some(format!("Preset from scenario '{}'", doc.name)),
        });
        scenario_checks.push(ScenarioCheckRecord {
            id: check.id,
            question: check.question,
            params: check.params,
            expect: check.expect,
        });
    }

    Ok(LoadedDataset {
        id: format!("scenario:{stem}"),
        kind: DatasetKind::DeclarativeScenario,
        name: if doc.name.is_empty() { stem } else { doc.name },
        description: doc.description,
        network: holder,
        preset_queries,
        scenario_checks,
        hosts,
        raw_sources,
        lazy_files: BTreeMap::new(),
        layer1_topology: None,
        operational_facts: None,
        load_duration_ms: 0,
        source_path: Some(canon),
        hydrated_lazy: Arc::new(RwLock::new(BTreeMap::new())),
        snapshot_cache: Arc::new(OnceLock::new()),
        dataplane_cache: Arc::new(OnceLock::new()),
    })
}

// ---------------------------------------------------------------------------
// Generic Config-Directory & Single Giant Repository Loader
// ---------------------------------------------------------------------------

const MAX_CONFIG_FILE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_SCAN_DEPTH: usize = 12;
const SNIFF_BYTES: usize = 4096;

fn is_skipped_dir_name(name: &str) -> bool {
    name.starts_with('.')
        || matches!(
            name,
            "node_modules"
                | "target"
                | "__pycache__"
                | ".git"
                | ".venv"
                | "venv"
                | "dist"
                | "build"
        )
}

fn is_known_operational_fact_name(stem_lower: &str) -> bool {
    let norm = stem_lower.replace('-', "_");
    matches!(
        norm.as_str(),
        "interface_status"
            | "interfaces_status"
            | "show_interface_status"
            | "show_interfaces_status"
            | "lldp"
            | "lldp_neighbors"
            | "lldp_neighbor"
            | "show_lldp"
            | "show_lldp_neighbors"
            | "cdp"
            | "cdp_neighbors"
            | "cdp_neighbor"
            | "show_cdp"
            | "show_cdp_neighbors"
            | "arp"
            | "arp_table"
            | "ip_arp"
            | "show_arp"
            | "show_ip_arp"
            | "mac_table"
            | "mac_address_table"
            | "show_mac"
            | "show_mac_address_table"
            | "bgp_summary"
            | "bgp_neighbors"
            | "bgp_table"
            | "show_bgp"
            | "show_ip_bgp"
            | "ospf_neighbors"
            | "ospf_database"
            | "show_ospf"
            | "show_ip_ospf"
            | "isis_neighbors"
            | "isis_adjacencies"
            | "route_table"
            | "routing_table"
            | "show_ip_route"
            | "inventory"
            | "ansible_inventory"
            | "metadata"
            | "meta"
            | "facts"
            | "device_facts"
            | "ntb_facts"
            | "collectors"
            | "collector_metadata"
            | "snapshot_metadata"
            | "show_version"
            | "transceivers"
            | "optics"
            | "environment"
            | "sensors"
            | "syslog"
            | "tech_support"
            | "show_tech"
            | "layer1_topology"
            | "topology"
            | "manifest"
    )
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
    if is_metadata_json(path) {
        return true;
    }
    if let Some(name) = path.file_name().and_then(|s| s.to_str()) {
        if name.starts_with('.') {
            return true;
        }
        let lower = name.to_ascii_lowercase();
        if lower.starts_with("readme")
            || lower.starts_with("license")
            || lower.starts_with("changelog")
            || lower.starts_with("contributing")
            || lower.starts_with("copying")
            || lower.starts_with("notice")
        {
            return true;
        }
        if matches!(
            lower.as_str(),
            "cargo.toml"
                | "cargo.lock"
                | "pyproject.toml"
                | "package.json"
                | "package-lock.json"
                | "poetry.lock"
                | "uv.lock"
                | "makefile"
                | "dockerfile"
                | "jenkinsfile"
                | "vagrantfile"
                | "procfile"
                | "gemfile"
                | "codeowners"
                | "requirements.txt"
                | "constraints.txt"
        ) {
            return true;
        }
    }
    if let Some(stem) = path.file_stem().and_then(|s| s.to_str())
        && is_known_operational_fact_name(&stem.to_ascii_lowercase())
    {
        return true;
    }
    path.extension()
        .and_then(|s| s.to_str())
        .is_some_and(|ext| is_non_config_extension(&ext.to_ascii_lowercase()))
}

fn is_preferred_config_ext(path: &Path) -> bool {
    matches!(
        path.extension()
            .and_then(|s| s.to_str())
            .map(str::to_ascii_lowercase)
            .as_deref(),
        Some(
            "cfg"
                | "conf"
                | "txt"
                | "set"
                | "ios"
                | "eos"
                | "nxos"
                | "xr"
                | "junos"
                | "cli"
                | "config"
        )
    )
}

fn looks_like_non_config_sample(sample: &str) -> bool {
    let trimmed = sample.trim_start_matches('\u{feff}').trim_start();
    if trimmed.is_empty() {
        return true;
    }

    // Reject Python / YAML serialization dumps (e.g. PyYAML `!!python/object:...`, `__dict__:`).
    if trimmed.contains("!!python/")
        || trimmed.contains("__dict__:")
        || trimmed.contains("__state__:")
        || trimmed.contains("!!binary")
        || trimmed.contains("!!omap")
        || trimmed.contains("!!set")
    {
        return true;
    }

    // Reject YAML document frontmatter (`---`) or `%YAML` directives.
    if trimmed == "---"
        || trimmed.starts_with("---\n")
        || trimmed.starts_with("---\r")
        || trimmed.starts_with("--- ")
        || trimmed.starts_with("%YAML ")
    {
        return true;
    }

    // Reject YAML sequence-of-mappings documents (e.g. `- duplex: ...`).
    if trimmed.starts_with("- ")
        && (trimmed.contains(": ")
            || trimmed.contains(":\n")
            || trimmed.contains(":\r")
            || trimmed.contains("!!"))
    {
        return true;
    }

    // Reject XML, HTML, and executable shell/script shebangs.
    let lower_prefix: String = trimmed
        .chars()
        .take(32)
        .map(|c| c.to_ascii_lowercase())
        .collect();
    lower_prefix.starts_with("<?xml")
        || lower_prefix.starts_with("<!doctype html")
        || lower_prefix.starts_with("<html")
        || lower_prefix.starts_with("<head")
        || lower_prefix.starts_with("<body")
        || lower_prefix.starts_with("<!--")
        || trimmed.starts_with("#!/")
}

fn sniff_is_candidate_config(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() || meta.len() == 0 || meta.len() > MAX_CONFIG_FILE_BYTES {
        return false;
    }
    let Ok(mut file) = fs::File::open(path) else {
        return false;
    };
    let mut buf = [0u8; SNIFF_BYTES];
    let Ok(n) = file.read(&mut buf) else {
        return false;
    };
    if n == 0 {
        return false;
    }
    let sample = &buf[..n];
    if sample
        .iter()
        .any(|&b| b == 0 || (b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r' | 0x0c)))
    {
        return false;
    }
    // Accept valid UTF-8 (allowing a partial trailing multi-byte sequence at buffer boundary).
    let text = match std::str::from_utf8(sample) {
        Ok(s) => s,
        Err(err) if err.error_len().is_none() => {
            std::str::from_utf8(&sample[..err.valid_up_to()]).unwrap_or("")
        }
        Err(_) => return false,
    };
    !looks_like_non_config_sample(text)
}

fn is_candidate_config_file(path: &Path, check_contents: bool) -> bool {
    if !path.is_file() || is_known_non_config_file(path) {
        return false;
    }
    if is_preferred_config_ext(path) {
        return !check_contents || sniff_is_candidate_config(path);
    }
    if path
        .extension()
        .and_then(|s| s.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("json"))
    {
        return !check_contents || sniff_is_candidate_config(path);
    }
    // Extensionless or other text files: verify UTF-8 + non-YAML/binary sniffing when checking
    // contents, or accept extensionless files during fast directory discovery.
    if path.extension().is_none() {
        return !check_contents || sniff_is_candidate_config(path);
    }
    check_contents && sniff_is_candidate_config(path)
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
    let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    paths.sort();

    for path in paths {
        if path.is_dir() {
            if let Some(name) = path.file_name().and_then(|s| s.to_str())
                && is_skipped_dir_name(name)
            {
                continue;
            }
            collect_config_files_recursive(&path, depth + 1, check_contents, out);
        } else if is_candidate_config_file(&path, check_contents) {
            out.push(path);
        }
    }
}

fn count_dir_config_files_fast(dir: &Path) -> usize {
    let mut files = Vec::new();
    collect_config_files_recursive(dir, 0, false, &mut files);
    files.len()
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

/// Discovers each configured `--repos-dir` root as **ONE single giant snapshot/scenario**
/// (`repo:<dir_name>`) without reading or parsing config files at startup.
///
/// All config files discovered recursively within a `--repos-dir` belong to that single
/// snapshot rather than splitting every subdirectory into a separate micro-snapshot.
#[must_use]
pub fn discover_repo_dirs(repos_roots: &[PathBuf]) -> Vec<DatasetCatalogEntry> {
    let mut catalog = Vec::new();

    for (repo_key, root) in assign_repo_root_keys(repos_roots) {
        if !root.is_dir() {
            continue;
        }
        let count = count_dir_config_files_fast(&root);
        if count == 0 {
            continue;
        }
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
    catalog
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
    if repos_roots.is_empty() {
        return Err(ServerError::BadRequest(
            "repositories directory not configured (--repos-dir)".to_string(),
        ));
    }

    // Single Giant Scenario Mode: `repo:<dir_name>` loads the entire matching `--repos-dir` root.
    for (repo_key, root) in assign_repo_root_keys(repos_roots) {
        if repo_key == rel_path && root.is_dir() {
            return load_config_dir(
                format!("repo:{rel_path}"),
                &root,
                Some(rel_path.to_string()),
            );
        }
    }

    // Backward-compatible fallback: explicit sandboxed subdirectory under any configured root.
    let mut last_err = None;
    for root in repos_roots {
        match resolve_sandboxed_path(root, Path::new(rel_path)) {
            Ok(dir) => {
                return load_config_dir(
                    format!("repo:{rel_path}"),
                    &dir,
                    Some(rel_path.to_string()),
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
    struct Candidates {
        primary: String,
        secondary: String,
        tertiary: String,
        quaternary: String,
    }

    let mut entries = Vec::with_capacity(files.len());
    let mut primary_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut secondary_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut tertiary_counts: BTreeMap<String, usize> = BTreeMap::new();

    for path in files {
        let stem = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("device")
            .to_string();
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

        *primary_counts.entry(primary.clone()).or_insert(0) += 1;
        *secondary_counts.entry(secondary.clone()).or_insert(0) += 1;
        *tertiary_counts.entry(rel_no_ext.clone()).or_insert(0) += 1;

        entries.push(Candidates {
            primary,
            secondary,
            tertiary: rel_no_ext,
            quaternary: rel_full,
        });
    }

    entries
        .into_iter()
        .map(|c| {
            if primary_counts.get(&c.primary).copied().unwrap_or(0) == 1 {
                c.primary
            } else if secondary_counts.get(&c.secondary).copied().unwrap_or(0) == 1 {
                c.secondary
            } else if tertiary_counts.get(&c.tertiary).copied().unwrap_or(0) == 1 {
                c.tertiary
            } else {
                c.quaternary
            }
        })
        .collect()
}

fn is_known_neutral_json_object(map: &serde_json::Map<String, serde_json::Value>) -> bool {
    const KNOWN_KEYS: &[&str] = &[
        // DeviceConfig
        "neutral",
        "vendor_ext",
        "residual",
        "provenance",
        // NeutralConfig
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
    map.keys().any(|k| KNOWN_KEYS.contains(&k.as_str()))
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

#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn detect_config_kind(path: &Path, text: &str) -> DetectedConfigKind {
    let trimmed = text.trim_start_matches('\u{feff}').trim_start();
    if path
        .extension()
        .and_then(|s| s.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("json"))
        || trimmed.starts_with('{')
        || trimmed.starts_with('[')
    {
        return DetectedConfigKind::Json;
    }

    let lower_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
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
    if sample.contains("ltm virtual ")
        || sample.contains("ltm pool ")
        || sample.contains("ltm node ")
        || sample.contains("net self ")
        || sample.contains("sys global-settings")
    {
        return DetectedConfigKind::Standalone("F5_TMSH");
    }
    if sample.contains("ASA Version ")
        || (sample.contains("nameif ") && sample.contains("security-level "))
    {
        return DetectedConfigKind::Standalone("CISCO_ASA");
    }
    if sample.contains("set deviceconfig ")
        || sample.contains("set rulebase ")
        || sample.contains("set network interface ")
        || (sample.contains("<config ") && sample.contains("<devices>"))
    {
        return DetectedConfigKind::Standalone("PALO_ALTO");
    }
    if sample.contains("add access-rule ")
        || (sample.contains("set interface ") && sample.contains("ipv4-address "))
    {
        return DetectedConfigKind::Standalone("CHECKPOINT");
    }
    if sample.contains("frr version ")
        || sample.contains("frr defaults ")
        || sample.contains("net add ")
    {
        return DetectedConfigKind::Standalone("FRR");
    }
    if sample.contains("slb server ")
        || sample.contains("slb service-group ")
        || sample.contains("slb virtual-server ")
    {
        return DetectedConfigKind::Standalone("A10_ACOS");
    }
    if (sample.contains("\nfrontend ") || sample.starts_with("frontend "))
        && (sample.contains("\nbackend ") || sample.contains("default_backend "))
    {
        return DetectedConfigKind::Standalone("HAPROXY");
    }
    if sample.contains("echo \"System Configuration\"")
        || (sample.contains("configure {") && sample.contains("router \"Base\""))
    {
        return DetectedConfigKind::Standalone("NOKIA_SROS");
    }
    if sample.contains("auto eth")
        || sample.contains("iface eth")
        || sample.contains("tc qdisc ")
        || sample.contains("ip route add ")
    {
        return DetectedConfigKind::Standalone("LINUX");
    }

    // Standard core platform detection + filename hints
    let mut plat = detect_platform_from_text(sample);
    plat = detect_platform_override(plat, sample);
    if plat == Platform::Generic || plat == Platform::CiscoIos {
        if lower_name.contains("junos") || lower_name.contains("juniper") {
            plat = Platform::JuniperJunos;
        } else if lower_name.contains("eos") || lower_name.contains("arista") {
            plat = Platform::AristaEos;
        } else if lower_name.contains("nxos") || lower_name.contains("nexus") {
            plat = Platform::CiscoNxos;
        } else if lower_name.contains("iosxr") || lower_name.contains("cisco_xr") {
            plat = Platform::CiscoXr;
        } else if lower_name.contains("fortios") || lower_name.contains("fortigate") {
            plat = Platform::FortinetFortios;
        } else if lower_name.contains("vyos") {
            plat = Platform::Vyos;
        } else if lower_name.contains("srl") {
            plat = Platform::NokiaSrl;
        } else if lower_name.contains("aoscx") || lower_name.contains("aruba") {
            plat = Platform::ArubaAoscx;
        } else if lower_name.contains("vrp") || lower_name.contains("huawei") {
            plat = Platform::HuaweiVrp;
        } else if lower_name.contains("comware") {
            plat = Platform::HpComware5;
        } else if lower_name.contains("procurve") {
            plat = Platform::HpProcurve;
        } else if lower_name.contains("fastiron") || lower_name.contains("ruckus") {
            plat = Platform::RuckusFastiron;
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
    let lower = name.to_ascii_lowercase();
    if lower.contains("fw")
        || lower.contains("asa")
        || lower.contains("pan")
        || lower.contains("fgt")
        || lower.contains("forti")
        || lower.contains("srx")
    {
        "firewall"
    } else if lower.contains("lb") || lower.contains("f5") || lower.contains("haproxy") {
        "load_balancer"
    } else if lower.contains("sw")
        || lower.contains("access")
        || lower.contains("leaf")
        || lower.contains("tor")
    {
        "switch"
    } else if lower.contains("rtr")
        || lower.contains("router")
        || lower.contains("spine")
        || lower.contains("core")
        || lower.contains("edge")
        || lower.contains("border")
        || lower.contains("pe")
        || lower.contains("cr")
    {
        "router"
    } else {
        "device"
    }
}

fn infer_site_hint(dev_name: &str, rel_parent: Option<&str>) -> String {
    if let Some(parent) = rel_parent
        && !parent.is_empty()
        && !parent.eq_ignore_ascii_case("configs")
        && parent != dev_name
    {
        if let Some((first, _)) = parent.split_once('/') {
            return first.to_string();
        }
        return parent.to_string();
    }
    if let Some((dir, _)) = dev_name.split_once('/') {
        return dir.to_string();
    }
    if let Some((prefix, _)) = dev_name.split_once('-') {
        return prefix.to_string();
    }
    if let Some((prefix, _)) = dev_name.split_once('_') {
        return prefix.to_string();
    }
    "fleet".to_string()
}

fn read_sniff_sample(path: &Path) -> Option<String> {
    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() == 0 || meta.len() > MAX_CONFIG_FILE_BYTES {
        return None;
    }
    let mut file = fs::File::open(path).ok()?;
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
    const HINTS: &[&str] = &[
        "\"neutral\"",
        "\"vendor_ext\"",
        "\"residual\"",
        "\"system\"",
        "\"vrfs\"",
        "\"interfaces\"",
        "\"routing\"",
        "\"policy\"",
        "\"switching\"",
        "\"security\"",
        "\"overlays\"",
        "\"services\"",
        "\"management\"",
        "\"openconfig-",
        "\"network-instances\"",
    ];
    HINTS.iter().any(|k| sample.contains(k))
}

fn sniff_single_candidate(path: &Path, eager_validate_core: bool) -> SniffedFileResult {
    let Some(sample) = read_sniff_sample(path) else {
        return SniffedFileResult::Skipped;
    };
    match detect_config_kind(path, &sample) {
        DetectedConfigKind::Json => {
            if !sample_might_be_neutral_or_openconfig_json(&sample) {
                return SniffedFileResult::Skipped;
            }
            let Ok(text) = fs::read_to_string(path) else {
                return SniffedFileResult::Skipped;
            };
            let stem = path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("device");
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
            let stem = path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("device");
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
                    let stem = path
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .unwrap_or("device");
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
    if candidates.is_empty() {
        return (Vec::new(), 0);
    }
    let worker_count = std::thread::available_parallelism()
        .map_or(4, std::num::NonZeroUsize::get)
        .clamp(1, 16)
        .min(candidates.len());
    let chunk_size = candidates.len().div_ceil(worker_count);
    let mut accepted = Vec::with_capacity(candidates.len());
    let mut skipped = 0_usize;

    std::thread::scope(|scope| {
        let handles: Vec<_> = candidates
            .chunks(chunk_size)
            .map(|chunk| {
                scope.spawn(move || {
                    let mut local_ok = Vec::with_capacity(chunk.len());
                    let mut local_skip = 0_usize;
                    for path in chunk {
                        match sniff_single_candidate(path, eager_validate_core) {
                            SniffedFileResult::Skipped => local_skip += 1,
                            other => local_ok.push(other),
                        }
                    }
                    (local_ok, local_skip)
                })
            })
            .collect();
        for handle in handles {
            if let Ok((local_ok, local_skip)) = handle.join() {
                accepted.extend(local_ok);
                skipped += local_skip;
            }
        }
    });
    (accepted, skipped)
}

fn read_dir_sidecars(canon: &Path) -> (Option<Layer1Topology>, Option<OperationalFactBundle>) {
    let mut l1_opt = None;
    for l1_name in ["layer1_topology.json", "topology.json"] {
        let candidate = canon.join(l1_name);
        if candidate.is_file() {
            match parse_layer1_file(&candidate) {
                Ok(l1) => {
                    l1_opt = Some(l1);
                    break;
                }
                Err(err) => log_skipped_file(&candidate, l1_name, &err.to_string()),
            }
        }
    }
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

    // Step 1: Fast metadata-only recursive walk (zero file opens).
    let mut candidate_paths = Vec::new();
    collect_config_files_recursive(&canon, 0, false, &mut candidate_paths);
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
                let site = infer_site_hint(&dev_name, rel_parent.as_deref());
                let role = infer_role_hint(&dev_name);
                lazy_files.insert(
                    dev_name,
                    LazyFileEntry {
                        path,
                        platform,
                        site,
                        role,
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

    if lazy_files.is_empty() && neutral_overrides.is_empty() {
        return Err(ServerError::BadRequest(format!(
            "directory '{}' contained no parseable configuration files",
            canon.display()
        )));
    }

    let (layer1_topology, operational_facts) = read_dir_sidecars(&canon);
    let mut net = Network::from_typed_configs(BTreeMap::<String, (Platform, String)>::new());
    if let Some(l1) = &layer1_topology {
        net = net.with_layer1(l1.clone());
    }
    if let Some(facts) = &operational_facts {
        net = net.with_facts(facts.clone());
    }
    let holder = if neutral_overrides.is_empty() {
        NetworkHolder::Direct(Arc::new(net))
    } else {
        let staged = net
            .stage_neutral(neutral_overrides)
            .map_err(|err| ServerError::BadRequest(err.to_string()))?;
        NetworkHolder::Staged(Arc::new(staged))
    };

    let name = name_override.unwrap_or_else(|| {
        canon
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(&id)
            .to_string()
    });
    let load_duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);

    Ok(LoadedDataset {
        id,
        kind: DatasetKind::SnapshotDir,
        name,
        description: Some(format!("Config directory: {}", canon.display())),
        network: holder,
        preset_queries: Vec::new(),
        scenario_checks: Vec::new(),
        hosts: Vec::new(),
        raw_sources,
        lazy_files,
        layer1_topology,
        operational_facts,
        load_duration_ms,
        source_path: Some(canon),
        hydrated_lazy: Arc::new(RwLock::new(BTreeMap::new())),
        snapshot_cache: Arc::new(OnceLock::new()),
        dataplane_cache: Arc::new(OnceLock::new()),
    })
}
