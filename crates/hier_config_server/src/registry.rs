//! `SnapshotRegistry`, TTL-evicted ephemeral `StagedNetwork` sessions,
//! monotonic `revision: u64` tagging, and `ModelEvent` broadcast channel.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use hier_config_questions::StagedNetwork;
use hier_config_questions_core::cache::approx_device_heap_bytes;
use hier_config_topology::{NetworkSnapshot, SynthesizedTopology};
use hier_config_viz::builder::LensGraphCore;
use hier_config_viz::{VisualGraph, VisualNode};
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;
#[cfg(feature = "openapi")]
use utoipa::ToSchema;

use crate::assertions::AssertionsResponse;
use crate::auth::AuthConfig;
use crate::datasets::{
    DatasetCatalogEntry, LoadedDataset, MAX_DEVICE_GRAPH_SUMMARIES_PER_DATASET,
    MAX_HYDRATED_DEVICES_CACHE_ENTRIES, SECONDARY_NETWORK_CACHE_MAX_BYTES, discover_examples,
    discover_repo_dirs_with_files, discover_scenarios, load_config_dir_with_budget,
    load_example_dir, load_repo_subdir_with_cache_and_budget, load_scenario_by_stem,
};
use crate::diagnostics::{
    CacheCounts, CacheLimits, DiagnosticsSink, MemoryDiagnosticsResponse, TrimCachesResponse,
    bytes_to_mib, read_process_rss_bytes,
};
use crate::error::ServerError;
use crate::inventory::DeviceInventory;
use crate::relationships::RelationshipsResponse;
use crate::sandbox::resolve_allowed_directory;
use crate::service::{DeviceModelResponse, FleetHealthResponse};

/// Hard LRU upper bound for cached [`VisualGraph`] projections.
pub const MAX_GRAPH_CACHE_ENTRIES: usize = 24;
/// Hard LRU upper bound for cached layout-independent Stage-1 [`LensGraphCore`] projections.
pub const MAX_LENS_CORE_CACHE_ENTRIES: usize = 16;
/// Hard LRU upper bound for cached scoped `(NetworkSnapshot, SynthesizedTopology, base_nodes)` entries.
/// Kept tight (`2`) because each entry can retain a full `NetworkSnapshot` + `SynthesizedTopology`.
pub const MAX_SCOPED_TOPOLOGY_CACHE_ENTRIES: usize = 2;
/// Hard LRU upper bound for cached [`RelationshipsResponse`] payloads.
pub const MAX_RELATIONSHIPS_CACHE_ENTRIES: usize = 16;
/// Hard LRU upper bound for cached [`DeviceModelResponse`] JSON DOM payloads.
pub const MAX_DEVICE_MODEL_CACHE_ENTRIES: usize = 16;
/// Hard LRU upper bound for cached [`AssertionsResponse`] payloads.
pub const MAX_ASSERTIONS_CACHE_ENTRIES: usize = 8;
/// Hard LRU upper bound for cached [`FleetHealthResponse`] payloads.
pub const MAX_FLEET_HEALTH_CACHE_ENTRIES: usize = 8;
const CATALOG_CACHE_TTL: Duration = Duration::from_secs(300);

/// Zero-dependency, `#![forbid(unsafe_code)]` bounded LRU cache backed by two `BTreeMap`s
/// (`O(log N)` lookup, touch, and eviction).
#[derive(Debug)]
pub(crate) struct BoundedLru<K, V> {
    max_entries: usize,
    next_tick: u64,
    entries: BTreeMap<K, (u64, V)>,
    order: BTreeMap<u64, K>,
}

impl<K: Ord + Clone, V> BoundedLru<K, V> {
    pub(crate) const fn new(max_entries: usize) -> Self {
        Self {
            max_entries,
            next_tick: 0,
            entries: BTreeMap::new(),
            order: BTreeMap::new(),
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }

    const fn alloc_tick(&mut self) -> u64 {
        self.next_tick = self.next_tick.wrapping_add(1);
        self.next_tick
    }

    /// Looks up `key`, promoting it to most-recently-used on hit.
    pub(crate) fn get(&mut self, key: &K) -> Option<&V> {
        let new_tick = self.alloc_tick();
        if let Some((old_tick, _)) = self.entries.get_mut(key) {
            let prev = *old_tick;
            *old_tick = new_tick;
            self.order.remove(&prev);
            self.order.insert(new_tick, key.clone());
            self.entries.get(key).map(|(_, v)| v)
        } else {
            None
        }
    }

    /// Inserts or updates `key`, evicting the least-recently-used entry when at capacity.
    pub(crate) fn insert(&mut self, key: K, value: V) {
        if self.max_entries == 0 {
            return;
        }
        let new_tick = self.alloc_tick();
        if let Some((old_tick, old_val)) = self.entries.get_mut(&key) {
            let prev = *old_tick;
            *old_tick = new_tick;
            *old_val = value;
            self.order.remove(&prev);
            self.order.insert(new_tick, key);
            return;
        }
        while self.entries.len() >= self.max_entries {
            let Some((_, oldest_key)) = self.order.pop_first() else {
                break;
            };
            self.entries.remove(&oldest_key);
        }
        self.order.insert(new_tick, key.clone());
        self.entries.insert(key, (new_tick, value));
    }

    /// Retains only entries matching `pred`, keeping the LRU order index synchronized.
    pub(crate) fn retain(&mut self, mut pred: impl FnMut(&K, &V) -> bool) {
        let order = &mut self.order;
        self.entries.retain(|k, (tick, v)| {
            let keep = pred(k, v);
            if !keep {
                order.remove(tick);
            }
            keep
        });
    }

    /// Iterates over all currently cached values without changing LRU recency.
    pub(crate) fn values(&self) -> impl Iterator<Item = &V> {
        self.entries.values().map(|(_, v)| v)
    }

    /// Drops all entries from the cache and returns the number of removed items.
    pub(crate) fn clear(&mut self) -> usize {
        let n = self.entries.len();
        self.entries.clear();
        self.order.clear();
        n
    }
}

/// Cached `(NetworkSnapshot, SynthesizedTopology, base_nodes)` tuple for a scoped projection
/// (e.g. expanded cohort, regex filter, or `CoI`) so `Group By` / lens / mgmt switches
/// skip config re-hydration, topology re-synthesis, and per-device unknowns summarization.
pub type ScopedTopologyEntry = (
    Arc<NetworkSnapshot>,
    Arc<SynthesizedTopology>,
    Arc<Vec<VisualNode>>,
);

type ScopedRevCache<T> = RwLock<BoundedLru<(String, u64, String), Arc<T>>>;
type RepoFilesMap = BTreeMap<PathBuf, Vec<PathBuf>>;

/// Cache key uniquely identifying a [`VisualGraph`] projection at a specific server revision.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct GraphCacheKey {
    /// Snapshot identifier.
    pub snapshot_id: String,
    /// Monotonic server revision.
    pub revision: u64,
    /// Semantic lens slug.
    pub lens: String,
    /// Swimlane grouping mode slug.
    pub group_by: String,
    /// Optional explicit spatial layout engine slug (`organic_clustered`, `hierarchical`, `radial_hub_spoke`).
    pub layout_mode: Option<String>,
    /// Whether Management/OOB plane links are included.
    pub include_mgmt: bool,
    /// Symmetry folding flag.
    pub fold: bool,
    /// Optional expanded cohort identifier.
    pub expand_cohort: Option<String>,
    /// Optional device regex filter (e.g. `^ar-`).
    pub node_regex: Option<String>,
    /// Optional custom cohort grouping regex (e.g. `^([a-z]{2,4})-`).
    pub cohort_regex: Option<String>,
    /// Whether large-fleet auto-folding is bypassed to show all devices.
    pub expand_all: bool,
    /// Cone-of-Influence root device names.
    pub coi_nodes: Vec<String>,
    /// Cone-of-Influence hop radius.
    pub coi_hops: usize,
    /// Whether access-switch leaf fans are condensed into first-class cohorts.
    pub condense_leaf_fans: bool,
}

/// Cache key uniquely identifying a layout-independent Stage-1 [`LensGraphCore`] projection
/// so toggling `group_by` or `layout_mode` skips topology/BGP/OSPF/lens synthesis.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct LensCoreCacheKey {
    /// Snapshot identifier.
    pub snapshot_id: String,
    /// Monotonic server revision.
    pub revision: u64,
    /// Scoped snapshot key (e.g. `"__full__"`, `"cohort:..."`, `"node_regex:..."`, `"coi:..."`).
    pub scope_key: String,
    /// Semantic lens slug.
    pub lens: String,
    /// Whether Management/OOB plane links are included.
    pub include_mgmt: bool,
    /// Symmetry folding flag.
    pub fold: bool,
    /// Optional expanded cohort identifier.
    pub expand_cohort: Option<String>,
    /// Optional device regex filter.
    pub node_regex: Option<String>,
    /// Optional custom cohort grouping regex.
    pub cohort_regex: Option<String>,
    /// Whether large-fleet auto-folding is bypassed.
    pub expand_all: bool,
    /// Cone-of-Influence root device names.
    pub coi_nodes: Vec<String>,
    /// Cone-of-Influence hop radius.
    pub coi_hops: usize,
    /// Whether access-switch leaf fans are condensed.
    pub condense_leaf_fans: bool,
}

/// Default TTL for ephemeral in-memory `StagedNetwork` sessions (30 minutes).
pub const DEFAULT_STAGE_TTL: Duration = Duration::from_mins(30);

/// Lightweight model-change notification broadcast over SSE (`GET /api/v1/snapshots/{id}/events`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum ModelEvent {
    /// A snapshot or dataset was loaded or reloaded.
    SnapshotReloaded {
        /// Snapshot identifier.
        snapshot_id: String,
        /// Monotonic server revision.
        revision: u64,
    },
    /// Operational facts were updated for one or more devices.
    FactsUpdated {
        /// Snapshot identifier.
        snapshot_id: String,
        /// Affected device hostnames.
        devices: Vec<String>,
        /// Monotonic server revision.
        revision: u64,
    },
    /// An ephemeral what-if stage session was created or removed.
    StageUpdated {
        /// Snapshot identifier.
        snapshot_id: String,
        /// Stage session identifier.
        stage_id: String,
        /// Monotonic server revision.
        revision: u64,
    },
}

/// Ephemeral in-memory `StagedNetwork` what-if session with TTL eviction.
#[derive(Debug, Clone)]
pub struct StageSession {
    /// Unique stage identifier.
    pub id: String,
    /// Parent snapshot identifier.
    pub snapshot_id: String,
    /// Live Copy-on-Write staged overlay.
    pub staged: Arc<StagedNetwork>,
    /// Devices modified in this stage.
    pub scope_nodes: Vec<String>,
    /// Expiration timestamp for automatic TTL eviction.
    pub expires_at: Instant,
}

/// Thread-safe registry of loaded [`LoadedDataset`]s, discoverable catalog roots,
/// and ephemeral TTL-evicted [`StageSession`]s.
#[derive(Debug)]
pub struct SnapshotRegistry {
    snapshots: RwLock<BTreeMap<String, Arc<LoadedDataset>>>,
    stages: RwLock<BTreeMap<String, StageSession>>,
    graph_cache: RwLock<BoundedLru<GraphCacheKey, Arc<VisualGraph>>>,
    lens_core_cache: RwLock<BoundedLru<LensCoreCacheKey, Arc<LensGraphCore>>>,
    scoped_topology_cache: ScopedRevCache<ScopedTopologyEntry>,
    relationships_cache: ScopedRevCache<RelationshipsResponse>,
    device_model_cache: ScopedRevCache<DeviceModelResponse>,
    assertions_cache: RwLock<BoundedLru<(String, u64), Arc<AssertionsResponse>>>,
    fleet_health_cache: RwLock<BoundedLru<(String, u64), Arc<FleetHealthResponse>>>,
    catalog_cache: RwLock<Option<(Instant, Vec<DatasetCatalogEntry>)>>,
    repo_files_cache: RwLock<Option<(Instant, RepoFilesMap)>>,
    examples_dir: Option<PathBuf>,
    scenarios_dir: Option<PathBuf>,
    repos_dirs: Vec<PathBuf>,
    allowed_roots: Vec<PathBuf>,
    inventory: Option<Arc<DeviceInventory>>,
    index_cache_dir: Option<PathBuf>,
    hydrated_cache_max_bytes: usize,
    stage_ttl: Duration,
    revision: AtomicU64,
    stage_seq: AtomicU64,
    lens_core_hits: AtomicU64,
    graph_cache_hits: AtomicU64,
    events: broadcast::Sender<ModelEvent>,
}

impl Default for SnapshotRegistry {
    fn default() -> Self {
        Self::new(None, None)
    }
}

impl SnapshotRegistry {
    /// Creates a new [`SnapshotRegistry`] with optional `examples/` and `scenarios/` roots.
    pub fn new(examples_dir: Option<PathBuf>, scenarios_dir: Option<PathBuf>) -> Self {
        let (events, _) = broadcast::channel(128);
        let mut allowed_roots = Vec::new();
        if let Some(ex) = &examples_dir {
            allowed_roots.push(ex.clone());
        }
        Self {
            snapshots: RwLock::new(BTreeMap::new()),
            stages: RwLock::new(BTreeMap::new()),
            graph_cache: RwLock::new(BoundedLru::new(MAX_GRAPH_CACHE_ENTRIES)),
            lens_core_cache: RwLock::new(BoundedLru::new(MAX_LENS_CORE_CACHE_ENTRIES)),
            scoped_topology_cache: RwLock::new(BoundedLru::new(MAX_SCOPED_TOPOLOGY_CACHE_ENTRIES)),
            relationships_cache: RwLock::new(BoundedLru::new(MAX_RELATIONSHIPS_CACHE_ENTRIES)),
            device_model_cache: RwLock::new(BoundedLru::new(MAX_DEVICE_MODEL_CACHE_ENTRIES)),
            assertions_cache: RwLock::new(BoundedLru::new(MAX_ASSERTIONS_CACHE_ENTRIES)),
            fleet_health_cache: RwLock::new(BoundedLru::new(MAX_FLEET_HEALTH_CACHE_ENTRIES)),
            catalog_cache: RwLock::new(None),
            repo_files_cache: RwLock::new(None),
            examples_dir,
            scenarios_dir,
            repos_dirs: Vec::new(),
            allowed_roots,
            inventory: None,
            index_cache_dir: None,
            hydrated_cache_max_bytes: crate::datasets::configured_hydrated_cache_max_bytes(),
            stage_ttl: DEFAULT_STAGE_TTL,
            revision: AtomicU64::new(1),
            stage_seq: AtomicU64::new(1),
            lens_core_hits: AtomicU64::new(0),
            graph_cache_hits: AtomicU64::new(0),
            events,
        }
    }

    fn push_unique_roots(&mut self, dirs: impl IntoIterator<Item = PathBuf>) {
        for dir in dirs {
            if !self.allowed_roots.contains(&dir) {
                self.allowed_roots.push(dir);
            }
        }
    }

    /// Configures repository roots (`--repos-dir`) for lazy single-snapshot `repo:<dir_name>`
    /// catalog discovery and adds them to the directory sandbox allowlist.
    #[must_use]
    pub fn with_repos_dirs(mut self, repos_dirs: Vec<PathBuf>) -> Self {
        self.push_unique_roots(repos_dirs.iter().cloned());
        self.repos_dirs = repos_dirs;
        self
    }

    /// Adds explicit sandboxed root directories (`--allow-root`) permitted for
    /// `POST /api/v1/datasets/load-directory`.
    #[must_use]
    pub fn with_allowed_roots(mut self, roots: Vec<PathBuf>) -> Self {
        self.push_unique_roots(roots);
        self
    }

    /// Configures an optional explicit user [`DeviceInventory`] (`--inventory`)
    /// applied with highest precedence to all directory and repo loads.
    #[must_use]
    pub fn with_inventory(mut self, inventory: Option<DeviceInventory>) -> Self {
        self.inventory = inventory.map(Arc::new);
        self
    }

    /// Returns the configured user [`DeviceInventory`], if any.
    #[must_use]
    pub fn inventory(&self) -> Option<Arc<DeviceInventory>> {
        self.inventory.clone()
    }

    /// Configures an optional external `.hier_index` cache directory
    /// (`--index-cache-dir`) so sidecars never dirty source repositories.
    #[must_use]
    pub fn with_index_cache_dir(mut self, dir: Option<PathBuf>) -> Self {
        self.index_cache_dir = dir;
        self
    }

    /// Returns the configured external `.hier_index` cache directory, if any.
    #[must_use]
    pub fn index_cache_dir(&self) -> Option<&std::path::Path> {
        self.index_cache_dir.as_deref()
    }

    /// Overrides the byte budget for hydrated device caching (`--hydrated-cache-mb`).
    #[must_use]
    pub const fn with_hydrated_cache_max_bytes(mut self, max_bytes: usize) -> Self {
        if max_bytes > 0 {
            self.hydrated_cache_max_bytes = max_bytes;
        }
        self
    }

    /// Configures a custom TTL for ephemeral `StagedNetwork` sessions.
    #[must_use]
    pub const fn with_stage_ttl(mut self, ttl: Duration) -> Self {
        self.stage_ttl = ttl;
        self
    }

    /// Returns the current monotonic revision counter.
    pub fn revision(&self) -> u64 {
        self.revision.load(Ordering::SeqCst)
    }

    fn bump_revision(&self) -> u64 {
        self.revision.fetch_add(1, Ordering::SeqCst) + 1
    }

    /// Subscribes to the live [`ModelEvent`] broadcast stream.
    pub fn subscribe(&self) -> broadcast::Receiver<ModelEvent> {
        self.events.subscribe()
    }

    /// Registers (or replaces) a [`LoadedDataset`] in the registry, trims heavy derived caches
    /// on inactive datasets so switching datasets does not accumulate multi-hundred-MiB caches,
    /// and emits `SnapshotReloaded`.
    pub fn insert(&self, dataset: LoadedDataset) -> Arc<LoadedDataset> {
        let id = dataset.id.clone();
        let arc = Arc::new(dataset);
        if let Ok(mut guard) = self.snapshots.write() {
            guard.insert(id.clone(), Arc::clone(&arc));
        }
        self.invalidate_caches_for(&id);
        self.trim_inactive_datasets(&id);
        let rev = self.bump_revision();
        let _ = self.events.send(ModelEvent::SnapshotReloaded {
            snapshot_id: id,
            revision: rev,
        });
        arc
    }

    /// Trims heavy derived caches on every loaded dataset other than `active_id` and evicts
    /// `scoped_topology_cache` entries belonging to inactive datasets, preventing memory
    /// accumulation when switching between large repositories in the Dataset Switcher.
    pub fn trim_inactive_datasets(&self, active_id: &str) -> usize {
        let mut dropped = 0usize;
        for ds in self.list_loaded() {
            if ds.id != active_id {
                dropped += ds.trim_caches();
            }
        }
        if let Ok(mut g) = self.scoped_topology_cache.write() {
            let before = g.len();
            g.retain(|(id, _, _), _| id == active_id);
            dropped += before.saturating_sub(g.len());
        }
        dropped
    }

    /// Incrementally reloads snapshot `id` from disk (`O(k)` via `git diff-tree`
    /// or parallel `stat()`), invalidating only changed devices in
    /// `SegmentedWeightCache`, clearing derived server caches for `id`, bumping
    /// `revision`, and broadcasting [`ModelEvent::SnapshotReloaded`].
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::NotFound`] if `id` is not loaded or
    /// [`ServerError::BadRequest`] if the underlying directory cannot be scanned.
    pub fn reload_snapshot(
        &self,
        id: &str,
    ) -> Result<(u64, hier_config_questions::lazy_snapshot::ReloadReport), ServerError> {
        let ds = self.get(id)?;
        let report = ds.reload_lazy()?;
        let changed = report.added + report.removed + report.modified;
        if changed > 0 {
            self.invalidate_caches_for(id);
        }
        let rev = self.bump_revision();
        let _ = self.events.send(ModelEvent::SnapshotReloaded {
            snapshot_id: id.to_string(),
            revision: rev,
        });
        Ok((rev, report))
    }

    fn invalidate_caches_for(&self, snapshot_id: &str) {
        if let Ok(mut g) = self.graph_cache.write() {
            g.retain(|k, _| k.snapshot_id != snapshot_id);
        }
        if let Ok(mut g) = self.lens_core_cache.write() {
            g.retain(|k, _| k.snapshot_id != snapshot_id);
        }
        Self::clear_scoped_rev_cache(&self.scoped_topology_cache, snapshot_id);
        Self::clear_scoped_rev_cache(&self.relationships_cache, snapshot_id);
        Self::clear_scoped_rev_cache(&self.device_model_cache, snapshot_id);
        Self::clear_rev_cache(&self.assertions_cache, snapshot_id);
        Self::clear_rev_cache(&self.fleet_health_cache, snapshot_id);
    }

    fn clear_rev_cache<T>(cache: &RwLock<BoundedLru<(String, u64), Arc<T>>>, snapshot_id: &str) {
        if let Ok(mut guard) = cache.write() {
            guard.retain(|(id, _), _| id != snapshot_id);
        }
    }

    fn clear_scoped_rev_cache<T>(cache: &ScopedRevCache<T>, snapshot_id: &str) {
        if let Ok(mut guard) = cache.write() {
            guard.retain(|(id, _, _), _| id != snapshot_id);
        }
    }

    /// Looks up a cached [`VisualGraph`] projection by [`GraphCacheKey`] (updating LRU recency).
    #[must_use]
    pub fn get_cached_graph(&self, key: &GraphCacheKey) -> Option<Arc<VisualGraph>> {
        let hit = self.graph_cache.write().ok()?.get(key).cloned();
        if hit.is_some() {
            self.graph_cache_hits.fetch_add(1, Ordering::Relaxed);
        }
        hit
    }

    /// Stores a [`VisualGraph`] projection in the bounded LRU in-memory cache.
    pub fn put_cached_graph(&self, key: GraphCacheKey, graph: Arc<VisualGraph>) {
        if let Ok(mut guard) = self.graph_cache.write() {
            guard.insert(key, graph);
        }
    }

    /// Looks up a cached Stage-1 [`LensGraphCore`] by [`LensCoreCacheKey`] (updating LRU recency).
    #[must_use]
    pub fn get_cached_lens_core(&self, key: &LensCoreCacheKey) -> Option<Arc<LensGraphCore>> {
        let hit = self.lens_core_cache.write().ok()?.get(key).cloned();
        if hit.is_some() {
            self.lens_core_hits.fetch_add(1, Ordering::Relaxed);
        }
        hit
    }

    /// Stores a Stage-1 [`LensGraphCore`] in the bounded LRU cache (`MAX_LENS_CORE_CACHE_ENTRIES = 16`).
    pub fn put_cached_lens_core(&self, key: LensCoreCacheKey, core: Arc<LensGraphCore>) {
        if let Ok(mut guard) = self.lens_core_cache.write() {
            guard.insert(key, core);
        }
    }

    /// Returns cumulative Stage-1 [`LensGraphCore`] cache hits across `group_by`/`layout_mode` toggles.
    #[must_use]
    pub fn lens_core_cache_hits(&self) -> u64 {
        self.lens_core_hits.load(Ordering::Relaxed)
    }

    /// Returns cumulative Stage-2 [`VisualGraph`] cache hits.
    #[must_use]
    pub fn graph_cache_hits(&self) -> u64 {
        self.graph_cache_hits.load(Ordering::Relaxed)
    }

    /// Looks up a cached scoped `(NetworkSnapshot, SynthesizedTopology, base_nodes)` tuple for
    /// `(snapshot_id, revision, scope_key)` (updating LRU recency).
    #[must_use]
    pub fn get_cached_scoped_topology(
        &self,
        snapshot_id: &str,
        revision: u64,
        scope_key: &str,
    ) -> Option<Arc<ScopedTopologyEntry>> {
        self.scoped_topology_cache
            .write()
            .ok()?
            .get(&(snapshot_id.to_string(), revision, scope_key.to_string()))
            .cloned()
    }

    /// Stores a scoped `(NetworkSnapshot, SynthesizedTopology, base_nodes)` tuple in the
    /// bounded LRU in-memory cache (`MAX_SCOPED_TOPOLOGY_CACHE_ENTRIES = 2`).
    pub fn put_cached_scoped_topology(
        &self,
        snapshot_id: String,
        revision: u64,
        scope_key: String,
        entry: Arc<ScopedTopologyEntry>,
    ) {
        if let Ok(mut guard) = self.scoped_topology_cache.write() {
            guard.insert((snapshot_id, revision, scope_key), entry);
        }
    }

    fn get_rev_cache<T>(
        cache: &RwLock<BoundedLru<(String, u64), Arc<T>>>,
        snapshot_id: &str,
        revision: u64,
    ) -> Option<Arc<T>> {
        cache
            .write()
            .ok()?
            .get(&(snapshot_id.to_string(), revision))
            .cloned()
    }

    fn put_rev_cache<T>(
        cache: &RwLock<BoundedLru<(String, u64), Arc<T>>>,
        snapshot_id: String,
        revision: u64,
        val: Arc<T>,
    ) {
        if let Ok(mut guard) = cache.write() {
            guard.retain(|(id, _), _| id != &snapshot_id);
            guard.insert((snapshot_id, revision), val);
        }
    }

    /// Looks up a cached [`RelationshipsResponse`] for `(snapshot_id, revision)` (unscoped).
    #[must_use]
    pub fn get_cached_relationships(
        &self,
        snapshot_id: &str,
        revision: u64,
    ) -> Option<Arc<RelationshipsResponse>> {
        self.get_cached_relationships_scoped(snapshot_id, revision, "")
    }

    /// Stores an unscoped [`RelationshipsResponse`] in the in-memory cache.
    pub fn put_cached_relationships(
        &self,
        snapshot_id: String,
        revision: u64,
        resp: Arc<RelationshipsResponse>,
    ) {
        self.put_cached_relationships_scoped(snapshot_id, revision, String::new(), resp);
    }

    /// Looks up a cached [`RelationshipsResponse`] for `(snapshot_id, revision, scope_key)`
    /// (updating LRU recency).
    #[must_use]
    pub fn get_cached_relationships_scoped(
        &self,
        snapshot_id: &str,
        revision: u64,
        scope_key: &str,
    ) -> Option<Arc<RelationshipsResponse>> {
        self.relationships_cache
            .write()
            .ok()?
            .get(&(snapshot_id.to_string(), revision, scope_key.to_string()))
            .cloned()
    }

    /// Stores a [`RelationshipsResponse`] for `(snapshot_id, revision, scope_key)` in the
    /// bounded LRU in-memory cache (`MAX_RELATIONSHIPS_CACHE_ENTRIES = 16`).
    pub fn put_cached_relationships_scoped(
        &self,
        snapshot_id: String,
        revision: u64,
        scope_key: String,
        resp: Arc<RelationshipsResponse>,
    ) {
        if let Ok(mut guard) = self.relationships_cache.write() {
            guard.insert((snapshot_id, revision, scope_key), resp);
        }
    }

    /// Looks up a cached [`DeviceModelResponse`] for `(snapshot_id, revision, device_name)`
    /// (updating LRU recency).
    #[must_use]
    pub fn get_cached_device_model(
        &self,
        snapshot_id: &str,
        revision: u64,
        device_name: &str,
    ) -> Option<Arc<DeviceModelResponse>> {
        self.device_model_cache
            .write()
            .ok()?
            .get(&(snapshot_id.to_string(), revision, device_name.to_string()))
            .cloned()
    }

    /// Stores a [`DeviceModelResponse`] in the bounded LRU in-memory cache
    /// (`MAX_DEVICE_MODEL_CACHE_ENTRIES = 16`).
    pub fn put_cached_device_model(
        &self,
        snapshot_id: String,
        revision: u64,
        device_name: String,
        resp: Arc<DeviceModelResponse>,
    ) {
        if let Ok(mut guard) = self.device_model_cache.write() {
            guard.insert((snapshot_id, revision, device_name), resp);
        }
    }

    /// Looks up a cached [`AssertionsResponse`] for `(snapshot_id, revision)`.
    #[must_use]
    pub fn get_cached_assertions(
        &self,
        snapshot_id: &str,
        revision: u64,
    ) -> Option<Arc<AssertionsResponse>> {
        Self::get_rev_cache(&self.assertions_cache, snapshot_id, revision)
    }

    /// Stores an [`AssertionsResponse`] in the in-memory cache.
    pub fn put_cached_assertions(
        &self,
        snapshot_id: String,
        revision: u64,
        resp: Arc<AssertionsResponse>,
    ) {
        Self::put_rev_cache(&self.assertions_cache, snapshot_id, revision, resp);
    }

    /// Looks up a cached [`FleetHealthResponse`] for `(snapshot_id, revision)`.
    #[must_use]
    pub fn get_cached_fleet_health(
        &self,
        snapshot_id: &str,
        revision: u64,
    ) -> Option<Arc<FleetHealthResponse>> {
        Self::get_rev_cache(&self.fleet_health_cache, snapshot_id, revision)
    }

    /// Stores a [`FleetHealthResponse`] in the in-memory cache.
    pub fn put_cached_fleet_health(
        &self,
        snapshot_id: String,
        revision: u64,
        resp: Arc<FleetHealthResponse>,
    ) {
        Self::put_rev_cache(&self.fleet_health_cache, snapshot_id, revision, resp);
    }

    /// Configures the per-dataset byte budget for hydrated device caches.
    #[must_use]
    pub const fn with_hydrated_cache_budget_bytes(mut self, max_bytes: usize) -> Self {
        self.hydrated_cache_max_bytes = max_bytes;
        self
    }

    /// Returns exact entry counts across all registry and per-dataset caches.
    #[must_use]
    pub fn cache_counts(&self) -> CacheCounts {
        let datasets = self.list_loaded();
        let mut hydrated_devices = 0usize;
        let mut device_graph_summaries = 0usize;
        let mut cached_snapshots = 0usize;
        let mut live_dataplanes = 0usize;
        let mut routing_skeletons = 0usize;
        let mut hydrated_cache_bytes = 0usize;
        let mut network_hydrated_cache_bytes = 0usize;
        let mut snapshot_cache_bytes = 0usize;
        let mut cache_hits = 0u64;
        let mut cache_evictions = 0u64;
        for ds in &datasets {
            let stats = ds.lazy_stats();
            hydrated_devices += ds.hydrated_device_cache_len();
            device_graph_summaries += ds.cached_summary_count();
            hydrated_cache_bytes += stats.hydrated_cache_bytes;
            network_hydrated_cache_bytes += ds.network_hydrated_cache_bytes();
            snapshot_cache_bytes += ds.cached_snapshot_bytes();
            cache_hits += stats.cache_hits;
            cache_evictions += stats.cache_evictions;
            if ds.has_cached_snapshot() {
                cached_snapshots += 1;
            }
            if ds.has_live_dataplane() {
                live_dataplanes += 1;
            }
            if ds.has_routing_skeleton() {
                routing_skeletons += 1;
            }
        }
        let (scoped_topology_cache, scoped_topology_devices, scoped_topology_cache_bytes) =
            self.scoped_topology_cache.read().map_or((0, 0, 0), |g| {
                let mut devs = 0usize;
                let mut bytes = 0usize;
                for entry in g.values() {
                    let (snap, _, _) = entry.as_ref();
                    devs += snap.devices().len();
                    bytes += snap
                        .devices()
                        .values()
                        .map(approx_device_heap_bytes)
                        .sum::<usize>();
                }
                (g.len(), devs, bytes)
            });
        CacheCounts {
            snapshots: datasets.len(),
            hydrated_devices,
            device_graph_summaries,
            graph_cache: self.graph_cache.read().map_or(0, |g| g.len()),
            lens_core_cache: self.lens_core_cache.read().map_or(0, |g| g.len()),
            scoped_topology_cache,
            device_model_cache: self.device_model_cache.read().map_or(0, |g| g.len()),
            relationships_cache: self.relationships_cache.read().map_or(0, |g| g.len()),
            assertions_cache: self.assertions_cache.read().map_or(0, |g| g.len()),
            fleet_health_cache: self.fleet_health_cache.read().map_or(0, |g| g.len()),
            cached_snapshots,
            live_dataplanes,
            routing_skeletons,
            scoped_topology_devices,
            hydrated_cache_bytes,
            network_hydrated_cache_bytes,
            scoped_topology_cache_bytes,
            snapshot_cache_bytes,
            cache_hits,
            cache_evictions,
            lens_core_hits: self.lens_core_hits.load(Ordering::Relaxed),
            graph_cache_hits: self.graph_cache_hits.load(Ordering::Relaxed),
        }
    }

    /// Returns live process RSS and cache telemetry for `GET /api/v1/diagnostics/memory`.
    #[must_use]
    pub fn memory_diagnostics(&self) -> MemoryDiagnosticsResponse {
        let rss_bytes = read_process_rss_bytes();
        let datasets = self.list_loaded();
        let effective_max_bytes = datasets
            .iter()
            .map(|ds| ds.lazy_stats().hydrated_cache_max_bytes)
            .find(|&b| b > 0)
            .unwrap_or(self.hydrated_cache_max_bytes);
        MemoryDiagnosticsResponse {
            pid: std::process::id(),
            rss_bytes,
            rss_mib: bytes_to_mib(rss_bytes),
            caches: self.cache_counts(),
            limits: CacheLimits {
                hydrated_devices_per_dataset: MAX_HYDRATED_DEVICES_CACHE_ENTRIES,
                device_graph_summaries_per_dataset: MAX_DEVICE_GRAPH_SUMMARIES_PER_DATASET,
                hydrated_cache_max_bytes: effective_max_bytes,
                secondary_network_cache_max_bytes: effective_max_bytes
                    .min(SECONDARY_NETWORK_CACHE_MAX_BYTES),
                graph_cache: MAX_GRAPH_CACHE_ENTRIES,
                lens_core_cache: MAX_LENS_CORE_CACHE_ENTRIES,
                scoped_topology_cache: MAX_SCOPED_TOPOLOGY_CACHE_ENTRIES,
                device_model_cache: MAX_DEVICE_MODEL_CACHE_ENTRIES,
                relationships_cache: MAX_RELATIONSHIPS_CACHE_ENTRIES,
                assertions_cache: MAX_ASSERTIONS_CACHE_ENTRIES,
                fleet_health_cache: MAX_FLEET_HEALTH_CACHE_ENTRIES,
            },
        }
    }

    /// Drops all derived server and per-dataset caches on demand while preserving
    /// registered snapshots and lightweight lazy device catalogs.
    pub fn trim_caches(&self) -> TrimCachesResponse {
        let before = self.cache_counts();
        let mut dropped = 0usize;

        if let Ok(mut g) = self.graph_cache.write() {
            dropped += g.clear();
        }
        if let Ok(mut g) = self.lens_core_cache.write() {
            dropped += g.clear();
        }
        if let Ok(mut g) = self.scoped_topology_cache.write() {
            dropped += g.clear();
        }
        if let Ok(mut g) = self.relationships_cache.write() {
            dropped += g.clear();
        }
        if let Ok(mut g) = self.device_model_cache.write() {
            dropped += g.clear();
        }
        if let Ok(mut g) = self.assertions_cache.write() {
            dropped += g.clear();
        }
        if let Ok(mut g) = self.fleet_health_cache.write() {
            dropped += g.clear();
        }
        for ds in self.list_loaded() {
            dropped += ds.trim_caches();
        }

        let after = self.cache_counts();
        TrimCachesResponse {
            dropped_entries: dropped,
            before,
            after,
            rss_bytes_after: read_process_rss_bytes(),
        }
    }

    /// Looks up a loaded snapshot by ID.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::NotFound`] if `id` is not loaded.
    pub fn get(&self, id: &str) -> Result<Arc<LoadedDataset>, ServerError> {
        let guard = self
            .snapshots
            .read()
            .map_err(|_| ServerError::Internal("snapshot registry lock poisoned".to_string()))?;
        guard
            .get(id)
            .cloned()
            .ok_or_else(|| ServerError::NotFound(format!("snapshot '{id}' is not loaded")))
    }

    /// Returns all currently loaded snapshots in deterministic sorted order.
    pub fn list_loaded(&self) -> Vec<Arc<LoadedDataset>> {
        self.snapshots
            .read()
            .map_or_default(|g| g.values().cloned().collect())
    }

    /// Lists all discoverable `examples/` and `scenarios/` datasets on disk,
    /// annotated with whether each is already loaded (cached with a short TTL to avoid
    /// re-walking multi-thousand-file repository trees on every UI request).
    pub fn list_catalog(&self) -> Vec<DatasetCatalogEntry> {
        let loaded_ids: std::collections::BTreeSet<String> = self
            .snapshots
            .read()
            .map_or_default(|g| g.keys().cloned().collect());

        let mut out = if let Ok(guard) = self.catalog_cache.read()
            && let Some((fetched_at, entries)) = guard.as_ref()
            && fetched_at.elapsed() < CATALOG_CACHE_TTL
        {
            entries.clone()
        } else {
            let mut discovered = Vec::new();
            if let Some(ex_dir) = &self.examples_dir
                && let Ok(entries) = discover_examples(ex_dir)
            {
                discovered.extend(entries);
            }
            if let Some(sc_dir) = &self.scenarios_dir
                && let Ok(entries) = discover_scenarios(sc_dir)
            {
                discovered.extend(entries);
            }
            if !self.repos_dirs.is_empty() {
                let (repo_entries, files_by_root) = discover_repo_dirs_with_files(&self.repos_dirs);
                discovered.extend(repo_entries);
                if let Ok(mut rf_guard) = self.repo_files_cache.write() {
                    *rf_guard = Some((Instant::now(), files_by_root));
                }
            }
            if let Ok(mut guard) = self.catalog_cache.write() {
                *guard = Some((Instant::now(), discovered.clone()));
            }
            discovered
        };
        for entry in &mut out {
            entry.loaded = loaded_ids.contains(&entry.id);
        }
        out
    }

    /// Loads a catalog dataset on demand (`example:<dir>`, `scenario:<stem>`, or `repo:<dir_name>`).
    ///
    /// # Errors
    ///
    /// Returns [`ServerError`] if the prefix is unknown, root is unconfigured,
    /// path escapes sandbox, or dataset parsing fails.
    pub fn load_catalog_dataset(
        &self,
        dataset_id: &str,
    ) -> Result<Arc<LoadedDataset>, ServerError> {
        let ds = if let Some(dir_name) = dataset_id.strip_prefix("example:") {
            let root = self.examples_dir.as_ref().ok_or_else(|| {
                ServerError::BadRequest(
                    "examples directory not configured (--examples-dir)".to_string(),
                )
            })?;
            load_example_dir(root, dir_name)?
        } else if let Some(stem) = dataset_id.strip_prefix("scenario:") {
            let root = self.scenarios_dir.as_ref().ok_or_else(|| {
                ServerError::BadRequest(
                    "scenarios directory not configured (--scenarios-dir)".to_string(),
                )
            })?;
            load_scenario_by_stem(root, stem)?
        } else if let Some(rel_path) = dataset_id.strip_prefix("repo:") {
            let cached_files = self.repo_files_cache.read().ok().and_then(|guard| {
                guard
                    .as_ref()
                    .filter(|(fetched_at, _)| fetched_at.elapsed() < CATALOG_CACHE_TTL)
                    .map(|(_, files)| files.clone())
            });
            load_repo_subdir_with_cache_and_budget(
                &self.repos_dirs,
                rel_path,
                cached_files.as_ref(),
                self.inventory.as_deref(),
                self.hydrated_cache_max_bytes,
            )?
        } else {
            return Err(ServerError::BadRequest(format!(
                "dataset ID '{dataset_id}' must start with 'example:', 'scenario:', or 'repo:'"
            )));
        };
        Ok(self.insert(ds))
    }

    /// Loads an arbitrary local config directory validated against the configured
    /// sandbox allowlist (`--allow-root`, `--repos-dir`, `--config-dir`, `--examples-dir`).
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::PathSandboxViolation`] if the path escapes allowed roots,
    /// or [`ServerError`] on missing directory / parse failure.
    pub fn load_directory(
        &self,
        requested_path: &str,
        id_override: Option<String>,
        name_override: Option<String>,
    ) -> Result<Arc<LoadedDataset>, ServerError> {
        let dir = resolve_allowed_directory(&self.allowed_roots, requested_path)?;
        let default_name = dir
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("config-dir")
            .to_string();
        let id = id_override.unwrap_or_else(|| format!("dir:{default_name}"));
        let ds = load_config_dir_with_budget(
            id,
            &dir,
            name_override,
            self.inventory.as_deref(),
            self.hydrated_cache_max_bytes,
        )?;
        Ok(self.insert(ds))
    }

    /// Evicts expired ephemeral stage sessions.
    pub fn evict_expired_stages(&self) {
        let now = Instant::now();
        if let Ok(mut guard) = self.stages.write() {
            guard.retain(|_, session| session.expires_at > now);
        }
    }

    fn stage_lock_err() -> ServerError {
        ServerError::Internal("stage registry lock poisoned".to_string())
    }

    fn stage_not_found(snapshot_id: &str, stage_id: &str) -> ServerError {
        ServerError::NotFound(format!(
            "stage '{stage_id}' not found for snapshot '{snapshot_id}'"
        ))
    }

    fn emit_stage_updated(&self, snapshot_id: String, stage_id: String) {
        let revision = self.bump_revision();
        let _ = self.events.send(ModelEvent::StageUpdated {
            snapshot_id,
            stage_id,
            revision,
        });
    }

    /// Stores a new ephemeral [`StagedNetwork`] session and emits `StageUpdated`.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::Internal`] if the stage registry lock is poisoned.
    pub fn insert_stage(
        &self,
        snapshot_id: String,
        staged: StagedNetwork,
        scope_nodes: Vec<String>,
    ) -> Result<StageSession, ServerError> {
        self.evict_expired_stages();
        let seq = self.stage_seq.fetch_add(1, Ordering::SeqCst);
        let stage_id = format!("stage-{seq}");
        let session = StageSession {
            id: stage_id.clone(),
            snapshot_id: snapshot_id.clone(),
            staged: Arc::new(staged),
            scope_nodes,
            expires_at: Instant::now() + self.stage_ttl,
        };
        self.stages
            .write()
            .map_err(|_| Self::stage_lock_err())?
            .insert(stage_id.clone(), session.clone());
        self.emit_stage_updated(snapshot_id, stage_id);
        Ok(session)
    }

    /// Retrieves a live, non-expired stage session.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::NotFound`] if missing or expired.
    pub fn get_stage(
        &self,
        snapshot_id: &str,
        stage_id: &str,
    ) -> Result<StageSession, ServerError> {
        self.evict_expired_stages();
        self.stages
            .read()
            .map_err(|_| Self::stage_lock_err())?
            .get(stage_id)
            .filter(|s| s.snapshot_id == snapshot_id)
            .cloned()
            .ok_or_else(|| Self::stage_not_found(snapshot_id, stage_id))
    }

    /// Deletes an ephemeral stage session.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::NotFound`] if missing.
    pub fn remove_stage(&self, snapshot_id: &str, stage_id: &str) -> Result<(), ServerError> {
        let mut guard = self.stages.write().map_err(|_| Self::stage_lock_err())?;
        let removed = guard
            .get(stage_id)
            .is_some_and(|s| s.snapshot_id == snapshot_id)
            .then(|| guard.remove(stage_id))
            .flatten();
        drop(guard);

        if removed.is_none() {
            return Err(Self::stage_not_found(snapshot_id, stage_id));
        }
        self.emit_stage_updated(snapshot_id.to_string(), stage_id.to_string());
        Ok(())
    }
}

/// Shared application state passed into `build_router` and Leptos UI server functions.
#[derive(Debug)]
pub struct AppState {
    /// Snapshot and ephemeral stage registry.
    pub registry: Arc<SnapshotRegistry>,
    /// Authentication and `--read-only` configuration.
    pub auth: AuthConfig,
    /// Whether `POST /mcp` Streamable HTTP is mounted (`--enable-mcp`).
    pub enable_mcp: bool,
    /// Maximum HTTP request body size in bytes (default 4 MiB).
    pub max_body_bytes: usize,
    /// Structured diagnostics & warning capture sink (`--diag-mode` / `--diag-log`).
    pub diagnostics: Arc<DiagnosticsSink>,
    /// Background streaming full-fleet scan job manager (`fleet-health`, `assertions`).
    pub scans: Arc<crate::streaming::StreamingScanManager>,
    /// Per-source and global attached JSON assertion suite catalog (`--config`).
    pub assertion_suites: Arc<crate::config::AssertionSuiteCatalog>,
    /// Credential redaction, scanning, and optional key-gated AEAD encryption service.
    pub credentials: Arc<hier_config_credentials::CredentialService>,
}

impl AppState {
    /// Creates a new [`AppState`] with sensible defaults (`4 MiB` body limit, diagnostics disabled).
    pub fn new(registry: Arc<SnapshotRegistry>, auth: AuthConfig, enable_mcp: bool) -> Self {
        Self {
            registry,
            auth,
            enable_mcp,
            max_body_bytes: 4 * 1024 * 1024,
            diagnostics: Arc::new(DiagnosticsSink::disabled()),
            scans: Arc::new(crate::streaming::StreamingScanManager::new()),
            assertion_suites: Arc::new(crate::config::AssertionSuiteCatalog::new()),
            credentials: Arc::new(hier_config_credentials::CredentialService::new_plain()),
        }
    }

    /// Attaches a configured [`hier_config_credentials::CredentialService`]
    /// (e.g. backed by a versioned keyring) to this [`AppState`].
    #[must_use]
    pub fn with_credentials(
        mut self,
        credentials: Arc<hier_config_credentials::CredentialService>,
    ) -> Self {
        self.credentials = credentials;
        self
    }

    /// Attaches a configured [`crate::config::AssertionSuiteCatalog`] to this [`AppState`].
    #[must_use]
    pub fn with_assertion_suites(
        mut self,
        assertion_suites: Arc<crate::config::AssertionSuiteCatalog>,
    ) -> Self {
        self.assertion_suites = assertion_suites;
        self
    }

    /// Attaches a configured [`DiagnosticsSink`] to this [`AppState`].
    #[must_use]
    pub fn with_diagnostics(mut self, diagnostics: Arc<DiagnosticsSink>) -> Self {
        self.diagnostics = diagnostics;
        self
    }

    pub(crate) fn service(&self) -> crate::service::ApplicationService {
        crate::service::ApplicationService::with_diagnostics(
            Arc::clone(&self.registry),
            Arc::clone(&self.diagnostics),
        )
    }
}
