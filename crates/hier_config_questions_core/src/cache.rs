//! Byte-bounded, scan-resistant `S3-FIFO` / 2Q device cache (`SegmentedWeightCache`),
//! singleflight per-device hydration, and bounded [`ScopedContextCache`] (`I-07`).
//!
//! Replaces fixed `64`-entry count-based LRUs and unbounded `BTreeMap`s with:
//! - [`approx_device_heap_bytes`] estimating Ring 1 + Ring 2 + Ring 3 + provenance heap weight.
//! - [`SegmentedWeightCache`] partitioning its byte budget into `20%` Probationary FIFO +
//!   `80%` Protected LRU + a `4,096`-entry Ghost Ring, storing shared `Arc<NeutralDeviceConfig>`.
//! - [`SingleflightLoader`] ensuring concurrent queries hydrate each uncached device at most once.
//! - [`ScopedContextCache`] retaining up to [`MAX_SCOPED_CONTEXTS`] (`6`) cone-scoped
//!   [`ScopedExecutionContext`] instances (`Arc<NetworkSnapshot>` + lazy `SynthesizedTopology`
//!   and `Dataplane`).

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::mem::size_of;
use std::sync::{Arc, Mutex, OnceLock};

use hier_config_dataplane::Dataplane;
use hier_config_ir::NeutralDeviceConfig;
use hier_config_simd::Blake3Hasher;
use hier_config_topology::{NetworkSnapshot, SynthesizedTopology};
use serde::{Deserialize, Serialize};

/// Default byte budget for hydrated [`NeutralDeviceConfig`] caching (`256 MiB`).
pub const DEFAULT_HYDRATED_CACHE_MAX_BYTES: usize = 256 * 1024 * 1024;

/// Legacy count-based constant retained for backward compatibility with server
/// diagnostics and existing callers.
pub const MAX_HYDRATED_DEVICES_CACHE_ENTRIES: usize = 64;

/// Maximum number of cone-scoped [`ScopedExecutionContext`] entries retained in
/// [`ScopedContextCache`].
pub const MAX_SCOPED_CONTEXTS: usize = 6;

/// Maximum number of recently evicted probationary keys retained in the ghost ring.
pub const GHOST_RING_CAPACITY: usize = 4_096;

fn approx_routing_policy_bytes(neutral: &hier_config_ir::NeutralConfig) -> usize {
    let r = &neutral.routing;
    let mut bytes = r
        .static_routes
        .len()
        .saturating_mul(128)
        .saturating_add(r.ospf_processes.len().saturating_mul(256))
        .saturating_add(r.ospfv3_processes.len().saturating_mul(256))
        .saturating_add(r.isis_processes.len().saturating_mul(256))
        .saturating_add(r.eigrp_processes.len().saturating_mul(256))
        .saturating_add(r.rip_processes.len().saturating_mul(192))
        .saturating_add(r.bfd_profiles.len().saturating_mul(128))
        .saturating_add(r.track_objects.len().saturating_mul(96));
    for bgp in &r.bgp_processes {
        bytes = bytes
            .saturating_add(256)
            .saturating_add(bgp.neighbors.len().saturating_mul(192))
            .saturating_add(bgp.networks.len().saturating_mul(48));
    }
    if r.multicast.is_some() {
        bytes = bytes.saturating_add(512);
    }

    let p = &neutral.policy;
    bytes = bytes
        .saturating_add(p.prefix_lists.len().saturating_mul(192))
        .saturating_add(p.community_lists.len().saturating_mul(128))
        .saturating_add(p.as_path_lists.len().saturating_mul(128))
        .saturating_add(p.route_conditions.len().saturating_mul(128));
    for rp in p.route_policies.values() {
        bytes = bytes
            .saturating_add(128)
            .saturating_add(rp.statements.len().saturating_mul(192));
    }
    bytes
}

fn approx_security_and_switching_bytes(neutral: &hier_config_ir::NeutralConfig) -> usize {
    let mut bytes = 0_usize;
    if let Some(sw) = &neutral.switching {
        bytes = bytes
            .saturating_add(sw.vlans.len().saturating_mul(96))
            .saturating_add(sw.transparent_bridges.len().saturating_mul(128))
            .saturating_add(usize::from(sw.stp.is_some()) * 256)
            .saturating_add(usize::from(sw.mlag.is_some()) * 192);
    }
    if let Some(sec) = &neutral.security {
        for acl in sec.ipv4_acls.values() {
            bytes = bytes
                .saturating_add(96)
                .saturating_add(acl.lines.len().saturating_mul(160));
        }
        for acl in sec.ipv6_acls.values() {
            bytes = bytes
                .saturating_add(96)
                .saturating_add(acl.lines.len().saturating_mul(192));
        }
        for acl in sec.l2_acls.values() {
            bytes = bytes
                .saturating_add(96)
                .saturating_add(acl.lines.len().saturating_mul(160));
        }
        bytes = bytes
            .saturating_add(sec.network_object_groups.len().saturating_mul(160))
            .saturating_add(sec.service_object_groups.len().saturating_mul(160))
            .saturating_add(sec.nat_pools.len().saturating_mul(128))
            .saturating_add(sec.nat_rules.len().saturating_mul(192))
            .saturating_add(sec.security_zones.len().saturating_mul(128))
            .saturating_add(sec.zone_policies.len().saturating_mul(192));
    }
    bytes
}

fn approx_overlays_and_services_bytes(neutral: &hier_config_ir::NeutralConfig) -> usize {
    let mut bytes = 0_usize;
    if let Some(ov) = &neutral.overlays {
        bytes = bytes
            .saturating_add(ov.vxlan_vnis.len().saturating_mul(160))
            .saturating_add(ov.local_evpn_type2_routes.len().saturating_mul(128))
            .saturating_add(ov.pbr_policies.len().saturating_mul(256))
            .saturating_add(usize::from(ov.mpls.is_some()) * 512)
            .saturating_add(usize::from(ov.srv6.is_some()) * 512)
            .saturating_add(usize::from(ov.sdwan_overlay.is_some()) * 512);
    }
    if let Some(svc) = &neutral.services {
        bytes = bytes
            .saturating_add(svc.lb_pools.len().saturating_mul(192))
            .saturating_add(svc.virtual_servers.len().saturating_mul(192))
            .saturating_add(svc.qos_class_maps.len().saturating_mul(128))
            .saturating_add(svc.qos_policy_maps.len().saturating_mul(192))
            .saturating_add(svc.nac_user_roles.len().saturating_mul(128));
    }
    bytes = bytes
        .saturating_add(usize::from(neutral.management.is_some()) * 512)
        .saturating_add(neutral.custom.as_deref().map_or(0, |c| c.len() * 128))
        .saturating_add(neutral.secrets.as_deref().map_or(0, |s| s.len() * 96))
        .saturating_add(
            neutral
                .dormant_structures
                .as_deref()
                .map_or(0, |d| d.len() * 48),
        );
    bytes
}

fn approx_residual_and_provenance_bytes(device: &NeutralDeviceConfig) -> usize {
    let mut bytes = usize::from(device.vendor_ext.is_some()) * 512;
    bytes = bytes
        .saturating_add(device.residual.tree.arena.len().saturating_mul(128))
        .saturating_add(device.residual.dormant_roots.len().saturating_mul(4));
    if let Some(prov) = &device.provenance {
        bytes = bytes
            .saturating_add(prov.raw_config.as_ref().map_or(0, String::len))
            .saturating_add(prov.source_file.as_ref().map_or(0, String::len))
            .saturating_add(prov.definition_lines.len().saturating_mul(96))
            .saturating_add(prov.reference_lines.len().saturating_mul(96));
    }
    bytes
}

/// Estimates the heap footprint in bytes of a [`NeutralDeviceConfig`] across
/// Ring 1 (`neutral`), Ring 2 (`vendor_ext`), Ring 3 (`residual.tree`), and
/// optional [`hier_config_ir::SourceProvenance`].
///
/// The estimate is fast (`O(structures)`, zero serialization), deterministic,
/// and monotonically reflects growth in interfaces, routes, ACL lines, residual
/// tree nodes, and retained raw config text.
#[must_use]
pub fn approx_device_heap_bytes(device: &NeutralDeviceConfig) -> usize {
    let neutral = &device.neutral;
    let mut bytes = size_of::<NeutralDeviceConfig>()
        .saturating_add(neutral.system.hostname.as_ref().map_or(0, String::capacity))
        .saturating_add(neutral.vrfs.len().saturating_mul(192));

    for (name, iface) in &neutral.interfaces {
        bytes = bytes.saturating_add(160 + name.capacity());
        if let Some(desc) = &iface.description {
            bytes = bytes.saturating_add(desc.len());
        }
        if let Some(l3) = &iface.l3 {
            bytes = bytes.saturating_add(
                128 + l3.ipv4_addresses.len().saturating_mul(16)
                    + l3.ipv6_addresses.len().saturating_mul(32),
            );
        }
    }

    bytes
        .saturating_add(approx_routing_policy_bytes(neutral))
        .saturating_add(approx_security_and_switching_bytes(neutral))
        .saturating_add(approx_overlays_and_services_bytes(neutral))
        .saturating_add(approx_residual_and_provenance_bytes(device))
}

/// Content-addressed key for an entry in [`SegmentedWeightCache`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeviceCacheKey {
    /// Canonical device name.
    pub device_name: String,
    /// `BLAKE3` digest of the device's raw config content (or `[0; 32]` when unhashed).
    pub content_hash: [u8; 32],
}

impl DeviceCacheKey {
    /// Creates a new [`DeviceCacheKey`].
    #[must_use]
    pub fn new(device_name: impl Into<String>, content_hash: [u8; 32]) -> Self {
        Self {
            device_name: device_name.into(),
            content_hash,
        }
    }
}

/// Snapshot of runtime counters and memory usage for [`SegmentedWeightCache`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheStats {
    /// Total estimated heap bytes currently resident across Probationary + Protected.
    pub total_bytes: usize,
    /// Configured maximum byte budget.
    pub max_bytes: usize,
    /// Current bytes held in the Probationary FIFO segment (`<= 20%` budget).
    pub probationary_bytes: usize,
    /// Current bytes held in the Protected LRU segment (`<= 80%` budget).
    pub protected_bytes: usize,
    /// Number of devices currently in the Probationary segment.
    pub probationary_entries: usize,
    /// Number of devices currently in the Protected segment.
    pub protected_entries: usize,
    /// Number of recently evicted keys tracked in the Ghost Ring.
    pub ghost_entries: usize,
    /// Cumulative cache hits.
    pub hits: u64,
    /// Cumulative cache misses.
    pub misses: u64,
    /// Cumulative promotions into the Protected segment (second hit or ghost hit).
    pub promotions: u64,
    /// Cumulative evictions from Probationary or Protected.
    pub evictions: u64,
    /// Cumulative streaming (`ephemeral = true`) bypasses that left cache untouched.
    pub ephemeral_bypasses: u64,
}

struct CachedDevice {
    device: Arc<NeutralDeviceConfig>,
    weight: usize,
    seq: u64,
}

struct SegmentedCacheInner {
    max_bytes: usize,
    probationary_max_bytes: usize,
    protected_max_bytes: usize,
    probationary_bytes: usize,
    protected_bytes: usize,
    next_seq: u64,
    // Probationary FIFO segment (20%)
    prob_order: VecDeque<(u64, DeviceCacheKey)>,
    prob_map: HashMap<DeviceCacheKey, CachedDevice>,
    // Protected LRU segment (80%)
    prot_order: BTreeMap<u64, DeviceCacheKey>,
    prot_map: HashMap<DeviceCacheKey, CachedDevice>,
    // Ghost Ring (4,096 evicted probationary keys)
    ghost_queue: VecDeque<DeviceCacheKey>,
    ghost_set: HashSet<DeviceCacheKey>,
    // Telemetry
    hits: u64,
    misses: u64,
    promotions: u64,
    evictions: u64,
    ephemeral_bypasses: u64,
}

impl SegmentedCacheInner {
    fn new(max_bytes: usize) -> Self {
        let probationary_max_bytes = max_bytes / 5;
        let protected_max_bytes = max_bytes.saturating_sub(probationary_max_bytes);
        Self {
            max_bytes,
            probationary_max_bytes,
            protected_max_bytes,
            probationary_bytes: 0,
            protected_bytes: 0,
            next_seq: 1,
            prob_order: VecDeque::new(),
            prob_map: HashMap::new(),
            prot_order: BTreeMap::new(),
            prot_map: HashMap::new(),
            ghost_queue: VecDeque::new(),
            ghost_set: HashSet::new(),
            hits: 0,
            misses: 0,
            promotions: 0,
            evictions: 0,
            ephemeral_bypasses: 0,
        }
    }

    const fn alloc_seq(&mut self) -> u64 {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        seq
    }

    fn record_ghost(&mut self, key: DeviceCacheKey) {
        if !self.ghost_set.insert(key.clone()) {
            return;
        }
        self.ghost_queue.push_back(key);
        while self.ghost_queue.len() > GHOST_RING_CAPACITY {
            if let Some(oldest) = self.ghost_queue.pop_front() {
                self.ghost_set.remove(&oldest);
            }
        }
    }

    fn evict_protected_until(&mut self, limit: usize) {
        while self.protected_bytes > limit {
            let Some((_, key)) = self.prot_order.pop_first() else {
                break;
            };
            if let Some(removed) = self.prot_map.remove(&key) {
                self.protected_bytes = self.protected_bytes.saturating_sub(removed.weight);
                self.evictions = self.evictions.saturating_add(1);
            }
        }
    }

    fn evict_probationary_until(&mut self, limit: usize) {
        while self.probationary_bytes > limit {
            let Some((seq, key)) = self.prob_order.pop_front() else {
                break;
            };
            // Skip stale FIFO tokens left behind by earlier promotions or invalidations.
            let matches_current = self.prob_map.get(&key).is_some_and(|e| e.seq == seq);
            if !matches_current {
                continue;
            }
            if let Some(removed) = self.prob_map.remove(&key) {
                self.probationary_bytes = self.probationary_bytes.saturating_sub(removed.weight);
                self.evictions = self.evictions.saturating_add(1);
                self.record_ghost(key);
            }
        }
    }

    fn insert_into_protected(
        &mut self,
        key: DeviceCacheKey,
        device: Arc<NeutralDeviceConfig>,
        weight: usize,
    ) {
        if weight > self.protected_max_bytes {
            return;
        }
        if let Some(existing) = self.prot_map.remove(&key) {
            self.prot_order.remove(&existing.seq);
            self.protected_bytes = self.protected_bytes.saturating_sub(existing.weight);
        }
        let target_limit = self.protected_max_bytes.saturating_sub(weight);
        self.evict_protected_until(target_limit);

        let seq = self.alloc_seq();
        self.prot_order.insert(seq, key.clone());
        self.prot_map.insert(
            key,
            CachedDevice {
                device,
                weight,
                seq,
            },
        );
        self.protected_bytes = self.protected_bytes.saturating_add(weight);
    }

    fn insert_into_probationary(
        &mut self,
        key: DeviceCacheKey,
        device: Arc<NeutralDeviceConfig>,
        weight: usize,
    ) {
        if weight > self.probationary_max_bytes {
            // Oversized cold entry cannot fit in Probationary without violating
            // scan resistance; skip caching so Protected entries are never evicted.
            return;
        }
        if let Some(existing) = self.prob_map.remove(&key) {
            self.probationary_bytes = self.probationary_bytes.saturating_sub(existing.weight);
        }
        let target_limit = self.probationary_max_bytes.saturating_sub(weight);
        self.evict_probationary_until(target_limit);

        let seq = self.alloc_seq();
        self.prob_order.push_back((seq, key.clone()));
        self.prob_map.insert(
            key,
            CachedDevice {
                device,
                weight,
                seq,
            },
        );
        self.probationary_bytes = self.probationary_bytes.saturating_add(weight);
    }

    fn get(&mut self, key: &DeviceCacheKey) -> Option<Arc<NeutralDeviceConfig>> {
        if let Some(entry) = self.prot_map.get_mut(key) {
            let old_seq = entry.seq;
            let dev = Arc::clone(&entry.device);
            let new_seq = self.next_seq;
            self.next_seq = self.next_seq.saturating_add(1);
            entry.seq = new_seq;
            self.prot_order.remove(&old_seq);
            self.prot_order.insert(new_seq, key.clone());
            self.hits = self.hits.saturating_add(1);
            return Some(dev);
        }

        if let Some(entry) = self.prob_map.remove(key) {
            self.probationary_bytes = self.probationary_bytes.saturating_sub(entry.weight);
            let dev = Arc::clone(&entry.device);
            self.hits = self.hits.saturating_add(1);
            self.promotions = self.promotions.saturating_add(1);
            self.insert_into_protected(key.clone(), entry.device, entry.weight);
            return Some(dev);
        }

        self.misses = self.misses.saturating_add(1);
        None
    }

    fn get_ephemeral(&mut self, key: &DeviceCacheKey) -> Option<Arc<NeutralDeviceConfig>> {
        if let Some(entry) = self.prot_map.get(key) {
            self.hits = self.hits.saturating_add(1);
            return Some(Arc::clone(&entry.device));
        }
        if let Some(entry) = self.prob_map.get(key) {
            self.hits = self.hits.saturating_add(1);
            return Some(Arc::clone(&entry.device));
        }
        self.misses = self.misses.saturating_add(1);
        None
    }

    fn insert(
        &mut self,
        key: DeviceCacheKey,
        device: Arc<NeutralDeviceConfig>,
        ephemeral: bool,
    ) -> Arc<NeutralDeviceConfig> {
        if ephemeral {
            self.ephemeral_bypasses = self.ephemeral_bypasses.saturating_add(1);
            return device;
        }
        let weight = approx_device_heap_bytes(&device).max(1);
        if self.max_bytes == 0 || weight > self.max_bytes {
            return device;
        }

        if self.prot_map.contains_key(&key) {
            self.insert_into_protected(key, Arc::clone(&device), weight);
            return device;
        }
        if let Some(prev) = self.prob_map.remove(&key) {
            self.probationary_bytes = self.probationary_bytes.saturating_sub(prev.weight);
            self.promotions = self.promotions.saturating_add(1);
            self.insert_into_protected(key, Arc::clone(&device), weight);
            return device;
        }
        if self.ghost_set.remove(&key) {
            self.promotions = self.promotions.saturating_add(1);
            self.insert_into_protected(key, Arc::clone(&device), weight);
            return device;
        }

        self.insert_into_probationary(key, Arc::clone(&device), weight);
        device
    }

    fn invalidate_device(&mut self, device_name: &str) -> usize {
        let mut removed_count = 0_usize;

        let probationary_keys: Vec<DeviceCacheKey> = self
            .prob_map
            .keys()
            .filter(|k| k.device_name == device_name)
            .cloned()
            .collect();
        for key in probationary_keys {
            if let Some(removed) = self.prob_map.remove(&key) {
                self.probationary_bytes = self.probationary_bytes.saturating_sub(removed.weight);
                removed_count += 1;
            }
        }

        let protected_keys: Vec<DeviceCacheKey> = self
            .prot_map
            .keys()
            .filter(|k| k.device_name == device_name)
            .cloned()
            .collect();
        for key in protected_keys {
            if let Some(removed) = self.prot_map.remove(&key) {
                self.prot_order.remove(&removed.seq);
                self.protected_bytes = self.protected_bytes.saturating_sub(removed.weight);
                removed_count += 1;
            }
        }

        self.ghost_set.retain(|k| k.device_name != device_name);
        removed_count
    }

    fn clear(&mut self) {
        self.prob_order.clear();
        self.prob_map.clear();
        self.prot_order.clear();
        self.prot_map.clear();
        self.ghost_queue.clear();
        self.ghost_set.clear();
        self.probationary_bytes = 0;
        self.protected_bytes = 0;
    }

    fn stats(&self) -> CacheStats {
        CacheStats {
            total_bytes: self.probationary_bytes.saturating_add(self.protected_bytes),
            max_bytes: self.max_bytes,
            probationary_bytes: self.probationary_bytes,
            protected_bytes: self.protected_bytes,
            probationary_entries: self.prob_map.len(),
            protected_entries: self.prot_map.len(),
            ghost_entries: self.ghost_set.len(),
            hits: self.hits,
            misses: self.misses,
            promotions: self.promotions,
            evictions: self.evictions,
            ephemeral_bypasses: self.ephemeral_bypasses,
        }
    }
}

/// Thread-safe, byte-bounded, scan-resistant `S3-FIFO` / 2Q cache for hydrated
/// [`Arc<NeutralDeviceConfig>`] instances.
///
/// Partitions its byte budget into `20%` Probationary FIFO + `80%` Protected LRU
/// + a `4,096`-entry Ghost Ring so:
/// - Hot interactive working sets (e.g. `150`-device transit cones) promote to
///   Protected and achieve `100%` hit rate with zero deep-clones.
/// - Streaming scans (`ephemeral = true`) bypass insertion completely so Protected
///   entries are never evicted.
/// - Total resident weight is strictly bounded by `max_bytes`.
#[derive(Debug)]
pub struct SegmentedWeightCache {
    inner: Mutex<SegmentedCacheInner>,
}

impl Default for SegmentedWeightCache {
    fn default() -> Self {
        Self::new(DEFAULT_HYDRATED_CACHE_MAX_BYTES)
    }
}

impl SegmentedWeightCache {
    /// Creates a new [`SegmentedWeightCache`] with the given byte budget.
    #[must_use]
    pub fn new(max_bytes: usize) -> Self {
        Self {
            inner: Mutex::new(SegmentedCacheInner::new(max_bytes)),
        }
    }

    fn lock_inner(&self) -> std::sync::MutexGuard<'_, SegmentedCacheInner> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Looks up `key`, promoting probationary hits into the Protected LRU segment.
    #[must_use]
    pub fn get(&self, key: &DeviceCacheKey) -> Option<Arc<NeutralDeviceConfig>> {
        self.lock_inner().get(key)
    }

    /// Looks up `key` for a streaming (`ephemeral = true`) scan without promoting
    /// or altering LRU eviction order.
    #[must_use]
    pub fn get_ephemeral(&self, key: &DeviceCacheKey) -> Option<Arc<NeutralDeviceConfig>> {
        self.lock_inner().get_ephemeral(key)
    }

    /// Inserts `device` under `key`.
    ///
    /// When `ephemeral` is `true`, the cache is bypassed completely (leaving
    /// Probationary and Protected segments untouched) and `device` is returned.
    #[must_use]
    pub fn insert(
        &self,
        key: DeviceCacheKey,
        device: Arc<NeutralDeviceConfig>,
        ephemeral: bool,
    ) -> Arc<NeutralDeviceConfig> {
        self.lock_inner().insert(key, device, ephemeral)
    }

    /// Evicts all cached entries matching `device_name` (used on stale reload).
    pub fn invalidate_device(&self, device_name: &str) -> usize {
        self.lock_inner().invalidate_device(device_name)
    }

    /// Removes all cached devices and ghost entries, preserving cumulative telemetry.
    pub fn clear(&self) {
        self.lock_inner().clear();
    }

    /// Returns a point-in-time snapshot of [`CacheStats`].
    #[must_use]
    pub fn stats(&self) -> CacheStats {
        self.lock_inner().stats()
    }

    /// Returns the total number of resident devices across Probationary + Protected.
    #[must_use]
    pub fn len(&self) -> usize {
        let g = self.lock_inner();
        g.prob_map.len().saturating_add(g.prot_map.len())
    }

    /// Returns `true` when no devices are currently cached.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl std::fmt::Debug for SegmentedCacheInner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SegmentedCacheInner")
            .field(
                "total_bytes",
                &(self.probationary_bytes + self.protected_bytes),
            )
            .field("max_bytes", &self.max_bytes)
            .field("probationary_entries", &self.prob_map.len())
            .field("protected_entries", &self.prot_map.len())
            .field("ghost_entries", &self.ghost_set.len())
            .finish_non_exhaustive()
    }
}

type InFlightCell = Arc<OnceLock<Result<Arc<NeutralDeviceConfig>, String>>>;

struct InFlightCleanupGuard<'a> {
    map: &'a Mutex<BTreeMap<DeviceCacheKey, InFlightCell>>,
    key: DeviceCacheKey,
    cell: InFlightCell,
}

impl Drop for InFlightCleanupGuard<'_> {
    fn drop(&mut self) {
        let mut guard = self
            .map
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard
            .get(&self.key)
            .is_some_and(|cur| Arc::ptr_eq(cur, &self.cell))
        {
            guard.remove(&self.key);
        }
    }
}

/// Per-device singleflight coordinator ensuring concurrent requests for the same
/// uncached [`DeviceCacheKey`] parse and lower the device at most once.
#[derive(Debug, Default)]
pub struct SingleflightLoader {
    in_flight: Mutex<BTreeMap<DeviceCacheKey, InFlightCell>>,
}

impl SingleflightLoader {
    /// Creates an empty [`SingleflightLoader`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            in_flight: Mutex::new(BTreeMap::new()),
        }
    }

    /// Returns a cached [`Arc<NeutralDeviceConfig>`] or coordinates a single
    /// concurrent invocation of `loader` for `key`.
    ///
    /// # Errors
    ///
    /// Propagates the `Err(String)` returned by `loader`.
    pub fn get_or_load<F>(
        &self,
        cache: &SegmentedWeightCache,
        key: DeviceCacheKey,
        ephemeral: bool,
        loader: F,
    ) -> Result<Arc<NeutralDeviceConfig>, String>
    where
        F: FnOnce() -> Result<Arc<NeutralDeviceConfig>, String>,
    {
        if let Some(hit) = if ephemeral {
            cache.get_ephemeral(&key)
        } else {
            cache.get(&key)
        } {
            return Ok(hit);
        }

        let (cell, is_leader) = {
            let mut map = self
                .in_flight
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(existing) = map.get(&key) {
                (Arc::clone(existing), false)
            } else {
                let created = Arc::new(OnceLock::new());
                map.insert(key.clone(), Arc::clone(&created));
                (created, true)
            }
        };

        let _cleanup = is_leader.then(|| InFlightCleanupGuard {
            map: &self.in_flight,
            key: key.clone(),
            cell: Arc::clone(&cell),
        });

        let result = cell
            .get_or_init(|| {
                let device = loader()?;
                Ok(cache.insert(key.clone(), device, ephemeral))
            })
            .clone()?;

        if !ephemeral && !is_leader {
            // If the leader ran with `ephemeral = true`, ensure a non-ephemeral
            // waiter still caches the shared `Arc` without re-parsing.
            let _ = cache.insert(key, Arc::clone(&result), false);
        }

        Ok(result)
    }
}

/// Cone-scoped execution bundle sharing an immutable [`Arc<NetworkSnapshot>`]
/// alongside lazily synthesized [`SynthesizedTopology`] and [`Dataplane`].
#[derive(Debug)]
pub struct ScopedExecutionContext {
    snapshot: Arc<NetworkSnapshot>,
    topology: OnceLock<Arc<SynthesizedTopology>>,
    dataplane: OnceLock<Arc<Dataplane>>,
}

impl ScopedExecutionContext {
    /// Creates a new [`ScopedExecutionContext`] wrapping `snapshot`.
    #[must_use]
    pub const fn new(snapshot: Arc<NetworkSnapshot>) -> Self {
        Self {
            snapshot,
            topology: OnceLock::new(),
            dataplane: OnceLock::new(),
        }
    }

    /// Returns the shared [`Arc<NetworkSnapshot>`].
    #[must_use]
    pub const fn snapshot(&self) -> &Arc<NetworkSnapshot> {
        &self.snapshot
    }

    /// Lazily synthesizes and caches [`SynthesizedTopology`] for this cone.
    #[must_use]
    pub fn topology(&self) -> &Arc<SynthesizedTopology> {
        self.topology
            .get_or_init(|| Arc::new(self.snapshot.synthesize()))
    }

    /// Lazily converges and caches [`Dataplane`] for this cone.
    #[must_use]
    pub fn dataplane(&self) -> &Arc<Dataplane> {
        self.dataplane
            .get_or_init(|| Arc::new(Dataplane::from_snapshot(&self.snapshot)))
    }
}

/// Computes a deterministic, order-independent `BLAKE3` cache key over a cone's
/// `(device_name, content_blake3)` membership set.
#[must_use]
pub fn cone_cache_key(devices: &[(&str, [u8; 32])]) -> [u8; 32] {
    let mut sorted: Vec<(&str, [u8; 32])> = devices.to_vec();
    sorted.sort_unstable_by(|a, b| a.0.cmp(b.0).then_with(|| a.1.cmp(&b.1)));

    let mut hasher = Blake3Hasher::new();
    let count = u64::try_from(sorted.len()).unwrap_or(u64::MAX);
    hasher.update(&count.to_le_bytes());
    for (name, digest) in sorted {
        let name_len = u64::try_from(name.len()).unwrap_or(u64::MAX);
        hasher.update(&name_len.to_le_bytes());
        hasher.update(name.as_bytes());
        hasher.update(&digest);
    }
    hasher.finalize()
}

struct ScopedContextInner {
    max_entries: usize,
    next_seq: u64,
    order: BTreeMap<u64, [u8; 32]>,
    entries: HashMap<[u8; 32], (u64, Arc<ScopedExecutionContext>)>,
}

impl ScopedContextInner {
    fn new(max_entries: usize) -> Self {
        Self {
            max_entries,
            next_seq: 1,
            order: BTreeMap::new(),
            entries: HashMap::new(),
        }
    }

    const fn alloc_seq(&mut self) -> u64 {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        seq
    }

    fn get(&mut self, key: &[u8; 32]) -> Option<Arc<ScopedExecutionContext>> {
        let (old_seq, ctx) = self.entries.get_mut(key)?;
        let prev = *old_seq;
        let new_seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        *old_seq = new_seq;
        let cloned = Arc::clone(ctx);
        self.order.remove(&prev);
        self.order.insert(new_seq, *key);
        Some(cloned)
    }

    fn insert(&mut self, key: [u8; 32], ctx: Arc<ScopedExecutionContext>) {
        if self.max_entries == 0 {
            return;
        }
        if let Some((old_seq, _)) = self.entries.remove(&key) {
            self.order.remove(&old_seq);
        }
        while self.entries.len() >= self.max_entries {
            let Some((_, oldest_key)) = self.order.pop_first() else {
                break;
            };
            self.entries.remove(&oldest_key);
        }
        let seq = self.alloc_seq();
        self.order.insert(seq, key);
        self.entries.insert(key, (seq, ctx));
    }
}

/// Bounded LRU cache retaining up to [`MAX_SCOPED_CONTEXTS`] (`6`) cone-scoped
/// [`Arc<ScopedExecutionContext>`] instances keyed by their `BLAKE3` cone digest.
#[derive(Debug)]
pub struct ScopedContextCache {
    inner: Mutex<ScopedContextInner>,
}

impl Default for ScopedContextCache {
    fn default() -> Self {
        Self::new()
    }
}

impl ScopedContextCache {
    /// Creates a [`ScopedContextCache`] with capacity [`MAX_SCOPED_CONTEXTS`] (`6`).
    #[must_use]
    pub fn new() -> Self {
        Self::with_capacity(MAX_SCOPED_CONTEXTS)
    }

    /// Creates a [`ScopedContextCache`] with a custom maximum entry count.
    #[must_use]
    pub fn with_capacity(max_entries: usize) -> Self {
        Self {
            inner: Mutex::new(ScopedContextInner::new(max_entries)),
        }
    }

    fn lock_inner(&self) -> std::sync::MutexGuard<'_, ScopedContextInner> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Looks up a cached [`Arc<ScopedExecutionContext>`] by `BLAKE3` cone key.
    #[must_use]
    pub fn get(&self, key: &[u8; 32]) -> Option<Arc<ScopedExecutionContext>> {
        self.lock_inner().get(key)
    }

    /// Inserts `ctx` under `key`, evicting the least-recently-used cone if full.
    pub fn insert(&self, key: [u8; 32], ctx: Arc<ScopedExecutionContext>) {
        self.lock_inner().insert(key, ctx);
    }

    /// Returns an existing cached context or builds, inserts, and returns a new one.
    pub fn get_or_insert_with<F>(&self, key: [u8; 32], build: F) -> Arc<ScopedExecutionContext>
    where
        F: FnOnce() -> Arc<ScopedExecutionContext>,
    {
        if let Some(hit) = self.get(&key) {
            return hit;
        }
        let ctx = build();
        self.insert(key, Arc::clone(&ctx));
        ctx
    }

    /// Returns the number of cached scoped contexts.
    #[must_use]
    pub fn len(&self) -> usize {
        self.lock_inner().entries.len()
    }

    /// Returns `true` when no scoped contexts are cached.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Clears all cached scoped contexts.
    pub fn clear(&self) {
        let mut g = self.lock_inner();
        g.order.clear();
        g.entries.clear();
    }
}

impl std::fmt::Debug for ScopedContextInner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScopedContextInner")
            .field("len", &self.entries.len())
            .field("max_entries", &self.max_entries)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use std::sync::Barrier;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use hier_config_ir::{
        AclAction, AclLine, IpAccessList, IpProtocol, Ipv4Prefix, NeutralConfig, NeutralInterface,
    };

    fn synthetic_device(name: &str, iface_count: usize, acl_lines: usize) -> NeutralDeviceConfig {
        let mut cfg = NeutralConfig::new().with_hostname(name);
        for i in 0..iface_count {
            let mut iface = NeutralInterface::new(format!("Ethernet{i}"));
            let third = u8::try_from(i % 250).unwrap_or(0);
            let pfx = Ipv4Prefix::new(Ipv4Addr::new(10, 0, third, 1), 24).expect("valid prefix");
            iface.l3_mut().ipv4_addresses.push(pfx);
            cfg.interfaces.insert(format!("Ethernet{i}"), iface);
        }
        if acl_lines > 0 {
            let lines: Vec<AclLine> = (0..acl_lines)
                .map(|_| AclLine {
                    name: None,
                    sequence: None,
                    action: AclAction::Permit,
                    protocol: IpProtocol::Any,
                    src_prefix: None,
                    dst_prefix: None,
                    src_ports: Vec::new(),
                    dst_ports: Vec::new(),
                    tcp_flags: None,
                    icmp_type: None,
                    icmp_code: None,
                    log: false,
                    src_object_group: None,
                    dst_object_group: None,
                    service_object_group: None,
                    dscps: Vec::new(),
                    ttl: None,
                    tracked: false,
                    interface_match: None,
                })
                .collect();
            cfg.security_mut().ipv4_acls.insert(
                "EDGE_IN".to_string(),
                IpAccessList {
                    name: "EDGE_IN".to_string(),
                    lines,
                },
            );
        }
        NeutralDeviceConfig::from_neutral(cfg)
    }

    fn key_for(name: &str, idx: u64) -> DeviceCacheKey {
        let mut hash = [0u8; 32];
        hash[..8].copy_from_slice(&idx.to_le_bytes());
        DeviceCacheKey::new(name, hash)
    }

    #[test]
    fn approx_device_heap_bytes_scales_with_structures_and_provenance() {
        let empty = NeutralDeviceConfig::default();
        let small = synthetic_device("r1", 4, 0);
        let medium = synthetic_device("r2", 32, 50);
        let with_prov = synthetic_device("r3", 32, 50)
            .with_raw_source(Some("r3.cfg".to_string()), "x".repeat(8192));

        let b_empty = approx_device_heap_bytes(&empty);
        let b_small = approx_device_heap_bytes(&small);
        let b_medium = approx_device_heap_bytes(&medium);
        let b_prov = approx_device_heap_bytes(&with_prov);

        assert!(b_empty >= size_of::<NeutralDeviceConfig>());
        assert!(b_small > b_empty);
        assert!(b_medium > b_small);
        assert!(b_prov >= b_medium + 8192);
    }

    fn warm_protected_cone(
        cache: &SegmentedWeightCache,
        count: u64,
    ) -> Vec<(DeviceCacheKey, Arc<NeutralDeviceConfig>)> {
        let mut hot_arcs = Vec::with_capacity(usize::try_from(count).unwrap_or(0));
        for i in 0..count {
            let name = format!("pod-leaf-{i:03}");
            let key = key_for(&name, i);
            let dev = Arc::new(synthetic_device(&name, 8, 10));
            let inserted = cache.insert(key.clone(), Arc::clone(&dev), false);
            assert!(Arc::ptr_eq(&dev, &inserted));
            let hit = cache.get(&key).expect("must hit probationary and promote");
            assert!(Arc::ptr_eq(&dev, &hit));
            hot_arcs.push((key, dev));
        }
        hot_arcs
    }

    fn run_ephemeral_fleet_scan(cache: &SegmentedWeightCache, count: u64) {
        for i in 0..count {
            let name = format!("fleet-branch-{i:04}");
            let key = key_for(&name, 10_000 + i);
            assert!(cache.get_ephemeral(&key).is_none());
            let dev = Arc::new(synthetic_device(&name, 4, 5));
            let returned = cache.insert(key, Arc::clone(&dev), true);
            assert!(Arc::ptr_eq(&dev, &returned));
        }
    }

    #[test]
    fn hot_150_device_working_set_achieves_100_percent_hit_rate_and_resists_ephemeral_scans() {
        let cache = SegmentedWeightCache::new(64 * 1024 * 1024);
        let hot_arcs = warm_protected_cone(&cache, 150);

        let after_warmup = cache.stats();
        assert_eq!(after_warmup.protected_entries, 150);
        assert_eq!(after_warmup.probationary_entries, 0);
        assert_eq!(after_warmup.evictions, 0);
        assert!(after_warmup.total_bytes <= after_warmup.max_bytes);

        // Streaming 4,600-device fleet scan with `ephemeral = true` must NEVER evict Protected.
        run_ephemeral_fleet_scan(&cache, 4_600);

        let after_scan = cache.stats();
        assert_eq!(after_scan.protected_entries, 150);
        assert_eq!(after_scan.evictions, 0);
        assert_eq!(after_scan.ephemeral_bypasses, 4_600);
        assert!(after_scan.total_bytes <= after_scan.max_bytes);

        // Re-querying all 150 hot cone devices achieves 100% hit rate with exact Arc identity.
        let hits_before = after_scan.hits;
        let misses_before = after_scan.misses;
        for (key, expected_arc) in &hot_arcs {
            let got = cache.get(key).expect("hot device must remain cached");
            assert!(Arc::ptr_eq(expected_arc, &got));
        }
        let final_stats = cache.stats();
        assert_eq!(final_stats.hits - hits_before, 150);
        assert_eq!(final_stats.misses, misses_before);
    }

    #[test]
    fn byte_weight_stays_strictly_bounded_and_ghost_ring_promotes_returning_keys() {
        let sample_dev = synthetic_device("sample", 8, 10);
        let unit_weight = approx_device_heap_bytes(&sample_dev);
        // Budget fits ~20 devices total: 4 in Probationary (20%) + 16 in Protected (80%).
        let max_bytes = unit_weight * 20;
        let cache = SegmentedWeightCache::new(max_bytes);

        // Warm 10 hot devices into Protected.
        let mut hot_keys = Vec::new();
        for i in 0..10_u64 {
            let k = key_for(&format!("hot-{i}"), i);
            let _ = cache.insert(k.clone(), Arc::new(synthetic_device("hot", 8, 10)), false);
            assert!(cache.get(&k).is_some());
            hot_keys.push(k);
        }
        assert_eq!(cache.stats().protected_entries, 10);

        // Flood 40 non-ephemeral cold devices through Probationary FIFO.
        // Protected entries MUST survive while total_bytes stays <= max_bytes.
        for i in 0..40_u64 {
            let k = key_for(&format!("cold-{i}"), 1000 + i);
            let _ = cache.insert(k, Arc::new(synthetic_device("cold", 8, 10)), false);
            let st = cache.stats();
            assert!(
                st.total_bytes <= st.max_bytes,
                "total_bytes {} exceeded max_bytes {}",
                st.total_bytes,
                st.max_bytes
            );
        }

        // All 10 hot Protected devices survived the cold flood!
        for k in &hot_keys {
            assert!(
                cache.get(k).is_some(),
                "protected key must survive cold flood"
            );
        }

        // An early evicted cold key is in the Ghost Ring: re-inserting it promotes directly to Protected.
        let evicted_key = key_for("cold-0", 1000);
        let promos_before = cache.stats().promotions;
        let _ = cache.insert(
            evicted_key.clone(),
            Arc::new(synthetic_device("cold-0", 8, 10)),
            false,
        );
        assert_eq!(
            cache.stats().promotions,
            promos_before + 1,
            "ghost-ring hit must promote directly to Protected"
        );
        assert!(cache.get(&evicted_key).is_some());
    }

    #[test]
    fn singleflight_loader_hydrates_concurrent_requests_once() {
        let cache = Arc::new(SegmentedWeightCache::default());
        let sf = Arc::new(SingleflightLoader::new());
        let key = key_for("core-r1", 42);
        let load_calls = Arc::new(AtomicUsize::new(0));
        let barrier = Arc::new(Barrier::new(8));

        let results: Vec<Arc<NeutralDeviceConfig>> = std::thread::scope(|scope| {
            let mut handles = Vec::with_capacity(8);
            for _ in 0..8 {
                let cache = Arc::clone(&cache);
                let sf = Arc::clone(&sf);
                let key = key.clone();
                let load_calls = Arc::clone(&load_calls);
                let barrier = Arc::clone(&barrier);
                handles.push(scope.spawn(move || {
                    barrier.wait();
                    sf.get_or_load(&cache, key, false, || {
                        load_calls.fetch_add(1, Ordering::SeqCst);
                        std::thread::sleep(std::time::Duration::from_millis(10));
                        Ok(Arc::new(synthetic_device("core-r1", 4, 2)))
                    })
                    .expect("singleflight load")
                }));
            }
            handles
                .into_iter()
                .map(|h| h.join().expect("thread join"))
                .collect()
        });

        assert_eq!(
            load_calls.load(Ordering::SeqCst),
            1,
            "concurrent singleflight must invoke loader exactly once"
        );
        for arc in &results[1..] {
            assert!(Arc::ptr_eq(&results[0], arc));
        }
    }

    #[test]
    fn scoped_context_cache_enforces_lru_cap_and_order_independent_keys() {
        let h1 = [1u8; 32];
        let h2 = [2u8; 32];
        let k_ab = cone_cache_key(&[("r1", h1), ("r2", h2)]);
        let k_ba = cone_cache_key(&[("r2", h2), ("r1", h1)]);
        assert_eq!(k_ab, k_ba, "cone_cache_key must be order-independent");

        let cache = ScopedContextCache::new();
        let mut keys = Vec::new();
        for i in 0..8_u8 {
            let key = cone_cache_key(&[("r", [i; 32])]);
            let snap = Arc::new(NetworkSnapshot::new());
            let ctx = Arc::new(ScopedExecutionContext::new(snap));
            cache.insert(key, ctx);
            keys.push(key);
        }

        assert_eq!(cache.len(), MAX_SCOPED_CONTEXTS);
        assert!(cache.get(&keys[0]).is_none(), "oldest cone must be evicted");
        assert!(
            cache.get(&keys[1]).is_none(),
            "second oldest must be evicted"
        );
        let kept = cache.get(&keys[7]).expect("newest cone must be retained");
        assert!(Arc::ptr_eq(kept.topology(), kept.topology()));
        assert!(Arc::ptr_eq(kept.dataplane(), kept.dataplane()));
    }
}
