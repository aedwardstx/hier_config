//! In-memory streaming BMP `Adj-RIB-In` ingestion, packed `SoA` segment pages,
//! BMP-vs-modeled `Loc-RIB` oracle diffing, and [`DataplaneMemoryStats`].
//!
//! All storage is 100% pure in-memory safe Rust (zero filesystem writes, zero `unsafe`).
//! Optional cold on-disk `Adj-RIB-In` segment spilling is tracked as a future roadmap item
//! in `docs/experimental/roadmap/million-device-scale.md`.

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use hier_config_ir::{BgpOrigin, IpPrefix};
use hier_config_simd::soa::filter_eq_u32_indices_simd;
use rustc_hash::FxHashMap;
use serde::{Deserialize, Serialize};

use crate::bgp_route::BgpRoute;
use crate::rib::canonical_prefix;
use crate::route_arena::{BgpPathAttrs, PackedBgpEntry, PathAttrId, PrefixId, RouteArena};

/// Error returned by [`BmpFeedIngestor`] operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BmpStoreError {
    /// Configured `max_bmp_routes` budget exceeded.
    RouteBudgetExceeded {
        /// Configured limit.
        limit: usize,
    },
}

impl fmt::Display for BmpStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RouteBudgetExceeded { limit } => {
                write!(f, "BMP route ingestion budget exceeded (limit: {limit})")
            }
        }
    }
}

impl std::error::Error for BmpStoreError {}

/// Configuration knobs and resource budgets for [`BmpFeedIngestor`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BmpStoreConfig {
    /// Maximum total BMP routes accepted before returning [`BmpStoreError::RouteBudgetExceeded`].
    pub max_bmp_routes: usize,
    /// Number of `SoA` records buffered before sealing an in-memory sorted segment page.
    pub page_capacity: usize,
    /// When `true`, equal-cost best paths across peers are retained in the hot `Loc-RIB`.
    pub allow_multipath: bool,
}

impl Default for BmpStoreConfig {
    fn default() -> Self {
        Self {
            max_bmp_routes: 10_000_000,
            page_capacity: 65_536,
            allow_multipath: true,
        }
    }
}

/// Structure-of-Arrays (`SoA`) page of raw BMP `Adj-RIB-In` records (`12 B/record` in RAM).
#[derive(Debug, Clone, Default)]
struct SoaPage {
    prefixes: Vec<u32>,
    attrs: Vec<u32>,
    peers: Vec<u32>,
}

impl SoaPage {
    fn with_capacity(cap: usize) -> Self {
        Self {
            prefixes: Vec::with_capacity(cap),
            attrs: Vec::with_capacity(cap),
            peers: Vec::with_capacity(cap),
        }
    }

    const fn len(&self) -> usize {
        self.prefixes.len()
    }

    const fn is_empty(&self) -> bool {
        self.prefixes.is_empty()
    }

    fn push(&mut self, prefix: u32, attr: u32, peer: u32) {
        self.prefixes.push(prefix);
        self.attrs.push(attr);
        self.peers.push(peer);
    }

    fn clear(&mut self) {
        self.prefixes.clear();
        self.attrs.clear();
        self.peers.clear();
    }

    const fn byte_len(&self) -> usize {
        self.prefixes.len() * 12
    }
}

#[derive(Debug, Clone)]
struct InMemorySegment {
    page: SoaPage,
    /// Per-peer contiguous `[start, end)` range sorted by `PrefixId` inside `page`.
    peer_ranges: FxHashMap<u32, (usize, usize)>,
}

const fn origin_rank(origin: BgpOrigin) -> u8 {
    match origin {
        BgpOrigin::Igp => 0,
        BgpOrigin::Egp => 1,
        BgpOrigin::Incomplete => 2,
    }
}

/// Returns `Ordering::Greater` if `candidate` is strictly preferred over `incumbent`
/// according to standard BGP best-path selection (weight, local-pref, AS-path length,
/// origin, MED, eBGP > iBGP).
fn compare_bgp_preference(candidate: &BgpPathAttrs, incumbent: &BgpPathAttrs) -> Ordering {
    candidate
        .weight
        .cmp(&incumbent.weight)
        .then_with(|| candidate.local_pref.cmp(&incumbent.local_pref))
        .then_with(|| incumbent.as_path.len().cmp(&candidate.as_path.len()))
        .then_with(|| origin_rank(incumbent.origin).cmp(&origin_rank(candidate.origin)))
        .then_with(|| incumbent.med.cmp(&candidate.med))
        .then_with(|| candidate.is_ebgp.cmp(&incumbent.is_ebgp))
}

/// Compact inline storage for hot `Loc-RIB` winning/multipath entries per prefix.
///
/// Single-winner prefixes (95%+ of DFZ prefixes) occupy `16 B` inline with zero heap
/// allocation, exploiting `Box<[T]>`'s non-null pointer niche.
#[derive(Debug, Clone)]
enum WinnerSlot {
    /// Single winning path `(attr, peer_nh)` stored inline (`PrefixId` is the map key).
    One { attr: PathAttrId, peer_nh: u32 },
    /// Equal-cost multipath winners (`>= 2` peers).
    Many(Box<[PackedBgpEntry]>),
}

impl WinnerSlot {
    const fn len(&self) -> usize {
        match self {
            Self::One { .. } => 1,
            Self::Many(entries) => entries.len(),
        }
    }

    fn first(&self, prefix: PrefixId) -> Option<PackedBgpEntry> {
        match self {
            Self::One { attr, peer_nh } => Some(PackedBgpEntry {
                prefix,
                attr: *attr,
                peer_nh: *peer_nh,
            }),
            Self::Many(entries) => entries.first().copied(),
        }
    }

    fn for_each(&self, prefix: PrefixId, mut f: impl FnMut(PackedBgpEntry)) {
        match self {
            Self::One { attr, peer_nh } => f(PackedBgpEntry {
                prefix,
                attr: *attr,
                peer_nh: *peer_nh,
            }),
            Self::Many(entries) => {
                for &entry in entries {
                    f(entry);
                }
            }
        }
    }

    fn set_one(&mut self, attr: PathAttrId, peer_nh: u32) {
        *self = Self::One { attr, peer_nh };
    }

    fn upsert_multipath(&mut self, prefix: PrefixId, attr: PathAttrId, peer_nh: u32) {
        let entry = PackedBgpEntry {
            prefix,
            attr,
            peer_nh,
        };
        match self {
            Self::One {
                attr: old_attr,
                peer_nh: old_peer,
            } => {
                if *old_peer == peer_nh {
                    *old_attr = attr;
                } else {
                    let prev = PackedBgpEntry {
                        prefix,
                        attr: *old_attr,
                        peer_nh: *old_peer,
                    };
                    *self = Self::Many(Box::from([prev, entry]));
                }
            }
            Self::Many(entries) => {
                if let Some(slot) = entries.iter_mut().find(|e| e.peer_nh == peer_nh) {
                    *slot = entry;
                } else {
                    let mut next = Vec::with_capacity(entries.len() + 1);
                    next.extend_from_slice(entries);
                    next.push(entry);
                    *entries = next.into_boxed_slice();
                }
            }
        }
    }
}

/// In-memory streaming BGP Monitoring Protocol (BMP) feed ingestor.
///
/// Interns prefixes and path attributes into [`RouteArena`], maintains a compact hot
/// winning/multipath `Loc-RIB` in `12 B` [`PackedBgpEntry`] slices, and keeps per-peer
/// `Adj-RIB-In` records in sorted in-memory `SoA` segment pages (`12 B/record`, zero disk I/O).
#[derive(Debug)]
pub struct BmpFeedIngestor {
    arena: RouteArena,
    config: BmpStoreConfig,
    peers: Vec<IpAddr>,
    peer_map: FxHashMap<IpAddr, u32>,
    buffer: SoaPage,
    segments: Vec<InMemorySegment>,
    total_ingested: usize,
    /// Hot winning/multipath Loc-RIB keyed by `PrefixId`.
    hot_winners: FxHashMap<PrefixId, WinnerSlot>,
    cached_loc_rib: Option<Arc<[PackedBgpEntry]>>,
}

impl BmpFeedIngestor {
    /// Creates a new in-memory [`BmpFeedIngestor`] with an empty [`RouteArena`].
    #[must_use]
    pub fn new(config: BmpStoreConfig) -> Self {
        Self::with_arena(RouteArena::new(), config)
    }

    /// Creates a new in-memory [`BmpFeedIngestor`] backed by an existing [`RouteArena`].
    #[must_use]
    pub fn with_arena(arena: RouteArena, config: BmpStoreConfig) -> Self {
        let page_cap = config.page_capacity.max(1);
        Self {
            arena,
            config: BmpStoreConfig {
                page_capacity: page_cap,
                ..config
            },
            peers: Vec::new(),
            peer_map: FxHashMap::default(),
            buffer: SoaPage::with_capacity(page_cap.min(65_536)),
            segments: Vec::new(),
            total_ingested: 0,
            hot_winners: FxHashMap::default(),
            cached_loc_rib: None,
        }
    }

    /// Ingests a single BMP `Adj-RIB-In` route update `(peer_ip, prefix, attrs)`.
    ///
    /// Interns `prefix` and `attrs` into [`RouteArena`], updates the hot winning/multipath
    /// `Loc-RIB`, and appends the raw record to the active in-memory `SoA` page (sealing a
    /// sorted segment page when `page_capacity` is reached).
    ///
    /// # Errors
    /// Returns [`BmpStoreError::RouteBudgetExceeded`] if `max_bmp_routes` is exceeded.
    pub fn ingest(
        &mut self,
        peer_ip: IpAddr,
        prefix: IpPrefix,
        attrs: BgpPathAttrs,
    ) -> Result<(), BmpStoreError> {
        if self.total_ingested >= self.config.max_bmp_routes {
            return Err(BmpStoreError::RouteBudgetExceeded {
                limit: self.config.max_bmp_routes,
            });
        }
        let peer_idx = self.intern_peer(peer_ip);
        let prefix_id = self.arena.prefixes.intern(prefix);
        let attr_id = self.arena.path_attrs.intern(attrs);

        self.buffer.push(prefix_id.0, attr_id.0, peer_idx);
        self.total_ingested += 1;
        self.update_hot_loc_rib(prefix_id, attr_id, peer_idx);
        self.cached_loc_rib = None;

        if self.buffer.len() >= self.config.page_capacity {
            self.seal_buffer();
        }
        Ok(())
    }

    fn intern_peer(&mut self, peer_ip: IpAddr) -> u32 {
        if let Some(&id) = self.peer_map.get(&peer_ip) {
            return id;
        }
        let id = u32::try_from(self.peers.len()).unwrap_or_else(|_| unreachable!());
        self.peers.push(peer_ip);
        self.peer_map.insert(peer_ip, id);
        id
    }

    fn update_hot_loc_rib(&mut self, prefix_id: PrefixId, attr_id: PathAttrId, peer_id: u32) {
        let Some(existing) = self.hot_winners.get_mut(&prefix_id) else {
            self.hot_winners.insert(
                prefix_id,
                WinnerSlot::One {
                    attr: attr_id,
                    peer_nh: peer_id,
                },
            );
            return;
        };
        let Some(incumbent) = existing.first(prefix_id) else {
            existing.set_one(attr_id, peer_id);
            return;
        };
        let Some(cand_attrs) = self.arena.path_attrs.get(attr_id) else {
            return;
        };
        let Some(inc_attrs) = self.arena.path_attrs.get(incumbent.attr) else {
            return;
        };
        match compare_bgp_preference(cand_attrs, inc_attrs) {
            Ordering::Greater => {
                existing.set_one(attr_id, peer_id);
            }
            Ordering::Equal => {
                if self.config.allow_multipath {
                    existing.upsert_multipath(prefix_id, attr_id, peer_id);
                } else {
                    let cand_ip = self.peers.get(peer_id as usize);
                    let inc_ip = self.peers.get(incumbent.peer_nh as usize);
                    if cand_ip <= inc_ip {
                        existing.set_one(attr_id, peer_id);
                    }
                }
            }
            Ordering::Less => {}
        }
    }

    /// Seals any buffered `Adj-RIB-In` records into a sorted in-memory `SoA` segment page.
    pub fn flush(&mut self) {
        if !self.buffer.is_empty() {
            self.seal_buffer();
        }
    }

    fn seal_buffer(&mut self) {
        let count = self.buffer.len();
        if count == 0 {
            return;
        }

        // Sort indices by (peer, prefix, original_order) so each peer's records are contiguous
        // and sorted by PrefixId for O(log N) binary search, with latest update last on ties.
        let mut order: Vec<usize> = (0..count).collect();
        order.sort_unstable_by(|&a, &b| {
            self.buffer.peers[a]
                .cmp(&self.buffer.peers[b])
                .then_with(|| self.buffer.prefixes[a].cmp(&self.buffer.prefixes[b]))
                .then_with(|| a.cmp(&b))
        });

        let mut sorted = SoaPage::with_capacity(count);
        for &idx in &order {
            sorted.push(
                self.buffer.prefixes[idx],
                self.buffer.attrs[idx],
                self.buffer.peers[idx],
            );
        }

        let mut peer_ranges: FxHashMap<u32, (usize, usize)> = FxHashMap::default();
        let mut start = 0usize;
        while start < sorted.len() {
            let p = sorted.peers[start];
            let mut end = start + 1;
            while end < sorted.len() && sorted.peers[end] == p {
                end += 1;
            }
            peer_ranges.insert(p, (start, end));
            start = end;
        }

        self.segments.push(InMemorySegment {
            page: sorted,
            peer_ranges,
        });
        self.buffer.clear();
    }

    /// Looks up the exact `Adj-RIB-In` [`PathAttrId`] advertised by `peer_ip` for `prefix`.
    #[must_use]
    pub fn lookup_peer_adj_rib_in(&self, peer_ip: IpAddr, prefix: IpPrefix) -> Option<PathAttrId> {
        let &peer_idx = self.peer_map.get(&peer_ip)?;
        let prefix_id = self.arena.prefixes.lookup(prefix)?;

        // Check unsealed buffer first (reverse scan over SIMD-matched prefix indices
        // so the latest update wins).
        let mut matched_indices = Vec::new();
        filter_eq_u32_indices_simd(&self.buffer.prefixes, prefix_id.0, &mut matched_indices);
        for i in matched_indices.into_iter().rev() {
            if self.buffer.peers[i] == peer_idx {
                return Some(PathAttrId(self.buffer.attrs[i]));
            }
        }

        // Scan sealed segments in reverse chronological order so the newest update wins.
        for seg in self.segments.iter().rev() {
            let Some(&(start, end)) = seg.peer_ranges.get(&peer_idx) else {
                continue;
            };
            let slice = &seg.page.prefixes[start..end];
            if let Ok(mut pos) = slice.binary_search(&prefix_id.0) {
                while pos + 1 < slice.len() && slice[pos + 1] == prefix_id.0 {
                    pos += 1;
                }
                return Some(PathAttrId(seg.page.attrs[start + pos]));
            }
        }
        None
    }

    /// Reconstructs the complete `Adj-RIB-In` for `peer_ip` across all in-memory segments and buffer.
    #[must_use]
    pub fn peer_adj_rib_in(&self, peer_ip: IpAddr) -> BTreeMap<IpPrefix, PathAttrId> {
        let mut out = BTreeMap::new();
        let Some(&peer_idx) = self.peer_map.get(&peer_ip) else {
            return out;
        };
        for seg in &self.segments {
            let Some(&(start, end)) = seg.peer_ranges.get(&peer_idx) else {
                continue;
            };
            for i in start..end {
                if let Some(prefix) = self.arena.prefixes.get(PrefixId(seg.page.prefixes[i])) {
                    out.insert(prefix, PathAttrId(seg.page.attrs[i]));
                }
            }
        }
        let mut matched_indices = Vec::new();
        filter_eq_u32_indices_simd(&self.buffer.peers, peer_idx, &mut matched_indices);
        for i in matched_indices {
            if let Some(prefix) = self.arena.prefixes.get(PrefixId(self.buffer.prefixes[i])) {
                out.insert(prefix, PathAttrId(self.buffer.attrs[i]));
            }
        }
        out
    }

    /// Returns the sorted hot winning/multipath `Loc-RIB` as an `Arc<[PackedBgpEntry]>`.
    pub fn hot_loc_rib(&mut self) -> Arc<[PackedBgpEntry]> {
        if let Some(cached) = &self.cached_loc_rib {
            return Arc::clone(cached);
        }
        let mut flat = Vec::with_capacity(self.hot_loc_rib_len());
        for (&prefix_id, slot) in &self.hot_winners {
            slot.for_each(prefix_id, |entry| flat.push(entry));
        }
        flat.sort_unstable();
        let arc: Arc<[PackedBgpEntry]> = Arc::from(flat);
        self.cached_loc_rib = Some(Arc::clone(&arc));
        arc
    }

    /// Materializes the best winning hot `Loc-RIB` route per prefix into a
    /// `BTreeMap<IpPrefix, BgpRoute>` suitable for [`BmpOracleDiff::compare`].
    #[must_use]
    pub fn to_bgp_loc_rib(&self) -> BTreeMap<IpPrefix, BgpRoute> {
        let mut out = BTreeMap::new();
        for (&prefix_id, winners) in &self.hot_winners {
            let mut best: Option<PackedBgpEntry> = None;
            winners.for_each(prefix_id, |entry| {
                let is_better = best.is_none_or(|cur| {
                    self.peers.get(entry.peer_nh as usize) < self.peers.get(cur.peer_nh as usize)
                });
                if is_better {
                    best = Some(entry);
                }
            });
            let Some(best) = best else {
                continue;
            };
            let Some(prefix) = self.arena.prefixes.get(prefix_id) else {
                continue;
            };
            let Some(attrs) = self.arena.path_attrs.get(best.attr) else {
                continue;
            };
            let Some(&peer_ip) = self.peers.get(best.peer_nh as usize) else {
                continue;
            };
            let origin_router_id = match peer_ip {
                IpAddr::V4(v4) => v4,
                IpAddr::V6(_) => Ipv4Addr::UNSPECIFIED,
            };
            out.insert(
                prefix,
                BgpRoute {
                    prefix,
                    next_hop: peer_ip,
                    is_ebgp: attrs.is_ebgp,
                    weight: attrs.weight,
                    local_preference: attrs.local_pref,
                    as_path: attrs.as_path.to_vec(),
                    confed_as_path: attrs.confed_as_path.to_vec(),
                    origin: attrs.origin,
                    med: attrs.med,
                    communities: self.arena.path_attrs.reconstruct_communities(attrs),
                    tag: attrs.tag,
                    origin_router_id,
                    peer_ip,
                    locally_originated: attrs.locally_originated,
                    aggregator: attrs.aggregator,
                    color: attrs.color,
                    color2: attrs.color2,
                },
            );
        }
        out
    }

    /// Returns a reference to the backing [`RouteArena`].
    #[must_use]
    pub const fn arena(&self) -> &RouteArena {
        &self.arena
    }

    /// Returns the total bytes occupied by in-memory `Adj-RIB-In` `SoA` segment pages.
    #[must_use]
    pub fn adj_rib_in_bytes(&self) -> usize {
        self.buffer.byte_len()
            + self
                .segments
                .iter()
                .map(|s| s.page.byte_len())
                .sum::<usize>()
    }

    /// Returns the total number of BMP `Adj-RIB-In` route updates ingested.
    #[must_use]
    pub const fn total_ingested_routes(&self) -> usize {
        self.total_ingested
    }

    /// Returns the number of sealed in-memory `SoA` segment pages.
    #[must_use]
    pub const fn segment_count(&self) -> usize {
        self.segments.len()
    }

    /// Returns the number of distinct BMP peers seen.
    #[must_use]
    pub const fn peer_count(&self) -> usize {
        self.peers.len()
    }

    /// Returns the number of winning/multipath entries in the hot `Loc-RIB`.
    #[must_use]
    pub fn hot_loc_rib_len(&self) -> usize {
        self.hot_winners.values().map(WinnerSlot::len).sum()
    }

    /// Returns a [`DataplaneMemoryStats`] summary for this BMP ingestor.
    #[must_use]
    pub fn memory_stats(&self) -> DataplaneMemoryStats {
        let hot_entries = self.hot_loc_rib_len();
        DataplaneMemoryStats {
            unique_prefixes: self.arena.prefixes.len(),
            unique_path_attrs: self.arena.path_attrs.len(),
            unique_next_hop_groups: self.arena.next_hop_groups.len(),
            total_rib_routes: 0,
            total_bmp_routes: self.total_ingested,
            packed_route_bytes: hot_entries * size_of::<PackedBgpEntry>(),
            arena_bytes: self.arena.arena_bytes(),
            compiled_vrf_fibs: 0,
            unique_shared_fibs: 0,
            adj_rib_in_bytes: self.adj_rib_in_bytes(),
            bdd_seed_bytes: 0,
            fdd_arena_bytes: 0,
            factored_index_bytes: FactoredIndexMemoryStats::default(),
            interner_bytes: 0,
            compiled_policy_bytes: 0,
            fork_inherited_prefixes: 0,
            epoch_dirty_recomputations: 0,
            pod_template_fib_hits: 0,
            zone_policy_index_bytes: 0,
        }
    }
}

// ---------------------------------------------------------------------------
// BmpOracleDiff — 3-bucket modeled vs live BMP Loc-RIB comparison
// ---------------------------------------------------------------------------

/// Classification bucket for a discrepancy between modeled and live BMP `Loc-RIB` state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BmpDiscrepancyKind {
    /// Same prefix and peer/path, but policy attributes (`local_pref`, `weight`, `med`,
    /// `communities`, or `tag`) differ — indicates a policy/control-plane model discrepancy.
    ModelDiscrepancy,
    /// Expected modeled route is missing from live BMP, or live traffic failed over to a
    /// different peer/next-hop — indicates operational drift (session down / config drift).
    OperationalDrift,
    /// Prefix exists only in live BMP (unmodeled external announcement) or carries a
    /// different external `as_path`/`origin` — indicates external Internet/upstream variance.
    ExternalVariance,
}

/// Single prefix discrepancy reported by [`BmpOracleDiff::compare`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BmpDiscrepancy {
    /// Canonical prefix where modeled and live BMP `Loc-RIB` differed.
    pub prefix: IpPrefix,
    /// Discrepancy classification bucket.
    pub kind: BmpDiscrepancyKind,
    /// Human-readable explanation of the difference.
    pub detail: String,
}

/// Result of comparing a modeled `Loc-RIB` against a live BMP `Loc-RIB`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BmpOracleDiff {
    /// Number of prefixes matching identically between modeled and live `Loc-RIB`.
    pub matched_prefixes: usize,
    /// Policy/attribute mismatches on shared `(prefix, peer, as_path)`.
    pub model_discrepancies: Vec<BmpDiscrepancy>,
    /// Missing expected routes or peer/next-hop failovers.
    pub operational_drift: Vec<BmpDiscrepancy>,
    /// Unmodeled external announcements or upstream AS-path/origin changes.
    pub external_variance: Vec<BmpDiscrepancy>,
}

impl BmpOracleDiff {
    /// Compares `modeled_loc_rib` against `live_bmp_loc_rib` and classifies every
    /// discrepancy into [`BmpDiscrepancyKind::ModelDiscrepancy`],
    /// [`BmpDiscrepancyKind::OperationalDrift`], or [`BmpDiscrepancyKind::ExternalVariance`].
    #[must_use]
    pub fn compare(
        modeled_loc_rib: &BTreeMap<IpPrefix, BgpRoute>,
        live_bmp_loc_rib: &BTreeMap<IpPrefix, BgpRoute>,
    ) -> Self {
        let mut diff = Self::default();

        for (&raw_prefix, modeled) in modeled_loc_rib {
            let prefix = canonical_prefix(raw_prefix);
            let Some(live) = live_bmp_loc_rib
                .get(&prefix)
                .or_else(|| live_bmp_loc_rib.get(&raw_prefix))
            else {
                diff.operational_drift.push(BmpDiscrepancy {
                    prefix,
                    kind: BmpDiscrepancyKind::OperationalDrift,
                    detail: format!(
                        "modeled route via peer {} missing from live BMP Loc-RIB",
                        modeled.peer_ip
                    ),
                });
                continue;
            };

            if modeled.as_path != live.as_path || modeled.origin != live.origin {
                diff.external_variance.push(BmpDiscrepancy {
                    prefix,
                    kind: BmpDiscrepancyKind::ExternalVariance,
                    detail: format!(
                        "external path variance: modeled as_path={:?} origin={:?}, live as_path={:?} origin={:?}",
                        modeled.as_path, modeled.origin, live.as_path, live.origin
                    ),
                });
            } else if modeled.peer_ip != live.peer_ip || modeled.next_hop != live.next_hop {
                diff.operational_drift.push(BmpDiscrepancy {
                    prefix,
                    kind: BmpDiscrepancyKind::OperationalDrift,
                    detail: format!(
                        "peer/next-hop drift: modeled ({}, {}), live ({}, {})",
                        modeled.peer_ip, modeled.next_hop, live.peer_ip, live.next_hop
                    ),
                });
            } else if modeled.local_preference != live.local_preference
                || modeled.weight != live.weight
                || modeled.med != live.med
                || modeled.communities != live.communities
                || modeled.tag != live.tag
            {
                diff.model_discrepancies.push(BmpDiscrepancy {
                    prefix,
                    kind: BmpDiscrepancyKind::ModelDiscrepancy,
                    detail: format!(
                        "policy attribute mismatch: modeled lp={} med={} weight={} comms={:?}, live lp={} med={} weight={} comms={:?}",
                        modeled.local_preference,
                        modeled.med,
                        modeled.weight,
                        modeled.communities,
                        live.local_preference,
                        live.med,
                        live.weight,
                        live.communities
                    ),
                });
            } else {
                diff.matched_prefixes += 1;
            }
        }

        for (&raw_prefix, live) in live_bmp_loc_rib {
            let prefix = canonical_prefix(raw_prefix);
            if !modeled_loc_rib.contains_key(&prefix) && !modeled_loc_rib.contains_key(&raw_prefix)
            {
                diff.external_variance.push(BmpDiscrepancy {
                    prefix,
                    kind: BmpDiscrepancyKind::ExternalVariance,
                    detail: format!(
                        "unmodeled external prefix received from live peer {} (as_path={:?})",
                        live.peer_ip, live.as_path
                    ),
                });
            }
        }

        diff
    }

    /// Returns `true` when zero discrepancies were found across all three buckets.
    #[must_use]
    pub const fn is_clean(&self) -> bool {
        self.model_discrepancies.is_empty()
            && self.operational_drift.is_empty()
            && self.external_variance.is_empty()
    }

    /// Returns the total number of discrepancies across all three buckets.
    #[must_use]
    pub const fn total_discrepancies(&self) -> usize {
        self.model_discrepancies.len() + self.operational_drift.len() + self.external_variance.len()
    }
}

// ---------------------------------------------------------------------------
// DataplaneMemoryStats
// ---------------------------------------------------------------------------

/// Memory and fallback breakdown for the cached Layer 2 `FactoredSnapshotIndex`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FactoredIndexMemoryStats {
    /// Bytes occupied by the IPv4 `DecTableV4`.
    #[serde(default)]
    pub dec_v4: usize,
    /// Bytes occupied by the IPv6 `DecTableV6`.
    #[serde(default)]
    pub dec_v6: usize,
    /// Bytes occupied by the IPv4 + IPv6 `PolicyApBasis` tables (atoms, bitsets, masks, templates).
    #[serde(default)]
    pub ap_basis: usize,
    /// Total number of policy atomic predicates across IPv4 and IPv6 bases.
    #[serde(default)]
    pub atom_count: usize,
    /// Number of times Layer 2 fell back to Layer 1 (`ApLimitError` / `FddLimitError`).
    #[serde(default)]
    pub factored_fallback_count: usize,
}

/// Deterministic memory & deduplication summary for a `Dataplane` or [`BmpFeedIngestor`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DataplaneMemoryStats {
    /// Unique canonical prefixes interned in [`RouteArena`].
    pub unique_prefixes: usize,
    /// Unique BGP path-attribute vectors interned in [`RouteArena`].
    pub unique_path_attrs: usize,
    /// Unique device-relative ECMP next-hop groups interned in [`RouteArena`].
    pub unique_next_hop_groups: usize,
    /// Total RIB route entries across all devices and VRFs.
    pub total_rib_routes: usize,
    /// Total BMP `Adj-RIB-In` routes ingested.
    pub total_bmp_routes: usize,
    /// Total bytes occupied by packed `12 B` route entry tables.
    pub packed_route_bytes: usize,
    /// Approximate bytes occupied by [`RouteArena`] tables.
    pub arena_bytes: usize,
    /// Number of compiled per-`(device, vrf)` [`crate::VrfFib`] instances.
    pub compiled_vrf_fibs: usize,
    /// Number of distinct [`crate::RelativeVrfFib`] tries shared across compiled FIBs.
    pub unique_shared_fibs: usize,
    /// Total bytes occupied by in-memory BMP `Adj-RIB-In` `SoA` segment pages.
    pub adj_rib_in_bytes: usize,
    /// Total bytes occupied by the cached immutable `BddSeed` shared across worker arenas.
    #[serde(default)]
    pub bdd_seed_bytes: usize,
    /// Total bytes occupied by Layer 3 `FddArena` storage inside the cached factored index.
    #[serde(default)]
    pub fdd_arena_bytes: usize,
    /// Breakdown of bytes, atom count, and Layer 1 fallback count for the cached Layer 2 factored index.
    #[serde(default)]
    pub factored_index_bytes: FactoredIndexMemoryStats,
    /// Approximate bytes occupied by the cached [`crate::DataplaneInterner`].
    #[serde(default)]
    pub interner_bytes: usize,
    /// Approximate bytes occupied by compiled BGP route-policy matchers (`CompiledPolicyStore`).
    #[serde(default)]
    pub compiled_policy_bytes: usize,
    /// Number of canonical prefixes inherited in `O(1)` from a parent [`RouteArena`] on what-if forks.
    #[serde(default)]
    pub fork_inherited_prefixes: usize,
    /// Number of dirty-cone device/protocol recomputations executed during incremental convergence.
    #[serde(default)]
    pub epoch_dirty_recomputations: usize,
    /// Number of [`crate::VrfFib`] compilations satisfied by shared pod / remote-base templates.
    #[serde(default)]
    pub pod_template_fib_hits: usize,
    /// Approximate bytes occupied by cached per-device `ZonePolicyIndex` tables.
    #[serde(default)]
    pub zone_policy_index_bytes: usize,
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use hier_config_ir::{BgpOrigin, IpPrefix, Ipv4Prefix, Ipv6Prefix};

    use super::{BmpFeedIngestor, BmpStoreConfig, WinnerSlot};
    use crate::route_arena::BgpPathAttrs;

    fn sample_attrs(local_pref: u32, med: u32, as_path: &[u32]) -> BgpPathAttrs {
        BgpPathAttrs {
            is_ebgp: true,
            weight: 0,
            local_pref,
            as_path: as_path.to_vec().into_boxed_slice(),
            confed_as_path: Box::new([]),
            origin: BgpOrigin::Igp,
            med,
            communities: Box::new([]),
            ext_communities: Box::new([]),
            tag: None,
            locally_originated: false,
            aggregator: None,
            color: None,
            color2: None,
        }
    }

    #[test]
    fn winner_slot_is_16_bytes_inline() {
        assert_eq!(size_of::<WinnerSlot>(), 16);
    }

    #[test]
    fn bmp_single_path_tie_break_uses_peer_ip_not_ingestion_order() {
        let prefix_v4 = IpPrefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 10, 0, 0), 24).unwrap());
        let prefix_v6 = IpPrefix::V6(
            Ipv6Prefix::new(Ipv6Addr::new(0x2001, 0x0db8, 1, 0, 0, 0, 0, 0), 48).unwrap(),
        );
        let attrs = sample_attrs(100, 10, &[65001, 65002]);

        let mut ingestor = BmpFeedIngestor::new(BmpStoreConfig {
            allow_multipath: false,
            ..BmpStoreConfig::default()
        });

        // Ingest higher peer_ip FIRST, lower peer_ip SECOND.
        let high_v4 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 20));
        let low_v4 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 5));
        ingestor.ingest(high_v4, prefix_v4, attrs.clone()).unwrap();
        ingestor.ingest(low_v4, prefix_v4, attrs.clone()).unwrap();

        let high_v6 = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0x20));
        let low_v6 = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0x05));
        ingestor.ingest(high_v6, prefix_v6, attrs.clone()).unwrap();
        ingestor.ingest(low_v6, prefix_v6, attrs).unwrap();

        assert_eq!(ingestor.hot_loc_rib_len(), 2);
        let loc_rib = ingestor.to_bgp_loc_rib();
        assert_eq!(loc_rib[&prefix_v4].peer_ip, low_v4);
        assert_eq!(loc_rib[&prefix_v6].peer_ip, low_v6);
    }

    #[test]
    fn bmp_multipath_promotes_and_demotes_winner_slot_deterministically() {
        let prefix = IpPrefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 20, 0, 0), 24).unwrap());
        let p_high = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 20));
        let p_low = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 5));
        let p_best = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 30));

        let mut ingestor = BmpFeedIngestor::new(BmpStoreConfig {
            allow_multipath: true,
            ..BmpStoreConfig::default()
        });

        let tied = sample_attrs(100, 10, &[65001]);
        ingestor.ingest(p_high, prefix, tied.clone()).unwrap();
        assert_eq!(ingestor.hot_loc_rib_len(), 1);
        // Same-peer re-ingest stays single inline WinnerSlot::One.
        ingestor.ingest(p_high, prefix, tied.clone()).unwrap();
        assert_eq!(ingestor.hot_loc_rib_len(), 1);

        // Second equal-cost peer promotes to WinnerSlot::Many.
        ingestor.ingest(p_low, prefix, tied).unwrap();
        assert_eq!(ingestor.hot_loc_rib_len(), 2);
        assert_eq!(ingestor.hot_loc_rib().len(), 2);
        // to_bgp_loc_rib picks lowest peer_ip even when p_high was ingested first.
        assert_eq!(ingestor.to_bgp_loc_rib()[&prefix].peer_ip, p_low);

        // Strictly better path demotes WinnerSlot::Many back to WinnerSlot::One.
        let better = sample_attrs(200, 0, &[65001]);
        ingestor.ingest(p_best, prefix, better).unwrap();
        assert_eq!(ingestor.hot_loc_rib_len(), 1);
        assert_eq!(ingestor.to_bgp_loc_rib()[&prefix].peer_ip, p_best);
    }
}
