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

use crate::control_plane::BgpRoute;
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
    hot_winners: FxHashMap<PrefixId, Vec<PackedBgpEntry>>,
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
        let entry = PackedBgpEntry {
            prefix: prefix_id,
            attr: attr_id,
            peer_nh: peer_id,
        };
        let Some(existing) = self.hot_winners.get_mut(&prefix_id) else {
            self.hot_winners.insert(prefix_id, vec![entry]);
            return;
        };
        let Some(incumbent) = existing.first().copied() else {
            existing.push(entry);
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
                existing.clear();
                existing.push(entry);
            }
            Ordering::Equal => {
                if self.config.allow_multipath {
                    if let Some(slot) = existing.iter_mut().find(|e| e.peer_nh == peer_id) {
                        *slot = entry;
                    } else {
                        existing.push(entry);
                    }
                } else if peer_id <= incumbent.peer_nh {
                    existing.clear();
                    existing.push(entry);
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
        let mut flat: Vec<PackedBgpEntry> = self
            .hot_winners
            .values()
            .flat_map(|v| v.iter().copied())
            .collect();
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
            let Some(best) = winners.iter().min_by_key(|e| e.peer_nh) else {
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
        self.hot_winners.values().map(Vec::len).sum()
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

/// Deterministic memory & deduplication summary for a [`crate::Dataplane`] or [`BmpFeedIngestor`].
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
}
