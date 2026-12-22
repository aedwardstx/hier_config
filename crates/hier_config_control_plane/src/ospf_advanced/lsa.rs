#[cfg(test)]
use super::RibRoute;
use super::{
    BorrowedOspfNextHop, FxHashMap, FxHashSet, IpPrefix, OspfIncomingAdjacency, OspfNextHop,
    OspfRouteEntry, OspfRouteKind, OspfStubProjectionKey, RouteProtocol,
    push_deduped_delta_entries,
};

const MODE_MASK: u16 = 0x0003;
const MODE_EMPTY: u16 = 0;
const MODE_INLINE1: u16 = 1;
pub(super) const MODE_OVERFLOW: u16 = 2;
const KIND_SHIFT: u16 = 2;
const FLAG_NSSA_TYPE7: u16 = 0x0010;
const FLAG_LOCALLY_ORIGINATED: u16 = 0x0020;
const AREA_OR_OV_HI_SHIFT: u16 = 6;
pub(super) const INLINE_MAX_AREA: u32 = 1022;
const OVERFLOW_MAX_IDX: u32 = (1 << 26) - 1;

const NH_MAX_ADJACENCY: u32 = 0x7FFF;
const NH_CONNECTED_BIT: u16 = 0x8000;
const NH_MAX_CONNECTED: u32 = 0x7FFD;
const NH_DISCARD: u16 = 0xFFFE;

/// Prefix-count threshold below which each node uses a dense `Vec<CompactOspfEntry>`
/// indexed directly by interned `prefix_id`, eliminating `HashMap` overhead.
pub(super) const DENSE_TABLE_MAX_PREFIXES: usize = 65_536;

const fn low_u16(v: u32) -> u16 {
    let [b0, b1, _, _] = v.to_le_bytes();
    u16::from_le_bytes([b0, b1])
}

const fn split_u32_to_u16s(v: u32) -> (u16, u16) {
    let [b0, b1, b2, b3] = v.to_le_bytes();
    (u16::from_le_bytes([b0, b1]), u16::from_le_bytes([b2, b3]))
}

const fn encode_inline_area(area: u32) -> Option<u16> {
    if area <= INLINE_MAX_AREA {
        Some(low_u16(area))
    } else {
        None
    }
}

pub(super) const fn encode_inline_next_hop(nh: &OspfNextHop) -> Option<u16> {
    match nh {
        OspfNextHop::Adjacency(adj_idx) if *adj_idx <= NH_MAX_ADJACENCY => Some(low_u16(*adj_idx)),
        OspfNextHop::Connected(conn_id) if *conn_id <= NH_MAX_CONNECTED => {
            Some(low_u16(*conn_id) | NH_CONNECTED_BIT)
        }
        OspfNextHop::Discard => Some(NH_DISCARD),
        OspfNextHop::Adjacency(_) | OspfNextHop::Connected(_) | OspfNextHop::Other(_) => None,
    }
}

pub(super) fn decode_inline_next_hop(code: u16) -> OspfNextHop {
    if code == NH_DISCARD {
        OspfNextHop::Discard
    } else if (code & NH_CONNECTED_BIT) != 0 {
        OspfNextHop::Connected(u32::from(code & 0x7FFF))
    } else {
        OspfNextHop::Adjacency(u32::from(code))
    }
}

/// 8-byte inline-1 OSPF table slot with lossless overflow fallback.
///
/// Packs the common single-next-hop case (`area <= 1022`, `forwarder_cost == 0`,
/// single compact next-hop) into 8 bytes with zero heap allocations:
/// - `cost: u32`
/// - `nh_or_ov_lo: u16` (inline `nh_code` when `MODE_INLINE1`, or low 16 bits of
///   overflow index when `MODE_OVERFLOW`)
/// - `meta: u16` (`mode: 2`, `kind: 2`, `nssa_type7: 1`, `locally_originated: 1`,
///   and 10-bit `area` when `MODE_INLINE1` or high 10 bits of overflow index when
///   `MODE_OVERFLOW`, addressing up to `2^26` overflow buckets).
///
/// Cases with 2+ ECMP next-hops, `forwarder_cost != 0`, `area >= 1023`, wide
/// next-hop indices, or `OspfNextHop::Other` redistributed routes spill cleanly
/// into the owning table's `overflow` vector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct CompactOspfEntry {
    pub(super) cost: u32,
    pub(super) nh_or_ov_lo: u16,
    pub(super) meta: u16,
}

const _: () = assert!(size_of::<CompactOspfEntry>() == 8);
const _: () = assert!(align_of::<CompactOspfEntry>() == 4);

impl CompactOspfEntry {
    const EMPTY: Self = Self {
        cost: 0,
        nh_or_ov_lo: 0,
        meta: MODE_EMPTY,
    };

    pub(super) const fn make_meta(
        mode: u16,
        kind: OspfRouteKind,
        nssa_type7: bool,
        locally_originated: bool,
        upper10: u16,
    ) -> u16 {
        (mode & MODE_MASK)
            | (kind.to_bits() << KIND_SHIFT)
            | if nssa_type7 { FLAG_NSSA_TYPE7 } else { 0 }
            | if locally_originated {
                FLAG_LOCALLY_ORIGINATED
            } else {
                0
            }
            | (upper10 << AREA_OR_OV_HI_SHIFT)
    }

    pub(super) const fn mode(self) -> u16 {
        self.meta & MODE_MASK
    }

    pub(super) const fn is_empty(self) -> bool {
        self.mode() == MODE_EMPTY
    }

    pub(super) const fn is_overflow(self) -> bool {
        self.mode() == MODE_OVERFLOW
    }

    pub(super) const fn inline_nh(self) -> u16 {
        debug_assert!(self.mode() == MODE_INLINE1);
        self.nh_or_ov_lo
    }

    pub(super) const fn kind(self) -> OspfRouteKind {
        OspfRouteKind::from_bits(self.meta >> KIND_SHIFT)
    }

    pub(super) const fn nssa_type7(self) -> bool {
        (self.meta & FLAG_NSSA_TYPE7) != 0
    }

    pub(super) const fn locally_originated(self) -> bool {
        (self.meta & FLAG_LOCALLY_ORIGINATED) != 0
    }

    pub(super) fn inline_area(self) -> u32 {
        debug_assert_eq!(self.mode(), MODE_INLINE1);
        u32::from(self.meta >> AREA_OR_OV_HI_SHIFT)
    }

    pub(super) fn overflow_idx_u32(self) -> u32 {
        debug_assert!(self.is_overflow());
        u32::from(self.nh_or_ov_lo) | (u32::from(self.meta >> AREA_OR_OV_HI_SHIFT) << 16)
    }

    pub(super) fn overflow_idx(self) -> usize {
        self.overflow_idx_u32() as usize
    }

    pub(super) fn forwarder_cost(self, overflow: &[Vec<OspfRouteEntry>]) -> u32 {
        if self.is_overflow() {
            overflow[self.overflow_idx()]
                .first()
                .map_or(0, |r| r.forwarder_cost)
        } else {
            0
        }
    }

    pub(super) const fn new_inline(
        area: u16,
        cost: u32,
        kind: OspfRouteKind,
        nssa_type7: bool,
        locally_originated: bool,
        nh_code: u16,
    ) -> Self {
        Self {
            cost,
            nh_or_ov_lo: nh_code,
            meta: Self::make_meta(MODE_INLINE1, kind, nssa_type7, locally_originated, area),
        }
    }

    pub(super) const fn new_overflow(first: &OspfRouteEntry, ov_idx: u32) -> Self {
        debug_assert!(ov_idx <= OVERFLOW_MAX_IDX);
        let (ov_lo, ov_hi) = split_u32_to_u16s(ov_idx);
        Self {
            cost: first.cost,
            nh_or_ov_lo: ov_lo,
            meta: Self::make_meta(
                MODE_OVERFLOW,
                first.kind,
                first.nssa_type7,
                first.locally_originated,
                ov_hi,
            ),
        }
    }

    pub(super) fn to_inline_route(self) -> OspfRouteEntry {
        debug_assert_eq!(self.mode(), MODE_INLINE1);
        OspfRouteEntry {
            area: self.inline_area(),
            cost: self.cost,
            forwarder_cost: 0,
            next_hop: decode_inline_next_hop(self.inline_nh()),
            kind: self.kind(),
            nssa_type7: self.nssa_type7(),
            locally_originated: self.locally_originated(),
        }
    }

    pub(super) fn expand_inline(self) -> Vec<OspfRouteEntry> {
        let mut out = Vec::with_capacity(2);
        out.push(self.to_inline_route());
        out
    }

    pub(super) fn try_pack_inline(entries: &[OspfRouteEntry]) -> Option<Self> {
        if entries.len() != 1 {
            return None;
        }
        OspfTable::try_single_inline(&entries[0])
    }
}

/// Copyable, next-hop-free route tuple carried in Bellman-Ford frontier deltas.
///
/// Uses an interned `prefix_id` so each delta entry is only 20 bytes and
/// deduplicated per prefix across ECMP paths.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct OspfDeltaRoute {
    pub(super) prefix_id: u32,
    pub(super) area: u32,
    pub(super) cost: u32,
    pub(super) forwarder_cost: u32,
    pub(super) kind: OspfRouteKind,
    pub(super) nssa_type7: bool,
    pub(super) locally_originated: bool,
}

impl OspfDeltaRoute {
    pub(super) const fn from_entry(prefix_id: u32, entry: &OspfRouteEntry) -> Self {
        Self {
            prefix_id,
            area: entry.area,
            cost: entry.cost,
            forwarder_cost: entry.forwarder_cost,
            kind: entry.kind,
            nssa_type7: entry.nssa_type7,
            locally_originated: entry.locally_originated,
        }
    }

    pub(super) fn from_inline(prefix_id: u32, entry: CompactOspfEntry) -> Self {
        Self {
            prefix_id,
            area: entry.inline_area(),
            cost: entry.cost,
            forwarder_cost: 0,
            kind: entry.kind(),
            nssa_type7: entry.nssa_type7(),
            locally_originated: entry.locally_originated(),
        }
    }
}

#[derive(Debug, Clone)]
enum DirtyPrefixStorage {
    Dense { words: Vec<u64>, any_set: bool },
    Sparse(FxHashSet<u32>),
}

/// Compact per-node dirty-`prefix_id` bitset used during OSPF frontier propagation.
///
/// Uses a dense `Vec<u64>` of length `num_prefixes.div_ceil(64)` when
/// `num_prefixes <= DENSE_TABLE_MAX_PREFIXES` (`O(1)`, zero-allocation bit set
/// with automatic per-prefix deduplication), and falls back to `FxHashSet<u32>`
/// for sparse topologies with >65,536 unique prefixes.
#[derive(Debug, Clone)]
pub(super) struct DirtyPrefixBitset {
    storage: DirtyPrefixStorage,
}

impl DirtyPrefixBitset {
    pub(super) fn new(num_prefixes: usize) -> Self {
        if num_prefixes <= DENSE_TABLE_MAX_PREFIXES {
            Self {
                storage: DirtyPrefixStorage::Dense {
                    words: vec![0u64; num_prefixes.div_ceil(64)],
                    any_set: false,
                },
            }
        } else {
            Self {
                storage: DirtyPrefixStorage::Sparse(FxHashSet::default()),
            }
        }
    }

    #[inline]
    pub(super) fn insert(&mut self, prefix_id: u32) {
        match &mut self.storage {
            DirtyPrefixStorage::Dense { words, any_set } => {
                let idx = (prefix_id as usize) >> 6;
                let bit = 1u64 << ((prefix_id as usize) & 63);
                if let Some(word) = words.get_mut(idx) {
                    *word |= bit;
                    *any_set = true;
                }
            }
            DirtyPrefixStorage::Sparse(set) => {
                set.insert(prefix_id);
            }
        }
    }

    pub(super) fn drain_set_bits(&mut self, mut f: impl FnMut(u32)) {
        match &mut self.storage {
            DirtyPrefixStorage::Dense { words, any_set } => {
                if !*any_set {
                    return;
                }
                for (word_idx, word) in words.iter_mut().enumerate() {
                    let mut w = *word;
                    if w == 0 {
                        continue;
                    }
                    *word = 0;
                    let base = word_idx << 6;
                    while w != 0 {
                        let tz = w.trailing_zeros() as usize;
                        f(u32::try_from(base + tz).unwrap_or(u32::MAX));
                        w &= w - 1;
                    }
                }
                *any_set = false;
            }
            DirtyPrefixStorage::Sparse(set) => {
                for prefix_id in set.drain() {
                    f(prefix_id);
                }
            }
        }
    }
}

/// Compact Compressed Sparse Row (CSR) frontier buffer for per-node OSPF deltas.
///
/// Stores all active nodes' deduplicated [`OspfDeltaRoute`]s in a single flat
/// `Vec` indexed by `offsets[node_idx]..offsets[node_idx + 1]`, eliminating
/// `num_nodes` separate `Vec` allocations and freeing all delta memory in one
/// deallocation when propagation exits.
#[derive(Debug)]
pub(super) struct OspfDeltaCsr {
    pub(super) offsets: Vec<usize>,
    pub(super) routes: Vec<OspfDeltaRoute>,
}

impl OspfDeltaCsr {
    pub(super) fn new(num_nodes: usize) -> Self {
        Self {
            offsets: vec![0; num_nodes + 1],
            routes: Vec::new(),
        }
    }

    #[inline]
    pub(super) const fn is_empty(&self) -> bool {
        self.routes.is_empty()
    }

    #[inline]
    pub(super) fn node_slice(&self, node_idx: usize) -> &[OspfDeltaRoute] {
        let start = self.offsets[node_idx];
        let end = self.offsets[node_idx + 1];
        &self.routes[start..end]
    }

    pub(super) fn materialize_from_dirty(
        &mut self,
        tables: &[OspfTable],
        dirty_bits: &mut [DirtyPrefixBitset],
    ) {
        self.routes.clear();
        self.offsets[0] = 0;
        for (node_idx, (table, dirty)) in tables.iter().zip(dirty_bits.iter_mut()).enumerate() {
            dirty.drain_set_bits(|prefix_id| {
                table.push_deduped_delta(&mut self.routes, prefix_id);
            });
            self.offsets[node_idx + 1] = self.routes.len();
        }
    }
}

#[derive(Debug, Clone)]
pub(super) enum OspfTableStorage {
    Dense {
        entries: Vec<CompactOspfEntry>,
        len: usize,
    },
    Sparse(FxHashMap<u32, CompactOspfEntry>),
    /// Virtual projection of a degree-1 pure stub router from `tables[meta.parent_idx]`.
    StubOf {
        meta: OspfStubProjectionKey,
        /// Sorted `(prefix_id, best_local_intra_cost)` for locally originated connected routes.
        local_routes: Box<[(u32, u32)]>,
    },
}

/// Compact per-node OSPF route table indexed by interned `prefix_id: u32`.
///
/// Uses a dense `Vec<CompactOspfEntry>` when `num_prefixes <= 65_536` (zero
/// `HashMap` overhead), falls back to `FxHashMap<u32, CompactOspfEntry>` for
/// sparse topologies with >65,536 unique prefixes, and uses [`OspfTableStorage::StubOf`]
/// (~48 B) for folded degree-1 stub routers.
#[derive(Debug, Clone)]
pub(super) struct OspfTable {
    pub(super) storage: OspfTableStorage,
    pub(super) overflow: Vec<Vec<OspfRouteEntry>>,
}

impl OspfTable {
    pub(super) const fn empty() -> Self {
        Self {
            storage: OspfTableStorage::Dense {
                entries: Vec::new(),
                len: 0,
            },
            overflow: Vec::new(),
        }
    }

    pub(super) const fn is_stub(&self) -> bool {
        matches!(self.storage, OspfTableStorage::StubOf { .. })
    }

    pub(super) const fn stub_parent_idx(&self) -> Option<usize> {
        match self.storage {
            OspfTableStorage::StubOf { meta, .. } => Some(meta.parent_idx),
            OspfTableStorage::Dense { .. } | OspfTableStorage::Sparse(_) => None,
        }
    }

    pub(super) fn reset_for_stub(
        &mut self,
        meta: OspfStubProjectionKey,
        local_routes: Box<[(u32, u32)]>,
    ) {
        self.overflow.clear();
        self.overflow.shrink_to_fit();
        self.storage = OspfTableStorage::StubOf { meta, local_routes };
    }

    pub(super) fn reset_for_prefix_count(&mut self, num_prefixes: usize) {
        self.overflow.clear();
        if num_prefixes <= DENSE_TABLE_MAX_PREFIXES {
            if let OspfTableStorage::Dense { entries, len } = &mut self.storage {
                entries.fill(CompactOspfEntry::EMPTY);
                entries.resize(num_prefixes, CompactOspfEntry::EMPTY);
                *len = 0;
            } else {
                self.storage = OspfTableStorage::Dense {
                    entries: vec![CompactOspfEntry::EMPTY; num_prefixes],
                    len: 0,
                };
            }
        } else if let OspfTableStorage::Sparse(map) = &mut self.storage {
            map.clear();
        } else {
            self.storage = OspfTableStorage::Sparse(FxHashMap::default());
        }
    }

    pub(super) fn len(&self) -> usize {
        match &self.storage {
            OspfTableStorage::Dense { len, .. } => *len,
            OspfTableStorage::Sparse(map) => map.len(),
            OspfTableStorage::StubOf { .. } => 0,
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub(super) fn get(&self, prefix_id: u32) -> Option<CompactOspfEntry> {
        match &self.storage {
            OspfTableStorage::Dense { entries, .. } => entries
                .get(prefix_id as usize)
                .copied()
                .filter(|e| !e.is_empty()),
            OspfTableStorage::Sparse(map) => map.get(&prefix_id).copied(),
            OspfTableStorage::StubOf { .. } => None,
        }
    }

    pub(super) fn push_deduped_delta(&self, dst_delta: &mut Vec<OspfDeltaRoute>, prefix_id: u32) {
        let Some(entry) = self.get(prefix_id) else {
            return;
        };
        if entry.is_overflow() {
            push_deduped_delta_entries(dst_delta, prefix_id, &self.overflow[entry.overflow_idx()]);
        } else {
            dst_delta.push(OspfDeltaRoute::from_inline(prefix_id, entry));
        }
    }

    pub(super) fn try_single_inline(route: &OspfRouteEntry) -> Option<CompactOspfEntry> {
        if route.forwarder_cost != 0 {
            return None;
        }
        let area = encode_inline_area(route.area)?;
        let nh_code = encode_inline_next_hop(&route.next_hop)?;
        Some(CompactOspfEntry::new_inline(
            area,
            route.cost,
            route.kind,
            route.nssa_type7,
            route.locally_originated,
            nh_code,
        ))
    }

    pub(super) fn push_overflow_vec(
        overflow: &mut Vec<Vec<OspfRouteEntry>>,
        routes: Vec<OspfRouteEntry>,
    ) -> CompactOspfEntry {
        let ov_idx = u32::try_from(overflow.len()).unwrap_or(OVERFLOW_MAX_IDX);
        let compact = CompactOspfEntry::new_overflow(&routes[0], ov_idx);
        overflow.push(routes);
        compact
    }

    pub(super) fn make_entry_for_route(
        overflow: &mut Vec<Vec<OspfRouteEntry>>,
        route: OspfRouteEntry,
    ) -> CompactOspfEntry {
        Self::try_single_inline(&route)
            .unwrap_or_else(|| Self::push_overflow_vec(overflow, vec![route]))
    }

    pub(super) fn spill_and_push(
        slot: &mut CompactOspfEntry,
        overflow: &mut Vec<Vec<OspfRouteEntry>>,
        route: OspfRouteEntry,
    ) {
        let mut vec = slot.expand_inline();
        vec.push(route);
        *slot = Self::push_overflow_vec(overflow, vec);
    }

    pub(super) fn replace_slot_with_route(
        slot: &mut CompactOspfEntry,
        overflow: &mut Vec<Vec<OspfRouteEntry>>,
        route: OspfRouteEntry,
    ) {
        if let Some(inline) = Self::try_single_inline(&route) {
            if slot.is_overflow() {
                overflow[slot.overflow_idx()].clear();
            }
            *slot = inline;
        } else if slot.is_overflow() {
            let ov_idx_u32 = slot.overflow_idx_u32();
            let bucket = &mut overflow[ov_idx_u32 as usize];
            bucket.clear();
            *slot = CompactOspfEntry::new_overflow(&route, ov_idx_u32);
            bucket.push(route);
        } else {
            *slot = Self::push_overflow_vec(overflow, vec![route]);
        }
    }

    pub(super) fn upsert_slot<T>(
        &mut self,
        prefix_id: u32,
        payload: T,
        on_vacant: impl FnOnce(&mut Vec<Vec<OspfRouteEntry>>, T) -> CompactOspfEntry,
        on_occupied: impl FnOnce(&mut CompactOspfEntry, &mut Vec<Vec<OspfRouteEntry>>, T) -> bool,
    ) -> bool {
        let (storage, overflow) = (&mut self.storage, &mut self.overflow);
        match storage {
            OspfTableStorage::Dense { entries, len } => {
                let slot = &mut entries[prefix_id as usize];
                if slot.is_empty() {
                    *slot = on_vacant(overflow, payload);
                    *len += 1;
                    return true;
                }
                on_occupied(slot, overflow, payload)
            }
            OspfTableStorage::Sparse(map) => match map.entry(prefix_id) {
                std::collections::hash_map::Entry::Vacant(vacant) => {
                    vacant.insert(on_vacant(overflow, payload));
                    true
                }
                std::collections::hash_map::Entry::Occupied(mut occupied) => {
                    on_occupied(occupied.get_mut(), overflow, payload)
                }
            },
            OspfTableStorage::StubOf { .. } => false,
        }
    }

    pub(super) fn insert_candidate(&mut self, prefix_id: u32, route: OspfRouteEntry) -> bool {
        self.upsert_slot(
            prefix_id,
            route,
            Self::make_entry_for_route,
            Self::merge_candidate_into_occupied,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn merge_ranked_into_slot<P>(
        slot: &mut CompactOspfEntry,
        overflow: &mut Vec<Vec<OspfRouteEntry>>,
        kind: OspfRouteKind,
        cost: u32,
        forwarder_cost: u32,
        payload: P,
        is_dup_overflow: impl FnOnce(&[OspfRouteEntry], &P) -> bool,
        is_dup_inline: impl FnOnce(CompactOspfEntry, &P) -> bool,
        make_route: impl FnOnce(P) -> OspfRouteEntry,
    ) -> bool {
        let cmp = (kind, cost)
            .cmp(&(slot.kind(), slot.cost))
            .then_with(|| forwarder_cost.cmp(&slot.forwarder_cost(overflow)));
        match cmp {
            std::cmp::Ordering::Greater => false,
            std::cmp::Ordering::Less => {
                Self::replace_slot_with_route(slot, overflow, make_route(payload));
                true
            }
            std::cmp::Ordering::Equal => {
                if slot.is_overflow() {
                    let entries = &mut overflow[slot.overflow_idx()];
                    if is_dup_overflow(entries, &payload) {
                        return false;
                    }
                    entries.push(make_route(payload));
                    return true;
                }
                if is_dup_inline(*slot, &payload) {
                    return false;
                }
                Self::spill_and_push(slot, overflow, make_route(payload));
                true
            }
        }
    }

    pub(super) fn merge_candidate_into_occupied(
        slot: &mut CompactOspfEntry,
        overflow: &mut Vec<Vec<OspfRouteEntry>>,
        route: OspfRouteEntry,
    ) -> bool {
        let (kind, cost, fc) = (route.kind, route.cost, route.forwarder_cost);
        Self::merge_ranked_into_slot(
            slot,
            overflow,
            kind,
            cost,
            fc,
            route,
            <[OspfRouteEntry]>::contains,
            |s, r| {
                r.forwarder_cost == 0
                    && s.inline_area() == r.area
                    && s.nssa_type7() == r.nssa_type7
                    && s.locally_originated() == r.locally_originated
                    && encode_inline_next_hop(&r.next_hop) == Some(s.inline_nh())
            },
            |r| r,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn insert_propagated_candidate(
        &mut self,
        in_edges: &[OspfIncomingAdjacency],
        prefix_id: u32,
        area: u32,
        kind: OspfRouteKind,
        cost: u32,
        forwarder_cost: u32,
        nssa_type7: bool,
        adj_idx: u32,
    ) -> bool {
        let make_route = |()| OspfRouteEntry {
            area,
            cost,
            forwarder_cost,
            next_hop: OspfNextHop::Adjacency(adj_idx),
            kind,
            nssa_type7,
            locally_originated: false,
        };
        let same_adj = |existing_idx: u32| {
            existing_idx == adj_idx || {
                let (e, c) = (
                    &in_edges[existing_idx as usize],
                    &in_edges[adj_idx as usize],
                );
                e.peer_ip == c.peer_ip && e.egress_iface.as_ref() == c.egress_iface.as_ref()
            }
        };
        self.upsert_slot(
            prefix_id,
            (),
            |overflow, ()| {
                if forwarder_cost == 0
                    && adj_idx <= NH_MAX_ADJACENCY
                    && let Some(area_u16) = encode_inline_area(area)
                {
                    CompactOspfEntry::new_inline(
                        area_u16,
                        cost,
                        kind,
                        nssa_type7,
                        false,
                        low_u16(adj_idx),
                    )
                } else {
                    Self::push_overflow_vec(overflow, vec![make_route(())])
                }
            },
            |slot, overflow, ()| {
                Self::merge_ranked_into_slot(
                    slot,
                    overflow,
                    kind,
                    cost,
                    forwarder_cost,
                    (),
                    |entries, ()| {
                        entries.iter().any(|existing| {
                            !existing.locally_originated
                                && existing.area == area
                                && existing.nssa_type7 == nssa_type7
                                && matches!(
                                    existing.next_hop,
                                    OspfNextHop::Adjacency(idx) if same_adj(idx)
                                )
                        })
                    },
                    |s, ()| {
                        !s.locally_originated()
                            && forwarder_cost == 0
                            && s.inline_area() == area
                            && s.nssa_type7() == nssa_type7
                            && s.inline_nh() < NH_CONNECTED_BIT
                            && same_adj(u32::from(s.inline_nh()))
                    },
                    make_route,
                )
            },
        )
    }

    pub(super) fn append_unfiltered(&mut self, prefix_id: u32, routes: Vec<OspfRouteEntry>) {
        if routes.is_empty() {
            return;
        }
        let _ = self.upsert_slot(
            prefix_id,
            routes,
            |overflow, routes| {
                CompactOspfEntry::try_pack_inline(&routes)
                    .unwrap_or_else(|| Self::push_overflow_vec(overflow, routes))
            },
            |slot, overflow, routes| {
                if slot.is_overflow() {
                    overflow[slot.overflow_idx()].extend(routes);
                } else {
                    let mut vec = slot.expand_inline();
                    vec.extend(routes);
                    *slot = Self::push_overflow_vec(overflow, vec);
                }
                true
            },
        );
    }

    pub(super) fn sort_and_dedup(&mut self) {
        if self.overflow.is_empty() {
            return;
        }
        let (storage, overflow) = (&mut self.storage, &mut self.overflow);
        let mut dedup_slot = |slot: &mut CompactOspfEntry| {
            if !slot.is_overflow() {
                return;
            }
            let ov_idx_u32 = slot.overflow_idx_u32();
            let entries = &mut overflow[ov_idx_u32 as usize];
            if entries.len() > 1 {
                entries.sort();
                entries.dedup();
            }
            if let Some(packed) = CompactOspfEntry::try_pack_inline(entries) {
                *slot = packed;
                entries.clear();
            } else if let Some(best) = entries
                .iter()
                .min_by_key(|r| (r.kind, r.cost, r.forwarder_cost))
            {
                *slot = CompactOspfEntry::new_overflow(best, ov_idx_u32);
            }
            entries.shrink_to_fit();
        };
        match storage {
            OspfTableStorage::Dense { entries, .. } => {
                let mut overflow_indices = Vec::new();
                hier_config_simd::for_each_eq_u16_key_simd(
                    entries,
                    MODE_OVERFLOW,
                    |e| e.meta & MODE_MASK,
                    |idx| overflow_indices.push(idx),
                );
                for idx in overflow_indices {
                    dedup_slot(&mut entries[idx]);
                }
            }
            OspfTableStorage::Sparse(map) => {
                for slot in map.values_mut() {
                    dedup_slot(slot);
                }
            }
            OspfTableStorage::StubOf { .. } => {}
        }
    }

    pub(super) fn for_each_occupied(&self, mut f: impl FnMut(u32, CompactOspfEntry)) {
        match &self.storage {
            OspfTableStorage::Dense { entries, .. } => {
                hier_config_simd::for_each_ne_u16_key_simd(
                    entries,
                    MODE_EMPTY,
                    |e| e.meta & MODE_MASK,
                    |idx| {
                        f(u32::try_from(idx).unwrap_or(u32::MAX), entries[idx]);
                    },
                );
            }
            OspfTableStorage::Sparse(map) => {
                for (&prefix_id, &entry) in map {
                    f(prefix_id, entry);
                }
            }
            OspfTableStorage::StubOf { .. } => {}
        }
    }

    pub(super) fn for_each_non_local_route<'a>(
        &'a self,
        mut f: impl FnMut(u32, RouteProtocol, u32, BorrowedOspfNextHop<'a>),
    ) {
        self.for_each_occupied(|prefix_id, entry| {
            if entry.is_overflow() {
                for r in &self.overflow[entry.overflow_idx()] {
                    if r.locally_originated {
                        continue;
                    }
                    let nh = match &r.next_hop {
                        OspfNextHop::Adjacency(adj_idx) => {
                            BorrowedOspfNextHop::Adjacency(*adj_idx as usize)
                        }
                        OspfNextHop::Connected(_) | OspfNextHop::Discard => {
                            BorrowedOspfNextHop::Discard
                        }
                        OspfNextHop::Other(rib_nh) => BorrowedOspfNextHop::Other(rib_nh),
                    };
                    f(prefix_id, r.kind.to_route_protocol(), r.cost, nh);
                }
            } else if !entry.locally_originated() {
                let nh_code = entry.inline_nh();
                let nh = if nh_code < NH_CONNECTED_BIT {
                    BorrowedOspfNextHop::Adjacency(usize::from(nh_code))
                } else {
                    BorrowedOspfNextHop::Discard
                };
                f(prefix_id, entry.kind().to_route_protocol(), entry.cost, nh);
            }
        });
    }

    #[cfg(test)]
    pub(super) fn append_rib_routes(
        &self,
        prefixes: &[IpPrefix],
        incoming_edges: &[OspfIncomingAdjacency],
        internal_ad: u8,
        external_ad: u8,
        bucket: &mut Vec<RibRoute>,
    ) {
        self.for_each_non_local_route(|prefix_id, protocol, metric, nh| {
            let admin_distance = match protocol {
                RouteProtocol::OspfE1 | RouteProtocol::OspfE2 => external_ad,
                _ => internal_ad,
            };
            bucket.push(RibRoute {
                prefix: prefixes[prefix_id as usize],
                protocol,
                admin_distance,
                metric,
                next_hop: nh.to_rib_next_hop(incoming_edges),
                tag: None,
            });
        });
    }
}

const fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

fn hash_compact_entry_routes(
    entry: CompactOspfEntry,
    overflow: &[Vec<OspfRouteEntry>],
    hasher: &mut rustc_hash::FxHasher,
) {
    use std::hash::Hash;

    if entry.is_overflow() {
        let entries = &overflow[entry.overflow_idx()];
        entries.len().hash(hasher);
        for r in entries {
            r.hash(hasher);
        }
    } else {
        1usize.hash(hasher);
        entry.to_inline_route().hash(hasher);
    }
}

fn hash_128(
    seed2: u64,
    f1: impl FnOnce(&mut rustc_hash::FxHasher),
    f2: impl FnOnce(&mut rustc_hash::FxHasher),
) -> u128 {
    use std::hash::{Hash, Hasher};

    let mut h1 = rustc_hash::FxHasher::default();
    f1(&mut h1);
    let mut h2 = rustc_hash::FxHasher::default();
    seed2.hash(&mut h2);
    f2(&mut h2);
    (u128::from(splitmix64(h2.finish())) << 64) | u128::from(splitmix64(h1.finish()))
}

fn hash_ospf_table_entry(
    prefix: IpPrefix,
    entry: CompactOspfEntry,
    overflow: &[Vec<OspfRouteEntry>],
) -> u128 {
    use std::hash::Hash;

    hash_128(
        0x517c_c1b7_2722_0a95_u64,
        |h| {
            prefix.hash(h);
            hash_compact_entry_routes(entry, overflow, h);
        },
        |h| {
            hash_compact_entry_routes(entry, overflow, h);
            prefix.hash(h);
        },
    )
}

pub(super) fn fingerprint_ospf_table(table: &OspfTable, prefixes: &[IpPrefix]) -> (usize, u128) {
    let mut acc: u128 = 0;
    table.for_each_occupied(|prefix_id, entry| {
        let prefix = prefixes[prefix_id as usize];
        acc = acc.wrapping_add(hash_ospf_table_entry(prefix, entry, &table.overflow));
    });
    (table.len(), acc)
}

pub(super) fn hash_dynamic_route(
    node_idx: usize,
    prefix: IpPrefix,
    entry: &OspfRouteEntry,
) -> u128 {
    use std::hash::Hash;

    hash_128(
        0x9e37_79b9_7f4a_7c15_u64,
        |h| {
            node_idx.hash(h);
            prefix.hash(h);
            entry.hash(h);
        },
        |h| {
            entry.hash(h);
            prefix.hash(h);
            node_idx.hash(h);
        },
    )
}
