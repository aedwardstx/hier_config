//! Advanced OSPF control-plane propagation engine.
//!
//! Supports:
//! - Intra-area, inter-area (Type-3), Type-1 external (`OspfE1`), and Type-2
//!   external (`OspfE2`) LSA propagation and RFC 2328 §16.4 preference ranking
//! - Stub, totally-stubby, NSSA, and totally-NSSA area filtering, automatic ABR
//!   default route origination, NSSA Type-7 -> Type-5 translation, and
//!   `area <id> nssa no-redistribution`
//! - `default-information originate [always] [metric <m>] [metric-type 1|2] [route-map <rm>]`
//! - `max-metric router-lsa` (RFC 3137 transit cost `65535`)
//! - Per-interface `OspfNetworkType` (`/32` loopback advertisement unless `PointToPoint`)
//! - Redistribution of connected, static, and BGP routes with route-policy filtering

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use hier_config_ir::vrf_leak::OspfAreaRange;
use hier_config_ir::{
    DEFAULT_OSPF_PRIORITY, DEFAULT_VRF, IpPrefix, Ipv4Prefix, NeutralConfig, NeutralInterface,
    OspfAdvancedConfig, OspfAreaType, OspfExternalMetricType, OspfNetworkType, OspfProcess,
    OspfRedistributePolicy, OspfRedistributeSource, RoutePolicyContext, RouteSourceProtocol,
    evaluate_route_policy_with_acls, infer_ospf_router_id_for_process, is_loopback_interface_name,
};
use hier_config_topology::{NetworkSnapshot, SynthesizedTopology};
use rustc_hash::{FxHashMap, FxHashSet};
use serde::{Deserialize, Serialize};

use crate::rib::{OSPF_ADMIN_DISTANCE, RibNextHop, RibRoute, RouteProtocol, VrfRib};

/// RFC 3137 `max-metric router-lsa` transit cost.
pub const OSPF_MAX_METRIC_COST: u32 = 65_535;

/// RFC 3137 §3 / Cisco IOS default metric for `max-metric router-lsa summary-lsa` (`0xFF0000`).
pub const OSPF_MAX_METRIC_SUMMARY_LSA_DEFAULT: u32 = 16_711_680;

/// RFC 3137 §3 / Cisco IOS default metric for `max-metric router-lsa external-lsa` (`0xFF0000`).
pub const OSPF_MAX_METRIC_EXTERNAL_LSA_DEFAULT: u32 = 16_711_680;

/// RFC 3137 / Cisco IOS `max-metric router-lsa` cost inflation options.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct OspfMaxMetricOptions {
    /// Whether `max-metric router-lsa` transit link inflation (`65535`) is active.
    pub router_lsa: bool,
    /// Whether `include-stub` also inflates locally originated stub networks to `65535`.
    pub include_stub: bool,
    /// Optional `summary-lsa [<cost>]` Type-3 ABR summary metric override (defaults to `16_711_680`).
    pub summary_lsa_cost: Option<u32>,
    /// Optional `external-lsa [<cost>]` Type-5/7 external metric override (defaults to `16_711_680`).
    pub external_lsa_cost: Option<u32>,
}

/// Computes the effective OSPF hop or advertised metric under RFC 3137 `max-metric router-lsa`
/// options without dropping routes.
///
/// - When `is_inter_area_summary` is `true` and `summary_lsa_cost` is configured, returns that
///   summary-LSA cost (e.g. `max-metric router-lsa summary-lsa <cost>`).
/// - When `is_external` is `true` and `external_lsa_cost` is configured, returns that external
///   cost.
/// - When `router_lsa` is active, transit links (`!is_locally_originated`) and stub networks
///   (only when `include_stub` is set) are inflated to [`OSPF_MAX_METRIC_COST`] (`65535`);
///   directly attached stub networks without `include_stub` retain `normal_cost`.
#[must_use]
pub const fn effective_ospf_max_metric_hop_cost(
    opts: OspfMaxMetricOptions,
    is_locally_originated: bool,
    is_inter_area_summary: bool,
    is_external: bool,
    normal_cost: u32,
) -> u32 {
    if is_inter_area_summary && let Some(summary_cost) = opts.summary_lsa_cost {
        return summary_cost;
    }
    if is_external && let Some(ext_cost) = opts.external_lsa_cost {
        return ext_cost;
    }
    if opts.router_lsa && (!is_locally_originated || opts.include_stub) {
        return OSPF_MAX_METRIC_COST;
    }
    normal_cost
}

pub use hier_config_ir::bfd::{
    BfdCompatibilityError, BfdNegotiatedSession, BfdProfile, BfdProtocolBinding, BfdTimers,
    InterfaceBfdConfig, negotiate_bfd_session, resolve_bfd_timers,
};

/// Default external metric for `default-information originate` (Cisco IOS / Batfish).
pub const OSPF_DEFAULT_ORIGINATE_METRIC: u32 = 1;

/// Default seed metric for redistributed routes into OSPF (Cisco IOS / Batfish).
pub const OSPF_DEFAULT_REDISTRIBUTE_METRIC: u32 = 20;

/// OSPF route precedence tier per RFC 2328 §16.4 (`IntraArea < InterArea < ExternalE1 < ExternalE2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum OspfRouteKind {
    IntraArea,
    InterArea,
    ExternalE1,
    ExternalE2,
}

impl OspfRouteKind {
    const fn to_bits(self) -> u16 {
        match self {
            Self::IntraArea => 0,
            Self::InterArea => 1,
            Self::ExternalE1 => 2,
            Self::ExternalE2 => 3,
        }
    }

    const fn from_bits(bits: u16) -> Self {
        match bits & 0b11 {
            0 => Self::IntraArea,
            1 => Self::InterArea,
            2 => Self::ExternalE1,
            _ => Self::ExternalE2,
        }
    }

    const fn to_route_protocol(self) -> RouteProtocol {
        match self {
            Self::IntraArea => RouteProtocol::Ospf,
            Self::InterArea => RouteProtocol::OspfInterArea,
            Self::ExternalE1 => RouteProtocol::OspfE1,
            Self::ExternalE2 => RouteProtocol::OspfE2,
        }
    }

    const fn from_external_metric_type(metric_type: OspfExternalMetricType) -> Self {
        match metric_type {
            OspfExternalMetricType::E1 => Self::ExternalE1,
            OspfExternalMetricType::E2 => Self::ExternalE2,
        }
    }
}

/// Compact next-hop representation for internal OSPF convergence.
///
/// Propagated routes (99%+ of table entries) store a 4-byte index into the
/// owning node's `incoming_edges` rather than duplicating `Arc<str>` + `IpAddr`.
/// Redistributed local routes box [`RibNextHop`] so the enum stays 16 bytes.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum OspfNextHop {
    /// Propagated from `ctx.nodes[node_idx].incoming_edges[adj_idx]`.
    Adjacency(u32),
    /// Locally originated connected interface (unique per-node interface ID).
    Connected(u32),
    /// Locally originated discard/summary route (ABR default or `default-information originate`).
    Discard,
    /// Locally originated redistributed route (never exported to RIB as OSPF).
    Other(Box<RibNextHop>),
}

/// Compact internal OSPF RIB entry stored as the value in per-node prefix maps.
///
/// The prefix itself is stored once as the map key, keeping each entry at 32 bytes.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct OspfRouteEntry {
    pub area: u32,
    /// Total cost for `IntraArea`/`InterArea`/`ExternalE1`; external metric for `ExternalE2`.
    pub cost: u32,
    /// Internal OSPF cost to the ASBR/forwarder (tie-breaker for `ExternalE2`).
    pub forwarder_cost: u32,
    pub next_hop: OspfNextHop,
    pub kind: OspfRouteKind,
    /// `true` for NSSA Type-7 external LSAs scoped to `area`.
    pub nssa_type7: bool,
    pub locally_originated: bool,
}

impl OspfRouteEntry {
    const fn local(
        area: u32,
        kind: OspfRouteKind,
        cost: u32,
        nssa_type7: bool,
        next_hop: OspfNextHop,
    ) -> Self {
        Self {
            area,
            cost,
            forwarder_cost: 0,
            next_hop,
            kind,
            nssa_type7,
            locally_originated: true,
        }
    }
}

const MODE_MASK: u16 = 0x0003;
const MODE_EMPTY: u16 = 0;
const MODE_INLINE1: u16 = 1;
const MODE_OVERFLOW: u16 = 2;
const KIND_SHIFT: u16 = 2;
const FLAG_NSSA_TYPE7: u16 = 0x0010;
const FLAG_LOCALLY_ORIGINATED: u16 = 0x0020;
const AREA_OR_OV_HI_SHIFT: u16 = 6;
const INLINE_MAX_AREA: u32 = 1022;
const OVERFLOW_MAX_IDX: u32 = (1 << 26) - 1;

const NH_MAX_ADJACENCY: u32 = 0x7FFF;
const NH_CONNECTED_BIT: u16 = 0x8000;
const NH_MAX_CONNECTED: u32 = 0x7FFD;
const NH_DISCARD: u16 = 0xFFFE;

/// Prefix-count threshold below which each node uses a dense `Vec<CompactOspfEntry>`
/// indexed directly by interned `prefix_id`, eliminating `HashMap` overhead.
const DENSE_TABLE_MAX_PREFIXES: usize = 65_536;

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

const fn encode_inline_next_hop(nh: &OspfNextHop) -> Option<u16> {
    match nh {
        OspfNextHop::Adjacency(adj_idx) if *adj_idx <= NH_MAX_ADJACENCY => Some(low_u16(*adj_idx)),
        OspfNextHop::Connected(conn_id) if *conn_id <= NH_MAX_CONNECTED => {
            Some(low_u16(*conn_id) | NH_CONNECTED_BIT)
        }
        OspfNextHop::Discard => Some(NH_DISCARD),
        OspfNextHop::Adjacency(_) | OspfNextHop::Connected(_) | OspfNextHop::Other(_) => None,
    }
}

fn decode_inline_next_hop(code: u16) -> OspfNextHop {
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
struct CompactOspfEntry {
    cost: u32,
    nh_or_ov_lo: u16,
    meta: u16,
}

const _: () = assert!(size_of::<CompactOspfEntry>() == 8);
const _: () = assert!(align_of::<CompactOspfEntry>() == 4);

impl CompactOspfEntry {
    const EMPTY: Self = Self {
        cost: 0,
        nh_or_ov_lo: 0,
        meta: MODE_EMPTY,
    };

    const fn make_meta(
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

    const fn mode(self) -> u16 {
        self.meta & MODE_MASK
    }

    const fn is_empty(self) -> bool {
        self.mode() == MODE_EMPTY
    }

    const fn is_overflow(self) -> bool {
        self.mode() == MODE_OVERFLOW
    }

    const fn inline_nh(self) -> u16 {
        debug_assert!(self.mode() == MODE_INLINE1);
        self.nh_or_ov_lo
    }

    const fn kind(self) -> OspfRouteKind {
        OspfRouteKind::from_bits(self.meta >> KIND_SHIFT)
    }

    const fn nssa_type7(self) -> bool {
        (self.meta & FLAG_NSSA_TYPE7) != 0
    }

    const fn locally_originated(self) -> bool {
        (self.meta & FLAG_LOCALLY_ORIGINATED) != 0
    }

    fn inline_area(self) -> u32 {
        debug_assert_eq!(self.mode(), MODE_INLINE1);
        u32::from(self.meta >> AREA_OR_OV_HI_SHIFT)
    }

    fn overflow_idx_u32(self) -> u32 {
        debug_assert!(self.is_overflow());
        u32::from(self.nh_or_ov_lo) | (u32::from(self.meta >> AREA_OR_OV_HI_SHIFT) << 16)
    }

    fn overflow_idx(self) -> usize {
        self.overflow_idx_u32() as usize
    }

    fn forwarder_cost(self, overflow: &[Vec<OspfRouteEntry>]) -> u32 {
        if self.is_overflow() {
            overflow[self.overflow_idx()]
                .first()
                .map_or(0, |r| r.forwarder_cost)
        } else {
            0
        }
    }

    const fn new_inline(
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

    const fn new_overflow(first: &OspfRouteEntry, ov_idx: u32) -> Self {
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

    fn to_inline_route(self) -> OspfRouteEntry {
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

    fn expand_inline(self) -> Vec<OspfRouteEntry> {
        let mut out = Vec::with_capacity(2);
        out.push(self.to_inline_route());
        out
    }

    fn try_pack_inline(entries: &[OspfRouteEntry]) -> Option<Self> {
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
struct OspfDeltaRoute {
    prefix_id: u32,
    area: u32,
    cost: u32,
    forwarder_cost: u32,
    kind: OspfRouteKind,
    nssa_type7: bool,
    locally_originated: bool,
}

impl OspfDeltaRoute {
    const fn from_entry(prefix_id: u32, entry: &OspfRouteEntry) -> Self {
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

    fn from_inline(prefix_id: u32, entry: CompactOspfEntry) -> Self {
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
struct DirtyPrefixBitset {
    storage: DirtyPrefixStorage,
}

impl DirtyPrefixBitset {
    fn new(num_prefixes: usize) -> Self {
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
    fn insert(&mut self, prefix_id: u32) {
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

    fn drain_set_bits(&mut self, mut f: impl FnMut(u32)) {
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
struct OspfDeltaCsr {
    offsets: Vec<usize>,
    routes: Vec<OspfDeltaRoute>,
}

impl OspfDeltaCsr {
    fn new(num_nodes: usize) -> Self {
        Self {
            offsets: vec![0; num_nodes + 1],
            routes: Vec::new(),
        }
    }

    #[inline]
    const fn is_empty(&self) -> bool {
        self.routes.is_empty()
    }

    #[inline]
    fn node_slice(&self, node_idx: usize) -> &[OspfDeltaRoute] {
        let start = self.offsets[node_idx];
        let end = self.offsets[node_idx + 1];
        &self.routes[start..end]
    }

    fn materialize_from_dirty(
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
enum OspfTableStorage {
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
struct OspfTable {
    storage: OspfTableStorage,
    overflow: Vec<Vec<OspfRouteEntry>>,
}

impl OspfTable {
    const fn empty() -> Self {
        Self {
            storage: OspfTableStorage::Dense {
                entries: Vec::new(),
                len: 0,
            },
            overflow: Vec::new(),
        }
    }

    const fn is_stub(&self) -> bool {
        matches!(self.storage, OspfTableStorage::StubOf { .. })
    }

    const fn stub_parent_idx(&self) -> Option<usize> {
        match self.storage {
            OspfTableStorage::StubOf { meta, .. } => Some(meta.parent_idx),
            OspfTableStorage::Dense { .. } | OspfTableStorage::Sparse(_) => None,
        }
    }

    fn reset_for_stub(&mut self, meta: OspfStubProjectionKey, local_routes: Box<[(u32, u32)]>) {
        self.overflow.clear();
        self.overflow.shrink_to_fit();
        self.storage = OspfTableStorage::StubOf { meta, local_routes };
    }

    fn reset_for_prefix_count(&mut self, num_prefixes: usize) {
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

    fn len(&self) -> usize {
        match &self.storage {
            OspfTableStorage::Dense { len, .. } => *len,
            OspfTableStorage::Sparse(map) => map.len(),
            OspfTableStorage::StubOf { .. } => 0,
        }
    }

    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn get(&self, prefix_id: u32) -> Option<CompactOspfEntry> {
        match &self.storage {
            OspfTableStorage::Dense { entries, .. } => entries
                .get(prefix_id as usize)
                .copied()
                .filter(|e| !e.is_empty()),
            OspfTableStorage::Sparse(map) => map.get(&prefix_id).copied(),
            OspfTableStorage::StubOf { .. } => None,
        }
    }

    fn push_deduped_delta(&self, dst_delta: &mut Vec<OspfDeltaRoute>, prefix_id: u32) {
        let Some(entry) = self.get(prefix_id) else {
            return;
        };
        if entry.is_overflow() {
            push_deduped_delta_entries(dst_delta, prefix_id, &self.overflow[entry.overflow_idx()]);
        } else {
            dst_delta.push(OspfDeltaRoute::from_inline(prefix_id, entry));
        }
    }

    fn try_single_inline(route: &OspfRouteEntry) -> Option<CompactOspfEntry> {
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

    fn push_overflow_vec(
        overflow: &mut Vec<Vec<OspfRouteEntry>>,
        routes: Vec<OspfRouteEntry>,
    ) -> CompactOspfEntry {
        let ov_idx = u32::try_from(overflow.len()).unwrap_or(OVERFLOW_MAX_IDX);
        let compact = CompactOspfEntry::new_overflow(&routes[0], ov_idx);
        overflow.push(routes);
        compact
    }

    fn make_entry_for_route(
        overflow: &mut Vec<Vec<OspfRouteEntry>>,
        route: OspfRouteEntry,
    ) -> CompactOspfEntry {
        Self::try_single_inline(&route)
            .unwrap_or_else(|| Self::push_overflow_vec(overflow, vec![route]))
    }

    fn spill_and_push(
        slot: &mut CompactOspfEntry,
        overflow: &mut Vec<Vec<OspfRouteEntry>>,
        route: OspfRouteEntry,
    ) {
        let mut vec = slot.expand_inline();
        vec.push(route);
        *slot = Self::push_overflow_vec(overflow, vec);
    }

    fn replace_slot_with_route(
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

    fn upsert_slot<T>(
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

    fn insert_candidate(&mut self, prefix_id: u32, route: OspfRouteEntry) -> bool {
        self.upsert_slot(
            prefix_id,
            route,
            Self::make_entry_for_route,
            Self::merge_candidate_into_occupied,
        )
    }

    fn merge_candidate_into_occupied(
        slot: &mut CompactOspfEntry,
        overflow: &mut Vec<Vec<OspfRouteEntry>>,
        route: OspfRouteEntry,
    ) -> bool {
        let cmp = (route.kind, route.cost)
            .cmp(&(slot.kind(), slot.cost))
            .then_with(|| route.forwarder_cost.cmp(&slot.forwarder_cost(overflow)));
        match cmp {
            std::cmp::Ordering::Greater => false,
            std::cmp::Ordering::Less => {
                Self::replace_slot_with_route(slot, overflow, route);
                true
            }
            std::cmp::Ordering::Equal => {
                if slot.is_overflow() {
                    let entries = &mut overflow[slot.overflow_idx()];
                    if entries.contains(&route) {
                        return false;
                    }
                    entries.push(route);
                    return true;
                }
                let same_meta = route.forwarder_cost == 0
                    && slot.inline_area() == route.area
                    && slot.nssa_type7() == route.nssa_type7
                    && slot.locally_originated() == route.locally_originated;
                if same_meta
                    && let Some(nh_code) = encode_inline_next_hop(&route.next_hop)
                    && slot.inline_nh() == nh_code
                {
                    return false;
                }
                Self::spill_and_push(slot, overflow, route);
                true
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn insert_propagated_candidate(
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
        let make_route = || OspfRouteEntry {
            area,
            cost,
            forwarder_cost,
            next_hop: OspfNextHop::Adjacency(adj_idx),
            kind,
            nssa_type7,
            locally_originated: false,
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
                    Self::push_overflow_vec(overflow, vec![make_route()])
                }
            },
            |slot, overflow, ()| {
                let cmp = (kind, cost)
                    .cmp(&(slot.kind(), slot.cost))
                    .then_with(|| forwarder_cost.cmp(&slot.forwarder_cost(overflow)));
                match cmp {
                    std::cmp::Ordering::Greater => false,
                    std::cmp::Ordering::Less => {
                        Self::replace_slot_with_route(slot, overflow, make_route());
                        true
                    }
                    std::cmp::Ordering::Equal => {
                        let cand_adj = &in_edges[adj_idx as usize];
                        let same_adj = |existing_idx: u32| {
                            existing_idx == adj_idx || {
                                let existing_adj = &in_edges[existing_idx as usize];
                                existing_adj.peer_ip == cand_adj.peer_ip
                                    && existing_adj.egress_iface.as_ref()
                                        == cand_adj.egress_iface.as_ref()
                            }
                        };
                        if slot.is_overflow() {
                            let entries = &mut overflow[slot.overflow_idx()];
                            let already_present = entries.iter().any(|existing| {
                                !existing.locally_originated
                                    && existing.area == area
                                    && existing.nssa_type7 == nssa_type7
                                    && matches!(
                                        existing.next_hop,
                                        OspfNextHop::Adjacency(idx) if same_adj(idx)
                                    )
                            });
                            if already_present {
                                return false;
                            }
                            entries.push(make_route());
                            return true;
                        }
                        let same_meta = !slot.locally_originated()
                            && forwarder_cost == 0
                            && slot.inline_area() == area
                            && slot.nssa_type7() == nssa_type7;
                        if same_meta
                            && slot.inline_nh() < NH_CONNECTED_BIT
                            && same_adj(u32::from(slot.inline_nh()))
                        {
                            return false;
                        }
                        Self::spill_and_push(slot, overflow, make_route());
                        true
                    }
                }
            },
        )
    }

    fn append_unfiltered(&mut self, prefix_id: u32, routes: Vec<OspfRouteEntry>) {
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

    fn sort_and_dedup(&mut self) {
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

    fn for_each_occupied(&self, mut f: impl FnMut(u32, CompactOspfEntry)) {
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

    fn for_each_non_local_route<'a>(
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
    fn append_rib_routes(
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

type PrefixedOspfRoute = (IpPrefix, OspfRouteEntry);

#[derive(Debug, Clone)]
struct OspfIncomingAdjacency {
    src_idx: usize,
    dst_area: u32,
    effective_link_area_type: OspfAreaType,
    src_is_abr: bool,
    src_max_metric: bool,
    src_max_metric_summary_lsa: Option<u32>,
    dst_cost: u32,
    egress_iface: Arc<str>,
    peer_ip: IpAddr,
}

#[derive(Debug)]
struct OspfNodeMeta {
    device_name: String,
    vrf: String,
    /// Effective OSPF router ID for this `(device, vrf)` node.
    router_id: Option<Ipv4Addr>,
    /// Indices into `device.neutral.routing.ospf_processes` for this `(device, vrf)`.
    process_indices: Vec<usize>,
    /// Active areas per process index (parallel to `process_indices`).
    active_areas_per_proc: Vec<BTreeSet<u32>>,
    /// ABR Type-3 summary ranges configured on this node (sorted by descending prefix length).
    area_ranges: Vec<OspfAreaRange>,
    /// NSSA area IDs for which this node is elected the active Type-7 -> Type-5 translator.
    nssa_translator_areas: BTreeSet<u32>,
    /// `true` if any process in this node has redistribution or default-information-originate.
    has_dynamic_originations: bool,
    /// Static connected & ABR default routes originated on this node.
    static_routes: Vec<PrefixedOspfRoute>,
    /// Precomputed incoming directed OSPF adjacencies into this node (for pull-based parallel SPF).
    incoming_edges: Vec<OspfIncomingAdjacency>,
    /// Populated when this node is a degree-1 pure stub folded into its parent's table.
    stub_meta: Option<OspfStubProjectionKey>,
    /// Effective administrative distance for internal (intra/inter-area) OSPF routes.
    internal_ad: u8,
    /// Effective administrative distance for external (E1/E2) OSPF routes.
    external_ad: u8,
    /// `true` when this router originates a default route via `default-information originate always`
    /// and therefore must not install a peer's OSPF `0.0.0.0/0` default route.
    suppresses_learned_default: bool,
}

impl OspfNodeMeta {
    fn new(device_name: impl Into<String>, vrf: impl Into<String>) -> Self {
        Self {
            device_name: device_name.into(),
            vrf: vrf.into(),
            router_id: None,
            process_indices: Vec::new(),
            active_areas_per_proc: Vec::new(),
            area_ranges: Vec::new(),
            nssa_translator_areas: BTreeSet::new(),
            has_dynamic_originations: false,
            static_routes: Vec::new(),
            incoming_edges: Vec::new(),
            stub_meta: None,
            internal_ad: OSPF_ADMIN_DISTANCE,
            external_ad: OSPF_ADMIN_DISTANCE,
            suppresses_learned_default: false,
        }
    }
}

/// Pre-resolved ABR Type-3 summary range with interned `prefix_id` for fast relaxation.
#[derive(Debug, Clone, Copy)]
struct ResolvedAreaRange {
    area_id: u32,
    prefix: Ipv4Prefix,
    prefix_id: u32,
    not_advertise: bool,
    cost: Option<u32>,
}

const fn ipv4_range_covers(range: Ipv4Prefix, candidate: Ipv4Prefix) -> bool {
    if candidate.prefix_len() < range.prefix_len() {
        return false;
    }
    let len = range.prefix_len();
    if len == 0 {
        return true;
    }
    let mask = u32::MAX << (32 - len);
    (range.addr().to_bits() & mask) == (candidate.addr().to_bits() & mask)
}

/// Precomputed static OSPF topology and node metadata reused across all convergence iterations.
#[derive(Debug)]
pub(crate) struct OspfContext {
    nodes: Vec<OspfNodeMeta>,
    nodes_by_device: FxHashMap<String, Vec<usize>>,
    any_dynamic_originations: bool,
}

/// Per-iteration converged OSPF tables indexed by dense `OspfContext` node index.
#[derive(Debug)]
pub(crate) struct OspfState {
    /// Interned unique prefixes shared across all per-node OSPF tables.
    prefixes: Vec<IpPrefix>,
    prefix_to_id: FxHashMap<IpPrefix, u32>,
    /// Interned `prefix_id` of `0.0.0.0/0` for stub-projection filtering.
    default_prefix_id: u32,
    tables: Vec<OspfTable>,
    /// Order-independent `(entry_count, 128-bit hash)` fingerprint per node for
    /// exact change detection without double-buffering the full 2,500-device tables.
    table_fps: Vec<(usize, u128)>,
    changed: Vec<bool>,
    /// Fingerprint of dynamic originations from the last converged step; used to
    /// skip full re-propagation when RIB changes did not alter redistributed routes.
    last_dynamic_fp: Option<(usize, u128)>,
}

impl OspfState {
    pub(crate) fn empty(ctx: &OspfContext) -> Self {
        let n = ctx.nodes.len();
        Self {
            prefixes: Vec::new(),
            prefix_to_id: FxHashMap::default(),
            default_prefix_id: 0,
            tables: (0..n).map(|_| OspfTable::empty()).collect(),
            table_fps: vec![(0, 0); n],
            changed: vec![false; n],
            last_dynamic_fp: None,
        }
    }

    fn intern_prefix(&mut self, prefix: IpPrefix) -> u32 {
        if let Some(&id) = self.prefix_to_id.get(&prefix) {
            return id;
        }
        let id = u32::try_from(self.prefixes.len()).unwrap_or(u32::MAX);
        self.prefixes.push(prefix);
        self.prefix_to_id.insert(prefix, id);
        id
    }

    pub(crate) fn clear_changed(&mut self) {
        self.changed.fill(false);
    }

    pub(crate) fn changed_devices(&self, ctx: &OspfContext) -> FxHashSet<String> {
        let mut out = FxHashSet::default();
        for (idx, &is_changed) in self.changed.iter().enumerate() {
            if is_changed {
                out.insert(ctx.nodes[idx].device_name.clone());
            }
        }
        out
    }
}

impl OspfContext {
    pub(crate) fn any_dynamic_origination_dirty(
        &self,
        dirty_rib_vrfs: &FxHashSet<(String, String)>,
    ) -> bool {
        if !self.any_dynamic_originations || dirty_rib_vrfs.is_empty() {
            return false;
        }
        self.nodes.iter().any(|n| {
            n.has_dynamic_originations
                && dirty_rib_vrfs.contains(&(n.device_name.clone(), n.vrf.clone()))
        })
    }

    pub(crate) fn build(snapshot: &NetworkSnapshot, topology: &SynthesizedTopology) -> Self {
        let mut nodes: Vec<OspfNodeMeta> = Vec::new();
        let mut node_index: FxHashMap<(String, String), usize> = FxHashMap::default();
        let mut nodes_by_device: FxHashMap<String, Vec<usize>> = FxHashMap::default();
        let mut is_abr_node: Vec<bool> = Vec::new();

        for (device_name, device) in snapshot.devices() {
            for (proc_idx, ospf) in device.neutral.routing.ospf_processes.iter().enumerate() {
                let idx = register_ospf_node(
                    device_name,
                    &ospf.vrf,
                    &mut nodes,
                    &mut node_index,
                    &mut nodes_by_device,
                    &mut is_abr_node,
                );
                let is_abr =
                    populate_ospf_node_process(&device.neutral, proc_idx, ospf, &mut nodes[idx]);
                if is_abr {
                    is_abr_node[idx] = true;
                }
            }
        }

        populate_ospf_adjacencies(snapshot, topology, &node_index, &is_abr_node, &mut nodes);
        synthesize_virtual_link_adjacencies(snapshot, &mut is_abr_node, &mut nodes);
        elect_nssa_translators(snapshot, &is_abr_node, &mut nodes);
        detect_ospf_stub_nodes(&is_abr_node, &mut nodes);

        let any_dynamic_originations = nodes.iter().any(|n| n.has_dynamic_originations);
        Self {
            nodes,
            nodes_by_device,
            any_dynamic_originations,
        }
    }
}

fn register_ospf_node(
    device_name: &str,
    vrf: &str,
    nodes: &mut Vec<OspfNodeMeta>,
    node_index: &mut FxHashMap<(String, String), usize>,
    nodes_by_device: &mut FxHashMap<String, Vec<usize>>,
    is_abr_node: &mut Vec<bool>,
) -> usize {
    let key = (device_name.to_string(), vrf.to_string());
    if let Some(&existing) = node_index.get(&key) {
        return existing;
    }
    let new_idx = nodes.len();
    node_index.insert(key, new_idx);
    nodes_by_device
        .entry(device_name.to_string())
        .or_default()
        .push(new_idx);
    nodes.push(OspfNodeMeta::new(device_name, vrf));
    is_abr_node.push(false);
    new_idx
}

fn ospf_match_addrs<'a>(model: &'a NeutralConfig, iface: &'a NeutralInterface) -> &'a [Ipv4Prefix] {
    if iface.ipv4_addresses().is_empty() {
        iface
            .unnumbered_donor()
            .and_then(|d| model.interfaces.get(d))
            .filter(|di| di.is_enabled())
            .map_or_else(|| iface.ipv4_addresses(), |di| di.ipv4_addresses())
    } else {
        iface.ipv4_addresses()
    }
}

fn populate_ospf_node_process(
    model: &NeutralConfig,
    proc_idx: usize,
    ospf: &OspfProcess,
    node: &mut OspfNodeMeta,
) -> bool {
    let adv = process_advanced(model, ospf);
    let mut active_areas = BTreeSet::new();

    let mut next_connected_id = u32::try_from(node.static_routes.len()).unwrap_or(0);

    for iface in model.interfaces.values() {
        if !iface.is_enabled() || iface.bundle_id.is_some() {
            continue;
        }
        if iface.vrf().unwrap_or(DEFAULT_VRF) != ospf.vrf {
            continue;
        }
        let ospf_match_addrs = ospf_match_addrs(model, iface);
        if let Some(area) = ospf.area_for_interface(&iface.name, ospf_match_addrs) {
            active_areas.insert(area);
            let base_cost = effective_ospf_interface_cost(model, ospf, adv, &iface.name);
            let cost = if adv.is_some_and(|a| a.max_metric_router_lsa && a.max_metric_include_stub)
            {
                OSPF_MAX_METRIC_COST
            } else {
                base_cost
            };
            let net_type = effective_network_type(adv, &iface.name);
            let conn_id = next_connected_id;
            next_connected_id = next_connected_id.saturating_add(1);
            for addr in iface.ipv4_addresses() {
                let advertised = if net_type == OspfNetworkType::Loopback && addr.prefix_len() < 32
                {
                    Ipv4Prefix::new(addr.addr(), 32).unwrap_or_else(|_| addr.canonical())
                } else {
                    addr.canonical()
                };
                node.static_routes.push((
                    IpPrefix::V4(advertised),
                    OspfRouteEntry::local(
                        area,
                        OspfRouteKind::IntraArea,
                        cost,
                        false,
                        OspfNextHop::Connected(conn_id),
                    ),
                ));
            }
        }
    }

    let is_abr = active_areas.contains(&0) && active_areas.len() > 1;
    if is_abr {
        seed_abr_default_routes(ospf, adv, &active_areas, &mut node.static_routes);
    }

    apply_ospf_adv_node_flags(ospf, adv, node);

    if let Some(rid) = infer_ospf_router_id_for_process(model, ospf) {
        node.router_id = Some(node.router_id.map_or(rid, |cur| cur.max(rid)));
    }
    node.process_indices.push(proc_idx);
    node.active_areas_per_proc.push(active_areas);
    is_abr
}

fn apply_ospf_adv_node_flags(
    ospf: &OspfProcess,
    adv: Option<&OspfAdvancedConfig>,
    node: &mut OspfNodeMeta,
) {
    let has_redist = ospf.redistribute_connected
        || ospf.redistribute_static
        || adv.is_some_and(|a| {
            a.redistribute_policies.values().any(|p| p.enabled)
                || a.redistribute_eigrp.values().any(|p| p.enabled)
                || a.default_information_originate.is_some()
        });
    if has_redist {
        node.has_dynamic_originations = true;
    }

    if let Some(a) = adv {
        if a.admin_distance.is_some() {
            node.internal_ad = a.effective_internal_ad();
        }
        if a.external_admin_distance.is_some() || a.admin_distance.is_some() {
            node.external_ad = a.effective_external_ad();
        }
        if a.default_information_originate
            .as_ref()
            .is_some_and(|d| d.always)
        {
            node.suppresses_learned_default = true;
        }
        if !a.area_ranges.is_empty() {
            node.area_ranges.extend(a.area_ranges.iter().copied());
            node.area_ranges
                .sort_by_key(|x| Reverse(x.prefix.prefix_len()));
        }
    }
}

const DEFAULT_IPV4_IP_MTU: u32 = 1500;
const DEFAULT_BUNDLE_MEMBER_BW_KBPS: u64 = 1_000_000;

fn effective_ospf_interface_cost(
    model: &NeutralConfig,
    ospf: &OspfProcess,
    adv: Option<&OspfAdvancedConfig>,
    iface_name: &str,
) -> u32 {
    let base_cost = ospf.cost_for_interface(iface_name);
    let Some(&(fallback_cost, threshold_mbps_opt)) =
        adv.and_then(|a| a.ospf_cost_fallback.get(iface_name))
    else {
        return base_cost;
    };

    let mut member_count = 0usize;
    let mut any_member_down = false;
    let mut active_kbps = 0u64;
    for member in model.interfaces.values() {
        if member.bundle_id() == Some(iface_name) {
            member_count += 1;
            if member.is_enabled() {
                let bw = member
                    .eigrp()
                    .and_then(|e| e.bandwidth_kbps)
                    .map_or(DEFAULT_BUNDLE_MEMBER_BW_KBPS, u64::from);
                active_kbps = active_kbps.saturating_add(bw);
            } else {
                any_member_down = true;
            }
        }
    }

    if member_count > 0 {
        let bundle_bw_mbps = active_kbps / 1000;
        let triggers = match threshold_mbps_opt {
            Some(thresh) => bundle_bw_mbps <= thresh,
            None => any_member_down || bundle_bw_mbps == 0,
        };
        if triggers {
            return fallback_cost;
        }
        return base_cost;
    }

    if let Some(iface) = model.interfaces.get(iface_name) {
        if !iface.is_enabled() {
            return fallback_cost;
        }
        if let Some(thresh) = threshold_mbps_opt
            && let Some(bw_kbps) = iface.eigrp().and_then(|e| e.bandwidth_kbps).map(u64::from)
            && (bw_kbps / 1000) <= thresh
        {
            return fallback_cost;
        }
    }
    base_cost
}

/// Resolves the active OSPF BFD timers and optional profile authentication key for `iface`
/// when OSPF BFD is enabled (`#9736`).
#[must_use]
pub fn resolve_ospf_bfd_endpoint<'a>(
    config: &'a NeutralConfig,
    adv: Option<&'a OspfAdvancedConfig>,
    iface: &'a NeutralInterface,
) -> Option<(BfdTimers, Option<&'a str>)> {
    let adv_cfg = adv?;
    let ospf_if_bfd = adv_cfg.bfd_interfaces.get(&iface.name);
    let enabled = ospf_if_bfd.map_or(adv_cfg.bfd_all_interfaces, |b| b.enabled);
    enabled.then(|| crate::isis::resolve_protocol_bfd_endpoint(config, iface, ospf_if_bfd))
}

fn ospf_link_mtu_and_bfd_ok(
    src_model: &NeutralConfig,
    src_adv: Option<&OspfAdvancedConfig>,
    src_if_name: &str,
    dst_model: &NeutralConfig,
    dst_adv: Option<&OspfAdvancedConfig>,
    dst_if_name: &str,
) -> bool {
    let (Some(src_iface), Some(dst_iface)) = (
        src_model.interfaces.get(src_if_name),
        dst_model.interfaces.get(dst_if_name),
    ) else {
        return false;
    };
    let src_mtu = src_iface.mtu.unwrap_or(DEFAULT_IPV4_IP_MTU);
    let dst_mtu = dst_iface.mtu.unwrap_or(DEFAULT_IPV4_IP_MTU);
    let src_ignores_mtu = src_adv.is_some_and(|a| a.ospf_mtu_ignore.contains(src_if_name));
    let dst_ignores_mtu = dst_adv.is_some_and(|a| a.ospf_mtu_ignore.contains(dst_if_name));
    if (dst_mtu > src_mtu && !src_ignores_mtu) || (src_mtu > dst_mtu && !dst_ignores_mtu) {
        return false;
    }

    let src_bfd = resolve_ospf_bfd_endpoint(src_model, src_adv, src_iface);
    let dst_bfd = resolve_ospf_bfd_endpoint(dst_model, dst_adv, dst_iface);
    match (src_bfd, dst_bfd) {
        (None, None) => true,
        (Some((t1, a1)), Some((t2, a2))) => negotiate_bfd_session(
            t1,
            BfdProtocolBinding::Ospf,
            a1,
            t2,
            BfdProtocolBinding::Ospf,
            a2,
        )
        .is_ok(),
        (Some(_), None) | (None, Some(_)) => false,
    }
}

fn populate_ospf_adjacencies(
    snapshot: &NetworkSnapshot,
    topology: &SynthesizedTopology,
    node_index: &FxHashMap<(String, String), usize>,
    is_abr_node: &[bool],
    nodes: &mut [OspfNodeMeta],
) {
    for edge in topology.layer3.edges() {
        if !edge.ip1.is_ipv4() || !edge.ip2.is_ipv4() {
            continue;
        }
        let (Some(src_dev), Some(dst_dev)) = (
            snapshot.devices().get(&edge.node1.node),
            snapshot.devices().get(&edge.node2.node),
        ) else {
            continue;
        };
        let Some((src_proc, src_area, _src_cost)) =
            find_active_ospf_iface(&src_dev.neutral, &edge.vrf, &edge.node1.interface)
        else {
            continue;
        };
        let Some((dst_proc, dst_area, dst_cost)) =
            find_active_ospf_iface(&dst_dev.neutral, &edge.vrf, &edge.node2.interface)
        else {
            continue;
        };
        if src_area != dst_area {
            continue;
        }
        if let (Some(src_rid), Some(dst_rid)) = (
            infer_ospf_router_id_for_process(&src_dev.neutral, src_proc),
            infer_ospf_router_id_for_process(&dst_dev.neutral, dst_proc),
        ) && src_rid == dst_rid
        {
            continue;
        }

        let src_adv = process_advanced(&src_dev.neutral, src_proc);
        let dst_adv = process_advanced(&dst_dev.neutral, dst_proc);

        if !ospf_link_mtu_and_bfd_ok(
            &src_dev.neutral,
            src_adv,
            &edge.node1.interface,
            &dst_dev.neutral,
            dst_adv,
            &edge.node2.interface,
        ) {
            continue;
        }
        let src_area_type = effective_area_type(src_proc, src_adv, src_area);
        let dst_area_type = effective_area_type(dst_proc, dst_adv, dst_area);
        // Stub / NSSA area flags must agree across the adjacency (RFC 2328 §10.5).
        if src_area_type.is_stub_family() != dst_area_type.is_stub_family()
            || src_area_type.is_nssa_family() != dst_area_type.is_nssa_family()
        {
            continue;
        }
        // RFC 2328 §10.4: on Broadcast/NBMA segments, two priority-0 (DROTHER) interfaces
        // cannot elect a DR/BDR and do not form a Full adjacency with each other.
        let is_drother = |adv: Option<&OspfAdvancedConfig>, iface: &str| {
            let uses_dr = adv.map_or_else(
                || !is_loopback_interface_name(iface),
                |a| a.uses_dr_election(iface),
            );
            let prio = adv.map_or(DEFAULT_OSPF_PRIORITY, |a| a.effective_priority(iface));
            uses_dr && prio == 0
        };
        if is_drother(src_adv, &edge.node1.interface) && is_drother(dst_adv, &edge.node2.interface)
        {
            continue;
        }
        // ABR's `no-summary` setting governs summary suppression into the area.
        let effective_link_area_type = if src_area_type.blocks_inter_area_summary() {
            src_area_type
        } else {
            dst_area_type
        };

        let Some(&src_idx) = node_index.get(&(edge.node1.node.clone(), edge.vrf.clone())) else {
            continue;
        };
        let Some(&dst_idx) = node_index.get(&(edge.node2.node.clone(), edge.vrf.clone())) else {
            continue;
        };

        nodes[dst_idx].incoming_edges.push(OspfIncomingAdjacency {
            src_idx,
            dst_area,
            effective_link_area_type,
            src_is_abr: is_abr_node[src_idx],
            src_max_metric: src_adv.is_some_and(|a| a.max_metric_router_lsa),
            src_max_metric_summary_lsa: src_adv.and_then(|a| a.max_metric_summary_lsa),
            dst_cost,
            egress_iface: Arc::from(edge.node2.interface.as_str()),
            peer_ip: edge.ip1,
        });
    }
}

fn node_has_virtual_link_to(
    snapshot: &NetworkSnapshot,
    node: &OspfNodeMeta,
    transit_area: u32,
    peer_rid: Ipv4Addr,
) -> bool {
    let Some(dev) = snapshot.devices().get(&node.device_name) else {
        return false;
    };
    node.process_indices.iter().any(|&proc_idx| {
        let ospf = &dev.neutral.routing.ospf_processes[proc_idx];
        let adv = process_advanced(&dev.neutral, ospf);
        effective_area_type(ospf, adv, transit_area) == OspfAreaType::Normal
            && adv.is_some_and(|a| {
                a.virtual_links
                    .iter()
                    .any(|vl| vl.transit_area.id == transit_area && vl.peer_router_id == peer_rid)
            })
    })
}

fn node_max_metric_flags(snapshot: &NetworkSnapshot, node: &OspfNodeMeta) -> (bool, Option<u32>) {
    let Some(dev) = snapshot.devices().get(&node.device_name) else {
        return (false, None);
    };
    let mut router_lsa = false;
    let mut summary_lsa = None;
    for &proc_idx in &node.process_indices {
        let ospf = &dev.neutral.routing.ospf_processes[proc_idx];
        if let Some(a) = process_advanced(&dev.neutral, ospf) {
            router_lsa |= a.max_metric_router_lsa;
            summary_lsa = summary_lsa.or(a.max_metric_summary_lsa);
        }
    }
    (router_lsa, summary_lsa)
}

type TransitFirstHop = (Arc<str>, IpAddr);

fn transit_area_shortest_paths(
    nodes: &[OspfNodeMeta],
    dst_idx: usize,
    src_idx: usize,
    transit_area: u32,
) -> Option<(u32, Vec<TransitFirstHop>)> {
    let n = nodes.len();
    let mut dist = vec![u32::MAX; n];
    let mut first_hops: Vec<Vec<TransitFirstHop>> = vec![Vec::new(); n];
    let mut heap: BinaryHeap<Reverse<(u32, usize)>> = BinaryHeap::new();

    dist[dst_idx] = 0;
    heap.push(Reverse((0, dst_idx)));

    while let Some(Reverse((cost_u, u))) = heap.pop() {
        if cost_u > dist[u] {
            continue;
        }
        if cost_u > dist[src_idx] {
            break;
        }
        for edge in &nodes[u].incoming_edges {
            if edge.dst_area != transit_area {
                continue;
            }
            let v = edge.src_idx;
            let step_cost = if edge.src_max_metric && v != src_idx {
                OSPF_MAX_METRIC_COST
            } else {
                edge.dst_cost
            };
            let cand = cost_u.saturating_add(step_cost);
            if cand > dist[v] {
                continue;
            }
            let incoming_hops: Vec<TransitFirstHop> = if u == dst_idx {
                vec![(Arc::clone(&edge.egress_iface), edge.peer_ip)]
            } else {
                first_hops[u].clone()
            };
            if cand < dist[v] {
                dist[v] = cand;
                first_hops[v] = incoming_hops;
                heap.push(Reverse((cand, v)));
            } else {
                for hop in incoming_hops {
                    if !first_hops[v].contains(&hop) {
                        first_hops[v].push(hop);
                    }
                }
            }
        }
    }

    if dist[src_idx] == u32::MAX || first_hops[src_idx].is_empty() {
        None
    } else {
        Some((dist[src_idx], std::mem::take(&mut first_hops[src_idx])))
    }
}

fn collect_virtual_link_edges_for_node(
    snapshot: &NetworkSnapshot,
    nodes: &[OspfNodeMeta],
    rid_index: &FxHashMap<(String, Ipv4Addr), usize>,
    dst_idx: usize,
    pending_edges: &mut Vec<(usize, OspfIncomingAdjacency)>,
    backbone_by_vl: &mut [bool],
) {
    let Some(dst_rid) = nodes[dst_idx].router_id else {
        return;
    };
    let Some(dst_dev) = snapshot.devices().get(&nodes[dst_idx].device_name) else {
        return;
    };
    let mut seen_peers: FxHashSet<(u32, usize)> = FxHashSet::default();
    for &proc_idx in &nodes[dst_idx].process_indices {
        let ospf = &dst_dev.neutral.routing.ospf_processes[proc_idx];
        let Some(adv) = process_advanced(&dst_dev.neutral, ospf) else {
            continue;
        };
        for vl in &adv.virtual_links {
            let transit_area = vl.transit_area.id;
            if transit_area == 0
                || effective_area_type(ospf, Some(adv), transit_area) != OspfAreaType::Normal
            {
                continue;
            }
            let Some(&src_idx) = rid_index.get(&(nodes[dst_idx].vrf.clone(), vl.peer_router_id))
            else {
                continue;
            };
            if src_idx == dst_idx
                || !seen_peers.insert((transit_area, src_idx))
                || !node_has_virtual_link_to(snapshot, &nodes[src_idx], transit_area, dst_rid)
            {
                continue;
            }
            let Some((vl_cost, first_hops)) =
                transit_area_shortest_paths(nodes, dst_idx, src_idx, transit_area)
            else {
                continue;
            };
            backbone_by_vl[dst_idx] = true;
            backbone_by_vl[src_idx] = true;
            let (src_max_metric, src_max_metric_summary_lsa) =
                node_max_metric_flags(snapshot, &nodes[src_idx]);
            for (egress_iface, peer_ip) in first_hops {
                pending_edges.push((
                    dst_idx,
                    OspfIncomingAdjacency {
                        src_idx,
                        dst_area: 0,
                        effective_link_area_type: OspfAreaType::Normal,
                        src_is_abr: false,
                        src_max_metric,
                        src_max_metric_summary_lsa,
                        dst_cost: vl_cost,
                        egress_iface,
                        peer_ip,
                    },
                ));
            }
        }
    }
}

fn promote_virtual_link_abrs(
    snapshot: &NetworkSnapshot,
    backbone_by_vl: &[bool],
    is_abr_node: &mut [bool],
    nodes: &mut [OspfNodeMeta],
) {
    for (idx, &attached) in backbone_by_vl.iter().enumerate() {
        if !attached {
            continue;
        }
        let was_abr = is_abr_node[idx];
        let mut became_abr = false;
        let Some(dev) = snapshot.devices().get(&nodes[idx].device_name) else {
            continue;
        };
        let proc_indices = nodes[idx].process_indices.clone();
        for (slot, &proc_idx) in proc_indices.iter().enumerate() {
            nodes[idx].active_areas_per_proc[slot].insert(0);
            if nodes[idx].active_areas_per_proc[slot].len() > 1 {
                became_abr = true;
                if !was_abr {
                    let ospf = &dev.neutral.routing.ospf_processes[proc_idx];
                    let adv = process_advanced(&dev.neutral, ospf);
                    let areas_clone = nodes[idx].active_areas_per_proc[slot].clone();
                    seed_abr_default_routes(ospf, adv, &areas_clone, &mut nodes[idx].static_routes);
                }
            }
        }
        if became_abr {
            is_abr_node[idx] = true;
        }
    }
}

fn synthesize_virtual_link_adjacencies(
    snapshot: &NetworkSnapshot,
    is_abr_node: &mut [bool],
    nodes: &mut [OspfNodeMeta],
) {
    let mut rid_index: FxHashMap<(String, Ipv4Addr), usize> = FxHashMap::default();
    for (idx, node) in nodes.iter().enumerate() {
        if let Some(rid) = node.router_id {
            rid_index.insert((node.vrf.clone(), rid), idx);
        }
    }

    let mut pending_edges: Vec<(usize, OspfIncomingAdjacency)> = Vec::new();
    let mut backbone_by_vl = vec![false; nodes.len()];

    for dst_idx in 0..nodes.len() {
        collect_virtual_link_edges_for_node(
            snapshot,
            nodes,
            &rid_index,
            dst_idx,
            &mut pending_edges,
            &mut backbone_by_vl,
        );
    }

    if pending_edges.is_empty() {
        return;
    }

    promote_virtual_link_abrs(snapshot, &backbone_by_vl, is_abr_node, nodes);

    for (dst_idx, adj) in pending_edges {
        nodes[dst_idx].incoming_edges.push(adj);
    }

    for node in nodes.iter_mut() {
        for edge in &mut node.incoming_edges {
            edge.src_is_abr = is_abr_node[edge.src_idx];
        }
    }
}

fn elect_nssa_translators(
    snapshot: &NetworkSnapshot,
    is_abr_node: &[bool],
    nodes: &mut [OspfNodeMeta],
) {
    let mut best_by_vrf_area: FxHashMap<(String, u32), (Option<Ipv4Addr>, usize)> =
        FxHashMap::default();

    for (idx, node) in nodes.iter().enumerate() {
        if !is_abr_node[idx] {
            continue;
        }
        let Some(dev) = snapshot.devices().get(&node.device_name) else {
            continue;
        };
        for (&proc_idx, active_areas) in node
            .process_indices
            .iter()
            .zip(node.active_areas_per_proc.iter())
        {
            let ospf = &dev.neutral.routing.ospf_processes[proc_idx];
            let adv = process_advanced(&dev.neutral, ospf);
            for &area_id in active_areas {
                if area_id == 0 {
                    continue;
                }
                if !effective_area_type(ospf, adv, area_id).is_nssa_family() {
                    continue;
                }
                let key = (node.vrf.clone(), area_id);
                let cand = (node.router_id, idx);
                best_by_vrf_area
                    .entry(key)
                    .and_modify(|cur| {
                        if cand.0 > cur.0
                            || (cand.0 == cur.0
                                && nodes[cand.1].device_name > nodes[cur.1].device_name)
                        {
                            *cur = cand;
                        }
                    })
                    .or_insert(cand);
            }
        }
    }

    for ((_, area_id), (_, elected_idx)) in best_by_vrf_area {
        nodes[elected_idx].nssa_translator_areas.insert(area_id);
    }
}

/// Identifies degree-1 pure OSPF stub nodes that can be virtually projected from
/// their single parent's converged table without allocating a dense `OspfTable`.
fn detect_ospf_stub_nodes(is_abr_node: &[bool], nodes: &mut [OspfNodeMeta]) {
    let n = nodes.len();
    // Track outgoing adjacency targets per node:
    // None = no outgoing edges, Some(Some(t)) = all outgoing edges go to t,
    // Some(None) = outgoing edges go to 2+ distinct nodes.
    let mut outgoing_target: Vec<Option<Option<usize>>> = vec![None; n];
    for (dst_idx, node) in nodes.iter().enumerate() {
        for edge in &node.incoming_edges {
            let src = edge.src_idx;
            outgoing_target[src] = match outgoing_target[src] {
                None => Some(Some(dst_idx)),
                Some(Some(existing)) if existing == dst_idx => Some(Some(existing)),
                _ => Some(None),
            };
        }
    }

    let default_prefix = default_ipv4_prefix();
    let mut is_folded = vec![false; n];
    let mut has_folded_child = vec![false; n];

    for u in 0..n {
        if has_folded_child[u] || is_abr_node[u] {
            continue;
        }
        let node = &nodes[u];
        let basic_stub_ok = node.incoming_edges.len() == 1
            && node.area_ranges.is_empty()
            && node.nssa_translator_areas.is_empty()
            && !node.has_dynamic_originations;
        let default_ad_ok = !node.suppresses_learned_default
            && node.internal_ad == OSPF_ADMIN_DISTANCE
            && node.external_ad == OSPF_ADMIN_DISTANCE;
        if !basic_stub_ok || !default_ad_ok {
            continue;
        }
        let edge = &node.incoming_edges[0];
        let p = edge.src_idx;
        if p == u
            || is_folded[p]
            || !nodes[p].area_ranges.is_empty()
            || edge.src_max_metric_summary_lsa.is_some()
        {
            continue;
        }
        let non_transit = match outgoing_target[u] {
            None => true,
            Some(Some(target)) => target == p,
            Some(None) => false,
        };
        if !non_transit {
            continue;
        }
        if node
            .active_areas_per_proc
            .iter()
            .any(|areas| areas.iter().any(|&a| a != edge.dst_area))
        {
            continue;
        }
        if node.static_routes.iter().any(|(pfx, r)| {
            *pfx == default_prefix
                || r.kind != OspfRouteKind::IntraArea
                || r.forwarder_cost != 0
                || !r.locally_originated
                || r.nssa_type7
                || r.area != edge.dst_area
        }) {
            continue;
        }

        let stub_meta = OspfStubProjectionKey {
            parent_idx: p,
            dst_area: edge.dst_area,
            effective_link_area_type: edge.effective_link_area_type,
            src_is_abr: edge.src_is_abr,
            src_max_metric: edge.src_max_metric,
            dst_cost: edge.dst_cost,
        };
        nodes[u].stub_meta = Some(stub_meta);
        is_folded[u] = true;
        has_folded_child[p] = true;
    }
}

fn default_ipv4_prefix() -> IpPrefix {
    IpPrefix::V4(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0).unwrap_or_else(|_| unreachable!()))
}

fn process_advanced<'a>(
    config: &'a NeutralConfig,
    ospf: &OspfProcess,
) -> Option<&'a OspfAdvancedConfig> {
    config.ospf_advanced_for(&ospf.vrf, &ospf.process_id)
}

fn effective_area_type(
    ospf: &OspfProcess,
    adv: Option<&OspfAdvancedConfig>,
    area_id: u32,
) -> OspfAreaType {
    let fallback = ospf.areas.get(&area_id);
    adv.map_or_else(
        || {
            fallback.map_or(OspfAreaType::Normal, |a| {
                if a.stub {
                    OspfAreaType::Stub
                } else if a.nssa {
                    OspfAreaType::Nssa
                } else {
                    OspfAreaType::Normal
                }
            })
        },
        |a| a.effective_area_type(area_id, fallback),
    )
}

fn effective_network_type(adv: Option<&OspfAdvancedConfig>, iface_name: &str) -> OspfNetworkType {
    adv.map_or_else(
        || {
            if is_loopback_interface_name(iface_name) {
                OspfNetworkType::Loopback
            } else {
                OspfNetworkType::Broadcast
            }
        },
        |a| a.effective_network_type(iface_name),
    )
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

fn fingerprint_ospf_table(table: &OspfTable, prefixes: &[IpPrefix]) -> (usize, u128) {
    let mut acc: u128 = 0;
    table.for_each_occupied(|prefix_id, entry| {
        let prefix = prefixes[prefix_id as usize];
        acc = acc.wrapping_add(hash_ospf_table_entry(prefix, entry, &table.overflow));
    });
    (table.len(), acc)
}

fn hash_dynamic_route(node_idx: usize, prefix: IpPrefix, entry: &OspfRouteEntry) -> u128 {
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

struct DynamicOriginations {
    per_node: FxHashMap<usize, Vec<PrefixedOspfRoute>>,
    fingerprint: (usize, u128),
}

fn collect_dynamic_originations(
    ctx: &OspfContext,
    snapshot: &NetworkSnapshot,
    ribs: &BTreeMap<String, BTreeMap<String, VrfRib>>,
) -> DynamicOriginations {
    let mut per_node: FxHashMap<usize, Vec<PrefixedOspfRoute>> = FxHashMap::default();
    let mut total_count: usize = 0;
    let mut acc: u128 = 0;

    for (idx, node) in ctx.nodes.iter().enumerate() {
        if !node.has_dynamic_originations {
            continue;
        }
        let Some(device) = snapshot.devices().get(&node.device_name) else {
            continue;
        };
        let Some(vrf_rib) = ribs.get(&node.device_name).and_then(|m| m.get(&node.vrf)) else {
            continue;
        };
        let mut dyn_buf = Vec::new();
        for (&proc_idx, active_areas) in node
            .process_indices
            .iter()
            .zip(node.active_areas_per_proc.iter())
        {
            let ospf = &device.neutral.routing.ospf_processes[proc_idx];
            let adv = process_advanced(&device.neutral, ospf);
            seed_redistributed_routes(
                &device.neutral,
                ospf,
                adv,
                active_areas,
                vrf_rib,
                &mut dyn_buf,
            );
            seed_default_information_originate(
                &device.neutral,
                ospf,
                adv,
                active_areas,
                vrf_rib,
                &mut dyn_buf,
            );
        }
        if !dyn_buf.is_empty() {
            total_count += dyn_buf.len();
            for (prefix, entry) in &dyn_buf {
                acc = acc.wrapping_add(hash_dynamic_route(idx, *prefix, entry));
            }
            per_node.insert(idx, dyn_buf);
        }
    }

    DynamicOriginations {
        per_node,
        fingerprint: (total_count, acc),
    }
}

/// Converges per-`(device, vrf)` OSPF tables in-place without double-buffering
/// the full fabric [`OspfState`], returning the set of device names whose OSPF
/// tables changed.
///
/// On `iter > 1`, skips convergence entirely when no dynamic-origination node is
/// dirty or when redistributed / default-originate inputs are unchanged.
pub(crate) fn step_ospf_state_in_place(
    iter: usize,
    max_steps: usize,
    ctx: &OspfContext,
    snapshot: &NetworkSnapshot,
    ribs: &BTreeMap<String, BTreeMap<String, VrfRib>>,
    state: &mut OspfState,
    dirty_devices: Option<&FxHashSet<String>>,
) -> FxHashSet<String> {
    if iter > 1 && !ctx.any_dynamic_originations {
        state.clear_changed();
        return FxHashSet::default();
    }
    if iter > 1
        && let Some(dirty) = dirty_devices
        && !ctx
            .nodes
            .iter()
            .any(|n| n.has_dynamic_originations && dirty.contains(&n.device_name))
    {
        state.clear_changed();
        return FxHashSet::default();
    }

    let dyn_orig = if ctx.any_dynamic_originations {
        let collected = collect_dynamic_originations(ctx, snapshot, ribs);
        if iter > 1 && state.last_dynamic_fp == Some(collected.fingerprint) {
            state.clear_changed();
            return FxHashSet::default();
        }
        state.last_dynamic_fp = Some(collected.fingerprint);
        Some(collected.per_node)
    } else {
        None
    };

    converge_ospf_state_in_place(ctx, max_steps, dyn_orig, state);
    state.changed_devices(ctx)
}

fn converge_ospf_state_in_place(
    ctx: &OspfContext,
    max_steps: usize,
    dyn_orig: Option<FxHashMap<usize, Vec<PrefixedOspfRoute>>>,
    state: &mut OspfState,
) {
    let num_nodes = ctx.nodes.len();
    let default_prefix = default_ipv4_prefix();
    let default_prefix_id = state.intern_prefix(default_prefix);
    state.default_prefix_id = default_prefix_id;
    for node in &ctx.nodes {
        for (prefix, _) in &node.static_routes {
            let _ = state.intern_prefix(*prefix);
        }
        for range in &node.area_ranges {
            if !range.not_advertise {
                let _ = state.intern_prefix(IpPrefix::V4(range.prefix));
            }
        }
    }
    if let Some(dyn_map) = &dyn_orig {
        for routes in dyn_map.values() {
            for (prefix, _) in routes {
                let _ = state.intern_prefix(*prefix);
            }
        }
    }

    let resolved_ranges: Vec<Vec<ResolvedAreaRange>> = ctx
        .nodes
        .iter()
        .map(|node| {
            node.area_ranges
                .iter()
                .map(|r| ResolvedAreaRange {
                    area_id: r.area_id,
                    prefix: r.prefix,
                    prefix_id: if r.not_advertise {
                        0
                    } else {
                        state.prefix_to_id[&IpPrefix::V4(r.prefix)]
                    },
                    not_advertise: r.not_advertise,
                    cost: r.cost,
                })
                .collect()
        })
        .collect();

    let num_prefixes = state.prefixes.len();
    for (idx, table) in state.tables.iter_mut().enumerate() {
        if ctx.nodes[idx].stub_meta.is_none() {
            table.reset_for_prefix_count(num_prefixes);
        }
    }

    let mut local_defaults: Vec<Vec<OspfRouteEntry>> = vec![Vec::new(); num_nodes];
    let mut deltas = OspfDeltaCsr::new(num_nodes);

    seed_ospf_frontier(
        ctx,
        dyn_orig,
        &state.prefix_to_id,
        num_prefixes,
        default_prefix_id,
        &mut state.tables,
        &mut local_defaults,
        &mut deltas,
    );
    run_ospf_frontier_propagation(
        ctx,
        max_steps,
        num_prefixes,
        default_prefix_id,
        &state.prefixes,
        &resolved_ranges,
        &mut state.tables,
        deltas,
    );
    finalize_ospf_in_place(default_prefix_id, local_defaults, state);
}

fn push_deduped_delta_entries(
    dst_delta: &mut Vec<OspfDeltaRoute>,
    prefix_id: u32,
    entries: &[OspfRouteEntry],
) {
    let start = dst_delta.len();
    for entry in entries {
        let cand = OspfDeltaRoute::from_entry(prefix_id, entry);
        if !dst_delta[start..].contains(&cand) {
            dst_delta.push(cand);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn seed_ospf_frontier(
    ctx: &OspfContext,
    mut dyn_orig: Option<FxHashMap<usize, Vec<PrefixedOspfRoute>>>,
    prefix_to_id: &FxHashMap<IpPrefix, u32>,
    num_prefixes: usize,
    default_prefix_id: u32,
    tables: &mut [OspfTable],
    local_defaults: &mut [Vec<OspfRouteEntry>],
    deltas: &mut OspfDeltaCsr,
) {
    let mut dirty = DirtyPrefixBitset::new(num_prefixes);
    deltas.routes.clear();
    deltas.offsets[0] = 0;
    for (idx, node) in ctx.nodes.iter().enumerate() {
        let table = &mut tables[idx];
        if let Some(stub_meta) = node.stub_meta {
            let mut local_routes: Vec<(u32, u32)> = Vec::with_capacity(node.static_routes.len());
            for (prefix, entry) in &node.static_routes {
                let prefix_id = prefix_to_id[prefix];
                if let Some(slot) = local_routes.iter_mut().find(|(pid, _)| *pid == prefix_id) {
                    if entry.cost < slot.1 {
                        slot.1 = entry.cost;
                    }
                } else {
                    local_routes.push((prefix_id, entry.cost));
                }
            }
            local_routes.sort_unstable_by_key(|&(pid, _)| pid);
            for &(prefix_id, cost) in &local_routes {
                deltas.routes.push(OspfDeltaRoute {
                    prefix_id,
                    area: stub_meta.dst_area,
                    cost,
                    forwarder_cost: 0,
                    kind: OspfRouteKind::IntraArea,
                    nssa_type7: false,
                    locally_originated: true,
                });
            }
            table.reset_for_stub(stub_meta, local_routes.into_boxed_slice());
            deltas.offsets[idx + 1] = deltas.routes.len();
            continue;
        }

        let mut seed_route = |prefix: IpPrefix, entry: OspfRouteEntry| {
            let prefix_id = prefix_to_id[&prefix];
            if prefix_id == default_prefix_id && entry.locally_originated {
                local_defaults[idx].push(entry);
                dirty.insert(default_prefix_id);
            } else if table.insert_candidate(prefix_id, entry) {
                dirty.insert(prefix_id);
            }
        };
        for (prefix, entry) in &node.static_routes {
            seed_route(*prefix, entry.clone());
        }
        if let Some(dyn_buf) = dyn_orig.as_mut().and_then(|m| m.remove(&idx)) {
            for (prefix, entry) in dyn_buf {
                seed_route(prefix, entry);
            }
        }

        dirty.drain_set_bits(|prefix_id| {
            table.push_deduped_delta(&mut deltas.routes, prefix_id);
            if prefix_id == default_prefix_id && !local_defaults[idx].is_empty() {
                push_deduped_delta_entries(
                    &mut deltas.routes,
                    default_prefix_id,
                    &local_defaults[idx],
                );
            }
        });
        deltas.offsets[idx + 1] = deltas.routes.len();
    }
}

#[allow(clippy::too_many_arguments)]
fn relax_ospf_node_chunk(
    base_idx: usize,
    nodes: &[OspfNodeMeta],
    default_prefix_id: u32,
    prefixes: &[IpPrefix],
    resolved_ranges: &[Vec<ResolvedAreaRange>],
    deltas: &OspfDeltaCsr,
    table_chunk: &mut [OspfTable],
    next_dirty_chunk: &mut [DirtyPrefixBitset],
) -> bool {
    let mut any_active = false;
    for (offset, (dst_table, dst_dirty)) in table_chunk
        .iter_mut()
        .zip(next_dirty_chunk.iter_mut())
        .enumerate()
    {
        if dst_table.is_stub() {
            continue;
        }
        let in_edges = &nodes[base_idx + offset].incoming_edges;
        if in_edges.is_empty() {
            continue;
        }
        for (adj_idx, adj) in in_edges.iter().enumerate() {
            let src_delta = deltas.node_slice(adj.src_idx);
            if src_delta.is_empty() {
                continue;
            }
            let src_ranges = &resolved_ranges[adj.src_idx];
            let src_nssa_areas = &nodes[adj.src_idx].nssa_translator_areas;
            let adj_idx_u32 = u32::try_from(adj_idx).unwrap_or(u32::MAX);
            for r in src_delta {
                let mut target_prefix_id = r.prefix_id;
                let mut eff_route = *r;
                let abr_summary_eligible = adj.src_is_abr
                    && r.kind == OspfRouteKind::IntraArea
                    && r.area != adj.dst_area
                    && !src_ranges.is_empty();
                if abr_summary_eligible
                    && let IpPrefix::V4(cand_v4) = prefixes[r.prefix_id as usize]
                    && let Some(matched) = src_ranges
                        .iter()
                        .find(|rg| rg.area_id == r.area && ipv4_range_covers(rg.prefix, cand_v4))
                {
                    if matched.not_advertise {
                        continue;
                    }
                    target_prefix_id = matched.prefix_id;
                    if let Some(explicit_cost) = matched.cost {
                        eff_route.cost = explicit_cost;
                    }
                }
                let backbone_inter_to_non_zero =
                    r.kind == OspfRouteKind::InterArea && adj.dst_area != 0 && r.area == 0;
                let is_abr_summary_crossing = adj.src_is_abr
                    && r.area != adj.dst_area
                    && (r.kind == OspfRouteKind::IntraArea || backbone_inter_to_non_zero);
                if is_abr_summary_crossing
                    && let Some(summary_cost) = adj.src_max_metric_summary_lsa
                {
                    eff_route.cost = summary_cost;
                }
                let hop_cost =
                    if is_abr_summary_crossing && adj.src_max_metric_summary_lsa.is_some() {
                        adj.dst_cost
                    } else if adj.src_max_metric && !r.locally_originated {
                        OSPF_MAX_METRIC_COST
                    } else {
                        adj.dst_cost
                    };
                let src_can_translate_nssa = r.nssa_type7 && src_nssa_areas.contains(&r.area);
                let Some((new_kind, new_nssa_type7, new_cost, new_forwarder_cost)) =
                    evaluate_propagated_route(
                        &eff_route,
                        adj.dst_area,
                        adj.effective_link_area_type,
                        adj.src_is_abr,
                        src_can_translate_nssa,
                        hop_cost,
                        default_prefix_id,
                    )
                else {
                    continue;
                };
                if target_prefix_id == default_prefix_id
                    && nodes[base_idx + offset].suppresses_learned_default
                {
                    continue;
                }
                if dst_table.insert_propagated_candidate(
                    in_edges,
                    target_prefix_id,
                    adj.dst_area,
                    new_kind,
                    new_cost,
                    new_forwarder_cost,
                    new_nssa_type7,
                    adj_idx_u32,
                ) {
                    dst_dirty.insert(target_prefix_id);
                    any_active = true;
                }
            }
        }
    }
    any_active
}

#[allow(clippy::too_many_arguments)]
fn run_ospf_frontier_propagation(
    ctx: &OspfContext,
    max_steps: usize,
    num_prefixes: usize,
    default_prefix_id: u32,
    prefixes: &[IpPrefix],
    resolved_ranges: &[Vec<ResolvedAreaRange>],
    tables: &mut [OspfTable],
    mut deltas: OspfDeltaCsr,
) {
    if deltas.is_empty() || max_steps == 0 {
        return;
    }
    let num_nodes = ctx.nodes.len();
    let mut next_dirty: Vec<DirtyPrefixBitset> = ctx
        .nodes
        .iter()
        .map(|node| {
            if node.stub_meta.is_some() {
                DirtyPrefixBitset::new(0)
            } else {
                DirtyPrefixBitset::new(num_prefixes)
            }
        })
        .collect();
    let workers = crate::parallel_worker_count(num_nodes);

    for step in 0..max_steps {
        if deltas.is_empty() {
            break;
        }
        let any_active = if workers <= 1 {
            relax_ospf_node_chunk(
                0,
                &ctx.nodes,
                default_prefix_id,
                prefixes,
                resolved_ranges,
                &deltas,
                tables,
                &mut next_dirty,
            )
        } else {
            let chunk_size = num_nodes.div_ceil(workers);
            std::thread::scope(|s| {
                tables
                    .chunks_mut(chunk_size)
                    .zip(next_dirty.chunks_mut(chunk_size))
                    .enumerate()
                    .map(|(chunk_idx, (t_chunk, d_chunk))| {
                        let deltas_ref = &deltas;
                        let nodes_ref = &ctx.nodes;
                        s.spawn(move || {
                            relax_ospf_node_chunk(
                                chunk_idx * chunk_size,
                                nodes_ref,
                                default_prefix_id,
                                prefixes,
                                resolved_ranges,
                                deltas_ref,
                                t_chunk,
                                d_chunk,
                            )
                        })
                    })
                    .collect::<Vec<_>>()
                    .into_iter()
                    .fold(false, |active, h| {
                        active | h.join().unwrap_or_else(|e| std::panic::resume_unwind(e))
                    })
            })
        };

        if !any_active || step + 1 == max_steps {
            break;
        }
        deltas.materialize_from_dirty(tables, &mut next_dirty);
    }
}

fn finalize_ospf_chunk_in_place(
    default_prefix_id: u32,
    prefixes: &[IpPrefix],
    tables: &mut [OspfTable],
    local_defaults: &mut [Vec<OspfRouteEntry>],
    table_fps: &mut [(usize, u128)],
    changed: &mut [bool],
) {
    for idx in 0..tables.len() {
        let table = &mut tables[idx];
        if table.is_stub() {
            continue;
        }
        if !local_defaults[idx].is_empty() {
            let lds = std::mem::take(&mut local_defaults[idx]);
            table.append_unfiltered(default_prefix_id, lds);
        }
        table.sort_and_dedup();
        let new_fp = fingerprint_ospf_table(table, prefixes);
        let is_changed = new_fp != table_fps[idx];
        changed[idx] = is_changed;
        table_fps[idx] = new_fp;
    }
}

fn finalize_ospf_in_place(
    default_prefix_id: u32,
    mut local_defaults: Vec<Vec<OspfRouteEntry>>,
    state: &mut OspfState,
) {
    let num_nodes = state.tables.len();
    let workers = crate::parallel_worker_count(num_nodes);
    let prefixes_ref: &[IpPrefix] = &state.prefixes;
    if workers <= 1 {
        finalize_ospf_chunk_in_place(
            default_prefix_id,
            prefixes_ref,
            &mut state.tables,
            &mut local_defaults,
            &mut state.table_fps,
            &mut state.changed,
        );
    } else {
        let chunk_size = num_nodes.div_ceil(workers);
        std::thread::scope(|s| {
            let handles: Vec<_> = state
                .tables
                .chunks_mut(chunk_size)
                .zip(local_defaults.chunks_mut(chunk_size))
                .zip(state.table_fps.chunks_mut(chunk_size))
                .zip(state.changed.chunks_mut(chunk_size))
                .map(|(((t_chunk, ld_chunk), fp_chunk), ch_chunk)| {
                    s.spawn(move || {
                        finalize_ospf_chunk_in_place(
                            default_prefix_id,
                            prefixes_ref,
                            t_chunk,
                            ld_chunk,
                            fp_chunk,
                            ch_chunk,
                        );
                    })
                })
                .collect();
            for h in handles {
                h.join().unwrap_or_else(|e| std::panic::resume_unwind(e));
            }
        });
    }

    for idx in 0..num_nodes {
        if let Some(parent_idx) = state.tables[idx].stub_parent_idx() {
            let parent_fp = state.table_fps[parent_idx];
            let is_changed = state.changed[parent_idx] || state.table_fps[idx] != parent_fp;
            state.changed[idx] = is_changed;
            state.table_fps[idx] = parent_fp;
        }
    }
}

/// Borrowed view of an OSPF next-hop for zero-allocation direct [`crate::PackedVrfRib`]
/// construction.
pub(crate) enum BorrowedOspfNextHop<'a> {
    /// Adjacency index into the VRF's [`OspfVrfView::adjacencies`] sequence.
    Adjacency(usize),
    /// Discard / summary null next-hop.
    Discard,
    /// Rare fallback for non-adjacency `OspfNextHop::Other` routes.
    Other(&'a RibNextHop),
}

impl BorrowedOspfNextHop<'_> {
    fn to_rib_next_hop(&self, incoming_edges: &[OspfIncomingAdjacency]) -> RibNextHop {
        match *self {
            Self::Adjacency(adj_idx) => {
                let adj = &incoming_edges[adj_idx];
                RibNextHop::InterfaceAndIp {
                    interface: adj.egress_iface.to_string(),
                    address: adj.peer_ip,
                }
            }
            Self::Discard => RibNextHop::Discard,
            Self::Other(nh) => nh.clone(),
        }
    }
}

fn for_each_stub_projected_route(
    prefixes: &[IpPrefix],
    default_prefix_id: u32,
    parent_table: &OspfTable,
    parent_nssa_translator_areas: &BTreeSet<u32>,
    meta: OspfStubProjectionKey,
    local_routes: &[(u32, u32)],
    mut f: impl FnMut(IpPrefix, RouteProtocol, u32),
) {
    let eval_delta = |delta: &OspfDeltaRoute| {
        let hop_cost = if meta.src_max_metric && !delta.locally_originated {
            OSPF_MAX_METRIC_COST
        } else {
            meta.dst_cost
        };
        let src_can_translate_nssa =
            delta.nssa_type7 && parent_nssa_translator_areas.contains(&delta.area);
        evaluate_propagated_route(
            delta,
            meta.dst_area,
            meta.effective_link_area_type,
            meta.src_is_abr,
            src_can_translate_nssa,
            hop_cost,
            default_prefix_id,
        )
        .map(|(new_kind, _new_nssa, new_cost, new_fc)| (new_kind, new_cost, new_fc))
    };

    parent_table.for_each_occupied(|prefix_id, entry| {
        let best = if entry.is_overflow() {
            parent_table.overflow[entry.overflow_idx()]
                .iter()
                .filter_map(|r| eval_delta(&OspfDeltaRoute::from_entry(prefix_id, r)))
                .min()
        } else {
            eval_delta(&OspfDeltaRoute::from_inline(prefix_id, entry))
        };

        let Some((new_kind, new_cost, new_fc)) = best else {
            return;
        };

        if let Ok(local_idx) = local_routes.binary_search_by_key(&prefix_id, |&(pid, _)| pid) {
            let local_cost = local_routes[local_idx].1;
            if (new_kind, new_cost, new_fc) > (OspfRouteKind::IntraArea, local_cost, 0) {
                return;
            }
        }

        f(
            prefixes[prefix_id as usize],
            new_kind.to_route_protocol(),
            new_cost,
        );
    });
}

/// Structural key identifying a stub-projected OSPF remote route table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct OspfStubProjectionKey {
    pub(crate) parent_idx: usize,
    pub(crate) dst_area: u32,
    pub(crate) effective_link_area_type: OspfAreaType,
    pub(crate) src_is_abr: bool,
    pub(crate) src_max_metric: bool,
    pub(crate) dst_cost: u32,
}

/// Visits every remote route projected from `key.parent_idx` without any per-stub
/// `local_routes` filtering (used to build shared stub templates once per unique key).
pub(crate) fn for_each_ospf_stub_template_route(
    ctx: &OspfContext,
    ospf_state: &OspfState,
    key: OspfStubProjectionKey,
    f: impl FnMut(IpPrefix, RouteProtocol, u32),
) {
    let parent_table = &ospf_state.tables[key.parent_idx];
    let parent_nssa = &ctx.nodes[key.parent_idx].nssa_translator_areas;
    for_each_stub_projected_route(
        &ospf_state.prefixes,
        ospf_state.default_prefix_id,
        parent_table,
        parent_nssa,
        key,
        &[],
        f,
    );
}

/// Read-only view over a single `(device, vrf)` converged OSPF table and its incoming adjacencies.
pub(crate) struct OspfVrfView<'a> {
    vrf: &'a str,
    prefixes: &'a [IpPrefix],
    default_prefix_id: u32,
    incoming_edges: &'a [OspfIncomingAdjacency],
    table: &'a OspfTable,
    parent_table: Option<&'a OspfTable>,
    parent_nssa_translator_areas: Option<&'a BTreeSet<u32>>,
    internal_ad: u8,
    external_ad: u8,
}

impl<'a> OspfVrfView<'a> {
    #[inline]
    pub(crate) const fn vrf(&self) -> &'a str {
        self.vrf
    }

    /// Returns the effective administrative distance for `protocol` in this OSPF VRF.
    #[inline]
    pub(crate) const fn admin_distance_for(&self, protocol: RouteProtocol) -> u8 {
        match protocol {
            RouteProtocol::OspfE1 | RouteProtocol::OspfE2 => self.external_ad,
            _ => self.internal_ad,
        }
    }

    #[inline]
    pub(crate) fn route_count(&self) -> usize {
        self.parent_table
            .map_or_else(|| self.table.len(), OspfTable::len)
    }

    pub(crate) fn adjacencies(&self) -> impl Iterator<Item = (&'a str, IpAddr)> + 'a {
        self.incoming_edges
            .iter()
            .map(|adj| (adj.egress_iface.as_ref(), adj.peer_ip))
    }

    /// If this VRF is a single-uplink stub projection, returns its structural key,
    /// its single `(egress_iface, peer_ip)` adjacency, and its local OSPF route prefixes.
    pub(crate) fn stub_projection_info(
        &self,
    ) -> Option<(OspfStubProjectionKey, (&'a str, IpAddr), Vec<IpPrefix>)> {
        let [adj] = self.incoming_edges else {
            return None;
        };
        let OspfTableStorage::StubOf { meta, local_routes } = &self.table.storage else {
            return None;
        };
        self.parent_table?;
        let local_prefixes = local_routes
            .iter()
            .map(|&(pid, _)| self.prefixes[pid as usize])
            .collect();
        Some((
            *meta,
            (adj.egress_iface.as_ref(), adj.peer_ip),
            local_prefixes,
        ))
    }

    pub(crate) fn for_each_route(
        &self,
        mut f: impl FnMut(IpPrefix, RouteProtocol, u32, BorrowedOspfNextHop<'a>),
    ) {
        if let OspfTableStorage::StubOf { meta, local_routes } = &self.table.storage {
            if let (Some(parent_table), Some(parent_nssa)) =
                (self.parent_table, self.parent_nssa_translator_areas)
            {
                for_each_stub_projected_route(
                    self.prefixes,
                    self.default_prefix_id,
                    parent_table,
                    parent_nssa,
                    *meta,
                    local_routes,
                    |prefix, protocol, cost| {
                        f(prefix, protocol, cost, BorrowedOspfNextHop::Adjacency(0));
                    },
                );
            }
            return;
        }

        self.table
            .for_each_non_local_route(|prefix_id, protocol, cost, nh| {
                f(self.prefixes[prefix_id as usize], protocol, cost, nh);
            });
    }
}

/// Visits each non-empty converged OSPF VRF table for `device_name` without allocating `RibRoute`s.
pub(crate) fn for_each_device_ospf_vrf<'a>(
    device_name: &str,
    ctx: &'a OspfContext,
    ospf_state: &'a OspfState,
    mut f: impl FnMut(OspfVrfView<'a>),
) {
    let Some(indices) = ctx.nodes_by_device.get(device_name) else {
        return;
    };
    for &idx in indices {
        let node = &ctx.nodes[idx];
        let table = &ospf_state.tables[idx];
        let (parent_table, parent_nssa_translator_areas) =
            if let Some(parent_idx) = table.stub_parent_idx() {
                let pt = &ospf_state.tables[parent_idx];
                if pt.is_empty() {
                    continue;
                }
                (Some(pt), Some(&ctx.nodes[parent_idx].nssa_translator_areas))
            } else {
                if table.is_empty() {
                    continue;
                }
                (None, None)
            };
        f(OspfVrfView {
            vrf: node.vrf.as_str(),
            prefixes: &ospf_state.prefixes,
            default_prefix_id: ospf_state.default_prefix_id,
            incoming_edges: &node.incoming_edges,
            table,
            parent_table,
            parent_nssa_translator_areas,
            internal_ad: node.internal_ad,
            external_ad: node.external_ad,
        });
    }
}

/// Appends converged remote OSPF routes for `device_name` into `dynamic_by_vrf`.
pub(crate) fn append_ospf_rib_routes(
    device_name: &str,
    ctx: &OspfContext,
    ospf_state: &OspfState,
    dynamic_by_vrf: &mut BTreeMap<String, Vec<RibRoute>>,
) {
    for_each_device_ospf_vrf(device_name, ctx, ospf_state, |view| {
        let bucket = dynamic_by_vrf.entry(view.vrf().to_string()).or_default();
        bucket.reserve(view.route_count());
        view.for_each_route(|prefix, protocol, metric, nh| {
            bucket.push(RibRoute {
                prefix,
                protocol,
                admin_distance: view.admin_distance_for(protocol),
                metric,
                next_hop: nh.to_rib_next_hop(view.incoming_edges),
                tag: None,
            });
        });
    });
}

/// Converges `OSPFv2` across `snapshot` and `topology` and returns per-device,
/// per-VRF [`RibRoute`] lists with configured `admin_distance` and
/// `external_admin_distance` overrides applied.
#[must_use]
pub fn compute_ospf_rib_routes(
    snapshot: &NetworkSnapshot,
    topology: &SynthesizedTopology,
    ribs: &BTreeMap<String, BTreeMap<String, VrfRib>>,
) -> BTreeMap<String, BTreeMap<String, Vec<RibRoute>>> {
    let ctx = OspfContext::build(snapshot, topology);
    let max_steps = ctx.nodes.len().saturating_add(4);
    let mut state = OspfState::empty(&ctx);
    let _ = step_ospf_state_in_place(1, max_steps, &ctx, snapshot, ribs, &mut state, None);
    let mut out = BTreeMap::new();
    for device_name in snapshot.devices().keys() {
        let mut by_vrf = BTreeMap::new();
        append_ospf_rib_routes(device_name, &ctx, &state, &mut by_vrf);
        if !by_vrf.is_empty() {
            out.insert(device_name.clone(), by_vrf);
        }
    }
    out
}

fn seed_abr_default_routes(
    ospf: &OspfProcess,
    adv: Option<&OspfAdvancedConfig>,
    active_areas: &BTreeSet<u32>,
    bucket: &mut Vec<PrefixedOspfRoute>,
) {
    let default_prefix = default_ipv4_prefix();
    for &area_id in active_areas {
        if area_id == 0 {
            continue;
        }
        let area_type = effective_area_type(ospf, adv, area_id);
        if area_type.auto_originates_abr_default() {
            let summary_default_cost = adv.and_then(|a| a.max_metric_summary_lsa).unwrap_or(1);
            bucket.push((
                default_prefix,
                OspfRouteEntry::local(
                    area_id,
                    OspfRouteKind::InterArea,
                    summary_default_cost,
                    false,
                    OspfNextHop::Discard,
                ),
            ));
        } else if area_type.is_nssa_family()
            && adv.is_some_and(|a| a.nssa_default_originate.contains(&area_id))
        {
            bucket.push((
                default_prefix,
                OspfRouteEntry::local(
                    area_id,
                    OspfRouteKind::ExternalE2,
                    1,
                    true,
                    OspfNextHop::Discard,
                ),
            ));
        }
    }
}

fn ospf_redistribute_policy_for_protocol(
    config: &NeutralConfig,
    ospf: &OspfProcess,
    adv: Option<&OspfAdvancedConfig>,
    protocol: RouteProtocol,
) -> Option<OspfRedistributePolicy> {
    match protocol {
        RouteProtocol::Connected => {
            effective_redistribute_policy(ospf, adv, OspfRedistributeSource::Connected)
        }
        RouteProtocol::Static => {
            effective_redistribute_policy(ospf, adv, OspfRedistributeSource::Static)
        }
        RouteProtocol::Ebgp => {
            effective_redistribute_policy(ospf, adv, OspfRedistributeSource::Bgp)
        }
        RouteProtocol::Ibgp => {
            if crate::control_plane::bgp_allows_redistribute_internal(config, &ospf.vrf) {
                effective_redistribute_policy(ospf, adv, OspfRedistributeSource::Bgp)
            } else {
                None
            }
        }
        RouteProtocol::EigrpInternal | RouteProtocol::EigrpExternal => {
            adv.and_then(|a| a.redistribute_eigrp.values().find(|p| p.enabled).cloned())
        }
        _ => None,
    }
}

fn seed_redistributed_routes(
    config: &NeutralConfig,
    ospf: &OspfProcess,
    adv: Option<&OspfAdvancedConfig>,
    active_areas: &BTreeSet<u32>,
    vrf_rib: &VrfRib,
    bucket: &mut Vec<PrefixedOspfRoute>,
) {
    let default_prefix = default_ipv4_prefix();
    let normal_area = active_areas
        .iter()
        .copied()
        .find(|&a| effective_area_type(ospf, adv, a) == OspfAreaType::Normal);
    let nssa_areas: Vec<u32> = active_areas
        .iter()
        .copied()
        .filter(|&a| {
            effective_area_type(ospf, adv, a).is_nssa_family()
                && !adv.is_some_and(|cfg| cfg.nssa_no_redistribution.contains(&a))
        })
        .collect();

    if normal_area.is_none() && nssa_areas.is_empty() {
        return;
    }

    let mut seeded_prefixes: BTreeSet<IpPrefix> = BTreeSet::new();
    for route in vrf_rib.all_routes() {
        if route.prefix == default_prefix {
            continue;
        }
        let Some(policy) = ospf_redistribute_policy_for_protocol(config, ospf, adv, route.protocol)
        else {
            continue;
        };

        let Some(final_metric) = eval_ospf_rib_route_redist_metric(config, adv, &policy, route)
        else {
            continue;
        };

        let kind = OspfRouteKind::from_external_metric_type(policy.metric_type);
        seeded_prefixes.insert(route.prefix);
        push_ospf_seeded_external(
            route.prefix,
            kind,
            final_metric,
            &route.next_hop,
            normal_area,
            &nssa_areas,
            bucket,
        );
    }

    // LV#26: `redistribute eigrp <asn>` in OSPF also redistributes connected subnets on active
    // interfaces participating in that EIGRP AS (even though they sit in the local RIB as Connected).
    if let Some(adv_cfg) = adv {
        seed_ospf_eigrp_connected_routes(
            config,
            ospf,
            adv_cfg,
            default_prefix,
            normal_area,
            &nssa_areas,
            &mut seeded_prefixes,
            bucket,
        );
    }
}

fn make_route_policy_context(
    prefix: IpPrefix,
    metric: u32,
    tag: Option<u32>,
    source_protocol: Option<RouteSourceProtocol>,
    is_external_route: bool,
) -> RoutePolicyContext {
    let mut ctx = RoutePolicyContext::new(prefix);
    ctx.metric = metric;
    ctx.tag = tag;
    ctx.source_protocol = source_protocol;
    ctx.is_external_route = is_external_route;
    ctx
}

fn eval_ospf_route_map(
    config: &NeutralConfig,
    rm_name: &str,
    ctx: &mut RoutePolicyContext,
) -> Option<bool> {
    let pol = config.policy.route_policies.get(rm_name)?;
    Some(evaluate_route_policy_with_acls(
        pol,
        ctx,
        &config.policy.prefix_lists,
        &config.policy.community_lists,
        &config.policy.as_path_lists,
        config.ipv4_acls_or_empty(),
    ))
}

fn eval_ospf_rib_route_redist_metric(
    config: &NeutralConfig,
    adv: Option<&OspfAdvancedConfig>,
    policy: &OspfRedistributePolicy,
    route: &RibRoute,
) -> Option<u32> {
    let seed_metric = policy
        .metric
        .or_else(|| adv.and_then(|a| a.default_metric))
        .unwrap_or(OSPF_DEFAULT_REDISTRIBUTE_METRIC);
    let Some(rm_name) = &policy.route_map else {
        return Some(seed_metric);
    };
    let pol = config.policy.route_policies.get(rm_name)?;
    let (src_proto, is_ext) = match route.protocol {
        RouteProtocol::Connected => (Some(RouteSourceProtocol::Connected), false),
        RouteProtocol::Static => (Some(RouteSourceProtocol::Static), false),
        RouteProtocol::Ebgp | RouteProtocol::Ibgp => (Some(RouteSourceProtocol::Bgp), true),
        RouteProtocol::EigrpInternal => (Some(RouteSourceProtocol::EigrpInternal), false),
        RouteProtocol::EigrpExternal => (Some(RouteSourceProtocol::EigrpExternal), true),
        _ => (None, false),
    };
    let mut ctx =
        make_route_policy_context(route.prefix, route.metric, route.tag, src_proto, is_ext);
    let before_metric = ctx.metric;
    if !eval_ospf_route_map(config, rm_name, &mut ctx)? {
        return None;
    }
    if ctx.metric != before_metric
        || pol
            .statements
            .iter()
            .any(|s| s.set_metric == Some(before_metric))
    {
        Some(ctx.metric)
    } else {
        Some(seed_metric)
    }
}

fn push_ospf_seeded_external(
    prefix: IpPrefix,
    kind: OspfRouteKind,
    cost: u32,
    nh: &RibNextHop,
    normal_area: Option<u32>,
    nssa_areas: &[u32],
    bucket: &mut Vec<PrefixedOspfRoute>,
) {
    if let Some(area) = normal_area {
        bucket.push((
            prefix,
            OspfRouteEntry::local(
                area,
                kind,
                cost,
                false,
                OspfNextHop::Other(Box::new(nh.clone())),
            ),
        ));
    }
    for &nssa_area in nssa_areas {
        bucket.push((
            prefix,
            OspfRouteEntry::local(
                nssa_area,
                kind,
                cost,
                true,
                OspfNextHop::Other(Box::new(nh.clone())),
            ),
        ));
    }
}

#[allow(clippy::too_many_arguments)]
fn seed_ospf_eigrp_connected_routes(
    config: &NeutralConfig,
    ospf: &OspfProcess,
    adv_cfg: &OspfAdvancedConfig,
    default_prefix: IpPrefix,
    normal_area: Option<u32>,
    nssa_areas: &[u32],
    seeded_prefixes: &mut BTreeSet<IpPrefix>,
    bucket: &mut Vec<PrefixedOspfRoute>,
) {
    for (&src_asn, policy) in &adv_cfg.redistribute_eigrp {
        if !policy.enabled {
            continue;
        }
        for eigrp_proc in &config.routing.eigrp_processes {
            if eigrp_proc.vrf != ospf.vrf || eigrp_proc.asn != src_asn {
                continue;
            }
            let seed_metric = policy
                .metric
                .or(adv_cfg.default_metric)
                .unwrap_or(OSPF_DEFAULT_REDISTRIBUTE_METRIC);
            let kind = OspfRouteKind::from_external_metric_type(policy.metric_type);
            for iface in config.interfaces.values() {
                if !crate::eigrp_rip::interface_matches_eigrp_process(iface, eigrp_proc)
                    || ospf
                        .area_for_interface(&iface.name, iface.ipv4_addresses())
                        .is_some()
                {
                    continue;
                }
                for addr in iface.ipv4_addresses() {
                    let prefix = IpPrefix::V4(addr.canonical());
                    if prefix == default_prefix || !seeded_prefixes.insert(prefix) {
                        continue;
                    }
                    let mut ctx = make_route_policy_context(
                        prefix,
                        seed_metric,
                        None,
                        Some(RouteSourceProtocol::EigrpInternal),
                        false,
                    );
                    if let Some(rm_name) = &policy.route_map
                        && eval_ospf_route_map(config, rm_name, &mut ctx) != Some(true)
                    {
                        continue;
                    }
                    let nh = RibNextHop::Connected {
                        interface: iface.name.clone(),
                    };
                    push_ospf_seeded_external(
                        prefix,
                        kind,
                        ctx.metric,
                        &nh,
                        normal_area,
                        nssa_areas,
                        bucket,
                    );
                }
            }
        }
    }
}

fn effective_redistribute_policy(
    ospf: &OspfProcess,
    adv: Option<&OspfAdvancedConfig>,
    source: OspfRedistributeSource,
) -> Option<OspfRedistributePolicy> {
    if let Some(pol) = adv.and_then(|a| a.redistribute_policies.get(&source))
        && pol.enabled
    {
        return Some(pol.clone());
    }
    let basic_enabled = match source {
        OspfRedistributeSource::Connected => ospf.redistribute_connected,
        OspfRedistributeSource::Static => ospf.redistribute_static,
        OspfRedistributeSource::Bgp => false,
    };
    basic_enabled.then_some(OspfRedistributePolicy {
        enabled: true,
        route_map: None,
        metric: None,
        metric_type: OspfExternalMetricType::E2,
    })
}

fn seed_default_information_originate(
    config: &NeutralConfig,
    ospf: &OspfProcess,
    adv: Option<&OspfAdvancedConfig>,
    active_areas: &BTreeSet<u32>,
    vrf_rib: &VrfRib,
    bucket: &mut Vec<PrefixedOspfRoute>,
) {
    let Some(def_cfg) = adv.and_then(|a| a.default_information_originate.as_ref()) else {
        return;
    };
    let default_prefix = default_ipv4_prefix();
    let has_non_ospf_default = vrf_rib.routes_for_prefix(default_prefix).is_some_and(|rs| {
        rs.iter().any(|r| {
            !matches!(
                r.protocol,
                RouteProtocol::Ospf
                    | RouteProtocol::OspfInterArea
                    | RouteProtocol::OspfE1
                    | RouteProtocol::OspfE2
            )
        })
    });
    if !def_cfg.always && !has_non_ospf_default {
        return;
    }

    let mut ctx = make_route_policy_context(
        default_prefix,
        def_cfg.metric.unwrap_or(OSPF_DEFAULT_ORIGINATE_METRIC),
        None,
        None,
        false,
    );
    if let Some(rm_name) = &def_cfg.route_map
        && eval_ospf_route_map(config, rm_name, &mut ctx) != Some(true)
    {
        return;
    }

    let kind = OspfRouteKind::from_external_metric_type(def_cfg.metric_type);
    let normal_area = active_areas
        .iter()
        .copied()
        .find(|&a| effective_area_type(ospf, adv, a) == OspfAreaType::Normal);
    if let Some(area) = normal_area {
        bucket.push((
            default_prefix,
            OspfRouteEntry::local(area, kind, ctx.metric, false, OspfNextHop::Discard),
        ));
    }
}

const fn evaluate_propagated_route(
    r: &OspfDeltaRoute,
    dst_area: u32,
    dst_area_type: OspfAreaType,
    src_is_abr: bool,
    src_can_translate_nssa: bool,
    hop_cost: u32,
    default_prefix_id: u32,
) -> Option<(OspfRouteKind, bool, u32, u32)> {
    let (new_kind, new_nssa_type7) = match r.kind {
        OspfRouteKind::IntraArea => {
            if r.area == dst_area {
                (OspfRouteKind::IntraArea, false)
            } else if src_is_abr {
                if dst_area_type.blocks_inter_area_summary() {
                    return None;
                }
                (OspfRouteKind::InterArea, false)
            } else {
                return None;
            }
        }
        OspfRouteKind::InterArea => {
            if r.area == dst_area {
                if dst_area_type.blocks_inter_area_summary() && r.prefix_id != default_prefix_id {
                    return None;
                }
                (OspfRouteKind::InterArea, false)
            } else if src_is_abr && dst_area != 0 && r.area == 0 {
                if dst_area_type.blocks_inter_area_summary() {
                    return None;
                }
                (OspfRouteKind::InterArea, false)
            } else {
                return None;
            }
        }
        OspfRouteKind::ExternalE1 | OspfRouteKind::ExternalE2 => {
            if r.nssa_type7 {
                if r.area == dst_area && dst_area_type.is_nssa_family() {
                    (r.kind, true)
                } else if src_is_abr
                    && src_can_translate_nssa
                    && dst_area == 0
                    && r.area != 0
                    && r.prefix_id != default_prefix_id
                {
                    // Elected NSSA ABR (highest router-ID per RFC 3101 §3.1) translates
                    // non-default Type-7 LSAs into Type-5 LSAs in Area 0.
                    (r.kind, false)
                } else {
                    return None;
                }
            } else {
                // Type-5 external LSA: blocked from Stub/TotallyStubby/NSSA/TotallyNssa areas.
                if dst_area_type.blocks_type5_external() {
                    return None;
                }
                (r.kind, false)
            }
        }
    };

    let (new_cost, new_forwarder_cost) = match new_kind {
        OspfRouteKind::ExternalE2 => (r.cost, r.forwarder_cost.saturating_add(hop_cost)),
        OspfRouteKind::IntraArea | OspfRouteKind::InterArea | OspfRouteKind::ExternalE1 => {
            (r.cost.saturating_add(hop_cost), 0)
        }
    };

    Some((new_kind, new_nssa_type7, new_cost, new_forwarder_cost))
}

fn find_active_ospf_iface<'a>(
    config: &'a NeutralConfig,
    vrf: &str,
    iface_name: &str,
) -> Option<(&'a OspfProcess, u32, u32)> {
    let iface = config.interfaces.get(iface_name)?;
    if !iface.is_enabled() || iface.vrf().unwrap_or(DEFAULT_VRF) != vrf {
        return None;
    }
    let ospf_match_addrs = ospf_match_addrs(config, iface);
    for ospf in &config.routing.ospf_processes {
        if ospf.vrf != vrf {
            continue;
        }
        if let Some(area) = ospf.area_for_interface(iface_name, ospf_match_addrs) {
            if ospf.is_interface_passive(iface_name) {
                return None;
            }
            let adv = process_advanced(config, ospf);
            let cost = effective_ospf_interface_cost(config, ospf, adv, iface_name);
            return Some((ospf, area, cost));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_prefix(octet: u8) -> IpPrefix {
        IpPrefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, octet, 0), 24).expect("valid prefix"))
    }

    fn sample_entry(cost: u32, adj_idx: u32) -> OspfRouteEntry {
        OspfRouteEntry {
            area: 0,
            cost,
            forwarder_cost: 0,
            next_hop: OspfNextHop::Adjacency(adj_idx),
            kind: OspfRouteKind::IntraArea,
            nssa_type7: false,
            locally_originated: false,
        }
    }

    fn test_local_route(area: u32, kind: OspfRouteKind, cost: u32) -> OspfRouteEntry {
        OspfRouteEntry {
            area,
            cost,
            forwarder_cost: 0,
            next_hop: OspfNextHop::Connected(0),
            kind,
            nssa_type7: false,
            locally_originated: true,
        }
    }

    fn test_adj(
        src_idx: usize,
        dst_cost: u32,
        peer_octet: u8,
        iface: &str,
    ) -> OspfIncomingAdjacency {
        OspfIncomingAdjacency {
            src_idx,
            dst_area: 0,
            effective_link_area_type: OspfAreaType::Normal,
            src_is_abr: false,
            src_max_metric: false,
            src_max_metric_summary_lsa: None,
            dst_cost,
            egress_iface: Arc::from(iface),
            peer_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, peer_octet)),
        }
    }

    fn test_node(
        name: &str,
        router_id: Option<Ipv4Addr>,
        areas: &[u32],
        static_routes: Vec<PrefixedOspfRoute>,
        incoming_edges: Vec<OspfIncomingAdjacency>,
    ) -> OspfNodeMeta {
        let mut node = OspfNodeMeta::new(name, DEFAULT_VRF);
        node.router_id = router_id;
        if !areas.is_empty() {
            node.process_indices = vec![0];
            node.active_areas_per_proc = vec![areas.iter().copied().collect()];
        }
        node.static_routes = static_routes;
        node.incoming_edges = incoming_edges;
        node
    }

    fn collect_view_rib_routes(view: &OspfVrfView<'_>) -> Vec<RibRoute> {
        let adjs: Vec<(String, IpAddr)> = view
            .adjacencies()
            .map(|(iface, ip)| (iface.to_string(), ip))
            .collect();
        let mut out = Vec::new();
        view.for_each_route(|prefix, protocol, metric, nh| {
            let next_hop = match nh {
                BorrowedOspfNextHop::Adjacency(idx) => RibNextHop::InterfaceAndIp {
                    interface: adjs[idx].0.clone(),
                    address: adjs[idx].1,
                },
                BorrowedOspfNextHop::Discard => RibNextHop::Discard,
                BorrowedOspfNextHop::Other(other) => other.clone(),
            };
            out.push(RibRoute {
                prefix,
                protocol,
                admin_distance: OSPF_ADMIN_DISTANCE,
                metric,
                next_hop,
                tag: None,
            });
        });
        out
    }

    #[test]
    fn compact_ospf_type_sizes_stay_bounded() {
        assert!(size_of::<OspfNextHop>() <= 16);
        assert!(size_of::<OspfRouteEntry>() <= 32);
        assert_eq!(size_of::<CompactOspfEntry>(), 8);
        assert_eq!(align_of::<CompactOspfEntry>(), 4);
        assert!(size_of::<OspfDeltaRoute>() <= 20);
    }

    fn assert_next_hop_u16_encoding_boundaries() {
        for (nh, expected_code) in [
            (OspfNextHop::Adjacency(0), Some(0x0000_u16)),
            (OspfNextHop::Adjacency(0x7FFF), Some(0x7FFF_u16)),
            (OspfNextHop::Adjacency(0x8000), None),
            (OspfNextHop::Connected(0), Some(0x8000_u16)),
            (OspfNextHop::Connected(0x7FFD), Some(0xFFFD_u16)),
            (OspfNextHop::Connected(0x7FFE), None),
            (OspfNextHop::Discard, Some(0xFFFE_u16)),
            (OspfNextHop::Other(Box::new(RibNextHop::Discard)), None),
        ] {
            let encoded = encode_inline_next_hop(&nh);
            assert_eq!(encoded, expected_code);
            if let Some(code) = encoded {
                assert_eq!(decode_inline_next_hop(code), nh);
            }
        }

        // 26-bit overflow index round-trip (including high bits > 16 bits).
        for idx in [0_u32, 0x0001_0005, 0x03FF_FFFF] {
            let ov_probe = CompactOspfEntry::new_overflow(&sample_entry(10, 0), idx);
            assert_eq!(ov_probe.mode(), MODE_OVERFLOW);
            assert_eq!(ov_probe.overflow_idx_u32(), idx);
            assert_eq!(ov_probe.overflow_idx(), idx as usize);
        }
    }

    fn verify_view_and_rib_export_match(
        prefixes: &[IpPrefix],
        in_edges: &[OspfIncomingAdjacency],
        table: &OspfTable,
        expected_rib_len: usize,
    ) {
        let (fp_count, fp_hash) = fingerprint_ospf_table(table, prefixes);
        assert_eq!(fp_count, prefixes.len());
        assert_ne!(fp_hash, 0);

        let view = OspfVrfView {
            vrf: DEFAULT_VRF,
            prefixes,
            default_prefix_id: 0,
            incoming_edges: in_edges,
            table,
            parent_table: None,
            parent_nssa_translator_areas: None,
            internal_ad: OSPF_ADMIN_DISTANCE,
            external_ad: OSPF_ADMIN_DISTANCE,
        };
        assert_eq!(view.route_count(), prefixes.len());
        let viewed = collect_view_rib_routes(&view);

        let mut appended = Vec::new();
        table.append_rib_routes(
            prefixes,
            in_edges,
            OSPF_ADMIN_DISTANCE,
            OSPF_ADMIN_DISTANCE,
            &mut appended,
        );
        assert_eq!(appended.len(), expected_rib_len);
        assert_eq!(viewed, appended);
    }

    #[test]
    #[allow(clippy::cognitive_complexity)]
    fn compact_8b_entry_inline_and_overflow_lossless_fidelity() {
        assert_eq!(size_of::<CompactOspfEntry>(), 8);
        assert_eq!(align_of::<CompactOspfEntry>(), 4);
        assert_next_hop_u16_encoding_boundaries();

        let prefixes = vec![
            sample_prefix(1),
            sample_prefix(2),
            sample_prefix(3),
            sample_prefix(4),
        ];
        let in_edges: Vec<OspfIncomingAdjacency> = (0_u8..5)
            .map(|i| {
                let mut adj = test_adj(usize::from(i), 10, i + 1, &format!("Ethernet{i}"));
                adj.peer_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, i + 1));
                adj
            })
            .collect();

        use OspfRouteKind::{ExternalE1, ExternalE2, InterArea, IntraArea};
        let mut table = new_test_table(prefixes.len());
        let ins = |t: &mut OspfTable, pid, area, kind, cost, fc, adj| {
            t.insert_propagated_candidate(&in_edges, pid, area, kind, cost, fc, false, adj)
        };

        // 1. Single-NH route at max inline area (1022) stays inline with zero overflow allocations.
        assert!(ins(&mut table, 0, INLINE_MAX_AREA, InterArea, 42, 0, 2));
        assert_eq!(table.overflow.len(), 0);
        let p0 = table.get(0).expect("prefix 0");
        assert!(!p0.is_overflow());
        assert_eq!(p0.inline_nh(), 2);
        assert_eq!(p0.inline_area(), INLINE_MAX_AREA);
        assert_eq!(p0.forwarder_cost(&table.overflow), 0);

        // 2. ExternalE2 with forwarder_cost != 0 spills seamlessly and tie-breaks accurately.
        for (fc, adj_idx, expected) in [(30, 0, true), (40, 1, false), (15, 2, true), (15, 1, true)]
        {
            assert_eq!(ins(&mut table, 1, 0, ExternalE2, 20, fc, adj_idx), expected);
        }
        let p1 = table.get(1).expect("prefix 1");
        assert_eq!(p1.mode(), MODE_OVERFLOW);
        assert_eq!(p1.forwarder_cost(&table.overflow), 15);
        assert_eq!(table.overflow[p1.overflow_idx()].len(), 2);

        // 3. Area >= 1023 (e.g. 1023 and 16_777_217) spills seamlessly without truncating area.
        let wide_area = 16_777_217_u32;
        assert!(ins(&mut table, 2, wide_area, IntraArea, 12, 0, 0));
        let p2 = table.get(2).expect("prefix 2");
        assert!(p2.is_overflow());
        assert_eq!(table.overflow[p2.overflow_idx()][0].area, wide_area);

        // 4. 5-way ECMP starts inline at 1 path and spills cleanly on the 2nd path.
        for adj_idx in 0..5 {
            assert!(ins(&mut table, 3, 0, ExternalE1, 55, 0, adj_idx));
        }
        let p3 = table.get(3).expect("prefix 3");
        assert!(p3.is_overflow());
        assert_eq!(table.overflow[p3.overflow_idx()].len(), 5);

        table.sort_and_dedup();
        assert_eq!(table.get(0).expect("p0").inline_nh(), 2);

        let mut delta = Vec::new();
        table.push_deduped_delta(&mut delta, 1);
        assert_eq!(delta[0].forwarder_cost, 15);
        delta.clear();
        table.push_deduped_delta(&mut delta, 2);
        assert_eq!(delta[0].area, wide_area);

        verify_view_and_rib_export_match(&prefixes, &in_edges, &table, 1 + 2 + 1 + 5);
    }

    fn new_test_table(num_prefixes: usize) -> OspfTable {
        let mut table = OspfTable::empty();
        table.reset_for_prefix_count(num_prefixes);
        table
    }

    #[test]
    #[allow(clippy::cognitive_complexity)]
    fn compact_table_inline_1_ecmp_and_overflow_transitions() {
        let mut table = new_test_table(4);

        // 1-way route stays completely inline with zero overflow allocations.
        assert!(table.insert_candidate(0, sample_entry(10, 0)));
        let inline_slot = table.get(0).expect("prefix 0 present");
        assert!(!inline_slot.is_overflow());
        assert_eq!(inline_slot.inline_nh(), 0);
        assert_eq!(table.overflow.len(), 0);

        // Duplicate and worse-cost candidates are ignored without spilling.
        assert!(!table.insert_candidate(0, sample_entry(10, 0)));
        assert!(!table.insert_candidate(0, sample_entry(20, 9)));
        assert_eq!(table.overflow.len(), 0);

        // 2nd..5th equal-cost ECMP paths spill cleanly to overflow.
        for adj_idx in 1..5 {
            assert!(table.insert_candidate(0, sample_entry(10, adj_idx)));
        }
        let spilled_slot = table.get(0).expect("prefix 0 present");
        assert!(spilled_slot.is_overflow());
        assert_eq!(table.overflow[spilled_slot.overflow_idx()].len(), 5);

        // Better cost demotes back to inline 1-way entry.
        assert!(table.insert_candidate(0, sample_entry(5, 7)));
        let demoted_slot = table.get(0).expect("prefix 0 present");
        assert!(!demoted_slot.is_overflow());
        assert_eq!(demoted_slot.inline_nh(), 7);
        assert_eq!(demoted_slot.cost, 5);
    }

    #[test]
    fn compact_table_mixed_area_and_other_nh_spill_losslessly() {
        let mut table = new_test_table(4);

        // Mixed-area equal-cost ECMP spills to overflow.
        assert!(table.insert_candidate(0, sample_entry(10, 0)));
        let mut area1 = sample_entry(10, 1);
        area1.area = 1;
        assert!(table.insert_candidate(0, area1));
        let slot0 = table.get(0).expect("prefix 0 present");
        assert!(slot0.is_overflow());
        assert_eq!(table.overflow[slot0.overflow_idx()].len(), 2);

        // Redistributed Other(Box<RibNextHop>) spills to overflow.
        let other = OspfRouteEntry::local(
            0,
            OspfRouteKind::ExternalE2,
            20,
            false,
            OspfNextHop::Other(Box::new(RibNextHop::Discard)),
        );
        assert!(table.insert_candidate(1, other));
        assert!(table.get(1).expect("prefix 1 present").is_overflow());

        // Area 1023 (just above INLINE_MAX_AREA) spills to overflow.
        let mut area_1023 = sample_entry(10, 0);
        area_1023.area = INLINE_MAX_AREA + 1;
        assert!(table.insert_candidate(2, area_1023));
        let slot2 = table.get(2).expect("prefix 2 present");
        assert!(slot2.is_overflow());
        assert_eq!(table.overflow[slot2.overflow_idx()][0].area, 1023);
    }

    #[test]
    fn compact_table_sort_and_dedup_collapses_overflow_to_inline() {
        let mut table = new_test_table(2);
        // Force overflow via duplicate entries that collapse to 1 unique entry.
        table.append_unfiltered(0, vec![sample_entry(10, 3); 3]);
        assert!(table.get(0).expect("present").is_overflow());
        table.sort_and_dedup();
        let slot = table.get(0).expect("present");
        assert!(!slot.is_overflow());
        assert_eq!(slot.inline_nh(), 3);
    }

    #[test]
    fn push_deduped_delta_collapses_ecmp_next_hops() {
        let mut table = new_test_table(2);
        for adj_idx in 0..4 {
            assert!(table.insert_candidate(0, sample_entry(10, adj_idx)));
        }
        let mut delta = Vec::new();
        table.push_deduped_delta(&mut delta, 0);
        assert_eq!(delta.len(), 1);
        assert_eq!(delta[0].prefix_id, 0);
        assert_eq!(delta[0].cost, 10);

        // Distinct area is preserved via overflow.
        let mut area1 = sample_entry(10, 4);
        area1.area = 1;
        assert!(table.insert_candidate(0, area1));
        delta.clear();
        table.push_deduped_delta(&mut delta, 0);
        assert_eq!(delta.len(), 2);
    }

    #[test]
    fn table_fingerprint_is_order_independent_and_dense_sparse_equivalent() {
        let prefixes = vec![sample_prefix(10), sample_prefix(20)];
        let build = |cap: usize, items: &[(u32, u32, u32)]| {
            let mut t = new_test_table(cap);
            for &(pid, cost, adj) in items {
                t.insert_candidate(pid, sample_entry(cost, adj));
            }
            t.sort_and_dedup();
            t
        };

        let t_dense_a = build(prefixes.len(), &[(0, 10, 0), (0, 10, 2), (1, 20, 1)]);
        let mut t_dense_b = build(prefixes.len(), &[(1, 20, 1), (0, 10, 2), (0, 10, 0)]);
        let t_sparse = build(
            DENSE_TABLE_MAX_PREFIXES + 1,
            &[(1, 20, 1), (0, 10, 0), (0, 10, 2)],
        );

        assert_eq!(
            fingerprint_ospf_table(&t_dense_a, &prefixes),
            fingerprint_ospf_table(&t_dense_b, &prefixes)
        );
        assert_eq!(
            fingerprint_ospf_table(&t_dense_a, &prefixes),
            fingerprint_ospf_table(&t_sparse, &prefixes)
        );

        // Mutating cost changes fingerprint.
        t_dense_b.insert_candidate(1, sample_entry(15, 1));
        assert_ne!(
            fingerprint_ospf_table(&t_dense_a, &prefixes),
            fingerprint_ospf_table(&t_dense_b, &prefixes)
        );
    }

    #[test]
    fn dirty_prefix_bitset_dedups_and_drains_dense_and_sparse() {
        for num_prefixes in [130usize, DENSE_TABLE_MAX_PREFIXES + 1] {
            let mut bits = DirtyPrefixBitset::new(num_prefixes);
            for id in [64u32, 0, 127, 63, 64, 0, 129] {
                bits.insert(id);
            }
            let mut drained = Vec::new();
            bits.drain_set_bits(|id| drained.push(id));
            drained.sort_unstable();
            assert_eq!(drained, vec![0, 63, 64, 127, 129]);

            // Second drain after clearing must yield nothing.
            drained.clear();
            bits.drain_set_bits(|id| drained.push(id));
            assert_eq!(drained, Vec::<u32>::new());
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn multi_neighbor_ecmp_ospf_propagation_deduplicates_deltas_and_converges() {
        // Diamond topology:
        //   node 0 (originator of 10.0.10.0/24, cost 1)
        //     ├──(cost 10)──▶ node 1 ──(cost 10)──┐
        //     ├──(cost 10)──▶ node 2 ──(cost 10)──┼──▶ node 4 ──(cost 5)──▶ node 5
        //     └──(cost 10)──▶ node 3 ──(cost 10)──┘
        let target_prefix = sample_prefix(10);
        let default_prefix = default_ipv4_prefix();
        let origin_route = test_local_route(0, OspfRouteKind::IntraArea, 1);

        let ctx = OspfContext {
            nodes: vec![
                test_node("r0", None, &[], vec![(target_prefix, origin_route)], vec![]),
                test_node("r1", None, &[], vec![], vec![test_adj(0, 10, 1, "eth0")]),
                test_node("r2", None, &[], vec![], vec![test_adj(0, 10, 2, "eth0")]),
                test_node("r3", None, &[], vec![], vec![test_adj(0, 10, 3, "eth0")]),
                test_node(
                    "r4",
                    None,
                    &[],
                    vec![],
                    vec![
                        test_adj(1, 10, 11, "eth1"),
                        test_adj(2, 10, 12, "eth2"),
                        test_adj(3, 10, 13, "eth3"),
                    ],
                ),
                test_node("r5", None, &[], vec![], vec![test_adj(4, 5, 14, "eth0")]),
            ],
            nodes_by_device: FxHashMap::default(),
            any_dynamic_originations: false,
        };

        let mut prefix_to_id: FxHashMap<IpPrefix, u32> = FxHashMap::default();
        prefix_to_id.insert(default_prefix, 0);
        prefix_to_id.insert(target_prefix, 1);
        let num_prefixes = 2usize;

        // First verify step-by-step that node 4 receives 3 equal-cost paths in one step
        // yet materializes only 1 deduplicated OspfDeltaRoute in the CSR buffer.
        let mut tables: Vec<OspfTable> = (0..ctx.nodes.len())
            .map(|_| new_test_table(num_prefixes))
            .collect();
        let mut local_defaults = vec![Vec::new(); ctx.nodes.len()];
        let mut deltas = OspfDeltaCsr::new(ctx.nodes.len());
        seed_ospf_frontier(
            &ctx,
            None,
            &prefix_to_id,
            num_prefixes,
            0,
            &mut tables,
            &mut local_defaults,
            &mut deltas,
        );
        let mut next_dirty: Vec<DirtyPrefixBitset> = (0..ctx.nodes.len())
            .map(|_| DirtyPrefixBitset::new(num_prefixes))
            .collect();

        let prefixes = vec![default_prefix, target_prefix];
        let resolved_ranges: Vec<Vec<ResolvedAreaRange>> = vec![Vec::new(); ctx.nodes.len()];
        let step_once = |tables: &mut [OspfTable],
                         deltas: &mut OspfDeltaCsr,
                         next_dirty: &mut [DirtyPrefixBitset]| {
            assert!(relax_ospf_node_chunk(
                0,
                &ctx.nodes,
                0,
                &prefixes,
                &resolved_ranges,
                deltas,
                tables,
                next_dirty,
            ));
            deltas.materialize_from_dirty(tables, next_dirty);
        };

        // Step 1: r0 -> {r1, r2, r3} (cost 11).
        step_once(&mut tables, &mut deltas, &mut next_dirty);
        for mid in 1..=3 {
            assert_eq!(deltas.node_slice(mid).len(), 1);
            assert_eq!(deltas.node_slice(mid)[0].cost, 11);
        }

        // Step 2: {r1, r2, r3} -> r4 simultaneously (3-way ECMP cost 21),
        // materialized as a single deduplicated delta for r4.
        step_once(&mut tables, &mut deltas, &mut next_dirty);
        assert_eq!(deltas.node_slice(4).len(), 1);
        assert_eq!(deltas.node_slice(4)[0].prefix_id, 1);
        assert_eq!(deltas.node_slice(4)[0].cost, 21);

        // Full convergence via run_ospf_frontier_propagation propagates r4 -> r5 (cost 26)
        // and converges cleanly.
        run_ospf_frontier_propagation(
            &ctx,
            16,
            num_prefixes,
            0,
            &prefixes,
            &resolved_ranges,
            &mut tables,
            deltas,
        );

        let r4_slot = tables[4].get(1).expect("r4 has route to 10.0.10.0/24");
        assert!(r4_slot.is_overflow());
        assert_eq!(r4_slot.cost, 21);
        let mut r4_nhs: Vec<u32> = tables[4].overflow[r4_slot.overflow_idx()]
            .iter()
            .filter_map(|e| match e.next_hop {
                OspfNextHop::Adjacency(idx) => Some(idx),
                _ => None,
            })
            .collect();
        r4_nhs.sort_unstable();
        assert_eq!(r4_nhs, vec![0, 1, 2]);

        let r5_slot = tables[5].get(1).expect("r5 has route to 10.0.10.0/24");
        assert!(!r5_slot.is_overflow());
        assert_eq!(r5_slot.cost, 26);
        assert_eq!(r5_slot.inline_nh(), 0);
    }

    /// Helper to extract sorted RIB routes for a device via both `for_each_device_ospf_vrf`
    /// and `append_ospf_rib_routes`, asserting both export paths produce identical routes.
    fn collect_and_verify_device_routes(
        device: &str,
        ctx: &OspfContext,
        state: &OspfState,
    ) -> Vec<RibRoute> {
        let mut from_view = Vec::new();
        for_each_device_ospf_vrf(device, ctx, state, |view| {
            from_view.extend(collect_view_rib_routes(&view));
        });
        from_view.sort();

        let mut by_vrf = BTreeMap::new();
        append_ospf_rib_routes(device, ctx, state, &mut by_vrf);
        let mut from_append: Vec<RibRoute> = by_vrf.into_values().flatten().collect();
        from_append.sort();

        assert_eq!(
            from_view, from_append,
            "for_each_device_ospf_vrf and append_ospf_rib_routes diverged for {device}"
        );
        from_view
    }

    fn run_synthetic_convergence(ctx: &OspfContext) -> OspfState {
        let mut state = OspfState::empty(ctx);
        converge_ospf_state_in_place(ctx, 16, None, &mut state);
        state
    }

    fn test_ctx(nodes: Vec<OspfNodeMeta>) -> OspfContext {
        let nodes_by_device = nodes
            .iter()
            .enumerate()
            .map(|(i, n)| (n.device_name.clone(), vec![i]))
            .collect();
        OspfContext {
            nodes,
            nodes_by_device,
            any_dynamic_originations: false,
        }
    }

    fn build_stub_parity_context(enable_folding: bool) -> OspfContext {
        let mk_adj = |src_idx, src_is_abr, src_max_metric, dst_cost, octet, iface| {
            let mut adj = test_adj(src_idx, dst_cost, octet, iface);
            adj.src_is_abr = src_is_abr;
            adj.src_max_metric = src_max_metric;
            adj
        };
        let loc = |p, a, k, c| (sample_prefix(p), test_local_route(a, k, c));
        let intra = OspfRouteKind::IntraArea;
        let mut nodes = vec![
            // 0: r0 (originator of IntraArea, InterArea, E1, E2, and p_stub_beaten cost 5)
            test_node(
                "r0",
                Some(Ipv4Addr::new(1, 1, 1, 1)),
                &[0, 1],
                vec![
                    loc(1, 0, intra, 10),
                    loc(2, 1, intra, 15),
                    loc(3, 0, OspfRouteKind::ExternalE1, 20),
                    loc(4, 0, OspfRouteKind::ExternalE2, 25),
                    loc(6, 0, intra, 50),
                    loc(7, 0, intra, 5),
                ],
                vec![mk_adj(1, false, false, 10, 2, "eth0")],
            ),
            // 1: r1 (parent of r2 and r3; transit router)
            test_node(
                "r1",
                Some(Ipv4Addr::new(2, 2, 2, 2)),
                &[0],
                vec![loc(5, 0, intra, 2)],
                vec![
                    mk_adj(0, true, false, 10, 1, "eth0"),
                    mk_adj(2, false, false, 7, 3, "eth1"),
                    mk_adj(3, false, false, 9, 4, "eth2"),
                ],
            ),
            // 2: r2 (degree-1 stub, normal parent link)
            test_node(
                "r2",
                Some(Ipv4Addr::new(3, 3, 3, 3)),
                &[0],
                vec![
                    loc(6, 0, intra, 10),
                    loc(7, 0, intra, 100),
                    loc(8, 0, intra, 3),
                ],
                vec![mk_adj(1, false, false, 7, 12, "eth0")],
            ),
            // 3: r3 (degree-1 stub, max-metric parent link)
            test_node(
                "r3",
                Some(Ipv4Addr::new(4, 4, 4, 4)),
                &[0],
                Vec::new(),
                vec![mk_adj(1, false, true, 9, 13, "eth0")],
            ),
        ];
        if enable_folding {
            detect_ospf_stub_nodes(&[true, false, false, false], &mut nodes);
        }
        test_ctx(nodes)
    }

    #[test]
    #[allow(clippy::cognitive_complexity)]
    fn stub_folding_matches_unfolded_tables_for_intra_inter_e1_e2_max_metric_and_shadowing() {
        let p_intra = sample_prefix(1);
        let p_parent_local = sample_prefix(5);
        let p_stub_shadowed = sample_prefix(6);
        let p_stub_beaten = sample_prefix(7);
        let p_stub_only = sample_prefix(8);

        let ctx_folded = build_stub_parity_context(true);
        let ctx_unfolded = build_stub_parity_context(false);

        // Verify r2 and r3 were folded, while r0 and r1 were not.
        assert!(ctx_folded.nodes[0].stub_meta.is_none());
        assert!(ctx_folded.nodes[1].stub_meta.is_none());
        assert!(ctx_folded.nodes[2].stub_meta.is_some());
        assert!(ctx_folded.nodes[3].stub_meta.is_some());

        let state_folded = run_synthetic_convergence(&ctx_folded);
        let state_unfolded = run_synthetic_convergence(&ctx_unfolded);

        assert!(state_folded.tables[2].is_stub());
        assert!(state_folded.tables[3].is_stub());
        assert!(state_folded.changed[2]);
        assert!(state_folded.changed[3]);

        // Bit-for-bit route parity for EVERY device (originator, parent, and both stubs).
        for dev in ["r0", "r1", "r2", "r3"] {
            let folded_routes = collect_and_verify_device_routes(dev, &ctx_folded, &state_folded);
            let unfolded_routes =
                collect_and_verify_device_routes(dev, &ctx_unfolded, &state_unfolded);
            assert_eq!(
                folded_routes, unfolded_routes,
                "stub-folded routes diverged from unfolded routes on {dev}"
            );
        }

        // Spot-check specific semantics:
        let r0_routes = collect_and_verify_device_routes("r0", &ctx_folded, &state_folded);
        assert!(
            r0_routes
                .iter()
                .any(|r| r.prefix == p_stub_only && r.metric == 3 + 7 + 10),
            "stub connected prefix must propagate upstream through parent to r0"
        );
        let r2_routes = collect_and_verify_device_routes("r2", &ctx_folded, &state_folded);
        assert!(
            !r2_routes.iter().any(|r| r.prefix == p_stub_shadowed),
            "better local IntraArea route must shadow parent route"
        );
        assert!(
            r2_routes
                .iter()
                .any(|r| r.prefix == p_stub_beaten && r.metric == 5 + 10 + 7),
            "better parent IntraArea route must beat worse local IntraArea route"
        );
        let r3_routes = collect_and_verify_device_routes("r3", &ctx_folded, &state_folded);
        assert!(
            r3_routes
                .iter()
                .any(|r| r.prefix == p_parent_local && r.metric == 2 + 9),
            "max-metric parent locally-originated route uses normal link cost"
        );
        assert!(
            r3_routes
                .iter()
                .any(|r| r.prefix == p_intra && r.metric == (10 + 10) + OSPF_MAX_METRIC_COST),
            "max-metric parent transit route uses OSPF_MAX_METRIC_COST"
        );
    }

    #[test]
    fn stub_folding_does_not_create_cycle_on_two_node_isolated_pair() {
        let p_a = sample_prefix(20);
        let p_b = sample_prefix(21);
        let mk_local = || test_local_route(0, OspfRouteKind::IntraArea, 1);
        let mut nodes = vec![
            test_node(
                "a",
                None,
                &[0],
                vec![(p_a, mk_local())],
                vec![test_adj(1, 10, 2, "eth0")],
            ),
            test_node(
                "b",
                None,
                &[0],
                vec![(p_b, mk_local())],
                vec![test_adj(0, 10, 1, "eth0")],
            ),
        ];
        detect_ospf_stub_nodes(&[false, false], &mut nodes);
        // Exactly one node is folded into the other (never both!).
        assert!(nodes[0].stub_meta.is_some());
        assert!(nodes[1].stub_meta.is_none());

        let ctx = test_ctx(nodes);
        let state = run_synthetic_convergence(&ctx);
        let a_routes = collect_and_verify_device_routes("a", &ctx, &state);
        let b_routes = collect_and_verify_device_routes("b", &ctx, &state);
        assert_eq!(a_routes.len(), 1);
        assert_eq!(a_routes[0].prefix, p_b);
        assert_eq!(a_routes[0].metric, 11);
        assert_eq!(b_routes.len(), 1);
        assert_eq!(b_routes[0].prefix, p_a);
        assert_eq!(b_routes[0].metric, 11);
    }
}
