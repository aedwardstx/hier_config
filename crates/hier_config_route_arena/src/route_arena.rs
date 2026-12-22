//! Append-only, `Arc`-inheritable multi-branch interning arenas and compact packed
//! RIB/BGP route tables (`<= 12 B/route`).
//!
//! [`RouteArena`] deduplicates prefixes ([`PrefixId`]), BGP path attributes
//! ([`PathAttrId`] with zero-heap `u64` standard/32-bit communities), and device-relative
//! ECMP next-hop groups ([`NextHopGroupId`]) across VRFs, devices, and forked snapshot
//! branches. Calling [`RouteArena::fork`] freezes the current layer into a shared [`Arc`]
//! parent so child branches inherit all parent IDs in `O(1)` without remapping.

use std::borrow::Borrow;
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::marker::PhantomData;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Weak};

use hier_config_ir::{BgpOrigin, IpPrefix};
use rustc_hash::{FxHashMap, FxHasher};
use serde::{Deserialize, Serialize};

use crate::bgp_route::{BgpRoute, ConvBgpRoute};
use crate::rib::{
    RibNextHop, RibRoute, RouteProtocol, VrfRib, canonical_prefix, record_prefix_len_mask,
};

/// Interned canonical IPv4/IPv6 prefix identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct PrefixId(pub u32);

/// Interned BGP path-attribute vector identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct PathAttrId(pub u32);

/// Interned device-relative ECMP next-hop group identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct NextHopGroupId(pub u32);

/// Interned rare/extended string community identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ExtCommunityId(pub u32);

/// Device-local egress interface ordinal (`0..65535`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct IfaceOrdinal(pub u16);

/// Device-local next-hop neighbor IP slot (`u16::MAX` represents no explicit neighbor IP).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct NeighborSlot(pub u16);

impl NeighborSlot {
    /// Sentinel value indicating no explicit next-hop IP address (`arp_ip: None`).
    pub const NONE: Self = Self(u16::MAX);

    /// Returns `true` when this slot is [`Self::NONE`].
    #[must_use]
    pub const fn is_none(self) -> bool {
        self.0 == u16::MAX
    }
}

/// Device-local target VRF ordinal for inter-VRF route leaking (`NextVrf`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct VrfId(pub u16);

/// Compact, device-relative next-hop representation stored inside [`NextHopGroupArena`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum CompactNextHop {
    /// Directly connected interface subnet.
    Connected {
        /// Device-local interface ordinal.
        iface: IfaceOrdinal,
    },
    /// Forward out `iface`, optionally paired with neighbor IP `neighbor`.
    Forward {
        /// Device-local interface ordinal.
        iface: IfaceOrdinal,
        /// Device-local neighbor IP slot (`NeighborSlot::NONE` for interface-only routes).
        neighbor: NeighborSlot,
    },
    /// Recursive next-hop IP requiring RIB resolution.
    Ip {
        /// Device-local neighbor IP slot.
        neighbor: NeighborSlot,
    },
    /// Discard / `Null0` blackhole route.
    Discard,
    /// Inter-VRF route leaking target.
    NextVrf {
        /// Device-local target VRF ordinal.
        vrf: VrfId,
    },
}

/// Packed RIB route entry (`12 B`).
///
/// Stores interned [`PrefixId`] and [`NextHopGroupId`], packed `(protocol, admin_distance)`,
/// and either an inline 15-bit metric (`metric < 0x8000` with no tag) or an index into the
/// owning [`PackedVrfRib`]'s overflow `(metric, tag)` table (when bit 15 is set).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(C)]
pub struct PackedRibEntry {
    /// Interned destination prefix.
    pub prefix: PrefixId,
    /// Interned device-relative ECMP next-hop group.
    pub nh_group: NextHopGroupId,
    /// High byte: [`RouteProtocol`] discriminant; low byte: administrative distance.
    pub proto_ad: u16,
    /// Inline metric (`0..=32767`) or `0x8000 | overflow_idx` into [`PackedVrfRib`].
    pub metric_slot: u16,
}

/// Packed BGP route entry (`12 B`).
///
/// Stores interned [`PrefixId`], [`PathAttrId`], and a packed `u32` peer/next-hop handle
/// (`(peer_slot << 16) | nh_slot`, or a 32-bit peer identifier in streaming BMP feeds).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(C)]
pub struct PackedBgpEntry {
    /// Interned destination prefix.
    pub prefix: PrefixId,
    /// Interned BGP path-attribute vector.
    pub attr: PathAttrId,
    /// Packed peer and next-hop handle.
    pub peer_nh: u32,
}

const _: () = assert!(size_of::<PackedRibEntry>() <= 12);
const _: () = assert!(size_of::<PackedBgpEntry>() <= 12);

const OVERFLOW_FLAG: u16 = 0x8000;
const OVERFLOW_MASK: u16 = 0x7FFF;

const fn protocol_to_u8(proto: RouteProtocol) -> u8 {
    match proto {
        RouteProtocol::Connected => 0,
        RouteProtocol::Static => 1,
        RouteProtocol::Ospf => 2,
        RouteProtocol::OspfInterArea => 3,
        RouteProtocol::OspfE1 => 4,
        RouteProtocol::OspfE2 => 5,
        RouteProtocol::IsisL1 => 6,
        RouteProtocol::IsisL2 => 7,
        RouteProtocol::EigrpInternal => 8,
        RouteProtocol::EigrpExternal => 9,
        RouteProtocol::Rip => 10,
        RouteProtocol::Ebgp => 11,
        RouteProtocol::Ibgp => 12,
        RouteProtocol::EvpnType5 => 13,
    }
}

const fn u8_to_protocol(raw: u8) -> RouteProtocol {
    match raw {
        0 => RouteProtocol::Connected,
        1 => RouteProtocol::Static,
        2 => RouteProtocol::Ospf,
        3 => RouteProtocol::OspfInterArea,
        4 => RouteProtocol::OspfE1,
        5 => RouteProtocol::OspfE2,
        6 => RouteProtocol::IsisL1,
        7 => RouteProtocol::IsisL2,
        8 => RouteProtocol::EigrpInternal,
        9 => RouteProtocol::EigrpExternal,
        10 => RouteProtocol::Rip,
        11 => RouteProtocol::Ebgp,
        12 => RouteProtocol::Ibgp,
        _ => RouteProtocol::EvpnType5,
    }
}

impl PackedRibEntry {
    /// Packs `protocol` and `admin_distance` into `proto_ad`.
    #[must_use]
    pub const fn pack_proto_ad(protocol: RouteProtocol, admin_distance: u8) -> u16 {
        ((protocol_to_u8(protocol) as u16) << 8) | (admin_distance as u16)
    }

    /// Extracts the [`RouteProtocol`].
    #[must_use]
    pub const fn protocol(self) -> RouteProtocol {
        u8_to_protocol((self.proto_ad >> 8) as u8)
    }

    /// Extracts the administrative distance.
    #[must_use]
    pub const fn admin_distance(self) -> u8 {
        (self.proto_ad & 0x00FF) as u8
    }
}

impl PackedBgpEntry {
    /// Packs a `(peer_slot, nh_slot)` pair into `peer_nh`.
    #[must_use]
    pub const fn pack_peer_nh(peer_slot: u16, nh_slot: u16) -> u32 {
        ((peer_slot as u32) << 16) | (nh_slot as u32)
    }

    /// Extracts the high 16-bit peer slot.
    #[must_use]
    pub const fn peer_slot(self) -> u16 {
        (self.peer_nh >> 16) as u16
    }

    /// Extracts the low 16-bit next-hop slot.
    #[must_use]
    pub const fn nh_slot(self) -> u16 {
        (self.peer_nh & 0xFFFF) as u16
    }
}

// ---------------------------------------------------------------------------
// Community u64 packing (zero heap strings for standard AA:NN & 32-bit ASN:val)
// ---------------------------------------------------------------------------

const COMM_TAG_SHIFT: u32 = 62;
const COMM_TAG_STD16: u64 = 0;
const COMM_TAG_ASN32: u64 = 1;
const COMM_TAG_WELL_KNOWN: u64 = 2;
const COMM_ASN32_VAL_BITS: u32 = 30;
const COMM_ASN32_VAL_MASK: u64 = (1u64 << COMM_ASN32_VAL_BITS) - 1;

const WELL_KNOWN_COMMUNITIES: [&str; 7] = [
    "no-export",
    "no-advertise",
    "no-export-subconfed",
    "internet",
    "local-as",
    "graceful-shutdown",
    "blackhole",
];

/// Packs a standard `AA:NN`, 32-bit `ASN:NN`, or well-known BGP community string into `u64`.
///
/// Returns `None` for extended/large or non-canonical strings so callers can intern them
/// into the secondary extended-community table with 100% lossless round-trip fidelity.
#[must_use]
pub fn pack_community(community: &str) -> Option<u64> {
    for (idx, &name) in WELL_KNOWN_COMMUNITIES.iter().enumerate() {
        if community == name {
            return Some((COMM_TAG_WELL_KNOWN << COMM_TAG_SHIFT) | (idx as u64));
        }
    }
    let (lhs, rhs) = community.split_once(':')?;
    if rhs.contains(':') {
        return None;
    }
    // Reject leading zeros (except "0" itself) to guarantee lossless string round-trip.
    if (lhs.len() > 1 && lhs.starts_with('0')) || (rhs.len() > 1 && rhs.starts_with('0')) {
        return None;
    }
    if let (Ok(aa), Ok(nn)) = (lhs.parse::<u16>(), rhs.parse::<u16>()) {
        return Some((COMM_TAG_STD16 << COMM_TAG_SHIFT) | (u64::from(aa) << 16) | u64::from(nn));
    }
    if let (Ok(aa), Ok(nn)) = (lhs.parse::<u32>(), rhs.parse::<u32>())
        && u64::from(nn) <= COMM_ASN32_VAL_MASK
    {
        return Some(
            (COMM_TAG_ASN32 << COMM_TAG_SHIFT)
                | (u64::from(aa) << COMM_ASN32_VAL_BITS)
                | u64::from(nn),
        );
    }
    None
}

/// Unpacks a `u64` produced by [`pack_community`] back into its canonical string form.
#[must_use]
pub fn unpack_community(packed: u64) -> String {
    let tag = packed >> COMM_TAG_SHIFT;
    let payload = packed & ((1u64 << COMM_TAG_SHIFT) - 1);
    match tag {
        COMM_TAG_STD16 => {
            let aa = (payload >> 16) & 0xFFFF;
            let nn = payload & 0xFFFF;
            format!("{aa}:{nn}")
        }
        COMM_TAG_ASN32 => {
            let aa = payload >> COMM_ASN32_VAL_BITS;
            let nn = payload & COMM_ASN32_VAL_MASK;
            format!("{aa}:{nn}")
        }
        COMM_TAG_WELL_KNOWN => WELL_KNOWN_COMMUNITIES
            .get(usize::try_from(payload).unwrap_or(usize::MAX))
            .map_or_else(
                || format!("unknown-community:{payload}"),
                ToString::to_string,
            ),
        _ => format!("packed-community:{packed}"),
    }
}

/// Deduplicated BGP path-attribute vector stored inside [`BgpPathAttrArena`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct BgpPathAttrs {
    /// Cisco/EOS BGP weight (higher is preferred).
    pub weight: u32,
    /// BGP local preference (higher is preferred).
    pub local_pref: u32,
    /// BGP Multi-Exit Discriminator (lower is preferred).
    pub med: u32,
    /// BGP ORIGIN attribute (lower is preferred).
    pub origin: BgpOrigin,
    /// `true` if learned from an eBGP peer.
    pub is_ebgp: bool,
    /// `true` if originated locally.
    pub locally_originated: bool,
    /// Optional administrative route tag.
    pub tag: Option<u32>,
    /// AS path (most recent AS first).
    pub as_path: Box<[u32]>,
    /// Intra-confederation AS path.
    pub confed_as_path: Box<[u32]>,
    /// Sorted packed standard/32-bit/well-known communities (`0` heap strings).
    pub communities: Box<[u64]>,
    /// Sorted interned rare/extended string community IDs.
    pub ext_communities: Box<[ExtCommunityId]>,
    /// Optional BGP AGGREGATOR attribute (`#1238`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aggregator: Option<hier_config_ir::BgpAggregator>,
    /// Optional Junos primary route `color` attribute (`#10488`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub color: Option<u32>,
    /// Optional Junos secondary route `color2` attribute (`#10488`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub color2: Option<u32>,
}

impl BgpPathAttrs {
    /// Approximate heap bytes owned by this attribute vector (excluding struct size).
    #[must_use]
    pub const fn heap_bytes(&self) -> usize {
        self.as_path.len() * size_of::<u32>()
            + self.confed_as_path.len() * size_of::<u32>()
            + self.communities.len() * size_of::<u64>()
            + self.ext_communities.len() * size_of::<ExtCommunityId>()
    }

    /// Returns `true` if `as_path` contains `asn` using SIMD `u32x8` / `u32x4`
    /// comparisons for longer paths and a direct scan for short paths.
    #[must_use]
    pub fn contains_asn(&self, asn: u32) -> bool {
        if self.as_path.len() <= 8 {
            self.as_path.contains(&asn)
        } else {
            hier_config_simd::contains_u32_simd(&self.as_path, asn)
        }
    }

    /// Returns `true` if `communities` contains `packed_community` using SIMD
    /// `u64x4` / `u64x2` comparisons for longer lists and a direct scan for short lists.
    #[must_use]
    pub fn contains_community(&self, packed_community: u64) -> bool {
        if self.communities.len() <= 8 {
            self.communities.contains(&packed_community)
        } else {
            hier_config_simd::contains_u64_simd(&self.communities, packed_community)
        }
    }
}

// ---------------------------------------------------------------------------
// Capacity limits and safe SIMD-probed SwissTable sub-arenas
// ---------------------------------------------------------------------------

/// Default maximum number of unique canonical prefixes in [`PrefixArena`].
pub const DEFAULT_MAX_PREFIXES: u32 = 4_000_000;

/// Default maximum number of unique BGP path-attribute vectors in [`BgpPathAttrArena`].
pub const DEFAULT_MAX_PATH_ATTRS: u32 = 2_000_000;

/// Default maximum number of unique next-hop groups in [`NextHopGroupArena`].
pub const DEFAULT_MAX_NH_GROUPS: u32 = 1_000_000;

/// Default maximum number of unique rare/extended community strings in [`BgpPathAttrArena`].
pub const DEFAULT_MAX_EXT_COMMUNITIES: u32 = 500_000;

/// Hard capacity ceilings for [`RouteArena`] sub-arenas.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteArenaLimits {
    /// Maximum number of unique canonical prefixes allowed in [`PrefixArena`].
    pub max_prefixes: u32,
    /// Maximum number of unique BGP path-attribute vectors allowed in [`BgpPathAttrArena`].
    pub max_path_attrs: u32,
    /// Maximum number of unique next-hop groups allowed in [`NextHopGroupArena`].
    pub max_nh_groups: u32,
    /// Maximum number of unique rare/extended community strings allowed in [`BgpPathAttrArena`].
    pub max_ext_communities: u32,
}

impl Default for RouteArenaLimits {
    fn default() -> Self {
        Self {
            max_prefixes: DEFAULT_MAX_PREFIXES,
            max_path_attrs: DEFAULT_MAX_PATH_ATTRS,
            max_nh_groups: DEFAULT_MAX_NH_GROUPS,
            max_ext_communities: DEFAULT_MAX_EXT_COMMUNITIES,
        }
    }
}

/// Sub-arena category whose capacity ceiling was exceeded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ArenaKind {
    /// Canonical prefix table ([`PrefixArena`]).
    Prefixes,
    /// BGP path-attribute table ([`BgpPathAttrArena`]).
    PathAttrs,
    /// Device-relative next-hop group table ([`NextHopGroupArena`]).
    NextHopGroups,
    /// Rare/extended community string table ([`BgpPathAttrArena`]).
    ExtCommunities,
}

/// Error returned when interning a new entry would exceed a configured [`RouteArenaLimits`] cap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArenaLimitError {
    /// Which sub-arena reached its configured ceiling.
    pub kind: ArenaKind,
    /// Configured maximum entry count for `kind`.
    pub limit: u32,
    /// Entry count that the interning operation attempted to reach.
    pub attempted: usize,
}

impl fmt::Display for ArenaLimitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self.kind {
            ArenaKind::Prefixes => "prefixes",
            ArenaKind::PathAttrs => "path attributes",
            ArenaKind::NextHopGroups => "next-hop groups",
            ArenaKind::ExtCommunities => "extended communities",
        };
        write!(
            f,
            "route arena limit exceeded for {label}: attempted entry {} (limit {})",
            self.attempted, self.limit
        )
    }
}

impl Error for ArenaLimitError {}

const INITIAL_SWISS_CAP: usize = 16;
const EMPTY_SLOT: u32 = u32::MAX;
const CTRL_EMPTY_WORD: u64 = 0x8080_8080_8080_8080;
const MAX_LAYER_DEPTH: u16 = 8;

#[inline]
#[allow(clippy::cast_possible_truncation)]
const fn h2_tag(hash: u64) -> u8 {
    ((hash >> 57) as u8) & 0x7F
}

#[inline]
const fn swar_eq_mask_8(word: u64, tag_splat: u64) -> u64 {
    let x = word ^ tag_splat;
    x.wrapping_sub(0x0101_0101_0101_0101) & !x & 0x8080_8080_8080_8080
}

#[inline]
fn swiss_hash<Q: ?Sized + Hash>(key: &Q) -> u64 {
    let mut hasher = FxHasher::default();
    key.hash(&mut hasher);
    let mut h = hasher.finish();
    h ^= h >> 33;
    h = h.wrapping_mul(0xFF51_AFD7_ED55_8CCD);
    h ^= h >> 33;
    h
}

#[inline]
const fn swiss_hash_u64(key: u64) -> u64 {
    let mut h = key.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    h ^= h >> 33;
    h = h.wrapping_mul(0xFF51_AFD7_ED55_8CCD);
    h ^= h >> 33;
    h
}

#[inline]
fn for_each_occupied_slot(ctrl: &[u64], slots: &[u32], mut f: impl FnMut(u32)) {
    let (pairs, rem) = ctrl.as_chunks::<2>();
    debug_assert!(rem.is_empty(), "SwissIndex ctrl word count must be even");
    for (pair_idx, &[w0, w1]) in pairs.iter().enumerate() {
        let mut group = [0u8; 16];
        group[..8].copy_from_slice(&w0.to_le_bytes());
        group[8..].copy_from_slice(&w1.to_le_bytes());
        let mut occ = !hier_config_simd::probe_empty_group16_simd(&group);
        let base = pair_idx << 4;
        while occ != 0 {
            let offset = occ.trailing_zeros() as usize;
            occ &= occ - 1;
            f(slots[base + offset]);
        }
    }
}

#[inline]
fn insert_raw_slot(ctrl: &mut [u64], slots: &mut [u32], hash: u64, slot: u32) {
    let tag = h2_tag(hash);
    let group_mask = ctrl.len() - 1;
    #[allow(clippy::cast_possible_truncation)]
    let mut group = ((hash as usize) >> 3) & group_mask;
    let mut step = 0usize;
    loop {
        let w = ctrl[group];
        let empty = w & CTRL_EMPTY_WORD;
        if empty != 0 {
            let offset = (empty.trailing_zeros() >> 3) as usize;
            let shift = offset << 3;
            ctrl[group] = (w & !(0xFFu64 << shift)) | (u64::from(tag) << shift);
            slots[(group << 3) + offset] = slot;
            return;
        }
        step += 1;
        group = (group + step) & group_mask;
    }
}

/// Safe, pure-Rust `SwissTable` index storing only `4 B` local entry indices and `1 B` `h2`
/// control fingerprints (`5 B`/slot) so entries are stored once in `entries: Vec<T>`.
#[derive(Debug, Clone, Default)]
struct SwissIndex {
    ctrl: Vec<u64>,
    slots: Vec<u32>,
}

impl SwissIndex {
    fn with_capacity(expected_items: usize) -> Self {
        if expected_items == 0 {
            return Self::default();
        }
        let min_slots = (expected_items.saturating_mul(8) / 7).saturating_add(1);
        let cap = min_slots.next_power_of_two().max(INITIAL_SWISS_CAP);
        Self {
            ctrl: vec![CTRL_EMPTY_WORD; cap >> 3],
            slots: vec![EMPTY_SLOT; cap],
        }
    }

    #[inline]
    fn find(&self, hash: u64, mut matches: impl FnMut(u32) -> bool) -> Option<u32> {
        if self.ctrl.is_empty() {
            return None;
        }
        let tag = h2_tag(hash);
        let tag_splat = u64::from(tag).wrapping_mul(0x0101_0101_0101_0101);
        let group_mask = self.ctrl.len() - 1;
        #[allow(clippy::cast_possible_truncation)]
        let mut group = ((hash as usize) >> 3) & group_mask;
        let mut step = 0usize;
        loop {
            let w = self.ctrl[group];
            let base = group << 3;
            let mut m = swar_eq_mask_8(w, tag_splat);
            while m != 0 {
                let offset = (m.trailing_zeros() >> 3) as usize;
                m &= m - 1;
                let slot = self.slots[base + offset];
                if matches(slot) {
                    return Some(slot);
                }
            }
            if (w & CTRL_EMPTY_WORD) != 0 {
                return None;
            }
            step += 1;
            group = (group + step) & group_mask;
        }
    }

    #[inline]
    fn insert(&mut self, hash: u64, slot: u32) {
        insert_raw_slot(&mut self.ctrl, &mut self.slots, hash, slot);
    }

    fn ensure_capacity_for_insert(&mut self, next_len: usize, hash_of_slot: impl Fn(u32) -> u64) {
        if self.slots.is_empty() {
            self.ctrl = vec![CTRL_EMPTY_WORD; INITIAL_SWISS_CAP >> 3];
            self.slots = vec![EMPTY_SLOT; INITIAL_SWISS_CAP];
            return;
        }
        if next_len.saturating_mul(8) <= self.slots.len().saturating_mul(7) {
            return;
        }
        let new_cap = self.slots.len().saturating_mul(2);
        let mut new_ctrl = vec![CTRL_EMPTY_WORD; new_cap >> 3];
        let mut new_slots = vec![EMPTY_SLOT; new_cap];
        for_each_occupied_slot(&self.ctrl, &self.slots, |slot| {
            insert_raw_slot(&mut new_ctrl, &mut new_slots, hash_of_slot(slot), slot);
        });
        self.ctrl = new_ctrl;
        self.slots = new_slots;
    }

    const fn approx_bytes(&self) -> usize {
        self.ctrl.capacity() * size_of::<u64>() + self.slots.capacity() * size_of::<u32>()
    }
}

trait ArenaId: Copy {
    fn from_raw(raw: u32) -> Self;
}

impl ArenaId for PrefixId {
    #[inline]
    fn from_raw(raw: u32) -> Self {
        Self(raw)
    }
}

impl ArenaId for PathAttrId {
    #[inline]
    fn from_raw(raw: u32) -> Self {
        Self(raw)
    }
}

impl ArenaId for NextHopGroupId {
    #[inline]
    fn from_raw(raw: u32) -> Self {
        Self(raw)
    }
}

impl ArenaId for ExtCommunityId {
    #[inline]
    fn from_raw(raw: u32) -> Self {
        Self(raw)
    }
}

/// Generic append-only, `Arc`-inheritable layered interning table backed by a single-copy
/// `SwissTable` index (`entries: Vec<T>` + `SwissIndex`).
#[derive(Debug, Clone)]
struct LayeredArena<T, Id> {
    parent: Option<Arc<Self>>,
    depth: u16,
    base_id: u32,
    entries: Vec<T>,
    index: SwissIndex,
    _marker: PhantomData<Id>,
}

impl<T, Id> Default for LayeredArena<T, Id> {
    fn default() -> Self {
        Self {
            parent: None,
            depth: 0,
            base_id: 0,
            entries: Vec::new(),
            index: SwissIndex::default(),
            _marker: PhantomData,
        }
    }
}

impl<T: Eq + Hash + Clone, Id: ArenaId> LayeredArena<T, Id> {
    fn with_parent(parent: Arc<Self>, depth: u16) -> Self {
        let base_id = u32::try_from(parent.len()).unwrap_or_else(|_| unreachable!());
        Self {
            parent: Some(parent),
            depth,
            base_id,
            entries: Vec::new(),
            index: SwissIndex::default(),
            _marker: PhantomData,
        }
    }

    fn compact_to_arc(&self) -> Arc<Self> {
        let mut chain = Vec::with_capacity(usize::from(self.depth) + 1);
        let mut cursor = Some(self);
        while let Some(layer) = cursor {
            chain.push(layer);
            cursor = layer.parent.as_deref();
        }
        chain.reverse();

        let total_len = self.len();
        let mut entries = Vec::with_capacity(total_len);
        let mut index = SwissIndex::with_capacity(total_len);
        for layer in chain {
            debug_assert_eq!(entries.len(), layer.base_id as usize);
            for item in &layer.entries {
                let slot = u32::try_from(entries.len()).unwrap_or_else(|_| unreachable!());
                let hash = swiss_hash(item);
                index.insert(hash, slot);
                entries.push(item.clone());
            }
        }
        Arc::new(Self {
            parent: None,
            depth: 0,
            base_id: 0,
            entries,
            index,
            _marker: PhantomData,
        })
    }

    fn fork(&mut self) -> Self {
        if self.entries.is_empty() {
            return match &self.parent {
                Some(p) => Self::with_parent(Arc::clone(p), self.depth),
                None => Self::default(),
            };
        }
        if self.depth >= MAX_LAYER_DEPTH {
            let compacted = self.compact_to_arc();
            *self = Self::with_parent(Arc::clone(&compacted), 1);
            return Self::with_parent(compacted, 1);
        }
        let frozen = Arc::new(std::mem::take(self));
        let next_depth = frozen.depth + 1;
        *self = Self::with_parent(Arc::clone(&frozen), next_depth);
        Self::with_parent(frozen, next_depth)
    }

    const fn len(&self) -> usize {
        self.base_id as usize + self.entries.len()
    }

    #[inline]
    fn lookup<Q: ?Sized + Hash + Eq>(&self, key: &Q) -> Option<Id>
    where
        T: Borrow<Q>,
    {
        let hash = swiss_hash(key);
        let mut cursor = Some(self);
        while let Some(layer) = cursor {
            if let Some(local_idx) = layer
                .index
                .find(hash, |slot| layer.entries[slot as usize].borrow() == key)
            {
                return Some(Id::from_raw(layer.base_id + local_idx));
            }
            cursor = layer.parent.as_deref();
        }
        None
    }

    fn try_insert_new(
        &mut self,
        value: T,
        max_entries: u32,
        kind: ArenaKind,
    ) -> Result<Id, ArenaLimitError> {
        let cur_len = self.len();
        if cur_len >= max_entries as usize {
            return Err(ArenaLimitError {
                kind,
                limit: max_entries,
                attempted: cur_len + 1,
            });
        }
        let raw_id = u32::try_from(cur_len).map_err(|_| ArenaLimitError {
            kind,
            limit: max_entries,
            attempted: cur_len + 1,
        })?;
        let local_slot = u32::try_from(self.entries.len()).map_err(|_| ArenaLimitError {
            kind,
            limit: max_entries,
            attempted: cur_len + 1,
        })?;
        let hash = swiss_hash(&value);
        let next_local_len = self.entries.len() + 1;
        let entries_ref = &self.entries;
        self.index
            .ensure_capacity_for_insert(next_local_len, |slot| {
                swiss_hash(&entries_ref[slot as usize])
            });
        self.entries.push(value);
        self.index.insert(hash, local_slot);
        Ok(Id::from_raw(raw_id))
    }

    fn get(&self, raw_id: u32) -> Option<&T> {
        let mut cursor = Some(self);
        while let Some(layer) = cursor {
            if raw_id >= layer.base_id {
                return layer.entries.get((raw_id - layer.base_id) as usize);
            }
            cursor = layer.parent.as_deref();
        }
        None
    }

    fn approx_bytes(&self, item_heap: impl Fn(&T) -> usize) -> usize {
        let mut total = 0usize;
        let mut cursor = Some(self);
        while let Some(layer) = cursor {
            let heap: usize = layer.entries.iter().map(&item_heap).sum();
            total += heap + layer.entries.capacity() * size_of::<T>() + layer.index.approx_bytes();
            cursor = layer.parent.as_deref();
        }
        total
    }
}

/// `Arc`-linked layered `u64 -> PrefixId` map supporting `O(1)` [`PrefixArena::fork`] without
/// deep-cloning parent IPv4 prefix indices, with depth-bounded compaction (`depth > 8`).
#[derive(Debug, Clone, Default)]
struct LayeredU64Map {
    parent: Option<Arc<Self>>,
    depth: u16,
    entries: Vec<(u64, PrefixId)>,
    index: SwissIndex,
}

impl LayeredU64Map {
    fn with_parent(parent: Arc<Self>, depth: u16) -> Self {
        Self {
            parent: Some(parent),
            depth,
            entries: Vec::new(),
            index: SwissIndex::default(),
        }
    }

    fn compact_to_arc(&self) -> Arc<Self> {
        let mut chain = Vec::with_capacity(usize::from(self.depth) + 1);
        let mut total_len = 0usize;
        let mut cursor = Some(self);
        while let Some(layer) = cursor {
            total_len += layer.entries.len();
            chain.push(layer);
            cursor = layer.parent.as_deref();
        }
        chain.reverse();

        let mut entries = Vec::with_capacity(total_len);
        let mut index = SwissIndex::with_capacity(total_len);
        for layer in chain {
            for &(key, id) in &layer.entries {
                let slot = u32::try_from(entries.len()).unwrap_or_else(|_| unreachable!());
                index.insert(swiss_hash_u64(key), slot);
                entries.push((key, id));
            }
        }
        Arc::new(Self {
            parent: None,
            depth: 0,
            entries,
            index,
        })
    }

    fn fork(&mut self) -> Self {
        if self.entries.is_empty() {
            return match &self.parent {
                Some(p) => Self::with_parent(Arc::clone(p), self.depth),
                None => Self::default(),
            };
        }
        if self.depth >= MAX_LAYER_DEPTH {
            let compacted = self.compact_to_arc();
            *self = Self::with_parent(Arc::clone(&compacted), 1);
            return Self::with_parent(compacted, 1);
        }
        let frozen = Arc::new(std::mem::take(self));
        let next_depth = frozen.depth + 1;
        *self = Self::with_parent(Arc::clone(&frozen), next_depth);
        Self::with_parent(frozen, next_depth)
    }

    #[inline]
    fn lookup(&self, key: u64) -> Option<PrefixId> {
        let hash = swiss_hash_u64(key);
        let mut cursor = Some(self);
        while let Some(layer) = cursor {
            if let Some(local_idx) = layer
                .index
                .find(hash, |slot| layer.entries[slot as usize].0 == key)
            {
                return Some(layer.entries[local_idx as usize].1);
            }
            cursor = layer.parent.as_deref();
        }
        None
    }

    fn insert(&mut self, key: u64, id: PrefixId) {
        let local_slot = u32::try_from(self.entries.len()).unwrap_or_else(|_| unreachable!());
        let hash = swiss_hash_u64(key);
        let next_len = self.entries.len() + 1;
        let entries_ref = &self.entries;
        self.index.ensure_capacity_for_insert(next_len, |slot| {
            swiss_hash_u64(entries_ref[slot as usize].0)
        });
        self.entries.push((key, id));
        self.index.insert(hash, local_slot);
    }

    fn approx_bytes(&self) -> usize {
        let mut total = 0usize;
        let mut cursor = Some(self);
        while let Some(layer) = cursor {
            total += layer.entries.capacity() * size_of::<(u64, PrefixId)>()
                + layer.index.approx_bytes();
            cursor = layer.parent.as_deref();
        }
        total
    }
}

macro_rules! impl_layered_arena_basics {
    ($ty:ty, $doc_new:literal, $doc_len:literal, $doc_empty:literal) => {
        impl $ty {
            #[doc = $doc_new]
            #[must_use]
            pub fn new() -> Self {
                Self::default()
            }

            #[doc = $doc_len]
            #[must_use]
            pub const fn len(&self) -> usize {
                self.inner.len()
            }

            #[doc = $doc_empty]
            #[must_use]
            pub const fn is_empty(&self) -> bool {
                self.len() == 0
            }
        }
    };
}

/// Bidirectional `IpPrefix <-> PrefixId(u32)` interner supporting `Arc` parent inheritance.
#[derive(Debug, Clone)]
pub struct PrefixArena {
    inner: LayeredArena<IpPrefix, PrefixId>,
    v4_index: LayeredU64Map,
    v4_len_mask: u64,
    v6_len_mask: [u64; 3],
    max_entries: u32,
}

impl Default for PrefixArena {
    fn default() -> Self {
        Self::with_max_entries(DEFAULT_MAX_PREFIXES)
    }
}

#[inline]
const fn pack_v4_key(masked_bits: u32, len: u8) -> u64 {
    ((masked_bits as u64) << 8) | (len as u64)
}

impl_layered_arena_basics!(
    PrefixArena,
    "Creates an empty [`PrefixArena`].",
    "Returns the total number of interned prefixes (parent + local).",
    "Returns `true` if no prefixes have been interned."
);

impl PrefixArena {
    /// Creates an empty [`PrefixArena`] with an explicit capacity ceiling.
    #[must_use]
    pub fn with_max_entries(max_entries: u32) -> Self {
        Self {
            inner: LayeredArena::default(),
            v4_index: LayeredU64Map::default(),
            v4_len_mask: 0,
            v6_len_mask: [0; 3],
            max_entries,
        }
    }

    /// Returns the configured maximum number of unique canonical prefixes.
    #[must_use]
    pub const fn max_entries(&self) -> u32 {
        self.max_entries
    }

    /// Updates the configured maximum number of unique canonical prefixes.
    pub const fn set_max_entries(&mut self, max_entries: u32) {
        self.max_entries = max_entries;
    }

    /// Freezes local entries (if any) into a shared parent [`Arc`] and returns a forked child
    /// in `O(1)` without cloning parent IPv4 prefix maps.
    #[must_use]
    pub fn fork(&mut self) -> Self {
        Self {
            inner: self.inner.fork(),
            v4_index: self.v4_index.fork(),
            v4_len_mask: self.v4_len_mask,
            v6_len_mask: self.v6_len_mask,
            max_entries: self.max_entries,
        }
    }

    /// Fast-path lookup for an already-masked canonical IPv4 `(masked_bits, len)` pair
    /// using a packed `u64` key without constructing or hashing an [`IpPrefix`].
    #[inline]
    #[must_use]
    pub fn lookup_v4_bits(&self, masked_bits: u32, len: u8) -> Option<PrefixId> {
        self.v4_index.lookup(pack_v4_key(masked_bits, len))
    }

    /// Looks up an already-canonicalized [`IpPrefix`] without re-masking.
    #[inline]
    #[must_use]
    pub fn lookup_canonical(&self, canon: IpPrefix) -> Option<PrefixId> {
        match canon {
            IpPrefix::V4(v4) => self.lookup_v4_bits(v4.addr().to_bits(), v4.prefix_len()),
            IpPrefix::V6(_) => self.inner.lookup(&canon),
        }
    }

    /// Looks up an existing [`PrefixId`] for `prefix` without inserting.
    #[must_use]
    pub fn lookup(&self, prefix: IpPrefix) -> Option<PrefixId> {
        self.lookup_canonical(canonical_prefix(prefix))
    }

    /// Batch-looks up up to 8 already-masked IPv4 prefixes produced by
    /// `hier_config_simd::mask_ipv4_prefix_lengths_simd`.
    #[inline]
    #[must_use]
    pub fn lookup_v4_batch8(
        &self,
        masked_ips: [u32; 8],
        lens: [u8; 8],
        count: usize,
    ) -> [Option<PrefixId>; 8] {
        let mut out = [None; 8];
        let n = count.min(8);
        for i in 0..n {
            out[i] = self.lookup_v4_bits(masked_ips[i], lens[i]);
        }
        out
    }

    /// Interns `prefix` (canonicalized) and returns its stable [`PrefixId`], or returns
    /// [`ArenaLimitError`] if inserting a new prefix would exceed `max_entries`.
    ///
    /// # Errors
    /// Returns [`ArenaLimitError`] with [`ArenaKind::Prefixes`] if `prefix` is not already
    /// interned and `self.len() >= self.max_entries() as usize`.
    pub fn try_intern(&mut self, prefix: IpPrefix) -> Result<PrefixId, ArenaLimitError> {
        let canon = canonical_prefix(prefix);
        if let Some(id) = self.lookup_canonical(canon) {
            return Ok(id);
        }
        let id = self
            .inner
            .try_insert_new(canon, self.max_entries, ArenaKind::Prefixes)?;
        record_prefix_len_mask(canon, &mut self.v4_len_mask, &mut self.v6_len_mask);
        if let IpPrefix::V4(v4) = canon {
            self.v4_index
                .insert(pack_v4_key(v4.addr().to_bits(), v4.prefix_len()), id);
        }
        Ok(id)
    }

    /// Interns `prefix` (canonicalized) and returns its stable [`PrefixId`].
    ///
    /// # Panics
    /// Panics if inserting a new prefix exceeds `max_entries`. Use [`Self::try_intern`]
    /// to handle capacity limits fallibly.
    pub fn intern(&mut self, prefix: IpPrefix) -> PrefixId {
        self.try_intern(prefix)
            .unwrap_or_else(|err| panic!("{err}"))
    }

    /// Returns the bitmask of all IPv4 prefix lengths (`0..=32`) interned in this arena
    /// (including inherited parent layers).
    #[inline]
    #[must_use]
    pub const fn v4_len_mask(&self) -> u64 {
        self.v4_len_mask
    }

    /// Returns the 129-bit mask of all IPv6 prefix lengths (`0..=128`) interned in this
    /// arena (including inherited parent layers).
    #[inline]
    #[must_use]
    pub const fn v6_len_mask(&self) -> [u64; 3] {
        self.v6_len_mask
    }

    /// Resolves `id` back to its canonical [`IpPrefix`].
    #[must_use]
    pub fn get(&self, id: PrefixId) -> Option<IpPrefix> {
        self.inner.get(id.0).copied()
    }

    /// Approximate bytes consumed by this arena (including inherited parent layers).
    #[must_use]
    pub fn approx_bytes(&self) -> usize {
        self.inner.approx_bytes(|_| 0) + self.v4_index.approx_bytes()
    }
}

type PackedCommunities = (Box<[u64]>, Box<[ExtCommunityId]>);

/// Deduplicating BGP path-attribute arena packing standard/32-bit communities into `u64`
/// and interning rare extended string communities separately.
#[derive(Debug, Clone)]
pub struct BgpPathAttrArena {
    inner: LayeredArena<BgpPathAttrs, PathAttrId>,
    ext_communities: LayeredArena<Box<str>, ExtCommunityId>,
    max_path_attrs: u32,
    max_ext_communities: u32,
}

impl Default for BgpPathAttrArena {
    fn default() -> Self {
        Self::with_limits(DEFAULT_MAX_PATH_ATTRS, DEFAULT_MAX_EXT_COMMUNITIES)
    }
}

impl_layered_arena_basics!(
    BgpPathAttrArena,
    "Creates an empty [`BgpPathAttrArena`].",
    "Returns the total number of unique interned [`BgpPathAttrs`] entries.",
    "Returns `true` if no path attributes have been interned."
);

impl BgpPathAttrArena {
    /// Creates an empty [`BgpPathAttrArena`] with explicit capacity ceilings.
    #[must_use]
    pub fn with_limits(max_path_attrs: u32, max_ext_communities: u32) -> Self {
        Self {
            inner: LayeredArena::default(),
            ext_communities: LayeredArena::default(),
            max_path_attrs,
            max_ext_communities,
        }
    }

    /// Returns the configured maximum number of unique [`BgpPathAttrs`] entries.
    #[must_use]
    pub const fn max_path_attrs(&self) -> u32 {
        self.max_path_attrs
    }

    /// Returns the configured maximum number of unique extended community strings.
    #[must_use]
    pub const fn max_ext_communities(&self) -> u32 {
        self.max_ext_communities
    }

    /// Updates the configured capacity ceilings for path attributes and extended communities.
    pub const fn set_limits(&mut self, max_path_attrs: u32, max_ext_communities: u32) {
        self.max_path_attrs = max_path_attrs;
        self.max_ext_communities = max_ext_communities;
    }

    /// Freezes local entries into a shared [`Arc`] parent and returns a forked child.
    #[must_use]
    pub fn fork(&mut self) -> Self {
        Self {
            inner: self.inner.fork(),
            ext_communities: self.ext_communities.fork(),
            max_path_attrs: self.max_path_attrs,
            max_ext_communities: self.max_ext_communities,
        }
    }

    /// Returns the number of unique interned rare/extended string communities.
    #[must_use]
    pub const fn ext_community_len(&self) -> usize {
        self.ext_communities.len()
    }

    /// Interns a rare/extended community string into the secondary table, or returns
    /// [`ArenaLimitError`] if the extended-community cap would be exceeded.
    ///
    /// # Errors
    /// Returns [`ArenaLimitError`] with [`ArenaKind::ExtCommunities`] if `community` is not
    /// already interned and `self.ext_community_len() >= self.max_ext_communities() as usize`.
    pub fn try_intern_ext_community(
        &mut self,
        community: &str,
    ) -> Result<ExtCommunityId, ArenaLimitError> {
        if let Some(id) = self.ext_communities.lookup(community) {
            return Ok(id);
        }
        self.ext_communities.try_insert_new(
            community.into(),
            self.max_ext_communities,
            ArenaKind::ExtCommunities,
        )
    }

    /// Interns a rare/extended community string into the secondary table.
    ///
    /// # Panics
    /// Panics if inserting a new extended community exceeds `max_ext_communities`.
    pub fn intern_ext_community(&mut self, community: &str) -> ExtCommunityId {
        self.try_intern_ext_community(community)
            .unwrap_or_else(|err| panic!("{err}"))
    }

    /// Resolves an [`ExtCommunityId`] back to its original string.
    #[must_use]
    pub fn get_ext_community(&self, id: ExtCommunityId) -> Option<&str> {
        self.ext_communities.get(id.0).map(Box::as_ref)
    }

    /// Looks up an existing [`PathAttrId`] without inserting.
    #[must_use]
    pub fn lookup(&self, attrs: &BgpPathAttrs) -> Option<PathAttrId> {
        self.inner.lookup(attrs)
    }

    /// Interns `attrs` and returns its stable [`PathAttrId`], or returns [`ArenaLimitError`]
    /// if inserting a new vector would exceed `max_path_attrs`.
    ///
    /// # Errors
    /// Returns [`ArenaLimitError`] with [`ArenaKind::PathAttrs`] if `attrs` is not already
    /// interned and `self.len() >= self.max_path_attrs() as usize`.
    pub fn try_intern(&mut self, attrs: BgpPathAttrs) -> Result<PathAttrId, ArenaLimitError> {
        if let Some(id) = self.lookup(&attrs) {
            return Ok(id);
        }
        self.inner
            .try_insert_new(attrs, self.max_path_attrs, ArenaKind::PathAttrs)
    }

    /// Interns `attrs` and returns its stable [`PathAttrId`].
    ///
    /// # Panics
    /// Panics if inserting a new path-attribute vector exceeds `max_path_attrs`.
    pub fn intern(&mut self, attrs: BgpPathAttrs) -> PathAttrId {
        self.try_intern(attrs).unwrap_or_else(|err| panic!("{err}"))
    }

    fn try_pack_communities<'a>(
        &mut self,
        communities: impl IntoIterator<Item = &'a str>,
    ) -> Result<PackedCommunities, ArenaLimitError> {
        let mut packed = Vec::new();
        let mut ext = Vec::new();
        for comm in communities {
            if let Some(p) = pack_community(comm) {
                packed.push(p);
            } else {
                ext.push(self.try_intern_ext_community(comm)?);
            }
        }
        packed.sort_unstable();
        packed.dedup();
        ext.sort_unstable();
        ext.dedup();
        Ok((packed.into_boxed_slice(), ext.into_boxed_slice()))
    }

    #[cfg(test)]
    /// # Panics
    /// Panics if interning an extended community exceeds the arena limit.
    pub fn pack_communities<'a>(
        &mut self,
        communities: impl IntoIterator<Item = &'a str>,
    ) -> PackedCommunities {
        self.try_pack_communities(communities)
            .unwrap_or_else(|err| panic!("{err}"))
    }

    /// Builds a [`BgpPathAttrs`] from a [`BgpRoute`] (packing standard/32-bit communities
    /// into `u64` and interning rare strings) and interns it fallibly.
    ///
    /// # Errors
    /// Returns [`ArenaLimitError`] if either the extended-community cap or the path-attribute
    /// cap would be exceeded.
    pub fn try_intern_from_bgp_route(
        &mut self,
        route: &BgpRoute,
    ) -> Result<PathAttrId, ArenaLimitError> {
        let (communities, ext_communities) =
            self.try_pack_communities(route.communities.iter().map(String::as_str))?;
        let attrs = BgpPathAttrs {
            weight: route.weight,
            local_pref: route.local_preference,
            med: route.med,
            origin: route.origin,
            is_ebgp: route.is_ebgp,
            locally_originated: route.locally_originated,
            tag: route.tag,
            as_path: route.as_path.clone().into_boxed_slice(),
            confed_as_path: route.confed_as_path.clone().into_boxed_slice(),
            communities,
            ext_communities,
            aggregator: route.aggregator,
            color: route.color,
            color2: route.color2,
        };
        self.try_intern(attrs)
    }

    /// Builds a [`BgpPathAttrs`] from a [`BgpRoute`] (packing standard/32-bit communities
    /// into `u64` and interning rare strings) and interns it.
    ///
    /// # Panics
    /// Panics if inserting a new extended community or path-attribute vector exceeds
    /// the configured limits. Use [`Self::try_intern_from_bgp_route`] for fallible interning.
    pub fn intern_from_bgp_route(&mut self, route: &BgpRoute) -> PathAttrId {
        self.try_intern_from_bgp_route(route)
            .unwrap_or_else(|err| panic!("{err}"))
    }

    /// Builds a [`BgpPathAttrs`] directly from a convergence-internal
    /// [`ConvBgpRoute`] without cloning into a temporary [`BgpRoute`]
    /// or round-tripping packed `u64` communities through `String`s.
    pub fn intern_from_conv_bgp_route(&mut self, route: &ConvBgpRoute) -> PathAttrId {
        let communities: Box<[u64]> = route.attrs.communities.as_ref().into();
        let ext_communities: Box<[ExtCommunityId]> = if route.attrs.extra_ext_communities.is_empty()
        {
            route.attrs.ext_communities.as_ref().into()
        } else {
            let mut merged = Vec::with_capacity(
                route.attrs.ext_communities.len() + route.attrs.extra_ext_communities.len(),
            );
            merged.extend_from_slice(&route.attrs.ext_communities);
            for raw in route.attrs.extra_ext_communities.iter() {
                merged.push(self.intern_ext_community(raw));
            }
            merged.sort_unstable();
            merged.dedup();
            merged.into_boxed_slice()
        };
        let attrs = BgpPathAttrs {
            weight: route.weight,
            local_pref: route.local_preference,
            med: route.med,
            origin: route.origin,
            is_ebgp: route.is_ebgp,
            locally_originated: route.locally_originated,
            tag: route.tag,
            as_path: route.as_path().into(),
            confed_as_path: route.confed_as_path().into(),
            communities,
            ext_communities,
            aggregator: route.attrs.aggregator,
            color: route.attrs.color,
            color2: route.attrs.color2,
        };
        self.intern(attrs)
    }

    /// Resolves `id` back to its [`BgpPathAttrs`].
    #[must_use]
    pub fn get(&self, id: PathAttrId) -> Option<&BgpPathAttrs> {
        self.inner.get(id.0)
    }

    /// Reconstructs the full `BTreeSet<String>` of communities for `attrs`.
    #[must_use]
    pub fn reconstruct_communities(&self, attrs: &BgpPathAttrs) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        for &packed in &attrs.communities {
            out.insert(unpack_community(packed));
        }
        for &ext_id in &attrs.ext_communities {
            if let Some(s) = self.get_ext_community(ext_id) {
                out.insert(s.to_string());
            }
        }
        out
    }

    /// Approximate bytes consumed by this arena (including extended communities and parents).
    #[must_use]
    pub fn approx_bytes(&self) -> usize {
        self.ext_communities.approx_bytes(|s| s.len())
            + self.inner.approx_bytes(BgpPathAttrs::heap_bytes)
    }
}

/// Deduplicating arena for sorted device-relative ECMP [`CompactNextHop`] groups.
#[derive(Debug, Clone)]
pub struct NextHopGroupArena {
    inner: LayeredArena<Box<[CompactNextHop]>, NextHopGroupId>,
    max_entries: u32,
}

impl Default for NextHopGroupArena {
    fn default() -> Self {
        Self::with_max_entries(DEFAULT_MAX_NH_GROUPS)
    }
}

impl_layered_arena_basics!(
    NextHopGroupArena,
    "Creates an empty [`NextHopGroupArena`].",
    "Returns the total number of unique interned next-hop groups.",
    "Returns `true` if no next-hop groups have been interned."
);

impl NextHopGroupArena {
    /// Creates an empty [`NextHopGroupArena`] with an explicit capacity ceiling.
    #[must_use]
    pub fn with_max_entries(max_entries: u32) -> Self {
        Self {
            inner: LayeredArena::default(),
            max_entries,
        }
    }

    /// Returns the configured maximum number of unique next-hop groups.
    #[must_use]
    pub const fn max_entries(&self) -> u32 {
        self.max_entries
    }

    /// Updates the configured maximum number of unique next-hop groups.
    pub const fn set_max_entries(&mut self, max_entries: u32) {
        self.max_entries = max_entries;
    }

    /// Freezes local entries into a shared [`Arc`] parent and returns a forked child.
    #[must_use]
    pub fn fork(&mut self) -> Self {
        Self {
            inner: self.inner.fork(),
            max_entries: self.max_entries,
        }
    }

    /// Looks up an existing [`NextHopGroupId`] for a canonicalized slice without inserting.
    #[must_use]
    pub fn lookup(&self, group: &[CompactNextHop]) -> Option<NextHopGroupId> {
        self.inner.lookup(group)
    }

    /// Sorts, deduplicates, and interns `group` into a stable [`NextHopGroupId`], or returns
    /// [`ArenaLimitError`] if inserting a new group would exceed `max_entries`.
    ///
    /// # Errors
    /// Returns [`ArenaLimitError`] with [`ArenaKind::NextHopGroups`] if `group` is not already
    /// interned and `self.len() >= self.max_entries() as usize`.
    pub fn try_intern(
        &mut self,
        mut group: Vec<CompactNextHop>,
    ) -> Result<NextHopGroupId, ArenaLimitError> {
        if group.len() > 1 {
            group.sort_unstable();
            group.dedup();
        }
        if let Some(id) = self.lookup(&group) {
            return Ok(id);
        }
        self.inner.try_insert_new(
            group.into_boxed_slice(),
            self.max_entries,
            ArenaKind::NextHopGroups,
        )
    }

    /// Sorts, deduplicates, and interns `group` into a stable [`NextHopGroupId`].
    ///
    /// # Panics
    /// Panics if inserting a new next-hop group exceeds `max_entries`.
    pub fn intern(&mut self, group: Vec<CompactNextHop>) -> NextHopGroupId {
        self.try_intern(group).unwrap_or_else(|err| panic!("{err}"))
    }

    /// Resolves `id` back to its slice of [`CompactNextHop`]s.
    #[must_use]
    pub fn get(&self, id: NextHopGroupId) -> Option<&[CompactNextHop]> {
        self.inner.get(id.0).map(Box::as_ref)
    }

    /// Approximate bytes consumed by this arena (including inherited parent layers).
    #[must_use]
    pub fn approx_bytes(&self) -> usize {
        self.inner
            .approx_bytes(|g| g.len() * size_of::<CompactNextHop>())
    }
}

/// Snapshot-wide append-only, `Arc`-inheritable route interning pool.
#[derive(Debug, Clone, Default)]
pub struct RouteArena {
    /// Canonical prefix interner (`IpPrefix <-> PrefixId`).
    pub prefixes: PrefixArena,
    /// BGP path-attribute interner (`BgpPathAttrs <-> PathAttrId`).
    pub path_attrs: BgpPathAttrArena,
    /// Device-relative ECMP next-hop group interner (`[CompactNextHop] <-> NextHopGroupId`).
    pub next_hop_groups: NextHopGroupArena,
}

impl RouteArena {
    /// Returns an `O(1)` forked child [`RouteArena`] inheriting every parent `PrefixId`,
    /// `PathAttrId`, and `NextHopGroupId` without remapping or copying frozen parent layers.
    #[must_use]
    pub fn fork_from_arc(parent: &Arc<Self>) -> Self {
        let mut cloned = (**parent).clone();
        cloned.fork()
    }

    /// Creates an empty [`RouteArena`] with default [`RouteArenaLimits`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates an empty [`RouteArena`] enforcing the configured [`RouteArenaLimits`].
    #[must_use]
    pub fn with_limits(limits: RouteArenaLimits) -> Self {
        Self {
            prefixes: PrefixArena::with_max_entries(limits.max_prefixes),
            path_attrs: BgpPathAttrArena::with_limits(
                limits.max_path_attrs,
                limits.max_ext_communities,
            ),
            next_hop_groups: NextHopGroupArena::with_max_entries(limits.max_nh_groups),
        }
    }

    /// Returns the active [`RouteArenaLimits`] across all sub-arenas.
    #[must_use]
    pub const fn limits(&self) -> RouteArenaLimits {
        RouteArenaLimits {
            max_prefixes: self.prefixes.max_entries(),
            max_path_attrs: self.path_attrs.max_path_attrs(),
            max_nh_groups: self.next_hop_groups.max_entries(),
            max_ext_communities: self.path_attrs.max_ext_communities(),
        }
    }

    /// Updates the [`RouteArenaLimits`] across all sub-arenas.
    pub const fn set_limits(&mut self, limits: RouteArenaLimits) {
        self.prefixes.set_max_entries(limits.max_prefixes);
        self.path_attrs
            .set_limits(limits.max_path_attrs, limits.max_ext_communities);
        self.next_hop_groups.set_max_entries(limits.max_nh_groups);
    }

    /// Fallibly interns a canonical prefix into [`Self::prefixes`].
    ///
    /// # Errors
    /// Returns [`ArenaLimitError`] if `max_prefixes` would be exceeded.
    pub fn try_intern_prefix(&mut self, prefix: IpPrefix) -> Result<PrefixId, ArenaLimitError> {
        self.prefixes.try_intern(prefix)
    }

    /// Fallibly interns a BGP path-attribute vector into [`Self::path_attrs`].
    ///
    /// # Errors
    /// Returns [`ArenaLimitError`] if `max_path_attrs` would be exceeded.
    pub fn try_intern_path_attrs(
        &mut self,
        attrs: BgpPathAttrs,
    ) -> Result<PathAttrId, ArenaLimitError> {
        self.path_attrs.try_intern(attrs)
    }

    /// Fallibly interns a rare/extended community string into [`Self::path_attrs`].
    ///
    /// # Errors
    /// Returns [`ArenaLimitError`] if `max_ext_communities` would be exceeded.
    pub fn try_intern_ext_community(
        &mut self,
        community: &str,
    ) -> Result<ExtCommunityId, ArenaLimitError> {
        self.path_attrs.try_intern_ext_community(community)
    }

    /// Fallibly interns a next-hop group into [`Self::next_hop_groups`].
    ///
    /// # Errors
    /// Returns [`ArenaLimitError`] if `max_nh_groups` would be exceeded.
    pub fn try_intern_nh_group(
        &mut self,
        group: Vec<CompactNextHop>,
    ) -> Result<NextHopGroupId, ArenaLimitError> {
        self.next_hop_groups.try_intern(group)
    }

    /// Freezes all current layers into shared [`Arc`] parents and returns a forked child
    /// arena that preserves every parent [`PrefixId`], [`PathAttrId`], and [`NextHopGroupId`]
    /// without remapping.
    #[must_use]
    pub fn fork(&mut self) -> Self {
        Self {
            prefixes: self.prefixes.fork(),
            path_attrs: self.path_attrs.fork(),
            next_hop_groups: self.next_hop_groups.fork(),
        }
    }

    /// Approximate memory footprint in bytes across all sub-arenas.
    #[must_use]
    pub fn arena_bytes(&self) -> usize {
        self.prefixes.approx_bytes()
            + self.path_attrs.approx_bytes()
            + self.next_hop_groups.approx_bytes()
    }
}

// ---------------------------------------------------------------------------
// PackedVrfRib, PackedBgpTable, and SharedRibCache
// ---------------------------------------------------------------------------

/// Maximum number of non-Connected Static prefixes per VRF classified as device-local
/// so sibling routers with device-unique LAN static routes can still share their remote RIB.
pub const MAX_LOCAL_STATIC_ENTRIES: usize = 64;

/// Minimum remote entry count before attempting masked base-sharing in [`SharedRibCache`].
const MIN_MASKED_SHARE_LEN: usize = 64;

/// Maximum number of shadowed or extra/overridden entries allowed when sharing a base slice.
const MAX_MASKED_DIFF: usize = 64;

/// Maximum number of candidate base slices inspected during masked matching.
const MAX_SAMPLE_CANDIDATES: usize = 8;

/// Number of shift-invariant `MinHash` sample slots per indexed base slice.
const SAMPLE_SLOTS: usize = 4;

const SAMPLE_SALTS: [u64; SAMPLE_SLOTS] = [
    0x9e37_79b9_7f4a_7c15,
    0xbf58_476d_1ce4_e5b9,
    0x94d0_49bb_1331_11eb,
    0x517c_c1b7_2722_0a95,
];

fn hash_and_sample_entries<T: Copy>(
    entries: &[T],
    words: impl Fn(&T) -> (u32, u64, u64),
) -> (u128, [Option<T>; SAMPLE_SLOTS]) {
    let (hash, sample_indices) = hier_config_simd::hash_and_minhash_entries_simd(
        entries,
        entries.len() >= MIN_MASKED_SHARE_LEN,
        SAMPLE_SALTS,
        words,
    );
    (hash, sample_indices.map(|idx| idx.map(|i| entries[i])))
}

fn hash_and_sample_rib_entries(
    entries: &[PackedRibEntry],
) -> (u128, [Option<PackedRibEntry>; SAMPLE_SLOTS]) {
    hash_and_sample_entries(entries, |e| {
        (
            e.prefix.0,
            (u64::from(e.prefix.0) << 32) | u64::from(e.nh_group.0),
            (u64::from(e.proto_ad) << 16) | u64::from(e.metric_slot),
        )
    })
}

fn hash_and_sample_bgp_entries(
    entries: &[PackedBgpEntry],
) -> (u128, [Option<PackedBgpEntry>; SAMPLE_SLOTS]) {
    hash_and_sample_entries(entries, |e| {
        (
            e.prefix.0,
            (u64::from(e.prefix.0) << 32) | u64::from(e.attr.0),
            u64::from(e.peer_nh),
        )
    })
}

#[inline]
fn prefix_group_end<T>(slice: &[T], start: usize, prefix_of: impl Fn(&T) -> PrefixId) -> usize {
    let target = prefix_of(&slice[start]);
    let mut end = start + 1;
    while end < slice.len() && prefix_of(&slice[end]) == target {
        end += 1;
    }
    end
}

fn diff_packed_against_base<T: Copy + Eq>(
    base: &[T],
    current: &[T],
    prefix_of: impl Fn(&T) -> PrefixId,
    unpack_triple: impl Fn(&T) -> [u32; 3],
) -> Option<(Vec<PrefixId>, usize, Vec<T>)> {
    let mut i = 0usize;
    let mut j = 0usize;
    let mut shadowed_prefixes: Vec<PrefixId> = Vec::new();
    let mut shadowed_entry_count = 0usize;
    let mut extra_entries: Vec<T> = Vec::new();

    while i < base.len() && j < current.len() {
        // SIMD 96-byte (8-entry) block-skip across identical runs of packed entries.
        let mut matched = hier_config_simd::first_mismatch_u32_triples_simd(
            &base[i..],
            &current[j..],
            &unpack_triple,
        );
        if matched > 0 {
            // If the run stopped inside a multi-entry ECMP prefix group on either side,
            // step back to the start of that prefix group so the entire group is diffed.
            let boundary_prefix = if i + matched < base.len() {
                Some(prefix_of(&base[i + matched]))
            } else if j + matched < current.len() {
                Some(prefix_of(&current[j + matched]))
            } else {
                None
            };
            if let Some(bp) = boundary_prefix {
                while matched > 0 && prefix_of(&base[i + matched - 1]) == bp {
                    matched -= 1;
                }
            }
            if matched > 0 {
                i += matched;
                j += matched;
                if i >= base.len() || j >= current.len() {
                    break;
                }
            }
        }

        let p_base = prefix_of(&base[i]);
        let p_cur = prefix_of(&current[j]);
        match p_base.cmp(&p_cur) {
            std::cmp::Ordering::Less => {
                let end_i = prefix_group_end(base, i, &prefix_of);
                shadowed_prefixes.push(p_base);
                shadowed_entry_count += end_i - i;
                i = end_i;
            }
            std::cmp::Ordering::Greater => {
                let end_j = prefix_group_end(current, j, &prefix_of);
                extra_entries.extend_from_slice(&current[j..end_j]);
                j = end_j;
            }
            std::cmp::Ordering::Equal => {
                let end_i = prefix_group_end(base, i, &prefix_of);
                let end_j = prefix_group_end(current, j, &prefix_of);
                if base[i..end_i] != current[j..end_j] {
                    shadowed_prefixes.push(p_base);
                    shadowed_entry_count += end_i - i;
                    extra_entries.extend_from_slice(&current[j..end_j]);
                }
                i = end_i;
                j = end_j;
            }
        }
        if shadowed_prefixes.len() > MAX_MASKED_DIFF || extra_entries.len() > MAX_MASKED_DIFF {
            return None;
        }
    }

    while i < base.len() {
        let end_i = prefix_group_end(base, i, &prefix_of);
        shadowed_prefixes.push(prefix_of(&base[i]));
        shadowed_entry_count += end_i - i;
        i = end_i;
        if shadowed_prefixes.len() > MAX_MASKED_DIFF {
            return None;
        }
    }

    while j < current.len() {
        let end_j = prefix_group_end(current, j, &prefix_of);
        extra_entries.extend_from_slice(&current[j..end_j]);
        j = end_j;
        if extra_entries.len() > MAX_MASKED_DIFF {
            return None;
        }
    }

    Some((shadowed_prefixes, shadowed_entry_count, extra_entries))
}

fn find_exact_cached_slice<T: Eq>(
    buckets: &mut FxHashMap<u128, Vec<Weak<[T]>>>,
    hash: u128,
    target: &[T],
) -> Option<Arc<[T]>> {
    let bucket = buckets.get_mut(&hash)?;
    let mut idx = 0;
    while idx < bucket.len() {
        if let Some(upgraded) = bucket[idx].upgrade() {
            if upgraded.as_ref() == target {
                return Some(upgraded);
            }
            idx += 1;
        } else {
            bucket.swap_remove(idx);
        }
    }
    None
}

fn collect_masked_candidates<T: Eq + Hash + Copy>(
    sample_index: &mut FxHashMap<T, Vec<Weak<[T]>>>,
    samples: [Option<T>; SAMPLE_SLOTS],
    target_len: usize,
) -> Vec<Arc<[T]>> {
    let mut candidates: Vec<Arc<[T]>> = Vec::new();
    let mut seen_ptrs: Vec<usize> = Vec::new();
    for sample in samples.into_iter().flatten() {
        let Some(bucket) = sample_index.get_mut(&sample) else {
            continue;
        };
        let mut idx = 0;
        while idx < bucket.len() {
            if let Some(upgraded) = bucket[idx].upgrade() {
                let ptr = upgraded.as_ptr() as usize;
                if upgraded.len().abs_diff(target_len) <= MAX_MASKED_DIFF
                    && !seen_ptrs.contains(&ptr)
                {
                    seen_ptrs.push(ptr);
                    candidates.push(upgraded);
                    if candidates.len() >= MAX_SAMPLE_CANDIDATES {
                        return candidates;
                    }
                }
                idx += 1;
            } else {
                bucket.swap_remove(idx);
            }
        }
    }
    candidates
}

fn register_sample_index<T: Eq + Hash + Copy>(
    sample_index: &mut FxHashMap<T, Vec<Weak<[T]>>>,
    samples: [Option<T>; SAMPLE_SLOTS],
    weak: &Weak<[T]>,
) {
    let mut registered: Vec<T> = Vec::with_capacity(SAMPLE_SLOTS);
    for sample in samples.into_iter().flatten() {
        if !registered.contains(&sample) {
            registered.push(sample);
            sample_index
                .entry(sample)
                .or_default()
                .push(Weak::clone(weak));
        }
    }
}

/// Content-addressing cache deduplicating structurally identical and near-identical remote
/// [`PackedRibEntry`] slices across [`PackedVrfRib`]s and [`PackedBgpEntry`] slices across
/// [`PackedBgpTable`]s using a deterministic 128-bit hash + full slice equality verification,
/// plus shift-invariant `MinHash` masked base-sharing for near-symmetric peers.
///
/// Entries are held via [`Weak`] references so superseded slices are released as soon as all
/// owning tables are dropped rather than being pinned in memory by the cache.
#[derive(Debug, Default)]
pub struct SharedRibCache {
    rib_buckets: FxHashMap<u128, Vec<Weak<[PackedRibEntry]>>>,
    bgp_buckets: FxHashMap<u128, Vec<Weak<[PackedBgpEntry]>>>,
    rib_sample_index: FxHashMap<PackedRibEntry, Vec<Weak<[PackedRibEntry]>>>,
    bgp_sample_index: FxHashMap<PackedBgpEntry, Vec<Weak<[PackedBgpEntry]>>>,
}

fn count_live_weak<K, T>(map: &FxHashMap<K, Vec<Weak<[T]>>>) -> usize {
    map.values()
        .flat_map(|bucket| bucket.iter())
        .filter(|w| w.strong_count() > 0)
        .count()
}

fn prune_weak_map<K, T>(map: &mut FxHashMap<K, Vec<Weak<[T]>>>) {
    map.retain(|_, bucket| {
        bucket.retain(|w| w.strong_count() > 0);
        !bucket.is_empty()
    });
}

#[allow(clippy::too_many_arguments)]
fn intern_or_mask_slice<T: Copy + Eq + Hash>(
    buckets: &mut FxHashMap<u128, Vec<Weak<[T]>>>,
    sample_index: &mut FxHashMap<T, Vec<Weak<[T]>>>,
    slice: &mut Arc<[T]>,
    hash: u128,
    samples: [Option<T>; SAMPLE_SLOTS],
    eligible_for_mask: bool,
    prefix_of: impl Fn(&T) -> PrefixId,
    words_of: impl Fn(&T) -> [u32; 3],
) -> Option<(Vec<PrefixId>, usize, Vec<T>)> {
    if let Some(exact) = find_exact_cached_slice(buckets, hash, slice) {
        *slice = exact;
        return None;
    }
    if eligible_for_mask && slice.len() >= MIN_MASKED_SHARE_LEN {
        for base in collect_masked_candidates(sample_index, samples, slice.len()) {
            if let Some(diff) = diff_packed_against_base(&base, slice, &prefix_of, &words_of) {
                *slice = base;
                return Some(diff);
            }
        }
    }
    let weak = Arc::downgrade(slice);
    buckets.entry(hash).or_default().push(Weak::clone(&weak));
    if eligible_for_mask && slice.len() >= MIN_MASKED_SHARE_LEN {
        register_sample_index(sample_index, samples, &weak);
    }
    None
}

impl SharedRibCache {
    /// Creates an empty [`SharedRibCache`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Precomputes the `(hash, samples)` fingerprint of `rib`'s `shared_remote` slice.
    ///
    /// Safe to execute in parallel across worker threads before passing the result to
    /// [`Self::intern_rib_with_fingerprint`] on the main thread.
    #[must_use]
    pub fn precompute_rib_fingerprint(
        rib: &PackedVrfRib,
    ) -> (u128, [Option<PackedRibEntry>; SAMPLE_SLOTS]) {
        hash_and_sample_rib_entries(&rib.shared_remote)
    }

    /// Deduplicates `rib`'s `shared_remote` entry slice against previously interned remote
    /// RIB slices, replacing it with a shared [`Arc`] handle when structurally identical or
    /// within `MAX_MASKED_DIFF` shadowed/extra prefixes of an existing canonical base.
    pub fn intern_rib(&mut self, rib: &mut PackedVrfRib) {
        let (hash, samples) = hash_and_sample_rib_entries(&rib.shared_remote);
        self.intern_rib_with_fingerprint(rib, hash, samples);
    }

    /// Like [`Self::intern_rib`], reusing a precomputed `(hash, samples)` fingerprint.
    pub fn intern_rib_with_fingerprint(
        &mut self,
        rib: &mut PackedVrfRib,
        hash: u128,
        samples: [Option<PackedRibEntry>; SAMPLE_SLOTS],
    ) {
        if let Some((shadowed_prefixes, shadowed_entry_count, extra_entries)) = intern_or_mask_slice(
            &mut self.rib_buckets,
            &mut self.rib_sample_index,
            &mut rib.shared_remote,
            hash,
            samples,
            rib.shadowed_remote.is_empty(),
            |e| e.prefix,
            |e| {
                [
                    e.prefix.0,
                    e.nh_group.0,
                    (u32::from(e.proto_ad) << 16) | u32::from(e.metric_slot),
                ]
            },
        ) {
            rib.shadowed_remote = shadowed_prefixes.into_boxed_slice();
            rib.shadowed_remote_entry_count =
                u32::try_from(shadowed_entry_count).unwrap_or_else(|_| unreachable!());
            if !extra_entries.is_empty() {
                let mut merged = std::mem::take(&mut rib.local_entries).into_vec();
                merged.extend(extra_entries);
                merged.sort_unstable();
                rib.local_entries = merged.into_boxed_slice();
            }
        }
    }

    /// Deduplicates `table`'s [`PackedBgpEntry`] slice against previously interned BGP
    /// tables, replacing it with a shared [`Arc`] handle when structurally identical or
    /// within `MAX_MASKED_DIFF` shadowed/overridden prefixes of an existing canonical base.
    pub fn intern_bgp(&mut self, table: &mut PackedBgpTable) {
        let (hash, samples) = hash_and_sample_bgp_entries(&table.entries);
        if let Some((shadowed_prefixes, shadowed_entry_count, mut override_entries)) =
            intern_or_mask_slice(
                &mut self.bgp_buckets,
                &mut self.bgp_sample_index,
                &mut table.entries,
                hash,
                samples,
                table.shadowed_entries.is_empty() && table.local_overrides.is_empty(),
                |e| e.prefix,
                |e| [e.prefix.0, e.attr.0, e.peer_nh],
            )
        {
            override_entries.sort_by_key(|e| e.prefix);
            table.shadowed_entries = shadowed_prefixes.into_boxed_slice();
            table.shadowed_entry_count =
                u32::try_from(shadowed_entry_count).unwrap_or_else(|_| unreachable!());
            table.local_overrides = override_entries.into_boxed_slice();
        }
    }

    /// Returns the number of live unique remote [`PackedRibEntry`] slices cached.
    #[must_use]
    pub fn unique_rib_count(&self) -> usize {
        count_live_weak(&self.rib_buckets)
    }

    /// Returns the number of live unique [`PackedBgpEntry`] slices cached.
    #[must_use]
    pub fn unique_bgp_count(&self) -> usize {
        count_live_weak(&self.bgp_buckets)
    }

    /// Removes all expired [`Weak`] entries and drops any buckets that become empty.
    pub fn prune_dead(&mut self) {
        prune_weak_map(&mut self.rib_buckets);
        prune_weak_map(&mut self.bgp_buckets);
        prune_weak_map(&mut self.rib_sample_index);
        prune_weak_map(&mut self.bgp_sample_index);
    }
}

fn is_connected_prefix(routes: &[RibRoute]) -> bool {
    routes.iter().any(|r| {
        r.protocol == RouteProtocol::Connected || matches!(r.next_hop, RibNextHop::Connected { .. })
    })
}

fn is_static_prefix(routes: &[RibRoute]) -> bool {
    routes.iter().any(|r| r.protocol == RouteProtocol::Static)
}

fn lookup_prefix_in_sorted<T>(
    entries: &[T],
    prefix_id: PrefixId,
    prefix_of: impl Fn(&T) -> PrefixId,
) -> &[T] {
    let start = if entries.len() < 128 {
        entries.partition_point(|e| prefix_of(e) < prefix_id)
    } else {
        hier_config_simd::partition_point_u32_key_simd(entries, prefix_id.0, |e| prefix_of(e).0)
    };
    if start >= entries.len() || prefix_of(&entries[start]) != prefix_id {
        return &[];
    }
    let end = prefix_group_end(entries, start, prefix_of);
    &entries[start..end]
}

fn iter_unshadowed_with_local<'a, T>(
    base: &'a [T],
    shadowed: &'a [PrefixId],
    local: &'a [T],
    prefix_of: fn(&T) -> PrefixId,
) -> impl Iterator<Item = &'a T> {
    let mut si = 0usize;
    base.iter()
        .filter(move |e| {
            let p = prefix_of(e);
            while si < shadowed.len() && shadowed[si] < p {
                si += 1;
            }
            !(si < shadowed.len() && shadowed[si] == p)
        })
        .chain(local.iter())
}

fn lookup_prefix_id_overlay<'a, T>(
    base: &'a [T],
    shadowed: &[PrefixId],
    local: &'a [T],
    prefix_id: PrefixId,
    prefix_of: impl Fn(&T) -> PrefixId,
) -> &'a [T] {
    if !local.is_empty() {
        let local_hits = lookup_prefix_in_sorted(local, prefix_id, &prefix_of);
        if !local_hits.is_empty() {
            return local_hits;
        }
    }
    if !shadowed.is_empty() && shadowed.binary_search(&prefix_id).is_ok() {
        return &[];
    }
    lookup_prefix_in_sorted(base, prefix_id, prefix_of)
}

#[derive(Default)]
struct RibPackTables<'a> {
    ifaces: Vec<String>,
    iface_map: FxHashMap<&'a str, u16>,
    neighbors: Vec<IpAddr>,
    neighbor_map: FxHashMap<IpAddr, u16>,
    next_vrfs: Vec<String>,
    vrf_map: FxHashMap<&'a str, u16>,
    overflow: Vec<(u32, Option<u32>)>,
    overflow_map: FxHashMap<(u32, Option<u32>), u16>,
}

impl<'a> RibPackTables<'a> {
    fn iface(&mut self, name: &'a str) -> IfaceOrdinal {
        IfaceOrdinal(intern_u16_slot(
            name,
            &mut self.ifaces,
            &mut self.iface_map,
            |s| (*s).to_string(),
        ))
    }

    fn neighbor(&mut self, ip: IpAddr) -> NeighborSlot {
        NeighborSlot(intern_u16_slot(
            ip,
            &mut self.neighbors,
            &mut self.neighbor_map,
            |&k| k,
        ))
    }

    fn pack_prefix_routes(
        &mut self,
        prefix: IpPrefix,
        routes: &'a [RibRoute],
        arena: &mut RouteArena,
        out: &mut Vec<PackedRibEntry>,
    ) {
        let prefix_id = arena.prefixes.intern(prefix);
        // Group ECMP routes sharing (protocol, admin_distance, metric, tag) into one
        // PackedRibEntry; if distinct metadata exists for the same prefix, emit one
        // entry per group to preserve 100% lossless round-trip fidelity.
        let mut by_meta: BTreeMap<(RouteProtocol, u8, u32, Option<u32>), Vec<CompactNextHop>> =
            BTreeMap::new();
        for route in routes {
            let compact_nh = match &route.next_hop {
                RibNextHop::Connected { interface } => CompactNextHop::Connected {
                    iface: self.iface(interface),
                },
                RibNextHop::Interface { interface } => CompactNextHop::Forward {
                    iface: self.iface(interface),
                    neighbor: NeighborSlot::NONE,
                },
                RibNextHop::InterfaceAndIp { interface, address } => CompactNextHop::Forward {
                    iface: self.iface(interface),
                    neighbor: self.neighbor(*address),
                },
                RibNextHop::Ip { address } => CompactNextHop::Ip {
                    neighbor: self.neighbor(*address),
                },
                RibNextHop::Discard => CompactNextHop::Discard,
                RibNextHop::NextVrf { vrf } => CompactNextHop::NextVrf {
                    vrf: VrfId(intern_u16_slot(
                        vrf.as_str(),
                        &mut self.next_vrfs,
                        &mut self.vrf_map,
                        |s| (*s).to_string(),
                    )),
                },
            };
            by_meta
                .entry((
                    route.protocol,
                    route.admin_distance,
                    route.metric,
                    route.tag,
                ))
                .or_default()
                .push(compact_nh);
        }

        for ((proto, ad, metric, tag), nhs) in by_meta {
            let nh_group = arena.next_hop_groups.intern(nhs);
            let metric_slot = PackedVrfRib::encode_metric_tag(
                metric,
                tag,
                &mut self.overflow,
                &mut self.overflow_map,
            );
            out.push(PackedRibEntry {
                prefix: prefix_id,
                nh_group,
                proto_ad: PackedRibEntry::pack_proto_ad(proto, ad),
                metric_slot,
            });
        }
    }
}

/// Compact arena-backed representation of a [`VrfRib`] using `12 B` [`PackedRibEntry`] slices.
///
/// Entries are split into a shareable `shared_remote` slice (remote dynamic routes, internable
/// across symmetric and near-symmetric routers via [`SharedRibCache::intern_rib`]), an optional
/// sorted `shadowed_remote` mask of [`PrefixId`]s excluded from `shared_remote`, and a per-device
/// `local_entries` slice (Connected routes, device-local Static routes, and any masked-base
/// overrides). Unshadowed `shared_remote` entries and `local_entries` have disjoint [`PrefixId`]
/// sets and are each sorted by [`PackedRibEntry`].
#[derive(Debug, Clone)]
pub struct PackedVrfRib {
    vrf: String,
    shared_remote: Arc<[PackedRibEntry]>,
    shadowed_remote: Box<[PrefixId]>,
    shadowed_remote_entry_count: u32,
    local_entries: Box<[PackedRibEntry]>,
    ifaces: Box<[String]>,
    neighbors: Box<[IpAddr]>,
    next_vrfs: Box<[String]>,
    metric_tag_overflow: Box<[(u32, Option<u32>)]>,
}

impl PartialEq for PackedVrfRib {
    fn eq(&self, other: &Self) -> bool {
        let header_eq =
            self.vrf == other.vrf && self.len() == other.len() && self.ifaces == other.ifaces;
        let tables_eq = self.neighbors == other.neighbors
            && self.next_vrfs == other.next_vrfs
            && self.metric_tag_overflow == other.metric_tag_overflow;
        if !header_eq || !tables_eq {
            return false;
        }
        if (self.shadowed_remote.is_empty() && other.shadowed_remote.is_empty())
            || (Arc::ptr_eq(&self.shared_remote, &other.shared_remote)
                && self.shadowed_remote == other.shadowed_remote)
        {
            return self.local_entries == other.local_entries
                && (Arc::ptr_eq(&self.shared_remote, &other.shared_remote)
                    || self.shared_remote == other.shared_remote);
        }
        self.merged_sorted_iter().eq(other.merged_sorted_iter())
    }
}

impl Eq for PackedVrfRib {}

struct MergedPackedIter<'a, T> {
    base: &'a [T],
    shadowed: &'a [PrefixId],
    overrides: &'a [T],
    bi: usize,
    si: usize,
    oi: usize,
    prefix_of: fn(&T) -> PrefixId,
    base_le_override: fn(&T, &T) -> bool,
}

impl<T: Copy> Iterator for MergedPackedIter<'_, T> {
    type Item = T;

    fn next(&mut self) -> Option<Self::Item> {
        while self.bi < self.base.len() && self.si < self.shadowed.len() {
            let bp = (self.prefix_of)(&self.base[self.bi]);
            while self.si < self.shadowed.len() && self.shadowed[self.si] < bp {
                self.si += 1;
            }
            if self.si < self.shadowed.len() && self.shadowed[self.si] == bp {
                self.bi += 1;
            } else {
                break;
            }
        }
        match (self.base.get(self.bi), self.overrides.get(self.oi)) {
            (Some(&b), Some(&o)) => {
                if (self.base_le_override)(&b, &o) {
                    self.bi += 1;
                    Some(b)
                } else {
                    self.oi += 1;
                    Some(o)
                }
            }
            (Some(&b), None) => {
                self.bi += 1;
                Some(b)
            }
            (None, Some(&o)) => {
                self.oi += 1;
                Some(o)
            }
            (None, None) => None,
        }
    }
}

impl PackedVrfRib {
    fn merged_sorted_iter(&self) -> MergedPackedIter<'_, PackedRibEntry> {
        MergedPackedIter {
            base: &self.shared_remote,
            shadowed: &self.shadowed_remote,
            overrides: &self.local_entries,
            bi: 0,
            si: 0,
            oi: 0,
            prefix_of: |e| e.prefix,
            base_le_override: |a, b| a <= b,
        }
    }

    /// Returns the metric/tag overflow table backing this packed RIB.
    #[must_use]
    pub fn metric_tag_overflow(&self) -> &[(u32, Option<u32>)] {
        &self.metric_tag_overflow
    }

    /// Constructs a [`PackedVrfRib`] directly from an already-interned `shared_remote` template
    /// plus per-device `shadowed_remote` mask and `local_entries`.
    #[allow(clippy::too_many_arguments)]
    pub fn from_shared_template(
        vrf: String,
        shared_remote: Arc<[PackedRibEntry]>,
        mut shadowed_remote: Vec<PrefixId>,
        mut local_entries: Vec<PackedRibEntry>,
        ifaces: Vec<String>,
        neighbors: Vec<IpAddr>,
        next_vrfs: Vec<String>,
        metric_tag_overflow: Vec<(u32, Option<u32>)>,
    ) -> Self {
        shadowed_remote.sort_unstable();
        shadowed_remote.dedup();
        let mut shadowed_count = 0usize;
        for &pid in &shadowed_remote {
            shadowed_count += lookup_prefix_in_sorted(&shared_remote, pid, |e| e.prefix).len();
        }
        local_entries.sort_unstable();
        Self {
            vrf,
            shared_remote,
            shadowed_remote: shadowed_remote.into_boxed_slice(),
            shadowed_remote_entry_count: u32::try_from(shadowed_count)
                .unwrap_or_else(|_| unreachable!()),
            local_entries: local_entries.into_boxed_slice(),
            ifaces: ifaces.into_boxed_slice(),
            neighbors: neighbors.into_boxed_slice(),
            next_vrfs: next_vrfs.into_boxed_slice(),
            metric_tag_overflow: metric_tag_overflow.into_boxed_slice(),
        }
    }

    /// Packs `rib` into a [`PackedVrfRib`] by interning prefixes and relative next-hop groups
    /// into `arena`.
    ///
    /// Remote prefixes are interned before local (Connected and device-local Static) prefixes so
    /// that device-relative interface, neighbor, VRF, and metric-overflow ordinals in
    /// `shared_remote` are invariant to local subnets and can be structurally shared via
    /// [`SharedRibCache::intern_rib`].
    pub fn from_vrf_rib(rib: &VrfRib, arena: &mut RouteArena) -> Self {
        let mut tables = RibPackTables::default();

        let static_prefix_count = rib
            .routes()
            .values()
            .filter(|routes| !is_connected_prefix(routes) && is_static_prefix(routes))
            .count();
        let statics_are_local = static_prefix_count <= MAX_LOCAL_STATIC_ENTRIES;
        let is_local = |routes: &[RibRoute]| -> bool {
            is_connected_prefix(routes) || (statics_are_local && is_static_prefix(routes))
        };

        let mut remote_entries: Vec<PackedRibEntry> = Vec::with_capacity(rib.len());
        let mut local_entries: Vec<PackedRibEntry> = Vec::new();

        // Pass 1: pack remote prefixes so their device-relative slot ordinals are completely
        // independent of local Connected and device-local Static prefixes.
        for (&prefix, routes) in rib.routes() {
            if !is_local(routes) {
                tables.pack_prefix_routes(prefix, routes, arena, &mut remote_entries);
            }
        }

        // Pass 2: pack local (Connected and device-local Static) prefixes.
        for (&prefix, routes) in rib.routes() {
            if is_local(routes) {
                tables.pack_prefix_routes(prefix, routes, arena, &mut local_entries);
            }
        }

        Self::from_parts(
            rib.vrf().to_string(),
            remote_entries,
            local_entries,
            tables.ifaces,
            tables.neighbors,
            tables.next_vrfs,
            tables.overflow,
        )
    }

    /// Constructs a [`PackedVrfRib`] directly from pre-sorted remote/local entry vectors and
    /// device-local binding tables without building an intermediate [`VrfRib`].
    #[must_use]
    pub fn from_parts(
        vrf: String,
        mut remote_entries: Vec<PackedRibEntry>,
        mut local_entries: Vec<PackedRibEntry>,
        ifaces: Vec<String>,
        neighbors: Vec<IpAddr>,
        next_vrfs: Vec<String>,
        metric_tag_overflow: Vec<(u32, Option<u32>)>,
    ) -> Self {
        if remote_entries.len() >= 256 {
            let mut keyed: Vec<(u64, u32)> = remote_entries
                .iter()
                .enumerate()
                .map(|(idx, e)| {
                    let key = (u64::from(e.prefix.0) << 32) | u64::from(e.nh_group.0);
                    #[allow(clippy::cast_possible_truncation)]
                    (key, idx as u32)
                })
                .collect();
            hier_config_simd::radix_sort_u64_with_u32_simd(&mut keyed);
            let mut ordered: Vec<PackedRibEntry> = keyed
                .into_iter()
                .map(|(_, idx)| remote_entries[idx as usize])
                .collect();
            // Fix up any rare ties sharing the same (prefix, nh_group) to preserve exact Ord.
            let mut i = 1usize;
            while i < ordered.len() {
                if ordered[i] < ordered[i - 1] {
                    let mut j = i;
                    while j > 0 && ordered[j] < ordered[j - 1] {
                        ordered.swap(j - 1, j);
                        j -= 1;
                    }
                }
                i += 1;
            }
            remote_entries = ordered;
        } else {
            remote_entries.sort_unstable();
        }
        local_entries.sort_unstable();
        Self {
            vrf,
            shared_remote: Arc::from(remote_entries),
            shadowed_remote: Box::new([]),
            shadowed_remote_entry_count: 0,
            local_entries: local_entries.into_boxed_slice(),
            ifaces: ifaces.into_boxed_slice(),
            neighbors: neighbors.into_boxed_slice(),
            next_vrfs: next_vrfs.into_boxed_slice(),
            metric_tag_overflow: metric_tag_overflow.into_boxed_slice(),
        }
    }

    /// Encodes `(metric, tag)` into a `metric_slot`, inserting into `overflow` when needed.
    pub fn encode_metric_tag(
        metric: u32,
        tag: Option<u32>,
        overflow: &mut Vec<(u32, Option<u32>)>,
        overflow_map: &mut FxHashMap<(u32, Option<u32>), u16>,
    ) -> u16 {
        if tag.is_none() && metric < u32::from(OVERFLOW_FLAG) {
            u16::try_from(metric).unwrap_or_else(|_| unreachable!())
        } else {
            let idx = *overflow_map.entry((metric, tag)).or_insert_with(|| {
                let next = u16::try_from(overflow.len()).unwrap_or_else(|_| unreachable!());
                overflow.push((metric, tag));
                next
            });
            OVERFLOW_FLAG | (idx & OVERFLOW_MASK)
        }
    }

    /// Reconstructs an equivalent [`VrfRib`] using `arena`.
    #[must_use]
    pub fn to_vrf_rib(&self, arena: &RouteArena) -> VrfRib {
        let mut routes: BTreeMap<IpPrefix, Vec<RibRoute>> = BTreeMap::new();
        for entry in self.iter() {
            let Some(prefix) = arena.prefixes.get(entry.prefix) else {
                continue;
            };
            let Some(nhs) = arena.next_hop_groups.get(entry.nh_group) else {
                continue;
            };
            let (metric, tag) = self.decode_metric_tag(*entry);
            let bucket = routes.entry(prefix).or_default();
            for &nh in nhs {
                let next_hop = match nh {
                    CompactNextHop::Connected { iface } => RibNextHop::Connected {
                        interface: self
                            .ifaces
                            .get(usize::from(iface.0))
                            .cloned()
                            .unwrap_or_default(),
                    },
                    CompactNextHop::Forward { iface, neighbor } => {
                        let interface = self
                            .ifaces
                            .get(usize::from(iface.0))
                            .cloned()
                            .unwrap_or_default();
                        if neighbor.is_none() {
                            RibNextHop::Interface { interface }
                        } else if let Some(&address) = self.neighbors.get(usize::from(neighbor.0)) {
                            RibNextHop::InterfaceAndIp { interface, address }
                        } else {
                            RibNextHop::Interface { interface }
                        }
                    }
                    CompactNextHop::Ip { neighbor } => {
                        let Some(&address) = self.neighbors.get(usize::from(neighbor.0)) else {
                            continue;
                        };
                        RibNextHop::Ip { address }
                    }
                    CompactNextHop::Discard => RibNextHop::Discard,
                    CompactNextHop::NextVrf { vrf } => RibNextHop::NextVrf {
                        vrf: self
                            .next_vrfs
                            .get(usize::from(vrf.0))
                            .cloned()
                            .unwrap_or_default(),
                    },
                };
                bucket.push(RibRoute {
                    prefix,
                    protocol: entry.protocol(),
                    admin_distance: entry.admin_distance(),
                    metric,
                    next_hop,
                    tag,
                });
            }
        }
        for bucket in routes.values_mut() {
            bucket.sort();
            bucket.dedup();
        }
        VrfRib::from_routes_map(&self.vrf, routes)
    }

    /// Returns the VRF name.
    #[must_use]
    pub fn vrf(&self) -> &str {
        &self.vrf
    }

    /// Returns the device-local egress interface table indexed by [`IfaceOrdinal`].
    #[must_use]
    pub fn ifaces(&self) -> &[String] {
        &self.ifaces
    }

    /// Returns the device-local neighbor IP table indexed by [`NeighborSlot`].
    #[must_use]
    pub fn neighbors(&self) -> &[IpAddr] {
        &self.neighbors
    }

    /// Returns the device-local target VRF table indexed by [`VrfId`].
    #[must_use]
    pub fn next_vrfs(&self) -> &[String] {
        &self.next_vrfs
    }

    /// Decodes `(metric, tag)` for `entry` (inline 15-bit metric or overflow table lookup).
    #[must_use]
    pub fn decode_metric_tag(&self, entry: PackedRibEntry) -> (u32, Option<u32>) {
        if (entry.metric_slot & OVERFLOW_FLAG) != 0 {
            let idx = usize::from(entry.metric_slot & OVERFLOW_MASK);
            self.metric_tag_overflow
                .get(idx)
                .copied()
                .unwrap_or((0, None))
        } else {
            (u32::from(entry.metric_slot), None)
        }
    }

    /// Returns the shareable sorted `12 B` remote [`PackedRibEntry`] slice.
    #[must_use]
    pub const fn shared_remote(&self) -> &Arc<[PackedRibEntry]> {
        &self.shared_remote
    }

    /// Returns the sorted slice of [`PrefixId`]s masked out of `shared_remote`.
    #[must_use]
    pub fn shadowed_remote(&self) -> &[PrefixId] {
        &self.shadowed_remote
    }

    /// Returns `true` if `prefix_id` is masked out of `shared_remote`.
    #[inline]
    #[must_use]
    pub fn is_remote_shadowed(&self, prefix_id: PrefixId) -> bool {
        !self.shadowed_remote.is_empty() && self.shadowed_remote.binary_search(&prefix_id).is_ok()
    }

    /// Returns the device-local sorted `12 B` [`PackedRibEntry`] slice.
    #[must_use]
    pub fn local_entries(&self) -> &[PackedRibEntry] {
        &self.local_entries
    }

    /// Returns both `(shared_remote, local_entries)` slices without allocation.
    #[must_use]
    pub fn entries_slices(&self) -> (&[PackedRibEntry], &[PackedRibEntry]) {
        (&self.shared_remote, &self.local_entries)
    }

    /// Iterates over all active packed entries (unshadowed remote followed by local).
    pub fn iter(&self) -> impl Iterator<Item = &PackedRibEntry> {
        iter_unshadowed_with_local(
            &self.shared_remote,
            &self.shadowed_remote,
            &self.local_entries,
            |e| e.prefix,
        )
    }

    /// Returns the total number of active packed entries (unshadowed remote + local).
    #[must_use]
    pub fn len(&self) -> usize {
        self.shared_remote.len() - (self.shadowed_remote_entry_count as usize)
            + self.local_entries.len()
    }

    /// Returns `true` if empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Looks up all [`PackedRibEntry`] records matching `prefix_id` using
    /// branchless 8-ary `u32x8` SIMD search over the sorted local and remote tables.
    #[must_use]
    pub fn lookup_prefix_id(&self, prefix_id: PrefixId) -> &[PackedRibEntry] {
        lookup_prefix_id_overlay(
            &self.shared_remote,
            &self.shadowed_remote,
            &self.local_entries,
            prefix_id,
            |e| e.prefix,
        )
    }

    /// Looks up all [`PackedRibEntry`] records matching `prefix` by resolving
    /// its [`PrefixId`] in `arena` and running 8-ary SIMD search.
    #[must_use]
    pub fn lookup_prefix(&self, prefix: IpPrefix, arena: &RouteArena) -> &[PackedRibEntry] {
        let Some(prefix_id) = arena.prefixes.lookup(prefix) else {
            return &[];
        };
        self.lookup_prefix_id(prefix_id)
    }

    /// Returns the byte size of the shareable `shared_remote` entry slice.
    #[must_use]
    pub fn shared_remote_bytes(&self) -> usize {
        self.shared_remote.len() * size_of::<PackedRibEntry>()
    }

    /// Returns the byte size of device-local entries, shadow masks, and binding tables
    /// (excluding `shared_remote`).
    #[must_use]
    pub fn local_only_bytes(&self) -> usize {
        let iface_bytes: usize = self.ifaces.iter().map(String::len).sum();
        let vrf_bytes: usize = self.next_vrfs.iter().map(String::len).sum();
        self.local_entries.len() * size_of::<PackedRibEntry>()
            + self.shadowed_remote.len() * size_of::<PrefixId>()
            + self.ifaces.len() * size_of::<String>()
            + iface_bytes
            + self.neighbors.len() * size_of::<IpAddr>()
            + self.next_vrfs.len() * size_of::<String>()
            + vrf_bytes
            + self.metric_tag_overflow.len() * size_of::<(u32, Option<u32>)>()
    }

    /// Returns the byte size of the packed entry tables and device-local binding tables.
    #[must_use]
    pub fn packed_bytes(&self) -> usize {
        self.shared_remote_bytes() + self.local_only_bytes()
    }
}

/// Compact arena-backed BGP table using `12 B` [`PackedBgpEntry`] slices.
///
/// Supports exact and masked base-sharing via [`SharedRibCache::intern_bgp`]: `entries` holds
/// the shared base slice, `shadowed_entries` holds sorted [`PrefixId`]s masked out of `entries`,
/// and `local_overrides` holds per-device replacement/extra entries sorted stably by [`PrefixId`].
#[derive(Debug, Clone)]
pub struct PackedBgpTable {
    entries: Arc<[PackedBgpEntry]>,
    shadowed_entries: Box<[PrefixId]>,
    shadowed_entry_count: u32,
    local_overrides: Box<[PackedBgpEntry]>,
    peers: Box<[(IpAddr, Ipv4Addr)]>,
    next_hops: Box<[IpAddr]>,
}

impl PartialEq for PackedBgpTable {
    fn eq(&self, other: &Self) -> bool {
        if self.len() != other.len()
            || self.peers != other.peers
            || self.next_hops != other.next_hops
        {
            return false;
        }
        let both_unmasked = self.shadowed_entries.is_empty()
            && self.local_overrides.is_empty()
            && other.shadowed_entries.is_empty()
            && other.local_overrides.is_empty();
        let same_shared_overlay = Arc::ptr_eq(&self.entries, &other.entries)
            && self.shadowed_entries == other.shadowed_entries
            && self.local_overrides == other.local_overrides;
        if both_unmasked || same_shared_overlay {
            return Arc::ptr_eq(&self.entries, &other.entries) || self.entries == other.entries;
        }
        self.merged_sorted_iter().eq(other.merged_sorted_iter())
    }
}

impl Eq for PackedBgpTable {}

fn intern_u16_slot<K: Eq + Hash, V>(
    key: K,
    table: &mut Vec<V>,
    map: &mut FxHashMap<K, u16>,
    to_val: impl FnOnce(&K) -> V,
) -> u16 {
    *map.entry(key).or_insert_with_key(|k| {
        let idx = u16::try_from(table.len()).unwrap_or_else(|_| unreachable!());
        table.push(to_val(k));
        idx
    })
}

impl PackedBgpTable {
    fn merged_sorted_iter(&self) -> MergedPackedIter<'_, PackedBgpEntry> {
        MergedPackedIter {
            base: &self.entries,
            shadowed: &self.shadowed_entries,
            overrides: &self.local_overrides,
            bi: 0,
            si: 0,
            oi: 0,
            prefix_of: |e| e.prefix,
            // PrefixIds between unshadowed base and local_overrides are disjoint, so
            // ordering by prefix preserves exact per-prefix rank order.
            base_le_override: |a, b| a.prefix <= b.prefix,
        }
    }

    fn pack_bgp_routes<'a, R: 'a>(
        capacity: usize,
        stable_sort_by_prefix: bool,
        arena: &mut RouteArena,
        for_each: impl Fn(&mut dyn FnMut(IpPrefix, &'a R)),
        route_meta: impl Fn(&R) -> (bool, IpAddr, Ipv4Addr, IpAddr),
        mut intern_attr: impl FnMut(&R, &mut RouteArena) -> PathAttrId,
    ) -> Self {
        let mut peers: Vec<(IpAddr, Ipv4Addr)> = Vec::new();
        let mut peer_map: FxHashMap<(IpAddr, Ipv4Addr), u16> = FxHashMap::default();
        let mut next_hops: Vec<IpAddr> = Vec::new();
        let mut nh_map: FxHashMap<IpAddr, u16> = FxHashMap::default();
        let mut entries: Vec<PackedBgpEntry> = Vec::with_capacity(capacity);

        // Pre-intern remote peers and next-hops first so their slot ordinals are invariant
        // to where locally-originated prefixes sort in the BTreeMap.
        for_each(&mut |_, route| {
            let (locally_originated, peer_ip, origin_router_id, next_hop) = route_meta(route);
            if !locally_originated {
                intern_u16_slot(
                    (peer_ip, origin_router_id),
                    &mut peers,
                    &mut peer_map,
                    |&k| k,
                );
                intern_u16_slot(next_hop, &mut next_hops, &mut nh_map, |&k| k);
            }
        });

        for_each(&mut |prefix, route| {
            let (_, peer_ip, origin_router_id, next_hop) = route_meta(route);
            let prefix_id = arena.prefixes.intern(prefix);
            let attr_id = intern_attr(route, arena);
            let peer_slot = intern_u16_slot(
                (peer_ip, origin_router_id),
                &mut peers,
                &mut peer_map,
                |&k| k,
            );
            let nh_slot = intern_u16_slot(next_hop, &mut next_hops, &mut nh_map, |&k| k);
            entries.push(PackedBgpEntry {
                prefix: prefix_id,
                attr: attr_id,
                peer_nh: PackedBgpEntry::pack_peer_nh(peer_slot, nh_slot),
            });
        });

        if stable_sort_by_prefix {
            entries.sort_by_key(|e| e.prefix);
        } else {
            entries.sort_unstable();
        }
        Self {
            entries: Arc::from(entries),
            shadowed_entries: Box::new([]),
            shadowed_entry_count: 0,
            local_overrides: Box::new([]),
            peers: peers.into_boxed_slice(),
            next_hops: next_hops.into_boxed_slice(),
        }
    }

    /// Packs a `BTreeMap<IpPrefix, BgpRoute>` Loc-RIB into a [`PackedBgpTable`].
    pub fn from_bgp_loc_rib(routes: &BTreeMap<IpPrefix, BgpRoute>, arena: &mut RouteArena) -> Self {
        Self::pack_bgp_routes(
            routes.len(),
            false,
            arena,
            |visit| routes.iter().for_each(|(&p, r)| visit(p, r)),
            bgp_route_meta,
            |r, a| a.path_attrs.intern_from_bgp_route(r),
        )
    }

    /// Reconstructs the `BTreeMap<IpPrefix, BgpRoute>` Loc-RIB using `arena`.
    #[must_use]
    pub fn to_bgp_loc_rib(&self, arena: &RouteArena) -> BTreeMap<IpPrefix, BgpRoute> {
        self.iter()
            .filter_map(|&entry| self.unpack_entry(entry, arena))
            .collect()
    }

    /// Packs a multi-route `BTreeMap<IpPrefix, Vec<BgpRoute>>` (e.g. multipath or ranked
    /// backup BGP candidates) into a [`PackedBgpTable`], preserving exact per-prefix
    /// route rank order via a stable sort on [`PrefixId`].
    pub fn from_bgp_multi_rib(
        routes: &BTreeMap<IpPrefix, Vec<BgpRoute>>,
        arena: &mut RouteArena,
    ) -> Self {
        Self::pack_bgp_routes(
            routes.values().map(Vec::len).sum(),
            true,
            arena,
            |visit| {
                for (&p, list) in routes {
                    for r in list {
                        visit(p, r);
                    }
                }
            },
            bgp_route_meta,
            |r, a| a.path_attrs.intern_from_bgp_route(r),
        )
    }

    /// Packs a convergence-internal `BTreeMap<IpPrefix, ConvBgpRoute>` Loc-RIB directly into a
    /// [`PackedBgpTable`] without intermediate [`BgpRoute`] allocations.
    pub fn from_conv_bgp_loc_rib(
        routes: &BTreeMap<IpPrefix, ConvBgpRoute>,
        arena: &mut RouteArena,
    ) -> Self {
        let mut attr_memo: FxHashMap<ConvAttrCacheKey, PathAttrId> = FxHashMap::default();
        Self::pack_bgp_routes(
            routes.len(),
            false,
            arena,
            |visit| routes.iter().for_each(|(&p, r)| visit(p, r)),
            conv_bgp_route_meta,
            |r, a| intern_conv_route_attr(r, a, &mut attr_memo),
        )
    }

    /// Packs a convergence-internal multi-route `BTreeMap<IpPrefix, Vec<ConvBgpRoute>>` directly
    /// into a [`PackedBgpTable`], preserving exact per-prefix route rank order via a stable sort
    /// on [`PrefixId`].
    pub fn from_conv_bgp_multi_rib(
        routes: &BTreeMap<IpPrefix, Vec<ConvBgpRoute>>,
        arena: &mut RouteArena,
    ) -> Self {
        let mut attr_memo: FxHashMap<ConvAttrCacheKey, PathAttrId> = FxHashMap::default();
        Self::pack_bgp_routes(
            routes.values().map(Vec::len).sum(),
            true,
            arena,
            |visit| {
                for (&p, list) in routes {
                    for r in list {
                        visit(p, r);
                    }
                }
            },
            conv_bgp_route_meta,
            |r, a| intern_conv_route_attr(r, a, &mut attr_memo),
        )
    }

    /// Reconstructs a `BTreeMap<IpPrefix, Vec<BgpRoute>>` using `arena`, preserving the
    /// exact per-prefix route order stored in this table.
    #[must_use]
    pub fn to_bgp_multi_rib(&self, arena: &RouteArena) -> BTreeMap<IpPrefix, Vec<BgpRoute>> {
        let mut out: BTreeMap<IpPrefix, Vec<BgpRoute>> = BTreeMap::new();
        for entry in self.iter() {
            if let Some((prefix, route)) = self.unpack_entry(*entry, arena) {
                out.entry(prefix).or_default().push(route);
            }
        }
        out
    }

    /// Reconstructs a `BTreeMap<IpPrefix, Vec<BgpRoute>>` by combining `self` (the best-path
    /// Loc-RIB) with a sparse `overrides` [`PackedBgpTable`] containing only prefixes with
    /// multiple ranked routes.
    #[must_use]
    pub fn to_bgp_multi_rib_with_overrides(
        &self,
        overrides: &Self,
        arena: &RouteArena,
    ) -> BTreeMap<IpPrefix, Vec<BgpRoute>> {
        let mut out: BTreeMap<IpPrefix, Vec<BgpRoute>> = BTreeMap::new();
        for &entry in self.iter() {
            let ov_slice = overrides.lookup_prefix_id(entry.prefix);
            if ov_slice.is_empty() {
                if let Some((prefix, route)) = self.unpack_entry(entry, arena) {
                    out.insert(prefix, vec![route]);
                }
            } else if let Some(prefix) = arena.prefixes.get(entry.prefix) {
                let mut routes = Vec::with_capacity(ov_slice.len());
                for &ov_entry in ov_slice {
                    if let Some((_, route)) = overrides.unpack_entry(ov_entry, arena) {
                        routes.push(route);
                    }
                }
                if !routes.is_empty() {
                    out.insert(prefix, routes);
                }
            }
        }
        out
    }

    /// Resolves the `(peer_ip, origin_router_id)` pair for `entry`.
    #[must_use]
    pub fn peer_for(&self, entry: PackedBgpEntry) -> Option<(IpAddr, Ipv4Addr)> {
        self.peers.get(usize::from(entry.peer_slot())).copied()
    }

    /// Resolves the BGP next-hop IP for `entry`.
    #[must_use]
    pub fn next_hop_for(&self, entry: PackedBgpEntry) -> Option<IpAddr> {
        self.next_hops.get(usize::from(entry.nh_slot())).copied()
    }

    /// Unpacks a single [`PackedBgpEntry`] into `(IpPrefix, BgpRoute)`.
    #[must_use]
    pub fn unpack_entry(
        &self,
        entry: PackedBgpEntry,
        arena: &RouteArena,
    ) -> Option<(IpPrefix, BgpRoute)> {
        let prefix = arena.prefixes.get(entry.prefix)?;
        let attrs = arena.path_attrs.get(entry.attr)?;
        let &(peer_ip, origin_router_id) = self.peers.get(usize::from(entry.peer_slot()))?;
        let &next_hop = self.next_hops.get(usize::from(entry.nh_slot()))?;
        Some((
            prefix,
            BgpRoute {
                prefix,
                next_hop,
                is_ebgp: attrs.is_ebgp,
                weight: attrs.weight,
                local_preference: attrs.local_pref,
                as_path: attrs.as_path.to_vec(),
                confed_as_path: attrs.confed_as_path.to_vec(),
                origin: attrs.origin,
                med: attrs.med,
                communities: arena.path_attrs.reconstruct_communities(attrs),
                tag: attrs.tag,
                origin_router_id,
                peer_ip,
                locally_originated: attrs.locally_originated,
                aggregator: attrs.aggregator,
                color: attrs.color,
                color2: attrs.color2,
            },
        ))
    }

    /// Returns the shared base `12 B` [`PackedBgpEntry`] slice.
    #[must_use]
    pub const fn entries(&self) -> &Arc<[PackedBgpEntry]> {
        &self.entries
    }

    /// Returns the sorted slice of [`PrefixId`]s masked out of `entries`.
    #[must_use]
    pub fn shadowed_entries(&self) -> &[PrefixId] {
        &self.shadowed_entries
    }

    /// Returns `true` if `prefix_id` is masked out of `entries`.
    #[inline]
    #[must_use]
    pub fn is_entry_shadowed(&self, prefix_id: PrefixId) -> bool {
        !self.shadowed_entries.is_empty() && self.shadowed_entries.binary_search(&prefix_id).is_ok()
    }

    /// Returns the device-local override/extra [`PackedBgpEntry`] slice.
    #[must_use]
    pub fn local_overrides(&self) -> &[PackedBgpEntry] {
        &self.local_overrides
    }

    /// Iterates over all active packed BGP entries (unshadowed base followed by local overrides).
    pub fn iter(&self) -> impl Iterator<Item = &PackedBgpEntry> {
        iter_unshadowed_with_local(
            &self.entries,
            &self.shadowed_entries,
            &self.local_overrides,
            |e| e.prefix,
        )
    }

    /// Returns the device-local BGP next-hop IP table indexed by `entry.nh_slot()`.
    #[must_use]
    pub fn next_hops(&self) -> &[IpAddr] {
        &self.next_hops
    }

    /// Returns the number of active packed BGP routes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len() - (self.shadowed_entry_count as usize) + self.local_overrides.len()
    }

    /// Returns `true` if empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Looks up all [`PackedBgpEntry`] records matching `prefix_id` using
    /// branchless 8-ary `u32x8` SIMD search over the local override and base entry tables.
    #[must_use]
    pub fn lookup_prefix_id(&self, prefix_id: PrefixId) -> &[PackedBgpEntry] {
        lookup_prefix_id_overlay(
            &self.entries,
            &self.shadowed_entries,
            &self.local_overrides,
            prefix_id,
            |e| e.prefix,
        )
    }

    /// Looks up all [`PackedBgpEntry`] records matching `prefix` by resolving
    /// its [`PrefixId`] in `arena` and running 8-ary SIMD search.
    #[must_use]
    pub fn lookup_prefix(&self, prefix: IpPrefix, arena: &RouteArena) -> &[PackedBgpEntry] {
        let Some(prefix_id) = arena.prefixes.lookup(prefix) else {
            return &[];
        };
        self.lookup_prefix_id(prefix_id)
    }

    /// Returns the byte size of the shareable base `entries` slice.
    #[must_use]
    pub fn shared_entries_bytes(&self) -> usize {
        self.entries.len() * size_of::<PackedBgpEntry>()
    }

    /// Returns the byte size of device-local overrides, shadow masks, and peer/next-hop tables
    /// (excluding the shared `entries` slice).
    #[must_use]
    pub fn local_only_bytes(&self) -> usize {
        self.local_overrides.len() * size_of::<PackedBgpEntry>()
            + self.shadowed_entries.len() * size_of::<PrefixId>()
            + self.peers.len() * size_of::<(IpAddr, Ipv4Addr)>()
            + self.next_hops.len() * size_of::<IpAddr>()
    }

    /// Returns the byte footprint of the packed BGP entries and local tables.
    #[must_use]
    pub fn packed_bytes(&self) -> usize {
        self.shared_entries_bytes() + self.local_only_bytes()
    }
}

const fn bgp_route_meta(r: &BgpRoute) -> (bool, IpAddr, Ipv4Addr, IpAddr) {
    (
        r.locally_originated,
        r.peer_ip,
        r.origin_router_id,
        r.next_hop,
    )
}

const fn conv_bgp_route_meta(r: &ConvBgpRoute) -> (bool, IpAddr, Ipv4Addr, IpAddr) {
    (
        r.locally_originated,
        r.peer_ip,
        r.origin_router_id,
        r.next_hop,
    )
}

type ConvAttrCacheKey = (u32, u32, u32, BgpOrigin, bool, bool, Option<u32>, usize);

fn intern_conv_route_attr(
    route: &ConvBgpRoute,
    arena: &mut RouteArena,
    attr_memo: &mut FxHashMap<ConvAttrCacheKey, PathAttrId>,
) -> PathAttrId {
    let key = (
        route.weight,
        route.local_preference,
        route.med,
        route.origin,
        route.is_ebgp,
        route.locally_originated,
        route.tag,
        route.attrs.ptr_addr(),
    );
    *attr_memo
        .entry(key)
        .or_insert_with(|| arena.path_attrs.intern_from_conv_bgp_route(route))
}

#[cfg(test)]
mod tests {
    use super::*;
    use hier_config_ir::{DEFAULT_VRF, Ipv4Prefix};

    fn v4(a: u8, b: u8, c: u8, d: u8, len: u8) -> IpPrefix {
        IpPrefix::V4(Ipv4Prefix::new(Ipv4Addr::new(a, b, c, d), len).expect("valid v4 prefix"))
    }

    fn insert_rib(
        routes: &mut BTreeMap<IpPrefix, Vec<RibRoute>>,
        prefix: IpPrefix,
        protocol: RouteProtocol,
        ad: u8,
        metric: u32,
        next_hop: RibNextHop,
        tag: Option<u32>,
    ) {
        routes.insert(
            prefix,
            vec![RibRoute {
                prefix,
                protocol,
                admin_distance: ad,
                metric,
                next_hop,
                tag,
            }],
        );
    }

    fn add_conn(routes: &mut BTreeMap<IpPrefix, Vec<RibRoute>>, prefix: IpPrefix, iface: &str) {
        insert_rib(
            routes,
            prefix,
            RouteProtocol::Connected,
            0,
            0,
            RibNextHop::Connected {
                interface: iface.to_string(),
            },
            None,
        );
    }

    fn add_ospf(
        routes: &mut BTreeMap<IpPrefix, Vec<RibRoute>>,
        prefix: IpPrefix,
        metric: u32,
        spine_ip: Ipv4Addr,
    ) {
        insert_rib(
            routes,
            prefix,
            RouteProtocol::Ospf,
            110,
            metric,
            eth1_nh(spine_ip),
            None,
        );
    }

    fn add_discard(routes: &mut BTreeMap<IpPrefix, Vec<RibRoute>>, prefix: IpPrefix) {
        insert_rib(
            routes,
            prefix,
            RouteProtocol::Static,
            1,
            0,
            RibNextHop::Discard,
            None,
        );
    }

    fn eth1_nh(spine_ip: Ipv4Addr) -> RibNextHop {
        RibNextHop::InterfaceAndIp {
            interface: "Ethernet1".to_string(),
            address: IpAddr::V4(spine_ip),
        }
    }

    fn make_bgp(
        prefix: IpPrefix,
        nh: IpAddr,
        as_path: &[u32],
        comms: &[&str],
        origin_router_id: Ipv4Addr,
        locally_originated: bool,
    ) -> BgpRoute {
        BgpRoute {
            prefix,
            next_hop: nh,
            is_ebgp: !locally_originated,
            weight: if locally_originated { 32768 } else { 0 },
            local_preference: 100,
            as_path: as_path.to_vec(),
            confed_as_path: Vec::new(),
            origin: BgpOrigin::Igp,
            med: 0,
            communities: comms.iter().map(|&s| s.to_string()).collect(),
            tag: None,
            origin_router_id,
            peer_ip: nh,
            locally_originated,
            aggregator: None,
            color: None,
            color2: None,
        }
    }

    fn build_symmetric_leaf_rib(
        local_lan: IpPrefix,
        loopback: IpPrefix,
        uplink_subnet: IpPrefix,
        spine_ip: Ipv4Addr,
        extra_remote: Option<IpPrefix>,
    ) -> VrfRib {
        let mut routes = BTreeMap::new();
        for (pfx, iface) in [
            (local_lan, "Ethernet2"),
            (loopback, "Loopback0"),
            (uplink_subnet, "Ethernet1"),
        ] {
            add_conn(&mut routes, pfx, iface);
        }
        for i in 0u8..16 {
            add_ospf(
                &mut routes,
                v4(10, 10, i, 0, 24),
                u32::from(i) * 10 + 20,
                spine_ip,
            );
        }
        insert_rib(
            &mut routes,
            v4(172, 16, 0, 0, 16),
            RouteProtocol::Ebgp,
            20,
            50_000,
            eth1_nh(spine_ip),
            Some(42),
        );
        add_discard(&mut routes, v4(192, 0, 2, 0, 24));
        if let Some(pfx) = extra_remote {
            add_ospf(&mut routes, pfx, 30, spine_ip);
        }
        VrfRib::from_routes_map(DEFAULT_VRF, routes)
    }

    #[test]
    #[allow(clippy::cognitive_complexity)]
    fn shared_rib_cache_shares_remote_entries_across_symmetric_routers() {
        // leaf-1 has a local connected prefix that sorts BEFORE remote 10.10.0.0/24,
        // while leaf-2 has one that sorts AFTER; remote ordinals must still match.
        let rib1 = build_symmetric_leaf_rib(
            v4(10, 0, 0, 0, 30),
            v4(192, 0, 2, 1, 32),
            v4(198, 51, 100, 0, 30),
            Ipv4Addr::new(198, 51, 100, 1),
            None,
        );
        let rib2 = build_symmetric_leaf_rib(
            v4(10, 250, 0, 0, 30),
            v4(192, 0, 2, 2, 32),
            v4(198, 51, 100, 4, 30),
            Ipv4Addr::new(198, 51, 100, 5),
            None,
        );
        let rib3 = build_symmetric_leaf_rib(
            v4(10, 251, 0, 0, 30),
            v4(192, 0, 2, 3, 32),
            v4(198, 51, 100, 8, 30),
            Ipv4Addr::new(198, 51, 100, 9),
            Some(v4(203, 0, 113, 0, 24)),
        );

        let mut arena = RouteArena::new();
        let mut packed1 = PackedVrfRib::from_vrf_rib(&rib1, &mut arena);
        let mut packed2 = PackedVrfRib::from_vrf_rib(&rib2, &mut arena);
        let mut packed3 = PackedVrfRib::from_vrf_rib(&rib3, &mut arena);

        let mut cache = SharedRibCache::new();
        cache.intern_rib(&mut packed1);
        cache.intern_rib(&mut packed2);

        assert!(
            Arc::ptr_eq(packed1.shared_remote(), packed2.shared_remote()),
            "symmetric leaves must share the exact same Arc<[PackedRibEntry]> for remote routes"
        );
        assert_eq!(cache.unique_rib_count(), 1);
        assert_eq!(packed1.local_entries().len(), 4);
        assert_eq!(packed2.local_entries().len(), 4);
        assert_ne!(packed1.local_entries(), packed2.local_entries());
        assert_eq!(packed1.len(), 21);
        assert_eq!(packed1.iter().count(), packed1.len());

        // Exact lossless round-trip with each leaf's concrete spine IP and local routes.
        assert_eq!(packed1.to_vrf_rib(&arena), rib1);
        assert_eq!(packed2.to_vrf_rib(&arena), rib2);

        // Read-only binding getters and metric/tag decoder match per-device concrete state.
        assert_eq!(
            packed1.ifaces().first().map(String::as_str),
            Some("Ethernet1")
        );
        assert_eq!(
            packed1.neighbors(),
            &[IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))]
        );
        assert_eq!(
            packed2.neighbors(),
            &[IpAddr::V4(Ipv4Addr::new(198, 51, 100, 5))]
        );
        assert_eq!(packed1.next_vrfs().len(), 0);
        let tagged_hit = packed1.lookup_prefix(v4(172, 16, 0, 0, 16), &arena);
        assert_eq!(tagged_hit.len(), 1);
        assert_eq!(packed1.decode_metric_tag(tagged_hit[0]), (50_000, Some(42)));

        // Lookup works for both local connected prefixes and shared remote prefixes.
        assert_eq!(packed1.lookup_prefix(v4(10, 0, 0, 0, 30), &arena).len(), 1);
        assert_eq!(packed1.lookup_prefix(v4(10, 10, 5, 0, 24), &arena).len(), 1);
        assert_eq!(
            packed1.lookup_prefix(v4(10, 250, 0, 0, 30), &arena).len(),
            0
        );
        assert_eq!(
            packed2.lookup_prefix(v4(10, 250, 0, 0, 30), &arena).len(),
            1
        );
        assert_eq!(packed2.lookup_prefix(v4(10, 10, 5, 0, 24), &arena).len(), 1);

        // Divergent remote routes do not share the Arc.
        cache.intern_rib(&mut packed3);
        assert!(!Arc::ptr_eq(
            packed1.shared_remote(),
            packed3.shared_remote()
        ));
        assert_eq!(cache.unique_rib_count(), 2);
        assert_eq!(packed3.to_vrf_rib(&arena), rib3);
    }

    #[test]
    fn shared_rib_cache_shares_identical_bgp_tables() {
        let comms = ["65000:100", "no-export"];
        let mk_loc = |peer_octet, rid_octet| -> BTreeMap<IpPrefix, BgpRoute> {
            (0u8..8)
                .map(|i| {
                    let pfx = v4(10, 20, i, 0, 24);
                    let mut r = make_bgp(
                        pfx,
                        IpAddr::V4(Ipv4Addr::new(198, 51, 100, peer_octet)),
                        &[65001, 65002],
                        &comms,
                        Ipv4Addr::new(192, 0, 2, rid_octet),
                        false,
                    );
                    r.med = 10;
                    (pfx, r)
                })
                .collect()
        };
        let loc1 = mk_loc(1, 10);
        let loc2 = mk_loc(5, 20);
        let mut loc3 = loc1.clone();
        let extra = v4(203, 0, 113, 0, 24);
        let mut extra_r = make_bgp(
            extra,
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
            &[65001],
            &[],
            Ipv4Addr::new(192, 0, 2, 10),
            false,
        );
        extra_r.local_preference = 150;
        loc3.insert(extra, extra_r);

        let mut arena = RouteArena::new();
        let mut bgp1 = PackedBgpTable::from_bgp_loc_rib(&loc1, &mut arena);
        let mut bgp2 = PackedBgpTable::from_bgp_loc_rib(&loc2, &mut arena);
        let mut bgp3 = PackedBgpTable::from_bgp_loc_rib(&loc3, &mut arena);

        let mut cache = SharedRibCache::new();
        cache.intern_bgp(&mut bgp1);
        cache.intern_bgp(&mut bgp2);
        assert!(
            Arc::ptr_eq(bgp1.entries(), bgp2.entries()),
            "symmetric BGP tables must share the exact same Arc<[PackedBgpEntry]>"
        );
        assert_eq!(cache.unique_bgp_count(), 1);
        assert_eq!(bgp1.to_bgp_loc_rib(&arena), loc1);
        assert_eq!(bgp2.to_bgp_loc_rib(&arena), loc2);

        cache.intern_bgp(&mut bgp3);
        assert!(!Arc::ptr_eq(bgp1.entries(), bgp3.entries()));
        assert_eq!(cache.unique_bgp_count(), 2);
        assert_eq!(bgp3.to_bgp_loc_rib(&arena), loc3);
    }

    fn build_test_bgp_loc_rib(peer_octet: u8, router_id_octet: u8) -> BTreeMap<IpPrefix, BgpRoute> {
        (0u8..4)
            .map(|i| {
                let pfx = v4(10, 30, i, 0, 24);
                (
                    pfx,
                    make_bgp(
                        pfx,
                        IpAddr::V4(Ipv4Addr::new(198, 51, 100, peer_octet)),
                        &[65001],
                        &["65000:200"],
                        Ipv4Addr::new(192, 0, 2, router_id_octet),
                        false,
                    ),
                )
            })
            .collect()
    }

    fn assert_weak_cache_lifecycle<T, E>(
        cache: &mut SharedRibCache,
        mut make_pair: impl FnMut() -> (T, T, T),
        mut intern: impl FnMut(&mut SharedRibCache, &mut T),
        shared_arc: impl Fn(&T) -> &Arc<[E]>,
        unique_count: impl Fn(&SharedRibCache) -> usize,
    ) {
        let (mut a, mut b, mut c) = make_pair();
        intern(cache, &mut a);
        intern(cache, &mut b);
        assert!(Arc::ptr_eq(shared_arc(&a), shared_arc(&b)));
        assert_eq!(unique_count(cache), 1);

        drop(a);
        assert_eq!(unique_count(cache), 1);
        drop(b);
        assert_eq!(unique_count(cache), 0);

        intern(cache, &mut c);
        assert_eq!(unique_count(cache), 1);
        drop(c);
        assert_eq!(unique_count(cache), 0);
        cache.prune_dead();
    }

    #[test]
    fn shared_rib_cache_weak_releases_superseded_slices() {
        let rib1 = build_symmetric_leaf_rib(
            v4(10, 0, 0, 0, 30),
            v4(192, 0, 2, 1, 32),
            v4(198, 51, 100, 0, 30),
            Ipv4Addr::new(198, 51, 100, 1),
            None,
        );
        let rib2 = build_symmetric_leaf_rib(
            v4(10, 250, 0, 0, 30),
            v4(192, 0, 2, 2, 32),
            v4(198, 51, 100, 4, 30),
            Ipv4Addr::new(198, 51, 100, 5),
            None,
        );

        let mut arena = RouteArena::new();
        let mut cache = SharedRibCache::new();

        // PackedVrfRib deduplication and release on drop.
        assert_weak_cache_lifecycle(
            &mut cache,
            || {
                (
                    PackedVrfRib::from_vrf_rib(&rib1, &mut arena),
                    PackedVrfRib::from_vrf_rib(&rib2, &mut arena),
                    PackedVrfRib::from_vrf_rib(&rib1, &mut arena),
                )
            },
            SharedRibCache::intern_rib,
            PackedVrfRib::shared_remote,
            SharedRibCache::unique_rib_count,
        );
        assert!(cache.rib_buckets.is_empty());

        // PackedBgpTable deduplication and release on drop.
        let loc1 = build_test_bgp_loc_rib(1, 10);
        let loc2 = build_test_bgp_loc_rib(5, 20);
        assert_weak_cache_lifecycle(
            &mut cache,
            || {
                (
                    PackedBgpTable::from_bgp_loc_rib(&loc1, &mut arena),
                    PackedBgpTable::from_bgp_loc_rib(&loc2, &mut arena),
                    PackedBgpTable::from_bgp_loc_rib(&loc1, &mut arena),
                )
            },
            SharedRibCache::intern_bgp,
            PackedBgpTable::entries,
            SharedRibCache::unique_bgp_count,
        );
        assert!(cache.bgp_buckets.is_empty());
        assert!(cache.rib_sample_index.is_empty());
        assert!(cache.bgp_sample_index.is_empty());
    }

    fn build_sibling_leaf_rib(leaf: u8, leaf_count: u8, extra_remote: Option<IpPrefix>) -> VrfRib {
        let spine_ip = Ipv4Addr::new(198, 51, 100, leaf.wrapping_mul(2).wrapping_add(1));
        let mut routes = BTreeMap::new();
        for (pfx, iface) in [
            (v4(10, 1, leaf, 0, 24), "Ethernet2"),
            (v4(192, 0, 2, leaf, 32), "Loopback0"),
            (v4(198, 51, 100, leaf.wrapping_mul(2), 31), "Ethernet1"),
        ] {
            add_conn(&mut routes, pfx, iface);
        }
        for s in 0u8..10 {
            add_discard(&mut routes, v4(10, 2, leaf, s * 16, 28));
        }
        for peer in (0..leaf_count).filter(|&p| p != leaf) {
            insert_rib(
                &mut routes,
                v4(10, 1, peer, 0, 24),
                RouteProtocol::Ebgp,
                20,
                0,
                eth1_nh(spine_ip),
                None,
            );
        }
        for r in 0u8..80 {
            add_ospf(
                &mut routes,
                v4(172, 16, r, 0, 24),
                20 + u32::from(r),
                spine_ip,
            );
        }
        if let Some(pfx) = extra_remote {
            add_ospf(&mut routes, pfx, 50, spine_ip);
        }
        VrfRib::from_routes_map(DEFAULT_VRF, routes)
    }

    #[test]
    #[allow(clippy::cognitive_complexity)]
    fn masked_rib_base_sharing_collapses_100_sibling_leaves_to_one_arc() {
        const LEAF_COUNT: u8 = 100;
        let mut arena = RouteArena::new();
        let mut cache = SharedRibCache::new();
        let extra_only_on_leaf0 = v4(198, 18, 255, 0, 24);
        let mut orig_ribs = Vec::with_capacity(usize::from(LEAF_COUNT));
        let mut unshared_packed = Vec::with_capacity(usize::from(LEAF_COUNT));
        let mut packed_ribs = Vec::with_capacity(usize::from(LEAF_COUNT));

        for leaf in 0..LEAF_COUNT {
            let extra = (leaf == 0).then_some(extra_only_on_leaf0);
            let rib = build_sibling_leaf_rib(leaf, LEAF_COUNT, extra);
            let mut packed = PackedVrfRib::from_vrf_rib(&rib, &mut arena);
            let unshared = packed.clone();
            cache.intern_rib(&mut packed);
            orig_ribs.push(rib);
            unshared_packed.push(unshared);
            packed_ribs.push(packed);
        }

        assert_eq!(cache.unique_rib_count(), 1);
        for leaf in 0..usize::from(LEAF_COUNT) {
            assert!(Arc::ptr_eq(
                packed_ribs[0].shared_remote(),
                packed_ribs[leaf].shared_remote()
            ));
            assert_eq!(packed_ribs[leaf].to_vrf_rib(&arena), orig_ribs[leaf]);
            assert_eq!(packed_ribs[leaf].iter().count(), packed_ribs[leaf].len());
            assert_eq!(packed_ribs[leaf], unshared_packed[leaf]);

            let leaf_u8 = u8::try_from(leaf).expect("leaf fits in u8");
            let own_hits = packed_ribs[leaf].lookup_prefix(v4(10, 1, leaf_u8, 0, 24), &arena);
            assert_eq!(own_hits.len(), 1);
            assert_eq!(own_hits[0].protocol(), RouteProtocol::Connected);

            let peer_lan = v4(10, 1, (leaf_u8 + 1) % LEAF_COUNT, 0, 24);
            let peer_hits = packed_ribs[leaf].lookup_prefix(peer_lan, &arena);
            assert_eq!(peer_hits.len(), 1);
            assert_eq!(peer_hits[0].protocol(), RouteProtocol::Ebgp);

            let extra_hits = packed_ribs[leaf].lookup_prefix(extra_only_on_leaf0, &arena);
            assert_eq!(extra_hits.len(), usize::from(leaf == 0));
        }

        drop(packed_ribs);
        drop(unshared_packed);
        cache.prune_dead();
        assert_eq!(cache.unique_rib_count(), 0);
        assert!(cache.rib_buckets.is_empty());
        assert!(cache.rib_sample_index.is_empty());
    }

    fn build_sibling_leaf_bgp_loc(
        leaf: u8,
        leaf_count: u8,
        extra_remote: Option<IpPrefix>,
    ) -> BTreeMap<IpPrefix, BgpRoute> {
        let spine_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, leaf + 1));
        let router_id = Ipv4Addr::new(192, 0, 2, leaf + 1);
        let mut loc: BTreeMap<IpPrefix, BgpRoute> = (0..leaf_count)
            .map(|peer| {
                let pfx = v4(10, 20, peer, 0, 24);
                let is_self = peer == leaf;
                let nh = if is_self {
                    IpAddr::V4(Ipv4Addr::UNSPECIFIED)
                } else {
                    spine_ip
                };
                let as_path: &[u32] = if is_self { &[] } else { &[65000, 65100] };
                (
                    pfx,
                    make_bgp(pfx, nh, as_path, &["65000:100"], router_id, is_self),
                )
            })
            .collect();
        if let Some(pfx) = extra_remote {
            let mut r = make_bgp(pfx, spine_ip, &[65000], &[], router_id, false);
            r.med = 5;
            loc.insert(pfx, r);
        }
        loc
    }

    #[test]
    #[allow(clippy::cognitive_complexity)]
    fn masked_bgp_base_sharing_collapses_100_sibling_leaves_to_one_arc() {
        const LEAF_COUNT: u8 = 100;
        let mut arena = RouteArena::new();
        let mut cache = SharedRibCache::new();
        let extra_only_on_leaf0 = v4(198, 18, 254, 0, 24);

        let mut orig_locs = Vec::with_capacity(usize::from(LEAF_COUNT));
        let mut unshared_tables = Vec::with_capacity(usize::from(LEAF_COUNT));
        let mut packed_tables = Vec::with_capacity(usize::from(LEAF_COUNT));

        for leaf in 0..LEAF_COUNT {
            let extra = (leaf == 0).then_some(extra_only_on_leaf0);
            let loc = build_sibling_leaf_bgp_loc(leaf, LEAF_COUNT, extra);
            let mut packed = PackedBgpTable::from_bgp_loc_rib(&loc, &mut arena);
            let unshared = packed.clone();
            cache.intern_bgp(&mut packed);
            orig_locs.push(loc);
            unshared_tables.push(unshared);
            packed_tables.push(packed);
        }

        assert_eq!(cache.unique_bgp_count(), 1);
        for leaf in 0..usize::from(LEAF_COUNT) {
            assert!(Arc::ptr_eq(
                packed_tables[0].entries(),
                packed_tables[leaf].entries()
            ));
            assert_eq!(packed_tables[leaf].to_bgp_loc_rib(&arena), orig_locs[leaf]);
            assert_eq!(
                packed_tables[leaf].iter().count(),
                packed_tables[leaf].len()
            );
            assert_eq!(packed_tables[leaf], unshared_tables[leaf]);

            let expected_multi: BTreeMap<IpPrefix, Vec<BgpRoute>> = orig_locs[leaf]
                .iter()
                .map(|(&p, r)| (p, vec![r.clone()]))
                .collect();
            assert_eq!(packed_tables[leaf].to_bgp_multi_rib(&arena), expected_multi);

            let leaf_u8 = u8::try_from(leaf).expect("leaf fits in u8");
            let own_hits = packed_tables[leaf].lookup_prefix(v4(10, 20, leaf_u8, 0, 24), &arena);
            assert_eq!(own_hits.len(), 1);
            assert!(
                arena
                    .path_attrs
                    .get(own_hits[0].attr)
                    .expect("valid attr")
                    .locally_originated
            );

            let peer_pfx = v4(10, 20, (leaf_u8 + 1) % LEAF_COUNT, 0, 24);
            let peer_hits = packed_tables[leaf].lookup_prefix(peer_pfx, &arena);
            assert_eq!(peer_hits.len(), 1);
            assert!(
                !arena
                    .path_attrs
                    .get(peer_hits[0].attr)
                    .expect("valid attr")
                    .locally_originated
            );

            let extra_hits = packed_tables[leaf].lookup_prefix(extra_only_on_leaf0, &arena);
            assert_eq!(extra_hits.len(), usize::from(leaf == 0));
        }

        drop(packed_tables);
        drop(unshared_tables);
        cache.prune_dead();
        assert_eq!(cache.unique_bgp_count(), 0);
        assert!(cache.bgp_buckets.is_empty());
        assert!(cache.bgp_sample_index.is_empty());
    }

    fn make_test_path_attrs(med: u32, as_path: &[u32]) -> BgpPathAttrs {
        BgpPathAttrs {
            weight: 0,
            local_pref: 100,
            med,
            origin: BgpOrigin::Igp,
            is_ebgp: true,
            locally_originated: false,
            tag: None,
            as_path: as_path.into(),
            confed_as_path: Box::new([]),
            communities: Box::new([]),
            ext_communities: Box::new([]),
            aggregator: None,
            color: None,
            color2: None,
        }
    }

    #[test]
    fn swiss_index_handles_heavy_collisions_and_resizes() {
        // Deliberately hash every entry to the exact same u64 to exercise full-group
        // overflow, multi-step quadratic probing, and SIMD-assisted rehash.
        let mut idx = SwissIndex::default();
        let mut values: Vec<u32> = Vec::new();
        let colliding_hash = 0xDEAD_BEEF_CAFE_BABEu64;

        for i in 0u32..200 {
            assert_eq!(
                idx.find(colliding_hash, |slot| values[slot as usize] == i),
                None
            );
            let local_slot = u32::try_from(values.len()).expect("fits u32");
            values.push(i);
            idx.ensure_capacity_for_insert(values.len(), |_| colliding_hash);
            idx.insert(colliding_hash, local_slot);
            assert_eq!(
                idx.find(colliding_hash, |slot| values[slot as usize] == i),
                Some(local_slot)
            );
        }

        for (expected_slot, &val) in values.iter().enumerate() {
            assert_eq!(
                idx.find(colliding_hash, |slot| values[slot as usize] == val),
                Some(u32::try_from(expected_slot).expect("fits u32"))
            );
        }
        assert_eq!(
            idx.find(colliding_hash, |slot| values[slot as usize] == 999_999),
            None
        );
    }

    #[test]
    fn layered_arena_swisstable_resize_and_lookup_parity() {
        let mut arena = RouteArena::new();

        // Insert 1,024 distinct IPv4 prefixes across multiple SwissTable resizes.
        let mut expected_prefixes = Vec::with_capacity(1024);
        for i in 0u16..1024 {
            let pfx = v4(10, (i >> 8) as u8, (i & 0xFF) as u8, 0, 24);
            let id = arena.prefixes.intern(pfx);
            assert_eq!(id, PrefixId(u32::from(i)));
            expected_prefixes.push((pfx, id));
        }
        for &(pfx, id) in &expected_prefixes {
            assert_eq!(arena.prefixes.lookup(pfx), Some(id));
            assert_eq!(arena.prefixes.get(id), Some(pfx));
            assert_eq!(arena.prefixes.intern(pfx), id);
            if let IpPrefix::V4(ipv4) = pfx {
                assert_eq!(
                    arena
                        .prefixes
                        .lookup_v4_bits(ipv4.addr().to_bits(), ipv4.prefix_len()),
                    Some(id)
                );
            }
        }
        assert_eq!(arena.prefixes.len(), 1024);
    }

    #[test]
    fn layered_arena_swisstable_single_copy_bytes_and_nh_groups() {
        let mut arena = RouteArena::new();

        // Insert 300 distinct BgpPathAttrs and verify SwissTable single-copy memory savings:
        // entries are NOT duplicated in the hash index (index uses ~5 B/slot, not size_of::<BgpPathAttrs>()).
        for i in 0u32..300 {
            let attrs = make_test_path_attrs(i, &[65000 + i]);
            let id = arena.path_attrs.intern(attrs.clone());
            assert_eq!(id, PathAttrId(i));
            assert_eq!(arena.path_attrs.lookup(&attrs), Some(id));
            assert_eq!(arena.path_attrs.get(id), Some(&attrs));
        }
        assert_eq!(arena.path_attrs.len(), 300);
        let duplicate_fxhashmap_lower_bound =
            arena.path_attrs.inner.entries.capacity() * size_of::<BgpPathAttrs>() * 2;
        assert!(
            arena.path_attrs.approx_bytes() < duplicate_fxhashmap_lower_bound,
            "SwissTable index must not duplicate BgpPathAttrs entries"
        );

        // Insert 300 distinct NextHopGroups and verify lookup/get parity.
        for i in 0u16..300 {
            let nh = vec![CompactNextHop::Forward {
                iface: IfaceOrdinal(i),
                neighbor: NeighborSlot(i),
            }];
            let id = arena.next_hop_groups.intern(nh.clone());
            assert_eq!(id, NextHopGroupId(u32::from(i)));
            assert_eq!(arena.next_hop_groups.lookup(&nh), Some(id));
            assert_eq!(arena.next_hop_groups.get(id), Some(nh.as_slice()));
        }
        assert_eq!(arena.next_hop_groups.len(), 300);
    }

    #[test]
    #[allow(clippy::cognitive_complexity)]
    fn prefix_arena_chained_forks_are_o1_and_preserve_id_stability() {
        let mut root = RouteArena::new();
        let mut history: Vec<(
            IpPrefix,
            PrefixId,
            BgpPathAttrs,
            PathAttrId,
            Vec<CompactNextHop>,
            NextHopGroupId,
        )> = Vec::new();

        // Seed root with initial entries.
        for i in 0u8..8 {
            let pfx = v4(10, 0, i, 0, 24);
            let pid = root.prefixes.intern(pfx);
            let attrs = make_test_path_attrs(u32::from(i), &[65000, u32::from(i)]);
            let aid = root.path_attrs.intern(attrs.clone());
            let nh = vec![CompactNextHop::Connected {
                iface: IfaceOrdinal(u16::from(i)),
            }];
            let nid = root.next_hop_groups.intern(nh.clone());
            history.push((pfx, pid, attrs, aid, nh, nid));
        }

        // First fork: verify v4_index parent Arc is shared in O(1) without deep cloning.
        let mut current = root.fork();
        let root_v4_parent = root
            .prefixes
            .v4_index
            .parent
            .as_ref()
            .expect("frozen root v4 layer");
        let child_v4_parent = current
            .prefixes
            .v4_index
            .parent
            .as_ref()
            .expect("child shares root v4 layer");
        assert!(
            Arc::ptr_eq(root_v4_parent, child_v4_parent),
            "PrefixArena::fork must share frozen v4 parent Arc in O(1)"
        );

        // Chain 16 forks deep (> MAX_LAYER_DEPTH = 8 to exercise depth-bounded compaction),
        // also spawning an independent sibling branch at depth 4.
        let mut sibling_branch: Option<(RouteArena, IpPrefix, PrefixId)> = None;
        for depth in 1u8..=16 {
            let pfx = v4(10, depth, 1, 0, 24);
            let pid = current.prefixes.intern(pfx);
            let attrs = make_test_path_attrs(1000 + u32::from(depth), &[65100 + u32::from(depth)]);
            let aid = current.path_attrs.intern(attrs.clone());
            let nh = vec![CompactNextHop::Forward {
                iface: IfaceOrdinal(u16::from(depth)),
                neighbor: NeighborSlot(u16::from(depth)),
            }];
            let nid = current.next_hop_groups.intern(nh.clone());
            history.push((pfx, pid, attrs, aid, nh, nid));

            if depth == 4 {
                let mut sib = current.fork();
                let sib_pfx = v4(198, 18, 99, 0, 24);
                let sib_id = sib.prefixes.intern(sib_pfx);
                sibling_branch = Some((sib, sib_pfx, sib_id));
            }

            let next = current.fork();
            // Verify strict parent/child ID stability for every ancestor entry.
            for (h_pfx, h_pid, h_attrs, h_aid, h_nh, h_nid) in &history {
                assert_eq!(next.prefixes.get(*h_pid), current.prefixes.get(*h_pid));
                assert_eq!(next.prefixes.get(*h_pid), Some(*h_pfx));
                assert_eq!(next.prefixes.lookup(*h_pfx), Some(*h_pid));
                if let IpPrefix::V4(ipv4) = *h_pfx {
                    assert_eq!(
                        next.prefixes
                            .lookup_v4_bits(ipv4.addr().to_bits(), ipv4.prefix_len()),
                        Some(*h_pid)
                    );
                }
                assert_eq!(next.path_attrs.get(*h_aid), Some(h_attrs));
                assert_eq!(next.path_attrs.lookup(h_attrs), Some(*h_aid));
                assert_eq!(next.next_hop_groups.get(*h_nid), Some(h_nh.as_slice()));
                assert_eq!(next.next_hop_groups.lookup(h_nh), Some(*h_nid));
            }

            // Depth-bounded compaction keeps chain depth <= MAX_LAYER_DEPTH.
            assert!(
                next.prefixes.v4_index.depth <= MAX_LAYER_DEPTH,
                "v4_index depth {} exceeded bound {}",
                next.prefixes.v4_index.depth,
                MAX_LAYER_DEPTH
            );
            assert!(
                next.prefixes.inner.depth <= MAX_LAYER_DEPTH,
                "prefix LayeredArena depth {} exceeded bound {}",
                next.prefixes.inner.depth,
                MAX_LAYER_DEPTH
            );

            current = next;
        }

        // Re-interning any ancestor entry in the deepest child returns the exact ancestor ID.
        let len_before = current.prefixes.len();
        for (h_pfx, h_pid, h_attrs, h_aid, h_nh, h_nid) in &history {
            assert_eq!(current.prefixes.intern(*h_pfx), *h_pid);
            assert_eq!(current.path_attrs.intern(h_attrs.clone()), *h_aid);
            assert_eq!(current.next_hop_groups.intern(h_nh.clone()), *h_nid);
        }
        assert_eq!(current.prefixes.len(), len_before);

        // Sibling branch stayed isolated from main chain and preserved its own entry.
        let (sib, sib_pfx, sib_id) = sibling_branch.expect("sibling branch created");
        assert_eq!(sib.prefixes.lookup(sib_pfx), Some(sib_id));
        assert_eq!(sib.prefixes.get(sib_id), Some(sib_pfx));
        assert_eq!(current.prefixes.lookup(sib_pfx), None);
    }

    #[test]
    fn route_arena_limits_enforces_prefix_and_nh_caps() {
        let defaults = RouteArenaLimits::default();
        assert_eq!(defaults.max_prefixes, 4_000_000);
        assert_eq!(defaults.max_path_attrs, 2_000_000);
        assert_eq!(defaults.max_nh_groups, 1_000_000);
        assert_eq!(defaults.max_ext_communities, 500_000);

        let limits = RouteArenaLimits {
            max_prefixes: 2,
            max_path_attrs: 2,
            max_nh_groups: 2,
            max_ext_communities: 2,
        };
        let mut arena = RouteArena::with_limits(limits);
        assert_eq!(arena.limits(), limits);

        let p0 = arena.try_intern_prefix(v4(10, 0, 0, 0, 24)).expect("p0");
        let p1 = arena.try_intern_prefix(v4(10, 0, 1, 0, 24)).expect("p1");
        assert_eq!(arena.try_intern_prefix(v4(10, 0, 0, 0, 24)), Ok(p0));
        assert_eq!(
            arena.try_intern_prefix(v4(10, 0, 2, 0, 24)),
            Err(ArenaLimitError {
                kind: ArenaKind::Prefixes,
                limit: 2,
                attempted: 3,
            })
        );
        assert_eq!(p1, PrefixId(1));

        let n0 = arena
            .try_intern_nh_group(vec![CompactNextHop::Discard])
            .expect("n0");
        let _n1 = arena
            .try_intern_nh_group(vec![CompactNextHop::Connected {
                iface: IfaceOrdinal(0),
            }])
            .expect("n1");
        assert_eq!(
            arena.try_intern_nh_group(vec![CompactNextHop::Discard]),
            Ok(n0)
        );
        assert_eq!(
            arena.try_intern_nh_group(vec![CompactNextHop::Connected {
                iface: IfaceOrdinal(1),
            }]),
            Err(ArenaLimitError {
                kind: ArenaKind::NextHopGroups,
                limit: 2,
                attempted: 3,
            })
        );

        // Forked child inherits limits and counts parent entries toward the ceiling.
        let mut child = arena.fork();
        assert_eq!(child.limits(), limits);
        assert_eq!(child.try_intern_prefix(v4(10, 0, 0, 0, 24)), Ok(p0));
        assert_eq!(
            child.try_intern_prefix(v4(10, 9, 9, 0, 24)),
            Err(ArenaLimitError {
                kind: ArenaKind::Prefixes,
                limit: 2,
                attempted: 3,
            })
        );
    }

    #[test]
    fn route_arena_limits_enforces_path_attr_and_ext_community_caps() {
        let mut arena = RouteArena::with_limits(RouteArenaLimits {
            max_prefixes: 2,
            max_path_attrs: 2,
            max_nh_groups: 2,
            max_ext_communities: 2,
        });

        let e0 = arena.try_intern_ext_community("rt:65000:1").expect("ext0");
        let _e1 = arena.try_intern_ext_community("rt:65000:2").expect("ext1");
        assert_eq!(arena.try_intern_ext_community("rt:65000:1"), Ok(e0));
        let ext_err = arena
            .try_intern_ext_community("rt:65000:3")
            .expect_err("ext limit hit");
        assert_eq!(
            ext_err,
            ArenaLimitError {
                kind: ArenaKind::ExtCommunities,
                limit: 2,
                attempted: 3,
            }
        );
        assert!(ext_err.to_string().contains("extended communities"));

        let a0 = arena
            .try_intern_path_attrs(make_test_path_attrs(10, &[65001]))
            .expect("a0");
        let _a1 = arena
            .try_intern_path_attrs(make_test_path_attrs(20, &[65002]))
            .expect("a1");
        assert_eq!(
            arena.try_intern_path_attrs(make_test_path_attrs(10, &[65001])),
            Ok(a0)
        );
        assert_eq!(
            arena.try_intern_path_attrs(make_test_path_attrs(30, &[65003])),
            Err(ArenaLimitError {
                kind: ArenaKind::PathAttrs,
                limit: 2,
                attempted: 3,
            })
        );

        let route_with_new_ext = make_bgp(
            v4(10, 0, 0, 0, 24),
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
            &[65001],
            &["rt:65000:999"],
            Ipv4Addr::new(192, 0, 2, 1),
            false,
        );
        assert_eq!(
            arena
                .path_attrs
                .try_intern_from_bgp_route(&route_with_new_ext),
            Err(ArenaLimitError {
                kind: ArenaKind::ExtCommunities,
                limit: 2,
                attempted: 3,
            })
        );
    }
}
