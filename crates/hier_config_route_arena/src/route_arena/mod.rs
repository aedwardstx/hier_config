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

mod arenas;
mod packed_bgp;
mod packed_rib;

pub use arenas::{BgpPathAttrArena, NextHopGroupArena, PrefixArena, RouteArena};
pub use packed_bgp::PackedBgpTable;
pub use packed_rib::{MAX_LOCAL_STATIC_ENTRIES, PackedVrfRib, SharedRibCache};

#[cfg(test)]
mod tests {
    use super::SwissIndex;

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
}
