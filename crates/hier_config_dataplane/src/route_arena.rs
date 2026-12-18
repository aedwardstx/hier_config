//! Append-only, `Arc`-inheritable multi-branch interning arenas and compact packed
//! RIB/BGP route tables (`<= 12 B/route`).
//!
//! [`RouteArena`] deduplicates prefixes ([`PrefixId`]), BGP path attributes
//! ([`PathAttrId`] with zero-heap `u64` standard/32-bit communities), and device-relative
//! ECMP next-hop groups ([`NextHopGroupId`]) across VRFs, devices, and forked snapshot
//! branches. Calling [`RouteArena::fork`] freezes the current layer into a shared [`Arc`]
//! parent so child branches inherit all parent IDs in `O(1)` without remapping.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Weak};

use hier_config_ir::{BgpOrigin, IpPrefix};
use rustc_hash::FxHashMap;
use serde::{Deserialize, Serialize};

use crate::control_plane::BgpRoute;
use crate::rib::{RibNextHop, RibRoute, RouteProtocol, VrfRib, canonical_prefix};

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
    /// comparisons.
    #[must_use]
    pub fn contains_asn(&self, asn: u32) -> bool {
        hier_config_simd::contains_u32_simd(&self.as_path, asn)
    }

    /// Returns `true` if `communities` contains `packed_community` using SIMD
    /// `u64x4` / `u64x2` comparisons.
    #[must_use]
    pub fn contains_community(&self, packed_community: u64) -> bool {
        hier_config_simd::contains_u64_simd(&self.communities, packed_community)
    }
}

// ---------------------------------------------------------------------------
// Sub-arenas with O(1) Arc-backed parent inheritance
// ---------------------------------------------------------------------------

/// Bidirectional `IpPrefix <-> PrefixId(u32)` interner supporting `Arc` parent inheritance.
#[derive(Debug, Clone, Default)]
pub struct PrefixArena {
    parent: Option<Arc<Self>>,
    base_id: u32,
    entries: Vec<IpPrefix>,
    index: FxHashMap<IpPrefix, PrefixId>,
    v4_len_mask: u64,
    v6_len_mask: [u64; 3],
}

impl PrefixArena {
    /// Creates an empty [`PrefixArena`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn with_parent(parent: Arc<Self>) -> Self {
        let base_id = u32::try_from(parent.len()).unwrap_or_else(|_| unreachable!());
        let v4_len_mask = parent.v4_len_mask;
        let v6_len_mask = parent.v6_len_mask;
        Self {
            parent: Some(parent),
            base_id,
            entries: Vec::new(),
            index: FxHashMap::default(),
            v4_len_mask,
            v6_len_mask,
        }
    }

    /// Freezes local entries (if any) into a shared parent [`Arc`] and returns a forked child.
    #[must_use]
    pub fn fork(&mut self) -> Self {
        if self.entries.is_empty() {
            return match &self.parent {
                Some(p) => Self::with_parent(Arc::clone(p)),
                None => Self::new(),
            };
        }
        let frozen = Arc::new(std::mem::take(self));
        *self = Self::with_parent(Arc::clone(&frozen));
        Self::with_parent(frozen)
    }

    /// Returns the total number of interned prefixes (parent + local).
    #[must_use]
    pub const fn len(&self) -> usize {
        self.base_id as usize + self.entries.len()
    }

    /// Returns `true` if no prefixes have been interned.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Looks up an already-canonicalized [`IpPrefix`] without re-masking.
    #[inline]
    #[must_use]
    pub fn lookup_canonical(&self, canon: IpPrefix) -> Option<PrefixId> {
        let mut cursor = Some(self);
        while let Some(layer) = cursor {
            if let Some(&id) = layer.index.get(&canon) {
                return Some(id);
            }
            cursor = layer.parent.as_deref();
        }
        None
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
            let prefix = IpPrefix::V4(
                hier_config_ir::Ipv4Prefix::new(Ipv4Addr::from_bits(masked_ips[i]), lens[i])
                    .unwrap_or_else(|_| unreachable!()),
            );
            out[i] = self.lookup_canonical(prefix);
        }
        out
    }

    /// Interns `prefix` (canonicalized) and returns its stable [`PrefixId`].
    pub fn intern(&mut self, prefix: IpPrefix) -> PrefixId {
        let canon = canonical_prefix(prefix);
        if let Some(id) = self.lookup(canon) {
            return id;
        }
        let id = PrefixId(u32::try_from(self.len()).unwrap_or_else(|_| unreachable!()));
        match canon {
            IpPrefix::V4(v4) => {
                self.v4_len_mask |= 1u64 << v4.prefix_len();
            }
            IpPrefix::V6(v6) => {
                let len = usize::from(v6.prefix_len());
                self.v6_len_mask[len / 64] |= 1u64 << (len % 64);
            }
        }
        self.entries.push(canon);
        self.index.insert(canon, id);
        id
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
        let mut cursor = Some(self);
        while let Some(layer) = cursor {
            if id.0 >= layer.base_id {
                return layer.entries.get((id.0 - layer.base_id) as usize).copied();
            }
            cursor = layer.parent.as_deref();
        }
        None
    }

    /// Approximate bytes consumed by this arena (including inherited parent layers).
    #[must_use]
    pub fn approx_bytes(&self) -> usize {
        let mut total = 0usize;
        let mut cursor = Some(self);
        while let Some(layer) = cursor {
            total += layer.entries.capacity() * size_of::<IpPrefix>()
                + layer.index.capacity() * (size_of::<IpPrefix>() + size_of::<PrefixId>() + 1);
            cursor = layer.parent.as_deref();
        }
        total
    }
}

#[derive(Debug, Clone, Default)]
struct ExtCommunityArena {
    parent: Option<Arc<Self>>,
    base_id: u32,
    entries: Vec<Box<str>>,
    index: FxHashMap<Box<str>, ExtCommunityId>,
}

impl ExtCommunityArena {
    fn with_parent(parent: Arc<Self>) -> Self {
        let base_id = u32::try_from(parent.len()).unwrap_or_else(|_| unreachable!());
        Self {
            parent: Some(parent),
            base_id,
            entries: Vec::new(),
            index: FxHashMap::default(),
        }
    }

    fn fork(&mut self) -> Self {
        if self.entries.is_empty() {
            return match &self.parent {
                Some(p) => Self::with_parent(Arc::clone(p)),
                None => Self::default(),
            };
        }
        let frozen = Arc::new(std::mem::take(self));
        *self = Self::with_parent(Arc::clone(&frozen));
        Self::with_parent(frozen)
    }

    const fn len(&self) -> usize {
        self.base_id as usize + self.entries.len()
    }

    fn lookup(&self, s: &str) -> Option<ExtCommunityId> {
        let mut cursor = Some(self);
        while let Some(layer) = cursor {
            if let Some(&id) = layer.index.get(s) {
                return Some(id);
            }
            cursor = layer.parent.as_deref();
        }
        None
    }

    fn intern(&mut self, s: &str) -> ExtCommunityId {
        if let Some(id) = self.lookup(s) {
            return id;
        }
        let id = ExtCommunityId(u32::try_from(self.len()).unwrap_or_else(|_| unreachable!()));
        let boxed: Box<str> = s.into();
        self.entries.push(boxed.clone());
        self.index.insert(boxed, id);
        id
    }

    fn get(&self, id: ExtCommunityId) -> Option<&str> {
        let mut cursor = Some(self);
        while let Some(layer) = cursor {
            if id.0 >= layer.base_id {
                return layer
                    .entries
                    .get((id.0 - layer.base_id) as usize)
                    .map(Box::as_ref);
            }
            cursor = layer.parent.as_deref();
        }
        None
    }

    fn approx_bytes(&self) -> usize {
        let mut total = 0usize;
        let mut cursor = Some(self);
        while let Some(layer) = cursor {
            let str_bytes: usize = layer.entries.iter().map(|s| s.len()).sum();
            total += str_bytes
                + layer.entries.capacity() * size_of::<Box<str>>()
                + layer.index.capacity()
                    * (size_of::<Box<str>>() + size_of::<ExtCommunityId>() + 1);
            cursor = layer.parent.as_deref();
        }
        total
    }
}

/// Deduplicating BGP path-attribute arena packing standard/32-bit communities into `u64`
/// and interning rare extended string communities separately.
#[derive(Debug, Clone, Default)]
pub struct BgpPathAttrArena {
    parent: Option<Arc<Self>>,
    base_id: u32,
    entries: Vec<BgpPathAttrs>,
    index: FxHashMap<BgpPathAttrs, PathAttrId>,
    ext_communities: ExtCommunityArena,
}

impl BgpPathAttrArena {
    /// Creates an empty [`BgpPathAttrArena`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn with_parent(parent: Arc<Self>, ext_communities: ExtCommunityArena) -> Self {
        let base_id = u32::try_from(parent.len()).unwrap_or_else(|_| unreachable!());
        Self {
            parent: Some(parent),
            base_id,
            entries: Vec::new(),
            index: FxHashMap::default(),
            ext_communities,
        }
    }

    /// Freezes local entries into a shared [`Arc`] parent and returns a forked child.
    #[must_use]
    pub fn fork(&mut self) -> Self {
        let ext_child = self.ext_communities.fork();
        if self.entries.is_empty() {
            return match &self.parent {
                Some(p) => Self::with_parent(Arc::clone(p), ext_child),
                None => Self {
                    ext_communities: ext_child,
                    ..Self::default()
                },
            };
        }
        let ext_parent = self.ext_communities.fork();
        let frozen = Arc::new(std::mem::take(self));
        *self = Self::with_parent(Arc::clone(&frozen), ext_parent);
        Self::with_parent(frozen, ext_child)
    }

    /// Returns the total number of unique interned [`BgpPathAttrs`] entries.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.base_id as usize + self.entries.len()
    }

    /// Returns `true` if no path attributes have been interned.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns the number of unique interned rare/extended string communities.
    #[must_use]
    pub const fn ext_community_len(&self) -> usize {
        self.ext_communities.len()
    }

    /// Interns a rare/extended community string into the secondary table.
    pub fn intern_ext_community(&mut self, community: &str) -> ExtCommunityId {
        self.ext_communities.intern(community)
    }

    /// Resolves an [`ExtCommunityId`] back to its original string.
    #[must_use]
    pub fn get_ext_community(&self, id: ExtCommunityId) -> Option<&str> {
        self.ext_communities.get(id)
    }

    /// Looks up an existing [`PathAttrId`] without inserting.
    #[must_use]
    pub fn lookup(&self, attrs: &BgpPathAttrs) -> Option<PathAttrId> {
        let mut cursor = Some(self);
        while let Some(layer) = cursor {
            if let Some(&id) = layer.index.get(attrs) {
                return Some(id);
            }
            cursor = layer.parent.as_deref();
        }
        None
    }

    /// Interns `attrs` and returns its stable [`PathAttrId`].
    pub fn intern(&mut self, attrs: BgpPathAttrs) -> PathAttrId {
        if let Some(id) = self.lookup(&attrs) {
            return id;
        }
        let id = PathAttrId(u32::try_from(self.len()).unwrap_or_else(|_| unreachable!()));
        self.index.insert(attrs.clone(), id);
        self.entries.push(attrs);
        id
    }

    /// Builds a [`BgpPathAttrs`] from a [`BgpRoute`] (packing standard/32-bit communities
    /// into `u64` and interning rare strings) and interns it.
    pub fn intern_from_bgp_route(&mut self, route: &BgpRoute) -> PathAttrId {
        let mut packed = Vec::new();
        let mut ext = Vec::new();
        for comm in &route.communities {
            if let Some(p) = pack_community(comm) {
                packed.push(p);
            } else {
                ext.push(self.ext_communities.intern(comm));
            }
        }
        packed.sort_unstable();
        packed.dedup();
        ext.sort_unstable();
        ext.dedup();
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
            communities: packed.into_boxed_slice(),
            ext_communities: ext.into_boxed_slice(),
            aggregator: route.aggregator,
            color: route.color,
            color2: route.color2,
        };
        self.intern(attrs)
    }

    /// Builds a [`BgpPathAttrs`] directly from a convergence-internal
    /// [`crate::control_plane::ConvBgpRoute`] without cloning into a temporary [`BgpRoute`].
    pub(crate) fn intern_from_conv_bgp_route(
        &mut self,
        route: &crate::control_plane::ConvBgpRoute,
    ) -> PathAttrId {
        let mut packed = Vec::new();
        let mut ext = Vec::new();
        for comm in route.communities() {
            if let Some(p) = pack_community(comm) {
                packed.push(p);
            } else {
                ext.push(self.ext_communities.intern(comm));
            }
        }
        packed.sort_unstable();
        packed.dedup();
        ext.sort_unstable();
        ext.dedup();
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
            communities: packed.into_boxed_slice(),
            ext_communities: ext.into_boxed_slice(),
            aggregator: route.attrs.aggregator,
            color: route.attrs.color,
            color2: route.attrs.color2,
        };
        self.intern(attrs)
    }

    /// Resolves `id` back to its [`BgpPathAttrs`].
    #[must_use]
    pub fn get(&self, id: PathAttrId) -> Option<&BgpPathAttrs> {
        let mut cursor = Some(self);
        while let Some(layer) = cursor {
            if id.0 >= layer.base_id {
                return layer.entries.get((id.0 - layer.base_id) as usize);
            }
            cursor = layer.parent.as_deref();
        }
        None
    }

    /// Reconstructs the full `BTreeSet<String>` of communities for `attrs`.
    #[must_use]
    pub fn reconstruct_communities(&self, attrs: &BgpPathAttrs) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        for &packed in &attrs.communities {
            out.insert(unpack_community(packed));
        }
        for &ext_id in &attrs.ext_communities {
            if let Some(s) = self.ext_communities.get(ext_id) {
                out.insert(s.to_string());
            }
        }
        out
    }

    /// Approximate bytes consumed by this arena (including extended communities and parents).
    #[must_use]
    pub fn approx_bytes(&self) -> usize {
        let mut total = self.ext_communities.approx_bytes();
        let mut cursor = Some(self);
        while let Some(layer) = cursor {
            let heap: usize = layer.entries.iter().map(BgpPathAttrs::heap_bytes).sum();
            total += heap
                + layer.entries.capacity() * size_of::<BgpPathAttrs>()
                + layer.index.capacity()
                    * (size_of::<BgpPathAttrs>() + size_of::<PathAttrId>() + 1);
            cursor = layer.parent.as_deref();
        }
        total
    }
}

/// Deduplicating arena for sorted device-relative ECMP [`CompactNextHop`] groups.
#[derive(Debug, Clone, Default)]
pub struct NextHopGroupArena {
    parent: Option<Arc<Self>>,
    base_id: u32,
    entries: Vec<Box<[CompactNextHop]>>,
    index: FxHashMap<Box<[CompactNextHop]>, NextHopGroupId>,
}

impl NextHopGroupArena {
    /// Creates an empty [`NextHopGroupArena`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn with_parent(parent: Arc<Self>) -> Self {
        let base_id = u32::try_from(parent.len()).unwrap_or_else(|_| unreachable!());
        Self {
            parent: Some(parent),
            base_id,
            entries: Vec::new(),
            index: FxHashMap::default(),
        }
    }

    /// Freezes local entries into a shared [`Arc`] parent and returns a forked child.
    #[must_use]
    pub fn fork(&mut self) -> Self {
        if self.entries.is_empty() {
            return match &self.parent {
                Some(p) => Self::with_parent(Arc::clone(p)),
                None => Self::new(),
            };
        }
        let frozen = Arc::new(std::mem::take(self));
        *self = Self::with_parent(Arc::clone(&frozen));
        Self::with_parent(frozen)
    }

    /// Returns the total number of unique interned next-hop groups.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.base_id as usize + self.entries.len()
    }

    /// Returns `true` if no next-hop groups have been interned.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Looks up an existing [`NextHopGroupId`] for a canonicalized slice without inserting.
    #[must_use]
    pub fn lookup(&self, group: &[CompactNextHop]) -> Option<NextHopGroupId> {
        let mut cursor = Some(self);
        while let Some(layer) = cursor {
            if let Some(&id) = layer.index.get(group) {
                return Some(id);
            }
            cursor = layer.parent.as_deref();
        }
        None
    }

    /// Sorts, deduplicates, and interns `group` into a stable [`NextHopGroupId`].
    pub fn intern(&mut self, mut group: Vec<CompactNextHop>) -> NextHopGroupId {
        if group.len() > 1 {
            group.sort_unstable();
            group.dedup();
        }
        if let Some(id) = self.lookup(&group) {
            return id;
        }
        let boxed = group.into_boxed_slice();
        let id = NextHopGroupId(u32::try_from(self.len()).unwrap_or_else(|_| unreachable!()));
        self.index.insert(boxed.clone(), id);
        self.entries.push(boxed);
        id
    }

    /// Resolves `id` back to its slice of [`CompactNextHop`]s.
    #[must_use]
    pub fn get(&self, id: NextHopGroupId) -> Option<&[CompactNextHop]> {
        let mut cursor = Some(self);
        while let Some(layer) = cursor {
            if id.0 >= layer.base_id {
                return layer
                    .entries
                    .get((id.0 - layer.base_id) as usize)
                    .map(Box::as_ref);
            }
            cursor = layer.parent.as_deref();
        }
        None
    }

    /// Approximate bytes consumed by this arena (including inherited parent layers).
    #[must_use]
    pub fn approx_bytes(&self) -> usize {
        let mut total = 0usize;
        let mut cursor = Some(self);
        while let Some(layer) = cursor {
            let slice_bytes: usize = layer
                .entries
                .iter()
                .map(|g| g.len() * size_of::<CompactNextHop>())
                .sum();
            total += slice_bytes
                + layer.entries.capacity() * size_of::<Box<[CompactNextHop]>>()
                + layer.index.capacity()
                    * (size_of::<Box<[CompactNextHop]>>() + size_of::<NextHopGroupId>() + 1);
            cursor = layer.parent.as_deref();
        }
        total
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
    /// Creates an empty [`RouteArena`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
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
pub(crate) const MAX_LOCAL_STATIC_ENTRIES: usize = 64;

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

fn hash_and_sample_rib_entries(
    entries: &[PackedRibEntry],
) -> (u128, [Option<PackedRibEntry>; SAMPLE_SLOTS]) {
    let collect_samples = entries.len() >= MIN_MASKED_SHARE_LEN;
    let (hash, sample_indices) = hier_config_simd::hash_and_minhash_entries_simd(
        entries,
        collect_samples,
        SAMPLE_SALTS,
        |e| {
            (
                e.prefix.0,
                (u64::from(e.prefix.0) << 32) | u64::from(e.nh_group.0),
                (u64::from(e.proto_ad) << 16) | u64::from(e.metric_slot),
            )
        },
    );
    let samples = sample_indices.map(|idx| idx.map(|i| entries[i]));
    (hash, samples)
}

fn hash_and_sample_bgp_entries(
    entries: &[PackedBgpEntry],
) -> (u128, [Option<PackedBgpEntry>; SAMPLE_SLOTS]) {
    let collect_samples = entries.len() >= MIN_MASKED_SHARE_LEN;
    let (hash, sample_indices) = hier_config_simd::hash_and_minhash_entries_simd(
        entries,
        collect_samples,
        SAMPLE_SALTS,
        |e| {
            (
                e.prefix.0,
                (u64::from(e.prefix.0) << 32) | u64::from(e.attr.0),
                u64::from(e.peer_nh),
            )
        },
    );
    let samples = sample_indices.map(|idx| idx.map(|i| entries[i]));
    (hash, samples)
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

fn collect_masked_candidates<T: Eq + std::hash::Hash + Copy>(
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

fn register_sample_index<T: Eq + std::hash::Hash + Copy>(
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
    /// within [`MAX_MASKED_DIFF`] shadowed/extra prefixes of an existing canonical base.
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
        if let Some(exact) =
            find_exact_cached_slice(&mut self.rib_buckets, hash, &rib.shared_remote)
        {
            rib.shared_remote = exact;
            return;
        }

        if rib.shadowed_remote.is_empty() && rib.shared_remote.len() >= MIN_MASKED_SHARE_LEN {
            let candidates = collect_masked_candidates(
                &mut self.rib_sample_index,
                samples,
                rib.shared_remote.len(),
            );
            for base in candidates {
                if let Some((shadowed_prefixes, shadowed_entry_count, extra_entries)) =
                    diff_packed_against_base(
                        &base,
                        &rib.shared_remote,
                        |e| e.prefix,
                        |e| {
                            [
                                e.prefix.0,
                                e.nh_group.0,
                                (u32::from(e.proto_ad) << 16) | u32::from(e.metric_slot),
                            ]
                        },
                    )
                {
                    rib.shared_remote = base;
                    rib.shadowed_remote = shadowed_prefixes.into_boxed_slice();
                    rib.shadowed_remote_entry_count =
                        u32::try_from(shadowed_entry_count).unwrap_or_else(|_| unreachable!());
                    if !extra_entries.is_empty() {
                        let mut merged = std::mem::take(&mut rib.local_entries).into_vec();
                        merged.extend(extra_entries);
                        merged.sort_unstable();
                        rib.local_entries = merged.into_boxed_slice();
                    }
                    return;
                }
            }
        }

        let weak = Arc::downgrade(&rib.shared_remote);
        self.rib_buckets
            .entry(hash)
            .or_default()
            .push(Weak::clone(&weak));
        if rib.shadowed_remote.is_empty() && rib.shared_remote.len() >= MIN_MASKED_SHARE_LEN {
            register_sample_index(&mut self.rib_sample_index, samples, &weak);
        }
    }

    /// Deduplicates `table`'s [`PackedBgpEntry`] slice against previously interned BGP
    /// tables, replacing it with a shared [`Arc`] handle when structurally identical or
    /// within [`MAX_MASKED_DIFF`] shadowed/overridden prefixes of an existing canonical base.
    pub fn intern_bgp(&mut self, table: &mut PackedBgpTable) {
        let (hash, samples) = hash_and_sample_bgp_entries(&table.entries);
        if let Some(exact) = find_exact_cached_slice(&mut self.bgp_buckets, hash, &table.entries) {
            table.entries = exact;
            return;
        }

        if table.shadowed_entries.is_empty()
            && table.local_overrides.is_empty()
            && table.entries.len() >= MIN_MASKED_SHARE_LEN
        {
            let candidates =
                collect_masked_candidates(&mut self.bgp_sample_index, samples, table.entries.len());
            for base in candidates {
                if let Some((shadowed_prefixes, shadowed_entry_count, mut override_entries)) =
                    diff_packed_against_base(
                        &base,
                        &table.entries,
                        |e| e.prefix,
                        |e| [e.prefix.0, e.attr.0, e.peer_nh],
                    )
                {
                    override_entries.sort_by_key(|e| e.prefix);
                    table.entries = base;
                    table.shadowed_entries = shadowed_prefixes.into_boxed_slice();
                    table.shadowed_entry_count =
                        u32::try_from(shadowed_entry_count).unwrap_or_else(|_| unreachable!());
                    table.local_overrides = override_entries.into_boxed_slice();
                    return;
                }
            }
        }

        let weak = Arc::downgrade(&table.entries);
        self.bgp_buckets
            .entry(hash)
            .or_default()
            .push(Weak::clone(&weak));
        if table.shadowed_entries.is_empty()
            && table.local_overrides.is_empty()
            && table.entries.len() >= MIN_MASKED_SHARE_LEN
        {
            register_sample_index(&mut self.bgp_sample_index, samples, &weak);
        }
    }

    /// Returns the number of live unique remote [`PackedRibEntry`] slices cached.
    #[must_use]
    pub fn unique_rib_count(&self) -> usize {
        self.rib_buckets
            .values()
            .flat_map(|bucket| bucket.iter())
            .filter(|w| w.strong_count() > 0)
            .count()
    }

    /// Returns the number of live unique [`PackedBgpEntry`] slices cached.
    #[must_use]
    pub fn unique_bgp_count(&self) -> usize {
        self.bgp_buckets
            .values()
            .flat_map(|bucket| bucket.iter())
            .filter(|w| w.strong_count() > 0)
            .count()
    }

    /// Removes all expired [`Weak`] entries and drops any buckets that become empty.
    pub fn prune_dead(&mut self) {
        self.rib_buckets.retain(|_, bucket| {
            bucket.retain(|w| w.strong_count() > 0);
            !bucket.is_empty()
        });
        self.bgp_buckets.retain(|_, bucket| {
            bucket.retain(|w| w.strong_count() > 0);
            !bucket.is_empty()
        });
        self.rib_sample_index.retain(|_, bucket| {
            bucket.retain(|w| w.strong_count() > 0);
            !bucket.is_empty()
        });
        self.bgp_sample_index.retain(|_, bucket| {
            bucket.retain(|w| w.strong_count() > 0);
            !bucket.is_empty()
        });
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

fn lookup_prefix_in_sorted(entries: &[PackedRibEntry], prefix_id: PrefixId) -> &[PackedRibEntry] {
    let start = hier_config_simd::partition_point_u32_key_simd(entries, prefix_id.0, |entry| {
        entry.prefix.0
    });
    if start >= entries.len() || entries[start].prefix != prefix_id {
        return &[];
    }
    let mut end = start + 1;
    while end < entries.len() && entries[end].prefix == prefix_id {
        end += 1;
    }
    &entries[start..end]
}

fn lookup_bgp_prefix_in_sorted(
    entries: &[PackedBgpEntry],
    prefix_id: PrefixId,
) -> &[PackedBgpEntry] {
    let start = hier_config_simd::partition_point_u32_key_simd(entries, prefix_id.0, |entry| {
        entry.prefix.0
    });
    if start >= entries.len() || entries[start].prefix != prefix_id {
        return &[];
    }
    let mut end = start + 1;
    while end < entries.len() && entries[end].prefix == prefix_id {
        end += 1;
    }
    &entries[start..end]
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

struct MergedRibIter<'a> {
    remote: &'a [PackedRibEntry],
    shadowed: &'a [PrefixId],
    local: &'a [PackedRibEntry],
    ri: usize,
    si: usize,
    li: usize,
}

impl Iterator for MergedRibIter<'_> {
    type Item = PackedRibEntry;

    fn next(&mut self) -> Option<Self::Item> {
        while self.ri < self.remote.len() && self.si < self.shadowed.len() {
            let rp = self.remote[self.ri].prefix;
            while self.si < self.shadowed.len() && self.shadowed[self.si] < rp {
                self.si += 1;
            }
            if self.si < self.shadowed.len() && self.shadowed[self.si] == rp {
                self.ri += 1;
            } else {
                break;
            }
        }
        match (self.remote.get(self.ri), self.local.get(self.li)) {
            (Some(&r), Some(&l)) => {
                if r <= l {
                    self.ri += 1;
                    Some(r)
                } else {
                    self.li += 1;
                    Some(l)
                }
            }
            (Some(&r), None) => {
                self.ri += 1;
                Some(r)
            }
            (None, Some(&l)) => {
                self.li += 1;
                Some(l)
            }
            (None, None) => None,
        }
    }
}

impl PackedVrfRib {
    fn merged_sorted_iter(&self) -> MergedRibIter<'_> {
        MergedRibIter {
            remote: &self.shared_remote,
            shadowed: &self.shadowed_remote,
            local: &self.local_entries,
            ri: 0,
            si: 0,
            li: 0,
        }
    }

    /// Returns the metric/tag overflow table backing this packed RIB.
    #[must_use]
    pub(crate) fn metric_tag_overflow(&self) -> &[(u32, Option<u32>)] {
        &self.metric_tag_overflow
    }

    /// Constructs a [`PackedVrfRib`] directly from an already-interned `shared_remote` template
    /// plus per-device `shadowed_remote` mask and `local_entries`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn from_shared_template(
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
            shadowed_count += lookup_prefix_in_sorted(&shared_remote, pid).len();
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
        let mut ifaces: Vec<String> = Vec::new();
        let mut iface_map: FxHashMap<&str, IfaceOrdinal> = FxHashMap::default();
        let mut neighbors: Vec<IpAddr> = Vec::new();
        let mut neighbor_map: FxHashMap<IpAddr, NeighborSlot> = FxHashMap::default();
        let mut next_vrfs: Vec<String> = Vec::new();
        let mut vrf_map: FxHashMap<&str, VrfId> = FxHashMap::default();
        let mut overflow: Vec<(u32, Option<u32>)> = Vec::new();
        let mut overflow_map: FxHashMap<(u32, Option<u32>), u16> = FxHashMap::default();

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
            if is_local(routes) {
                continue;
            }
            pack_prefix_routes(
                prefix,
                routes,
                arena,
                &mut ifaces,
                &mut iface_map,
                &mut neighbors,
                &mut neighbor_map,
                &mut next_vrfs,
                &mut vrf_map,
                &mut overflow,
                &mut overflow_map,
                &mut remote_entries,
            );
        }

        // Pass 2: pack local (Connected and device-local Static) prefixes.
        for (&prefix, routes) in rib.routes() {
            if !is_local(routes) {
                continue;
            }
            pack_prefix_routes(
                prefix,
                routes,
                arena,
                &mut ifaces,
                &mut iface_map,
                &mut neighbors,
                &mut neighbor_map,
                &mut next_vrfs,
                &mut vrf_map,
                &mut overflow,
                &mut overflow_map,
                &mut local_entries,
            );
        }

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
            vrf: rib.vrf().to_string(),
            shared_remote: Arc::from(remote_entries),
            shadowed_remote: Box::new([]),
            shadowed_remote_entry_count: 0,
            local_entries: local_entries.into_boxed_slice(),
            ifaces: ifaces.into_boxed_slice(),
            neighbors: neighbors.into_boxed_slice(),
            next_vrfs: next_vrfs.into_boxed_slice(),
            metric_tag_overflow: overflow.into_boxed_slice(),
        }
    }

    /// Constructs a [`PackedVrfRib`] directly from pre-sorted remote/local entry vectors and
    /// device-local binding tables without building an intermediate [`VrfRib`].
    #[must_use]
    pub(crate) fn from_parts(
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
    pub(crate) fn encode_metric_tag(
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
        let shadowed = &self.shadowed_remote;
        let mut si = 0usize;
        self.shared_remote
            .iter()
            .filter(move |e| {
                while si < shadowed.len() && shadowed[si] < e.prefix {
                    si += 1;
                }
                !(si < shadowed.len() && shadowed[si] == e.prefix)
            })
            .chain(self.local_entries.iter())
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
        if !self.local_entries.is_empty() {
            let local_hits = lookup_prefix_in_sorted(&self.local_entries, prefix_id);
            if !local_hits.is_empty() {
                return local_hits;
            }
        }
        if self.is_remote_shadowed(prefix_id) {
            return &[];
        }
        lookup_prefix_in_sorted(&self.shared_remote, prefix_id)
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

#[allow(clippy::too_many_arguments)]
fn pack_prefix_routes<'a>(
    prefix: IpPrefix,
    routes: &'a [RibRoute],
    arena: &mut RouteArena,
    ifaces: &mut Vec<String>,
    iface_map: &mut FxHashMap<&'a str, IfaceOrdinal>,
    neighbors: &mut Vec<IpAddr>,
    neighbor_map: &mut FxHashMap<IpAddr, NeighborSlot>,
    next_vrfs: &mut Vec<String>,
    vrf_map: &mut FxHashMap<&'a str, VrfId>,
    overflow: &mut Vec<(u32, Option<u32>)>,
    overflow_map: &mut FxHashMap<(u32, Option<u32>), u16>,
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
                iface: intern_iface(interface, ifaces, iface_map),
            },
            RibNextHop::Interface { interface } => CompactNextHop::Forward {
                iface: intern_iface(interface, ifaces, iface_map),
                neighbor: NeighborSlot::NONE,
            },
            RibNextHop::InterfaceAndIp { interface, address } => CompactNextHop::Forward {
                iface: intern_iface(interface, ifaces, iface_map),
                neighbor: intern_neighbor(*address, neighbors, neighbor_map),
            },
            RibNextHop::Ip { address } => CompactNextHop::Ip {
                neighbor: intern_neighbor(*address, neighbors, neighbor_map),
            },
            RibNextHop::Discard => CompactNextHop::Discard,
            RibNextHop::NextVrf { vrf } => CompactNextHop::NextVrf {
                vrf: intern_vrf(vrf, next_vrfs, vrf_map),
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
        let metric_slot = if tag.is_none() && metric < u32::from(OVERFLOW_FLAG) {
            u16::try_from(metric).unwrap_or_else(|_| unreachable!())
        } else {
            let idx = *overflow_map.entry((metric, tag)).or_insert_with(|| {
                let next = u16::try_from(overflow.len()).unwrap_or_else(|_| unreachable!());
                overflow.push((metric, tag));
                next
            });
            OVERFLOW_FLAG | (idx & OVERFLOW_MASK)
        };
        out.push(PackedRibEntry {
            prefix: prefix_id,
            nh_group,
            proto_ad: PackedRibEntry::pack_proto_ad(proto, ad),
            metric_slot,
        });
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

struct MergedBgpIter<'a> {
    base: &'a [PackedBgpEntry],
    shadowed: &'a [PrefixId],
    overrides: &'a [PackedBgpEntry],
    bi: usize,
    si: usize,
    oi: usize,
}

impl Iterator for MergedBgpIter<'_> {
    type Item = PackedBgpEntry;

    fn next(&mut self) -> Option<Self::Item> {
        while self.bi < self.base.len() && self.si < self.shadowed.len() {
            let bp = self.base[self.bi].prefix;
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
                // PrefixIds between unshadowed base and local_overrides are disjoint, so
                // ordering by prefix preserves exact per-prefix rank order.
                if b.prefix <= o.prefix {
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

fn intern_bgp_peer(
    peer: (IpAddr, Ipv4Addr),
    peers: &mut Vec<(IpAddr, Ipv4Addr)>,
    peer_map: &mut FxHashMap<(IpAddr, Ipv4Addr), u16>,
) -> u16 {
    *peer_map.entry(peer).or_insert_with(|| {
        let idx = u16::try_from(peers.len()).unwrap_or_else(|_| unreachable!());
        peers.push(peer);
        idx
    })
}

fn intern_bgp_nh(
    nh: IpAddr,
    next_hops: &mut Vec<IpAddr>,
    nh_map: &mut FxHashMap<IpAddr, u16>,
) -> u16 {
    *nh_map.entry(nh).or_insert_with(|| {
        let idx = u16::try_from(next_hops.len()).unwrap_or_else(|_| unreachable!());
        next_hops.push(nh);
        idx
    })
}

impl PackedBgpTable {
    fn merged_sorted_iter(&self) -> MergedBgpIter<'_> {
        MergedBgpIter {
            base: &self.entries,
            shadowed: &self.shadowed_entries,
            overrides: &self.local_overrides,
            bi: 0,
            si: 0,
            oi: 0,
        }
    }

    /// Packs a `BTreeMap<IpPrefix, BgpRoute>` Loc-RIB into a [`PackedBgpTable`].
    pub fn from_bgp_loc_rib(routes: &BTreeMap<IpPrefix, BgpRoute>, arena: &mut RouteArena) -> Self {
        let mut peers: Vec<(IpAddr, Ipv4Addr)> = Vec::new();
        let mut peer_map: FxHashMap<(IpAddr, Ipv4Addr), u16> = FxHashMap::default();
        let mut next_hops: Vec<IpAddr> = Vec::new();
        let mut nh_map: FxHashMap<IpAddr, u16> = FxHashMap::default();
        let mut entries: Vec<PackedBgpEntry> = Vec::with_capacity(routes.len());

        // Pre-intern remote (non-locally-originated) peers and next-hops first so their slot
        // ordinals are invariant to where locally-originated prefixes sort in the BTreeMap.
        for route in routes.values() {
            if !route.locally_originated {
                intern_bgp_peer(
                    (route.peer_ip, route.origin_router_id),
                    &mut peers,
                    &mut peer_map,
                );
                intern_bgp_nh(route.next_hop, &mut next_hops, &mut nh_map);
            }
        }

        for (&prefix, route) in routes {
            let prefix_id = arena.prefixes.intern(prefix);
            let attr_id = arena.path_attrs.intern_from_bgp_route(route);
            let peer_slot = intern_bgp_peer(
                (route.peer_ip, route.origin_router_id),
                &mut peers,
                &mut peer_map,
            );
            let nh_slot = intern_bgp_nh(route.next_hop, &mut next_hops, &mut nh_map);
            entries.push(PackedBgpEntry {
                prefix: prefix_id,
                attr: attr_id,
                peer_nh: PackedBgpEntry::pack_peer_nh(peer_slot, nh_slot),
            });
        }
        entries.sort_unstable();
        Self {
            entries: Arc::from(entries),
            shadowed_entries: Box::new([]),
            shadowed_entry_count: 0,
            local_overrides: Box::new([]),
            peers: peers.into_boxed_slice(),
            next_hops: next_hops.into_boxed_slice(),
        }
    }

    /// Reconstructs the `BTreeMap<IpPrefix, BgpRoute>` Loc-RIB using `arena`.
    #[must_use]
    pub fn to_bgp_loc_rib(&self, arena: &RouteArena) -> BTreeMap<IpPrefix, BgpRoute> {
        let mut out = BTreeMap::new();
        for entry in self.iter() {
            if let Some((prefix, route)) = self.unpack_entry(*entry, arena) {
                out.insert(prefix, route);
            }
        }
        out
    }

    /// Packs a multi-route `BTreeMap<IpPrefix, Vec<BgpRoute>>` (e.g. multipath or ranked
    /// backup BGP candidates) into a [`PackedBgpTable`], preserving exact per-prefix
    /// route rank order via a stable sort on [`PrefixId`].
    pub fn from_bgp_multi_rib(
        routes: &BTreeMap<IpPrefix, Vec<BgpRoute>>,
        arena: &mut RouteArena,
    ) -> Self {
        let mut peers: Vec<(IpAddr, Ipv4Addr)> = Vec::new();
        let mut peer_map: FxHashMap<(IpAddr, Ipv4Addr), u16> = FxHashMap::default();
        let mut next_hops: Vec<IpAddr> = Vec::new();
        let mut nh_map: FxHashMap<IpAddr, u16> = FxHashMap::default();
        let total_routes: usize = routes.values().map(Vec::len).sum();
        let mut entries: Vec<PackedBgpEntry> = Vec::with_capacity(total_routes);

        for route_list in routes.values() {
            for route in route_list {
                if !route.locally_originated {
                    intern_bgp_peer(
                        (route.peer_ip, route.origin_router_id),
                        &mut peers,
                        &mut peer_map,
                    );
                    intern_bgp_nh(route.next_hop, &mut next_hops, &mut nh_map);
                }
            }
        }

        for (&prefix, route_list) in routes {
            let prefix_id = arena.prefixes.intern(prefix);
            for route in route_list {
                let attr_id = arena.path_attrs.intern_from_bgp_route(route);
                let peer_slot = intern_bgp_peer(
                    (route.peer_ip, route.origin_router_id),
                    &mut peers,
                    &mut peer_map,
                );
                let nh_slot = intern_bgp_nh(route.next_hop, &mut next_hops, &mut nh_map);
                entries.push(PackedBgpEntry {
                    prefix: prefix_id,
                    attr: attr_id,
                    peer_nh: PackedBgpEntry::pack_peer_nh(peer_slot, nh_slot),
                });
            }
        }
        // Stable sort by PrefixId keeps SIMD prefix lookup intact while preserving
        // exact per-prefix candidate ranking order.
        entries.sort_by_key(|e| e.prefix);
        Self {
            entries: Arc::from(entries),
            shadowed_entries: Box::new([]),
            shadowed_entry_count: 0,
            local_overrides: Box::new([]),
            peers: peers.into_boxed_slice(),
            next_hops: next_hops.into_boxed_slice(),
        }
    }

    /// Packs a convergence-internal `BTreeMap<IpPrefix, ConvBgpRoute>` Loc-RIB directly into a
    /// [`PackedBgpTable`] without intermediate [`BgpRoute`] allocations.
    pub(crate) fn from_conv_bgp_loc_rib(
        routes: &BTreeMap<IpPrefix, crate::control_plane::ConvBgpRoute>,
        arena: &mut RouteArena,
    ) -> Self {
        let mut peers: Vec<(IpAddr, Ipv4Addr)> = Vec::new();
        let mut peer_map: FxHashMap<(IpAddr, Ipv4Addr), u16> = FxHashMap::default();
        let mut next_hops: Vec<IpAddr> = Vec::new();
        let mut nh_map: FxHashMap<IpAddr, u16> = FxHashMap::default();
        let mut attr_memo: FxHashMap<ConvAttrCacheKey, PathAttrId> = FxHashMap::default();
        let mut entries: Vec<PackedBgpEntry> = Vec::with_capacity(routes.len());

        for route in routes.values() {
            if !route.locally_originated {
                intern_bgp_peer(
                    (route.peer_ip, route.origin_router_id),
                    &mut peers,
                    &mut peer_map,
                );
                intern_bgp_nh(route.next_hop, &mut next_hops, &mut nh_map);
            }
        }

        for (&prefix, route) in routes {
            let prefix_id = arena.prefixes.intern(prefix);
            let attr_id = intern_conv_route_attr(route, arena, &mut attr_memo);
            let peer_slot = intern_bgp_peer(
                (route.peer_ip, route.origin_router_id),
                &mut peers,
                &mut peer_map,
            );
            let nh_slot = intern_bgp_nh(route.next_hop, &mut next_hops, &mut nh_map);
            entries.push(PackedBgpEntry {
                prefix: prefix_id,
                attr: attr_id,
                peer_nh: PackedBgpEntry::pack_peer_nh(peer_slot, nh_slot),
            });
        }
        entries.sort_unstable();
        Self {
            entries: Arc::from(entries),
            shadowed_entries: Box::new([]),
            shadowed_entry_count: 0,
            local_overrides: Box::new([]),
            peers: peers.into_boxed_slice(),
            next_hops: next_hops.into_boxed_slice(),
        }
    }

    /// Packs a convergence-internal multi-route `BTreeMap<IpPrefix, Vec<ConvBgpRoute>>` directly
    /// into a [`PackedBgpTable`], preserving exact per-prefix route rank order via a stable sort
    /// on [`PrefixId`].
    pub(crate) fn from_conv_bgp_multi_rib(
        routes: &BTreeMap<IpPrefix, Vec<crate::control_plane::ConvBgpRoute>>,
        arena: &mut RouteArena,
    ) -> Self {
        let mut peers: Vec<(IpAddr, Ipv4Addr)> = Vec::new();
        let mut peer_map: FxHashMap<(IpAddr, Ipv4Addr), u16> = FxHashMap::default();
        let mut next_hops: Vec<IpAddr> = Vec::new();
        let mut nh_map: FxHashMap<IpAddr, u16> = FxHashMap::default();
        let mut attr_memo: FxHashMap<ConvAttrCacheKey, PathAttrId> = FxHashMap::default();
        let total_routes: usize = routes.values().map(Vec::len).sum();
        let mut entries: Vec<PackedBgpEntry> = Vec::with_capacity(total_routes);

        for route_list in routes.values() {
            for route in route_list {
                if !route.locally_originated {
                    intern_bgp_peer(
                        (route.peer_ip, route.origin_router_id),
                        &mut peers,
                        &mut peer_map,
                    );
                    intern_bgp_nh(route.next_hop, &mut next_hops, &mut nh_map);
                }
            }
        }

        for (&prefix, route_list) in routes {
            let prefix_id = arena.prefixes.intern(prefix);
            for route in route_list {
                let attr_id = intern_conv_route_attr(route, arena, &mut attr_memo);
                let peer_slot = intern_bgp_peer(
                    (route.peer_ip, route.origin_router_id),
                    &mut peers,
                    &mut peer_map,
                );
                let nh_slot = intern_bgp_nh(route.next_hop, &mut next_hops, &mut nh_map);
                entries.push(PackedBgpEntry {
                    prefix: prefix_id,
                    attr: attr_id,
                    peer_nh: PackedBgpEntry::pack_peer_nh(peer_slot, nh_slot),
                });
            }
        }
        entries.sort_by_key(|e| e.prefix);
        Self {
            entries: Arc::from(entries),
            shadowed_entries: Box::new([]),
            shadowed_entry_count: 0,
            local_overrides: Box::new([]),
            peers: peers.into_boxed_slice(),
            next_hops: next_hops.into_boxed_slice(),
        }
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
        let shadowed = &self.shadowed_entries;
        let mut si = 0usize;
        self.entries
            .iter()
            .filter(move |e| {
                while si < shadowed.len() && shadowed[si] < e.prefix {
                    si += 1;
                }
                !(si < shadowed.len() && shadowed[si] == e.prefix)
            })
            .chain(self.local_overrides.iter())
    }

    /// Returns the device-local BGP next-hop IP table indexed by `entry.nh_slot()`.
    #[must_use]
    pub(crate) fn next_hops(&self) -> &[IpAddr] {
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
        if !self.local_overrides.is_empty() {
            let local_hits = lookup_bgp_prefix_in_sorted(&self.local_overrides, prefix_id);
            if !local_hits.is_empty() {
                return local_hits;
            }
        }
        if self.is_entry_shadowed(prefix_id) {
            return &[];
        }
        lookup_bgp_prefix_in_sorted(&self.entries, prefix_id)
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

type ConvAttrCacheKey = (u32, u32, u32, BgpOrigin, bool, bool, Option<u32>, usize);

fn intern_conv_route_attr(
    route: &crate::control_plane::ConvBgpRoute,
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

fn intern_iface<'a>(
    name: &'a str,
    ifaces: &mut Vec<String>,
    map: &mut FxHashMap<&'a str, IfaceOrdinal>,
) -> IfaceOrdinal {
    *map.entry(name).or_insert_with(|| {
        let ord = IfaceOrdinal(u16::try_from(ifaces.len()).unwrap_or_else(|_| unreachable!()));
        ifaces.push(name.to_string());
        ord
    })
}

fn intern_neighbor(
    ip: IpAddr,
    neighbors: &mut Vec<IpAddr>,
    map: &mut FxHashMap<IpAddr, NeighborSlot>,
) -> NeighborSlot {
    *map.entry(ip).or_insert_with(|| {
        let slot = NeighborSlot(u16::try_from(neighbors.len()).unwrap_or_else(|_| unreachable!()));
        neighbors.push(ip);
        slot
    })
}

fn intern_vrf<'a>(
    vrf: &'a str,
    vrfs: &mut Vec<String>,
    map: &mut FxHashMap<&'a str, VrfId>,
) -> VrfId {
    *map.entry(vrf).or_insert_with(|| {
        let id = VrfId(u16::try_from(vrfs.len()).unwrap_or_else(|_| unreachable!()));
        vrfs.push(vrf.to_string());
        id
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use hier_config_ir::{DEFAULT_VRF, Ipv4Prefix};

    fn v4(a: u8, b: u8, c: u8, d: u8, len: u8) -> IpPrefix {
        IpPrefix::V4(Ipv4Prefix::new(Ipv4Addr::new(a, b, c, d), len).expect("valid v4 prefix"))
    }

    fn build_symmetric_leaf_rib(
        local_lan: IpPrefix,
        loopback: IpPrefix,
        uplink_subnet: IpPrefix,
        spine_ip: Ipv4Addr,
        extra_remote: Option<IpPrefix>,
    ) -> VrfRib {
        let mut routes: BTreeMap<IpPrefix, Vec<RibRoute>> = BTreeMap::new();
        for (pfx, iface) in [
            (local_lan, "Ethernet2"),
            (loopback, "Loopback0"),
            (uplink_subnet, "Ethernet1"),
        ] {
            routes.insert(
                pfx,
                vec![RibRoute {
                    prefix: pfx,
                    protocol: RouteProtocol::Connected,
                    admin_distance: 0,
                    metric: 0,
                    next_hop: RibNextHop::Connected {
                        interface: iface.to_string(),
                    },
                    tag: None,
                }],
            );
        }

        for i in 0u8..16 {
            let pfx = v4(10, 10, i, 0, 24);
            routes.insert(
                pfx,
                vec![RibRoute {
                    prefix: pfx,
                    protocol: RouteProtocol::Ospf,
                    admin_distance: 110,
                    metric: u32::from(i) * 10 + 20,
                    next_hop: RibNextHop::InterfaceAndIp {
                        interface: "Ethernet1".to_string(),
                        address: IpAddr::V4(spine_ip),
                    },
                    tag: None,
                }],
            );
        }

        // Overflow metric + tag entry
        let tagged = v4(172, 16, 0, 0, 16);
        routes.insert(
            tagged,
            vec![RibRoute {
                prefix: tagged,
                protocol: RouteProtocol::Ebgp,
                admin_distance: 20,
                metric: 50_000,
                next_hop: RibNextHop::InterfaceAndIp {
                    interface: "Ethernet1".to_string(),
                    address: IpAddr::V4(spine_ip),
                },
                tag: Some(42),
            }],
        );

        // Discard route
        let null_pfx = v4(192, 0, 2, 0, 24);
        routes.insert(
            null_pfx,
            vec![RibRoute {
                prefix: null_pfx,
                protocol: RouteProtocol::Static,
                admin_distance: 1,
                metric: 0,
                next_hop: RibNextHop::Discard,
                tag: None,
            }],
        );

        if let Some(pfx) = extra_remote {
            routes.insert(
                pfx,
                vec![RibRoute {
                    prefix: pfx,
                    protocol: RouteProtocol::Ospf,
                    admin_distance: 110,
                    metric: 30,
                    next_hop: RibNextHop::InterfaceAndIp {
                        interface: "Ethernet1".to_string(),
                        address: IpAddr::V4(spine_ip),
                    },
                    tag: None,
                }],
            );
        }

        VrfRib::from_routes_map(DEFAULT_VRF, routes)
    }

    #[test]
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
        assert!(packed1.next_vrfs().is_empty());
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
        let mut loc1 = BTreeMap::new();
        let mut loc2 = BTreeMap::new();
        for i in 0u8..8 {
            let pfx = v4(10, 20, i, 0, 24);
            let comms = BTreeSet::from(["65000:100".to_string(), "no-export".to_string()]);
            loc1.insert(
                pfx,
                BgpRoute {
                    prefix: pfx,
                    next_hop: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
                    is_ebgp: true,
                    weight: 0,
                    local_preference: 100,
                    as_path: vec![65001, 65002],
                    confed_as_path: Vec::new(),
                    origin: BgpOrigin::Igp,
                    med: 10,
                    communities: comms.clone(),
                    tag: None,
                    origin_router_id: Ipv4Addr::new(192, 0, 2, 10),
                    peer_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
                    locally_originated: false,
                    aggregator: None,
                    color: None,
                    color2: None,
                },
            );
            loc2.insert(
                pfx,
                BgpRoute {
                    prefix: pfx,
                    next_hop: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 5)),
                    is_ebgp: true,
                    weight: 0,
                    local_preference: 100,
                    as_path: vec![65001, 65002],
                    confed_as_path: Vec::new(),
                    origin: BgpOrigin::Igp,
                    med: 10,
                    communities: comms,
                    tag: None,
                    origin_router_id: Ipv4Addr::new(192, 0, 2, 20),
                    peer_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 5)),
                    locally_originated: false,
                    aggregator: None,
                    color: None,
                    color2: None,
                },
            );
        }

        let mut loc3 = loc1.clone();
        let extra = v4(203, 0, 113, 0, 24);
        loc3.insert(
            extra,
            BgpRoute {
                prefix: extra,
                next_hop: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
                is_ebgp: true,
                weight: 0,
                local_preference: 150,
                as_path: vec![65001],
                confed_as_path: Vec::new(),
                origin: BgpOrigin::Igp,
                med: 0,
                communities: BTreeSet::new(),
                tag: None,
                origin_router_id: Ipv4Addr::new(192, 0, 2, 10),
                peer_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
                locally_originated: false,
                aggregator: None,
                color: None,
                color2: None,
            },
        );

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
        let mut loc = BTreeMap::new();
        for i in 0u8..4 {
            let pfx = v4(10, 30, i, 0, 24);
            loc.insert(
                pfx,
                BgpRoute {
                    prefix: pfx,
                    next_hop: IpAddr::V4(Ipv4Addr::new(198, 51, 100, peer_octet)),
                    is_ebgp: true,
                    weight: 0,
                    local_preference: 100,
                    as_path: vec![65001],
                    confed_as_path: Vec::new(),
                    origin: BgpOrigin::Igp,
                    med: 0,
                    communities: BTreeSet::from(["65000:200".to_string()]),
                    tag: None,
                    origin_router_id: Ipv4Addr::new(192, 0, 2, router_id_octet),
                    peer_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, peer_octet)),
                    locally_originated: false,
                    aggregator: None,
                    color: None,
                    color2: None,
                },
            );
        }
        loc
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
        let mut packed1 = PackedVrfRib::from_vrf_rib(&rib1, &mut arena);
        let mut packed2 = PackedVrfRib::from_vrf_rib(&rib2, &mut arena);
        cache.intern_rib(&mut packed1);
        cache.intern_rib(&mut packed2);
        assert!(Arc::ptr_eq(
            packed1.shared_remote(),
            packed2.shared_remote()
        ));
        assert_eq!(cache.unique_rib_count(), 1);

        drop(packed1);
        assert_eq!(cache.unique_rib_count(), 1);
        drop(packed2);
        assert_eq!(cache.unique_rib_count(), 0);

        let mut packed3 = PackedVrfRib::from_vrf_rib(&rib1, &mut arena);
        cache.intern_rib(&mut packed3);
        assert_eq!(cache.unique_rib_count(), 1);
        drop(packed3);
        assert_eq!(cache.unique_rib_count(), 0);
        cache.prune_dead();
        assert!(cache.rib_buckets.is_empty());

        // PackedBgpTable deduplication and release on drop.
        let loc1 = build_test_bgp_loc_rib(1, 10);
        let loc2 = build_test_bgp_loc_rib(5, 20);
        let mut bgp1 = PackedBgpTable::from_bgp_loc_rib(&loc1, &mut arena);
        let mut bgp2 = PackedBgpTable::from_bgp_loc_rib(&loc2, &mut arena);
        cache.intern_bgp(&mut bgp1);
        cache.intern_bgp(&mut bgp2);
        assert!(Arc::ptr_eq(bgp1.entries(), bgp2.entries()));
        assert_eq!(cache.unique_bgp_count(), 1);

        drop(bgp1);
        assert_eq!(cache.unique_bgp_count(), 1);
        drop(bgp2);
        assert_eq!(cache.unique_bgp_count(), 0);

        let mut bgp3 = PackedBgpTable::from_bgp_loc_rib(&loc1, &mut arena);
        cache.intern_bgp(&mut bgp3);
        assert_eq!(cache.unique_bgp_count(), 1);
        drop(bgp3);
        assert_eq!(cache.unique_bgp_count(), 0);
        cache.prune_dead();
        assert!(cache.bgp_buckets.is_empty());
        assert!(cache.rib_sample_index.is_empty());
        assert!(cache.bgp_sample_index.is_empty());
    }

    fn build_sibling_leaf_rib(leaf: u8, leaf_count: u8, extra_remote: Option<IpPrefix>) -> VrfRib {
        let spine_ip = Ipv4Addr::new(198, 51, 100, leaf.wrapping_mul(2).wrapping_add(1));
        let mut routes: BTreeMap<IpPrefix, Vec<RibRoute>> = BTreeMap::new();
        for (pfx, iface) in [
            (v4(10, 1, leaf, 0, 24), "Ethernet2"),
            (v4(192, 0, 2, leaf, 32), "Loopback0"),
            (v4(198, 51, 100, leaf.wrapping_mul(2), 31), "Ethernet1"),
        ] {
            routes.insert(
                pfx,
                vec![RibRoute {
                    prefix: pfx,
                    protocol: RouteProtocol::Connected,
                    admin_distance: 0,
                    metric: 0,
                    next_hop: RibNextHop::Connected {
                        interface: iface.to_string(),
                    },
                    tag: None,
                }],
            );
        }
        for s in 0u8..10 {
            let spfx = v4(10, 2, leaf, s * 16, 28);
            routes.insert(
                spfx,
                vec![RibRoute {
                    prefix: spfx,
                    protocol: RouteProtocol::Static,
                    admin_distance: 1,
                    metric: 0,
                    next_hop: RibNextHop::Discard,
                    tag: None,
                }],
            );
        }
        for peer in 0..leaf_count {
            if peer == leaf {
                continue;
            }
            let pfx = v4(10, 1, peer, 0, 24);
            routes.insert(
                pfx,
                vec![RibRoute {
                    prefix: pfx,
                    protocol: RouteProtocol::Ebgp,
                    admin_distance: 20,
                    metric: 0,
                    next_hop: RibNextHop::InterfaceAndIp {
                        interface: "Ethernet1".to_string(),
                        address: IpAddr::V4(spine_ip),
                    },
                    tag: None,
                }],
            );
        }
        for r in 0u8..80 {
            let pfx = v4(172, 16, r, 0, 24);
            routes.insert(
                pfx,
                vec![RibRoute {
                    prefix: pfx,
                    protocol: RouteProtocol::Ospf,
                    admin_distance: 110,
                    metric: 20 + u32::from(r),
                    next_hop: RibNextHop::InterfaceAndIp {
                        interface: "Ethernet1".to_string(),
                        address: IpAddr::V4(spine_ip),
                    },
                    tag: None,
                }],
            );
        }
        if let Some(pfx) = extra_remote {
            routes.insert(
                pfx,
                vec![RibRoute {
                    prefix: pfx,
                    protocol: RouteProtocol::Ospf,
                    admin_distance: 110,
                    metric: 50,
                    next_hop: RibNextHop::InterfaceAndIp {
                        interface: "Ethernet1".to_string(),
                        address: IpAddr::V4(spine_ip),
                    },
                    tag: None,
                }],
            );
        }
        VrfRib::from_routes_map(DEFAULT_VRF, routes)
    }

    #[test]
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
        let mut loc: BTreeMap<IpPrefix, BgpRoute> = BTreeMap::new();
        for peer in 0..leaf_count {
            let pfx = v4(10, 20, peer, 0, 24);
            let is_self = peer == leaf;
            loc.insert(
                pfx,
                BgpRoute {
                    prefix: pfx,
                    next_hop: if is_self {
                        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
                    } else {
                        spine_ip
                    },
                    is_ebgp: !is_self,
                    weight: if is_self { 32768 } else { 0 },
                    local_preference: 100,
                    as_path: if is_self { vec![] } else { vec![65000, 65100] },
                    confed_as_path: Vec::new(),
                    origin: BgpOrigin::Igp,
                    med: 0,
                    communities: BTreeSet::from(["65000:100".to_string()]),
                    tag: None,
                    origin_router_id: router_id,
                    peer_ip: if is_self {
                        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
                    } else {
                        spine_ip
                    },
                    locally_originated: is_self,
                    aggregator: None,
                    color: None,
                    color2: None,
                },
            );
        }
        if let Some(pfx) = extra_remote {
            loc.insert(
                pfx,
                BgpRoute {
                    prefix: pfx,
                    next_hop: spine_ip,
                    is_ebgp: true,
                    weight: 0,
                    local_preference: 100,
                    as_path: vec![65000],
                    confed_as_path: Vec::new(),
                    origin: BgpOrigin::Igp,
                    med: 5,
                    communities: BTreeSet::new(),
                    tag: None,
                    origin_router_id: router_id,
                    peer_ip: spine_ip,
                    locally_originated: false,
                    aggregator: None,
                    color: None,
                    color2: None,
                },
            );
        }
        loc
    }

    #[test]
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
}
