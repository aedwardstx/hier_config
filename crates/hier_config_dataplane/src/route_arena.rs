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
}

impl PrefixArena {
    /// Creates an empty [`PrefixArena`].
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

    /// Looks up an existing [`PrefixId`] for `prefix` without inserting.
    #[must_use]
    pub fn lookup(&self, prefix: IpPrefix) -> Option<PrefixId> {
        let canon = canonical_prefix(prefix);
        let mut cursor = Some(self);
        while let Some(layer) = cursor {
            if let Some(&id) = layer.index.get(&canon) {
                return Some(id);
            }
            cursor = layer.parent.as_deref();
        }
        None
    }

    /// Interns `prefix` (canonicalized) and returns its stable [`PrefixId`].
    pub fn intern(&mut self, prefix: IpPrefix) -> PrefixId {
        let canon = canonical_prefix(prefix);
        if let Some(id) = self.lookup(canon) {
            return id;
        }
        let id = PrefixId(u32::try_from(self.len()).unwrap_or_else(|_| unreachable!()));
        self.entries.push(canon);
        self.index.insert(canon, id);
        id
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

/// Deterministic 128-bit FNV-1a-based structural hash (two independent 64-bit lanes).
#[derive(Debug, Clone, Copy)]
struct Hasher128 {
    lo: u64,
    hi: u64,
}

impl Hasher128 {
    const fn new() -> Self {
        Self {
            lo: 0xcbf2_9ce4_8422_2325,
            hi: 0x8422_2325_cbf2_9ce4,
        }
    }

    const fn write_u64(&mut self, v: u64) {
        self.lo ^= v;
        self.lo = self.lo.wrapping_mul(0x0000_0100_0000_01b3);
        self.hi ^= v.rotate_left(31) ^ 0x9e37_79b9_7f4a_7c15;
        self.hi = self.hi.wrapping_mul(0x0000_0100_0000_01b3);
    }

    const fn finish(self) -> u128 {
        ((self.hi as u128) << 64) | (self.lo as u128)
    }
}

fn hash_packed_rib_entries(entries: &[PackedRibEntry]) -> u128 {
    let mut h = Hasher128::new();
    h.write_u64(entries.len() as u64);
    for e in entries {
        h.write_u64((u64::from(e.prefix.0) << 32) | u64::from(e.nh_group.0));
        h.write_u64((u64::from(e.proto_ad) << 16) | u64::from(e.metric_slot));
    }
    h.finish()
}

fn hash_packed_bgp_entries(entries: &[PackedBgpEntry]) -> u128 {
    let mut h = Hasher128::new();
    h.write_u64(entries.len() as u64);
    for e in entries {
        h.write_u64((u64::from(e.prefix.0) << 32) | u64::from(e.attr.0));
        h.write_u64(u64::from(e.peer_nh));
    }
    h.finish()
}

/// Content-addressing cache deduplicating structurally identical remote [`PackedRibEntry`]
/// slices across [`PackedVrfRib`]s and identical [`PackedBgpEntry`] slices across
/// [`PackedBgpTable`]s using a deterministic 128-bit hash + full slice equality verification.
///
/// Entries are held via [`Weak`] references so superseded slices are released as soon as all
/// owning tables are dropped rather than being pinned in memory by the cache.
#[derive(Debug, Default)]
pub struct SharedRibCache {
    rib_buckets: FxHashMap<u128, Vec<Weak<[PackedRibEntry]>>>,
    bgp_buckets: FxHashMap<u128, Vec<Weak<[PackedBgpEntry]>>>,
}

impl SharedRibCache {
    /// Creates an empty [`SharedRibCache`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Deduplicates `rib`'s `shared_remote` entry slice against previously interned remote
    /// RIB slices, replacing it with a shared [`Arc`] handle when structurally identical.
    pub fn intern_rib(&mut self, rib: &mut PackedVrfRib) {
        let hash = hash_packed_rib_entries(&rib.shared_remote);
        let bucket = self.rib_buckets.entry(hash).or_default();
        let mut idx = 0;
        while idx < bucket.len() {
            if let Some(upgraded) = bucket[idx].upgrade() {
                if upgraded.as_ref() == rib.shared_remote.as_ref() {
                    rib.shared_remote = upgraded;
                    return;
                }
                idx += 1;
            } else {
                bucket.swap_remove(idx);
            }
        }
        bucket.push(Arc::downgrade(&rib.shared_remote));
    }

    /// Deduplicates `table`'s [`PackedBgpEntry`] slice against previously interned BGP
    /// tables, replacing it with a shared [`Arc`] handle when structurally identical.
    pub fn intern_bgp(&mut self, table: &mut PackedBgpTable) {
        let hash = hash_packed_bgp_entries(&table.entries);
        let bucket = self.bgp_buckets.entry(hash).or_default();
        let mut idx = 0;
        while idx < bucket.len() {
            if let Some(upgraded) = bucket[idx].upgrade() {
                if upgraded.as_ref() == table.entries.as_ref() {
                    table.entries = upgraded;
                    return;
                }
                idx += 1;
            } else {
                bucket.swap_remove(idx);
            }
        }
        bucket.push(Arc::downgrade(&table.entries));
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
    }
}

fn is_local_prefix(routes: &[RibRoute]) -> bool {
    routes.iter().any(|r| {
        r.protocol == RouteProtocol::Connected || matches!(r.next_hop, RibNextHop::Connected { .. })
    })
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

/// Compact arena-backed representation of a [`VrfRib`] using `12 B` [`PackedRibEntry`] slices.
///
/// Entries are split into a shareable `shared_remote` slice (non-Connected routes, internable
/// across symmetric routers via [`SharedRibCache::intern_rib`]) and a per-device
/// `local_entries` slice (Connected routes and any prefixes containing a Connected route).
/// The two slices have disjoint [`PrefixId`] sets and are each sorted by [`PackedRibEntry`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackedVrfRib {
    vrf: String,
    shared_remote: Arc<[PackedRibEntry]>,
    local_entries: Box<[PackedRibEntry]>,
    ifaces: Box<[String]>,
    neighbors: Box<[IpAddr]>,
    next_vrfs: Box<[String]>,
    metric_tag_overflow: Box<[(u32, Option<u32>)]>,
}

impl PackedVrfRib {
    /// Packs `rib` into a [`PackedVrfRib`] by interning prefixes and relative next-hop groups
    /// into `arena`.
    ///
    /// Remote (non-Connected) prefixes are interned before local (Connected) prefixes so that
    /// device-relative interface, neighbor, VRF, and metric-overflow ordinals in
    /// `shared_remote` are invariant to local Connected subnets and can be structurally shared
    /// via [`SharedRibCache::intern_rib`].
    pub fn from_vrf_rib(rib: &VrfRib, arena: &mut RouteArena) -> Self {
        let mut ifaces: Vec<String> = Vec::new();
        let mut iface_map: FxHashMap<&str, IfaceOrdinal> = FxHashMap::default();
        let mut neighbors: Vec<IpAddr> = Vec::new();
        let mut neighbor_map: FxHashMap<IpAddr, NeighborSlot> = FxHashMap::default();
        let mut next_vrfs: Vec<String> = Vec::new();
        let mut vrf_map: FxHashMap<&str, VrfId> = FxHashMap::default();
        let mut overflow: Vec<(u32, Option<u32>)> = Vec::new();
        let mut overflow_map: FxHashMap<(u32, Option<u32>), u16> = FxHashMap::default();

        let mut remote_entries: Vec<PackedRibEntry> = Vec::with_capacity(rib.len());
        let mut local_entries: Vec<PackedRibEntry> = Vec::new();

        // Pass 1: pack remote (non-Connected) prefixes so their device-relative slot
        // ordinals are completely independent of local Connected prefixes.
        for (&prefix, routes) in rib.routes() {
            if is_local_prefix(routes) {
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

        // Pass 2: pack local (Connected) prefixes.
        for (&prefix, routes) in rib.routes() {
            if !is_local_prefix(routes) {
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

        remote_entries.sort_unstable();
        local_entries.sort_unstable();
        Self {
            vrf: rib.vrf().to_string(),
            shared_remote: Arc::from(remote_entries),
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
        remote_entries.sort_unstable();
        local_entries.sort_unstable();
        Self {
            vrf,
            shared_remote: Arc::from(remote_entries),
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

    /// Returns the device-local sorted `12 B` Connected [`PackedRibEntry`] slice.
    #[must_use]
    pub fn local_entries(&self) -> &[PackedRibEntry] {
        &self.local_entries
    }

    /// Returns both `(shared_remote, local_entries)` slices without allocation.
    #[must_use]
    pub fn entries_slices(&self) -> (&[PackedRibEntry], &[PackedRibEntry]) {
        (&self.shared_remote, &self.local_entries)
    }

    /// Iterates over all packed entries (remote followed by local).
    pub fn iter(&self) -> impl Iterator<Item = &PackedRibEntry> {
        self.shared_remote.iter().chain(self.local_entries.iter())
    }

    /// Returns the total number of packed entries (remote + local).
    #[must_use]
    pub fn len(&self) -> usize {
        self.shared_remote.len() + self.local_entries.len()
    }

    /// Returns `true` if empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.shared_remote.is_empty() && self.local_entries.is_empty()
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

    /// Returns the byte size of the packed entry tables and device-local binding tables.
    #[must_use]
    pub fn packed_bytes(&self) -> usize {
        let iface_bytes: usize = self.ifaces.iter().map(String::len).sum();
        let vrf_bytes: usize = self.next_vrfs.iter().map(String::len).sum();
        (self.shared_remote.len() + self.local_entries.len()) * size_of::<PackedRibEntry>()
            + self.ifaces.len() * size_of::<String>()
            + iface_bytes
            + self.neighbors.len() * size_of::<IpAddr>()
            + self.next_vrfs.len() * size_of::<String>()
            + vrf_bytes
            + self.metric_tag_overflow.len() * size_of::<(u32, Option<u32>)>()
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
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackedBgpTable {
    entries: Arc<[PackedBgpEntry]>,
    peers: Box<[(IpAddr, Ipv4Addr)]>,
    next_hops: Box<[IpAddr]>,
}

impl PackedBgpTable {
    /// Packs a `BTreeMap<IpPrefix, BgpRoute>` Loc-RIB into a [`PackedBgpTable`].
    pub fn from_bgp_loc_rib(routes: &BTreeMap<IpPrefix, BgpRoute>, arena: &mut RouteArena) -> Self {
        let mut peers: Vec<(IpAddr, Ipv4Addr)> = Vec::new();
        let mut peer_map: FxHashMap<(IpAddr, Ipv4Addr), u16> = FxHashMap::default();
        let mut next_hops: Vec<IpAddr> = Vec::new();
        let mut nh_map: FxHashMap<IpAddr, u16> = FxHashMap::default();
        let mut entries: Vec<PackedBgpEntry> = Vec::with_capacity(routes.len());

        for (&prefix, route) in routes {
            let prefix_id = arena.prefixes.intern(prefix);
            let attr_id = arena.path_attrs.intern_from_bgp_route(route);
            let peer_slot = *peer_map
                .entry((route.peer_ip, route.origin_router_id))
                .or_insert_with(|| {
                    let idx = u16::try_from(peers.len()).unwrap_or_else(|_| unreachable!());
                    peers.push((route.peer_ip, route.origin_router_id));
                    idx
                });
            let nh_slot = *nh_map.entry(route.next_hop).or_insert_with(|| {
                let idx = u16::try_from(next_hops.len()).unwrap_or_else(|_| unreachable!());
                next_hops.push(route.next_hop);
                idx
            });
            entries.push(PackedBgpEntry {
                prefix: prefix_id,
                attr: attr_id,
                peer_nh: PackedBgpEntry::pack_peer_nh(peer_slot, nh_slot),
            });
        }
        entries.sort_unstable();
        Self {
            entries: Arc::from(entries),
            peers: peers.into_boxed_slice(),
            next_hops: next_hops.into_boxed_slice(),
        }
    }

    /// Reconstructs the `BTreeMap<IpPrefix, BgpRoute>` Loc-RIB using `arena`.
    #[must_use]
    pub fn to_bgp_loc_rib(&self, arena: &RouteArena) -> BTreeMap<IpPrefix, BgpRoute> {
        let mut out = BTreeMap::new();
        for entry in self.entries.iter() {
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

        for (&prefix, route_list) in routes {
            let prefix_id = arena.prefixes.intern(prefix);
            for route in route_list {
                let attr_id = arena.path_attrs.intern_from_bgp_route(route);
                let peer_slot = *peer_map
                    .entry((route.peer_ip, route.origin_router_id))
                    .or_insert_with(|| {
                        let idx = u16::try_from(peers.len()).unwrap_or_else(|_| unreachable!());
                        peers.push((route.peer_ip, route.origin_router_id));
                        idx
                    });
                let nh_slot = *nh_map.entry(route.next_hop).or_insert_with(|| {
                    let idx = u16::try_from(next_hops.len()).unwrap_or_else(|_| unreachable!());
                    next_hops.push(route.next_hop);
                    idx
                });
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

        for (&prefix, route) in routes {
            let prefix_id = arena.prefixes.intern(prefix);
            let attr_id = intern_conv_route_attr(route, arena, &mut attr_memo);
            let peer_slot = *peer_map
                .entry((route.peer_ip, route.origin_router_id))
                .or_insert_with(|| {
                    let idx = u16::try_from(peers.len()).unwrap_or_else(|_| unreachable!());
                    peers.push((route.peer_ip, route.origin_router_id));
                    idx
                });
            let nh_slot = *nh_map.entry(route.next_hop).or_insert_with(|| {
                let idx = u16::try_from(next_hops.len()).unwrap_or_else(|_| unreachable!());
                next_hops.push(route.next_hop);
                idx
            });
            entries.push(PackedBgpEntry {
                prefix: prefix_id,
                attr: attr_id,
                peer_nh: PackedBgpEntry::pack_peer_nh(peer_slot, nh_slot),
            });
        }
        entries.sort_unstable();
        Self {
            entries: Arc::from(entries),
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

        for (&prefix, route_list) in routes {
            let prefix_id = arena.prefixes.intern(prefix);
            for route in route_list {
                let attr_id = intern_conv_route_attr(route, arena, &mut attr_memo);
                let peer_slot = *peer_map
                    .entry((route.peer_ip, route.origin_router_id))
                    .or_insert_with(|| {
                        let idx = u16::try_from(peers.len()).unwrap_or_else(|_| unreachable!());
                        peers.push((route.peer_ip, route.origin_router_id));
                        idx
                    });
                let nh_slot = *nh_map.entry(route.next_hop).or_insert_with(|| {
                    let idx = u16::try_from(next_hops.len()).unwrap_or_else(|_| unreachable!());
                    next_hops.push(route.next_hop);
                    idx
                });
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
            peers: peers.into_boxed_slice(),
            next_hops: next_hops.into_boxed_slice(),
        }
    }

    /// Reconstructs a `BTreeMap<IpPrefix, Vec<BgpRoute>>` using `arena`, preserving the
    /// exact per-prefix route order stored in this table.
    #[must_use]
    pub fn to_bgp_multi_rib(&self, arena: &RouteArena) -> BTreeMap<IpPrefix, Vec<BgpRoute>> {
        let mut out: BTreeMap<IpPrefix, Vec<BgpRoute>> = BTreeMap::new();
        for entry in self.entries.iter() {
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
        for &entry in self.entries.iter() {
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
            },
        ))
    }

    /// Returns the sorted `12 B` [`PackedBgpEntry`] slice.
    #[must_use]
    pub const fn entries(&self) -> &Arc<[PackedBgpEntry]> {
        &self.entries
    }

    /// Returns the device-local BGP next-hop IP table indexed by `entry.nh_slot()`.
    #[must_use]
    pub(crate) fn next_hops(&self) -> &[IpAddr] {
        &self.next_hops
    }

    /// Returns the number of packed BGP routes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Looks up all [`PackedBgpEntry`] records matching `prefix_id` using
    /// branchless 8-ary `u32x8` SIMD search over the sorted entry table.
    #[must_use]
    pub fn lookup_prefix_id(&self, prefix_id: PrefixId) -> &[PackedBgpEntry] {
        let start =
            hier_config_simd::partition_point_u32_key_simd(&self.entries, prefix_id.0, |entry| {
                entry.prefix.0
            });
        if start >= self.entries.len() || self.entries[start].prefix != prefix_id {
            return &[];
        }
        let mut end = start + 1;
        while end < self.entries.len() && self.entries[end].prefix == prefix_id {
            end += 1;
        }
        &self.entries[start..end]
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

    /// Returns the byte footprint of the packed BGP entries and local tables.
    #[must_use]
    pub fn packed_bytes(&self) -> usize {
        self.entries.len() * size_of::<PackedBgpEntry>()
            + self.peers.len() * size_of::<(IpAddr, Ipv4Addr)>()
            + self.next_hops.len() * size_of::<IpAddr>()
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
                    protocol: RouteProtocol::Static,
                    admin_distance: 1,
                    metric: 0,
                    next_hop: RibNextHop::Discard,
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
        assert_eq!(packed1.local_entries().len(), 3);
        assert_eq!(packed2.local_entries().len(), 3);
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
    }
}
