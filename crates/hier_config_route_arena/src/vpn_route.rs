//! Wire-native 8-byte RFC 4364/4659 Route Distinguishers ([`RouteDistinguisher`]),
//! Route Targets ([`RouteTarget`]), and `16 B/route` packed MP-BGP `VPNv4`, `VPNv6`, and
//! EVPN Type-5 route tables ([`PackedVpnBgpEntry`], [`PackedVpnTable`]).
//!
//! Because [`PrefixId`] in [`RouteArena`] already interns both IPv4 and IPv6 prefixes
//! into a `u32`, `VPNv4` and `VPNv6` routes share the exact same `16 B` packed entry layout
//! (`+4 B` over unicast [`PackedBgpEntry`](crate::route_arena::PackedBgpEntry) to carry
//! the 20-bit MPLS VPN label and interned Route Distinguisher handle).

use std::fmt;
use std::mem::size_of;
use std::net::{IpAddr, Ipv4Addr};

use hier_config_ir::{EvpnType5Route, IpPrefix};
use rustc_hash::FxHashMap;
use serde::{Deserialize, Serialize};

use crate::route_arena::{BgpPathAttrs, PathAttrId, PrefixId, RouteArena};

/// Wire-native 8-byte RFC 4364 / RFC 4659 Route Distinguisher (`0` heap allocations).
///
/// Encoding mirrors the 64-bit BGP wire format:
/// - **Type 0** (`type = 0x0000`): 2-byte ASN (`bits 32..48`) + 4-byte assigned number (`bits 0..32`).
/// - **Type 1** (`type = 0x0001`): 4-byte IPv4 address (`bits 16..48`) + 2-byte assigned number (`bits 0..16`).
/// - **Type 2** (`type = 0x0002`): 4-byte ASN (`bits 16..48`) + 2-byte assigned number (`bits 0..16`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct RouteDistinguisher(pub u64);

impl RouteDistinguisher {
    /// Constructs a Type 0 RD (`2-byte ASN : 4-byte number`).
    #[must_use]
    pub const fn type0(asn: u16, num: u32) -> Self {
        Self(((asn as u64) << 32) | (num as u64))
    }

    /// Constructs a Type 1 RD (`IPv4 : 2-byte number`).
    #[must_use]
    pub const fn type1(addr: Ipv4Addr, num: u16) -> Self {
        let ip_bits = u32::from_be_bytes(addr.octets()) as u64;
        Self((1u64 << 48) | (ip_bits << 16) | (num as u64))
    }

    /// Constructs a Type 2 RD (`4-byte ASN : 2-byte number`).
    #[must_use]
    pub const fn type2(asn: u32, num: u16) -> Self {
        Self((2u64 << 48) | ((asn as u64) << 16) | (num as u64))
    }

    /// Parses canonical `<admin>:<assigned>` RD strings (Type 0, Type 1, or Type 2).
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        let (admin, assigned) = raw.trim().split_once(':')?;
        if let Ok(ip) = admin.parse::<Ipv4Addr>() {
            let num: u16 = assigned.parse().ok()?;
            return Some(Self::type1(ip, num));
        }
        let asn: u32 = admin.parse().ok()?;
        if let Ok(asn16) = u16::try_from(asn)
            && let Ok(num32) = assigned.parse::<u32>()
        {
            return Some(Self::type0(asn16, num32));
        }
        let num16: u16 = assigned.parse().ok()?;
        Some(Self::type2(asn, num16))
    }
}

impl fmt::Display for RouteDistinguisher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let rd_type = (self.0 >> 48) & 0xFFFF;
        match rd_type {
            0 => {
                let asn = (self.0 >> 32) & 0xFFFF;
                let num = self.0 & 0xFFFF_FFFF;
                write!(f, "{asn}:{num}")
            }
            1 => {
                let ip_bits = u32::try_from((self.0 >> 16) & 0xFFFF_FFFF).unwrap_or(0);
                let num = self.0 & 0xFFFF;
                write!(f, "{}:{num}", Ipv4Addr::from(ip_bits))
            }
            2 => {
                let asn = (self.0 >> 16) & 0xFFFF_FFFF;
                let num = self.0 & 0xFFFF;
                write!(f, "{asn}:{num}")
            }
            _ => write!(f, "0x{:016x}", self.0),
        }
    }
}

/// Wire-native 8-byte RFC 4360 Route-Target extended community (`0` heap allocations).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct RouteTarget(pub u64);

impl RouteTarget {
    /// Parses a Route-Target string (`target:65000:100`, `65000:100`, `10.0.0.1:42`, etc.).
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        let stripped = raw
            .trim()
            .strip_prefix("target:")
            .or_else(|| raw.trim().strip_prefix("rt:"))
            .unwrap_or_else(|| raw.trim());
        RouteDistinguisher::parse(stripped).map(|rd| Self(rd.0))
    }
}

impl fmt::Display for RouteTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", RouteDistinguisher(self.0))
    }
}

const MPLS_LABEL_MASK: u32 = 0x000F_FFFF;
const INLINE_RD_SHIFT: u32 = 20;
const INLINE_RD_OVERFLOW: u32 = 0x0FFF;

/// Packed MP-BGP `VPNv4` / `VPNv6` / EVPN Type-5 route entry (`16 B`).
///
/// - `prefix` (`4 B`): interned IPv4 (`VPNv4`) or IPv6 (`VPNv6`) [`PrefixId`] in [`RouteArena`].
/// - `attr` (`4 B`): interned [`PathAttrId`] carrying deduplicated BGP path attributes & RTs.
/// - `peer_nh` (`4 B`): packed `(peer_slot << 16) | nh_slot` handle.
/// - `rd_label` (`4 B`): low 20 bits = MPLS VPN label (`0..=1_048_575`); high 12 bits =
///   inline [`RouteDistinguisher`] ordinal (`0..4095`), or `0xFFF` sentinel indexing
///   [`PackedVpnTable`]'s overflow table when a table holds `>= 4,095` distinct RDs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(C)]
pub struct PackedVpnBgpEntry {
    /// Interned IPv4 or IPv6 prefix.
    pub prefix: PrefixId,
    /// Interned BGP path attributes (including Route-Target extended communities).
    pub attr: PathAttrId,
    /// Packed `(peer_slot << 16) | nh_slot` handle.
    pub peer_nh: u32,
    /// High 12 bits: RD ordinal (or `0xFFF` overflow sentinel); low 20 bits: 20-bit MPLS label.
    pub rd_label: u32,
}

const _: () = assert!(size_of::<RouteDistinguisher>() == 8);
const _: () = assert!(size_of::<RouteTarget>() == 8);
const _: () = assert!(size_of::<PackedVpnBgpEntry>() == 16);

impl PackedVpnBgpEntry {
    /// Extracts the 20-bit MPLS VPN label (`0..=1_048_575`).
    #[must_use]
    pub const fn mpls_label(self) -> u32 {
        self.rd_label & MPLS_LABEL_MASK
    }

    /// Extracts the inline 12-bit RD ordinal, or `None` if stored in the overflow table.
    #[must_use]
    pub const fn inline_rd_index(self) -> Option<usize> {
        let raw = self.rd_label >> INLINE_RD_SHIFT;
        if raw == INLINE_RD_OVERFLOW {
            None
        } else {
            Some(raw as usize)
        }
    }
}

/// Compact `16 B/route` MP-BGP `VPNv4`, `VPNv6`, and EVPN Type-5 route table.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PackedVpnTable {
    entries: Vec<PackedVpnBgpEntry>,
    rds: Vec<RouteDistinguisher>,
    rd_index: FxHashMap<RouteDistinguisher, usize>,
    /// Overflow mapping from `entry_idx` -> `rd_ord` for entries whose `rd_ord >= 4095`.
    rd_overflow: FxHashMap<usize, usize>,
    peers: Vec<IpAddr>,
    peer_index: FxHashMap<IpAddr, u16>,
    next_hops: Vec<IpAddr>,
    nh_index: FxHashMap<IpAddr, u16>,
    /// Inverted index mapping [`RouteTarget`] -> sorted entry indices into `self.entries`.
    rt_index: FxHashMap<RouteTarget, Box<[u32]>>,
}

impl PackedVpnTable {
    /// Creates an empty [`PackedVpnTable`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of packed `VPNv4`/`VPNv6`/EVPN routes stored.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` when the table contains no routes.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns the number of distinct interned Route Distinguishers.
    #[must_use]
    pub const fn unique_rd_count(&self) -> usize {
        self.rds.len()
    }

    /// Returns the packed entries slice, maintained in ascending `(PrefixId, rd_ord)` order.
    #[must_use]
    pub fn entries(&self) -> &[PackedVpnBgpEntry] {
        &self.entries
    }

    /// Returns the `(PrefixId, rd_ord)` sort key for entry `idx`.
    #[inline]
    fn entry_sort_key(&self, idx: usize) -> (PrefixId, usize) {
        let entry = self.entries[idx];
        let rd_ord = entry
            .inline_rd_index()
            .unwrap_or_else(|| self.rd_overflow.get(&idx).copied().unwrap_or(usize::MAX));
        (entry.prefix, rd_ord)
    }

    /// Inserts a `VPNv4` or `VPNv6` route into the packed table (`16 B` per entry),
    /// maintaining ascending `(PrefixId, rd_ord)` sort order for `O(log N)` binary-search lookup.
    #[allow(clippy::too_many_arguments)]
    pub fn insert_route(
        &mut self,
        rd: RouteDistinguisher,
        prefix: IpPrefix,
        mpls_label: u32,
        attr: PathAttrId,
        peer: IpAddr,
        next_hop: IpAddr,
        arena: &mut RouteArena,
    ) {
        let prefix_id = arena.prefixes.intern(prefix);
        let peer_slot = self.intern_peer(peer);
        let nh_slot = self.intern_next_hop(next_hop);
        let peer_nh = (u32::from(peer_slot) << 16) | u32::from(nh_slot);

        let rd_ord = self.intern_rd(rd);
        let rd_bits = if rd_ord < INLINE_RD_OVERFLOW as usize {
            u32::try_from(rd_ord).unwrap_or(INLINE_RD_OVERFLOW)
        } else {
            INLINE_RD_OVERFLOW
        };
        let rd_label = (rd_bits << INLINE_RD_SHIFT) | (mpls_label & MPLS_LABEL_MASK);
        let new_entry = PackedVpnBgpEntry {
            prefix: prefix_id,
            attr,
            peer_nh,
            rd_label,
        };
        let new_key = (prefix_id, rd_ord);

        let pos =
            if self.entries.is_empty() || self.entry_sort_key(self.entries.len() - 1) <= new_key {
                self.entries.len()
            } else {
                let mut lo = 0usize;
                let mut hi = self.entries.len();
                while lo < hi {
                    let mid = lo + (hi - lo) / 2;
                    if self.entry_sort_key(mid) <= new_key {
                        lo = mid + 1;
                    } else {
                        hi = mid;
                    }
                }
                lo
            };

        if pos == self.entries.len() {
            self.entries.push(new_entry);
            if rd_ord >= INLINE_RD_OVERFLOW as usize {
                self.rd_overflow.insert(pos, rd_ord);
            }
        } else {
            if !self.rd_overflow.is_empty() {
                let shifted: FxHashMap<usize, usize> = self
                    .rd_overflow
                    .drain()
                    .map(|(k, v)| (if k >= pos { k + 1 } else { k }, v))
                    .collect();
                self.rd_overflow = shifted;
            }
            self.entries.insert(pos, new_entry);
            if rd_ord >= INLINE_RD_OVERFLOW as usize {
                self.rd_overflow.insert(pos, rd_ord);
            }
            // Invalidate cached RT posting lists if an out-of-order insert shifted indices.
            self.rt_index.clear();
        }
    }

    /// Packs a slice of unpacked [`EvpnType5Route`] entries into `16 B/route` entries
    /// sorted by `(PrefixId, rd_ord)` with a [`RouteTarget`] inverted posting index.
    #[must_use]
    pub fn from_evpn_type5_routes(routes: &[EvpnType5Route], arena: &mut RouteArena) -> Self {
        let mut table = Self::new();
        let mut staged: Vec<(PackedVpnBgpEntry, usize, Vec<RouteTarget>)> =
            Vec::with_capacity(routes.len());
        for route in routes {
            let rd = RouteDistinguisher::parse(&route.route_distinguisher)
                .unwrap_or_else(|| RouteDistinguisher::type0(0, route.vni));
            let parsed_rts: Vec<RouteTarget> = route
                .route_targets
                .iter()
                .filter_map(|rt| RouteTarget::parse(rt))
                .collect();
            let ext_communities = route
                .route_targets
                .iter()
                .map(|rt| {
                    arena
                        .path_attrs
                        .intern_ext_community(&format!("target:{rt}"))
                })
                .collect();
            let attr_id = arena.path_attrs.intern(BgpPathAttrs {
                weight: 0,
                local_pref: 100,
                med: route.metric,
                origin: route.origin,
                is_ebgp: false,
                locally_originated: false,
                tag: None,
                as_path: route.as_path.clone().into_boxed_slice(),
                confed_as_path: Box::new([]),
                communities: Box::new([]),
                ext_communities,
                aggregator: None,
                color: None,
                color2: None,
            });
            let prefix_id = arena.prefixes.intern(route.prefix);
            let peer_slot = table.intern_peer(route.vtep_ip);
            let nh_slot = table.intern_next_hop(route.vtep_ip);
            let peer_nh = (u32::from(peer_slot) << 16) | u32::from(nh_slot);
            let rd_ord = table.intern_rd(rd);
            let rd_bits = if rd_ord < INLINE_RD_OVERFLOW as usize {
                u32::try_from(rd_ord).unwrap_or(INLINE_RD_OVERFLOW)
            } else {
                INLINE_RD_OVERFLOW
            };
            let rd_label = (rd_bits << INLINE_RD_SHIFT) | (route.vni & MPLS_LABEL_MASK);
            staged.push((
                PackedVpnBgpEntry {
                    prefix: prefix_id,
                    attr: attr_id,
                    peer_nh,
                    rd_label,
                },
                rd_ord,
                parsed_rts,
            ));
        }

        staged.sort_by_key(|(entry, rd_ord, _)| (entry.prefix, *rd_ord));
        table.entries.reserve(staged.len());
        let mut rt_postings: FxHashMap<RouteTarget, Vec<u32>> = FxHashMap::default();
        for (idx, (entry, rd_ord, rts)) in staged.into_iter().enumerate() {
            table.entries.push(entry);
            if rd_ord >= INLINE_RD_OVERFLOW as usize {
                table.rd_overflow.insert(idx, rd_ord);
            }
            if let Ok(idx_u32) = u32::try_from(idx) {
                for rt in rts {
                    rt_postings.entry(rt).or_default().push(idx_u32);
                }
            }
        }
        table.rt_index = rt_postings
            .into_iter()
            .map(|(rt, ids)| (rt, ids.into_boxed_slice()))
            .collect();
        table
    }

    /// Returns the sorted entry indices matching `rt` from the inverted [`RouteTarget`] index.
    #[must_use]
    pub fn lookup_by_rt(&self, rt: RouteTarget) -> &[u32] {
        self.rt_index.get(&rt).map_or(&[], Box::as_ref)
    }

    /// Resolves the [`RouteDistinguisher`] for entry `idx`.
    #[must_use]
    pub fn entry_rd(&self, idx: usize) -> Option<RouteDistinguisher> {
        let entry = *self.entries.get(idx)?;
        let rd_ord = match entry.inline_rd_index() {
            Some(ord) => ord,
            None => *self.rd_overflow.get(&idx)?,
        };
        self.rds.get(rd_ord).copied()
    }

    /// Resolves `(peer_ip, next_hop_ip)` for entry `idx`.
    #[must_use]
    pub fn entry_peer_and_next_hop(&self, idx: usize) -> Option<(IpAddr, IpAddr)> {
        let entry = *self.entries.get(idx)?;
        let peer = *self.peers.get((entry.peer_nh >> 16) as usize)?;
        let nh = *self.next_hops.get((entry.peer_nh & 0xFFFF) as usize)?;
        Some((peer, nh))
    }

    /// Looks up all packed entries matching `(rd, prefix)` (`VPNv4` or `VPNv6`)
    /// in `O(log N)` time using binary search over the `(PrefixId, rd_ord)`-sorted table.
    #[must_use]
    pub fn lookup(
        &self,
        rd: RouteDistinguisher,
        prefix: IpPrefix,
        arena: &RouteArena,
    ) -> Vec<PackedVpnBgpEntry> {
        let Some(prefix_id) = arena.prefixes.lookup(prefix) else {
            return Vec::new();
        };
        let Some(&rd_ord) = self.rd_index.get(&rd) else {
            return Vec::new();
        };
        let target = (prefix_id, rd_ord);

        let mut lo = 0usize;
        let mut hi = self.entries.len();
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            if self.entry_sort_key(mid) < target {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }

        let mut out = Vec::new();
        let mut idx = lo;
        while idx < self.entries.len() && self.entry_sort_key(idx) == target {
            out.push(self.entries[idx]);
            idx += 1;
        }
        out
    }

    /// Returns total in-memory byte footprint of the packed table.
    #[must_use]
    pub fn memory_bytes(&self) -> usize {
        self.entries.capacity() * size_of::<PackedVpnBgpEntry>()
            + self.rds.capacity() * size_of::<RouteDistinguisher>()
            + self.rd_overflow.capacity() * (size_of::<usize>() + size_of::<usize>())
            + self.peers.capacity() * size_of::<IpAddr>()
            + self.next_hops.capacity() * size_of::<IpAddr>()
            + self
                .rt_index
                .values()
                .map(|v| v.len() * size_of::<u32>())
                .sum::<usize>()
    }

    fn intern_rd(&mut self, rd: RouteDistinguisher) -> usize {
        if let Some(&idx) = self.rd_index.get(&rd) {
            return idx;
        }
        let idx = self.rds.len();
        self.rds.push(rd);
        self.rd_index.insert(rd, idx);
        idx
    }

    fn intern_peer(&mut self, peer: IpAddr) -> u16 {
        if let Some(&slot) = self.peer_index.get(&peer) {
            return slot;
        }
        let slot = u16::try_from(self.peers.len()).unwrap_or(u16::MAX);
        self.peers.push(peer);
        self.peer_index.insert(peer, slot);
        slot
    }

    fn intern_next_hop(&mut self, nh: IpAddr) -> u16 {
        if let Some(&slot) = self.nh_index.get(&nh) {
            return slot;
        }
        let slot = u16::try_from(self.next_hops.len()).unwrap_or(u16::MAX);
        self.next_hops.push(nh);
        self.nh_index.insert(nh, slot);
        slot
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use hier_config_ir::{BgpOrigin, EvpnType5Route, IpPrefix, Ipv4Prefix, Ipv6Prefix};

    use super::{PackedVpnBgpEntry, PackedVpnTable, RouteDistinguisher, RouteTarget};
    use crate::route_arena::{BgpPathAttrs, RouteArena};

    #[test]
    fn rd_and_rt_wire_roundtrip_all_three_types() {
        let rd0 = RouteDistinguisher::parse("65000:100").expect("type 0");
        assert_eq!(rd0.to_string(), "65000:100");

        let rd1 = RouteDistinguisher::parse("10.255.0.1:42").expect("type 1");
        assert_eq!(rd1.to_string(), "10.255.0.1:42");

        let rd2 = RouteDistinguisher::parse("4200000001:7").expect("type 2");
        assert_eq!(rd2.to_string(), "4200000001:7");

        let rt = RouteTarget::parse("target:65000:100").expect("rt");
        assert_eq!(rt.to_string(), "65000:100");
        assert_eq!(size_of::<PackedVpnBgpEntry>(), 16);
    }

    fn test_attr(arena: &mut RouteArena, as_path: Box<[u32]>) -> crate::route_arena::PathAttrId {
        arena.path_attrs.intern(BgpPathAttrs {
            weight: 0,
            local_pref: 100,
            med: 0,
            origin: BgpOrigin::Igp,
            is_ebgp: false,
            locally_originated: false,
            tag: None,
            as_path,
            confed_as_path: Box::new([]),
            communities: Box::new([]),
            ext_communities: Box::new([]),
            aggregator: None,
            color: None,
            color2: None,
        })
    }

    #[test]
    fn packed_vpnv4_and_vpnv6_isolate_overlapping_prefixes_by_rd() {
        let mut arena = RouteArena::new();
        let attr = test_attr(&mut arena, Box::new([65001]));

        let rd_a = RouteDistinguisher::type0(65000, 100);
        let rd_b = RouteDistinguisher::type0(65000, 200);
        let v4_pfx = IpPrefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 10, 0, 0), 24).expect("v4"));
        let v6_pfx = IpPrefix::V6(
            Ipv6Prefix::new(Ipv6Addr::new(0x2001, 0x0db8, 1, 0, 0, 0, 0, 0), 48).expect("v6"),
        );
        let peer_a = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        let peer_b = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2));

        let mut table = PackedVpnTable::new();
        table.insert_route(rd_a, v4_pfx, 100_001, attr, peer_a, peer_a, &mut arena);
        table.insert_route(rd_b, v4_pfx, 200_002, attr, peer_b, peer_b, &mut arena);
        table.insert_route(rd_a, v6_pfx, 100_003, attr, peer_a, peer_a, &mut arena);
        table.insert_route(rd_b, v6_pfx, 200_004, attr, peer_b, peer_b, &mut arena);

        assert_eq!(table.len(), 4);
        assert_eq!(table.unique_rd_count(), 2);

        let v4_routes = table.lookup(rd_a, v4_pfx, &arena);
        assert_eq!(v4_routes.len(), 1);
        assert_eq!(v4_routes[0].mpls_label(), 100_001);

        let v6_routes = table.lookup(rd_b, v6_pfx, &arena);
        assert_eq!(v6_routes.len(), 1);
        assert_eq!(v6_routes[0].mpls_label(), 200_004);
    }

    #[test]
    fn packed_vpn_table_handles_rd_overflow_above_4095() {
        let mut arena = RouteArena::new();
        let attr = test_attr(&mut arena, Box::new([]));
        let pfx = IpPrefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24).expect("v4"));
        let peer = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        let mut table = PackedVpnTable::new();
        for i in 0..4_105u32 {
            let rd = RouteDistinguisher::type0(65000, i);
            table.insert_route(rd, pfx, i + 16, attr, peer, peer, &mut arena);
        }
        assert_eq!(table.len(), 4_105);
        assert_eq!(table.unique_rd_count(), 4_105);
        let overflow_rd = RouteDistinguisher::type0(65000, 4_104);
        assert_eq!(table.entry_rd(4_104), Some(overflow_rd));
        let hits = table.lookup(overflow_rd, pfx, &arena);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].mpls_label(), 4_120);
    }

    #[test]
    fn evpn_type5_packs_into_16b_vpn_table() {
        let mut arena = RouteArena::new();
        let routes = vec![EvpnType5Route {
            vni: 50_001,
            vrf: "TENANT_A".to_owned(),
            prefix: IpPrefix::V4(Ipv4Prefix::new(Ipv4Addr::new(172, 16, 1, 0), 24).expect("v4")),
            vtep_ip: IpAddr::V4(Ipv4Addr::new(10, 255, 0, 1)),
            route_distinguisher: "65000:50001".to_owned(),
            route_targets: BTreeSet::from(["65000:50001".to_owned()]),
            origin_node: "pe-01".to_owned(),
            metric: 10,
            origin: BgpOrigin::Igp,
            as_path: Vec::new(),
        }];
        let table = PackedVpnTable::from_evpn_type5_routes(&routes, &mut arena);
        assert_eq!(table.len(), 1);
        let rd = RouteDistinguisher::parse("65000:50001").expect("rd");
        let hits = table.lookup(rd, routes[0].prefix, &arena);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].mpls_label(), 50_001);
        assert_eq!(
            table.entry_peer_and_next_hop(0),
            Some((routes[0].vtep_ip, routes[0].vtep_ip))
        );
        let rt = RouteTarget::parse("65000:50001").expect("rt");
        assert_eq!(table.lookup_by_rt(rt), &[0]);
    }

    #[test]
    fn packed_vpn_table_stays_sorted_and_binary_searches_out_of_order_inserts() {
        let mut arena = RouteArena::new();
        let attr = test_attr(&mut arena, Box::new([65001]));
        let peer1 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        let peer2 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2));

        let pfx1 = IpPrefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 1, 0, 0), 24).expect("v4"));
        let pfx2 = IpPrefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 2, 0, 0), 24).expect("v4"));
        let pfx3 = IpPrefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 3, 0, 0), 24).expect("v4"));
        let rd1 = RouteDistinguisher::type0(65000, 1);
        let rd2 = RouteDistinguisher::type0(65000, 2);

        // Intern prefixes in order pfx1 < pfx2 < pfx3, then insert out of order.
        let _ = arena.prefixes.intern(pfx1);
        let _ = arena.prefixes.intern(pfx2);
        let _ = arena.prefixes.intern(pfx3);

        let mut table = PackedVpnTable::new();
        table.insert_route(rd2, pfx3, 302, attr, peer1, peer1, &mut arena);
        table.insert_route(rd1, pfx1, 101, attr, peer1, peer1, &mut arena);
        table.insert_route(rd2, pfx2, 202, attr, peer1, peer1, &mut arena);
        table.insert_route(rd1, pfx2, 201, attr, peer1, peer1, &mut arena);
        table.insert_route(rd1, pfx2, 209, attr, peer2, peer2, &mut arena);
        table.insert_route(rd1, pfx3, 301, attr, peer1, peer1, &mut arena);

        // Verify entries are strictly non-decreasing by (PrefixId, rd_ord).
        for w in table.entries().windows(2) {
            let k0 = (w[0].prefix, w[0].inline_rd_index().unwrap_or(usize::MAX));
            let k1 = (w[1].prefix, w[1].inline_rd_index().unwrap_or(usize::MAX));
            assert!(k0 <= k1, "entries not sorted: {k0:?} > {k1:?}");
        }

        // Duplicate (rd1, pfx2) entries both returned.
        let hits = table.lookup(rd1, pfx2, &arena);
        let labels: Vec<u32> = hits.iter().map(|e| e.mpls_label()).collect();
        assert_eq!(labels, vec![201, 209]);

        // Missing prefix/RD returns empty.
        let missing_rd = RouteDistinguisher::type0(65000, 999);
        assert!(table.lookup(missing_rd, pfx1, &arena).is_empty());
        let missing_pfx =
            IpPrefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 99, 0, 0), 24).expect("v4"));
        assert!(table.lookup(rd1, missing_pfx, &arena).is_empty());
    }
}
