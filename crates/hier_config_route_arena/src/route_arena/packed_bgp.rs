use super::packed_rib::{MergedPackedIter, iter_unshadowed_with_local, lookup_prefix_id_overlay};
#[allow(clippy::wildcard_imports)]
use super::*;

/// Compact arena-backed BGP table using `12 B` [`PackedBgpEntry`] slices.
///
/// Supports exact and masked base-sharing via [`SharedRibCache::intern_bgp`]: `entries` holds
/// the shared base slice, `shadowed_entries` holds sorted [`PrefixId`]s masked out of `entries`,
/// and `local_overrides` holds per-device replacement/extra entries sorted stably by [`PrefixId`].
#[derive(Debug, Clone)]
pub struct PackedBgpTable {
    pub(super) entries: Arc<[PackedBgpEntry]>,
    pub(super) shadowed_entries: Box<[PrefixId]>,
    pub(super) shadowed_entry_count: u32,
    pub(super) local_overrides: Box<[PackedBgpEntry]>,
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

pub(super) fn intern_u16_slot<K: Eq + Hash, V>(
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
