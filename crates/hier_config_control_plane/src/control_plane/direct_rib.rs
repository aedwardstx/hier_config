use super::{
    ActiveProtocolFlags, Arc, BTreeMap, BTreeSet, BorrowedOspfNextHop, CONNECTED_ADMIN_DISTANCE,
    CompactNextHop, DEFAULT_STATIC_ADMIN_DISTANCE, DEFAULT_VRF, EBGP_ADMIN_DISTANCE, EigrpTables,
    FxHashMap, FxHashSet, IBGP_ADMIN_DISTANCE, ISIS_ADMIN_DISTANCE, IfaceOrdinal, IpAddr, IpPrefix,
    Ipv4Addr, IsisLevel, IsisTables, IterationTables, MAX_RECURSION_DEPTH, NeighborSlot,
    NeutralConfig, NodeVrfKey, OSPF_ADMIN_DISTANCE, OspfContext, OspfState, Ospfv3Tables,
    PackedBgpTable, PackedBgpTableMap, PackedRibEntry, PackedVrfRib, RibNextHop, RipTables,
    RouteArena, RouteProtocol, SharedRibCache, StaticRouteNextHop, StubRemoteKey,
    StubRemoteTemplate, SwitchportMode, SynthesizedTopology, VrfId, bgp_admin_distances,
    bgp_aggregate_rib_policy, bgp_table_get, canonical_prefix, for_each_device_ospf_vrf,
    for_each_evpn_type5_rib_route, prefix_contains,
};

// ---------------------------------------------------------------------------
// Direct protocol -> PackedVrfRib builder (zero transient RibRoute Strings)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct CompactRoute {
    pub(super) protocol: RouteProtocol,
    pub(super) admin_distance: u8,
    pub(super) metric: u32,
    pub(super) next_hop: CompactNextHop,
    pub(super) tag: Option<u32>,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct CompactCandidate {
    pub(super) prefix: IpPrefix,
    pub(super) route: CompactRoute,
    pub(super) no_resolve: bool,
}

#[derive(Debug, Clone)]
pub(super) enum CompactBucket {
    One(CompactRoute),
    Many(Vec<CompactRoute>),
}

impl CompactBucket {
    pub(super) const fn as_slice(&self) -> &[CompactRoute] {
        match self {
            Self::One(r) => std::slice::from_ref(r),
            Self::Many(v) => v.as_slice(),
        }
    }

    pub(super) fn is_connected(&self) -> bool {
        self.as_slice().iter().any(|r| {
            r.protocol == RouteProtocol::Connected
                || matches!(r.next_hop, CompactNextHop::Connected { .. })
        })
    }

    pub(super) fn is_static(&self) -> bool {
        self.as_slice()
            .iter()
            .any(|r| r.protocol == RouteProtocol::Static)
    }
}

pub(super) struct DirectVrfRib {
    pub(super) vrf: String,
    pub(super) max_ecmp_paths: Option<u32>,
    pub(super) routes: FxHashMap<IpPrefix, CompactBucket>,
    pub(super) sorted_routes: Vec<(IpPrefix, CompactBucket)>,
    pub(super) v4_len_mask: u64,
    pub(super) v6_len_mask: [u64; 3],
    pub(super) ifaces: Vec<String>,
    pub(super) iface_map: FxHashMap<String, IfaceOrdinal>,
    pub(super) neighbors: Vec<IpAddr>,
    pub(super) neighbor_map: FxHashMap<IpAddr, NeighborSlot>,
    pub(super) next_vrfs: Vec<String>,
    pub(super) vrf_map: FxHashMap<String, VrfId>,
    pub(super) recursive_candidates: Vec<CompactCandidate>,
}

impl DirectVrfRib {
    pub(super) fn new(vrf: String, max_ecmp_paths: Option<u32>) -> Self {
        Self {
            vrf,
            max_ecmp_paths,
            routes: FxHashMap::default(),
            sorted_routes: Vec::new(),
            v4_len_mask: 0,
            v6_len_mask: [0; 3],
            ifaces: Vec::new(),
            iface_map: FxHashMap::default(),
            neighbors: Vec::new(),
            neighbor_map: FxHashMap::default(),
            next_vrfs: Vec::new(),
            vrf_map: FxHashMap::default(),
            recursive_candidates: Vec::new(),
        }
    }

    pub(super) fn intern_small<K, Q, Id>(
        table: &mut Vec<K>,
        map: &mut FxHashMap<K, Id>,
        key: &Q,
        to_owned: impl FnOnce(&Q) -> K,
        wrap: impl Fn(u16) -> Id,
    ) -> Id
    where
        K: Eq + std::hash::Hash + Clone + std::borrow::Borrow<Q>,
        Q: Eq + std::hash::Hash + ?Sized,
        Id: Copy,
    {
        if map.is_empty() {
            if let Some(pos) = table.iter().position(|item| item.borrow() == key) {
                return wrap(u16::try_from(pos).unwrap_or_else(|_| unreachable!()));
            }
            let id = wrap(u16::try_from(table.len()).unwrap_or_else(|_| unreachable!()));
            table.push(to_owned(key));
            if table.len() > 16 {
                for (i, item) in table.iter().enumerate() {
                    map.insert(
                        item.clone(),
                        wrap(u16::try_from(i).unwrap_or_else(|_| unreachable!())),
                    );
                }
            }
            return id;
        }
        if let Some(&id) = map.get(key) {
            return id;
        }
        let id = wrap(u16::try_from(table.len()).unwrap_or_else(|_| unreachable!()));
        let owned = to_owned(key);
        table.push(owned.clone());
        map.insert(owned, id);
        id
    }

    pub(super) fn intern_iface(&mut self, name: &str) -> IfaceOrdinal {
        Self::intern_small(
            &mut self.ifaces,
            &mut self.iface_map,
            name,
            str::to_owned,
            IfaceOrdinal,
        )
    }

    pub(super) fn intern_neighbor(&mut self, ip: IpAddr) -> NeighborSlot {
        Self::intern_small(
            &mut self.neighbors,
            &mut self.neighbor_map,
            &ip,
            |&addr| addr,
            NeighborSlot,
        )
    }

    pub(super) fn intern_vrf(&mut self, name: &str) -> VrfId {
        Self::intern_small(
            &mut self.next_vrfs,
            &mut self.vrf_map,
            name,
            str::to_owned,
            VrfId,
        )
    }

    pub(super) fn intern_rib_next_hop(&mut self, nh: &RibNextHop) -> CompactNextHop {
        match nh {
            RibNextHop::Connected { interface } => CompactNextHop::Connected {
                iface: self.intern_iface(interface),
            },
            RibNextHop::Ip { address } => CompactNextHop::Ip {
                neighbor: self.intern_neighbor(*address),
            },
            RibNextHop::Interface { interface } => CompactNextHop::Forward {
                iface: self.intern_iface(interface),
                neighbor: NeighborSlot::NONE,
            },
            RibNextHop::InterfaceAndIp { interface, address } => CompactNextHop::Forward {
                iface: self.intern_iface(interface),
                neighbor: self.intern_neighbor(*address),
            },
            RibNextHop::Discard => CompactNextHop::Discard,
            RibNextHop::NextVrf { vrf } => CompactNextHop::NextVrf {
                vrf: self.intern_vrf(vrf),
            },
        }
    }

    #[inline]
    pub(super) fn insert_direct(&mut self, prefix: IpPrefix, route: CompactRoute) {
        if let Some(bucket) = self.routes.get_mut(&prefix) {
            insert_compact_candidate(bucket, route);
        } else {
            self.routes.insert(prefix, CompactBucket::One(route));
        }
    }

    pub(super) fn rebuild_len_masks(&mut self) {
        self.v4_len_mask = 0;
        self.v6_len_mask = [0; 3];
        for &prefix in self.routes.keys() {
            crate::rib::record_prefix_len_mask(
                prefix,
                &mut self.v4_len_mask,
                &mut self.v6_len_mask,
            );
        }
    }

    pub(super) fn longest_prefix_match(&self, ip: IpAddr) -> Option<(IpPrefix, &CompactBucket)> {
        crate::rib::lpm_by_len_masks(ip, self.v4_len_mask, self.v6_len_mask, |p| {
            self.routes.get(&p)
        })
    }

    pub(super) fn can_resolve_candidate(&self, cand: CompactCandidate) -> bool {
        match cand.route.next_hop {
            CompactNextHop::Connected { .. }
            | CompactNextHop::Forward { .. }
            | CompactNextHop::Discard
            | CompactNextHop::NextVrf { .. } => true,
            CompactNextHop::Ip { neighbor } => {
                let target_ip = self.neighbors[usize::from(neighbor.0)];
                let mut visited = [cand.prefix; MAX_RECURSION_DEPTH + 2];
                self.can_resolve_recursive_ip(target_ip, 0, &mut visited, 1)
            }
        }
    }

    pub(super) fn can_resolve_recursive_ip(
        &self,
        target_ip: IpAddr,
        depth: usize,
        visited: &mut [IpPrefix; MAX_RECURSION_DEPTH + 2],
        visited_len: usize,
    ) -> bool {
        if depth >= MAX_RECURSION_DEPTH {
            return false;
        }
        let Some((matched_prefix, bucket)) = self.longest_prefix_match(target_ip) else {
            return false;
        };
        if visited[..visited_len].contains(&matched_prefix) {
            return false;
        }
        visited[visited_len] = matched_prefix;
        for route in bucket.as_slice() {
            match route.next_hop {
                CompactNextHop::Connected { .. }
                | CompactNextHop::Forward { .. }
                | CompactNextHop::Discard
                | CompactNextHop::NextVrf { .. } => return true,
                CompactNextHop::Ip { neighbor } => {
                    let next_ip = self.neighbors[usize::from(neighbor.0)];
                    if self.can_resolve_recursive_ip(next_ip, depth + 1, visited, visited_len + 1) {
                        return true;
                    }
                }
            }
        }
        false
    }

    pub(super) fn evaluate_recursive_step(
        &self,
        rec: &[CompactCandidate],
        prev_active: &[bool],
        next_active: &mut [bool],
        ip_cache: &mut FxHashMap<IpAddr, Option<(IpPrefix, bool, bool)>>,
    ) -> bool {
        ip_cache.clear();
        let mut any_changed = false;
        for (idx, &cand) in rec.iter().enumerate() {
            let resolvable = if let CompactNextHop::Ip { neighbor } = cand.route.next_hop {
                let address = self.neighbors[usize::from(neighbor.0)];
                let cached = *ip_cache.entry(address).or_insert_with(|| {
                    self.longest_prefix_match(address).map(|(matched, bucket)| {
                        let slice = bucket.as_slice();
                        let all_direct = slice
                            .iter()
                            .all(|r| !matches!(r.next_hop, CompactNextHop::Ip { .. }));
                        let any_connected =
                            slice.iter().any(|r| r.protocol == RouteProtocol::Connected);
                        (matched, all_direct, any_connected)
                    })
                });
                if cand.no_resolve {
                    matches!(cached, Some((matched, _, true)) if matched != cand.prefix)
                } else {
                    match cached {
                        None => false,
                        Some((matched, true, _)) if matched != cand.prefix => true,
                        _ => self.can_resolve_candidate(cand),
                    }
                }
            } else {
                self.can_resolve_candidate(cand)
            };
            next_active[idx] = resolvable;
            if resolvable != prev_active[idx] {
                any_changed = true;
            }
        }
        any_changed
    }

    pub(super) fn apply_recursive_updates(
        &mut self,
        direct_baseline: &FxHashMap<IpPrefix, CompactBucket>,
        rec_by_prefix: &FxHashMap<IpPrefix, (usize, usize)>,
        rec: &[CompactCandidate],
        prev_active: &[bool],
        next_active: &[bool],
        touched_prefixes: &mut FxHashSet<IpPrefix>,
    ) {
        touched_prefixes.clear();
        for (idx, (&was, &now)) in prev_active.iter().zip(next_active.iter()).enumerate() {
            if was != now {
                touched_prefixes.insert(rec[idx].prefix);
            }
        }
        let mut masks_dirty = false;
        for &prefix in touched_prefixes.iter() {
            let mut rebuilt: Option<CompactBucket> = direct_baseline.get(&prefix).cloned();
            if let Some(&(s, e)) = rec_by_prefix.get(&prefix) {
                for idx in s..e {
                    if next_active[idx] {
                        let r = rec[idx].route;
                        if let Some(bucket) = rebuilt.as_mut() {
                            insert_compact_candidate(bucket, r);
                        } else {
                            rebuilt = Some(CompactBucket::One(r));
                        }
                    }
                }
            }
            if let Some(mut bucket) = rebuilt {
                finalize_compact_bucket(
                    &mut bucket,
                    &self.ifaces,
                    &self.neighbors,
                    &self.next_vrfs,
                    self.max_ecmp_paths,
                );
                let inserted_new = !self.routes.contains_key(&prefix);
                self.routes.insert(prefix, bucket);
                if inserted_new {
                    crate::rib::record_prefix_len_mask(
                        prefix,
                        &mut self.v4_len_mask,
                        &mut self.v6_len_mask,
                    );
                }
            } else if self.routes.remove(&prefix).is_some() {
                masks_dirty = true;
            }
        }
        if masks_dirty {
            self.rebuild_len_masks();
        }
    }

    pub(super) fn try_finalize_direct_connected_recursive(
        &mut self,
        rec: &[CompactCandidate],
    ) -> bool {
        let mut resolved: [Option<(IpPrefix, IpAddr, bool)>; 8] = [None; 8];
        let mut used_mask: u8 = 0;
        for &cand in rec {
            let CompactNextHop::Ip { neighbor } = cand.route.next_hop else {
                return false;
            };
            let idx = usize::from(neighbor.0);
            if idx >= 8 {
                return false;
            }
            let bit = 1u8 << idx;
            if (used_mask & bit) == 0 {
                let ip = self.neighbors[idx];
                let Some((matched, bucket)) = self.longest_prefix_match(ip) else {
                    return false;
                };
                let slice = bucket.as_slice();
                if !slice
                    .iter()
                    .all(|r| !matches!(r.next_hop, CompactNextHop::Ip { .. }))
                {
                    return false;
                }
                let any_connected = slice.iter().any(|r| r.protocol == RouteProtocol::Connected);
                resolved[idx] = Some((matched, ip, any_connected));
                used_mask |= bit;
            }
            if cand.no_resolve && !resolved[idx].is_some_and(|(_, _, conn)| conn) {
                return false;
            }
        }
        // Verify no recursive candidate that could actually install can shadow any resolved neighbor LPM.
        for &cand in rec {
            // If `self.routes` already has a strictly better AD route for `cand.prefix`
            // (e.g. Connected AD 0 vs eBGP AD 20), `cand` can never be installed or shadow anything.
            if self.routes.get(&cand.prefix).is_some_and(|b| {
                b.as_slice()
                    .first()
                    .is_some_and(|r| r.admin_distance < cand.route.admin_distance)
            }) {
                continue;
            }
            let CompactNextHop::Ip { neighbor } = cand.route.next_hop else {
                return false;
            };
            if let Some((own_matched, _, _)) = resolved[usize::from(neighbor.0)]
                && own_matched == cand.prefix
            {
                return false;
            }
            let mut m = used_mask;
            while m != 0 {
                let bit = m.trailing_zeros() as usize;
                m &= m - 1;
                if let Some((matched, ip, _)) = resolved[bit]
                    && prefix_contains(cand.prefix, ip)
                    && cand.prefix.prefix_len() >= matched.prefix_len()
                {
                    return false;
                }
            }
        }
        // All recursive candidates resolve directly and cannot shadow each other's next-hops.
        for &cand in rec {
            if let Some(bucket) = self.routes.get_mut(&cand.prefix) {
                insert_compact_candidate(bucket, cand.route);
            } else {
                self.routes
                    .insert(cand.prefix, CompactBucket::One(cand.route));
            }
        }
        for bucket in self.routes.values_mut() {
            if matches!(bucket, CompactBucket::Many(_)) {
                finalize_compact_bucket(
                    bucket,
                    &self.ifaces,
                    &self.neighbors,
                    &self.next_vrfs,
                    self.max_ecmp_paths,
                );
            }
        }
        true
    }

    pub(super) fn pin_leaked_connected_next_hops(&mut self, config: &NeutralConfig) {
        let has_leaked_conn = self.routes.values().any(|b| {
            b.as_slice().iter().any(|r| {
                r.protocol == RouteProtocol::Connected
                    && matches!(r.next_hop, CompactNextHop::NextVrf { .. })
            })
        });
        if !has_leaked_conn {
            return;
        }
        let mut rewrites: Vec<(IpPrefix, usize, String, NeighborSlot)> = Vec::new();
        for (&pfx, bucket) in &self.routes {
            for (idx, r) in bucket.as_slice().iter().enumerate() {
                let CompactNextHop::Ip { neighbor } = r.next_hop else {
                    continue;
                };
                let address = self.neighbors[usize::from(neighbor.0)];
                let Some((matched, nh_bucket)) = self.longest_prefix_match(address) else {
                    continue;
                };
                if matched == pfx {
                    continue;
                }
                for nh_r in nh_bucket.as_slice() {
                    if nh_r.protocol == RouteProtocol::Connected
                        && let CompactNextHop::NextVrf { vrf: src_vrf_id } = nh_r.next_hop
                        && let Some(src_vrf) = self.next_vrfs.get(usize::from(src_vrf_id.0))
                        && let Some(iface_name) =
                            crate::rib::find_connected_iface_in_vrf(config, src_vrf, address)
                    {
                        rewrites.push((pfx, idx, iface_name, neighbor));
                        break;
                    }
                }
            }
        }
        for (pfx, idx, iface_name, neighbor) in rewrites {
            let iface = self.intern_iface(&iface_name);
            if let Some(bucket) = self.routes.get_mut(&pfx) {
                match bucket {
                    CompactBucket::One(r) if idx == 0 => {
                        r.next_hop = CompactNextHop::Forward { iface, neighbor };
                    }
                    CompactBucket::Many(rs) => {
                        if let Some(r) = rs.get_mut(idx) {
                            r.next_hop = CompactNextHop::Forward { iface, neighbor };
                        }
                    }
                    CompactBucket::One(_) => {}
                }
            }
        }
    }

    pub(super) fn finalize_and_resolve(&mut self, config: &NeutralConfig) {
        for bucket in self.routes.values_mut() {
            finalize_compact_bucket(
                bucket,
                &self.ifaces,
                &self.neighbors,
                &self.next_vrfs,
                self.max_ecmp_paths,
            );
        }
        self.rebuild_len_masks();

        if self.recursive_candidates.is_empty() {
            return;
        }

        let mut rec = std::mem::take(&mut self.recursive_candidates);
        if self.neighbors.len() <= 8 && self.try_finalize_direct_connected_recursive(&rec) {
            self.pin_leaked_connected_next_hops(config);
            return;
        }
        rec.sort_unstable_by_key(|c| c.prefix);
        let mut rec_by_prefix: FxHashMap<IpPrefix, (usize, usize)> = FxHashMap::default();
        rec_by_prefix.reserve(rec.len());
        let mut start = 0usize;
        while start < rec.len() {
            let p = rec[start].prefix;
            let mut end = start + 1;
            while end < rec.len() && rec[end].prefix == p {
                end += 1;
            }
            rec_by_prefix.insert(p, (start, end));
            start = end;
        }

        let direct_baseline: FxHashMap<IpPrefix, CompactBucket> = rec_by_prefix
            .keys()
            .filter_map(|&p| self.routes.get(&p).map(|b| (p, b.clone())))
            .collect();

        let mut prev_active = vec![false; rec.len()];
        let mut next_active = vec![false; rec.len()];
        let mut ip_cache: FxHashMap<IpAddr, Option<(IpPrefix, bool, bool)>> = FxHashMap::default();
        let mut touched_prefixes: FxHashSet<IpPrefix> = FxHashSet::default();

        for _ in 0..=MAX_RECURSION_DEPTH {
            if !self.evaluate_recursive_step(&rec, &prev_active, &mut next_active, &mut ip_cache) {
                break;
            }
            self.apply_recursive_updates(
                &direct_baseline,
                &rec_by_prefix,
                &rec,
                &prev_active,
                &next_active,
                &mut touched_prefixes,
            );
            std::mem::swap(&mut prev_active, &mut next_active);
        }
        self.pin_leaked_connected_next_hops(config);
    }
}

pub(super) const fn direct_ospf_protocol_rank(protocol: RouteProtocol) -> Option<u8> {
    match protocol {
        RouteProtocol::Ospf => Some(0),
        RouteProtocol::OspfInterArea => Some(1),
        RouteProtocol::OspfE1 => Some(2),
        RouteProtocol::OspfE2 => Some(3),
        _ => None,
    }
}

pub(super) fn compact_next_hop_sort_key<'a>(
    nh: CompactNextHop,
    ifaces: &'a [String],
    neighbors: &[IpAddr],
    next_vrfs: &'a [String],
) -> (u8, &'a str, Option<IpAddr>) {
    match nh {
        CompactNextHop::Connected { iface } => (0, ifaces[usize::from(iface.0)].as_str(), None),
        CompactNextHop::Ip { neighbor } => (1, "", Some(neighbors[usize::from(neighbor.0)])),
        CompactNextHop::Forward { iface, neighbor } if neighbor.is_none() => {
            (2, ifaces[usize::from(iface.0)].as_str(), None)
        }
        CompactNextHop::Forward { iface, neighbor } => (
            3,
            ifaces[usize::from(iface.0)].as_str(),
            Some(neighbors[usize::from(neighbor.0)]),
        ),
        CompactNextHop::Discard => (4, "", None),
        CompactNextHop::NextVrf { vrf } => (5, next_vrfs[usize::from(vrf.0)].as_str(), None),
    }
}

pub(super) fn cmp_compact_route_canonical(
    a: &CompactRoute,
    b: &CompactRoute,
    ifaces: &[String],
    neighbors: &[IpAddr],
    next_vrfs: &[String],
) -> std::cmp::Ordering {
    (
        a.protocol,
        a.admin_distance,
        a.metric,
        compact_next_hop_sort_key(a.next_hop, ifaces, neighbors, next_vrfs),
        a.tag,
    )
        .cmp(&(
            b.protocol,
            b.admin_distance,
            b.metric,
            compact_next_hop_sort_key(b.next_hop, ifaces, neighbors, next_vrfs),
            b.tag,
        ))
}

pub(super) fn insert_compact_candidate(bucket: &mut CompactBucket, route: CompactRoute) {
    let best_ad = match bucket {
        CompactBucket::One(r) => r.admin_distance,
        CompactBucket::Many(v) => v[0].admin_distance,
    };
    if route.admin_distance > best_ad {
        return;
    }
    if route.admin_distance < best_ad {
        *bucket = CompactBucket::One(route);
        return;
    }
    match bucket {
        CompactBucket::One(existing) => {
            if existing.protocol == route.protocol {
                match route.metric.cmp(&existing.metric) {
                    std::cmp::Ordering::Greater => return,
                    std::cmp::Ordering::Less => {
                        *existing = route;
                        return;
                    }
                    std::cmp::Ordering::Equal => {
                        if *existing == route {
                            return;
                        }
                    }
                }
            }
            let first = *existing;
            *bucket = CompactBucket::Many(vec![first, route]);
        }
        CompactBucket::Many(v) => v.push(route),
    }
}

pub(super) fn finalize_compact_bucket(
    bucket: &mut CompactBucket,
    ifaces: &[String],
    neighbors: &[IpAddr],
    next_vrfs: &[String],
    max_ecmp: Option<u32>,
) {
    let CompactBucket::Many(routes) = bucket else {
        return;
    };
    if routes.len() <= 1 {
        if let Some(only) = routes.first().copied() {
            *bucket = CompactBucket::One(only);
        }
        return;
    }
    let Some(best_ad) = routes.iter().map(|r| r.admin_distance).min() else {
        return;
    };
    routes.retain(|r| r.admin_distance == best_ad);
    if let Some(best_ospf_rank) = routes
        .iter()
        .filter_map(|r| direct_ospf_protocol_rank(r.protocol))
        .min()
    {
        routes.retain(|r| {
            direct_ospf_protocol_rank(r.protocol).is_none_or(|rk| rk == best_ospf_rank)
        });
    }
    if routes.iter().any(|r| r.protocol == RouteProtocol::IsisL1) {
        routes.retain(|r| r.protocol != RouteProtocol::IsisL2);
    }
    let Some(best_metric) = routes.iter().map(|r| r.metric).min() else {
        return;
    };
    routes.retain(|r| r.metric == best_metric);
    routes.sort_by(|a, b| cmp_compact_route_canonical(a, b, ifaces, neighbors, next_vrfs));
    routes.dedup();
    if let Some(limit) = max_ecmp
        && limit >= 1
        && routes.len() > limit as usize
        && routes
            .iter()
            .any(|r| r.protocol != RouteProtocol::Connected)
    {
        routes.truncate(limit as usize);
    }
    if routes.len() == 1 {
        *bucket = CompactBucket::One(routes[0]);
    }
}

use crate::rib::collect_base_device_vrf_names;

pub(super) fn extend_vrf_names_from_node_vrf_map<V>(
    device_name: &str,
    map: &BTreeMap<NodeVrfKey, V>,
    vrf_names: &mut BTreeSet<String>,
) {
    let lower = (device_name.to_string(), String::new());
    for ((_, vrf), _) in map
        .range(lower..)
        .take_while(|((node, _), _)| node == device_name)
    {
        vrf_names.insert(vrf.clone());
    }
}

pub(super) fn collect_device_vrf_names_direct(
    device_name: &str,
    config: &NeutralConfig,
    flags: &ActiveProtocolFlags<'_>,
    tables: &IterationTables<'_>,
) -> BTreeSet<String> {
    let mut vrf_names = collect_base_device_vrf_names(config);
    if let (Some(ctx), Some(state)) = (tables.ospf_ctx, tables.ospf_state) {
        for_each_device_ospf_vrf(device_name, ctx, state, |view| {
            vrf_names.insert(view.vrf().to_string());
        });
    }
    extend_vrf_names_from_node_vrf_map(device_name, tables.isis_tables, &mut vrf_names);
    if let Some(dev_vrfs) = tables.bgp_loc_tables.get(device_name) {
        for vrf in dev_vrfs.keys() {
            vrf_names.insert(vrf.clone());
        }
    }
    if flags.has_eigrp() {
        extend_vrf_names_from_node_vrf_map(device_name, tables.eigrp_tables, &mut vrf_names);
    }
    if flags.has_rip() {
        extend_vrf_names_from_node_vrf_map(device_name, tables.rip_tables, &mut vrf_names);
    }
    if flags.has_ospfv3() {
        extend_vrf_names_from_node_vrf_map(device_name, tables.ospfv3_tables, &mut vrf_names);
    }
    if flags.has_evpn()
        && let Some(evpn_rib) = tables.evpn_tables.devices.get(device_name)
    {
        for (_, dst_vrf) in &evpn_rib.type5_entries {
            vrf_names.insert(dst_vrf.clone());
        }
    }
    vrf_names
}

pub(super) fn populate_direct_connected(
    config: &NeutralConfig,
    vrfs: &mut BTreeMap<String, DirectVrfRib>,
) {
    for iface in config.interfaces.values() {
        if !iface.is_enabled() || iface.bundle_id.is_some() {
            continue;
        }
        if matches!(
            iface.switchport_mode(),
            Some(SwitchportMode::Access | SwitchportMode::Trunk)
        ) {
            continue;
        }
        if iface.ipv4_addresses().is_empty() && iface.ipv6_addresses().is_empty() {
            continue;
        }
        let vrf_name = iface.vrf().unwrap_or(DEFAULT_VRF);
        if let Some(rib) = vrfs.get_mut(vrf_name) {
            let iface_ord = rib.intern_iface(&iface.name);
            let route = CompactRoute {
                protocol: RouteProtocol::Connected,
                admin_distance: CONNECTED_ADMIN_DISTANCE,
                metric: 0,
                next_hop: CompactNextHop::Connected { iface: iface_ord },
                tag: None,
            };
            for &prefix in iface.ipv4_addresses() {
                rib.insert_direct(IpPrefix::V4(prefix.canonical()), route);
            }
            for &prefix in iface.ipv6_addresses() {
                rib.insert_direct(IpPrefix::V6(prefix.canonical()), route);
            }
        }
    }
}

pub(super) fn populate_direct_static(
    config: &NeutralConfig,
    vrfs: &mut BTreeMap<String, DirectVrfRib>,
) {
    for sr in &config.routing.static_routes {
        let Some(rib) = vrfs.get_mut(&sr.vrf) else {
            continue;
        };
        let prefix = canonical_prefix(sr.prefix);
        let admin_distance = sr.admin_distance.unwrap_or(DEFAULT_STATIC_ADMIN_DISTANCE);
        match &sr.next_hop {
            StaticRouteNextHop::Ip { address } => {
                let neighbor = rib.intern_neighbor(*address);
                rib.recursive_candidates.push(CompactCandidate {
                    prefix,
                    route: CompactRoute {
                        protocol: RouteProtocol::Static,
                        admin_distance,
                        metric: 0,
                        next_hop: CompactNextHop::Ip { neighbor },
                        tag: sr.tag,
                    },
                    no_resolve: sr.no_resolve,
                });
            }
            StaticRouteNextHop::Interface { interface } => {
                if config
                    .interfaces
                    .get(interface)
                    .is_some_and(hier_config_ir::InterfaceConfig::is_enabled)
                {
                    let iface_ord = rib.intern_iface(interface);
                    rib.insert_direct(
                        prefix,
                        CompactRoute {
                            protocol: RouteProtocol::Static,
                            admin_distance,
                            metric: 0,
                            next_hop: CompactNextHop::Forward {
                                iface: iface_ord,
                                neighbor: NeighborSlot::NONE,
                            },
                            tag: sr.tag,
                        },
                    );
                }
            }
            StaticRouteNextHop::InterfaceAndIp { interface, address } => {
                if config
                    .interfaces
                    .get(interface)
                    .is_some_and(hier_config_ir::InterfaceConfig::is_enabled)
                {
                    let iface_ord = rib.intern_iface(interface);
                    let neighbor = rib.intern_neighbor(*address);
                    rib.insert_direct(
                        prefix,
                        CompactRoute {
                            protocol: RouteProtocol::Static,
                            admin_distance,
                            metric: 0,
                            next_hop: CompactNextHop::Forward {
                                iface: iface_ord,
                                neighbor,
                            },
                            tag: sr.tag,
                        },
                    );
                }
            }
            StaticRouteNextHop::Discard => {
                rib.insert_direct(
                    prefix,
                    CompactRoute {
                        protocol: RouteProtocol::Static,
                        admin_distance,
                        metric: 0,
                        next_hop: CompactNextHop::Discard,
                        tag: sr.tag,
                    },
                );
            }
            StaticRouteNextHop::NextVrf { vrf } => {
                let target_vrf = rib.intern_vrf(vrf);
                rib.insert_direct(
                    prefix,
                    CompactRoute {
                        protocol: RouteProtocol::Static,
                        admin_distance,
                        metric: 0,
                        next_hop: CompactNextHop::NextVrf { vrf: target_vrf },
                        tag: sr.tag,
                    },
                );
            }
        }
    }
}

pub(super) fn for_each_device_vrf_table<T>(
    tables: &BTreeMap<(String, String), T>,
    device_name: &str,
    vrfs: &mut BTreeMap<String, DirectVrfRib>,
    mut f: impl FnMut(&mut DirectVrfRib, &T),
) {
    let lower = (device_name.to_string(), String::new());
    for ((_, vrf), table) in tables
        .range(lower..)
        .take_while(|((node, _), _)| node == device_name)
    {
        if let Some(rib) = vrfs.get_mut(vrf) {
            f(rib, table);
        }
    }
}

pub(super) fn insert_or_queue_direct(
    rib: &mut DirectVrfRib,
    prefix: IpPrefix,
    route: CompactRoute,
) {
    if matches!(route.next_hop, CompactNextHop::Ip { .. }) {
        rib.recursive_candidates.push(CompactCandidate {
            prefix,
            route,
            no_resolve: false,
        });
    } else {
        rib.insert_direct(prefix, route);
    }
}

pub(super) fn populate_direct_ospf(
    device_name: &str,
    ospf_ctx: Option<&OspfContext>,
    ospf_state: Option<&OspfState>,
    vrfs: &mut BTreeMap<String, DirectVrfRib>,
) {
    let (Some(ctx), Some(state)) = (ospf_ctx, ospf_state) else {
        return;
    };
    for_each_device_ospf_vrf(device_name, ctx, state, |view| {
        let Some(rib) = vrfs.get_mut(view.vrf()) else {
            return;
        };
        rib.routes.reserve(view.route_count());
        let adj_nhs: Vec<CompactNextHop> = view
            .adjacencies()
            .map(|(iface_name, peer_ip)| CompactNextHop::Forward {
                iface: rib.intern_iface(iface_name),
                neighbor: rib.intern_neighbor(peer_ip),
            })
            .collect();
        view.for_each_route(|prefix, protocol, cost, nh| {
            let compact_nh = match nh {
                BorrowedOspfNextHop::Adjacency(adj_idx) => adj_nhs[adj_idx],
                BorrowedOspfNextHop::Discard => CompactNextHop::Discard,
                BorrowedOspfNextHop::Other(rib_nh) => rib.intern_rib_next_hop(rib_nh),
            };
            insert_or_queue_direct(
                rib,
                prefix,
                CompactRoute {
                    protocol,
                    admin_distance: view.admin_distance_for(protocol),
                    metric: cost,
                    next_hop: compact_nh,
                    tag: None,
                },
            );
        });
    });
}

pub(super) fn find_link_local_peer_iface<'a>(
    topology: Option<&'a SynthesizedTopology>,
    device_name: &str,
    vrf: &str,
    peer_ll: IpAddr,
) -> Option<&'a str> {
    topology?
        .layer3
        .edges()
        .iter()
        .find(|e| e.node1.node == device_name && e.vrf == vrf && e.ip2 == peer_ll)
        .map(|e| e.node1.interface.as_str())
}

#[allow(clippy::too_many_lines)]
pub(super) fn populate_direct_bgp(
    device_name: &str,
    config: &NeutralConfig,
    topology: Option<&SynthesizedTopology>,
    bgp_loc_tables: &PackedBgpTableMap,
    bgp_mp_overrides: &PackedBgpTableMap,
    route_arena: &RouteArena,
    vrfs: &mut BTreeMap<String, DirectVrfRib>,
) {
    let Some(dev_vrfs) = bgp_loc_tables.get(device_name) else {
        return;
    };
    for (vrf, loc_table) in dev_vrfs {
        let Some(rib) = vrfs.get_mut(vrf) else {
            continue;
        };
        let vrf_mp_overrides = bgp_table_get(bgp_mp_overrides, device_name, vrf);
        let intern_nhs = |tbl: &PackedBgpTable, dst: &mut DirectVrfRib| -> Vec<NeighborSlot> {
            tbl.next_hops()
                .iter()
                .map(|&ip| dst.intern_neighbor(ip))
                .collect()
        };
        let loc_nh_slots = intern_nhs(loc_table, rib);
        let mp_nh_slots = vrf_mp_overrides.map_or_default(|mp| intern_nhs(mp, rib));
        let (ebgp_ad, ibgp_ad, local_ad) = bgp_admin_distances(config, vrf);
        let (agg_ad, install_agg_discard) = bgp_aggregate_rib_policy(config, vrf, local_ad);
        let agg_prefixes: Vec<IpPrefix> = if install_agg_discard {
            config
                .routing
                .bgp_processes
                .iter()
                .filter(|p| p.vrf == *vrf)
                .flat_map(|p| {
                    p.aggregates
                        .iter()
                        .map(|a| canonical_prefix(a.prefix))
                        .filter(|pfx| !p.advertise_only_aggregates.contains(pfx))
                })
                .collect()
        } else {
            Vec::new()
        };

        rib.recursive_candidates.reserve(loc_table.len());
        for entry in loc_table.iter() {
            let (use_mp, slice) = vrf_mp_overrides
                .and_then(|t| {
                    let s = t.lookup_prefix_id(entry.prefix);
                    (!s.is_empty()).then_some((true, s))
                })
                .unwrap_or_else(|| (false, std::slice::from_ref(entry)));
            let nh_slots = if use_mp { &mp_nh_slots } else { &loc_nh_slots };
            for &e in slice {
                let (Some(prefix), Some(attrs)) = (
                    route_arena.prefixes.get(e.prefix),
                    route_arena.path_attrs.get(e.attr),
                ) else {
                    continue;
                };
                if attrs.locally_originated {
                    if agg_prefixes.contains(&prefix) {
                        rib.insert_direct(
                            prefix,
                            CompactRoute {
                                protocol: RouteProtocol::Ibgp,
                                admin_distance: agg_ad,
                                metric: 0,
                                next_hop: CompactNextHop::Discard,
                                tag: attrs.tag,
                            },
                        );
                    }
                    continue;
                }
                let Some(&neighbor) = nh_slots.get(usize::from(e.nh_slot())) else {
                    continue;
                };
                let (protocol, admin_distance) = if attrs.is_ebgp {
                    (RouteProtocol::Ebgp, ebgp_ad)
                } else {
                    (RouteProtocol::Ibgp, ibgp_ad)
                };
                let nh_ip = rib.neighbors[usize::from(neighbor.0)];
                let next_hop = if matches!(nh_ip, IpAddr::V6(v6) if (v6.segments()[0] & 0xffc0) == 0xfe80)
                    && let Some(ll_iface) =
                        find_link_local_peer_iface(topology, device_name, vrf, nh_ip)
                {
                    CompactNextHop::Forward {
                        iface: rib.intern_iface(ll_iface),
                        neighbor,
                    }
                } else {
                    CompactNextHop::Ip { neighbor }
                };
                insert_or_queue_direct(
                    rib,
                    prefix,
                    CompactRoute {
                        protocol,
                        admin_distance,
                        metric: attrs.med,
                        next_hop,
                        tag: attrs.tag,
                    },
                );
            }
        }
    }
}

pub(super) fn populate_direct_isis(
    device_name: &str,
    isis_tables: &IsisTables,
    vrfs: &mut BTreeMap<String, DirectVrfRib>,
) {
    for_each_device_vrf_table(isis_tables, device_name, vrfs, |rib, routes| {
        for r in routes.values().flatten().filter(|r| !r.locally_originated) {
            let protocol = match r.level {
                IsisLevel::Level1 => RouteProtocol::IsisL1,
                IsisLevel::Level2 | IsisLevel::Level1_2 => RouteProtocol::IsisL2,
            };
            let next_hop = rib.intern_rib_next_hop(&r.next_hop);
            insert_or_queue_direct(
                rib,
                r.prefix,
                CompactRoute {
                    protocol,
                    admin_distance: ISIS_ADMIN_DISTANCE,
                    metric: r.metric,
                    next_hop,
                    tag: None,
                },
            );
        }
    });
}

pub(super) fn insert_direct_forward(
    rib: &mut DirectVrfRib,
    prefix: IpPrefix,
    protocol: RouteProtocol,
    admin_distance: u8,
    metric: u32,
    iface: Option<&str>,
    nh_ip: Option<IpAddr>,
) {
    let (Some(iface), Some(nh_ip)) = (iface, nh_ip) else {
        return;
    };
    let next_hop = CompactNextHop::Forward {
        iface: rib.intern_iface(iface),
        neighbor: rib.intern_neighbor(nh_ip),
    };
    rib.insert_direct(
        prefix,
        CompactRoute {
            protocol,
            admin_distance,
            metric,
            next_hop,
            tag: None,
        },
    );
}

pub(super) fn populate_direct_eigrp(
    device_name: &str,
    eigrp_tables: &EigrpTables,
    vrfs: &mut BTreeMap<String, DirectVrfRib>,
) {
    for_each_device_vrf_table(eigrp_tables, device_name, vrfs, |rib, routes_by_key| {
        for r in routes_by_key.values().flatten() {
            let proto = if r.is_external {
                RouteProtocol::EigrpExternal
            } else {
                RouteProtocol::EigrpInternal
            };
            insert_direct_forward(
                rib,
                r.prefix,
                proto,
                r.admin_distance,
                r.metric,
                r.egress_iface.as_deref(),
                r.next_hop_ip,
            );
        }
    });
}

pub(super) fn populate_direct_rip(
    device_name: &str,
    rip_tables: &RipTables,
    vrfs: &mut BTreeMap<String, DirectVrfRib>,
) {
    for_each_device_vrf_table(rip_tables, device_name, vrfs, |rib, routes_by_prefix| {
        for r in routes_by_prefix.values().flatten() {
            insert_direct_forward(
                rib,
                r.prefix,
                RouteProtocol::Rip,
                r.admin_distance,
                r.hops,
                r.egress_iface.as_deref(),
                r.next_hop_ip,
            );
        }
    });
}

pub(super) fn populate_direct_ospfv3(
    device_name: &str,
    ospfv3_tables: &Ospfv3Tables,
    vrfs: &mut BTreeMap<String, DirectVrfRib>,
) {
    for_each_device_vrf_table(ospfv3_tables, device_name, vrfs, |rib, by_prefix| {
        for r in by_prefix.values().flatten() {
            let next_hop = rib.intern_rib_next_hop(&r.next_hop);
            insert_or_queue_direct(
                rib,
                r.prefix,
                CompactRoute {
                    protocol: r.protocol,
                    admin_distance: OSPF_ADMIN_DISTANCE,
                    metric: r.cost,
                    next_hop,
                    tag: None,
                },
            );
        }
    });
}

pub(super) fn init_direct_vrfs(
    vrf_names: impl IntoIterator<Item = String>,
    config: &NeutralConfig,
) -> BTreeMap<String, DirectVrfRib> {
    let mut vrfs: BTreeMap<String, DirectVrfRib> = vrf_names
        .into_iter()
        .map(|v| {
            let max_ecmp = config.vrfs.get(&v).and_then(|vc| vc.max_ecmp_paths);
            let rib = DirectVrfRib::new(v.clone(), max_ecmp);
            (v, rib)
        })
        .collect();
    populate_direct_connected(config, &mut vrfs);
    populate_direct_static(config, &mut vrfs);
    vrfs
}

pub(super) fn finalize_direct_vrfs(
    vrfs: &mut BTreeMap<String, DirectVrfRib>,
    config: &NeutralConfig,
) {
    for rib in vrfs.values_mut() {
        rib.finalize_and_resolve(config);
        rib.pre_sort_for_packing();
    }
}

pub(super) fn build_initial_device_direct_ribs(
    config: &NeutralConfig,
) -> BTreeMap<String, DirectVrfRib> {
    let mut vrfs = init_direct_vrfs(collect_base_device_vrf_names(config), config);
    finalize_direct_vrfs(&mut vrfs, config);
    vrfs
}

impl DirectVrfRib {
    pub(super) fn pre_sort_for_packing(&mut self) {
        let raw: Vec<(IpPrefix, CompactBucket)> =
            std::mem::take(&mut self.routes).into_iter().collect();
        if raw.len() >= 256 {
            let mut v4_keyed: Vec<(u64, u32)> = Vec::with_capacity(raw.len());
            let mut v6_indices: Vec<usize> = Vec::new();
            for (idx, (p, _)) in raw.iter().enumerate() {
                match *p {
                    IpPrefix::V4(v4) => {
                        let key =
                            (u64::from(v4.addr().to_bits()) << 8) | u64::from(v4.prefix_len());
                        #[allow(clippy::cast_possible_truncation)]
                        v4_keyed.push((key, idx as u32));
                    }
                    IpPrefix::V6(_) => v6_indices.push(idx),
                }
            }
            hier_config_simd::radix_sort_u64_with_u32_simd(&mut v4_keyed);
            if v6_indices.len() > 1 {
                v6_indices.sort_unstable_by_key(|&idx| raw[idx].0);
            }
            let mut slots: Vec<Option<(IpPrefix, CompactBucket)>> =
                raw.into_iter().map(Some).collect();
            let mut ordered = Vec::with_capacity(slots.len());
            for (_, idx) in v4_keyed {
                if let Some(entry) = slots[idx as usize].take() {
                    ordered.push(entry);
                }
            }
            for idx in v6_indices {
                if let Some(entry) = slots[idx].take() {
                    ordered.push(entry);
                }
            }
            self.sorted_routes = ordered;
        } else {
            let mut ordered = raw;
            ordered.sort_unstable_by_key(|(p, _)| *p);
            self.sorted_routes = ordered;
        }
    }
}

pub(super) fn build_device_direct_ribs(
    device_name: &str,
    config: &NeutralConfig,
    flags: &ActiveProtocolFlags<'_>,
    tables: &IterationTables<'_>,
    device_packed_ribs: Option<&BTreeMap<String, PackedVrfRib>>,
    route_arena: &RouteArena,
) -> BTreeMap<String, DirectVrfRib> {
    let mut vrfs = init_direct_vrfs(
        collect_device_vrf_names_direct(device_name, config, flags, tables),
        config,
    );
    populate_direct_ospf(device_name, tables.ospf_ctx, tables.ospf_state, &mut vrfs);
    if flags.has_isis() {
        populate_direct_isis(device_name, tables.isis_tables, &mut vrfs);
    }
    populate_direct_bgp(
        device_name,
        config,
        tables.topology,
        tables.bgp_loc_tables,
        tables.bgp_mp_overrides,
        route_arena,
        &mut vrfs,
    );
    if flags.has_eigrp() {
        populate_direct_eigrp(device_name, tables.eigrp_tables, &mut vrfs);
    }
    if flags.has_rip() {
        populate_direct_rip(device_name, tables.rip_tables, &mut vrfs);
    }
    if flags.has_ospfv3() {
        populate_direct_ospfv3(device_name, tables.ospfv3_tables, &mut vrfs);
    }
    if flags.has_evpn() {
        for_each_evpn_type5_rib_route(
            device_name,
            config,
            tables.evpn_tables,
            device_packed_ribs,
            route_arena,
            tables.blocked_vxlan_vteps,
            |dst_vrf, prefix, metric, vni, nh| {
                let Some(rib) = vrfs.get_mut(dst_vrf) else {
                    return;
                };
                let next_hop = match nh {
                    Ok((egress_iface, vtep_ip)) => {
                        let iface = rib.intern_iface(egress_iface);
                        let neighbor = rib.intern_neighbor(vtep_ip);
                        CompactNextHop::Forward { iface, neighbor }
                    }
                    Err(origin_vrf) => {
                        let vrf = rib.intern_vrf(origin_vrf);
                        CompactNextHop::NextVrf { vrf }
                    }
                };
                rib.insert_direct(
                    canonical_prefix(prefix),
                    CompactRoute {
                        protocol: RouteProtocol::EvpnType5,
                        admin_distance: crate::rib::EVPN_ADMIN_DISTANCE,
                        metric,
                        next_hop,
                        tag: Some(vni),
                    },
                );
            },
        );
    }

    finalize_direct_vrfs(&mut vrfs, config);
    vrfs
}

pub(super) struct DirectPackState<'a> {
    pub(super) src_ifaces: &'a [String],
    pub(super) src_neighbors: &'a [IpAddr],
    pub(super) src_vrfs: &'a [String],
    pub(super) iface_remap: Vec<Option<IfaceOrdinal>>,
    pub(super) neighbor_remap: Vec<Option<NeighborSlot>>,
    pub(super) vrf_remap: Vec<Option<VrfId>>,
    pub(super) ifaces: Vec<String>,
    pub(super) neighbors: Vec<IpAddr>,
    pub(super) next_vrfs: Vec<String>,
    pub(super) overflow: Vec<(u32, Option<u32>)>,
    pub(super) overflow_map: FxHashMap<(u32, Option<u32>), u16>,
}

impl<'a> DirectPackState<'a> {
    pub(super) fn new(direct: &'a DirectVrfRib) -> Self {
        Self {
            src_ifaces: &direct.ifaces,
            src_neighbors: &direct.neighbors,
            src_vrfs: &direct.next_vrfs,
            iface_remap: vec![None; direct.ifaces.len()],
            neighbor_remap: vec![None; direct.neighbors.len()],
            vrf_remap: vec![None; direct.next_vrfs.len()],
            ifaces: Vec::with_capacity(direct.ifaces.len()),
            neighbors: Vec::with_capacity(direct.neighbors.len()),
            next_vrfs: Vec::with_capacity(direct.next_vrfs.len()),
            overflow: Vec::new(),
            overflow_map: FxHashMap::default(),
        }
    }

    #[inline]
    pub(super) fn remap_slot<T: Clone, Id: Copy>(
        src: &[T],
        remap: &mut [Option<Id>],
        dst: &mut Vec<T>,
        idx: usize,
        wrap: impl FnOnce(u16) -> Id,
    ) -> Id {
        if let Some(mapped) = remap[idx] {
            return mapped;
        }
        let next = wrap(u16::try_from(dst.len()).unwrap_or_else(|_| unreachable!()));
        dst.push(src[idx].clone());
        remap[idx] = Some(next);
        next
    }

    #[inline]
    pub(super) fn remap_next_hop(&mut self, nh: CompactNextHop) -> CompactNextHop {
        let mut r_if = |ord: IfaceOrdinal| {
            Self::remap_slot(
                self.src_ifaces,
                &mut self.iface_remap,
                &mut self.ifaces,
                usize::from(ord.0),
                IfaceOrdinal,
            )
        };
        let mut r_nh = |slot: NeighborSlot| {
            if slot.is_none() {
                NeighborSlot::NONE
            } else {
                Self::remap_slot(
                    self.src_neighbors,
                    &mut self.neighbor_remap,
                    &mut self.neighbors,
                    usize::from(slot.0),
                    NeighborSlot,
                )
            }
        };
        match nh {
            CompactNextHop::Connected { iface } => CompactNextHop::Connected { iface: r_if(iface) },
            CompactNextHop::Forward { iface, neighbor } => CompactNextHop::Forward {
                iface: r_if(iface),
                neighbor: r_nh(neighbor),
            },
            CompactNextHop::Ip { neighbor } => CompactNextHop::Ip {
                neighbor: r_nh(neighbor),
            },
            CompactNextHop::Discard => CompactNextHop::Discard,
            CompactNextHop::NextVrf { vrf } => CompactNextHop::NextVrf {
                vrf: Self::remap_slot(
                    self.src_vrfs,
                    &mut self.vrf_remap,
                    &mut self.next_vrfs,
                    usize::from(vrf.0),
                    VrfId,
                ),
            },
        }
    }

    pub(super) fn pack_bucket_with(
        &mut self,
        prefix: IpPrefix,
        bucket: &CompactBucket,
        out: &mut Vec<PackedRibEntry>,
        mut resolve_prefix: impl FnMut(IpPrefix) -> Option<crate::route_arena::PrefixId>,
        mut resolve_nh_group: impl FnMut(
            Vec<CompactNextHop>,
        ) -> Option<crate::route_arena::NextHopGroupId>,
    ) -> bool {
        let Some(prefix_id) = resolve_prefix(prefix) else {
            return false;
        };
        let mut emit = |overflow: &mut Vec<(u32, Option<u32>)>,
                        overflow_map: &mut FxHashMap<(u32, Option<u32>), u16>,
                        proto: RouteProtocol,
                        ad: u8,
                        metric: u32,
                        tag: Option<u32>,
                        nhs: Vec<CompactNextHop>|
         -> bool {
            let Some(nh_group) = resolve_nh_group(nhs) else {
                return false;
            };
            let metric_slot = PackedVrfRib::encode_metric_tag(metric, tag, overflow, overflow_map);
            out.push(PackedRibEntry {
                prefix: prefix_id,
                nh_group,
                proto_ad: PackedRibEntry::pack_proto_ad(proto, ad),
                metric_slot,
            });
            true
        };
        match bucket {
            CompactBucket::One(route) => {
                let nh = self.remap_next_hop(route.next_hop);
                emit(
                    &mut self.overflow,
                    &mut self.overflow_map,
                    route.protocol,
                    route.admin_distance,
                    route.metric,
                    route.tag,
                    vec![nh],
                )
            }
            CompactBucket::Many(routes) => {
                let first = &routes[0];
                let uniform_meta = routes.iter().all(|r| {
                    r.protocol == first.protocol
                        && r.admin_distance == first.admin_distance
                        && r.metric == first.metric
                        && r.tag == first.tag
                });
                if uniform_meta {
                    let nhs: Vec<_> = routes
                        .iter()
                        .map(|r| self.remap_next_hop(r.next_hop))
                        .collect();
                    emit(
                        &mut self.overflow,
                        &mut self.overflow_map,
                        first.protocol,
                        first.admin_distance,
                        first.metric,
                        first.tag,
                        nhs,
                    )
                } else {
                    let mut by_meta: BTreeMap<
                        (RouteProtocol, u8, u32, Option<u32>),
                        Vec<CompactNextHop>,
                    > = BTreeMap::new();
                    for r in routes {
                        let nh = self.remap_next_hop(r.next_hop);
                        by_meta
                            .entry((r.protocol, r.admin_distance, r.metric, r.tag))
                            .or_default()
                            .push(nh);
                    }
                    for ((proto, ad, metric, tag), nhs) in by_meta {
                        if !emit(
                            &mut self.overflow,
                            &mut self.overflow_map,
                            proto,
                            ad,
                            metric,
                            tag,
                            nhs,
                        ) {
                            return false;
                        }
                    }
                    true
                }
            }
        }
    }

    pub(super) fn pack_bucket(
        &mut self,
        prefix: IpPrefix,
        bucket: &CompactBucket,
        arena: &mut RouteArena,
        out: &mut Vec<PackedRibEntry>,
    ) {
        let _ = self.pack_bucket_with(
            prefix,
            bucket,
            out,
            |p| Some(arena.prefixes.intern(p)),
            |nhs| {
                if nhs.len() == 1
                    && let Some(id) = arena.next_hop_groups.lookup(&nhs)
                {
                    return Some(id);
                }
                Some(arena.next_hop_groups.intern(nhs))
            },
        );
    }

    pub(super) fn try_pack_bucket_readonly(
        &mut self,
        prefix: IpPrefix,
        bucket: &CompactBucket,
        arena: &RouteArena,
        out: &mut Vec<PackedRibEntry>,
    ) -> bool {
        self.pack_bucket_with(
            prefix,
            bucket,
            out,
            |p| arena.prefixes.lookup(p),
            |mut nhs| {
                if nhs.len() > 1 {
                    nhs.sort_unstable();
                    nhs.dedup();
                }
                arena.next_hop_groups.lookup(&nhs)
            },
        )
    }
}

pub(super) fn pack_direct_vrf_rib_passes(
    direct: &DirectVrfRib,
    mut pack_one: impl FnMut(
        &mut DirectPackState<'_>,
        IpPrefix,
        &CompactBucket,
        &mut Vec<PackedRibEntry>,
    ) -> bool,
) -> Option<PackedVrfRib> {
    let sorted_entries = &direct.sorted_routes;
    let mut state = DirectPackState::new(direct);
    let mut remote_entries = Vec::with_capacity(sorted_entries.len());
    let mut local_entries = Vec::new();

    let static_prefix_count = sorted_entries
        .iter()
        .filter(|(_, b)| !b.is_connected() && b.is_static())
        .count();
    let statics_are_local = static_prefix_count <= crate::route_arena::MAX_LOCAL_STATIC_ENTRIES;
    let is_local =
        |bucket: &CompactBucket| bucket.is_connected() || (statics_are_local && bucket.is_static());

    for (prefix, bucket) in sorted_entries {
        if !is_local(bucket) && !pack_one(&mut state, *prefix, bucket, &mut remote_entries) {
            return None;
        }
    }
    for (prefix, bucket) in sorted_entries {
        if is_local(bucket) && !pack_one(&mut state, *prefix, bucket, &mut local_entries) {
            return None;
        }
    }

    let DirectPackState {
        ifaces,
        neighbors,
        next_vrfs,
        overflow,
        ..
    } = state;

    Some(PackedVrfRib::from_parts(
        direct.vrf.clone(),
        remote_entries,
        local_entries,
        ifaces,
        neighbors,
        next_vrfs,
        overflow,
    ))
}

pub(super) fn try_pack_direct_vrf_rib_readonly(
    direct: &DirectVrfRib,
    route_arena: &RouteArena,
) -> Option<PackedVrfRib> {
    if direct.sorted_routes.is_empty() && !direct.routes.is_empty() {
        return None;
    }
    pack_direct_vrf_rib_passes(direct, |state, p, b, out| {
        state.try_pack_bucket_readonly(p, b, route_arena, out)
    })
}

pub(super) fn pack_direct_vrf_rib_opt(
    mut direct: DirectVrfRib,
    route_arena: &mut RouteArena,
    rib_cache: Option<&mut SharedRibCache>,
) -> PackedVrfRib {
    if direct.sorted_routes.is_empty() && !direct.routes.is_empty() {
        direct.pre_sort_for_packing();
    }
    let mut packed = pack_direct_vrf_rib_passes(&direct, |state, p, b, out| {
        state.pack_bucket(p, b, route_arena, out);
        true
    })
    .unwrap_or_else(|| unreachable!());
    if let Some(cache) = rib_cache
        && !packed.shared_remote().is_empty()
    {
        cache.intern_rib(&mut packed);
    }
    packed
}

pub(super) fn pack_device_direct_vrfs_opt(
    direct_vrfs: BTreeMap<String, DirectVrfRib>,
    route_arena: &mut RouteArena,
    mut rib_cache: Option<&mut SharedRibCache>,
) -> BTreeMap<String, PackedVrfRib> {
    let mut packed = BTreeMap::new();
    for (vrf, direct) in direct_vrfs {
        packed.insert(
            vrf,
            pack_direct_vrf_rib_opt(direct, route_arena, rib_cache.as_deref_mut()),
        );
    }
    packed
}

#[allow(clippy::too_many_lines, clippy::type_complexity)]
pub(super) fn precompute_stub_remote_templates(
    devices: &[(&str, &NeutralConfig)],
    flags: &ActiveProtocolFlags<'_>,
    tables: &IterationTables<'_>,
    route_arena: &mut RouteArena,
    rib_cache: &mut SharedRibCache,
) -> FxHashMap<StubRemoteKey, StubRemoteTemplate> {
    let mut templates = FxHashMap::default();
    if devices.len() < 32 {
        return templates;
    }
    let (Some(ospf_ctx), Some(ospf_state)) = (tables.ospf_ctx, tables.ospf_state) else {
        return templates;
    };

    // Collect unique stub projection keys shared by >= 4 devices so 1-off keys don't
    // pay template overhead, and build the surviving templates in parallel.
    let mut key_counts: FxHashMap<StubRemoteKey, (usize, Option<(&PackedBgpTable, usize)>)> =
        FxHashMap::default();
    for &(device_name, model) in devices {
        if flags.leaking_devices.contains(device_name)
            || flags.tracked_route_devices.contains(device_name)
            || (flags.has_evpn() && tables.evpn_tables.contains_device(device_name))
        {
            continue;
        }
        for_each_device_ospf_vrf(device_name, ospf_ctx, ospf_state, |view| {
            let Some((ospf_key, (_, ospf_peer_ip), _)) = view.stub_projection_info() else {
                return;
            };
            let vrf = view.vrf();
            if model.routing.bgp_processes.iter().any(|p| {
                p.vrf == vrf
                    && (!p.aggregates.is_empty()
                        || p.default_local_weight.is_some()
                        || p.distance_ebgp.is_some()
                        || p.distance_ibgp.is_some()
                        || p.distance_local.is_some())
            }) || model.routing.ospf_processes.iter().any(|p| {
                p.vrf == vrf
                    && p.advanced.as_deref().is_some_and(|o| {
                        o.admin_distance.is_some() || o.external_admin_distance.is_some()
                    })
            }) {
                return;
            }
            if bgp_table_get(tables.bgp_mp_overrides, device_name, vrf).is_some() {
                return;
            }
            let rep_bgp = match bgp_table_get(tables.bgp_loc_tables, device_name, vrf) {
                Some(bgp) => {
                    if let Some(peer_slot) =
                        bgp.next_hops().iter().position(|&ip| ip == ospf_peer_ip)
                    {
                        Some((bgp, peer_slot))
                    } else if bgp.entries().iter().all(|e| {
                        route_arena
                            .path_attrs
                            .get(e.attr)
                            .is_some_and(|a| a.locally_originated)
                    }) {
                        // Iteration 1 before peers advertise: local-only BGP contributes 0 RIB routes.
                        None
                    } else {
                        return;
                    }
                }
                None => None,
            };
            let bgp_shared_ptr = rep_bgp.map_or(0, |(b, _)| b.entries().as_ptr() as usize);
            let entry = key_counts
                .entry(StubRemoteKey {
                    ospf: ospf_key,
                    bgp_shared_ptr,
                })
                .or_insert((0, rep_bgp));
            entry.0 += 1;
        });
    }

    let work_items: Vec<(StubRemoteKey, Option<(&PackedBgpTable, usize)>)> = key_counts
        .into_iter()
        .filter_map(|(key, (count, rep_bgp))| (count >= 4).then_some((key, rep_bgp)))
        .collect();
    if work_items.is_empty() {
        return templates;
    }

    // Pre-intern common small local next-hop groups so parallel read-only local packing
    // hits 100% on the first iteration without falling back to full direct RIB builds.
    route_arena
        .next_hop_groups
        .intern(vec![CompactNextHop::Discard]);
    for slot in 0..4u16 {
        route_arena
            .next_hop_groups
            .intern(vec![CompactNextHop::Connected {
                iface: IfaceOrdinal(slot),
            }]);
        route_arena.next_hop_groups.intern(vec![CompactNextHop::Ip {
            neighbor: NeighborSlot(slot),
        }]);
    }

    let build_one = |key: StubRemoteKey,
                     rep_bgp: Option<(&PackedBgpTable, usize)>,
                     arena_ref: &RouteArena|
     -> Option<(
        StubRemoteKey,
        DirectVrfRib,
        Vec<(IpPrefix, RouteProtocol, u32)>,
    )> {
        if let Some((bgp, peer_slot)) = rep_bgp {
            let uniform_peer = bgp.entries().iter().all(|e| {
                arena_ref
                    .path_attrs
                    .get(e.attr)
                    .is_some_and(|a| a.locally_originated || usize::from(e.nh_slot()) == peer_slot)
            });
            if !uniform_peer {
                return None;
            }
        }
        let mut rib = DirectVrfRib::new(DEFAULT_VRF.to_string(), None);
        let uplink_iface = rib.intern_iface("__stub_uplink__");
        let uplink_peer = rib.intern_neighbor(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        let ospf_nh = CompactNextHop::Forward {
            iface: uplink_iface,
            neighbor: uplink_peer,
        };
        let mut ospf_routes_for_fallback: Vec<(IpPrefix, RouteProtocol, u32)> = Vec::new();
        let has_bgp = rep_bgp.is_some();
        crate::ospf_advanced::for_each_ospf_stub_template_route(
            ospf_ctx,
            ospf_state,
            key.ospf,
            |prefix, protocol, cost| {
                if has_bgp {
                    ospf_routes_for_fallback.push((prefix, protocol, cost));
                }
                rib.insert_direct(
                    prefix,
                    CompactRoute {
                        protocol,
                        admin_distance: OSPF_ADMIN_DISTANCE,
                        metric: cost,
                        next_hop: ospf_nh,
                        tag: None,
                    },
                );
            },
        );
        if let Some((bgp, _)) = rep_bgp {
            for entry in bgp.entries().as_ref() {
                let Some(prefix) = arena_ref.prefixes.get(entry.prefix) else {
                    continue;
                };
                let Some(attrs) = arena_ref.path_attrs.get(entry.attr) else {
                    continue;
                };
                if attrs.locally_originated {
                    continue;
                }
                rib.insert_direct(
                    prefix,
                    CompactRoute {
                        protocol: if attrs.is_ebgp {
                            RouteProtocol::Ebgp
                        } else {
                            RouteProtocol::Ibgp
                        },
                        admin_distance: if attrs.is_ebgp {
                            EBGP_ADMIN_DISTANCE
                        } else {
                            IBGP_ADMIN_DISTANCE
                        },
                        metric: attrs.med,
                        next_hop: CompactNextHop::Ip {
                            neighbor: uplink_peer,
                        },
                        tag: attrs.tag,
                    },
                );
            }
        }
        rib.pre_sort_for_packing();
        Some((key, rib, ospf_routes_for_fallback))
    };

    let workers = crate::parallel_worker_count(work_items.len());
    let built_ribs = {
        let arena_ref: &RouteArena = route_arena;
        crate::parallel_chunk_flat_map(&work_items, workers, |chunk| {
            chunk
                .iter()
                .filter_map(|&(key, rep_bgp)| build_one(key, rep_bgp, arena_ref))
                .collect()
        })
    };

    let ospf_nh_group = route_arena
        .next_hop_groups
        .intern(vec![CompactNextHop::Forward {
            iface: IfaceOrdinal(0),
            neighbor: NeighborSlot(0),
        }]);

    for (key, rib, ospf_routes_for_fallback) in built_ribs {
        let mut state = DirectPackState::new(&rib);
        let mut remote_entries = Vec::with_capacity(rib.sorted_routes.len());
        for (prefix, bucket) in &rib.sorted_routes {
            state.pack_bucket(*prefix, bucket, route_arena, &mut remote_entries);
        }
        let mut ospf_fallback = FxHashMap::default();
        if !ospf_routes_for_fallback.is_empty() {
            for (prefix, protocol, cost) in ospf_routes_for_fallback {
                if let Some(pid) = route_arena.prefixes.lookup(prefix) {
                    let metric_slot = PackedVrfRib::encode_metric_tag(
                        cost,
                        None,
                        &mut state.overflow,
                        &mut state.overflow_map,
                    );
                    ospf_fallback.insert(
                        pid,
                        PackedRibEntry {
                            prefix: pid,
                            nh_group: ospf_nh_group,
                            proto_ad: PackedRibEntry::pack_proto_ad(protocol, OSPF_ADMIN_DISTANCE),
                            metric_slot,
                        },
                    );
                }
            }
        }
        let DirectPackState {
            ifaces,
            neighbors,
            next_vrfs,
            overflow,
            ..
        } = state;
        // Require canonical slot 0 for uplink iface/neighbor so per-device bindings match.
        if ifaces.len() != 1 || neighbors.len() != 1 || !next_vrfs.is_empty() {
            continue;
        }
        let mut tmp = PackedVrfRib::from_parts(
            DEFAULT_VRF.to_string(),
            remote_entries,
            Vec::new(),
            ifaces,
            neighbors,
            next_vrfs,
            overflow,
        );
        rib_cache.intern_rib(&mut tmp);
        templates.insert(
            key,
            StubRemoteTemplate {
                shared_remote: Arc::clone(tmp.shared_remote()),
                overflow: tmp.metric_tag_overflow().to_vec().into_boxed_slice(),
                ospf_fallback,
            },
        );
    }

    templates
}

#[allow(
    clippy::too_many_lines,
    clippy::cognitive_complexity,
    clippy::type_complexity
)]
pub(super) fn try_build_device_stub_template_ribs(
    device_name: &str,
    model: &NeutralConfig,
    flags: &ActiveProtocolFlags<'_>,
    tables: &IterationTables<'_>,
    route_arena: &RouteArena,
    stub_templates: &FxHashMap<StubRemoteKey, StubRemoteTemplate>,
) -> Option<BTreeMap<String, PackedVrfRib>> {
    let (Some(ospf_ctx), Some(ospf_state)) = (tables.ospf_ctx, tables.ospf_state) else {
        return None;
    };
    if model.routing.bgp_processes.iter().any(|p| {
        p.distance_ebgp.is_some() || p.distance_ibgp.is_some() || p.distance_local.is_some()
    }) || model.routing.ospf_processes.iter().any(|p| {
        p.advanced
            .as_deref()
            .is_some_and(|o| o.admin_distance.is_some() || o.external_admin_distance.is_some())
    }) {
        return None;
    }

    // Collect OSPF stub info per VRF; bail if any VRF on this device has non-stub OSPF.
    let mut ospf_stubs: FxHashMap<
        String,
        (
            crate::ospf_advanced::OspfStubProjectionKey,
            (&str, IpAddr),
            Vec<IpPrefix>,
        ),
    > = FxHashMap::default();
    let mut has_non_stub_ospf = false;
    for_each_device_ospf_vrf(device_name, ospf_ctx, ospf_state, |view| {
        if let Some(info) = view.stub_projection_info() {
            ospf_stubs.insert(view.vrf().to_string(), info);
        } else {
            has_non_stub_ospf = true;
        }
    });
    if has_non_stub_ospf || ospf_stubs.is_empty() {
        return None;
    }

    let mut local_vrfs = init_direct_vrfs(
        collect_device_vrf_names_direct(device_name, model, flags, tables),
        model,
    );
    finalize_direct_vrfs(&mut local_vrfs, model);

    let mut packed_vrfs: BTreeMap<String, PackedVrfRib> = BTreeMap::new();
    for (vrf, direct_local) in local_vrfs {
        let key_pair = (device_name.to_string(), vrf.clone());
        let has_remote_eigrp = flags.has_eigrp()
            && tables.eigrp_tables.get(&key_pair).is_some_and(|by_key| {
                by_key.values().any(|rs| {
                    rs.iter()
                        .any(|r| r.egress_iface.is_some() && r.next_hop_ip.is_some())
                })
            });
        let has_isis = flags.has_isis() && tables.isis_tables.contains_key(&key_pair);
        let has_rip = flags.has_rip() && tables.rip_tables.contains_key(&key_pair);
        let has_ospfv3 = flags.has_ospfv3() && tables.ospfv3_tables.contains_key(&key_pair);
        if has_isis || has_remote_eigrp || has_rip || has_ospfv3 {
            return None;
        }
        let Some((ospf_key, (ospf_iface, ospf_peer_ip), ospf_local_prefixes)) =
            ospf_stubs.get(&vrf)
        else {
            if bgp_table_get(tables.bgp_loc_tables, device_name, &vrf).is_some() {
                return None;
            }
            let packed = try_pack_direct_vrf_rib_readonly(&direct_local, route_arena)?;
            packed_vrfs.insert(vrf, packed);
            continue;
        };

        if bgp_table_get(tables.bgp_mp_overrides, device_name, &vrf).is_some()
            || model
                .routing
                .bgp_processes
                .iter()
                .any(|p| p.vrf == vrf && !p.aggregates.is_empty())
        {
            return None;
        }
        let bgp_opt = bgp_table_get(tables.bgp_loc_tables, device_name, &vrf);
        let mut bgp_remote_overrides: Vec<(crate::route_arena::PrefixId, CompactRoute)> =
            Vec::new();
        let bgp_shared_ptr = if let Some(bgp) = bgp_opt {
            if let Some(peer_slot) = bgp.next_hops().iter().position(|&ip| ip == *ospf_peer_ip) {
                // Verify ospf_peer_ip is reachable via this VRF's local routes so BGP recursive
                // next-hops resolve identically to the template.
                let peer_reachable = direct_local
                    .sorted_routes
                    .iter()
                    .any(|(pfx, _)| prefix_contains(*pfx, *ospf_peer_ip));
                if !peer_reachable {
                    return None;
                }
                for entry in bgp.local_overrides() {
                    let attrs = route_arena.path_attrs.get(entry.attr)?;
                    if attrs.locally_originated {
                        continue;
                    }
                    if usize::from(entry.nh_slot()) != peer_slot {
                        return None;
                    }
                    // Only eBGP (AD 20) strictly beats any OSPF (AD 110) route in the template;
                    // bail on iBGP overrides so full AD/metric tie-breaking runs.
                    if !attrs.is_ebgp {
                        return None;
                    }
                    bgp_remote_overrides.push((
                        entry.prefix,
                        CompactRoute {
                            protocol: RouteProtocol::Ebgp,
                            admin_distance: EBGP_ADMIN_DISTANCE,
                            metric: attrs.med,
                            next_hop: CompactNextHop::Ip {
                                neighbor: NeighborSlot(0),
                            },
                            tag: attrs.tag,
                        },
                    ));
                }
                bgp.entries().as_ptr() as usize
            } else {
                // Local-only BGP table (e.g. Iteration 1 before peers advertise): verify all
                // entries are locally originated so BGP contributes 0 RIB routes.
                let all_local = bgp.entries().iter().chain(bgp.local_overrides()).all(|e| {
                    route_arena
                        .path_attrs
                        .get(e.attr)
                        .is_some_and(|a| a.locally_originated)
                });
                if !all_local {
                    return None;
                }
                0
            }
        } else {
            0
        };

        let template = stub_templates.get(&StubRemoteKey {
            ospf: *ospf_key,
            bgp_shared_ptr,
        })?;

        let static_prefix_count = direct_local
            .sorted_routes
            .iter()
            .filter(|(_, b)| !b.is_connected() && b.is_static())
            .count();
        if static_prefix_count > crate::route_arena::MAX_LOCAL_STATIC_ENTRIES {
            return None;
        }
        // Ensure every local Connected/Static route has AD < 20 so it strictly wins over
        // remote OSPF (110) and eBGP (20) / iBGP (200) routes.
        for (_, bucket) in &direct_local.sorted_routes {
            let best_ad = match bucket {
                CompactBucket::One(r) => r.admin_distance,
                CompactBucket::Many(rs) => rs.first().map_or(u8::MAX, |r| r.admin_distance),
            };
            if best_ad >= EBGP_ADMIN_DISTANCE {
                return None;
            }
        }

        // Pack local entries with slot 0 pre-bound to `(ospf_iface, ospf_peer_ip)` and
        // `overflow` pre-seeded with `template.overflow`.
        let mut state = DirectPackState::new(&direct_local);
        state.ifaces.push((*ospf_iface).to_string());
        for (i, name) in direct_local.ifaces.iter().enumerate() {
            if name == *ospf_iface {
                state.iface_remap[i] = Some(IfaceOrdinal(0));
            }
        }
        state.neighbors.push(*ospf_peer_ip);
        for (i, &ip) in direct_local.neighbors.iter().enumerate() {
            if ip == *ospf_peer_ip {
                state.neighbor_remap[i] = Some(NeighborSlot(0));
            }
        }
        for (idx, &ov) in template.overflow.iter().enumerate() {
            state.overflow.push(ov);
            if let Ok(slot) = u16::try_from(idx) {
                state.overflow_map.insert(ov, slot);
            }
        }

        let mut local_entries = Vec::with_capacity(direct_local.sorted_routes.len());
        let mut local_prefix_ids: FxHashSet<crate::route_arena::PrefixId> =
            FxHashSet::with_capacity_and_hasher(
                direct_local.sorted_routes.len(),
                rustc_hash::FxBuildHasher,
            );
        let mut shadowed_remote: Vec<crate::route_arena::PrefixId> = Vec::new();
        for (prefix, bucket) in &direct_local.sorted_routes {
            let pid = route_arena.prefixes.lookup(*prefix)?;
            if !state.try_pack_bucket_readonly(*prefix, bucket, route_arena, &mut local_entries) {
                return None;
            }
            local_prefix_ids.insert(pid);
            if template
                .shared_remote
                .binary_search_by_key(&pid, |e| e.prefix)
                .is_ok()
            {
                shadowed_remote.push(pid);
            }
        }

        // Apply any non-local eBGP masked-base overrides (e.g. the base device's own
        // locally-originated LAN prefix learned via eBGP on sibling devices).
        for (pid, route) in bgp_remote_overrides {
            if local_prefix_ids.contains(&pid) {
                continue;
            }
            let nh_group = route_arena
                .next_hop_groups
                .lookup(std::slice::from_ref(&route.next_hop))?;
            let metric_slot = PackedVrfRib::encode_metric_tag(
                route.metric,
                route.tag,
                &mut state.overflow,
                &mut state.overflow_map,
            );
            local_entries.push(PackedRibEntry {
                prefix: pid,
                nh_group,
                proto_ad: PackedRibEntry::pack_proto_ad(route.protocol, route.admin_distance),
                metric_slot,
            });
            local_prefix_ids.insert(pid);
            if template
                .shared_remote
                .binary_search_by_key(&pid, |e| e.prefix)
                .is_ok()
            {
                shadowed_remote.push(pid);
            }
        }

        // Verify every stub-local OSPF prefix and every shadowed BGP prefix is covered
        // by a local Connected/Static prefix.
        for &ospf_local_pfx in ospf_local_prefixes {
            let pid = route_arena.prefixes.lookup(ospf_local_pfx)?;
            if !local_prefix_ids.contains(&pid) {
                return None;
            }
        }
        if bgp_shared_ptr != 0
            && let Some(bgp) = bgp_opt
        {
            for &pid in bgp.shadowed_entries() {
                if local_prefix_ids.contains(&pid) {
                    continue;
                }
                // BGP filtered this prefix on this device (e.g. AS-path loop prevention):
                // shadow the template's BGP entry and restore the underlying OSPF stub route
                // if one exists.
                if template
                    .shared_remote
                    .binary_search_by_key(&pid, |e| e.prefix)
                    .is_ok()
                {
                    shadowed_remote.push(pid);
                }
                if let Some(&ospf_entry) = template.ospf_fallback.get(&pid) {
                    local_entries.push(ospf_entry);
                }
            }
        }

        let DirectPackState {
            ifaces,
            neighbors,
            next_vrfs,
            overflow,
            ..
        } = state;
        let packed = PackedVrfRib::from_shared_template(
            vrf.clone(),
            Arc::clone(&template.shared_remote),
            shadowed_remote,
            local_entries,
            ifaces,
            neighbors,
            next_vrfs,
            overflow,
        );
        packed_vrfs.insert(vrf, packed);
    }

    Some(packed_vrfs)
}
