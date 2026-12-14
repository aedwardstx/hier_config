//! EVPN Type-2 (MAC/IP), Type-3 (IMET flood-list), and Type-5 (IP prefix) RIB
//! convergence and symmetric IRB L3 VNI route installation into tenant VRF RIBs.

use std::collections::{BTreeMap, BTreeSet};
use std::hash::Hash;
use std::net::IpAddr;

use hier_config_ir::{
    EvpnType2Route, EvpnType3Route, EvpnType5Route, IpPrefix, NeutralConfig, VxlanVniConfig,
};
use hier_config_topology::{NetworkSnapshot, resolve_vtep_ip};
use rustc_hash::{FxHashMap, FxHashSet};
use serde::{Deserialize, Serialize};

use crate::control_plane::{decode_packed_rib_next_hop, longest_prefix_match_packed};
use crate::rib::{
    EVPN_ADMIN_DISTANCE, MAX_RECURSION_DEPTH, ResolvedNextHop, RibNextHop, RibRoute, RouteProtocol,
};
use crate::route_arena::{CompactNextHop, PackedRibEntry, PackedVrfRib, RouteArena};

/// Per-device converged EVPN Routing Information Base holding Type-2, Type-3,
/// and Type-5 EVPN routes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvpnRib {
    /// Converged EVPN Type-2 (MAC/IP advertisement) routes.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub type2_routes: BTreeSet<EvpnType2Route>,
    /// Converged EVPN Type-3 (Inclusive Multicast Ethernet Tag / IMET) routes.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub type3_routes: BTreeSet<EvpnType3Route>,
    /// Converged EVPN Type-5 (IP prefix / symmetric IRB) routes.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub type5_routes: BTreeSet<EvpnType5Route>,
}

impl EvpnRib {
    /// Returns `true` if this EVPN RIB contains no Type-2, Type-3, or Type-5 routes.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.type2_routes.is_empty() && self.type3_routes.is_empty() && self.type5_routes.is_empty()
    }

    /// Returns the learned remote VTEP flood-list IPs for L2 `vni` derived from Type-3 IMET routes.
    #[must_use]
    pub fn flood_list_for_vni(&self, vni: u32) -> BTreeSet<IpAddr> {
        self.type3_routes
            .iter()
            .filter(|r| r.vni == vni)
            .map(|r| r.vtep_ip)
            .collect()
    }
}

/// Converged EVPN RIBs keyed by device name.
pub type EvpnTables = BTreeMap<String, EvpnRib>;

/// Compact per-device EVPN RIB referencing deduplicated route pools by `u32` index.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CompactEvpnRib {
    /// Sorted, deduplicated indices into [`CompactEvpnTables::pool_type2`].
    pub type2_ids: Vec<u32>,
    /// Sorted, deduplicated indices into [`CompactEvpnTables::pool_type3`].
    pub type3_ids: Vec<u32>,
    /// Sorted, deduplicated `(pool_type5_index, dst_vrf)` entries.
    pub type5_entries: Vec<(u32, String)>,
}

impl CompactEvpnRib {
    /// Returns `true` if this compact EVPN RIB contains no Type-2, Type-3, or Type-5 entries.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.type2_ids.is_empty() && self.type3_ids.is_empty() && self.type5_entries.is_empty()
    }
}

/// Deduplicated pool-backed EVPN tables storing each unique originated EVPN route once
/// and referencing it by `u32` index from each importing device's [`CompactEvpnRib`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CompactEvpnTables {
    /// Deduplicated pool of originated EVPN Type-2 routes.
    pub pool_type2: Vec<EvpnType2Route>,
    /// Deduplicated pool of originated EVPN Type-3 routes.
    pub pool_type3: Vec<EvpnType3Route>,
    /// Deduplicated pool of originated EVPN Type-5 routes.
    pub pool_type5: Vec<EvpnType5Route>,
    /// Per-device compact EVPN RIBs keyed by device name.
    pub devices: BTreeMap<String, CompactEvpnRib>,
}

impl CompactEvpnTables {
    /// Returns `true` if no device has any converged EVPN routes.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.devices.is_empty()
    }

    /// Returns `true` if `node` has a non-empty EVPN RIB in these tables.
    #[must_use]
    pub fn contains_device(&self, node: &str) -> bool {
        self.devices.contains_key(node)
    }

    /// Materializes the full [`EvpnRib`] for `node`, if present.
    #[must_use]
    pub fn unpack_device(&self, node: &str) -> Option<EvpnRib> {
        let compact = self.devices.get(node)?;
        Some(self.unpack_compact_rib(compact))
    }

    /// Materializes all per-device [`EvpnRib`]s into an [`EvpnTables`] map.
    #[must_use]
    pub fn unpack_all(&self) -> EvpnTables {
        self.devices
            .iter()
            .map(|(node, compact)| (node.clone(), self.unpack_compact_rib(compact)))
            .collect()
    }

    fn unpack_compact_rib(&self, compact: &CompactEvpnRib) -> EvpnRib {
        let type2_routes = compact
            .type2_ids
            .iter()
            .filter_map(|&id| self.pool_type2.get(id as usize).cloned())
            .collect();
        let type3_routes = compact
            .type3_ids
            .iter()
            .filter_map(|&id| self.pool_type3.get(id as usize).cloned())
            .collect();
        let type5_routes = compact
            .type5_entries
            .iter()
            .filter_map(|(id, dst_vrf)| {
                let mut route = self.pool_type5.get(*id as usize)?.clone();
                route.vrf.clone_from(dst_vrf);
                Some(route)
            })
            .collect();
        EvpnRib {
            type2_routes,
            type3_routes,
            type5_routes,
        }
    }
}

#[derive(Default)]
struct OriginatedEvpnPools {
    pool_type2: Vec<EvpnType2Route>,
    seen_type2: FxHashMap<EvpnType2Route, u32>,
    by_vni_type2: FxHashMap<u32, Vec<u32>>,
    pool_type3: Vec<EvpnType3Route>,
    seen_type3: FxHashMap<EvpnType3Route, u32>,
    by_vni_type3: FxHashMap<u32, Vec<u32>>,
    pool_type5: Vec<EvpnType5Route>,
    seen_type5: FxHashMap<EvpnType5Route, u32>,
    by_vni_type5: FxHashMap<u32, Vec<u32>>,
}

fn intern_route<T: Eq + Hash + Clone>(
    route: T,
    vni: u32,
    pool: &mut Vec<T>,
    seen: &mut FxHashMap<T, u32>,
    by_vni: &mut FxHashMap<u32, Vec<u32>>,
) {
    if seen.contains_key(&route) {
        return;
    }
    let id = u32::try_from(pool.len()).expect("EVPN route pool exceeds u32::MAX");
    seen.insert(route.clone(), id);
    pool.push(route);
    by_vni.entry(vni).or_default().push(id);
}

/// Computes the next-iteration compact EVPN Type-2, Type-3, and Type-5 RIBs across all
/// VXLAN-enabled devices in `snapshot` directly from [`PackedVrfRib`]s.
#[must_use]
pub(crate) fn compute_next_evpn_tables(
    snapshot: &NetworkSnapshot,
    packed_ribs: &BTreeMap<String, BTreeMap<String, PackedVrfRib>>,
    route_arena: &RouteArena,
) -> CompactEvpnTables {
    let originated = originate_evpn_routes(snapshot, packed_ribs, route_arena);
    import_evpn_routes(snapshot, originated)
}

/// Incrementally advances `evpn_tables` in place, skipping full recomputation on
/// iterations `> 1` when no L3 VNI tenant VRF RIB changed, and returning the set of
/// devices whose EVPN RIB changed on this iteration.
pub(crate) fn step_evpn_tables_dirty(
    iter: usize,
    snapshot: &NetworkSnapshot,
    packed_ribs: &BTreeMap<String, BTreeMap<String, PackedVrfRib>>,
    route_arena: &RouteArena,
    prev_dirty_rib_vrfs: &FxHashSet<(String, String)>,
    evpn_tables: &mut CompactEvpnTables,
) -> FxHashSet<String> {
    if iter > 1 {
        let any_l3_vni_dirty = prev_dirty_rib_vrfs.iter().any(|(dev_name, vrf)| {
            snapshot.devices().get(dev_name).is_some_and(|d| {
                d.model
                    .vxlan_vnis
                    .values()
                    .any(|cfg| cfg.is_l3 && cfg.vrf.as_deref() == Some(vrf.as_str()))
            })
        });
        if !any_l3_vni_dirty {
            return FxHashSet::default();
        }
    }

    let next = compute_next_evpn_tables(snapshot, packed_ribs, route_arena);
    let same_t2_pool = evpn_tables.pool_type2 == next.pool_type2;
    let same_t3_pool = evpn_tables.pool_type3 == next.pool_type3;
    let same_t5_pool = evpn_tables.pool_type5 == next.pool_type5;

    let mut changed = FxHashSet::default();
    for (dev, next_rib) in &next.devices {
        let unchanged = evpn_tables.devices.get(dev).is_some_and(|old_rib| {
            compact_ribs_semantically_equal(
                evpn_tables,
                old_rib,
                &next,
                next_rib,
                same_t2_pool,
                same_t3_pool,
                same_t5_pool,
            )
        });
        if !unchanged {
            changed.insert(dev.clone());
        }
    }
    for dev in evpn_tables.devices.keys() {
        if !next.devices.contains_key(dev) {
            changed.insert(dev.clone());
        }
    }
    *evpn_tables = next;
    changed
}

fn compact_ribs_semantically_equal(
    old_tables: &CompactEvpnTables,
    old_rib: &CompactEvpnRib,
    new_tables: &CompactEvpnTables,
    new_rib: &CompactEvpnRib,
    same_t2_pool: bool,
    same_t3_pool: bool,
    same_t5_pool: bool,
) -> bool {
    if !pool_id_sets_equal(
        &old_tables.pool_type2,
        &old_rib.type2_ids,
        &new_tables.pool_type2,
        &new_rib.type2_ids,
        same_t2_pool,
    ) {
        return false;
    }
    if !pool_id_sets_equal(
        &old_tables.pool_type3,
        &old_rib.type3_ids,
        &new_tables.pool_type3,
        &new_rib.type3_ids,
        same_t3_pool,
    ) {
        return false;
    }
    type5_entry_sets_equal(
        &old_tables.pool_type5,
        &old_rib.type5_entries,
        &new_tables.pool_type5,
        &new_rib.type5_entries,
        same_t5_pool,
    )
}

fn pool_id_sets_equal<T: Eq + Hash>(
    old_pool: &[T],
    old_ids: &[u32],
    new_pool: &[T],
    new_ids: &[u32],
    same_pool: bool,
) -> bool {
    if old_ids.len() != new_ids.len() {
        return false;
    }
    if same_pool {
        return old_ids == new_ids;
    }
    let old_set: FxHashSet<&T> = old_ids
        .iter()
        .filter_map(|&id| old_pool.get(id as usize))
        .collect();
    let new_set: FxHashSet<&T> = new_ids
        .iter()
        .filter_map(|&id| new_pool.get(id as usize))
        .collect();
    old_set == new_set
}

type Type5RouteKey<'a> = (
    u32,
    &'a str,
    IpPrefix,
    IpAddr,
    &'a str,
    &'a BTreeSet<String>,
    &'a str,
    u32,
);

const fn type5_route_key<'a>(r5: &'a EvpnType5Route, dst_vrf: &'a str) -> Type5RouteKey<'a> {
    (
        r5.vni,
        dst_vrf,
        r5.prefix,
        r5.vtep_ip,
        r5.route_distinguisher.as_str(),
        &r5.route_targets,
        r5.origin_node.as_str(),
        r5.metric,
    )
}

fn type5_entry_sets_equal(
    old_pool: &[EvpnType5Route],
    old_entries: &[(u32, String)],
    new_pool: &[EvpnType5Route],
    new_entries: &[(u32, String)],
    same_pool: bool,
) -> bool {
    if same_pool {
        return old_entries == new_entries;
    }
    let old_set: FxHashSet<Type5RouteKey<'_>> = old_entries
        .iter()
        .filter_map(|(id, dst_vrf)| {
            old_pool
                .get(*id as usize)
                .map(|r5| type5_route_key(r5, dst_vrf.as_str()))
        })
        .collect();
    let new_set: FxHashSet<Type5RouteKey<'_>> = new_entries
        .iter()
        .filter_map(|(id, dst_vrf)| {
            new_pool
                .get(*id as usize)
                .map(|r5| type5_route_key(r5, dst_vrf.as_str()))
        })
        .collect();
    old_set == new_set
}

fn originate_evpn_routes(
    snapshot: &NetworkSnapshot,
    packed_ribs: &BTreeMap<String, BTreeMap<String, PackedVrfRib>>,
    route_arena: &RouteArena,
) -> OriginatedEvpnPools {
    let mut out = OriginatedEvpnPools::default();
    for (device_name, device) in snapshot.devices() {
        let model = &device.model;
        for (&vni, cfg) in &model.vxlan_vnis {
            let Some(vtep_ip) = resolve_vtep_ip(model, cfg) else {
                continue;
            };
            let rd = effective_rd(model, cfg, vtep_ip);
            let export_rts = effective_export_rts(model, cfg);

            if !cfg.is_l3 {
                originate_l2_vni_routes(
                    device_name,
                    model,
                    vni,
                    vtep_ip,
                    &rd,
                    &export_rts,
                    &mut out,
                );
            } else if let Some(vrf_name) = &cfg.vrf
                && let Some(packed_rib) = packed_ribs.get(device_name).and_then(|m| m.get(vrf_name))
            {
                originate_l3_vni_routes(
                    device_name,
                    vni,
                    vrf_name,
                    vtep_ip,
                    &rd,
                    &export_rts,
                    packed_rib,
                    route_arena,
                    &mut out,
                );
            }
        }
    }
    out
}

fn originate_l2_vni_routes(
    device_name: &str,
    model: &NeutralConfig,
    vni: u32,
    vtep_ip: IpAddr,
    rd: &str,
    export_rts: &BTreeSet<String>,
    out: &mut OriginatedEvpnPools,
) {
    intern_route(
        EvpnType3Route {
            vni,
            vtep_ip,
            route_distinguisher: rd.to_string(),
            route_targets: export_rts.clone(),
            origin_node: device_name.to_string(),
        },
        vni,
        &mut out.pool_type3,
        &mut out.seen_type3,
        &mut out.by_vni_type3,
    );

    for local_t2 in &model.local_evpn_type2_routes {
        if local_t2.vni != vni {
            continue;
        }
        let mut route = local_t2.clone();
        if route.route_distinguisher.is_empty() {
            route.route_distinguisher = rd.to_string();
        }
        if route.route_targets.is_empty() {
            route.route_targets.clone_from(export_rts);
        }
        if route.origin_node.is_empty() {
            route.origin_node = device_name.to_string();
        }
        intern_route(
            route,
            vni,
            &mut out.pool_type2,
            &mut out.seen_type2,
            &mut out.by_vni_type2,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn originate_l3_vni_routes(
    device_name: &str,
    vni: u32,
    vrf_name: &str,
    vtep_ip: IpAddr,
    rd: &str,
    export_rts: &BTreeSet<String>,
    packed_rib: &PackedVrfRib,
    route_arena: &RouteArena,
    out: &mut OriginatedEvpnPools,
) {
    let mut candidates: Vec<(IpPrefix, u32)> = Vec::new();
    for entry in packed_rib.iter() {
        if entry.protocol() == RouteProtocol::EvpnType5 {
            continue;
        }
        let Some(nhs) = route_arena.next_hop_groups.get(entry.nh_group) else {
            continue;
        };
        if !nhs.iter().any(|nh| !matches!(nh, CompactNextHop::Discard)) {
            continue;
        }
        let Some(prefix) = route_arena.prefixes.get(entry.prefix) else {
            continue;
        };
        let (metric, _tag) = packed_rib.decode_metric_tag(*entry);
        candidates.push((prefix, metric));
    }
    candidates.sort_unstable();
    candidates.dedup();
    for (prefix, metric) in candidates {
        intern_route(
            EvpnType5Route {
                vni,
                vrf: vrf_name.to_string(),
                prefix,
                vtep_ip,
                route_distinguisher: rd.to_string(),
                route_targets: export_rts.clone(),
                origin_node: device_name.to_string(),
                metric,
            },
            vni,
            &mut out.pool_type5,
            &mut out.seen_type5,
            &mut out.by_vni_type5,
        );
    }
}

fn import_evpn_routes(
    snapshot: &NetworkSnapshot,
    originated: OriginatedEvpnPools,
) -> CompactEvpnTables {
    let mut devices: BTreeMap<String, CompactEvpnRib> = BTreeMap::new();
    for (device_name, device) in snapshot.devices() {
        let model = &device.model;
        if model.vxlan_vnis.is_empty() {
            continue;
        }
        let mut evpn_rib = CompactEvpnRib::default();
        for (&vni, cfg) in &model.vxlan_vnis {
            if resolve_vtep_ip(model, cfg).is_none() {
                continue;
            }
            let import_rts = effective_import_rts(model, cfg);
            import_vni_routes(vni, cfg, &import_rts, &originated, &mut evpn_rib);
        }
        if !evpn_rib.is_empty() {
            evpn_rib.type2_ids.sort_unstable();
            evpn_rib.type2_ids.dedup();
            evpn_rib.type3_ids.sort_unstable();
            evpn_rib.type3_ids.dedup();
            evpn_rib.type5_entries.sort_unstable();
            evpn_rib.type5_entries.dedup();
            devices.insert(device_name.clone(), evpn_rib);
        }
    }
    CompactEvpnTables {
        pool_type2: originated.pool_type2,
        pool_type3: originated.pool_type3,
        pool_type5: originated.pool_type5,
        devices,
    }
}

fn import_vni_routes(
    vni: u32,
    cfg: &VxlanVniConfig,
    import_rts: &BTreeSet<String>,
    originated: &OriginatedEvpnPools,
    evpn_rib: &mut CompactEvpnRib,
) {
    if !cfg.is_l3 {
        if let Some(ids) = originated.by_vni_type2.get(&vni) {
            for &id in ids {
                if !originated.pool_type2[id as usize]
                    .route_targets
                    .is_disjoint(import_rts)
                {
                    evpn_rib.type2_ids.push(id);
                }
            }
        }
        if let Some(ids) = originated.by_vni_type3.get(&vni) {
            for &id in ids {
                if !originated.pool_type3[id as usize]
                    .route_targets
                    .is_disjoint(import_rts)
                {
                    evpn_rib.type3_ids.push(id);
                }
            }
        }
    } else if let Some(dst_vrf) = &cfg.vrf
        && let Some(ids) = originated.by_vni_type5.get(&vni)
    {
        for &id in ids {
            if !originated.pool_type5[id as usize]
                .route_targets
                .is_disjoint(import_rts)
            {
                evpn_rib.type5_entries.push((id, dst_vrf.clone()));
            }
        }
    }
}

/// Appends remote EVPN Type-5 routes (symmetric IRB) into `dynamic_by_vrf` for
/// `device_name`, verifying underlay reachability to each advertising VTEP IP
/// in the device's `DEFAULT_VRF` packed RIB without unpacking `VrfRib`.
pub(crate) fn append_evpn_type5_rib_routes(
    device_name: &str,
    evpn_tables: &CompactEvpnTables,
    underlay_rib: Option<&PackedVrfRib>,
    route_arena: &RouteArena,
    dynamic_by_vrf: &mut BTreeMap<String, Vec<RibRoute>>,
) {
    let Some(evpn_rib) = evpn_tables.devices.get(device_name) else {
        return;
    };

    for (id, dst_vrf) in &evpn_rib.type5_entries {
        let Some(r5) = evpn_tables.pool_type5.get(*id as usize) else {
            continue;
        };
        if r5.origin_node == device_name {
            continue;
        }
        let Some(egress_iface) =
            resolve_underlay_egress_packed(underlay_rib, route_arena, r5.vtep_ip)
        else {
            continue;
        };
        dynamic_by_vrf
            .entry(dst_vrf.clone())
            .or_default()
            .push(RibRoute {
                prefix: r5.prefix,
                protocol: RouteProtocol::EvpnType5,
                admin_distance: EVPN_ADMIN_DISTANCE,
                metric: r5.metric,
                next_hop: RibNextHop::InterfaceAndIp {
                    interface: egress_iface,
                    address: r5.vtep_ip,
                },
                tag: Some(r5.vni),
            });
    }
}

fn unpack_prefix_entries(
    packed: &PackedVrfRib,
    route_arena: &RouteArena,
    prefix: IpPrefix,
    entries: &[PackedRibEntry],
) -> Vec<RibRoute> {
    let mut routes = Vec::new();
    for entry in entries {
        let Some(nhs) = route_arena.next_hop_groups.get(entry.nh_group) else {
            continue;
        };
        let (metric, tag) = packed.decode_metric_tag(*entry);
        for &nh in nhs {
            if let Some(next_hop) = decode_packed_rib_next_hop(packed, nh) {
                routes.push(RibRoute {
                    prefix,
                    protocol: entry.protocol(),
                    admin_distance: entry.admin_distance(),
                    metric,
                    next_hop,
                    tag,
                });
            }
        }
    }
    routes.sort();
    routes.dedup();
    routes
}

fn resolve_recursive_ip_packed(
    packed: &PackedVrfRib,
    route_arena: &RouteArena,
    target_ip: IpAddr,
    depth: usize,
    visited: &mut [IpPrefix; MAX_RECURSION_DEPTH + 2],
    visited_len: usize,
    out: &mut Vec<ResolvedNextHop>,
) {
    if depth >= MAX_RECURSION_DEPTH {
        return;
    }
    let Some((matched_prefix, entries)) =
        longest_prefix_match_packed(packed, route_arena, target_ip)
    else {
        return;
    };
    if visited[..visited_len].contains(&matched_prefix) {
        return;
    }
    visited[visited_len] = matched_prefix;
    let routes = unpack_prefix_entries(packed, route_arena, matched_prefix, entries);
    for route in &routes {
        match &route.next_hop {
            RibNextHop::Connected { interface } | RibNextHop::Interface { interface } => {
                out.push(ResolvedNextHop::Forward {
                    egress_iface: interface.clone(),
                    arp_ip: Some(target_ip),
                });
            }
            RibNextHop::InterfaceAndIp { interface, address } => {
                out.push(ResolvedNextHop::Forward {
                    egress_iface: interface.clone(),
                    arp_ip: Some(*address),
                });
            }
            RibNextHop::Discard => out.push(ResolvedNextHop::DropNullRoute),
            RibNextHop::NextVrf { vrf } => out.push(ResolvedNextHop::NextVrf { vrf: vrf.clone() }),
            RibNextHop::Ip { address } => {
                resolve_recursive_ip_packed(
                    packed,
                    route_arena,
                    *address,
                    depth + 1,
                    visited,
                    visited_len + 1,
                    out,
                );
            }
        }
    }
}

fn resolve_underlay_egress_packed(
    underlay_rib: Option<&PackedVrfRib>,
    route_arena: &RouteArena,
    vtep_ip: IpAddr,
) -> Option<String> {
    let packed = underlay_rib?;
    let (matched_prefix, entries) = longest_prefix_match_packed(packed, route_arena, vtep_ip)?;
    let routes = unpack_prefix_entries(packed, route_arena, matched_prefix, entries);
    let mut resolved = Vec::new();
    for route in &routes {
        resolved.clear();
        match &route.next_hop {
            RibNextHop::Connected { interface } => {
                resolved.push(ResolvedNextHop::DeliverToSubnet {
                    iface: interface.clone(),
                });
            }
            RibNextHop::Interface { interface } => {
                resolved.push(ResolvedNextHop::Forward {
                    egress_iface: interface.clone(),
                    arp_ip: None,
                });
            }
            RibNextHop::InterfaceAndIp { interface, address } => {
                resolved.push(ResolvedNextHop::Forward {
                    egress_iface: interface.clone(),
                    arp_ip: Some(*address),
                });
            }
            RibNextHop::Discard => resolved.push(ResolvedNextHop::DropNullRoute),
            RibNextHop::NextVrf { vrf } => {
                resolved.push(ResolvedNextHop::NextVrf { vrf: vrf.clone() });
            }
            RibNextHop::Ip { address } => {
                let mut visited = [route.prefix; MAX_RECURSION_DEPTH + 2];
                resolve_recursive_ip_packed(
                    packed,
                    route_arena,
                    *address,
                    0,
                    &mut visited,
                    1,
                    &mut resolved,
                );
            }
        }
        if resolved.len() > 1 {
            resolved.sort();
            resolved.dedup();
        }
        for res in resolved.drain(..) {
            match res {
                ResolvedNextHop::Forward { egress_iface, .. } => return Some(egress_iface),
                ResolvedNextHop::DeliverToSubnet { iface } => return Some(iface),
                ResolvedNextHop::DropNullRoute | ResolvedNextHop::NextVrf { .. } => {}
            }
        }
    }
    None
}

fn effective_rd(model: &NeutralConfig, cfg: &VxlanVniConfig, vtep_ip: IpAddr) -> String {
    if let Some(rd) = &cfg.route_distinguisher {
        return rd.clone();
    }
    if let Some(vrf_name) = &cfg.vrf
        && let Some(vrf) = model.vrfs.get(vrf_name)
        && let Some(rd) = &vrf.route_distinguisher
    {
        return rd.clone();
    }
    format!("{vtep_ip}:{}", cfg.vni)
}

fn effective_export_rts(model: &NeutralConfig, cfg: &VxlanVniConfig) -> BTreeSet<String> {
    if !cfg.export_rts.is_empty() {
        return cfg.export_rts.clone();
    }
    if let Some(vrf_name) = &cfg.vrf
        && let Some(vrf) = model.vrfs.get(vrf_name)
        && !vrf.export_route_targets.is_empty()
    {
        return vrf.export_route_targets.clone();
    }
    BTreeSet::from([format!("auto:{}", cfg.vni)])
}

fn effective_import_rts(model: &NeutralConfig, cfg: &VxlanVniConfig) -> BTreeSet<String> {
    if !cfg.import_rts.is_empty() {
        return cfg.import_rts.clone();
    }
    if let Some(vrf_name) = &cfg.vrf
        && let Some(vrf) = model.vrfs.get(vrf_name)
        && !vrf.import_route_targets.is_empty()
    {
        return vrf.import_route_targets.clone();
    }
    BTreeSet::from([format!("auto:{}", cfg.vni)])
}
