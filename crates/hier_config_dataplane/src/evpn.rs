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
    by_rt_type5: FxHashMap<String, Vec<u32>>,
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

fn intern_type5_route(
    route: EvpnType5Route,
    pool: &mut Vec<EvpnType5Route>,
    seen: &mut FxHashMap<EvpnType5Route, u32>,
    by_rt: &mut FxHashMap<String, Vec<u32>>,
) {
    if seen.contains_key(&route) {
        return;
    }
    let id = u32::try_from(pool.len()).expect("EVPN route pool exceeds u32::MAX");
    for rt in &route.route_targets {
        by_rt.entry(rt.clone()).or_default().push(id);
    }
    seen.insert(route.clone(), id);
    pool.push(route);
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
                if !export_rts.is_empty() {
                    originate_l2_vni_routes(
                        device_name,
                        model,
                        vni,
                        vtep_ip,
                        &rd,
                        &export_rts,
                        &mut out,
                    );
                }
            } else if let Some(vrf_name) = &cfg.vrf
                && !export_rts.is_empty()
                && let Some(packed_rib) = packed_ribs.get(device_name).and_then(|m| m.get(vrf_name))
            {
                originate_l3_vni_routes(
                    device_name,
                    model,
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

fn is_route_exported_by_vrf_bgp(
    bgp: &hier_config_ir::BgpProcess,
    protocol: RouteProtocol,
    prefix: IpPrefix,
) -> bool {
    if bgp.networks.contains(&prefix) {
        return true;
    }
    if let IpPrefix::V6(v6_pfx) = prefix
        && let Some(v6) = &bgp.ipv6_unicast
    {
        if v6.networks.contains(&v6_pfx) {
            return true;
        }
        let v6_redist = match protocol {
            RouteProtocol::Ebgp | RouteProtocol::Ibgp => true,
            RouteProtocol::Connected => v6.redistribute_connected,
            RouteProtocol::Static => v6.redistribute_static,
            RouteProtocol::Ospf
            | RouteProtocol::OspfInterArea
            | RouteProtocol::OspfE1
            | RouteProtocol::OspfE2 => bgp.redistribute_ospf,
            RouteProtocol::IsisL1
            | RouteProtocol::IsisL2
            | RouteProtocol::EigrpInternal
            | RouteProtocol::EigrpExternal
            | RouteProtocol::Rip
            | RouteProtocol::EvpnType5 => false,
        };
        if v6_redist {
            return true;
        }
    }
    match protocol {
        RouteProtocol::Ebgp | RouteProtocol::Ibgp => true,
        RouteProtocol::Connected => bgp.redistribute_connected,
        RouteProtocol::Static => bgp.redistribute_static,
        RouteProtocol::Ospf
        | RouteProtocol::OspfInterArea
        | RouteProtocol::OspfE1
        | RouteProtocol::OspfE2 => bgp.redistribute_ospf,
        RouteProtocol::IsisL1
        | RouteProtocol::IsisL2
        | RouteProtocol::EigrpInternal
        | RouteProtocol::EigrpExternal
        | RouteProtocol::Rip
        | RouteProtocol::EvpnType5 => false,
    }
}

#[allow(clippy::too_many_arguments)]
fn originate_l3_vni_routes(
    device_name: &str,
    model: &NeutralConfig,
    vni: u32,
    vrf_name: &str,
    vtep_ip: IpAddr,
    rd: &str,
    export_rts: &BTreeSet<String>,
    packed_rib: &PackedVrfRib,
    route_arena: &RouteArena,
    out: &mut OriginatedEvpnPools,
) {
    let vrf_bgp = model.bgp_processes.iter().find(|p| p.vrf == vrf_name);
    let mut candidates: Vec<(IpPrefix, u32)> = Vec::new();
    for entry in packed_rib.iter() {
        let protocol = entry.protocol();
        if protocol == RouteProtocol::EvpnType5 {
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
        if let Some(bgp) = vrf_bgp
            && !is_route_exported_by_vrf_bgp(bgp, protocol, prefix)
        {
            continue;
        }
        let (metric, _tag) = packed_rib.decode_metric_tag(*entry);
        candidates.push((prefix, metric));
    }
    candidates.sort_unstable();
    candidates.dedup();
    for (prefix, metric) in candidates {
        intern_type5_route(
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
            &mut out.pool_type5,
            &mut out.seen_type5,
            &mut out.by_rt_type5,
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
    } else if let Some(dst_vrf) = &cfg.vrf {
        for rt in import_rts {
            if let Some(ids) = originated.by_rt_type5.get(rt) {
                for &id in ids {
                    evpn_rib.type5_entries.push((id, dst_vrf.clone()));
                }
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
            if r5.vrf == *dst_vrf {
                continue;
            }
            dynamic_by_vrf
                .entry(dst_vrf.clone())
                .or_default()
                .push(RibRoute {
                    prefix: r5.prefix,
                    protocol: RouteProtocol::EvpnType5,
                    admin_distance: EVPN_ADMIN_DISTANCE,
                    metric: r5.metric,
                    next_hop: RibNextHop::NextVrf {
                        vrf: r5.vrf.clone(),
                    },
                    tag: Some(r5.vni),
                });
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

/// Resolves the decapsulation target VRF on a remote VTEP `model` for an EVPN
/// Type-5 route `r5`, preferring an exact L3 VNI match and falling back to
/// Route-Target intersection or matching VRF name.
#[must_use]
pub(crate) fn resolve_remote_vtep_vrf(
    model: &NeutralConfig,
    r5: &EvpnType5Route,
) -> Option<String> {
    if let Some(cfg) = model.vxlan_vnis.get(&r5.vni)
        && cfg.is_l3
        && let Some(vrf) = &cfg.vrf
    {
        return Some(vrf.clone());
    }
    for cfg in model.vxlan_vnis.values() {
        if !cfg.is_l3 {
            continue;
        }
        let Some(vrf) = &cfg.vrf else {
            continue;
        };
        let export_rts = effective_export_rts(model, cfg);
        let import_rts = effective_import_rts(model, cfg);
        if !export_rts.is_disjoint(&r5.route_targets) || !import_rts.is_disjoint(&r5.route_targets)
        {
            return Some(vrf.clone());
        }
    }
    model.vrfs.contains_key(&r5.vrf).then(|| r5.vrf.clone())
}

fn effective_export_rts(model: &NeutralConfig, cfg: &VxlanVniConfig) -> BTreeSet<String> {
    if !cfg.export_rts.is_empty() {
        return cfg.export_rts.clone();
    }
    if !cfg.import_rts.is_empty() {
        return BTreeSet::new();
    }
    if let Some(vrf_name) = &cfg.vrf
        && let Some(vrf) = model.vrfs.get(vrf_name)
    {
        if !vrf.export_route_targets.is_empty() {
            return vrf.export_route_targets.clone();
        }
        if !vrf.import_route_targets.is_empty() {
            return BTreeSet::new();
        }
    }
    BTreeSet::from([format!("auto:{}", cfg.vni)])
}

fn effective_import_rts(model: &NeutralConfig, cfg: &VxlanVniConfig) -> BTreeSet<String> {
    if !cfg.import_rts.is_empty() {
        return cfg.import_rts.clone();
    }
    if !cfg.export_rts.is_empty() {
        return BTreeSet::new();
    }
    if let Some(vrf_name) = &cfg.vrf
        && let Some(vrf) = model.vrfs.get(vrf_name)
    {
        if !vrf.import_route_targets.is_empty() {
            return vrf.import_route_targets.clone();
        }
        if !vrf.export_route_targets.is_empty() {
            return BTreeSet::new();
        }
    }
    BTreeSet::from([format!("auto:{}", cfg.vni)])
}

#[cfg(test)]
mod tests {
    use super::*;
    use hier_config_ir::{
        BgpProcess, NeutralDeviceConfig, NeutralInterface, NeutralVrf, StaticRoute,
        StaticRouteNextHop,
    };
    use std::net::Ipv4Addr;

    #[test]
    fn effective_rts_respect_one_sided_import_only_and_export_only() {
        let mut model = NeutralConfig::new();
        let mut vrf = NeutralVrf {
            name: "tenant".to_string(),
            ..NeutralVrf::default()
        };
        vrf.import_route_targets.insert("auto".to_string());
        model.vrfs.insert("tenant".to_string(), vrf);

        let vni_cfg = VxlanVniConfig::l3(10001, "tenant");
        assert_eq!(
            effective_import_rts(&model, &vni_cfg),
            BTreeSet::from(["auto".to_string()])
        );
        assert!(
            effective_export_rts(&model, &vni_cfg).is_empty(),
            "import-only VRF must not synthesize auto export RT"
        );
    }

    #[test]
    fn evpn_one_sided_does_not_leak_without_bgp_redistribute_or_export_rt() {
        let build_node = |vtep: &str,
                          underlay_ip: &str,
                          remote_vtep: &str,
                          underlay_peer: Ipv4Addr,
                          tenant_ip: &str,
                          export_rt: bool,
                          redistribute_connected: bool| {
            let mut cfg = NeutralConfig::new();
            let mut vrf = NeutralVrf {
                name: "tenant".to_string(),
                ..NeutralVrf::default()
            };
            vrf.import_route_targets.insert("auto".to_string());
            if export_rt {
                vrf.export_route_targets.insert("auto".to_string());
            }
            cfg.vrfs.insert("tenant".to_string(), vrf);

            let mut lo0 = NeutralInterface::new("Loopback0");
            lo0.ipv4_addresses.push(vtep.parse().expect("vtep"));
            cfg.interfaces.insert("Loopback0".into(), lo0);

            let mut eth1 = NeutralInterface::new("Ethernet1/1");
            eth1.ipv4_addresses
                .push(underlay_ip.parse().expect("underlay"));
            cfg.interfaces.insert("Ethernet1/1".into(), eth1);

            let mut eth2 = NeutralInterface::new("Ethernet1/2");
            eth2.vrf = Some("tenant".into());
            eth2.ipv4_addresses.push(tenant_ip.parse().expect("tenant"));
            cfg.interfaces.insert("Ethernet1/2".into(), eth2);

            cfg.static_routes.push(StaticRoute {
                vrf: hier_config_ir::DEFAULT_VRF.into(),
                prefix: remote_vtep.parse().expect("remote vtep"),
                next_hop: StaticRouteNextHop::Ip {
                    address: IpAddr::V4(underlay_peer),
                },
                admin_distance: None,
                tag: None,
                track_id: None,
            });

            let mut l3_vni = VxlanVniConfig::l3(10001, "tenant");
            l3_vni.source_interface = Some("Loopback0".into());
            cfg.vxlan_vnis.insert(10001, l3_vni);

            let mut bgp = BgpProcess::new(65000);
            bgp.vrf = "tenant".into();
            bgp.redistribute_connected = redistribute_connected;
            cfg.bgp_processes.push(bgp);

            cfg
        };

        let r1 = build_node(
            "10.0.4.1/32",
            "10.0.3.1/24",
            "10.0.4.2/32",
            Ipv4Addr::new(10, 0, 3, 2),
            "10.0.1.1/24",
            false,
            false,
        );
        let r2 = build_node(
            "10.0.4.2/32",
            "10.0.3.2/24",
            "10.0.4.1/32",
            Ipv4Addr::new(10, 0, 3, 1),
            "10.0.2.1/24",
            true,
            true,
        );

        let snapshot = NetworkSnapshot::new()
            .with_device("r1", NeutralDeviceConfig::from_model(r1))
            .with_device("r2", NeutralDeviceConfig::from_model(r2));
        let dp = crate::Dataplane::from_snapshot(&snapshot);
        assert!(dp.report().converged);

        let pfx_r2: IpPrefix = "10.0.2.0/24".parse().expect("pfx");
        let pfx_r1: IpPrefix = "10.0.1.0/24".parse().expect("pfx");
        assert!(
            dp.vrf_rib("r1", "tenant")
                .and_then(|rib| rib.routes_for_prefix(pfx_r2))
                .is_some_and(|rs| rs.iter().any(|r| r.protocol == RouteProtocol::EvpnType5)),
            "r1 must import 10.0.2.0/24 from r2"
        );
        assert!(
            dp.vrf_rib("r2", "tenant")
                .and_then(|rib| rib.routes_for_prefix(pfx_r1))
                .is_none(),
            "r2 must NOT learn 10.0.1.0/24 from r1"
        );
    }
}
