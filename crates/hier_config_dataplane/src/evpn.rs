//! EVPN Type-2 (MAC/IP), Type-3 (IMET flood-list), and Type-5 (IP prefix) RIB
//! convergence and symmetric IRB L3 VNI route installation into tenant VRF RIBs.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::hash::Hash;
use std::net::IpAddr;

use hier_config_ir::{
    BgpOrigin, DEFAULT_VRF, EvpnType2Route, EvpnType3Route, EvpnType5Route, IpPrefix,
    NeutralConfig, VxlanVniConfig,
};
use hier_config_topology::{NetworkSnapshot, VxlanEdge, resolve_vtep_ip};
use rustc_hash::{FxHashMap, FxHashSet};
use serde::{Deserialize, Serialize};

use crate::Dataplane;
use crate::bdd::BddArena;
use crate::control_plane::{effective_bgp_router_id, longest_prefix_match_packed};
use crate::fib::FibAction;
use crate::header_space::{
    Flow, HeaderSpace, IpPrefix as HeaderIpPrefix, Ipv4Prefix as HeaderIpv4Prefix,
    Ipv6Prefix as HeaderIpv6Prefix, PortRange, TcpFlags,
};
use crate::rib::{EVPN_ADMIN_DISTANCE, MAX_RECURSION_DEPTH, RibNextHop, RibRoute, RouteProtocol};
use crate::route_arena::{
    CompactNextHop, PackedBgpTable, PackedRibEntry, PackedVrfRib, RouteArena,
};
use crate::symbolic::SymbolicReachabilityEngine;
use crate::traceroute::{FlowDisposition, StartLocation, Trace, TraceHopStep, TracerouteEngine};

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
    /// Explicit local MAC-VRF route distinguishers by L2 VNI (`LV#156` local-RD IMET projection).
    pub local_type3_rds: BTreeMap<u32, String>,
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
        let workers = crate::parallel_worker_count(self.devices.len());
        if workers <= 1 {
            return self
                .devices
                .iter()
                .map(|(node, compact)| (node.clone(), self.unpack_compact_rib(compact)))
                .collect();
        }
        let entries: Vec<(&String, &CompactEvpnRib)> = self.devices.iter().collect();
        let chunk_size = entries.len().div_ceil(workers);
        std::thread::scope(|s| {
            let handles: Vec<_> = entries
                .chunks(chunk_size)
                .map(|chunk| {
                    s.spawn(move || {
                        chunk
                            .iter()
                            .map(|&(node, compact)| {
                                (node.clone(), self.unpack_compact_rib(compact))
                            })
                            .collect::<Vec<_>>()
                    })
                })
                .collect();
            let mut out = EvpnTables::new();
            for handle in handles {
                for (node, rib) in handle
                    .join()
                    .unwrap_or_else(|e| std::panic::resume_unwind(e))
                {
                    out.insert(node, rib);
                }
            }
            out
        })
    }

    fn unpack_compact_rib(&self, compact: &CompactEvpnRib) -> EvpnRib {
        let type2_routes = compact
            .type2_ids
            .iter()
            .filter_map(|&id| self.pool_type2.get(id as usize).cloned())
            .collect();
        let mut type3_routes = BTreeSet::new();
        for &id in &compact.type3_ids {
            if let Some(route) = self.pool_type3.get(id as usize) {
                if let Some(local_rd) = compact.local_type3_rds.get(&route.vni)
                    && route.route_distinguisher != *local_rd
                {
                    let mut projected = route.clone();
                    projected.route_distinguisher.clone_from(local_rd);
                    type3_routes.insert(projected);
                }
                type3_routes.insert(route.clone());
            }
        }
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

const SYNTHETIC_L3VPN_VNI_BASE: u32 = 16_777_216;

fn resolve_pe_transport_ip(model: &NeutralConfig) -> Option<IpAddr> {
    let default_bgp = model
        .routing
        .bgp_processes
        .iter()
        .find(|p| p.vrf == DEFAULT_VRF)?;
    for nbr in default_bgp.neighbors.values() {
        let eff = default_bgp.effective_neighbor(nbr);
        if let Some(ip) = eff.local_address {
            return Some(ip);
        }
        if let Some(src_if) = &eff.update_source
            && let Some(iface) = model.interfaces.get(src_if)
            && iface.is_enabled()
            && let Some(pfx) = iface.ipv4_addresses().first()
        {
            return Some(IpAddr::V4(pfx.addr()));
        }
    }
    for cand in ["Loopback0", "lo0.0", "lo0", "system"] {
        if let Some(iface) = model.interfaces.get(cand)
            && iface.is_enabled()
            && iface.vrf().unwrap_or(DEFAULT_VRF) == DEFAULT_VRF
            && let Some(pfx) = iface.ipv4_addresses().first()
        {
            return Some(IpAddr::V4(pfx.addr()));
        }
    }
    let rid = effective_bgp_router_id(model, default_bgp);
    (!rid.is_unspecified()).then_some(IpAddr::V4(rid))
}

/// Returns `true` if `model` has MPLS L3VPN VRFs (non-default VRFs with import/export RTs
/// and a `DEFAULT_VRF` BGP process) that require synthesized L3VPN overlay exchange (`LV#69`).
#[must_use]
pub(crate) fn has_synthesized_l3vpn(model: &NeutralConfig) -> bool {
    if !model.vxlan_vnis().is_none_or(BTreeMap::is_empty)
        || resolve_pe_transport_ip(model).is_none()
    {
        return false;
    }
    model.vrfs.iter().any(|(vrf_name, vrf)| {
        vrf_name != DEFAULT_VRF
            && (!vrf.import_route_targets.is_empty() || !vrf.export_route_targets.is_empty())
    })
}

fn effective_vni_configs(model: &NeutralConfig) -> Vec<(u32, Cow<'_, VxlanVniConfig>)> {
    let mut out: Vec<(u32, Cow<'_, VxlanVniConfig>)> = model
        .vxlan_vnis()
        .into_iter()
        .flatten()
        .map(|(&vni, cfg)| (vni, Cow::Borrowed(cfg)))
        .collect();
    if model.vxlan_vnis().is_none_or(BTreeMap::is_empty)
        && let Some(pe_ip) = resolve_pe_transport_ip(model)
    {
        for (ord, (vrf_name, vrf)) in model.vrfs.iter().enumerate() {
            if vrf_name == DEFAULT_VRF {
                continue;
            }
            if vrf.import_route_targets.is_empty() && vrf.export_route_targets.is_empty() {
                continue;
            }
            let synth_vni =
                SYNTHETIC_L3VPN_VNI_BASE.saturating_add(u32::try_from(ord).unwrap_or(0));
            let mut l3 = VxlanVniConfig::l3(synth_vni, vrf_name.clone());
            l3.vtep_ip = Some(pe_ip);
            l3.route_distinguisher.clone_from(&vrf.route_distinguisher);
            l3.import_rts.clone_from(&vrf.import_route_targets);
            l3.export_rts.clone_from(&vrf.export_route_targets);
            out.push((synth_vni, Cow::Owned(l3)));
        }
    }
    out
}

fn resolve_overlay_vtep_ip(model: &NeutralConfig, cfg: &VxlanVniConfig) -> Option<IpAddr> {
    cfg.vtep_ip.or_else(|| resolve_vtep_ip(model, cfg))
}

/// Computes the next-iteration compact EVPN Type-2, Type-3, and Type-5 RIBs across all
/// VXLAN/L3VPN-enabled devices in `snapshot` directly from [`PackedVrfRib`]s.
#[must_use]
pub(crate) fn compute_next_evpn_tables(
    snapshot: &NetworkSnapshot,
    packed_ribs: &BTreeMap<String, BTreeMap<String, PackedVrfRib>>,
    bgp_loc_tables: &BTreeMap<String, BTreeMap<String, PackedBgpTable>>,
    route_arena: &RouteArena,
) -> CompactEvpnTables {
    let originated = originate_evpn_routes(snapshot, packed_ribs, bgp_loc_tables, route_arena);
    import_evpn_routes(snapshot, originated)
}

/// Incrementally advances `evpn_tables` in place, skipping full recomputation on
/// iterations `> 1` when no L3 VNI tenant VRF RIB changed, and returning the set of
/// devices whose EVPN RIB changed on this iteration.
pub(crate) fn step_evpn_tables_dirty(
    iter: usize,
    snapshot: &NetworkSnapshot,
    packed_ribs: &BTreeMap<String, BTreeMap<String, PackedVrfRib>>,
    bgp_loc_tables: &BTreeMap<String, BTreeMap<String, PackedBgpTable>>,
    route_arena: &RouteArena,
    prev_dirty_rib_vrfs: &FxHashSet<(String, String)>,
    evpn_tables: &mut CompactEvpnTables,
) -> FxHashSet<String> {
    if iter > 1 {
        let any_l3_vni_dirty = prev_dirty_rib_vrfs.iter().any(|(dev_name, vrf)| {
            snapshot.devices().get(dev_name).is_some_and(|d| {
                effective_vni_configs(&d.neutral)
                    .iter()
                    .any(|(_, cfg)| cfg.is_l3 && cfg.vrf.as_deref() == Some(vrf.as_str()))
            })
        });
        if !any_l3_vni_dirty {
            return FxHashSet::default();
        }
    }

    let next = compute_next_evpn_tables(snapshot, packed_ribs, bgp_loc_tables, route_arena);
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
    if old_rib.local_type3_rds != new_rib.local_type3_rds {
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
    BgpOrigin,
    &'a [u32],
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
        r5.origin,
        r5.as_path.as_slice(),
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
    bgp_loc_tables: &BTreeMap<String, BTreeMap<String, PackedBgpTable>>,
    route_arena: &RouteArena,
) -> OriginatedEvpnPools {
    let mut out = OriginatedEvpnPools::default();
    for (device_name, device) in snapshot.devices() {
        let model = &device.neutral;
        let vni_cfgs = effective_vni_configs(model);
        for (vni, cfg) in &vni_cfgs {
            let vni = *vni;
            let cfg = cfg.as_ref();
            let Some(vtep_ip) = resolve_overlay_vtep_ip(model, cfg) else {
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
                let vrf_bgp_loc = bgp_loc_tables
                    .get(device_name)
                    .and_then(|m| m.get(vrf_name));
                originate_l3_vni_routes(
                    device_name,
                    model,
                    vni,
                    vrf_name,
                    vtep_ip,
                    &rd,
                    &export_rts,
                    packed_rib,
                    vrf_bgp_loc,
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

    for local_t2 in model
        .overlays
        .as_deref()
        .map_or(&[][..], |o| o.local_evpn_type2_routes.as_slice())
    {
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
    vrf_bgp_loc: Option<&PackedBgpTable>,
    route_arena: &RouteArena,
    out: &mut OriginatedEvpnPools,
) {
    let vrf_bgp = model
        .routing
        .bgp_processes
        .iter()
        .find(|p| p.vrf == vrf_name);
    let underlay_bgp = model
        .routing
        .bgp_processes
        .iter()
        .find(|p| p.vrf == DEFAULT_VRF);
    let underlay_ebgp_as = underlay_bgp.and_then(|ub| {
        let has_ebgp = ub.neighbors.values().any(|n| {
            ub.effective_neighbor(n)
                .remote_as
                .is_some_and(|ras| ras != ub.local_as)
        });
        (has_ebgp && ub.local_as != 0).then_some(ub.local_as)
    });

    let mut candidates: Vec<(IpPrefix, u32, BgpOrigin, Vec<u32>)> = Vec::new();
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
        let bgp_attrs = if matches!(protocol, RouteProtocol::Ebgp | RouteProtocol::Ibgp) {
            vrf_bgp_loc
                .and_then(|t| t.lookup_prefix(prefix, route_arena).first())
                .and_then(|be| route_arena.path_attrs.get(be.attr))
        } else {
            None
        };
        let is_bgp_network = vrf_bgp.is_some_and(|b| b.networks.contains(&prefix));
        let origin = if protocol == RouteProtocol::Connected || is_bgp_network {
            BgpOrigin::Igp
        } else if let Some(attrs) = bgp_attrs {
            attrs.origin
        } else {
            BgpOrigin::Incomplete
        };
        let mut as_path = bgp_attrs.map_or_else(Vec::new, |a| a.as_path.to_vec());
        if let Some(vb) = vrf_bgp
            && vb.local_as != 0
            && underlay_bgp.is_some_and(|ub| ub.local_as != vb.local_as)
            && as_path.first() != Some(&vb.local_as)
        {
            as_path.insert(0, vb.local_as);
        }
        if let Some(uas) = underlay_ebgp_as
            && as_path.first() != Some(&uas)
        {
            as_path.insert(0, uas);
        }
        candidates.push((prefix, metric, origin, as_path));
    }
    candidates.sort_unstable();
    candidates.dedup();
    for (prefix, metric, origin, as_path) in candidates {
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
                origin,
                as_path,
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
        let model = &device.neutral;
        let vni_cfgs = effective_vni_configs(model);
        if vni_cfgs.is_empty() {
            continue;
        }
        let mut evpn_rib = CompactEvpnRib::default();
        for (vni, cfg) in &vni_cfgs {
            let vni = *vni;
            let cfg = cfg.as_ref();
            if resolve_overlay_vtep_ip(model, cfg).is_none() {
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
        if let Some(explicit_rd) = &cfg.route_distinguisher {
            evpn_rib.local_type3_rds.insert(vni, explicit_rd.clone());
        }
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
        let is_synth_l3vpn = vni >= SYNTHETIC_L3VPN_VNI_BASE;
        for rt in import_rts {
            if let Some(ids) = originated.by_rt_type5.get(rt) {
                for &id in ids {
                    let r_synth =
                        originated.pool_type5[id as usize].vni >= SYNTHETIC_L3VPN_VNI_BASE;
                    if is_synth_l3vpn == r_synth {
                        evpn_rib.type5_entries.push((id, dst_vrf.clone()));
                    }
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

    let mut underlay_vtep_cache: FxHashMap<IpAddr, Option<String>> = FxHashMap::default();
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
        let egress_iface = underlay_vtep_cache
            .entry(r5.vtep_ip)
            .or_insert_with(|| {
                resolve_underlay_egress_packed(underlay_rib, route_arena, r5.vtep_ip)
            })
            .clone();
        let Some(egress_iface) = egress_iface else {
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

/// Fast coarse-grained underlay reachability lookup directly on [`PackedVrfRib`].
///
/// Short-circuits on the first accepted connected/forward egress interface
/// without unpacking [`RibRoute`]s or expanding full next-hop trace trees.
fn resolve_underlay_entries_fast(
    packed: &PackedVrfRib,
    route_arena: &RouteArena,
    entries: &[PackedRibEntry],
    depth: usize,
    visited: &mut [IpPrefix; MAX_RECURSION_DEPTH + 2],
    visited_len: usize,
) -> Option<String> {
    if depth > MAX_RECURSION_DEPTH {
        return None;
    }
    for entry in entries {
        let Some(nhs) = route_arena.next_hop_groups.get(entry.nh_group) else {
            continue;
        };
        for &nh in nhs {
            match nh {
                CompactNextHop::Connected { iface } | CompactNextHop::Forward { iface, .. } => {
                    if let Some(name) = packed.ifaces().get(usize::from(iface.0)) {
                        return Some(name.clone());
                    }
                }
                CompactNextHop::Ip { neighbor } => {
                    if let Some(&addr) = packed.neighbors().get(usize::from(neighbor.0))
                        && let Some((next_prefix, next_entries)) =
                            longest_prefix_match_packed(packed, route_arena, addr)
                        && !visited[..visited_len].contains(&next_prefix)
                    {
                        visited[visited_len] = next_prefix;
                        if let Some(egress) = resolve_underlay_entries_fast(
                            packed,
                            route_arena,
                            next_entries,
                            depth + 1,
                            visited,
                            visited_len + 1,
                        ) {
                            return Some(egress);
                        }
                    }
                }
                CompactNextHop::Discard | CompactNextHop::NextVrf { .. } => {}
            }
        }
    }
    None
}

fn resolve_underlay_egress_packed(
    underlay_rib: Option<&PackedVrfRib>,
    route_arena: &RouteArena,
    vtep_ip: IpAddr,
) -> Option<String> {
    let packed = underlay_rib?;
    let (matched_prefix, entries) = longest_prefix_match_packed(packed, route_arena, vtep_ip)?;
    let mut visited = [matched_prefix; MAX_RECURSION_DEPTH + 2];
    resolve_underlay_entries_fast(packed, route_arena, entries, 0, &mut visited, 1)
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
    let vni_cfgs = effective_vni_configs(model);
    if let Some((_, cfg)) = vni_cfgs.iter().find(|(vni, _)| *vni == r5.vni)
        && cfg.is_l3
        && let Some(vrf) = &cfg.vrf
    {
        return Some(vrf.clone());
    }
    for (_, cfg) in &vni_cfgs {
        let cfg = cfg.as_ref();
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

/// VXLAN + UDP + outer IPv4 + inner Ethernet encapsulation overhead in bytes (RFC 7348).
pub const VXLAN_IPV4_ENCAP_OVERHEAD_BYTES: u32 = 50;

/// VXLAN + UDP + outer IPv6 + inner Ethernet encapsulation overhead in bytes (RFC 7348).
pub const VXLAN_IPV6_ENCAP_OVERHEAD_BYTES: u32 = 70;

/// Default inner payload MTU assumed when checking VXLAN underlay path MTU.
pub const DEFAULT_VXLAN_INNER_MTU_BYTES: u32 = 1500;

/// Start of the RFC 7348 recommended ephemeral UDP source port range for outer VXLAN entropy.
pub const VXLAN_EPHEMERAL_SRC_PORT_START: u16 = 49_152;

/// End of the RFC 7348 recommended ephemeral UDP source port range for outer VXLAN entropy.
pub const VXLAN_EPHEMERAL_SRC_PORT_END: u16 = 65_535;

const UDP_IP_PROTOCOL: u8 = 17;

/// Returns the VXLAN encapsulation overhead in bytes for an outer VTEP IP address
/// (`50` bytes for IPv4 outer transport, `70` bytes for IPv6 outer transport).
#[must_use]
pub const fn vxlan_encap_overhead_bytes(outer_ip: IpAddr) -> u32 {
    match outer_ip {
        IpAddr::V4(_) => VXLAN_IPV4_ENCAP_OVERHEAD_BYTES,
        IpAddr::V6(_) => VXLAN_IPV6_ENCAP_OVERHEAD_BYTES,
    }
}

/// Details of an underlay ACL or security-zone policy denial blocking outer VXLAN packets (#9190).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct VxlanUnderlayAclBlock {
    /// Device where the encapsulated outer VXLAN packet was denied.
    pub node: String,
    /// VRF in which the denial occurred.
    pub vrf: String,
    /// Underlay interface where the ACL was applied, if available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interface: Option<String>,
    /// Name of the ACL or security-zone policy that denied the packet.
    pub acl_name: String,
    /// Filter stage (`"ingress"`, `"egress"`, or `"zone_policy"`).
    pub direction: String,
    /// Zero-based matching ACL line index, or `None` for implicit deny.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_line: Option<usize>,
}

/// Underlay interface MTU violation along a VTEP-to-VTEP path (#9190).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct VxlanUnderlayMtuViolation {
    /// Device owning the undersized underlay interface.
    pub node: String,
    /// Underlay interface name traversed by the outer VXLAN packet.
    pub interface: String,
    /// Configured interface MTU in bytes.
    pub configured_mtu: u32,
    /// Minimum outer MTU required (`inner_mtu + encap_overhead_bytes`).
    pub required_mtu: u32,
}

/// Per-directed-VTEP-pair underlay reachability verification result (#9190).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VxlanUnderlayPairResult {
    /// Shared VXLAN Network Identifier.
    pub vni: u32,
    /// `true` for an L3 VNI, `false` for an L2 VNI.
    pub is_l3: bool,
    /// Originating VTEP device name.
    pub src_node: String,
    /// Outer source VTEP IP address.
    pub src_vtep_ip: IpAddr,
    /// Target VTEP device name.
    pub dst_node: String,
    /// Outer destination VTEP IP address.
    pub dst_vtep_ip: IpAddr,
    /// Outer VXLAN UDP destination port (typically `4789`).
    pub udp_port: u16,
    /// Encapsulation overhead in bytes (`50` for IPv4, `70` for IPv6).
    pub encap_overhead_bytes: u32,
    /// Minimum required outer MTU (`inner_mtu + encap_overhead_bytes`).
    pub required_outer_mtu: u32,
    /// Concrete underlay dispositions observed across all ECMP paths.
    pub dispositions: BTreeSet<FlowDisposition>,
    /// Symbolic underlay dispositions observed across all ephemeral VXLAN outer UDP source ports.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub symbolic_dispositions: BTreeSet<FlowDisposition>,
    /// `true` iff all underlay paths are accepted at `dst_node` with no ACL blocks or MTU violations.
    pub reachable: bool,
    /// Underlay ACL or zone-policy denials blocking outer VXLAN traffic.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blocked_by_acls: Vec<VxlanUnderlayAclBlock>,
    /// Underlay interface MTU violations encountered along traversed paths.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mtu_violations: Vec<VxlanUnderlayMtuViolation>,
    /// Concrete underlay traces produced by [`TracerouteEngine`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub traces: Vec<Trace>,
}

/// Aggregated VXLAN underlay reachability verification report across all VTEP pairs (#9190).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VxlanUnderlayCheckResult {
    /// Assumed inner payload MTU in bytes.
    pub inner_mtu: u32,
    /// Per-directed-VTEP-pair verification results.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pairs: Vec<VxlanUnderlayPairResult>,
}

impl VxlanUnderlayCheckResult {
    /// Returns `true` if every checked VTEP pair has clean underlay reachability and MTU headroom.
    #[must_use]
    pub fn all_reachable(&self) -> bool {
        self.pairs.iter().all(|pair| pair.reachable)
    }

    /// Returns all VTEP pairs whose underlay verification failed.
    #[must_use]
    pub fn unreachable_pairs(&self) -> Vec<&VxlanUnderlayPairResult> {
        self.pairs.iter().filter(|pair| !pair.reachable).collect()
    }

    /// Returns all VTEP pairs blocked by an underlay ACL or zone policy.
    #[must_use]
    pub fn acl_blocked_pairs(&self) -> Vec<&VxlanUnderlayPairResult> {
        self.pairs
            .iter()
            .filter(|pair| !pair.blocked_by_acls.is_empty())
            .collect()
    }

    /// Returns all VTEP pairs with at least one underlay interface MTU violation.
    #[must_use]
    pub fn mtu_violating_pairs(&self) -> Vec<&VxlanUnderlayPairResult> {
        self.pairs
            .iter()
            .filter(|pair| !pair.mtu_violations.is_empty())
            .collect()
    }
}

/// Verifies outer VTEP-to-VTEP underlay reachability, underlay ACL filtering,
/// and outer MTU headroom (using [`DEFAULT_VXLAN_INNER_MTU_BYTES`] = 1500)
/// for all synthesized VXLAN VTEP pairs in `dataplane` (#9190).
#[must_use]
pub fn verify_vxlan_underlay_reachability(dataplane: &Dataplane) -> VxlanUnderlayCheckResult {
    verify_vxlan_underlay_reachability_with_inner_mtu(dataplane, DEFAULT_VXLAN_INNER_MTU_BYTES)
}

#[derive(PartialEq, Eq, Hash)]
struct UnderlayMemoKey {
    node1: String,
    underlay_vrf: String,
    vtep1: IpAddr,
    node2: String,
    vtep2: IpAddr,
    udp_port: u16,
    required_outer_mtu: u32,
}

/// Verifies outer VTEP-to-VTEP underlay reachability, underlay ACL filtering,
/// and outer MTU headroom (`inner_mtu + 50` for IPv4 outer VTEPs, `inner_mtu + 70`
/// for IPv6 outer VTEPs) for all synthesized VXLAN VTEP pairs in `dataplane` (#9190).
#[must_use]
pub fn verify_vxlan_underlay_reachability_with_inner_mtu(
    dataplane: &Dataplane,
    inner_mtu: u32,
) -> VxlanUnderlayCheckResult {
    let tracer = TracerouteEngine::new(dataplane);
    let symbolic = SymbolicReachabilityEngine::new(dataplane);
    let mut underlay_memo: FxHashMap<UnderlayMemoKey, VxlanUnderlayPairResult> =
        FxHashMap::default();
    let pairs = dataplane
        .topology()
        .vxlan_edges
        .iter()
        .map(|edge| {
            let underlay_vrf = resolve_underlay_vrf(dataplane.snapshot(), &edge.node1, edge.vni);
            let required_outer_mtu =
                inner_mtu.saturating_add(vxlan_encap_overhead_bytes(edge.vtep2));
            let memo_key = UnderlayMemoKey {
                node1: edge.node1.clone(),
                underlay_vrf,
                vtep1: edge.vtep1,
                node2: edge.node2.clone(),
                vtep2: edge.vtep2,
                udp_port: edge.udp_port,
                required_outer_mtu,
            };
            if let Some(cached) = underlay_memo.get(&memo_key) {
                let mut cloned = cached.clone();
                cloned.vni = edge.vni;
                cloned.is_l3 = edge.is_l3;
                return cloned;
            }
            let result = verify_single_vxlan_edge(dataplane, &tracer, &symbolic, edge, inner_mtu);
            underlay_memo.insert(memo_key, result.clone());
            result
        })
        .collect();

    VxlanUnderlayCheckResult { inner_mtu, pairs }
}

fn resolve_underlay_vrf(snapshot: &NetworkSnapshot, node: &str, vni: u32) -> String {
    let Some(dev) = snapshot.device(node) else {
        return DEFAULT_VRF.to_string();
    };
    let Some(cfg) = dev.neutral.vxlan_vnis().and_then(|m| m.get(&vni)) else {
        return DEFAULT_VRF.to_string();
    };
    if let Some(src_iface) = cfg.source_interface.as_deref()
        && let Some(iface) = dev.neutral.interfaces.get(src_iface)
        && let Some(vrf) = iface.vrf()
    {
        return vrf.to_string();
    }
    DEFAULT_VRF.to_string()
}

fn encode_vxlan_outer_header_space(
    arena: &mut BddArena,
    src_vtep_ip: IpAddr,
    dst_vtep_ip: IpAddr,
    udp_port: u16,
) -> Option<crate::bdd::BddId> {
    let src_prefix = host_ip_prefix(src_vtep_ip)?;
    let dst_prefix = host_ip_prefix(dst_vtep_ip)?;
    let src_bdd = HeaderSpace::encode_src_prefix(arena, src_prefix).ok()?;
    let dst_bdd = HeaderSpace::encode_dst_prefix(arena, dst_prefix).ok()?;
    let proto_bdd = HeaderSpace::encode_ip_protocol(arena, UDP_IP_PROTOCOL).ok()?;
    let dport_range = PortRange::new(udp_port, udp_port).ok()?;
    let dport_bdd = HeaderSpace::encode_dst_port_range(arena, dport_range).ok()?;
    let sport_range =
        PortRange::new(VXLAN_EPHEMERAL_SRC_PORT_START, VXLAN_EPHEMERAL_SRC_PORT_END).ok()?;
    let sport_bdd = HeaderSpace::encode_src_port_range(arena, sport_range).ok()?;

    let mut acc = arena.and(src_bdd, dst_bdd).ok()?;
    acc = arena.and(acc, proto_bdd).ok()?;
    acc = arena.and(acc, dport_bdd).ok()?;
    arena.and(acc, sport_bdd).ok()
}

fn host_ip_prefix(ip: IpAddr) -> Option<HeaderIpPrefix> {
    match ip {
        IpAddr::V4(v4) => HeaderIpv4Prefix::new(v4, 32).ok().map(HeaderIpPrefix::V4),
        IpAddr::V6(v6) => HeaderIpv6Prefix::new(v6, 128).ok().map(HeaderIpPrefix::V6),
    }
}

fn verify_single_vxlan_edge(
    dataplane: &Dataplane,
    engine: &TracerouteEngine<'_>,
    symbolic: &SymbolicReachabilityEngine<'_>,
    edge: &VxlanEdge,
    inner_mtu: u32,
) -> VxlanUnderlayPairResult {
    let encap_overhead_bytes = vxlan_encap_overhead_bytes(edge.vtep2);
    let required_outer_mtu = inner_mtu.saturating_add(encap_overhead_bytes);

    if edge.vtep1.is_ipv4() != edge.vtep2.is_ipv4() {
        return VxlanUnderlayPairResult {
            vni: edge.vni,
            is_l3: edge.is_l3,
            src_node: edge.node1.clone(),
            src_vtep_ip: edge.vtep1,
            dst_node: edge.node2.clone(),
            dst_vtep_ip: edge.vtep2,
            udp_port: edge.udp_port,
            encap_overhead_bytes,
            required_outer_mtu,
            dispositions: BTreeSet::from([FlowDisposition::InsufficientInfo]),
            symbolic_dispositions: BTreeSet::new(),
            reachable: false,
            blocked_by_acls: Vec::new(),
            mtu_violations: Vec::new(),
            traces: Vec::new(),
        };
    }

    let underlay_vrf = resolve_underlay_vrf(dataplane.snapshot(), &edge.node1, edge.vni);
    let start = StartLocation::node_vrf(edge.node1.clone(), underlay_vrf);
    let outer_flow = Flow {
        src_ip: edge.vtep1,
        dst_ip: edge.vtep2,
        ip_protocol: UDP_IP_PROTOCOL,
        src_port: VXLAN_EPHEMERAL_SRC_PORT_START,
        dst_port: edge.udp_port,
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags: TcpFlags::from_bits(0),
    };

    let traces = engine.trace(&start, outer_flow);
    let dispositions: BTreeSet<FlowDisposition> = traces.iter().map(|t| t.disposition).collect();

    let mut acl_blocks = BTreeSet::new();
    let mut mtu_violations = BTreeSet::new();
    for trace in &traces {
        collect_trace_acl_blocks(trace, &mut acl_blocks);
        collect_trace_mtu_violations(
            dataplane.snapshot(),
            trace,
            required_outer_mtu,
            &mut mtu_violations,
        );
    }

    let mut symbolic_dispositions = BTreeSet::new();
    let mut arena = BddArena::new();
    if let Some(header_bdd) =
        encode_vxlan_outer_header_space(&mut arena, edge.vtep1, edge.vtep2, edge.udp_port)
        && let Ok(sym_res) = symbolic.reachability(&mut arena, &start, header_bdd)
    {
        symbolic_dispositions.extend(sym_res.dispositions().keys().copied());
    }

    let all_concrete_accepted = !traces.is_empty()
        && traces.iter().all(|trace| {
            trace.disposition == FlowDisposition::Accepted
                && trace.hops.last().is_some_and(|hop| hop.node == edge.node2)
        });
    let symbolic_clean = symbolic_dispositions
        .iter()
        .all(|&disp| disp == FlowDisposition::Accepted);
    let reachable = all_concrete_accepted
        && symbolic_clean
        && acl_blocks.is_empty()
        && mtu_violations.is_empty();

    VxlanUnderlayPairResult {
        vni: edge.vni,
        is_l3: edge.is_l3,
        src_node: edge.node1.clone(),
        src_vtep_ip: edge.vtep1,
        dst_node: edge.node2.clone(),
        dst_vtep_ip: edge.vtep2,
        udp_port: edge.udp_port,
        encap_overhead_bytes,
        required_outer_mtu,
        dispositions,
        symbolic_dispositions,
        reachable,
        blocked_by_acls: acl_blocks.into_iter().collect(),
        mtu_violations: mtu_violations.into_iter().collect(),
        traces,
    }
}

fn collect_trace_acl_blocks(trace: &Trace, out: &mut BTreeSet<VxlanUnderlayAclBlock>) {
    for hop in &trace.hops {
        let mut entered_iface: Option<&str> = None;
        let mut egress_iface: Option<&str> = None;
        for step in &hop.steps {
            match step {
                TraceHopStep::EnteredInterface { interface } => {
                    entered_iface = Some(interface.as_str());
                }
                TraceHopStep::Routed {
                    action:
                        FibAction::Forward {
                            egress_iface: e, ..
                        },
                    ..
                } => {
                    egress_iface = Some(e.as_str());
                }
                TraceHopStep::Routed {
                    action: FibAction::DeliverToSubnet { iface },
                    ..
                } => {
                    egress_iface = Some(iface.as_str());
                }
                TraceHopStep::DeniedByIngressAcl {
                    acl_name,
                    matched_line,
                } => {
                    out.insert(VxlanUnderlayAclBlock {
                        node: hop.node.clone(),
                        vrf: hop.vrf.clone(),
                        interface: entered_iface.map(str::to_string),
                        acl_name: acl_name.clone(),
                        direction: "ingress".to_string(),
                        matched_line: *matched_line,
                    });
                }
                TraceHopStep::DeniedByEgressAcl {
                    acl_name,
                    matched_line,
                } => {
                    out.insert(VxlanUnderlayAclBlock {
                        node: hop.node.clone(),
                        vrf: hop.vrf.clone(),
                        interface: egress_iface.map(str::to_string),
                        acl_name: acl_name.clone(),
                        direction: "egress".to_string(),
                        matched_line: *matched_line,
                    });
                }
                TraceHopStep::DeniedByZonePolicy {
                    src_zone,
                    dst_zone,
                    rule_name,
                } => {
                    out.insert(VxlanUnderlayAclBlock {
                        node: hop.node.clone(),
                        vrf: hop.vrf.clone(),
                        interface: egress_iface.or(entered_iface).map(str::to_string),
                        acl_name: rule_name
                            .clone()
                            .unwrap_or_else(|| format!("{src_zone}->{dst_zone}")),
                        direction: "zone_policy".to_string(),
                        matched_line: None,
                    });
                }
                _ => {}
            }
        }
    }
}

fn check_interface_mtu(
    snapshot: &NetworkSnapshot,
    node: &str,
    interface: &str,
    required_mtu: u32,
    out: &mut BTreeSet<VxlanUnderlayMtuViolation>,
) {
    let Some(configured_mtu) = snapshot
        .device(node)
        .and_then(|dev| dev.neutral.interfaces.get(interface))
        .and_then(|iface| iface.mtu)
    else {
        return;
    };
    if configured_mtu < required_mtu {
        out.insert(VxlanUnderlayMtuViolation {
            node: node.to_string(),
            interface: interface.to_string(),
            configured_mtu,
            required_mtu,
        });
    }
}

fn collect_trace_mtu_violations(
    snapshot: &NetworkSnapshot,
    trace: &Trace,
    required_mtu: u32,
    out: &mut BTreeSet<VxlanUnderlayMtuViolation>,
) {
    for hop in &trace.hops {
        for step in &hop.steps {
            match step {
                TraceHopStep::EnteredInterface { interface } => {
                    check_interface_mtu(snapshot, &hop.node, interface, required_mtu, out);
                }
                TraceHopStep::Transmitted {
                    egress_iface,
                    next_hop_node,
                    next_hop_iface,
                } => {
                    check_interface_mtu(snapshot, &hop.node, egress_iface, required_mtu, out);
                    check_interface_mtu(snapshot, next_hop_node, next_hop_iface, required_mtu, out);
                }
                TraceHopStep::DeliveredToSubnet { egress_iface }
                | TraceHopStep::ExitsNetwork { egress_iface } => {
                    check_interface_mtu(snapshot, &hop.node, egress_iface, required_mtu, out);
                }
                _ => {}
            }
        }
    }
}

/// RFC 7432 EVPN Type-4 Ethernet-Segment Designated Forwarder (DF) election result (#6303).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct EvpnEsiDesignatedForwarder {
    /// 10-octet colon-separated Ethernet Segment Identifier (`00:xx:...`).
    pub esi: String,
    /// Broadcast domain identifier (VNI or VLAN ID) modulo-elected on this ES.
    pub service_id: u32,
    /// Ordered list of active PE device names attached to this Ethernet Segment.
    pub candidate_nodes: Vec<String>,
    /// Elected Designated Forwarder device name (`candidate_nodes[service_id % len]`).
    pub designated_forwarder: String,
    ///Whether all-active multihoming (`all_active == true`) is enabled on the ES.
    pub all_active: bool,
}

#[derive(Default)]
struct EsiAccumulator {
    peers: Vec<(IpAddr, String)>,
    services: BTreeSet<u32>,
    all_active: bool,
}

/// Synthesizes EVPN Type-4 Ethernet-Segment memberships from `NeutralInterface::evpn_esi`
/// and runs deterministic RFC 7432 modulo (`V % N`) Designated Forwarder election (#6303).
#[must_use]
pub fn elect_evpn_esi_designated_forwarders(
    snapshot: &NetworkSnapshot,
) -> Vec<EvpnEsiDesignatedForwarder> {
    let mut es_members: BTreeMap<String, EsiAccumulator> = BTreeMap::new();

    for (node, dev) in snapshot.devices() {
        let model = &dev.neutral;
        let orig_ip = model
            .interfaces
            .get("lo0.0")
            .or_else(|| model.interfaces.get("Loopback0"))
            .and_then(|i| i.ipv4_addresses().first())
            .map_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), |p| {
                IpAddr::V4(p.addr())
            });
        for iface in model.interfaces.values() {
            if !iface.is_enabled() {
                continue;
            }
            let Some(esi_cfg) = &iface.evpn_esi() else {
                continue;
            };
            let Some(esi_str) = esi_cfg.esi.as_deref() else {
                continue;
            };
            if esi_str.is_empty()
                || esi_str
                    .split(':')
                    .all(|oct| oct.trim().trim_start_matches('0').is_empty())
            {
                continue;
            }
            let entry = es_members.entry(esi_str.to_string()).or_default();
            if !entry.peers.iter().any(|(_, n)| n == node) {
                entry.peers.push((orig_ip, node.clone()));
            }
            if esi_cfg.all_active.unwrap_or(false) {
                entry.all_active = true;
            }
            if let Some(vid) = iface.access_vlan().or_else(|| iface.native_vlan()) {
                entry.services.insert(u32::from(vid));
            }
            if let Some(vlans) = iface.allowed_vlans() {
                for vid in vlans {
                    entry.services.insert(u32::from(vid));
                }
            }
            for &vni in model.vxlan_vnis().into_iter().flat_map(BTreeMap::keys) {
                entry.services.insert(vni);
            }
        }
    }

    let mut results = Vec::new();
    for (esi, mut acc) in es_members {
        if acc.peers.is_empty() {
            continue;
        }
        acc.peers.sort();
        let candidate_nodes: Vec<String> = acc.peers.into_iter().map(|(_, n)| n).collect();
        if acc.services.is_empty() {
            acc.services.insert(0);
        }
        let n = candidate_nodes.len();
        for service_id in acc.services {
            let df_idx = (service_id as usize) % n;
            results.push(EvpnEsiDesignatedForwarder {
                esi: esi.clone(),
                service_id,
                designated_forwarder: candidate_nodes[df_idx].clone(),
                candidate_nodes: candidate_nodes.clone(),
                all_active: acc.all_active,
            });
        }
    }
    results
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
            lo0.l3_mut()
                .ipv4_addresses
                .push(vtep.parse().expect("vtep"));
            cfg.interfaces.insert("Loopback0".into(), lo0);

            let mut eth1 = NeutralInterface::new("Ethernet1/1");
            eth1.l3_mut()
                .ipv4_addresses
                .push(underlay_ip.parse().expect("underlay"));
            cfg.interfaces.insert("Ethernet1/1".into(), eth1);

            let mut eth2 = NeutralInterface::new("Ethernet1/2");
            eth2.l3_mut().vrf = Some("tenant".into());
            eth2.l3_mut()
                .ipv4_addresses
                .push(tenant_ip.parse().expect("tenant"));
            cfg.interfaces.insert("Ethernet1/2".into(), eth2);

            cfg.routing.static_routes.push(StaticRoute {
                vrf: DEFAULT_VRF.into(),
                prefix: remote_vtep.parse().expect("remote vtep"),
                next_hop: StaticRouteNextHop::Ip {
                    address: IpAddr::V4(underlay_peer),
                },
                admin_distance: None,
                tag: None,
                track_id: None,
                as_path: Vec::new(),
                color: None,
                color2: None,
                no_resolve: false,
            });

            let mut l3_vni = VxlanVniConfig::l3(10001, "tenant");
            l3_vni.source_interface = Some("Loopback0".into());
            cfg.overlays_mut().vxlan_vnis.insert(10001, l3_vni);

            let mut bgp = BgpProcess::new(65000);
            bgp.vrf = "tenant".into();
            bgp.redistribute_connected = redistribute_connected;
            cfg.routing.bgp_processes.push(bgp);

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
        let dp = Dataplane::from_snapshot(&snapshot);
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
