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
use hier_config_topology::{NetworkSnapshot, resolve_vtep_ip};
use rustc_hash::{FxHashMap, FxHashSet};
use serde::{Deserialize, Serialize};

use crate::control_plane::{effective_bgp_router_id, longest_prefix_match_packed};
use crate::rib::{EVPN_ADMIN_DISTANCE, MAX_RECURSION_DEPTH, RibNextHop, RibRoute, RouteProtocol};
use crate::route_arena::{
    CompactNextHop, PackedBgpTable, PackedRibEntry, PackedVrfRib, RouteArena,
};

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
        let mut type3_vec: Vec<EvpnType3Route> = Vec::with_capacity(compact.type3_ids.len());
        for &id in &compact.type3_ids {
            if let Some(route) = self.pool_type3.get(id as usize) {
                if let Some(local_rd) = compact.local_type3_rds.get(&route.vni)
                    && route.route_distinguisher != *local_rd
                {
                    let mut projected = route.clone();
                    projected.route_distinguisher.clone_from(local_rd);
                    type3_vec.push(projected);
                }
                type3_vec.push(route.clone());
            }
        }
        type3_vec.sort_unstable();
        type3_vec.dedup();
        let type3_routes: BTreeSet<EvpnType3Route> = type3_vec.into_iter().collect();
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

pub const SYNTHETIC_L3VPN_VNI_BASE: u32 = 16_777_216;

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
    fn to_set<'a, T: Eq + Hash>(pool: &'a [T], ids: &[u32]) -> FxHashSet<&'a T> {
        ids.iter().filter_map(|&id| pool.get(id as usize)).collect()
    }
    if old_ids.len() != new_ids.len() {
        return false;
    }
    if same_pool {
        return old_ids == new_ids;
    }
    to_set(old_pool, old_ids) == to_set(new_pool, new_ids)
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
    fn build<'a>(
        pool: &'a [EvpnType5Route],
        entries: &'a [(u32, String)],
    ) -> FxHashSet<Type5RouteKey<'a>> {
        entries
            .iter()
            .filter_map(|(id, dst_vrf)| {
                pool.get(*id as usize)
                    .map(|r5| type5_route_key(r5, dst_vrf.as_str()))
            })
            .collect()
    }
    if same_pool {
        return old_entries == new_entries;
    }
    build(old_pool, old_entries) == build(new_pool, new_entries)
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

#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Copy)]
struct BgpRedistFlags {
    connected: bool,
    static_routes: bool,
    ospf: bool,
    isis: bool,
    eigrp: bool,
    rip: bool,
}

const fn protocol_redistributed_by_flags(protocol: RouteProtocol, flags: BgpRedistFlags) -> bool {
    match protocol {
        RouteProtocol::Ebgp | RouteProtocol::Ibgp => true,
        RouteProtocol::Connected => flags.connected,
        RouteProtocol::Static => flags.static_routes,
        RouteProtocol::Ospf
        | RouteProtocol::OspfInterArea
        | RouteProtocol::OspfE1
        | RouteProtocol::OspfE2 => flags.ospf,
        RouteProtocol::IsisL1 | RouteProtocol::IsisL2 => flags.isis,
        RouteProtocol::EigrpInternal | RouteProtocol::EigrpExternal => flags.eigrp,
        RouteProtocol::Rip => flags.rip,
        RouteProtocol::EvpnType5 => false,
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
        && (v6.networks.contains(&v6_pfx)
            || protocol_redistributed_by_flags(
                protocol,
                BgpRedistFlags {
                    connected: v6.redistribute_connected,
                    static_routes: v6.redistribute_static,
                    ospf: bgp.redistribute_ospf,
                    isis: v6.redistribute_isis || bgp.redistribute_isis,
                    eigrp: bgp.redistribute_eigrp,
                    rip: bgp.redistribute_rip,
                },
            ))
    {
        return true;
    }
    protocol_redistributed_by_flags(
        protocol,
        BgpRedistFlags {
            connected: bgp.redistribute_connected,
            static_routes: bgp.redistribute_static,
            ospf: bgp.redistribute_ospf,
            isis: bgp.redistribute_isis,
            eigrp: bgp.redistribute_eigrp,
            rip: bgp.redistribute_rip,
        },
    )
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
        let has_external_peer = ub.neighbors.values().any(|n| {
            ub.effective_neighbor(n)
                .remote_as
                .is_some_and(|ras| ras != ub.local_as)
        });
        let has_internal_peer = ub
            .neighbors
            .values()
            .any(|n| ub.effective_neighbor(n).remote_as == Some(ub.local_as));
        (has_external_peer && !has_internal_peer && ub.local_as != 0).then_some(ub.local_as)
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

fn push_matching_vni_ids<T>(
    by_vni: &FxHashMap<u32, Vec<u32>>,
    pool: &[T],
    vni: u32,
    import_rts: &BTreeSet<String>,
    rts_of: impl Fn(&T) -> &BTreeSet<String>,
    dst: &mut Vec<u32>,
) {
    if let Some(ids) = by_vni.get(&vni) {
        for &id in ids {
            if !rts_of(&pool[id as usize]).is_disjoint(import_rts) {
                dst.push(id);
            }
        }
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
        push_matching_vni_ids(
            &originated.by_vni_type2,
            &originated.pool_type2,
            vni,
            import_rts,
            |r| &r.route_targets,
            &mut evpn_rib.type2_ids,
        );
        push_matching_vni_ids(
            &originated.by_vni_type3,
            &originated.pool_type3,
            vni,
            import_rts,
            |r| &r.route_targets,
            &mut evpn_rib.type3_ids,
        );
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

/// Returns `true` when `as_path` contains the importing VRF's (or underlay's)
/// local ASN more times than any neighbor's configured `allowas-in` permits.
fn evpn_type5_as_path_loops(device_model: &NeutralConfig, dst_vrf: &str, as_path: &[u32]) -> bool {
    if as_path.is_empty() {
        return false;
    }
    for proc in &device_model.routing.bgp_processes {
        if proc.local_as == 0 || (proc.vrf != dst_vrf && proc.vrf != DEFAULT_VRF) {
            continue;
        }
        let occurrences = as_path.iter().filter(|&&asn| asn == proc.local_as).count();
        if occurrences == 0 {
            continue;
        }
        let max_allowas_in = proc
            .neighbors
            .values()
            .filter_map(|n| proc.effective_neighbor(n).allowas_in)
            .max()
            .unwrap_or(0);
        if occurrences > usize::from(max_allowas_in) {
            return true;
        }
    }
    false
}

/// Appends remote EVPN Type-5 routes (symmetric IRB) into `dynamic_by_vrf` for
/// `device_name`, verifying underlay reachability to each advertising VTEP IP
/// in the device's underlay packed RIB without unpacking `VrfRib`.
///
/// Enforces BGP AS-path loop prevention (respecting `allowas-in`) and selects
/// the best remote VTEP path(s) per `(dst_vrf, prefix)` ranked by
/// `(as_path.len(), origin, metric, underlay_igp_cost)` while preserving ECMP
/// across tied best paths.
///
/// Iterates resolved EVPN Type-5 RIB candidates for `device_name`, invoking `visit` with
/// `(dst_vrf, prefix, metric, vni, next_hop)` where `next_hop` is `Ok((egress_iface, vtep_ip))`
/// for remote VTEPs or `Err(origin_vrf)` for local inter-VRF next-VRF leaking.
type EvpnType5Candidate<'a> = ((usize, BgpOrigin, u32, u32), &'a str, &'a EvpnType5Route);

#[allow(clippy::too_many_arguments)]
pub(crate) fn for_each_evpn_type5_rib_route(
    device_name: &str,
    device_model: &NeutralConfig,
    evpn_tables: &CompactEvpnTables,
    device_packed_ribs: Option<&BTreeMap<String, PackedVrfRib>>,
    route_arena: &RouteArena,
    blocked_vxlan_vteps: &BTreeSet<(String, IpAddr, u32)>,
    mut visit: impl FnMut(&str, IpPrefix, u32, u32, Result<(&str, IpAddr), &str>),
) {
    let Some(evpn_rib) = evpn_tables.devices.get(device_name) else {
        return;
    };

    let mut underlay_vtep_cache: FxHashMap<(&str, IpAddr), Option<(String, u32)>> =
        FxHashMap::default();
    let mut remote_candidates: BTreeMap<(&str, IpPrefix), Vec<EvpnType5Candidate<'_>>> =
        BTreeMap::new();

    for (id, dst_vrf) in &evpn_rib.type5_entries {
        let Some(r5) = evpn_tables.pool_type5.get(*id as usize) else {
            continue;
        };
        if r5.origin_node == device_name {
            if r5.vrf == *dst_vrf {
                continue;
            }
            visit(dst_vrf, r5.prefix, r5.metric, r5.vni, Err(r5.vrf.as_str()));
            continue;
        }
        if r5.vni < SYNTHETIC_L3VPN_VNI_BASE
            && blocked_vxlan_vteps.contains(&(device_name.to_string(), r5.vtep_ip, r5.vni))
        {
            continue;
        }
        if evpn_type5_as_path_loops(device_model, dst_vrf, &r5.as_path) {
            continue;
        }
        let underlay_vrf = resolve_underlay_vrf_for_config(device_model, r5.vni);
        underlay_vtep_cache
            .entry((underlay_vrf, r5.vtep_ip))
            .or_insert_with(|| {
                let underlay_rib = device_packed_ribs.and_then(|m| m.get(underlay_vrf));
                resolve_underlay_egress_packed(underlay_rib, route_arena, r5.vtep_ip)
            });
    }

    for (id, dst_vrf) in &evpn_rib.type5_entries {
        let Some(r5) = evpn_tables.pool_type5.get(*id as usize) else {
            continue;
        };
        if r5.origin_node == device_name {
            continue;
        }
        if r5.vni < SYNTHETIC_L3VPN_VNI_BASE
            && blocked_vxlan_vteps.contains(&(device_name.to_string(), r5.vtep_ip, r5.vni))
        {
            continue;
        }
        if evpn_type5_as_path_loops(device_model, dst_vrf, &r5.as_path) {
            continue;
        }
        let underlay_vrf = resolve_underlay_vrf_for_config(device_model, r5.vni);
        if let Some((egress_iface, underlay_cost)) = underlay_vtep_cache
            .get(&(underlay_vrf, r5.vtep_ip))
            .and_then(Option::as_ref)
        {
            let rank = (r5.as_path.len(), r5.origin, r5.metric, *underlay_cost);
            remote_candidates
                .entry((dst_vrf.as_str(), r5.prefix))
                .or_default()
                .push((rank, egress_iface.as_str(), r5));
        }
    }

    for ((dst_vrf, prefix), candidates) in remote_candidates {
        let Some(best_rank) = candidates.iter().map(|(rank, _, _)| *rank).min() else {
            continue;
        };
        for (rank, egress_iface, r5) in candidates {
            if rank == best_rank {
                visit(
                    dst_vrf,
                    prefix,
                    r5.metric,
                    r5.vni,
                    Ok((egress_iface, r5.vtep_ip)),
                );
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn append_evpn_type5_rib_routes_with_filters(
    device_name: &str,
    device_model: &NeutralConfig,
    evpn_tables: &CompactEvpnTables,
    device_packed_ribs: Option<&BTreeMap<String, PackedVrfRib>>,
    route_arena: &RouteArena,
    blocked_vxlan_vteps: &BTreeSet<(String, IpAddr, u32)>,
    dynamic_by_vrf: &mut BTreeMap<String, Vec<RibRoute>>,
) {
    for_each_evpn_type5_rib_route(
        device_name,
        device_model,
        evpn_tables,
        device_packed_ribs,
        route_arena,
        blocked_vxlan_vteps,
        |dst_vrf, prefix, metric, vni, nh| {
            let next_hop = match nh {
                Ok((egress_iface, vtep_ip)) => RibNextHop::InterfaceAndIp {
                    interface: egress_iface.to_string(),
                    address: vtep_ip,
                },
                Err(origin_vrf) => RibNextHop::NextVrf {
                    vrf: origin_vrf.to_string(),
                },
            };
            dynamic_by_vrf
                .entry(dst_vrf.to_string())
                .or_default()
                .push(RibRoute {
                    prefix,
                    protocol: RouteProtocol::EvpnType5,
                    admin_distance: EVPN_ADMIN_DISTANCE,
                    metric,
                    next_hop,
                    tag: Some(vni),
                });
        },
    );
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
) -> Option<(String, u32)> {
    let packed = underlay_rib?;
    let (matched_prefix, entries) = longest_prefix_match_packed(packed, route_arena, vtep_ip)?;
    let underlay_cost = entries
        .iter()
        .map(|e| packed.decode_metric_tag(*e).0)
        .min()
        .unwrap_or(0);
    let mut visited = [matched_prefix; MAX_RECURSION_DEPTH + 2];
    let egress = resolve_underlay_entries_fast(packed, route_arena, entries, 0, &mut visited, 1)?;
    Some((egress, underlay_cost))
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
pub fn resolve_remote_vtep_vrf(model: &NeutralConfig, r5: &EvpnType5Route) -> Option<String> {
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

fn resolve_directional_rts(
    model: &NeutralConfig,
    cfg: &VxlanVniConfig,
    is_export: bool,
) -> BTreeSet<String> {
    let (primary, other) = if is_export {
        (&cfg.export_rts, &cfg.import_rts)
    } else {
        (&cfg.import_rts, &cfg.export_rts)
    };
    if !primary.is_empty() {
        return primary.clone();
    }
    if !other.is_empty() {
        return BTreeSet::new();
    }
    if let Some(vrf) = cfg.vrf.as_ref().and_then(|name| model.vrfs.get(name)) {
        let (vrf_primary, vrf_other) = if is_export {
            (&vrf.export_route_targets, &vrf.import_route_targets)
        } else {
            (&vrf.import_route_targets, &vrf.export_route_targets)
        };
        if !vrf_primary.is_empty() {
            return vrf_primary.clone();
        }
        if !vrf_other.is_empty() {
            return BTreeSet::new();
        }
    }
    BTreeSet::from([format!("auto:{}", cfg.vni)])
}

fn effective_export_rts(model: &NeutralConfig, cfg: &VxlanVniConfig) -> BTreeSet<String> {
    resolve_directional_rts(model, cfg, true)
}

fn effective_import_rts(model: &NeutralConfig, cfg: &VxlanVniConfig) -> BTreeSet<String> {
    resolve_directional_rts(model, cfg, false)
}

pub fn resolve_underlay_vrf_for_config(model: &NeutralConfig, vni: u32) -> &str {
    let Some(cfg) = model.vxlan_vnis().and_then(|m| m.get(&vni)) else {
        return DEFAULT_VRF;
    };
    if let Some(src_iface) = cfg.source_interface.as_deref()
        && let Some(iface) = model.interfaces.get(src_iface)
        && let Some(vrf) = iface.vrf()
    {
        return vrf;
    }
    DEFAULT_VRF
}

pub fn resolve_underlay_vrf(snapshot: &NetworkSnapshot, node: &str, vni: u32) -> String {
    snapshot
        .device(node)
        .map_or(DEFAULT_VRF, |dev| {
            resolve_underlay_vrf_for_config(&dev.neutral, vni)
        })
        .to_string()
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
            entry.services.extend(
                iface
                    .allowed_vlans()
                    .into_iter()
                    .flatten()
                    .map(u32::from)
                    .chain(
                        model
                            .vxlan_vnis()
                            .into_iter()
                            .flat_map(BTreeMap::keys)
                            .copied(),
                    ),
            );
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
    use hier_config_ir::BgpProcess;

    #[test]
    #[allow(clippy::too_many_lines)]
    fn evpn_type5_rejects_as_path_loops_and_selects_shortest_as_path() {
        let mut model = NeutralConfig::new();
        let mut bgp = BgpProcess::new(65001);
        bgp.vrf = "tenant".to_string();
        model.routing_mut().bgp_processes.push(bgp);

        let mut arena = RouteArena::new();
        let vtep_short: IpAddr = "10.255.0.2".parse().expect("ip");
        let vtep_long: IpAddr = "10.255.0.3".parse().expect("ip");
        let vtep_loop: IpAddr = "10.255.0.4".parse().expect("ip");
        let underlay_routes: BTreeMap<IpPrefix, Vec<RibRoute>> = [vtep_short, vtep_long, vtep_loop]
            .into_iter()
            .enumerate()
            .map(|(idx, vtep)| {
                let pfx = IpPrefix::V4(
                    hier_config_ir::Ipv4Prefix::new(
                        match vtep {
                            IpAddr::V4(v4) => v4,
                            IpAddr::V6(_) => unreachable!(),
                        },
                        32,
                    )
                    .expect("v4"),
                );
                (
                    pfx,
                    vec![RibRoute {
                        prefix: pfx,
                        protocol: RouteProtocol::Ospf,
                        admin_distance: 110,
                        metric: 10,
                        next_hop: RibNextHop::InterfaceAndIp {
                            interface: format!("Ethernet{idx}"),
                            address: vtep,
                        },
                        tag: None,
                    }],
                )
            })
            .collect();
        let underlay_rib = crate::rib::VrfRib::from_routes_map(DEFAULT_VRF, underlay_routes);
        let packed_underlay = PackedVrfRib::from_vrf_rib(&underlay_rib, &mut arena);
        let device_ribs = BTreeMap::from([(DEFAULT_VRF.to_string(), packed_underlay)]);

        let target_pfx: IpPrefix = "172.16.50.0/24".parse().expect("pfx");
        let loop_pfx: IpPrefix = "172.16.99.0/24".parse().expect("pfx");

        let evpn_tables = CompactEvpnTables {
            pool_type2: Vec::new(),
            pool_type3: Vec::new(),
            pool_type5: vec![
                EvpnType5Route {
                    vni: 50001,
                    vrf: "tenant".to_string(),
                    prefix: target_pfx,
                    vtep_ip: vtep_long,
                    route_distinguisher: "65003:50001".to_string(),
                    route_targets: BTreeSet::from(["65000:50001".to_string()]),
                    origin_node: "leaf3".to_string(),
                    metric: 0,
                    origin: BgpOrigin::Igp,
                    as_path: vec![65003, 65099, 65100],
                },
                EvpnType5Route {
                    vni: 50001,
                    vrf: "tenant".to_string(),
                    prefix: target_pfx,
                    vtep_ip: vtep_short,
                    route_distinguisher: "65002:50001".to_string(),
                    route_targets: BTreeSet::from(["65000:50001".to_string()]),
                    origin_node: "leaf2".to_string(),
                    metric: 0,
                    origin: BgpOrigin::Igp,
                    as_path: vec![65002],
                },
                EvpnType5Route {
                    vni: 50001,
                    vrf: "tenant".to_string(),
                    prefix: loop_pfx,
                    vtep_ip: vtep_loop,
                    route_distinguisher: "65004:50001".to_string(),
                    route_targets: BTreeSet::from(["65000:50001".to_string()]),
                    origin_node: "leaf4".to_string(),
                    metric: 0,
                    origin: BgpOrigin::Igp,
                    as_path: vec![65004, 65001],
                },
            ],
            devices: BTreeMap::from([(
                "leaf1".to_string(),
                CompactEvpnRib {
                    type5_entries: vec![
                        (0, "tenant".to_string()),
                        (1, "tenant".to_string()),
                        (2, "tenant".to_string()),
                    ],
                    ..CompactEvpnRib::default()
                },
            )]),
        };

        let mut emitted: Vec<(IpPrefix, IpAddr)> = Vec::new();
        for_each_evpn_type5_rib_route(
            "leaf1",
            &model,
            &evpn_tables,
            Some(&device_ribs),
            &arena,
            &BTreeSet::new(),
            |_vrf, pfx, _metric, _vni, nh| {
                if let Ok((_, vtep)) = nh {
                    emitted.push((pfx, vtep));
                }
            },
        );

        assert_eq!(
            emitted,
            vec![(target_pfx, vtep_short)],
            "must drop AS-looped 172.16.99.0/24 and select shorter AS-path VTEP 10.255.0.2"
        );
    }
}
