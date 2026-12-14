//! Bounded iterative fixed-point control-plane convergence for OSPF and BGP.
//!
//! Computes steady-state per-`(Device, VRF)` OSPF and BGP routing tables atop
//! connected/static RIBs and Layer 3 topology adjacencies:
//! - OSPF intra-area and ABR inter-area route propagation with interface cost & AD 110
//! - eBGP (AD 20) and iBGP (AD 200) route origination, advertisement, AS-path loop
//!   prevention, iBGP split-horizon, [`hier_config_ir::RoutePolicy`] import/export
//!   evaluation, and deterministic BGP best-path selection
//! - Hard iteration cap ([`MAX_CONTROL_PLANE_ITERATIONS`]) surfacing convergence
//!   status and any oscillating nodes in [`DataplaneReport`]

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, OnceLock};

use hier_config_ir::{
    BgpNeighbor, BgpOrigin, BgpProcess, CrossVrfRouteProvenance, DEFAULT_VRF, IpPrefix, Ipv4Prefix,
    Ipv6Prefix, NeutralConfig, RoutePolicy, RoutePolicyContext, SwitchportMode, TrackKind,
    acl_matches_route_prefix, evaluate_policy_chain, evaluate_route_policy_full, is_private_as,
    prefix_list_matches,
};
use hier_config_topology::{NetworkSnapshot, SynthesizedTopology};
use rustc_hash::{FxHashMap, FxHashSet};
use serde::{Deserialize, Serialize};

use crate::eigrp_rip::{
    EigrpAdjacency, EigrpTables, RipTables, append_eigrp_rib_routes, append_rip_rib_routes,
    compute_eigrp_adjacencies, compute_rip_peerings, step_eigrp_tables_dirty,
    step_rip_tables_dirty,
};
use crate::evpn::{CompactEvpnTables, append_evpn_type5_rib_routes, step_evpn_tables_dirty};
use crate::ipv6_routing::{
    BgpV6Tables, Ospfv3Tables, append_bgp_v6_rib_routes, append_ospfv3_rib_routes,
    compute_ospfv3_adjacencies, has_bgp_v6, has_ospfv3, step_bgp_v6_tables_dirty,
    step_ospfv3_tables_dirty,
};
use crate::isis::{
    IsisAdjacency, IsisTables, append_isis_rib_routes, compute_isis_adjacencies,
    step_isis_tables_dirty,
};
use crate::ospf_advanced::{
    OspfContext, OspfState, append_ospf_rib_routes, step_ospf_state_in_place,
};
use crate::rib::{
    EBGP_ADMIN_DISTANCE, IBGP_ADMIN_DISTANCE, MAX_RECURSION_DEPTH, RibNextHop, RibRoute,
    RouteProtocol, TrackEvaluator, VrfRib, canonical_prefix,
    compute_device_ribs_with_dynamic_and_tracks, compute_device_ribs_with_tracks,
    compute_host_ribs, prefix_contains,
};
use crate::route_arena::{
    BgpPathAttrs, CompactNextHop, PackedBgpEntry, PackedBgpTable, PackedRibEntry, PackedVrfRib,
    PathAttrId, RouteArena, SharedRibCache,
};
use crate::vrf_leak::{compute_device_vrf_leaks, has_vrf_leaking};

/// Default hard upper bound on control-plane message-passing iterations.
pub const MAX_CONTROL_PLANE_ITERATIONS: usize = 64;

/// Default BGP local preference (RFC 4271).
pub const DEFAULT_BGP_LOCAL_PREFERENCE: u32 = 100;

/// Summary of control-plane fixed-point convergence for a compiled [`crate::Dataplane`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DataplaneReport {
    /// `true` if all dynamic routing tables reached a fixed point within the iteration cap.
    pub converged: bool,
    /// Number of control-plane iterations executed (`1` for static-only snapshots).
    pub iterations: usize,
    /// Sorted list of device names whose routing state still changed on the final iteration.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub non_convergent_nodes: Vec<String>,
}

/// Active BGP route stored in a router's BGP Loc-RIB.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BgpRoute {
    /// Canonical destination prefix.
    pub prefix: IpPrefix,
    /// BGP next-hop IP address.
    pub next_hop: IpAddr,
    /// `true` if learned from an eBGP peer, `false` if iBGP or locally originated.
    pub is_ebgp: bool,
    /// Cisco/EOS BGP weight (highest-priority tie-breaker; `32768` for locally originated).
    #[serde(default)]
    pub weight: u32,
    /// BGP local preference (higher is preferred).
    pub local_preference: u32,
    /// BGP AS path (most recent AS first).
    pub as_path: Vec<u32>,
    /// Intra-confederation member AS path (stripped on external export per RFC 5065).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub confed_as_path: Vec<u32>,
    /// BGP ORIGIN attribute (lower is preferred).
    pub origin: BgpOrigin,
    /// BGP Multi-Exit Discriminator (lower is preferred).
    pub med: u32,
    /// Attached BGP community values.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub communities: BTreeSet<String>,
    /// Optional administrative route tag.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tag: Option<u32>,
    /// Advertising BGP router ID (tie-breaker).
    pub origin_router_id: Ipv4Addr,
    /// Peer IP address from which this route was received.
    pub peer_ip: IpAddr,
    /// `true` if originated locally on this router (not installed as a remote BGP route in RIB).
    pub locally_originated: bool,
}

/// Default BGP weight assigned to locally originated routes.
pub const LOCAL_BGP_WEIGHT: u32 = 32_768;
type NodeVrfKey = (String, String);

/// Shared, deduplicated BGP path attributes used internally during convergence
/// so passing routes across routers and iterations avoids deep-cloning
/// `as_path`, `confed_as_path`, and `communities`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct SharedBgpAttrs {
    pub as_path: Box<[u32]>,
    pub confed_as_path: Box<[u32]>,
    pub communities: Arc<BTreeSet<String>>,
}

#[derive(Debug, Clone)]
pub(crate) struct SharedBgpAttrsHandle(Arc<SharedBgpAttrs>);

impl SharedBgpAttrsHandle {
    pub(crate) fn ptr_addr(&self) -> usize {
        Arc::as_ptr(&self.0) as usize
    }
}

impl std::hash::Hash for SharedBgpAttrsHandle {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.0.hash(state);
    }
}

impl PartialEq for SharedBgpAttrsHandle {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0) || *self.0 == *other.0
    }
}

impl Eq for SharedBgpAttrsHandle {}

impl std::ops::Deref for SharedBgpAttrsHandle {
    type Target = SharedBgpAttrs;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

fn empty_communities() -> Arc<BTreeSet<String>> {
    static EMPTY: OnceLock<Arc<BTreeSet<String>>> = OnceLock::new();
    Arc::clone(EMPTY.get_or_init(|| Arc::new(BTreeSet::new())))
}

fn empty_shared_bgp_attrs() -> SharedBgpAttrsHandle {
    static EMPTY: OnceLock<SharedBgpAttrsHandle> = OnceLock::new();
    EMPTY
        .get_or_init(|| {
            SharedBgpAttrsHandle(Arc::new(SharedBgpAttrs {
                as_path: Box::default(),
                confed_as_path: Box::default(),
                communities: empty_communities(),
            }))
        })
        .clone()
}

struct BgpAttrCache {
    empty_attrs: SharedBgpAttrsHandle,
    empty_communities: Arc<BTreeSet<String>>,
    interned: FxHashSet<SharedBgpAttrsHandle>,
}

impl BgpAttrCache {
    fn new() -> Self {
        Self {
            empty_attrs: empty_shared_bgp_attrs(),
            empty_communities: empty_communities(),
            interned: FxHashSet::default(),
        }
    }

    fn intern(
        &mut self,
        as_path: Vec<u32>,
        confed_as_path: Vec<u32>,
        communities: Arc<BTreeSet<String>>,
    ) -> SharedBgpAttrsHandle {
        if as_path.is_empty() && confed_as_path.is_empty() && communities.is_empty() {
            return self.empty_attrs.clone();
        }
        let comm = if communities.is_empty() {
            Arc::clone(&self.empty_communities)
        } else {
            communities
        };
        let handle = SharedBgpAttrsHandle(Arc::new(SharedBgpAttrs {
            as_path: as_path.into_boxed_slice(),
            confed_as_path: confed_as_path.into_boxed_slice(),
            communities: comm,
        }));
        if let Some(existing) = self.interned.get(&handle) {
            return existing.clone();
        }
        self.interned.insert(handle.clone());
        handle
    }

    fn intern_owned(
        &mut self,
        as_path: Vec<u32>,
        confed_as_path: Vec<u32>,
        communities: BTreeSet<String>,
    ) -> SharedBgpAttrsHandle {
        if as_path.is_empty() && confed_as_path.is_empty() && communities.is_empty() {
            return self.empty_attrs.clone();
        }
        let comm = if communities.is_empty() {
            Arc::clone(&self.empty_communities)
        } else {
            Arc::new(communities)
        };
        self.intern(as_path, confed_as_path, comm)
    }
}

/// Compact internal BGP route representation used during control-plane convergence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ConvBgpRoute {
    pub prefix: IpPrefix,
    pub next_hop: IpAddr,
    pub is_ebgp: bool,
    pub weight: u32,
    pub local_preference: u32,
    pub origin: BgpOrigin,
    pub med: u32,
    pub tag: Option<u32>,
    pub origin_router_id: Ipv4Addr,
    pub peer_ip: IpAddr,
    pub locally_originated: bool,
    pub attrs: SharedBgpAttrsHandle,
}

impl ConvBgpRoute {
    pub(crate) fn as_path(&self) -> &[u32] {
        &self.attrs.as_path
    }

    pub(crate) fn confed_as_path(&self) -> &[u32] {
        &self.attrs.confed_as_path
    }

    pub(crate) fn communities(&self) -> &BTreeSet<String> {
        &self.attrs.communities
    }
}

/// Result of running [`converge_control_plane_with_tracks`].
pub(crate) struct ControlPlaneOutput {
    pub route_arena: RouteArena,
    pub packed_ribs: BTreeMap<String, BTreeMap<String, PackedVrfRib>>,
    pub total_rib_routes: usize,
    pub packed_bgp_loc: BTreeMap<String, BTreeMap<String, PackedBgpTable>>,
    /// Sparse per-`(node, vrf)` overrides containing only prefixes with `> 1` multipath route.
    pub packed_bgp_multipath_overrides: BTreeMap<String, BTreeMap<String, PackedBgpTable>>,
    /// Sparse per-`(node, vrf)` overrides containing only prefixes with `> 1` ranked candidate route.
    pub packed_backup_bgp_overrides: BTreeMap<String, BTreeMap<String, PackedBgpTable>>,
    pub isis_adjacencies: Vec<IsisAdjacency>,
    pub eigrp_adjacencies: Vec<EigrpAdjacency>,
    pub evpn_ribs: CompactEvpnTables,
    pub vrf_leaks: BTreeMap<String, Vec<CrossVrfRouteProvenance>>,
    pub report: DataplaneReport,
}

type PackedRibMap = BTreeMap<String, BTreeMap<String, PackedVrfRib>>;

/// Bounded device batch size for parallel `VrfRib` compute-and-pack so transient unpacked
/// RIB memory stays `O(RIB_CHUNK_SIZE)` instead of `O(num_devices)`.
const RIB_CHUNK_SIZE: usize = 64;

/// Bounded BGP process batch size for parallel Jacobi evaluation so transient unpacked
/// `BgpProcessOutcome` memory stays `O(BGP_CHUNK_SIZE)` instead of `O(num_devices)`.
const BGP_CHUNK_SIZE: usize = 64;

type PackedBgpTableMap = BTreeMap<NodeVrfKey, PackedBgpTable>;

struct ActiveProtocolFlags<'a> {
    mask: u8,
    leaking_devices: BTreeSet<&'a str>,
    tracked_route_devices: BTreeSet<&'a str>,
    ospf_dynamic_devices: BTreeSet<&'a str>,
    isis_devices: BTreeSet<&'a str>,
    evpn_devices: BTreeSet<&'a str>,
    eigrp_devices: BTreeSet<&'a str>,
    rip_devices: BTreeSet<&'a str>,
    ospfv3_devices: BTreeSet<&'a str>,
    bgp_v6_devices: BTreeSet<&'a str>,
}

impl<'a> ActiveProtocolFlags<'a> {
    const OSPF: u8 = 1 << 0;
    const ISIS: u8 = 1 << 1;
    const BGP: u8 = 1 << 2;
    const EVPN: u8 = 1 << 3;
    const EIGRP: u8 = 1 << 4;
    const RIP: u8 = 1 << 5;
    const OSPFV3: u8 = 1 << 6;
    const BGP_V6: u8 = 1 << 7;

    fn detect(snapshot: &'a NetworkSnapshot) -> Self {
        let mut flags = Self {
            mask: 0,
            leaking_devices: BTreeSet::new(),
            tracked_route_devices: BTreeSet::new(),
            ospf_dynamic_devices: BTreeSet::new(),
            isis_devices: BTreeSet::new(),
            evpn_devices: BTreeSet::new(),
            eigrp_devices: BTreeSet::new(),
            rip_devices: BTreeSet::new(),
            ospfv3_devices: BTreeSet::new(),
            bgp_v6_devices: BTreeSet::new(),
        };
        if !snapshot.external_bgp_announcements().is_empty() {
            flags.mask |= Self::BGP;
        }
        if has_ospfv3(snapshot) {
            flags.mask |= Self::OSPFV3;
        }
        let any_bgp_v6 = has_bgp_v6(snapshot);
        if any_bgp_v6 {
            flags.mask |= Self::BGP_V6;
        }
        for (name, d) in snapshot.devices() {
            flags.record_device(name.as_str(), &d.model, any_bgp_v6);
        }
        flags
    }

    fn record_device(&mut self, dev_name: &'a str, model: &NeutralConfig, any_bgp_v6: bool) {
        if !model.ospf_processes.is_empty() {
            self.mask |= Self::OSPF;
            let has_dyn = model
                .ospf_processes
                .iter()
                .any(|p| p.redistribute_connected || p.redistribute_static)
                || model.ospf_advanced.values().any(|a| {
                    a.redistribute_policies.values().any(|p| p.enabled)
                        || a.default_information_originate.is_some()
                });
            if has_dyn {
                self.ospf_dynamic_devices.insert(dev_name);
            }
        }
        if !model.isis_processes.is_empty() {
            self.mask |= Self::ISIS;
            self.isis_devices.insert(dev_name);
        }
        if !model.bgp_processes.is_empty() {
            self.mask |= Self::BGP;
            if any_bgp_v6 {
                self.bgp_v6_devices.insert(dev_name);
            }
        }
        if !model.vxlan_vnis.is_empty() || !model.local_evpn_type2_routes.is_empty() {
            if !model.vxlan_vnis.is_empty() {
                self.mask |= Self::EVPN;
            }
            self.evpn_devices.insert(dev_name);
        }
        if !model.eigrp_processes.is_empty() {
            self.mask |= Self::EIGRP;
            self.eigrp_devices.insert(dev_name);
        }
        if !model.rip_processes.is_empty() {
            self.mask |= Self::RIP;
            self.rip_devices.insert(dev_name);
        }
        if !model.ospfv3_processes.is_empty() {
            self.ospfv3_devices.insert(dev_name);
        }
        if has_vrf_leaking(model) {
            self.leaking_devices.insert(dev_name);
        }
        if !model.static_routes.is_empty()
            && model
                .track_objects
                .values()
                .any(|t| matches!(t.kind, TrackKind::IpRouteReachability { .. }))
        {
            self.tracked_route_devices.insert(dev_name);
        }
    }

    const fn has_ospf(&self) -> bool {
        (self.mask & Self::OSPF) != 0
    }

    const fn has_isis(&self) -> bool {
        (self.mask & Self::ISIS) != 0
    }

    const fn has_bgp(&self) -> bool {
        (self.mask & Self::BGP) != 0
    }

    const fn has_evpn(&self) -> bool {
        (self.mask & Self::EVPN) != 0
    }

    const fn has_eigrp(&self) -> bool {
        (self.mask & Self::EIGRP) != 0
    }

    const fn has_rip(&self) -> bool {
        (self.mask & Self::RIP) != 0
    }

    const fn has_ospfv3(&self) -> bool {
        (self.mask & Self::OSPFV3) != 0
    }

    const fn has_bgp_v6(&self) -> bool {
        (self.mask & Self::BGP_V6) != 0
    }

    fn has_any_dynamic(&self) -> bool {
        self.mask != 0 || !self.leaking_devices.is_empty()
    }
}

fn unpack_device_ribs_subset(
    packed_ribs: &PackedRibMap,
    route_arena: &RouteArena,
    devices: &BTreeSet<&str>,
) -> BTreeMap<String, BTreeMap<String, VrfRib>> {
    let mut out = BTreeMap::new();
    for &dev_name in devices {
        if let Some(vrfs) = packed_ribs.get(dev_name) {
            let unpacked: BTreeMap<String, VrfRib> = vrfs
                .iter()
                .map(|(vrf, packed)| (vrf.clone(), packed.to_vrf_rib(route_arena)))
                .collect();
            out.insert(dev_name.to_string(), unpacked);
        }
    }
    out
}

fn pack_device_vrfs(
    vrfs: &BTreeMap<String, VrfRib>,
    route_arena: &mut RouteArena,
    rib_cache: &mut SharedRibCache,
) -> BTreeMap<String, PackedVrfRib> {
    let mut packed_vrfs = BTreeMap::new();
    for (vrf, rib) in vrfs {
        let mut packed = PackedVrfRib::from_vrf_rib(rib, route_arena);
        rib_cache.intern_rib(&mut packed);
        packed_vrfs.insert(vrf.clone(), packed);
    }
    packed_vrfs
}

fn count_packed_rib_routes(packed_ribs: &PackedRibMap, route_arena: &RouteArena) -> usize {
    let mut total = 0usize;
    for vrfs in packed_ribs.values() {
        for packed in vrfs.values() {
            for entry in packed.iter() {
                total += route_arena
                    .next_hop_groups
                    .get(entry.nh_group)
                    .map_or(0, <[CompactNextHop]>::len);
            }
        }
    }
    total
}

struct DeviceApplyOutcome {
    device_name: String,
    updated_ribs: BTreeMap<String, VrfRib>,
    leak_update: Option<Vec<CrossVrfRouteProvenance>>,
    any_protocol_changed: bool,
}

fn evaluate_device_iteration(
    device_name: &str,
    model: &NeutralConfig,
    flags: &ActiveProtocolFlags<'_>,
    tracks: &TrackEvaluator,
    tables: &IterationTables<'_>,
    packed_ribs: &PackedRibMap,
    route_arena: &RouteArena,
) -> DeviceApplyOutcome {
    let any_protocol_changed = tables.protocol_changed_devices.contains(device_name);
    let has_leak = flags.leaking_devices.contains(device_name);

    let mut dynamic_by_vrf = collect_dynamic_rib_routes(
        device_name,
        model,
        tables.ospf_ctx,
        tables.ospf_state,
        tables.isis_tables,
        tables.bgp_loc_tables,
        tables.bgp_mp_overrides,
        route_arena,
    );
    if flags.has_eigrp() {
        append_eigrp_rib_routes(device_name, tables.eigrp_tables, &mut dynamic_by_vrf);
    }
    if flags.has_rip() {
        append_rip_rib_routes(device_name, tables.rip_tables, &mut dynamic_by_vrf);
    }
    if flags.has_evpn() && tables.evpn_tables.contains_device(device_name) {
        let mut single_dev_ribs: BTreeMap<String, BTreeMap<String, VrfRib>> = BTreeMap::new();
        if let Some(packed_underlay) = packed_ribs
            .get(device_name)
            .and_then(|m| m.get(DEFAULT_VRF))
        {
            let mut vrf_map = BTreeMap::new();
            vrf_map.insert(
                DEFAULT_VRF.to_string(),
                packed_underlay.to_vrf_rib(route_arena),
            );
            single_dev_ribs.insert(device_name.to_string(), vrf_map);
        }
        append_evpn_type5_rib_routes(
            device_name,
            tables.evpn_tables,
            &single_dev_ribs,
            &mut dynamic_by_vrf,
        );
    }
    if flags.has_ospfv3() {
        append_ospfv3_rib_routes(device_name, tables.ospfv3_tables, &mut dynamic_by_vrf);
    }
    if flags.has_bgp_v6() {
        append_bgp_v6_rib_routes(device_name, tables.bgp_v6_tables, &mut dynamic_by_vrf);
    }
    let leak_update = if has_leak && let Some(packed_dev_ribs) = packed_ribs.get(device_name) {
        let current_dev_ribs: BTreeMap<String, VrfRib> = packed_dev_ribs
            .iter()
            .map(|(vrf, p)| (vrf.clone(), p.to_vrf_rib(route_arena)))
            .collect();
        Some(compute_device_vrf_leaks(
            model,
            &current_dev_ribs,
            &mut dynamic_by_vrf,
        ))
    } else {
        None
    };

    let updated_ribs = compute_device_ribs_with_dynamic_and_tracks(model, dynamic_by_vrf, tracks);
    DeviceApplyOutcome {
        device_name: device_name.to_string(),
        updated_ribs,
        leak_update,
        any_protocol_changed,
    }
}

struct IterationTables<'a> {
    iter: usize,
    protocol_changed_devices: &'a FxHashSet<String>,
    prev_dirty_rib_devices: &'a FxHashSet<String>,
    ospf_ctx: Option<&'a OspfContext>,
    ospf_state: Option<&'a OspfState>,
    isis_tables: &'a IsisTables,
    bgp_loc_tables: &'a PackedBgpTableMap,
    bgp_mp_overrides: &'a PackedBgpTableMap,
    evpn_tables: &'a CompactEvpnTables,
    eigrp_tables: &'a EigrpTables,
    rip_tables: &'a RipTables,
    ospfv3_tables: &'a Ospfv3Tables,
    bgp_v6_tables: &'a BgpV6Tables,
}

struct DeviceIterationResult {
    nodes: BTreeSet<String>,
    rib_devices: FxHashSet<String>,
    rib_vrfs: FxHashSet<NodeVrfKey>,
}

fn collect_candidate_devices<'a>(
    snapshot: &'a NetworkSnapshot,
    flags: &ActiveProtocolFlags<'_>,
    tables: &IterationTables<'_>,
) -> Vec<(&'a str, &'a NeutralConfig)> {
    if tables.iter == 1 {
        return snapshot
            .devices()
            .iter()
            .map(|(name, dev)| (name.as_str(), &dev.model))
            .collect();
    }
    let mut candidate_names: FxHashSet<&str> = FxHashSet::default();
    for name in tables.protocol_changed_devices {
        candidate_names.insert(name.as_str());
    }
    for name in tables.prev_dirty_rib_devices {
        let s = name.as_str();
        if flags.leaking_devices.contains(s)
            || flags.tracked_route_devices.contains(s)
            || (flags.has_evpn() && tables.evpn_tables.contains_device(s))
        {
            candidate_names.insert(s);
        }
    }
    let mut devices: Vec<(&'a str, &'a NeutralConfig)> = candidate_names
        .into_iter()
        .filter_map(|name| {
            snapshot
                .devices()
                .get_key_value(name)
                .map(|(k, dev)| (k.as_str(), &dev.model))
        })
        .collect();
    devices.sort_unstable_by_key(|(name, _)| *name);
    devices
}

fn record_changed_packed_vrfs(
    device_name: &str,
    old_vrfs: &BTreeMap<String, PackedVrfRib>,
    new_vrfs: &BTreeMap<String, PackedVrfRib>,
    changed_rib_vrfs: &mut FxHashSet<NodeVrfKey>,
) -> bool {
    let mut any_changed = false;
    for (vrf, new_rib) in new_vrfs {
        if old_vrfs.get(vrf) != Some(new_rib) {
            changed_rib_vrfs.insert((device_name.to_string(), vrf.clone()));
            any_changed = true;
        }
    }
    for vrf in old_vrfs.keys() {
        if !new_vrfs.contains_key(vrf) {
            changed_rib_vrfs.insert((device_name.to_string(), vrf.clone()));
            any_changed = true;
        }
    }
    any_changed
}

#[allow(clippy::too_many_arguments)]
fn apply_device_iteration(
    snapshot: &NetworkSnapshot,
    flags: &ActiveProtocolFlags<'_>,
    tracks: &TrackEvaluator,
    tables: &IterationTables<'_>,
    packed_ribs: &mut PackedRibMap,
    route_arena: &mut RouteArena,
    rib_cache: &mut SharedRibCache,
    vrf_leaks: &mut BTreeMap<String, Vec<CrossVrfRouteProvenance>>,
) -> DeviceIterationResult {
    let devices = collect_candidate_devices(snapshot, flags, tables);
    if devices.is_empty() {
        return DeviceIterationResult {
            nodes: BTreeSet::new(),
            rib_devices: FxHashSet::default(),
            rib_vrfs: FxHashSet::default(),
        };
    }

    let mut changed_nodes = BTreeSet::new();
    let mut changed_rib_devices = FxHashSet::default();
    let mut changed_rib_vrfs = FxHashSet::default();

    for batch in devices.chunks(RIB_CHUNK_SIZE) {
        let workers = crate::parallel_worker_count(batch.len());
        let outcomes: Vec<DeviceApplyOutcome> = {
            let packed_ref: &PackedRibMap = packed_ribs;
            let arena_ref: &RouteArena = route_arena;
            if workers <= 1 {
                batch
                    .iter()
                    .map(|&(device_name, model)| {
                        evaluate_device_iteration(
                            device_name,
                            model,
                            flags,
                            tracks,
                            tables,
                            packed_ref,
                            arena_ref,
                        )
                    })
                    .collect()
            } else {
                let sub_chunk = batch.len().div_ceil(workers);
                std::thread::scope(|s| {
                    let handles: Vec<_> = batch
                        .chunks(sub_chunk)
                        .map(|chunk| {
                            s.spawn(move || {
                                chunk
                                    .iter()
                                    .map(|&(device_name, model)| {
                                        evaluate_device_iteration(
                                            device_name,
                                            model,
                                            flags,
                                            tracks,
                                            tables,
                                            packed_ref,
                                            arena_ref,
                                        )
                                    })
                                    .collect::<Vec<_>>()
                            })
                        })
                        .collect();
                    let mut all = Vec::with_capacity(batch.len());
                    for h in handles {
                        all.extend(h.join().unwrap_or_else(|e| std::panic::resume_unwind(e)));
                    }
                    all
                })
            }
        };

        for outcome in outcomes {
            if let Some(device_leaks) = outcome.leak_update {
                if device_leaks.is_empty() {
                    vrf_leaks.remove(&outcome.device_name);
                } else {
                    vrf_leaks.insert(outcome.device_name.clone(), device_leaks);
                }
            }

            let new_packed_vrfs = pack_device_vrfs(&outcome.updated_ribs, route_arena, rib_cache);
            drop(outcome.updated_ribs);

            let rib_changed = if let Some(old_vrfs) = packed_ribs.get(&outcome.device_name) {
                record_changed_packed_vrfs(
                    &outcome.device_name,
                    old_vrfs,
                    &new_packed_vrfs,
                    &mut changed_rib_vrfs,
                )
            } else {
                for vrf in new_packed_vrfs.keys() {
                    changed_rib_vrfs.insert((outcome.device_name.clone(), vrf.clone()));
                }
                true
            };

            if rib_changed {
                changed_rib_devices.insert(outcome.device_name.clone());
                packed_ribs.insert(outcome.device_name.clone(), new_packed_vrfs);
            }
            if rib_changed || outcome.any_protocol_changed {
                changed_nodes.insert(outcome.device_name);
            }
        }
    }

    DeviceIterationResult {
        nodes: changed_nodes,
        rib_devices: changed_rib_devices,
        rib_vrfs: changed_rib_vrfs,
    }
}

fn compute_initial_packed_ribs(
    snapshot: &NetworkSnapshot,
    tracks: &TrackEvaluator,
) -> (RouteArena, SharedRibCache, PackedRibMap) {
    let mut route_arena = RouteArena::new();
    let mut rib_cache = SharedRibCache::new();
    let mut packed_ribs: PackedRibMap = BTreeMap::new();
    let devices: Vec<(&String, &NeutralConfig)> = snapshot
        .devices()
        .iter()
        .map(|(name, dev)| (name, &dev.model))
        .collect();

    for batch in devices.chunks(RIB_CHUNK_SIZE) {
        let workers = crate::parallel_worker_count(batch.len());
        let batch_ribs: Vec<(String, BTreeMap<String, VrfRib>)> = if workers <= 1 {
            batch
                .iter()
                .map(|&(device_name, model)| {
                    (
                        device_name.clone(),
                        compute_device_ribs_with_tracks(model, tracks),
                    )
                })
                .collect()
        } else {
            let sub_chunk = batch.len().div_ceil(workers);
            std::thread::scope(|s| {
                let handles: Vec<_> = batch
                    .chunks(sub_chunk)
                    .map(|chunk| {
                        s.spawn(move || {
                            chunk
                                .iter()
                                .map(|&(device_name, model)| {
                                    (
                                        device_name.clone(),
                                        compute_device_ribs_with_tracks(model, tracks),
                                    )
                                })
                                .collect::<Vec<_>>()
                        })
                    })
                    .collect();
                let mut results = Vec::with_capacity(batch.len());
                for h in handles {
                    results.extend(h.join().unwrap_or_else(|e| std::panic::resume_unwind(e)));
                }
                results
            })
        };
        for (device_name, device_ribs) in batch_ribs {
            let packed_vrfs = pack_device_vrfs(&device_ribs, &mut route_arena, &mut rib_cache);
            drop(device_ribs);
            packed_ribs.insert(device_name, packed_vrfs);
        }
    }

    for (host_name, host) in snapshot.hosts() {
        let host_ribs = compute_host_ribs(host);
        let packed_vrfs = pack_device_vrfs(&host_ribs, &mut route_arena, &mut rib_cache);
        drop(host_ribs);
        packed_ribs.insert(host_name.clone(), packed_vrfs);
    }

    (route_arena, rib_cache, packed_ribs)
}

struct DirtyProtocolTracker {
    rib_vrfs: FxHashSet<NodeVrfKey>,
    rib_devices: FxHashSet<String>,
    isis_vrfs: FxHashSet<NodeVrfKey>,
    bgp_vrfs: FxHashSet<NodeVrfKey>,
    eigrp_vrfs: FxHashSet<NodeVrfKey>,
    rip_keys: FxHashSet<NodeVrfKey>,
    bgp_v6_vrfs: FxHashSet<NodeVrfKey>,
}

impl DirtyProtocolTracker {
    fn new() -> Self {
        Self {
            rib_vrfs: FxHashSet::default(),
            rib_devices: FxHashSet::default(),
            isis_vrfs: FxHashSet::default(),
            bgp_vrfs: FxHashSet::default(),
            eigrp_vrfs: FxHashSet::default(),
            rip_keys: FxHashSet::default(),
            bgp_v6_vrfs: FxHashSet::default(),
        }
    }
}

struct MutableProtocolTables {
    ospf_state: Option<OspfState>,
    isis_tables: IsisTables,
    eigrp_tables: EigrpTables,
    rip_tables: RipTables,
    ospfv3_tables: Ospfv3Tables,
    bgp_v6_tables: BgpV6Tables,
    bgp_tables: PackedBgpTableMap,
    evpn_tables: CompactEvpnTables,
    bgp_multipath_overrides: PackedBgpTableMap,
    bgp_all_overrides: PackedBgpTableMap,
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn step_all_protocols_dirty(
    iter: usize,
    cap: usize,
    flags: &ActiveProtocolFlags<'_>,
    snapshot: &NetworkSnapshot,
    topology: &SynthesizedTopology,
    ospf_ctx: Option<&OspfContext>,
    bgp_ctx: Option<&BgpPrecomputedContext>,
    isis_adjacencies: &[IsisAdjacency],
    eigrp_adjacencies: &[EigrpAdjacency],
    rip_peerings: &[crate::eigrp_rip::RipPeering],
    ospfv3_adjacencies: &[crate::ipv6_routing::Ospfv3Adjacency],
    packed_ribs: &PackedRibMap,
    route_arena: &mut RouteArena,
    rib_cache: &mut SharedRibCache,
    dirty: &mut DirtyProtocolTracker,
    tables: &mut MutableProtocolTables,
) -> FxHashSet<String> {
    let mut protocol_changed_devices: FxHashSet<String> = FxHashSet::default();

    if let (Some(ctx), Some(state)) = (ospf_ctx, tables.ospf_state.as_mut()) {
        if iter == 1 || ctx.any_dynamic_origination_dirty(&dirty.rib_vrfs) {
            let ospf_ribs = if flags.ospf_dynamic_devices.is_empty() {
                BTreeMap::new()
            } else {
                unpack_device_ribs_subset(packed_ribs, route_arena, &flags.ospf_dynamic_devices)
            };
            let changed = step_ospf_state_in_place(
                iter,
                cap,
                ctx,
                snapshot,
                &ospf_ribs,
                state,
                (iter > 1).then_some(&dirty.rib_devices),
            );
            drop(ospf_ribs);
            protocol_changed_devices.extend(changed);
        } else {
            state.clear_changed();
        }
    }
    if flags.has_isis() {
        let isis_ribs = unpack_device_ribs_subset(packed_ribs, route_arena, &flags.isis_devices);
        dirty.isis_vrfs = step_isis_tables_dirty(
            iter,
            snapshot,
            isis_adjacencies,
            &isis_ribs,
            &dirty.rib_vrfs,
            &dirty.isis_vrfs,
            &mut tables.isis_tables,
        );
        drop(isis_ribs);
        protocol_changed_devices.extend(dirty.isis_vrfs.iter().map(|(dev, _)| dev.clone()));
    }
    if let Some(bctx) = bgp_ctx {
        dirty.bgp_vrfs = step_bgp_tables_dirty(
            iter,
            bctx,
            snapshot,
            packed_ribs,
            route_arena,
            rib_cache,
            &dirty.rib_vrfs,
            &dirty.bgp_vrfs,
            &mut tables.bgp_tables,
            &mut tables.bgp_multipath_overrides,
            &mut tables.bgp_all_overrides,
        );
        protocol_changed_devices.extend(dirty.bgp_vrfs.iter().map(|(dev, _)| dev.clone()));
    }
    if flags.has_evpn() {
        let evpn_ribs = unpack_device_ribs_subset(packed_ribs, route_arena, &flags.evpn_devices);
        let evpn_changed = step_evpn_tables_dirty(
            iter,
            snapshot,
            &evpn_ribs,
            &dirty.rib_vrfs,
            &mut tables.evpn_tables,
        );
        drop(evpn_ribs);
        protocol_changed_devices.extend(evpn_changed);
    }
    if flags.has_eigrp() {
        let eigrp_ribs = unpack_device_ribs_subset(packed_ribs, route_arena, &flags.eigrp_devices);
        dirty.eigrp_vrfs = step_eigrp_tables_dirty(
            iter,
            snapshot,
            eigrp_adjacencies,
            &eigrp_ribs,
            &dirty.rib_vrfs,
            &dirty.eigrp_vrfs,
            &mut tables.eigrp_tables,
        );
        drop(eigrp_ribs);
        protocol_changed_devices.extend(dirty.eigrp_vrfs.iter().map(|(dev, _)| dev.clone()));
    }
    if flags.has_rip() {
        let rip_ribs = unpack_device_ribs_subset(packed_ribs, route_arena, &flags.rip_devices);
        dirty.rip_keys = step_rip_tables_dirty(
            iter,
            snapshot,
            rip_peerings,
            &rip_ribs,
            &dirty.rib_vrfs,
            &dirty.rip_keys,
            &mut tables.rip_tables,
        );
        drop(rip_ribs);
        protocol_changed_devices.extend(dirty.rip_keys.iter().map(|(dev, _)| dev.clone()));
    }
    if flags.has_ospfv3() {
        let ospfv3_ribs =
            unpack_device_ribs_subset(packed_ribs, route_arena, &flags.ospfv3_devices);
        let ospfv3_changed = step_ospfv3_tables_dirty(
            iter,
            snapshot,
            ospfv3_adjacencies,
            &ospfv3_ribs,
            &dirty.rib_vrfs,
            &mut tables.ospfv3_tables,
        );
        drop(ospfv3_ribs);
        protocol_changed_devices.extend(ospfv3_changed.into_iter().map(|(dev, _)| dev));
    }
    if flags.has_bgp_v6() {
        let bgp_v6_ribs =
            unpack_device_ribs_subset(packed_ribs, route_arena, &flags.bgp_v6_devices);
        dirty.bgp_v6_vrfs = step_bgp_v6_tables_dirty(
            iter,
            snapshot,
            topology,
            &bgp_v6_ribs,
            &dirty.rib_vrfs,
            &dirty.bgp_v6_vrfs,
            &mut tables.bgp_v6_tables,
        );
        drop(bgp_v6_ribs);
        protocol_changed_devices.extend(dirty.bgp_v6_vrfs.iter().map(|(dev, _)| dev.clone()));
    }
    protocol_changed_devices
}

/// Runs bounded iterative OSPF + BGP + IS-IS + EVPN + VRF-leak convergence with an explicit [`TrackEvaluator`].
#[allow(clippy::too_many_lines)]
pub(crate) fn converge_control_plane_with_tracks(
    snapshot: &NetworkSnapshot,
    topology: &SynthesizedTopology,
    max_iterations: usize,
    tracks: &TrackEvaluator,
) -> ControlPlaneOutput {
    let cap = max_iterations.max(1);
    let (mut route_arena, mut rib_cache, mut packed_ribs) =
        compute_initial_packed_ribs(snapshot, tracks);

    let flags = ActiveProtocolFlags::detect(snapshot);
    if !flags.has_any_dynamic() {
        drop(rib_cache);
        let total_rib_routes = count_packed_rib_routes(&packed_ribs, &route_arena);
        return ControlPlaneOutput {
            route_arena,
            packed_ribs,
            total_rib_routes,
            packed_bgp_loc: BTreeMap::new(),
            packed_bgp_multipath_overrides: BTreeMap::new(),
            packed_backup_bgp_overrides: BTreeMap::new(),
            isis_adjacencies: Vec::new(),
            eigrp_adjacencies: Vec::new(),
            evpn_ribs: CompactEvpnTables::default(),
            vrf_leaks: BTreeMap::new(),
            report: DataplaneReport {
                converged: true,
                iterations: 1,
                non_convergent_nodes: Vec::new(),
            },
        };
    }

    let ospf_ctx = flags
        .has_ospf()
        .then(|| OspfContext::build(snapshot, topology));
    let bgp_ctx = flags
        .has_bgp()
        .then(|| BgpPrecomputedContext::build(snapshot, topology));
    let isis_adjacencies = if flags.has_isis() {
        compute_isis_adjacencies(snapshot, topology)
    } else {
        Vec::new()
    };
    let eigrp_adjacencies = if flags.has_eigrp() {
        compute_eigrp_adjacencies(snapshot, topology)
    } else {
        Vec::new()
    };
    let rip_peerings = if flags.has_rip() {
        compute_rip_peerings(snapshot, topology)
    } else {
        Vec::new()
    };
    let ospfv3_adjacencies = if flags.has_ospfv3() {
        compute_ospfv3_adjacencies(snapshot, topology)
    } else {
        Vec::new()
    };

    let mut tables = MutableProtocolTables {
        ospf_state: ospf_ctx.as_ref().map(OspfState::empty),
        isis_tables: BTreeMap::new(),
        eigrp_tables: BTreeMap::new(),
        rip_tables: BTreeMap::new(),
        ospfv3_tables: BTreeMap::new(),
        bgp_v6_tables: BTreeMap::new(),
        bgp_tables: BTreeMap::new(),
        evpn_tables: CompactEvpnTables::default(),
        bgp_multipath_overrides: BTreeMap::new(),
        bgp_all_overrides: BTreeMap::new(),
    };
    let mut vrf_leaks: BTreeMap<String, Vec<CrossVrfRouteProvenance>> = BTreeMap::new();
    let mut dirty = DirtyProtocolTracker::new();

    let mut last_changed_nodes: BTreeSet<String> = BTreeSet::new();
    let mut converged = false;
    let mut iterations_run = 0;

    for iter in 1..=cap {
        iterations_run = iter;
        let protocol_changed_devices = step_all_protocols_dirty(
            iter,
            cap,
            &flags,
            snapshot,
            topology,
            ospf_ctx.as_ref(),
            bgp_ctx.as_ref(),
            &isis_adjacencies,
            &eigrp_adjacencies,
            &rip_peerings,
            &ospfv3_adjacencies,
            &packed_ribs,
            &mut route_arena,
            &mut rib_cache,
            &mut dirty,
            &mut tables,
        );

        let iter_tables = IterationTables {
            iter,
            protocol_changed_devices: &protocol_changed_devices,
            prev_dirty_rib_devices: &dirty.rib_devices,
            ospf_ctx: ospf_ctx.as_ref(),
            ospf_state: tables.ospf_state.as_ref(),
            isis_tables: &tables.isis_tables,
            bgp_loc_tables: &tables.bgp_tables,
            bgp_mp_overrides: &tables.bgp_multipath_overrides,
            evpn_tables: &tables.evpn_tables,
            eigrp_tables: &tables.eigrp_tables,
            rip_tables: &tables.rip_tables,
            ospfv3_tables: &tables.ospfv3_tables,
            bgp_v6_tables: &tables.bgp_v6_tables,
        };
        let step_result = apply_device_iteration(
            snapshot,
            &flags,
            tracks,
            &iter_tables,
            &mut packed_ribs,
            &mut route_arena,
            &mut rib_cache,
            &mut vrf_leaks,
        );

        dirty.rib_devices = step_result.rib_devices;
        dirty.rib_vrfs = step_result.rib_vrfs;

        if step_result.nodes.is_empty() {
            converged = true;
            last_changed_nodes.clear();
            break;
        }
        last_changed_nodes = step_result.nodes;
    }

    // Eagerly release transient convergence protocol tables before BGP packing & FIB compilation.
    drop(tables.ospf_state);
    drop(tables.isis_tables);
    drop(tables.eigrp_tables);
    drop(tables.rip_tables);
    drop(tables.ospfv3_tables);
    drop(ospf_ctx);
    drop(bgp_ctx);
    drop(rip_peerings);
    drop(ospfv3_adjacencies);
    drop(dirty);

    if flags.has_bgp_v6() {
        merge_bgp_v6_into_packed_tables(
            tables.bgp_v6_tables,
            &mut tables.bgp_tables,
            &mut tables.bgp_multipath_overrides,
            &mut tables.bgp_all_overrides,
            &mut route_arena,
            &mut rib_cache,
        );
    }
    drop(rib_cache);

    let packed_bgp_loc = group_packed_bgp_by_node_vrf(tables.bgp_tables);
    let packed_bgp_multipath_overrides =
        group_packed_bgp_by_node_vrf(tables.bgp_multipath_overrides);
    let packed_backup_bgp_overrides = group_packed_bgp_by_node_vrf(tables.bgp_all_overrides);
    let total_rib_routes = count_packed_rib_routes(&packed_ribs, &route_arena);

    ControlPlaneOutput {
        route_arena,
        packed_ribs,
        total_rib_routes,
        packed_bgp_loc,
        packed_bgp_multipath_overrides,
        packed_backup_bgp_overrides,
        isis_adjacencies,
        eigrp_adjacencies,
        evpn_ribs: tables.evpn_tables,
        vrf_leaks,
        report: DataplaneReport {
            converged,
            iterations: iterations_run,
            non_convergent_nodes: last_changed_nodes.into_iter().collect(),
        },
    }
}

fn merge_bgp_v6_into_packed_tables(
    bgp_v6_tables: BgpV6Tables,
    bgp_tables: &mut PackedBgpTableMap,
    bgp_multipath_overrides: &mut PackedBgpTableMap,
    bgp_all_overrides: &mut PackedBgpTableMap,
    route_arena: &mut RouteArena,
    rib_cache: &mut SharedRibCache,
) {
    for (nv_key, v6_routes) in bgp_v6_tables {
        if v6_routes.is_empty() {
            continue;
        }
        let mut loc_map = bgp_tables
            .get(&nv_key)
            .map_or_else(BTreeMap::new, |t| t.to_bgp_loc_rib(route_arena));
        let mut mp_map = bgp_multipath_overrides
            .get(&nv_key)
            .map(|t| t.to_bgp_multi_rib(route_arena));
        let mut all_map = bgp_all_overrides
            .get(&nv_key)
            .map(|t| t.to_bgp_multi_rib(route_arena));

        for (prefix, route) in v6_routes {
            loc_map.insert(prefix, route.to_bgp_route());
            if let Some(mp) = mp_map.as_mut() {
                mp.remove(&prefix);
            }
            if let Some(all) = all_map.as_mut() {
                all.remove(&prefix);
            }
        }

        let mut packed_loc = PackedBgpTable::from_bgp_loc_rib(&loc_map, route_arena);
        rib_cache.intern_bgp(&mut packed_loc);
        bgp_tables.insert(nv_key.clone(), packed_loc);

        if let Some(mp) = mp_map {
            if mp.is_empty() {
                bgp_multipath_overrides.remove(&nv_key);
            } else {
                let mut packed_mp = PackedBgpTable::from_bgp_multi_rib(&mp, route_arena);
                rib_cache.intern_bgp(&mut packed_mp);
                bgp_multipath_overrides.insert(nv_key.clone(), packed_mp);
            }
        }
        if let Some(all) = all_map {
            if all.is_empty() {
                bgp_all_overrides.remove(&nv_key);
            } else {
                let mut packed_all = PackedBgpTable::from_bgp_multi_rib(&all, route_arena);
                rib_cache.intern_bgp(&mut packed_all);
                bgp_all_overrides.insert(nv_key, packed_all);
            }
        }
    }
}

fn group_packed_bgp_by_node_vrf(
    flat: PackedBgpTableMap,
) -> BTreeMap<String, BTreeMap<String, PackedBgpTable>> {
    let mut out: BTreeMap<String, BTreeMap<String, PackedBgpTable>> = BTreeMap::new();
    for ((node, vrf), table) in flat {
        if !table.is_empty() {
            out.entry(node).or_default().insert(vrf, table);
        }
    }
    out
}

/// Maps `ip` -> list of `(vrf, device_name)` owners for O(1) same-VRF and cross-VRF lookup.
type IpOwnerIndex = FxHashMap<IpAddr, Vec<(String, String)>>;

fn build_ip_owner_index(snapshot: &NetworkSnapshot) -> IpOwnerIndex {
    let mut index: IpOwnerIndex = FxHashMap::default();
    for (device_name, device) in snapshot.devices() {
        for iface in device.model.interfaces.values() {
            if !iface.enabled || iface.bundle_id.is_some() {
                continue;
            }
            if matches!(
                iface.switchport_mode,
                Some(SwitchportMode::Access | SwitchportMode::Trunk)
            ) {
                continue;
            }
            let vrf = iface.vrf.as_deref().unwrap_or(DEFAULT_VRF).to_string();
            for p in &iface.ipv4_addresses {
                index
                    .entry(IpAddr::V4(p.addr()))
                    .or_default()
                    .push((vrf.clone(), device_name.clone()));
            }
            for p in &iface.ipv6_addresses {
                index
                    .entry(IpAddr::V6(p.addr()))
                    .or_default()
                    .push((vrf.clone(), device_name.clone()));
            }
        }
    }
    index
}

/// Maps `(ip1, ip2)` -> list of VRFs with a direct Layer 3 adjacency (zero allocation lookup).
type DirectL3Pairs = FxHashMap<(IpAddr, IpAddr), Vec<String>>;

fn build_direct_l3_pairs(topology: &SynthesizedTopology) -> DirectL3Pairs {
    let mut pairs: DirectL3Pairs = FxHashMap::default();
    for edge in topology.layer3.edges() {
        let vrfs = pairs.entry((edge.ip1, edge.ip2)).or_default();
        if !vrfs.contains(&edge.vrf) {
            vrfs.push(edge.vrf.clone());
        }
    }
    pairs
}

struct PrecomputedBgpProcess {
    device_name: String,
    proc_idx: usize,
    router_id: Ipv4Addr,
    effective_neighbors: Vec<BgpNeighbor>,
}

struct BgpPrecomputedContext {
    ip_owner_index: IpOwnerIndex,
    direct_l3_pairs: DirectL3Pairs,
    processes: Vec<PrecomputedBgpProcess>,
    dependents_by_key: FxHashMap<NodeVrfKey, Vec<usize>>,
    has_external_announcements: bool,
}

impl BgpPrecomputedContext {
    fn build(snapshot: &NetworkSnapshot, topology: &SynthesizedTopology) -> Self {
        let ip_owner_index = build_ip_owner_index(snapshot);
        let direct_l3_pairs = build_direct_l3_pairs(topology);
        let mut processes = Vec::new();
        let mut dependents_by_key: FxHashMap<NodeVrfKey, Vec<usize>> = FxHashMap::default();
        for (device_name, device) in snapshot.devices() {
            for (proc_idx, bgp) in device.model.bgp_processes.iter().enumerate() {
                let router_id = effective_bgp_router_id(&device.model, bgp);
                let effective_neighbors = collect_effective_neighbors_with_dynamic(
                    device_name,
                    &device.model,
                    bgp,
                    snapshot,
                );
                let idx = processes.len();
                let self_key = (device_name.clone(), bgp.vrf.clone());
                dependents_by_key.entry(self_key).or_default().push(idx);
                for nbr in &effective_neighbors {
                    if !nbr.enabled || nbr.remote_as.is_none() {
                        continue;
                    }
                    if let Some(owners) = ip_owner_index.get(&nbr.peer_ip) {
                        for (cand_vrf, cand_node) in owners {
                            if cand_node != device_name {
                                dependents_by_key
                                    .entry((cand_node.clone(), cand_vrf.clone()))
                                    .or_default()
                                    .push(idx);
                            }
                        }
                    }
                }
                processes.push(PrecomputedBgpProcess {
                    device_name: device_name.clone(),
                    proc_idx,
                    router_id,
                    effective_neighbors,
                });
            }
        }
        for deps in dependents_by_key.values_mut() {
            deps.sort_unstable();
            deps.dedup();
        }
        Self {
            ip_owner_index,
            direct_l3_pairs,
            processes,
            dependents_by_key,
            has_external_announcements: !snapshot.external_bgp_announcements().is_empty(),
        }
    }
}

// ---------------------------------------------------------------------------
// BGP propagation & deterministic best-path selection
// ---------------------------------------------------------------------------

struct BgpProcessOutcome {
    key: NodeVrfKey,
    best_table: BTreeMap<IpPrefix, ConvBgpRoute>,
    mp_overrides: BTreeMap<IpPrefix, Vec<ConvBgpRoute>>,
    all_overrides: BTreeMap<IpPrefix, Vec<ConvBgpRoute>>,
}

#[allow(clippy::too_many_arguments)]
fn evaluate_bgp_process(
    p: &PrecomputedBgpProcess,
    bctx: &BgpPrecomputedContext,
    snapshot: &NetworkSnapshot,
    packed_ribs: &PackedRibMap,
    route_arena: &RouteArena,
    prev_bgp: &PackedBgpTableMap,
    prev_bgp_all_overrides: &PackedBgpTableMap,
    igp_cost_cache: &mut FxHashMap<IpAddr, Option<u32>>,
    attr_cache: &mut BgpAttrCache,
) -> Option<BgpProcessOutcome> {
    let device_name = &p.device_name;
    let device = snapshot.devices().get(device_name)?;
    let bgp = &device.model.bgp_processes[p.proc_idx];
    let vrf = &bgp.vrf;
    let key = (device_name.clone(), vrf.clone());
    let local_rib = packed_ribs.get(device_name).and_then(|m| m.get(vrf));
    let router_id = p.router_id;
    igp_cost_cache.clear();

    let mut candidates: FxHashMap<IpPrefix, Vec<ConvBgpRoute>> = FxHashMap::default();
    if let Some(vrf_rib) = local_rib {
        collect_local_bgp_originations(
            &device.model,
            bgp,
            router_id,
            vrf_rib,
            route_arena,
            attr_cache,
            &mut candidates,
        );
    }

    for nbr in &p.effective_neighbors {
        collect_peer_bgp_routes(
            device_name,
            &device.model,
            bgp,
            router_id,
            nbr,
            local_rib,
            snapshot,
            packed_ribs,
            route_arena,
            prev_bgp,
            prev_bgp_all_overrides,
            &bctx.ip_owner_index,
            &bctx.direct_l3_pairs,
            igp_cost_cache,
            attr_cache,
            &mut candidates,
        );
    }

    if bctx.has_external_announcements {
        collect_external_bgp_announcements(
            device_name,
            &device.model,
            bgp,
            &p.effective_neighbors,
            snapshot,
            attr_cache,
            &mut candidates,
        );
    }

    let mut best_table = BTreeMap::new();
    let mut mp_overrides = BTreeMap::new();
    let mut all_overrides = BTreeMap::new();
    rank_bgp_candidates(
        bgp,
        local_rib,
        route_arena,
        candidates,
        igp_cost_cache,
        &mut best_table,
        &mut mp_overrides,
        &mut all_overrides,
    );
    originate_bgp_aggregates(bgp, router_id, attr_cache, &mut best_table);

    Some(BgpProcessOutcome {
        key,
        best_table,
        mp_overrides,
        all_overrides,
    })
}

#[allow(clippy::too_many_arguments)]
fn evaluate_bgp_batch(
    batch: &[usize],
    bctx: &BgpPrecomputedContext,
    snapshot: &NetworkSnapshot,
    packed_ribs: &PackedRibMap,
    route_arena: &RouteArena,
    prev_bgp: &PackedBgpTableMap,
    prev_bgp_all: &PackedBgpTableMap,
) -> Vec<BgpProcessOutcome> {
    let workers = crate::parallel_worker_count(batch.len());
    if workers <= 1 {
        let mut igp_cost_cache: FxHashMap<IpAddr, Option<u32>> = FxHashMap::default();
        let mut attr_cache = BgpAttrCache::new();
        return batch
            .iter()
            .filter_map(|&idx| {
                evaluate_bgp_process(
                    &bctx.processes[idx],
                    bctx,
                    snapshot,
                    packed_ribs,
                    route_arena,
                    prev_bgp,
                    prev_bgp_all,
                    &mut igp_cost_cache,
                    &mut attr_cache,
                )
            })
            .collect();
    }
    let sub_chunk = batch.len().div_ceil(workers);
    std::thread::scope(|s| {
        let handles: Vec<_> = batch
            .chunks(sub_chunk)
            .map(|chunk| {
                s.spawn(move || {
                    let mut igp_cost_cache: FxHashMap<IpAddr, Option<u32>> = FxHashMap::default();
                    let mut attr_cache = BgpAttrCache::new();
                    chunk
                        .iter()
                        .filter_map(|&idx| {
                            evaluate_bgp_process(
                                &bctx.processes[idx],
                                bctx,
                                snapshot,
                                packed_ribs,
                                route_arena,
                                prev_bgp,
                                prev_bgp_all,
                                &mut igp_cost_cache,
                                &mut attr_cache,
                            )
                        })
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        let mut all = Vec::with_capacity(batch.len());
        for h in handles {
            all.extend(h.join().unwrap_or_else(|e| std::panic::resume_unwind(e)));
        }
        all
    })
}

fn pack_optional_bgp_multi(
    routes: BTreeMap<IpPrefix, Vec<ConvBgpRoute>>,
    route_arena: &mut RouteArena,
    rib_cache: &mut SharedRibCache,
) -> Option<PackedBgpTable> {
    if routes.is_empty() {
        return None;
    }
    let mut table = PackedBgpTable::from_conv_bgp_multi_rib(&routes, route_arena);
    drop(routes);
    rib_cache.intern_bgp(&mut table);
    Some(table)
}

fn apply_optional_bgp_updates(
    target: &mut PackedBgpTableMap,
    updates: Vec<(NodeVrfKey, Option<PackedBgpTable>)>,
) {
    for (key, maybe_table) in updates {
        if let Some(table) = maybe_table {
            target.insert(key, table);
        } else {
            target.remove(&key);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn step_bgp_tables_dirty(
    iter: usize,
    bctx: &BgpPrecomputedContext,
    snapshot: &NetworkSnapshot,
    packed_ribs: &PackedRibMap,
    route_arena: &mut RouteArena,
    rib_cache: &mut SharedRibCache,
    prev_dirty_rib_vrfs: &FxHashSet<NodeVrfKey>,
    prev_dirty_bgp_vrfs: &FxHashSet<NodeVrfKey>,
    bgp_tables: &mut PackedBgpTableMap,
    bgp_multipath_overrides: &mut PackedBgpTableMap,
    bgp_all_overrides: &mut PackedBgpTableMap,
) -> FxHashSet<NodeVrfKey> {
    let dirty_indices: Vec<usize> = if iter == 1 {
        (0..bctx.processes.len()).collect()
    } else {
        let mut set: Vec<usize> = Vec::new();
        for key in prev_dirty_rib_vrfs.iter().chain(prev_dirty_bgp_vrfs.iter()) {
            if let Some(deps) = bctx.dependents_by_key.get(key) {
                set.extend_from_slice(deps);
            }
        }
        set.sort_unstable();
        set.dedup();
        set
    };

    if dirty_indices.is_empty() {
        return FxHashSet::default();
    }

    let mut changed_vrfs = FxHashSet::default();
    let mut next_bgp_tables: Vec<(NodeVrfKey, PackedBgpTable)> = Vec::new();
    let mut next_mp_overrides: Vec<(NodeVrfKey, Option<PackedBgpTable>)> = Vec::new();
    let mut next_all_overrides: Vec<(NodeVrfKey, Option<PackedBgpTable>)> = Vec::new();

    for batch in dirty_indices.chunks(BGP_CHUNK_SIZE) {
        let outcomes = evaluate_bgp_batch(
            batch,
            bctx,
            snapshot,
            packed_ribs,
            route_arena,
            bgp_tables,
            bgp_all_overrides,
        );

        for outcome in outcomes {
            let mut packed_best =
                PackedBgpTable::from_conv_bgp_loc_rib(&outcome.best_table, route_arena);
            drop(outcome.best_table);
            rib_cache.intern_bgp(&mut packed_best);

            let packed_mp = pack_optional_bgp_multi(outcome.mp_overrides, route_arena, rib_cache);
            let packed_all = pack_optional_bgp_multi(outcome.all_overrides, route_arena, rib_cache);

            let best_changed = bgp_tables.get(&outcome.key) != Some(&packed_best);
            let all_changed = bgp_all_overrides.get(&outcome.key) != packed_all.as_ref();
            let mp_changed = bgp_multipath_overrides.get(&outcome.key) != packed_mp.as_ref();

            if best_changed || all_changed {
                changed_vrfs.insert(outcome.key.clone());
            }
            if best_changed {
                next_bgp_tables.push((outcome.key.clone(), packed_best));
            }
            if mp_changed {
                next_mp_overrides.push((outcome.key.clone(), packed_mp));
            }
            if all_changed {
                next_all_overrides.push((outcome.key, packed_all));
            }
        }
    }

    for (key, table) in next_bgp_tables {
        bgp_tables.insert(key, table);
    }
    apply_optional_bgp_updates(bgp_multipath_overrides, next_mp_overrides);
    apply_optional_bgp_updates(bgp_all_overrides, next_all_overrides);
    changed_vrfs
}

#[allow(clippy::too_many_arguments)]
fn rank_bgp_candidates(
    bgp: &BgpProcess,
    local_rib: Option<&PackedVrfRib>,
    route_arena: &RouteArena,
    candidates: FxHashMap<IpPrefix, Vec<ConvBgpRoute>>,
    igp_cost_cache: &mut FxHashMap<IpAddr, Option<u32>>,
    best_table: &mut BTreeMap<IpPrefix, ConvBgpRoute>,
    mp_overrides: &mut BTreeMap<IpPrefix, Vec<ConvBgpRoute>>,
    all_overrides: &mut BTreeMap<IpPrefix, Vec<ConvBgpRoute>>,
) {
    for (prefix, mut routes) in candidates {
        if routes.len() > 1 {
            for r in &routes {
                cached_igp_cost(local_rib, route_arena, r.next_hop, igp_cost_cache);
            }
            routes.sort_by(|a, b| compare_bgp_best_path_cached(a, b, igp_cost_cache));
            routes.dedup();
        }
        if routes.len() == 1 {
            if let Some(best) = routes.pop() {
                best_table.insert(prefix, best);
            }
        } else if let Some(best) = routes.first().cloned() {
            let mp_winners =
                select_bgp_multipath_cached(bgp, &routes, local_rib, route_arena, igp_cost_cache);
            best_table.insert(prefix, best);
            if mp_winners.len() > 1 {
                mp_overrides.insert(prefix, mp_winners);
            }
            all_overrides.insert(prefix, routes);
        }
    }
}

fn originate_bgp_aggregates(
    bgp: &BgpProcess,
    router_id: Ipv4Addr,
    attr_cache: &BgpAttrCache,
    best_table: &mut BTreeMap<IpPrefix, ConvBgpRoute>,
) {
    if bgp.aggregates.is_empty() {
        return;
    }
    let self_ip = IpAddr::V4(router_id);
    for agg in &bgp.aggregates {
        let canonical_agg = canonical_prefix(agg.prefix);
        let has_contributor = best_table
            .keys()
            .any(|&pref| prefix_is_more_specific(pref, canonical_agg));
        if has_contributor {
            best_table
                .entry(canonical_agg)
                .or_insert_with(|| ConvBgpRoute {
                    prefix: canonical_agg,
                    next_hop: self_ip,
                    is_ebgp: false,
                    weight: LOCAL_BGP_WEIGHT,
                    local_preference: DEFAULT_BGP_LOCAL_PREFERENCE,
                    origin: BgpOrigin::Igp,
                    med: 0,
                    tag: None,
                    origin_router_id: router_id,
                    peer_ip: self_ip,
                    locally_originated: true,
                    attrs: attr_cache.empty_attrs.clone(),
                });
        }
    }
}

/// Collects explicit neighbors plus dynamically matched peers from `bgp.dynamic_peer_ranges`.
fn collect_external_bgp_announcements(
    device_name: &str,
    device_model: &NeutralConfig,
    bgp: &BgpProcess,
    effective_neighbors: &[BgpNeighbor],
    snapshot: &NetworkSnapshot,
    attr_cache: &mut BgpAttrCache,
    candidates: &mut FxHashMap<IpPrefix, Vec<ConvBgpRoute>>,
) {
    for ann in snapshot.external_bgp_announcements() {
        if ann.dst_node != device_name || ann.dst_vrf != bgp.vrf {
            continue;
        }
        let matching_nbr = ann
            .src_ip
            .and_then(|src| effective_neighbors.iter().find(|n| n.peer_ip == src));
        if let Some(nbr) = matching_nbr
            && !nbr.enabled
        {
            continue;
        }

        let canonical_net = canonical_prefix(ann.network);
        let mut ctx = RoutePolicyContext {
            prefix: canonical_net,
            local_preference: if ann.local_preference == 0 {
                DEFAULT_BGP_LOCAL_PREFERENCE
            } else {
                ann.local_preference
            },
            metric: ann.med,
            as_path: ann.as_path.clone(),
            communities: ann.communities.clone(),
            next_hop: Some(ann.next_hop_ip),
            origin: Some(ann.origin),
            tag: ann.tag,
        };

        if let Some(nbr) = matching_nbr {
            if let Some(dl_in) = &nbr.distribute_list_in {
                let permitted = device_model
                    .ipv4_acls
                    .get(dl_in)
                    .is_some_and(|acl| acl_matches_route_prefix(acl, canonical_net));
                if !permitted {
                    continue;
                }
            }
            if !nbr.import_policy_chain.is_empty() {
                if !evaluate_policy_chain(
                    &nbr.import_policy_chain,
                    &mut ctx,
                    &device_model.prefix_lists,
                    &device_model.community_lists,
                    &device_model.as_path_lists,
                    &device_model.ipv4_acls,
                    &device_model.route_policies,
                ) {
                    continue;
                }
            } else if let Some(pol_name) = &nbr.import_policy {
                let Some(pol) = device_model.route_policies.get(pol_name) else {
                    continue;
                };
                if !evaluate_route_policy_full(
                    pol,
                    &mut ctx,
                    &device_model.prefix_lists,
                    &device_model.community_lists,
                    &device_model.as_path_lists,
                    &device_model.ipv4_acls,
                    &device_model.route_policies,
                ) {
                    continue;
                }
            }
        }

        let attrs = attr_cache.intern_owned(ctx.as_path, Vec::new(), ctx.communities);
        let route = ConvBgpRoute {
            prefix: canonical_net,
            next_hop: ctx.next_hop.unwrap_or(ann.next_hop_ip),
            is_ebgp: ann.is_ebgp,
            weight: matching_nbr.and_then(|n| n.weight).unwrap_or(0),
            local_preference: ctx.local_preference,
            origin: ctx.origin.unwrap_or(ann.origin),
            med: ctx.metric,
            tag: ctx.tag,
            origin_router_id: ann.originator_ip,
            peer_ip: ann.src_ip.unwrap_or(ann.next_hop_ip),
            locally_originated: false,
            attrs,
        };
        candidates.entry(canonical_net).or_default().push(route);
    }
}

fn collect_effective_neighbors_with_dynamic(
    device_name: &str,
    device_model: &NeutralConfig,
    bgp: &BgpProcess,
    snapshot: &NetworkSnapshot,
) -> Vec<BgpNeighbor> {
    let mut out: BTreeMap<IpAddr, BgpNeighbor> = BTreeMap::new();
    for (&ip, nbr) in &bgp.neighbors {
        out.insert(ip, bgp.effective_neighbor(nbr));
    }
    if bgp.dynamic_peer_ranges.is_empty() {
        return out.into_values().collect();
    }

    let local_ips: BTreeSet<IpAddr> = collect_device_vrf_ips(device_model, &bgp.vrf);
    for (peer_name, peer_dev) in snapshot.devices() {
        if peer_name == device_name {
            continue;
        }
        for peer_bgp in &peer_dev.model.bgp_processes {
            for peer_nbr in peer_bgp.neighbors.values() {
                if !local_ips.contains(&peer_nbr.peer_ip) {
                    continue;
                }
                let peer_ips = collect_device_vrf_ips(&peer_dev.model, &peer_bgp.vrf);
                for peer_ip in peer_ips {
                    if out.contains_key(&peer_ip) {
                        continue;
                    }
                    if let Some(range) = bgp
                        .dynamic_peer_ranges
                        .iter()
                        .find(|r| prefix_contains(r.listen_range, peer_ip))
                    {
                        let mut dyn_nbr = BgpNeighbor::new(peer_ip);
                        dyn_nbr.peer_group = Some(range.peer_group.clone());
                        let mut resolved = bgp.effective_neighbor(&dyn_nbr);
                        if resolved.remote_as.is_none() {
                            resolved.remote_as = Some(peer_bgp.local_as);
                        }
                        out.insert(peer_ip, resolved);
                    }
                }
            }
        }
    }

    out.into_values().collect()
}

fn collect_device_vrf_ips(config: &NeutralConfig, vrf: &str) -> BTreeSet<IpAddr> {
    let mut ips = BTreeSet::new();
    for iface in config.interfaces.values() {
        if !iface.enabled || iface.vrf.as_deref().unwrap_or(DEFAULT_VRF) != vrf {
            continue;
        }
        for p in &iface.ipv4_addresses {
            ips.insert(IpAddr::V4(p.addr()));
        }
        for p in &iface.ipv6_addresses {
            ips.insert(IpAddr::V6(p.addr()));
        }
    }
    ips
}

fn select_bgp_multipath_cached(
    bgp: &BgpProcess,
    ranked_routes: &[ConvBgpRoute],
    local_rib: Option<&PackedVrfRib>,
    route_arena: &RouteArena,
    igp_cost_cache: &mut FxHashMap<IpAddr, Option<u32>>,
) -> Vec<ConvBgpRoute> {
    let Some(best) = ranked_routes.first() else {
        return Vec::new();
    };
    let max_paths = bgp
        .maximum_paths_eibgp
        .or(bgp.maximum_paths)
        .unwrap_or(1)
        .max(1) as usize;
    if max_paths <= 1 || best.locally_originated || ranked_routes.len() <= 1 {
        return Vec::new();
    }

    let best_igp =
        cached_igp_cost(local_rib, route_arena, best.next_hop, igp_cost_cache).unwrap_or(u32::MAX);
    let allow_eibgp = bgp.maximum_paths_eibgp.is_some();
    let mut winners: Vec<ConvBgpRoute> = Vec::new();
    for candidate in ranked_routes.iter().skip(1) {
        if winners.len() >= max_paths {
            break;
        }
        if candidate.locally_originated != best.locally_originated
            || candidate.weight != best.weight
            || candidate.local_preference != best.local_preference
            || candidate.as_path().len() != best.as_path().len()
            || candidate.origin != best.origin
            || candidate.med != best.med
            || cached_igp_cost(local_rib, route_arena, candidate.next_hop, igp_cost_cache)
                .unwrap_or(u32::MAX)
                != best_igp
        {
            continue;
        }
        if !allow_eibgp && candidate.is_ebgp != best.is_ebgp {
            continue;
        }
        if !bgp.multipath_relax && candidate.as_path() != best.as_path() {
            continue;
        }
        if winners.is_empty() {
            winners.push(best.clone());
        }
        winners.push(candidate.clone());
    }
    winners
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BgpSessionKind {
    Ibgp,
    IntraConfedEbgp,
    ExternalEbgp,
}

fn classify_bgp_session(
    local_bgp: &BgpProcess,
    local_nbr: &BgpNeighbor,
    peer_bgp: &BgpProcess,
    peer_nbr: &BgpNeighbor,
) -> Option<(BgpSessionKind, u32, u32)> {
    let local_remote_as = local_nbr.remote_as?;
    let peer_remote_as = peer_nbr.remote_as?;

    // Check intra-confederation peering first (RFC 5065): both routers share the same
    // confederation_id and explicitly peer using member ASNs.
    if let (Some(l_cid), Some(p_cid)) = (local_bgp.confederation_id, peer_bgp.confederation_id)
        && l_cid == p_cid
        && local_nbr.local_as.is_none()
        && peer_nbr.local_as.is_none()
        && local_remote_as == peer_bgp.local_as
        && peer_remote_as == local_bgp.local_as
    {
        if local_bgp.local_as == peer_bgp.local_as {
            return Some((BgpSessionKind::Ibgp, local_bgp.local_as, peer_bgp.local_as));
        }
        if local_bgp.confederation_peers.contains(&peer_bgp.local_as)
            && peer_bgp.confederation_peers.contains(&local_bgp.local_as)
        {
            return Some((
                BgpSessionKind::IntraConfedEbgp,
                local_bgp.local_as,
                peer_bgp.local_as,
            ));
        }
    }

    // External or normal iBGP peering: each router presents `nbr.local_as`, else
    // `confederation_id` (if configured), else `bgp.local_as`.
    let local_presented_as = local_nbr
        .local_as
        .or(local_bgp.confederation_id)
        .unwrap_or(local_bgp.local_as);
    let peer_presented_as = peer_nbr
        .local_as
        .or(peer_bgp.confederation_id)
        .unwrap_or(peer_bgp.local_as);

    // Also allow pure iBGP inside a confederation member AS when remote_as == local_as.
    if local_bgp.local_as == peer_bgp.local_as
        && local_nbr.local_as.is_none()
        && peer_nbr.local_as.is_none()
        && local_remote_as == local_bgp.local_as
        && peer_remote_as == peer_bgp.local_as
    {
        return Some((BgpSessionKind::Ibgp, local_bgp.local_as, peer_bgp.local_as));
    }

    if local_remote_as != peer_presented_as || peer_remote_as != local_presented_as {
        return None;
    }

    let kind = if local_presented_as == peer_presented_as {
        BgpSessionKind::Ibgp
    } else {
        BgpSessionKind::ExternalEbgp
    };
    Some((kind, local_presented_as, peer_presented_as))
}

fn find_peer_neighbor_including_dynamic(
    peer_bgp: &BgpProcess,
    local_ip: IpAddr,
    local_presented_as: u32,
) -> Option<BgpNeighbor> {
    if let Some(raw) = peer_bgp.neighbors.get(&local_ip) {
        return Some(peer_bgp.effective_neighbor(raw));
    }
    let range = peer_bgp
        .dynamic_peer_ranges
        .iter()
        .find(|r| prefix_contains(r.listen_range, local_ip))?;
    let mut dyn_nbr = BgpNeighbor::new(local_ip);
    dyn_nbr.peer_group = Some(range.peer_group.clone());
    let mut resolved = peer_bgp.effective_neighbor(&dyn_nbr);
    if resolved.remote_as.is_none() {
        resolved.remote_as = Some(local_presented_as);
    }
    Some(resolved)
}

struct MatchedBgpPeer<'a> {
    node: String,
    vrf: String,
    dev: &'a hier_config_ir::NeutralDeviceConfig,
    bgp: &'a BgpProcess,
    nbr: BgpNeighbor,
    session_kind: BgpSessionKind,
    local_as_seen: u32,
    peer_as_seen: u32,
}

fn find_matching_bgp_peer<'a>(
    device_name: &str,
    vrf: &str,
    local_ip: IpAddr,
    bgp: &BgpProcess,
    nbr: &BgpNeighbor,
    snapshot: &'a NetworkSnapshot,
    ip_owner_index: &IpOwnerIndex,
) -> Option<MatchedBgpPeer<'a>> {
    let owners = ip_owner_index.get(&nbr.peer_ip)?;
    let local_presented_as = nbr
        .local_as
        .or(bgp.confederation_id)
        .unwrap_or(bgp.local_as);
    let same_vrf_owners = owners
        .iter()
        .filter(|(cand_vrf, _)| cand_vrf == vrf)
        .map(|(cand_vrf, node)| (node.as_str(), cand_vrf.as_str()));
    let cross_vrf_owners = owners
        .iter()
        .filter(|(cand_vrf, _)| cand_vrf != vrf)
        .map(|(cand_vrf, node)| (node.as_str(), cand_vrf.as_str()));

    same_vrf_owners
        .chain(cross_vrf_owners)
        .find_map(|(candidate_node, candidate_vrf)| {
            if candidate_node == device_name {
                return None;
            }
            let dev = snapshot.devices().get(candidate_node)?;
            for p_bgp in &dev.model.bgp_processes {
                if p_bgp.vrf != candidate_vrf {
                    continue;
                }
                let Some(resolved_p_nbr) =
                    find_peer_neighbor_including_dynamic(p_bgp, local_ip, local_presented_as)
                else {
                    continue;
                };
                if !resolved_p_nbr.enabled || nbr.password != resolved_p_nbr.password {
                    continue;
                }
                if let Some((session_kind, local_as_seen, peer_as_seen)) =
                    classify_bgp_session(bgp, nbr, p_bgp, &resolved_p_nbr)
                {
                    return Some(MatchedBgpPeer {
                        node: candidate_node.to_string(),
                        vrf: candidate_vrf.to_string(),
                        dev,
                        bgp: p_bgp,
                        nbr: resolved_p_nbr,
                        session_kind,
                        local_as_seen,
                        peer_as_seen,
                    });
                }
            }
            None
        })
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn collect_peer_bgp_routes(
    device_name: &str,
    device_model: &NeutralConfig,
    bgp: &BgpProcess,
    local_router_id: Ipv4Addr,
    nbr: &BgpNeighbor,
    local_rib: Option<&PackedVrfRib>,
    snapshot: &NetworkSnapshot,
    packed_ribs: &PackedRibMap,
    route_arena: &RouteArena,
    prev_bgp: &PackedBgpTableMap,
    prev_bgp_all_overrides: &PackedBgpTableMap,
    ip_owner_index: &IpOwnerIndex,
    direct_l3_pairs: &DirectL3Pairs,
    igp_cost_cache: &mut FxHashMap<IpAddr, Option<u32>>,
    attr_cache: &mut BgpAttrCache,
    candidates: &mut FxHashMap<IpPrefix, Vec<ConvBgpRoute>>,
) {
    if !nbr.enabled || nbr.remote_as.is_none() {
        return;
    }
    let vrf = &bgp.vrf;
    let Some(local_ip) =
        resolve_local_bgp_ip_packed(device_model, vrf, nbr, local_rib, route_arena)
    else {
        return;
    };
    let Some(peer) = find_matching_bgp_peer(
        device_name,
        vrf,
        local_ip,
        bgp,
        nbr,
        snapshot,
        ip_owner_index,
    ) else {
        return;
    };

    let is_ebgp = peer.session_kind != BgpSessionKind::Ibgp;
    let peer_rib = packed_ribs.get(&peer.node).and_then(|m| m.get(&peer.vrf));
    let cross_vrf_direct =
        peer.vrf != *vrf && ip_in_same_subnet(device_model, vrf, local_ip, nbr.peer_ip);
    if !cross_vrf_direct
        && !bgp_session_reachable(
            vrf,
            local_ip,
            nbr,
            &peer.nbr,
            is_ebgp,
            local_rib,
            peer_rib,
            route_arena,
            direct_l3_pairs,
            igp_cost_cache,
        )
    {
        return;
    }

    let peer_router_id = effective_bgp_router_id(&peer.dev.model, peer.bgp);
    let peer_key = (peer.node.clone(), peer.vrf.clone());

    if peer.nbr.default_originate
        && let Some(default_route) = evaluate_default_originate(
            peer.session_kind,
            peer.local_as_seen,
            peer.peer_as_seen,
            nbr,
            device_model,
            peer.bgp,
            &peer.nbr,
            &peer.dev.model,
            peer_router_id,
            local_rib,
            peer_rib,
            route_arena,
            prev_bgp.get(&peer_key),
            igp_cost_cache,
            attr_cache,
        )
    {
        candidates
            .entry(default_route.prefix)
            .or_default()
            .push(default_route);
    }

    if peer.nbr.add_path_send && nbr.add_path_receive {
        if let Some(peer_loc) = prev_bgp.get(&peer_key) {
            let peer_all = prev_bgp_all_overrides.get(&peer_key);
            ingest_peer_advertisements(
                peer_loc.entries().iter().flat_map(|entry| {
                    let (tbl, slice) = peer_all
                        .and_then(|t| {
                            let s = t.lookup_prefix_id(entry.prefix);
                            (!s.is_empty()).then_some((t, s))
                        })
                        .unwrap_or_else(|| (peer_loc, std::slice::from_ref(entry)));
                    slice.iter().map(move |&e| (tbl, e))
                }),
                &peer,
                local_ip,
                local_router_id,
                bgp,
                nbr,
                device_model,
                peer_router_id,
                local_rib,
                route_arena,
                igp_cost_cache,
                attr_cache,
                candidates,
            );
        }
    } else if let Some(peer_map) = prev_bgp.get(&peer_key) {
        ingest_peer_advertisements(
            peer_map.entries().iter().map(|&e| (peer_map, e)),
            &peer,
            local_ip,
            local_router_id,
            bgp,
            nbr,
            device_model,
            peer_router_id,
            local_rib,
            route_arena,
            igp_cost_cache,
            attr_cache,
            candidates,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn ingest_peer_advertisements<'a>(
    routes: impl Iterator<Item = (&'a PackedBgpTable, PackedBgpEntry)>,
    peer: &MatchedBgpPeer<'_>,
    local_ip: IpAddr,
    local_router_id: Ipv4Addr,
    bgp: &BgpProcess,
    nbr: &BgpNeighbor,
    device_model: &NeutralConfig,
    peer_router_id: Ipv4Addr,
    local_rib: Option<&PackedVrfRib>,
    route_arena: &RouteArena,
    igp_cost_cache: &mut FxHashMap<IpAddr, Option<u32>>,
    attr_cache: &mut BgpAttrCache,
    candidates: &mut FxHashMap<IpPrefix, Vec<ConvBgpRoute>>,
) {
    let mut fast_attr_memo: FxHashMap<PathAttrId, Option<SharedBgpAttrsHandle>> =
        FxHashMap::default();
    for (peer_table, entry) in routes {
        if let Some(learned) = evaluate_bgp_advertisement(
            peer_table,
            entry,
            peer.session_kind,
            peer.local_as_seen,
            peer.peer_as_seen,
            local_ip,
            local_router_id,
            bgp,
            nbr,
            device_model,
            peer.bgp,
            &peer.nbr,
            &peer.dev.model,
            peer_router_id,
            local_rib,
            route_arena,
            igp_cost_cache,
            attr_cache,
            &mut fast_attr_memo,
        ) {
            candidates.entry(learned.prefix).or_default().push(learned);
        }
    }
}

fn ip_in_same_subnet(config: &NeutralConfig, vrf: &str, local_ip: IpAddr, peer_ip: IpAddr) -> bool {
    for iface in config.interfaces.values() {
        if !iface.enabled || iface.vrf.as_deref().unwrap_or(DEFAULT_VRF) != vrf {
            continue;
        }
        match (local_ip, peer_ip) {
            (IpAddr::V4(l), IpAddr::V4(p))
                if iface
                    .ipv4_addresses
                    .iter()
                    .any(|pref| pref.addr() == l && pref.canonical().contains(p)) =>
            {
                return true;
            }
            (IpAddr::V6(l), IpAddr::V6(p))
                if iface
                    .ipv6_addresses
                    .iter()
                    .any(|pref| pref.addr() == l && pref.canonical().contains(p)) =>
            {
                return true;
            }
            _ => {}
        }
    }
    false
}

fn distribute_list_permits(config: &NeutralConfig, list_name: &str, prefix: IpPrefix) -> bool {
    if let Some(acl) = config.ipv4_acls.get(list_name) {
        return acl_matches_route_prefix(acl, prefix);
    }
    if let Some(pl) = config.prefix_lists.get(list_name) {
        return prefix_list_matches(pl, prefix);
    }
    false
}

fn apply_neighbor_policy(
    config: &NeutralConfig,
    single: Option<&str>,
    chain: &[String],
    ctx: &mut RoutePolicyContext,
) -> bool {
    if !chain.is_empty() {
        return evaluate_policy_chain(
            chain,
            ctx,
            &config.prefix_lists,
            &config.community_lists,
            &config.as_path_lists,
            &config.ipv4_acls,
            &config.route_policies,
        );
    }
    if let Some(name) = single {
        let Some(pol) = config.route_policies.get(name) else {
            return false;
        };
        return evaluate_route_policy_full(
            pol,
            ctx,
            &config.prefix_lists,
            &config.community_lists,
            &config.as_path_lists,
            &config.ipv4_acls,
            &config.route_policies,
        );
    }
    true
}

fn policy_has_match_clauses(pol: &RoutePolicy) -> bool {
    pol.statements.iter().any(|s| {
        !s.match_prefix_lists.is_empty()
            || !s.match_acls.is_empty()
            || !s.match_communities.is_empty()
            || !s.match_as_path_lists.is_empty()
            || s.match_as_path_regex.is_some()
            || s.match_as_path_length_ge.is_some()
            || s.match_as_path_length_le.is_some()
            || !s.match_not_prefix_lists.is_empty()
            || !s.match_not_communities.is_empty()
            || s.match_not_as_path_regex.is_some()
    })
}

fn default_originate_condition_met(
    pol: &RoutePolicy,
    peer_model: &NeutralConfig,
    peer_rib: Option<&PackedVrfRib>,
    route_arena: &RouteArena,
    peer_bgp_routes: Option<&PackedBgpTable>,
) -> bool {
    if let Some(rib) = peer_rib {
        for entry in rib.iter() {
            let Some(prefix) = route_arena.prefixes.get(entry.prefix) else {
                continue;
            };
            let mut probe = RoutePolicyContext::new(prefix);
            if evaluate_route_policy_full(
                pol,
                &mut probe,
                &peer_model.prefix_lists,
                &peer_model.community_lists,
                &peer_model.as_path_lists,
                &peer_model.ipv4_acls,
                &peer_model.route_policies,
            ) {
                return true;
            }
        }
    }
    if let Some(bgp_table) = peer_bgp_routes {
        for &entry in bgp_table.entries().iter() {
            let Some(prefix) = route_arena.prefixes.get(entry.prefix) else {
                continue;
            };
            let Some(attrs) = route_arena.path_attrs.get(entry.attr) else {
                continue;
            };
            let Some(next_hop) = bgp_table.next_hop_for(entry) else {
                continue;
            };
            let mut probe = RoutePolicyContext {
                prefix,
                local_preference: attrs.local_pref,
                metric: attrs.med,
                as_path: attrs.as_path.to_vec(),
                communities: route_arena.path_attrs.reconstruct_communities(attrs),
                next_hop: Some(next_hop),
                origin: Some(attrs.origin),
                tag: attrs.tag,
            };
            if evaluate_route_policy_full(
                pol,
                &mut probe,
                &peer_model.prefix_lists,
                &peer_model.community_lists,
                &peer_model.as_path_lists,
                &peer_model.ipv4_acls,
                &peer_model.route_policies,
            ) {
                return true;
            }
        }
    }
    false
}

#[allow(clippy::too_many_arguments)]
fn evaluate_default_originate(
    session_kind: BgpSessionKind,
    local_as_seen: u32,
    peer_as_seen: u32,
    nbr: &BgpNeighbor,
    device_model: &NeutralConfig,
    peer_bgp: &BgpProcess,
    peer_nbr: &BgpNeighbor,
    peer_model: &NeutralConfig,
    peer_router_id: Ipv4Addr,
    local_rib: Option<&PackedVrfRib>,
    peer_rib: Option<&PackedVrfRib>,
    route_arena: &RouteArena,
    peer_bgp_routes: Option<&PackedBgpTable>,
    igp_cost_cache: &mut FxHashMap<IpAddr, Option<u32>>,
    attr_cache: &mut BgpAttrCache,
) -> Option<ConvBgpRoute> {
    let default_prefix = IpPrefix::V4(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0).ok()?);
    let mut ctx = RoutePolicyContext::new(default_prefix);
    ctx.origin = Some(BgpOrigin::Igp);

    if let Some(rm_name) = &peer_nbr.default_originate_route_map {
        let pol = peer_model.route_policies.get(rm_name)?;
        if policy_has_match_clauses(pol) {
            if !default_originate_condition_met(
                pol,
                peer_model,
                peer_rib,
                route_arena,
                peer_bgp_routes,
            ) {
                return None;
            }
        } else if !evaluate_route_policy_full(
            pol,
            &mut ctx,
            &peer_model.prefix_lists,
            &peer_model.community_lists,
            &peer_model.as_path_lists,
            &peer_model.ipv4_acls,
            &peer_model.route_policies,
        ) {
            return None;
        }
    }

    if !peer_nbr.send_community {
        ctx.communities.clear();
    }

    if session_kind == BgpSessionKind::ExternalEbgp {
        if let Some(las) = peer_nbr.local_as {
            if !peer_nbr.local_as_replace_as {
                ctx.as_path.insert(0, peer_bgp.local_as);
            }
            ctx.as_path.insert(0, las);
        } else {
            ctx.as_path.insert(0, peer_as_seen);
        }
        let max_allowed = usize::from(nbr.allowas_in.unwrap_or(0));
        if max_allowed == 0 {
            if hier_config_simd::contains_u32_simd(&ctx.as_path, local_as_seen) {
                return None;
            }
        } else {
            let count = ctx.as_path.iter().filter(|&&a| a == local_as_seen).count();
            if count > max_allowed {
                return None;
            }
        }
        ctx.local_preference = DEFAULT_BGP_LOCAL_PREFERENCE;
    }

    let advertised_nh = ctx.next_hop.unwrap_or(nbr.peer_ip);
    ctx.next_hop = Some(advertised_nh);

    if let Some(dl) = &nbr.distribute_list_in
        && !distribute_list_permits(device_model, dl, default_prefix)
    {
        return None;
    }

    if !apply_neighbor_policy(
        device_model,
        nbr.import_policy.as_deref(),
        &nbr.import_policy_chain,
        &mut ctx,
    ) {
        return None;
    }

    let final_nh = ctx.next_hop.unwrap_or(advertised_nh);
    cached_igp_cost(local_rib, route_arena, final_nh, igp_cost_cache)?;

    let attrs = attr_cache.intern_owned(ctx.as_path, Vec::new(), ctx.communities);
    Some(ConvBgpRoute {
        prefix: default_prefix,
        next_hop: final_nh,
        is_ebgp: session_kind != BgpSessionKind::Ibgp,
        weight: nbr.weight.unwrap_or(0),
        local_preference: ctx.local_preference,
        origin: ctx.origin.unwrap_or(BgpOrigin::Igp),
        med: ctx.metric,
        tag: ctx.tag,
        origin_router_id: peer_router_id,
        peer_ip: nbr.peer_ip,
        locally_originated: false,
        attrs,
    })
}

#[allow(clippy::too_many_arguments)]
fn apply_as_path_and_loop_check(
    session_kind: BgpSessionKind,
    local_as_seen: u32,
    peer_as_seen: u32,
    bgp: &BgpProcess,
    nbr: &BgpNeighbor,
    peer_bgp: &BgpProcess,
    peer_nbr: &BgpNeighbor,
    ctx: &mut RoutePolicyContext,
    confed_as_path: &mut Vec<u32>,
) -> bool {
    match session_kind {
        BgpSessionKind::ExternalEbgp => {
            confed_as_path.clear();
            if peer_nbr.remove_private_as
                && !ctx.as_path.is_empty()
                && ctx.as_path.iter().all(|&asn| is_private_as(asn))
            {
                ctx.as_path.clear();
            }
            if let Some(las) = peer_nbr.local_as {
                if !peer_nbr.local_as_replace_as {
                    ctx.as_path.insert(0, peer_bgp.local_as);
                }
                ctx.as_path.insert(0, las);
            } else {
                ctx.as_path.insert(0, peer_as_seen);
            }
            let max_allowed = usize::from(nbr.allowas_in.unwrap_or(0));
            if max_allowed == 0 {
                if hier_config_simd::contains_u32_simd(&ctx.as_path, local_as_seen)
                    || (bgp.local_as != local_as_seen
                        && hier_config_simd::contains_u32_simd(&ctx.as_path, bgp.local_as))
                {
                    return false;
                }
            } else {
                let count = ctx
                    .as_path
                    .iter()
                    .filter(|&&a| a == local_as_seen || a == bgp.local_as)
                    .count();
                if count > max_allowed {
                    return false;
                }
            }
            ctx.local_preference = DEFAULT_BGP_LOCAL_PREFERENCE;
            true
        }
        BgpSessionKind::IntraConfedEbgp => {
            confed_as_path.insert(0, peer_bgp.local_as);
            let max_allowed = usize::from(nbr.allowas_in.unwrap_or(0));
            if max_allowed == 0 {
                !hier_config_simd::contains_u32_simd(confed_as_path, bgp.local_as)
            } else {
                confed_as_path
                    .iter()
                    .filter(|&&a| a == bgp.local_as)
                    .count()
                    <= max_allowed
            }
        }
        BgpSessionKind::Ibgp => true,
    }
}

#[allow(clippy::too_many_arguments)]
fn apply_as_path_and_loop_check_fast(
    attr_id: PathAttrId,
    route_attrs: &BgpPathAttrs,
    route_arena: &RouteArena,
    session_kind: BgpSessionKind,
    local_as_seen: u32,
    peer_as_seen: u32,
    bgp: &BgpProcess,
    nbr: &BgpNeighbor,
    peer_bgp: &BgpProcess,
    peer_nbr: &BgpNeighbor,
    attr_cache: &mut BgpAttrCache,
    fast_attr_memo: &mut FxHashMap<PathAttrId, Option<SharedBgpAttrsHandle>>,
) -> Option<SharedBgpAttrsHandle> {
    if let Some(cached) = fast_attr_memo.get(&attr_id) {
        return cached.clone();
    }
    let communities_arc = || {
        if route_attrs.communities.is_empty() && route_attrs.ext_communities.is_empty() {
            Arc::clone(&attr_cache.empty_communities)
        } else {
            Arc::new(route_arena.path_attrs.reconstruct_communities(route_attrs))
        }
    };
    let result = match session_kind {
        BgpSessionKind::Ibgp => Some(attr_cache.intern(
            route_attrs.as_path.to_vec(),
            route_attrs.confed_as_path.to_vec(),
            communities_arc(),
        )),
        BgpSessionKind::ExternalEbgp => {
            let strip_private = peer_nbr.remove_private_as
                && !route_attrs.as_path.is_empty()
                && route_attrs.as_path.iter().all(|&asn| is_private_as(asn));
            let base: &[u32] = if strip_private {
                &[]
            } else {
                &route_attrs.as_path
            };
            let (prep1, prep2) = if let Some(las) = peer_nbr.local_as {
                if peer_nbr.local_as_replace_as {
                    (las, None)
                } else {
                    (las, Some(peer_bgp.local_as))
                }
            } else {
                (peer_as_seen, None)
            };
            let max_allowed = usize::from(nbr.allowas_in.unwrap_or(0));
            let is_local = |a: u32| a == local_as_seen || a == bgp.local_as;
            let loop_ok = if max_allowed == 0 {
                !is_local(prep1)
                    && !prep2.is_some_and(is_local)
                    && !hier_config_simd::contains_u32_simd(base, local_as_seen)
                    && (bgp.local_as == local_as_seen
                        || !hier_config_simd::contains_u32_simd(base, bgp.local_as))
            } else {
                let mut count = usize::from(is_local(prep1));
                if let Some(p2) = prep2 {
                    count += usize::from(is_local(p2));
                }
                count += base.iter().filter(|&&a| is_local(a)).count();
                count <= max_allowed
            };
            if loop_ok {
                let mut new_as_path =
                    Vec::with_capacity(base.len() + 1 + usize::from(prep2.is_some()));
                new_as_path.push(prep1);
                if let Some(p2) = prep2 {
                    new_as_path.push(p2);
                }
                new_as_path.extend_from_slice(base);
                Some(attr_cache.intern(new_as_path, Vec::new(), communities_arc()))
            } else {
                None
            }
        }
        BgpSessionKind::IntraConfedEbgp => {
            let base = &route_attrs.confed_as_path;
            let prep = peer_bgp.local_as;
            let max_allowed = usize::from(nbr.allowas_in.unwrap_or(0));
            let loop_ok = if max_allowed == 0 {
                prep != bgp.local_as && !hier_config_simd::contains_u32_simd(base, bgp.local_as)
            } else {
                let count = usize::from(prep == bgp.local_as)
                    + base.iter().filter(|&&a| a == bgp.local_as).count();
                count <= max_allowed
            };
            if loop_ok {
                let mut new_confed = Vec::with_capacity(base.len() + 1);
                new_confed.push(prep);
                new_confed.extend_from_slice(base);
                Some(attr_cache.intern(route_attrs.as_path.to_vec(), new_confed, communities_arc()))
            } else {
                None
            }
        }
    };
    fast_attr_memo.insert(attr_id, result.clone());
    result
}

#[allow(clippy::too_many_arguments)]
fn evaluate_bgp_advertisement_no_policy(
    prefix: IpPrefix,
    attr_id: PathAttrId,
    route_attrs: &BgpPathAttrs,
    route_next_hop: IpAddr,
    route_origin_router_id: Ipv4Addr,
    session_kind: BgpSessionKind,
    local_as_seen: u32,
    peer_as_seen: u32,
    bgp: &BgpProcess,
    nbr: &BgpNeighbor,
    device_model: &NeutralConfig,
    peer_bgp: &BgpProcess,
    peer_nbr: &BgpNeighbor,
    peer_router_id: Ipv4Addr,
    reflected: bool,
    local_rib: Option<&PackedVrfRib>,
    route_arena: &RouteArena,
    igp_cost_cache: &mut FxHashMap<IpAddr, Option<u32>>,
    attr_cache: &mut BgpAttrCache,
    fast_attr_memo: &mut FxHashMap<PathAttrId, Option<SharedBgpAttrsHandle>>,
) -> Option<ConvBgpRoute> {
    let is_ebgp = session_kind != BgpSessionKind::Ibgp;
    let is_intra_confed = session_kind == BgpSessionKind::IntraConfedEbgp;
    let attrs = apply_as_path_and_loop_check_fast(
        attr_id,
        route_attrs,
        route_arena,
        session_kind,
        local_as_seen,
        peer_as_seen,
        bgp,
        nbr,
        peer_bgp,
        peer_nbr,
        attr_cache,
        fast_attr_memo,
    )?;

    let final_nh = if (is_ebgp && !is_intra_confed)
        || peer_nbr.next_hop_self
        || route_attrs.locally_originated
    {
        nbr.peer_ip
    } else {
        route_next_hop
    };

    if let Some(dl) = &nbr.distribute_list_in
        && !distribute_list_permits(device_model, dl, prefix)
    {
        return None;
    }

    cached_igp_cost(local_rib, route_arena, final_nh, igp_cost_cache)?;

    Some(ConvBgpRoute {
        prefix,
        next_hop: final_nh,
        is_ebgp: session_kind == BgpSessionKind::ExternalEbgp,
        weight: nbr.weight.unwrap_or(0),
        local_preference: if session_kind == BgpSessionKind::ExternalEbgp {
            DEFAULT_BGP_LOCAL_PREFERENCE
        } else {
            route_attrs.local_pref
        },
        origin: route_attrs.origin,
        med: route_attrs.med,
        tag: route_attrs.tag,
        origin_router_id: if reflected {
            route_origin_router_id
        } else {
            peer_router_id
        },
        peer_ip: nbr.peer_ip,
        locally_originated: false,
        attrs,
    })
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn evaluate_bgp_advertisement(
    peer_table: &PackedBgpTable,
    entry: PackedBgpEntry,
    session_kind: BgpSessionKind,
    local_as_seen: u32,
    peer_as_seen: u32,
    local_ip: IpAddr,
    local_router_id: Ipv4Addr,
    bgp: &BgpProcess,
    nbr: &BgpNeighbor,
    device_model: &NeutralConfig,
    peer_bgp: &BgpProcess,
    peer_nbr: &BgpNeighbor,
    peer_model: &NeutralConfig,
    peer_router_id: Ipv4Addr,
    local_rib: Option<&PackedVrfRib>,
    route_arena: &RouteArena,
    igp_cost_cache: &mut FxHashMap<IpAddr, Option<u32>>,
    attr_cache: &mut BgpAttrCache,
    fast_attr_memo: &mut FxHashMap<PathAttrId, Option<SharedBgpAttrsHandle>>,
) -> Option<ConvBgpRoute> {
    let prefix = route_arena.prefixes.get(entry.prefix)?;
    let route_attrs = route_arena.path_attrs.get(entry.attr)?;
    let (route_peer_ip, route_origin_router_id) = peer_table.peer_for(entry)?;
    let route_next_hop = peer_table.next_hop_for(entry)?;

    let is_ebgp = session_kind != BgpSessionKind::Ibgp;
    let is_intra_confed = session_kind == BgpSessionKind::IntraConfedEbgp;

    if peer_bgp.aggregates.iter().any(|agg| {
        agg.summary_only && prefix_is_more_specific(prefix, canonical_prefix(agg.prefix))
    }) {
        return None;
    }

    let mut reflected = false;
    if session_kind == BgpSessionKind::Ibgp
        && !route_attrs.locally_originated
        && !route_attrs.is_ebgp
    {
        if route_peer_ip == local_ip || route_origin_router_id == local_router_id {
            return None;
        }
        let received_from_rr_client = peer_bgp
            .neighbors
            .get(&route_peer_ip)
            .is_some_and(|src| peer_bgp.effective_neighbor(src).route_reflector_client);
        if !received_from_rr_client && !peer_nbr.route_reflector_client {
            return None;
        }
        reflected = true;
    }

    if let Some(dl) = &peer_nbr.distribute_list_out
        && !distribute_list_permits(peer_model, dl, prefix)
    {
        return None;
    }

    let has_export_policy =
        peer_nbr.export_policy.is_some() || !peer_nbr.export_policy_chain.is_empty();
    let has_import_policy = nbr.import_policy.is_some() || !nbr.import_policy_chain.is_empty();

    if !has_export_policy && !has_import_policy {
        return evaluate_bgp_advertisement_no_policy(
            prefix,
            entry.attr,
            route_attrs,
            route_next_hop,
            route_origin_router_id,
            session_kind,
            local_as_seen,
            peer_as_seen,
            bgp,
            nbr,
            device_model,
            peer_bgp,
            peer_nbr,
            peer_router_id,
            reflected,
            local_rib,
            route_arena,
            igp_cost_cache,
            attr_cache,
            fast_attr_memo,
        );
    }

    let mut ctx = RoutePolicyContext {
        prefix,
        local_preference: route_attrs.local_pref,
        metric: route_attrs.med,
        as_path: route_attrs.as_path.to_vec(),
        communities: route_arena.path_attrs.reconstruct_communities(route_attrs),
        next_hop: None,
        origin: Some(route_attrs.origin),
        tag: route_attrs.tag,
    };

    if !apply_neighbor_policy(
        peer_model,
        peer_nbr.export_policy.as_deref(),
        &peer_nbr.export_policy_chain,
        &mut ctx,
    ) {
        return None;
    }

    let mut confed_as_path = route_attrs.confed_as_path.to_vec();
    if !apply_as_path_and_loop_check(
        session_kind,
        local_as_seen,
        peer_as_seen,
        bgp,
        nbr,
        peer_bgp,
        peer_nbr,
        &mut ctx,
        &mut confed_as_path,
    ) {
        return None;
    }

    let advertised_nh = if let Some(nh) = ctx.next_hop {
        nh
    } else if (is_ebgp && !is_intra_confed)
        || peer_nbr.next_hop_self
        || route_attrs.locally_originated
    {
        nbr.peer_ip
    } else {
        route_next_hop
    };
    ctx.next_hop = Some(advertised_nh);

    if let Some(dl) = &nbr.distribute_list_in
        && !distribute_list_permits(device_model, dl, prefix)
    {
        return None;
    }

    if !apply_neighbor_policy(
        device_model,
        nbr.import_policy.as_deref(),
        &nbr.import_policy_chain,
        &mut ctx,
    ) {
        return None;
    }

    let final_nh = ctx.next_hop.unwrap_or(advertised_nh);
    cached_igp_cost(local_rib, route_arena, final_nh, igp_cost_cache)?;

    let attrs = attr_cache.intern_owned(ctx.as_path, confed_as_path, ctx.communities);

    Some(ConvBgpRoute {
        prefix,
        next_hop: final_nh,
        is_ebgp: session_kind == BgpSessionKind::ExternalEbgp,
        weight: nbr.weight.unwrap_or(0),
        local_preference: ctx.local_preference,
        origin: ctx.origin.unwrap_or(route_attrs.origin),
        med: ctx.metric,
        tag: ctx.tag,
        origin_router_id: if reflected {
            route_origin_router_id
        } else {
            peer_router_id
        },
        peer_ip: nbr.peer_ip,
        locally_originated: false,
        attrs,
    })
}

const fn prefix_is_more_specific(candidate: IpPrefix, aggregate: IpPrefix) -> bool {
    match (candidate, aggregate) {
        (IpPrefix::V4(c), IpPrefix::V4(a)) => {
            c.prefix_len() > a.prefix_len() && a.canonical().contains(c.canonical().addr())
        }
        (IpPrefix::V6(c), IpPrefix::V6(a)) => {
            c.prefix_len() > a.prefix_len() && a.canonical().contains(c.canonical().addr())
        }
        _ => false,
    }
}

#[allow(clippy::too_many_arguments)]
fn redistribute_rib_route_to_bgp(
    config: &NeutralConfig,
    prefix: IpPrefix,
    metric: u32,
    tag: Option<u32>,
    policy_name: Option<&str>,
    local_rid: Ipv4Addr,
    self_ip: IpAddr,
    attr_cache: &mut BgpAttrCache,
) -> Option<ConvBgpRoute> {
    let Some(pol_name) = policy_name else {
        return Some(ConvBgpRoute {
            prefix,
            next_hop: self_ip,
            is_ebgp: false,
            weight: LOCAL_BGP_WEIGHT,
            local_preference: DEFAULT_BGP_LOCAL_PREFERENCE,
            origin: BgpOrigin::Incomplete,
            med: metric,
            tag,
            origin_router_id: local_rid,
            peer_ip: self_ip,
            locally_originated: true,
            attrs: attr_cache.empty_attrs.clone(),
        });
    };
    let pol = config.route_policies.get(pol_name)?;
    let mut ctx = RoutePolicyContext {
        prefix,
        local_preference: DEFAULT_BGP_LOCAL_PREFERENCE,
        metric,
        as_path: Vec::new(),
        communities: BTreeSet::new(),
        next_hop: None,
        origin: Some(BgpOrigin::Incomplete),
        tag,
    };
    if !evaluate_route_policy_full(
        pol,
        &mut ctx,
        &config.prefix_lists,
        &config.community_lists,
        &config.as_path_lists,
        &config.ipv4_acls,
        &config.route_policies,
    ) {
        return None;
    }
    let attrs = attr_cache.intern_owned(ctx.as_path, Vec::new(), ctx.communities);
    Some(ConvBgpRoute {
        prefix,
        next_hop: ctx.next_hop.unwrap_or(self_ip),
        is_ebgp: false,
        weight: LOCAL_BGP_WEIGHT,
        local_preference: ctx.local_preference,
        origin: ctx.origin.unwrap_or(BgpOrigin::Incomplete),
        med: ctx.metric,
        tag: ctx.tag,
        origin_router_id: local_rid,
        peer_ip: self_ip,
        locally_originated: true,
        attrs,
    })
}

fn collect_local_bgp_originations(
    config: &NeutralConfig,
    bgp: &BgpProcess,
    local_rid: Ipv4Addr,
    vrf_rib: &PackedVrfRib,
    route_arena: &RouteArena,
    attr_cache: &mut BgpAttrCache,
    candidates: &mut FxHashMap<IpPrefix, Vec<ConvBgpRoute>>,
) {
    let self_ip = IpAddr::V4(local_rid);

    for &net in &bgp.networks {
        let canonical = canonical_prefix(net);
        if !vrf_rib.lookup_prefix(canonical, route_arena).is_empty() {
            candidates.entry(canonical).or_default().push(ConvBgpRoute {
                prefix: canonical,
                next_hop: self_ip,
                is_ebgp: false,
                weight: LOCAL_BGP_WEIGHT,
                local_preference: DEFAULT_BGP_LOCAL_PREFERENCE,
                origin: BgpOrigin::Igp,
                med: 0,
                tag: None,
                origin_router_id: local_rid,
                peer_ip: self_ip,
                locally_originated: true,
                attrs: attr_cache.empty_attrs.clone(),
            });
        }
    }

    if !bgp.redistribute_connected && !bgp.redistribute_static && !bgp.redistribute_ospf {
        return;
    }

    for entry in vrf_rib.iter() {
        let (enabled, policy_name) = match entry.protocol() {
            RouteProtocol::Connected => (
                bgp.redistribute_connected,
                bgp.redistribute_connected_policy.as_deref(),
            ),
            RouteProtocol::Static => (
                bgp.redistribute_static,
                bgp.redistribute_static_policy.as_deref(),
            ),
            RouteProtocol::Ospf
            | RouteProtocol::OspfInterArea
            | RouteProtocol::OspfE1
            | RouteProtocol::OspfE2 => (
                bgp.redistribute_ospf,
                bgp.redistribute_ospf_policy.as_deref(),
            ),
            RouteProtocol::IsisL1
            | RouteProtocol::IsisL2
            | RouteProtocol::EigrpInternal
            | RouteProtocol::EigrpExternal
            | RouteProtocol::Rip
            | RouteProtocol::Ebgp
            | RouteProtocol::Ibgp
            | RouteProtocol::EvpnType5 => (false, None),
        };
        if !enabled {
            continue;
        }
        let Some(prefix) = route_arena.prefixes.get(entry.prefix) else {
            continue;
        };
        let (metric, tag) = vrf_rib.decode_metric_tag(*entry);
        if let Some(conv) = redistribute_rib_route_to_bgp(
            config,
            prefix,
            metric,
            tag,
            policy_name,
            local_rid,
            self_ip,
            attr_cache,
        ) {
            candidates.entry(prefix).or_default().push(conv);
        }
    }
}

/// Deterministic BGP best-path comparator (`Ordering::Less` means `a` is preferred over `b`).
///
/// Order:
/// 1. Locally originated preferred over learned (prevents self-override)
/// 2. Highest `weight` (Cisco/EOS highest-priority tie-breaker)
/// 3. Highest `local_preference`
/// 4. Shortest `as_path.len()`
/// 5. Lowest `origin` (`Igp < Egp < Incomplete`)
/// 6. Lowest `med`
/// 7. eBGP preferred over iBGP
/// 8. Lowest IGP cost to `next_hop`
/// 9. Lowest `origin_router_id`
/// 10. Lowest `peer_ip`
fn compare_bgp_best_path_cached(
    a: &ConvBgpRoute,
    b: &ConvBgpRoute,
    igp_cost_cache: &FxHashMap<IpAddr, Option<u32>>,
) -> std::cmp::Ordering {
    b.locally_originated
        .cmp(&a.locally_originated)
        .then_with(|| b.weight.cmp(&a.weight))
        .then_with(|| b.local_preference.cmp(&a.local_preference))
        .then_with(|| a.as_path().len().cmp(&b.as_path().len()))
        .then_with(|| a.origin.cmp(&b.origin))
        .then_with(|| a.med.cmp(&b.med))
        .then_with(|| b.is_ebgp.cmp(&a.is_ebgp))
        .then_with(|| {
            let ca = igp_cost_cache
                .get(&a.next_hop)
                .copied()
                .flatten()
                .unwrap_or(u32::MAX);
            let cb = igp_cost_cache
                .get(&b.next_hop)
                .copied()
                .flatten()
                .unwrap_or(u32::MAX);
            ca.cmp(&cb)
        })
        .then_with(|| a.origin_router_id.cmp(&b.origin_router_id))
        .then_with(|| a.peer_ip.cmp(&b.peer_ip))
}

/// Zero-unpack longest-prefix match over a [`PackedVrfRib`] backed by [`RouteArena`].
fn longest_prefix_match_packed<'a>(
    packed: &'a PackedVrfRib,
    route_arena: &RouteArena,
    ip: IpAddr,
) -> Option<(IpPrefix, &'a [PackedRibEntry])> {
    if packed.is_empty() {
        return None;
    }
    match ip {
        IpAddr::V4(v4) => {
            let ip_bits = v4.to_bits();
            for len in (0..=32u8).rev() {
                let net_bits = if len == 0 {
                    0
                } else {
                    ip_bits & (!0u32 << (32 - len))
                };
                let prefix = IpPrefix::V4(
                    Ipv4Prefix::new(Ipv4Addr::from_bits(net_bits), len)
                        .unwrap_or_else(|_| unreachable!()),
                );
                let hits = packed.lookup_prefix(prefix, route_arena);
                if !hits.is_empty() {
                    return Some((prefix, hits));
                }
            }
        }
        IpAddr::V6(v6) => {
            let ip_bits = v6.to_bits();
            for len in (0..=128u8).rev() {
                let net_bits = if len == 0 {
                    0
                } else {
                    ip_bits & (!0u128 << (128 - len))
                };
                let prefix = IpPrefix::V6(
                    Ipv6Prefix::new(Ipv6Addr::from_bits(net_bits), len)
                        .unwrap_or_else(|_| unreachable!()),
                );
                let hits = packed.lookup_prefix(prefix, route_arena);
                if !hits.is_empty() {
                    return Some((prefix, hits));
                }
            }
        }
    }
    None
}

/// Resolves multi-hop recursive IGP reachability and cumulative metric to `ip`
/// directly over [`PackedVrfRib`] + [`RouteArena`] with cycle detection and
/// [`MAX_RECURSION_DEPTH`] guard (zero heap allocations, zero unpacking).
fn resolve_igp_next_hop_cost_packed(
    packed: &PackedVrfRib,
    route_arena: &RouteArena,
    ip: IpAddr,
    depth: usize,
    visited: &mut [IpPrefix; MAX_RECURSION_DEPTH + 2],
    visited_len: usize,
) -> Option<u32> {
    if depth > MAX_RECURSION_DEPTH {
        return None;
    }
    let (matched_prefix, entries) = longest_prefix_match_packed(packed, route_arena, ip)?;
    if visited[..visited_len].contains(&matched_prefix) {
        return None;
    }
    visited[visited_len] = matched_prefix;
    let mut best_cost: Option<u32> = None;
    for entry in entries {
        let (metric, _tag) = packed.decode_metric_tag(*entry);
        let Some(nhs) = route_arena.next_hop_groups.get(entry.nh_group) else {
            continue;
        };
        for &nh in nhs {
            let cost = match nh {
                CompactNextHop::Connected { .. }
                | CompactNextHop::Forward { .. }
                | CompactNextHop::NextVrf { .. } => Some(metric),
                CompactNextHop::Discard => None,
                CompactNextHop::Ip { neighbor } => packed
                    .neighbors()
                    .get(usize::from(neighbor.0))
                    .and_then(|&address| {
                        resolve_igp_next_hop_cost_packed(
                            packed,
                            route_arena,
                            address,
                            depth + 1,
                            visited,
                            visited_len + 1,
                        )
                        .map(|sub| metric.saturating_add(sub))
                    }),
            };
            if let Some(c) = cost {
                best_cost = Some(best_cost.map_or(c, |prev| prev.min(c)));
            }
        }
    }
    best_cost
}

fn cached_igp_cost(
    rib: Option<&PackedVrfRib>,
    route_arena: &RouteArena,
    ip: IpAddr,
    cache: &mut FxHashMap<IpAddr, Option<u32>>,
) -> Option<u32> {
    if let Some(&cached) = cache.get(&ip) {
        return cached;
    }
    let cost = rib.and_then(|packed_rib| {
        let dummy = IpPrefix::V4(
            Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0).unwrap_or_else(|_| unreachable!()),
        );
        let mut visited = [dummy; MAX_RECURSION_DEPTH + 2];
        resolve_igp_next_hop_cost_packed(packed_rib, route_arena, ip, 0, &mut visited, 0)
    });
    cache.insert(ip, cost);
    cost
}

fn is_ip_reachable_in_rib(
    rib: Option<&PackedVrfRib>,
    route_arena: &RouteArena,
    ip: IpAddr,
) -> bool {
    let Some(packed_rib) = rib else {
        return false;
    };
    let dummy =
        IpPrefix::V4(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0).unwrap_or_else(|_| unreachable!()));
    let mut visited = [dummy; MAX_RECURSION_DEPTH + 2];
    resolve_igp_next_hop_cost_packed(packed_rib, route_arena, ip, 0, &mut visited, 0).is_some()
}

#[allow(clippy::too_many_arguments)]
fn bgp_session_reachable(
    vrf: &str,
    local_ip: IpAddr,
    local_nbr: &BgpNeighbor,
    peer_nbr: &BgpNeighbor,
    is_ebgp: bool,
    local_rib: Option<&PackedVrfRib>,
    peer_rib: Option<&PackedVrfRib>,
    route_arena: &RouteArena,
    direct_l3_pairs: &DirectL3Pairs,
    igp_cost_cache: &mut FxHashMap<IpAddr, Option<u32>>,
) -> bool {
    let direct = direct_l3_pairs
        .get(&(local_ip, local_nbr.peer_ip))
        .is_some_and(|vrfs| vrfs.iter().any(|v| v == vrf));
    if direct {
        return true;
    }
    if is_ebgp {
        let local_multihop = local_nbr.ebgp_multihop.unwrap_or(1) > 1;
        let peer_multihop = peer_nbr.ebgp_multihop.unwrap_or(1) > 1;
        if !local_multihop || !peer_multihop {
            return false;
        }
    }
    cached_igp_cost(local_rib, route_arena, local_nbr.peer_ip, igp_cost_cache).is_some()
        && is_ip_reachable_in_rib(peer_rib, route_arena, local_ip)
}

fn resolve_egress_iface_packed<'a>(
    packed: &'a PackedVrfRib,
    route_arena: &RouteArena,
    ip: IpAddr,
    depth: usize,
    visited: &mut [IpPrefix; MAX_RECURSION_DEPTH + 2],
    visited_len: usize,
) -> Option<&'a str> {
    if depth > MAX_RECURSION_DEPTH {
        return None;
    }
    let (matched_prefix, entries) = longest_prefix_match_packed(packed, route_arena, ip)?;
    if visited[..visited_len].contains(&matched_prefix) {
        return None;
    }
    visited[visited_len] = matched_prefix;
    let first_entry = entries.first()?;
    let nhs = route_arena.next_hop_groups.get(first_entry.nh_group)?;
    for &nh in nhs {
        match nh {
            CompactNextHop::Connected { iface } | CompactNextHop::Forward { iface, .. } => {
                if let Some(name) = packed.ifaces().get(usize::from(iface.0)) {
                    return Some(name.as_str());
                }
            }
            CompactNextHop::Ip { neighbor } => {
                if let Some(&addr) = packed.neighbors().get(usize::from(neighbor.0))
                    && let Some(name) = resolve_egress_iface_packed(
                        packed,
                        route_arena,
                        addr,
                        depth + 1,
                        visited,
                        visited_len + 1,
                    )
                {
                    return Some(name);
                }
            }
            CompactNextHop::Discard | CompactNextHop::NextVrf { .. } => {}
        }
    }
    None
}

fn resolve_local_bgp_ip_packed(
    config: &NeutralConfig,
    vrf: &str,
    nbr: &BgpNeighbor,
    local_rib: Option<&PackedVrfRib>,
    route_arena: &RouteArena,
) -> Option<IpAddr> {
    if let Some(ip) = nbr.local_address {
        return Some(ip);
    }
    if let Some(src_iface) = &nbr.update_source
        && let Some(iface) = config.interfaces.get(src_iface)
        && iface.enabled
    {
        return match nbr.peer_ip {
            IpAddr::V4(_) => iface.ipv4_addresses.first().map(|p| IpAddr::V4(p.addr())),
            IpAddr::V6(_) => iface.ipv6_addresses.first().map(|p| IpAddr::V6(p.addr())),
        };
    }

    for iface in config.interfaces.values() {
        if !iface.enabled || iface.vrf.as_deref().unwrap_or(DEFAULT_VRF) != vrf {
            continue;
        }
        match nbr.peer_ip {
            IpAddr::V4(peer_v4) => {
                for p in &iface.ipv4_addresses {
                    if p.canonical().contains(peer_v4) {
                        return Some(IpAddr::V4(p.addr()));
                    }
                }
            }
            IpAddr::V6(peer_v6) => {
                for p in &iface.ipv6_addresses {
                    if p.canonical().contains(peer_v6) {
                        return Some(IpAddr::V6(p.addr()));
                    }
                }
            }
        }
    }

    if let Some(packed) = local_rib {
        let dummy = IpPrefix::V4(
            Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0).unwrap_or_else(|_| unreachable!()),
        );
        let mut visited = [dummy; MAX_RECURSION_DEPTH + 2];
        if let Some(name) =
            resolve_egress_iface_packed(packed, route_arena, nbr.peer_ip, 0, &mut visited, 0)
            && let Some(iface) = config.interfaces.get(name)
        {
            return match nbr.peer_ip {
                IpAddr::V4(_) => iface.ipv4_addresses.first().map(|p| IpAddr::V4(p.addr())),
                IpAddr::V6(_) => iface.ipv6_addresses.first().map(|p| IpAddr::V6(p.addr())),
            };
        }
    }

    None
}

/// Resolves the local source IP used by `config` to peer with `nbr` in `vrf`.
pub fn resolve_local_bgp_ip(
    config: &NeutralConfig,
    vrf: &str,
    nbr: &BgpNeighbor,
    local_rib: Option<&VrfRib>,
) -> Option<IpAddr> {
    if let Some(ip) = nbr.local_address {
        return Some(ip);
    }
    if let Some(src_iface) = &nbr.update_source
        && let Some(iface) = config.interfaces.get(src_iface)
        && iface.enabled
    {
        return match nbr.peer_ip {
            IpAddr::V4(_) => iface.ipv4_addresses.first().map(|p| IpAddr::V4(p.addr())),
            IpAddr::V6(_) => iface.ipv6_addresses.first().map(|p| IpAddr::V6(p.addr())),
        };
    }

    // Check for an interface in the same subnet as peer_ip.
    for iface in config.interfaces.values() {
        if !iface.enabled || iface.vrf.as_deref().unwrap_or(DEFAULT_VRF) != vrf {
            continue;
        }
        match nbr.peer_ip {
            IpAddr::V4(peer_v4) => {
                for p in &iface.ipv4_addresses {
                    if p.canonical().contains(peer_v4) {
                        return Some(IpAddr::V4(p.addr()));
                    }
                }
            }
            IpAddr::V6(peer_v6) => {
                for p in &iface.ipv6_addresses {
                    if p.canonical().contains(peer_v6) {
                        return Some(IpAddr::V6(p.addr()));
                    }
                }
            }
        }
    }

    // Fallback: egress interface of the best route to peer_ip.
    if let Some(rib) = local_rib
        && let Some((_prefix, routes)) = rib.longest_prefix_match(nbr.peer_ip)
        && let Some(first_route) = routes.first()
    {
        for resolved in rib.resolve_route(first_route) {
            let egress_name = match resolved {
                crate::rib::ResolvedNextHop::Forward { egress_iface, .. } => Some(egress_iface),
                crate::rib::ResolvedNextHop::DeliverToSubnet { iface } => Some(iface),
                _ => None,
            };
            if let Some(name) = egress_name
                && let Some(iface) = config.interfaces.get(&name)
            {
                return match nbr.peer_ip {
                    IpAddr::V4(_) => iface.ipv4_addresses.first().map(|p| IpAddr::V4(p.addr())),
                    IpAddr::V6(_) => iface.ipv6_addresses.first().map(|p| IpAddr::V6(p.addr())),
                };
            }
        }
    }

    None
}

/// Computes the effective BGP router ID (explicit `router_id` or highest IPv4 interface address).
#[must_use]
pub fn effective_bgp_router_id(config: &NeutralConfig, bgp: &BgpProcess) -> Ipv4Addr {
    if let Some(rid) = bgp.router_id {
        return rid;
    }
    config
        .interfaces
        .values()
        .filter(|i| i.enabled)
        .flat_map(|i| i.ipv4_addresses.iter().map(|p| p.addr()))
        .max()
        .unwrap_or(Ipv4Addr::UNSPECIFIED)
}

#[allow(clippy::too_many_arguments)]
fn collect_dynamic_rib_routes(
    device_name: &str,
    config: &NeutralConfig,
    ospf_ctx: Option<&OspfContext>,
    ospf_state: Option<&OspfState>,
    isis_tables: &IsisTables,
    bgp_loc_tables: &PackedBgpTableMap,
    bgp_mp_overrides: &PackedBgpTableMap,
    route_arena: &RouteArena,
) -> BTreeMap<String, Vec<RibRoute>> {
    let mut dynamic_by_vrf: BTreeMap<String, Vec<RibRoute>> = BTreeMap::new();

    if let (Some(ctx), Some(state)) = (ospf_ctx, ospf_state) {
        append_ospf_rib_routes(device_name, ctx, state, &mut dynamic_by_vrf);
    }

    append_isis_rib_routes(device_name, isis_tables, &mut dynamic_by_vrf);

    let lower = (device_name.to_string(), String::new());
    for ((_, vrf), loc_table) in bgp_loc_tables
        .range(lower..)
        .take_while(|((node, _), _)| node == device_name)
    {
        let vrf_mp_overrides = bgp_mp_overrides.get(&(device_name.to_string(), vrf.clone()));
        let bucket = dynamic_by_vrf.entry(vrf.clone()).or_default();
        for entry in loc_table.entries().iter() {
            let (src_table, slice) = vrf_mp_overrides
                .and_then(|t| {
                    let s = t.lookup_prefix_id(entry.prefix);
                    (!s.is_empty()).then_some((t, s))
                })
                .unwrap_or_else(|| (loc_table, std::slice::from_ref(entry)));
            for &e in slice {
                let Some(prefix) = route_arena.prefixes.get(e.prefix) else {
                    continue;
                };
                let Some(attrs) = route_arena.path_attrs.get(e.attr) else {
                    continue;
                };
                if attrs.locally_originated {
                    // Install Cisco IOS / Batfish Null0 discard route for active BGP aggregates.
                    let is_aggregate = config.bgp_processes.iter().any(|p| {
                        p.vrf == *vrf
                            && p.aggregates
                                .iter()
                                .any(|agg| canonical_prefix(agg.prefix) == prefix)
                    });
                    if is_aggregate {
                        bucket.push(RibRoute {
                            prefix,
                            protocol: RouteProtocol::Ibgp,
                            admin_distance: IBGP_ADMIN_DISTANCE,
                            metric: 0,
                            next_hop: RibNextHop::Discard,
                            tag: attrs.tag,
                        });
                    }
                    continue;
                }
                let Some(next_hop) = src_table.next_hop_for(e) else {
                    continue;
                };
                bucket.push(RibRoute {
                    prefix,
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
                    next_hop: RibNextHop::Ip { address: next_hop },
                    tag: attrs.tag,
                });
            }
        }
    }

    dynamic_by_vrf
}
