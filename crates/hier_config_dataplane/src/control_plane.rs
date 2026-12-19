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
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};

use hier_config_ir::routing::evaluate_redistribution_policy_with_interface;
use hier_config_ir::{
    BgpNeighbor, BgpOrigin, BgpProcess, CrossVrfRouteProvenance, DEFAULT_VRF, IpPrefix, Ipv4Prefix,
    Ipv6Prefix, IsisLevel, NeutralConfig, RoutePolicy, RoutePolicyAction, RoutePolicyContext,
    StaticRouteNextHop, SwitchportMode, TrackKind, acl_matches_route_prefix, evaluate_policy_chain,
    evaluate_route_policy_full, evaluate_route_policy_full_with_interface, is_private_as,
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
    BorrowedOspfNextHop, OspfContext, OspfState, append_ospf_rib_routes, for_each_device_ospf_vrf,
    step_ospf_state_in_place,
};
use crate::rib::{
    CONNECTED_ADMIN_DISTANCE, DEFAULT_STATIC_ADMIN_DISTANCE, EBGP_ADMIN_DISTANCE,
    IBGP_ADMIN_DISTANCE, ISIS_ADMIN_DISTANCE, MAX_RECURSION_DEPTH, OSPF_ADMIN_DISTANCE, RibNextHop,
    RibRoute, RouteProtocol, TrackEvaluator, VrfRib, canonical_prefix,
    compute_device_ribs_with_dynamic_and_tracks, compute_device_ribs_with_tracks,
    compute_host_ribs, prefix_contains,
};
use crate::route_arena::{
    BgpPathAttrs, CompactNextHop, IfaceOrdinal, NeighborSlot, PackedBgpEntry, PackedBgpTable,
    PackedRibEntry, PackedVrfRib, PathAttrId, RouteArena, SharedRibCache, VrfId,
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

/// Converged BGP Loc-RIB snapshot returned by [`converge_bgp_with_seed`] to verify
/// control-plane convergence determinism under seeded candidate/neighbor permutations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeededConvergenceResult {
    /// Convergence report.
    pub report: DataplaneReport,
    /// Converged BGP Loc-RIBs keyed by `(device_name, vrf)`.
    pub bgp_ribs: BTreeMap<(String, String), BTreeMap<IpPrefix, BgpRoute>>,
    /// Converged BGP multipath ECMP overrides keyed by `(device_name, vrf)`.
    pub bgp_multipath_ribs: BTreeMap<(String, String), BTreeMap<IpPrefix, Vec<BgpRoute>>>,
}

/// Runs full control-plane convergence while deterministically permuting BGP
/// neighbor evaluation and candidate arrival orders using `seed`.
#[must_use]
pub fn converge_bgp_with_seed(
    snapshot: &NetworkSnapshot,
    topology: &SynthesizedTopology,
    max_iterations: usize,
    seed: u64,
) -> SeededConvergenceResult {
    let tracks = TrackEvaluator::new();
    let out = converge_control_plane_with_tracks_and_opts_seeded(
        snapshot,
        topology,
        max_iterations,
        &tracks,
        false,
        Some(seed),
    );
    let mut bgp_ribs = BTreeMap::new();
    for (node, vrfs) in &out.packed_bgp_loc {
        for (vrf, table) in vrfs {
            bgp_ribs.insert(
                (node.clone(), vrf.clone()),
                table.to_bgp_loc_rib(&out.route_arena),
            );
        }
    }
    let mut bgp_multipath_ribs = BTreeMap::new();
    for (node, vrfs) in &out.packed_bgp_multipath_overrides {
        for (vrf, table) in vrfs {
            bgp_multipath_ribs.insert(
                (node.clone(), vrf.clone()),
                table.to_bgp_multi_rib(&out.route_arena),
            );
        }
    }
    SeededConvergenceResult {
        report: out.report,
        bgp_ribs,
        bgp_multipath_ribs,
    }
}

const fn splitmix64_next(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

fn deterministic_shuffle<T>(items: &mut [T], seed: u64) {
    if items.len() <= 1 {
        return;
    }
    let mut state = seed;
    for i in (1..items.len()).rev() {
        let j = usize::try_from(splitmix64_next(&mut state) % (i as u64 + 1)).unwrap_or(0);
        items.swap(i, j);
    }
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
    pub aggregator: Option<hier_config_ir::BgpAggregator>,
    pub color: Option<u32>,
    pub color2: Option<u32>,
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
                aggregator: None,
                color: None,
                color2: None,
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

    fn intern_full(
        &mut self,
        as_path: Vec<u32>,
        confed_as_path: Vec<u32>,
        communities: Arc<BTreeSet<String>>,
        aggregator: Option<hier_config_ir::BgpAggregator>,
        color: Option<u32>,
        color2: Option<u32>,
    ) -> SharedBgpAttrsHandle {
        let paths_empty = as_path.is_empty() && confed_as_path.is_empty() && communities.is_empty();
        let extras_empty = aggregator.is_none() && color.is_none() && color2.is_none();
        if paths_empty && extras_empty {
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
            aggregator,
            color,
            color2,
        }));
        if let Some(existing) = self.interned.get(&handle) {
            return existing.clone();
        }
        self.interned.insert(handle.clone());
        handle
    }

    fn intern_owned_full(
        &mut self,
        as_path: Vec<u32>,
        confed_as_path: Vec<u32>,
        communities: BTreeSet<String>,
        aggregator: Option<hier_config_ir::BgpAggregator>,
        color: Option<u32>,
        color2: Option<u32>,
    ) -> SharedBgpAttrsHandle {
        let paths_empty = as_path.is_empty() && confed_as_path.is_empty() && communities.is_empty();
        let extras_empty = aggregator.is_none() && color.is_none() && color2.is_none();
        if paths_empty && extras_empty {
            return self.empty_attrs.clone();
        }
        let comm = if communities.is_empty() {
            Arc::clone(&self.empty_communities)
        } else {
            Arc::new(communities)
        };
        self.intern_full(as_path, confed_as_path, comm, aggregator, color, color2)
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

    pub(crate) fn to_bgp_route(&self) -> BgpRoute {
        BgpRoute {
            prefix: self.prefix,
            next_hop: self.next_hop,
            is_ebgp: self.is_ebgp,
            weight: self.weight,
            local_preference: self.local_preference,
            as_path: self.attrs.as_path.to_vec(),
            confed_as_path: self.attrs.confed_as_path.to_vec(),
            origin: self.origin,
            med: self.med,
            communities: (*self.attrs.communities).clone(),
            tag: self.tag,
            origin_router_id: self.origin_router_id,
            peer_ip: self.peer_ip,
            locally_originated: self.locally_originated,
            aggregator: self.attrs.aggregator,
            color: self.attrs.color,
            color2: self.attrs.color2,
        }
    }
}

fn bgp_table_get<'a>(
    map: &'a PackedBgpTableMap,
    node: &str,
    vrf: &str,
) -> Option<&'a PackedBgpTable> {
    map.get(node).and_then(|m| m.get(vrf))
}

fn bgp_table_insert(map: &mut PackedBgpTableMap, node: String, vrf: String, table: PackedBgpTable) {
    if table.is_empty() {
        bgp_table_remove(map, &node, &vrf);
    } else {
        map.entry(node).or_default().insert(vrf, table);
    }
}

fn bgp_table_remove(map: &mut PackedBgpTableMap, node: &str, vrf: &str) {
    if let Some(vrfs) = map.get_mut(node) {
        vrfs.remove(vrf);
        if vrfs.is_empty() {
            map.remove(node);
        }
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

pub(crate) type PackedRibMap = BTreeMap<String, BTreeMap<String, PackedVrfRib>>;

/// Bounded device batch size for parallel `VrfRib` compute-and-pack so transient unpacked
/// RIB memory stays `O(RIB_CHUNK_SIZE)` instead of `O(num_devices)`.
const RIB_CHUNK_SIZE: usize = 256;

/// Bounded BGP process batch size for parallel Jacobi evaluation so transient unpacked
/// `BgpProcessOutcome` memory stays `O(BGP_CHUNK_SIZE)` instead of `O(num_devices)`.
const BGP_CHUNK_SIZE: usize = 64;

type PackedBgpTableMap = BTreeMap<String, BTreeMap<String, PackedBgpTable>>;

#[allow(dead_code)]
struct ActiveProtocolFlags<'a> {
    mask: u8,
    leaking_devices: BTreeSet<&'a str>,
    tracked_route_devices: BTreeSet<&'a str>,
    ospf_dynamic_devices: BTreeSet<&'a str>,
    isis_devices: BTreeSet<&'a str>,
    isis_redist_devices: BTreeSet<&'a str>,
    evpn_devices: BTreeSet<&'a str>,
    evpn_l3_devices: BTreeSet<&'a str>,
    eigrp_devices: BTreeSet<&'a str>,
    eigrp_redist_devices: BTreeSet<&'a str>,
    rip_devices: BTreeSet<&'a str>,
    rip_redist_devices: BTreeSet<&'a str>,
    ospfv3_devices: BTreeSet<&'a str>,
    ospfv3_redist_devices: BTreeSet<&'a str>,
    bgp_v6_devices: BTreeSet<&'a str>,
    bgp_v6_redist_devices: BTreeSet<&'a str>,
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
            isis_redist_devices: BTreeSet::new(),
            evpn_devices: BTreeSet::new(),
            evpn_l3_devices: BTreeSet::new(),
            eigrp_devices: BTreeSet::new(),
            eigrp_redist_devices: BTreeSet::new(),
            rip_devices: BTreeSet::new(),
            rip_redist_devices: BTreeSet::new(),
            ospfv3_devices: BTreeSet::new(),
            ospfv3_redist_devices: BTreeSet::new(),
            bgp_v6_devices: BTreeSet::new(),
            bgp_v6_redist_devices: BTreeSet::new(),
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
            flags.record_device(name.as_str(), d, any_bgp_v6);
        }
        flags
    }

    fn record_device(
        &mut self,
        dev_name: &'a str,
        device: &hier_config_ir::DeviceConfig,
        any_bgp_v6: bool,
    ) {
        self.record_igp_protocols(dev_name, &device.neutral);
        self.record_bgp_and_overlay_protocols(dev_name, device, any_bgp_v6);
    }

    fn record_igp_protocols(&mut self, dev_name: &'a str, model: &NeutralConfig) {
        if !model.routing.ospf_processes.is_empty() {
            self.mask |= Self::OSPF;
            let has_dyn = model.routing.ospf_processes.iter().any(|p| {
                p.redistribute_connected
                    || p.redistribute_static
                    || p.advanced.as_deref().is_some_and(|a| {
                        a.redistribute_policies.values().any(|rp| rp.enabled)
                            || a.redistribute_eigrp.values().any(|rp| rp.enabled)
                            || a.default_information_originate.is_some()
                    })
            });
            if has_dyn {
                self.ospf_dynamic_devices.insert(dev_name);
            }
        }
        if !model.routing.isis_processes.is_empty() {
            self.mask |= Self::ISIS;
            self.isis_devices.insert(dev_name);
            if model
                .routing
                .isis_processes
                .iter()
                .any(|p| p.net_address.is_some() && p.has_redistribution())
            {
                self.isis_redist_devices.insert(dev_name);
            }
        }
        if !model.routing.eigrp_processes.is_empty() {
            self.mask |= Self::EIGRP;
            self.eigrp_devices.insert(dev_name);
            if model.routing.eigrp_processes.iter().any(|p| {
                p.redistribute_connected
                    || p.redistribute_static
                    || p.redistribute_bgp
                    || p.redistribute_ospf
            }) {
                self.eigrp_redist_devices.insert(dev_name);
            }
        }
        if !model.routing.rip_processes.is_empty() {
            self.mask |= Self::RIP;
            self.rip_devices.insert(dev_name);
            if model
                .routing
                .rip_processes
                .iter()
                .any(|p| p.redistribute_connected || p.redistribute_static)
            {
                self.rip_redist_devices.insert(dev_name);
            }
        }
    }

    fn record_bgp_and_overlay_protocols(
        &mut self,
        dev_name: &'a str,
        device: &hier_config_ir::DeviceConfig,
        any_bgp_v6: bool,
    ) {
        let model = &device.neutral;
        if !model.routing.bgp_processes.is_empty() {
            self.mask |= Self::BGP;
            if any_bgp_v6
                && model
                    .routing
                    .bgp_processes
                    .iter()
                    .any(|p| p.ipv6_unicast.as_ref().is_some_and(|v6| !v6.is_empty()))
            {
                self.bgp_v6_devices.insert(dev_name);
                if model.routing.bgp_processes.iter().any(|p| {
                    p.ipv6_unicast.as_ref().is_some_and(|v6| {
                        !v6.networks.is_empty()
                            || v6.redistribute_connected
                            || v6.redistribute_static
                    })
                }) {
                    self.bgp_v6_redist_devices.insert(dev_name);
                }
            }
        }
        let synth_l3vpn = crate::evpn::has_synthesized_l3vpn(model);
        let has_evpn_t2 = model
            .overlays
            .as_deref()
            .is_some_and(|o| !o.local_evpn_type2_routes.is_empty());
        if !model.vxlan_vnis().is_none_or(BTreeMap::is_empty) || has_evpn_t2 || synth_l3vpn {
            if !model.vxlan_vnis().is_none_or(BTreeMap::is_empty) || synth_l3vpn {
                self.mask |= Self::EVPN;
                if synth_l3vpn
                    || model
                        .vxlan_vnis()
                        .is_some_and(|m| m.values().any(|cfg| cfg.is_l3 && cfg.vrf.is_some()))
                {
                    self.evpn_l3_devices.insert(dev_name);
                }
            }
            self.evpn_devices.insert(dev_name);
        }
        if !model.routing.ospfv3_processes.is_empty()
            || model.interfaces.values().any(|i| i.ospfv3().is_some())
        {
            self.ospfv3_devices.insert(dev_name);
            if model
                .routing
                .ospfv3_processes
                .iter()
                .any(|p| p.redistribute_connected || p.redistribute_static)
            {
                self.ospfv3_redist_devices.insert(dev_name);
            }
        }
        if has_vrf_leaking(device) {
            self.leaking_devices.insert(dev_name);
        }
        if !model.routing.static_routes.is_empty()
            && model
                .routing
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
    let mut shared_count_cache: FxHashMap<usize, usize> = FxHashMap::default();
    let count_entry = |entry: &PackedRibEntry| -> usize {
        route_arena
            .next_hop_groups
            .get(entry.nh_group)
            .map_or(0, <[CompactNextHop]>::len)
    };
    let mut total = 0usize;
    for vrfs in packed_ribs.values() {
        for packed in vrfs.values() {
            let shared = packed.shared_remote();
            let shared_rows = *shared_count_cache
                .entry(shared.as_ptr() as usize)
                .or_insert_with(|| shared.iter().map(count_entry).sum());
            let shadowed_rows: usize = packed
                .shadowed_remote()
                .iter()
                .map(|&pid| {
                    let start =
                        hier_config_simd::partition_point_u32_key_simd(shared, pid.0, |e| {
                            e.prefix.0
                        });
                    let mut sum = 0usize;
                    let mut i = start;
                    while i < shared.len() && shared[i].prefix == pid {
                        sum += count_entry(&shared[i]);
                        i += 1;
                    }
                    sum
                })
                .sum();
            let local_rows: usize = packed.local_entries().iter().map(count_entry).sum();
            total += shared_rows - shadowed_rows + local_rows;
        }
    }
    total
}

type PrePackedRib = (PackedVrfRib, u128, [Option<PackedRibEntry>; 4]);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct StubRemoteKey {
    ospf: crate::ospf_advanced::OspfStubProjectionKey,
    bgp_shared_ptr: usize,
}

struct StubRemoteTemplate {
    shared_remote: Arc<[PackedRibEntry]>,
    overflow: Box<[(u32, Option<u32>)]>,
    /// OSPF-only packed entries for prefixes where BGP beat OSPF in `shared_remote`,
    /// used when a sibling device filters a BGP prefix (e.g. AS-path loop prevention)
    /// and falls back to the underlying OSPF stub route.
    ospf_fallback: FxHashMap<crate::route_arena::PrefixId, PackedRibEntry>,
}

enum EvaluatedDeviceRibs {
    AlreadyInterned(BTreeMap<String, PackedVrfRib>),
    PrePacked(BTreeMap<String, PrePackedRib>),
    Direct(BTreeMap<String, DirectVrfRib>),
    Fallback(BTreeMap<String, VrfRib>),
}

struct DeviceApplyOutcome {
    device_name: String,
    updated_ribs: EvaluatedDeviceRibs,
    leak_update: Option<Vec<CrossVrfRouteProvenance>>,
    any_protocol_changed: bool,
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn evaluate_device_iteration(
    device_name: &str,
    device: &hier_config_ir::DeviceConfig,
    flags: &ActiveProtocolFlags<'_>,
    tracks: &TrackEvaluator,
    tables: &IterationTables<'_>,
    packed_ribs: &PackedRibMap,
    route_arena: &RouteArena,
    stub_templates: &FxHashMap<StubRemoteKey, StubRemoteTemplate>,
    prepack_readonly: bool,
) -> DeviceApplyOutcome {
    let model = &device.neutral;
    let any_protocol_changed = tables.protocol_changed_devices.contains(device_name);
    let has_leak = flags.leaking_devices.contains(device_name);
    let has_evpn_dev = flags.has_evpn() && tables.evpn_tables.contains_device(device_name);

    let has_custom_rib_policy = model_has_custom_rib_policy(model);
    let can_use_direct = !has_leak
        && !flags.tracked_route_devices.contains(device_name)
        && model
            .routing
            .static_routes
            .iter()
            .all(|r| r.track_id.is_none())
        && !has_evpn_dev
        && !has_custom_rib_policy;

    if can_use_direct {
        if !stub_templates.is_empty()
            && let Some(packed_vrfs) = try_build_device_stub_template_ribs(
                device_name,
                model,
                flags,
                tables,
                route_arena,
                stub_templates,
            )
        {
            return DeviceApplyOutcome {
                device_name: device_name.to_string(),
                updated_ribs: EvaluatedDeviceRibs::AlreadyInterned(packed_vrfs),
                leak_update: None,
                any_protocol_changed,
            };
        }
        let direct_ribs = build_device_direct_ribs(device_name, model, flags, tables, route_arena);
        let updated_ribs = if prepack_readonly {
            match try_pack_device_direct_vrfs_readonly(&direct_ribs, route_arena) {
                Some(packed_vrfs) => EvaluatedDeviceRibs::PrePacked(packed_vrfs),
                None => EvaluatedDeviceRibs::Direct(direct_ribs),
            }
        } else {
            EvaluatedDeviceRibs::Direct(direct_ribs)
        };
        return DeviceApplyOutcome {
            device_name: device_name.to_string(),
            updated_ribs,
            leak_update: None,
            any_protocol_changed,
        };
    }

    let mut dynamic_by_vrf = collect_dynamic_rib_routes(
        device_name,
        model,
        tables.topology,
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
    if has_evpn_dev {
        let packed_underlay = packed_ribs
            .get(device_name)
            .and_then(|m| m.get(DEFAULT_VRF));
        append_evpn_type5_rib_routes(
            device_name,
            tables.evpn_tables,
            packed_underlay,
            route_arena,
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
            device,
            &current_dev_ribs,
            &mut dynamic_by_vrf,
        ))
    } else {
        None
    };

    let updated_ribs = compute_device_ribs_with_dynamic_and_tracks(model, dynamic_by_vrf, tracks);
    DeviceApplyOutcome {
        device_name: device_name.to_string(),
        updated_ribs: EvaluatedDeviceRibs::Fallback(updated_ribs),
        leak_update,
        any_protocol_changed,
    }
}

struct IterationTables<'a> {
    iter: usize,
    topology: Option<&'a SynthesizedTopology>,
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
) -> Vec<(&'a str, &'a hier_config_ir::DeviceConfig)> {
    if tables.iter == 1 {
        return snapshot
            .devices()
            .iter()
            .map(|(name, dev)| (name.as_str(), dev))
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
    let mut devices: Vec<(&'a str, &'a hier_config_ir::DeviceConfig)> = candidate_names
        .into_iter()
        .filter_map(|name| {
            snapshot
                .devices()
                .get_key_value(name)
                .map(|(k, dev)| (k.as_str(), dev))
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

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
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

    let device_neutrals: Vec<(&str, &NeutralConfig)> =
        devices.iter().map(|(n, d)| (*n, &d.neutral)).collect();
    let stub_templates =
        precompute_stub_remote_templates(&device_neutrals, flags, tables, route_arena, rib_cache);

    for batch in devices.chunks(RIB_CHUNK_SIZE) {
        let workers = crate::parallel_worker_count(batch.len());
        let outcomes: Vec<DeviceApplyOutcome> = {
            let packed_ref: &PackedRibMap = packed_ribs;
            let arena_ref: &RouteArena = route_arena;
            let templates_ref: &FxHashMap<StubRemoteKey, StubRemoteTemplate> = &stub_templates;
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
                            templates_ref,
                            false,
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
                                            templates_ref,
                                            true,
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

            let new_packed_vrfs = match outcome.updated_ribs {
                EvaluatedDeviceRibs::AlreadyInterned(packed_vrfs) => packed_vrfs,
                EvaluatedDeviceRibs::PrePacked(prepacked) => {
                    let mut packed_vrfs = BTreeMap::new();
                    for (vrf, (mut packed, hash, samples)) in prepacked {
                        rib_cache.intern_rib_with_fingerprint(&mut packed, hash, samples);
                        packed_vrfs.insert(vrf, packed);
                    }
                    packed_vrfs
                }
                EvaluatedDeviceRibs::Direct(direct_vrfs) => {
                    let cache_opt = (snapshot.devices().len() >= 64).then_some(&mut *rib_cache);
                    pack_device_direct_vrfs_opt(direct_vrfs, route_arena, cache_opt)
                }
                EvaluatedDeviceRibs::Fallback(vrf_ribs) => {
                    pack_device_vrfs(&vrf_ribs, route_arena, rib_cache)
                }
            };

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

fn evaluate_initial_device_ribs(
    model: &NeutralConfig,
    tracks: &TrackEvaluator,
) -> EvaluatedDeviceRibs {
    if model
        .routing
        .static_routes
        .iter()
        .all(|r| r.track_id.is_none())
    {
        EvaluatedDeviceRibs::Direct(build_initial_device_direct_ribs(model))
    } else {
        EvaluatedDeviceRibs::Fallback(compute_device_ribs_with_tracks(model, tracks))
    }
}

pub(crate) fn compute_initial_packed_ribs(
    snapshot: &NetworkSnapshot,
    tracks: &TrackEvaluator,
) -> (RouteArena, SharedRibCache, PackedRibMap) {
    let mut route_arena = RouteArena::new();
    let mut rib_cache = SharedRibCache::new();
    let mut packed_ribs: PackedRibMap = BTreeMap::new();
    let devices: Vec<(&String, &NeutralConfig)> = snapshot
        .devices()
        .iter()
        .map(|(name, dev)| (name, &dev.neutral))
        .collect();

    let workers = crate::parallel_worker_count(devices.len());
    let mut pack_one = |device_name: String, device_ribs: EvaluatedDeviceRibs| {
        let packed_vrfs = match device_ribs {
            EvaluatedDeviceRibs::AlreadyInterned(packed) => packed,
            EvaluatedDeviceRibs::PrePacked(prepacked) => {
                let mut packed_vrfs = BTreeMap::new();
                for (vrf, (mut packed, hash, samples)) in prepacked {
                    rib_cache.intern_rib_with_fingerprint(&mut packed, hash, samples);
                    packed_vrfs.insert(vrf, packed);
                }
                packed_vrfs
            }
            EvaluatedDeviceRibs::Direct(direct_vrfs) => {
                let cache_opt = (snapshot.devices().len() >= 64).then_some(&mut rib_cache);
                pack_device_direct_vrfs_opt(direct_vrfs, &mut route_arena, cache_opt)
            }
            EvaluatedDeviceRibs::Fallback(vrf_ribs) => {
                pack_device_vrfs(&vrf_ribs, &mut route_arena, &mut rib_cache)
            }
        };
        packed_ribs.insert(device_name, packed_vrfs);
    };

    if workers <= 1 {
        for &(device_name, model) in &devices {
            pack_one(
                device_name.clone(),
                evaluate_initial_device_ribs(model, tracks),
            );
        }
    } else {
        const STREAM_BATCH: usize = 16;
        let next_idx = AtomicUsize::new(0);
        let devices_ref = devices.as_slice();
        std::thread::scope(|s| {
            let (tx, rx) = std::sync::mpsc::sync_channel::<Vec<(String, EvaluatedDeviceRibs)>>(
                workers.saturating_mul(2),
            );
            for _ in 0..workers {
                let tx_w = tx.clone();
                let next_ref = &next_idx;
                s.spawn(move || {
                    loop {
                        let start = next_ref.fetch_add(STREAM_BATCH, Ordering::Relaxed);
                        if start >= devices_ref.len() {
                            break;
                        }
                        let end = (start + STREAM_BATCH).min(devices_ref.len());
                        let mut batch = Vec::with_capacity(end - start);
                        for &(device_name, model) in &devices_ref[start..end] {
                            let ribs = evaluate_initial_device_ribs(model, tracks);
                            batch.push((device_name.clone(), ribs));
                        }
                        if tx_w.send(batch).is_err() {
                            break;
                        }
                    }
                });
            }
            drop(tx);
            for batch in rx {
                for (device_name, device_ribs) in batch {
                    pack_one(device_name, device_ribs);
                }
            }
        });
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
    non_bgp_changed_devices: FxHashSet<String>,
    isis_vrfs: FxHashSet<NodeVrfKey>,
    bgp_vrfs: FxHashSet<NodeVrfKey>,
    deferred_bgp_stubs: FxHashSet<usize>,
    eigrp_vrfs: FxHashSet<NodeVrfKey>,
    rip_keys: FxHashSet<NodeVrfKey>,
    bgp_v6_vrfs: FxHashSet<NodeVrfKey>,
}

impl DirtyProtocolTracker {
    fn new() -> Self {
        Self {
            rib_vrfs: FxHashSet::default(),
            rib_devices: FxHashSet::default(),
            non_bgp_changed_devices: FxHashSet::default(),
            isis_vrfs: FxHashSet::default(),
            bgp_vrfs: FxHashSet::default(),
            deferred_bgp_stubs: FxHashSet::default(),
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

fn any_device_dirty(candidates: &BTreeSet<&str>, dirty_devices: &FxHashSet<String>) -> bool {
    if candidates.is_empty() || dirty_devices.is_empty() {
        return false;
    }
    if candidates.len() <= dirty_devices.len() {
        candidates.iter().any(|&dev| dirty_devices.contains(dev))
    } else {
        dirty_devices
            .iter()
            .any(|dev| candidates.contains(dev.as_str()))
    }
}

#[allow(clippy::too_many_arguments)]
fn step_ospf_isis_bgp_dirty(
    iter: usize,
    cap: usize,
    flags: &ActiveProtocolFlags<'_>,
    snapshot: &NetworkSnapshot,
    ospf_ctx: Option<&OspfContext>,
    bgp_ctx: Option<&BgpPrecomputedContext>,
    isis_adjacencies: &[IsisAdjacency],
    packed_ribs: &PackedRibMap,
    empty_packed: &PackedRibMap,
    route_arena: &mut RouteArena,
    rib_cache: &mut SharedRibCache,
    dirty: &mut DirtyProtocolTracker,
    tables: &mut MutableProtocolTables,
    protocol_changed_devices: &mut FxHashSet<String>,
    enable_bgp_fast_paths: bool,
) {
    let mut next_non_bgp_changed: FxHashSet<String> = FxHashSet::default();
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
            next_non_bgp_changed.extend(changed.iter().cloned());
            protocol_changed_devices.extend(changed);
        } else {
            state.clear_changed();
        }
    }
    if flags.has_isis() {
        if iter == 1
            || !dirty.isis_vrfs.is_empty()
            || any_device_dirty(&flags.isis_redist_devices, &dirty.rib_devices)
        {
            let isis_packed = if flags.isis_redist_devices.is_empty() {
                empty_packed
            } else {
                packed_ribs
            };
            dirty.isis_vrfs = step_isis_tables_dirty(
                iter,
                snapshot,
                isis_adjacencies,
                isis_packed,
                route_arena,
                &dirty.rib_vrfs,
                &dirty.isis_vrfs,
                &mut tables.isis_tables,
            );
            next_non_bgp_changed.extend(dirty.isis_vrfs.iter().map(|(dev, _)| dev.clone()));
            protocol_changed_devices.extend(dirty.isis_vrfs.iter().map(|(dev, _)| dev.clone()));
        } else {
            dirty.isis_vrfs.clear();
        }
    }
    if let Some(bctx) = bgp_ctx {
        dirty.bgp_vrfs = step_bgp_tables_dirty(
            iter,
            cap,
            bctx,
            snapshot,
            packed_ribs,
            route_arena,
            rib_cache,
            &dirty.rib_vrfs,
            &dirty.bgp_vrfs,
            &dirty.non_bgp_changed_devices,
            &mut dirty.deferred_bgp_stubs,
            &mut tables.bgp_tables,
            &mut tables.bgp_multipath_overrides,
            &mut tables.bgp_all_overrides,
            enable_bgp_fast_paths,
        );
        protocol_changed_devices.extend(dirty.bgp_vrfs.iter().map(|(dev, _)| dev.clone()));
    }
    dirty.non_bgp_changed_devices = next_non_bgp_changed;
}

#[allow(clippy::too_many_arguments)]
fn step_evpn_eigrp_rip_dirty(
    iter: usize,
    flags: &ActiveProtocolFlags<'_>,
    snapshot: &NetworkSnapshot,
    eigrp_adjacencies: &[EigrpAdjacency],
    rip_peerings: &[crate::eigrp_rip::RipPeering],
    packed_ribs: &PackedRibMap,
    empty_packed: &PackedRibMap,
    route_arena: &RouteArena,
    dirty: &mut DirtyProtocolTracker,
    tables: &mut MutableProtocolTables,
    protocol_changed_devices: &mut FxHashSet<String>,
) {
    if flags.has_evpn()
        && (iter == 1 || any_device_dirty(&flags.evpn_l3_devices, &dirty.rib_devices))
    {
        let evpn_packed = if flags.evpn_l3_devices.is_empty() {
            empty_packed
        } else {
            packed_ribs
        };
        let evpn_changed = step_evpn_tables_dirty(
            iter,
            snapshot,
            evpn_packed,
            &tables.bgp_tables,
            route_arena,
            &dirty.rib_vrfs,
            &mut tables.evpn_tables,
        );
        protocol_changed_devices.extend(evpn_changed.iter().cloned());
        dirty.non_bgp_changed_devices.extend(evpn_changed);
    }
    if flags.has_eigrp() {
        if iter == 1
            || !dirty.eigrp_vrfs.is_empty()
            || any_device_dirty(&flags.eigrp_redist_devices, &dirty.rib_devices)
        {
            let eigrp_packed = if flags.eigrp_redist_devices.is_empty() {
                empty_packed
            } else {
                packed_ribs
            };
            dirty.eigrp_vrfs = step_eigrp_tables_dirty(
                iter,
                snapshot,
                eigrp_adjacencies,
                eigrp_packed,
                route_arena,
                &dirty.rib_vrfs,
                &dirty.eigrp_vrfs,
                &mut tables.eigrp_tables,
            );
            dirty
                .non_bgp_changed_devices
                .extend(dirty.eigrp_vrfs.iter().map(|(dev, _)| dev.clone()));
            protocol_changed_devices.extend(dirty.eigrp_vrfs.iter().map(|(dev, _)| dev.clone()));
        } else {
            dirty.eigrp_vrfs.clear();
        }
    }
    if flags.has_rip() {
        if iter == 1
            || !dirty.rip_keys.is_empty()
            || any_device_dirty(&flags.rip_redist_devices, &dirty.rib_devices)
        {
            let rip_packed = if flags.rip_redist_devices.is_empty() {
                empty_packed
            } else {
                packed_ribs
            };
            dirty.rip_keys = step_rip_tables_dirty(
                iter,
                snapshot,
                rip_peerings,
                rip_packed,
                route_arena,
                &dirty.rib_vrfs,
                &dirty.rip_keys,
                &mut tables.rip_tables,
            );
            dirty
                .non_bgp_changed_devices
                .extend(dirty.rip_keys.iter().map(|(dev, _)| dev.clone()));
            protocol_changed_devices.extend(dirty.rip_keys.iter().map(|(dev, _)| dev.clone()));
        } else {
            dirty.rip_keys.clear();
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn step_v6_protocols_dirty(
    iter: usize,
    flags: &ActiveProtocolFlags<'_>,
    snapshot: &NetworkSnapshot,
    topology: &SynthesizedTopology,
    ospfv3_adjacencies: &[crate::ipv6_routing::Ospfv3Adjacency],
    packed_ribs: &PackedRibMap,
    empty_packed: &PackedRibMap,
    route_arena: &RouteArena,
    dirty: &mut DirtyProtocolTracker,
    tables: &mut MutableProtocolTables,
    protocol_changed_devices: &mut FxHashSet<String>,
) {
    if flags.has_ospfv3()
        && (iter == 1 || any_device_dirty(&flags.ospfv3_redist_devices, &dirty.rib_devices))
    {
        let ospfv3_packed = if flags.ospfv3_redist_devices.is_empty() {
            empty_packed
        } else {
            packed_ribs
        };
        let ospfv3_changed = step_ospfv3_tables_dirty(
            iter,
            snapshot,
            ospfv3_adjacencies,
            ospfv3_packed,
            route_arena,
            &dirty.rib_vrfs,
            &mut tables.ospfv3_tables,
        );
        protocol_changed_devices.extend(ospfv3_changed.into_iter().map(|(dev, _)| dev));
    }
    if flags.has_bgp_v6() {
        if iter == 1
            || !dirty.bgp_v6_vrfs.is_empty()
            || any_device_dirty(&flags.bgp_v6_devices, &dirty.rib_devices)
        {
            dirty.bgp_v6_vrfs = step_bgp_v6_tables_dirty(
                iter,
                snapshot,
                topology,
                packed_ribs,
                route_arena,
                &dirty.rib_vrfs,
                &dirty.bgp_v6_vrfs,
                &mut tables.bgp_v6_tables,
            );
            protocol_changed_devices.extend(dirty.bgp_v6_vrfs.iter().map(|(dev, _)| dev.clone()));
        } else {
            dirty.bgp_v6_vrfs.clear();
        }
    }
}

#[allow(clippy::too_many_arguments)]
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
    enable_bgp_fast_paths: bool,
) -> FxHashSet<String> {
    let mut protocol_changed_devices: FxHashSet<String> = FxHashSet::default();
    let empty_packed = PackedRibMap::new();

    step_ospf_isis_bgp_dirty(
        iter,
        cap,
        flags,
        snapshot,
        ospf_ctx,
        bgp_ctx,
        isis_adjacencies,
        packed_ribs,
        &empty_packed,
        route_arena,
        rib_cache,
        dirty,
        tables,
        &mut protocol_changed_devices,
        enable_bgp_fast_paths,
    );
    step_evpn_eigrp_rip_dirty(
        iter,
        flags,
        snapshot,
        eigrp_adjacencies,
        rip_peerings,
        packed_ribs,
        &empty_packed,
        route_arena,
        dirty,
        tables,
        &mut protocol_changed_devices,
    );
    step_v6_protocols_dirty(
        iter,
        flags,
        snapshot,
        topology,
        ospfv3_adjacencies,
        packed_ribs,
        &empty_packed,
        route_arena,
        dirty,
        tables,
        &mut protocol_changed_devices,
    );
    protocol_changed_devices
}

/// Runs bounded iterative OSPF + BGP + IS-IS + EVPN + VRF-leak convergence with an explicit [`TrackEvaluator`].
pub(crate) fn converge_control_plane_with_tracks(
    snapshot: &NetworkSnapshot,
    topology: &SynthesizedTopology,
    max_iterations: usize,
    tracks: &TrackEvaluator,
) -> ControlPlaneOutput {
    converge_control_plane_with_tracks_and_opts(snapshot, topology, max_iterations, tracks, true)
}

#[allow(clippy::too_many_lines)]
fn converge_control_plane_with_tracks_and_opts(
    snapshot: &NetworkSnapshot,
    topology: &SynthesizedTopology,
    max_iterations: usize,
    tracks: &TrackEvaluator,
    enable_bgp_fast_paths: bool,
) -> ControlPlaneOutput {
    converge_control_plane_with_tracks_and_opts_seeded(
        snapshot,
        topology,
        max_iterations,
        tracks,
        enable_bgp_fast_paths,
        None,
    )
}

fn apply_tie_break_seed(bgp_ctx: Option<&mut BgpPrecomputedContext>, tie_break_seed: Option<u64>) {
    if let (Some(ctx), Some(seed)) = (bgp_ctx, tie_break_seed) {
        ctx.tie_break_seed = Some(seed);
        for (idx, proc) in ctx.processes.iter_mut().enumerate() {
            deterministic_shuffle(
                &mut proc.effective_neighbors,
                seed.wrapping_add(idx as u64).wrapping_mul(0x9E37_79B9),
            );
        }
    }
}

#[allow(clippy::too_many_lines)]
pub(crate) fn converge_control_plane_with_tracks_and_opts_seeded(
    snapshot: &NetworkSnapshot,
    topology: &SynthesizedTopology,
    max_iterations: usize,
    tracks: &TrackEvaluator,
    enable_bgp_fast_paths: bool,
    tie_break_seed: Option<u64>,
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
    let mut bgp_ctx = flags
        .has_bgp()
        .then(|| BgpPrecomputedContext::build(snapshot, topology, &flags));
    apply_tie_break_seed(bgp_ctx.as_mut(), tie_break_seed);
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

    let no_igp_redist = flags.ospf_dynamic_devices.is_empty()
        && flags.isis_redist_devices.is_empty()
        && flags.eigrp_redist_devices.is_empty()
        && flags.rip_redist_devices.is_empty()
        && flags.ospfv3_redist_devices.is_empty();
    let no_overlay_or_track = flags.leaking_devices.is_empty()
        && flags.tracked_route_devices.is_empty()
        && flags.evpn_l3_devices.is_empty()
        && !flags.has_bgp_v6();
    let any_custom_rib = snapshot
        .devices()
        .values()
        .any(|d| model_has_custom_rib_policy(&d.neutral));
    let can_defer_rib_apply = enable_bgp_fast_paths
        && no_igp_redist
        && no_overlay_or_track
        && !any_custom_rib
        && bgp_ctx.as_ref().is_none_or(|bctx| {
            bctx.all_ribs_protocol_invariant(snapshot, &packed_ribs, &route_arena)
        });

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
            enable_bgp_fast_paths,
        );

        if can_defer_rib_apply {
            if protocol_changed_devices.is_empty() && dirty.deferred_bgp_stubs.is_empty() {
                converged = true;
                last_changed_nodes.clear();
                break;
            }
            last_changed_nodes = protocol_changed_devices.into_iter().collect();
            continue;
        }

        let iter_tables = IterationTables {
            iter,
            topology: Some(topology),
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
        rib_cache.prune_dead();

        if step_result.nodes.is_empty() && dirty.deferred_bgp_stubs.is_empty() {
            converged = true;
            last_changed_nodes.clear();
            break;
        }
        last_changed_nodes = step_result.nodes;
    }

    if can_defer_rib_apply {
        let empty_changed: FxHashSet<String> = FxHashSet::default();
        let iter_tables = IterationTables {
            iter: 1,
            topology: Some(topology),
            protocol_changed_devices: &empty_changed,
            prev_dirty_rib_devices: &empty_changed,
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
        if snapshot.devices().len() < 64 {
            for (device_name, dev) in snapshot.devices() {
                let model = &dev.neutral;
                let direct_vrfs = build_device_direct_ribs(
                    device_name,
                    model,
                    &flags,
                    &iter_tables,
                    &route_arena,
                );
                let packed_vrfs = pack_device_direct_vrfs_opt(direct_vrfs, &mut route_arena, None);
                packed_ribs.insert(device_name.clone(), packed_vrfs);
            }
        } else {
            let _ = apply_device_iteration(
                snapshot,
                &flags,
                tracks,
                &iter_tables,
                &mut packed_ribs,
                &mut route_arena,
                &mut rib_cache,
                &mut vrf_leaks,
            );
        }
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
            snapshot.devices().len() >= 64,
        );
    }
    record_active_rib_exports_in_bgp_loc(
        snapshot,
        &packed_ribs,
        &mut tables.bgp_tables,
        &mut route_arena,
    );
    drop(rib_cache);

    let packed_bgp_loc = tables.bgp_tables;
    let packed_bgp_multipath_overrides = tables.bgp_multipath_overrides;
    let packed_backup_bgp_overrides = tables.bgp_all_overrides;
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

fn model_has_custom_rib_policy(model: &NeutralConfig) -> bool {
    model.routing.static_routes.iter().any(|r| r.no_resolve)
        || (!model.routing.static_routes.is_empty()
            && model
                .routing
                .bgp_processes
                .iter()
                .any(|p| p.resolution_import_policy.is_some()))
        || model.vrfs.values().any(|v| v.max_ecmp_paths.is_some())
}

const fn source_protocol_for_rib_entry(
    proto: RouteProtocol,
) -> (Option<hier_config_ir::RouteSourceProtocol>, bool) {
    use hier_config_ir::RouteSourceProtocol;
    match proto {
        RouteProtocol::Connected => (Some(RouteSourceProtocol::Connected), false),
        RouteProtocol::Static => (Some(RouteSourceProtocol::Static), false),
        RouteProtocol::Ebgp => (Some(RouteSourceProtocol::Bgp), true),
        RouteProtocol::Ibgp => (Some(RouteSourceProtocol::Bgp), false),
        RouteProtocol::Ospf | RouteProtocol::OspfInterArea => {
            (Some(RouteSourceProtocol::Ospf), false)
        }
        RouteProtocol::OspfE1 | RouteProtocol::OspfE2 => (Some(RouteSourceProtocol::Ospf), true),
        RouteProtocol::IsisL1 | RouteProtocol::IsisL2 => (Some(RouteSourceProtocol::Isis), false),
        RouteProtocol::EigrpInternal => (Some(RouteSourceProtocol::EigrpInternal), false),
        RouteProtocol::EigrpExternal => (Some(RouteSourceProtocol::EigrpExternal), true),
        RouteProtocol::Rip => (Some(RouteSourceProtocol::Rip), false),
        RouteProtocol::EvpnType5 => (None, false),
    }
}

fn record_active_rib_exports_in_bgp_loc(
    snapshot: &NetworkSnapshot,
    packed_ribs: &PackedRibMap,
    bgp_tables: &mut PackedBgpTableMap,
    route_arena: &mut RouteArena,
) {
    for (dev_name, dev) in snapshot.devices() {
        let model = &dev.neutral;
        for bgp in &model.routing.bgp_processes {
            if !bgp.export_active_rib_routes {
                continue;
            }
            let eff_nbrs: Vec<BgpNeighbor> = bgp
                .neighbors
                .values()
                .map(|n| bgp.effective_neighbor(n))
                .filter(|n| {
                    n.enabled && (n.export_policy.is_some() || !n.export_policy_chain.is_empty())
                })
                .collect();
            let mut export_chains: Vec<(Option<&str>, &[String])> = eff_nbrs
                .iter()
                .map(|n| (n.export_policy.as_deref(), n.export_policy_chain.as_slice()))
                .collect();
            if export_chains.is_empty() {
                for pg in bgp.peer_groups.values() {
                    if pg.export_policy.is_some() || !pg.export_policy_chain.is_empty() {
                        export_chains.push((
                            pg.export_policy.as_deref(),
                            pg.export_policy_chain.as_slice(),
                        ));
                    }
                }
            }
            if export_chains.is_empty() {
                continue;
            }
            let Some(packed_rib) = packed_ribs.get(dev_name).and_then(|m| m.get(&bgp.vrf)) else {
                continue;
            };
            record_bgp_process_active_rib_exports(
                dev_name,
                model,
                bgp,
                &export_chains,
                packed_rib,
                bgp_tables,
                route_arena,
            );
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn first_active_nh_iface<'a>(
    nhs: &[CompactNextHop],
    packed_rib: &'a PackedVrfRib,
) -> Option<&'a str> {
    nhs.iter().find_map(|nh| match *nh {
        CompactNextHop::Connected { iface } | CompactNextHop::Forward { iface, .. } => packed_rib
            .ifaces()
            .get(usize::from(iface.0))
            .map(String::as_str),
        _ => None,
    })
}

fn record_bgp_process_active_rib_exports(
    dev_name: &str,
    model: &NeutralConfig,
    bgp: &BgpProcess,
    export_chains: &[(Option<&str>, &[String])],
    packed_rib: &PackedVrfRib,
    bgp_tables: &mut PackedBgpTableMap,
    route_arena: &mut RouteArena,
) {
    let mut loc_map = bgp_table_get(bgp_tables, dev_name, &bgp.vrf)
        .map_or_else(BTreeMap::new, |t| t.to_bgp_loc_rib(route_arena));
    let router_id = effective_bgp_router_id(model, bgp);
    let self_ip = IpAddr::V4(router_id);
    let default_lp = effective_default_local_pref(bgp);
    let mut changed = false;

    for entry in packed_rib.iter() {
        if matches!(
            entry.protocol(),
            RouteProtocol::Ebgp | RouteProtocol::Ibgp | RouteProtocol::EvpnType5
        ) {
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
        if loc_map.contains_key(&prefix) {
            continue;
        }
        let (metric, tag) = packed_rib.decode_metric_tag(*entry);
        let nh_iface = first_active_nh_iface(nhs, packed_rib);
        let (source_protocol, is_external_route) = source_protocol_for_rib_entry(entry.protocol());
        let (st_as, st_c1, st_c2) = if entry.protocol() == RouteProtocol::Static {
            find_static_route_attrs(model, &bgp.vrf, prefix)
        } else {
            (&[][..], None, None)
        };
        for &(pol_opt, chain) in export_chains {
            let mut ctx = RoutePolicyContext {
                prefix,
                local_preference: default_lp,
                metric,
                as_path: st_as.to_vec(),
                communities: BTreeSet::new(),
                next_hop: None,
                origin: Some(if entry.protocol() == RouteProtocol::Connected {
                    BgpOrigin::Igp
                } else {
                    BgpOrigin::Incomplete
                }),
                tag,
                color: st_c1,
                color2: st_c2,
                satisfied_conditions: hier_config_ir::empty_satisfied_conditions(),
                source_vrf: Some(bgp.vrf.clone()),
                next_hop_self: false,
                protocol: Some(rib_protocol_policy_name(entry.protocol())),
                weight: None,
                source_protocol,
                is_external_route,
            };
            if apply_neighbor_policy(model, pol_opt, chain, &mut ctx, nh_iface) {
                loc_map.insert(
                    prefix,
                    BgpRoute {
                        prefix,
                        next_hop: ctx.next_hop.unwrap_or(self_ip),
                        is_ebgp: false,
                        weight: ctx.weight.unwrap_or(LOCAL_BGP_WEIGHT),
                        local_preference: ctx.local_preference,
                        as_path: ctx.as_path,
                        confed_as_path: Vec::new(),
                        origin: ctx.origin.unwrap_or(BgpOrigin::Incomplete),
                        med: ctx.metric,
                        communities: ctx.communities,
                        tag: ctx.tag,
                        aggregator: None,
                        color: ctx.color,
                        color2: ctx.color2,
                        origin_router_id: router_id,
                        peer_ip: self_ip,
                        locally_originated: true,
                    },
                );
                changed = true;
                break;
            }
        }
    }
    if changed {
        let packed_loc = PackedBgpTable::from_bgp_loc_rib(&loc_map, route_arena);
        bgp_table_insert(
            bgp_tables,
            dev_name.to_string(),
            bgp.vrf.clone(),
            packed_loc,
        );
    }
}

fn merge_bgp_v6_into_packed_tables(
    bgp_v6_tables: BgpV6Tables,
    bgp_tables: &mut PackedBgpTableMap,
    bgp_multipath_overrides: &mut PackedBgpTableMap,
    bgp_all_overrides: &mut PackedBgpTableMap,
    route_arena: &mut RouteArena,
    rib_cache: &mut SharedRibCache,
    intern_shared: bool,
) {
    for ((node, vrf), v6_routes) in bgp_v6_tables {
        if v6_routes.is_empty() {
            continue;
        }
        let mut loc_map = bgp_table_get(bgp_tables, &node, &vrf)
            .map_or_else(BTreeMap::new, |t| t.to_bgp_loc_rib(route_arena));
        let mut mp_map = bgp_table_get(bgp_multipath_overrides, &node, &vrf)
            .map(|t| t.to_bgp_multi_rib(route_arena));
        let mut all_map =
            bgp_table_get(bgp_all_overrides, &node, &vrf).map(|t| t.to_bgp_multi_rib(route_arena));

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
        if intern_shared {
            rib_cache.intern_bgp(&mut packed_loc);
        }
        bgp_table_insert(bgp_tables, node.clone(), vrf.clone(), packed_loc);

        if let Some(mp) = mp_map {
            if mp.is_empty() {
                bgp_table_remove(bgp_multipath_overrides, &node, &vrf);
            } else {
                let mut packed_mp = PackedBgpTable::from_bgp_multi_rib(&mp, route_arena);
                if intern_shared {
                    rib_cache.intern_bgp(&mut packed_mp);
                }
                bgp_table_insert(
                    bgp_multipath_overrides,
                    node.clone(),
                    vrf.clone(),
                    packed_mp,
                );
            }
        }
        if let Some(all) = all_map {
            if all.is_empty() {
                bgp_table_remove(bgp_all_overrides, &node, &vrf);
            } else {
                let mut packed_all = PackedBgpTable::from_bgp_multi_rib(&all, route_arena);
                if intern_shared {
                    rib_cache.intern_bgp(&mut packed_all);
                }
                bgp_table_insert(bgp_all_overrides, node, vrf, packed_all);
            }
        }
    }
}

/// Maps `ip` -> list of `(vrf, device_name)` owners for O(1) same-VRF and cross-VRF lookup.
type IpOwnerIndex = FxHashMap<IpAddr, Vec<(String, String)>>;

fn build_ip_owner_index(snapshot: &NetworkSnapshot) -> IpOwnerIndex {
    let mut index: IpOwnerIndex = FxHashMap::default();
    for (device_name, device) in snapshot.devices() {
        for iface in device.neutral.interfaces.values() {
            if !iface.is_enabled()
                || iface.bundle_id.is_some()
                || (iface.ipv4_addresses().is_empty() && iface.ipv6_addresses().is_empty())
            {
                continue;
            }
            if matches!(
                iface.switchport_mode(),
                Some(SwitchportMode::Access | SwitchportMode::Trunk)
            ) {
                continue;
            }
            let vrf = iface.vrf().unwrap_or(DEFAULT_VRF).to_string();
            for p in iface.ipv4_addresses() {
                index
                    .entry(IpAddr::V4(p.addr()))
                    .or_default()
                    .push((vrf.clone(), device_name.clone()));
            }
            for p in iface.ipv6_addresses() {
                index
                    .entry(IpAddr::V6(p.addr()))
                    .or_default()
                    .push((vrf.clone(), device_name.clone()));
            }
        }
        for bgp in &device.neutral.routing.bgp_processes {
            for ifname in bgp.interface_neighbors.keys() {
                if let Some(iface) = device.neutral.interfaces.get(ifname)
                    && iface.is_enabled()
                {
                    let vrf = iface.vrf().unwrap_or(DEFAULT_VRF).to_string();
                    let ll = IpAddr::V6(hier_config_topology::deterministic_link_local_ipv6(
                        device_name,
                        &iface.name,
                    ));
                    let owners = index.entry(ll).or_default();
                    let pair = (vrf, device_name.clone());
                    if !owners.contains(&pair) {
                        owners.push(pair);
                    }
                }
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

#[derive(Clone, Copy)]
struct CachedBgpNhLpm {
    matched_prefix: IpPrefix,
    all_direct: bool,
    cost: Option<u32>,
}

struct BgpNhResolutionCache {
    igp_cost: FxHashMap<IpAddr, Option<u32>>,
    lpm: FxHashMap<IpAddr, Option<CachedBgpNhLpm>>,
    local_active_ip: FxHashMap<IpAddr, bool>,
    egress_iface: FxHashMap<IpAddr, Option<String>>,
}

impl BgpNhResolutionCache {
    fn new() -> Self {
        Self {
            igp_cost: FxHashMap::default(),
            lpm: FxHashMap::default(),
            local_active_ip: FxHashMap::default(),
            egress_iface: FxHashMap::default(),
        }
    }

    fn clear(&mut self) {
        self.igp_cost.clear();
        self.lpm.clear();
        self.local_active_ip.clear();
        self.egress_iface.clear();
    }

    fn is_local_active_ip(&mut self, config: &NeutralConfig, vrf: &str, ip: IpAddr) -> bool {
        *self
            .local_active_ip
            .entry(ip)
            .or_insert_with(|| is_local_active_interface_ip(config, vrf, ip))
    }

    fn resolve_egress_iface(
        &mut self,
        local_rib: Option<&PackedVrfRib>,
        route_arena: &RouteArena,
        ip: IpAddr,
    ) -> Option<&str> {
        self.egress_iface
            .entry(ip)
            .or_insert_with(|| {
                local_rib
                    .and_then(|rib| resolve_ip_egress_interface(rib, route_arena, ip))
                    .map(str::to_owned)
            })
            .as_deref()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct PeerExportCacheKey {
    node: String,
    vrf: String,
    export_policy: Option<String>,
    export_policy_chain: Vec<String>,
}

struct SharedExportSpec {
    key: PeerExportCacheKey,
    consumer_procs: Vec<usize>,
}

struct CachedExportEntry {
    prefix: IpPrefix,
    exported_attrs: SharedBgpAttrsHandle,
    local_preference: u32,
    med: u32,
    origin: BgpOrigin,
    tag: Option<u32>,
    next_hop_override: Option<IpAddr>,
    next_hop_self: bool,
    route_peer_ip: IpAddr,
    route_origin_router_id: Ipv4Addr,
    route_next_hop: IpAddr,
    is_ebgp_orig: bool,
    locally_originated_orig: bool,
    orig_community_suppression: u8,
}

struct CachedPolicyExport {
    export_policy: Option<String>,
    export_policy_chain: Vec<String>,
    entries: Vec<CachedExportEntry>,
}

#[derive(Default)]
struct PeerExportCache {
    by_node_vrf: FxHashMap<NodeVrfKey, Vec<CachedPolicyExport>>,
}

impl PeerExportCache {
    fn get(
        &self,
        node: &str,
        vrf: &str,
        export_policy: Option<&str>,
        export_policy_chain: &[String],
    ) -> Option<&[CachedExportEntry]> {
        if self.by_node_vrf.is_empty() {
            return None;
        }
        let list = self.by_node_vrf.get(&(node.to_string(), vrf.to_string()))?;
        list.iter()
            .find(|item| {
                item.export_policy.as_deref() == export_policy
                    && item.export_policy_chain.as_slice() == export_policy_chain
            })
            .map(|item| item.entries.as_slice())
    }
}

fn neighbor_policy_is_prefix_independent(
    model: &NeutralConfig,
    single_policy: Option<&str>,
    policy_chain: &[String],
) -> bool {
    let is_indep = |name: &str| {
        model
            .policy
            .route_policies
            .get(name)
            .is_none_or(RoutePolicy::is_prefix_independent)
    };
    if !policy_chain.is_empty() {
        policy_chain.iter().all(|name| is_indep(name))
    } else if let Some(name) = single_policy {
        is_indep(name)
    } else {
        true
    }
}

#[derive(Clone)]
struct MemoizedExportOutcome {
    exported_attrs: SharedBgpAttrsHandle,
    local_preference: u32,
    med: u32,
    origin: BgpOrigin,
    tag: Option<u32>,
    next_hop_override: Option<IpAddr>,
    next_hop_self: bool,
    orig_community_suppression: u8,
}

fn compute_satisfied_route_conditions(
    node: &str,
    model: &NeutralConfig,
    packed_ribs: &PackedRibMap,
    prev_bgp: &PackedBgpTableMap,
    route_arena: &RouteArena,
) -> Arc<BTreeSet<String>> {
    if model.policy.route_conditions.is_empty() {
        return hier_config_ir::empty_satisfied_conditions();
    }
    let mut set = BTreeSet::new();
    for (name, cond) in &model.policy.route_conditions {
        let eff_vrf = if cond.vrf == "master" {
            DEFAULT_VRF
        } else {
            cond.vrf.as_str()
        };
        let canon = canonical_prefix(cond.prefix);
        let in_rib = packed_ribs
            .get(node)
            .and_then(|m| m.get(eff_vrf))
            .is_some_and(|rib| !rib.lookup_prefix(canon, route_arena).is_empty());
        let in_bgp = !in_rib
            && bgp_table_get(prev_bgp, node, eff_vrf)
                .is_some_and(|tbl| !tbl.lookup_prefix(canon, route_arena).is_empty());
        if in_rib || in_bgp {
            set.insert(name.clone());
        }
    }
    if set.is_empty() {
        hier_config_ir::empty_satisfied_conditions()
    } else {
        Arc::new(set)
    }
}

fn bgp_route_export_protocol(
    prefix: IpPrefix,
    route_attrs: &BgpPathAttrs,
    peer_bgp: Option<&BgpProcess>,
) -> &'static str {
    if route_attrs.locally_originated
        && let Some(bgp) = peer_bgp
        && bgp.export_active_rib_routes
        && bgp
            .aggregates
            .iter()
            .any(|a| canonical_prefix(a.prefix) == prefix)
    {
        "aggregate"
    } else {
        "bgp"
    }
}

const fn rib_protocol_policy_name(proto: RouteProtocol) -> &'static str {
    match proto {
        RouteProtocol::Connected => "connected",
        RouteProtocol::Static => "static",
        RouteProtocol::Ospf
        | RouteProtocol::OspfInterArea
        | RouteProtocol::OspfE1
        | RouteProtocol::OspfE2 => "ospf",
        RouteProtocol::IsisL1 | RouteProtocol::IsisL2 => "isis",
        RouteProtocol::EigrpInternal | RouteProtocol::EigrpExternal => "eigrp",
        RouteProtocol::Rip => "rip",
        RouteProtocol::Ebgp | RouteProtocol::Ibgp => "bgp",
        RouteProtocol::EvpnType5 => "evpn",
    }
}

fn find_static_route_attrs<'a>(
    config: &'a NeutralConfig,
    vrf: &str,
    prefix: IpPrefix,
) -> (&'a [u32], Option<u32>, Option<u32>) {
    config
        .routing
        .static_routes
        .iter()
        .filter(|sr| sr.vrf == vrf && canonical_prefix(sr.prefix) == prefix)
        .min_by_key(|sr| sr.admin_distance.unwrap_or(1))
        .map_or((&[], None, None), |sr| {
            (sr.as_path.as_slice(), sr.color, sr.color2)
        })
}

fn compute_peer_export_entries(
    key: &PeerExportCacheKey,
    snapshot: &NetworkSnapshot,
    packed_ribs: &PackedRibMap,
    prev_bgp: &PackedBgpTableMap,
    route_arena: &RouteArena,
) -> Option<Vec<CachedExportEntry>> {
    let peer_dev = snapshot.devices().get(&key.node)?;
    let peer_model = &peer_dev.neutral;
    let peer_table = bgp_table_get(prev_bgp, &key.node, &key.vrf)?;
    if peer_table.is_empty() {
        return None;
    }
    let peer_bgp = peer_model
        .routing
        .bgp_processes
        .iter()
        .find(|p| p.vrf == key.vrf);
    let peer_conditions = compute_satisfied_route_conditions(
        &key.node,
        peer_model,
        packed_ribs,
        prev_bgp,
        route_arena,
    );
    let prefix_indep = neighbor_policy_is_prefix_independent(
        peer_model,
        key.export_policy.as_deref(),
        &key.export_policy_chain,
    );
    let mut local_attr_cache = BgpAttrCache::new();
    let mut attr_memo: FxHashMap<PathAttrId, Option<MemoizedExportOutcome>> = FxHashMap::default();
    let mut out = Vec::with_capacity(peer_table.len());
    for &entry in peer_table.iter() {
        let Some(prefix) = route_arena.prefixes.get(entry.prefix) else {
            continue;
        };
        let Some(route_attrs) = route_arena.path_attrs.get(entry.attr) else {
            continue;
        };
        let Some((route_peer_ip, route_origin_router_id)) = peer_table.peer_for(entry) else {
            continue;
        };
        let Some(route_next_hop) = peer_table.next_hop_for(entry) else {
            continue;
        };

        let outcome = if prefix_indep {
            if let Some(cached) = attr_memo.get(&entry.attr) {
                cached.clone()
            } else {
                let computed = evaluate_single_peer_export_policy(
                    peer_model,
                    peer_bgp,
                    &peer_conditions,
                    key,
                    prefix,
                    route_attrs,
                    route_arena,
                    &mut local_attr_cache,
                );
                attr_memo.insert(entry.attr, computed.clone());
                computed
            }
        } else {
            evaluate_single_peer_export_policy(
                peer_model,
                peer_bgp,
                &peer_conditions,
                key,
                prefix,
                route_attrs,
                route_arena,
                &mut local_attr_cache,
            )
        };

        let Some(res) = outcome else {
            continue;
        };
        out.push(CachedExportEntry {
            prefix,
            exported_attrs: res.exported_attrs,
            local_preference: res.local_preference,
            med: res.med,
            origin: res.origin,
            tag: res.tag,
            next_hop_override: res.next_hop_override,
            next_hop_self: res.next_hop_self,
            route_peer_ip,
            route_origin_router_id,
            route_next_hop,
            is_ebgp_orig: route_attrs.is_ebgp,
            locally_originated_orig: route_attrs.locally_originated,
            orig_community_suppression: res.orig_community_suppression,
        });
    }
    Some(out)
}

#[allow(clippy::too_many_arguments)]
fn evaluate_single_peer_export_policy(
    peer_model: &NeutralConfig,
    peer_bgp: Option<&BgpProcess>,
    peer_conditions: &Arc<BTreeSet<String>>,
    key: &PeerExportCacheKey,
    prefix: IpPrefix,
    route_attrs: &BgpPathAttrs,
    route_arena: &RouteArena,
    local_attr_cache: &mut BgpAttrCache,
) -> Option<MemoizedExportOutcome> {
    let orig_communities =
        if route_attrs.communities.is_empty() && route_attrs.ext_communities.is_empty() {
            BTreeSet::new()
        } else {
            route_arena.path_attrs.reconstruct_communities(route_attrs)
        };
    let orig_community_suppression = community_set_suppression_mask(&orig_communities);
    let mut ctx = RoutePolicyContext {
        prefix,
        local_preference: route_attrs.local_pref,
        metric: route_attrs.med,
        as_path: route_attrs.as_path.to_vec(),
        communities: orig_communities,
        next_hop: None,
        origin: Some(route_attrs.origin),
        tag: route_attrs.tag,
        color: route_attrs.color,
        color2: route_attrs.color2,
        satisfied_conditions: Arc::clone(peer_conditions),
        source_vrf: Some(key.vrf.clone()),
        next_hop_self: false,
        protocol: Some(bgp_route_export_protocol(prefix, route_attrs, peer_bgp)),
        weight: None,
        source_protocol: Some(hier_config_ir::RouteSourceProtocol::Bgp),
        is_external_route: route_attrs.is_ebgp,
    };
    if !apply_neighbor_policy(
        peer_model,
        key.export_policy.as_deref(),
        &key.export_policy_chain,
        &mut ctx,
        None,
    ) {
        return None;
    }
    let exported_attrs = local_attr_cache.intern_owned_full(
        ctx.as_path,
        route_attrs.confed_as_path.to_vec(),
        ctx.communities,
        route_attrs.aggregator,
        ctx.color,
        ctx.color2,
    );
    Some(MemoizedExportOutcome {
        exported_attrs,
        local_preference: ctx.local_preference,
        med: ctx.metric,
        origin: ctx.origin.unwrap_or(route_attrs.origin),
        tag: ctx.tag,
        next_hop_override: ctx.next_hop,
        next_hop_self: ctx.next_hop_self,
        orig_community_suppression,
    })
}

fn build_peer_export_cache(
    active_keys: &[&PeerExportCacheKey],
    snapshot: &NetworkSnapshot,
    packed_ribs: &PackedRibMap,
    prev_bgp: &PackedBgpTableMap,
    route_arena: &RouteArena,
) -> PeerExportCache {
    if active_keys.is_empty() {
        return PeerExportCache::default();
    }
    let workers = if active_keys.len() >= 4 {
        crate::parallel_worker_count(active_keys.len())
    } else {
        1
    };
    let computed: Vec<(PeerExportCacheKey, Vec<CachedExportEntry>)> = if workers <= 1 {
        active_keys
            .iter()
            .filter_map(|key| {
                compute_peer_export_entries(key, snapshot, packed_ribs, prev_bgp, route_arena)
                    .map(|entries| ((*key).clone(), entries))
            })
            .collect()
    } else {
        let sub_chunk = active_keys.len().div_ceil(workers);
        std::thread::scope(|s| {
            let handles: Vec<_> = active_keys
                .chunks(sub_chunk)
                .map(|chunk| {
                    s.spawn(move || {
                        chunk
                            .iter()
                            .filter_map(|key| {
                                compute_peer_export_entries(
                                    key,
                                    snapshot,
                                    packed_ribs,
                                    prev_bgp,
                                    route_arena,
                                )
                                .map(|entries| ((*key).clone(), entries))
                            })
                            .collect::<Vec<_>>()
                    })
                })
                .collect();
            let mut all = Vec::with_capacity(active_keys.len());
            for h in handles {
                all.extend(h.join().unwrap_or_else(|e| std::panic::resume_unwind(e)));
            }
            all
        })
    };
    let mut by_node_vrf: FxHashMap<NodeVrfKey, Vec<CachedPolicyExport>> = FxHashMap::default();
    for (key, entries) in computed {
        by_node_vrf
            .entry((key.node, key.vrf))
            .or_default()
            .push(CachedPolicyExport {
                export_policy: key.export_policy,
                export_policy_chain: key.export_policy_chain,
                entries,
            });
    }
    PeerExportCache { by_node_vrf }
}

struct PrecomputedPeerMatch {
    local_ip: IpAddr,
    peer_node: String,
    peer_vrf: String,
    peer_session_vrf: String,
    peer_proc_idx: usize,
    peer_nbr: BgpNeighbor,
    peer_router_id: Ipv4Addr,
    session_kind: BgpSessionKind,
    local_as_seen: u32,
    peer_as_seen: u32,
    cross_vrf_direct: bool,
}

enum StaticPeerResolution {
    Dynamic,
    NoPeer,
    Matched(Box<PrecomputedPeerMatch>),
}

struct PrecomputedBgpNeighbor {
    nbr: BgpNeighbor,
    static_peer: StaticPeerResolution,
}

#[allow(clippy::struct_excessive_bools)]
struct PrecomputedBgpProcess {
    device_name: String,
    proc_idx: usize,
    router_id: Ipv4Addr,
    effective_neighbors: Vec<PrecomputedBgpNeighbor>,
    /// `true` only when Add-Path send is enabled on this BGP process, so peer
    /// advertisements require `bgp_all_overrides` during convergence.
    needs_all_overrides: bool,
    /// `true` when this device is a degree-1 BGP stub that cannot feed newly-learned
    /// BGP routes back to its single peer after iteration 1 local origination.
    is_pure_stub: bool,
    /// `true` when a BGP-only update to this device's own RIB could change its BGP
    /// next-hop resolution or origination (iBGP, eBGP multihop, import policy setting
    /// next-hop, or VRF leaking / tracked static routes).
    bgp_rib_self_sensitive: bool,
    /// `true` when this `is_pure_stub` process can never alter what its single peer
    /// accepts after iteration 1 local origination (peer has `allowas_in == 0`,
    /// no import policy can override local `weight >= LOCAL_BGP_WEIGHT`).
    is_silent_stub_after_iter1: bool,
}

struct BgpPrecomputedContext {
    ip_owner_index: IpOwnerIndex,
    direct_l3_pairs: DirectL3Pairs,
    processes: Vec<PrecomputedBgpProcess>,
    peer_dependents_by_key: FxHashMap<NodeVrfKey, Vec<usize>>,
    rib_dependents_by_key: FxHashMap<NodeVrfKey, Vec<usize>>,
    shared_export_specs: Vec<SharedExportSpec>,
    has_external_announcements: bool,
    tie_break_seed: Option<u64>,
}

impl BgpPrecomputedContext {
    #[allow(clippy::too_many_lines)]
    fn build(
        snapshot: &NetworkSnapshot,
        topology: &SynthesizedTopology,
        flags: &ActiveProtocolFlags<'_>,
    ) -> Self {
        let ip_owner_index = build_ip_owner_index(snapshot);
        let direct_l3_pairs = build_direct_l3_pairs(topology);
        let has_external_announcements = !snapshot.external_bgp_announcements().is_empty();
        let ext_ann_targets: FxHashSet<(&str, &str)> = snapshot
            .external_bgp_announcements()
            .iter()
            .map(|ann| (ann.dst_node.as_str(), ann.dst_vrf.as_str()))
            .collect();
        let mut processes = Vec::new();
        let mut peer_dependents_by_key: FxHashMap<NodeVrfKey, Vec<usize>> = FxHashMap::default();
        let mut rib_dependents_by_key: FxHashMap<NodeVrfKey, Vec<usize>> = FxHashMap::default();
        let mut node_procs: FxHashMap<&str, Vec<usize>> = FxHashMap::default();
        for (device_name, device) in snapshot.devices() {
            let model = &device.neutral;
            let has_other_igp = !model.routing.isis_processes.is_empty()
                || !model.routing.eigrp_processes.is_empty()
                || !model.routing.rip_processes.is_empty()
                || !model.routing.ospfv3_processes.is_empty();
            let has_dynamic_features = flags.evpn_devices.contains(device_name.as_str())
                || flags.bgp_v6_devices.contains(device_name.as_str())
                || flags.leaking_devices.contains(device_name.as_str())
                || flags.tracked_route_devices.contains(device_name.as_str())
                || flags.ospf_dynamic_devices.contains(device_name.as_str());
            let device_has_other_dynamic = has_other_igp || has_dynamic_features;
            let device_leak_or_track = flags.leaking_devices.contains(device_name.as_str())
                || flags.tracked_route_devices.contains(device_name.as_str());
            for (proc_idx, bgp) in model.routing.bgp_processes.iter().enumerate() {
                let router_id = effective_bgp_router_id(model, bgp);
                let effective_neighbors =
                    collect_effective_neighbors_with_dynamic(device_name, model, bgp, snapshot);
                let idx = processes.len();
                node_procs
                    .entry(device_name.as_str())
                    .or_default()
                    .push(idx);
                let self_key = (device_name.clone(), bgp.vrf.clone());
                rib_dependents_by_key.entry(self_key).or_default().push(idx);
                let mut enabled_nbr_count = 0usize;
                let mut single_nbr: Option<&BgpNeighbor> = None;
                let mut bgp_rib_self_sensitive =
                    device_leak_or_track || !model.policy.route_conditions.is_empty();
                for cond in model.policy.route_conditions.values() {
                    let cond_vrf = if cond.vrf == "master" {
                        DEFAULT_VRF
                    } else {
                        cond.vrf.as_str()
                    };
                    let cond_key = (device_name.clone(), cond_vrf.to_string());
                    rib_dependents_by_key
                        .entry(cond_key.clone())
                        .or_default()
                        .push(idx);
                    peer_dependents_by_key
                        .entry(cond_key)
                        .or_default()
                        .push(idx);
                }
                for nbr in &effective_neighbors {
                    if !nbr.enabled || nbr.remote_as.is_none() {
                        continue;
                    }
                    enabled_nbr_count += 1;
                    single_nbr = Some(nbr);
                    if !bgp_rib_self_sensitive
                        && (nbr.remote_as == Some(bgp.local_as)
                            || nbr.ebgp_multihop.is_some_and(|h| h > 1)
                            || nbr.import_policy.as_deref().is_some_and(|p| {
                                model.policy.route_policies.get(p).is_some_and(|rp| {
                                    rp.statements.iter().any(|s| {
                                        s.set_next_hop.is_some() || !s.match_conditions.is_empty()
                                    })
                                })
                            })
                            || nbr.import_policy_chain.iter().any(|p| {
                                model.policy.route_policies.get(p).is_some_and(|rp| {
                                    rp.statements.iter().any(|s| {
                                        s.set_next_hop.is_some() || !s.match_conditions.is_empty()
                                    })
                                })
                            }))
                    {
                        bgp_rib_self_sensitive = true;
                    }
                    if let Some(owners) = ip_owner_index.get(&nbr.peer_ip) {
                        for (cand_vrf, cand_node) in owners {
                            if cand_node != device_name {
                                let cand_key = (cand_node.clone(), cand_vrf.clone());
                                peer_dependents_by_key
                                    .entry(cand_key.clone())
                                    .or_default()
                                    .push(idx);
                                if snapshot.devices().get(cand_node).is_some_and(|peer_dev| {
                                    peer_dev.neutral.routing.bgp_processes.iter().any(|pb| {
                                        &pb.vrf == cand_vrf && pb.export_active_rib_routes
                                    })
                                }) {
                                    rib_dependents_by_key.entry(cand_key).or_default().push(idx);
                                }
                            }
                        }
                    }
                }
                let needs_all_overrides = effective_neighbors
                    .iter()
                    .any(|n| n.add_path_send || n.advertise_external)
                    || bgp
                        .neighbors
                        .values()
                        .any(|n| n.add_path_send || n.advertise_external)
                    || bgp.peer_groups.values().any(|g| g.add_path_send);
                let proc_has_ext_ann =
                    ext_ann_targets.contains(&(device_name.as_str(), bgp.vrf.as_str()));
                let stub_env_ok = !proc_has_ext_ann
                    && !needs_all_overrides
                    && !device_has_other_dynamic
                    && model.routing.bgp_processes.len() == 1
                    && enabled_nbr_count == 1;
                let stub_bgp_basic = bgp.aggregates.is_empty()
                    && !bgp.redistribute_ospf
                    && !bgp.redistribute_rip
                    && !bgp.redistribute_eigrp
                    && bgp.maxas_limit.is_none();
                let stub_bgp_export_flags = !bgp.export_active_rib_routes
                    && !bgp.aggregate_from_main_rib
                    && !bgp.network_import_check_disabled
                    && !bgp.auto_summary;
                let stub_bgp_export = stub_bgp_export_flags
                    && bgp.interface_neighbors.is_empty()
                    && bgp.conditional_injections.is_empty()
                    && bgp.resolution_import_policy.is_none();
                let stub_bgp_defaults = bgp.default_local_weight.is_none()
                    && bgp.default_aggregate_origin.is_none()
                    && bgp.network_policies.is_empty()
                    && model.policy.route_conditions.is_empty();
                let stub_bgp_ok = stub_bgp_basic && stub_bgp_export && stub_bgp_defaults;
                let is_pure_stub = stub_env_ok
                    && stub_bgp_ok
                    && single_nbr.is_some_and(|n| {
                        let no_as_rewrites = !n.remove_private_as
                            && !n.remove_private_as_all
                            && !n.remove_private_as_replace_as
                            && n.local_as.is_none();
                        let no_extra_features = !n.extended_nexthop
                            && !n.suppress_peer_as_on_export
                            && n.conditional_advertisements.is_empty();
                        no_as_rewrites
                            && no_extra_features
                            && !n.default_originate
                            && !n.route_reflector_client
                            && n.filter_list_in.is_none()
                            && n.filter_list_out.is_none()
                            && n.allowas_in.unwrap_or(0) == 0
                    });
                let is_silent_stub_after_iter1 = is_pure_stub
                    && single_nbr.is_some_and(|n| {
                        if n.weight.is_some_and(|w| w >= LOCAL_BGP_WEIGHT) {
                            return false;
                        }
                        let policy_sets_high_weight = |pol_name: &str| -> bool {
                            model.policy.route_policies.get(pol_name).is_some_and(|rp| {
                                rp.statements
                                    .iter()
                                    .any(|s| s.set_weight.is_some_and(|w| w >= LOCAL_BGP_WEIGHT))
                            })
                        };
                        if n.import_policy
                            .as_deref()
                            .is_some_and(policy_sets_high_weight)
                            || n.import_policy_chain
                                .iter()
                                .any(|p| policy_sets_high_weight(p))
                        {
                            return false;
                        }
                        ip_owner_index.get(&n.peer_ip).is_some_and(|owners| {
                            owners.iter().all(|(cand_vrf, cand_node)| {
                                cand_node == device_name
                                    || snapshot.devices().get(cand_node).is_some_and(|peer_dev| {
                                        peer_dev
                                            .neutral
                                            .routing
                                            .bgp_processes
                                            .iter()
                                            .filter(|pb| &pb.vrf == cand_vrf)
                                            .all(|pb| {
                                                pb.neighbors
                                                    .values()
                                                    .filter(|pn| pn.remote_as == Some(bgp.local_as))
                                                    .all(|pn| {
                                                        pn.allowas_in.unwrap_or(0) == 0
                                                            && !pn.route_reflector_client
                                                    })
                                            })
                                    })
                            })
                        })
                    });
                let precomputed_neighbors: Vec<PrecomputedBgpNeighbor> = effective_neighbors
                    .into_iter()
                    .map(|nbr| {
                        let static_peer = precompute_static_peer_resolution(
                            device_name,
                            model,
                            bgp,
                            &nbr,
                            snapshot,
                            &ip_owner_index,
                        );
                        PrecomputedBgpNeighbor { nbr, static_peer }
                    })
                    .collect();
                processes.push(PrecomputedBgpProcess {
                    device_name: device_name.clone(),
                    proc_idx,
                    router_id,
                    effective_neighbors: precomputed_neighbors,
                    needs_all_overrides,
                    is_pure_stub,
                    bgp_rib_self_sensitive,
                    is_silent_stub_after_iter1,
                });
            }
        }
        for deps in peer_dependents_by_key.values_mut() {
            deps.sort_unstable();
            deps.dedup();
        }
        for deps in rib_dependents_by_key.values_mut() {
            deps.sort_unstable();
            deps.dedup();
        }
        let shared_export_specs =
            collect_shared_export_specs(&processes, snapshot, &ip_owner_index, &node_procs);
        Self {
            ip_owner_index,
            direct_l3_pairs,
            processes,
            peer_dependents_by_key,
            rib_dependents_by_key,
            shared_export_specs,
            has_external_announcements,
            tie_break_seed: None,
        }
    }

    fn all_ribs_protocol_invariant(
        &self,
        snapshot: &NetworkSnapshot,
        init_ribs: &PackedRibMap,
        route_arena: &RouteArena,
    ) -> bool {
        if self.has_external_announcements {
            return false;
        }
        for proc in &self.processes {
            if proc.bgp_rib_self_sensitive {
                return false;
            }
            let Some(dev) = snapshot.devices().get(&proc.device_name) else {
                return false;
            };
            if !dev.neutral.policy.route_conditions.is_empty() {
                return false;
            }
            let bgp = &dev.neutral.routing.bgp_processes[proc.proc_idx];
            if bgp.redistribute_ospf || bgp.redistribute_rip || bgp.redistribute_eigrp {
                return false;
            }
            for pn in &proc.effective_neighbors {
                let nbr = &pn.nbr;
                if !nbr.enabled || nbr.remote_as.is_none() {
                    continue;
                }
                if nbr.default_originate_route_map.is_some()
                    || nbr.export_policy.as_deref().is_some_and(|p| {
                        dev.neutral.policy.route_policies.get(p).is_some_and(|rp| {
                            rp.statements
                                .iter()
                                .any(|s| s.set_next_hop.is_some() || s.set_next_hop_self)
                        })
                    })
                    || nbr.export_policy_chain.iter().any(|p| {
                        dev.neutral.policy.route_policies.get(p).is_some_and(|rp| {
                            rp.statements
                                .iter()
                                .any(|s| s.set_next_hop.is_some() || s.set_next_hop_self)
                        })
                    })
                {
                    return false;
                }
            }
            if !bgp.networks.is_empty() && !bgp.network_import_check_disabled {
                let Some(vrf_rib) = init_ribs
                    .get(&proc.device_name)
                    .and_then(|m| m.get(&bgp.vrf))
                else {
                    return false;
                };
                if bgp.networks.iter().any(|&net| {
                    vrf_rib
                        .lookup_prefix(canonical_prefix(net), route_arena)
                        .is_empty()
                }) {
                    return false;
                }
            }
        }
        true
    }
}

fn collect_shared_export_specs(
    processes: &[PrecomputedBgpProcess],
    snapshot: &NetworkSnapshot,
    ip_owner_index: &IpOwnerIndex,
    node_procs: &FxHashMap<&str, Vec<usize>>,
) -> Vec<SharedExportSpec> {
    let mut export_key_consumers: FxHashMap<PeerExportCacheKey, (usize, Vec<usize>)> =
        FxHashMap::default();
    for p in processes {
        let Some(device) = snapshot.devices().get(&p.device_name) else {
            continue;
        };
        let bgp = &device.neutral.routing.bgp_processes[p.proc_idx];
        for pn in &p.effective_neighbors {
            let nbr = &pn.nbr;
            if !nbr.enabled || nbr.remote_as.is_none() {
                continue;
            }
            if nbr.export_policy.is_none() && nbr.export_policy_chain.is_empty() {
                continue;
            }
            let key = PeerExportCacheKey {
                node: p.device_name.clone(),
                vrf: bgp.vrf.clone(),
                export_policy: nbr.export_policy.clone(),
                export_policy_chain: nbr.export_policy_chain.clone(),
            };
            let entry = export_key_consumers
                .entry(key)
                .or_insert_with(|| (0, Vec::new()));
            entry.0 += 1;
            if let Some(owners) = ip_owner_index.get(&nbr.peer_ip) {
                for (_, cand_node) in owners {
                    if cand_node != &p.device_name
                        && let Some(c_procs) = node_procs.get(cand_node.as_str())
                    {
                        entry.1.extend_from_slice(c_procs);
                    }
                }
            }
        }
    }
    export_key_consumers
        .into_iter()
        .filter_map(|(key, (nbr_count, mut consumer_procs))| {
            if nbr_count < 2 {
                return None;
            }
            consumer_procs.sort_unstable();
            consumer_procs.dedup();
            if consumer_procs.len() < 2 {
                return None;
            }
            Some(SharedExportSpec {
                key,
                consumer_procs,
            })
        })
        .collect()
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

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn evaluate_bgp_process(
    p: &PrecomputedBgpProcess,
    bctx: &BgpPrecomputedContext,
    snapshot: &NetworkSnapshot,
    packed_ribs: &PackedRibMap,
    route_arena: &RouteArena,
    prev_bgp: &PackedBgpTableMap,
    prev_bgp_all_overrides: &PackedBgpTableMap,
    peer_export_cache: Option<&PeerExportCache>,
    nh_cache: &mut BgpNhResolutionCache,
    attr_cache: &mut BgpAttrCache,
) -> Option<BgpProcessOutcome> {
    let device_name = &p.device_name;
    let device = snapshot.devices().get(device_name)?;
    let bgp = &device.neutral.routing.bgp_processes[p.proc_idx];
    let vrf = &bgp.vrf;
    let key = (device_name.clone(), vrf.clone());
    let local_rib = packed_ribs.get(device_name).and_then(|m| m.get(vrf));
    let local_conditions = compute_satisfied_route_conditions(
        device_name,
        &device.neutral,
        packed_ribs,
        prev_bgp,
        route_arena,
    );
    let router_id = p.router_id;
    nh_cache.clear();

    let mut candidates: FxHashMap<IpPrefix, Vec<ConvBgpRoute>> = FxHashMap::default();
    if let Some(vrf_rib) = local_rib {
        collect_local_bgp_originations(
            &device.neutral,
            bgp,
            router_id,
            vrf_rib,
            &local_conditions,
            route_arena,
            attr_cache,
            &mut candidates,
        );
    } else if bgp.network_import_check_disabled && !bgp.networks.is_empty() {
        let empty_rib = PackedVrfRib::from_parts(
            vrf.clone(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
        );
        collect_local_bgp_originations(
            &device.neutral,
            bgp,
            router_id,
            &empty_rib,
            &local_conditions,
            route_arena,
            attr_cache,
            &mut candidates,
        );
    }

    for pn in &p.effective_neighbors {
        collect_peer_bgp_routes(
            device_name,
            &device.neutral,
            bgp,
            router_id,
            &pn.nbr,
            Some(&pn.static_peer),
            local_rib,
            &local_conditions,
            snapshot,
            packed_ribs,
            route_arena,
            prev_bgp,
            prev_bgp_all_overrides,
            peer_export_cache,
            &bctx.ip_owner_index,
            &bctx.direct_l3_pairs,
            nh_cache,
            attr_cache,
            &mut candidates,
        );
    }

    if bctx.has_external_announcements
        && snapshot
            .external_bgp_announcements()
            .iter()
            .any(|ann| ann.dst_node == *device_name && ann.dst_vrf == *vrf)
    {
        let nbrs: Vec<BgpNeighbor> = p
            .effective_neighbors
            .iter()
            .map(|pn| pn.nbr.clone())
            .collect();
        collect_external_bgp_announcements(
            device_name,
            &device.neutral,
            bgp,
            &nbrs,
            &local_conditions,
            snapshot,
            nh_cache,
            attr_cache,
            &mut candidates,
        );
    }

    if let Some(seed) = bctx.tie_break_seed {
        for (idx, routes) in candidates.values_mut().enumerate() {
            deterministic_shuffle(
                routes,
                seed.wrapping_add(idx as u64).wrapping_mul(0x517C_C1B7),
            );
        }
    }

    let mut best_table = BTreeMap::new();
    let mut mp_overrides = BTreeMap::new();
    let mut all_overrides = BTreeMap::new();
    rank_bgp_candidates(
        bgp,
        local_rib,
        route_arena,
        candidates,
        &mut nh_cache.igp_cost,
        p.needs_all_overrides,
        &mut best_table,
        &mut mp_overrides,
        &mut all_overrides,
    );
    originate_bgp_aggregates(
        &device.neutral,
        bgp,
        router_id,
        local_rib,
        &local_conditions,
        route_arena,
        attr_cache,
        &mut best_table,
    );
    apply_bgp_conditional_injections(
        &device.neutral,
        bgp,
        router_id,
        &local_conditions,
        attr_cache,
        &mut best_table,
    );

    Some(BgpProcessOutcome {
        key,
        best_table,
        mp_overrides,
        all_overrides,
    })
}

/// Cached topology/IP-ownership indices reused across lazy per-VRF backup BGP queries.
#[derive(Debug)]
pub(crate) struct BgpBackupIndex {
    ip_owner_index: IpOwnerIndex,
    direct_l3_pairs: DirectL3Pairs,
}

impl BgpBackupIndex {
    pub(crate) fn new(snapshot: &NetworkSnapshot, topology: &SynthesizedTopology) -> Self {
        Self {
            ip_owner_index: build_ip_owner_index(snapshot),
            direct_l3_pairs: build_direct_l3_pairs(topology),
        }
    }
}

/// Lazily computes the full ranked BGP candidate table (`best + backups`) for a single
/// `(node, vrf)` on demand when `packed_backup_bgp` was not populated during convergence.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub(crate) fn compute_single_vrf_bgp_backup_rib(
    snapshot: &NetworkSnapshot,
    backup_index: &BgpBackupIndex,
    packed_ribs: &PackedRibMap,
    packed_bgp_loc: &BTreeMap<String, BTreeMap<String, PackedBgpTable>>,
    packed_backup_bgp: &BTreeMap<String, BTreeMap<String, PackedBgpTable>>,
    route_arena: &RouteArena,
    node: &str,
    vrf: &str,
) -> BTreeMap<IpPrefix, Vec<BgpRoute>> {
    let mut out = packed_bgp_loc
        .get(node)
        .and_then(|m| m.get(vrf))
        .map_or_else(BTreeMap::new, |loc| loc.to_bgp_multi_rib(route_arena));
    if out.is_empty() {
        return out;
    }

    let Some(device) = snapshot.devices().get(node) else {
        return out;
    };
    let matching_procs: Vec<&BgpProcess> = device
        .neutral
        .routing
        .bgp_processes
        .iter()
        .filter(|p| p.vrf == vrf)
        .collect();
    if matching_procs.is_empty() {
        return out;
    }

    let ip_owner_index = &backup_index.ip_owner_index;
    let direct_l3_pairs = &backup_index.direct_l3_pairs;
    let has_external_announcements = !snapshot.external_bgp_announcements().is_empty();
    let local_rib = packed_ribs.get(node).and_then(|m| m.get(vrf));
    let local_conditions = compute_satisfied_route_conditions(
        node,
        &device.neutral,
        packed_ribs,
        packed_bgp_loc,
        route_arena,
    );
    let mut nh_cache = BgpNhResolutionCache::new();
    let mut attr_cache = BgpAttrCache::new();

    for bgp in matching_procs {
        let router_id = effective_bgp_router_id(&device.neutral, bgp);
        let effective_neighbors =
            collect_effective_neighbors_with_dynamic(node, &device.neutral, bgp, snapshot);
        nh_cache.clear();

        let mut candidates: FxHashMap<IpPrefix, Vec<ConvBgpRoute>> = FxHashMap::default();
        if let Some(vrf_rib) = local_rib {
            collect_local_bgp_originations(
                &device.neutral,
                bgp,
                router_id,
                vrf_rib,
                &local_conditions,
                route_arena,
                &mut attr_cache,
                &mut candidates,
            );
        }
        for nbr in &effective_neighbors {
            collect_peer_bgp_routes(
                node,
                &device.neutral,
                bgp,
                router_id,
                nbr,
                None,
                local_rib,
                &local_conditions,
                snapshot,
                packed_ribs,
                route_arena,
                packed_bgp_loc,
                packed_backup_bgp,
                None,
                ip_owner_index,
                direct_l3_pairs,
                &mut nh_cache,
                &mut attr_cache,
                &mut candidates,
            );
        }
        if has_external_announcements {
            collect_external_bgp_announcements(
                node,
                &device.neutral,
                bgp,
                &effective_neighbors,
                &local_conditions,
                snapshot,
                &mut nh_cache,
                &mut attr_cache,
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
            &mut nh_cache.igp_cost,
            true,
            &mut best_table,
            &mut mp_overrides,
            &mut all_overrides,
        );

        for (prefix, routes) in all_overrides {
            if routes.len() > 1 && out.contains_key(&prefix) {
                let converted: Vec<BgpRoute> =
                    routes.iter().map(ConvBgpRoute::to_bgp_route).collect();
                // Do not clobber a BGPv6 route that replaced this prefix in `packed_bgp_loc`.
                if out
                    .get(&prefix)
                    .and_then(|existing| existing.first())
                    .is_some_and(|existing_best| existing_best == &converted[0])
                {
                    out.insert(prefix, converted);
                }
            }
        }
    }

    out
}

#[allow(clippy::too_many_arguments)]
fn evaluate_bgp_batch(
    batch: &[usize],
    workers: usize,
    bctx: &BgpPrecomputedContext,
    snapshot: &NetworkSnapshot,
    packed_ribs: &PackedRibMap,
    route_arena: &RouteArena,
    prev_bgp: &PackedBgpTableMap,
    prev_bgp_all: &PackedBgpTableMap,
    peer_export_cache: Option<&PeerExportCache>,
) -> Vec<BgpProcessOutcome> {
    let workers = workers.min(batch.len());
    if workers <= 1 {
        let mut nh_cache = BgpNhResolutionCache::new();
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
                    peer_export_cache,
                    &mut nh_cache,
                    &mut attr_cache,
                )
            })
            .collect();
    }
    let next_pos = AtomicUsize::new(0);
    std::thread::scope(|s| {
        let handles: Vec<_> = (0..workers)
            .map(|_| {
                let next_ref = &next_pos;
                s.spawn(move || {
                    let mut nh_cache = BgpNhResolutionCache::new();
                    let mut attr_cache = BgpAttrCache::new();
                    let mut local = Vec::new();
                    loop {
                        let pos = next_ref.fetch_add(1, Ordering::Relaxed);
                        if pos >= batch.len() {
                            break;
                        }
                        let idx = batch[pos];
                        if let Some(outcome) = evaluate_bgp_process(
                            &bctx.processes[idx],
                            bctx,
                            snapshot,
                            packed_ribs,
                            route_arena,
                            prev_bgp,
                            prev_bgp_all,
                            peer_export_cache,
                            &mut nh_cache,
                            &mut attr_cache,
                        ) {
                            local.push(outcome);
                        }
                    }
                    local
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
    intern_shared: bool,
) -> Option<PackedBgpTable> {
    if routes.is_empty() {
        return None;
    }
    let mut table = PackedBgpTable::from_conv_bgp_multi_rib(&routes, route_arena);
    drop(routes);
    if intern_shared {
        rib_cache.intern_bgp(&mut table);
    }
    Some(table)
}

fn apply_optional_bgp_updates(
    target: &mut PackedBgpTableMap,
    updates: Vec<(NodeVrfKey, Option<PackedBgpTable>)>,
) {
    for ((node, vrf), maybe_table) in updates {
        if let Some(table) = maybe_table {
            bgp_table_insert(target, node, vrf, table);
        } else {
            bgp_table_remove(target, &node, &vrf);
        }
    }
}

#[allow(clippy::cognitive_complexity, clippy::too_many_arguments)]
fn select_dirty_bgp_indices(
    iter: usize,
    cap: usize,
    bctx: &BgpPrecomputedContext,
    snapshot: &NetworkSnapshot,
    bgp_tables: &PackedBgpTableMap,
    route_arena: &RouteArena,
    prev_dirty_rib_vrfs: &FxHashSet<NodeVrfKey>,
    prev_dirty_bgp_vrfs: &FxHashSet<NodeVrfKey>,
    prev_non_bgp_changed_devices: &FxHashSet<String>,
    deferred_bgp_stubs: &mut FxHashSet<usize>,
    enable_bgp_fast_paths: bool,
) -> Vec<usize> {
    let mut dirty_indices: Vec<usize> = if iter == 1 {
        (0..bctx.processes.len()).collect()
    } else {
        let mut set: Vec<usize> = Vec::new();
        for key in prev_dirty_bgp_vrfs {
            if enable_bgp_fast_paths
                && iter > 2
                && bctx.rib_dependents_by_key.get(key).is_some_and(|procs| {
                    !procs.is_empty()
                        && procs
                            .iter()
                            .all(|&idx| bctx.processes[idx].is_silent_stub_after_iter1)
                })
            {
                continue;
            }
            if let Some(deps) = bctx.peer_dependents_by_key.get(key) {
                set.extend_from_slice(deps);
            }
        }
        for key in prev_dirty_rib_vrfs {
            let Some(deps) = bctx.rib_dependents_by_key.get(key) else {
                continue;
            };
            if prev_non_bgp_changed_devices.contains(key.0.as_str()) {
                set.extend_from_slice(deps);
                if key.1 != DEFAULT_VRF
                    && let Some(pdeps) = bctx.peer_dependents_by_key.get(key)
                {
                    set.extend_from_slice(pdeps);
                }
            } else {
                let existing_tbl = bgp_table_get(bgp_tables, &key.0, &key.1);
                let device = snapshot.devices().get(&key.0);
                for &idx in deps {
                    let proc = &bctx.processes[idx];
                    if proc.bgp_rib_self_sensitive || proc.device_name != key.0 {
                        set.push(idx);
                        continue;
                    }
                    let has_unoriginated_network = device.is_some_and(|dev| {
                        let bgp = &dev.neutral.routing.bgp_processes[proc.proc_idx];
                        bgp.networks.iter().any(|&net| {
                            let canonical = canonical_prefix(net);
                            existing_tbl.is_none_or(|tbl| {
                                tbl.lookup_prefix(canonical, route_arena).is_empty()
                            })
                        })
                    });
                    if has_unoriginated_network {
                        set.push(idx);
                    }
                }
            }
        }
        set.sort_unstable();
        set.dedup();
        set
    };

    if enable_bgp_fast_paths && iter >= 2 && iter + 2 < cap {
        let has_non_stub = dirty_indices
            .iter()
            .any(|&idx| !bctx.processes[idx].is_pure_stub);
        if has_non_stub {
            let mut non_stub_only = Vec::with_capacity(dirty_indices.len());
            for idx in dirty_indices {
                if bctx.processes[idx].is_pure_stub {
                    deferred_bgp_stubs.insert(idx);
                } else {
                    non_stub_only.push(idx);
                }
            }
            return non_stub_only;
        }
    }

    if !deferred_bgp_stubs.is_empty() {
        dirty_indices.extend(deferred_bgp_stubs.drain());
        dirty_indices.sort_unstable();
        dirty_indices.dedup();
    }
    dirty_indices
}

fn build_active_peer_export_cache(
    bctx: &BgpPrecomputedContext,
    dirty_indices: &[usize],
    snapshot: &NetworkSnapshot,
    packed_ribs: &PackedRibMap,
    bgp_tables: &PackedBgpTableMap,
    route_arena: &RouteArena,
) -> Option<PeerExportCache> {
    if bctx.shared_export_specs.is_empty() {
        return None;
    }
    let active_export_keys: Vec<&PeerExportCacheKey> = bctx
        .shared_export_specs
        .iter()
        .filter(|spec| {
            bgp_table_get(bgp_tables, &spec.key.node, &spec.key.vrf)
                .is_some_and(|tbl| !tbl.is_empty())
                && spec
                    .consumer_procs
                    .iter()
                    .filter(|&&idx| dirty_indices.binary_search(&idx).is_ok())
                    .take(2)
                    .count()
                    >= 2
        })
        .map(|spec| &spec.key)
        .collect();
    if active_export_keys.is_empty() {
        None
    } else {
        Some(build_peer_export_cache(
            &active_export_keys,
            snapshot,
            packed_ribs,
            bgp_tables,
            route_arena,
        ))
    }
}

#[allow(clippy::too_many_arguments)]
fn step_bgp_tables_dirty(
    iter: usize,
    cap: usize,
    bctx: &BgpPrecomputedContext,
    snapshot: &NetworkSnapshot,
    packed_ribs: &PackedRibMap,
    route_arena: &mut RouteArena,
    rib_cache: &mut SharedRibCache,
    prev_dirty_rib_vrfs: &FxHashSet<NodeVrfKey>,
    prev_dirty_bgp_vrfs: &FxHashSet<NodeVrfKey>,
    prev_non_bgp_changed_devices: &FxHashSet<String>,
    deferred_bgp_stubs: &mut FxHashSet<usize>,
    bgp_tables: &mut PackedBgpTableMap,
    bgp_multipath_overrides: &mut PackedBgpTableMap,
    bgp_all_overrides: &mut PackedBgpTableMap,
    enable_bgp_fast_paths: bool,
) -> FxHashSet<NodeVrfKey> {
    let dirty_indices = select_dirty_bgp_indices(
        iter,
        cap,
        bctx,
        snapshot,
        bgp_tables,
        route_arena,
        prev_dirty_rib_vrfs,
        prev_dirty_bgp_vrfs,
        prev_non_bgp_changed_devices,
        deferred_bgp_stubs,
        enable_bgp_fast_paths,
    );

    if dirty_indices.is_empty() {
        return FxHashSet::default();
    }

    let peer_export_cache = if enable_bgp_fast_paths {
        build_active_peer_export_cache(
            bctx,
            &dirty_indices,
            snapshot,
            packed_ribs,
            bgp_tables,
            route_arena,
        )
    } else {
        None
    };

    let mut changed_vrfs = FxHashSet::default();
    let mut next_bgp_tables: Vec<(NodeVrfKey, PackedBgpTable)> = Vec::new();
    let mut next_mp_overrides: Vec<(NodeVrfKey, Option<PackedBgpTable>)> = Vec::new();
    let mut next_all_overrides: Vec<(NodeVrfKey, Option<PackedBgpTable>)> = Vec::new();

    let workers = crate::parallel_worker_count(dirty_indices.len());
    for batch in dirty_indices.chunks(BGP_CHUNK_SIZE) {
        let outcomes = evaluate_bgp_batch(
            batch,
            workers,
            bctx,
            snapshot,
            packed_ribs,
            route_arena,
            bgp_tables,
            bgp_all_overrides,
            peer_export_cache.as_ref(),
        );

        let intern_shared = snapshot.devices().len() >= 64;
        for outcome in outcomes {
            let mut packed_best =
                PackedBgpTable::from_conv_bgp_loc_rib(&outcome.best_table, route_arena);
            drop(outcome.best_table);
            if intern_shared {
                rib_cache.intern_bgp(&mut packed_best);
            }

            let packed_mp = pack_optional_bgp_multi(
                outcome.mp_overrides,
                route_arena,
                rib_cache,
                intern_shared,
            );
            let packed_all = pack_optional_bgp_multi(
                outcome.all_overrides,
                route_arena,
                rib_cache,
                intern_shared,
            );

            let prev_best = bgp_table_get(bgp_tables, &outcome.key.0, &outcome.key.1);
            let best_changed = if packed_best.is_empty() {
                prev_best.is_some()
            } else {
                prev_best != Some(&packed_best)
            };
            let all_changed = bgp_table_get(bgp_all_overrides, &outcome.key.0, &outcome.key.1)
                != packed_all.as_ref();
            let mp_changed = bgp_table_get(bgp_multipath_overrides, &outcome.key.0, &outcome.key.1)
                != packed_mp.as_ref();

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

    for ((node, vrf), table) in next_bgp_tables {
        bgp_table_insert(bgp_tables, node, vrf, table);
    }
    apply_optional_bgp_updates(bgp_multipath_overrides, next_mp_overrides);
    apply_optional_bgp_updates(bgp_all_overrides, next_all_overrides);
    changed_vrfs
}

const COMM_SUPPRESS_NO_ADVERTISE: u8 = 1 << 0;
const COMM_SUPPRESS_NO_EXPORT: u8 = 1 << 1;
const COMM_SUPPRESS_NO_EXPORT_SUBCONFED: u8 = 1 << 2;

#[inline]
const fn effective_default_local_pref(bgp: &BgpProcess) -> u32 {
    match bgp.default_local_preference {
        Some(lp) => lp,
        None => DEFAULT_BGP_LOCAL_PREFERENCE,
    }
}

/// Returns `true` if `communities` carries RFC 8326 `GRACEFUL_SHUTDOWN` (`65535:0`).
fn has_graceful_shutdown_community(communities: &BTreeSet<String>) -> bool {
    communities.iter().any(|c| {
        c == "65535:0"
            || c.eq_ignore_ascii_case("graceful-shutdown")
            || c.eq_ignore_ascii_case("gshut")
    })
}

#[inline]
const fn effective_bgp_med(med: u32, missing_as_worst: bool) -> u32 {
    if missing_as_worst && med == 0 {
        u32::MAX
    } else {
        med
    }
}

fn is_local_active_interface_ip(config: &NeutralConfig, vrf: &str, ip: IpAddr) -> bool {
    config.interfaces.values().any(|iface| {
        iface.is_enabled()
            && iface.vrf().unwrap_or(DEFAULT_VRF) == vrf
            && match ip {
                IpAddr::V4(v4) => iface.ipv4_addresses().iter().any(|p| p.addr() == v4),
                IpAddr::V6(v6) => iface.ipv6_addresses().iter().any(|p| p.addr() == v6),
            }
    })
}

fn well_known_community_suppression_mask(comm: &str) -> u8 {
    if comm == "65535:65282"
        || comm.eq_ignore_ascii_case("no-advertise")
        || comm.eq_ignore_ascii_case("no_advertise")
    {
        COMM_SUPPRESS_NO_ADVERTISE
    } else if comm == "65535:65281"
        || comm.eq_ignore_ascii_case("no-export")
        || comm.eq_ignore_ascii_case("no_export")
    {
        COMM_SUPPRESS_NO_EXPORT
    } else if comm == "65535:65283"
        || comm.eq_ignore_ascii_case("local-as")
        || comm.eq_ignore_ascii_case("no-export-subconfed")
        || comm.eq_ignore_ascii_case("no_export_subconfed")
    {
        COMM_SUPPRESS_NO_EXPORT_SUBCONFED
    } else {
        0
    }
}

fn community_set_suppression_mask(communities: &BTreeSet<String>) -> u8 {
    let mut mask = 0u8;
    for comm in communities {
        mask |= well_known_community_suppression_mask(comm);
    }
    mask
}

fn route_attrs_suppression_mask(route_attrs: &BgpPathAttrs, route_arena: &RouteArena) -> u8 {
    if route_attrs.communities.is_empty() && route_attrs.ext_communities.is_empty() {
        return 0;
    }
    let comms = route_arena.path_attrs.reconstruct_communities(route_attrs);
    community_set_suppression_mask(&comms)
}

const fn suppression_mask_blocks_session(mask: u8, session_kind: BgpSessionKind) -> bool {
    if (mask & COMM_SUPPRESS_NO_ADVERTISE) != 0 {
        return true;
    }
    if (mask & COMM_SUPPRESS_NO_EXPORT) != 0 && matches!(session_kind, BgpSessionKind::ExternalEbgp)
    {
        return true;
    }
    if (mask & COMM_SUPPRESS_NO_EXPORT_SUBCONFED) != 0
        && !matches!(session_kind, BgpSessionKind::Ibgp)
    {
        return true;
    }
    false
}

fn filter_list_permits(config: &NeutralConfig, list_name: &str, as_path: &[u32]) -> bool {
    config
        .policy
        .as_path_lists
        .get(list_name)
        .is_some_and(|acl| acl.matches(as_path))
}

fn bgp_admin_distances(config: &NeutralConfig, vrf: &str) -> (u8, u8, u8) {
    let proc = config.routing.bgp_processes.iter().find(|p| p.vrf == vrf);
    let ebgp = proc
        .and_then(|p| p.distance_ebgp)
        .unwrap_or(EBGP_ADMIN_DISTANCE);
    let ibgp = proc
        .and_then(|p| p.distance_ibgp)
        .unwrap_or(IBGP_ADMIN_DISTANCE);
    let local = proc
        .and_then(|p| p.distance_local)
        .unwrap_or(IBGP_ADMIN_DISTANCE);
    (ebgp, ibgp, local)
}

fn bgp_aggregate_rib_policy(config: &NeutralConfig, vrf: &str, local_ad: u8) -> (u8, bool) {
    let proc = config.routing.bgp_processes.iter().find(|p| p.vrf == vrf);
    let agg_ad = proc.and_then(|p| p.distance_aggregate).unwrap_or(local_ad);
    let install_discard = proc
        .and_then(|p| p.install_aggregate_discard_route)
        .unwrap_or(true);
    (agg_ad, install_discard)
}

pub(crate) fn bgp_allows_redistribute_internal(config: &NeutralConfig, vrf: &str) -> bool {
    config
        .routing
        .bgp_processes
        .iter()
        .any(|p| p.vrf == vrf && p.redistribute_internal)
}

fn resolve_ip_egress_interface<'a>(
    rib: &'a PackedVrfRib,
    route_arena: &RouteArena,
    ip: IpAddr,
) -> Option<&'a str> {
    let (_, entries) = longest_prefix_match_packed(rib, route_arena, ip)?;
    for entry in entries {
        if let Some(nhs) = route_arena.next_hop_groups.get(entry.nh_group) {
            for nh in nhs {
                match *nh {
                    CompactNextHop::Connected { iface } | CompactNextHop::Forward { iface, .. } => {
                        if let Some(name) = rib.ifaces().get(usize::from(iface.0)) {
                            return Some(name.as_str());
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    None
}

#[inline]
fn bgp_primary_rank_key(r: &ConvBgpRoute, missing_med_as_worst: bool) -> u64 {
    let inv_weight = u64::from(0xFFFFu32.saturating_sub(r.weight.min(0xFFFF)));
    let inv_lp = u64::from(0xFFFFu32.saturating_sub(r.local_preference.min(0xFFFF)));
    let not_local = u64::from(!r.locally_originated);
    let as_len = u64::from(u8::try_from(r.as_path().len()).unwrap_or(u8::MAX));
    let origin = match r.origin {
        BgpOrigin::Igp => 0u64,
        BgpOrigin::Egp => 1u64,
        BgpOrigin::Incomplete => 2u64,
    };
    let med = u64::from(effective_bgp_med(r.med, missing_med_as_worst).min(0xFFFFF));
    let not_ebgp = u64::from(!r.is_ebgp);
    (inv_weight << 48)
        | (inv_lp << 32)
        | (not_local << 31)
        | (as_len << 23)
        | (origin << 21)
        | (med << 1)
        | not_ebgp
}

fn select_single_best_bgp_simd(
    routes: &mut Vec<ConvBgpRoute>,
    rank_keys: &mut Vec<u64>,
    missing_med_as_worst: bool,
    local_rib: Option<&PackedVrfRib>,
    route_arena: &RouteArena,
    igp_cost_cache: &mut FxHashMap<IpAddr, Option<u32>>,
) -> Option<ConvBgpRoute> {
    rank_keys.clear();
    rank_keys.extend(
        routes
            .iter()
            .map(|r| bgp_primary_rank_key(r, missing_med_as_worst)),
    );
    let first_best = hier_config_simd::argmin_u64_simd(rank_keys)?;
    let min_key = rank_keys[first_best];
    let mut best_idx = first_best;
    if rank_keys[first_best + 1..].contains(&min_key) {
        for (idx, r) in routes.iter().enumerate() {
            if rank_keys[idx] == min_key {
                cached_igp_cost(local_rib, route_arena, r.next_hop, igp_cost_cache);
            }
        }
        for idx in (first_best + 1)..routes.len() {
            if rank_keys[idx] == min_key
                && compare_bgp_best_path_cached(
                    &routes[idx],
                    &routes[best_idx],
                    missing_med_as_worst,
                    igp_cost_cache,
                ) == std::cmp::Ordering::Less
            {
                best_idx = idx;
            }
        }
    }
    Some(routes.swap_remove(best_idx))
}

fn rank_bgp_prefix_candidates(
    bgp: &BgpProcess,
    mut routes: Vec<ConvBgpRoute>,
    igp_cost_cache: &FxHashMap<IpAddr, Option<u32>>,
) -> Vec<ConvBgpRoute> {
    let missing_med_as_worst = bgp.bestpath_med_missing_as_worst;
    if routes.len() <= 1 {
        return routes;
    }
    if bgp.always_compare_med {
        routes.sort_by(|a, b| {
            compare_bgp_best_path_with_med_mode(a, b, missing_med_as_worst, true, igp_cost_cache)
        });
        routes.dedup();
        return routes;
    }
    if bgp.deterministic_med {
        let mut by_nbr_as: BTreeMap<Option<u32>, Vec<ConvBgpRoute>> = BTreeMap::new();
        for r in routes {
            by_nbr_as.entry(med_leading_as(&r)).or_default().push(r);
        }
        let mut group_winners = Vec::with_capacity(by_nbr_as.len());
        let mut backups = Vec::new();
        for mut group in by_nbr_as.into_values() {
            group.sort_by(|a, b| {
                compare_bgp_best_path_with_med_mode(
                    a,
                    b,
                    missing_med_as_worst,
                    true,
                    igp_cost_cache,
                )
            });
            group.dedup();
            let mut iter = group.into_iter();
            if let Some(winner) = iter.next() {
                group_winners.push(winner);
            }
            backups.extend(iter);
        }
        group_winners.sort_by(|a, b| {
            compare_bgp_best_path_with_med_mode(a, b, missing_med_as_worst, false, igp_cost_cache)
        });
        backups.sort_by(|a, b| {
            compare_bgp_best_path_with_med_mode(a, b, missing_med_as_worst, true, igp_cost_cache)
        });
        group_winners.extend(backups);
        group_winners.dedup();
        return group_winners;
    }

    // Default RFC 4271 non-transitive MED: canonicalize order first so selection
    // is completely independent of candidate arrival order, then run pairwise
    // elimination comparing MED only between routes from the same neighbor AS.
    routes.sort_by(|a, b| {
        compare_bgp_best_path_with_med_mode(a, b, missing_med_as_worst, false, igp_cost_cache)
            .then_with(|| {
                effective_bgp_med(a.med, missing_med_as_worst)
                    .cmp(&effective_bgp_med(b.med, missing_med_as_worst))
            })
    });
    routes.dedup();
    let mut best_idx = 0usize;
    for idx in 1..routes.len() {
        let same_as = med_leading_as(&routes[idx]) == med_leading_as(&routes[best_idx]);
        if compare_bgp_best_path_with_med_mode(
            &routes[idx],
            &routes[best_idx],
            missing_med_as_worst,
            same_as,
            igp_cost_cache,
        ) == std::cmp::Ordering::Less
        {
            best_idx = idx;
        }
    }
    if best_idx != 0 {
        let best = routes.remove(best_idx);
        routes.insert(0, best);
    }
    routes
}

#[inline]
fn med_leading_as(r: &ConvBgpRoute) -> Option<u32> {
    r.as_path()
        .first()
        .copied()
        .or_else(|| r.attrs.confed_as_path.first().copied())
}

#[allow(clippy::too_many_arguments)]
fn rank_bgp_candidates(
    bgp: &BgpProcess,
    local_rib: Option<&PackedVrfRib>,
    route_arena: &RouteArena,
    candidates: FxHashMap<IpPrefix, Vec<ConvBgpRoute>>,
    igp_cost_cache: &mut FxHashMap<IpAddr, Option<u32>>,
    needs_all_overrides: bool,
    best_table: &mut BTreeMap<IpPrefix, ConvBgpRoute>,
    mp_overrides: &mut BTreeMap<IpPrefix, Vec<ConvBgpRoute>>,
    all_overrides: &mut BTreeMap<IpPrefix, Vec<ConvBgpRoute>>,
) {
    let missing_med_as_worst = bgp.bestpath_med_missing_as_worst;
    let max_any_mp = bgp
        .maximum_paths_eibgp
        .unwrap_or(1)
        .max(bgp.maximum_paths_ebgp.unwrap_or(1))
        .max(bgp.maximum_paths_ibgp.unwrap_or(1))
        .max(bgp.maximum_paths.unwrap_or(1));
    let single_best_only = !needs_all_overrides && max_any_mp <= 1;
    let mut rank_keys: Vec<u64> = Vec::new();
    for (prefix, mut routes) in candidates {
        if single_best_only
            && bgp.always_compare_med
            && routes.len() >= 4
            && let Some(best) = select_single_best_bgp_simd(
                &mut routes,
                &mut rank_keys,
                missing_med_as_worst,
                local_rib,
                route_arena,
                igp_cost_cache,
            )
        {
            best_table.insert(prefix, best);
            continue;
        }
        if routes.len() > 1 {
            for r in &routes {
                cached_igp_cost(local_rib, route_arena, r.next_hop, igp_cost_cache);
            }
            routes = rank_bgp_prefix_candidates(bgp, routes, igp_cost_cache);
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
            if needs_all_overrides {
                all_overrides.insert(prefix, routes);
            }
        }
    }
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn originate_bgp_aggregates(
    device_model: &NeutralConfig,
    bgp: &BgpProcess,
    router_id: Ipv4Addr,
    local_rib: Option<&PackedVrfRib>,
    local_conditions: &Arc<BTreeSet<String>>,
    route_arena: &RouteArena,
    attr_cache: &mut BgpAttrCache,
    best_table: &mut BTreeMap<IpPrefix, ConvBgpRoute>,
) {
    if bgp.aggregates.is_empty() {
        return;
    }
    let self_ip = IpAddr::V4(router_id);
    let default_weight = bgp.default_local_weight.unwrap_or(LOCAL_BGP_WEIGHT);
    let default_origin = bgp.default_aggregate_origin.unwrap_or(BgpOrigin::Igp);
    let default_lp = effective_default_local_pref(bgp);
    for agg in &bgp.aggregates {
        let canonical_agg = canonical_prefix(agg.prefix);
        if best_table.contains_key(&canonical_agg) {
            continue;
        }
        let has_contributor = best_table
            .keys()
            .any(|&pref| prefix_is_more_specific(pref, canonical_agg))
            || ((bgp.export_active_rib_routes || bgp.aggregate_from_main_rib)
                && local_rib.is_some_and(|rib| {
                    rib_has_more_specific_prefix(rib, route_arena, canonical_agg)
                }));
        if !has_contributor {
            continue;
        }
        if let Some(pol_name) = &agg.attribute_policy {
            let Some(pol) = device_model.policy.route_policies.get(pol_name) else {
                continue;
            };
            let mut ctx = RoutePolicyContext {
                prefix: canonical_agg,
                local_preference: default_lp,
                metric: 0,
                as_path: Vec::new(),
                communities: BTreeSet::new(),
                next_hop: None,
                origin: Some(default_origin),
                tag: None,
                color: None,
                color2: None,
                satisfied_conditions: Arc::clone(local_conditions),
                source_vrf: Some(bgp.vrf.clone()),
                next_hop_self: false,
                protocol: Some("aggregate"),
                weight: None,
                source_protocol: Some(hier_config_ir::RouteSourceProtocol::Bgp),
                is_external_route: false,
            };
            if !evaluate_route_policy_full(
                pol,
                &mut ctx,
                &device_model.policy.prefix_lists,
                &device_model.policy.community_lists,
                &device_model.policy.as_path_lists,
                device_model.ipv4_acls_or_empty(),
                &device_model.policy.route_policies,
            ) {
                continue;
            }
            let attrs = attr_cache.intern_owned_full(
                ctx.as_path,
                Vec::new(),
                ctx.communities,
                agg.aggregator,
                ctx.color,
                ctx.color2,
            );
            best_table.insert(
                canonical_agg,
                ConvBgpRoute {
                    prefix: canonical_agg,
                    next_hop: ctx.next_hop.unwrap_or(self_ip),
                    is_ebgp: false,
                    weight: ctx.weight.unwrap_or(default_weight),
                    local_preference: ctx.local_preference,
                    origin: ctx.origin.unwrap_or(default_origin),
                    med: ctx.metric,
                    tag: ctx.tag,
                    origin_router_id: router_id,
                    peer_ip: self_ip,
                    locally_originated: true,
                    attrs,
                },
            );
        } else {
            let attrs = attr_cache.intern_owned_full(
                Vec::new(),
                Vec::new(),
                BTreeSet::new(),
                agg.aggregator,
                None,
                None,
            );
            best_table.insert(
                canonical_agg,
                ConvBgpRoute {
                    prefix: canonical_agg,
                    next_hop: self_ip,
                    is_ebgp: false,
                    weight: default_weight,
                    local_preference: default_lp,
                    origin: default_origin,
                    med: 0,
                    tag: None,
                    origin_router_id: router_id,
                    peer_ip: self_ip,
                    locally_originated: true,
                    attrs,
                },
            );
        }
    }
}

fn collect_inject_map_prefixes(
    device_model: &NeutralConfig,
    inject_pol: &RoutePolicy,
) -> Vec<IpPrefix> {
    let mut prefixes = Vec::new();
    for stmt in &inject_pol.statements {
        if stmt.action != RoutePolicyAction::Permit {
            continue;
        }
        for pl_name in &stmt.match_prefix_lists {
            if let Some(pl) = device_model.policy.prefix_lists.get(pl_name) {
                for entry in &pl.entries {
                    if entry.action == hier_config_ir::AclAction::Permit {
                        prefixes.push(canonical_prefix(entry.prefix));
                    }
                }
            }
        }
    }
    prefixes.sort_unstable();
    prefixes.dedup();
    prefixes
}

#[allow(clippy::too_many_lines)]
fn apply_bgp_conditional_injections(
    device_model: &NeutralConfig,
    bgp: &BgpProcess,
    router_id: Ipv4Addr,
    local_conditions: &Arc<BTreeSet<String>>,
    attr_cache: &mut BgpAttrCache,
    best_table: &mut BTreeMap<IpPrefix, ConvBgpRoute>,
) {
    if bgp.conditional_injections.is_empty() {
        return;
    }
    let self_ip = IpAddr::V4(router_id);
    let default_lp = effective_default_local_pref(bgp);
    let default_weight = bgp.default_local_weight.unwrap_or(LOCAL_BGP_WEIGHT);
    let snapshot_routes: Vec<ConvBgpRoute> = best_table.values().cloned().collect();
    for inj in &bgp.conditional_injections {
        let Some(exist_pol) = device_model.policy.route_policies.get(&inj.exist_map) else {
            continue;
        };
        let Some(inject_pol) = device_model.policy.route_policies.get(&inj.inject_map) else {
            continue;
        };
        let matched_agg = snapshot_routes.iter().find(|r| {
            let mut probe = RoutePolicyContext {
                prefix: r.prefix,
                local_preference: r.local_preference,
                metric: r.med,
                as_path: r.as_path().to_vec(),
                communities: (*r.attrs.communities).clone(),
                next_hop: Some(r.next_hop),
                origin: Some(r.origin),
                tag: r.tag,
                color: r.attrs.color,
                color2: r.attrs.color2,
                satisfied_conditions: Arc::clone(local_conditions),
                source_vrf: Some(bgp.vrf.clone()),
                next_hop_self: false,
                protocol: Some("bgp"),
                weight: None,
                source_protocol: Some(hier_config_ir::RouteSourceProtocol::Bgp),
                is_external_route: r.is_ebgp,
            };
            evaluate_route_policy_full(
                exist_pol,
                &mut probe,
                &device_model.policy.prefix_lists,
                &device_model.policy.community_lists,
                &device_model.policy.as_path_lists,
                device_model.ipv4_acls_or_empty(),
                &device_model.policy.route_policies,
            )
        });
        let Some(agg) = matched_agg else {
            continue;
        };
        for pfx in collect_inject_map_prefixes(device_model, inject_pol) {
            if !prefix_is_more_specific(pfx, agg.prefix) || best_table.contains_key(&pfx) {
                continue;
            }
            let mut ctx = if inj.copy_attributes {
                RoutePolicyContext {
                    prefix: pfx,
                    local_preference: agg.local_preference,
                    metric: agg.med,
                    as_path: agg.as_path().to_vec(),
                    communities: (*agg.attrs.communities).clone(),
                    next_hop: None,
                    origin: Some(agg.origin),
                    tag: agg.tag,
                    color: agg.attrs.color,
                    color2: agg.attrs.color2,
                    satisfied_conditions: Arc::clone(local_conditions),
                    source_vrf: Some(bgp.vrf.clone()),
                    next_hop_self: false,
                    protocol: Some("bgp"),
                    weight: None,
                    source_protocol: Some(hier_config_ir::RouteSourceProtocol::Bgp),
                    is_external_route: agg.is_ebgp,
                }
            } else {
                let mut c = RoutePolicyContext::new(pfx);
                c.local_preference = default_lp;
                c.origin = Some(BgpOrigin::Igp);
                c.satisfied_conditions = Arc::clone(local_conditions);
                c.source_vrf = Some(bgp.vrf.clone());
                c.protocol = Some("bgp");
                c
            };
            if !evaluate_route_policy_full(
                inject_pol,
                &mut ctx,
                &device_model.policy.prefix_lists,
                &device_model.policy.community_lists,
                &device_model.policy.as_path_lists,
                device_model.ipv4_acls_or_empty(),
                &device_model.policy.route_policies,
            ) {
                continue;
            }
            let attrs = attr_cache.intern_owned_full(
                ctx.as_path,
                Vec::new(),
                ctx.communities,
                None,
                ctx.color,
                ctx.color2,
            );
            best_table.insert(
                pfx,
                ConvBgpRoute {
                    prefix: pfx,
                    next_hop: ctx.next_hop.unwrap_or(self_ip),
                    is_ebgp: false,
                    weight: ctx.weight.unwrap_or(default_weight),
                    local_preference: ctx.local_preference,
                    origin: ctx.origin.unwrap_or(BgpOrigin::Igp),
                    med: ctx.metric,
                    tag: ctx.tag,
                    origin_router_id: router_id,
                    peer_ip: self_ip,
                    locally_originated: true,
                    attrs,
                },
            );
        }
    }
}

fn apply_external_bgp_import_filters(
    device_model: &NeutralConfig,
    nbr: &BgpNeighbor,
    canonical_net: IpPrefix,
    ctx: &mut RoutePolicyContext,
) -> bool {
    if let Some(dl_in) = &nbr.distribute_list_in {
        let permitted = device_model
            .ipv4_acls()
            .and_then(|m| m.get(dl_in))
            .is_some_and(|acl| acl_matches_route_prefix(acl, canonical_net));
        if !permitted {
            return false;
        }
    }
    if let Some(fl_in) = &nbr.filter_list_in
        && !filter_list_permits(device_model, fl_in, &ctx.as_path)
    {
        return false;
    }
    if !nbr.import_policy_chain.is_empty() {
        return evaluate_policy_chain(
            &nbr.import_policy_chain,
            ctx,
            &device_model.policy.prefix_lists,
            &device_model.policy.community_lists,
            &device_model.policy.as_path_lists,
            device_model.ipv4_acls_or_empty(),
            &device_model.policy.route_policies,
        );
    }
    if let Some(pol_name) = &nbr.import_policy {
        let Some(pol) = device_model.policy.route_policies.get(pol_name) else {
            return false;
        };
        return evaluate_route_policy_full(
            pol,
            ctx,
            &device_model.policy.prefix_lists,
            &device_model.policy.community_lists,
            &device_model.policy.as_path_lists,
            device_model.ipv4_acls_or_empty(),
            &device_model.policy.route_policies,
        );
    }
    true
}

/// Collects explicit neighbors plus dynamically matched peers from `bgp.dynamic_peer_ranges`.
#[allow(clippy::too_many_arguments)]
fn collect_external_bgp_announcements(
    device_name: &str,
    device_model: &NeutralConfig,
    bgp: &BgpProcess,
    effective_neighbors: &[BgpNeighbor],
    local_conditions: &Arc<BTreeSet<String>>,
    snapshot: &NetworkSnapshot,
    nh_cache: &mut BgpNhResolutionCache,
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
        if nh_cache.is_local_active_ip(device_model, &bgp.vrf, ann.next_hop_ip) {
            continue;
        }
        if let Some(limit) = bgp.maxas_limit
            && ann.as_path.len() > limit as usize
        {
            continue;
        }
        let mut ctx = RoutePolicyContext {
            prefix: canonical_net,
            local_preference: if ann.local_preference == 0 {
                effective_default_local_pref(bgp)
            } else {
                ann.local_preference
            },
            metric: ann.med,
            as_path: ann.as_path.clone(),
            communities: ann.communities.clone(),
            next_hop: Some(ann.next_hop_ip),
            origin: Some(ann.origin),
            tag: ann.tag,
            color: None,
            color2: None,
            satisfied_conditions: Arc::clone(local_conditions),
            source_vrf: Some(bgp.vrf.clone()),
            next_hop_self: false,
            protocol: Some("bgp"),
            weight: None,
            source_protocol: Some(hier_config_ir::RouteSourceProtocol::Bgp),
            is_external_route: true,
        };

        if let Some(nbr) = matching_nbr
            && !apply_external_bgp_import_filters(device_model, nbr, canonical_net, &mut ctx)
        {
            continue;
        }

        if ann.is_ebgp && has_graceful_shutdown_community(&ctx.communities) {
            ctx.local_preference = 0;
        }
        let final_nh = ctx.next_hop.unwrap_or(ann.next_hop_ip);
        if nh_cache.is_local_active_ip(device_model, &bgp.vrf, final_nh) {
            continue;
        }
        let attrs = attr_cache.intern_owned_full(
            ctx.as_path,
            Vec::new(),
            ctx.communities,
            None,
            ctx.color,
            ctx.color2,
        );
        let route = ConvBgpRoute {
            prefix: canonical_net,
            next_hop: final_nh,
            is_ebgp: ann.is_ebgp,
            weight: ctx
                .weight
                .or_else(|| matching_nbr.and_then(|n| n.weight))
                .unwrap_or(0),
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
    if !bgp.interface_neighbors.is_empty()
        && let Some(l1) = snapshot.synthesize_layer1()
    {
        materialize_bgp_interface_neighbors(
            device_name,
            device_model,
            bgp,
            snapshot,
            &l1,
            &mut out,
        );
    }
    if bgp.dynamic_peer_ranges.is_empty() {
        return out.into_values().collect();
    }

    let local_ips: BTreeSet<IpAddr> = collect_device_vrf_ips(device_model, &bgp.vrf);
    for (peer_name, peer_dev) in snapshot.devices() {
        if peer_name == device_name {
            continue;
        }
        for peer_bgp in &peer_dev.neutral.routing.bgp_processes {
            for peer_nbr in peer_bgp.neighbors.values() {
                if !local_ips.contains(&peer_nbr.peer_ip) {
                    continue;
                }
                let effective_peer_nbr = peer_bgp.effective_neighbor(peer_nbr);
                let peer_ips =
                    collect_peer_source_ips(&peer_dev.neutral, &peer_bgp.vrf, &effective_peer_nbr);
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

fn materialize_bgp_interface_neighbors(
    device_name: &str,
    device_model: &NeutralConfig,
    bgp: &BgpProcess,
    snapshot: &NetworkSnapshot,
    l1: &hier_config_topology::Layer1Topology,
    out: &mut BTreeMap<IpAddr, BgpNeighbor>,
) {
    for (ifname, if_nbr) in &bgp.interface_neighbors {
        let Some(local_if) = device_model.interfaces.get(ifname) else {
            continue;
        };
        if !local_if.is_enabled() {
            continue;
        }
        let local_ll = IpAddr::V6(hier_config_topology::deterministic_link_local_ipv6(
            device_name,
            ifname,
        ));
        let mut member_ports: Vec<&str> = vec![ifname.as_str()];
        for cand in device_model.interfaces.values() {
            if cand.is_enabled() && cand.bundle_id() == Some(ifname.as_str()) {
                member_ports.push(cand.name.as_str());
            }
        }
        for port in member_ports {
            let ep =
                hier_config_topology::NodeInterface::new(device_name.to_string(), port.to_string());
            for peer_ep in l1.neighbors(&ep) {
                let Some(peer_dev) = snapshot.devices().get(&peer_ep.node) else {
                    continue;
                };
                let Some(peer_ifname) =
                    resolve_routed_iface_name(&peer_dev.neutral, &peer_ep.interface)
                else {
                    continue;
                };
                let Some(peer_bgp) = peer_dev
                    .neutral
                    .routing
                    .bgp_processes
                    .iter()
                    .find(|pb| pb.interface_neighbors.contains_key(peer_ifname))
                else {
                    continue;
                };
                let peer_ll = IpAddr::V6(hier_config_topology::deterministic_link_local_ipv6(
                    &peer_ep.node,
                    peer_ifname,
                ));
                if out.contains_key(&peer_ll) {
                    continue;
                }
                let mut raw = BgpNeighbor::new(peer_ll);
                raw.local_address = Some(local_ll);
                raw.peer_group.clone_from(&if_nbr.peer_group);
                raw.remote_as = if_nbr.remote_as;
                raw.extended_nexthop = if_nbr.extended_nexthop;
                raw.activated = Some(true);
                let mut resolved = bgp.effective_neighbor(&raw);
                resolved.local_address = Some(local_ll);
                resolved.extended_nexthop |= if_nbr.extended_nexthop;
                if resolved.remote_as.is_none() {
                    let peer_presented = peer_bgp.confederation_id.unwrap_or(peer_bgp.local_as);
                    let local_presented = bgp.confederation_id.unwrap_or(bgp.local_as);
                    if !if_nbr.remote_as_external || peer_presented != local_presented {
                        resolved.remote_as = Some(peer_presented);
                    }
                }
                out.insert(peer_ll, resolved);
            }
        }
    }
}

fn resolve_routed_iface_name<'a>(model: &'a NeutralConfig, ifname: &'a str) -> Option<&'a str> {
    let mut cur = model.interfaces.get(ifname)?;
    if !cur.is_enabled() {
        return None;
    }
    for _ in 0..4 {
        let Some(bundle) = cur.bundle_id() else {
            break;
        };
        cur = model.interfaces.get(bundle)?;
        if !cur.is_enabled() {
            return None;
        }
    }
    Some(cur.name.as_str())
}

fn collect_peer_source_ips(
    config: &NeutralConfig,
    vrf: &str,
    peer_nbr: &BgpNeighbor,
) -> BTreeSet<IpAddr> {
    if let Some(ip) = peer_nbr.local_address {
        return BTreeSet::from([ip]);
    }
    if let Some(src_iface) = &peer_nbr.update_source {
        let mut ips = BTreeSet::new();
        if let Some(iface) = config.interfaces.get(src_iface)
            && iface.is_enabled()
        {
            for p in iface.ipv4_addresses() {
                ips.insert(IpAddr::V4(p.addr()));
            }
            for p in iface.ipv6_addresses() {
                ips.insert(IpAddr::V6(p.addr()));
            }
        }
        return ips;
    }
    let session_vrf = peer_nbr.session_vrf.as_deref().unwrap_or(vrf);
    collect_device_vrf_ips(config, session_vrf)
}

fn collect_device_vrf_ips(config: &NeutralConfig, vrf: &str) -> BTreeSet<IpAddr> {
    let mut ips = BTreeSet::new();
    for iface in config.interfaces.values() {
        if !iface.is_enabled() || iface.vrf().unwrap_or(DEFAULT_VRF) != vrf {
            continue;
        }
        for p in iface.ipv4_addresses() {
            ips.insert(IpAddr::V4(p.addr()));
        }
        for p in iface.ipv6_addresses() {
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
    let max_paths = if best.is_ebgp {
        bgp.maximum_paths_eibgp
            .or(bgp.maximum_paths_ebgp)
            .or(bgp.maximum_paths)
            .unwrap_or(1)
            .max(1) as usize
    } else {
        bgp.maximum_paths_eibgp
            .or(bgp.maximum_paths_ibgp)
            .or(bgp.maximum_paths)
            .unwrap_or(1)
            .max(1) as usize
    };
    if max_paths <= 1 || best.locally_originated || ranked_routes.len() <= 1 {
        return Vec::new();
    }

    let missing_med_as_worst = bgp.bestpath_med_missing_as_worst;
    let best_med = effective_bgp_med(best.med, missing_med_as_worst);
    let best_igp =
        cached_igp_cost(local_rib, route_arena, best.next_hop, igp_cost_cache).unwrap_or(u32::MAX);
    let allow_eibgp = bgp.maximum_paths_eibgp.is_some();
    let mut winners: Vec<ConvBgpRoute> = Vec::new();
    for candidate in ranked_routes.iter().skip(1) {
        if winners.len() >= max_paths {
            break;
        }
        let primary_attrs_match = candidate.locally_originated == best.locally_originated
            && candidate.weight == best.weight
            && candidate.local_preference == best.local_preference
            && candidate.as_path().len() == best.as_path().len();
        let med_ok = if bgp.always_compare_med || med_leading_as(candidate) == med_leading_as(best)
        {
            effective_bgp_med(candidate.med, missing_med_as_worst) == best_med
        } else {
            true
        };
        let secondary_attrs_match = candidate.origin == best.origin
            && med_ok
            && cached_igp_cost(local_rib, route_arena, candidate.next_hop, igp_cost_cache)
                .unwrap_or(u32::MAX)
                == best_igp;
        if !primary_attrs_match || !secondary_attrs_match {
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
    if winners.len() > 2 {
        winners[1..].sort_by(|a, b| {
            a.origin_router_id
                .cmp(&b.origin_router_id)
                .then_with(|| a.peer_ip.cmp(&b.peer_ip))
                .then_with(|| a.next_hop.cmp(&b.next_hop))
                .then_with(|| a.as_path().cmp(b.as_path()))
        });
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
    peer_node: &str,
    peer_bgp: &BgpProcess,
    peer_target_ip: IpAddr,
    local_ip: IpAddr,
    local_presented_as: u32,
) -> Option<BgpNeighbor> {
    if let Some(raw) = peer_bgp.neighbors.get(&local_ip) {
        return Some(peer_bgp.effective_neighbor(raw));
    }
    if !peer_bgp.interface_neighbors.is_empty()
        && matches!(local_ip, IpAddr::V6(v6) if (v6.segments()[0] & 0xffc0) == 0xfe80)
        && let Some((_, if_nbr)) = peer_bgp.interface_neighbors.iter().find(|(ifname, _)| {
            IpAddr::V6(hier_config_topology::deterministic_link_local_ipv6(
                peer_node, ifname,
            )) == peer_target_ip
        })
    {
        let mut raw = BgpNeighbor::new(local_ip);
        raw.local_address = Some(peer_target_ip);
        raw.peer_group.clone_from(&if_nbr.peer_group);
        raw.remote_as = if_nbr.remote_as;
        raw.extended_nexthop = if_nbr.extended_nexthop;
        raw.activated = Some(true);
        let mut resolved = peer_bgp.effective_neighbor(&raw);
        resolved.local_address = Some(peer_target_ip);
        resolved.extended_nexthop |= if_nbr.extended_nexthop;
        if resolved.remote_as.is_none() {
            let peer_presented = peer_bgp.confederation_id.unwrap_or(peer_bgp.local_as);
            if !if_nbr.remote_as_external || local_presented_as != peer_presented {
                resolved.remote_as = Some(local_presented_as);
            }
        }
        return Some(resolved);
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
    node: &'a str,
    vrf: &'a str,
    session_vrf: &'a str,
    dev: &'a hier_config_ir::NeutralDeviceConfig,
    bgp: &'a BgpProcess,
    nbr: std::borrow::Cow<'a, BgpNeighbor>,
    session_kind: BgpSessionKind,
    local_as_seen: u32,
    peer_as_seen: u32,
}

fn precompute_static_peer_resolution(
    device_name: &str,
    device_model: &NeutralConfig,
    bgp: &BgpProcess,
    nbr: &BgpNeighbor,
    snapshot: &NetworkSnapshot,
    ip_owner_index: &IpOwnerIndex,
) -> StaticPeerResolution {
    if !nbr.enabled || nbr.remote_as.is_none() {
        return StaticPeerResolution::NoPeer;
    }
    let local_session_vrf = nbr.session_vrf.as_deref().unwrap_or(bgp.vrf.as_str());
    let Some(local_ip) = resolve_static_local_bgp_ip(device_model, local_session_vrf, nbr) else {
        return StaticPeerResolution::Dynamic;
    };
    let Some(peer) = find_matching_bgp_peer(
        device_name,
        local_session_vrf,
        local_ip,
        bgp,
        nbr,
        snapshot,
        ip_owner_index,
    ) else {
        return StaticPeerResolution::NoPeer;
    };
    let peer_proc_idx = peer
        .dev
        .neutral
        .routing
        .bgp_processes
        .iter()
        .position(|p| std::ptr::eq(p, peer.bgp))
        .unwrap_or(0);
    let peer_router_id = effective_bgp_router_id(&peer.dev.neutral, peer.bgp);
    let cross_vrf_direct = peer.session_vrf != local_session_vrf
        && ip_in_same_subnet(device_model, local_session_vrf, local_ip, nbr.peer_ip);
    StaticPeerResolution::Matched(Box::new(PrecomputedPeerMatch {
        local_ip,
        peer_node: peer.node.to_string(),
        peer_vrf: peer.vrf.to_string(),
        peer_session_vrf: peer.session_vrf.to_string(),
        peer_proc_idx,
        peer_nbr: peer.nbr.into_owned(),
        peer_router_id,
        session_kind: peer.session_kind,
        local_as_seen: peer.local_as_seen,
        peer_as_seen: peer.peer_as_seen,
        cross_vrf_direct,
    }))
}

fn find_matching_bgp_peer<'a>(
    device_name: &str,
    local_session_vrf: &str,
    local_ip: IpAddr,
    bgp: &BgpProcess,
    nbr: &BgpNeighbor,
    snapshot: &'a NetworkSnapshot,
    ip_owner_index: &'a IpOwnerIndex,
) -> Option<MatchedBgpPeer<'a>> {
    let owners = ip_owner_index.get(&nbr.peer_ip)?;
    let local_presented_as = nbr
        .local_as
        .or(bgp.confederation_id)
        .unwrap_or(bgp.local_as);
    let same_vrf_owners = owners
        .iter()
        .filter(|(cand_vrf, _)| cand_vrf == local_session_vrf)
        .map(|(cand_vrf, node)| (node.as_str(), cand_vrf.as_str()));
    let cross_vrf_owners = owners
        .iter()
        .filter(|(cand_vrf, _)| cand_vrf != local_session_vrf)
        .map(|(cand_vrf, node)| (node.as_str(), cand_vrf.as_str()));

    same_vrf_owners
        .chain(cross_vrf_owners)
        .find_map(|(candidate_node, candidate_vrf)| {
            if candidate_node == device_name {
                return None;
            }
            let (node_key, dev) = snapshot.devices().get_key_value(candidate_node)?;
            for p_bgp in &dev.neutral.routing.bgp_processes {
                let Some(resolved_p_nbr) = find_peer_neighbor_including_dynamic(
                    candidate_node,
                    p_bgp,
                    nbr.peer_ip,
                    local_ip,
                    local_presented_as,
                ) else {
                    continue;
                };
                let peer_session_vrf = resolved_p_nbr
                    .session_vrf
                    .as_deref()
                    .unwrap_or(p_bgp.vrf.as_str());
                if peer_session_vrf != candidate_vrf {
                    continue;
                }
                if !resolved_p_nbr.enabled || nbr.password != resolved_p_nbr.password {
                    continue;
                }
                if let Some((session_kind, local_as_seen, peer_as_seen)) =
                    classify_bgp_session(bgp, nbr, p_bgp, &resolved_p_nbr)
                {
                    let session_vrf = if resolved_p_nbr.session_vrf.is_some() {
                        candidate_vrf
                    } else {
                        p_bgp.vrf.as_str()
                    };
                    return Some(MatchedBgpPeer {
                        node: node_key.as_str(),
                        vrf: p_bgp.vrf.as_str(),
                        session_vrf,
                        dev,
                        bgp: p_bgp,
                        nbr: std::borrow::Cow::Owned(resolved_p_nbr),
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
fn collect_peer_bgp_routes<'a>(
    device_name: &str,
    device_model: &NeutralConfig,
    bgp: &BgpProcess,
    local_router_id: Ipv4Addr,
    nbr: &BgpNeighbor,
    static_peer: Option<&'a StaticPeerResolution>,
    local_rib: Option<&PackedVrfRib>,
    local_conditions: &Arc<BTreeSet<String>>,
    snapshot: &'a NetworkSnapshot,
    packed_ribs: &PackedRibMap,
    route_arena: &RouteArena,
    prev_bgp: &PackedBgpTableMap,
    prev_bgp_all_overrides: &PackedBgpTableMap,
    peer_export_cache: Option<&PeerExportCache>,
    ip_owner_index: &'a IpOwnerIndex,
    direct_l3_pairs: &DirectL3Pairs,
    nh_cache: &mut BgpNhResolutionCache,
    attr_cache: &mut BgpAttrCache,
    candidates: &mut FxHashMap<IpPrefix, Vec<ConvBgpRoute>>,
) {
    if !nbr.enabled || nbr.remote_as.is_none() {
        return;
    }
    let vrf = &bgp.vrf;
    let local_session_vrf = nbr.session_vrf.as_deref().unwrap_or(vrf.as_str());
    let local_session_rib = if local_session_vrf == vrf.as_str() {
        local_rib
    } else {
        packed_ribs
            .get(device_name)
            .and_then(|m| m.get(local_session_vrf))
    };

    let (local_ip, peer, peer_router_id, cross_vrf_direct) = match static_peer {
        Some(StaticPeerResolution::NoPeer) => return,
        Some(StaticPeerResolution::Matched(m)) => {
            let Some(dev) = snapshot.devices().get(&m.peer_node) else {
                return;
            };
            let peer_bgp = &dev.neutral.routing.bgp_processes[m.peer_proc_idx];
            let peer = MatchedBgpPeer {
                node: m.peer_node.as_str(),
                vrf: m.peer_vrf.as_str(),
                session_vrf: m.peer_session_vrf.as_str(),
                dev,
                bgp: peer_bgp,
                nbr: std::borrow::Cow::Borrowed(&m.peer_nbr),
                session_kind: m.session_kind,
                local_as_seen: m.local_as_seen,
                peer_as_seen: m.peer_as_seen,
            };
            (m.local_ip, peer, m.peer_router_id, m.cross_vrf_direct)
        }
        Some(StaticPeerResolution::Dynamic) | None => {
            let Some(local_ip) = resolve_local_bgp_ip_packed(
                device_model,
                local_session_vrf,
                nbr,
                local_session_rib,
                route_arena,
            ) else {
                return;
            };
            let Some(peer) = find_matching_bgp_peer(
                device_name,
                local_session_vrf,
                local_ip,
                bgp,
                nbr,
                snapshot,
                ip_owner_index,
            ) else {
                return;
            };
            let peer_router_id = effective_bgp_router_id(&peer.dev.neutral, peer.bgp);
            let cross_vrf_direct = peer.session_vrf != local_session_vrf
                && ip_in_same_subnet(device_model, local_session_vrf, local_ip, nbr.peer_ip);
            (local_ip, peer, peer_router_id, cross_vrf_direct)
        }
    };

    let peer_loc_opt = bgp_table_get(prev_bgp, peer.node, peer.vrf);
    if !peer.nbr.default_originate
        && !peer.bgp.export_active_rib_routes
        && peer_loc_opt.is_none_or(PackedBgpTable::is_empty)
    {
        return;
    }

    let is_ebgp = peer.session_kind != BgpSessionKind::Ibgp;
    let peer_rib = packed_ribs.get(peer.node).and_then(|m| m.get(peer.vrf));
    let peer_session_rib = if peer.session_vrf == peer.vrf {
        peer_rib
    } else {
        packed_ribs
            .get(peer.node)
            .and_then(|m| m.get(peer.session_vrf))
    };
    let mut session_igp_cache = FxHashMap::default();
    let reachable_cache = if local_session_vrf == vrf.as_str() {
        &mut nh_cache.igp_cost
    } else {
        &mut session_igp_cache
    };
    if !cross_vrf_direct
        && !bgp_session_reachable(
            local_session_vrf,
            local_ip,
            nbr,
            &peer.nbr,
            is_ebgp,
            local_session_rib,
            peer_session_rib,
            route_arena,
            direct_l3_pairs,
            reachable_cache,
        )
    {
        return;
    }

    let peer_conditions = compute_satisfied_route_conditions(
        peer.node,
        &peer.dev.neutral,
        packed_ribs,
        prev_bgp,
        route_arena,
    );

    if peer.nbr.default_originate
        && let Some(default_route) = evaluate_default_originate(
            peer.session_kind,
            peer.local_as_seen,
            peer.peer_as_seen,
            bgp,
            nbr,
            device_model,
            local_conditions,
            peer.bgp,
            &peer.nbr,
            &peer.dev.neutral,
            &peer_conditions,
            peer_router_id,
            local_rib,
            peer_rib,
            route_arena,
            peer_loc_opt,
            nh_cache,
            attr_cache,
        )
    {
        candidates
            .entry(default_route.prefix)
            .or_default()
            .push(default_route);
    }

    if let Some(peer_loc) = peer_loc_opt {
        if peer.nbr.add_path_send && nbr.add_path_receive {
            let peer_all = bgp_table_get(prev_bgp_all_overrides, peer.node, peer.vrf);
            ingest_peer_advertisements(
                peer_loc.iter().flat_map(|entry| {
                    let (tbl, slice) = peer_all
                        .and_then(|t| {
                            let s = t.lookup_prefix_id(entry.prefix);
                            (!s.is_empty()).then_some((t, s))
                        })
                        .unwrap_or_else(|| (peer_loc, std::slice::from_ref(entry)));
                    slice.iter().map(move |&e| (tbl, e))
                }),
                &peer,
                &peer_conditions,
                local_ip,
                local_router_id,
                bgp,
                nbr,
                device_model,
                local_conditions,
                peer_router_id,
                local_rib,
                route_arena,
                nh_cache,
                attr_cache,
                candidates,
            );
        } else if peer.session_kind == BgpSessionKind::Ibgp && peer.nbr.advertise_external {
            let peer_all = bgp_table_get(prev_bgp_all_overrides, peer.node, peer.vrf);
            ingest_peer_advertisements(
                peer_loc.iter().flat_map(|&entry| {
                    let extra_ebgp = route_arena
                        .path_attrs
                        .get(entry.attr)
                        .filter(|attrs| !attrs.is_ebgp && !attrs.locally_originated)
                        .and(peer_all)
                        .and_then(|all_tbl| {
                            all_tbl
                                .lookup_prefix_id(entry.prefix)
                                .iter()
                                .copied()
                                .find(|e| {
                                    route_arena
                                        .path_attrs
                                        .get(e.attr)
                                        .is_some_and(|a| a.is_ebgp)
                                })
                                .map(|ebgp_entry| (all_tbl, ebgp_entry))
                        });
                    std::iter::once((peer_loc, entry)).chain(extra_ebgp)
                }),
                &peer,
                &peer_conditions,
                local_ip,
                local_router_id,
                bgp,
                nbr,
                device_model,
                local_conditions,
                peer_router_id,
                local_rib,
                route_arena,
                nh_cache,
                attr_cache,
                candidates,
            );
        } else if let Some(cached_entries) = peer_export_cache.and_then(|cache| {
            if (peer.nbr.export_policy.is_none() && peer.nbr.export_policy_chain.is_empty())
                || peer.nbr.filter_list_out.is_some()
                || !peer.nbr.conditional_advertisements.is_empty()
            {
                return None;
            }
            cache.get(
                peer.node,
                peer.vrf,
                peer.nbr.export_policy.as_deref(),
                &peer.nbr.export_policy_chain,
            )
        }) {
            ingest_cached_peer_advertisements(
                cached_entries,
                &peer,
                local_ip,
                local_router_id,
                bgp,
                nbr,
                device_model,
                local_conditions,
                peer_router_id,
                local_rib,
                route_arena,
                nh_cache,
                attr_cache,
                candidates,
            );
        } else {
            ingest_peer_advertisements(
                peer_loc.iter().map(|&e| (peer_loc, e)),
                &peer,
                &peer_conditions,
                local_ip,
                local_router_id,
                bgp,
                nbr,
                device_model,
                local_conditions,
                peer_router_id,
                local_rib,
                route_arena,
                nh_cache,
                attr_cache,
                candidates,
            );
        }
    }

    if peer.bgp.export_active_rib_routes
        && (peer.nbr.export_policy.is_some() || !peer.nbr.export_policy_chain.is_empty())
        && let Some(active_peer_rib) = peer_rib
    {
        export_peer_active_rib_routes(
            active_peer_rib,
            &peer,
            &peer_conditions,
            bgp,
            nbr,
            device_model,
            local_conditions,
            peer_router_id,
            local_rib,
            route_arena,
            nh_cache,
            attr_cache,
            candidates,
        );
    } else if peer.vrf != DEFAULT_VRF
        && peer.session_kind == BgpSessionKind::ExternalEbgp
        && let Some(active_peer_rib) = peer_rib
    {
        let default_lp = effective_default_local_pref(peer.bgp);
        for entry in active_peer_rib.iter() {
            if entry.protocol() != RouteProtocol::EvpnType5 {
                continue;
            }
            let Some(prefix) = route_arena.prefixes.get(entry.prefix) else {
                continue;
            };
            let (metric, tag) = active_peer_rib.decode_metric_tag(*entry);
            export_single_active_rib_candidate(
                prefix,
                metric,
                tag,
                BgpOrigin::Igp,
                "bgp",
                (Some(hier_config_ir::RouteSourceProtocol::Bgp), false),
                &[],
                None,
                None,
                None,
                default_lp,
                &peer,
                &peer_conditions,
                bgp,
                nbr,
                device_model,
                local_conditions,
                peer_router_id,
                local_rib,
                route_arena,
                nh_cache,
                attr_cache,
                candidates,
            );
        }
    }
}

fn export_policy_mentions_local_protocol(
    model: &NeutralConfig,
    single: Option<&str>,
    chain: &[String],
) -> bool {
    fn visit(model: &NeutralConfig, name: &str, visited: &mut BTreeSet<String>) -> bool {
        if !visited.insert(name.to_string()) {
            return false;
        }
        let Some(rp) = model.policy.route_policies.get(name) else {
            return false;
        };
        for stmt in &rp.statements {
            if stmt
                .match_protocols
                .iter()
                .any(|p| p.eq_ignore_ascii_case("local"))
            {
                return true;
            }
            if let Some(c) = &stmt.call_policy
                && visit(model, c, visited)
            {
                return true;
            }
            for m in &stmt.match_policies {
                if visit(model, m, visited) {
                    return true;
                }
            }
        }
        false
    }
    let mut visited = BTreeSet::new();
    if !chain.is_empty() {
        chain.iter().any(|p| visit(model, p, &mut visited))
    } else if let Some(s) = single {
        visit(model, s, &mut visited)
    } else {
        false
    }
}

#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    clippy::cognitive_complexity
)]
fn export_single_active_rib_candidate(
    prefix: IpPrefix,
    metric: u32,
    tag: Option<u32>,
    origin: BgpOrigin,
    protocol_str: &'static str,
    source_meta: (Option<hier_config_ir::RouteSourceProtocol>, bool),
    init_as_path: &[u32],
    init_color: Option<u32>,
    init_color2: Option<u32>,
    nh_iface: Option<&str>,
    default_lp: u32,
    peer: &MatchedBgpPeer<'_>,
    peer_conditions: &Arc<BTreeSet<String>>,
    bgp: &BgpProcess,
    nbr: &BgpNeighbor,
    device_model: &NeutralConfig,
    local_conditions: &Arc<BTreeSet<String>>,
    peer_router_id: Ipv4Addr,
    local_rib: Option<&PackedVrfRib>,
    route_arena: &RouteArena,
    nh_cache: &mut BgpNhResolutionCache,
    attr_cache: &mut BgpAttrCache,
    candidates: &mut FxHashMap<IpPrefix, Vec<ConvBgpRoute>>,
) {
    if let Some(dl) = &peer.nbr.distribute_list_out
        && !distribute_list_permits(&peer.dev.neutral, dl, prefix)
    {
        return;
    }
    let mut ctx = RoutePolicyContext {
        prefix,
        local_preference: default_lp,
        metric,
        as_path: init_as_path.to_vec(),
        communities: BTreeSet::new(),
        next_hop: None,
        origin: Some(origin),
        tag,
        color: init_color,
        color2: init_color2,
        satisfied_conditions: Arc::clone(peer_conditions),
        source_vrf: Some(peer.vrf.to_string()),
        next_hop_self: false,
        protocol: Some(protocol_str),
        weight: None,
        source_protocol: source_meta.0,
        is_external_route: source_meta.1,
    };
    if !apply_neighbor_policy(
        &peer.dev.neutral,
        peer.nbr.export_policy.as_deref(),
        &peer.nbr.export_policy_chain,
        &mut ctx,
        nh_iface,
    ) {
        return;
    }
    if let Some(fl) = &peer.nbr.filter_list_out
        && !filter_list_permits(&peer.dev.neutral, fl, &ctx.as_path)
    {
        return;
    }
    let mut confed_as_path = Vec::new();
    if !apply_as_path_and_loop_check(
        peer.session_kind,
        peer.local_as_seen,
        peer.peer_as_seen,
        bgp,
        nbr,
        peer.bgp,
        &peer.nbr,
        &mut ctx,
        &mut confed_as_path,
    ) {
        return;
    }
    let advertised_nh = ctx.next_hop.unwrap_or(nbr.peer_ip);
    if nh_cache.is_local_active_ip(device_model, &bgp.vrf, advertised_nh) {
        return;
    }
    ctx.next_hop = Some(advertised_nh);
    ctx.next_hop_self = false;
    ctx.weight = None;
    if let Some(dl) = &nbr.distribute_list_in
        && !distribute_list_permits(device_model, dl, prefix)
    {
        return;
    }
    if let Some(fl) = &nbr.filter_list_in
        && !filter_list_permits(device_model, fl, &ctx.as_path)
    {
        return;
    }
    if nbr.import_policy.is_some() || !nbr.import_policy_chain.is_empty() {
        ctx.satisfied_conditions = Arc::clone(local_conditions);
        ctx.source_vrf = Some(bgp.vrf.clone());
        ctx.protocol = Some("bgp");
        let in_iface = nh_cache.resolve_egress_iface(local_rib, route_arena, advertised_nh);
        if !apply_neighbor_policy(
            device_model,
            nbr.import_policy.as_deref(),
            &nbr.import_policy_chain,
            &mut ctx,
            in_iface,
        ) {
            return;
        }
    }
    if peer.session_kind == BgpSessionKind::ExternalEbgp
        && has_graceful_shutdown_community(&ctx.communities)
    {
        ctx.local_preference = 0;
    }
    let final_nh = ctx.next_hop.unwrap_or(advertised_nh);
    if !next_hop_family_compatible(prefix, final_nh, nbr, &peer.nbr) {
        return;
    }
    if final_nh != advertised_nh && nh_cache.is_local_active_ip(device_model, &bgp.vrf, final_nh) {
        return;
    }
    if resolve_bgp_next_hop_cost_with_policy(
        device_model,
        bgp,
        local_rib,
        route_arena,
        prefix,
        final_nh,
        nh_cache,
    )
    .is_none()
    {
        return;
    }
    let attrs = attr_cache.intern_owned_full(
        ctx.as_path,
        confed_as_path,
        ctx.communities,
        None,
        ctx.color,
        ctx.color2,
    );
    candidates.entry(prefix).or_default().push(ConvBgpRoute {
        prefix,
        next_hop: final_nh,
        is_ebgp: peer.session_kind == BgpSessionKind::ExternalEbgp,
        weight: ctx.weight.or(nbr.weight).unwrap_or(0),
        local_preference: ctx.local_preference,
        origin: ctx.origin.unwrap_or(origin),
        med: ctx.metric,
        tag: ctx.tag,
        origin_router_id: peer_router_id,
        peer_ip: nbr.peer_ip,
        locally_originated: false,
        attrs,
    });
}

#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    clippy::cognitive_complexity
)]
fn export_peer_active_rib_routes(
    peer_rib: &PackedVrfRib,
    peer: &MatchedBgpPeer<'_>,
    peer_conditions: &Arc<BTreeSet<String>>,
    bgp: &BgpProcess,
    nbr: &BgpNeighbor,
    device_model: &NeutralConfig,
    local_conditions: &Arc<BTreeSet<String>>,
    peer_router_id: Ipv4Addr,
    local_rib: Option<&PackedVrfRib>,
    route_arena: &RouteArena,
    nh_cache: &mut BgpNhResolutionCache,
    attr_cache: &mut BgpAttrCache,
    candidates: &mut FxHashMap<IpPrefix, Vec<ConvBgpRoute>>,
) {
    let default_lp = effective_default_local_pref(peer.bgp);
    for entry in peer_rib.iter() {
        let proto = entry.protocol();
        if matches!(proto, RouteProtocol::Ebgp | RouteProtocol::Ibgp) {
            continue;
        }
        let Some(prefix) = route_arena.prefixes.get(entry.prefix) else {
            continue;
        };
        let (metric, tag) = peer_rib.decode_metric_tag(*entry);
        let nh_iface = route_arena
            .next_hop_groups
            .get(entry.nh_group)
            .and_then(|nhs| {
                nhs.iter().find_map(|nh| match *nh {
                    CompactNextHop::Connected { iface } | CompactNextHop::Forward { iface, .. } => {
                        peer_rib
                            .ifaces()
                            .get(usize::from(iface.0))
                            .map(String::as_str)
                    }
                    _ => None,
                })
            });
        let (st_as, st_c1, st_c2) = if proto == RouteProtocol::Static {
            find_static_route_attrs(&peer.dev.neutral, peer.vrf, prefix)
        } else {
            (&[][..], None, None)
        };
        let source_meta = source_protocol_for_rib_entry(proto);
        let origin = if matches!(proto, RouteProtocol::Connected | RouteProtocol::EvpnType5) {
            BgpOrigin::Igp
        } else {
            BgpOrigin::Incomplete
        };
        export_single_active_rib_candidate(
            prefix,
            metric,
            tag,
            origin,
            rib_protocol_policy_name(proto),
            source_meta,
            st_as,
            st_c1,
            st_c2,
            nh_iface,
            default_lp,
            peer,
            peer_conditions,
            bgp,
            nbr,
            device_model,
            local_conditions,
            peer_router_id,
            local_rib,
            route_arena,
            nh_cache,
            attr_cache,
            candidates,
        );
    }

    // LV#129: synthesize Junos `[Local/0]` /32 host routes for active `<32` interface
    // addresses when the export policy matches `from protocol local`.
    if export_policy_mentions_local_protocol(
        &peer.dev.neutral,
        peer.nbr.export_policy.as_deref(),
        &peer.nbr.export_policy_chain,
    ) {
        for iface in peer.dev.neutral.interfaces.values() {
            if !iface.is_enabled() || iface.vrf().unwrap_or(DEFAULT_VRF) != peer.vrf {
                continue;
            }
            for addr in iface.ipv4_addresses() {
                if addr.prefix_len() >= 32 {
                    continue;
                }
                let Ok(host_v4) = Ipv4Prefix::new(addr.addr(), 32) else {
                    continue;
                };
                let host_pfx = IpPrefix::V4(host_v4);
                export_single_active_rib_candidate(
                    host_pfx,
                    0,
                    None,
                    BgpOrigin::Igp,
                    "local",
                    (Some(hier_config_ir::RouteSourceProtocol::Connected), false),
                    &[],
                    None,
                    None,
                    Some(iface.name.as_str()),
                    default_lp,
                    peer,
                    peer_conditions,
                    bgp,
                    nbr,
                    device_model,
                    local_conditions,
                    peer_router_id,
                    local_rib,
                    route_arena,
                    nh_cache,
                    attr_cache,
                    candidates,
                );
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn ingest_peer_advertisements<'a>(
    routes: impl Iterator<Item = (&'a PackedBgpTable, PackedBgpEntry)>,
    peer: &MatchedBgpPeer<'_>,
    peer_conditions: &Arc<BTreeSet<String>>,
    local_ip: IpAddr,
    local_router_id: Ipv4Addr,
    bgp: &BgpProcess,
    nbr: &BgpNeighbor,
    device_model: &NeutralConfig,
    local_conditions: &Arc<BTreeSet<String>>,
    peer_router_id: Ipv4Addr,
    local_rib: Option<&PackedVrfRib>,
    route_arena: &RouteArena,
    nh_cache: &mut BgpNhResolutionCache,
    attr_cache: &mut BgpAttrCache,
    candidates: &mut FxHashMap<IpPrefix, Vec<ConvBgpRoute>>,
) {
    let mut fast_attr_memo: FxHashMap<PathAttrId, Option<SharedBgpAttrsHandle>> =
        FxHashMap::default();
    let mut ibgp_src_memo: FxHashMap<IpAddr, (bool, bool)> = FxHashMap::default();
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
            local_conditions,
            peer.bgp,
            &peer.nbr,
            &peer.dev.neutral,
            peer_conditions,
            peer_router_id,
            local_rib,
            route_arena,
            nh_cache,
            attr_cache,
            &mut fast_attr_memo,
            &mut ibgp_src_memo,
        ) {
            candidates.entry(learned.prefix).or_default().push(learned);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn ingest_cached_peer_advertisements(
    cached_entries: &[CachedExportEntry],
    peer: &MatchedBgpPeer<'_>,
    local_ip: IpAddr,
    local_router_id: Ipv4Addr,
    bgp: &BgpProcess,
    nbr: &BgpNeighbor,
    device_model: &NeutralConfig,
    local_conditions: &Arc<BTreeSet<String>>,
    peer_router_id: Ipv4Addr,
    local_rib: Option<&PackedVrfRib>,
    route_arena: &RouteArena,
    nh_cache: &mut BgpNhResolutionCache,
    attr_cache: &mut BgpAttrCache,
    candidates: &mut FxHashMap<IpPrefix, Vec<ConvBgpRoute>>,
) {
    let has_import_policy = nbr.import_policy.is_some() || !nbr.import_policy_chain.is_empty();
    let mut fast_export_attr_memo: FxHashMap<usize, Option<SharedBgpAttrsHandle>> =
        FxHashMap::default();
    for cached in cached_entries {
        if let Some(learned) = evaluate_cached_bgp_advertisement(
            cached,
            has_import_policy,
            peer.session_kind,
            peer.local_as_seen,
            peer.peer_as_seen,
            local_ip,
            local_router_id,
            bgp,
            nbr,
            device_model,
            local_conditions,
            peer.bgp,
            &peer.nbr,
            &peer.dev.neutral,
            peer_router_id,
            local_rib,
            route_arena,
            nh_cache,
            attr_cache,
            &mut fast_export_attr_memo,
        ) {
            candidates.entry(learned.prefix).or_default().push(learned);
        }
    }
}

fn ip_in_same_subnet(config: &NeutralConfig, vrf: &str, local_ip: IpAddr, peer_ip: IpAddr) -> bool {
    for iface in config.interfaces.values() {
        if !iface.is_enabled() || iface.vrf().unwrap_or(DEFAULT_VRF) != vrf {
            continue;
        }
        match (local_ip, peer_ip) {
            (IpAddr::V4(l), IpAddr::V4(p))
                if iface
                    .ipv4_addresses()
                    .iter()
                    .any(|pref| pref.addr() == l && pref.canonical().contains(p)) =>
            {
                return true;
            }
            (IpAddr::V6(l), IpAddr::V6(p))
                if iface
                    .ipv6_addresses()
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
    if let Some(acl) = config.ipv4_acls().and_then(|m| m.get(list_name)) {
        return acl_matches_route_prefix(acl, prefix);
    }
    if let Some(pl) = config.policy.prefix_lists.get(list_name) {
        return prefix_list_matches(pl, prefix);
    }
    false
}

fn apply_neighbor_policy(
    config: &NeutralConfig,
    single: Option<&str>,
    chain: &[String],
    ctx: &mut RoutePolicyContext,
    next_hop_interface: Option<&str>,
) -> bool {
    let junos_bgp_default = if ctx.protocol == Some("bgp")
        && config.routing.bgp_processes.iter().any(|b| {
            b.export_active_rib_routes
                && b.deterministic_med
                && ctx.source_vrf.as_deref().is_none_or(|sv| sv == b.vrf)
        }) {
        Some(RoutePolicyAction::Permit)
    } else {
        None
    };
    if !chain.is_empty() {
        return hier_config_ir::evaluate_policy_chain_with_default(
            chain,
            ctx,
            &config.policy.prefix_lists,
            &config.policy.community_lists,
            &config.policy.as_path_lists,
            config.ipv4_acls_or_empty(),
            &config.policy.route_policies,
            next_hop_interface,
            junos_bgp_default,
        );
    }
    if let Some(name) = single {
        let Some(pol) = config.policy.route_policies.get(name) else {
            return config.routing.bgp_processes.iter().any(|b| {
                b.undefined_route_map_permits
                    && ctx.source_vrf.as_deref().is_none_or(|sv| sv == b.vrf)
            });
        };
        return hier_config_ir::evaluate_route_policy_full_with_default(
            pol,
            ctx,
            &config.policy.prefix_lists,
            &config.policy.community_lists,
            &config.policy.as_path_lists,
            config.ipv4_acls_or_empty(),
            &config.policy.route_policies,
            next_hop_interface,
            junos_bgp_default,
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
            || !s.match_interfaces.is_empty()
            || s.match_color.is_some()
            || s.match_color2.is_some()
            || !s.match_conditions.is_empty()
            || !s.match_instances.is_empty()
            || !s.match_protocols.is_empty()
            || !s.match_policies.is_empty()
    })
}

#[allow(clippy::too_many_arguments)]
fn default_originate_condition_met(
    pol: &RoutePolicy,
    peer_model: &NeutralConfig,
    peer_vrf: &str,
    peer_conditions: &Arc<BTreeSet<String>>,
    peer_rib: Option<&PackedVrfRib>,
    route_arena: &RouteArena,
    peer_bgp_routes: Option<&PackedBgpTable>,
    out_ctx: &mut RoutePolicyContext,
) -> bool {
    if let Some(rib) = peer_rib {
        for entry in rib.iter() {
            let Some(prefix) = route_arena.prefixes.get(entry.prefix) else {
                continue;
            };
            let (metric, tag) = rib.decode_metric_tag(*entry);
            let nh_iface = route_arena
                .next_hop_groups
                .get(entry.nh_group)
                .and_then(|nhs| {
                    nhs.iter().find_map(|nh| match *nh {
                        CompactNextHop::Connected { iface }
                        | CompactNextHop::Forward { iface, .. } => {
                            rib.ifaces().get(usize::from(iface.0)).map(String::as_str)
                        }
                        _ => None,
                    })
                });
            let mut probe = RoutePolicyContext::new(prefix);
            probe.metric = metric;
            probe.tag = tag;
            probe.satisfied_conditions = Arc::clone(peer_conditions);
            probe.source_vrf = Some(peer_vrf.to_string());
            probe.protocol = Some(rib_protocol_policy_name(entry.protocol()));
            if evaluate_route_policy_full_with_interface(
                pol,
                &mut probe,
                &peer_model.policy.prefix_lists,
                &peer_model.policy.community_lists,
                &peer_model.policy.as_path_lists,
                peer_model.ipv4_acls_or_empty(),
                &peer_model.policy.route_policies,
                nh_iface,
            ) {
                apply_default_originate_mutations(pol, out_ctx, &peer_model.policy.community_lists);
                return true;
            }
        }
    }
    if let Some(bgp_table) = peer_bgp_routes {
        for &entry in bgp_table.iter() {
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
                communities: if attrs.communities.is_empty() && attrs.ext_communities.is_empty() {
                    BTreeSet::new()
                } else {
                    route_arena.path_attrs.reconstruct_communities(attrs)
                },
                next_hop: Some(next_hop),
                origin: Some(attrs.origin),
                tag: attrs.tag,
                color: attrs.color,
                color2: attrs.color2,
                satisfied_conditions: Arc::clone(peer_conditions),
                source_vrf: Some(peer_vrf.to_string()),
                next_hop_self: false,
                protocol: Some("bgp"),
                weight: None,
                source_protocol: Some(hier_config_ir::RouteSourceProtocol::Bgp),
                is_external_route: attrs.is_ebgp,
            };
            if evaluate_route_policy_full(
                pol,
                &mut probe,
                &peer_model.policy.prefix_lists,
                &peer_model.policy.community_lists,
                &peer_model.policy.as_path_lists,
                peer_model.ipv4_acls_or_empty(),
                &peer_model.policy.route_policies,
            ) {
                apply_default_originate_mutations(pol, out_ctx, &peer_model.policy.community_lists);
                return true;
            }
        }
    }
    false
}

fn apply_default_originate_mutations(
    pol: &RoutePolicy,
    ctx: &mut RoutePolicyContext,
    community_lists: &BTreeMap<String, hier_config_ir::CommunityList>,
) {
    let Some(stmt) = pol
        .statements
        .iter()
        .find(|s| s.action == RoutePolicyAction::Permit)
    else {
        return;
    };
    if let Some(lp) = stmt.set_local_preference {
        ctx.local_preference = lp;
    }
    if let Some(med) = stmt.set_metric {
        ctx.metric = med;
    }
    if let Some(nh) = stmt.set_next_hop {
        ctx.next_hop = Some(nh);
    }
    if !stmt.set_as_path_prepend.is_empty() {
        let mut prepended = stmt.set_as_path_prepend.clone();
        prepended.extend(ctx.as_path.iter().copied());
        ctx.as_path = prepended;
    }
    if !stmt.set_communities.is_empty() {
        ctx.communities = stmt.set_communities.iter().cloned().collect();
    }
    for del in &stmt.delete_communities {
        if let Some(cl) = community_lists.get(del) {
            ctx.communities
                .retain(|c| !cl.matches(&BTreeSet::from([c.clone()])));
        } else {
            ctx.communities.remove(del);
        }
    }
    for comm in &stmt.add_communities {
        ctx.communities.insert(comm.clone());
    }
    if let Some(origin) = stmt.set_origin {
        ctx.origin = Some(origin);
    }
    if let Some(tag) = stmt.set_tag {
        ctx.tag = Some(tag);
    }
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn evaluate_default_originate(
    session_kind: BgpSessionKind,
    local_as_seen: u32,
    peer_as_seen: u32,
    bgp: &BgpProcess,
    nbr: &BgpNeighbor,
    device_model: &NeutralConfig,
    local_conditions: &Arc<BTreeSet<String>>,
    peer_bgp: &BgpProcess,
    peer_nbr: &BgpNeighbor,
    peer_model: &NeutralConfig,
    peer_conditions: &Arc<BTreeSet<String>>,
    peer_router_id: Ipv4Addr,
    local_rib: Option<&PackedVrfRib>,
    peer_rib: Option<&PackedVrfRib>,
    route_arena: &RouteArena,
    peer_bgp_routes: Option<&PackedBgpTable>,
    nh_cache: &mut BgpNhResolutionCache,
    attr_cache: &mut BgpAttrCache,
) -> Option<ConvBgpRoute> {
    let default_prefix = IpPrefix::V4(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0).ok()?);
    let mut ctx = RoutePolicyContext::new(default_prefix);
    ctx.local_preference = effective_default_local_pref(bgp);
    ctx.origin = Some(BgpOrigin::Igp);
    ctx.satisfied_conditions = Arc::clone(peer_conditions);
    ctx.source_vrf = Some(peer_bgp.vrf.clone());

    if let Some(rm_name) = &peer_nbr.default_originate_route_map {
        let pol = peer_model.policy.route_policies.get(rm_name)?;
        if policy_has_match_clauses(pol) {
            if !default_originate_condition_met(
                pol,
                peer_model,
                &peer_bgp.vrf,
                peer_conditions,
                peer_rib,
                route_arena,
                peer_bgp_routes,
                &mut ctx,
            ) {
                return None;
            }
        } else if !evaluate_route_policy_full(
            pol,
            &mut ctx,
            &peer_model.policy.prefix_lists,
            &peer_model.policy.community_lists,
            &peer_model.policy.as_path_lists,
            peer_model.ipv4_acls_or_empty(),
            &peer_model.policy.route_policies,
        ) {
            return None;
        }
    }

    if !peer_nbr.send_community {
        ctx.communities.clear();
    }

    if let Some(fl) = &peer_nbr.filter_list_out
        && !filter_list_permits(peer_model, fl, &ctx.as_path)
    {
        return None;
    }

    let mut confed_as_path = Vec::new();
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

    let advertised_nh = ctx.next_hop.unwrap_or(nbr.peer_ip);
    if nh_cache.is_local_active_ip(device_model, &bgp.vrf, advertised_nh) {
        return None;
    }
    ctx.next_hop = Some(advertised_nh);
    ctx.next_hop_self = false;
    ctx.weight = None;

    if let Some(dl) = &nbr.distribute_list_in
        && !distribute_list_permits(device_model, dl, default_prefix)
    {
        return None;
    }
    if let Some(fl) = &nbr.filter_list_in
        && !filter_list_permits(device_model, fl, &ctx.as_path)
    {
        return None;
    }

    if nbr.import_policy.is_some() || !nbr.import_policy_chain.is_empty() {
        ctx.satisfied_conditions = Arc::clone(local_conditions);
        ctx.source_vrf = Some(bgp.vrf.clone());
        ctx.protocol = Some("bgp");
        let nh_iface = nh_cache.resolve_egress_iface(local_rib, route_arena, advertised_nh);
        if !apply_neighbor_policy(
            device_model,
            nbr.import_policy.as_deref(),
            &nbr.import_policy_chain,
            &mut ctx,
            nh_iface,
        ) {
            return None;
        }
    }

    if session_kind == BgpSessionKind::ExternalEbgp
        && has_graceful_shutdown_community(&ctx.communities)
    {
        ctx.local_preference = 0;
    }

    let final_nh = ctx.next_hop.unwrap_or(advertised_nh);
    if !next_hop_family_compatible(default_prefix, final_nh, nbr, peer_nbr) {
        return None;
    }
    if final_nh != advertised_nh && nh_cache.is_local_active_ip(device_model, &bgp.vrf, final_nh) {
        return None;
    }
    resolve_bgp_next_hop_cost_with_policy(
        device_model,
        bgp,
        local_rib,
        route_arena,
        default_prefix,
        final_nh,
        nh_cache,
    )?;

    let attrs = attr_cache.intern_owned_full(
        ctx.as_path,
        confed_as_path,
        ctx.communities,
        None,
        ctx.color,
        ctx.color2,
    );
    Some(ConvBgpRoute {
        prefix: default_prefix,
        next_hop: final_nh,
        is_ebgp: session_kind == BgpSessionKind::ExternalEbgp,
        weight: ctx.weight.or(nbr.weight).unwrap_or(0),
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

const fn is_local_as_for_loop_check(bgp: &BgpProcess, local_as_seen: u32, asn: u32) -> bool {
    asn == local_as_seen
        || asn == bgp.local_as
        || matches!(bgp.confederation_id, Some(cid) if cid == asn)
}

const fn egress_prepended_asns(
    peer_bgp: &BgpProcess,
    peer_nbr: &BgpNeighbor,
    peer_as_seen: u32,
) -> (u32, Option<u32>) {
    if let Some(las) = peer_nbr.local_as {
        // When exiting a confederation via `local-as`, never leak the member sub-AS;
        // use `confederation_id` as the global AS and avoid duplicating if `las == global_as`.
        let peer_global_as = match peer_bgp.confederation_id {
            Some(cid) => cid,
            None => peer_bgp.local_as,
        };
        if peer_nbr.local_as_replace_as || las == peer_global_as {
            (las, None)
        } else {
            (las, Some(peer_global_as))
        }
    } else {
        (peer_as_seen, None)
    }
}

const fn next_hop_family_compatible(
    prefix: IpPrefix,
    next_hop: IpAddr,
    nbr: &BgpNeighbor,
    peer_nbr: &BgpNeighbor,
) -> bool {
    match (prefix, next_hop) {
        (IpPrefix::V4(_), IpAddr::V4(_)) | (IpPrefix::V6(_), IpAddr::V6(_)) => true,
        (IpPrefix::V4(_), IpAddr::V6(_)) => nbr.extended_nexthop && peer_nbr.extended_nexthop,
        (IpPrefix::V6(_), IpAddr::V4(_)) => false,
    }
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
    // Junos `color` / `color2` (`snapshots/junos_policy_color`, vJunos 26.2R1.7) are node-local
    // RIB attributes and are not carried across a BGP wire session.
    ctx.color = None;
    ctx.color2 = None;
    match session_kind {
        BgpSessionKind::ExternalEbgp => {
            confed_as_path.clear();
            let all_private =
                !ctx.as_path.is_empty() && ctx.as_path.iter().all(|&asn| is_private_as(asn));
            if peer_nbr.remove_private_as_replace_as
                && (peer_nbr.remove_private_as_all || all_private)
            {
                for asn in &mut ctx.as_path {
                    if is_private_as(*asn) {
                        *asn = peer_as_seen;
                    }
                }
            } else if peer_nbr.remove_private_as_all || (peer_nbr.remove_private_as && all_private)
            {
                // LV#265: on vendors without post-strip `suppress_peer_as_on_export` (FRR/Cisco),
                // retain any occurrence of the receiving peer's AS (`local_as_seen`) so downstream
                // BGP AS-loop detection still rejects looped private-AS routes.
                let retain_peer_as = !peer_nbr.suppress_peer_as_on_export;
                ctx.as_path
                    .retain(|&asn| !is_private_as(asn) || (retain_peer_as && asn == local_as_seen));
            }
            // Issue #10482: evaluate eBGP peer-AS export suppression against post-remove-private AS_PATH.
            if peer_nbr.suppress_peer_as_on_export
                && !peer_nbr.advertise_peer_as
                && hier_config_simd::contains_u32_simd(&ctx.as_path, local_as_seen)
            {
                return false;
            }
            let (prep1, prep2) = egress_prepended_asns(peer_bgp, peer_nbr, peer_as_seen);
            if let Some(p2) = prep2 {
                ctx.as_path.insert(0, p2);
            }
            ctx.as_path.insert(0, prep1);
            let max_allowed = usize::from(nbr.allowas_in.unwrap_or(0));
            if max_allowed == 0 {
                if ctx
                    .as_path
                    .iter()
                    .any(|&a| is_local_as_for_loop_check(bgp, local_as_seen, a))
                {
                    return false;
                }
            } else {
                let count = ctx
                    .as_path
                    .iter()
                    .filter(|&&a| is_local_as_for_loop_check(bgp, local_as_seen, a))
                    .count();
                if count > max_allowed {
                    return false;
                }
            }
            // Issues #6147 & #10422: prepend receiver's `local-as` on eBGP ingress unless `no-prepend`.
            if let Some(local_las) = nbr.local_as
                && !nbr.local_as_no_prepend
            {
                ctx.as_path.insert(0, local_las);
            }
            if let Some(limit) = bgp.maxas_limit
                && ctx.as_path.len() > limit as usize
            {
                return false;
            }
            ctx.local_preference = effective_default_local_pref(bgp);
            true
        }
        BgpSessionKind::IntraConfedEbgp => {
            if let Some(limit) = bgp.maxas_limit
                && ctx.as_path.len() > limit as usize
            {
                return false;
            }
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
        BgpSessionKind::Ibgp => {
            if let Some(limit) = bgp.maxas_limit
                && ctx.as_path.len() > limit as usize
            {
                return false;
            }
            true
        }
    }
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn apply_as_path_and_loop_check_slices(
    as_path: &[u32],
    confed_as_path: &[u32],
    communities_arc: impl FnOnce() -> Arc<BTreeSet<String>>,
    aggregator: Option<hier_config_ir::BgpAggregator>,
    color: Option<u32>,
    color2: Option<u32>,
    session_kind: BgpSessionKind,
    local_as_seen: u32,
    peer_as_seen: u32,
    bgp: &BgpProcess,
    nbr: &BgpNeighbor,
    peer_bgp: &BgpProcess,
    peer_nbr: &BgpNeighbor,
    attr_cache: &mut BgpAttrCache,
) -> Option<SharedBgpAttrsHandle> {
    let _ = (color, color2);
    match session_kind {
        BgpSessionKind::Ibgp => {
            if let Some(limit) = bgp.maxas_limit
                && as_path.len() > limit as usize
            {
                return None;
            }
            Some(attr_cache.intern_full(
                as_path.to_vec(),
                confed_as_path.to_vec(),
                communities_arc(),
                aggregator,
                None,
                None,
            ))
        }
        BgpSessionKind::ExternalEbgp => {
            let all_private = !as_path.is_empty() && as_path.iter().all(|&asn| is_private_as(asn));
            let owned_base: Vec<u32>;
            let base: &[u32] = if peer_nbr.remove_private_as_replace_as
                && (peer_nbr.remove_private_as_all || all_private)
            {
                owned_base = as_path
                    .iter()
                    .map(|&asn| {
                        if is_private_as(asn) {
                            peer_as_seen
                        } else {
                            asn
                        }
                    })
                    .collect();
                &owned_base
            } else if peer_nbr.remove_private_as_all || (peer_nbr.remove_private_as && all_private)
            {
                let retain_peer_as = !peer_nbr.suppress_peer_as_on_export;
                owned_base = as_path
                    .iter()
                    .copied()
                    .filter(|&asn| !is_private_as(asn) || (retain_peer_as && asn == local_as_seen))
                    .collect();
                &owned_base
            } else {
                as_path
            };
            if peer_nbr.suppress_peer_as_on_export
                && !peer_nbr.advertise_peer_as
                && hier_config_simd::contains_u32_simd(base, local_as_seen)
            {
                return None;
            }
            let (prep1, prep2) = egress_prepended_asns(peer_bgp, peer_nbr, peer_as_seen);
            let ingress_las = if nbr.local_as_no_prepend {
                None
            } else {
                nbr.local_as
            };
            let final_len =
                base.len() + 1 + usize::from(prep2.is_some()) + usize::from(ingress_las.is_some());
            if let Some(limit) = bgp.maxas_limit
                && final_len > limit as usize
            {
                return None;
            }
            let max_allowed = usize::from(nbr.allowas_in.unwrap_or(0));
            let is_local = |a: u32| is_local_as_for_loop_check(bgp, local_as_seen, a);
            let loop_ok = if max_allowed == 0 {
                !is_local(prep1)
                    && !prep2.is_some_and(is_local)
                    && !base.iter().any(|&a| is_local(a))
            } else {
                let mut count = usize::from(is_local(prep1));
                if let Some(p2) = prep2 {
                    count += usize::from(is_local(p2));
                }
                count += base.iter().filter(|&&a| is_local(a)).count();
                count <= max_allowed
            };
            if loop_ok {
                let mut new_as_path = Vec::with_capacity(final_len);
                if let Some(in_las) = ingress_las {
                    new_as_path.push(in_las);
                }
                new_as_path.push(prep1);
                if let Some(p2) = prep2 {
                    new_as_path.push(p2);
                }
                new_as_path.extend_from_slice(base);
                Some(attr_cache.intern_full(
                    new_as_path,
                    Vec::new(),
                    communities_arc(),
                    aggregator,
                    None,
                    None,
                ))
            } else {
                None
            }
        }
        BgpSessionKind::IntraConfedEbgp => {
            if let Some(limit) = bgp.maxas_limit
                && as_path.len() > limit as usize
            {
                return None;
            }
            let prep = peer_bgp.local_as;
            let max_allowed = usize::from(nbr.allowas_in.unwrap_or(0));
            let loop_ok = if max_allowed == 0 {
                prep != bgp.local_as
                    && !hier_config_simd::contains_u32_simd(confed_as_path, bgp.local_as)
            } else {
                let count = usize::from(prep == bgp.local_as)
                    + confed_as_path
                        .iter()
                        .filter(|&&a| a == bgp.local_as)
                        .count();
                count <= max_allowed
            };
            if loop_ok {
                let mut new_confed = Vec::with_capacity(confed_as_path.len() + 1);
                new_confed.push(prep);
                new_confed.extend_from_slice(confed_as_path);
                Some(attr_cache.intern_full(
                    as_path.to_vec(),
                    new_confed,
                    communities_arc(),
                    aggregator,
                    None,
                    None,
                ))
            } else {
                None
            }
        }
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
    let empty_comm = Arc::clone(&attr_cache.empty_communities);
    let result = apply_as_path_and_loop_check_slices(
        &route_attrs.as_path,
        &route_attrs.confed_as_path,
        || {
            if route_attrs.communities.is_empty() && route_attrs.ext_communities.is_empty() {
                empty_comm
            } else {
                Arc::new(route_arena.path_attrs.reconstruct_communities(route_attrs))
            }
        },
        route_attrs.aggregator,
        route_attrs.color,
        route_attrs.color2,
        session_kind,
        local_as_seen,
        peer_as_seen,
        bgp,
        nbr,
        peer_bgp,
        peer_nbr,
        attr_cache,
    );
    fast_attr_memo.insert(attr_id, result.clone());
    result
}

#[allow(clippy::too_many_arguments)]
fn apply_as_path_and_loop_check_from_shared(
    exported: &SharedBgpAttrsHandle,
    session_kind: BgpSessionKind,
    local_as_seen: u32,
    peer_as_seen: u32,
    bgp: &BgpProcess,
    nbr: &BgpNeighbor,
    peer_bgp: &BgpProcess,
    peer_nbr: &BgpNeighbor,
    attr_cache: &mut BgpAttrCache,
    fast_export_attr_memo: &mut FxHashMap<usize, Option<SharedBgpAttrsHandle>>,
) -> Option<SharedBgpAttrsHandle> {
    if session_kind == BgpSessionKind::Ibgp && exported.color.is_none() && exported.color2.is_none()
    {
        if let Some(limit) = bgp.maxas_limit
            && exported.as_path.len() > limit as usize
        {
            return None;
        }
        return Some(exported.clone());
    }
    let key = exported.ptr_addr();
    if let Some(cached) = fast_export_attr_memo.get(&key) {
        return cached.clone();
    }
    let result = apply_as_path_and_loop_check_slices(
        &exported.as_path,
        &exported.confed_as_path,
        || Arc::clone(&exported.communities),
        exported.aggregator,
        exported.color,
        exported.color2,
        session_kind,
        local_as_seen,
        peer_as_seen,
        bgp,
        nbr,
        peer_bgp,
        peer_nbr,
        attr_cache,
    );
    fast_export_attr_memo.insert(key, result.clone());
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
    nh_cache: &mut BgpNhResolutionCache,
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
    if !next_hop_family_compatible(prefix, final_nh, nbr, peer_nbr) {
        return None;
    }
    if nh_cache.is_local_active_ip(device_model, &bgp.vrf, final_nh) {
        return None;
    }

    if let Some(dl) = &nbr.distribute_list_in
        && !distribute_list_permits(device_model, dl, prefix)
    {
        return None;
    }
    if let Some(fl) = &nbr.filter_list_in
        && !filter_list_permits(device_model, fl, &attrs.as_path)
    {
        return None;
    }

    resolve_bgp_next_hop_cost_with_policy(
        device_model,
        bgp,
        local_rib,
        route_arena,
        prefix,
        final_nh,
        nh_cache,
    )?;

    Some(ConvBgpRoute {
        prefix,
        next_hop: final_nh,
        is_ebgp: session_kind == BgpSessionKind::ExternalEbgp,
        weight: nbr.weight.unwrap_or(0),
        local_preference: if session_kind == BgpSessionKind::ExternalEbgp {
            effective_default_local_pref(bgp)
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

fn bgp_entry_matches_policy(
    policy: &RoutePolicy,
    peer_model: &NeutralConfig,
    peer_vrf: &str,
    peer_conditions: &Arc<BTreeSet<String>>,
    prefix: IpPrefix,
    route_attrs: &BgpPathAttrs,
    route_arena: &RouteArena,
) -> bool {
    let mut probe = RoutePolicyContext {
        prefix,
        local_preference: route_attrs.local_pref,
        metric: route_attrs.med,
        as_path: route_attrs.as_path.to_vec(),
        communities: if route_attrs.communities.is_empty() && route_attrs.ext_communities.is_empty()
        {
            BTreeSet::new()
        } else {
            route_arena.path_attrs.reconstruct_communities(route_attrs)
        },
        next_hop: None,
        origin: Some(route_attrs.origin),
        tag: route_attrs.tag,
        color: route_attrs.color,
        color2: route_attrs.color2,
        satisfied_conditions: Arc::clone(peer_conditions),
        source_vrf: Some(peer_vrf.to_string()),
        next_hop_self: false,
        protocol: Some("bgp"),
        weight: None,
        source_protocol: Some(hier_config_ir::RouteSourceProtocol::Bgp),
        is_external_route: route_attrs.is_ebgp,
    };
    evaluate_route_policy_full(
        policy,
        &mut probe,
        &peer_model.policy.prefix_lists,
        &peer_model.policy.community_lists,
        &peer_model.policy.as_path_lists,
        peer_model.ipv4_acls_or_empty(),
        &peer_model.policy.route_policies,
    )
}

#[allow(clippy::too_many_arguments)]
fn conditional_advertisement_permits(
    peer_table: &PackedBgpTable,
    peer_model: &NeutralConfig,
    peer_vrf: &str,
    peer_conditions: &Arc<BTreeSet<String>>,
    peer_nbr: &BgpNeighbor,
    prefix: IpPrefix,
    route_attrs: &BgpPathAttrs,
    route_arena: &RouteArena,
) -> bool {
    for cond in &peer_nbr.conditional_advertisements {
        let Some(adv_pol) = peer_model.policy.route_policies.get(&cond.advertise_map) else {
            continue;
        };
        if !bgp_entry_matches_policy(
            adv_pol,
            peer_model,
            peer_vrf,
            peer_conditions,
            prefix,
            route_attrs,
            route_arena,
        ) {
            continue;
        }
        let cond_exists = peer_model
            .policy
            .route_policies
            .get(&cond.condition_map)
            .is_some_and(|cond_pol| {
                peer_table.iter().any(|&e| {
                    let Some(epfx) = route_arena.prefixes.get(e.prefix) else {
                        return false;
                    };
                    let Some(eattrs) = route_arena.path_attrs.get(e.attr) else {
                        return false;
                    };
                    bgp_entry_matches_policy(
                        cond_pol,
                        peer_model,
                        peer_vrf,
                        peer_conditions,
                        epfx,
                        eattrs,
                        route_arena,
                    )
                })
            });
        if cond_exists != cond.advertise_when_exists {
            return false;
        }
    }
    true
}

#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    clippy::cognitive_complexity
)]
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
    local_conditions: &Arc<BTreeSet<String>>,
    peer_bgp: &BgpProcess,
    peer_nbr: &BgpNeighbor,
    peer_model: &NeutralConfig,
    peer_conditions: &Arc<BTreeSet<String>>,
    peer_router_id: Ipv4Addr,
    local_rib: Option<&PackedVrfRib>,
    route_arena: &RouteArena,
    nh_cache: &mut BgpNhResolutionCache,
    attr_cache: &mut BgpAttrCache,
    fast_attr_memo: &mut FxHashMap<PathAttrId, Option<SharedBgpAttrsHandle>>,
    ibgp_src_memo: &mut FxHashMap<IpAddr, (bool, bool)>,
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

    if suppression_mask_blocks_session(
        route_attrs_suppression_mask(route_attrs, route_arena),
        session_kind,
    ) {
        return None;
    }

    let mut reflected = false;
    if session_kind == BgpSessionKind::Ibgp
        && !route_attrs.locally_originated
        && !route_attrs.is_ebgp
    {
        let (learned_from_same_sub_as, received_from_rr_client) = *ibgp_src_memo
            .entry(route_peer_ip)
            .or_insert_with(|| match peer_bgp.neighbors.get(&route_peer_ip) {
                Some(src) => {
                    let eff = peer_bgp.effective_neighbor(src);
                    (
                        eff.remote_as == Some(peer_bgp.local_as),
                        eff.route_reflector_client,
                    )
                }
                None => (true, false),
            });
        if learned_from_same_sub_as {
            if route_peer_ip == local_ip || route_origin_router_id == local_router_id {
                return None;
            }
            if !received_from_rr_client && !peer_nbr.route_reflector_client {
                return None;
            }
            reflected = true;
        }
    }

    if let Some(dl) = &peer_nbr.distribute_list_out
        && !distribute_list_permits(peer_model, dl, prefix)
    {
        return None;
    }
    if let Some(fl) = &peer_nbr.filter_list_out
        && !filter_list_permits(peer_model, fl, &route_attrs.as_path)
    {
        return None;
    }

    if !peer_nbr.conditional_advertisements.is_empty()
        && !conditional_advertisement_permits(
            peer_table,
            peer_model,
            &peer_bgp.vrf,
            peer_conditions,
            peer_nbr,
            prefix,
            route_attrs,
            route_arena,
        )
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
            nh_cache,
            attr_cache,
            fast_attr_memo,
        );
    }

    let mut ctx = RoutePolicyContext {
        prefix,
        local_preference: route_attrs.local_pref,
        metric: route_attrs.med,
        as_path: route_attrs.as_path.to_vec(),
        communities: if route_attrs.communities.is_empty() && route_attrs.ext_communities.is_empty()
        {
            BTreeSet::new()
        } else {
            route_arena.path_attrs.reconstruct_communities(route_attrs)
        },
        next_hop: None,
        origin: Some(route_attrs.origin),
        tag: route_attrs.tag,
        color: route_attrs.color,
        color2: route_attrs.color2,
        satisfied_conditions: Arc::clone(peer_conditions),
        source_vrf: Some(peer_bgp.vrf.clone()),
        next_hop_self: false,
        protocol: Some(bgp_route_export_protocol(
            prefix,
            route_attrs,
            Some(peer_bgp),
        )),
        weight: None,
        source_protocol: Some(hier_config_ir::RouteSourceProtocol::Bgp),
        is_external_route: route_attrs.is_ebgp,
    };

    if !apply_neighbor_policy(
        peer_model,
        peer_nbr.export_policy.as_deref(),
        &peer_nbr.export_policy_chain,
        &mut ctx,
        None,
    ) {
        return None;
    }
    let export_nh_self = ctx.next_hop_self;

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
        || export_nh_self
        || route_attrs.locally_originated
    {
        nbr.peer_ip
    } else {
        route_next_hop
    };
    if nh_cache.is_local_active_ip(device_model, &bgp.vrf, advertised_nh) {
        return None;
    }
    ctx.next_hop = Some(advertised_nh);
    ctx.next_hop_self = false;
    ctx.weight = None;

    if let Some(dl) = &nbr.distribute_list_in
        && !distribute_list_permits(device_model, dl, prefix)
    {
        return None;
    }
    if let Some(fl) = &nbr.filter_list_in
        && !filter_list_permits(device_model, fl, &ctx.as_path)
    {
        return None;
    }

    if has_import_policy {
        ctx.satisfied_conditions = Arc::clone(local_conditions);
        ctx.source_vrf = Some(bgp.vrf.clone());
        ctx.protocol = Some("bgp");
        let nh_iface = nh_cache.resolve_egress_iface(local_rib, route_arena, advertised_nh);
        if !apply_neighbor_policy(
            device_model,
            nbr.import_policy.as_deref(),
            &nbr.import_policy_chain,
            &mut ctx,
            nh_iface,
        ) {
            return None;
        }
    }
    if session_kind == BgpSessionKind::ExternalEbgp
        && has_graceful_shutdown_community(&ctx.communities)
    {
        ctx.local_preference = 0;
    }

    let final_nh = ctx.next_hop.unwrap_or(advertised_nh);
    if !next_hop_family_compatible(prefix, final_nh, nbr, peer_nbr) {
        return None;
    }
    if final_nh != advertised_nh && nh_cache.is_local_active_ip(device_model, &bgp.vrf, final_nh) {
        return None;
    }
    resolve_bgp_next_hop_cost_with_policy(
        device_model,
        bgp,
        local_rib,
        route_arena,
        prefix,
        final_nh,
        nh_cache,
    )?;

    let attrs = attr_cache.intern_owned_full(
        ctx.as_path,
        confed_as_path,
        ctx.communities,
        route_attrs.aggregator,
        ctx.color,
        ctx.color2,
    );

    Some(ConvBgpRoute {
        prefix,
        next_hop: final_nh,
        is_ebgp: session_kind == BgpSessionKind::ExternalEbgp,
        weight: ctx.weight.or(nbr.weight).unwrap_or(0),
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

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn evaluate_cached_bgp_advertisement(
    cached: &CachedExportEntry,
    has_import_policy: bool,
    session_kind: BgpSessionKind,
    local_as_seen: u32,
    peer_as_seen: u32,
    local_ip: IpAddr,
    local_router_id: Ipv4Addr,
    bgp: &BgpProcess,
    nbr: &BgpNeighbor,
    device_model: &NeutralConfig,
    local_conditions: &Arc<BTreeSet<String>>,
    peer_bgp: &BgpProcess,
    peer_nbr: &BgpNeighbor,
    peer_model: &NeutralConfig,
    peer_router_id: Ipv4Addr,
    local_rib: Option<&PackedVrfRib>,
    route_arena: &RouteArena,
    nh_cache: &mut BgpNhResolutionCache,
    attr_cache: &mut BgpAttrCache,
    fast_export_attr_memo: &mut FxHashMap<usize, Option<SharedBgpAttrsHandle>>,
) -> Option<ConvBgpRoute> {
    let prefix = cached.prefix;
    let is_ebgp = session_kind != BgpSessionKind::Ibgp;
    let is_intra_confed = session_kind == BgpSessionKind::IntraConfedEbgp;

    if peer_bgp.aggregates.iter().any(|agg| {
        agg.summary_only && prefix_is_more_specific(prefix, canonical_prefix(agg.prefix))
    }) {
        return None;
    }

    if suppression_mask_blocks_session(cached.orig_community_suppression, session_kind) {
        return None;
    }

    let mut reflected = false;
    if session_kind == BgpSessionKind::Ibgp
        && !cached.locally_originated_orig
        && !cached.is_ebgp_orig
    {
        let learned_from_same_sub_as =
            peer_bgp
                .neighbors
                .get(&cached.route_peer_ip)
                .is_none_or(|src| {
                    peer_bgp.effective_neighbor(src).remote_as == Some(peer_bgp.local_as)
                });
        if learned_from_same_sub_as {
            if cached.route_peer_ip == local_ip || cached.route_origin_router_id == local_router_id
            {
                return None;
            }
            let received_from_rr_client = peer_bgp
                .neighbors
                .get(&cached.route_peer_ip)
                .is_some_and(|src| peer_bgp.effective_neighbor(src).route_reflector_client);
            if !received_from_rr_client && !peer_nbr.route_reflector_client {
                return None;
            }
            reflected = true;
        }
    }

    if let Some(dl) = &peer_nbr.distribute_list_out
        && !distribute_list_permits(peer_model, dl, prefix)
    {
        return None;
    }

    if has_import_policy {
        return evaluate_cached_bgp_advertisement_with_import(
            cached,
            session_kind,
            local_as_seen,
            peer_as_seen,
            bgp,
            nbr,
            device_model,
            local_conditions,
            peer_bgp,
            peer_nbr,
            peer_router_id,
            reflected,
            local_rib,
            route_arena,
            nh_cache,
            attr_cache,
        );
    }

    let attrs = apply_as_path_and_loop_check_from_shared(
        &cached.exported_attrs,
        session_kind,
        local_as_seen,
        peer_as_seen,
        bgp,
        nbr,
        peer_bgp,
        peer_nbr,
        attr_cache,
        fast_export_attr_memo,
    )?;
    let final_nh = if let Some(nh) = cached.next_hop_override {
        nh
    } else if (is_ebgp && !is_intra_confed)
        || peer_nbr.next_hop_self
        || cached.next_hop_self
        || cached.locally_originated_orig
    {
        nbr.peer_ip
    } else {
        cached.route_next_hop
    };
    if !next_hop_family_compatible(prefix, final_nh, nbr, peer_nbr) {
        return None;
    }
    if nh_cache.is_local_active_ip(device_model, &bgp.vrf, final_nh) {
        return None;
    }
    if let Some(dl) = &nbr.distribute_list_in
        && !distribute_list_permits(device_model, dl, prefix)
    {
        return None;
    }
    if let Some(fl) = &nbr.filter_list_in
        && !filter_list_permits(device_model, fl, &attrs.as_path)
    {
        return None;
    }
    resolve_bgp_next_hop_cost_with_policy(
        device_model,
        bgp,
        local_rib,
        route_arena,
        prefix,
        final_nh,
        nh_cache,
    )?;
    Some(ConvBgpRoute {
        prefix,
        next_hop: final_nh,
        is_ebgp: session_kind == BgpSessionKind::ExternalEbgp,
        weight: nbr.weight.unwrap_or(0),
        local_preference: if session_kind == BgpSessionKind::ExternalEbgp {
            if has_graceful_shutdown_community(&attrs.communities) {
                0
            } else {
                effective_default_local_pref(bgp)
            }
        } else {
            cached.local_preference
        },
        origin: cached.origin,
        med: cached.med,
        tag: cached.tag,
        origin_router_id: if reflected {
            cached.route_origin_router_id
        } else {
            peer_router_id
        },
        peer_ip: nbr.peer_ip,
        locally_originated: false,
        attrs,
    })
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn evaluate_cached_bgp_advertisement_with_import(
    cached: &CachedExportEntry,
    session_kind: BgpSessionKind,
    local_as_seen: u32,
    peer_as_seen: u32,
    bgp: &BgpProcess,
    nbr: &BgpNeighbor,
    device_model: &NeutralConfig,
    local_conditions: &Arc<BTreeSet<String>>,
    peer_bgp: &BgpProcess,
    peer_nbr: &BgpNeighbor,
    peer_router_id: Ipv4Addr,
    reflected: bool,
    local_rib: Option<&PackedVrfRib>,
    route_arena: &RouteArena,
    nh_cache: &mut BgpNhResolutionCache,
    attr_cache: &mut BgpAttrCache,
) -> Option<ConvBgpRoute> {
    let prefix = cached.prefix;
    let is_ebgp = session_kind != BgpSessionKind::Ibgp;
    let is_intra_confed = session_kind == BgpSessionKind::IntraConfedEbgp;
    // Fast loop rejection before cloning `as_path` and `communities` into `RoutePolicyContext`.
    let no_private_strip = !peer_nbr.remove_private_as
        && !peer_nbr.remove_private_as_all
        && !peer_nbr.remove_private_as_replace_as;
    if is_ebgp && !is_intra_confed && no_private_strip && nbr.allowas_in.unwrap_or(0) == 0 {
        let local_as = bgp.local_as;
        if peer_as_seen == local_as || cached.exported_attrs.as_path.contains(&local_as) {
            return None;
        }
    }
    if let Some(dl) = &nbr.distribute_list_in
        && !distribute_list_permits(device_model, dl, prefix)
    {
        return None;
    }
    let has_import_policy = nbr.import_policy.is_some() || !nbr.import_policy_chain.is_empty();
    let mut ctx = RoutePolicyContext {
        prefix,
        local_preference: cached.local_preference,
        metric: cached.med,
        as_path: cached.exported_attrs.as_path.to_vec(),
        communities: if !has_import_policy || cached.exported_attrs.communities.is_empty() {
            BTreeSet::new()
        } else {
            (*cached.exported_attrs.communities).clone()
        },
        next_hop: cached.next_hop_override,
        origin: Some(cached.origin),
        tag: cached.tag,
        color: cached.exported_attrs.color,
        color2: cached.exported_attrs.color2,
        satisfied_conditions: Arc::clone(local_conditions),
        source_vrf: Some(bgp.vrf.clone()),
        next_hop_self: false,
        protocol: Some("bgp"),
        weight: None,
        source_protocol: Some(hier_config_ir::RouteSourceProtocol::Bgp),
        is_external_route: cached.is_ebgp_orig,
    };
    let mut confed_as_path = cached.exported_attrs.confed_as_path.to_vec();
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
        || cached.next_hop_self
        || cached.locally_originated_orig
    {
        nbr.peer_ip
    } else {
        cached.route_next_hop
    };
    if nh_cache.is_local_active_ip(device_model, &bgp.vrf, advertised_nh) {
        return None;
    }
    ctx.next_hop = Some(advertised_nh);
    ctx.next_hop_self = false;
    ctx.weight = None;

    if let Some(fl) = &nbr.filter_list_in
        && !filter_list_permits(device_model, fl, &ctx.as_path)
    {
        return None;
    }

    if has_import_policy {
        let nh_iface = nh_cache.resolve_egress_iface(local_rib, route_arena, advertised_nh);
        if !apply_neighbor_policy(
            device_model,
            nbr.import_policy.as_deref(),
            &nbr.import_policy_chain,
            &mut ctx,
            nh_iface,
        ) {
            return None;
        }
    }
    let effective_communities = if has_import_policy {
        &ctx.communities
    } else {
        cached.exported_attrs.communities.as_ref()
    };
    if session_kind == BgpSessionKind::ExternalEbgp
        && has_graceful_shutdown_community(effective_communities)
    {
        ctx.local_preference = 0;
    }

    let final_nh = ctx.next_hop.unwrap_or(advertised_nh);
    if !next_hop_family_compatible(prefix, final_nh, nbr, peer_nbr) {
        return None;
    }
    if final_nh != advertised_nh && nh_cache.is_local_active_ip(device_model, &bgp.vrf, final_nh) {
        return None;
    }
    resolve_bgp_next_hop_cost_with_policy(
        device_model,
        bgp,
        local_rib,
        route_arena,
        prefix,
        final_nh,
        nh_cache,
    )?;

    let attrs = if has_import_policy {
        attr_cache.intern_owned_full(
            ctx.as_path,
            confed_as_path,
            ctx.communities,
            cached.exported_attrs.aggregator,
            ctx.color,
            ctx.color2,
        )
    } else {
        attr_cache.intern_full(
            ctx.as_path,
            confed_as_path,
            Arc::clone(&cached.exported_attrs.communities),
            cached.exported_attrs.aggregator,
            cached.exported_attrs.color,
            cached.exported_attrs.color2,
        )
    };

    Some(ConvBgpRoute {
        prefix,
        next_hop: final_nh,
        is_ebgp: session_kind == BgpSessionKind::ExternalEbgp,
        weight: ctx.weight.or(nbr.weight).unwrap_or(0),
        local_preference: ctx.local_preference,
        origin: ctx.origin.unwrap_or(cached.origin),
        med: ctx.metric,
        tag: ctx.tag,
        origin_router_id: if reflected {
            cached.route_origin_router_id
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
    bgp: &BgpProcess,
    proto: RouteProtocol,
    prefix: IpPrefix,
    metric: u32,
    tag: Option<u32>,
    next_hop_interface: Option<&str>,
    policy_name: Option<&str>,
    local_conditions: &Arc<BTreeSet<String>>,
    local_rid: Ipv4Addr,
    self_ip: IpAddr,
    attr_cache: &mut BgpAttrCache,
) -> Option<ConvBgpRoute> {
    let default_lp = effective_default_local_pref(bgp);
    let default_weight = bgp.default_local_weight.unwrap_or(LOCAL_BGP_WEIGHT);
    let (st_as, st_c1, st_c2) = if proto == RouteProtocol::Static {
        find_static_route_attrs(config, &bgp.vrf, prefix)
    } else {
        (&[][..], None, None)
    };
    let Some(pol_name) = policy_name else {
        let attrs = attr_cache.intern_owned_full(
            st_as.to_vec(),
            Vec::new(),
            BTreeSet::new(),
            None,
            st_c1,
            st_c2,
        );
        return Some(ConvBgpRoute {
            prefix,
            next_hop: self_ip,
            is_ebgp: false,
            weight: default_weight,
            local_preference: default_lp,
            origin: BgpOrigin::Incomplete,
            med: metric,
            tag,
            origin_router_id: local_rid,
            peer_ip: self_ip,
            locally_originated: true,
            attrs,
        });
    };
    let pol = config.policy.route_policies.get(pol_name)?;
    let (source_protocol, is_external_route) = source_protocol_for_rib_entry(proto);
    let mut ctx = RoutePolicyContext {
        prefix,
        local_preference: default_lp,
        metric,
        as_path: st_as.to_vec(),
        communities: BTreeSet::new(),
        next_hop: None,
        origin: Some(BgpOrigin::Incomplete),
        tag,
        color: st_c1,
        color2: st_c2,
        satisfied_conditions: Arc::clone(local_conditions),
        source_vrf: Some(bgp.vrf.clone()),
        next_hop_self: false,
        protocol: Some(rib_protocol_policy_name(proto)),
        weight: None,
        source_protocol,
        is_external_route,
    };
    if !evaluate_redistribution_policy_with_interface(
        pol,
        &mut ctx,
        &config.policy.prefix_lists,
        &config.policy.community_lists,
        &config.policy.as_path_lists,
        config.ipv4_acls_or_empty(),
        &config.policy.route_policies,
        next_hop_interface,
    ) {
        return None;
    }
    let attrs = attr_cache.intern_owned_full(
        ctx.as_path,
        Vec::new(),
        ctx.communities,
        None,
        ctx.color,
        ctx.color2,
    );
    Some(ConvBgpRoute {
        prefix,
        next_hop: ctx.next_hop.unwrap_or(self_ip),
        is_ebgp: false,
        weight: ctx.weight.unwrap_or(default_weight),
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

fn connected_prefix_participates_in_eigrp(
    config: &NeutralConfig,
    vrf: &str,
    prefix: IpPrefix,
    nh_iface: Option<&str>,
) -> bool {
    let IpPrefix::V4(v4_pfx) = prefix else {
        return false;
    };
    let canon = v4_pfx.canonical();
    config.routing.eigrp_processes.iter().any(|eigrp| {
        if eigrp.vrf != vrf {
            return false;
        }
        let check_iface = |iface: &hier_config_ir::NeutralInterface| -> bool {
            if !crate::eigrp_rip::is_active_l3_interface(iface)
                || iface.vrf().unwrap_or(DEFAULT_VRF) != vrf
            {
                return false;
            }
            let Some(addr) = iface
                .ipv4_addresses()
                .iter()
                .find(|p| p.canonical() == canon)
            else {
                return false;
            };
            iface.eigrp().and_then(|e| e.asn) == Some(eigrp.asn) || eigrp.matches_ipv4(addr.addr())
        };
        if let Some(ifname) = nh_iface
            && let Some(iface) = config.interfaces.get(ifname)
        {
            check_iface(iface)
        } else {
            config.interfaces.values().any(check_iface)
        }
    })
}

const fn ipv4_classful_prefix_len(addr: Ipv4Addr) -> Option<u8> {
    let first = addr.octets()[0];
    if first < 128 {
        Some(8)
    } else if first < 192 {
        Some(16)
    } else if first < 224 {
        Some(24)
    } else {
        None
    }
}

fn rib_has_more_specific_prefix(
    vrf_rib: &PackedVrfRib,
    route_arena: &RouteArena,
    classful: IpPrefix,
) -> bool {
    vrf_rib.iter().any(|entry| {
        route_arena
            .prefixes
            .get(entry.prefix)
            .is_some_and(|pfx| prefix_is_more_specific(pfx, classful))
    })
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn collect_local_bgp_originations(
    config: &NeutralConfig,
    bgp: &BgpProcess,
    local_rid: Ipv4Addr,
    vrf_rib: &PackedVrfRib,
    local_conditions: &Arc<BTreeSet<String>>,
    route_arena: &RouteArena,
    attr_cache: &mut BgpAttrCache,
    candidates: &mut FxHashMap<IpPrefix, Vec<ConvBgpRoute>>,
) {
    let self_ip = IpAddr::V4(local_rid);
    let default_lp = effective_default_local_pref(bgp);
    let default_weight = bgp.default_local_weight.unwrap_or(LOCAL_BGP_WEIGHT);

    for &net in &bgp.networks {
        let canonical = canonical_prefix(net);
        let rib_hits = vrf_rib.lookup_prefix(canonical, route_arena);
        let exact_hit = !rib_hits.is_empty();
        let auto_summary_hit = !exact_hit
            && bgp.auto_summary
            && matches!(canonical, IpPrefix::V4(v4) if ipv4_classful_prefix_len(v4.addr()) == Some(v4.prefix_len()))
            && rib_has_more_specific_prefix(vrf_rib, route_arena, canonical);
        if exact_hit || auto_summary_hit || bgp.network_import_check_disabled {
            if let Some(pol_name) = bgp.network_policies.get(&canonical) {
                let Some(pol) = config.policy.route_policies.get(pol_name) else {
                    continue;
                };
                let (rib_metric, rib_tag) = rib_hits
                    .first()
                    .map_or((0, None), |e| vrf_rib.decode_metric_tag(*e));
                let mut ctx = RoutePolicyContext {
                    prefix: canonical,
                    local_preference: default_lp,
                    metric: rib_metric,
                    as_path: Vec::new(),
                    communities: BTreeSet::new(),
                    next_hop: None,
                    origin: Some(BgpOrigin::Igp),
                    tag: rib_tag,
                    color: None,
                    color2: None,
                    satisfied_conditions: Arc::clone(local_conditions),
                    source_vrf: Some(bgp.vrf.clone()),
                    next_hop_self: false,
                    protocol: Some("bgp"),
                    weight: None,
                    source_protocol: Some(hier_config_ir::RouteSourceProtocol::Bgp),
                    is_external_route: false,
                };
                if !evaluate_route_policy_full(
                    pol,
                    &mut ctx,
                    &config.policy.prefix_lists,
                    &config.policy.community_lists,
                    &config.policy.as_path_lists,
                    config.ipv4_acls_or_empty(),
                    &config.policy.route_policies,
                ) {
                    continue;
                }
                let attrs = attr_cache.intern_owned_full(
                    ctx.as_path,
                    Vec::new(),
                    ctx.communities,
                    None,
                    ctx.color,
                    ctx.color2,
                );
                candidates.entry(canonical).or_default().push(ConvBgpRoute {
                    prefix: canonical,
                    next_hop: ctx.next_hop.unwrap_or(self_ip),
                    is_ebgp: false,
                    weight: ctx.weight.unwrap_or(default_weight),
                    local_preference: ctx.local_preference,
                    origin: ctx.origin.unwrap_or(BgpOrigin::Igp),
                    med: ctx.metric,
                    tag: ctx.tag,
                    origin_router_id: local_rid,
                    peer_ip: self_ip,
                    locally_originated: true,
                    attrs,
                });
            } else {
                candidates.entry(canonical).or_default().push(ConvBgpRoute {
                    prefix: canonical,
                    next_hop: self_ip,
                    is_ebgp: false,
                    weight: default_weight,
                    local_preference: default_lp,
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
    }

    if !bgp.redistribute_connected
        && !bgp.redistribute_static
        && !bgp.redistribute_ospf
        && !bgp.redistribute_rip
        && !bgp.redistribute_eigrp
    {
        return;
    }

    for entry in vrf_rib.iter() {
        let Some(prefix) = route_arena.prefixes.get(entry.prefix) else {
            continue;
        };
        let nh_iface = route_arena
            .next_hop_groups
            .get(entry.nh_group)
            .and_then(|nhs| {
                nhs.iter().find_map(|nh| match *nh {
                    CompactNextHop::Connected { iface } | CompactNextHop::Forward { iface, .. } => {
                        vrf_rib
                            .ifaces()
                            .get(usize::from(iface.0))
                            .map(String::as_str)
                    }
                    _ => None,
                })
            });
        let proto = entry.protocol();
        let (enabled, policy_name) = match proto {
            RouteProtocol::Connected => {
                if bgp.redistribute_connected {
                    (true, bgp.redistribute_connected_policy.as_deref())
                } else if bgp.redistribute_eigrp
                    && connected_prefix_participates_in_eigrp(config, &bgp.vrf, prefix, nh_iface)
                {
                    // LV#19: `redistribute eigrp` in BGP also redistributes connected subnets
                    // of active interfaces participating in any EIGRP process in the same VRF.
                    (true, bgp.redistribute_eigrp_policy.as_deref())
                } else {
                    (false, None)
                }
            }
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
            RouteProtocol::Rip => (bgp.redistribute_rip, bgp.redistribute_rip_policy.as_deref()),
            RouteProtocol::EigrpInternal | RouteProtocol::EigrpExternal => (
                bgp.redistribute_eigrp,
                bgp.redistribute_eigrp_policy.as_deref(),
            ),
            RouteProtocol::IsisL1
            | RouteProtocol::IsisL2
            | RouteProtocol::Ebgp
            | RouteProtocol::Ibgp
            | RouteProtocol::EvpnType5 => (false, None),
        };
        if !enabled {
            continue;
        }
        let (metric, tag) = vrf_rib.decode_metric_tag(*entry);
        if let Some(conv) = redistribute_rib_route_to_bgp(
            config,
            bgp,
            proto,
            prefix,
            metric,
            tag,
            nh_iface,
            policy_name,
            local_conditions,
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
/// 1. Highest `weight` (Cisco/EOS highest-priority tie-breaker; `32768` default local except EOS `0`)
/// 2. Highest `local_preference`
/// 3. Locally originated preferred over learned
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
    missing_med_as_worst: bool,
    igp_cost_cache: &FxHashMap<IpAddr, Option<u32>>,
) -> std::cmp::Ordering {
    compare_bgp_best_path_with_med_mode(a, b, missing_med_as_worst, true, igp_cost_cache)
}

fn compare_bgp_best_path_with_med_mode(
    a: &ConvBgpRoute,
    b: &ConvBgpRoute,
    missing_med_as_worst: bool,
    compare_med: bool,
    igp_cost_cache: &FxHashMap<IpAddr, Option<u32>>,
) -> std::cmp::Ordering {
    b.weight
        .cmp(&a.weight)
        .then_with(|| b.local_preference.cmp(&a.local_preference))
        .then_with(|| b.locally_originated.cmp(&a.locally_originated))
        .then_with(|| a.as_path().len().cmp(&b.as_path().len()))
        .then_with(|| a.origin.cmp(&b.origin))
        .then_with(|| {
            if compare_med {
                effective_bgp_med(a.med, missing_med_as_worst)
                    .cmp(&effective_bgp_med(b.med, missing_med_as_worst))
            } else {
                std::cmp::Ordering::Equal
            }
        })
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
        .then_with(|| a.next_hop.cmp(&b.next_hop))
        .then_with(|| a.as_path().cmp(b.as_path()))
}

/// Decodes a single [`CompactNextHop`] back into a [`RibNextHop`] using `packed`'s binding tables.
pub(crate) fn decode_packed_rib_next_hop(
    packed: &PackedVrfRib,
    nh: CompactNextHop,
) -> Option<RibNextHop> {
    match nh {
        CompactNextHop::Connected { iface } => Some(RibNextHop::Connected {
            interface: packed
                .ifaces()
                .get(usize::from(iface.0))
                .cloned()
                .unwrap_or_default(),
        }),
        CompactNextHop::Forward { iface, neighbor } => {
            let interface = packed
                .ifaces()
                .get(usize::from(iface.0))
                .cloned()
                .unwrap_or_default();
            if neighbor.is_none() {
                Some(RibNextHop::Interface { interface })
            } else if let Some(&address) = packed.neighbors().get(usize::from(neighbor.0)) {
                Some(RibNextHop::InterfaceAndIp { interface, address })
            } else {
                Some(RibNextHop::Interface { interface })
            }
        }
        CompactNextHop::Ip { neighbor } => packed
            .neighbors()
            .get(usize::from(neighbor.0))
            .map(|&address| RibNextHop::Ip { address }),
        CompactNextHop::Discard => Some(RibNextHop::Discard),
        CompactNextHop::NextVrf { vrf } => Some(RibNextHop::NextVrf {
            vrf: packed
                .next_vrfs()
                .get(usize::from(vrf.0))
                .cloned()
                .unwrap_or_default(),
        }),
    }
}

/// Zero-unpack longest-prefix match over a [`PackedVrfRib`] backed by [`RouteArena`],
/// using [`PrefixArena::v4_len_mask`] / `v6_len_mask` and 8-lane SIMD prefix masking
/// to probe only active prefix lengths.
pub(crate) fn longest_prefix_match_packed<'a>(
    packed: &'a PackedVrfRib,
    route_arena: &RouteArena,
    ip: IpAddr,
) -> Option<(IpPrefix, &'a [PackedRibEntry])> {
    if packed.is_empty() {
        return None;
    }
    match ip {
        IpAddr::V4(v4) => {
            let mut mask = route_arena.prefixes.v4_len_mask();
            if mask == 0 {
                return None;
            }
            let ip_bits = v4.to_bits();
            while mask != 0 {
                let mut lens = [0u8; 8];
                let mut count = 0usize;
                while mask != 0 && count < 8 {
                    let len = u8::try_from(mask.ilog2()).unwrap_or_else(|_| unreachable!());
                    mask &= !(1u64 << len);
                    lens[count] = len;
                    count += 1;
                }
                let masked = hier_config_simd::mask_ipv4_prefix_lengths_simd(ip_bits, lens);
                for idx in 0..count {
                    let prefix = IpPrefix::V4(
                        Ipv4Prefix::new(Ipv4Addr::from_bits(masked[idx]), lens[idx])
                            .unwrap_or_else(|_| unreachable!()),
                    );
                    let Some(prefix_id) = route_arena.prefixes.lookup_canonical(prefix) else {
                        continue;
                    };
                    let hits = packed.lookup_prefix_id(prefix_id);
                    if !hits.is_empty() {
                        return Some((prefix, hits));
                    }
                }
            }
        }
        IpAddr::V6(v6) => {
            let v6_masks = route_arena.prefixes.v6_len_mask();
            if v6_masks == [0; 3] {
                return None;
            }
            let ip_bits = v6.to_bits();
            for word_idx in (0..3).rev() {
                let mut mask = v6_masks[word_idx];
                while mask != 0 {
                    let bit = mask.ilog2();
                    mask &= !(1u64 << bit);
                    let len = u8::try_from(word_idx * 64 + bit as usize)
                        .unwrap_or_else(|_| unreachable!());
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

fn resolution_policy_permits(
    device_model: &NeutralConfig,
    bgp: &BgpProcess,
    resolving_prefix: IpPrefix,
) -> bool {
    let Some(pol_name) = &bgp.resolution_import_policy else {
        return true;
    };
    let Some(pol) = device_model.policy.route_policies.get(pol_name) else {
        return false;
    };
    let mut ctx = RoutePolicyContext::new(resolving_prefix);
    evaluate_route_policy_full(
        pol,
        &mut ctx,
        &device_model.policy.prefix_lists,
        &device_model.policy.community_lists,
        &device_model.policy.as_path_lists,
        device_model.ipv4_acls_or_empty(),
        &device_model.policy.route_policies,
    )
}

#[allow(clippy::too_many_arguments)]
fn resolve_bgp_next_hop_cost_with_policy(
    device_model: &NeutralConfig,
    bgp: &BgpProcess,
    rib: Option<&PackedVrfRib>,
    route_arena: &RouteArena,
    route_prefix: IpPrefix,
    ip: IpAddr,
    cache: &mut BgpNhResolutionCache,
) -> Option<u32> {
    let cost = resolve_bgp_next_hop_cost_for_prefix(rib, route_arena, route_prefix, ip, cache)?;
    if bgp.resolution_import_policy.is_some() {
        let info = cache.lpm.get(&ip).copied().flatten()?;
        if !resolution_policy_permits(device_model, bgp, info.matched_prefix) {
            return None;
        }
    }
    Some(cost)
}

/// Resolves IGP reachability and metric to `ip` for a BGP candidate route
/// advertising `route_prefix`, rejecting self-recursive resolution (where `ip`
/// resolves through `route_prefix` itself) or mutual recursion loops involving
/// `route_prefix`.
fn resolve_bgp_next_hop_cost_for_prefix(
    rib: Option<&PackedVrfRib>,
    route_arena: &RouteArena,
    route_prefix: IpPrefix,
    ip: IpAddr,
    cache: &mut BgpNhResolutionCache,
) -> Option<u32> {
    if matches!(ip, IpAddr::V6(v6) if (v6.segments()[0] & 0xffc0) == 0xfe80) {
        return Some(0);
    }
    let packed_rib = rib?;
    let entry = if let Some(&cached) = cache.lpm.get(&ip) {
        cached
    } else {
        let computed = longest_prefix_match_packed(packed_rib, route_arena, ip).map(
            |(matched_prefix, entries)| {
                let all_direct = entries.iter().all(|entry| {
                    route_arena
                        .next_hop_groups
                        .get(entry.nh_group)
                        .is_some_and(|nhs| {
                            nhs.iter()
                                .all(|nh| !matches!(nh, CompactNextHop::Ip { .. }))
                        })
                });
                let cost = if all_direct {
                    cached_igp_cost(Some(packed_rib), route_arena, ip, &mut cache.igp_cost)
                } else {
                    None
                };
                CachedBgpNhLpm {
                    matched_prefix,
                    all_direct,
                    cost,
                }
            },
        );
        cache.lpm.insert(ip, computed);
        computed
    };
    let info = entry?;
    if info.matched_prefix == route_prefix
        || (prefix_contains(route_prefix, ip)
            && route_prefix.prefix_len() >= info.matched_prefix.prefix_len())
    {
        return None;
    }
    if info.all_direct {
        return info.cost;
    }
    let mut visited = [route_prefix; MAX_RECURSION_DEPTH + 2];
    resolve_igp_next_hop_cost_packed(packed_rib, route_arena, ip, 0, &mut visited, 1)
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

fn resolve_static_local_bgp_ip(
    config: &NeutralConfig,
    vrf: &str,
    nbr: &BgpNeighbor,
) -> Option<IpAddr> {
    if let Some(ip) = nbr.local_address {
        return Some(ip);
    }
    if let Some(src_iface) = &nbr.update_source
        && let Some(iface) = config.interfaces.get(src_iface)
        && iface.is_enabled()
    {
        return match nbr.peer_ip {
            IpAddr::V4(_) => iface.ipv4_addresses().first().map(|p| IpAddr::V4(p.addr())),
            IpAddr::V6(_) => iface.ipv6_addresses().first().map(|p| IpAddr::V6(p.addr())),
        };
    }
    for iface in config.interfaces.values() {
        if !iface.is_enabled() || iface.vrf().unwrap_or(DEFAULT_VRF) != vrf {
            continue;
        }
        match nbr.peer_ip {
            IpAddr::V4(peer_v4) => {
                for p in iface.ipv4_addresses() {
                    if p.canonical().contains(peer_v4) {
                        return Some(IpAddr::V4(p.addr()));
                    }
                }
            }
            IpAddr::V6(peer_v6) => {
                for p in iface.ipv6_addresses() {
                    if p.canonical().contains(peer_v6) {
                        return Some(IpAddr::V6(p.addr()));
                    }
                }
            }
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
    if let Some(ip) = resolve_static_local_bgp_ip(config, vrf, nbr) {
        return Some(ip);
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
                IpAddr::V4(_) => iface.ipv4_addresses().first().map(|p| IpAddr::V4(p.addr())),
                IpAddr::V6(_) => iface.ipv6_addresses().first().map(|p| IpAddr::V6(p.addr())),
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
        && iface.is_enabled()
    {
        return match nbr.peer_ip {
            IpAddr::V4(_) => iface.ipv4_addresses().first().map(|p| IpAddr::V4(p.addr())),
            IpAddr::V6(_) => iface.ipv6_addresses().first().map(|p| IpAddr::V6(p.addr())),
        };
    }

    // Check for an interface in the same subnet as peer_ip.
    let session_vrf = nbr.session_vrf.as_deref().unwrap_or(vrf);
    for iface in config.interfaces.values() {
        if !iface.is_enabled() || iface.vrf().unwrap_or(DEFAULT_VRF) != session_vrf {
            continue;
        }
        match nbr.peer_ip {
            IpAddr::V4(peer_v4) => {
                for p in iface.ipv4_addresses() {
                    if p.canonical().contains(peer_v4) {
                        return Some(IpAddr::V4(p.addr()));
                    }
                }
            }
            IpAddr::V6(peer_v6) => {
                for p in iface.ipv6_addresses() {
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
                    IpAddr::V4(_) => iface.ipv4_addresses().first().map(|p| IpAddr::V4(p.addr())),
                    IpAddr::V6(_) => iface.ipv6_addresses().first().map(|p| IpAddr::V6(p.addr())),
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
        .filter(|i| i.is_enabled())
        .flat_map(|i| i.ipv4_addresses().iter().map(|p| p.addr()))
        .max()
        .unwrap_or(Ipv4Addr::UNSPECIFIED)
}

#[allow(clippy::too_many_arguments)]
fn collect_dynamic_rib_routes(
    device_name: &str,
    config: &NeutralConfig,
    topology: Option<&SynthesizedTopology>,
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

    for (vrf, loc_table) in bgp_loc_tables
        .get(device_name)
        .into_iter()
        .flat_map(BTreeMap::iter)
    {
        let (ebgp_ad, ibgp_ad, local_ad) = bgp_admin_distances(config, vrf);
        let vrf_mp_overrides = bgp_table_get(bgp_mp_overrides, device_name, vrf);
        let bucket = dynamic_by_vrf.entry(vrf.clone()).or_default();
        for entry in loc_table.iter() {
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
                    let is_aggregate = config.routing.bgp_processes.iter().any(|p| {
                        p.vrf == *vrf
                            && !p.advertise_only_aggregates.contains(&prefix)
                            && p.aggregates
                                .iter()
                                .any(|agg| canonical_prefix(agg.prefix) == prefix)
                    });
                    if is_aggregate {
                        let (agg_ad, install_discard) =
                            bgp_aggregate_rib_policy(config, vrf, local_ad);
                        if install_discard {
                            bucket.push(RibRoute {
                                prefix,
                                protocol: RouteProtocol::Ibgp,
                                admin_distance: agg_ad,
                                metric: 0,
                                next_hop: RibNextHop::Discard,
                                tag: attrs.tag,
                            });
                        }
                    }
                    continue;
                }
                let Some(next_hop) = src_table.next_hop_for(e) else {
                    continue;
                };
                let next_hop_target = if matches!(
                    next_hop,
                    IpAddr::V6(v6) if (v6.segments()[0] & 0xffc0) == 0xfe80
                ) && let Some(ll_iface) =
                    find_link_local_peer_iface(topology, device_name, vrf, next_hop)
                {
                    RibNextHop::InterfaceAndIp {
                        interface: ll_iface.to_string(),
                        address: next_hop,
                    }
                } else {
                    RibNextHop::Ip { address: next_hop }
                };
                bucket.push(RibRoute {
                    prefix,
                    protocol: if attrs.is_ebgp {
                        RouteProtocol::Ebgp
                    } else {
                        RouteProtocol::Ibgp
                    },
                    admin_distance: if attrs.is_ebgp { ebgp_ad } else { ibgp_ad },
                    metric: attrs.med,
                    next_hop: next_hop_target,
                    tag: attrs.tag,
                });
            }
        }
    }

    dynamic_by_vrf
}

// ---------------------------------------------------------------------------
// Direct protocol -> PackedVrfRib builder (zero transient RibRoute Strings)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CompactRoute {
    protocol: RouteProtocol,
    admin_distance: u8,
    metric: u32,
    next_hop: CompactNextHop,
    tag: Option<u32>,
}

#[derive(Debug, Clone, Copy)]
struct CompactCandidate {
    prefix: IpPrefix,
    route: CompactRoute,
}

#[derive(Debug, Clone)]
enum CompactBucket {
    One(CompactRoute),
    Many(Vec<CompactRoute>),
}

impl CompactBucket {
    const fn as_slice(&self) -> &[CompactRoute] {
        match self {
            Self::One(r) => std::slice::from_ref(r),
            Self::Many(v) => v.as_slice(),
        }
    }

    fn is_connected(&self) -> bool {
        self.as_slice().iter().any(|r| {
            r.protocol == RouteProtocol::Connected
                || matches!(r.next_hop, CompactNextHop::Connected { .. })
        })
    }

    fn is_static(&self) -> bool {
        self.as_slice()
            .iter()
            .any(|r| r.protocol == RouteProtocol::Static)
    }
}

struct DirectVrfRib {
    vrf: String,
    routes: FxHashMap<IpPrefix, CompactBucket>,
    sorted_routes: Vec<(IpPrefix, CompactBucket)>,
    v4_len_mask: u64,
    v6_len_mask: [u64; 3],
    ifaces: Vec<String>,
    iface_map: FxHashMap<String, IfaceOrdinal>,
    neighbors: Vec<IpAddr>,
    neighbor_map: FxHashMap<IpAddr, NeighborSlot>,
    next_vrfs: Vec<String>,
    vrf_map: FxHashMap<String, VrfId>,
    recursive_candidates: Vec<CompactCandidate>,
}

impl DirectVrfRib {
    fn new(vrf: String) -> Self {
        Self {
            vrf,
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

    fn intern_iface(&mut self, name: &str) -> IfaceOrdinal {
        if self.iface_map.is_empty() {
            if let Some(pos) = self.ifaces.iter().position(|s| s == name) {
                return IfaceOrdinal(u16::try_from(pos).unwrap_or_else(|_| unreachable!()));
            }
            let ord =
                IfaceOrdinal(u16::try_from(self.ifaces.len()).unwrap_or_else(|_| unreachable!()));
            self.ifaces.push(name.to_string());
            if self.ifaces.len() > 16 {
                for (i, s) in self.ifaces.iter().enumerate() {
                    self.iface_map.insert(
                        s.clone(),
                        IfaceOrdinal(u16::try_from(i).unwrap_or_else(|_| unreachable!())),
                    );
                }
            }
            return ord;
        }
        if let Some(&ord) = self.iface_map.get(name) {
            return ord;
        }
        let ord = IfaceOrdinal(u16::try_from(self.ifaces.len()).unwrap_or_else(|_| unreachable!()));
        self.ifaces.push(name.to_string());
        self.iface_map.insert(name.to_string(), ord);
        ord
    }

    fn intern_neighbor(&mut self, ip: IpAddr) -> NeighborSlot {
        if self.neighbor_map.is_empty() {
            if let Some(pos) = self.neighbors.iter().position(|&n| n == ip) {
                return NeighborSlot(u16::try_from(pos).unwrap_or_else(|_| unreachable!()));
            }
            let slot = NeighborSlot(
                u16::try_from(self.neighbors.len()).unwrap_or_else(|_| unreachable!()),
            );
            self.neighbors.push(ip);
            if self.neighbors.len() > 16 {
                for (i, &n) in self.neighbors.iter().enumerate() {
                    self.neighbor_map.insert(
                        n,
                        NeighborSlot(u16::try_from(i).unwrap_or_else(|_| unreachable!())),
                    );
                }
            }
            return slot;
        }
        if let Some(&slot) = self.neighbor_map.get(&ip) {
            return slot;
        }
        let slot =
            NeighborSlot(u16::try_from(self.neighbors.len()).unwrap_or_else(|_| unreachable!()));
        self.neighbors.push(ip);
        self.neighbor_map.insert(ip, slot);
        slot
    }

    fn intern_vrf(&mut self, name: &str) -> VrfId {
        if self.vrf_map.is_empty() {
            if let Some(pos) = self.next_vrfs.iter().position(|s| s == name) {
                return VrfId(u16::try_from(pos).unwrap_or_else(|_| unreachable!()));
            }
            let id = VrfId(u16::try_from(self.next_vrfs.len()).unwrap_or_else(|_| unreachable!()));
            self.next_vrfs.push(name.to_string());
            if self.next_vrfs.len() > 16 {
                for (i, s) in self.next_vrfs.iter().enumerate() {
                    self.vrf_map.insert(
                        s.clone(),
                        VrfId(u16::try_from(i).unwrap_or_else(|_| unreachable!())),
                    );
                }
            }
            return id;
        }
        if let Some(&id) = self.vrf_map.get(name) {
            return id;
        }
        let id = VrfId(u16::try_from(self.next_vrfs.len()).unwrap_or_else(|_| unreachable!()));
        self.next_vrfs.push(name.to_string());
        self.vrf_map.insert(name.to_string(), id);
        id
    }

    fn intern_rib_next_hop(&mut self, nh: &RibNextHop) -> CompactNextHop {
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
    fn insert_direct(&mut self, prefix: IpPrefix, route: CompactRoute) {
        if let Some(bucket) = self.routes.get_mut(&prefix) {
            insert_compact_candidate(bucket, route);
        } else {
            self.routes.insert(prefix, CompactBucket::One(route));
        }
    }

    fn record_prefix_mask(prefix: IpPrefix, v4_mask: &mut u64, v6_mask: &mut [u64; 3]) {
        match prefix {
            IpPrefix::V4(p) => *v4_mask |= 1u64 << u32::from(p.prefix_len()),
            IpPrefix::V6(p) => {
                let len = usize::from(p.prefix_len());
                v6_mask[len / 64] |= 1u64 << (len % 64);
            }
        }
    }

    fn rebuild_len_masks(&mut self) {
        self.v4_len_mask = 0;
        self.v6_len_mask = [0; 3];
        for &prefix in self.routes.keys() {
            Self::record_prefix_mask(prefix, &mut self.v4_len_mask, &mut self.v6_len_mask);
        }
    }

    fn longest_prefix_match(&self, ip: IpAddr) -> Option<(IpPrefix, &CompactBucket)> {
        match ip {
            IpAddr::V4(v4) if self.v4_len_mask != 0 => {
                let ip_bits = v4.to_bits();
                let mut mask = self.v4_len_mask;
                while mask != 0 {
                    let len = u8::try_from(mask.ilog2()).unwrap_or_else(|_| unreachable!());
                    mask &= !(1u64 << u32::from(len));
                    let net_bits = if len == 0 {
                        0
                    } else {
                        ip_bits & (!0u32 << (32 - len))
                    };
                    let prefix = IpPrefix::V4(
                        Ipv4Prefix::new(Ipv4Addr::from_bits(net_bits), len)
                            .unwrap_or_else(|_| unreachable!()),
                    );
                    if let Some(bucket) = self.routes.get(&prefix) {
                        return Some((prefix, bucket));
                    }
                }
                None
            }
            IpAddr::V6(v6) if self.v6_len_mask != [0; 3] => {
                let ip_bits = v6.to_bits();
                for word_idx in (0..3).rev() {
                    let mut mask = self.v6_len_mask[word_idx];
                    while mask != 0 {
                        let bit = mask.ilog2();
                        mask &= !(1u64 << bit);
                        let len = u8::try_from(word_idx * 64 + bit as usize)
                            .unwrap_or_else(|_| unreachable!());
                        let net_bits = if len == 0 {
                            0
                        } else {
                            ip_bits & (!0u128 << (128 - len))
                        };
                        let prefix = IpPrefix::V6(
                            Ipv6Prefix::new(Ipv6Addr::from_bits(net_bits), len)
                                .unwrap_or_else(|_| unreachable!()),
                        );
                        if let Some(bucket) = self.routes.get(&prefix) {
                            return Some((prefix, bucket));
                        }
                    }
                }
                None
            }
            _ => None,
        }
    }

    fn can_resolve_candidate(&self, cand: CompactCandidate) -> bool {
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

    fn can_resolve_recursive_ip(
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

    fn evaluate_recursive_step(
        &self,
        rec: &[CompactCandidate],
        prev_active: &[bool],
        next_active: &mut [bool],
        ip_cache: &mut FxHashMap<IpAddr, Option<(IpPrefix, bool)>>,
    ) -> bool {
        ip_cache.clear();
        let mut any_changed = false;
        for (idx, &cand) in rec.iter().enumerate() {
            let resolvable = if let CompactNextHop::Ip { neighbor } = cand.route.next_hop {
                let address = self.neighbors[usize::from(neighbor.0)];
                let cached = *ip_cache.entry(address).or_insert_with(|| {
                    self.longest_prefix_match(address).map(|(matched, bucket)| {
                        let all_direct = bucket
                            .as_slice()
                            .iter()
                            .all(|r| !matches!(r.next_hop, CompactNextHop::Ip { .. }));
                        (matched, all_direct)
                    })
                });
                match cached {
                    None => false,
                    Some((matched, true)) if matched != cand.prefix => true,
                    _ => self.can_resolve_candidate(cand),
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

    fn apply_recursive_updates(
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
                );
                let inserted_new = !self.routes.contains_key(&prefix);
                self.routes.insert(prefix, bucket);
                if inserted_new {
                    Self::record_prefix_mask(prefix, &mut self.v4_len_mask, &mut self.v6_len_mask);
                }
            } else if self.routes.remove(&prefix).is_some() {
                masks_dirty = true;
            }
        }
        if masks_dirty {
            self.rebuild_len_masks();
        }
    }

    fn try_finalize_direct_connected_recursive(&mut self, rec: &[CompactCandidate]) -> bool {
        let mut resolved: [Option<(IpPrefix, IpAddr)>; 8] = [None; 8];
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
                if !bucket
                    .as_slice()
                    .iter()
                    .all(|r| !matches!(r.next_hop, CompactNextHop::Ip { .. }))
                {
                    return false;
                }
                resolved[idx] = Some((matched, ip));
                used_mask |= bit;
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
            if let Some((own_matched, _)) = resolved[usize::from(neighbor.0)]
                && own_matched == cand.prefix
            {
                return false;
            }
            let mut m = used_mask;
            while m != 0 {
                let bit = m.trailing_zeros() as usize;
                m &= m - 1;
                if let Some((matched, ip)) = resolved[bit]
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
                finalize_compact_bucket(bucket, &self.ifaces, &self.neighbors, &self.next_vrfs);
            }
        }
        true
    }

    fn finalize_and_resolve(&mut self) {
        for bucket in self.routes.values_mut() {
            finalize_compact_bucket(bucket, &self.ifaces, &self.neighbors, &self.next_vrfs);
        }
        self.rebuild_len_masks();

        if self.recursive_candidates.is_empty() {
            return;
        }

        let mut rec = std::mem::take(&mut self.recursive_candidates);
        if self.neighbors.len() <= 8 && self.try_finalize_direct_connected_recursive(&rec) {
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
        let mut ip_cache: FxHashMap<IpAddr, Option<(IpPrefix, bool)>> = FxHashMap::default();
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
    }
}

const fn direct_ospf_protocol_rank(protocol: RouteProtocol) -> Option<u8> {
    match protocol {
        RouteProtocol::Ospf => Some(0),
        RouteProtocol::OspfInterArea => Some(1),
        RouteProtocol::OspfE1 => Some(2),
        RouteProtocol::OspfE2 => Some(3),
        _ => None,
    }
}

fn compact_next_hop_sort_key<'a>(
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

fn cmp_compact_route_canonical(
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

fn insert_compact_candidate(bucket: &mut CompactBucket, route: CompactRoute) {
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

fn finalize_compact_bucket(
    bucket: &mut CompactBucket,
    ifaces: &[String],
    neighbors: &[IpAddr],
    next_vrfs: &[String],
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
    if routes.len() == 1 {
        *bucket = CompactBucket::One(routes[0]);
    }
}

fn collect_base_device_vrf_names(config: &NeutralConfig) -> BTreeSet<String> {
    let mut vrf_names: BTreeSet<String> = BTreeSet::new();
    vrf_names.insert(DEFAULT_VRF.to_string());
    vrf_names.extend(config.vrfs.keys().cloned());
    vrf_names.extend(
        config
            .interfaces
            .values()
            .filter_map(|i| i.vrf().map(str::to_string)),
    );
    vrf_names.extend(config.routing.static_routes.iter().map(|r| r.vrf.clone()));
    vrf_names.extend(config.routing.ospf_processes.iter().map(|p| p.vrf.clone()));
    vrf_names.extend(config.routing.isis_processes.iter().map(|p| p.vrf.clone()));
    vrf_names.extend(config.routing.bgp_processes.iter().map(|p| p.vrf.clone()));
    vrf_names
}

fn extend_vrf_names_from_node_vrf_map<V>(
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

fn collect_device_vrf_names_direct(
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
    if flags.has_bgp_v6() {
        extend_vrf_names_from_node_vrf_map(device_name, tables.bgp_v6_tables, &mut vrf_names);
    }
    vrf_names
}

fn populate_direct_connected(config: &NeutralConfig, vrfs: &mut BTreeMap<String, DirectVrfRib>) {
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

fn populate_direct_static(config: &NeutralConfig, vrfs: &mut BTreeMap<String, DirectVrfRib>) {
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

fn populate_direct_ospf(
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
            let route = CompactRoute {
                protocol,
                admin_distance: view.admin_distance_for(protocol),
                metric: cost,
                next_hop: compact_nh,
                tag: None,
            };
            if matches!(compact_nh, CompactNextHop::Ip { .. }) {
                rib.recursive_candidates
                    .push(CompactCandidate { prefix, route });
            } else {
                rib.insert_direct(prefix, route);
            }
        });
    });
}

fn find_link_local_peer_iface<'a>(
    topology: Option<&'a SynthesizedTopology>,
    device_name: &str,
    vrf: &str,
    peer_ll: IpAddr,
) -> Option<&'a str> {
    let topo = topology?;
    topo.layer3
        .edges()
        .iter()
        .find(|e| e.node1.node == device_name && e.vrf == vrf && e.ip2 == peer_ll)
        .map(|e| e.node1.interface.as_str())
}

#[allow(clippy::too_many_lines)]
fn populate_direct_bgp(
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
        let loc_nh_slots: Vec<NeighborSlot> = loc_table
            .next_hops()
            .iter()
            .map(|&ip| rib.intern_neighbor(ip))
            .collect();
        let mp_nh_slots: Vec<NeighborSlot> = vrf_mp_overrides.map_or_default(|mp| {
            mp.next_hops()
                .iter()
                .map(|&ip| rib.intern_neighbor(ip))
                .collect()
        });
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
                let Some(prefix) = route_arena.prefixes.get(e.prefix) else {
                    continue;
                };
                let Some(attrs) = route_arena.path_attrs.get(e.attr) else {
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
                let protocol = if attrs.is_ebgp {
                    RouteProtocol::Ebgp
                } else {
                    RouteProtocol::Ibgp
                };
                let admin_distance = if attrs.is_ebgp { ebgp_ad } else { ibgp_ad };
                let nh_ip = rib.neighbors[usize::from(neighbor.0)];
                if matches!(nh_ip, IpAddr::V6(v6) if (v6.segments()[0] & 0xffc0) == 0xfe80)
                    && let Some(ll_iface) =
                        find_link_local_peer_iface(topology, device_name, vrf, nh_ip)
                {
                    let iface_ord = rib.intern_iface(ll_iface);
                    rib.insert_direct(
                        prefix,
                        CompactRoute {
                            protocol,
                            admin_distance,
                            metric: attrs.med,
                            next_hop: CompactNextHop::Forward {
                                iface: iface_ord,
                                neighbor,
                            },
                            tag: attrs.tag,
                        },
                    );
                } else {
                    rib.recursive_candidates.push(CompactCandidate {
                        prefix,
                        route: CompactRoute {
                            protocol,
                            admin_distance,
                            metric: attrs.med,
                            next_hop: CompactNextHop::Ip { neighbor },
                            tag: attrs.tag,
                        },
                    });
                }
            }
        }
    }
}

fn populate_direct_isis(
    device_name: &str,
    isis_tables: &IsisTables,
    vrfs: &mut BTreeMap<String, DirectVrfRib>,
) {
    let lower = (device_name.to_string(), String::new());
    for ((_, vrf), routes) in isis_tables
        .range(lower..)
        .take_while(|((node, _), _)| node == device_name)
    {
        let Some(rib) = vrfs.get_mut(vrf) else {
            continue;
        };
        for group in routes.values() {
            for r in group {
                if r.locally_originated {
                    continue;
                }
                let protocol = match r.level {
                    IsisLevel::Level1 => RouteProtocol::IsisL1,
                    IsisLevel::Level2 | IsisLevel::Level1_2 => RouteProtocol::IsisL2,
                };
                let next_hop = rib.intern_rib_next_hop(&r.next_hop);
                let route = CompactRoute {
                    protocol,
                    admin_distance: ISIS_ADMIN_DISTANCE,
                    metric: r.metric,
                    next_hop,
                    tag: None,
                };
                if matches!(next_hop, CompactNextHop::Ip { .. }) {
                    rib.recursive_candidates.push(CompactCandidate {
                        prefix: r.prefix,
                        route,
                    });
                } else {
                    rib.insert_direct(r.prefix, route);
                }
            }
        }
    }
}

fn populate_direct_eigrp(
    device_name: &str,
    eigrp_tables: &EigrpTables,
    vrfs: &mut BTreeMap<String, DirectVrfRib>,
) {
    let lower = (device_name.to_string(), String::new());
    for ((_, vrf), routes_by_key) in eigrp_tables
        .range(lower..)
        .take_while(|((node, _), _)| node == device_name)
    {
        let Some(rib) = vrfs.get_mut(vrf) else {
            continue;
        };
        for routes in routes_by_key.values() {
            for r in routes {
                let (Some(iface), Some(nh_ip)) = (&r.egress_iface, r.next_hop_ip) else {
                    continue;
                };
                let next_hop = CompactNextHop::Forward {
                    iface: rib.intern_iface(iface),
                    neighbor: rib.intern_neighbor(nh_ip),
                };
                let protocol = if r.is_external {
                    RouteProtocol::EigrpExternal
                } else {
                    RouteProtocol::EigrpInternal
                };
                rib.insert_direct(
                    r.prefix,
                    CompactRoute {
                        protocol,
                        admin_distance: r.admin_distance,
                        metric: r.metric,
                        next_hop,
                        tag: None,
                    },
                );
            }
        }
    }
}

fn populate_direct_rip(
    device_name: &str,
    rip_tables: &RipTables,
    vrfs: &mut BTreeMap<String, DirectVrfRib>,
) {
    let lower = (device_name.to_string(), String::new());
    for ((_, vrf), routes_by_prefix) in rip_tables
        .range(lower..)
        .take_while(|((node, _), _)| node == device_name)
    {
        let Some(rib) = vrfs.get_mut(vrf) else {
            continue;
        };
        for routes in routes_by_prefix.values() {
            for r in routes {
                let (Some(iface), Some(nh_ip)) = (&r.egress_iface, r.next_hop_ip) else {
                    continue;
                };
                let next_hop = CompactNextHop::Forward {
                    iface: rib.intern_iface(iface),
                    neighbor: rib.intern_neighbor(nh_ip),
                };
                rib.insert_direct(
                    r.prefix,
                    CompactRoute {
                        protocol: RouteProtocol::Rip,
                        admin_distance: r.admin_distance,
                        metric: r.hops,
                        next_hop,
                        tag: None,
                    },
                );
            }
        }
    }
}

fn populate_direct_ospfv3(
    device_name: &str,
    ospfv3_tables: &Ospfv3Tables,
    vrfs: &mut BTreeMap<String, DirectVrfRib>,
) {
    let lower = (device_name.to_string(), String::new());
    for ((_, vrf), by_prefix) in ospfv3_tables
        .range(lower..)
        .take_while(|((node, _), _)| node == device_name)
    {
        let Some(rib) = vrfs.get_mut(vrf) else {
            continue;
        };
        for routes in by_prefix.values() {
            for r in routes {
                let next_hop = rib.intern_rib_next_hop(&r.next_hop);
                let route = CompactRoute {
                    protocol: r.protocol,
                    admin_distance: OSPF_ADMIN_DISTANCE,
                    metric: r.cost,
                    next_hop,
                    tag: None,
                };
                if matches!(next_hop, CompactNextHop::Ip { .. }) {
                    rib.recursive_candidates.push(CompactCandidate {
                        prefix: r.prefix,
                        route,
                    });
                } else {
                    rib.insert_direct(r.prefix, route);
                }
            }
        }
    }
}

fn populate_direct_bgp_v6(
    device_name: &str,
    bgp_v6_tables: &BgpV6Tables,
    vrfs: &mut BTreeMap<String, DirectVrfRib>,
) {
    let lower = (device_name.to_string(), String::new());
    for ((_, vrf), by_prefix) in bgp_v6_tables
        .range(lower..)
        .take_while(|((node, _), _)| node == device_name)
    {
        let Some(rib) = vrfs.get_mut(vrf) else {
            continue;
        };
        for route in by_prefix.values() {
            if route.locally_originated {
                continue;
            }
            let (protocol, admin_distance) = if route.is_ebgp {
                (RouteProtocol::Ebgp, EBGP_ADMIN_DISTANCE)
            } else {
                (RouteProtocol::Ibgp, IBGP_ADMIN_DISTANCE)
            };
            let nh_ip = IpAddr::V6(route.next_hop);
            if let Some(iface) = &route.egress_iface {
                let next_hop = CompactNextHop::Forward {
                    iface: rib.intern_iface(iface),
                    neighbor: rib.intern_neighbor(nh_ip),
                };
                rib.insert_direct(
                    route.prefix,
                    CompactRoute {
                        protocol,
                        admin_distance,
                        metric: route.med,
                        next_hop,
                        tag: route.tag,
                    },
                );
            } else {
                let neighbor = rib.intern_neighbor(nh_ip);
                rib.recursive_candidates.push(CompactCandidate {
                    prefix: route.prefix,
                    route: CompactRoute {
                        protocol,
                        admin_distance,
                        metric: route.med,
                        next_hop: CompactNextHop::Ip { neighbor },
                        tag: route.tag,
                    },
                });
            }
        }
    }
}

fn build_initial_device_direct_ribs(config: &NeutralConfig) -> BTreeMap<String, DirectVrfRib> {
    let vrf_names = collect_base_device_vrf_names(config);
    let mut vrfs: BTreeMap<String, DirectVrfRib> = vrf_names
        .into_iter()
        .map(|v| {
            let rib = DirectVrfRib::new(v.clone());
            (v, rib)
        })
        .collect();
    populate_direct_connected(config, &mut vrfs);
    populate_direct_static(config, &mut vrfs);
    for rib in vrfs.values_mut() {
        rib.finalize_and_resolve();
        rib.pre_sort_for_packing();
    }
    vrfs
}

impl DirectVrfRib {
    fn pre_sort_for_packing(&mut self) {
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

fn build_device_direct_ribs(
    device_name: &str,
    config: &NeutralConfig,
    flags: &ActiveProtocolFlags<'_>,
    tables: &IterationTables<'_>,
    route_arena: &RouteArena,
) -> BTreeMap<String, DirectVrfRib> {
    let vrf_names = collect_device_vrf_names_direct(device_name, config, flags, tables);
    let mut vrfs: BTreeMap<String, DirectVrfRib> = vrf_names
        .into_iter()
        .map(|v| {
            let rib = DirectVrfRib::new(v.clone());
            (v, rib)
        })
        .collect();

    populate_direct_connected(config, &mut vrfs);
    populate_direct_static(config, &mut vrfs);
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
    if flags.has_bgp_v6() {
        populate_direct_bgp_v6(device_name, tables.bgp_v6_tables, &mut vrfs);
    }

    for rib in vrfs.values_mut() {
        rib.finalize_and_resolve();
        rib.pre_sort_for_packing();
    }
    vrfs
}

struct DirectPackState<'a> {
    src_ifaces: &'a [String],
    src_neighbors: &'a [IpAddr],
    src_vrfs: &'a [String],
    iface_remap: Vec<Option<IfaceOrdinal>>,
    neighbor_remap: Vec<Option<NeighborSlot>>,
    vrf_remap: Vec<Option<VrfId>>,
    ifaces: Vec<String>,
    neighbors: Vec<IpAddr>,
    next_vrfs: Vec<String>,
    overflow: Vec<(u32, Option<u32>)>,
    overflow_map: FxHashMap<(u32, Option<u32>), u16>,
}

impl<'a> DirectPackState<'a> {
    fn new(direct: &'a DirectVrfRib) -> Self {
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
    fn remap_iface(&mut self, ord: IfaceOrdinal) -> IfaceOrdinal {
        let idx = usize::from(ord.0);
        if let Some(mapped) = self.iface_remap[idx] {
            return mapped;
        }
        let next =
            IfaceOrdinal(u16::try_from(self.ifaces.len()).unwrap_or_else(|_| unreachable!()));
        self.ifaces.push(self.src_ifaces[idx].clone());
        self.iface_remap[idx] = Some(next);
        next
    }

    #[inline]
    fn remap_neighbor(&mut self, slot: NeighborSlot) -> NeighborSlot {
        if slot.is_none() {
            return NeighborSlot::NONE;
        }
        let idx = usize::from(slot.0);
        if let Some(mapped) = self.neighbor_remap[idx] {
            return mapped;
        }
        let next =
            NeighborSlot(u16::try_from(self.neighbors.len()).unwrap_or_else(|_| unreachable!()));
        self.neighbors.push(self.src_neighbors[idx]);
        self.neighbor_remap[idx] = Some(next);
        next
    }

    #[inline]
    fn remap_vrf(&mut self, id: VrfId) -> VrfId {
        let idx = usize::from(id.0);
        if let Some(mapped) = self.vrf_remap[idx] {
            return mapped;
        }
        let next = VrfId(u16::try_from(self.next_vrfs.len()).unwrap_or_else(|_| unreachable!()));
        self.next_vrfs.push(self.src_vrfs[idx].clone());
        self.vrf_remap[idx] = Some(next);
        next
    }

    #[inline]
    fn remap_next_hop(&mut self, nh: CompactNextHop) -> CompactNextHop {
        match nh {
            CompactNextHop::Connected { iface } => CompactNextHop::Connected {
                iface: self.remap_iface(iface),
            },
            CompactNextHop::Forward { iface, neighbor } => CompactNextHop::Forward {
                iface: self.remap_iface(iface),
                neighbor: self.remap_neighbor(neighbor),
            },
            CompactNextHop::Ip { neighbor } => CompactNextHop::Ip {
                neighbor: self.remap_neighbor(neighbor),
            },
            CompactNextHop::Discard => CompactNextHop::Discard,
            CompactNextHop::NextVrf { vrf } => CompactNextHop::NextVrf {
                vrf: self.remap_vrf(vrf),
            },
        }
    }

    fn pack_bucket(
        &mut self,
        prefix: IpPrefix,
        bucket: &CompactBucket,
        arena: &mut RouteArena,
        out: &mut Vec<PackedRibEntry>,
    ) {
        let prefix_id = arena.prefixes.intern(prefix);
        match bucket {
            CompactBucket::One(route) => {
                let nh = self.remap_next_hop(route.next_hop);
                let nh_group = arena
                    .next_hop_groups
                    .lookup(std::slice::from_ref(&nh))
                    .unwrap_or_else(|| arena.next_hop_groups.intern(vec![nh]));
                let metric_slot = PackedVrfRib::encode_metric_tag(
                    route.metric,
                    route.tag,
                    &mut self.overflow,
                    &mut self.overflow_map,
                );
                out.push(PackedRibEntry {
                    prefix: prefix_id,
                    nh_group,
                    proto_ad: PackedRibEntry::pack_proto_ad(route.protocol, route.admin_distance),
                    metric_slot,
                });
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
                    let mut nhs = Vec::with_capacity(routes.len());
                    for r in routes {
                        nhs.push(self.remap_next_hop(r.next_hop));
                    }
                    let nh_group = arena.next_hop_groups.intern(nhs);
                    let metric_slot = PackedVrfRib::encode_metric_tag(
                        first.metric,
                        first.tag,
                        &mut self.overflow,
                        &mut self.overflow_map,
                    );
                    out.push(PackedRibEntry {
                        prefix: prefix_id,
                        nh_group,
                        proto_ad: PackedRibEntry::pack_proto_ad(
                            first.protocol,
                            first.admin_distance,
                        ),
                        metric_slot,
                    });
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
                        let nh_group = arena.next_hop_groups.intern(nhs);
                        let metric_slot = PackedVrfRib::encode_metric_tag(
                            metric,
                            tag,
                            &mut self.overflow,
                            &mut self.overflow_map,
                        );
                        out.push(PackedRibEntry {
                            prefix: prefix_id,
                            nh_group,
                            proto_ad: PackedRibEntry::pack_proto_ad(proto, ad),
                            metric_slot,
                        });
                    }
                }
            }
        }
    }

    fn try_pack_bucket_readonly(
        &mut self,
        prefix: IpPrefix,
        bucket: &CompactBucket,
        arena: &RouteArena,
        out: &mut Vec<PackedRibEntry>,
    ) -> bool {
        let Some(prefix_id) = arena.prefixes.lookup(prefix) else {
            return false;
        };
        match bucket {
            CompactBucket::One(route) => {
                let nh = self.remap_next_hop(route.next_hop);
                let Some(nh_group) = arena.next_hop_groups.lookup(std::slice::from_ref(&nh)) else {
                    return false;
                };
                let metric_slot = PackedVrfRib::encode_metric_tag(
                    route.metric,
                    route.tag,
                    &mut self.overflow,
                    &mut self.overflow_map,
                );
                out.push(PackedRibEntry {
                    prefix: prefix_id,
                    nh_group,
                    proto_ad: PackedRibEntry::pack_proto_ad(route.protocol, route.admin_distance),
                    metric_slot,
                });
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
                    let mut nhs = Vec::with_capacity(routes.len());
                    for r in routes {
                        nhs.push(self.remap_next_hop(r.next_hop));
                    }
                    nhs.sort_unstable();
                    nhs.dedup();
                    let Some(nh_group) = arena.next_hop_groups.lookup(&nhs) else {
                        return false;
                    };
                    let metric_slot = PackedVrfRib::encode_metric_tag(
                        first.metric,
                        first.tag,
                        &mut self.overflow,
                        &mut self.overflow_map,
                    );
                    out.push(PackedRibEntry {
                        prefix: prefix_id,
                        nh_group,
                        proto_ad: PackedRibEntry::pack_proto_ad(
                            first.protocol,
                            first.admin_distance,
                        ),
                        metric_slot,
                    });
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
                    for ((proto, ad, metric, tag), mut nhs) in by_meta {
                        nhs.sort_unstable();
                        nhs.dedup();
                        let Some(nh_group) = arena.next_hop_groups.lookup(&nhs) else {
                            return false;
                        };
                        let metric_slot = PackedVrfRib::encode_metric_tag(
                            metric,
                            tag,
                            &mut self.overflow,
                            &mut self.overflow_map,
                        );
                        out.push(PackedRibEntry {
                            prefix: prefix_id,
                            nh_group,
                            proto_ad: PackedRibEntry::pack_proto_ad(proto, ad),
                            metric_slot,
                        });
                    }
                }
            }
        }
        true
    }
}

fn try_pack_direct_vrf_rib_readonly(
    direct: &DirectVrfRib,
    route_arena: &RouteArena,
) -> Option<PackedVrfRib> {
    if direct.sorted_routes.is_empty() && !direct.routes.is_empty() {
        return None;
    }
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
        if is_local(bucket) {
            continue;
        }
        if !state.try_pack_bucket_readonly(*prefix, bucket, route_arena, &mut remote_entries) {
            return None;
        }
    }
    for (prefix, bucket) in sorted_entries {
        if !is_local(bucket) {
            continue;
        }
        if !state.try_pack_bucket_readonly(*prefix, bucket, route_arena, &mut local_entries) {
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

fn try_pack_device_direct_vrfs_readonly(
    direct_vrfs: &BTreeMap<String, DirectVrfRib>,
    route_arena: &RouteArena,
) -> Option<BTreeMap<String, PrePackedRib>> {
    let mut packed_vrfs = BTreeMap::new();
    for (vrf, direct) in direct_vrfs {
        let packed = try_pack_direct_vrf_rib_readonly(direct, route_arena)?;
        let (hash, samples) = SharedRibCache::precompute_rib_fingerprint(&packed);
        packed_vrfs.insert(vrf.clone(), (packed, hash, samples));
    }
    Some(packed_vrfs)
}

fn pack_direct_vrf_rib_opt(
    mut direct: DirectVrfRib,
    route_arena: &mut RouteArena,
    rib_cache: Option<&mut SharedRibCache>,
) -> PackedVrfRib {
    if direct.sorted_routes.is_empty() && !direct.routes.is_empty() {
        direct.pre_sort_for_packing();
    }
    let sorted_entries = &direct.sorted_routes;

    let mut state = DirectPackState::new(&direct);
    let mut remote_entries = Vec::with_capacity(sorted_entries.len());
    let mut local_entries = Vec::new();

    let static_prefix_count = sorted_entries
        .iter()
        .filter(|(_, b)| !b.is_connected() && b.is_static())
        .count();
    let statics_are_local = static_prefix_count <= crate::route_arena::MAX_LOCAL_STATIC_ENTRIES;
    let is_local =
        |bucket: &CompactBucket| bucket.is_connected() || (statics_are_local && bucket.is_static());

    // Pass 1: remote prefixes in sorted IpPrefix order, preserving
    // identical ordinal assignment for SharedRibCache structural sharing.
    for (prefix, bucket) in sorted_entries {
        if is_local(bucket) {
            continue;
        }
        state.pack_bucket(*prefix, bucket, route_arena, &mut remote_entries);
    }

    // Pass 2: local (Connected and device-local Static) prefixes in sorted IpPrefix order.
    for (prefix, bucket) in sorted_entries {
        if !is_local(bucket) {
            continue;
        }
        state.pack_bucket(*prefix, bucket, route_arena, &mut local_entries);
    }

    let DirectPackState {
        ifaces,
        neighbors,
        next_vrfs,
        overflow,
        ..
    } = state;

    let mut packed = PackedVrfRib::from_parts(
        direct.vrf,
        remote_entries,
        local_entries,
        ifaces,
        neighbors,
        next_vrfs,
        overflow,
    );
    if let Some(cache) = rib_cache
        && !packed.shared_remote().is_empty()
    {
        cache.intern_rib(&mut packed);
    }
    packed
}

fn pack_device_direct_vrfs_opt(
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
fn precompute_stub_remote_templates(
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
        let mut rib = DirectVrfRib::new(DEFAULT_VRF.to_string());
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
    let built_ribs: Vec<(
        StubRemoteKey,
        DirectVrfRib,
        Vec<(IpPrefix, RouteProtocol, u32)>,
    )> = {
        let arena_ref: &RouteArena = route_arena;
        if workers <= 1 {
            work_items
                .into_iter()
                .filter_map(|(key, rep_bgp)| build_one(key, rep_bgp, arena_ref))
                .collect()
        } else {
            let chunk_size = work_items.len().div_ceil(workers);
            std::thread::scope(|s| {
                let handles: Vec<_> = work_items
                    .chunks(chunk_size)
                    .map(|chunk| {
                        s.spawn(move || {
                            chunk
                                .iter()
                                .filter_map(|&(key, rep_bgp)| build_one(key, rep_bgp, arena_ref))
                                .collect::<Vec<_>>()
                        })
                    })
                    .collect();
                let mut all = Vec::with_capacity(work_items.len());
                for h in handles {
                    all.extend(h.join().unwrap_or_else(|e| std::panic::resume_unwind(e)));
                }
                all
            })
        }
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
fn try_build_device_stub_template_ribs(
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

    let vrf_names = collect_device_vrf_names_direct(device_name, model, flags, tables);
    let mut local_vrfs: BTreeMap<String, DirectVrfRib> = vrf_names
        .into_iter()
        .map(|v| {
            let rib = DirectVrfRib::new(v.clone());
            (v, rib)
        })
        .collect();
    populate_direct_connected(model, &mut local_vrfs);
    populate_direct_static(model, &mut local_vrfs);
    for rib in local_vrfs.values_mut() {
        rib.finalize_and_resolve();
        rib.pre_sort_for_packing();
    }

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
        let has_bgp_v6 = flags.has_bgp_v6() && tables.bgp_v6_tables.contains_key(&key_pair);
        if has_isis || has_remote_eigrp || has_rip || has_ospfv3 || has_bgp_v6 {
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

#[cfg(test)]
mod direct_rib_parity_tests {
    use super::*;
    use hier_config_ir::{
        BgpAggregate, NeutralDeviceConfig, NeutralInterface, OspfProcess, ResidualConfig,
        StaticRoute,
    };
    use hier_config_topology::NetworkSnapshot;

    fn v4(a: u8, b: u8, c: u8, d: u8, len: u8) -> IpPrefix {
        IpPrefix::V4(Ipv4Prefix::new(Ipv4Addr::new(a, b, c, d), len).expect("valid v4 prefix"))
    }

    fn v4_prefix(a: u8, b: u8, c: u8, d: u8, len: u8) -> Ipv4Prefix {
        Ipv4Prefix::new(Ipv4Addr::new(a, b, c, d), len).expect("valid v4 prefix")
    }

    fn make_iface(name: &str, ips: Vec<Ipv4Prefix>) -> NeutralInterface {
        let mut iface = NeutralInterface::new(name);
        iface.enabled = Some(true);
        iface.l3_mut().ipv4_addresses = ips;
        iface
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn direct_packed_vrf_rib_matches_from_vrf_rib_bit_for_bit() {
        // Build a 2-router ECMP topology: r1 --(2 OSPF links)-- r2 (ABR Area 0 + Area 1).
        // r1 has Connected, Static (direct, interface+IP, recursive, floating, discard),
        // OSPF (Intra + Inter-Area + ECMP), and BGP (eBGP ECMP, iBGP recursive, aggregate Null0, AD tie-break).
        let mut r1 = NeutralConfig::default();
        r1.interfaces.insert(
            "Loopback0".into(),
            make_iface("Loopback0", vec![v4_prefix(1, 1, 1, 1, 32)]),
        );
        r1.interfaces.insert(
            "Ethernet1".into(),
            make_iface("Ethernet1", vec![v4_prefix(10, 0, 12, 1, 30)]),
        );
        r1.interfaces.insert(
            "Ethernet2".into(),
            make_iface("Ethernet2", vec![v4_prefix(10, 0, 13, 1, 30)]),
        );
        let mut ospf_r1 = OspfProcess::new("1");
        ospf_r1.router_id = Some(Ipv4Addr::new(1, 1, 1, 1));
        ospf_r1.interface_areas.insert("Loopback0".into(), 0);
        ospf_r1.interface_areas.insert("Ethernet1".into(), 0);
        ospf_r1.interface_areas.insert("Ethernet2".into(), 0);
        ospf_r1.passive_interfaces.insert("Loopback0".into());
        r1.routing.ospf_processes.push(ospf_r1);

        // Static routes: direct, interface+IP, recursive via OSPF loopback, discard, floating (AD 210 > iBGP 200)
        r1.routing.static_routes.push(StaticRoute {
            vrf: DEFAULT_VRF.to_string(),
            prefix: v4(198, 51, 100, 0, 24),
            next_hop: StaticRouteNextHop::Interface {
                interface: "Ethernet1".into(),
            },
            admin_distance: None,
            tag: Some(42),
            track_id: None,
            as_path: Vec::new(),
            color: None,
            color2: None,
            no_resolve: false,
        });
        r1.routing.static_routes.push(StaticRoute {
            vrf: DEFAULT_VRF.to_string(),
            prefix: v4(198, 51, 101, 0, 24),
            next_hop: StaticRouteNextHop::InterfaceAndIp {
                interface: "Ethernet2".into(),
                address: IpAddr::V4(Ipv4Addr::new(10, 0, 13, 2)),
            },
            admin_distance: Some(5),
            tag: None,
            track_id: None,
            as_path: Vec::new(),
            color: None,
            color2: None,
            no_resolve: false,
        });
        r1.routing.static_routes.push(StaticRoute {
            vrf: DEFAULT_VRF.to_string(),
            prefix: v4(198, 51, 102, 0, 24),
            next_hop: StaticRouteNextHop::Ip {
                address: IpAddr::V4(Ipv4Addr::new(2, 2, 2, 2)),
            },
            admin_distance: None,
            tag: None,
            track_id: None,
            as_path: Vec::new(),
            color: None,
            color2: None,
            no_resolve: false,
        });
        r1.routing.static_routes.push(StaticRoute {
            vrf: DEFAULT_VRF.to_string(),
            prefix: v4(198, 51, 103, 0, 24),
            next_hop: StaticRouteNextHop::Discard,
            admin_distance: None,
            tag: Some(99),
            track_id: None,
            as_path: Vec::new(),
            color: None,
            color2: None,
            no_resolve: false,
        });
        r1.routing.static_routes.push(StaticRoute {
            vrf: DEFAULT_VRF.to_string(),
            prefix: v4(203, 0, 113, 0, 24),
            next_hop: StaticRouteNextHop::Discard,
            admin_distance: Some(210),
            tag: None,
            track_id: None,
            as_path: Vec::new(),
            color: None,
            color2: None,
            no_resolve: false,
        });
        let mut bgp_r1 = BgpProcess::new(65001);
        bgp_r1.router_id = Some(Ipv4Addr::new(1, 1, 1, 1));
        bgp_r1.aggregates.push(BgpAggregate {
            prefix: v4(172, 16, 0, 0, 16),
            summary_only: false,
            aggregator: None,
            attribute_policy: None,
        });
        r1.routing.bgp_processes.push(bgp_r1);

        let mut r2 = NeutralConfig::default();
        r2.interfaces.insert(
            "Loopback0".into(),
            make_iface("Loopback0", vec![v4_prefix(2, 2, 2, 2, 32)]),
        );
        r2.interfaces.insert(
            "Ethernet1".into(),
            make_iface("Ethernet1", vec![v4_prefix(10, 0, 12, 2, 30)]),
        );
        r2.interfaces.insert(
            "Ethernet2".into(),
            make_iface("Ethernet2", vec![v4_prefix(10, 0, 13, 2, 30)]),
        );
        r2.interfaces.insert(
            "Loopback1".into(),
            make_iface("Loopback1", vec![v4_prefix(10, 20, 0, 0, 24)]),
        );
        let mut ospf_r2 = OspfProcess::new("1");
        ospf_r2.router_id = Some(Ipv4Addr::new(2, 2, 2, 2));
        ospf_r2.interface_areas.insert("Loopback0".into(), 0);
        ospf_r2.interface_areas.insert("Ethernet1".into(), 0);
        ospf_r2.interface_areas.insert("Ethernet2".into(), 0);
        ospf_r2.interface_areas.insert("Loopback1".into(), 1);
        ospf_r2.passive_interfaces.insert("Loopback0".into());
        ospf_r2.passive_interfaces.insert("Loopback1".into());
        r2.routing.ospf_processes.push(ospf_r2);

        let dev1 = NeutralDeviceConfig::new(r1.clone(), ResidualConfig::default());
        let dev2 = NeutralDeviceConfig::new(r2, ResidualConfig::default());
        let snapshot = NetworkSnapshot::new()
            .with_device("r1", dev1)
            .with_device("r2", dev2);
        let topology = snapshot.synthesize();
        let ospf_ctx = OspfContext::build(&snapshot, &topology);
        let mut ospf_state = OspfState::empty(&ospf_ctx);
        let empty_ribs: BTreeMap<String, BTreeMap<String, VrfRib>> = BTreeMap::new();
        step_ospf_state_in_place(
            1,
            16,
            &ospf_ctx,
            &snapshot,
            &empty_ribs,
            &mut ospf_state,
            None,
        );

        // Seed BGP tables for r1: eBGP ECMP, iBGP recursive via 2.2.2.2, and local aggregate 172.16.0.0/16
        let mut seed_arena = RouteArena::new();
        let mut loc_map: BTreeMap<IpPrefix, BgpRoute> = BTreeMap::new();
        let ebgp_1 = BgpRoute {
            prefix: v4(192, 0, 2, 0, 24),
            next_hop: IpAddr::V4(Ipv4Addr::new(10, 0, 12, 2)),
            is_ebgp: true,
            weight: 0,
            local_preference: 100,
            as_path: vec![65002],
            confed_as_path: Vec::new(),
            origin: BgpOrigin::Igp,
            med: 10,
            communities: BTreeSet::new(),
            tag: Some(7),
            origin_router_id: Ipv4Addr::new(2, 2, 2, 2),
            peer_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 12, 2)),
            locally_originated: false,
            aggregator: None,
            color: None,
            color2: None,
        };
        let ebgp_2 = BgpRoute {
            next_hop: IpAddr::V4(Ipv4Addr::new(10, 0, 13, 2)),
            peer_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 13, 2)),
            ..ebgp_1.clone()
        };
        let ibgp_route = BgpRoute {
            prefix: v4(203, 0, 113, 0, 24),
            next_hop: IpAddr::V4(Ipv4Addr::new(2, 2, 2, 2)),
            is_ebgp: false,
            weight: 0,
            local_preference: 100,
            as_path: vec![65003],
            confed_as_path: Vec::new(),
            origin: BgpOrigin::Igp,
            med: 50,
            communities: BTreeSet::new(),
            tag: None,
            origin_router_id: Ipv4Addr::new(2, 2, 2, 2),
            peer_ip: IpAddr::V4(Ipv4Addr::new(2, 2, 2, 2)),
            locally_originated: false,
            aggregator: None,
            color: None,
            color2: None,
        };
        let agg_route = BgpRoute {
            prefix: v4(172, 16, 0, 0, 16),
            next_hop: IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            is_ebgp: false,
            weight: LOCAL_BGP_WEIGHT,
            local_preference: 100,
            as_path: Vec::new(),
            confed_as_path: Vec::new(),
            origin: BgpOrigin::Igp,
            med: 0,
            communities: BTreeSet::new(),
            tag: None,
            origin_router_id: Ipv4Addr::new(1, 1, 1, 1),
            peer_ip: IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            locally_originated: true,
            aggregator: None,
            color: None,
            color2: None,
        };
        loc_map.insert(ebgp_1.prefix, ebgp_1.clone());
        loc_map.insert(ibgp_route.prefix, ibgp_route);
        loc_map.insert(agg_route.prefix, agg_route);

        let mut mp_map: BTreeMap<IpPrefix, Vec<BgpRoute>> = BTreeMap::new();
        mp_map.insert(ebgp_1.prefix, vec![ebgp_1, ebgp_2]);

        let mut bgp_loc_tables: PackedBgpTableMap = BTreeMap::new();
        bgp_table_insert(
            &mut bgp_loc_tables,
            "r1".into(),
            DEFAULT_VRF.into(),
            PackedBgpTable::from_bgp_loc_rib(&loc_map, &mut seed_arena),
        );
        let mut bgp_mp_overrides: PackedBgpTableMap = BTreeMap::new();
        bgp_table_insert(
            &mut bgp_mp_overrides,
            "r1".into(),
            DEFAULT_VRF.into(),
            PackedBgpTable::from_bgp_multi_rib(&mp_map, &mut seed_arena),
        );

        // Reference path: collect_dynamic_rib_routes -> compute_device_ribs -> PackedVrfRib::from_vrf_rib
        let mut ref_arena = seed_arena.clone();
        let mut ref_cache = SharedRibCache::new();
        let isis_tables: IsisTables = BTreeMap::new();
        let dyn_routes = collect_dynamic_rib_routes(
            "r1",
            &r1,
            None,
            Some(&ospf_ctx),
            Some(&ospf_state),
            &isis_tables,
            &bgp_loc_tables,
            &bgp_mp_overrides,
            &ref_arena,
        );
        let ref_vrf_ribs =
            compute_device_ribs_with_dynamic_and_tracks(&r1, dyn_routes, &TrackEvaluator::new());
        let ref_packed = pack_device_vrfs(&ref_vrf_ribs, &mut ref_arena, &mut ref_cache);

        // Also verify initial Connected+Static DirectVrfRib matches compute_device_ribs_with_tracks bit-for-bit!
        let init_ref_ribs = compute_device_ribs_with_tracks(&r1, &TrackEvaluator::new());
        let mut init_ref_arena = RouteArena::new();
        let mut init_ref_cache = SharedRibCache::new();
        let init_ref_packed =
            pack_device_vrfs(&init_ref_ribs, &mut init_ref_arena, &mut init_ref_cache);
        let init_direct_vrfs = build_initial_device_direct_ribs(&r1);
        let mut init_direct_arena = RouteArena::new();
        let mut init_direct_cache = SharedRibCache::new();
        let init_direct_packed = pack_device_direct_vrfs_opt(
            init_direct_vrfs,
            &mut init_direct_arena,
            Some(&mut init_direct_cache),
        );
        assert_eq!(init_direct_packed, init_ref_packed);

        // Direct path: build_device_direct_ribs -> pack_device_direct_vrfs
        let mut direct_arena = seed_arena;
        let mut direct_cache = SharedRibCache::new();
        let flags = ActiveProtocolFlags::detect(&snapshot);
        let empty_changed: FxHashSet<String> = FxHashSet::default();
        let empty_evpn = CompactEvpnTables::default();
        let empty_eigrp: EigrpTables = BTreeMap::new();
        let empty_rip: RipTables = BTreeMap::new();
        let empty_ospfv3: Ospfv3Tables = BTreeMap::new();
        let empty_bgp_v6: BgpV6Tables = BTreeMap::new();
        let iter_tables = IterationTables {
            iter: 1,
            topology: None,
            protocol_changed_devices: &empty_changed,
            prev_dirty_rib_devices: &empty_changed,
            ospf_ctx: Some(&ospf_ctx),
            ospf_state: Some(&ospf_state),
            isis_tables: &isis_tables,
            bgp_loc_tables: &bgp_loc_tables,
            bgp_mp_overrides: &bgp_mp_overrides,
            evpn_tables: &empty_evpn,
            eigrp_tables: &empty_eigrp,
            rip_tables: &empty_rip,
            ospfv3_tables: &empty_ospfv3,
            bgp_v6_tables: &empty_bgp_v6,
        };
        let direct_vrfs = build_device_direct_ribs("r1", &r1, &flags, &iter_tables, &direct_arena);
        let direct_packed =
            pack_device_direct_vrfs_opt(direct_vrfs, &mut direct_arena, Some(&mut direct_cache));

        assert_eq!(direct_packed, ref_packed);
        for (vrf, expected_rib) in &ref_vrf_ribs {
            let actual_rib = direct_packed[vrf].to_vrf_rib(&direct_arena);
            assert_eq!(actual_rib, *expected_rib);
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn evaluate_device_iteration_uses_direct_rib_for_eigrp_isis_rip_v6_and_matches_fallback() {
        use crate::eigrp_rip::{EigrpRouteEntry, RipRouteEntry};
        use crate::ipv6_routing::{BgpV6Route, Ospfv3RouteEntry};
        use crate::isis::IsisRoute;
        use hier_config_ir::{EigrpProcess, IsisLevel, IsisProcess, Ospfv3Process, RipProcess};

        let mut r1 = NeutralConfig::default();
        let mut eth1 = make_iface("Ethernet1", vec![v4_prefix(10, 0, 12, 1, 30)]);
        eth1.l3_mut().ipv6_addresses.push(
            Ipv6Prefix::new("2001:db8:12::1".parse().expect("v6"), 64).expect("valid v6 prefix"),
        );
        let mut eth2 = make_iface("Ethernet2", vec![v4_prefix(10, 0, 13, 1, 30)]);
        eth2.l3_mut().ipv6_addresses.push(
            Ipv6Prefix::new("2001:db8:13::1".parse().expect("v6"), 64).expect("valid v6 prefix"),
        );
        r1.interfaces.insert("Ethernet1".into(), eth1);
        r1.interfaces.insert("Ethernet2".into(), eth2);
        r1.routing.eigrp_processes.push(EigrpProcess::new(100));
        r1.routing.isis_processes.push(IsisProcess::new("CORE"));
        r1.routing.rip_processes.push(RipProcess::default());
        r1.routing.ospfv3_processes.push(Ospfv3Process::new("1"));
        let mut bgp = BgpProcess::new(65001);
        bgp.ipv6_unicast = Some(hier_config_ir::BgpIpv6UnicastConfig {
            redistribute_connected: true,
            ..Default::default()
        });
        r1.routing.bgp_processes.push(bgp);

        let dev1 = NeutralDeviceConfig::new(r1.clone(), ResidualConfig::default());
        let snapshot = NetworkSnapshot::new().with_device("r1", dev1);
        let flags = ActiveProtocolFlags::detect(&snapshot);

        // Populate EIGRP (internal ECMP + external + local ignored), IS-IS (L1 beats L2 + L2 ECMP + local ignored),
        // RIP (ECMP + local ignored), OSPFv3, and BGPv6 (direct link-local + recursive global + local ignored).
        let mut eigrp_map = BTreeMap::new();
        eigrp_map.insert(
            (100, v4(10, 0, 12, 0, 30)),
            vec![EigrpRouteEntry {
                prefix: v4(10, 0, 12, 0, 30),
                is_external: false,
                admin_distance: 90,
                min_bw_kbps: 100_000,
                total_delay_tens_usec: 10,
                metric: 28160,
                egress_iface: None,
                next_hop_ip: None,
                advertiser_node: None,
            }],
        );
        eigrp_map.insert(
            (100, v4(10, 50, 0, 0, 24)),
            vec![
                EigrpRouteEntry {
                    prefix: v4(10, 50, 0, 0, 24),
                    is_external: false,
                    admin_distance: 90,
                    min_bw_kbps: 100_000,
                    total_delay_tens_usec: 20,
                    metric: 30720,
                    egress_iface: Some("Ethernet1".into()),
                    next_hop_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 12, 2))),
                    advertiser_node: Some("r2".into()),
                },
                EigrpRouteEntry {
                    prefix: v4(10, 50, 0, 0, 24),
                    is_external: false,
                    admin_distance: 90,
                    min_bw_kbps: 100_000,
                    total_delay_tens_usec: 20,
                    metric: 30720,
                    egress_iface: Some("Ethernet2".into()),
                    next_hop_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 13, 2))),
                    advertiser_node: Some("r3".into()),
                },
            ],
        );
        eigrp_map.insert(
            (100, v4(10, 51, 0, 0, 24)),
            vec![EigrpRouteEntry {
                prefix: v4(10, 51, 0, 0, 24),
                is_external: true,
                admin_distance: 170,
                min_bw_kbps: 100_000,
                total_delay_tens_usec: 20,
                metric: 51200,
                egress_iface: Some("Ethernet1".into()),
                next_hop_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 12, 2))),
                advertiser_node: Some("r2".into()),
            }],
        );
        let mut eigrp_tables: EigrpTables = BTreeMap::new();
        eigrp_tables.insert(("r1".into(), DEFAULT_VRF.into()), eigrp_map);

        let mut isis_map = BTreeMap::new();
        // Same prefix learned via L2 (metric 5) and L1 (metric 20): L1 must win!
        isis_map.insert(
            (v4(10, 60, 0, 0, 24), IsisLevel::Level2),
            vec![IsisRoute {
                prefix: v4(10, 60, 0, 0, 24),
                level: IsisLevel::Level2,
                metric: 5,
                next_hop: RibNextHop::InterfaceAndIp {
                    interface: "Ethernet1".into(),
                    address: IpAddr::V4(Ipv4Addr::new(10, 0, 12, 2)),
                },
                locally_originated: false,
            }],
        );
        isis_map.insert(
            (v4(10, 60, 0, 0, 24), IsisLevel::Level1),
            vec![IsisRoute {
                prefix: v4(10, 60, 0, 0, 24),
                level: IsisLevel::Level1,
                metric: 20,
                next_hop: RibNextHop::InterfaceAndIp {
                    interface: "Ethernet2".into(),
                    address: IpAddr::V4(Ipv4Addr::new(10, 0, 13, 2)),
                },
                locally_originated: false,
            }],
        );
        let mut isis_tables: IsisTables = BTreeMap::new();
        isis_tables.insert(("r1".into(), DEFAULT_VRF.into()), isis_map);

        let mut rip_map = BTreeMap::new();
        rip_map.insert(
            v4(10, 70, 0, 0, 24),
            vec![RipRouteEntry {
                prefix: v4(10, 70, 0, 0, 24),
                admin_distance: 120,
                hops: 2,
                egress_iface: Some("Ethernet1".into()),
                next_hop_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 12, 2))),
                advertiser_node: Some("r2".into()),
            }],
        );
        let mut rip_tables: RipTables = BTreeMap::new();
        rip_tables.insert(("r1".into(), DEFAULT_VRF.into()), rip_map);

        let v6_peer_lo = IpPrefix::V6(
            Ipv6Prefix::new("2001:db8:ff::2".parse().expect("v6"), 128).expect("valid"),
        );
        let mut ospfv3_map = BTreeMap::new();
        ospfv3_map.insert(
            v6_peer_lo,
            vec![Ospfv3RouteEntry {
                prefix: v6_peer_lo,
                protocol: RouteProtocol::Ospf,
                cost: 10,
                forwarder_cost: 0,
                next_hop: RibNextHop::InterfaceAndIp {
                    interface: "Ethernet1".into(),
                    address: IpAddr::V6("fe80::2".parse().expect("ll")),
                },
            }],
        );
        let mut ospfv3_tables: Ospfv3Tables = BTreeMap::new();
        ospfv3_tables.insert(("r1".into(), DEFAULT_VRF.into()), ospfv3_map);

        let v6_bgp_pfx = IpPrefix::V6(
            Ipv6Prefix::new("2001:db8:200::".parse().expect("v6"), 48).expect("valid"),
        );
        let mut bgp_v6_map = BTreeMap::new();
        bgp_v6_map.insert(
            v6_bgp_pfx,
            BgpV6Route {
                prefix: v6_bgp_pfx,
                next_hop: "2001:db8:ff::2".parse().expect("v6"),
                egress_iface: None,
                is_ebgp: false,
                weight: 0,
                local_preference: 100,
                as_path: vec![65002],
                origin: BgpOrigin::Igp,
                med: 15,
                communities: BTreeSet::new(),
                tag: Some(33),
                origin_router_id: Ipv4Addr::new(2, 2, 2, 2),
                peer_ip: "2001:db8:ff::2".parse().expect("v6"),
                locally_originated: false,
            },
        );
        let mut bgp_v6_tables: BgpV6Tables = BTreeMap::new();
        bgp_v6_tables.insert(("r1".into(), DEFAULT_VRF.into()), bgp_v6_map);

        let changed_devs: FxHashSet<String> = FxHashSet::from_iter(["r1".to_string()]);
        let empty_dirty: FxHashSet<String> = FxHashSet::default();
        let empty_bgp: PackedBgpTableMap = BTreeMap::new();
        let empty_evpn = CompactEvpnTables::default();
        let iter_tables = IterationTables {
            iter: 1,
            topology: None,
            protocol_changed_devices: &changed_devs,
            prev_dirty_rib_devices: &empty_dirty,
            ospf_ctx: None,
            ospf_state: None,
            isis_tables: &isis_tables,
            bgp_loc_tables: &empty_bgp,
            bgp_mp_overrides: &empty_bgp,
            evpn_tables: &empty_evpn,
            eigrp_tables: &eigrp_tables,
            rip_tables: &rip_tables,
            ospfv3_tables: &ospfv3_tables,
            bgp_v6_tables: &bgp_v6_tables,
        };
        let empty_packed: PackedRibMap = BTreeMap::new();
        let arena = RouteArena::new();
        let empty_templates = FxHashMap::default();
        let r1_dev = hier_config_ir::DeviceConfig::from_model(r1);
        let outcome = evaluate_device_iteration(
            "r1",
            &r1_dev,
            &flags,
            &TrackEvaluator::new(),
            &iter_tables,
            &empty_packed,
            &arena,
            &empty_templates,
            false,
        );
        let EvaluatedDeviceRibs::Direct(direct_vrfs) = outcome.updated_ribs else {
            panic!(
                "expected DirectVrfRib path for multi-protocol EIGRP/IS-IS/RIP/OSPFv3/BGPv6 device"
            );
        };

        // Compare bit-for-bit against Fallback VrfRib path!
        let mut dyn_routes = collect_dynamic_rib_routes(
            "r1",
            &r1_dev.neutral,
            None,
            None,
            None,
            &isis_tables,
            &empty_bgp,
            &empty_bgp,
            &arena,
        );
        append_eigrp_rib_routes("r1", &eigrp_tables, &mut dyn_routes);
        append_rip_rib_routes("r1", &rip_tables, &mut dyn_routes);
        append_ospfv3_rib_routes("r1", &ospfv3_tables, &mut dyn_routes);
        append_bgp_v6_rib_routes("r1", &bgp_v6_tables, &mut dyn_routes);
        let ref_vrf_ribs = compute_device_ribs_with_dynamic_and_tracks(
            &r1_dev.neutral,
            dyn_routes,
            &TrackEvaluator::new(),
        );

        let mut ref_arena = RouteArena::new();
        let mut ref_cache = SharedRibCache::new();
        let ref_packed = pack_device_vrfs(&ref_vrf_ribs, &mut ref_arena, &mut ref_cache);

        let mut direct_arena = RouteArena::new();
        let mut direct_cache = SharedRibCache::new();
        let direct_packed =
            pack_device_direct_vrfs_opt(direct_vrfs, &mut direct_arena, Some(&mut direct_cache));

        assert_eq!(direct_packed, ref_packed);
        for (vrf, expected_rib) in &ref_vrf_ribs {
            assert_eq!(direct_packed[vrf].to_vrf_rib(&direct_arena), *expected_rib);
        }
    }

    #[test]
    fn bgp_resolution_loop_rejects_self_recursive_ibgp_and_falls_back_to_ebgp() {
        use hier_config_ir::{
            BgpNeighbor, BgpProcess, NeutralDeviceConfig, RoutePolicy, RoutePolicyAction,
            RoutePolicyStatement,
        };
        use hier_config_topology::NetworkSnapshot;

        let make_iface = |name: &str, ip: &str| {
            let mut iface = NeutralInterface::new(name);
            iface
                .l3_mut()
                .ipv4_addresses
                .push(ip.parse().expect("valid ipv4"));
            iface
        };

        // r1 (AS 65001): iBGP default-originate -> r2 (12.12.12.1)
        let mut r1 = NeutralConfig::new();
        r1.interfaces.insert(
            "Ethernet1/2".into(),
            make_iface("Ethernet1/2", "12.12.12.2/30"),
        );
        r1.interfaces
            .insert("Loopback0".into(), make_iface("Loopback0", "1.1.1.1/32"));
        let mut r1_bgp = BgpProcess::new(65001);
        r1_bgp.router_id = Some(Ipv4Addr::new(1, 1, 1, 1));
        let mut r1_nbr = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(12, 12, 12, 1)));
        r1_nbr.remote_as = Some(65001);
        r1_nbr.default_originate = true;
        r1_bgp.neighbors.insert(r1_nbr.peer_ip, r1_nbr);
        r1.routing.bgp_processes.push(r1_bgp);

        // r2 (AS 65001): iBGP from r1 with IBGP_IN (set ip next-hop 5.5.5.5, local-pref 300),
        // eBGP from r3 (10.10.10.2).
        let mut r2 = NeutralConfig::new();
        r2.interfaces.insert(
            "Ethernet1/1".into(),
            make_iface("Ethernet1/1", "10.10.10.1/30"),
        );
        r2.interfaces.insert(
            "Ethernet1/2".into(),
            make_iface("Ethernet1/2", "12.12.12.1/30"),
        );
        r2.interfaces
            .insert("Loopback0".into(), make_iface("Loopback0", "2.2.2.2/32"));
        let mut ibgp_in_stmt = RoutePolicyStatement::new(RoutePolicyAction::Permit);
        ibgp_in_stmt.set_next_hop = Some(IpAddr::V4(Ipv4Addr::new(5, 5, 5, 5)));
        ibgp_in_stmt.set_local_preference = Some(300);
        r2.policy_mut().route_policies.insert(
            "IBGP_IN".into(),
            RoutePolicy {
                name: "IBGP_IN".into(),
                statements: vec![ibgp_in_stmt],
            },
        );
        let mut r2_bgp = BgpProcess::new(65001);
        r2_bgp.router_id = Some(Ipv4Addr::new(2, 2, 2, 2));
        let mut r2_to_r1 = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(12, 12, 12, 2)));
        r2_to_r1.remote_as = Some(65001);
        r2_to_r1.import_policy = Some("IBGP_IN".into());
        r2_bgp.neighbors.insert(r2_to_r1.peer_ip, r2_to_r1);
        let mut r2_to_r3 = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 10, 10, 2)));
        r2_to_r3.remote_as = Some(65002);
        r2_bgp.neighbors.insert(r2_to_r3.peer_ip, r2_to_r3);
        r2.routing.bgp_processes.push(r2_bgp);

        // r3 (AS 65002): eBGP default-originate -> r2 (10.10.10.1)
        let mut r3 = NeutralConfig::new();
        r3.interfaces.insert(
            "Ethernet1/1".into(),
            make_iface("Ethernet1/1", "10.10.10.2/30"),
        );
        r3.interfaces
            .insert("Loopback0".into(), make_iface("Loopback0", "3.3.3.3/32"));
        let mut r3_bgp = BgpProcess::new(65002);
        r3_bgp.router_id = Some(Ipv4Addr::new(3, 3, 3, 3));
        let mut r3_nbr = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 10, 10, 1)));
        r3_nbr.remote_as = Some(65001);
        r3_nbr.default_originate = true;
        r3_bgp.neighbors.insert(r3_nbr.peer_ip, r3_nbr);
        r3.routing.bgp_processes.push(r3_bgp);

        let snapshot = NetworkSnapshot::new()
            .with_device("r1", NeutralDeviceConfig::from_model(r1))
            .with_device("r2", NeutralDeviceConfig::from_model(r2))
            .with_device("r3", NeutralDeviceConfig::from_model(r3));

        let dp = crate::Dataplane::from_snapshot(&snapshot);
        assert!(
            dp.report().converged,
            "bgp-resolution-loop must converge without oscillating: {:?}",
            dp.report()
        );
        let default_pfx: IpPrefix = "0.0.0.0/0".parse().expect("valid default prefix");
        let r2_default = dp
            .vrf_rib("r2", DEFAULT_VRF)
            .and_then(|rib| rib.routes_for_prefix(default_pfx))
            .expect("r2 must install fallback eBGP default route");
        assert!(
            r2_default.iter().any(|r| r.protocol == RouteProtocol::Ebgp),
            "r2 must install eBGP 0.0.0.0/0 from r3 after rejecting self-recursive iBGP route, got: {r2_default:?}"
        );
        assert!(
            !r2_default.iter().any(|r| r.protocol == RouteProtocol::Ibgp),
            "r2 must NOT install self-recursive iBGP 0.0.0.0/0 via 5.5.5.5, got: {r2_default:?}"
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn bgp_multihop_ring_export_cache_and_stub_deferral_bit_for_bit_parity() {
        use hier_config_ir::{
            BgpNeighbor, BgpProcess, NeutralConfig, NeutralDeviceConfig, NeutralInterface,
            RoutePolicy, RoutePolicyAction, RoutePolicyStatement,
        };
        use hier_config_topology::NetworkSnapshot;

        let make_iface = |name: &str, ip: &str| {
            let mut iface = NeutralInterface::new(name);
            iface
                .l3_mut()
                .ipv4_addresses
                .push(ip.parse().expect("valid ipv4"));
            iface
        };

        let num_cores: u8 = 6;
        let stubs_per_core: u8 = 3;
        let mut snapshot = NetworkSnapshot::new();

        for c in 0..num_cores {
            let next_c = (c + 1) % num_cores;
            let prev_c = (c + num_cores - 1) % num_cores;
            let core_name = format!("core-{c}");
            let core_as = 65000 + u32::from(c);
            let mut cfg = NeutralConfig::new();

            let lo_ip = format!("10.255.0.{}/32", c + 1);
            cfg.interfaces
                .insert("Loopback0".into(), make_iface("Loopback0", &lo_ip));

            // Ring link to next_c: 10.10.<c>.1/30 (this) <-> 10.10.<c>.2/30 (next_c)
            cfg.interfaces.insert(
                "Ethernet1".into(),
                make_iface("Ethernet1", &format!("10.10.{c}.1/30")),
            );
            // Ring link from prev_c: 10.10.<prev_c>.2/30 (this) <-> 10.10.<prev_c>.1/30 (prev_c)
            cfg.interfaces.insert(
                "Ethernet2".into(),
                make_iface("Ethernet2", &format!("10.10.{prev_c}.2/30")),
            );

            // Outbound route-map shared across all stub neighbors on this core.
            let mut export_stmt = RoutePolicyStatement::new(RoutePolicyAction::Permit);
            export_stmt.set_communities = vec!["65000:100".into(), format!("65000:{}", 10 + c)];
            export_stmt.set_local_preference = Some(150);
            cfg.policy_mut().route_policies.insert(
                "RM_ENT_CORE".into(),
                RoutePolicy {
                    name: "RM_ENT_CORE".into(),
                    statements: vec![export_stmt],
                },
            );

            let mut bgp = BgpProcess::new(core_as);
            bgp.router_id = Some(Ipv4Addr::new(10, 255, 0, c + 1));
            bgp.networks.push(lo_ip.parse().expect("valid prefix"));

            let mut nbr_next = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 10, c, 2)));
            nbr_next.remote_as = Some(65000 + u32::from(next_c));
            bgp.neighbors.insert(nbr_next.peer_ip, nbr_next);

            let mut nbr_prev = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 10, prev_c, 1)));
            nbr_prev.remote_as = Some(65000 + u32::from(prev_c));
            bgp.neighbors.insert(nbr_prev.peer_ip, nbr_prev);

            for s in 0..stubs_per_core {
                let link_third = 100 + c * stubs_per_core + s;
                let iface_name = format!("Ethernet{}", 10 + s);
                cfg.interfaces.insert(
                    iface_name.clone(),
                    make_iface(&iface_name, &format!("10.20.{link_third}.1/30")),
                );
                let stub_as = 65100 + u32::from(c) * 10 + u32::from(s);
                let mut nbr_stub =
                    BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 20, link_third, 2)));
                nbr_stub.remote_as = Some(stub_as);
                nbr_stub.export_policy = Some("RM_ENT_CORE".into());
                bgp.neighbors.insert(nbr_stub.peer_ip, nbr_stub);

                let stub_name = format!("stub-{c}-{s}");
                let mut stub_cfg = NeutralConfig::new();
                let stub_lo = format!("10.200.{c}.{}/32", s + 1);
                stub_cfg
                    .interfaces
                    .insert("Loopback0".into(), make_iface("Loopback0", &stub_lo));
                stub_cfg.interfaces.insert(
                    "Ethernet1".into(),
                    make_iface("Ethernet1", &format!("10.20.{link_third}.2/30")),
                );
                let mut stub_bgp = BgpProcess::new(stub_as);
                stub_bgp.router_id = Some(Ipv4Addr::new(10, 200, c, s + 1));
                stub_bgp
                    .networks
                    .push(stub_lo.parse().expect("valid prefix"));

                let mut nbr_core =
                    BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 20, link_third, 1)));
                nbr_core.remote_as = Some(core_as);
                if s == 0 {
                    // Exercise the cached-export + import-policy path on one stub per core.
                    let mut in_stmt = RoutePolicyStatement::new(RoutePolicyAction::Permit);
                    in_stmt.set_local_preference = Some(220);
                    in_stmt.set_metric = Some(42);
                    stub_cfg.policy_mut().route_policies.insert(
                        "RM_STUB_IN".into(),
                        RoutePolicy {
                            name: "RM_STUB_IN".into(),
                            statements: vec![in_stmt],
                        },
                    );
                    nbr_core.import_policy = Some("RM_STUB_IN".into());
                }
                stub_bgp.neighbors.insert(nbr_core.peer_ip, nbr_core);
                stub_cfg.routing.bgp_processes.push(stub_bgp);
                snapshot =
                    snapshot.with_device(stub_name, NeutralDeviceConfig::from_model(stub_cfg));
            }

            cfg.routing.bgp_processes.push(bgp);
            snapshot = snapshot.with_device(core_name, NeutralDeviceConfig::from_model(cfg));
        }

        let topology = snapshot.synthesize();
        let flags = ActiveProtocolFlags::detect(&snapshot);
        let bctx = BgpPrecomputedContext::build(&snapshot, &topology, &flags);
        assert_eq!(
            bctx.processes.iter().filter(|p| p.is_pure_stub).count(),
            usize::from(num_cores) * usize::from(stubs_per_core),
            "every degree-1 stub must be classified as a pure stub"
        );
        assert_eq!(
            bctx.processes.iter().filter(|p| !p.is_pure_stub).count(),
            usize::from(num_cores),
            "every core ring router must be classified as non-stub"
        );
        assert_eq!(
            bctx.shared_export_specs.len(),
            usize::from(num_cores),
            "every core must register its shared RM_ENT_CORE export spec"
        );

        let tracks = TrackEvaluator::new();
        let fast_out = converge_control_plane_with_tracks_and_opts(
            &snapshot,
            &topology,
            MAX_CONTROL_PLANE_ITERATIONS,
            &tracks,
            true,
        );
        let direct_out = converge_control_plane_with_tracks_and_opts(
            &snapshot,
            &topology,
            MAX_CONTROL_PLANE_ITERATIONS,
            &tracks,
            false,
        );

        assert!(
            fast_out.report.converged,
            "fast path must converge: {:?}",
            fast_out.report
        );
        assert!(
            direct_out.report.converged,
            "direct path must converge: {:?}",
            direct_out.report
        );

        for device_name in snapshot.devices().keys() {
            let fast_bgp = fast_out
                .packed_bgp_loc
                .get(device_name)
                .and_then(|m| m.get(DEFAULT_VRF))
                .map(|t| t.to_bgp_loc_rib(&fast_out.route_arena));
            let direct_bgp = direct_out
                .packed_bgp_loc
                .get(device_name)
                .and_then(|m| m.get(DEFAULT_VRF))
                .map(|t| t.to_bgp_loc_rib(&direct_out.route_arena));
            assert_eq!(
                fast_bgp, direct_bgp,
                "BGP Loc-RIB mismatch on {device_name}"
            );

            let fast_rib = fast_out
                .packed_ribs
                .get(device_name)
                .and_then(|m| m.get(DEFAULT_VRF))
                .map(|t| t.to_vrf_rib(&fast_out.route_arena));
            let direct_rib = direct_out
                .packed_ribs
                .get(device_name)
                .and_then(|m| m.get(DEFAULT_VRF))
                .map(|t| t.to_vrf_rib(&direct_out.route_arena));
            assert_eq!(fast_rib, direct_rib, "VRF RIB mismatch on {device_name}");
        }

        // Spot-check that remote prefixes, export communities, and stub import policies applied.
        let expected_total_loopbacks =
            usize::from(num_cores) + usize::from(num_cores) * usize::from(stubs_per_core);
        let remote_pfx: IpPrefix = "10.200.4.2/32".parse().expect("valid prefix");
        let stub0_bgp = fast_out
            .packed_bgp_loc
            .get("stub-0-0")
            .and_then(|m| m.get(DEFAULT_VRF))
            .map(|t| t.to_bgp_loc_rib(&fast_out.route_arena))
            .expect("stub-0-0 BGP table");
        assert_eq!(stub0_bgp.len(), expected_total_loopbacks);
        let r0 = stub0_bgp.get(&remote_pfx).expect("remote stub loopback");
        assert!(r0.communities.contains("65000:100"));
        assert!(r0.communities.contains("65000:10"));
        assert_eq!(r0.local_preference, 220);
        assert_eq!(r0.med, 42);

        let stub1_bgp = fast_out
            .packed_bgp_loc
            .get("stub-0-1")
            .and_then(|m| m.get(DEFAULT_VRF))
            .map(|t| t.to_bgp_loc_rib(&fast_out.route_arena))
            .expect("stub-0-1 BGP table");
        assert_eq!(stub1_bgp.len(), expected_total_loopbacks);
        let r1 = stub1_bgp.get(&remote_pfx).expect("remote stub loopback");
        assert!(r1.communities.contains("65000:100"));
        assert!(r1.communities.contains("65000:10"));
        assert_eq!(r1.local_preference, DEFAULT_BGP_LOCAL_PREFERENCE);
    }
}
