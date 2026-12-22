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

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use hier_config_ir::routing::evaluate_redistribution_policy_with_interface;
use hier_config_ir::{
    BgpNeighbor, BgpOrigin, BgpProcess, CrossVrfRouteProvenance, DEFAULT_VRF, IpPrefix, Ipv4Prefix,
    IsisLevel, NeutralConfig, PolicyEvalEnv, RoutePolicy, RoutePolicyAction, RoutePolicyContext,
    StaticRouteNextHop, SwitchportMode, TrackKind, acl_matches_route_prefix,
    evaluate_policy_chain_with_env, evaluate_route_policy_full_with_interface,
    evaluate_route_policy_with_env, is_private_as, prefix_list_matches,
};
use hier_config_topology::{NetworkSnapshot, SynthesizedTopology};
use rustc_hash::{FxHashMap, FxHashSet};
use serde::{Deserialize, Serialize};

use crate::compiled_policy::{
    CompiledPolicyStore, FastPolicyResult, PackedPolicyCtx, packed_has_graceful_shutdown,
    packed_suppression_mask,
};
use crate::dense_bitset::DenseBitSet;
use crate::eigrp_rip::{
    EigrpAdjacency, EigrpTables, RipTables, append_eigrp_rib_routes, append_rip_rib_routes,
    compute_eigrp_adjacencies, compute_rip_peerings, step_eigrp_tables_dirty,
    step_rip_tables_dirty,
};
use crate::evpn::{
    CompactEvpnTables, append_evpn_type5_rib_routes_with_filters, for_each_evpn_type5_rib_route,
    step_evpn_tables_dirty,
};
use crate::ipv6_routing::{
    Ospfv3Tables, append_ospfv3_rib_routes, compute_ospfv3_adjacencies, has_ospfv3,
    step_ospfv3_tables_dirty,
};
use crate::isis::{
    IsisAdjacency, IsisTables, append_isis_rib_routes, compute_isis_adjacencies,
    step_isis_tables_dirty,
};
use crate::ospf_advanced::{
    BorrowedOspfNextHop, OspfContext, OspfState, append_ospf_rib_routes, for_each_device_ospf_vrf,
    step_ospf_state_in_place_packed,
};
use crate::rib::{
    CONNECTED_ADMIN_DISTANCE, DEFAULT_STATIC_ADMIN_DISTANCE, EBGP_ADMIN_DISTANCE,
    IBGP_ADMIN_DISTANCE, ISIS_ADMIN_DISTANCE, MAX_RECURSION_DEPTH, OSPF_ADMIN_DISTANCE, RibNextHop,
    RibRoute, RouteProtocol, TrackEvaluator, VrfRib, canonical_prefix,
    compute_device_ribs_with_dynamic_and_tracks, compute_device_ribs_with_tracks,
    compute_host_ribs, prefix_contains,
};
use crate::route_arena::{
    BgpPathAttrs, CompactNextHop, ExtCommunityId, IfaceOrdinal, NeighborSlot, PackedBgpEntry,
    PackedBgpTable, PackedRibEntry, PackedVrfRib, PathAttrId, RouteArena, SharedRibCache, VrfId,
    unpack_community,
};
use crate::vrf_leak::{compute_device_vrf_leaks, has_vrf_leaking};

/// Default hard upper bound on control-plane message-passing iterations.
pub const MAX_CONTROL_PLANE_ITERATIONS: usize = 64;

mod bgp_eval;
pub(crate) use self::bgp_eval::bgp_allows_redistribute_internal;
mod bgp_precompute;
mod bgp_session;
mod direct_rib;
mod engine;
#[cfg(test)]
mod tests;

pub use self::bgp_eval::{
    BgpBackupIndex, collect_effective_neighbors_with_dynamic, compute_single_vrf_bgp_backup_rib,
    external_bgp_announcement_is_noop,
};
use self::bgp_eval::{
    BgpSessionKind, bgp_admin_distances, bgp_aggregate_rib_policy, effective_bgp_med,
    effective_default_local_pref, filter_list_permits, has_graceful_shutdown_community,
    is_local_active_interface_ip, precompute_static_peer_resolution, resolve_ip_egress_interface,
    route_attrs_suppression_mask, step_bgp_tables_dirty, suppression_mask_blocks_session,
};
use self::bgp_precompute::{
    BgpNhResolutionCache, BgpPrecomputedContext, CachedBgpNhLpm, CachedExportEntry, DirectL3Pairs,
    IpOwnerIndex, PeerExportCache, PeerExportCacheKey, PrecomputedBgpProcess, PrecomputedPeerMatch,
    StaticPeerResolution, bgp_route_export_protocol, build_direct_l3_pairs, build_ip_owner_index,
    build_peer_export_cache, compute_satisfied_route_conditions, find_static_route_attrs,
    first_active_nh_iface, model_has_custom_rib_policy, record_active_rib_exports_in_bgp_loc,
    rib_protocol_policy_name, source_protocol_for_rib_entry,
};
use self::bgp_session::{
    BgpSessionEval, apply_neighbor_policy, bgp_session_reachable, cached_igp_cost,
    collect_dynamic_rib_routes, collect_local_bgp_originations, compare_bgp_best_path_cached,
    compare_bgp_best_path_with_med_mode, distribute_list_permits, ip_in_same_subnet,
    path_attrs_to_policy_ctx, prefix_is_more_specific, reconstruct_attrs_communities,
    resolve_local_bgp_ip_packed, resolve_static_local_bgp_ip, rib_has_more_specific_prefix,
};
pub use self::bgp_session::{
    decode_packed_rib_next_hop, effective_bgp_router_id, eval_model_policy,
    longest_prefix_match_packed, resolve_local_bgp_ip,
};
use self::direct_rib::{
    DirectVrfRib, build_device_direct_ribs, build_initial_device_direct_ribs,
    find_link_local_peer_iface, pack_device_direct_vrfs_opt, pack_direct_vrf_rib_opt,
    precompute_stub_remote_templates, try_build_device_stub_template_ribs,
    try_pack_direct_vrf_rib_readonly,
};
use self::engine::{ActiveProtocolFlags, IterationTables, StubRemoteKey, StubRemoteTemplate};
pub use self::engine::{
    EpochConvergenceWorkspace, ForkParentState, compute_initial_packed_ribs_into,
    converge_control_plane_forked, converge_control_plane_with_filters,
    converge_control_plane_with_tracks, converge_control_plane_with_tracks_and_opts_seeded,
    converge_control_plane_with_workspace,
};

pub(crate) use crate::bgp_route::{BgpAttrCache, ConvBgpRoute, SharedBgpAttrsHandle};
pub use crate::bgp_route::{BgpRoute, DEFAULT_BGP_LOCAL_PREFERENCE, LOCAL_BGP_WEIGHT};

/// Structured oscillation / non-convergence diagnostics recorded when multi-epoch
/// control-plane convergence detects an `A -> ... -> A` cycle or exhausts
/// `MAX_CONVERGENCE_EPOCHS`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EpochCycleReport {
    /// Number of epochs in the detected oscillation cycle (`0` when `MAX_CONVERGENCE_EPOCHS`
    /// was exhausted without repeating an earlier state).
    pub cycle_length: usize,
    /// Sorted list of `(device, tunnel_interface)` pairs whose operational state flapped
    /// across the oscillation cycle.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub flapping_tunnels: Vec<(String, String)>,
    /// Sorted list of `(device, vrf, peer_ip)` BGP sessions whose blocked state flapped
    /// across the oscillation cycle.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub flapping_bgp_sessions: Vec<(String, String, IpAddr)>,
}

/// Summary of control-plane fixed-point convergence for a compiled `Dataplane`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DataplaneReport {
    /// `true` if all dynamic routing tables reached a fixed point within the iteration cap.
    pub converged: bool,
    /// Number of control-plane iterations executed (`1` for static-only snapshots).
    pub iterations: usize,
    /// Sorted list of device names whose routing state still changed on the final iteration.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub non_convergent_nodes: Vec<String>,
    /// Optional oscillation / non-convergence diagnostics when multi-epoch convergence detects
    /// a cycle or exhausts `MAX_CONVERGENCE_EPOCHS`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub epoch_cycle: Option<EpochCycleReport>,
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

type NodeVrfKey = (String, String);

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

/// Strict dataplane verification filters pruning obstructed adjacencies during convergence.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ControlPlaneFilters {
    pub blocked_bgp_sessions: BTreeSet<(String, String, IpAddr)>,
    pub blocked_igp_links: BTreeSet<(String, String, String)>,
    pub blocked_ospfv3_links: BTreeSet<(String, String, String)>,
    pub blocked_ospf_vlinks: BTreeSet<(String, String, String)>,
    pub ospf_sham_links: Vec<crate::ospf_advanced::OspfShamLinkSpec>,
    pub blocked_vxlan_vteps: BTreeSet<(String, IpAddr, u32)>,
}

/// Result of running [`converge_control_plane_with_tracks`].
#[derive(Debug)]
pub struct ControlPlaneOutput {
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
    /// Approximate bytes occupied by compiled BGP route policies during convergence.
    pub compiled_policy_bytes: usize,
    /// Number of dirty-cone nodes recomputed during incremental / what-if convergence.
    pub dirty_recomputations: usize,
}

pub(crate) type PackedRibMap = BTreeMap<String, BTreeMap<String, PackedVrfRib>>;

/// Maximum devices buffered per worker batch when streaming parallel RIB updates.
const RIB_STREAM_BATCH: usize = 8;

/// Maximum BGP processes buffered per worker batch when streaming parallel BGP evaluation.
const BGP_STREAM_BATCH: usize = 8;

type PackedBgpTableMap = BTreeMap<String, BTreeMap<String, PackedBgpTable>>;
