//! Safe-Rust RIB/FIB dataplane, stateless ACL evaluator, concrete traceroute engine,
//! and BDD symbolic reachability stack for `hier_config`.
//!
//! This crate provides:
//! - [`rib`]: Per-VRF connected and static RIB computation with recursive next-hop
//!   resolution, administrative distance ranking, ECMP tie-breaking, `Null0`/discard,
//!   and inter-VRF route leaking.
//! - [`fib`]: Binary prefix-trie LPM FIBs per `(Device, VRF)` yielding [`FibAction`].
//! - [`acl`]: Concrete IPv4/IPv6 ACL evaluation (`test_filter`), BDD compilation
//!   (`compile_acl_to_bdds`), and shadowed-line detection (`filter_line_reachability`).
//! - [`traceroute`]: Hop-by-hop concrete [`TracerouteEngine`] returning multi-path
//!   [`Trace`] trees with Batfish-aligned [`FlowDisposition`] values.
//! - [`bdd`] & [`header_space`]: Arena-allocated ROBDD engine (`BddArena`) and
//!   packet header bit-vector encoding (`HeaderSpace`, `Flow`).
//! - [`symbolic`]: [`SymbolicReachabilityEngine`] for all-packets reachability,
//!   two-snapshot differential reachability, and concrete witness extraction.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock};

use hier_config_topology::{NetworkSnapshot, SynthesizedTopology};
use rustc_hash::FxHashSet;

pub mod acl;
pub mod atomic_predicates;
pub mod bdd;
pub mod bitset;
pub mod bmp_store;
pub mod control_plane;
pub mod eigrp_rip;
pub mod evpn;
pub mod fdd;
pub mod fib;
pub mod firewall;
pub mod header_space;
pub mod ipv6_routing;
pub mod isis;
pub mod linux_tc;
pub mod load_balancer;
pub mod minesweeper;
pub mod mpls;
pub mod multicast;
pub mod nat_pbr;
pub mod nfv_sdwan;
pub mod ospf_advanced;
pub mod rib;
pub mod route_arena;
pub mod srv6;
pub mod symbolic;
pub mod traceroute;
pub mod vpn_route;
pub mod vrf_leak;

pub use acl::{
    CompiledAcl, FilterResult, ShadowedLine, compile_acl_to_bdds, compile_acl_to_bdds_with_config,
    compile_acl_to_bdds_with_config_for_interface, compile_ipv6_acl_to_bdds,
    compile_ipv6_acl_to_bdds_with_config_for_interface, encode_ipv4_acl_line, encode_ipv6_acl_line,
    filter_line_reachability, filter_line_reachability_with_config, ipv6_filter_line_reachability,
    ipv6_filter_line_reachability_with_config, test_filter, test_filter_full,
    test_filter_with_config, test_filter_with_meta, test_ipv6_filter, test_ipv6_filter_full,
    test_ipv6_filter_with_config, test_ipv6_filter_with_meta, test_soa_filter,
};
pub use atomic_predicates::{
    AtomBitSet, BranchPredicateOverlay, DecInterval, DecIntervalV4, DecIntervalV6, DecTable,
    DecTableV4, DecTableV6, FactoredReachabilityEngine, FactoredReachabilityResult, PolicyApBasis,
};
pub use bdd::{BddArena, BddId, BddLimitError, BddVar, DEFAULT_MAX_BDD_NODES};
pub use bitset::{Chunk, HybridBitSet};
pub use bmp_store::{
    BmpDiscrepancy, BmpDiscrepancyKind, BmpFeedIngestor, BmpOracleDiff, BmpStoreConfig,
    BmpStoreError, DataplaneMemoryStats,
};
pub use control_plane::{
    BgpRoute, DEFAULT_BGP_LOCAL_PREFERENCE, DataplaneReport, LOCAL_BGP_WEIGHT,
    MAX_CONTROL_PLANE_ITERATIONS, effective_bgp_router_id, resolve_local_bgp_ip,
};
pub use eigrp_rip::{
    EigrpAdjacency, EigrpRouteEntry, EigrpTables, RIP_INFINITY, RIP_MAX_HOPS, RipRouteEntry,
    RipTables, compute_eigrp_adjacencies, eigrp_composite_metric,
};
pub use evpn::{
    CompactEvpnRib, CompactEvpnTables, EvpnEsiDesignatedForwarder, EvpnRib, EvpnTables,
    elect_evpn_esi_designated_forwarders,
};
pub use fdd::{CompiledFddAcl, FddArena, FddField, FddId, IntervalEdge};
pub use fib::{
    FibAction, FibDeviceBinding, RelativeFibAction, RelativeVrfFib, SharedFibCache, SharedFibTrie,
    VrfFib, compile_device_fibs, compile_device_fibs_from_packed_shared,
    compile_device_fibs_shared, compile_host_fibs, compile_host_fibs_from_packed_shared,
    compile_host_fibs_shared,
};
pub use firewall::{
    CbacSessionEntry, CompiledZonePolicy, FirewallSessionEntry, FirewallSessionTable,
    L7FlowContext, ZonePolicyDecision, build_return_flow, compile_zone_policy_to_bdds,
    compile_zone_policy_to_bdds_with_resolutions, evaluate_zone_pair_with_context,
    evaluate_zone_transition, evaluate_zone_transition_with_context, interface_security_zone,
    resolve_local_accept_zone, zone_policy_line_reachability,
    zone_policy_line_reachability_with_resolutions, zone_rule_matches_flow,
    zone_rule_matches_flow_with_context,
};
pub use header_space::{
    Flow, HeaderError, HeaderSpace, IpPrefix, Ipv4Prefix, Ipv6Prefix, PortRange, TcpFlags,
    TcpFlagsMatch,
};
pub use hier_config_ir::BgpOrigin;
pub use ipv6_routing::{
    BgpV6Route, BgpV6Tables, OSPFV3_DEFAULT_REDISTRIBUTE_METRIC, Ospfv3Adjacency, Ospfv3RouteEntry,
    Ospfv3Tables, compute_ospfv3_adjacencies, is_ipv6_link_local,
};
pub use isis::{
    DEFAULT_ISIS_PRIORITY, IsisAdjacency, IsisInterfaceBinding, compute_isis_adjacencies,
    compute_isis_hold_time_secs, effective_isis_priority, evaluate_isis_bfd_compatibility,
    resolve_isis_bfd_endpoint, resolve_isis_interface_binding,
};
pub use linux_tc::{
    DEFAULT_PACKET_TTL, LinuxPolicyDecision, PacketMeta, TcFilterOutcome, TcQosClassification,
    canonical_linux_table, classify_tc_qos, eval_linux_mangle, eval_linux_policy_rules,
    eval_tc_filters, tc_match_flow,
};
pub use load_balancer::{
    ConcreteLbBranch, ConcreteLbDecision, SymbolicLbBranch, SymbolicLbPartition, eval_concrete_lb,
    healthy_pool_members, ordered_virtual_servers, partition_symbolic_lb, resolve_snat_ip,
    symbolic_lb_pullback,
};
pub use minesweeper::{
    BgpRouteConstraints, PrefixSpaceConstraint, RoutePolicyDiffWitness, RoutePolicyDirection,
    RoutePolicyWitness, SearchRoutePolicyQuery, SymbolicBgpRoute, compare_peer_group_policies,
    compare_peer_group_policies_with_input, compare_route_policies, describe_route_differences,
    search_route_policy,
};
pub use mpls::{
    BierBiftEntry, BierBitString, BierBslMismatch, BierCollision, BierDataplane, CspfFailureReason,
    CspfHop, CspfPath, CspfRequest, ElectedFad, FlexAlgoNextHop, FlexAlgoSpfEntry, FlexAlgoTables,
    FrRerouteEntry, FtnEntry, LdpBlackhole, LdpSession, LfibEntry, MPLS_EXPLICIT_NULL_V4,
    MPLS_EXPLICIT_NULL_V6, MPLS_IMPLICIT_NULL, MldpTree, MlfibEntry, MplsDataplane, MplsFtn,
    MplsLabelEntry, MplsLfib, MplsMulticastDataplane, MplsMulticastLabelAction,
    MplsMulticastProtocol, MplsProtocol, MplsReplicationBranch, NhlfeAction, PrefixSidRecord,
    ResolvedAdjSid, ResolvedTeTunnel, RsvpP2mpResolvedTree, SrDomainIndex, TeTunnelStatus, TedLink,
    TiLfaProtectionType, TiLfaSid, TrafficEngineeringDb, compute_bier_dataplane,
    compute_mpls_dataplane, compute_mpls_multicast, solve_cspf,
};
pub use multicast::{
    EvpnSmetComparison, IncomingSource, MbgpRoute, MfibEntry, MsdpSaEntry, MulticastDataplane,
    MulticastDisposition, MulticastPhase, MulticastStats, MvpnDataplane, MvpnRoute, MvpnRouteType,
    OutgoingTarget, PmsiBinding, PmsiTunnelAttribute, ReplicationDag, ReplicationHop,
    ResolvedRpMapping, RpOrigin, RpfCandidate, RpfOutcome, RpfSource, UmhElectionRecord,
    compute_multicast_dataplane, converge_mbgp_safi2, converge_mvpn_and_evpn_smet,
    converge_rp_and_msdp, is_group_in_ssm_range, resolve_rp_for_group, resolve_rpf,
    rfc5059_bsr_hash, snapshot_has_multicast, synthesize_mfibs, trace_multicast,
};
pub use nat_pbr::{
    NatTransformResult, ResolvedPbrAction, SymbolicNatMatch, apply_concrete_nat, eval_concrete_pbr,
    expand_ipv6_object_groups, expand_ipv6_object_groups_cow,
    expand_ipv6_object_groups_with_resolutions, expand_object_groups, expand_object_groups_cow,
    expand_object_groups_with_resolutions, partition_symbolic_nat, partition_symbolic_pbr,
    resolve_network_object_group, resolve_network_object_group_v4_with_resolutions,
    resolve_network_object_group_v6_with_resolutions,
    resolve_network_object_group_with_resolutions, resolve_service_object_group,
    symbolic_preimage_ipv4, symbolic_preimage_ipv6, symbolic_rewrite_ipv4, symbolic_rewrite_ipv6,
};
pub use nfv_sdwan::{
    InlineNfvEvalResult, SdWanPathSelection, SlaEvaluator, apply_symbolic_inline_nfv_chain,
    eval_concrete_inline_nfv_chain,
};
pub use ospf_advanced::{
    OSPF_DEFAULT_ORIGINATE_METRIC, OSPF_DEFAULT_REDISTRIBUTE_METRIC, OSPF_MAX_METRIC_COST,
};
pub use rib::{
    CONNECTED_ADMIN_DISTANCE, DEFAULT_STATIC_ADMIN_DISTANCE, EBGP_ADMIN_DISTANCE,
    EIGRP_EXTERNAL_AD, EIGRP_INTERNAL_AD, EVPN_ADMIN_DISTANCE, IBGP_ADMIN_DISTANCE,
    ISIS_ADMIN_DISTANCE, MAX_RECURSION_DEPTH, OSPF_ADMIN_DISTANCE, RIP_AD, ResolvedNextHop,
    RibNextHop, RibRoute, RouteProtocol, TrackEvaluator, VrfRib, canonical_prefix,
    compute_device_ribs, compute_device_ribs_with_tracks, compute_host_ribs, prefix_contains,
};
pub use route_arena::{
    BgpPathAttrArena, BgpPathAttrs, CompactNextHop, ExtCommunityId, IfaceOrdinal, NeighborSlot,
    NextHopGroupArena, NextHopGroupId, PackedBgpEntry, PackedBgpTable, PackedRibEntry,
    PackedVrfRib, PathAttrId, PrefixArena, PrefixId, RouteArena, SharedRibCache, VrfId,
    pack_community, unpack_community,
};
pub use srv6::{
    Srv6Dataplane, Srv6HeadendEntry, Srv6LocalSidEntry, Srv6LocalSidTable, Srv6LocatorRoute,
    Srv6ResolvedPolicy, Srv6TiLfaBackup, compute_srv6_dataplane, pack_usid_carriers, shift_usid_da,
    snapshot_has_srv6,
};
pub use symbolic::{
    DifferentialReachabilityResult, DispositionDiff, ReachabilityResult, SymbolicReachabilityEngine,
};
pub use traceroute::{
    BidirectionalTraceResult, FlowDisposition, MAX_TRACEROUTE_HOPS, StartLocation, Trace, TraceHop,
    TraceHopStep, TracerouteEngine, UrpfConfig, UrpfMode,
};
pub use vpn_route::{PackedVpnBgpEntry, PackedVpnTable, RouteDistinguisher, RouteTarget};
pub use vrf_leak::has_vrf_leaking;

static TEST_PARALLEL_THRESHOLD: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

/// Sets a process-wide parallel-worker threshold override for testing fleet
/// parallel fast paths on small topologies (pass `0` to restore default `64`).
pub fn set_test_parallel_threshold(threshold: usize) {
    TEST_PARALLEL_THRESHOLD.store(threshold, std::sync::atomic::Ordering::Relaxed);
}

/// Returns the worker count to spawn for a parallel batch of `item_count` items.
pub(crate) fn parallel_worker_count(item_count: usize) -> usize {
    let override_min = TEST_PARALLEL_THRESHOLD.load(std::sync::atomic::Ordering::Relaxed);
    let min_items = if override_min > 0 { override_min } else { 64 };
    if item_count < min_items {
        return 1;
    }
    let cpus = std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
    let divisor = if override_min > 0 { 1 } else { 16 };
    cpus.min((item_count / divisor).max(1)).max(1)
}

/// Bounded device batch size for parallel FIB compilation so transient per-thread
/// `SharedFibCache`s and un-deduplicated tries stay `O(FIB_CHUNK_SIZE)`.
const FIB_CHUNK_SIZE: usize = 64;

type LazyVrfRibMap = BTreeMap<String, BTreeMap<String, OnceLock<VrfRib>>>;
type LazyBgpLocMap =
    BTreeMap<String, BTreeMap<String, OnceLock<BTreeMap<hier_config_ir::IpPrefix, BgpRoute>>>>;
type LazyBgpMultiMap =
    BTreeMap<String, BTreeMap<String, OnceLock<BTreeMap<hier_config_ir::IpPrefix, Vec<BgpRoute>>>>>;

#[derive(Debug)]
struct ConvergedState {
    topology: Arc<SynthesizedTopology>,
    route_arena: Arc<RouteArena>,
    packed_ribs: Arc<BTreeMap<String, BTreeMap<String, PackedVrfRib>>>,
    total_rib_routes: usize,
    packed_bgp_loc: BTreeMap<String, BTreeMap<String, PackedBgpTable>>,
    /// Sparse per-`(node, vrf)` packed overrides for prefixes with `> 1` ECMP winner.
    packed_bgp_multipath: BTreeMap<String, BTreeMap<String, PackedBgpTable>>,
    /// Sparse per-`(node, vrf)` packed overrides for prefixes with `> 1` ranked candidate.
    packed_backup_bgp: BTreeMap<String, BTreeMap<String, PackedBgpTable>>,
    unpacked_ribs: OnceLock<BTreeMap<String, BTreeMap<String, VrfRib>>>,
    unpacked_vrf_ribs: OnceLock<LazyVrfRibMap>,
    unpacked_bgp_loc: OnceLock<LazyBgpLocMap>,
    unpacked_bgp_multipath: OnceLock<LazyBgpMultiMap>,
    unpacked_backup_bgp: OnceLock<LazyBgpMultiMap>,
    bgp_backup_index: OnceLock<control_plane::BgpBackupIndex>,
    isis_adjacencies: Vec<IsisAdjacency>,
    eigrp_adjacencies: Vec<EigrpAdjacency>,
    compact_evpn: CompactEvpnTables,
    unpacked_evpn: OnceLock<EvpnTables>,
    unpacked_evpn_devices: OnceLock<BTreeMap<String, OnceLock<EvpnRib>>>,
    vrf_leaks: BTreeMap<String, Vec<hier_config_ir::CrossVrfRouteProvenance>>,
    fibs: OnceLock<BTreeMap<String, BTreeMap<String, VrfFib>>>,
    lazy_fib_slots: BTreeMap<String, BTreeMap<String, OnceLock<VrfFib>>>,
    mpls: Arc<MplsDataplane>,
    srv6: Arc<Srv6Dataplane>,
    multicast: Arc<MulticastDataplane>,
    tracks: TrackEvaluator,
    report: DataplaneReport,
}

#[derive(Debug)]
struct DataplaneInner {
    snapshot: Arc<NetworkSnapshot>,
    converged: Arc<ConvergedState>,
    owned_ips: OnceLock<FxHashSet<std::net::IpAddr>>,
}

/// Compiled multi-device dataplane synthesized from a [`NetworkSnapshot`].
///
/// Holds the synthesized L1/L2/L3 topology, per-`(node, vrf)` connected/static RIBs,
/// and LPM prefix-trie FIBs ready for concrete [`TracerouteEngine`] and symbolic
/// [`SymbolicReachabilityEngine`] queries. Internally reference-counted via [`Arc`]
/// so cloning a [`Dataplane`] across queries is `O(1)`.
#[derive(Debug)]
pub struct Dataplane {
    inner: Arc<DataplaneInner>,
}

impl Clone for Dataplane {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl Dataplane {
    /// Synthesizes topology, converged per-VRF RIBs (connected, static, OSPF, BGP),
    /// and LPM FIBs from `snapshot` using [`MAX_CONTROL_PLANE_ITERATIONS`].
    pub fn from_snapshot(snapshot: &NetworkSnapshot) -> Self {
        Self::from_snapshot_with_max_iterations(snapshot, MAX_CONTROL_PLANE_ITERATIONS)
    }

    /// Synthesizes topology and converged per-VRF RIBs from `snapshot` while deferring
    /// per-`(device, vrf)` FIB trie compilation behind [`OnceLock`] slots until first query.
    ///
    /// Non-transit BMP route-reflector / monitor VRFs that are never queried for forwarding
    /// skip eager prefix-trie construction completely.
    pub fn from_snapshot_lazy(snapshot: &NetworkSnapshot) -> Self {
        Self::from_snapshot_with_options(
            snapshot,
            MAX_CONTROL_PLANE_ITERATIONS,
            &TrackEvaluator::new(),
            true,
        )
    }

    /// Builds a [`Dataplane`] reusing a pre-synthesized [`SynthesizedTopology`] so the
    /// caller avoids redundant topology synthesis.
    pub fn from_snapshot_with_topology(
        snapshot: &NetworkSnapshot,
        topology: Arc<SynthesizedTopology>,
        lazy_fibs: bool,
    ) -> Self {
        Self::from_snapshot_arc_with_options(
            Arc::new(snapshot.clone()),
            topology,
            MAX_CONTROL_PLANE_ITERATIONS,
            &TrackEvaluator::new(),
            lazy_fibs,
        )
    }

    /// Builds a [`Dataplane`] from shared `Arc` handles to both [`NetworkSnapshot`] and
    /// [`SynthesizedTopology`], avoiding both snapshot deep-cloning and topology
    /// re-synthesis.
    pub fn from_snapshot_arc_with_topology(
        snapshot: Arc<NetworkSnapshot>,
        topology: Arc<SynthesizedTopology>,
        lazy_fibs: bool,
    ) -> Self {
        Self::from_snapshot_arc_with_options(
            snapshot,
            topology,
            MAX_CONTROL_PLANE_ITERATIONS,
            &TrackEvaluator::new(),
            lazy_fibs,
        )
    }

    /// Synthesizes topology, converged per-VRF RIBs, and LPM FIBs using an explicit
    /// [`TrackEvaluator`] for IP SLA / tracker overrides.
    pub fn from_snapshot_with_tracks(snapshot: &NetworkSnapshot, tracks: &TrackEvaluator) -> Self {
        Self::from_snapshot_with_options(snapshot, MAX_CONTROL_PLANE_ITERATIONS, tracks, false)
    }

    /// Synthesizes topology, converged per-VRF RIBs, and LPM FIBs with an explicit
    /// control-plane iteration bound.
    pub fn from_snapshot_with_max_iterations(
        snapshot: &NetworkSnapshot,
        max_iterations: usize,
    ) -> Self {
        Self::from_snapshot_with_options(snapshot, max_iterations, &TrackEvaluator::new(), false)
    }

    /// Synthesizes topology, converged per-VRF RIBs, and LPM FIBs while deterministically
    /// permuting BGP neighbor evaluation and candidate arrival order using `tie_break_seed` (#5586).
    #[must_use]
    pub fn from_snapshot_with_seed(snapshot: &NetworkSnapshot, tie_break_seed: u64) -> Self {
        let topology = Arc::new(snapshot.synthesize());
        let tracks = TrackEvaluator::new();
        let cp = control_plane::converge_control_plane_with_tracks_and_opts_seeded(
            snapshot,
            &topology,
            MAX_CONTROL_PLANE_ITERATIONS,
            &tracks,
            false,
            Some(tie_break_seed),
        );
        let route_arena = Arc::new(cp.route_arena);
        let packed_ribs = Arc::new(cp.packed_ribs);
        let total_rib_routes = cp.total_rib_routes;
        let compiled = compile_all_fibs_from_packed(snapshot, &packed_ribs, &route_arena);
        let mpls = Arc::new(compute_mpls_dataplane(
            snapshot,
            &topology,
            &cp.isis_adjacencies,
        ));
        let srv6 = Arc::new(if snapshot_has_srv6(snapshot) {
            let (ted, flex) = if mpls.is_active {
                (mpls.ted.clone(), mpls.flex_algo.clone())
            } else {
                let ted =
                    TrafficEngineeringDb::from_snapshot(snapshot, &topology, &cp.isis_adjacencies);
                let flex = FlexAlgoTables::compute(snapshot, &ted);
                (ted, flex)
            };
            compute_srv6_dataplane(snapshot, &ted, &flex)
        } else {
            Srv6Dataplane::empty()
        });
        let multicast = Arc::new(compute_multicast_dataplane(
            snapshot,
            &topology,
            &packed_ribs,
            &route_arena,
        ));
        Self {
            inner: Arc::new(DataplaneInner {
                snapshot: Arc::new(snapshot.clone()),
                converged: Arc::new(ConvergedState {
                    topology,
                    route_arena,
                    packed_ribs,
                    total_rib_routes,
                    packed_bgp_loc: cp.packed_bgp_loc,
                    packed_bgp_multipath: cp.packed_bgp_multipath_overrides,
                    packed_backup_bgp: cp.packed_backup_bgp_overrides,
                    unpacked_ribs: OnceLock::new(),
                    unpacked_vrf_ribs: OnceLock::new(),
                    unpacked_bgp_loc: OnceLock::new(),
                    unpacked_bgp_multipath: OnceLock::new(),
                    unpacked_backup_bgp: OnceLock::new(),
                    bgp_backup_index: OnceLock::new(),
                    isis_adjacencies: cp.isis_adjacencies,
                    eigrp_adjacencies: cp.eigrp_adjacencies,
                    compact_evpn: cp.evpn_ribs,
                    unpacked_evpn: OnceLock::new(),
                    unpacked_evpn_devices: OnceLock::new(),
                    vrf_leaks: cp.vrf_leaks,
                    fibs: OnceLock::from(compiled),
                    lazy_fib_slots: BTreeMap::new(),
                    mpls,
                    srv6,
                    multicast,
                    tracks,
                    report: cp.report,
                }),
                owned_ips: OnceLock::new(),
            }),
        }
    }

    /// Fast coarse-grained FIB-based reachability check (`accepted` vs not) from
    /// `(src_node, vrf)` to `dst_ip` without ACL evaluation or trace-tree allocation (#3543).
    #[must_use]
    pub fn is_tunnel_endpoint_reachable_fib(
        &self,
        src_node: &str,
        vrf: &str,
        dst_ip: std::net::IpAddr,
    ) -> bool {
        let mut queue = std::collections::VecDeque::new();
        let mut visited = std::collections::BTreeSet::new();
        queue.push_back((src_node.to_string(), vrf.to_string(), 0usize));
        visited.insert((src_node.to_string(), vrf.to_string()));

        while let Some((cur_node, cur_vrf, depth)) = queue.pop_front() {
            if depth > 32 {
                continue;
            }
            let Some(fib) = self.vrf_fib(&cur_node, &cur_vrf) else {
                continue;
            };
            let Some(actions) = fib.lookup(dst_ip) else {
                continue;
            };
            for action in actions {
                match action {
                    FibAction::Accept => return true,
                    FibAction::DeliverToSubnet { iface } => {
                        for l3e in self.topology().layer3.edges() {
                            let peer_vrf = self
                                .snapshot()
                                .device(&l3e.node2.node)
                                .and_then(|d| d.model.interfaces.get(&l3e.node2.interface))
                                .and_then(|i| i.vrf.as_deref())
                                .unwrap_or(hier_config_ir::DEFAULT_VRF);
                            if l3e.node1.node == cur_node
                                && l3e.node1.interface == *iface
                                && self
                                    .topology()
                                    .ip_owners
                                    .owners_of(peer_vrf, dst_ip)
                                    .is_some_and(|set| {
                                        set.iter().any(|ni| ni.node == l3e.node2.node)
                                    })
                            {
                                return true;
                            }
                        }
                    }
                    FibAction::Forward {
                        egress_iface,
                        arp_ip,
                    } => {
                        for l3e in self.topology().layer3.edges() {
                            if l3e.node1.node == cur_node
                                && l3e.node1.interface == *egress_iface
                                && arp_ip.is_none_or(|ip| l3e.ip2 == ip)
                            {
                                let peer_vrf = self
                                    .snapshot()
                                    .device(&l3e.node2.node)
                                    .and_then(|d| d.model.interfaces.get(&l3e.node2.interface))
                                    .and_then(|i| i.vrf.as_deref())
                                    .unwrap_or(hier_config_ir::DEFAULT_VRF)
                                    .to_string();
                                if visited.insert((l3e.node2.node.clone(), peer_vrf.clone())) {
                                    queue.push_back((l3e.node2.node.clone(), peer_vrf, depth + 1));
                                }
                            }
                        }
                    }
                    FibAction::NextVrf(next_vrf) => {
                        if visited.insert((cur_node.clone(), next_vrf.clone())) {
                            queue.push_back((cur_node.clone(), next_vrf.clone(), depth + 1));
                        }
                    }
                    FibAction::DropNullRoute => {}
                }
            }
        }
        false
    }

    /// Builds a [`Dataplane`] after filtering GRE/`IPsec` tunnel edges via fast
    /// coarse-grained underlay FIB reachability (#3543) so tunnels with unreachable
    /// underlay endpoints do not form overlay L3 adjacencies.
    #[must_use]
    pub fn from_snapshot_with_verified_tunnels(snapshot: &NetworkSnapshot) -> Self {
        let raw_topo = snapshot.synthesize();
        if raw_topo.tunnel_edges.is_empty() {
            return Self::from_snapshot_with_topology(snapshot, Arc::new(raw_topo), false);
        }
        let mut underlay_topo = raw_topo.clone();
        underlay_topo.tunnel_edges.clear();
        underlay_topo.layer3 = hier_config_topology::Layer3Topology::synthesize_with_tunnels(
            snapshot,
            &underlay_topo.layer2,
            &[],
        );
        let underlay_dp =
            Self::from_snapshot_with_topology(snapshot, Arc::new(underlay_topo), true);
        let verified_tunnels: Vec<_> = raw_topo
            .tunnel_edges
            .iter()
            .filter(|te| {
                underlay_dp.is_tunnel_endpoint_reachable_fib(
                    &te.node1.node,
                    hier_config_ir::DEFAULT_VRF,
                    te.destination_ip,
                ) && underlay_dp.is_tunnel_endpoint_reachable_fib(
                    &te.node2.node,
                    hier_config_ir::DEFAULT_VRF,
                    te.source_ip,
                )
            })
            .cloned()
            .collect();
        let mut verified_topo = raw_topo;
        verified_topo.layer3 = hier_config_topology::Layer3Topology::synthesize_with_tunnels(
            snapshot,
            &verified_topo.layer2,
            &verified_tunnels,
        );
        verified_topo.tunnel_edges = verified_tunnels;
        Self::from_snapshot_with_topology(snapshot, Arc::new(verified_topo), false)
    }

    fn from_snapshot_with_options(
        snapshot: &NetworkSnapshot,
        max_iterations: usize,
        tracks: &TrackEvaluator,
        lazy_fibs: bool,
    ) -> Self {
        let topology = Arc::new(snapshot.synthesize());
        Self::from_snapshot_arc_with_options(
            Arc::new(snapshot.clone()),
            topology,
            max_iterations,
            tracks,
            lazy_fibs,
        )
    }

    fn from_snapshot_arc_with_options(
        snapshot: Arc<NetworkSnapshot>,
        topology: Arc<SynthesizedTopology>,
        max_iterations: usize,
        tracks: &TrackEvaluator,
        lazy_fibs: bool,
    ) -> Self {
        let cp = control_plane::converge_control_plane_with_tracks(
            &snapshot,
            &topology,
            max_iterations,
            tracks,
        );

        let route_arena = Arc::new(cp.route_arena);
        let packed_ribs = Arc::new(cp.packed_ribs);
        let total_rib_routes = cp.total_rib_routes;

        let (fibs, lazy_fib_slots) = if lazy_fibs {
            let mut slots: BTreeMap<String, BTreeMap<String, OnceLock<VrfFib>>> = BTreeMap::new();
            for (node, vrfs) in packed_ribs.as_ref() {
                let mut node_slots = BTreeMap::new();
                for vrf in vrfs.keys() {
                    node_slots.insert(vrf.clone(), OnceLock::new());
                }
                slots.insert(node.clone(), node_slots);
            }
            (OnceLock::new(), slots)
        } else {
            let compiled = compile_all_fibs_from_packed(&snapshot, &packed_ribs, &route_arena);
            (OnceLock::from(compiled), BTreeMap::new())
        };

        let mpls = Arc::new(compute_mpls_dataplane(
            &snapshot,
            &topology,
            &cp.isis_adjacencies,
        ));
        let srv6 = Arc::new(if snapshot_has_srv6(&snapshot) {
            let (ted, flex) = if mpls.is_active {
                (mpls.ted.clone(), mpls.flex_algo.clone())
            } else {
                let ted =
                    TrafficEngineeringDb::from_snapshot(&snapshot, &topology, &cp.isis_adjacencies);
                let flex = FlexAlgoTables::compute(&snapshot, &ted);
                (ted, flex)
            };
            compute_srv6_dataplane(&snapshot, &ted, &flex)
        } else {
            Srv6Dataplane::empty()
        });

        let multicast = Arc::new(compute_multicast_dataplane(
            &snapshot,
            &topology,
            &packed_ribs,
            &route_arena,
        ));
        Self {
            inner: Arc::new(DataplaneInner {
                snapshot,
                converged: Arc::new(ConvergedState {
                    topology,
                    route_arena,
                    packed_ribs,
                    total_rib_routes,
                    packed_bgp_loc: cp.packed_bgp_loc,
                    packed_bgp_multipath: cp.packed_bgp_multipath_overrides,
                    packed_backup_bgp: cp.packed_backup_bgp_overrides,
                    unpacked_ribs: OnceLock::new(),
                    unpacked_vrf_ribs: OnceLock::new(),
                    unpacked_bgp_loc: OnceLock::new(),
                    unpacked_bgp_multipath: OnceLock::new(),
                    unpacked_backup_bgp: OnceLock::new(),
                    bgp_backup_index: OnceLock::new(),
                    isis_adjacencies: cp.isis_adjacencies,
                    eigrp_adjacencies: cp.eigrp_adjacencies,
                    compact_evpn: cp.evpn_ribs,
                    unpacked_evpn: OnceLock::new(),
                    unpacked_evpn_devices: OnceLock::new(),
                    vrf_leaks: cp.vrf_leaks,
                    fibs,
                    lazy_fib_slots,
                    mpls,
                    srv6,
                    multicast,
                    tracks: tracks.clone(),
                    report: cp.report,
                }),
                owned_ips: OnceLock::new(),
            }),
        }
    }

    /// Returns the converged MPLS dataplane (TED, Flex-Algo, LFIBs, FTNs, TE tunnels, TI-LFA).
    #[must_use]
    pub fn mpls(&self) -> &MplsDataplane {
        &self.inner.converged.mpls
    }

    /// Returns the converged `SRv6` dataplane (Local SID tables, `uSID` carriers, SR-TE, TI-LFA).
    #[must_use]
    pub fn srv6(&self) -> &Srv6Dataplane {
        &self.inner.converged.srv6
    }

    /// Returns the converged IP / BGP / MPLS multicast dataplane.
    #[must_use]
    pub fn multicast(&self) -> &MulticastDataplane {
        &self.inner.converged.multicast
    }

    /// Traces a multicast flow `(source, group)` from `(start_node, vrf)` across the
    /// converged multicast dataplane, returning a deterministic `1-to-N` [`ReplicationDag`].
    #[must_use]
    pub fn trace_multicast(
        &self,
        start_node: &str,
        vrf: &str,
        source: std::net::IpAddr,
        group: std::net::IpAddr,
        phase: MulticastPhase,
    ) -> ReplicationDag {
        trace_multicast(
            &self.inner.snapshot,
            &self.inner.converged.topology,
            &self.inner.converged.packed_ribs,
            &self.inner.converged.route_arena,
            &self.inner.converged.multicast,
            start_node,
            vrf,
            source,
            group,
            phase,
            64,
        )
    }

    /// Returns `true` when `delta_snapshot` has identical routing- and topology-relevant
    /// inputs to `self.snapshot()`, meaning [`Self::fork_with_snapshot`] will reuse
    /// `self`'s converged control-plane state and FIBs in `O(1)` via [`Arc`].
    #[must_use]
    pub fn shares_routing_inputs(&self, delta_snapshot: &NetworkSnapshot) -> bool {
        routing_inputs_equal(&self.inner.snapshot, delta_snapshot)
    }

    /// Incrementally forks this [`Dataplane`] onto `delta_snapshot`.
    ///
    /// When all routing- and topology-relevant inputs (L1/L2/L3 topology, interfaces,
    /// VRFs, static routes, IGP/BGP/EVPN/VRF-leak processes, route policies, and any
    /// ACLs referenced by route-filtering policies) are identical between `self.snapshot()`
    /// and `delta_snapshot` — such as ACL-, firewall-, NAT-, or PBR-only deltas — the
    /// returned [`Dataplane`] shares `self`'s converged topology, [`RouteArena`], packed
    /// RIB/BGP tables, and compiled FIB tries in `O(1)` via [`Arc`] with zero re-convergence.
    ///
    /// Otherwise, falls back to full control-plane convergence on `delta_snapshot`.
    #[must_use]
    pub fn fork_with_snapshot(&self, delta_snapshot: &NetworkSnapshot) -> Self {
        if routing_inputs_equal(&self.inner.snapshot, delta_snapshot) {
            return Self {
                inner: Arc::new(DataplaneInner {
                    snapshot: Arc::new(delta_snapshot.clone()),
                    converged: Arc::clone(&self.inner.converged),
                    owned_ips: OnceLock::new(),
                }),
            };
        }
        let lazy_fibs = self.inner.converged.fibs.get().is_none()
            && !self.inner.converged.lazy_fib_slots.is_empty();
        if topology_inputs_equal(&self.inner.snapshot, delta_snapshot) {
            return Self::from_snapshot_arc_with_options(
                Arc::new(delta_snapshot.clone()),
                Arc::clone(&self.inner.converged.topology),
                MAX_CONTROL_PLANE_ITERATIONS,
                &self.inner.converged.tracks,
                lazy_fibs,
            );
        }
        Self::from_snapshot_with_options(
            delta_snapshot,
            MAX_CONTROL_PLANE_ITERATIONS,
            &self.inner.converged.tracks,
            lazy_fibs,
        )
    }

    fn compile_single_vrf_fib(&self, node: &str, vrf: &str) -> VrfFib {
        let Some(packed) = self
            .inner
            .converged
            .packed_ribs
            .get(node)
            .and_then(|m| m.get(vrf))
        else {
            return VrfFib::new(vrf);
        };
        let mut cache = SharedFibCache::new();
        if let Some(device) = self.inner.snapshot.devices().get(node) {
            let local_by_vrf = fib::collect_device_local_ips(&device.model);
            let empty = std::collections::BTreeSet::new();
            let local_ips = local_by_vrf.get(vrf).unwrap_or(&empty);
            return VrfFib::from_packed_rib_shared(
                packed,
                &self.inner.converged.route_arena,
                local_ips,
                &mut cache,
            );
        }
        if let Some(host) = self.inner.snapshot.hosts().get(node) {
            let local_ips = fib::collect_host_local_ips(host);
            return VrfFib::from_packed_rib_shared(
                packed,
                &self.inner.converged.route_arena,
                &local_ips,
                &mut cache,
            );
        }
        VrfFib::from_packed_rib_shared(
            packed,
            &self.inner.converged.route_arena,
            &std::collections::BTreeSet::new(),
            &mut cache,
        )
    }

    /// Returns `true` if `ip` is owned by any enabled device interface or host in the snapshot.
    #[must_use]
    pub(crate) fn is_ip_owned(&self, ip: std::net::IpAddr) -> bool {
        let set = self.inner.owned_ips.get_or_init(|| {
            let mut ips = FxHashSet::default();
            for dev in self.inner.snapshot.devices().values() {
                for iface in dev.model.interfaces.values() {
                    if !iface.enabled {
                        continue;
                    }
                    for p in &iface.ipv4_addresses {
                        ips.insert(std::net::IpAddr::V4(p.addr()));
                    }
                    for p in &iface.ipv6_addresses {
                        ips.insert(std::net::IpAddr::V6(p.addr()));
                    }
                }
            }
            for host in self.inner.snapshot.hosts().values() {
                for p in &host.ipv4_addresses {
                    ips.insert(std::net::IpAddr::V4(p.addr()));
                }
                for p in &host.ipv6_addresses {
                    ips.insert(std::net::IpAddr::V6(p.addr()));
                }
            }
            ips
        });
        set.contains(&ip)
    }

    /// Returns the shared [`RouteArena`] backing all packed RIB and BGP tables.
    #[must_use]
    pub fn route_arena(&self) -> &Arc<RouteArena> {
        &self.inner.converged.route_arena
    }

    /// Returns the compact [`PackedVrfRib`] for `(node, vrf)`, if present.
    #[must_use]
    pub fn packed_vrf_rib(&self, node: &str, vrf: &str) -> Option<&PackedVrfRib> {
        self.inner
            .converged
            .packed_ribs
            .get(node)
            .and_then(|vrfs| vrfs.get(vrf))
    }

    /// Returns all per-node, per-VRF compact [`PackedVrfRib`] tables without unpacking.
    #[must_use]
    pub fn packed_ribs(&self) -> &BTreeMap<String, BTreeMap<String, PackedVrfRib>> {
        &self.inner.converged.packed_ribs
    }

    /// Returns `true` if the full unpacked [`VrfRib`] cache has been materialized.
    #[must_use]
    pub fn has_unpacked_ribs(&self) -> bool {
        self.inner.converged.unpacked_ribs.get().is_some()
    }

    /// Returns all per-node, per-VRF compact [`PackedBgpTable`] Loc-RIBs without unpacking.
    #[must_use]
    pub fn packed_bgp_loc_ribs(&self) -> &BTreeMap<String, BTreeMap<String, PackedBgpTable>> {
        &self.inner.converged.packed_bgp_loc
    }

    /// Returns the compact [`PackedBgpTable`] Loc-RIB for `(node, vrf)`, if present.
    #[must_use]
    pub fn packed_bgp_routes(&self, node: &str, vrf: &str) -> Option<&PackedBgpTable> {
        self.inner
            .converged
            .packed_bgp_loc
            .get(node)
            .and_then(|vrfs| vrfs.get(vrf))
    }

    /// Returns `true` if `(node, vrf)` has a sparse multipath/ECMP BGP override table
    /// (prefixes with `> 1` winning path).
    #[must_use]
    pub fn has_bgp_multipath_override(&self, node: &str, vrf: &str) -> bool {
        self.inner
            .converged
            .packed_bgp_multipath
            .get(node)
            .is_some_and(|vrfs| vrfs.contains_key(vrf))
    }

    /// Returns the control-plane convergence report for this dataplane.
    pub fn report(&self) -> &DataplaneReport {
        &self.inner.converged.report
    }

    /// Returns the [`TrackEvaluator`] used to build this dataplane.
    pub fn tracks(&self) -> &TrackEvaluator {
        &self.inner.converged.tracks
    }

    /// Returns the converged BGP Loc-RIB for `(node, vrf)`, if present.
    pub fn bgp_routes(
        &self,
        node: &str,
        vrf: &str,
    ) -> Option<&BTreeMap<hier_config_ir::IpPrefix, BgpRoute>> {
        let conv = &self.inner.converged;
        if !conv
            .packed_bgp_loc
            .get(node)
            .is_some_and(|vrfs| vrfs.contains_key(vrf))
        {
            return None;
        }
        let slots = conv
            .unpacked_bgp_loc
            .get_or_init(|| build_lazy_vrf_slot_map(&conv.packed_bgp_loc));
        let slot = slots.get(node)?.get(vrf)?;
        Some(slot.get_or_init(|| {
            conv.packed_bgp_loc
                .get(node)
                .and_then(|m| m.get(vrf))
                .map_or_else(BTreeMap::new, |p| p.to_bgp_loc_rib(&conv.route_arena))
        }))
    }

    /// Returns the winning BGP multipath/ECMP routes for `(node, vrf)`, if present.
    pub fn bgp_multipath_routes(
        &self,
        node: &str,
        vrf: &str,
    ) -> Option<&BTreeMap<hier_config_ir::IpPrefix, Vec<BgpRoute>>> {
        let conv = &self.inner.converged;
        if !conv
            .packed_bgp_loc
            .get(node)
            .is_some_and(|vrfs| vrfs.contains_key(vrf))
        {
            return None;
        }
        let slots = conv
            .unpacked_bgp_multipath
            .get_or_init(|| build_lazy_vrf_slot_map(&conv.packed_bgp_loc));
        let slot = slots.get(node)?.get(vrf)?;
        Some(slot.get_or_init(|| {
            let entry = conv.packed_bgp_multipath.get(node).and_then(|m| m.get(vrf));
            unpack_compact_bgp_multi(
                entry,
                conv.packed_bgp_loc.get(node).and_then(|m| m.get(vrf)),
                &conv.route_arena,
            )
        }))
    }

    /// Returns all ranked BGP candidate routes (best + backups) for `(node, vrf)`, if present.
    pub fn backup_bgp_routes(
        &self,
        node: &str,
        vrf: &str,
    ) -> Option<&BTreeMap<hier_config_ir::IpPrefix, Vec<BgpRoute>>> {
        let conv = &self.inner.converged;
        if !conv
            .packed_bgp_loc
            .get(node)
            .is_some_and(|vrfs| vrfs.contains_key(vrf))
        {
            return None;
        }
        let slots = conv
            .unpacked_backup_bgp
            .get_or_init(|| build_lazy_vrf_slot_map(&conv.packed_bgp_loc));
        let slot = slots.get(node)?.get(vrf)?;
        Some(slot.get_or_init(|| {
            if let Some(entry) = conv.packed_backup_bgp.get(node).and_then(|m| m.get(vrf)) {
                unpack_compact_bgp_multi(
                    Some(entry),
                    conv.packed_bgp_loc.get(node).and_then(|m| m.get(vrf)),
                    &conv.route_arena,
                )
            } else {
                let backup_index = conv.bgp_backup_index.get_or_init(|| {
                    control_plane::BgpBackupIndex::new(&self.inner.snapshot, &conv.topology)
                });
                control_plane::compute_single_vrf_bgp_backup_rib(
                    &self.inner.snapshot,
                    backup_index,
                    &conv.packed_ribs,
                    &conv.packed_bgp_loc,
                    &conv.packed_backup_bgp,
                    &conv.route_arena,
                    node,
                    vrf,
                )
            }
        }))
    }

    /// Returns all established directed IS-IS L1/L2 adjacencies in this dataplane.
    pub fn isis_adjacencies(&self) -> &[IsisAdjacency] {
        &self.inner.converged.isis_adjacencies
    }

    /// Returns all established directed EIGRP adjacencies in this dataplane.
    pub fn eigrp_adjacencies(&self) -> &[EigrpAdjacency] {
        &self.inner.converged.eigrp_adjacencies
    }

    /// Returns the compact deduplicated [`CompactEvpnTables`] backing EVPN RIB queries.
    #[must_use]
    pub fn compact_evpn_tables(&self) -> &CompactEvpnTables {
        &self.inner.converged.compact_evpn
    }

    /// Returns all per-device converged EVPN RIBs (materializing from compact tables on demand).
    pub fn evpn_ribs(&self) -> &EvpnTables {
        self.inner
            .converged
            .unpacked_evpn
            .get_or_init(|| self.inner.converged.compact_evpn.unpack_all())
    }

    /// Returns the converged [`EvpnRib`] for `node`, if present (materializing on demand).
    pub fn evpn_rib(&self, node: &str) -> Option<&EvpnRib> {
        let conv = &self.inner.converged;
        if let Some(all) = conv.unpacked_evpn.get() {
            return all.get(node);
        }
        if !conv.compact_evpn.devices.contains_key(node) {
            return None;
        }
        let slots = conv.unpacked_evpn_devices.get_or_init(|| {
            conv.compact_evpn
                .devices
                .keys()
                .map(|dev| (dev.clone(), OnceLock::new()))
                .collect()
        });
        let slot = slots.get(node)?;
        Some(slot.get_or_init(|| conv.compact_evpn.unpack_device(node).unwrap_or_default()))
    }

    /// Returns all cross-VRF leaked route provenance records per device.
    pub fn vrf_leaks(&self) -> &BTreeMap<String, Vec<hier_config_ir::CrossVrfRouteProvenance>> {
        &self.inner.converged.vrf_leaks
    }

    /// Returns the cross-VRF leaked route provenance records for `node`.
    pub fn vrf_leak_provenance(&self, node: &str) -> &[hier_config_ir::CrossVrfRouteProvenance] {
        self.inner
            .converged
            .vrf_leaks
            .get(node)
            .map_or(&[], Vec::as_slice)
    }

    /// Returns the underlying [`NetworkSnapshot`].
    pub fn snapshot(&self) -> &NetworkSnapshot {
        &self.inner.snapshot
    }

    /// Returns the synthesized L1/L2/L3 topology.
    pub fn topology(&self) -> &SynthesizedTopology {
        &self.inner.converged.topology
    }

    /// Returns all per-node, per-VRF RIBs (materializing from packed tables on demand).
    pub fn ribs(&self) -> &BTreeMap<String, BTreeMap<String, VrfRib>> {
        self.inner.converged.unpacked_ribs.get_or_init(|| {
            unpack_all_ribs(
                &self.inner.converged.packed_ribs,
                &self.inner.converged.route_arena,
            )
        })
    }

    /// Returns all per-node, per-VRF FIBs (compiling and deduplicating lazily if needed).
    pub fn fibs(&self) -> &BTreeMap<String, BTreeMap<String, VrfFib>> {
        self.inner.converged.fibs.get_or_init(|| {
            compile_all_fibs_from_packed(
                &self.inner.snapshot,
                &self.inner.converged.packed_ribs,
                &self.inner.converged.route_arena,
            )
        })
    }

    /// Returns all VRF RIBs for `node`, if present.
    pub fn device_ribs(&self, node: &str) -> Option<&BTreeMap<String, VrfRib>> {
        self.ribs().get(node)
    }

    /// Returns the [`VrfRib`] for `(node, vrf)`, if present.
    pub fn vrf_rib(&self, node: &str, vrf: &str) -> Option<&VrfRib> {
        let conv = &self.inner.converged;
        if let Some(all) = conv.unpacked_ribs.get() {
            return all.get(node).and_then(|vrfs| vrfs.get(vrf));
        }
        if !conv
            .packed_ribs
            .get(node)
            .is_some_and(|vrfs| vrfs.contains_key(vrf))
        {
            return None;
        }
        let slots = conv
            .unpacked_vrf_ribs
            .get_or_init(|| build_lazy_vrf_slot_map(&conv.packed_ribs));
        let slot = slots.get(node)?.get(vrf)?;
        Some(slot.get_or_init(|| {
            conv.packed_ribs
                .get(node)
                .and_then(|vrfs| vrfs.get(vrf))
                .map_or_else(
                    || VrfRib::new(vrf),
                    |packed| packed.to_vrf_rib(&conv.route_arena),
                )
        }))
    }

    /// Returns all VRF FIBs for `node`, if present.
    pub fn device_fibs(&self, node: &str) -> Option<&BTreeMap<String, VrfFib>> {
        self.fibs().get(node)
    }

    /// Returns the [`VrfFib`] for `(node, vrf)`, compiling only that VRF's slot on demand
    /// when constructed via [`Self::from_snapshot_lazy`].
    pub fn vrf_fib(&self, node: &str, vrf: &str) -> Option<&VrfFib> {
        if let Some(all) = self.inner.converged.fibs.get() {
            return all.get(node).and_then(|vrfs| vrfs.get(vrf));
        }
        let slot = self.inner.converged.lazy_fib_slots.get(node)?.get(vrf)?;
        Some(slot.get_or_init(|| self.compile_single_vrf_fib(node, vrf)))
    }

    /// Returns the number of per-`(node, vrf)` FIBs currently compiled in memory.
    #[must_use]
    pub fn compiled_fib_count(&self) -> usize {
        if let Some(all) = self.inner.converged.fibs.get() {
            return all.values().map(BTreeMap::len).sum();
        }
        self.inner
            .converged
            .lazy_fib_slots
            .values()
            .flat_map(BTreeMap::values)
            .filter(|slot| slot.get().is_some())
            .count()
    }

    /// Returns the number of distinct [`RelativeVrfFib`] tries shared across compiled FIBs.
    #[must_use]
    pub fn unique_shared_fib_count(&self) -> usize {
        let mut ptrs: FxHashSet<usize> = FxHashSet::default();
        if let Some(all) = self.inner.converged.fibs.get() {
            for vrfs in all.values() {
                for fib in vrfs.values() {
                    ptrs.insert(Arc::as_ptr(fib.relative_fib()) as usize);
                }
            }
        } else {
            for vrfs in self.inner.converged.lazy_fib_slots.values() {
                for slot in vrfs.values() {
                    if let Some(fib) = slot.get() {
                        ptrs.insert(Arc::as_ptr(fib.relative_fib()) as usize);
                    }
                }
            }
        }
        ptrs.len()
    }

    /// Computes a [`DataplaneMemoryStats`] summary across all converged RIBs, BGP tables,
    /// and compiled shared FIB tries directly from the compact packed tables without
    /// duplicating allocations. Shared `Arc` entry slices are counted once by pointer address.
    #[must_use]
    pub fn memory_stats(&self) -> DataplaneMemoryStats {
        let conv = &self.inner.converged;
        let mut packed_route_bytes = 0usize;
        let mut seen_rib_ptrs: FxHashSet<usize> = FxHashSet::default();
        let mut seen_bgp_ptrs: FxHashSet<usize> = FxHashSet::default();

        for vrfs in conv.packed_ribs.values() {
            for packed in vrfs.values() {
                packed_route_bytes += packed.local_only_bytes();
                let shared = packed.shared_remote();
                if !shared.is_empty() && seen_rib_ptrs.insert(shared.as_ptr() as usize) {
                    packed_route_bytes += packed.shared_remote_bytes();
                }
            }
        }
        for bgp_tables in [
            &conv.packed_bgp_loc,
            &conv.packed_bgp_multipath,
            &conv.packed_backup_bgp,
        ] {
            for vrfs in bgp_tables.values() {
                for packed in vrfs.values() {
                    packed_route_bytes += packed.local_only_bytes();
                    let entries = packed.entries();
                    if !entries.is_empty() && seen_bgp_ptrs.insert(entries.as_ptr() as usize) {
                        packed_route_bytes += packed.shared_entries_bytes();
                    }
                }
            }
        }

        DataplaneMemoryStats {
            unique_prefixes: conv.route_arena.prefixes.len(),
            unique_path_attrs: conv.route_arena.path_attrs.len(),
            unique_next_hop_groups: conv.route_arena.next_hop_groups.len(),
            total_rib_routes: conv.total_rib_routes,
            total_bmp_routes: 0,
            packed_route_bytes,
            arena_bytes: conv.route_arena.arena_bytes(),
            compiled_vrf_fibs: self.compiled_fib_count(),
            unique_shared_fibs: self.unique_shared_fib_count(),
            adj_rib_in_bytes: 0,
        }
    }

    /// Convenience helper running [`TracerouteEngine::trace`] with default settings.
    pub fn traceroute(&self, start: &StartLocation, flow: Flow) -> Vec<Trace> {
        TracerouteEngine::new(self).trace(start, flow)
    }
}

fn build_lazy_vrf_slot_map<S, T>(
    source: &BTreeMap<String, BTreeMap<String, S>>,
) -> BTreeMap<String, BTreeMap<String, OnceLock<T>>> {
    source
        .iter()
        .map(|(node, vrfs)| {
            let slots = vrfs
                .keys()
                .map(|vrf| (vrf.clone(), OnceLock::new()))
                .collect();
            (node.clone(), slots)
        })
        .collect()
}

fn unpack_compact_bgp_multi(
    overrides: Option<&PackedBgpTable>,
    loc_packed: Option<&PackedBgpTable>,
    arena: &RouteArena,
) -> BTreeMap<hier_config_ir::IpPrefix, Vec<BgpRoute>> {
    let Some(loc) = loc_packed else {
        return BTreeMap::new();
    };
    match overrides {
        Some(ov) => loc.to_bgp_multi_rib_with_overrides(ov, arena),
        None => loc.to_bgp_multi_rib(arena),
    }
}

fn unpack_all_ribs(
    packed_ribs: &BTreeMap<String, BTreeMap<String, PackedVrfRib>>,
    arena: &RouteArena,
) -> BTreeMap<String, BTreeMap<String, VrfRib>> {
    let items: Vec<(&String, &BTreeMap<String, PackedVrfRib>)> = packed_ribs.iter().collect();
    let workers = parallel_worker_count(items.len());
    let mut out: BTreeMap<String, BTreeMap<String, VrfRib>> = BTreeMap::new();
    if workers <= 1 {
        for (node, vrfs) in items {
            let mut node_map = BTreeMap::new();
            for (vrf, packed) in vrfs {
                node_map.insert(vrf.clone(), packed.to_vrf_rib(arena));
            }
            out.insert(node.clone(), node_map);
        }
        return out;
    }
    let chunk_size = items.len().div_ceil(workers);
    let chunk_results: Vec<Vec<(String, BTreeMap<String, VrfRib>)>> = std::thread::scope(|s| {
        let handles: Vec<_> = items
            .chunks(chunk_size)
            .map(|chunk| {
                s.spawn(move || {
                    chunk
                        .iter()
                        .map(|&(node, vrfs)| {
                            let mut node_map = BTreeMap::new();
                            for (vrf, packed) in vrfs {
                                node_map.insert(vrf.clone(), packed.to_vrf_rib(arena));
                            }
                            (node.clone(), node_map)
                        })
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        let mut results = Vec::with_capacity(handles.len());
        for h in handles {
            results.push(h.join().unwrap_or_else(|e| std::panic::resume_unwind(e)));
        }
        results
    });
    for chunk in chunk_results {
        for (node, node_map) in chunk {
            out.insert(node, node_map);
        }
    }
    out
}

fn compile_all_fibs_from_packed(
    snapshot: &NetworkSnapshot,
    packed_ribs: &BTreeMap<String, BTreeMap<String, PackedVrfRib>>,
    arena: &RouteArena,
) -> BTreeMap<String, BTreeMap<String, VrfFib>> {
    let mut fibs: BTreeMap<String, BTreeMap<String, VrfFib>> = BTreeMap::new();
    let mut cache = SharedFibCache::new();
    cache.precompile_remote_bases(snapshot, packed_ribs, arena);

    let dev_items: Vec<(
        &String,
        &hier_config_ir::NeutralConfig,
        &BTreeMap<String, PackedVrfRib>,
    )> = snapshot
        .devices()
        .iter()
        .filter_map(|(device_name, device)| {
            packed_ribs
                .get(device_name)
                .map(|routing_tables| (device_name, &device.model, routing_tables))
        })
        .collect();
    for batch in dev_items.chunks(FIB_CHUNK_SIZE) {
        let workers = parallel_worker_count(batch.len());
        if workers <= 1 {
            for &(device_name, model, packed_vrfs) in batch {
                let forwarding_tables =
                    compile_device_fibs_from_packed_shared(model, packed_vrfs, arena, &mut cache);
                fibs.insert(device_name.clone(), forwarding_tables);
            }
        } else {
            let remote_bases = cache.remote_bases_map();
            let sub_chunk = batch.len().div_ceil(workers);
            let batch_results: Vec<Vec<(String, BTreeMap<String, VrfFib>)>> =
                std::thread::scope(|s| {
                    let handles: Vec<_> = batch
                        .chunks(sub_chunk)
                        .map(|chunk| {
                            s.spawn(move || {
                                let mut local_cache = SharedFibCache::new();
                                chunk
                                    .iter()
                                    .map(|&(device_name, model, packed_vrfs)| {
                                        (
                                            device_name.clone(),
                                            fib::compile_device_fibs_from_packed_with_remote_bases(
                                                model,
                                                packed_vrfs,
                                                arena,
                                                remote_bases,
                                                &mut local_cache,
                                            ),
                                        )
                                    })
                                    .collect::<Vec<_>>()
                            })
                        })
                        .collect();
                    let mut results = Vec::with_capacity(handles.len());
                    for h in handles {
                        results.push(h.join().unwrap_or_else(|e| std::panic::resume_unwind(e)));
                    }
                    results
                });
            for chunk in batch_results {
                for (device_name, mut forwarding_tables) in chunk {
                    for fib in forwarding_tables.values_mut() {
                        fib.dedup_relative_with(&mut cache);
                    }
                    fibs.insert(device_name, forwarding_tables);
                }
            }
        }
    }

    for (host_name, host) in snapshot.hosts() {
        if let Some(packed_vrfs) = packed_ribs.get(host_name) {
            let forwarding_tables =
                compile_host_fibs_from_packed_shared(host, packed_vrfs, arena, &mut cache);
            fibs.insert(host_name.clone(), forwarding_tables);
        }
    }

    fibs
}

fn interface_routing_equal(
    a: &hier_config_ir::NeutralInterface,
    b: &hier_config_ir::NeutralInterface,
) -> bool {
    a.name == b.name
        && a.enabled == b.enabled
        && a.vrf == b.vrf
        && a.mtu == b.mtu
        && a.ipv4_addresses == b.ipv4_addresses
        && a.ipv6_addresses == b.ipv6_addresses
        && a.switchport_mode == b.switchport_mode
        && a.access_vlan == b.access_vlan
        && a.native_vlan == b.native_vlan
        && a.allowed_vlans == b.allowed_vlans
        && a.bundle_id == b.bundle_id
        && a.isis == b.isis
        && a.eigrp == b.eigrp
        && a.vlan_rewrite == b.vlan_rewrite
        && a.fhrp_groups == b.fhrp_groups
        && a.tunnel == b.tunnel
        && a.stp == b.stp
        && a.ospfv3 == b.ospfv3
        && a.local_proxy_arp == b.local_proxy_arp
        && a.static_arp_entries == b.static_arp_entries
        && a.bandwidth_kbps == b.bandwidth_kbps
        && a.peer_interface == b.peer_interface
        && a.bfd == b.bfd
}

fn routing_referenced_acls_equal(
    a: &hier_config_ir::NeutralConfig,
    b: &hier_config_ir::NeutralConfig,
) -> bool {
    if a.ipv4_acls == b.ipv4_acls {
        return true;
    }
    for bgp in &a.bgp_processes {
        for nbr in bgp.neighbors.values() {
            if let Some(name) = &nbr.distribute_list_in
                && a.ipv4_acls.get(name) != b.ipv4_acls.get(name)
            {
                return false;
            }
            if let Some(name) = &nbr.distribute_list_out
                && a.ipv4_acls.get(name) != b.ipv4_acls.get(name)
            {
                return false;
            }
        }
        for pg in bgp.peer_groups.values() {
            if let Some(name) = &pg.distribute_list_in
                && a.ipv4_acls.get(name) != b.ipv4_acls.get(name)
            {
                return false;
            }
            if let Some(name) = &pg.distribute_list_out
                && a.ipv4_acls.get(name) != b.ipv4_acls.get(name)
            {
                return false;
            }
        }
    }
    for pol in a.route_policies.values() {
        for stmt in &pol.statements {
            for name in &stmt.match_acls {
                if a.ipv4_acls.get(name) != b.ipv4_acls.get(name) {
                    return false;
                }
            }
        }
    }
    true
}

fn routing_referenced_policies_equal(
    a: &hier_config_ir::NeutralConfig,
    b: &hier_config_ir::NeutralConfig,
) -> bool {
    if a.prefix_lists == b.prefix_lists
        && a.community_lists == b.community_lists
        && a.as_path_lists == b.as_path_lists
        && a.route_policies == b.route_policies
    {
        return true;
    }
    let active = a.compute_active_structure_closure();
    for id in &active {
        let matched = match id.kind {
            hier_config_ir::StructureKind::RoutePolicy => {
                a.route_policies.get(&id.name) == b.route_policies.get(&id.name)
            }
            hier_config_ir::StructureKind::PrefixList => {
                a.prefix_lists.get(&id.name) == b.prefix_lists.get(&id.name)
            }
            hier_config_ir::StructureKind::CommunityList => {
                a.community_lists.get(&id.name) == b.community_lists.get(&id.name)
            }
            hier_config_ir::StructureKind::AsPathAccessList => {
                a.as_path_lists.get(&id.name) == b.as_path_lists.get(&id.name)
            }
            _ => true,
        };
        if !matched {
            return false;
        }
    }
    true
}

fn neutral_config_l2_and_policy_equal(
    a: &hier_config_ir::NeutralConfig,
    b: &hier_config_ir::NeutralConfig,
) -> bool {
    let base_ok = a.ip_forwarding == b.ip_forwarding
        && a.stp == b.stp
        && a.vrfs == b.vrfs
        && a.vlans == b.vlans
        && a.interfaces.len() == b.interfaces.len();
    base_ok && routing_referenced_policies_equal(a, b)
}

fn neutral_config_igp_equal(
    a: &hier_config_ir::NeutralConfig,
    b: &hier_config_ir::NeutralConfig,
) -> bool {
    let ospf_ok = a.ospf_processes == b.ospf_processes
        && a.ospfv3_processes == b.ospfv3_processes
        && a.ospf_advanced == b.ospf_advanced
        && a.vrf_leak_configs == b.vrf_leak_configs
        && a.rib_groups == b.rib_groups;
    let other_igp_ok = a.isis_processes == b.isis_processes
        && a.eigrp_processes == b.eigrp_processes
        && a.rip_processes == b.rip_processes
        && a.bfd_profiles == b.bfd_profiles;
    ospf_ok && other_igp_ok
}

fn neutral_config_bgp_and_overlay_equal(
    a: &hier_config_ir::NeutralConfig,
    b: &hier_config_ir::NeutralConfig,
) -> bool {
    let bgp_static_ok = a.bgp_processes == b.bgp_processes
        && a.static_routes == b.static_routes
        && a.track_objects == b.track_objects
        && a.vxlan_vnis == b.vxlan_vnis
        && a.mlag == b.mlag;
    let overlay_ok = a.local_evpn_type2_routes == b.local_evpn_type2_routes
        && a.transparent_bridges == b.transparent_bridges
        && a.sdwan_overlay == b.sdwan_overlay
        && a.linux_policy_rules == b.linux_policy_rules;
    bgp_static_ok && overlay_ok
}

fn neutral_config_routing_equal(
    a: &hier_config_ir::NeutralConfig,
    b: &hier_config_ir::NeutralConfig,
) -> bool {
    if !neutral_config_l2_and_policy_equal(a, b)
        || !neutral_config_igp_equal(a, b)
        || !neutral_config_bgp_and_overlay_equal(a, b)
    {
        return false;
    }
    for (if_name, if_a) in &a.interfaces {
        let Some(if_b) = b.interfaces.get(if_name) else {
            return false;
        };
        if !interface_routing_equal(if_a, if_b) {
            return false;
        }
    }
    a.multicast == b.multicast && routing_referenced_acls_equal(a, b)
}

fn neutral_config_topology_equal(
    a: &hier_config_ir::NeutralConfig,
    b: &hier_config_ir::NeutralConfig,
) -> bool {
    let base_ok = a.stp == b.stp
        && a.vrfs == b.vrfs
        && a.vlans == b.vlans
        && a.vxlan_vnis == b.vxlan_vnis
        && a.interfaces.len() == b.interfaces.len();
    let overlay_ok = a.mlag == b.mlag
        && a.transparent_bridges == b.transparent_bridges
        && a.sdwan_overlay == b.sdwan_overlay;
    if !base_ok || !overlay_ok {
        return false;
    }
    for (if_name, if_a) in &a.interfaces {
        let Some(if_b) = b.interfaces.get(if_name) else {
            return false;
        };
        if !interface_routing_equal(if_a, if_b) {
            return false;
        }
    }
    true
}

fn topology_inputs_equal(a: &NetworkSnapshot, b: &NetworkSnapshot) -> bool {
    if a.hosts() != b.hosts()
        || a.raw_layer1() != b.raw_layer1()
        || a.endpoint_locations() != b.endpoint_locations()
        || a.devices().len() != b.devices().len()
    {
        return false;
    }
    for (name, dev_a) in a.devices() {
        let Some(dev_b) = b.devices().get(name) else {
            return false;
        };
        if !neutral_config_topology_equal(&dev_a.model, &dev_b.model) {
            return false;
        }
    }
    true
}

fn routing_inputs_equal(a: &NetworkSnapshot, b: &NetworkSnapshot) -> bool {
    if a.hosts() != b.hosts()
        || a.raw_layer1() != b.raw_layer1()
        || a.external_bgp_announcements() != b.external_bgp_announcements()
        || a.endpoint_locations() != b.endpoint_locations()
        || a.devices().len() != b.devices().len()
    {
        return false;
    }
    for (name, dev_a) in a.devices() {
        let Some(dev_b) = b.devices().get(name) else {
            return false;
        };
        if !neutral_config_routing_equal(&dev_a.model, &dev_b.model) {
            return false;
        }
    }
    true
}
