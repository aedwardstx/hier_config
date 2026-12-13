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
use std::sync::Arc;

use hier_config_topology::{NetworkSnapshot, SynthesizedTopology};

pub mod acl;
pub mod atomic_predicates;
pub mod bdd;
pub mod bitset;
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
pub mod nat_pbr;
pub mod nfv_sdwan;
pub mod ospf_advanced;
pub mod rib;
pub mod symbolic;
pub mod traceroute;
pub mod vrf_leak;

pub use acl::{
    CompiledAcl, FilterResult, ShadowedLine, compile_acl_to_bdds, compile_acl_to_bdds_with_config,
    compile_ipv6_acl_to_bdds, filter_line_reachability, filter_line_reachability_with_config,
    ipv6_filter_line_reachability, test_filter, test_filter_with_config, test_ipv6_filter,
};
pub use atomic_predicates::{
    AtomBitSet, BranchPredicateOverlay, DecInterval, DecIntervalV4, DecIntervalV6, DecTable,
    DecTableV4, DecTableV6, FactoredReachabilityEngine, FactoredReachabilityResult, PolicyApBasis,
};
pub use bdd::{BddArena, BddId, BddLimitError, BddVar, DEFAULT_MAX_BDD_NODES};
pub use bitset::{Chunk, HybridBitSet};
pub use control_plane::{
    BgpRoute, DEFAULT_BGP_LOCAL_PREFERENCE, DataplaneReport, LOCAL_BGP_WEIGHT,
    MAX_CONTROL_PLANE_ITERATIONS, effective_bgp_router_id, resolve_local_bgp_ip,
};
pub use eigrp_rip::{
    EigrpAdjacency, EigrpRouteEntry, EigrpTables, RIP_INFINITY, RIP_MAX_HOPS, RipRouteEntry,
    RipTables, compute_eigrp_adjacencies, eigrp_composite_metric,
};
pub use evpn::{EvpnRib, EvpnTables};
pub use fdd::{CompiledFddAcl, FddArena, FddField, FddId, IntervalEdge};
pub use fib::{FibAction, VrfFib, compile_device_fibs, compile_host_fibs};
pub use firewall::{
    CompiledZonePolicy, FirewallSessionEntry, FirewallSessionTable, ZonePolicyDecision,
    build_return_flow, compile_zone_policy_to_bdds, evaluate_zone_transition,
    interface_security_zone, zone_rule_matches_flow,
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
    IsisAdjacency, IsisInterfaceBinding, compute_isis_adjacencies, resolve_isis_interface_binding,
};
pub use linux_tc::{
    LinuxPolicyDecision, PacketMeta, TcFilterOutcome, TcQosClassification, canonical_linux_table,
    classify_tc_qos, eval_linux_mangle, eval_linux_policy_rules, eval_tc_filters, tc_match_flow,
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
pub use nat_pbr::{
    NatTransformResult, ResolvedPbrAction, SymbolicNatMatch, apply_concrete_nat, eval_concrete_pbr,
    expand_object_groups, expand_object_groups_cow, partition_symbolic_nat, partition_symbolic_pbr,
    resolve_network_object_group, resolve_service_object_group, symbolic_preimage_ipv4,
    symbolic_rewrite_ipv4,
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
pub use symbolic::{
    DifferentialReachabilityResult, DispositionDiff, ReachabilityResult, SymbolicReachabilityEngine,
};
pub use traceroute::{
    BidirectionalTraceResult, FlowDisposition, MAX_TRACEROUTE_HOPS, StartLocation, Trace, TraceHop,
    TraceHopStep, TracerouteEngine,
};
pub use vrf_leak::has_vrf_leaking;

pub(crate) fn parallel_worker_count(item_count: usize) -> usize {
    if item_count < 16 {
        return 1;
    }
    let cpus = std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
    cpus.min(item_count / 4).max(1)
}

#[derive(Debug)]
struct DataplaneInner {
    snapshot: NetworkSnapshot,
    topology: SynthesizedTopology,
    ribs: BTreeMap<String, BTreeMap<String, VrfRib>>,
    bgp_loc_ribs: BTreeMap<String, BTreeMap<String, BTreeMap<hier_config_ir::IpPrefix, BgpRoute>>>,
    bgp_multipath_ribs:
        BTreeMap<String, BTreeMap<String, BTreeMap<hier_config_ir::IpPrefix, Vec<BgpRoute>>>>,
    backup_bgp_routes:
        BTreeMap<String, BTreeMap<String, BTreeMap<hier_config_ir::IpPrefix, Vec<BgpRoute>>>>,
    isis_adjacencies: Vec<IsisAdjacency>,
    eigrp_adjacencies: Vec<EigrpAdjacency>,
    evpn_ribs: EvpnTables,
    vrf_leaks: BTreeMap<String, Vec<hier_config_ir::CrossVrfRouteProvenance>>,
    fibs: BTreeMap<String, BTreeMap<String, VrfFib>>,
    tracks: TrackEvaluator,
    report: DataplaneReport,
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

    /// Synthesizes topology, converged per-VRF RIBs, and LPM FIBs using an explicit
    /// [`TrackEvaluator`] for IP SLA / tracker overrides.
    pub fn from_snapshot_with_tracks(snapshot: &NetworkSnapshot, tracks: &TrackEvaluator) -> Self {
        Self::from_snapshot_with_options(snapshot, MAX_CONTROL_PLANE_ITERATIONS, tracks)
    }

    /// Synthesizes topology, converged per-VRF RIBs, and LPM FIBs with an explicit
    /// control-plane iteration bound.
    pub fn from_snapshot_with_max_iterations(
        snapshot: &NetworkSnapshot,
        max_iterations: usize,
    ) -> Self {
        Self::from_snapshot_with_options(snapshot, max_iterations, &TrackEvaluator::new())
    }

    fn from_snapshot_with_options(
        snapshot: &NetworkSnapshot,
        max_iterations: usize,
        tracks: &TrackEvaluator,
    ) -> Self {
        let topology = snapshot.synthesize();
        let cp = control_plane::converge_control_plane_with_tracks(
            snapshot,
            &topology,
            max_iterations,
            tracks,
        );
        let mut fibs = BTreeMap::new();

        let dev_items: Vec<(
            &String,
            &hier_config_ir::NeutralConfig,
            &BTreeMap<String, VrfRib>,
        )> = snapshot
            .devices()
            .iter()
            .filter_map(|(device_name, device)| {
                cp.ribs
                    .get(device_name)
                    .map(|routing_tables| (device_name, &device.model, routing_tables))
            })
            .collect();
        let workers = parallel_worker_count(dev_items.len());
        if workers <= 1 {
            for (device_name, model, routing_tables) in dev_items {
                let forwarding_tables = compile_device_fibs(model, routing_tables);
                fibs.insert(device_name.clone(), forwarding_tables);
            }
        } else {
            let chunk_size = dev_items.len().div_ceil(workers);
            let chunk_results: Vec<Vec<(String, BTreeMap<String, VrfFib>)>> =
                std::thread::scope(|s| {
                    let handles: Vec<_> = dev_items
                        .chunks(chunk_size)
                        .map(|chunk| {
                            s.spawn(move || {
                                chunk
                                    .iter()
                                    .map(|&(device_name, model, routing_tables)| {
                                        (
                                            device_name.clone(),
                                            compile_device_fibs(model, routing_tables),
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
            for chunk in chunk_results {
                for (device_name, forwarding_tables) in chunk {
                    fibs.insert(device_name, forwarding_tables);
                }
            }
        }

        for (host_name, host) in snapshot.hosts() {
            if let Some(routing_tables) = cp.ribs.get(host_name) {
                let forwarding_tables = compile_host_fibs(host, routing_tables);
                fibs.insert(host_name.clone(), forwarding_tables);
            }
        }

        Self {
            inner: Arc::new(DataplaneInner {
                snapshot: snapshot.clone(),
                topology,
                ribs: cp.ribs,
                bgp_loc_ribs: cp.bgp_loc_ribs,
                bgp_multipath_ribs: cp.bgp_multipath_ribs,
                backup_bgp_routes: cp.backup_bgp_routes,
                isis_adjacencies: cp.isis_adjacencies,
                eigrp_adjacencies: cp.eigrp_adjacencies,
                evpn_ribs: cp.evpn_ribs,
                vrf_leaks: cp.vrf_leaks,
                fibs,
                tracks: tracks.clone(),
                report: cp.report,
            }),
        }
    }

    /// Returns the control-plane convergence report for this dataplane.
    pub fn report(&self) -> &DataplaneReport {
        &self.inner.report
    }

    /// Returns the [`TrackEvaluator`] used to build this dataplane.
    pub fn tracks(&self) -> &TrackEvaluator {
        &self.inner.tracks
    }

    /// Returns the converged BGP Loc-RIB for `(node, vrf)`, if present.
    pub fn bgp_routes(
        &self,
        node: &str,
        vrf: &str,
    ) -> Option<&BTreeMap<hier_config_ir::IpPrefix, BgpRoute>> {
        self.inner
            .bgp_loc_ribs
            .get(node)
            .and_then(|vrfs| vrfs.get(vrf))
    }

    /// Returns the winning BGP multipath/ECMP routes for `(node, vrf)`, if present.
    pub fn bgp_multipath_routes(
        &self,
        node: &str,
        vrf: &str,
    ) -> Option<&BTreeMap<hier_config_ir::IpPrefix, Vec<BgpRoute>>> {
        self.inner
            .bgp_multipath_ribs
            .get(node)
            .and_then(|vrfs| vrfs.get(vrf))
    }

    /// Returns all ranked BGP candidate routes (best + backups) for `(node, vrf)`, if present.
    pub fn backup_bgp_routes(
        &self,
        node: &str,
        vrf: &str,
    ) -> Option<&BTreeMap<hier_config_ir::IpPrefix, Vec<BgpRoute>>> {
        self.inner
            .backup_bgp_routes
            .get(node)
            .and_then(|vrfs| vrfs.get(vrf))
    }

    /// Returns all established directed IS-IS L1/L2 adjacencies in this dataplane.
    pub fn isis_adjacencies(&self) -> &[IsisAdjacency] {
        &self.inner.isis_adjacencies
    }

    /// Returns all established directed EIGRP adjacencies in this dataplane.
    pub fn eigrp_adjacencies(&self) -> &[EigrpAdjacency] {
        &self.inner.eigrp_adjacencies
    }

    /// Returns all per-device converged EVPN RIBs.
    pub fn evpn_ribs(&self) -> &EvpnTables {
        &self.inner.evpn_ribs
    }

    /// Returns the converged [`EvpnRib`] for `node`, if present.
    pub fn evpn_rib(&self, node: &str) -> Option<&EvpnRib> {
        self.inner.evpn_ribs.get(node)
    }

    /// Returns all cross-VRF leaked route provenance records per device.
    pub fn vrf_leaks(&self) -> &BTreeMap<String, Vec<hier_config_ir::CrossVrfRouteProvenance>> {
        &self.inner.vrf_leaks
    }

    /// Returns the cross-VRF leaked route provenance records for `node`.
    pub fn vrf_leak_provenance(&self, node: &str) -> &[hier_config_ir::CrossVrfRouteProvenance] {
        self.inner.vrf_leaks.get(node).map_or(&[], Vec::as_slice)
    }

    /// Returns the underlying [`NetworkSnapshot`].
    pub fn snapshot(&self) -> &NetworkSnapshot {
        &self.inner.snapshot
    }

    /// Returns the synthesized L1/L2/L3 topology.
    pub fn topology(&self) -> &SynthesizedTopology {
        &self.inner.topology
    }

    /// Returns all per-node, per-VRF RIBs.
    pub fn ribs(&self) -> &BTreeMap<String, BTreeMap<String, VrfRib>> {
        &self.inner.ribs
    }

    /// Returns all per-node, per-VRF FIBs.
    pub fn fibs(&self) -> &BTreeMap<String, BTreeMap<String, VrfFib>> {
        &self.inner.fibs
    }

    /// Returns all VRF RIBs for `node`, if present.
    pub fn device_ribs(&self, node: &str) -> Option<&BTreeMap<String, VrfRib>> {
        self.inner.ribs.get(node)
    }

    /// Returns the [`VrfRib`] for `(node, vrf)`, if present.
    pub fn vrf_rib(&self, node: &str, vrf: &str) -> Option<&VrfRib> {
        self.inner.ribs.get(node).and_then(|vrfs| vrfs.get(vrf))
    }

    /// Returns all VRF FIBs for `node`, if present.
    pub fn device_fibs(&self, node: &str) -> Option<&BTreeMap<String, VrfFib>> {
        self.inner.fibs.get(node)
    }

    /// Returns the [`VrfFib`] for `(node, vrf)`, if present.
    pub fn vrf_fib(&self, node: &str, vrf: &str) -> Option<&VrfFib> {
        self.inner.fibs.get(node).and_then(|vrfs| vrfs.get(vrf))
    }

    /// Convenience helper running [`TracerouteEngine::trace`] with default settings.
    pub fn traceroute(&self, start: &StartLocation, flow: Flow) -> Vec<Trace> {
        TracerouteEngine::new(self).trace(start, flow)
    }
}
