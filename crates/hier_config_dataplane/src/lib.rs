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
pub mod nat_pbr;
pub mod nfv_sdwan;
pub mod ospf_advanced;
pub mod rib;
pub mod route_arena;
pub mod symbolic;
pub mod traceroute;
pub mod vrf_leak;

pub use acl::{
    CompiledAcl, FilterResult, ShadowedLine, compile_acl_to_bdds, compile_acl_to_bdds_with_config,
    compile_ipv6_acl_to_bdds, filter_line_reachability, filter_line_reachability_with_config,
    ipv6_filter_line_reachability, test_filter, test_filter_with_config, test_ipv6_filter,
    test_soa_filter,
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
pub use evpn::{EvpnRib, EvpnTables};
pub use fdd::{CompiledFddAcl, FddArena, FddField, FddId, IntervalEdge};
pub use fib::{
    FibAction, FibDeviceBinding, RelativeFibAction, RelativeVrfFib, SharedFibCache, SharedFibTrie,
    VrfFib, compile_device_fibs, compile_device_fibs_shared, compile_host_fibs,
    compile_host_fibs_shared,
};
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
pub use route_arena::{
    BgpPathAttrArena, BgpPathAttrs, CompactNextHop, ExtCommunityId, IfaceOrdinal, NeighborSlot,
    NextHopGroupArena, NextHopGroupId, PackedBgpEntry, PackedBgpTable, PackedRibEntry,
    PackedVrfRib, PathAttrId, PrefixArena, PrefixId, RouteArena, VrfId, pack_community,
    unpack_community,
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
    fibs: OnceLock<BTreeMap<String, BTreeMap<String, VrfFib>>>,
    lazy_fib_slots: BTreeMap<String, BTreeMap<String, OnceLock<VrfFib>>>,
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

    fn from_snapshot_with_options(
        snapshot: &NetworkSnapshot,
        max_iterations: usize,
        tracks: &TrackEvaluator,
        lazy_fibs: bool,
    ) -> Self {
        let topology = snapshot.synthesize();
        let cp = control_plane::converge_control_plane_with_tracks(
            snapshot,
            &topology,
            max_iterations,
            tracks,
        );

        let (fibs, lazy_fib_slots) = if lazy_fibs {
            let mut slots: BTreeMap<String, BTreeMap<String, OnceLock<VrfFib>>> = BTreeMap::new();
            for (node, vrfs) in &cp.ribs {
                let mut node_slots = BTreeMap::new();
                for vrf in vrfs.keys() {
                    node_slots.insert(vrf.clone(), OnceLock::new());
                }
                slots.insert(node.clone(), node_slots);
            }
            (OnceLock::new(), slots)
        } else {
            let compiled = compile_all_fibs_for_snapshot(snapshot, &cp.ribs);
            (OnceLock::from(compiled), BTreeMap::new())
        };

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
                lazy_fib_slots,
                tracks: tracks.clone(),
                report: cp.report,
            }),
        }
    }

    fn compile_single_vrf_fib(&self, node: &str, vrf: &str) -> VrfFib {
        let Some(rib) = self.inner.ribs.get(node).and_then(|m| m.get(vrf)) else {
            return VrfFib::new(vrf);
        };
        if let Some(device) = self.inner.snapshot.devices().get(node) {
            let local_by_vrf = fib::collect_device_local_ips(&device.model);
            let empty = std::collections::BTreeSet::new();
            let local_ips = local_by_vrf.get(vrf).unwrap_or(&empty);
            return VrfFib::from_rib(rib, local_ips);
        }
        if let Some(host) = self.inner.snapshot.hosts().get(node) {
            let local_ips = fib::collect_host_local_ips(host);
            return VrfFib::from_rib(rib, &local_ips);
        }
        VrfFib::from_rib(rib, &std::collections::BTreeSet::new())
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

    /// Returns all per-node, per-VRF FIBs (compiling and deduplicating lazily if needed).
    pub fn fibs(&self) -> &BTreeMap<String, BTreeMap<String, VrfFib>> {
        self.inner
            .fibs
            .get_or_init(|| compile_all_fibs_for_snapshot(&self.inner.snapshot, &self.inner.ribs))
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
        self.fibs().get(node)
    }

    /// Returns the [`VrfFib`] for `(node, vrf)`, compiling only that VRF's slot on demand
    /// when constructed via [`Self::from_snapshot_lazy`].
    pub fn vrf_fib(&self, node: &str, vrf: &str) -> Option<&VrfFib> {
        if let Some(all) = self.inner.fibs.get() {
            return all.get(node).and_then(|vrfs| vrfs.get(vrf));
        }
        let slot = self.inner.lazy_fib_slots.get(node)?.get(vrf)?;
        Some(slot.get_or_init(|| self.compile_single_vrf_fib(node, vrf)))
    }

    /// Returns the number of per-`(node, vrf)` FIBs currently compiled in memory.
    #[must_use]
    pub fn compiled_fib_count(&self) -> usize {
        if let Some(all) = self.inner.fibs.get() {
            return all.values().map(BTreeMap::len).sum();
        }
        self.inner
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
        if let Some(all) = self.inner.fibs.get() {
            for vrfs in all.values() {
                for fib in vrfs.values() {
                    ptrs.insert(Arc::as_ptr(fib.relative_fib()) as usize);
                }
            }
        } else {
            for vrfs in self.inner.lazy_fib_slots.values() {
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
    /// and compiled shared FIB tries.
    #[must_use]
    pub fn memory_stats(&self) -> DataplaneMemoryStats {
        let mut arena = RouteArena::new();
        let mut total_rib_routes = 0usize;
        let mut packed_route_bytes = 0usize;

        for vrfs in self.inner.ribs.values() {
            for rib in vrfs.values() {
                total_rib_routes += rib.all_routes().len();
                let packed = rib.to_packed(&mut arena);
                packed_route_bytes += packed.packed_bytes();
            }
        }
        for vrfs in self.inner.bgp_loc_ribs.values() {
            for loc_rib in vrfs.values() {
                let packed = PackedBgpTable::from_bgp_loc_rib(loc_rib, &mut arena);
                packed_route_bytes += packed.packed_bytes();
            }
        }

        DataplaneMemoryStats {
            unique_prefixes: arena.prefixes.len(),
            unique_path_attrs: arena.path_attrs.len(),
            unique_next_hop_groups: arena.next_hop_groups.len(),
            total_rib_routes,
            total_bmp_routes: 0,
            packed_route_bytes,
            arena_bytes: arena.arena_bytes(),
            compiled_vrf_fibs: self.compiled_fib_count(),
            unique_shared_fibs: self.unique_shared_fib_count(),
            cold_bmp_bytes: 0,
        }
    }

    /// Convenience helper running [`TracerouteEngine::trace`] with default settings.
    pub fn traceroute(&self, start: &StartLocation, flow: Flow) -> Vec<Trace> {
        TracerouteEngine::new(self).trace(start, flow)
    }
}

fn compile_all_fibs_for_snapshot(
    snapshot: &NetworkSnapshot,
    ribs: &BTreeMap<String, BTreeMap<String, VrfRib>>,
) -> BTreeMap<String, BTreeMap<String, VrfFib>> {
    let mut fibs: BTreeMap<String, BTreeMap<String, VrfFib>> = BTreeMap::new();
    let mut cache = SharedFibCache::new();

    let dev_items: Vec<(
        &String,
        &hier_config_ir::NeutralConfig,
        &BTreeMap<String, VrfRib>,
    )> = snapshot
        .devices()
        .iter()
        .filter_map(|(device_name, device)| {
            ribs.get(device_name)
                .map(|routing_tables| (device_name, &device.model, routing_tables))
        })
        .collect();
    let workers = parallel_worker_count(dev_items.len());
    if workers <= 1 {
        for (device_name, model, routing_tables) in dev_items {
            let forwarding_tables = compile_device_fibs_shared(model, routing_tables, &mut cache);
            fibs.insert(device_name.clone(), forwarding_tables);
        }
    } else {
        let chunk_size = dev_items.len().div_ceil(workers);
        let chunk_results: Vec<Vec<(String, BTreeMap<String, VrfFib>)>> = std::thread::scope(|s| {
            let handles: Vec<_> = dev_items
                .chunks(chunk_size)
                .map(|chunk| {
                    s.spawn(move || {
                        let mut local_cache = SharedFibCache::new();
                        chunk
                            .iter()
                            .map(|&(device_name, model, routing_tables)| {
                                (
                                    device_name.clone(),
                                    compile_device_fibs_shared(
                                        model,
                                        routing_tables,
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
        for chunk in chunk_results {
            for (device_name, mut forwarding_tables) in chunk {
                for fib in forwarding_tables.values_mut() {
                    fib.dedup_relative_with(&mut cache);
                }
                fibs.insert(device_name, forwarding_tables);
            }
        }
    }

    for (host_name, host) in snapshot.hosts() {
        if let Some(routing_tables) = ribs.get(host_name) {
            let forwarding_tables = compile_host_fibs_shared(host, routing_tables, &mut cache);
            fibs.insert(host_name.clone(), forwarding_tables);
        }
    }

    fibs
}
