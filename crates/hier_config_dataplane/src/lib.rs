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
#![cfg_attr(test, allow(clippy::assert_is_empty))]

use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock};

use hier_config_topology::{NetworkSnapshot, SynthesizedTopology};
use rustc_hash::{FxHashMap, FxHashSet};

pub(crate) use hier_config_control_plane::{
    control_plane, eigrp_rip, ipv6_routing, isis, ospf_advanced,
};
pub(crate) use hier_config_forwarding::{firewall, mpls, multicast, srv6};
pub(crate) use hier_config_route_arena::{
    DataplaneInterner, GlobalIfaceId, GlobalVrfId, NodeId, bmp_store, fib, parallel_chunk_flat_map,
    parallel_worker_count, rib, route_arena,
};
pub(crate) use hier_config_symbolic::{
    HeaderSpace, acl, bdd, cube_summary, fdd, header_space, ip_family,
};

pub mod atomic_predicates;
pub mod convergence;
pub mod evpn;
pub mod linux_tc;
pub mod load_balancer;
pub mod nat_pbr;
pub mod nfv_sdwan;
pub mod symbolic;
pub mod trace_extensions;
pub mod traceroute;

use bdd::BddLimitError;
use bmp_store::{DataplaneMemoryStats, FactoredIndexMemoryStats};
use control_plane::{BgpRoute, DataplaneReport, MAX_CONTROL_PLANE_ITERATIONS};
use eigrp_rip::EigrpAdjacency;
use fib::{
    FibAction, SharedFibCache, VrfFib, compile_device_fibs_from_packed_shared,
    compile_host_fibs_from_packed_shared,
};
use firewall::ZonePolicyIndex;
use header_space::Flow;
use ipv6_routing::is_ipv6_link_local;
use isis::IsisAdjacency;
use mpls::{FlexAlgoTables, MplsDataplane, TrafficEngineeringDb};
use multicast::{
    MulticastDataplane, MulticastPhase, ReplicationDag, compute_multicast_dataplane,
    snapshot_has_multicast, trace_multicast,
};
use rib::{RouteProtocol, TrackEvaluator, VrfRib};
use route_arena::{PackedBgpTable, PackedVrfRib, RouteArena};
use srv6::{Srv6Dataplane, compute_srv6_dataplane, snapshot_has_srv6};

pub use atomic_predicates::{
    ApLimitError, AtomBitSet, BranchPredicateOverlay, DecInterval, DecIntervalV4, DecIntervalV6,
    DecTable, DecTableV4, DecTableV6, FactoredReachabilityEngine, FactoredReachabilityResult,
    FactoredSnapshotIndex, MAX_POLICY_ATOMS, PolicyApBasis,
};
pub use convergence::{
    AdjacencyObstructionReport, AdjacencyProtocol, BgpSessionCheckItem,
    BgpSessionVerificationResult, MAX_CONVERGENCE_EPOCHS, ObstructionBlame, ObstructionCause,
};
pub use evpn::{
    CompactEvpnRib, CompactEvpnTables, EvpnEsiDesignatedForwarder, EvpnRib, EvpnTables,
    elect_evpn_esi_designated_forwarders,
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
pub use nat_pbr::{
    ConcretePbrDecision, NatTransformResult, PbrRuleActionKind, ResolvedPbrAction,
    SymbolicNatMatch, apply_concrete_nat, eval_concrete_pbr, eval_concrete_pbr_detailed,
    expand_ipv6_object_groups, expand_ipv6_object_groups_cow,
    expand_ipv6_object_groups_with_resolutions, expand_object_groups, expand_object_groups_cow,
    expand_object_groups_with_resolutions, partition_symbolic_nat, partition_symbolic_pbr,
    resolve_network_object_group, resolve_network_object_group_v4_with_resolutions,
    resolve_network_object_group_v6_with_resolutions,
    resolve_network_object_group_with_resolutions, resolve_pbr_entry_decision,
    resolve_service_object_group, symbolic_preimage_ipv4, symbolic_preimage_ipv6,
    symbolic_rewrite_ipv4, symbolic_rewrite_ipv6,
};
pub use nfv_sdwan::{
    InlineNfvEvalResult, SdWanPathSelection, SlaEvaluator, apply_symbolic_inline_nfv_chain,
    eval_concrete_inline_nfv_chain,
};
pub use symbolic::{
    DifferentialReachabilityResult, DispositionDiff, ReachabilityResult, SymbolicBddSeed,
    SymbolicReachabilityEngine,
};
pub use trace_extensions::{
    FailureMask, L7AssumptionMode, Nat64SessionEntry, ReturnSessionOutcome, ReturnSessionStatus,
    firewall_nodes_share_state, verify_ipv6_nd_on_link, verify_ipv6_pmtud_return,
};
pub use traceroute::{
    BidirectionalTraceResult, FlowDisposition, MAX_TRACEROUTE_HOPS, StartLocation, Trace, TraceHop,
    TraceHopStep, TracerouteEngine, UrpfConfig, UrpfMode,
};

/// Bounded device batch size for parallel FIB compilation so transient per-thread
/// `SharedFibCache`s and un-deduplicated tries stay `O(FIB_CHUNK_SIZE)`.
const FIB_CHUNK_SIZE: usize = 256;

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
    fibs: OnceLock<Arc<BTreeMap<String, BTreeMap<String, VrfFib>>>>,
    lazy_fib_slots: BTreeMap<String, BTreeMap<String, OnceLock<VrfFib>>>,
    mpls: Arc<MplsDataplane>,
    srv6: Arc<Srv6Dataplane>,
    multicast: Arc<MulticastDataplane>,
    tracks: TrackEvaluator,
    report: DataplaneReport,
    adjacency_obstructions: Vec<AdjacencyObstructionReport>,
    convergence_epochs: usize,
    final_filters: control_plane::ControlPlaneFilters,
    down_tunnel_interfaces: Vec<(String, String)>,
    compiled_policy_bytes: usize,
    epoch_dirty_recomputations: usize,
    pod_template_fib_hits: std::sync::atomic::AtomicUsize,
}

#[derive(Debug)]
struct DataplaneInner {
    snapshot: Arc<NetworkSnapshot>,
    converged: Arc<ConvergedState>,
    owned_ips: OnceLock<FxHashSet<std::net::IpAddr>>,
    symbolic_bdd_seed: OnceLock<Arc<SymbolicBddSeed>>,
    interner: OnceLock<DataplaneInterner>,
    zone_policy_indices: OnceLock<FxHashMap<NodeId, Arc<ZonePolicyIndex>>>,
    tunnel_edges_by_src: OnceLock<FxHashMap<GlobalIfaceId, Vec<usize>>>,
    link_local_neighbors:
        OnceLock<FxHashMap<(GlobalVrfId, std::net::Ipv6Addr), Vec<GlobalIfaceId>>>,
    l3_peer_by_src_node: OnceLock<FxHashMap<(GlobalIfaceId, NodeId), GlobalIfaceId>>,
    parent_for_overlay: Option<std::sync::Weak<Self>>,
    parent_factored_index: Option<Arc<FactoredSnapshotIndex>>,
    factored_index: OnceLock<Result<Arc<FactoredSnapshotIndex>, ApLimitError>>,
    factored_eligibility: OnceLock<(bool, bool, bool)>,
    provably_loop_free_default: OnceLock<bool>,
    factored_fallback_count: std::sync::atomic::AtomicUsize,
    fork_inherited_prefixes: usize,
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
        Self::from_snapshot_arc_with_topology(Arc::new(snapshot.clone()), topology, lazy_fibs)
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
            None,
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
        Self::from_snapshot_arc_with_options(
            Arc::new(snapshot.clone()),
            topology,
            MAX_CONTROL_PLANE_ITERATIONS,
            &TrackEvaluator::new(),
            false,
            Some(tie_break_seed),
        )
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
                                .and_then(|d| d.neutral.interfaces.get(&l3e.node2.interface))
                                .and_then(|i| i.vrf())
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
                                    .and_then(|d| d.neutral.interfaces.get(&l3e.node2.interface))
                                    .and_then(|i| i.vrf())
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
        underlay_topo.set_tunnel_edges(Vec::new());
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
        verified_topo.set_tunnel_edges(verified_tunnels);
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
            None,
        )
    }

    pub(crate) fn from_probe_parts(
        snapshot: Arc<NetworkSnapshot>,
        topology: Arc<SynthesizedTopology>,
        route_arena: Arc<RouteArena>,
        packed_ribs: Arc<BTreeMap<String, BTreeMap<String, PackedVrfRib>>>,
        compiled_fibs: Option<Arc<BTreeMap<String, BTreeMap<String, VrfFib>>>>,
        tracks: TrackEvaluator,
    ) -> Self {
        let (fibs, lazy_fib_slots) = if let Some(all) = compiled_fibs {
            (OnceLock::from(all), BTreeMap::new())
        } else {
            let mut lazy_fib_slots: BTreeMap<String, BTreeMap<String, OnceLock<VrfFib>>> =
                BTreeMap::new();
            for (node, vrfs) in packed_ribs.as_ref() {
                let mut node_slots = BTreeMap::new();
                for vrf in vrfs.keys() {
                    node_slots.insert(vrf.clone(), OnceLock::new());
                }
                lazy_fib_slots.insert(node.clone(), node_slots);
            }
            (OnceLock::new(), lazy_fib_slots)
        };
        Self {
            inner: Arc::new(DataplaneInner {
                snapshot,
                converged: Arc::new(ConvergedState {
                    topology,
                    route_arena,
                    packed_ribs,
                    total_rib_routes: 0,
                    packed_bgp_loc: BTreeMap::new(),
                    packed_bgp_multipath: BTreeMap::new(),
                    packed_backup_bgp: BTreeMap::new(),
                    unpacked_ribs: OnceLock::new(),
                    unpacked_vrf_ribs: OnceLock::new(),
                    unpacked_bgp_loc: OnceLock::new(),
                    unpacked_bgp_multipath: OnceLock::new(),
                    unpacked_backup_bgp: OnceLock::new(),
                    bgp_backup_index: OnceLock::new(),
                    isis_adjacencies: Vec::new(),
                    eigrp_adjacencies: Vec::new(),
                    compact_evpn: CompactEvpnTables::default(),
                    unpacked_evpn: OnceLock::new(),
                    unpacked_evpn_devices: OnceLock::new(),
                    vrf_leaks: BTreeMap::new(),
                    fibs,
                    lazy_fib_slots,
                    mpls: Arc::new(MplsDataplane::empty()),
                    srv6: Arc::new(Srv6Dataplane::empty()),
                    multicast: Arc::new(MulticastDataplane::empty()),
                    tracks,
                    report: DataplaneReport {
                        converged: true,
                        iterations: 1,
                        non_convergent_nodes: Vec::new(),
                        epoch_cycle: None,
                    },
                    adjacency_obstructions: Vec::new(),
                    convergence_epochs: 1,
                    final_filters: control_plane::ControlPlaneFilters::default(),
                    down_tunnel_interfaces: Vec::new(),
                    compiled_policy_bytes: 0,
                    epoch_dirty_recomputations: 0,
                    pod_template_fib_hits: std::sync::atomic::AtomicUsize::new(0),
                }),
                owned_ips: OnceLock::new(),
                symbolic_bdd_seed: OnceLock::new(),
                interner: OnceLock::new(),
                zone_policy_indices: OnceLock::new(),
                tunnel_edges_by_src: OnceLock::new(),
                link_local_neighbors: OnceLock::new(),
                l3_peer_by_src_node: OnceLock::new(),
                parent_for_overlay: None,
                parent_factored_index: None,
                factored_index: OnceLock::new(),
                factored_eligibility: OnceLock::new(),
                provably_loop_free_default: OnceLock::new(),
                factored_fallback_count: std::sync::atomic::AtomicUsize::new(0),
                fork_inherited_prefixes: 0,
            }),
        }
    }

    fn build_pruned_multicast_snapshot(
        snapshot: &NetworkSnapshot,
        blocked_pim_ifaces: &std::collections::BTreeSet<(String, String)>,
        blocked_msdp_peers: &std::collections::BTreeSet<(String, std::net::IpAddr)>,
    ) -> Option<NetworkSnapshot> {
        if !snapshot_has_multicast(snapshot)
            || (blocked_pim_ifaces.is_empty() && blocked_msdp_peers.is_empty())
        {
            return None;
        }
        let mut ms = snapshot.clone();
        for (n, iface) in blocked_pim_ifaces {
            if let Some(dev) = ms.devices_mut().get_mut(n) {
                dev.neutral.multicast_mut().interfaces.remove(iface);
            }
        }
        for (n, peer_ip) in blocked_msdp_peers {
            if let Some(dev) = ms.devices_mut().get_mut(n) {
                for vm in dev.neutral.multicast_mut().vrfs.values_mut() {
                    if let Some(ref mut msdp) = vm.msdp {
                        msdp.peers.retain(|p| p.peer_ip != *peer_ip);
                    }
                }
            }
        }
        Some(ms)
    }

    fn from_snapshot_arc_with_options(
        snapshot: Arc<NetworkSnapshot>,
        initial_topology: Arc<SynthesizedTopology>,
        max_iterations: usize,
        tracks: &TrackEvaluator,
        lazy_fibs: bool,
        tie_break_seed: Option<u64>,
    ) -> Self {
        Self::from_snapshot_arc_with_options_inner(
            snapshot,
            initial_topology,
            max_iterations,
            tracks,
            lazy_fibs,
            tie_break_seed,
            false,
        )
    }

    #[allow(clippy::too_many_lines)]
    fn from_snapshot_arc_with_options_inner(
        snapshot: Arc<NetworkSnapshot>,
        initial_topology: Arc<SynthesizedTopology>,
        max_iterations: usize,
        tracks: &TrackEvaluator,
        lazy_fibs: bool,
        tie_break_seed: Option<u64>,
        skip_auxiliary: bool,
    ) -> Self {
        let bundle = convergence::converge_strict_multi_epoch(
            &snapshot,
            initial_topology,
            max_iterations,
            tracks,
            tie_break_seed,
        );
        let topology = bundle.topology;
        let cp = bundle.cp;
        let mpls = bundle.mpls;

        let route_arena = match Arc::try_unwrap(bundle.route_arena) {
            Ok(mut arena) => Arc::new(arena.fork()),
            Err(arc) => arc,
        };
        let packed_ribs = bundle.packed_ribs;
        let total_rib_routes = cp.total_rib_routes;

        let mut initial_pod_hits = 0usize;
        let (fibs, lazy_fib_slots) = if lazy_fibs {
            if let Some(compiled) = bundle.compiled_fibs {
                (OnceLock::from(compiled), BTreeMap::new())
            } else {
                let mut slots: BTreeMap<String, BTreeMap<String, OnceLock<VrfFib>>> =
                    BTreeMap::new();
                for (node, vrfs) in packed_ribs.as_ref() {
                    let mut node_slots = BTreeMap::new();
                    for vrf in vrfs.keys() {
                        node_slots.insert(vrf.clone(), OnceLock::new());
                    }
                    slots.insert(node.clone(), node_slots);
                }
                (OnceLock::new(), slots)
            }
        } else {
            let compiled = bundle.compiled_fibs.unwrap_or_else(|| {
                let (map, hits) =
                    compile_all_fibs_from_packed_with_hits(&snapshot, &packed_ribs, &route_arena);
                initial_pod_hits = hits;
                Arc::new(map)
            });
            (OnceLock::from(compiled), BTreeMap::new())
        };

        let srv6 = Arc::new(if !skip_auxiliary && snapshot_has_srv6(&snapshot) {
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

        let multicast = Arc::new(if skip_auxiliary {
            MulticastDataplane::empty()
        } else {
            let mcast_snap = Self::build_pruned_multicast_snapshot(
                &snapshot,
                &bundle.blocked_pim_ifaces,
                &bundle.blocked_msdp_peers,
            );
            compute_multicast_dataplane(
                mcast_snap.as_ref().unwrap_or(&snapshot),
                &topology,
                &packed_ribs,
                &route_arena,
            )
        });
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
                    adjacency_obstructions: bundle.obstructions,
                    convergence_epochs: bundle.epochs,
                    final_filters: bundle.final_filters,
                    down_tunnel_interfaces: bundle.down_tunnel_interfaces,
                    compiled_policy_bytes: cp.compiled_policy_bytes,
                    epoch_dirty_recomputations: cp.dirty_recomputations,
                    pod_template_fib_hits: std::sync::atomic::AtomicUsize::new(initial_pod_hits),
                }),
                owned_ips: OnceLock::new(),
                symbolic_bdd_seed: OnceLock::new(),
                interner: OnceLock::new(),
                zone_policy_indices: OnceLock::new(),
                tunnel_edges_by_src: OnceLock::new(),
                link_local_neighbors: OnceLock::new(),
                l3_peer_by_src_node: OnceLock::new(),
                parent_for_overlay: None,
                parent_factored_index: None,
                factored_index: OnceLock::new(),
                factored_eligibility: OnceLock::new(),
                provably_loop_free_default: OnceLock::new(),
                factored_fallback_count: std::sync::atomic::AtomicUsize::new(0),
                fork_inherited_prefixes: 0,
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
    fn fork_sharing_converged(&self, delta_snapshot: &NetworkSnapshot) -> Self {
        Self {
            inner: Arc::new(DataplaneInner {
                snapshot: Arc::new(delta_snapshot.clone()),
                converged: Arc::clone(&self.inner.converged),
                owned_ips: OnceLock::new(),
                symbolic_bdd_seed: OnceLock::new(),
                interner: OnceLock::new(),
                zone_policy_indices: OnceLock::new(),
                tunnel_edges_by_src: OnceLock::new(),
                link_local_neighbors: OnceLock::new(),
                l3_peer_by_src_node: OnceLock::new(),
                parent_for_overlay: Some(Arc::downgrade(&self.inner)),
                parent_factored_index: self
                    .inner
                    .factored_index
                    .get()
                    .and_then(|res| res.as_ref().ok())
                    .map(Arc::clone),
                factored_index: OnceLock::new(),
                factored_eligibility: OnceLock::new(),
                provably_loop_free_default: OnceLock::new(),
                factored_fallback_count: std::sync::atomic::AtomicUsize::new(0),
                fork_inherited_prefixes: self.inner.converged.route_arena.prefixes.len(),
            }),
        }
    }

    #[must_use]
    pub fn fork_with_snapshot(&self, delta_snapshot: &NetworkSnapshot) -> Self {
        if routing_inputs_equal(&self.inner.snapshot, delta_snapshot) {
            return self.fork_sharing_converged(delta_snapshot);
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
                None,
            );
        }
        Self::from_snapshot_with_options(
            delta_snapshot,
            MAX_CONTROL_PLANE_ITERATIONS,
            &self.inner.converged.tracks,
            lazy_fibs,
        )
    }

    /// Forks this [`Dataplane`] onto `delta_snapshot` using lazy per-VRF FIB compilation
    /// and skipping auxiliary multicast/SRv6 dataplane recomputation.
    ///
    /// Ideal for unicast what-if simulations (e.g. route-leak blast-radius and link-failover
    /// probe tracing) that only read RIBs or trace a small subset of unicast flows.
    fn fork_parent_state(&self) -> control_plane::ForkParentState<'_> {
        let conv = &self.inner.converged;
        control_plane::ForkParentState {
            snapshot: &self.inner.snapshot,
            topology: &conv.topology,
            route_arena: &conv.route_arena,
            packed_ribs: &conv.packed_ribs,
            packed_bgp_loc: &conv.packed_bgp_loc,
            packed_bgp_multipath: &conv.packed_bgp_multipath,
            packed_backup_bgp: &conv.packed_backup_bgp,
            isis_adjacencies: &conv.isis_adjacencies,
            eigrp_adjacencies: &conv.eigrp_adjacencies,
            evpn_ribs: &conv.compact_evpn,
            vrf_leaks: &conv.vrf_leaks,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn build_single_pass_lazy_fork(
        &self,
        delta_snapshot: &NetworkSnapshot,
        topology: Arc<SynthesizedTopology>,
        mut cp: control_plane::ControlPlaneOutput,
        srv6: Arc<Srv6Dataplane>,
        multicast: Arc<MulticastDataplane>,
        adjacency_obstructions: Vec<AdjacencyObstructionReport>,
        convergence_epochs: usize,
        fork_inherited_prefixes: usize,
    ) -> Self {
        let route_arena = Arc::new(cp.route_arena.fork());
        let packed_ribs = Arc::new(cp.packed_ribs);
        let mut lazy_fib_slots: BTreeMap<String, BTreeMap<String, OnceLock<VrfFib>>> =
            BTreeMap::new();
        for (node, vrfs) in packed_ribs.as_ref() {
            let mut node_slots = BTreeMap::new();
            for vrf in vrfs.keys() {
                node_slots.insert(vrf.clone(), OnceLock::new());
            }
            lazy_fib_slots.insert(node.clone(), node_slots);
        }
        Self {
            inner: Arc::new(DataplaneInner {
                snapshot: Arc::new(delta_snapshot.clone()),
                converged: Arc::new(ConvergedState {
                    topology,
                    route_arena,
                    packed_ribs,
                    total_rib_routes: cp.total_rib_routes,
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
                    fibs: OnceLock::new(),
                    lazy_fib_slots,
                    mpls: Arc::clone(&self.inner.converged.mpls),
                    srv6,
                    multicast,
                    tracks: self.inner.converged.tracks.clone(),
                    report: cp.report,
                    adjacency_obstructions,
                    convergence_epochs,
                    final_filters: self.inner.converged.final_filters.clone(),
                    down_tunnel_interfaces: self.inner.converged.down_tunnel_interfaces.clone(),
                    compiled_policy_bytes: cp.compiled_policy_bytes,
                    epoch_dirty_recomputations: cp.dirty_recomputations,
                    pod_template_fib_hits: std::sync::atomic::AtomicUsize::new(0),
                }),
                owned_ips: OnceLock::new(),
                symbolic_bdd_seed: OnceLock::new(),
                interner: OnceLock::new(),
                zone_policy_indices: OnceLock::new(),
                tunnel_edges_by_src: OnceLock::new(),
                link_local_neighbors: OnceLock::new(),
                l3_peer_by_src_node: OnceLock::new(),
                parent_for_overlay: None,
                parent_factored_index: None,
                factored_index: OnceLock::new(),
                factored_eligibility: OnceLock::new(),
                provably_loop_free_default: OnceLock::new(),
                factored_fallback_count: std::sync::atomic::AtomicUsize::new(0),
                fork_inherited_prefixes,
            }),
        }
    }

    #[must_use]
    #[allow(clippy::too_many_lines)]
    pub fn fork_with_snapshot_unicast_lazy(&self, delta_snapshot: &NetworkSnapshot) -> Self {
        if routing_inputs_equal(&self.inner.snapshot, delta_snapshot) {
            return self.fork_sharing_converged(delta_snapshot);
        }
        let inherited_prefixes = self.inner.converged.route_arena.prefixes.len();
        // Fast path when ONLY `external_bgp_announcements` changed (e.g. route-leak what-if
        // simulations): fork RouteArena in O(1), run dirty-cone delta convergence, and reuse
        // converged topology, control-plane filters, and auxiliary planes.
        if snapshot_devices_equal(&self.inner.snapshot, delta_snapshot, |a, b| a == b) {
            let base_anns = self.inner.snapshot.external_bgp_announcements();
            let delta_anns = delta_snapshot.external_bgp_announcements();
            if delta_anns.len() >= base_anns.len()
                && delta_anns[..base_anns.len()] == base_anns[..]
                && delta_anns[base_anns.len()..].iter().all(|ann| {
                    let unblocks_session = ann.src_ip.is_some_and(|src_ip| {
                        self.inner
                            .converged
                            .final_filters
                            .blocked_bgp_sessions
                            .contains(&(ann.dst_node.clone(), ann.dst_vrf.clone(), src_ip))
                    });
                    !unblocks_session
                        && control_plane::external_bgp_announcement_is_noop(
                            &self.inner.snapshot,
                            ann,
                        )
                })
            {
                return self.fork_sharing_converged(delta_snapshot);
            }
            let mut cp_snap = delta_snapshot.clone();
            for (node, iface) in &self.inner.converged.down_tunnel_interfaces {
                if let Some(dev) = cp_snap.devices_mut().get_mut(node)
                    && let Some(if_cfg) = dev.neutral.interfaces.get_mut(iface)
                {
                    if_cfg.enabled = Some(false);
                }
            }
            let mut filters = self.inner.converged.final_filters.clone();
            for ann in delta_snapshot.external_bgp_announcements() {
                if let Some(src_ip) = ann.src_ip {
                    filters.blocked_bgp_sessions.remove(&(
                        ann.dst_node.clone(),
                        ann.dst_vrf.clone(),
                        src_ip,
                    ));
                }
            }
            let parent = self.fork_parent_state();
            let empty_seeds = std::collections::BTreeSet::new();
            let cp = control_plane::converge_control_plane_forked(
                &parent,
                &cp_snap,
                &self.inner.converged.topology,
                &empty_seeds,
                MAX_CONTROL_PLANE_ITERATIONS,
                &self.inner.converged.tracks,
                true,
                &filters,
            );
            return self.build_single_pass_lazy_fork(
                delta_snapshot,
                Arc::clone(&self.inner.converged.topology),
                cp,
                Arc::clone(&self.inner.converged.srv6),
                Arc::clone(&self.inner.converged.multicast),
                self.inner.converged.adjacency_obstructions.clone(),
                self.inner.converged.convergence_epochs,
                inherited_prefixes,
            );
        }
        let initial_topology = if topology_inputs_equal(&self.inner.snapshot, delta_snapshot) {
            Arc::clone(&self.inner.converged.topology)
        } else {
            Arc::new(delta_snapshot.synthesize())
        };
        // When neither snapshot has tunnels/obstructions/security-filter deltas that could
        // alter multi-epoch ControlPlaneFilters, use O(1) RouteArena::fork_from_arc +
        // dirty-cone delta convergence directly.
        if self.inner.converged.down_tunnel_interfaces.is_empty()
            && self.inner.converged.adjacency_obstructions.is_empty()
            && self.inner.converged.convergence_epochs <= 1
            && initial_topology.tunnel_edges.is_empty()
            && snapshot_devices_security_equal(&self.inner.snapshot, delta_snapshot)
        {
            let parent = self.fork_parent_state();
            let empty_seeds = std::collections::BTreeSet::new();
            let cp = control_plane::converge_control_plane_forked(
                &parent,
                delta_snapshot,
                &initial_topology,
                &empty_seeds,
                MAX_CONTROL_PLANE_ITERATIONS,
                &self.inner.converged.tracks,
                true,
                &self.inner.converged.final_filters,
            );
            return self.build_single_pass_lazy_fork(
                delta_snapshot,
                initial_topology,
                cp,
                Arc::new(Srv6Dataplane::empty()),
                Arc::new(MulticastDataplane::empty()),
                Vec::new(),
                1,
                inherited_prefixes,
            );
        }
        Self::from_snapshot_arc_with_options_inner(
            Arc::new(delta_snapshot.clone()),
            initial_topology,
            MAX_CONTROL_PLANE_ITERATIONS,
            &self.inner.converged.tracks,
            true,
            None,
            true,
        )
    }

    /// Fast single-pass unicast link-failure fork for resiliency what-if scans.
    ///
    /// Re-synthesizes topology from `delta_snapshot`, forks `RouteArena` in `O(1)`, and
    /// re-converges only the affected dirty routing cone reusing this dataplane's converged
    /// `ControlPlaneFilters`, with lazy per-VRF FIB compilation and zero auxiliary MPLS/SRv6/
    /// multicast/obstruction recomputation.
    #[must_use]
    pub fn fork_with_snapshot_link_down_lazy(&self, delta_snapshot: &NetworkSnapshot) -> Self {
        let inherited_prefixes = self.inner.converged.route_arena.prefixes.len();
        let cp_snap: std::borrow::Cow<'_, NetworkSnapshot> =
            if self.inner.converged.down_tunnel_interfaces.is_empty() {
                std::borrow::Cow::Borrowed(delta_snapshot)
            } else {
                let mut owned = delta_snapshot.clone();
                for (node, iface) in &self.inner.converged.down_tunnel_interfaces {
                    if let Some(dev) = owned.devices_mut().get_mut(node)
                        && let Some(if_cfg) = dev.neutral.interfaces.get_mut(iface)
                    {
                        if_cfg.enabled = Some(false);
                    }
                }
                std::borrow::Cow::Owned(owned)
            };
        let topology = Arc::new(cp_snap.synthesize());
        let parent = self.fork_parent_state();
        let empty_seeds = std::collections::BTreeSet::new();
        let cp = control_plane::converge_control_plane_forked(
            &parent,
            &cp_snap,
            &topology,
            &empty_seeds,
            MAX_CONTROL_PLANE_ITERATIONS,
            &self.inner.converged.tracks,
            true,
            &self.inner.converged.final_filters,
        );
        self.build_single_pass_lazy_fork(
            delta_snapshot,
            topology,
            cp,
            Arc::new(Srv6Dataplane::empty()),
            Arc::new(MulticastDataplane::empty()),
            Vec::new(),
            1,
            inherited_prefixes,
        )
    }

    /// Simulates administratively disabling the single link `(n1, if1) <-> (n2, if2)`
    /// using incremental routed-link topology pruning, `O(1)` `RouteArena::fork_from_arc`,
    /// dirty-cone delta convergence, and lazy per-VRF FIB compilation.
    #[must_use]
    pub fn fork_with_link_down_lazy(
        &self,
        n1: &str,
        if1: &str,
        n2: &str,
        if2: &str,
    ) -> Option<Self> {
        let inherited_prefixes = self.inner.converged.route_arena.prefixes.len();
        let mut dev1 = self.inner.snapshot.device(n1)?.clone();
        let mut dev2 = self.inner.snapshot.device(n2)?.clone();
        dev1.neutral.interfaces.get_mut(if1)?.enabled = Some(false);
        dev2.neutral.interfaces.get_mut(if2)?.enabled = Some(false);
        let delta_snapshot = (*self.inner.snapshot)
            .clone()
            .with_device(n1, dev1)
            .with_device(n2, dev2);
        let cp_snap: std::borrow::Cow<'_, NetworkSnapshot> =
            if self.inner.converged.down_tunnel_interfaces.is_empty() {
                std::borrow::Cow::Borrowed(&delta_snapshot)
            } else {
                let mut owned = delta_snapshot.clone();
                for (node, iface) in &self.inner.converged.down_tunnel_interfaces {
                    if let Some(dev) = owned.devices_mut().get_mut(node)
                        && let Some(if_cfg) = dev.neutral.interfaces.get_mut(iface)
                    {
                        if_cfg.enabled = Some(false);
                    }
                }
                std::borrow::Cow::Owned(owned)
            };
        let topology = if self.inner.converged.down_tunnel_interfaces.is_empty()
            && let Some(pruned) = self.inner.converged.topology.try_prune_routed_link(
                &self.inner.snapshot,
                n1,
                if1,
                n2,
                if2,
            ) {
            Arc::new(pruned)
        } else {
            Arc::new(cp_snap.synthesize())
        };
        let parent = self.fork_parent_state();
        let mut seeds = std::collections::BTreeSet::new();
        seeds.insert(n1.to_owned());
        seeds.insert(n2.to_owned());
        let cp = control_plane::converge_control_plane_forked(
            &parent,
            &cp_snap,
            &topology,
            &seeds,
            MAX_CONTROL_PLANE_ITERATIONS,
            &self.inner.converged.tracks,
            true,
            &self.inner.converged.final_filters,
        );
        Some(self.build_single_pass_lazy_fork(
            &delta_snapshot,
            topology,
            cp,
            Arc::new(Srv6Dataplane::empty()),
            Arc::new(MulticastDataplane::empty()),
            Vec::new(),
            1,
            inherited_prefixes,
        ))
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
            let local_by_vrf = fib::collect_device_local_ips(&device.neutral);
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
                for iface in dev.neutral.interfaces.values() {
                    if !iface.is_enabled() {
                        continue;
                    }
                    for p in iface.ipv4_addresses() {
                        ips.insert(std::net::IpAddr::V4(p.addr()));
                    }
                    for p in iface.ipv6_addresses() {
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

    /// Resolves exact longest-prefix-match `(matched_prefix, route_protocol)` for
    /// `dst_ip` in `(node, vrf)` directly over [`PackedVrfRib`] + [`RouteArena`] without
    /// unpacking [`VrfRib`].
    #[must_use]
    pub fn lookup_lpm_route_provenance(
        &self,
        node: &str,
        vrf: &str,
        dst_ip: std::net::IpAddr,
    ) -> Option<(hier_config_ir::IpPrefix, RouteProtocol)> {
        let packed = self.packed_vrf_rib(node, vrf)?;
        let (prefix, hits) = control_plane::longest_prefix_match_packed(
            packed,
            &self.inner.converged.route_arena,
            dst_ip,
        )?;
        hits.first().map(|entry| (prefix, entry.protocol()))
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

    fn lazy_vrf_slot<'a, S, T>(
        source: &BTreeMap<String, BTreeMap<String, S>>,
        slots_lock: &'a OnceLock<BTreeMap<String, BTreeMap<String, OnceLock<T>>>>,
        node: &str,
        vrf: &str,
        init: impl FnOnce() -> T,
    ) -> Option<&'a T> {
        if !source.get(node).is_some_and(|vrfs| vrfs.contains_key(vrf)) {
            return None;
        }
        let slots = slots_lock.get_or_init(|| build_lazy_vrf_slot_map(source));
        Some(slots.get(node)?.get(vrf)?.get_or_init(init))
    }

    /// Returns the converged BGP Loc-RIB for `(node, vrf)`, if present.
    pub fn bgp_routes(
        &self,
        node: &str,
        vrf: &str,
    ) -> Option<&BTreeMap<hier_config_ir::IpPrefix, BgpRoute>> {
        let conv = &self.inner.converged;
        Self::lazy_vrf_slot(
            &conv.packed_bgp_loc,
            &conv.unpacked_bgp_loc,
            node,
            vrf,
            || {
                conv.packed_bgp_loc
                    .get(node)
                    .and_then(|m| m.get(vrf))
                    .map_or_else(BTreeMap::new, |p| p.to_bgp_loc_rib(&conv.route_arena))
            },
        )
    }

    /// Returns the winning BGP multipath/ECMP routes for `(node, vrf)`, if present.
    pub fn bgp_multipath_routes(
        &self,
        node: &str,
        vrf: &str,
    ) -> Option<&BTreeMap<hier_config_ir::IpPrefix, Vec<BgpRoute>>> {
        let conv = &self.inner.converged;
        Self::lazy_vrf_slot(
            &conv.packed_bgp_loc,
            &conv.unpacked_bgp_multipath,
            node,
            vrf,
            || {
                unpack_compact_bgp_multi(
                    conv.packed_bgp_multipath.get(node).and_then(|m| m.get(vrf)),
                    conv.packed_bgp_loc.get(node).and_then(|m| m.get(vrf)),
                    &conv.route_arena,
                )
            },
        )
    }

    /// Returns all ranked BGP candidate routes (best + backups) for `(node, vrf)`, if present.
    pub fn backup_bgp_routes(
        &self,
        node: &str,
        vrf: &str,
    ) -> Option<&BTreeMap<hier_config_ir::IpPrefix, Vec<BgpRoute>>> {
        let conv = &self.inner.converged;
        Self::lazy_vrf_slot(
            &conv.packed_bgp_loc,
            &conv.unpacked_backup_bgp,
            node,
            vrf,
            || {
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
            },
        )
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

    /// Returns a view of this converged dataplane with fresh lazy per-VRF FIB slots,
    /// reusing the already-converged RIBs, topology, and auxiliary planes without
    /// re-running control-plane convergence.
    #[must_use]
    pub fn with_lazy_fibs(&self) -> Self {
        let src = &self.inner.converged;
        let lazy_fib_slots = src
            .packed_ribs
            .iter()
            .map(|(node, vrfs)| {
                let slots = vrfs
                    .keys()
                    .map(|vrf| (vrf.clone(), OnceLock::new()))
                    .collect();
                (node.clone(), slots)
            })
            .collect();
        let converged = Arc::new(ConvergedState {
            topology: Arc::clone(&src.topology),
            route_arena: Arc::clone(&src.route_arena),
            packed_ribs: Arc::clone(&src.packed_ribs),
            total_rib_routes: src.total_rib_routes,
            packed_bgp_loc: src.packed_bgp_loc.clone(),
            packed_bgp_multipath: src.packed_bgp_multipath.clone(),
            packed_backup_bgp: src.packed_backup_bgp.clone(),
            unpacked_ribs: OnceLock::new(),
            unpacked_vrf_ribs: OnceLock::new(),
            unpacked_bgp_loc: OnceLock::new(),
            unpacked_bgp_multipath: OnceLock::new(),
            unpacked_backup_bgp: OnceLock::new(),
            bgp_backup_index: OnceLock::new(),
            isis_adjacencies: src.isis_adjacencies.clone(),
            eigrp_adjacencies: src.eigrp_adjacencies.clone(),
            compact_evpn: src.compact_evpn.clone(),
            unpacked_evpn: OnceLock::new(),
            unpacked_evpn_devices: OnceLock::new(),
            vrf_leaks: src.vrf_leaks.clone(),
            fibs: OnceLock::new(),
            lazy_fib_slots,
            mpls: Arc::clone(&src.mpls),
            srv6: Arc::clone(&src.srv6),
            multicast: Arc::clone(&src.multicast),
            tracks: src.tracks.clone(),
            report: src.report.clone(),
            adjacency_obstructions: src.adjacency_obstructions.clone(),
            convergence_epochs: src.convergence_epochs,
            final_filters: src.final_filters.clone(),
            down_tunnel_interfaces: src.down_tunnel_interfaces.clone(),
            compiled_policy_bytes: src.compiled_policy_bytes,
            epoch_dirty_recomputations: src.epoch_dirty_recomputations,
            pod_template_fib_hits: std::sync::atomic::AtomicUsize::new(0),
        });
        Self {
            inner: Arc::new(DataplaneInner {
                snapshot: Arc::clone(&self.inner.snapshot),
                converged,
                owned_ips: OnceLock::new(),
                symbolic_bdd_seed: OnceLock::new(),
                interner: OnceLock::new(),
                zone_policy_indices: OnceLock::new(),
                tunnel_edges_by_src: OnceLock::new(),
                link_local_neighbors: OnceLock::new(),
                l3_peer_by_src_node: OnceLock::new(),
                parent_for_overlay: None,
                parent_factored_index: None,
                factored_index: OnceLock::new(),
                factored_eligibility: OnceLock::new(),
                provably_loop_free_default: OnceLock::new(),
                factored_fallback_count: std::sync::atomic::AtomicUsize::new(0),
                fork_inherited_prefixes: self.inner.fork_inherited_prefixes,
            }),
        }
    }

    /// Returns the synthesized L1/L2/L3 topology.
    pub fn topology(&self) -> &SynthesizedTopology {
        &self.inner.converged.topology
    }

    /// Returns the immutable [`DataplaneInterner`] mapping node, VRF, and interface
    /// names to dense `u32` ordinals ([`NodeId`], [`GlobalVrfId`], [`GlobalIfaceId`]).
    pub fn interner(&self) -> &DataplaneInterner {
        self.inner.interner.get_or_init(|| {
            DataplaneInterner::from_parts(
                &self.inner.snapshot,
                &self.inner.converged.topology,
                &self.inner.converged.packed_ribs,
            )
        })
    }

    fn zone_policy_indices(&self) -> &FxHashMap<NodeId, Arc<ZonePolicyIndex>> {
        self.inner.zone_policy_indices.get_or_init(|| {
            let interner = self.interner();
            let mut map = FxHashMap::default();
            for (name, dev) in self.inner.snapshot.devices() {
                let cfg = &dev.neutral;
                if cfg.security_zones().is_none_or(BTreeMap::is_empty)
                    && cfg.zone_policies().is_empty()
                {
                    continue;
                }
                if let Some(nid) = interner.node_id(name) {
                    map.insert(nid, Arc::new(ZonePolicyIndex::from_config(cfg)));
                }
            }
            map
        })
    }

    /// Returns the cached [`ZonePolicyIndex`] for `node`, if `node` defines security zones
    /// or zone policies.
    #[must_use]
    pub fn zone_policy_index(&self, node: &str) -> Option<&Arc<ZonePolicyIndex>> {
        let nid = self.interner().node_id(node)?;
        self.zone_policy_index_by_id(nid)
    }

    /// Returns the cached [`ZonePolicyIndex`] for [`NodeId`], if present.
    #[must_use]
    pub fn zone_policy_index_by_id(&self, node: NodeId) -> Option<&Arc<ZonePolicyIndex>> {
        self.zone_policy_indices().get(&node)
    }

    pub(crate) fn tunnel_edges_for_src(&self, iface: GlobalIfaceId) -> &[usize] {
        let map = self.inner.tunnel_edges_by_src.get_or_init(|| {
            let interner = self.interner();
            let mut out: FxHashMap<GlobalIfaceId, Vec<usize>> = FxHashMap::default();
            for (idx, te) in self
                .inner
                .converged
                .topology
                .tunnel_edges
                .iter()
                .enumerate()
            {
                if let Some(gid) = interner.iface_id_by_name(&te.node1.node, &te.node1.interface) {
                    out.entry(gid).or_default().push(idx);
                }
            }
            out
        });
        map.get(&iface).map_or(&[], Vec::as_slice)
    }

    pub(crate) fn link_local_egress_ifaces(
        &self,
        vrf: GlobalVrfId,
        dst_ll: std::net::Ipv6Addr,
    ) -> &[GlobalIfaceId] {
        let map = self.inner.link_local_neighbors.get_or_init(|| {
            let interner = self.interner();
            let mut out: FxHashMap<(GlobalVrfId, std::net::Ipv6Addr), Vec<GlobalIfaceId>> =
                FxHashMap::default();
            for edge in self.inner.converged.topology.layer3.edges() {
                let Some(vid) = interner.vrf_id_by_name(&edge.node1.node, &edge.vrf) else {
                    continue;
                };
                let Some(eg_id) =
                    interner.iface_id_by_name(&edge.node1.node, &edge.node1.interface)
                else {
                    continue;
                };
                let computed_ll = hier_config_topology::deterministic_link_local_ipv6(
                    &edge.node2.node,
                    &edge.node2.interface,
                );
                let det_entry = out.entry((vid, computed_ll)).or_default();
                if !det_entry.contains(&eg_id) {
                    det_entry.push(eg_id);
                }
                if let std::net::IpAddr::V6(v6) = edge.ip2
                    && is_ipv6_link_local(v6)
                    && v6 != computed_ll
                {
                    let ip_entry = out.entry((vid, v6)).or_default();
                    if !ip_entry.contains(&eg_id) {
                        ip_entry.push(eg_id);
                    }
                }
            }
            out
        });
        map.get(&(vrf, dst_ll)).map_or(&[], Vec::as_slice)
    }

    pub(crate) fn l3_peer_ingress_iface(
        &self,
        src_iface: GlobalIfaceId,
        peer_node: NodeId,
    ) -> Option<GlobalIfaceId> {
        let map = self.inner.l3_peer_by_src_node.get_or_init(|| {
            let interner = self.interner();
            let mut out: FxHashMap<(GlobalIfaceId, NodeId), GlobalIfaceId> = FxHashMap::default();
            for edge in self.inner.converged.topology.layer3.edges() {
                if let (Some(s_id), Some(p_nid), Some(p_if)) = (
                    interner.iface_id_by_name(&edge.node1.node, &edge.node1.interface),
                    interner.node_id(&edge.node2.node),
                    interner.iface_id_by_name(&edge.node2.node, &edge.node2.interface),
                ) {
                    out.entry((s_id, p_nid)).or_insert(p_if);
                }
            }
            for te in &self.inner.converged.topology.tunnel_edges {
                if let (Some(s_id), Some(p_nid), Some(p_if)) = (
                    interner.iface_id_by_name(&te.node1.node, &te.node1.interface),
                    interner.node_id(&te.node2.node),
                    interner.iface_id_by_name(&te.node2.node, &te.node2.interface),
                ) {
                    out.entry((s_id, p_nid)).or_insert(p_if);
                }
            }
            out
        });
        map.get(&(src_iface, peer_node)).copied()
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
        self.inner
            .converged
            .fibs
            .get_or_init(|| {
                let (map, hits) = compile_all_fibs_from_packed_with_hits(
                    &self.inner.snapshot,
                    &self.inner.converged.packed_ribs,
                    &self.inner.converged.route_arena,
                );
                self.inner
                    .converged
                    .pod_template_fib_hits
                    .store(hits, std::sync::atomic::Ordering::Relaxed);
                Arc::new(map)
            })
            .as_ref()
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
        Self::lazy_vrf_slot(
            &conv.packed_ribs,
            &conv.unpacked_vrf_ribs,
            node,
            vrf,
            || {
                conv.packed_ribs
                    .get(node)
                    .and_then(|vrfs| vrfs.get(vrf))
                    .map_or_else(
                        || VrfRib::new(vrf),
                        |packed| packed.to_vrf_rib(&conv.route_arena),
                    )
            },
        )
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

    /// Invokes `f` for every already-compiled [`VrfFib`] without forcing lazy compilation.
    pub(crate) fn for_each_compiled_fib(&self, mut f: impl FnMut(&VrfFib)) {
        if let Some(all) = self.inner.converged.fibs.get() {
            for vrfs in all.values() {
                for fib in vrfs.values() {
                    f(fib);
                }
            }
        } else {
            for vrfs in self.inner.converged.lazy_fib_slots.values() {
                for slot in vrfs.values() {
                    if let Some(fib) = slot.get() {
                        f(fib);
                    }
                }
            }
        }
    }

    /// Returns (and caches) an immutable [`SymbolicBddSeed`] containing precompiled shared
    /// `RelativeVrfFib` partitions, common interface ACLs, and security-zone policy BDDs
    /// suitable for sharing across parallel `BddArena` worker threads.
    ///
    /// # Errors
    /// Returns [`BddLimitError`] if precompilation exceeds `max_bdd_nodes`.
    pub fn symbolic_bdd_seed(
        &self,
        max_bdd_nodes: usize,
    ) -> Result<Arc<SymbolicBddSeed>, BddLimitError> {
        if let Some(existing) = self.inner.symbolic_bdd_seed.get() {
            return Ok(Arc::clone(existing));
        }
        let built = Arc::new(SymbolicReachabilityEngine::compile_bdd_seed(
            self,
            max_bdd_nodes,
        )?);
        let _ = self.inner.symbolic_bdd_seed.set(Arc::clone(&built));
        Ok(self.inner.symbolic_bdd_seed.get().map_or(built, Arc::clone))
    }

    /// Returns (and caches) the snapshot-wide Layer 2 [`FactoredSnapshotIndex`] containing
    /// FIB-only [`DecTableV4`]/[`DecTableV6`] and [`PolicyApBasis`] (with precomputed
    /// `atom_dst_mask` and non-`DstIp` witness templates).
    ///
    /// On forked dataplanes sharing routing inputs, incrementally refines only modified
    /// ACLs atop the parent's cached basis via [`BranchPredicateOverlay::try_refine`].
    ///
    /// # Errors
    /// Returns [`ApLimitError`] if policy atom count exceeds [`MAX_POLICY_ATOMS`] or
    /// `FddArena` hits its node budget.
    pub fn factored_index(&self) -> Result<Arc<FactoredSnapshotIndex>, ApLimitError> {
        self.inner
            .factored_index
            .get_or_init(|| {
                let base_opt = self.inner.parent_factored_index.clone().or_else(|| {
                    self.inner
                        .parent_for_overlay
                        .as_ref()
                        .and_then(std::sync::Weak::upgrade)
                        .and_then(|parent| {
                            parent.factored_index.get()?.as_ref().ok().map(Arc::clone)
                        })
                });
                match base_opt {
                    Some(base) => {
                        FactoredSnapshotIndex::try_refine_from_base(&base, self, MAX_POLICY_ATOMS)
                            .map(Arc::new)
                    }
                    None => FactoredSnapshotIndex::try_build(self, MAX_POLICY_ATOMS).map(Arc::new),
                }
            })
            .clone()
    }

    /// Returns `true` if the cached [`FactoredSnapshotIndex`] has already been built on this dataplane.
    #[must_use]
    pub fn has_factored_index(&self) -> bool {
        self.inner.factored_index.get().is_some()
    }

    /// Returns cached `(structurally_eligible, has_any_nat, has_any_local_proxy_arp)` flags
    /// for Layer 2 factored reachability, computed at most once per [`Dataplane`].
    pub(crate) fn factored_eligibility_flags(&self) -> (bool, bool, bool) {
        *self
            .inner
            .factored_eligibility
            .get_or_init(|| atomic_predicates::compute_factored_eligibility_flags(self))
    }

    /// Returns `true` if this dataplane is provably loop-free for all IPv4 destinations
    /// under `max_hops` (caching the default [`MAX_TRACEROUTE_HOPS`] result in `OnceLock`).
    pub(crate) fn is_provably_loop_free_v4(&self, max_hops: usize) -> bool {
        if max_hops == MAX_TRACEROUTE_HOPS {
            *self
                .inner
                .provably_loop_free_default
                .get_or_init(|| symbolic::check_provably_loop_free_v4(self, max_hops))
        } else {
            symbolic::check_provably_loop_free_v4(self, max_hops)
        }
    }

    /// Increments the counter tracking automatic Layer 2 -> Layer 1 fallbacks on this dataplane.
    pub fn record_factored_fallback(&self) {
        self.inner
            .factored_fallback_count
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    /// Returns the number of times Layer 2 fell back to Layer 1 on this dataplane.
    #[must_use]
    pub fn factored_fallback_count(&self) -> usize {
        self.inner
            .factored_fallback_count
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Returns the number of distinct `RelativeVrfFib` tries shared across compiled FIBs.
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

        let fallback_count = self.factored_fallback_count();
        let (fdd_arena_bytes, factored_index_bytes) = self
            .inner
            .factored_index
            .get()
            .and_then(|res| res.as_ref().ok())
            .map_or_else(
                || {
                    (
                        0,
                        FactoredIndexMemoryStats {
                            factored_fallback_count: fallback_count,
                            ..FactoredIndexMemoryStats::default()
                        },
                    )
                },
                |idx| (idx.fdd_arena_bytes(), idx.memory_stats(fallback_count)),
            );

        let compiled_vrf_fibs = self.compiled_fib_count();
        let unique_shared_fibs = self.unique_shared_fib_count();
        let pod_template_fib_hits = conv
            .pod_template_fib_hits
            .load(std::sync::atomic::Ordering::Relaxed)
            .max(compiled_vrf_fibs.saturating_sub(unique_shared_fibs));

        let zone_policy_index_bytes = self.inner.zone_policy_indices.get().map_or(0, |map| {
            let mut seen_ptrs: FxHashSet<usize> = FxHashSet::default();
            let entry_bytes: usize = map
                .values()
                .filter(|arc| seen_ptrs.insert(Arc::as_ptr(arc) as usize))
                .map(|arc| arc.approx_bytes())
                .sum();
            entry_bytes + map.capacity() * (size_of::<NodeId>() + size_of::<Arc<ZonePolicyIndex>>())
        });

        DataplaneMemoryStats {
            unique_prefixes: conv.route_arena.prefixes.len(),
            unique_path_attrs: conv.route_arena.path_attrs.len(),
            unique_next_hop_groups: conv.route_arena.next_hop_groups.len(),
            total_rib_routes: conv.total_rib_routes,
            total_bmp_routes: 0,
            packed_route_bytes,
            arena_bytes: conv.route_arena.arena_bytes(),
            compiled_vrf_fibs,
            unique_shared_fibs,
            adj_rib_in_bytes: 0,
            bdd_seed_bytes: self
                .inner
                .symbolic_bdd_seed
                .get()
                .map_or(0, |seed| seed.byte_size()),
            fdd_arena_bytes,
            factored_index_bytes,
            interner_bytes: self
                .inner
                .interner
                .get()
                .map_or(0, DataplaneInterner::approx_bytes),
            compiled_policy_bytes: conv.compiled_policy_bytes,
            fork_inherited_prefixes: self.inner.fork_inherited_prefixes,
            epoch_dirty_recomputations: conv.epoch_dirty_recomputations,
            pod_template_fib_hits,
            zone_policy_index_bytes,
        }
    }

    /// Convenience helper running [`TracerouteEngine::trace`] with default settings.
    pub fn traceroute(&self, start: &StartLocation, flow: Flow) -> Vec<Trace> {
        TracerouteEngine::new(self).trace(start, flow)
    }

    /// Returns all structured control-plane and overlay [`AdjacencyObstructionReport`]s
    /// discovered during strict multi-epoch convergence.
    #[must_use]
    pub fn adjacency_obstructions(&self) -> &[AdjacencyObstructionReport] {
        &self.inner.converged.adjacency_obstructions
    }

    /// Returns the number of outer `Stage 1 <-> Stage 2 <-> Stage 3` convergence epochs executed.
    #[must_use]
    pub fn convergence_epochs(&self) -> usize {
        self.inner.converged.convergence_epochs
    }

    /// Runs deep hardware-faithful bring-up verification for a configured BGP session
    /// `(local_node, vrf)` -> `peer_ip` (`TCP/179` SYN + SYN-ACK, TTL/GTSM, zero-NAT, `CoPP`, BFD).
    #[must_use]
    pub fn verify_bgp_session(
        &self,
        local_node: &str,
        vrf: &str,
        peer_ip: std::net::IpAddr,
    ) -> BgpSessionVerificationResult {
        let down_causes = self.down_tunnel_causes_map();
        convergence::verify_bgp_session_internal(
            &self.inner.snapshot,
            self,
            local_node,
            vrf,
            peer_ip,
            None,
            &down_causes,
        )
    }

    /// Verifies whether a hypothetical BGP session between `(local_node, vrf)` and
    /// `(remote_node, peer_ip, remote_as)` would reach `ESTABLISHED` over this dataplane.
    #[must_use]
    pub fn verify_hypothetical_bgp_session(
        &self,
        local_node: &str,
        vrf: &str,
        peer_ip: std::net::IpAddr,
        remote_node: &str,
        remote_as: u32,
    ) -> BgpSessionVerificationResult {
        let down_causes = self.down_tunnel_causes_map();
        convergence::verify_bgp_session_internal(
            &self.inner.snapshot,
            self,
            local_node,
            vrf,
            peer_ip,
            Some((remote_node, remote_as)),
            &down_causes,
        )
    }

    fn down_tunnel_causes_map(&self) -> BTreeMap<(String, String), String> {
        let mut out = BTreeMap::new();
        for obs in &self.inner.converged.adjacency_obstructions {
            if matches!(
                obs.protocol,
                AdjacencyProtocol::GreTunnel | AdjacencyProtocol::IpsecTunnel
            ) && let Some(ref iface) = obs.local_interface
            {
                out.insert((obs.local_node.clone(), iface.clone()), obs.summary.clone());
            }
        }
        out
    }

    /// Re-synthesizes and re-converges a [`Dataplane`] under simulated node/link failures
    /// (`fail_nodes` disables all interfaces on each listed node; `fail_edges` accepts either
    /// `(node, interface)` pairs or `(node_a, node_b)` peer pairs).
    #[must_use]
    pub fn with_failure_overlay(
        &self,
        fail_nodes: &std::collections::BTreeSet<String>,
        fail_edges: &std::collections::BTreeSet<(String, String)>,
    ) -> Self {
        if fail_nodes.is_empty() && fail_edges.is_empty() {
            return self.clone();
        }
        let mut cloned = (*self.inner.snapshot).clone();
        let mut ifaces_to_disable: std::collections::BTreeSet<(String, String)> =
            std::collections::BTreeSet::new();
        for (a, b) in fail_edges {
            if cloned.devices().contains_key(b) || cloned.hosts().contains_key(b) {
                for l3e in self.topology().layer3.edges_iter() {
                    if (l3e.node1.node == *a && l3e.node2.node == *b)
                        || (l3e.node1.node == *b && l3e.node2.node == *a)
                    {
                        ifaces_to_disable
                            .insert((l3e.node1.node.clone(), l3e.node1.interface.clone()));
                        ifaces_to_disable
                            .insert((l3e.node2.node.clone(), l3e.node2.interface.clone()));
                    }
                }
                if let Some(ref l1) = self.topology().layer1 {
                    for (node1, node2) in l1.edges_iter() {
                        if (node1.node == *a && node2.node == *b)
                            || (node1.node == *b && node2.node == *a)
                        {
                            ifaces_to_disable.insert((node1.node.clone(), node1.interface.clone()));
                            ifaces_to_disable.insert((node2.node.clone(), node2.interface.clone()));
                        }
                    }
                }
            } else {
                ifaces_to_disable.insert((a.clone(), b.clone()));
            }
        }
        for (dev_name, dev) in cloned.devices_mut() {
            let disable_all = fail_nodes.contains(dev_name);
            for (if_name, iface) in &mut dev.neutral.interfaces {
                if disable_all || ifaces_to_disable.contains(&(dev_name.clone(), if_name.clone())) {
                    iface.enabled = Some(false);
                }
            }
        }
        if let Some(delta_topo) = self
            .inner
            .converged
            .topology
            .try_apply_topology_delta(&self.inner.snapshot, &cloned)
        {
            return Self::from_snapshot_arc_with_options(
                Arc::new(cloned),
                Arc::new(delta_topo),
                MAX_CONTROL_PLANE_ITERATIONS,
                &self.inner.converged.tracks,
                false,
                None,
            );
        }
        Self::from_snapshot_with_tracks(&cloned, &self.inner.converged.tracks)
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
    parallel_chunk_flat_map(&items, workers, |chunk| {
        chunk
            .iter()
            .map(|&(node, vrfs)| {
                let node_map = vrfs
                    .iter()
                    .map(|(vrf, packed)| (vrf.clone(), packed.to_vrf_rib(arena)))
                    .collect();
                (node.clone(), node_map)
            })
            .collect()
    })
    .into_iter()
    .collect()
}

pub(crate) fn compile_all_fibs_from_packed_with_hits(
    snapshot: &NetworkSnapshot,
    packed_ribs: &BTreeMap<String, BTreeMap<String, PackedVrfRib>>,
    arena: &RouteArena,
) -> (BTreeMap<String, BTreeMap<String, VrfFib>>, usize) {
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
                .map(|routing_tables| (device_name, &device.neutral, routing_tables))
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
            let compiled = parallel_chunk_flat_map(batch, workers, |chunk| {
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
                    .collect()
            });
            for (device_name, mut forwarding_tables) in compiled {
                for fib in forwarding_tables.values_mut() {
                    fib.dedup_relative_with(&mut cache);
                }
                fibs.insert(device_name, forwarding_tables);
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

    let hits = cache.template_hits();
    (fibs, hits)
}

fn snapshot_devices_security_equal(a: &NetworkSnapshot, b: &NetworkSnapshot) -> bool {
    a.devices().len() == b.devices().len()
        && a.devices().iter().all(|(name, dev_a)| {
            b.devices().get(name).is_some_and(|dev_b| {
                dev_a.neutral.ipv4_acls() == dev_b.neutral.ipv4_acls()
                    && dev_a.neutral.ipv6_acls() == dev_b.neutral.ipv6_acls()
                    && dev_a.neutral.security == dev_b.neutral.security
                    && dev_a.neutral.interfaces.len() == dev_b.neutral.interfaces.len()
                    && dev_a.neutral.interfaces.iter().all(|(if_name, if_a)| {
                        dev_b
                            .neutral
                            .interfaces
                            .get(if_name)
                            .is_some_and(|if_b| if_a.security == if_b.security)
                    })
            })
        })
}

fn interface_routing_equal(
    a: &hier_config_ir::NeutralInterface,
    b: &hier_config_ir::NeutralInterface,
) -> bool {
    a.name == b.name
        && a.enabled == b.enabled
        && a.mtu == b.mtu
        && a.bandwidth_kbps == b.bandwidth_kbps
        && a.bundle_id == b.bundle_id
        && a.l2 == b.l2
        && a.l3 == b.l3
        && a.protocols == b.protocols
        && a.tunnel == b.tunnel
}

fn routing_referenced_acls_equal(
    a: &hier_config_ir::NeutralConfig,
    b: &hier_config_ir::NeutralConfig,
) -> bool {
    if a.ipv4_acls() == b.ipv4_acls() {
        return true;
    }
    let acl_eq = |name: &str| {
        a.ipv4_acls().and_then(|m| m.get(name)) == b.ipv4_acls().and_then(|m| m.get(name))
    };
    let bgp_refs = a.routing.bgp_processes.iter().flat_map(|bgp| {
        bgp.neighbors
            .values()
            .flat_map(|n| [&n.distribute_list_in, &n.distribute_list_out])
            .chain(
                bgp.peer_groups
                    .values()
                    .flat_map(|pg| [&pg.distribute_list_in, &pg.distribute_list_out]),
            )
            .filter_map(Option::as_deref)
    });
    let policy_refs = a
        .policy
        .route_policies
        .values()
        .flat_map(|pol| pol.statements.iter())
        .flat_map(|stmt| stmt.match_acls.iter().map(String::as_str));
    bgp_refs.chain(policy_refs).all(acl_eq)
}

fn routing_referenced_policies_equal(
    a: &hier_config_ir::NeutralConfig,
    b: &hier_config_ir::NeutralConfig,
) -> bool {
    if Arc::ptr_eq(&a.policy, &b.policy) || a.policy == b.policy {
        return true;
    }
    a.compute_active_structure_closure()
        .iter()
        .all(|id| match id.kind {
            hier_config_ir::StructureKind::RoutePolicy => {
                a.policy.route_policies.get(&id.name) == b.policy.route_policies.get(&id.name)
            }
            hier_config_ir::StructureKind::PrefixList => {
                a.policy.prefix_lists.get(&id.name) == b.policy.prefix_lists.get(&id.name)
            }
            hier_config_ir::StructureKind::CommunityList => {
                a.policy.community_lists.get(&id.name) == b.policy.community_lists.get(&id.name)
            }
            hier_config_ir::StructureKind::AsPathAccessList => {
                a.policy.as_path_lists.get(&id.name) == b.policy.as_path_lists.get(&id.name)
            }
            _ => true,
        })
}

fn neutral_config_topology_equal(
    a: &hier_config_ir::NeutralConfig,
    b: &hier_config_ir::NeutralConfig,
) -> bool {
    a.vrfs == b.vrfs
        && a.switching == b.switching
        && a.overlays == b.overlays
        && a.interfaces.len() == b.interfaces.len()
        && a.interfaces.iter().all(|(name, if_a)| {
            b.interfaces
                .get(name)
                .is_some_and(|if_b| interface_routing_equal(if_a, if_b))
        })
}

fn neutral_config_routing_equal(
    a: &hier_config_ir::NeutralConfig,
    b: &hier_config_ir::NeutralConfig,
) -> bool {
    a.system.ip_forwarding == b.system.ip_forwarding
        && a.routing == b.routing
        && neutral_config_topology_equal(a, b)
        && routing_referenced_policies_equal(a, b)
        && a.multicast() == b.multicast()
        && routing_referenced_acls_equal(a, b)
}

fn snapshot_devices_equal(
    a: &NetworkSnapshot,
    b: &NetworkSnapshot,
    cmp: impl Fn(&hier_config_ir::NeutralConfig, &hier_config_ir::NeutralConfig) -> bool,
) -> bool {
    a.hosts() == b.hosts()
        && a.raw_layer1() == b.raw_layer1()
        && a.endpoint_locations() == b.endpoint_locations()
        && a.devices().len() == b.devices().len()
        && a.devices().iter().all(|(name, dev_a)| {
            b.devices().get(name).is_some_and(|dev_b| {
                dev_a.vendor_ext == dev_b.vendor_ext
                    && dev_a.residual.source_platform == dev_b.residual.source_platform
                    && a.device_source(name).map(|s| s.platform)
                        == b.device_source(name).map(|s| s.platform)
                    && cmp(&dev_a.neutral, &dev_b.neutral)
            })
        })
}

fn topology_inputs_equal(a: &NetworkSnapshot, b: &NetworkSnapshot) -> bool {
    snapshot_devices_equal(a, b, neutral_config_topology_equal)
}

fn routing_inputs_equal(a: &NetworkSnapshot, b: &NetworkSnapshot) -> bool {
    a.external_bgp_announcements() == b.external_bgp_announcements()
        && snapshot_devices_equal(a, b, neutral_config_routing_equal)
}

impl Dataplane {
    /// Traces a multicast flow `(source, group)` from `(start_node, vrf)` with
    /// `MulticastTraceOptions` (`FailureMask`, DSCP, TTL, L4 ports, and filter context)
    /// without rebuilding [`NetworkSnapshot`].
    #[must_use]
    pub fn trace_multicast_with_options(
        &self,
        start_node: &str,
        vrf: &str,
        source: std::net::IpAddr,
        group: std::net::IpAddr,
        phase: MulticastPhase,
        options: multicast::MulticastTraceOptions<'_>,
    ) -> ReplicationDag {
        multicast::trace_multicast_with_options(
            self.snapshot(),
            self.topology(),
            self.packed_ribs(),
            self.route_arena(),
            self.multicast(),
            start_node,
            vrf,
            source,
            group,
            phase,
            options,
        )
    }
}
