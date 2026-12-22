//! Symbolic all-packets reachability and two-snapshot differential reachability
//! built on [`BddArena`] and [`HeaderSpace`].
//!
//! Propagates exact header-space BDDs across the compiled [`Dataplane`] FIBs, ACLs,
//! and Layer 3 topology, preserving 1-to-1 semantic equivalence with
//! [`crate::traceroute::TracerouteEngine`] so every concrete [`Flow`] witness
//! extracted via [`HeaderSpace::sat_flow`] reproduces the exact same
//! [`FlowDisposition`].

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use hier_config_ir::firewall::InterfaceFilterContext;
use hier_config_ir::{AclAction, IpAccessList, Ipv6AccessList, NatDirection};
use hier_config_topology::{Layer3Edge, NodeInterface};
use rustc_hash::{FxHashMap, FxHashSet};

use crate::acl::{
    CompiledAcl, compile_acl_to_bdds, compile_acl_to_bdds_for_interface_with_resolutions,
    compile_acl_to_bdds_with_config_and_resolutions, compile_acl_to_bdds_with_config_for_interface,
    compile_ipv6_acl_to_bdds, compile_ipv6_acl_to_bdds_for_interface_with_resolutions,
    compile_ipv6_acl_to_bdds_with_config_and_resolutions,
    compile_ipv6_acl_to_bdds_with_config_for_interface, encode_ipv4_acl_line, encode_ipv6_acl_line,
    encode_line_with_config_and_resolutions,
};
use crate::bdd::{BddArena, BddId, BddLimitError, BddSeed, BddVar};
use crate::fib::{FibAction, PrefixTrie, RelativeVrfFib, VrfFib};
use crate::firewall::{ZonePolicyBddCache, ZonePolicyIndex, resolve_local_accept_zone};
use crate::header_space::{
    Flow, FlowWitness, HEADER_VAR_COUNT, HeaderSpace, Ipv4Prefix as HsIpv4Prefix,
    Ipv6Prefix as HsIpv6Prefix, TcpFlags, TcpFlagsMatch, VAR_DSCP_BASE, VAR_DST_IP_BASE,
    VAR_DST_PORT_BASE, VAR_IP_PROTOCOL_BASE, VAR_IP_VERSION, VAR_SRC_IP_BASE, VAR_SRC_PORT_BASE,
};
use crate::ip_family::{IpFamily, Ipv4, Ipv6};
use crate::load_balancer::{partition_symbolic_lb, symbolic_lb_pullback};
use crate::nat_pbr::{
    NatRuleCacheKey, PbrEntryCacheKey, ResolvedPbrAction, SymbolicAnyNatMatch,
    partition_symbolic_nat_all_cached, partition_symbolic_pbr_cached, symbolic_preimage_ipv4,
    symbolic_preimage_ipv6, symbolic_preimage_nat64, symbolic_rewrite_ipv4, symbolic_rewrite_ipv6,
    symbolic_rewrite_nat64,
};
use crate::nfv_sdwan::apply_symbolic_inline_nfv_chain;
use crate::trace_extensions::{device_is_stateful_firewall, resolve_firewall_ha_group};
use crate::traceroute::{
    FlowDisposition, MAX_TRACEROUTE_HOPS, StartLocation, StaticArpResolution, TracerouteEngine,
    UrpfConfig, UrpfMode, find_junos_protect_re_iface, local_proxy_arp_edges, lookup_interface_vrf,
    lookup_ipv4_acl, lookup_ipv6_acl, resolve_effective_urpf, resolve_start_location,
    resolve_static_arp_target, urpf_actions_pass,
};
use crate::{Dataplane, DataplaneInterner, GlobalIfaceId, GlobalVrfId, NodeId};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct VisitKey {
    vrf: GlobalVrfId,
    ingress_iface: Option<GlobalIfaceId>,
}

type VrfKey = GlobalVrfId;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct AclCacheKey {
    iface: GlobalIfaceId,
    effective_iface: GlobalIfaceId,
    ingress: bool,
    is_v6: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct UrpfCacheKey {
    vrf: GlobalVrfId,
    ingress_iface: GlobalIfaceId,
    mode: UrpfMode,
    allow_default: bool,
}

type FibPartition = Arc<(Vec<(FibAction, BddId)>, BddId)>;
type EvpnUnderlayOutcome = (Option<NodeId>, FlowDisposition);
type EvpnUnderlayCache = FxHashMap<(NodeId, IpAddr, u16), Vec<EvpnUnderlayOutcome>>;

struct VisitedPath {
    stack: Vec<VisitKey>,
    vrf_bits: Vec<u64>,
}

impl VisitedPath {
    fn new(vrf_count: usize) -> Self {
        Self {
            stack: Vec::with_capacity(8),
            vrf_bits: vec![0u64; vrf_count.div_ceil(64)],
        }
    }

    const fn len(&self) -> usize {
        self.stack.len()
    }

    fn last(&self) -> Option<VisitKey> {
        self.stack.last().copied()
    }

    fn contains_vrf(&self, vrf: GlobalVrfId) -> bool {
        let idx = vrf.0 as usize;
        let word = idx >> 6;
        word < self.vrf_bits.len() && (self.vrf_bits[word] & (1u64 << (idx & 63))) != 0
    }

    fn position(&self, key: VisitKey) -> Option<usize> {
        if !self.contains_vrf(key.vrf) {
            return None;
        }
        self.stack.iter().position(|&k| k == key)
    }

    fn push(&mut self, key: VisitKey) {
        let idx = key.vrf.0 as usize;
        let word = idx >> 6;
        if word >= self.vrf_bits.len() {
            self.vrf_bits.resize(word + 1, 0);
        }
        self.vrf_bits[word] |= 1u64 << (idx & 63);
        self.stack.push(key);
    }

    fn pop(&mut self) {
        if let Some(key) = self.stack.pop()
            && !self.stack.iter().any(|k| k.vrf == key.vrf)
        {
            let idx = key.vrf.0 as usize;
            let word = idx >> 6;
            if word < self.vrf_bits.len() {
                self.vrf_bits[word] &= !(1u64 << (idx & 63));
            }
        }
    }
}

#[derive(Clone, Copy)]
struct DstBounds {
    v4: Option<HsIpv4Prefix>,
    v6: Option<HsIpv6Prefix>,
}

impl DstBounds {
    fn extract(arena: &BddArena, flows: BddId, is_v6: bool) -> Self {
        Self {
            v4: (!is_v6).then(|| dst_ipv4_prefix(arena, flows)).flatten(),
            v6: is_v6.then(|| dst_ipv6_prefix(arena, flows)).flatten(),
        }
    }

    fn contains(self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => self.v4.is_none_or(|b| b.contains(v4)),
            IpAddr::V6(v6) => self.v6.is_none_or(|b| b.contains(v6)),
        }
    }
}

#[derive(Clone, Copy)]
struct HopLoc<'a> {
    node: &'a str,
    vrf: &'a str,
    ingress_iface: Option<&'a str>,
    depth: usize,
}

struct PropCtx<'a> {
    arena: &'a mut BddArena,
    visited: &'a mut VisitedPath,
    caches: &'a mut SymbolicCaches,
    result: &'a mut ReachabilityResult,
}

impl PropCtx<'_> {
    fn with_sub_result<T>(
        &mut self,
        sub_result: &mut ReachabilityResult,
        f: impl FnOnce(&mut PropCtx<'_>) -> T,
    ) -> T {
        let mut sub = PropCtx {
            arena: self.arena,
            visited: self.visited,
            caches: self.caches,
            result: sub_result,
        };
        f(&mut sub)
    }

    fn with_nat_sub_result(
        &mut self,
        f: impl FnOnce(&mut PropCtx<'_>) -> Result<(), BddLimitError>,
    ) -> Result<ReachabilityResult, BddLimitError> {
        let mut sub_result = ReachabilityResult::with_only_loops(self.result.only_loops);
        self.caches.enter_nat();
        let step_res = self.with_sub_result(&mut sub_result, f);
        self.caches.exit_nat();
        step_res?;
        Ok(sub_result)
    }

    /// Runs a post-DNAT / load-balancer VIP sub-traversal with a fresh loop-detection
    /// `visited` stack (seeded with the translating hop) so legitimate hairpin DNAT/VIP
    /// return paths through previously traversed routers are not falsely flagged as loops,
    /// while post-DNAT loops and NAT-to-NAT cycles are still caught by `visited` / `max_hops`.
    fn with_dnat_sub_result(
        &mut self,
        f: impl FnOnce(&mut PropCtx<'_>) -> Result<(), BddLimitError>,
    ) -> Result<ReachabilityResult, BddLimitError> {
        let mut sub_result = ReachabilityResult::with_only_loops(self.result.only_loops);
        let mut post_dnat_visited = VisitedPath::new(self.visited.vrf_bits.len() * 64);
        if let Some(last) = self.visited.last() {
            post_dnat_visited.push(last);
        }
        self.caches.enter_nat();
        let step_res = {
            let mut sub = PropCtx {
                arena: self.arena,
                visited: &mut post_dnat_visited,
                caches: self.caches,
                result: &mut sub_result,
            };
            f(&mut sub)
        };
        self.caches.exit_nat();
        step_res?;
        Ok(sub_result)
    }
}

const CONSTRAINED_LINEAR_THRESHOLD: usize = 128;
const GC_MIN_LIVE_NODES: usize = 65_536;

#[derive(Clone)]
enum ConstrainedFibPlan {
    Uniform(Arc<[FibAction]>),
    Partition(FibPartition),
    FallbackFull,
}

#[derive(Debug)]
struct RelativeFibBddPartition<F: IpFamily> {
    by_action_set: Vec<(u32, BddId)>,
    no_route: BddId,
    sorted_entries: Vec<(F::Bits, u8, u32)>,
}

/// Immutable, thread-shareable precompiled BDD seed containing shared [`RelativeVrfFib`]
/// partitions, interface ACLs, and security-zone policy BDDs for a [`Dataplane`].
///
/// Built once via [`SymbolicReachabilityEngine::compile_bdd_seed`] (or cached lazily via
/// [`Dataplane::symbolic_bdd_seed`]) and shared across parallel worker threads via
/// [`BddArena::with_seed_and_max_nodes`] and [`SymbolicReachabilityEngine::with_bdd_seed`].
#[derive(Debug)]
pub struct SymbolicBddSeed {
    bdd_seed: Arc<BddSeed>,
    ipv4_only: BddId,
    ipv6_only: BddId,
    v4_relative_fib: FxHashMap<usize, Arc<RelativeFibBddPartition<Ipv4>>>,
    v6_relative_fib: FxHashMap<usize, Arc<RelativeFibBddPartition<Ipv6>>>,
    acls: FxHashMap<AclCacheKey, CompiledAcl>,
    zone_indices: FxHashMap<NodeId, ZonePolicyIndex>,
    zone_bdd_caches: FxHashMap<NodeId, ZonePolicyBddCache>,
}

impl SymbolicBddSeed {
    /// Returns the underlying immutable [`BddSeed`] for initializing worker [`BddArena`]s.
    #[must_use]
    pub const fn bdd_seed(&self) -> &Arc<BddSeed> {
        &self.bdd_seed
    }

    /// Returns the heap memory footprint in bytes of the immutable [`BddSeed`] tables.
    #[must_use]
    pub fn byte_size(&self) -> usize {
        self.bdd_seed.byte_size()
    }
}

struct SummaryTracker {
    max_rel_depth: usize,
    hit_depth_cap: bool,
    hit_outer_ancestor: bool,
    base_depth: usize,
    outer_visited_len: usize,
    nat_depth: usize,
    touched_vrfs: FxHashMap<VrfKey, BddId>,
}

impl SummaryTracker {
    fn new(base_depth: usize, outer_visited_len: usize) -> Self {
        Self {
            max_rel_depth: 0,
            hit_depth_cap: false,
            hit_outer_ancestor: false,
            base_depth,
            outer_visited_len,
            nat_depth: 0,
            touched_vrfs: FxHashMap::default(),
        }
    }

    fn record_touched_vrf(
        &mut self,
        arena: &mut BddArena,
        key: VrfKey,
        bdd: BddId,
    ) -> Result<(), BddLimitError> {
        let add_bdd = if self.nat_depth == 0 {
            bdd
        } else {
            BddId::TRUE
        };
        let prev = self.touched_vrfs.get(&key).copied().unwrap_or(BddId::FALSE);
        if prev != BddId::TRUE {
            let merged = arena.or(prev, add_bdd)?;
            self.touched_vrfs.insert(key, merged);
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn merge_sub(
        &mut self,
        arena: &mut BddArena,
        depth: usize,
        max_hops: usize,
        sub_max_rel_depth: usize,
        hit_depth_cap: bool,
        hit_outer_ancestor: bool,
        touched: impl IntoIterator<Item = (VrfKey, BddId)>,
    ) -> Result<(), BddLimitError> {
        let sub_max = depth + sub_max_rel_depth;
        self.max_rel_depth = self
            .max_rel_depth
            .max(sub_max.saturating_sub(self.base_depth));
        if hit_depth_cap || sub_max >= max_hops {
            self.hit_depth_cap = true;
        }
        if hit_outer_ancestor {
            self.hit_outer_ancestor = true;
        }
        for (tk, tbdd) in touched {
            self.record_touched_vrf(arena, tk, tbdd)?;
        }
        Ok(())
    }
}

struct VrfSummary {
    result: ReachabilityResult,
    max_rel_depth: usize,
    touched_vrfs: Vec<(VrfKey, BddId)>,
}

struct FamilyCaches<F: IpFamily> {
    dst_prefixes: FxHashMap<F::Prefix, BddId>,
    owned_sorted: Option<Vec<F::Bits>>,
    all_owned_dst: Option<BddId>,
    fib: FxHashMap<VrfKey, FibPartition>,
    constrained_fib: FxHashMap<(VrfKey, F::Prefix), ConstrainedFibPlan>,
    relative_fib: FxHashMap<usize, Arc<RelativeFibBddPartition<F>>>,
}

impl<F: IpFamily> Default for FamilyCaches<F> {
    fn default() -> Self {
        Self {
            dst_prefixes: FxHashMap::default(),
            owned_sorted: None,
            all_owned_dst: None,
            fib: FxHashMap::default(),
            constrained_fib: FxHashMap::default(),
            relative_fib: FxHashMap::default(),
        }
    }
}

impl<F: IpFamily> FamilyCaches<F> {
    fn dst_prefix(
        &mut self,
        arena: &mut BddArena,
        prefix: F::Prefix,
    ) -> Result<BddId, BddLimitError> {
        if let Some(&cached) = self.dst_prefixes.get(&prefix) {
            return Ok(cached);
        }
        let bdd = F::encode_dst_prefix_bdd(arena, prefix)?;
        self.dst_prefixes.insert(prefix, bdd);
        Ok(bdd)
    }

    fn collect_roots(&self, roots: &mut Vec<BddId>) {
        let push_part = |out: &mut Vec<BddId>, part: &FibPartition| {
            out.push(part.1);
            out.extend(part.0.iter().map(|&(_, bdd)| bdd));
        };
        roots.extend(self.dst_prefixes.values().copied());
        roots.extend(self.all_owned_dst);
        for part in self.fib.values() {
            push_part(roots, part);
        }
        for plan in self.constrained_fib.values() {
            if let ConstrainedFibPlan::Partition(part) = plan {
                push_part(roots, part);
            }
        }
        for rel in self.relative_fib.values() {
            roots.push(rel.no_route);
            roots.extend(rel.by_action_set.iter().map(|&(_, bdd)| bdd));
        }
    }
}

struct SymbolicCaches {
    query_constraint: BddId,
    is_multi_start: bool,
    ipv4_only: BddId,
    ipv6_only: BddId,
    acls: FxHashMap<AclCacheKey, CompiledAcl>,
    nat_rule_matches: FxHashMap<NatRuleCacheKey, BddId>,
    pbr_entry_matches: FxHashMap<PbrEntryCacheKey, BddId>,
    zone_indices: FxHashMap<NodeId, ZonePolicyIndex>,
    zone_bdd_caches: FxHashMap<NodeId, ZonePolicyBddCache>,
    urpf_permits: FxHashMap<UrpfCacheKey, BddId>,
    transited_nodes: BTreeSet<String>,
    owned_dst_by_iface: FxHashMap<(GlobalIfaceId, bool), BddId>,
    v4: FamilyCaches<Ipv4>,
    v6: FamilyCaches<Ipv6>,
    exact_vrf_summaries: FxHashMap<(VrfKey, Option<GlobalIfaceId>, BddId), Arc<VrfSummary>>,
    evpn_underlay_cache: EvpnUnderlayCache,
    evpn_vtep_index: FxHashMap<VrfKey, FxHashMap<IpAddr, Vec<u32>>>,
    fail_nodes: FxHashSet<NodeId>,
    fail_edges: FxHashSet<GlobalIfaceId>,
    extra_nodes: FxHashMap<String, NodeId>,
    next_extra_node: u32,
    extra_vrfs: FxHashMap<(String, String), GlobalVrfId>,
    next_extra_vrf: u32,
    extra_ifaces: FxHashMap<(String, String), GlobalIfaceId>,
    next_extra_iface: u32,
    tracker: Option<SummaryTracker>,
    only_loops: bool,
    active_hop_dnat: Option<SymbolicAnyNatMatch>,
    bidir_fwd: Option<BidirForwardTracker>,
    bidir_rev: Option<BidirReverseTracker>,
}

impl SymbolicCaches {
    #[cfg(test)]
    fn new(arena: &mut BddArena, query_constraint: BddId) -> Result<Self, BddLimitError> {
        Self::new_inner(arena, query_constraint, 0, 0, 0)
    }

    fn with_interner(
        arena: &mut BddArena,
        query_constraint: BddId,
        interner: &DataplaneInterner,
        fail_nodes_in: Option<&BTreeSet<String>>,
        fail_edges_in: Option<&BTreeSet<(String, String)>>,
    ) -> Result<Self, BddLimitError> {
        let mut caches = Self::new_inner(
            arena,
            query_constraint,
            u32::try_from(interner.node_count()).expect("NodeId overflow"),
            u32::try_from(interner.vrf_count()).expect("GlobalVrfId overflow"),
            u32::try_from(interner.iface_count()).expect("GlobalIfaceId overflow"),
        )?;
        if let Some(nodes) = fail_nodes_in {
            for node in nodes {
                let nid = caches.resolve_node_id(interner, node);
                caches.fail_nodes.insert(nid);
            }
        }
        if let Some(edges) = fail_edges_in {
            for (node, iface) in edges {
                let iid = caches.resolve_iface_id(interner, node, iface);
                caches.fail_edges.insert(iid);
            }
        }
        Ok(caches)
    }

    fn new_inner(
        arena: &mut BddArena,
        query_constraint: BddId,
        next_extra_node: u32,
        next_extra_vrf: u32,
        next_extra_iface: u32,
    ) -> Result<Self, BddLimitError> {
        Ok(Self {
            query_constraint,
            is_multi_start: false,
            ipv4_only: HeaderSpace::encode_ipv4_only(arena)?,
            ipv6_only: HeaderSpace::encode_ipv6_only(arena)?,
            acls: FxHashMap::default(),
            nat_rule_matches: FxHashMap::default(),
            pbr_entry_matches: FxHashMap::default(),
            zone_indices: FxHashMap::default(),
            zone_bdd_caches: FxHashMap::default(),
            urpf_permits: FxHashMap::default(),
            transited_nodes: BTreeSet::new(),
            owned_dst_by_iface: FxHashMap::default(),
            v4: FamilyCaches::default(),
            v6: FamilyCaches::default(),
            exact_vrf_summaries: FxHashMap::default(),
            evpn_underlay_cache: FxHashMap::default(),
            evpn_vtep_index: FxHashMap::default(),
            fail_nodes: FxHashSet::default(),
            fail_edges: FxHashSet::default(),
            extra_nodes: FxHashMap::default(),
            next_extra_node,
            extra_vrfs: FxHashMap::default(),
            next_extra_vrf,
            extra_ifaces: FxHashMap::default(),
            next_extra_iface,
            tracker: None,
            only_loops: false,
            active_hop_dnat: None,
            bidir_fwd: None,
            bidir_rev: None,
        })
    }

    fn from_seed(
        arena: &mut BddArena,
        query_constraint: BddId,
        interner: &DataplaneInterner,
        fail_nodes_in: Option<&BTreeSet<String>>,
        fail_edges_in: Option<&BTreeSet<(String, String)>>,
        seed: Option<&SymbolicBddSeed>,
    ) -> Result<Self, BddLimitError> {
        let mut caches = Self::with_interner(
            arena,
            query_constraint,
            interner,
            fail_nodes_in,
            fail_edges_in,
        )?;
        if let Some(seed) = seed.filter(|s| arena.has_seed(s.bdd_seed())) {
            caches.ipv4_only = seed.ipv4_only;
            caches.ipv6_only = seed.ipv6_only;
            caches.acls.clone_from(&seed.acls);
            caches.zone_indices.clone_from(&seed.zone_indices);
            caches.zone_bdd_caches.clone_from(&seed.zone_bdd_caches);
            caches.v4.relative_fib.clone_from(&seed.v4_relative_fib);
            caches.v6.relative_fib.clone_from(&seed.v6_relative_fib);
        }
        Ok(caches)
    }

    fn resolve_node_id(&mut self, interner: &DataplaneInterner, node: &str) -> NodeId {
        if let Some(id) = interner.node_id(node) {
            return id;
        }
        if let Some(&id) = self.extra_nodes.get(node) {
            return id;
        }
        let id = NodeId(self.next_extra_node);
        self.next_extra_node += 1;
        self.extra_nodes.insert(node.to_owned(), id);
        id
    }

    fn resolve_vrf_id(&mut self, interner: &DataplaneInterner, node: &str, vrf: &str) -> VrfKey {
        if let Some(id) = interner.vrf_id_by_name(node, vrf) {
            return id;
        }
        let key = (node.to_owned(), vrf.to_owned());
        *self.extra_vrfs.entry(key).or_insert_with(|| {
            let id = GlobalVrfId(self.next_extra_vrf);
            self.next_extra_vrf += 1;
            id
        })
    }

    fn resolve_iface_id(
        &mut self,
        interner: &DataplaneInterner,
        node: &str,
        iface: &str,
    ) -> GlobalIfaceId {
        if let Some(id) = interner.iface_id_by_name(node, iface) {
            return id;
        }
        let key = (node.to_owned(), iface.to_owned());
        *self.extra_ifaces.entry(key).or_insert_with(|| {
            let id = GlobalIfaceId(self.next_extra_iface);
            self.next_extra_iface += 1;
            id
        })
    }

    fn is_node_failed(&self, interner: &DataplaneInterner, node: &str) -> bool {
        if self.fail_nodes.is_empty() {
            return false;
        }
        interner
            .node_id(node)
            .or_else(|| self.extra_nodes.get(node).copied())
            .is_some_and(|nid| self.fail_nodes.contains(&nid))
    }

    fn is_edge_failed(&self, interner: &DataplaneInterner, node: &str, iface: &str) -> bool {
        if self.is_node_failed(interner, node) {
            return true;
        }
        if self.fail_edges.is_empty() {
            return false;
        }
        if let Some(iid) = interner.iface_id_by_name(node, iface) {
            return self.fail_edges.contains(&iid);
        }
        !self.extra_ifaces.is_empty()
            && self
                .extra_ifaces
                .iter()
                .any(|((n, i), id)| n == node && i == iface && self.fail_edges.contains(id))
    }

    fn satisfies_path_constraints(&self, constraints: Option<&PathConstraints>) -> bool {
        let Some(pc) = constraints else {
            return true;
        };
        pc.required_transit_nodes
            .iter()
            .all(|req| self.transited_nodes.contains(req))
    }

    const fn enter_nat(&mut self) {
        if let Some(t) = self.tracker.as_mut() {
            t.nat_depth += 1;
        }
    }

    const fn exit_nat(&mut self) {
        if let Some(t) = self.tracker.as_mut() {
            t.nat_depth = t.nat_depth.saturating_sub(1);
        }
    }

    fn record_hop(
        &mut self,
        arena: &mut BddArena,
        vrf_key: VrfKey,
        depth: usize,
        max_hops: usize,
        flows: BddId,
    ) -> Result<(), BddLimitError> {
        let Some(t) = self.tracker.as_mut() else {
            return Ok(());
        };
        t.max_rel_depth = t.max_rel_depth.max(depth.saturating_sub(t.base_depth));
        if depth >= max_hops {
            t.hit_depth_cap = true;
        }
        t.record_touched_vrf(arena, vrf_key, flows)
    }

    fn collect_roots(&self, roots: &mut Vec<BddId>) {
        roots.push(self.query_constraint);
        roots.push(self.ipv4_only);
        roots.push(self.ipv6_only);
        for acl in self.acls.values() {
            roots.push(acl.permit_bdd);
            roots.push(acl.deny_bdd);
        }
        roots.extend(self.nat_rule_matches.values().copied());
        roots.extend(self.pbr_entry_matches.values().copied());
        for zone_cache in self.zone_bdd_caches.values() {
            zone_cache.collect_roots(roots);
        }
        roots.extend(self.urpf_permits.values().copied());
        roots.extend(self.owned_dst_by_iface.values().copied());
        self.v4.collect_roots(roots);
        self.v6.collect_roots(roots);
        if let Some(dnat) = self.active_hop_dnat {
            let (matched, transformed) = match dnat {
                SymbolicAnyNatMatch::V4(m) => (m.matched, m.transformed),
                SymbolicAnyNatMatch::V6(m) => (m.matched, m.transformed),
                SymbolicAnyNatMatch::Nat64(m) => (m.matched, m.transformed),
            };
            roots.push(matched);
            roots.push(transformed);
        }
        for ((_, _, domain), summary) in &self.exact_vrf_summaries {
            roots.push(*domain);
            summary.result.collect_roots(roots);
            roots.extend(summary.touched_vrfs.iter().map(|(_, bdd)| *bdd));
        }
        if let Some(t) = &self.tracker {
            roots.extend(t.touched_vrfs.values().copied());
        }
    }

    fn dst_host(&mut self, arena: &mut BddArena, ip: IpAddr) -> Result<BddId, BddLimitError> {
        match ip {
            IpAddr::V4(v4) => {
                HsIpv4Prefix::new(v4, 32).map_or(Ok(BddId::FALSE), |p| self.v4.dst_prefix(arena, p))
            }
            IpAddr::V6(v6) => HsIpv6Prefix::new(v6, 128)
                .map_or(Ok(BddId::FALSE), |p| self.v6.dst_prefix(arena, p)),
        }
    }

    fn ensure_owned_sorted<F: SymbolicFamily>(&mut self, dataplane: &Dataplane) {
        if F::family_caches(self).owned_sorted.is_some() {
            return;
        }
        let snapshot = dataplane.snapshot();
        let mut ips = Vec::new();
        for dev in snapshot.devices().values() {
            for iface in dev.neutral.interfaces.values() {
                if iface.is_enabled() {
                    for &p in F::iface_prefixes(iface) {
                        ips.push(F::addr_to_bits(F::ir_prefix_addr(p)));
                    }
                }
            }
        }
        for host in snapshot.hosts().values() {
            for &p in F::host_prefixes(host) {
                ips.push(F::addr_to_bits(F::ir_prefix_addr(p)));
            }
        }
        ips.sort_unstable();
        ips.dedup();
        F::family_caches(self).owned_sorted = Some(ips);
    }

    fn is_owned_ip<F: SymbolicFamily>(&mut self, dataplane: &Dataplane, ip: F::Addr) -> bool {
        self.ensure_owned_sorted::<F>(dataplane);
        F::family_caches(self)
            .owned_sorted
            .as_deref()
            .is_some_and(|ips| ips.binary_search(&F::addr_to_bits(ip)).is_ok())
    }

    /// Encodes only snapshot-owned destination IPs that fall within `(node, iface)`'s
    /// connected prefixes using a lazily built sorted IP index (`O(log N + k)` per iface).
    fn owned_dst_bdd_for_iface(
        &mut self,
        arena: &mut BddArena,
        dataplane: &Dataplane,
        node: &str,
        iface_name: &str,
        is_v6: bool,
    ) -> Result<BddId, BddLimitError> {
        if is_v6 {
            self.owned_dst_bdd_for_iface_family::<Ipv6>(arena, dataplane, node, iface_name)
        } else {
            self.owned_dst_bdd_for_iface_family::<Ipv4>(arena, dataplane, node, iface_name)
        }
    }

    fn owned_dst_bdd_for_iface_family<F: SymbolicFamily>(
        &mut self,
        arena: &mut BddArena,
        dataplane: &Dataplane,
        node: &str,
        iface_name: &str,
    ) -> Result<BddId, BddLimitError> {
        let iface_id = self.resolve_iface_id(dataplane.interner(), node, iface_name);
        let cache_key = (iface_id, F::IS_V6);
        if let Some(&cached) = self.owned_dst_by_iface.get(&cache_key) {
            return Ok(cached);
        }
        let Some(egress_if) = dataplane
            .snapshot()
            .device(node)
            .and_then(|d| d.neutral.interfaces.get(iface_name))
            .filter(|i| !F::iface_prefixes(i).is_empty())
        else {
            let owned = self.all_owned_dst_bdd_family::<F>(arena, dataplane)?;
            self.owned_dst_by_iface.insert(cache_key, owned);
            return Ok(owned);
        };
        self.ensure_owned_sorted::<F>(dataplane);
        let mut matched_ips = Vec::new();
        if let Some(sorted) = F::family_caches(self).owned_sorted.as_deref() {
            for &s in F::iface_prefixes(egress_if) {
                let net = F::ir_prefix_to_bits(s);
                let end = F::prefix_hi_bits(net, F::ir_prefix_len(s));
                let start_idx = sorted.partition_point(|&ip| ip < net);
                for &ip in &sorted[start_idx..] {
                    if ip > end {
                        break;
                    }
                    matched_ips.push(ip);
                }
            }
        }
        let owned = self.or_dst_hosts::<F>(arena, matched_ips)?;
        self.owned_dst_by_iface.insert(cache_key, owned);
        Ok(owned)
    }

    fn all_owned_dst_bdd_family<F: SymbolicFamily>(
        &mut self,
        arena: &mut BddArena,
        dataplane: &Dataplane,
    ) -> Result<BddId, BddLimitError> {
        if let Some(cached) = F::family_caches(self).all_owned_dst {
            return Ok(cached);
        }
        self.ensure_owned_sorted::<F>(dataplane);
        let ips = F::family_caches(self)
            .owned_sorted
            .clone()
            .unwrap_or_default();
        let owned = self.or_dst_hosts::<F>(arena, ips)?;
        F::family_caches(self).all_owned_dst = Some(owned);
        Ok(owned)
    }

    fn or_dst_hosts<F: SymbolicFamily>(
        &mut self,
        arena: &mut BddArena,
        ips: impl IntoIterator<Item = F::Bits>,
    ) -> Result<BddId, BddLimitError> {
        let mut owned = BddId::FALSE;
        for ip in ips {
            let host = self.dst_host(arena, F::wrap_addr(F::bits_to_addr(ip)))?;
            owned = arena.or(owned, host)?;
        }
        Ok(owned)
    }
}

/// Symbolic reachability result partitioning the queried header space by [`FlowDisposition`].
#[derive(Debug, Clone, Default)]
pub struct ReachabilityResult {
    disposition_bdds: BTreeMap<FlowDisposition, BddId>,
    only_loops: bool,
}

impl PartialEq for ReachabilityResult {
    fn eq(&self, other: &Self) -> bool {
        self.disposition_bdds == other.disposition_bdds
    }
}

impl Eq for ReachabilityResult {}

impl ReachabilityResult {
    const fn with_only_loops(only_loops: bool) -> Self {
        Self {
            disposition_bdds: BTreeMap::new(),
            only_loops,
        }
    }
    /// Returns the BDD of flows that have at least one path ending in `disposition`.
    pub fn bdd_for(&self, disposition: FlowDisposition) -> BddId {
        self.disposition_bdds
            .get(&disposition)
            .copied()
            .unwrap_or(BddId::FALSE)
    }

    /// Returns all non-empty `(FlowDisposition, BddId)` entries.
    pub const fn dispositions(&self) -> &BTreeMap<FlowDisposition, BddId> {
        &self.disposition_bdds
    }

    /// Returns the union BDD of all flows achieving any disposition in `targets`.
    ///
    /// # Errors
    /// Returns [`BddLimitError`] if BDD union exceeds `arena.max_nodes()`.
    pub fn union_for(
        &self,
        arena: &mut BddArena,
        targets: &[FlowDisposition],
    ) -> Result<BddId, BddLimitError> {
        let mut acc = BddId::FALSE;
        for &disp in targets {
            acc = arena.or(acc, self.bdd_for(disp))?;
        }
        Ok(acc)
    }

    /// Extracts one concrete [`Flow`] witness for `disposition`, if satisfiable.
    pub fn witness_for(&self, arena: &BddArena, disposition: FlowDisposition) -> Option<Flow> {
        let bdd = self.bdd_for(disposition);
        HeaderSpace::sat_flow(arena, bdd)
    }

    /// Extracts one concrete [`FlowWitness`] (`Flow` + [`crate::linux_tc::PacketMeta`])
    /// witness for `disposition`, if satisfiable.
    pub fn witness_with_meta_for(
        &self,
        arena: &BddArena,
        disposition: FlowDisposition,
    ) -> Option<FlowWitness> {
        let bdd = self.bdd_for(disposition);
        HeaderSpace::sat_witness(arena, bdd)
    }

    /// Extracts a concrete [`Flow`] witness for `disposition` refined by ordered
    /// `preferences`, short-circuiting early once a single concrete packet is pinned (#7511).
    ///
    /// # Errors
    /// Returns [`BddLimitError`] if BDD conjunction exceeds `arena.max_nodes()`.
    pub fn witness_with_preferences(
        &self,
        arena: &mut BddArena,
        disposition: FlowDisposition,
        preferences: &[BddId],
    ) -> Result<Option<Flow>, BddLimitError> {
        let bdd = self.bdd_for(disposition);
        let (flow, _) = select_representative_flow(arena, bdd, preferences)?;
        Ok(flow)
    }

    /// Extracts one concrete [`Flow`] witness for every satisfiable disposition.
    pub fn witnesses(&self, arena: &BddArena) -> BTreeMap<FlowDisposition, Flow> {
        let mut out = BTreeMap::new();
        for (&disp, &bdd) in &self.disposition_bdds {
            if let Some(flow) = HeaderSpace::sat_flow(arena, bdd) {
                out.insert(disp, flow);
            }
        }
        out
    }

    /// Extracts one concrete [`FlowWitness`] (`Flow` + [`crate::linux_tc::PacketMeta`])
    /// for every satisfiable disposition.
    pub fn witnesses_with_meta(&self, arena: &BddArena) -> BTreeMap<FlowDisposition, FlowWitness> {
        let mut out = BTreeMap::new();
        for (&disp, &bdd) in &self.disposition_bdds {
            if let Some(witness) = HeaderSpace::sat_witness(arena, bdd) {
                out.insert(disp, witness);
            }
        }
        out
    }

    fn collect_roots(&self, roots: &mut Vec<BddId>) {
        roots.extend(self.disposition_bdds.values().copied());
    }

    fn record(
        &mut self,
        arena: &mut BddArena,
        disposition: FlowDisposition,
        flows: BddId,
    ) -> Result<(), BddLimitError> {
        if flows.is_false() || (self.only_loops && disposition != FlowDisposition::Loop) {
            return Ok(());
        }
        let prev = self.bdd_for(disposition);
        let merged = arena.or(prev, flows)?;
        if !merged.is_false() {
            self.disposition_bdds.insert(disposition, merged);
        }
        Ok(())
    }
}

mod bidirectional;
mod diff;
mod reachability;
#[cfg(test)]
mod tests;

use bidirectional::{BidirForwardTracker, BidirReverseTracker};
pub use bidirectional::{
    BidirectionalDisposition, FirewallHaKey, SymbolicBidirectionalResult,
    SymbolicFirewallSessionState, SymbolicSessionKey,
};
pub(crate) use diff::check_provably_loop_free_v4;
pub use diff::{
    DifferentialReachabilityResult, DispositionDiff, PathConstraints, is_singleton_flow,
    select_representative_flow,
};
use diff::{
    SymbolicFamily, dst_ipv4_prefix, dst_ipv6_prefix, get_or_compile_relative,
    precompile_seed_acls_and_zones,
};

/// Symbolic all-packets reachability engine over a [`Dataplane`].
#[derive(Debug, Clone, Copy)]
pub struct SymbolicReachabilityEngine<'a> {
    dataplane: &'a Dataplane,
    max_hops: usize,
    ignore_filters: bool,
    urpf: Option<&'a UrpfConfig>,
    interface_filter_ctx: Option<&'a InterfaceFilterContext>,
    path_constraints: Option<&'a PathConstraints>,
    fail_nodes: Option<&'a BTreeSet<String>>,
    fail_edges: Option<&'a BTreeSet<(String, String)>>,
    bdd_seed: Option<&'a SymbolicBddSeed>,
}

impl<'a> SymbolicReachabilityEngine<'a> {
    /// Creates a new [`SymbolicReachabilityEngine`] using [`MAX_TRACEROUTE_HOPS`].
    pub const fn new(dataplane: &'a Dataplane) -> Self {
        Self {
            dataplane,
            max_hops: MAX_TRACEROUTE_HOPS,
            ignore_filters: false,
            urpf: None,
            interface_filter_ctx: None,
            path_constraints: None,
            fail_nodes: None,
            fail_edges: None,
            bdd_seed: None,
        }
    }

    /// Attaches a precompiled immutable [`SymbolicBddSeed`] whose shared FIB, ACL, and
    /// zone-policy BDDs are reused when the passed [`BddArena`] was initialized from
    /// `seed.bdd_seed()`.
    #[must_use]
    pub const fn with_bdd_seed(mut self, seed: &'a SymbolicBddSeed) -> Self {
        self.bdd_seed = Some(seed);
        self
    }

    /// Precompiles shared [`RelativeVrfFib`] partitions, common interface ACLs, and
    /// security-zone policies for `dataplane` into an immutable [`SymbolicBddSeed`]
    /// suitable for sharing across parallel worker threads.
    ///
    /// # Errors
    /// Returns [`BddLimitError`] if precompilation exceeds `max_bdd_nodes`.
    pub fn compile_bdd_seed(
        dataplane: &Dataplane,
        max_bdd_nodes: usize,
    ) -> Result<SymbolicBddSeed, BddLimitError> {
        let mut arena = BddArena::with_max_nodes(max_bdd_nodes);
        let mut caches = SymbolicCaches::with_interner(
            &mut arena,
            BddId::TRUE,
            dataplane.interner(),
            None,
            None,
        )?;

        // 1. Precompile shared RelativeVrfFib partitions for already-compiled FIBs.
        let mut fib_err: Option<BddLimitError> = None;
        dataplane.for_each_compiled_fib(|fib| {
            if fib_err.is_some() {
                return;
            }
            if Arc::strong_count(fib.relative_fib()) > 1 {
                if fib.relative_fib().v4_entry_count() > 0
                    && let Err(e) =
                        get_or_compile_relative::<Ipv4>(&mut arena, fib.relative_fib(), &mut caches)
                {
                    fib_err = Some(e);
                    return;
                }
                if fib.relative_fib().v6_entry_count() > 0
                    && let Err(e) =
                        get_or_compile_relative::<Ipv6>(&mut arena, fib.relative_fib(), &mut caches)
                {
                    fib_err = Some(e);
                }
            }
        });
        if let Some(e) = fib_err {
            return Err(e);
        }

        // 2. Precompile common interface ACLs (<= 64 expanded lines, no interface_match)
        //    and security-zone policies across snapshot devices.
        precompile_seed_acls_and_zones(dataplane, &mut arena, &mut caches)?;

        let bdd_seed = Arc::new(arena.into_seed());
        Ok(SymbolicBddSeed {
            bdd_seed,
            ipv4_only: caches.ipv4_only,
            ipv6_only: caches.ipv6_only,
            v4_relative_fib: caches.v4.relative_fib,
            v6_relative_fib: caches.v6.relative_fib,
            acls: caches.acls,
            zone_indices: caches.zone_indices,
            zone_bdd_caches: caches.zone_bdd_caches,
        })
    }

    /// Applies an ephemeral node and `(node, interface)` failure mask during symbolic reachability.
    #[must_use]
    pub const fn with_failure_mask(
        mut self,
        fail_nodes: &'a BTreeSet<String>,
        fail_edges: &'a BTreeSet<(String, String)>,
    ) -> Self {
        self.fail_nodes = Some(fail_nodes);
        self.fail_edges = Some(fail_edges);
        self
    }

    /// Overrides the maximum hop cap per symbolic path.
    #[must_use]
    pub const fn with_max_hops(mut self, max_hops: usize) -> Self {
        self.max_hops = max_hops;
        self
    }

    /// Configures whether configured ACLs and zone policies are bypassed during
    /// symbolic reachability (#7884).
    #[must_use]
    pub const fn with_ignore_filters(mut self, ignore_filters: bool) -> Self {
        self.ignore_filters = ignore_filters;
        self
    }

    /// Enables symbolic Unicast Reverse Path Forwarding (uRPF) checks using `urpf` (#8078).
    #[must_use]
    pub const fn with_urpf(mut self, urpf: &'a UrpfConfig) -> Self {
        self.urpf = Some(urpf);
        self
    }

    /// Attaches Junos `from interface` / `from interface-group` filter match context (#6186).
    #[must_use]
    pub const fn with_interface_filter_context(mut self, ctx: &'a InterfaceFilterContext) -> Self {
        self.interface_filter_ctx = Some(ctx);
        self
    }

    /// Attaches required / forbidden transit-node [`PathConstraints`] (#5233).
    #[must_use]
    pub const fn with_path_constraints(mut self, constraints: &'a PathConstraints) -> Self {
        self.path_constraints = Some(constraints);
        self
    }
}
