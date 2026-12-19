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
use rustc_hash::FxHashMap;

use crate::Dataplane;
use crate::acl::{
    CompiledAcl, compile_acl_to_bdds, compile_acl_to_bdds_with_config_for_interface,
    compile_ipv6_acl_to_bdds, compile_ipv6_acl_to_bdds_with_config_for_interface,
    encode_ipv4_acl_line, encode_ipv6_acl_line,
};
use crate::bdd::{BddArena, BddId, BddLimitError};
use crate::fib::{FibAction, PrefixTrie, RelativeVrfFib, VrfFib};
use crate::firewall::{ZonePolicyBddCache, ZonePolicyIndex, resolve_local_accept_zone};
use crate::header_space::{
    Flow, HEADER_VAR_COUNT, HeaderSpace, Ipv4Prefix as HsIpv4Prefix, Ipv6Prefix as HsIpv6Prefix,
    VAR_DSCP_BASE, VAR_DST_IP_BASE, VAR_DST_PORT_BASE, VAR_IP_PROTOCOL_BASE, VAR_IP_VERSION,
    VAR_SRC_IP_BASE, VAR_SRC_PORT_BASE,
};
use crate::ip_family::{IpFamily, Ipv4, Ipv6};
use crate::load_balancer::{partition_symbolic_lb, symbolic_lb_pullback};
use crate::nat_pbr::{
    NatRuleCacheKey, PbrEntryCacheKey, ResolvedPbrAction, SymbolicAnyNatMatch,
    expand_ipv6_object_groups_cow, expand_object_groups_cow, partition_symbolic_nat_all_cached,
    partition_symbolic_pbr_cached, symbolic_preimage_ipv4, symbolic_preimage_ipv6,
    symbolic_rewrite_ipv4, symbolic_rewrite_ipv6,
};
use crate::nfv_sdwan::apply_symbolic_inline_nfv_chain;
use crate::traceroute::{
    FlowDisposition, MAX_TRACEROUTE_HOPS, StartLocation, StaticArpResolution, UrpfConfig, UrpfMode,
    find_junos_protect_re_iface, local_proxy_arp_edges, lookup_interface_vrf, lookup_ipv4_acl,
    lookup_ipv6_acl, resolve_effective_urpf, resolve_start_location, resolve_static_arp_target,
    urpf_actions_pass,
};

type VisitKey = (String, String, Option<String>);
type VrfKey = (String, String);
type AclCacheKey = (String, String, String, bool, bool);
type UrpfCacheKey = (String, String, String, UrpfMode, bool);
type FibPartition = Arc<(Vec<(FibAction, BddId)>, BddId)>;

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
    visited: &'a mut Vec<VisitKey>,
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
}

const CONSTRAINED_LINEAR_THRESHOLD: usize = 128;
const GC_MIN_LIVE_NODES: usize = 65_536;

#[derive(Clone)]
enum ConstrainedFibPlan {
    Uniform(Arc<[FibAction]>),
    Partition(FibPartition),
    FallbackFull,
}

struct RelativeFibBddPartition<F: IpFamily> {
    by_action_set: Vec<(u32, BddId)>,
    no_route: BddId,
    sorted_entries: Vec<(F::Bits, u8, u32)>,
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
    fn merge_sub<'a>(
        &mut self,
        arena: &mut BddArena,
        depth: usize,
        max_hops: usize,
        sub_max_rel_depth: usize,
        hit_depth_cap: bool,
        hit_outer_ancestor: bool,
        touched: impl IntoIterator<Item = (&'a VrfKey, BddId)>,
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
            self.record_touched_vrf(arena, tk.clone(), tbdd)?;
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
    zone_indices: FxHashMap<String, ZonePolicyIndex>,
    zone_bdd_caches: FxHashMap<String, ZonePolicyBddCache>,
    urpf_permits: FxHashMap<UrpfCacheKey, BddId>,
    transited_nodes: BTreeSet<String>,
    owned_dst_by_iface: FxHashMap<(String, String, bool), BddId>,
    v4: FamilyCaches<Ipv4>,
    v6: FamilyCaches<Ipv6>,
    exact_vrf_summaries: FxHashMap<(VrfKey, BddId), Arc<VrfSummary>>,
    tracker: Option<SummaryTracker>,
    only_loops: bool,
    active_hop_dnat: Option<SymbolicAnyNatMatch>,
}

impl SymbolicCaches {
    fn new(arena: &mut BddArena, query_constraint: BddId) -> Result<Self, BddLimitError> {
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
            tracker: None,
            only_loops: false,
            active_hop_dnat: None,
        })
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
        node: &str,
        vrf: &str,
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
        t.record_touched_vrf(arena, (node.to_string(), vrf.to_string()), flows)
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
            };
            roots.push(matched);
            roots.push(transformed);
        }
        for ((_, domain), summary) in &self.exact_vrf_summaries {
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
        let cache_key = (node.to_string(), iface_name.to_string(), F::IS_V6);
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

/// Per-disposition gained/lost header-space BDDs between two snapshots.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DispositionDiff {
    /// Flows achieving this disposition in the candidate snapshot but not the reference snapshot.
    pub gained: BddId,
    /// Flows achieving this disposition in the reference snapshot but not the candidate snapshot.
    pub lost: BddId,
}

impl DispositionDiff {
    /// Returns `true` if both `gained` and `lost` are empty (`FALSE`).
    pub const fn is_empty(self) -> bool {
        self.gained.is_false() && self.lost.is_false()
    }
}

/// Result of comparing symbolic reachability across a reference and a candidate [`Dataplane`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DifferentialReachabilityResult {
    /// Flows reachable (matching `target_dispositions`) in candidate but not in reference.
    pub increased_reachability: BddId,
    /// Flows reachable (matching `target_dispositions`) in reference but not in candidate.
    pub decreased_reachability: BddId,
    /// Per-disposition gained/lost BDDs for every disposition that changed.
    pub per_disposition_diffs: BTreeMap<FlowDisposition, DispositionDiff>,
}

impl DifferentialReachabilityResult {
    /// Returns `true` if reachability changed for any target disposition or individual disposition.
    pub fn has_differences(&self) -> bool {
        !self.increased_reachability.is_false()
            || !self.decreased_reachability.is_false()
            || !self.per_disposition_diffs.is_empty()
    }

    /// Extracts a concrete [`Flow`] witness for newly reachable traffic, if any.
    pub fn increased_witness(&self, arena: &BddArena) -> Option<Flow> {
        HeaderSpace::sat_flow(arena, self.increased_reachability)
    }

    /// Extracts a concrete [`Flow`] witness for newly unreachable traffic, if any.
    pub fn decreased_witness(&self, arena: &BddArena) -> Option<Flow> {
        HeaderSpace::sat_flow(arena, self.decreased_reachability)
    }
}

/// Path transit constraints for [`SymbolicReachabilityEngine`] (#5233).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PathConstraints {
    /// Nodes that every valid path MUST transit (enter via an interface and forward out).
    pub required_transit_nodes: BTreeSet<String>,
    /// Nodes that valid paths MUST NOT transit.
    pub forbidden_transit_nodes: BTreeSet<String>,
}

impl PathConstraints {
    /// Creates an empty (unconstrained) [`PathConstraints`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a required transit node (#5233).
    #[must_use]
    pub fn with_required_transit_node(mut self, node: impl Into<String>) -> Self {
        self.required_transit_nodes.insert(node.into());
        self
    }

    /// Adds multiple required transit nodes (#5233).
    #[must_use]
    pub fn with_required_transit_nodes<I, S>(mut self, nodes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.required_transit_nodes
            .extend(nodes.into_iter().map(Into::into));
        self
    }

    /// Adds a forbidden transit node.
    #[must_use]
    pub fn with_forbidden_transit_node(mut self, node: impl Into<String>) -> Self {
        self.forbidden_transit_nodes.insert(node.into());
        self
    }

    /// Returns `true` if no required or forbidden transit nodes are configured.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.required_transit_nodes.is_empty() && self.forbidden_transit_nodes.is_empty()
    }
}

/// Returns `true` if `bdd` represents a single concrete IPv4 or IPv6 [`Flow`]
/// (fixing all active header-space variables for its IP version) (#7511).
#[must_use]
pub fn is_singleton_flow(arena: &BddArena, bdd: BddId) -> bool {
    if bdd.is_false() {
        return false;
    }
    let Some((root_var, root_low, root_high)) = arena.node(bdd) else {
        return false;
    };
    if root_var != VAR_IP_VERSION {
        return false;
    }
    let (is_v6, mut curr) = if root_low.is_false() && !root_high.is_false() {
        (true, root_high)
    } else if root_high.is_false() && !root_low.is_false() {
        (false, root_low)
    } else {
        return false;
    };

    // Core header vars live in `0..VAR_DSCP_BASE` (321 vars):
    // IPv6 uses 320 core field vars (`1..321`); IPv4 uses 128 core field vars.
    let expected_core: u16 = if is_v6 { VAR_DSCP_BASE - 1 } else { 128 };
    let mut fixed = 0u16;
    while let Some((var, low, high)) = arena.node(curr) {
        if var >= HEADER_VAR_COUNT {
            return false;
        }
        if var >= VAR_DSCP_BASE {
            return arena.is_sat(curr) && fixed == expected_core;
        }
        if !is_v6 && !is_ipv4_active_header_var(var) {
            return false;
        }
        if low.is_false() && !high.is_false() {
            fixed += 1;
            curr = high;
        } else if high.is_false() && !low.is_false() {
            fixed += 1;
            curr = low;
        } else {
            return false;
        }
    }
    curr.is_true() && fixed == expected_core
}

const fn is_ipv4_active_header_var(var: u16) -> bool {
    let in_dst_v4 = var >= VAR_DST_IP_BASE && var < VAR_DST_IP_BASE + 32;
    let in_proto_dport = var >= VAR_IP_PROTOCOL_BASE && var < VAR_SRC_IP_BASE;
    let in_src_v4 = var >= VAR_SRC_IP_BASE && var < VAR_SRC_IP_BASE + 32;
    let in_tail = var >= VAR_SRC_PORT_BASE && var < VAR_DSCP_BASE;
    in_dst_v4 || in_proto_dport || in_src_v4 || in_tail
}

/// Applies ordered `preferences` to `bdd` and extracts a representative [`Flow`],
/// short-circuiting early as soon as `bdd` is narrowed to a single concrete packet
/// (avoiding redundant BDD conjunctions on remaining preferences) (#7511).
///
/// Returns `(representative_flow, preferences_evaluated)`.
///
/// # Errors
/// Returns [`BddLimitError`] if BDD conjunction exceeds `arena.max_nodes()`.
pub fn select_representative_flow(
    arena: &mut BddArena,
    bdd: BddId,
    preferences: &[BddId],
) -> Result<(Option<Flow>, usize), BddLimitError> {
    let (refined, evaluated) =
        arena.apply_ordered_preferences_until(bdd, preferences, is_singleton_flow)?;
    Ok((HeaderSpace::sat_flow(arena, refined), evaluated))
}

/// Symbolic all-packets reachability engine over a [`Dataplane`].
#[derive(Debug, Clone, Copy)]
pub struct SymbolicReachabilityEngine<'a> {
    dataplane: &'a Dataplane,
    max_hops: usize,
    ignore_filters: bool,
    urpf: Option<&'a UrpfConfig>,
    interface_filter_ctx: Option<&'a InterfaceFilterContext>,
    path_constraints: Option<&'a PathConstraints>,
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
        }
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

    /// Computes all-packets reachability from `start` restricted to `header_constraint`.
    ///
    /// # Errors
    /// Returns [`BddLimitError`] if BDD allocation exceeds `arena.max_nodes()`.
    pub fn reachability(
        &self,
        arena: &mut BddArena,
        start: &StartLocation,
        header_constraint: BddId,
    ) -> Result<ReachabilityResult, BddLimitError> {
        if header_constraint.is_false() {
            return Ok(ReachabilityResult::default());
        }
        let mut caches = SymbolicCaches::new(arena, header_constraint)?;
        self.reachability_with_caches(arena, start, header_constraint, &mut caches)
    }

    /// Computes all-packets reachability across multiple `starts` in a single pass,
    /// sharing compiled ACL, security-zone, and FIB prefix BDD caches across all origins.
    ///
    /// # Errors
    /// Returns [`BddLimitError`] if BDD allocation exceeds `arena.max_nodes()`.
    pub fn reachability_many(
        &self,
        arena: &mut BddArena,
        starts: &[StartLocation],
        header_constraint: BddId,
    ) -> Result<Vec<ReachabilityResult>, BddLimitError> {
        self.run_many_starts(
            arena,
            starts,
            header_constraint,
            false,
            ReachabilityResult::default,
            |res| res,
            ReachabilityResult::collect_roots,
        )
    }

    /// Computes the [`FlowDisposition::Loop`] header-space BDD for each start in `starts`,
    /// eliding non-loop disposition unions/NAT preimages and memoizing loop-free VRF subtrees.
    ///
    /// # Errors
    /// Returns [`BddLimitError`] if BDD allocation exceeds `arena.max_nodes()`.
    pub fn loop_flows_many(
        &self,
        arena: &mut BddArena,
        starts: &[StartLocation],
        header_constraint: BddId,
    ) -> Result<Vec<BddId>, BddLimitError> {
        self.run_many_starts(
            arena,
            starts,
            header_constraint,
            true,
            || BddId::FALSE,
            |res| res.bdd_for(FlowDisposition::Loop),
            |&id, roots| roots.push(id),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn run_many_starts<T>(
        &self,
        arena: &mut BddArena,
        starts: &[StartLocation],
        header_constraint: BddId,
        only_loops: bool,
        empty_item: impl Fn() -> T,
        extract: impl Fn(ReachabilityResult) -> T,
        collect_item_roots: impl Fn(&T, &mut Vec<BddId>),
    ) -> Result<Vec<T>, BddLimitError> {
        if starts.is_empty() {
            return Ok(Vec::new());
        }
        if header_constraint.is_false() {
            return Ok((0..starts.len()).map(|_| empty_item()).collect());
        }
        let pinned_prefix = arena.allocated_slots();
        let mut caches = SymbolicCaches::new(arena, header_constraint)?;
        caches.is_multi_start = starts.len() > 1;
        caches.only_loops = only_loops;
        let mut gc_threshold = arena.node_count().saturating_mul(2).max(GC_MIN_LIVE_NODES);
        let mut out = Vec::with_capacity(starts.len());
        for start in starts {
            let res =
                self.reachability_with_caches(arena, start, header_constraint, &mut caches)?;
            out.push(extract(res));
            if arena.node_count() >= gc_threshold {
                let mut roots = vec![header_constraint];
                caches.collect_roots(&mut roots);
                for item in &out {
                    collect_item_roots(item, &mut roots);
                }
                arena.collect_garbage_since(pinned_prefix, &roots);
                gc_threshold = arena.node_count().saturating_mul(2).max(GC_MIN_LIVE_NODES);
            }
        }
        Ok(out)
    }

    fn reachability_with_caches(
        &self,
        arena: &mut BddArena,
        start: &StartLocation,
        header_constraint: BddId,
        caches: &mut SymbolicCaches,
    ) -> Result<ReachabilityResult, BddLimitError> {
        let mut result = ReachabilityResult::with_only_loops(caches.only_loops);
        if header_constraint.is_false() {
            return Ok(result);
        }

        let Some((node, vrf, ingress_iface)) = resolve_start_location(self.dataplane, start) else {
            result.record(arena, FlowDisposition::InsufficientInfo, header_constraint)?;
            return Ok(result);
        };

        let mut visited = Vec::with_capacity(8);
        let loc = HopLoc {
            node: &node,
            vrf: &vrf,
            ingress_iface: ingress_iface.as_deref(),
            depth: 0,
        };
        let mut ctx = PropCtx {
            arena,
            visited: &mut visited,
            caches,
            result: &mut result,
        };
        self.propagate(loc, header_constraint, &mut ctx)?;
        Ok(result)
    }

    /// Computes two-snapshot differential reachability between `reference` and `candidate`.
    ///
    /// Both snapshots are evaluated in the same `arena` so their header-space BDDs can be
    /// subtracted directly.
    ///
    /// # Errors
    /// Returns [`BddLimitError`] if BDD allocation exceeds `arena.max_nodes()`.
    pub fn differential_reachability(
        arena: &mut BddArena,
        reference: &Dataplane,
        candidate: &Dataplane,
        start: &StartLocation,
        header_constraint: BddId,
        target_dispositions: &[FlowDisposition],
    ) -> Result<DifferentialReachabilityResult, BddLimitError> {
        let ref_res = SymbolicReachabilityEngine::new(reference).reachability(
            arena,
            start,
            header_constraint,
        )?;
        let cand_res = SymbolicReachabilityEngine::new(candidate).reachability(
            arena,
            start,
            header_constraint,
        )?;

        let ref_target = ref_res.union_for(arena, target_dispositions)?;
        let cand_target = cand_res.union_for(arena, target_dispositions)?;
        let increased_reachability = arena.diff(cand_target, ref_target)?;
        let decreased_reachability = arena.diff(ref_target, cand_target)?;

        let mut all_disps = BTreeSet::new();
        for &d in ref_res.dispositions().keys() {
            all_disps.insert(d);
        }
        for &d in cand_res.dispositions().keys() {
            all_disps.insert(d);
        }

        let mut per_disposition_diffs = BTreeMap::new();
        for disp in all_disps {
            let ref_bdd = ref_res.bdd_for(disp);
            let cand_bdd = cand_res.bdd_for(disp);
            let diff = DispositionDiff {
                gained: arena.diff(cand_bdd, ref_bdd)?,
                lost: arena.diff(ref_bdd, cand_bdd)?,
            };
            if !diff.is_empty() {
                per_disposition_diffs.insert(disp, diff);
            }
        }

        Ok(DifferentialReachabilityResult {
            increased_reachability,
            decreased_reachability,
            per_disposition_diffs,
        })
    }

    fn record_terminal(
        &self,
        ctx: &mut PropCtx<'_>,
        disposition: FlowDisposition,
        flows: BddId,
    ) -> Result<(), BddLimitError> {
        if flows.is_false() {
            return Ok(());
        }
        if ctx.caches.satisfies_path_constraints(self.path_constraints) {
            ctx.result.record(ctx.arena, disposition, flows)?;
        }
        Ok(())
    }

    fn apply_urpf(
        &self,
        loc: HopLoc<'_>,
        ingress_iface: &str,
        flows: BddId,
        ctx: &mut PropCtx<'_>,
    ) -> Result<(BddId, BddId), BddLimitError> {
        let (mode, allow_default) =
            resolve_effective_urpf(self.dataplane, self.urpf, loc.node, ingress_iface);
        if mode == UrpfMode::Disabled {
            return Ok((flows, BddId::FALSE));
        }
        let cache_key = (
            loc.node.to_string(),
            loc.vrf.to_string(),
            ingress_iface.to_string(),
            mode,
            allow_default,
        );
        let permit_bdd = if let Some(&cached) = ctx.caches.urpf_permits.get(&cache_key) {
            cached
        } else {
            let compiled = if let Some(fib) = self.dataplane.vrf_fib(loc.node, loc.vrf) {
                compile_urpf_permit_bdd(
                    ctx.arena,
                    fib,
                    ingress_iface,
                    mode,
                    allow_default,
                    ctx.caches.ipv4_only,
                    ctx.caches.ipv6_only,
                )?
            } else {
                BddId::FALSE
            };
            ctx.caches.urpf_permits.insert(cache_key, compiled);
            compiled
        };
        Ok((
            ctx.arena.and(flows, permit_bdd)?,
            ctx.arena.diff(flows, permit_bdd)?,
        ))
    }

    fn propagate(
        &self,
        loc: HopLoc<'_>,
        flows: BddId,
        ctx: &mut PropCtx<'_>,
    ) -> Result<(), BddLimitError> {
        if flows.is_false() {
            return Ok(());
        }

        ctx.caches.record_hop(
            ctx.arena,
            loc.node,
            loc.vrf,
            loc.depth,
            self.max_hops,
            flows,
        )?;

        let already_visited_pos = ctx.visited.iter().position(|(n, v, i)| {
            n == loc.node && v == loc.vrf && i.as_deref() == loc.ingress_iface
        });
        if let Some(pos) = already_visited_pos
            && let Some(t) = ctx.caches.tracker.as_mut()
            && pos < t.outer_visited_len
        {
            t.hit_outer_ancestor = true;
        }
        if loc.depth >= self.max_hops || already_visited_pos.is_some() {
            return self.record_terminal(ctx, FlowDisposition::Loop, flows);
        }

        let after_ingress = if let Some(iface) = loc.ingress_iface {
            let (urpf_ok, urpf_denied) = self.apply_urpf(loc, iface, flows, ctx)?;
            self.record_terminal(ctx, FlowDisposition::DeniedIn, urpf_denied)?;
            if urpf_ok.is_false() {
                return Ok(());
            }
            let (permitted, denied) =
                self.apply_interface_acl(loc.node, iface, true, urpf_ok, None, ctx)?;
            self.record_terminal(ctx, FlowDisposition::DeniedIn, denied)?;
            permitted
        } else {
            flows
        };

        if after_ingress.is_false() {
            return Ok(());
        }

        if let Some(device) = self.dataplane.snapshot().device(loc.node)
            && !device.neutral.nat_rules().is_empty()
        {
            let (dnat_matches, unmatched) = partition_symbolic_nat_all_cached(
                ctx.arena,
                loc.node,
                &device.neutral,
                loc.vrf,
                loc.ingress_iface,
                NatDirection::Destination,
                after_ingress,
                &mut ctx.caches.nat_rule_matches,
            )?;
            let prev_dnat = ctx.caches.active_hop_dnat;
            for m in dnat_matches {
                ctx.caches.active_hop_dnat = Some(m);
                let step_res =
                    ctx.with_nat_sub_result(|sub| self.route_after_dnat(loc, m.transformed(), sub));
                ctx.caches.active_hop_dnat = prev_dnat;
                let sub_result = step_res?;
                pullback_nat_result(ctx.arena, &m, &sub_result, ctx.result)?;
            }
            ctx.caches.active_hop_dnat = None;
            let unmatched_res = self.route_after_dnat(loc, unmatched, ctx);
            ctx.caches.active_hop_dnat = prev_dnat;
            return unmatched_res;
        }

        let prev_dnat = ctx.caches.active_hop_dnat.take();
        let plain_res = self.route_after_dnat(loc, after_ingress, ctx);
        ctx.caches.active_hop_dnat = prev_dnat;
        plain_res
    }

    fn route_after_dnat(
        &self,
        loc: HopLoc<'_>,
        flows: BddId,
        ctx: &mut PropCtx<'_>,
    ) -> Result<(), BddLimitError> {
        if flows.is_false() {
            return Ok(());
        }

        ctx.visited.push((
            loc.node.to_string(),
            loc.vrf.to_string(),
            loc.ingress_iface.map(ToString::to_string),
        ));

        let fib_flows = if let Some(iface) = loc.ingress_iface {
            let (pbr_actions, to_fib) = partition_symbolic_pbr_cached(
                ctx.arena,
                self.dataplane,
                loc.node,
                loc.vrf,
                iface,
                flows,
                &mut ctx.caches.pbr_entry_matches,
            )?;
            for (pbr_action, pbr_flows) in pbr_actions {
                let (v4_pbr, v6_pbr) = split_ipv4_ipv6(
                    ctx.arena,
                    pbr_flows,
                    ctx.caches.ipv4_only,
                    ctx.caches.ipv6_only,
                )?;
                match pbr_action {
                    ResolvedPbrAction::Drop => {
                        self.record_terminal(ctx, FlowDisposition::NullRouted, pbr_flows)?;
                    }
                    ResolvedPbrAction::NextVrf(next_vrf) => {
                        let next_loc = HopLoc {
                            vrf: &next_vrf,
                            ingress_iface: None,
                            depth: loc.depth + 1,
                            ..loc
                        };
                        self.propagate(next_loc, pbr_flows, ctx)?;
                    }
                    ResolvedPbrAction::Forward(actions) => {
                        for action in &actions {
                            for (fam_flows, is_v6) in [(v4_pbr, false), (v6_pbr, true)] {
                                if !fam_flows.is_false() {
                                    self.execute_symbolic_action(
                                        loc, action, fam_flows, is_v6, ctx,
                                    )?;
                                }
                            }
                        }
                    }
                }
            }
            to_fib
        } else {
            flows
        };

        if fib_flows.is_false() {
            ctx.visited.pop();
            return Ok(());
        }

        let step_res = self.route_vrf_fib_stage(loc, fib_flows, ctx);
        ctx.visited.pop();
        step_res
    }

    fn route_vrf_fib_stage(
        &self,
        loc: HopLoc<'_>,
        fib_flows: BddId,
        ctx: &mut PropCtx<'_>,
    ) -> Result<(), BddLimitError> {
        let no_path_constraints = self.path_constraints.is_none_or(PathConstraints::is_empty);
        let memo_eligible = no_path_constraints
            && (loc.depth >= 1 || ctx.caches.is_multi_start)
            && self.dataplane.snapshot().device(loc.node).is_none_or(|d| {
                d.neutral.security_zones().is_none_or(BTreeMap::is_empty)
                    && d.neutral.zone_policies().is_empty()
                    && d.neutral.nat_rules().is_empty()
                    && d.neutral.virtual_servers().is_none_or(BTreeMap::is_empty)
                    && d.neutral.interfaces.values().all(|i| !i.local_proxy_arp())
                    && d.neutral
                        .ipv4_acls_or_empty()
                        .values()
                        .all(|a| a.lines.iter().all(|l| l.interface_match.is_none()))
                    && d.neutral
                        .ipv6_acls_or_empty()
                        .values()
                        .all(|a| a.lines.iter().all(|l| l.interface_match.is_none()))
            });

        if memo_eligible {
            let exact_key = ((loc.node.to_string(), loc.vrf.to_string()), fib_flows);
            if let Some(summary) = ctx.caches.exact_vrf_summaries.get(&exact_key).cloned()
                && Self::can_apply_vrf_summary(&summary, loc.depth, fib_flows, self.max_hops, ctx)?
            {
                return Self::apply_vrf_summary(&summary, loc.depth, self.max_hops, ctx);
            }

            // Record exact `(vrf_key, fib_flows)` summary in-place with zero extra traversal.
            let outer_tracker = ctx.caches.tracker.take();
            ctx.caches.tracker = Some(SummaryTracker::new(loc.depth, ctx.visited.len()));
            let mut sub_result = ReachabilityResult::with_only_loops(ctx.caches.only_loops);
            let build_res = ctx.with_sub_result(&mut sub_result, |sub| {
                self.route_vrf_fib_stage_inner(loc, fib_flows, sub)
            });
            let finished_tracker = ctx.caches.tracker.take();
            ctx.caches.tracker = outer_tracker;
            build_res?;

            if let Some(tracker) = finished_tracker {
                if let Some(outer) = ctx.caches.tracker.as_mut() {
                    outer.merge_sub(
                        ctx.arena,
                        loc.depth,
                        self.max_hops,
                        tracker.max_rel_depth,
                        tracker.hit_depth_cap,
                        tracker.hit_outer_ancestor,
                        tracker.touched_vrfs.iter().map(|(k, &b)| (k, b)),
                    )?;
                }
                for (&disp, &disp_bdd) in sub_result.dispositions() {
                    ctx.result.record(ctx.arena, disp, disp_bdd)?;
                }
                if !tracker.hit_depth_cap && !tracker.hit_outer_ancestor {
                    let summary = Arc::new(VrfSummary {
                        result: sub_result,
                        max_rel_depth: tracker.max_rel_depth,
                        touched_vrfs: tracker.touched_vrfs.into_iter().collect(),
                    });
                    ctx.caches.exact_vrf_summaries.insert(exact_key, summary);
                }
            }
            return Ok(());
        }

        self.route_vrf_fib_stage_inner(loc, fib_flows, ctx)
    }

    fn can_apply_vrf_summary(
        summary: &VrfSummary,
        depth: usize,
        flows: BddId,
        max_hops: usize,
        ctx: &mut PropCtx<'_>,
    ) -> Result<bool, BddLimitError> {
        if depth + summary.max_rel_depth >= max_hops {
            return Ok(false);
        }
        for ((t_node, t_vrf), anc_bdd) in &summary.touched_vrfs {
            if ctx
                .visited
                .iter()
                .any(|(an, av, _)| an == t_node && av == t_vrf)
                && !ctx.arena.and(flows, *anc_bdd)?.is_false()
            {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn apply_vrf_summary(
        summary: &VrfSummary,
        depth: usize,
        max_hops: usize,
        ctx: &mut PropCtx<'_>,
    ) -> Result<(), BddLimitError> {
        if let Some(t) = ctx.caches.tracker.as_mut() {
            t.merge_sub(
                ctx.arena,
                depth,
                max_hops,
                summary.max_rel_depth,
                false,
                false,
                summary.touched_vrfs.iter().map(|(k, b)| (k, *b)),
            )?;
        }
        for (&disp, &disp_bdd) in summary.result.dispositions() {
            ctx.result.record(ctx.arena, disp, disp_bdd)?;
        }
        Ok(())
    }

    fn route_vrf_fib_stage_inner(
        &self,
        loc: HopLoc<'_>,
        fib_flows: BddId,
        ctx: &mut PropCtx<'_>,
    ) -> Result<(), BddLimitError> {
        let after_lb = if self
            .dataplane
            .snapshot()
            .device(loc.node)
            .is_some_and(|d| !d.neutral.virtual_servers().is_none_or(BTreeMap::is_empty))
        {
            self.apply_symbolic_lb(loc, fib_flows, ctx)?
        } else {
            fib_flows
        };
        if after_lb.is_false() {
            return Ok(());
        }

        let Some(fib) = self.dataplane.vrf_fib(loc.node, loc.vrf) else {
            return self.record_terminal(ctx, FlowDisposition::NoRoute, after_lb);
        };

        let (v4_flows, v6_flows) = split_ipv4_ipv6(
            ctx.arena,
            after_lb,
            ctx.caches.ipv4_only,
            ctx.caches.ipv6_only,
        )?;

        if !v4_flows.is_false() {
            self.route_fib_family::<Ipv4>(loc, fib, v4_flows, ctx)?;
        }
        if !v6_flows.is_false() {
            self.route_fib_family::<Ipv6>(loc, fib, v6_flows, ctx)?;
        }

        Ok(())
    }

    fn apply_symbolic_lb(
        &self,
        loc: HopLoc<'_>,
        flows: BddId,
        ctx: &mut PropCtx<'_>,
    ) -> Result<BddId, BddLimitError> {
        let lb_part = partition_symbolic_lb(ctx.arena, self.dataplane, loc.node, loc.vrf, flows)?;
        self.record_terminal(ctx, FlowDisposition::DeniedIn, lb_part.denied_in)?;
        self.record_terminal(ctx, FlowDisposition::NoRoute, lb_part.no_route)?;
        for branch in &lb_part.branches {
            let Some(action) = &branch.fib_action else {
                self.record_terminal(ctx, FlowDisposition::NoRoute, branch.matched)?;
                continue;
            };
            let sub_result = ctx.with_nat_sub_result(|sub| {
                self.execute_symbolic_action(
                    loc,
                    action,
                    branch.transformed,
                    branch.member_ip.is_ipv6(),
                    sub,
                )
            })?;
            for (&disp, &post_bdd) in sub_result.dispositions() {
                let pre_bdd = symbolic_lb_pullback(ctx.arena, branch, post_bdd)?;
                ctx.result.record(ctx.arena, disp, pre_bdd)?;
            }
        }
        Ok(lb_part.unmatched)
    }

    fn route_fib_family<F: SymbolicFamily>(
        &self,
        loc: HopLoc<'_>,
        fib: &VrfFib,
        remaining: BddId,
        ctx: &mut PropCtx<'_>,
    ) -> Result<(), BddLimitError> {
        let key = (loc.node.to_string(), loc.vrf.to_string());

        if let Some(query_prefix) = F::dst_prefix_from_bdd(ctx.arena, remaining) {
            if F::prefix_len(query_prefix) == F::BITS {
                return self.execute_uniform_fib_actions(
                    loc,
                    fib.lookup(F::wrap_addr(F::prefix_addr(query_prefix))),
                    remaining,
                    F::IS_V6,
                    ctx,
                );
            }
            if !F::family_caches(ctx.caches).fib.contains_key(&key) {
                let plan_key = (key.clone(), query_prefix);
                let plan = if let Some(cached) =
                    F::family_caches(ctx.caches).constrained_fib.get(&plan_key)
                {
                    cached.clone()
                } else {
                    let built = F::build_constrained_plan(ctx.arena, fib, query_prefix)?;
                    F::family_caches(ctx.caches)
                        .constrained_fib
                        .insert(plan_key, built.clone());
                    built
                };
                match plan {
                    ConstrainedFibPlan::Uniform(actions) => {
                        let slice = (!actions.is_empty()).then_some(actions.as_ref());
                        return self.execute_uniform_fib_actions(
                            loc,
                            slice,
                            remaining,
                            F::IS_V6,
                            ctx,
                        );
                    }
                    ConstrainedFibPlan::Partition(partition) => {
                        return self.execute_fib_partition(
                            loc,
                            &partition,
                            remaining,
                            F::IS_V6,
                            ctx,
                        );
                    }
                    ConstrainedFibPlan::FallbackFull => {}
                }
            }
        }

        let partition = if let Some(cached) = F::family_caches(ctx.caches).fib.get(&key) {
            Arc::clone(cached)
        } else {
            let built = if Arc::strong_count(fib.relative_fib()) > 1
                && F::relative_entry_count(fib.relative_fib()) > 0
            {
                compile_partition_from_shared_relative::<F>(ctx.arena, fib, ctx.caches)?
            } else {
                Arc::new(F::compile_full_bdd_partition(fib, ctx.arena)?)
            };
            F::family_caches(ctx.caches)
                .fib
                .insert(key, Arc::clone(&built));
            built
        };

        self.execute_fib_partition(loc, &partition, remaining, F::IS_V6, ctx)
    }

    fn execute_uniform_fib_actions(
        &self,
        loc: HopLoc<'_>,
        actions: Option<&[FibAction]>,
        remaining: BddId,
        is_v6: bool,
        ctx: &mut PropCtx<'_>,
    ) -> Result<(), BddLimitError> {
        let Some(actions) = actions.filter(|a| !a.is_empty()) else {
            return self.record_terminal(ctx, FlowDisposition::NoRoute, remaining);
        };
        for action in actions {
            self.execute_symbolic_action(loc, action, remaining, is_v6, ctx)?;
        }
        Ok(())
    }

    fn execute_fib_partition(
        &self,
        loc: HopLoc<'_>,
        partition: &FibPartition,
        remaining: BddId,
        is_v6: bool,
        ctx: &mut PropCtx<'_>,
    ) -> Result<(), BddLimitError> {
        let no_route = ctx.arena.and(remaining, partition.1)?;
        self.record_terminal(ctx, FlowDisposition::NoRoute, no_route)?;
        for (action, action_bdd) in &partition.0 {
            let grouped_flows = ctx.arena.and(remaining, *action_bdd)?;
            if !grouped_flows.is_false() {
                self.execute_symbolic_action(loc, action, grouped_flows, is_v6, ctx)?;
            }
        }
        Ok(())
    }

    fn execute_symbolic_action(
        &self,
        loc: HopLoc<'_>,
        action: &FibAction,
        flows: BddId,
        is_v6: bool,
        ctx: &mut PropCtx<'_>,
    ) -> Result<(), BddLimitError> {
        match action {
            FibAction::Accept => self.symbolic_accept(loc, flows, is_v6, ctx),
            FibAction::DropNullRoute => {
                self.record_terminal(ctx, FlowDisposition::NullRouted, flows)
            }
            FibAction::NextVrf(next_vrf) => self.propagate(
                HopLoc {
                    vrf: next_vrf,
                    ingress_iface: None,
                    depth: loc.depth + 1,
                    ..loc
                },
                flows,
                ctx,
            ),
            FibAction::DeliverToSubnet { iface } => {
                self.symbolic_deliver_to_subnet(loc, iface, flows, is_v6, ctx)
            }
            FibAction::Forward {
                egress_iface,
                arp_ip,
            } => self.symbolic_forward(loc, egress_iface, *arp_ip, flows, is_v6, ctx),
        }
    }

    fn with_egress_pipeline(
        &self,
        loc: HopLoc<'_>,
        egress_iface: &str,
        flows: BddId,
        ctx: &mut PropCtx<'_>,
        mut body: impl FnMut(BddId, &mut PropCtx<'_>) -> Result<(), BddLimitError>,
    ) -> Result<(), BddLimitError> {
        let (flows, zone_denied) = self.apply_zone_policy(loc, egress_iface, flows, ctx)?;
        self.record_terminal(ctx, FlowDisposition::DeniedOut, zone_denied)?;
        if flows.is_false() {
            return Ok(());
        }

        let is_transit = loc.ingress_iface.is_some();
        let mut run_after_snat = |sub_flows: BddId, sub_ctx: &mut PropCtx<'_>| {
            if sub_flows.is_false() {
                return Ok(());
            }
            let (egress_ok, denied) =
                self.apply_interface_acl(loc.node, egress_iface, false, sub_flows, None, sub_ctx)?;
            self.record_terminal(sub_ctx, FlowDisposition::DeniedOut, denied)?;
            if egress_ok.is_false() {
                return Ok(());
            }
            if is_transit
                && self
                    .path_constraints
                    .is_some_and(|pc| pc.forbidden_transit_nodes.contains(loc.node))
            {
                return Ok(());
            }
            let inserted_transit =
                is_transit && sub_ctx.caches.transited_nodes.insert(loc.node.to_string());
            let step_res = body(egress_ok, sub_ctx);
            if inserted_transit {
                sub_ctx.caches.transited_nodes.remove(loc.node);
            }
            step_res
        };

        if let Some(device) = self.dataplane.snapshot().device(loc.node)
            && !device.neutral.nat_rules().is_empty()
        {
            let (snat_matches, unmatched) = partition_symbolic_nat_all_cached(
                ctx.arena,
                loc.node,
                &device.neutral,
                loc.vrf,
                Some(egress_iface),
                NatDirection::Source,
                flows,
                &mut ctx.caches.nat_rule_matches,
            )?;
            for m in snat_matches {
                let sub_result =
                    ctx.with_nat_sub_result(|sub| run_after_snat(m.transformed(), sub))?;
                pullback_nat_result(ctx.arena, &m, &sub_result, ctx.result)?;
            }
            return run_after_snat(unmatched, ctx);
        }
        run_after_snat(flows, ctx)
    }

    fn propagate_to_matching_peers(
        &self,
        peers: &[&Layer3Edge],
        egress_ok: BddId,
        bounds: DstBounds,
        depth: usize,
        ctx: &mut PropCtx<'_>,
    ) -> Result<BddId, BddLimitError> {
        let mut any_peer_dst = BddId::FALSE;
        for peer in peers {
            if !bounds.contains(peer.ip2) {
                continue;
            }
            let peer_dst = ctx.caches.dst_host(ctx.arena, peer.ip2)?;
            any_peer_dst = ctx.arena.or(any_peer_dst, peer_dst)?;
            let to_peer = ctx.arena.and(egress_ok, peer_dst)?;
            if !to_peer.is_false() {
                self.propagate_across_edge(peer, to_peer, depth, ctx)?;
            }
        }
        ctx.arena.diff(egress_ok, any_peer_dst)
    }

    fn symbolic_deliver_to_subnet(
        &self,
        loc: HopLoc<'_>,
        iface: &str,
        flows: BddId,
        is_v6: bool,
        ctx: &mut PropCtx<'_>,
    ) -> Result<(), BddLimitError> {
        self.with_egress_pipeline(loc, iface, flows, ctx, |egress_ok, ctx| {
            let endpoint = NodeInterface::new(loc.node.to_string(), iface.to_string());
            let peers: Vec<&Layer3Edge> = self
                .dataplane
                .topology()
                .layer3
                .neighbors(&endpoint)
                .into_iter()
                .filter(|edge| edge.ip2.is_ipv6() == is_v6)
                .collect();
            let bounds = DstBounds::extract(ctx.arena, egress_ok, is_v6);

            let mut arp_failed =
                self.propagate_to_matching_peers(&peers, egress_ok, bounds, loc.depth, ctx)?;
            if arp_failed.is_false() {
                return Ok(());
            }
            arp_failed = self
                .apply_symbolic_static_and_proxy_arp(loc, iface, arp_failed, is_v6, bounds, ctx)?;
            if arp_failed.is_false() {
                return Ok(());
            }
            if let Some(is_owned) =
                exact_host_owned_check(ctx.arena, arp_failed, is_v6, ctx.caches, self.dataplane)
            {
                let disp = if is_owned {
                    FlowDisposition::NeighborUnreachable
                } else {
                    FlowDisposition::DeliveredToSubnet
                };
                return self.record_terminal(ctx, disp, arp_failed);
            }
            let owned_dst = ctx.caches.owned_dst_bdd_for_iface(
                ctx.arena,
                self.dataplane,
                loc.node,
                iface,
                is_v6,
            )?;
            let neighbor_unreachable = ctx.arena.and(arp_failed, owned_dst)?;
            let delivered = ctx.arena.diff(arp_failed, owned_dst)?;
            self.record_terminal(
                ctx,
                FlowDisposition::NeighborUnreachable,
                neighbor_unreachable,
            )?;
            self.record_terminal(ctx, FlowDisposition::DeliveredToSubnet, delivered)
        })
    }

    fn symbolic_forward(
        &self,
        loc: HopLoc<'_>,
        egress_iface: &str,
        arp_ip: Option<IpAddr>,
        flows: BddId,
        is_v6: bool,
        ctx: &mut PropCtx<'_>,
    ) -> Result<(), BddLimitError> {
        self.with_egress_pipeline(loc, egress_iface, flows, ctx, |egress_ok, ctx| {
            let endpoint = NodeInterface::new(loc.node.to_string(), egress_iface.to_string());
            let peer_is_v6 = arp_ip.map_or(is_v6, |ip| ip.is_ipv6());
            let peers: Vec<&Layer3Edge> = self
                .dataplane
                .topology()
                .layer3
                .neighbors(&endpoint)
                .into_iter()
                .filter(|edge| edge.ip2.is_ipv6() == peer_is_v6)
                .collect();

            if let Some(target_ip) = arp_ip {
                let matching: Vec<&Layer3Edge> = peers
                    .into_iter()
                    .filter(|edge| edge.ip2 == target_ip)
                    .collect();
                if matching.is_empty() {
                    return self.finish_forward_missing_l3_peer(
                        loc,
                        egress_iface,
                        target_ip,
                        egress_ok,
                        ctx,
                    );
                }
                for peer in matching {
                    self.propagate_across_edge(peer, egress_ok, loc.depth, ctx)?;
                }
                return Ok(());
            }

            // Interface-only static route: exact dst_ip peer matches first, remaining flows
            // go to all peers (if any) or ExitsNetwork (if no peers exist).
            let bounds = DstBounds::extract(ctx.arena, egress_ok, is_v6);
            let unmatched =
                self.propagate_to_matching_peers(&peers, egress_ok, bounds, loc.depth, ctx)?;
            if unmatched.is_false() {
                return Ok(());
            }
            if peers.is_empty() {
                return self.record_terminal(ctx, FlowDisposition::ExitsNetwork, unmatched);
            }
            for peer in peers {
                self.propagate_across_edge(peer, unmatched, loc.depth, ctx)?;
            }
            Ok(())
        })
    }

    fn propagate_across_edge(
        &self,
        peer: &Layer3Edge,
        flows: BddId,
        depth: usize,
        ctx: &mut PropCtx<'_>,
    ) -> Result<(), BddLimitError> {
        let forwarded = if peer.inline_nfv_chain.is_empty() {
            flows
        } else {
            let (permitted, denied) = apply_symbolic_inline_nfv_chain(
                ctx.arena,
                self.dataplane,
                &peer.inline_nfv_chain,
                flows,
            )?;
            self.record_terminal(ctx, FlowDisposition::DeniedIn, denied)?;
            permitted
        };
        if forwarded.is_false() {
            return Ok(());
        }
        let next_vrf =
            lookup_interface_vrf(self.dataplane, &peer.node2.node, &peer.node2.interface)
                .unwrap_or_else(|| peer.vrf.clone());
        let next_loc = HopLoc {
            node: &peer.node2.node,
            vrf: &next_vrf,
            ingress_iface: Some(&peer.node2.interface),
            depth: depth + 1,
        };
        self.propagate(next_loc, forwarded, ctx)
    }

    /// Evaluates Junos `lo0` / `lo0.<unit>` input firewall filter (protect-RE) for
    /// control-plane / device-destined traffic (`FibAction::Accept`) (#2764).
    fn symbolic_accept(
        &self,
        loc: HopLoc<'_>,
        flows: BddId,
        is_v6: bool,
        ctx: &mut PropCtx<'_>,
    ) -> Result<(), BddLimitError> {
        if self.ignore_filters {
            return self.record_terminal(ctx, FlowDisposition::Accepted, flows);
        }
        let (flows, zone_denied) = self.apply_accept_zone_policy(loc, flows, is_v6, ctx)?;
        self.record_terminal(ctx, FlowDisposition::DeniedIn, zone_denied)?;
        if flows.is_false() {
            return Ok(());
        }
        if let Some(lo_name) =
            find_junos_protect_re_iface(self.dataplane, loc.node, loc.vrf, loc.ingress_iface, is_v6)
        {
            let (permitted, denied) =
                self.apply_interface_acl(loc.node, lo_name, true, flows, loc.ingress_iface, ctx)?;
            self.record_terminal(ctx, FlowDisposition::DeniedIn, denied)?;
            return self.record_terminal(ctx, FlowDisposition::Accepted, permitted);
        }
        self.record_terminal(ctx, FlowDisposition::Accepted, flows)
    }

    fn apply_symbolic_static_and_proxy_arp(
        &self,
        loc: HopLoc<'_>,
        iface: &str,
        mut arp_failed: BddId,
        is_v6: bool,
        bounds: DstBounds,
        ctx: &mut PropCtx<'_>,
    ) -> Result<BddId, BddLimitError> {
        arp_failed =
            self.apply_symbolic_static_arp_entries(loc, iface, arp_failed, is_v6, bounds, ctx)?;
        if arp_failed.is_false() {
            return Ok(arp_failed);
        }
        let proxy_edges =
            local_proxy_arp_edges(self.dataplane, loc.node, iface, loc.ingress_iface, is_v6);
        if proxy_edges.is_empty() {
            return Ok(arp_failed);
        }
        let mut proxy_covered = BddId::FALSE;
        for (edge, peer_if) in proxy_edges {
            let mut subnet_bdd =
                encode_peer_interface_subnets(ctx.arena, ctx.caches, peer_if, is_v6)?;
            let self_dst = ctx.caches.dst_host(ctx.arena, edge.ip1)?;
            subnet_bdd = ctx.arena.diff(subnet_bdd, self_dst)?;
            let to_proxy = ctx.arena.and(arp_failed, subnet_bdd)?;
            if !to_proxy.is_false() {
                proxy_covered = ctx.arena.or(proxy_covered, subnet_bdd)?;
                self.propagate_across_edge(edge, to_proxy, loc.depth, ctx)?;
            }
        }
        ctx.arena.diff(arp_failed, proxy_covered)
    }

    fn apply_symbolic_static_arp_entries(
        &self,
        loc: HopLoc<'_>,
        iface: &str,
        mut arp_failed: BddId,
        is_v6: bool,
        bounds: DstBounds,
        ctx: &mut PropCtx<'_>,
    ) -> Result<BddId, BddLimitError> {
        let Some(iface_cfg) = self
            .dataplane
            .snapshot()
            .device(loc.node)
            .and_then(|d| d.neutral.interfaces.get(iface))
        else {
            return Ok(arp_failed);
        };
        let static_ips: Vec<IpAddr> = iface_cfg
            .static_arp_entries()
            .iter()
            .filter(|e| e.ip.is_ipv6() == is_v6)
            .map(|e| e.ip)
            .collect();
        for target_ip in static_ips {
            if !bounds.contains(target_ip) {
                continue;
            }
            let host_bdd = ctx.caches.dst_host(ctx.arena, target_ip)?;
            let matched = ctx.arena.and(arp_failed, host_bdd)?;
            if matched.is_false() {
                continue;
            }
            if let Some(arp_res) =
                resolve_static_arp_target(self.dataplane, loc.node, iface, target_ip)
            {
                arp_failed = ctx.arena.diff(arp_failed, host_bdd)?;
                self.dispatch_static_arp_resolution(loc.vrf, arp_res, matched, loc.depth, ctx)?;
            }
            if arp_failed.is_false() {
                break;
            }
        }
        Ok(arp_failed)
    }

    fn finish_forward_missing_l3_peer(
        &self,
        loc: HopLoc<'_>,
        egress_iface: &str,
        target_ip: IpAddr,
        egress_ok: BddId,
        ctx: &mut PropCtx<'_>,
    ) -> Result<(), BddLimitError> {
        if let Some(arp_res) =
            resolve_static_arp_target(self.dataplane, loc.node, egress_iface, target_ip)
        {
            return self
                .dispatch_static_arp_resolution(loc.vrf, arp_res, egress_ok, loc.depth, ctx);
        }
        self.record_terminal(ctx, FlowDisposition::NeighborUnreachable, egress_ok)
    }

    fn dispatch_static_arp_resolution(
        &self,
        vrf: &str,
        arp_res: StaticArpResolution,
        flows: BddId,
        depth: usize,
        ctx: &mut PropCtx<'_>,
    ) -> Result<(), BddLimitError> {
        match arp_res {
            StaticArpResolution::Peers {
                peers: arp_peers, ..
            } => {
                for peer_ep in arp_peers {
                    let next_vrf =
                        lookup_interface_vrf(self.dataplane, &peer_ep.node, &peer_ep.interface)
                            .unwrap_or_else(|| vrf.to_string());
                    let next_loc = HopLoc {
                        node: &peer_ep.node,
                        vrf: &next_vrf,
                        ingress_iface: Some(&peer_ep.interface),
                        depth: depth + 1,
                    };
                    self.propagate(next_loc, flows, ctx)?;
                }
                Ok(())
            }
            StaticArpResolution::Deliver { .. } => {
                self.record_terminal(ctx, FlowDisposition::DeliveredToSubnet, flows)
            }
        }
    }

    fn apply_accept_zone_policy(
        &self,
        loc: HopLoc<'_>,
        flows: BddId,
        is_v6: bool,
        ctx: &mut PropCtx<'_>,
    ) -> Result<(BddId, BddId), BddLimitError> {
        let Some((config, src_zone)) =
            self.resolve_ingress_zone(loc.node, loc.ingress_iface, ctx.caches)
        else {
            return Ok((flows, BddId::FALSE));
        };
        let Some(fib) = self.dataplane.vrf_fib(loc.node, loc.vrf) else {
            return Ok((flows, BddId::FALSE));
        };

        let ip_zones = collect_accept_ip_zones(config, loc.vrf, fib, is_v6);
        if ip_zones.is_empty() {
            return Ok((flows, BddId::FALSE));
        }
        let first_dz = &ip_zones[0].1;
        if ip_zones.iter().any(|(_, dz)| dz != first_dz) {
            return self.partition_accept_flows_by_ip_zone(
                loc.node, config, &src_zone, ip_zones, flows, ctx,
            );
        }
        let Some(dst_zone) = first_dz.as_deref().filter(|&dz| dz != src_zone) else {
            return Ok((flows, BddId::FALSE));
        };
        self.apply_zone_pair_bdd(loc.node, config, &src_zone, dst_zone, flows, ctx)
    }

    fn resolve_ingress_zone<'b>(
        &'b self,
        node: &str,
        ingress_iface: Option<&str>,
        caches: &mut SymbolicCaches,
    ) -> Option<(&'b hier_config_ir::NeutralConfig, String)> {
        let ingress = ingress_iface?;
        let config = &self.dataplane.snapshot().device(node)?.neutral;
        if config.security_zones().is_none_or(BTreeMap::is_empty)
            && config.zone_policies().is_empty()
        {
            return None;
        }
        let src_zone = caches
            .zone_indices
            .entry(node.to_string())
            .or_insert_with(|| ZonePolicyIndex::from_config(config))
            .interface_zone(ingress)?
            .to_owned();
        Some((config, src_zone))
    }

    fn apply_zone_pair_bdd(
        &self,
        node: &str,
        config: &hier_config_ir::NeutralConfig,
        src_zone: &str,
        dst_zone: &str,
        flows: BddId,
        ctx: &mut PropCtx<'_>,
    ) -> Result<(BddId, BddId), BddLimitError> {
        let pre_nat_dnat = config
            .firewall_sessions()
            .pre_nat_zone_policy
            .then_some(ctx.caches.active_hop_dnat)
            .flatten();
        let z_idx = ctx
            .caches
            .zone_indices
            .entry(node.to_string())
            .or_insert_with(|| ZonePolicyIndex::from_config(config));
        let zone_cache = ctx
            .caches
            .zone_bdd_caches
            .entry(node.to_string())
            .or_default();
        let compiled = z_idx.compile_zone_policy_cached(
            ctx.arena,
            config,
            src_zone,
            dst_zone,
            Some(self.dataplane.snapshot().resolutions()),
            zone_cache,
        )?;
        intersect_compiled_zone_policy(ctx.arena, flows, compiled, pre_nat_dnat)
    }

    fn partition_accept_flows_by_ip_zone(
        &self,
        node: &str,
        config: &hier_config_ir::NeutralConfig,
        src_zone: &str,
        ip_zones: Vec<(IpAddr, Option<String>)>,
        flows: BddId,
        ctx: &mut PropCtx<'_>,
    ) -> Result<(BddId, BddId), BddLimitError> {
        let mut remaining = flows;
        let mut permitted = BddId::FALSE;
        let mut denied = BddId::FALSE;
        for (ip, dz_opt) in ip_zones {
            let host_bdd = ctx.caches.dst_host(ctx.arena, ip)?;
            let ip_flows = ctx.arena.and(remaining, host_bdd)?;
            if ip_flows.is_false() {
                continue;
            }
            remaining = ctx.arena.diff(remaining, host_bdd)?;
            let Some(dst_zone) = dz_opt.as_deref().filter(|&dz| dz != src_zone) else {
                permitted = ctx.arena.or(permitted, ip_flows)?;
                continue;
            };
            let (ip_perm, ip_deny) =
                self.apply_zone_pair_bdd(node, config, src_zone, dst_zone, ip_flows, ctx)?;
            permitted = ctx.arena.or(permitted, ip_perm)?;
            denied = ctx.arena.or(denied, ip_deny)?;
        }
        permitted = ctx.arena.or(permitted, remaining)?;
        Ok((permitted, denied))
    }

    fn apply_zone_policy(
        &self,
        loc: HopLoc<'_>,
        egress_iface: &str,
        flows: BddId,
        ctx: &mut PropCtx<'_>,
    ) -> Result<(BddId, BddId), BddLimitError> {
        if self.ignore_filters {
            return Ok((flows, BddId::FALSE));
        }
        let Some((config, src_zone)) =
            self.resolve_ingress_zone(loc.node, loc.ingress_iface, ctx.caches)
        else {
            return Ok((flows, BddId::FALSE));
        };
        let Some(dst_zone) = ctx
            .caches
            .zone_indices
            .get(loc.node)
            .and_then(|idx| idx.interface_zone(egress_iface))
            .map(str::to_owned)
        else {
            return Ok((flows, BddId::FALSE));
        };
        self.apply_zone_pair_bdd(loc.node, config, &src_zone, &dst_zone, flows, ctx)
    }

    fn apply_interface_acl(
        &self,
        node: &str,
        iface: &str,
        ingress: bool,
        flows: BddId,
        match_iface: Option<&str>,
        ctx: &mut PropCtx<'_>,
    ) -> Result<(BddId, BddId), BddLimitError> {
        if self.ignore_filters {
            return Ok((flows, BddId::FALSE));
        }
        let v4_acl = lookup_ipv4_acl(self.dataplane, node, iface, ingress);
        let v6_acl = lookup_ipv6_acl(self.dataplane, node, iface, ingress);
        if v4_acl.is_none() && v6_acl.is_none() {
            return Ok((flows, BddId::FALSE));
        }

        let (v4_in, v6_in) =
            split_ipv4_ipv6(ctx.arena, flows, ctx.caches.ipv4_only, ctx.caches.ipv6_only)?;

        let has_line_iface_match = v4_acl
            .is_some_and(|a| a.lines.iter().any(|l| l.interface_match.is_some()))
            || v6_acl.is_some_and(|a| a.lines.iter().any(|l| l.interface_match.is_some()));
        let use_restricted = !ctx.caches.is_multi_start
            && ctx.caches.query_constraint != BddId::TRUE
            && self.interface_filter_ctx.is_none()
            && !has_line_iface_match;

        let (v4_perm, v4_deny) = self.eval_interface_acl_family::<Ipv4>(
            node,
            iface,
            ingress,
            v4_acl,
            v4_in,
            match_iface,
            use_restricted,
            ctx,
        )?;
        let (v6_perm, v6_deny) = self.eval_interface_acl_family::<Ipv6>(
            node,
            iface,
            ingress,
            v6_acl,
            v6_in,
            match_iface,
            use_restricted,
            ctx,
        )?;

        Ok((
            ctx.arena.or(v4_perm, v6_perm)?,
            ctx.arena.or(v4_deny, v6_deny)?,
        ))
    }

    #[allow(clippy::too_many_arguments)]
    fn eval_interface_acl_family<F: SymbolicFamily>(
        &self,
        node: &str,
        iface: &str,
        ingress: bool,
        acl: Option<&F::Acl>,
        flows_in: BddId,
        match_iface: Option<&str>,
        use_restricted: bool,
        ctx: &mut PropCtx<'_>,
    ) -> Result<(BddId, BddId), BddLimitError>
    where
        F::Acl: ToOwned<Owned: std::borrow::Borrow<F::Acl>>,
    {
        if flows_in.is_false() {
            return Ok((BddId::FALSE, BddId::FALSE));
        }
        let Some(acl) = acl else {
            return Ok((flows_in, BddId::FALSE));
        };
        let effective_iface = match_iface.unwrap_or(iface);
        let device_cfg = self.dataplane.snapshot().device(node).map(|d| &d.neutral);
        if !use_restricted {
            let key = (
                node.to_string(),
                iface.to_string(),
                effective_iface.to_string(),
                ingress,
                F::IS_V6,
            );
            if let Some(cached) = ctx.caches.acls.get(&key) {
                return Ok((
                    ctx.arena.and(flows_in, cached.permit_bdd)?,
                    ctx.arena.and(flows_in, cached.deny_bdd)?,
                ));
            }
            let compiled = if self.interface_filter_ctx.is_some() || F::acl_has_interface_match(acl)
            {
                F::compile_acl_for_interface(
                    ctx.arena,
                    device_cfg,
                    acl,
                    effective_iface,
                    self.interface_filter_ctx,
                )?
            } else {
                let expanded = F::expand_acl_cow(device_cfg, acl);
                let lines = F::acl_lines(expanded.as_ref());
                if lines.len() > 64 {
                    return eval_acl_restricted::<F>(ctx.arena, lines, flows_in);
                }
                F::compile_acl_bdds(ctx.arena, expanded.as_ref())?
            };
            let res = (
                ctx.arena.and(flows_in, compiled.permit_bdd)?,
                ctx.arena.and(flows_in, compiled.deny_bdd)?,
            );
            ctx.caches.acls.insert(key, compiled);
            return Ok(res);
        }
        let expanded = F::expand_acl_cow(device_cfg, acl);
        eval_acl_restricted::<F>(ctx.arena, F::acl_lines(expanded.as_ref()), flows_in)
    }
}

fn encode_peer_interface_subnets_family<F: SymbolicFamily>(
    arena: &mut BddArena,
    caches: &mut SymbolicCaches,
    peer_if: &hier_config_ir::NeutralInterface,
) -> Result<BddId, BddLimitError> {
    let mut subnet_bdd = BddId::FALSE;
    for &pfx in F::iface_prefixes(peer_if) {
        if let Ok(hs) = F::prefix_new(F::ir_prefix_network(pfx), F::ir_prefix_len(pfx)) {
            let b = F::family_caches(caches).dst_prefix(arena, hs)?;
            subnet_bdd = arena.or(subnet_bdd, b)?;
        }
    }
    Ok(subnet_bdd)
}

fn encode_peer_interface_subnets(
    arena: &mut BddArena,
    caches: &mut SymbolicCaches,
    peer_if: &hier_config_ir::NeutralInterface,
    is_v6: bool,
) -> Result<BddId, BddLimitError> {
    if is_v6 {
        encode_peer_interface_subnets_family::<Ipv6>(arena, caches, peer_if)
    } else {
        encode_peer_interface_subnets_family::<Ipv4>(arena, caches, peer_if)
    }
}

fn collect_accept_ip_zones(
    config: &hier_config_ir::NeutralConfig,
    vrf: &str,
    fib: &VrfFib,
    is_v6: bool,
) -> Vec<(IpAddr, Option<String>)> {
    let binding = fib.device_binding();
    let resolve = |ip: IpAddr| {
        (
            ip,
            resolve_local_accept_zone(config, vrf, ip).map(str::to_owned),
        )
    };
    if is_v6 {
        binding
            .local_v6
            .iter()
            .map(|&ip| resolve(IpAddr::V6(ip)))
            .collect()
    } else {
        binding
            .local_v4
            .iter()
            .map(|&ip| resolve(IpAddr::V4(ip)))
            .collect()
    }
}

/// Splits `flows` into `(v4_flows, v6_flows)` in `O(1)` by inspecting the root
/// `VAR_IP_VERSION` node directly when present.
fn split_ipv4_ipv6(
    arena: &mut BddArena,
    flows: BddId,
    ipv4_only: BddId,
    ipv6_only: BddId,
) -> Result<(BddId, BddId), BddLimitError> {
    if flows.is_false() {
        return Ok((BddId::FALSE, BddId::FALSE));
    }
    if let Some((var, low, high)) = arena.node(flows)
        && var == VAR_IP_VERSION
    {
        if high.is_false() {
            return Ok((flows, BddId::FALSE));
        }
        if low.is_false() {
            return Ok((BddId::FALSE, flows));
        }
        let v4 = arena.mk_above(VAR_IP_VERSION, low, BddId::FALSE)?;
        let v6 = arena.mk_above(VAR_IP_VERSION, BddId::FALSE, high)?;
        return Ok((v4, v6));
    }
    Ok((arena.and(flows, ipv4_only)?, arena.and(flows, ipv6_only)?))
}

struct SpineConstraints<F: IpFamily> {
    dst_bits: F::Bits,
    dst_len: u8,
    proto: Option<u8>,
    dst_port: Option<u16>,
    src_bits: F::Bits,
    src_len: u8,
}

impl<F: IpFamily> SpineConstraints<F> {
    fn empty() -> Self {
        Self {
            dst_bits: F::zero_bits(),
            dst_len: 0,
            proto: None,
            dst_port: None,
            src_bits: F::zero_bits(),
            src_len: 0,
        }
    }
}

#[derive(Default)]
struct SpineL4Acc {
    proto_bits: u8,
    proto_count: u8,
    dport_bits: u16,
    dport_count: u8,
}

impl SpineL4Acc {
    fn record(&mut self, var: u16, bit_val: bool) {
        if (VAR_IP_PROTOCOL_BASE..VAR_IP_PROTOCOL_BASE + 8).contains(&var) {
            #[allow(clippy::cast_possible_truncation)]
            let bit = (var - VAR_IP_PROTOCOL_BASE) as u8;
            if bit_val {
                self.proto_bits |= 1u8 << (7 - bit);
            }
            self.proto_count += 1;
        } else if (VAR_DST_PORT_BASE..VAR_DST_PORT_BASE + 16).contains(&var) {
            #[allow(clippy::cast_possible_truncation)]
            let bit = (var - VAR_DST_PORT_BASE) as u8;
            if bit_val {
                self.dport_bits |= 1u16 << (15 - bit);
            }
            self.dport_count += 1;
        }
    }

    const fn proto(&self) -> Option<u8> {
        if self.proto_count == 8 {
            Some(self.proto_bits)
        } else {
            None
        }
    }

    const fn dst_port(&self) -> Option<u16> {
        if self.dport_count == 16 {
            Some(self.dport_bits)
        } else {
            None
        }
    }
}

fn extract_spine<F: IpFamily>(arena: &BddArena, flows_in: BddId) -> SpineConstraints<F> {
    let mut out = SpineConstraints::<F>::empty();
    let Some((root_var, root_low, root_high)) = arena.node(flows_in) else {
        return out;
    };
    if root_var != VAR_IP_VERSION {
        return out;
    }
    let mut curr = if F::IS_V6 {
        if !root_low.is_false() {
            return out;
        }
        root_high
    } else {
        if !root_high.is_false() {
            return out;
        }
        root_low
    };
    let mut dst_contiguous = true;
    let mut src_contiguous = true;
    let mut l4 = SpineL4Acc::default();
    let width = u16::from(F::BITS);

    while let Some((var, low, high)) = arena.node(curr) {
        let bit_val = if low.is_false() {
            curr = high;
            true
        } else if high.is_false() {
            curr = low;
            false
        } else {
            break;
        };
        if var < VAR_DST_IP_BASE + width {
            record_spine_prefix_bit::<F>(
                var - VAR_DST_IP_BASE,
                bit_val,
                &mut dst_contiguous,
                &mut out.dst_bits,
                &mut out.dst_len,
            );
        } else if (VAR_SRC_IP_BASE..VAR_SRC_IP_BASE + width).contains(&var) {
            record_spine_prefix_bit::<F>(
                var - VAR_SRC_IP_BASE,
                bit_val,
                &mut src_contiguous,
                &mut out.src_bits,
                &mut out.src_len,
            );
        } else if var >= VAR_SRC_PORT_BASE {
            break;
        } else {
            l4.record(var, bit_val);
        }
    }
    out.proto = l4.proto();
    out.dst_port = l4.dst_port();
    out
}

fn record_spine_prefix_bit<F: IpFamily>(
    offset: u16,
    bit_val: bool,
    contiguous: &mut bool,
    bits: &mut F::Bits,
    len: &mut u8,
) {
    #[allow(clippy::cast_possible_truncation)]
    let bit = offset as u8;
    if *contiguous && bit == *len {
        if bit_val {
            *bits = F::set_bit(*bits, bit);
        }
        *len += 1;
    } else {
        *contiguous = false;
    }
}

fn line_disjoint_from_spine<F: IpFamily>(line: &F::AclLine, spine: &SpineConstraints<F>) -> bool {
    if let (Some(fp), Some(lp)) = (spine.proto, F::line_protocol(line).to_number())
        && fp != lp
    {
        return true;
    }
    let dst_ports = F::line_dst_ports(line);
    if let Some(fdp) = spine.dst_port
        && !dst_ports.is_empty()
        && !dst_ports.iter().any(|r| r.contains(fdp))
    {
        return true;
    }
    if let Some(lp) = F::line_dst_prefix(line)
        && spine.dst_len > 0
        && !F::prefixes_overlap(
            spine.dst_bits,
            spine.dst_len,
            F::ir_prefix_to_bits(lp),
            F::ir_prefix_len(lp),
        )
    {
        return true;
    }
    if let Some(lp) = F::line_src_prefix(line)
        && spine.src_len > 0
        && !F::prefixes_overlap(
            spine.src_bits,
            spine.src_len,
            F::ir_prefix_to_bits(lp),
            F::ir_prefix_len(lp),
        )
    {
        return true;
    }
    false
}

fn eval_acl_restricted<F: SymbolicFamily>(
    arena: &mut BddArena,
    lines: &[F::AclLine],
    flows_in: BddId,
) -> Result<(BddId, BddId), BddLimitError> {
    let spine = extract_spine::<F>(arena, flows_in);
    let mut remaining = flows_in;
    let mut perm = BddId::FALSE;
    let mut deny = BddId::FALSE;
    for line in lines {
        if remaining.is_false() {
            break;
        }
        if line_disjoint_from_spine::<F>(line, &spine) {
            continue;
        }
        let line_bdd = F::encode_acl_line(arena, line)?;
        let hit = arena.and(line_bdd, remaining)?;
        if !hit.is_false() {
            remaining = arena.diff(remaining, hit)?;
            match F::line_action(line) {
                AclAction::Permit => perm = arena.or(perm, hit)?,
                AclAction::Deny => deny = arena.or(deny, hit)?,
            }
        }
    }
    if !remaining.is_false() {
        deny = arena.or(deny, remaining)?;
    }
    Ok((perm, deny))
}

#[allow(clippy::too_many_arguments)]
fn compile_urpf_family<F: IpFamily>(
    arena: &mut BddArena,
    entries: &[(F::IrPrefix, &[FibAction])],
    ingress_iface: &str,
    mode: UrpfMode,
    allow_default: bool,
    mut uncovered: BddId,
    permit: &mut BddId,
) -> Result<(), BddLimitError> {
    for &(pfx, actions) in entries {
        if uncovered.is_false() {
            break;
        }
        let plen = F::ir_prefix_len(pfx);
        let Ok(hs_pfx) = F::prefix_new(F::ir_prefix_network(pfx), plen) else {
            continue;
        };
        let pfx_bdd = F::encode_src_prefix_bdd(arena, hs_pfx)?;
        let matched = arena.and(uncovered, pfx_bdd)?;
        if !matched.is_false() {
            uncovered = arena.diff(uncovered, matched)?;
            if (plen > 0 || allow_default) && urpf_actions_pass(actions, ingress_iface, mode) {
                *permit = arena.or(*permit, matched)?;
            }
        }
    }
    Ok(())
}

/// Compiles the exact longest-prefix-match `src_ip` permit BDD for uRPF verification
/// on `ingress_iface` in `fib` under `mode` (#8078).
fn compile_urpf_permit_bdd(
    arena: &mut BddArena,
    fib: &VrfFib,
    ingress_iface: &str,
    mode: UrpfMode,
    allow_default: bool,
    ipv4_only: BddId,
    ipv6_only: BddId,
) -> Result<BddId, BddLimitError> {
    if mode == UrpfMode::Disabled {
        return Ok(BddId::TRUE);
    }
    let mut permit = BddId::FALSE;
    compile_urpf_family::<Ipv4>(
        arena,
        &fib.ipv4_entries_most_specific_first(),
        ingress_iface,
        mode,
        allow_default,
        ipv4_only,
        &mut permit,
    )?;
    compile_urpf_family::<Ipv6>(
        arena,
        &fib.ipv6_entries_most_specific_first(),
        ingress_iface,
        mode,
        allow_default,
        ipv6_only,
        &mut permit,
    )?;
    Ok(permit)
}

fn nat_preimage(
    arena: &mut BddArena,
    nat: SymbolicAnyNatMatch,
    post_bdd: BddId,
) -> Result<BddId, BddLimitError> {
    match nat {
        SymbolicAnyNatMatch::V4(m) => symbolic_preimage_ipv4(
            arena,
            m.matched,
            post_bdd,
            m.direction,
            m.target_prefix,
            m.rewrite_prefix_len,
        ),
        SymbolicAnyNatMatch::V6(m) => symbolic_preimage_ipv6(
            arena,
            m.matched,
            post_bdd,
            m.direction,
            m.target_prefix,
            m.rewrite_prefix_len,
        ),
    }
}

fn nat_rewrite(
    arena: &mut BddArena,
    nat: SymbolicAnyNatMatch,
    pre_bdd: BddId,
) -> Result<BddId, BddLimitError> {
    match nat {
        SymbolicAnyNatMatch::V4(m) => symbolic_rewrite_ipv4(
            arena,
            pre_bdd,
            m.direction,
            m.target_prefix,
            m.rewrite_prefix_len,
        ),
        SymbolicAnyNatMatch::V6(m) => symbolic_rewrite_ipv6(
            arena,
            pre_bdd,
            m.direction,
            m.target_prefix,
            m.rewrite_prefix_len,
        ),
    }
}

fn intersect_compiled_zone_policy(
    arena: &mut BddArena,
    flows: BddId,
    compiled: crate::firewall::CompiledZonePolicy,
    pre_nat_dnat: Option<SymbolicAnyNatMatch>,
) -> Result<(BddId, BddId), BddLimitError> {
    let Some(dnat) = pre_nat_dnat else {
        return Ok((
            arena.and(flows, compiled.permit_bdd)?,
            arena.and(flows, compiled.deny_bdd)?,
        ));
    };
    if flows.is_false() {
        return Ok((BddId::FALSE, BddId::FALSE));
    }
    let pre_flows = nat_preimage(arena, dnat, flows)?;
    let pre_perm = arena.and(pre_flows, compiled.permit_bdd)?;
    let pre_deny = arena.and(pre_flows, compiled.deny_bdd)?;
    let post_perm = nat_rewrite(arena, dnat, pre_perm)?;
    let post_deny = nat_rewrite(arena, dnat, pre_deny)?;
    Ok((arena.and(flows, post_perm)?, arena.and(flows, post_deny)?))
}

fn pullback_nat_result(
    arena: &mut BddArena,
    nat_match: &SymbolicAnyNatMatch,
    sub_result: &ReachabilityResult,
    target: &mut ReachabilityResult,
) -> Result<(), BddLimitError> {
    for (&disp, &post_bdd) in sub_result.dispositions() {
        let pre_bdd = nat_preimage(arena, *nat_match, post_bdd)?;
        target.record(arena, disp, pre_bdd)?;
    }
    Ok(())
}

fn exact_host_owned_check(
    arena: &BddArena,
    arp_failed: BddId,
    is_v6: bool,
    caches: &mut SymbolicCaches,
    dataplane: &Dataplane,
) -> Option<bool> {
    if is_v6 {
        let qp = dst_ipv6_prefix(arena, arp_failed)?;
        (qp.prefix_len() == 128).then(|| caches.is_owned_ip::<Ipv6>(dataplane, qp.addr()))
    } else {
        let qp = dst_ipv4_prefix(arena, arp_failed)?;
        (qp.prefix_len() == 32).then(|| caches.is_owned_ip::<Ipv4>(dataplane, qp.addr()))
    }
}

fn dst_prefix_from_bdd_inner<F: IpFamily>(
    arena: &BddArena,
    flows: BddId,
    fixed_bits: impl FnOnce(&BddArena, BddId) -> Option<(F::Bits, u8)>,
) -> Option<F::Prefix> {
    let (var, low, high) = arena.node(flows)?;
    if var != VAR_IP_VERSION {
        return None;
    }
    let child = if F::IS_V6 {
        low.is_false().then_some(high)?
    } else {
        high.is_false().then_some(low)?
    };
    let (bits, len) = fixed_bits(arena, child)?;
    (len > 0)
        .then(|| F::prefix_new(F::bits_to_addr(bits), len).ok())
        .flatten()
}

fn dst_ipv4_prefix(arena: &BddArena, v4_flows: BddId) -> Option<HsIpv4Prefix> {
    dst_prefix_from_bdd_inner::<Ipv4>(arena, v4_flows, |a, lo| {
        a.fixed_leading_bits_u32(lo, VAR_DST_IP_BASE, 32)
    })
}

fn dst_ipv6_prefix(arena: &BddArena, v6_flows: BddId) -> Option<HsIpv6Prefix> {
    dst_prefix_from_bdd_inner::<Ipv6>(arena, v6_flows, |a, hi| {
        a.fixed_leading_bits_u128(hi, VAR_DST_IP_BASE, 128)
    })
}

fn intern_action_set<'a>(action_sets: &mut Vec<&'a [FibAction]>, acts: &'a [FibAction]) -> u32 {
    if let Some(pos) = action_sets.iter().position(|&s| s == acts) {
        return u32::try_from(pos).unwrap_or_else(|_| unreachable!());
    }
    let id = u32::try_from(action_sets.len()).unwrap_or_else(|_| unreachable!());
    action_sets.push(acts);
    id
}

fn finish_constrained_plan<F: IpFamily>(
    arena: &mut BddArena,
    query_prefix: F::Prefix,
    more_specific: Vec<(F::IrPrefix, &[FibAction])>,
    fallback: Option<&[FibAction]>,
) -> Result<ConstrainedFibPlan, BddLimitError> {
    let fb_slice = fallback.unwrap_or(&[]);
    if more_specific.is_empty() || more_specific.iter().all(|(_, acts)| *acts == fb_slice) {
        return Ok(ConstrainedFibPlan::Uniform(Arc::from(fb_slice)));
    }

    let mut action_sets: Vec<&[FibAction]> = Vec::new();
    let cap = if F::IS_V6 {
        more_specific.len().saturating_mul(16).max(64)
    } else {
        more_specific.len().saturating_mul(8).max(32)
    };
    let mut trie = PrefixTrie::with_capacity(cap);
    if let Some(fb) = fallback {
        let fb_id = intern_action_set(&mut action_sets, fb);
        trie.insert::<F>(
            F::addr_to_bits(F::prefix_addr(query_prefix)),
            F::prefix_len(query_prefix),
            fb_id,
        );
    }
    // `more_specific` is sorted most-specific first; insert least-specific first so
    // more-specific prefixes win in the trie.
    for (pfx, actions) in more_specific.into_iter().rev() {
        let set_id = intern_action_set(&mut action_sets, actions);
        trie.insert::<F>(F::ir_prefix_to_bits(pfx), F::ir_prefix_len(pfx), set_id);
    }

    let (by_set, no_route) = trie.compile_bdd_partition_raw(F::IS_V6, arena)?;
    let mut by_action: BTreeMap<FibAction, BddId> = BTreeMap::new();
    for (set_id, bdd) in by_set {
        for action in action_sets[set_id as usize] {
            let prev = by_action.get(action).copied().unwrap_or(BddId::FALSE);
            let combined = arena.or(prev, bdd)?;
            by_action.insert(action.clone(), combined);
        }
    }

    Ok(ConstrainedFibPlan::Partition(Arc::new((
        by_action.into_iter().collect(),
        no_route,
    ))))
}

trait SymbolicFamily: IpFamily {
    fn wrap_addr(addr: Self::Addr) -> IpAddr;
    fn family_caches(caches: &mut SymbolicCaches) -> &mut FamilyCaches<Self>;
    fn iface_prefixes(iface: &hier_config_ir::NeutralInterface) -> &[Self::IrPrefix];
    fn host_prefixes(host: &hier_config_topology::HostEndpoint) -> &[Self::IrPrefix];
    fn dst_prefix_from_bdd(arena: &BddArena, flows: BddId) -> Option<Self::Prefix>;
    fn relative_entry_count(relative: &RelativeVrfFib) -> usize;
    fn collect_relative_entries(relative: &RelativeVrfFib) -> Vec<(Self::IrPrefix, u32)>;
    fn local_overlay_entries_sorted(fib: &VrfFib) -> Vec<(Self::IrPrefix, &[FibAction])>;
    fn compile_full_bdd_partition(
        fib: &VrfFib,
        arena: &mut BddArena,
    ) -> Result<(Vec<(FibAction, BddId)>, BddId), BddLimitError>;
    fn build_constrained_plan(
        arena: &mut BddArena,
        fib: &VrfFib,
        query_prefix: Self::Prefix,
    ) -> Result<ConstrainedFibPlan, BddLimitError>;
    fn acl_has_interface_match(acl: &Self::Acl) -> bool;
    fn expand_acl_cow<'a>(
        cfg: Option<&hier_config_ir::NeutralConfig>,
        acl: &'a Self::Acl,
    ) -> std::borrow::Cow<'a, Self::Acl>
    where
        Self::Acl: ToOwned;
    fn compile_acl_for_interface(
        arena: &mut BddArena,
        cfg: Option<&hier_config_ir::NeutralConfig>,
        acl: &Self::Acl,
        iface: &str,
        ctx: Option<&InterfaceFilterContext>,
    ) -> Result<CompiledAcl, BddLimitError>;
    fn compile_acl_bdds(
        arena: &mut BddArena,
        acl: &Self::Acl,
    ) -> Result<CompiledAcl, BddLimitError>;
    fn encode_acl_line(arena: &mut BddArena, line: &Self::AclLine) -> Result<BddId, BddLimitError>;
}

macro_rules! impl_symbolic_family {
    (
        $marker:ident,
        variant: $variant:ident,
        addr: $addr:ty,
        hs_pfx: $hs_pfx:ty,
        ir_pfx: $ir_pfx:ty,
        acl: $acl:ty,
        line: $line:ty,
        caches_field: $caches_field:ident,
        pfx_field: $pfx_field:ident,
        dst_fn: $dst_fn:ident,
        rel_count: $rel_count:ident,
        rel_collect: $rel_collect:ident,
        overlay_fn: $overlay_fn:expr,
        compile_full: $compile_full:ident,
        query_constrained: $query_constrained:ident,
        expand_cow: $expand_cow:ident,
        compile_iface: $compile_iface:ident,
        compile_bdds: $compile_bdds:ident,
        encode_line: $encode_line:ident
    ) => {
        impl SymbolicFamily for $marker {
            fn wrap_addr(addr: $addr) -> IpAddr {
                IpAddr::$variant(addr)
            }
            fn family_caches(caches: &mut SymbolicCaches) -> &mut FamilyCaches<Self> {
                &mut caches.$caches_field
            }
            fn iface_prefixes(iface: &hier_config_ir::NeutralInterface) -> &[$ir_pfx] {
                iface.$pfx_field()
            }
            fn host_prefixes(host: &hier_config_topology::HostEndpoint) -> &[$ir_pfx] {
                &host.$pfx_field
            }
            fn dst_prefix_from_bdd(arena: &BddArena, flows: BddId) -> Option<$hs_pfx> {
                $dst_fn(arena, flows)
            }
            fn relative_entry_count(relative: &RelativeVrfFib) -> usize {
                relative.$rel_count()
            }
            fn collect_relative_entries(relative: &RelativeVrfFib) -> Vec<($ir_pfx, u32)> {
                relative.$rel_collect()
            }
            fn local_overlay_entries_sorted(fib: &VrfFib) -> Vec<($ir_pfx, &[FibAction])> {
                ($overlay_fn)(fib)
            }
            fn compile_full_bdd_partition(
                fib: &VrfFib,
                arena: &mut BddArena,
            ) -> Result<(Vec<(FibAction, BddId)>, BddId), BddLimitError> {
                fib.$compile_full(arena)
            }
            fn build_constrained_plan(
                arena: &mut BddArena,
                fib: &VrfFib,
                query_prefix: $hs_pfx,
            ) -> Result<ConstrainedFibPlan, BddLimitError> {
                let Some((more_specific, fallback)) = fib.$query_constrained(
                    query_prefix.addr(),
                    query_prefix.prefix_len(),
                    CONSTRAINED_LINEAR_THRESHOLD,
                ) else {
                    return Ok(ConstrainedFibPlan::FallbackFull);
                };
                finish_constrained_plan::<$marker>(arena, query_prefix, more_specific, fallback)
            }
            fn acl_has_interface_match(acl: &$acl) -> bool {
                acl.lines.iter().any(|l| l.interface_match.is_some())
            }
            fn expand_acl_cow<'a>(
                cfg: Option<&hier_config_ir::NeutralConfig>,
                acl: &'a $acl,
            ) -> std::borrow::Cow<'a, $acl> {
                match cfg {
                    Some(c) => $expand_cow(c, acl),
                    None => std::borrow::Cow::Borrowed(acl),
                }
            }
            fn compile_acl_for_interface(
                arena: &mut BddArena,
                cfg: Option<&hier_config_ir::NeutralConfig>,
                acl: &$acl,
                iface: &str,
                ctx: Option<&InterfaceFilterContext>,
            ) -> Result<CompiledAcl, BddLimitError> {
                $compile_iface(arena, cfg, acl, iface, ctx)
            }
            fn compile_acl_bdds(
                arena: &mut BddArena,
                acl: &$acl,
            ) -> Result<CompiledAcl, BddLimitError> {
                $compile_bdds(arena, acl)
            }
            fn encode_acl_line(arena: &mut BddArena, line: &$line) -> Result<BddId, BddLimitError> {
                $encode_line(arena, line)
            }
        }
    };
}

fn v4_local_overlay_entries_sorted(
    fib: &VrfFib,
) -> Vec<(hier_config_ir::Ipv4Prefix, &[FibAction])> {
    let mut entries: Vec<_> = fib.local_v4_overlay_entries().collect();
    entries.sort_by(|(a, _), (b, _)| {
        b.prefix_len()
            .cmp(&a.prefix_len())
            .then_with(|| a.addr().cmp(&b.addr()))
    });
    entries
}

impl_symbolic_family!(
    Ipv4,
    variant: V4,
    addr: Ipv4Addr,
    hs_pfx: HsIpv4Prefix,
    ir_pfx: hier_config_ir::Ipv4Prefix,
    acl: IpAccessList,
    line: hier_config_ir::AclLine,
    caches_field: v4,
    pfx_field: ipv4_addresses,
    dst_fn: dst_ipv4_prefix,
    rel_count: v4_entry_count,
    rel_collect: collect_v4_entries,
    overlay_fn: v4_local_overlay_entries_sorted,
    compile_full: compile_ipv4_bdd_partition,
    query_constrained: query_v4_constrained,
    expand_cow: expand_object_groups_cow,
    compile_iface: compile_acl_to_bdds_with_config_for_interface,
    compile_bdds: compile_acl_to_bdds,
    encode_line: encode_ipv4_acl_line
);

impl_symbolic_family!(
    Ipv6,
    variant: V6,
    addr: Ipv6Addr,
    hs_pfx: HsIpv6Prefix,
    ir_pfx: hier_config_ir::Ipv6Prefix,
    acl: Ipv6AccessList,
    line: hier_config_ir::Ipv6AclLine,
    caches_field: v6,
    pfx_field: ipv6_addresses,
    dst_fn: dst_ipv6_prefix,
    rel_count: v6_entry_count,
    rel_collect: collect_v6_entries,
    overlay_fn: VrfFib::ipv6_entries_most_specific_first,
    compile_full: compile_ipv6_bdd_partition,
    query_constrained: query_v6_constrained,
    expand_cow: expand_ipv6_object_groups_cow,
    compile_iface: compile_ipv6_acl_to_bdds_with_config_for_interface,
    compile_bdds: compile_ipv6_acl_to_bdds,
    encode_line: encode_ipv6_acl_line
);

fn get_or_compile_relative<F: SymbolicFamily>(
    arena: &mut BddArena,
    relative: &Arc<RelativeVrfFib>,
    caches: &mut SymbolicCaches,
) -> Result<Arc<RelativeFibBddPartition<F>>, BddLimitError> {
    let ptr_key = Arc::as_ptr(relative) as usize;
    if let Some(cached) = F::family_caches(caches).relative_fib.get(&ptr_key) {
        return Ok(Arc::clone(cached));
    }
    let entries = F::collect_relative_entries(relative);
    let mut trie = PrefixTrie::with_capacity(entries.len().saturating_mul(2));
    let mut sorted_entries: Vec<(F::Bits, u8, u32)> = Vec::with_capacity(entries.len());
    for (pfx, set_id) in entries {
        let net = F::ir_prefix_to_bits(pfx);
        let plen = F::ir_prefix_len(pfx);
        trie.insert::<F>(net, plen, set_id);
        sorted_entries.push((net, plen, set_id));
    }
    sorted_entries.sort_unstable_by_key(|&(net, plen, _)| (net, plen));
    let (by_action_set, no_route) = trie.compile_bdd_partition_raw(F::IS_V6, arena)?;
    let built = Arc::new(RelativeFibBddPartition {
        by_action_set,
        no_route,
        sorted_entries,
    });
    F::family_caches(caches)
        .relative_fib
        .insert(ptr_key, Arc::clone(&built));
    Ok(built)
}

fn merge_relative_into_partition(
    arena: &mut BddArena,
    rel_by_action_set: &[(u32, BddId)],
    rel_no_route: BddId,
    resolved_rel_actions: &[Vec<FibAction>],
    local_claimed: BddId,
    by_action: &mut BTreeMap<FibAction, BddId>,
) -> Result<BddId, BddLimitError> {
    let keep_rel = local_claimed.negate();
    for &(set_id, rel_bdd) in rel_by_action_set {
        let masked = if local_claimed.is_false() {
            rel_bdd
        } else {
            arena.and(rel_bdd, keep_rel)?
        };
        if masked.is_false() {
            continue;
        }
        for action in &resolved_rel_actions[set_id as usize] {
            let prev = by_action.get(action).copied().unwrap_or(BddId::FALSE);
            let combined = arena.or(prev, masked)?;
            by_action.insert(action.clone(), combined);
        }
    }
    if local_claimed.is_false() {
        Ok(rel_no_route)
    } else {
        arena.and(rel_no_route, keep_rel)
    }
}

fn subtract_more_specific_rel<F: SymbolicFamily>(
    arena: &mut BddArena,
    sorted_entries: &[(F::Bits, u8, u32)],
    net: F::Bits,
    plen: u8,
    mut eff: BddId,
    caches: &mut SymbolicCaches,
) -> Result<BddId, BddLimitError> {
    if plen >= F::BITS {
        return Ok(eff);
    }
    let end = F::prefix_hi_bits(net, plen);
    let start_idx = sorted_entries.partition_point(|e| e.0 < net);
    for &(r_net, r_len, _) in &sorted_entries[start_idx..] {
        if r_net > end {
            break;
        }
        if r_len > plen {
            let r_hs =
                F::prefix_new(F::bits_to_addr(r_net), r_len).unwrap_or_else(|_| unreachable!());
            let r_bdd = F::family_caches(caches).dst_prefix(arena, r_hs)?;
            eff = arena.diff(eff, r_bdd)?;
            if eff.is_false() {
                break;
            }
        }
    }
    Ok(eff)
}

fn compile_partition_from_shared_relative<F: SymbolicFamily>(
    arena: &mut BddArena,
    fib: &VrfFib,
    caches: &mut SymbolicCaches,
) -> Result<FibPartition, BddLimitError> {
    let rel_part = get_or_compile_relative::<F>(arena, fib.relative_fib(), caches)?;
    let resolved_rel_actions = fib.resolved_action_sets();

    let local_entries = F::local_overlay_entries_sorted(fib);
    let mut local_claimed = BddId::FALSE;
    let mut by_action: BTreeMap<FibAction, BddId> = BTreeMap::new();
    for (pfx, actions) in local_entries {
        let net = F::ir_prefix_to_bits(pfx);
        let plen = F::ir_prefix_len(pfx);
        let matches_rel = rel_part
            .sorted_entries
            .binary_search_by_key(&(net, plen), |&(r_net, r_len, _)| (r_net, r_len))
            .is_ok_and(|idx| {
                let set_id = rel_part.sorted_entries[idx].2;
                resolved_rel_actions[set_id as usize].as_slice() == actions
            });
        if matches_rel {
            continue;
        }
        let hs_pfx =
            F::prefix_new(F::ir_prefix_network(pfx), plen).unwrap_or_else(|_| unreachable!());
        let raw_eff = F::family_caches(caches).dst_prefix(arena, hs_pfx)?;
        let masked_rel = subtract_more_specific_rel::<F>(
            arena,
            &rel_part.sorted_entries,
            net,
            plen,
            raw_eff,
            caches,
        )?;
        let eff = arena.diff(masked_rel, local_claimed)?;
        if eff.is_false() {
            continue;
        }
        local_claimed = arena.or(local_claimed, eff)?;
        for action in actions {
            let prev = by_action.get(action).copied().unwrap_or(BddId::FALSE);
            let combined = arena.or(prev, eff)?;
            by_action.insert(action.clone(), combined);
        }
    }

    let no_route = merge_relative_into_partition(
        arena,
        &rel_part.by_action_set,
        rel_part.no_route,
        resolved_rel_actions,
        local_claimed,
        &mut by_action,
    )?;

    Ok(Arc::new((by_action.into_iter().collect(), no_route)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fib::SharedFibCache;
    use crate::rib::{RibNextHop, RibRoute, RouteProtocol, VrfRib};
    use hier_config_ir::DEFAULT_VRF;
    use hier_config_ir::{IpPrefix, Ipv4Prefix, Ipv6Prefix};

    fn v4_pfx(a: u8, b: u8, c: u8, d: u8, len: u8) -> IpPrefix {
        IpPrefix::V4(Ipv4Prefix::new(Ipv4Addr::new(a, b, c, d), len).expect("v4 prefix"))
    }

    fn v6_pfx(s: &str, len: u8) -> IpPrefix {
        IpPrefix::V6(Ipv6Prefix::new(s.parse().expect("v6 addr"), len).expect("v6 prefix"))
    }

    fn route(prefix: IpPrefix, proto: RouteProtocol, next_hop: RibNextHop) -> RibRoute {
        RibRoute {
            prefix,
            protocol: proto,
            admin_distance: 1,
            metric: 0,
            next_hop,
            tag: None,
        }
    }

    fn assert_constrained_matches_full<F: SymbolicFamily>(
        arena: &mut BddArena,
        fib: &VrfFib,
        query: F::Prefix,
        expect_uniform: bool,
    ) {
        let query_bdd = F::encode_dst_prefix_bdd(arena, query).expect("query bdd");
        let (full_actions, full_no_route) =
            F::compile_full_bdd_partition(fib, arena).expect("full partition");
        let mut expected_actions: BTreeMap<FibAction, BddId> = BTreeMap::new();
        for (act, bdd) in full_actions {
            let restricted = arena.and(bdd, query_bdd).expect("and");
            if !restricted.is_false() {
                expected_actions.insert(act, restricted);
            }
        }
        let expected_no_route = arena.and(full_no_route, query_bdd).expect("and");

        let _caches = SymbolicCaches::new(arena, query_bdd).expect("caches");
        let nodes_before = arena.node_count();
        let plan = F::build_constrained_plan(arena, fib, query).expect("plan");

        let mut actual_actions: BTreeMap<FibAction, BddId> = BTreeMap::new();
        let actual_no_route = match plan {
            ConstrainedFibPlan::Uniform(actions) => {
                assert!(expect_uniform, "unexpected Uniform plan for {query:?}");
                assert_eq!(
                    arena.node_count(),
                    nodes_before,
                    "Uniform plan must allocate zero BDD nodes"
                );
                if actions.is_empty() {
                    query_bdd
                } else {
                    for act in actions.iter() {
                        actual_actions.insert(act.clone(), query_bdd);
                    }
                    BddId::FALSE
                }
            }
            ConstrainedFibPlan::Partition(part) => {
                assert!(!expect_uniform, "expected Uniform plan for {query:?}");
                for (act, bdd) in &part.0 {
                    let restricted = arena.and(*bdd, query_bdd).expect("and");
                    if !restricted.is_false() {
                        actual_actions.insert(act.clone(), restricted);
                    }
                }
                arena.and(part.1, query_bdd).expect("and")
            }
            ConstrainedFibPlan::FallbackFull => {
                panic!("unexpected FallbackFull for small test FIB");
            }
        };

        assert_eq!(actual_actions, expected_actions, "mismatch for {query:?}");
        assert_eq!(
            actual_no_route, expected_no_route,
            "no_route mismatch for {query:?}"
        );
    }

    #[test]
    fn constrained_dst_prefix_matches_full_partition_with_and_without_overrides() {
        let mut routes: BTreeMap<IpPrefix, Vec<RibRoute>> = BTreeMap::new();
        for (pfx, proto, nh) in [
            (
                v4_pfx(172, 16, 0, 0, 16),
                RouteProtocol::Ospf,
                RibNextHop::InterfaceAndIp {
                    interface: "Eth1".to_string(),
                    address: IpAddr::V4(Ipv4Addr::new(10, 0, 1, 1)),
                },
            ),
            (
                v4_pfx(172, 16, 10, 0, 24),
                RouteProtocol::Connected,
                RibNextHop::Connected {
                    interface: "Eth2".to_string(),
                },
            ),
            (
                v4_pfx(172, 16, 10, 16, 28),
                RouteProtocol::Static,
                RibNextHop::Discard,
            ),
            (
                v6_pfx("2001:db8::", 48),
                RouteProtocol::Ospf,
                RibNextHop::InterfaceAndIp {
                    interface: "Eth1".to_string(),
                    address: IpAddr::V6("fe80::1".parse().expect("v6")),
                },
            ),
            (
                v6_pfx("2001:db8:0:10::", 64),
                RouteProtocol::Static,
                RibNextHop::Discard,
            ),
        ] {
            routes.insert(pfx, vec![route(pfx, proto, nh)]);
        }

        let rib = VrfRib::from_routes_map(DEFAULT_VRF, routes);
        let local_ips = BTreeSet::from([
            IpAddr::V4(Ipv4Addr::new(172, 16, 10, 1)),
            IpAddr::V6("2001:db8:0:10::1".parse().expect("v6")),
        ]);
        let fib = VrfFib::from_rib(&rib, &local_ips);

        let mut arena = BddArena::new();
        for (addr, len, expect_uniform) in [
            (Ipv4Addr::new(172, 16, 20, 0), 24, true),
            (Ipv4Addr::new(198, 51, 100, 0), 24, true),
            (Ipv4Addr::new(172, 16, 10, 0), 24, false),
            (Ipv4Addr::new(172, 16, 0, 0), 16, false),
        ] {
            assert_constrained_matches_full::<Ipv4>(
                &mut arena,
                &fib,
                HsIpv4Prefix::new(addr, len).expect("v4"),
                expect_uniform,
            );
        }

        // IPv6 /48 with /64 Discard and /128 Accept overrides.
        let q6 = HsIpv6Prefix::new("2001:db8::".parse().expect("v6"), 48).expect("v6");
        let q6_bdd = HeaderSpace::encode_dst_ipv6_prefix(&mut arena, q6).expect("q6 bdd");
        assert_eq!(dst_ipv6_prefix(&arena, q6_bdd), Some(q6));
        assert_constrained_matches_full::<Ipv6>(&mut arena, &fib, q6, false);
    }

    #[test]
    fn shared_relative_fib_partition_matches_full_partition_across_devices() {
        let mut shared_cache = SharedFibCache::new();
        let mut fibs = Vec::new();

        // Build 3 leaves sharing the exact same RelativeVrfFib (including a /32 remote route
        // inside leaf 0's local /24 connected subnet to exercise strictly-more-specific LPM).
        for leaf_idx in 0u8..3 {
            let mut routes: BTreeMap<IpPrefix, Vec<RibRoute>> = BTreeMap::new();
            let uplink_nh = RibNextHop::InterfaceAndIp {
                interface: format!("Eth{leaf_idx}"),
                address: IpAddr::V4(Ipv4Addr::new(10, 0, leaf_idx, 1)),
            };
            let uplink_nh_v6 = RibNextHop::InterfaceAndIp {
                interface: format!("Eth{leaf_idx}"),
                address: IpAddr::V6(format!("fe80::{leaf_idx}:1").parse().expect("v6")),
            };

            for (pfx, nh) in [
                (v4_pfx(0, 0, 0, 0, 0), uplink_nh.clone()),
                (v4_pfx(10, 100, 0, 0, 16), uplink_nh.clone()),
                // Strictly more specific /32 inside 192.168.0.0/24!
                (v4_pfx(192, 168, 0, 99, 32), uplink_nh.clone()),
                (v6_pfx("2001:db8::", 32), uplink_nh_v6.clone()),
                (v6_pfx("2001:db8:1::99", 128), uplink_nh_v6.clone()),
            ] {
                routes.insert(pfx, vec![route(pfx, RouteProtocol::Ospf, nh)]);
            }
            // Peer leaves' advertised /24 and /64 subnets learned via OSPF.
            for peer_idx in 0u8..3 {
                if peer_idx != leaf_idx {
                    let peer_v4 = v4_pfx(192, 168, peer_idx, 0, 24);
                    routes.insert(
                        peer_v4,
                        vec![route(peer_v4, RouteProtocol::Ospf, uplink_nh.clone())],
                    );
                    let peer_v6 = v6_pfx(&format!("2001:db8:{}::", peer_idx + 1), 64);
                    routes.insert(
                        peer_v6,
                        vec![route(peer_v6, RouteProtocol::Ospf, uplink_nh_v6.clone())],
                    );
                }
            }

            // Distinct local Connected /24 and /64 per leaf.
            for pfx in [
                v4_pfx(192, 168, leaf_idx, 0, 24),
                v6_pfx(&format!("2001:db8:{}::", leaf_idx + 1), 64),
            ] {
                routes.insert(
                    pfx,
                    vec![route(
                        pfx,
                        RouteProtocol::Connected,
                        RibNextHop::Connected {
                            interface: format!("Vlan{}", 10 + leaf_idx),
                        },
                    )],
                );
            }

            let rib = VrfRib::from_routes_map(DEFAULT_VRF, routes);
            let local_ips = BTreeSet::from([
                IpAddr::V4(Ipv4Addr::new(192, 168, leaf_idx, 1)),
                IpAddr::V6(format!("2001:db8:{}::1", leaf_idx + 1).parse().expect("v6")),
            ]);
            fibs.push(VrfFib::from_rib_shared(&rib, &local_ips, &mut shared_cache));
        }

        // All 3 leaves MUST share 1 single Arc<RelativeVrfFib>.
        assert_eq!(shared_cache.unique_count(), 1);
        assert!(Arc::ptr_eq(fibs[0].relative_fib(), fibs[1].relative_fib()));
        assert!(Arc::ptr_eq(fibs[0].relative_fib(), fibs[2].relative_fib()));

        let mut arena = BddArena::new();
        let mut caches = SymbolicCaches::new(&mut arena, BddId::TRUE).expect("caches");

        fn assert_shared_eq_direct<F: SymbolicFamily>(
            arena: &mut BddArena,
            fib: &VrfFib,
            caches: &mut SymbolicCaches,
            idx: usize,
        ) {
            let shared =
                compile_partition_from_shared_relative::<F>(arena, fib, caches).expect("shared");
            let direct = F::compile_full_bdd_partition(fib, arena).expect("direct");
            assert_eq!(
                shared.as_ref(),
                &direct,
                "shared partition mismatch on leaf {idx}"
            );
        }

        for (idx, fib) in fibs.iter().enumerate() {
            assert_shared_eq_direct::<Ipv4>(&mut arena, fib, &mut caches, idx);
            assert_shared_eq_direct::<Ipv6>(&mut arena, fib, &mut caches, idx);
        }

        // Shared RelativeVrfFib partition was compiled ONCE for all 3 leaves!
        assert_eq!(caches.v4.relative_fib.len(), 1);
        assert_eq!(caches.v6.relative_fib.len(), 1);
    }
}
