//! Symbolic all-packets reachability and two-snapshot differential reachability
//! built on [`BddArena`] and [`HeaderSpace`].
//!
//! Propagates exact header-space BDDs across the compiled [`Dataplane`] FIBs, ACLs,
//! and Layer 3 topology, preserving 1-to-1 semantic equivalence with
//! [`crate::traceroute::TracerouteEngine`] so every concrete [`Flow`] witness
//! extracted via [`HeaderSpace::sat_flow`] reproduces the exact same
//! [`FlowDisposition`].

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::Arc;

use hier_config_ir::{DEFAULT_VRF, IpAccessList, Ipv6AccessList, NatDirection};
use hier_config_topology::{Layer3Edge, NodeInterface};
use rustc_hash::{FxHashMap, FxHashSet};

use crate::Dataplane;
use crate::acl::{CompiledAcl, compile_acl_to_bdds, compile_ipv6_acl_to_bdds};
use crate::bdd::{BddArena, BddId, BddLimitError};
use crate::fib::FibAction;
use crate::firewall::{CompiledZonePolicy, compile_zone_policy_to_bdds, interface_security_zone};
use crate::header_space::{
    Flow, HeaderSpace, Ipv4Prefix as HsIpv4Prefix, Ipv6Prefix as HsIpv6Prefix,
};
use crate::load_balancer::{partition_symbolic_lb, symbolic_lb_pullback};
use crate::nat_pbr::{
    ResolvedPbrAction, SymbolicNatMatch, expand_object_groups_cow, partition_symbolic_nat,
    partition_symbolic_pbr, symbolic_preimage_ipv4,
};
use crate::nfv_sdwan::apply_symbolic_inline_nfv_chain;
use crate::traceroute::{FlowDisposition, MAX_TRACEROUTE_HOPS, StartLocation};

type VisitKey = (String, String, Option<String>);
type VrfKey = (String, String);
type AclCacheKey = (String, String, bool, bool);
type ZoneCacheKey = (String, String, String);
type FibPartition = Arc<(Vec<(FibAction, BddId)>, BddId)>;

struct SummaryTracker {
    max_rel_depth: usize,
    hit_depth_cap: bool,
    nat_depth: usize,
    touched_vrfs: FxHashMap<VrfKey, BddId>,
}

impl SummaryTracker {
    fn new() -> Self {
        Self {
            max_rel_depth: 0,
            hit_depth_cap: false,
            nat_depth: 0,
            touched_vrfs: FxHashMap::default(),
        }
    }
}

struct VrfSummary {
    domain: BddId,
    result: ReachabilityResult,
    max_rel_depth: usize,
    touched_vrfs: FxHashMap<VrfKey, BddId>,
}

struct SymbolicCaches {
    query_constraint: BddId,
    ipv4_only: BddId,
    ipv6_only: BddId,
    acls: FxHashMap<AclCacheKey, CompiledAcl>,
    zones: FxHashMap<ZoneCacheKey, CompiledZonePolicy>,
    dst_v4_prefixes: FxHashMap<HsIpv4Prefix, BddId>,
    dst_v6_prefixes: FxHashMap<HsIpv6Prefix, BddId>,
    fib_v4: FxHashMap<VrfKey, FibPartition>,
    fib_v6: FxHashMap<VrfKey, FibPartition>,
    vrf_summaries: FxHashMap<VrfKey, Arc<VrfSummary>>,
    vrf_visits: FxHashMap<VrfKey, usize>,
    building_vrf: FxHashSet<VrfKey>,
    unmemoizable_vrf: FxHashSet<VrfKey>,
    tracker: Option<SummaryTracker>,
    only_loops: bool,
}

impl SymbolicCaches {
    fn new(arena: &mut BddArena, query_constraint: BddId) -> Result<Self, BddLimitError> {
        Ok(Self {
            query_constraint,
            ipv4_only: HeaderSpace::encode_ipv4_only(arena)?,
            ipv6_only: HeaderSpace::encode_ipv6_only(arena)?,
            acls: FxHashMap::default(),
            zones: FxHashMap::default(),
            dst_v4_prefixes: FxHashMap::default(),
            dst_v6_prefixes: FxHashMap::default(),
            fib_v4: FxHashMap::default(),
            fib_v6: FxHashMap::default(),
            vrf_summaries: FxHashMap::default(),
            vrf_visits: FxHashMap::default(),
            building_vrf: FxHashSet::default(),
            unmemoizable_vrf: FxHashSet::default(),
            tracker: None,
            only_loops: false,
        })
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
        t.max_rel_depth = t.max_rel_depth.max(depth);
        if depth >= max_hops {
            t.hit_depth_cap = true;
        }
        let add_bdd = if t.nat_depth == 0 { flows } else { BddId::TRUE };
        let key = (node.to_string(), vrf.to_string());
        let prev = t.touched_vrfs.get(&key).copied().unwrap_or(BddId::FALSE);
        if prev != BddId::TRUE {
            let merged = arena.or(prev, add_bdd)?;
            t.touched_vrfs.insert(key, merged);
        }
        Ok(())
    }

    fn dst_v4_prefix(
        &mut self,
        arena: &mut BddArena,
        prefix: HsIpv4Prefix,
    ) -> Result<BddId, BddLimitError> {
        if let Some(&cached) = self.dst_v4_prefixes.get(&prefix) {
            return Ok(cached);
        }
        let bdd = HeaderSpace::encode_dst_ipv4_prefix(arena, prefix)?;
        self.dst_v4_prefixes.insert(prefix, bdd);
        Ok(bdd)
    }

    fn dst_v6_prefix(
        &mut self,
        arena: &mut BddArena,
        prefix: HsIpv6Prefix,
    ) -> Result<BddId, BddLimitError> {
        if let Some(&cached) = self.dst_v6_prefixes.get(&prefix) {
            return Ok(cached);
        }
        let bdd = HeaderSpace::encode_dst_ipv6_prefix(arena, prefix)?;
        self.dst_v6_prefixes.insert(prefix, bdd);
        Ok(bdd)
    }

    fn dst_host(&mut self, arena: &mut BddArena, ip: IpAddr) -> Result<BddId, BddLimitError> {
        match ip {
            IpAddr::V4(v4) => {
                let Ok(prefix) = HsIpv4Prefix::new(v4, 32) else {
                    return Ok(BddId::FALSE);
                };
                self.dst_v4_prefix(arena, prefix)
            }
            IpAddr::V6(v6) => {
                let Ok(prefix) = HsIpv6Prefix::new(v6, 128) else {
                    return Ok(BddId::FALSE);
                };
                self.dst_v6_prefix(arena, prefix)
            }
        }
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

/// Symbolic all-packets reachability engine over a [`Dataplane`].
#[derive(Debug, Clone, Copy)]
pub struct SymbolicReachabilityEngine<'a> {
    dataplane: &'a Dataplane,
    max_hops: usize,
}

impl<'a> SymbolicReachabilityEngine<'a> {
    /// Creates a new [`SymbolicReachabilityEngine`] using [`MAX_TRACEROUTE_HOPS`].
    pub const fn new(dataplane: &'a Dataplane) -> Self {
        Self {
            dataplane,
            max_hops: MAX_TRACEROUTE_HOPS,
        }
    }

    /// Overrides the maximum hop cap per symbolic path.
    #[must_use]
    pub const fn with_max_hops(mut self, max_hops: usize) -> Self {
        self.max_hops = max_hops;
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
        if starts.is_empty() {
            return Ok(Vec::new());
        }
        if header_constraint.is_false() {
            return Ok(vec![ReachabilityResult::default(); starts.len()]);
        }
        let mut caches = SymbolicCaches::new(arena, header_constraint)?;
        let mut out = Vec::with_capacity(starts.len());
        for start in starts {
            out.push(self.reachability_with_caches(
                arena,
                start,
                header_constraint,
                &mut caches,
            )?);
        }
        Ok(out)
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
        if starts.is_empty() {
            return Ok(Vec::new());
        }
        if header_constraint.is_false() {
            return Ok(vec![BddId::FALSE; starts.len()]);
        }
        let mut caches = SymbolicCaches::new(arena, header_constraint)?;
        caches.only_loops = true;
        let mut out = Vec::with_capacity(starts.len());
        for start in starts {
            let res =
                self.reachability_with_caches(arena, start, header_constraint, &mut caches)?;
            out.push(res.bdd_for(FlowDisposition::Loop));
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

        let Some((node, vrf, ingress_iface)) = self.resolve_start(start) else {
            result.record(arena, FlowDisposition::InsufficientInfo, header_constraint)?;
            return Ok(result);
        };

        let mut visited = BTreeSet::new();
        self.propagate(
            arena,
            &node,
            &vrf,
            ingress_iface.as_deref(),
            header_constraint,
            0,
            &mut visited,
            caches,
            &mut result,
        )?;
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

    fn resolve_start(&self, start: &StartLocation) -> Option<(String, String, Option<String>)> {
        match start {
            StartLocation::NodeVrf { node, vrf } => {
                self.dataplane.vrf_fib(node, vrf)?;
                Some((node.clone(), vrf.clone(), None))
            }
            StartLocation::Interface { node, interface } => {
                let endpoint = NodeInterface::new(node.clone(), interface.clone());
                if !self.dataplane.snapshot().is_interface_enabled(&endpoint) {
                    return None;
                }
                let vrf = self.interface_vrf(node, interface)?;
                Some((node.clone(), vrf, Some(interface.clone())))
            }
        }
    }

    fn interface_vrf(&self, node: &str, interface: &str) -> Option<String> {
        if let Some(device) = self.dataplane.snapshot().device(node) {
            let iface = device.model.interfaces.get(interface)?;
            return Some(iface.vrf.as_deref().unwrap_or(DEFAULT_VRF).to_string());
        }
        if let Some(host) = self.dataplane.snapshot().host(node)
            && host.interface == interface
        {
            return Some(host.effective_vrf().to_string());
        }
        None
    }

    #[allow(clippy::too_many_arguments)]
    fn propagate(
        &self,
        arena: &mut BddArena,
        node: &str,
        vrf: &str,
        ingress_iface: Option<&str>,
        flows: BddId,
        depth: usize,
        visited: &mut BTreeSet<VisitKey>,
        caches: &mut SymbolicCaches,
        result: &mut ReachabilityResult,
    ) -> Result<(), BddLimitError> {
        if flows.is_false() {
            return Ok(());
        }

        caches.record_hop(arena, node, vrf, depth, self.max_hops, flows)?;

        let key: VisitKey = (
            node.to_string(),
            vrf.to_string(),
            ingress_iface.map(ToString::to_string),
        );
        if depth >= self.max_hops || visited.contains(&key) {
            return result.record(arena, FlowDisposition::Loop, flows);
        }

        let after_ingress = if let Some(iface) = ingress_iface {
            let (permitted, denied) =
                self.apply_interface_acl(arena, node, iface, true, flows, caches)?;
            result.record(arena, FlowDisposition::DeniedIn, denied)?;
            permitted
        } else {
            flows
        };

        if after_ingress.is_false() {
            return Ok(());
        }

        if let Some(device) = self.dataplane.snapshot().device(node)
            && !device.model.nat_rules.is_empty()
        {
            let (dnat_matches, unmatched) = partition_symbolic_nat(
                arena,
                &device.model,
                vrf,
                ingress_iface,
                NatDirection::Destination,
                after_ingress,
            )?;
            for m in dnat_matches {
                let mut sub_result = ReachabilityResult::with_only_loops(result.only_loops);
                caches.enter_nat();
                let step_res = self.route_after_dnat(
                    arena,
                    node,
                    vrf,
                    ingress_iface,
                    m.transformed,
                    depth,
                    &key,
                    visited,
                    caches,
                    &mut sub_result,
                );
                caches.exit_nat();
                step_res?;
                pullback_nat_result(arena, &m, &sub_result, result)?;
            }
            return self.route_after_dnat(
                arena,
                node,
                vrf,
                ingress_iface,
                unmatched,
                depth,
                &key,
                visited,
                caches,
                result,
            );
        }

        self.route_after_dnat(
            arena,
            node,
            vrf,
            ingress_iface,
            after_ingress,
            depth,
            &key,
            visited,
            caches,
            result,
        )
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn route_after_dnat(
        &self,
        arena: &mut BddArena,
        node: &str,
        vrf: &str,
        ingress_iface: Option<&str>,
        flows: BddId,
        depth: usize,
        key: &VisitKey,
        visited: &mut BTreeSet<VisitKey>,
        caches: &mut SymbolicCaches,
        result: &mut ReachabilityResult,
    ) -> Result<(), BddLimitError> {
        if flows.is_false() {
            return Ok(());
        }

        visited.insert(key.clone());

        let fib_flows = if let Some(iface) = ingress_iface {
            let (pbr_actions, to_fib) =
                partition_symbolic_pbr(arena, self.dataplane, node, vrf, iface, flows)?;
            if !pbr_actions.is_empty() {
                let ipv6_only = caches.ipv6_only;
                for (pbr_action, pbr_flows) in pbr_actions {
                    let v4_pbr = arena.diff(pbr_flows, ipv6_only)?;
                    let v6_pbr = arena.and(pbr_flows, ipv6_only)?;
                    match pbr_action {
                        ResolvedPbrAction::Drop => {
                            result.record(arena, FlowDisposition::NullRouted, pbr_flows)?;
                        }
                        ResolvedPbrAction::NextVrf(next_vrf) => {
                            self.propagate(
                                arena,
                                node,
                                &next_vrf,
                                None,
                                pbr_flows,
                                depth + 1,
                                visited,
                                caches,
                                result,
                            )?;
                        }
                        ResolvedPbrAction::Forward(actions) => {
                            for action in &actions {
                                if !v4_pbr.is_false() {
                                    self.execute_symbolic_action(
                                        arena,
                                        node,
                                        vrf,
                                        ingress_iface,
                                        action,
                                        v4_pbr,
                                        false,
                                        depth,
                                        visited,
                                        caches,
                                        result,
                                    )?;
                                }
                                if !v6_pbr.is_false() {
                                    self.execute_symbolic_action(
                                        arena,
                                        node,
                                        vrf,
                                        ingress_iface,
                                        action,
                                        v6_pbr,
                                        true,
                                        depth,
                                        visited,
                                        caches,
                                        result,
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
            visited.remove(key);
            return Ok(());
        }

        let step_res = self.route_vrf_fib_stage(
            arena,
            node,
            vrf,
            ingress_iface,
            fib_flows,
            depth,
            visited,
            caches,
            result,
        );
        visited.remove(key);
        step_res
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn route_vrf_fib_stage(
        &self,
        arena: &mut BddArena,
        node: &str,
        vrf: &str,
        ingress_iface: Option<&str>,
        fib_flows: BddId,
        depth: usize,
        visited: &mut BTreeSet<VisitKey>,
        caches: &mut SymbolicCaches,
        result: &mut ReachabilityResult,
    ) -> Result<(), BddLimitError> {
        let memo_eligible = self.dataplane.snapshot().device(node).is_none_or(|d| {
            d.model.security_zones.is_empty()
                && d.model.zone_policies.is_empty()
                && d.model.nat_rules.is_empty()
                && d.model.virtual_servers.is_empty()
        });

        if memo_eligible {
            let vrf_key = (node.to_string(), vrf.to_string());
            if let Some(summary) = caches.vrf_summaries.get(&vrf_key).cloned()
                && Self::can_apply_vrf_summary(
                    arena,
                    &summary,
                    depth,
                    visited,
                    fib_flows,
                    self.max_hops,
                )?
            {
                return Self::apply_vrf_summary(
                    arena,
                    &summary,
                    depth,
                    self.max_hops,
                    fib_flows,
                    caches,
                    result,
                );
            }

            if depth >= 1 {
                let visits = {
                    let entry = caches.vrf_visits.entry(vrf_key.clone()).or_insert(0);
                    *entry += 1;
                    *entry
                };

                if visits >= 2
                    && caches.building_vrf.is_empty()
                    && !caches.unmemoizable_vrf.contains(&vrf_key)
                {
                    caches.building_vrf.insert(vrf_key.clone());
                    let outer_tracker = caches.tracker.take();
                    caches.tracker = Some(SummaryTracker::new());
                    let mut local_visited = BTreeSet::new();
                    local_visited.insert((node.to_string(), vrf.to_string(), None));
                    let mut summary_result = ReachabilityResult::with_only_loops(caches.only_loops);

                    let summary_domain = if caches.query_constraint == BddId::TRUE {
                        BddId::TRUE
                    } else {
                        arena.or(caches.query_constraint, fib_flows)?
                    };

                    let build_res = self.route_vrf_fib_stage_inner(
                        arena,
                        node,
                        vrf,
                        None,
                        summary_domain,
                        0,
                        &mut local_visited,
                        caches,
                        &mut summary_result,
                    );
                    let finished_tracker = caches.tracker.take();
                    caches.tracker = outer_tracker;
                    caches.building_vrf.remove(&vrf_key);
                    build_res?;

                    if let Some(tracker) = finished_tracker {
                        if tracker.hit_depth_cap {
                            caches.unmemoizable_vrf.insert(vrf_key);
                        } else {
                            let summary = Arc::new(VrfSummary {
                                domain: summary_domain,
                                result: summary_result,
                                max_rel_depth: tracker.max_rel_depth,
                                touched_vrfs: tracker.touched_vrfs,
                            });
                            caches.vrf_summaries.insert(vrf_key, Arc::clone(&summary));
                            if Self::can_apply_vrf_summary(
                                arena,
                                &summary,
                                depth,
                                visited,
                                fib_flows,
                                self.max_hops,
                            )? {
                                return Self::apply_vrf_summary(
                                    arena,
                                    &summary,
                                    depth,
                                    self.max_hops,
                                    fib_flows,
                                    caches,
                                    result,
                                );
                            }
                        }
                    }
                }
            }
        }

        self.route_vrf_fib_stage_inner(
            arena,
            node,
            vrf,
            ingress_iface,
            fib_flows,
            depth,
            visited,
            caches,
            result,
        )
    }

    fn can_apply_vrf_summary(
        arena: &mut BddArena,
        summary: &VrfSummary,
        depth: usize,
        visited: &BTreeSet<VisitKey>,
        flows: BddId,
        max_hops: usize,
    ) -> Result<bool, BddLimitError> {
        if depth + summary.max_rel_depth >= max_hops {
            return Ok(false);
        }
        if summary.domain != BddId::TRUE && !arena.diff(flows, summary.domain)?.is_false() {
            return Ok(false);
        }
        for (anc_node, anc_vrf, _) in visited {
            let key = (anc_node.clone(), anc_vrf.clone());
            if let Some(&anc_bdd) = summary.touched_vrfs.get(&key)
                && !arena.and(flows, anc_bdd)?.is_false()
            {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn apply_vrf_summary(
        arena: &mut BddArena,
        summary: &VrfSummary,
        depth: usize,
        max_hops: usize,
        flows: BddId,
        caches: &mut SymbolicCaches,
        result: &mut ReachabilityResult,
    ) -> Result<(), BddLimitError> {
        if let Some(t) = caches.tracker.as_mut() {
            let sub_max = depth + summary.max_rel_depth;
            t.max_rel_depth = t.max_rel_depth.max(sub_max);
            if sub_max >= max_hops {
                t.hit_depth_cap = true;
            }
            for (tk, &tbdd) in &summary.touched_vrfs {
                let hit = arena.and(flows, tbdd)?;
                if !hit.is_false() {
                    let add_bdd = if t.nat_depth == 0 { hit } else { BddId::TRUE };
                    let prev = t.touched_vrfs.get(tk).copied().unwrap_or(BddId::FALSE);
                    if prev != BddId::TRUE {
                        let merged = arena.or(prev, add_bdd)?;
                        t.touched_vrfs.insert(tk.clone(), merged);
                    }
                }
            }
        }
        for (&disp, &disp_bdd) in summary.result.dispositions() {
            let hit = arena.and(flows, disp_bdd)?;
            result.record(arena, disp, hit)?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn route_vrf_fib_stage_inner(
        &self,
        arena: &mut BddArena,
        node: &str,
        vrf: &str,
        ingress_iface: Option<&str>,
        fib_flows: BddId,
        depth: usize,
        visited: &mut BTreeSet<VisitKey>,
        caches: &mut SymbolicCaches,
        result: &mut ReachabilityResult,
    ) -> Result<(), BddLimitError> {
        let after_lb = if self
            .dataplane
            .snapshot()
            .device(node)
            .is_some_and(|d| !d.model.virtual_servers.is_empty())
        {
            self.apply_symbolic_lb(
                arena,
                node,
                vrf,
                ingress_iface,
                fib_flows,
                depth,
                visited,
                caches,
                result,
            )?
        } else {
            fib_flows
        };
        if after_lb.is_false() {
            return Ok(());
        }

        let Some(fib) = self.dataplane.vrf_fib(node, vrf) else {
            return result.record(arena, FlowDisposition::NoRoute, after_lb);
        };

        let v4_flows = arena.and(after_lb, caches.ipv4_only)?;
        let v6_flows = arena.and(after_lb, caches.ipv6_only)?;

        if !v4_flows.is_false() {
            self.route_ipv4_fib(
                arena,
                node,
                vrf,
                ingress_iface,
                fib,
                v4_flows,
                depth,
                visited,
                caches,
                result,
            )?;
        }
        if !v6_flows.is_false() {
            self.route_ipv6_fib(
                arena,
                node,
                vrf,
                ingress_iface,
                fib,
                v6_flows,
                depth,
                visited,
                caches,
                result,
            )?;
        }

        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_symbolic_lb(
        &self,
        arena: &mut BddArena,
        node: &str,
        vrf: &str,
        ingress_iface: Option<&str>,
        flows: BddId,
        depth: usize,
        visited: &mut BTreeSet<VisitKey>,
        caches: &mut SymbolicCaches,
        result: &mut ReachabilityResult,
    ) -> Result<BddId, BddLimitError> {
        let lb_part = partition_symbolic_lb(arena, self.dataplane, node, vrf, flows)?;
        result.record(arena, FlowDisposition::DeniedIn, lb_part.denied_in)?;
        result.record(arena, FlowDisposition::NoRoute, lb_part.no_route)?;
        for branch in &lb_part.branches {
            let Some(action) = &branch.fib_action else {
                result.record(arena, FlowDisposition::NoRoute, branch.matched)?;
                continue;
            };
            let mut sub_result = ReachabilityResult::with_only_loops(result.only_loops);
            caches.enter_nat();
            let step_res = self.execute_symbolic_action(
                arena,
                node,
                vrf,
                ingress_iface,
                action,
                branch.transformed,
                branch.member_ip.is_ipv6(),
                depth,
                visited,
                caches,
                &mut sub_result,
            );
            caches.exit_nat();
            step_res?;
            for (&disp, &post_bdd) in sub_result.dispositions() {
                let pre_bdd = symbolic_lb_pullback(arena, branch, post_bdd)?;
                result.record(arena, disp, pre_bdd)?;
            }
        }
        Ok(lb_part.unmatched)
    }

    #[allow(clippy::too_many_arguments)]
    fn route_ipv4_fib(
        &self,
        arena: &mut BddArena,
        node: &str,
        vrf: &str,
        ingress_iface: Option<&str>,
        fib: &crate::fib::VrfFib,
        remaining: BddId,
        depth: usize,
        visited: &mut BTreeSet<VisitKey>,
        caches: &mut SymbolicCaches,
        result: &mut ReachabilityResult,
    ) -> Result<(), BddLimitError> {
        let key = (node.to_string(), vrf.to_string());
        let partition = if let Some(cached) = caches.fib_v4.get(&key) {
            Arc::clone(cached)
        } else {
            let built = Arc::new(fib.compile_ipv4_bdd_partition(arena)?);
            caches.fib_v4.insert(key, Arc::clone(&built));
            built
        };

        let no_route = arena.and(remaining, partition.1)?;
        result.record(arena, FlowDisposition::NoRoute, no_route)?;
        for (action, action_bdd) in &partition.0 {
            let grouped_flows = arena.and(remaining, *action_bdd)?;
            if grouped_flows.is_false() {
                continue;
            }
            self.execute_symbolic_action(
                arena,
                node,
                vrf,
                ingress_iface,
                action,
                grouped_flows,
                false,
                depth,
                visited,
                caches,
                result,
            )?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn route_ipv6_fib(
        &self,
        arena: &mut BddArena,
        node: &str,
        vrf: &str,
        ingress_iface: Option<&str>,
        fib: &crate::fib::VrfFib,
        remaining: BddId,
        depth: usize,
        visited: &mut BTreeSet<VisitKey>,
        caches: &mut SymbolicCaches,
        result: &mut ReachabilityResult,
    ) -> Result<(), BddLimitError> {
        let key = (node.to_string(), vrf.to_string());
        let partition = if let Some(cached) = caches.fib_v6.get(&key) {
            Arc::clone(cached)
        } else {
            let built = Arc::new(fib.compile_ipv6_bdd_partition(arena)?);
            caches.fib_v6.insert(key, Arc::clone(&built));
            built
        };

        let no_route = arena.and(remaining, partition.1)?;
        result.record(arena, FlowDisposition::NoRoute, no_route)?;
        for (action, action_bdd) in &partition.0 {
            let grouped_flows = arena.and(remaining, *action_bdd)?;
            if grouped_flows.is_false() {
                continue;
            }
            self.execute_symbolic_action(
                arena,
                node,
                vrf,
                ingress_iface,
                action,
                grouped_flows,
                true,
                depth,
                visited,
                caches,
                result,
            )?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn execute_symbolic_action(
        &self,
        arena: &mut BddArena,
        node: &str,
        vrf: &str,
        ingress_iface: Option<&str>,
        action: &FibAction,
        flows: BddId,
        is_v6: bool,
        depth: usize,
        visited: &mut BTreeSet<VisitKey>,
        caches: &mut SymbolicCaches,
        result: &mut ReachabilityResult,
    ) -> Result<(), BddLimitError> {
        match action {
            FibAction::Accept => result.record(arena, FlowDisposition::Accepted, flows),
            FibAction::DropNullRoute => result.record(arena, FlowDisposition::NullRouted, flows),
            FibAction::NextVrf(next_vrf) => self.propagate(
                arena,
                node,
                next_vrf,
                None,
                flows,
                depth + 1,
                visited,
                caches,
                result,
            ),
            FibAction::DeliverToSubnet { iface } => self.symbolic_deliver_to_subnet(
                arena,
                node,
                vrf,
                ingress_iface,
                iface,
                flows,
                is_v6,
                depth,
                visited,
                caches,
                result,
            ),
            FibAction::Forward {
                egress_iface,
                arp_ip,
            } => self.symbolic_forward(
                arena,
                node,
                vrf,
                ingress_iface,
                egress_iface,
                *arp_ip,
                flows,
                is_v6,
                depth,
                visited,
                caches,
                result,
            ),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn symbolic_deliver_to_subnet(
        &self,
        arena: &mut BddArena,
        node: &str,
        vrf: &str,
        ingress_iface: Option<&str>,
        iface: &str,
        flows: BddId,
        is_v6: bool,
        depth: usize,
        visited: &mut BTreeSet<VisitKey>,
        caches: &mut SymbolicCaches,
        result: &mut ReachabilityResult,
    ) -> Result<(), BddLimitError> {
        let (flows, zone_denied) =
            self.apply_zone_policy(arena, node, ingress_iface, iface, flows, &mut caches.zones)?;
        result.record(arena, FlowDisposition::DeniedOut, zone_denied)?;
        if flows.is_false() {
            return Ok(());
        }
        if !is_v6
            && let Some(device) = self.dataplane.snapshot().device(node)
            && !device.model.nat_rules.is_empty()
        {
            let (snat_matches, unmatched) = partition_symbolic_nat(
                arena,
                &device.model,
                vrf,
                Some(iface),
                NatDirection::Source,
                flows,
            )?;
            for m in snat_matches {
                let mut sub_result = ReachabilityResult::with_only_loops(result.only_loops);
                caches.enter_nat();
                let step_res = self.symbolic_deliver_to_subnet_inner(
                    arena,
                    node,
                    iface,
                    m.transformed,
                    is_v6,
                    depth,
                    visited,
                    caches,
                    &mut sub_result,
                );
                caches.exit_nat();
                step_res?;
                pullback_nat_result(arena, &m, &sub_result, result)?;
            }
            return self.symbolic_deliver_to_subnet_inner(
                arena, node, iface, unmatched, is_v6, depth, visited, caches, result,
            );
        }
        self.symbolic_deliver_to_subnet_inner(
            arena, node, iface, flows, is_v6, depth, visited, caches, result,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn symbolic_deliver_to_subnet_inner(
        &self,
        arena: &mut BddArena,
        node: &str,
        iface: &str,
        flows: BddId,
        is_v6: bool,
        depth: usize,
        visited: &mut BTreeSet<VisitKey>,
        caches: &mut SymbolicCaches,
        result: &mut ReachabilityResult,
    ) -> Result<(), BddLimitError> {
        if flows.is_false() {
            return Ok(());
        }
        let (egress_ok, denied) =
            self.apply_interface_acl(arena, node, iface, false, flows, caches)?;
        result.record(arena, FlowDisposition::DeniedOut, denied)?;
        if egress_ok.is_false() {
            return Ok(());
        }

        let endpoint = NodeInterface::new(node.to_string(), iface.to_string());
        let peers: Vec<&Layer3Edge> = self
            .dataplane
            .topology()
            .layer3
            .neighbors(&endpoint)
            .into_iter()
            .filter(|edge| edge.ip2.is_ipv6() == is_v6)
            .collect();

        let mut any_peer_dst = BddId::FALSE;
        for peer in &peers {
            let peer_dst = caches.dst_host(arena, peer.ip2)?;
            any_peer_dst = arena.or(any_peer_dst, peer_dst)?;
            let to_peer = arena.and(egress_ok, peer_dst)?;
            if !to_peer.is_false() {
                self.propagate_across_edge(arena, peer, to_peer, depth, visited, caches, result)?;
            }
        }

        let delivered = arena.diff(egress_ok, any_peer_dst)?;
        result.record(arena, FlowDisposition::DeliveredToSubnet, delivered)
    }

    #[allow(clippy::too_many_arguments)]
    fn symbolic_forward(
        &self,
        arena: &mut BddArena,
        node: &str,
        vrf: &str,
        ingress_iface: Option<&str>,
        egress_iface: &str,
        arp_ip: Option<IpAddr>,
        flows: BddId,
        is_v6: bool,
        depth: usize,
        visited: &mut BTreeSet<VisitKey>,
        caches: &mut SymbolicCaches,
        result: &mut ReachabilityResult,
    ) -> Result<(), BddLimitError> {
        let (flows, zone_denied) = self.apply_zone_policy(
            arena,
            node,
            ingress_iface,
            egress_iface,
            flows,
            &mut caches.zones,
        )?;
        result.record(arena, FlowDisposition::DeniedOut, zone_denied)?;
        if flows.is_false() {
            return Ok(());
        }
        if !is_v6
            && let Some(device) = self.dataplane.snapshot().device(node)
            && !device.model.nat_rules.is_empty()
        {
            let (snat_matches, unmatched) = partition_symbolic_nat(
                arena,
                &device.model,
                vrf,
                Some(egress_iface),
                NatDirection::Source,
                flows,
            )?;
            for m in snat_matches {
                let mut sub_result = ReachabilityResult::with_only_loops(result.only_loops);
                caches.enter_nat();
                let step_res = self.symbolic_forward_inner(
                    arena,
                    node,
                    egress_iface,
                    arp_ip,
                    m.transformed,
                    is_v6,
                    depth,
                    visited,
                    caches,
                    &mut sub_result,
                );
                caches.exit_nat();
                step_res?;
                pullback_nat_result(arena, &m, &sub_result, result)?;
            }
            return self.symbolic_forward_inner(
                arena,
                node,
                egress_iface,
                arp_ip,
                unmatched,
                is_v6,
                depth,
                visited,
                caches,
                result,
            );
        }
        self.symbolic_forward_inner(
            arena,
            node,
            egress_iface,
            arp_ip,
            flows,
            is_v6,
            depth,
            visited,
            caches,
            result,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn symbolic_forward_inner(
        &self,
        arena: &mut BddArena,
        node: &str,
        egress_iface: &str,
        arp_ip: Option<IpAddr>,
        flows: BddId,
        is_v6: bool,
        depth: usize,
        visited: &mut BTreeSet<VisitKey>,
        caches: &mut SymbolicCaches,
        result: &mut ReachabilityResult,
    ) -> Result<(), BddLimitError> {
        if flows.is_false() {
            return Ok(());
        }
        let (egress_ok, denied) =
            self.apply_interface_acl(arena, node, egress_iface, false, flows, caches)?;
        result.record(arena, FlowDisposition::DeniedOut, denied)?;
        if egress_ok.is_false() {
            return Ok(());
        }

        let endpoint = NodeInterface::new(node.to_string(), egress_iface.to_string());
        let peers: Vec<&Layer3Edge> = self
            .dataplane
            .topology()
            .layer3
            .neighbors(&endpoint)
            .into_iter()
            .filter(|edge| edge.ip2.is_ipv6() == is_v6)
            .collect();

        if let Some(target_ip) = arp_ip {
            let matching: Vec<&Layer3Edge> = peers
                .into_iter()
                .filter(|edge| edge.ip2 == target_ip)
                .collect();
            if matching.is_empty() {
                return result.record(arena, FlowDisposition::NeighborUnreachable, egress_ok);
            }
            for peer in matching {
                self.propagate_across_edge(arena, peer, egress_ok, depth, visited, caches, result)?;
            }
            return Ok(());
        }

        // Interface-only static route: exact dst_ip peer matches first, remaining flows
        // go to all peers (if any) or ExitsNetwork (if no peers exist).
        let mut any_peer_dst = BddId::FALSE;
        for peer in &peers {
            let peer_dst = caches.dst_host(arena, peer.ip2)?;
            any_peer_dst = arena.or(any_peer_dst, peer_dst)?;
            let to_peer = arena.and(egress_ok, peer_dst)?;
            if !to_peer.is_false() {
                self.propagate_across_edge(arena, peer, to_peer, depth, visited, caches, result)?;
            }
        }

        let unmatched = arena.diff(egress_ok, any_peer_dst)?;
        if unmatched.is_false() {
            return Ok(());
        }
        if peers.is_empty() {
            return result.record(arena, FlowDisposition::ExitsNetwork, unmatched);
        }
        for peer in peers {
            self.propagate_across_edge(arena, peer, unmatched, depth, visited, caches, result)?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn propagate_across_edge(
        &self,
        arena: &mut BddArena,
        peer: &Layer3Edge,
        flows: BddId,
        depth: usize,
        visited: &mut BTreeSet<VisitKey>,
        caches: &mut SymbolicCaches,
        result: &mut ReachabilityResult,
    ) -> Result<(), BddLimitError> {
        let forwarded = if peer.inline_nfv_chain.is_empty() {
            flows
        } else {
            let (permitted, denied) = apply_symbolic_inline_nfv_chain(
                arena,
                self.dataplane,
                &peer.inline_nfv_chain,
                flows,
            )?;
            result.record(arena, FlowDisposition::DeniedIn, denied)?;
            permitted
        };
        if forwarded.is_false() {
            return Ok(());
        }
        let next_vrf = self
            .interface_vrf(&peer.node2.node, &peer.node2.interface)
            .unwrap_or_else(|| peer.vrf.clone());
        self.propagate(
            arena,
            &peer.node2.node,
            &next_vrf,
            Some(&peer.node2.interface),
            forwarded,
            depth + 1,
            visited,
            caches,
            result,
        )
    }

    fn apply_zone_policy(
        &self,
        arena: &mut BddArena,
        node: &str,
        ingress_iface: Option<&str>,
        egress_iface: &str,
        flows: BddId,
        zone_cache: &mut FxHashMap<ZoneCacheKey, CompiledZonePolicy>,
    ) -> Result<(BddId, BddId), BddLimitError> {
        let Some(ingress) = ingress_iface else {
            return Ok((flows, BddId::FALSE));
        };
        let Some(device) = self.dataplane.snapshot().device(node) else {
            return Ok((flows, BddId::FALSE));
        };
        if device.model.security_zones.is_empty() && device.model.zone_policies.is_empty() {
            return Ok((flows, BddId::FALSE));
        }
        let Some(src_zone) = interface_security_zone(&device.model, ingress) else {
            return Ok((flows, BddId::FALSE));
        };
        let Some(dst_zone) = interface_security_zone(&device.model, egress_iface) else {
            return Ok((flows, BddId::FALSE));
        };

        let key = (
            node.to_string(),
            src_zone.name.clone(),
            dst_zone.name.clone(),
        );
        let compiled = if let Some(&cached) = zone_cache.get(&key) {
            cached
        } else {
            let c =
                compile_zone_policy_to_bdds(arena, &device.model, &src_zone.name, &dst_zone.name)?;
            zone_cache.insert(key, c);
            c
        };

        let permitted = arena.and(flows, compiled.permit_bdd)?;
        let denied = arena.and(flows, compiled.deny_bdd)?;
        Ok((permitted, denied))
    }

    fn apply_interface_acl(
        &self,
        arena: &mut BddArena,
        node: &str,
        iface: &str,
        ingress: bool,
        flows: BddId,
        caches: &mut SymbolicCaches,
    ) -> Result<(BddId, BddId), BddLimitError> {
        let has_v4 = self.lookup_ipv4_acl(node, iface, ingress).is_some();
        let has_v6 = self.lookup_ipv6_acl(node, iface, ingress).is_some();
        if !has_v4 && !has_v6 {
            return Ok((flows, BddId::FALSE));
        }

        let v4_in = arena.and(flows, caches.ipv4_only)?;
        let v6_in = arena.and(flows, caches.ipv6_only)?;

        let (v4_perm, v4_deny) = if v4_in.is_false() {
            (BddId::FALSE, BddId::FALSE)
        } else if has_v4
            && let Some(compiled) =
                self.compiled_ipv4_acl(arena, node, iface, ingress, &mut caches.acls)?
        {
            (
                arena.and(v4_in, compiled.permit_bdd)?,
                arena.and(v4_in, compiled.deny_bdd)?,
            )
        } else {
            (v4_in, BddId::FALSE)
        };

        let (v6_perm, v6_deny) = if v6_in.is_false() {
            (BddId::FALSE, BddId::FALSE)
        } else if has_v6
            && let Some(compiled) =
                self.compiled_ipv6_acl(arena, node, iface, ingress, &mut caches.acls)?
        {
            (
                arena.and(v6_in, compiled.permit_bdd)?,
                arena.and(v6_in, compiled.deny_bdd)?,
            )
        } else {
            (v6_in, BddId::FALSE)
        };

        let permitted = arena.or(v4_perm, v6_perm)?;
        let denied = arena.or(v4_deny, v6_deny)?;
        Ok((permitted, denied))
    }

    fn compiled_ipv4_acl(
        &self,
        arena: &mut BddArena,
        node: &str,
        iface: &str,
        ingress: bool,
        acl_cache: &mut FxHashMap<AclCacheKey, CompiledAcl>,
    ) -> Result<Option<CompiledAcl>, BddLimitError> {
        let key = (node.to_string(), iface.to_string(), ingress, false);
        if let Some(cached) = acl_cache.get(&key) {
            return Ok(Some(cached.clone()));
        }
        let Some(acl) = self.lookup_ipv4_acl(node, iface, ingress) else {
            return Ok(None);
        };
        let compiled = if let Some(device) = self.dataplane.snapshot().device(node) {
            let expanded = expand_object_groups_cow(&device.model, acl);
            compile_acl_to_bdds(arena, &expanded)?
        } else {
            compile_acl_to_bdds(arena, acl)?
        };
        acl_cache.insert(key, compiled.clone());
        Ok(Some(compiled))
    }

    fn compiled_ipv6_acl(
        &self,
        arena: &mut BddArena,
        node: &str,
        iface: &str,
        ingress: bool,
        acl_cache: &mut FxHashMap<AclCacheKey, CompiledAcl>,
    ) -> Result<Option<CompiledAcl>, BddLimitError> {
        let key = (node.to_string(), iface.to_string(), ingress, true);
        if let Some(cached) = acl_cache.get(&key) {
            return Ok(Some(cached.clone()));
        }
        let Some(acl) = self.lookup_ipv6_acl(node, iface, ingress) else {
            return Ok(None);
        };
        let compiled = compile_ipv6_acl_to_bdds(arena, acl)?;
        acl_cache.insert(key, compiled.clone());
        Ok(Some(compiled))
    }

    fn lookup_ipv4_acl(&self, node: &str, iface: &str, ingress: bool) -> Option<&IpAccessList> {
        if let Some(device) = self.dataplane.snapshot().device(node) {
            let iface_cfg = device.model.interfaces.get(iface)?;
            let name = if ingress {
                iface_cfg.ingress_ipv4_acl.as_deref()?
            } else {
                iface_cfg.egress_ipv4_acl.as_deref()?
            };
            return device.model.ipv4_acls.get(name);
        }
        if let Some(host) = self.dataplane.snapshot().host(node)
            && host.interface == iface
        {
            return if ingress {
                host.ingress_ipv4_acl.as_ref()
            } else {
                host.egress_ipv4_acl.as_ref()
            };
        }
        None
    }

    fn lookup_ipv6_acl(&self, node: &str, iface: &str, ingress: bool) -> Option<&Ipv6AccessList> {
        if let Some(device) = self.dataplane.snapshot().device(node) {
            let iface_cfg = device.model.interfaces.get(iface)?;
            let name = if ingress {
                iface_cfg.ingress_ipv6_acl.as_deref()?
            } else {
                iface_cfg.egress_ipv6_acl.as_deref()?
            };
            return device.model.ipv6_acls.get(name);
        }
        if let Some(host) = self.dataplane.snapshot().host(node)
            && host.interface == iface
        {
            return if ingress {
                host.ingress_ipv6_acl.as_ref()
            } else {
                host.egress_ipv6_acl.as_ref()
            };
        }
        None
    }
}

fn pullback_nat_result(
    arena: &mut BddArena,
    nat_match: &SymbolicNatMatch,
    sub_result: &ReachabilityResult,
    target: &mut ReachabilityResult,
) -> Result<(), BddLimitError> {
    for (&disp, &post_bdd) in sub_result.dispositions() {
        let pre_bdd = symbolic_preimage_ipv4(
            arena,
            nat_match.matched,
            post_bdd,
            nat_match.direction,
            nat_match.target_prefix,
            nat_match.rewrite_prefix_len,
        )?;
        target.record(arena, disp, pre_bdd)?;
    }
    Ok(())
}
