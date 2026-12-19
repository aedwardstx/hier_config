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
use hier_config_ir::{AclAction, DEFAULT_VRF, IpAccessList, Ipv6AccessList, NatDirection};
use hier_config_topology::{Layer3Edge, NodeInterface};
use rustc_hash::FxHashMap;

use crate::Dataplane;
use crate::acl::{
    CompiledAcl, compile_acl_to_bdds, compile_acl_to_bdds_with_config_for_interface,
    compile_ipv6_acl_to_bdds, compile_ipv6_acl_to_bdds_with_config_for_interface,
    encode_ipv4_acl_line, encode_ipv6_acl_line,
};
use crate::bdd::{BddArena, BddId, BddLimitError};
use crate::fib::{FibAction, RelativeVrfFib, VrfFib};
use crate::firewall::{ZonePolicyBddCache, ZonePolicyIndex, resolve_local_accept_zone};
use crate::header_space::{
    Flow, HEADER_VAR_COUNT, HeaderSpace, Ipv4Prefix as HsIpv4Prefix, Ipv6Prefix as HsIpv6Prefix,
    VAR_DSCP_BASE, VAR_DST_IP_BASE, VAR_DST_PORT_BASE, VAR_IP_PROTOCOL_BASE, VAR_IP_VERSION,
    VAR_SRC_IP_BASE, VAR_SRC_PORT_BASE,
};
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
    local_proxy_arp_edges, resolve_effective_urpf, resolve_static_arp_target, urpf_actions_pass,
};

type VisitKey = (String, String, Option<String>);
type VrfKey = (String, String);
type AclCacheKey = (String, String, String, bool, bool);
type UrpfCacheKey = (String, String, String, UrpfMode, bool);
type FibPartition = Arc<(Vec<(FibAction, BddId)>, BddId)>;

const CONSTRAINED_LINEAR_THRESHOLD: usize = 128;
const GC_MIN_LIVE_NODES: usize = 65_536;

#[derive(Clone)]
enum ConstrainedFibPlan {
    Uniform(Arc<[FibAction]>),
    Partition(FibPartition),
    FallbackFull,
}

struct RelativeFibBddPartitionV4 {
    by_action_set: Vec<(u32, BddId)>,
    no_route: BddId,
    sorted_entries: Vec<(u32, u8, u32)>,
}

struct RelativeFibBddPartitionV6 {
    by_action_set: Vec<(u32, BddId)>,
    no_route: BddId,
    sorted_entries: Vec<(u128, u8, u32)>,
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
}

struct VrfSummary {
    result: ReachabilityResult,
    max_rel_depth: usize,
    touched_vrfs: Vec<(VrfKey, BddId)>,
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
    dst_v4_prefixes: FxHashMap<HsIpv4Prefix, BddId>,
    dst_v6_prefixes: FxHashMap<HsIpv6Prefix, BddId>,
    owned_dst_by_iface: FxHashMap<(String, String, bool), BddId>,
    owned_v4_sorted: Option<Vec<u32>>,
    owned_v6_sorted: Option<Vec<u128>>,
    all_owned_dst_v4: Option<BddId>,
    all_owned_dst_v6: Option<BddId>,
    fib_v4: FxHashMap<VrfKey, FibPartition>,
    fib_v6: FxHashMap<VrfKey, FibPartition>,
    constrained_fib_v4: FxHashMap<(VrfKey, HsIpv4Prefix), ConstrainedFibPlan>,
    constrained_fib_v6: FxHashMap<(VrfKey, HsIpv6Prefix), ConstrainedFibPlan>,
    relative_fib_v4: FxHashMap<usize, Arc<RelativeFibBddPartitionV4>>,
    relative_fib_v6: FxHashMap<usize, Arc<RelativeFibBddPartitionV6>>,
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
            dst_v4_prefixes: FxHashMap::default(),
            dst_v6_prefixes: FxHashMap::default(),
            owned_dst_by_iface: FxHashMap::default(),
            owned_v4_sorted: None,
            owned_v6_sorted: None,
            all_owned_dst_v4: None,
            all_owned_dst_v6: None,
            fib_v4: FxHashMap::default(),
            fib_v6: FxHashMap::default(),
            constrained_fib_v4: FxHashMap::default(),
            constrained_fib_v6: FxHashMap::default(),
            relative_fib_v4: FxHashMap::default(),
            relative_fib_v6: FxHashMap::default(),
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
        roots.extend(self.dst_v4_prefixes.values().copied());
        roots.extend(self.dst_v6_prefixes.values().copied());
        roots.extend(self.owned_dst_by_iface.values().copied());
        roots.extend(self.all_owned_dst_v4);
        roots.extend(self.all_owned_dst_v6);
        if let Some(dnat) = self.active_hop_dnat {
            match dnat {
                SymbolicAnyNatMatch::V4(m) => {
                    roots.push(m.matched);
                    roots.push(m.transformed);
                }
                SymbolicAnyNatMatch::V6(m) => {
                    roots.push(m.matched);
                    roots.push(m.transformed);
                }
            }
        }
        self.collect_fib_and_summary_roots(roots);
    }

    fn collect_fib_and_summary_roots(&self, roots: &mut Vec<BddId>) {
        for part in self.fib_v4.values().chain(self.fib_v6.values()) {
            roots.push(part.1);
            for &(_, bdd) in &part.0 {
                roots.push(bdd);
            }
        }
        for plan in self
            .constrained_fib_v4
            .values()
            .chain(self.constrained_fib_v6.values())
        {
            if let ConstrainedFibPlan::Partition(part) = plan {
                roots.push(part.1);
                for &(_, bdd) in &part.0 {
                    roots.push(bdd);
                }
            }
        }
        for rel in self.relative_fib_v4.values() {
            roots.push(rel.no_route);
            for &(_, bdd) in &rel.by_action_set {
                roots.push(bdd);
            }
        }
        for rel in self.relative_fib_v6.values() {
            roots.push(rel.no_route);
            for &(_, bdd) in &rel.by_action_set {
                roots.push(bdd);
            }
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

    fn ensure_owned_v4_sorted(&mut self, dataplane: &Dataplane) {
        if self.owned_v4_sorted.is_some() {
            return;
        }
        let snapshot = dataplane.snapshot();
        let mut ips = Vec::new();
        for dev in snapshot.devices().values() {
            for iface in dev.neutral.interfaces.values() {
                if !iface.is_enabled() {
                    continue;
                }
                for p in iface.ipv4_addresses() {
                    ips.push(p.addr().to_bits());
                }
            }
        }
        for host in snapshot.hosts().values() {
            for p in &host.ipv4_addresses {
                ips.push(p.addr().to_bits());
            }
        }
        ips.sort_unstable();
        ips.dedup();
        self.owned_v4_sorted = Some(ips);
    }

    fn ensure_owned_v6_sorted(&mut self, dataplane: &Dataplane) {
        if self.owned_v6_sorted.is_some() {
            return;
        }
        let snapshot = dataplane.snapshot();
        let mut ips = Vec::new();
        for dev in snapshot.devices().values() {
            for iface in dev.neutral.interfaces.values() {
                if !iface.is_enabled() {
                    continue;
                }
                for p in iface.ipv6_addresses() {
                    ips.push(p.addr().to_bits());
                }
            }
        }
        for host in snapshot.hosts().values() {
            for p in &host.ipv6_addresses {
                ips.push(p.addr().to_bits());
            }
        }
        ips.sort_unstable();
        ips.dedup();
        self.owned_v6_sorted = Some(ips);
    }

    fn is_owned_ipv4(&mut self, dataplane: &Dataplane, ip: Ipv4Addr) -> bool {
        self.ensure_owned_v4_sorted(dataplane);
        self.owned_v4_sorted
            .as_deref()
            .is_some_and(|ips| ips.binary_search(&ip.to_bits()).is_ok())
    }

    fn is_owned_ipv6(&mut self, dataplane: &Dataplane, ip: Ipv6Addr) -> bool {
        self.ensure_owned_v6_sorted(dataplane);
        self.owned_v6_sorted
            .as_deref()
            .is_some_and(|ips| ips.binary_search(&ip.to_bits()).is_ok())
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
        let cache_key = (node.to_string(), iface_name.to_string(), is_v6);
        if let Some(&cached) = self.owned_dst_by_iface.get(&cache_key) {
            return Ok(cached);
        }
        let snapshot = dataplane.snapshot();
        let Some(egress_if) = snapshot
            .device(node)
            .and_then(|d| d.neutral.interfaces.get(iface_name))
        else {
            let owned = self.all_owned_dst_bdd(arena, dataplane, is_v6)?;
            self.owned_dst_by_iface.insert(cache_key, owned);
            return Ok(owned);
        };
        if is_v6 {
            if egress_if.ipv6_addresses().is_empty() {
                let owned = self.all_owned_dst_bdd(arena, dataplane, true)?;
                self.owned_dst_by_iface.insert(cache_key, owned);
                return Ok(owned);
            }
            self.ensure_owned_v6_sorted(dataplane);
            let mut matched_ips = Vec::new();
            if let Some(sorted) = self.owned_v6_sorted.as_deref() {
                for s in egress_if.ipv6_addresses() {
                    let net = s.network().to_bits();
                    let plen = s.prefix_len();
                    let end = if plen == 0 {
                        u128::MAX
                    } else if plen >= 128 {
                        net
                    } else {
                        net | (!0u128 >> plen)
                    };
                    let start_idx = sorted.partition_point(|&ip| ip < net);
                    for &ip in &sorted[start_idx..] {
                        if ip > end {
                            break;
                        }
                        matched_ips.push(ip);
                    }
                }
            }
            let mut owned = BddId::FALSE;
            for ip in matched_ips {
                let host = self.dst_host(arena, IpAddr::V6(Ipv6Addr::from_bits(ip)))?;
                owned = arena.or(owned, host)?;
            }
            self.owned_dst_by_iface.insert(cache_key, owned);
            Ok(owned)
        } else {
            if egress_if.ipv4_addresses().is_empty() {
                let owned = self.all_owned_dst_bdd(arena, dataplane, false)?;
                self.owned_dst_by_iface.insert(cache_key, owned);
                return Ok(owned);
            }
            self.ensure_owned_v4_sorted(dataplane);
            let mut matched_ips = Vec::new();
            if let Some(sorted) = self.owned_v4_sorted.as_deref() {
                for s in egress_if.ipv4_addresses() {
                    let net = s.network().to_bits();
                    let plen = s.prefix_len();
                    let end = if plen == 0 {
                        u32::MAX
                    } else if plen >= 32 {
                        net
                    } else {
                        net | (!0u32 >> plen)
                    };
                    let start_idx = sorted.partition_point(|&ip| ip < net);
                    for &ip in &sorted[start_idx..] {
                        if ip > end {
                            break;
                        }
                        matched_ips.push(ip);
                    }
                }
            }
            let mut owned = BddId::FALSE;
            for ip in matched_ips {
                let host = self.dst_host(arena, IpAddr::V4(Ipv4Addr::from_bits(ip)))?;
                owned = arena.or(owned, host)?;
            }
            self.owned_dst_by_iface.insert(cache_key, owned);
            Ok(owned)
        }
    }

    fn all_owned_dst_bdd(
        &mut self,
        arena: &mut BddArena,
        dataplane: &Dataplane,
        is_v6: bool,
    ) -> Result<BddId, BddLimitError> {
        if let Some(cached) = if is_v6 {
            self.all_owned_dst_v6
        } else {
            self.all_owned_dst_v4
        } {
            return Ok(cached);
        }

        let mut owned = BddId::FALSE;
        if is_v6 {
            self.ensure_owned_v6_sorted(dataplane);
            let ips = self.owned_v6_sorted.clone().unwrap_or_default();
            for ip in ips {
                let host = self.dst_host(arena, IpAddr::V6(Ipv6Addr::from_bits(ip)))?;
                owned = arena.or(owned, host)?;
            }
            self.all_owned_dst_v6 = Some(owned);
        } else {
            self.ensure_owned_v4_sorted(dataplane);
            let ips = self.owned_v4_sorted.clone().unwrap_or_default();
            for ip in ips {
                let host = self.dst_host(arena, IpAddr::V4(Ipv4Addr::from_bits(ip)))?;
                owned = arena.or(owned, host)?;
            }
            self.all_owned_dst_v4 = Some(owned);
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
    if bdd.is_false() {
        return Ok((None, 0));
    }
    let mut current = bdd;
    let mut evaluated = 0usize;
    for &pref in preferences {
        if is_singleton_flow(arena, current) {
            break;
        }
        evaluated += 1;
        if pref.is_true() || pref.is_false() {
            continue;
        }
        let candidate = arena.and(current, pref)?;
        if !candidate.is_false() {
            current = candidate;
        }
    }
    Ok((HeaderSpace::sat_flow(arena, current), evaluated))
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
        if starts.is_empty() {
            return Ok(Vec::new());
        }
        if header_constraint.is_false() {
            return Ok(vec![ReachabilityResult::default(); starts.len()]);
        }
        let pinned_prefix = arena.allocated_slots();
        let mut caches = SymbolicCaches::new(arena, header_constraint)?;
        caches.is_multi_start = starts.len() > 1;
        let mut gc_threshold = arena.node_count().saturating_mul(2).max(GC_MIN_LIVE_NODES);
        let mut out = Vec::with_capacity(starts.len());
        for start in starts {
            out.push(self.reachability_with_caches(
                arena,
                start,
                header_constraint,
                &mut caches,
            )?);
            if arena.node_count() >= gc_threshold {
                let mut roots = Vec::new();
                roots.push(header_constraint);
                caches.collect_roots(&mut roots);
                for res in &out {
                    res.collect_roots(&mut roots);
                }
                arena.collect_garbage_since(pinned_prefix, &roots);
                gc_threshold = arena.node_count().saturating_mul(2).max(GC_MIN_LIVE_NODES);
            }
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
        let pinned_prefix = arena.allocated_slots();
        let mut caches = SymbolicCaches::new(arena, header_constraint)?;
        caches.is_multi_start = starts.len() > 1;
        caches.only_loops = true;
        let mut gc_threshold = arena.node_count().saturating_mul(2).max(GC_MIN_LIVE_NODES);
        let mut out = Vec::with_capacity(starts.len());
        for start in starts {
            let res =
                self.reachability_with_caches(arena, start, header_constraint, &mut caches)?;
            out.push(res.bdd_for(FlowDisposition::Loop));
            if arena.node_count() >= gc_threshold {
                let mut roots = Vec::new();
                roots.push(header_constraint);
                caches.collect_roots(&mut roots);
                roots.extend(out.iter().copied());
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

        let Some((node, vrf, ingress_iface)) = self.resolve_start(start) else {
            result.record(arena, FlowDisposition::InsufficientInfo, header_constraint)?;
            return Ok(result);
        };

        let mut visited = Vec::with_capacity(8);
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
            let iface = device.neutral.interfaces.get(interface)?;
            return Some(iface.vrf().unwrap_or(DEFAULT_VRF).to_string());
        }
        if let Some(host) = self.dataplane.snapshot().host(node)
            && host.interface == interface
        {
            return Some(host.effective_vrf().to_string());
        }
        None
    }

    fn record_terminal(
        &self,
        arena: &mut BddArena,
        caches: &SymbolicCaches,
        result: &mut ReachabilityResult,
        disposition: FlowDisposition,
        flows: BddId,
    ) -> Result<(), BddLimitError> {
        if flows.is_false() {
            return Ok(());
        }
        if caches.satisfies_path_constraints(self.path_constraints) {
            result.record(arena, disposition, flows)?;
        }
        Ok(())
    }

    fn apply_urpf(
        &self,
        arena: &mut BddArena,
        node: &str,
        vrf: &str,
        ingress_iface: &str,
        flows: BddId,
        caches: &mut SymbolicCaches,
    ) -> Result<(BddId, BddId), BddLimitError> {
        let (mode, allow_default) =
            resolve_effective_urpf(self.dataplane, self.urpf, node, ingress_iface);
        if mode == UrpfMode::Disabled {
            return Ok((flows, BddId::FALSE));
        }
        let cache_key = (
            node.to_string(),
            vrf.to_string(),
            ingress_iface.to_string(),
            mode,
            allow_default,
        );
        let permit_bdd = if let Some(&cached) = caches.urpf_permits.get(&cache_key) {
            cached
        } else {
            let compiled = if let Some(fib) = self.dataplane.vrf_fib(node, vrf) {
                compile_urpf_permit_bdd(
                    arena,
                    fib,
                    ingress_iface,
                    mode,
                    allow_default,
                    caches.ipv4_only,
                    caches.ipv6_only,
                )?
            } else {
                BddId::FALSE
            };
            caches.urpf_permits.insert(cache_key, compiled);
            compiled
        };
        let permitted = arena.and(flows, permit_bdd)?;
        let denied = arena.diff(flows, permit_bdd)?;
        Ok((permitted, denied))
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn propagate(
        &self,
        arena: &mut BddArena,
        node: &str,
        vrf: &str,
        ingress_iface: Option<&str>,
        flows: BddId,
        depth: usize,
        visited: &mut Vec<VisitKey>,
        caches: &mut SymbolicCaches,
        result: &mut ReachabilityResult,
    ) -> Result<(), BddLimitError> {
        if flows.is_false() {
            return Ok(());
        }

        caches.record_hop(arena, node, vrf, depth, self.max_hops, flows)?;

        let already_visited_pos = visited
            .iter()
            .position(|(n, v, i)| n == node && v == vrf && i.as_deref() == ingress_iface);
        if let Some(pos) = already_visited_pos
            && let Some(t) = caches.tracker.as_mut()
            && pos < t.outer_visited_len
        {
            t.hit_outer_ancestor = true;
        }
        if depth >= self.max_hops || already_visited_pos.is_some() {
            return self.record_terminal(arena, caches, result, FlowDisposition::Loop, flows);
        }

        let after_ingress = if let Some(iface) = ingress_iface {
            let (urpf_ok, urpf_denied) = self.apply_urpf(arena, node, vrf, iface, flows, caches)?;
            self.record_terminal(
                arena,
                caches,
                result,
                FlowDisposition::DeniedIn,
                urpf_denied,
            )?;
            if urpf_ok.is_false() {
                return Ok(());
            }
            let (permitted, denied) =
                self.apply_interface_acl(arena, node, iface, true, urpf_ok, None, caches)?;
            self.record_terminal(arena, caches, result, FlowDisposition::DeniedIn, denied)?;
            permitted
        } else {
            flows
        };

        if after_ingress.is_false() {
            return Ok(());
        }

        if let Some(device) = self.dataplane.snapshot().device(node)
            && !device.neutral.nat_rules().is_empty()
        {
            let (dnat_matches, unmatched) = partition_symbolic_nat_all_cached(
                arena,
                node,
                &device.neutral,
                vrf,
                ingress_iface,
                NatDirection::Destination,
                after_ingress,
                &mut caches.nat_rule_matches,
            )?;
            let prev_dnat = caches.active_hop_dnat;
            for m in dnat_matches {
                let mut sub_result = ReachabilityResult::with_only_loops(result.only_loops);
                caches.enter_nat();
                caches.active_hop_dnat = Some(m);
                let step_res = self.route_after_dnat(
                    arena,
                    node,
                    vrf,
                    ingress_iface,
                    m.transformed(),
                    depth,
                    visited,
                    caches,
                    &mut sub_result,
                );
                caches.active_hop_dnat = prev_dnat;
                caches.exit_nat();
                step_res?;
                pullback_nat_result(arena, &m, &sub_result, result)?;
            }
            caches.active_hop_dnat = None;
            let unmatched_res = self.route_after_dnat(
                arena,
                node,
                vrf,
                ingress_iface,
                unmatched,
                depth,
                visited,
                caches,
                result,
            );
            caches.active_hop_dnat = prev_dnat;
            return unmatched_res;
        }

        let prev_dnat = caches.active_hop_dnat.take();
        let plain_res = self.route_after_dnat(
            arena,
            node,
            vrf,
            ingress_iface,
            after_ingress,
            depth,
            visited,
            caches,
            result,
        );
        caches.active_hop_dnat = prev_dnat;
        plain_res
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
        visited: &mut Vec<VisitKey>,
        caches: &mut SymbolicCaches,
        result: &mut ReachabilityResult,
    ) -> Result<(), BddLimitError> {
        if flows.is_false() {
            return Ok(());
        }

        visited.push((
            node.to_string(),
            vrf.to_string(),
            ingress_iface.map(ToString::to_string),
        ));

        let fib_flows = if let Some(iface) = ingress_iface {
            let (pbr_actions, to_fib) = partition_symbolic_pbr_cached(
                arena,
                self.dataplane,
                node,
                vrf,
                iface,
                flows,
                &mut caches.pbr_entry_matches,
            )?;
            if !pbr_actions.is_empty() {
                for (pbr_action, pbr_flows) in pbr_actions {
                    let (v4_pbr, v6_pbr) =
                        split_ipv4_ipv6(arena, pbr_flows, caches.ipv4_only, caches.ipv6_only)?;
                    match pbr_action {
                        ResolvedPbrAction::Drop => {
                            self.record_terminal(
                                arena,
                                caches,
                                result,
                                FlowDisposition::NullRouted,
                                pbr_flows,
                            )?;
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
            visited.pop();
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
        visited.pop();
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
        visited: &mut Vec<VisitKey>,
        caches: &mut SymbolicCaches,
        result: &mut ReachabilityResult,
    ) -> Result<(), BddLimitError> {
        let no_path_constraints = self.path_constraints.is_none_or(PathConstraints::is_empty);
        let memo_eligible = no_path_constraints
            && (depth >= 1 || caches.is_multi_start)
            && self.dataplane.snapshot().device(node).is_none_or(|d| {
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
            let exact_key = ((node.to_string(), vrf.to_string()), fib_flows);
            if let Some(summary) = caches.exact_vrf_summaries.get(&exact_key).cloned()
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
                    caches,
                    result,
                );
            }

            // Record exact `(vrf_key, fib_flows)` summary in-place with zero extra traversal.
            let outer_tracker = caches.tracker.take();
            caches.tracker = Some(SummaryTracker::new(depth, visited.len()));
            let mut sub_result = ReachabilityResult::with_only_loops(caches.only_loops);
            let build_res = self.route_vrf_fib_stage_inner(
                arena,
                node,
                vrf,
                ingress_iface,
                fib_flows,
                depth,
                visited,
                caches,
                &mut sub_result,
            );
            let finished_tracker = caches.tracker.take();
            caches.tracker = outer_tracker;
            build_res?;

            if let Some(tracker) = finished_tracker {
                if let Some(outer) = caches.tracker.as_mut() {
                    let sub_max = depth + tracker.max_rel_depth;
                    outer.max_rel_depth = outer
                        .max_rel_depth
                        .max(sub_max.saturating_sub(outer.base_depth));
                    if tracker.hit_depth_cap || sub_max >= self.max_hops {
                        outer.hit_depth_cap = true;
                    }
                    if tracker.hit_outer_ancestor {
                        outer.hit_outer_ancestor = true;
                    }
                    for (tk, &tbdd) in &tracker.touched_vrfs {
                        let add_bdd = if outer.nat_depth == 0 {
                            tbdd
                        } else {
                            BddId::TRUE
                        };
                        let prev = outer.touched_vrfs.get(tk).copied().unwrap_or(BddId::FALSE);
                        if prev != BddId::TRUE {
                            let merged = arena.or(prev, add_bdd)?;
                            outer.touched_vrfs.insert(tk.clone(), merged);
                        }
                    }
                }
                for (&disp, &disp_bdd) in sub_result.dispositions() {
                    result.record(arena, disp, disp_bdd)?;
                }
                if !tracker.hit_depth_cap && !tracker.hit_outer_ancestor {
                    let summary = Arc::new(VrfSummary {
                        result: sub_result,
                        max_rel_depth: tracker.max_rel_depth,
                        touched_vrfs: tracker.touched_vrfs.into_iter().collect(),
                    });
                    caches.exact_vrf_summaries.insert(exact_key, summary);
                }
            }
            return Ok(());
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
        visited: &[VisitKey],
        flows: BddId,
        max_hops: usize,
    ) -> Result<bool, BddLimitError> {
        if depth + summary.max_rel_depth >= max_hops {
            return Ok(false);
        }
        for ((t_node, t_vrf), anc_bdd) in &summary.touched_vrfs {
            if visited
                .iter()
                .any(|(an, av, _)| an == t_node && av == t_vrf)
                && !arena.and(flows, *anc_bdd)?.is_false()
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
        caches: &mut SymbolicCaches,
        result: &mut ReachabilityResult,
    ) -> Result<(), BddLimitError> {
        if let Some(t) = caches.tracker.as_mut() {
            let sub_max = depth + summary.max_rel_depth;
            t.max_rel_depth = t.max_rel_depth.max(sub_max.saturating_sub(t.base_depth));
            if sub_max >= max_hops {
                t.hit_depth_cap = true;
            }
            for (tk, tbdd) in &summary.touched_vrfs {
                let add_bdd = if t.nat_depth == 0 { *tbdd } else { BddId::TRUE };
                let prev = t.touched_vrfs.get(tk).copied().unwrap_or(BddId::FALSE);
                if prev != BddId::TRUE {
                    let merged = arena.or(prev, add_bdd)?;
                    t.touched_vrfs.insert(tk.clone(), merged);
                }
            }
        }
        for (&disp, &disp_bdd) in summary.result.dispositions() {
            result.record(arena, disp, disp_bdd)?;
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
        visited: &mut Vec<VisitKey>,
        caches: &mut SymbolicCaches,
        result: &mut ReachabilityResult,
    ) -> Result<(), BddLimitError> {
        let after_lb = if self
            .dataplane
            .snapshot()
            .device(node)
            .is_some_and(|d| !d.neutral.virtual_servers().is_none_or(BTreeMap::is_empty))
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
            return self.record_terminal(arena, caches, result, FlowDisposition::NoRoute, after_lb);
        };

        let (v4_flows, v6_flows) =
            split_ipv4_ipv6(arena, after_lb, caches.ipv4_only, caches.ipv6_only)?;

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
        visited: &mut Vec<VisitKey>,
        caches: &mut SymbolicCaches,
        result: &mut ReachabilityResult,
    ) -> Result<BddId, BddLimitError> {
        let lb_part = partition_symbolic_lb(arena, self.dataplane, node, vrf, flows)?;
        self.record_terminal(
            arena,
            caches,
            result,
            FlowDisposition::DeniedIn,
            lb_part.denied_in,
        )?;
        self.record_terminal(
            arena,
            caches,
            result,
            FlowDisposition::NoRoute,
            lb_part.no_route,
        )?;
        for branch in &lb_part.branches {
            let Some(action) = &branch.fib_action else {
                self.record_terminal(
                    arena,
                    caches,
                    result,
                    FlowDisposition::NoRoute,
                    branch.matched,
                )?;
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
        fib: &VrfFib,
        remaining: BddId,
        depth: usize,
        visited: &mut Vec<VisitKey>,
        caches: &mut SymbolicCaches,
        result: &mut ReachabilityResult,
    ) -> Result<(), BddLimitError> {
        let key = (node.to_string(), vrf.to_string());

        // Fast-path for destination-constrained IPv4 flows (e.g. single host /32 or subnet /24):
        // avoids compiling the full 11k+ prefix FIB when `remaining` fixes a leading dst_ip prefix.
        if let Some(query_prefix) = dst_ipv4_prefix(arena, remaining) {
            if query_prefix.prefix_len() == 32 {
                return self.execute_uniform_fib_actions(
                    arena,
                    node,
                    vrf,
                    ingress_iface,
                    fib.lookup(IpAddr::V4(query_prefix.addr())),
                    remaining,
                    false,
                    depth,
                    visited,
                    caches,
                    result,
                );
            }
            if !caches.fib_v4.contains_key(&key) {
                let plan_key = (key.clone(), query_prefix);
                let plan = if let Some(cached) = caches.constrained_fib_v4.get(&plan_key) {
                    cached.clone()
                } else {
                    let built = build_constrained_v4_plan(arena, fib, query_prefix, caches)?;
                    caches.constrained_fib_v4.insert(plan_key, built.clone());
                    built
                };
                match plan {
                    ConstrainedFibPlan::Uniform(actions) => {
                        let slice = if actions.is_empty() {
                            None
                        } else {
                            Some(actions.as_ref())
                        };
                        return self.execute_uniform_fib_actions(
                            arena,
                            node,
                            vrf,
                            ingress_iface,
                            slice,
                            remaining,
                            false,
                            depth,
                            visited,
                            caches,
                            result,
                        );
                    }
                    ConstrainedFibPlan::Partition(partition) => {
                        return self.execute_fib_partition(
                            arena,
                            node,
                            vrf,
                            ingress_iface,
                            &partition,
                            remaining,
                            false,
                            depth,
                            visited,
                            caches,
                            result,
                        );
                    }
                    ConstrainedFibPlan::FallbackFull => {}
                }
            }
        }

        let partition = if let Some(cached) = caches.fib_v4.get(&key) {
            Arc::clone(cached)
        } else {
            let built = if Arc::strong_count(fib.relative_fib()) > 1
                && fib.relative_fib().v4_entry_count() > 0
            {
                compile_v4_partition_from_shared_relative(arena, fib, caches)?
            } else {
                Arc::new(fib.compile_ipv4_bdd_partition(arena)?)
            };
            caches.fib_v4.insert(key, Arc::clone(&built));
            built
        };

        self.execute_fib_partition(
            arena,
            node,
            vrf,
            ingress_iface,
            &partition,
            remaining,
            false,
            depth,
            visited,
            caches,
            result,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn route_ipv6_fib(
        &self,
        arena: &mut BddArena,
        node: &str,
        vrf: &str,
        ingress_iface: Option<&str>,
        fib: &VrfFib,
        remaining: BddId,
        depth: usize,
        visited: &mut Vec<VisitKey>,
        caches: &mut SymbolicCaches,
        result: &mut ReachabilityResult,
    ) -> Result<(), BddLimitError> {
        let key = (node.to_string(), vrf.to_string());

        if let Some(query_prefix) = dst_ipv6_prefix(arena, remaining) {
            if query_prefix.prefix_len() == 128 {
                return self.execute_uniform_fib_actions(
                    arena,
                    node,
                    vrf,
                    ingress_iface,
                    fib.lookup(IpAddr::V6(query_prefix.addr())),
                    remaining,
                    true,
                    depth,
                    visited,
                    caches,
                    result,
                );
            }
            if !caches.fib_v6.contains_key(&key) {
                let plan_key = (key.clone(), query_prefix);
                let plan = if let Some(cached) = caches.constrained_fib_v6.get(&plan_key) {
                    cached.clone()
                } else {
                    let built = build_constrained_v6_plan(arena, fib, query_prefix, caches)?;
                    caches.constrained_fib_v6.insert(plan_key, built.clone());
                    built
                };
                match plan {
                    ConstrainedFibPlan::Uniform(actions) => {
                        let slice = if actions.is_empty() {
                            None
                        } else {
                            Some(actions.as_ref())
                        };
                        return self.execute_uniform_fib_actions(
                            arena,
                            node,
                            vrf,
                            ingress_iface,
                            slice,
                            remaining,
                            true,
                            depth,
                            visited,
                            caches,
                            result,
                        );
                    }
                    ConstrainedFibPlan::Partition(partition) => {
                        return self.execute_fib_partition(
                            arena,
                            node,
                            vrf,
                            ingress_iface,
                            &partition,
                            remaining,
                            true,
                            depth,
                            visited,
                            caches,
                            result,
                        );
                    }
                    ConstrainedFibPlan::FallbackFull => {}
                }
            }
        }

        let partition = if let Some(cached) = caches.fib_v6.get(&key) {
            Arc::clone(cached)
        } else {
            let built = if Arc::strong_count(fib.relative_fib()) > 1
                && fib.relative_fib().v6_entry_count() > 0
            {
                compile_v6_partition_from_shared_relative(arena, fib, caches)?
            } else {
                Arc::new(fib.compile_ipv6_bdd_partition(arena)?)
            };
            caches.fib_v6.insert(key, Arc::clone(&built));
            built
        };

        self.execute_fib_partition(
            arena,
            node,
            vrf,
            ingress_iface,
            &partition,
            remaining,
            true,
            depth,
            visited,
            caches,
            result,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn execute_uniform_fib_actions(
        &self,
        arena: &mut BddArena,
        node: &str,
        vrf: &str,
        ingress_iface: Option<&str>,
        actions: Option<&[FibAction]>,
        remaining: BddId,
        is_v6: bool,
        depth: usize,
        visited: &mut Vec<VisitKey>,
        caches: &mut SymbolicCaches,
        result: &mut ReachabilityResult,
    ) -> Result<(), BddLimitError> {
        let Some(actions) = actions else {
            return self.record_terminal(
                arena,
                caches,
                result,
                FlowDisposition::NoRoute,
                remaining,
            );
        };
        if actions.is_empty() {
            return self.record_terminal(
                arena,
                caches,
                result,
                FlowDisposition::NoRoute,
                remaining,
            );
        }
        for action in actions {
            self.execute_symbolic_action(
                arena,
                node,
                vrf,
                ingress_iface,
                action,
                remaining,
                is_v6,
                depth,
                visited,
                caches,
                result,
            )?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn execute_fib_partition(
        &self,
        arena: &mut BddArena,
        node: &str,
        vrf: &str,
        ingress_iface: Option<&str>,
        partition: &FibPartition,
        remaining: BddId,
        is_v6: bool,
        depth: usize,
        visited: &mut Vec<VisitKey>,
        caches: &mut SymbolicCaches,
        result: &mut ReachabilityResult,
    ) -> Result<(), BddLimitError> {
        let no_route = arena.and(remaining, partition.1)?;
        self.record_terminal(arena, caches, result, FlowDisposition::NoRoute, no_route)?;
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
                is_v6,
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
        visited: &mut Vec<VisitKey>,
        caches: &mut SymbolicCaches,
        result: &mut ReachabilityResult,
    ) -> Result<(), BddLimitError> {
        match action {
            FibAction::Accept => self.symbolic_accept(
                arena,
                node,
                vrf,
                ingress_iface,
                flows,
                is_v6,
                caches,
                result,
            ),
            FibAction::DropNullRoute => {
                self.record_terminal(arena, caches, result, FlowDisposition::NullRouted, flows)
            }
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
        visited: &mut Vec<VisitKey>,
        caches: &mut SymbolicCaches,
        result: &mut ReachabilityResult,
    ) -> Result<(), BddLimitError> {
        let (flows, zone_denied) =
            self.apply_zone_policy(arena, node, ingress_iface, iface, flows, caches)?;
        self.record_terminal(
            arena,
            caches,
            result,
            FlowDisposition::DeniedOut,
            zone_denied,
        )?;
        if flows.is_false() {
            return Ok(());
        }
        let is_transit = ingress_iface.is_some();
        if let Some(device) = self.dataplane.snapshot().device(node)
            && !device.neutral.nat_rules().is_empty()
        {
            let (snat_matches, unmatched) = partition_symbolic_nat_all_cached(
                arena,
                node,
                &device.neutral,
                vrf,
                Some(iface),
                NatDirection::Source,
                flows,
                &mut caches.nat_rule_matches,
            )?;
            for m in snat_matches {
                let mut sub_result = ReachabilityResult::with_only_loops(result.only_loops);
                caches.enter_nat();
                let step_res = self.symbolic_deliver_to_subnet_inner(
                    arena,
                    node,
                    vrf,
                    ingress_iface,
                    iface,
                    is_transit,
                    m.transformed(),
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
                arena,
                node,
                vrf,
                ingress_iface,
                iface,
                is_transit,
                unmatched,
                is_v6,
                depth,
                visited,
                caches,
                result,
            );
        }
        self.symbolic_deliver_to_subnet_inner(
            arena,
            node,
            vrf,
            ingress_iface,
            iface,
            is_transit,
            flows,
            is_v6,
            depth,
            visited,
            caches,
            result,
        )
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn symbolic_deliver_to_subnet_inner(
        &self,
        arena: &mut BddArena,
        node: &str,
        vrf: &str,
        ingress_iface: Option<&str>,
        iface: &str,
        is_transit: bool,
        flows: BddId,
        is_v6: bool,
        depth: usize,
        visited: &mut Vec<VisitKey>,
        caches: &mut SymbolicCaches,
        result: &mut ReachabilityResult,
    ) -> Result<(), BddLimitError> {
        if flows.is_false() {
            return Ok(());
        }
        let (egress_ok, denied) =
            self.apply_interface_acl(arena, node, iface, false, flows, None, caches)?;
        self.record_terminal(arena, caches, result, FlowDisposition::DeniedOut, denied)?;
        if egress_ok.is_false() {
            return Ok(());
        }

        if is_transit
            && self
                .path_constraints
                .is_some_and(|pc| pc.forbidden_transit_nodes.contains(node))
        {
            return Ok(());
        }
        let inserted_transit = is_transit && caches.transited_nodes.insert(node.to_string());

        let step_res = (|| -> Result<(), BddLimitError> {
            let endpoint = NodeInterface::new(node.to_string(), iface.to_string());
            let peers: Vec<&Layer3Edge> = self
                .dataplane
                .topology()
                .layer3
                .neighbors(&endpoint)
                .into_iter()
                .filter(|edge| edge.ip2.is_ipv6() == is_v6)
                .collect();

            let dst_v4_bound = (!is_v6)
                .then(|| dst_ipv4_prefix(arena, egress_ok))
                .flatten();
            let dst_v6_bound = is_v6.then(|| dst_ipv6_prefix(arena, egress_ok)).flatten();

            let mut any_peer_dst = BddId::FALSE;
            for peer in &peers {
                if !peer_ip_in_dst_bound(peer.ip2, dst_v4_bound, dst_v6_bound) {
                    continue;
                }
                let peer_dst = caches.dst_host(arena, peer.ip2)?;
                any_peer_dst = arena.or(any_peer_dst, peer_dst)?;
                let to_peer = arena.and(egress_ok, peer_dst)?;
                if !to_peer.is_false() {
                    self.propagate_across_edge(
                        arena, peer, to_peer, depth, visited, caches, result,
                    )?;
                }
            }

            let mut arp_failed = arena.diff(egress_ok, any_peer_dst)?;
            if arp_failed.is_false() {
                return Ok(());
            }

            arp_failed = self.apply_symbolic_static_and_proxy_arp(
                arena,
                node,
                vrf,
                ingress_iface,
                iface,
                arp_failed,
                is_v6,
                dst_v4_bound,
                dst_v6_bound,
                depth,
                visited,
                caches,
                result,
            )?;
            if arp_failed.is_false() {
                return Ok(());
            }

            if let Some(is_owned) =
                exact_host_owned_check(arena, arp_failed, is_v6, caches, self.dataplane)
            {
                let disp = if is_owned {
                    FlowDisposition::NeighborUnreachable
                } else {
                    FlowDisposition::DeliveredToSubnet
                };
                return self.record_terminal(arena, caches, result, disp, arp_failed);
            }
            let owned_dst =
                caches.owned_dst_bdd_for_iface(arena, self.dataplane, node, iface, is_v6)?;
            let neighbor_unreachable = arena.and(arp_failed, owned_dst)?;
            let delivered = arena.diff(arp_failed, owned_dst)?;
            self.record_terminal(
                arena,
                caches,
                result,
                FlowDisposition::NeighborUnreachable,
                neighbor_unreachable,
            )?;
            self.record_terminal(
                arena,
                caches,
                result,
                FlowDisposition::DeliveredToSubnet,
                delivered,
            )
        })();

        if inserted_transit {
            caches.transited_nodes.remove(node);
        }
        step_res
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
        visited: &mut Vec<VisitKey>,
        caches: &mut SymbolicCaches,
        result: &mut ReachabilityResult,
    ) -> Result<(), BddLimitError> {
        let (flows, zone_denied) =
            self.apply_zone_policy(arena, node, ingress_iface, egress_iface, flows, caches)?;
        self.record_terminal(
            arena,
            caches,
            result,
            FlowDisposition::DeniedOut,
            zone_denied,
        )?;
        if flows.is_false() {
            return Ok(());
        }
        let is_transit = ingress_iface.is_some();
        if let Some(device) = self.dataplane.snapshot().device(node)
            && !device.neutral.nat_rules().is_empty()
        {
            let (snat_matches, unmatched) = partition_symbolic_nat_all_cached(
                arena,
                node,
                &device.neutral,
                vrf,
                Some(egress_iface),
                NatDirection::Source,
                flows,
                &mut caches.nat_rule_matches,
            )?;
            for m in snat_matches {
                let mut sub_result = ReachabilityResult::with_only_loops(result.only_loops);
                caches.enter_nat();
                let step_res = self.symbolic_forward_inner(
                    arena,
                    node,
                    vrf,
                    egress_iface,
                    is_transit,
                    arp_ip,
                    m.transformed(),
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
                vrf,
                egress_iface,
                is_transit,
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
            vrf,
            egress_iface,
            is_transit,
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
        vrf: &str,
        egress_iface: &str,
        is_transit: bool,
        arp_ip: Option<IpAddr>,
        flows: BddId,
        is_v6: bool,
        depth: usize,
        visited: &mut Vec<VisitKey>,
        caches: &mut SymbolicCaches,
        result: &mut ReachabilityResult,
    ) -> Result<(), BddLimitError> {
        if flows.is_false() {
            return Ok(());
        }
        let (egress_ok, denied) =
            self.apply_interface_acl(arena, node, egress_iface, false, flows, None, caches)?;
        self.record_terminal(arena, caches, result, FlowDisposition::DeniedOut, denied)?;
        if egress_ok.is_false() {
            return Ok(());
        }

        if is_transit
            && self
                .path_constraints
                .is_some_and(|pc| pc.forbidden_transit_nodes.contains(node))
        {
            return Ok(());
        }
        let inserted_transit = is_transit && caches.transited_nodes.insert(node.to_string());

        let step_res = (|| -> Result<(), BddLimitError> {
            let endpoint = NodeInterface::new(node.to_string(), egress_iface.to_string());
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
                        arena,
                        node,
                        vrf,
                        egress_iface,
                        target_ip,
                        egress_ok,
                        depth,
                        visited,
                        caches,
                        result,
                    );
                }
                for peer in matching {
                    self.propagate_across_edge(
                        arena, peer, egress_ok, depth, visited, caches, result,
                    )?;
                }
                return Ok(());
            }

            // Interface-only static route: exact dst_ip peer matches first, remaining flows
            // go to all peers (if any) or ExitsNetwork (if no peers exist).
            let dst_v4_bound = (!is_v6)
                .then(|| dst_ipv4_prefix(arena, egress_ok))
                .flatten();
            let dst_v6_bound = is_v6.then(|| dst_ipv6_prefix(arena, egress_ok)).flatten();
            let mut any_peer_dst = BddId::FALSE;
            for peer in &peers {
                if !peer_ip_in_dst_bound(peer.ip2, dst_v4_bound, dst_v6_bound) {
                    continue;
                }
                let peer_dst = caches.dst_host(arena, peer.ip2)?;
                any_peer_dst = arena.or(any_peer_dst, peer_dst)?;
                let to_peer = arena.and(egress_ok, peer_dst)?;
                if !to_peer.is_false() {
                    self.propagate_across_edge(
                        arena, peer, to_peer, depth, visited, caches, result,
                    )?;
                }
            }

            let unmatched = arena.diff(egress_ok, any_peer_dst)?;
            if unmatched.is_false() {
                return Ok(());
            }
            if peers.is_empty() {
                return self.record_terminal(
                    arena,
                    caches,
                    result,
                    FlowDisposition::ExitsNetwork,
                    unmatched,
                );
            }
            for peer in peers {
                self.propagate_across_edge(arena, peer, unmatched, depth, visited, caches, result)?;
            }
            Ok(())
        })();

        if inserted_transit {
            caches.transited_nodes.remove(node);
        }
        step_res
    }

    #[allow(clippy::too_many_arguments)]
    fn propagate_across_edge(
        &self,
        arena: &mut BddArena,
        peer: &Layer3Edge,
        flows: BddId,
        depth: usize,
        visited: &mut Vec<VisitKey>,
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
            self.record_terminal(arena, caches, result, FlowDisposition::DeniedIn, denied)?;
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

    /// Evaluates Junos `lo0` / `lo0.<unit>` input firewall filter (protect-RE) for
    /// control-plane / device-destined traffic (`FibAction::Accept`) (#2764).
    #[allow(clippy::too_many_arguments)]
    fn symbolic_accept(
        &self,
        arena: &mut BddArena,
        node: &str,
        vrf: &str,
        ingress_iface: Option<&str>,
        flows: BddId,
        is_v6: bool,
        caches: &mut SymbolicCaches,
        result: &mut ReachabilityResult,
    ) -> Result<(), BddLimitError> {
        if self.ignore_filters {
            return self.record_terminal(arena, caches, result, FlowDisposition::Accepted, flows);
        }
        let (flows, zone_denied) =
            self.apply_accept_zone_policy(arena, node, vrf, ingress_iface, flows, is_v6, caches)?;
        self.record_terminal(
            arena,
            caches,
            result,
            FlowDisposition::DeniedIn,
            zone_denied,
        )?;
        if flows.is_false() {
            return Ok(());
        }
        let protect_re_iface = self.dataplane.snapshot().device(node).and_then(|device| {
            device
                .neutral
                .interfaces
                .values()
                .find(|iface| {
                    let is_lo0 = iface.name == "lo0" || iface.name.starts_with("lo0.");
                    let same_vrf = iface.vrf().unwrap_or(DEFAULT_VRF) == vrf;
                    let has_acl = if is_v6 {
                        iface.ingress_ipv6_acl().is_some()
                    } else {
                        iface.ingress_ipv4_acl().is_some()
                    };
                    iface.is_enabled()
                        && is_lo0
                        && ingress_iface != Some(iface.name.as_str())
                        && same_vrf
                        && has_acl
                })
                .map(|iface| iface.name.as_str())
        });
        if let Some(lo_name) = protect_re_iface {
            let (permitted, denied) =
                self.apply_interface_acl(arena, node, lo_name, true, flows, ingress_iface, caches)?;
            self.record_terminal(arena, caches, result, FlowDisposition::DeniedIn, denied)?;
            return self.record_terminal(
                arena,
                caches,
                result,
                FlowDisposition::Accepted,
                permitted,
            );
        }
        self.record_terminal(arena, caches, result, FlowDisposition::Accepted, flows)
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_symbolic_static_and_proxy_arp(
        &self,
        arena: &mut BddArena,
        node: &str,
        vrf: &str,
        ingress_iface: Option<&str>,
        iface: &str,
        mut arp_failed: BddId,
        is_v6: bool,
        dst_v4_bound: Option<HsIpv4Prefix>,
        dst_v6_bound: Option<HsIpv6Prefix>,
        depth: usize,
        visited: &mut Vec<VisitKey>,
        caches: &mut SymbolicCaches,
        result: &mut ReachabilityResult,
    ) -> Result<BddId, BddLimitError> {
        arp_failed = self.apply_symbolic_static_arp_entries(
            arena,
            node,
            vrf,
            iface,
            arp_failed,
            is_v6,
            dst_v4_bound,
            dst_v6_bound,
            depth,
            visited,
            caches,
            result,
        )?;
        if arp_failed.is_false() {
            return Ok(arp_failed);
        }
        let proxy_edges = local_proxy_arp_edges(self.dataplane, node, iface, ingress_iface, is_v6);
        if proxy_edges.is_empty() {
            return Ok(arp_failed);
        }
        let mut proxy_covered = BddId::FALSE;
        for (edge, peer_if) in proxy_edges {
            let mut subnet_bdd = encode_peer_interface_subnets(arena, caches, peer_if, is_v6)?;
            let self_dst = caches.dst_host(arena, edge.ip1)?;
            subnet_bdd = arena.diff(subnet_bdd, self_dst)?;
            let to_proxy = arena.and(arp_failed, subnet_bdd)?;
            if !to_proxy.is_false() {
                proxy_covered = arena.or(proxy_covered, subnet_bdd)?;
                self.propagate_across_edge(arena, edge, to_proxy, depth, visited, caches, result)?;
            }
        }
        arena.diff(arp_failed, proxy_covered)
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_symbolic_static_arp_entries(
        &self,
        arena: &mut BddArena,
        node: &str,
        vrf: &str,
        iface: &str,
        mut arp_failed: BddId,
        is_v6: bool,
        dst_v4_bound: Option<HsIpv4Prefix>,
        dst_v6_bound: Option<HsIpv6Prefix>,
        depth: usize,
        visited: &mut Vec<VisitKey>,
        caches: &mut SymbolicCaches,
        result: &mut ReachabilityResult,
    ) -> Result<BddId, BddLimitError> {
        let Some(iface_cfg) = self
            .dataplane
            .snapshot()
            .device(node)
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
            if !peer_ip_in_dst_bound(target_ip, dst_v4_bound, dst_v6_bound) {
                continue;
            }
            let host_bdd = caches.dst_host(arena, target_ip)?;
            let matched = arena.and(arp_failed, host_bdd)?;
            if matched.is_false() {
                continue;
            }
            if let Some(arp_res) = resolve_static_arp_target(self.dataplane, node, iface, target_ip)
            {
                arp_failed = arena.diff(arp_failed, host_bdd)?;
                self.dispatch_static_arp_resolution(
                    arena, vrf, arp_res, matched, depth, visited, caches, result,
                )?;
            }
            if arp_failed.is_false() {
                break;
            }
        }
        Ok(arp_failed)
    }

    #[allow(clippy::too_many_arguments)]
    fn finish_forward_missing_l3_peer(
        &self,
        arena: &mut BddArena,
        node: &str,
        vrf: &str,
        egress_iface: &str,
        target_ip: IpAddr,
        egress_ok: BddId,
        depth: usize,
        visited: &mut Vec<VisitKey>,
        caches: &mut SymbolicCaches,
        result: &mut ReachabilityResult,
    ) -> Result<(), BddLimitError> {
        if let Some(arp_res) =
            resolve_static_arp_target(self.dataplane, node, egress_iface, target_ip)
        {
            return self.dispatch_static_arp_resolution(
                arena, vrf, arp_res, egress_ok, depth, visited, caches, result,
            );
        }
        self.record_terminal(
            arena,
            caches,
            result,
            FlowDisposition::NeighborUnreachable,
            egress_ok,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn dispatch_static_arp_resolution(
        &self,
        arena: &mut BddArena,
        vrf: &str,
        arp_res: StaticArpResolution,
        flows: BddId,
        depth: usize,
        visited: &mut Vec<VisitKey>,
        caches: &mut SymbolicCaches,
        result: &mut ReachabilityResult,
    ) -> Result<(), BddLimitError> {
        match arp_res {
            StaticArpResolution::Peers {
                peers: arp_peers, ..
            } => {
                for peer_ep in arp_peers {
                    let next_vrf = self
                        .interface_vrf(&peer_ep.node, &peer_ep.interface)
                        .unwrap_or_else(|| vrf.to_string());
                    self.propagate(
                        arena,
                        &peer_ep.node,
                        &next_vrf,
                        Some(&peer_ep.interface),
                        flows,
                        depth + 1,
                        visited,
                        caches,
                        result,
                    )?;
                }
                Ok(())
            }
            StaticArpResolution::Deliver { .. } => self.record_terminal(
                arena,
                caches,
                result,
                FlowDisposition::DeliveredToSubnet,
                flows,
            ),
        }
    }

    fn compile_cached_zone_pair(
        &self,
        arena: &mut BddArena,
        node: &str,
        config: &hier_config_ir::NeutralConfig,
        src_zone: &str,
        dst_zone: &str,
        caches: &mut SymbolicCaches,
    ) -> Result<crate::firewall::CompiledZonePolicy, BddLimitError> {
        let z_idx = caches
            .zone_indices
            .entry(node.to_string())
            .or_insert_with(|| ZonePolicyIndex::from_config(config));
        let zone_cache = caches.zone_bdd_caches.entry(node.to_string()).or_default();
        z_idx.compile_zone_policy_cached(
            arena,
            config,
            src_zone,
            dst_zone,
            Some(self.dataplane.snapshot().resolutions()),
            zone_cache,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_accept_zone_policy(
        &self,
        arena: &mut BddArena,
        node: &str,
        vrf: &str,
        ingress_iface: Option<&str>,
        flows: BddId,
        is_v6: bool,
        caches: &mut SymbolicCaches,
    ) -> Result<(BddId, BddId), BddLimitError> {
        let Some(ingress) = ingress_iface else {
            return Ok((flows, BddId::FALSE));
        };
        let Some(device) = self.dataplane.snapshot().device(node) else {
            return Ok((flows, BddId::FALSE));
        };
        if device
            .neutral
            .security_zones()
            .is_none_or(BTreeMap::is_empty)
            && device.neutral.zone_policies().is_empty()
        {
            return Ok((flows, BddId::FALSE));
        }
        let Some(src_zone) = caches
            .zone_indices
            .entry(node.to_string())
            .or_insert_with(|| ZonePolicyIndex::from_config(&device.neutral))
            .interface_zone(ingress)
            .map(str::to_owned)
        else {
            return Ok((flows, BddId::FALSE));
        };
        let Some(fib) = self.dataplane.vrf_fib(node, vrf) else {
            return Ok((flows, BddId::FALSE));
        };

        let ip_zones = collect_accept_ip_zones(&device.neutral, vrf, fib, is_v6);
        if ip_zones.is_empty() {
            return Ok((flows, BddId::FALSE));
        }
        let first_dz = &ip_zones[0].1;
        if ip_zones.iter().any(|(_, dz)| dz != first_dz) {
            return self.partition_accept_flows_by_ip_zone(
                arena,
                node,
                &device.neutral,
                &src_zone,
                ip_zones,
                flows,
                caches,
            );
        }
        let Some(dst_zone) = first_dz.as_deref().filter(|&dz| dz != src_zone) else {
            return Ok((flows, BddId::FALSE));
        };
        let pre_nat_dnat = device
            .neutral
            .firewall_sessions()
            .pre_nat_zone_policy
            .then_some(caches.active_hop_dnat)
            .flatten();
        let compiled = self.compile_cached_zone_pair(
            arena,
            node,
            &device.neutral,
            &src_zone,
            dst_zone,
            caches,
        )?;
        intersect_compiled_zone_policy(arena, flows, &compiled, pre_nat_dnat)
    }

    #[allow(clippy::too_many_arguments)]
    fn partition_accept_flows_by_ip_zone(
        &self,
        arena: &mut BddArena,
        node: &str,
        config: &hier_config_ir::NeutralConfig,
        src_zone: &str,
        ip_zones: Vec<(IpAddr, Option<String>)>,
        flows: BddId,
        caches: &mut SymbolicCaches,
    ) -> Result<(BddId, BddId), BddLimitError> {
        let pre_nat_dnat = config
            .firewall_sessions()
            .pre_nat_zone_policy
            .then_some(caches.active_hop_dnat)
            .flatten();
        let mut remaining = flows;
        let mut permitted = BddId::FALSE;
        let mut denied = BddId::FALSE;
        for (ip, dz_opt) in ip_zones {
            let host_bdd = caches.dst_host(arena, ip)?;
            let ip_flows = arena.and(remaining, host_bdd)?;
            if ip_flows.is_false() {
                continue;
            }
            remaining = arena.diff(remaining, host_bdd)?;
            let Some(dst_zone) = dz_opt.as_deref().filter(|&dz| dz != src_zone) else {
                permitted = arena.or(permitted, ip_flows)?;
                continue;
            };
            let compiled =
                self.compile_cached_zone_pair(arena, node, config, src_zone, dst_zone, caches)?;
            let (ip_perm, ip_deny) =
                intersect_compiled_zone_policy(arena, ip_flows, &compiled, pre_nat_dnat)?;
            permitted = arena.or(permitted, ip_perm)?;
            denied = arena.or(denied, ip_deny)?;
        }
        permitted = arena.or(permitted, remaining)?;
        Ok((permitted, denied))
    }

    fn apply_zone_policy(
        &self,
        arena: &mut BddArena,
        node: &str,
        ingress_iface: Option<&str>,
        egress_iface: &str,
        flows: BddId,
        caches: &mut SymbolicCaches,
    ) -> Result<(BddId, BddId), BddLimitError> {
        if self.ignore_filters {
            return Ok((flows, BddId::FALSE));
        }
        let Some(ingress) = ingress_iface else {
            return Ok((flows, BddId::FALSE));
        };
        let Some(device) = self.dataplane.snapshot().device(node) else {
            return Ok((flows, BddId::FALSE));
        };
        if device
            .neutral
            .security_zones()
            .is_none_or(BTreeMap::is_empty)
            && device.neutral.zone_policies().is_empty()
        {
            return Ok((flows, BddId::FALSE));
        }
        let index = caches
            .zone_indices
            .entry(node.to_string())
            .or_insert_with(|| ZonePolicyIndex::from_config(&device.neutral));
        let Some(src_zone) = index.interface_zone(ingress) else {
            return Ok((flows, BddId::FALSE));
        };
        let Some(dst_zone) = index.interface_zone(egress_iface) else {
            return Ok((flows, BddId::FALSE));
        };
        let zone_cache = caches.zone_bdd_caches.entry(node.to_string()).or_default();
        let compiled = index.compile_zone_policy_cached(
            arena,
            &device.neutral,
            src_zone,
            dst_zone,
            Some(self.dataplane.snapshot().resolutions()),
            zone_cache,
        )?;
        let pre_nat_dnat = device
            .neutral
            .firewall_sessions()
            .pre_nat_zone_policy
            .then_some(caches.active_hop_dnat)
            .flatten();
        intersect_compiled_zone_policy(arena, flows, &compiled, pre_nat_dnat)
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_interface_acl(
        &self,
        arena: &mut BddArena,
        node: &str,
        iface: &str,
        ingress: bool,
        flows: BddId,
        match_iface: Option<&str>,
        caches: &mut SymbolicCaches,
    ) -> Result<(BddId, BddId), BddLimitError> {
        if self.ignore_filters {
            return Ok((flows, BddId::FALSE));
        }
        let v4_acl = self.lookup_ipv4_acl(node, iface, ingress);
        let v6_acl = self.lookup_ipv6_acl(node, iface, ingress);
        if v4_acl.is_none() && v6_acl.is_none() {
            return Ok((flows, BddId::FALSE));
        }

        let (v4_in, v6_in) = split_ipv4_ipv6(arena, flows, caches.ipv4_only, caches.ipv6_only)?;

        let has_line_iface_match = v4_acl
            .is_some_and(|a| a.lines.iter().any(|l| l.interface_match.is_some()))
            || v6_acl.is_some_and(|a| a.lines.iter().any(|l| l.interface_match.is_some()));
        let use_restricted = !caches.is_multi_start
            && caches.query_constraint != BddId::TRUE
            && self.interface_filter_ctx.is_none()
            && !has_line_iface_match;

        let (v4_perm, v4_deny) = if v4_in.is_false() {
            (BddId::FALSE, BddId::FALSE)
        } else if let Some(acl) = v4_acl {
            self.eval_ipv4_interface_acl(
                arena,
                node,
                iface,
                ingress,
                acl,
                v4_in,
                match_iface,
                use_restricted,
                &mut caches.acls,
            )?
        } else {
            (v4_in, BddId::FALSE)
        };

        let (v6_perm, v6_deny) = if v6_in.is_false() {
            (BddId::FALSE, BddId::FALSE)
        } else if let Some(acl) = v6_acl {
            self.eval_ipv6_interface_acl(
                arena,
                node,
                iface,
                ingress,
                acl,
                v6_in,
                match_iface,
                use_restricted,
                &mut caches.acls,
            )?
        } else {
            (v6_in, BddId::FALSE)
        };

        let permitted = arena.or(v4_perm, v6_perm)?;
        let denied = arena.or(v4_deny, v6_deny)?;
        Ok((permitted, denied))
    }

    #[allow(clippy::too_many_arguments)]
    fn eval_ipv4_interface_acl(
        &self,
        arena: &mut BddArena,
        node: &str,
        iface: &str,
        ingress: bool,
        acl: &IpAccessList,
        v4_in: BddId,
        match_iface: Option<&str>,
        use_restricted: bool,
        acl_cache: &mut FxHashMap<AclCacheKey, CompiledAcl>,
    ) -> Result<(BddId, BddId), BddLimitError> {
        let effective_iface = match_iface.unwrap_or(iface);
        if !use_restricted {
            let key = (
                node.to_string(),
                iface.to_string(),
                effective_iface.to_string(),
                ingress,
                false,
            );
            if let Some(cached) = acl_cache.get(&key) {
                return Ok((
                    arena.and(v4_in, cached.permit_bdd)?,
                    arena.and(v4_in, cached.deny_bdd)?,
                ));
            }
            let device_cfg = self.dataplane.snapshot().device(node).map(|d| &d.neutral);
            let has_line_im = acl.lines.iter().any(|l| l.interface_match.is_some());
            if self.interface_filter_ctx.is_some() || has_line_im {
                let compiled = compile_acl_to_bdds_with_config_for_interface(
                    arena,
                    device_cfg,
                    acl,
                    effective_iface,
                    self.interface_filter_ctx,
                )?;
                let res = (
                    arena.and(v4_in, compiled.permit_bdd)?,
                    arena.and(v4_in, compiled.deny_bdd)?,
                );
                acl_cache.insert(key, compiled);
                return Ok(res);
            }
            let expanded = if let Some(cfg) = device_cfg {
                expand_object_groups_cow(cfg, acl)
            } else {
                std::borrow::Cow::Borrowed(acl)
            };
            if expanded.lines.len() <= 64 {
                let compiled = compile_acl_to_bdds(arena, &expanded)?;
                let res = (
                    arena.and(v4_in, compiled.permit_bdd)?,
                    arena.and(v4_in, compiled.deny_bdd)?,
                );
                acl_cache.insert(key, compiled);
                return Ok(res);
            }
            return eval_ipv4_acl_restricted(arena, &expanded.lines, v4_in);
        }
        let expanded = if let Some(device) = self.dataplane.snapshot().device(node) {
            expand_object_groups_cow(&device.neutral, acl)
        } else {
            std::borrow::Cow::Borrowed(acl)
        };
        eval_ipv4_acl_restricted(arena, &expanded.lines, v4_in)
    }

    #[allow(clippy::too_many_arguments)]
    fn eval_ipv6_interface_acl(
        &self,
        arena: &mut BddArena,
        node: &str,
        iface: &str,
        ingress: bool,
        acl: &Ipv6AccessList,
        v6_in: BddId,
        match_iface: Option<&str>,
        use_restricted: bool,
        acl_cache: &mut FxHashMap<AclCacheKey, CompiledAcl>,
    ) -> Result<(BddId, BddId), BddLimitError> {
        let effective_iface = match_iface.unwrap_or(iface);
        if !use_restricted {
            let key = (
                node.to_string(),
                iface.to_string(),
                effective_iface.to_string(),
                ingress,
                true,
            );
            if let Some(cached) = acl_cache.get(&key) {
                return Ok((
                    arena.and(v6_in, cached.permit_bdd)?,
                    arena.and(v6_in, cached.deny_bdd)?,
                ));
            }
            let device_cfg = self.dataplane.snapshot().device(node).map(|d| &d.neutral);
            let has_line_im = acl.lines.iter().any(|l| l.interface_match.is_some());
            if self.interface_filter_ctx.is_some() || has_line_im {
                let compiled = compile_ipv6_acl_to_bdds_with_config_for_interface(
                    arena,
                    device_cfg,
                    acl,
                    effective_iface,
                    self.interface_filter_ctx,
                )?;
                let res = (
                    arena.and(v6_in, compiled.permit_bdd)?,
                    arena.and(v6_in, compiled.deny_bdd)?,
                );
                acl_cache.insert(key, compiled);
                return Ok(res);
            }
            let expanded = if let Some(cfg) = device_cfg {
                expand_ipv6_object_groups_cow(cfg, acl)
            } else {
                std::borrow::Cow::Borrowed(acl)
            };
            if expanded.lines.len() <= 64 {
                let compiled = compile_ipv6_acl_to_bdds(arena, &expanded)?;
                let res = (
                    arena.and(v6_in, compiled.permit_bdd)?,
                    arena.and(v6_in, compiled.deny_bdd)?,
                );
                acl_cache.insert(key, compiled);
                return Ok(res);
            }
            return eval_ipv6_acl_restricted(arena, &expanded.lines, v6_in);
        }
        let expanded = if let Some(device) = self.dataplane.snapshot().device(node) {
            expand_ipv6_object_groups_cow(&device.neutral, acl)
        } else {
            std::borrow::Cow::Borrowed(acl)
        };
        eval_ipv6_acl_restricted(arena, &expanded.lines, v6_in)
    }

    fn lookup_ipv4_acl(&self, node: &str, iface: &str, ingress: bool) -> Option<&IpAccessList> {
        if let Some(device) = self.dataplane.snapshot().device(node) {
            let iface_cfg = device.neutral.interfaces.get(iface)?;
            let name = if ingress {
                iface_cfg.ingress_ipv4_acl()?
            } else {
                iface_cfg.egress_ipv4_acl()?
            };
            return device.neutral.ipv4_acls().and_then(|m| m.get(name));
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
            let iface_cfg = device.neutral.interfaces.get(iface)?;
            let name = if ingress {
                iface_cfg.ingress_ipv6_acl()?
            } else {
                iface_cfg.egress_ipv6_acl()?
            };
            return device.neutral.ipv6_acls().and_then(|m| m.get(name));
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

fn encode_peer_interface_subnets(
    arena: &mut BddArena,
    caches: &mut SymbolicCaches,
    peer_if: &hier_config_ir::NeutralInterface,
    is_v6: bool,
) -> Result<BddId, BddLimitError> {
    let mut subnet_bdd = BddId::FALSE;
    if is_v6 {
        for pfx in peer_if.ipv6_addresses() {
            if let Ok(hs) = HsIpv6Prefix::new(pfx.network(), pfx.prefix_len()) {
                let b = caches.dst_v6_prefix(arena, hs)?;
                subnet_bdd = arena.or(subnet_bdd, b)?;
            }
        }
    } else {
        for pfx in peer_if.ipv4_addresses() {
            if let Ok(hs) = HsIpv4Prefix::new(pfx.network(), pfx.prefix_len()) {
                let b = caches.dst_v4_prefix(arena, hs)?;
                subnet_bdd = arena.or(subnet_bdd, b)?;
            }
        }
    }
    Ok(subnet_bdd)
}

fn collect_accept_ip_zones(
    config: &hier_config_ir::NeutralConfig,
    vrf: &str,
    fib: &VrfFib,
    is_v6: bool,
) -> Vec<(IpAddr, Option<String>)> {
    let mut ip_zones = Vec::new();
    if is_v6 {
        for &ip6 in &fib.device_binding().local_v6 {
            let ip = IpAddr::V6(ip6);
            ip_zones.push((
                ip,
                resolve_local_accept_zone(config, vrf, ip).map(str::to_owned),
            ));
        }
    } else {
        for &ip4 in &fib.device_binding().local_v4 {
            let ip = IpAddr::V4(ip4);
            ip_zones.push((
                ip,
                resolve_local_accept_zone(config, vrf, ip).map(str::to_owned),
            ));
        }
    }
    ip_zones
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

#[derive(Default)]
struct SpineConstraintsV4 {
    dst_bits: u32,
    dst_len: u8,
    proto: Option<u8>,
    dst_port: Option<u16>,
    src_bits: u32,
    src_len: u8,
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

fn extract_spine_v4(arena: &BddArena, v4_in: BddId) -> SpineConstraintsV4 {
    let mut out = SpineConstraintsV4::default();
    let Some((root_var, root_low, root_high)) = arena.node(v4_in) else {
        return out;
    };
    if root_var != VAR_IP_VERSION || !root_high.is_false() {
        return out;
    }
    let mut curr = root_low;
    let mut dst_contiguous = true;
    let mut src_contiguous = true;
    let mut l4 = SpineL4Acc::default();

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
        if var < VAR_DST_IP_BASE + 32 {
            #[allow(clippy::cast_possible_truncation)]
            let bit = (var - VAR_DST_IP_BASE) as u8;
            if dst_contiguous && bit == out.dst_len {
                out.dst_bits |= u32::from(bit_val) << (31 - bit);
                out.dst_len += 1;
            } else {
                dst_contiguous = false;
            }
        } else if (VAR_SRC_IP_BASE..VAR_SRC_IP_BASE + 32).contains(&var) {
            #[allow(clippy::cast_possible_truncation)]
            let bit = (var - VAR_SRC_IP_BASE) as u8;
            if src_contiguous && bit == out.src_len {
                out.src_bits |= u32::from(bit_val) << (31 - bit);
                out.src_len += 1;
            } else {
                src_contiguous = false;
            }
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

fn ipv4_line_disjoint_from_spine(
    line: &hier_config_ir::AclLine,
    spine: &SpineConstraintsV4,
) -> bool {
    if let (Some(fp), Some(lp)) = (spine.proto, line.protocol.to_number())
        && fp != lp
    {
        return true;
    }
    if let Some(fdp) = spine.dst_port
        && !line.dst_ports.is_empty()
        && !line.dst_ports.iter().any(|r| r.contains(fdp))
    {
        return true;
    }
    if let Some(lp) = line.dst_prefix
        && spine.dst_len > 0
    {
        let common = spine.dst_len.min(lp.prefix_len());
        if common > 0 {
            let mask = u32::MAX << (32 - common);
            if (spine.dst_bits & mask) != (lp.network().to_bits() & mask) {
                return true;
            }
        }
    }
    if let Some(lp) = line.src_prefix
        && spine.src_len > 0
    {
        let common = spine.src_len.min(lp.prefix_len());
        if common > 0 {
            let mask = u32::MAX << (32 - common);
            if (spine.src_bits & mask) != (lp.network().to_bits() & mask) {
                return true;
            }
        }
    }
    false
}

fn eval_ipv4_acl_restricted(
    arena: &mut BddArena,
    lines: &[hier_config_ir::AclLine],
    v4_in: BddId,
) -> Result<(BddId, BddId), BddLimitError> {
    let spine = extract_spine_v4(arena, v4_in);
    let mut remaining = v4_in;
    let mut perm = BddId::FALSE;
    let mut deny = BddId::FALSE;
    for line in lines {
        if remaining.is_false() {
            break;
        }
        if ipv4_line_disjoint_from_spine(line, &spine) {
            continue;
        }
        let line_bdd = encode_ipv4_acl_line(arena, line)?;
        let hit = arena.and(line_bdd, remaining)?;
        if !hit.is_false() {
            remaining = arena.diff(remaining, hit)?;
            match line.action {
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

#[derive(Default)]
struct SpineConstraintsV6 {
    dst_bits: u128,
    dst_len: u8,
    proto: Option<u8>,
    dst_port: Option<u16>,
    src_bits: u128,
    src_len: u8,
}

fn extract_spine_v6(arena: &BddArena, v6_in: BddId) -> SpineConstraintsV6 {
    let mut out = SpineConstraintsV6::default();
    let Some((root_var, root_low, root_high)) = arena.node(v6_in) else {
        return out;
    };
    if root_var != VAR_IP_VERSION || !root_low.is_false() {
        return out;
    }
    let mut curr = root_high;
    let mut dst_contiguous = true;
    let mut src_contiguous = true;
    let mut l4 = SpineL4Acc::default();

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
        if var < VAR_DST_IP_BASE + 128 {
            #[allow(clippy::cast_possible_truncation)]
            let bit = (var - VAR_DST_IP_BASE) as u8;
            if dst_contiguous && bit == out.dst_len {
                out.dst_bits |= u128::from(bit_val) << (127 - bit);
                out.dst_len += 1;
            } else {
                dst_contiguous = false;
            }
        } else if (VAR_SRC_IP_BASE..VAR_SRC_IP_BASE + 128).contains(&var) {
            #[allow(clippy::cast_possible_truncation)]
            let bit = (var - VAR_SRC_IP_BASE) as u8;
            if src_contiguous && bit == out.src_len {
                out.src_bits |= u128::from(bit_val) << (127 - bit);
                out.src_len += 1;
            } else {
                src_contiguous = false;
            }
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

fn ipv6_line_disjoint_from_spine(
    line: &hier_config_ir::Ipv6AclLine,
    spine: &SpineConstraintsV6,
) -> bool {
    if let (Some(fp), Some(lp)) = (spine.proto, line.protocol.to_number())
        && fp != lp
    {
        return true;
    }
    if let Some(fdp) = spine.dst_port
        && !line.dst_ports.is_empty()
        && !line.dst_ports.iter().any(|r| r.contains(fdp))
    {
        return true;
    }
    if let Some(lp) = line.dst_prefix
        && spine.dst_len > 0
    {
        let common = spine.dst_len.min(lp.prefix_len());
        if common > 0 {
            let mask = u128::MAX << (128 - common);
            if (spine.dst_bits & mask) != (lp.network().to_bits() & mask) {
                return true;
            }
        }
    }
    if let Some(lp) = line.src_prefix
        && spine.src_len > 0
    {
        let common = spine.src_len.min(lp.prefix_len());
        if common > 0 {
            let mask = u128::MAX << (128 - common);
            if (spine.src_bits & mask) != (lp.network().to_bits() & mask) {
                return true;
            }
        }
    }
    false
}

fn eval_ipv6_acl_restricted(
    arena: &mut BddArena,
    lines: &[hier_config_ir::Ipv6AclLine],
    v6_in: BddId,
) -> Result<(BddId, BddId), BddLimitError> {
    let spine = extract_spine_v6(arena, v6_in);
    let mut remaining = v6_in;
    let mut perm = BddId::FALSE;
    let mut deny = BddId::FALSE;
    for line in lines {
        if remaining.is_false() {
            break;
        }
        if ipv6_line_disjoint_from_spine(line, &spine) {
            continue;
        }
        let line_bdd = encode_ipv6_acl_line(arena, line)?;
        let hit = arena.and(line_bdd, remaining)?;
        if !hit.is_false() {
            remaining = arena.diff(remaining, hit)?;
            match line.action {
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

    let mut uncovered_v4 = ipv4_only;
    for (pfx, actions) in fib.ipv4_entries_most_specific_first() {
        if uncovered_v4.is_false() {
            break;
        }
        let Ok(hs_pfx) = HsIpv4Prefix::new(pfx.network(), pfx.prefix_len()) else {
            continue;
        };
        let pfx_bdd = HeaderSpace::encode_src_ipv4_prefix(arena, hs_pfx)?;
        let matched = arena.and(uncovered_v4, pfx_bdd)?;
        if !matched.is_false() {
            uncovered_v4 = arena.diff(uncovered_v4, matched)?;
            if (pfx.prefix_len() > 0 || allow_default)
                && urpf_actions_pass(actions, ingress_iface, mode)
            {
                permit = arena.or(permit, matched)?;
            }
        }
    }

    let mut uncovered_v6 = ipv6_only;
    for (pfx, actions) in fib.ipv6_entries_most_specific_first() {
        if uncovered_v6.is_false() {
            break;
        }
        let Ok(hs_pfx) = HsIpv6Prefix::new(pfx.network(), pfx.prefix_len()) else {
            continue;
        };
        let pfx_bdd = HeaderSpace::encode_src_ipv6_prefix(arena, hs_pfx)?;
        let matched = arena.and(uncovered_v6, pfx_bdd)?;
        if !matched.is_false() {
            uncovered_v6 = arena.diff(uncovered_v6, matched)?;
            if (pfx.prefix_len() > 0 || allow_default)
                && urpf_actions_pass(actions, ingress_iface, mode)
            {
                permit = arena.or(permit, matched)?;
            }
        }
    }

    Ok(permit)
}

#[allow(clippy::trivially_copy_pass_by_ref)]
fn intersect_compiled_zone_policy(
    arena: &mut BddArena,
    flows: BddId,
    compiled: &crate::firewall::CompiledZonePolicy,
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
    match dnat {
        SymbolicAnyNatMatch::V4(m) => {
            let pre_flows = symbolic_preimage_ipv4(
                arena,
                m.matched,
                flows,
                m.direction,
                m.target_prefix,
                m.rewrite_prefix_len,
            )?;
            let pre_perm = arena.and(pre_flows, compiled.permit_bdd)?;
            let pre_deny = arena.and(pre_flows, compiled.deny_bdd)?;
            let post_perm = symbolic_rewrite_ipv4(
                arena,
                pre_perm,
                m.direction,
                m.target_prefix,
                m.rewrite_prefix_len,
            )?;
            let post_deny = symbolic_rewrite_ipv4(
                arena,
                pre_deny,
                m.direction,
                m.target_prefix,
                m.rewrite_prefix_len,
            )?;
            Ok((arena.and(flows, post_perm)?, arena.and(flows, post_deny)?))
        }
        SymbolicAnyNatMatch::V6(m) => {
            let pre_flows = symbolic_preimage_ipv6(
                arena,
                m.matched,
                flows,
                m.direction,
                m.target_prefix,
                m.rewrite_prefix_len,
            )?;
            let pre_perm = arena.and(pre_flows, compiled.permit_bdd)?;
            let pre_deny = arena.and(pre_flows, compiled.deny_bdd)?;
            let post_perm = symbolic_rewrite_ipv6(
                arena,
                pre_perm,
                m.direction,
                m.target_prefix,
                m.rewrite_prefix_len,
            )?;
            let post_deny = symbolic_rewrite_ipv6(
                arena,
                pre_deny,
                m.direction,
                m.target_prefix,
                m.rewrite_prefix_len,
            )?;
            Ok((arena.and(flows, post_perm)?, arena.and(flows, post_deny)?))
        }
    }
}

fn pullback_nat_result(
    arena: &mut BddArena,
    nat_match: &SymbolicAnyNatMatch,
    sub_result: &ReachabilityResult,
    target: &mut ReachabilityResult,
) -> Result<(), BddLimitError> {
    for (&disp, &post_bdd) in sub_result.dispositions() {
        let pre_bdd = match *nat_match {
            SymbolicAnyNatMatch::V4(m) => symbolic_preimage_ipv4(
                arena,
                m.matched,
                post_bdd,
                m.direction,
                m.target_prefix,
                m.rewrite_prefix_len,
            )?,
            SymbolicAnyNatMatch::V6(m) => symbolic_preimage_ipv6(
                arena,
                m.matched,
                post_bdd,
                m.direction,
                m.target_prefix,
                m.rewrite_prefix_len,
            )?,
        };
        target.record(arena, disp, pre_bdd)?;
    }
    Ok(())
}

fn peer_ip_in_dst_bound(
    peer_ip: IpAddr,
    dst_v4_bound: Option<HsIpv4Prefix>,
    dst_v6_bound: Option<HsIpv6Prefix>,
) -> bool {
    match peer_ip {
        IpAddr::V4(v4) => dst_v4_bound.is_none_or(|b| b.contains(v4)),
        IpAddr::V6(v6) => dst_v6_bound.is_none_or(|b| b.contains(v6)),
    }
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
        (qp.prefix_len() == 128).then(|| caches.is_owned_ipv6(dataplane, qp.addr()))
    } else {
        let qp = dst_ipv4_prefix(arena, arp_failed)?;
        (qp.prefix_len() == 32).then(|| caches.is_owned_ipv4(dataplane, qp.addr()))
    }
}

/// Extracts the tightest non-empty IPv4 destination CIDR prefix containing every
/// satisfying assignment of `v4_flows` (assuming `VAR_IP_VERSION == false`).
fn dst_ipv4_prefix(arena: &BddArena, v4_flows: BddId) -> Option<HsIpv4Prefix> {
    let (var, low, high) = arena.node(v4_flows)?;
    if var != VAR_IP_VERSION || !high.is_false() {
        return None;
    }
    let (bits, len) = arena.fixed_leading_bits_u32(low, VAR_DST_IP_BASE, 32)?;
    if len == 0 {
        return None;
    }
    HsIpv4Prefix::new(Ipv4Addr::from_bits(bits), len).ok()
}

/// Extracts the tightest non-empty IPv6 destination CIDR prefix containing every
/// satisfying assignment of `v6_flows` (assuming `VAR_IP_VERSION == true`).
fn dst_ipv6_prefix(arena: &BddArena, v6_flows: BddId) -> Option<HsIpv6Prefix> {
    let (var, low, high) = arena.node(v6_flows)?;
    if var != VAR_IP_VERSION || !low.is_false() {
        return None;
    }
    let (bits, len) = arena.fixed_leading_bits_u128(high, VAR_DST_IP_BASE, 128)?;
    if len == 0 {
        return None;
    }
    HsIpv6Prefix::new(Ipv6Addr::from_bits(bits), len).ok()
}

fn intern_action_set<'a>(action_sets: &mut Vec<&'a [FibAction]>, acts: &'a [FibAction]) -> u32 {
    if let Some(pos) = action_sets.iter().position(|&s| s == acts) {
        return u32::try_from(pos).unwrap_or_else(|_| unreachable!());
    }
    let id = u32::try_from(action_sets.len()).unwrap_or_else(|_| unreachable!());
    action_sets.push(acts);
    id
}

fn build_constrained_v4_plan(
    arena: &mut BddArena,
    fib: &VrfFib,
    query_prefix: HsIpv4Prefix,
    _caches: &mut SymbolicCaches,
) -> Result<ConstrainedFibPlan, BddLimitError> {
    let Some((more_specific, fallback)) = fib.query_v4_constrained(
        query_prefix.addr(),
        query_prefix.prefix_len(),
        CONSTRAINED_LINEAR_THRESHOLD,
    ) else {
        return Ok(ConstrainedFibPlan::FallbackFull);
    };

    let fb_slice = fallback.unwrap_or(&[]);
    if more_specific.is_empty() || more_specific.iter().all(|(_, acts)| *acts == fb_slice) {
        return Ok(ConstrainedFibPlan::Uniform(Arc::from(fb_slice)));
    }

    let mut action_sets: Vec<&[FibAction]> = Vec::new();
    let mut trie = RelPrefixTrie::with_capacity(more_specific.len().saturating_mul(8).max(32));
    if let Some(fb) = fallback {
        let fb_id = intern_action_set(&mut action_sets, fb);
        trie.insert_v4(
            query_prefix.addr().to_bits(),
            query_prefix.prefix_len(),
            fb_id,
        );
    }
    // `more_specific` is sorted most-specific first; insert least-specific first so
    // more-specific prefixes win in the trie.
    for (pfx, actions) in more_specific.into_iter().rev() {
        let set_id = intern_action_set(&mut action_sets, actions);
        trie.insert_v4(pfx.network().to_bits(), pfx.prefix_len(), set_id);
    }

    let (by_set, no_route) = trie.compile_partition(false, arena)?;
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

fn build_constrained_v6_plan(
    arena: &mut BddArena,
    fib: &VrfFib,
    query_prefix: HsIpv6Prefix,
    _caches: &mut SymbolicCaches,
) -> Result<ConstrainedFibPlan, BddLimitError> {
    let entries = fib.ipv6_entries_most_specific_first();
    let q_len = query_prefix.prefix_len();
    let q_addr = query_prefix.addr();
    let mut more_specific: Vec<(hier_config_ir::Ipv6Prefix, &[FibAction])> = Vec::new();
    let mut fallback: Option<&[FibAction]> = None;

    for (pfx, actions) in entries {
        let plen = pfx.prefix_len();
        if plen > q_len {
            if query_prefix.contains(pfx.network()) {
                more_specific.push((pfx, actions));
                if more_specific.len() > CONSTRAINED_LINEAR_THRESHOLD {
                    return Ok(ConstrainedFibPlan::FallbackFull);
                }
            }
        } else if pfx.contains(q_addr) {
            fallback = Some(actions);
            break;
        }
    }

    let fb_slice = fallback.unwrap_or(&[]);
    if more_specific.is_empty() || more_specific.iter().all(|(_, acts)| *acts == fb_slice) {
        return Ok(ConstrainedFibPlan::Uniform(Arc::from(fb_slice)));
    }

    let mut action_sets: Vec<&[FibAction]> = Vec::new();
    let mut trie = RelPrefixTrie::with_capacity(more_specific.len().saturating_mul(16).max(64));
    if let Some(fb) = fallback {
        let fb_id = intern_action_set(&mut action_sets, fb);
        trie.insert_v6(
            query_prefix.addr().to_bits(),
            query_prefix.prefix_len(),
            fb_id,
        );
    }
    for (pfx, actions) in more_specific.into_iter().rev() {
        let set_id = intern_action_set(&mut action_sets, actions);
        trie.insert_v6(pfx.network().to_bits(), pfx.prefix_len(), set_id);
    }

    let (by_set, no_route) = trie.compile_partition(true, arena)?;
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

const REL_NO_CHILD: u32 = u32::MAX;
const REL_NO_VALUE: u32 = u32::MAX;

struct RelTrieNode {
    children: [u32; 2],
    value: u32,
}

impl RelTrieNode {
    const fn empty() -> Self {
        Self {
            children: [REL_NO_CHILD, REL_NO_CHILD],
            value: REL_NO_VALUE,
        }
    }
}

struct RelPrefixTrie {
    nodes: Vec<RelTrieNode>,
}

impl RelPrefixTrie {
    fn with_capacity(cap: usize) -> Self {
        let mut nodes = Vec::with_capacity(cap.max(1));
        nodes.push(RelTrieNode::empty());
        Self { nodes }
    }

    fn insert_v4(&mut self, bits: u32, prefix_len: u8, value: u32) {
        let len = prefix_len.min(32);
        let mut idx = 0usize;
        for bit_pos in 0..len {
            let shift = u32::from(31 - bit_pos);
            let bit = usize::from(((bits >> shift) & 1) != 0);
            let next = self.nodes[idx].children[bit];
            if next == REL_NO_CHILD {
                let next_idx = self.nodes.len();
                self.nodes.push(RelTrieNode::empty());
                self.nodes[idx].children[bit] =
                    u32::try_from(next_idx).unwrap_or_else(|_| unreachable!());
                idx = next_idx;
            } else {
                idx = next as usize;
            }
        }
        self.nodes[idx].value = value;
    }

    fn insert_v6(&mut self, bits: u128, prefix_len: u8, value: u32) {
        let len = prefix_len.min(128);
        let mut idx = 0usize;
        for bit_pos in 0..len {
            let shift = u32::from(127 - bit_pos);
            let bit = usize::from(((bits >> shift) & 1) != 0);
            let next = self.nodes[idx].children[bit];
            if next == REL_NO_CHILD {
                let next_idx = self.nodes.len();
                self.nodes.push(RelTrieNode::empty());
                self.nodes[idx].children[bit] =
                    u32::try_from(next_idx).unwrap_or_else(|_| unreachable!());
                idx = next_idx;
            } else {
                idx = next as usize;
            }
        }
        self.nodes[idx].value = value;
    }

    fn compile_partition(
        &self,
        is_v6: bool,
        arena: &mut BddArena,
    ) -> Result<(Vec<(u32, BddId)>, BddId), BddLimitError> {
        let root_eval = self.eval_bdd(arena, 0, 0, None)?;
        let mut no_route = BddId::FALSE;
        let by_action_set = match root_eval {
            RelEvalResult::Single(opt_id, raw_bdd) => {
                let wrapped = arena.conj_var_above(VAR_IP_VERSION, is_v6, raw_bdd)?;
                if let Some(set_id) = opt_id {
                    vec![(set_id, wrapped)]
                } else {
                    no_route = wrapped;
                    Vec::new()
                }
            }
            RelEvalResult::Multi(entries) => {
                let mut out = Vec::with_capacity(entries.len());
                for (opt_id, raw_bdd) in entries {
                    let wrapped = arena.conj_var_above(VAR_IP_VERSION, is_v6, raw_bdd)?;
                    if let Some(set_id) = opt_id {
                        out.push((set_id, wrapped));
                    } else {
                        no_route = wrapped;
                    }
                }
                out
            }
        };
        Ok((by_action_set, no_route))
    }

    fn eval_bdd(
        &self,
        arena: &mut BddArena,
        idx: usize,
        bit_pos: u8,
        inherited: Option<u32>,
    ) -> Result<RelEvalResult, BddLimitError> {
        let raw_val = self.nodes[idx].value;
        let effective = if raw_val == REL_NO_VALUE {
            inherited
        } else {
            Some(raw_val)
        };
        let [c0, c1] = self.nodes[idx].children;
        if c0 == REL_NO_CHILD && c1 == REL_NO_CHILD {
            return Ok(RelEvalResult::Single(effective, BddId::TRUE));
        }

        let left = if c0 == REL_NO_CHILD {
            RelEvalResult::Single(effective, BddId::TRUE)
        } else {
            self.eval_bdd(arena, c0 as usize, bit_pos + 1, effective)?
        };
        let right = if c1 == REL_NO_CHILD {
            RelEvalResult::Single(effective, BddId::TRUE)
        } else {
            self.eval_bdd(arena, c1 as usize, bit_pos + 1, effective)?
        };

        let var = HeaderSpace::dst_ip_var(u16::from(bit_pos));
        if let (RelEvalResult::Single(kl, bl), RelEvalResult::Single(kr, br)) = (&left, &right) {
            if kl == kr {
                let bdd = arena.mk_above(var, *bl, *br)?;
                return Ok(RelEvalResult::Single(*kl, bdd));
            }
            let bdd_l = arena.mk_above(var, *bl, BddId::FALSE)?;
            let bdd_r = arena.mk_above(var, BddId::FALSE, *br)?;
            let mut merged = Vec::with_capacity(2);
            if kl < kr {
                if !bdd_l.is_false() {
                    merged.push((*kl, bdd_l));
                }
                if !bdd_r.is_false() {
                    merged.push((*kr, bdd_r));
                }
            } else {
                if !bdd_r.is_false() {
                    merged.push((*kr, bdd_r));
                }
                if !bdd_l.is_false() {
                    merged.push((*kl, bdd_l));
                }
            }
            return Ok(RelEvalResult::Multi(merged));
        }

        let mut single_l = [(None, BddId::FALSE); 1];
        let mut single_r = [(None, BddId::FALSE); 1];
        let left_slice: &[(Option<u32>, BddId)] = match &left {
            RelEvalResult::Single(k, b) => {
                single_l[0] = (*k, *b);
                &single_l
            }
            RelEvalResult::Multi(v) => v.as_slice(),
        };
        let right_slice: &[(Option<u32>, BddId)] = match &right {
            RelEvalResult::Single(k, b) => {
                single_r[0] = (*k, *b);
                &single_r
            }
            RelEvalResult::Multi(v) => v.as_slice(),
        };
        merge_eval_slices(arena, var, left_slice, right_slice).map(RelEvalResult::Multi)
    }
}

fn merge_eval_slices(
    arena: &mut BddArena,
    var: u16,
    left_slice: &[(Option<u32>, BddId)],
    right_slice: &[(Option<u32>, BddId)],
) -> Result<Vec<(Option<u32>, BddId)>, BddLimitError> {
    let mut merged = Vec::with_capacity(left_slice.len().max(right_slice.len()));
    let mut i = 0usize;
    let mut j = 0usize;
    while i < left_slice.len() && j < right_slice.len() {
        let (kl, bl) = left_slice[i];
        let (kr, br) = right_slice[j];
        let (key, low, high) = match kl.cmp(&kr) {
            std::cmp::Ordering::Less => {
                i += 1;
                (kl, bl, BddId::FALSE)
            }
            std::cmp::Ordering::Greater => {
                j += 1;
                (kr, BddId::FALSE, br)
            }
            std::cmp::Ordering::Equal => {
                i += 1;
                j += 1;
                (kl, bl, br)
            }
        };
        let bdd = arena.mk_above(var, low, high)?;
        if !bdd.is_false() {
            merged.push((key, bdd));
        }
    }
    for &(kl, bl) in &left_slice[i..] {
        let bdd = arena.mk_above(var, bl, BddId::FALSE)?;
        if !bdd.is_false() {
            merged.push((kl, bdd));
        }
    }
    for &(kr, br) in &right_slice[j..] {
        let bdd = arena.mk_above(var, BddId::FALSE, br)?;
        if !bdd.is_false() {
            merged.push((kr, bdd));
        }
    }
    Ok(merged)
}

enum RelEvalResult {
    Single(Option<u32>, BddId),
    Multi(Vec<(Option<u32>, BddId)>),
}

fn resolve_relative_sets(fib: &VrfFib) -> Vec<Vec<FibAction>> {
    let binding = fib.device_binding();
    fib.relative_fib()
        .relative_action_sets()
        .iter()
        .map(|set| {
            let mut acts: Vec<FibAction> = set
                .iter()
                .map(|&rel_act| binding.resolve_action(rel_act))
                .collect();
            if acts.len() > 1 {
                acts.sort();
                acts.dedup();
            }
            acts
        })
        .collect()
}

fn get_or_compile_relative_v4(
    arena: &mut BddArena,
    relative: &Arc<RelativeVrfFib>,
    caches: &mut SymbolicCaches,
) -> Result<Arc<RelativeFibBddPartitionV4>, BddLimitError> {
    let ptr_key = Arc::as_ptr(relative) as usize;
    if let Some(cached) = caches.relative_fib_v4.get(&ptr_key) {
        return Ok(Arc::clone(cached));
    }
    let entries = relative.collect_v4_entries();
    let mut trie = RelPrefixTrie::with_capacity(entries.len().saturating_mul(2));
    let mut sorted_entries: Vec<(u32, u8, u32)> = Vec::with_capacity(entries.len());
    for (pfx, set_id) in entries {
        let net = pfx.network().to_bits();
        let plen = pfx.prefix_len();
        trie.insert_v4(net, plen, set_id);
        sorted_entries.push((net, plen, set_id));
    }
    sorted_entries.sort_unstable_by_key(|&(net, plen, _)| (net, plen));
    let (by_action_set, no_route) = trie.compile_partition(false, arena)?;
    let built = Arc::new(RelativeFibBddPartitionV4 {
        by_action_set,
        no_route,
        sorted_entries,
    });
    caches.relative_fib_v4.insert(ptr_key, Arc::clone(&built));
    Ok(built)
}

fn get_or_compile_relative_v6(
    arena: &mut BddArena,
    relative: &Arc<RelativeVrfFib>,
    caches: &mut SymbolicCaches,
) -> Result<Arc<RelativeFibBddPartitionV6>, BddLimitError> {
    let ptr_key = Arc::as_ptr(relative) as usize;
    if let Some(cached) = caches.relative_fib_v6.get(&ptr_key) {
        return Ok(Arc::clone(cached));
    }
    let entries = relative.collect_v6_entries();
    let mut trie = RelPrefixTrie::with_capacity(entries.len().saturating_mul(2));
    let mut sorted_entries: Vec<(u128, u8, u32)> = Vec::with_capacity(entries.len());
    for (pfx, set_id) in entries {
        let net = pfx.network().to_bits();
        let plen = pfx.prefix_len();
        trie.insert_v6(net, plen, set_id);
        sorted_entries.push((net, plen, set_id));
    }
    sorted_entries.sort_unstable_by_key(|&(net, plen, _)| (net, plen));
    let (by_action_set, no_route) = trie.compile_partition(true, arena)?;
    let built = Arc::new(RelativeFibBddPartitionV6 {
        by_action_set,
        no_route,
        sorted_entries,
    });
    caches.relative_fib_v6.insert(ptr_key, Arc::clone(&built));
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

fn subtract_more_specific_rel_v4(
    arena: &mut BddArena,
    sorted_entries: &[(u32, u8, u32)],
    net: u32,
    plen: u8,
    mut eff: BddId,
    caches: &mut SymbolicCaches,
) -> Result<BddId, BddLimitError> {
    if plen >= 32 {
        return Ok(eff);
    }
    let end = if plen == 0 {
        u32::MAX
    } else {
        net | (!0u32 >> plen)
    };
    let start_idx = sorted_entries.partition_point(|e| e.0 < net);
    for &(r_net, r_len, _) in &sorted_entries[start_idx..] {
        if r_net > end {
            break;
        }
        if r_len > plen {
            let r_hs = HsIpv4Prefix::new(Ipv4Addr::from_bits(r_net), r_len)
                .unwrap_or_else(|_| unreachable!());
            let r_bdd = caches.dst_v4_prefix(arena, r_hs)?;
            eff = arena.diff(eff, r_bdd)?;
            if eff.is_false() {
                break;
            }
        }
    }
    Ok(eff)
}

fn subtract_more_specific_rel_v6(
    arena: &mut BddArena,
    sorted_entries: &[(u128, u8, u32)],
    net: u128,
    plen: u8,
    mut eff: BddId,
    caches: &mut SymbolicCaches,
) -> Result<BddId, BddLimitError> {
    if plen >= 128 {
        return Ok(eff);
    }
    let end = if plen == 0 {
        u128::MAX
    } else {
        net | (!0u128 >> plen)
    };
    let start_idx = sorted_entries.partition_point(|e| e.0 < net);
    for &(r_net, r_len, _) in &sorted_entries[start_idx..] {
        if r_net > end {
            break;
        }
        if r_len > plen {
            let r_hs = HsIpv6Prefix::new(Ipv6Addr::from_bits(r_net), r_len)
                .unwrap_or_else(|_| unreachable!());
            let r_bdd = caches.dst_v6_prefix(arena, r_hs)?;
            eff = arena.diff(eff, r_bdd)?;
            if eff.is_false() {
                break;
            }
        }
    }
    Ok(eff)
}

fn compile_v4_partition_from_shared_relative(
    arena: &mut BddArena,
    fib: &VrfFib,
    caches: &mut SymbolicCaches,
) -> Result<FibPartition, BddLimitError> {
    let rel_part = get_or_compile_relative_v4(arena, fib.relative_fib(), caches)?;
    let resolved_rel_actions = resolve_relative_sets(fib);

    let mut local_entries: Vec<(hier_config_ir::Ipv4Prefix, &[FibAction])> =
        fib.local_v4_overlay_entries().collect();
    local_entries.sort_by(|(a, _), (b, _)| {
        b.prefix_len()
            .cmp(&a.prefix_len())
            .then_with(|| a.addr().cmp(&b.addr()))
    });
    let mut local_claimed = BddId::FALSE;
    let mut by_action: BTreeMap<FibAction, BddId> = BTreeMap::new();
    for (pfx, actions) in local_entries {
        let net = pfx.network().to_bits();
        let plen = pfx.prefix_len();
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
        let hs_pfx = HsIpv4Prefix::new(pfx.network(), plen).unwrap_or_else(|_| unreachable!());
        let raw_eff = caches.dst_v4_prefix(arena, hs_pfx)?;
        let masked_rel = subtract_more_specific_rel_v4(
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
        &resolved_rel_actions,
        local_claimed,
        &mut by_action,
    )?;

    Ok(Arc::new((by_action.into_iter().collect(), no_route)))
}

fn compile_v6_partition_from_shared_relative(
    arena: &mut BddArena,
    fib: &VrfFib,
    caches: &mut SymbolicCaches,
) -> Result<FibPartition, BddLimitError> {
    let rel_part = get_or_compile_relative_v6(arena, fib.relative_fib(), caches)?;
    let resolved_rel_actions = resolve_relative_sets(fib);

    let all_entries = fib.ipv6_entries_most_specific_first();
    let mut local_claimed = BddId::FALSE;
    let mut by_action: BTreeMap<FibAction, BddId> = BTreeMap::new();
    for (pfx, actions) in all_entries {
        let net = pfx.network().to_bits();
        let plen = pfx.prefix_len();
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
        let hs_pfx = HsIpv6Prefix::new(pfx.network(), plen).unwrap_or_else(|_| unreachable!());
        let raw_eff = caches.dst_v6_prefix(arena, hs_pfx)?;
        let masked_rel = subtract_more_specific_rel_v6(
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
        &resolved_rel_actions,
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

    fn assert_constrained_v4_matches_full(
        arena: &mut BddArena,
        fib: &VrfFib,
        query: HsIpv4Prefix,
        expect_uniform: bool,
    ) {
        let query_bdd = HeaderSpace::encode_dst_ipv4_prefix(arena, query).expect("query bdd");
        let (full_actions, full_no_route) = fib
            .compile_ipv4_bdd_partition(arena)
            .expect("full v4 partition");
        let mut expected_actions: BTreeMap<FibAction, BddId> = BTreeMap::new();
        for (act, bdd) in full_actions {
            let restricted = arena.and(bdd, query_bdd).expect("and");
            if !restricted.is_false() {
                expected_actions.insert(act, restricted);
            }
        }
        let expected_no_route = arena.and(full_no_route, query_bdd).expect("and");

        let mut caches = SymbolicCaches::new(arena, query_bdd).expect("caches");
        let nodes_before = arena.node_count();
        let plan = build_constrained_v4_plan(arena, fib, query, &mut caches).expect("plan");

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
        // /24 without any more-specific overrides -> Uniform, zero BDD nodes allocated.
        assert_constrained_v4_matches_full(
            &mut arena,
            &fib,
            HsIpv4Prefix::new(Ipv4Addr::new(172, 16, 20, 0), 24).expect("v4"),
            true,
        );
        // Unrouted /24 -> Uniform empty (NoRoute), zero BDD nodes allocated.
        assert_constrained_v4_matches_full(
            &mut arena,
            &fib,
            HsIpv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24).expect("v4"),
            true,
        );
        // /24 WITH more-specific /28 Discard and /32 Accept overrides -> Partition.
        assert_constrained_v4_matches_full(
            &mut arena,
            &fib,
            HsIpv4Prefix::new(Ipv4Addr::new(172, 16, 10, 0), 24).expect("v4"),
            false,
        );
        // /16 WITH nested /24, /28, /32 overrides -> Partition.
        assert_constrained_v4_matches_full(
            &mut arena,
            &fib,
            HsIpv4Prefix::new(Ipv4Addr::new(172, 16, 0, 0), 16).expect("v4"),
            false,
        );

        // IPv6 /48 with /64 Discard and /128 Accept overrides.
        let q6 = HsIpv6Prefix::new("2001:db8::".parse().expect("v6"), 48).expect("v6");
        let q6_bdd = HeaderSpace::encode_dst_ipv6_prefix(&mut arena, q6).expect("q6 bdd");
        assert_eq!(dst_ipv6_prefix(&arena, q6_bdd), Some(q6));
        let (full_v6, full_v6_nr) = fib.compile_ipv6_bdd_partition(&mut arena).expect("full v6");
        let mut exp_v6: BTreeMap<FibAction, BddId> = BTreeMap::new();
        for (act, bdd) in full_v6 {
            let r = arena.and(bdd, q6_bdd).expect("and");
            if !r.is_false() {
                exp_v6.insert(act, r);
            }
        }
        let exp_v6_nr = arena.and(full_v6_nr, q6_bdd).expect("and");

        let mut caches = SymbolicCaches::new(&mut arena, q6_bdd).expect("caches");
        let plan6 = build_constrained_v6_plan(&mut arena, &fib, q6, &mut caches).expect("plan6");
        let ConstrainedFibPlan::Partition(part6) = plan6 else {
            panic!("expected Partition for v6 /48 with overrides");
        };
        let mut act_v6: BTreeMap<FibAction, BddId> = BTreeMap::new();
        for (act, bdd) in &part6.0 {
            let r = arena.and(*bdd, q6_bdd).expect("and");
            if !r.is_false() {
                act_v6.insert(act.clone(), r);
            }
        }
        let act_v6_nr = arena.and(part6.1, q6_bdd).expect("and");
        assert_eq!(act_v6, exp_v6);
        assert_eq!(act_v6_nr, exp_v6_nr);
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
            let local_v4 = v4_pfx(192, 168, leaf_idx, 0, 24);
            routes.insert(
                local_v4,
                vec![route(
                    local_v4,
                    RouteProtocol::Connected,
                    RibNextHop::Connected {
                        interface: format!("Vlan{}", 10 + leaf_idx),
                    },
                )],
            );
            let local_v6 = v6_pfx(&format!("2001:db8:{}::", leaf_idx + 1), 64);
            routes.insert(
                local_v6,
                vec![route(
                    local_v6,
                    RouteProtocol::Connected,
                    RibNextHop::Connected {
                        interface: format!("Vlan{}", 10 + leaf_idx),
                    },
                )],
            );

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

        for (idx, fib) in fibs.iter().enumerate() {
            let shared_v4 = compile_v4_partition_from_shared_relative(&mut arena, fib, &mut caches)
                .expect("shared v4");
            let direct_v4 = fib
                .compile_ipv4_bdd_partition(&mut arena)
                .expect("direct v4");
            assert_eq!(
                shared_v4.as_ref(),
                &direct_v4,
                "IPv4 shared partition mismatch on leaf {idx}"
            );

            let shared_v6 = compile_v6_partition_from_shared_relative(&mut arena, fib, &mut caches)
                .expect("shared v6");
            let direct_v6 = fib
                .compile_ipv6_bdd_partition(&mut arena)
                .expect("direct v6");
            assert_eq!(
                shared_v6.as_ref(),
                &direct_v6,
                "IPv6 shared partition mismatch on leaf {idx}"
            );
        }

        // Shared RelativeVrfFib partition was compiled ONCE for all 3 leaves!
        assert_eq!(caches.relative_fib_v4.len(), 1);
        assert_eq!(caches.relative_fib_v6.len(), 1);
    }
}
