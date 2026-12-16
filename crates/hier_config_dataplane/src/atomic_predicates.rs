//! Factored `DEC × Policy-AP` symbolic dataplane engine with content-addressed
//! policy compilation and branch-local predicate overlay refinements.
//!
//! Separates two orthogonal packet-space dimensions:
//!
//! 1. **Destination Equivalence Classes ([`DecTableV4`] / [`DecTableV6`])**: Maximal
//!    elementary IPv4 (`u32`) and IPv6 (`u128`) destination intervals `[lo..=hi]`
//!    induced by the converged FIBs across the snapshot. Even a 500-device fabric
//!    with 567k RIB entries typically has only `~6,000–7,000` unique destination
//!    intervals.
//! 2. **Policy Atomic Predicates ([`PolicyApBasis`])**: Mutually disjoint equivalence
//!    classes compiled from unique ACLs and query header constraints using the
//!    8-level [`FddArena`] (deduplicated by ACL content).
//! 3. **Branch-Local Overlays ([`BranchPredicateOverlay`])**: Immutable-base
//!    refinement tables allowing forked branches (`pr/*`) to split only the handful
//!    of base atoms touched by modified policies without mutating `production` or
//!    `intended/composite`.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use hier_config_ir::{
    AclLine, DEFAULT_VRF, Ipv4Prefix as IrIpv4Prefix, Ipv6AclLine, Ipv6Prefix as IrIpv6Prefix,
    NatDirection, NeutralInterface,
};
use hier_config_topology::NodeInterface;
use rustc_hash::{FxHashMap, FxHashSet};

use crate::Dataplane;
use crate::bitset::HybridBitSet;
use crate::fdd::{FddArena, FddField, FddId};
use crate::fib::FibAction;
use crate::header_space::Flow;
use crate::nat_pbr::expand_object_groups_cow;
use crate::traceroute::{FlowDisposition, MAX_TRACEROUTE_HOPS, StartLocation};

/// Compact Roaring-style bitset for `DecId` and `AtomId` sets.
pub type AtomBitSet = HybridBitSet;

/// Inclusive IPv4 destination equivalence class `[lo..=hi]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DecIntervalV4 {
    /// Inclusive lower IPv4 bound.
    pub lo: u32,
    /// Inclusive upper IPv4 bound.
    pub hi: u32,
}

/// Backward-compatible alias for [`DecIntervalV4`].
pub type DecInterval = DecIntervalV4;

/// Inclusive IPv6 destination equivalence class `[lo..=hi]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DecIntervalV6 {
    /// Inclusive lower IPv6 bound.
    pub lo: u128,
    /// Inclusive upper IPv6 bound.
    pub hi: u128,
}

/// Snapshot-wide IPv4 Destination Equivalence Class (DEC) partition built from
/// converged FIB prefixes.
#[derive(Debug, Clone)]
pub struct DecTableV4 {
    intervals: Vec<DecIntervalV4>,
}

/// Backward-compatible alias for [`DecTableV4`].
pub type DecTable = DecTableV4;

impl DecTableV4 {
    /// Builds the coarsest elementary IPv4 destination interval partition across all
    /// FIBs in `dataplane`, walking each unique shared [`crate::fib::RelativeVrfFib`]
    /// trie at most once.
    pub fn from_dataplane(dataplane: &Dataplane) -> Self {
        let mut seen_rel: FxHashSet<usize> = FxHashSet::default();
        let mut cut_set: FxHashSet<u64> = FxHashSet::default();
        cut_set.insert(0);
        cut_set.insert(u64::from(u32::MAX) + 1);

        for vrf_fibs in dataplane.fibs().values() {
            for fib in vrf_fibs.values() {
                let rel_ptr = Arc::as_ptr(fib.relative_fib()) as usize;
                if seen_rel.insert(rel_ptr) {
                    fib.for_each_shared_v4_entry(|pfx, _| {
                        let (lo, hi) = ipv4_bounds(pfx);
                        cut_set.insert(u64::from(lo));
                        cut_set.insert(u64::from(hi) + 1);
                    });
                }
                for (pfx, _) in fib.local_v4_overlay_entries() {
                    let (lo, hi) = ipv4_bounds(pfx);
                    cut_set.insert(u64::from(lo));
                    cut_set.insert(u64::from(hi) + 1);
                }
            }
        }
        for host in dataplane.snapshot().hosts().values() {
            for pfx in &host.ipv4_addresses {
                let bits = u64::from(pfx.addr().to_bits());
                cut_set.insert(bits);
                cut_set.insert(bits + 1);
            }
        }

        let mut cuts: Vec<u64> = cut_set.into_iter().collect();
        cuts.sort_unstable();

        let mut intervals = Vec::with_capacity(cuts.len().saturating_sub(1));
        for pair in cuts.windows(2) {
            #[allow(clippy::cast_possible_truncation)]
            let lo = pair[0] as u32;
            #[allow(clippy::cast_possible_truncation)]
            let hi = (pair[1] - 1) as u32;
            intervals.push(DecIntervalV4 { lo, hi });
        }
        Self { intervals }
    }

    /// Number of elementary destination intervals.
    pub const fn len(&self) -> usize {
        self.intervals.len()
    }

    /// Returns `true` if the table has no intervals.
    pub const fn is_empty(&self) -> bool {
        self.intervals.is_empty()
    }

    /// Returns the interval at `dec_id`.
    pub fn interval(&self, dec_id: usize) -> DecIntervalV4 {
        self.intervals[dec_id]
    }

    /// Returns a bitset of all DECs overlapping `[lo..=hi]`.
    pub fn bitset_for_bounds(&self, lo: u32, hi: u32) -> AtomBitSet {
        let mut bits = AtomBitSet::empty(self.intervals.len());
        let start = hier_config_simd::partition_point_u32_key_simd(&self.intervals, lo, |d| d.hi);
        for (idx, dec) in self.intervals.iter().enumerate().skip(start) {
            if dec.lo > hi {
                break;
            }
            bits.set(idx);
        }
        bits
    }
}

/// Snapshot-wide IPv6 Destination Equivalence Class (DEC) partition built from
/// converged FIB prefixes using overflow-safe `u128` boundary events.
#[derive(Debug, Clone)]
pub struct DecTableV6 {
    intervals: Vec<DecIntervalV6>,
}

impl DecTableV6 {
    /// Builds the coarsest elementary IPv6 destination interval partition across all
    /// FIBs in `dataplane` without overflowing at `u128::MAX` (`ffff:.../128`),
    /// walking each unique shared [`crate::fib::RelativeVrfFib`] trie at most once.
    pub fn from_dataplane(dataplane: &Dataplane) -> Self {
        let mut seen_rel: FxHashSet<usize> = FxHashSet::default();
        let mut start_set: FxHashSet<u128> = FxHashSet::default();
        start_set.insert(0);

        let mut push_pfx = |pfx: IrIpv6Prefix| {
            let (lo, hi) = ipv6_bounds(pfx);
            start_set.insert(lo);
            if let Some(after) = hi.checked_add(1) {
                start_set.insert(after);
            }
        };

        for vrf_fibs in dataplane.fibs().values() {
            for fib in vrf_fibs.values() {
                if !fib.has_ipv6_entries() {
                    continue;
                }
                let rel_ptr = Arc::as_ptr(fib.relative_fib()) as usize;
                if seen_rel.insert(rel_ptr) {
                    fib.for_each_shared_v6_entry(|pfx, _| {
                        push_pfx(pfx);
                    });
                }
                for (pfx, _) in fib.local_v6_overlay_entries() {
                    push_pfx(pfx);
                }
            }
        }
        for host in dataplane.snapshot().hosts().values() {
            for pfx in &host.ipv6_addresses {
                if let Ok(host_pfx) = IrIpv6Prefix::new(pfx.addr(), 128) {
                    push_pfx(host_pfx);
                }
            }
        }

        let mut starts: Vec<u128> = start_set.into_iter().collect();
        starts.sort_unstable();

        let mut intervals = Vec::with_capacity(starts.len());
        for i in 0..starts.len() {
            let lo = starts[i];
            let hi = if i + 1 < starts.len() {
                starts[i + 1] - 1
            } else {
                u128::MAX
            };
            intervals.push(DecIntervalV6 { lo, hi });
        }
        Self { intervals }
    }

    /// Builds the coarsest elementary IPv6 destination interval partition from an
    /// arbitrary iterator of IPv6 prefixes using checked `u128` start boundaries.
    pub fn from_prefixes(prefixes: impl IntoIterator<Item = IrIpv6Prefix>) -> Self {
        let mut starts: Vec<u128> = Vec::with_capacity(256);
        starts.push(0);

        for pfx in prefixes {
            let (lo, hi) = ipv6_bounds(pfx);
            starts.push(lo);
            if let Some(after) = hi.checked_add(1) {
                starts.push(after);
            }
        }
        starts.sort_unstable();
        starts.dedup();

        let mut intervals = Vec::with_capacity(starts.len());
        for i in 0..starts.len() {
            let lo = starts[i];
            let hi = if i + 1 < starts.len() {
                starts[i + 1] - 1
            } else {
                u128::MAX
            };
            intervals.push(DecIntervalV6 { lo, hi });
        }
        Self { intervals }
    }

    /// Number of elementary IPv6 destination intervals.
    pub const fn len(&self) -> usize {
        self.intervals.len()
    }

    /// Returns `true` if the table has no intervals.
    pub const fn is_empty(&self) -> bool {
        self.intervals.is_empty()
    }

    /// Returns the interval at `dec_id`.
    pub fn interval(&self, dec_id: usize) -> DecIntervalV6 {
        self.intervals[dec_id]
    }

    /// Returns a bitset of all IPv6 DECs overlapping `[lo..=hi]`.
    pub fn bitset_for_bounds(&self, lo: u128, hi: u128) -> AtomBitSet {
        let mut bits = AtomBitSet::empty(self.intervals.len());
        let start = hier_config_simd::find_interval_u128_key_simd(&self.intervals, lo, |d| d.hi);
        for (idx, dec) in self.intervals.iter().enumerate().skip(start) {
            if dec.lo > hi {
                break;
            }
            bits.set(idx);
        }
        bits
    }
}

#[derive(Clone, Copy)]
enum DecTableRef<'a> {
    V4(&'a DecTableV4),
    V6(&'a DecTableV6),
}

impl DecTableRef<'_> {
    const fn len(self) -> usize {
        match self {
            Self::V4(t) => t.len(),
            Self::V6(t) => t.len(),
        }
    }

    fn probe_addr(self, dec_id: usize) -> IpAddr {
        match self {
            Self::V4(t) => IpAddr::V4(Ipv4Addr::from_bits(t.interval(dec_id).lo)),
            Self::V6(t) => IpAddr::V6(Ipv6Addr::from_bits(t.interval(dec_id).lo)),
        }
    }

    fn bounds_u128(self, dec_id: usize) -> (u128, u128) {
        match self {
            Self::V4(t) => {
                let iv = t.interval(dec_id);
                (u128::from(iv.lo), u128::from(iv.hi))
            }
            Self::V6(t) => {
                let iv = t.interval(dec_id);
                (iv.lo, iv.hi)
            }
        }
    }

    fn ingress_acl_name(self, iface: &NeutralInterface) -> Option<&str> {
        match self {
            Self::V4(_) => iface.ingress_ipv4_acl.as_deref(),
            Self::V6(_) => iface.ingress_ipv6_acl.as_deref(),
        }
    }

    fn egress_acl_name(self, iface: &NeutralInterface) -> Option<&str> {
        match self {
            Self::V4(_) => iface.egress_ipv4_acl.as_deref(),
            Self::V6(_) => iface.egress_ipv6_acl.as_deref(),
        }
    }

    const fn is_ipv6(self) -> bool {
        matches!(self, Self::V6(_))
    }

    fn peer_matches_nh(self, iface: &NeutralInterface, nh: IpAddr) -> bool {
        match (self, nh) {
            (Self::V4(_), IpAddr::V4(v4)) => iface.ipv4_addresses.iter().any(|a| a.addr() == v4),
            (Self::V6(_), IpAddr::V6(v6)) => iface.ipv6_addresses.iter().any(|a| a.addr() == v6),
            _ => false,
        }
    }

    fn dec_for_ip(self, ip: IpAddr) -> Option<usize> {
        match (self, ip) {
            (Self::V4(t), IpAddr::V4(v4)) => {
                let bits = v4.to_bits();
                let idx =
                    hier_config_simd::partition_point_u32_key_simd(&t.intervals, bits, |d| d.hi);
                t.intervals
                    .get(idx)
                    .filter(|d| d.lo <= bits && bits <= d.hi)
                    .map(|_| idx)
            }
            (Self::V6(t), IpAddr::V6(v6)) => {
                let bits = v6.to_bits();
                let idx =
                    hier_config_simd::find_interval_u128_key_simd(&t.intervals, bits, |d| d.hi);
                t.intervals
                    .get(idx)
                    .filter(|d| d.lo <= bits && bits <= d.hi)
                    .map(|_| idx)
            }
            _ => None,
        }
    }

    fn all_owned_decs(self, dataplane: &Dataplane) -> AtomBitSet {
        let mut owned = AtomBitSet::empty(self.len());
        let snapshot = dataplane.snapshot();
        for dev in snapshot.devices().values() {
            for iface in dev.model.interfaces.values() {
                if !iface.enabled {
                    continue;
                }
                match self {
                    Self::V4(_) => {
                        for p in &iface.ipv4_addresses {
                            if let Some(idx) = self.dec_for_ip(IpAddr::V4(p.addr())) {
                                owned.set(idx);
                            }
                        }
                    }
                    Self::V6(_) => {
                        for p in &iface.ipv6_addresses {
                            if let Some(idx) = self.dec_for_ip(IpAddr::V6(p.addr())) {
                                owned.set(idx);
                            }
                        }
                    }
                }
            }
        }
        for host in snapshot.hosts().values() {
            match self {
                Self::V4(_) => {
                    for p in &host.ipv4_addresses {
                        if let Some(idx) = self.dec_for_ip(IpAddr::V4(p.addr())) {
                            owned.set(idx);
                        }
                    }
                }
                Self::V6(_) => {
                    for p in &host.ipv6_addresses {
                        if let Some(idx) = self.dec_for_ip(IpAddr::V6(p.addr())) {
                            owned.set(idx);
                        }
                    }
                }
            }
        }
        owned
    }
}

/// Disjoint Policy Atomic Predicate basis compiled over an [`FddArena`].
///
/// Every input predicate `P_i` is represented as an exact [`AtomBitSet`] over
/// mutually disjoint, non-empty atomic predicates `atoms[0..K]`.
#[derive(Debug, Clone)]
pub struct PolicyApBasis {
    arena: FddArena,
    atoms: Vec<FddId>,
    predicate_bitsets: Vec<AtomBitSet>,
}

impl PolicyApBasis {
    /// Builds a disjoint atomic predicate basis over `universe` from `predicates`.
    pub fn build(mut arena: FddArena, universe: FddId, predicates: &[FddId]) -> Self {
        let mut atoms: Vec<FddId> = if universe.is_false() {
            Vec::new()
        } else {
            vec![universe]
        };

        for &pred in predicates {
            if pred.is_false() || pred.is_true() {
                continue;
            }
            let mut next_atoms = Vec::with_capacity(atoms.len().saturating_mul(2));
            for atom in atoms {
                let inter = arena.and(atom, pred);
                if inter.is_false() || inter == atom {
                    next_atoms.push(atom);
                } else {
                    let rem = arena.diff(atom, pred);
                    next_atoms.push(inter);
                    if !rem.is_false() {
                        next_atoms.push(rem);
                    }
                }
            }
            atoms = next_atoms;
        }

        let num_atoms = atoms.len();
        let mut predicate_bitsets = Vec::with_capacity(predicates.len());
        for &pred in predicates {
            let mut bits = AtomBitSet::empty(num_atoms);
            if !pred.is_false() {
                for (idx, &atom) in atoms.iter().enumerate() {
                    if !arena.and(atom, pred).is_false() {
                        bits.set(idx);
                    }
                }
            }
            predicate_bitsets.push(bits);
        }

        Self {
            arena,
            atoms,
            predicate_bitsets,
        }
    }

    /// Returns the underlying [`FddArena`].
    pub const fn arena(&self) -> &FddArena {
        &self.arena
    }

    /// Returns the disjoint atomic predicate [`FddId`]s.
    pub fn atoms(&self) -> &[FddId] {
        &self.atoms
    }

    /// Returns the compiled [`AtomBitSet`] for predicate `pred_idx`.
    pub fn predicate_bitset(&self, pred_idx: usize) -> &AtomBitSet {
        &self.predicate_bitsets[pred_idx]
    }
}

/// Branch-local incremental overlay refinement over an immutable base [`PolicyApBasis`].
///
/// Forked branches (`pr/*`) split **only** the base atoms intersected by their new or
/// modified predicates without mutating the shared base basis, and drop in `O(1)` when
/// the branch closes.
#[derive(Debug, Clone)]
pub struct BranchPredicateOverlay {
    base: Arc<PolicyApBasis>,
    overlay_arena: FddArena,
    refined_atoms: Vec<FddId>,
    base_to_refined: Vec<Vec<usize>>,
    new_predicate_bitsets: Vec<AtomBitSet>,
}

impl BranchPredicateOverlay {
    /// Creates a branch-local refinement overlay atop `base` for `branch_predicates`
    /// encoded in `overlay_arena` (cloned from `base.arena()`).
    pub fn refine(
        base: Arc<PolicyApBasis>,
        mut overlay_arena: FddArena,
        branch_predicates: &[FddId],
    ) -> Self {
        let mut refined_atoms: Vec<FddId> = base.atoms.clone();
        let mut base_to_refined: Vec<Vec<usize>> = (0..base.atoms.len()).map(|i| vec![i]).collect();

        for &pred in branch_predicates {
            if pred.is_false() || pred.is_true() {
                continue;
            }
            for mapping in &mut base_to_refined {
                let mut updated = Vec::with_capacity(mapping.len());
                for &atom_idx in mapping.iter() {
                    let atom = refined_atoms[atom_idx];
                    let inter = overlay_arena.and(atom, pred);
                    if inter.is_false() || inter == atom {
                        updated.push(atom_idx);
                    } else {
                        let rem = overlay_arena.diff(atom, pred);
                        refined_atoms[atom_idx] = inter;
                        updated.push(atom_idx);
                        if !rem.is_false() {
                            let new_idx = refined_atoms.len();
                            refined_atoms.push(rem);
                            updated.push(new_idx);
                        }
                    }
                }
                *mapping = updated;
            }
        }

        let num_refined = refined_atoms.len();
        let mut new_predicate_bitsets = Vec::with_capacity(branch_predicates.len());
        for &pred in branch_predicates {
            let mut bits = AtomBitSet::empty(num_refined);
            if !pred.is_false() {
                for (idx, &atom) in refined_atoms.iter().enumerate() {
                    if !overlay_arena.and(atom, pred).is_false() {
                        bits.set(idx);
                    }
                }
            }
            new_predicate_bitsets.push(bits);
        }

        Self {
            base,
            overlay_arena,
            refined_atoms,
            base_to_refined,
            new_predicate_bitsets,
        }
    }

    /// Lifts an unmodified base-basis [`AtomBitSet`] into this branch's refined atom space.
    pub fn lift_base_bitset(&self, base_bits: &AtomBitSet) -> AtomBitSet {
        let mut out = AtomBitSet::empty(self.refined_atoms.len());
        for base_idx in base_bits.iter_ones() {
            if let Some(children) = self.base_to_refined.get(base_idx) {
                for &child in children {
                    out.set(child);
                }
            }
        }
        out
    }

    /// Returns the refined [`AtomBitSet`] for branch predicate `idx`.
    pub fn branch_predicate_bitset(&self, idx: usize) -> &AtomBitSet {
        &self.new_predicate_bitsets[idx]
    }

    /// Returns the refined atomic predicate [`FddId`]s.
    pub fn refined_atoms(&self) -> &[FddId] {
        &self.refined_atoms
    }

    /// Returns the overlay [`FddArena`].
    pub const fn arena(&self) -> &FddArena {
        &self.overlay_arena
    }

    /// Returns the shared immutable base [`PolicyApBasis`].
    pub const fn base(&self) -> &Arc<PolicyApBasis> {
        &self.base
    }
}

/// Result of a factored `DEC × Policy-AP` reachability evaluation.
#[derive(Debug, Clone)]
pub struct FactoredReachabilityResult {
    /// Concrete witness [`Flow`] for each reached [`FlowDisposition`].
    pub witnesses: BTreeMap<FlowDisposition, Flow>,
}

/// Factored `DEC × Policy-AP` reachability engine for high-scale IPv4 and IPv6
/// topologies (especially unconstrained `* → *` all-destinations reachability).
#[derive(Debug)]
pub struct FactoredReachabilityEngine<'a> {
    dataplane: &'a Dataplane,
    max_hops: usize,
}

impl<'a> FactoredReachabilityEngine<'a> {
    /// Creates a new [`FactoredReachabilityEngine`] over `dataplane`.
    pub const fn new(dataplane: &'a Dataplane) -> Self {
        Self {
            dataplane,
            max_hops: MAX_TRACEROUTE_HOPS,
        }
    }

    /// Overrides the maximum hop bound.
    #[must_use]
    pub const fn with_max_hops(mut self, max_hops: usize) -> Self {
        self.max_hops = max_hops;
        self
    }

    /// Returns `true` if `dataplane` is eligible for exact factored `DEC × Policy-AP`
    /// evaluation (no stateful zones, VIPs, DNAT, PBR, Linux tc, or inline NFV).
    ///
    /// Pure source NAT (`NatDirection::Source`) on non-transit edge interfaces is
    /// supported when no device rewrites `dst_ip` (`NatDirection::Destination`).
    pub fn is_eligible(dataplane: &Dataplane) -> bool {
        if dataplane.topology().layer1.is_some() {
            return false;
        }
        dataplane.snapshot().devices().values().all(|d| {
            d.model.security_zones.is_empty()
                && d.model.zone_policies.is_empty()
                && d.model.virtual_servers.is_empty()
                && d.model.pbr_policies.is_empty()
                && d.model.linux_tc.is_empty()
                && !d
                    .model
                    .nat_rules
                    .iter()
                    .any(|r| matches!(r.direction, NatDirection::Destination))
        })
    }

    /// Evaluates IPv4 reachability from `start` over `header_fdd` (encoded in `fdd_arena`)
    /// using factored `DEC × Policy-AP` bitwise propagation.
    pub fn reachability(
        &self,
        start: &StartLocation,
        mut fdd_arena: FddArena,
        header_fdd: FddId,
    ) -> FactoredReachabilityResult {
        type AclCacheEntry = (Vec<AclLine>, usize);
        let mut witnesses = BTreeMap::new();
        if header_fdd.is_false() {
            return FactoredReachabilityResult { witnesses };
        }
        let Some((start_node, start_vrf, start_iface)) = self.resolve_start(start) else {
            if let Some(flow) = fdd_arena.sat_flow(header_fdd) {
                witnesses.insert(FlowDisposition::InsufficientInfo, flow);
            }
            return FactoredReachabilityResult { witnesses };
        };

        let dec_table = DecTableV4::from_dataplane(self.dataplane);

        let mut unique_acls: BTreeMap<usize, Vec<AclCacheEntry>> = BTreeMap::new();
        let mut acl_pred_ids: Vec<FddId> = Vec::new();
        let mut device_acl_pred_idx: FxHashMap<(String, String), usize> = FxHashMap::default();

        for (node_name, dev) in self.dataplane.snapshot().devices() {
            let applied: FxHashSet<&str> = dev
                .model
                .interfaces
                .values()
                .flat_map(|i| {
                    i.ingress_ipv4_acl
                        .as_deref()
                        .into_iter()
                        .chain(i.egress_ipv4_acl.as_deref())
                })
                .collect();
            for (acl_name, acl) in &dev.model.ipv4_acls {
                if !applied.contains(acl_name.as_str()) {
                    continue;
                }
                let expanded = expand_object_groups_cow(&dev.model, acl);
                let bucket = unique_acls.entry(expanded.lines.len()).or_default();
                let pred_idx = if let Some((_, existing_idx)) =
                    bucket.iter().find(|(lines, _)| lines == &expanded.lines)
                {
                    *existing_idx
                } else {
                    let permit = fdd_arena.compile_ipv4_acl_restricted(&expanded, header_fdd);
                    let idx = acl_pred_ids.len();
                    acl_pred_ids.push(permit);
                    bucket.push((expanded.lines.clone(), idx));
                    idx
                };
                device_acl_pred_idx.insert((node_name.clone(), acl_name.clone()), pred_idx);
            }
        }

        self.run_factored(
            &start_node,
            &start_vrf,
            start_iface.as_deref(),
            DecTableRef::V4(&dec_table),
            fdd_arena,
            header_fdd,
            &acl_pred_ids,
            &device_acl_pred_idx,
        )
    }

    /// Evaluates IPv6 reachability from `start` over `header_fdd` (encoded in `fdd_arena`)
    /// using factored 128-bit `DEC × Policy-AP` bitwise propagation.
    pub fn reachability_v6(
        &self,
        start: &StartLocation,
        mut fdd_arena: FddArena,
        header_fdd: FddId,
    ) -> FactoredReachabilityResult {
        type Ipv6AclCacheEntry = (Vec<Ipv6AclLine>, usize);
        let mut witnesses = BTreeMap::new();
        if header_fdd.is_false() {
            return FactoredReachabilityResult { witnesses };
        }
        let Some((start_node, start_vrf, start_iface)) = self.resolve_start(start) else {
            if let Some(flow) = fdd_arena.sat_flow(header_fdd) {
                witnesses.insert(FlowDisposition::InsufficientInfo, flow);
            }
            return FactoredReachabilityResult { witnesses };
        };

        let dec_table = DecTableV6::from_dataplane(self.dataplane);

        let mut unique_acls: BTreeMap<usize, Vec<Ipv6AclCacheEntry>> = BTreeMap::new();
        let mut acl_pred_ids: Vec<FddId> = Vec::new();
        let mut device_acl_pred_idx: FxHashMap<(String, String), usize> = FxHashMap::default();

        for (node_name, dev) in self.dataplane.snapshot().devices() {
            let applied: FxHashSet<&str> = dev
                .model
                .interfaces
                .values()
                .flat_map(|i| {
                    i.ingress_ipv6_acl
                        .as_deref()
                        .into_iter()
                        .chain(i.egress_ipv6_acl.as_deref())
                })
                .collect();
            for (acl_name, acl) in &dev.model.ipv6_acls {
                if !applied.contains(acl_name.as_str()) {
                    continue;
                }
                let expanded = crate::nat_pbr::expand_ipv6_object_groups_cow(&dev.model, acl);
                let bucket = unique_acls.entry(expanded.lines.len()).or_default();
                let pred_idx = if let Some((_, existing_idx)) =
                    bucket.iter().find(|(lines, _)| lines == &expanded.lines)
                {
                    *existing_idx
                } else {
                    let permit = fdd_arena.compile_ipv6_acl_restricted(&expanded, header_fdd);
                    let idx = acl_pred_ids.len();
                    acl_pred_ids.push(permit);
                    bucket.push((expanded.lines.clone(), idx));
                    idx
                };
                device_acl_pred_idx.insert((node_name.clone(), acl_name.clone()), pred_idx);
            }
        }

        self.run_factored(
            &start_node,
            &start_vrf,
            start_iface.as_deref(),
            DecTableRef::V6(&dec_table),
            fdd_arena,
            header_fdd,
            &acl_pred_ids,
            &device_acl_pred_idx,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn run_factored(
        &self,
        start_node: &str,
        start_vrf: &str,
        start_iface: Option<&str>,
        dec_table: DecTableRef<'_>,
        fdd_arena: FddArena,
        header_fdd: FddId,
        acl_pred_ids: &[FddId],
        device_acl_pred_idx: &FxHashMap<(String, String), usize>,
    ) -> FactoredReachabilityResult {
        let mut witnesses = BTreeMap::new();

        // Build Policy-AP basis over `header_fdd` (already scoped to query).
        let basis = PolicyApBasis::build(fdd_arena, header_fdd, acl_pred_ids);
        let all_atoms = AtomBitSet::all(basis.atoms().len());
        let all_decs = AtomBitSet::all(dec_table.len());
        let all_owned_decs = dec_table.all_owned_decs(self.dataplane);

        // Propagate `(DecBitSet, AtomBitSet)` across the L3 forwarding graph.
        let mut disp_pairs: BTreeMap<FlowDisposition, Vec<(AtomBitSet, AtomBitSet)>> =
            BTreeMap::new();
        let mut visited: BTreeSet<(String, String)> = BTreeSet::new();
        let mut seen_decs: FxHashMap<(String, String, Option<String>, AtomBitSet), AtomBitSet> =
            FxHashMap::default();

        self.propagate(
            start_node,
            start_vrf,
            start_iface,
            &all_decs,
            &all_atoms,
            0,
            &mut visited,
            &mut seen_decs,
            dec_table,
            &all_owned_decs,
            &basis,
            device_acl_pred_idx,
            &mut disp_pairs,
        );

        // Extract one exact concrete witness Flow per reached disposition.
        let mut extract_arena = basis.arena().clone();
        for (disp, pairs) in disp_pairs {
            'pair_loop: for (decs, atoms) in pairs {
                for dec_id in decs.iter_ones() {
                    let (lo, hi) = dec_table.bounds_u128(dec_id);
                    let dec_fdd = extract_arena.encode_interval(FddField::DstIp, lo, hi);
                    for atom_id in atoms.iter_ones() {
                        let combined = extract_arena.and(basis.atoms()[atom_id], dec_fdd);
                        if let Some(flow) = extract_arena.sat_flow(combined) {
                            witnesses.insert(disp, flow);
                            break 'pair_loop;
                        }
                    }
                }
            }
        }

        FactoredReachabilityResult { witnesses }
    }

    #[allow(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        clippy::cognitive_complexity
    )]
    fn propagate(
        &self,
        node: &str,
        vrf: &str,
        ingress_iface: Option<&str>,
        decs: &AtomBitSet,
        atoms: &AtomBitSet,
        depth: usize,
        visited: &mut BTreeSet<(String, String)>,
        seen_decs: &mut FxHashMap<(String, String, Option<String>, AtomBitSet), AtomBitSet>,
        dec_table: DecTableRef<'_>,
        all_owned_decs: &AtomBitSet,
        basis: &PolicyApBasis,
        device_acl_pred_idx: &FxHashMap<(String, String), usize>,
        disp_pairs: &mut BTreeMap<FlowDisposition, Vec<(AtomBitSet, AtomBitSet)>>,
    ) {
        if decs.is_empty() || atoms.is_empty() {
            return;
        }
        if depth >= self.max_hops {
            disp_pairs
                .entry(FlowDisposition::Loop)
                .or_default()
                .push((decs.clone(), atoms.clone()));
            return;
        }
        let visit_key = (node.to_owned(), vrf.to_owned());
        if !visited.insert(visit_key.clone()) {
            disp_pairs
                .entry(FlowDisposition::Loop)
                .or_default()
                .push((decs.clone(), atoms.clone()));
            return;
        }

        // Skip DECs already explored at this `(node, vrf, ingress_iface, atoms)`
        // state (checked after `visited` so true routing loops are still detected).
        let memo_key = (
            node.to_owned(),
            vrf.to_owned(),
            ingress_iface.map(str::to_owned),
            atoms.clone(),
        );
        let active_decs = if let Some(prev) = seen_decs.get_mut(&memo_key) {
            let novel = decs.diff(prev);
            if novel.is_empty() {
                visited.remove(&visit_key);
                return;
            }
            prev.union_with(&novel);
            novel
        } else {
            seen_decs.insert(memo_key, decs.clone());
            decs.clone()
        };

        // Apply ingress ACL via single bitwise AtomBitSet intersection.
        let mut active_atoms = atoms.clone();
        if let Some(in_if) = ingress_iface
            && let Some(acl_name) = self
                .dataplane
                .snapshot()
                .device(node)
                .and_then(|d| d.model.interfaces.get(in_if))
                .and_then(|i| dec_table.ingress_acl_name(i))
            && let Some(&pred_idx) =
                device_acl_pred_idx.get(&(node.to_owned(), acl_name.to_owned()))
        {
            let permit_bits = basis.predicate_bitset(pred_idx);
            let denied = active_atoms.diff(permit_bits);
            if !denied.is_empty() {
                disp_pairs
                    .entry(FlowDisposition::DeniedIn)
                    .or_default()
                    .push((active_decs.clone(), denied));
            }
            active_atoms = active_atoms.and(permit_bits);
            if active_atoms.is_empty() {
                visited.remove(&visit_key);
                return;
            }
        }

        // Partition only the arriving `active_decs` against this VRF's FIB.
        let (actions, unmatched) =
            partition_active_decs(self.dataplane, node, vrf, &active_decs, dec_table);

        for (action, sub_decs) in actions {
            match action {
                FibAction::Accept => {
                    disp_pairs
                        .entry(FlowDisposition::Accepted)
                        .or_default()
                        .push((sub_decs, active_atoms.clone()));
                }
                FibAction::DropNullRoute => {
                    disp_pairs
                        .entry(FlowDisposition::NullRouted)
                        .or_default()
                        .push((sub_decs, active_atoms.clone()));
                }
                FibAction::DeliverToSubnet { iface } => {
                    let egress_ok = self.apply_egress_acl(
                        node,
                        &iface,
                        &sub_decs,
                        &active_atoms,
                        dec_table,
                        basis,
                        device_acl_pred_idx,
                        disp_pairs,
                    );
                    if !egress_ok.is_empty() {
                        let ep = NodeInterface::new(node, &iface);
                        let mut matched_peer_decs = AtomBitSet::empty(dec_table.len());
                        for edge in self.dataplane.topology().layer3.neighbors(&ep) {
                            if let Some(peer_dec) = dec_table.dec_for_ip(edge.ip2)
                                && sub_decs.contains(peer_dec)
                            {
                                matched_peer_decs.set(peer_dec);
                                let mut single = AtomBitSet::empty(dec_table.len());
                                single.set(peer_dec);
                                let peer_vrf = self
                                    .dataplane
                                    .snapshot()
                                    .device(&edge.node2.node)
                                    .and_then(|d| d.model.interfaces.get(&edge.node2.interface))
                                    .and_then(|i| i.vrf.clone())
                                    .unwrap_or_else(|| DEFAULT_VRF.to_owned());
                                self.propagate(
                                    &edge.node2.node,
                                    &peer_vrf,
                                    Some(&edge.node2.interface),
                                    &single,
                                    &egress_ok,
                                    depth + 1,
                                    visited,
                                    seen_decs,
                                    dec_table,
                                    all_owned_decs,
                                    basis,
                                    device_acl_pred_idx,
                                    disp_pairs,
                                );
                            }
                        }
                        let arp_failed = sub_decs.diff(&matched_peer_decs);
                        let owned_failed = arp_failed.and(all_owned_decs);
                        let unowned_failed = arp_failed.diff(all_owned_decs);
                        if !owned_failed.is_empty() {
                            disp_pairs
                                .entry(FlowDisposition::NeighborUnreachable)
                                .or_default()
                                .push((owned_failed, egress_ok.clone()));
                        }
                        if !unowned_failed.is_empty() {
                            disp_pairs
                                .entry(FlowDisposition::DeliveredToSubnet)
                                .or_default()
                                .push((unowned_failed, egress_ok));
                        }
                    }
                }
                FibAction::NextVrf(target_vrf) => {
                    self.propagate(
                        node,
                        &target_vrf,
                        None,
                        &sub_decs,
                        &active_atoms,
                        depth + 1,
                        visited,
                        seen_decs,
                        dec_table,
                        all_owned_decs,
                        basis,
                        device_acl_pred_idx,
                        disp_pairs,
                    );
                }
                FibAction::Forward {
                    egress_iface,
                    arp_ip,
                } => {
                    let egress_ok = self.apply_egress_acl(
                        node,
                        &egress_iface,
                        &sub_decs,
                        &active_atoms,
                        dec_table,
                        basis,
                        device_acl_pred_idx,
                        disp_pairs,
                    );
                    if egress_ok.is_empty() {
                        continue;
                    }
                    let ep = NodeInterface::new(node, &egress_iface);
                    let peers: Vec<_> = self
                        .dataplane
                        .topology()
                        .layer3
                        .neighbors(&ep)
                        .into_iter()
                        .filter(|edge| {
                            edge.ip2.is_ipv6() == dec_table.is_ipv6()
                                && arp_ip.is_none_or(|nh| {
                                    self.dataplane
                                        .snapshot()
                                        .device(&edge.node2.node)
                                        .and_then(|d| d.model.interfaces.get(&edge.node2.interface))
                                        .is_some_and(|i| dec_table.peer_matches_nh(i, nh))
                                })
                        })
                        .collect();
                    if peers.is_empty() {
                        disp_pairs
                            .entry(FlowDisposition::NeighborUnreachable)
                            .or_default()
                            .push((sub_decs, egress_ok));
                    } else {
                        for edge in peers {
                            let peer_vrf = self
                                .dataplane
                                .snapshot()
                                .device(&edge.node2.node)
                                .and_then(|d| d.model.interfaces.get(&edge.node2.interface))
                                .and_then(|i| i.vrf.clone())
                                .unwrap_or_else(|| DEFAULT_VRF.to_owned());
                            self.propagate(
                                &edge.node2.node,
                                &peer_vrf,
                                Some(&edge.node2.interface),
                                &sub_decs,
                                &egress_ok,
                                depth + 1,
                                visited,
                                seen_decs,
                                dec_table,
                                all_owned_decs,
                                basis,
                                device_acl_pred_idx,
                                disp_pairs,
                            );
                        }
                    }
                }
            }
        }

        if !unmatched.is_empty() {
            disp_pairs
                .entry(FlowDisposition::NoRoute)
                .or_default()
                .push((unmatched, active_atoms));
        }

        visited.remove(&visit_key);
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_egress_acl(
        &self,
        node: &str,
        egress_iface: &str,
        decs: &AtomBitSet,
        atoms: &AtomBitSet,
        dec_table: DecTableRef<'_>,
        basis: &PolicyApBasis,
        device_acl_pred_idx: &FxHashMap<(String, String), usize>,
        disp_pairs: &mut BTreeMap<FlowDisposition, Vec<(AtomBitSet, AtomBitSet)>>,
    ) -> AtomBitSet {
        if let Some(acl_name) = self
            .dataplane
            .snapshot()
            .device(node)
            .and_then(|d| d.model.interfaces.get(egress_iface))
            .and_then(|i| dec_table.egress_acl_name(i))
            && let Some(&pred_idx) =
                device_acl_pred_idx.get(&(node.to_owned(), acl_name.to_owned()))
        {
            let permit_bits = basis.predicate_bitset(pred_idx);
            let denied = atoms.diff(permit_bits);
            if !denied.is_empty() {
                disp_pairs
                    .entry(FlowDisposition::DeniedOut)
                    .or_default()
                    .push((decs.clone(), denied));
            }
            return atoms.and(permit_bits);
        }
        atoms.clone()
    }

    fn resolve_start(&self, start: &StartLocation) -> Option<(String, String, Option<String>)> {
        match start {
            StartLocation::NodeVrf { node, vrf } => self
                .dataplane
                .snapshot()
                .device(node)
                .map(|_| (node.clone(), vrf.clone(), None)),
            StartLocation::Interface { node, interface } => {
                let dev = self.dataplane.snapshot().device(node)?;
                let iface = dev.model.interfaces.get(interface)?;
                let vrf = iface.vrf.clone().unwrap_or_else(|| DEFAULT_VRF.to_owned());
                Some((node.clone(), vrf, Some(interface.clone())))
            }
        }
    }
}

fn partition_active_decs(
    dataplane: &Dataplane,
    node: &str,
    vrf: &str,
    active_decs: &AtomBitSet,
    dec_table: DecTableRef<'_>,
) -> (Vec<(FibAction, AtomBitSet)>, AtomBitSet) {
    let Some(fib) = dataplane.fibs().get(node).and_then(|m| m.get(vrf)) else {
        return (Vec::new(), active_decs.clone());
    };
    let mut unmatched = AtomBitSet::empty(dec_table.len());

    if let DecTableRef::V4(v4_table) = dec_table {
        let mut by_tag: FxHashMap<u32, AtomBitSet> = FxHashMap::default();
        let mut batch_ids = [0usize; 8];
        let mut probe_addrs = [0u32; 8];
        let mut batch_len = 0usize;

        for dec_id in active_decs.iter_ones() {
            batch_ids[batch_len] = dec_id;
            probe_addrs[batch_len] = v4_table.interval(dec_id).lo;
            batch_len += 1;
            if batch_len == 8 {
                let tags = fib.lookup_v4_tags_batch8(probe_addrs);
                for lane in 0..8 {
                    let tag = tags[lane];
                    if tag == u32::MAX {
                        unmatched.set(batch_ids[lane]);
                    } else {
                        by_tag
                            .entry(tag)
                            .or_insert_with(|| AtomBitSet::empty(v4_table.len()))
                            .set(batch_ids[lane]);
                    }
                }
                batch_len = 0;
            }
        }
        if batch_len > 0 {
            let tags = fib.lookup_v4_tags_batch8(probe_addrs);
            for lane in 0..batch_len {
                let tag = tags[lane];
                if tag == u32::MAX {
                    unmatched.set(batch_ids[lane]);
                } else {
                    by_tag
                        .entry(tag)
                        .or_insert_with(|| AtomBitSet::empty(v4_table.len()))
                        .set(batch_ids[lane]);
                }
            }
        }

        let mut grouped: BTreeMap<FibAction, AtomBitSet> = BTreeMap::new();
        for (tag, tag_decs) in by_tag {
            if let Some(actions) = fib.resolve_v4_action_tag(tag) {
                for action in actions {
                    grouped
                        .entry(action.clone())
                        .and_modify(|existing| existing.union_with(&tag_decs))
                        .or_insert_with(|| tag_decs.clone());
                }
            }
        }
        return (grouped.into_iter().collect(), unmatched);
    }

    let mut grouped: BTreeMap<FibAction, AtomBitSet> = BTreeMap::new();
    for dec_id in active_decs.iter_ones() {
        let probe = dec_table.probe_addr(dec_id);
        if let Some(actions) = fib.lookup(probe) {
            for action in actions {
                grouped
                    .entry(action.clone())
                    .or_insert_with(|| AtomBitSet::empty(dec_table.len()))
                    .set(dec_id);
            }
        } else {
            unmatched.set(dec_id);
        }
    }
    (grouped.into_iter().collect(), unmatched)
}

const fn ipv4_bounds(prefix: IrIpv4Prefix) -> (u32, u32) {
    let base = prefix.canonical().addr().to_bits();
    let len = prefix.prefix_len();
    if len == 0 {
        (0, u32::MAX)
    } else if len >= 32 {
        (base, base)
    } else {
        let host_mask = (1u32 << (32 - len)) - 1;
        (base, base | host_mask)
    }
}

const fn ipv6_bounds(prefix: IrIpv6Prefix) -> (u128, u128) {
    let base = prefix.canonical().addr().to_bits();
    let len = prefix.prefix_len();
    if len == 0 {
        (0, u128::MAX)
    } else if len >= 128 {
        (base, base)
    } else {
        let host_mask = (1u128 << (128 - len)) - 1;
        (base, base | host_mask)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hier_config_ir::{
        IpPrefix, NeutralConfig, NeutralDeviceConfig, NeutralInterface, StaticRoute,
        StaticRouteNextHop,
    };
    use hier_config_topology::{HostEndpoint, NetworkSnapshot};

    fn naive_dec_v4(dataplane: &Dataplane) -> Vec<DecIntervalV4> {
        let mut cuts: Vec<u64> = vec![0, u64::from(u32::MAX) + 1];
        for vrf_fibs in dataplane.fibs().values() {
            for fib in vrf_fibs.values() {
                for (pfx, _) in fib.ipv4_entries_most_specific_first() {
                    let (lo, hi) = ipv4_bounds(pfx);
                    cuts.push(u64::from(lo));
                    cuts.push(u64::from(hi) + 1);
                }
            }
        }
        for host in dataplane.snapshot().hosts().values() {
            for pfx in &host.ipv4_addresses {
                let bits = u64::from(pfx.addr().to_bits());
                cuts.push(bits);
                cuts.push(bits + 1);
            }
        }
        cuts.sort_unstable();
        cuts.dedup();
        cuts.windows(2)
            .map(|pair| {
                #[allow(clippy::cast_possible_truncation)]
                DecIntervalV4 {
                    lo: pair[0] as u32,
                    hi: (pair[1] - 1) as u32,
                }
            })
            .collect()
    }

    fn naive_dec_v6(dataplane: &Dataplane) -> Vec<DecIntervalV6> {
        let mut prefixes = Vec::new();
        for vrf_fibs in dataplane.fibs().values() {
            for fib in vrf_fibs.values() {
                for (pfx, _) in fib.ipv6_entries_most_specific_first() {
                    prefixes.push(pfx);
                }
            }
        }
        for host in dataplane.snapshot().hosts().values() {
            for pfx in &host.ipv6_addresses {
                if let Ok(host_pfx) = IrIpv6Prefix::new(pfx.addr(), 128) {
                    prefixes.push(host_pfx);
                }
            }
        }
        let table = DecTableV6::from_prefixes(prefixes);
        (0..table.len()).map(|i| table.interval(i)).collect()
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn dec_table_v4_and_v6_shared_fib_dedup_matches_naive_bit_for_bit() {
        let mut snap = NetworkSnapshot::new();

        // Spine with links to 4 symmetric leaves
        let mut spine = NeutralConfig::new();
        for i in 1u8..=4 {
            let mut eth = NeutralInterface::new(format!("eth{i}"));
            eth.ipv4_addresses
                .push(IrIpv4Prefix::new(Ipv4Addr::new(10, 100, i, 1), 30).expect("v4"));
            eth.ipv6_addresses.push(
                IrIpv6Prefix::new(
                    Ipv6Addr::new(0x2001, 0xdb8, u16::from(i), 0, 0, 0, 0, 1),
                    64,
                )
                .expect("v6"),
            );
            spine.interfaces.insert(format!("eth{i}"), eth);
        }
        snap = snap.with_device("spine", NeutralDeviceConfig::from_model(spine));

        // 4 symmetric leaves sharing RelativeVrfFib tries plus distinct local overlays
        for i in 1u8..=4 {
            let mut leaf = NeutralConfig::new();
            let mut eth0 = NeutralInterface::new("eth0");
            eth0.ipv4_addresses
                .push(IrIpv4Prefix::new(Ipv4Addr::new(10, 100, i, 2), 30).expect("v4"));
            eth0.ipv6_addresses.push(
                IrIpv6Prefix::new(
                    Ipv6Addr::new(0x2001, 0xdb8, u16::from(i), 0, 0, 0, 0, 2),
                    64,
                )
                .expect("v6"),
            );
            leaf.interfaces.insert("eth0".to_string(), eth0);

            let mut lo0 = NeutralInterface::new("Loopback0");
            lo0.ipv4_addresses
                .push(IrIpv4Prefix::new(Ipv4Addr::new(10, 254, 0, i), 32).expect("v4"));
            lo0.ipv6_addresses.push(
                IrIpv6Prefix::new(
                    Ipv6Addr::new(0x2001, 0xdb8, 0xff, 0, 0, 0, 0, u16::from(i)),
                    128,
                )
                .expect("v6"),
            );
            leaf.interfaces.insert("Loopback0".to_string(), lo0);

            // Identical default + remote static routes via each leaf's spine uplink IP
            for pfx in [
                IpPrefix::V4(IrIpv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0).expect("v4")),
                IpPrefix::V4(IrIpv4Prefix::new(Ipv4Addr::new(172, 16, 0, 0), 16).expect("v4")),
                IpPrefix::V4(IrIpv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24).expect("v4")),
                IpPrefix::V6(
                    IrIpv6Prefix::new(Ipv6Addr::new(0x2001, 0xdb8, 0x100, 0, 0, 0, 0, 0), 48)
                        .expect("v6"),
                ),
                IpPrefix::V6(IrIpv6Prefix::new(Ipv6Addr::from_bits(u128::MAX), 128).expect("v6")),
            ] {
                let nh = match pfx {
                    IpPrefix::V4(_) => StaticRouteNextHop::InterfaceAndIp {
                        interface: "eth0".to_string(),
                        address: IpAddr::V4(Ipv4Addr::new(10, 100, i, 1)),
                    },
                    IpPrefix::V6(_) => StaticRouteNextHop::InterfaceAndIp {
                        interface: "eth0".to_string(),
                        address: IpAddr::V6(Ipv6Addr::new(
                            0x2001,
                            0xdb8,
                            u16::from(i),
                            0,
                            0,
                            0,
                            0,
                            1,
                        )),
                    },
                };
                leaf.static_routes.push(StaticRoute {
                    vrf: DEFAULT_VRF.to_string(),
                    prefix: pfx,
                    next_hop: nh,
                    admin_distance: None,
                    tag: None,
                    track_id: None,
                });
            }
            snap = snap.with_device(format!("leaf-{i}"), NeutralDeviceConfig::from_model(leaf));
        }

        // Also add a host endpoint with both IPv4 and IPv6 addresses
        let mut host = HostEndpoint::new("host-1", "eth0");
        host.ipv4_addresses
            .push(IrIpv4Prefix::new(Ipv4Addr::new(192, 0, 2, 10), 24).expect("v4"));
        host.ipv6_addresses.push(
            IrIpv6Prefix::new(Ipv6Addr::new(0x2001, 0xdb8, 0x200, 0, 0, 0, 0, 10), 64).expect("v6"),
        );
        snap = snap.with_host(host);

        let dp = Dataplane::from_snapshot(&snap);

        // Confirm leaves actually share a single Arc<RelativeVrfFib>.
        let leaf1_fib = dp.vrf_fib("leaf-1", DEFAULT_VRF).expect("leaf-1 fib");
        for i in 2u8..=4 {
            let fib = dp
                .vrf_fib(&format!("leaf-{i}"), DEFAULT_VRF)
                .expect("leaf fib");
            assert!(Arc::ptr_eq(leaf1_fib.relative_fib(), fib.relative_fib()));
        }

        let got_v4 = DecTableV4::from_dataplane(&dp);
        let expected_v4 = naive_dec_v4(&dp);
        let got_v4_vec: Vec<DecIntervalV4> =
            (0..got_v4.len()).map(|i| got_v4.interval(i)).collect();
        assert_eq!(got_v4_vec, expected_v4);

        let got_v6 = DecTableV6::from_dataplane(&dp);
        let expected_v6 = naive_dec_v6(&dp);
        let got_v6_vec: Vec<DecIntervalV6> =
            (0..got_v6.len()).map(|i| got_v6.interval(i)).collect();
        assert_eq!(got_v6_vec, expected_v6);
    }
}
