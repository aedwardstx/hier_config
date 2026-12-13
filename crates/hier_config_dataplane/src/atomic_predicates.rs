//! Factored `DEC × Policy-AP` symbolic dataplane engine with content-addressed
//! policy compilation and branch-local predicate overlay refinements.
//!
//! Separates two orthogonal packet-space dimensions:
//!
//! 1. **Destination Equivalence Classes ([`DecTable`])**: Maximal elementary IPv4
//!    destination intervals `[lo..=hi]` induced by the converged FIBs across the
//!    snapshot. Even a 500-device fabric with 567k RIB entries typically has only
//!    `~6,000–7,000` unique destination intervals (`< 1 KB` per bitset).
//! 2. **Policy Atomic Predicates ([`PolicyApBasis`])**: Mutually disjoint equivalence
//!    classes compiled from unique ACLs and query header constraints using the
//!    7-level [`FddArena`] (deduplicated by ACL content).
//! 3. **Branch-Local Overlays ([`BranchPredicateOverlay`])**: Immutable-base
//!    refinement tables allowing forked branches (`pr/*`) to split only the handful
//!    of base atoms touched by modified policies without mutating `production` or
//!    `intended/composite`.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use hier_config_ir::{AclLine, DEFAULT_VRF, Ipv4Prefix as IrIpv4Prefix, NatDirection};
use hier_config_topology::NodeInterface;
use rustc_hash::FxHashMap;

use crate::Dataplane;
use crate::fdd::{FddArena, FddField, FddId};
use crate::fib::FibAction;
use crate::header_space::Flow;
use crate::nat_pbr::expand_object_groups_cow;
use crate::traceroute::{FlowDisposition, MAX_TRACEROUTE_HOPS, StartLocation};

/// Compact 64-bit word-packed bitset for `DecId` and `AtomId` sets.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct AtomBitSet {
    words: Vec<u64>,
}

impl AtomBitSet {
    /// Creates an empty bitset sized for `num_bits`.
    pub fn empty(num_bits: usize) -> Self {
        Self {
            words: vec![0u64; num_bits.div_ceil(64)],
        }
    }

    /// Creates a bitset with bits `0..num_bits` all set.
    pub fn all(num_bits: usize) -> Self {
        let mut words = vec![u64::MAX; num_bits.div_ceil(64)];
        let rem = num_bits % 64;
        if rem != 0
            && let Some(last) = words.last_mut()
        {
            *last = (1u64 << rem) - 1;
        }
        Self { words }
    }

    /// Sets bit `idx`.
    pub fn set(&mut self, idx: usize) {
        let w = idx / 64;
        if w >= self.words.len() {
            self.words.resize(w + 1, 0);
        }
        self.words[w] |= 1u64 << (idx % 64);
    }

    /// Returns `true` if bit `idx` is set.
    pub fn contains(&self, idx: usize) -> bool {
        let w = idx / 64;
        w < self.words.len() && ((self.words[w] >> (idx % 64)) & 1) != 0
    }

    /// Returns `true` if no bits are set.
    pub fn is_empty(&self) -> bool {
        self.words.iter().all(|&w| w == 0)
    }

    /// Returns the number of set bits.
    pub fn count_ones(&self) -> usize {
        self.words.iter().map(|w| w.count_ones() as usize).sum()
    }

    /// Returns the lowest set bit index, if any.
    pub fn first_one(&self) -> Option<usize> {
        for (wi, &w) in self.words.iter().enumerate() {
            if w != 0 {
                return Some(wi * 64 + w.trailing_zeros() as usize);
            }
        }
        None
    }

    /// Iterates over all set bit indices in ascending order.
    pub fn iter_ones(&self) -> impl Iterator<Item = usize> + '_ {
        self.words.iter().enumerate().flat_map(|(wi, &word)| {
            let base = wi * 64;
            let mut rem = word;
            std::iter::from_fn(move || {
                if rem == 0 {
                    return None;
                }
                let tz = rem.trailing_zeros() as usize;
                rem &= rem - 1;
                Some(base + tz)
            })
        })
    }

    /// Returns `self & other`.
    #[must_use]
    pub fn and(&self, other: &Self) -> Self {
        let len = self.words.len().min(other.words.len());
        let mut words = Vec::with_capacity(len);
        for i in 0..len {
            words.push(self.words[i] & other.words[i]);
        }
        Self { words }
    }

    /// Returns `self | other`.
    #[must_use]
    pub fn or(&self, other: &Self) -> Self {
        let len = self.words.len().max(other.words.len());
        let mut words = Vec::with_capacity(len);
        for i in 0..len {
            let a = self.words.get(i).copied().unwrap_or(0);
            let b = other.words.get(i).copied().unwrap_or(0);
            words.push(a | b);
        }
        Self { words }
    }

    /// Returns `self & !other`.
    #[must_use]
    pub fn diff(&self, other: &Self) -> Self {
        let mut words = Vec::with_capacity(self.words.len());
        for (i, &a) in self.words.iter().enumerate() {
            let b = other.words.get(i).copied().unwrap_or(0);
            words.push(a & !b);
        }
        Self { words }
    }

    /// In-place `self |= other`.
    pub fn union_with(&mut self, other: &Self) {
        if other.words.len() > self.words.len() {
            self.words.resize(other.words.len(), 0);
        }
        for (dst, &src) in self.words.iter_mut().zip(&other.words) {
            *dst |= src;
        }
    }
}

/// Inclusive IPv4 destination equivalence class `[lo..=hi]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DecInterval {
    /// Inclusive lower IPv4 bound.
    pub lo: u32,
    /// Inclusive upper IPv4 bound.
    pub hi: u32,
}

/// Snapshot-wide IPv4 Destination Equivalence Class (DEC) partition built from
/// converged FIB prefixes.
#[derive(Debug, Clone)]
pub struct DecTable {
    intervals: Vec<DecInterval>,
}

impl DecTable {
    /// Builds the coarsest elementary IPv4 destination interval partition across all
    /// FIBs in `dataplane`.
    pub fn from_dataplane(dataplane: &Dataplane) -> Self {
        let mut cuts: Vec<u64> = Vec::with_capacity(1024);
        cuts.push(0);
        cuts.push(u64::from(u32::MAX) + 1);

        for vrf_fibs in dataplane.fibs().values() {
            for fib in vrf_fibs.values() {
                for (pfx, _) in fib.ipv4_entries_most_specific_first() {
                    let (lo, hi) = ipv4_bounds(pfx);
                    cuts.push(u64::from(lo));
                    cuts.push(u64::from(hi) + 1);
                }
            }
        }
        cuts.sort_unstable();
        cuts.dedup();

        let mut intervals = Vec::with_capacity(cuts.len().saturating_sub(1));
        for pair in cuts.windows(2) {
            #[allow(clippy::cast_possible_truncation)]
            let lo = pair[0] as u32;
            #[allow(clippy::cast_possible_truncation)]
            let hi = (pair[1] - 1) as u32;
            intervals.push(DecInterval { lo, hi });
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
    pub fn interval(&self, dec_id: usize) -> DecInterval {
        self.intervals[dec_id]
    }

    /// Returns a bitset of all DECs overlapping `[lo..=hi]`.
    pub fn bitset_for_bounds(&self, lo: u32, hi: u32) -> AtomBitSet {
        let mut bits = AtomBitSet::empty(self.intervals.len());
        let start = self.intervals.partition_point(|d| d.hi < lo);
        for (idx, dec) in self.intervals.iter().enumerate().skip(start) {
            if dec.lo > hi {
                break;
            }
            bits.set(idx);
        }
        bits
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

/// Factored `DEC × Policy-AP` reachability engine for high-scale IPv4 topologies
/// (especially unconstrained `* → *` all-destinations reachability).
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
    /// IPv4 evaluation (no stateful zones, VIPs, DNAT, PBR, Linux tc, or inline NFV).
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
    #[allow(clippy::too_many_lines)]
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

        // 1. Build snapshot-wide IPv4 DEC table.
        let dec_table = DecTable::from_dataplane(self.dataplane);

        // 2. Deduplicate and compile all referenced IPv4 ACLs into `fdd_arena`.
        let mut unique_acls: BTreeMap<usize, Vec<AclCacheEntry>> = BTreeMap::new();
        let mut acl_pred_ids: Vec<FddId> = Vec::new();
        let mut device_acl_pred_idx: FxHashMap<(String, String), usize> = FxHashMap::default();

        for (node_name, dev) in self.dataplane.snapshot().devices() {
            for (acl_name, acl) in &dev.model.ipv4_acls {
                let expanded = expand_object_groups_cow(&dev.model, acl);
                let bucket = unique_acls.entry(expanded.lines.len()).or_default();
                let pred_idx = if let Some((_, existing_idx)) =
                    bucket.iter().find(|(lines, _)| lines == &expanded.lines)
                {
                    *existing_idx
                } else {
                    let compiled = fdd_arena.compile_ipv4_acl(&expanded);
                    let idx = acl_pred_ids.len();
                    acl_pred_ids.push(compiled.permit);
                    bucket.push((expanded.lines.clone(), idx));
                    idx
                };
                device_acl_pred_idx.insert((node_name.clone(), acl_name.clone()), pred_idx);
            }
        }

        // 3. Build Policy-AP basis over `header_fdd` (already scoped to query!).
        let basis = PolicyApBasis::build(fdd_arena, header_fdd, &acl_pred_ids);
        let all_atoms = AtomBitSet::all(basis.atoms().len());
        let all_decs = AtomBitSet::all(dec_table.len());

        // 4. Propagate `(DecBitSet, AtomBitSet)` across the L3 forwarding graph.
        // Memoize already-explored DECs per `(node, vrf, ingress_iface, atoms)` so
        // symmetric ECMP reconvergence explores each downstream device at most once.
        let mut disp_pairs: BTreeMap<FlowDisposition, Vec<(AtomBitSet, AtomBitSet)>> =
            BTreeMap::new();
        let mut visited: BTreeSet<(String, String)> = BTreeSet::new();
        let mut seen_decs: FxHashMap<(String, String, Option<String>, AtomBitSet), AtomBitSet> =
            FxHashMap::default();

        self.propagate(
            &start_node,
            &start_vrf,
            start_iface.as_deref(),
            &all_decs,
            &all_atoms,
            0,
            &mut visited,
            &mut seen_decs,
            &dec_table,
            &basis,
            &device_acl_pred_idx,
            &mut disp_pairs,
        );

        // 5. Extract one exact concrete witness Flow per reached disposition.
        let mut extract_arena = basis.arena().clone();
        for (disp, pairs) in disp_pairs {
            'pair_loop: for (decs, atoms) in pairs {
                for dec_id in decs.iter_ones() {
                    let iv = dec_table.interval(dec_id);
                    let dec_fdd = extract_arena.encode_interval(
                        FddField::DstIp,
                        u128::from(iv.lo),
                        u128::from(iv.hi),
                    );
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

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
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
        dec_table: &DecTable,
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
                .and_then(|i| i.ingress_ipv4_acl.as_ref())
            && let Some(&pred_idx) = device_acl_pred_idx.get(&(node.to_owned(), acl_name.clone()))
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
                        basis,
                        device_acl_pred_idx,
                        disp_pairs,
                    );
                    if !egress_ok.is_empty() {
                        disp_pairs
                            .entry(FlowDisposition::DeliveredToSubnet)
                            .or_default()
                            .push((sub_decs, egress_ok));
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
                            arp_ip.is_none_or(|nh| {
                                self.dataplane
                                    .snapshot()
                                    .device(&edge.node2.node)
                                    .and_then(|d| d.model.interfaces.get(&edge.node2.interface))
                                    .is_some_and(|i| match nh {
                                        IpAddr::V4(v4) => {
                                            i.ipv4_addresses.iter().any(|a| a.addr() == v4)
                                        }
                                        IpAddr::V6(_) => false,
                                    })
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
        basis: &PolicyApBasis,
        device_acl_pred_idx: &FxHashMap<(String, String), usize>,
        disp_pairs: &mut BTreeMap<FlowDisposition, Vec<(AtomBitSet, AtomBitSet)>>,
    ) -> AtomBitSet {
        if let Some(acl_name) = self
            .dataplane
            .snapshot()
            .device(node)
            .and_then(|d| d.model.interfaces.get(egress_iface))
            .and_then(|i| i.egress_ipv4_acl.as_ref())
            && let Some(&pred_idx) = device_acl_pred_idx.get(&(node.to_owned(), acl_name.clone()))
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
    dec_table: &DecTable,
) -> (Vec<(FibAction, AtomBitSet)>, AtomBitSet) {
    let Some(fib) = dataplane.fibs().get(node).and_then(|m| m.get(vrf)) else {
        return (Vec::new(), active_decs.clone());
    };
    let mut grouped: BTreeMap<FibAction, AtomBitSet> = BTreeMap::new();
    let mut unmatched = AtomBitSet::empty(dec_table.len());
    for dec_id in active_decs.iter_ones() {
        let iv = dec_table.interval(dec_id);
        let probe = IpAddr::V4(Ipv4Addr::from_bits(iv.lo));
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
