//! Pure symbolic Policy Atomic Predicate basis ([`PolicyApBasis`]) and
//! branch-local incremental overlay refinement ([`BranchPredicateOverlay`]).
//!
//! Compiles arbitrary collections of [`FddId`] predicates into mutually disjoint
//! equivalence classes (atomic predicates) and supports `O(1)` bitset lifting
//! and witness extraction over Destination Equivalence Class (DEC) intervals.

use std::error::Error;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use crate::bitset::HybridBitSet;
use crate::fdd::{FddArena, FddId, FddLimitError};
use crate::header_space::FlowWitness;
use crate::ip_family::IpFamily;

/// Hard upper bound on Policy Atomic Predicates in Layer 2 before automatic fallback to Layer 1.
pub const MAX_POLICY_ATOMS: usize = 16_384;

/// Error returned when Layer 2 atomic-predicate basis construction or overlay refinement
/// exceeds its configured atom or FDD node budget, triggering transparent Layer 1 fallback.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApLimitError {
    /// Policy atomic predicate count exceeded `limit`.
    AtomLimitExceeded {
        /// Configured maximum number of policy atomic predicates.
        limit: usize,
        /// Attempted atom count that breached `limit`.
        attempted: usize,
    },
    /// Underlying [`FddArena`] exceeded its node budget.
    FddLimit(FddLimitError),
}

impl fmt::Display for ApLimitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AtomLimitExceeded { limit, attempted } => write!(
                f,
                "policy atomic predicate limit exceeded: attempted {attempted} atoms (limit {limit})"
            ),
            Self::FddLimit(err) => write!(f, "policy atomic predicate FDD limit exceeded: {err}"),
        }
    }
}

impl Error for ApLimitError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::AtomLimitExceeded { .. } => None,
            Self::FddLimit(err) => Some(err),
        }
    }
}

impl From<FddLimitError> for ApLimitError {
    fn from(err: FddLimitError) -> Self {
        Self::FddLimit(err)
    }
}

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

/// Builds a bitset covering the contiguous run of intervals starting at `start`
/// whose lower bound (`lo_of`) is `<= hi`.
#[doc(hidden)]
pub fn bitset_from_start<T, K: Ord>(
    intervals: &[T],
    start: usize,
    hi: &K,
    lo_of: impl Fn(&T) -> K,
) -> AtomBitSet {
    if start >= intervals.len() {
        return AtomBitSet::empty(intervals.len());
    }
    let count = intervals[start..].partition_point(|dec| &lo_of(dec) <= hi);
    if count == 0 {
        AtomBitSet::empty(intervals.len())
    } else {
        AtomBitSet::from_range(start, start + count - 1)
    }
}

/// Borrowed family-tagged slice of sorted, disjoint DEC intervals used by
/// [`PolicyApBasis`] and [`BranchPredicateOverlay`] for destination mask
/// precomputation and witness extraction.
#[doc(hidden)]
#[derive(Debug, Clone, Copy)]
pub enum DecSlice<'a> {
    /// Sorted IPv4 DEC intervals.
    V4(&'a [DecIntervalV4]),
    /// Sorted IPv6 DEC intervals.
    V6(&'a [DecIntervalV6]),
}

impl DecSlice<'_> {
    /// Number of elementary destination intervals in this slice.
    pub const fn len(self) -> usize {
        match self {
            Self::V4(s) => s.len(),
            Self::V6(s) => s.len(),
        }
    }

    /// Returns `true` when this slice has zero intervals.
    pub const fn is_empty(self) -> bool {
        self.len() == 0
    }

    /// Returns `true` for IPv6 DEC intervals.
    pub const fn is_ipv6(self) -> bool {
        matches!(self, Self::V6(_))
    }

    /// Returns a bitset of all DECs overlapping `[lo..=hi]`.
    pub fn bitset_for_bounds_u128(self, lo: u128, hi: u128) -> AtomBitSet {
        match self {
            Self::V4(intervals) => {
                if lo > u128::from(u32::MAX) {
                    return AtomBitSet::empty(intervals.len());
                }
                #[allow(clippy::cast_possible_truncation)]
                let lo32 = lo as u32;
                #[allow(clippy::cast_possible_truncation)]
                let hi32 = hi.min(u128::from(u32::MAX)) as u32;
                let start =
                    hier_config_simd::partition_point_u32_key_simd(intervals, lo32, |d| d.hi);
                bitset_from_start(intervals, start, &hi32, |d| d.lo)
            }
            Self::V6(intervals) => {
                let start = hier_config_simd::find_interval_u128_key_simd(intervals, lo, |d| d.hi);
                bitset_from_start(intervals, start, &hi, |d| d.lo)
            }
        }
    }

    /// Representative probe IP address for `dec_id` (its inclusive lower bound).
    pub const fn probe_addr(self, dec_id: usize) -> IpAddr {
        match self {
            Self::V4(s) => IpAddr::V4(Ipv4Addr::from_bits(s[dec_id].lo)),
            Self::V6(s) => IpAddr::V6(Ipv6Addr::from_bits(s[dec_id].lo)),
        }
    }

    /// Inclusive `(lo, hi)` bounds of `dec_id` widened to `u128`.
    pub fn bounds_u128(self, dec_id: usize) -> (u128, u128) {
        match self {
            Self::V4(s) => {
                let iv = s[dec_id];
                (u128::from(iv.lo), u128::from(iv.hi))
            }
            Self::V6(s) => {
                let iv = s[dec_id];
                (iv.lo, iv.hi)
            }
        }
    }
}

/// Disjoint Policy Atomic Predicate basis compiled over an [`FddArena`].
///
/// Every input predicate `P_i` is represented as an exact [`AtomBitSet`] over
/// mutually disjoint, non-empty atomic predicates `atoms[0..K]`.
///
/// When constructed with a FIB-only DEC slice, each atom also carries a
/// precomputed `atom_dst_mask[atom_id]` bitset over compatible DECs and a
/// pre-decoded non-`DstIp` [`FlowWitness`] template (for `DstIp`-independent atoms),
/// enabling `O(1)` witness extraction and empty cross-product pruning with zero
/// [`FddArena::clone`] calls.
#[derive(Debug, Clone)]
pub struct PolicyApBasis {
    arena: FddArena,
    atoms: Vec<FddId>,
    predicate_bitsets: Vec<AtomBitSet>,
    atom_dst_mask: Vec<AtomBitSet>,
    atom_non_dst_witness: Vec<Option<FlowWitness>>,
    all_atoms_dst_independent: bool,
}

impl PolicyApBasis {
    /// Builds a disjoint atomic predicate basis over `universe` from `predicates`
    /// without enforcing an atom cap (backward-compatible helper).
    ///
    /// # Panics
    /// Panics if `arena` exceeds its configured node budget.
    pub fn build(arena: FddArena, universe: FddId, predicates: &[FddId]) -> Self {
        Self::try_build_with_max_atoms(arena, universe, predicates, usize::MAX)
            .expect("unbounded PolicyApBasis::build failed")
    }

    /// Builds a disjoint atomic predicate basis over `universe` from `predicates`
    /// enforcing [`MAX_POLICY_ATOMS`] and any configured [`FddArena`] node budget.
    ///
    /// Uses single-pass split-tree bitset tracking with balanced divide-and-conquer
    /// merging, eliminating the redundant `O(|P| * |A|)` second pass.
    ///
    /// # Errors
    /// Returns [`ApLimitError::AtomLimitExceeded`] if the atom count exceeds
    /// [`MAX_POLICY_ATOMS`], or [`ApLimitError::FddLimit`] if `arena` hits its node cap.
    pub fn try_build(
        arena: FddArena,
        universe: FddId,
        predicates: &[FddId],
    ) -> Result<Self, ApLimitError> {
        Self::try_build_with_max_atoms(arena, universe, predicates, MAX_POLICY_ATOMS)
    }

    /// Fallible variant of [`Self::try_build`] with an explicit `max_atoms` cap
    /// (useful for testing automatic Layer 1 fallback under a small cap).
    ///
    /// # Errors
    /// Returns [`ApLimitError`] if the atom count exceeds `max_atoms` or `arena` hits
    /// its node budget.
    pub fn try_build_with_max_atoms(
        arena: FddArena,
        universe: FddId,
        predicates: &[FddId],
        max_atoms: usize,
    ) -> Result<Self, ApLimitError> {
        Self::try_build_with_dec_slice(arena, universe, predicates, None, max_atoms)
    }

    /// Builds a disjoint atomic predicate basis with optional DEC-mask and
    /// witness-template precomputation.
    ///
    /// # Errors
    /// Returns [`ApLimitError`] if the atom count exceeds `max_atoms` or `arena` hits
    /// its node budget.
    #[doc(hidden)]
    pub fn try_build_with_dec_slice(
        mut arena: FddArena,
        universe: FddId,
        predicates: &[FddId],
        dec_table: Option<DecSlice<'_>>,
        max_atoms: usize,
    ) -> Result<Self, ApLimitError> {
        arena.check_limit()?;
        let (atoms, predicate_bitsets) =
            build_basis_divide_and_conquer(&mut arena, universe, predicates, max_atoms)?;
        arena.check_limit()?;
        let (atom_dst_mask, atom_non_dst_witness) =
            precompute_atom_tables(&arena, &atoms, dec_table);
        let all_atoms_dst_independent =
            !atom_non_dst_witness.is_empty() && atom_non_dst_witness.iter().all(Option::is_some);
        Ok(Self {
            arena,
            atoms,
            predicate_bitsets,
            atom_dst_mask,
            atom_non_dst_witness,
            all_atoms_dst_independent,
        })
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

    /// Returns the number of compiled predicates in this basis.
    pub const fn predicate_count(&self) -> usize {
        self.predicate_bitsets.len()
    }

    /// Returns the precomputed per-atom compatible DEC bitmasks (empty if built without a DEC table).
    pub fn atom_dst_mask(&self) -> &[AtomBitSet] {
        &self.atom_dst_mask
    }

    /// Returns approximate heap bytes occupied by basis metadata (excluding [`Self::arena`]).
    #[must_use]
    pub fn metadata_byte_size(&self) -> usize {
        let atoms_bytes = self.atoms.capacity() * size_of::<FddId>();
        let pred_bytes: usize = self.predicate_bitsets.capacity() * size_of::<AtomBitSet>()
            + self
                .predicate_bitsets
                .iter()
                .map(AtomBitSet::heap_bytes)
                .sum::<usize>();
        let mask_bytes: usize = self.atom_dst_mask.capacity() * size_of::<AtomBitSet>()
            + self
                .atom_dst_mask
                .iter()
                .map(AtomBitSet::heap_bytes)
                .sum::<usize>();
        let witness_bytes = self.atom_non_dst_witness.capacity() * size_of::<Option<FlowWitness>>();
        atoms_bytes + pred_bytes + mask_bytes + witness_bytes
    }

    /// Prunes `atoms` to those whose precomputed destination mask intersects `decs`.
    #[doc(hidden)]
    pub fn prune_atoms_for_decs(&self, decs: &AtomBitSet, atoms: &AtomBitSet) -> AtomBitSet {
        if decs.is_empty() || atoms.is_empty() {
            return AtomBitSet::empty(self.atoms.len());
        }
        if self.all_atoms_dst_independent || self.atom_dst_mask.is_empty() {
            return atoms.clone();
        }
        let mut all_compatible = true;
        for atom_id in atoms.iter_ones() {
            if let Some(mask) = self.atom_dst_mask.get(atom_id)
                && !decs.intersects(mask)
            {
                all_compatible = false;
                break;
            }
        }
        if all_compatible {
            return atoms.clone();
        }
        let mut out = AtomBitSet::empty(self.atoms.len());
        for atom_id in atoms.iter_ones() {
            if self
                .atom_dst_mask
                .get(atom_id)
                .is_none_or(|mask| decs.intersects(mask))
            {
                out.set(atom_id);
            }
        }
        out
    }

    /// Extracts one concrete [`FlowWitness`] satisfying both `decs` and `atoms`.
    #[doc(hidden)]
    pub fn extract_witness(
        &self,
        dec_table: DecSlice<'_>,
        decs: &AtomBitSet,
        atoms: &AtomBitSet,
    ) -> Option<FlowWitness> {
        let is_v6 = dec_table.is_ipv6();
        for atom_id in atoms.iter_ones() {
            let compat = if let Some(mask) = self.atom_dst_mask.get(atom_id) {
                decs.and(mask)
            } else {
                decs.clone()
            };
            let Some(dec_id) = compat.first_one() else {
                continue;
            };
            if let Some(Some(mut template)) = self.atom_non_dst_witness.get(atom_id).copied() {
                template.flow.dst_ip = dec_table.probe_addr(dec_id);
                return Some(template);
            }
            let (lo, hi) = dec_table.bounds_u128(dec_id);
            if let Some((flow, meta)) =
                self.arena
                    .sat_flow_with_meta_in_dst_bounds(self.atoms[atom_id], is_v6, lo, hi)
            {
                return Some(FlowWitness { flow, meta });
            }
        }
        None
    }

    /// Restricts `base_basis` to packets matching `header_fdd` (copied from
    /// `src_arena`) for IP family `F`, returning `(restricted_basis, active_atoms, active_decs)`.
    ///
    /// # Errors
    /// Returns [`ApLimitError`] if FDD operations exceed the arena's node budget.
    #[doc(hidden)]
    pub fn restrict_to_query<F: IpFamily>(
        base_basis: &Arc<Self>,
        dec_table: DecSlice<'_>,
        src_arena: &FddArena,
        header_fdd: FddId,
    ) -> Result<(Arc<Self>, AtomBitSet, AtomBitSet), ApLimitError> {
        let num_atoms = base_basis.atoms.len();
        let all_atoms = AtomBitSet::all(num_atoms);
        let all_decs = AtomBitSet::all(dec_table.len());
        if header_fdd.is_true() {
            return Ok((Arc::clone(base_basis), all_atoms, all_decs));
        }

        let mut q_arena = base_basis.arena.clone();
        let family_fdd = F::encode_family_fdd(&mut q_arena);
        let copied = src_arena.copy_into(header_fdd, &mut q_arena)?;
        let scoped_query = q_arena.try_and(copied, family_fdd)?;
        if scoped_query.is_false() {
            return Ok((
                Arc::clone(base_basis),
                AtomBitSet::empty(num_atoms),
                AtomBitSet::empty(dec_table.len()),
            ));
        }
        if scoped_query == family_fdd {
            return Ok((Arc::clone(base_basis), all_atoms, all_decs));
        }

        let is_v6 = dec_table.is_ipv6();
        let dec_len = dec_table.len();
        let query_dst_indep = q_arena.is_dst_ip_independent(scoped_query, is_v6);
        let mut new_atoms = Vec::with_capacity(num_atoms);
        let mut new_masks = Vec::with_capacity(num_atoms);
        let mut new_templates = Vec::with_capacity(num_atoms);
        let mut active_atoms = AtomBitSet::empty(num_atoms);
        let mut active_decs = AtomBitSet::empty(dec_len);
        let mut any_changed = false;
        let mut all_active_dst_indep = true;

        for (idx, &base_atom) in base_basis.atoms.iter().enumerate() {
            let restricted = q_arena.try_and(base_atom, scoped_query)?;
            new_atoms.push(restricted);
            if restricted.is_false() {
                any_changed = true;
                new_masks.push(AtomBitSet::empty(dec_len));
                new_templates.push(None);
            } else if restricted == base_atom {
                active_atoms.set(idx);
                let mask = base_basis
                    .atom_dst_mask
                    .get(idx)
                    .cloned()
                    .unwrap_or_else(|| all_decs.clone());
                active_decs.union_with(&mask);
                let tmpl = base_basis.atom_non_dst_witness.get(idx).copied().flatten();
                if tmpl.is_none() {
                    all_active_dst_indep = false;
                }
                new_masks.push(mask);
                new_templates.push(tmpl);
            } else {
                any_changed = true;
                let dst_indep = (base_basis.all_atoms_dst_independent && query_dst_indep)
                    || q_arena.is_dst_ip_independent(restricted, is_v6);
                let mask = if dst_indep {
                    all_decs.clone()
                } else {
                    let mut m = AtomBitSet::empty(dec_len);
                    q_arena.for_each_dst_ip_interval(restricted, is_v6, |lo, hi| {
                        m.union_with(&dec_table.bitset_for_bounds_u128(lo, hi));
                    });
                    m
                };
                if !mask.is_empty() {
                    active_atoms.set(idx);
                    active_decs.union_with(&mask);
                }
                let template = if dst_indep {
                    q_arena
                        .sat_flow_with_meta(restricted)
                        .map(|(flow, meta)| FlowWitness { flow, meta })
                } else {
                    all_active_dst_indep = false;
                    None
                };
                new_masks.push(mask);
                new_templates.push(template);
            }
        }

        if !any_changed {
            return Ok((Arc::clone(base_basis), all_atoms, all_decs));
        }

        let restricted_basis = Arc::new(Self {
            arena: q_arena,
            atoms: new_atoms,
            predicate_bitsets: base_basis.predicate_bitsets.clone(),
            atom_dst_mask: new_masks,
            atom_non_dst_witness: new_templates,
            all_atoms_dst_independent: all_active_dst_indep && !active_atoms.is_empty(),
        });
        Ok((restricted_basis, active_atoms, active_decs))
    }
}

fn precompute_atom_tables(
    arena: &FddArena,
    atoms: &[FddId],
    dec_table: Option<DecSlice<'_>>,
) -> (Vec<AtomBitSet>, Vec<Option<FlowWitness>>) {
    let Some(dt) = dec_table else {
        return (Vec::new(), Vec::new());
    };
    let is_v6 = dt.is_ipv6();
    let dec_len = dt.len();
    let mut atom_dst_mask = Vec::with_capacity(atoms.len());
    let mut atom_non_dst_witness = Vec::with_capacity(atoms.len());
    for &atom in atoms {
        let mut mask = AtomBitSet::empty(dec_len);
        arena.for_each_dst_ip_interval(atom, is_v6, |lo, hi| {
            mask.union_with(&dt.bitset_for_bounds_u128(lo, hi));
        });
        atom_dst_mask.push(mask);
        let template = if arena.is_dst_ip_independent(atom, is_v6) {
            arena
                .sat_flow_with_meta(atom)
                .map(|(flow, meta)| FlowWitness { flow, meta })
        } else {
            None
        };
        atom_non_dst_witness.push(template);
    }
    (atom_dst_mask, atom_non_dst_witness)
}

#[allow(clippy::too_many_lines)]
fn build_basis_divide_and_conquer(
    arena: &mut FddArena,
    universe: FddId,
    predicates: &[FddId],
    max_atoms: usize,
) -> Result<(Vec<FddId>, Vec<AtomBitSet>), ApLimitError> {
    if universe.is_false() {
        return Ok((Vec::new(), vec![AtomBitSet::empty(0); predicates.len()]));
    }
    if predicates.is_empty() {
        if 1 > max_atoms {
            return Err(ApLimitError::AtomLimitExceeded {
                limit: max_atoms,
                attempted: 1,
            });
        }
        return Ok((vec![universe], Vec::new()));
    }
    if predicates.len() == 1 {
        let pred = predicates[0];
        if pred.is_false() {
            if 1 > max_atoms {
                return Err(ApLimitError::AtomLimitExceeded {
                    limit: max_atoms,
                    attempted: 1,
                });
            }
            return Ok((vec![universe], vec![AtomBitSet::empty(1)]));
        }
        if pred.is_true() {
            if 1 > max_atoms {
                return Err(ApLimitError::AtomLimitExceeded {
                    limit: max_atoms,
                    attempted: 1,
                });
            }
            let mut bits = AtomBitSet::empty(1);
            bits.set(0);
            return Ok((vec![universe], vec![bits]));
        }
        let inter = arena.try_and(universe, pred)?;
        if inter.is_false() {
            if 1 > max_atoms {
                return Err(ApLimitError::AtomLimitExceeded {
                    limit: max_atoms,
                    attempted: 1,
                });
            }
            return Ok((vec![universe], vec![AtomBitSet::empty(1)]));
        }
        if inter == universe {
            if 1 > max_atoms {
                return Err(ApLimitError::AtomLimitExceeded {
                    limit: max_atoms,
                    attempted: 1,
                });
            }
            let mut bits = AtomBitSet::empty(1);
            bits.set(0);
            return Ok((vec![universe], vec![bits]));
        }
        let rem = arena.try_diff(universe, pred)?;
        if rem.is_false() {
            if 1 > max_atoms {
                return Err(ApLimitError::AtomLimitExceeded {
                    limit: max_atoms,
                    attempted: 1,
                });
            }
            let mut bits = AtomBitSet::empty(1);
            bits.set(0);
            return Ok((vec![inter], vec![bits]));
        }
        if 2 > max_atoms {
            return Err(ApLimitError::AtomLimitExceeded {
                limit: max_atoms,
                attempted: 2,
            });
        }
        let mut bits = AtomBitSet::empty(2);
        bits.set(0);
        return Ok((vec![inter, rem], vec![bits]));
    }

    let mid = predicates.len() / 2;
    let (left_atoms, left_preds) =
        build_basis_divide_and_conquer(arena, universe, &predicates[..mid], max_atoms)?;
    let (right_atoms, right_preds) =
        build_basis_divide_and_conquer(arena, universe, &predicates[mid..], max_atoms)?;

    if left_atoms.len() == 1 && left_atoms[0] == universe {
        let num_right = right_atoms.len();
        let all_right = AtomBitSet::all(num_right);
        let mut out_preds = Vec::with_capacity(predicates.len());
        for lp in left_preds {
            if lp.is_empty() {
                out_preds.push(AtomBitSet::empty(num_right));
            } else {
                out_preds.push(all_right.clone());
            }
        }
        out_preds.extend(right_preds);
        return Ok((right_atoms, out_preds));
    }
    if right_atoms.len() == 1 && right_atoms[0] == universe {
        let num_left = left_atoms.len();
        let all_left = AtomBitSet::all(num_left);
        let mut out_preds = Vec::with_capacity(predicates.len());
        out_preds.extend(left_preds);
        for rp in right_preds {
            if rp.is_empty() {
                out_preds.push(AtomBitSet::empty(num_left));
            } else {
                out_preds.push(all_left.clone());
            }
        }
        return Ok((left_atoms, out_preds));
    }

    let mut merged_atoms: Vec<FddId> = Vec::with_capacity(
        left_atoms
            .len()
            .saturating_add(right_atoms.len())
            .min(max_atoms),
    );
    let mut left_to_merged: Vec<Vec<usize>> = vec![Vec::new(); left_atoms.len()];
    let mut right_to_merged: Vec<Vec<usize>> = vec![Vec::new(); right_atoms.len()];

    for (li, &la) in left_atoms.iter().enumerate() {
        for (ri, &ra) in right_atoms.iter().enumerate() {
            let inter = arena.try_and(la, ra)?;
            if !inter.is_false() {
                let new_idx = merged_atoms.len();
                if new_idx >= max_atoms {
                    return Err(ApLimitError::AtomLimitExceeded {
                        limit: max_atoms,
                        attempted: new_idx + 1,
                    });
                }
                merged_atoms.push(inter);
                left_to_merged[li].push(new_idx);
                right_to_merged[ri].push(new_idx);
                if inter == la {
                    break;
                }
            }
        }
    }

    let num_merged = merged_atoms.len();
    let mut out_preds = Vec::with_capacity(predicates.len());
    for lp in &left_preds {
        out_preds.push(lift_bitset(lp, &left_to_merged, num_merged));
    }
    for rp in &right_preds {
        out_preds.push(lift_bitset(rp, &right_to_merged, num_merged));
    }
    Ok((merged_atoms, out_preds))
}

/// Lifts a bitset from a coarse atom basis into a refined basis using `mapping`.
#[doc(hidden)]
pub fn lift_bitset(bits: &AtomBitSet, mapping: &[Vec<usize>], target_len: usize) -> AtomBitSet {
    let mut out = AtomBitSet::empty(target_len);
    for idx in bits.iter_ones() {
        if let Some(children) = mapping.get(idx) {
            for &child in children {
                out.set(child);
            }
        }
    }
    out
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
    /// encoded in `overlay_arena` (cloned from `base.arena()`), without enforcing an
    /// atom cap (backward-compatible helper).
    ///
    /// # Panics
    /// Panics if `overlay_arena` exceeds its configured node budget.
    pub fn refine(
        base: Arc<PolicyApBasis>,
        overlay_arena: FddArena,
        branch_predicates: &[FddId],
    ) -> Self {
        Self::try_refine_with_max_atoms(base, overlay_arena, branch_predicates, usize::MAX)
            .expect("unbounded BranchPredicateOverlay::refine failed")
    }

    /// Creates a branch-local refinement overlay atop `base` for `branch_predicates`
    /// enforcing [`MAX_POLICY_ATOMS`] and any configured [`FddArena`] node budget.
    ///
    /// # Errors
    /// Returns [`ApLimitError`] if refined atom count exceeds [`MAX_POLICY_ATOMS`] or
    /// `overlay_arena` exceeds its node budget.
    pub fn try_refine(
        base: Arc<PolicyApBasis>,
        overlay_arena: FddArena,
        branch_predicates: &[FddId],
    ) -> Result<Self, ApLimitError> {
        Self::try_refine_with_max_atoms(base, overlay_arena, branch_predicates, MAX_POLICY_ATOMS)
    }

    /// Fallible variant of [`Self::try_refine`] with an explicit `max_atoms` cap.
    ///
    /// # Errors
    /// Returns [`ApLimitError`] if refined atom count exceeds `max_atoms` or
    /// `overlay_arena` exceeds its node budget.
    pub fn try_refine_with_max_atoms(
        base: Arc<PolicyApBasis>,
        mut overlay_arena: FddArena,
        branch_predicates: &[FddId],
        max_atoms: usize,
    ) -> Result<Self, ApLimitError> {
        overlay_arena.check_limit()?;
        if base.atoms.len() > max_atoms {
            return Err(ApLimitError::AtomLimitExceeded {
                limit: max_atoms,
                attempted: base.atoms.len(),
            });
        }
        if branch_predicates.is_empty() {
            let refined_atoms = base.atoms.clone();
            let base_to_refined = (0..refined_atoms.len()).map(|i| vec![i]).collect();
            return Ok(Self {
                base,
                overlay_arena,
                refined_atoms,
                base_to_refined,
                new_predicate_bitsets: Vec::new(),
            });
        }

        let (branch_atoms, branch_pred_bits) = build_basis_divide_and_conquer(
            &mut overlay_arena,
            FddId::TRUE,
            branch_predicates,
            max_atoms,
        )?;

        let mut refined_atoms: Vec<FddId> =
            Vec::with_capacity(base.atoms.len().saturating_mul(2).min(max_atoms));
        let mut base_to_refined: Vec<Vec<usize>> = vec![Vec::new(); base.atoms.len()];
        let mut branch_to_refined: Vec<Vec<usize>> = vec![Vec::new(); branch_atoms.len()];

        for (base_idx, &base_atom) in base.atoms.iter().enumerate() {
            for (bi, &b_atom) in branch_atoms.iter().enumerate() {
                let inter = overlay_arena.try_and(base_atom, b_atom)?;
                if !inter.is_false() {
                    let new_idx = refined_atoms.len();
                    if new_idx >= max_atoms {
                        return Err(ApLimitError::AtomLimitExceeded {
                            limit: max_atoms,
                            attempted: new_idx + 1,
                        });
                    }
                    refined_atoms.push(inter);
                    base_to_refined[base_idx].push(new_idx);
                    branch_to_refined[bi].push(new_idx);
                    if inter == base_atom {
                        break;
                    }
                }
            }
        }
        overlay_arena.check_limit()?;

        let num_refined = refined_atoms.len();
        let new_predicate_bitsets = branch_pred_bits
            .iter()
            .map(|bits| lift_bitset(bits, &branch_to_refined, num_refined))
            .collect();

        Ok(Self {
            base,
            overlay_arena,
            refined_atoms,
            base_to_refined,
            new_predicate_bitsets,
        })
    }

    /// Lifts an unmodified base-basis [`AtomBitSet`] into this branch's refined atom space.
    pub fn lift_base_bitset(&self, base_bits: &AtomBitSet) -> AtomBitSet {
        lift_bitset(base_bits, &self.base_to_refined, self.refined_atoms.len())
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

    /// Materializes this overlay into a standalone refined [`PolicyApBasis`] and
    /// its `base_to_refined` atom index mapping.
    #[doc(hidden)]
    pub fn into_refined_basis(
        self,
        dec_table: Option<DecSlice<'_>>,
    ) -> (PolicyApBasis, Vec<Vec<usize>>) {
        let num_refined = self.refined_atoms.len();
        let mut predicate_bitsets = Vec::with_capacity(
            self.base.predicate_bitsets.len() + self.new_predicate_bitsets.len(),
        );
        for base_bits in &self.base.predicate_bitsets {
            predicate_bitsets.push(lift_bitset(base_bits, &self.base_to_refined, num_refined));
        }
        predicate_bitsets.extend(self.new_predicate_bitsets);

        let (atom_dst_mask, atom_non_dst_witness) = if let Some(dt) = dec_table {
            let is_v6 = dt.is_ipv6();
            let dec_len = dt.len();
            let mut masks = vec![AtomBitSet::empty(dec_len); num_refined];
            let mut templates: Vec<Option<FlowWitness>> = vec![None; num_refined];
            for (base_idx, children) in self.base_to_refined.iter().enumerate() {
                if children.len() == 1
                    && let Some(base_mask) = self.base.atom_dst_mask.get(base_idx)
                {
                    let child_idx = children[0];
                    masks[child_idx] = base_mask.clone();
                    templates[child_idx] = self
                        .base
                        .atom_non_dst_witness
                        .get(base_idx)
                        .copied()
                        .flatten();
                } else {
                    for &child_idx in children {
                        let atom = self.refined_atoms[child_idx];
                        let mut mask = AtomBitSet::empty(dec_len);
                        self.overlay_arena
                            .for_each_dst_ip_interval(atom, is_v6, |lo, hi| {
                                mask.union_with(&dt.bitset_for_bounds_u128(lo, hi));
                            });
                        masks[child_idx] = mask;
                        templates[child_idx] =
                            if self.overlay_arena.is_dst_ip_independent(atom, is_v6) {
                                self.overlay_arena
                                    .sat_flow_with_meta(atom)
                                    .map(|(flow, meta)| FlowWitness { flow, meta })
                            } else {
                                None
                            };
                    }
                }
            }
            (masks, templates)
        } else {
            (Vec::new(), Vec::new())
        };

        let all_atoms_dst_independent =
            !atom_non_dst_witness.is_empty() && atom_non_dst_witness.iter().all(Option::is_some);
        let basis = PolicyApBasis {
            arena: self.overlay_arena,
            atoms: self.refined_atoms,
            predicate_bitsets,
            atom_dst_mask,
            atom_non_dst_witness,
            all_atoms_dst_independent,
        };
        (basis, self.base_to_refined)
    }
}
