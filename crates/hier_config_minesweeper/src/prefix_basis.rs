//! Domain 1: Sparse 2D `(AddrInterval × LenMask)` Prefix & Next-Hop Equivalence Basis
//! (IPv4 & IPv6) with zero-allocation [`HybridBitSet`] signature deduplication and
//! logarithmic [`BddArena`] encoding.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use hier_config_ir::{
    IpAccessList, IpPrefix, Ipv4Prefix, Ipv6AccessList, Ipv6Prefix, NeutralConfig, PrefixList,
    RoutePolicyStatement, acl_matches_route_prefix, ipv6_acl_matches_route_prefix,
    prefix_list_matches,
};
use rustc_hash::FxHashMap;

use hier_config_symbolic::bdd::{BddArena, BddId, BddLimitError, BddVar};
use hier_config_symbolic::bitset::HybridBitSet;
use hier_config_symbolic::ip_family::{IpFamily, Ipv4, Ipv6};

use super::{BgpRouteConstraints, PolicyRefs, PrefixSpaceConstraint};

/// Dense identifier for a prefix equivalence class inside [`PrefixSpaceBasis`].
#[allow(dead_code)] // Wired into transfer_bdd.rs / mod.rs in Phase 5.
pub(crate) type PrefixClassId = u32;

/// Controls which IP address families are explored when `input.prefixes` is empty.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
#[allow(dead_code)] // Wired into transfer_bdd.rs / mod.rs in Phase 5.
pub(crate) enum AddressFamilyScope {
    /// Always include IPv4 (`0.0.0.0/0`), and automatically include IPv6 (`::/0`)
    /// whenever any referenced prefix-list, IPv6 ACL, output constraint, or
    /// `set_next_hop` references IPv6.
    #[default]
    Auto,
    /// Restrict unconstrained exploration to IPv4 only.
    Ipv4Only,
    /// Restrict unconstrained exploration to IPv6 only.
    Ipv6Only,
    /// Always explore both IPv4 (`0.0.0.0/0`) and IPv6 (`::/0`).
    DualStack,
}

/// Bitmask of prefix-length cut points in `0..=128` (`u128` for `0..=127` + `bit128`).
///
/// Each set bit `k` starts a new elementary length interval `[k..next_cut - 1]`.
/// Testing a single representative length per elementary interval avoids scanning
/// all `129` IPv6 prefix lengths per address interval (`15x–40x` fewer candidates).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct LengthCutMask {
    low: u128,
    bit128: bool,
}

impl LengthCutMask {
    const fn new() -> Self {
        Self {
            low: 1, // Cut point 0 is always present.
            bit128: false,
        }
    }

    const fn insert(&mut self, len: u8) {
        if len < 128 {
            self.low |= 1u128 << len;
        } else if len == 128 {
            self.bit128 = true;
        }
    }

    const fn add_range(&mut self, lo: u8, hi: u8, max_bits: u8) {
        if lo > hi || lo > max_bits {
            return;
        }
        self.insert(lo);
        let clamped_hi = if hi > max_bits { max_bits } else { hi };
        if clamped_hi < max_bits {
            self.insert(clamped_hi + 1);
        }
    }

    fn intervals(self, max_bits: u8) -> Vec<(u8, u8)> {
        let mut cuts =
            Vec::with_capacity(self.low.count_ones() as usize + usize::from(self.bit128));
        let mut rem = self.low;
        while rem != 0 {
            #[allow(clippy::cast_possible_truncation)]
            let bit = rem.trailing_zeros() as u8;
            rem &= rem - 1;
            if bit <= max_bits {
                cuts.push(bit);
            } else {
                break;
            }
        }
        if self.bit128 && max_bits == 128 {
            cuts.push(128);
        }
        if cuts.is_empty() {
            return vec![(0, max_bits)];
        }
        let mut out = Vec::with_capacity(cuts.len());
        for (idx, &lo) in cuts.iter().enumerate() {
            let hi = cuts.get(idx + 1).map_or(max_bits, |&next| next - 1);
            if lo <= hi {
                out.push((lo, hi));
            }
        }
        out
    }
}

/// Complete prefix-space equivalence partition produced by [`build_prefix_basis`].
#[derive(Debug, Clone)]
#[allow(dead_code)] // Wired into transfer_bdd.rs / mod.rs in Phase 5.
pub(crate) struct PrefixSpaceBasis {
    /// Representative concrete [`IpPrefix`] for each `PrefixClassId` (`0..classes.len()`).
    pub(crate) classes: Vec<IpPrefix>,
    /// Ordered prefix-list names corresponding to signature bits `0..prefix_list_names.len()`.
    pub(crate) prefix_list_names: Vec<String>,
    /// Ordered ACL names corresponding to signature bits
    /// `prefix_list_names.len()..prefix_list_names.len() + acl_names.len()`.
    pub(crate) acl_names: Vec<String>,
    /// Whether bit `prefix_list_names.len() + acl_names.len()` records `output.prefixes` match.
    pub(crate) has_output_bit: bool,
    /// Zero-allocation [`HybridBitSet`] predicate signature for each `PrefixClassId`.
    pub(crate) class_signatures: Vec<HybridBitSet>,
}

#[allow(dead_code)] // Wired into transfer_bdd.rs / mod.rs in Phase 5.
impl PrefixSpaceBasis {
    /// Number of realized prefix equivalence classes.
    #[must_use]
    pub(crate) const fn len(&self) -> usize {
        self.classes.len()
    }

    /// Returns `true` if no prefix class satisfies the input constraints.
    #[must_use]
    pub(crate) const fn is_empty(&self) -> bool {
        self.classes.is_empty()
    }

    /// Returns `true` if `class_id` matches the named prefix list (O(1) cached lookup).
    #[must_use]
    pub(crate) fn class_matches_prefix_list(&self, class_id: PrefixClassId, name: &str) -> bool {
        let Some(sig) = self.class_signatures.get(class_id as usize) else {
            return false;
        };
        self.prefix_list_names
            .binary_search_by(|n| n.as_str().cmp(name))
            .is_ok_and(|idx| sig.contains(idx))
    }

    /// Returns `true` if `class_id` matches the named ACL (O(1) cached lookup).
    #[must_use]
    pub(crate) fn class_matches_acl(&self, class_id: PrefixClassId, name: &str) -> bool {
        let Some(sig) = self.class_signatures.get(class_id as usize) else {
            return false;
        };
        let base = self.prefix_list_names.len();
        self.acl_names
            .binary_search_by(|n| n.as_str().cmp(name))
            .is_ok_and(|idx| sig.contains(base + idx))
    }

    /// Returns `true` if `class_id` matches `output.prefixes` (or `true` when unconstrained).
    #[must_use]
    pub(crate) fn class_matches_output(&self, class_id: PrefixClassId) -> bool {
        if !self.has_output_bit {
            return true;
        }
        let bit = self.prefix_list_names.len() + self.acl_names.len();
        self.class_signatures
            .get(class_id as usize)
            .is_some_and(|sig| sig.contains(bit))
    }

    /// Allocates logarithmic [`BddVar`] encoding (`ceil(log2(P))` variables) starting
    /// at `var_base` inside `arena`.
    pub(crate) const fn encode_in_bdd(&self, var_base: BddVar) -> PrefixBddEncoding {
        let num_vars = bits_for_domain(self.classes.len());
        PrefixBddEncoding {
            var_base,
            num_vars,
            num_classes: self.classes.len(),
        }
    }
}

/// Logarithmic [`BddArena`] encoding for [`PrefixClassId`] values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)] // Wired into transfer_bdd.rs / mod.rs in Phase 5.
pub(crate) struct PrefixBddEncoding {
    pub(crate) var_base: BddVar,
    pub(crate) num_vars: u8,
    pub(crate) num_classes: usize,
}

#[allow(dead_code)] // Wired into transfer_bdd.rs / mod.rs in Phase 5.
impl PrefixBddEncoding {
    /// Returns the first [`BddVar`] immediately after this encoding's variable block.
    #[must_use]
    pub(crate) const fn next_var(self) -> BddVar {
        self.var_base.saturating_add(self.num_vars as BddVar)
    }

    /// Encodes a single `class_id` as a conjunction of `num_vars` literals.
    ///
    /// # Errors
    /// Returns [`BddLimitError`] if `arena` exceeds its node budget.
    pub(crate) fn encode_class(
        self,
        arena: &mut BddArena,
        class_id: PrefixClassId,
    ) -> Result<BddId, BddLimitError> {
        if (class_id as usize) >= self.num_classes {
            return Ok(BddId::FALSE);
        }
        encode_ordinal(arena, self.var_base, self.num_vars, class_id)
    }

    /// Encodes the valid domain `0..num_classes` (eliminating unused power-of-two codes).
    ///
    /// # Errors
    /// Returns [`BddLimitError`] if `arena` exceeds its node budget.
    pub(crate) fn valid_domain_bdd(self, arena: &mut BddArena) -> Result<BddId, BddLimitError> {
        encode_valid_domain(arena, self.var_base, self.num_vars, self.num_classes)
    }

    /// Encodes the set of all `class_id` values for which `pred(class_id)` is `true`.
    ///
    /// # Errors
    /// Returns [`BddLimitError`] if `arena` exceeds its node budget.
    pub(crate) fn encode_predicate(
        self,
        arena: &mut BddArena,
        mut pred: impl FnMut(PrefixClassId) -> bool,
    ) -> Result<BddId, BddLimitError> {
        let mut acc = BddId::FALSE;
        for idx in 0..self.num_classes {
            let Ok(cid) = PrefixClassId::try_from(idx) else {
                break;
            };
            if pred(cid) {
                let cube = self.encode_class(arena, cid)?;
                acc = arena.or(acc, cube)?;
            }
        }
        Ok(acc)
    }

    /// Compiles a statement's prefix-list, negated prefix-list, and ACL predicates into a
    /// canonical [`BddId`] using the precomputed signatures in `basis`.
    ///
    /// # Errors
    /// Returns [`BddLimitError`] if `arena` exceeds its node budget.
    pub(crate) fn encode_stmt_prefix_match(
        self,
        arena: &mut BddArena,
        basis: &PrefixSpaceBasis,
        stmt: &RoutePolicyStatement,
    ) -> Result<BddId, BddLimitError> {
        if stmt.match_prefix_lists.is_empty()
            && stmt.match_not_prefix_lists.is_empty()
            && stmt.match_acls.is_empty()
        {
            return self.valid_domain_bdd(arena);
        }
        self.encode_predicate(arena, |cid| {
            let pl_ok = stmt.match_prefix_lists.is_empty()
                || stmt
                    .match_prefix_lists
                    .iter()
                    .any(|name| basis.class_matches_prefix_list(cid, name));
            if !pl_ok {
                return false;
            }
            if stmt
                .match_not_prefix_lists
                .iter()
                .any(|name| basis.class_matches_prefix_list(cid, name))
            {
                return false;
            }
            stmt.match_acls.is_empty()
                || stmt.match_acls.iter().any(|name| {
                    basis.class_matches_acl(cid, name) || basis.class_matches_prefix_list(cid, name)
                })
        })
    }

    /// Decodes a concrete [`PrefixClassId`] from a BDD variable assignment.
    #[must_use]
    pub(crate) fn decode_class(self, assignment: impl Fn(BddVar) -> bool) -> Option<PrefixClassId> {
        if self.num_classes == 0 {
            return None;
        }
        let ord = decode_ordinal(self.var_base, self.num_vars, assignment);
        ((ord as usize) < self.num_classes).then_some(ord)
    }

    /// Decodes a concrete representative [`IpPrefix`] from a BDD variable assignment.
    #[must_use]
    pub(crate) fn decode_prefix(
        self,
        basis: &PrefixSpaceBasis,
        assignment: impl Fn(BddVar) -> bool,
    ) -> Option<IpPrefix> {
        let cid = self.decode_class(assignment)?;
        basis.classes.get(cid as usize).copied()
    }
}

/// Returns `true` if any referenced prefix-list, IPv6 ACL, output prefix constraint,
/// or `extra_next_hops` literal references IPv6.
pub(crate) fn has_ipv6_references(
    config: &NeutralConfig,
    refs: &PolicyRefs,
    output: Option<&BgpRouteConstraints>,
    extra_next_hops: &[IpAddr],
) -> bool {
    if output.is_some_and(|o| {
        o.prefixes
            .iter()
            .any(|c| matches!(c.prefix, IpPrefix::V6(_)))
    }) {
        return true;
    }
    if extra_next_hops.iter().any(IpAddr::is_ipv6) {
        return true;
    }
    if refs.prefix_lists.iter().any(|name| {
        config.policy.prefix_lists.get(name).is_some_and(|pl| {
            pl.entries
                .iter()
                .any(|entry| matches!(entry.prefix, IpPrefix::V6(_)))
        })
    }) {
        return true;
    }
    if let Some(v6_acls) = config.ipv6_acls()
        && refs.acls.iter().any(|name| v6_acls.contains_key(name))
    {
        return true;
    }
    false
}

/// Builds the full sparse 2D [`PrefixSpaceBasis`] for `refs`, `input`, and `output`.
pub(crate) fn build_prefix_basis(
    config: &NeutralConfig,
    refs: &PolicyRefs,
    input: &BgpRouteConstraints,
    output: Option<&BgpRouteConstraints>,
    scope: AddressFamilyScope,
    extra_next_hops: &[IpAddr],
) -> PrefixSpaceBasis {
    let effective_input_prefixes: Vec<PrefixSpaceConstraint> = if input.prefixes.is_empty() {
        match scope {
            AddressFamilyScope::Auto => {
                if has_ipv6_references(config, refs, output, extra_next_hops) {
                    vec![
                        PrefixSpaceConstraint::any_v4(),
                        PrefixSpaceConstraint::any_v6(),
                    ]
                } else {
                    vec![PrefixSpaceConstraint::any_v4()]
                }
            }
            AddressFamilyScope::Ipv4Only => vec![PrefixSpaceConstraint::any_v4()],
            AddressFamilyScope::Ipv6Only => vec![PrefixSpaceConstraint::any_v6()],
            AddressFamilyScope::DualStack => vec![
                PrefixSpaceConstraint::any_v4(),
                PrefixSpaceConstraint::any_v6(),
            ],
        }
    } else {
        input.prefixes.clone()
    };

    let has_v4 = effective_input_prefixes
        .iter()
        .any(|c| matches!(c.prefix, IpPrefix::V4(_)));
    let has_v6 = effective_input_prefixes
        .iter()
        .any(|c| matches!(c.prefix, IpPrefix::V6(_)));

    let mut raw_candidates = Vec::new();
    if has_v4 {
        raw_candidates.extend(atomic_prefixes_for_family::<Ipv4>(
            config,
            refs,
            &effective_input_prefixes,
            output,
        ));
    }
    if has_v6 {
        raw_candidates.extend(atomic_prefixes_for_family::<Ipv6>(
            config,
            refs,
            &effective_input_prefixes,
            output,
        ));
    }

    dedup_prefixes_by_signature(config, refs, output, raw_candidates)
}

/// Collects deduplicated representative [`IpPrefix`]es for all realized equivalence classes.
pub(crate) fn collect_atomic_prefixes(
    config: &NeutralConfig,
    refs: &PolicyRefs,
    input: &BgpRouteConstraints,
    output: Option<&BgpRouteConstraints>,
) -> Vec<IpPrefix> {
    build_prefix_basis(config, refs, input, output, AddressFamilyScope::Auto, &[]).classes
}

const fn align_interval_u128(lo: u128, max_bits: u8, len: u8) -> Option<u128> {
    if len == 0 {
        return if lo == 0 { Some(0) } else { None };
    }
    let step = 1u128 << (max_bits - len);
    let rem = lo % step;
    if rem == 0 {
        Some(lo)
    } else {
        lo.checked_add(step - rem)
    }
}

const fn prefix_mask_u128<F: IpFamily>(len: u8) -> u128 {
    if len == 0 {
        0
    } else if F::IS_V6 {
        !0u128 << (128 - len)
    } else {
        (!0u32 << (32 - len)) as u128
    }
}

fn add_acl_mask_len_cuts<F: IpFamily>(dst_mask: F::IrPrefix, cuts: &mut LengthCutMask) {
    let (dp_lo, dp_hi) =
        F::prefix_bounds_u128(F::ir_prefix_to_bits(dst_mask), F::ir_prefix_len(dst_mask));
    let mut min_match: Option<u8> = None;
    let mut max_match: Option<u8> = None;
    for len in 0..=F::BITS {
        let mask = prefix_mask_u128::<F>(len);
        if dp_lo <= mask && mask <= dp_hi {
            if min_match.is_none() {
                min_match = Some(len);
            }
            max_match = Some(len);
        }
    }
    if let (Some(lo), Some(hi)) = (min_match, max_match) {
        cuts.add_range(lo, hi, F::BITS);
    }
}

fn build_ip_prefix<F: IpFamily>(aligned: u128, len: u8) -> Option<IpPrefix> {
    if F::IS_V6 {
        Ipv6Prefix::new(Ipv6Addr::from_bits(aligned), len)
            .ok()
            .map(IpPrefix::V6)
    } else {
        u32::try_from(aligned)
            .ok()
            .and_then(|bits| Ipv4Prefix::new(Ipv4Addr::from_bits(bits), len).ok())
            .map(IpPrefix::V4)
    }
}

fn collect_acl_cuts<F: IpFamily>(
    config: &NeutralConfig,
    refs: &PolicyRefs,
    starts: &mut BTreeSet<u128>,
    len_cuts: &mut LengthCutMask,
    family_max: u128,
) {
    let mut add_addr = |p: F::IrPrefix| {
        let (lo, hi) = F::prefix_bounds_u128(F::ir_prefix_to_bits(p), F::ir_prefix_len(p));
        starts.insert(lo);
        if hi < family_max {
            starts.insert(hi + 1);
        }
    };
    if F::IS_V6 {
        for line in refs
            .acls
            .iter()
            .filter_map(|n| config.ipv6_acls().and_then(|m| m.get(n)))
            .flat_map(|acl| &acl.lines)
        {
            if let Some(sp) = line.src_prefix
                && let Some(p) = F::unwrap_ir_ip_prefix(IpPrefix::V6(sp))
            {
                add_addr(p);
            }
            if let Some(dp) = line.dst_prefix
                && let Some(p) = F::unwrap_ir_ip_prefix(IpPrefix::V6(dp))
            {
                add_acl_mask_len_cuts::<F>(p, len_cuts);
            }
        }
    } else {
        for line in refs
            .acls
            .iter()
            .filter_map(|n| config.ipv4_acls().and_then(|m| m.get(n)))
            .flat_map(|acl| &acl.lines)
        {
            if let Some(sp) = line.src_prefix
                && let Some(p) = F::unwrap_ir_ip_prefix(IpPrefix::V4(sp))
            {
                add_addr(p);
            }
            if let Some(dp) = line.dst_prefix
                && let Some(p) = F::unwrap_ir_ip_prefix(IpPrefix::V4(dp))
            {
                add_acl_mask_len_cuts::<F>(p, len_cuts);
            }
        }
    }
}

fn pick_interval_representative<F: IpFamily>(
    lo: u128,
    hi: u128,
    len_lo: u8,
    len_hi: u8,
) -> Option<IpPrefix> {
    // Prefer `len_lo` for cleaner witnesses (e.g. `0.0.0.0/0`, `10.0.0.0/8`),
    // falling back to `len_hi` which has the finest alignment step in `[len_lo..=len_hi]`.
    if let Some(aligned) = align_interval_u128(lo, F::BITS, len_lo)
        && aligned <= hi
    {
        return build_ip_prefix::<F>(aligned, len_lo);
    }
    if len_hi != len_lo
        && let Some(aligned) = align_interval_u128(lo, F::BITS, len_hi)
        && aligned <= hi
    {
        return build_ip_prefix::<F>(aligned, len_hi);
    }
    None
}

fn atomic_prefixes_for_family<F: IpFamily>(
    config: &NeutralConfig,
    refs: &PolicyRefs,
    input_prefixes: &[PrefixSpaceConstraint],
    output: Option<&BgpRouteConstraints>,
) -> Vec<IpPrefix> {
    let family_max = if F::IS_V6 {
        u128::MAX
    } else {
        u128::from(u32::MAX)
    };
    let mut starts: BTreeSet<u128> = BTreeSet::from([0u128]);
    let mut len_cuts = LengthCutMask::new();

    for c in input_prefixes
        .iter()
        .chain(output.into_iter().flat_map(|o| &o.prefixes))
    {
        if let Some(p) = F::unwrap_ir_ip_prefix(c.prefix) {
            let (lo, hi) = F::prefix_bounds_u128(F::ir_prefix_to_bits(p), F::ir_prefix_len(p));
            starts.insert(lo);
            if hi < family_max {
                starts.insert(hi + 1);
            }
            len_cuts.insert(F::ir_prefix_len(p));
            if let Some((l_lo, l_hi)) = c.effective_len_range() {
                len_cuts.add_range(l_lo, l_hi, F::BITS);
            }
        }
    }

    for entry in refs
        .prefix_lists
        .iter()
        .filter_map(|n| config.policy.prefix_lists.get(n))
        .flat_map(|pl| &pl.entries)
    {
        if let Some(p) = F::unwrap_ir_ip_prefix(entry.prefix) {
            let (lo, hi) = F::prefix_bounds_u128(F::ir_prefix_to_bits(p), F::ir_prefix_len(p));
            starts.insert(lo);
            if hi < family_max {
                starts.insert(hi + 1);
            }
            let base_len = F::ir_prefix_len(p);
            len_cuts.insert(base_len);
            let (l_lo, l_hi) = match (entry.min_prefix_len, entry.max_prefix_len) {
                (None, None) => (base_len, base_len),
                (Some(ge), None) => (ge.max(base_len), F::BITS),
                (None, Some(le)) => (base_len, le.min(F::BITS)),
                (Some(ge), Some(le)) => (ge.max(base_len), le.min(F::BITS)),
            };
            len_cuts.add_range(l_lo, l_hi, F::BITS);
        }
    }

    collect_acl_cuts::<F>(config, refs, &mut starts, &mut len_cuts, family_max);

    let pts: Vec<u128> = starts.into_iter().collect();
    let len_intervals = len_cuts.intervals(F::BITS);
    let mut result = Vec::with_capacity(pts.len().saturating_mul(len_intervals.len()));

    for (idx, &lo) in pts.iter().enumerate() {
        let hi = pts.get(idx + 1).map_or(family_max, |&next| next - 1);
        for &(len_lo, len_hi) in &len_intervals {
            if let Some(pfx) = pick_interval_representative::<F>(lo, hi, len_lo, len_hi)
                && input_prefixes.iter().any(|c| c.matches(pfx))
            {
                result.push(pfx);
            }
        }
    }
    result
}

fn dedup_prefixes_by_signature(
    config: &NeutralConfig,
    refs: &PolicyRefs,
    output: Option<&BgpRouteConstraints>,
    candidates: Vec<IpPrefix>,
) -> PrefixSpaceBasis {
    // `BTreeSet` iteration is sorted, enabling `binary_search` lookups on `PrefixSpaceBasis`.
    let prefix_list_names: Vec<String> = refs.prefix_lists.iter().cloned().collect();
    let acl_names: Vec<String> = refs.acls.iter().cloned().collect();
    let has_output_bit = output.is_some_and(|o| !o.prefixes.is_empty());
    let pl_len = prefix_list_names.len();
    let acl_len = acl_names.len();
    let total_bits = pl_len + acl_len + usize::from(has_output_bit);

    let mut seen: FxHashMap<HybridBitSet, PrefixClassId> = FxHashMap::default();
    let mut classes = Vec::new();
    let mut class_signatures = Vec::new();

    for cand in candidates {
        let mut sig = HybridBitSet::empty(total_bits);
        for (idx, name) in prefix_list_names.iter().enumerate() {
            if config
                .policy
                .prefix_lists
                .get(name)
                .is_some_and(|pl| prefix_list_matches(pl, cand))
            {
                sig.set(idx);
            }
        }
        for (idx, name) in acl_names.iter().enumerate() {
            let matched = if let Some(acl) = config.ipv4_acls().and_then(|m| m.get(name))
                && matches!(cand, IpPrefix::V4(_))
            {
                acl_matches_route_prefix(acl, cand)
            } else if let Some(acl6) = config.ipv6_acls().and_then(|m| m.get(name))
                && matches!(cand, IpPrefix::V6(_))
            {
                ipv6_acl_matches_route_prefix(acl6, cand)
            } else if let Some(pl) = config.policy.prefix_lists.get(name) {
                prefix_list_matches(pl, cand)
            } else {
                false
            };
            if matched {
                sig.set(pl_len + idx);
            }
        }
        if has_output_bit
            && let Some(out) = output
            && out.prefixes.iter().any(|c| c.matches(cand))
        {
            sig.set(pl_len + acl_len);
        }

        if let std::collections::hash_map::Entry::Vacant(slot) = seen.entry(sig.clone())
            && let Ok(cid) = PrefixClassId::try_from(classes.len())
        {
            slot.insert(cid);
            classes.push(cand);
            class_signatures.push(sig);
        }
    }

    PrefixSpaceBasis {
        classes,
        prefix_list_names,
        acl_names,
        has_output_bit,
        class_signatures,
    }
}

pub(crate) fn prefix_predicates_match(
    stmt: &RoutePolicyStatement,
    prefix: IpPrefix,
    prefix_lists: &hier_config_ir::CatalogMap<PrefixList>,
    ipv4_acls: &hier_config_ir::CatalogMap<IpAccessList>,
    ipv6_acls: &hier_config_ir::CatalogMap<Ipv6AccessList>,
) -> bool {
    if !stmt.match_prefix_lists.is_empty()
        && !stmt.match_prefix_lists.iter().any(|name| {
            prefix_lists
                .get(name)
                .is_some_and(|pl| prefix_list_matches(pl, prefix))
        })
    {
        return false;
    }
    if stmt.match_not_prefix_lists.iter().any(|name| {
        prefix_lists
            .get(name)
            .is_some_and(|pl| prefix_list_matches(pl, prefix))
    }) {
        return false;
    }
    if !stmt.match_acls.is_empty()
        && !stmt.match_acls.iter().any(|name| {
            if let Some(acl) = ipv4_acls.get(name)
                && matches!(prefix, IpPrefix::V4(_))
            {
                acl_matches_route_prefix(acl, prefix)
            } else if let Some(acl6) = ipv6_acls.get(name)
                && matches!(prefix, IpPrefix::V6(_))
            {
                ipv6_acl_matches_route_prefix(acl6, prefix)
            } else if let Some(pl) = prefix_lists.get(name) {
                prefix_list_matches(pl, prefix)
            } else {
                false
            }
        })
    {
        return false;
    }
    true
}

// ---------------------------------------------------------------------------
// Next-Hop Symbolic Domain (`NextHopAtom` & `NextHopBasis`)
// ---------------------------------------------------------------------------

/// Finite symbolic next-hop partition atom (`None` or concrete representative [`IpAddr`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[allow(dead_code)] // Wired into transfer_bdd.rs / mod.rs in Phase 5.
pub(crate) enum NextHopAtom {
    /// No next-hop IP address attached to the route.
    None,
    /// Concrete representative next-hop IPv4 or IPv6 address.
    Ip(IpAddr),
}

#[allow(dead_code)] // Wired into transfer_bdd.rs / mod.rs in Phase 5.
impl NextHopAtom {
    /// Converts this atom into `Option<IpAddr>`.
    #[must_use]
    pub(crate) const fn as_option(self) -> Option<IpAddr> {
        match self {
            Self::None => None,
            Self::Ip(ip) => Some(ip),
        }
    }

    /// Returns `true` if `self` satisfies a [`PrefixSpaceConstraint`] (matching host
    /// `/32` for IPv4 or `/128` for IPv6).
    #[must_use]
    pub(crate) const fn matches_constraint(self, constraint: PrefixSpaceConstraint) -> bool {
        let Self::Ip(ip) = self else {
            return false;
        };
        let host_prefix = match ip {
            IpAddr::V4(v4) => {
                let Ok(p) = Ipv4Prefix::new(v4, Ipv4Prefix::MAX_PREFIX_LEN) else {
                    return false;
                };
                IpPrefix::V4(p)
            }
            IpAddr::V6(v6) => {
                let Ok(p) = Ipv6Prefix::new(v6, Ipv6Prefix::MAX_PREFIX_LEN) else {
                    return false;
                };
                IpPrefix::V6(p)
            }
        };
        constraint.matches(host_prefix)
    }

    /// Returns `true` if `self` satisfies a list of next-hop prefix constraints
    /// (empty list means unconstrained).
    #[must_use]
    pub(crate) fn matches_constraints(self, constraints: &[PrefixSpaceConstraint]) -> bool {
        constraints.is_empty() || constraints.iter().any(|&c| self.matches_constraint(c))
    }
}

/// Finite partition of next-hop atoms covering input/output `next_hop_prefixes` and
/// policy `set_next_hop` literals.
#[derive(Debug, Clone)]
#[allow(dead_code)] // Wired into transfer_bdd.rs / mod.rs in Phase 5.
pub(crate) struct NextHopBasis {
    pub(crate) atoms: Vec<NextHopAtom>,
}

const V4_SENTINELS: [Ipv4Addr; 4] = [
    Ipv4Addr::new(192, 0, 2, 1),
    Ipv4Addr::new(198, 51, 100, 1),
    Ipv4Addr::new(203, 0, 113, 1),
    Ipv4Addr::new(10, 255, 255, 1),
];

const V6_SENTINELS: [Ipv6Addr; 4] = [
    Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1),
    Ipv6Addr::new(0x2001, 0x0db8, 0, 1, 0, 0, 0, 1),
    Ipv6Addr::new(0x2001, 0x0db8, 0, 2, 0, 0, 0, 1),
    Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1),
];

fn constraint_representative_ip(c: PrefixSpaceConstraint) -> Option<IpAddr> {
    let (lo, hi) = c.effective_len_range()?;
    match c.prefix {
        IpPrefix::V4(v4) => {
            if lo <= Ipv4Prefix::MAX_PREFIX_LEN && Ipv4Prefix::MAX_PREFIX_LEN <= hi {
                Some(IpAddr::V4(v4.canonical().addr()))
            } else {
                None
            }
        }
        IpPrefix::V6(v6) => {
            if lo <= Ipv6Prefix::MAX_PREFIX_LEN && Ipv6Prefix::MAX_PREFIX_LEN <= hi {
                Some(IpAddr::V6(v6.canonical().addr()))
            } else {
                None
            }
        }
    }
}

#[allow(dead_code)] // Wired into transfer_bdd.rs / mod.rs in Phase 5.
impl NextHopBasis {
    /// Builds a finite [`NextHopBasis`] containing `None` (when permitted by `input_constraints`),
    /// representative IPs for every input/output constraint, all `policy_set_next_hops` literals,
    /// and a disjoint sentinel IP per active address family for complement/divergence synthesis.
    #[must_use]
    pub(crate) fn build(
        input_constraints: &[PrefixSpaceConstraint],
        output_constraints: &[PrefixSpaceConstraint],
        policy_set_next_hops: &[IpAddr],
    ) -> Self {
        let mut set: BTreeSet<NextHopAtom> = BTreeSet::new();
        if input_constraints.is_empty() {
            set.insert(NextHopAtom::None);
        }
        for &ip in policy_set_next_hops {
            let atom = NextHopAtom::Ip(ip);
            if atom.matches_constraints(input_constraints) {
                set.insert(atom);
            }
        }
        for &c in input_constraints.iter().chain(output_constraints) {
            if let Some(ip) = constraint_representative_ip(c) {
                let atom = NextHopAtom::Ip(ip);
                if atom.matches_constraints(input_constraints) {
                    set.insert(atom);
                }
            }
        }

        // Add one IPv4 sentinel (and IPv6 sentinel if IPv6 is referenced) that is distinct
        // from all `policy_set_next_hops` and `output_constraints` so divergence / violation
        // synthesis always has a fresh witness outside any literal rewrite set.
        let need_v6 = input_constraints
            .iter()
            .chain(output_constraints)
            .any(|c| matches!(c.prefix, IpPrefix::V6(_)))
            || policy_set_next_hops.iter().any(IpAddr::is_ipv6);
        let need_v4 = input_constraints.is_empty()
            || input_constraints
                .iter()
                .chain(output_constraints)
                .any(|c| matches!(c.prefix, IpPrefix::V4(_)))
            || policy_set_next_hops.iter().any(IpAddr::is_ipv4);

        if need_v4
            && let Some(sentinel) = V4_SENTINELS.into_iter().map(IpAddr::V4).find(|&ip| {
                let atom = NextHopAtom::Ip(ip);
                atom.matches_constraints(input_constraints)
                    && !policy_set_next_hops.contains(&ip)
                    && (output_constraints.is_empty()
                        || !atom.matches_constraints(output_constraints))
            })
        {
            set.insert(NextHopAtom::Ip(sentinel));
        }
        if need_v6
            && let Some(sentinel) = V6_SENTINELS.into_iter().map(IpAddr::V6).find(|&ip| {
                let atom = NextHopAtom::Ip(ip);
                atom.matches_constraints(input_constraints)
                    && !policy_set_next_hops.contains(&ip)
                    && (output_constraints.is_empty()
                        || !atom.matches_constraints(output_constraints))
            })
        {
            set.insert(NextHopAtom::Ip(sentinel));
        }

        Self {
            atoms: set.into_iter().collect(),
        }
    }

    /// Allocates logarithmic [`BddVar`] encoding for this next-hop basis starting at `var_base`.
    #[must_use]
    pub(crate) const fn encode_in_bdd(&self, var_base: BddVar) -> NextHopBddEncoding {
        NextHopBddEncoding {
            var_base,
            num_vars: bits_for_domain(self.atoms.len()),
            num_atoms: self.atoms.len(),
        }
    }

    /// Solves for a concrete input [`NextHopAtom`] satisfying `input_constraints`,
    /// an optional policy `set_next_hop` rewrite, and optional `output_constraints`.
    #[must_use]
    pub(crate) fn solve(
        &self,
        input_constraints: &[PrefixSpaceConstraint],
        set_next_hop: Option<IpAddr>,
        output_constraints: &[PrefixSpaceConstraint],
    ) -> Option<NextHopAtom> {
        for &atom in &self.atoms {
            if !atom.matches_constraints(input_constraints) {
                continue;
            }
            let out_atom = set_next_hop.map_or(atom, NextHopAtom::Ip);
            if out_atom.matches_constraints(output_constraints) {
                return Some(atom);
            }
        }
        None
    }

    /// Finds a concrete input [`NextHopAtom`] on which two policies with `set_a` and `set_b`
    /// produce different output next-hops.
    #[must_use]
    pub(crate) fn find_diverging(
        &self,
        input_constraints: &[PrefixSpaceConstraint],
        set_a: Option<IpAddr>,
        set_b: Option<IpAddr>,
    ) -> Option<NextHopAtom> {
        for &atom in &self.atoms {
            if !atom.matches_constraints(input_constraints) {
                continue;
            }
            let out_a = set_a.map_or(atom, NextHopAtom::Ip);
            let out_b = set_b.map_or(atom, NextHopAtom::Ip);
            if out_a != out_b {
                return Some(atom);
            }
        }
        None
    }
}

/// Logarithmic [`BddArena`] encoding for [`NextHopBasis`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)] // Wired into transfer_bdd.rs / mod.rs in Phase 5.
pub(crate) struct NextHopBddEncoding {
    pub(crate) var_base: BddVar,
    pub(crate) num_vars: u8,
    pub(crate) num_atoms: usize,
}

#[allow(dead_code)] // Wired into transfer_bdd.rs / mod.rs in Phase 5.
impl NextHopBddEncoding {
    /// Returns the first [`BddVar`] immediately after this encoding's variable block.
    #[must_use]
    pub(crate) const fn next_var(self) -> BddVar {
        self.var_base.saturating_add(self.num_vars as BddVar)
    }

    /// Encodes `atom_idx` as a conjunction of `num_vars` literals.
    ///
    /// # Errors
    /// Returns [`BddLimitError`] if `arena` exceeds its node budget.
    pub(crate) fn encode_atom(
        self,
        arena: &mut BddArena,
        atom_idx: u32,
    ) -> Result<BddId, BddLimitError> {
        if (atom_idx as usize) >= self.num_atoms {
            return Ok(BddId::FALSE);
        }
        encode_ordinal(arena, self.var_base, self.num_vars, atom_idx)
    }

    /// Encodes the valid domain `0..num_atoms`.
    ///
    /// # Errors
    /// Returns [`BddLimitError`] if `arena` exceeds its node budget.
    pub(crate) fn valid_domain_bdd(self, arena: &mut BddArena) -> Result<BddId, BddLimitError> {
        encode_valid_domain(arena, self.var_base, self.num_vars, self.num_atoms)
    }

    /// Encodes the set of next-hop atoms matching `constraints`.
    ///
    /// # Errors
    /// Returns [`BddLimitError`] if `arena` exceeds its node budget.
    pub(crate) fn encode_constraints(
        self,
        arena: &mut BddArena,
        basis: &NextHopBasis,
        constraints: &[PrefixSpaceConstraint],
    ) -> Result<BddId, BddLimitError> {
        let mut acc = BddId::FALSE;
        for (idx, &atom) in basis.atoms.iter().enumerate() {
            if atom.matches_constraints(constraints)
                && let Ok(ord) = u32::try_from(idx)
            {
                let cube = self.encode_atom(arena, ord)?;
                acc = arena.or(acc, cube)?;
            }
        }
        Ok(acc)
    }

    /// Decodes a concrete [`NextHopAtom`] from a BDD variable assignment.
    #[must_use]
    pub(crate) fn decode_atom(
        self,
        basis: &NextHopBasis,
        assignment: impl Fn(BddVar) -> bool,
    ) -> Option<NextHopAtom> {
        if self.num_atoms == 0 {
            return None;
        }
        let ord = decode_ordinal(self.var_base, self.num_vars, assignment);
        basis.atoms.get(ord as usize).copied()
    }
}

/// Solves a `next_hop_self` boolean constraint given optional input constraint,
/// policy `set_next_hop_self` flag (which monotonically sets `true`), and optional output constraint.
#[allow(dead_code)] // Wired into transfer_bdd.rs / mod.rs in Phase 5.
pub(crate) const fn solve_next_hop_self(
    input_flag: Option<bool>,
    policy_sets_self: bool,
    output_flag: Option<bool>,
) -> Option<bool> {
    // Prefer `false` when unconstrained to match default BGP route behavior.
    let candidates = match input_flag {
        Some(v) => [Some(v), None],
        None => [Some(false), Some(true)],
    };
    let mut i = 0;
    while i < 2 {
        if let Some(in_val) = candidates[i] {
            let out_val = in_val || policy_sets_self;
            let ok = match output_flag {
                Some(req) => out_val == req,
                None => true,
            };
            if ok {
                return Some(in_val);
            }
        }
        i += 1;
    }
    None
}

// ---------------------------------------------------------------------------
// Shared Logarithmic BDD Ordinal Helpers
// ---------------------------------------------------------------------------

/// Returns `ceil(log2(domain_size))` (0 when `domain_size <= 1`).
#[must_use]
pub(crate) const fn bits_for_domain(domain_size: usize) -> u8 {
    if domain_size <= 1 {
        return 0;
    }
    let max_idx = domain_size - 1;
    #[allow(clippy::cast_possible_truncation)]
    let bits = max_idx.bit_width() as u8;
    bits
}

/// Encodes `ordinal` across `num_vars` MSB-first BDD variables starting at `var_base`.
///
/// # Errors
/// Returns [`BddLimitError`] if `arena` exceeds its node budget.
pub(crate) fn encode_ordinal(
    arena: &mut BddArena,
    var_base: BddVar,
    num_vars: u8,
    ordinal: u32,
) -> Result<BddId, BddLimitError> {
    let mut acc = BddId::TRUE;
    for bit_pos in 0..num_vars {
        let shift = num_vars - 1 - bit_pos;
        let bit = ((ordinal >> shift) & 1) != 0;
        let lit = arena.literal(var_base + BddVar::from(bit_pos), bit)?;
        acc = arena.and(acc, lit)?;
    }
    Ok(acc)
}

/// Encodes the valid domain `0..domain_size` across `num_vars` BDD variables.
///
/// # Errors
/// Returns [`BddLimitError`] if `arena` exceeds its node budget.
pub(crate) fn encode_valid_domain(
    arena: &mut BddArena,
    var_base: BddVar,
    num_vars: u8,
    domain_size: usize,
) -> Result<BddId, BddLimitError> {
    if domain_size == 0 {
        return Ok(BddId::FALSE);
    }
    if num_vars == 0 || (num_vars < 32 && domain_size == (1usize << num_vars)) {
        return Ok(BddId::TRUE);
    }
    let mut acc = BddId::FALSE;
    for idx in 0..domain_size {
        if let Ok(ord) = u32::try_from(idx) {
            let cube = encode_ordinal(arena, var_base, num_vars, ord)?;
            acc = arena.or(acc, cube)?;
        }
    }
    Ok(acc)
}

/// Decodes an MSB-first ordinal from `num_vars` BDD variables starting at `var_base`.
#[must_use]
pub(crate) fn decode_ordinal(
    var_base: BddVar,
    num_vars: u8,
    assignment: impl Fn(BddVar) -> bool,
) -> u32 {
    let mut ord = 0u32;
    for bit_pos in 0..num_vars {
        ord <<= 1;
        if assignment(var_base + BddVar::from(bit_pos)) {
            ord |= 1;
        }
    }
    ord
}

#[cfg(test)]
mod tests {
    use super::*;
    use hier_config_ir::{AclAction, AclLine, Ipv6AclLine, PrefixListEntry, RoutePolicyAction};

    fn v4_prefix(s: &str) -> Ipv4Prefix {
        s.parse().expect("valid ipv4 prefix")
    }

    fn v6_prefix(s: &str) -> Ipv6Prefix {
        s.parse().expect("valid ipv6 prefix")
    }

    fn assignment_fn(sat: &[(BddVar, bool)]) -> impl Fn(BddVar) -> bool + '_ {
        move |v| {
            sat.iter()
                .find(|&&(var, _)| var == v)
                .is_some_and(|&(_, b)| b)
        }
    }

    #[test]
    fn ipv6_acl_src_prefix_cuts_are_discovered() {
        let mut config = NeutralConfig::default();
        let target = v6_prefix("2001:db8:abcd::/48");
        let mut line = Ipv6AclLine::new(AclAction::Permit);
        line.src_prefix = Some(target);
        config.security_mut().ipv6_acls.insert(
            "V6_FILTER".to_string(),
            Ipv6AccessList {
                name: "V6_FILTER".to_string(),
                lines: vec![line],
            },
        );
        let mut refs = PolicyRefs::default();
        refs.acls.insert("V6_FILTER".to_string());

        let input = BgpRouteConstraints::new().with_prefix(PrefixSpaceConstraint::any_v6());
        let classes = collect_atomic_prefixes(&config, &refs, &input, None);

        let acl = config.ipv6_acls().unwrap().get("V6_FILTER").unwrap();
        assert!(
            classes
                .iter()
                .any(|&p| ipv6_acl_matches_route_prefix(acl, p)),
            "expected an atomic prefix matching IPv6 ACL src_prefix 2001:db8:abcd::/48, got {classes:?}"
        );
        assert!(
            classes
                .iter()
                .any(|&p| !ipv6_acl_matches_route_prefix(acl, p)),
            "expected an atomic prefix NOT matching IPv6 ACL, got {classes:?}"
        );
    }

    #[test]
    fn ipv6_acl_dst_prefix_mask_len_cuts_are_discovered() {
        let mut config = NeutralConfig::default();
        let mut line = Ipv6AclLine::new(AclAction::Permit);
        line.src_prefix = Some(v6_prefix("2001:db8::/32"));
        // Match exact /64 subnet mask (`ffff:ffff:ffff:ffff::/128`).
        line.dst_prefix = Some(v6_prefix("ffff:ffff:ffff:ffff::/128"));
        config.security_mut().ipv6_acls.insert(
            "V6_EXT_64".to_string(),
            Ipv6AccessList {
                name: "V6_EXT_64".to_string(),
                lines: vec![line],
            },
        );
        let mut refs = PolicyRefs::default();
        refs.acls.insert("V6_EXT_64".to_string());

        let input = BgpRouteConstraints::new().with_prefix(PrefixSpaceConstraint::any_v6());
        let classes = collect_atomic_prefixes(&config, &refs, &input, None);
        let acl = config.ipv6_acls().unwrap().get("V6_EXT_64").unwrap();
        let matching: Vec<IpPrefix> = classes
            .iter()
            .copied()
            .filter(|&p| ipv6_acl_matches_route_prefix(acl, p))
            .collect();
        assert_eq!(matching.len(), 1);
        assert_eq!(matching[0].prefix_len(), 64);
    }

    #[test]
    fn ipv4_extended_acl_dst_prefix_mask_len_cuts_are_discovered() {
        let mut config = NeutralConfig::default();
        let mut line = AclLine::new(AclAction::Permit);
        line.src_prefix = Some(v4_prefix("10.0.0.0/8"));
        // Match exact /24 subnet mask (`255.255.255.0/32`).
        line.dst_prefix = Some(v4_prefix("255.255.255.0/32"));
        config.security_mut().ipv4_acls.insert(
            "V4_EXT_24".to_string(),
            IpAccessList {
                name: "V4_EXT_24".to_string(),
                lines: vec![line],
            },
        );
        let mut refs = PolicyRefs::default();
        refs.acls.insert("V4_EXT_24".to_string());

        let classes =
            collect_atomic_prefixes(&config, &refs, &BgpRouteConstraints::default(), None);
        let acl = config.ipv4_acls().unwrap().get("V4_EXT_24").unwrap();
        let matching: Vec<IpPrefix> = classes
            .iter()
            .copied()
            .filter(|&p| acl_matches_route_prefix(acl, p))
            .collect();
        assert_eq!(matching.len(), 1);
        assert_eq!(matching[0].prefix_len(), 24);
    }

    #[test]
    fn unconstrained_input_auto_detects_ipv6_when_referenced() {
        let mut config = NeutralConfig::default();
        config.policy_mut().prefix_lists.insert(
            "V6_PL".to_string(),
            PrefixList {
                name: "V6_PL".to_string(),
                entries: vec![PrefixListEntry {
                    sequence: Some(10),
                    action: AclAction::Permit,
                    prefix: IpPrefix::V6(v6_prefix("2001:db8:1::/48")),
                    min_prefix_len: Some(48),
                    max_prefix_len: Some(64),
                }],
            },
        );
        let mut refs = PolicyRefs::default();
        refs.prefix_lists.insert("V6_PL".to_string());

        let input = BgpRouteConstraints::default();
        let classes = collect_atomic_prefixes(&config, &refs, &input, None);
        assert!(
            classes.iter().any(|p| matches!(p, IpPrefix::V6(_))),
            "expected auto-detected IPv6 atomic prefixes when IPv6 prefix-list is referenced, got {classes:?}"
        );
        assert!(
            classes.iter().any(|p| matches!(p, IpPrefix::V4(_))),
            "expected IPv4 atomic prefixes to remain included, got {classes:?}"
        );
    }

    #[test]
    fn dual_stack_and_ipv6_acl_auto_detection() {
        let mut config = NeutralConfig::default();
        let mut line = Ipv6AclLine::new(AclAction::Permit);
        line.src_prefix = Some(v6_prefix("2001:db8:2::/48"));
        config.security_mut().ipv6_acls.insert(
            "V6_ACL".to_string(),
            Ipv6AccessList {
                name: "V6_ACL".to_string(),
                lines: vec![line],
            },
        );
        let mut refs = PolicyRefs::default();
        refs.acls.insert("V6_ACL".to_string());

        let basis_auto = build_prefix_basis(
            &config,
            &refs,
            &BgpRouteConstraints::default(),
            None,
            AddressFamilyScope::Auto,
            &[],
        );
        assert!(
            basis_auto
                .classes
                .iter()
                .any(|p| matches!(p, IpPrefix::V6(_)))
        );
        assert!(
            basis_auto
                .classes
                .iter()
                .any(|p| matches!(p, IpPrefix::V4(_)))
        );

        // DualStack includes both families even when no IPv6 structures are referenced.
        let empty_refs = PolicyRefs::default();
        let basis_dual = build_prefix_basis(
            &NeutralConfig::default(),
            &empty_refs,
            &BgpRouteConstraints::default(),
            None,
            AddressFamilyScope::DualStack,
            &[],
        );
        assert_eq!(basis_dual.len(), 1); // Both `0.0.0.0/0` and `::/0` share empty signature!
        let basis_v6_only = build_prefix_basis(
            &config,
            &refs,
            &BgpRouteConstraints::default(),
            None,
            AddressFamilyScope::Ipv6Only,
            &[],
        );
        assert!(
            basis_v6_only
                .classes
                .iter()
                .all(|p| matches!(p, IpPrefix::V6(_)))
        );
        assert_eq!(basis_v6_only.len(), 2);
    }

    #[test]
    fn sparse_length_cuts_2000_entry_ipv6_prefix_list_is_fast_and_exact() {
        let mut config = NeutralConfig::default();
        let mut entries = Vec::with_capacity(2_000);
        for i in 0..2_000u32 {
            let hi = u16::try_from(i).unwrap_or(0);
            let addr = Ipv6Addr::new(0x2001, 0x0db8, hi, 0, 0, 0, 0, 0);
            let pfx = Ipv6Prefix::new(addr, 48).expect("valid v6 /48");
            entries.push(PrefixListEntry {
                sequence: Some((i + 1) * 10),
                action: AclAction::Permit,
                prefix: IpPrefix::V6(pfx),
                min_prefix_len: Some(48),
                max_prefix_len: Some(64),
            });
        }
        config.policy_mut().prefix_lists.insert(
            "BIG_V6".to_string(),
            PrefixList {
                name: "BIG_V6".to_string(),
                entries,
            },
        );
        let mut refs = PolicyRefs::default();
        refs.prefix_lists.insert("BIG_V6".to_string());

        let input = BgpRouteConstraints::new().with_prefix(PrefixSpaceConstraint::any_v6());
        let raw = atomic_prefixes_for_family::<Ipv6>(&config, &refs, &input.prefixes, None);
        // With sparse length cuts ({0, 48, 65} -> 3 length intervals instead of 129),
        // raw candidate count is ~3x intervals instead of 129x intervals (>40x reduction).
        assert!(
            raw.len() < 15_000,
            "expected sparse length cuts to emit < 15,000 candidates (vs ~516,000), got {}",
            raw.len()
        );

        let basis = build_prefix_basis(
            &config,
            &refs,
            &input,
            None,
            AddressFamilyScope::Ipv6Only,
            &[],
        );
        // Only 2 equivalence classes: matches BIG_V6 vs does not match BIG_V6.
        assert_eq!(basis.len(), 2);
        assert!(
            basis
                .class_signatures
                .iter()
                .all(|s| matches!(s, HybridBitSet::Inline64(_)))
        );
    }

    #[test]
    fn prefix_basis_bdd_encoding_round_trip_and_stmt_matching() {
        let mut config = NeutralConfig::default();
        config.policy_mut().prefix_lists.insert(
            "PL_A".to_string(),
            PrefixList {
                name: "PL_A".to_string(),
                entries: vec![PrefixListEntry {
                    sequence: Some(10),
                    action: AclAction::Permit,
                    prefix: IpPrefix::V4(v4_prefix("10.0.0.0/8")),
                    min_prefix_len: Some(16),
                    max_prefix_len: Some(24),
                }],
            },
        );
        config.policy_mut().prefix_lists.insert(
            "PL_B".to_string(),
            PrefixList {
                name: "PL_B".to_string(),
                entries: vec![PrefixListEntry {
                    sequence: Some(10),
                    action: AclAction::Permit,
                    prefix: IpPrefix::V4(v4_prefix("10.1.0.0/16")),
                    min_prefix_len: Some(24),
                    max_prefix_len: Some(24),
                }],
            },
        );
        let mut refs = PolicyRefs::default();
        refs.prefix_lists.insert("PL_A".to_string());
        refs.prefix_lists.insert("PL_B".to_string());

        let basis = build_prefix_basis(
            &config,
            &refs,
            &BgpRouteConstraints::default(),
            None,
            AddressFamilyScope::Ipv4Only,
            &[],
        );
        // Classes: (neither), (PL_A only), (PL_A & PL_B) => 3 classes => 2 BDD vars.
        assert_eq!(basis.len(), 3);
        let enc = basis.encode_in_bdd(0);
        assert_eq!(enc.num_vars, 2);

        let mut arena = BddArena::new();
        let mut stmt = RoutePolicyStatement::new(RoutePolicyAction::Permit);
        stmt.match_prefix_lists = vec!["PL_A".to_string()];
        stmt.match_not_prefix_lists = vec!["PL_B".to_string()];

        let match_bdd = enc
            .encode_stmt_prefix_match(&mut arena, &basis, &stmt)
            .expect("bdd budget");
        let sat = arena.sat_one(match_bdd).expect("satisfiable");
        let pfx = enc
            .decode_prefix(&basis, assignment_fn(&sat))
            .expect("valid prefix class");
        assert!(prefix_predicates_match(
            &stmt,
            pfx,
            &config.policy.prefix_lists,
            config.ipv4_acls_or_empty(),
            config.ipv6_acls_or_empty(),
        ));
    }

    #[test]
    fn next_hop_basis_bdd_and_solver() {
        let nh_in = PrefixSpaceConstraint::subtree(IpPrefix::V4(v4_prefix("192.0.2.0/24")));
        let nh_out = PrefixSpaceConstraint::exact(IpPrefix::V4(v4_prefix("198.51.100.10/32")));
        let rewrite_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));

        let basis = NextHopBasis::build(&[nh_in], &[nh_out], &[rewrite_ip]);
        assert!(!basis.atoms.contains(&NextHopAtom::None));

        // With rewrite, input in 192.0.2.0/24 maps to 198.51.100.10 (satisfies nh_out).
        let solved = basis
            .solve(&[nh_in], Some(rewrite_ip), &[nh_out])
            .expect("solvable");
        assert!(solved.as_option().is_some());
        assert!(solved.matches_constraint(nh_in));

        // Without rewrite, input in 192.0.2.0/24 cannot satisfy nh_out (198.51.100.10/32).
        assert_eq!(basis.solve(&[nh_in], None, &[nh_out]), None);

        // Divergence between `set_next_hop = Some(rewrite_ip)` and `None`.
        let div = basis
            .find_diverging(&[nh_in], Some(rewrite_ip), None)
            .expect("diverging input");
        assert_ne!(div.as_option(), Some(rewrite_ip));

        // BDD round-trip.
        let mut arena = BddArena::new();
        let enc = basis.encode_in_bdd(10);
        let bdd = enc
            .encode_constraints(&mut arena, &basis, &[nh_in])
            .expect("bdd budget");
        let sat = arena.sat_one(bdd).expect("satisfiable");
        let atom = enc
            .decode_atom(&basis, assignment_fn(&sat))
            .expect("valid atom");
        assert!(atom.matches_constraint(nh_in));

        // `next_hop_self` solver.
        assert_eq!(solve_next_hop_self(None, true, Some(true)), Some(false));
        assert_eq!(solve_next_hop_self(None, true, Some(false)), None);
        assert_eq!(solve_next_hop_self(None, false, Some(true)), Some(true));
    }
}
