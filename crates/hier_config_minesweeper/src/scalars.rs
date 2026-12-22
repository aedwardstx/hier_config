//! Domain 4: Exact `i128` Clamped Affine Scalar Transforms, `med_plus_igp` Joint Solver,
//! and Finite Interval/Atom [`BddArena`] Encoders for Route Metadata & RIB Conditions.

use std::collections::BTreeSet;
use std::ops::RangeInclusive;

use hier_config_ir::{
    AsExpr, BgpOrigin, DEFAULT_VRF, MetricOp, RouteMetricMatch, RoutePolicy, RoutePolicyStatement,
    RouteSourceProtocol, route_protocol_token_matches,
};

use hier_config_symbolic::bdd::{BddArena, BddId, BddLimitError, BddVar};

use super::prefix_basis::{bits_for_domain, decode_ordinal, encode_ordinal, encode_valid_domain};
use super::transfer_bdd::SymbolicPathState;
use super::{
    BgpRouteConstraints, DEFAULT_LOCAL_PREFERENCE, DEFAULT_MED, DEFAULT_ORIGIN, DEFAULT_TAG,
    StatementExtension, SymbolicBgpRoute, Uint32Op,
};

pub(crate) const fn metric_op_to_u32(op: MetricOp) -> Uint32Op {
    match op {
        MetricOp::Set(v) => Uint32Op::Set(v),
        MetricOp::Add(v) => Uint32Op::Add(v),
        MetricOp::Subtract(v) => Uint32Op::Subtract(v),
    }
}

pub(crate) const fn u32_op_to_metric_op(op: Uint32Op) -> MetricOp {
    match op {
        Uint32Op::Set(v) => MetricOp::Set(v),
        Uint32Op::Add(v) => MetricOp::Add(v),
        Uint32Op::Subtract(v) => MetricOp::Subtract(v),
    }
}

pub(crate) fn effective_lp_op(
    stmt: &RoutePolicyStatement,
    ext: Option<&StatementExtension>,
) -> Option<Uint32Op> {
    ext.and_then(|e| e.local_preference_op)
        .or_else(|| stmt.set_local_preference_op.map(metric_op_to_u32))
        .or_else(|| stmt.set_local_preference.map(Uint32Op::Set))
}

pub(crate) fn effective_med_op(
    stmt: &RoutePolicyStatement,
    ext: Option<&StatementExtension>,
) -> Option<Uint32Op> {
    ext.and_then(|e| e.med_op)
        .or_else(|| stmt.set_metric_op.map(metric_op_to_u32))
        .or_else(|| stmt.set_metric.map(Uint32Op::Set))
}

pub(crate) fn effective_as_replace_all(
    stmt: &RoutePolicyStatement,
    ext: Option<&StatementExtension>,
) -> Option<AsExpr> {
    ext.and_then(|e| e.as_path_replace_all)
        .or_else(|| stmt.set_as_path_replace_all.map(AsExpr::from_raw_asn))
}

pub(crate) fn effective_as_prepend(
    stmt: &RoutePolicyStatement,
    ext: Option<&StatementExtension>,
) -> Vec<AsExpr> {
    if let Some(e) = ext
        && !e.as_path_prepend.is_empty()
    {
        return e.as_path_prepend.clone();
    }
    stmt.set_as_path_prepend
        .iter()
        .copied()
        .map(AsExpr::from_raw_asn)
        .collect()
}

// ---------------------------------------------------------------------------
// Exact `i128` Clamped Affine Metric Transform (`Uint32AffineTransform`)
// ---------------------------------------------------------------------------

#[inline]
fn clamp_i128_to_u32(v: i128) -> u32 {
    let clamped = v.clamp(0, i128::from(u32::MAX));
    u32::try_from(clamped).unwrap_or(0)
}

/// Exact Euclidean floor division `floor(num / den)` for `den > 0`.
#[inline]
const fn div_floor_i128(num: i128, den: i128) -> i128 {
    let q = num / den;
    let r = num % den;
    if r < 0 { q - 1 } else { q }
}

/// Exact Euclidean ceiling division `ceil(num / den)` for `den > 0`.
#[inline]
const fn div_ceil_i128(num: i128, den: i128) -> i128 {
    let q = num / den;
    let r = num % den;
    if r > 0 { q + 1 } else { q }
}

/// Exact closed-form representation of any finite composition of BGP saturating
/// 32-bit unsigned operations (`Set`, `Add`, `Subtract`, and Junos
/// `set_metric_multiplier` + `set_metric_offset` with non-negative multiplier):
///
/// `f(x) = clamp(mul * x + delta, lo, hi)` with `mul >= 0` and `0 <= lo <= hi <= u32::MAX`.
///
/// Canonicalization bounds `mul <= u32::MAX` without losing exactness on `0..=u32::MAX`,
/// guaranteeing overflow-free composition and canonical `Eq`/`Hash` keys for DAG merging.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[allow(dead_code)] // Wired into transfer_bdd.rs / mod.rs in Phase 5.
pub(crate) struct Uint32AffineTransform {
    mul: i128,
    delta: i128,
    lo: u32,
    hi: u32,
}

impl Default for Uint32AffineTransform {
    fn default() -> Self {
        Self::identity()
    }
}

#[allow(dead_code)] // Wired into transfer_bdd.rs / mod.rs in Phase 5.
impl Uint32AffineTransform {
    /// Identity transform `f(x) = x`.
    #[must_use]
    pub(crate) const fn identity() -> Self {
        Self {
            mul: 1,
            delta: 0,
            lo: 0,
            hi: u32::MAX,
        }
    }

    /// Constant transform `f(x) = v`.
    #[must_use]
    pub(crate) const fn constant(v: u32) -> Self {
        Self {
            mul: 0,
            delta: 0,
            lo: v,
            hi: v,
        }
    }

    /// Converts a unit-slope [`Uint32Transform`] into an exact [`Uint32AffineTransform`].
    #[must_use]
    pub(crate) fn from_unit_transform(t: Uint32Transform) -> Self {
        Self {
            mul: 1,
            delta: i128::from(t.delta),
            lo: t.lo,
            hi: t.hi,
        }
        .normalize()
    }

    /// Canonicalizes constant and ultra-steep (`mul > u32::MAX`) transforms so that
    /// `0 <= mul <= u32::MAX` always holds with identical behavior on `0..=u32::MAX`.
    #[must_use]
    fn normalize(self) -> Self {
        if self.lo >= self.hi {
            return Self::constant(self.lo);
        }
        if self.mul <= 0 {
            let v = clamp_i128_to_u32(self.delta.clamp(i128::from(self.lo), i128::from(self.hi)));
            return Self::constant(v);
        }
        let v0 = self.eval(0);
        let vmax = self.eval(u32::MAX);
        if v0 == vmax {
            return Self::constant(v0);
        }
        let max_u32 = i128::from(u32::MAX);
        if self.mul > max_u32 {
            // Since `hi - lo <= u32::MAX < mul`, at most one integer `x1` lies strictly
            // inside `(lo, hi)`. Re-parameterize with `mul' <= u32::MAX` preserving exact
            // outputs for every `x in 0..=u32::MAX`.
            let x1 = div_floor_i128(i128::from(self.lo) - self.delta, self.mul) + 1;
            if (0..=max_u32).contains(&x1) {
                let raw1 = self.mul.saturating_mul(x1).saturating_add(self.delta);
                if raw1 > i128::from(self.lo) && raw1 < i128::from(self.hi) {
                    let v1 = u32::try_from(raw1).unwrap_or(self.hi);
                    let new_mul = i128::from((v1 - self.lo).max(self.hi - v1));
                    let new_delta = i128::from(v1) - new_mul * x1;
                    return Self {
                        mul: new_mul,
                        delta: new_delta,
                        lo: self.lo,
                        hi: self.hi,
                    };
                }
            }
            // Pure step from `lo` to `hi` at `x_hi`.
            let x_hi = div_ceil_i128(i128::from(self.hi) - self.delta, self.mul).clamp(1, max_u32);
            let new_mul = i128::from(self.hi - self.lo);
            let new_delta = i128::from(self.hi) - new_mul * x_hi;
            return Self {
                mul: new_mul,
                delta: new_delta,
                lo: self.lo,
                hi: self.hi,
            };
        }
        Self {
            mul: self.mul,
            delta: self.delta,
            lo: self.lo,
            hi: self.hi,
        }
    }

    /// Composes `op` after `self`: `(op ∘ self)(x)`.
    #[must_use]
    pub(crate) fn apply_op(self, op: Uint32Op) -> Self {
        match op {
            Uint32Op::Set(v) => Self::constant(v),
            Uint32Op::Add(d) => self.apply_affine(1, i64::from(d)),
            Uint32Op::Subtract(d) => self.apply_affine(1, -i64::from(d)),
        }
    }

    /// Composes `g(y) = clamp(multiplier * y + offset, 0, u32::MAX)` after `self`.
    #[must_use]
    pub(crate) fn apply_affine(self, multiplier: u32, offset: i64) -> Self {
        let m = i128::from(multiplier);
        let o = i128::from(offset);
        let new_lo = clamp_i128_to_u32(i128::from(self.lo).saturating_mul(m).saturating_add(o));
        let new_hi = clamp_i128_to_u32(i128::from(self.hi).saturating_mul(m).saturating_add(o));
        if new_lo >= new_hi || m == 0 {
            return Self::constant(new_lo);
        }
        let new_mul = self.mul.saturating_mul(m);
        let new_delta = self.delta.saturating_mul(m).saturating_add(o);
        Self {
            mul: new_mul,
            delta: new_delta,
            lo: new_lo,
            hi: new_hi,
        }
        .normalize()
    }

    /// Applies a [`RoutePolicyStatement`]'s metric mutations (`med_op`, `set_metric_op`,
    /// `set_metric`, and `set_metric_multiplier` + `set_metric_offset`) with exact parity
    /// to `hier_config_ir::routing::apply_scalar_mutations`.
    #[must_use]
    pub(crate) fn apply_statement_metric(
        mut self,
        stmt: &RoutePolicyStatement,
        ext: Option<&StatementExtension>,
        rmw_orig: bool,
    ) -> Self {
        let med_override_op = ext.and_then(|e| e.med_op);
        if let Some(op) = effective_med_op(stmt, ext) {
            let base = if rmw_orig { Self::identity() } else { self };
            self = base.apply_op(op);
        }
        if med_override_op.is_none()
            && (stmt.set_metric_multiplier.is_some() || stmt.set_metric_offset.is_some())
        {
            let base = if rmw_orig { Self::identity() } else { self };
            let mult = stmt.set_metric_multiplier.unwrap_or(1);
            let off = stmt.set_metric_offset.unwrap_or(0);
            self = base.apply_affine(mult, off);
        }
        self
    }

    /// Evaluates `f(x) = clamp(mul * x + delta, lo, hi)`.
    #[must_use]
    pub(crate) fn eval(self, x: u32) -> u32 {
        if self.lo >= self.hi || self.mul == 0 {
            return self.lo;
        }
        let raw = self
            .mul
            .saturating_mul(i128::from(x))
            .saturating_add(self.delta);
        let clamped = raw.clamp(i128::from(self.lo), i128::from(self.hi));
        u32::try_from(clamped).unwrap_or(self.hi)
    }

    /// Computes the exact integer preimage `{ x ∈ 0..=u32::MAX | f(x) ∈ out_range }`.
    ///
    /// Automatically enforces modular feasibility via Euclidean `div_ceil` / `div_floor`
    /// (e.g., `2 * x + 1 ∈ [10..=10]` yields `div_ceil(9, 2) = 5 > div_floor(9, 2) = 4` → `None`).
    #[must_use]
    pub(crate) fn preimage(self, out_range: &RangeInclusive<u32>) -> Option<RangeInclusive<u32>> {
        let out_lo = *out_range.start();
        let out_hi = *out_range.end();
        if out_lo > out_hi || self.hi < out_lo || self.lo > out_hi {
            return None;
        }
        if self.lo >= self.hi || self.mul == 0 {
            return out_range.contains(&self.eval(0)).then_some(0..=u32::MAX);
        }
        let target_lo = out_lo.max(self.lo);
        let target_hi = out_hi.min(self.hi);
        let max_u32 = i128::from(u32::MAX);

        let pre_lo = if target_lo <= self.lo {
            0u32
        } else {
            let raw = div_ceil_i128(i128::from(target_lo) - self.delta, self.mul);
            if raw > max_u32 {
                return None;
            }
            u32::try_from(raw.max(0)).unwrap_or(0)
        };

        let pre_hi = if target_hi >= self.hi {
            u32::MAX
        } else {
            let raw = div_floor_i128(i128::from(target_hi) - self.delta, self.mul);
            if raw < 0 {
                return None;
            }
            u32::try_from(raw.min(max_u32)).unwrap_or(u32::MAX)
        };

        (pre_lo <= pre_hi).then_some(pre_lo..=pre_hi)
    }

    /// Solves for a concrete input `x ∈ input_range` such that `self.eval(x) ∈ output_range`,
    /// preferring `preferred` when feasible.
    #[must_use]
    pub(crate) fn solve(
        self,
        input_range: Option<&RangeInclusive<u32>>,
        output_range: Option<&RangeInclusive<u32>>,
        preferred: u32,
    ) -> Option<u32> {
        let full = 0..=u32::MAX;
        let in_r = input_range.unwrap_or(&full);
        if in_r.start() > in_r.end() {
            return None;
        }
        let Some(out_r) = output_range else {
            return Some(pick_u32_from_range(in_r, preferred));
        };
        let pre = self.preimage(out_r)?;
        let inter = intersect_u32_range(in_r, &pre)?;
        Some(pick_u32_from_range(&inter, preferred))
    }

    /// Finds a concrete `x ∈ input_range` where `self.eval(x) != other.eval(x)`,
    /// or `None` if both transforms agree on every integer in `input_range`.
    #[must_use]
    pub(crate) fn find_diverging(
        self,
        other: Self,
        input_range: &RangeInclusive<u32>,
        preferred: u32,
    ) -> Option<u32> {
        let in_lo = *input_range.start();
        let in_hi = *input_range.end();
        if in_lo > in_hi {
            return None;
        }
        let max_u32 = i128::from(u32::MAX);
        let mut cands = Vec::with_capacity(32);
        cands.push(preferred);
        cands.push(in_lo);
        cands.push(in_hi);
        cands.push(in_lo.saturating_add(1));
        cands.push(in_hi.saturating_sub(1));

        let mut push_around = |bp: i128| {
            for off in [-1i128, 0, 1] {
                if let Ok(v) = u32::try_from(bp.saturating_add(off).clamp(0, max_u32)) {
                    cands.push(v);
                }
            }
        };

        for t in [self, other] {
            if t.mul > 0 {
                for bound in [t.lo, t.hi] {
                    let num = i128::from(bound) - t.delta;
                    push_around(div_floor_i128(num, t.mul));
                    push_around(div_ceil_i128(num, t.mul));
                }
            }
        }
        // Linear intersection point when slopes differ: `(m1 - m2) * x = d2 - d1`.
        let slope_diff = self.mul - other.mul;
        if slope_diff != 0 {
            let (num, den) = if slope_diff > 0 {
                (other.delta - self.delta, slope_diff)
            } else {
                (self.delta - other.delta, -slope_diff)
            };
            push_around(div_floor_i128(num, den));
            push_around(div_ceil_i128(num, den));
        }

        cands
            .into_iter()
            .find(|&x| input_range.contains(&x) && self.eval(x) != other.eval(x))
    }
}

/// Solves the joint `med_plus_igp` constraint in `O(1)`:
/// - `in_med ∈ in_med_range`
/// - `igp_metric ∈ igp_range`
/// - `out_med = med_transform.eval(in_med) ∈ out_med_range`
/// - `out_med.saturating_add(igp_metric) ∈ med_plus_igp_range`
#[allow(dead_code)] // Wired into transfer_bdd.rs / mod.rs in Phase 5.
#[must_use]
pub(crate) fn solve_med_plus_igp(
    med_transform: Uint32AffineTransform,
    in_med_range: Option<&RangeInclusive<u32>>,
    out_med_range: Option<&RangeInclusive<u32>>,
    igp_range: Option<&RangeInclusive<u32>>,
    med_plus_igp_range: Option<&RangeInclusive<u32>>,
    preferred_med: u32,
    preferred_igp: u32,
) -> Option<(u32, u32)> {
    let full = 0..=u32::MAX;
    let in_r = in_med_range.unwrap_or(&full);
    let igp_r = igp_range.unwrap_or(&full);
    if in_r.start() > in_r.end() || igp_r.start() > igp_r.end() {
        return None;
    }

    let valid_in = match out_med_range {
        Some(out_r) => {
            let pre = med_transform.preimage(out_r)?;
            intersect_u32_range(in_r, &pre)?
        }
        None => in_r.clone(),
    };

    let Some(sum_r) = med_plus_igp_range else {
        let in_med = pick_u32_from_range(&valid_in, preferred_med);
        let igp = pick_u32_from_range(igp_r, preferred_igp);
        return Some((in_med, igp));
    };

    let sum_lo = *sum_r.start();
    let sum_hi = *sum_r.end();
    if sum_lo > sum_hi {
        return None;
    }

    let igp_lo = *igp_r.start();
    let igp_hi = *igp_r.end();

    let req_out_lo = sum_lo.saturating_sub(igp_hi);
    let req_out_hi = if sum_hi == u32::MAX {
        u32::MAX
    } else if sum_hi < igp_lo {
        return None;
    } else {
        sum_hi - igp_lo
    };
    if req_out_lo > req_out_hi {
        return None;
    }

    let pre_sum = med_transform.preimage(&(req_out_lo..=req_out_hi))?;
    let feas_in = intersect_u32_range(&valid_in, &pre_sum)?;
    let in_med = pick_u32_from_range(&feas_in, preferred_med);
    let out_med = med_transform.eval(in_med);

    let feas_igp_lo = igp_lo.max(sum_lo.saturating_sub(out_med));
    let feas_igp_hi = if sum_hi == u32::MAX {
        igp_hi
    } else {
        igp_hi.min(sum_hi.saturating_sub(out_med))
    };
    if feas_igp_lo > feas_igp_hi {
        return None;
    }
    let igp = pick_u32_from_range(&(feas_igp_lo..=feas_igp_hi), preferred_igp);
    Some((in_med, igp))
}

/// Finds a concrete `(in_med, igp_metric)` pair where two policies' `med_plus_igp`
/// values diverge (`t_a.eval(in_med).saturating_add(igp) != t_b.eval(in_med).saturating_add(igp)`).
#[allow(dead_code)] // Wired into transfer_bdd.rs / mod.rs in Phase 5.
#[must_use]
pub(crate) fn find_diverging_med_plus_igp(
    t_a: Uint32AffineTransform,
    t_b: Uint32AffineTransform,
    in_med_range: &RangeInclusive<u32>,
    igp_range: &RangeInclusive<u32>,
    preferred_med: u32,
    preferred_igp: u32,
) -> Option<(u32, u32)> {
    if igp_range.start() > igp_range.end() {
        return None;
    }
    let in_med = t_a.find_diverging(t_b, in_med_range, preferred_med)?;
    let out_a = t_a.eval(in_med);
    let out_b = t_b.eval(in_med);
    let igp_lo = *igp_range.start();
    // Only if `out_a.saturating_add(igp_lo) == out_b.saturating_add(igp_lo) == u32::MAX`
    // can saturation mask the difference for all `igp >= igp_lo`.
    if out_a.saturating_add(igp_lo) == out_b.saturating_add(igp_lo) {
        return None;
    }
    let igp = if out_a.saturating_add(preferred_igp) != out_b.saturating_add(preferred_igp)
        && igp_range.contains(&preferred_igp)
    {
        preferred_igp
    } else {
        igp_lo
    };
    Some((in_med, igp))
}

// ---------------------------------------------------------------------------
// Legacy Unit-Slope `Uint32Transform` (kept compatible until Phase 5 switchover)
// ---------------------------------------------------------------------------

/// Exact closed-form representation of any sequence of BGP saturating 32-bit
/// unsigned operations (`Set`, `Add`, `Subtract`): `f(x) = clamp(x + delta, lo, hi)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Uint32Transform {
    delta: i64,
    lo: u32,
    hi: u32,
}

impl Default for Uint32Transform {
    fn default() -> Self {
        Self::identity()
    }
}

impl Uint32Transform {
    pub(crate) const fn identity() -> Self {
        Self {
            delta: 0,
            lo: 0,
            hi: u32::MAX,
        }
    }

    pub(crate) const fn constant(v: u32) -> Self {
        Self {
            delta: 0,
            lo: v,
            hi: v,
        }
    }

    pub(crate) fn apply_op(self, op: Uint32Op) -> Self {
        let max_shift = i64::from(u32::MAX) + 1;
        match op {
            Uint32Op::Set(v) => Self::constant(v),
            Uint32Op::Add(d) => Self {
                delta: (self.delta + i64::from(d)).clamp(-max_shift, max_shift),
                lo: self.lo.saturating_add(d),
                hi: self.hi.saturating_add(d),
            },
            Uint32Op::Subtract(d) => Self {
                delta: (self.delta - i64::from(d)).clamp(-max_shift, max_shift),
                lo: self.lo.saturating_sub(d),
                hi: self.hi.saturating_sub(d),
            },
        }
    }

    #[allow(dead_code)]
    pub(crate) fn eval(self, x: u32) -> u32 {
        let shifted = i64::from(x) + self.delta;
        let clamped = shifted.clamp(i64::from(self.lo), i64::from(self.hi));
        u32::try_from(clamped).unwrap_or(self.hi)
    }

    #[allow(dead_code)]
    pub(crate) fn preimage(self, out_range: &RangeInclusive<u32>) -> Option<RangeInclusive<u32>> {
        Uint32AffineTransform::from_unit_transform(self).preimage(out_range)
    }

    pub(crate) fn solve(
        self,
        input_range: Option<&RangeInclusive<u32>>,
        output_range: Option<&RangeInclusive<u32>>,
        preferred: u32,
    ) -> Option<u32> {
        Uint32AffineTransform::from_unit_transform(self).solve(input_range, output_range, preferred)
    }

    pub(crate) fn find_diverging(
        self,
        other: Self,
        input_range: &RangeInclusive<u32>,
        preferred: u32,
    ) -> Option<u32> {
        Uint32AffineTransform::from_unit_transform(self).find_diverging(
            Uint32AffineTransform::from_unit_transform(other),
            input_range,
            preferred,
        )
    }
}

pub(crate) fn intersect_u32_range(
    a: &RangeInclusive<u32>,
    b: &RangeInclusive<u32>,
) -> Option<RangeInclusive<u32>> {
    let lo = (*a.start()).max(*b.start());
    let hi = (*a.end()).min(*b.end());
    (lo <= hi).then_some(lo..=hi)
}

pub(crate) fn pick_u32_from_range(range: &RangeInclusive<u32>, preferred: u32) -> u32 {
    if range.contains(&preferred) {
        preferred
    } else {
        *range.start()
    }
}

pub(crate) fn solve_scalar_u32(
    input_range: Option<&RangeInclusive<u32>>,
    overwritten: Option<u32>,
    output_range: Option<&RangeInclusive<u32>>,
    preferred: u32,
) -> Option<u32> {
    let full = 0..=u32::MAX;
    let in_r = input_range.unwrap_or(&full);
    if in_r.start() > in_r.end() {
        return None;
    }
    match (overwritten, output_range) {
        (Some(val), Some(out_r)) => out_r
            .contains(&val)
            .then(|| pick_u32_from_range(in_r, preferred)),
        (Some(_) | None, None) => Some(pick_u32_from_range(in_r, preferred)),
        (None, Some(out_r)) => {
            let inter = intersect_u32_range(in_r, out_r)?;
            Some(pick_u32_from_range(&inter, preferred))
        }
    }
}

/// Concrete value for an optional route attribute (`color`, `color2`, `weight`, `source_vrf`,
/// `next_hop_interface`), avoiding nested `Option<Option<T>>` return types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[allow(dead_code)] // Wired into transfer_bdd.rs / mod.rs in Phase 5.
pub(crate) enum OptionalAtom<T> {
    /// Attribute is unset (`None`).
    Unset,
    /// Attribute carries concrete value `T`.
    Set(T),
}

#[allow(dead_code)] // Wired into transfer_bdd.rs / mod.rs in Phase 5.
impl<T> OptionalAtom<T> {
    /// Converts this atom into `Option<T>`.
    #[must_use]
    pub(crate) fn into_option(self) -> Option<T> {
        match self {
            Self::Unset => None,
            Self::Set(v) => Some(v),
        }
    }
}

/// Solves an optional `u32` attribute (`color`, `color2`, `weight`) given optional input
/// range, optional policy overwrite (`set_color`/`set_weight`), and optional output range.
#[allow(dead_code)] // Wired into transfer_bdd.rs / mod.rs in Phase 5.
#[must_use]
pub(crate) fn solve_optional_u32(
    input_range: Option<&RangeInclusive<u32>>,
    overwritten: Option<u32>,
    output_range: Option<&RangeInclusive<u32>>,
    preferred: Option<u32>,
) -> Option<OptionalAtom<u32>> {
    if let Some(in_r) = input_range {
        if in_r.start() > in_r.end() {
            return None;
        }
        return solve_scalar_u32(
            Some(in_r),
            overwritten,
            output_range,
            preferred.unwrap_or_else(|| *in_r.start()),
        )
        .map(OptionalAtom::Set);
    }
    let pref_atom = preferred.map_or(OptionalAtom::Unset, OptionalAtom::Set);
    match (overwritten, output_range) {
        (Some(val), Some(out_r)) => out_r.contains(&val).then_some(pref_atom),
        (Some(_) | None, None) => Some(pref_atom),
        (None, Some(out_r)) => {
            if out_r.start() > out_r.end() {
                return None;
            }
            Some(OptionalAtom::Set(pick_u32_from_range(
                out_r,
                preferred.unwrap_or_else(|| *out_r.start()),
            )))
        }
    }
}

/// Finds a concrete [`OptionalAtom<u32>`] input where two optional `set_*` writes (`color`,
/// `color2`, `weight`) diverge.
#[allow(dead_code)] // Wired into transfer_bdd.rs / mod.rs in Phase 5.
#[must_use]
pub(crate) fn find_diverging_optional_u32(
    input_range: Option<&RangeInclusive<u32>>,
    set_a: Option<u32>,
    set_b: Option<u32>,
) -> Option<OptionalAtom<u32>> {
    match (set_a, set_b) {
        (None, None) => None,
        (Some(a), Some(b)) => {
            if a == b {
                None
            } else if let Some(in_r) = input_range {
                (in_r.start() <= in_r.end()).then_some(OptionalAtom::Set(*in_r.start()))
            } else {
                Some(OptionalAtom::Unset)
            }
        }
        (Some(v), None) | (None, Some(v)) => {
            if let Some(in_r) = input_range {
                pick_u32_not_equal(in_r, v, *in_r.start()).map(OptionalAtom::Set)
            } else {
                // `Unset` as input yields `Some(v)` on one side and `None` on the other!
                Some(OptionalAtom::Unset)
            }
        }
    }
}

fn pick_u32_not_equal(range: &RangeInclusive<u32>, forbidden: u32, preferred: u32) -> Option<u32> {
    if range.start() > range.end() {
        return None;
    }
    if preferred != forbidden && range.contains(&preferred) {
        return Some(preferred);
    }
    if *range.start() != forbidden {
        return Some(*range.start());
    }
    if *range.end() != forbidden {
        return Some(*range.end());
    }
    None
}

pub(crate) fn solve_origin(
    input_origins: Option<&BTreeSet<BgpOrigin>>,
    overwritten: Option<BgpOrigin>,
    output_origins: Option<&BTreeSet<BgpOrigin>>,
) -> Option<BgpOrigin> {
    let all = BTreeSet::from([BgpOrigin::Igp, BgpOrigin::Egp, BgpOrigin::Incomplete]);
    let in_set = input_origins.unwrap_or(&all);
    if in_set.is_empty() {
        return None;
    }
    let pick = |set: &BTreeSet<BgpOrigin>| -> Option<BgpOrigin> {
        if set.contains(&DEFAULT_ORIGIN) {
            Some(DEFAULT_ORIGIN)
        } else {
            set.iter().next().copied()
        }
    };
    match (overwritten, output_origins) {
        (Some(val), Some(out_set)) => out_set.contains(&val).then(|| pick(in_set)).flatten(),
        (Some(_) | None, None) => pick(in_set),
        (None, Some(out_set)) => {
            let inter: BTreeSet<BgpOrigin> = in_set.intersection(out_set).copied().collect();
            pick(&inter)
        }
    }
}

pub(crate) fn complement_u32_range(range: &RangeInclusive<u32>) -> Vec<RangeInclusive<u32>> {
    let mut out = Vec::new();
    if *range.start() > 0 {
        out.push(0..=(*range.start() - 1));
    }
    if *range.end() < u32::MAX {
        out.push((*range.end() + 1)..=u32::MAX);
    }
    out
}

pub(crate) fn apply_diverging_scalar(
    route: &mut SymbolicBgpRoute,
    sa: &SymbolicPathState,
    sb: &SymbolicPathState,
    input: &BgpRouteConstraints,
) -> bool {
    let full = 0..=u32::MAX;
    if let Some(lp) = sa.local_preference.find_diverging(
        sb.local_preference,
        input.local_preference.as_ref().unwrap_or(&full),
        DEFAULT_LOCAL_PREFERENCE,
    ) {
        route.local_preference = lp;
        return true;
    }
    if let Some(med) =
        sa.metric
            .find_diverging(sb.metric, input.med.as_ref().unwrap_or(&full), DEFAULT_MED)
    {
        route.med = med;
        return true;
    }
    if let Some(tag) = find_diverging_u32(
        input.tag.as_ref().unwrap_or(&full),
        sa.set_tag,
        sb.set_tag,
        DEFAULT_TAG,
    ) {
        route.tag = tag;
        return true;
    }
    if let Some(origin) =
        find_diverging_origin(input.origins.as_ref(), sa.set_origin, sb.set_origin)
    {
        route.origin = origin;
        return true;
    }
    false
}

fn find_diverging_u32(
    input_range: &RangeInclusive<u32>,
    set_a: Option<u32>,
    set_b: Option<u32>,
    preferred: u32,
) -> Option<u32> {
    match (set_a, set_b) {
        (None, None) => None,
        (Some(a), Some(b)) => (a != b).then(|| pick_u32_from_range(input_range, preferred)),
        (Some(v), None) | (None, Some(v)) => pick_u32_not_equal(input_range, v, preferred),
    }
}

fn find_diverging_origin(
    input_origins: Option<&BTreeSet<BgpOrigin>>,
    set_a: Option<BgpOrigin>,
    set_b: Option<BgpOrigin>,
) -> Option<BgpOrigin> {
    let all = BTreeSet::from([BgpOrigin::Igp, BgpOrigin::Egp, BgpOrigin::Incomplete]);
    let allowed = input_origins.unwrap_or(&all);
    match (set_a, set_b) {
        (None, None) => None,
        (Some(a), Some(b)) => (a != b).then(|| allowed.iter().next().copied()).flatten(),
        (Some(v), None) | (None, Some(v)) => allowed.iter().copied().find(|&o| o != v),
    }
}

// ---------------------------------------------------------------------------
// Finite Interval / Atom Partitions & `BddArena` Encoders for Metadata & Conditions
// ---------------------------------------------------------------------------

/// Normalizes a VRF / routing-instance token identically to `hier_config_ir::routing`.
#[must_use]
pub(crate) fn normalize_vrf_instance_name(raw: &str) -> &str {
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("master")
        || trimmed.eq_ignore_ascii_case("inet.0")
        || trimmed.eq_ignore_ascii_case("inet6.0")
        || trimmed.eq_ignore_ascii_case("master.inet.0")
        || trimmed.eq_ignore_ascii_case("master.inet6.0")
    {
        DEFAULT_VRF
    } else {
        trimmed
            .strip_suffix(".inet.0")
            .or_else(|| trimmed.strip_suffix(".inet6.0"))
            .unwrap_or(trimmed)
    }
}

fn parse_negated_condition(raw: &str) -> (&str, bool) {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix('!') {
        (rest.trim(), true)
    } else {
        (trimmed, false)
    }
}

/// Finite partition of `0..=u32::MAX` across all referenced [`RouteMetricMatch`]
/// intervals (`[target - dev ..= target + dev]`) and optional input MED bounds.
#[derive(Debug, Clone)]
#[allow(dead_code)] // Wired into transfer_bdd.rs / mod.rs in Phase 5.
pub(crate) struct MetricIntervalBasis {
    pub(crate) intervals: Vec<RangeInclusive<u32>>,
}

#[allow(dead_code)] // Wired into transfer_bdd.rs / mod.rs in Phase 5.
impl MetricIntervalBasis {
    /// Builds elementary disjoint `u32` metric intervals from `matches` and optional `input_med`.
    #[must_use]
    pub(crate) fn build(
        matches: &[RouteMetricMatch],
        input_med: Option<&RangeInclusive<u32>>,
    ) -> Self {
        let mut cuts: BTreeSet<u32> = BTreeSet::from([0u32]);
        let mut add_range = |lo: u32, hi: u32| {
            if lo <= hi {
                cuts.insert(lo);
                if hi < u32::MAX {
                    cuts.insert(hi + 1);
                }
            }
        };
        if let Some(r) = input_med {
            add_range(*r.start(), *r.end());
        }
        for mm in matches {
            let lo = mm.target.saturating_sub(mm.deviation);
            let hi = mm.target.saturating_add(mm.deviation);
            add_range(lo, hi);
        }
        let pts: Vec<u32> = cuts.into_iter().collect();
        let mut intervals = Vec::with_capacity(pts.len());
        for (idx, &lo) in pts.iter().enumerate() {
            let hi = pts.get(idx + 1).map_or(u32::MAX, |&next| next - 1);
            let r = lo..=hi;
            if input_med.is_none_or(|ir| intersect_u32_range(ir, &r).is_some()) {
                intervals.push(r);
            }
        }
        Self { intervals }
    }

    #[must_use]
    pub(crate) const fn encode_in_bdd(&self, var_base: BddVar) -> MetricIntervalBddEncoding {
        MetricIntervalBddEncoding {
            var_base,
            num_vars: bits_for_domain(self.intervals.len()),
            num_intervals: self.intervals.len(),
        }
    }

    /// Returns a canonical representative `u32` metric value for interval `idx`.
    #[must_use]
    pub(crate) fn representative(&self, idx: usize) -> Option<u32> {
        self.intervals
            .get(idx)
            .map(|r| pick_u32_from_range(r, DEFAULT_MED))
    }
}

/// Logarithmic [`BddArena`] encoding for [`MetricIntervalBasis`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)] // Wired into transfer_bdd.rs / mod.rs in Phase 5.
pub(crate) struct MetricIntervalBddEncoding {
    pub(crate) var_base: BddVar,
    pub(crate) num_vars: u8,
    pub(crate) num_intervals: usize,
}

#[allow(dead_code)] // Wired into transfer_bdd.rs / mod.rs in Phase 5.
impl MetricIntervalBddEncoding {
    #[must_use]
    pub(crate) const fn next_var(self) -> BddVar {
        self.var_base.saturating_add(self.num_vars as BddVar)
    }

    /// Encodes the valid metric interval domain.
    ///
    /// # Errors
    /// Returns [`BddLimitError`] if `arena` exceeds its node budget.
    pub(crate) fn valid_domain_bdd(self, arena: &mut BddArena) -> Result<BddId, BddLimitError> {
        encode_valid_domain(arena, self.var_base, self.num_vars, self.num_intervals)
    }

    /// Encodes `mm.matches(metric, is_external)` into a [`BddId`], combining metric
    /// interval membership with `external_var` when `mm.external_only` is `true`.
    ///
    /// # Errors
    /// Returns [`BddLimitError`] if `arena` exceeds its node budget.
    pub(crate) fn encode_metric_match(
        self,
        arena: &mut BddArena,
        basis: &MetricIntervalBasis,
        mm: RouteMetricMatch,
        external_bdd: BddId,
    ) -> Result<BddId, BddLimitError> {
        let mut acc = BddId::FALSE;
        for (idx, interval) in basis.intervals.iter().enumerate() {
            // Because `basis` was cut at `[target - dev ..= target + dev]`, every value in
            // `interval` has the same membership outcome.
            if mm.matches(*interval.start(), true)
                && let Ok(ord) = u32::try_from(idx)
            {
                let cube = encode_ordinal(arena, self.var_base, self.num_vars, ord)?;
                acc = arena.or(acc, cube)?;
            }
        }
        if mm.external_only {
            arena.and(acc, external_bdd)
        } else {
            Ok(acc)
        }
    }

    /// Decodes the matched metric interval from a BDD variable assignment.
    #[must_use]
    pub(crate) fn decode_interval(
        self,
        basis: &MetricIntervalBasis,
        assignment: impl Fn(BddVar) -> bool,
    ) -> Option<&RangeInclusive<u32>> {
        let ord = decode_ordinal(self.var_base, self.num_vars, assignment);
        basis.intervals.get(ord as usize)
    }
}

/// Finite symbolic partition for optional `u32` metadata attributes (`color`, `color2`, `weight`).
#[derive(Debug, Clone)]
#[allow(dead_code)] // Wired into transfer_bdd.rs / mod.rs in Phase 5.
pub(crate) struct OptionalU32Basis {
    pub(crate) atoms: Vec<Option<u32>>,
}

#[allow(dead_code)] // Wired into transfer_bdd.rs / mod.rs in Phase 5.
impl OptionalU32Basis {
    /// Builds a finite partition containing `None` (when unconstrained), all referenced literal
    /// values, and one fresh sentinel value outside `literals` for negated / unmatched branches.
    #[must_use]
    pub(crate) fn build(
        literals: &BTreeSet<u32>,
        input_range: Option<&RangeInclusive<u32>>,
    ) -> Self {
        let mut atoms = Vec::new();
        if input_range.is_none() {
            atoms.push(None);
        }
        for &v in literals {
            if input_range.is_none_or(|r| r.contains(&v)) {
                atoms.push(Some(v));
            }
        }
        // Pick a fresh sentinel value not in `literals` (within `input_range` if constrained).
        let sentinel = if let Some(r) = input_range {
            if r.start() <= r.end() {
                (*r.start()..=*r.end()).find(|v| !literals.contains(v))
            } else {
                None
            }
        } else {
            (0u32..=u32::MAX).find(|v| !literals.contains(v))
        };
        if let Some(s) = sentinel {
            atoms.push(Some(s));
        }
        Self { atoms }
    }

    #[must_use]
    pub(crate) const fn encode_in_bdd(&self, var_base: BddVar) -> OptionalU32BddEncoding {
        OptionalU32BddEncoding {
            var_base,
            num_vars: bits_for_domain(self.atoms.len()),
            num_atoms: self.atoms.len(),
        }
    }
}

/// Logarithmic [`BddArena`] encoding for [`OptionalU32Basis`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)] // Wired into transfer_bdd.rs / mod.rs in Phase 5.
pub(crate) struct OptionalU32BddEncoding {
    pub(crate) var_base: BddVar,
    pub(crate) num_vars: u8,
    pub(crate) num_atoms: usize,
}

#[allow(dead_code)] // Wired into transfer_bdd.rs / mod.rs in Phase 5.
impl OptionalU32BddEncoding {
    #[must_use]
    pub(crate) const fn next_var(self) -> BddVar {
        self.var_base.saturating_add(self.num_vars as BddVar)
    }

    /// Encodes `ctx.attr == Some(target)`.
    ///
    /// # Errors
    /// Returns [`BddLimitError`] if `arena` exceeds its node budget.
    pub(crate) fn encode_eq(
        self,
        arena: &mut BddArena,
        basis: &OptionalU32Basis,
        target: u32,
    ) -> Result<BddId, BddLimitError> {
        for (idx, &atom) in basis.atoms.iter().enumerate() {
            if atom == Some(target)
                && let Ok(ord) = u32::try_from(idx)
            {
                return encode_ordinal(arena, self.var_base, self.num_vars, ord);
            }
        }
        Ok(BddId::FALSE)
    }

    /// Encodes the valid domain of this optional `u32` basis.
    ///
    /// # Errors
    /// Returns [`BddLimitError`] if `arena` exceeds its node budget.
    pub(crate) fn valid_domain_bdd(self, arena: &mut BddArena) -> Result<BddId, BddLimitError> {
        encode_valid_domain(arena, self.var_base, self.num_vars, self.num_atoms)
    }

    /// Decodes a concrete [`OptionalAtom<u32>`] value from a BDD variable assignment.
    #[must_use]
    pub(crate) fn decode(
        self,
        basis: &OptionalU32Basis,
        assignment: impl Fn(BddVar) -> bool,
    ) -> Option<OptionalAtom<u32>> {
        let ord = decode_ordinal(self.var_base, self.num_vars, assignment);
        basis
            .atoms
            .get(ord as usize)
            .copied()
            .map(|opt| opt.map_or(OptionalAtom::Unset, OptionalAtom::Set))
    }
}

/// Canonical `&'static str` protocol names supported by `RoutePolicyContext::protocol`.
const KNOWN_PROTOCOLS: [&str; 8] = [
    "bgp",
    "connected",
    "static",
    "ospf",
    "isis",
    "evpn",
    "aggregate",
    "local",
];

/// Finite symbolic partition for `RoutePolicyContext::protocol` (`match_protocols`).
#[derive(Debug, Clone)]
#[allow(dead_code)] // Wired into transfer_bdd.rs / mod.rs in Phase 5.
pub(crate) struct ProtocolBasis {
    pub(crate) protocols: Vec<&'static str>,
}

#[allow(dead_code)] // Wired into transfer_bdd.rs / mod.rs in Phase 5.
impl ProtocolBasis {
    /// Builds a finite protocol basis (always starting with `"bgp"` as index 0 when allowed).
    #[must_use]
    pub(crate) fn build(allowed: Option<&BTreeSet<String>>) -> Self {
        let protocols: Vec<&'static str> = KNOWN_PROTOCOLS
            .into_iter()
            .filter(|&p| {
                allowed.is_none_or(|set| set.iter().any(|tok| route_protocol_token_matches(tok, p)))
            })
            .collect();
        Self { protocols }
    }

    #[must_use]
    pub(crate) const fn encode_in_bdd(&self, var_base: BddVar) -> ProtocolBddEncoding {
        ProtocolBddEncoding {
            var_base,
            num_vars: bits_for_domain(self.protocols.len()),
            num_protocols: self.protocols.len(),
        }
    }
}

/// Logarithmic [`BddArena`] encoding for [`ProtocolBasis`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)] // Wired into transfer_bdd.rs / mod.rs in Phase 5.
pub(crate) struct ProtocolBddEncoding {
    pub(crate) var_base: BddVar,
    pub(crate) num_vars: u8,
    pub(crate) num_protocols: usize,
}

#[allow(dead_code)] // Wired into transfer_bdd.rs / mod.rs in Phase 5.
impl ProtocolBddEncoding {
    #[must_use]
    pub(crate) const fn next_var(self) -> BddVar {
        self.var_base.saturating_add(self.num_vars as BddVar)
    }

    /// Encodes the valid domain of this protocol basis.
    ///
    /// # Errors
    /// Returns [`BddLimitError`] if `arena` exceeds its node budget.
    pub(crate) fn valid_domain_bdd(self, arena: &mut BddArena) -> Result<BddId, BddLimitError> {
        encode_valid_domain(arena, self.var_base, self.num_vars, self.num_protocols)
    }

    /// Encodes `stmt.match_protocols` using [`route_protocol_token_matches`].
    ///
    /// # Errors
    /// Returns [`BddLimitError`] if `arena` exceeds its node budget.
    pub(crate) fn encode_match_protocols(
        self,
        arena: &mut BddArena,
        basis: &ProtocolBasis,
        match_protocols: &[String],
    ) -> Result<BddId, BddLimitError> {
        if match_protocols.is_empty() {
            return self.valid_domain_bdd(arena);
        }
        let mut acc = BddId::FALSE;
        for (idx, &proto) in basis.protocols.iter().enumerate() {
            if match_protocols
                .iter()
                .any(|mp| route_protocol_token_matches(mp, proto))
                && let Ok(ord) = u32::try_from(idx)
            {
                let cube = encode_ordinal(arena, self.var_base, self.num_vars, ord)?;
                acc = arena.or(acc, cube)?;
            }
        }
        Ok(acc)
    }

    /// Decodes a concrete `&'static str` protocol name from a BDD variable assignment.
    #[must_use]
    pub(crate) fn decode(
        self,
        basis: &ProtocolBasis,
        assignment: impl Fn(BddVar) -> bool,
    ) -> Option<&'static str> {
        let ord = decode_ordinal(self.var_base, self.num_vars, assignment);
        basis.protocols.get(ord as usize).copied()
    }
}

const ALL_SOURCE_PROTOCOLS: [RouteSourceProtocol; 8] = [
    RouteSourceProtocol::Bgp,
    RouteSourceProtocol::Connected,
    RouteSourceProtocol::Static,
    RouteSourceProtocol::Ospf,
    RouteSourceProtocol::Rip,
    RouteSourceProtocol::EigrpInternal,
    RouteSourceProtocol::EigrpExternal,
    RouteSourceProtocol::Isis,
];

/// Finite symbolic partition for `RoutePolicyContext::source_protocol` (`match_source_protocols`).
#[derive(Debug, Clone)]
#[allow(dead_code)] // Wired into transfer_bdd.rs / mod.rs in Phase 5.
pub(crate) struct SourceProtocolBasis {
    pub(crate) protocols: Vec<RouteSourceProtocol>,
}

#[allow(dead_code)] // Wired into transfer_bdd.rs / mod.rs in Phase 5.
impl SourceProtocolBasis {
    #[must_use]
    pub(crate) fn build(allowed: Option<&BTreeSet<RouteSourceProtocol>>) -> Self {
        let protocols: Vec<RouteSourceProtocol> = ALL_SOURCE_PROTOCOLS
            .into_iter()
            .filter(|sp| allowed.is_none_or(|set| set.contains(sp)))
            .collect();
        Self { protocols }
    }

    #[must_use]
    pub(crate) const fn encode_in_bdd(&self, var_base: BddVar) -> SourceProtocolBddEncoding {
        SourceProtocolBddEncoding {
            var_base,
            num_vars: bits_for_domain(self.protocols.len()),
            num_protocols: self.protocols.len(),
        }
    }
}

/// Logarithmic [`BddArena`] encoding for [`SourceProtocolBasis`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)] // Wired into transfer_bdd.rs / mod.rs in Phase 5.
pub(crate) struct SourceProtocolBddEncoding {
    pub(crate) var_base: BddVar,
    pub(crate) num_vars: u8,
    pub(crate) num_protocols: usize,
}

#[allow(dead_code)] // Wired into transfer_bdd.rs / mod.rs in Phase 5.
impl SourceProtocolBddEncoding {
    #[must_use]
    pub(crate) const fn next_var(self) -> BddVar {
        self.var_base.saturating_add(self.num_vars as BddVar)
    }

    /// Encodes the valid domain of this source-protocol basis.
    ///
    /// # Errors
    /// Returns [`BddLimitError`] if `arena` exceeds its node budget.
    pub(crate) fn valid_domain_bdd(self, arena: &mut BddArena) -> Result<BddId, BddLimitError> {
        encode_valid_domain(arena, self.var_base, self.num_vars, self.num_protocols)
    }

    /// Encodes `stmt.match_source_protocols`.
    ///
    /// # Errors
    /// Returns [`BddLimitError`] if `arena` exceeds its node budget.
    pub(crate) fn encode_match_source_protocols(
        self,
        arena: &mut BddArena,
        basis: &SourceProtocolBasis,
        match_source_protocols: &[RouteSourceProtocol],
    ) -> Result<BddId, BddLimitError> {
        if match_source_protocols.is_empty() {
            return self.valid_domain_bdd(arena);
        }
        let mut acc = BddId::FALSE;
        for (idx, sp) in basis.protocols.iter().enumerate() {
            if match_source_protocols.contains(sp)
                && let Ok(ord) = u32::try_from(idx)
            {
                let cube = encode_ordinal(arena, self.var_base, self.num_vars, ord)?;
                acc = arena.or(acc, cube)?;
            }
        }
        Ok(acc)
    }

    /// Decodes a concrete [`RouteSourceProtocol`] from a BDD variable assignment.
    #[must_use]
    pub(crate) fn decode(
        self,
        basis: &SourceProtocolBasis,
        assignment: impl Fn(BddVar) -> bool,
    ) -> Option<RouteSourceProtocol> {
        let ord = decode_ordinal(self.var_base, self.num_vars, assignment);
        basis.protocols.get(ord as usize).copied()
    }
}

const SENTINEL_VRF: &str = "__other_vrf__";

/// Finite symbolic partition for `RoutePolicyContext::source_vrf` (`match_instances`).
#[derive(Debug, Clone)]
#[allow(dead_code)] // Wired into transfer_bdd.rs / mod.rs in Phase 5.
pub(crate) struct VrfInstanceBasis {
    /// Canonical VRF names (`None` represents `DEFAULT_VRF` / `"default"`).
    pub(crate) vrfs: Vec<Option<String>>,
}

#[allow(dead_code)] // Wired into transfer_bdd.rs / mod.rs in Phase 5.
impl VrfInstanceBasis {
    #[must_use]
    pub(crate) fn build(referenced_instances: &BTreeSet<String>, pinned_vrf: Option<&str>) -> Self {
        if let Some(pinned) = pinned_vrf {
            let norm = normalize_vrf_instance_name(pinned);
            let val = if norm == DEFAULT_VRF {
                None
            } else {
                Some(norm.to_string())
            };
            return Self { vrfs: vec![val] };
        }
        let mut vrfs = vec![None]; // Index 0 = default VRF (`None` -> `"default"`).
        let mut seen: BTreeSet<String> = BTreeSet::from([DEFAULT_VRF.to_string()]);
        for raw in referenced_instances {
            let norm = normalize_vrf_instance_name(raw);
            if seen.insert(norm.to_string()) {
                vrfs.push(Some(norm.to_string()));
            }
        }
        if !referenced_instances.is_empty() && !seen.contains(SENTINEL_VRF) {
            vrfs.push(Some(SENTINEL_VRF.to_string()));
        }
        Self { vrfs }
    }

    #[must_use]
    pub(crate) const fn encode_in_bdd(&self, var_base: BddVar) -> VrfInstanceBddEncoding {
        VrfInstanceBddEncoding {
            var_base,
            num_vars: bits_for_domain(self.vrfs.len()),
            num_vrfs: self.vrfs.len(),
        }
    }
}

/// Logarithmic [`BddArena`] encoding for [`VrfInstanceBasis`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)] // Wired into transfer_bdd.rs / mod.rs in Phase 5.
pub(crate) struct VrfInstanceBddEncoding {
    pub(crate) var_base: BddVar,
    pub(crate) num_vars: u8,
    pub(crate) num_vrfs: usize,
}

#[allow(dead_code)] // Wired into transfer_bdd.rs / mod.rs in Phase 5.
impl VrfInstanceBddEncoding {
    #[must_use]
    pub(crate) const fn next_var(self) -> BddVar {
        self.var_base.saturating_add(self.num_vars as BddVar)
    }

    /// Encodes the valid domain of this VRF instance basis.
    ///
    /// # Errors
    /// Returns [`BddLimitError`] if `arena` exceeds its node budget.
    pub(crate) fn valid_domain_bdd(self, arena: &mut BddArena) -> Result<BddId, BddLimitError> {
        encode_valid_domain(arena, self.var_base, self.num_vars, self.num_vrfs)
    }

    /// Encodes `stmt.match_instances`.
    ///
    /// # Errors
    /// Returns [`BddLimitError`] if `arena` exceeds its node budget.
    pub(crate) fn encode_match_instances(
        self,
        arena: &mut BddArena,
        basis: &VrfInstanceBasis,
        match_instances: &[String],
    ) -> Result<BddId, BddLimitError> {
        if match_instances.is_empty() {
            return self.valid_domain_bdd(arena);
        }
        let mut acc = BddId::FALSE;
        for (idx, vrf_opt) in basis.vrfs.iter().enumerate() {
            let eff_vrf = vrf_opt.as_deref().unwrap_or(DEFAULT_VRF);
            if match_instances
                .iter()
                .any(|inst| normalize_vrf_instance_name(inst) == eff_vrf)
                && let Ok(ord) = u32::try_from(idx)
            {
                let cube = encode_ordinal(arena, self.var_base, self.num_vars, ord)?;
                acc = arena.or(acc, cube)?;
            }
        }
        Ok(acc)
    }

    /// Decodes a concrete [`OptionalAtom<String>`] VRF name from a BDD variable assignment.
    #[must_use]
    pub(crate) fn decode(
        self,
        basis: &VrfInstanceBasis,
        assignment: impl Fn(BddVar) -> bool,
    ) -> Option<OptionalAtom<String>> {
        let ord = decode_ordinal(self.var_base, self.num_vars, assignment);
        basis
            .vrfs
            .get(ord as usize)
            .cloned()
            .map(|opt| opt.map_or(OptionalAtom::Unset, OptionalAtom::Set))
    }
}

/// Finite symbolic partition for `next_hop_interface` (`match_interfaces`, case-insensitive).
#[derive(Debug, Clone)]
#[allow(dead_code)] // Wired into transfer_bdd.rs / mod.rs in Phase 5.
pub(crate) struct InterfaceBasis {
    pub(crate) interfaces: Vec<Option<String>>,
}

#[allow(dead_code)] // Wired into transfer_bdd.rs / mod.rs in Phase 5.
impl InterfaceBasis {
    #[must_use]
    pub(crate) fn build(
        referenced_interfaces: &BTreeSet<String>,
        pinned_interface: Option<&str>,
    ) -> Self {
        if let Some(pinned) = pinned_interface {
            return Self {
                interfaces: vec![Some(pinned.to_string())],
            };
        }
        let mut interfaces = vec![None];
        let mut seen_lower: BTreeSet<String> = BTreeSet::new();
        for iface in referenced_interfaces {
            if seen_lower.insert(iface.to_ascii_lowercase()) {
                interfaces.push(Some(iface.clone()));
            }
        }
        Self { interfaces }
    }

    #[must_use]
    pub(crate) const fn encode_in_bdd(&self, var_base: BddVar) -> InterfaceBddEncoding {
        InterfaceBddEncoding {
            var_base,
            num_vars: bits_for_domain(self.interfaces.len()),
            num_interfaces: self.interfaces.len(),
        }
    }
}

/// Logarithmic [`BddArena`] encoding for [`InterfaceBasis`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)] // Wired into transfer_bdd.rs / mod.rs in Phase 5.
pub(crate) struct InterfaceBddEncoding {
    pub(crate) var_base: BddVar,
    pub(crate) num_vars: u8,
    pub(crate) num_interfaces: usize,
}

#[allow(dead_code)] // Wired into transfer_bdd.rs / mod.rs in Phase 5.
impl InterfaceBddEncoding {
    #[must_use]
    pub(crate) const fn next_var(self) -> BddVar {
        self.var_base.saturating_add(self.num_vars as BddVar)
    }

    /// Encodes the valid domain of this interface basis.
    ///
    /// # Errors
    /// Returns [`BddLimitError`] if `arena` exceeds its node budget.
    pub(crate) fn valid_domain_bdd(self, arena: &mut BddArena) -> Result<BddId, BddLimitError> {
        encode_valid_domain(arena, self.var_base, self.num_vars, self.num_interfaces)
    }

    /// Encodes `stmt.match_interfaces` (case-insensitive match against `next_hop_interface`).
    ///
    /// # Errors
    /// Returns [`BddLimitError`] if `arena` exceeds its node budget.
    pub(crate) fn encode_match_interfaces(
        self,
        arena: &mut BddArena,
        basis: &InterfaceBasis,
        match_interfaces: &[String],
    ) -> Result<BddId, BddLimitError> {
        if match_interfaces.is_empty() {
            return self.valid_domain_bdd(arena);
        }
        let mut acc = BddId::FALSE;
        for (idx, iface_opt) in basis.interfaces.iter().enumerate() {
            if let Some(iface) = iface_opt
                && match_interfaces
                    .iter()
                    .any(|m| m.eq_ignore_ascii_case(iface))
                && let Ok(ord) = u32::try_from(idx)
            {
                let cube = encode_ordinal(arena, self.var_base, self.num_vars, ord)?;
                acc = arena.or(acc, cube)?;
            }
        }
        Ok(acc)
    }

    /// Decodes a concrete [`OptionalAtom<String>`] next-hop interface name from a BDD assignment.
    #[must_use]
    pub(crate) fn decode(
        self,
        basis: &InterfaceBasis,
        assignment: impl Fn(BddVar) -> bool,
    ) -> Option<OptionalAtom<String>> {
        let ord = decode_ordinal(self.var_base, self.num_vars, assignment);
        basis
            .interfaces
            .get(ord as usize)
            .cloned()
            .map(|opt| opt.map_or(OptionalAtom::Unset, OptionalAtom::Set))
    }
}

/// Symbolic or RIB-pinned boolean basis for `RouteExistenceCondition` (`match_conditions`).
#[derive(Debug, Clone)]
#[allow(dead_code)] // Wired into transfer_bdd.rs / mod.rs in Phase 5.
pub(crate) struct ConditionBasis {
    /// Ordered unique condition names referenced by policies.
    pub(crate) names: Vec<String>,
    /// When `Some`, pins the exact set of satisfied conditions (e.g. from a converged RIB);
    /// when `None`, every condition in `names` is encoded as a free symbolic [`BddVar`].
    pub(crate) pinned: Option<BTreeSet<String>>,
}

#[allow(dead_code)] // Wired into transfer_bdd.rs / mod.rs in Phase 5.
impl ConditionBasis {
    #[must_use]
    pub(crate) fn build(
        referenced_conditions: &BTreeSet<String>,
        pinned: Option<BTreeSet<String>>,
    ) -> Self {
        Self {
            names: referenced_conditions.iter().cloned().collect(),
            pinned,
        }
    }

    #[must_use]
    pub(crate) fn encode_in_bdd(&self, var_base: BddVar) -> ConditionBddEncoding {
        let num_vars = if self.pinned.is_some() {
            0
        } else {
            u16::try_from(self.names.len()).unwrap_or(u16::MAX)
        };
        ConditionBddEncoding { var_base, num_vars }
    }
}

/// [`BddArena`] encoding for [`ConditionBasis`] (1 `BddVar` per symbolic condition, 0 when pinned).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)] // Wired into transfer_bdd.rs / mod.rs in Phase 5.
pub(crate) struct ConditionBddEncoding {
    pub(crate) var_base: BddVar,
    pub(crate) num_vars: u16,
}

#[allow(dead_code)] // Wired into transfer_bdd.rs / mod.rs in Phase 5.
impl ConditionBddEncoding {
    #[must_use]
    pub(crate) const fn next_var(self) -> BddVar {
        self.var_base.saturating_add(self.num_vars)
    }

    /// Encodes `stmt.match_conditions` (supporting `!cond` negation).
    ///
    /// # Errors
    /// Returns [`BddLimitError`] if `arena` exceeds its node budget.
    pub(crate) fn encode_match_conditions(
        self,
        arena: &mut BddArena,
        basis: &ConditionBasis,
        match_conditions: &[String],
    ) -> Result<BddId, BddLimitError> {
        let mut acc = BddId::TRUE;
        for raw in match_conditions {
            let (cname, negated) = parse_negated_condition(raw);
            let lit = if let Some(ref pinned) = basis.pinned {
                let sat = pinned.contains(cname);
                if sat ^ negated {
                    BddId::TRUE
                } else {
                    BddId::FALSE
                }
            } else if let Ok(idx) = basis.names.binary_search_by(|n| n.as_str().cmp(cname))
                && let Ok(offset) = BddVar::try_from(idx)
            {
                arena.literal(self.var_base + offset, !negated)?
            } else if negated {
                BddId::TRUE
            } else {
                BddId::FALSE
            };
            acc = arena.and(acc, lit)?;
            if acc.is_false() {
                return Ok(BddId::FALSE);
            }
        }
        Ok(acc)
    }

    /// Decodes the concrete set of satisfied `RouteExistenceCondition` names.
    #[must_use]
    pub(crate) fn decode_satisfied_conditions(
        self,
        basis: &ConditionBasis,
        assignment: impl Fn(BddVar) -> bool,
    ) -> BTreeSet<String> {
        if let Some(ref pinned) = basis.pinned {
            return pinned.clone();
        }
        let mut out = BTreeSet::new();
        for (idx, name) in basis.names.iter().enumerate() {
            if let Ok(offset) = BddVar::try_from(idx)
                && assignment(self.var_base + offset)
            {
                out.insert(name.clone());
            }
        }
        out
    }
}

/// Concrete environment assignment decoded from [`EnvPredicateBddEncoding`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)] // Wired into transfer_bdd.rs / mod.rs in Phase 5.
pub(crate) struct ConcreteEnvAssignment {
    pub(crate) metric_interval: RangeInclusive<u32>,
    pub(crate) is_external_route: bool,
    pub(crate) color: Option<u32>,
    pub(crate) color2: Option<u32>,
    pub(crate) protocol: &'static str,
    pub(crate) source_protocol: RouteSourceProtocol,
    pub(crate) source_vrf: Option<String>,
    pub(crate) next_hop_interface: Option<String>,
    pub(crate) satisfied_conditions: BTreeSet<String>,
}

/// Unified symbolic partition for all 8 route-policy environment predicates (`I-01`).
#[derive(Debug, Clone)]
#[allow(dead_code)] // Wired into transfer_bdd.rs / mod.rs in Phase 5.
pub(crate) struct EnvPredicateBasis {
    pub(crate) metric: MetricIntervalBasis,
    pub(crate) color: OptionalU32Basis,
    pub(crate) color2: OptionalU32Basis,
    pub(crate) protocol: ProtocolBasis,
    pub(crate) source_protocol: SourceProtocolBasis,
    pub(crate) source_vrf: VrfInstanceBasis,
    pub(crate) next_hop_interface: InterfaceBasis,
    pub(crate) conditions: ConditionBasis,
    pub(crate) pinned_is_external: Option<bool>,
    pub(crate) needs_external_var: bool,
}

#[allow(dead_code)] // Wired into transfer_bdd.rs / mod.rs in Phase 5.
impl EnvPredicateBasis {
    /// Scans `policies` and builds minimal finite partitions for every referenced
    /// environment predicate (omitting BDD variables for predicates never referenced).
    #[must_use]
    pub(crate) fn from_policies<'a>(
        policies: impl IntoIterator<Item = &'a RoutePolicy>,
        input_med: Option<&RangeInclusive<u32>>,
        pinned_conditions: Option<BTreeSet<String>>,
        pinned_is_external: Option<bool>,
    ) -> Self {
        let mut metric_matches = Vec::new();
        let mut colors = BTreeSet::new();
        let mut secondary_colors = BTreeSet::new();
        let mut instances = BTreeSet::new();
        let mut interfaces = BTreeSet::new();
        let mut cond_names = BTreeSet::new();
        let mut needs_external_var = false;

        for pol in policies {
            for stmt in &pol.statements {
                if let Some(mm) = stmt.match_metric {
                    metric_matches.push(mm);
                    if mm.external_only {
                        needs_external_var = true;
                    }
                }
                if let Some(c) = stmt.match_color {
                    colors.insert(c);
                }
                if let Some(c2) = stmt.match_color2 {
                    secondary_colors.insert(c2);
                }
                for inst in &stmt.match_instances {
                    instances.insert(inst.clone());
                }
                for iface in &stmt.match_interfaces {
                    interfaces.insert(iface.clone());
                }
                for cond in &stmt.match_conditions {
                    let (cname, _) = parse_negated_condition(cond);
                    if !cname.is_empty() {
                        cond_names.insert(cname.to_string());
                    }
                }
            }
        }

        Self {
            metric: MetricIntervalBasis::build(&metric_matches, input_med),
            color: OptionalU32Basis::build(&colors, None),
            color2: OptionalU32Basis::build(&secondary_colors, None),
            protocol: ProtocolBasis::build(None),
            source_protocol: SourceProtocolBasis::build(None),
            source_vrf: VrfInstanceBasis::build(&instances, None),
            next_hop_interface: InterfaceBasis::build(&interfaces, None),
            conditions: ConditionBasis::build(&cond_names, pinned_conditions),
            pinned_is_external,
            needs_external_var,
        }
    }

    /// Allocates contiguous [`BddVar`] blocks starting at `var_base`.
    #[must_use]
    pub(crate) fn encode_in_bdd(&self, var_base: BddVar) -> EnvPredicateBddEncoding {
        let metric = self.metric.encode_in_bdd(var_base);
        let external_var = if self.needs_external_var && self.pinned_is_external.is_none() {
            Some(metric.next_var())
        } else {
            None
        };
        let after_ext = external_var.map_or_else(|| metric.next_var(), |v| v.saturating_add(1));
        let color = self.color.encode_in_bdd(after_ext);
        let color2 = self.color2.encode_in_bdd(color.next_var());
        let protocol = self.protocol.encode_in_bdd(color2.next_var());
        let source_protocol = self.source_protocol.encode_in_bdd(protocol.next_var());
        let source_vrf = self.source_vrf.encode_in_bdd(source_protocol.next_var());
        let next_hop_interface = self.next_hop_interface.encode_in_bdd(source_vrf.next_var());
        let conditions = self.conditions.encode_in_bdd(next_hop_interface.next_var());
        EnvPredicateBddEncoding {
            metric,
            external_var,
            color,
            color2,
            protocol,
            source_protocol,
            source_vrf,
            next_hop_interface,
            conditions,
        }
    }
}

/// Contiguous [`BddArena`] encoding for [`EnvPredicateBasis`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)] // Wired into transfer_bdd.rs / mod.rs in Phase 5.
pub(crate) struct EnvPredicateBddEncoding {
    pub(crate) metric: MetricIntervalBddEncoding,
    pub(crate) external_var: Option<BddVar>,
    pub(crate) color: OptionalU32BddEncoding,
    pub(crate) color2: OptionalU32BddEncoding,
    pub(crate) protocol: ProtocolBddEncoding,
    pub(crate) source_protocol: SourceProtocolBddEncoding,
    pub(crate) source_vrf: VrfInstanceBddEncoding,
    pub(crate) next_hop_interface: InterfaceBddEncoding,
    pub(crate) conditions: ConditionBddEncoding,
}

#[allow(dead_code)] // Wired into transfer_bdd.rs / mod.rs in Phase 5.
impl EnvPredicateBddEncoding {
    #[must_use]
    pub(crate) const fn next_var(self) -> BddVar {
        self.conditions.next_var()
    }

    /// Encodes the conjunction of all valid domains across the environment basis.
    ///
    /// # Errors
    /// Returns [`BddLimitError`] if `arena` exceeds its node budget.
    pub(crate) fn valid_domain_bdd(self, arena: &mut BddArena) -> Result<BddId, BddLimitError> {
        let mut acc = self.metric.valid_domain_bdd(arena)?;
        for dom in [
            self.color.valid_domain_bdd(arena)?,
            self.color2.valid_domain_bdd(arena)?,
            self.protocol.valid_domain_bdd(arena)?,
            self.source_protocol.valid_domain_bdd(arena)?,
            self.source_vrf.valid_domain_bdd(arena)?,
            self.next_hop_interface.valid_domain_bdd(arena)?,
        ] {
            acc = arena.and(acc, dom)?;
        }
        Ok(acc)
    }

    /// Compiles all 8 environment predicates on `stmt` into a single canonical [`BddId`].
    ///
    /// # Errors
    /// Returns [`BddLimitError`] if `arena` exceeds its node budget.
    pub(crate) fn encode_stmt_env_match(
        self,
        arena: &mut BddArena,
        basis: &EnvPredicateBasis,
        stmt: &RoutePolicyStatement,
    ) -> Result<BddId, BddLimitError> {
        let mut acc = BddId::TRUE;

        if let Some(mm) = stmt.match_metric {
            let ext_bdd = match (basis.pinned_is_external, self.external_var) {
                (Some(true), _) => BddId::TRUE,
                (Some(false), _) | (None, None) => BddId::FALSE,
                (None, Some(v)) => arena.var(v)?,
            };
            let b = self
                .metric
                .encode_metric_match(arena, &basis.metric, mm, ext_bdd)?;
            acc = arena.and(acc, b)?;
        }
        if let Some(mc) = stmt.match_color {
            let b = self.color.encode_eq(arena, &basis.color, mc)?;
            acc = arena.and(acc, b)?;
        }
        if let Some(mc2) = stmt.match_color2 {
            let b = self.color2.encode_eq(arena, &basis.color2, mc2)?;
            acc = arena.and(acc, b)?;
        }
        if !stmt.match_protocols.is_empty() {
            let b = self.protocol.encode_match_protocols(
                arena,
                &basis.protocol,
                &stmt.match_protocols,
            )?;
            acc = arena.and(acc, b)?;
        }
        if !stmt.match_source_protocols.is_empty() {
            let b = self.source_protocol.encode_match_source_protocols(
                arena,
                &basis.source_protocol,
                &stmt.match_source_protocols,
            )?;
            acc = arena.and(acc, b)?;
        }
        if !stmt.match_instances.is_empty() {
            let b = self.source_vrf.encode_match_instances(
                arena,
                &basis.source_vrf,
                &stmt.match_instances,
            )?;
            acc = arena.and(acc, b)?;
        }
        if !stmt.match_interfaces.is_empty() {
            let b = self.next_hop_interface.encode_match_interfaces(
                arena,
                &basis.next_hop_interface,
                &stmt.match_interfaces,
            )?;
            acc = arena.and(acc, b)?;
        }
        if !stmt.match_conditions.is_empty() {
            let b = self.conditions.encode_match_conditions(
                arena,
                &basis.conditions,
                &stmt.match_conditions,
            )?;
            acc = arena.and(acc, b)?;
        }
        Ok(acc)
    }

    /// Decodes a [`ConcreteEnvAssignment`] from a BDD variable assignment.
    #[must_use]
    pub(crate) fn decode(
        self,
        basis: &EnvPredicateBasis,
        assignment: impl Fn(BddVar) -> bool,
    ) -> Option<ConcreteEnvAssignment> {
        let metric_interval = self
            .metric
            .decode_interval(&basis.metric, &assignment)?
            .clone();
        let is_external_route = match (basis.pinned_is_external, self.external_var) {
            (Some(v), _) => v,
            (None, Some(v)) => assignment(v),
            (None, None) => false,
        };
        let color = self.color.decode(&basis.color, &assignment)?.into_option();
        let color2 = self
            .color2
            .decode(&basis.color2, &assignment)?
            .into_option();
        let protocol = self.protocol.decode(&basis.protocol, &assignment)?;
        let source_protocol = self
            .source_protocol
            .decode(&basis.source_protocol, &assignment)?;
        let source_vrf = self
            .source_vrf
            .decode(&basis.source_vrf, &assignment)?
            .into_option();
        let next_hop_interface = self
            .next_hop_interface
            .decode(&basis.next_hop_interface, &assignment)?
            .into_option();
        let satisfied_conditions = self
            .conditions
            .decode_satisfied_conditions(&basis.conditions, &assignment);
        Some(ConcreteEnvAssignment {
            metric_interval,
            is_external_route,
            color,
            color2,
            protocol,
            source_protocol,
            source_vrf,
            next_hop_interface,
            satisfied_conditions,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use hier_config_ir::{
        IpPrefix, PolicyEvalEnv, RoutePolicyAction, RoutePolicyContext,
        evaluate_route_policy_with_env,
    };
    use proptest::prelude::*;

    use super::*;

    fn assignment_fn(sat: &[(BddVar, bool)]) -> impl Fn(BddVar) -> bool + '_ {
        move |v| {
            sat.iter()
                .find(|&&(var, _)| var == v)
                .is_some_and(|&(_, b)| b)
        }
    }

    #[test]
    fn affine_transform_exact_preimage_and_modular_infeasibility() {
        // `2 * med + 1 == 10` is unsatisfiable over integers.
        let t_odd = Uint32AffineTransform::identity().apply_affine(2, 1);
        assert_eq!(t_odd.preimage(&(10..=10)), None);
        assert_eq!(t_odd.solve(None, Some(&(10..=10)), 0), None);

        // `2 * med + 10 == 50` -> `med == 20`.
        let t_even = Uint32AffineTransform::identity().apply_affine(2, 10);
        assert_eq!(t_even.preimage(&(50..=50)), Some(20..=20));
        assert_eq!(t_even.solve(None, Some(&(50..=50)), 0), Some(20));

        // `3 * med + 2 in [3..=4]` -> empty (`3*0+2=2`, `3*1+2=5`).
        let t3 = Uint32AffineTransform::identity().apply_affine(3, 2);
        assert_eq!(t3.preimage(&(3..=4)), None);
        assert_eq!(t3.preimage(&(5..=5)), Some(1..=1));

        // Composition with clamping at 0 and u32::MAX:
        // `(x - 100) * 2 + 50`: for x <= 100 -> 50; for x = 125 -> 100.
        let composed = Uint32AffineTransform::identity()
            .apply_op(Uint32Op::Subtract(100))
            .apply_affine(2, 50);
        assert_eq!(composed.eval(0), 50);
        assert_eq!(composed.eval(100), 50);
        assert_eq!(composed.eval(125), 100);
        assert_eq!(composed.preimage(&(50..=50)), Some(0..=100));
        assert_eq!(composed.preimage(&(100..=100)), Some(125..=125));
        assert_eq!(composed.preimage(&(0..=49)), None);
    }

    #[test]
    fn affine_transform_extreme_multiplier_normalization_is_exact() {
        // Chain two large multipliers whose product exceeds u32::MAX:
        // `f(x) = clamp(100_000 * clamp(100_000 * x - 1_000_000, 0, MAX), 0, MAX)`
        let step1 = Uint32AffineTransform::identity().apply_affine(100_000, -1_000_000);
        let step2 = step1.apply_affine(100_000, 0);
        for x in [0u32, 9, 10, 11, 12, 100, u32::MAX] {
            let expected = {
                let y = (i128::from(x) * 100_000 - 1_000_000).clamp(0, i128::from(u32::MAX));
                u32::try_from((y * 100_000).clamp(0, i128::from(u32::MAX))).unwrap()
            };
            assert_eq!(step2.eval(x), expected, "mismatch at x={x}");
        }
    }

    #[test]
    fn affine_transform_find_diverging_detects_slope_and_clamp_diffs() {
        let a = Uint32AffineTransform::identity().apply_affine(2, 10);
        let b = Uint32AffineTransform::identity().apply_affine(3, 0);
        // `2x + 10 == 3x` at `x == 10`, so passing `preferred = 10` must still find a diverging x.
        let x = a.find_diverging(b, &(0..=20), 10).expect("must diverge");
        assert_ne!(a.eval(x), b.eval(x));

        // Identical on restricted range `[10..=10]` -> None.
        assert_eq!(a.find_diverging(b, &(10..=10), 10), None);
    }

    #[test]
    fn med_plus_igp_joint_solver_and_divergence() {
        // `out_med = 2 * in_med + 10`, require `out_med + igp in [100..=100]` with `igp in [20..=30]`.
        // Needs `out_med in [70..=80]` -> `in_med in [30..=35]`.
        let t = Uint32AffineTransform::identity().apply_affine(2, 10);
        let (in_med, igp) = solve_med_plus_igp(
            t,
            Some(&(0..=100)),
            None,
            Some(&(20..=30)),
            Some(&(100..=100)),
            0,
            25,
        )
        .expect("solvable");
        assert!((0..=100).contains(&in_med));
        assert!((20..=30).contains(&igp));
        assert_eq!(t.eval(in_med).saturating_add(igp), 100);

        // Unsatisfiable: `out_med >= 10` and `igp >= 50` cannot sum to `<= 55`.
        assert_eq!(
            solve_med_plus_igp(t, None, None, Some(&(50..=100)), Some(&(0..=55)), 0, 50),
            None
        );

        // Divergence on `med_plus_igp` between `2*med` and `med + 10`.
        let ta = Uint32AffineTransform::identity().apply_affine(2, 0);
        let tb = Uint32AffineTransform::identity().apply_op(Uint32Op::Add(10));
        let (dm, digp) =
            find_diverging_med_plus_igp(ta, tb, &(0..=50), &(5..=20), 10, 10).expect("diverges");
        assert_ne!(
            ta.eval(dm).saturating_add(digp),
            tb.eval(dm).saturating_add(digp)
        );
    }

    #[test]
    fn env_predicate_basis_encodes_and_matches_concrete_ir_evaluator() {
        let mut stmt = RoutePolicyStatement::new(RoutePolicyAction::Permit);
        stmt.match_metric = Some(RouteMetricMatch::with_deviation(100, 15, true));
        stmt.match_color = Some(42);
        stmt.match_color2 = Some(7);
        stmt.match_protocols = vec!["direct".to_string()]; // normalizes to "connected"
        stmt.match_source_protocols = vec![RouteSourceProtocol::Connected];
        stmt.match_instances = vec!["CUST_A.inet.0".to_string()];
        stmt.match_interfaces = vec!["Ethernet1".to_string()];
        stmt.match_conditions = vec!["PRIMARY_UP".to_string(), "!BACKUP_ACTIVE".to_string()];

        let pol = RoutePolicy {
            name: "ENV_TEST".to_string(),
            statements: vec![stmt.clone()],
        };

        let basis = EnvPredicateBasis::from_policies([&pol], None, None, None);
        let enc = basis.encode_in_bdd(0);
        let mut arena = BddArena::new();

        let dom = enc.valid_domain_bdd(&mut arena).expect("bdd budget");
        let stmt_bdd = enc
            .encode_stmt_env_match(&mut arena, &basis, &stmt)
            .expect("bdd budget");
        let feasible = arena.and(dom, stmt_bdd).expect("bdd budget");
        let sat = arena.sat_one(feasible).expect("must be satisfiable");
        let decoded = enc
            .decode(&basis, assignment_fn(&sat))
            .expect("valid assignment");

        assert!(decoded.is_external_route);
        assert_eq!(decoded.color, Some(42));
        assert_eq!(decoded.color2, Some(7));
        assert_eq!(decoded.protocol, "connected");
        assert_eq!(decoded.source_protocol, RouteSourceProtocol::Connected);
        assert_eq!(decoded.source_vrf.as_deref(), Some("CUST_A"));
        assert_eq!(decoded.next_hop_interface.as_deref(), Some("Ethernet1"));
        assert!(decoded.satisfied_conditions.contains("PRIMARY_UP"));
        assert!(!decoded.satisfied_conditions.contains("BACKUP_ACTIVE"));

        // Replay decoded environment through unified concrete IR evaluator!
        let mut ctx = RoutePolicyContext {
            prefix: "10.0.0.0/24".parse::<IpPrefix>().unwrap(),
            local_preference: 100,
            metric: *decoded.metric_interval.start(),
            as_path: Vec::new(),
            communities: BTreeSet::new(),
            next_hop: None,
            origin: Some(BgpOrigin::Igp),
            tag: Some(0),
            color: decoded.color,
            color2: decoded.color2,
            satisfied_conditions: Arc::new(decoded.satisfied_conditions),
            source_vrf: decoded.source_vrf,
            next_hop_self: false,
            protocol: Some(decoded.protocol),
            weight: None,
            source_protocol: Some(decoded.source_protocol),
            is_external_route: decoded.is_external_route,
        };
        let empty_prefix_lists = hier_config_ir::CatalogMap::new();
        let empty_comm_lists = hier_config_ir::CatalogMap::new();
        let empty_as_lists = hier_config_ir::CatalogMap::new();
        let env = PolicyEvalEnv::new(&empty_prefix_lists, &empty_comm_lists, &empty_as_lists)
            .with_next_hop_interface(decoded.next_hop_interface.as_deref());
        assert!(evaluate_route_policy_with_env(&pol, &mut ctx, &env));

        // Pinned condition set missing PRIMARY_UP makes the statement unsatisfiable.
        let pinned_basis = EnvPredicateBasis::from_policies(
            [&pol],
            None,
            Some(BTreeSet::from(["OTHER_COND".to_string()])),
            None,
        );
        let pinned_enc = pinned_basis.encode_in_bdd(0);
        let mut arena2 = BddArena::new();
        let pinned_bdd = pinned_enc
            .encode_stmt_env_match(&mut arena2, &pinned_basis, &stmt)
            .expect("bdd budget");
        assert!(pinned_bdd.is_false());
    }

    #[test]
    fn optional_u32_solver_and_divergence_for_weight_and_color() {
        assert_eq!(
            solve_optional_u32(None, Some(500), Some(&(400..=600)), None),
            Some(OptionalAtom::Unset)
        );
        assert_eq!(
            solve_optional_u32(None, Some(500), Some(&(100..=200)), None),
            None
        );
        assert_eq!(
            solve_optional_u32(None, None, Some(&(300..=400)), None),
            Some(OptionalAtom::Set(300))
        );
        assert_eq!(
            find_diverging_optional_u32(None, Some(100), None),
            Some(OptionalAtom::Unset)
        );
        assert_eq!(
            find_diverging_optional_u32(Some(&(100..=100)), Some(100), None),
            None
        );
        assert_eq!(
            find_diverging_optional_u32(Some(&(100..=101)), Some(100), None),
            Some(OptionalAtom::Set(101))
        );
    }

    proptest! {
        #[test]
        fn proptest_affine_transform_matches_stepwise_i128_and_exact_preimage(
            ops in proptest::collection::vec((0u32..=10, -500i64..=500), 1..=5),
            x in 0u32..=10_000,
            out_lo in 0u32..=5_000,
            out_span in 0u32..=5_000,
        ) {
            let mut t = Uint32AffineTransform::identity();
            let mut concrete = x;
            for &(m, o) in &ops {
                t = t.apply_affine(m, o);
                let raw = i128::from(concrete).saturating_mul(i128::from(m)).saturating_add(i128::from(o));
                concrete = clamp_i128_to_u32(raw);
            }
            prop_assert_eq!(t.eval(x), concrete);

            let out_hi = out_lo.saturating_add(out_span);
            let out_range = out_lo..=out_hi;
            match t.preimage(&out_range) {
                Some(pre) => {
                    prop_assert!(out_range.contains(&t.eval(*pre.start())));
                    prop_assert!(out_range.contains(&t.eval(*pre.end())));
                    if *pre.start() > 0 {
                        prop_assert!(!out_range.contains(&t.eval(*pre.start() - 1)));
                    }
                    if *pre.end() < u32::MAX {
                        prop_assert!(!out_range.contains(&t.eval(*pre.end() + 1)));
                    }
                    prop_assert_eq!(pre.contains(&x), out_range.contains(&concrete));
                }
                None => {
                    prop_assert!(!out_range.contains(&concrete));
                }
            }
        }
    }
}
