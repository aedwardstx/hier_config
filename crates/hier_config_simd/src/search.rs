//! Branchless 8-ary `u32` / 4-ary `u128` SIMD search kernels and SIMD membership
//! scans for BGP AS-path (`&[u32]`) and community (`&[u64]`) slices powered by
//! [`fearless_simd`].

use fearless_simd::{Level, Simd, SimdBase, SimdMask, u32x4, u32x8, u64x2, u64x4};

use crate::{define_simd_pair, simd_level, split_u128};

#[inline]
fn kary_partition_point<const ARITY: usize, T, K: Copy + Ord>(
    slice: &[T],
    target: K,
    key: &impl Fn(&T) -> K,
    count_lt: impl Fn([K; ARITY]) -> usize,
) -> usize {
    let (mut lo, mut hi) = (0usize, slice.len());
    while hi - lo > ARITY {
        let step = (hi - lo) / (ARITY + 1);
        let pivots = std::array::from_fn(|i| key(&slice[lo + step * (i + 1)]));
        let bucket = count_lt(pivots);
        if bucket == 0 {
            hi = lo + step;
        } else if bucket == ARITY {
            lo += step * ARITY + 1;
        } else {
            let base = lo;
            lo = base + bucket * step + 1;
            hi = base + (bucket + 1) * step;
        }
    }
    if hi - lo == ARITY {
        return lo + count_lt(std::array::from_fn(|i| key(&slice[lo + i])));
    }
    while lo < hi && key(&slice[lo]) < target {
        lo += 1;
    }
    lo
}

/// Branchless 8-ary ("SIMD-ary") binary search over a sorted `u32` slice using
/// `u32x8` pivot comparisons.
///
/// Semantics match [`slice::binary_search`]: returns `Ok(idx)` when `target` is
/// present (returning the first matching index if duplicates exist).
///
/// # Errors
///
/// Returns `Err(idx)` giving the sorted insertion index when `target` is absent.
#[inline]
pub fn binary_search_u32_simd(slice: &[u32], target: u32) -> Result<usize, usize> {
    binary_search_u32_simd_at(simd_level(), slice, target)
}

/// Evaluates [`binary_search_u32_simd`] at an explicit [`Level`].
///
/// # Errors
///
/// Returns `Err(idx)` giving the sorted insertion index when `target` is absent.
#[inline]
pub fn binary_search_u32_simd_at(level: Level, slice: &[u32], target: u32) -> Result<usize, usize> {
    let idx = partition_point_u32_simd_at(level, slice, target);
    if idx < slice.len() && slice[idx] == target {
        Ok(idx)
    } else {
        Err(idx)
    }
}

/// Branchless 8-ary `u32` lower-bound (`partition_point(|&x| x < target)`) over
/// a sorted `u32` slice.
#[inline]
pub fn partition_point_u32_simd(slice: &[u32], target: u32) -> usize {
    partition_point_u32_simd_at(simd_level(), slice, target)
}

/// Evaluates [`partition_point_u32_simd`] at an explicit [`Level`].
#[inline]
pub fn partition_point_u32_simd_at(level: Level, slice: &[u32], target: u32) -> usize {
    partition_point_u32_key_simd_at(level, slice, target, |&x| x)
}

#[inline]
fn partition_point_u32_key_kernel<S: Simd, T>(
    simd: S,
    slice: &[T],
    target: u32,
    key: &impl Fn(&T) -> u32,
) -> usize {
    let target_v = u32x8::splat(simd, target);
    kary_partition_point::<8, _, _>(slice, target, key, |vals| {
        (u32x8::from_slice(simd, &vals)
            .simd_lt(target_v)
            .to_bitmask()
            & 0xFF)
            .count_ones() as usize
    })
}

/// Finds the first interval index whose inclusive upper bound is `>= target`
/// (`partition_point(|&hi| hi < target)`) over a sorted `u128` slice using
/// branchless 4-ary `u64x4` SIMD pivot comparisons.
#[inline]
pub fn find_interval_u128_simd(hi_bounds: &[u128], target: u128) -> usize {
    find_interval_u128_simd_at(simd_level(), hi_bounds, target)
}

/// Evaluates [`find_interval_u128_simd`] at an explicit [`Level`].
#[inline]
pub fn find_interval_u128_simd_at(level: Level, hi_bounds: &[u128], target: u128) -> usize {
    find_interval_u128_key_simd_at(level, hi_bounds, target, |&x| x)
}

#[inline]
fn find_interval_u128_key_kernel<S: Simd, T>(
    simd: S,
    slice: &[T],
    target: u128,
    key: &impl Fn(&T) -> u128,
) -> usize {
    let (t_hi, t_lo) = split_u128(target);
    let (t_hi_v, t_lo_v) = (u64x4::splat(simd, t_hi), u64x4::splat(simd, t_lo));
    kary_partition_point::<4, _, _>(slice, target, key, |vals| {
        let [(h0, l0), (h1, l1), (h2, l2), (h3, l3)] = vals.map(split_u128);
        let hi_v = u64x4::from_slice(simd, &[h0, h1, h2, h3]);
        let lo_v = u64x4::from_slice(simd, &[l0, l1, l2, l3]);
        let lt = hi_v.simd_lt(t_hi_v) | (hi_v.simd_eq(t_hi_v) & lo_v.simd_lt(t_lo_v));
        (lt.to_bitmask() & 0xF).count_ones() as usize
    })
}

macro_rules! define_contains_kernel {
    ($fn_name:ident, $ty:ty, $wide:ident, $w:literal, $half:ident, $h:literal) => {
        #[inline]
        fn $fn_name<S: Simd>(simd: S, slice: &[$ty], needle: $ty) -> bool {
            let needle_w = $wide::splat(simd, needle);
            let (chunks, rem) = slice.as_chunks::<$w>();
            if chunks
                .iter()
                .any(|c| $wide::from_slice(simd, c).simd_eq(needle_w).any_true())
            {
                return true;
            }
            let rem = if rem.len() >= $h {
                if $half::from_slice(simd, &rem[..$h])
                    .simd_eq($half::splat(simd, needle))
                    .any_true()
                {
                    return true;
                }
                &rem[$h..]
            } else {
                rem
            };
            rem.contains(&needle)
        }
    };
}

define_contains_kernel!(contains_u32_kernel, u32, u32x8, 8, u32x4, 4);
define_contains_kernel!(contains_u64_kernel, u64, u64x4, 4, u64x2, 2);

define_simd_pair! {
    /// Branchless 8-ary `u32` lower-bound (`partition_point(|e| key(e) < target)`)
    /// over a sorted slice of arbitrary records with a monotone `u32` key.
    ///
    /// Avoids copying or allocating a parallel `Vec<u32>` when searching packed
    /// tables such as `PackedRibEntry` slices or `u32`-range FDD interval edges.
    pub fn partition_point_u32_key_simd / partition_point_u32_key_simd_at<T>(
        slice: &[T], target: u32, key: impl Fn(&T) -> u32,
    ) -> usize => partition_point_u32_key_kernel(slice, target, &key);

    /// Finds the first record index where `key(record) >= target`
    /// (`partition_point(|r| key(r) < target)`) over a sorted slice with a monotone
    /// `u128` key using branchless 4-ary `u64x4` SIMD pivot comparisons.
    pub fn find_interval_u128_key_simd / find_interval_u128_key_simd_at<T>(
        slice: &[T], target: u128, key: impl Fn(&T) -> u128,
    ) -> usize => find_interval_u128_key_kernel(slice, target, &key);

    /// Returns `true` if `slice` contains `needle` using `u32x8` / `u32x4` SIMD
    /// comparisons (designed for BGP `as_path: &[u32]` loop detection).
    pub fn contains_u32_simd / contains_u32_simd_at(
        slice: &[u32], needle: u32,
    ) -> bool => contains_u32_kernel(slice, needle);

    /// Returns `true` if `slice` contains `needle` using `u64x4` / `u64x2` SIMD
    /// comparisons (designed for BGP `communities: &[u64]` matching).
    pub fn contains_u64_simd / contains_u64_simd_at(
        slice: &[u64], needle: u64,
    ) -> bool => contains_u64_kernel(slice, needle);
}
