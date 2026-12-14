//! Branchless 8-ary `u32` / 4-ary `u128` SIMD search kernels and SIMD membership
//! scans for BGP AS-path (`&[u32]`) and community (`&[u64]`) slices powered by
//! [`fearless_simd`].

use fearless_simd::{Level, Simd, SimdBase, SimdMask, dispatch, u32x4, u32x8, u64x2, u64x4};

use crate::simd_level;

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
    let idx = dispatch!(level, simd => partition_point_u32_kernel(simd, slice, target));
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
    dispatch!(level, simd => partition_point_u32_kernel(simd, slice, target))
}

#[inline]
fn partition_point_u32_kernel<S: Simd>(simd: S, slice: &[u32], target: u32) -> usize {
    let mut lo = 0usize;
    let mut hi = slice.len();
    let target_v = u32x8::splat(simd, target);

    while hi - lo >= 9 {
        let step = (hi - lo) / 9;
        let pivots = [
            slice[lo + step],
            slice[lo + step * 2],
            slice[lo + step * 3],
            slice[lo + step * 4],
            slice[lo + step * 5],
            slice[lo + step * 6],
            slice[lo + step * 7],
            slice[lo + step * 8],
        ];
        let mask = u32x8::from_slice(simd, &pivots).simd_lt(target_v);
        let bucket = (mask.to_bitmask() & 0xFF).count_ones() as usize;
        if bucket == 0 {
            hi = lo + step;
        } else if bucket == 8 {
            lo += step * 8 + 1;
        } else {
            let base = lo;
            lo = base + bucket * step + 1;
            hi = base + (bucket + 1) * step;
        }
    }

    if hi - lo == 8 {
        let mask = u32x8::from_slice(simd, &slice[lo..hi]).simd_lt(target_v);
        return lo + (mask.to_bitmask() & 0xFF).count_ones() as usize;
    }

    while lo < hi && slice[lo] < target {
        lo += 1;
    }
    lo
}

/// Branchless 8-ary `u32` lower-bound (`partition_point(|e| key(e) < target)`)
/// over a sorted slice of arbitrary records with a monotone `u32` key.
///
/// Avoids copying or allocating a parallel `Vec<u32>` when searching packed
/// tables such as `PackedRibEntry` slices or `u32`-range FDD interval edges.
#[inline]
pub fn partition_point_u32_key_simd<T>(slice: &[T], target: u32, key: impl Fn(&T) -> u32) -> usize {
    partition_point_u32_key_simd_at(simd_level(), slice, target, key)
}

/// Evaluates [`partition_point_u32_key_simd`] at an explicit [`Level`].
#[inline]
pub fn partition_point_u32_key_simd_at<T>(
    level: Level,
    slice: &[T],
    target: u32,
    key: impl Fn(&T) -> u32,
) -> usize {
    dispatch!(level, simd => partition_point_u32_key_kernel(simd, slice, target, &key))
}

#[inline]
fn partition_point_u32_key_kernel<S: Simd, T>(
    simd: S,
    slice: &[T],
    target: u32,
    key: &impl Fn(&T) -> u32,
) -> usize {
    let mut lo = 0usize;
    let mut hi = slice.len();
    let target_v = u32x8::splat(simd, target);

    while hi - lo >= 9 {
        let step = (hi - lo) / 9;
        let pivots = [
            key(&slice[lo + step]),
            key(&slice[lo + step * 2]),
            key(&slice[lo + step * 3]),
            key(&slice[lo + step * 4]),
            key(&slice[lo + step * 5]),
            key(&slice[lo + step * 6]),
            key(&slice[lo + step * 7]),
            key(&slice[lo + step * 8]),
        ];
        let mask = u32x8::from_slice(simd, &pivots).simd_lt(target_v);
        let bucket = (mask.to_bitmask() & 0xFF).count_ones() as usize;
        if bucket == 0 {
            hi = lo + step;
        } else if bucket == 8 {
            lo += step * 8 + 1;
        } else {
            let base = lo;
            lo = base + bucket * step + 1;
            hi = base + (bucket + 1) * step;
        }
    }

    if hi - lo == 8 {
        let tail = [
            key(&slice[lo]),
            key(&slice[lo + 1]),
            key(&slice[lo + 2]),
            key(&slice[lo + 3]),
            key(&slice[lo + 4]),
            key(&slice[lo + 5]),
            key(&slice[lo + 6]),
            key(&slice[lo + 7]),
        ];
        let mask = u32x8::from_slice(simd, &tail).simd_lt(target_v);
        return lo + (mask.to_bitmask() & 0xFF).count_ones() as usize;
    }

    while lo < hi && key(&slice[lo]) < target {
        lo += 1;
    }
    lo
}

#[allow(clippy::cast_possible_truncation)]
#[inline]
const fn split_u128(value: u128) -> (u64, u64) {
    ((value >> 64) as u64, value as u64)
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

/// Finds the first record index where `key(record) >= target`
/// (`partition_point(|r| key(r) < target)`) over a sorted slice with a monotone
/// `u128` key using branchless 4-ary `u64x4` SIMD pivot comparisons.
#[inline]
pub fn find_interval_u128_key_simd<T>(
    slice: &[T],
    target: u128,
    key: impl Fn(&T) -> u128,
) -> usize {
    find_interval_u128_key_simd_at(simd_level(), slice, target, key)
}

/// Evaluates [`find_interval_u128_key_simd`] at an explicit [`Level`].
#[inline]
pub fn find_interval_u128_key_simd_at<T>(
    level: Level,
    slice: &[T],
    target: u128,
    key: impl Fn(&T) -> u128,
) -> usize {
    dispatch!(level, simd => find_interval_u128_key_kernel(simd, slice, target, &key))
}

#[inline]
fn find_interval_u128_key_kernel<S: Simd, T>(
    simd: S,
    slice: &[T],
    target: u128,
    key: &impl Fn(&T) -> u128,
) -> usize {
    let mut lo = 0usize;
    let mut hi = slice.len();
    let (t_hi, t_lo) = split_u128(target);
    let t_hi_v = u64x4::splat(simd, t_hi);
    let t_lo_v = u64x4::splat(simd, t_lo);

    while hi - lo >= 5 {
        let step = (hi - lo) / 5;
        let (h0, l0) = split_u128(key(&slice[lo + step]));
        let (h1, l1) = split_u128(key(&slice[lo + step * 2]));
        let (h2, l2) = split_u128(key(&slice[lo + step * 3]));
        let (h3, l3) = split_u128(key(&slice[lo + step * 4]));

        let hi_v = u64x4::from_slice(simd, &[h0, h1, h2, h3]);
        let lo_v = u64x4::from_slice(simd, &[l0, l1, l2, l3]);
        let lt_mask = hi_v.simd_lt(t_hi_v) | (hi_v.simd_eq(t_hi_v) & lo_v.simd_lt(t_lo_v));
        let bucket = (lt_mask.to_bitmask() & 0xF).count_ones() as usize;

        if bucket == 0 {
            hi = lo + step;
        } else if bucket == 4 {
            lo += step * 4 + 1;
        } else {
            let base = lo;
            lo = base + bucket * step + 1;
            hi = base + (bucket + 1) * step;
        }
    }

    if hi - lo == 4 {
        let (h0, l0) = split_u128(key(&slice[lo]));
        let (h1, l1) = split_u128(key(&slice[lo + 1]));
        let (h2, l2) = split_u128(key(&slice[lo + 2]));
        let (h3, l3) = split_u128(key(&slice[lo + 3]));

        let hi_v = u64x4::from_slice(simd, &[h0, h1, h2, h3]);
        let lo_v = u64x4::from_slice(simd, &[l0, l1, l2, l3]);
        let lt_mask = hi_v.simd_lt(t_hi_v) | (hi_v.simd_eq(t_hi_v) & lo_v.simd_lt(t_lo_v));
        return lo + (lt_mask.to_bitmask() & 0xF).count_ones() as usize;
    }

    while lo < hi && key(&slice[lo]) < target {
        lo += 1;
    }
    lo
}

/// Returns `true` if `slice` contains `needle` using `u32x8` / `u32x4` SIMD
/// comparisons (designed for BGP `as_path: &[u32]` loop detection).
#[inline]
pub fn contains_u32_simd(slice: &[u32], needle: u32) -> bool {
    contains_u32_simd_at(simd_level(), slice, needle)
}

/// Evaluates [`contains_u32_simd`] at an explicit [`Level`].
#[inline]
pub fn contains_u32_simd_at(level: Level, slice: &[u32], needle: u32) -> bool {
    dispatch!(level, simd => contains_u32_kernel(simd, slice, needle))
}

#[inline]
fn contains_u32_kernel<S: Simd>(simd: S, slice: &[u32], needle: u32) -> bool {
    let needle8 = u32x8::splat(simd, needle);
    let (chunks, rem) = slice.as_chunks::<8>();
    for chunk in chunks {
        if u32x8::from_slice(simd, chunk).simd_eq(needle8).any_true() {
            return true;
        }
    }
    let rem = if rem.len() >= 4 {
        let needle4 = u32x4::splat(simd, needle);
        if u32x4::from_slice(simd, &rem[..4])
            .simd_eq(needle4)
            .any_true()
        {
            return true;
        }
        &rem[4..]
    } else {
        rem
    };
    rem.contains(&needle)
}

/// Returns `true` if `slice` contains `needle` using `u64x4` / `u64x2` SIMD
/// comparisons (designed for BGP `communities: &[u64]` matching).
#[inline]
pub fn contains_u64_simd(slice: &[u64], needle: u64) -> bool {
    contains_u64_simd_at(simd_level(), slice, needle)
}

/// Evaluates [`contains_u64_simd`] at an explicit [`Level`].
#[inline]
pub fn contains_u64_simd_at(level: Level, slice: &[u64], needle: u64) -> bool {
    dispatch!(level, simd => contains_u64_kernel(simd, slice, needle))
}

#[inline]
fn contains_u64_kernel<S: Simd>(simd: S, slice: &[u64], needle: u64) -> bool {
    let needle4 = u64x4::splat(simd, needle);
    let (chunks, rem) = slice.as_chunks::<4>();
    for chunk in chunks {
        if u64x4::from_slice(simd, chunk).simd_eq(needle4).any_true() {
            return true;
        }
    }
    let rem = if rem.len() >= 2 {
        let needle2 = u64x2::splat(simd, needle);
        if u64x2::from_slice(simd, &rem[..2])
            .simd_eq(needle2)
            .any_true()
        {
            return true;
        }
        &rem[2..]
    } else {
        rem
    };
    rem.contains(&needle)
}
