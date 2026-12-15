//! Runtime-dispatched SIMD kernels for Roaring `HybridBitSet` dense 64 KiB
//! (`1024 × u64`) bitmap containers and sorted sparse `u16` array containers.

#![allow(clippy::inline_always)] // Required by `fearless_simd::dispatch!` for target_feature inlining.

use fearless_simd::{Level, Simd, dispatch, prelude::*, u16x8, u64x4};

/// Number of `u64` words in a single `2^16`-bit Roaring bitmap container.
pub const BITMAP_WORDS: usize = 1024;

#[inline(always)]
fn bitmap_and_impl<S: Simd>(
    simd: S,
    a: &[u64; BITMAP_WORDS],
    b: &[u64; BITMAP_WORDS],
    out: &mut [u64; BITMAP_WORDS],
) -> bool {
    let mut acc = u64x4::splat(simd, 0);
    for ((ca, cb), co) in a
        .as_chunks::<4>()
        .0
        .iter()
        .zip(b.as_chunks::<4>().0.iter())
        .zip(out.as_chunks_mut::<4>().0.iter_mut())
    {
        let va = u64x4::load_array_ref(simd, ca);
        let vb = u64x4::load_array_ref(simd, cb);
        let vr = va & vb;
        acc |= vr;
        vr.store_array(co);
    }
    let lanes: [u64; 4] = acc.into();
    (lanes[0] | lanes[1] | lanes[2] | lanes[3]) != 0
}

#[inline(always)]
fn bitmap_or_impl<S: Simd>(
    simd: S,
    a: &[u64; BITMAP_WORDS],
    b: &[u64; BITMAP_WORDS],
    out: &mut [u64; BITMAP_WORDS],
) {
    for ((ca, cb), co) in a
        .as_chunks::<4>()
        .0
        .iter()
        .zip(b.as_chunks::<4>().0.iter())
        .zip(out.as_chunks_mut::<4>().0.iter_mut())
    {
        let va = u64x4::load_array_ref(simd, ca);
        let vb = u64x4::load_array_ref(simd, cb);
        (va | vb).store_array(co);
    }
}

#[inline(always)]
fn bitmap_diff_impl<S: Simd>(
    simd: S,
    a: &[u64; BITMAP_WORDS],
    b: &[u64; BITMAP_WORDS],
    out: &mut [u64; BITMAP_WORDS],
) -> bool {
    let mut acc = u64x4::splat(simd, 0);
    for ((ca, cb), co) in a
        .as_chunks::<4>()
        .0
        .iter()
        .zip(b.as_chunks::<4>().0.iter())
        .zip(out.as_chunks_mut::<4>().0.iter_mut())
    {
        let va = u64x4::load_array_ref(simd, ca);
        let vb = u64x4::load_array_ref(simd, cb);
        let vr = va & !vb;
        acc |= vr;
        vr.store_array(co);
    }
    let lanes: [u64; 4] = acc.into();
    (lanes[0] | lanes[1] | lanes[2] | lanes[3]) != 0
}

#[inline(always)]
fn bitmap_union_with_impl<S: Simd>(
    simd: S,
    dst: &mut [u64; BITMAP_WORDS],
    src: &[u64; BITMAP_WORDS],
) {
    for (cd, cs) in dst
        .as_chunks_mut::<4>()
        .0
        .iter_mut()
        .zip(src.as_chunks::<4>().0.iter())
    {
        let vd = u64x4::load_array_ref(simd, cd);
        let vs = u64x4::load_array_ref(simd, cs);
        (vd | vs).store_array(cd);
    }
}

#[inline(always)]
fn array_intersect_u16_impl<S: Simd>(simd: S, a: &[u16], b: &[u16], out: &mut Vec<u16>) {
    let mut idx_a = 0usize;
    let mut idx_b = 0usize;

    while idx_a + 8 <= a.len() && idx_b + 8 <= b.len() {
        let a_max = a[idx_a + 7];
        let b_max = b[idx_b + 7];
        if a_max < b[idx_b] {
            idx_a += 8;
            continue;
        }
        if b_max < a[idx_a] {
            idx_b += 8;
            continue;
        }

        let vb = u16x8::from_slice(simd, &b[idx_b..idx_b + 8]);
        for &val in &a[idx_a..idx_a + 8] {
            if u16x8::splat(simd, val).simd_eq(vb).to_bitmask() != 0 {
                out.push(val);
            }
        }

        match a_max.cmp(&b_max) {
            std::cmp::Ordering::Less => idx_a += 8,
            std::cmp::Ordering::Greater => idx_b += 8,
            std::cmp::Ordering::Equal => {
                idx_a += 8;
                idx_b += 8;
            }
        }
    }

    while idx_a < a.len() && idx_b < b.len() {
        if idx_a + 8 <= a.len() && a[idx_a + 7] < b[idx_b] {
            idx_a += 8;
            continue;
        }
        if idx_b + 8 <= b.len() && b[idx_b + 7] < a[idx_a] {
            idx_b += 8;
            continue;
        }
        match a[idx_a].cmp(&b[idx_b]) {
            std::cmp::Ordering::Less => idx_a += 1,
            std::cmp::Ordering::Greater => idx_b += 1,
            std::cmp::Ordering::Equal => {
                out.push(a[idx_a]);
                idx_a += 1;
                idx_b += 1;
            }
        }
    }
}

/// Computes `out[i] = a[i] & b[i]` across all 1024 words using an explicit SIMD [`Level`],
/// returning `true` if any bit in `out` is set.
pub fn bitmap_and_simd_with_level(
    level: Level,
    a: &[u64; BITMAP_WORDS],
    b: &[u64; BITMAP_WORDS],
    out: &mut [u64; BITMAP_WORDS],
) -> bool {
    dispatch!(level, simd => bitmap_and_impl(simd, a, b, out))
}

/// Computes `out[i] = a[i] & b[i]` across all 1024 words using runtime-detected SIMD,
/// returning `true` if any bit in `out` is set.
#[inline]
pub fn bitmap_and_simd(
    a: &[u64; BITMAP_WORDS],
    b: &[u64; BITMAP_WORDS],
    out: &mut [u64; BITMAP_WORDS],
) -> bool {
    bitmap_and_simd_with_level(crate::simd_level(), a, b, out)
}

/// Computes `out[i] = a[i] | b[i]` across all 1024 words using an explicit SIMD [`Level`].
pub fn bitmap_or_simd_with_level(
    level: Level,
    a: &[u64; BITMAP_WORDS],
    b: &[u64; BITMAP_WORDS],
    out: &mut [u64; BITMAP_WORDS],
) {
    dispatch!(level, simd => bitmap_or_impl(simd, a, b, out));
}

/// Computes `out[i] = a[i] | b[i]` across all 1024 words using runtime-detected SIMD.
#[inline]
pub fn bitmap_or_simd(
    a: &[u64; BITMAP_WORDS],
    b: &[u64; BITMAP_WORDS],
    out: &mut [u64; BITMAP_WORDS],
) {
    bitmap_or_simd_with_level(crate::simd_level(), a, b, out);
}

/// Computes `out[i] = a[i] & !b[i]` across all 1024 words using an explicit SIMD [`Level`],
/// returning `true` if any bit in `out` is set.
pub fn bitmap_diff_simd_with_level(
    level: Level,
    a: &[u64; BITMAP_WORDS],
    b: &[u64; BITMAP_WORDS],
    out: &mut [u64; BITMAP_WORDS],
) -> bool {
    dispatch!(level, simd => bitmap_diff_impl(simd, a, b, out))
}

/// Computes `out[i] = a[i] & !b[i]` across all 1024 words using runtime-detected SIMD,
/// returning `true` if any bit in `out` is set.
#[inline]
pub fn bitmap_diff_simd(
    a: &[u64; BITMAP_WORDS],
    b: &[u64; BITMAP_WORDS],
    out: &mut [u64; BITMAP_WORDS],
) -> bool {
    bitmap_diff_simd_with_level(crate::simd_level(), a, b, out)
}

/// Computes in-place `dst[i] |= src[i]` across all 1024 words using an explicit SIMD [`Level`].
pub fn bitmap_union_with_simd_with_level(
    level: Level,
    dst: &mut [u64; BITMAP_WORDS],
    src: &[u64; BITMAP_WORDS],
) {
    dispatch!(level, simd => bitmap_union_with_impl(simd, dst, src));
}

/// Computes in-place `dst[i] |= src[i]` across all 1024 words using runtime-detected SIMD.
#[inline]
pub fn bitmap_union_with_simd(dst: &mut [u64; BITMAP_WORDS], src: &[u64; BITMAP_WORDS]) {
    bitmap_union_with_simd_with_level(crate::simd_level(), dst, src);
}

/// Appends the intersection of two sorted, deduplicated `u16` slices into `out`
/// using 8-wide SIMD block comparison at an explicit SIMD [`Level`].
pub fn array_intersect_u16_simd_with_level(level: Level, a: &[u16], b: &[u16], out: &mut Vec<u16>) {
    dispatch!(level, simd => array_intersect_u16_impl(simd, a, b, out));
}

/// Appends the intersection of two sorted, deduplicated `u16` slices into `out`
/// using runtime-detected 8-wide SIMD block comparison.
#[inline]
pub fn array_intersect_u16_simd(a: &[u16], b: &[u16], out: &mut Vec<u16>) {
    array_intersect_u16_simd_with_level(crate::simd_level(), a, b, out);
}

#[inline(always)]
fn bitmap_popcnt_impl<S: Simd>(simd: S, bits: &[u64; BITMAP_WORDS]) -> usize {
    let m1 = u64x4::splat(simd, 0x5555_5555_5555_5555);
    let m2 = u64x4::splat(simd, 0x3333_3333_3333_3333);
    let m4 = u64x4::splat(simd, 0x0F0F_0F0F_0F0F_0F0F);
    let mul = u64x4::splat(simd, 0x0101_0101_0101_0101);
    let mut acc = u64x4::splat(simd, 0);

    for chunk in bits.as_chunks::<4>().0 {
        let mut x = u64x4::load_array_ref(simd, chunk);
        x = x - ((x >> 1) & m1);
        x = (x & m2) + ((x >> 2) & m2);
        x = (x + (x >> 4)) & m4;
        acc += (x * mul) >> 56;
    }

    let lanes: [u64; 4] = acc.into();
    #[allow(clippy::cast_possible_truncation)]
    let total = (lanes[0] + lanes[1] + lanes[2] + lanes[3]) as usize;
    total
}

/// Counts set bits across all 1024 `u64` words using 4-lane `u64x4` SWAR SIMD popcount
/// at an explicit SIMD [`Level`].
pub fn bitmap_popcnt_simd_with_level(level: Level, bits: &[u64; BITMAP_WORDS]) -> usize {
    dispatch!(level, simd => bitmap_popcnt_impl(simd, bits))
}

/// Counts set bits across all 1024 `u64` words using runtime-dispatched `u64x4` SIMD.
#[inline]
pub fn bitmap_popcnt_simd(bits: &[u64; BITMAP_WORDS]) -> usize {
    bitmap_popcnt_simd_with_level(crate::simd_level(), bits)
}

#[inline(always)]
fn bitmap_first_nonzero_impl<S: Simd>(simd: S, bits: &[u64; BITMAP_WORDS]) -> Option<usize> {
    let zero = u64x4::splat(simd, 0);
    for (chunk_idx, chunk) in bits.as_chunks::<4>().0.iter().enumerate() {
        let v = u64x4::load_array_ref(simd, chunk);
        let mask = v.simd_ne(zero).to_bitmask() & 0xF;
        if mask != 0 {
            return Some(chunk_idx * 4 + mask.trailing_zeros() as usize);
        }
    }
    None
}

/// Returns the index of the first non-zero `u64` word in `bits` using 4-lane `u64x4` SIMD
/// at an explicit [`Level`], or `None` if all 1024 words are zero.
pub fn bitmap_first_nonzero_simd_with_level(
    level: Level,
    bits: &[u64; BITMAP_WORDS],
) -> Option<usize> {
    dispatch!(level, simd => bitmap_first_nonzero_impl(simd, bits))
}

/// Returns the index of the first non-zero `u64` word in `bits` using runtime-dispatched SIMD.
#[inline]
pub fn bitmap_first_nonzero_simd(bits: &[u64; BITMAP_WORDS]) -> Option<usize> {
    bitmap_first_nonzero_simd_with_level(crate::simd_level(), bits)
}

#[inline(always)]
fn array_diff_u16_impl<S: Simd>(simd: S, a: &[u16], b: &[u16], out: &mut Vec<u16>) {
    let mut idx_a = 0usize;
    let mut idx_b = 0usize;

    while idx_a + 8 <= a.len() && idx_b + 8 <= b.len() {
        let a_max = a[idx_a + 7];
        let b_max = b[idx_b + 7];
        if a_max < b[idx_b] {
            out.extend_from_slice(&a[idx_a..idx_a + 8]);
            idx_a += 8;
            continue;
        }
        if b_max < a[idx_a] {
            idx_b += 8;
            continue;
        }

        // Overlapping 8-element blocks: advance whichever block ends earlier after
        // filtering elements from `a` up to `min(a_max, b_max)`.
        let vb = u16x8::from_slice(simd, &b[idx_b..idx_b + 8]);
        let limit = a_max.min(b_max);
        while idx_a < a.len() && a[idx_a] <= limit {
            let val = a[idx_a];
            if u16x8::splat(simd, val).simd_eq(vb).to_bitmask() == 0 {
                out.push(val);
            }
            idx_a += 1;
        }
        if b_max <= limit {
            idx_b += 8;
        }
    }

    while idx_a < a.len() && idx_b < b.len() {
        if idx_a + 8 <= a.len() && a[idx_a + 7] < b[idx_b] {
            out.extend_from_slice(&a[idx_a..idx_a + 8]);
            idx_a += 8;
            continue;
        }
        if idx_b + 8 <= b.len() && b[idx_b + 7] < a[idx_a] {
            idx_b += 8;
            continue;
        }
        match a[idx_a].cmp(&b[idx_b]) {
            std::cmp::Ordering::Less => {
                out.push(a[idx_a]);
                idx_a += 1;
            }
            std::cmp::Ordering::Greater => idx_b += 1,
            std::cmp::Ordering::Equal => {
                idx_a += 1;
                idx_b += 1;
            }
        }
    }
    if idx_a < a.len() {
        out.extend_from_slice(&a[idx_a..]);
    }
}

/// Appends the set difference `a \ b` of two sorted, deduplicated `u16` slices into `out`
/// using 8-wide `u16x8` SIMD block-skipping and comparison at an explicit [`Level`].
pub fn array_diff_u16_simd_with_level(level: Level, a: &[u16], b: &[u16], out: &mut Vec<u16>) {
    dispatch!(level, simd => array_diff_u16_impl(simd, a, b, out));
}

/// Appends the set difference `a \ b` of two sorted, deduplicated `u16` slices into `out`
/// using runtime-dispatched 8-wide SIMD.
#[inline]
pub fn array_diff_u16_simd(a: &[u16], b: &[u16], out: &mut Vec<u16>) {
    array_diff_u16_simd_with_level(crate::simd_level(), a, b, out);
}

#[inline(always)]
fn array_union_u16_impl<S: Simd>(_simd: S, a: &[u16], b: &[u16], out: &mut Vec<u16>) {
    let mut idx_a = 0usize;
    let mut idx_b = 0usize;

    while idx_a < a.len() && idx_b < b.len() {
        if idx_a + 8 <= a.len() && a[idx_a + 7] < b[idx_b] {
            out.extend_from_slice(&a[idx_a..idx_a + 8]);
            idx_a += 8;
            continue;
        }
        if idx_b + 8 <= b.len() && b[idx_b + 7] < a[idx_a] {
            out.extend_from_slice(&b[idx_b..idx_b + 8]);
            idx_b += 8;
            continue;
        }
        match a[idx_a].cmp(&b[idx_b]) {
            std::cmp::Ordering::Less => {
                out.push(a[idx_a]);
                idx_a += 1;
            }
            std::cmp::Ordering::Greater => {
                out.push(b[idx_b]);
                idx_b += 1;
            }
            std::cmp::Ordering::Equal => {
                out.push(a[idx_a]);
                idx_a += 1;
                idx_b += 1;
            }
        }
    }
    if idx_a < a.len() {
        out.extend_from_slice(&a[idx_a..]);
    }
    if idx_b < b.len() {
        out.extend_from_slice(&b[idx_b..]);
    }
}

/// Appends the sorted deduplicated union `a | b` of two sorted `u16` slices into `out`
/// using 8-wide block-skipping fast copy at an explicit [`Level`].
pub fn array_union_u16_simd_with_level(level: Level, a: &[u16], b: &[u16], out: &mut Vec<u16>) {
    dispatch!(level, simd => array_union_u16_impl(simd, a, b, out));
}

/// Appends the sorted deduplicated union `a | b` of two sorted `u16` slices into `out`
/// using runtime-dispatched 8-wide block-skipping.
#[inline]
pub fn array_union_u16_simd(a: &[u16], b: &[u16], out: &mut Vec<u16>) {
    array_union_u16_simd_with_level(crate::simd_level(), a, b, out);
}
