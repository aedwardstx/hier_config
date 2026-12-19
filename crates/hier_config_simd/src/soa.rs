//! Vectorized Structure-of-Arrays (`SoA`) checksumming and predicate scan kernels
//! powered by [`fearless_simd`].
//!
//! Every kernel produces bit-identical results across AVX2, SSE4.2, NEON, WASM SIMD128,
//! and scalar fallback `Level::fallback()`.

use fearless_simd::prelude::*;
use fearless_simd::{Simd, u16x8, u32x8, u64x4};

use crate::define_simd_pair;

const INIT_LANES: [u32; 8] = [
    0x9E37_79B1,
    0x85EB_CA77,
    0xC2B2_AE3D,
    0x27D4_EB2F,
    0x1656_67B1,
    0x7FEB_352D,
    0x846C_A68B,
    0xA076_1D65,
];
const MUL_PRIME: u32 = 0x85EB_CA77;
const MIX_PRIME: u32 = 0xC2B2_AE3D;

#[inline]
fn hash_u32_slice_kernel<S: Simd>(simd: S, data: &[u32]) -> u64 {
    let mut acc = u32x8::from_slice(simd, &INIT_LANES);
    let mul_prime = u32x8::splat(simd, MUL_PRIME);
    let mix_prime = u32x8::splat(simd, MIX_PRIME);

    let (chunks, remainder) = data.as_chunks::<8>();
    for &chunk in chunks {
        let v = u32x8::simd_from(simd, chunk);
        acc ^= v * mul_prime;
        acc = (acc << 13) | (acc >> 19);
        acc *= mix_prime;
    }

    let lanes: [u32; 8] = *acc;
    let mut h: u64 = 0xCBF2_9CE4_8422_2325 ^ (data.len() as u64);
    for (idx, lane) in lanes.into_iter().enumerate() {
        let lane_tag = (idx as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15);
        h ^= u64::from(lane) ^ lane_tag;
        h = h.rotate_left(27).wrapping_mul(0x94D0_49BB_1331_11EB);
    }

    for &val in remainder {
        h ^= u64::from(val);
        h = h.rotate_left(13).wrapping_mul(0x0000_0100_0000_01B3);
    }

    // Final SplitMix64 avalanche for strong bit diffusion.
    h ^= h >> 30;
    h = h.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    h ^= h >> 27;
    h = h.wrapping_mul(0x94D0_49BB_1331_11EB);
    h ^ (h >> 31)
}

define_simd_pair! {
    /// Computes a deterministic 64-bit checksum over `data` using an 8-lane (`u32x8`)
    /// parallel multiply-xor-rotate accumulator folded into a `u64`, guaranteeing
    /// bit-identical results across all SIMD levels and `Level::fallback()`.
    pub fn hash_u32_slice_simd / hash_u32_slice_with_level(data: &[u32]) -> u64
        => hash_u32_slice_kernel(data);
}

#[inline]
fn filter_eq_u32_indices_kernel<S: Simd>(simd: S, data: &[u32], needle: u32, out: &mut Vec<usize>) {
    let target = u32x8::splat(simd, needle);
    let (chunks, remainder) = data.as_chunks::<8>();
    let mut base = 0usize;

    for &chunk in chunks {
        let v = u32x8::simd_from(simd, chunk);
        let mut mask = v.simd_eq(target).to_bitmask();
        while mask != 0 {
            let lane = mask.trailing_zeros() as usize;
            out.push(base + lane);
            mask &= mask - 1;
        }
        base += 8;
    }

    for (offset, &val) in remainder.iter().enumerate() {
        if val == needle {
            out.push(base + offset);
        }
    }
}

define_simd_pair! {
    /// Appends the ascending indices `i` where `data[i] == needle` to `out` using 8-lane SIMD.
    pub fn filter_eq_u32_indices_simd / filter_eq_u32_indices_with_level(
        data: &[u32],
        needle: u32,
        out: &mut Vec<usize>,
    ) => filter_eq_u32_indices_kernel(data, needle, out);
}

#[inline]
fn count_eq_u32_kernel<S: Simd>(simd: S, data: &[u32], needle: u32) -> usize {
    let target = u32x8::splat(simd, needle);
    let (chunks, remainder) = data.as_chunks::<8>();
    let mut count = 0usize;

    for &chunk in chunks {
        let v = u32x8::simd_from(simd, chunk);
        count += v.simd_eq(target).to_bitmask().count_ones() as usize;
    }

    for &val in remainder {
        count += usize::from(val == needle);
    }

    count
}

define_simd_pair! {
    /// Counts elements `x` in `data` where `x == needle` using 8-lane SIMD.
    pub fn count_eq_u32_simd / count_eq_u32_with_level(data: &[u32], needle: u32) -> usize
        => count_eq_u32_kernel(data, needle);
}

const HASH128_LO_INIT: [u64; 4] = [
    0xCBF2_9CE4_8422_2325,
    0x9E37_79B9_7F4A_7C15,
    0xBF58_476D_1CE4_E5B9,
    0x94D0_49BB_1331_11EB,
];
const HASH128_HI_INIT: [u64; 4] = [
    0x8422_2325_CBF2_9CE4,
    0x517C_C1B7_2722_0A95,
    0xD6E8_FEB8_6659_FD93,
    0xA076_1D64_78BD_642F,
];
const FNV64_PRIME: u64 = 0x0000_0100_0000_01B3;
const MIX_M1: u64 = 0xBF58_476D_1CE4_E5B9;
const MIX_M2: u64 = 0x94D0_49BB_1331_11EB;

#[inline]
fn fold_lanes_to_u128(lo_lanes: [u64; 4], hi_lanes: [u64; 4], len: usize) -> u128 {
    let mut lo: u64 = 0xCBF2_9CE4_8422_2325 ^ (len as u64);
    let mut hi: u64 = 0x8422_2325_CBF2_9CE4 ^ (len as u64).rotate_left(32);
    for idx in 0..4 {
        let tag = (idx as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15);
        lo ^= lo_lanes[idx] ^ tag;
        lo = lo.rotate_left(27).wrapping_mul(MIX_M1);
        hi ^= hi_lanes[idx] ^ tag.rotate_left(17);
        hi = hi.rotate_left(31).wrapping_mul(MIX_M2);
    }
    lo ^= lo >> 30;
    lo = lo.wrapping_mul(MIX_M1);
    lo ^= lo >> 27;
    lo = lo.wrapping_mul(MIX_M2);
    lo ^= lo >> 31;

    hi ^= hi >> 30;
    hi = hi.wrapping_mul(MIX_M2);
    hi ^= hi >> 27;
    hi = hi.wrapping_mul(MIX_M1);
    hi ^= hi >> 31;

    (u128::from(hi) << 64) | u128::from(lo)
}

#[allow(clippy::too_many_arguments)]
#[inline]
fn update_minhash_slot<S: Simd>(
    simd: S,
    pid: u32,
    idx: usize,
    salts_v: u64x4<S>,
    m1_v: u64x4<S>,
    m2_v: u64x4<S>,
    min_scores: &mut [u64; 4],
    min_v: &mut u64x4<S>,
    best_idx: &mut [Option<usize>; 4],
) {
    let mut x = u64x4::splat(simd, u64::from(pid)) + salts_v;
    x = (x ^ (x >> 30)) * m1_v;
    x = (x ^ (x >> 27)) * m2_v;
    x ^= x >> 31;
    let mut bits = x.simd_lt(*min_v).to_bitmask() & 0xF;
    if bits != 0 {
        let scores: [u64; 4] = *x;
        while bits != 0 {
            let slot = bits.trailing_zeros() as usize;
            bits &= bits - 1;
            min_scores[slot] = scores[slot];
            best_idx[slot] = Some(idx);
        }
        *min_v = u64x4::from_slice(simd, min_scores);
    }
}

#[inline]
fn hash_and_minhash_entries_kernel<S: Simd, T>(
    simd: S,
    entries: &[T],
    collect_samples: bool,
    salts: [u64; 4],
    extract: &impl Fn(&T) -> (u32, u64, u64),
) -> (u128, [Option<usize>; 4]) {
    let mut acc_lo = u64x4::from_slice(simd, &HASH128_LO_INIT);
    let mut acc_hi = u64x4::from_slice(simd, &HASH128_HI_INIT);
    let prime_v = u64x4::splat(simd, FNV64_PRIME);
    let m1_v = u64x4::splat(simd, MIX_M1);
    let m2_v = u64x4::splat(simd, MIX_M2);
    let salts_v = u64x4::from_slice(simd, &salts);

    let mut min_scores = [u64::MAX; 4];
    let mut min_v = u64x4::splat(simd, u64::MAX);
    let mut best_idx: [Option<usize>; 4] = [None; 4];

    let (chunks, remainder) = entries.as_chunks::<4>();
    let mut base = 0usize;
    for chunk in chunks {
        let (p0, a0, b0) = extract(&chunk[0]);
        let (p1, a1, b1) = extract(&chunk[1]);
        let (p2, a2, b2) = extract(&chunk[2]);
        let (p3, a3, b3) = extract(&chunk[3]);

        let va = u64x4::from_slice(simd, &[a0, a1, a2, a3]);
        let vb = u64x4::from_slice(simd, &[b0, b1, b2, b3]);
        acc_lo = (acc_lo ^ va) * prime_v;
        acc_lo ^= acc_lo >> 31;
        acc_hi = (acc_hi ^ vb) * prime_v;
        acc_hi ^= acc_hi >> 29;

        if collect_samples {
            for (offset, pid) in [p0, p1, p2, p3].into_iter().enumerate() {
                update_minhash_slot(
                    simd,
                    pid,
                    base + offset,
                    salts_v,
                    m1_v,
                    m2_v,
                    &mut min_scores,
                    &mut min_v,
                    &mut best_idx,
                );
            }
        }
        base += 4;
    }

    let mut lo_lanes: [u64; 4] = *acc_lo;
    let mut hi_lanes: [u64; 4] = *acc_hi;
    for (offset, entry) in remainder.iter().enumerate() {
        let (pid, a, b) = extract(entry);
        lo_lanes[offset] = (lo_lanes[offset] ^ a).wrapping_mul(FNV64_PRIME);
        lo_lanes[offset] ^= lo_lanes[offset] >> 31;
        hi_lanes[offset] = (hi_lanes[offset] ^ b).wrapping_mul(FNV64_PRIME);
        hi_lanes[offset] ^= hi_lanes[offset] >> 29;
        if collect_samples {
            update_minhash_slot(
                simd,
                pid,
                base + offset,
                salts_v,
                m1_v,
                m2_v,
                &mut min_scores,
                &mut min_v,
                &mut best_idx,
            );
        }
    }

    (
        fold_lanes_to_u128(lo_lanes, hi_lanes, entries.len()),
        best_idx,
    )
}

define_simd_pair! {
    /// Computes a deterministic 128-bit structural hash and optional 4-slot shift-invariant
    /// `MinHash` sample indices over `entries` using 4-lane `u64x4` SIMD.
    ///
    /// `extract(entry)` returns `(prefix_id, word0, word1)`. Results are bit-identical across
    /// all SIMD levels and `Level::fallback()`.
    pub fn hash_and_minhash_entries_simd / hash_and_minhash_entries_with_level<T>(
        entries: &[T],
        collect_samples: bool,
        salts: [u64; 4],
        extract: impl Fn(&T) -> (u32, u64, u64),
    ) -> (u128, [Option<usize>; 4])
        => hash_and_minhash_entries_kernel(entries, collect_samples, salts, &extract);
}

#[inline]
fn scan_u16_key_kernel<S: Simd, T>(
    simd: S,
    entries: &[T],
    target: u16,
    match_eq: bool,
    key: &impl Fn(&T) -> u16,
    mut visit: impl FnMut(usize),
) {
    let target_v = u16x8::splat(simd, target);
    let (chunks, remainder) = entries.as_chunks::<8>();
    let mut base = 0usize;
    for chunk in chunks {
        let keys: [_; 8] = std::array::from_fn(|i| key(&chunk[i]));
        let v = u16x8::from_slice(simd, &keys);
        let mut mask = if match_eq {
            v.simd_eq(target_v).to_bitmask() & 0xFF
        } else {
            v.simd_ne(target_v).to_bitmask() & 0xFF
        };
        while mask != 0 {
            let lane = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            visit(base + lane);
        }
        base += 8;
    }
    for (offset, entry) in remainder.iter().enumerate() {
        if (key(entry) == target) == match_eq {
            visit(base + offset);
        }
    }
}

define_simd_pair! {
    /// Visits ascending indices `i` in `entries` where `key(&entries[i]) != empty_val`
    /// using 8-lane `u16x8` SIMD.
    pub fn for_each_ne_u16_key_simd / for_each_ne_u16_key_with_level<T>(
        entries: &[T],
        empty_val: u16,
        key: impl Fn(&T) -> u16,
        visit: impl FnMut(usize),
    ) => scan_u16_key_kernel(entries, empty_val, false, &key, visit);
}

define_simd_pair! {
    /// Visits ascending indices `i` in `entries` where `key(&entries[i]) == target`
    /// using 8-lane `u16x8` SIMD.
    pub fn for_each_eq_u16_key_simd / for_each_eq_u16_key_with_level<T>(
        entries: &[T],
        target: u16,
        key: impl Fn(&T) -> u16,
        visit: impl FnMut(usize),
    ) => scan_u16_key_kernel(entries, target, true, &key, visit);
}

#[inline]
fn first_mismatch_u32_triples_kernel<S: Simd, T>(
    simd: S,
    a: &[T],
    b: &[T],
    unpack: &impl Fn(&T) -> [u32; 3],
) -> usize {
    let len = a.len().min(b.len());
    let chunks_end = len & !7usize;
    let mut base = 0usize;

    while base < chunks_end {
        let mut aw0 = [0u32; 8];
        let mut aw1 = [0u32; 8];
        let mut aw2 = [0u32; 8];
        let mut bw0 = [0u32; 8];
        let mut bw1 = [0u32; 8];
        let mut bw2 = [0u32; 8];
        for lane in 0..8 {
            let ta = unpack(&a[base + lane]);
            let tb = unpack(&b[base + lane]);
            aw0[lane] = ta[0];
            aw1[lane] = ta[1];
            aw2[lane] = ta[2];
            bw0[lane] = tb[0];
            bw1[lane] = tb[1];
            bw2[lane] = tb[2];
        }
        let eq0 = u32x8::from_slice(simd, &aw0).simd_eq(u32x8::from_slice(simd, &bw0));
        let eq1 = u32x8::from_slice(simd, &aw1).simd_eq(u32x8::from_slice(simd, &bw1));
        let eq2 = u32x8::from_slice(simd, &aw2).simd_eq(u32x8::from_slice(simd, &bw2));
        let eq_bits = (eq0 & eq1 & eq2).to_bitmask() & 0xFF;
        if eq_bits != 0xFF {
            let diff_bits = (!eq_bits) & 0xFF;
            return base + diff_bits.trailing_zeros() as usize;
        }
        base += 8;
    }

    for i in chunks_end..len {
        if unpack(&a[i]) != unpack(&b[i]) {
            return i;
        }
    }
    len
}

define_simd_pair! {
    /// Returns the first index `i < min(a.len(), b.len())` where `unpack(&a[i]) != unpack(&b[i])`
    /// using 8-entry (`96 B`) `u32x8` block comparison.
    pub fn first_mismatch_u32_triples_simd / first_mismatch_u32_triples_with_level<T>(
        a: &[T],
        b: &[T],
        unpack: impl Fn(&T) -> [u32; 3],
    ) -> usize => first_mismatch_u32_triples_kernel(a, b, &unpack);
}

#[inline]
fn count_lt_u32_key_kernel<S: Simd, T>(
    simd: S,
    entries: &[T],
    limit: u32,
    key: &impl Fn(&T) -> u32,
) -> usize {
    let limit_v = u32x8::splat(simd, limit);
    let (chunks, remainder) = entries.as_chunks::<8>();
    let mut base = 0usize;
    for chunk in chunks {
        let keys: [_; 8] = std::array::from_fn(|i| key(&chunk[i]));
        let lt_bits = u32x8::from_slice(simd, &keys).simd_lt(limit_v).to_bitmask() & 0xFF;
        if lt_bits != 0xFF {
            let stop_bits = (!lt_bits) & 0xFF;
            return base + stop_bits.trailing_zeros() as usize;
        }
        base += 8;
    }
    for (offset, entry) in remainder.iter().enumerate() {
        if key(entry) >= limit {
            return base + offset;
        }
    }
    entries.len()
}

define_simd_pair! {
    /// Counts leading elements in `entries` where `key(entry) < limit` using 8-lane `u32x8` SIMD.
    pub fn count_lt_u32_key_simd / count_lt_u32_key_with_level<T>(
        entries: &[T],
        limit: u32,
        key: impl Fn(&T) -> u32,
    ) -> usize => count_lt_u32_key_kernel(entries, limit, &key);
}

#[inline]
fn argmin_u64_kernel<S: Simd>(simd: S, keys: &[u64]) -> Option<usize> {
    if keys.is_empty() {
        return None;
    }
    let (chunks, remainder) = keys.as_chunks::<4>();
    let mut min_v = u64x4::splat(simd, u64::MAX);
    for &chunk in chunks {
        let v = u64x4::simd_from(simd, chunk);
        min_v = v.simd_lt(min_v).select(v, min_v);
    }
    let lanes: [u64; 4] = *min_v;
    let mut min_val = lanes[0].min(lanes[1]).min(lanes[2]).min(lanes[3]);
    for &v in remainder {
        if v < min_val {
            min_val = v;
        }
    }

    let target_v = u64x4::splat(simd, min_val);
    let mut base = 0usize;
    for &chunk in chunks {
        let eq_bits = u64x4::simd_from(simd, chunk).simd_eq(target_v).to_bitmask() & 0xF;
        if eq_bits != 0 {
            return Some(base + eq_bits.trailing_zeros() as usize);
        }
        base += 4;
    }
    for (offset, &v) in remainder.iter().enumerate() {
        if v == min_val {
            return Some(base + offset);
        }
    }
    None
}

define_simd_pair! {
    /// Returns the first index of the minimum value in `keys` using 4-lane `u64x4` `simd_min`,
    /// or `None` if `keys` is empty.
    pub fn argmin_u64_simd / argmin_u64_with_level(keys: &[u64]) -> Option<usize>
        => argmin_u64_kernel(keys);
}

#[inline]
fn is_all_equal_u32_kernel<S: Simd>(simd: S, data: &[u32]) -> bool {
    let Some(&first) = data.first() else {
        return true;
    };
    let target = u32x8::splat(simd, first);
    let (chunks, remainder) = data.as_chunks::<8>();
    chunks
        .iter()
        .all(|&chunk| u32x8::simd_from(simd, chunk).simd_eq(target).all_true())
        && remainder.iter().all(|&v| v == first)
}

define_simd_pair! {
    /// Returns `true` iff every element in `data` equals `data[0]` (or `data` is empty)
    /// using 8-lane `u32x8` SIMD.
    pub fn is_all_equal_u32_simd / is_all_equal_u32_with_level(data: &[u32]) -> bool
        => is_all_equal_u32_kernel(data);
}

#[inline]
fn rle_run_end_u32_kernel<S: Simd>(simd: S, data: &[u32], start: usize) -> usize {
    if start >= data.len() {
        return data.len();
    }
    let val = data[start];
    let target = u32x8::splat(simd, val);
    let tail = &data[start..];
    let (chunks, remainder) = tail.as_chunks::<8>();
    let mut offset = 0usize;
    for &chunk in chunks {
        let ne_bits = u32x8::simd_from(simd, chunk).simd_ne(target).to_bitmask() & 0xFF;
        if ne_bits != 0 {
            return start + offset + ne_bits.trailing_zeros() as usize;
        }
        offset += 8;
    }
    for (i, &v) in remainder.iter().enumerate() {
        if v != val {
            return start + offset + i;
        }
    }
    data.len()
}

define_simd_pair! {
    /// Returns the exclusive end index of the constant run starting at `start` in `data`
    /// using 8-lane `u32x8` SIMD.
    pub fn rle_run_end_u32_simd / rle_run_end_u32_with_level(data: &[u32], start: usize) -> usize
        => rle_run_end_u32_kernel(data, start);
}

/// Sorts `(key: u64, payload: u32)` pairs stably by `key` using an 8-bit LSD radix sort
/// that skips constant key bytes (falling back to `sort_unstable_by_key` for `< 256` items).
pub fn radix_sort_u64_with_u32_simd(pairs: &mut [(u64, u32)]) {
    let n = pairs.len();
    if n < 256 {
        pairs.sort_unstable_by_key(|&(k, _)| k);
        return;
    }

    // Compute per-byte histograms in a single pass so constant bytes are skipped.
    let mut hists = [[0u32; 256]; 8];
    for &(k, _) in pairs.iter() {
        let b = k.to_le_bytes();
        for pass in 0..8 {
            hists[pass][usize::from(b[pass])] += 1;
        }
    }

    let mut scratch = vec![(0u64, 0u32); n];
    let mut in_scratch = false;
    #[allow(clippy::cast_possible_truncation)]
    let n_u32 = n as u32;

    for (pass, hist) in hists.iter().enumerate() {
        if hist.contains(&n_u32) {
            continue;
        }
        let mut offsets = [0usize; 256];
        let mut sum = 0usize;
        for bucket in 0..256 {
            offsets[bucket] = sum;
            sum += hist[bucket] as usize;
        }
        let shift = pass * 8;
        let (src, dst) = if in_scratch {
            (scratch.as_slice(), &mut *pairs)
        } else {
            (&*pairs, scratch.as_mut_slice())
        };
        for &item in src {
            let bucket = ((item.0 >> shift) & 0xFF) as usize;
            let pos = offsets[bucket];
            offsets[bucket] = pos + 1;
            dst[pos] = item;
        }
        in_scratch = !in_scratch;
    }

    if in_scratch {
        pairs.copy_from_slice(&scratch);
    }
}

#[cfg(test)]
mod edge_coverage_tests {
    use super::*;

    #[test]
    fn remainder_and_empty_edge_paths() {
        assert_eq!(count_lt_u32_key_simd(&[1u32, 2, 10], 5, |&x| x), 2);
        assert_eq!(argmin_u64_simd(&[10, 9, 8, 7, 1]), Some(4));
        assert!(is_all_equal_u32_simd(&[]));
        assert_eq!(rle_run_end_u32_simd(&[1, 2], 5), 2);
        assert_eq!(crate::search::partition_point_u32_simd(&[1, 3, 5, 7], 4), 2);
    }
}
