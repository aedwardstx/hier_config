//! Vectorized Structure-of-Arrays (`SoA`) checksumming and predicate scan kernels
//! powered by [`fearless_simd`].
//!
//! Every kernel produces bit-identical results across AVX2, SSE4.2, NEON, WASM SIMD128,
//! and scalar fallback `Level::fallback()`.

use fearless_simd::prelude::*;
use fearless_simd::{Level, Simd, dispatch, u32x8};

use crate::simd_level;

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

/// Computes a deterministic 64-bit checksum over `data` using the specified SIMD [`Level`].
///
/// Uses an 8-lane (`u32x8`) parallel multiply-xor-rotate accumulator folded into a `u64`,
/// guaranteeing bit-identical results across all SIMD levels and `Level::fallback()`.
#[inline]
pub fn hash_u32_slice_with_level(level: Level, data: &[u32]) -> u64 {
    dispatch!(level, simd => hash_u32_slice_kernel(simd, data))
}

/// Computes a deterministic 64-bit checksum over `data` using runtime-dispatched SIMD.
///
/// Produces the exact same checksum across AVX2, SSE4.2, NEON, WASM SIMD128, and scalar
/// fallback.
#[inline]
pub fn hash_u32_slice_simd(data: &[u32]) -> u64 {
    hash_u32_slice_with_level(simd_level(), data)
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

/// Appends the ascending indices `i` where `data[i] == needle` to `out` using the
/// specified SIMD [`Level`].
#[inline]
pub fn filter_eq_u32_indices_with_level(
    level: Level,
    data: &[u32],
    needle: u32,
    out: &mut Vec<usize>,
) {
    dispatch!(level, simd => filter_eq_u32_indices_kernel(simd, data, needle, out));
}

/// Appends the ascending indices `i` where `data[i] == needle` to `out` using
/// runtime-dispatched 8-lane SIMD.
#[inline]
pub fn filter_eq_u32_indices_simd(data: &[u32], needle: u32, out: &mut Vec<usize>) {
    filter_eq_u32_indices_with_level(simd_level(), data, needle, out);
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

/// Counts elements `x` in `data` where `x == needle` using the specified SIMD [`Level`].
#[inline]
pub fn count_eq_u32_with_level(level: Level, data: &[u32], needle: u32) -> usize {
    dispatch!(level, simd => count_eq_u32_kernel(simd, data, needle))
}

/// Counts elements `x` in `data` where `x == needle` using runtime-dispatched 8-lane SIMD.
#[inline]
pub fn count_eq_u32_simd(data: &[u32], needle: u32) -> usize {
    count_eq_u32_with_level(simd_level(), data, needle)
}
