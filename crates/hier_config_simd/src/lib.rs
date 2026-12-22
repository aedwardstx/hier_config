//! Portable, safe, runtime-dispatched SIMD kernels for `hier_config` powered by
//! [`fearless_simd`].
//!
//! Caches the detected CPU [`fearless_simd::Level`] once per process so all
//! downstream crates (`hier_config_core`, `hier_config_ir`, `hier_config_dataplane`)
//! can invoke runtime-multiversioned AVX2 / SSE4.2 / NEON / WASM SIMD128 kernels
//! while keeping `#![forbid(unsafe_code)]` intact across every semantic crate.

#![forbid(unsafe_code)]

use std::sync::OnceLock;

pub mod acl_match;
pub mod bitset_ops;
pub mod blake3;
pub mod search;
pub mod soa;
pub mod swisstable;
pub mod text;

pub use acl_match::{
    extract_bit_u32x8_simd, extract_bit_u32x8_simd_at, first_matching_ipv4_prefix_rule_simd,
    first_matching_ipv4_prefix_rule_simd_at, first_matching_ipv4_route_acl_simd,
    first_matching_ipv4_route_acl_simd_at, first_matching_ipv4_rule_simd,
    first_matching_ipv4_rule_simd_at, first_matching_ipv6_rule_simd,
    first_matching_ipv6_rule_simd_at, ipv6_prefix_matches_simd, ipv6_prefix_matches_simd_at,
    mask_ipv4_prefix_lengths_simd, mask_ipv4_prefix_lengths_simd_at,
};
pub use bitset_ops::{
    BITMAP_WORDS, array_diff_u16_simd, array_diff_u16_simd_with_level, array_intersect_u16_simd,
    array_intersect_u16_simd_with_level, array_union_u16_simd, array_union_u16_simd_with_level,
    bitmap_and_simd, bitmap_and_simd_with_level, bitmap_diff_simd, bitmap_diff_simd_with_level,
    bitmap_first_nonzero_simd, bitmap_first_nonzero_simd_with_level, bitmap_or_simd,
    bitmap_or_simd_with_level, bitmap_popcnt_simd, bitmap_popcnt_simd_with_level,
    bitmap_union_with_simd, bitmap_union_with_simd_with_level,
};
pub use blake3::{
    Blake3Hasher, KEY_LEN as BLAKE3_KEY_LEN, OUT_LEN as BLAKE3_OUT_LEN, blake3_hash,
    blake3_hash_with_level, blake3_keyed_hash, blake3_keyed_hash_with_level,
};
pub use fearless_simd::Level;
pub use search::{
    binary_search_u32_simd, binary_search_u32_simd_at, contains_u32_simd, contains_u32_simd_at,
    contains_u64_simd, contains_u64_simd_at, find_interval_u128_key_simd,
    find_interval_u128_key_simd_at, find_interval_u128_simd, find_interval_u128_simd_at,
    partition_point_u32_key_simd, partition_point_u32_key_simd_at, partition_point_u32_simd,
    partition_point_u32_simd_at,
};
pub use soa::{
    argmin_u64_simd, argmin_u64_with_level, count_eq_u32_simd, count_lt_u32_key_simd,
    count_lt_u32_key_with_level, filter_eq_u32_indices_simd, first_mismatch_u32_triples_simd,
    first_mismatch_u32_triples_with_level, for_each_eq_u16_key_simd,
    for_each_eq_u16_key_with_level, for_each_ne_u16_key_simd, for_each_ne_u16_key_with_level,
    hash_and_minhash_entries_simd, hash_and_minhash_entries_with_level, hash_u32_slice_simd,
    is_all_equal_u32_simd, is_all_equal_u32_with_level, radix_sort_u64_with_u32_simd,
    rle_run_end_u32_simd, rle_run_end_u32_with_level,
};
pub use swisstable::{
    CTRL_EMPTY, SWISSTABLE_GROUP_WIDTH, probe_empty_group16_simd,
    probe_empty_group16_simd_with_level, probe_h2_group16_simd, probe_h2_group16_simd_with_level,
};
pub use text::{
    count_lf_lines_ascii_fast_simd, count_lf_lines_ascii_fast_with_level,
    count_unescaped_quotes_simd, find_line_boundary_candidate_simd,
    find_line_boundary_candidate_with_level, format_ipv4_u32_simd, format_ipv4_u32_with_level,
    is_already_normalized_simd, leading_ascii_spaces_simd, leading_ascii_spaces_with_level,
    parse_ipv4_simd, parse_ipv4_with_level, quote_parity_is_odd_simd,
    toggle_double_quote_state_simd, tokenize_ascii_words_simd, tokenize_ascii_words_with_level,
};

static SIMD_LEVEL: OnceLock<Level> = OnceLock::new();

/// Returns the cached runtime-detected SIMD [`Level`] for the current CPU.
#[inline]
pub fn simd_level() -> Level {
    *SIMD_LEVEL.get_or_init(Level::new)
}

/// Splits a 128-bit integer into `(high_64, low_64)`.
#[allow(clippy::cast_possible_truncation)]
#[inline]
pub(crate) const fn split_u128(value: u128) -> (u64, u64) {
    ((value >> 64) as u64, value as u64)
}

/// Calls `f(bit_index)` for each set bit in `mask`, from least to most significant.
#[inline]
pub(crate) fn for_each_set_bit(mut mask: u64, mut f: impl FnMut(usize)) {
    while mask != 0 {
        f(mask.trailing_zeros() as usize);
        mask &= mask - 1;
    }
}

/// Generates paired `(explicit-level, runtime-dispatched)` SIMD wrappers around
/// generic `fn<S: Simd>(simd: S, ...)` kernels.
#[macro_export]
#[doc(hidden)]
macro_rules! __define_simd_pair {
    (
        $(
            $(#[$meta:meta])*
            pub fn $simd_fn:ident / $level_fn:ident $(<$($gen:ident),+>)? (
                $($arg:ident : $ty:ty),* $(,)?
            ) $(-> $ret:ty)?
            => $kernel:ident ( $($karg:expr),* $(,)? );
        )*
    ) => {
        $(
            $(#[$meta])*
            #[inline]
            pub fn $level_fn $(<$($gen),+>)? (
                level: fearless_simd::Level,
                $($arg : $ty),*
            ) $(-> $ret)? {
                fearless_simd::dispatch!(level, simd => $kernel(simd, $($karg),*))
            }

            $(#[$meta])*
            #[inline]
            pub fn $simd_fn $(<$($gen),+>)? (
                $($arg : $ty),*
            ) $(-> $ret)? {
                $level_fn($crate::simd_level(), $($arg),*)
            }
        )*
    };
}
pub(crate) use __define_simd_pair as define_simd_pair;
