//! Portable, safe, runtime-dispatched SIMD kernels for `hier_config` powered by
//! [`fearless_simd`].
//!
//! Caches the detected CPU [`fearless_simd::Level`] once per process so all
//! downstream crates (`hier_config_core`, `hier_config_ir`, `hier_config_dataplane`)
//! can invoke runtime-multiversioned AVX2 / SSE4.2 / NEON / WASM SIMD128 kernels
//! while keeping `#![forbid(unsafe_code)]` intact across every semantic crate.

pub mod soa;
pub mod text;

use std::sync::OnceLock;

pub use fearless_simd::Level;
pub use soa::{count_eq_u32_simd, filter_eq_u32_indices_simd, hash_u32_slice_simd};
pub use text::{
    count_unescaped_quotes_simd, is_already_normalized_simd, quote_parity_is_odd_simd,
    toggle_double_quote_state_simd,
};

pub mod bitset_ops;
pub mod swisstable;

pub use bitset_ops::{
    BITMAP_WORDS, array_intersect_u16_simd, array_intersect_u16_simd_with_level, bitmap_and_simd,
    bitmap_and_simd_with_level, bitmap_diff_simd, bitmap_diff_simd_with_level, bitmap_or_simd,
    bitmap_or_simd_with_level, bitmap_union_with_simd, bitmap_union_with_simd_with_level,
};
pub use swisstable::{
    CTRL_EMPTY, SWISSTABLE_GROUP_WIDTH, probe_empty_group16_simd,
    probe_empty_group16_simd_with_level, probe_h2_group16_simd, probe_h2_group16_simd_with_level,
};

static SIMD_LEVEL: OnceLock<Level> = OnceLock::new();

/// Returns the cached runtime-detected SIMD [`Level`] for the current CPU.
#[inline]
pub fn simd_level() -> Level {
    *SIMD_LEVEL.get_or_init(Level::new)
}
