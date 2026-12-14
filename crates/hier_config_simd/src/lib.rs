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

static SIMD_LEVEL: OnceLock<Level> = OnceLock::new();

/// Returns the cached runtime-detected SIMD [`Level`] for the current CPU.
#[inline]
pub fn simd_level() -> Level {
    *SIMD_LEVEL.get_or_init(Level::new)
}
