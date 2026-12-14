//! Portable, safe, runtime-dispatched SIMD kernels for `hier_config` powered by
//! [`fearless_simd`].
//!
//! Caches the detected CPU [`fearless_simd::Level`] once per process so all
//! downstream crates (`hier_config_core`, `hier_config_ir`, `hier_config_dataplane`)
//! can invoke runtime-multiversioned AVX2 / SSE4.2 / NEON / WASM SIMD128 kernels
//! while keeping `#![forbid(unsafe_code)]` intact across every semantic crate.

use std::sync::OnceLock;

pub mod acl_match;
pub mod search;

pub use acl_match::{
    first_matching_ipv4_rule_simd, first_matching_ipv4_rule_simd_at, ipv6_prefix_matches_simd,
    ipv6_prefix_matches_simd_at,
};
pub use fearless_simd::Level;
pub use search::{
    binary_search_u32_simd, binary_search_u32_simd_at, contains_u32_simd, contains_u32_simd_at,
    contains_u64_simd, contains_u64_simd_at, find_interval_u128_key_simd,
    find_interval_u128_key_simd_at, find_interval_u128_simd, find_interval_u128_simd_at,
    partition_point_u32_key_simd, partition_point_u32_key_simd_at, partition_point_u32_simd,
    partition_point_u32_simd_at,
};

static SIMD_LEVEL: OnceLock<Level> = OnceLock::new();

/// Returns the cached runtime-detected SIMD [`Level`] for the current CPU.
#[inline]
pub fn simd_level() -> Level {
    *SIMD_LEVEL.get_or_init(Level::new)
}
