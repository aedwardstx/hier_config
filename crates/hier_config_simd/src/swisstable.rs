//! Runtime-dispatched 16-way `SwissTable` control-byte probing kernels.

#![allow(clippy::inline_always)] // Required by `fearless_simd::dispatch!` for target_feature inlining.

use fearless_simd::{Simd, prelude::*, u8x16};

use crate::define_simd_pair;

/// Control byte sentinel representing an empty `SwissTable` slot.
pub const CTRL_EMPTY: u8 = 0x80;

/// Width (number of slots) of a single `SwissTable` control-byte group.
pub const SWISSTABLE_GROUP_WIDTH: usize = 16;

#[inline(always)]
#[allow(clippy::cast_possible_truncation)]
fn probe_eq_group16_impl<S: Simd>(simd: S, ctrl: &[u8; 16], target: u8) -> u16 {
    u8x16::load_array_ref(simd, ctrl)
        .simd_eq(u8x16::splat(simd, target))
        .to_bitmask() as u16
}

define_simd_pair! {
    /// Probes a 16-byte `SwissTable` control group for slots matching `h2`, returning a
    /// 16-bit bitmask where bit `i` is set iff `ctrl[i] == h2`.
    pub fn probe_h2_group16_simd / probe_h2_group16_simd_with_level(
        ctrl: &[u8; 16],
        h2: u8,
    ) -> u16 => probe_eq_group16_impl(ctrl, h2);
}

define_simd_pair! {
    /// Probes a 16-byte `SwissTable` control group for empty slots (`ctrl[i] == 0x80`),
    /// returning a 16-bit bitmask where bit `i` is set iff `ctrl[i] == 0x80`.
    pub fn probe_empty_group16_simd / probe_empty_group16_simd_with_level(
        ctrl: &[u8; 16],
    ) -> u16 => probe_eq_group16_impl(ctrl, CTRL_EMPTY);
}
