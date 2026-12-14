//! Runtime-dispatched 16-way `SwissTable` control-byte probing kernels.

#![allow(clippy::inline_always)] // Required by `fearless_simd::dispatch!` for target_feature inlining.

use fearless_simd::{Level, Simd, dispatch, prelude::*, u8x16};

/// Control byte sentinel representing an empty `SwissTable` slot.
pub const CTRL_EMPTY: u8 = 0x80;

/// Width (number of slots) of a single `SwissTable` control-byte group.
pub const SWISSTABLE_GROUP_WIDTH: usize = 16;

#[inline(always)]
#[allow(clippy::cast_possible_truncation)]
fn probe_eq_group16_impl<S: Simd>(simd: S, ctrl: &[u8; 16], target: u8) -> u16 {
    let v_ctrl = u8x16::load_array_ref(simd, ctrl);
    let v_target = u8x16::splat(simd, target);
    v_ctrl.simd_eq(v_target).to_bitmask() as u16
}

/// Probes a 16-byte `SwissTable` control group for slots matching `h2` using an explicit
/// SIMD [`Level`], returning a 16-bit bitmask where bit `i` is set iff `ctrl[i] == h2`.
pub fn probe_h2_group16_simd_with_level(level: Level, ctrl: &[u8; 16], h2: u8) -> u16 {
    dispatch!(level, simd => probe_eq_group16_impl(simd, ctrl, h2))
}

/// Probes a 16-byte `SwissTable` control group for slots matching `h2` using runtime-detected
/// SIMD, returning a 16-bit bitmask where bit `i` is set iff `ctrl[i] == h2`.
#[inline]
pub fn probe_h2_group16_simd(ctrl: &[u8; 16], h2: u8) -> u16 {
    probe_h2_group16_simd_with_level(crate::simd_level(), ctrl, h2)
}

/// Probes a 16-byte `SwissTable` control group for empty slots (`ctrl[i] == 0x80`) using an
/// explicit SIMD [`Level`], returning a 16-bit bitmask where bit `i` is set iff `ctrl[i] == 0x80`.
pub fn probe_empty_group16_simd_with_level(level: Level, ctrl: &[u8; 16]) -> u16 {
    dispatch!(level, simd => probe_eq_group16_impl(simd, ctrl, CTRL_EMPTY))
}

/// Probes a 16-byte `SwissTable` control group for empty slots (`ctrl[i] == 0x80`) using
/// runtime-detected SIMD, returning a 16-bit bitmask where bit `i` is set iff `ctrl[i] == 0x80`.
#[inline]
pub fn probe_empty_group16_simd(ctrl: &[u8; 16]) -> u16 {
    probe_empty_group16_simd_with_level(crate::simd_level(), ctrl)
}
