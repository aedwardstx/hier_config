//! Vectorized ASCII whitespace normalization and `FortiOS` double-quote scanning
//! kernels powered by [`fearless_simd`].

use fearless_simd::prelude::*;
use fearless_simd::{Level, Simd, dispatch, u8x16, u8x32};

use crate::simd_level;

/// Scalar tail for [`is_already_normalized_kernel`].
#[inline]
fn is_already_normalized_tail(tail: &[u8], mut prev_space: bool) -> bool {
    for &b in tail {
        if !(0x20..0x80).contains(&b) {
            return false;
        }
        if b == b' ' {
            if prev_space {
                return false;
            }
            prev_space = true;
        } else {
            prev_space = false;
        }
    }
    true
}

#[inline]
fn is_already_normalized_kernel<S: Simd>(simd: S, bytes: &[u8]) -> bool {
    let mut prev_space = false;

    let min_ascii_32 = u8x32::splat(simd, 0x20);
    let max_ascii_32 = u8x32::splat(simd, 0x80);
    let space_32 = u8x32::splat(simd, b' ');

    let (chunks32, rem32) = bytes.as_chunks::<32>();
    for &chunk in chunks32 {
        let v = u8x32::simd_from(simd, chunk);
        let invalid = v.simd_lt(min_ascii_32) | v.simd_ge(max_ascii_32);
        if invalid.any_true() {
            return false;
        }
        let sp_mask = v.simd_eq(space_32).to_bitmask();
        if (prev_space && (sp_mask & 1) != 0) || (sp_mask & (sp_mask >> 1)) != 0 {
            return false;
        }
        prev_space = (sp_mask & (1u64 << 31)) != 0;
    }

    let min_ascii_16 = u8x16::splat(simd, 0x20);
    let max_ascii_16 = u8x16::splat(simd, 0x80);
    let space_16 = u8x16::splat(simd, b' ');

    let (chunks16, rem16) = rem32.as_chunks::<16>();
    for &chunk in chunks16 {
        let v = u8x16::simd_from(simd, chunk);
        let invalid = v.simd_lt(min_ascii_16) | v.simd_ge(max_ascii_16);
        if invalid.any_true() {
            return false;
        }
        let sp_mask = v.simd_eq(space_16).to_bitmask();
        if (prev_space && (sp_mask & 1) != 0) || (sp_mask & (sp_mask >> 1)) != 0 {
            return false;
        }
        prev_space = (sp_mask & (1u64 << 15)) != 0;
    }

    is_already_normalized_tail(rem16, prev_space)
}

/// Checks whether `s` is already whitespace-normalized using the specified SIMD [`Level`].
///
/// Returns `true` iff `s` is empty, or:
/// - has no leading or trailing ASCII space (`b' '`),
/// - contains only printable ASCII bytes in `0x20..0x80` (no control/tab/CR/LF bytes
///   `< 0x20` and no non-ASCII UTF-8 bytes `>= 0x80`), and
/// - contains no adjacent double-space (`"  "`).
#[inline]
pub fn is_already_normalized_with_level(level: Level, s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.is_empty() {
        return true;
    }
    if bytes[0] == b' ' || bytes[bytes.len() - 1] == b' ' {
        return false;
    }
    dispatch!(level, simd => is_already_normalized_kernel(simd, bytes))
}

/// Fast-checks whether `s` is already whitespace-normalized using runtime-dispatched SIMD.
///
/// Returns `true` iff `s` has no leading/trailing ASCII whitespace, no non-ASCII bytes
/// (`>= 0x80`), no control/tab/CR/LF bytes (`< 0x20`), and no adjacent double spaces.
#[inline]
pub fn is_already_normalized_simd(s: &str) -> bool {
    is_already_normalized_with_level(simd_level(), s)
}

/// Scalar escape-aware quote state transition over a small slice.
#[inline]
fn scan_quotes_scalar(bytes: &[u8], in_quote: &mut bool, escaped: &mut bool, count: &mut usize) {
    for &b in bytes {
        if *escaped {
            *escaped = false;
            continue;
        }
        if *in_quote && b == b'\\' {
            *escaped = true;
        } else if b == b'"' {
            *in_quote = !*in_quote;
            *count += 1;
        }
    }
}

#[inline]
fn scan_quotes_kernel<S: Simd>(simd: S, bytes: &[u8], initial_in_quote: bool) -> (bool, usize) {
    let quote = u8x16::splat(simd, b'"');
    let backslash = u8x16::splat(simd, b'\\');

    let mut in_quote = initial_in_quote;
    let mut escaped = false;
    let mut count = 0usize;

    let (chunks, remainder) = bytes.as_chunks::<16>();
    for &chunk in chunks {
        let v = u8x16::simd_from(simd, chunk);
        let interesting = v.simd_eq(quote) | v.simd_eq(backslash);
        if interesting.all_false() {
            // Neither `"` nor `\` appears in this 16-byte chunk. Any pending escape from
            // the end of the previous chunk is consumed by `chunk[0]`.
            escaped = false;
        } else {
            scan_quotes_scalar(&chunk, &mut in_quote, &mut escaped, &mut count);
        }
    }

    scan_quotes_scalar(remainder, &mut in_quote, &mut escaped, &mut count);
    (in_quote, count)
}

/// Updates double-quote nesting state across `bytes` using the specified SIMD [`Level`],
/// honoring `\"` and `\\` escapes inside double-quoted strings.
#[inline]
pub fn toggle_double_quote_state_with_level(level: Level, bytes: &[u8], in_quote: bool) -> bool {
    dispatch!(level, simd => scan_quotes_kernel(simd, bytes, in_quote)).0
}

/// Updates double-quote nesting state across `bytes` using runtime-dispatched SIMD,
/// honoring `\"` and `\\` escapes inside double-quoted strings.
///
/// Fast-skips 16-byte chunks containing neither `b'"'` nor `b'\\'`.
#[inline]
pub fn toggle_double_quote_state_simd(bytes: &[u8], in_quote: bool) -> bool {
    toggle_double_quote_state_with_level(simd_level(), bytes, in_quote)
}

/// Counts unescaped double-quote (`b'"'`) bytes in `bytes` using the specified SIMD [`Level`],
/// honoring `\"` and `\\` escapes inside double-quoted strings.
#[inline]
pub fn count_unescaped_quotes_with_level(level: Level, bytes: &[u8]) -> usize {
    dispatch!(level, simd => scan_quotes_kernel(simd, bytes, false)).1
}

/// Counts unescaped double-quote (`b'"'`) bytes in `bytes` using runtime-dispatched SIMD,
/// honoring `\"` and `\\` escapes inside double-quoted strings.
///
/// Fast-skips 16-byte chunks containing neither `b'"'` nor `b'\\'`.
#[inline]
pub fn count_unescaped_quotes_simd(bytes: &[u8]) -> usize {
    count_unescaped_quotes_with_level(simd_level(), bytes)
}

/// Returns `true` iff `bytes` contains an odd number of unescaped double quotes
/// (i.e. leaves the scanner inside a double-quoted string) using the specified SIMD [`Level`].
#[inline]
pub fn quote_parity_is_odd_with_level(level: Level, bytes: &[u8]) -> bool {
    toggle_double_quote_state_with_level(level, bytes, false)
}

#[inline]
fn find_line_boundary_candidate_kernel<S: Simd>(simd: S, bytes: &[u8]) -> Option<usize> {
    let max_ctrl_32 = u8x32::splat(simd, 0x1E);
    let non_ascii_32 = u8x32::splat(simd, 0x80);
    let (chunks32, rem32) = bytes.as_chunks::<32>();
    let mut base = 0usize;
    for &chunk in chunks32 {
        let v = u8x32::simd_from(simd, chunk);
        let cand = v.simd_le(max_ctrl_32) | v.simd_ge(non_ascii_32);
        let mask = cand.to_bitmask();
        if mask != 0 {
            return Some(base + mask.trailing_zeros() as usize);
        }
        base += 32;
    }

    let max_ctrl_16 = u8x16::splat(simd, 0x1E);
    let non_ascii_16 = u8x16::splat(simd, 0x80);
    let (chunks16, rem16) = rem32.as_chunks::<16>();
    for &chunk in chunks16 {
        let v = u8x16::simd_from(simd, chunk);
        let cand = v.simd_le(max_ctrl_16) | v.simd_ge(non_ascii_16);
        let mask = cand.to_bitmask();
        if mask != 0 {
            return Some(base + mask.trailing_zeros() as usize);
        }
        base += 16;
    }

    for (offset, &b) in rem16.iter().enumerate() {
        if b <= 0x1E || b >= 0x80 {
            return Some(base + offset);
        }
    }
    None
}

/// Returns the byte offset of the first byte in `bytes` that could begin a Python
/// `str.splitlines()` boundary (`b <= 0x1E || b >= 0x80`) using the specified SIMD [`Level`].
///
/// Pure printable ASCII slices (`0x1F..0x80`) are skipped 32 bytes per iteration without
/// UTF-8 decoding.
#[inline]
pub fn find_line_boundary_candidate_with_level(level: Level, bytes: &[u8]) -> Option<usize> {
    dispatch!(level, simd => find_line_boundary_candidate_kernel(simd, bytes))
}

/// Returns the byte offset of the first byte in `bytes` that could begin a Python
/// `str.splitlines()` boundary (`b <= 0x1E || b >= 0x80`) using runtime-dispatched SIMD.
#[inline]
pub fn find_line_boundary_candidate_simd(bytes: &[u8]) -> Option<usize> {
    find_line_boundary_candidate_with_level(simd_level(), bytes)
}

#[inline]
fn count_lf_lines_ascii_fast_kernel<S: Simd>(simd: S, bytes: &[u8]) -> Option<usize> {
    if bytes.is_empty() {
        return Some(0);
    }
    let max_ctrl_32 = u8x32::splat(simd, 0x1E);
    let non_ascii_32 = u8x32::splat(simd, 0x80);
    let lf_32 = u8x32::splat(simd, b'\n');
    let tab_32 = u8x32::splat(simd, b'\t');

    let mut lf_count = 0usize;
    let (chunks32, rem32) = bytes.as_chunks::<32>();
    for &chunk in chunks32 {
        let v = u8x32::simd_from(simd, chunk);
        let is_lf = v.simd_eq(lf_32);
        let exotic =
            (v.simd_le(max_ctrl_32) & !is_lf & !v.simd_eq(tab_32)) | v.simd_ge(non_ascii_32);
        if exotic.any_true() {
            return None;
        }
        lf_count += is_lf.to_bitmask().count_ones() as usize;
    }

    let max_ctrl_16 = u8x16::splat(simd, 0x1E);
    let non_ascii_16 = u8x16::splat(simd, 0x80);
    let lf_16 = u8x16::splat(simd, b'\n');
    let tab_16 = u8x16::splat(simd, b'\t');
    let (chunks16, rem16) = rem32.as_chunks::<16>();
    for &chunk in chunks16 {
        let v = u8x16::simd_from(simd, chunk);
        let is_lf = v.simd_eq(lf_16);
        let exotic =
            (v.simd_le(max_ctrl_16) & !is_lf & !v.simd_eq(tab_16)) | v.simd_ge(non_ascii_16);
        if exotic.any_true() {
            return None;
        }
        lf_count += is_lf.to_bitmask().count_ones() as usize;
    }

    for &b in rem16 {
        if b == b'\n' {
            lf_count += 1;
        } else if (b <= 0x1E && b != b'\t') || b >= 0x80 {
            return None;
        }
    }

    let trailing_non_lf = usize::from(bytes[bytes.len() - 1] != b'\n');
    Some(lf_count + trailing_non_lf)
}

/// Counts lines in `bytes` matching Python's `str.splitlines()` when `bytes` is pure
/// ASCII with `\n`-only line endings (allowing `\t`), returning `None` if any `\r`,
/// exotic control byte, or non-ASCII UTF-8 byte is encountered.
#[inline]
pub fn count_lf_lines_ascii_fast_with_level(level: Level, bytes: &[u8]) -> Option<usize> {
    dispatch!(level, simd => count_lf_lines_ascii_fast_kernel(simd, bytes))
}

/// Counts lines in `bytes` using runtime-dispatched 32-byte SIMD fast path, returning
/// `None` if a scalar `splitlines()` fallback is needed.
#[inline]
pub fn count_lf_lines_ascii_fast_simd(bytes: &[u8]) -> Option<usize> {
    count_lf_lines_ascii_fast_with_level(simd_level(), bytes)
}

#[inline]
fn leading_ascii_spaces_kernel<S: Simd>(simd: S, bytes: &[u8]) -> Option<usize> {
    let space_16 = u8x16::splat(simd, b' ');
    let (chunks16, rem16) = bytes.as_chunks::<16>();
    let mut base = 0usize;
    for &chunk in chunks16 {
        let v = u8x16::simd_from(simd, chunk);
        let non_space = v.simd_ne(space_16).to_bitmask();
        if non_space != 0 {
            let idx = base + non_space.trailing_zeros() as usize;
            let b = bytes[idx];
            return if (0x21..0x80).contains(&b) {
                Some(idx)
            } else {
                None
            };
        }
        base += 16;
    }

    for (offset, &b) in rem16.iter().enumerate() {
        if b != b' ' {
            return if (0x21..0x80).contains(&b) {
                Some(base + offset)
            } else {
                None
            };
        }
    }
    Some(bytes.len())
}

/// Counts leading ASCII space (`b' '`) bytes using the specified SIMD [`Level`].
///
/// Returns `None` if the first non-space byte is a control character (`<= 0x20`, e.g. `\t`)
/// or non-ASCII UTF-8 byte (`>= 0x80`), signaling the caller to fall back to Unicode-aware
/// `trim_start()`.
#[inline]
pub fn leading_ascii_spaces_with_level(level: Level, bytes: &[u8]) -> Option<usize> {
    dispatch!(level, simd => leading_ascii_spaces_kernel(simd, bytes))
}

/// Counts leading ASCII space (`b' '`) bytes using runtime-dispatched SIMD, returning
/// `None` when Unicode/tab fallback is required.
#[inline]
pub fn leading_ascii_spaces_simd(bytes: &[u8]) -> Option<usize> {
    leading_ascii_spaces_with_level(simd_level(), bytes)
}

/// Returns `true` iff `bytes` contains an odd number of unescaped double quotes
/// (i.e. leaves the scanner inside a double-quoted string) using runtime-dispatched SIMD.
#[inline]
pub fn quote_parity_is_odd_simd(bytes: &[u8]) -> bool {
    toggle_double_quote_state_simd(bytes, false)
}
