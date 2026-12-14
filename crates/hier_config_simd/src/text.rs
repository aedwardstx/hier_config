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

/// Returns `true` iff `bytes` contains an odd number of unescaped double quotes
/// (i.e. leaves the scanner inside a double-quoted string) using runtime-dispatched SIMD.
#[inline]
pub fn quote_parity_is_odd_simd(bytes: &[u8]) -> bool {
    toggle_double_quote_state_simd(bytes, false)
}
