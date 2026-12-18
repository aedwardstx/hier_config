//! Vectorized ASCII whitespace normalization and `FortiOS` double-quote scanning
//! kernels powered by [`fearless_simd`].

use fearless_simd::prelude::*;
use fearless_simd::{Level, Simd, dispatch, u8x16, u8x32, u32x4};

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

#[inline]
fn parse_octet(bytes: &[u8]) -> Option<u32> {
    match bytes.len() {
        1 => Some(u32::from(bytes[0] - b'0')),
        2 => {
            if bytes[0] == b'0' {
                return None;
            }
            Some(u32::from(bytes[0] - b'0') * 10 + u32::from(bytes[1] - b'0'))
        }
        3 => {
            if bytes[0] == b'0' {
                return None;
            }
            let val = u32::from(bytes[0] - b'0') * 100
                + u32::from(bytes[1] - b'0') * 10
                + u32::from(bytes[2] - b'0');
            (val <= 255).then_some(val)
        }
        _ => None,
    }
}

#[inline]
fn parse_ipv4_kernel<S: Simd>(simd: S, bytes: &[u8]) -> Option<u32> {
    let len = bytes.len();
    if !(7..=15).contains(&len) {
        return None;
    }
    let mut padded = [b'0'; 16];
    padded[..len].copy_from_slice(bytes);
    let v = u8x16::simd_from(simd, padded);
    let is_dot = v.simd_eq(u8x16::splat(simd, b'.'));
    let is_digit = v.simd_ge(u8x16::splat(simd, b'0')) & v.simd_le(u8x16::splat(simd, b'9'));
    let valid_mask = (is_dot | is_digit).to_bitmask();
    let len_mask = (1u64 << len) - 1;
    if (valid_mask & len_mask) != len_mask {
        return None;
    }
    let mut dot_mask = is_dot.to_bitmask() & len_mask;
    if dot_mask.count_ones() != 3 {
        return None;
    }
    let d0 = dot_mask.trailing_zeros() as usize;
    dot_mask &= dot_mask - 1;
    let d1 = dot_mask.trailing_zeros() as usize;
    dot_mask &= dot_mask - 1;
    let d2 = dot_mask.trailing_zeros() as usize;

    let o0 = parse_octet(&bytes[..d0])?;
    let o1 = parse_octet(&bytes[d0 + 1..d1])?;
    let o2 = parse_octet(&bytes[d1 + 1..d2])?;
    let o3 = parse_octet(&bytes[d2 + 1..])?;
    Some((o0 << 24) | (o1 << 16) | (o2 << 8) | o3)
}

/// Parses an IPv4 dotted-quad ASCII string into big-endian `u32` bits using `u8x16` SIMD
/// validation and dot-mask extraction at an explicit [`Level`].
///
/// Matches `std::net::Ipv4Addr::from_str` semantics strictly (rejects leading zeros,
/// values `> 255`, and non-ASCII bytes).
#[inline]
pub fn parse_ipv4_with_level(level: Level, bytes: &[u8]) -> Option<u32> {
    dispatch!(level, simd => parse_ipv4_kernel(simd, bytes))
}

/// Parses an IPv4 dotted-quad ASCII string into big-endian `u32` bits using
/// runtime-dispatched `u8x16` SIMD.
#[inline]
pub fn parse_ipv4_simd(bytes: &[u8]) -> Option<u32> {
    parse_ipv4_with_level(simd_level(), bytes)
}

#[inline]
fn tokenize_ascii_words_kernel<S: Simd>(simd: S, bytes: &[u8], out: &mut Vec<(usize, usize)>) {
    let sp_32 = u8x32::splat(simd, b' ');
    let tab_32 = u8x32::splat(simd, b'\t');
    let mut in_word = false;
    let mut word_start = 0usize;

    let (chunks32, rem32) = bytes.as_chunks::<32>();
    let mut base = 0usize;
    for &chunk in chunks32 {
        let v = u8x32::simd_from(simd, chunk);
        let ws_mask = (v.simd_eq(sp_32) | v.simd_eq(tab_32)).to_bitmask() & 0xFFFF_FFFF;
        let non_ws = (!ws_mask) & 0xFFFF_FFFF;
        let prev_non_ws = ((non_ws << 1) | u64::from(in_word)) & 0xFFFF_FFFF;
        let mut starts = non_ws & !prev_non_ws;
        let mut ends = ws_mask & prev_non_ws;

        if in_word && ends != 0 {
            let e = ends.trailing_zeros() as usize;
            ends &= ends - 1;
            out.push((word_start, base + e));
            in_word = false;
        }
        while starts != 0 {
            let s = starts.trailing_zeros() as usize;
            starts &= starts - 1;
            if ends != 0 {
                let e = ends.trailing_zeros() as usize;
                ends &= ends - 1;
                out.push((base + s, base + e));
            } else {
                word_start = base + s;
                in_word = true;
            }
        }
        base += 32;
    }

    for (offset, &b) in rem32.iter().enumerate() {
        let is_ws = b == b' ' || b == b'\t';
        if !in_word && !is_ws {
            word_start = base + offset;
            in_word = true;
        } else if in_word && is_ws {
            out.push((word_start, base + offset));
            in_word = false;
        }
    }
    if in_word {
        out.push((word_start, bytes.len()));
    }
}

/// Appends `(start, end)` byte ranges of ASCII space/tab-separated words in `bytes`
/// into `out` using 32-byte `u8x32` transition-bitmask SIMD at an explicit [`Level`].
#[inline]
pub fn tokenize_ascii_words_with_level(level: Level, bytes: &[u8], out: &mut Vec<(usize, usize)>) {
    dispatch!(level, simd => tokenize_ascii_words_kernel(simd, bytes, out));
}

/// Appends `(start, end)` byte ranges of ASCII space/tab-separated words in `bytes`
/// into `out` using runtime-dispatched 32-byte `u8x32` SIMD.
#[inline]
pub fn tokenize_ascii_words_simd(bytes: &[u8], out: &mut Vec<(usize, usize)>) {
    tokenize_ascii_words_with_level(simd_level(), bytes, out);
}

#[inline]
fn format_ipv4_u32_kernel<S: Simd>(simd: S, ip_bits: u32, buf: &mut [u8; 15]) -> usize {
    let octets = [
        (ip_bits >> 24) & 0xFF,
        (ip_bits >> 16) & 0xFF,
        (ip_bits >> 8) & 0xFF,
        ip_bits & 0xFF,
    ];
    let v = u32x4::from_slice(simd, &octets);
    // Exact reciprocal division for 0..=255:
    //   q100 = (v * 5243) >> 19
    //   q10  = (rem * 6554) >> 16
    let q100 = (v * u32x4::splat(simd, 5243)) >> 19;
    let rem100 = v - q100 * u32x4::splat(simd, 100);
    let q10 = (rem100 * u32x4::splat(simd, 6554)) >> 16;
    let rem10 = rem100 - q10 * u32x4::splat(simd, 10);

    let h: [u32; 4] = *q100;
    let t: [u32; 4] = *q10;
    let o: [u32; 4] = *rem10;

    let mut pos = 0usize;
    for i in 0..4 {
        if i > 0 {
            buf[pos] = b'.';
            pos += 1;
        }
        #[allow(clippy::cast_possible_truncation)]
        if h[i] != 0 {
            buf[pos] = b'0' + h[i] as u8;
            buf[pos + 1] = b'0' + t[i] as u8;
            buf[pos + 2] = b'0' + o[i] as u8;
            pos += 3;
        } else if t[i] != 0 {
            buf[pos] = b'0' + t[i] as u8;
            buf[pos + 1] = b'0' + o[i] as u8;
            pos += 2;
        } else {
            buf[pos] = b'0' + o[i] as u8;
            pos += 1;
        }
    }
    pos
}

/// Formats a big-endian IPv4 `u32` address into `buf` using 4-octet `u32x4` SIMD
/// reciprocal division at an explicit [`Level`], returning the written ASCII byte length.
#[inline]
pub fn format_ipv4_u32_with_level(level: Level, ip_bits: u32, buf: &mut [u8; 15]) -> usize {
    dispatch!(level, simd => format_ipv4_u32_kernel(simd, ip_bits, buf))
}

/// Formats a big-endian IPv4 `u32` address into `buf` using runtime-dispatched `u32x4` SIMD,
/// returning the written ASCII byte length.
#[inline]
pub fn format_ipv4_u32_simd(ip_bits: u32, buf: &mut [u8; 15]) -> usize {
    format_ipv4_u32_with_level(simd_level(), ip_bits, buf)
}

/// Returns `true` iff `bytes` contains an odd number of unescaped double quotes
/// (i.e. leaves the scanner inside a double-quoted string) using runtime-dispatched SIMD.
#[inline]
pub fn quote_parity_is_odd_simd(bytes: &[u8]) -> bool {
    toggle_double_quote_state_simd(bytes, false)
}

#[cfg(test)]
mod edge_coverage_tests {
    use super::*;

    #[test]
    fn ipv4_leading_zero_and_cross_boundary_tokenize() {
        assert_eq!(parse_ipv4_simd(b"1.2.003.4"), None);
        assert_eq!(parse_ipv4_simd(b"1.2.3.999"), None);
        let mut words = Vec::new();
        // Word straddling the 32-byte SIMD chunk boundary.
        let s = b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaabbbb cccc";
        tokenize_ascii_words_simd(s, &mut words);
        assert_eq!(words, vec![(0, 36), (37, 41)]);
    }
}
