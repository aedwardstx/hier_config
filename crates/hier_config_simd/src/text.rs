//! Vectorized ASCII whitespace normalization and `FortiOS` double-quote scanning
//! kernels powered by [`fearless_simd`].

use fearless_simd::prelude::*;
use fearless_simd::{Level, Simd, u8x16, u8x32, u32x4};

use crate::define_simd_pair;

#[inline]
fn is_already_normalized_kernel<S: Simd>(simd: S, s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.is_empty() {
        return true;
    }
    if bytes[0] == b' ' || bytes[bytes.len() - 1] == b' ' {
        return false;
    }
    let mut prev_space = false;
    macro_rules! check_chunks {
        ($rem:expr, $vec:ident, $width:literal) => {{
            let (min_ascii, max_ascii, space) = (
                $vec::splat(simd, 0x20),
                $vec::splat(simd, 0x80),
                $vec::splat(simd, b' '),
            );
            let (chunks, rem) = $rem.as_chunks::<$width>();
            for &chunk in chunks {
                let v = $vec::simd_from(simd, chunk);
                if (v.simd_lt(min_ascii) | v.simd_ge(max_ascii)).any_true() {
                    return false;
                }
                let sp_mask = v.simd_eq(space).to_bitmask();
                if (prev_space && (sp_mask & 1) != 0) || (sp_mask & (sp_mask >> 1)) != 0 {
                    return false;
                }
                prev_space = (sp_mask & (1u64 << ($width - 1))) != 0;
            }
            rem
        }};
    }
    let rem = check_chunks!(check_chunks!(bytes, u8x32, 32), u8x16, 16);
    for &b in rem {
        if !(0x20..0x80).contains(&b) || (b == b' ' && prev_space) {
            return false;
        }
        prev_space = b == b' ';
    }
    true
}

#[inline]
fn scan_quotes_scalar(bytes: &[u8], in_quote: &mut bool, escaped: &mut bool, count: &mut usize) {
    for &b in bytes {
        if *escaped {
            *escaped = false;
        } else if *in_quote && b == b'\\' {
            *escaped = true;
        } else if b == b'"' {
            *in_quote = !*in_quote;
            *count += 1;
        }
    }
}

#[inline]
fn scan_quotes_kernel<S: Simd>(simd: S, bytes: &[u8], initial_in_quote: bool) -> (bool, usize) {
    let (quote, backslash) = (u8x16::splat(simd, b'"'), u8x16::splat(simd, b'\\'));
    let (mut in_quote, mut escaped, mut count) = (initial_in_quote, false, 0usize);
    let (chunks, remainder) = bytes.as_chunks::<16>();
    for &chunk in chunks {
        let v = u8x16::simd_from(simd, chunk);
        if (v.simd_eq(quote) | v.simd_eq(backslash)).all_false() {
            escaped = false;
        } else {
            scan_quotes_scalar(&chunk, &mut in_quote, &mut escaped, &mut count);
        }
    }
    scan_quotes_scalar(remainder, &mut in_quote, &mut escaped, &mut count);
    (in_quote, count)
}

#[inline]
fn toggle_double_quote_state_kernel<S: Simd>(simd: S, bytes: &[u8], in_quote: bool) -> bool {
    scan_quotes_kernel(simd, bytes, in_quote).0
}

#[inline]
fn count_unescaped_quotes_kernel<S: Simd>(simd: S, bytes: &[u8]) -> usize {
    scan_quotes_kernel(simd, bytes, false).1
}

#[inline]
fn find_line_boundary_candidate_kernel<S: Simd>(simd: S, bytes: &[u8]) -> Option<usize> {
    let mut base = 0usize;
    macro_rules! scan_chunks {
        ($rem:expr, $vec:ident, $width:literal) => {{
            let (max_ctrl, non_ascii) = ($vec::splat(simd, 0x1E), $vec::splat(simd, 0x80));
            let (chunks, rem) = $rem.as_chunks::<$width>();
            for &chunk in chunks {
                let v = $vec::simd_from(simd, chunk);
                let mask = (v.simd_le(max_ctrl) | v.simd_ge(non_ascii)).to_bitmask();
                if mask != 0 {
                    return Some(base + mask.trailing_zeros() as usize);
                }
                base += $width;
            }
            rem
        }};
    }
    let rem = scan_chunks!(scan_chunks!(bytes, u8x32, 32), u8x16, 16);
    rem.iter()
        .position(|&b| b <= 0x1E || b >= 0x80)
        .map(|off| base + off)
}

#[inline]
fn count_lf_lines_ascii_fast_kernel<S: Simd>(simd: S, bytes: &[u8]) -> Option<usize> {
    if bytes.is_empty() {
        return Some(0);
    }
    let mut lf_count = 0usize;
    macro_rules! count_chunks {
        ($rem:expr, $vec:ident, $width:literal) => {{
            let (max_ctrl, non_ascii, lf, tab) = (
                $vec::splat(simd, 0x1E),
                $vec::splat(simd, 0x80),
                $vec::splat(simd, b'\n'),
                $vec::splat(simd, b'\t'),
            );
            let (chunks, rem) = $rem.as_chunks::<$width>();
            for &chunk in chunks {
                let v = $vec::simd_from(simd, chunk);
                let is_lf = v.simd_eq(lf);
                if ((v.simd_le(max_ctrl) & !is_lf & !v.simd_eq(tab)) | v.simd_ge(non_ascii))
                    .any_true()
                {
                    return None;
                }
                lf_count += is_lf.to_bitmask().count_ones() as usize;
            }
            rem
        }};
    }
    let rem = count_chunks!(count_chunks!(bytes, u8x32, 32), u8x16, 16);
    for &b in rem {
        if b == b'\n' {
            lf_count += 1;
        } else if (b <= 0x1E && b != b'\t') || b >= 0x80 {
            return None;
        }
    }
    Some(lf_count + usize::from(bytes[bytes.len() - 1] != b'\n'))
}

#[inline]
fn leading_ascii_spaces_kernel<S: Simd>(simd: S, bytes: &[u8]) -> Option<usize> {
    let space_16 = u8x16::splat(simd, b' ');
    let (chunks16, rem16) = bytes.as_chunks::<16>();
    let idx = chunks16
        .iter()
        .enumerate()
        .find_map(|(i, &chunk)| {
            let mask = u8x16::simd_from(simd, chunk).simd_ne(space_16).to_bitmask();
            (mask != 0).then(|| i * 16 + mask.trailing_zeros() as usize)
        })
        .or_else(|| {
            rem16
                .iter()
                .position(|&b| b != b' ')
                .map(|off| chunks16.len() * 16 + off)
        });
    match idx {
        Some(i) => (0x21..0x80).contains(&bytes[i]).then_some(i),
        None => Some(bytes.len()),
    }
}

#[inline]
fn parse_octet(bytes: &[u8]) -> Option<u32> {
    if bytes.is_empty() || bytes.len() > 3 || (bytes.len() > 1 && bytes[0] == b'0') {
        return None;
    }
    let val = bytes
        .iter()
        .fold(0u32, |acc, &b| acc * 10 + u32::from(b - b'0'));
    (val <= 255).then_some(val)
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
    let len_mask = (1u64 << len) - 1;
    if ((is_dot | is_digit).to_bitmask() & len_mask) != len_mask {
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

    let (o0, o1, o2, o3) = (
        parse_octet(&bytes[..d0])?,
        parse_octet(&bytes[d0 + 1..d1])?,
        parse_octet(&bytes[d1 + 1..d2])?,
        parse_octet(&bytes[d2 + 1..])?,
    );
    Some((o0 << 24) | (o1 << 16) | (o2 << 8) | o3)
}

#[inline]
fn tokenize_ascii_words_kernel<S: Simd>(simd: S, bytes: &[u8], out: &mut Vec<(usize, usize)>) {
    let (sp_32, tab_32) = (u8x32::splat(simd, b' '), u8x32::splat(simd, b'\t'));
    let (mut in_word, mut word_start) = (false, 0usize);
    let (chunks32, rem32) = bytes.as_chunks::<32>();
    for (chunk_idx, &chunk) in chunks32.iter().enumerate() {
        let base = chunk_idx * 32;
        let v = u8x32::simd_from(simd, chunk);
        let ws_mask = (v.simd_eq(sp_32) | v.simd_eq(tab_32)).to_bitmask() & 0xFFFF_FFFF;
        let non_ws = (!ws_mask) & 0xFFFF_FFFF;
        let prev_non_ws = ((non_ws << 1) | u64::from(in_word)) & 0xFFFF_FFFF;
        let (mut starts, mut ends) = (non_ws & !prev_non_ws, ws_mask & prev_non_ws);

        if in_word && ends != 0 {
            out.push((word_start, base + ends.trailing_zeros() as usize));
            ends &= ends - 1;
            in_word = false;
        }
        while starts != 0 {
            let s = starts.trailing_zeros() as usize;
            starts &= starts - 1;
            if ends != 0 {
                out.push((base + s, base + ends.trailing_zeros() as usize));
                ends &= ends - 1;
            } else {
                word_start = base + s;
                in_word = true;
            }
        }
    }
    let base = chunks32.len() * 32;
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

#[inline]
fn format_ipv4_u32_kernel<S: Simd>(simd: S, ip_bits: u32, buf: &mut [u8; 15]) -> usize {
    let octets = [
        (ip_bits >> 24) & 0xFF,
        (ip_bits >> 16) & 0xFF,
        (ip_bits >> 8) & 0xFF,
        ip_bits & 0xFF,
    ];
    let v = u32x4::from_slice(simd, &octets);
    // Exact reciprocal division for 0..=255: q100 = (v * 5243) >> 19, q10 = (rem * 6554) >> 16.
    let q100 = (v * u32x4::splat(simd, 5243)) >> 19;
    let rem100 = v - q100 * u32x4::splat(simd, 100);
    let q10 = (rem100 * u32x4::splat(simd, 6554)) >> 16;
    let (h, t, o): ([u32; 4], [u32; 4], [u32; 4]) =
        (*q100, *q10, *(rem100 - q10 * u32x4::splat(simd, 10)));

    let mut pos = 0usize;
    for i in 0..4 {
        if i > 0 {
            buf[pos] = b'.';
            pos += 1;
        }
        #[allow(clippy::cast_possible_truncation)]
        {
            if h[i] != 0 {
                buf[pos] = b'0' + h[i] as u8;
                pos += 1;
            }
            if h[i] != 0 || t[i] != 0 {
                buf[pos] = b'0' + t[i] as u8;
                pos += 1;
            }
            buf[pos] = b'0' + o[i] as u8;
            pos += 1;
        }
    }
    pos
}

define_simd_pair! {
    /// Checks whether `s` is already whitespace-normalized.
    ///
    /// Returns `true` iff `s` is empty, or has no leading/trailing ASCII space (`b' '`),
    /// contains only printable ASCII bytes in `0x20..0x80`, and contains no adjacent double-space.
    pub fn is_already_normalized_simd / is_already_normalized_with_level(s: &str) -> bool
        => is_already_normalized_kernel(s);

    /// Updates double-quote nesting state across `bytes`, honoring `\"` and `\\` escapes
    /// inside double-quoted strings and fast-skipping 16-byte chunks without `"` or `\`.
    pub fn toggle_double_quote_state_simd / toggle_double_quote_state_with_level(
        bytes: &[u8], in_quote: bool,
    ) -> bool => toggle_double_quote_state_kernel(bytes, in_quote);

    /// Counts unescaped double-quote (`b'"'`) bytes in `bytes`, honoring `\"` and `\\` escapes.
    pub fn count_unescaped_quotes_simd / count_unescaped_quotes_with_level(bytes: &[u8]) -> usize
        => count_unescaped_quotes_kernel(bytes);

    /// Returns the byte offset of the first byte in `bytes` that could begin a Python
    /// `str.splitlines()` boundary (`b <= 0x1E || b >= 0x80`).
    pub fn find_line_boundary_candidate_simd / find_line_boundary_candidate_with_level(
        bytes: &[u8],
    ) -> Option<usize> => find_line_boundary_candidate_kernel(bytes);

    /// Counts lines in `bytes` matching Python's `str.splitlines()` when `bytes` is pure
    /// ASCII with `\n`-only line endings (allowing `\t`), returning `None` if any `\r`,
    /// exotic control byte, or non-ASCII UTF-8 byte is encountered.
    pub fn count_lf_lines_ascii_fast_simd / count_lf_lines_ascii_fast_with_level(
        bytes: &[u8],
    ) -> Option<usize> => count_lf_lines_ascii_fast_kernel(bytes);

    /// Counts leading ASCII space (`b' '`) bytes, returning `None` if the first non-space byte
    /// is a control character (`<= 0x20`, e.g. `\t`) or non-ASCII UTF-8 byte (`>= 0x80`).
    pub fn leading_ascii_spaces_simd / leading_ascii_spaces_with_level(
        bytes: &[u8],
    ) -> Option<usize> => leading_ascii_spaces_kernel(bytes);

    /// Parses an IPv4 dotted-quad ASCII string into big-endian `u32` bits using `u8x16` SIMD
    /// validation and dot-mask extraction (matching `std::net::Ipv4Addr::from_str`).
    pub fn parse_ipv4_simd / parse_ipv4_with_level(bytes: &[u8]) -> Option<u32>
        => parse_ipv4_kernel(bytes);

    /// Appends `(start, end)` byte ranges of ASCII space/tab-separated words in `bytes`
    /// into `out` using 32-byte `u8x32` transition-bitmask SIMD.
    pub fn tokenize_ascii_words_simd / tokenize_ascii_words_with_level(
        bytes: &[u8], out: &mut Vec<(usize, usize)>,
    ) => tokenize_ascii_words_kernel(bytes, out);

    /// Formats a big-endian IPv4 `u32` address into `buf` using 4-octet `u32x4` SIMD
    /// reciprocal division, returning the written ASCII byte length.
    pub fn format_ipv4_u32_simd / format_ipv4_u32_with_level(
        ip_bits: u32, buf: &mut [u8; 15],
    ) -> usize => format_ipv4_u32_kernel(ip_bits, buf);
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
