//! Exhaustive scalar-vs-SIMD equivalence and cross-level determinism tests for
//! `hier_config_simd::{text, soa}`.

use hier_config_simd::soa::{
    count_eq_u32_simd, count_eq_u32_with_level, filter_eq_u32_indices_simd,
    filter_eq_u32_indices_with_level, hash_u32_slice_simd, hash_u32_slice_with_level,
};
use hier_config_simd::text::{
    count_unescaped_quotes_simd, count_unescaped_quotes_with_level, is_already_normalized_simd,
    is_already_normalized_with_level, quote_parity_is_odd_simd, quote_parity_is_odd_with_level,
    toggle_double_quote_state_simd, toggle_double_quote_state_with_level,
};
use hier_config_simd::{Level, simd_level};

fn scalar_is_already_normalized(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.is_empty() {
        return true;
    }
    if bytes[0] == b' ' || bytes[bytes.len() - 1] == b' ' {
        return false;
    }
    let mut prev_space = false;
    for &b in bytes {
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

fn scalar_scan_quotes(bytes: &[u8], mut in_quote: bool) -> (bool, usize) {
    let mut escaped = false;
    let mut count = 0usize;
    for &b in bytes {
        if escaped {
            escaped = false;
            continue;
        }
        if in_quote && b == b'\\' {
            escaped = true;
        } else if b == b'"' {
            in_quote = !in_quote;
            count += 1;
        }
    }
    (in_quote, count)
}

fn assert_normalized_matches(s: &str) {
    let expected = scalar_is_already_normalized(s);
    let fallback = is_already_normalized_with_level(Level::fallback(), s);
    let runtime = is_already_normalized_with_level(simd_level(), s);
    let default = is_already_normalized_simd(s);
    assert_eq!(fallback, expected, "fallback mismatch for {s:?}");
    assert_eq!(runtime, expected, "runtime mismatch for {s:?}");
    assert_eq!(default, expected, "default mismatch for {s:?}");
}

fn assert_quotes_match(bytes: &[u8]) {
    for initial in [false, true] {
        let (expected_state, expected_count) = scalar_scan_quotes(bytes, initial);
        assert_eq!(
            toggle_double_quote_state_with_level(Level::fallback(), bytes, initial),
            expected_state,
            "fallback toggle mismatch (initial={initial}) for {bytes:?}"
        );
        assert_eq!(
            toggle_double_quote_state_with_level(simd_level(), bytes, initial),
            expected_state,
            "runtime toggle mismatch (initial={initial}) for {bytes:?}"
        );
        assert_eq!(
            toggle_double_quote_state_simd(bytes, initial),
            expected_state,
            "default toggle mismatch (initial={initial}) for {bytes:?}"
        );
        if !initial {
            assert_eq!(
                quote_parity_is_odd_with_level(Level::fallback(), bytes),
                expected_state
            );
            assert_eq!(
                quote_parity_is_odd_with_level(simd_level(), bytes),
                expected_state
            );
            assert_eq!(quote_parity_is_odd_simd(bytes), expected_state);
            assert_eq!(
                count_unescaped_quotes_with_level(Level::fallback(), bytes),
                expected_count
            );
            assert_eq!(
                count_unescaped_quotes_with_level(simd_level(), bytes),
                expected_count
            );
            assert_eq!(count_unescaped_quotes_simd(bytes), expected_count);
        }
    }
}

#[test]
fn normalized_exhaustive_lengths_and_alignments() {
    // Build a clean base buffer with single spaces every 5 bytes.
    let mut base = String::with_capacity(160);
    for i in 0..160usize {
        if i % 5 == 2 {
            base.push(' ');
        } else {
            base.push(char::from(b'a' + u8::try_from(i % 26).unwrap()));
        }
    }

    for offset in 0..16usize {
        for len in 0..=129usize {
            let slice = &base[offset..offset + len];
            assert_normalized_matches(slice);
        }
    }
}

#[test]
fn normalized_double_space_every_position_and_chunk_boundary() {
    for len in 2..=129usize {
        for pos in 0..len - 1 {
            let mut buf = vec![b'x'; len];
            buf[pos] = b' ';
            buf[pos + 1] = b' ';
            let s = std::str::from_utf8(&buf).unwrap();
            assert!(!is_already_normalized_simd(s));
            assert_normalized_matches(s);
        }
    }

    // Leading and trailing single space across all lengths.
    for len in 1..=129usize {
        let mut lead = vec![b'a'; len];
        lead[0] = b' ';
        assert_normalized_matches(std::str::from_utf8(&lead).unwrap());

        let mut trail = vec![b'a'; len];
        trail[len - 1] = b' ';
        assert_normalized_matches(std::str::from_utf8(&trail).unwrap());
    }
}

#[test]
fn normalized_control_bytes_and_non_ascii_utf8() {
    for ctrl in 0u8..0x20u8 {
        for len in 1..=70usize {
            for pos in [0, len / 2, len - 1] {
                let mut buf = vec![b'k'; len];
                buf[pos] = ctrl;
                let s = std::str::from_utf8(&buf).unwrap();
                assert!(!is_already_normalized_simd(s));
                assert_normalized_matches(s);
            }
        }
    }

    let utf8_tokens = ["é", "\u{00a0}", "日本語", "🚀", "\u{2028}"];
    for token in utf8_tokens {
        for prefix_len in 0..=66usize {
            let s = format!("{}{token}end", "a".repeat(prefix_len));
            assert!(!is_already_normalized_simd(&s));
            assert_normalized_matches(&s);
        }
    }

    // DEL (0x7f) is ASCII and not whitespace.
    let del_str = format!("{}a\x7fb", "x".repeat(33));
    assert!(is_already_normalized_simd(&del_str));
    assert_normalized_matches(&del_str);
}

#[test]
fn quotes_exhaustive_lengths_alignments_and_escapes() {
    let patterns: &[&[u8]] = &[
        b"",
        b"config system global",
        b"set hostname \"lab-fgt-01\"",
        b"set comment \"path C:\\\\\"",
        b"set buffer \"<div class=\\\"a\\\">",
        b"set weird \\\"hello\\\"",
        b"set deep \"\\\\\\\"still open",
        b"set deep2 \"\\\\\\\\\" closed",
        b"trailing backslash \"abc\\",
        b"trailing backslash outside \\",
        "café \"héllo \\\"wörld\\\"\" 日本語".as_bytes(),
    ];

    for pat in patterns {
        assert_quotes_match(pat);
    }

    // Test every length 0..=129 and alignment offset 0..16 with quotes and escapes
    // landing on and across 16-byte chunk boundaries.
    let mut rich = Vec::with_capacity(200);
    let seed = br#"abc"def\"ghi\\"jkl\\\"mno\\\\"pqr\stu"#;
    while rich.len() < 200 {
        rich.extend_from_slice(seed);
    }

    for offset in 0..16usize {
        for len in 0..=129usize {
            assert_quotes_match(&rich[offset..offset + len]);
        }
    }

    // Specifically test `\` at index 15 (end of first 16-byte chunk) followed by `"`, `\`, or `a`.
    for next_byte in *b"\"\\a" {
        let mut buf = vec![b'x'; 35];
        buf[0] = b'"'; // enter quote
        buf[15] = b'\\';
        buf[16] = next_byte;
        assert_quotes_match(&buf);

        // Same with `"` at index 32 to test chunk 2 fast-skip after chunk 1 escape.
        buf[32] = b'"';
        assert_quotes_match(&buf);
    }
}

#[test]
fn soa_hash_determinism_lengths_alignments_and_sensitivity() {
    let mut backing: Vec<u32> = Vec::with_capacity(145);
    for i in 0..145u32 {
        backing.push(i.wrapping_mul(0x9E37_79B1) ^ (i << 7));
    }

    for offset in 0..8usize {
        for len in 0..=129usize {
            let slice = &backing[offset..offset + len];
            let h_fallback = hash_u32_slice_with_level(Level::fallback(), slice);
            let h_runtime = hash_u32_slice_with_level(simd_level(), slice);
            let h_default = hash_u32_slice_simd(slice);
            assert_eq!(
                h_fallback, h_runtime,
                "hash mismatch between fallback and runtime for offset={offset}, len={len}"
            );
            assert_eq!(h_fallback, h_default);
        }
    }

    // Bit-flip, order, and length sensitivity.
    let base: Vec<u32> = (0..37u32).map(|i| i.wrapping_mul(2_654_435_761)).collect();
    let h_base = hash_u32_slice_simd(&base);

    let mut flipped = base.clone();
    flipped[19] ^= 1 << 11;
    assert_ne!(hash_u32_slice_simd(&flipped), h_base);

    let mut swapped = base.clone();
    swapped.swap(7, 8);
    assert_ne!(hash_u32_slice_simd(&swapped), h_base);

    let mut extended = base;
    extended.push(0);
    assert_ne!(hash_u32_slice_simd(&extended), h_base);
}

#[test]
fn soa_filter_and_count_exhaustive_lengths_and_alignments() {
    let mut backing: Vec<u32> = Vec::with_capacity(145);
    for i in 0..145u32 {
        backing.push(i % 7);
    }

    for offset in 0..8usize {
        for len in 0..=129usize {
            let slice = &backing[offset..offset + len];
            for needle in [0u32, 3, 6, 99] {
                let expected: Vec<usize> = slice
                    .iter()
                    .enumerate()
                    .filter_map(|(idx, &v)| (v == needle).then_some(idx))
                    .collect();

                let mut out_fallback = Vec::new();
                filter_eq_u32_indices_with_level(
                    Level::fallback(),
                    slice,
                    needle,
                    &mut out_fallback,
                );
                let mut out_runtime = Vec::new();
                filter_eq_u32_indices_with_level(simd_level(), slice, needle, &mut out_runtime);
                let mut out_default = Vec::new();
                filter_eq_u32_indices_simd(slice, needle, &mut out_default);

                assert_eq!(out_fallback, expected);
                assert_eq!(out_runtime, expected);
                assert_eq!(out_default, expected);

                assert_eq!(
                    count_eq_u32_with_level(Level::fallback(), slice, needle),
                    expected.len()
                );
                assert_eq!(
                    count_eq_u32_with_level(simd_level(), slice, needle),
                    expected.len()
                );
                assert_eq!(count_eq_u32_simd(slice, needle), expected.len());
            }
        }
    }

    // Verify `filter_eq_u32_indices_simd` appends to existing `out`.
    let data = [5u32, 1, 5, 2, 5, 3, 5, 4, 5, 5];
    let mut out = vec![999usize];
    filter_eq_u32_indices_simd(&data, 5, &mut out);
    assert_eq!(out, vec![999, 0, 2, 4, 6, 8, 9]);
}
