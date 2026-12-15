use std::net::Ipv4Addr;

use hier_config_simd::{
    Level, argmin_u64_simd, argmin_u64_with_level, count_lt_u32_key_simd,
    count_lt_u32_key_with_level, extract_bit_u32x8_simd, extract_bit_u32x8_simd_at,
    first_mismatch_u32_triples_simd, first_mismatch_u32_triples_with_level, format_ipv4_u32_simd,
    format_ipv4_u32_with_level, is_all_equal_u32_simd, is_all_equal_u32_with_level,
    mask_ipv4_prefix_lengths_simd, mask_ipv4_prefix_lengths_simd_at, parse_ipv4_simd,
    parse_ipv4_with_level, radix_sort_u64_with_u32_simd, rle_run_end_u32_simd,
    rle_run_end_u32_with_level, tokenize_ascii_words_simd, tokenize_ascii_words_with_level,
};

#[test]
fn first_mismatch_and_count_lt_match_fallback_and_scalar() {
    let base: Vec<[u32; 3]> = (0..45u32).map(|i| [i * 2, i + 10, i * 3]).collect();
    for diff_pos in [0usize, 1, 7, 8, 9, 15, 16, 44, 45] {
        let mut cur = base.clone();
        if diff_pos < cur.len() {
            cur[diff_pos][1] ^= 1;
        }
        let native = first_mismatch_u32_triples_simd(&base, &cur, |&x| x);
        let fb = first_mismatch_u32_triples_with_level(Level::fallback(), &base, &cur, |&x| x);
        assert_eq!(native, diff_pos);
        assert_eq!(native, fb);
    }

    for limit in [0u32, 1, 14, 16, 17, 60, 100] {
        let native = count_lt_u32_key_simd(&base, limit, |x| x[0]);
        let fb = count_lt_u32_key_with_level(Level::fallback(), &base, limit, |x| x[0]);
        let scalar = base.iter().take_while(|x| x[0] < limit).count();
        assert_eq!(native, scalar);
        assert_eq!(native, fb);
    }
}

#[test]
fn mask_prefix_lengths_and_extract_bit_match_fallback() {
    let ip = 0xAC10_AB3F;
    let lens = [32, 30, 24, 20, 16, 8, 1, 0];
    let native = mask_ipv4_prefix_lengths_simd(ip, lens);
    let fb = mask_ipv4_prefix_lengths_simd_at(Level::fallback(), ip, lens);
    assert_eq!(native, fb);
    assert_eq!(native[0], ip);
    assert_eq!(native[2], 0xAC10_AB00);
    assert_eq!(native[7], 0);

    let ips = [
        0,
        1,
        2,
        3,
        0x8000_0000,
        0xFFFF_FFFF,
        0x1234_5678,
        0x00FF_0000,
    ];
    for shift in [0u32, 1, 16, 31] {
        let n_bits = extract_bit_u32x8_simd(ips, shift);
        let f_bits = extract_bit_u32x8_simd_at(Level::fallback(), ips, shift);
        assert_eq!(n_bits, f_bits);
        for i in 0..8 {
            assert_eq!(n_bits[i], (ips[i] >> shift) & 1);
        }
    }
}

#[test]
fn parse_and_format_ipv4_match_std_and_fallback() {
    let valid = [
        "0.0.0.0",
        "10.0.0.1",
        "127.0.0.1",
        "172.16.254.9",
        "192.168.100.255",
        "255.255.255.255",
    ];
    for s in valid {
        let std_bits = s.parse::<Ipv4Addr>().unwrap().to_bits();
        assert_eq!(parse_ipv4_simd(s.as_bytes()), Some(std_bits));
        assert_eq!(
            parse_ipv4_with_level(Level::fallback(), s.as_bytes()),
            Some(std_bits)
        );

        let mut buf_n = [0u8; 15];
        let mut buf_f = [0u8; 15];
        let len_n = format_ipv4_u32_simd(std_bits, &mut buf_n);
        let len_f = format_ipv4_u32_with_level(Level::fallback(), std_bits, &mut buf_f);
        assert_eq!(&buf_n[..len_n], s.as_bytes());
        assert_eq!(&buf_f[..len_f], s.as_bytes());
    }

    let invalid = [
        "",
        "1.2.3",
        "1.2.3.4.5",
        "256.0.0.1",
        "10.01.0.1",
        "10.0.0.1 ",
        "10.0.0.a",
        "10..0.1",
    ];
    for s in invalid {
        assert_eq!(parse_ipv4_simd(s.as_bytes()), None, "should reject {s:?}");
    }
}

#[test]
fn tokenize_ascii_words_matches_split_ascii_whitespace() {
    let cases = [
        "",
        "   \t  ",
        "single",
        "  set srcaddr \"NET_10_0_0_0_24\" \"NET_10_1_0_0_24\"   # trailing comment  ",
        "a b c d e f g h i j k l m n o p q r s t u v w x y z 0 1 2 3 4 5 6 7 8 9",
    ];
    for s in cases {
        let mut native = Vec::new();
        let mut fb = Vec::new();
        tokenize_ascii_words_simd(s.as_bytes(), &mut native);
        tokenize_ascii_words_with_level(Level::fallback(), s.as_bytes(), &mut fb);
        assert_eq!(native, fb);
        let words: Vec<&str> = native.iter().map(|&(a, b)| &s[a..b]).collect();
        let expected: Vec<&str> = s.split_ascii_whitespace().collect();
        assert_eq!(words, expected);
    }
}

#[test]
fn argmin_rle_constant_and_radix_sort_match_scalar() {
    let keys = [50u64, 40, 10, 30, 10, 5, 99, 5, 7, 100];
    assert_eq!(argmin_u64_simd(&keys), Some(5));
    assert_eq!(argmin_u64_with_level(Level::fallback(), &keys), Some(5));
    assert_eq!(argmin_u64_simd(&[]), None);

    let all_eq = vec![42u32; 37];
    assert!(is_all_equal_u32_simd(&all_eq));
    assert!(is_all_equal_u32_with_level(Level::fallback(), &all_eq));

    let mut runs = vec![7u32; 19];
    runs.extend_from_slice(&[9u32; 11]);
    runs.push(12);
    assert!(!is_all_equal_u32_simd(&runs));
    assert_eq!(rle_run_end_u32_simd(&runs, 0), 19);
    assert_eq!(rle_run_end_u32_with_level(Level::fallback(), &runs, 0), 19);
    assert_eq!(rle_run_end_u32_simd(&runs, 19), 30);
    assert_eq!(rle_run_end_u32_simd(&runs, 30), 31);

    let mut pairs: Vec<(u64, u32)> = (0..1024u32)
        .map(|i| {
            let k = (u64::from(i.wrapping_mul(2_654_435_761)) << 8) | u64::from(i % 33);
            (k, i)
        })
        .collect();
    let mut expected = pairs.clone();
    expected.sort_by_key(|&(k, _)| k);
    radix_sort_u64_with_u32_simd(&mut pairs);
    assert_eq!(pairs, expected);
}
