use hier_config_simd::{
    BITMAP_WORDS, Level, array_diff_u16_simd, array_diff_u16_simd_with_level, array_union_u16_simd,
    array_union_u16_simd_with_level, bitmap_first_nonzero_simd,
    bitmap_first_nonzero_simd_with_level, bitmap_popcnt_simd, bitmap_popcnt_simd_with_level,
    count_lf_lines_ascii_fast_simd, count_lf_lines_ascii_fast_with_level,
    find_line_boundary_candidate_simd, find_line_boundary_candidate_with_level,
    first_matching_ipv4_prefix_rule_simd, first_matching_ipv4_prefix_rule_simd_at,
    first_matching_ipv4_route_acl_simd, first_matching_ipv4_route_acl_simd_at,
    first_matching_ipv6_rule_simd, first_matching_ipv6_rule_simd_at, for_each_eq_u16_key_simd,
    for_each_eq_u16_key_with_level, for_each_ne_u16_key_simd, for_each_ne_u16_key_with_level,
    hash_and_minhash_entries_simd, hash_and_minhash_entries_with_level, leading_ascii_spaces_simd,
    leading_ascii_spaces_with_level,
};

#[test]
fn hash_and_minhash_entries_matches_fallback_across_lengths() {
    let salts = [
        0x9E37_79B9_7F4A_7C15,
        0xBF58_476D_1CE4_E5B9,
        0x94D0_49BB_1331_11EB,
        0x517C_C1B7_2722_0A95,
    ];
    for len in [0usize, 1, 2, 3, 4, 5, 7, 8, 9, 15, 16, 17, 63, 64, 129] {
        let entries: Vec<(u32, u64, u64)> = (0..len)
            .map(|i| {
                let p = u32::try_from(i * 37 + 11).unwrap();
                let a = (u64::from(p) << 32) | (i as u64).wrapping_mul(0x1234_5678);
                let b = (i as u64).wrapping_mul(0x9E37_79B9);
                (p, a, b)
            })
            .collect();
        for collect in [false, true] {
            let native = hash_and_minhash_entries_simd(&entries, collect, salts, |&e| e);
            let fb = hash_and_minhash_entries_with_level(
                Level::fallback(),
                &entries,
                collect,
                salts,
                |&e| e,
            );
            assert_eq!(native, fb, "mismatch for len={len}, collect={collect}");
            if !collect || len == 0 {
                assert_eq!(native.1, [None; 4]);
            } else {
                assert!(native.1.iter().all(Option::is_some));
            }
        }
    }
}

#[test]
fn line_boundary_and_leading_spaces_match_fallback_and_scalar() {
    let cases: &[&[u8]] = &[
        b"",
        b"pure ascii line with no newline",
        b"0123456789abcdef0123456789abcdef0123456789abcdef",
        b"interface Ethernet1\n  ip address 10.0.0.1/30\n",
        b"line1\r\nline2\rline3\x0bline4\x0cline5\x1cline6",
        "   indented line with utf8 café\n".as_bytes(),
        b"    \tindented with tab",
        b"                                   35 leading spaces then text",
        b"                                    ",
    ];
    for &bytes in cases {
        let native_cand = find_line_boundary_candidate_simd(bytes);
        let fb_cand = find_line_boundary_candidate_with_level(Level::fallback(), bytes);
        let scalar_cand = bytes.iter().position(|&b| b <= 0x1E || b >= 0x80);
        assert_eq!(native_cand, fb_cand);
        assert_eq!(native_cand, scalar_cand);

        let native_cnt = count_lf_lines_ascii_fast_simd(bytes);
        let fb_cnt = count_lf_lines_ascii_fast_with_level(Level::fallback(), bytes);
        assert_eq!(native_cnt, fb_cnt);

        let native_sp = leading_ascii_spaces_simd(bytes);
        let fb_sp = leading_ascii_spaces_with_level(Level::fallback(), bytes);
        assert_eq!(native_sp, fb_sp);
    }

    assert_eq!(count_lf_lines_ascii_fast_simd(b"a\nb\nc\n"), Some(3));
    assert_eq!(count_lf_lines_ascii_fast_simd(b"a\nb\nc"), Some(3));
    assert_eq!(count_lf_lines_ascii_fast_simd(b"a\tb\nc\n"), Some(2));
    assert_eq!(count_lf_lines_ascii_fast_simd(b"a\r\nb\n"), None);
    assert_eq!(leading_ascii_spaces_simd(b"    hello"), Some(4));
    assert_eq!(leading_ascii_spaces_simd(b"  \thello"), None);
}

#[test]
fn prefix_list_and_route_acl_simd_match_fallback_and_scalar() {
    let mut nets = Vec::new();
    let mut masks = Vec::new();
    let mut min_lens = Vec::new();
    let mut max_lens = Vec::new();
    for i in 0..25u32 {
        nets.push(0x0A00_0000 | (i << 16));
        masks.push(0xFFFF_0000);
        min_lens.push(16);
        max_lens.push(24);
    }
    let queries = [
        (0x0A00_0100, 24u8),
        (0x0A00_0100, 25u8),
        (0x0A12_3400, 20u8),
        (0x0A18_0000, 16u8),
        (0xC0A8_0100, 24u8),
    ];
    for (cand_net, cand_len) in queries {
        let native = first_matching_ipv4_prefix_rule_simd(
            &nets, &masks, &min_lens, &max_lens, cand_net, cand_len,
        );
        let fb = first_matching_ipv4_prefix_rule_simd_at(
            Level::fallback(),
            &nets,
            &masks,
            &min_lens,
            &max_lens,
            cand_net,
            cand_len,
        );
        let scalar = (0..nets.len()).find(|&i| {
            ((cand_net ^ nets[i]) & masks[i]) == 0
                && cand_len >= min_lens[i]
                && cand_len <= max_lens[i]
        });
        assert_eq!(native, fb);
        assert_eq!(native, scalar);
    }

    let dst_nets = vec![0xFFFF_FF00u32; 25];
    let dst_masks = vec![0xFFFF_FFFFu32; 25];
    for (rnet, rmask) in [
        (0x0A07_0100, 0xFFFF_FF00),
        (0x0A07_0100, 0xFFFF_0000),
        (0x0A18_0200, 0xFFFF_FF00),
    ] {
        let native =
            first_matching_ipv4_route_acl_simd(&nets, &masks, &dst_nets, &dst_masks, rnet, rmask);
        let fb = first_matching_ipv4_route_acl_simd_at(
            Level::fallback(),
            &nets,
            &masks,
            &dst_nets,
            &dst_masks,
            rnet,
            rmask,
        );
        let scalar = (0..nets.len()).find(|&i| {
            ((rnet ^ nets[i]) & masks[i]) == 0 && ((rmask ^ dst_nets[i]) & dst_masks[i]) == 0
        });
        assert_eq!(native, fb);
        assert_eq!(native, scalar);
    }
}

#[test]
fn u16_key_scans_match_fallback_and_scalar() {
    let entries: Vec<u16> = (0..75u16).map(|i| i % 4).collect();
    let mut ne_native = Vec::new();
    let mut ne_fb = Vec::new();
    for_each_ne_u16_key_simd(&entries, 0, |&v| v, |idx| ne_native.push(idx));
    for_each_ne_u16_key_with_level(
        Level::fallback(),
        &entries,
        0,
        |&v| v,
        |idx| {
            ne_fb.push(idx);
        },
    );
    let ne_scalar: Vec<usize> = entries
        .iter()
        .enumerate()
        .filter_map(|(i, &v)| (v != 0).then_some(i))
        .collect();
    assert_eq!(ne_native, ne_fb);
    assert_eq!(ne_native, ne_scalar);

    let mut eq_native = Vec::new();
    let mut eq_fb = Vec::new();
    for_each_eq_u16_key_simd(&entries, 2, |&v| v, |idx| eq_native.push(idx));
    for_each_eq_u16_key_with_level(
        Level::fallback(),
        &entries,
        2,
        |&v| v,
        |idx| {
            eq_fb.push(idx);
        },
    );
    let eq_scalar: Vec<usize> = entries
        .iter()
        .enumerate()
        .filter_map(|(i, &v)| (v == 2).then_some(i))
        .collect();
    assert_eq!(eq_native, eq_fb);
    assert_eq!(eq_native, eq_scalar);
}

#[test]
fn ipv6_rule_simd_matches_fallback_and_scalar() {
    let n = 13usize;
    let mut src_nets = Vec::with_capacity(n);
    let mut src_masks = Vec::with_capacity(n);
    let mut dst_nets = Vec::with_capacity(n);
    let mut dst_masks = Vec::with_capacity(n);
    let mut protos = Vec::with_capacity(n);
    let mut sp_lo = Vec::with_capacity(n);
    let mut sp_hi = Vec::with_capacity(n);
    let mut dp_lo = Vec::with_capacity(n);
    let mut dp_hi = Vec::with_capacity(n);
    for i in 0..n {
        let base = 0x2001_0DB8_0000_0000_0000_0000_0000_0000u128 | ((i as u128) << 64);
        src_nets.push(base);
        src_masks.push(u128::MAX << 64);
        dst_nets.push(0x2001_0DB8_FFFF_0000_0000_0000_0000_0000u128);
        dst_masks.push(u128::MAX << 80);
        protos.push(if i % 3 == 0 { 0 } else { 6 });
        sp_lo.push(0);
        sp_hi.push(u16::MAX);
        dp_lo.push(443);
        dp_hi.push(443);
    }
    for hit in [0u128, 5, 12, 99] {
        let src_ip = 0x2001_0DB8_0000_0000_0000_0000_0000_0001u128 | (hit << 64);
        let dst_ip = 0x2001_0DB8_FFFF_0000_0000_0000_0000_0002u128;
        let native = first_matching_ipv6_rule_simd(
            &src_nets, &src_masks, &dst_nets, &dst_masks, &protos, &sp_lo, &sp_hi, &dp_lo, &dp_hi,
            src_ip, dst_ip, 6, 12345, 443,
        );
        let fb = first_matching_ipv6_rule_simd_at(
            Level::fallback(),
            &src_nets,
            &src_masks,
            &dst_nets,
            &dst_masks,
            &protos,
            &sp_lo,
            &sp_hi,
            &dp_lo,
            &dp_hi,
            src_ip,
            dst_ip,
            6,
            12345,
            443,
        );
        let expected = usize::try_from(hit).ok().filter(|&i| i < n);
        assert_eq!(native, fb);
        assert_eq!(native, expected);
    }
}

#[test]
fn bitset_popcnt_first_nonzero_diff_and_union_match_fallback() {
    let mut bits = [0u64; BITMAP_WORDS];
    assert_eq!(bitmap_popcnt_simd(&bits), 0);
    assert_eq!(bitmap_first_nonzero_simd(&bits), None);

    bits[517] = 0x8000_0000_0000_0001;
    bits[1023] = u64::MAX;
    bits[700] = 0x0123_4567_89AB_CDEF;
    let scalar_pop: usize = bits.iter().map(|w| w.count_ones() as usize).sum();
    assert_eq!(bitmap_popcnt_simd(&bits), scalar_pop);
    assert_eq!(
        bitmap_popcnt_simd_with_level(Level::fallback(), &bits),
        scalar_pop
    );
    assert_eq!(bitmap_first_nonzero_simd(&bits), Some(517));
    assert_eq!(
        bitmap_first_nonzero_simd_with_level(Level::fallback(), &bits),
        Some(517)
    );

    let a: Vec<u16> = (0..100).map(|i| i * 3).collect();
    let b: Vec<u16> = (0..80).map(|i| i * 4 + 12).collect();

    let mut diff_native = Vec::new();
    let mut diff_fb = Vec::new();
    array_diff_u16_simd(&a, &b, &mut diff_native);
    array_diff_u16_simd_with_level(Level::fallback(), &a, &b, &mut diff_fb);
    let diff_scalar: Vec<u16> = a
        .iter()
        .copied()
        .filter(|v| b.binary_search(v).is_err())
        .collect();
    assert_eq!(diff_native, diff_fb);
    assert_eq!(diff_native, diff_scalar);

    let mut union_native = Vec::new();
    let mut union_fb = Vec::new();
    array_union_u16_simd(&a, &b, &mut union_native);
    array_union_u16_simd_with_level(Level::fallback(), &a, &b, &mut union_fb);
    let mut union_scalar = a;
    union_scalar.extend_from_slice(&b);
    union_scalar.sort_unstable();
    union_scalar.dedup();
    assert_eq!(union_native, union_fb);
    assert_eq!(union_native, union_scalar);
}
