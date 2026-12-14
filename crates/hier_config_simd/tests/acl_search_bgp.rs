//! Equivalence tests verifying `Level::fallback()` vs `simd_level()` (and scalar
//! ground truth) across all SIMD #5 (IPv4 `SoA` & IPv6 prefix ACL matching),
//! SIMD #6 (branchless 8-ary `u32` and 4-ary `u128` search), and SIMD #7
//! (BGP `u32` AS-path & `u64` community membership) kernels.

use hier_config_simd::{
    Level, binary_search_u32_simd, binary_search_u32_simd_at, contains_u32_simd,
    contains_u32_simd_at, contains_u64_simd, contains_u64_simd_at, find_interval_u128_simd,
    find_interval_u128_simd_at, first_matching_ipv4_rule_simd, first_matching_ipv4_rule_simd_at,
    ipv6_prefix_matches_simd, ipv6_prefix_matches_simd_at, partition_point_u32_key_simd_at,
    partition_point_u32_simd_at, simd_level,
};

fn scalar_ipv6_prefix_matches(ip: u128, net: u128, prefix_len: u8) -> bool {
    let clamped = prefix_len.min(128);
    let mask = if clamped == 0 {
        0u128
    } else {
        u128::MAX << (128 - clamped)
    };
    (ip & mask) == (net & mask)
}

#[allow(clippy::too_many_arguments)]
fn scalar_first_matching_ipv4_rule(
    src_nets: &[u32],
    src_masks: &[u32],
    dst_nets: &[u32],
    dst_masks: &[u32],
    protos: &[u8],
    src_port_lo: &[u16],
    src_port_hi: &[u16],
    dst_port_lo: &[u16],
    dst_port_hi: &[u16],
    src_ip: u32,
    dst_ip: u32,
    proto: u8,
    src_port: u16,
    dst_port: u16,
) -> Option<usize> {
    for i in 0..src_nets.len() {
        let src_ok = ((src_ip ^ src_nets[i]) & src_masks[i]) == 0;
        let dst_ok = ((dst_ip ^ dst_nets[i]) & dst_masks[i]) == 0;
        let proto_ok = protos[i] == 0 || protos[i] == proto;
        let sp_ok = src_port >= src_port_lo[i] && src_port <= src_port_hi[i];
        let dp_ok = dst_port >= dst_port_lo[i] && dst_port <= dst_port_hi[i];
        if src_ok && dst_ok && proto_ok && sp_ok && dp_ok {
            return Some(i);
        }
    }
    None
}

#[test]
fn ipv6_prefix_matches_all_lengths_and_bit_flips() {
    let fallback = Level::fallback();
    let native = simd_level();

    let bases = [
        0x2001_0db8_cafe_babe_1234_5678_9abc_def0_u128,
        0xfe80_0000_0000_0000_0000_0000_0000_0001_u128,
        0u128,
        u128::MAX,
    ];

    for &net in &bases {
        for prefix_len in (0u8..=128).chain([129u8, 255u8]) {
            // Exact match
            let expected = scalar_ipv6_prefix_matches(net, net, prefix_len);
            assert_eq!(
                ipv6_prefix_matches_simd_at(fallback, net, net, prefix_len),
                expected
            );
            assert_eq!(
                ipv6_prefix_matches_simd_at(native, net, net, prefix_len),
                expected
            );
            assert_eq!(ipv6_prefix_matches_simd(net, net, prefix_len), expected);

            // Flip each individual bit across the 128-bit address.
            for bit in 0u32..128 {
                let flipped = net ^ (1u128 << bit);
                let exp = scalar_ipv6_prefix_matches(flipped, net, prefix_len);
                let fb = ipv6_prefix_matches_simd_at(fallback, flipped, net, prefix_len);
                let nv = ipv6_prefix_matches_simd_at(native, flipped, net, prefix_len);
                assert_eq!(
                    fb, exp,
                    "fallback mismatch for prefix_len={prefix_len}, bit={bit}"
                );
                assert_eq!(
                    nv, exp,
                    "native mismatch for prefix_len={prefix_len}, bit={bit}"
                );
            }
        }
    }
}

#[test]
fn ipv4_soa_acl_matching_equivalence_and_lane_order() {
    let fallback = Level::fallback();
    let native = simd_level();

    for len in 0usize..=33 {
        let mut src_nets = Vec::with_capacity(len);
        let mut src_masks = Vec::with_capacity(len);
        let mut dst_nets = Vec::with_capacity(len);
        let mut dst_masks = Vec::with_capacity(len);
        let mut protos = Vec::with_capacity(len);
        let mut src_port_lo = Vec::with_capacity(len);
        let mut src_port_hi = Vec::with_capacity(len);
        let mut dst_port_lo = Vec::with_capacity(len);
        let mut dst_port_hi = Vec::with_capacity(len);

        for i in 0..len {
            let idx = u32::try_from(i).expect("small index");
            let p16 = u16::try_from(i).expect("small port");
            src_nets.push(0x0a00_0000 | (idx << 8));
            src_masks.push(0xFFFF_FF00);
            dst_nets.push(0xc0a8_0000 | (idx << 8));
            dst_masks.push(0xFFFF_FF00);
            protos.push(if i % 5 == 0 {
                0
            } else if i % 2 == 0 {
                6
            } else {
                17
            });
            src_port_lo.push(1000 + p16 * 10);
            src_port_hi.push(1005 + p16 * 10);
            dst_port_lo.push(400 + p16);
            dst_port_hi.push(443 + p16);
        }

        // Probe every rule index (plus a non-matching packet).
        for target in 0..=len {
            let idx = u32::try_from(target).expect("small target");
            let p16 = u16::try_from(target).expect("small port");
            let src_ip = 0x0a00_0000 | (idx << 8) | 0x2a;
            let dst_ip = 0xc0a8_0000 | (idx << 8) | 0x01;
            let proto = if target % 2 == 0 { 6 } else { 17 };
            let sp = 1002 + p16 * 10;
            let dp = 443 + p16;

            let exp = scalar_first_matching_ipv4_rule(
                &src_nets,
                &src_masks,
                &dst_nets,
                &dst_masks,
                &protos,
                &src_port_lo,
                &src_port_hi,
                &dst_port_lo,
                &dst_port_hi,
                src_ip,
                dst_ip,
                proto,
                sp,
                dp,
            );
            let fb = first_matching_ipv4_rule_simd_at(
                fallback,
                &src_nets,
                &src_masks,
                &dst_nets,
                &dst_masks,
                &protos,
                &src_port_lo,
                &src_port_hi,
                &dst_port_lo,
                &dst_port_hi,
                src_ip,
                dst_ip,
                proto,
                sp,
                dp,
            );
            let nv = first_matching_ipv4_rule_simd_at(
                native,
                &src_nets,
                &src_masks,
                &dst_nets,
                &dst_masks,
                &protos,
                &src_port_lo,
                &src_port_hi,
                &dst_port_lo,
                &dst_port_hi,
                src_ip,
                dst_ip,
                proto,
                sp,
                dp,
            );
            assert_eq!(fb, exp, "fallback mismatch for len={len}, target={target}");
            assert_eq!(nv, exp, "native mismatch for len={len}, target={target}");
            if target < len {
                assert_eq!(nv, Some(target));
            } else {
                assert_eq!(nv, None);
            }
        }
    }
}

#[test]
fn ipv4_soa_acl_matching_multi_hit_lane_precedence() {
    // Explicit multi-hit precedence check across every lane 0..8.
    for first_hit in 0usize..8 {
        let mut src_nets = [0x0101_0100u32; 8];
        let src_masks = [0xFFFF_FF00u32; 8];
        let dst_nets = [0u32; 8];
        let dst_masks = [0u32; 8];
        let protos = [0u8; 8];
        let src_port_lo = [0u16; 8];
        let src_port_hi = [u16::MAX; 8];
        let dst_port_lo = [0u16; 8];
        let dst_port_hi = [u16::MAX; 8];

        for net in &mut src_nets[..first_hit] {
            *net = 0x0202_0200;
        }
        let hit = first_matching_ipv4_rule_simd(
            &src_nets,
            &src_masks,
            &dst_nets,
            &dst_masks,
            &protos,
            &src_port_lo,
            &src_port_hi,
            &dst_port_lo,
            &dst_port_hi,
            0x0101_0105,
            0x0808_0808,
            6,
            12345,
            443,
        );
        assert_eq!(hit, Some(first_hit));
    }
}

#[test]
fn binary_search_u32_simd_equivalence_lengths_0_to_257() {
    let fallback = Level::fallback();
    let native = simd_level();

    for len in 0usize..257 {
        let data: Vec<u32> = (0..len)
            .map(|i| u32::try_from(i).expect("small") * 3 + 10)
            .collect();

        // Test below min, every element, every gap, above max, and extreme bounds.
        let mut probes = vec![0u32, 9u32, u32::MAX];
        for &v in &data {
            probes.push(v - 1);
            probes.push(v);
            probes.push(v + 1);
        }
        if let Some(&last) = data.last() {
            probes.push(last + 2);
        }

        for target in probes {
            let expected = data.binary_search(&target);
            let fb = binary_search_u32_simd_at(fallback, &data, target);
            let nv = binary_search_u32_simd_at(native, &data, target);
            assert_eq!(fb, expected, "fallback mismatch len={len}, target={target}");
            assert_eq!(nv, expected, "native mismatch len={len}, target={target}");
            assert_eq!(binary_search_u32_simd(&data, target), expected);

            let exp_pp = data.partition_point(|&x| x < target);
            assert_eq!(partition_point_u32_simd_at(fallback, &data, target), exp_pp);
            assert_eq!(partition_point_u32_simd_at(native, &data, target), exp_pp);
            assert_eq!(
                partition_point_u32_key_simd_at(native, &data, target, |&x| x),
                exp_pp
            );
        }
    }

    // Duplicate-element determinism check (always returns first matching index).
    let dups = vec![5u32, 5, 5, 10, 10, 10, 10, 20, 20, 20, 20, 20, 30];
    for &(target, expected) in &[(5, Ok(0)), (10, Ok(3)), (20, Ok(7)), (25, Err(12))] {
        assert_eq!(binary_search_u32_simd_at(fallback, &dups, target), expected);
        assert_eq!(binary_search_u32_simd_at(native, &dups, target), expected);
    }
}

#[test]
fn find_interval_u128_simd_equivalence() {
    let fallback = Level::fallback();
    let native = simd_level();

    for len in 0usize..=65 {
        let mut hi_bounds = Vec::with_capacity(len);
        for i in 0..len {
            // Mix same-high-word and different-high-word 128-bit bounds.
            let high = (i as u128 / 4) << 64;
            let low = ((i as u128) % 4) * 1000 + 500;
            hi_bounds.push(high | low);
        }

        let mut probes = vec![0u128, u128::MAX];
        for &b in &hi_bounds {
            probes.push(b.saturating_sub(1));
            probes.push(b);
            probes.push(b.saturating_add(1));
        }

        for target in probes {
            let expected = hi_bounds.partition_point(|&hi| hi < target);
            let fb = find_interval_u128_simd_at(fallback, &hi_bounds, target);
            let nv = find_interval_u128_simd_at(native, &hi_bounds, target);
            assert_eq!(fb, expected, "fallback mismatch len={len}, target={target}");
            assert_eq!(nv, expected, "native mismatch len={len}, target={target}");
            assert_eq!(find_interval_u128_simd(&hi_bounds, target), expected);
        }
    }
}

#[test]
fn contains_u32_simd_equivalence() {
    let fallback = Level::fallback();
    let native = simd_level();

    for len in 0usize..=40 {
        let as_path: Vec<u32> = (0..len)
            .map(|i| 65_000 + u32::try_from(i).expect("small"))
            .collect();
        for &needle in &as_path {
            assert!(contains_u32_simd_at(fallback, &as_path, needle));
            assert!(contains_u32_simd_at(native, &as_path, needle));
            assert!(contains_u32_simd(&as_path, needle));
        }
        for absent in [0u32, 64_999, 65_500, u32::MAX] {
            assert!(!contains_u32_simd_at(fallback, &as_path, absent));
            assert!(!contains_u32_simd_at(native, &as_path, absent));
            assert!(!contains_u32_simd(&as_path, absent));
        }
    }
}

#[test]
fn contains_u64_simd_equivalence() {
    let fallback = Level::fallback();
    let native = simd_level();

    for len in 0usize..=40 {
        let communities: Vec<u64> = (0..len)
            .map(|i| (65_000u64 << 16) | (i as u64 + 0x0064))
            .collect();
        for &needle in &communities {
            assert!(contains_u64_simd_at(fallback, &communities, needle));
            assert!(contains_u64_simd_at(native, &communities, needle));
            assert!(contains_u64_simd(&communities, needle));
        }
        for absent in [0u64, (65_000u64 << 16) | 0x0063, u64::MAX] {
            assert!(!contains_u64_simd_at(fallback, &communities, absent));
            assert!(!contains_u64_simd_at(native, &communities, absent));
            assert!(!contains_u64_simd(&communities, absent));
        }
    }
}
