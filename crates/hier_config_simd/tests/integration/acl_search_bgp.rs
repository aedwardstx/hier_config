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

struct Ipv4SoaRules {
    src_nets: Vec<u32>,
    src_masks: Vec<u32>,
    dst_nets: Vec<u32>,
    dst_masks: Vec<u32>,
    protos: Vec<u8>,
    src_port_lo: Vec<u16>,
    src_port_hi: Vec<u16>,
    dst_port_lo: Vec<u16>,
    dst_port_hi: Vec<u16>,
}

impl Ipv4SoaRules {
    fn scalar_match(&self, src_ip: u32, dst_ip: u32, proto: u8, sp: u16, dp: u16) -> Option<usize> {
        (0..self.src_nets.len()).find(|&i| {
            ((src_ip ^ self.src_nets[i]) & self.src_masks[i]) == 0
                && ((dst_ip ^ self.dst_nets[i]) & self.dst_masks[i]) == 0
                && (self.protos[i] == 0 || self.protos[i] == proto)
                && sp >= self.src_port_lo[i]
                && sp <= self.src_port_hi[i]
                && dp >= self.dst_port_lo[i]
                && dp <= self.dst_port_hi[i]
        })
    }

    fn simd_match_at(
        &self,
        lvl: Level,
        src_ip: u32,
        dst_ip: u32,
        proto: u8,
        sp: u16,
        dp: u16,
    ) -> Option<usize> {
        first_matching_ipv4_rule_simd_at(
            lvl,
            &self.src_nets,
            &self.src_masks,
            &self.dst_nets,
            &self.dst_masks,
            &self.protos,
            &self.src_port_lo,
            &self.src_port_hi,
            &self.dst_port_lo,
            &self.dst_port_hi,
            src_ip,
            dst_ip,
            proto,
            sp,
            dp,
        )
    }

    fn simd_match(&self, src_ip: u32, dst_ip: u32, proto: u8, sp: u16, dp: u16) -> Option<usize> {
        first_matching_ipv4_rule_simd(
            &self.src_nets,
            &self.src_masks,
            &self.dst_nets,
            &self.dst_masks,
            &self.protos,
            &self.src_port_lo,
            &self.src_port_hi,
            &self.dst_port_lo,
            &self.dst_port_hi,
            src_ip,
            dst_ip,
            proto,
            sp,
            dp,
        )
    }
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
            let expected = scalar_ipv6_prefix_matches(net, net, prefix_len);
            assert_simd3!(
                expected,
                ipv6_prefix_matches_simd_at,
                ipv6_prefix_matches_simd,
                (net, net, prefix_len)
            );
            for bit in 0u32..128 {
                let flipped = net ^ (1u128 << bit);
                let exp = scalar_ipv6_prefix_matches(flipped, net, prefix_len);
                assert_eq!(
                    ipv6_prefix_matches_simd_at(fallback, flipped, net, prefix_len),
                    exp,
                    "fallback mismatch for prefix_len={prefix_len}, bit={bit}"
                );
                assert_eq!(
                    ipv6_prefix_matches_simd_at(native, flipped, net, prefix_len),
                    exp,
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
        let rules = Ipv4SoaRules {
            src_nets: (0..len)
                .map(|i| 0x0a00_0000 | (u32::try_from(i).unwrap() << 8))
                .collect(),
            src_masks: vec![0xFFFF_FF00; len],
            dst_nets: (0..len)
                .map(|i| 0xc0a8_0000 | (u32::try_from(i).unwrap() << 8))
                .collect(),
            dst_masks: vec![0xFFFF_FF00; len],
            protos: (0..len)
                .map(|i| {
                    if i % 5 == 0 {
                        0
                    } else if i % 2 == 0 {
                        6
                    } else {
                        17
                    }
                })
                .collect(),
            src_port_lo: (0..len)
                .map(|i| 1000 + u16::try_from(i).unwrap() * 10)
                .collect(),
            src_port_hi: (0..len)
                .map(|i| 1005 + u16::try_from(i).unwrap() * 10)
                .collect(),
            dst_port_lo: (0..len).map(|i| 400 + u16::try_from(i).unwrap()).collect(),
            dst_port_hi: (0..len).map(|i| 443 + u16::try_from(i).unwrap()).collect(),
        };

        // Probe every rule index (plus a non-matching packet).
        for target in 0..=len {
            let idx = u32::try_from(target).expect("small target");
            let p16 = u16::try_from(target).expect("small port");
            let src_ip = 0x0a00_0000 | (idx << 8) | 0x2a;
            let dst_ip = 0xc0a8_0000 | (idx << 8) | 0x01;
            let proto = if target % 2 == 0 { 6 } else { 17 };
            let (sp, dp) = (1002 + p16 * 10, 443 + p16);

            let exp = rules.scalar_match(src_ip, dst_ip, proto, sp, dp);
            for (lvl, label) in [(fallback, "fallback"), (native, "native")] {
                let got = rules.simd_match_at(lvl, src_ip, dst_ip, proto, sp, dp);
                assert_eq!(got, exp, "{label} mismatch for len={len}, target={target}");
            }
            assert_eq!(exp, (target < len).then_some(target));
        }
    }
}

#[test]
fn ipv4_soa_acl_matching_multi_hit_lane_precedence() {
    // Explicit multi-hit precedence check across every lane 0..8.
    for first_hit in 0usize..8 {
        let mut src_nets = vec![0x0101_0100u32; 8];
        src_nets[..first_hit].fill(0x0202_0200);
        let rules = Ipv4SoaRules {
            src_nets,
            src_masks: vec![0xFFFF_FF00u32; 8],
            dst_nets: vec![0u32; 8],
            dst_masks: vec![0u32; 8],
            protos: vec![0u8; 8],
            src_port_lo: vec![0u16; 8],
            src_port_hi: vec![u16::MAX; 8],
            dst_port_lo: vec![0u16; 8],
            dst_port_hi: vec![u16::MAX; 8],
        };
        assert_eq!(
            rules.simd_match(0x0101_0105, 0x0808_0808, 6, 12345, 443),
            Some(first_hit)
        );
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
            assert_simd3!(
                data.binary_search(&target),
                binary_search_u32_simd_at,
                binary_search_u32_simd,
                (&data, target)
            );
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
    for len in 0usize..=65 {
        let hi_bounds: Vec<u128> = (0..len)
            .map(|i| ((i as u128 / 4) << 64) | (((i as u128) % 4) * 1000 + 500))
            .collect();
        let mut probes = vec![0u128, u128::MAX];
        for &b in &hi_bounds {
            probes.extend([b.saturating_sub(1), b, b.saturating_add(1)]);
        }
        for target in probes {
            assert_simd3!(
                hi_bounds.partition_point(|&hi| hi < target),
                find_interval_u128_simd_at,
                find_interval_u128_simd,
                (&hi_bounds, target)
            );
        }
    }
}

#[test]
fn contains_u32_simd_equivalence() {
    for len in 0usize..=40 {
        let as_path: Vec<u32> = (0..len)
            .map(|i| 65_000 + u32::try_from(i).expect("small"))
            .collect();
        for &n in &as_path {
            assert_simd3!(true, contains_u32_simd_at, contains_u32_simd, (&as_path, n));
        }
        for absent in [0u32, 64_999, 65_500, u32::MAX] {
            assert_simd3!(
                false,
                contains_u32_simd_at,
                contains_u32_simd,
                (&as_path, absent)
            );
        }
    }
}

#[test]
fn contains_u64_simd_equivalence() {
    for len in 0usize..=40 {
        let comms: Vec<u64> = (0..len)
            .map(|i| (65_000u64 << 16) | (i as u64 + 0x0064))
            .collect();
        for &n in &comms {
            assert_simd3!(true, contains_u64_simd_at, contains_u64_simd, (&comms, n));
        }
        for absent in [0u64, (65_000u64 << 16) | 0x0063, u64::MAX] {
            assert_simd3!(
                false,
                contains_u64_simd_at,
                contains_u64_simd,
                (&comms, absent)
            );
        }
    }
}
