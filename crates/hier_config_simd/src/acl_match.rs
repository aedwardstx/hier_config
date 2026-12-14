//! 8-wide Structure-of-Arrays (`SoA`) IPv4 ACL matching and 128-bit `u32x4` IPv6
//! CIDR prefix matching kernels powered by [`fearless_simd`].

use fearless_simd::{Level, Simd, SimdBase, SimdMask, dispatch, u16x8, u32x4, u32x8};

use crate::simd_level;

/// Precomputed 128-bit IPv6 CIDR masks split into four big-endian `u32` words
/// for every valid prefix length `0..=128`.
const IPV6_MASK_WORDS: [[u32; 4]; 129] = {
    let mut table = [[0u32; 4]; 129];
    let mut len = 1usize;
    while len <= 128 {
        let mask = u128::MAX << (128 - len);
        table[len] = u128_to_words(mask);
        len += 1;
    }
    table
};

#[allow(clippy::cast_possible_truncation)]
#[inline]
const fn u128_to_words(value: u128) -> [u32; 4] {
    [
        (value >> 96) as u32,
        (value >> 64) as u32,
        (value >> 32) as u32,
        value as u32,
    ]
}

/// Evaluates whether 128-bit IPv6 address `ip` matches `net/prefix_len`
/// branchlessly in a single `u32x4` SIMD register using the cached CPU
/// [`simd_level()`].
///
/// Prefix lengths greater than `128` are clamped to `128`. Both canonical and
/// non-canonical `net` values (with host bits set) are handled identically to
/// `(ip & mask) == (net & mask)`.
#[inline]
pub fn ipv6_prefix_matches_simd(ip: u128, net: u128, prefix_len: u8) -> bool {
    ipv6_prefix_matches_simd_at(simd_level(), ip, net, prefix_len)
}

/// Evaluates [`ipv6_prefix_matches_simd`] at an explicit [`Level`] (useful for
/// fallback-vs-native equivalence testing).
#[inline]
pub fn ipv6_prefix_matches_simd_at(level: Level, ip: u128, net: u128, prefix_len: u8) -> bool {
    let ip_words = u128_to_words(ip);
    let net_words = u128_to_words(net);
    let mask_words = IPV6_MASK_WORDS[usize::from(prefix_len.min(128))];
    dispatch!(level, simd => ipv6_prefix_matches_kernel(simd, ip_words, net_words, mask_words))
}

#[inline]
fn ipv6_prefix_matches_kernel<S: Simd>(
    simd: S,
    ip: [u32; 4],
    net: [u32; 4],
    mask: [u32; 4],
) -> bool {
    let ip_v = u32x4::from_slice(simd, &ip);
    let net_v = u32x4::from_slice(simd, &net);
    let mask_v = u32x4::from_slice(simd, &mask);
    let zero = u32x4::splat(simd, 0);
    ((ip_v ^ net_v) & mask_v).simd_eq(zero).all_true()
}

/// Evaluates 8 IPv4 ACL rules per SIMD iteration over Structure-of-Arrays (`SoA`)
/// slices and returns the zero-based index of the first matching rule.
///
/// Wildcard encoding:
/// - `src_masks[i] == 0` matches any `src_ip`
/// - `dst_masks[i] == 0` matches any `dst_ip`
/// - `protos[i] == 0` matches any `proto`
/// - `src_port_lo[i] == 0 && src_port_hi[i] == u16::MAX` matches any `src_port`
/// - `dst_port_lo[i] == 0 && dst_port_hi[i] == u16::MAX` matches any `dst_port`
///
/// All slices are expected to share the same length; if lengths differ, only
/// the common prefix (`min` length) is evaluated.
#[allow(clippy::too_many_arguments)]
#[inline]
pub fn first_matching_ipv4_rule_simd(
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
    first_matching_ipv4_rule_simd_at(
        simd_level(),
        src_nets,
        src_masks,
        dst_nets,
        dst_masks,
        protos,
        src_port_lo,
        src_port_hi,
        dst_port_lo,
        dst_port_hi,
        src_ip,
        dst_ip,
        proto,
        src_port,
        dst_port,
    )
}

/// Evaluates [`first_matching_ipv4_rule_simd`] at an explicit [`Level`] (useful
/// for fallback-vs-native equivalence testing).
#[allow(clippy::too_many_arguments)]
#[inline]
pub fn first_matching_ipv4_rule_simd_at(
    level: Level,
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
    let len = src_nets
        .len()
        .min(src_masks.len())
        .min(dst_nets.len())
        .min(dst_masks.len())
        .min(protos.len())
        .min(src_port_lo.len())
        .min(src_port_hi.len())
        .min(dst_port_lo.len())
        .min(dst_port_hi.len());

    dispatch!(
        level,
        simd => first_matching_ipv4_rule_kernel(
            simd,
            &src_nets[..len],
            &src_masks[..len],
            &dst_nets[..len],
            &dst_masks[..len],
            &protos[..len],
            &src_port_lo[..len],
            &src_port_hi[..len],
            &dst_port_lo[..len],
            &dst_port_hi[..len],
            src_ip,
            dst_ip,
            proto,
            src_port,
            dst_port,
        )
    )
}

#[allow(clippy::too_many_arguments)]
#[inline]
fn first_matching_ipv4_rule_kernel<S: Simd>(
    simd: S,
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
    let len = src_nets.len();
    let chunks_end = len & !7usize;

    let src_ip_v = u32x8::splat(simd, src_ip);
    let dst_ip_v = u32x8::splat(simd, dst_ip);
    let zero_u32 = u32x8::splat(simd, 0);
    let zero_u16 = u16x8::splat(simd, 0);
    let proto_v = u16x8::splat(simd, u16::from(proto));
    let src_port_v = u16x8::splat(simd, src_port);
    let dst_port_v = u16x8::splat(simd, dst_port);

    let mut base = 0usize;
    while base < chunks_end {
        let sn = u32x8::from_slice(simd, &src_nets[base..base + 8]);
        let sm = u32x8::from_slice(simd, &src_masks[base..base + 8]);
        let dn = u32x8::from_slice(simd, &dst_nets[base..base + 8]);
        let dm = u32x8::from_slice(simd, &dst_masks[base..base + 8]);

        let src_ok = ((src_ip_v ^ sn) & sm).simd_eq(zero_u32);
        let dst_ok = ((dst_ip_v ^ dn) & dm).simd_eq(zero_u32);
        let ip_bits = (src_ok & dst_ok).to_bitmask();

        if (ip_bits & 0xFF) != 0 {
            let p_slice = &protos[base..base + 8];
            let p_arr = [
                u16::from(p_slice[0]),
                u16::from(p_slice[1]),
                u16::from(p_slice[2]),
                u16::from(p_slice[3]),
                u16::from(p_slice[4]),
                u16::from(p_slice[5]),
                u16::from(p_slice[6]),
                u16::from(p_slice[7]),
            ];
            let p_v = u16x8::from_slice(simd, &p_arr);
            let proto_ok = p_v.simd_eq(zero_u16) | p_v.simd_eq(proto_v);

            let sp_lo = u16x8::from_slice(simd, &src_port_lo[base..base + 8]);
            let sp_hi = u16x8::from_slice(simd, &src_port_hi[base..base + 8]);
            let sp_ok = sp_lo.simd_le(src_port_v) & src_port_v.simd_le(sp_hi);

            let dp_lo = u16x8::from_slice(simd, &dst_port_lo[base..base + 8]);
            let dp_hi = u16x8::from_slice(simd, &dst_port_hi[base..base + 8]);
            let dp_ok = dp_lo.simd_le(dst_port_v) & dst_port_v.simd_le(dp_hi);

            let l4_bits = (proto_ok & sp_ok & dp_ok).to_bitmask();
            let hit_bits = (ip_bits & l4_bits) & 0xFF;
            if hit_bits != 0 {
                return Some(base + hit_bits.trailing_zeros() as usize);
            }
        }
        base += 8;
    }

    for i in chunks_end..len {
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
