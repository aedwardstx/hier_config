//! 8-wide Structure-of-Arrays (`SoA`) IPv4 ACL matching and 128-bit `u32x4` IPv6
//! CIDR prefix matching kernels powered by [`fearless_simd`].

use fearless_simd::{Level, Simd, SimdBase, SimdMask, dispatch, u16x8, u32x4, u32x8, u64x4};

use crate::{define_simd_pair, simd_level};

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

#[inline]
fn load_u8_as_u16x8<S: Simd>(simd: S, s: &[u8]) -> u16x8<S> {
    let arr: [u16; 8] = std::array::from_fn(|i| u16::from(s[i]));
    u16x8::from_slice(simd, &arr)
}

#[allow(clippy::cast_possible_truncation)]
#[inline]
const fn split_u128_hi_lo(value: u128) -> (u64, u64) {
    ((value >> 64) as u64, value as u64)
}

#[inline]
fn load_u128_pair<S: Simd>(simd: S, a: u128, b: u128) -> u64x4<S> {
    let (ah, al) = split_u128_hi_lo(a);
    let (bh, bl) = split_u128_hi_lo(b);
    u64x4::from_slice(simd, &[ah, al, bh, bl])
}

struct AclInput<'a, T> {
    src_nets: &'a [T],
    src_masks: &'a [T],
    dst_nets: &'a [T],
    dst_masks: &'a [T],
    protos: &'a [u8],
    src_port_lo: &'a [u16],
    src_port_hi: &'a [u16],
    dst_port_lo: &'a [u16],
    dst_port_hi: &'a [u16],
    src_ip: T,
    dst_ip: T,
    proto: u8,
    src_port: u16,
    dst_port: u16,
}

impl<T> AclInput<'_, T> {
    #[inline]
    fn common_len(&self) -> usize {
        [
            self.src_nets.len(),
            self.src_masks.len(),
            self.dst_nets.len(),
            self.dst_masks.len(),
            self.protos.len(),
            self.src_port_lo.len(),
            self.src_port_hi.len(),
            self.dst_port_lo.len(),
            self.dst_port_hi.len(),
        ]
        .into_iter()
        .min()
        .unwrap_or(0)
    }

    #[inline]
    const fn l4_matches(&self, i: usize) -> bool {
        (self.protos[i] == 0 || self.protos[i] == self.proto)
            && self.src_port >= self.src_port_lo[i]
            && self.src_port <= self.src_port_hi[i]
            && self.dst_port >= self.dst_port_lo[i]
            && self.dst_port <= self.dst_port_hi[i]
    }
}

macro_rules! define_acl_rule_pair {
    (
        $(#[$meta:meta])*
        pub fn $simd_fn:ident / $at_fn:ident ($ip_ty:ty) => $kernel:ident;
    ) => {
        $(#[$meta])*
        #[allow(clippy::too_many_arguments)]
        #[inline]
        pub fn $simd_fn(
            src_nets: &[$ip_ty],
            src_masks: &[$ip_ty],
            dst_nets: &[$ip_ty],
            dst_masks: &[$ip_ty],
            protos: &[u8],
            src_port_lo: &[u16],
            src_port_hi: &[u16],
            dst_port_lo: &[u16],
            dst_port_hi: &[u16],
            src_ip: $ip_ty,
            dst_ip: $ip_ty,
            proto: u8,
            src_port: u16,
            dst_port: u16,
        ) -> Option<usize> {
            $at_fn(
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

        $(#[$meta])*
        #[allow(clippy::too_many_arguments)]
        #[inline]
        pub fn $at_fn(
            level: Level,
            src_nets: &[$ip_ty],
            src_masks: &[$ip_ty],
            dst_nets: &[$ip_ty],
            dst_masks: &[$ip_ty],
            protos: &[u8],
            src_port_lo: &[u16],
            src_port_hi: &[u16],
            dst_port_lo: &[u16],
            dst_port_hi: &[u16],
            src_ip: $ip_ty,
            dst_ip: $ip_ty,
            proto: u8,
            src_port: u16,
            dst_port: u16,
        ) -> Option<usize> {
            let input = AclInput {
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
            };
            dispatch!(level, simd => $kernel(simd, &input))
        }
    };
}

define_acl_rule_pair! {
    /// Evaluates 8 IPv4 ACL rules per SIMD iteration over Structure-of-Arrays (`SoA`)
    /// slices and returns the zero-based index of the first matching rule.
    ///
    /// Wildcard encoding:
    /// - `src_masks[i] == 0` / `dst_masks[i] == 0` match any IPv4 address
    /// - `protos[i] == 0` matches any `proto`
    /// - `src_port_lo[i] == 0 && src_port_hi[i] == u16::MAX` matches any `src_port`
    /// - `dst_port_lo[i] == 0 && dst_port_hi[i] == u16::MAX` matches any `dst_port`
    pub fn first_matching_ipv4_rule_simd / first_matching_ipv4_rule_simd_at(u32)
        => first_matching_ipv4_rule_kernel;
}

#[inline]
fn first_matching_ipv4_rule_kernel<S: Simd>(simd: S, input: &AclInput<'_, u32>) -> Option<usize> {
    let len = input.common_len();
    let chunks_end = len & !7usize;

    let src_ip_v = u32x8::splat(simd, input.src_ip);
    let dst_ip_v = u32x8::splat(simd, input.dst_ip);
    let zero_u32 = u32x8::splat(simd, 0);
    let zero_u16 = u16x8::splat(simd, 0);
    let proto_v = u16x8::splat(simd, u16::from(input.proto));
    let src_port_v = u16x8::splat(simd, input.src_port);
    let dst_port_v = u16x8::splat(simd, input.dst_port);

    let mut base = 0usize;
    while base < chunks_end {
        let sn = u32x8::from_slice(simd, &input.src_nets[base..base + 8]);
        let sm = u32x8::from_slice(simd, &input.src_masks[base..base + 8]);
        let dn = u32x8::from_slice(simd, &input.dst_nets[base..base + 8]);
        let dm = u32x8::from_slice(simd, &input.dst_masks[base..base + 8]);

        let ip_bits = (((src_ip_v ^ sn) & sm).simd_eq(zero_u32)
            & ((dst_ip_v ^ dn) & dm).simd_eq(zero_u32))
        .to_bitmask();

        if (ip_bits & 0xFF) != 0 {
            let p_v = load_u8_as_u16x8(simd, &input.protos[base..base + 8]);
            let proto_ok = p_v.simd_eq(zero_u16) | p_v.simd_eq(proto_v);

            let sp_lo = u16x8::from_slice(simd, &input.src_port_lo[base..base + 8]);
            let sp_hi = u16x8::from_slice(simd, &input.src_port_hi[base..base + 8]);
            let sp_ok = sp_lo.simd_le(src_port_v) & src_port_v.simd_le(sp_hi);

            let dp_lo = u16x8::from_slice(simd, &input.dst_port_lo[base..base + 8]);
            let dp_hi = u16x8::from_slice(simd, &input.dst_port_hi[base..base + 8]);
            let dp_ok = dp_lo.simd_le(dst_port_v) & dst_port_v.simd_le(dp_hi);

            let hit_bits = (ip_bits & (proto_ok & sp_ok & dp_ok).to_bitmask()) & 0xFF;
            if hit_bits != 0 {
                return Some(base + hit_bits.trailing_zeros() as usize);
            }
        }
        base += 8;
    }

    (chunks_end..len).find(|&i| {
        ((input.src_ip ^ input.src_nets[i]) & input.src_masks[i]) == 0
            && ((input.dst_ip ^ input.dst_nets[i]) & input.dst_masks[i]) == 0
            && input.l4_matches(i)
    })
}

define_simd_pair! {
    /// Evaluates 8 IPv4 `PrefixList` entries per SIMD iteration over Structure-of-Arrays
    /// (`SoA`) slices and returns the zero-based index of the first matching entry.
    ///
    /// Each entry `i` matches `(cand_net, cand_len)` iff:
    /// `((cand_net ^ nets[i]) & masks[i]) == 0 && min_lens[i] <= cand_len && cand_len <= max_lens[i]`.
    pub fn first_matching_ipv4_prefix_rule_simd / first_matching_ipv4_prefix_rule_simd_at(
        nets: &[u32],
        masks: &[u32],
        min_lens: &[u8],
        max_lens: &[u8],
        cand_net: u32,
        cand_len: u8,
    ) -> Option<usize>
        => first_matching_ipv4_prefix_rule_kernel(nets, masks, min_lens, max_lens, cand_net, cand_len);
}

#[inline]
fn first_matching_ipv4_prefix_rule_kernel<S: Simd>(
    simd: S,
    nets: &[u32],
    masks: &[u32],
    min_lens: &[u8],
    max_lens: &[u8],
    cand_net: u32,
    cand_len: u8,
) -> Option<usize> {
    let len = nets
        .len()
        .min(masks.len())
        .min(min_lens.len())
        .min(max_lens.len());
    let chunks_end = len & !7usize;
    let cand_v = u32x8::splat(simd, cand_net);
    let zero_v = u32x8::splat(simd, 0);
    let len_v = u16x8::splat(simd, u16::from(cand_len));

    let mut base = 0usize;
    while base < chunks_end {
        let net_v = u32x8::from_slice(simd, &nets[base..base + 8]);
        let mask_v = u32x8::from_slice(simd, &masks[base..base + 8]);
        let ip_bits = ((cand_v ^ net_v) & mask_v).simd_eq(zero_v).to_bitmask() & 0xFF;
        if ip_bits != 0 {
            let min_v = load_u8_as_u16x8(simd, &min_lens[base..base + 8]);
            let max_v = load_u8_as_u16x8(simd, &max_lens[base..base + 8]);
            let len_bits = (min_v.simd_le(len_v) & len_v.simd_le(max_v)).to_bitmask() & 0xFF;
            let hit_bits = ip_bits & len_bits;
            if hit_bits != 0 {
                return Some(base + hit_bits.trailing_zeros() as usize);
            }
        }
        base += 8;
    }

    (chunks_end..len).find(|&i| {
        ((cand_net ^ nets[i]) & masks[i]) == 0 && cand_len >= min_lens[i] && cand_len <= max_lens[i]
    })
}

define_simd_pair! {
    /// Evaluates 8 route-map IPv4 ACL prefix lines (`(route_net, route_mask)`) per SIMD
    /// iteration over Structure-of-Arrays slices and returns the first matching line index.
    pub fn first_matching_ipv4_route_acl_simd / first_matching_ipv4_route_acl_simd_at(
        src_nets: &[u32],
        src_masks: &[u32],
        dst_nets: &[u32],
        dst_masks: &[u32],
        route_net: u32,
        route_mask: u32,
    ) -> Option<usize>
        => first_matching_ipv4_route_acl_kernel(src_nets, src_masks, dst_nets, dst_masks, route_net, route_mask);
}

#[inline]
fn first_matching_ipv4_route_acl_kernel<S: Simd>(
    simd: S,
    src_nets: &[u32],
    src_masks: &[u32],
    dst_nets: &[u32],
    dst_masks: &[u32],
    route_net: u32,
    route_mask: u32,
) -> Option<usize> {
    let len = src_nets
        .len()
        .min(src_masks.len())
        .min(dst_nets.len())
        .min(dst_masks.len());
    let chunks_end = len & !7usize;
    let net_v = u32x8::splat(simd, route_net);
    let mask_v = u32x8::splat(simd, route_mask);
    let zero_v = u32x8::splat(simd, 0);

    let mut base = 0usize;
    while base < chunks_end {
        let sn = u32x8::from_slice(simd, &src_nets[base..base + 8]);
        let sm = u32x8::from_slice(simd, &src_masks[base..base + 8]);
        let dn = u32x8::from_slice(simd, &dst_nets[base..base + 8]);
        let dm = u32x8::from_slice(simd, &dst_masks[base..base + 8]);
        let ok = ((net_v ^ sn) & sm).simd_eq(zero_v) & ((mask_v ^ dn) & dm).simd_eq(zero_v);
        let bits = ok.to_bitmask() & 0xFF;
        if bits != 0 {
            return Some(base + bits.trailing_zeros() as usize);
        }
        base += 8;
    }

    (chunks_end..len).find(|&i| {
        ((route_net ^ src_nets[i]) & src_masks[i]) == 0
            && ((route_mask ^ dst_nets[i]) & dst_masks[i]) == 0
    })
}

define_acl_rule_pair! {
    /// Evaluates 2 IPv6 ACL rules per `u64x4` SIMD iteration over Structure-of-Arrays slices
    /// and returns the zero-based index of the first matching rule.
    ///
    /// Wildcard encoding mirrors [`first_matching_ipv4_rule_simd`].
    pub fn first_matching_ipv6_rule_simd / first_matching_ipv6_rule_simd_at(u128)
        => first_matching_ipv6_rule_kernel;
}

#[inline]
fn first_matching_ipv6_rule_kernel<S: Simd>(simd: S, input: &AclInput<'_, u128>) -> Option<usize> {
    let len = input.common_len();
    let pairs_end = len & !1usize;
    let src_v = load_u128_pair(simd, input.src_ip, input.src_ip);
    let dst_v = load_u128_pair(simd, input.dst_ip, input.dst_ip);
    let zero_v = u64x4::splat(simd, 0);

    let mut base = 0usize;
    while base < pairs_end {
        let src_ok = ((src_v
            ^ load_u128_pair(simd, input.src_nets[base], input.src_nets[base + 1]))
            & load_u128_pair(simd, input.src_masks[base], input.src_masks[base + 1]))
        .simd_eq(zero_v);
        let dst_ok = ((dst_v
            ^ load_u128_pair(simd, input.dst_nets[base], input.dst_nets[base + 1]))
            & load_u128_pair(simd, input.dst_masks[base], input.dst_masks[base + 1]))
        .simd_eq(zero_v);
        let bits = (src_ok & dst_ok).to_bitmask() & 0xF;

        if (bits & 0b0011) == 0b0011 && input.l4_matches(base) {
            return Some(base);
        }
        if (bits & 0b1100) == 0b1100 && input.l4_matches(base + 1) {
            return Some(base + 1);
        }
        base += 2;
    }

    (pairs_end..len).find(|&i| {
        ((input.src_ip ^ input.src_nets[i]) & input.src_masks[i]) == 0
            && ((input.dst_ip ^ input.dst_nets[i]) & input.dst_masks[i]) == 0
            && input.l4_matches(i)
    })
}

/// Precomputed IPv4 CIDR bitmasks for every prefix length `0..=32`.
const IPV4_PREFIX_MASKS: [u32; 33] = {
    let mut table = [0u32; 33];
    let mut len = 1usize;
    while len <= 32 {
        table[len] = !0u32 << (32 - len);
        len += 1;
    }
    table
};

#[inline]
fn mask_ipv4_prefix_lengths_kernel<S: Simd>(simd: S, ip_bits: u32, lens: [u8; 8]) -> [u32; 8] {
    let masks = lens.map(|l| IPV4_PREFIX_MASKS[usize::from(l.min(32))]);
    *(u32x8::splat(simd, ip_bits) & u32x8::from_slice(simd, &masks))
}

define_simd_pair! {
    /// Computes 8 masked IPv4 network addresses `(ip_bits & mask(lens[i]))` in a single
    /// `u32x8` SIMD instruction.
    pub fn mask_ipv4_prefix_lengths_simd / mask_ipv4_prefix_lengths_simd_at(
        ip_bits: u32,
        lens: [u8; 8],
    ) -> [u32; 8] => mask_ipv4_prefix_lengths_kernel(ip_bits, lens);
}

#[inline]
fn extract_bit_u32x8_kernel<S: Simd>(simd: S, ips: [u32; 8], shift: u32) -> [u32; 8] {
    let v = u32x8::from_slice(simd, &ips);
    *((v >> shift) & u32x8::splat(simd, 1))
}

define_simd_pair! {
    /// Extracts bit `shift` (`(ips[i] >> shift) & 1`) across 8 IPv4 addresses in parallel
    /// using `u32x8` SIMD.
    pub fn extract_bit_u32x8_simd / extract_bit_u32x8_simd_at(
        ips: [u32; 8],
        shift: u32,
    ) -> [u32; 8] => extract_bit_u32x8_kernel(ips, shift);
}
