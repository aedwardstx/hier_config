//! Zero-cost address-family abstraction (`Ipv4` / `Ipv6`) for monomorphized
//! FIB, ACL, FDD, NAT, header-space, and symbolic reachability algorithms.

use std::fmt::Debug;
use std::hash::Hash;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use hier_config_ir::{
    AclAction, AclLine, IpAccessList, IpPrefix as IrIpPrefix, IpProtocol,
    Ipv4Prefix as IrIpv4Prefix, Ipv6AccessList, Ipv6AclLine, Ipv6Prefix as IrIpv6Prefix, NatKind,
    PortRange as IrPortRange, TcpFlags as IrTcpFlags, TtlMatch,
};

use crate::bdd::{BddArena, BddId, BddLimitError};
use crate::fdd::{FddArena, FddField, FddId};
use crate::header_space::{Flow, HeaderError, HeaderSpace, Ipv4Prefix, Ipv6Prefix};

/// Zero-sized marker for IPv4 monomorphization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Ipv4;

/// Zero-sized marker for IPv6 monomorphization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Ipv6;

/// Zero-cost trait unifying IPv4 (`u32`, 32-bit) and IPv6 (`u128`, 128-bit)
/// dataplane operations without dynamic dispatch or struct-size overhead.
pub trait IpFamily: Copy + 'static {
    const IS_V6: bool;
    const BITS: u8;
    const PEER_HOST_BLOCK_LEN: u8;

    type Addr: Copy + Eq + Ord + Hash + Debug;
    type Bits: Copy + Eq + Ord + Hash + Debug;
    type Prefix: Copy + Eq + Ord + Hash + Debug;
    type IrPrefix: Copy + Eq + Ord + Hash + Debug;
    type Acl: ?Sized;
    type AclLine;

    fn addr_to_bits(addr: Self::Addr) -> Self::Bits;
    fn bits_to_addr(bits: Self::Bits) -> Self::Addr;
    fn zero_bits() -> Self::Bits;
    fn max_bits() -> Self::Bits;
    fn bit_at(bits: Self::Bits, idx: u8) -> bool;
    fn set_bit(bits: Self::Bits, idx: u8) -> Self::Bits;
    fn mask_bits(bits: Self::Bits, prefix_len: u8) -> Self::Bits;
    fn prefix_hi_bits(bits: Self::Bits, prefix_len: u8) -> Self::Bits;
    fn prefix_bounds_u128(bits: Self::Bits, prefix_len: u8) -> (u128, u128);
    fn ir_prefix_bounds(p: Self::IrPrefix) -> Option<(Self::Bits, Self::Bits)>;
    fn ir_prefix_contains(p: Self::IrPrefix, addr: Self::Addr) -> bool;
    fn prefixes_overlap(a_bits: Self::Bits, a_len: u8, b_bits: Self::Bits, b_len: u8) -> bool;
    fn translate_addr(orig: Self::Addr, target: Self::IrPrefix, kind: NatKind) -> Self::Addr;

    fn prefix_addr(p: Self::Prefix) -> Self::Addr;
    fn prefix_len(p: Self::Prefix) -> u8;
    /// Constructs a canonical header-space prefix from `addr` and `prefix_len`.
    ///
    /// # Errors
    /// Returns [`HeaderError`] if `prefix_len` exceeds the family bit width.
    fn prefix_new(addr: Self::Addr, prefix_len: u8) -> Result<Self::Prefix, HeaderError>;

    fn ir_prefix_addr(p: Self::IrPrefix) -> Self::Addr;
    fn ir_prefix_network(p: Self::IrPrefix) -> Self::Addr;
    fn ir_prefix_to_bits(p: Self::IrPrefix) -> Self::Bits;
    fn ir_prefix_len(p: Self::IrPrefix) -> u8;
    fn ir_prefix_from_bits(bits: Self::Bits, prefix_len: u8) -> Option<Self::IrPrefix>;
    /// Converts an IR prefix into a header-space prefix.
    ///
    /// # Errors
    /// Returns [`HeaderError`] if the prefix length is invalid.
    fn ir_prefix_to_dp(p: Self::IrPrefix) -> Result<Self::Prefix, HeaderError>;
    fn unwrap_ir_ip_prefix(p: IrIpPrefix) -> Option<Self::IrPrefix>;

    fn flow_src(flow: Flow) -> Option<Self::Addr>;
    fn flow_dst(flow: Flow) -> Option<Self::Addr>;

    /// Encodes the IP version predicate for this family into `arena`.
    ///
    /// # Errors
    /// Returns [`BddLimitError`] if `arena` exceeds its node budget.
    fn encode_family_bdd(arena: &mut BddArena) -> Result<BddId, BddLimitError>;
    /// Encodes a source IP prefix constraint for this family into `arena`.
    ///
    /// # Errors
    /// Returns [`BddLimitError`] if `arena` exceeds its node budget.
    fn encode_src_prefix_bdd(
        arena: &mut BddArena,
        prefix: Self::Prefix,
    ) -> Result<BddId, BddLimitError>;
    /// Encodes a destination IP prefix constraint for this family into `arena`.
    ///
    /// # Errors
    /// Returns [`BddLimitError`] if `arena` exceeds its node budget.
    fn encode_dst_prefix_bdd(
        arena: &mut BddArena,
        prefix: Self::Prefix,
    ) -> Result<BddId, BddLimitError>;

    fn encode_family_fdd(arena: &mut FddArena) -> FddId;
    fn encode_prefix_fdd(arena: &mut FddArena, field: FddField, prefix: Self::IrPrefix) -> FddId;
    fn encode_prefix_set_fdd(
        arena: &mut FddArena,
        field: FddField,
        prefixes: &[Self::IrPrefix],
    ) -> FddId;

    fn acl_lines(acl: &Self::Acl) -> &[Self::AclLine];
    fn line_action(line: &Self::AclLine) -> AclAction;
    fn line_name(line: &Self::AclLine) -> Option<&str>;
    fn line_protocol(line: &Self::AclLine) -> IpProtocol;
    fn line_src_prefix(line: &Self::AclLine) -> Option<Self::IrPrefix>;
    fn line_dst_prefix(line: &Self::AclLine) -> Option<Self::IrPrefix>;
    fn line_src_object_group(line: &Self::AclLine) -> Option<&str>;
    fn line_dst_object_group(line: &Self::AclLine) -> Option<&str>;
    fn line_service_object_group(line: &Self::AclLine) -> Option<&str>;
    fn line_src_ports(line: &Self::AclLine) -> &[IrPortRange];
    fn line_dst_ports(line: &Self::AclLine) -> &[IrPortRange];
    fn line_icmp_type(line: &Self::AclLine) -> Option<u8>;
    fn line_icmp_code(line: &Self::AclLine) -> Option<u8>;
    fn line_tcp_flags(line: &Self::AclLine) -> Option<IrTcpFlags>;
    fn line_dscps(line: &Self::AclLine) -> &[u8];
    fn line_ttl(line: &Self::AclLine) -> Option<TtlMatch>;
    fn line_tracked(line: &Self::AclLine) -> bool;
}

macro_rules! impl_ip_family {
    (
        $marker:ident,
        is_v6: $is_v6:expr,
        bits: $bits:literal,
        peer_block: $peer_block:literal,
        addr: $addr:ty,
        bits_ty: $bits_ty:ty,
        prefix: $prefix:ty,
        ir_prefix: $ir_prefix:ty,
        acl: $acl:ty,
        line: $line:ty,
        variant: $variant:ident,
        enc_fam_bdd: $enc_fam_bdd:ident,
        enc_src_bdd: $enc_src_bdd:ident,
        enc_dst_bdd: $enc_dst_bdd:ident,
        enc_fam_fdd: $enc_fam_fdd:ident,
        enc_pfx_fdd: $enc_pfx_fdd:ident,
        enc_pfx_set_fdd: $enc_pfx_set_fdd:ident,
        contains: $contains:expr
    ) => {
        impl IpFamily for $marker {
            const IS_V6: bool = $is_v6;
            const BITS: u8 = $bits;
            const PEER_HOST_BLOCK_LEN: u8 = $peer_block;

            type Addr = $addr;
            type Bits = $bits_ty;
            type Prefix = $prefix;
            type IrPrefix = $ir_prefix;
            type Acl = $acl;
            type AclLine = $line;

            #[inline]
            fn addr_to_bits(addr: $addr) -> $bits_ty {
                addr.to_bits()
            }
            #[inline]
            fn bits_to_addr(bits: $bits_ty) -> $addr {
                <$addr>::from_bits(bits)
            }
            #[inline]
            fn zero_bits() -> $bits_ty {
                0
            }
            #[inline]
            fn max_bits() -> $bits_ty {
                <$bits_ty>::MAX
            }
            #[inline]
            fn bit_at(bits: $bits_ty, idx: u8) -> bool {
                ((bits >> (($bits - 1) - idx)) & 1) != 0
            }
            #[inline]
            fn set_bit(bits: $bits_ty, idx: u8) -> $bits_ty {
                let one: $bits_ty = 1;
                bits | (one << (($bits - 1) - idx))
            }
            #[inline]
            fn mask_bits(bits: $bits_ty, prefix_len: u8) -> $bits_ty {
                if prefix_len == 0 {
                    0
                } else {
                    bits & (<$bits_ty>::MAX << ($bits - prefix_len))
                }
            }
            #[inline]
            fn prefix_hi_bits(bits: $bits_ty, prefix_len: u8) -> $bits_ty {
                let mask = if prefix_len == 0 {
                    0
                } else {
                    <$bits_ty>::MAX << ($bits - prefix_len)
                };
                (bits & mask) | !mask
            }
            #[inline]
            fn prefix_bounds_u128(bits: $bits_ty, prefix_len: u8) -> (u128, u128) {
                if prefix_len == 0 {
                    (0, u128::from(<$bits_ty>::MAX))
                } else {
                    let mask = <$bits_ty>::MAX << ($bits - prefix_len);
                    let lo = bits & mask;
                    (u128::from(lo), u128::from(lo | !mask))
                }
            }
            #[inline]
            fn ir_prefix_bounds(p: $ir_prefix) -> Option<($bits_ty, $bits_ty)> {
                let len = p.prefix_len();
                if len > $bits {
                    return None;
                }
                let net = p.canonical().addr().to_bits();
                let mask = if len == 0 {
                    0
                } else {
                    <$bits_ty>::MAX << ($bits - len)
                };
                Some((net, net | !mask))
            }
            #[inline]
            fn ir_prefix_contains(p: $ir_prefix, addr: $addr) -> bool {
                ($contains)(p, addr)
            }
            #[inline]
            fn prefixes_overlap(a_bits: $bits_ty, a_len: u8, b_bits: $bits_ty, b_len: u8) -> bool {
                let min_len = a_len.min(b_len);
                Self::mask_bits(a_bits, min_len) == Self::mask_bits(b_bits, min_len)
            }
            #[inline]
            fn translate_addr(orig: $addr, target: $ir_prefix, kind: NatKind) -> $addr {
                match kind {
                    NatKind::DynamicPool => target.addr(),
                    NatKind::Static => {
                        let len = target.prefix_len();
                        if len >= $bits {
                            target.addr()
                        } else if len == 0 {
                            orig
                        } else {
                            let mask = <$bits_ty>::MAX << ($bits - len);
                            <$addr>::from_bits(
                                (target.addr().to_bits() & mask) | (orig.to_bits() & !mask),
                            )
                        }
                    }
                }
            }
            #[inline]
            fn prefix_addr(p: $prefix) -> $addr {
                p.addr()
            }
            #[inline]
            fn prefix_len(p: $prefix) -> u8 {
                p.prefix_len()
            }
            #[inline]
            fn prefix_new(addr: $addr, prefix_len: u8) -> Result<$prefix, HeaderError> {
                <$prefix>::new(addr, prefix_len)
            }
            #[inline]
            fn ir_prefix_addr(p: $ir_prefix) -> $addr {
                p.addr()
            }
            #[inline]
            fn ir_prefix_network(p: $ir_prefix) -> $addr {
                p.network()
            }
            #[inline]
            fn ir_prefix_to_bits(p: $ir_prefix) -> $bits_ty {
                p.canonical().addr().to_bits()
            }
            #[inline]
            fn ir_prefix_len(p: $ir_prefix) -> u8 {
                p.prefix_len()
            }
            #[inline]
            fn ir_prefix_from_bits(bits: $bits_ty, prefix_len: u8) -> Option<$ir_prefix> {
                <$ir_prefix>::new(<$addr>::from_bits(bits), prefix_len).ok()
            }
            #[inline]
            fn ir_prefix_to_dp(p: $ir_prefix) -> Result<$prefix, HeaderError> {
                <$prefix>::new(p.addr(), p.prefix_len())
            }
            #[inline]
            fn unwrap_ir_ip_prefix(p: IrIpPrefix) -> Option<$ir_prefix> {
                match p {
                    IrIpPrefix::$variant(v) => Some(v),
                    _ => None,
                }
            }
            #[inline]
            fn flow_src(flow: Flow) -> Option<$addr> {
                match flow.src_ip {
                    IpAddr::$variant(ip) => Some(ip),
                    _ => None,
                }
            }
            #[inline]
            fn flow_dst(flow: Flow) -> Option<$addr> {
                match flow.dst_ip {
                    IpAddr::$variant(ip) => Some(ip),
                    _ => None,
                }
            }
            #[inline]
            fn encode_family_bdd(arena: &mut BddArena) -> Result<BddId, BddLimitError> {
                HeaderSpace::$enc_fam_bdd(arena)
            }
            #[inline]
            fn encode_src_prefix_bdd(
                arena: &mut BddArena,
                prefix: $prefix,
            ) -> Result<BddId, BddLimitError> {
                HeaderSpace::$enc_src_bdd(arena, prefix)
            }
            #[inline]
            fn encode_dst_prefix_bdd(
                arena: &mut BddArena,
                prefix: $prefix,
            ) -> Result<BddId, BddLimitError> {
                HeaderSpace::$enc_dst_bdd(arena, prefix)
            }
            #[inline]
            fn encode_family_fdd(arena: &mut FddArena) -> FddId {
                arena.$enc_fam_fdd()
            }
            #[inline]
            fn encode_prefix_fdd(
                arena: &mut FddArena,
                field: FddField,
                prefix: $ir_prefix,
            ) -> FddId {
                arena.$enc_pfx_fdd(field, prefix)
            }
            #[inline]
            fn encode_prefix_set_fdd(
                arena: &mut FddArena,
                field: FddField,
                prefixes: &[$ir_prefix],
            ) -> FddId {
                arena.$enc_pfx_set_fdd(field, prefixes)
            }
            #[inline]
            fn acl_lines(acl: &$acl) -> &[$line] {
                &acl.lines
            }
            #[inline]
            fn line_action(line: &$line) -> AclAction {
                line.action
            }
            #[inline]
            fn line_name(line: &$line) -> Option<&str> {
                line.name.as_deref()
            }
            #[inline]
            fn line_protocol(line: &$line) -> IpProtocol {
                line.protocol
            }
            #[inline]
            fn line_src_prefix(line: &$line) -> Option<$ir_prefix> {
                line.src_prefix
            }
            #[inline]
            fn line_dst_prefix(line: &$line) -> Option<$ir_prefix> {
                line.dst_prefix
            }
            #[inline]
            fn line_src_object_group(line: &$line) -> Option<&str> {
                line.src_object_group.as_deref()
            }
            #[inline]
            fn line_dst_object_group(line: &$line) -> Option<&str> {
                line.dst_object_group.as_deref()
            }
            #[inline]
            fn line_service_object_group(line: &$line) -> Option<&str> {
                line.service_object_group.as_deref()
            }
            #[inline]
            fn line_src_ports(line: &$line) -> &[IrPortRange] {
                &line.src_ports
            }
            #[inline]
            fn line_dst_ports(line: &$line) -> &[IrPortRange] {
                &line.dst_ports
            }
            #[inline]
            fn line_icmp_type(line: &$line) -> Option<u8> {
                line.icmp_type
            }
            #[inline]
            fn line_icmp_code(line: &$line) -> Option<u8> {
                line.icmp_code
            }
            #[inline]
            fn line_tcp_flags(line: &$line) -> Option<IrTcpFlags> {
                line.tcp_flags
            }
            #[inline]
            fn line_dscps(line: &$line) -> &[u8] {
                &line.dscps
            }
            #[inline]
            fn line_ttl(line: &$line) -> Option<TtlMatch> {
                line.ttl
            }
            #[inline]
            fn line_tracked(line: &$line) -> bool {
                line.tracked
            }
        }
    };
}

impl_ip_family!(
    Ipv4,
    is_v6: false,
    bits: 32,
    peer_block: 16,
    addr: Ipv4Addr,
    bits_ty: u32,
    prefix: Ipv4Prefix,
    ir_prefix: IrIpv4Prefix,
    acl: IpAccessList,
    line: AclLine,
    variant: V4,
    enc_fam_bdd: encode_ipv4_only,
    enc_src_bdd: encode_src_ipv4_prefix,
    enc_dst_bdd: encode_dst_ipv4_prefix,
    enc_fam_fdd: encode_ipv4_only,
    enc_pfx_fdd: encode_ipv4_prefix,
    enc_pfx_set_fdd: encode_ipv4_prefix_set,
    contains: |p: IrIpv4Prefix, a: Ipv4Addr| p.contains(a)
);

impl_ip_family!(
    Ipv6,
    is_v6: true,
    bits: 128,
    peer_block: 64,
    addr: Ipv6Addr,
    bits_ty: u128,
    prefix: Ipv6Prefix,
    ir_prefix: IrIpv6Prefix,
    acl: Ipv6AccessList,
    line: Ipv6AclLine,
    variant: V6,
    enc_fam_bdd: encode_ipv6_only,
    enc_src_bdd: encode_src_ipv6_prefix,
    enc_dst_bdd: encode_dst_ipv6_prefix,
    enc_fam_fdd: encode_ipv6_only,
    enc_pfx_fdd: encode_ipv6_prefix,
    enc_pfx_set_fdd: encode_ipv6_prefix_set,
    contains: |p: IrIpv6Prefix, a: Ipv6Addr| {
        hier_config_simd::ipv6_prefix_matches_simd(a.to_bits(), p.addr().to_bits(), p.prefix_len())
    }
);
