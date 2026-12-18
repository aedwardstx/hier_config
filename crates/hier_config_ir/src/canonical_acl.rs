//! Compact, self-contained canonical ACL storage and content-addressed
//! deduplication (`AclStore`) for fleet-scale (100M+ deployed lines) workloads.
//!
//! Each [`CanonicalIpv4Acl`] / [`CanonicalIpv6Acl`] packs hot packet-match
//! fields into fixed-size [`PackedIpv4AclLine`] (`<= 32 B`) /
//! [`PackedIpv6AclLine`] (`<= 56 B`) slices alongside cold per-line metadata
//! ([`AclLineMeta`]) **inside the same `Arc`**. Standalone
//! [`crate::NeutralDeviceConfig`] values therefore remain 100% self-contained
//! and lossless for `Vendor -> Neutral -> Vendor` round-tripping (preserving
//! exact Junos term names, IOS/EOS sequence numbers, and object-group
//! references).

use crate::firewall::FilterInterfaceMatch;
use crate::primitives::{IpProtocol, Ipv4Prefix, Ipv6Prefix, PortRange, TcpFlags, TtlMatch};
use crate::schema::{AclAction, AclLine, IpAccessList, Ipv6AccessList, Ipv6AclLine};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::mem::size_of;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Weak};

const FLAG_DENY: u16 = 1 << 0;
const FLAG_LOG: u16 = 1 << 1;
const FLAG_HAS_PROTOCOL: u16 = 1 << 2;
const FLAG_HAS_SRC_PORT: u16 = 1 << 3;
const FLAG_HAS_DST_PORT: u16 = 1 << 4;
const FLAG_HAS_TCP_FLAGS: u16 = 1 << 5;
const FLAG_HAS_ICMP_TYPE: u16 = 1 << 6;
const FLAG_HAS_ICMP_CODE: u16 = 1 << 7;
const FLAG_HAS_SEQUENCE: u16 = 1 << 8;
const FLAG_TRACKED: u16 = 1 << 9;
const FLAG_HAS_DSCP: u16 = 1 << 10;
const FLAG_HAS_TTL: u16 = 1 << 11;
const FLAG_TTL_NEGATED: u16 = 1 << 12;

const PREFIX_NONE: u8 = u8::MAX;

/// Compact hot-path representation of a single IPv4 [`AclLine`] (`<= 32 B`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PackedIpv4AclLine {
    src_ip: u32,
    dst_ip: u32,
    sequence: u32,
    src_port_start: u16,
    src_port_end: u16,
    dst_port_start: u16,
    dst_port_end: u16,
    flags: u16,
    src_prefix_len: u8,
    dst_prefix_len: u8,
    protocol: u8,
    tcp_flags_mask: u8,
    tcp_flags_value: u8,
    icmp_type: u8,
    icmp_code: u8,
    dscp: u8,
    ttl_start: u8,
    ttl_end: u8,
}

const _: () = assert!(size_of::<PackedIpv4AclLine>() <= 32);

const fn pack_extended_acl_meta(
    tracked: bool,
    dscps: &[u8],
    ttl: Option<TtlMatch>,
    flags: &mut u16,
) -> (u8, u8, u8) {
    if tracked {
        *flags |= FLAG_TRACKED;
    }
    let dscp = if let Some(&d) = dscps.first() {
        *flags |= FLAG_HAS_DSCP;
        d
    } else {
        0
    };
    let (ttl_start, ttl_end) = if let Some(t) = ttl {
        *flags |= FLAG_HAS_TTL;
        if t.negated {
            *flags |= FLAG_TTL_NEGATED;
        }
        (t.start, t.end)
    } else {
        (0, 0)
    };
    (dscp, ttl_start, ttl_end)
}

impl PackedIpv4AclLine {
    /// Packs hot match fields from an [`AclLine`].
    pub fn from_acl_line(line: &AclLine) -> Self {
        let mut flags = 0u16;
        if line.action == AclAction::Deny {
            flags |= FLAG_DENY;
        }
        if line.log {
            flags |= FLAG_LOG;
        }
        let protocol = line.protocol.to_number().map_or(0, |num| {
            flags |= FLAG_HAS_PROTOCOL;
            num
        });
        let (src_ip, src_prefix_len) = line
            .src_prefix
            .map_or((0, PREFIX_NONE), |p| (p.addr().to_bits(), p.prefix_len()));
        let (dst_ip, dst_prefix_len) = line
            .dst_prefix
            .map_or((0, PREFIX_NONE), |p| (p.addr().to_bits(), p.prefix_len()));
        let (src_port_start, src_port_end) = line.src_ports.first().map_or((0, 0), |r| {
            flags |= FLAG_HAS_SRC_PORT;
            (r.start(), r.end())
        });
        let (dst_port_start, dst_port_end) = line.dst_ports.first().map_or((0, 0), |r| {
            flags |= FLAG_HAS_DST_PORT;
            (r.start(), r.end())
        });
        let (tcp_flags_mask, tcp_flags_value) = line.tcp_flags.map_or((0, 0), |f| {
            flags |= FLAG_HAS_TCP_FLAGS;
            (f.mask, f.value)
        });
        let icmp_type = line.icmp_type.map_or(0, |t| {
            flags |= FLAG_HAS_ICMP_TYPE;
            t
        });
        let icmp_code = line.icmp_code.map_or(0, |c| {
            flags |= FLAG_HAS_ICMP_CODE;
            c
        });
        let sequence = line.sequence.map_or(0, |seq| {
            flags |= FLAG_HAS_SEQUENCE;
            seq
        });
        let (dscp, ttl_start, ttl_end) =
            pack_extended_acl_meta(line.tracked, &line.dscps, line.ttl, &mut flags);

        Self {
            src_ip,
            dst_ip,
            sequence,
            src_port_start,
            src_port_end,
            dst_port_start,
            dst_port_end,
            flags,
            src_prefix_len,
            dst_prefix_len,
            protocol,
            tcp_flags_mask,
            tcp_flags_value,
            icmp_type,
            icmp_code,
            dscp,
            ttl_start,
            ttl_end,
        }
    }

    /// Returns the rule's [`AclAction`].
    pub const fn action(self) -> AclAction {
        if (self.flags & FLAG_DENY) != 0 {
            AclAction::Deny
        } else {
            AclAction::Permit
        }
    }

    /// Returns `true` if matches are logged.
    pub const fn log(self) -> bool {
        (self.flags & FLAG_LOG) != 0
    }

    /// Returns the optional sequence number.
    pub const fn sequence(self) -> Option<u32> {
        if (self.flags & FLAG_HAS_SEQUENCE) != 0 {
            Some(self.sequence)
        } else {
            None
        }
    }

    /// Returns the IP protocol selector.
    pub const fn protocol(self) -> IpProtocol {
        if (self.flags & FLAG_HAS_PROTOCOL) != 0 {
            IpProtocol::from_number(self.protocol)
        } else {
            IpProtocol::Any
        }
    }

    /// Returns the optional source IPv4 prefix.
    pub const fn src_prefix(self) -> Option<Ipv4Prefix> {
        if self.src_prefix_len == PREFIX_NONE {
            return None;
        }
        match Ipv4Prefix::new(Ipv4Addr::from_bits(self.src_ip), self.src_prefix_len) {
            Ok(p) => Some(p),
            Err(_) => None,
        }
    }

    /// Returns the optional destination IPv4 prefix.
    pub const fn dst_prefix(self) -> Option<Ipv4Prefix> {
        if self.dst_prefix_len == PREFIX_NONE {
            return None;
        }
        match Ipv4Prefix::new(Ipv4Addr::from_bits(self.dst_ip), self.dst_prefix_len) {
            Ok(p) => Some(p),
            Err(_) => None,
        }
    }

    /// Returns the first inline source port range, if present.
    pub const fn first_src_port(self) -> Option<PortRange> {
        if (self.flags & FLAG_HAS_SRC_PORT) == 0 {
            return None;
        }
        match PortRange::new(self.src_port_start, self.src_port_end) {
            Ok(r) => Some(r),
            Err(_) => None,
        }
    }

    /// Returns the first inline destination port range, if present.
    pub const fn first_dst_port(self) -> Option<PortRange> {
        if (self.flags & FLAG_HAS_DST_PORT) == 0 {
            return None;
        }
        match PortRange::new(self.dst_port_start, self.dst_port_end) {
            Ok(r) => Some(r),
            Err(_) => None,
        }
    }

    /// Returns the optional TCP flags matcher.
    pub const fn tcp_flags(self) -> Option<TcpFlags> {
        if (self.flags & FLAG_HAS_TCP_FLAGS) != 0 {
            Some(TcpFlags {
                mask: self.tcp_flags_mask,
                value: self.tcp_flags_value,
            })
        } else {
            None
        }
    }

    /// Returns the optional ICMP type selector.
    pub const fn icmp_type(self) -> Option<u8> {
        if (self.flags & FLAG_HAS_ICMP_TYPE) != 0 {
            Some(self.icmp_type)
        } else {
            None
        }
    }

    /// Returns the optional ICMP code selector.
    pub const fn icmp_code(self) -> Option<u8> {
        if (self.flags & FLAG_HAS_ICMP_CODE) != 0 {
            Some(self.icmp_code)
        } else {
            None
        }
    }

    /// Returns `true` if `tracked` session matching is required.
    pub const fn tracked(self) -> bool {
        (self.flags & FLAG_TRACKED) != 0
    }

    /// Returns the first inline DSCP match value, if present.
    pub const fn first_dscp(self) -> Option<u8> {
        if (self.flags & FLAG_HAS_DSCP) != 0 {
            Some(self.dscp)
        } else {
            None
        }
    }

    /// Returns the inline TTL match condition, if present.
    pub const fn ttl(self) -> Option<TtlMatch> {
        if (self.flags & FLAG_HAS_TTL) != 0 {
            Some(TtlMatch {
                start: self.ttl_start,
                end: self.ttl_end,
                negated: (self.flags & FLAG_TTL_NEGATED) != 0,
            })
        } else {
            None
        }
    }

    #[inline]
    fn feed_hash(self, hasher: &mut Fnv1a128) {
        hasher.mix_u64((u64::from(self.src_ip) << 32) | u64::from(self.dst_ip));
        hasher.mix_u64(
            (u64::from(self.sequence) << 32)
                | (u64::from(self.src_port_start) << 16)
                | u64::from(self.src_port_end),
        );
        hasher.mix_u64(
            (u64::from(self.dst_port_start) << 32)
                | (u64::from(self.dst_port_end) << 16)
                | u64::from(self.flags),
        );
        hasher.mix_u64(u64::from_le_bytes([
            self.src_prefix_len,
            self.dst_prefix_len,
            self.protocol,
            self.tcp_flags_mask,
            self.tcp_flags_value,
            self.icmp_type,
            self.icmp_code,
            self.dscp,
        ]));
        if (self.flags & FLAG_HAS_TTL) != 0 {
            hasher.mix_u64((u64::from(self.ttl_start) << 8) | u64::from(self.ttl_end));
        }
    }
}

/// Compact hot-path representation of a single IPv6 [`Ipv6AclLine`] (`<= 56 B`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PackedIpv6AclLine {
    sequence: u32,
    src_port_start: u16,
    src_port_end: u16,
    dst_port_start: u16,
    dst_port_end: u16,
    flags: u16,
    src_ip: [u8; 16],
    dst_ip: [u8; 16],
    src_prefix_len: u8,
    dst_prefix_len: u8,
    protocol: u8,
    tcp_flags_mask: u8,
    tcp_flags_value: u8,
    icmp_type: u8,
    icmp_code: u8,
    dscp: u8,
    ttl_start: u8,
    ttl_end: u8,
}

const _: () = assert!(size_of::<PackedIpv6AclLine>() <= 56);

impl PackedIpv6AclLine {
    /// Packs hot match fields from an [`Ipv6AclLine`].
    pub fn from_ipv6_acl_line(line: &Ipv6AclLine) -> Self {
        let mut flags = 0u16;
        if line.action == AclAction::Deny {
            flags |= FLAG_DENY;
        }
        if line.log {
            flags |= FLAG_LOG;
        }
        let protocol = line.protocol.to_number().map_or(0, |num| {
            flags |= FLAG_HAS_PROTOCOL;
            num
        });
        let (src_ip, src_prefix_len) = line.src_prefix.map_or(([0u8; 16], PREFIX_NONE), |p| {
            (p.addr().octets(), p.prefix_len())
        });
        let (dst_ip, dst_prefix_len) = line.dst_prefix.map_or(([0u8; 16], PREFIX_NONE), |p| {
            (p.addr().octets(), p.prefix_len())
        });
        let (src_port_start, src_port_end) = line.src_ports.first().map_or((0, 0), |r| {
            flags |= FLAG_HAS_SRC_PORT;
            (r.start(), r.end())
        });
        let (dst_port_start, dst_port_end) = line.dst_ports.first().map_or((0, 0), |r| {
            flags |= FLAG_HAS_DST_PORT;
            (r.start(), r.end())
        });
        let (tcp_flags_mask, tcp_flags_value) = line.tcp_flags.map_or((0, 0), |f| {
            flags |= FLAG_HAS_TCP_FLAGS;
            (f.mask, f.value)
        });
        let icmp_type = line.icmp_type.map_or(0, |t| {
            flags |= FLAG_HAS_ICMP_TYPE;
            t
        });
        let icmp_code = line.icmp_code.map_or(0, |c| {
            flags |= FLAG_HAS_ICMP_CODE;
            c
        });
        let sequence = line.sequence.map_or(0, |seq| {
            flags |= FLAG_HAS_SEQUENCE;
            seq
        });
        let (dscp, ttl_start, ttl_end) =
            pack_extended_acl_meta(line.tracked, &line.dscps, line.ttl, &mut flags);

        Self {
            sequence,
            src_port_start,
            src_port_end,
            dst_port_start,
            dst_port_end,
            flags,
            src_ip,
            dst_ip,
            src_prefix_len,
            dst_prefix_len,
            protocol,
            tcp_flags_mask,
            tcp_flags_value,
            icmp_type,
            icmp_code,
            dscp,
            ttl_start,
            ttl_end,
        }
    }

    /// Returns the rule's [`AclAction`].
    pub const fn action(self) -> AclAction {
        if (self.flags & FLAG_DENY) != 0 {
            AclAction::Deny
        } else {
            AclAction::Permit
        }
    }

    /// Returns `true` if matches are logged.
    pub const fn log(self) -> bool {
        (self.flags & FLAG_LOG) != 0
    }

    /// Returns the optional sequence number.
    pub const fn sequence(self) -> Option<u32> {
        if (self.flags & FLAG_HAS_SEQUENCE) != 0 {
            Some(self.sequence)
        } else {
            None
        }
    }

    /// Returns the IP protocol selector.
    pub const fn protocol(self) -> IpProtocol {
        if (self.flags & FLAG_HAS_PROTOCOL) != 0 {
            IpProtocol::from_number(self.protocol)
        } else {
            IpProtocol::Any
        }
    }

    /// Returns the optional source IPv6 prefix.
    pub const fn src_prefix(self) -> Option<Ipv6Prefix> {
        if self.src_prefix_len == PREFIX_NONE {
            return None;
        }
        match Ipv6Prefix::new(
            Ipv6Addr::from_bits(u128::from_be_bytes(self.src_ip)),
            self.src_prefix_len,
        ) {
            Ok(p) => Some(p),
            Err(_) => None,
        }
    }

    /// Returns the optional destination IPv6 prefix.
    pub const fn dst_prefix(self) -> Option<Ipv6Prefix> {
        if self.dst_prefix_len == PREFIX_NONE {
            return None;
        }
        match Ipv6Prefix::new(
            Ipv6Addr::from_bits(u128::from_be_bytes(self.dst_ip)),
            self.dst_prefix_len,
        ) {
            Ok(p) => Some(p),
            Err(_) => None,
        }
    }

    /// Returns the first inline source port range, if present.
    pub const fn first_src_port(self) -> Option<PortRange> {
        if (self.flags & FLAG_HAS_SRC_PORT) == 0 {
            return None;
        }
        match PortRange::new(self.src_port_start, self.src_port_end) {
            Ok(r) => Some(r),
            Err(_) => None,
        }
    }

    /// Returns the first inline destination port range, if present.
    pub const fn first_dst_port(self) -> Option<PortRange> {
        if (self.flags & FLAG_HAS_DST_PORT) == 0 {
            return None;
        }
        match PortRange::new(self.dst_port_start, self.dst_port_end) {
            Ok(r) => Some(r),
            Err(_) => None,
        }
    }

    /// Returns the optional TCP flags matcher.
    pub const fn tcp_flags(self) -> Option<TcpFlags> {
        if (self.flags & FLAG_HAS_TCP_FLAGS) != 0 {
            Some(TcpFlags {
                mask: self.tcp_flags_mask,
                value: self.tcp_flags_value,
            })
        } else {
            None
        }
    }

    /// Returns the optional `ICMPv6` type selector.
    pub const fn icmp_type(self) -> Option<u8> {
        if (self.flags & FLAG_HAS_ICMP_TYPE) != 0 {
            Some(self.icmp_type)
        } else {
            None
        }
    }

    /// Returns the optional `ICMPv6` code selector.
    pub const fn icmp_code(self) -> Option<u8> {
        if (self.flags & FLAG_HAS_ICMP_CODE) != 0 {
            Some(self.icmp_code)
        } else {
            None
        }
    }

    /// Returns `true` if `tracked` session matching is required.
    pub const fn tracked(self) -> bool {
        (self.flags & FLAG_TRACKED) != 0
    }

    /// Returns the first inline DSCP match value, if present.
    pub const fn first_dscp(self) -> Option<u8> {
        if (self.flags & FLAG_HAS_DSCP) != 0 {
            Some(self.dscp)
        } else {
            None
        }
    }

    /// Returns the inline Hop-Limit / TTL match condition, if present.
    pub const fn ttl(self) -> Option<TtlMatch> {
        if (self.flags & FLAG_HAS_TTL) != 0 {
            Some(TtlMatch {
                start: self.ttl_start,
                end: self.ttl_end,
                negated: (self.flags & FLAG_TTL_NEGATED) != 0,
            })
        } else {
            None
        }
    }

    #[inline]
    fn feed_hash(self, hasher: &mut Fnv1a128) {
        hasher.mix_u64(
            (u64::from(self.sequence) << 32)
                | (u64::from(self.src_port_start) << 16)
                | u64::from(self.src_port_end),
        );
        hasher.mix_u64(
            (u64::from(self.dst_port_start) << 32)
                | (u64::from(self.dst_port_end) << 16)
                | u64::from(self.flags),
        );
        hasher.mix_u64(u64::from_le_bytes([
            self.src_ip[0],
            self.src_ip[1],
            self.src_ip[2],
            self.src_ip[3],
            self.src_ip[4],
            self.src_ip[5],
            self.src_ip[6],
            self.src_ip[7],
        ]));
        hasher.mix_u64(u64::from_le_bytes([
            self.src_ip[8],
            self.src_ip[9],
            self.src_ip[10],
            self.src_ip[11],
            self.src_ip[12],
            self.src_ip[13],
            self.src_ip[14],
            self.src_ip[15],
        ]));
        hasher.mix_u64(u64::from_le_bytes([
            self.dst_ip[0],
            self.dst_ip[1],
            self.dst_ip[2],
            self.dst_ip[3],
            self.dst_ip[4],
            self.dst_ip[5],
            self.dst_ip[6],
            self.dst_ip[7],
        ]));
        hasher.mix_u64(u64::from_le_bytes([
            self.dst_ip[8],
            self.dst_ip[9],
            self.dst_ip[10],
            self.dst_ip[11],
            self.dst_ip[12],
            self.dst_ip[13],
            self.dst_ip[14],
            self.dst_ip[15],
        ]));
        hasher.mix_u64(u64::from_le_bytes([
            self.src_prefix_len,
            self.dst_prefix_len,
            self.protocol,
            self.tcp_flags_mask,
            self.tcp_flags_value,
            self.icmp_type,
            self.icmp_code,
            self.dscp,
        ]));
        if (self.flags & FLAG_HAS_TTL) != 0 {
            hasher.mix_u64((u64::from(self.ttl_start) << 8) | u64::from(self.ttl_end));
        }
    }
}

const fn is_empty_port_slice(s: &[PortRange]) -> bool {
    s.is_empty()
}

const fn is_empty_u8_slice(s: &[u8]) -> bool {
    s.is_empty()
}

/// Cold per-line ACL metadata stored alongside packed hot lines inside a
/// [`CanonicalIpv4Acl`] or [`CanonicalIpv6Acl`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct AclLineMeta {
    /// Optional term/line name (e.g. Junos firewall filter term name).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<Box<str>>,
    /// Optional explicit sequence number (e.g. IOS/EOS ACL sequence).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sequence: Option<u32>,
    /// Optional source network object-group reference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src_object_group: Option<Box<str>>,
    /// Optional destination network object-group reference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst_object_group: Option<Box<str>>,
    /// Optional service object-group reference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_object_group: Option<Box<str>>,
    /// Additional source port ranges beyond the first inline range.
    #[serde(default, skip_serializing_if = "is_empty_port_slice")]
    pub extra_src_ports: Box<[PortRange]>,
    /// Additional destination port ranges beyond the first inline range.
    #[serde(default, skip_serializing_if = "is_empty_port_slice")]
    pub extra_dst_ports: Box<[PortRange]>,
    /// Additional DSCP values beyond the first inline DSCP byte (#7950).
    #[serde(default, skip_serializing_if = "is_empty_u8_slice")]
    pub extra_dscps: Box<[u8]>,
    /// Optional Junos `from interface` / `from interface-group` selector (#6186).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interface_match: Option<FilterInterfaceMatch>,
}

impl AclLineMeta {
    /// Returns `true` if this metadata carries no non-sequence cold fields
    /// (sequence numbers are already stored inline in [`PackedIpv4AclLine`] /
    /// [`PackedIpv6AclLine`]).
    pub const fn has_cold_payload(&self) -> bool {
        self.name.is_some()
            || self.src_object_group.is_some()
            || self.dst_object_group.is_some()
            || self.service_object_group.is_some()
            || !self.extra_src_ports.is_empty()
            || !self.extra_dst_ports.is_empty()
            || !self.extra_dscps.is_empty()
            || self.interface_match.is_some()
    }

    /// Returns the total in-memory byte footprint of this metadata entry.
    pub fn total_bytes(&self) -> usize {
        size_of::<Self>()
            + self.name.as_deref().map_or(0, str::len)
            + self.src_object_group.as_deref().map_or(0, str::len)
            + self.dst_object_group.as_deref().map_or(0, str::len)
            + self.service_object_group.as_deref().map_or(0, str::len)
            + self.extra_src_ports.len() * size_of::<PortRange>()
            + self.extra_dst_ports.len() * size_of::<PortRange>()
            + self.extra_dscps.len()
    }

    fn feed_hash(&self, hasher: &mut Fnv1a128) {
        hasher.write_opt_str(self.name.as_deref());
        hasher.write_opt_u32(self.sequence);
        hasher.write_opt_str(self.src_object_group.as_deref());
        hasher.write_opt_str(self.dst_object_group.as_deref());
        hasher.write_opt_str(self.service_object_group.as_deref());
        hasher.write_port_slice(&self.extra_src_ports);
        hasher.write_port_slice(&self.extra_dst_ports);
        hasher.write_usize(self.extra_dscps.len());
        hasher.write_bytes(&self.extra_dscps);
        match &self.interface_match {
            Some(im) => {
                hasher.mix_u64(1);
                hasher.write_usize(im.interfaces.len());
                for s in &im.interfaces {
                    hasher.write_str(s);
                }
                hasher.write_usize(im.interface_groups.len());
                for &g in &im.interface_groups {
                    hasher.mix_u64(u64::from(g));
                }
                hasher.write_usize(im.interface_group_except.len());
                for &g in &im.interface_group_except {
                    hasher.mix_u64(u64::from(g));
                }
                hasher.write_usize(im.named_interface_groups.len());
                for s in &im.named_interface_groups {
                    hasher.write_str(s);
                }
                hasher.write_usize(im.named_interface_group_except.len());
                for s in &im.named_interface_group_except {
                    hasher.write_str(s);
                }
            }
            None => hasher.mix_u64(0),
        }
    }
}

/// Self-contained, content-addressed canonical IPv4 access control list.
///
/// Keeps packed hot lines and cold line metadata together inside one `Arc`
/// allocation so standalone configs round-trip losslessly.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CanonicalIpv4Acl {
    /// ACL or filter name.
    pub name: Box<str>,
    /// Deterministic 128-bit content hash over name, hot lines, and cold metadata.
    pub content_hash: u128,
    /// Compact hot match fields (`<= 32 B/line`).
    pub hot_lines: Box<[PackedIpv4AclLine]>,
    /// Cold per-line metadata (`1:1` with `hot_lines`, or empty when no line
    /// carries names, object-group references, or multi-range ports).
    pub cold_meta: Box<[AclLineMeta]>,
}

impl CanonicalIpv4Acl {
    /// Converts an [`IpAccessList`] into a lossless [`CanonicalIpv4Acl`].
    pub fn from_ip_access_list(acl: &IpAccessList) -> Self {
        let name: Box<str> = acl.name.as_str().into();
        let mut hot_lines = Vec::with_capacity(acl.lines.len());
        let mut has_cold = false;
        for line in &acl.lines {
            hot_lines.push(PackedIpv4AclLine::from_acl_line(line));
            if line.name.is_some()
                || line.src_object_group.is_some()
                || line.dst_object_group.is_some()
                || line.service_object_group.is_some()
                || line.src_ports.len() > 1
                || line.dst_ports.len() > 1
                || line.dscps.len() > 1
                || line.interface_match.is_some()
            {
                has_cold = true;
            }
        }

        let cold_meta: Box<[AclLineMeta]> = if has_cold {
            acl.lines
                .iter()
                .map(|line| AclLineMeta {
                    name: line.name.as_deref().map(Into::into),
                    sequence: line.sequence,
                    src_object_group: line.src_object_group.as_deref().map(Into::into),
                    dst_object_group: line.dst_object_group.as_deref().map(Into::into),
                    service_object_group: line.service_object_group.as_deref().map(Into::into),
                    extra_src_ports: if line.src_ports.len() > 1 {
                        line.src_ports[1..].into()
                    } else {
                        Box::default()
                    },
                    extra_dst_ports: if line.dst_ports.len() > 1 {
                        line.dst_ports[1..].into()
                    } else {
                        Box::default()
                    },
                    extra_dscps: if line.dscps.len() > 1 {
                        line.dscps[1..].into()
                    } else {
                        Box::default()
                    },
                    interface_match: line.interface_match.clone(),
                })
                .collect::<Vec<_>>()
                .into_boxed_slice()
        } else {
            Box::default()
        };

        let hot_lines = hot_lines.into_boxed_slice();
        let content_hash = hash_ipv4_acl(&name, &hot_lines, &cold_meta);
        Self {
            name,
            content_hash,
            hot_lines,
            cold_meta,
        }
    }

    /// Reconstructs an exact [`IpAccessList`] from this canonical ACL.
    pub fn to_ip_access_list(&self) -> IpAccessList {
        let mut lines = Vec::with_capacity(self.hot_lines.len());
        for (idx, &hot) in self.hot_lines.iter().enumerate() {
            let meta = self.cold_meta.get(idx);
            let mut src_ports = Vec::new();
            if let Some(first) = hot.first_src_port() {
                src_ports.push(first);
            }
            if let Some(m) = meta {
                src_ports.extend_from_slice(&m.extra_src_ports);
            }
            let mut dst_ports = Vec::new();
            if let Some(first) = hot.first_dst_port() {
                dst_ports.push(first);
            }
            if let Some(m) = meta {
                dst_ports.extend_from_slice(&m.extra_dst_ports);
            }
            let mut dscps = Vec::new();
            if let Some(first) = hot.first_dscp() {
                dscps.push(first);
            }
            if let Some(m) = meta {
                dscps.extend_from_slice(&m.extra_dscps);
            }
            lines.push(AclLine {
                name: meta.and_then(|m| m.name.as_deref().map(ToOwned::to_owned)),
                sequence: hot.sequence().or_else(|| meta.and_then(|m| m.sequence)),
                action: hot.action(),
                protocol: hot.protocol(),
                src_prefix: hot.src_prefix(),
                dst_prefix: hot.dst_prefix(),
                src_ports,
                dst_ports,
                tcp_flags: hot.tcp_flags(),
                icmp_type: hot.icmp_type(),
                icmp_code: hot.icmp_code(),
                log: hot.log(),
                src_object_group: meta
                    .and_then(|m| m.src_object_group.as_deref().map(ToOwned::to_owned)),
                dst_object_group: meta
                    .and_then(|m| m.dst_object_group.as_deref().map(ToOwned::to_owned)),
                service_object_group: meta
                    .and_then(|m| m.service_object_group.as_deref().map(ToOwned::to_owned)),
                dscps,
                ttl: hot.ttl(),
                tracked: hot.tracked(),
                interface_match: meta.and_then(|m| m.interface_match.clone()),
            });
        }
        IpAccessList {
            name: self.name.to_string(),
            lines,
        }
    }

    /// Returns the number of ACL lines.
    pub const fn len(&self) -> usize {
        self.hot_lines.len()
    }

    /// Returns `true` if this ACL has zero lines.
    pub const fn is_empty(&self) -> bool {
        self.hot_lines.is_empty()
    }

    /// Returns the estimated total memory footprint of this canonical ACL in bytes.
    pub fn heap_bytes(&self) -> usize {
        size_of::<Self>()
            + self.name.len()
            + self.hot_lines.len() * size_of::<PackedIpv4AclLine>()
            + self
                .cold_meta
                .iter()
                .map(AclLineMeta::total_bytes)
                .sum::<usize>()
    }

    /// Builds an 8-wide Structure-of-Arrays (`SoA`) SIMD batch matcher over this
    /// canonical IPv4 ACL's 5-tuple fields.
    pub fn to_soa_matcher(&self) -> SoaIpv4AclMatcher {
        SoaIpv4AclMatcher::from_canonical(self)
    }
}

/// 8-wide Structure-of-Arrays (`SoA`) SIMD batch evaluator for an IPv4 ACL.
///
/// Packs source/destination IPv4 networks & masks, protocol bytes, and inline
/// L4 port ranges into contiguous parallel arrays so
/// [`hier_config_simd::first_matching_ipv4_rule_simd`] evaluates 8 rules per
/// SIMD iteration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SoaIpv4AclMatcher {
    src_nets: Box<[u32]>,
    src_masks: Box<[u32]>,
    dst_nets: Box<[u32]>,
    dst_masks: Box<[u32]>,
    protos: Box<[u8]>,
    src_port_lo: Box<[u16]>,
    src_port_hi: Box<[u16]>,
    dst_port_lo: Box<[u16]>,
    dst_port_hi: Box<[u16]>,
    actions: Box<[AclAction]>,
    line_names: Box<[Option<Box<str>>]>,
    pure_five_tuple: bool,
}

impl SoaIpv4AclMatcher {
    /// Compiles a [`CanonicalIpv4Acl`] into a [`SoaIpv4AclMatcher`].
    pub fn from_canonical(acl: &CanonicalIpv4Acl) -> Self {
        let n = acl.hot_lines.len();
        let mut src_nets = Vec::with_capacity(n);
        let mut src_masks = Vec::with_capacity(n);
        let mut dst_nets = Vec::with_capacity(n);
        let mut dst_masks = Vec::with_capacity(n);
        let mut protos = Vec::with_capacity(n);
        let mut src_port_lo = Vec::with_capacity(n);
        let mut src_port_hi = Vec::with_capacity(n);
        let mut dst_port_lo = Vec::with_capacity(n);
        let mut dst_port_hi = Vec::with_capacity(n);
        let mut actions = Vec::with_capacity(n);
        let mut pure_five_tuple = true;

        for (idx, &hot) in acl.hot_lines.iter().enumerate() {
            let (sn, sm) = match hot.src_prefix() {
                Some(p) => (p.network().to_bits(), p.mask_bits()),
                None => (0, 0),
            };
            let (dn, dm) = match hot.dst_prefix() {
                Some(p) => (p.network().to_bits(), p.mask_bits()),
                None => (0, 0),
            };
            let proto = match hot.protocol().to_number() {
                Some(0) => {
                    pure_five_tuple = false;
                    0
                }
                Some(num) => num,
                None => 0,
            };
            let (sp_lo, sp_hi) = match hot.first_src_port() {
                Some(r) => (r.start(), r.end()),
                None => (0, u16::MAX),
            };
            let (dp_lo, dp_hi) = match hot.first_dst_port() {
                Some(r) => (r.start(), r.end()),
                None => (0, u16::MAX),
            };
            if hot.tcp_flags().is_some()
                || hot.icmp_type().is_some()
                || hot.icmp_code().is_some()
                || hot.tracked()
                || hot.first_dscp().is_some()
                || hot.ttl().is_some()
            {
                pure_five_tuple = false;
            }
            if let Some(meta) = acl.cold_meta.get(idx)
                && (meta.src_object_group.is_some()
                    || meta.dst_object_group.is_some()
                    || meta.service_object_group.is_some()
                    || !meta.extra_src_ports.is_empty()
                    || !meta.extra_dst_ports.is_empty()
                    || !meta.extra_dscps.is_empty()
                    || meta.interface_match.is_some())
            {
                pure_five_tuple = false;
            }

            src_nets.push(sn);
            src_masks.push(sm);
            dst_nets.push(dn);
            dst_masks.push(dm);
            protos.push(proto);
            src_port_lo.push(sp_lo);
            src_port_hi.push(sp_hi);
            dst_port_lo.push(dp_lo);
            dst_port_hi.push(dp_hi);
            actions.push(hot.action());
        }

        let has_names = acl.cold_meta.iter().any(|m| m.name.is_some());
        let line_names = if has_names {
            acl.cold_meta
                .iter()
                .map(|m| m.name.clone())
                .collect::<Vec<_>>()
                .into_boxed_slice()
        } else {
            Box::default()
        };

        Self {
            src_nets: src_nets.into_boxed_slice(),
            src_masks: src_masks.into_boxed_slice(),
            dst_nets: dst_nets.into_boxed_slice(),
            dst_masks: dst_masks.into_boxed_slice(),
            protos: protos.into_boxed_slice(),
            src_port_lo: src_port_lo.into_boxed_slice(),
            src_port_hi: src_port_hi.into_boxed_slice(),
            dst_port_lo: dst_port_lo.into_boxed_slice(),
            dst_port_hi: dst_port_hi.into_boxed_slice(),
            actions: actions.into_boxed_slice(),
            line_names,
            pure_five_tuple,
        }
    }

    /// Compiles an [`IpAccessList`] directly into a [`SoaIpv4AclMatcher`].
    pub fn from_ip_access_list(acl: &IpAccessList) -> Self {
        Self::from_canonical(&CanonicalIpv4Acl::from_ip_access_list(acl))
    }

    /// Returns the number of compiled ACL rules.
    pub const fn len(&self) -> usize {
        self.actions.len()
    }

    /// Returns `true` if this matcher contains zero rules.
    pub const fn is_empty(&self) -> bool {
        self.actions.is_empty()
    }

    /// Returns `true` if every rule in this ACL is completely captured by the
    /// 5-tuple `SoA` arrays (no TCP flags, ICMP type/code, extra port ranges,
    /// object-group references, or exact IP protocol `0`).
    pub const fn is_pure_five_tuple(&self) -> bool {
        self.pure_five_tuple
    }

    /// Evaluates a concrete IPv4 5-tuple against all rules using 8-wide SIMD
    /// and returns `(line_index, action)` for the first matching rule.
    pub fn first_match(
        &self,
        src_ip: u32,
        dst_ip: u32,
        proto: u8,
        src_port: u16,
        dst_port: u16,
    ) -> Option<(usize, AclAction)> {
        let idx = hier_config_simd::first_matching_ipv4_rule_simd(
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
            src_port,
            dst_port,
        )?;
        Some((idx, self.actions[idx]))
    }

    /// Returns the optional term/line name at `index`.
    pub fn line_name(&self, index: usize) -> Option<&str> {
        self.line_names.get(index).and_then(|n| n.as_deref())
    }
}

/// Self-contained, content-addressed canonical IPv6 access control list.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CanonicalIpv6Acl {
    /// ACL or filter name.
    pub name: Box<str>,
    /// Deterministic 128-bit content hash over name, hot lines, and cold metadata.
    pub content_hash: u128,
    /// Compact hot match fields (`<= 56 B/line`).
    pub hot_lines: Box<[PackedIpv6AclLine]>,
    /// Cold per-line metadata (`1:1` with `hot_lines`, or empty when no line
    /// carries names or multi-range ports).
    pub cold_meta: Box<[AclLineMeta]>,
}

impl CanonicalIpv6Acl {
    /// Converts an [`Ipv6AccessList`] into a lossless [`CanonicalIpv6Acl`].
    pub fn from_ipv6_access_list(acl: &Ipv6AccessList) -> Self {
        let name: Box<str> = acl.name.as_str().into();
        let mut hot_lines = Vec::with_capacity(acl.lines.len());
        let mut has_cold = false;
        for line in &acl.lines {
            hot_lines.push(PackedIpv6AclLine::from_ipv6_acl_line(line));
            if line.name.is_some()
                || line.src_object_group.is_some()
                || line.dst_object_group.is_some()
                || line.service_object_group.is_some()
                || line.src_ports.len() > 1
                || line.dst_ports.len() > 1
                || line.dscps.len() > 1
                || line.interface_match.is_some()
            {
                has_cold = true;
            }
        }

        let cold_meta: Box<[AclLineMeta]> = if has_cold {
            acl.lines
                .iter()
                .map(|line| AclLineMeta {
                    name: line.name.as_deref().map(Into::into),
                    sequence: line.sequence,
                    src_object_group: line.src_object_group.as_deref().map(Into::into),
                    dst_object_group: line.dst_object_group.as_deref().map(Into::into),
                    service_object_group: line.service_object_group.as_deref().map(Into::into),
                    extra_src_ports: if line.src_ports.len() > 1 {
                        line.src_ports[1..].into()
                    } else {
                        Box::default()
                    },
                    extra_dst_ports: if line.dst_ports.len() > 1 {
                        line.dst_ports[1..].into()
                    } else {
                        Box::default()
                    },
                    extra_dscps: if line.dscps.len() > 1 {
                        line.dscps[1..].into()
                    } else {
                        Box::default()
                    },
                    interface_match: line.interface_match.clone(),
                })
                .collect::<Vec<_>>()
                .into_boxed_slice()
        } else {
            Box::default()
        };

        let hot_lines = hot_lines.into_boxed_slice();
        let content_hash = hash_ipv6_acl(&name, &hot_lines, &cold_meta);
        Self {
            name,
            content_hash,
            hot_lines,
            cold_meta,
        }
    }

    /// Reconstructs an exact [`Ipv6AccessList`] from this canonical ACL.
    pub fn to_ipv6_access_list(&self) -> Ipv6AccessList {
        let mut lines = Vec::with_capacity(self.hot_lines.len());
        for (idx, &hot) in self.hot_lines.iter().enumerate() {
            let meta = self.cold_meta.get(idx);
            let mut src_ports = Vec::new();
            if let Some(first) = hot.first_src_port() {
                src_ports.push(first);
            }
            if let Some(m) = meta {
                src_ports.extend_from_slice(&m.extra_src_ports);
            }
            let mut dst_ports = Vec::new();
            if let Some(first) = hot.first_dst_port() {
                dst_ports.push(first);
            }
            if let Some(m) = meta {
                dst_ports.extend_from_slice(&m.extra_dst_ports);
            }
            let mut dscps = Vec::new();
            if let Some(first) = hot.first_dscp() {
                dscps.push(first);
            }
            if let Some(m) = meta {
                dscps.extend_from_slice(&m.extra_dscps);
            }
            lines.push(Ipv6AclLine {
                name: meta.and_then(|m| m.name.as_deref().map(ToOwned::to_owned)),
                sequence: hot.sequence().or_else(|| meta.and_then(|m| m.sequence)),
                action: hot.action(),
                protocol: hot.protocol(),
                src_prefix: hot.src_prefix(),
                dst_prefix: hot.dst_prefix(),
                src_ports,
                dst_ports,
                tcp_flags: hot.tcp_flags(),
                icmp_type: hot.icmp_type(),
                icmp_code: hot.icmp_code(),
                log: hot.log(),
                src_object_group: meta
                    .and_then(|m| m.src_object_group.as_deref().map(ToOwned::to_owned)),
                dst_object_group: meta
                    .and_then(|m| m.dst_object_group.as_deref().map(ToOwned::to_owned)),
                service_object_group: meta
                    .and_then(|m| m.service_object_group.as_deref().map(ToOwned::to_owned)),
                dscps,
                ttl: hot.ttl(),
                tracked: hot.tracked(),
                interface_match: meta.and_then(|m| m.interface_match.clone()),
            });
        }
        Ipv6AccessList {
            name: self.name.to_string(),
            lines,
        }
    }

    /// Returns the number of ACL lines.
    pub const fn len(&self) -> usize {
        self.hot_lines.len()
    }

    /// Returns `true` if this ACL has zero lines.
    pub const fn is_empty(&self) -> bool {
        self.hot_lines.is_empty()
    }

    /// Returns the estimated total memory footprint of this canonical ACL in bytes.
    pub fn heap_bytes(&self) -> usize {
        size_of::<Self>()
            + self.name.len()
            + self.hot_lines.len() * size_of::<PackedIpv6AclLine>()
            + self
                .cold_meta
                .iter()
                .map(AclLineMeta::total_bytes)
                .sum::<usize>()
    }
}

/// Content-addressed interning store for deduplicating identical IPv4 and IPv6
/// ACL templates across a fleet of devices.
#[derive(Debug, Clone, Default)]
pub struct AclStore {
    ipv4_by_hash: BTreeMap<u128, Vec<Arc<CanonicalIpv4Acl>>>,
    ipv6_by_hash: BTreeMap<u128, Vec<Arc<CanonicalIpv6Acl>>>,
    ptr_alias_v4: BTreeMap<usize, (Weak<CanonicalIpv4Acl>, Arc<CanonicalIpv4Acl>)>,
    ptr_alias_v6: BTreeMap<usize, (Weak<CanonicalIpv6Acl>, Arc<CanonicalIpv6Acl>)>,
    unique_v4: usize,
    unique_v6: usize,
    total_bytes: usize,
}

impl AclStore {
    /// Creates an empty [`AclStore`].
    pub const fn new() -> Self {
        Self {
            ipv4_by_hash: BTreeMap::new(),
            ipv6_by_hash: BTreeMap::new(),
            ptr_alias_v4: BTreeMap::new(),
            ptr_alias_v6: BTreeMap::new(),
            unique_v4: 0,
            unique_v6: 0,
            total_bytes: 0,
        }
    }

    /// Interns an [`IpAccessList`], returning a shared [`Arc<CanonicalIpv4Acl>`].
    pub fn intern_ipv4(&mut self, acl: &IpAccessList) -> Arc<CanonicalIpv4Acl> {
        let candidate = CanonicalIpv4Acl::from_ip_access_list(acl);
        self.intern_canonical_ipv4(candidate)
    }

    /// Interns an already-constructed [`CanonicalIpv4Acl`].
    pub fn intern_canonical_ipv4(&mut self, candidate: CanonicalIpv4Acl) -> Arc<CanonicalIpv4Acl> {
        let hash = candidate.content_hash;
        let bucket = self.ipv4_by_hash.entry(hash).or_default();
        for existing in bucket.iter() {
            if existing.as_ref() == &candidate {
                return Arc::clone(existing);
            }
        }
        self.total_bytes += candidate.heap_bytes();
        self.unique_v4 += 1;
        let arc = Arc::new(candidate);
        bucket.push(Arc::clone(&arc));
        arc
    }

    /// Interns a shared [`Arc<CanonicalIpv4Acl>`] without re-packing or re-hashing,
    /// fast-pathing identical pointer identity and previously aliased `Arc`s in `O(1)`.
    pub fn intern_arc_ipv4(&mut self, candidate: &Arc<CanonicalIpv4Acl>) -> Arc<CanonicalIpv4Acl> {
        let ptr_key = Arc::as_ptr(candidate) as usize;
        if let Some((weak, canonical)) = self.ptr_alias_v4.get(&ptr_key)
            && weak.strong_count() > 0
            && std::ptr::eq(weak.as_ptr(), Arc::as_ptr(candidate))
        {
            return Arc::clone(canonical);
        }
        let bucket = self.ipv4_by_hash.entry(candidate.content_hash).or_default();
        for existing in bucket.iter() {
            if Arc::ptr_eq(existing, candidate) {
                return Arc::clone(existing);
            }
            if existing.as_ref() == candidate.as_ref() {
                let res = Arc::clone(existing);
                self.ptr_alias_v4
                    .insert(ptr_key, (Arc::downgrade(candidate), Arc::clone(&res)));
                return res;
            }
        }
        self.total_bytes += candidate.heap_bytes();
        self.unique_v4 += 1;
        let arc = Arc::clone(candidate);
        bucket.push(Arc::clone(&arc));
        arc
    }

    /// Interns an [`Ipv6AccessList`], returning a shared [`Arc<CanonicalIpv6Acl>`].
    pub fn intern_ipv6(&mut self, acl: &Ipv6AccessList) -> Arc<CanonicalIpv6Acl> {
        let candidate = CanonicalIpv6Acl::from_ipv6_access_list(acl);
        self.intern_canonical_ipv6(candidate)
    }

    /// Interns an already-constructed [`CanonicalIpv6Acl`].
    pub fn intern_canonical_ipv6(&mut self, candidate: CanonicalIpv6Acl) -> Arc<CanonicalIpv6Acl> {
        let hash = candidate.content_hash;
        let bucket = self.ipv6_by_hash.entry(hash).or_default();
        for existing in bucket.iter() {
            if existing.as_ref() == &candidate {
                return Arc::clone(existing);
            }
        }
        self.total_bytes += candidate.heap_bytes();
        self.unique_v6 += 1;
        let arc = Arc::new(candidate);
        bucket.push(Arc::clone(&arc));
        arc
    }

    /// Interns a shared [`Arc<CanonicalIpv6Acl>`] without re-packing or re-hashing,
    /// fast-pathing identical pointer identity and previously aliased `Arc`s in `O(1)`.
    pub fn intern_arc_ipv6(&mut self, candidate: &Arc<CanonicalIpv6Acl>) -> Arc<CanonicalIpv6Acl> {
        let ptr_key = Arc::as_ptr(candidate) as usize;
        if let Some((weak, canonical)) = self.ptr_alias_v6.get(&ptr_key)
            && weak.strong_count() > 0
            && std::ptr::eq(weak.as_ptr(), Arc::as_ptr(candidate))
        {
            return Arc::clone(canonical);
        }
        let bucket = self.ipv6_by_hash.entry(candidate.content_hash).or_default();
        for existing in bucket.iter() {
            if Arc::ptr_eq(existing, candidate) {
                return Arc::clone(existing);
            }
            if existing.as_ref() == candidate.as_ref() {
                let res = Arc::clone(existing);
                self.ptr_alias_v6
                    .insert(ptr_key, (Arc::downgrade(candidate), Arc::clone(&res)));
                return res;
            }
        }
        self.total_bytes += candidate.heap_bytes();
        self.unique_v6 += 1;
        let arc = Arc::clone(candidate);
        bucket.push(Arc::clone(&arc));
        arc
    }

    /// Returns the number of unique interned IPv4 ACLs.
    pub const fn unique_ipv4_count(&self) -> usize {
        self.unique_v4
    }

    /// Returns the number of unique interned IPv6 ACLs.
    pub const fn unique_ipv6_count(&self) -> usize {
        self.unique_v6
    }

    /// Returns the total number of unique interned IPv4 + IPv6 ACLs.
    pub const fn unique_count(&self) -> usize {
        self.unique_v4 + self.unique_v6
    }

    /// Returns the total number of unique ACL lines across all interned ACLs.
    pub fn unique_line_count(&self) -> usize {
        let v4: usize = self
            .ipv4_by_hash
            .values()
            .flat_map(|bucket| bucket.iter())
            .map(|acl| acl.len())
            .sum();
        let v6: usize = self
            .ipv6_by_hash
            .values()
            .flat_map(|bucket| bucket.iter())
            .map(|acl| acl.len())
            .sum();
        v4 + v6
    }

    /// Returns the total in-memory bytes occupied by unique interned ACLs.
    pub const fn total_interned_bytes(&self) -> usize {
        self.total_bytes
    }
}

struct Fnv1a128 {
    h0: u64,
    h1: u64,
}

impl Fnv1a128 {
    const K0: u64 = 0x517c_c1b7_2722_0a95;
    const K1: u64 = 0x9e37_79b9_7f4a_7c15;

    const fn new() -> Self {
        Self {
            h0: 0xcbf2_9ce4_8422_2325,
            h1: 0x6c62_272e_07bb_0142,
        }
    }

    #[inline]
    const fn mix_u64(&mut self, v: u64) {
        self.h0 = (self.h0.rotate_left(5) ^ v).wrapping_mul(Self::K0);
        self.h1 = (self.h1.rotate_left(7) ^ v.swap_bytes()).wrapping_mul(Self::K1);
    }

    fn write_bytes(&mut self, bytes: &[u8]) {
        let (chunks, rem) = bytes.as_chunks::<8>();
        for &chunk in chunks {
            self.mix_u64(u64::from_le_bytes(chunk));
        }
        if !rem.is_empty() {
            let mut tail = [0u8; 8];
            tail[..rem.len()].copy_from_slice(rem);
            self.mix_u64(u64::from_le_bytes(tail) ^ (rem.len() as u64).rotate_left(56));
        }
    }

    #[inline]
    const fn write_u32(&mut self, v: u32) {
        self.mix_u64(v as u64);
    }

    #[inline]
    const fn write_usize(&mut self, v: usize) {
        self.mix_u64(v as u64);
    }

    fn write_str(&mut self, s: &str) {
        self.write_usize(s.len());
        self.write_bytes(s.as_bytes());
    }

    fn write_opt_str(&mut self, s: Option<&str>) {
        match s {
            Some(text) => {
                self.mix_u64(1);
                self.write_str(text);
            }
            None => self.mix_u64(0),
        }
    }

    const fn write_opt_u32(&mut self, v: Option<u32>) {
        match v {
            Some(n) => {
                self.mix_u64(1);
                self.write_u32(n);
            }
            None => self.mix_u64(0),
        }
    }

    fn write_port_slice(&mut self, ports: &[PortRange]) {
        self.write_usize(ports.len());
        for &r in ports {
            self.mix_u64((u64::from(r.start()) << 16) | u64::from(r.end()));
        }
    }

    const fn finish(self) -> u128 {
        ((self.h1 as u128) << 64) | (self.h0 as u128)
    }
}

fn hash_ipv4_acl(name: &str, hot: &[PackedIpv4AclLine], cold: &[AclLineMeta]) -> u128 {
    let mut hasher = Fnv1a128::new();
    hasher.write_bytes(&[4]);
    hasher.write_str(name);
    hasher.write_usize(hot.len());
    for &line in hot {
        line.feed_hash(&mut hasher);
    }
    hasher.write_usize(cold.len());
    for meta in cold {
        meta.feed_hash(&mut hasher);
    }
    hasher.finish()
}

fn hash_ipv6_acl(name: &str, hot: &[PackedIpv6AclLine], cold: &[AclLineMeta]) -> u128 {
    let mut hasher = Fnv1a128::new();
    hasher.write_bytes(&[6]);
    hasher.write_str(name);
    hasher.write_usize(hot.len());
    for &line in hot {
        line.feed_hash(&mut hasher);
    }
    hasher.write_usize(cold.len());
    for meta in cold {
        meta.feed_hash(&mut hasher);
    }
    hasher.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packed_acl_line_sizes_and_wave3_fields_roundtrip() {
        assert_eq!(size_of::<PackedIpv4AclLine>(), 32);
        assert_eq!(size_of::<PackedIpv6AclLine>(), 56);

        let hot_only = IpAccessList {
            name: "HOT".to_string(),
            lines: vec![AclLine {
                sequence: Some(10),
                protocol: IpProtocol::Tcp,
                dscps: vec![46],
                ttl: Some(TtlMatch::neq(1)),
                tracked: true,
                ..AclLine::new(AclAction::Permit)
            }],
        };
        let canon = CanonicalIpv4Acl::from_ip_access_list(&hot_only);
        assert!(
            canon.cold_meta.is_empty(),
            "single DSCP + TTL + tracked must fit inline without cold_meta"
        );
        assert!(!canon.to_soa_matcher().is_pure_five_tuple());
        assert_eq!(canon.to_ip_access_list(), hot_only);

        let multi_cold = IpAccessList {
            name: "COLD".to_string(),
            lines: vec![AclLine {
                name: Some("T1".to_string()),
                dscps: vec![10, 18, 46],
                interface_match: Some(
                    FilterInterfaceMatch::new()
                        .with_interface("ge-0/0/*")
                        .with_group_token("EDGE"),
                ),
                ..AclLine::new(AclAction::Permit)
            }],
        };
        let canon_cold = CanonicalIpv4Acl::from_ip_access_list(&multi_cold);
        assert_eq!(canon_cold.to_ip_access_list(), multi_cold);
    }
}
