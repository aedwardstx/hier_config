//! Multi-way Field / Interval Decision Diagram (FDD) engine for network packet
//! header spaces.
//!
//! Instead of bit-blasting IPv4/IPv6 prefixes and L4 port ranges across 321 binary
//! decision levels, an FDD has at most **8 ordered field levels**:
//!
//! 1. [`FddField::IpVersion`] (`0..=1`: `0 = IPv4`, `1 = IPv6`)
//! 2. [`FddField::DstIp`] (`0..=u128::MAX`; IPv4 occupies `0..=u32::MAX`)
//! 3. [`FddField::IpProtocol`] (`0..=255`)
//! 4. [`FddField::DstPort`] (`0..=65535`)
//! 5. [`FddField::SrcIp`] (`0..=u128::MAX`; IPv4 occupies `0..=u32::MAX`)
//! 6. [`FddField::SrcPort`] (`0..=65535`)
//! 7. [`FddField::IcmpTypeCode`] (`0..=65535`, `(type << 8) | code`)
//! 8. [`FddField::TcpFlags`] (`0..=255`)
//!
//! Each internal node partitions its field's domain into sorted, contiguous,
//! maximal disjoint `[lo..=hi]` intervals mapped to child [`FddId`]s and is
//! hash-consed into a canonical unique table (`a == b` in `O(1)`).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use hier_config_ir::{
    AclAction, AclLine, IpAccessList, IpProtocol, Ipv4Prefix as IrIpv4Prefix, Ipv6AccessList,
    Ipv6AclLine, Ipv6Prefix as IrIpv6Prefix, NeutralConfig, PortRange as IrPortRange,
    ServiceObjectEntry, TcpFlags as IrTcpFlags,
};
use rustc_hash::{FxHashMap, FxHashSet};

use crate::header_space::{Flow, TcpFlags};

/// Ordered packet header field levels in an [`FddArena`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum FddField {
    /// Address family (`0 = IPv4`, `1 = IPv6`).
    IpVersion = 0,
    /// Destination IP address (`0..=u32::MAX` for IPv4, `0..=u128::MAX` for IPv6).
    DstIp = 1,
    /// 8-bit IP protocol number (`0..=255`).
    IpProtocol = 2,
    /// 16-bit L4 destination port (`0..=65535`).
    DstPort = 3,
    /// Source IP address (`0..=u32::MAX` for IPv4, `0..=u128::MAX` for IPv6).
    SrcIp = 4,
    /// 16-bit L4 source port (`0..=65535`).
    SrcPort = 5,
    /// Packed 16-bit ICMP `(type << 8) | code` (`0..=65535`).
    IcmpTypeCode = 6,
    /// 8-bit TCP flags byte (`0..=255`).
    TcpFlags = 7,
}

impl FddField {
    /// Inclusive upper bound of this field's domain.
    pub const fn max_val(self) -> u128 {
        match self {
            Self::IpVersion => 1,
            Self::DstIp | Self::SrcIp => u128::MAX,
            Self::IpProtocol | Self::TcpFlags => u8::MAX as u128,
            Self::DstPort | Self::SrcPort | Self::IcmpTypeCode => u16::MAX as u128,
        }
    }

    fn extract(self, flow: Flow) -> u128 {
        match self {
            Self::IpVersion => u128::from(flow.src_ip.is_ipv6()),
            Self::DstIp => ip_to_u128(flow.dst_ip),
            Self::IpProtocol => u128::from(flow.ip_protocol),
            Self::DstPort => u128::from(flow.dst_port),
            Self::SrcIp => ip_to_u128(flow.src_ip),
            Self::SrcPort => u128::from(flow.src_port),
            Self::IcmpTypeCode => {
                u128::from((u16::from(flow.icmp_type) << 8) | u16::from(flow.icmp_code))
            }
            Self::TcpFlags => u128::from(flow.tcp_flags.bits()),
        }
    }
}

const fn ip_to_u128(ip: IpAddr) -> u128 {
    match ip {
        IpAddr::V4(v4) => v4.to_bits() as u128,
        IpAddr::V6(v6) => v6.to_bits(),
    }
}

/// Compact 32-bit canonical handle in an [`FddArena`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FddId(u32);

impl FddId {
    /// Empty packet set (`false`).
    pub const FALSE: Self = Self(0);
    /// Universal packet set (`true`).
    pub const TRUE: Self = Self(1);

    /// Returns `true` if this handle is [`FddId::FALSE`].
    pub const fn is_false(self) -> bool {
        self.0 == 0
    }

    /// Returns `true` if this handle is [`FddId::TRUE`].
    pub const fn is_true(self) -> bool {
        self.0 == 1
    }

    /// Returns `true` if this handle is a terminal (`FALSE` or `TRUE`).
    pub const fn is_terminal(self) -> bool {
        self.0 < 2
    }

    const fn index(self) -> usize {
        self.0 as usize
    }
}

/// Single inclusive interval edge `[lo..=hi] -> child` inside an `FddNode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct IntervalEdge {
    /// Inclusive lower bound.
    pub lo: u128,
    /// Inclusive upper bound.
    pub hi: u128,
    /// Target child FDD handle.
    pub child: FddId,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct FddNode {
    field: FddField,
    edges: Vec<IntervalEdge>,
}

/// Compiled IPv4/IPv6 ACL represented as canonical [`FddId`] handles.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledFddAcl {
    /// Union of all packets permitted by the ACL.
    pub permit: FddId,
    /// Union of all packets explicitly or implicitly denied by the ACL.
    pub deny: FddId,
    /// Per-line effective (unshadowed) packet sets.
    pub effective_lines: Vec<FddId>,
}

/// Canonical arena-allocated Field / Interval Decision Diagram manager.
#[derive(Debug, Clone)]
pub struct FddArena {
    nodes: Vec<FddNode>,
    unique: FxHashMap<FddNode, FddId>,
    not_cache: FxHashMap<FddId, FddId>,
    and_cache: FxHashMap<(FddId, FddId), FddId>,
    or_cache: FxHashMap<(FddId, FddId), FddId>,
}

impl Default for FddArena {
    fn default() -> Self {
        Self::new()
    }
}

impl FddArena {
    /// Creates a new empty [`FddArena`] initialized with `FALSE` and `TRUE` terminals.
    pub fn new() -> Self {
        let sentinel = FddNode {
            field: FddField::TcpFlags,
            edges: Vec::new(),
        };
        Self {
            nodes: vec![sentinel.clone(), sentinel],
            unique: FxHashMap::default(),
            not_cache: FxHashMap::default(),
            and_cache: FxHashMap::default(),
            or_cache: FxHashMap::default(),
        }
    }

    /// Returns the number of allocated non-terminal FDD nodes.
    pub const fn node_count(&self) -> usize {
        self.nodes.len().saturating_sub(2)
    }

    /// Encodes a single inclusive interval `field in [lo..=hi]` as an [`FddId`].
    pub fn encode_interval(&mut self, field: FddField, lo: u128, hi: u128) -> FddId {
        let max_v = field.max_val();
        if lo > hi || lo > max_v {
            return FddId::FALSE;
        }
        let clamped_hi = hi.min(max_v);
        if lo == 0 && clamped_hi == max_v {
            return FddId::TRUE;
        }
        let mut edges = Vec::with_capacity(3);
        if lo > 0 {
            edges.push(IntervalEdge {
                lo: 0,
                hi: lo - 1,
                child: FddId::FALSE,
            });
        }
        edges.push(IntervalEdge {
            lo,
            hi: clamped_hi,
            child: FddId::TRUE,
        });
        if clamped_hi < max_v {
            edges.push(IntervalEdge {
                lo: clamped_hi + 1,
                hi: max_v,
                child: FddId::FALSE,
            });
        }
        self.mk(field, edges)
    }

    /// Encodes `ip_version == IPv4` (including `dst_ip, src_ip <= u32::MAX`).
    pub fn encode_ipv4_only(&mut self) -> FddId {
        let ver = self.encode_interval(FddField::IpVersion, 0, 0);
        let dst = self.encode_interval(FddField::DstIp, 0, u128::from(u32::MAX));
        let src = self.encode_interval(FddField::SrcIp, 0, u128::from(u32::MAX));
        let vd = self.and(ver, dst);
        self.and(vd, src)
    }

    /// Encodes `ip_version == IPv6`.
    pub fn encode_ipv6_only(&mut self) -> FddId {
        self.encode_interval(FddField::IpVersion, 1, 1)
    }

    /// Encodes an IPv4 CIDR prefix on `field` (`DstIp` or `SrcIp`).
    pub fn encode_ipv4_prefix(&mut self, field: FddField, prefix: IrIpv4Prefix) -> FddId {
        let (lo, hi) = ipv4_prefix_bounds(prefix);
        self.encode_interval(field, u128::from(lo), u128::from(hi))
    }

    /// Encodes a union of IPv4 CIDR prefixes on `field` (`DstIp` or `SrcIp`) in
    /// a single `O(N log N)` sorted interval sweep without iterative node merging.
    pub fn encode_ipv4_prefix_set(&mut self, field: FddField, prefixes: &[IrIpv4Prefix]) -> FddId {
        if prefixes.is_empty() {
            return FddId::FALSE;
        }
        let max_v = field.max_val();
        let mut intervals: Vec<(u128, u128)> = prefixes
            .iter()
            .map(|&p| {
                let (lo, hi) = ipv4_prefix_bounds(p);
                (u128::from(lo), u128::from(hi).min(max_v))
            })
            .collect();
        intervals.sort_unstable();

        let mut merged: Vec<(u128, u128)> = Vec::with_capacity(intervals.len());
        for (lo, hi) in intervals {
            if let Some(last) = merged.last_mut()
                && lo <= last.1.saturating_add(1)
            {
                if hi > last.1 {
                    last.1 = hi;
                }
                continue;
            }
            merged.push((lo, hi));
        }

        let mut edges = Vec::with_capacity(merged.len() * 2 + 1);
        let mut cursor = 0u128;
        for (lo, hi) in merged {
            if lo > cursor {
                edges.push(IntervalEdge {
                    lo: cursor,
                    hi: lo - 1,
                    child: FddId::FALSE,
                });
            }
            edges.push(IntervalEdge {
                lo,
                hi,
                child: FddId::TRUE,
            });
            if hi == max_v {
                cursor = max_v;
                break;
            }
            cursor = hi + 1;
        }
        if let Some(last) = edges.last()
            && last.hi < max_v
        {
            edges.push(IntervalEdge {
                lo: cursor,
                hi: max_v,
                child: FddId::FALSE,
            });
        }
        self.mk(field, edges)
    }

    /// Encodes an IPv6 CIDR prefix on `field` (`DstIp` or `SrcIp`).
    pub fn encode_ipv6_prefix(&mut self, field: FddField, prefix: IrIpv6Prefix) -> FddId {
        let (lo, hi) = ipv6_prefix_bounds(prefix);
        self.encode_interval(field, lo, hi)
    }

    /// Encodes a union of port ranges on `field` (`DstPort` or `SrcPort`).
    pub fn encode_port_ranges(&mut self, field: FddField, ranges: &[IrPortRange]) -> FddId {
        if ranges.is_empty() {
            return FddId::TRUE;
        }
        let mut sorted: Vec<(u16, u16)> = ranges.iter().map(|r| (r.start(), r.end())).collect();
        sorted.sort_unstable();
        let mut acc = FddId::FALSE;
        for (start, end) in sorted {
            let r = self.encode_interval(field, u128::from(start), u128::from(end));
            acc = self.or(acc, r);
        }
        acc
    }

    /// Encodes TCP flags `(value, mask)` where `(flags & mask) == (value & mask)`.
    #[allow(clippy::cast_possible_truncation)]
    pub fn encode_tcp_flags_mask(&mut self, flags: IrTcpFlags) -> FddId {
        if flags.mask == 0 {
            return FddId::TRUE;
        }
        let target = flags.value & flags.mask;
        let mut edges = Vec::new();
        let mut lo = 0u16;
        while lo <= 255 {
            let matched = ((lo as u8) & flags.mask) == target;
            let mut hi = lo;
            while hi < 255 && ((((hi + 1) as u8) & flags.mask) == target) == matched {
                hi += 1;
            }
            edges.push(IntervalEdge {
                lo: u128::from(lo),
                hi: u128::from(hi),
                child: if matched { FddId::TRUE } else { FddId::FALSE },
            });
            lo = hi + 1;
        }
        self.mk(FddField::TcpFlags, edges)
    }

    /// Encodes a single IPv4 [`AclLine`] (after object-group expansion) as an [`FddId`].
    pub fn encode_ipv4_acl_line(&mut self, line: &AclLine) -> FddId {
        let mut acc = self.encode_ipv4_only();
        if line.protocol != IpProtocol::Any
            && let Some(num) = protocol_number(line.protocol)
        {
            let p = self.encode_interval(FddField::IpProtocol, u128::from(num), u128::from(num));
            acc = self.and(acc, p);
        }
        if let Some(dst) = line.dst_prefix {
            let d = self.encode_ipv4_prefix(FddField::DstIp, dst);
            acc = self.and(acc, d);
        }
        if !line.dst_ports.is_empty() {
            let dp = self.encode_port_ranges(FddField::DstPort, &line.dst_ports);
            acc = self.and(acc, dp);
        }
        if let Some(src) = line.src_prefix {
            let s = self.encode_ipv4_prefix(FddField::SrcIp, src);
            acc = self.and(acc, s);
        }
        if !line.src_ports.is_empty() {
            let sp = self.encode_port_ranges(FddField::SrcPort, &line.src_ports);
            acc = self.and(acc, sp);
        }
        if let Some(flags) = line.tcp_flags {
            let f = self.encode_tcp_flags_mask(flags);
            acc = self.and(acc, f);
        }
        if line.icmp_type.is_some() || line.icmp_code.is_some() {
            let ic = self.encode_icmp(line.icmp_type, line.icmp_code);
            acc = self.and(acc, ic);
        }
        acc
    }

    /// Encodes a single IPv6 [`Ipv6AclLine`] as an [`FddId`].
    pub fn encode_ipv6_acl_line(&mut self, line: &Ipv6AclLine) -> FddId {
        let mut acc = self.encode_ipv6_only();
        if line.protocol != IpProtocol::Any
            && let Some(num) = protocol_number(line.protocol)
        {
            let p = self.encode_interval(FddField::IpProtocol, u128::from(num), u128::from(num));
            acc = self.and(acc, p);
        }
        if let Some(dst) = line.dst_prefix {
            let d = self.encode_ipv6_prefix(FddField::DstIp, dst);
            acc = self.and(acc, d);
        }
        if !line.dst_ports.is_empty() {
            let dp = self.encode_port_ranges(FddField::DstPort, &line.dst_ports);
            acc = self.and(acc, dp);
        }
        if let Some(src) = line.src_prefix {
            let s = self.encode_ipv6_prefix(FddField::SrcIp, src);
            acc = self.and(acc, s);
        }
        if !line.src_ports.is_empty() {
            let sp = self.encode_port_ranges(FddField::SrcPort, &line.src_ports);
            acc = self.and(acc, sp);
        }
        if let Some(flags) = line.tcp_flags {
            let f = self.encode_tcp_flags_mask(flags);
            acc = self.and(acc, f);
        }
        if line.icmp_type.is_some() || line.icmp_code.is_some() {
            let ic = self.encode_icmp(line.icmp_type, line.icmp_code);
            acc = self.and(acc, ic);
        }
        acc
    }

    fn encode_icmp(&mut self, icmp_type: Option<u8>, icmp_code: Option<u8>) -> FddId {
        match (icmp_type, icmp_code) {
            (Some(t), Some(c)) => {
                let v = u128::from((u16::from(t) << 8) | u16::from(c));
                self.encode_interval(FddField::IcmpTypeCode, v, v)
            }
            (Some(t), None) => {
                let lo = u128::from(u16::from(t) << 8);
                let hi = lo | 0xFF;
                self.encode_interval(FddField::IcmpTypeCode, lo, hi)
            }
            (None, Some(c)) => {
                let mut acc = FddId::FALSE;
                for t in 0u16..=255 {
                    let v = u128::from((t << 8) | u16::from(c));
                    let e = self.encode_interval(FddField::IcmpTypeCode, v, v);
                    acc = self.or(acc, e);
                }
                acc
            }
            (None, None) => FddId::TRUE,
        }
    }

    /// Compiles an IPv4 [`IpAccessList`] into exact first-match permit/deny FDDs.
    pub fn compile_ipv4_acl(&mut self, acl: &IpAccessList) -> CompiledFddAcl {
        let ipv4 = self.encode_ipv4_only();
        let mut covered = FddId::FALSE;
        let mut permit = FddId::FALSE;
        let mut deny = FddId::FALSE;
        let mut effective_lines = Vec::with_capacity(acl.lines.len());
        for line in &acl.lines {
            let raw = self.encode_ipv4_acl_line(line);
            let effective = self.diff(raw, covered);
            effective_lines.push(effective);
            if !effective.is_false() {
                covered = self.or(covered, effective);
                match line.action {
                    AclAction::Permit => permit = self.or(permit, effective),
                    AclAction::Deny => deny = self.or(deny, effective),
                }
            }
        }
        let implicit_deny = self.diff(ipv4, covered);
        deny = self.or(deny, implicit_deny);
        CompiledFddAcl {
            permit,
            deny,
            effective_lines,
        }
    }

    /// Compiles an IPv4 [`IpAccessList`] restricted to `universe`, returning the
    /// exact `permit & universe` FDD while short-circuiting as soon as `universe`
    /// is completely covered by earlier ACL lines.
    pub fn compile_ipv4_acl_restricted(&mut self, acl: &IpAccessList, universe: FddId) -> FddId {
        let ipv4 = self.encode_ipv4_only();
        let mut remaining = self.and(universe, ipv4);
        let mut permit = FddId::FALSE;
        for line in &acl.lines {
            if remaining.is_false() {
                break;
            }
            let raw = self.encode_ipv4_acl_line(line);
            let effective = self.and(raw, remaining);
            if !effective.is_false() {
                remaining = self.diff(remaining, effective);
                if line.action == AclAction::Permit {
                    permit = self.or(permit, effective);
                }
            }
        }
        permit
    }

    /// Compiles an IPv4 [`IpAccessList`] with object-group references resolved
    /// against `config` directly into FDDs without Cartesian expansion.
    ///
    /// Each referenced [`hier_config_ir::NetworkObjectGroup`] and
    /// [`hier_config_ir::ServiceObjectGroup`] is compiled once with a
    /// visited-set cycle guard and intersected directly (`src_og & dst_og & svc_og`)
    /// in `O(|S| + |D| + |P|)` time and space.
    pub fn compile_ipv4_acl_with_config(
        &mut self,
        config: &NeutralConfig,
        acl: &IpAccessList,
    ) -> CompiledFddAcl {
        let ipv4 = self.encode_ipv4_only();
        let mut net_og_cache: FxHashMap<(&str, FddField), FddId> = FxHashMap::default();
        let mut svc_og_cache: FxHashMap<&str, FddId> = FxHashMap::default();
        let mut covered = FddId::FALSE;
        let mut permit = FddId::FALSE;
        let mut deny = FddId::FALSE;
        let mut effective_lines = Vec::with_capacity(acl.lines.len());

        for line in &acl.lines {
            let raw = self.encode_ipv4_acl_line_with_config(
                config,
                line,
                ipv4,
                &mut net_og_cache,
                &mut svc_og_cache,
            );
            let effective = self.diff(raw, covered);
            effective_lines.push(effective);
            if !effective.is_false() {
                covered = self.or(covered, effective);
                match line.action {
                    AclAction::Permit => permit = self.or(permit, effective),
                    AclAction::Deny => deny = self.or(deny, effective),
                }
            }
        }

        let implicit_deny = self.diff(ipv4, covered);
        deny = self.or(deny, implicit_deny);
        CompiledFddAcl {
            permit,
            deny,
            effective_lines,
        }
    }

    fn encode_ipv4_acl_line_with_config<'a>(
        &mut self,
        config: &'a NeutralConfig,
        line: &'a AclLine,
        ipv4: FddId,
        net_og_cache: &mut FxHashMap<(&'a str, FddField), FddId>,
        svc_og_cache: &mut FxHashMap<&'a str, FddId>,
    ) -> FddId {
        if line.src_object_group.is_none()
            && line.dst_object_group.is_none()
            && line.service_object_group.is_none()
        {
            return self.encode_ipv4_acl_line(line);
        }

        let dst_fdd = match line.dst_object_group.as_deref() {
            Some(group_name) => {
                self.compile_network_object_group(config, group_name, FddField::DstIp, net_og_cache)
            }
            None => match line.dst_prefix {
                Some(p) => self.encode_ipv4_prefix(FddField::DstIp, p),
                None => FddId::TRUE,
            },
        };
        if dst_fdd.is_false() {
            return FddId::FALSE;
        }

        let src_fdd = match line.src_object_group.as_deref() {
            Some(group_name) => {
                self.compile_network_object_group(config, group_name, FddField::SrcIp, net_og_cache)
            }
            None => match line.src_prefix {
                Some(p) => self.encode_ipv4_prefix(FddField::SrcIp, p),
                None => FddId::TRUE,
            },
        };
        if src_fdd.is_false() {
            return FddId::FALSE;
        }

        let service_fdd = match line.service_object_group.as_deref() {
            Some(group_name) => self.compile_service_object_group(config, group_name, svc_og_cache),
            None => self.encode_l4_fields(
                line.protocol,
                &line.src_ports,
                &line.dst_ports,
                line.icmp_type,
                line.icmp_code,
            ),
        };
        if service_fdd.is_false() {
            return FddId::FALSE;
        }

        let mut acc = self.and(ipv4, dst_fdd);
        acc = self.and(acc, service_fdd);
        acc = self.and(acc, src_fdd);
        if let Some(flags) = line.tcp_flags {
            let f = self.encode_tcp_flags_mask(flags);
            acc = self.and(acc, f);
        }
        acc
    }

    fn compile_network_object_group<'a>(
        &mut self,
        config: &'a NeutralConfig,
        name: &'a str,
        field: FddField,
        cache: &mut FxHashMap<(&'a str, FddField), FddId>,
    ) -> FddId {
        if let Some(&cached) = cache.get(&(name, field)) {
            return cached;
        }
        let mut visited = FxHashSet::default();
        let mut prefixes = Vec::new();
        collect_network_og_prefixes(config, name, &mut visited, &mut prefixes);
        let id = self.encode_ipv4_prefix_set(field, &prefixes);
        cache.insert((name, field), id);
        id
    }

    fn compile_service_object_group<'a>(
        &mut self,
        config: &'a NeutralConfig,
        name: &'a str,
        cache: &mut FxHashMap<&'a str, FddId>,
    ) -> FddId {
        if let Some(&cached) = cache.get(name) {
            return cached;
        }
        let mut visited = FxHashSet::default();
        let mut entries = Vec::new();
        collect_service_og_entries(config, name, &mut visited, &mut entries);
        let entry_fdds: Vec<FddId> = entries
            .iter()
            .map(|e| {
                self.encode_l4_fields(
                    e.protocol,
                    &e.src_ports,
                    &e.dst_ports,
                    e.icmp_type,
                    e.icmp_code,
                )
            })
            .collect();
        let id = self.or_many(&entry_fdds);
        cache.insert(name, id);
        id
    }

    fn encode_l4_fields(
        &mut self,
        protocol: IpProtocol,
        src_ports: &[IrPortRange],
        dst_ports: &[IrPortRange],
        icmp_type: Option<u8>,
        icmp_code: Option<u8>,
    ) -> FddId {
        let mut acc = FddId::TRUE;
        if protocol != IpProtocol::Any
            && let Some(num) = protocol_number(protocol)
        {
            let p = self.encode_interval(FddField::IpProtocol, u128::from(num), u128::from(num));
            acc = self.and(acc, p);
        }
        if !dst_ports.is_empty() {
            let dp = self.encode_port_ranges(FddField::DstPort, dst_ports);
            acc = self.and(acc, dp);
        }
        if !src_ports.is_empty() {
            let sp = self.encode_port_ranges(FddField::SrcPort, src_ports);
            acc = self.and(acc, sp);
        }
        if icmp_type.is_some() || icmp_code.is_some() {
            let ic = self.encode_icmp(icmp_type, icmp_code);
            acc = self.and(acc, ic);
        }
        acc
    }

    fn or_many(&mut self, ids: &[FddId]) -> FddId {
        match ids.len() {
            0 => FddId::FALSE,
            1 => ids[0],
            _ => {
                let mid = ids.len() / 2;
                let left = self.or_many(&ids[..mid]);
                let right = self.or_many(&ids[mid..]);
                self.or(left, right)
            }
        }
    }

    /// Compiles an IPv6 [`Ipv6AccessList`] into exact first-match permit/deny FDDs.
    pub fn compile_ipv6_acl(&mut self, acl: &Ipv6AccessList) -> CompiledFddAcl {
        let ipv6 = self.encode_ipv6_only();
        let mut covered = FddId::FALSE;
        let mut permit = FddId::FALSE;
        let mut deny = FddId::FALSE;
        let mut effective_lines = Vec::with_capacity(acl.lines.len());
        for line in &acl.lines {
            let raw = self.encode_ipv6_acl_line(line);
            let effective = self.diff(raw, covered);
            effective_lines.push(effective);
            if !effective.is_false() {
                covered = self.or(covered, effective);
                match line.action {
                    AclAction::Permit => permit = self.or(permit, effective),
                    AclAction::Deny => deny = self.or(deny, effective),
                }
            }
        }
        let implicit_deny = self.diff(ipv6, covered);
        deny = self.or(deny, implicit_deny);
        CompiledFddAcl {
            permit,
            deny,
            effective_lines,
        }
    }

    /// Compiles an IPv6 [`Ipv6AccessList`] restricted to `universe`, returning
    /// the exact `permit & universe` FDD while short-circuiting as soon as
    /// `universe` is completely covered by earlier ACL lines.
    pub fn compile_ipv6_acl_restricted(&mut self, acl: &Ipv6AccessList, universe: FddId) -> FddId {
        let ipv6 = self.encode_ipv6_only();
        let mut remaining = self.and(universe, ipv6);
        let mut permit = FddId::FALSE;
        for line in &acl.lines {
            if remaining.is_false() {
                break;
            }
            let raw = self.encode_ipv6_acl_line(line);
            let effective = self.and(raw, remaining);
            if !effective.is_false() {
                remaining = self.diff(remaining, effective);
                if line.action == AclAction::Permit {
                    permit = self.or(permit, effective);
                }
            }
        }
        permit
    }

    /// Returns the logical complement `!id`.
    pub fn not(&mut self, id: FddId) -> FddId {
        if id.is_false() {
            return FddId::TRUE;
        }
        if id.is_true() {
            return FddId::FALSE;
        }
        if let Some(&cached) = self.not_cache.get(&id) {
            return cached;
        }
        let field = self.nodes[id.index()].field;
        let edges = self.nodes[id.index()].edges.clone();
        let inverted: Vec<IntervalEdge> = edges
            .into_iter()
            .map(|e| IntervalEdge {
                lo: e.lo,
                hi: e.hi,
                child: self.not(e.child),
            })
            .collect();
        let res = self.mk(field, inverted);
        self.not_cache.insert(id, res);
        res
    }

    /// Returns the logical intersection `a && b`.
    pub fn and(&mut self, a: FddId, b: FddId) -> FddId {
        if a.is_false() || b.is_false() {
            return FddId::FALSE;
        }
        if a.is_true() {
            return b;
        }
        if b.is_true() || a == b {
            return a;
        }
        let key = if a.0 <= b.0 { (a, b) } else { (b, a) };
        if let Some(&cached) = self.and_cache.get(&key) {
            return cached;
        }
        let res = self.apply_binary(a, b, true);
        self.and_cache.insert(key, res);
        res
    }

    /// Returns the logical union `a || b`.
    pub fn or(&mut self, a: FddId, b: FddId) -> FddId {
        if a.is_true() || b.is_true() {
            return FddId::TRUE;
        }
        if a.is_false() {
            return b;
        }
        if b.is_false() || a == b {
            return a;
        }
        let key = if a.0 <= b.0 { (a, b) } else { (b, a) };
        if let Some(&cached) = self.or_cache.get(&key) {
            return cached;
        }
        let res = self.apply_binary(a, b, false);
        self.or_cache.insert(key, res);
        res
    }

    /// Returns the set difference `a && !b`.
    pub fn diff(&mut self, a: FddId, b: FddId) -> FddId {
        if a.is_false() || b.is_true() || a == b {
            return FddId::FALSE;
        }
        if b.is_false() {
            return a;
        }
        let not_b = self.not(b);
        self.and(a, not_b)
    }

    /// Existentially quantifies out `target_field` in a single 1-level union pass.
    pub fn exists_field(&mut self, id: FddId, target_field: FddField) -> FddId {
        let mut cache = FxHashMap::default();
        self.exists_field_inner(id, target_field, &mut cache)
    }

    fn exists_field_inner(
        &mut self,
        id: FddId,
        target: FddField,
        cache: &mut FxHashMap<FddId, FddId>,
    ) -> FddId {
        if id.is_terminal() {
            return id;
        }
        let field = self.nodes[id.index()].field;
        if field > target {
            return id;
        }
        if let Some(&cached) = cache.get(&id) {
            return cached;
        }
        let edges = self.nodes[id.index()].edges.clone();
        let res = if field == target {
            let mut acc = FddId::FALSE;
            for edge in edges {
                acc = self.or(acc, edge.child);
            }
            acc
        } else {
            let mapped: Vec<IntervalEdge> = edges
                .into_iter()
                .map(|e| IntervalEdge {
                    lo: e.lo,
                    hi: e.hi,
                    child: self.exists_field_inner(e.child, target, cache),
                })
                .collect();
            self.mk(field, mapped)
        };
        cache.insert(id, res);
        res
    }

    /// Performs a 1-level NAT rewrite on `field` (`SrcIp` or `DstIp`) to `target_prefix`.
    pub fn rewrite_ipv4_field(
        &mut self,
        id: FddId,
        field: FddField,
        target_prefix: IrIpv4Prefix,
    ) -> FddId {
        let projected = self.exists_field(id, field);
        let target = self.encode_ipv4_prefix(field, target_prefix);
        self.and(projected, target)
    }

    /// Evaluates whether `flow` belongs to the packet set `id` in at most 8 SIMD-ary
    /// interval searches.
    pub fn eval(&self, id: FddId, flow: Flow) -> bool {
        let mut cur = id;
        while !cur.is_terminal() {
            let node = &self.nodes[cur.index()];
            let val = node.field.extract(flow);
            let idx = if let Ok(val32) = u32::try_from(val) {
                hier_config_simd::partition_point_u32_key_simd(&node.edges, val32, |e| {
                    u32::try_from(e.hi).unwrap_or(u32::MAX)
                })
            } else {
                hier_config_simd::find_interval_u128_key_simd(&node.edges, val, |e| e.hi)
            };
            if idx >= node.edges.len() {
                return false;
            }
            cur = node.edges[idx].child;
        }
        cur.is_true()
    }

    /// Extracts one deterministic concrete [`Flow`] witness from `id` in at most 8 steps.
    #[allow(clippy::cast_possible_truncation)]
    pub fn sat_flow(&self, id: FddId) -> Option<Flow> {
        if id.is_false() {
            return None;
        }
        let mut is_v6 = false;
        let mut dst_ip = 0u128;
        let mut ip_protocol = 0u8;
        let mut dst_port = 0u16;
        let mut src_ip = 0u128;
        let mut src_port = 0u16;
        let mut icmp_tc = 0u16;
        let mut tcp_flags = 0u8;

        let mut cur = id;
        while !cur.is_terminal() {
            let node = &self.nodes[cur.index()];
            let edge = node.edges.iter().find(|e| !e.child.is_false())?;
            match node.field {
                FddField::IpVersion => is_v6 = edge.lo != 0,
                FddField::DstIp => dst_ip = edge.lo,
                FddField::IpProtocol => ip_protocol = edge.lo as u8,
                FddField::DstPort => dst_port = edge.lo as u16,
                FddField::SrcIp => src_ip = edge.lo,
                FddField::SrcPort => src_port = edge.lo as u16,
                FddField::IcmpTypeCode => icmp_tc = edge.lo as u16,
                FddField::TcpFlags => tcp_flags = edge.lo as u8,
            }
            cur = edge.child;
        }

        let (src_addr, dst_addr) = if is_v6 {
            (
                IpAddr::V6(Ipv6Addr::from_bits(src_ip)),
                IpAddr::V6(Ipv6Addr::from_bits(dst_ip)),
            )
        } else {
            (
                IpAddr::V4(Ipv4Addr::from_bits(src_ip as u32)),
                IpAddr::V4(Ipv4Addr::from_bits(dst_ip as u32)),
            )
        };

        Some(Flow {
            src_ip: src_addr,
            dst_ip: dst_addr,
            ip_protocol,
            src_port,
            dst_port,
            icmp_type: (icmp_tc >> 8) as u8,
            icmp_code: (icmp_tc & 0xFF) as u8,
            tcp_flags: TcpFlags::from_bits(tcp_flags),
        })
    }

    fn apply_binary(&mut self, a: FddId, b: FddId, is_and: bool) -> FddId {
        let fa = self.nodes[a.index()].field;
        let fb = self.nodes[b.index()].field;
        if fa < fb {
            let edges_a = self.nodes[a.index()].edges.clone();
            let out: Vec<IntervalEdge> = edges_a
                .into_iter()
                .map(|e| IntervalEdge {
                    lo: e.lo,
                    hi: e.hi,
                    child: if is_and {
                        self.and(e.child, b)
                    } else {
                        self.or(e.child, b)
                    },
                })
                .collect();
            return self.mk(fa, out);
        }
        if fb < fa {
            let edges_b = self.nodes[b.index()].edges.clone();
            let out: Vec<IntervalEdge> = edges_b
                .into_iter()
                .map(|e| IntervalEdge {
                    lo: e.lo,
                    hi: e.hi,
                    child: if is_and {
                        self.and(a, e.child)
                    } else {
                        self.or(a, e.child)
                    },
                })
                .collect();
            return self.mk(fb, out);
        }

        // Same field: linear two-pointer interval sweep.
        let edges_a = self.nodes[a.index()].edges.clone();
        let edges_b = self.nodes[b.index()].edges.clone();
        let mut out = Vec::with_capacity(edges_a.len().max(edges_b.len()));
        let mut i = 0usize;
        let mut j = 0usize;
        let mut cursor = 0u128;
        while i < edges_a.len() && j < edges_b.len() {
            let ea = edges_a[i];
            let eb = edges_b[j];
            let hi = ea.hi.min(eb.hi);
            let child = if is_and {
                self.and(ea.child, eb.child)
            } else {
                self.or(ea.child, eb.child)
            };
            out.push(IntervalEdge {
                lo: cursor,
                hi,
                child,
            });
            if ea.hi == hi {
                i += 1;
            }
            if eb.hi == hi {
                j += 1;
            }
            if hi == u128::MAX {
                break;
            }
            cursor = hi + 1;
        }
        self.mk(fa, out)
    }

    fn mk(&mut self, field: FddField, raw_edges: Vec<IntervalEdge>) -> FddId {
        let mut merged: Vec<IntervalEdge> = Vec::with_capacity(raw_edges.len());
        for edge in raw_edges {
            if let Some(last) = merged.last_mut()
                && last.child == edge.child
            {
                last.hi = edge.hi;
                continue;
            }
            merged.push(edge);
        }
        if merged.len() == 1 {
            return merged[0].child;
        }
        let node = FddNode {
            field,
            edges: merged,
        };
        if let Some(&existing) = self.unique.get(&node) {
            return existing;
        }
        #[allow(clippy::cast_possible_truncation)]
        let id = FddId(self.nodes.len() as u32);
        self.nodes.push(node.clone());
        self.unique.insert(node, id);
        id
    }
}

const fn ipv4_prefix_bounds(prefix: IrIpv4Prefix) -> (u32, u32) {
    let base = prefix.canonical().addr().to_bits();
    let len = prefix.prefix_len();
    if len == 0 {
        (0, u32::MAX)
    } else if len >= 32 {
        (base, base)
    } else {
        let host_mask = (1u32 << (32 - len)) - 1;
        (base, base | host_mask)
    }
}

const fn ipv6_prefix_bounds(prefix: IrIpv6Prefix) -> (u128, u128) {
    let base = prefix.canonical().addr().to_bits();
    let len = prefix.prefix_len();
    if len == 0 {
        (0, u128::MAX)
    } else if len >= 128 {
        (base, base)
    } else {
        let host_mask = (1u128 << (128 - len)) - 1;
        (base, base | host_mask)
    }
}

const fn protocol_number(proto: IpProtocol) -> Option<u8> {
    match proto {
        IpProtocol::Any => None,
        IpProtocol::Icmp => Some(1),
        IpProtocol::Igmp => Some(2),
        IpProtocol::Tcp => Some(6),
        IpProtocol::Udp => Some(17),
        IpProtocol::Gre => Some(47),
        IpProtocol::Esp => Some(50),
        IpProtocol::Ah => Some(51),
        IpProtocol::Icmpv6 => Some(58),
        IpProtocol::Ospf => Some(89),
        IpProtocol::Number(n) => Some(n),
    }
}

fn collect_network_og_prefixes<'a>(
    config: &'a NeutralConfig,
    name: &'a str,
    visited: &mut FxHashSet<&'a str>,
    out: &mut Vec<IrIpv4Prefix>,
) {
    if !visited.insert(name) {
        return;
    }
    if let Some(group) = config
        .security
        .as_deref()
        .and_then(|s| s.network_object_groups.get(name))
    {
        out.extend_from_slice(&group.prefixes);
        for nested in &group.nested_groups {
            collect_network_og_prefixes(config, nested, visited, out);
        }
    }
}

fn collect_service_og_entries<'a>(
    config: &'a NeutralConfig,
    name: &'a str,
    visited: &mut FxHashSet<&'a str>,
    out: &mut Vec<&'a ServiceObjectEntry>,
) {
    if !visited.insert(name) {
        return;
    }
    if let Some(group) = config
        .security
        .as_deref()
        .and_then(|s| s.service_object_groups.get(name))
    {
        out.extend(group.entries.iter());
        for nested in &group.nested_groups {
            collect_service_og_entries(config, nested, visited, out);
        }
    }
}
