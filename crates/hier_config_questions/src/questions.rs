//! Typed Batfish-analogous network verification questions operating on
//! [`NetworkSnapshot`] and [`Dataplane`].
//!
//! Supported questions:
//! - [`TracerouteQuestion`] & [`BidirectionalTracerouteQuestion`]
//! - [`ReachabilityQuestion`] & [`DifferentialReachabilityQuestion`]
//! - [`TestFiltersQuestion`], [`FilterLineReachabilityQuestion`], & [`SearchFiltersQuestion`]
//! - [`RoutesQuestion`], [`EdgesQuestion`] (Layer 1 / Layer 2 / Layer 3), & [`InterfacePropertiesQuestion`]
//! - [`UndefinedReferencesQuestion`] & [`UnusedStructuresQuestion`]

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::error::Error;
use std::fmt;
use std::hash::{BuildHasher, Hasher};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

#[cfg(test)]
use hier_config_dataplane::RibNextHop;
use hier_config_dataplane::firewall::expand_application_name;
use hier_config_dataplane::symbolic::PathConstraints;
use hier_config_dataplane::{
    BddArena, BddId, BddLimitError, CompactNextHop, DEFAULT_MAX_BDD_NODES, Dataplane,
    FactoredReachabilityEngine, FddArena, FddField, FddId, Flow, FlowDisposition, HeaderError,
    HeaderSpace, IpPrefix as HsIpPrefix, Ipv4Prefix as HsIpv4Prefix, Ipv6Prefix as HsIpv6Prefix,
    MAX_TRACEROUTE_HOPS, PackedRibEntry, PackedVrfRib, PortRange as HsPortRange, PrefixId,
    RouteArena, RouteProtocol, StartLocation, SymbolicReachabilityEngine, TcpFlags, TcpFlagsMatch,
    Trace, TracerouteEngine, encode_ipv4_acl_line, encode_ipv6_acl_line,
    expand_ipv6_object_groups_cow, expand_object_groups_cow, filter_line_reachability,
    ipv6_filter_line_reachability, resolve_network_object_group_with_resolutions,
    resolve_service_object_group, test_filter, test_ipv6_filter,
    zone_policy_line_reachability_with_resolutions,
};
use hier_config_ir::{
    AclAction, DEFAULT_VRF, IpPrefix as IrIpPrefix, StructureId, StructureKind, SwitchportMode,
};
use hier_config_topology::{NetworkSnapshot, SynthesizedTopology};
use serde::{Deserialize, Serialize};

use crate::answer::{
    AnswerColumn, AnswerColumnType, AnswerRow, AnswerTable, AnswerValue, ColumnIndices,
    ColumnarColumn, ColumnarTable, LazyTableSegmentProvider, RowSchema,
};
use crate::unknowns::{EpistemicVerdict, UnknownsLedger, epistemic_verdict_for_traces};

/// Error returned when executing a symbolic or parameterized question fails.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuestionError {
    /// BDD arena exceeded its configured node limit.
    BddLimit(BddLimitError),
    /// Header constraint parameter was invalid.
    Header(HeaderError),
    /// Question parameter failed validation.
    InvalidParameter(String),
}

impl fmt::Display for QuestionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BddLimit(err) => write!(f, "BDD node limit exceeded: {err}"),
            Self::Header(err) => write!(f, "invalid header constraint: {err}"),
            Self::InvalidParameter(msg) => write!(f, "invalid question parameter: {msg}"),
        }
    }
}

impl Error for QuestionError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::BddLimit(err) => Some(err),
            Self::Header(err) => Some(err),
            Self::InvalidParameter(_) => None,
        }
    }
}

impl From<BddLimitError> for QuestionError {
    fn from(err: BddLimitError) -> Self {
        Self::BddLimit(err)
    }
}

impl From<HeaderError> for QuestionError {
    fn from(err: HeaderError) -> Self {
        Self::Header(err)
    }
}

/// IP address family selector for [`HeaderConstraint`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IpVersion {
    /// Restrict packets to IPv4.
    V4,
    /// Restrict packets to IPv6.
    V6,
}

/// Declarative packet header constraint compiled to a BDD for symbolic questions.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HeaderConstraint {
    /// Optional IP address family restriction.
    pub ip_version: Option<IpVersion>,
    /// Allowed source prefixes (empty matches any source IP).
    pub src_prefixes: Vec<HsIpPrefix>,
    /// Allowed destination prefixes (empty matches any destination IP).
    pub dst_prefixes: Vec<HsIpPrefix>,
    /// Allowed IP protocol numbers (empty matches any protocol).
    pub ip_protocols: Vec<u8>,
    /// Allowed source L4 port ranges (empty matches any source port).
    pub src_ports: Vec<HsPortRange>,
    /// Allowed destination L4 port ranges (empty matches any destination port).
    pub dst_ports: Vec<HsPortRange>,
    /// Allowed ICMP/`ICMPv6` types (empty matches any type).
    pub icmp_types: Vec<u8>,
    /// Allowed ICMP/`ICMPv6` codes (empty matches any code).
    pub icmp_codes: Vec<u8>,
    /// Optional masked TCP flags constraint.
    pub tcp_flags: Option<TcpFlagsMatch>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
enum PortRangeWire {
    Single(u16),
    Pair(u16, u16),
    Range { start: u16, end: u16 },
}

impl From<HsPortRange> for PortRangeWire {
    fn from(range: HsPortRange) -> Self {
        if range.start() == range.end() {
            Self::Single(range.start())
        } else {
            Self::Range {
                start: range.start(),
                end: range.end(),
            }
        }
    }
}

impl TryFrom<PortRangeWire> for HsPortRange {
    type Error = HeaderError;

    fn try_from(wire: PortRangeWire) -> Result<Self, Self::Error> {
        match wire {
            PortRangeWire::Single(port) => Ok(Self::single(port)),
            PortRangeWire::Pair(start, end) | PortRangeWire::Range { start, end } => {
                Self::new(start, end)
            }
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
struct TcpFlagsMatchWire {
    mask: u8,
    value: u8,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
struct HeaderConstraintWire {
    #[serde(skip_serializing_if = "Option::is_none")]
    ip_version: Option<IpVersion>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    src_prefixes: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    dst_prefixes: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    ip_protocols: Vec<u8>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    src_ports: Vec<PortRangeWire>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    dst_ports: Vec<PortRangeWire>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    icmp_types: Vec<u8>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    icmp_codes: Vec<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tcp_flags: Option<TcpFlagsMatchWire>,
}

fn format_hs_prefix(prefix: HsIpPrefix) -> String {
    match prefix {
        HsIpPrefix::V4(v4) => format!("{}/{}", v4.addr(), v4.prefix_len()),
        HsIpPrefix::V6(v6) => format!("{}/{}", v6.addr(), v6.prefix_len()),
    }
}

fn parse_hs_prefix(raw: &str) -> Result<HsIpPrefix, String> {
    let parsed: IrIpPrefix = raw
        .parse()
        .map_err(|err| format!("invalid CIDR prefix '{raw}': {err}"))?;
    match parsed {
        IrIpPrefix::V4(v4) => HsIpv4Prefix::new(v4.network(), v4.prefix_len())
            .map(HsIpPrefix::V4)
            .map_err(|err| format!("invalid IPv4 prefix '{raw}': {err}")),
        IrIpPrefix::V6(v6) => HsIpv6Prefix::new(v6.network(), v6.prefix_len())
            .map(HsIpPrefix::V6)
            .map_err(|err| format!("invalid IPv6 prefix '{raw}': {err}")),
    }
}

impl Serialize for HeaderConstraint {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        let wire = HeaderConstraintWire {
            ip_version: self.ip_version,
            src_prefixes: self
                .src_prefixes
                .iter()
                .copied()
                .map(format_hs_prefix)
                .collect(),
            dst_prefixes: self
                .dst_prefixes
                .iter()
                .copied()
                .map(format_hs_prefix)
                .collect(),
            ip_protocols: self.ip_protocols.clone(),
            src_ports: self
                .src_ports
                .iter()
                .copied()
                .map(PortRangeWire::from)
                .collect(),
            dst_ports: self
                .dst_ports
                .iter()
                .copied()
                .map(PortRangeWire::from)
                .collect(),
            icmp_types: self.icmp_types.clone(),
            icmp_codes: self.icmp_codes.clone(),
            tcp_flags: self.tcp_flags.map(|f| TcpFlagsMatchWire {
                mask: f.mask(),
                value: f.value(),
            }),
        };
        wire.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for HeaderConstraint {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let wire = HeaderConstraintWire::deserialize(deserializer)?;
        let src_prefixes = wire
            .src_prefixes
            .iter()
            .map(|s| parse_hs_prefix(s).map_err(serde::de::Error::custom))
            .collect::<Result<Vec<_>, _>>()?;
        let dst_prefixes = wire
            .dst_prefixes
            .iter()
            .map(|s| parse_hs_prefix(s).map_err(serde::de::Error::custom))
            .collect::<Result<Vec<_>, _>>()?;
        let src_ports = wire
            .src_ports
            .into_iter()
            .map(|p| HsPortRange::try_from(p).map_err(serde::de::Error::custom))
            .collect::<Result<Vec<_>, _>>()?;
        let dst_ports = wire
            .dst_ports
            .into_iter()
            .map(|p| HsPortRange::try_from(p).map_err(serde::de::Error::custom))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self {
            ip_version: wire.ip_version,
            src_prefixes,
            dst_prefixes,
            ip_protocols: wire.ip_protocols,
            src_ports,
            dst_ports,
            icmp_types: wire.icmp_types,
            icmp_codes: wire.icmp_codes,
            tcp_flags: wire.tcp_flags.map(|f| TcpFlagsMatch::new(f.mask, f.value)),
        })
    }
}

impl HeaderConstraint {
    /// Creates an unconstrained header predicate matching all IPv4 and IPv6 packets.
    pub fn any() -> Self {
        Self::default()
    }

    /// Creates a header constraint restricted to IPv4 packets.
    pub fn ipv4() -> Self {
        Self {
            ip_version: Some(IpVersion::V4),
            ..Self::default()
        }
    }

    /// Creates a header constraint restricted to IPv6 packets.
    pub fn ipv6() -> Self {
        Self {
            ip_version: Some(IpVersion::V6),
            ..Self::default()
        }
    }

    /// Adds an allowed source IPv4 prefix.
    #[must_use]
    pub fn with_src_ipv4(mut self, prefix: HsIpv4Prefix) -> Self {
        self.src_prefixes.push(HsIpPrefix::V4(prefix));
        self
    }

    /// Adds an allowed destination IPv4 prefix.
    #[must_use]
    pub fn with_dst_ipv4(mut self, prefix: HsIpv4Prefix) -> Self {
        self.dst_prefixes.push(HsIpPrefix::V4(prefix));
        self
    }

    /// Adds an allowed source IPv6 prefix.
    #[must_use]
    pub fn with_src_ipv6(mut self, prefix: HsIpv6Prefix) -> Self {
        self.src_prefixes.push(HsIpPrefix::V6(prefix));
        self
    }

    /// Adds an allowed destination IPv6 prefix.
    #[must_use]
    pub fn with_dst_ipv6(mut self, prefix: HsIpv6Prefix) -> Self {
        self.dst_prefixes.push(HsIpPrefix::V6(prefix));
        self
    }

    /// Adds an allowed IP protocol number (e.g. `6` for TCP, `17` for UDP, `1` for ICMP).
    #[must_use]
    pub fn with_ip_protocol(mut self, protocol: u8) -> Self {
        self.ip_protocols.push(protocol);
        self
    }

    /// Adds an allowed source L4 port range.
    #[must_use]
    pub fn with_src_port(mut self, range: HsPortRange) -> Self {
        self.src_ports.push(range);
        self
    }

    /// Adds an allowed destination L4 port range.
    #[must_use]
    pub fn with_dst_port(mut self, range: HsPortRange) -> Self {
        self.dst_ports.push(range);
        self
    }

    /// Adds an allowed ICMP/`ICMPv6` message type.
    #[must_use]
    pub fn with_icmp_type(mut self, icmp_type: u8) -> Self {
        self.icmp_types.push(icmp_type);
        self
    }

    /// Adds an allowed ICMP/`ICMPv6` message code.
    #[must_use]
    pub fn with_icmp_code(mut self, icmp_code: u8) -> Self {
        self.icmp_codes.push(icmp_code);
        self
    }

    /// Sets a masked TCP flags predicate.
    #[must_use]
    pub const fn with_tcp_flags(mut self, flags: TcpFlagsMatch) -> Self {
        self.tcp_flags = Some(flags);
        self
    }

    /// Compiles this [`HeaderConstraint`] into a BDD inside `arena`.
    ///
    /// # Errors
    /// Returns [`QuestionError::BddLimit`] if BDD allocation exceeds `arena.max_nodes()`.
    pub fn encode(&self, arena: &mut BddArena) -> Result<BddId, QuestionError> {
        let mut acc = match self.ip_version {
            Some(IpVersion::V4) => HeaderSpace::encode_ipv4_only(arena)?,
            Some(IpVersion::V6) => HeaderSpace::encode_ipv6_only(arena)?,
            None => BddId::TRUE,
        };

        acc = intersect_union(arena, acc, &self.src_prefixes, |a, &p| {
            HeaderSpace::encode_src_prefix(a, p)
        })?;
        acc = intersect_union(arena, acc, &self.dst_prefixes, |a, &p| {
            HeaderSpace::encode_dst_prefix(a, p)
        })?;
        acc = intersect_union(arena, acc, &self.ip_protocols, |a, &p| {
            HeaderSpace::encode_ip_protocol(a, p)
        })?;
        acc = intersect_union(arena, acc, &self.src_ports, |a, &r| {
            HeaderSpace::encode_src_port_range(a, r)
        })?;
        acc = intersect_union(arena, acc, &self.dst_ports, |a, &r| {
            HeaderSpace::encode_dst_port_range(a, r)
        })?;
        acc = intersect_union(arena, acc, &self.icmp_types, |a, &t| {
            HeaderSpace::encode_icmp_type(a, t)
        })?;
        acc = intersect_union(arena, acc, &self.icmp_codes, |a, &c| {
            HeaderSpace::encode_icmp_code(a, c)
        })?;

        if let Some(flags) = self.tcp_flags {
            let flags_bdd = HeaderSpace::encode_tcp_flags(arena, flags)?;
            acc = arena.and(acc, flags_bdd)?;
        }

        Ok(acc)
    }

    /// Compiles an IPv4-compatible [`HeaderConstraint`] into an 8-level [`FddArena`] predicate.
    ///
    /// Returns `None` if the constraint targets IPv6 packets.
    pub fn encode_ipv4_fdd(&self, arena: &mut FddArena) -> Option<FddId> {
        if self.ip_version == Some(IpVersion::V6)
            || self
                .src_prefixes
                .iter()
                .chain(self.dst_prefixes.iter())
                .any(|p| matches!(p, HsIpPrefix::V6(_)))
        {
            return None;
        }
        let mut acc = arena.encode_ipv4_only();
        acc = fdd_intersect_union(arena, acc, &self.src_prefixes, |a, p| {
            encode_fdd_v4_prefix(a, FddField::SrcIp, *p)
        });
        acc = fdd_intersect_union(arena, acc, &self.dst_prefixes, |a, p| {
            encode_fdd_v4_prefix(a, FddField::DstIp, *p)
        });
        Some(self.encode_fdd_common_fields(arena, acc))
    }

    /// Compiles an IPv6-compatible [`HeaderConstraint`] into an 8-level [`FddArena`] predicate.
    ///
    /// Returns `None` if the constraint targets IPv4 packets.
    pub fn encode_ipv6_fdd(&self, arena: &mut FddArena) -> Option<FddId> {
        if self.ip_version == Some(IpVersion::V4)
            || self
                .src_prefixes
                .iter()
                .chain(self.dst_prefixes.iter())
                .any(|p| matches!(p, HsIpPrefix::V4(_)))
        {
            return None;
        }
        let mut acc = arena.encode_ipv6_only();
        acc = fdd_intersect_union(arena, acc, &self.src_prefixes, |a, p| {
            encode_fdd_v6_prefix(a, FddField::SrcIp, *p)
        });
        acc = fdd_intersect_union(arena, acc, &self.dst_prefixes, |a, p| {
            encode_fdd_v6_prefix(a, FddField::DstIp, *p)
        });
        Some(self.encode_fdd_common_fields(arena, acc))
    }

    fn encode_fdd_common_fields(&self, arena: &mut FddArena, mut acc: FddId) -> FddId {
        acc = fdd_intersect_union(arena, acc, &self.ip_protocols, |a, &proto| {
            a.encode_interval(FddField::IpProtocol, u128::from(proto), u128::from(proto))
        });
        acc = fdd_intersect_union(arena, acc, &self.src_ports, |a, r| {
            a.encode_interval(
                FddField::SrcPort,
                u128::from(r.start()),
                u128::from(r.end()),
            )
        });
        acc = fdd_intersect_union(arena, acc, &self.dst_ports, |a, r| {
            a.encode_interval(
                FddField::DstPort,
                u128::from(r.start()),
                u128::from(r.end()),
            )
        });
        acc = fdd_intersect_union(arena, acc, &self.icmp_types, |a, &ty| {
            let lo = u128::from(u16::from(ty) << 8);
            a.encode_interval(FddField::IcmpTypeCode, lo, lo | 0xFF)
        });
        acc = fdd_intersect_union(arena, acc, &self.icmp_codes, |a, &code| {
            encode_fdd_icmp_code(a, code)
        });
        if let Some(flags) = self.tcp_flags {
            let term = encode_fdd_tcp_flags(arena, flags);
            acc = arena.and(acc, term);
        }
        acc
    }

    fn is_explicitly_ipv4(&self) -> bool {
        self.ip_version == Some(IpVersion::V4)
            || (!self.src_prefixes.is_empty()
                && self
                    .src_prefixes
                    .iter()
                    .all(|p| matches!(p, HsIpPrefix::V4(_))))
            || (!self.dst_prefixes.is_empty()
                && self
                    .dst_prefixes
                    .iter()
                    .all(|p| matches!(p, HsIpPrefix::V4(_))))
    }

    fn is_explicitly_ipv6(&self) -> bool {
        self.ip_version == Some(IpVersion::V6)
            || (!self.src_prefixes.is_empty()
                && self
                    .src_prefixes
                    .iter()
                    .all(|p| matches!(p, HsIpPrefix::V6(_))))
            || (!self.dst_prefixes.is_empty()
                && self
                    .dst_prefixes
                    .iter()
                    .all(|p| matches!(p, HsIpPrefix::V6(_))))
    }

    const fn is_unconstrained_dual_stack(&self) -> bool {
        self.ip_version.is_none() && self.dst_prefixes.is_empty() && self.src_prefixes.is_empty()
    }
}

fn intersect_union<T, F>(
    arena: &mut BddArena,
    acc: BddId,
    items: &[T],
    encode_item: F,
) -> Result<BddId, BddLimitError>
where
    F: Fn(&mut BddArena, &T) -> Result<BddId, BddLimitError>,
{
    if items.is_empty() {
        return Ok(acc);
    }
    let mut disj = BddId::FALSE;
    for item in items {
        let bdd = encode_item(arena, item)?;
        disj = arena.or(disj, bdd)?;
    }
    arena.and(acc, disj)
}

fn fdd_intersect_union<T, F>(arena: &mut FddArena, acc: FddId, items: &[T], encode_item: F) -> FddId
where
    F: Fn(&mut FddArena, &T) -> FddId,
{
    if items.is_empty() {
        return acc;
    }
    let mut disj = FddId::FALSE;
    for item in items {
        let term = encode_item(arena, item);
        disj = arena.or(disj, term);
    }
    arena.and(acc, disj)
}

fn encode_fdd_v4_prefix(arena: &mut FddArena, field: FddField, prefix: HsIpPrefix) -> FddId {
    let HsIpPrefix::V4(v4) = prefix else {
        return FddId::FALSE;
    };
    let lo = v4.addr().to_bits();
    let hi = if v4.prefix_len() == 0 {
        u32::MAX
    } else if v4.prefix_len() >= 32 {
        lo
    } else {
        lo | ((1u32 << (32 - v4.prefix_len())) - 1)
    };
    arena.encode_interval(field, u128::from(lo), u128::from(hi))
}

fn encode_fdd_v6_prefix(arena: &mut FddArena, field: FddField, prefix: HsIpPrefix) -> FddId {
    let HsIpPrefix::V6(v6) = prefix else {
        return FddId::FALSE;
    };
    let lo = v6.addr().to_bits();
    let hi = if v6.prefix_len() == 0 {
        u128::MAX
    } else if v6.prefix_len() >= 128 {
        lo
    } else {
        lo | ((1u128 << (128 - v6.prefix_len())) - 1)
    };
    arena.encode_interval(field, lo, hi)
}

fn encode_fdd_icmp_code(arena: &mut FddArena, code: u8) -> FddId {
    let mut disj = FddId::FALSE;
    for ty in 0u16..=255u16 {
        let val = u128::from((ty << 8) | u16::from(code));
        let term = arena.encode_interval(FddField::IcmpTypeCode, val, val);
        disj = arena.or(disj, term);
    }
    disj
}

fn encode_fdd_tcp_flags(arena: &mut FddArena, flags: TcpFlagsMatch) -> FddId {
    let mask = flags.mask();
    let value = flags.value() & mask;
    let mut disj = FddId::FALSE;
    for byte in 0u8..=255u8 {
        if (byte & mask) == value {
            let term =
                arena.encode_interval(FddField::TcpFlags, u128::from(byte), u128::from(byte));
            disj = arena.or(disj, term);
        }
    }
    disj
}

/// Returns the canonical `snake_case` string label for a [`FlowDisposition`].
pub const fn disposition_name(disposition: FlowDisposition) -> &'static str {
    match disposition {
        FlowDisposition::Accepted => "accepted",
        FlowDisposition::DeliveredToSubnet => "delivered_to_subnet",
        FlowDisposition::ExitsNetwork => "exits_network",
        FlowDisposition::DeniedIn => "denied_in",
        FlowDisposition::DeniedOut => "denied_out",
        FlowDisposition::NoRoute => "no_route",
        FlowDisposition::NullRouted => "null_routed",
        FlowDisposition::NeighborUnreachable => "neighbor_unreachable",
        FlowDisposition::Loop => "loop",
        FlowDisposition::InsufficientInfo => "insufficient_info",
    }
}

const fn acl_action_name(action: AclAction) -> &'static str {
    match action {
        AclAction::Permit => "permit",
        AclAction::Deny => "deny",
    }
}

const fn route_protocol_name(protocol: RouteProtocol) -> &'static str {
    match protocol {
        RouteProtocol::Connected => "connected",
        RouteProtocol::Static => "static",
        RouteProtocol::Ospf => "ospf",
        RouteProtocol::OspfInterArea => "ospf_inter_area",
        RouteProtocol::OspfE1 => "ospf_e1",
        RouteProtocol::OspfE2 => "ospf_e2",
        RouteProtocol::IsisL1 => "isis_l1",
        RouteProtocol::IsisL2 => "isis_l2",
        RouteProtocol::EigrpInternal => "eigrp_internal",
        RouteProtocol::EigrpExternal => "eigrp_external",
        RouteProtocol::Rip => "rip",
        RouteProtocol::Ebgp => "ebgp",
        RouteProtocol::Ibgp => "ibgp",
        RouteProtocol::EvpnType5 => "evpn_type5",
    }
}

const fn structure_kind_name(kind: StructureKind) -> &'static str {
    match kind {
        StructureKind::Ipv4Acl => "ipv4_acl",
        StructureKind::Ipv6Acl => "ipv6_acl",
        StructureKind::PrefixList => "prefix_list",
        StructureKind::RoutePolicy => "route_policy",
        StructureKind::Vrf => "vrf",
        StructureKind::Vlan => "vlan",
        StructureKind::Interface => "interface",
        StructureKind::NetworkObjectGroup => "network_object_group",
        StructureKind::ServiceObjectGroup => "service_object_group",
        StructureKind::CommunityList => "community_list",
        StructureKind::AsPathAccessList => "as_path_access_list",
        StructureKind::NatPool => "nat_pool",
        StructureKind::PbrPolicy => "pbr_policy",
        StructureKind::SecurityZone => "security_zone",
        StructureKind::FirewallPolicy => "firewall_policy",
        StructureKind::LbPool => "lb_pool",
        StructureKind::VirtualServer => "virtual_server",
        StructureKind::NacUserRole => "nac_user_role",
        StructureKind::RouteCondition => "route_condition",
        StructureKind::QosClassMap => "qos_class_map",
        StructureKind::BfdProfile => "bfd_profile",
    }
}

const fn switchport_mode_name(mode: SwitchportMode) -> &'static str {
    match mode {
        SwitchportMode::Access => "access",
        SwitchportMode::Trunk => "trunk",
        SwitchportMode::Routed => "routed",
    }
}

fn format_start_location(start: &StartLocation) -> String {
    match start {
        StartLocation::NodeVrf { node, vrf } => format!("{node}[vrf={vrf}]"),
        StartLocation::Interface { node, interface } => format!("{node}[{interface}]"),
    }
}

fn flow_to_value(flow: Flow) -> AnswerValue {
    let mut map = BTreeMap::new();
    map.insert(
        "src_ip".to_string(),
        AnswerValue::from(flow.src_ip.to_string()),
    );
    map.insert(
        "dst_ip".to_string(),
        AnswerValue::from(flow.dst_ip.to_string()),
    );
    map.insert(
        "ip_protocol".to_string(),
        AnswerValue::from(flow.ip_protocol),
    );
    map.insert("src_port".to_string(), AnswerValue::from(flow.src_port));
    map.insert("dst_port".to_string(), AnswerValue::from(flow.dst_port));
    map.insert("icmp_type".to_string(), AnswerValue::from(flow.icmp_type));
    map.insert("icmp_code".to_string(), AnswerValue::from(flow.icmp_code));
    map.insert(
        "tcp_flags".to_string(),
        AnswerValue::from(flow.tcp_flags.bits()),
    );
    AnswerValue::Map(map)
}

fn trace_hops_to_value(trace: &Trace) -> AnswerValue {
    let hops = trace
        .hops
        .iter()
        .map(|h| AnswerValue::from(format!("{}({})", h.node, h.vrf)))
        .collect();
    AnswerValue::List(hops)
}

fn matches_filter_list(allowed: &[String], candidate: &str) -> bool {
    allowed.is_empty() || allowed.iter().any(|item| item == candidate)
}

fn default_start_locations(snapshot: &NetworkSnapshot) -> Vec<StartLocation> {
    let mut locs = Vec::new();
    for node in snapshot.devices().keys() {
        locs.push(StartLocation::node_vrf(node.clone(), DEFAULT_VRF));
    }
    for (host_name, host) in snapshot.hosts() {
        locs.push(StartLocation::node_vrf(
            host_name.clone(),
            host.effective_vrf(),
        ));
    }
    locs
}

// ============================================================================
// 1. TracerouteQuestion & BidirectionalTracerouteQuestion
// ============================================================================

/// Batfish-analogous concrete hop-by-hop `traceroute` question.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TracerouteQuestion {
    /// Origin location for the packet.
    pub start_location: StartLocation,
    /// Concrete packet header to trace.
    pub flow: Flow,
    /// Optional hop-count cap override (defaults to [`MAX_TRACEROUTE_HOPS`]).
    pub max_hops: Option<usize>,
    /// When `true`, skips ACL/firewall filters and records `FilterSkipped` hop steps (#7884).
    pub ignore_filters: bool,
    /// When `true`, infers `flow.src_ip` from the matching egress interface or loopback (#2292).
    pub infer_src_ip: bool,
}

impl TracerouteQuestion {
    /// Creates a new [`TracerouteQuestion`].
    pub const fn new(start_location: StartLocation, flow: Flow) -> Self {
        Self {
            start_location,
            flow,
            max_hops: None,
            ignore_filters: false,
            infer_src_ip: false,
        }
    }

    /// Creates a [`TracerouteQuestion`] with an optional `src_ip`; when `None`,
    /// `src_ip` is inferred from the egress interface of the matching route or
    /// loopback at execution time (#2292).
    #[must_use]
    pub const fn from_optional_src(
        start_location: StartLocation,
        src_ip: Option<IpAddr>,
        dst_ip: IpAddr,
        ip_protocol: u8,
        src_port: u16,
        dst_port: u16,
    ) -> Self {
        let placeholder = match dst_ip {
            IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            IpAddr::V6(_) => IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
        };
        let flow = Flow {
            src_ip: match src_ip {
                Some(ip) => ip,
                None => placeholder,
            },
            dst_ip,
            ip_protocol,
            src_port,
            dst_port,
            icmp_type: 0,
            icmp_code: 0,
            tcp_flags: if ip_protocol == 6 {
                TcpFlags::from_bits(TcpFlags::SYN)
            } else {
                TcpFlags::NONE
            },
        };
        Self {
            start_location,
            flow,
            max_hops: None,
            ignore_filters: false,
            infer_src_ip: src_ip.is_none(),
        }
    }

    /// Overrides the maximum hop count per trace branch.
    #[must_use]
    pub const fn with_max_hops(mut self, max_hops: usize) -> Self {
        self.max_hops = Some(max_hops);
        self
    }

    /// Controls whether ACL and firewall filters are bypassed and reported as
    /// `FilterSkipped` hop steps (#7884).
    #[must_use]
    pub const fn with_ignore_filters(mut self, ignore_filters: bool) -> Self {
        self.ignore_filters = ignore_filters;
        self
    }

    /// Resolves the concrete [`Flow`] (inferring `src_ip` when `infer_src_ip` is enabled).
    #[must_use]
    pub fn resolved_flow(&self, dataplane: &Dataplane) -> Option<Flow> {
        if !self.infer_src_ip {
            return Some(self.flow);
        }
        let engine = TracerouteEngine::new(dataplane);
        let src_ip = engine.infer_source_ip(&self.start_location, self.flow.dst_ip)?;
        Some(Flow {
            src_ip,
            ..self.flow
        })
    }

    /// Executes the traceroute and returns the raw ECMP [`Trace`] branches.
    pub fn execute_traces(&self, dataplane: &Dataplane) -> Vec<Trace> {
        let engine = TracerouteEngine::new(dataplane)
            .with_max_hops(self.max_hops.unwrap_or(MAX_TRACEROUTE_HOPS))
            .with_ignore_filters(self.ignore_filters);
        let Some(flow) = self.resolved_flow(dataplane) else {
            return vec![Trace {
                disposition: FlowDisposition::InsufficientInfo,
                hops: Vec::new(),
            }];
        };
        engine.trace(&self.start_location, flow)
    }

    /// Executes the traceroute and formats all branches into a sorted [`AnswerTable`].
    pub fn execute(&self, dataplane: &Dataplane) -> AnswerTable {
        self.execute_with_epistemic(dataplane).0
    }

    /// Executes the traceroute and returns both the formatted [`AnswerTable`]
    /// (including a per-branch path-scoped `epistemic_verdict` column) and the
    /// combined path-scoped [`UnknownsLedger`] across all returned traces.
    pub fn execute_with_epistemic(&self, dataplane: &Dataplane) -> (AnswerTable, UnknownsLedger) {
        let effective_flow = self.resolved_flow(dataplane).unwrap_or(self.flow);
        let traces = self.execute_traces(dataplane);
        let snapshot = dataplane.snapshot();
        let ledger = UnknownsLedger::for_traces(snapshot, &traces);
        let start_label = format_start_location(&self.start_location);
        let flow_val = flow_to_value(effective_flow);

        let columns = vec![
            AnswerColumn::new("start_location", AnswerColumnType::String),
            AnswerColumn::new("disposition", AnswerColumnType::String),
            AnswerColumn::new("hop_count", AnswerColumnType::Integer),
            AnswerColumn::new("hops", AnswerColumnType::List),
            AnswerColumn::new("flow", AnswerColumnType::Object),
            AnswerColumn::new("epistemic_verdict", AnswerColumnType::String),
        ];

        let rows = traces
            .iter()
            .map(|trace| {
                let verdict = UnknownsLedger::for_traces(snapshot, std::slice::from_ref(trace))
                    .verdict
                    .as_str();
                AnswerRow::new()
                    .with_value("start_location", start_label.clone())
                    .with_value("disposition", disposition_name(trace.disposition))
                    .with_value("hop_count", trace.hops.len())
                    .with_value("hops", trace_hops_to_value(trace))
                    .with_value("flow", flow_val.clone())
                    .with_value("epistemic_verdict", verdict)
            })
            .collect();

        (
            AnswerTable::new("traceroute", columns).with_rows(rows),
            ledger,
        )
    }

    /// Evaluates the path-scoped [`EpistemicVerdict`] and triggering reasons across
    /// the devices and interfaces traversed by this traceroute.
    pub fn epistemic_verdict_for_trace(
        &self,
        dataplane: &Dataplane,
    ) -> (EpistemicVerdict, Vec<String>) {
        let traces = self.execute_traces(dataplane);
        epistemic_verdict_for_traces(dataplane.snapshot(), &traces)
    }
}

/// Paired forward and reverse traces returned by [`BidirectionalTracerouteQuestion`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BidirectionalTrace {
    /// Forward packet header.
    pub forward_flow: Flow,
    /// Forward trace result.
    pub forward_trace: Trace,
    /// Reverse packet header if the forward trace was accepted.
    pub reverse_flow: Option<Flow>,
    /// Reverse trace branches from the accepting `(node, vrf)` back to the sender.
    pub reverse_traces: Vec<Trace>,
}

/// Batfish-analogous `bidirectionalTraceroute` question verifying both forward
/// delivery and return-path reachability.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BidirectionalTracerouteQuestion {
    /// Origin location for the forward packet.
    pub start_location: StartLocation,
    /// Concrete forward packet header.
    pub flow: Flow,
    /// Optional hop-count cap override.
    pub max_hops: Option<usize>,
    /// When `true`, skips ACL/firewall filters and records `FilterSkipped` hop steps (#7884).
    pub ignore_filters: bool,
}

impl BidirectionalTracerouteQuestion {
    /// Creates a new [`BidirectionalTracerouteQuestion`].
    pub const fn new(start_location: StartLocation, flow: Flow) -> Self {
        Self {
            start_location,
            flow,
            max_hops: None,
            ignore_filters: false,
        }
    }

    /// Overrides the maximum hop count per trace branch.
    #[must_use]
    pub const fn with_max_hops(mut self, max_hops: usize) -> Self {
        self.max_hops = Some(max_hops);
        self
    }

    /// Controls whether ACL and firewall filters are bypassed and reported as
    /// `FilterSkipped` hop steps (#7884).
    #[must_use]
    pub const fn with_ignore_filters(mut self, ignore_filters: bool) -> Self {
        self.ignore_filters = ignore_filters;
        self
    }

    /// Executes forward and (when accepted) reverse traces, returning structured [`BidirectionalTrace`] entries.
    pub fn execute_bidirectional(&self, dataplane: &Dataplane) -> Vec<BidirectionalTrace> {
        let engine = TracerouteEngine::new(dataplane)
            .with_max_hops(self.max_hops.unwrap_or(MAX_TRACEROUTE_HOPS))
            .with_ignore_filters(self.ignore_filters);
        engine
            .trace_bidirectional(&self.start_location, self.flow)
            .into_iter()
            .map(|res| BidirectionalTrace {
                forward_flow: res.forward_flow,
                forward_trace: res.forward_trace,
                reverse_flow: res.reverse_flow,
                reverse_traces: res.reverse_traces,
            })
            .collect()
    }

    /// Executes the bidirectional traceroute and formats results into a sorted [`AnswerTable`].
    pub fn execute(&self, dataplane: &Dataplane) -> AnswerTable {
        let traces = self.execute_bidirectional(dataplane);
        let start_label = format_start_location(&self.start_location);

        let columns = vec![
            AnswerColumn::new("start_location", AnswerColumnType::String),
            AnswerColumn::new("forward_disposition", AnswerColumnType::String),
            AnswerColumn::new("reverse_disposition", AnswerColumnType::String),
            AnswerColumn::new("bidirectional_success", AnswerColumnType::Boolean),
            AnswerColumn::new("forward_hops", AnswerColumnType::List),
            AnswerColumn::new("reverse_hops", AnswerColumnType::List),
            AnswerColumn::new("forward_flow", AnswerColumnType::Object),
            AnswerColumn::new("reverse_flow", AnswerColumnType::Object),
        ];

        let mut rows = Vec::new();
        for bt in &traces {
            if bt.reverse_traces.is_empty() {
                rows.push(
                    AnswerRow::new()
                        .with_value("start_location", start_label.clone())
                        .with_value(
                            "forward_disposition",
                            disposition_name(bt.forward_trace.disposition),
                        )
                        .with_value("reverse_disposition", AnswerValue::Null)
                        .with_value("bidirectional_success", false)
                        .with_value("forward_hops", trace_hops_to_value(&bt.forward_trace))
                        .with_value("reverse_hops", AnswerValue::Null)
                        .with_value("forward_flow", flow_to_value(bt.forward_flow))
                        .with_value("reverse_flow", bt.reverse_flow.map(flow_to_value)),
                );
            } else {
                for rev in &bt.reverse_traces {
                    let ok = bt.forward_trace.disposition == FlowDisposition::Accepted
                        && rev.disposition == FlowDisposition::Accepted;
                    rows.push(
                        AnswerRow::new()
                            .with_value("start_location", start_label.clone())
                            .with_value(
                                "forward_disposition",
                                disposition_name(bt.forward_trace.disposition),
                            )
                            .with_value("reverse_disposition", disposition_name(rev.disposition))
                            .with_value("bidirectional_success", ok)
                            .with_value("forward_hops", trace_hops_to_value(&bt.forward_trace))
                            .with_value("reverse_hops", trace_hops_to_value(rev))
                            .with_value("forward_flow", flow_to_value(bt.forward_flow))
                            .with_value("reverse_flow", bt.reverse_flow.map(flow_to_value)),
                    );
                }
            }
        }

        AnswerTable::new("bidirectional_traceroute", columns).with_rows(rows)
    }
}

// ============================================================================
// 2. ReachabilityQuestion & DifferentialReachabilityQuestion
// ============================================================================

/// Batfish-analogous symbolic all-packets `reachability` question.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReachabilityQuestion {
    /// Start locations to analyze (empty defaults to all devices and hosts in default VRF).
    pub start_locations: Vec<StartLocation>,
    /// Symbolic packet header constraint.
    pub headers: HeaderConstraint,
    /// Optional disposition filter (empty reports all satisfiable dispositions).
    pub actions: Vec<FlowDisposition>,
    /// Optional hop-count cap override.
    pub max_hops: Option<usize>,
    /// Optional BDD node budget override.
    pub max_bdd_nodes: Option<usize>,
    /// When `true`, skips ACL/firewall filters during symbolic reachability (#7884).
    pub ignore_filters: bool,
    /// Optional required/forbidden transit-node path constraints (#5233).
    pub path_constraints: PathConstraints,
}

impl ReachabilityQuestion {
    /// Creates a new [`ReachabilityQuestion`] with default (unconstrained) headers.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a [`StartLocation`] to analyze.
    #[must_use]
    pub fn with_start_location(mut self, start: StartLocation) -> Self {
        self.start_locations.push(start);
        self
    }

    /// Sets the [`HeaderConstraint`] restricting analyzed packets.
    #[must_use]
    pub fn with_headers(mut self, headers: HeaderConstraint) -> Self {
        self.headers = headers;
        self
    }

    /// Restricts reported rows to the given [`FlowDisposition`]s.
    #[must_use]
    pub fn with_actions(mut self, actions: Vec<FlowDisposition>) -> Self {
        self.actions = actions;
        self
    }

    /// Overrides the maximum hop count per symbolic path.
    #[must_use]
    pub const fn with_max_hops(mut self, max_hops: usize) -> Self {
        self.max_hops = Some(max_hops);
        self
    }

    /// Overrides the BDD node budget.
    #[must_use]
    pub const fn with_max_bdd_nodes(mut self, max_bdd_nodes: usize) -> Self {
        self.max_bdd_nodes = Some(max_bdd_nodes);
        self
    }

    /// Controls whether ACL and firewall filters are bypassed during reachability (#7884).
    #[must_use]
    pub const fn with_ignore_filters(mut self, ignore_filters: bool) -> Self {
        self.ignore_filters = ignore_filters;
        self
    }

    /// Sets required/forbidden transit-node [`PathConstraints`] (#5233).
    #[must_use]
    pub fn with_path_constraints(mut self, constraints: PathConstraints) -> Self {
        self.path_constraints = constraints;
        self
    }

    /// Adds a required transit node to the path constraints (#5233).
    #[must_use]
    pub fn with_required_transit_node(mut self, node: impl Into<String>) -> Self {
        self.path_constraints
            .required_transit_nodes
            .insert(node.into());
        self
    }

    /// Adds multiple required transit nodes to the path constraints (#5233).
    #[must_use]
    pub fn with_required_transit_nodes<I, S>(mut self, nodes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        for node in nodes {
            self.path_constraints
                .required_transit_nodes
                .insert(node.into());
        }
        self
    }

    /// Adds a forbidden transit node to the path constraints (#5233).
    #[must_use]
    pub fn with_forbidden_transit_node(mut self, node: impl Into<String>) -> Self {
        self.path_constraints
            .forbidden_transit_nodes
            .insert(node.into());
        self
    }

    /// Executes symbolic reachability over `dataplane` and returns a sorted [`AnswerTable`].
    ///
    /// # Errors
    /// Returns [`QuestionError::BddLimit`] if BDD allocation exceeds the configured budget.
    pub fn execute(&self, dataplane: &Dataplane) -> Result<AnswerTable, QuestionError> {
        self.execute_inner(dataplane, false).map(|(table, _)| table)
    }

    /// Executes symbolic reachability over `dataplane` and returns both the sorted
    /// [`AnswerTable`] (with a per-row path-scoped `epistemic_verdict` column) and
    /// the combined path-scoped [`UnknownsLedger`] across all witness traces.
    ///
    /// # Errors
    /// Returns [`QuestionError::BddLimit`] if BDD allocation exceeds the configured budget.
    pub fn execute_with_epistemic(
        &self,
        dataplane: &Dataplane,
    ) -> Result<(AnswerTable, UnknownsLedger), QuestionError> {
        let (table, ledger) = self.execute_inner(dataplane, true)?;
        Ok((
            table,
            ledger.unwrap_or_else(|| UnknownsLedger::for_traces(dataplane.snapshot(), &[])),
        ))
    }

    #[allow(clippy::too_many_lines)]
    fn execute_inner(
        &self,
        dataplane: &Dataplane,
        build_ledger: bool,
    ) -> Result<(AnswerTable, Option<UnknownsLedger>), QuestionError> {
        let max_hops = self.max_hops.unwrap_or(MAX_TRACEROUTE_HOPS);
        let snapshot = dataplane.snapshot();
        let starts = if self.start_locations.is_empty() {
            default_start_locations(snapshot)
        } else {
            self.start_locations.clone()
        };
        let has_any_residuals = snapshot.devices().values().any(|d| {
            d.residual
                .tree
                .get(d.residual.tree.root)
                .is_some_and(|root| !root.children.is_empty())
        });

        let trace_engine = TracerouteEngine::new(dataplane)
            .with_max_hops(max_hops)
            .with_ignore_filters(self.ignore_filters);

        let columns = vec![
            AnswerColumn::new("start_location", AnswerColumnType::String),
            AnswerColumn::new("disposition", AnswerColumnType::String),
            AnswerColumn::new("witness_flow", AnswerColumnType::Object),
            AnswerColumn::new("trace_count", AnswerColumnType::Integer),
            AnswerColumn::new("sample_hops", AnswerColumnType::List),
            AnswerColumn::new("epistemic_verdict", AnswerColumnType::String),
        ];

        // Fast path: unconstrained IPv4, IPv6, or dual-stack destination (`* -> *`)
        // uses the factored `DEC × Policy-AP` engine backed by 8-level FDDs to avoid
        // BDD blowup over large FIB tables.
        if !self.ignore_filters
            && self.path_constraints.is_empty()
            && self.headers.dst_prefixes.is_empty()
            && starts.len() == 1
            && FactoredReachabilityEngine::is_eligible(dataplane)
            && let Some(witnesses) = self.try_factored_witnesses(dataplane, &starts[0], max_hops)
        {
            let start = &starts[0];
            let start_label = format_start_location(start);
            let mut rows = Vec::with_capacity(witnesses.len());
            let mut all_traces = Vec::new();
            for (&disp, &witness) in &witnesses {
                if !self.actions.is_empty() && !self.actions.contains(&disp) {
                    continue;
                }
                let traces = trace_engine.trace(start, witness);
                let row_verdict =
                    if has_any_residuals && traces_touch_residual_device(snapshot, &traces) {
                        UnknownsLedger::for_traces(snapshot, &traces).verdict
                    } else {
                        EpistemicVerdict::Proven
                    };
                let sample_hops = traces
                    .iter()
                    .find(|t| t.disposition == disp)
                    .or_else(|| traces.first())
                    .map_or(AnswerValue::Null, trace_hops_to_value);
                let trace_count = traces.len();
                if build_ledger {
                    all_traces.extend(traces);
                }
                rows.push(
                    AnswerRow::new()
                        .with_value("start_location", start_label.clone())
                        .with_value("disposition", disposition_name(disp))
                        .with_value("witness_flow", flow_to_value(witness))
                        .with_value("trace_count", trace_count)
                        .with_value("sample_hops", sample_hops)
                        .with_value("epistemic_verdict", row_verdict.as_str()),
                );
            }
            let ledger = build_ledger.then(|| UnknownsLedger::for_traces(snapshot, &all_traces));
            return Ok((
                AnswerTable::new("reachability", columns).with_rows(rows),
                ledger,
            ));
        }

        let max_bdd_nodes = self.max_bdd_nodes.unwrap_or(DEFAULT_MAX_BDD_NODES);
        let workers = if starts.len() >= 16 {
            std::thread::available_parallelism()
                .map_or(1, std::num::NonZeroUsize::get)
                .min(starts.len() / 8)
                .max(1)
        } else {
            1
        };

        let eval_chunk =
            |chunk: &[StartLocation]| -> Result<(Vec<AnswerRow>, Vec<Trace>), QuestionError> {
                let mut arena = BddArena::with_max_nodes(max_bdd_nodes);
                let header_bdd = self.headers.encode(&mut arena)?;
                let mut sym_engine = SymbolicReachabilityEngine::new(dataplane)
                    .with_max_hops(max_hops)
                    .with_ignore_filters(self.ignore_filters);
                if !self.path_constraints.is_empty() {
                    sym_engine = sym_engine.with_path_constraints(&self.path_constraints);
                }
                let all_results = sym_engine.reachability_many(&mut arena, chunk, header_bdd)?;
                let mut local_rows = Vec::with_capacity(chunk.len());
                let mut local_traces = Vec::new();
                for (start, result) in chunk.iter().zip(all_results.iter()) {
                    let start_label = format_start_location(start);
                    for (&disp, &bdd) in result.dispositions() {
                        if !self.actions.is_empty() && !self.actions.contains(&disp) {
                            continue;
                        }
                        if let Some(witness) = HeaderSpace::sat_flow(&arena, bdd) {
                            let traces = trace_engine.trace(start, witness);
                            let row_verdict = if has_any_residuals
                                && traces_touch_residual_device(snapshot, &traces)
                            {
                                UnknownsLedger::for_traces(snapshot, &traces).verdict
                            } else {
                                EpistemicVerdict::Proven
                            };
                            let sample_hops = traces
                                .iter()
                                .find(|t| t.disposition == disp)
                                .or_else(|| traces.first())
                                .map_or(AnswerValue::Null, trace_hops_to_value);
                            let trace_count = traces.len();
                            if build_ledger {
                                local_traces.extend(traces);
                            }
                            local_rows.push(
                                AnswerRow::new()
                                    .with_value("start_location", start_label.clone())
                                    .with_value("disposition", disposition_name(disp))
                                    .with_value("witness_flow", flow_to_value(witness))
                                    .with_value("trace_count", trace_count)
                                    .with_value("sample_hops", sample_hops)
                                    .with_value("epistemic_verdict", row_verdict.as_str()),
                            );
                        }
                    }
                }
                Ok((local_rows, local_traces))
            };

        let (rows, all_traces) = if workers <= 1 {
            eval_chunk(&starts)?
        } else {
            let chunk_len = starts.len().div_ceil(workers);
            std::thread::scope(|scope| {
                let handles: Vec<_> = starts
                    .chunks(chunk_len)
                    .map(|chunk| scope.spawn(move || eval_chunk(chunk)))
                    .collect();
                let mut combined_rows = Vec::with_capacity(starts.len());
                let mut combined_traces = Vec::new();
                for handle in handles {
                    let (part_rows, part_traces) = handle
                        .join()
                        .unwrap_or_else(|e| std::panic::resume_unwind(e))?;
                    combined_rows.extend(part_rows);
                    if build_ledger {
                        combined_traces.extend(part_traces);
                    }
                }
                Ok::<(Vec<AnswerRow>, Vec<Trace>), QuestionError>((combined_rows, combined_traces))
            })?
        };

        let ledger = build_ledger.then(|| UnknownsLedger::for_traces(snapshot, &all_traces));
        Ok((
            AnswerTable::new("reachability", columns).with_rows(rows),
            ledger,
        ))
    }

    fn try_factored_witnesses(
        &self,
        dataplane: &Dataplane,
        start: &StartLocation,
        max_hops: usize,
    ) -> Option<BTreeMap<FlowDisposition, Flow>> {
        let factored = FactoredReachabilityEngine::new(dataplane).with_max_hops(max_hops);
        if self.headers.is_explicitly_ipv4() {
            let mut fdd_arena = FddArena::new();
            let header_fdd = self.headers.encode_ipv4_fdd(&mut fdd_arena)?;
            return Some(
                factored
                    .reachability(start, fdd_arena, header_fdd)
                    .witnesses,
            );
        }
        if self.headers.is_explicitly_ipv6() {
            let mut fdd_arena = FddArena::new();
            let header_fdd = self.headers.encode_ipv6_fdd(&mut fdd_arena)?;
            return Some(
                factored
                    .reachability_v6(start, fdd_arena, header_fdd)
                    .witnesses,
            );
        }
        if self.headers.is_unconstrained_dual_stack() {
            let mut v4_arena = FddArena::new();
            let v4_fdd = self.headers.encode_ipv4_fdd(&mut v4_arena)?;
            let mut v6_arena = FddArena::new();
            let v6_fdd = self.headers.encode_ipv6_fdd(&mut v6_arena)?;
            let mut merged = factored.reachability(start, v4_arena, v4_fdd).witnesses;
            let v6_res = factored.reachability_v6(start, v6_arena, v6_fdd);
            for (disp, flow) in v6_res.witnesses {
                merged.entry(disp).or_insert(flow);
            }
            return Some(merged);
        }
        None
    }
}

fn traces_touch_residual_device(snapshot: &NetworkSnapshot, traces: &[Trace]) -> bool {
    traces.iter().any(|t| {
        t.hops.iter().any(|h| {
            snapshot.devices().get(&h.node).is_some_and(|d| {
                d.residual
                    .tree
                    .get(d.residual.tree.root)
                    .is_some_and(|root| !root.children.is_empty())
            })
        })
    })
}

/// Batfish-analogous two-snapshot `differentialReachability` question.
///
/// Compares reachability between a reference snapshot (e.g. running config) and a
/// candidate snapshot (e.g. `HConfig.future(remediation)`), surfacing concrete
/// witness flows whose reachability was gained or lost.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DifferentialReachabilityQuestion {
    /// Start locations to compare (empty defaults to union of nodes/hosts in both snapshots).
    pub start_locations: Vec<StartLocation>,
    /// Symbolic packet header constraint.
    pub headers: HeaderConstraint,
    /// Target dispositions considered "reachable" (defaults to successful deliveries).
    pub target_dispositions: Vec<FlowDisposition>,
    /// Optional hop-count cap override.
    pub max_hops: Option<usize>,
    /// Optional BDD node budget override.
    pub max_bdd_nodes: Option<usize>,
}

impl Default for DifferentialReachabilityQuestion {
    fn default() -> Self {
        Self {
            start_locations: Vec::new(),
            headers: HeaderConstraint::default(),
            target_dispositions: vec![
                FlowDisposition::Accepted,
                FlowDisposition::DeliveredToSubnet,
                FlowDisposition::ExitsNetwork,
            ],
            max_hops: None,
            max_bdd_nodes: None,
        }
    }
}

impl DifferentialReachabilityQuestion {
    /// Creates a new [`DifferentialReachabilityQuestion`] targeting successful dispositions.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a [`StartLocation`] to compare across both snapshots.
    #[must_use]
    pub fn with_start_location(mut self, start: StartLocation) -> Self {
        self.start_locations.push(start);
        self
    }

    /// Sets the [`HeaderConstraint`] restricting analyzed packets.
    #[must_use]
    pub fn with_headers(mut self, headers: HeaderConstraint) -> Self {
        self.headers = headers;
        self
    }

    /// Overrides the target dispositions considered "reachable".
    #[must_use]
    pub fn with_target_dispositions(mut self, dispositions: Vec<FlowDisposition>) -> Self {
        self.target_dispositions = dispositions;
        self
    }

    /// Overrides the maximum hop count per symbolic path.
    #[must_use]
    pub const fn with_max_hops(mut self, max_hops: usize) -> Self {
        self.max_hops = Some(max_hops);
        self
    }

    /// Overrides the BDD node budget.
    #[must_use]
    pub const fn with_max_bdd_nodes(mut self, max_bdd_nodes: usize) -> Self {
        self.max_bdd_nodes = Some(max_bdd_nodes);
        self
    }

    /// Convenience helper compiling both [`NetworkSnapshot`]s into [`Dataplane`]s and running [`Self::execute`].
    ///
    /// # Errors
    /// Returns [`QuestionError::BddLimit`] if BDD allocation exceeds the configured budget.
    pub fn execute_snapshots(
        &self,
        reference: &NetworkSnapshot,
        candidate: &NetworkSnapshot,
    ) -> Result<AnswerTable, QuestionError> {
        let ref_dp = Dataplane::from_snapshot_lazy(reference);
        let cand_dp = Dataplane::from_snapshot_lazy(candidate);
        self.execute(&ref_dp, &cand_dp)
    }

    /// Compares `reference` against `candidate` and returns a sorted [`AnswerTable`]
    /// containing one row per reachability regression or gain.
    ///
    /// # Errors
    /// Returns [`QuestionError::BddLimit`] if BDD allocation exceeds the configured budget.
    #[allow(clippy::too_many_lines)]
    pub fn execute(
        &self,
        reference: &Dataplane,
        candidate: &Dataplane,
    ) -> Result<AnswerTable, QuestionError> {
        const DIFF_BATCH_SIZE: usize = 64;
        let max_hops = self.max_hops.unwrap_or(MAX_TRACEROUTE_HOPS);
        let max_bdd_nodes = self.max_bdd_nodes.unwrap_or(DEFAULT_MAX_BDD_NODES);

        let starts = if self.start_locations.is_empty() {
            let mut merged = BTreeSet::new();
            for loc in default_start_locations(reference.snapshot()) {
                merged.insert(loc);
            }
            for loc in default_start_locations(candidate.snapshot()) {
                merged.insert(loc);
            }
            merged.into_iter().collect()
        } else {
            self.start_locations.clone()
        };

        let columns = vec![
            AnswerColumn::new("start_location", AnswerColumnType::String),
            AnswerColumn::new("change", AnswerColumnType::String),
            AnswerColumn::new("reference_disposition", AnswerColumnType::String),
            AnswerColumn::new("candidate_disposition", AnswerColumnType::String),
            AnswerColumn::new("witness_flow", AnswerColumnType::Object),
        ];

        if starts.is_empty() {
            let mut arena = BddArena::with_max_nodes(max_bdd_nodes);
            let _ = self.headers.encode(&mut arena)?;
            return Ok(AnswerTable::new("differential_reachability", columns));
        }

        let ref_sym = SymbolicReachabilityEngine::new(reference).with_max_hops(max_hops);
        let cand_sym = SymbolicReachabilityEngine::new(candidate).with_max_hops(max_hops);
        let ref_trace = TracerouteEngine::new(reference).with_max_hops(max_hops);
        let cand_trace = TracerouteEngine::new(candidate).with_max_hops(max_hops);

        let eval_chunk = |chunk: &[StartLocation]| -> Result<Vec<AnswerRow>, QuestionError> {
            let mut arena = BddArena::with_max_nodes(max_bdd_nodes);
            let header_bdd = self.headers.encode(&mut arena)?;
            let ref_results = ref_sym.reachability_many(&mut arena, chunk, header_bdd)?;
            let cand_results = cand_sym.reachability_many(&mut arena, chunk, header_bdd)?;

            let mut local_rows = Vec::new();
            for ((start, ref_res), cand_res) in chunk
                .iter()
                .zip(ref_results.iter())
                .zip(cand_results.iter())
            {
                let ref_target = ref_res.union_for(&mut arena, &self.target_dispositions)?;
                let cand_target = cand_res.union_for(&mut arena, &self.target_dispositions)?;
                if ref_target == cand_target {
                    continue;
                }

                let increased = arena.diff(cand_target, ref_target)?;
                let decreased = arena.diff(ref_target, cand_target)?;
                let start_label = format_start_location(start);

                if !increased.is_false()
                    && let Some(witness) = HeaderSpace::sat_flow(&arena, increased)
                {
                    local_rows.push(build_diff_row(
                        &start_label,
                        "increased",
                        witness,
                        start,
                        &ref_trace,
                        &cand_trace,
                    ));
                }
                if !decreased.is_false()
                    && let Some(witness) = HeaderSpace::sat_flow(&arena, decreased)
                {
                    local_rows.push(build_diff_row(
                        &start_label,
                        "decreased",
                        witness,
                        start,
                        &ref_trace,
                        &cand_trace,
                    ));
                }
            }
            Ok(local_rows)
        };

        let workers = if starts.len() >= 16 {
            std::thread::available_parallelism()
                .map_or(1, std::num::NonZeroUsize::get)
                .min(starts.len() / 8)
                .max(1)
        } else {
            1
        };

        let rows = if workers <= 1 {
            let mut combined = Vec::new();
            for chunk in starts.chunks(DIFF_BATCH_SIZE) {
                combined.extend(eval_chunk(chunk)?);
            }
            combined
        } else {
            let chunk_len = starts.len().div_ceil(workers).min(DIFF_BATCH_SIZE);
            std::thread::scope(|scope| {
                let handles: Vec<_> = starts
                    .chunks(chunk_len)
                    .map(|chunk| scope.spawn(move || eval_chunk(chunk)))
                    .collect();
                let mut combined = Vec::new();
                for handle in handles {
                    let part = handle
                        .join()
                        .unwrap_or_else(|e| std::panic::resume_unwind(e))?;
                    combined.extend(part);
                }
                Ok::<Vec<AnswerRow>, QuestionError>(combined)
            })?
        };

        Ok(AnswerTable::new("differential_reachability", columns).with_rows(rows))
    }
}

fn build_diff_row(
    start_label: &str,
    change: &str,
    witness: Flow,
    start: &StartLocation,
    ref_trace: &TracerouteEngine<'_>,
    cand_trace: &TracerouteEngine<'_>,
) -> AnswerRow {
    let ref_disp = ref_trace
        .trace(start, witness)
        .first()
        .map(|t| disposition_name(t.disposition));
    let cand_disp = cand_trace
        .trace(start, witness)
        .first()
        .map(|t| disposition_name(t.disposition));

    AnswerRow::new()
        .with_value("start_location", start_label)
        .with_value("change", change)
        .with_value("reference_disposition", ref_disp)
        .with_value("candidate_disposition", cand_disp)
        .with_value("witness_flow", flow_to_value(witness))
}

// ============================================================================
// 3. TestFiltersQuestion, FilterLineReachabilityQuestion, SearchFiltersQuestion
// ============================================================================

/// Batfish-analogous `testFilters` question evaluating a concrete [`Flow`] against ACLs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TestFiltersQuestion {
    /// Device name filter (empty matches all devices).
    pub nodes: Vec<String>,
    /// ACL name filter (empty matches all ACLs of the flow's address family).
    pub filters: Vec<String>,
    /// Concrete packet header to evaluate.
    pub flow: Flow,
}

impl TestFiltersQuestion {
    /// Creates a new [`TestFiltersQuestion`] for `flow`.
    pub const fn new(flow: Flow) -> Self {
        Self {
            nodes: Vec::new(),
            filters: Vec::new(),
            flow,
        }
    }

    /// Restricts evaluation to the given device names.
    #[must_use]
    pub fn with_nodes(mut self, nodes: Vec<String>) -> Self {
        self.nodes = nodes;
        self
    }

    /// Restricts evaluation to the given ACL names.
    #[must_use]
    pub fn with_filters(mut self, filters: Vec<String>) -> Self {
        self.filters = filters;
        self
    }

    /// Validates that port constraints (`src_port` / `dst_port`) on [`Self::flow`]
    /// are paired with a port-bearing IP protocol (`TCP` = 6, `UDP` = 17, or
    /// `SCTP` = 132).
    ///
    /// # Errors
    /// Returns [`QuestionError::InvalidParameter`] with an actionable diagnostic
    /// when non-zero ports are supplied for a non-TCP/UDP/SCTP protocol.
    pub fn validate(&self) -> Result<(), QuestionError> {
        if let Some(msg) = flow_port_protocol_diagnostic(self.flow) {
            return Err(QuestionError::InvalidParameter(msg));
        }
        Ok(())
    }

    /// Validates a [`HeaderConstraint`] intended for `testFilters`, rejecting
    /// port constraints (`src_ports` / `dst_ports`) that do not narrow
    /// `ip_protocols` exclusively to `TCP` (6), `UDP` (17), or `SCTP` (132).
    ///
    /// # Errors
    /// Returns [`QuestionError::InvalidParameter`] with an actionable diagnostic
    /// when ports are constrained without narrowing IP protocols to TCP/UDP/SCTP.
    pub fn validate_header_constraint(headers: &HeaderConstraint) -> Result<(), QuestionError> {
        let has_ports = !headers.src_ports.is_empty() || !headers.dst_ports.is_empty();
        if !has_ports {
            return Ok(());
        }
        if headers.ip_protocols.is_empty() {
            return Err(QuestionError::InvalidParameter(
                "testFilters port constraint (src_ports/dst_ports) requires narrowing \
                 ip_protocols to TCP (6), UDP (17), or SCTP (132)"
                    .to_string(),
            ));
        }
        let non_port_protos: Vec<u8> = headers
            .ip_protocols
            .iter()
            .copied()
            .filter(|&p| !is_port_bearing_protocol(p))
            .collect();
        if !non_port_protos.is_empty() {
            return Err(QuestionError::InvalidParameter(format!(
                "testFilters port constraint (src_ports/dst_ports) is incompatible with \
                 IP protocol(s) {non_port_protos:?}; narrow ip_protocols to TCP (6), UDP (17), or SCTP (132)"
            )));
        }
        Ok(())
    }

    /// Validates [`Self::flow`] via [`Self::validate`] and then evaluates matching ACLs.
    ///
    /// # Errors
    /// Returns [`QuestionError::InvalidParameter`] if port constraints are given
    /// without narrowing `ip_protocol` to `TCP` (6), `UDP` (17), or `SCTP` (132).
    pub fn execute_checked(
        &self,
        snapshot: &NetworkSnapshot,
    ) -> Result<AnswerTable, QuestionError> {
        self.validate()?;
        Ok(self.execute(snapshot))
    }

    /// Evaluates matching ACLs across `snapshot` and returns a sorted [`AnswerTable`].
    pub fn execute(&self, snapshot: &NetworkSnapshot) -> AnswerTable {
        let columns = vec![
            AnswerColumn::new("node", AnswerColumnType::String),
            AnswerColumn::new("filter_name", AnswerColumnType::String),
            AnswerColumn::new("address_family", AnswerColumnType::String),
            AnswerColumn::new("action", AnswerColumnType::String),
            AnswerColumn::new("matched_line", AnswerColumnType::Integer),
            AnswerColumn::new("matched_line_name", AnswerColumnType::String),
            AnswerColumn::new("flow", AnswerColumnType::Object),
            AnswerColumn::new("diagnostic", AnswerColumnType::String),
        ];

        let diagnostic = flow_port_protocol_diagnostic(self.flow);
        let is_v4 = matches!(
            (self.flow.src_ip, self.flow.dst_ip),
            (IpAddr::V4(_), IpAddr::V4(_))
        );
        let is_v6 = matches!(
            (self.flow.src_ip, self.flow.dst_ip),
            (IpAddr::V6(_), IpAddr::V6(_))
        );
        let flow_val = flow_to_value(self.flow);
        let mut rows = Vec::new();

        for (node_name, device) in snapshot.devices() {
            if !matches_filter_list(&self.nodes, node_name) {
                continue;
            }
            if is_v4 {
                for (acl_name, acl) in device.neutral.ipv4_acls_or_empty() {
                    if !matches_filter_list(&self.filters, acl_name) {
                        continue;
                    }
                    let expanded = expand_object_groups_cow(&device.neutral, acl);
                    let res = test_filter(&expanded, self.flow);
                    rows.push(
                        AnswerRow::new()
                            .with_value("node", node_name.clone())
                            .with_value("filter_name", acl_name.clone())
                            .with_value("address_family", "ipv4")
                            .with_value("action", acl_action_name(res.action))
                            .with_value("matched_line", res.matched_line)
                            .with_value("matched_line_name", res.matched_line_name)
                            .with_value("flow", flow_val.clone())
                            .with_value("diagnostic", diagnostic.clone()),
                    );
                }
            }
            if is_v6 {
                for (acl_name, acl) in device.neutral.ipv6_acls_or_empty() {
                    if !matches_filter_list(&self.filters, acl_name) {
                        continue;
                    }
                    let expanded = expand_ipv6_object_groups_cow(&device.neutral, acl);
                    let res = test_ipv6_filter(&expanded, self.flow);
                    rows.push(
                        AnswerRow::new()
                            .with_value("node", node_name.clone())
                            .with_value("filter_name", acl_name.clone())
                            .with_value("address_family", "ipv6")
                            .with_value("action", acl_action_name(res.action))
                            .with_value("matched_line", res.matched_line)
                            .with_value("matched_line_name", res.matched_line_name)
                            .with_value("flow", flow_val.clone())
                            .with_value("diagnostic", diagnostic.clone()),
                    );
                }
            }
        }

        AnswerTable::new("test_filters", columns).with_rows(rows)
    }
}

const fn is_port_bearing_protocol(ip_protocol: u8) -> bool {
    matches!(ip_protocol, 6 | 17 | 132)
}

fn flow_port_protocol_diagnostic(flow: Flow) -> Option<String> {
    let has_ports = flow.src_port != 0 || flow.dst_port != 0;
    if has_ports && !is_port_bearing_protocol(flow.ip_protocol) {
        Some(format!(
            "port constraint (src_port={}, dst_port={}) given without narrowing ip_protocol \
             (currently {}); narrow ip_protocol to TCP (6), UDP (17), or SCTP (132)",
            flow.src_port, flow.dst_port, flow.ip_protocol
        ))
    } else {
        None
    }
}

/// Batfish-analogous `filterLineReachability` question detecting shadowed or
/// independently unmatchable ACL lines via BDD analysis.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FilterLineReachabilityQuestion {
    /// Device name filter (empty matches all devices).
    pub nodes: Vec<String>,
    /// ACL name filter (empty matches all IPv4 and IPv6 ACLs).
    pub filters: Vec<String>,
    /// Optional BDD node budget override.
    pub max_bdd_nodes: Option<usize>,
}

impl FilterLineReachabilityQuestion {
    /// Creates a new [`FilterLineReachabilityQuestion`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Restricts analysis to the given device names.
    #[must_use]
    pub fn with_nodes(mut self, nodes: Vec<String>) -> Self {
        self.nodes = nodes;
        self
    }

    /// Restricts analysis to the given ACL names.
    #[must_use]
    pub fn with_filters(mut self, filters: Vec<String>) -> Self {
        self.filters = filters;
        self
    }

    /// Overrides the BDD node budget.
    #[must_use]
    pub const fn with_max_bdd_nodes(mut self, max_bdd_nodes: usize) -> Self {
        self.max_bdd_nodes = Some(max_bdd_nodes);
        self
    }

    /// Runs shadowed-line analysis across matching ACLs in `snapshot`.
    ///
    /// # Errors
    /// Returns [`QuestionError::BddLimit`] if BDD allocation exceeds the configured budget.
    pub fn execute(&self, snapshot: &NetworkSnapshot) -> Result<AnswerTable, QuestionError> {
        let max_nodes = self.max_bdd_nodes.unwrap_or(DEFAULT_MAX_BDD_NODES);
        let columns = vec![
            AnswerColumn::new("node", AnswerColumnType::String),
            AnswerColumn::new("filter_name", AnswerColumnType::String),
            AnswerColumn::new("address_family", AnswerColumnType::String),
            AnswerColumn::new("unreachable_line_index", AnswerColumnType::Integer),
            AnswerColumn::new("unreachable_line_name", AnswerColumnType::String),
            AnswerColumn::new("blocking_lines", AnswerColumnType::List),
            AnswerColumn::new("independently_unmatchable", AnswerColumnType::Boolean),
        ];

        let dedup = collect_deduplicated_acls(snapshot, &self.nodes, &self.filters, true, true);
        let v4_results: Vec<Vec<hier_config_dataplane::ShadowedLine>> =
            solve_parallel_items(&dedup.unique_v4, |acl| {
                let mut bdd = BddArena::with_max_nodes(max_nodes);
                filter_line_reachability(&mut bdd, acl).map_err(QuestionError::from)
            })?;
        let v6_results: Vec<Vec<hier_config_dataplane::ShadowedLine>> =
            solve_parallel_items(&dedup.unique_v6, |acl| {
                let mut bdd = BddArena::with_max_nodes(max_nodes);
                ipv6_filter_line_reachability(&mut bdd, acl).map_err(QuestionError::from)
            })?;

        let mut v4_pos = 0usize;
        let mut v6_pos = 0usize;
        let mut zone_cache: ShadowedCache<ResolvedZoneRuleKey> = BTreeMap::new();
        let mut rows = Vec::new();
        for (node_name, device) in snapshot.devices() {
            if !matches_filter_list(&self.nodes, node_name) {
                continue;
            }
            push_shadowed_rows(
                node_name,
                "ipv4",
                &dedup.v4_refs,
                &v4_results,
                &mut v4_pos,
                &mut rows,
            );
            push_shadowed_rows(
                node_name,
                "ipv6",
                &dedup.v6_refs,
                &v6_results,
                &mut v6_pos,
                &mut rows,
            );
            if !device.neutral.zone_policies().is_empty() {
                self.append_zone_policy_shadowed_rows(
                    node_name,
                    &device.neutral,
                    snapshot.resolutions(),
                    max_nodes,
                    &mut zone_cache,
                    &mut rows,
                )?;
            }
        }

        Ok(AnswerTable::new("filter_line_reachability", columns).with_rows(rows))
    }

    fn append_zone_policy_shadowed_rows(
        &self,
        node_name: &str,
        model: &hier_config_ir::NeutralConfig,
        resolutions: &hier_config_topology::RuntimeResolutions,
        max_nodes: usize,
        zone_cache: &mut ShadowedCache<ResolvedZoneRuleKey>,
        rows: &mut Vec<AnswerRow>,
    ) -> Result<(), QuestionError> {
        for (src_zone, dst_zone) in collect_zone_policy_pairs(model) {
            let policy_name = format!("{src_zone}->{dst_zone}");
            if !matches_filter_list(&self.filters, &policy_name) {
                continue;
            }
            let key = resolve_zone_policy_key(model, src_zone, dst_zone, resolutions);
            if key.is_empty() {
                continue;
            }
            let bucket = zone_cache.entry(key.len()).or_default();
            let shadowed_lines = if let Some((_, cached)) =
                bucket.iter().find(|(cached_key, _)| cached_key == &key)
            {
                cached.clone()
            } else {
                let mut bdd = BddArena::with_max_nodes(max_nodes);
                let computed = zone_policy_line_reachability_with_resolutions(
                    &mut bdd,
                    model,
                    src_zone,
                    dst_zone,
                    Some(resolutions),
                )?;
                bucket.push((key, computed.clone()));
                computed
            };
            for shadowed in &shadowed_lines {
                rows.push(shadowed_line_row(
                    node_name,
                    &policy_name,
                    "zone_policy",
                    shadowed,
                ));
            }
        }
        Ok(())
    }
}

type ShadowedCache<L> = BTreeMap<usize, Vec<(Vec<L>, Vec<hier_config_dataplane::ShadowedLine>)>>;

#[derive(PartialEq, Eq)]
struct ResolvedZoneRuleKey {
    rule_index: usize,
    name: String,
    has_src_constraint: bool,
    src_prefixes: Vec<IrIpPrefix>,
    has_dst_constraint: bool,
    dst_prefixes: Vec<IrIpPrefix>,
    internet_services: Vec<String>,
    ip_protocols: Vec<hier_config_ir::IpProtocol>,
    dst_ports: Vec<hier_config_ir::PortRange>,
    has_app_constraint: bool,
    expanded_apps: Vec<String>,
    resolved_services: Vec<hier_config_ir::ServiceObjectEntry>,
}

fn collect_zone_policy_pairs(config: &hier_config_ir::NeutralConfig) -> BTreeSet<(&str, &str)> {
    let mut pairs = BTreeSet::new();
    for rule in config.zone_policies() {
        if !rule.enabled {
            continue;
        }
        let srcs: Vec<&str> = if rule.src_zones.is_empty() {
            vec!["any"]
        } else {
            rule.src_zones
                .iter()
                .map(|z| {
                    if z.eq_ignore_ascii_case("any") {
                        "any"
                    } else {
                        z
                    }
                })
                .collect()
        };
        let dsts: Vec<&str> = if rule.dst_zones.is_empty() {
            vec!["any"]
        } else {
            rule.dst_zones
                .iter()
                .map(|z| {
                    if z.eq_ignore_ascii_case("any") {
                        "any"
                    } else {
                        z
                    }
                })
                .collect()
        };
        for &s in &srcs {
            for &d in &dsts {
                pairs.insert((s, d));
            }
        }
    }
    pairs
}

fn resolve_zone_policy_key(
    config: &hier_config_ir::NeutralConfig,
    src_zone: &str,
    dst_zone: &str,
    resolutions: &hier_config_topology::RuntimeResolutions,
) -> Vec<ResolvedZoneRuleKey> {
    let mut key = Vec::new();
    for (idx, rule) in config.zone_policies().iter().enumerate() {
        if !rule.enabled || !rule.matches_zones(src_zone, dst_zone) {
            continue;
        }
        let has_src_constraint =
            !rule.src_prefixes.is_empty() || !rule.src_object_groups.is_empty();
        let mut src_prefixes = rule.src_prefixes.clone();
        for group in &rule.src_object_groups {
            src_prefixes.extend(resolve_network_object_group_with_resolutions(
                config,
                group,
                Some(resolutions),
            ));
        }

        let has_dst_constraint =
            !rule.dst_prefixes.is_empty() || !rule.dst_object_groups.is_empty();
        let mut dst_prefixes = rule.dst_prefixes.clone();
        for group in &rule.dst_object_groups {
            dst_prefixes.extend(resolve_network_object_group_with_resolutions(
                config,
                group,
                Some(resolutions),
            ));
        }

        let has_app_constraint = !rule.applications.is_empty();
        let mut expanded_apps = Vec::new();
        let mut resolved_services = Vec::new();
        let empty_apps = BTreeMap::new();
        let app_groups = config
            .security
            .as_deref()
            .map_or(&empty_apps, |s| &s.application_groups);
        for app in &rule.applications {
            for leaf in expand_application_name(app, app_groups) {
                if config
                    .security
                    .as_deref()
                    .is_some_and(|s| s.service_object_groups.contains_key(&leaf))
                {
                    resolved_services.extend(resolve_service_object_group(config, &leaf));
                } else {
                    expanded_apps.push(leaf);
                }
            }
        }

        key.push(ResolvedZoneRuleKey {
            rule_index: idx,
            name: rule.name.clone(),
            has_src_constraint,
            src_prefixes,
            has_dst_constraint,
            dst_prefixes,
            internet_services: rule.internet_services.iter().map(str::to_string).collect(),
            ip_protocols: rule.ip_protocols.clone(),
            dst_ports: rule.dst_ports.clone(),
            has_app_constraint,
            expanded_apps,
            resolved_services,
        });
    }
    key
}

fn shadowed_line_row(
    node_name: &str,
    acl_name: &str,
    family: &str,
    shadowed: &hier_config_dataplane::ShadowedLine,
) -> AnswerRow {
    let blocking: Vec<AnswerValue> = shadowed
        .blocking_lines
        .iter()
        .map(|&idx| AnswerValue::from(idx))
        .collect();
    AnswerRow::new()
        .with_value("node", node_name)
        .with_value("filter_name", acl_name)
        .with_value("address_family", family)
        .with_value("unreachable_line_index", shadowed.line_index)
        .with_value("unreachable_line_name", shadowed.line_name.clone())
        .with_value("blocking_lines", AnswerValue::List(blocking))
        .with_value(
            "independently_unmatchable",
            shadowed.independently_unmatchable,
        )
}

/// Batfish-analogous `searchFilters` question finding concrete packet witnesses
/// matching a header space that are permitted or denied by ACLs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchFiltersQuestion {
    /// Device name filter (empty matches all devices).
    pub nodes: Vec<String>,
    /// ACL name filter (empty matches all IPv4 and IPv6 ACLs).
    pub filters: Vec<String>,
    /// Packet header space to search.
    pub headers: HeaderConstraint,
    /// Target ACL action (`Permit` or `Deny`).
    pub action: AclAction,
    /// Optional BDD node budget override.
    pub max_bdd_nodes: Option<usize>,
}

impl SearchFiltersQuestion {
    /// Creates a new [`SearchFiltersQuestion`] searching for flows achieving `action`.
    pub fn new(action: AclAction) -> Self {
        Self {
            nodes: Vec::new(),
            filters: Vec::new(),
            headers: HeaderConstraint::default(),
            action,
            max_bdd_nodes: None,
        }
    }

    /// Restricts search to the given device names.
    #[must_use]
    pub fn with_nodes(mut self, nodes: Vec<String>) -> Self {
        self.nodes = nodes;
        self
    }

    /// Restricts search to the given ACL names.
    #[must_use]
    pub fn with_filters(mut self, filters: Vec<String>) -> Self {
        self.filters = filters;
        self
    }

    /// Sets the [`HeaderConstraint`] restricting searched packets.
    #[must_use]
    pub fn with_headers(mut self, headers: HeaderConstraint) -> Self {
        self.headers = headers;
        self
    }

    /// Overrides the BDD node budget.
    #[must_use]
    pub const fn with_max_bdd_nodes(mut self, max_bdd_nodes: usize) -> Self {
        self.max_bdd_nodes = Some(max_bdd_nodes);
        self
    }

    /// Searches matching ACLs across `snapshot` and returns one concrete witness row per match.
    ///
    /// # Errors
    /// Returns [`QuestionError::BddLimit`] if BDD allocation exceeds the configured budget.
    pub fn execute(&self, snapshot: &NetworkSnapshot) -> Result<AnswerTable, QuestionError> {
        let max_nodes = self.max_bdd_nodes.unwrap_or(DEFAULT_MAX_BDD_NODES);
        let columns = vec![
            AnswerColumn::new("node", AnswerColumnType::String),
            AnswerColumn::new("filter_name", AnswerColumnType::String),
            AnswerColumn::new("address_family", AnswerColumnType::String),
            AnswerColumn::new("action", AnswerColumnType::String),
            AnswerColumn::new("matched_line", AnswerColumnType::Integer),
            AnswerColumn::new("matched_line_name", AnswerColumnType::String),
            AnswerColumn::new("witness_flow", AnswerColumnType::Object),
        ];

        let dedup = collect_deduplicated_acls(
            snapshot,
            &self.nodes,
            &self.filters,
            header_allows_ipv4(&self.headers),
            header_allows_ipv6(&self.headers),
        );
        let v4_witnesses = solve_parallel_items(&dedup.unique_v4, |acl| {
            search_ipv4_acl_witness(acl, &self.headers, self.action, max_nodes)
        })?;
        let v6_witnesses = solve_parallel_items(&dedup.unique_v6, |acl| {
            search_ipv6_acl_witness(acl, &self.headers, self.action, max_nodes)
        })?;

        let mut v4_pos = 0usize;
        let mut v6_pos = 0usize;
        let mut rows = Vec::new();
        for node_name in snapshot.devices().keys() {
            if !matches_filter_list(&self.nodes, node_name) {
                continue;
            }
            push_witness_rows(
                node_name,
                "ipv4",
                &dedup.v4_refs,
                &v4_witnesses,
                &mut v4_pos,
                &mut rows,
            );
            push_witness_rows(
                node_name,
                "ipv6",
                &dedup.v6_refs,
                &v6_witnesses,
                &mut v6_pos,
                &mut rows,
            );
        }

        Ok(AnswerTable::new("search_filters", columns).with_rows(rows))
    }
}

struct DeduplicatedAcls<'a> {
    unique_v4: Vec<hier_config_ir::IpAccessList>,
    v4_refs: Vec<(&'a str, &'a str, usize)>,
    unique_v6: Vec<hier_config_ir::Ipv6AccessList>,
    v6_refs: Vec<(&'a str, &'a str, usize)>,
}

fn collect_deduplicated_acls<'a>(
    snapshot: &'a NetworkSnapshot,
    nodes: &[String],
    filters: &[String],
    allow_v4: bool,
    allow_v6: bool,
) -> DeduplicatedAcls<'a> {
    let mut unique_v4: Vec<hier_config_ir::IpAccessList> = Vec::new();
    let mut v4_index: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    let mut v4_refs: Vec<(&'a str, &'a str, usize)> = Vec::new();

    let mut unique_v6: Vec<hier_config_ir::Ipv6AccessList> = Vec::new();
    let mut v6_index: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    let mut v6_refs: Vec<(&'a str, &'a str, usize)> = Vec::new();

    for (node_name, device) in snapshot.devices() {
        if !matches_filter_list(nodes, node_name) {
            continue;
        }
        if allow_v4 {
            for (acl_name, acl) in device.neutral.ipv4_acls_or_empty() {
                if !matches_filter_list(filters, acl_name) {
                    continue;
                }
                let expanded = expand_object_groups_cow(&device.neutral, acl);
                let bucket = v4_index.entry(expanded.lines.len()).or_default();
                let uid = if let Some(&existing) = bucket
                    .iter()
                    .find(|&&u| unique_v4[u].lines == expanded.lines)
                {
                    existing
                } else {
                    let id = unique_v4.len();
                    unique_v4.push(expanded.into_owned());
                    bucket.push(id);
                    id
                };
                v4_refs.push((node_name.as_str(), acl_name.as_str(), uid));
            }
        }
        if allow_v6 {
            for (acl_name, acl) in device.neutral.ipv6_acls_or_empty() {
                if !matches_filter_list(filters, acl_name) {
                    continue;
                }
                let expanded = expand_ipv6_object_groups_cow(&device.neutral, acl);
                let bucket = v6_index.entry(expanded.lines.len()).or_default();
                let uid = if let Some(&existing) = bucket
                    .iter()
                    .find(|&&u| unique_v6[u].lines == expanded.lines)
                {
                    existing
                } else {
                    let id = unique_v6.len();
                    unique_v6.push(expanded.into_owned());
                    bucket.push(id);
                    id
                };
                v6_refs.push((node_name.as_str(), acl_name.as_str(), uid));
            }
        }
    }

    DeduplicatedAcls {
        unique_v4,
        v4_refs,
        unique_v6,
        v6_refs,
    }
}

fn push_shadowed_rows(
    node_name: &str,
    family: &str,
    refs: &[(&str, &str, usize)],
    results: &[Vec<hier_config_dataplane::ShadowedLine>],
    pos: &mut usize,
    rows: &mut Vec<AnswerRow>,
) {
    while let Some(&(n, acl_name, uid)) = refs.get(*pos)
        && n == node_name
    {
        for shadowed in &results[uid] {
            rows.push(shadowed_line_row(node_name, acl_name, family, shadowed));
        }
        *pos += 1;
    }
}

fn push_witness_rows(
    node_name: &str,
    family: &str,
    refs: &[(&str, &str, usize)],
    witnesses: &[Option<SearchFilterWitness>],
    pos: &mut usize,
    rows: &mut Vec<AnswerRow>,
) {
    while let Some(&(n, acl_name, uid)) = refs.get(*pos)
        && n == node_name
    {
        if let Some(hit) = &witnesses[uid] {
            rows.push(
                AnswerRow::new()
                    .with_value("node", node_name.to_owned())
                    .with_value("filter_name", acl_name.to_owned())
                    .with_value("address_family", family)
                    .with_value("action", acl_action_name(hit.action))
                    .with_value("matched_line", hit.matched_line)
                    .with_value("matched_line_name", hit.matched_line_name.clone())
                    .with_value("witness_flow", flow_to_value(hit.flow)),
            );
        }
        *pos += 1;
    }
}

#[derive(Debug, Clone)]
struct SearchFilterWitness {
    action: AclAction,
    matched_line: Option<usize>,
    matched_line_name: Option<String>,
    flow: Flow,
}

fn solve_parallel_items<T, R, F>(items: &[T], solve: F) -> Result<Vec<R>, QuestionError>
where
    T: Sync,
    R: Send,
    F: Fn(&T) -> Result<R, QuestionError> + Sync,
{
    if items.len() <= 1 {
        return items.iter().map(solve).collect();
    }
    let worker_count = std::thread::available_parallelism()
        .map_or(1, std::num::NonZeroUsize::get)
        .min(items.len());
    if worker_count <= 1 {
        return items.iter().map(solve).collect();
    }
    let chunk_size = items.len().div_ceil(worker_count);
    let mut results: Vec<R> = Vec::with_capacity(items.len());
    std::thread::scope(|scope| {
        let handles: Vec<_> = items
            .chunks(chunk_size)
            .map(|chunk| {
                let f = &solve;
                scope.spawn(move || {
                    chunk
                        .iter()
                        .map(f)
                        .collect::<Result<Vec<R>, QuestionError>>()
                })
            })
            .collect();
        for handle in handles {
            let chunk_res = match handle.join() {
                Ok(res) => res?,
                Err(payload) => std::panic::resume_unwind(payload),
            };
            results.extend(chunk_res);
        }
        Ok(results)
    })
}

fn header_allows_ipv4(headers: &HeaderConstraint) -> bool {
    if headers.ip_version == Some(IpVersion::V6) {
        return false;
    }
    if !headers.src_prefixes.is_empty()
        && !headers
            .src_prefixes
            .iter()
            .any(|p| matches!(p, HsIpPrefix::V4(_)))
    {
        return false;
    }
    if !headers.dst_prefixes.is_empty()
        && !headers
            .dst_prefixes
            .iter()
            .any(|p| matches!(p, HsIpPrefix::V4(_)))
    {
        return false;
    }
    true
}

fn header_allows_ipv6(headers: &HeaderConstraint) -> bool {
    if headers.ip_version == Some(IpVersion::V4) {
        return false;
    }
    if !headers.src_prefixes.is_empty()
        && !headers
            .src_prefixes
            .iter()
            .any(|p| matches!(p, HsIpPrefix::V6(_)))
    {
        return false;
    }
    if !headers.dst_prefixes.is_empty()
        && !headers
            .dst_prefixes
            .iter()
            .any(|p| matches!(p, HsIpPrefix::V6(_)))
    {
        return false;
    }
    true
}

fn intersect_v4_prefix_with_header(
    line_pfx: Option<hier_config_ir::Ipv4Prefix>,
    header_prefixes: &[HsIpPrefix],
) -> Option<Ipv4Addr> {
    let (l_lo, l_hi) = match line_pfx {
        Some(p) if p.prefix_len() <= 32 => {
            let net = p.network().to_bits();
            (net, net | !p.mask_bits())
        }
        Some(_) => return None,
        None => (0u32, u32::MAX),
    };
    if header_prefixes.is_empty() {
        return Some(Ipv4Addr::from_bits(l_lo));
    }
    for p in header_prefixes {
        if let HsIpPrefix::V4(hp) = *p {
            let h_net = hp.addr().to_bits();
            let h_mask = if hp.prefix_len() == 0 {
                0u32
            } else {
                !0u32 << (32 - hp.prefix_len())
            };
            let h_lo = h_net & h_mask;
            let h_hi = h_lo | !h_mask;
            let lo = l_lo.max(h_lo);
            let hi = l_hi.min(h_hi);
            if lo <= hi {
                return Some(Ipv4Addr::from_bits(lo));
            }
        }
    }
    None
}

fn intersect_ports_with_header(
    line_ports: &[hier_config_ir::PortRange],
    header_ports: &[HsPortRange],
) -> Option<u16> {
    if line_ports.is_empty() && header_ports.is_empty() {
        return Some(0);
    }
    if line_ports.is_empty() {
        return header_ports.first().map(|r| r.start());
    }
    if header_ports.is_empty() {
        return line_ports.first().map(|r| r.start());
    }
    for lp in line_ports {
        for hp in header_ports {
            let lo = lp.start().max(hp.start());
            let hi = lp.end().min(hp.end());
            if lo <= hi {
                return Some(lo);
            }
        }
    }
    None
}

fn intersect_u8_with_header(line_val: Option<u8>, header_vals: &[u8]) -> Option<u8> {
    match (line_val, header_vals.is_empty()) {
        (None, true) => Some(0),
        (None, false) => Some(header_vals[0]),
        (Some(v), true) => Some(v),
        (Some(v), false) => header_vals.contains(&v).then_some(v),
    }
}

const fn intersect_tcp_flags_with_header(
    line_flags: Option<hier_config_ir::TcpFlags>,
    header_flags: Option<TcpFlagsMatch>,
) -> Option<TcpFlags> {
    match (line_flags, header_flags) {
        (None, None) => Some(TcpFlags::NONE),
        (Some(lf), None) => Some(TcpFlags::from_bits(lf.value & lf.mask)),
        (None, Some(hf)) => Some(TcpFlags::from_bits(hf.value() & hf.mask())),
        (Some(lf), Some(hf)) => {
            let overlap = lf.mask & hf.mask();
            if (lf.value & overlap) != (hf.value() & overlap) {
                return None;
            }
            Some(TcpFlags::from_bits(
                (lf.value & lf.mask) | (hf.value() & hf.mask()),
            ))
        }
    }
}

/// Computes a concrete IPv4 witness [`Flow`] satisfying both `line` and
/// `headers` in `O(1)` without BDD allocation, or `None` iff their header
/// spaces are disjoint.
fn direct_ipv4_line_header_witness(
    line: &hier_config_ir::AclLine,
    headers: &HeaderConstraint,
) -> Option<Flow> {
    let src_ip = intersect_v4_prefix_with_header(line.src_prefix, &headers.src_prefixes)?;
    let dst_ip = intersect_v4_prefix_with_header(line.dst_prefix, &headers.dst_prefixes)?;
    let ip_protocol = intersect_u8_with_header(line.protocol.to_number(), &headers.ip_protocols)?;
    let src_port = intersect_ports_with_header(&line.src_ports, &headers.src_ports)?;
    let dst_port = intersect_ports_with_header(&line.dst_ports, &headers.dst_ports)?;
    let icmp_type = intersect_u8_with_header(line.icmp_type, &headers.icmp_types)?;
    let icmp_code = intersect_u8_with_header(line.icmp_code, &headers.icmp_codes)?;
    let tcp_flags = intersect_tcp_flags_with_header(line.tcp_flags, headers.tcp_flags)?;
    Some(Flow {
        src_ip: IpAddr::V4(src_ip),
        dst_ip: IpAddr::V4(dst_ip),
        ip_protocol,
        src_port,
        dst_port,
        icmp_type,
        icmp_code,
        tcp_flags,
    })
}

fn direct_ipv4_header_witness(headers: &HeaderConstraint) -> Option<Flow> {
    let src_ip = intersect_v4_prefix_with_header(None, &headers.src_prefixes)?;
    let dst_ip = intersect_v4_prefix_with_header(None, &headers.dst_prefixes)?;
    let ip_protocol = intersect_u8_with_header(None, &headers.ip_protocols)?;
    let src_port = intersect_ports_with_header(&[], &headers.src_ports)?;
    let dst_port = intersect_ports_with_header(&[], &headers.dst_ports)?;
    let icmp_type = intersect_u8_with_header(None, &headers.icmp_types)?;
    let icmp_code = intersect_u8_with_header(None, &headers.icmp_codes)?;
    let tcp_flags = intersect_tcp_flags_with_header(None, headers.tcp_flags)?;
    Some(Flow {
        src_ip: IpAddr::V4(src_ip),
        dst_ip: IpAddr::V4(dst_ip),
        ip_protocol,
        src_port,
        dst_port,
        icmp_type,
        icmp_code,
        tcp_flags,
    })
}

/// Short-circuit restricted top-down symbolic search for a single IPv4 ACL.
fn search_ipv4_acl_witness(
    acl: &hier_config_ir::IpAccessList,
    headers: &HeaderConstraint,
    target_action: AclAction,
    max_nodes: usize,
) -> Result<Option<SearchFilterWitness>, QuestionError> {
    let mut bdd_state: Option<(BddArena, BddId)> = None;

    for (idx, line) in acl.lines.iter().enumerate() {
        // Exact O(1) disjointness check before touching BDDs.
        let Some(direct_flow) = direct_ipv4_line_header_witness(line, headers) else {
            continue;
        };

        if bdd_state.is_none() {
            if line.action == target_action {
                return Ok(Some(SearchFilterWitness {
                    action: line.action,
                    matched_line: Some(idx),
                    matched_line_name: line.name.clone(),
                    flow: direct_flow,
                }));
            }
            // First overlapping opposite-action line: lazily initialize restricted BDD.
            let mut arena = BddArena::with_max_nodes(max_nodes);
            let v4_bdd = HeaderSpace::encode_ipv4_only(&mut arena)?;
            let header_bdd = headers.encode(&mut arena)?;
            let remaining = arena.and(v4_bdd, header_bdd)?;
            if !arena.is_sat(remaining) {
                return Ok(None);
            }
            bdd_state = Some((arena, remaining));
        }

        if let Some((arena, remaining)) = bdd_state.as_mut() {
            let line_bdd = encode_ipv4_acl_line(arena, line)?;
            let hit = arena.and(line_bdd, *remaining)?;
            if !arena.is_sat(hit) {
                continue;
            }
            if line.action == target_action {
                let witness = HeaderSpace::sat_flow(arena, hit)
                    .expect("satisfiable BDD must produce a concrete witness flow");
                return Ok(Some(SearchFilterWitness {
                    action: line.action,
                    matched_line: Some(idx),
                    matched_line_name: line.name.clone(),
                    flow: witness,
                }));
            }
            *remaining = arena.diff(*remaining, hit)?;
            if !arena.is_sat(*remaining) {
                return Ok(None);
            }
        }
    }

    if target_action == AclAction::Deny {
        if let Some((arena, remaining)) = &bdd_state {
            if let Some(witness) = HeaderSpace::sat_flow(arena, *remaining) {
                return Ok(Some(SearchFilterWitness {
                    action: AclAction::Deny,
                    matched_line: None,
                    matched_line_name: None,
                    flow: witness,
                }));
            }
        } else if let Some(witness) = direct_ipv4_header_witness(headers) {
            return Ok(Some(SearchFilterWitness {
                action: AclAction::Deny,
                matched_line: None,
                matched_line_name: None,
                flow: witness,
            }));
        }
    }

    Ok(None)
}

fn intersect_v6_prefix_with_header(
    line_pfx: Option<hier_config_ir::Ipv6Prefix>,
    header_prefixes: &[HsIpPrefix],
) -> Option<std::net::Ipv6Addr> {
    let (l_lo, l_hi) = match line_pfx {
        Some(p) if p.prefix_len() <= 128 => {
            let net = p.canonical().addr().to_bits();
            let mask = if p.prefix_len() == 0 {
                0u128
            } else {
                !0u128 << (128 - p.prefix_len())
            };
            (net, net | !mask)
        }
        Some(_) => return None,
        None => (0u128, u128::MAX),
    };
    if header_prefixes.is_empty() {
        return Some(std::net::Ipv6Addr::from_bits(l_lo));
    }
    for p in header_prefixes {
        if let HsIpPrefix::V6(hp) = *p {
            let h_net = hp.addr().to_bits();
            let h_mask = if hp.prefix_len() == 0 {
                0u128
            } else {
                !0u128 << (128 - hp.prefix_len())
            };
            let h_lo = h_net & h_mask;
            let h_hi = h_lo | !h_mask;
            let lo = l_lo.max(h_lo);
            let hi = l_hi.min(h_hi);
            if lo <= hi {
                return Some(std::net::Ipv6Addr::from_bits(lo));
            }
        }
    }
    None
}

fn direct_ipv6_line_header_witness(
    line: &hier_config_ir::Ipv6AclLine,
    headers: &HeaderConstraint,
) -> Option<Flow> {
    let src_ip = intersect_v6_prefix_with_header(line.src_prefix, &headers.src_prefixes)?;
    let dst_ip = intersect_v6_prefix_with_header(line.dst_prefix, &headers.dst_prefixes)?;
    let ip_protocol = intersect_u8_with_header(line.protocol.to_number(), &headers.ip_protocols)?;
    let src_port = intersect_ports_with_header(&line.src_ports, &headers.src_ports)?;
    let dst_port = intersect_ports_with_header(&line.dst_ports, &headers.dst_ports)?;
    let icmp_type = intersect_u8_with_header(line.icmp_type, &headers.icmp_types)?;
    let icmp_code = intersect_u8_with_header(line.icmp_code, &headers.icmp_codes)?;
    let tcp_flags = intersect_tcp_flags_with_header(line.tcp_flags, headers.tcp_flags)?;
    Some(Flow {
        src_ip: IpAddr::V6(src_ip),
        dst_ip: IpAddr::V6(dst_ip),
        ip_protocol,
        src_port,
        dst_port,
        icmp_type,
        icmp_code,
        tcp_flags,
    })
}

fn direct_ipv6_header_witness(headers: &HeaderConstraint) -> Option<Flow> {
    let src_ip = intersect_v6_prefix_with_header(None, &headers.src_prefixes)?;
    let dst_ip = intersect_v6_prefix_with_header(None, &headers.dst_prefixes)?;
    let ip_protocol = intersect_u8_with_header(None, &headers.ip_protocols)?;
    let src_port = intersect_ports_with_header(&[], &headers.src_ports)?;
    let dst_port = intersect_ports_with_header(&[], &headers.dst_ports)?;
    let icmp_type = intersect_u8_with_header(None, &headers.icmp_types)?;
    let icmp_code = intersect_u8_with_header(None, &headers.icmp_codes)?;
    let tcp_flags = intersect_tcp_flags_with_header(None, headers.tcp_flags)?;
    Some(Flow {
        src_ip: IpAddr::V6(src_ip),
        dst_ip: IpAddr::V6(dst_ip),
        ip_protocol,
        src_port,
        dst_port,
        icmp_type,
        icmp_code,
        tcp_flags,
    })
}

/// Short-circuit restricted top-down symbolic search for a single IPv6 ACL.
fn search_ipv6_acl_witness(
    acl: &hier_config_ir::Ipv6AccessList,
    headers: &HeaderConstraint,
    target_action: AclAction,
    max_nodes: usize,
) -> Result<Option<SearchFilterWitness>, QuestionError> {
    let mut bdd_state: Option<(BddArena, BddId)> = None;

    for (idx, line) in acl.lines.iter().enumerate() {
        let Some(direct_flow) = direct_ipv6_line_header_witness(line, headers) else {
            continue;
        };

        if bdd_state.is_none() {
            if line.action == target_action {
                return Ok(Some(SearchFilterWitness {
                    action: line.action,
                    matched_line: Some(idx),
                    matched_line_name: line.name.clone(),
                    flow: direct_flow,
                }));
            }
            let mut arena = BddArena::with_max_nodes(max_nodes);
            let v6_bdd = HeaderSpace::encode_ipv6_only(&mut arena)?;
            let header_bdd = headers.encode(&mut arena)?;
            let remaining = arena.and(v6_bdd, header_bdd)?;
            if !arena.is_sat(remaining) {
                return Ok(None);
            }
            bdd_state = Some((arena, remaining));
        }

        if let Some((arena, remaining)) = bdd_state.as_mut() {
            let line_bdd = encode_ipv6_acl_line(arena, line)?;
            let hit = arena.and(line_bdd, *remaining)?;
            if !arena.is_sat(hit) {
                continue;
            }
            if line.action == target_action {
                let witness = HeaderSpace::sat_flow(arena, hit)
                    .expect("satisfiable BDD must produce a concrete witness flow");
                return Ok(Some(SearchFilterWitness {
                    action: line.action,
                    matched_line: Some(idx),
                    matched_line_name: line.name.clone(),
                    flow: witness,
                }));
            }
            *remaining = arena.diff(*remaining, hit)?;
            if !arena.is_sat(*remaining) {
                return Ok(None);
            }
        }
    }

    if target_action == AclAction::Deny {
        if let Some((arena, remaining)) = &bdd_state {
            if let Some(witness) = HeaderSpace::sat_flow(arena, *remaining) {
                return Ok(Some(SearchFilterWitness {
                    action: AclAction::Deny,
                    matched_line: None,
                    matched_line_name: None,
                    flow: witness,
                }));
            }
        } else if let Some(witness) = direct_ipv6_header_witness(headers) {
            return Ok(Some(SearchFilterWitness {
                action: AclAction::Deny,
                matched_line: None,
                matched_line_name: None,
                flow: witness,
            }));
        }
    }

    Ok(None)
}

// ============================================================================
// 4. RoutesQuestion, EdgesQuestion, InterfacePropertiesQuestion
// ============================================================================

/// Batfish-analogous `routes` question inspecting active per-VRF RIB entries.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RoutesQuestion {
    /// Node name filter (empty matches all devices and hosts).
    pub nodes: Vec<String>,
    /// VRF name filter (empty matches all VRFs).
    pub vrfs: Vec<String>,
    /// Optional exact destination prefix filter.
    pub prefix: Option<IrIpPrefix>,
    /// Optional protocol filter (empty matches all protocols).
    pub protocols: Vec<RouteProtocol>,
    /// Optional maximum number of returned rows in canonical sorted order.
    pub limit: Option<usize>,
}

impl RoutesQuestion {
    /// Creates a new [`RoutesQuestion`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Restricts output to the given node names.
    #[must_use]
    pub fn with_nodes(mut self, nodes: Vec<String>) -> Self {
        self.nodes = nodes;
        self
    }

    /// Restricts output to the given VRF names.
    #[must_use]
    pub fn with_vrfs(mut self, vrfs: Vec<String>) -> Self {
        self.vrfs = vrfs;
        self
    }

    /// Restricts output to routes matching `prefix`.
    #[must_use]
    pub const fn with_prefix(mut self, prefix: IrIpPrefix) -> Self {
        self.prefix = Some(prefix);
        self
    }

    /// Restricts output to routes learned via `protocols`.
    #[must_use]
    pub fn with_protocols(mut self, protocols: Vec<RouteProtocol>) -> Self {
        self.protocols = protocols;
        self
    }

    /// Caps the maximum number of returned rows in canonical sorted order.
    #[must_use]
    pub const fn with_limit(mut self, limit: usize) -> Self {
        self.limit = Some(limit);
        self
    }

    /// Queries the compiled [`Dataplane`] packed RIBs without materializing full
    /// unpacked [`VrfRib`](hier_config_dataplane::VrfRib) caches and returns a
    /// canonically sorted columnar [`AnswerTable`].
    ///
    /// For large route tables (`> 2,048` rows), returns a lazily segmented
    /// [`AnswerTable`] backed directly by the [`Dataplane`]'s packed RIBs so
    /// chunk columnar buffers are only built on demand.
    #[allow(clippy::too_many_lines)]
    pub fn execute(&self, dataplane: &Dataplane) -> AnswerTable {
        const LAZY_THRESHOLD_ROWS: usize = 2_048;
        const LAZY_CHUNK_TARGET_ROWS: usize = 200_000;
        const LAZY_CHUNK_MAX_VRFS: usize = 1;
        const ROUTES_SCHEMA_COLS: &[&str] = &[
            "admin_distance",
            "metric",
            "network",
            "next_hop_interface",
            "next_hop_ip",
            "next_hop_type",
            "next_vrf",
            "node",
            "protocol",
            "tag",
            "vrf",
        ];

        let columns = vec![
            AnswerColumn::new("node", AnswerColumnType::String),
            AnswerColumn::new("vrf", AnswerColumnType::String),
            AnswerColumn::new("network", AnswerColumnType::String),
            AnswerColumn::new("protocol", AnswerColumnType::String),
            AnswerColumn::new("admin_distance", AnswerColumnType::Integer),
            AnswerColumn::new("metric", AnswerColumnType::Integer),
            AnswerColumn::new("next_hop_type", AnswerColumnType::String),
            AnswerColumn::new("next_hop_ip", AnswerColumnType::String),
            AnswerColumn::new("next_hop_interface", AnswerColumnType::String),
            AnswerColumn::new("next_vrf", AnswerColumnType::String),
            AnswerColumn::new("tag", AnswerColumnType::Integer),
        ];

        if self.limit == Some(0) {
            return AnswerTable::from_sorted_rows("routes", columns, Vec::new());
        }

        let arena = dataplane.route_arena();
        let target_prefix_id: Option<PrefixId> = if let Some(prefix) = self.prefix {
            let Some(id) = arena.prefixes.lookup(prefix) else {
                return AnswerTable::from_sorted_rows("routes", columns, Vec::new());
            };
            Some(id)
        } else {
            None
        };

        let schema = RowSchema::from_sorted_static(ROUTES_SCHEMA_COLS);

        let mut vrf_entries: Vec<PackedVrfChunkEntry<'_>> = Vec::new();
        let mut shared_count_cache: HashMap<(usize, usize), usize, FastBuildHasher> =
            HashMap::with_hasher(FastBuildHasher);
        let mut total_rows = 0usize;
        'collect: for (node_name, vrf_ribs) in dataplane.packed_ribs() {
            if !matches_filter_list(&self.nodes, node_name) {
                continue;
            }
            for (vrf_name, packed_rib) in vrf_ribs {
                if !matches_filter_list(&self.vrfs, vrf_name) {
                    continue;
                }
                let count = count_packed_rib_rows(
                    packed_rib,
                    arena,
                    target_prefix_id,
                    &self.protocols,
                    &mut shared_count_cache,
                );
                if count > 0 {
                    vrf_entries.push((node_name.as_str(), vrf_name.as_str(), packed_rib, count));
                    total_rows += count;
                    if self.limit.is_some_and(|lim| total_rows >= lim) {
                        break 'collect;
                    }
                }
            }
        }

        if vrf_entries.is_empty() {
            return AnswerTable::from_sorted_rows("routes", columns, Vec::new());
        }

        let effective_rows = self.limit.map_or(total_rows, |lim| total_rows.min(lim));
        if effective_rows <= LAZY_THRESHOLD_ROWS {
            let table = build_routes_columnar_chunk(
                &vrf_entries,
                arena,
                self.prefix,
                target_prefix_id,
                &self.protocols,
                self.limit,
                schema,
            );
            return AnswerTable::from_columnar("routes", columns, table);
        }

        // Partition filtered (node, vrf) entries into contiguous chunks so exact
        // deterministic `(node, vrf, ...)` order is preserved and each lazy chunk
        // stays bounded in RAM (~200K rows / <=32 VRFs).
        let target_rows = LAZY_CHUNK_TARGET_ROWS.min(effective_rows.div_ceil(4).max(1));
        let mut chunks: Vec<Vec<(String, String)>> = Vec::new();
        let mut chunk_ends: Vec<usize> = Vec::new();
        let mut cur_chunk: Vec<(String, String)> = Vec::new();
        let mut cur_rows = 0usize;
        let mut cumulative_rows = 0usize;

        for &(node_name, vrf_name, _, vrf_rows) in &vrf_entries {
            if !cur_chunk.is_empty()
                && (cur_rows + vrf_rows > target_rows || cur_chunk.len() >= LAZY_CHUNK_MAX_VRFS)
            {
                cumulative_rows += cur_rows;
                chunks.push(std::mem::take(&mut cur_chunk));
                chunk_ends.push(cumulative_rows.min(effective_rows));
                cur_rows = 0;
            }
            cur_chunk.push((node_name.to_owned(), vrf_name.to_owned()));
            cur_rows += vrf_rows;
        }
        if !cur_chunk.is_empty() {
            cumulative_rows += cur_rows;
            chunks.push(cur_chunk);
            chunk_ends.push(cumulative_rows.min(effective_rows));
        }

        let provider = Arc::new(PackedRoutesSegmentProvider {
            dataplane: dataplane.clone(),
            chunks,
            prefix_filter: self.prefix,
            target_prefix_id,
            protocols: self.protocols.clone(),
            schema,
            sorted_remote_cache: std::sync::Mutex::new(HashMap::with_hasher(FastBuildHasher)),
        });
        AnswerTable::new("routes", columns).with_lazy_segmented_columnar(
            provider,
            chunk_ends,
            effective_rows,
        )
    }
}

#[derive(Default, Clone, Copy)]
struct FastBuildHasher;

struct FastHasher(u64);

impl BuildHasher for FastBuildHasher {
    type Hasher = FastHasher;

    #[inline]
    fn build_hasher(&self) -> Self::Hasher {
        FastHasher(0)
    }
}

impl Hasher for FastHasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }

    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        let mut h = self.0;
        for &b in bytes {
            h = (h.rotate_left(5) ^ u64::from(b)).wrapping_mul(0x517c_c1b7_2722_0a95);
        }
        self.0 = h;
    }

    #[inline]
    fn write_u32(&mut self, i: u32) {
        self.0 = (self.0.rotate_left(5) ^ u64::from(i)).wrapping_mul(0x517c_c1b7_2722_0a95);
    }

    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.0 = (self.0.rotate_left(5) ^ i).wrapping_mul(0x517c_c1b7_2722_0a95);
    }
}

const fn route_protocol_index(protocol: RouteProtocol) -> usize {
    match protocol {
        RouteProtocol::Connected => 0,
        RouteProtocol::Static => 1,
        RouteProtocol::Ospf => 2,
        RouteProtocol::OspfInterArea => 3,
        RouteProtocol::OspfE1 => 4,
        RouteProtocol::OspfE2 => 5,
        RouteProtocol::IsisL1 => 6,
        RouteProtocol::IsisL2 => 7,
        RouteProtocol::EigrpInternal => 8,
        RouteProtocol::EigrpExternal => 9,
        RouteProtocol::Rip => 10,
        RouteProtocol::Ebgp => 11,
        RouteProtocol::Ibgp => 12,
        RouteProtocol::EvpnType5 => 13,
    }
}

type PackedVrfChunkEntry<'a> = (&'a str, &'a str, &'a PackedVrfRib, usize);

fn count_packed_rib_rows(
    packed_rib: &PackedVrfRib,
    arena: &RouteArena,
    target_prefix_id: Option<PrefixId>,
    protocols: &[RouteProtocol],
    shared_count_cache: &mut HashMap<(usize, usize), usize, FastBuildHasher>,
) -> usize {
    let neighbors_len = packed_rib.neighbors().len();
    let count_entry = |entry: &PackedRibEntry| -> usize {
        if !protocols.is_empty() && !protocols.contains(&entry.protocol()) {
            return 0;
        }
        if arena.prefixes.get(entry.prefix).is_none() {
            return 0;
        }
        let Some(nhs) = arena.next_hop_groups.get(entry.nh_group) else {
            return 0;
        };
        let mut count = 0usize;
        for &nh in nhs {
            if let CompactNextHop::Ip { neighbor } = nh
                && usize::from(neighbor.0) >= neighbors_len
            {
                continue;
            }
            count += 1;
        }
        count
    };

    if let Some(pid) = target_prefix_id {
        return packed_rib
            .lookup_prefix_id(pid)
            .iter()
            .map(count_entry)
            .sum();
    }

    if protocols.is_empty() {
        let shared = packed_rib.shared_remote();
        let key = (shared.as_ptr() as usize, neighbors_len);
        let shared_rows = *shared_count_cache
            .entry(key)
            .or_insert_with(|| shared.iter().map(count_entry).sum());
        let shadowed = packed_rib.shadowed_remote();
        let shadowed_rows: usize = if shadowed.is_empty() {
            0
        } else {
            shadowed
                .iter()
                .map(|&pid| {
                    let start =
                        hier_config_simd::partition_point_u32_key_simd(shared, pid.0, |entry| {
                            entry.prefix.0
                        });
                    let mut sum = 0usize;
                    let mut i = start;
                    while i < shared.len() && shared[i].prefix == pid {
                        sum += count_entry(&shared[i]);
                        i += 1;
                    }
                    sum
                })
                .sum()
        };
        let local_rows: usize = packed_rib.local_entries().iter().map(count_entry).sum();
        return shared_rows - shadowed_rows + local_rows;
    }

    packed_rib.iter().map(count_entry).sum()
}

struct PackedRoutesSegmentProvider {
    dataplane: Dataplane,
    chunks: Vec<Vec<(String, String)>>,
    prefix_filter: Option<IrIpPrefix>,
    target_prefix_id: Option<PrefixId>,
    protocols: Vec<RouteProtocol>,
    schema: Arc<RowSchema>,
    /// Per-`shared_remote.as_ptr()` indices sorted by ASCII prefix string, so repeated
    /// `row_at` calls across sibling devices avoid re-sorting 10k+ remote routes.
    sorted_remote_cache: std::sync::Mutex<HashMap<usize, Arc<[u32]>, FastBuildHasher>>,
}

impl fmt::Debug for PackedRoutesSegmentProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PackedRoutesSegmentProvider")
            .field("chunk_count", &self.chunks.len())
            .field("prefix_filter", &self.prefix_filter)
            .field("protocols", &self.protocols)
            .finish_non_exhaustive()
    }
}

impl LazyTableSegmentProvider for PackedRoutesSegmentProvider {
    fn chunk_count(&self) -> usize {
        self.chunks.len()
    }

    fn build_chunk(&self, chunk_idx: usize) -> Arc<ColumnarTable> {
        let arena = self.dataplane.route_arena();
        let packed_ribs = self.dataplane.packed_ribs();
        let entries: Vec<PackedVrfChunkEntry<'_>> = self.chunks[chunk_idx]
            .iter()
            .filter_map(|(node, vrf)| {
                let rib = packed_ribs.get(node)?.get(vrf)?;
                let est = match self.target_prefix_id {
                    Some(pid) => rib.lookup_prefix_id(pid).len(),
                    None => rib.len(),
                };
                Some((node.as_str(), vrf.as_str(), rib, est))
            })
            .collect();
        build_routes_columnar_chunk(
            &entries,
            arena,
            self.prefix_filter,
            self.target_prefix_id,
            &self.protocols,
            None,
            Arc::clone(&self.schema),
        )
    }

    #[allow(
        clippy::cognitive_complexity,
        clippy::too_many_lines,
        clippy::items_after_statements,
        clippy::type_complexity,
        clippy::similar_names
    )]
    fn row_at(&self, chunk_idx: usize, local_idx: usize) -> Option<AnswerRow> {
        let [(node_name, vrf_name)] = self.chunks.get(chunk_idx)?.as_slice() else {
            return None;
        };
        let arena = self.dataplane.route_arena();
        let rib = self.dataplane.packed_ribs().get(node_name)?.get(vrf_name)?;
        let neighbors = rib.neighbors();
        let ifaces = rib.ifaces();
        let next_vrfs = rib.next_vrfs();

        struct StackBuf {
            buf: [u8; 48],
            len: usize,
        }
        impl fmt::Write for StackBuf {
            fn write_str(&mut self, s: &str) -> fmt::Result {
                let bytes = s.as_bytes();
                let end = self.len + bytes.len();
                if end > self.buf.len() {
                    return Err(fmt::Error);
                }
                self.buf[self.len..end].copy_from_slice(bytes);
                self.len = end;
                Ok(())
            }
        }
        #[inline]
        const fn push_u8_dec(buf: &mut [u8; 48], pos: &mut usize, v: u8) {
            if v >= 100 {
                buf[*pos] = b'0' + (v / 100);
                *pos += 1;
                buf[*pos] = b'0' + ((v / 10) % 10);
                *pos += 1;
                buf[*pos] = b'0' + (v % 10);
            } else if v >= 10 {
                buf[*pos] = b'0' + (v / 10);
                *pos += 1;
                buf[*pos] = b'0' + (v % 10);
            } else {
                buf[*pos] = b'0' + v;
            }
            *pos += 1;
        }
        #[inline]
        fn fmt_pfx_stack(arena: &RouteArena, pid: PrefixId) -> StackBuf {
            let mut sb = StackBuf {
                buf: [0u8; 48],
                len: 0,
            };
            match arena.prefixes.get(pid) {
                Some(hier_config_ir::IpPrefix::V4(v4)) => {
                    let octs = v4.addr().octets();
                    let mut pos = 0usize;
                    push_u8_dec(&mut sb.buf, &mut pos, octs[0]);
                    sb.buf[pos] = b'.';
                    pos += 1;
                    push_u8_dec(&mut sb.buf, &mut pos, octs[1]);
                    sb.buf[pos] = b'.';
                    pos += 1;
                    push_u8_dec(&mut sb.buf, &mut pos, octs[2]);
                    sb.buf[pos] = b'.';
                    pos += 1;
                    push_u8_dec(&mut sb.buf, &mut pos, octs[3]);
                    sb.buf[pos] = b'/';
                    pos += 1;
                    push_u8_dec(&mut sb.buf, &mut pos, v4.prefix_len());
                    sb.len = pos;
                }
                Some(hier_config_ir::IpPrefix::V6(v6)) => {
                    use fmt::Write as _;
                    let _ = write!(&mut sb, "{v6}");
                }
                None => {}
            }
            sb
        }
        let decode_nh =
            |nh: CompactNextHop| -> (&'static str, Option<String>, Option<&str>, Option<&str>) {
                match nh {
                    CompactNextHop::Connected { iface } => (
                        "connected",
                        None,
                        Some(ifaces.get(usize::from(iface.0)).map_or("", String::as_str)),
                        None,
                    ),
                    CompactNextHop::Forward { iface, neighbor } => {
                        let if_s = ifaces.get(usize::from(iface.0)).map_or("", String::as_str);
                        if neighbor.is_none() {
                            ("interface", None, Some(if_s), None)
                        } else if let Some(&addr) = neighbors.get(usize::from(neighbor.0)) {
                            ("interface_and_ip", Some(addr.to_string()), Some(if_s), None)
                        } else {
                            ("interface", None, Some(if_s), None)
                        }
                    }
                    CompactNextHop::Ip { neighbor } => (
                        "ip",
                        neighbors
                            .get(usize::from(neighbor.0))
                            .map(ToString::to_string),
                        None,
                        None,
                    ),
                    CompactNextHop::Discard => ("discard", None, None, None),
                    CompactNextHop::NextVrf { vrf } => (
                        "next_vrf",
                        None,
                        None,
                        Some(next_vrfs.get(usize::from(vrf.0)).map_or("", String::as_str)),
                    ),
                }
            };
        let cmp_tie = |&(ea, nha): &(PackedRibEntry, CompactNextHop),
                       &(eb, nhb): &(PackedRibEntry, CompactNextHop)|
         -> Ordering {
            let proto_ord =
                route_protocol_name(ea.protocol()).cmp(route_protocol_name(eb.protocol()));
            if proto_ord != Ordering::Equal {
                return proto_ord;
            }
            let ad_ord = ea.admin_distance().cmp(&eb.admin_distance());
            if ad_ord != Ordering::Equal {
                return ad_ord;
            }
            let (ma, ta) = rib.decode_metric_tag(ea);
            let (mb, tb) = rib.decode_metric_tag(eb);
            let metric_ord = ma.cmp(&mb);
            if metric_ord != Ordering::Equal {
                return metric_ord;
            }
            let (ta_s, ipa, ifa, nva) = decode_nh(nha);
            let (tb_s, ipb, ifb, nvb) = decode_nh(nhb);
            ta_s.cmp(tb_s)
                .then_with(|| ipa.cmp(&ipb))
                .then_with(|| ifa.cmp(&ifb))
                .then_with(|| nva.cmp(&nvb))
                .then_with(|| ta.cmp(&tb))
        };

        // Fast path: reuse cached ASCII-prefix-sorted index of `shared_remote` and merge
        // with the small `local_entries` slice in O(1) extra memory.
        let shared = rib.shared_remote();
        if self.target_prefix_id.is_none() && self.protocols.is_empty() && shared.len() >= 64 {
            let key = shared.as_ptr() as usize;
            let order: Arc<[u32]> = {
                let mut guard = self
                    .sorted_remote_cache
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                Arc::clone(guard.entry(key).or_insert_with(|| {
                    let mut keyed: Vec<(StackBuf, u32)> = shared
                        .iter()
                        .enumerate()
                        .filter(|(_, e)| arena.prefixes.get(e.prefix).is_some())
                        .map(|(i, e)| {
                            #[allow(clippy::cast_possible_truncation)]
                            (fmt_pfx_stack(arena, e.prefix), i as u32)
                        })
                        .collect();
                    keyed.sort_unstable_by(|(sa, _), (sb, _)| {
                        sa.buf[..sa.len].cmp(&sb.buf[..sb.len])
                    });
                    Arc::from(keyed.into_iter().map(|(_, i)| i).collect::<Vec<u32>>())
                }))
            };

            let mut local_groups: Vec<(StackBuf, PrefixId, Vec<(PackedRibEntry, CompactNextHop)>)> =
                Vec::new();
            let locals = rib.local_entries();
            let mut li = 0usize;
            while li < locals.len() {
                let pid = locals[li].prefix;
                let start = li;
                li += 1;
                while li < locals.len() && locals[li].prefix == pid {
                    li += 1;
                }
                if arena.prefixes.get(pid).is_none() {
                    continue;
                }
                let mut grp = Vec::new();
                for &entry in &locals[start..li] {
                    if let Some(nhs) = arena.next_hop_groups.get(entry.nh_group) {
                        for &nh in nhs {
                            if let CompactNextHop::Ip { neighbor } = nh
                                && usize::from(neighbor.0) >= neighbors.len()
                            {
                                continue;
                            }
                            grp.push((entry, nh));
                        }
                    }
                }
                if !grp.is_empty() {
                    local_groups.push((fmt_pfx_stack(arena, pid), pid, grp));
                }
            }
            local_groups
                .sort_unstable_by(|(sa, _, _), (sb, _, _)| sa.buf[..sa.len].cmp(&sb.buf[..sb.len]));

            let mut pos = 0usize;
            let mut r_idx = 0usize;
            let mut l_idx = 0usize;
            let mut chosen: Option<(PackedRibEntry, CompactNextHop)> = None;
            while r_idx < order.len() || l_idx < local_groups.len() {
                // Skip shadowed remote entries.
                while r_idx < order.len()
                    && rib.is_remote_shadowed(shared[order[r_idx] as usize].prefix)
                {
                    r_idx += 1;
                }
                let take_local = if r_idx >= order.len() {
                    l_idx < local_groups.len()
                } else if l_idx >= local_groups.len() {
                    false
                } else {
                    let r_pid = shared[order[r_idx] as usize].prefix;
                    let r_sb = fmt_pfx_stack(arena, r_pid);
                    let l_sb = &local_groups[l_idx].0;
                    l_sb.buf[..l_sb.len] < r_sb.buf[..r_sb.len]
                };
                if take_local {
                    let (_, _, ref mut grp) = local_groups[l_idx];
                    if local_idx < pos + grp.len() {
                        if grp.len() > 1 {
                            grp.sort_unstable_by(&cmp_tie);
                        }
                        chosen = Some(grp[local_idx - pos]);
                        break;
                    }
                    pos += grp.len();
                    l_idx += 1;
                } else if r_idx < order.len() {
                    let r_pid = shared[order[r_idx] as usize].prefix;
                    let group_start = r_idx;
                    r_idx += 1;
                    while r_idx < order.len() && shared[order[r_idx] as usize].prefix == r_pid {
                        r_idx += 1;
                    }
                    let mut group_rows = 0usize;
                    for &oi in &order[group_start..r_idx] {
                        let e = shared[oi as usize];
                        if let Some(nhs) = arena.next_hop_groups.get(e.nh_group) {
                            for &nh in nhs {
                                if let CompactNextHop::Ip { neighbor } = nh
                                    && usize::from(neighbor.0) >= neighbors.len()
                                {
                                    continue;
                                }
                                group_rows += 1;
                            }
                        }
                    }
                    if local_idx < pos + group_rows {
                        let mut grp = Vec::with_capacity(group_rows);
                        for &oi in &order[group_start..r_idx] {
                            let e = shared[oi as usize];
                            if let Some(nhs) = arena.next_hop_groups.get(e.nh_group) {
                                for &nh in nhs {
                                    if let CompactNextHop::Ip { neighbor } = nh
                                        && usize::from(neighbor.0) >= neighbors.len()
                                    {
                                        continue;
                                    }
                                    grp.push((e, nh));
                                }
                            }
                        }
                        if grp.len() > 1 {
                            grp.sort_unstable_by(&cmp_tie);
                        }
                        chosen = Some(grp[local_idx - pos]);
                        break;
                    }
                    pos += group_rows;
                }
            }
            let (entry, nh) = chosen?;
            let (metric, tag) = rib.decode_metric_tag(entry);
            let (nh_type, nh_ip, nh_iface, next_vrf) = decode_nh(nh);
            let network_str = arena
                .prefixes
                .get(entry.prefix)
                .map_or_else(String::new, |p| p.to_string());
            return Some(
                AnswerRow::new()
                    .with_value("node", node_name.as_str())
                    .with_value("vrf", vrf_name.as_str())
                    .with_value("network", network_str)
                    .with_value("protocol", route_protocol_name(entry.protocol()))
                    .with_value("admin_distance", u64::from(entry.admin_distance()))
                    .with_value("metric", u64::from(metric))
                    .with_value("next_hop_type", nh_type)
                    .with_value(
                        "next_hop_ip",
                        nh_ip.map_or(AnswerValue::Null, AnswerValue::String),
                    )
                    .with_value(
                        "next_hop_interface",
                        nh_iface.map_or(AnswerValue::Null, |s| AnswerValue::String(s.to_owned())),
                    )
                    .with_value(
                        "next_vrf",
                        next_vrf.map_or(AnswerValue::Null, |s| AnswerValue::String(s.to_owned())),
                    )
                    .with_value("tag", tag.map_or(AnswerValue::Null, AnswerValue::from)),
            );
        }

        let mut rows: Vec<(PackedRibEntry, CompactNextHop)> = Vec::with_capacity(rib.len());
        let mut collect = |entry: PackedRibEntry| {
            if !self.protocols.is_empty() && !self.protocols.contains(&entry.protocol()) {
                return;
            }
            if arena.prefixes.get(entry.prefix).is_none() {
                return;
            }
            let Some(nhs) = arena.next_hop_groups.get(entry.nh_group) else {
                return;
            };
            for &nh in nhs {
                if let CompactNextHop::Ip { neighbor } = nh
                    && usize::from(neighbor.0) >= neighbors.len()
                {
                    continue;
                }
                rows.push((entry, nh));
            }
        };
        if let Some(pid) = self.target_prefix_id {
            for entry in rib.lookup_prefix_id(pid) {
                collect(*entry);
            }
        } else {
            for entry in rib.iter() {
                collect(*entry);
            }
        }
        if local_idx >= rows.len() {
            return None;
        }

        let (_, &mut (entry, nh), _) = rows.select_nth_unstable_by(local_idx, |a, b| {
            if a.0.prefix != b.0.prefix {
                let sa = fmt_pfx_stack(arena, a.0.prefix);
                let sb = fmt_pfx_stack(arena, b.0.prefix);
                let ord = sa.buf[..sa.len].cmp(&sb.buf[..sb.len]);
                if ord != Ordering::Equal {
                    return ord;
                }
            }
            cmp_tie(a, b)
        });

        let (metric, tag) = rib.decode_metric_tag(entry);
        let (nh_type, nh_ip, nh_iface, next_vrf) = decode_nh(nh);
        let network_str = arena
            .prefixes
            .get(entry.prefix)
            .map_or_else(String::new, |p| p.to_string());
        let row = AnswerRow::new()
            .with_value("node", node_name.as_str())
            .with_value("vrf", vrf_name.as_str())
            .with_value("network", network_str)
            .with_value("protocol", route_protocol_name(entry.protocol()))
            .with_value("admin_distance", u64::from(entry.admin_distance()))
            .with_value("metric", u64::from(metric))
            .with_value("next_hop_type", nh_type)
            .with_value(
                "next_hop_ip",
                nh_ip.map_or(AnswerValue::Null, AnswerValue::String),
            )
            .with_value(
                "next_hop_interface",
                nh_iface.map_or(AnswerValue::Null, |s| AnswerValue::String(s.to_owned())),
            )
            .with_value(
                "next_vrf",
                next_vrf.map_or(AnswerValue::Null, |s| AnswerValue::String(s.to_owned())),
            )
            .with_value("tag", tag.map_or(AnswerValue::Null, AnswerValue::from));
        Some(row)
    }
}

const ROUTE_ADAPTIVE_COL_COUNT: usize = 9;

/// Streaming column index builder that stays zero-allocation (`Constant`) as long
/// as every pushed row shares the same pool index, and lazily materializes a
/// dense [`ColumnIndices`] buffer only if a second distinct value appears.
enum AdaptiveIndices {
    Empty,
    Constant { val_id: u32, len: usize },
    Dense(ColumnIndices),
}

impl AdaptiveIndices {
    #[inline]
    fn push(&mut self, idx: u32, est_rows: usize) {
        match self {
            Self::Dense(indices) => indices.push(idx),
            Self::Constant { val_id, len } => {
                if *val_id == idx {
                    *len += 1;
                } else {
                    self.materialize_and_push(idx, est_rows);
                }
            }
            Self::Empty => {
                *self = Self::Constant {
                    val_id: idx,
                    len: 1,
                };
            }
        }
    }

    #[cold]
    #[inline(never)]
    fn materialize_and_push(&mut self, idx: u32, est_rows: usize) {
        let Self::Constant { val_id, len } = *self else {
            unreachable!();
        };
        let cap = est_rows.max(len + 1);
        let indices = if let (Ok(old_v), Ok(new_v)) = (u8::try_from(val_id), u8::try_from(idx)) {
            let mut vec = Vec::with_capacity(cap);
            vec.resize(len, old_v);
            vec.push(new_v);
            ColumnIndices::U8(vec)
        } else if let (Ok(old_v), Ok(new_v)) = (u16::try_from(val_id), u16::try_from(idx)) {
            let mut vec = Vec::with_capacity(cap);
            vec.resize(len, old_v);
            vec.push(new_v);
            ColumnIndices::U16(vec)
        } else {
            let mut vec = Vec::with_capacity(cap);
            vec.resize(len, val_id);
            vec.push(idx);
            ColumnIndices::U32(vec)
        };
        *self = Self::Dense(indices);
    }

    fn into_column(self, mut pool: Vec<AnswerValue>) -> ColumnarColumn {
        match self {
            Self::Empty => ColumnarColumn::constant(AnswerValue::Null, 0),
            Self::Constant { val_id, len } => {
                ColumnarColumn::constant(pool.swap_remove(val_id as usize), len)
            }
            Self::Dense(indices) => ColumnarColumn::new(pool, indices),
        }
    }
}

fn rle_or_constant_column(
    ends: Vec<usize>,
    mut values: Vec<AnswerValue>,
    row_count: usize,
) -> ColumnarColumn {
    if values.is_empty() {
        ColumnarColumn::constant(AnswerValue::Null, 0)
    } else if values.len() == 1 {
        ColumnarColumn::constant(values.swap_remove(0), row_count)
    } else {
        ColumnarColumn::rle(ends, values)
    }
}

#[inline]
fn intern_str_col(
    s: &str,
    pool: &mut Vec<AnswerValue>,
    map: &mut HashMap<String, u32, FastBuildHasher>,
) -> u32 {
    if let Some(&id) = map.get(s) {
        return id;
    }
    let id = u32::try_from(pool.len()).unwrap_or(u32::MAX);
    let owned = s.to_owned();
    pool.push(AnswerValue::String(owned.clone()));
    map.insert(owned, id);
    id
}

#[inline]
fn intern_ip_col(
    addr: IpAddr,
    pool: &mut Vec<AnswerValue>,
    map: &mut HashMap<IpAddr, u32, FastBuildHasher>,
) -> u32 {
    *map.entry(addr).or_insert_with(|| {
        let id = u32::try_from(pool.len()).unwrap_or(u32::MAX);
        pool.push(AnswerValue::String(format_ip_addr_fast(addr)));
        id
    })
}

#[allow(
    clippy::cognitive_complexity,
    clippy::too_many_lines,
    clippy::too_many_arguments
)]
fn build_routes_columnar_chunk(
    chunk: &[PackedVrfChunkEntry<'_>],
    arena: &RouteArena,
    prefix_filter: Option<IrIpPrefix>,
    target_prefix_id: Option<PrefixId>,
    protocols: &[RouteProtocol],
    limit: Option<usize>,
    schema: Arc<RowSchema>,
) -> Arc<ColumnarTable> {
    // Declared column order after (node, vrf), which are already sorted by `dataplane.packed_ribs()`
    // and encoded separately as RLE/Constant columns.
    // Adaptive column slots:
    // 0: admin_distance, 1: metric, 2: network, 3: next_hop_interface,
    // 4: next_hop_ip, 5: next_hop_type, 6: next_vrf, 7: protocol, 8: tag
    const ROUTES_SORT_INDICES: [usize; 9] = [2, 7, 0, 1, 5, 4, 3, 6, 8];
    const NULL_ID: u32 = 0;
    const NH_CONNECTED_ID: u32 = 0;
    const NH_IP_ID: u32 = 1;
    const NH_INTERFACE_ID: u32 = 2;
    const NH_INTERFACE_AND_IP_ID: u32 = 3;
    const NH_DISCARD_ID: u32 = 4;
    const NH_NEXT_VRF_ID: u32 = 5;

    let est_rows: usize = match limit {
        Some(cap) => cap.min(chunk.iter().map(|&(_, _, _, c)| c).sum()),
        None => chunk.iter().map(|&(_, _, _, c)| c).sum(),
    };

    let net_cap = est_rows.min(1_024);
    let ip_cap = est_rows.min(256);
    let iface_cap = est_rows.min(64);
    let metric_cap = est_rows.min(32);
    let small_cap = est_rows.min(16);

    let mut pools: [Vec<AnswerValue>; ROUTE_ADAPTIVE_COL_COUNT] = [
        Vec::with_capacity(small_cap),  // 0: admin_distance
        Vec::with_capacity(metric_cap), // 1: metric
        Vec::with_capacity(net_cap),    // 2: network
        vec![AnswerValue::Null],        // 3: next_hop_interface
        vec![AnswerValue::Null],        // 4: next_hop_ip
        vec![
            // 5: next_hop_type
            AnswerValue::String("connected".to_owned()),
            AnswerValue::String("ip".to_owned()),
            AnswerValue::String("interface".to_owned()),
            AnswerValue::String("interface_and_ip".to_owned()),
            AnswerValue::String("discard".to_owned()),
            AnswerValue::String("next_vrf".to_owned()),
        ],
        vec![AnswerValue::Null],              // 6: next_vrf
        Vec::with_capacity(est_rows.min(14)), // 7: protocol
        vec![AnswerValue::Null],              // 8: tag
    ];

    let mut adaptive: [AdaptiveIndices; ROUTE_ADAPTIVE_COL_COUNT] = [
        AdaptiveIndices::Empty, // 0: admin_distance
        AdaptiveIndices::Empty, // 1: metric
        AdaptiveIndices::Empty, // 2: network
        AdaptiveIndices::Empty, // 3: next_hop_interface
        AdaptiveIndices::Empty, // 4: next_hop_ip
        AdaptiveIndices::Empty, // 5: next_hop_type
        AdaptiveIndices::Empty, // 6: next_vrf
        AdaptiveIndices::Empty, // 7: protocol
        AdaptiveIndices::Empty, // 8: tag
    ];

    let mut node_rle_ends: Vec<usize> = Vec::with_capacity(chunk.len());
    let mut node_rle_values: Vec<AnswerValue> = Vec::with_capacity(chunk.len());
    let mut vrf_rle_ends: Vec<usize> = Vec::with_capacity(chunk.len().min(16));
    let mut vrf_rle_values: Vec<AnswerValue> = Vec::with_capacity(chunk.len().min(16));

    let mut protocol_ids = [u32::MAX; 14];
    let mut admin_dist_ids = [u32::MAX; 256];
    let mut prefix_ids: HashMap<PrefixId, u32, FastBuildHasher> =
        HashMap::with_capacity_and_hasher(net_cap, FastBuildHasher);
    let mut ip_ids: HashMap<IpAddr, u32, FastBuildHasher> =
        HashMap::with_capacity_and_hasher(ip_cap, FastBuildHasher);
    let mut iface_ids: HashMap<String, u32, FastBuildHasher> =
        HashMap::with_capacity_and_hasher(iface_cap, FastBuildHasher);
    let mut next_vrf_ids: HashMap<String, u32, FastBuildHasher> =
        HashMap::with_capacity_and_hasher(small_cap, FastBuildHasher);
    let mut metric_ids: HashMap<u32, u32, FastBuildHasher> =
        HashMap::with_capacity_and_hasher(metric_cap, FastBuildHasher);
    let mut tag_ids: HashMap<u32, u32, FastBuildHasher> =
        HashMap::with_capacity_and_hasher(small_cap, FastBuildHasher);

    let mut batch: Vec<[u32; ROUTE_ADAPTIVE_COL_COUNT]> = Vec::with_capacity(net_cap);
    let mut row_count = 0usize;

    for &(node_name, vrf_name, packed_rib, _) in chunk {
        batch.clear();
        let ifaces = packed_rib.ifaces();
        let neighbors = packed_rib.neighbors();
        let next_vrfs = packed_rib.next_vrfs();

        let mut decode_entry = |entry: &PackedRibEntry| {
            let protocol = entry.protocol();
            if !protocols.is_empty() && !protocols.contains(&protocol) {
                return;
            }
            let Some(prefix) = arena.prefixes.get(entry.prefix) else {
                return;
            };
            if let Some(target_prefix) = prefix_filter
                && prefix != target_prefix
            {
                return;
            }
            let Some(nhs) = arena.next_hop_groups.get(entry.nh_group) else {
                return;
            };

            let admin_distance = entry.admin_distance();
            let (metric, tag) = packed_rib.decode_metric_tag(*entry);

            let ad_slot = &mut admin_dist_ids[usize::from(admin_distance)];
            let ad_id = if *ad_slot == u32::MAX {
                let id = u32::try_from(pools[0].len()).unwrap_or(u32::MAX);
                pools[0].push(AnswerValue::from(admin_distance));
                *ad_slot = id;
                id
            } else {
                *ad_slot
            };

            let metric_id = *metric_ids.entry(metric).or_insert_with(|| {
                let id = u32::try_from(pools[1].len()).unwrap_or(u32::MAX);
                pools[1].push(AnswerValue::from(metric));
                id
            });

            let net_id = *prefix_ids.entry(entry.prefix).or_insert_with(|| {
                let id = u32::try_from(pools[2].len()).unwrap_or(u32::MAX);
                pools[2].push(AnswerValue::String(format_ip_prefix_fast(prefix)));
                id
            });

            let proto_slot = &mut protocol_ids[route_protocol_index(protocol)];
            let proto_id = if *proto_slot == u32::MAX {
                let id = u32::try_from(pools[7].len()).unwrap_or(u32::MAX);
                pools[7].push(AnswerValue::String(
                    route_protocol_name(protocol).to_owned(),
                ));
                *proto_slot = id;
                id
            } else {
                *proto_slot
            };

            let tag_id = match tag {
                None => NULL_ID,
                Some(t) => *tag_ids.entry(t).or_insert_with(|| {
                    let id = u32::try_from(pools[8].len()).unwrap_or(u32::MAX);
                    pools[8].push(AnswerValue::from(t));
                    id
                }),
            };

            for &nh in nhs {
                let (nh_type_id, nh_ip_id, nh_iface_id, next_vrf_id) = match nh {
                    CompactNextHop::Connected { iface } => {
                        let iface_str = ifaces.get(usize::from(iface.0)).map_or("", String::as_str);
                        let iface_id = intern_str_col(iface_str, &mut pools[3], &mut iface_ids);
                        (NH_CONNECTED_ID, NULL_ID, iface_id, NULL_ID)
                    }
                    CompactNextHop::Forward { iface, neighbor } => {
                        let iface_str = ifaces.get(usize::from(iface.0)).map_or("", String::as_str);
                        let iface_id = intern_str_col(iface_str, &mut pools[3], &mut iface_ids);
                        if neighbor.is_none() {
                            (NH_INTERFACE_ID, NULL_ID, iface_id, NULL_ID)
                        } else if let Some(&address) = neighbors.get(usize::from(neighbor.0)) {
                            let ip_id = intern_ip_col(address, &mut pools[4], &mut ip_ids);
                            (NH_INTERFACE_AND_IP_ID, ip_id, iface_id, NULL_ID)
                        } else {
                            (NH_INTERFACE_ID, NULL_ID, iface_id, NULL_ID)
                        }
                    }
                    CompactNextHop::Ip { neighbor } => {
                        let Some(&address) = neighbors.get(usize::from(neighbor.0)) else {
                            continue;
                        };
                        let ip_id = intern_ip_col(address, &mut pools[4], &mut ip_ids);
                        (NH_IP_ID, ip_id, NULL_ID, NULL_ID)
                    }
                    CompactNextHop::Discard => (NH_DISCARD_ID, NULL_ID, NULL_ID, NULL_ID),
                    CompactNextHop::NextVrf { vrf } => {
                        let vrf_str = next_vrfs.get(usize::from(vrf.0)).map_or("", String::as_str);
                        let nv_id = intern_str_col(vrf_str, &mut pools[6], &mut next_vrf_ids);
                        (NH_NEXT_VRF_ID, NULL_ID, NULL_ID, nv_id)
                    }
                };

                batch.push([
                    ad_id,
                    metric_id,
                    net_id,
                    nh_iface_id,
                    nh_ip_id,
                    nh_type_id,
                    next_vrf_id,
                    proto_id,
                    tag_id,
                ]);
            }
        };

        if let Some(pid) = target_prefix_id {
            for entry in packed_rib.lookup_prefix_id(pid) {
                decode_entry(entry);
            }
        } else {
            for entry in packed_rib.iter() {
                decode_entry(entry);
            }
        }

        batch.sort_unstable_by(|a, b| {
            for idx in ROUTES_SORT_INDICES {
                let ia = a[idx];
                let ib = b[idx];
                if ia != ib {
                    let ord = pools[idx][ia as usize].cmp(&pools[idx][ib as usize]);
                    if ord != Ordering::Equal {
                        return ord;
                    }
                }
            }
            Ordering::Equal
        });

        let take_count = match limit {
            Some(cap) => batch.len().min(cap.saturating_sub(row_count)),
            None => batch.len(),
        };
        if take_count > 0 {
            for row in &batch[..take_count] {
                for (col_idx, &val_id) in row.iter().enumerate() {
                    adaptive[col_idx].push(val_id, est_rows);
                }
            }
            row_count += take_count;
            if node_rle_values.last().and_then(AnswerValue::as_str) == Some(node_name) {
                if let Some(last_end) = node_rle_ends.last_mut() {
                    *last_end = row_count;
                }
            } else {
                node_rle_ends.push(row_count);
                node_rle_values.push(AnswerValue::String(node_name.to_owned()));
            }
            if vrf_rle_values.last().and_then(AnswerValue::as_str) == Some(vrf_name) {
                if let Some(last_end) = vrf_rle_ends.last_mut() {
                    *last_end = row_count;
                }
            } else {
                vrf_rle_ends.push(row_count);
                vrf_rle_values.push(AnswerValue::String(vrf_name.to_owned()));
            }
        }
        if limit.is_some_and(|cap| row_count >= cap) {
            break;
        }
    }

    let [p0, p1, p2, p3, p4, p5, p6, p7, p8] = pools;
    let [a0, a1, a2, a3, a4, a5, a6, a7, a8] = adaptive;

    let cols: Box<[ColumnarColumn]> = Box::new([
        a0.into_column(p0), // 0: admin_distance
        a1.into_column(p1), // 1: metric
        a2.into_column(p2), // 2: network
        a3.into_column(p3), // 3: next_hop_interface
        a4.into_column(p4), // 4: next_hop_ip
        a5.into_column(p5), // 5: next_hop_type
        a6.into_column(p6), // 6: next_vrf
        rle_or_constant_column(node_rle_ends, node_rle_values, row_count), // 7: node
        a7.into_column(p7), // 8: protocol
        a8.into_column(p8), // 9: tag
        rle_or_constant_column(vrf_rle_ends, vrf_rle_values, row_count), // 10: vrf
    ]);

    ColumnarTable::new(schema, row_count, cols)
}

#[inline]
const fn push_u8_dec(buf: &mut [u8], pos: &mut usize, v: u8) {
    if v >= 100 {
        buf[*pos] = b'0' + (v / 100);
        *pos += 1;
        buf[*pos] = b'0' + ((v / 10) % 10);
        *pos += 1;
        buf[*pos] = b'0' + (v % 10);
    } else if v >= 10 {
        buf[*pos] = b'0' + (v / 10);
        *pos += 1;
        buf[*pos] = b'0' + (v % 10);
    } else {
        buf[*pos] = b'0' + v;
    }
    *pos += 1;
}

fn format_ipv4_fast(addr: Ipv4Addr) -> String {
    let [a, b, c, d] = addr.octets();
    let mut buf = [0u8; 15];
    let mut pos = 0usize;
    push_u8_dec(&mut buf, &mut pos, a);
    buf[pos] = b'.';
    pos += 1;
    push_u8_dec(&mut buf, &mut pos, b);
    buf[pos] = b'.';
    pos += 1;
    push_u8_dec(&mut buf, &mut pos, c);
    buf[pos] = b'.';
    pos += 1;
    push_u8_dec(&mut buf, &mut pos, d);
    String::from_utf8(buf[..pos].to_vec()).unwrap_or_else(|_| addr.to_string())
}

fn format_ip_addr_fast(addr: IpAddr) -> String {
    match addr {
        IpAddr::V4(v4) => format_ipv4_fast(v4),
        IpAddr::V6(v6) => v6.to_string(),
    }
}

fn format_ip_prefix_fast(prefix: IrIpPrefix) -> String {
    match prefix {
        IrIpPrefix::V4(v4_prefix) => {
            let [o0, o1, o2, o3] = v4_prefix.addr().octets();
            let mut buf = [0u8; 18];
            let mut pos = 0usize;
            push_u8_dec(&mut buf, &mut pos, o0);
            buf[pos] = b'.';
            pos += 1;
            push_u8_dec(&mut buf, &mut pos, o1);
            buf[pos] = b'.';
            pos += 1;
            push_u8_dec(&mut buf, &mut pos, o2);
            buf[pos] = b'.';
            pos += 1;
            push_u8_dec(&mut buf, &mut pos, o3);
            buf[pos] = b'/';
            pos += 1;
            push_u8_dec(&mut buf, &mut pos, v4_prefix.prefix_len());
            String::from_utf8(buf[..pos].to_vec()).unwrap_or_else(|_| prefix.to_string())
        }
        IrIpPrefix::V6(_) => prefix.to_string(),
    }
}

#[cfg(test)]
fn unpack_next_hop(
    next_hop: &RibNextHop,
) -> (&'static str, Option<String>, Option<String>, Option<String>) {
    match next_hop {
        RibNextHop::Connected { interface } => ("connected", None, Some(interface.clone()), None),
        RibNextHop::Ip { address } => ("ip", Some(format_ip_addr_fast(*address)), None, None),
        RibNextHop::Interface { interface } => ("interface", None, Some(interface.clone()), None),
        RibNextHop::InterfaceAndIp { interface, address } => (
            "interface_and_ip",
            Some(format_ip_addr_fast(*address)),
            Some(interface.clone()),
            None,
        ),
        RibNextHop::Discard => ("discard", None, None, None),
        RibNextHop::NextVrf { vrf } => ("next_vrf", None, None, Some(vrf.clone())),
    }
}

/// Topology layer selector for [`EdgesQuestion`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EdgeType {
    /// Active Layer 1 physical edges.
    Layer1,
    /// Synthesized Layer 2 VLAN/LAG adjacency edges.
    Layer2,
    /// Synthesized Layer 3 IPv4/IPv6 peering edges.
    Layer3,
    /// Established EIGRP neighbor adjacency edges.
    Eigrp,
}

/// Batfish-analogous `edges` question returning Layer 1, Layer 2, or Layer 3 topology edges.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EdgesQuestion {
    /// Topology layer to inspect.
    pub edge_type: EdgeType,
    /// Optional node filter (matches if either endpoint belongs to `nodes`).
    pub nodes: Vec<String>,
    /// Optional maximum number of rows to include in the returned [`AnswerTable`].
    pub limit: Option<usize>,
    /// When `true` on [`EdgeType::Layer2`], returns one summary row per broadcast domain
    /// instead of expanding pairwise L2 edges.
    pub summary: bool,
}

impl EdgesQuestion {
    /// Creates a new [`EdgesQuestion`] for `edge_type`.
    pub const fn new(edge_type: EdgeType) -> Self {
        Self {
            edge_type,
            nodes: Vec::new(),
            limit: None,
            summary: false,
        }
    }

    /// Restricts edges to those touching at least one node in `nodes`.
    #[must_use]
    pub fn with_nodes(mut self, nodes: Vec<String>) -> Self {
        self.nodes = nodes;
        self
    }

    /// Limits the returned [`AnswerTable`] to at most `limit` rows.
    #[must_use]
    pub const fn with_limit(mut self, limit: usize) -> Self {
        self.limit = Some(limit);
        self
    }

    /// When `true` on [`EdgeType::Layer2`], returns one compact row per broadcast domain
    /// (`Domain_Id`, `Vlan`, `Endpoint_Count`, `Sample_Endpoints`) instead of pairwise rows.
    #[must_use]
    pub const fn with_summary(mut self, summary: bool) -> Self {
        self.summary = summary;
        self
    }

    /// Synthesizes topology from `snapshot` and returns matching edges in a sorted [`AnswerTable`].
    pub fn execute(&self, snapshot: &NetworkSnapshot) -> AnswerTable {
        let topology = snapshot.synthesize();
        self.execute_with_topology(snapshot, &topology)
    }

    /// Executes this question using a pre-synthesized [`SynthesizedTopology`] to avoid
    /// redundant topology synthesis.
    pub fn execute_with_topology(
        &self,
        snapshot: &NetworkSnapshot,
        topology: &SynthesizedTopology,
    ) -> AnswerTable {
        if self.edge_type == EdgeType::Eigrp {
            let adjacencies = hier_config_dataplane::compute_eigrp_adjacencies(snapshot, topology);
            let mut table = crate::eigrp_rip::EigrpEdgesQuestion::new()
                .with_nodes(self.nodes.clone())
                .execute_adjacencies(&adjacencies);
            if let Some(limit) = self.limit {
                table.truncate_rows(limit);
            }
            return table;
        }
        self.execute_topology(topology)
    }

    /// Extracts matching edges from an already-compiled [`Dataplane`].
    pub fn execute_dataplane(&self, dataplane: &Dataplane) -> AnswerTable {
        if self.edge_type == EdgeType::Eigrp {
            let mut table = crate::eigrp_rip::EigrpEdgesQuestion::new()
                .with_nodes(self.nodes.clone())
                .execute(dataplane);
            if let Some(limit) = self.limit {
                table.truncate_rows(limit);
            }
            return table;
        }
        self.execute_topology(dataplane.topology())
    }

    fn execute_topology(&self, topology: &SynthesizedTopology) -> AnswerTable {
        match self.edge_type {
            EdgeType::Layer1 => self.build_layer1_table(topology),
            EdgeType::Layer2 => {
                if self.summary {
                    self.build_layer2_summary_table(topology)
                } else {
                    self.build_layer2_table(topology)
                }
            }
            EdgeType::Layer3 => self.build_layer3_table(topology),
            EdgeType::Eigrp => crate::eigrp_rip::EigrpEdgesQuestion::new()
                .with_nodes(self.nodes.clone())
                .execute_adjacencies(&[]),
        }
    }

    fn matches_edge_nodes(&self, n1: &str, n2: &str) -> bool {
        self.nodes.is_empty() || self.nodes.iter().any(|n| n == n1 || n == n2)
    }

    fn effective_capacity(&self, total: usize) -> usize {
        self.limit.map_or(total, |limit| total.min(limit))
    }

    fn build_layer1_table(&self, topology: &SynthesizedTopology) -> AnswerTable {
        let columns = vec![
            AnswerColumn::new("node1", AnswerColumnType::String),
            AnswerColumn::new("interface1", AnswerColumnType::String),
            AnswerColumn::new("node2", AnswerColumnType::String),
            AnswerColumn::new("interface2", AnswerColumnType::String),
        ];
        let mut rows = Vec::with_capacity(
            topology
                .layer1
                .as_ref()
                .map_or(0, |l1| self.effective_capacity(l1.edges().len())),
        );
        if let Some(l1) = &topology.layer1 {
            for edge in l1.edges() {
                if self.limit.is_some_and(|limit| rows.len() >= limit) {
                    break;
                }
                if !self.matches_edge_nodes(&edge.node1.node, &edge.node2.node) {
                    continue;
                }
                rows.push(
                    AnswerRow::new()
                        .with_value("node1", edge.node1.node.clone())
                        .with_value("interface1", edge.node1.interface.clone())
                        .with_value("node2", edge.node2.node.clone())
                        .with_value("interface2", edge.node2.interface.clone()),
                );
            }
        }
        AnswerTable::new("edges_layer1", columns).with_rows(rows)
    }

    fn build_layer2_table(&self, topology: &SynthesizedTopology) -> AnswerTable {
        let columns = vec![
            AnswerColumn::new("node1", AnswerColumnType::String),
            AnswerColumn::new("interface1", AnswerColumnType::String),
            AnswerColumn::new("vlan1", AnswerColumnType::Integer),
            AnswerColumn::new("node2", AnswerColumnType::String),
            AnswerColumn::new("interface2", AnswerColumnType::String),
            AnswerColumn::new("vlan2", AnswerColumnType::Integer),
        ];
        let mut rows = Vec::with_capacity(self.effective_capacity(topology.layer2.len()));
        for edge in topology.layer2.edges_iter() {
            if self.limit.is_some_and(|limit| rows.len() >= limit) {
                break;
            }
            if !self.matches_edge_nodes(&edge.node1.node, &edge.node2.node) {
                continue;
            }
            rows.push(
                AnswerRow::new()
                    .with_value("node1", edge.node1.node)
                    .with_value("interface1", edge.node1.interface)
                    .with_value("vlan1", edge.node1.vlan)
                    .with_value("node2", edge.node2.node)
                    .with_value("interface2", edge.node2.interface)
                    .with_value("vlan2", edge.node2.vlan),
            );
        }
        AnswerTable::new("edges_layer2", columns).with_rows(rows)
    }

    fn build_layer2_summary_table(&self, topology: &SynthesizedTopology) -> AnswerTable {
        const MAX_SAMPLE_ENDPOINTS: usize = 5;
        let columns = vec![
            AnswerColumn::new("Domain_Id", AnswerColumnType::Integer),
            AnswerColumn::new("Vlan", AnswerColumnType::Integer),
            AnswerColumn::new("Endpoint_Count", AnswerColumnType::Integer),
            AnswerColumn::new("Sample_Endpoints", AnswerColumnType::String),
        ];
        let domain_count = topology.layer2.broadcast_domain_count();
        let mut rows = Vec::with_capacity(self.effective_capacity(domain_count));
        for domain_id in 0..domain_count {
            if self.limit.is_some_and(|limit| rows.len() >= limit) {
                break;
            }
            if !self.nodes.is_empty()
                && !topology
                    .layer2
                    .broadcast_domain_endpoints(domain_id)
                    .any(|ep| self.nodes.iter().any(|n| n == &ep.node))
            {
                continue;
            }
            let vlan = topology.layer2.broadcast_domain_vlan(domain_id);
            let endpoints = topology.layer2.broadcast_domain_endpoints(domain_id);
            let endpoint_count = endpoints.len();
            let mut sample = String::new();
            for (idx, ep) in endpoints.take(MAX_SAMPLE_ENDPOINTS).enumerate() {
                if idx > 0 {
                    sample.push_str(", ");
                }
                sample.push_str(&ep.node);
                sample.push(':');
                sample.push_str(&ep.interface);
            }
            if endpoint_count > MAX_SAMPLE_ENDPOINTS {
                use std::fmt::Write as _;
                let remaining = endpoint_count - MAX_SAMPLE_ENDPOINTS;
                let _ = write!(sample, ", ... (+{remaining} more)");
            }
            rows.push(
                AnswerRow::new()
                    .with_value("Domain_Id", domain_id as u64)
                    .with_value("Vlan", vlan)
                    .with_value("Endpoint_Count", endpoint_count as u64)
                    .with_value("Sample_Endpoints", sample),
            );
        }
        AnswerTable::new("edges_layer2_summary", columns).with_rows(rows)
    }

    fn build_layer3_table(&self, topology: &SynthesizedTopology) -> AnswerTable {
        let columns = vec![
            AnswerColumn::new("node1", AnswerColumnType::String),
            AnswerColumn::new("interface1", AnswerColumnType::String),
            AnswerColumn::new("ip1", AnswerColumnType::String),
            AnswerColumn::new("node2", AnswerColumnType::String),
            AnswerColumn::new("interface2", AnswerColumnType::String),
            AnswerColumn::new("ip2", AnswerColumnType::String),
            AnswerColumn::new("prefix", AnswerColumnType::String),
            AnswerColumn::new("vrf", AnswerColumnType::String),
        ];
        let mut rows = Vec::with_capacity(self.effective_capacity(topology.layer3.edges().len()));
        for edge in topology.layer3.edges() {
            if self.limit.is_some_and(|limit| rows.len() >= limit) {
                break;
            }
            if !self.matches_edge_nodes(&edge.node1.node, &edge.node2.node) {
                continue;
            }
            rows.push(
                AnswerRow::new()
                    .with_value("node1", edge.node1.node.clone())
                    .with_value("interface1", edge.node1.interface.clone())
                    .with_value("ip1", edge.ip1.to_string())
                    .with_value("node2", edge.node2.node.clone())
                    .with_value("interface2", edge.node2.interface.clone())
                    .with_value("ip2", edge.ip2.to_string())
                    .with_value("prefix", edge.prefix.to_string())
                    .with_value("vrf", edge.vrf.clone()),
            );
        }
        AnswerTable::new("edges_layer3", columns).with_rows(rows)
    }
}

/// Batfish-analogous `interfaceProperties` question inspecting modeled device interfaces.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InterfacePropertiesQuestion {
    /// Device name filter (empty matches all devices).
    pub nodes: Vec<String>,
    /// Interface name filter (empty matches all interfaces).
    pub interfaces: Vec<String>,
    /// VRF name filter (empty matches all VRFs).
    pub vrfs: Vec<String>,
    /// When `true`, only administratively enabled interfaces are returned.
    pub only_active: bool,
}

impl InterfacePropertiesQuestion {
    /// Creates a new [`InterfacePropertiesQuestion`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Restricts output to the given device names.
    #[must_use]
    pub fn with_nodes(mut self, nodes: Vec<String>) -> Self {
        self.nodes = nodes;
        self
    }

    /// Restricts output to the given interface names.
    #[must_use]
    pub fn with_interfaces(mut self, interfaces: Vec<String>) -> Self {
        self.interfaces = interfaces;
        self
    }

    /// Restricts output to interfaces in the given VRFs.
    #[must_use]
    pub fn with_vrfs(mut self, vrfs: Vec<String>) -> Self {
        self.vrfs = vrfs;
        self
    }

    /// When `true`, excludes administratively shutdown interfaces.
    #[must_use]
    pub const fn with_only_active(mut self, only_active: bool) -> Self {
        self.only_active = only_active;
        self
    }

    /// Extracts interface properties from `snapshot` into a sorted [`AnswerTable`].
    #[allow(clippy::too_many_lines)]
    pub fn execute(&self, snapshot: &NetworkSnapshot) -> AnswerTable {
        let columns = vec![
            AnswerColumn::new("node", AnswerColumnType::String),
            AnswerColumn::new("interface", AnswerColumnType::String),
            AnswerColumn::new("interface_type", AnswerColumnType::String),
            AnswerColumn::new("active", AnswerColumnType::Boolean),
            AnswerColumn::new("vrf", AnswerColumnType::String),
            AnswerColumn::new("description", AnswerColumnType::String),
            AnswerColumn::new("mtu", AnswerColumnType::Integer),
            AnswerColumn::new("bandwidth", AnswerColumnType::Integer),
            AnswerColumn::new("snmp_trap_link_status", AnswerColumnType::Boolean),
            AnswerColumn::new("ipv4_addresses", AnswerColumnType::List),
            AnswerColumn::new("ipv6_addresses", AnswerColumnType::List),
            AnswerColumn::new("switchport_mode", AnswerColumnType::String),
            AnswerColumn::new("access_vlan", AnswerColumnType::Integer),
            AnswerColumn::new("native_vlan", AnswerColumnType::Integer),
            AnswerColumn::new("allowed_vlans", AnswerColumnType::List),
            AnswerColumn::new("bundle_id", AnswerColumnType::String),
            AnswerColumn::new("ingress_ipv4_acl", AnswerColumnType::String),
            AnswerColumn::new("egress_ipv4_acl", AnswerColumnType::String),
            AnswerColumn::new("ingress_ipv6_acl", AnswerColumnType::String),
            AnswerColumn::new("egress_ipv6_acl", AnswerColumnType::String),
        ];

        let mut rows = Vec::new();
        for (node_name, device) in snapshot.devices() {
            if !matches_filter_list(&self.nodes, node_name) {
                continue;
            }
            for (iface_name, iface) in &device.neutral.interfaces {
                if !matches_filter_list(&self.interfaces, iface_name) {
                    continue;
                }
                let effective_vrf = iface.vrf().unwrap_or(DEFAULT_VRF);
                if !matches_filter_list(&self.vrfs, effective_vrf) {
                    continue;
                }
                if self.only_active && !iface.enabled {
                    continue;
                }
                let ipv4s: Vec<AnswerValue> = iface
                    .ipv4_addresses()
                    .iter()
                    .map(|p| AnswerValue::from(p.to_string()))
                    .collect();
                let ipv6s: Vec<AnswerValue> = iface
                    .ipv6_addresses()
                    .iter()
                    .map(|p| AnswerValue::from(p.to_string()))
                    .collect();
                let allowed_vlans: Vec<AnswerValue> = iface
                    .allowed_vlans()
                    .into_iter()
                    .flat_map(IntoIterator::into_iter)
                    .map(AnswerValue::from)
                    .collect();

                rows.push(
                    AnswerRow::new()
                        .with_value("node", node_name.clone())
                        .with_value("interface", iface_name.clone())
                        .with_value("interface_type", classify_interface_type(iface_name, iface))
                        .with_value("active", iface.enabled)
                        .with_value("vrf", effective_vrf)
                        .with_value("description", iface.description().map(str::to_owned))
                        .with_value("mtu", iface.mtu)
                        .with_value(
                            "bandwidth",
                            hier_config_ir::effective_interface_bandwidth_kbps_with_ext(
                                &device.neutral,
                                device.vendor_ext.as_deref(),
                                iface_name,
                            )
                            .and_then(|bw| i64::try_from(bw).ok()),
                        )
                        .with_value(
                            "snmp_trap_link_status",
                            iface.snmp_trap_link_status().unwrap_or(true),
                        )
                        .with_value("ipv4_addresses", AnswerValue::List(ipv4s))
                        .with_value("ipv6_addresses", AnswerValue::List(ipv6s))
                        .with_value(
                            "switchport_mode",
                            iface.switchport_mode().map(switchport_mode_name),
                        )
                        .with_value("access_vlan", iface.access_vlan())
                        .with_value("native_vlan", iface.native_vlan())
                        .with_value("allowed_vlans", AnswerValue::List(allowed_vlans))
                        .with_value("bundle_id", iface.bundle_id().map(str::to_owned))
                        .with_value(
                            "ingress_ipv4_acl",
                            iface.ingress_ipv4_acl().map(str::to_owned),
                        )
                        .with_value(
                            "egress_ipv4_acl",
                            iface.egress_ipv4_acl().map(str::to_owned),
                        )
                        .with_value(
                            "ingress_ipv6_acl",
                            iface.ingress_ipv6_acl().map(str::to_owned),
                        )
                        .with_value(
                            "egress_ipv6_acl",
                            iface.egress_ipv6_acl().map(str::to_owned),
                        ),
                );
            }
        }

        AnswerTable::new("interface_properties", columns).with_rows(rows)
    }
}

fn has_prefix_followed_by_digit(lower: &str, prefix: &str) -> bool {
    lower
        .strip_prefix(prefix)
        .and_then(|rest| rest.chars().next())
        .is_some_and(|ch| ch.is_ascii_digit())
}

fn is_loopback_interface_name(lower: &str) -> bool {
    if lower.starts_with("loopback") {
        return true;
    }
    if let Some(rest) = lower.strip_prefix("lo") {
        return rest.is_empty()
            || rest.starts_with('.')
            || rest.chars().next().is_some_and(|ch| ch.is_ascii_digit());
    }
    false
}

fn is_tunnel_interface_name(lower: &str) -> bool {
    const TUNNEL_PREFIXES: &[&str] = &[
        "tunnel", "tun", "gre", "ipsec", "vti", "nve", "vxlan", "gr-", "ip-", "lt-", "st0",
    ];
    TUNNEL_PREFIXES.iter().any(|p| lower.starts_with(p))
}

fn is_svi_interface_name(lower: &str) -> bool {
    const SVI_PREFIXES: &[&str] = &["vlan", "irb", "bvi", "bdi", "rvi"];
    SVI_PREFIXES.iter().any(|p| lower.starts_with(p)) || has_prefix_followed_by_digit(lower, "ve")
}

fn is_lag_interface_name(lower: &str) -> bool {
    const LAG_PREFIXES: &[&str] = &[
        "port-channel",
        "bundle-ether",
        "bond",
        "bridge-aggregation",
        "eth-trunk",
        "lag",
        "trk",
    ];
    LAG_PREFIXES.iter().any(|p| lower.starts_with(p))
        || has_prefix_followed_by_digit(lower, "po")
        || has_prefix_followed_by_digit(lower, "be")
        || has_prefix_followed_by_digit(lower, "ae")
        || has_prefix_followed_by_digit(lower, "reth")
}

fn is_virtual_interface_name(lower: &str) -> bool {
    const VIRTUAL_PREFIXES: &[&str] = &[
        "null",
        "discard",
        "virtual",
        "veth",
        "dummy",
        "bridge",
        "br",
        "docker",
        "self",
        "mgmt",
        "management",
        "fxp",
        "em",
    ];
    VIRTUAL_PREFIXES.iter().any(|p| lower.starts_with(p))
}

fn classify_interface_type(
    iface_name: &str,
    iface: &hier_config_ir::NeutralInterface,
) -> &'static str {
    let lower = iface_name.trim().to_ascii_lowercase();
    if is_loopback_interface_name(&lower) {
        return "loopback";
    }
    if iface.tunnel.is_some() || is_tunnel_interface_name(&lower) {
        return "tunnel";
    }
    if is_svi_interface_name(&lower) {
        return "svi";
    }
    if lower.contains('.') {
        return "subinterface";
    }
    if is_lag_interface_name(&lower) {
        return "lag";
    }
    if is_virtual_interface_name(&lower) {
        return "virtual";
    }
    "physical"
}

// ============================================================================
// 5. UndefinedReferencesQuestion & UnusedStructuresQuestion
// ============================================================================

/// Batfish-analogous `undefinedReferences` question detecting references to
/// named structures missing from `NeutralConfig::defined_structures`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UndefinedReferencesQuestion {
    /// Device name filter (empty matches all devices).
    pub nodes: Vec<String>,
    /// Structure kind filter (empty matches all structure kinds).
    pub structure_kinds: Vec<StructureKind>,
}

impl UndefinedReferencesQuestion {
    /// Creates a new [`UndefinedReferencesQuestion`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Restricts checks to the given device names.
    #[must_use]
    pub fn with_nodes(mut self, nodes: Vec<String>) -> Self {
        self.nodes = nodes;
        self
    }

    /// Restricts checks to the given [`StructureKind`]s.
    #[must_use]
    pub fn with_structure_kinds(mut self, kinds: Vec<StructureKind>) -> Self {
        self.structure_kinds = kinds;
        self
    }

    /// Scans `snapshot` for undefined structure references and returns a sorted [`AnswerTable`].
    pub fn execute(&self, snapshot: &NetworkSnapshot) -> AnswerTable {
        let columns = vec![
            AnswerColumn::new("node", AnswerColumnType::String),
            AnswerColumn::new("structure_kind", AnswerColumnType::String),
            AnswerColumn::new("structure_name", AnswerColumnType::String),
            AnswerColumn::new("context", AnswerColumnType::String),
            AnswerColumn::new("line_text", AnswerColumnType::String),
        ];

        let mut rows = Vec::new();
        for (node_name, device) in snapshot.devices() {
            if !matches_filter_list(&self.nodes, node_name) {
                continue;
            }
            let (f5_trunks, effective_refs) = effective_structure_analysis(device);
            for sref in &effective_refs {
                if !self.structure_kinds.is_empty()
                    && !self.structure_kinds.contains(&sref.target.kind)
                {
                    continue;
                }
                if !is_effective_structure_defined(device, &f5_trunks, &sref.target) {
                    rows.push(
                        AnswerRow::new()
                            .with_value("node", node_name.clone())
                            .with_value("structure_kind", structure_kind_name(sref.target.kind))
                            .with_value("structure_name", sref.target.name.clone())
                            .with_value("context", sref.context.clone())
                            .with_value("line_text", sref.line_text.clone()),
                    );
                }
            }
        }

        AnswerTable::new("undefined_references", columns).with_rows(rows)
    }
}

/// Batfish-analogous `unusedStructures` question detecting defined structures
/// that are never referenced in `NeutralConfig::structure_references`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UnusedStructuresQuestion {
    /// Device name filter (empty matches all devices).
    pub nodes: Vec<String>,
    /// Structure kind filter (empty matches all structure kinds).
    pub structure_kinds: Vec<StructureKind>,
}

impl UnusedStructuresQuestion {
    /// Creates a new [`UnusedStructuresQuestion`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Restricts checks to the given device names.
    #[must_use]
    pub fn with_nodes(mut self, nodes: Vec<String>) -> Self {
        self.nodes = nodes;
        self
    }

    /// Restricts checks to the given [`StructureKind`]s.
    #[must_use]
    pub fn with_structure_kinds(mut self, kinds: Vec<StructureKind>) -> Self {
        self.structure_kinds = kinds;
        self
    }

    /// Scans `snapshot` for unused defined structures and returns a sorted [`AnswerTable`].
    pub fn execute(&self, snapshot: &NetworkSnapshot) -> AnswerTable {
        let columns = vec![
            AnswerColumn::new("node", AnswerColumnType::String),
            AnswerColumn::new("structure_kind", AnswerColumnType::String),
            AnswerColumn::new("structure_name", AnswerColumnType::String),
        ];

        let mut rows = Vec::new();
        for (node_name, device) in snapshot.devices() {
            if !matches_filter_list(&self.nodes, node_name) {
                continue;
            }
            let (f5_trunks, effective_refs) = effective_structure_analysis(device);
            let mut referenced: BTreeSet<StructureId> = BTreeSet::new();
            for sref in &effective_refs {
                referenced.insert(sref.target.clone());
                if sref.target.kind == StructureKind::Interface {
                    let norm = strip_f5_partition(&sref.target.name);
                    if norm != sref.target.name {
                        referenced.insert(StructureId::new(StructureKind::Interface, norm));
                    }
                }
            }

            let graph = hier_config_ir::StructureGraph::from_device(device);
            let mut unused: BTreeSet<StructureId> = BTreeSet::new();
            for defined in device
                .neutral
                .defined_structures
                .as_deref()
                .into_iter()
                .flatten()
                .chain(f5_trunks.iter())
            {
                if !is_structure_referenced(&referenced, defined) {
                    unused.insert(defined.clone());
                }
            }
            for derived_unused in
                graph.unused_structures(device.neutral.dormant_structures.as_deref())
            {
                if !is_structure_referenced(&referenced, &derived_unused) {
                    unused.insert(derived_unused);
                }
            }
            for dormant in device
                .neutral
                .dormant_structures
                .as_deref()
                .into_iter()
                .flatten()
            {
                unused.insert(dormant.clone());
            }

            for structure in &unused {
                if !self.structure_kinds.is_empty()
                    && !self.structure_kinds.contains(&structure.kind)
                {
                    continue;
                }
                rows.push(
                    AnswerRow::new()
                        .with_value("node", node_name.clone())
                        .with_value("structure_kind", structure_kind_name(structure.kind))
                        .with_value("structure_name", structure.name.clone()),
                );
            }
        }

        AnswerTable::new("unused_structures", columns).with_rows(rows)
    }
}

/// Returns `true` when `target` is a Cisco Catalyst system-predefined `CoPP` ACL
/// (e.g. `system-cpp-police-*`, `system-cpp-default`) that is implicitly present
/// on the device without an explicit `ip access-list` stanza (#8653).
pub(crate) fn is_system_predefined_structure(target: &StructureId) -> bool {
    matches!(target.kind, StructureKind::Ipv4Acl | StructureKind::Ipv6Acl)
        && target
            .name
            .trim()
            .to_ascii_lowercase()
            .starts_with("system-cpp-")
}

/// Strips a leading F5 BIG-IP partition prefix such as `/Common/` from `name`.
pub(crate) fn strip_f5_partition(name: &str) -> &str {
    let trimmed = name.trim();
    if let Some(rest) = trimmed.strip_prefix('/')
        && let Some((_, leaf)) = rest.split_once('/')
    {
        return leaf;
    }
    trimmed
}

fn is_f5_physical_port_name(name: &str) -> bool {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return false;
    }
    let has_digit = trimmed.chars().any(|ch| ch.is_ascii_digit());
    let has_sep = trimmed.contains('.') || trimmed.contains('/');
    let all_port_chars = trimmed
        .chars()
        .all(|ch| ch.is_ascii_digit() || matches!(ch, '.' | '/' | '-'));
    has_digit && has_sep && all_port_chars
}

fn is_f5_vlan_keyword(token: &str) -> bool {
    matches!(
        token,
        "interfaces" | "tagged" | "untagged" | "tag-mode" | "{" | "}" | "none"
    )
}

fn extract_f5_trunk_structures(
    device: &hier_config_ir::NeutralDeviceConfig,
) -> (BTreeSet<StructureId>, Vec<hier_config_ir::StructureRef>) {
    let mut defined_trunks = BTreeSet::new();
    let mut trunk_refs = Vec::new();
    let tree = &device.residual.tree;

    for id in tree.descendants(tree.root) {
        let path = tree.path(id);
        let Some(last) = path.last().map(|s| s.trim()) else {
            continue;
        };
        if let Some(rest) = last.strip_prefix("net trunk ") {
            if let Some(raw_name) = rest.split_whitespace().next() {
                let name = strip_f5_partition(raw_name.trim_end_matches('{'));
                if !name.is_empty() {
                    defined_trunks.insert(StructureId::new(StructureKind::Interface, name));
                }
            }
            continue;
        }
        collect_f5_vlan_trunk_ref(&path, last, &mut trunk_refs);
    }

    for (iface_name, iface) in &device.neutral.interfaces {
        if let Some(bundle) = &iface.bundle_id {
            let norm = strip_f5_partition(bundle);
            let target = StructureId::new(StructureKind::Interface, norm);
            let known_trunk = defined_trunks.contains(&target)
                || device
                    .neutral
                    .defined_structures
                    .as_deref()
                    .is_some_and(|s| s.contains(&target));
            if known_trunk {
                trunk_refs.push(hier_config_ir::StructureRef {
                    target,
                    context: format!("interface:{iface_name}:bundle_id"),
                    line_text: Some(format!("bundle_id {bundle}")),
                });
            }
        }
    }

    (defined_trunks, trunk_refs)
}

fn collect_f5_vlan_trunk_ref(
    path: &[String],
    last: &str,
    trunk_refs: &mut Vec<hier_config_ir::StructureRef>,
) {
    let Some(vlan_hdr) = path.iter().find(|seg| seg.trim().starts_with("net vlan ")) else {
        return;
    };
    let vlan_name = vlan_hdr
        .trim()
        .strip_prefix("net vlan ")
        .and_then(|rest| rest.split_whitespace().next())
        .map_or("vlan", |s| strip_f5_partition(s.trim_end_matches('{')));

    let in_interfaces = path.iter().any(|seg| seg.trim().starts_with("interfaces"));
    if !in_interfaces {
        return;
    }

    // Handle inline `interfaces { trunk1 { tagged } }` as well as nested `interfaces {` -> `trunk1 {`.
    let candidate = if let Some(rest) = last.strip_prefix("interfaces") {
        rest.trim()
            .trim_start_matches('{')
            .split_whitespace()
            .next()
    } else {
        last.split_whitespace().next()
    };

    let Some(raw_tok) = candidate else {
        return;
    };
    let cleaned = raw_tok.trim_matches(|ch| ch == '{' || ch == '}');
    let name = strip_f5_partition(cleaned);
    if name.is_empty() || is_f5_vlan_keyword(name) || is_f5_physical_port_name(name) {
        return;
    }
    trunk_refs.push(hier_config_ir::StructureRef {
        target: StructureId::new(StructureKind::Interface, name),
        context: format!("f5_vlan:{vlan_name}:interfaces"),
        line_text: Some(last.to_string()),
    });
}

fn is_literal_community(token: &str) -> bool {
    let trimmed = token.trim();
    if trimmed.is_empty() {
        return true;
    }
    let is_numeric_colon =
        trimmed.contains(':') && trimmed.chars().all(|ch| ch.is_ascii_digit() || ch == ':');
    if is_numeric_colon {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "no-export"
            | "no-advertise"
            | "local-as"
            | "no-export-subconfed"
            | "internet"
            | "graceful-shutdown"
            | "blackhole"
            | "none"
    )
}

fn collect_route_policy_references(
    model: &hier_config_ir::NeutralConfig,
) -> Vec<hier_config_ir::StructureRef> {
    let mut refs = Vec::new();
    for (policy_name, policy) in &model.policy.route_policies {
        for stmt in &policy.statements {
            for pl in stmt
                .match_prefix_lists
                .iter()
                .chain(stmt.match_not_prefix_lists.iter())
            {
                refs.push(hier_config_ir::StructureRef {
                    target: StructureId::new(StructureKind::PrefixList, pl.clone()),
                    context: format!("route_policy:{policy_name}:match_prefix_list"),
                    line_text: Some(format!("match ip address prefix-list {pl}")),
                });
            }
            for asp in &stmt.match_as_path_lists {
                refs.push(hier_config_ir::StructureRef {
                    target: StructureId::new(StructureKind::AsPathAccessList, asp.clone()),
                    context: format!("route_policy:{policy_name}:match_as_path_list"),
                    line_text: Some(format!("match as-path {asp}")),
                });
            }
            for comm in stmt
                .match_communities
                .iter()
                .chain(stmt.match_not_communities.iter())
                .chain(stmt.delete_communities.iter())
            {
                if model.policy.community_lists.contains_key(comm) || !is_literal_community(comm) {
                    refs.push(hier_config_ir::StructureRef {
                        target: StructureId::new(StructureKind::CommunityList, comm.clone()),
                        context: format!("route_policy:{policy_name}:match_community_list"),
                        line_text: Some(format!("match community {comm}")),
                    });
                }
            }
            for acl in &stmt.match_acls {
                let kind = if model.ipv6_acls_or_empty().contains_key(acl)
                    && !model.ipv4_acls_or_empty().contains_key(acl)
                {
                    StructureKind::Ipv6Acl
                } else {
                    StructureKind::Ipv4Acl
                };
                refs.push(hier_config_ir::StructureRef {
                    target: StructureId::new(kind, acl.clone()),
                    context: format!("route_policy:{policy_name}:match_acl"),
                    line_text: Some(format!("match ip address {acl}")),
                });
            }
            if let Some(sub) = &stmt.call_policy {
                let sub_name = sub.strip_prefix('!').map_or(sub.as_str(), str::trim);
                refs.push(hier_config_ir::StructureRef {
                    target: StructureId::new(StructureKind::RoutePolicy, sub_name.to_string()),
                    context: format!("route_policy:{policy_name}:call_policy"),
                    line_text: Some(format!("call {sub}")),
                });
            }
            for sub in &stmt.match_policies {
                let sub_name = sub.strip_prefix('!').map_or(sub.as_str(), str::trim);
                refs.push(hier_config_ir::StructureRef {
                    target: StructureId::new(StructureKind::RoutePolicy, sub_name.to_string()),
                    context: format!("route_policy:{policy_name}:match_policy"),
                    line_text: Some(format!("from policy {sub}")),
                });
            }
            for cond in &stmt.match_conditions {
                refs.push(hier_config_ir::StructureRef {
                    target: StructureId::new(StructureKind::RouteCondition, cond.clone()),
                    context: format!("route_policy:{policy_name}:match_condition"),
                    line_text: Some(format!("from condition {cond}")),
                });
            }
            for iface in &stmt.match_interfaces {
                refs.push(hier_config_ir::StructureRef {
                    target: StructureId::new(StructureKind::Interface, iface.clone()),
                    context: format!("route_policy:{policy_name}:match_interface"),
                    line_text: Some(format!("match interface {iface}")),
                });
            }
        }
    }
    refs
}

fn push_unique_ref(
    out: &mut Vec<hier_config_ir::StructureRef>,
    seen: &mut BTreeSet<(StructureKind, String)>,
    sref: hier_config_ir::StructureRef,
) {
    let norm_name = if sref.target.kind == StructureKind::Interface {
        strip_f5_partition(&sref.target.name).to_string()
    } else {
        sref.target.name.clone()
    };
    if seen.insert((sref.target.kind, norm_name)) {
        out.push(sref);
    }
}

/// Computes effective F5 BIG-IP trunk definitions (#8926) and complete structure
/// references including routing-policy references (#3367) for `device`.
pub(crate) fn effective_structure_analysis(
    device: &hier_config_ir::NeutralDeviceConfig,
) -> (BTreeSet<StructureId>, Vec<hier_config_ir::StructureRef>) {
    let (f5_trunks, f5_refs) = extract_f5_trunk_structures(device);
    let mut out = device
        .neutral
        .structure_references
        .as_deref()
        .cloned()
        .unwrap_or_default();
    let mut seen: BTreeSet<(StructureKind, String)> = BTreeSet::new();
    for existing in &out {
        let norm_name = if existing.target.kind == StructureKind::Interface {
            strip_f5_partition(&existing.target.name).to_string()
        } else {
            existing.target.name.clone()
        };
        seen.insert((existing.target.kind, norm_name));
    }
    for sref in hier_config_ir::StructureGraph::from_device(device).references {
        push_unique_ref(&mut out, &mut seen, sref);
    }
    for sref in collect_route_policy_references(&device.neutral) {
        push_unique_ref(&mut out, &mut seen, sref);
    }
    for sref in f5_refs {
        push_unique_ref(&mut out, &mut seen, sref);
    }
    (f5_trunks, out)
}

fn is_defined_in_model_tables(model: &hier_config_ir::NeutralConfig, target: &StructureId) -> bool {
    let name = &target.name;
    match target.kind {
        StructureKind::Ipv4Acl => model.ipv4_acls_or_empty().contains_key(name),
        StructureKind::Ipv6Acl => model.ipv6_acls_or_empty().contains_key(name),
        StructureKind::PrefixList => model.policy.prefix_lists.contains_key(name),
        StructureKind::RoutePolicy => model.policy.route_policies.contains_key(name),
        StructureKind::Vrf => model.vrfs.contains_key(name),
        StructureKind::Vlan => name
            .parse::<u16>()
            .is_ok_and(|vid| model.vlans().is_some_and(|m| m.contains_key(&vid))),
        StructureKind::Interface => {
            model.interfaces.contains_key(name)
                || model.interfaces.contains_key(strip_f5_partition(name))
        }
        StructureKind::NetworkObjectGroup => model
            .security
            .as_deref()
            .is_some_and(|s| s.network_object_groups.contains_key(name.as_str())),
        StructureKind::ServiceObjectGroup => model
            .security
            .as_deref()
            .is_some_and(|s| s.service_object_groups.contains_key(name.as_str())),
        StructureKind::CommunityList => model.policy.community_lists.contains_key(name),
        StructureKind::AsPathAccessList => model.policy.as_path_lists.contains_key(name),
        StructureKind::NatPool => model
            .security
            .as_deref()
            .is_some_and(|s| s.nat_pools.contains_key(name)),
        StructureKind::PbrPolicy => model.pbr_policies().is_some_and(|m| m.contains_key(name)),
        StructureKind::SecurityZone => model
            .security
            .as_deref()
            .is_some_and(|s| s.security_zones.contains_key(name)),
        StructureKind::FirewallPolicy => model.zone_policies().iter().any(|r| &r.name == name),
        StructureKind::LbPool => model.lb_pools().is_some_and(|m| m.contains_key(name)),
        StructureKind::VirtualServer => model
            .virtual_servers()
            .is_some_and(|m| m.contains_key(name)),
        StructureKind::NacUserRole => model
            .services
            .as_deref()
            .is_some_and(|s| s.nac_user_roles.contains_key(name)),
        StructureKind::RouteCondition => model.policy.route_conditions.contains_key(name),
        StructureKind::QosClassMap => model
            .services
            .as_deref()
            .is_some_and(|s| s.qos_class_maps.contains_key(name)),
        StructureKind::BfdProfile => model.routing.bfd_profiles.contains_key(name),
    }
}

/// Returns `true` when `target` resolves to an explicitly defined, dormant,
/// F5 BIG-IP trunk, model-table, or system-predefined structure (#8653, #8926, #3367).
pub(crate) fn is_effective_structure_defined(
    device: &hier_config_ir::NeutralDeviceConfig,
    f5_trunks: &BTreeSet<StructureId>,
    target: &StructureId,
) -> bool {
    if is_system_predefined_structure(target) {
        return true;
    }
    if device
        .neutral
        .defined_structures
        .as_deref()
        .is_some_and(|s| s.contains(target))
        || device
            .neutral
            .dormant_structures
            .as_deref()
            .is_some_and(|s| s.contains(target))
        || f5_trunks.contains(target)
    {
        return true;
    }
    if target.kind == StructureKind::Interface {
        let norm = StructureId::new(StructureKind::Interface, strip_f5_partition(&target.name));
        if device
            .neutral
            .defined_structures
            .as_deref()
            .is_some_and(|s| s.contains(&norm))
            || f5_trunks.contains(&norm)
        {
            return true;
        }
    }
    is_defined_in_model_tables(&device.neutral, target)
}

fn is_structure_referenced(referenced: &BTreeSet<StructureId>, defined: &StructureId) -> bool {
    if referenced.contains(defined) {
        return true;
    }
    if defined.kind == StructureKind::Interface {
        let norm = StructureId::new(StructureKind::Interface, strip_f5_partition(&defined.name));
        if referenced.contains(&norm) {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn header_constraint_and_error_variants() {
        let mut arena = BddArena::new();
        let hc = HeaderConstraint::any()
            .with_src_port(HsPortRange::single(12345))
            .with_icmp_type(8)
            .with_icmp_code(0);
        let bdd = hc.encode(&mut arena).expect("encode");
        assert!(arena.is_sat(bdd));

        let hdr_err = QuestionError::from(HeaderError::InvalidPortRange { start: 10, end: 5 });
        assert!(hdr_err.to_string().contains("invalid header constraint"));
        assert!(hdr_err.source().is_some());

        let param_err = QuestionError::InvalidParameter("bad arg".to_string());
        assert!(param_err.to_string().contains("bad arg"));
        assert!(param_err.source().is_none());

        let bdd_err = QuestionError::from(BddLimitError {
            limit: 1,
            attempted: 2,
        });
        assert!(bdd_err.source().is_some());
    }

    #[test]
    fn reverse_flow_icmp_variants() {
        let icmp_req = Flow {
            src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            dst_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            ip_protocol: 1,
            src_port: 0,
            dst_port: 0,
            icmp_type: 8,
            icmp_code: 0,
            tcp_flags: TcpFlags::NONE,
        };
        let rev = hier_config_dataplane::firewall::build_return_flow(icmp_req);
        assert_eq!(rev.icmp_type, 0);
        assert_eq!(rev.src_ip, icmp_req.dst_ip);

        let icmpv6_req = Flow {
            ip_protocol: 58,
            icmp_type: 128,
            ..icmp_req
        };
        assert_eq!(
            hier_config_dataplane::firewall::build_return_flow(icmpv6_req).icmp_type,
            129
        );
    }

    #[test]
    fn label_helper_mappings() {
        assert_eq!(
            disposition_name(FlowDisposition::DeliveredToSubnet),
            "delivered_to_subnet"
        );
        assert_eq!(
            disposition_name(FlowDisposition::ExitsNetwork),
            "exits_network"
        );
        assert_eq!(disposition_name(FlowDisposition::DeniedOut), "denied_out");
        assert_eq!(
            disposition_name(FlowDisposition::NeighborUnreachable),
            "neighbor_unreachable"
        );
        assert_eq!(disposition_name(FlowDisposition::Loop), "loop");
        assert_eq!(
            disposition_name(FlowDisposition::InsufficientInfo),
            "insufficient_info"
        );

        assert_eq!(structure_kind_name(StructureKind::Ipv6Acl), "ipv6_acl");
        assert_eq!(
            structure_kind_name(StructureKind::PrefixList),
            "prefix_list"
        );
        assert_eq!(
            structure_kind_name(StructureKind::RoutePolicy),
            "route_policy"
        );
        assert_eq!(structure_kind_name(StructureKind::Vrf), "vrf");
        assert_eq!(structure_kind_name(StructureKind::Vlan), "vlan");
        assert_eq!(structure_kind_name(StructureKind::Interface), "interface");
        assert_eq!(
            structure_kind_name(StructureKind::NetworkObjectGroup),
            "network_object_group"
        );
        assert_eq!(
            structure_kind_name(StructureKind::ServiceObjectGroup),
            "service_object_group"
        );
        assert_eq!(
            structure_kind_name(StructureKind::CommunityList),
            "community_list"
        );
        assert_eq!(
            structure_kind_name(StructureKind::AsPathAccessList),
            "as_path_access_list"
        );
        assert_eq!(structure_kind_name(StructureKind::NatPool), "nat_pool");
        assert_eq!(structure_kind_name(StructureKind::PbrPolicy), "pbr_policy");
        assert_eq!(
            structure_kind_name(StructureKind::SecurityZone),
            "security_zone"
        );
        assert_eq!(
            structure_kind_name(StructureKind::FirewallPolicy),
            "firewall_policy"
        );
        assert_eq!(structure_kind_name(StructureKind::LbPool), "lb_pool");
        assert_eq!(
            structure_kind_name(StructureKind::VirtualServer),
            "virtual_server"
        );
        assert_eq!(
            structure_kind_name(StructureKind::NacUserRole),
            "nac_user_role"
        );
    }

    #[test]
    fn next_hop_and_start_location_formatting() {
        let iface_nh = unpack_next_hop(&RibNextHop::Interface {
            interface: "Eth1".to_string(),
        });
        assert_eq!(iface_nh.0, "interface");

        let iface_ip_nh = unpack_next_hop(&RibNextHop::InterfaceAndIp {
            interface: "Eth1".to_string(),
            address: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
        });
        assert_eq!(iface_ip_nh.0, "interface_and_ip");

        let vrf_nh = unpack_next_hop(&RibNextHop::NextVrf {
            vrf: "BLUE".to_string(),
        });
        assert_eq!(vrf_nh.0, "next_vrf");
        assert_eq!(vrf_nh.3.as_deref(), Some("BLUE"));

        assert_eq!(
            format_start_location(&StartLocation::interface("r1", "Gi0/0")),
            "r1[Gi0/0]"
        );
    }

    #[test]
    #[allow(clippy::cognitive_complexity)]
    fn adaptive_indices_and_rle_helper_cover_constant_and_widening_transitions() {
        // Constant path never allocates a dense vector.
        let mut const_col = AdaptiveIndices::Empty;
        for _ in 0..5 {
            const_col.push(0, 5);
        }
        let col = const_col.into_column(vec![AnswerValue::from("default")]);
        assert_eq!(col.len(), 5);
        for i in 0..5 {
            assert_eq!(col.value_at(i), &AnswerValue::from("default"));
        }

        // Empty path.
        let empty = AdaptiveIndices::Empty.into_column(Vec::new());
        assert_eq!(empty.len(), 0);

        // Diverging path: U8, U16, and U32 materialization.
        let mut u8_col = AdaptiveIndices::Empty;
        u8_col.push(0, 4);
        u8_col.push(0, 4);
        u8_col.push(1, 4);
        let col_u8 = u8_col.into_column(vec![AnswerValue::from(10_u32), AnswerValue::from(20_u32)]);
        assert_eq!(col_u8.len(), 3);
        assert_eq!(col_u8.value_at(0), &AnswerValue::from(10_u32));
        assert_eq!(col_u8.value_at(1), &AnswerValue::from(10_u32));
        assert_eq!(col_u8.value_at(2), &AnswerValue::from(20_u32));

        let mut u16_col = AdaptiveIndices::Empty;
        u16_col.push(0, 2);
        u16_col.push(300, 2);
        let pool_u16: Vec<AnswerValue> = (0..301_u32).map(AnswerValue::from).collect();
        let col_u16 = u16_col.into_column(pool_u16);
        assert_eq!(col_u16.value_at(0), &AnswerValue::from(0_u32));
        assert_eq!(col_u16.value_at(1), &AnswerValue::from(300_u32));

        // rle_or_constant_column helper.
        assert_eq!(rle_or_constant_column(Vec::new(), Vec::new(), 0).len(), 0);
        let single = rle_or_constant_column(vec![3], vec![AnswerValue::from("r1")], 3);
        assert_eq!(single.value_at(2), &AnswerValue::from("r1"));
        let multi = rle_or_constant_column(
            vec![2, 5],
            vec![AnswerValue::from("r1"), AnswerValue::from("r2")],
            5,
        );
        assert_eq!(multi.value_at(1), &AnswerValue::from("r1"));
        assert_eq!(multi.value_at(2), &AnswerValue::from("r2"));
        assert_eq!(multi.value_at(4), &AnswerValue::from("r2"));
    }

    #[test]
    #[allow(clippy::cognitive_complexity)]
    fn routes_question_segmented_rle_matches_row_table_bit_for_bit() {
        use hier_config_ir::{
            Ipv4Prefix, NeutralConfig, NeutralDeviceConfig, NeutralInterface, StaticRoute,
            StaticRouteNextHop,
        };

        // 4 devices × 600 static routes = 2,400+ routes (> 2,048 parallel segmented threshold).
        let mut snapshot = NetworkSnapshot::new();
        for dev_idx in 0u8..4 {
            let mut cfg = NeutralConfig::new();
            let mut iface = NeutralInterface::new("Eth0");
            iface.l3_mut().ipv4_addresses.push(
                format!("10.0.{dev_idx}.1/24")
                    .parse::<Ipv4Prefix>()
                    .expect("iface prefix"),
            );
            cfg.interfaces.insert("Eth0".to_owned(), iface);
            for r in 0u16..600 {
                let b2 = u8::try_from(r / 256).expect("octet");
                let b3 = u8::try_from(r % 256).expect("octet");
                let pfx: IrIpPrefix = format!("192.168.{b2}.{b3}/32")
                    .parse()
                    .expect("static prefix");
                cfg.routing.static_routes.push(StaticRoute {
                    vrf: DEFAULT_VRF.to_owned(),
                    prefix: pfx,
                    next_hop: StaticRouteNextHop::Ip {
                        address: IpAddr::V4(Ipv4Addr::new(10, 0, dev_idx, 254)),
                    },
                    admin_distance: None,
                    tag: None,
                    track_id: None,
                    as_path: Vec::new(),
                    color: None,
                    color2: None,
                    no_resolve: false,
                });
            }
            snapshot =
                snapshot.with_device(format!("r{dev_idx}"), NeutralDeviceConfig::from_model(cfg));
        }

        let dp = Dataplane::from_snapshot(&snapshot);
        let seg_table = RoutesQuestion::new().execute(&dp);
        assert!(seg_table.len() >= 2_400);
        assert!(!seg_table.is_materialized());

        // Build reference row-based AnswerTable directly from packed_ribs.
        let arena = dp.route_arena();
        let mut expected_rows = Vec::with_capacity(seg_table.len());
        for (node_name, vrf_ribs) in dp.packed_ribs() {
            for (vrf_name, packed_rib) in vrf_ribs {
                let rib = packed_rib.to_vrf_rib(arena);
                for route in rib.routes().values().flat_map(|v| v.iter()) {
                    let (nh_type, nh_ip, nh_iface, next_vrf) = unpack_next_hop(&route.next_hop);
                    expected_rows.push(
                        AnswerRow::new()
                            .with_value("node", node_name.clone())
                            .with_value("vrf", vrf_name.clone())
                            .with_value("network", format_ip_prefix_fast(route.prefix))
                            .with_value("protocol", route_protocol_name(route.protocol))
                            .with_value("admin_distance", route.admin_distance)
                            .with_value("metric", route.metric)
                            .with_value("next_hop_type", nh_type)
                            .with_value("next_hop_ip", nh_ip)
                            .with_value("next_hop_interface", nh_iface)
                            .with_value("next_vrf", next_vrf)
                            .with_value("tag", route.tag),
                    );
                }
            }
        }
        let row_table =
            AnswerTable::new("routes", seg_table.columns().to_vec()).with_rows(expected_rows);

        assert_eq!(seg_table.len(), row_table.len());
        assert_eq!(seg_table, row_table);
        assert_eq!(seg_table.row_at(0), row_table.row_at(0));
        assert_eq!(
            seg_table.row_at(seg_table.len() / 2),
            row_table.row_at(row_table.len() / 2)
        );
        assert_eq!(
            seg_table.row_at(seg_table.len() - 1),
            row_table.row_at(row_table.len() - 1)
        );
        assert!(seg_table.iter().eq(row_table.iter()));
        assert!(!seg_table.is_materialized());

        // Also check `with_limit` across device boundary.
        let limited = RoutesQuestion::new().with_limit(700).execute(&dp);
        let mut expected_limited = row_table.clone();
        expected_limited.truncate_rows(700);
        assert_eq!(limited, expected_limited);
        assert_eq!(
            limited.to_json_value().expect("limited json"),
            expected_limited.to_json_value().expect("exp limited json")
        );

        // Verify `truncate_rows()` and `to_json_value()` on the LazySegmented table.
        let mut trunc_lazy = seg_table;
        trunc_lazy.truncate_rows(1_500);
        let mut expected_trunc = row_table;
        expected_trunc.truncate_rows(1_500);
        assert!(!trunc_lazy.is_materialized());
        assert_eq!(trunc_lazy.len(), 1_500);
        assert_eq!(trunc_lazy, expected_trunc);
        assert_eq!(
            trunc_lazy.to_json_value().expect("trunc lazy json"),
            expected_trunc.to_json_value().expect("exp trunc json")
        );
        assert!(!dp.has_unpacked_ribs());
    }

    #[test]
    #[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
    fn routes_question_lazy_segmented_filters_limit_and_json_parity() {
        use hier_config_ir::{
            Ipv4Prefix, NeutralConfig, NeutralDeviceConfig, NeutralInterface, StaticRoute,
            StaticRouteNextHop,
        };

        // 5 devices × (1 connected + 550 static routes) = 2,755 routes (> 2,048 lazy threshold).
        let mut snapshot = NetworkSnapshot::new();
        for dev_idx in 0u8..5 {
            let mut cfg = NeutralConfig::new();
            let mut iface = NeutralInterface::new("Eth0");
            iface.l3_mut().ipv4_addresses.push(
                format!("10.10.{dev_idx}.1/24")
                    .parse::<Ipv4Prefix>()
                    .expect("iface prefix"),
            );
            cfg.interfaces.insert("Eth0".to_owned(), iface);
            for r in 0u16..550 {
                let b2 = u8::try_from(r / 256).expect("octet");
                let b3 = u8::try_from(r % 256).expect("octet");
                let pfx: IrIpPrefix = format!("198.51.{b2}.{b3}/32")
                    .parse()
                    .expect("static prefix");
                let next_hop = if r % 10 == 0 {
                    StaticRouteNextHop::Discard
                } else {
                    StaticRouteNextHop::Ip {
                        address: IpAddr::V4(Ipv4Addr::new(10, 10, dev_idx, 254)),
                    }
                };
                cfg.routing.static_routes.push(StaticRoute {
                    vrf: DEFAULT_VRF.to_owned(),
                    prefix: pfx,
                    next_hop,
                    admin_distance: Some(if r % 2 == 0 { 1 } else { 5 }),
                    tag: (r % 5 == 0).then_some(u32::from(r) + 100),
                    track_id: None,
                    as_path: Vec::new(),
                    color: None,
                    color2: None,
                    no_resolve: false,
                });
            }
            snapshot =
                snapshot.with_device(format!("r{dev_idx}"), NeutralDeviceConfig::from_model(cfg));
        }

        let dp = Dataplane::from_snapshot(&snapshot);
        let arena = dp.route_arena();

        let build_expected = |prefix_filter: Option<IrIpPrefix>,
                              protocols: &[RouteProtocol],
                              limit: Option<usize>| {
            let full_cols = RoutesQuestion::new().execute(&dp).columns().to_vec();
            let mut rows = Vec::new();
            for (node_name, vrf_ribs) in dp.packed_ribs() {
                for (vrf_name, packed_rib) in vrf_ribs {
                    let rib = packed_rib.to_vrf_rib(arena);
                    for route in rib.routes().values().flat_map(|v| v.iter()) {
                        if let Some(target) = prefix_filter
                            && route.prefix != target
                        {
                            continue;
                        }
                        if !protocols.is_empty() && !protocols.contains(&route.protocol) {
                            continue;
                        }
                        let (nh_type, nh_ip, nh_iface, next_vrf) = unpack_next_hop(&route.next_hop);
                        rows.push(
                            AnswerRow::new()
                                .with_value("node", node_name.clone())
                                .with_value("vrf", vrf_name.clone())
                                .with_value("network", format_ip_prefix_fast(route.prefix))
                                .with_value("protocol", route_protocol_name(route.protocol))
                                .with_value("admin_distance", route.admin_distance)
                                .with_value("metric", route.metric)
                                .with_value("next_hop_type", nh_type)
                                .with_value("next_hop_ip", nh_ip)
                                .with_value("next_hop_interface", nh_iface)
                                .with_value("next_vrf", next_vrf)
                                .with_value("tag", route.tag),
                        );
                    }
                }
            }
            let mut tbl = AnswerTable::new("routes", full_cols).with_rows(rows);
            if let Some(cap) = limit {
                tbl.truncate_rows(cap);
            }
            tbl
        };

        // 1. LazySegmented with `limit` above threshold (2,200 > 2,048).
        let lazy_limited = RoutesQuestion::new().with_limit(2_200).execute(&dp);
        let exp_limited = build_expected(None, &[], Some(2_200));
        assert_eq!(lazy_limited.len(), 2_200);
        assert!(!lazy_limited.is_materialized());
        assert_eq!(lazy_limited, exp_limited);
        assert_eq!(
            lazy_limited.to_json_value().expect("lazy limited json"),
            exp_limited.to_json_value().expect("exp limited json")
        );
        assert!(!lazy_limited.is_materialized());

        // 2. LazySegmented with `protocol` filter (2,750 Static routes > 2,048).
        let lazy_proto = RoutesQuestion::new()
            .with_protocols(vec![RouteProtocol::Static])
            .execute(&dp);
        let exp_proto = build_expected(None, &[RouteProtocol::Static], None);
        assert_eq!(lazy_proto.len(), 2_750);
        assert!(!lazy_proto.is_materialized());
        assert_eq!(lazy_proto, exp_proto);
        assert_eq!(
            lazy_proto.to_json_value().expect("lazy proto json"),
            exp_proto.to_json_value().expect("exp proto json")
        );
        assert!(!lazy_proto.is_materialized());

        // 3. `prefix` filter (5 matching rows across 5 devices) + JSON parity.
        let target_pfx: IrIpPrefix = "198.51.0.10/32".parse().expect("target prefix");
        let pfx_table = RoutesQuestion::new().with_prefix(target_pfx).execute(&dp);
        let exp_pfx = build_expected(Some(target_pfx), &[], None);
        assert_eq!(pfx_table.len(), 5);
        assert!(!pfx_table.is_materialized());
        assert_eq!(pfx_table, exp_pfx);
        assert_eq!(
            pfx_table.to_json_value().expect("pfx json"),
            exp_pfx.to_json_value().expect("exp pfx json")
        );

        // 4. `protocol` + `prefix` + `limit` combined.
        let combo = RoutesQuestion::new()
            .with_prefix(target_pfx)
            .with_protocols(vec![RouteProtocol::Static])
            .with_limit(3)
            .execute(&dp);
        let exp_combo = build_expected(Some(target_pfx), &[RouteProtocol::Static], Some(3));
        assert_eq!(combo.len(), 3);
        assert_eq!(combo, exp_combo);
        assert_eq!(
            combo.to_json_value().expect("combo json"),
            exp_combo.to_json_value().expect("exp combo json")
        );

        assert!(!dp.has_unpacked_ribs());
    }

    #[test]
    fn filter_line_reachability_detects_zone_policy_shadowing_and_filters_by_policy_name() {
        use hier_config_ir::{
            IpProtocol, NeutralDeviceConfig, PortRange, SecurityZone, ZonePolicyRule,
        };

        let mut model = hier_config_ir::NeutralConfig::new();
        model.security_mut().security_zones.insert(
            "TRUST".to_string(),
            SecurityZone::new("TRUST").with_interface("port1"),
        );
        model.security_mut().security_zones.insert(
            "DMZ".to_string(),
            SecurityZone::new("DMZ").with_interface("port2"),
        );
        model.security_mut().security_zones.insert(
            "UNTRUST".to_string(),
            SecurityZone::new("UNTRUST").with_interface("port3"),
        );

        // TRUST->UNTRUST: rule 0 + rule 1 jointly shadow rule 2
        model.security_mut().zone_policies.push(Arc::new(
            ZonePolicyRule::new("trust-low-half", AclAction::Permit)
                .with_src_zone("TRUST")
                .with_dst_zone("UNTRUST")
                .with_src_prefix("10.0.0.0/25".parse().expect("prefix")),
        ));
        model.security_mut().zone_policies.push(Arc::new(
            ZonePolicyRule::new("trust-high-half", AclAction::Permit)
                .with_src_zone("TRUST")
                .with_dst_zone("UNTRUST")
                .with_src_prefix("10.0.0.128/25".parse().expect("prefix")),
        ));
        model.security_mut().zone_policies.push(Arc::new(
            ZonePolicyRule::new("trust-shadowed-24", AclAction::Deny)
                .with_src_zone("TRUST")
                .with_dst_zone("UNTRUST")
                .with_src_prefix("10.0.0.0/24".parse().expect("prefix")),
        ));

        // DMZ->UNTRUST: independent zone pair with single-rule shadowing (rule 3 shadows rule 4)
        model.security_mut().zone_policies.push(Arc::new(
            ZonePolicyRule::new("dmz-allow-all", AclAction::Permit)
                .with_src_zone("DMZ")
                .with_dst_zone("UNTRUST"),
        ));
        model.security_mut().zone_policies.push(Arc::new(
            ZonePolicyRule::new("dmz-shadowed-https", AclAction::Deny)
                .with_src_zone("DMZ")
                .with_dst_zone("UNTRUST")
                .with_ip_protocol(IpProtocol::Tcp)
                .with_dst_port(PortRange::single(443)),
        ));

        // TRUST->DMZ: non-shadowed distinct zone pair
        model.security_mut().zone_policies.push(Arc::new(
            ZonePolicyRule::new("trust-to-dmz-ssh", AclAction::Permit)
                .with_src_zone("TRUST")
                .with_dst_zone("DMZ")
                .with_application("ssh"),
        ));

        let snapshot =
            NetworkSnapshot::new().with_device("fw1", NeutralDeviceConfig::from_model(model));

        // Unfiltered query returns both shadowed zone policy rules (and 0 for TRUST->DMZ)
        let all = FilterLineReachabilityQuestion::new()
            .execute(&snapshot)
            .expect("flr");
        assert_eq!(all.len(), 2);

        let dmz_row = &all.rows()[0];
        assert_eq!(dmz_row.get("node"), Some(&AnswerValue::from("fw1")));
        assert_eq!(
            dmz_row.get("filter_name"),
            Some(&AnswerValue::from("DMZ->UNTRUST"))
        );
        assert_eq!(
            dmz_row.get("address_family"),
            Some(&AnswerValue::from("zone_policy"))
        );
        assert_eq!(
            dmz_row.get("unreachable_line_index"),
            Some(&AnswerValue::from(4usize))
        );
        assert_eq!(
            dmz_row.get("unreachable_line_name"),
            Some(&AnswerValue::from("dmz-shadowed-https"))
        );
        assert_eq!(
            dmz_row.get("blocking_lines"),
            Some(&AnswerValue::List(vec![AnswerValue::from(3usize)]))
        );
        assert_eq!(
            dmz_row.get("independently_unmatchable"),
            Some(&AnswerValue::Bool(false))
        );

        let trust_row = &all.rows()[1];
        assert_eq!(
            trust_row.get("filter_name"),
            Some(&AnswerValue::from("TRUST->UNTRUST"))
        );
        assert_eq!(
            trust_row.get("unreachable_line_index"),
            Some(&AnswerValue::from(2usize))
        );
        assert_eq!(
            trust_row.get("unreachable_line_name"),
            Some(&AnswerValue::from("trust-shadowed-24"))
        );
        assert_eq!(
            trust_row.get("blocking_lines"),
            Some(&AnswerValue::List(vec![
                AnswerValue::from(0usize),
                AnswerValue::from(1usize),
            ]))
        );

        // Filter by zone policy name using with_filters(...)
        let filtered = FilterLineReachabilityQuestion::new()
            .with_filters(vec!["TRUST->UNTRUST".to_string()])
            .execute(&snapshot)
            .expect("filtered flr");
        assert_eq!(filtered.len(), 1);
        assert_eq!(
            filtered.rows()[0].get("filter_name"),
            Some(&AnswerValue::from("TRUST->UNTRUST"))
        );
        assert_eq!(
            filtered.rows()[0].get("unreachable_line_name"),
            Some(&AnswerValue::from("trust-shadowed-24"))
        );
    }

    #[test]
    fn filter_line_reachability_deduplicates_identical_fortios_zone_policies_across_firewalls() {
        use hier_config_ir::{
            NetworkObjectGroup, NeutralDeviceConfig, SecurityZone, ZonePolicyRule,
        };

        let shared_rules = vec![
            Arc::new(
                ZonePolicyRule::new("allow-corp-web", AclAction::Permit)
                    .with_src_zone("LAN")
                    .with_dst_zone("WAN")
                    .with_src_object_group("CORP_SUBNETS")
                    .with_application("https"),
            ),
            Arc::new(
                ZonePolicyRule::new("shadowed-branch-web", AclAction::Deny)
                    .with_src_zone("LAN")
                    .with_dst_zone("WAN")
                    .with_src_prefix("10.10.1.0/24".parse().expect("prefix"))
                    .with_application("https"),
            ),
        ];

        let mut snapshot = NetworkSnapshot::new();
        // 20 identical FortiOS firewalls sharing the same zone policy template (all shadowed)
        for i in 0..20 {
            let mut model = hier_config_ir::NeutralConfig::new();
            model
                .security_mut()
                .security_zones
                .insert("LAN".to_string(), SecurityZone::new("LAN"));
            model
                .security_mut()
                .security_zones
                .insert("WAN".to_string(), SecurityZone::new("WAN"));
            model.security_mut().network_object_groups.insert(
                "CORP_SUBNETS".to_string(),
                Arc::new(NetworkObjectGroup {
                    name: "CORP_SUBNETS".to_string(),
                    prefixes: vec!["10.10.0.0/16".parse().expect("prefix")],
                    ipv6_prefixes: Vec::new(),
                    fqdns: Vec::new(),
                    nested_groups: Vec::new(),
                }),
            );
            model.security_mut().zone_policies.clone_from(&shared_rules);
            snapshot = snapshot.with_device(
                format!("fgt-{i:02}"),
                NeutralDeviceConfig::from_model(model),
            );
        }

        // 1 firewall with the same rule Arcs but a different CORP_SUBNETS prefix (NOT shadowed)
        let mut distinct_model = hier_config_ir::NeutralConfig::new();
        distinct_model
            .security_mut()
            .security_zones
            .insert("LAN".to_string(), SecurityZone::new("LAN"));
        distinct_model
            .security_mut()
            .security_zones
            .insert("WAN".to_string(), SecurityZone::new("WAN"));
        distinct_model.security_mut().network_object_groups.insert(
            "CORP_SUBNETS".to_string(),
            Arc::new(NetworkObjectGroup {
                name: "CORP_SUBNETS".to_string(),
                prefixes: vec!["10.20.0.0/16".parse().expect("prefix")],
                ipv6_prefixes: Vec::new(),
                fqdns: Vec::new(),
                nested_groups: Vec::new(),
            }),
        );
        distinct_model.security_mut().zone_policies = shared_rules;
        snapshot = snapshot.with_device(
            "fgt-distinct",
            NeutralDeviceConfig::from_model(distinct_model),
        );

        let table = FilterLineReachabilityQuestion::new()
            .execute(&snapshot)
            .expect("fleet flr");
        assert_eq!(table.len(), 20);
        for row in table.rows() {
            assert_ne!(
                row.get("node"),
                Some(&AnswerValue::from("fgt-distinct")),
                "distinct object-group resolution must not collide with cached template"
            );
            assert_eq!(row.get("filter_name"), Some(&AnswerValue::from("LAN->WAN")));
            assert_eq!(
                row.get("address_family"),
                Some(&AnswerValue::from("zone_policy"))
            );
            assert_eq!(
                row.get("unreachable_line_index"),
                Some(&AnswerValue::from(1usize))
            );
            assert_eq!(
                row.get("blocking_lines"),
                Some(&AnswerValue::List(vec![AnswerValue::from(0usize)]))
            );
        }
    }
}
