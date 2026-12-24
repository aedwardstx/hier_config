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

use hier_config_dataplane::symbolic::PathConstraints;
use hier_config_dataplane::{
    Dataplane, FactoredReachabilityEngine, FactoredReachabilityResult, FlowDisposition,
    MAX_TRACEROUTE_HOPS, StartLocation, SymbolicReachabilityEngine, Trace, TracerouteEngine,
    expand_ipv6_object_groups_with_resolutions, expand_object_groups_with_resolutions,
    resolve_network_object_group_with_resolutions, resolve_service_object_group,
};
use hier_config_forwarding::firewall::expand_application_name;
use hier_config_forwarding::zone_policy_line_reachability_with_resolutions;
use hier_config_ir::{
    AclAction, DEFAULT_VRF, IpPrefix as IrIpPrefix, StructureId, StructureKind, SwitchportMode,
    TtlMatch,
};
#[cfg(test)]
use hier_config_route_arena::RibNextHop;
use hier_config_route_arena::{
    CompactNextHop, PackedRibEntry, PackedVrfRib, PrefixId, RouteArena, RouteProtocol,
};
use hier_config_symbolic::{
    BddArena, BddId, BddLimitError, DEFAULT_MAX_BDD_NODES, FddArena, FddField, FddId, Flow,
    FlowWitness, HeaderError, HeaderSpace, IpPrefix as HsIpPrefix, Ipv4Prefix as HsIpv4Prefix,
    Ipv6Prefix as HsIpv6Prefix, PortRange as HsPortRange, TcpFlags, TcpFlagsMatch,
    encode_ipv4_acl_line, encode_ipv6_acl_line, filter_line_reachability,
    ipv6_filter_line_reachability, test_filter, test_ipv6_filter,
};
use hier_config_topology::{NetworkSnapshot, SynthesizedTopology};
use serde::{Deserialize, Serialize};

use crate::answer::{
    AnswerRow, AnswerTable, AnswerValue, ColumnIndices, ColumnarColumn, ColumnarTable,
    LazyTableSegmentProvider, RowSchema,
};
use crate::dsl::{
    SUCCESS_DISPOSITIONS, acl_action_name, decode_compact_next_hop, flow_to_value,
    format_start_location, matches_filter as matches_filter_list, route_protocol_name, str_list,
    structure_kind_name, trace_hops_to_value, trace_to_value,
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
    /// Allowed DSCP values (`0..=63`, empty matches any DSCP).
    pub dscps: Vec<u8>,
    /// Optional inclusive TTL / hop-limit range `(min, max)`.
    pub ttl_range: Option<(u8, u8)>,
    /// Optional stateful session `tracked` flag constraint.
    pub tracked: Option<bool>,
}

impl_question_builders!(HeaderConstraint {
    push ip_protocols: u8 => with_ip_protocol,
    push src_ports: HsPortRange => with_src_port,
    push dst_ports: HsPortRange => with_dst_port,
    push icmp_types: u8 => with_icmp_type,
    push icmp_codes: u8 => with_icmp_code,
    const_some tcp_flags: TcpFlagsMatch => with_tcp_flags,
    push dscps: u8 => with_dscp,
    const_some ttl_range: (u8, u8) => with_ttl_range,
    const_some tracked: bool => with_tracked,
});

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
    #[serde(skip_serializing_if = "Vec::is_empty")]
    dscps: Vec<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ttl_range: Option<(u8, u8)>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tracked: Option<bool>,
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
            dscps: self.dscps.clone(),
            ttl_range: self.ttl_range,
            tracked: self.tracked,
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
            dscps: wire.dscps,
            ttl_range: wire.ttl_range,
            tracked: wire.tracked,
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
        acc = intersect_union(arena, acc, &self.dscps, |a, &d| {
            HeaderSpace::encode_dscp(a, d)
        })?;
        if let Some((start, end)) = self.ttl_range {
            let ttl_bdd = HeaderSpace::encode_ttl_match(
                arena,
                TtlMatch {
                    start,
                    end,
                    negated: false,
                },
            )?;
            acc = arena.and(acc, ttl_bdd)?;
        }
        if let Some(tracked) = self.tracked {
            let tracked_bdd = HeaderSpace::encode_tracked(arena, tracked)?;
            acc = arena.and(acc, tracked_bdd)?;
        }

        Ok(acc)
    }

    /// Compiles an IPv4-compatible [`HeaderConstraint`] into an 8-level [`FddArena`] predicate.
    ///
    /// Returns `None` if the constraint targets IPv6 packets.
    pub fn encode_ipv4_fdd(&self, arena: &mut FddArena) -> Option<FddId> {
        self.encode_ip_fdd(arena, IpVersion::V4)
    }

    /// Compiles an IPv6-compatible [`HeaderConstraint`] into an 8-level [`FddArena`] predicate.
    ///
    /// Returns `None` if the constraint targets IPv4 packets.
    pub fn encode_ipv6_fdd(&self, arena: &mut FddArena) -> Option<FddId> {
        self.encode_ip_fdd(arena, IpVersion::V6)
    }

    fn encode_ip_fdd(&self, arena: &mut FddArena, version: IpVersion) -> Option<FddId> {
        let other = match version {
            IpVersion::V4 => IpVersion::V6,
            IpVersion::V6 => IpVersion::V4,
        };
        if self.ip_version == Some(other)
            || self
                .src_prefixes
                .iter()
                .chain(self.dst_prefixes.iter())
                .any(|p| prefix_version(*p) == other)
        {
            return None;
        }
        let mut acc = match version {
            IpVersion::V4 => arena.encode_ipv4_only(),
            IpVersion::V6 => arena.encode_ipv6_only(),
        };
        acc = fdd_intersect_union(arena, acc, &self.src_prefixes, |a, &p| {
            encode_fdd_prefix(a, FddField::SrcIp, p, version)
        });
        acc = fdd_intersect_union(arena, acc, &self.dst_prefixes, |a, &p| {
            encode_fdd_prefix(a, FddField::DstIp, p, version)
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
        acc = fdd_intersect_union(arena, acc, &self.dscps, |a, &d| {
            if d > 63 {
                FddId::FALSE
            } else {
                a.encode_interval(FddField::Dscp, u128::from(d), u128::from(d))
            }
        });
        if let Some((start, end)) = self.ttl_range {
            let term = if start > end {
                FddId::FALSE
            } else {
                arena.encode_interval(FddField::Ttl, u128::from(start), u128::from(end))
            };
            acc = arena.and(acc, term);
        }
        if let Some(tracked) = self.tracked {
            let v = u128::from(u8::from(tracked));
            let term = arena.encode_interval(FddField::Tracked, v, v);
            acc = arena.and(acc, term);
        }
        acc
    }

    fn is_explicitly_version(&self, version: IpVersion) -> bool {
        self.ip_version == Some(version)
            || [&self.src_prefixes, &self.dst_prefixes]
                .into_iter()
                .any(|ps| !ps.is_empty() && ps.iter().all(|&p| prefix_version(p) == version))
    }

    fn is_explicitly_ipv4(&self) -> bool {
        self.is_explicitly_version(IpVersion::V4)
    }

    fn is_explicitly_ipv6(&self) -> bool {
        self.is_explicitly_version(IpVersion::V6)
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

const fn prefix_version(prefix: HsIpPrefix) -> IpVersion {
    match prefix {
        HsIpPrefix::V4(_) => IpVersion::V4,
        HsIpPrefix::V6(_) => IpVersion::V6,
    }
}

const fn prefix_bounds_u128(lo: u128, prefix_len: u8, width: u8) -> (u128, u128) {
    let max_val = if width == 32 {
        u32::MAX as u128
    } else {
        u128::MAX
    };
    let mask = if prefix_len == 0 {
        0u128
    } else if prefix_len >= width {
        max_val
    } else {
        max_val & !((1u128 << (width - prefix_len)) - 1)
    };
    let net = lo & mask;
    (net, net | (max_val & !mask))
}

fn encode_fdd_prefix(
    arena: &mut FddArena,
    field: FddField,
    prefix: HsIpPrefix,
    version: IpVersion,
) -> FddId {
    let (lo, hi) = match (version, prefix) {
        (IpVersion::V4, HsIpPrefix::V4(v4)) => {
            prefix_bounds_u128(u128::from(v4.addr().to_bits()), v4.prefix_len(), 32)
        }
        (IpVersion::V6, HsIpPrefix::V6(v6)) => {
            prefix_bounds_u128(v6.addr().to_bits(), v6.prefix_len(), 128)
        }
        _ => return FddId::FALSE,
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
        FlowDisposition::MtuExceeded => "mtu_exceeded",
        FlowDisposition::MplsLspBroken => "mpls_lsp_broken",
        FlowDisposition::TtlExceeded => "ttl_exceeded",
        FlowDisposition::AsymmetricFirewallDrop => "asymmetric_firewall_drop",
    }
}

const fn switchport_mode_name(mode: SwitchportMode) -> &'static str {
    match mode {
        SwitchportMode::Access => "access",
        SwitchportMode::Trunk => "trunk",
        SwitchportMode::Routed => "routed",
        SwitchportMode::Dot1qTunnel => "dot1q_tunnel",
    }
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

mod filters;
mod reachability;
mod routes;
mod structures;
mod traceroute;

#[cfg(test)]
mod tests;

pub use filters::{
    FilterLineReachabilityQuestion, SearchFiltersQuestion, TestFiltersQuestion,
    expand_v4_acl_with_resolutions, expand_v6_acl_with_resolutions,
};
pub use reachability::{DifferentialReachabilityQuestion, ReachabilityQuestion};
pub use routes::{EdgeType, EdgesQuestion, InterfacePropertiesQuestion, RoutesQuestion};
pub use structures::{
    UndefinedReferencesQuestion, UnusedStructuresQuestion, effective_structure_analysis,
    is_effective_structure_defined, is_system_predefined_structure, strip_f5_partition,
};
pub use traceroute::{BidirectionalTrace, BidirectionalTracerouteQuestion, TracerouteQuestion};
