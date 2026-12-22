//! Parameter extraction, parsing helpers, and node/glob pattern expansion.

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::ops::RangeInclusive;

use hier_config_auditors::FindingSeverity;
use hier_config_dataplane::{FlowDisposition, StartLocation};
use hier_config_ir::{
    AclAction, BgpOrigin, DEFAULT_VRF, IpPrefix, RoutePolicyAction, RoutePolicyContext,
    RouteSourceProtocol, StructureKind,
};
use hier_config_minesweeper::{BgpRouteConstraints, PrefixSpaceConstraint};
use hier_config_minesweeper::{
    BgpSessionContext, PolicyEvalOptions, PolicyVendorSemantics,
    RoutePolicyDirection as MinesweeperDirection,
};
use hier_config_questions::NetworkAuditSuite;
use hier_config_questions_core::{
    AnswerColumn, AnswerColumnType, HeaderConstraint, IpVersion, RoutePolicyDirection,
    parse_specifier, resolve_nodes,
};
use hier_config_route_arena::RouteProtocol;
use hier_config_symbolic::{
    Flow, Ipv4Prefix as HsIpv4Prefix, Ipv6Prefix as HsIpv6Prefix, PortRange as HsPortRange,
    TcpFlags, TcpFlagsMatch,
};
use hier_config_topology::NetworkSnapshot;
use serde_json::Value;

use crate::error::ServerError;

/// Matches a glob pattern supporting `*` and `?`.
pub(crate) fn glob_matches(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_idx, mut match_idx) = (None, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(si) = star_idx {
            pi = si + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// Matches a single `*`/`?` glob token against `known`, falling back to case-insensitive matching
/// if no exact-case match is found.
pub(crate) fn match_glob_against(known: &[String], token: &str, matched: &mut BTreeSet<String>) {
    let before = matched.len();
    for name in known {
        if glob_matches(token, name) {
            matched.insert(name.clone());
        }
    }
    if matched.len() == before {
        let lower_tok = token.to_ascii_lowercase();
        for name in known {
            if glob_matches(&lower_tok, &name.to_ascii_lowercase()) {
                matched.insert(name.clone());
            }
        }
    }
}

/// Expands node filter patterns (globs like `leaf*`, `*core*`, `rtr-?`, comma-separated lists,
/// or Batfish `NodeSpecifier` expressions) against `snapshot`'s known device names.
#[must_use]
pub fn expand_node_patterns(snapshot: &NetworkSnapshot, raw_patterns: &[String]) -> Vec<String> {
    let known: Vec<String> = snapshot.devices().keys().cloned().collect();
    expand_patterns_against_known(snapshot, raw_patterns, &known)
}

pub(super) fn expand_device_or_host_patterns(
    snapshot: &NetworkSnapshot,
    raw_patterns: &[String],
) -> Vec<String> {
    let known: Vec<String> = snapshot
        .devices()
        .keys()
        .chain(snapshot.hosts().keys())
        .cloned()
        .collect();
    expand_patterns_against_known(snapshot, raw_patterns, &known)
}

fn expand_patterns_against_known(
    snapshot: &NetworkSnapshot,
    raw_patterns: &[String],
    known: &[String],
) -> Vec<String> {
    if raw_patterns.is_empty() {
        return Vec::new();
    }
    let mut matched = BTreeSet::new();

    for entry in raw_patterns {
        let trimmed = entry.trim();
        if trimmed.is_empty() {
            continue;
        }
        // If it looks like a full NodeSpecifier expression with set operators or regex, try it first.
        if (trimmed.starts_with('/')
            || trimmed.starts_with('@')
            || trimmed.contains('&')
            || trimmed.contains('\\'))
            && let Ok(expr) = parse_specifier(trimmed)
            && let Ok(resolved) = resolve_nodes(&expr, snapshot)
        {
            matched.extend(resolved);
            continue;
        }

        for token in trimmed.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            let before = matched.len();
            if token.contains('*')
                || token.contains('?')
                || token.starts_with('^')
                || token.ends_with('$')
                || (token.starts_with('/') && token.ends_with('/'))
            {
                match_single_node_token(known, token, &mut matched);
            } else if let Ok(expr) = parse_specifier(token)
                && let Ok(resolved) = resolve_nodes(&expr, snapshot)
                && !resolved.is_empty()
            {
                matched.extend(resolved);
            } else {
                match_single_node_token(known, token, &mut matched);
                if matched.len() == before {
                    matched.insert(token.to_string());
                }
            }
        }
    }

    matched.into_iter().collect()
}

pub(super) fn param_str<'a>(p: &'a Value, key: &str) -> Option<&'a str> {
    p.get(key).and_then(Value::as_str)
}

pub(super) fn param_str_or<'a>(p: &'a Value, primary: &str, fallback: &str) -> Option<&'a str> {
    p.get(primary)
        .or_else(|| p.get(fallback))
        .and_then(Value::as_str)
}

pub(super) fn param_bool(p: &Value, key: &str) -> Option<bool> {
    p.get(key).and_then(Value::as_bool)
}

pub(super) fn param_int<T: TryFrom<u64>>(p: &Value, key: &str) -> Option<T> {
    p.get(key)
        .and_then(Value::as_u64)
        .and_then(|v| T::try_from(v).ok())
}

pub(super) fn param_str_list(p: &Value, key: &str) -> Vec<String> {
    match p.get(key) {
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(Value::as_str)
            .map(ToString::to_string)
            .collect(),
        Some(Value::String(s)) if !s.trim().is_empty() => vec![s.clone()],
        _ => Vec::new(),
    }
}

pub(super) fn param_int_list<T: TryFrom<u64>>(p: &Value, key: &str) -> Vec<T> {
    match p.get(key) {
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(Value::as_u64)
            .filter_map(|v| T::try_from(v).ok())
            .collect(),
        Some(Value::Number(n)) => n
            .as_u64()
            .and_then(|v| T::try_from(v).ok())
            .into_iter()
            .collect(),
        _ => Vec::new(),
    }
}

pub(super) fn param_ip_list(p: &Value, key: &str) -> Vec<IpAddr> {
    param_str_list(p, key)
        .into_iter()
        .filter_map(|s| s.parse::<IpAddr>().ok())
        .collect()
}

pub(super) fn parse_proto_num(s: &str) -> u8 {
    match s.trim().to_ascii_lowercase().as_str() {
        "icmp" => 1,
        "igmp" => 2,
        "ipip" | "ipv4" => 4,
        "tcp" => 6,
        "udp" => 17,
        "ipv6" => 41,
        "gre" => 47,
        "esp" => 50,
        "ah" => 51,
        "icmpv6" => 58,
        "eigrp" => 88,
        "ospf" => 89,
        "pim" => 103,
        "vrrp" => 112,
        "sctp" => 132,
        other => other.parse::<u8>().unwrap_or(6),
    }
}

pub(super) fn parse_disposition(s: &str) -> Result<FlowDisposition, ServerError> {
    match s.trim().to_ascii_lowercase().as_str() {
        "accepted" => Ok(FlowDisposition::Accepted),
        "delivered_to_subnet" => Ok(FlowDisposition::DeliveredToSubnet),
        "exits_network" => Ok(FlowDisposition::ExitsNetwork),
        "denied_in" => Ok(FlowDisposition::DeniedIn),
        "denied_out" => Ok(FlowDisposition::DeniedOut),
        "no_route" => Ok(FlowDisposition::NoRoute),
        "null_routed" => Ok(FlowDisposition::NullRouted),
        "neighbor_unreachable" => Ok(FlowDisposition::NeighborUnreachable),
        "loop" => Ok(FlowDisposition::Loop),
        "insufficient_info" => Ok(FlowDisposition::InsufficientInfo),
        "mtu_exceeded" => Ok(FlowDisposition::MtuExceeded),
        "mpls_lsp_broken" => Ok(FlowDisposition::MplsLspBroken),
        "ttl_exceeded" => Ok(FlowDisposition::TtlExceeded),
        "asymmetric_firewall_drop" => Ok(FlowDisposition::AsymmetricFirewallDrop),
        other => Err(ServerError::BadRequest(format!(
            "unknown flow disposition '{other}'"
        ))),
    }
}

pub(super) fn parse_route_protocol(s: &str) -> Result<RouteProtocol, ServerError> {
    match s.trim().to_ascii_lowercase().as_str() {
        "connected" | "local" => Ok(RouteProtocol::Connected),
        "static" => Ok(RouteProtocol::Static),
        "ospf" => Ok(RouteProtocol::Ospf),
        "ospf_inter_area" => Ok(RouteProtocol::OspfInterArea),
        "ospf_e1" => Ok(RouteProtocol::OspfE1),
        "ospf_e2" => Ok(RouteProtocol::OspfE2),
        "isis" | "isis_l1" => Ok(RouteProtocol::IsisL1),
        "isis_l2" => Ok(RouteProtocol::IsisL2),
        "eigrp" | "eigrp_internal" => Ok(RouteProtocol::EigrpInternal),
        "eigrp_external" | "eigrpex" => Ok(RouteProtocol::EigrpExternal),
        "rip" => Ok(RouteProtocol::Rip),
        "bgp" | "ebgp" => Ok(RouteProtocol::Ebgp),
        "ibgp" => Ok(RouteProtocol::Ibgp),
        "evpn_type5" => Ok(RouteProtocol::EvpnType5),
        other => Err(ServerError::BadRequest(format!(
            "unknown route protocol '{other}'"
        ))),
    }
}

pub(super) fn parse_param_or<T>(
    p: &Value,
    key: &str,
    default: &str,
    label: &str,
) -> Result<T, ServerError>
where
    T: std::str::FromStr,
    T::Err: std::fmt::Display,
{
    param_str(p, key)
        .unwrap_or(default)
        .parse::<T>()
        .map_err(|err| ServerError::BadRequest(format!("invalid {label}: {err}")))
}

pub(super) fn answer_cols(specs: &[(&str, AnswerColumnType)]) -> Vec<AnswerColumn> {
    specs
        .iter()
        .map(|(name, ty)| AnswerColumn::new(*name, *ty))
        .collect()
}

pub(super) fn parse_acl_action(s: &str) -> Result<AclAction, ServerError> {
    match s.trim().to_ascii_lowercase().as_str() {
        "permit" => Ok(AclAction::Permit),
        "deny" => Ok(AclAction::Deny),
        other => Err(ServerError::BadRequest(format!(
            "unknown ACL action '{other}'; expected 'permit' or 'deny'"
        ))),
    }
}

pub(super) fn parse_route_policy_action(s: &str) -> Result<RoutePolicyAction, ServerError> {
    match s.trim().to_ascii_lowercase().as_str() {
        "permit" => Ok(RoutePolicyAction::Permit),
        "deny" => Ok(RoutePolicyAction::Deny),
        other => Err(ServerError::BadRequest(format!(
            "unknown route policy action '{other}'; expected 'permit' or 'deny'"
        ))),
    }
}

pub(super) fn parse_route_policy_direction(s: &str) -> Result<RoutePolicyDirection, ServerError> {
    match s.trim().to_ascii_lowercase().as_str() {
        "in" => Ok(RoutePolicyDirection::In),
        "out" => Ok(RoutePolicyDirection::Out),
        other => Err(ServerError::BadRequest(format!(
            "unknown route policy direction '{other}'; expected 'in' or 'out'"
        ))),
    }
}

pub(super) fn parse_structure_kind(raw: &str) -> Result<StructureKind, ServerError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "ipv4_acl" | "acl" => Ok(StructureKind::Ipv4Acl),
        "ipv6_acl" => Ok(StructureKind::Ipv6Acl),
        "prefix_list" => Ok(StructureKind::PrefixList),
        "route_policy" | "route_map" => Ok(StructureKind::RoutePolicy),
        "vrf" => Ok(StructureKind::Vrf),
        "vlan" => Ok(StructureKind::Vlan),
        "interface" => Ok(StructureKind::Interface),
        "network_object_group" => Ok(StructureKind::NetworkObjectGroup),
        "service_object_group" => Ok(StructureKind::ServiceObjectGroup),
        "community_list" => Ok(StructureKind::CommunityList),
        "as_path_access_list" => Ok(StructureKind::AsPathAccessList),
        "nat_pool" => Ok(StructureKind::NatPool),
        "pbr_policy" => Ok(StructureKind::PbrPolicy),
        "security_zone" => Ok(StructureKind::SecurityZone),
        "firewall_policy" => Ok(StructureKind::FirewallPolicy),
        "lb_pool" => Ok(StructureKind::LbPool),
        "virtual_server" => Ok(StructureKind::VirtualServer),
        "nac_user_role" => Ok(StructureKind::NacUserRole),
        "route_condition" => Ok(StructureKind::RouteCondition),
        "qos_class_map" => Ok(StructureKind::QosClassMap),
        "qos_policy_map" => Ok(StructureKind::QosPolicyMap),
        "bfd_profile" => Ok(StructureKind::BfdProfile),
        other => Err(ServerError::BadRequest(format!(
            "unknown structure kind '{other}'"
        ))),
    }
}

pub(super) fn parse_hs_prefix(spec: &str) -> Option<hier_config_symbolic::IpPrefix> {
    if let Ok(v4) = spec.parse::<hier_config_ir::Ipv4Prefix>() {
        return HsIpv4Prefix::new(v4.network(), v4.prefix_len())
            .ok()
            .map(hier_config_symbolic::IpPrefix::V4);
    }
    if let Ok(v6) = spec.parse::<hier_config_ir::Ipv6Prefix>() {
        return HsIpv6Prefix::new(v6.network(), v6.prefix_len())
            .ok()
            .map(hier_config_symbolic::IpPrefix::V6);
    }
    if let Ok(ip) = spec.parse::<IpAddr>() {
        return match ip {
            IpAddr::V4(a) => HsIpv4Prefix::new(a, 32)
                .ok()
                .map(hier_config_symbolic::IpPrefix::V4),
            IpAddr::V6(a) => HsIpv6Prefix::new(a, 128)
                .ok()
                .map(hier_config_symbolic::IpPrefix::V6),
        };
    }
    None
}

pub(super) fn parse_port_range(val: &Value) -> Option<HsPortRange> {
    if let Some(n) = val.as_u64().and_then(|v| u16::try_from(v).ok()) {
        return Some(HsPortRange::single(n));
    }
    if let Some(s) = val.as_str() {
        if let Some((lo, hi)) = s.split_once('-') {
            let l = lo.trim().parse::<u16>().ok()?;
            let h = hi.trim().parse::<u16>().ok()?;
            return HsPortRange::new(l, h).ok();
        }
        let p = s.trim().parse::<u16>().ok()?;
        return Some(HsPortRange::single(p));
    }
    if let Some(obj) = val.as_object() {
        let lo = obj
            .get("start")
            .or_else(|| obj.get("low"))
            .and_then(Value::as_u64)
            .and_then(|v| u16::try_from(v).ok())?;
        let hi = obj
            .get("end")
            .or_else(|| obj.get("high"))
            .and_then(Value::as_u64)
            .and_then(|v| u16::try_from(v).ok())?;
        return HsPortRange::new(lo, hi).ok();
    }
    None
}

pub(super) fn push_prefixes(
    p: &Value,
    keys: &[&str],
    out: &mut Vec<hier_config_symbolic::IpPrefix>,
) {
    for key in keys {
        out.extend(
            param_str_list(p, key)
                .iter()
                .filter_map(|s| parse_hs_prefix(s)),
        );
    }
}

pub(super) fn push_port_ranges(p: &Value, keys: &[&str], out: &mut Vec<HsPortRange>) {
    for key in keys {
        match p.get(*key) {
            Some(Value::Array(arr)) => out.extend(arr.iter().filter_map(parse_port_range)),
            Some(other) => out.extend(parse_port_range(other)),
            None => {}
        }
    }
}

pub(super) fn parse_tcp_flags_match_val(val: &Value) -> Option<TcpFlagsMatch> {
    if let Some(obj) = val.as_object() {
        let mask = obj
            .get("mask")
            .and_then(Value::as_u64)
            .and_then(|v| u8::try_from(v).ok())?;
        let value = obj
            .get("value")
            .and_then(Value::as_u64)
            .and_then(|v| u8::try_from(v).ok())?;
        return Some(TcpFlagsMatch::new(mask, value));
    }
    let raw = val.as_str()?.trim();
    if raw.is_empty() {
        return None;
    }
    if raw.eq_ignore_ascii_case("established") {
        return Some(TcpFlagsMatch::new(TcpFlags::ACK, TcpFlags::ACK));
    }
    let mut mask = 0u8;
    let mut bits = 0u8;
    for tok in raw
        .split([',', '|', ' '])
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let negated = tok.starts_with('!');
        let flag = match tok.trim_start_matches('!').to_ascii_uppercase().as_str() {
            "FIN" => TcpFlags::FIN,
            "SYN" => TcpFlags::SYN,
            "RST" => TcpFlags::RST,
            "PSH" => TcpFlags::PSH,
            "ACK" => TcpFlags::ACK,
            "URG" => TcpFlags::URG,
            "ECE" => TcpFlags::ECE,
            "CWR" => TcpFlags::CWR,
            _ => continue,
        };
        mask |= flag;
        if !negated {
            bits |= flag;
        }
    }
    (mask != 0).then(|| TcpFlagsMatch::new(mask, bits))
}

pub(super) fn parse_dscp_token(raw: &str) -> Option<u8> {
    let trimmed = raw.trim();
    if let Ok(num) = trimmed.parse::<u8>() {
        return (num <= 63).then_some(num);
    }
    match trimmed.to_ascii_lowercase().as_str() {
        "default" | "be" | "cs0" => Some(0),
        "cs1" => Some(8),
        "af11" => Some(10),
        "af12" => Some(12),
        "af13" => Some(14),
        "cs2" => Some(16),
        "af21" => Some(18),
        "af22" => Some(20),
        "af23" => Some(22),
        "cs3" => Some(24),
        "af31" => Some(26),
        "af32" => Some(28),
        "af33" => Some(30),
        "cs4" => Some(32),
        "af41" => Some(34),
        "af42" => Some(36),
        "af43" => Some(38),
        "cs5" => Some(40),
        "va" => Some(44),
        "ef" => Some(46),
        "cs6" => Some(48),
        "cs7" => Some(56),
        _ => None,
    }
}

pub(super) fn parse_dscp_val(val: &Value) -> Option<u8> {
    if let Some(n) = val.as_u64().and_then(|v| u8::try_from(v).ok()) {
        return (n <= 63).then_some(n);
    }
    val.as_str().and_then(parse_dscp_token)
}

pub(super) fn push_dscps(p: &Value, keys: &[&str], out: &mut Vec<u8>) {
    for key in keys {
        match p.get(*key) {
            Some(Value::Array(arr)) => out.extend(arr.iter().filter_map(parse_dscp_val)),
            Some(other) => out.extend(parse_dscp_val(other)),
            None => {}
        }
    }
}

pub(super) fn parse_ttl_range_val(val: &Value) -> Option<(u8, u8)> {
    if let Some(n) = val.as_u64().and_then(|v| u8::try_from(v).ok()) {
        return Some((n, n));
    }
    if let Some(arr) = val.as_array()
        && arr.len() == 2
    {
        let lo = arr[0].as_u64().and_then(|v| u8::try_from(v).ok())?;
        let hi = arr[1].as_u64().and_then(|v| u8::try_from(v).ok())?;
        return (lo <= hi).then_some((lo, hi));
    }
    if let Some(obj) = val.as_object() {
        let lo = obj
            .get("min")
            .or_else(|| obj.get("start"))
            .or_else(|| obj.get("low"))
            .and_then(Value::as_u64)
            .and_then(|v| u8::try_from(v).ok())?;
        let hi = obj
            .get("max")
            .or_else(|| obj.get("end"))
            .or_else(|| obj.get("high"))
            .and_then(Value::as_u64)
            .and_then(|v| u8::try_from(v).ok())?;
        return (lo <= hi).then_some((lo, hi));
    }
    if let Some(s) = val.as_str() {
        let trimmed = s.trim();
        if let Some((lo_s, hi_s)) = trimmed.split_once('-') {
            let lo = lo_s.trim().parse::<u8>().ok()?;
            let hi = hi_s.trim().parse::<u8>().ok()?;
            return (lo <= hi).then_some((lo, hi));
        }
        let v = trimmed.parse::<u8>().ok()?;
        return Some((v, v));
    }
    None
}

pub(super) fn parse_header_constraint(p: &Value) -> HeaderConstraint {
    let mut hc = HeaderConstraint::any();
    if let Some(ver) = param_str_or(p, "ip_version", "address_family") {
        hc.ip_version = match ver.trim().to_ascii_lowercase().as_str() {
            "v4" | "ipv4" | "4" => Some(IpVersion::V4),
            "v6" | "ipv6" | "6" => Some(IpVersion::V6),
            _ => None,
        };
    }
    push_prefixes(
        p,
        &["src_ips", "src_prefixes", "src_ip"],
        &mut hc.src_prefixes,
    );
    push_prefixes(
        p,
        &["dst_ips", "dst_prefixes", "dst_ip"],
        &mut hc.dst_prefixes,
    );
    for key in ["ip_protocols", "ip_protocol", "protocol"] {
        hc.ip_protocols
            .extend(param_str_list(p, key).iter().map(|s| parse_proto_num(s)));
    }
    push_port_ranges(p, &["src_ports", "src_port"], &mut hc.src_ports);
    push_port_ranges(p, &["dst_ports", "dst_port"], &mut hc.dst_ports);
    for key in ["icmp_types", "icmp_type"] {
        hc.icmp_types.extend(param_int_list::<u8>(p, key));
    }
    for key in ["icmp_codes", "icmp_code"] {
        hc.icmp_codes.extend(param_int_list::<u8>(p, key));
    }
    if let Some(tf) = p.get("tcp_flags").and_then(parse_tcp_flags_match_val) {
        hc.tcp_flags = Some(tf);
    }
    push_dscps(p, &["dscps", "dscp"], &mut hc.dscps);
    if let Some(ttl) = p
        .get("ttl_range")
        .or_else(|| p.get("ttl"))
        .and_then(parse_ttl_range_val)
    {
        hc.ttl_range = Some(ttl);
    }
    if let Some(tracked) = p.get("tracked").and_then(|v| match v {
        Value::Bool(b) => Some(*b),
        Value::String(s) => match s.trim().to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" => Some(true),
            "false" | "0" | "no" => Some(false),
            _ => None,
        },
        _ => None,
    }) {
        hc.tracked = Some(tracked);
    }
    hc
}

pub(super) fn parse_start_location(
    p: &Value,
    fallback_node: Option<&str>,
) -> Result<StartLocation, ServerError> {
    let node = param_str(p, "start_node")
        .or_else(|| param_str(p, "start"))
        .or(fallback_node)
        .ok_or_else(|| {
            ServerError::BadRequest("question requires 'start_node' parameter".to_string())
        })?;
    if let Some(iface) = param_str(p, "start_interface") {
        Ok(StartLocation::interface(node, iface))
    } else {
        let vrf = param_str(p, "start_vrf").unwrap_or(DEFAULT_VRF);
        Ok(StartLocation::node_vrf(node, vrf))
    }
}

pub(super) fn parse_flow_from_params(p: &Value) -> Result<Flow, ServerError> {
    let ip_protocol = param_int::<u8>(p, "ip_protocol")
        .or_else(|| param_int::<u8>(p, "protocol"))
        .or_else(|| param_str_or(p, "ip_protocol", "protocol").map(parse_proto_num))
        .unwrap_or(6);
    let default_flags = if ip_protocol == 6 {
        TcpFlags::from_bits(TcpFlags::SYN)
    } else {
        TcpFlags::NONE
    };
    let tcp_flags = p
        .get("tcp_flags")
        .and_then(parse_tcp_flags_match_val)
        .map_or(default_flags, |m| TcpFlags::from_bits(m.value()));
    Ok(Flow {
        src_ip: parse_param_or(p, "src_ip", "192.0.2.1", "src_ip")?,
        dst_ip: parse_param_or(p, "dst_ip", "198.51.100.1", "dst_ip")?,
        ip_protocol,
        src_port: param_int(p, "src_port").unwrap_or(54_321),
        dst_port: param_int(p, "dst_port").unwrap_or(if matches!(ip_protocol, 1 | 58) {
            0
        } else {
            443
        }),
        icmp_type: param_int(p, "icmp_type").unwrap_or(if matches!(ip_protocol, 1 | 58) {
            8
        } else {
            0
        }),
        icmp_code: param_int(p, "icmp_code").unwrap_or(0),
        tcp_flags,
    })
}

pub(super) fn parse_route_policy_context(p: &Value) -> RoutePolicyContext {
    let prefix: IpPrefix = param_str(p, "prefix")
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| {
            "10.0.0.0/8"
                .parse::<IpPrefix>()
                .unwrap_or_else(|_| unreachable!("static valid prefix"))
        });
    let mut ctx = RoutePolicyContext::new(prefix);
    if let Some(lp) = param_int(p, "local_preference") {
        ctx.local_preference = lp;
    }
    if let Some(med) = param_int(p, "med") {
        ctx.metric = med;
    }
    if let Some(nh) = param_str(p, "next_hop").and_then(|s| s.parse().ok()) {
        ctx.next_hop = Some(nh);
    }
    ctx.communities = param_str_list(p, "communities").into_iter().collect();
    ctx.as_path = param_int_list(p, "as_path");
    ctx
}

pub(super) fn parse_u32_range_val(val: &Value) -> Option<RangeInclusive<u32>> {
    if let Some(n) = val.as_u64().and_then(|v| u32::try_from(v).ok()) {
        return Some(n..=n);
    }
    if let Some(arr) = val.as_array()
        && arr.len() == 2
    {
        let lo = arr[0].as_u64().and_then(|v| u32::try_from(v).ok())?;
        let hi = arr[1].as_u64().and_then(|v| u32::try_from(v).ok())?;
        return (lo <= hi).then_some(lo..=hi);
    }
    if let Some(obj) = val.as_object() {
        let lo = obj
            .get("start")
            .or_else(|| obj.get("min"))
            .or_else(|| obj.get("low"))
            .and_then(Value::as_u64)
            .and_then(|v| u32::try_from(v).ok())?;
        let hi = obj
            .get("end")
            .or_else(|| obj.get("max"))
            .or_else(|| obj.get("high"))
            .and_then(Value::as_u64)
            .and_then(|v| u32::try_from(v).ok())?;
        return (lo <= hi).then_some(lo..=hi);
    }
    if let Some(s) = val.as_str() {
        let trimmed = s.trim();
        if let Some((lo_s, hi_s)) = trimmed
            .split_once("..=")
            .or_else(|| trimmed.split_once('-'))
        {
            let lo = lo_s.trim().parse::<u32>().ok()?;
            let hi = hi_s.trim().parse::<u32>().ok()?;
            return (lo <= hi).then_some(lo..=hi);
        }
        let v = trimmed.parse::<u32>().ok()?;
        return Some(v..=v);
    }
    None
}

pub(super) fn parse_prefix_space_val(val: &Value) -> Option<PrefixSpaceConstraint> {
    if let Some(s) = val.as_str() {
        let pfx = s.trim().parse::<IpPrefix>().ok()?;
        return Some(PrefixSpaceConstraint::subtree(pfx));
    }
    let obj = val.as_object()?;
    let pfx_str = obj.get("prefix")?.as_str()?;
    let pfx = pfx_str.trim().parse::<IpPrefix>().ok()?;
    if obj.get("exact").and_then(Value::as_bool) == Some(true) {
        return Some(PrefixSpaceConstraint::exact(pfx));
    }
    let min_len = obj
        .get("min_len")
        .or_else(|| obj.get("min_prefix_len"))
        .and_then(Value::as_u64)
        .and_then(|v| u8::try_from(v).ok());
    let max_len = obj
        .get("max_len")
        .or_else(|| obj.get("max_prefix_len"))
        .and_then(Value::as_u64)
        .and_then(|v| u8::try_from(v).ok());
    Some(PrefixSpaceConstraint::new(pfx, min_len, max_len))
}

pub(super) fn parse_prefix_space_list(obj: &Value, key: &str) -> Vec<PrefixSpaceConstraint> {
    match obj.get(key) {
        Some(Value::Array(arr)) => arr.iter().filter_map(parse_prefix_space_val).collect(),
        Some(other) => parse_prefix_space_val(other).into_iter().collect(),
        None => Vec::new(),
    }
}

pub(super) fn parse_bgp_origin_str(raw: &str) -> Option<BgpOrigin> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "igp" => Some(BgpOrigin::Igp),
        "egp" => Some(BgpOrigin::Egp),
        "incomplete" => Some(BgpOrigin::Incomplete),
        _ => None,
    }
}

pub(super) fn parse_route_source_protocol_str(raw: &str) -> Option<RouteSourceProtocol> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "bgp" => Some(RouteSourceProtocol::Bgp),
        "ospf" => Some(RouteSourceProtocol::Ospf),
        "isis" | "is-is" => Some(RouteSourceProtocol::Isis),
        "static" => Some(RouteSourceProtocol::Static),
        "connected" | "direct" => Some(RouteSourceProtocol::Connected),
        "rip" => Some(RouteSourceProtocol::Rip),
        "eigrp" | "eigrp_internal" => Some(RouteSourceProtocol::EigrpInternal),
        "eigrp_external" => Some(RouteSourceProtocol::EigrpExternal),
        _ => None,
    }
}

pub(super) fn parse_bgp_route_constraints(p: &Value, key: &str) -> Option<BgpRouteConstraints> {
    let obj = p.get(key)?;
    if obj.is_null() {
        return None;
    }
    let mut required_communities: BTreeSet<String> = param_str_list(obj, "required_communities")
        .into_iter()
        .collect();
    required_communities.extend(param_str_list(obj, "communities"));
    let forbidden_communities: BTreeSet<String> = param_str_list(obj, "forbidden_communities")
        .into_iter()
        .collect();

    let origins = obj.get("origins").and_then(|v| {
        let parsed: BTreeSet<BgpOrigin> = match v {
            Value::Array(arr) => arr
                .iter()
                .filter_map(Value::as_str)
                .filter_map(parse_bgp_origin_str)
                .collect(),
            Value::String(s) => parse_bgp_origin_str(s).into_iter().collect(),
            _ => BTreeSet::new(),
        };
        (!parsed.is_empty()).then_some(parsed)
    });

    let as_path_prefix = obj.get("as_path_prefix").and_then(|v| {
        let arr = v.as_array()?;
        let asns: Vec<u32> = arr
            .iter()
            .filter_map(Value::as_u64)
            .filter_map(|n| u32::try_from(n).ok())
            .collect();
        Some(asns)
    });

    let satisfied_conditions = obj.get("satisfied_conditions").and_then(|v| {
        v.as_array().map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect::<BTreeSet<String>>()
        })
    });

    Some(BgpRouteConstraints {
        prefixes: parse_prefix_space_list(obj, "prefixes"),
        local_preference: obj.get("local_preference").and_then(parse_u32_range_val),
        med: obj.get("med").and_then(parse_u32_range_val),
        tag: obj.get("tag").and_then(parse_u32_range_val),
        origins,
        required_communities,
        forbidden_communities,
        as_path_regex: param_str(obj, "as_path_regex").map(str::to_string),
        as_path_length: obj.get("as_path_length").and_then(parse_u32_range_val),
        as_path_prefix,
        next_hop_prefixes: parse_prefix_space_list(obj, "next_hop_prefixes"),
        next_hop_self: obj.get("next_hop_self").and_then(Value::as_bool),
        weight: obj.get("weight").and_then(parse_u32_range_val),
        color: obj.get("color").and_then(parse_u32_range_val),
        color2: obj.get("color2").and_then(parse_u32_range_val),
        igp_metric: obj.get("igp_metric").and_then(parse_u32_range_val),
        med_plus_igp: obj.get("med_plus_igp").and_then(parse_u32_range_val),
        next_hop_interface: param_str(obj, "next_hop_interface").map(str::to_string),
        protocol: param_str(obj, "protocol").map(str::to_string),
        source_protocol: param_str(obj, "source_protocol")
            .and_then(parse_route_source_protocol_str),
        source_vrf: param_str(obj, "source_vrf").map(str::to_string),
        is_external_route: obj.get("is_external_route").and_then(Value::as_bool),
        satisfied_conditions,
    })
}

pub(super) fn parse_vendor_semantics_str(raw: &str) -> Option<PolicyVendorSemantics> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "read_intermediate" | "readintermediate" => Some(PolicyVendorSemantics::ReadIntermediate),
        "read_original_matches" | "readoriginalmatches" => {
            Some(PolicyVendorSemantics::ReadOriginalMatches)
        }
        "read_original_all" | "readoriginalall" => Some(PolicyVendorSemantics::ReadOriginalAll),
        _ => None,
    }
}

pub(super) fn parse_policy_eval_options(p: &Value, key: &str) -> Option<PolicyEvalOptions> {
    let obj = p.get(key)?;
    if obj.is_null() {
        return None;
    }
    let mut opts = PolicyEvalOptions::new();
    if let Some(sem) = param_str(obj, "vendor_semantics").and_then(parse_vendor_semantics_str) {
        opts.vendor_semantics = sem;
    }
    if let Some(sc) = obj.get("session_context").and_then(Value::as_object) {
        let local_as = sc
            .get("local_as")
            .and_then(Value::as_u64)
            .and_then(|v| u32::try_from(v).ok());
        let remote_as = sc
            .get("remote_as")
            .and_then(Value::as_u64)
            .and_then(|v| u32::try_from(v).ok());
        let direction =
            sc.get("direction")
                .and_then(Value::as_str)
                .map_or(MinesweeperDirection::In, |d| {
                    if d.trim().eq_ignore_ascii_case("out") {
                        MinesweeperDirection::Out
                    } else {
                        MinesweeperDirection::In
                    }
                });
        opts.session_context = Some(BgpSessionContext {
            local_as,
            remote_as,
            direction,
        });
    }
    if let Some(exts) = obj.get("statement_extensions")
        && let Ok(parsed) = serde_json::from_value(exts.clone())
    {
        opts.statement_extensions = parsed;
    }
    Some(opts)
}

pub(super) fn bad_req(err: impl std::fmt::Display) -> ServerError {
    ServerError::BadRequest(err.to_string())
}

pub(super) fn default_audit_suite() -> NetworkAuditSuite {
    NetworkAuditSuite::new()
        .assert_no_forwarding_loops("no_forwarding_loops")
        .assert_zero_undefined_references("zero_undefined_references")
        .assert_no_shadowed_acls("no_shadowed_acls")
}

pub(super) fn rib_nodes_param(
    snapshot: &NetworkSnapshot,
    mut nodes: Vec<String>,
    params: &Value,
) -> Vec<String> {
    if nodes.is_empty()
        && let Some(n) = param_str(params, "node")
    {
        nodes = expand_node_patterns(snapshot, &[n.to_string()]);
    }
    nodes
}

pub(super) fn parse_structure_kinds(params: &Value) -> Result<Vec<StructureKind>, ServerError> {
    param_str_list(params, "structure_kinds")
        .iter()
        .map(|s| parse_structure_kind(s))
        .collect()
}

pub(super) fn param_bool_flexible(p: &Value, key: &str) -> bool {
    match p.get(key) {
        Some(Value::Bool(b)) => *b,
        Some(Value::String(s)) => matches!(
            s.trim().to_ascii_lowercase().as_str(),
            "true" | "1" | "yes" | "on"
        ),
        Some(Value::Number(n)) => n.as_u64().is_some_and(|v| v != 0),
        _ => false,
    }
}

pub(super) fn param_usize_flexible(p: &Value, key: &str) -> Option<usize> {
    match p.get(key) {
        Some(Value::Number(n)) => n.as_u64().and_then(|v| usize::try_from(v).ok()),
        Some(Value::String(s)) => s.trim().parse::<usize>().ok(),
        _ => None,
    }
}

fn match_regex_against(known: &[String], pattern: &str, matched: &mut BTreeSet<String>) {
    if let Some(re) = hier_config_core::regex_cache::regex(pattern) {
        for name in known {
            if re.is_match(name) {
                matched.insert(name.clone());
            }
        }
    }
}

pub(crate) fn match_single_node_token(
    known: &[String],
    token: &str,
    matched: &mut BTreeSet<String>,
) {
    let before = matched.len();
    if let Some(inner) = token
        .strip_prefix('/')
        .and_then(|s| s.strip_suffix('/'))
        .filter(|s| !s.is_empty())
    {
        match_regex_against(known, inner, matched);
        return;
    }
    if token.contains('*') || token.contains('?') {
        match_glob_against(known, token, matched);
    } else if known.iter().any(|n| n == token) {
        matched.insert(token.to_string());
    } else {
        for name in known {
            if name.eq_ignore_ascii_case(token) {
                matched.insert(name.clone());
            }
        }
    }
    if matched.len() == before {
        match_regex_against(known, token, matched);
    }
}

pub(super) fn parse_finding_severity(raw: &str) -> Option<FindingSeverity> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "critical" => Some(FindingSeverity::Critical),
        "high" => Some(FindingSeverity::High),
        "medium" => Some(FindingSeverity::Medium),
        "low" => Some(FindingSeverity::Low),
        _ => None,
    }
}
