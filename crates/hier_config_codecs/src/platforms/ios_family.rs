//! Shared IOS-like CLI codec engine & dialect primitives.
//!
//! Deduplicates common lowering, canonicalization, and emission subsystems
//! across Cisco IOS/IOS-XE, Arista EOS, Cisco NX-OS, Cisco IOS-XR, Aruba
//! AOS-CX, and HP `ProCurve` via compact dialect descriptors.

use crate::platforms::arista_eos::{canonicalize_eos_interface_name, canonicalize_port_token_cow};
use crate::platforms::cisco_ios::{
    canonicalize_interface_name, emit_ios_urpf_line, lower_ios_urpf_line,
};
use crate::platforms::cisco_nxos::canonicalize_nxos_interface_name;
use crate::platforms::cisco_xr::canonicalize_xr_interface_name;
use crate::policy_fwd::{
    lower_interface_pbr_leaf, parse_acl_network_object_group, parse_acl_service_object_group,
};
use hier_config_core::{NodeId, Platform, Tree};
use hier_config_ir::SecretValue;
use hier_config_ir::codec::RenderError;
use hier_config_ir::isis::{IsisInterfaceConfig, IsisLevel, IsisNetworkType};
use hier_config_ir::primitives::{
    IpPrefix, IpProtocol, Ipv4Prefix, Ipv6Prefix, PortRange, TcpFlags, format_dscp_value,
    parse_dscp_value,
};
use hier_config_ir::residual::ConsumedNodes;
use hier_config_ir::routing::{
    AsPathAccessList, AsPathAccessListEntry, BgpAggregate, BgpConditionalAdvertisement,
    BgpConditionalInjection, BgpDynamicPeerRange, BgpMaximumPrefix, BgpNeighbor, BgpOrigin,
    BgpPeerGroup, BgpProcess, CommunityList, CommunityListEntry, MetricOp, OspfArea, OspfNetwork,
    OspfProcess, TrackKind, TrackObject, parse_ospf_area,
};
use hier_config_ir::schema::{
    AclAction, AclLine, DEFAULT_VRF, IpAccessList, Ipv6AccessList, Ipv6AclLine, NeutralConfig,
    NeutralInterface, PrefixList, PrefixListEntry, RoutePolicy, RoutePolicyAction,
    RoutePolicyStatement, StaticRoute, StaticRouteNextHop, StructureId, StructureKind,
    StructureRef, SwitchportMode, UrpfMode,
};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Default sequence step used when synthesizing ACL entry sequence numbers.
pub(crate) const ACL_SEQ_STEP: u32 = 10;

/// Parses IOS / EOS / NX-OS / XR `maximum-prefix <limit> [<threshold>] [restart <min>] [warning-only]`
/// tokens (after the `maximum-prefix` keyword).
///
/// Returns `None` if `<limit>` is missing/zero or any trailing token is unrecognized
/// (ensuring unknown modifiers remain in residual rather than being silently dropped).
#[must_use]
pub(crate) fn parse_bgp_maximum_prefix(tokens: &[&str]) -> Option<BgpMaximumPrefix> {
    let (&limit_s, mut rest) = tokens.split_first()?;
    let limit = limit_s.parse::<u32>().ok().filter(|&n| n > 0)?;
    let mut mp = BgpMaximumPrefix::new(limit);
    while !rest.is_empty() {
        match rest {
            ["warning-only", tail @ ..] => {
                mp.warning_only = true;
                rest = tail;
            }
            ["restart", restart_s, tail @ ..] => {
                let restart_mins = restart_s.parse::<u16>().ok().filter(|&m| m > 0)?;
                mp.restart_minutes = Some(restart_mins);
                rest = tail;
            }
            [pct_s, tail @ ..] if mp.threshold_pct.is_none() => {
                let pct = pct_s
                    .parse::<u8>()
                    .ok()
                    .filter(|&p| (1..=100).contains(&p))?;
                mp.threshold_pct = Some(pct);
                rest = tail;
            }
            _ => return None,
        }
    }
    Some(mp)
}

/// Parses Arista EOS `maximum-routes <limit> [warning-limit <val> [percent]] [warning-only]`
/// tokens (after the `maximum-routes` keyword), allowing `limit == 0` (unlimited in EOS).
#[must_use]
pub(crate) fn parse_eos_bgp_maximum_routes(tokens: &[&str]) -> Option<BgpMaximumPrefix> {
    let (&limit_s, mut rest) = tokens.split_first()?;
    let limit = limit_s.parse::<u32>().ok()?;
    let mut mp = BgpMaximumPrefix::new(limit);
    while !rest.is_empty() {
        match rest {
            ["warning-only", tail @ ..] => {
                mp.warning_only = true;
                rest = tail;
            }
            ["warning-limit", val_s, "percent", tail @ ..] => {
                let pct = val_s
                    .parse::<u8>()
                    .ok()
                    .filter(|&p| (1..=100).contains(&p))?;
                mp.threshold_pct = Some(pct);
                rest = tail;
            }
            ["warning-limit", val_s, tail @ ..] => {
                let _count = val_s.parse::<u32>().ok()?;
                rest = tail;
            }
            _ => return None,
        }
    }
    Some(mp)
}

/// Formats a [`BgpMaximumPrefix`] as a canonical IOS / EOS / NX-OS / XR
/// `maximum-prefix ...` command (without the leading `neighbor <peer>` prefix).
#[must_use]
pub(crate) fn format_bgp_maximum_prefix(mp: BgpMaximumPrefix) -> String {
    let mut out = format!("maximum-prefix {}", mp.limit);
    if let Some(pct) = mp.threshold_pct {
        let _ = write!(out, " {pct}");
    }
    if let Some(mins) = mp.restart_minutes {
        let _ = write!(out, " restart {mins}");
    }
    if mp.warning_only {
        out.push_str(" warning-only");
    }
    out
}

/// Dialect selector for IOS-like CLI platforms.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum IosDialect {
    CiscoIos,
    AristaEos,
    CiscoNxos,
    CiscoXr,
    ArubaAoscx,
}

// ---------------------------------------------------------------------------
// Core primitives: masks, wildcards, VLAN lists, tree copying, IS-IS levels
// ---------------------------------------------------------------------------

pub(crate) use crate::codec_util::{copy_children_verbatim, mask_to_prefix_len};

/// Converts a contiguous IPv4 wildcard mask to its prefix length (`0..=32`).
pub(crate) fn wildcard_to_prefix_len(wildcard: Ipv4Addr) -> Option<u8> {
    let mask = Ipv4Addr::from(!u32::from(wildcard));
    mask_to_prefix_len(mask)
}

/// Parses a comma-separated VLAN list containing single IDs and `a-b` ranges (`1..=4094`).
pub(crate) fn parse_vlan_list(spec: &str) -> Option<BTreeSet<u16>> {
    let mut out = BTreeSet::new();
    for part in spec.split(',') {
        let p = part.trim();
        if p.is_empty() {
            continue;
        }
        if let Some((a, b)) = p.split_once('-') {
            let start = a.trim().parse::<u16>().ok()?;
            let end = b.trim().parse::<u16>().ok()?;
            if start == 0 || end > 4094 || start > end {
                return None;
            }
            for v in start..=end {
                out.insert(v);
            }
        } else {
            let v = p.parse::<u16>().ok()?;
            if v == 0 || v > 4094 {
                return None;
            }
            out.insert(v);
        }
    }
    (!out.is_empty()).then_some(out)
}

/// Formats a sorted set of VLAN IDs into compact comma-separated ranges (`10,20-22,30`).
pub(crate) fn format_vlan_ranges(vlans: &BTreeSet<u16>) -> String {
    let mut out = String::new();
    let mut iter = vlans.iter().copied();
    let Some(mut start) = iter.next() else {
        return out;
    };
    let mut end = start;
    for vid in iter {
        if vid != end.saturating_add(1) {
            append_vlan_range(&mut out, start, end);
            start = vid;
        }
        end = vid;
    }
    append_vlan_range(&mut out, start, end);
    out
}

fn append_vlan_range(out: &mut String, start: u16, end: u16) {
    if !out.is_empty() {
        out.push(',');
    }
    if start == end {
        let _ = write!(out, "{start}");
    } else {
        let _ = write!(out, "{start}-{end}");
    }
}

/// Parses an IS-IS level keyword (`level-1`, `level-2`, `level-2-only`, `level-1-2`).
#[allow(dead_code)]
pub(crate) fn parse_isis_level(token: &str) -> Option<IsisLevel> {
    match token.trim() {
        "level-1" => Some(IsisLevel::Level1),
        "level-2" | "level-2-only" => Some(IsisLevel::Level2),
        "level-1-2" => Some(IsisLevel::Level1_2),
        _ => None,
    }
}

/// Formats an [`IsisLevel`] for IOS / EOS / XR (`level-2-only` vs `level-2`).
#[allow(dead_code)]
pub(crate) const fn format_isis_level(level: IsisLevel, level2_only: bool) -> &'static str {
    match level {
        IsisLevel::Level1 => "level-1",
        IsisLevel::Level2 => {
            if level2_only {
                "level-2-only"
            } else {
                "level-2"
            }
        }
        IsisLevel::Level1_2 => "level-1-2",
    }
}

/// Extracts trailing digits from a bundle interface name (e.g. `Port-Channel10` -> `10`).
pub(crate) fn extract_bundle_number(name: &str) -> Option<u32> {
    let digits: String = name
        .chars()
        .rev()
        .take_while(char::is_ascii_digit)
        .collect::<String>()
        .chars()
        .rev()
        .collect();
    if digits.is_empty() {
        None
    } else {
        digits.parse::<u32>().ok()
    }
}

// ---------------------------------------------------------------------------
// Shared NX-OS / IOS-XR CIDR ACL engine (IPv4 & IPv6)
// ---------------------------------------------------------------------------

/// Lowers an IPv4 ACL stanza (`ip access-list` / `ipv4 access-list`) for NX-OS or IOS-XR.
pub(crate) fn lower_cidr_ipv4_acl_stanza(
    tree: &Tree,
    node_id: NodeId,
    name: &str,
    dialect: IosDialect,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    lower_ipv4_acl_stanza_with(tree, node_id, name, model, consumed, |line| {
        parse_cidr_ipv4_acl_line(line, dialect)
    });
}

/// Lowers an IPv4 ACL stanza using a caller-supplied line parser.
pub(crate) fn lower_ipv4_acl_stanza_with(
    tree: &Tree,
    node_id: NodeId,
    name: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
    mut parse_line: impl FnMut(&str) -> Option<AclLine>,
) {
    if name.is_empty() || name.contains(char::is_whitespace) {
        return;
    }
    let id = StructureId::new(StructureKind::Ipv4Acl, name);
    consumed.record_definition(id, node_id);
    let acl = model
        .security_mut()
        .ipv4_acls
        .entry(name.to_string())
        .or_insert_with(|| IpAccessList {
            name: name.to_string(),
            lines: Vec::new(),
        });
    lower_acl_leaf_children(tree, node_id, consumed, &mut acl.lines, &mut parse_line);
}

/// Lowers an IPv6 ACL stanza (`ipv6 access-list`) for NX-OS or IOS-XR.
pub(crate) fn lower_cidr_ipv6_acl_stanza(
    tree: &Tree,
    node_id: NodeId,
    name: &str,
    dialect: IosDialect,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    lower_ipv6_acl_stanza_with(tree, node_id, name, model, consumed, |line| {
        parse_cidr_ipv6_acl_line(line, dialect)
    });
}

/// Lowers an IPv6 ACL stanza using a caller-supplied line parser.
pub(crate) fn lower_ipv6_acl_stanza_with(
    tree: &Tree,
    node_id: NodeId,
    name: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
    mut parse_line: impl FnMut(&str) -> Option<Ipv6AclLine>,
) {
    if name.is_empty() || name.contains(char::is_whitespace) {
        return;
    }
    let id = StructureId::new(StructureKind::Ipv6Acl, name);
    consumed.record_definition(id, node_id);
    let acl = model
        .security_mut()
        .ipv6_acls
        .entry(name.to_string())
        .or_insert_with(|| Ipv6AccessList {
            name: name.to_string(),
            lines: Vec::new(),
        });
    lower_acl_leaf_children(tree, node_id, consumed, &mut acl.lines, &mut parse_line);
}

fn lower_acl_leaf_children<L>(
    tree: &Tree,
    node_id: NodeId,
    consumed: &mut ConsumedNodes,
    lines: &mut Vec<L>,
    parse_line: &mut impl FnMut(&str) -> Option<L>,
) {
    let children: Vec<NodeId> = tree.arena[node_id].children.iter().collect();
    if children.is_empty() {
        consumed.mark(node_id);
        return;
    }
    for child_id in children {
        if let Some(child) = tree.get(child_id)
            && child.is_leaf()
            && let Some(line) = parse_line(child.text.trim())
        {
            lines.push(line);
            consumed.mark(child_id);
        }
    }
}

/// Parses an optional leading ACL sequence number and returns `(sequence, next_idx)`.
#[inline]
pub(crate) fn parse_acl_sequence(tokens: &[&str]) -> (Option<u32>, usize) {
    tokens
        .first()
        .and_then(|t| t.parse::<u32>().ok())
        .map_or((None, 0), |seq| (Some(seq), 1))
}

/// Parses `permit` or `deny` into an [`AclAction`].
#[inline]
pub(crate) fn parse_acl_action(tok: &str) -> Option<AclAction> {
    match tok {
        "permit" => Some(AclAction::Permit),
        "deny" => Some(AclAction::Deny),
        _ => None,
    }
}

/// Formats an [`AclAction`] as `"permit"` or `"deny"`.
#[inline]
pub(crate) const fn format_acl_action(action: AclAction) -> &'static str {
    match action {
        AclAction::Permit => "permit",
        AclAction::Deny => "deny",
    }
}

/// Maps a single TCP flag token (`fin`, `syn`, `rst`, `psh`, `ack`, `urg`) to its bit.
#[inline]
pub(crate) fn tcp_flag_token_bit(tok: &str) -> Option<u8> {
    match tok {
        "fin" => Some(TcpFlags::FIN),
        "syn" => Some(TcpFlags::SYN),
        "rst" => Some(TcpFlags::RST),
        "psh" => Some(TcpFlags::PSH),
        "ack" => Some(TcpFlags::ACK),
        "urg" => Some(TcpFlags::URG),
        _ => None,
    }
}

pub(crate) fn parse_cidr_ipv4_acl_line(line: &str, dialect: IosDialect) -> Option<AclLine> {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    let (sequence, mut idx) = parse_acl_sequence(&tokens);
    let action = parse_acl_action(tokens.get(idx)?)?;
    idx += 1;

    let (protocol, service_object_group) =
        if let Some(svc_grp) = parse_acl_service_object_group(&tokens, &mut idx) {
            (IpProtocol::Any, Some(svc_grp))
        } else {
            let p = parse_cidr_acl_protocol(tokens.get(idx)?, false, dialect)?;
            idx += 1;
            (p, None)
        };

    let (src_prefix, src_object_group) = parse_v4_acl_endpoint_or_group(&tokens, &mut idx)?;
    let src_ports = parse_port_matcher(&tokens, &mut idx);
    let (dst_prefix, dst_object_group) = parse_v4_acl_endpoint_or_group(&tokens, &mut idx)?;
    let dst_ports = parse_port_matcher(&tokens, &mut idx);
    let (tcp_flags, icmp_type, icmp_code, log) = parse_cidr_acl_tail(&tokens[idx..], protocol)?;

    Some(AclLine {
        name: None,
        sequence,
        action,
        protocol,
        src_prefix,
        dst_prefix,
        src_ports,
        dst_ports,
        tcp_flags,
        icmp_type,
        icmp_code,
        log,
        src_object_group,
        dst_object_group,
        service_object_group,
        dscps: Vec::new(),
        ttl: None,
        tracked: false,
        interface_match: None,
    })
}

fn parse_v4_acl_endpoint_or_group(
    tokens: &[&str],
    idx: &mut usize,
) -> Option<(Option<Ipv4Prefix>, Option<String>)> {
    if let Some(grp) = parse_acl_network_object_group(tokens, idx) {
        Some((None, Some(grp)))
    } else {
        Some((parse_v4_endpoint(tokens, idx).ok()?, None))
    }
}

pub(crate) fn parse_cidr_ipv6_acl_line(line: &str, dialect: IosDialect) -> Option<Ipv6AclLine> {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    let (sequence, mut idx) = parse_acl_sequence(&tokens);
    let action = parse_acl_action(tokens.get(idx)?)?;
    idx += 1;

    let protocol = parse_cidr_acl_protocol(tokens.get(idx)?, true, dialect)?;
    idx += 1;

    let src_prefix = parse_v6_endpoint(&tokens, &mut idx).ok()?;
    let src_ports = parse_port_matcher(&tokens, &mut idx);
    let dst_prefix = parse_v6_endpoint(&tokens, &mut idx).ok()?;
    let dst_ports = parse_port_matcher(&tokens, &mut idx);
    let (tcp_flags, icmp_type, icmp_code, log) = parse_cidr_acl_tail(&tokens[idx..], protocol)?;

    Some(Ipv6AclLine {
        name: None,
        sequence,
        action,
        protocol,
        src_prefix,
        dst_prefix,
        src_ports,
        dst_ports,
        tcp_flags,
        icmp_type,
        icmp_code,
        log,
        src_object_group: None,
        dst_object_group: None,
        service_object_group: None,
        dscps: Vec::new(),
        ttl: None,
        tracked: false,
        interface_match: None,
    })
}

fn parse_cidr_acl_protocol(tok: &str, is_v6: bool, dialect: IosDialect) -> Option<IpProtocol> {
    match tok.to_ascii_lowercase().as_str() {
        "ip" if !is_v6 => Some(IpProtocol::Any),
        "ipv4" if !is_v6 && dialect == IosDialect::CiscoXr => Some(IpProtocol::Any),
        "ipv6" if is_v6 => Some(IpProtocol::Any),
        other => other.parse::<IpProtocol>().ok(),
    }
}

pub(crate) fn parse_v4_endpoint(
    tokens: &[&str],
    idx: &mut usize,
) -> Result<Option<Ipv4Prefix>, ()> {
    let tok = *tokens.get(*idx).ok_or(())?;
    if tok == "any" {
        *idx += 1;
        return Ok(None);
    }
    if tok == "host" {
        let ip = tokens
            .get(*idx + 1)
            .ok_or(())?
            .parse::<Ipv4Addr>()
            .map_err(|_| ())?;
        *idx += 2;
        return Ok(Some(Ipv4Prefix::new(ip, 32).map_err(|_| ())?));
    }
    if let Ok(prefix) = tok.parse::<Ipv4Prefix>() {
        *idx += 1;
        return Ok(Some(prefix));
    }
    Err(())
}

pub(crate) fn parse_v6_endpoint(
    tokens: &[&str],
    idx: &mut usize,
) -> Result<Option<Ipv6Prefix>, ()> {
    let tok = *tokens.get(*idx).ok_or(())?;
    if tok == "any" {
        *idx += 1;
        return Ok(None);
    }
    if tok == "host" {
        let ip = tokens
            .get(*idx + 1)
            .ok_or(())?
            .parse::<Ipv6Addr>()
            .map_err(|_| ())?;
        *idx += 2;
        return Ok(Some(Ipv6Prefix::new(ip, 128).map_err(|_| ())?));
    }
    if let Ok(prefix) = tok.parse::<Ipv6Prefix>() {
        *idx += 1;
        return Ok(Some(prefix));
    }
    Err(())
}

pub(crate) fn parse_port_matcher(tokens: &[&str], idx: &mut usize) -> Vec<PortRange> {
    let Some(&op) = tokens.get(*idx) else {
        return Vec::new();
    };
    match op {
        "eq" => {
            if let Some(p) = tokens.get(*idx + 1).and_then(|t| parse_port(t)) {
                *idx += 2;
                return vec![PortRange::single(p)];
            }
        }
        "lt" => {
            if let Some(p) = tokens.get(*idx + 1).and_then(|t| parse_port(t))
                && p > 0
                && let Ok(r) = PortRange::new(0, p - 1)
            {
                *idx += 2;
                return vec![r];
            }
        }
        "gt" => {
            if let Some(p) = tokens.get(*idx + 1).and_then(|t| parse_port(t))
                && p < u16::MAX
                && let Ok(r) = PortRange::new(p + 1, u16::MAX)
            {
                *idx += 2;
                return vec![r];
            }
        }
        "range" => {
            if let Some(s) = tokens.get(*idx + 1).and_then(|t| parse_port(t))
                && let Some(e) = tokens.get(*idx + 2).and_then(|t| parse_port(t))
                && let Ok(r) = PortRange::new(s, e)
            {
                *idx += 3;
                return vec![r];
            }
        }
        _ => {}
    }
    Vec::new()
}

pub(crate) fn parse_port(tok: &str) -> Option<u16> {
    canonicalize_port_token_cow(tok).parse::<u16>().ok()
}

type AclTail = (Option<TcpFlags>, Option<u8>, Option<u8>, bool);

fn parse_cidr_acl_tail(tokens: &[&str], protocol: IpProtocol) -> Option<AclTail> {
    let mut tcp_bits: u8 = 0;
    let mut icmp_type = None;
    let mut icmp_code = None;
    let mut log = false;

    for &tok in tokens {
        if tok == "log" {
            log = true;
        } else if protocol == IpProtocol::Tcp && tok == "established" {
            tcp_bits |= TcpFlags::ACK | TcpFlags::RST;
        } else if protocol == IpProtocol::Tcp
            && let Some(bit) = tcp_flag_token_bit(tok)
        {
            tcp_bits |= bit;
        } else if matches!(protocol, IpProtocol::Icmp | IpProtocol::Icmpv6) {
            let val = tok.parse::<u8>().ok()?;
            if icmp_type.is_none() {
                icmp_type = Some(val);
            } else if icmp_code.is_none() {
                icmp_code = Some(val);
            } else {
                return None;
            }
        } else {
            return None;
        }
    }

    let tcp_flags = (tcp_bits != 0).then(|| TcpFlags::require_all(tcp_bits));
    Some((tcp_flags, icmp_type, icmp_code, log))
}

fn synth_acl_seq(seq: Option<u32>, idx: usize) -> u32 {
    seq.unwrap_or_else(|| {
        u32::try_from(idx + 1)
            .unwrap_or(u32::MAX / ACL_SEQ_STEP)
            .saturating_mul(ACL_SEQ_STEP)
    })
}

pub(crate) fn emit_cidr_ipv4_acls(
    tree: &mut Tree,
    acls: &BTreeMap<String, IpAccessList>,
    dialect: IosDialect,
) -> Result<(), RenderError> {
    let header_prefix = if dialect == IosDialect::CiscoXr {
        "ipv4 access-list"
    } else {
        "ip access-list"
    };
    for acl in acls.values() {
        let parent = add_line_f(tree, tree.root, &format!("{header_prefix} {}", acl.name))?;
        for (idx, line) in acl.lines.iter().enumerate() {
            let text = format_cidr_ipv4_acl_line(line, synth_acl_seq(line.sequence, idx), dialect);
            add_line_f(tree, parent, &text)?;
        }
    }
    Ok(())
}

pub(crate) fn emit_cidr_ipv6_acls(
    tree: &mut Tree,
    acls: &BTreeMap<String, Ipv6AccessList>,
) -> Result<(), RenderError> {
    for acl in acls.values() {
        let parent = add_line_f(tree, tree.root, &format!("ipv6 access-list {}", acl.name))?;
        for (idx, line) in acl.lines.iter().enumerate() {
            let text = format_cidr_ipv6_acl_line(line, synth_acl_seq(line.sequence, idx));
            add_line_f(tree, parent, &text)?;
        }
    }
    Ok(())
}

fn format_acl_endpoint<T: std::fmt::Display>(
    prefix: Option<T>,
    obj_group: Option<&str>,
    grp_kw: &str,
) -> String {
    obj_group.map_or_else(
        || prefix.map_or_else(|| "any".to_string(), |p| p.to_string()),
        |grp| format!("{grp_kw} {grp}"),
    )
}

pub(crate) fn format_cidr_ipv4_acl_line(line: &AclLine, seq: u32, dialect: IosDialect) -> String {
    let (any_proto, grp_kw) = if dialect == IosDialect::CiscoXr {
        ("ipv4", "net-group")
    } else {
        ("ip", "addrgroup")
    };
    format_cidr_acl_parts(
        Some(seq),
        line.action,
        line.service_object_group.as_deref(),
        line.protocol,
        any_proto,
        format_acl_endpoint(line.src_prefix, line.src_object_group.as_deref(), grp_kw),
        &line.src_ports,
        format_acl_endpoint(line.dst_prefix, line.dst_object_group.as_deref(), grp_kw),
        &line.dst_ports,
        line.tcp_flags,
        line.icmp_type,
        line.icmp_code,
        line.log,
    )
}

pub(crate) fn format_cidr_ipv6_acl_line(line: &Ipv6AclLine, seq: u32) -> String {
    format_cidr_acl_parts(
        Some(seq),
        line.action,
        None,
        line.protocol,
        "ipv6",
        format_acl_endpoint(line.src_prefix, None, ""),
        &line.src_ports,
        format_acl_endpoint(line.dst_prefix, None, ""),
        &line.dst_ports,
        line.tcp_flags,
        line.icmp_type,
        line.icmp_code,
        line.log,
    )
}

#[allow(clippy::too_many_arguments)]
fn format_cidr_acl_parts(
    seq: Option<u32>,
    action: AclAction,
    service_object_group: Option<&str>,
    protocol: IpProtocol,
    any_proto: &str,
    src: String,
    src_ports: &[PortRange],
    dst: String,
    dst_ports: &[PortRange],
    tcp_flags: Option<TcpFlags>,
    icmp_type: Option<u8>,
    icmp_code: Option<u8>,
    log: bool,
) -> String {
    let mut parts = Vec::with_capacity(12);
    if let Some(s) = seq {
        parts.push(s.to_string());
    }
    parts.push(format_acl_action(action).to_string());
    parts.push(service_object_group.map_or_else(
        || match protocol {
            IpProtocol::Any => any_proto.to_string(),
            other => other.to_string(),
        },
        |grp| format!("object-group {grp}"),
    ));
    parts.push(src);
    append_port_tokens(&mut parts, src_ports);
    parts.push(dst);
    append_port_tokens(&mut parts, dst_ports);
    append_acl_tail_tokens(&mut parts, tcp_flags, icmp_type, icmp_code, log);
    parts.join(" ")
}

/// Appends TCP flag names for `flags` to `parts`.
/// When `syn_first` is true, emits `syn ack fin rst psh urg`; otherwise `fin syn rst psh ack urg`.
pub(crate) fn append_tcp_flag_tokens(parts: &mut Vec<String>, flags: TcpFlags, syn_first: bool) {
    const FIN_FIRST: [(u8, &str); 6] = [
        (TcpFlags::FIN, "fin"),
        (TcpFlags::SYN, "syn"),
        (TcpFlags::RST, "rst"),
        (TcpFlags::PSH, "psh"),
        (TcpFlags::ACK, "ack"),
        (TcpFlags::URG, "urg"),
    ];
    const SYN_FIRST: [(u8, &str); 6] = [
        (TcpFlags::SYN, "syn"),
        (TcpFlags::ACK, "ack"),
        (TcpFlags::FIN, "fin"),
        (TcpFlags::RST, "rst"),
        (TcpFlags::PSH, "psh"),
        (TcpFlags::URG, "urg"),
    ];
    let bits = flags.value & flags.mask;
    for &(bit, name) in if syn_first { &SYN_FIRST } else { &FIN_FIRST } {
        if bits & bit != 0 {
            parts.push(name.to_string());
        }
    }
}

pub(crate) fn append_port_tokens(tokens: &mut Vec<String>, port_ranges: &[PortRange]) {
    if let Some(first) = port_ranges.first() {
        if first.start() == first.end() {
            tokens.push("eq".to_string());
            tokens.push(first.start().to_string());
        } else if first.start() == 0 && first.end() < u16::MAX {
            tokens.push("lt".to_string());
            tokens.push((first.end() + 1).to_string());
        } else if first.end() == u16::MAX && first.start() > 0 {
            tokens.push("gt".to_string());
            tokens.push((first.start() - 1).to_string());
        } else {
            tokens.push("range".to_string());
            tokens.push(first.start().to_string());
            tokens.push(first.end().to_string());
        }
    }
}

pub(crate) fn append_acl_tail_tokens(
    parts: &mut Vec<String>,
    tcp_flags: Option<TcpFlags>,
    icmp_type: Option<u8>,
    icmp_code: Option<u8>,
    log: bool,
) {
    if let Some(flags) = tcp_flags {
        append_tcp_flag_tokens(parts, flags, false);
    }
    if let Some(t) = icmp_type {
        parts.push(t.to_string());
        if let Some(c) = icmp_code {
            parts.push(c.to_string());
        }
    }
    if log {
        parts.push("log".to_string());
    }
}

// ---------------------------------------------------------------------------
// Prefix-lists, community-lists, extcommunity-lists, AS-path access-lists
// ---------------------------------------------------------------------------

/// Lowers an `ip prefix-list <name> [seq <n>] permit|deny <prefix> [ge <n>] [le <n>]` line.
pub(crate) fn lower_prefix_list_line(text: &str, model: &mut NeutralConfig) -> bool {
    let Some(rest) = text
        .strip_prefix("ip prefix-list ")
        .or_else(|| text.strip_prefix("ipv6 prefix-list "))
    else {
        return false;
    };
    let Some((name, tail)) = rest.split_once(char::is_whitespace) else {
        return false;
    };
    parse_prefix_list_entry(name, tail.trim(), false, model)
}

/// Parses a prefix-list entry body (`[seq <n> | <n>] permit|deny <prefix> [ge|le|eq <n>]`)
/// and inserts it into `model.policy.prefix_lists`.
pub(crate) fn parse_prefix_list_entry(
    name: &str,
    entry_text: &str,
    allow_bare_seq_and_eq: bool,
    model: &mut NeutralConfig,
) -> bool {
    let tokens: Vec<&str> = entry_text.split_whitespace().collect();
    if tokens.len() < 2 {
        return false;
    }
    let mut idx = 0;
    let sequence = if tokens.get(idx) == Some(&"seq") {
        let Some(seq) = tokens.get(idx + 1).and_then(|s| s.parse::<u32>().ok()) else {
            return false;
        };
        idx += 2;
        Some(seq)
    } else if allow_bare_seq_and_eq && let Some(Ok(seq)) = tokens.get(idx).map(|s| s.parse::<u32>())
    {
        idx += 1;
        Some(seq)
    } else {
        None
    };

    let Some(action) = tokens.get(idx).and_then(|t| parse_acl_action(t)) else {
        return false;
    };
    idx += 1;
    let Some(prefix) = tokens.get(idx).and_then(|s| s.parse::<IpPrefix>().ok()) else {
        return false;
    };
    idx += 1;

    let (mut min_prefix_len, mut max_prefix_len) = (None, None);
    while idx < tokens.len() {
        let Some(val) = tokens.get(idx + 1).and_then(|s| s.parse::<u8>().ok()) else {
            return false;
        };
        match tokens[idx] {
            "ge" => min_prefix_len = Some(val),
            "le" => max_prefix_len = Some(val),
            "eq" if allow_bare_seq_and_eq => {
                min_prefix_len = Some(val);
                max_prefix_len = Some(val);
            }
            _ => return false,
        }
        idx += 2;
    }

    model
        .policy_mut()
        .prefix_lists
        .entry(name.to_string())
        .or_insert_with(|| PrefixList {
            name: name.to_string(),
            entries: Vec::new(),
        })
        .entries
        .push(PrefixListEntry {
            sequence,
            action,
            prefix,
            min_prefix_len,
            max_prefix_len,
        });
    true
}

/// Emits prefix-lists for IOS, EOS, NX-OS, or AOS-CX.
pub(crate) fn emit_prefix_lists(
    tree: &mut Tree,
    prefix_lists: &BTreeMap<String, PrefixList>,
    dialect: IosDialect,
) -> Result<(), RenderError> {
    let dedup = dialect == IosDialect::CiscoIos;
    for pl in prefix_lists.values() {
        for (idx, entry) in pl.entries.iter().enumerate() {
            let family = if entry.prefix.is_ipv6() { "ipv6" } else { "ip" };
            let mut line = format!("{family} prefix-list {}", pl.name);
            let seq = if dialect == IosDialect::ArubaAoscx {
                Some(synth_acl_seq(entry.sequence, idx))
            } else {
                entry.sequence
            };
            if let Some(s) = seq {
                let _ = write!(line, " seq {s}");
            }
            let _ = write!(
                line,
                " {} {}",
                format_acl_action(entry.action),
                entry.prefix
            );
            if let Some(ge) = entry.min_prefix_len {
                let _ = write!(line, " ge {ge}");
            }
            if let Some(le) = entry.max_prefix_len {
                let _ = write!(line, " le {le}");
            }
            add_line(tree, tree.root, &line, dedup)?;
        }
    }
    Ok(())
}

/// Parses Cisco/EOS/NX-OS `rt <val>` / `soo <val>` extended community tokens.
pub(crate) fn parse_cisco_extcomm_literals(tokens: &[&str]) -> Option<Vec<String>> {
    let mut out = Vec::new();
    let mut current_kind: Option<&str> = None;
    for &tok in tokens {
        if tok.eq_ignore_ascii_case("rt") {
            current_kind = Some("rt");
        } else if tok.eq_ignore_ascii_case("soo") {
            current_kind = Some("soo");
        } else {
            let kind = current_kind?;
            out.push(format!("{kind}:{tok}"));
        }
    }
    (!out.is_empty()).then_some(out)
}

/// Formats neutral `rt:<v>` / `soo:<v>` extended communities into Cisco CLI syntax.
pub(crate) fn format_cisco_extcomm_literals(comms: &[&str]) -> String {
    comms
        .iter()
        .map(|c| {
            if let Some(v) = c.strip_prefix("rt:") {
                format!("rt {v}")
            } else if let Some(v) = c.strip_prefix("soo:") {
                format!("soo {v}")
            } else {
                (*c).to_string()
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Returns `true` when every entry in `cl` holds extended community literals/regexes.
pub(crate) fn is_cisco_extcommunity_list(cl: &CommunityList) -> bool {
    !cl.entries.is_empty()
        && cl.entries.iter().all(|e| {
            !e.communities.is_empty()
                && e.communities.iter().all(|c| {
                    c.starts_with("rt:") || c.starts_with("soo:") || c.starts_with("extcomm:")
                })
        })
}

fn lower_comm_list_inner(
    rest: &str,
    is_ext: bool,
    dialect: IosDialect,
    model: &mut NeutralConfig,
) -> Option<String> {
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    let (expanded, name, mut idx) = match tokens.as_slice() {
        ["standard", name, ..] => (false, *name, 2),
        ["expanded" | "regexp", name, ..] => (true, *name, 2),
        [name, "permit" | "deny", ..] if is_ext => {
            let expanded_num = dialect == IosDialect::CiscoIos
                && name
                    .parse::<u16>()
                    .is_ok_and(|num| (100..=500).contains(&num));
            (expanded_num, *name, 1)
        }
        [name, "permit" | "deny", ..] if dialect != IosDialect::CiscoNxos => (false, *name, 1),
        _ => return None,
    };
    if dialect == IosDialect::CiscoNxos
        && tokens.get(idx) == Some(&"seq")
        && tokens
            .get(idx + 1)
            .is_some_and(|s| s.parse::<u32>().is_ok())
    {
        idx += 2;
    }
    let action = parse_acl_action(tokens.get(idx)?)?;
    let tail = tokens.get(idx + 1..)?;
    if tail.is_empty() {
        return None;
    }
    let communities = if !is_ext {
        tail.iter().map(|s| (*s).to_string()).collect()
    } else if expanded {
        vec![format!("extcomm:{}", tail.join(" "))]
    } else {
        parse_cisco_extcomm_literals(tail)?
    };

    let cl = model
        .policy_mut()
        .community_lists
        .entry(name.to_string())
        .or_insert_with(|| CommunityList {
            name: name.to_string(),
            expanded,
            entries: Vec::new(),
        });
    if dialect != IosDialect::CiscoIos || expanded {
        cl.expanded = expanded;
    }
    cl.entries.push(CommunityListEntry {
        action,
        communities,
    });
    Some(name.to_string())
}

/// Lowers an `ip extcommunity-list ...` line for IOS, EOS, or NX-OS.
pub(crate) fn lower_extcommunity_list_line(
    text: &str,
    dialect: IosDialect,
    model: &mut NeutralConfig,
) -> Option<String> {
    lower_comm_list_inner(
        text.strip_prefix("ip extcommunity-list ")?,
        true,
        dialect,
        model,
    )
}

/// Lowers an `ip community-list ...` line for IOS, EOS, or NX-OS.
pub(crate) fn lower_community_list_line(
    text: &str,
    dialect: IosDialect,
    model: &mut NeutralConfig,
) -> bool {
    text.strip_prefix("ip community-list ")
        .and_then(|rest| lower_comm_list_inner(rest, false, dialect, model))
        .is_some()
}

/// Emits community and extended community lists for IOS, EOS, or NX-OS.
pub(crate) fn emit_community_lists(
    tree: &mut Tree,
    community_lists: &BTreeMap<String, CommunityList>,
    dialect: IosDialect,
) -> Result<(), RenderError> {
    let dedup = dialect == IosDialect::CiscoIos;
    for cl in community_lists.values() {
        let is_ext = is_cisco_extcommunity_list(cl);
        let kw = if is_ext {
            "ip extcommunity-list"
        } else {
            "ip community-list"
        };
        let kind = if cl.expanded { "expanded" } else { "standard" };
        for (idx, entry) in cl.entries.iter().enumerate() {
            let act = format_acl_action(entry.action);
            let body = if !is_ext {
                entry.communities.join(" ")
            } else if cl.expanded {
                entry
                    .communities
                    .iter()
                    .map(|c| c.strip_prefix("extcomm:").unwrap_or(c.as_str()))
                    .collect::<Vec<_>>()
                    .join(" ")
            } else {
                let refs: Vec<&str> = entry.communities.iter().map(String::as_str).collect();
                format_cisco_extcomm_literals(&refs)
            };
            let line = match dialect {
                IosDialect::AristaEos if cl.expanded => {
                    format!("{kw} regexp {} {act} {body}", cl.name)
                }
                IosDialect::AristaEos => format!("{kw} {} {act} {body}", cl.name),
                IosDialect::CiscoNxos => {
                    let seq = synth_acl_seq(None, idx);
                    format!("{kw} {kind} {} seq {seq} {act} {body}", cl.name)
                }
                _ => format!("{kw} {kind} {} {act} {body}", cl.name),
            };
            add_line(tree, tree.root, &line, dedup)?;
        }
    }
    Ok(())
}

/// Lowers an `ip as-path access-list <name> permit|deny <regex>` line.
pub(crate) fn lower_as_path_list_line(text: &str, model: &mut NeutralConfig) -> bool {
    let Some(rest) = text.strip_prefix("ip as-path access-list ") else {
        return false;
    };
    let mut parts = rest.splitn(3, char::is_whitespace);
    let (Some(name), Some(act_s), Some(regex_s)) = (parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    let action = match act_s {
        "permit" => AclAction::Permit,
        "deny" => AclAction::Deny,
        _ => return false,
    };
    let regex = regex_s.trim().to_string();
    if regex.is_empty() {
        return false;
    }

    model
        .policy_mut()
        .as_path_lists
        .entry(name.to_string())
        .or_insert_with(|| AsPathAccessList {
            name: name.to_string(),
            entries: Vec::new(),
        })
        .entries
        .push(AsPathAccessListEntry { action, regex });
    true
}

/// Emits `ip as-path access-list` entries for IOS or EOS.
pub(crate) fn emit_as_path_lists(
    tree: &mut Tree,
    as_path_lists: &BTreeMap<String, AsPathAccessList>,
    dedup: bool,
) -> Result<(), RenderError> {
    for ap in as_path_lists.values() {
        for entry in &ap.entries {
            let act = match entry.action {
                AclAction::Permit => "permit",
                AclAction::Deny => "deny",
            };
            let line = format!("ip as-path access-list {} {act} {}", ap.name, entry.regex);
            add_line(tree, tree.root, &line, dedup)?;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Shared route-map lowering & route-policy emission (IOS / EOS / NX-OS)
// ---------------------------------------------------------------------------

/// Lowers a `route-map <name> [permit|deny] [<seq>]` stanza for IOS, EOS, or NX-OS.
pub(crate) fn lower_route_map_stanza(
    tree: &Tree,
    node_id: NodeId,
    text: &str,
    dialect: IosDialect,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let Some(rest) = text.strip_prefix("route-map ") else {
        return;
    };
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    if tokens.is_empty() {
        return;
    }
    let name = tokens[0];
    let (action, sequence) = match tokens.as_slice() {
        [_] | [_, "permit"] => (RoutePolicyAction::Permit, None),
        [_, "deny"] => (RoutePolicyAction::Deny, None),
        [_, "permit", seq_s] => (RoutePolicyAction::Permit, seq_s.parse::<u32>().ok()),
        [_, "deny", seq_s] => (RoutePolicyAction::Deny, seq_s.parse::<u32>().ok()),
        _ => return,
    };

    consumed.mark(node_id);
    consumed.record_definition(StructureId::new(StructureKind::RoutePolicy, name), node_id);

    let mut stmt = RoutePolicyStatement {
        sequence,
        ..RoutePolicyStatement::new(action)
    };

    for cid in tree.arena[node_id].children.iter() {
        let Some(child) = tree.get(cid) else {
            continue;
        };
        if dialect == IosDialect::AristaEos && !child.is_leaf() {
            continue;
        }
        let child_text = child.text.trim();
        if lower_route_map_child(child_text, name, dialect, &mut stmt, &mut Vec::new()) {
            consumed.mark(cid);
        }
    }

    model
        .policy_mut()
        .route_policies
        .entry(name.to_string())
        .or_insert_with(|| RoutePolicy {
            name: name.to_string(),
            statements: Vec::new(),
        })
        .statements
        .push(stmt);
}

/// Parses a BGP origin keyword (`igp`, `egp`, `incomplete`).
#[inline]
pub(crate) fn parse_bgp_origin(tok: &str) -> Option<BgpOrigin> {
    let t = tok.trim();
    match t {
        "igp" => Some(BgpOrigin::Igp),
        "egp" => Some(BgpOrigin::Egp),
        "incomplete" => Some(BgpOrigin::Incomplete),
        _ => t
            .strip_prefix("egp ")
            .and_then(|asn| asn.trim().parse::<u32>().ok())
            .map(|_| BgpOrigin::Egp),
    }
}

/// Formats a [`BgpOrigin`] as its CLI keyword.
#[inline]
pub(crate) const fn format_bgp_origin(origin: BgpOrigin) -> &'static str {
    match origin {
        BgpOrigin::Igp => "igp",
        BgpOrigin::Egp => "egp",
        BgpOrigin::Incomplete => "incomplete",
    }
}

fn parse_signed_metric(s: &str, allow_signed: bool) -> Option<(Option<u32>, Option<MetricOp>)> {
    let t = s.trim();
    if allow_signed {
        if let Some(d) = strip_parse::<u32>(t, "+") {
            return Some((None, Some(MetricOp::Add(d))));
        }
        if let Some(d) = strip_parse::<u32>(t, "-") {
            return Some((None, Some(MetricOp::Subtract(d))));
        }
    }
    t.parse::<u32>().ok().map(|v| (Some(v), None))
}

fn format_metric_op(prefix: &str, op: MetricOp) -> String {
    match op {
        MetricOp::Set(n) => format!("{prefix} {n}"),
        MetricOp::Add(n) => format!("{prefix} +{n}"),
        MetricOp::Subtract(n) => format!("{prefix} -{n}"),
    }
}

/// Joins an iterator of `Display` values with spaces.
pub(crate) fn join_display<T: std::fmt::Display>(iter: impl IntoIterator<Item = T>) -> String {
    let mut out = String::new();
    for (i, item) in iter.into_iter().enumerate() {
        if i > 0 {
            out.push(' ');
        }
        let _ = write!(out, "{item}");
    }
    out
}

#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
pub(crate) fn lower_route_map_child(
    child: &str,
    rm_name: &str,
    dialect: IosDialect,
    stmt: &mut RoutePolicyStatement,
    refs: &mut Vec<StructureRef>,
) -> bool {
    if dialect == IosDialect::AristaEos
        && crate::eigrp_rip_codecs::lower_route_map_metric_and_source_protocol(child, stmt)
    {
        return true;
    }
    if let Some(pl) = child
        .strip_prefix("match ip address prefix-list ")
        .or_else(|| {
            (dialect == IosDialect::CiscoIos)
                .then(|| child.strip_prefix("match ip address ip prefix-list "))
                .flatten()
        })
    {
        let pl_name = pl.trim();
        if !pl_name.is_empty() && !pl_name.contains(char::is_whitespace) {
            stmt.match_prefix_lists.push(pl_name.to_string());
            if dialect != IosDialect::CiscoNxos {
                push_ref(
                    refs,
                    StructureKind::PrefixList,
                    pl_name,
                    format!("route-map {rm_name} match_prefix_list"),
                    child,
                );
            }
            return true;
        }
    } else if let Some(ifaces_s) = child.strip_prefix("match interface ") {
        let ifaces: Vec<String> = ifaces_s
            .split_whitespace()
            .map(|s| {
                if dialect == IosDialect::CiscoNxos {
                    canonicalize_nxos_interface_name(s)
                } else {
                    s.to_string()
                }
            })
            .filter(|s| !s.is_empty())
            .collect();
        if !ifaces.is_empty() {
            stmt.match_interfaces.extend(ifaces);
            return true;
        }
    } else if dialect == IosDialect::CiscoIos
        && let Some(acls_s) = child.strip_prefix("match ip address ")
    {
        let acl_tokens: Vec<&str> = acls_s.split_whitespace().collect();
        if !acl_tokens.is_empty() && acl_tokens[0] != "prefix-list" {
            for acl_name in acl_tokens {
                stmt.match_acls.push(acl_name.to_string());
                push_ref(
                    refs,
                    StructureKind::Ipv4Acl,
                    acl_name,
                    format!("route-map {rm_name} match_acl"),
                    child,
                );
            }
            return true;
        }
    } else if let Some(cl) = child
        .strip_prefix("match community ")
        .or_else(|| child.strip_prefix("match extcommunity "))
    {
        let names: Vec<&str> = cl
            .split_whitespace()
            .filter(|t| *t != "exact-match")
            .collect();
        if !names.is_empty() {
            for cl_name in names {
                stmt.match_communities.push(cl_name.to_string());
                push_ref(
                    refs,
                    StructureKind::CommunityList,
                    cl_name,
                    format!("route-map {rm_name} match_community"),
                    child,
                );
            }
            return true;
        }
    } else if let Some(ap) = child.strip_prefix("match as-path ") {
        let names: Vec<&str> = ap.split_whitespace().collect();
        if !names.is_empty() {
            stmt.match_as_path_lists
                .extend(names.into_iter().map(str::to_string));
            return true;
        }
    } else if let Some(w) = strip_parse::<u32>(child, "set weight ") {
        stmt.set_weight = Some(w);
        return true;
    } else if let Some(lp_s) = child.strip_prefix("set local-preference ")
        && let Some((val, op)) = parse_signed_metric(lp_s, dialect != IosDialect::AristaEos)
    {
        if op.is_some() {
            stmt.set_local_preference_op = op;
        } else {
            stmt.set_local_preference = val;
        }
        return true;
    } else if let Some(med_s) = child.strip_prefix("set metric ")
        && let Some((val, op)) = parse_signed_metric(med_s, true)
    {
        if op.is_some() {
            stmt.set_metric_op = op;
        } else {
            stmt.set_metric = val;
        }
        return true;
    } else if let Some(nh) = strip_parse::<IpAddr>(child, "set ip next-hop ")
        .or_else(|| strip_parse::<IpAddr>(child, "set ipv6 next-hop "))
    {
        stmt.set_next_hop = Some(nh);
        return true;
    } else if dialect == IosDialect::AristaEos
        && let Some(asn) = strip_parse::<u32>(child, "set as-path match all replacement ")
    {
        stmt.set_as_path_replace_all = Some(asn);
        return true;
    } else if let Some(rest) = child.strip_prefix("set as-path prepend ") {
        let asns: Option<Vec<u32>> = rest
            .split_whitespace()
            .map(|tok| {
                if dialect == IosDialect::CiscoNxos && tok.eq_ignore_ascii_case("auto") {
                    Some(0)
                } else {
                    tok.parse::<u32>().ok()
                }
            })
            .collect();
        if let Some(list) = asns
            && !list.is_empty()
        {
            stmt.set_as_path_prepend = list;
            return true;
        }
    } else if let Some(rest) = child.strip_prefix("set extcommunity ") {
        let tokens: Vec<&str> = rest.split_whitespace().collect();
        let (additive, body) = if tokens.last() == Some(&"additive") && tokens.len() >= 2 {
            (true, &tokens[..tokens.len() - 1])
        } else {
            (false, tokens.as_slice())
        };
        if let Some(parsed) = parse_cisco_extcomm_literals(body) {
            if additive {
                stmt.add_communities.extend(parsed);
            } else {
                stmt.set_communities.extend(parsed);
            }
            return true;
        }
    } else if let Some(rest) = child.strip_prefix("set comm-list ").or_else(|| {
        (dialect == IosDialect::AristaEos)
            .then(|| child.strip_prefix("set community community-list "))
            .flatten()
    }) {
        let tokens: Vec<&str> = rest.split_whitespace().collect();
        if let [cl_name, "delete"] = tokens.as_slice() {
            stmt.delete_communities.push((*cl_name).to_string());
            return true;
        }
    } else if let Some(rest) = child.strip_prefix("set community ") {
        let tokens: Vec<&str> = rest.split_whitespace().collect();
        if tokens.last() == Some(&"additive") && tokens.len() >= 2 {
            stmt.add_communities
                .extend(tokens[..tokens.len() - 1].iter().map(|s| (*s).to_string()));
            return true;
        }
        if !tokens.is_empty() {
            stmt.set_communities = tokens.iter().map(|s| (*s).to_string()).collect();
            return true;
        }
    } else if let Some(o) = child.strip_prefix("set origin ").and_then(parse_bgp_origin) {
        stmt.set_origin = Some(o);
        return true;
    } else if let Some(tag) = strip_parse::<u32>(child, "set tag ") {
        stmt.set_tag = Some(tag);
        return true;
    } else if child == "continue" || child.starts_with("continue ") {
        let seq = if child == "continue" {
            Some(0)
        } else {
            strip_parse::<u32>(child, "continue ")
        };
        if let Some(seq) = seq {
            stmt.continue_seq = Some(seq);
            stmt.on_match = hier_config_ir::TermFlow::NextTerm {
                target_seq: (seq != 0).then_some(seq),
                match_original: true,
            };
            return true;
        }
    } else if dialect == IosDialect::CiscoIos
        && let Some(callee) = child
            .strip_prefix("call ")
            .or_else(|| child.strip_prefix("match policy-list "))
            .map(str::trim)
        && !callee.is_empty()
        && !callee.contains(char::is_whitespace)
    {
        stmt.call_policy = Some(callee.to_string());
        push_ref(
            refs,
            StructureKind::RoutePolicy,
            callee,
            format!("route-map {rm_name} call"),
            &format!("call {callee}"),
        );
        return true;
    } else if dialect == IosDialect::AristaEos
        && let Some(callee) = child.strip_prefix("sub-route-map ").map(str::trim)
        && !callee.is_empty()
        && !callee.contains(char::is_whitespace)
    {
        stmt.call_policy = Some(callee.to_string());
        push_ref(
            refs,
            StructureKind::RoutePolicy,
            callee,
            format!("route-map {rm_name} sub-route-map"),
            child,
        );
        return true;
    } else if crate::eigrp_rip_codecs::lower_route_map_metric_and_source_protocol(child, stmt) {
        return true;
    }
    false
}

/// Emits `route-map` stanzas for IOS, EOS, or NX-OS.
#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
pub(crate) fn emit_route_policies(
    tree: &mut Tree,
    policies: &BTreeMap<String, RoutePolicy>,
    community_lists: &BTreeMap<String, CommunityList>,
    dialect: IosDialect,
    skip_prefix: Option<&str>,
) -> Result<(), RenderError> {
    let dedup = dialect == IosDialect::CiscoIos;
    let mut e = Emitter::new(tree, dedup);
    for policy in policies.values() {
        if skip_prefix.is_some_and(|pfx| policy.name.starts_with(pfx)) {
            continue;
        }
        for (idx, stmt) in policy.statements.iter().enumerate() {
            let seq = stmt.sequence.unwrap_or_else(|| {
                u32::try_from(idx + 1)
                    .unwrap_or(1)
                    .saturating_mul(ACL_SEQ_STEP)
            });
            let act = match stmt.action {
                RoutePolicyAction::Permit => "permit",
                RoutePolicyAction::Deny => "deny",
            };
            let rm_id = e.line(
                e.tree.root,
                &format!("route-map {} {act} {seq}", policy.name),
            )?;
            for pl in &stmt.match_prefix_lists {
                e.line(rm_id, &format!("match ip address prefix-list {pl}"))?;
            }
            if dialect == IosDialect::CiscoIos {
                for acl in &stmt.match_acls {
                    e.line(rm_id, &format!("match ip address {acl}"))?;
                }
            }
            if !stmt.match_interfaces.is_empty() {
                e.line(
                    rm_id,
                    &format!("match interface {}", stmt.match_interfaces.join(" ")),
                )?;
            }
            for cl in &stmt.match_communities {
                let kw = if community_lists
                    .get(cl)
                    .is_some_and(is_cisco_extcommunity_list)
                {
                    "extcommunity"
                } else {
                    "community"
                };
                e.line(rm_id, &format!("match {kw} {cl}"))?;
            }
            if dialect != IosDialect::CiscoNxos {
                for ap in &stmt.match_as_path_lists {
                    e.line(rm_id, &format!("match as-path {ap}"))?;
                }
            }
            crate::eigrp_rip_codecs::emit_route_map_metric_and_source_protocol(
                e.tree, rm_id, stmt, dedup,
            )?;
            e.opt(rm_id, stmt.set_weight, "set weight")?;
            if dialect != IosDialect::AristaEos
                && let Some(op) = stmt.set_local_preference_op
            {
                e.line(rm_id, &format_metric_op("set local-preference", op))?;
            } else {
                e.opt(rm_id, stmt.set_local_preference, "set local-preference")?;
            }
            if dialect == IosDialect::CiscoNxos {
                emit_route_map_as_path_and_nh(e.tree, rm_id, stmt, dialect, dedup)?;
                emit_route_map_metric(e.tree, rm_id, stmt, dedup)?;
            } else {
                emit_route_map_metric(e.tree, rm_id, stmt, dedup)?;
                emit_route_map_as_path_and_nh(e.tree, rm_id, stmt, dialect, dedup)?;
            }
            if dialect == IosDialect::AristaEos {
                e.opt(
                    rm_id,
                    stmt.set_as_path_replace_all,
                    "set as-path match all replacement",
                )?;
            }
            emit_route_map_communities(e.tree, rm_id, stmt, dialect, dedup)?;
            e.opt_fmt(rm_id, stmt.set_origin, |o| {
                format!("set origin {}", format_bgp_origin(o))
            })?;
            e.opt(rm_id, stmt.set_tag, "set tag")?;
            if let Some(callee) = &stmt.call_policy {
                match dialect {
                    IosDialect::CiscoIos => {
                        e.line(rm_id, &format!("call {callee}"))?;
                    }
                    IosDialect::AristaEos => {
                        e.line(rm_id, &format!("sub-route-map {callee}"))?;
                    }
                    _ => {}
                }
            }
            e.opt_fmt(rm_id, stmt.continue_seq, |c| {
                if c == 0 {
                    "continue".to_string()
                } else {
                    format!("continue {c}")
                }
            })?;
        }
    }
    Ok(())
}

fn emit_route_map_metric(
    tree: &mut Tree,
    rm_id: NodeId,
    stmt: &RoutePolicyStatement,
    dedup: bool,
) -> Result<(), RenderError> {
    if let Some(op) = stmt.set_metric_op {
        add_line(tree, rm_id, &format_metric_op("set metric", op), dedup)?;
    } else if let Some(med) = stmt.set_metric {
        add_line(tree, rm_id, &format!("set metric {med}"), dedup)?;
    }
    Ok(())
}

fn emit_route_map_as_path_and_nh(
    tree: &mut Tree,
    rm_id: NodeId,
    stmt: &RoutePolicyStatement,
    dialect: IosDialect,
    dedup: bool,
) -> Result<(), RenderError> {
    let emit_prepend = |t: &mut Tree| -> Result<(), RenderError> {
        if !stmt.set_as_path_prepend.is_empty() {
            let asns = stmt
                .set_as_path_prepend
                .iter()
                .map(|&asn| {
                    if dialect == IosDialect::CiscoNxos && asn == 0 {
                        "auto".to_string()
                    } else {
                        asn.to_string()
                    }
                })
                .collect::<Vec<_>>()
                .join(" ");
            t.add_child(rm_id, &format!("set as-path prepend {asns}"), dedup, dedup)?;
        }
        Ok(())
    };
    let emit_nh = |t: &mut Tree| -> Result<(), RenderError> {
        if let Some(nh) = stmt.set_next_hop {
            let kw = if nh.is_ipv6() {
                "set ipv6 next-hop"
            } else {
                "set ip next-hop"
            };
            t.add_child(rm_id, &format!("{kw} {nh}"), dedup, dedup)?;
        }
        Ok(())
    };
    if dialect == IosDialect::CiscoNxos {
        emit_prepend(tree)?;
        emit_nh(tree)?;
    } else {
        emit_nh(tree)?;
        emit_prepend(tree)?;
    }
    Ok(())
}

fn emit_route_map_communities(
    tree: &mut Tree,
    rm_id: NodeId,
    stmt: &RoutePolicyStatement,
    dialect: IosDialect,
    dedup: bool,
) -> Result<(), RenderError> {
    for (comms, suffix) in [
        (&stmt.set_communities, ""),
        (&stmt.add_communities, " additive"),
    ] {
        if comms.is_empty() {
            continue;
        }
        let (ext, std_c): (Vec<&str>, Vec<&str>) = comms
            .iter()
            .map(String::as_str)
            .partition(|c| c.starts_with("rt:") || c.starts_with("soo:"));
        if !std_c.is_empty() {
            add_line(
                tree,
                rm_id,
                &format!("set community {}{suffix}", std_c.join(" ")),
                dedup,
            )?;
        }
        if !ext.is_empty() {
            add_line(
                tree,
                rm_id,
                &format!(
                    "set extcommunity {}{suffix}",
                    format_cisco_extcomm_literals(&ext)
                ),
                dedup,
            )?;
        }
    }
    for del in &stmt.delete_communities {
        let line = if dialect == IosDialect::AristaEos {
            format!("set community community-list {del} delete")
        } else {
            format!("set comm-list {del} delete")
        };
        add_line(tree, rm_id, &line, dedup)?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Shared BGP neighbor / peer-group lowering & emission (IOS / EOS)
// ---------------------------------------------------------------------------

/// Synthetic policy prefix used by Arista EOS `neighbor ... import-localpref`.
pub(crate) const EOS_IMPORT_LOCALPREF_PREFIX: &str = "__eos_import_localpref_";

fn parse_remove_private_as_flags(rest: &[&str]) -> Option<(bool, bool)> {
    let mut all = false;
    let mut replace_as = false;
    for tok in rest {
        match *tok {
            "all" => all = true,
            "replace-as" => replace_as = true,
            _ => return None,
        }
    }
    Some((all, replace_as))
}

/// Lowers root-level `ip extcommunity-list`, `ip community-list`, `ip as-path access-list`,
/// and `route-map` lines for IOS, EOS, and NX-OS, marking consumed nodes and definitions.
pub(crate) fn lower_policy_list_root(
    tree: &Tree,
    node_id: NodeId,
    is_leaf: bool,
    text: &str,
    dialect: IosDialect,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) -> bool {
    let leaf_ok = is_leaf || dialect == IosDialect::CiscoIos;
    if text.starts_with("ip extcommunity-list ") {
        if leaf_ok && let Some(name) = lower_extcommunity_list_line(text, dialect, model) {
            consumed.mark(node_id);
            consumed.record_definition(
                StructureId::new(StructureKind::CommunityList, name),
                node_id,
            );
        }
        return true;
    }
    if text.starts_with("ip community-list ") {
        if leaf_ok && lower_community_list_line(text, dialect, model) {
            consumed.mark(node_id);
            let tokens: Vec<&str> = text
                .trim_start_matches("ip community-list ")
                .split_whitespace()
                .collect();
            let cl_name = match tokens.as_slice() {
                ["standard" | "expanded", name, ..] => Some(*name),
                ["regexp", name, ..] if dialect == IosDialect::AristaEos => Some(*name),
                [name, ..] if dialect != IosDialect::CiscoNxos => Some(*name),
                _ => None,
            };
            if let Some(name) = cl_name {
                consumed.record_definition(
                    StructureId::new(StructureKind::CommunityList, name),
                    node_id,
                );
            }
        }
        return true;
    }
    if dialect != IosDialect::CiscoNxos && text.starts_with("ip as-path access-list ") {
        if leaf_ok && lower_as_path_list_line(text, model) {
            consumed.mark(node_id);
            if let Some(ap_name) = text
                .strip_prefix("ip as-path access-list ")
                .and_then(|r| r.split_whitespace().next())
            {
                consumed.record_definition(
                    StructureId::new(StructureKind::AsPathAccessList, ap_name),
                    node_id,
                );
            }
        }
        return true;
    }
    if text.starts_with("route-map ") {
        lower_route_map_stanza(tree, node_id, text, dialect, model, consumed);
        return true;
    }
    false
}

/// Lowers `neighbor <peer_ip|pg_name> <tail...>` for Cisco IOS or Arista EOS.
pub(crate) fn lower_bgp_neighbor_line(
    rest: &str,
    full_line: &str,
    dialect: IosDialect,
    proc: &mut BgpProcess,
    refs: &mut Vec<StructureRef>,
) -> bool {
    let Some((peer_s, tail)) = rest.split_once(char::is_whitespace) else {
        return false;
    };
    let tail = tail.trim();
    if let Ok(peer_ip) = peer_s.parse::<IpAddr>() {
        if let Some(desc) = tail.strip_prefix("description ") {
            proc.neighbors
                .entry(peer_ip)
                .or_insert_with(|| BgpNeighbor::new(peer_ip))
                .description = Some(desc.trim().to_string());
            return true;
        }
        let tokens: Vec<&str> = tail.split_whitespace().collect();
        return apply_bgp_neighbor_tokens(peer_ip, &tokens, full_line, dialect, proc, refs);
    }
    if let Some(desc) = tail.strip_prefix("description ") {
        proc.peer_groups
            .entry(peer_s.to_string())
            .or_insert_with(|| BgpPeerGroup::new(peer_s))
            .description = Some(desc.trim().to_string());
        return true;
    }
    let tokens: Vec<&str> = tail.split_whitespace().collect();
    apply_bgp_peer_group_tokens(peer_s, &tokens, full_line, dialect, proc, refs)
}

/// Applies `neighbor <peer_ip> <tokens...>` attributes for Cisco IOS or Arista EOS.
#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
pub(crate) fn apply_bgp_neighbor_tokens(
    peer_ip: IpAddr,
    tokens: &[&str],
    full_line: &str,
    dialect: IosDialect,
    proc: &mut BgpProcess,
    refs: &mut Vec<StructureRef>,
) -> bool {
    let local_as = proc.local_as;
    let nbr = proc
        .neighbors
        .entry(peer_ip)
        .or_insert_with(|| BgpNeighbor::new(peer_ip));
    match tokens {
        ["peer-group", pg_name] => {
            nbr.peer_group = Some((*pg_name).to_string());
            return true;
        }
        ["peer", "group", pg_name] if dialect == IosDialect::AristaEos => {
            nbr.peer_group = Some((*pg_name).to_string());
            return true;
        }
        ["activate"] => {
            nbr.activated = Some(true);
            return true;
        }
        ["import-localpref", lp_s] if dialect == IosDialect::AristaEos => {
            if let Ok(lp) = lp_s.parse::<u32>() {
                let synth = format!("{EOS_IMPORT_LOCALPREF_PREFIX}{lp}");
                if nbr.import_policy.is_none() {
                    nbr.import_policy = Some(synth);
                } else if !nbr.import_policy_chain.contains(&synth) {
                    nbr.import_policy_chain.push(synth);
                }
                return true;
            }
            return false;
        }
        _ => {}
    }
    let peer_label = peer_ip.to_string();
    apply_bgp_peer_common!(nbr, &peer_label, tokens, full_line, local_as, dialect, refs)
}

/// Applies `neighbor <pg_name> <tokens...>` attributes for Cisco IOS or Arista EOS.
#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
pub(crate) fn apply_bgp_peer_group_tokens(
    pg_name: &str,
    tokens: &[&str],
    full_line: &str,
    dialect: IosDialect,
    proc: &mut BgpProcess,
    refs: &mut Vec<StructureRef>,
) -> bool {
    let local_as = proc.local_as;
    if tokens == ["peer-group"] || (dialect == IosDialect::AristaEos && tokens == ["peer", "group"])
    {
        proc.peer_groups
            .entry(pg_name.to_string())
            .or_insert_with(|| BgpPeerGroup::new(pg_name));
        return true;
    }
    let pg = proc
        .peer_groups
        .entry(pg_name.to_string())
        .or_insert_with(|| BgpPeerGroup::new(pg_name));
    match tokens {
        ["activate"] => return true,
        ["import-localpref", lp_s] if dialect == IosDialect::AristaEos => {
            if let Ok(lp) = lp_s.parse::<u32>() {
                pg.import_policy = Some(format!("{EOS_IMPORT_LOCALPREF_PREFIX}{lp}"));
                return true;
            }
            return false;
        }
        _ => {}
    }
    apply_bgp_peer_common!(pg, pg_name, tokens, full_line, local_as, dialect, refs)
}

macro_rules! apply_bgp_peer_common {
    ($peer:expr, $label:expr, $tokens:expr, $full_line:expr, $local_as:expr, $dialect:expr, $refs:expr) => {{
        let canon_iface = |raw: &str| match $dialect {
            IosDialect::AristaEos => canonicalize_eos_interface_name(raw),
            _ => canonicalize_interface_name(raw),
        };
        match $tokens {
            ["remote-as", asn_s] => asn_s.parse::<u32>().is_ok_and(|asn| {
                $peer.remote_as = Some(asn);
                true
            }),
            ["update-source", iface] => {
                $peer.update_source = Some(canon_iface(iface));
                true
            }
            ["update-source", kind, num] if $dialect == IosDialect::AristaEos => {
                $peer.update_source = Some(canon_iface(&format!("{kind}{num}")));
                true
            }
            ["ebgp-multihop"] => {
                $peer.ebgp_multihop = Some(255);
                true
            }
            ["ebgp-multihop", ttl_s] => ttl_s.parse::<u8>().is_ok_and(|ttl| {
                $peer.ebgp_multihop = Some(ttl);
                true
            }),
            ["password", pw] => {
                $peer.password = Some(SecretValue::new(*pw));
                true
            }
            ["password", enc @ ("0" | "7"), pw] => {
                let stored = if *enc == "0" {
                    (*pw).to_string()
                } else {
                    format!("{enc} {pw}")
                };
                $peer.password = Some(SecretValue::new(stored));
                true
            }
            ["route-map", rm_name, dir @ ("in" | "out")] => {
                if *dir == "in" {
                    $peer.import_policy = Some((*rm_name).to_string());
                } else {
                    $peer.export_policy = Some((*rm_name).to_string());
                }
                push_ref(
                    $refs,
                    StructureKind::RoutePolicy,
                    *rm_name,
                    format!(
                        "router bgp {} neighbor {} route-map {dir}",
                        $local_as, $label
                    ),
                    $full_line,
                );
                true
            }
            ["next-hop-self"] => {
                $peer.next_hop_self = true;
                true
            }
            ["next-hop-self", "all"] if $dialect == IosDialect::AristaEos => {
                $peer.next_hop_self = true;
                true
            }
            ["route-reflector-client"] => {
                $peer.route_reflector_client = true;
                true
            }
            ["send-community", rest @ ..]
                if ($dialect == IosDialect::AristaEos
                    && rest
                        .iter()
                        .all(|t| matches!(*t, "standard" | "extended" | "large" | "both")))
                    || ($dialect != IosDialect::AristaEos
                        && matches!(rest, [] | ["standard" | "both" | "extended"])) =>
            {
                $peer.send_community = true;
                true
            }
            ["default-originate"] => {
                $peer.default_originate = true;
                true
            }
            ["default-originate", "route-map", rm_name] => {
                $peer.default_originate = true;
                $peer.default_originate_route_map = Some((*rm_name).to_string());
                push_ref(
                    $refs,
                    StructureKind::RoutePolicy,
                    *rm_name,
                    format!(
                        "router bgp {} neighbor {} default-originate",
                        $local_as, $label
                    ),
                    $full_line,
                );
                true
            }
            ["additional-paths" | "add-path", "send"] => {
                $peer.add_path_send = true;
                true
            }
            ["additional-paths" | "add-path", "receive"] => {
                $peer.add_path_receive = true;
                true
            }
            ["additional-paths" | "add-path", "send", "receive"]
            | ["additional-paths" | "add-path", "receive", "send"] => {
                $peer.add_path_send = true;
                $peer.add_path_receive = true;
                true
            }
            ["local-as", asn_s, rest @ ..] => asn_s.parse::<u32>().is_ok_and(|asn| {
                $peer.local_as = Some(asn);
                for &tok in rest {
                    if tok == "no-prepend" {
                        $peer.local_as_no_prepend = true;
                    } else if tok == "replace-as" {
                        $peer.local_as_replace_as = true;
                    }
                }
                true
            }),
            ["allowas-in"] => {
                $peer.allowas_in = Some(3);
                true
            }
            ["allowas-in", count_s] => count_s.parse::<u8>().is_ok_and(|c| {
                $peer.allowas_in = Some(c);
                true
            }),
            ["as-override"] => {
                $peer.as_override = true;
                true
            }
            ["maximum-prefix", rest @ ..] => {
                crate::platforms::ios_family::parse_bgp_maximum_prefix(rest).is_some_and(|mp| {
                    $peer.maximum_prefix = Some(mp);
                    true
                })
            }
            ["maximum-routes", rest @ ..] if $dialect == IosDialect::AristaEos => {
                crate::platforms::ios_family::parse_eos_bgp_maximum_routes(rest).is_some_and(|mp| {
                    $peer.maximum_prefix = Some(mp);
                    true
                })
            }
            ["remove-private-as" | "remove-private-AS", rest @ ..] => {
                if $dialect == IosDialect::AristaEos {
                    if rest.is_empty() {
                        $peer.remove_private_as = true;
                        true
                    } else {
                        false
                    }
                } else if let Some((all, replace_as)) = parse_remove_private_as_flags(rest) {
                    $peer.remove_private_as = true;
                    $peer.remove_private_as_all |= all;
                    $peer.remove_private_as_replace_as |= replace_as;
                    true
                } else {
                    false
                }
            }
            ["filter-list", list_name, dir @ ("in" | "out")]
                if $dialect != IosDialect::AristaEos =>
            {
                if *dir == "in" {
                    $peer.filter_list_in = Some((*list_name).to_string());
                } else {
                    $peer.filter_list_out = Some((*list_name).to_string());
                }
                push_ref(
                    $refs,
                    StructureKind::AsPathAccessList,
                    *list_name,
                    format!(
                        "router bgp {} neighbor {} filter-list {dir}",
                        $local_as, $label
                    ),
                    $full_line,
                );
                true
            }
            [
                "advertise-map",
                adv_map,
                kind @ ("exist-map" | "non-exist-map"),
                cond_map,
            ] if $dialect != IosDialect::AristaEos => {
                $peer
                    .conditional_advertisements
                    .push(BgpConditionalAdvertisement {
                        advertise_map: (*adv_map).to_string(),
                        condition_map: (*cond_map).to_string(),
                        advertise_when_exists: *kind == "exist-map",
                    });
                push_ref(
                    $refs,
                    StructureKind::RoutePolicy,
                    *adv_map,
                    format!("router bgp {} neighbor {} advertise-map", $local_as, $label),
                    $full_line,
                );
                push_ref(
                    $refs,
                    StructureKind::RoutePolicy,
                    *cond_map,
                    format!("router bgp {} neighbor {} {kind}", $local_as, $label),
                    $full_line,
                );
                true
            }
            ["weight", w_s] => w_s.parse::<u32>().is_ok_and(|w| {
                $peer.weight = Some(w);
                true
            }),
            ["distribute-list", acl_name, dir @ ("in" | "out")] => {
                if *dir == "in" {
                    $peer.distribute_list_in = Some((*acl_name).to_string());
                } else {
                    $peer.distribute_list_out = Some((*acl_name).to_string());
                }
                true
            }
            ["capability", "extended-nexthop"] | ["extended-nexthop"] => {
                $peer.extended_nexthop = true;
                true
            }
            ["next-hop-v6"] if $dialect == IosDialect::AristaEos => {
                $peer.extended_nexthop = true;
                true
            }
            ["shutdown"] => {
                $peer.enabled = Some(false);
                true
            }
            _ => false,
        }
    }};
}
use apply_bgp_peer_common;

macro_rules! emit_bgp_peer_body {
    ($tree:expr, $parent_id:expr, $label:expr, $peer:expr, $pg:expr, $dialect:expr, $dedup:expr, $is_neighbor:expr) => {{
        let pg_opt: Option<&BgpPeerGroup> = $pg;
        let is_eos = $dialect == IosDialect::AristaEos;
        let mut emit_n = |suffix: &str| -> Result<(), RenderError> {
            add_line(
                $tree,
                $parent_id,
                &format!("neighbor {} {suffix}", $label),
                $dedup,
            )?;
            Ok(())
        };
        macro_rules! opt_copy {
            ($field:ident, $fmt:expr) => {
                if let Some(v) = $peer.$field
                    && pg_opt.and_then(|g| g.$field) != Some(v)
                {
                    emit_n(&format!($fmt, v))?;
                }
            };
        }
        macro_rules! opt_str {
            ($field:ident, $fmt:expr) => {
                if let Some(v) = &$peer.$field
                    && pg_opt.and_then(|g| g.$field.as_deref()) != Some(v.as_str())
                {
                    emit_n(&format!($fmt, v))?;
                }
            };
        }
        opt_copy!(remote_as, "remote-as {}");
        opt_str!(description, "description {}");
        opt_str!(update_source, "update-source {}");
        opt_copy!(ebgp_multihop, "ebgp-multihop {}");
        if let Some(pw) = &$peer.password
            && pg_opt.and_then(|g| g.password.as_ref()) != Some(pw)
        {
            emit_n(&format!("password {}", pw.reveal()))?;
        }
        if let Some(rm) = &$peer.import_policy
            && pg_opt.and_then(|g| g.import_policy.as_deref()) != Some(rm.as_str())
        {
            if is_eos && let Some(lp) = rm.strip_prefix(EOS_IMPORT_LOCALPREF_PREFIX) {
                emit_n(&format!("import-localpref {lp}"))?;
            } else {
                emit_n(&format!("route-map {rm} in"))?;
            }
        }
        opt_str!(export_policy, "route-map {} out");
        for (flag, pg_flag, kw) in [
            (
                $peer.next_hop_self,
                pg_opt.is_some_and(|g| g.next_hop_self),
                "next-hop-self",
            ),
            (
                $peer.route_reflector_client,
                pg_opt.is_some_and(|g| g.route_reflector_client),
                "route-reflector-client",
            ),
            (
                $peer.send_community,
                pg_opt.is_some_and(|g| g.send_community),
                "send-community",
            ),
        ] {
            if flag && !pg_flag {
                emit_n(kw)?;
            }
        }
        if $peer.default_originate
            && (!pg_opt.is_some_and(|g| g.default_originate)
                || pg_opt.and_then(|g| g.default_originate_route_map.as_deref())
                    != $peer.default_originate_route_map.as_deref())
        {
            match &$peer.default_originate_route_map {
                Some(rm) => emit_n(&format!("default-originate route-map {rm}"))?,
                None => emit_n("default-originate")?,
            }
        }
        match (
            $peer.add_path_send && !pg_opt.is_some_and(|g| g.add_path_send),
            $peer.add_path_receive && !pg_opt.is_some_and(|g| g.add_path_receive),
        ) {
            (true, true) => emit_n("additional-paths send receive")?,
            (true, false) => emit_n("additional-paths send")?,
            (false, true) => emit_n("additional-paths receive")?,
            (false, false) => {}
        }
        if let Some(las) = $peer.local_as
            && pg_opt.and_then(|g| g.local_as) != Some(las)
        {
            let mut s = format!("local-as {las}");
            if $peer.local_as_no_prepend {
                s.push_str(" no-prepend");
            }
            if $peer.local_as_replace_as {
                s.push_str(" replace-as");
            }
            emit_n(&s)?;
        }
        opt_copy!(allowas_in, "allowas-in {}");
        if $peer.as_override && !pg_opt.is_some_and(|g| g.as_override) {
            emit_n("as-override")?;
        }
        if let Some(mp) = $peer.maximum_prefix
            && pg_opt.and_then(|g| g.maximum_prefix) != Some(mp)
        {
            if is_eos && mp.limit == 0 {
                let mut out = String::from("maximum-routes 0");
                if let Some(pct) = mp.threshold_pct {
                    let _ = std::fmt::Write::write_fmt(
                        &mut out,
                        format_args!(" warning-limit {pct} percent"),
                    );
                }
                if mp.warning_only {
                    out.push_str(" warning-only");
                }
                emit_n(&out)?;
            } else {
                emit_n(&crate::platforms::ios_family::format_bgp_maximum_prefix(mp))?;
            }
        }
        if is_eos
            && $is_neighbor
            && $peer.extended_nexthop
            && !pg_opt.is_some_and(|g| g.extended_nexthop)
        {
            emit_n("capability extended-nexthop")?;
        }
        if is_eos {
            if $peer.remove_private_as && !pg_opt.is_some_and(|g| g.remove_private_as) {
                emit_n("remove-private-as")?;
            }
        } else {
            let rpa_any = $peer.remove_private_as
                || $peer.remove_private_as_all
                || $peer.remove_private_as_replace_as;
            let pg_rpa_matches = pg_opt.is_some_and(|g| {
                g.remove_private_as == $peer.remove_private_as
                    && g.remove_private_as_all == $peer.remove_private_as_all
                    && g.remove_private_as_replace_as == $peer.remove_private_as_replace_as
            });
            if rpa_any && !pg_rpa_matches {
                let mut s = String::from("remove-private-as");
                if $peer.remove_private_as_all {
                    s.push_str(" all");
                }
                if $peer.remove_private_as_replace_as {
                    s.push_str(" replace-as");
                }
                emit_n(&s)?;
            }
            opt_str!(filter_list_in, "filter-list {} in");
            opt_str!(filter_list_out, "filter-list {} out");
            for cond in &$peer.conditional_advertisements {
                if pg_opt.is_some_and(|g| g.conditional_advertisements.contains(cond)) {
                    continue;
                }
                let kind = if cond.advertise_when_exists {
                    "exist-map"
                } else {
                    "non-exist-map"
                };
                emit_n(&format!(
                    "advertise-map {} {kind} {}",
                    cond.advertise_map, cond.condition_map
                ))?;
            }
        }
        opt_copy!(weight, "weight {}");
        opt_str!(distribute_list_in, "distribute-list {} in");
        opt_str!(distribute_list_out, "distribute-list {} out");
        if !(is_eos && $is_neighbor)
            && $peer.extended_nexthop
            && !pg_opt.is_some_and(|g| g.extended_nexthop)
        {
            emit_n("capability extended-nexthop")?;
        }
    }};
}

/// Emits shared BGP process-level knobs (router-id, confederation, listen ranges,
/// bestpath, injections, maxas-limit, default local-preference, distance).
#[allow(clippy::cognitive_complexity)]
pub(crate) fn emit_bgp_process_knobs(
    tree: &mut Tree,
    parent_id: NodeId,
    proc: &BgpProcess,
    dialect: IosDialect,
) -> Result<(), RenderError> {
    let is_ios = dialect == IosDialect::CiscoIos;
    let is_arista = dialect == IosDialect::AristaEos;
    let is_nxos = dialect == IosDialect::CiscoNxos;
    let mut e = Emitter::new(tree, is_ios);
    e.opt(
        parent_id,
        proc.router_id,
        if is_ios || dialect == IosDialect::ArubaAoscx {
            "bgp router-id"
        } else {
            "router-id"
        },
    )?;
    e.opt(
        parent_id,
        proc.confederation_id,
        if is_nxos {
            "confederation identifier"
        } else {
            "bgp confederation identifier"
        },
    )?;
    if !proc.confederation_peers.is_empty() {
        let kw = if is_nxos {
            "confederation peers"
        } else {
            "bgp confederation peers"
        };
        e.line(
            parent_id,
            &format!("{kw} {}", join_display(&proc.confederation_peers)),
        )?;
    }
    if is_nxos {
        e.flag(
            parent_id,
            proc.multipath_relax,
            "bestpath as-path multipath-relax",
        )?;
        return emit_bgp_nxos_med_and_lp(e.tree, parent_id, proc);
    }
    for dyn_range in &proc.dynamic_peer_ranges {
        e.line(
            parent_id,
            &format!(
                "bgp listen range {} peer-group {}",
                dyn_range.listen_range, dyn_range.peer_group
            ),
        )?;
    }
    e.flags(
        parent_id,
        &[
            (proc.multipath_relax, "bgp bestpath as-path multipath-relax"),
            (
                proc.bestpath_med_missing_as_worst,
                "bgp bestpath med missing-as-worst",
            ),
            (proc.deterministic_med, "bgp deterministic-med"),
            (proc.always_compare_med, "bgp always-compare-med"),
            (is_ios && proc.auto_summary, "auto-summary"),
            (
                is_arista && proc.update_wait_for_convergence,
                "update wait-for-convergence",
            ),
            (is_arista && proc.update_wait_install, "update wait-install"),
        ],
    )?;
    if is_ios {
        for inj in &proc.conditional_injections {
            let suffix = if inj.copy_attributes {
                " copy-attributes"
            } else {
                ""
            };
            e.line(
                parent_id,
                &format!(
                    "bgp inject-map {} exist-map {}{suffix}",
                    inj.inject_map, inj.exist_map
                ),
            )?;
        }
        e.flag(
            parent_id,
            proc.redistribute_internal,
            "bgp redistribute-internal",
        )?;
        e.opt(parent_id, proc.maxas_limit, "bgp maxas-limit")?;
    }
    e.opt(
        parent_id,
        proc.default_local_preference,
        "bgp default local-preference",
    )?;
    emit_bgp_distance(e.tree, parent_id, proc, dialect)
}

/// Emits NX-OS BGP MED bestpath knobs and default local-preference.
pub(crate) fn emit_bgp_nxos_med_and_lp(
    tree: &mut Tree,
    parent_id: NodeId,
    proc: &BgpProcess,
) -> Result<(), RenderError> {
    let mut e = Emitter::new(tree, false);
    e.flags(
        parent_id,
        &[
            (
                proc.bestpath_med_missing_as_worst,
                "bestpath med missing-as-worst",
            ),
            (proc.deterministic_med, "bestpath med deterministic"),
            (proc.always_compare_med, "bestpath med always-compare-med"),
        ],
    )?;
    e.opt(
        parent_id,
        proc.default_local_preference,
        "default-local-preference",
    )
}

/// Emits `distance [bgp] <ebgp> <ibgp> <local>` when any BGP distance override is set.
pub(crate) fn emit_bgp_distance(
    tree: &mut Tree,
    parent_id: NodeId,
    proc: &BgpProcess,
    dialect: IosDialect,
) -> Result<(), RenderError> {
    if proc.distance_ebgp.is_some() || proc.distance_ibgp.is_some() || proc.distance_local.is_some()
    {
        let (ebgp, ibgp, local) = (
            proc.distance_ebgp.unwrap_or(20),
            proc.distance_ibgp.unwrap_or(200),
            proc.distance_local.unwrap_or(200),
        );
        let kw = if dialect == IosDialect::CiscoNxos {
            "distance"
        } else {
            "distance bgp"
        };
        add_line(
            tree,
            parent_id,
            &format!("{kw} {ebgp} {ibgp} {local}"),
            dialect == IosDialect::CiscoIos,
        )?;
    }
    Ok(())
}

/// Emits BGP `maximum-paths` statements for IOS, EOS, NX-OS, or AOS-CX.
pub(crate) fn emit_bgp_maximum_paths(
    tree: &mut Tree,
    parent_id: NodeId,
    proc: &BgpProcess,
    dialect: IosDialect,
) -> Result<(), RenderError> {
    let dedup = dialect == IosDialect::CiscoIos;
    let mut e = Emitter::new(tree, dedup);
    let mp = proc
        .maximum_paths
        .or(if dedup { proc.maximum_paths_ebgp } else { None });
    e.opt(parent_id, mp, "maximum-paths")?;
    if dialect != IosDialect::ArubaAoscx {
        e.opt(parent_id, proc.maximum_paths_ibgp, "maximum-paths ibgp")?;
        e.opt(parent_id, proc.maximum_paths_eibgp, "maximum-paths eibgp")?;
    }
    Ok(())
}

/// Emits BGP `network` statements for IOS, EOS, NX-OS, or AOS-CX.
pub(crate) fn emit_bgp_networks(
    tree: &mut Tree,
    parent_id: NodeId,
    proc: &BgpProcess,
    dialect: IosDialect,
) -> Result<(), RenderError> {
    let is_ios = dialect == IosDialect::CiscoIos;
    for prefix in &proc.networks {
        let rm_suffix = if dialect == IosDialect::ArubaAoscx {
            String::new()
        } else {
            proc.network_policies
                .get(prefix)
                .map_or_else(String::new, |rm| format!(" route-map {rm}"))
        };
        let line = match (is_ios, prefix) {
            (true, IpPrefix::V4(v4)) => {
                let c = v4.canonical();
                format!("network {} mask {}{rm_suffix}", c.addr(), c.mask())
            }
            _ => format!("network {prefix}{rm_suffix}"),
        };
        add_line(tree, parent_id, &line, is_ios)?;
    }
    Ok(())
}

/// Emits BGP `aggregate-address` statements for IOS, EOS, or AOS-CX.
pub(crate) fn emit_bgp_aggregates(
    tree: &mut Tree,
    parent_id: NodeId,
    proc: &BgpProcess,
    dialect: IosDialect,
) -> Result<(), RenderError> {
    let is_ios = dialect == IosDialect::CiscoIos;
    for agg in &proc.aggregates {
        let mut line = match (is_ios, agg.prefix) {
            (true, IpPrefix::V4(v4)) => {
                let c = v4.canonical();
                format!("aggregate-address {} {}", c.addr(), c.mask())
            }
            _ => format!("aggregate-address {}", agg.prefix),
        };
        if agg.summary_only {
            line.push_str(" summary-only");
        }
        if dialect == IosDialect::AristaEos && proc.advertise_only_aggregates.contains(&agg.prefix)
        {
            line.push_str(" advertise-only");
        }
        add_line(tree, parent_id, &line, is_ios)?;
    }
    Ok(())
}

/// Emits BGP `redistribute <proto> [route-map <rm>]` statements across IOS-family dialects.
pub(crate) fn emit_bgp_redistributions(
    tree: &mut Tree,
    parent_id: NodeId,
    proc: &BgpProcess,
    dialect: IosDialect,
    default_ospf_id: Option<&str>,
    default_eigrp_asn: Option<u32>,
) -> Result<(), RenderError> {
    let dedup = dialect == IosDialect::CiscoIos;
    let connected_kw = if dialect == IosDialect::CiscoNxos {
        "direct"
    } else {
        "connected"
    };
    let ospf_kw = default_ospf_id.map_or_else(|| "ospf".to_string(), |id| format!("ospf {id}"));
    let eigrp_kw = default_eigrp_asn.map(|asn| format!("eigrp {asn}"));
    let entries: [(bool, &str, Option<&String>); 5] = [
        (
            proc.redistribute_connected,
            connected_kw,
            proc.redistribute_connected_policy.as_ref(),
        ),
        (
            proc.redistribute_static,
            "static",
            proc.redistribute_static_policy.as_ref(),
        ),
        (
            proc.redistribute_ospf,
            &ospf_kw,
            proc.redistribute_ospf_policy.as_ref(),
        ),
        (
            dialect != IosDialect::ArubaAoscx && proc.redistribute_rip,
            "rip",
            proc.redistribute_rip_policy.as_ref(),
        ),
        (
            eigrp_kw.is_some() && proc.redistribute_eigrp,
            eigrp_kw.as_deref().unwrap_or(""),
            proc.redistribute_eigrp_policy.as_ref(),
        ),
    ];
    for (enabled, proto, policy) in entries {
        if enabled {
            let line = match policy {
                Some(rm) => format!("redistribute {proto} route-map {rm}"),
                None => format!("redistribute {proto}"),
            };
            add_line(tree, parent_id, &line, dedup)?;
        }
    }
    Ok(())
}

/// Emits a BGP peer-group for Cisco IOS or Arista EOS.
#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
pub(crate) fn emit_bgp_peer_group(
    tree: &mut Tree,
    parent_id: NodeId,
    pg: &BgpPeerGroup,
    dialect: IosDialect,
) -> Result<(), RenderError> {
    let dedup = dialect == IosDialect::CiscoIos;
    let kw = if dialect == IosDialect::AristaEos {
        "peer group"
    } else {
        "peer-group"
    };
    let name = &pg.name;
    add_line(tree, parent_id, &format!("neighbor {name} {kw}"), dedup)?;
    emit_bgp_peer_body!(tree, parent_id, name, pg, None, dialect, dedup, false);
    if !pg.is_enabled() {
        add_line(tree, parent_id, &format!("neighbor {name} shutdown"), dedup)?;
    }
    Ok(())
}

/// Emits a BGP neighbor (skipping attributes inherited from `pg`) for Cisco IOS or Arista EOS.
#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
pub(crate) fn emit_bgp_neighbor(
    tree: &mut Tree,
    parent_id: NodeId,
    nbr: &BgpNeighbor,
    pg: Option<&BgpPeerGroup>,
    dialect: IosDialect,
) -> Result<(), RenderError> {
    let dedup = dialect == IosDialect::CiscoIos;
    let kw = if dialect == IosDialect::AristaEos {
        "peer group"
    } else {
        "peer-group"
    };
    let ip = nbr.peer_ip;
    if let Some(group_name) = &nbr.peer_group {
        add_line(
            tree,
            parent_id,
            &format!("neighbor {ip} {kw} {group_name}"),
            dedup,
        )?;
    }
    emit_bgp_peer_body!(tree, parent_id, ip, nbr, pg, dialect, dedup, true);
    if nbr.activated == Some(true) {
        add_line(tree, parent_id, &format!("neighbor {ip} activate"), dedup)?;
    }
    if !nbr.is_enabled() && pg.is_none_or(BgpPeerGroup::is_enabled) {
        add_line(tree, parent_id, &format!("neighbor {ip} shutdown"), dedup)?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Interface name canonicalization, access-group, tracks, static route helpers
// ---------------------------------------------------------------------------

/// Canonicalizes an interface name using an ASCII-case-insensitive `(prefix, canonical)` table.
pub(crate) fn canonicalize_interface_name_by_table<'a>(
    raw: &'a str,
    table: &[(&str, &str)],
) -> Cow<'a, str> {
    let trimmed = raw.trim();
    let Some(digit_idx) = trimmed.find(|c: char| c.is_ascii_digit()) else {
        return Cow::Borrowed(trimmed);
    };
    let (prefix, suffix) = trimmed.split_at(digit_idx);
    let prefix_trimmed = prefix.trim_end();
    for &(abbr, canonical) in table {
        if prefix_trimmed.eq_ignore_ascii_case(abbr) {
            return if prefix == canonical {
                Cow::Borrowed(trimmed)
            } else {
                Cow::Owned(format!("{canonical}{suffix}"))
            };
        }
    }
    Cow::Borrowed(trimmed)
}

/// Lowers an interface IPv4/IPv6 ACL binding (`in`/`out` for EOS/NX-OS, `ingress`/`egress` for XR).
pub(crate) fn lower_access_group(
    rest: &str,
    line_text: &str,
    iface_name: &str,
    iface: &mut NeutralInterface,
    refs: &mut Vec<StructureRef>,
    is_v6: bool,
    dialect: IosDialect,
) -> bool {
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    if tokens.len() != 2 {
        return false;
    }
    let acl_name = tokens[0];
    let dir = tokens[1];
    let (in_kw, out_kw) = if dialect == IosDialect::CiscoXr {
        ("ingress", "egress")
    } else {
        ("in", "out")
    };
    let (kind, field_label) = if dir == in_kw {
        if is_v6 {
            iface.security_mut().ingress_ipv6_acl = Some(acl_name.to_string());
            (StructureKind::Ipv6Acl, "ingress_ipv6_acl")
        } else {
            iface.security_mut().ingress_ipv4_acl = Some(acl_name.to_string());
            (StructureKind::Ipv4Acl, "ingress_ipv4_acl")
        }
    } else if dir == out_kw {
        if is_v6 {
            iface.security_mut().egress_ipv6_acl = Some(acl_name.to_string());
            (StructureKind::Ipv6Acl, "egress_ipv6_acl")
        } else {
            iface.security_mut().egress_ipv4_acl = Some(acl_name.to_string());
            (StructureKind::Ipv4Acl, "egress_ipv4_acl")
        }
    } else {
        return false;
    };
    push_ref(
        refs,
        kind,
        acl_name,
        format!("interface {iface_name} {field_label}"),
        line_text,
    );
    true
}

/// Lowers a single-line `track <id> ...` object for IOS, EOS, or NX-OS.
pub(crate) fn lower_track_line(text: &str, dialect: IosDialect, model: &mut NeutralConfig) -> bool {
    let Some(rest) = text.strip_prefix("track ") else {
        return false;
    };
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    let Some(id) = tokens.first().and_then(|s| s.parse::<u32>().ok()) else {
        return false;
    };
    let kind = match tokens.get(1..) {
        Some(["interface", iface, "line-protocol"]) => {
            let canonical = match dialect {
                IosDialect::AristaEos => canonicalize_eos_interface_name(iface),
                IosDialect::CiscoNxos => canonicalize_nxos_interface_name(iface),
                _ => canonicalize_interface_name(iface),
            };
            TrackKind::InterfaceLineProtocol {
                interface: canonical,
            }
        }
        Some(["ip", "route", cidr, "reachability"]) => {
            let Ok(prefix) = cidr.parse::<IpPrefix>() else {
                return false;
            };
            TrackKind::IpRouteReachability { prefix, vrf: None }
        }
        Some(["ip", "route", cidr, "reachability", "hmm"])
            if matches!(dialect, IosDialect::CiscoIos | IosDialect::CiscoNxos) =>
        {
            let Ok(prefix) = cidr.parse::<IpPrefix>() else {
                return false;
            };
            TrackKind::IpRouteReachability { prefix, vrf: None }
        }
        Some(["ip", "route", ip_s, mask_s, "reachability"]) if dialect == IosDialect::CiscoIos => {
            let (Ok(ip), Ok(mask)) = (ip_s.parse::<Ipv4Addr>(), mask_s.parse::<Ipv4Addr>()) else {
                return false;
            };
            let Some(len) = mask_to_prefix_len(mask) else {
                return false;
            };
            let Ok(prefix) = Ipv4Prefix::new(ip, len) else {
                return false;
            };
            TrackKind::IpRouteReachability {
                prefix: IpPrefix::V4(prefix.canonical()),
                vrf: None,
            }
        }
        Some(["ip", "sla", sla_s, "reachability"]) => {
            let Ok(sla_id) = sla_s.parse::<u32>() else {
                return false;
            };
            TrackKind::IpSlaReachability {
                sla_id,
                target: None,
            }
        }
        _ => return false,
    };
    model
        .routing
        .track_objects
        .insert(id, TrackObject::new(id, kind));
    true
}

/// Emits single-line `track <id> ...` objects for IOS, EOS, or NX-OS.
pub(crate) fn emit_track_objects(
    tree: &mut Tree,
    tracks: &BTreeMap<u32, TrackObject>,
    dialect: IosDialect,
) -> Result<(), RenderError> {
    let dedup = dialect == IosDialect::CiscoIos;
    for track in tracks.values() {
        let line = match &track.kind {
            TrackKind::InterfaceLineProtocol { interface } => {
                format!("track {} interface {interface} line-protocol", track.id)
            }
            TrackKind::IpRouteReachability { prefix, .. } => match (dialect, prefix) {
                (IosDialect::CiscoIos, IpPrefix::V4(v4)) => {
                    let c = v4.canonical();
                    format!(
                        "track {} ip route {} {} reachability",
                        track.id,
                        c.addr(),
                        c.mask()
                    )
                }
                (_, pfx) => format!("track {} ip route {pfx} reachability", track.id),
            },
            TrackKind::IpSlaReachability { sla_id, .. } => {
                format!("track {} ip sla {sla_id} reachability", track.id)
            }
        };
        add_line(tree, tree.root, &line, dedup)?;
    }
    Ok(())
}

/// Parsed tail of an NX-OS or IOS-XR static route: `(next_hop, ad, tag, track_id)`.
pub(crate) type ParsedRouteTail = (StaticRouteNextHop, Option<u8>, Option<u32>, Option<u32>);

/// Parsed tail of a static route including optional `name <label>` (possibly quoted).
pub(crate) type ParsedRouteTailWithName = (
    StaticRouteNextHop,
    Option<u8>,
    Option<u32>,
    Option<u32>,
    Option<String>,
);

/// Expands top-level `vlan <range>` nodes (e.g. `vlan 10-20,30`) into individual
/// `vlan <id>` nodes in `tree` (copying any leaf children onto each expanded VLAN)
/// so strict rendering round-trips with zero remediation diff.
pub(crate) fn expand_vlan_ranges_in_place(
    tree: &mut Tree,
) -> Result<(), hier_config_ir::LowerError> {
    let top_ids: Vec<NodeId> = tree.arena[tree.root].children.iter().collect();
    for id in top_ids {
        let Some(rest) = tree.arena[id]
            .text
            .trim()
            .strip_prefix("vlan ")
            .map(str::trim)
        else {
            continue;
        };
        if !(rest.contains(',') || rest.contains('-')) {
            continue;
        }
        let Some(ids) = parse_vlan_list(rest) else {
            continue;
        };
        if ids.is_empty() {
            continue;
        }
        let child_texts: Vec<String> = tree.arena[id]
            .children
            .iter()
            .filter(|&cid| tree.arena[cid].children.is_empty())
            .map(|cid| tree.arena[cid].text.to_string())
            .collect();
        if child_texts.len() != tree.arena[id].children.len() {
            continue;
        }
        tree.delete_child(id);
        for vid in ids {
            let vnode = tree.add_child(tree.root, &format!("vlan {vid}"), false, false)?;
            for ctext in &child_texts {
                tree.add_child(vnode, ctext, false, false)?;
            }
        }
    }
    Ok(())
}

/// Parses a `name` argument from `tokens[idx..]` (supporting quoted multi-word names),
/// returning `(name_text, tokens_consumed)`.
pub(crate) fn parse_route_name_tokens(tokens: &[&str]) -> Option<(String, usize)> {
    let first = *tokens.first()?;
    if first.is_empty() {
        return None;
    }
    if first.starts_with('"') {
        if first.len() >= 2 && first.ends_with('"') {
            return Some((first.to_string(), 1));
        }
        let mut parts = vec![first];
        for (offset, tok) in tokens.iter().enumerate().skip(1) {
            parts.push(*tok);
            if tok.ends_with('"') {
                return Some((parts.join(" "), offset + 1));
            }
        }
        return None;
    }
    Some((first.to_string(), 1))
}

/// Parses the next-hop + optional AD / `tag` / `track` / `name` tail of a static route.
pub(crate) fn parse_route_tail_with_name(
    tokens: &[&str],
    dialect: IosDialect,
) -> Option<ParsedRouteTailWithName> {
    if tokens.is_empty() {
        return None;
    }
    let mut idx = 0;
    let first = tokens[idx];
    let next_hop = if first.eq_ignore_ascii_case("null0") {
        idx += 1;
        StaticRouteNextHop::Discard
    } else if let Ok(address) = first.parse::<IpAddr>() {
        idx += 1;
        StaticRouteNextHop::Ip { address }
    } else {
        let iface = if dialect == IosDialect::CiscoXr {
            canonicalize_xr_interface_name(first)
        } else {
            canonicalize_nxos_interface_name(first)
        };
        idx += 1;
        if let Some(next_tok) = tokens.get(idx)
            && let Ok(address) = next_tok.parse::<IpAddr>()
        {
            idx += 1;
            StaticRouteNextHop::InterfaceAndIp {
                interface: iface,
                address,
            }
        } else {
            StaticRouteNextHop::Interface { interface: iface }
        }
    };

    let mut admin_distance = None;
    let mut tag = None;
    let mut track_id = None;
    let mut route_name = None;

    while idx < tokens.len() {
        if tokens[idx] == "tag" && idx + 1 < tokens.len() {
            tag = Some(tokens[idx + 1].parse::<u32>().ok()?);
            idx += 2;
        } else if dialect != IosDialect::CiscoXr && tokens[idx] == "track" && idx + 1 < tokens.len()
        {
            track_id = Some(tokens[idx + 1].parse::<u32>().ok()?);
            idx += 2;
        } else if tokens[idx] == "name" && route_name.is_none() && idx + 1 < tokens.len() {
            let (name, used) = parse_route_name_tokens(&tokens[idx + 1..])?;
            route_name = Some(name);
            idx += 1 + used;
        } else if admin_distance.is_none()
            && let Ok(ad) = tokens[idx].parse::<u8>()
        {
            admin_distance = Some(ad);
            idx += 1;
        } else {
            return None;
        }
    }

    Some((next_hop, admin_distance, tag, track_id, route_name))
}

/// Parses the next-hop + optional AD / `tag` / `track` tail of a static route.
pub(crate) fn parse_route_tail(tokens: &[&str], dialect: IosDialect) -> Option<ParsedRouteTail> {
    let (nh, ad, tag, track, name) = parse_route_tail_with_name(tokens, dialect)?;
    if name.is_some() {
        return None;
    }
    Some((nh, ad, tag, track))
}

/// Formats a static route line for EOS, NX-OS, IOS-XR, or Aruba AOS-CX with optional `name`.
pub(crate) fn format_cidr_static_route_with_name(
    route: &StaticRoute,
    dialect: IosDialect,
    route_name: Option<&str>,
) -> Result<String, RenderError> {
    let mut line = format_cidr_static_route(route, dialect)?;
    if let Some(name) = route_name {
        let _ = write!(line, " name {name}");
    }
    Ok(line)
}

/// Formats a static route line for EOS, NX-OS, IOS-XR, or Aruba AOS-CX.
pub(crate) fn format_cidr_static_route(
    route: &StaticRoute,
    dialect: IosDialect,
) -> Result<String, RenderError> {
    let mut line = if dialect == IosDialect::CiscoXr {
        route.prefix.to_string()
    } else {
        let kw = if route.prefix.is_ipv6() {
            "ipv6 route"
        } else {
            "ip route"
        };
        if dialect == IosDialect::AristaEos && route.vrf != DEFAULT_VRF {
            format!("{kw} vrf {} {}", route.vrf, route.prefix)
        } else {
            format!("{kw} {}", route.prefix)
        }
    };
    match &route.next_hop {
        StaticRouteNextHop::Ip { address } => {
            let _ = write!(line, " {address}");
        }
        StaticRouteNextHop::Interface { interface } => {
            let _ = write!(line, " {interface}");
        }
        StaticRouteNextHop::InterfaceAndIp { interface, address } => {
            let _ = write!(line, " {interface} {address}");
        }
        StaticRouteNextHop::Discard => {
            line.push_str(if dialect == IosDialect::ArubaAoscx {
                " blackhole"
            } else {
                " Null0"
            });
        }
        StaticRouteNextHop::NextVrf { vrf } => {
            let (platform, feature) = match dialect {
                IosDialect::CiscoXr => (Platform::CiscoXr, "static_route.next_vrf".to_string()),
                IosDialect::AristaEos => (
                    Platform::AristaEos,
                    format!("next-vrf static route ({vrf})"),
                ),
                IosDialect::ArubaAoscx => {
                    (Platform::ArubaAoscx, "static_route.next_vrf".to_string())
                }
                _ => (Platform::CiscoNxos, "static_route.next_vrf".to_string()),
            };
            return Err(RenderError::UnsupportedFeature { platform, feature });
        }
    }
    if dialect == IosDialect::ArubaAoscx && route.vrf != DEFAULT_VRF {
        let _ = write!(line, " vrf {}", route.vrf);
    }
    if let Some(ad) = route.admin_distance {
        if dialect == IosDialect::ArubaAoscx {
            let _ = write!(line, " distance {ad}");
        } else {
            let _ = write!(line, " {ad}");
        }
    }
    if let Some(tag) = route.tag {
        let _ = write!(line, " tag {tag}");
    }
    if !matches!(dialect, IosDialect::CiscoXr | IosDialect::ArubaAoscx)
        && let Some(track) = route.track_id
    {
        let _ = write!(line, " track {track}");
    }
    Ok(line)
}

/// Canonicalizes an EOS or NX-OS `ip|ipv6 route ...` line (mask→CIDR, next-hop interface, NX-OS tail reorder).
pub(crate) fn canonicalize_cidr_static_route_line_cow(
    text: &str,
    dialect: IosDialect,
    canon_iface: fn(&str) -> Cow<'_, str>,
    needs_tail_reorder: Option<fn(&[&str]) -> bool>,
    append_tail: Option<fn(&mut String, &ParsedRouteTail)>,
) -> Cow<'_, str> {
    let tokens: Vec<&str> = text.split_whitespace().collect();
    if tokens.len() < 4 {
        return Cow::Borrowed(text);
    }
    let is_v6 = tokens[0] == "ipv6";
    let mut idx = 2;
    if dialect == IosDialect::AristaEos && tokens.get(idx) == Some(&"vrf") && idx + 1 < tokens.len()
    {
        idx += 2;
    }
    let needs_mask_conv = !is_v6
        && idx + 1 < tokens.len()
        && tokens[idx].parse::<Ipv4Addr>().is_ok()
        && tokens[idx + 1]
            .parse::<Ipv4Addr>()
            .ok()
            .and_then(mask_to_prefix_len)
            .is_some();
    let nh_idx = if needs_mask_conv { idx + 2 } else { idx + 1 };
    let needs_nh_conv = nh_idx < tokens.len()
        && tokens[nh_idx].parse::<IpAddr>().is_err()
        && matches!(canon_iface(tokens[nh_idx]), Cow::Owned(_));
    let tail_reorder =
        needs_tail_reorder.is_some_and(|f| f(tokens.get(nh_idx + 1..).unwrap_or(&[])));

    if !needs_mask_conv
        && !needs_nh_conv
        && !tail_reorder
        && !text.contains("  ")
        && !text.contains('\t')
    {
        return Cow::Borrowed(text);
    }

    let mut out = String::with_capacity(text.len());
    let _ = write!(out, "{} {}", tokens[0], tokens[1]);
    let mut cur = 2;
    if dialect == IosDialect::AristaEos && tokens.get(cur) == Some(&"vrf") && cur + 1 < tokens.len()
    {
        let _ = write!(out, " vrf {}", tokens[cur + 1]);
        cur += 2;
    }
    if !is_v6
        && cur + 1 < tokens.len()
        && let (Ok(net), Ok(mask)) = (
            tokens[cur].parse::<Ipv4Addr>(),
            tokens[cur + 1].parse::<Ipv4Addr>(),
        )
        && let Some(prefix_len) = mask_to_prefix_len(mask)
    {
        let _ = write!(out, " {net}/{prefix_len}");
        cur += 2;
    } else if cur < tokens.len() {
        let _ = write!(out, " {}", tokens[cur]);
        cur += 1;
    }
    if let Some(append) = append_tail
        && let Some(parsed) = parse_route_tail(&tokens[nh_idx..], dialect)
    {
        append(&mut out, &parsed);
        return Cow::Owned(out);
    }
    if cur < tokens.len() {
        let nh = tokens[cur];
        out.push(' ');
        if nh.parse::<IpAddr>().is_ok() {
            out.push_str(nh);
        } else {
            out.push_str(&canon_iface(nh));
        }
        cur += 1;
    }
    for extra in &tokens[cur..] {
        out.push(' ');
        out.push_str(extra);
    }
    Cow::Owned(out)
}

// ---------------------------------------------------------------------------
// Shared IS-IS interface & OSPF lowering / emission (IOS / EOS)
// ---------------------------------------------------------------------------

/// Lowers interface-level IS-IS commands for Cisco IOS or Arista EOS.
#[allow(clippy::cognitive_complexity)]
pub(crate) fn lower_interface_isis(
    text: &str,
    iface: &mut NeutralInterface,
    dialect: IosDialect,
) -> bool {
    fn isis(i: &mut NeutralInterface) -> &mut IsisInterfaceConfig {
        i.protocols_mut()
            .isis
            .get_or_insert_with(IsisInterfaceConfig::default)
    }
    if dialect == IosDialect::CiscoIos {
        if text == "ip router isis" || text == "ipv6 router isis" {
            isis(iface);
            return true;
        }
        if let Some(tag) = text
            .strip_prefix("ip router isis ")
            .or_else(|| text.strip_prefix("ipv6 router isis "))
            .map(str::trim)
            && !tag.is_empty()
            && !tag.contains(char::is_whitespace)
        {
            isis(iface).process_tag = Some(tag.to_string());
            return true;
        }
    } else if let Some(tag) = text.strip_prefix("isis enable ").map(str::trim)
        && !tag.is_empty()
        && !tag.contains(char::is_whitespace)
    {
        isis(iface).process_tag = Some(tag.to_string());
        return true;
    }
    if let Some(lvl_s) = text.strip_prefix("isis circuit-type ")
        && let Some(level) = parse_isis_level(lvl_s.trim())
    {
        isis(iface).level = Some(level);
        return true;
    }
    if let Some(rest) = text.strip_prefix("isis metric ") {
        let tokens: Vec<&str> = rest.split_whitespace().collect();
        match tokens.as_slice() {
            [m_s] if m_s.parse::<u32>().is_ok() => {
                let m = m_s.parse::<u32>().ok();
                let cfg = isis(iface);
                cfg.metric_l1 = m;
                cfg.metric_l2 = m;
                return true;
            }
            [m_s, "level-1"] if m_s.parse::<u32>().is_ok() => {
                isis(iface).metric_l1 = m_s.parse::<u32>().ok();
                return true;
            }
            [m_s, "level-2"] if m_s.parse::<u32>().is_ok() => {
                isis(iface).metric_l2 = m_s.parse::<u32>().ok();
                return true;
            }
            _ => {}
        }
    }
    match text {
        "isis network point-to-point" => {
            isis(iface).network_type = Some(IsisNetworkType::PointToPoint);
            return true;
        }
        "isis network broadcast" => {
            isis(iface).network_type = Some(IsisNetworkType::Broadcast);
            return true;
        }
        "isis passive" => {
            isis(iface).passive = true;
            return true;
        }
        _ => {}
    }
    if dialect == IosDialect::CiscoIos {
        if let Some(key) = text
            .strip_prefix("isis password ")
            .or_else(|| text.strip_prefix("isis authentication key-chain "))
            .map(str::trim)
            && !key.is_empty()
        {
            isis(iface).authentication_key = Some(SecretValue::new(key));
            return true;
        }
    } else if let Some(rest) = text.strip_prefix("isis authentication key ") {
        let tokens: Vec<&str> = rest.split_whitespace().collect();
        if let [key] | ["0" | "7", key] = tokens.as_slice() {
            isis(iface).authentication_key = Some(SecretValue::new(*key));
            return true;
        }
    }
    false
}

/// Emits interface-level IS-IS commands for Cisco IOS or Arista EOS.
pub(crate) fn emit_interface_isis(
    tree: &mut Tree,
    parent: NodeId,
    iface: &NeutralInterface,
    dialect: IosDialect,
) -> Result<(), RenderError> {
    let Some(cfg) = iface.isis() else {
        return Ok(());
    };
    let is_ios = dialect == IosDialect::CiscoIos;
    let mut e = Emitter::new(tree, is_ios);
    let enable_line = if is_ios {
        let pfx = if iface.ipv4_addresses().is_empty() && !iface.ipv6_addresses().is_empty() {
            "ipv6 router isis"
        } else {
            "ip router isis"
        };
        match cfg.process_tag.as_deref() {
            Some(tag) if !tag.is_empty() && tag != DEFAULT_VRF => format!("{pfx} {tag}"),
            _ => pfx.to_string(),
        }
    } else {
        let tag = cfg
            .process_tag
            .as_deref()
            .filter(|t| !t.is_empty())
            .unwrap_or(DEFAULT_VRF);
        format!("isis enable {tag}")
    };
    e.line(parent, &enable_line)?;
    e.opt_fmt(parent, cfg.level, |l| {
        format!("isis circuit-type {}", format_isis_level(l, is_ios))
    })?;
    match (cfg.metric_l1, cfg.metric_l2) {
        (Some(m1), Some(m2)) if m1 == m2 => {
            e.line(parent, &format!("isis metric {m1}"))?;
        }
        (m1, m2) => {
            e.opt_fmt(parent, m1, |m| format!("isis metric {m} level-1"))?;
            e.opt_fmt(parent, m2, |m| format!("isis metric {m} level-2"))?;
        }
    }
    e.opt_fmt(parent, cfg.network_type, |nt| match nt {
        IsisNetworkType::PointToPoint => "isis network point-to-point".to_string(),
        IsisNetworkType::Broadcast => "isis network broadcast".to_string(),
    })?;
    e.flag(parent, cfg.passive, "isis passive")?;
    e.opt_fmt(parent, cfg.authentication_key.as_ref(), |key| {
        if is_ios {
            format!("isis password {}", key.reveal())
        } else {
            format!("isis authentication key {}", key.reveal())
        }
    })
}

/// Lowers a child line of `router ospf` for Cisco IOS or Arista EOS.
pub(crate) fn lower_ospf_child(child: &str, proc: &mut OspfProcess, dialect: IosDialect) -> bool {
    let canon_iface = |raw: &str| match dialect {
        IosDialect::AristaEos => canonicalize_eos_interface_name(raw),
        _ => canonicalize_interface_name(raw),
    };
    if let Some(rid) = strip_parse::<Ipv4Addr>(child, "router-id ") {
        proc.router_id = Some(rid);
        return true;
    }
    if child == "passive-interface default" {
        proc.passive_interface_default = true;
        return true;
    }
    if let Some(iface) = child.strip_prefix("passive-interface ") {
        let name = canon_iface(iface.trim());
        if !name.is_empty() {
            proc.passive_interfaces.insert(name);
            return true;
        }
    }
    if let Some(iface) = child.strip_prefix("no passive-interface ") {
        let name = canon_iface(iface.trim());
        if !name.is_empty() {
            proc.active_interfaces.insert(name);
            return true;
        }
    }
    if let Some(rest) = child.strip_prefix("network ") {
        let tokens: Vec<&str> = rest.split_whitespace().collect();
        let parsed = match tokens.as_slice() {
            [cidr, "area", area_s] => cidr.parse::<Ipv4Prefix>().ok().zip(parse_ospf_area(area_s)),
            [ip_s, wc_s, "area", area_s] => (|| {
                let (ip, wc, area) = (
                    ip_s.parse::<Ipv4Addr>().ok()?,
                    wc_s.parse::<Ipv4Addr>().ok()?,
                    parse_ospf_area(area_s)?,
                );
                let len = wildcard_to_prefix_len(wc)?;
                Some((Ipv4Prefix::new(ip, len).ok()?, area))
            })(),
            _ => None,
        };
        if let Some((prefix, area)) = parsed {
            proc.networks.push(OspfNetwork {
                prefix: prefix.canonical(),
                area,
            });
            proc.areas.entry(area).or_insert(OspfArea {
                id: area,
                stub: false,
                nssa: false,
            });
            return true;
        }
    }
    if let Some(rest) = child.strip_prefix("area ") {
        let tokens: Vec<&str> = rest.split_whitespace().collect();
        if let [area_s, kind @ ("stub" | "nssa")] = tokens.as_slice()
            && let Some(area) = parse_ospf_area(area_s)
        {
            let entry = proc.areas.entry(area).or_insert(OspfArea {
                id: area,
                stub: false,
                nssa: false,
            });
            if *kind == "stub" {
                entry.stub = true;
            } else {
                entry.nssa = true;
            }
            return true;
        }
    }
    if child == "redistribute connected"
        || (dialect == IosDialect::CiscoIos && child == "redistribute connected subnets")
    {
        proc.redistribute_connected = true;
        return true;
    }
    if child == "redistribute static"
        || (dialect == IosDialect::CiscoIos && child == "redistribute static subnets")
    {
        proc.redistribute_static = true;
        return true;
    }
    false
}

/// Attaches pending interface-level OSPF areas and costs to their matching OSPF process.
pub(crate) fn attach_pending_iface_ospf(
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
    costs: Vec<(String, u32, NodeId)>,
    areas: Vec<(String, Option<String>, u32, NodeId)>,
) {
    for (iface_name, proc_id_opt, area, node_id) in areas {
        let found = if let Some(proc_id) = proc_id_opt {
            model
                .routing
                .ospf_processes
                .iter_mut()
                .find(|p| p.process_id == proc_id)
        } else {
            let iface_vrf = model
                .interfaces
                .get(&iface_name)
                .and_then(|i| i.vrf())
                .unwrap_or(DEFAULT_VRF);
            model
                .routing
                .ospf_processes
                .iter_mut()
                .find(|p| p.vrf == iface_vrf)
        };
        if let Some(ospf) = found {
            ospf.interface_areas.insert(iface_name, area);
            ospf.areas.entry(area).or_insert(OspfArea {
                id: area,
                stub: false,
                nssa: false,
            });
            consumed.mark(node_id);
        }
    }
    for (iface_name, cost, node_id) in costs {
        let iface_vrf = model
            .interfaces
            .get(&iface_name)
            .and_then(|i| i.vrf())
            .unwrap_or(DEFAULT_VRF);
        if let Some(ospf) = model
            .routing
            .ospf_processes
            .iter_mut()
            .find(|p| p.vrf == iface_vrf)
        {
            ospf.interface_costs.insert(iface_name, cost);
            consumed.mark(node_id);
        }
    }
}

// ---------------------------------------------------------------------------
// Shared EOS / NX-OS interface L2, L3, ACL emission & EVPN reconciliation
// ---------------------------------------------------------------------------

/// Parses `encapsulation dot1q <vlan-id>` and returns `<vlan-id>` in `1..=4094`.
pub(crate) fn parse_dot1q_encap(text: &str) -> Option<u16> {
    let tokens: Vec<&str> = text.split_whitespace().collect();
    if tokens.len() == 3
        && tokens[0].eq_ignore_ascii_case("encapsulation")
        && tokens[1].eq_ignore_ascii_case("dot1q")
    {
        let vlan = tokens[2].parse::<u16>().ok()?;
        if (1..=4094).contains(&vlan) {
            return Some(vlan);
        }
    }
    None
}

/// Shared block-style BGP neighbor/peer-group AF leaf matcher for NX-OS and IOS-XR.
macro_rules! lower_block_bgp_peer_af_common {
    ($peer:expr, $toks:expr) => {
        match $toks {
            ["next-hop-self"] => {
                $peer.next_hop_self = true;
                Some(true)
            }
            ["route-reflector-client"] => {
                $peer.route_reflector_client = true;
                Some(true)
            }
            ["soft-reconfiguration", "inbound"] => {
                $peer.soft_reconfiguration_inbound = true;
                Some(true)
            }
            ["soft-reconfiguration", "inbound", "always"] => {
                $peer.soft_reconfiguration_inbound = true;
                $peer.soft_reconfiguration_inbound_always = true;
                Some(true)
            }
            ["default-originate"] => {
                $peer.default_originate = true;
                Some(true)
            }
            ["allowas-in"] => {
                $peer.allowas_in = Some(3);
                Some(true)
            }
            ["allowas-in", c_s] => Some(c_s.parse::<u8>().is_ok_and(|c| {
                $peer.allowas_in = Some(c);
                true
            })),
            ["as-override"] => {
                $peer.as_override = true;
                Some(true)
            }
            ["maximum-prefix", rest @ ..] => Some(
                $crate::platforms::ios_family::parse_bgp_maximum_prefix(rest).is_some_and(|mp| {
                    $peer.maximum_prefix = Some(mp);
                    true
                }),
            ),
            ["extended-nexthop-encoding" | "extended-nexthop"]
            | ["capability", "extended-nexthop"] => {
                $peer.extended_nexthop = true;
                Some(true)
            }
            ["weight", w_s] => Some(w_s.parse::<u32>().is_ok_and(|w| {
                $peer.weight = Some(w);
                true
            })),
            _ => None,
        }
    };
}
pub(crate) use lower_block_bgp_peer_af_common;

/// Parses `channel-group <id> mode ...` and returns `<id>`.
pub(crate) fn parse_channel_group(text: &str) -> Option<u32> {
    let rest = text.strip_prefix("channel-group ")?;
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    if tokens.len() == 1 || (tokens.len() >= 3 && tokens[1] == "mode") {
        tokens[0].parse::<u32>().ok()
    } else {
        None
    }
}

/// Lowers interface L2 switchport, LAG, PBR, and ACL binding lines for IOS, EOS, or NX-OS.
pub(crate) fn lower_interface_l2_and_acl_leaf(
    text: &str,
    iface_name: &str,
    iface: &mut NeutralInterface,
    refs: &mut Vec<StructureRef>,
    dialect: IosDialect,
) -> bool {
    let is_ios = dialect == IosDialect::CiscoIos;
    match text {
        "no switchport" => {
            iface.l2_mut().mode = Some(SwitchportMode::Routed);
            return true;
        }
        "switchport mode access" => {
            iface.l2_mut().mode = Some(SwitchportMode::Access);
            return true;
        }
        "switchport mode trunk" => {
            iface.l2_mut().mode = Some(SwitchportMode::Trunk);
            return true;
        }
        "switchport mode dot1q-tunnel" => {
            iface.l2_mut().mode = Some(SwitchportMode::Dot1qTunnel);
            return true;
        }
        _ => {}
    }
    for (pfx, is_access, ctx) in [
        ("switchport access vlan ", true, "access_vlan"),
        ("switchport trunk native vlan ", false, "native_vlan"),
    ] {
        if let Some(rest) = text.strip_prefix(pfx) {
            if let Ok(vid) = rest.trim().parse::<u16>()
                && (!is_ios || (1..=4094).contains(&vid))
            {
                if is_access {
                    iface.l2_mut().access_vlan = Some(vid);
                } else {
                    iface.l2_mut().native_vlan = Some(vid);
                }
                push_ref(
                    refs,
                    StructureKind::Vlan,
                    vid.to_string(),
                    format!("interface {iface_name} {ctx}"),
                    text,
                );
                return true;
            }
            return false;
        }
    }
    if let Some(rest) = text.strip_prefix("switchport trunk allowed vlan ") {
        let raw_list = rest.strip_prefix("add ").unwrap_or(rest).trim();
        if let Some(vlans) = parse_vlan_list(raw_list) {
            for vid in vlans {
                iface.l2_mut().allowed_vlans.insert(vid);
                if !is_ios {
                    push_ref(
                        refs,
                        StructureKind::Vlan,
                        vid.to_string(),
                        format!("interface {iface_name} allowed_vlans"),
                        text,
                    );
                }
            }
            return true;
        }
        return false;
    }
    if let Some(group_id) = parse_channel_group(text) {
        let bundle_prefix = match dialect {
            IosDialect::CiscoIos => "Port-channel",
            IosDialect::AristaEos => "Port-Channel",
            _ => "port-channel",
        };
        let bundle_name = format!("{bundle_prefix}{group_id}");
        iface.set_bundle_id(bundle_name.clone());
        push_ref(
            refs,
            StructureKind::Interface,
            bundle_name,
            format!("interface {iface_name} bundle_id"),
            text,
        );
        return true;
    }
    if matches!(dialect, IosDialect::AristaEos | IosDialect::CiscoIos)
        && lower_interface_pbr_leaf(text, iface, refs)
    {
        return true;
    }
    if let Some(rest) = text.strip_prefix("ip access-group ") {
        return lower_access_group(rest, text, iface_name, iface, refs, false, dialect);
    }
    let v6_rest = match dialect {
        IosDialect::CiscoIos => text.strip_prefix("ipv6 traffic-filter "),
        IosDialect::CiscoNxos => text
            .strip_prefix("ipv6 traffic-filter ")
            .or_else(|| text.strip_prefix("ipv6 access-group ")),
        _ => text.strip_prefix("ipv6 access-group "),
    };
    v6_rest
        .is_some_and(|rest| lower_access_group(rest, text, iface_name, iface, refs, true, dialect))
}

/// Lowers interface L3 (description, shutdown, VRF, MTU, IPv4/IPv6 addresses, uRPF) for EOS or NX-OS.
#[allow(clippy::cognitive_complexity)]
/// Lowers common `router isis` child lines (`net`, `is-type`, `vrf`, `passive-interface`)
/// shared between Cisco IOS and Arista EOS.
pub(crate) fn lower_isis_child_common(
    child: &str,
    dialect: IosDialect,
    proc: &mut hier_config_ir::IsisProcess,
    _model: &mut NeutralConfig,
) -> bool {
    let canon_iface = |raw: &str| match dialect {
        IosDialect::AristaEos => canonicalize_eos_interface_name(raw),
        _ => canonicalize_interface_name(raw),
    };
    if let Some(net) = child
        .strip_prefix("net ")
        .and_then(|s| hier_config_ir::IsisNetAddress::parse(s.trim()))
    {
        proc.net_address = Some(net);
        return true;
    }
    if let Some(level) = child
        .strip_prefix("is-type ")
        .and_then(|s| parse_isis_level(s.trim()))
    {
        proc.level = level;
        return true;
    }
    if let Some(vrf_name) = child.strip_prefix("vrf ").map(str::trim)
        && !vrf_name.is_empty()
        && !vrf_name.contains(char::is_whitespace)
    {
        push_ref(
            &mut Vec::new(),
            StructureKind::Vrf,
            vrf_name,
            format!("router isis {} vrf", proc.tag),
            child,
        );
        proc.vrf = vrf_name.to_string();
        return true;
    }
    if child == "passive-interface default" {
        proc.passive_interface_default = true;
        return true;
    }
    if let Some(iface) = child.strip_prefix("passive-interface ") {
        let name = canon_iface(iface.trim());
        if !name.is_empty() {
            proc.passive_interfaces.insert(name);
            return true;
        }
    }
    if let Some(iface) = child.strip_prefix("no passive-interface ") {
        let name = canon_iface(iface.trim());
        if !name.is_empty() {
            proc.active_interfaces.insert(name);
            return true;
        }
    }
    false
}

#[allow(clippy::too_many_lines)]
pub(crate) fn lower_interface_l3_leaf(
    text: &str,
    iface_name: &str,
    iface: &mut NeutralInterface,
    refs: &mut Vec<StructureRef>,
    dialect: IosDialect,
) -> bool {
    if let Some(desc) = text.strip_prefix("description ") {
        iface.set_description(desc.trim().to_string());
        return true;
    }
    match text {
        "no snmp trap link-status" => {
            iface.protocols_mut().snmp_trap_link_status = Some(false);
            return true;
        }
        "snmp trap link-status" => {
            iface.protocols_mut().snmp_trap_link_status = Some(true);
            return true;
        }
        "shutdown" => {
            iface.enabled = Some(false);
            return true;
        }
        "no shutdown" => {
            iface.enabled = None;
            return true;
        }
        _ => {}
    }
    if lower_ios_urpf_line(text, iface) {
        return true;
    }
    let vrf_rest = if dialect == IosDialect::CiscoNxos {
        text.strip_prefix("vrf member ")
    } else {
        text.strip_prefix("vrf forwarding ")
            .or_else(|| text.strip_prefix("vrf "))
    };
    if let Some(vrf_name) = vrf_rest.map(str::trim) {
        if !vrf_name.is_empty() && !vrf_name.contains(char::is_whitespace) {
            iface.l3_mut().vrf = Some(vrf_name.to_string());
            push_ref(
                refs,
                StructureKind::Vrf,
                vrf_name,
                format!("interface {iface_name} vrf"),
                text,
            );
            return true;
        }
        return false;
    }
    if let Some(mtu) = strip_parse::<u32>(text, "mtu ") {
        iface.mtu = Some(mtu);
        return true;
    }
    if let Some(rest) = text.strip_prefix("ip address ") {
        if dialect == IosDialect::AristaEos
            && let Some(donor) = rest.strip_prefix("unnumbered ").map(str::trim)
            && !donor.is_empty()
        {
            iface.l3_mut().unnumbered_donor = Some(canonicalize_eos_interface_name(donor));
            return true;
        }
        let effective = if dialect == IosDialect::AristaEos {
            rest.strip_prefix("virtual ").unwrap_or(rest).trim()
        } else {
            rest
        };
        let tokens: Vec<&str> = effective.split_whitespace().collect();
        let parsed = match tokens.as_slice() {
            [cidr] | [cidr, "secondary"] => cidr.parse::<Ipv4Prefix>().ok(),
            [ip_s, mask_s] | [ip_s, mask_s, "secondary"] if dialect == IosDialect::AristaEos => {
                let (ip, mask) = (
                    ip_s.parse::<Ipv4Addr>().ok(),
                    mask_s.parse::<Ipv4Addr>().ok(),
                );
                ip.zip(mask).and_then(|(i, m)| {
                    mask_to_prefix_len(m).and_then(|l| Ipv4Prefix::new(i, l).ok())
                })
            }
            _ => None,
        };
        if let Some(prefix) = parsed {
            iface.l3_mut().ipv4_addresses.push(prefix);
            return true;
        }
        return false;
    }
    if dialect == IosDialect::AristaEos {
        if let Some(donor) = text.strip_prefix("ip unnumbered ").map(str::trim)
            && !donor.is_empty()
        {
            iface.l3_mut().unnumbered_donor = Some(canonicalize_eos_interface_name(donor));
            return true;
        }
        if text == "ipv6 enable" {
            iface.l3_mut().ipv4_forwarding_enabled = true;
            return true;
        }
        if let Some(tok) = text
            .strip_prefix("ip virtual-router address ")
            .map(str::trim)
        {
            let prefix = tok.parse::<Ipv4Prefix>().ok().or_else(|| {
                let ip = tok.parse::<Ipv4Addr>().ok()?;
                let len = iface
                    .ipv4_addresses()
                    .first()
                    .map_or(32, |p| p.prefix_len());
                Ipv4Prefix::new(ip, len).ok()
            });
            if let Some(p) = prefix {
                iface.l3_mut().ipv4_addresses.push(p);
                return true;
            }
            return false;
        }
    } else if text == "ip forward" {
        iface.l3_mut().ipv4_forwarding_enabled = true;
        return true;
    }
    if let Some(rest) = text.strip_prefix("ipv6 address ") {
        let effective = if dialect == IosDialect::AristaEos {
            rest.strip_prefix("virtual ").unwrap_or(rest).trim()
        } else {
            rest
        };
        if let Ok(prefix) = effective.trim().parse::<Ipv6Prefix>() {
            iface.l3_mut().ipv6_addresses.push(prefix);
            return true;
        }
    }
    false
}

/// Emits interface switchport L2 properties and `channel-group` membership across IOS, EOS, and NX-OS.
pub(crate) fn emit_interface_switchport_and_bundle(
    tree: &mut Tree,
    parent: NodeId,
    iface: &NeutralInterface,
    is_subinterface: bool,
    dialect: IosDialect,
) -> Result<(), RenderError> {
    let dedup = dialect == IosDialect::CiscoIos;
    let mut e = Emitter::new(tree, dedup);
    if let Some(mode) = iface.switchport_mode() {
        e.line(
            parent,
            match mode {
                SwitchportMode::Access => "switchport mode access",
                SwitchportMode::Trunk => "switchport mode trunk",
                SwitchportMode::Routed => "no switchport",
                SwitchportMode::Dot1qTunnel => "switchport mode dot1q-tunnel",
            },
        )?;
    }
    e.opt(parent, iface.access_vlan(), "switchport access vlan")?;
    if !is_subinterface {
        e.opt(parent, iface.native_vlan(), "switchport trunk native vlan")?;
    }
    e.opt_fmt(parent, iface.allowed_vlans(), |allowed| {
        format!(
            "switchport trunk allowed vlan {}",
            format_vlan_ranges(&allowed.to_btree_set())
        )
    })?;
    if let Some(bundle) = iface.bundle_id() {
        let group_num = if dedup {
            Some(
                bundle
                    .find(|c: char| c.is_ascii_digit())
                    .map_or(bundle, |idx| &bundle[idx..]),
            )
        } else {
            let idx = bundle
                .rfind(|c: char| !c.is_ascii_digit())
                .map_or(0, |i| i + 1);
            let digits = &bundle[idx..];
            (!digits.is_empty()).then_some(digits)
        };
        e.opt_fmt(parent, group_num, |num| {
            format!("channel-group {num} mode active")
        })?;
    }
    Ok(())
}

/// Emits interface L3 addresses, ACLs, PBR, uRPF, SNMP link-status, and shutdown for EOS or NX-OS.
pub(crate) fn emit_interface_l3_and_acls(
    tree: &mut Tree,
    parent: NodeId,
    iface: &NeutralInterface,
    dialect: IosDialect,
) -> Result<(), RenderError> {
    let mut e = Emitter::new(tree, false);
    for (idx, addr) in iface.ipv4_addresses().iter().enumerate() {
        let suffix = if idx == 0 { "" } else { " secondary" };
        e.line(parent, &format!("ip address {addr}{suffix}"))?;
    }
    for addr in iface.ipv6_addresses() {
        e.line(parent, &format!("ipv6 address {addr}"))?;
    }
    e.flag(
        parent,
        dialect == IosDialect::CiscoNxos && iface.ipv4_forwarding_enabled(),
        "ip forward",
    )?;
    e.opt_fmt(parent, iface.ingress_ipv4_acl(), |a| {
        format!("ip access-group {a} in")
    })?;
    e.opt_fmt(parent, iface.egress_ipv4_acl(), |a| {
        format!("ip access-group {a} out")
    })?;
    let v6_kw = if dialect == IosDialect::CiscoNxos {
        "ipv6 traffic-filter"
    } else {
        "ipv6 access-group"
    };
    e.opt_fmt(parent, iface.ingress_ipv6_acl(), |a| {
        format!("{v6_kw} {a} in")
    })?;
    if dialect == IosDialect::CiscoNxos {
        e.opt_str(parent, iface.pbr_policy(), "ip policy route-map")?;
    }
    e.opt_fmt(parent, iface.egress_ipv6_acl(), |a| {
        format!("{v6_kw} {a} out")
    })?;
    if dialect == IosDialect::AristaEos {
        e.opt_str(parent, iface.pbr_policy(), "ip policy route-map")?;
    }
    emit_ios_urpf_line(e.tree, parent, iface, false)?;
    if let Some(enabled) = iface.snmp_trap_link_status() {
        e.line(
            parent,
            if enabled {
                "snmp trap link-status"
            } else {
                "no snmp trap link-status"
            },
        )?;
    }
    e.flag(parent, !iface.is_enabled(), "shutdown")
}

/// Reconciles EVPN L3 VNI route-distinguisher and route-targets with VRF definitions for EOS or NX-OS.
pub(crate) fn reconcile_evpn_vxlan(model: &mut NeutralConfig, dialect: IosDialect) {
    let Some(overlays) = model.overlays.as_deref_mut() else {
        return;
    };
    for cfg in overlays.vxlan_vnis.values_mut() {
        if let Some(src) = cfg.source_interface.as_deref() {
            cfg.source_interface = Some(if dialect == IosDialect::AristaEos {
                canonicalize_eos_interface_name(src)
            } else {
                canonicalize_nxos_interface_name(src)
            });
        }
        if cfg.is_l3
            && let Some(vrf_name) = cfg.vrf.as_deref()
            && let Some(vrf) = model.vrfs.get(vrf_name)
        {
            if cfg.route_distinguisher.is_none() {
                cfg.route_distinguisher.clone_from(&vrf.route_distinguisher);
            }
            cfg.import_rts
                .extend(vrf.import_route_targets.iter().cloned());
            cfg.export_rts
                .extend(vrf.export_route_targets.iter().cloned());
        }
    }
}

// ---------------------------------------------------------------------------
// Shared BGP process child lowering (IOS / EOS)
// ---------------------------------------------------------------------------

/// Hook for dialect-specific `neighbor ...` or `redistribute ...` child lines.
pub(crate) type BgpSubLineHook = fn(&str, &str, &mut BgpProcess, &mut Vec<StructureRef>) -> bool;

/// Parses space-separated confederation peer ASNs (including `a-b` ranges) into `out`.
pub(crate) fn parse_confederation_peers(peers_s: &str, out: &mut Vec<u32>) -> bool {
    let mut asns = Vec::new();
    for tok in peers_s.split_whitespace() {
        if let Some((a_s, b_s)) = tok.split_once('-')
            && let (Ok(a), Ok(b)) = (a_s.parse::<u32>(), b_s.parse::<u32>())
            && a <= b
            && b.saturating_sub(a) <= 4096
        {
            asns.extend(a..=b);
        } else if let Ok(asn) = tok.parse::<u32>() {
            asns.push(asn);
        } else {
            return false;
        }
    }
    if asns.is_empty() {
        return false;
    }
    for asn in asns {
        if !out.contains(&asn) {
            out.push(asn);
        }
    }
    true
}

/// Lowers a child line of `router bgp` (or its IPv4 unicast AF / VRF) for IOS or EOS.
#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
pub(crate) fn lower_bgp_child(
    child: &str,
    dialect: IosDialect,
    proc: &mut BgpProcess,
    refs: &mut Vec<StructureRef>,
    neighbor_hook: BgpSubLineHook,
    redistribute_hook: Option<BgpSubLineHook>,
) -> bool {
    if let Some(rid) = strip_parse::<Ipv4Addr>(child, "bgp router-id ")
        .or_else(|| strip_parse::<Ipv4Addr>(child, "router-id "))
    {
        proc.router_id = Some(rid);
        return true;
    }
    if let Some(cid) = strip_parse::<u32>(child, "bgp confederation identifier ") {
        proc.confederation_id = Some(cid);
        return true;
    }
    if let Some(peers_s) = child.strip_prefix("bgp confederation peers ")
        && parse_confederation_peers(peers_s, &mut proc.confederation_peers)
    {
        return true;
    }
    if let Some(rest) = child.strip_prefix("bgp listen range ") {
        let tokens: Vec<&str> = rest.split_whitespace().collect();
        let parsed = match tokens.as_slice() {
            [pfx, "peer-group", pg, tail @ ..] => Some((*pfx, *pg, tail, true)),
            [pfx, "peer", "group", pg, tail @ ..] if dialect == IosDialect::AristaEos => {
                Some((*pfx, *pg, tail, false))
            }
            _ => None,
        };
        if let Some((prefix_s, pg_name, tail, strict_ios_tail)) = parsed
            && let Ok(listen_range) = prefix_s.parse::<IpPrefix>()
        {
            if let ["remote-as", asn_s, ..] = tail
                && let Ok(asn) = asn_s.parse::<u32>()
            {
                proc.peer_groups
                    .entry(pg_name.to_string())
                    .or_insert_with(|| BgpPeerGroup::new(pg_name))
                    .remote_as = Some(asn);
            } else if strict_ios_tail && dialect == IosDialect::CiscoIos && !tail.is_empty() {
                return false;
            }
            proc.dynamic_peer_ranges.push(BgpDynamicPeerRange {
                listen_range,
                peer_group: pg_name.to_string(),
            });
            return true;
        }
    }
    let (negated, base) = child
        .strip_prefix("no ")
        .map_or((false, child), |b| (true, b));
    let bool_val = !negated;
    match base {
        "bgp bestpath as-path multipath-relax" => {
            proc.multipath_relax = bool_val;
            return true;
        }
        "bgp bestpath med missing-as-worst" => {
            proc.bestpath_med_missing_as_worst = bool_val;
            return true;
        }
        "bgp deterministic-med" => {
            proc.deterministic_med = bool_val;
            return true;
        }
        "bgp always-compare-med" => {
            proc.always_compare_med = bool_val;
            return true;
        }
        "auto-summary" if dialect == IosDialect::CiscoIos => {
            proc.auto_summary = bool_val;
            return true;
        }
        "bgp redistribute-internal" if dialect == IosDialect::CiscoIos => {
            proc.redistribute_internal = bool_val;
            return true;
        }
        "update wait-for-convergence" if dialect == IosDialect::AristaEos => {
            proc.update_wait_for_convergence = bool_val;
            return true;
        }
        "update wait-install" if dialect == IosDialect::AristaEos => {
            proc.update_wait_install = bool_val;
            return true;
        }
        _ => {}
    }
    if dialect == IosDialect::CiscoIos {
        if let Some(rest) = child.strip_prefix("bgp inject-map ") {
            let tokens: Vec<&str> = rest.split_whitespace().collect();
            if let [inject_map, "exist-map", exist_map]
            | [inject_map, "exist-map", exist_map, "copy-attributes"] = tokens.as_slice()
            {
                proc.conditional_injections.push(BgpConditionalInjection {
                    inject_map: (*inject_map).to_string(),
                    exist_map: (*exist_map).to_string(),
                    copy_attributes: tokens.len() == 4,
                });
                let local_as = proc.local_as;
                push_ref(
                    refs,
                    StructureKind::RoutePolicy,
                    *inject_map,
                    format!("router bgp {local_as} bgp inject-map"),
                    child,
                );
                push_ref(
                    refs,
                    StructureKind::RoutePolicy,
                    *exist_map,
                    format!("router bgp {local_as} bgp inject-map exist-map"),
                    child,
                );
                return true;
            }
        }
        if let Some(limit) = strip_parse::<u32>(child, "bgp maxas-limit ") {
            proc.maxas_limit = Some(limit);
            return true;
        }
    }
    if let Some(lp) = strip_parse::<u32>(child, "bgp default local-preference ") {
        proc.default_local_preference = Some(lp);
        return true;
    }
    if let Some(rest) = child.strip_prefix("distance bgp ") {
        let tokens: Vec<&str> = rest.split_whitespace().collect();
        if let [e_s, i_s, l_s] = tokens.as_slice()
            && let (Ok(e), Ok(i), Ok(l)) = (e_s.parse(), i_s.parse(), l_s.parse())
        {
            proc.distance_ebgp = Some(e);
            proc.distance_ibgp = Some(i);
            proc.distance_local = Some(l);
            return true;
        }
    }
    if let Some(rest) = child.strip_prefix("neighbor ") {
        return neighbor_hook(rest, child, proc, refs);
    }
    if let Some(rest) = child.strip_prefix("network ") {
        return lower_bgp_network_line(rest, child, dialect, proc, refs);
    }
    if let Some(rest) = child.strip_prefix("aggregate-address ") {
        return lower_bgp_aggregate_line(rest, dialect, proc);
    }
    if let Some(rest) = child.strip_prefix("maximum-paths ") {
        return lower_bgp_max_paths_line(rest, dialect, proc);
    }
    if let Some(rest) = child.strip_prefix("redistribute ") {
        return redistribute_hook.unwrap_or(lower_bgp_redistribute_basic)(rest, child, proc, refs);
    }
    false
}

fn lower_bgp_network_line(
    rest: &str,
    full_line: &str,
    dialect: IosDialect,
    proc: &mut BgpProcess,
    refs: &mut Vec<StructureRef>,
) -> bool {
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    let (prefix_opt, rm_opt) = match tokens.as_slice() {
        [ip_s, "mask", mask_s] | [ip_s, "mask", mask_s, "route-map", _] => {
            let pfx = ip_s
                .parse::<Ipv4Addr>()
                .ok()
                .zip(mask_s.parse::<Ipv4Addr>().ok())
                .and_then(|(ip, mask)| {
                    mask_to_prefix_len(mask)
                        .and_then(|len| Ipv4Prefix::new(ip, len).ok())
                        .map(|p| IpPrefix::V4(p.canonical()))
                });
            (pfx, tokens.get(4).copied())
        }
        [cidr] | [cidr, "route-map", _] => {
            let pfx = cidr
                .parse::<IpPrefix>()
                .ok()
                .map(IpPrefix::canonical)
                .or_else(|| {
                    if dialect != IosDialect::CiscoIos {
                        return None;
                    }
                    let ip = cidr.parse::<Ipv4Addr>().ok()?;
                    let len = match ip.octets()[0] {
                        0..=127 => 8,
                        128..=191 => 16,
                        _ => 24,
                    };
                    Ipv4Prefix::new(ip, len)
                        .ok()
                        .map(|p| IpPrefix::V4(p.canonical()))
                });
            (pfx, tokens.get(2).copied())
        }
        _ => return false,
    };
    let Some(canon) = prefix_opt else {
        return false;
    };
    proc.networks.push(canon);
    if let Some(rm) = rm_opt {
        proc.network_policies.insert(canon, rm.to_string());
        push_ref(
            refs,
            StructureKind::RoutePolicy,
            rm,
            format!("router bgp {} network route-map", proc.local_as),
            full_line,
        );
    }
    true
}

fn lower_bgp_aggregate_line(rest: &str, dialect: IosDialect, proc: &mut BgpProcess) -> bool {
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    let push_agg = |bgp: &mut BgpProcess, prefix: IpPrefix, summary_only: bool| {
        bgp.aggregates.push(BgpAggregate {
            prefix,
            summary_only,
            aggregator: None,
            attribute_policy: None,
        });
    };
    match tokens.as_slice() {
        [cidr] | [cidr, "summary-only"] => cidr.parse::<IpPrefix>().is_ok_and(|prefix| {
            push_agg(proc, prefix, tokens.len() == 2);
            true
        }),
        [cidr, tail @ ..]
            if dialect == IosDialect::AristaEos && tail.contains(&"advertise-only") =>
        {
            let Ok(prefix) = cidr.parse::<IpPrefix>() else {
                return false;
            };
            let canon = prefix.canonical();
            let summary_only = tail.contains(&"summary-only");
            if let Some(existing) = proc.aggregates.iter_mut().find(|a| a.prefix == canon) {
                existing.summary_only |= summary_only;
            } else {
                push_agg(proc, canon, summary_only);
            }
            proc.advertise_only_aggregates.insert(canon);
            tail.iter()
                .all(|t| matches!(*t, "advertise-only" | "summary-only"))
        }
        [ip_s, mask_s] | [ip_s, mask_s, "summary-only"] if dialect == IosDialect::CiscoIos => {
            if let (Ok(ip), Ok(mask)) = (ip_s.parse::<Ipv4Addr>(), mask_s.parse::<Ipv4Addr>())
                && let Some(len) = mask_to_prefix_len(mask)
                && let Ok(prefix) = Ipv4Prefix::new(ip, len)
            {
                push_agg(proc, IpPrefix::V4(prefix.canonical()), tokens.len() == 3);
                true
            } else {
                false
            }
        }
        _ => false,
    }
}

fn lower_bgp_max_paths_line(rest: &str, dialect: IosDialect, proc: &mut BgpProcess) -> bool {
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    let is_eos = dialect == IosDialect::AristaEos;
    match tokens.as_slice() {
        ["ebgp", n_s] if dialect == IosDialect::CiscoIos => n_s.parse().is_ok_and(|n| {
            proc.maximum_paths_ebgp = Some(n);
            true
        }),
        ["ibgp", n_s, tail @ ..] if is_eos || tail.is_empty() => n_s.parse().is_ok_and(|n| {
            proc.maximum_paths_ibgp = Some(n);
            true
        }),
        ["eibgp", n_s, tail @ ..] if is_eos || tail.is_empty() => n_s.parse().is_ok_and(|n| {
            proc.maximum_paths_eibgp = Some(n);
            true
        }),
        [n_s, tail @ ..] if is_eos || tail.is_empty() => n_s.parse().is_ok_and(|n| {
            proc.maximum_paths = Some(n);
            true
        }),
        _ => false,
    }
}

fn lower_bgp_redistribute_basic(
    rest: &str,
    full_line: &str,
    proc: &mut BgpProcess,
    refs: &mut Vec<StructureRef>,
) -> bool {
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    let (proto, rm_opt) = match tokens.as_slice() {
        [p] => (*p, None),
        [p, "route-map", rm] => (*p, Some(*rm)),
        _ => return false,
    };
    let target = match proto {
        "connected" => {
            proc.redistribute_connected = true;
            &mut proc.redistribute_connected_policy
        }
        "static" => {
            proc.redistribute_static = true;
            &mut proc.redistribute_static_policy
        }
        "ospf" => {
            proc.redistribute_ospf = true;
            &mut proc.redistribute_ospf_policy
        }
        "rip" => {
            proc.redistribute_rip = true;
            &mut proc.redistribute_rip_policy
        }
        _ => return false,
    };
    if let Some(rm) = rm_opt {
        *target = Some(rm.to_string());
        push_ref(
            refs,
            StructureKind::RoutePolicy,
            rm,
            format!("router bgp {} redistribute {proto}", proc.local_as),
            full_line,
        );
    }
    true
}

// ---------------------------------------------------------------------------
// Shared uRPF, OSPF emission, and EOS / NX-OS ACL canonicalization
// ---------------------------------------------------------------------------

/// Lowers uRPF interface lines for IOS / EOS / NX-OS (`ip|ipv6`) or IOS-XR (`ipv4|ipv6`).
pub(crate) fn lower_urpf_line(
    trimmed: &str,
    iface: &mut NeutralInterface,
    dialect: IosDialect,
) -> bool {
    let v4_kw = if dialect == IosDialect::CiscoXr {
        "ipv4"
    } else {
        "ip"
    };
    let toks: Vec<&str> = trimmed.split_whitespace().collect();
    match toks.as_slice() {
        ["no", af, "verify", "unicast", ..] if *af == v4_kw || *af == "ipv6" => {
            iface.l3_mut().urpf_mode = Some(UrpfMode::Disabled);
            iface.l3_mut().urpf_allow_default = false;
            true
        }
        [af, "verify", "unicast", "reverse-path"]
            if dialect != IosDialect::CiscoXr && (*af == v4_kw || *af == "ipv6") =>
        {
            iface.l3_mut().urpf_mode = Some(UrpfMode::Strict);
            iface.l3_mut().urpf_allow_default = false;
            true
        }
        [
            af,
            "verify",
            "unicast",
            "source",
            "reachable-via",
            via @ ("rx" | "any"),
            rest @ ..,
        ] if *af == v4_kw || *af == "ipv6" => {
            if !rest.iter().all(|&t| t == "allow-default") {
                return false;
            }
            iface.l3_mut().urpf_mode = Some(if *via == "rx" {
                UrpfMode::Strict
            } else {
                UrpfMode::Loose
            });
            iface.l3_mut().urpf_allow_default = rest.contains(&"allow-default");
            true
        }
        _ => false,
    }
}

/// Emits uRPF interface lines for IOS / EOS / NX-OS (`ip|ipv6`) or IOS-XR (`ipv4|ipv6`).
pub(crate) fn emit_urpf_line(
    tree: &mut Tree,
    iface_id: NodeId,
    iface: &NeutralInterface,
    dialect: IosDialect,
    dedup: bool,
) -> Result<(), RenderError> {
    let Some(mode) = iface.urpf_mode() else {
        return Ok(());
    };
    let af = if iface.ipv4_addresses().is_empty() && !iface.ipv6_addresses().is_empty() {
        "ipv6"
    } else if dialect == IosDialect::CiscoXr {
        "ipv4"
    } else {
        "ip"
    };
    let allow_def = if iface.urpf_allow_default() {
        " allow-default"
    } else {
        ""
    };
    let via = match mode {
        UrpfMode::Strict => "rx",
        UrpfMode::Loose => "any",
        UrpfMode::Disabled => return Ok(()),
    };
    add_line(
        tree,
        iface_id,
        &format!("{af} verify unicast source reachable-via {via}{allow_def}"),
        dedup,
    )?;
    Ok(())
}

/// Emits `router ospf` processes for Cisco IOS or Arista EOS.
pub(crate) fn emit_ospf_processes(
    tree: &mut Tree,
    model: &NeutralConfig,
    dialect: IosDialect,
) -> Result<(), RenderError> {
    let dedup = dialect == IosDialect::CiscoIos;
    for proc in &model.routing.ospf_processes {
        let header = if proc.vrf == DEFAULT_VRF {
            format!("router ospf {}", proc.process_id)
        } else {
            format!("router ospf {} vrf {}", proc.process_id, proc.vrf)
        };
        let ospf_id = add_line(tree, tree.root, &header, dedup)?;
        if let Some(rid) = proc.router_id {
            add_line(tree, ospf_id, &format!("router-id {rid}"), dedup)?;
        }
        if proc.passive_interface_default {
            tree.add_child(ospf_id, "passive-interface default", dedup, dedup)?;
        }
        for iface in &proc.passive_interfaces {
            add_line(tree, ospf_id, &format!("passive-interface {iface}"), dedup)?;
        }
        for iface in &proc.active_interfaces {
            add_line(
                tree,
                ospf_id,
                &format!("no passive-interface {iface}"),
                dedup,
            )?;
        }
        for net in &proc.networks {
            let line = if dialect == IosDialect::CiscoIos {
                let wc = Ipv4Addr::from_bits(!net.prefix.mask().to_bits());
                format!("network {} {wc} area {}", net.prefix.addr(), net.area)
            } else {
                format!("network {} area {}", net.prefix, net.area)
            };
            add_line(tree, ospf_id, &line, dedup)?;
        }
        crate::ospf_vrf_codecs::emit_ios_eos_ospf_advanced_children(
            tree, ospf_id, proc, model, dedup,
        )?;
        if dialect == IosDialect::CiscoIos
            && let Some(adv) = proc.advanced.as_deref()
        {
            match (adv.admin_distance, adv.external_admin_distance) {
                (Some(int_ad), Some(ext_ad)) => {
                    add_line(
                        tree,
                        ospf_id,
                        &format!(
                            "distance ospf intra-area {int_ad} inter-area {int_ad} external {ext_ad}"
                        ),
                        dedup,
                    )?;
                }
                (None, Some(ext_ad)) => {
                    add_line(
                        tree,
                        ospf_id,
                        &format!("distance ospf external {ext_ad}"),
                        dedup,
                    )?;
                }
                (Some(int_ad), None) => {
                    add_line(tree, ospf_id, &format!("distance {int_ad}"), dedup)?;
                }
                (None, None) => {}
            }
        }
    }
    Ok(())
}

/// Canonicalizes ACL stanza children in-place for Arista EOS or Cisco NX-OS.
pub(crate) fn canonicalize_acl_children_in_place(
    tree: &mut Tree,
    parent_id: NodeId,
    is_v6: bool,
    dialect: IosDialect,
) {
    let children: Vec<NodeId> = tree.arena[parent_id].children.iter().collect();
    for (idx, &child_id) in children.iter().enumerate() {
        let default_seq = (dialect == IosDialect::CiscoNxos).then(|| {
            u32::try_from(idx + 1)
                .unwrap_or(u32::MAX / ACL_SEQ_STEP)
                .saturating_mul(ACL_SEQ_STEP)
        });
        let canonical_line = canonicalize_acl_line_cow(
            tree.arena[child_id].text.trim(),
            is_v6,
            default_seq,
            dialect,
        );
        if tree.arena[child_id].text.as_ref() != canonical_line.as_ref() {
            let owned = canonical_line.into_owned();
            tree.set_text(child_id, &owned);
        }
    }
}

fn acl_tokens_need_canonicalization(tokens: &[&str], is_v6: bool, dialect: IosDialect) -> bool {
    let is_eos = dialect == IosDialect::AristaEos;
    let mut i = 0;
    while i < tokens.len() {
        let tok = tokens[i];
        if tok == "host" && i + 1 < tokens.len() {
            let next = tokens[i + 1];
            if (!is_v6 && next.parse::<Ipv4Addr>().is_ok())
                || (is_v6 && next.parse::<Ipv6Addr>().is_ok())
            {
                return true;
            }
        } else if is_eos && tok == "dscp" && i + 1 < tokens.len() {
            if let Some(d) = parse_dscp_value(tokens[i + 1])
                && format_dscp_value(d) != tokens[i + 1]
            {
                return true;
            }
            i += 2;
            continue;
        } else if is_eos && matches!(tok, "ttl" | "hop-limit") && i + 2 < tokens.len() {
            if is_v6 && tok == "ttl" {
                return true;
            }
            i += if tokens[i + 1] == "range" && i + 3 < tokens.len() {
                4
            } else {
                3
            };
            continue;
        } else if matches!(tok, "eq" | "neq" | "lt" | "gt") && i + 1 < tokens.len() {
            if canonicalize_port_token_cow(tokens[i + 1]).as_ref() != tokens[i + 1] {
                return true;
            }
            i += 2;
            continue;
        } else if tok == "range" && i + 2 < tokens.len() {
            if canonicalize_port_token_cow(tokens[i + 1]).as_ref() != tokens[i + 1]
                || canonicalize_port_token_cow(tokens[i + 2]).as_ref() != tokens[i + 2]
            {
                return true;
            }
            i += 3;
            continue;
        } else if !is_eos && tok == "established" {
            return true;
        }
        i += 1;
    }
    false
}

#[allow(clippy::cognitive_complexity)]
pub(crate) fn canonicalize_acl_line_cow(
    line: &str,
    is_v6: bool,
    default_seq: Option<u32>,
    dialect: IosDialect,
) -> Cow<'_, str> {
    if line.is_empty() {
        return Cow::Borrowed("");
    }
    let tokens: Vec<&str> = line.split_whitespace().collect();
    if tokens.is_empty() {
        return Cow::Borrowed("");
    }
    let prepend_seq = default_seq
        .filter(|_| tokens[0].parse::<u32>().is_err() && matches!(tokens[0], "permit" | "deny"));
    let changed = prepend_seq.is_some()
        || line.contains("  ")
        || line.contains('\t')
        || acl_tokens_need_canonicalization(&tokens, is_v6, dialect);
    if !changed {
        return Cow::Borrowed(line);
    }

    let is_eos = dialect == IosDialect::AristaEos;
    let mut out = String::with_capacity(line.len() + 12);
    if let Some(seq) = prepend_seq {
        let _ = write!(out, "{seq}");
    }
    let mut i = 0;
    while i < tokens.len() {
        if !out.is_empty() {
            out.push(' ');
        }
        let tok = tokens[i];
        if tok == "host" && i + 1 < tokens.len() {
            let next = tokens[i + 1];
            if !is_v6 && next.parse::<Ipv4Addr>().is_ok() {
                let _ = write!(out, "{next}/32");
                i += 2;
                continue;
            }
            if is_v6 && next.parse::<Ipv6Addr>().is_ok() {
                let _ = write!(out, "{next}/128");
                i += 2;
                continue;
            }
        }
        if is_eos && tok == "dscp" && i + 1 < tokens.len() {
            out.push_str("dscp ");
            if let Some(d) = parse_dscp_value(tokens[i + 1]) {
                out.push_str(&format_dscp_value(d));
            } else {
                out.push_str(tokens[i + 1]);
            }
            i += 2;
            continue;
        }
        if is_eos && matches!(tok, "ttl" | "hop-limit") && i + 2 < tokens.len() {
            out.push_str(if is_v6 { "hop-limit" } else { "ttl" });
            out.push(' ');
            out.push_str(tokens[i + 1]);
            out.push(' ');
            out.push_str(tokens[i + 2]);
            if tokens[i + 1] == "range" && i + 3 < tokens.len() {
                out.push(' ');
                out.push_str(tokens[i + 3]);
                i += 4;
            } else {
                i += 3;
            }
            continue;
        }
        if matches!(tok, "eq" | "neq" | "lt" | "gt") && i + 1 < tokens.len() {
            out.push_str(tok);
            out.push(' ');
            out.push_str(&canonicalize_port_token_cow(tokens[i + 1]));
            i += 2;
            continue;
        }
        if tok == "range" && i + 2 < tokens.len() {
            out.push_str(tok);
            out.push(' ');
            out.push_str(&canonicalize_port_token_cow(tokens[i + 1]));
            out.push(' ');
            out.push_str(&canonicalize_port_token_cow(tokens[i + 2]));
            i += 3;
            continue;
        }
        if !is_eos && tok == "established" {
            out.push_str("rst ack");
            i += 1;
            continue;
        }
        out.push_str(tok);
        i += 1;
    }
    Cow::Owned(out)
}

// ---------------------------------------------------------------------------
// Compact tree-emission & StructureRef helpers + shared VLAN / VRF / QoS emitters
// ---------------------------------------------------------------------------

/// Compact tree emission helper wrapping `&mut Tree` and a `dedup` flag.
pub(crate) struct Emitter<'a> {
    pub(crate) tree: &'a mut Tree,
    pub(crate) dedup: bool,
}

impl<'a> Emitter<'a> {
    #[inline]
    pub(crate) const fn new(tree: &'a mut Tree, dedup: bool) -> Self {
        Self { tree, dedup }
    }

    #[inline]
    pub(crate) fn line(&mut self, parent: NodeId, text: &str) -> Result<NodeId, RenderError> {
        Ok(add_line(self.tree, parent, text, self.dedup)?)
    }

    #[inline]
    pub(crate) fn flag(
        &mut self,
        parent: NodeId,
        cond: bool,
        text: &str,
    ) -> Result<(), RenderError> {
        if cond {
            add_line(self.tree, parent, text, self.dedup)?;
        }
        Ok(())
    }

    #[inline]
    pub(crate) fn flags(
        &mut self,
        parent: NodeId,
        items: &[(bool, &str)],
    ) -> Result<(), RenderError> {
        for &(cond, text) in items {
            if cond {
                add_line(self.tree, parent, text, self.dedup)?;
            }
        }
        Ok(())
    }

    #[inline]
    pub(crate) fn opt<T: std::fmt::Display>(
        &mut self,
        parent: NodeId,
        val: Option<T>,
        prefix: &str,
    ) -> Result<(), RenderError> {
        if let Some(v) = val {
            add_line(self.tree, parent, &format!("{prefix} {v}"), self.dedup)?;
        }
        Ok(())
    }

    #[inline]
    pub(crate) fn opt_str(
        &mut self,
        parent: NodeId,
        val: Option<&str>,
        prefix: &str,
    ) -> Result<(), RenderError> {
        if let Some(v) = val {
            add_line(self.tree, parent, &format!("{prefix} {v}"), self.dedup)?;
        }
        Ok(())
    }

    #[inline]
    pub(crate) fn opt_fmt<T>(
        &mut self,
        parent: NodeId,
        val: Option<T>,
        f: impl FnOnce(T) -> String,
    ) -> Result<(), RenderError> {
        if let Some(v) = val {
            add_line(self.tree, parent, &f(v), self.dedup)?;
        }
        Ok(())
    }
}

/// Strips `prefix` from `line`, trims, and parses into `T`.
#[inline]
pub(crate) fn strip_parse<T: std::str::FromStr>(line: &str, prefix: &str) -> Option<T> {
    line.strip_prefix(prefix)?.trim().parse::<T>().ok()
}

/// Iterates `(child_id, trimmed_text, is_leaf)` over all children of `parent_id`.
#[inline]
pub(crate) fn child_nodes(
    tree: &Tree,
    parent_id: NodeId,
) -> impl Iterator<Item = (NodeId, &str, bool)> {
    tree.arena[parent_id]
        .children
        .iter()
        .filter_map(move |cid| tree.get(cid).map(|n| (cid, n.text.trim(), n.is_leaf())))
}

/// Lowers every child of `parent_id` via `f`, marking consumed children and returning whether all succeeded.
pub(crate) fn lower_children_with(
    tree: &Tree,
    parent_id: NodeId,
    consumed: &mut ConsumedNodes,
    mut f: impl FnMut(NodeId, &str, bool, &mut ConsumedNodes) -> bool,
) -> bool {
    let mut all_ok = true;
    for (cid, line, is_leaf) in child_nodes(tree, parent_id) {
        if f(cid, line, is_leaf, consumed) {
            consumed.mark(cid);
        } else {
            all_ok = false;
        }
    }
    all_ok
}

/// Records a structure definition on both `model` and `consumed`.
#[inline]
pub(crate) fn define_structure(
    _model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
    kind: StructureKind,
    name: &str,
    node_id: NodeId,
) {
    let id = StructureId::new(kind, name);
    consumed.record_definition(id, node_id);
}

/// Canonicalizes `ip address [virtual] <ip> <mask> [extra...]` to CIDR notation.
pub(crate) fn canonicalize_ip_address_line_cow<'a>(
    full_line: &'a str,
    rest: &str,
    strip_virtual: bool,
) -> Cow<'a, str> {
    let (is_virtual, effective_rest) = if strip_virtual {
        rest.strip_prefix("virtual ")
            .map_or((false, rest), |after| (true, after.trim()))
    } else {
        (false, rest)
    };
    let mut iter = effective_rest.split_whitespace();
    let Some(first) = iter.next() else {
        return Cow::Borrowed(full_line);
    };
    if let Some(second) = iter.next() {
        if let (Ok(ip), Ok(mask)) = (first.parse::<Ipv4Addr>(), second.parse::<Ipv4Addr>())
            && let Some(prefix_len) = mask_to_prefix_len(mask)
        {
            let mut line = format!("ip address {ip}/{prefix_len}");
            for extra in iter {
                line.push(' ');
                line.push_str(extra);
            }
            return Cow::Owned(line);
        }
        if is_virtual && first.parse::<Ipv4Prefix>().is_ok() {
            let mut line = format!("ip address {first} {second}");
            for extra in iter {
                line.push(' ');
                line.push_str(extra);
            }
            return Cow::Owned(line);
        }
    } else if is_virtual && first.parse::<Ipv4Prefix>().is_ok() {
        return Cow::Owned(format!("ip address {first}"));
    }
    Cow::Borrowed(full_line)
}

/// Lowers interface-level service lines (DHCP relay/helper, redirects, speed, `QoS`, etc.)
/// across Cisco IOS, Cisco NX-OS, and Arista EOS.
#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
pub(crate) fn lower_interface_services_leaf(
    text: &str,
    iface: &mut NeutralInterface,
    dialect: IosDialect,
) -> bool {
    let push_helper =
        |intf: &mut NeutralInterface, address: IpAddr, source_interface: Option<String>| {
            let helper = hier_config_ir::DhcpHelperAddress {
                address,
                source_interface,
                vrf: None,
            };
            let helpers = &mut intf.services_mut().dhcp_helpers;
            if !helpers.contains(&helper) {
                helpers.push(helper);
            }
        };
    match dialect {
        IosDialect::CiscoIos => {
            if let Some(vlan) = strip_parse::<u16>(text, "switchport voice vlan ")
                && (1..=4094).contains(&vlan)
            {
                iface.services_mut().voice_vlan = Some(vlan);
                return true;
            }
            if let Some(ip) = strip_parse::<IpAddr>(text, "ip helper-address ") {
                push_helper(iface, ip, None);
                return true;
            }
            if let Some(m) = text.strip_prefix("udld port ").map(str::trim)
                && !m.is_empty()
            {
                iface.services_mut().udld_mode = Some(m.to_string());
                return true;
            }
            if let Some(name) = text.strip_prefix("service-policy input ").map(str::trim)
                && !name.is_empty()
            {
                iface.services_mut().service_policy_in = Some(name.to_string());
                return true;
            }
            if let Some(name) = text.strip_prefix("service-policy output ").map(str::trim)
                && !name.is_empty()
            {
                iface.services_mut().service_policy_out = Some(name.to_string());
                return true;
            }
        }
        IosDialect::CiscoNxos => {
            if let Some(ip) = strip_parse::<IpAddr>(text, "ip dhcp relay address ") {
                push_helper(iface, ip, None);
                return true;
            }
            if text.starts_with("ip flow monitor ") {
                let list = &mut iface.services_mut().flow_monitors;
                if !list.iter().any(|x| x == text) {
                    list.push(text.to_string());
                }
                return true;
            }
            if let Some(rest) = text.strip_prefix("switchport description ") {
                iface.services_mut().switchport_description = Some(rest.trim().to_string());
                return true;
            }
        }
        IosDialect::AristaEos => {
            if let Some(rest) = text.strip_prefix("ip helper-address ") {
                let tokens: Vec<&str> = rest.split_whitespace().collect();
                if let Some(ip) = tokens.first().and_then(|s| s.parse::<IpAddr>().ok()) {
                    let src = (tokens.len() >= 3
                        && tokens[1].eq_ignore_ascii_case("source-interface"))
                    .then(|| tokens[2].to_string());
                    push_helper(iface, ip, src);
                    return true;
                }
            }
            if let Some(v) = match text {
                "sflow enable" => Some(true),
                "no sflow enable" => Some(false),
                _ => None,
            } {
                iface.services_mut().sflow_enabled = Some(v);
                return true;
            }
            if let Some(rest) = text.strip_prefix("port-channel lacp fallback ") {
                if let Some(secs) = strip_parse::<u32>(rest, "timeout ") {
                    iface.services_mut().lacp_fallback_timeout = Some(secs);
                    return true;
                }
                let mode = rest.trim();
                if matches!(mode, "individual" | "static") {
                    iface.services_mut().lacp_fallback_mode = Some(mode.to_string());
                    return true;
                }
            }
            if let Some(rest) = text.strip_prefix("storm-control ") {
                let tokens: Vec<&str> = rest.split_whitespace().collect();
                if tokens.len() >= 3 && tokens[1] == "level" {
                    iface
                        .services_mut()
                        .storm_control
                        .insert(tokens[0].to_string(), tokens[2..].join(" "));
                    return true;
                }
            }
        }
        _ => {}
    }
    if matches!(dialect, IosDialect::CiscoIos | IosDialect::CiscoNxos) {
        if text == "no ip redirects" {
            iface.services_mut().ip_redirects = Some(false);
            return true;
        }
        if text == "no ipv6 redirects" {
            iface.services_mut().ipv6_redirects = Some(false);
            return true;
        }
    }
    if matches!(dialect, IosDialect::CiscoNxos | IosDialect::AristaEos)
        && let Some(val) = text.strip_prefix("speed ").map(str::trim)
        && !val.is_empty()
    {
        iface.services_mut().speed = Some(val.to_string());
        return true;
    }
    false
}

/// Adds a child line to `tree` under `parent` (deduplicating when `dedup` is true).
#[inline]
pub(crate) fn add_line(
    tree: &mut Tree,
    parent: NodeId,
    text: &str,
    dedup: bool,
) -> Result<NodeId, hier_config_core::TreeError> {
    tree.add_child(parent, text, dedup, dedup)
}

#[inline]
pub(crate) fn add_line_f(
    tree: &mut Tree,
    parent: NodeId,
    text: &str,
) -> Result<NodeId, hier_config_core::TreeError> {
    tree.add_child(parent, text, false, false)
}

#[inline]
pub(crate) fn add_line_t(
    tree: &mut Tree,
    parent: NodeId,
    text: &str,
) -> Result<NodeId, hier_config_core::TreeError> {
    tree.add_child(parent, text, true, true)
}

/// Appends a [`StructureRef`] to `refs`.
#[inline]
pub(crate) fn push_ref(
    refs: &mut Vec<StructureRef>,
    kind: StructureKind,
    target: impl Into<String>,
    context: String,
    line_text: &str,
) {
    refs.push(StructureRef {
        target: StructureId::new(kind, target),
        context,
        line_text: Some(line_text.to_string()),
    });
}

/// Emits VLAN stanzas for IOS, EOS, NX-OS, or AOS-CX.
pub(crate) fn emit_vlans(
    tree: &mut Tree,
    model: &NeutralConfig,
    dialect: IosDialect,
) -> Result<(), RenderError> {
    let mut e = Emitter::new(tree, dialect == IosDialect::CiscoIos);
    let inactive_cmd = if matches!(dialect, IosDialect::AristaEos | IosDialect::CiscoNxos) {
        "state suspend"
    } else {
        "shutdown"
    };
    for vlan in model.vlans().into_iter().flat_map(BTreeMap::values) {
        let node = e.line(e.tree.root, &format!("vlan {}", vlan.id))?;
        e.opt_str(node, vlan.name.as_deref(), "name")?;
        e.flag(node, !vlan.is_active(), inactive_cmd)?;
        if dialect == IosDialect::AristaEos
            && let Some(ext) = &vlan.extensions
        {
            for tg in &ext.trunk_groups {
                e.line(node, &format!("trunk group {tg}"))?;
            }
        }
        if dialect == IosDialect::CiscoNxos {
            if let Some(ext) = &vlan.extensions {
                e.opt_str(node, ext.private_vlan_mode.as_deref(), "private-vlan")?;
                e.opt_str(
                    node,
                    ext.private_vlan_association.as_deref(),
                    "private-vlan association",
                )?;
            }
            if let Some(vni) = model
                .vxlan_vnis()
                .into_iter()
                .flat_map(BTreeMap::values)
                .find(|v| !v.is_l3 && v.vlan == Some(vlan.id))
            {
                e.line(node, &format!("vn-segment {}", vni.vni))?;
            }
        }
        e.flag(
            node,
            dialect == IosDialect::ArubaAoscx
                && model
                    .multicast()
                    .and_then(|m| m.igmp_snooping_vlans.get(&vlan.id))
                    .is_some_and(|s| s.enabled),
            "ip igmp snooping enable",
        )?;
    }
    Ok(())
}

/// Emits VRF stanzas for IOS, EOS, XR, or AOS-CX.
pub(crate) fn emit_vrfs(
    tree: &mut Tree,
    model: &NeutralConfig,
    dialect: IosDialect,
) -> Result<(), RenderError> {
    let mut e = Emitter::new(tree, dialect == IosDialect::CiscoIos);
    let hdr_prefix = match dialect {
        IosDialect::CiscoIos => "vrf definition",
        IosDialect::AristaEos => "vrf instance",
        _ => "vrf",
    };
    for vrf in model.vrfs.values() {
        let node = e.line(e.tree.root, &format!("{hdr_prefix} {}", vrf.name))?;
        e.opt_str(node, vrf.description.as_deref(), "description")?;
        if dialect != IosDialect::CiscoXr {
            e.opt_str(node, vrf.route_distinguisher.as_deref(), "rd")?;
        }
        if matches!(dialect, IosDialect::CiscoIos | IosDialect::AristaEos) {
            for rt in &vrf.import_route_targets {
                e.line(node, &format!("route-target import {rt}"))?;
            }
            for rt in &vrf.export_route_targets {
                e.line(node, &format!("route-target export {rt}"))?;
            }
        }
        if dialect == IosDialect::CiscoIos {
            e.flag(node, vrf.ipv4_routing == Some(true), "address-family ipv4")?;
            e.flag(node, vrf.ipv6_routing == Some(true), "address-family ipv6")?;
            crate::ospf_vrf_codecs::emit_ios_vrf_leak_children(e.tree, node, &vrf.name, model)?;
        } else if dialect == IosDialect::CiscoXr {
            crate::ospf_vrf_codecs::emit_xr_vrf_leak_children(e.tree, node, vrf, model)?;
        }
    }
    Ok(())
}

/// Emits `QoS` `class-map` stanzas for Cisco IOS or Cisco IOS-XR.
pub(crate) fn emit_qos_class_maps(
    tree: &mut Tree,
    model: &NeutralConfig,
    dialect: IosDialect,
) -> Result<(), RenderError> {
    let Some(qos_maps) = model.services.as_deref().map(|s| &s.qos_class_maps) else {
        return Ok(());
    };
    let is_xr = dialect == IosDialect::CiscoXr;
    let mut e = Emitter::new(tree, dialect == IosDialect::CiscoIos);
    for cm in qos_maps.values() {
        let mode = match cm.match_mode {
            hier_config_ir::QosClassMatchMode::MatchAll => "match-all",
            hier_config_ir::QosClassMatchMode::MatchAny => "match-any",
        };
        let header = match (is_xr, &cm.class_type) {
            (true, Some(ct)) => format!("class-map type {ct} {mode} {}", cm.name),
            _ => format!("class-map {mode} {}", cm.name),
        };
        let parent = e.line(e.tree.root, &header)?;
        if !is_xr {
            e.opt_str(parent, cm.description.as_deref(), "description")?;
        }
        for clause in &cm.clauses {
            let prefix = if is_xr && clause.negated {
                "match not"
            } else {
                "match"
            };
            let line = match &clause.criterion {
                hier_config_ir::QosMatchCriterion::Dscp(vals) => Some(format!(
                    "{prefix} dscp {}",
                    join_display(vals.iter().map(|&v| format_dscp_value(v)))
                )),
                hier_config_ir::QosMatchCriterion::Cos(vals) => {
                    Some(format!("{prefix} cos {}", join_display(vals)))
                }
                hier_config_ir::QosMatchCriterion::Precedence(vals) if is_xr => {
                    Some(format!("{prefix} precedence {}", join_display(vals)))
                }
                hier_config_ir::QosMatchCriterion::Ipv4AccessGroup(acl) => Some(if is_xr {
                    format!("{prefix} access-group ipv4 {acl}")
                } else {
                    format!("match access-group name {acl}")
                }),
                hier_config_ir::QosMatchCriterion::Ipv6AccessGroup(acl) if is_xr => {
                    Some(format!("{prefix} access-group ipv6 {acl}"))
                }
                hier_config_ir::QosMatchCriterion::Protocol(proto) if is_xr => {
                    Some(format!("{prefix} protocol {proto}"))
                }
                hier_config_ir::QosMatchCriterion::QosGroup(vals) if is_xr => {
                    Some(format!("{prefix} qos-group {}", join_display(vals)))
                }
                _ => None,
            };
            if let Some(l) = line {
                e.line(parent, &l)?;
            }
        }
        e.flag(parent, is_xr, "end-class-map")?;
    }
    Ok(())
}
