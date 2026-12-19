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
use hier_config_ir::codec::{LowerError, RenderError};
use hier_config_ir::isis::{IsisInterfaceConfig, IsisLevel, IsisNetworkType};
use hier_config_ir::primitives::{
    IpPrefix, IpProtocol, Ipv4Prefix, Ipv6Prefix, PortRange, TcpFlags, format_dscp_value,
    parse_dscp_value,
};
use hier_config_ir::residual::ConsumedNodes;
use hier_config_ir::routing::{
    AsPathAccessList, AsPathAccessListEntry, BgpAggregate, BgpConditionalAdvertisement,
    BgpConditionalInjection, BgpDynamicPeerRange, BgpNeighbor, BgpOrigin, BgpPeerGroup, BgpProcess,
    CommunityList, CommunityListEntry, MetricOp, OspfArea, OspfNetwork, OspfProcess, TrackKind,
    TrackObject, parse_ospf_area,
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

/// Converts a contiguous IPv4 subnet mask to its prefix length (`0..=32`).
pub(crate) fn mask_to_prefix_len(mask: Ipv4Addr) -> Option<u8> {
    let bits = u32::from(mask);
    let ones = bits.leading_ones();
    let zeros = bits.trailing_zeros();
    if ones + zeros == 32 {
        u8::try_from(ones).ok()
    } else {
        None
    }
}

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

/// Recursively copies all children of `src_parent` into `dst_parent`, trimming text.
pub(crate) fn copy_children_verbatim(
    source: &Tree,
    src_parent: NodeId,
    dest: &mut Tree,
    dst_parent: NodeId,
) -> Result<(), LowerError> {
    for child_id in source.arena[src_parent].children.iter() {
        let Some(node) = source.get(child_id) else {
            continue;
        };
        let new_id = dest.add_child(dst_parent, node.text.trim(), false, false)?;
        if node.is_branch() {
            copy_children_verbatim(source, child_id, dest, new_id)?;
        }
    }
    Ok(())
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
    if name.is_empty() || name.contains(char::is_whitespace) {
        return;
    }
    model
        .defined_structures_mut()
        .insert(StructureId::new(StructureKind::Ipv4Acl, name));
    consumed.record_definition(StructureId::new(StructureKind::Ipv4Acl, name), node_id);
    let acl = model
        .security_mut()
        .ipv4_acls
        .entry(name.to_string())
        .or_insert_with(|| IpAccessList {
            name: name.to_string(),
            lines: Vec::new(),
        });

    let children: Vec<NodeId> = tree.arena[node_id].children.iter().collect();
    if children.is_empty() {
        consumed.mark(node_id);
        return;
    }
    for child_id in children {
        let Some(child) = tree.get(child_id) else {
            continue;
        };
        if !child.is_leaf() {
            continue;
        }
        if let Some(line) = parse_cidr_ipv4_acl_line(child.text.trim(), dialect) {
            acl.lines.push(line);
            consumed.mark(child_id);
        }
    }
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
    if name.is_empty() || name.contains(char::is_whitespace) {
        return;
    }
    model
        .defined_structures_mut()
        .insert(StructureId::new(StructureKind::Ipv6Acl, name));
    consumed.record_definition(StructureId::new(StructureKind::Ipv6Acl, name), node_id);
    let acl = model
        .security_mut()
        .ipv6_acls
        .entry(name.to_string())
        .or_insert_with(|| Ipv6AccessList {
            name: name.to_string(),
            lines: Vec::new(),
        });

    let children: Vec<NodeId> = tree.arena[node_id].children.iter().collect();
    if children.is_empty() {
        consumed.mark(node_id);
        return;
    }
    for child_id in children {
        let Some(child) = tree.get(child_id) else {
            continue;
        };
        if !child.is_leaf() {
            continue;
        }
        if let Some(line) = parse_cidr_ipv6_acl_line(child.text.trim(), dialect) {
            acl.lines.push(line);
            consumed.mark(child_id);
        }
    }
}

pub(crate) fn parse_cidr_ipv4_acl_line(line: &str, dialect: IosDialect) -> Option<AclLine> {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    let mut idx = 0;
    let sequence = if tokens
        .get(idx)
        .and_then(|t| t.parse::<u32>().ok())
        .is_some()
    {
        let seq = tokens[idx].parse::<u32>().ok()?;
        idx += 1;
        Some(seq)
    } else {
        None
    };

    let action = match *tokens.get(idx)? {
        "permit" => AclAction::Permit,
        "deny" => AclAction::Deny,
        _ => return None,
    };
    idx += 1;

    let (protocol, service_object_group) =
        if let Some(svc_grp) = parse_acl_service_object_group(&tokens, &mut idx) {
            (IpProtocol::Any, Some(svc_grp))
        } else {
            let p = parse_cidr_acl_protocol(tokens.get(idx)?, false, dialect)?;
            idx += 1;
            (p, None)
        };

    let (src_prefix, src_object_group) =
        if let Some(grp) = parse_acl_network_object_group(&tokens, &mut idx) {
            (None, Some(grp))
        } else {
            (parse_v4_endpoint(&tokens, &mut idx).ok()?, None)
        };
    let src_ports = parse_port_matcher(&tokens, &mut idx);
    let (dst_prefix, dst_object_group) =
        if let Some(grp) = parse_acl_network_object_group(&tokens, &mut idx) {
            (None, Some(grp))
        } else {
            (parse_v4_endpoint(&tokens, &mut idx).ok()?, None)
        };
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

pub(crate) fn parse_cidr_ipv6_acl_line(line: &str, dialect: IosDialect) -> Option<Ipv6AclLine> {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    let mut idx = 0;
    let sequence = if tokens
        .get(idx)
        .and_then(|t| t.parse::<u32>().ok())
        .is_some()
    {
        let seq = tokens[idx].parse::<u32>().ok()?;
        idx += 1;
        Some(seq)
    } else {
        None
    };

    let action = match *tokens.get(idx)? {
        "permit" => AclAction::Permit,
        "deny" => AclAction::Deny,
        _ => return None,
    };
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
        match tok {
            "log" => log = true,
            "fin" if protocol == IpProtocol::Tcp => tcp_bits |= TcpFlags::FIN,
            "syn" if protocol == IpProtocol::Tcp => tcp_bits |= TcpFlags::SYN,
            "rst" if protocol == IpProtocol::Tcp => tcp_bits |= TcpFlags::RST,
            "psh" if protocol == IpProtocol::Tcp => tcp_bits |= TcpFlags::PSH,
            "ack" if protocol == IpProtocol::Tcp => tcp_bits |= TcpFlags::ACK,
            "urg" if protocol == IpProtocol::Tcp => tcp_bits |= TcpFlags::URG,
            "established" if protocol == IpProtocol::Tcp => {
                tcp_bits |= TcpFlags::ACK | TcpFlags::RST;
            }
            num if matches!(protocol, IpProtocol::Icmp | IpProtocol::Icmpv6) => {
                let val = num.parse::<u8>().ok()?;
                if icmp_type.is_none() {
                    icmp_type = Some(val);
                } else if icmp_code.is_none() {
                    icmp_code = Some(val);
                } else {
                    return None;
                }
            }
            _ => return None,
        }
    }

    let tcp_flags = (tcp_bits != 0).then(|| TcpFlags::require_all(tcp_bits));
    Some((tcp_flags, icmp_type, icmp_code, log))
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
            let seq = line.sequence.unwrap_or_else(|| {
                u32::try_from(idx + 1)
                    .unwrap_or(u32::MAX / ACL_SEQ_STEP)
                    .saturating_mul(ACL_SEQ_STEP)
            });
            let text = format_cidr_ipv4_acl_line(line, seq, dialect);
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
            let seq = line.sequence.unwrap_or_else(|| {
                u32::try_from(idx + 1)
                    .unwrap_or(u32::MAX / ACL_SEQ_STEP)
                    .saturating_mul(ACL_SEQ_STEP)
            });
            let text = format_cidr_ipv6_acl_line(line, seq);
            add_line_f(tree, parent, &text)?;
        }
    }
    Ok(())
}

pub(crate) fn format_cidr_ipv4_acl_line(line: &AclLine, seq: u32, dialect: IosDialect) -> String {
    let (any_proto, grp_kw) = if dialect == IosDialect::CiscoXr {
        ("ipv4", "net-group")
    } else {
        ("ip", "addrgroup")
    };
    let mut parts = vec![
        seq.to_string(),
        match line.action {
            AclAction::Permit => "permit".to_string(),
            AclAction::Deny => "deny".to_string(),
        },
        line.service_object_group.as_ref().map_or_else(
            || match line.protocol {
                IpProtocol::Any => any_proto.to_string(),
                other => other.to_string(),
            },
            |grp| format!("object-group {grp}"),
        ),
        line.src_object_group.as_ref().map_or_else(
            || {
                line.src_prefix
                    .map_or_else(|| "any".to_string(), |p| p.to_string())
            },
            |grp| format!("{grp_kw} {grp}"),
        ),
    ];
    append_port_tokens(&mut parts, &line.src_ports);
    parts.push(line.dst_object_group.as_ref().map_or_else(
        || {
            line.dst_prefix
                .map_or_else(|| "any".to_string(), |p| p.to_string())
        },
        |grp| format!("{grp_kw} {grp}"),
    ));
    append_port_tokens(&mut parts, &line.dst_ports);
    append_acl_tail_tokens(
        &mut parts,
        line.tcp_flags,
        line.icmp_type,
        line.icmp_code,
        line.log,
    );
    parts.join(" ")
}

pub(crate) fn format_cidr_ipv6_acl_line(line: &Ipv6AclLine, seq: u32) -> String {
    let mut parts = vec![
        seq.to_string(),
        match line.action {
            AclAction::Permit => "permit".to_string(),
            AclAction::Deny => "deny".to_string(),
        },
        match line.protocol {
            IpProtocol::Any => "ipv6".to_string(),
            other => other.to_string(),
        },
        line.src_prefix
            .map_or_else(|| "any".to_string(), |p| p.to_string()),
    ];
    append_port_tokens(&mut parts, &line.src_ports);
    parts.push(
        line.dst_prefix
            .map_or_else(|| "any".to_string(), |p| p.to_string()),
    );
    append_port_tokens(&mut parts, &line.dst_ports);
    append_acl_tail_tokens(
        &mut parts,
        line.tcp_flags,
        line.icmp_type,
        line.icmp_code,
        line.log,
    );
    parts.join(" ")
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
        let bits = flags.value & flags.mask;
        for (bit, name) in [
            (TcpFlags::FIN, "fin"),
            (TcpFlags::SYN, "syn"),
            (TcpFlags::RST, "rst"),
            (TcpFlags::PSH, "psh"),
            (TcpFlags::ACK, "ack"),
            (TcpFlags::URG, "urg"),
        ] {
            if bits & bit != 0 {
                parts.push(name.to_string());
            }
        }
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
    let Some(rest) = text.strip_prefix("ip prefix-list ") else {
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
        let Some(seq_s) = tokens.get(idx + 1) else {
            return false;
        };
        let Ok(seq) = seq_s.parse::<u32>() else {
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

    let action = match tokens.get(idx).copied() {
        Some("permit") => AclAction::Permit,
        Some("deny") => AclAction::Deny,
        _ => return false,
    };
    idx += 1;

    let Some(prefix_s) = tokens.get(idx) else {
        return false;
    };
    let Ok(prefix) = prefix_s.parse::<IpPrefix>() else {
        return false;
    };
    idx += 1;

    let mut min_prefix_len = None;
    let mut max_prefix_len = None;
    while idx < tokens.len() {
        match tokens.get(idx).copied() {
            Some("ge") => {
                let Some(val) = tokens.get(idx + 1).and_then(|s| s.parse::<u8>().ok()) else {
                    return false;
                };
                min_prefix_len = Some(val);
                idx += 2;
            }
            Some("le") => {
                let Some(val) = tokens.get(idx + 1).and_then(|s| s.parse::<u8>().ok()) else {
                    return false;
                };
                max_prefix_len = Some(val);
                idx += 2;
            }
            Some("eq") if allow_bare_seq_and_eq => {
                let Some(val) = tokens.get(idx + 1).and_then(|s| s.parse::<u8>().ok()) else {
                    return false;
                };
                min_prefix_len = Some(val);
                max_prefix_len = Some(val);
                idx += 2;
            }
            _ => return false,
        }
    }

    model
        .defined_structures_mut()
        .insert(StructureId::new(StructureKind::PrefixList, name));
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
            let family = if dialect == IosDialect::AristaEos {
                match entry.prefix {
                    IpPrefix::V4(_) => "ip",
                    IpPrefix::V6(_) => "ipv6",
                }
            } else {
                "ip"
            };
            let mut line = format!("{family} prefix-list {}", pl.name);
            let seq = if dialect == IosDialect::ArubaAoscx {
                Some(
                    entry
                        .sequence
                        .unwrap_or_else(|| u32::try_from((idx + 1) * 10).unwrap_or(u32::MAX)),
                )
            } else {
                entry.sequence
            };
            if let Some(s) = seq {
                let _ = write!(line, " seq {s}");
            }
            let act = match entry.action {
                AclAction::Permit => "permit",
                AclAction::Deny => "deny",
            };
            let _ = write!(line, " {act} {}", entry.prefix);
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

/// Lowers an `ip extcommunity-list ...` line for IOS, EOS, or NX-OS.
pub(crate) fn lower_extcommunity_list_line(
    text: &str,
    dialect: IosDialect,
    model: &mut NeutralConfig,
) -> Option<String> {
    let rest = text.strip_prefix("ip extcommunity-list ")?;
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    let (expanded, name, mut idx) = match tokens.as_slice() {
        ["standard", name, ..] => (false, *name, 2),
        ["expanded" | "regexp", name, ..] => (true, *name, 2),
        [name, "permit" | "deny", ..] => {
            let is_exp = dialect == IosDialect::CiscoIos
                && name
                    .parse::<u16>()
                    .is_ok_and(|num| (100..=500).contains(&num));
            (is_exp, *name, 1)
        }
        _ => return None,
    };
    if dialect == IosDialect::CiscoNxos
        && tokens.get(idx) == Some(&"seq")
        && idx + 1 < tokens.len()
        && tokens[idx + 1].parse::<u32>().is_ok()
    {
        idx += 2;
    }
    let action = match tokens.get(idx).copied() {
        Some("permit") => AclAction::Permit,
        Some("deny") => AclAction::Deny,
        _ => return None,
    };
    let tail = tokens.get(idx + 1..)?;
    if tail.is_empty() {
        return None;
    }
    let communities = if expanded {
        vec![format!("extcomm:{}", tail.join(" "))]
    } else {
        parse_cisco_extcomm_literals(tail)?
    };
    model
        .defined_structures_mut()
        .insert(StructureId::new(StructureKind::CommunityList, name));
    let cl = model
        .policy_mut()
        .community_lists
        .entry(name.to_string())
        .or_insert_with(|| CommunityList {
            name: name.to_string(),
            expanded,
            entries: Vec::new(),
        });
    if dialect == IosDialect::CiscoIos {
        if expanded {
            cl.expanded = true;
        }
    } else {
        cl.expanded = expanded;
    }
    cl.entries.push(CommunityListEntry {
        action,
        communities,
    });
    Some(name.to_string())
}

/// Lowers an `ip community-list ...` line for IOS, EOS, or NX-OS.
pub(crate) fn lower_community_list_line(
    text: &str,
    dialect: IosDialect,
    model: &mut NeutralConfig,
) -> bool {
    let Some(rest) = text.strip_prefix("ip community-list ") else {
        return false;
    };
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    let (expanded, name, mut idx) = match tokens.as_slice() {
        ["standard", name, ..] => (false, *name, 2),
        ["expanded", name, ..] => (true, *name, 2),
        ["regexp", name, ..] if dialect == IosDialect::AristaEos => (true, *name, 2),
        [name, "permit" | "deny", ..] if dialect != IosDialect::CiscoNxos => (false, *name, 1),
        _ => return false,
    };
    if dialect == IosDialect::CiscoNxos
        && tokens.get(idx) == Some(&"seq")
        && idx + 1 < tokens.len()
        && tokens[idx + 1].parse::<u32>().is_ok()
    {
        idx += 2;
    }
    let action = match tokens.get(idx).copied() {
        Some("permit") => AclAction::Permit,
        Some("deny") => AclAction::Deny,
        _ => return false,
    };
    let communities: Vec<String> = tokens
        .get(idx + 1..)
        .unwrap_or(&[])
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    if communities.is_empty() {
        return false;
    }

    let cl = model
        .policy_mut()
        .community_lists
        .entry(name.to_string())
        .or_insert_with(|| CommunityList {
            name: name.to_string(),
            expanded,
            entries: Vec::new(),
        });
    if dialect == IosDialect::CiscoIos {
        if expanded {
            cl.expanded = true;
        }
    } else {
        cl.expanded = expanded;
    }
    cl.entries.push(CommunityListEntry {
        action,
        communities,
    });
    true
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
        let kind = if cl.expanded { "expanded" } else { "standard" };
        for (idx, entry) in cl.entries.iter().enumerate() {
            let act = match entry.action {
                AclAction::Permit => "permit",
                AclAction::Deny => "deny",
            };
            let line = if is_ext {
                let body = if cl.expanded {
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
                match dialect {
                    IosDialect::AristaEos if cl.expanded => {
                        format!("ip extcommunity-list regexp {} {act} {body}", cl.name)
                    }
                    IosDialect::AristaEos => {
                        format!("ip extcommunity-list {} {act} {body}", cl.name)
                    }
                    IosDialect::CiscoNxos => {
                        let seq = u32::try_from(idx + 1).unwrap_or(1).saturating_mul(10);
                        format!(
                            "ip extcommunity-list {kind} {} seq {seq} {act} {body}",
                            cl.name
                        )
                    }
                    _ => format!("ip extcommunity-list {kind} {} {act} {body}", cl.name),
                }
            } else {
                let body = entry.communities.join(" ");
                match dialect {
                    IosDialect::AristaEos if cl.expanded => {
                        format!("ip community-list regexp {} {act} {body}", cl.name)
                    }
                    IosDialect::AristaEos => {
                        format!("ip community-list {} {act} {body}", cl.name)
                    }
                    IosDialect::CiscoNxos => {
                        let seq = u32::try_from(idx + 1).unwrap_or(1).saturating_mul(10);
                        format!(
                            "ip community-list {kind} {} seq {seq} {act} {body}",
                            cl.name
                        )
                    }
                    _ => format!("ip community-list {kind} {} {act} {body}", cl.name),
                }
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
    model
        .defined_structures_mut()
        .insert(StructureId::new(StructureKind::RoutePolicy, name));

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
        if lower_route_map_child(
            child_text,
            name,
            dialect,
            &mut stmt,
            model.structure_references_mut(),
        ) {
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
    } else if dialect == IosDialect::CiscoNxos
        && let Some(ifaces_s) = child.strip_prefix("match interface ")
    {
        let ifaces: Vec<String> = ifaces_s
            .split_whitespace()
            .map(canonicalize_nxos_interface_name)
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
            for ap_name in names {
                stmt.match_as_path_lists.push(ap_name.to_string());
            }
            return true;
        }
    } else if let Some(w_s) = child.strip_prefix("set weight ")
        && let Ok(w) = w_s.trim().parse::<u32>()
    {
        stmt.set_weight = Some(w);
        return true;
    } else if let Some(lp_s) = child.strip_prefix("set local-preference ") {
        let trimmed_lp = lp_s.trim();
        if dialect != IosDialect::AristaEos {
            if let Some(plus) = trimmed_lp.strip_prefix('+')
                && let Ok(delta) = plus.parse::<u32>()
            {
                stmt.set_local_preference_op = Some(MetricOp::Add(delta));
                return true;
            }
            if let Some(minus) = trimmed_lp.strip_prefix('-')
                && let Ok(delta) = minus.parse::<u32>()
            {
                stmt.set_local_preference_op = Some(MetricOp::Subtract(delta));
                return true;
            }
        }
        if let Ok(lp) = trimmed_lp.parse::<u32>() {
            stmt.set_local_preference = Some(lp);
            return true;
        }
    } else if let Some(med_s) = child.strip_prefix("set metric ") {
        let trimmed_med = med_s.trim();
        if let Some(plus) = trimmed_med.strip_prefix('+')
            && let Ok(delta) = plus.parse::<u32>()
        {
            stmt.set_metric_op = Some(MetricOp::Add(delta));
            return true;
        }
        if let Some(minus) = trimmed_med.strip_prefix('-')
            && let Ok(delta) = minus.parse::<u32>()
        {
            stmt.set_metric_op = Some(MetricOp::Subtract(delta));
            return true;
        }
        if let Ok(med) = trimmed_med.parse::<u32>() {
            stmt.set_metric = Some(med);
            return true;
        }
    } else if let Some(nh_s) = child.strip_prefix("set ip next-hop ")
        && let Ok(nh) = nh_s.trim().parse::<IpAddr>()
    {
        stmt.set_next_hop = Some(nh);
        return true;
    } else if dialect == IosDialect::AristaEos
        && let Some(rest) = child.strip_prefix("set as-path match all replacement ")
        && let Ok(asn) = rest.trim().parse::<u32>()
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
    } else if dialect == IosDialect::AristaEos
        && let Some(rest) = child.strip_prefix("set community community-list ")
    {
        let tokens: Vec<&str> = rest.split_whitespace().collect();
        if let [cl_name, "delete"] = tokens.as_slice() {
            stmt.delete_communities.push((*cl_name).to_string());
            return true;
        }
    } else if let Some(rest) = child.strip_prefix("set community ") {
        let tokens: Vec<&str> = rest.split_whitespace().collect();
        if tokens.last() == Some(&"additive") && tokens.len() >= 2 {
            for tok in &tokens[..tokens.len() - 1] {
                stmt.add_communities.push((*tok).to_string());
            }
            return true;
        }
        if !tokens.is_empty() {
            stmt.set_communities = tokens.iter().map(|s| (*s).to_string()).collect();
            return true;
        }
    } else if let Some(rest) = child.strip_prefix("set comm-list ") {
        let tokens: Vec<&str> = rest.split_whitespace().collect();
        if let [cl_name, "delete"] = tokens.as_slice() {
            stmt.delete_communities.push((*cl_name).to_string());
            return true;
        }
    } else if let Some(origin_s) = child.strip_prefix("set origin ") {
        let origin = match origin_s.trim() {
            "igp" => Some(BgpOrigin::Igp),
            "egp" => Some(BgpOrigin::Egp),
            "incomplete" => Some(BgpOrigin::Incomplete),
            _ => None,
        };
        if let Some(o) = origin {
            stmt.set_origin = Some(o);
            return true;
        }
    } else if let Some(tag_s) = child.strip_prefix("set tag ")
        && let Ok(tag) = tag_s.trim().parse::<u32>()
    {
        stmt.set_tag = Some(tag);
        return true;
    } else if child == "continue" {
        stmt.continue_seq = Some(0);
        stmt.on_match = hier_config_ir::TermFlow::NextTerm {
            target_seq: None,
            match_original: true,
        };
        return true;
    } else if let Some(seq_s) = child.strip_prefix("continue ")
        && let Ok(seq) = seq_s.trim().parse::<u32>()
    {
        stmt.continue_seq = Some(seq);
        stmt.on_match = hier_config_ir::TermFlow::NextTerm {
            target_seq: if seq == 0 { None } else { Some(seq) },
            match_original: true,
        };
        return true;
    } else if dialect == IosDialect::CiscoIos
        && let Some(callee) = child
            .strip_prefix("call ")
            .or_else(|| child.strip_prefix("match policy-list "))
    {
        let callee = callee.trim();
        if !callee.is_empty() && !callee.contains(char::is_whitespace) {
            stmt.call_policy = Some(callee.to_string());
            refs.push(StructureRef {
                target: StructureId::new(StructureKind::RoutePolicy, callee),
                context: format!("route-map {rm_name} call"),
                line_text: Some(format!("call {callee}")),
            });
            return true;
        }
    } else if dialect == IosDialect::AristaEos
        && let Some(callee) = child.strip_prefix("sub-route-map ")
    {
        let callee = callee.trim();
        if !callee.is_empty() && !callee.contains(char::is_whitespace) {
            stmt.call_policy = Some(callee.to_string());
            push_ref(
                refs,
                StructureKind::RoutePolicy,
                callee,
                format!("route-map {rm_name} sub-route-map"),
                child,
            );
            return true;
        }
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
    for policy in policies.values() {
        if let Some(pfx) = skip_prefix
            && policy.name.starts_with(pfx)
        {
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
            let rm_id = add_line(
                tree,
                tree.root,
                &format!("route-map {} {act} {seq}", policy.name),
                dedup,
            )?;
            for pl in &stmt.match_prefix_lists {
                add_line(
                    tree,
                    rm_id,
                    &format!("match ip address prefix-list {pl}"),
                    dedup,
                )?;
            }
            if dialect == IosDialect::CiscoIos {
                for acl in &stmt.match_acls {
                    add_line(tree, rm_id, &format!("match ip address {acl}"), dedup)?;
                }
            }
            if dialect == IosDialect::CiscoNxos && !stmt.match_interfaces.is_empty() {
                add_line(
                    tree,
                    rm_id,
                    &format!("match interface {}", stmt.match_interfaces.join(" ")),
                    dedup,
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
                add_line(tree, rm_id, &format!("match {kw} {cl}"), dedup)?;
            }
            if dialect != IosDialect::CiscoNxos {
                for ap in &stmt.match_as_path_lists {
                    add_line(tree, rm_id, &format!("match as-path {ap}"), dedup)?;
                }
            }
            crate::eigrp_rip_codecs::emit_route_map_metric_and_source_protocol(
                tree, rm_id, stmt, dedup,
            )?;
            if let Some(w) = stmt.set_weight {
                add_line(tree, rm_id, &format!("set weight {w}"), dedup)?;
            }
            if dialect != IosDialect::AristaEos
                && let Some(op) = stmt.set_local_preference_op
            {
                let line = match op {
                    MetricOp::Set(n) => format!("set local-preference {n}"),
                    MetricOp::Add(n) => format!("set local-preference +{n}"),
                    MetricOp::Subtract(n) => format!("set local-preference -{n}"),
                };
                add_line(tree, rm_id, &line, dedup)?;
            } else if let Some(lp) = stmt.set_local_preference {
                add_line(tree, rm_id, &format!("set local-preference {lp}"), dedup)?;
            }
            if dialect == IosDialect::CiscoNxos {
                emit_route_map_as_path_and_nh(tree, rm_id, stmt, dialect, dedup)?;
                emit_route_map_metric(tree, rm_id, stmt, dedup)?;
            } else {
                emit_route_map_metric(tree, rm_id, stmt, dedup)?;
                emit_route_map_as_path_and_nh(tree, rm_id, stmt, dialect, dedup)?;
            }
            if dialect == IosDialect::AristaEos
                && let Some(asn) = stmt.set_as_path_replace_all
            {
                add_line(
                    tree,
                    rm_id,
                    &format!("set as-path match all replacement {asn}"),
                    dedup,
                )?;
            }
            emit_route_map_communities(tree, rm_id, stmt, dialect, dedup)?;
            if let Some(origin) = stmt.set_origin {
                let origin_s = match origin {
                    BgpOrigin::Igp => "igp",
                    BgpOrigin::Egp => "egp",
                    BgpOrigin::Incomplete => "incomplete",
                };
                add_line(tree, rm_id, &format!("set origin {origin_s}"), dedup)?;
            }
            if let Some(tag) = stmt.set_tag {
                add_line(tree, rm_id, &format!("set tag {tag}"), dedup)?;
            }
            if let Some(callee) = &stmt.call_policy {
                match dialect {
                    IosDialect::CiscoIos => {
                        add_line(tree, rm_id, &format!("call {callee}"), dedup)?;
                    }
                    IosDialect::AristaEos => {
                        add_line(tree, rm_id, &format!("sub-route-map {callee}"), dedup)?;
                    }
                    _ => {}
                }
            }
            if let Some(cont) = stmt.continue_seq {
                let line = if cont == 0 {
                    "continue".to_string()
                } else {
                    format!("continue {cont}")
                };
                add_line(tree, rm_id, &line, dedup)?;
            }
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
        let line = match op {
            MetricOp::Set(n) => format!("set metric {n}"),
            MetricOp::Add(n) => format!("set metric +{n}"),
            MetricOp::Subtract(n) => format!("set metric -{n}"),
        };
        add_line(tree, rm_id, &line, dedup)?;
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
            t.add_child(rm_id, &format!("set ip next-hop {nh}"), dedup, dedup)?;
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
            ["remote-as", asn_s] => {
                if let Ok(asn) = asn_s.parse::<u32>() {
                    $peer.remote_as = Some(asn);
                    true
                } else {
                    false
                }
            }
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
            ["ebgp-multihop", ttl_s] => {
                if let Ok(ttl) = ttl_s.parse::<u8>() {
                    $peer.ebgp_multihop = Some(ttl);
                    true
                } else {
                    false
                }
            }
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
            ["local-as", asn_s, rest @ ..] => {
                if let Ok(asn) = asn_s.parse::<u32>() {
                    $peer.local_as = Some(asn);
                    for tok in rest {
                        if *tok == "no-prepend" {
                            $peer.local_as_no_prepend = true;
                        } else if *tok == "replace-as" {
                            $peer.local_as_replace_as = true;
                        }
                    }
                    true
                } else {
                    false
                }
            }
            ["allowas-in"] => {
                $peer.allowas_in = Some(3);
                true
            }
            ["allowas-in", count_s] => {
                if let Ok(c) = count_s.parse::<u8>() {
                    $peer.allowas_in = Some(c);
                    true
                } else {
                    false
                }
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
            ["weight", w_s] => {
                if let Ok(w) = w_s.parse::<u32>() {
                    $peer.weight = Some(w);
                    true
                } else {
                    false
                }
            }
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
                $peer.enabled = false;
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
        if let Some(remote_as) = $peer.remote_as
            && pg_opt.and_then(|g| g.remote_as) != Some(remote_as)
        {
            emit_n(&format!("remote-as {remote_as}"))?;
        }
        if let Some(desc) = &$peer.description
            && pg_opt.and_then(|g| g.description.as_deref()) != Some(desc.as_str())
        {
            emit_n(&format!("description {desc}"))?;
        }
        if let Some(src) = &$peer.update_source
            && pg_opt.and_then(|g| g.update_source.as_deref()) != Some(src.as_str())
        {
            emit_n(&format!("update-source {src}"))?;
        }
        if let Some(ttl) = $peer.ebgp_multihop
            && pg_opt.and_then(|g| g.ebgp_multihop) != Some(ttl)
        {
            emit_n(&format!("ebgp-multihop {ttl}"))?;
        }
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
        if let Some(rm) = &$peer.export_policy
            && pg_opt.and_then(|g| g.export_policy.as_deref()) != Some(rm.as_str())
        {
            emit_n(&format!("route-map {rm} out"))?;
        }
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
        if let Some(cnt) = $peer.allowas_in
            && pg_opt.and_then(|g| g.allowas_in) != Some(cnt)
        {
            emit_n(&format!("allowas-in {cnt}"))?;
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
            if let Some(fl) = &$peer.filter_list_in
                && pg_opt.and_then(|g| g.filter_list_in.as_deref()) != Some(fl.as_str())
            {
                emit_n(&format!("filter-list {fl} in"))?;
            }
            if let Some(fl) = &$peer.filter_list_out
                && pg_opt.and_then(|g| g.filter_list_out.as_deref()) != Some(fl.as_str())
            {
                emit_n(&format!("filter-list {fl} out"))?;
            }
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
        if let Some(w) = $peer.weight
            && pg_opt.and_then(|g| g.weight) != Some(w)
        {
            emit_n(&format!("weight {w}"))?;
        }
        if let Some(dl) = &$peer.distribute_list_in
            && pg_opt.and_then(|g| g.distribute_list_in.as_deref()) != Some(dl.as_str())
        {
            emit_n(&format!("distribute-list {dl} in"))?;
        }
        if let Some(dl) = &$peer.distribute_list_out
            && pg_opt.and_then(|g| g.distribute_list_out.as_deref()) != Some(dl.as_str())
        {
            emit_n(&format!("distribute-list {dl} out"))?;
        }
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
    let dedup = dialect == IosDialect::CiscoIos;
    let is_ios = dialect == IosDialect::CiscoIos;
    let is_nxos = dialect == IosDialect::CiscoNxos;
    if let Some(rid) = proc.router_id {
        let kw = if is_ios || dialect == IosDialect::ArubaAoscx {
            "bgp router-id"
        } else {
            "router-id"
        };
        add_line(tree, parent_id, &format!("{kw} {rid}"), dedup)?;
    }
    if let Some(cid) = proc.confederation_id {
        let kw = if is_nxos {
            "confederation identifier"
        } else {
            "bgp confederation identifier"
        };
        add_line(tree, parent_id, &format!("{kw} {cid}"), dedup)?;
    }
    if !proc.confederation_peers.is_empty() {
        let peers = proc
            .confederation_peers
            .iter()
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join(" ");
        let kw = if is_nxos {
            "confederation peers"
        } else {
            "bgp confederation peers"
        };
        add_line(tree, parent_id, &format!("{kw} {peers}"), dedup)?;
    }
    if !is_nxos {
        for dyn_range in &proc.dynamic_peer_ranges {
            add_line(
                tree,
                parent_id,
                &format!(
                    "bgp listen range {} peer-group {}",
                    dyn_range.listen_range, dyn_range.peer_group
                ),
                dedup,
            )?;
        }
    }
    if is_nxos {
        if proc.multipath_relax {
            add_line(tree, parent_id, "bestpath as-path multipath-relax", false)?;
        }
        emit_bgp_nxos_med_and_lp(tree, parent_id, proc)?;
        return Ok(());
    }
    for (flag, line) in [
        (proc.multipath_relax, "bgp bestpath as-path multipath-relax"),
        (
            proc.bestpath_med_missing_as_worst,
            "bgp bestpath med missing-as-worst",
        ),
        (proc.deterministic_med, "bgp deterministic-med"),
        (proc.always_compare_med, "bgp always-compare-med"),
        (is_ios && proc.auto_summary, "auto-summary"),
    ] {
        if flag {
            add_line(tree, parent_id, line, dedup)?;
        }
    }
    if is_ios {
        for inj in &proc.conditional_injections {
            let suffix = if inj.copy_attributes {
                " copy-attributes"
            } else {
                ""
            };
            add_line(
                tree,
                parent_id,
                &format!(
                    "bgp inject-map {} exist-map {}{suffix}",
                    inj.inject_map, inj.exist_map
                ),
                true,
            )?;
        }
        if proc.redistribute_internal {
            add_line(tree, parent_id, "bgp redistribute-internal", true)?;
        }
        if let Some(limit) = proc.maxas_limit {
            add_line(tree, parent_id, &format!("bgp maxas-limit {limit}"), true)?;
        }
    }
    if let Some(lp) = proc.default_local_preference {
        add_line(
            tree,
            parent_id,
            &format!("bgp default local-preference {lp}"),
            dedup,
        )?;
    }
    emit_bgp_distance(tree, parent_id, proc, dialect)
}

/// Emits NX-OS BGP MED bestpath knobs and default local-preference.
pub(crate) fn emit_bgp_nxos_med_and_lp(
    tree: &mut Tree,
    parent_id: NodeId,
    proc: &BgpProcess,
) -> Result<(), RenderError> {
    for (flag, line) in [
        (
            proc.bestpath_med_missing_as_worst,
            "bestpath med missing-as-worst",
        ),
        (proc.deterministic_med, "bestpath med deterministic"),
        (proc.always_compare_med, "bestpath med always-compare-med"),
    ] {
        if flag {
            add_line_f(tree, parent_id, line)?;
        }
    }
    if let Some(lp) = proc.default_local_preference {
        add_line_f(tree, parent_id, &format!("default-local-preference {lp}"))?;
    }
    Ok(())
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
    let mp = proc
        .maximum_paths
        .or(if dedup { proc.maximum_paths_ebgp } else { None });
    if let Some(n) = mp {
        add_line(tree, parent_id, &format!("maximum-paths {n}"), dedup)?;
    }
    if dialect != IosDialect::ArubaAoscx {
        if let Some(n) = proc.maximum_paths_ibgp {
            add_line(tree, parent_id, &format!("maximum-paths ibgp {n}"), dedup)?;
        }
        if let Some(n) = proc.maximum_paths_eibgp {
            add_line(tree, parent_id, &format!("maximum-paths eibgp {n}"), dedup)?;
        }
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
    if !pg.enabled {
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
    if !nbr.enabled && pg.is_none_or(|g| g.enabled) {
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

/// Parses the next-hop + optional AD / `tag` / `track` tail of a static route.
pub(crate) fn parse_route_tail(tokens: &[&str], dialect: IosDialect) -> Option<ParsedRouteTail> {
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

    while idx < tokens.len() {
        if tokens[idx] == "tag" && idx + 1 < tokens.len() {
            tag = Some(tokens[idx + 1].parse::<u32>().ok()?);
            idx += 2;
        } else if dialect != IosDialect::CiscoXr && tokens[idx] == "track" && idx + 1 < tokens.len()
        {
            track_id = Some(tokens[idx + 1].parse::<u32>().ok()?);
            idx += 2;
        } else if admin_distance.is_none()
            && let Ok(ad) = tokens[idx].parse::<u8>()
        {
            admin_distance = Some(ad);
            idx += 1;
        } else {
            return None;
        }
    }

    Some((next_hop, admin_distance, tag, track_id))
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
    let dedup = dialect == IosDialect::CiscoIos;
    let enable_line = if dialect == IosDialect::CiscoIos {
        let v6_only = iface.ipv4_addresses().is_empty() && !iface.ipv6_addresses().is_empty();
        let enable_prefix = if v6_only {
            "ipv6 router isis"
        } else {
            "ip router isis"
        };
        match cfg.process_tag.as_deref() {
            Some(tag) if !tag.is_empty() && tag != DEFAULT_VRF => format!("{enable_prefix} {tag}"),
            _ => enable_prefix.to_string(),
        }
    } else {
        let tag = cfg
            .process_tag
            .as_deref()
            .filter(|t| !t.is_empty())
            .unwrap_or(DEFAULT_VRF);
        format!("isis enable {tag}")
    };
    add_line(tree, parent, &enable_line, dedup)?;
    if let Some(level) = cfg.level {
        add_line(
            tree,
            parent,
            &format!(
                "isis circuit-type {}",
                format_isis_level(level, dialect == IosDialect::CiscoIos)
            ),
            dedup,
        )?;
    }
    match (cfg.metric_l1, cfg.metric_l2) {
        (Some(m1), Some(m2)) if m1 == m2 => {
            add_line(tree, parent, &format!("isis metric {m1}"), dedup)?;
        }
        (m1, m2) => {
            if let Some(m) = m1 {
                add_line(tree, parent, &format!("isis metric {m} level-1"), dedup)?;
            }
            if let Some(m) = m2 {
                add_line(tree, parent, &format!("isis metric {m} level-2"), dedup)?;
            }
        }
    }
    if let Some(net_type) = cfg.network_type {
        let line = match net_type {
            IsisNetworkType::PointToPoint => "isis network point-to-point",
            IsisNetworkType::Broadcast => "isis network broadcast",
        };
        add_line(tree, parent, line, dedup)?;
    }
    if cfg.passive {
        tree.add_child(parent, "isis passive", dedup, dedup)?;
    }
    if let Some(key) = &cfg.authentication_key {
        let line = if dialect == IosDialect::CiscoIos {
            format!("isis password {}", key.reveal())
        } else {
            format!("isis authentication key {}", key.reveal())
        };
        add_line(tree, parent, &line, dedup)?;
    }
    Ok(())
}

/// Lowers a child line of `router ospf` for Cisco IOS or Arista EOS.
#[allow(clippy::too_many_lines)]
pub(crate) fn lower_ospf_child(child: &str, proc: &mut OspfProcess, dialect: IosDialect) -> bool {
    let canon_iface = |raw: &str| match dialect {
        IosDialect::AristaEos => canonicalize_eos_interface_name(raw),
        _ => canonicalize_interface_name(raw),
    };
    if let Some(rid_s) = child.strip_prefix("router-id ")
        && let Ok(rid) = rid_s.trim().parse::<Ipv4Addr>()
    {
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
            [cidr, "area", area_s] if dialect == IosDialect::AristaEos => {
                cidr.parse::<Ipv4Prefix>().ok().zip(parse_ospf_area(area_s))
            }
            [ip_s, wc_s, "area", area_s] => {
                if let (Ok(ip), Ok(wc), Some(area)) = (
                    ip_s.parse::<Ipv4Addr>(),
                    wc_s.parse::<Ipv4Addr>(),
                    parse_ospf_area(area_s),
                ) && let Some(len) = wildcard_to_prefix_len(wc)
                    && let Ok(p) = Ipv4Prefix::new(ip, len)
                {
                    Some((p, area))
                } else {
                    None
                }
            }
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
        if tokens.len() == 2
            && let Some(area) = parse_ospf_area(tokens[0])
        {
            match tokens[1] {
                "stub" => {
                    proc.areas
                        .entry(area)
                        .or_insert(OspfArea {
                            id: area,
                            stub: false,
                            nssa: false,
                        })
                        .stub = true;
                    return true;
                }
                "nssa" => {
                    proc.areas
                        .entry(area)
                        .or_insert(OspfArea {
                            id: area,
                            stub: false,
                            nssa: false,
                        })
                        .nssa = true;
                    return true;
                }
                _ => {}
            }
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

/// Parses `channel-group <id> mode ...` and returns `<id>`.
pub(crate) fn parse_channel_group(text: &str) -> Option<u32> {
    let rest = text.strip_prefix("channel-group ")?;
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    if tokens.len() >= 3 && tokens[1] == "mode" {
        tokens[0].parse::<u32>().ok()
    } else {
        None
    }
}

/// Lowers interface L2 switchport, LAG, PBR, and ACL binding lines for IOS, EOS, or NX-OS.
#[allow(clippy::too_many_lines)]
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
        _ => {}
    }
    if let Some(rest) = text.strip_prefix("switchport access vlan ") {
        if let Ok(vid) = rest.trim().parse::<u16>()
            && (!is_ios || (1..=4094).contains(&vid))
        {
            iface.l2_mut().access_vlan = Some(vid);
            push_ref(
                refs,
                StructureKind::Vlan,
                vid.to_string(),
                format!("interface {iface_name} access_vlan"),
                text,
            );
            return true;
        }
        return false;
    }
    if let Some(rest) = text.strip_prefix("switchport trunk native vlan ") {
        if let Ok(vid) = rest.trim().parse::<u16>()
            && (!is_ios || (1..=4094).contains(&vid))
        {
            iface.l2_mut().native_vlan = Some(vid);
            push_ref(
                refs,
                StructureKind::Vlan,
                vid.to_string(),
                format!("interface {iface_name} native_vlan"),
                text,
            );
            return true;
        }
        return false;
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
    if let Some(rest) = v6_rest {
        return lower_access_group(rest, text, iface_name, iface, refs, true, dialect);
    }
    false
}

/// Lowers interface L3 (description, shutdown, VRF, MTU, IPv4/IPv6 addresses, uRPF) for EOS or NX-OS.
#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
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
    if text == "no snmp trap link-status" {
        iface.protocols_mut().snmp_trap_link_status = Some(false);
        return true;
    }
    if text == "snmp trap link-status" {
        iface.protocols_mut().snmp_trap_link_status = Some(true);
        return true;
    }
    if lower_ios_urpf_line(text, iface) {
        return true;
    }
    if text == "shutdown" {
        iface.enabled = false;
        return true;
    }
    if text == "no shutdown" {
        iface.enabled = true;
        return true;
    }
    let vrf_rest = if dialect == IosDialect::CiscoNxos {
        text.strip_prefix("vrf member ")
    } else {
        text.strip_prefix("vrf forwarding ")
            .or_else(|| text.strip_prefix("vrf "))
    };
    if let Some(rest) = vrf_rest {
        let vrf_name = rest.trim();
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
    if let Some(rest) = text.strip_prefix("mtu ") {
        if let Ok(mtu) = rest.trim().parse::<u32>() {
            iface.mtu = Some(mtu);
            return true;
        }
        return false;
    }
    if let Some(rest) = text.strip_prefix("ip address ") {
        if dialect == IosDialect::AristaEos
            && let Some(donor) = rest.strip_prefix("unnumbered ").map(str::trim)
            && !donor.is_empty()
        {
            iface.l3_mut().unnumbered_donor = Some(canonicalize_eos_interface_name(donor));
            return false;
        }
        let effective = if dialect == IosDialect::AristaEos {
            rest.strip_prefix("virtual ").unwrap_or(rest).trim()
        } else {
            rest
        };
        let tokens: Vec<&str> = effective.split_whitespace().collect();
        if let Some(first) = tokens.first()
            && let Ok(prefix) = first.parse::<Ipv4Prefix>()
            && (tokens.len() == 1 || (tokens.len() == 2 && tokens[1] == "secondary"))
        {
            iface.l3_mut().ipv4_addresses.push(prefix);
            return true;
        }
        if dialect == IosDialect::AristaEos
            && tokens.len() >= 2
            && (tokens.len() == 2 || (tokens.len() == 3 && tokens[2] == "secondary"))
            && let (Ok(ip), Ok(mask)) =
                (tokens[0].parse::<Ipv4Addr>(), tokens[1].parse::<Ipv4Addr>())
            && let Some(len) = mask_to_prefix_len(mask)
            && let Ok(prefix) = Ipv4Prefix::new(ip, len)
        {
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
            return false;
        }
        if text == "ipv6 enable" {
            iface.l3_mut().ipv4_forwarding_enabled = true;
            return false;
        }
        if let Some(rest) = text.strip_prefix("ip virtual-router address ") {
            let tok = rest.trim();
            if let Ok(prefix) = tok.parse::<Ipv4Prefix>() {
                iface.l3_mut().ipv4_addresses.push(prefix);
                return true;
            }
            if let Ok(ip) = tok.parse::<Ipv4Addr>() {
                let prefix_len = iface
                    .ipv4_addresses()
                    .first()
                    .copied()
                    .map_or(32, Ipv4Prefix::prefix_len);
                if let Ok(prefix) = Ipv4Prefix::new(ip, prefix_len) {
                    iface.l3_mut().ipv4_addresses.push(prefix);
                    return true;
                }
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
        let tokens: Vec<&str> = effective.split_whitespace().collect();
        if tokens.len() == 1
            && let Ok(prefix) = tokens[0].parse::<Ipv6Prefix>()
        {
            iface.l3_mut().ipv6_addresses.push(prefix);
            return true;
        }
        return false;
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
    if let Some(mode) = iface.switchport_mode() {
        let cmd = match mode {
            SwitchportMode::Access => "switchport mode access",
            SwitchportMode::Trunk => "switchport mode trunk",
            SwitchportMode::Routed => "no switchport",
        };
        add_line(tree, parent, cmd, dedup)?;
    }
    if let Some(vid) = iface.access_vlan() {
        add_line(
            tree,
            parent,
            &format!("switchport access vlan {vid}"),
            dedup,
        )?;
    }
    if !is_subinterface && let Some(vid) = iface.native_vlan() {
        add_line(
            tree,
            parent,
            &format!("switchport trunk native vlan {vid}"),
            dedup,
        )?;
    }
    if let Some(allowed) = iface.allowed_vlans() {
        add_line(
            tree,
            parent,
            &format!(
                "switchport trunk allowed vlan {}",
                format_vlan_ranges(&allowed.to_btree_set())
            ),
            dedup,
        )?;
    }
    if let Some(bundle) = &iface.bundle_id {
        let group_num = if dedup {
            Some(
                bundle
                    .find(|c: char| c.is_ascii_digit())
                    .map_or_else(|| bundle.as_ref(), |idx| &bundle[idx..]),
            )
        } else {
            let idx = bundle
                .rfind(|c: char| !c.is_ascii_digit())
                .map_or(0, |i| i + 1);
            let digits = &bundle[idx..];
            (!digits.is_empty()).then_some(digits)
        };
        if let Some(num) = group_num {
            add_line(
                tree,
                parent,
                &format!("channel-group {num} mode active"),
                dedup,
            )?;
        }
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
    for (idx, addr) in iface.ipv4_addresses().iter().enumerate() {
        let cmd = if idx == 0 {
            format!("ip address {addr}")
        } else {
            format!("ip address {addr} secondary")
        };
        add_line_f(tree, parent, &cmd)?;
    }
    for addr in iface.ipv6_addresses() {
        add_line_f(tree, parent, &format!("ipv6 address {addr}"))?;
    }
    if dialect == IosDialect::CiscoNxos && iface.ipv4_forwarding_enabled() {
        tree.add_child(parent, "ip forward", false, false)?;
    }
    if let Some(acl) = iface.ingress_ipv4_acl() {
        add_line_f(tree, parent, &format!("ip access-group {acl} in"))?;
    }
    if let Some(acl) = iface.egress_ipv4_acl() {
        add_line_f(tree, parent, &format!("ip access-group {acl} out"))?;
    }
    let v6_kw = if dialect == IosDialect::CiscoNxos {
        "ipv6 traffic-filter"
    } else {
        "ipv6 access-group"
    };
    if let Some(acl) = iface.ingress_ipv6_acl() {
        add_line_f(tree, parent, &format!("{v6_kw} {acl} in"))?;
    }
    if dialect == IosDialect::CiscoNxos
        && let Some(pbr) = iface.pbr_policy()
    {
        add_line_f(tree, parent, &format!("ip policy route-map {pbr}"))?;
    }
    if let Some(acl) = iface.egress_ipv6_acl() {
        add_line_f(tree, parent, &format!("{v6_kw} {acl} out"))?;
    }
    if dialect == IosDialect::AristaEos
        && let Some(pbr) = iface.pbr_policy()
    {
        add_line_f(tree, parent, &format!("ip policy route-map {pbr}"))?;
    }
    emit_ios_urpf_line(tree, parent, iface, false)?;
    match iface.snmp_trap_link_status() {
        Some(false) => {
            tree.add_child(parent, "no snmp trap link-status", false, false)?;
        }
        Some(true) => {
            tree.add_child(parent, "snmp trap link-status", false, false)?;
        }
        None => {}
    }
    if !iface.enabled {
        add_line_f(tree, parent, "shutdown")?;
    }
    Ok(())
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
    if let Some(rid_s) = child
        .strip_prefix("bgp router-id ")
        .or_else(|| child.strip_prefix("router-id "))
        && let Ok(rid) = rid_s.trim().parse::<Ipv4Addr>()
    {
        proc.router_id = Some(rid);
        return true;
    }
    if let Some(cid_s) = child.strip_prefix("bgp confederation identifier ")
        && let Ok(cid) = cid_s.trim().parse::<u32>()
    {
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
        match tokens.as_slice() {
            [prefix_s, "peer-group", pg_name, tail @ ..] => {
                if let Ok(listen_range) = prefix_s.parse::<IpPrefix>() {
                    if let ["remote-as", asn_s, ..] = tail
                        && let Ok(asn) = asn_s.parse::<u32>()
                    {
                        proc.peer_groups
                            .entry((*pg_name).to_string())
                            .or_insert_with(|| BgpPeerGroup::new(*pg_name))
                            .remote_as = Some(asn);
                    } else if dialect == IosDialect::CiscoIos && !tail.is_empty() {
                        return false;
                    }
                    proc.dynamic_peer_ranges.push(BgpDynamicPeerRange {
                        listen_range,
                        peer_group: (*pg_name).to_string(),
                    });
                    return true;
                }
            }
            [prefix_s, "peer", "group", pg_name, tail @ ..] if dialect == IosDialect::AristaEos => {
                if let Ok(listen_range) = prefix_s.parse::<IpPrefix>() {
                    if let ["remote-as", asn_s, ..] = tail
                        && let Ok(asn) = asn_s.parse::<u32>()
                    {
                        proc.peer_groups
                            .entry((*pg_name).to_string())
                            .or_insert_with(|| BgpPeerGroup::new(*pg_name))
                            .remote_as = Some(asn);
                    }
                    proc.dynamic_peer_ranges.push(BgpDynamicPeerRange {
                        listen_range,
                        peer_group: (*pg_name).to_string(),
                    });
                    return true;
                }
            }
            _ => {}
        }
    }
    match child {
        "bgp bestpath as-path multipath-relax" => {
            proc.multipath_relax = true;
            return true;
        }
        "no bgp bestpath as-path multipath-relax" => {
            proc.multipath_relax = false;
            return true;
        }
        "bgp bestpath med missing-as-worst" => {
            proc.bestpath_med_missing_as_worst = true;
            return true;
        }
        "no bgp bestpath med missing-as-worst" => {
            proc.bestpath_med_missing_as_worst = false;
            return true;
        }
        "bgp deterministic-med" => {
            proc.deterministic_med = true;
            return true;
        }
        "no bgp deterministic-med" => {
            proc.deterministic_med = false;
            return true;
        }
        "bgp always-compare-med" => {
            proc.always_compare_med = true;
            return true;
        }
        "no bgp always-compare-med" => {
            proc.always_compare_med = false;
            return true;
        }
        "auto-summary" if dialect == IosDialect::CiscoIos => {
            proc.auto_summary = true;
            return true;
        }
        "no auto-summary" if dialect == IosDialect::CiscoIos => {
            proc.auto_summary = false;
            return true;
        }
        "bgp redistribute-internal" if dialect == IosDialect::CiscoIos => {
            proc.redistribute_internal = true;
            return true;
        }
        "no bgp redistribute-internal" if dialect == IosDialect::CiscoIos => {
            proc.redistribute_internal = false;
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
                let copy_attributes = tokens.len() == 4;
                proc.conditional_injections.push(BgpConditionalInjection {
                    inject_map: (*inject_map).to_string(),
                    exist_map: (*exist_map).to_string(),
                    copy_attributes,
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
        if let Some(limit_s) = child.strip_prefix("bgp maxas-limit ")
            && let Ok(limit) = limit_s.trim().parse::<u32>()
        {
            proc.maxas_limit = Some(limit);
            return true;
        }
    }
    if let Some(lp_s) = child.strip_prefix("bgp default local-preference ")
        && let Ok(lp) = lp_s.trim().parse::<u32>()
    {
        proc.default_local_preference = Some(lp);
        return true;
    }
    if let Some(rest) = child.strip_prefix("distance bgp ") {
        let tokens: Vec<&str> = rest.split_whitespace().collect();
        if let [ebgp_s, ibgp_s, local_s] = tokens.as_slice()
            && let (Ok(ebgp), Ok(ibgp), Ok(local)) = (
                ebgp_s.parse::<u8>(),
                ibgp_s.parse::<u8>(),
                local_s.parse::<u8>(),
            )
        {
            proc.distance_ebgp = Some(ebgp);
            proc.distance_ibgp = Some(ibgp);
            proc.distance_local = Some(local);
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
        if let Some(hook) = redistribute_hook {
            return hook(rest, child, proc, refs);
        }
        return lower_bgp_redistribute_basic(rest, child, proc, refs);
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
    match tokens.as_slice() {
        [ip_s, "mask", mask_s] | [ip_s, "mask", mask_s, "route-map", _] => {
            if let (Ok(ip), Ok(mask)) = (ip_s.parse::<Ipv4Addr>(), mask_s.parse::<Ipv4Addr>())
                && let Some(len) = mask_to_prefix_len(mask)
                && let Ok(prefix) = Ipv4Prefix::new(ip, len)
            {
                let canon = IpPrefix::V4(prefix.canonical());
                proc.networks.push(canon);
                if let [_, "mask", _, "route-map", rm] = tokens.as_slice() {
                    proc.network_policies.insert(canon, (*rm).to_string());
                    push_ref(
                        refs,
                        StructureKind::RoutePolicy,
                        *rm,
                        format!("router bgp {} network route-map", proc.local_as),
                        full_line,
                    );
                }
                return true;
            }
        }
        [cidr] | [cidr, "route-map", _] => {
            let parsed_pfx = cidr
                .parse::<IpPrefix>()
                .ok()
                .map(IpPrefix::canonical)
                .or_else(|| {
                    if dialect != IosDialect::CiscoIos {
                        return None;
                    }
                    let ip = cidr.parse::<Ipv4Addr>().ok()?;
                    let first = ip.octets()[0];
                    let len = if first < 128 {
                        8
                    } else if first < 192 {
                        16
                    } else {
                        24
                    };
                    Ipv4Prefix::new(ip, len)
                        .ok()
                        .map(|p| IpPrefix::V4(p.canonical()))
                });
            if let Some(canon) = parsed_pfx {
                proc.networks.push(canon);
                if let [_, "route-map", rm] = tokens.as_slice() {
                    proc.network_policies.insert(canon, (*rm).to_string());
                    push_ref(
                        refs,
                        StructureKind::RoutePolicy,
                        *rm,
                        format!("router bgp {} network route-map", proc.local_as),
                        full_line,
                    );
                }
                return true;
            }
        }
        _ => {}
    }
    false
}

fn lower_bgp_aggregate_line(rest: &str, dialect: IosDialect, proc: &mut BgpProcess) -> bool {
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    match tokens.as_slice() {
        [cidr] => {
            if let Ok(prefix) = cidr.parse::<IpPrefix>() {
                proc.aggregates.push(BgpAggregate {
                    prefix,
                    summary_only: false,
                    aggregator: None,
                    attribute_policy: None,
                });
                return true;
            }
        }
        [cidr, "summary-only"] => {
            if let Ok(prefix) = cidr.parse::<IpPrefix>() {
                proc.aggregates.push(BgpAggregate {
                    prefix,
                    summary_only: true,
                    aggregator: None,
                    attribute_policy: None,
                });
                return true;
            }
        }
        [cidr, tail @ ..]
            if dialect == IosDialect::AristaEos && tail.contains(&"advertise-only") =>
        {
            if let Ok(prefix) = cidr.parse::<IpPrefix>() {
                let canon = prefix.canonical();
                let summary_only = tail.contains(&"summary-only");
                if let Some(existing) = proc.aggregates.iter_mut().find(|a| a.prefix == canon) {
                    existing.summary_only |= summary_only;
                } else {
                    proc.aggregates.push(BgpAggregate {
                        prefix: canon,
                        summary_only,
                        aggregator: None,
                        attribute_policy: None,
                    });
                }
                proc.advertise_only_aggregates.insert(canon);
                return tail
                    .iter()
                    .all(|t| matches!(*t, "advertise-only" | "summary-only"));
            }
        }
        [ip_s, mask_s] | [ip_s, mask_s, "summary-only"] if dialect == IosDialect::CiscoIos => {
            if let (Ok(ip), Ok(mask)) = (ip_s.parse::<Ipv4Addr>(), mask_s.parse::<Ipv4Addr>())
                && let Some(len) = mask_to_prefix_len(mask)
                && let Ok(prefix) = Ipv4Prefix::new(ip, len)
            {
                proc.aggregates.push(BgpAggregate {
                    prefix: IpPrefix::V4(prefix.canonical()),
                    summary_only: tokens.len() == 3,
                    aggregator: None,
                    attribute_policy: None,
                });
                return true;
            }
        }
        _ => {}
    }
    false
}

fn lower_bgp_max_paths_line(rest: &str, dialect: IosDialect, proc: &mut BgpProcess) -> bool {
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    match tokens.as_slice() {
        ["ebgp", n_s] if dialect == IosDialect::CiscoIos => {
            if let Ok(n) = n_s.parse::<u32>() {
                proc.maximum_paths_ebgp = Some(n);
                return true;
            }
        }
        ["ibgp", n_s, rest_tail @ ..]
            if dialect == IosDialect::AristaEos || rest_tail.is_empty() =>
        {
            if let Ok(n) = n_s.parse::<u32>() {
                proc.maximum_paths_ibgp = Some(n);
                return true;
            }
        }
        ["eibgp", n_s, rest_tail @ ..]
            if dialect == IosDialect::AristaEos || rest_tail.is_empty() =>
        {
            if let Ok(n) = n_s.parse::<u32>() {
                proc.maximum_paths_eibgp = Some(n);
                return true;
            }
        }
        [n_s, rest_tail @ ..] if dialect == IosDialect::AristaEos || rest_tail.is_empty() => {
            if let Ok(n) = n_s.parse::<u32>() {
                proc.maximum_paths = Some(n);
                return true;
            }
        }
        _ => {}
    }
    false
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
fn canonicalize_acl_line_cow(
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
    let dedup = dialect == IosDialect::CiscoIos;
    let inactive_cmd = if matches!(dialect, IosDialect::AristaEos | IosDialect::CiscoNxos) {
        "state suspend"
    } else {
        "shutdown"
    };
    for vlan in model.vlans().into_iter().flat_map(BTreeMap::values) {
        let node = add_line(tree, tree.root, &format!("vlan {}", vlan.id), dedup)?;
        if let Some(name) = &vlan.name {
            add_line(tree, node, &format!("name {name}"), dedup)?;
        }
        if !vlan.active {
            add_line(tree, node, inactive_cmd, dedup)?;
        }
        if dialect == IosDialect::AristaEos
            && let Some(ext) = &vlan.extensions
        {
            for tg in &ext.trunk_groups {
                add_line(tree, node, &format!("trunk group {tg}"), false)?;
            }
        }
        if dialect == IosDialect::CiscoNxos {
            if let Some(ext) = &vlan.extensions {
                if let Some(ref mode) = ext.private_vlan_mode {
                    add_line(tree, node, &format!("private-vlan {mode}"), false)?;
                }
                if let Some(ref assoc) = ext.private_vlan_association {
                    add_line(
                        tree,
                        node,
                        &format!("private-vlan association {assoc}"),
                        false,
                    )?;
                }
            }
            if let Some(vni) = model
                .vxlan_vnis()
                .into_iter()
                .flat_map(BTreeMap::values)
                .find(|v| !v.is_l3 && v.vlan == Some(vlan.id))
            {
                add_line(tree, node, &format!("vn-segment {}", vni.vni), false)?;
            }
        }
        if dialect == IosDialect::ArubaAoscx
            && model
                .multicast()
                .and_then(|m| m.igmp_snooping_vlans.get(&vlan.id))
                .is_some_and(|s| s.enabled)
        {
            add_line(tree, node, "ip igmp snooping enable", false)?;
        }
    }
    Ok(())
}

/// Emits VRF stanzas for IOS, EOS, XR, or AOS-CX.
pub(crate) fn emit_vrfs(
    tree: &mut Tree,
    model: &NeutralConfig,
    dialect: IosDialect,
) -> Result<(), RenderError> {
    let dedup = dialect == IosDialect::CiscoIos;
    let hdr_prefix = match dialect {
        IosDialect::CiscoIos => "vrf definition",
        IosDialect::AristaEos => "vrf instance",
        _ => "vrf",
    };
    for vrf in model.vrfs.values() {
        let node = add_line(
            tree,
            tree.root,
            &format!("{hdr_prefix} {}", vrf.name),
            dedup,
        )?;
        if let Some(desc) = &vrf.description {
            add_line(tree, node, &format!("description {desc}"), dedup)?;
        }
        if dialect != IosDialect::CiscoXr
            && let Some(rd) = &vrf.route_distinguisher
        {
            add_line(tree, node, &format!("rd {rd}"), dedup)?;
        }
        if matches!(dialect, IosDialect::CiscoIos | IosDialect::AristaEos) {
            for rt in &vrf.import_route_targets {
                add_line(tree, node, &format!("route-target import {rt}"), dedup)?;
            }
            for rt in &vrf.export_route_targets {
                add_line(tree, node, &format!("route-target export {rt}"), dedup)?;
            }
        }
        if dialect == IosDialect::CiscoIos {
            for af in ["address-family ipv4", "address-family ipv6"] {
                let ctx = format!("vrf {} {af}", vrf.name);
                if model.structure_references.as_deref().is_some_and(|refs| {
                    refs.iter()
                        .any(|r| r.target.kind == StructureKind::Vrf && r.context == ctx)
                }) {
                    add_line(tree, node, af, true)?;
                }
            }
            crate::ospf_vrf_codecs::emit_ios_vrf_leak_children(tree, node, &vrf.name, model)?;
        } else if dialect == IosDialect::CiscoXr {
            crate::ospf_vrf_codecs::emit_xr_vrf_leak_children(tree, node, vrf, model)?;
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
    let dedup = dialect == IosDialect::CiscoIos;
    let is_xr = dialect == IosDialect::CiscoXr;
    for cm in qos_maps.values() {
        let mode = match cm.match_mode {
            hier_config_ir::QosClassMatchMode::MatchAll => "match-all",
            hier_config_ir::QosClassMatchMode::MatchAny => "match-any",
        };
        let header = if is_xr {
            match &cm.class_type {
                Some(ct) => format!("class-map type {ct} {mode} {}", cm.name),
                None => format!("class-map {mode} {}", cm.name),
            }
        } else {
            format!("class-map {mode} {}", cm.name)
        };
        let parent = add_line(tree, tree.root, &header, dedup)?;
        if !is_xr && let Some(desc) = &cm.description {
            add_line(tree, parent, &format!("description {desc}"), dedup)?;
        }
        for clause in &cm.clauses {
            let prefix = if is_xr && clause.negated {
                "match not"
            } else {
                "match"
            };
            let line = match &clause.criterion {
                hier_config_ir::QosMatchCriterion::Dscp(vals) => {
                    let s = vals
                        .iter()
                        .map(|&v| format_dscp_value(v))
                        .collect::<Vec<_>>()
                        .join(" ");
                    Some(format!("{prefix} dscp {s}"))
                }
                hier_config_ir::QosMatchCriterion::Cos(vals) => {
                    let s = vals.iter().map(u8::to_string).collect::<Vec<_>>().join(" ");
                    Some(format!("{prefix} cos {s}"))
                }
                hier_config_ir::QosMatchCriterion::Precedence(vals) if is_xr => {
                    let s = vals.iter().map(u8::to_string).collect::<Vec<_>>().join(" ");
                    Some(format!("{prefix} precedence {s}"))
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
                    let s = vals
                        .iter()
                        .map(u16::to_string)
                        .collect::<Vec<_>>()
                        .join(" ");
                    Some(format!("{prefix} qos-group {s}"))
                }
                _ => None,
            };
            if let Some(l) = line {
                add_line(tree, parent, &l, dedup)?;
            }
        }
        if is_xr {
            add_line(tree, parent, "end-class-map", false)?;
        }
    }
    Ok(())
}
