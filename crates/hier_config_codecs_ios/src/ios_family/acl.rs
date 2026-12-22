#[allow(clippy::wildcard_imports)]
use super::*;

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
        .entry_mut_or_insert_with(name, || IpAccessList {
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
        .entry_mut_or_insert_with(name, || Ipv6AccessList {
            name: name.to_string(),
            lines: Vec::new(),
        });
    lower_acl_leaf_children(tree, node_id, consumed, &mut acl.lines, &mut parse_line);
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
    let (tcp_flags, icmp_type, icmp_code, dscps, log) =
        parse_cidr_acl_tail(&tokens[idx..], protocol)?;

    Some(AclLine {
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
        dscps,
        ..crate::codec_util::blank_acl_line(sequence, action, protocol)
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

fn parse_v6_acl_endpoint_or_group(
    tokens: &[&str],
    idx: &mut usize,
) -> Option<(Option<Ipv6Prefix>, Option<String>)> {
    if let Some(grp) = parse_acl_network_object_group(tokens, idx) {
        Some((None, Some(grp)))
    } else {
        Some((parse_v6_endpoint(tokens, idx).ok()?, None))
    }
}

pub(crate) fn parse_cidr_ipv6_acl_line(line: &str, dialect: IosDialect) -> Option<Ipv6AclLine> {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    let (sequence, mut idx) = parse_acl_sequence(&tokens);
    let action = parse_acl_action(tokens.get(idx)?)?;
    idx += 1;

    let (protocol, service_object_group) =
        if let Some(svc_grp) = parse_acl_service_object_group(&tokens, &mut idx) {
            (IpProtocol::Any, Some(svc_grp))
        } else {
            let p = parse_cidr_acl_protocol(tokens.get(idx)?, true, dialect)?;
            idx += 1;
            (p, None)
        };

    let (src_prefix, src_object_group) = parse_v6_acl_endpoint_or_group(&tokens, &mut idx)?;
    let src_ports = parse_port_matcher(&tokens, &mut idx);
    let (dst_prefix, dst_object_group) = parse_v6_acl_endpoint_or_group(&tokens, &mut idx)?;
    let dst_ports = parse_port_matcher(&tokens, &mut idx);
    let (tcp_flags, icmp_type, icmp_code, dscps, log) =
        parse_cidr_acl_tail(&tokens[idx..], protocol)?;

    Some(Ipv6AclLine {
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
        dscps,
        ..crate::codec_util::blank_ipv6_acl_line(sequence, action, protocol)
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

type AclTail = (Option<TcpFlags>, Option<u8>, Option<u8>, Vec<u8>, bool);

fn parse_cidr_acl_tail(tokens: &[&str], protocol: IpProtocol) -> Option<AclTail> {
    let mut tcp_bits: u8 = 0;
    let mut icmp_type = None;
    let mut icmp_code = None;
    let mut dscps = Vec::new();
    let mut log = false;

    let mut i = 0;
    while i < tokens.len() {
        let tok = tokens[i];
        if tok == "log" {
            log = true;
            i += 1;
        } else if tok == "dscp" {
            let val = parse_dscp_value(tokens.get(i + 1)?)?;
            if !dscps.contains(&val) {
                dscps.push(val);
            }
            i += 2;
        } else if protocol == IpProtocol::Tcp && tok == "established" {
            tcp_bits |= TcpFlags::ACK | TcpFlags::RST;
            i += 1;
        } else if protocol == IpProtocol::Tcp
            && let Some(bit) = tcp_flag_token_bit(tok)
        {
            tcp_bits |= bit;
            i += 1;
        } else if matches!(protocol, IpProtocol::Icmp | IpProtocol::Icmpv6) {
            let val = tok.parse::<u8>().ok()?;
            if icmp_type.is_none() {
                icmp_type = Some(val);
            } else if icmp_code.is_none() {
                icmp_code = Some(val);
            } else {
                return None;
            }
            i += 1;
        } else {
            return None;
        }
    }

    let tcp_flags = (tcp_bits != 0).then(|| TcpFlags::require_all(tcp_bits));
    Some((tcp_flags, icmp_type, icmp_code, dscps, log))
}

pub(super) fn synth_acl_seq(seq: Option<u32>, idx: usize) -> u32 {
    seq.unwrap_or_else(|| {
        u32::try_from(idx + 1)
            .unwrap_or(u32::MAX / ACL_SEQ_STEP)
            .saturating_mul(ACL_SEQ_STEP)
    })
}

pub(crate) fn emit_cidr_ipv4_acls(
    tree: &mut Tree,
    acls: &hier_config_ir::CatalogMap<IpAccessList>,
    dialect: IosDialect,
) -> Result<(), RenderError> {
    let header_prefix = if dialect == IosDialect::CiscoXr {
        "ipv4 access-list"
    } else {
        "ip access-list"
    };
    for acl in acls.values() {
        let parent = add_line_f(tree, tree.root, &format!("{header_prefix} {}", acl.name))?;
        let mut next_min_seq: u32 = 0;
        let mut expanded_any = false;
        for (idx, line) in acl.lines.iter().enumerate() {
            let base_seq = if dialect == IosDialect::AristaEos {
                line.sequence
            } else {
                Some(synth_acl_seq(line.sequence, idx))
            };
            if line.dscps.len() > 1 {
                expanded_any = true;
                for (d_idx, &dscp) in line.dscps.iter().enumerate() {
                    let seq = base_seq.map(|s| {
                        let cand = s.saturating_add(u32::try_from(d_idx).unwrap_or(0));
                        let chosen = cand.max(next_min_seq);
                        next_min_seq = chosen.saturating_add(1);
                        chosen
                    });
                    let mut single = line.clone();
                    single.dscps = vec![dscp];
                    let text = format_cidr_ipv4_acl_line(&single, seq, dialect);
                    add_line_f(tree, parent, &text)?;
                }
            } else {
                let seq = base_seq.map(|s| {
                    let chosen = if expanded_any { s.max(next_min_seq) } else { s };
                    next_min_seq = chosen.saturating_add(1);
                    chosen
                });
                let text = format_cidr_ipv4_acl_line(line, seq, dialect);
                add_line_f(tree, parent, &text)?;
            }
        }
    }
    Ok(())
}

pub(crate) fn emit_cidr_ipv6_acls(
    tree: &mut Tree,
    acls: &hier_config_ir::CatalogMap<Ipv6AccessList>,
    dialect: IosDialect,
) -> Result<(), RenderError> {
    for acl in acls.values() {
        let parent = add_line_f(tree, tree.root, &format!("ipv6 access-list {}", acl.name))?;
        let mut next_min_seq: u32 = 0;
        let mut expanded_any = false;
        for (idx, line) in acl.lines.iter().enumerate() {
            let base_seq = if dialect == IosDialect::AristaEos {
                line.sequence
            } else {
                Some(synth_acl_seq(line.sequence, idx))
            };
            if line.dscps.len() > 1 {
                expanded_any = true;
                for (d_idx, &dscp) in line.dscps.iter().enumerate() {
                    let seq = base_seq.map(|s| {
                        let cand = s.saturating_add(u32::try_from(d_idx).unwrap_or(0));
                        let chosen = cand.max(next_min_seq);
                        next_min_seq = chosen.saturating_add(1);
                        chosen
                    });
                    let mut single = line.clone();
                    single.dscps = vec![dscp];
                    let text = format_cidr_ipv6_acl_line(&single, seq, dialect);
                    add_line_f(tree, parent, &text)?;
                }
            } else {
                let seq = base_seq.map(|s| {
                    let chosen = if expanded_any { s.max(next_min_seq) } else { s };
                    next_min_seq = chosen.saturating_add(1);
                    chosen
                });
                let text = format_cidr_ipv6_acl_line(line, seq, dialect);
                add_line_f(tree, parent, &text)?;
            }
        }
    }
    Ok(())
}

pub(crate) fn format_cidr_ipv4_acl_line(
    line: &AclLine,
    seq: Option<u32>,
    dialect: IosDialect,
) -> String {
    let (any_proto, grp_kw) = match dialect {
        IosDialect::CiscoXr => ("ipv4", "net-group"),
        IosDialect::AristaEos => ("ip", "object-group"),
        _ => ("ip", "addrgroup"),
    };
    let is_eos = dialect == IosDialect::AristaEos;
    format_cidr_acl_parts(
        seq,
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
        &line.dscps,
        if is_eos { line.ttl } else { None },
        is_eos && line.tracked,
        false,
        is_eos,
        line.log,
    )
}

pub(crate) fn format_cidr_ipv6_acl_line(
    line: &Ipv6AclLine,
    seq: Option<u32>,
    dialect: IosDialect,
) -> String {
    let grp_kw = match dialect {
        IosDialect::CiscoXr => "net-group",
        IosDialect::AristaEos => "object-group",
        _ => "addrgroup",
    };
    let is_eos = dialect == IosDialect::AristaEos;
    format_cidr_acl_parts(
        seq,
        line.action,
        line.service_object_group.as_deref(),
        line.protocol,
        "ipv6",
        format_acl_endpoint(line.src_prefix, line.src_object_group.as_deref(), grp_kw),
        &line.src_ports,
        format_acl_endpoint(line.dst_prefix, line.dst_object_group.as_deref(), grp_kw),
        &line.dst_ports,
        line.tcp_flags,
        line.icmp_type,
        line.icmp_code,
        &line.dscps,
        if is_eos { line.ttl } else { None },
        is_eos && line.tracked,
        true,
        is_eos,
        line.log,
    )
}

#[allow(clippy::too_many_arguments, clippy::fn_params_excessive_bools)]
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
    dscps: &[u8],
    ttl: Option<TtlMatch>,
    tracked: bool,
    is_v6: bool,
    syn_first: bool,
    log: bool,
) -> String {
    let mut parts = Vec::with_capacity(14);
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
    if let Some(flags) = tcp_flags {
        append_tcp_flag_tokens(&mut parts, flags, syn_first);
    }
    if let Some(t) = icmp_type {
        parts.push(t.to_string());
        if let Some(c) = icmp_code {
            parts.push(c.to_string());
        }
    }
    if let Some(&d) = dscps.first() {
        parts.push(format!("dscp {}", format_dscp_value(d)));
    }
    if let Some(t) = ttl {
        parts.push(format_acl_ttl_clause(t, is_v6));
    }
    if tracked {
        parts.push("tracked".to_string());
    }
    if log {
        parts.push("log".to_string());
    }
    parts.join(" ")
}

fn format_acl_ttl_clause(t: TtlMatch, is_v6: bool) -> String {
    let kw = if is_v6 { "hop-limit" } else { "ttl" };
    if t.negated && t.start == t.end {
        format!("{kw} neq {}", t.start)
    } else if !t.negated && t.start == t.end {
        format!("{kw} eq {}", t.start)
    } else if !t.negated && t.start > 0 && t.end == u8::MAX {
        format!("{kw} gt {}", t.start - 1)
    } else if !t.negated && t.start == 0 && t.end < u8::MAX {
        format!("{kw} lt {}", t.end + 1)
    } else {
        format!("{kw} range {} {}", t.start, t.end)
    }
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

// ---------------------------------------------------------------------------
// Prefix-lists, community-lists, extcommunity-lists, AS-path access-lists
// ---------------------------------------------------------------------------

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
