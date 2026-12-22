use super::*;

pub(super) fn canonicalize_ipv4_acl_stanza(tree: &mut Tree, acl_id: NodeId, is_standard: bool) {
    let child_ids: Vec<NodeId> = tree.arena[acl_id].children.as_slice().to_vec();
    let mut rule_idx: usize = 0;
    for &child_id in &child_ids {
        let default_seq = u32::try_from(rule_idx + 1)
            .unwrap_or(u32::MAX / ACL_SEQ_STEP)
            .saturating_mul(ACL_SEQ_STEP);
        let updated = {
            let text = tree.arena[child_id].text.as_ref();
            parse_ipv4_acl_line(text, is_standard).map(|line| {
                rule_idx += 1;
                let canonical = format_ipv4_acl_line(&line, default_seq);
                (canonical != text).then_some(canonical)
            })
        };
        if let Some(Some(canonical)) = updated {
            tree.set_text(child_id, &canonical);
        }
    }
}

pub(super) fn canonicalize_ipv6_acl_stanza(tree: &mut Tree, acl_id: NodeId) {
    let child_ids: Vec<NodeId> = tree.arena[acl_id].children.iter().collect();
    for child_id in child_ids {
        let text = tree.arena[child_id].text.to_string();
        if let Some(line) = parse_ipv6_acl_line(&text) {
            let canonical = format_ipv6_acl_line(&line);
            tree.set_text(child_id, &canonical);
        }
    }
}

pub(super) fn canonicalize_numbered_acls(tree: &mut Tree) -> Result<(), LowerError> {
    let top_ids: Vec<NodeId> = tree.arena[tree.root].children.iter().collect();
    let mut grouped: BTreeMap<String, Vec<(NodeId, AclLine)>> = BTreeMap::new();

    for top_id in top_ids {
        let text = tree.arena[top_id].text.as_ref();
        let Some(rest) = text.strip_prefix("access-list ") else {
            continue;
        };
        let Some((acl_name, body)) = rest.split_once(char::is_whitespace) else {
            continue;
        };
        let body_trimmed = body.trim();
        let (is_standard, effective_body) = if let Ok(num) = acl_name.parse::<u32>() {
            let is_std = matches!(num, 1..=99 | 1300..=1999);
            let is_ext = matches!(num, 100..=199 | 2000..=2699);
            if !is_std && !is_ext {
                continue;
            }
            (is_std, body_trimmed)
        } else if let Some(ext_body) = body_trimmed.strip_prefix("extended ") {
            (false, ext_body.trim())
        } else if let Some(std_body) = body_trimmed.strip_prefix("standard ") {
            (true, std_body.trim())
        } else {
            continue;
        };
        if let Some(line) = parse_ipv4_acl_line(effective_body, is_standard) {
            grouped
                .entry(acl_name.to_string())
                .or_default()
                .push((top_id, line));
        }
    }

    for (acl_name, entries) in grouped {
        let header = format!("ip access-list extended {acl_name}");
        let acl_id = tree.add_child(tree.root, &header, true, true)?;
        let mut next_seq = ACL_SEQ_STEP;
        for (old_id, line) in entries {
            let formatted = format_ipv4_acl_line(&line, next_seq);
            next_seq = next_seq.saturating_add(ACL_SEQ_STEP);
            ios_family::add_line_t(tree, acl_id, &formatted)?;
            tree.delete_child(old_id);
        }
    }

    Ok(())
}

pub(super) fn is_acl_remark_line(text: &str) -> bool {
    let mut parts = text.split_whitespace();
    match (parts.next(), parts.next()) {
        (Some(first), _) if first.eq_ignore_ascii_case("remark") => true,
        (Some(first), Some(second))
            if first.parse::<u32>().is_ok() && second.eq_ignore_ascii_case("remark") =>
        {
            true
        }
        _ => false,
    }
}

pub(super) fn collect_acl_remarks<'a>(
    vendor_ext: Option<&'a hier_config_ir::VendorExtension>,
    prefix: &str,
) -> Vec<(usize, &'a str)> {
    let Some(ve) = vendor_ext else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (k, v) in &ve.data().extra_attributes {
        if let Some(rest) = k.strip_prefix(prefix)
            && let Some((pos_str, ord)) = rest.split_once(':')
            && pos_str.len() == 6
            && ord.len() == 4
            && ord.bytes().all(|b| b.is_ascii_digit())
            && let Ok(pos) = pos_str.parse::<usize>()
        {
            out.push((pos, v.as_str()));
        }
    }
    out
}

pub(super) fn lower_ipv4_acl(
    tree: &Tree,
    acl_id: NodeId,
    model: &mut NeutralConfig,
    vendor_ext: &mut Option<Box<hier_config_ir::VendorExtension>>,
    consumed: &mut ConsumedNodes,
) {
    let text = tree.arena[acl_id].text.as_ref();
    let (is_standard, name) = if let Some(rest) = text.strip_prefix("ip access-list standard ") {
        (true, rest.trim())
    } else if let Some(rest) = text.strip_prefix("ip access-list extended ") {
        (false, rest.trim())
    } else {
        return;
    };
    if name.is_empty() {
        return;
    }
    consumed.mark(acl_id);
    ios_family::define_structure(model, consumed, StructureKind::Ipv4Acl, name, acl_id);
    let acl = model
        .security_mut()
        .ipv4_acls
        .entry_mut_or_insert_with(name, || IpAccessList {
            name: name.to_string(),
            lines: Vec::new(),
        });
    let mut tokens: Vec<&str> = Vec::with_capacity(16);
    let mut remark_ord: usize = 0;
    for child_id in tree.arena[acl_id].children.iter() {
        let child_text = tree.arena[child_id].text.trim();
        if is_acl_remark_line(child_text) {
            let pos = acl.lines.len();
            let ext = crate::codec_util::vendor_ext_data(vendor_ext, Platform::CiscoIos);
            ext.extra_attributes.insert(
                format!("acl_v4_remark:{name}:{pos:06}:{remark_ord:04}"),
                child_text.to_string(),
            );
            remark_ord += 1;
            consumed.mark(child_id);
            continue;
        }
        if let Some(line) = parse_ipv4_acl_line_with_buf(child_text, is_standard, &mut tokens) {
            acl.lines.push(line);
            consumed.mark(child_id);
        }
    }
}

pub(super) fn lower_ipv6_acl(
    tree: &Tree,
    acl_id: NodeId,
    model: &mut NeutralConfig,
    vendor_ext: &mut Option<Box<hier_config_ir::VendorExtension>>,
    consumed: &mut ConsumedNodes,
) {
    let Some(name) = tree.arena[acl_id]
        .text
        .as_ref()
        .strip_prefix("ipv6 access-list ")
        .map(str::trim)
        .filter(|n| !n.is_empty())
    else {
        return;
    };
    consumed.mark(acl_id);
    ios_family::define_structure(model, consumed, StructureKind::Ipv6Acl, name, acl_id);
    let acl = model
        .security_mut()
        .ipv6_acls
        .entry_mut_or_insert_with(name, || Ipv6AccessList {
            name: name.to_string(),
            lines: Vec::new(),
        });
    let mut remark_ord: usize = 0;
    for child_id in tree.arena[acl_id].children.iter() {
        let child_text = tree.arena[child_id].text.trim();
        if is_acl_remark_line(child_text) {
            let pos = acl.lines.len();
            let ext = crate::codec_util::vendor_ext_data(vendor_ext, Platform::CiscoIos);
            ext.extra_attributes.insert(
                format!("acl_v6_remark:{name}:{pos:06}:{remark_ord:04}"),
                child_text.to_string(),
            );
            remark_ord += 1;
            consumed.mark(child_id);
            continue;
        }
        if let Some(line) = parse_ipv6_acl_line(child_text) {
            acl.lines.push(line);
            consumed.mark(child_id);
        }
    }
}

pub(super) fn lower_secret(text: &str, model: &mut NeutralConfig) -> bool {
    if let Some(rest) = text.strip_prefix("enable secret ") {
        let trimmed = rest.trim();
        if !trimmed.is_empty() {
            model
                .secrets_mut()
                .insert("enable_secret".to_string(), SecretValue::new(trimmed));
            return true;
        }
    }
    if let Some(rest) = text.strip_prefix("username ") {
        let mut parts = rest.splitn(3, char::is_whitespace);
        if let (Some(user), Some(kind), Some(secret_val)) =
            (parts.next(), parts.next(), parts.next())
        {
            let secret_val = secret_val.trim();
            if (kind == "secret" || kind == "password") && !secret_val.is_empty() {
                model.secrets_mut().insert(
                    format!("username:{user}:{kind}"),
                    SecretValue::new(secret_val),
                );
                return true;
            }
        }
    }
    false
}

// ---------------------------------------------------------------------------
// ACL parsing & formatting
// ---------------------------------------------------------------------------

#[allow(clippy::option_option)]
pub(super) fn parse_ipv4_acl_prefix(
    tokens: &[&str],
    idx: &mut usize,
    allow_bare_ip: bool,
) -> Option<Option<Ipv4Prefix>> {
    if let Ok(ep) = ios_family::parse_v4_endpoint(tokens, idx) {
        return Some(
            ep.filter(|p| p.prefix_len() != 0)
                .map(Ipv4Prefix::canonical),
        );
    }
    let ip = tokens.get(*idx)?.parse::<Ipv4Addr>().ok()?;
    if let Some(next_tok) = tokens.get(*idx + 1)
        && let Ok(wildcard) = next_tok.parse::<Ipv4Addr>()
    {
        let prefix_len = wildcard_to_prefix_len(wildcard)?;
        *idx += 2;
        return if prefix_len == 0 {
            Some(None)
        } else {
            Some(Some(Ipv4Prefix::new(ip, prefix_len).ok()?.canonical()))
        };
    }
    if allow_bare_ip {
        *idx += 1;
        return Some(Some(Ipv4Prefix::new(ip, 32).ok()?));
    }
    None
}

#[allow(clippy::option_option)]
pub(super) fn parse_ipv6_acl_prefix(
    tokens: &[&str],
    idx: &mut usize,
) -> Option<Option<Ipv6Prefix>> {
    let ep = ios_family::parse_v6_endpoint(tokens, idx).ok()?;
    Some(
        ep.filter(|p| p.prefix_len() != 0)
            .map(Ipv6Prefix::canonical),
    )
}

pub(super) fn format_ipv6_acl_prefix(prefix: Option<Ipv6Prefix>) -> String {
    match prefix {
        Some(p) if p.prefix_len() != 0 => p.canonical().to_string(),
        _ => "any".to_string(),
    }
}

pub(super) fn parse_port_clause(tokens: &[&str], idx: &mut usize) -> Option<Vec<PortRange>> {
    let op = *tokens.get(*idx)?;
    let port = canonicalize_l4_port(tokens.get(*idx + 1)?)?;
    match op {
        "eq" => {
            *idx += 2;
            let mut ranges = vec![PortRange::single(port)];
            while let Some(p) = tokens.get(*idx).and_then(|t| canonicalize_l4_port(t)) {
                ranges.push(PortRange::single(p));
                *idx += 1;
            }
            Some(ranges)
        }
        "gt" if port < u16::MAX => {
            *idx += 2;
            Some(vec![PortRange::new(port + 1, u16::MAX).ok()?])
        }
        "lt" if port > 0 => {
            *idx += 2;
            Some(vec![PortRange::new(0, port - 1).ok()?])
        }
        "range" => {
            let hi = canonicalize_l4_port(tokens.get(*idx + 2)?)?;
            *idx += 3;
            Some(vec![PortRange::new(port, hi).ok()?])
        }
        "neq" => {
            *idx += 2;
            let mut ranges = Vec::new();
            if port > 0 {
                ranges.push(PortRange::new(0, port - 1).ok()?);
            }
            if port < u16::MAX {
                ranges.push(PortRange::new(port + 1, u16::MAX).ok()?);
            }
            Some(ranges)
        }
        _ => None,
    }
}

pub(super) fn format_port_clause(ports: &[PortRange]) -> Option<String> {
    match ports {
        [single] if single.start() == single.end() => Some(format!("eq {}", single.start())),
        [single] => Some(format!("range {} {}", single.start(), single.end())),
        [lo, hi]
            if lo.start() == 0
                && hi.end() == u16::MAX
                && lo.end().checked_add(2) == Some(hi.start()) =>
        {
            Some(format!("neq {}", lo.end() + 1))
        }
        many if many.len() > 1 && many.iter().all(|r| r.start() == r.end()) => {
            let mut out = String::from("eq");
            for r in many {
                let _ = write!(out, " {}", r.start());
            }
            Some(out)
        }
        _ => None,
    }
}

type IosAclTail = (Option<TcpFlags>, Option<u8>, Option<u8>, bool);

pub(super) fn parse_acl_tail(
    tokens: &[&str],
    idx: &mut usize,
    protocol: IpProtocol,
) -> Option<IosAclTail> {
    let mut tcp_bits: u8 = 0;
    let mut icmp_type: Option<u8> = None;
    let mut icmp_code: Option<u8> = None;
    let mut log = false;

    while *idx < tokens.len() {
        let tok = tokens[*idx];
        if matches!(tok, "log" | "log-input") && !log {
            log = true;
            *idx += 1;
        } else if protocol == IpProtocol::Tcp && tok == "established" {
            tcp_bits |= TcpFlags::ACK;
            *idx += 1;
        } else if protocol == IpProtocol::Tcp
            && let Some(bit) = ios_family::tcp_flag_token_bit(tok)
        {
            tcp_bits |= bit;
            *idx += 1;
        } else if matches!(protocol, IpProtocol::Icmp | IpProtocol::Icmpv6)
            && icmp_type.is_none()
            && let Some((t, c)) = parse_icmp_type_token(tok)
        {
            icmp_type = Some(t);
            icmp_code = c;
            *idx += 1;
            if icmp_code.is_none()
                && let Some(code) = tokens.get(*idx).and_then(|s| s.parse::<u8>().ok())
            {
                icmp_code = Some(code);
                *idx += 1;
            }
        } else {
            return None;
        }
    }

    let tcp_flags = (tcp_bits != 0).then(|| TcpFlags::require_all(tcp_bits));
    Some((tcp_flags, icmp_type, icmp_code, log))
}

pub(super) fn parse_icmp_type_token(token: &str) -> Option<(u8, Option<u8>)> {
    if let Ok(t) = token.parse::<u8>() {
        return Some((t, None));
    }
    match token.to_ascii_lowercase().as_str() {
        "echo-reply" => Some((0, None)),
        "unreachable" => Some((3, None)),
        "net-unreachable" => Some((3, Some(0))),
        "host-unreachable" => Some((3, Some(1))),
        "port-unreachable" => Some((3, Some(3))),
        "echo" => Some((8, None)),
        "time-exceeded" => Some((11, None)),
        "ttl-exceeded" => Some((11, Some(0))),
        _ => None,
    }
}

pub(super) fn append_acl_tail(
    out: &mut String,
    tcp_flags: Option<TcpFlags>,
    icmp_type: Option<u8>,
    icmp_code: Option<u8>,
    log: bool,
) {
    if let Some(flags) = tcp_flags {
        let mut names = Vec::new();
        ios_family::append_tcp_flag_tokens(&mut names, flags, true);
        for name in names {
            let _ = write!(out, " {name}");
        }
    }
    if let Some(t) = icmp_type {
        let _ = write!(out, " {t}");
        if let Some(c) = icmp_code {
            let _ = write!(out, " {c}");
        }
    }
    if log {
        out.push_str(" log");
    }
}

pub(crate) fn parse_ipv4_acl_line(text: &str, is_standard: bool) -> Option<AclLine> {
    let mut tokens: Vec<&str> = Vec::with_capacity(16);
    parse_ipv4_acl_line_with_buf(text, is_standard, &mut tokens)
}

pub(super) fn parse_standard_ipv4_acl_line(
    sequence: Option<u32>,
    action: AclAction,
    tokens: &[&str],
    idx: &mut usize,
) -> Option<AclLine> {
    let src_prefix = parse_ipv4_acl_prefix(tokens, idx, true)?;
    let log = match tokens.get(*idx..) {
        Some([]) => false,
        Some(["log" | "log-input"]) => true,
        _ => return None,
    };
    Some(AclLine {
        src_prefix,
        log,
        ..crate::codec_util::blank_acl_line(sequence, action, IpProtocol::Any)
    })
}

pub(super) fn parse_ios_v4_endpoint_or_group(
    tokens: &[&str],
    idx: &mut usize,
) -> Option<(Option<Ipv4Prefix>, Option<String>)> {
    if let Some(grp) = parse_acl_network_object_group(tokens, idx) {
        Some((None, Some(grp)))
    } else {
        Some((parse_ipv4_acl_prefix(tokens, idx, false)?, None))
    }
}

pub(super) fn parse_ipv4_acl_line_with_buf<'a>(
    text: &'a str,
    is_standard: bool,
    tokens: &mut Vec<&'a str>,
) -> Option<AclLine> {
    tokens.clear();
    tokens.extend(text.split_whitespace());
    let (sequence, mut idx) = ios_family::parse_acl_sequence(tokens);
    let action = ios_family::parse_acl_action(tokens.get(idx)?)?;
    idx += 1;

    if is_standard {
        return parse_standard_ipv4_acl_line(sequence, action, tokens, &mut idx);
    }

    let (protocol, service_object_group) =
        if let Some(svc_grp) = parse_acl_service_object_group(tokens, &mut idx) {
            (IpProtocol::Any, Some(svc_grp))
        } else {
            let p = tokens.get(idx)?.parse::<IpProtocol>().ok()?;
            idx += 1;
            (p, None)
        };

    let (src_prefix, src_object_group) = parse_ios_v4_endpoint_or_group(tokens, &mut idx)?;
    let has_ports = matches!(protocol, IpProtocol::Tcp | IpProtocol::Udp);
    let src_ports = if has_ports {
        parse_port_clause(tokens, &mut idx).unwrap_or_default()
    } else {
        Vec::new()
    };
    let (dst_prefix, dst_object_group) = parse_ios_v4_endpoint_or_group(tokens, &mut idx)?;
    let dst_ports = if has_ports {
        parse_port_clause(tokens, &mut idx).unwrap_or_default()
    } else {
        Vec::new()
    };

    let (tcp_flags, icmp_type, icmp_code, log) = parse_acl_tail(tokens, &mut idx, protocol)?;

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
        ..crate::codec_util::blank_acl_line(sequence, action, protocol)
    })
}

pub(super) fn append_ipv4_acl_prefix(out: &mut String, prefix: Option<Ipv4Prefix>) {
    match prefix {
        None => out.push_str("any"),
        Some(p) if p.prefix_len() == 0 => out.push_str("any"),
        Some(p) if p.prefix_len() == 32 => {
            let _ = write!(out, "host {}", p.addr());
        }
        Some(p) => {
            let _ = write!(out, "{} {}", p.network(), p.host_mask());
        }
    }
}

pub(crate) fn format_ipv4_acl_line(line: &AclLine, default_seq: u32) -> String {
    let seq = line.sequence.unwrap_or(default_seq);
    let mut out = String::with_capacity(64);
    let _ = write!(out, "{seq} {} ", ios_family::format_acl_action(line.action));
    if let Some(grp) = &line.service_object_group {
        let _ = write!(out, "object-group {grp}");
    } else {
        match line.protocol {
            IpProtocol::Any => out.push_str("ip"),
            other => {
                let _ = write!(out, "{other}");
            }
        }
    }
    for (grp, pfx, ports) in [
        (&line.src_object_group, line.src_prefix, &line.src_ports),
        (&line.dst_object_group, line.dst_prefix, &line.dst_ports),
    ] {
        out.push(' ');
        if let Some(g) = grp {
            let _ = write!(out, "object-group {g}");
        } else {
            append_ipv4_acl_prefix(&mut out, pfx);
        }
        if let Some(p) = format_port_clause(ports) {
            let _ = write!(out, " {p}");
        }
    }
    append_acl_tail(
        &mut out,
        line.tcp_flags,
        line.icmp_type,
        line.icmp_code,
        line.log,
    );
    out
}

pub(super) fn parse_ipv6_acl_line(text: &str) -> Option<Ipv6AclLine> {
    let tokens: Vec<&str> = text.split_whitespace().collect();
    if tokens.is_empty() {
        return None;
    }
    let mut idx = if tokens.first() == Some(&"sequence")
        && tokens.get(1).and_then(|s| s.parse::<u32>().ok()).is_some()
    {
        2
    } else {
        0
    };

    let action = ios_family::parse_acl_action(tokens.get(idx)?)?;
    idx += 1;

    let proto_tok = *tokens.get(idx)?;
    let protocol = match proto_tok.to_ascii_lowercase().as_str() {
        "ipv6" | "any" => IpProtocol::Any,
        "icmp" | "icmpv6" | "icmp6" => IpProtocol::Icmpv6,
        _ => proto_tok.parse::<IpProtocol>().ok()?,
    };
    idx += 1;

    let has_ports = matches!(protocol, IpProtocol::Tcp | IpProtocol::Udp);
    let src_prefix = parse_ipv6_acl_prefix(&tokens, &mut idx)?;
    let src_ports = if has_ports {
        parse_port_clause(&tokens, &mut idx).unwrap_or_default()
    } else {
        Vec::new()
    };
    let dst_prefix = parse_ipv6_acl_prefix(&tokens, &mut idx)?;
    let dst_ports = if has_ports {
        parse_port_clause(&tokens, &mut idx).unwrap_or_default()
    } else {
        Vec::new()
    };

    let (tcp_flags, icmp_type, icmp_code, log) = parse_acl_tail(&tokens, &mut idx, protocol)?;

    Some(Ipv6AclLine {
        src_prefix,
        dst_prefix,
        src_ports,
        dst_ports,
        tcp_flags,
        icmp_type,
        icmp_code,
        log,
        ..crate::codec_util::blank_ipv6_acl_line(None, action, protocol)
    })
}

pub(super) fn format_ipv6_protocol(protocol: IpProtocol) -> String {
    match protocol {
        IpProtocol::Any => "ipv6".to_string(),
        IpProtocol::Icmpv6 => "icmp".to_string(),
        other => other.to_string(),
    }
}

pub(super) fn format_ipv6_acl_line(line: &Ipv6AclLine) -> String {
    let mut out = format!(
        "{} {} {}",
        ios_family::format_acl_action(line.action),
        format_ipv6_protocol(line.protocol),
        format_ipv6_acl_prefix(line.src_prefix),
    );
    if let Some(src_p) = format_port_clause(&line.src_ports) {
        let _ = write!(out, " {src_p}");
    }
    let _ = write!(out, " {}", format_ipv6_acl_prefix(line.dst_prefix));
    if let Some(dst_p) = format_port_clause(&line.dst_ports) {
        let _ = write!(out, " {dst_p}");
    }
    append_acl_tail(
        &mut out,
        line.tcp_flags,
        line.icmp_type,
        line.icmp_code,
        line.log,
    );
    out
}

/// Lowers IOS `ip policy-list <name> permit|deny` stanzas into [`RoutePolicy`]
/// and records prefix-list / ACL / community / AS-path structure references (#8761).
pub(super) fn lower_ios_policy_list(
    tree: &Tree,
    top_id: NodeId,
    rest: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let toks: Vec<&str> = rest.split_whitespace().collect();
    let (name, action) = match toks.as_slice() {
        [name, "permit"] | [name] => (*name, RoutePolicyAction::Permit),
        [name, "deny"] => (*name, RoutePolicyAction::Deny),
        _ => return,
    };
    let mut stmt = RoutePolicyStatement::new(action);
    stmt.sequence = Some(10);
    let all_ok = ios_family::lower_children_with(tree, top_id, consumed, |_, line, _, _| {
        ios_family::lower_route_map_child(line, IosDialect::CiscoIos, &mut stmt)
    });
    if all_ok {
        consumed.mark(top_id);
    }
    ios_family::define_structure(model, consumed, StructureKind::RoutePolicy, name, top_id);
    crate::codec_util::ensure_route_policy(model, name)
        .statements
        .push(stmt);
}

/// Resolves VRF-scoped `crypto keyring <name> [vrf <vrf>]` definitions,
/// `crypto isakmp profile <prof>` keyring/VRF references, and `crypto ipsec profile`
/// PSK auto-binding onto tunnel interfaces (#8104).
pub(super) fn lower_ios_crypto_keyring_and_isakmp(
    tree: &Tree,
    crypto_nodes: &[NodeId],
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    if crypto_nodes.is_empty() {
        return;
    }
    let mut keyrings: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut keyring_psks: BTreeMap<(String, String), Vec<(String, String)>> = BTreeMap::new();
    collect_ios_crypto_keyrings(
        tree,
        crypto_nodes,
        model,
        consumed,
        &mut keyrings,
        &mut keyring_psks,
    );
    let isakmp_resolved = resolve_ios_isakmp_profiles(tree, crypto_nodes, consumed, &keyrings);
    let ipsec_to_isakmp = collect_ios_ipsec_profile_map(tree, crypto_nodes);
    bind_ios_tunnel_keyring_psks(model, &ipsec_to_isakmp, &isakmp_resolved, &keyring_psks);
}

pub(super) fn collect_ios_crypto_keyrings(
    tree: &Tree,
    crypto_nodes: &[NodeId],
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
    keyrings: &mut BTreeMap<String, BTreeSet<String>>,
    keyring_psks: &mut BTreeMap<(String, String), Vec<(String, String)>>,
) {
    for &top_id in crypto_nodes {
        let text = tree.arena[top_id].text.trim();
        let Some(rest) = text.strip_prefix("crypto keyring ") else {
            continue;
        };
        let toks: Vec<&str> = rest.split_whitespace().collect();
        let (kr_name, vrf_opt) = match toks.as_slice() {
            [name] => (*name, None),
            [name, "vrf", vrf] => (*name, Some(*vrf)),
            _ => continue,
        };
        let vrf_key = vrf_opt.unwrap_or(DEFAULT_VRF).to_string();
        keyrings
            .entry(kr_name.to_string())
            .or_default()
            .insert(vrf_key.clone());

        if let Some(vrf) = vrf_opt {
            consumed.record_reference_line(
                StructureId::new(StructureKind::Vrf, vrf),
                format!("crypto keyring {kr_name} vrf"),
                text,
            );
        }
        for cid in tree.arena[top_id].children.iter() {
            let line = tree.arena[cid].text.trim();
            let ctoks: Vec<&str> = line.split_whitespace().collect();
            if ctoks.first() == Some(&"pre-shared-key")
                && let Some(kpos) = ctoks.iter().position(|t| *t == "key")
                && let Some(&secret) = ctoks.get(kpos + 1)
            {
                let peer_key = ctoks
                    .iter()
                    .position(|t| *t == "address")
                    .and_then(|apos| ctoks.get(apos + 1).copied())
                    .unwrap_or("0.0.0.0")
                    .to_string();
                keyring_psks
                    .entry((kr_name.to_string(), vrf_key.clone()))
                    .or_default()
                    .push((peer_key, secret.to_string()));
                model.secrets_mut().insert(
                    format!("crypto-keyring:{kr_name}:{vrf_key}:psk"),
                    SecretValue::new(secret),
                );
            }
        }
    }
}

pub(super) fn resolve_ios_isakmp_profiles(
    tree: &Tree,
    crypto_nodes: &[NodeId],
    consumed: &mut ConsumedNodes,
    keyrings: &BTreeMap<String, BTreeSet<String>>,
) -> BTreeMap<String, (String, String)> {
    let mut isakmp_resolved: BTreeMap<String, (String, String)> = BTreeMap::new();
    for &top_id in crypto_nodes {
        let text = tree.arena[top_id].text.trim();
        let Some(prof_name) = text.strip_prefix("crypto isakmp profile ").map(str::trim) else {
            continue;
        };
        if prof_name.is_empty() {
            continue;
        }
        let mut prof_vrf: Option<String> = None;
        let mut referenced_keyring: Option<String> = None;
        for cid in tree.arena[top_id].children.iter() {
            let line = tree.arena[cid].text.trim();
            if let Some(vrf) = line.strip_prefix("vrf ").map(str::trim)
                && !vrf.is_empty()
            {
                prof_vrf = Some(vrf.to_string());
                consumed.record_reference_line(
                    StructureId::new(StructureKind::Vrf, vrf),
                    format!("crypto isakmp profile {prof_name} vrf"),
                    line,
                );
            } else if let Some(kr) = line.strip_prefix("keyring ").map(str::trim)
                && !kr.is_empty()
            {
                referenced_keyring = Some(kr.to_string());
            }
        }
        if let Some(kr_name) = referenced_keyring
            && let Some(kr_vrfs) = keyrings.get(&kr_name)
        {
            let resolved_vrf = prof_vrf
                .as_deref()
                .filter(|v| kr_vrfs.contains(*v))
                .or_else(|| kr_vrfs.iter().next().map(String::as_str));
            if let Some(vrf) = resolved_vrf {
                if vrf != DEFAULT_VRF {
                    consumed.record_reference_line(
                        StructureId::new(StructureKind::Vrf, vrf),
                        format!("crypto isakmp profile {prof_name} keyring {kr_name}"),
                        text,
                    );
                }
                isakmp_resolved.insert(prof_name.to_string(), (kr_name, vrf.to_string()));
            }
        }
    }
    isakmp_resolved
}

pub(super) fn collect_ios_ipsec_profile_map(
    tree: &Tree,
    crypto_nodes: &[NodeId],
) -> BTreeMap<String, String> {
    let mut ipsec_to_isakmp: BTreeMap<String, String> = BTreeMap::new();
    for &top_id in crypto_nodes {
        let text = tree.arena[top_id].text.trim();
        let Some(ipsec_name) = text.strip_prefix("crypto ipsec profile ").map(str::trim) else {
            continue;
        };
        if ipsec_name.is_empty() {
            continue;
        }
        for cid in tree.arena[top_id].children.iter() {
            let line = tree.arena[cid].text.trim();
            if let Some(isakmp_name) = line
                .strip_prefix("set isakmp-profile ")
                .or_else(|| line.strip_prefix("set ikev2-profile "))
                .map(str::trim)
                && !isakmp_name.is_empty()
            {
                ipsec_to_isakmp.insert(ipsec_name.to_string(), isakmp_name.to_string());
            }
        }
    }
    ipsec_to_isakmp
}

pub(super) fn bind_ios_tunnel_keyring_psks(
    model: &mut NeutralConfig,
    ipsec_to_isakmp: &BTreeMap<String, String>,
    isakmp_resolved: &BTreeMap<String, (String, String)>,
    keyring_psks: &BTreeMap<(String, String), Vec<(String, String)>>,
) {
    for iface in model.interfaces.values_mut() {
        let Some(tun) = iface.tunnel.as_mut() else {
            continue;
        };
        if tun.pre_shared_key.is_some() {
            continue;
        }
        let Some(ipsec_prof) = tun.ipsec_profile.as_deref() else {
            continue;
        };
        let isakmp_prof = ipsec_to_isakmp
            .get(ipsec_prof)
            .map_or(ipsec_prof, String::as_str);
        let Some((kr_name, kr_vrf)) = isakmp_resolved.get(isakmp_prof) else {
            continue;
        };
        let Some(psks) = keyring_psks.get(&(kr_name.clone(), kr_vrf.clone())) else {
            continue;
        };
        let dst_str = tun.destination_ip.map(|ip| ip.to_string());
        let matched = dst_str
            .as_deref()
            .and_then(|d| psks.iter().find(|(peer, _)| peer == d))
            .or_else(|| {
                psks.iter()
                    .find(|(peer, _)| peer == "0.0.0.0" || peer == "::")
            })
            .or_else(|| psks.first());
        if let Some((_, secret)) = matched {
            tun.pre_shared_key = Some(SecretValue::new(secret.clone()));
        }
    }
}

/// Lowers legacy Cisco IOS CBAC `ip inspect name <NAME> <proto>` global rules (#1296).
pub(super) fn mark_ios_cbac_skipped(ip_inspect: &[NodeId], consumed: &mut ConsumedNodes) {
    for &top_id in ip_inspect {
        consumed.mark_skipped_by_mode(top_id);
    }
}

pub(super) fn lower_ios_cbac_inspection(
    tree: &Tree,
    ip_inspect: &[NodeId],
    model: &mut NeutralConfig,
    vendor_ext: &mut Option<Box<hier_config_ir::VendorExtension>>,
    consumed: &mut ConsumedNodes,
) {
    for &top_id in ip_inspect {
        let text = tree.arena[top_id].text.trim();
        let Some(rest) = text.strip_prefix("ip inspect name ") else {
            continue;
        };
        let toks: Vec<&str> = rest.split_whitespace().collect();
        if toks.len() >= 2 {
            let group_name = toks[0];
            let proto = toks[1].to_ascii_lowercase();
            crate::codec_util::vendor_ext_data(vendor_ext, Platform::CiscoIos)
                .cbac_groups
                .entry(group_name.to_string())
                .or_insert_with(|| CbacInspectGroup::new(group_name))
                .protocols
                .insert(proto);
            consumed.mark(top_id);
        }
    }
    let has_cbac = vendor_ext.as_deref().is_some_and(|ve| {
        let d = ve.data();
        !d.cbac_groups.is_empty()
            || !d.interface_cbac_in.is_empty()
            || !d.interface_cbac_out.is_empty()
    });
    if has_cbac {
        model.security_mut().firewall_sessions.enabled = true;
    }
}
