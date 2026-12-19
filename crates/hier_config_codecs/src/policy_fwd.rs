//! Shared codec lowering and emission helpers for ACL object-groups,
//! static/dynamic NAT rules & pools, and Policy-Based Routing (PBR) across
//! Cisco IOS/IOS-XE, Arista EOS, Cisco NX-OS, and Cisco IOS-XR.

use crate::platforms::cisco_ios::canonicalize_l4_port;
use hier_config_core::{NodeId, Tree};
use hier_config_ir::codec::RenderError;
use hier_config_ir::policy_fwd::{
    NatDirection, NatKind, NatPool, NatRule, NetworkObjectGroup, PbrEntry, PbrPolicy,
    ServiceObjectEntry, ServiceObjectGroup,
};
use hier_config_ir::primitives::{IpProtocol, Ipv4Prefix, PortRange};
use hier_config_ir::residual::ConsumedNodes;
use hier_config_ir::schema::{
    NeutralConfig, NeutralInterface, StructureId, StructureKind, StructureRef,
};
use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr};

const PBR_SEQ_STEP: u32 = 10;

/// Attempts to parse an `object-group <name>` token pair at `tokens[*idx]` for
/// ACL service/protocol position. Advances `*idx` by 2 on match.
pub fn parse_acl_service_object_group(tokens: &[&str], idx: &mut usize) -> Option<String> {
    if tokens.get(*idx).is_some_and(|t| *t == "object-group")
        && let Some(name) = tokens.get(*idx + 1)
    {
        *idx += 2;
        return Some((*name).to_string());
    }
    None
}

/// Attempts to parse a network object-group reference (`object-group <name>`,
/// NX-OS `addrgroup <name>`, or XR `net-group <name>`) at `tokens[*idx]`.
/// Advances `*idx` by 2 on match.
pub fn parse_acl_network_object_group(tokens: &[&str], idx: &mut usize) -> Option<String> {
    if tokens
        .get(*idx)
        .is_some_and(|t| matches!(*t, "object-group" | "addrgroup" | "net-group"))
        && let Some(name) = tokens.get(*idx + 1)
    {
        *idx += 2;
        return Some((*name).to_string());
    }
    None
}

/// Lowers top-level object-group and NAT configuration nodes into `model`.
///
/// Returns `true` if `node_id` was recognized and handled.
pub fn lower_policy_fwd_top_node<F>(
    tree: &Tree,
    node_id: NodeId,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
    canonicalize_iface: F,
) -> bool
where
    F: Fn(&str) -> String,
{
    let text = tree.arena[node_id].text.trim();
    if let Some(name) = strip_network_object_group_header(text) {
        lower_network_object_group(tree, node_id, name, model, consumed);
        return true;
    }
    if let Some(name) = strip_service_object_group_header(text) {
        lower_service_object_group(tree, node_id, name, model, consumed);
        return true;
    }
    if text.starts_with("ip nat pool ") {
        return lower_nat_pool(text, node_id, model, consumed);
    }
    if text.starts_with("ip nat inside source ") || text.starts_with("ip nat outside source ") {
        return lower_nat_rule(text, node_id, model, consumed, canonicalize_iface);
    }
    false
}

/// Lowers an interface-level PBR binding (`ip policy route-map <name>` or
/// XR `service-policy type pbr input <name>`).
///
/// Returns `true` if `text` was recognized (caller marks the node consumed).
pub fn lower_interface_pbr_leaf(
    text: &str,
    iface: &mut NeutralInterface,
    refs: &mut Vec<StructureRef>,
) -> bool {
    let policy_name = text
        .strip_prefix("ip policy route-map ")
        .or_else(|| text.strip_prefix("service-policy type pbr input "))
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let Some(name) = policy_name else {
        return false;
    };

    iface.security_mut().pbr_policy = Some(name.to_string());
    refs.push(StructureRef {
        target: StructureId::new(StructureKind::RoutePolicy, name),
        context: format!("interface {} pbr_policy", iface.name),
        line_text: Some(text.to_string()),
    });
    true
}

/// Populates `model.pbr_policies` from `route-map` stanzas in `tree` that are
/// bound by any interface's `pbr_policy` or contain PBR-specific actions
/// (`set vrf` / `set interface Null0`).
pub fn synthesize_pbr_policies(
    tree: &Tree,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let bound_policies: BTreeSet<String> = model
        .interfaces
        .values()
        .filter_map(|iface| iface.pbr_policy().map(str::to_string))
        .collect();

    for top_id in tree.arena[tree.root].children.iter() {
        let text = tree.arena[top_id].text.trim();
        let Some((name, is_permit, seq)) = parse_route_map_header(text) else {
            continue;
        };

        let has_pbr_specific = tree.arena[top_id].children.iter().any(|cid| {
            let ctext = tree.arena[cid].text.trim();
            ctext.starts_with("set vrf ")
                || ctext.starts_with("set ip vrf ")
                || is_set_interface_null0(ctext)
        });

        if !bound_policies.contains(name) && !has_pbr_specific {
            continue;
        }
        if !is_permit {
            continue;
        }

        let mut match_acl = None;
        let mut set_next_hop = None;
        let mut set_next_vrf = None;
        let mut drop = false;
        let mut matched_children = Vec::new();

        for cid in tree.arena[top_id].children.iter() {
            let ctext = tree.arena[cid].text.trim();
            if let Some(acl) = ctext.strip_prefix("match ip address ") {
                let acl_name = acl.trim();
                if !acl_name.is_empty() && !acl_name.starts_with("prefix-list ") {
                    match_acl = Some(acl_name.to_string());
                    matched_children.push(cid);
                }
            } else if let Some(nh_rest) = ctext.strip_prefix("set ip next-hop ") {
                if let Some(ip_tok) = nh_rest.split_whitespace().next()
                    && let Ok(ip) = ip_tok.parse::<IpAddr>()
                {
                    set_next_hop = Some(ip);
                    matched_children.push(cid);
                }
            } else if let Some(vrf) = ctext
                .strip_prefix("set vrf ")
                .or_else(|| ctext.strip_prefix("set ip vrf "))
            {
                let vrf_name = vrf.trim();
                if !vrf_name.is_empty() {
                    set_next_vrf = Some(vrf_name.to_string());
                    matched_children.push(cid);
                }
            } else if is_set_interface_null0(ctext) {
                drop = true;
                matched_children.push(cid);
            }
        }

        if match_acl.is_some() || set_next_hop.is_some() || set_next_vrf.is_some() || drop {
            consumed.mark(top_id);
            consumed.record_definition(StructureId::new(StructureKind::PbrPolicy, name), top_id);
            for cid in matched_children {
                consumed.mark(cid);
            }
            let policy = model
                .overlays_mut()
                .pbr_policies
                .entry(name.to_string())
                .or_insert_with(|| PbrPolicy::new(name));
            policy.entries.push(PbrEntry {
                sequence: seq,
                match_acl,
                set_next_hop,
                set_next_vrf,
                drop,
            });
        }
    }
}

/// Emits object-groups, NAT pools, NAT rules, and PBR-only route-maps into `tree`.
///
/// # Errors
/// Returns [`RenderError`] if tree insertion fails.
pub fn emit_policy_fwd(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    emit_network_object_groups(tree, model)?;
    emit_service_object_groups(tree, model)?;
    emit_nat_pools(tree, model)?;
    emit_nat_rules(tree, model)?;
    emit_pbr_policies(tree, model)?;
    Ok(())
}

fn strip_network_object_group_header(text: &str) -> Option<&str> {
    text.strip_prefix("object-group network ipv4 ")
        .or_else(|| text.strip_prefix("object-group network "))
        .or_else(|| text.strip_prefix("object-group ip address "))
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn strip_service_object_group_header(text: &str) -> Option<&str> {
    text.strip_prefix("object-group service ")
        .or_else(|| text.strip_prefix("object-group ip port "))
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn lower_network_object_group(
    tree: &Tree,
    node_id: NodeId,
    name: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let group = std::sync::Arc::make_mut(
        model
            .security_mut()
            .network_object_groups
            .entry(name.to_string())
            .or_insert_with(|| std::sync::Arc::new(NetworkObjectGroup::new(name))),
    );
    consumed.mark(node_id);
    consumed.record_definition(
        StructureId::new(StructureKind::NetworkObjectGroup, name),
        node_id,
    );

    let child_ids: Vec<NodeId> = tree.arena[node_id].children.iter().collect();
    for cid in child_ids {
        let ctext = tree.arena[cid].text.trim();
        let tokens: Vec<&str> = ctext.split_whitespace().collect();
        let slice = strip_leading_sequence(&tokens);
        match slice {
            ["group-object", nested] => {
                group.nested_groups.push((*nested).to_string());
                consumed.mark(cid);
            }
            ["host", ip_s] => {
                if let Ok(ip) = ip_s.parse::<Ipv4Addr>()
                    && let Ok(prefix) = Ipv4Prefix::new(ip, 32)
                {
                    group.prefixes.push(prefix);
                    consumed.mark(cid);
                }
            }
            [cidr] => {
                if let Ok(prefix) = cidr.parse::<Ipv4Prefix>() {
                    group.prefixes.push(prefix);
                    consumed.mark(cid);
                }
            }
            [ip_s, mask_s] => {
                if let (Ok(ip), Ok(mask)) = (ip_s.parse::<Ipv4Addr>(), mask_s.parse::<Ipv4Addr>())
                    && let Some(len) = mask_to_prefix_len(mask)
                    && let Ok(prefix) = Ipv4Prefix::new(ip, len)
                {
                    group.prefixes.push(prefix);
                    consumed.mark(cid);
                }
            }
            _ => {}
        }
    }
}

fn lower_service_object_group(
    tree: &Tree,
    node_id: NodeId,
    name: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let group = std::sync::Arc::make_mut(
        model
            .security_mut()
            .service_object_groups
            .entry(name.to_string())
            .or_insert_with(|| std::sync::Arc::new(ServiceObjectGroup::new(name))),
    );
    consumed.mark(node_id);
    consumed.record_definition(
        StructureId::new(StructureKind::ServiceObjectGroup, name),
        node_id,
    );

    let child_ids: Vec<NodeId> = tree.arena[node_id].children.iter().collect();
    for cid in child_ids {
        let ctext = tree.arena[cid].text.trim();
        let tokens: Vec<&str> = ctext.split_whitespace().collect();
        let slice = strip_leading_sequence(&tokens);
        if let ["group-object", nested] = slice {
            group.nested_groups.push((*nested).to_string());
            consumed.mark(cid);
            continue;
        }
        if let Some(entry) = parse_service_object_entry(slice) {
            group.entries.push(entry);
            consumed.mark(cid);
        }
    }
}

fn parse_service_object_entry(tokens: &[&str]) -> Option<ServiceObjectEntry> {
    let proto_tok = *tokens.first()?;
    let protocol = match proto_tok.to_ascii_lowercase().as_str() {
        "ip" | "any" => IpProtocol::Any,
        other => other.parse::<IpProtocol>().ok()?,
    };
    let mut idx = 1;
    let mut src_ports = Vec::new();
    let mut dst_ports = Vec::new();
    let mut icmp_type = None;
    let mut icmp_code = None;

    if matches!(protocol, IpProtocol::Tcp | IpProtocol::Udp) {
        if tokens.get(idx) == Some(&"source") {
            idx += 1;
            src_ports = parse_port_spec(tokens, &mut idx)?;
        }
        if tokens.get(idx) == Some(&"destination") {
            idx += 1;
            dst_ports = parse_port_spec(tokens, &mut idx)?;
        } else if idx < tokens.len() {
            dst_ports = parse_port_spec(tokens, &mut idx)?;
        }
    } else if protocol == IpProtocol::Icmp && idx < tokens.len() {
        match tokens[idx].to_ascii_lowercase().as_str() {
            "echo" => {
                icmp_type = Some(8);
                icmp_code = Some(0);
                idx += 1;
            }
            "echo-reply" => {
                icmp_type = Some(0);
                icmp_code = Some(0);
                idx += 1;
            }
            _ => {
                if let Ok(t) = tokens[idx].parse::<u8>() {
                    icmp_type = Some(t);
                    idx += 1;
                    if let Some(c_tok) = tokens.get(idx)
                        && let Ok(c) = c_tok.parse::<u8>()
                    {
                        icmp_code = Some(c);
                        idx += 1;
                    }
                }
            }
        }
    }

    if idx != tokens.len() {
        return None;
    }

    Some(ServiceObjectEntry {
        protocol,
        src_ports,
        dst_ports,
        icmp_type,
        icmp_code,
    })
}

fn parse_port_spec(tokens: &[&str], idx: &mut usize) -> Option<Vec<PortRange>> {
    match *tokens.get(*idx)? {
        "eq" => {
            let port = canonicalize_l4_port(tokens.get(*idx + 1)?)?;
            *idx += 2;
            Some(vec![PortRange::single(port)])
        }
        "range" => {
            let lo = canonicalize_l4_port(tokens.get(*idx + 1)?)?;
            let hi = canonicalize_l4_port(tokens.get(*idx + 2)?)?;
            *idx += 3;
            Some(vec![PortRange::new(lo, hi).ok()?])
        }
        "gt" => {
            let port = canonicalize_l4_port(tokens.get(*idx + 1)?)?;
            *idx += 2;
            let lo = port.checked_add(1)?;
            Some(vec![PortRange::new(lo, u16::MAX).ok()?])
        }
        "lt" => {
            let port = canonicalize_l4_port(tokens.get(*idx + 1)?)?;
            *idx += 2;
            let hi = port.checked_sub(1)?;
            Some(vec![PortRange::new(0, hi).ok()?])
        }
        _ => None,
    }
}

fn lower_nat_pool(
    text: &str,
    node_id: NodeId,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) -> bool {
    let tokens: Vec<&str> = text.split_whitespace().collect();
    // ip nat pool <name> <start> <end> netmask <mask> | prefix-length <len>
    if tokens.len() != 8 || tokens[0..3] != ["ip", "nat", "pool"] {
        return false;
    }
    let name = tokens[3];
    let (Ok(start_ip), Ok(end_ip)) = (tokens[4].parse::<Ipv4Addr>(), tokens[5].parse::<Ipv4Addr>())
    else {
        return false;
    };
    let prefix_len = match tokens[6] {
        "netmask" => tokens[7]
            .parse::<Ipv4Addr>()
            .ok()
            .and_then(mask_to_prefix_len),
        "prefix-length" => tokens[7].parse::<u8>().ok().filter(|&l| l <= 32),
        _ => None,
    };
    let Some(prefix_len) = prefix_len else {
        return false;
    };

    model.security_mut().nat_pools.insert(
        name.to_string(),
        NatPool {
            name: name.to_string(),
            start_ip,
            end_ip,
            prefix_len,
        },
    );
    consumed.mark(node_id);
    consumed.record_definition(StructureId::new(StructureKind::NatPool, name), node_id);
    true
}

#[allow(clippy::too_many_lines)]
fn lower_nat_rule<F>(
    text: &str,
    node_id: NodeId,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
    canonicalize_iface: F,
) -> bool
where
    F: Fn(&str) -> String,
{
    let tokens: Vec<&str> = text.split_whitespace().collect();
    if tokens.len() < 7 || tokens[0] != "ip" || tokens[1] != "nat" || tokens[3] != "source" {
        return false;
    }

    let is_inside = match tokens[2] {
        "inside" => true,
        "outside" => false,
        _ => return false,
    };

    let rule_idx = model.nat_rules().len() + 1;
    if tokens[4] == "static" {
        let (ip_protocol, ip1_str, port1, ip2_str, port2, tail) =
            if tokens.len() >= 10 && matches!(tokens[5], "tcp" | "udp") {
                let proto = if tokens[5] == "tcp" { 6u8 } else { 17u8 };
                let (Ok(p1), Ok(p2)) = (tokens[7].parse::<u16>(), tokens[9].parse::<u16>()) else {
                    return false;
                };
                (
                    Some(proto),
                    tokens[6],
                    Some(p1),
                    tokens[8],
                    Some(p2),
                    &tokens[10..],
                )
            } else if tokens.len() >= 7 {
                (None, tokens[5], None, tokens[6], None, &tokens[7..])
            } else {
                return false;
            };
        let (Ok(ip1), Ok(ip2)) = (ip1_str.parse::<Ipv4Addr>(), ip2_str.parse::<Ipv4Addr>()) else {
            return false;
        };
        let (vrf, _, reversible) = parse_nat_tail(tail);
        let (direction, match_ip, match_port, trans_ip, translated_port, prefix_name) = if is_inside
        {
            (
                NatDirection::Source,
                ip1,
                port1,
                ip2,
                port2,
                "nat_inside_static",
            )
        } else {
            // ip nat outside source static [tcp|udp] <outside-global> [gport] <outside-local> [lport]
            // Inside-to-outside packets destined to <outside-local> are DNAT'd to <outside-global>.
            (
                NatDirection::Destination,
                ip2,
                port2,
                ip1,
                port1,
                "nat_outside_static",
            )
        };
        let (Ok(match_prefix), Ok(translated_prefix)) =
            (Ipv4Prefix::new(match_ip, 32), Ipv4Prefix::new(trans_ip, 32))
        else {
            return false;
        };
        model.security_mut().nat_rules.push(NatRule {
            name: format!("{prefix_name}_{rule_idx}"),
            direction,
            kind: NatKind::Static,
            match_acl: None,
            match_prefix: Some(hier_config_ir::IpPrefix::V4(match_prefix)),
            translated_prefix: Some(hier_config_ir::IpPrefix::V4(translated_prefix)),
            ip_protocol,
            match_port,
            translated_port,
            pool_name: None,
            interface: None,
            vrf,
            overload: ip_protocol.is_some(),
            match_route_map: None,
            reversible,
        });
        consumed.mark(node_id);
        return true;
    }

    if is_inside && tokens[4] == "list" && tokens.len() >= 8 {
        let acl_name = tokens[5];
        let target_kind = tokens[6];
        let target_val = tokens[7];
        let (vrf, overload, reversible) = parse_nat_tail(&tokens[8..]);
        let (pool_name, interface, prefix_name) = match target_kind {
            "pool" => (Some(target_val.to_string()), None, "nat_inside_pool"),
            "interface" => (
                None,
                Some(canonicalize_iface(target_val)),
                "nat_inside_iface",
            ),
            _ => return false,
        };
        model.structure_references_mut().push(StructureRef {
            target: StructureId::new(StructureKind::Ipv4Acl, acl_name),
            context: format!("nat_rule {prefix_name}_{rule_idx}"),
            line_text: Some(text.to_string()),
        });
        model.security_mut().nat_rules.push(NatRule {
            name: format!("{prefix_name}_{rule_idx}"),
            direction: NatDirection::Source,
            kind: NatKind::DynamicPool,
            match_acl: Some(acl_name.to_string()),
            match_prefix: None,
            translated_prefix: None,
            ip_protocol: None,
            match_port: None,
            translated_port: None,
            pool_name,
            interface,
            vrf,
            overload,
            match_route_map: None,
            reversible,
        });
        consumed.mark(node_id);
        return true;
    }

    if is_inside && tokens[4] == "route-map" && tokens.len() >= 8 {
        let rm_name = tokens[5];
        let target_kind = tokens[6];
        let target_val = tokens[7];
        let (vrf, overload, reversible) = parse_nat_tail(&tokens[8..]);
        let (pool_name, interface) = match target_kind {
            "pool" => (Some(target_val.to_string()), None),
            "interface" => (None, Some(canonicalize_iface(target_val))),
            _ => return false,
        };
        let rule_name = format!("nat_inside_route_map:{rm_name}:{rule_idx}");
        model.structure_references_mut().push(StructureRef {
            target: StructureId::new(StructureKind::RoutePolicy, rm_name),
            context: format!("nat_rule {rule_name}"),
            line_text: Some(text.to_string()),
        });
        model.security_mut().nat_rules.push(NatRule {
            name: rule_name,
            direction: NatDirection::Source,
            kind: NatKind::DynamicPool,
            match_acl: None,
            match_prefix: None,
            translated_prefix: None,
            ip_protocol: None,
            match_port: None,
            translated_port: None,
            pool_name,
            interface,
            vrf,
            overload,
            match_route_map: Some(rm_name.to_string()),
            reversible,
        });
        consumed.mark(node_id);
        return true;
    }

    false
}

fn parse_nat_tail(tail: &[&str]) -> (Option<String>, bool, bool) {
    let mut vrf = None;
    let mut overload = false;
    let mut reversible = false;
    let mut i = 0;
    while i < tail.len() {
        match tail[i] {
            "vrf" if i + 1 < tail.len() => {
                vrf = Some(tail[i + 1].to_string());
                i += 2;
            }
            "overload" => {
                overload = true;
                i += 1;
            }
            "reversible" => {
                reversible = true;
                i += 1;
            }
            _ => i += 1,
        }
    }
    (vrf, overload, reversible)
}

fn emit_network_object_groups(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    let Some(sec) = model.security.as_deref() else {
        return Ok(());
    };
    for group in sec.network_object_groups.values() {
        let parent = tree.add_child(
            tree.root,
            &format!("object-group network {}", group.name),
            true,
            true,
        )?;
        for prefix in &group.prefixes {
            let line = if prefix.prefix_len() == 32 {
                format!("host {}", prefix.addr())
            } else {
                format!("{} {}", prefix.addr(), prefix.mask())
            };
            tree.add_child(parent, &line, true, true)?;
        }
        for nested in &group.nested_groups {
            tree.add_child(parent, &format!("group-object {nested}"), true, true)?;
        }
    }
    Ok(())
}

fn emit_service_object_groups(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    let Some(sec) = model.security.as_deref() else {
        return Ok(());
    };
    for group in sec.service_object_groups.values() {
        let parent = tree.add_child(
            tree.root,
            &format!("object-group service {}", group.name),
            true,
            true,
        )?;
        for entry in &group.entries {
            let line = format_service_entry(entry);
            tree.add_child(parent, &line, true, true)?;
        }
        for nested in &group.nested_groups {
            tree.add_child(parent, &format!("group-object {nested}"), true, true)?;
        }
    }
    Ok(())
}

fn format_service_entry(entry: &ServiceObjectEntry) -> String {
    let mut out = match entry.protocol {
        IpProtocol::Any => "ip".to_string(),
        other => other.to_string(),
    };
    if !entry.src_ports.is_empty()
        && let Some(p) = format_port_spec(&entry.src_ports)
    {
        let _ = write!(out, " source {p}");
    }
    if !entry.dst_ports.is_empty()
        && let Some(p) = format_port_spec(&entry.dst_ports)
    {
        if entry.src_ports.is_empty() {
            let _ = write!(out, " {p}");
        } else {
            let _ = write!(out, " destination {p}");
        }
    }
    if entry.protocol == IpProtocol::Icmp
        && let Some(t) = entry.icmp_type
    {
        let _ = write!(out, " {t}");
        if let Some(c) = entry.icmp_code {
            let _ = write!(out, " {c}");
        }
    }
    out
}

fn format_port_spec(ports: &[PortRange]) -> Option<String> {
    let range = ports.first()?;
    if range.start() == range.end() {
        Some(format!("eq {}", range.start()))
    } else if range.start() == 0 {
        Some(format!("lt {}", range.end().saturating_add(1)))
    } else if range.end() == u16::MAX {
        Some(format!("gt {}", range.start().saturating_sub(1)))
    } else {
        Some(format!("range {} {}", range.start(), range.end()))
    }
}

fn emit_nat_pools(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    for pool in model
        .nat_pools()
        .into_iter()
        .flat_map(std::collections::BTreeMap::values)
    {
        let mask = prefix_len_to_mask(pool.prefix_len);
        let line = format!(
            "ip nat pool {} {} {} netmask {mask}",
            pool.name, pool.start_ip, pool.end_ip
        );
        tree.add_child(tree.root, &line, true, true)?;
    }
    Ok(())
}

fn format_dynamic_pool_nat_line(rule: &NatRule) -> Option<String> {
    if let Some(acl) = &rule.match_acl {
        if let Some(pool) = &rule.pool_name {
            Some(format!("ip nat inside source list {acl} pool {pool}"))
        } else {
            rule.interface
                .as_ref()
                .map(|iface| format!("ip nat inside source list {acl} interface {iface}"))
        }
    } else if let Some(rm_name) = rule.match_route_map.as_deref().or_else(|| {
        rule.name
            .strip_prefix("nat_inside_route_map:")
            .and_then(|s| s.rsplit_once(':').map(|(rm, _)| rm))
    }) {
        if let Some(pool) = &rule.pool_name {
            Some(format!(
                "ip nat inside source route-map {rm_name} pool {pool}"
            ))
        } else {
            rule.interface
                .as_ref()
                .map(|iface| format!("ip nat inside source route-map {rm_name} interface {iface}"))
        }
    } else {
        None
    }
}

fn emit_nat_rules(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    for rule in model.nat_rules() {
        let mut line = match (rule.direction, rule.kind) {
            (NatDirection::Source, NatKind::Static) => {
                let (Some(m), Some(t)) = (rule.match_ipv4_prefix(), rule.translated_ipv4_prefix())
                else {
                    continue;
                };
                if let (Some(proto), Some(mp), Some(tp)) =
                    (rule.ip_protocol, rule.match_port, rule.translated_port)
                {
                    let p = if proto == 17 { "udp" } else { "tcp" };
                    format!(
                        "ip nat inside source static {p} {} {mp} {} {tp}",
                        m.addr(),
                        t.addr()
                    )
                } else {
                    format!("ip nat inside source static {} {}", m.addr(), t.addr())
                }
            }
            (NatDirection::Destination, NatKind::Static) => {
                let (Some(m), Some(t)) = (rule.match_ipv4_prefix(), rule.translated_ipv4_prefix())
                else {
                    continue;
                };
                if let (Some(proto), Some(mp), Some(tp)) =
                    (rule.ip_protocol, rule.match_port, rule.translated_port)
                {
                    let p = if proto == 17 { "udp" } else { "tcp" };
                    format!(
                        "ip nat outside source static {p} {} {tp} {} {mp}",
                        t.addr(),
                        m.addr()
                    )
                } else {
                    format!("ip nat outside source static {} {}", t.addr(), m.addr())
                }
            }
            (NatDirection::Source, NatKind::DynamicPool) => {
                let Some(l) = format_dynamic_pool_nat_line(rule) else {
                    continue;
                };
                l
            }
            (NatDirection::Destination, NatKind::DynamicPool) => continue,
        };
        if let Some(vrf) = &rule.vrf {
            let _ = write!(line, " vrf {vrf}");
        }
        if rule.overload {
            line.push_str(" overload");
        }
        if rule.reversible {
            line.push_str(" reversible");
        }
        tree.add_child(tree.root, &line, true, true)?;
    }
    Ok(())
}

fn emit_pbr_policies(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    for policy in model
        .pbr_policies()
        .into_iter()
        .flat_map(std::collections::BTreeMap::values)
    {
        for (idx, entry) in policy.entries.iter().enumerate() {
            #[allow(clippy::cast_possible_truncation)]
            let seq = entry
                .sequence
                .unwrap_or_else(|| ((idx as u32) + 1) * PBR_SEQ_STEP);
            let header = format!("route-map {} permit {seq}", policy.name);
            let parent = tree.add_child(tree.root, &header, true, true)?;
            if let Some(acl) = &entry.match_acl {
                tree.add_child(parent, &format!("match ip address {acl}"), true, true)?;
            }
            if let Some(nh) = entry.set_next_hop {
                tree.add_child(parent, &format!("set ip next-hop {nh}"), true, true)?;
            }
            if let Some(vrf) = &entry.set_next_vrf {
                tree.add_child(parent, &format!("set vrf {vrf}"), true, true)?;
            }
            if entry.drop {
                tree.add_child(parent, "set interface Null0", true, true)?;
            }
        }
    }
    Ok(())
}

fn parse_route_map_header(text: &str) -> Option<(&str, bool, Option<u32>)> {
    let rest = text.strip_prefix("route-map ")?;
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    match tokens.as_slice() {
        [name, action] => {
            let is_permit = action.eq_ignore_ascii_case("permit");
            Some((name, is_permit, None))
        }
        [name, action, seq_s] => {
            let is_permit = action.eq_ignore_ascii_case("permit");
            let seq = seq_s.parse::<u32>().ok()?;
            Some((name, is_permit, Some(seq)))
        }
        _ => None,
    }
}

fn is_set_interface_null0(text: &str) -> bool {
    let tokens: Vec<&str> = text.split_whitespace().collect();
    tokens.len() == 3
        && tokens[0].eq_ignore_ascii_case("set")
        && tokens[1].eq_ignore_ascii_case("interface")
        && tokens[2].eq_ignore_ascii_case("null0")
}

fn strip_leading_sequence<'a>(tokens: &'a [&'a str]) -> &'a [&'a str] {
    if tokens.len() >= 2 && tokens[0].parse::<u32>().is_ok() {
        &tokens[1..]
    } else {
        tokens
    }
}

const fn mask_to_prefix_len(mask: Ipv4Addr) -> Option<u8> {
    let bits = mask.to_bits();
    let ones = bits.leading_ones();
    let zeros = bits.trailing_zeros();
    if ones + zeros == 32 {
        #[allow(clippy::cast_possible_truncation)]
        Some(ones as u8)
    } else {
        None
    }
}

const fn prefix_len_to_mask(prefix_len: u8) -> Ipv4Addr {
    if prefix_len == 0 {
        Ipv4Addr::UNSPECIFIED
    } else {
        Ipv4Addr::from_bits(u32::MAX << (32 - prefix_len))
    }
}
