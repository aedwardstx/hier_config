//! Shared codec lowering and emission helpers for ACL object-groups,
//! static/dynamic NAT rules & pools, and Policy-Based Routing (PBR) across
//! Cisco IOS/IOS-XE, Arista EOS, Cisco NX-OS, and Cisco IOS-XR.

use crate::canonicalize::{canonicalize_l4_port, mask_bits_to_plen};
use crate::ospf_vrf_codecs::TreeEmitter;
use hier_config_core::{NodeId, Tree};
use hier_config_ir::codec::RenderError;
use hier_config_ir::policy_fwd::{
    NatDirection, NatKind, NatPool, NatRule, NetworkObjectGroup, PbrEntry, PbrNextHop, PbrPolicy,
    ServiceObjectEntry, ServiceObjectGroup,
};
use hier_config_ir::primitives::{
    IpPrefix, IpProtocol, Ipv4Prefix, PortRange, format_dscp_value, parse_dscp_value,
};
use hier_config_ir::qos::{QosClassMatchClause, QosMatchCriterion};
use hier_config_ir::residual::ConsumedNodes;
use hier_config_ir::schema::{NeutralConfig, NeutralInterface, StructureId, StructureKind};
use std::collections::{BTreeSet, HashMap};
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr};

const PBR_SEQ_STEP: u32 = 10;

fn parse_keyword_pair(
    tokens: &[&str],
    idx: &mut usize,
    matches_kw: impl FnOnce(&str) -> bool,
) -> Option<String> {
    if tokens.get(*idx).is_some_and(|t| matches_kw(t))
        && let Some(name) = tokens.get(*idx + 1)
    {
        *idx += 2;
        return Some((*name).to_string());
    }
    None
}

/// Attempts to parse an `object-group <name>` token pair at `tokens[*idx]` for
/// ACL service/protocol position. Advances `*idx` by 2 on match.
pub fn parse_acl_service_object_group(tokens: &[&str], idx: &mut usize) -> Option<String> {
    parse_keyword_pair(tokens, idx, |t| t == "object-group")
}

/// Attempts to parse a network object-group reference (`object-group <name>`,
/// NX-OS `addrgroup <name>`, or XR `net-group <name>`) at `tokens[*idx]`.
/// Advances `*idx` by 2 on match.
pub fn parse_acl_network_object_group(tokens: &[&str], idx: &mut usize) -> Option<String> {
    parse_keyword_pair(tokens, idx, |t| {
        matches!(t, "object-group" | "addrgroup" | "net-group")
    })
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

/// Lowers an interface-level PBR binding (`ip policy route-map <name>`,
/// `ipv6 policy route-map <name>`, or XR `service-policy type pbr input <name>`).
///
/// Returns `true` if `text` was recognized (caller marks the node consumed).
pub fn lower_interface_pbr_leaf(text: &str, iface: &mut NeutralInterface) -> bool {
    if let Some(name) = text
        .strip_prefix("ipv6 policy route-map ")
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        iface.security_mut().ipv6_pbr_policy = Some(name.to_string());
        return true;
    }

    let Some(name) = text
        .strip_prefix("ip policy route-map ")
        .or_else(|| text.strip_prefix("service-policy type pbr input "))
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return false;
    };

    iface.security_mut().pbr_policy = Some(name.to_string());
    true
}

fn is_pbr_specific_child(ctext: &str) -> bool {
    ctext.starts_with("set vrf ")
        || ctext.starts_with("set ip vrf ")
        || ctext.starts_with("set ipv6 vrf ")
        || ctext.starts_with("set ip default next-hop ")
        || ctext.starts_with("set ipv6 default next-hop ")
        || ctext.starts_with("set ip next-hop verify-availability ")
        || ctext.starts_with("set ipv6 next-hop verify-availability ")
        || ctext.starts_with("set interface ")
        || ((ctext.starts_with("set ip next-hop ") || ctext.starts_with("set ipv6 next-hop "))
            && ctext.contains(" track "))
}

/// Populates `model.pbr_policies` from `route-map` stanzas in `tree` that are
/// bound by any interface's `pbr_policy` / `ipv6_pbr_policy` or contain PBR-specific actions.
pub fn synthesize_pbr_policies(
    tree: &Tree,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    synthesize_pbr_policies_with_iface(tree, model, consumed, str::to_string);
}

fn push_unique<T: PartialEq>(out: &mut Vec<T>, item: T) {
    if !out.contains(&item) {
        out.push(item);
    }
}

fn strip_ip_or_ipv6<'a>(text: &'a str, suffix: &str) -> Option<&'a str> {
    text.strip_prefix("match ip ")
        .or_else(|| text.strip_prefix("match ipv6 "))
        .and_then(|r| r.strip_prefix(suffix))
}

fn strip_set_ip_or_ipv6<'a>(text: &'a str, suffix: &str) -> Option<&'a str> {
    text.strip_prefix("set ip ")
        .or_else(|| text.strip_prefix("set ipv6 "))
        .and_then(|r| r.strip_prefix(suffix))
}

/// Like [`synthesize_pbr_policies`], canonicalizing `set interface <name>` using `canonicalize_iface`.
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
pub fn synthesize_pbr_policies_with_iface<F>(
    tree: &Tree,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
    canonicalize_iface: F,
) where
    F: Fn(&str) -> String,
{
    let index = crate::codec_util::TreeSectionIndex::build(tree, &canonicalize_iface);
    synthesize_pbr_policies_indexed(tree, &index, model, consumed, canonicalize_iface);
}

#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
pub fn synthesize_pbr_policies_indexed<F>(
    tree: &Tree,
    index: &crate::codec_util::TreeSectionIndex,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
    canonicalize_iface: F,
) where
    F: Fn(&str) -> String,
{
    if index.route_maps.is_empty() {
        return;
    }
    let mut pbr_names: BTreeSet<String> = model
        .interfaces
        .values()
        .flat_map(|iface| [iface.pbr_policy(), iface.ipv6_pbr_policy()])
        .flatten()
        .map(str::to_string)
        .collect();

    for &top_id in &index.route_maps {
        let text = tree.arena[top_id].text.trim();
        let Some((name, _, _)) = parse_route_map_header(text) else {
            continue;
        };
        if tree.arena[top_id]
            .children
            .iter()
            .any(|cid| is_pbr_specific_child(tree.arena[cid].text.trim()))
        {
            pbr_names.insert(name.to_string());
        }
    }

    if pbr_names.is_empty() {
        return;
    }

    for &top_id in &index.route_maps {
        let text = tree.arena[top_id].text.trim();
        let Some((name, is_permit, seq)) = parse_route_map_header(text) else {
            continue;
        };
        if !pbr_names.contains(name) {
            continue;
        }

        let mut acls: Vec<String> = Vec::new();
        let mut match_prefix_lists: Vec<String> = Vec::new();
        let mut dscps: Vec<u8> = Vec::new();
        let mut packet_length_min: Option<u16> = None;
        let mut packet_length_max: Option<u16> = None;
        let mut verified_nhs: Vec<(u32, PbrNextHop)> = Vec::new();
        let mut ordered_nhs: Vec<PbrNextHop> = Vec::new();
        let mut default_next_hop = false;
        let mut set_next_vrf: Option<String> = None;
        let mut set_interface: Option<String> = None;
        let mut drop = false;
        let mut matched_children = Vec::new();

        for cid in tree.arena[top_id].children.iter() {
            let ctext = tree.arena[cid].text.trim();
            if let Some(rest) = strip_ip_or_ipv6(ctext, "address prefix-list ") {
                let pls: Vec<String> = rest.split_whitespace().map(str::to_string).collect();
                if !pls.is_empty() {
                    for p in pls {
                        push_unique(&mut match_prefix_lists, p);
                    }
                    matched_children.push(cid);
                }
            } else if let Some(rest) = strip_ip_or_ipv6(ctext, "address ") {
                let toks: Vec<&str> = rest.split_whitespace().collect();
                if !toks.is_empty() && toks[0] != "prefix-list" {
                    for tok in toks {
                        push_unique(&mut acls, tok.to_string());
                    }
                    matched_children.push(cid);
                }
            } else if let Some(rest) =
                strip_ip_or_ipv6(ctext, "dscp ").or_else(|| ctext.strip_prefix("match dscp "))
            {
                let parsed: Option<Vec<u8>> =
                    rest.split_whitespace().map(parse_dscp_value).collect();
                if let Some(vals) = parsed.filter(|v| !v.is_empty()) {
                    for d in vals {
                        push_unique(&mut dscps, d);
                    }
                    matched_children.push(cid);
                }
            } else if let Some(rest) = ctext.strip_prefix("match length ") {
                let toks: Vec<&str> = rest.split_whitespace().collect();
                if let [lo_s, hi_s] = toks.as_slice()
                    && let (Ok(lo), Ok(hi)) = (lo_s.parse::<u16>(), hi_s.parse::<u16>())
                    && lo <= hi
                {
                    packet_length_min = Some(lo);
                    packet_length_max = Some(hi);
                    matched_children.push(cid);
                }
            } else if let Some(rest) = strip_set_ip_or_ipv6(ctext, "next-hop verify-availability ")
            {
                // `<ip> <seq> track <id>` or `<ip> track <id>`
                let toks: Vec<&str> = rest.split_whitespace().collect();
                match toks.as_slice() {
                    [ip_s, seq_s, "track", tid_s] => {
                        if let (Ok(ip), Ok(vseq), Ok(tid)) = (
                            ip_s.parse::<IpAddr>(),
                            seq_s.parse::<u32>(),
                            tid_s.parse::<u32>(),
                        ) {
                            verified_nhs.push((vseq, PbrNextHop::new(ip).with_track_id(tid)));
                            matched_children.push(cid);
                        }
                    }
                    [ip_s, "track", tid_s] => {
                        if let (Ok(ip), Ok(tid)) = (ip_s.parse::<IpAddr>(), tid_s.parse::<u32>()) {
                            ordered_nhs.push(PbrNextHop::new(ip).with_track_id(tid));
                            matched_children.push(cid);
                        }
                    }
                    _ => {}
                }
            } else if let Some(rest) = strip_set_ip_or_ipv6(ctext, "default next-hop ") {
                if parse_next_hop_tokens(rest, None, &mut ordered_nhs) {
                    default_next_hop = true;
                    matched_children.push(cid);
                }
            } else if let Some(rest) = strip_set_ip_or_ipv6(ctext, "vrf ") {
                let toks: Vec<&str> = rest.split_whitespace().collect();
                if toks.len() >= 3 && toks[1] == "next-hop" {
                    let vrf_name = toks[0];
                    let tail = toks[2..].join(" ");
                    if parse_next_hop_tokens(&tail, Some(vrf_name), &mut ordered_nhs) {
                        matched_children.push(cid);
                    }
                } else if toks.len() == 1 && !toks[0].is_empty() {
                    set_next_vrf = Some(toks[0].to_string());
                    matched_children.push(cid);
                }
            } else if let Some(rest) = strip_set_ip_or_ipv6(ctext, "next-hop ") {
                if parse_next_hop_tokens(rest, None, &mut ordered_nhs) {
                    matched_children.push(cid);
                }
            } else if let Some(vrf) = ctext.strip_prefix("set vrf ") {
                let vrf_name = vrf.trim();
                if !vrf_name.is_empty() {
                    set_next_vrf = Some(vrf_name.to_string());
                    matched_children.push(cid);
                }
            } else if is_set_interface_null0(ctext) {
                drop = true;
                matched_children.push(cid);
            } else if let Some(if_rest) = ctext.strip_prefix("set interface ")
                && let Some(if_tok) = if_rest.split_whitespace().next()
                && !if_tok.is_empty()
            {
                set_interface = Some(canonicalize_iface(if_tok));
                matched_children.push(cid);
            }
        }

        verified_nhs.sort_by_key(|(vseq, _)| *vseq);
        let mut all_nhs: Vec<PbrNextHop> = verified_nhs.into_iter().map(|(_, nh)| nh).collect();
        all_nhs.extend(ordered_nhs);

        let (set_next_hop, next_hops) =
            if all_nhs.len() == 1 && all_nhs[0].track_id.is_none() && all_nhs[0].vrf.is_none() {
                (Some(all_nhs[0].address), Vec::new())
            } else {
                (None, all_nhs)
            };

        let (match_acl, match_acls) = if acls.len() == 1 {
            (acls.pop(), Vec::new())
        } else {
            (None, acls)
        };

        let bypass = !is_permit;
        let entry = PbrEntry {
            name: None,
            sequence: seq,
            bypass,
            match_acl,
            match_acls,
            match_prefix_lists,
            src_prefixes: Vec::new(),
            dst_prefixes: Vec::new(),
            protocol: None,
            src_ports: Vec::new(),
            dst_ports: Vec::new(),
            dscps,
            packet_length_min,
            packet_length_max,
            set_next_hop,
            next_hops,
            default_next_hop,
            set_next_vrf,
            set_interface,
            drop,
        };

        if entry.has_match_criteria() || entry.has_action() {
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
            policy.entries.push(entry);
        }
    }
}

fn parse_next_hop_tokens(rest: &str, vrf: Option<&str>, out: &mut Vec<PbrNextHop>) -> bool {
    let toks: Vec<&str> = rest.split_whitespace().collect();
    if toks.is_empty() {
        return false;
    }
    if let [ip_s, "track", tid_s] = toks.as_slice()
        && let (Ok(ip), Ok(tid)) = (ip_s.parse::<IpAddr>(), tid_s.parse::<u32>())
    {
        let mut nh = PbrNextHop::new(ip).with_track_id(tid);
        if let Some(v) = vrf {
            nh = nh.with_vrf(v);
        }
        out.push(nh);
        return true;
    }
    let mut parsed = Vec::new();
    for tok in toks {
        let Ok(ip) = tok.parse::<IpAddr>() else {
            return false;
        };
        let mut nh = PbrNextHop::new(ip);
        if let Some(v) = vrf {
            nh = nh.with_vrf(v);
        }
        parsed.push(nh);
    }
    out.extend(parsed);
    true
}

/// Emits object-groups, NAT pools, NAT rules, and IOS-style PBR route-maps into `tree`.
///
/// # Errors
/// Returns [`RenderError`] if tree insertion fails.
pub fn emit_policy_fwd(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    emit_policy_fwd_with_opts(tree, model, true)
}

/// Like [`emit_policy_fwd`], selecting `verify-availability` (`true` for Cisco IOS) vs
/// inline `track <id>` (`false` for Arista EOS / Cisco NX-OS) on tracked PBR next-hops.
///
/// # Errors
/// Returns [`RenderError`] if tree insertion fails.
pub fn emit_policy_fwd_with_opts(
    tree: &mut Tree,
    model: &NeutralConfig,
    use_verify_availability: bool,
) -> Result<(), RenderError> {
    emit_network_object_groups(tree, model)?;
    emit_service_object_groups(tree, model)?;
    emit_nat_pools(tree, model)?;
    emit_nat_rules(tree, model)?;
    emit_pbr_policies(tree, model, use_verify_availability)?;
    Ok(())
}

/// Emits object-groups, NAT pools, NAT rules, and IOS-XR `class-map type traffic` +
/// `policy-map type pbr` stanzas into `tree`.
///
/// # Errors
/// Returns [`RenderError`] if tree insertion fails.
pub fn emit_xr_policy_fwd(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    emit_network_object_groups(tree, model)?;
    emit_service_object_groups(tree, model)?;
    emit_nat_pools(tree, model)?;
    emit_nat_rules(tree, model)?;
    emit_xr_pbr_policies(tree, model)?;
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
                group.extra_mut().nested_groups.push((*nested).into());
                consumed.mark(cid);
            }
            ["host", ip_s] => {
                if let Ok(ip) = ip_s.parse::<Ipv4Addr>()
                    && let Ok(prefix) = Ipv4Prefix::new(ip, 32)
                {
                    group.push_prefix(prefix);
                    consumed.mark(cid);
                }
            }
            [cidr] => {
                if let Ok(prefix) = cidr.parse::<Ipv4Prefix>() {
                    group.push_prefix(prefix);
                    consumed.mark(cid);
                } else if let Ok(v6) = cidr.parse::<hier_config_ir::Ipv6Prefix>() {
                    group.extra_mut().ipv6_prefixes.push(v6);
                    consumed.mark(cid);
                }
            }
            [ip_s, mask_s] => {
                if let (Ok(ip), Ok(mask)) = (ip_s.parse::<Ipv4Addr>(), mask_s.parse::<Ipv4Addr>())
                    && let Some(len) = mask_bits_to_plen(mask.to_bits())
                    && let Ok(prefix) = Ipv4Prefix::new(ip, len)
                {
                    group.push_prefix(prefix);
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
    let op = *tokens.get(*idx)?;
    if op == "range" {
        let lo = canonicalize_l4_port(tokens.get(*idx + 1)?)?;
        let hi = canonicalize_l4_port(tokens.get(*idx + 2)?)?;
        *idx += 3;
        return Some(vec![PortRange::new(lo, hi).ok()?]);
    }
    let port = canonicalize_l4_port(tokens.get(*idx + 1)?)?;
    let range = match op {
        "eq" => PortRange::single(port),
        "gt" => PortRange::new(port.checked_add(1)?, u16::MAX).ok()?,
        "lt" => PortRange::new(0, port.checked_sub(1)?).ok()?,
        _ => return None,
    };
    *idx += 2;
    Some(vec![range])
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
            .and_then(|m| mask_bits_to_plen(m.to_bits())),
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
            match_prefix: Some(IpPrefix::V4(match_prefix)),
            translated_prefix: Some(IpPrefix::V4(translated_prefix)),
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

    if is_inside && matches!(tokens[4], "list" | "route-map") && tokens.len() >= 8 {
        let src_name = tokens[5];
        let (vrf, overload, reversible) = parse_nat_tail(&tokens[8..]);
        let (pool_name, interface) = match tokens[6] {
            "pool" => (Some(tokens[7].to_string()), None),
            "interface" => (None, Some(canonicalize_iface(tokens[7]))),
            _ => return false,
        };
        let (rule_name, match_acl, match_route_map) = if tokens[4] == "list" {
            let prefix = if pool_name.is_some() {
                "nat_inside_pool"
            } else {
                "nat_inside_iface"
            };
            (
                format!("{prefix}_{rule_idx}"),
                Some(src_name.to_string()),
                None,
            )
        } else {
            (
                format!("nat_inside_route_map:{src_name}:{rule_idx}"),
                None,
                Some(src_name.to_string()),
            )
        };
        model.security_mut().nat_rules.push(NatRule {
            name: rule_name,
            direction: NatDirection::Source,
            kind: NatKind::DynamicPool,
            match_acl,
            match_prefix: None,
            translated_prefix: None,
            ip_protocol: None,
            match_port: None,
            translated_port: None,
            pool_name,
            interface,
            vrf,
            overload,
            match_route_map,
            reversible,
        });
        consumed.mark(node_id);
        return true;
    }

    false
}

fn parse_nat_tail(tail: &[&str]) -> (Option<String>, bool, bool) {
    (
        crate::codec_util::find_kw_value(tail, "vrf").map(str::to_string),
        crate::codec_util::has_kw(tail, "overload"),
        crate::codec_util::has_kw(tail, "reversible"),
    )
}

fn add_line(tree: &mut Tree, parent: NodeId, text: &str) -> Result<NodeId, RenderError> {
    Ok(tree.add_child(parent, text, true, true)?)
}

fn emit_network_object_groups(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    let Some(sec) = model.security.as_deref() else {
        return Ok(());
    };
    for group in sec.network_object_groups.values() {
        let parent = add_line(
            tree,
            tree.root,
            &format!("object-group network {}", group.name),
        )?;
        for prefix in group.prefixes() {
            let line = if prefix.prefix_len() == 32 {
                format!("host {}", prefix.addr())
            } else {
                format!("{} {}", prefix.addr(), prefix.mask())
            };
            add_line(tree, parent, &line)?;
        }
        for prefix in group.ipv6_prefixes() {
            add_line(tree, parent, &prefix.to_string())?;
        }
        for nested in group.nested_groups() {
            add_line(tree, parent, &format!("group-object {nested}"))?;
        }
    }
    Ok(())
}

fn emit_service_object_groups(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    let Some(sec) = model.security.as_deref() else {
        return Ok(());
    };
    for group in sec.service_object_groups.values() {
        let parent = add_line(
            tree,
            tree.root,
            &format!("object-group service {}", group.name),
        )?;
        for entry in &group.entries {
            add_line(tree, parent, &format_service_entry(entry))?;
        }
        for nested in &group.nested_groups {
            add_line(tree, parent, &format!("group-object {nested}"))?;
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
        add_line(
            tree,
            tree.root,
            &format!(
                "ip nat pool {} {} {} netmask {mask}",
                pool.name, pool.start_ip, pool.end_ip
            ),
        )?;
    }
    Ok(())
}

fn format_dynamic_pool_nat_line(rule: &NatRule) -> Option<String> {
    let matcher = if let Some(acl) = &rule.match_acl {
        format!("list {acl}")
    } else {
        let rm_name = rule.match_route_map.as_deref().or_else(|| {
            rule.name
                .strip_prefix("nat_inside_route_map:")
                .and_then(|s| s.rsplit_once(':').map(|(rm, _)| rm))
        })?;
        format!("route-map {rm_name}")
    };
    let target = if let Some(pool) = &rule.pool_name {
        format!("pool {pool}")
    } else {
        format!("interface {}", rule.interface.as_ref()?)
    };
    Some(format!("ip nat inside source {matcher} {target}"))
}

fn emit_nat_rules(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    for rule in model.nat_rules() {
        let mut line = match (rule.direction, rule.kind) {
            (dir, NatKind::Static) => {
                let (Some(m), Some(t)) = (rule.match_ipv4_prefix(), rule.translated_ipv4_prefix())
                else {
                    continue;
                };
                let (side, (ip1, p1), (ip2, p2)) = match dir {
                    NatDirection::Source => (
                        "inside",
                        (m.addr(), rule.match_port),
                        (t.addr(), rule.translated_port),
                    ),
                    NatDirection::Destination => (
                        "outside",
                        (t.addr(), rule.translated_port),
                        (m.addr(), rule.match_port),
                    ),
                };
                if let (Some(proto), Some(port1), Some(port2)) = (rule.ip_protocol, p1, p2) {
                    let p = if proto == 17 { "udp" } else { "tcp" };
                    format!("ip nat {side} source static {p} {ip1} {port1} {ip2} {port2}")
                } else {
                    format!("ip nat {side} source static {ip1} {ip2}")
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
        add_line(tree, tree.root, &line)?;
    }
    Ok(())
}

#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn emit_pbr_policies(
    tree: &mut Tree,
    model: &NeutralConfig,
    use_verify_availability: bool,
) -> Result<(), RenderError> {
    let v6_bound_policies: BTreeSet<&str> = model
        .interfaces
        .values()
        .filter_map(NeutralInterface::ipv6_pbr_policy)
        .collect();
    let mut em = TreeEmitter { tree, idemp: true };
    for policy in model
        .pbr_policies()
        .into_iter()
        .flat_map(std::collections::BTreeMap::values)
    {
        let is_v6_policy = v6_bound_policies.contains(policy.name.as_str());
        for (idx, entry) in policy.entries.iter().enumerate() {
            #[allow(clippy::cast_possible_truncation)]
            let seq = entry
                .sequence
                .unwrap_or_else(|| ((idx as u32) + 1) * PBR_SEQ_STEP);
            let action_kw = if entry.bypass { "deny" } else { "permit" };
            let parent = em.root(&format!("route-map {} {action_kw} {seq}", policy.name))?;

            let acls = entry.effective_acls();
            if !acls.is_empty() {
                let is_v6_acl = is_v6_policy
                    || acls.iter().all(|a| {
                        model.ipv6_acls().is_some_and(|m| m.contains_key(a))
                            && !model.ipv4_acls().is_some_and(|m| m.contains_key(a))
                    });
                let kw = if is_v6_acl {
                    "match ipv6 address"
                } else {
                    "match ip address"
                };
                em.add(parent, &format!("{kw} {}", acls.join(" ")))?;
            }
            if !entry.match_prefix_lists.is_empty() {
                let is_v6_pl = is_v6_policy
                    || entry.match_prefix_lists.iter().all(|pl_name| {
                        model.policy.prefix_lists.get(pl_name).is_some_and(|pl| {
                            !pl.entries.is_empty() && pl.entries.iter().all(|e| e.prefix.is_ipv6())
                        })
                    });
                let kw = if is_v6_pl {
                    "match ipv6 address prefix-list"
                } else {
                    "match ip address prefix-list"
                };
                em.add(
                    parent,
                    &format!("{kw} {}", entry.match_prefix_lists.join(" ")),
                )?;
            }
            if !entry.dscps.is_empty() {
                let dscp_str: Vec<String> =
                    entry.dscps.iter().copied().map(format_dscp_value).collect();
                let kw = if is_v6_policy {
                    "match ipv6 dscp"
                } else {
                    "match ip dscp"
                };
                em.add(parent, &format!("{kw} {}", dscp_str.join(" ")))?;
            }
            if let (Some(lo), Some(hi)) = (entry.packet_length_min, entry.packet_length_max) {
                em.add(parent, &format!("match length {lo} {hi}"))?;
            }

            let nhs = entry.effective_next_hops();
            if !nhs.is_empty() {
                emit_pbr_next_hops(
                    &mut em,
                    parent,
                    &nhs,
                    entry.default_next_hop,
                    use_verify_availability,
                )?;
            }
            em.opt(parent, "set vrf", entry.set_next_vrf.as_deref())?;
            if let Some(iface) = &entry.set_interface {
                em.add(parent, &format!("set interface {iface}"))?;
            }
            em.add_if(parent, entry.drop, "set interface Null0")?;
        }
    }
    Ok(())
}

fn emit_pbr_next_hops(
    em: &mut TreeEmitter<'_>,
    parent: NodeId,
    nhs: &[PbrNextHop],
    default_next_hop: bool,
    use_verify_availability: bool,
) -> Result<(), RenderError> {
    let mut plain_v4: Vec<IpAddr> = Vec::new();
    let mut plain_v6: Vec<IpAddr> = Vec::new();
    let mut verify_seq = PBR_SEQ_STEP;
    for nh in nhs {
        let fam = if nh.address.is_ipv6() { "ipv6" } else { "ip" };
        if let Some(tid) = nh.track_id {
            if use_verify_availability {
                em.add(
                    parent,
                    &format!(
                        "set {fam} next-hop verify-availability {} {verify_seq} track {tid}",
                        nh.address
                    ),
                )?;
                verify_seq = verify_seq.saturating_add(PBR_SEQ_STEP);
            } else {
                em.add(
                    parent,
                    &format!("set {fam} next-hop {} track {tid}", nh.address),
                )?;
            }
        } else if let Some(vrf) = &nh.vrf {
            em.add(
                parent,
                &format!("set {fam} vrf {vrf} next-hop {}", nh.address),
            )?;
        } else if nh.address.is_ipv6() {
            plain_v6.push(nh.address);
        } else {
            plain_v4.push(nh.address);
        }
    }
    for (fam, list) in [("ip", &plain_v4), ("ipv6", &plain_v6)] {
        if !list.is_empty() {
            let ips: Vec<String> = list.iter().map(ToString::to_string).collect();
            let def_kw = if default_next_hop { " default" } else { "" };
            em.add(
                parent,
                &format!("set {fam}{def_kw} next-hop {}", ips.join(" ")),
            )?;
        }
    }
    Ok(())
}

/// Lowers IOS-XR `policy-map type pbr <name>` stanzas paired with `class-map type traffic`
/// into `model.pbr_policies`, removing PBR-owned traffic class-maps from `qos_class_maps`.
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
pub fn lower_xr_pbr_policy_maps(
    tree: &Tree,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let index = crate::codec_util::TreeSectionIndex::build(tree, str::to_string);
    lower_xr_pbr_policy_maps_indexed(tree, &index, model, consumed);
}

#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
pub fn lower_xr_pbr_policy_maps_indexed(
    tree: &Tree,
    index: &crate::codec_util::TreeSectionIndex,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    if index.policy_maps.is_empty() {
        return;
    }
    let mut pbr_used_classes: BTreeSet<String> = BTreeSet::new();
    let mut class_map_index: Option<HashMap<&str, Vec<NodeId>>> = None;

    for &top_id in &index.policy_maps {
        if consumed.is_consumed(top_id) {
            continue;
        }
        let text = tree.arena[top_id].text.trim();
        let toks: Vec<&str> = text.split_whitespace().collect();
        let ["policy-map", "type", "pbr", pm_name] = toks.as_slice() else {
            continue;
        };

        let cmap_idx = class_map_index
            .get_or_insert_with(|| build_xr_class_map_index(tree, &index.class_maps));

        let mut pbr = PbrPolicy::new(*pm_name);
        let mut to_consume = Vec::new();
        let mut all_ok = true;

        for (idx, cid) in tree.arena[top_id].children.iter().enumerate() {
            let cline = tree.arena[cid].text.trim();
            if cline == "end-policy-map" || cline == "!" {
                to_consume.push(cid);
                continue;
            }
            let ctoks: Vec<&str> = cline.split_whitespace().collect();
            let class_name = match ctoks.as_slice() {
                ["class", "type", "traffic", name] | ["class", name] if *name != "type" => *name,
                _ => {
                    all_ok = false;
                    continue;
                }
            };

            #[allow(clippy::cast_possible_truncation)]
            let mut entry = PbrEntry {
                name: Some(class_name.to_string()),
                sequence: Some(((idx as u32) + 1) * PBR_SEQ_STEP),
                ..PbrEntry::default()
            };

            if !class_name.eq_ignore_ascii_case("class-default") {
                populate_pbr_entry_from_xr_traffic_class(
                    tree, cmap_idx, model, class_name, &mut entry,
                );
                pbr_used_classes.insert(class_name.to_string());
            }

            let mut class_ok = true;
            let mut class_children = Vec::new();
            let mut nh_list: Vec<PbrNextHop> = Vec::new();
            for aid in tree.arena[cid].children.iter() {
                let aline = tree.arena[aid].text.trim();
                if aline == "!" || parse_xr_pbr_action(aline, &mut entry, &mut nh_list) {
                    class_children.push(aid);
                } else {
                    class_ok = false;
                }
            }
            if nh_list.len() == 1 && nh_list[0].track_id.is_none() && nh_list[0].vrf.is_none() {
                entry.set_next_hop = Some(nh_list[0].address);
            } else if !nh_list.is_empty() {
                entry.next_hops = nh_list;
            }

            if class_ok && entry.has_action() {
                to_consume.push(cid);
                to_consume.extend(class_children);
                pbr.entries.push(entry);
            } else {
                all_ok = false;
            }
        }

        if all_ok && !pbr.entries.is_empty() {
            consumed.mark(top_id);
            consumed
                .record_definition(StructureId::new(StructureKind::PbrPolicy, *pm_name), top_id);
            for nid in to_consume {
                consumed.mark(nid);
            }
            model
                .overlays_mut()
                .pbr_policies
                .insert((*pm_name).to_string(), pbr);
        }
    }

    if !pbr_used_classes.is_empty()
        && let Some(svc_arc) = model.services.as_mut()
    {
        let svc = std::sync::Arc::make_mut(svc_arc);
        let qos_referenced: BTreeSet<&str> = svc
            .qos_policy_maps
            .values()
            .flat_map(|pm| pm.classes.iter().map(|c| c.class_name.as_str()))
            .collect();
        for cname in &pbr_used_classes {
            if !qos_referenced.contains(cname.as_str()) {
                svc.qos_class_maps.remove(cname);
            }
        }
        if svc.is_empty() {
            model.services = None;
        }
    }
}

fn build_xr_class_map_index<'a>(
    tree: &'a Tree,
    class_maps: &[NodeId],
) -> HashMap<&'a str, Vec<NodeId>> {
    let mut index: HashMap<&'a str, Vec<NodeId>> = HashMap::with_capacity(class_maps.len());
    for &top_id in class_maps {
        let hdr = tree.arena[top_id].text.trim();
        if hdr.starts_with("class-map ")
            && let Some(name) = hdr.split_whitespace().last()
        {
            index.entry(name).or_default().push(top_id);
        }
    }
    index
}

fn populate_pbr_entry_from_xr_traffic_class(
    tree: &Tree,
    class_map_index: &HashMap<&str, Vec<NodeId>>,
    model: &NeutralConfig,
    class_name: &str,
    entry: &mut PbrEntry,
) {
    let mut acls = Vec::new();
    if let Some(cm) = model
        .services
        .as_deref()
        .and_then(|s| s.qos_class_maps.get(class_name))
    {
        extract_xr_qos_class_clauses(&cm.clauses, &mut acls, entry);
    } else {
        extract_xr_raw_traffic_class_prefixes(tree, class_map_index, class_name, entry);
    }
    if acls.len() == 1 {
        entry.match_acl = acls.pop();
    } else if acls.len() > 1 {
        entry.match_acls = acls;
    }
}

fn extract_xr_qos_class_clauses(
    clauses: &[QosClassMatchClause],
    acls: &mut Vec<String>,
    entry: &mut PbrEntry,
) {
    for QosClassMatchClause { negated, criterion } in clauses {
        if *negated {
            continue;
        }
        match criterion {
            QosMatchCriterion::Ipv4AccessGroup(a) | QosMatchCriterion::Ipv6AccessGroup(a) => {
                if !acls.contains(a) {
                    acls.push(a.clone());
                }
            }
            QosMatchCriterion::Dscp(ds) => {
                for &d in ds {
                    if !entry.dscps.contains(&d) {
                        entry.dscps.push(d);
                    }
                }
            }
            QosMatchCriterion::Protocol(p) => {
                entry.protocol = Some(*p);
            }
            QosMatchCriterion::Cos(_)
            | QosMatchCriterion::Precedence(_)
            | QosMatchCriterion::QosGroup(_) => {}
        }
    }
}

fn extract_xr_raw_traffic_class_prefixes(
    tree: &Tree,
    class_map_index: &HashMap<&str, Vec<NodeId>>,
    class_name: &str,
    entry: &mut PbrEntry,
) {
    let Some(class_nodes) = class_map_index.get(class_name) else {
        return;
    };
    for &top_id in class_nodes {
        for cid in tree.arena[top_id].children.iter() {
            let toks: Vec<&str> = tree.arena[cid].text.split_whitespace().collect();
            match toks.as_slice() {
                ["match", "source-address", "ipv4" | "ipv6", cidr] => {
                    if let Ok(p) = cidr.parse::<IpPrefix>() {
                        entry.src_prefixes.push(p);
                    }
                }
                ["match", "destination-address", "ipv4" | "ipv6", cidr] => {
                    if let Ok(p) = cidr.parse::<IpPrefix>() {
                        entry.dst_prefixes.push(p);
                    }
                }
                _ => {}
            }
        }
    }
}

fn parse_xr_pbr_action(line: &str, entry: &mut PbrEntry, nh_list: &mut Vec<PbrNextHop>) -> bool {
    let toks: Vec<&str> = line.split_whitespace().collect();
    match toks.as_slice() {
        ["transmit" | "pass"] => {
            entry.bypass = true;
            true
        }
        ["drop"] => {
            entry.drop = true;
            true
        }
        ["redirect" | "set", "vrf", vrf_name] => {
            entry.set_next_vrf = Some((*vrf_name).to_string());
            true
        }
        ["redirect", rest @ ..] => {
            let mut idx = 0;
            if matches!(rest.first(), Some(&"ipv4" | &"ipv6")) {
                idx += 1;
            }
            if rest.get(idx) == Some(&"default-route") {
                entry.default_next_hop = true;
                idx += 1;
            }
            if rest.get(idx) != Some(&"nexthop") {
                return false;
            }
            idx += 1;
            let mut vrf: Option<String> = None;
            let mut ips: Vec<IpAddr> = Vec::new();
            while idx < rest.len() {
                if rest[idx] == "vrf" && idx + 1 < rest.len() {
                    vrf = Some(rest[idx + 1].to_string());
                    idx += 2;
                } else if let Ok(ip) = rest[idx].parse::<IpAddr>() {
                    ips.push(ip);
                    idx += 1;
                } else {
                    return false;
                }
            }
            if ips.is_empty() {
                return false;
            }
            for ip in ips {
                let mut nh = PbrNextHop::new(ip);
                if let Some(v) = &vrf {
                    nh = nh.with_vrf(v.clone());
                }
                nh_list.push(nh);
            }
            true
        }
        _ => false,
    }
}

fn emit_xr_pbr_policies(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    let Some(policies) = model.pbr_policies().filter(|m| !m.is_empty()) else {
        return Ok(());
    };
    let mut emitted_classes: BTreeSet<String> = BTreeSet::new();

    for policy in policies.values() {
        for (idx, entry) in policy.entries.iter().enumerate() {
            emit_xr_traffic_class_for_entry(
                tree,
                model,
                &policy.name,
                idx,
                entry,
                &mut emitted_classes,
            )?;
        }
    }

    for policy in policies.values() {
        emit_xr_single_pbr_policy_map(tree, policy)?;
    }
    Ok(())
}

fn emit_xr_traffic_class_for_entry(
    tree: &mut Tree,
    model: &NeutralConfig,
    pol_name: &str,
    idx: usize,
    entry: &PbrEntry,
    emitted_classes: &mut BTreeSet<String>,
) -> Result<(), RenderError> {
    if !entry.has_match_criteria() {
        return Ok(());
    }
    let cname = entry
        .name
        .clone()
        .unwrap_or_else(|| format!("CM_{pol_name}_{}", (idx + 1) * 10));
    if cname.eq_ignore_ascii_case("class-default") || !emitted_classes.insert(cname.clone()) {
        return Ok(());
    }
    let acls = entry.effective_acls();
    let criterion_count =
        acls.len() + usize::from(!entry.dscps.is_empty()) + usize::from(entry.protocol.is_some());
    let mode_kw = if criterion_count > 1 {
        "match-any"
    } else {
        "match-all"
    };
    let cm_id = add_line_raw(
        tree,
        tree.root,
        &format!("class-map type traffic {mode_kw} {cname}"),
    )?;
    for acl in acls {
        let is_v6 = model.ipv6_acls().is_some_and(|m| m.contains_key(acl))
            && !model.ipv4_acls().is_some_and(|m| m.contains_key(acl));
        let fam = if is_v6 { "ipv6" } else { "ipv4" };
        add_line_raw(tree, cm_id, &format!("match access-group {fam} {acl}"))?;
    }
    if !entry.dscps.is_empty() {
        let ds: Vec<String> = entry.dscps.iter().copied().map(format_dscp_value).collect();
        add_line_raw(tree, cm_id, &format!("match dscp {}", ds.join(" ")))?;
    }
    if let Some(proto) = entry.protocol
        && proto != IpProtocol::Any
    {
        add_line_raw(tree, cm_id, &format!("match protocol {proto}"))?;
    }
    add_line_raw(tree, cm_id, "end-class-map")?;
    Ok(())
}

fn emit_xr_single_pbr_policy_map(tree: &mut Tree, policy: &PbrPolicy) -> Result<(), RenderError> {
    let pm_id = add_line_raw(
        tree,
        tree.root,
        &format!("policy-map type pbr {}", policy.name),
    )?;
    for (idx, entry) in policy.entries.iter().enumerate() {
        let cname = if entry.has_match_criteria() {
            entry
                .name
                .clone()
                .unwrap_or_else(|| format!("CM_{}_{}", policy.name, (idx + 1) * 10))
        } else {
            entry
                .name
                .clone()
                .unwrap_or_else(|| "class-default".to_string())
        };
        let cls_id = add_line_raw(tree, pm_id, &format!("class type traffic {cname}"))?;
        if entry.bypass {
            add_line_raw(tree, cls_id, "transmit")?;
        } else if entry.drop {
            add_line_raw(tree, cls_id, "drop")?;
        } else {
            let nhs = entry.effective_next_hops();
            if !nhs.is_empty() {
                let fam = if nhs[0].address.is_ipv6() {
                    "ipv6"
                } else {
                    "ipv4"
                };
                let def = if entry.default_next_hop {
                    " default-route"
                } else {
                    ""
                };
                let ips: Vec<String> = nhs.iter().map(|n| n.address.to_string()).collect();
                let vrf_suffix = nhs[0]
                    .vrf
                    .as_deref()
                    .map_or_else(String::new, |v| format!(" vrf {v}"));
                add_line_raw(
                    tree,
                    cls_id,
                    &format!("redirect {fam}{def} nexthop {}{vrf_suffix}", ips.join(" ")),
                )?;
            } else if let Some(vrf) = &entry.set_next_vrf {
                add_line_raw(tree, cls_id, &format!("redirect vrf {vrf}"))?;
            }
        }
    }
    add_line_raw(tree, pm_id, "end-policy-map")?;
    Ok(())
}

fn add_line_raw(tree: &mut Tree, parent: NodeId, text: &str) -> Result<NodeId, RenderError> {
    Ok(tree.add_child(parent, text, false, false)?)
}

fn parse_route_map_header(text: &str) -> Option<(&str, bool, Option<u32>)> {
    let tokens: Vec<&str> = text
        .strip_prefix("route-map ")?
        .split_whitespace()
        .collect();
    let (name, action, seq) = match tokens.as_slice() {
        [name, action] => (*name, *action, None),
        [name, action, seq_s] => (*name, *action, Some(seq_s.parse::<u32>().ok()?)),
        _ => return None,
    };
    Some((name, action.eq_ignore_ascii_case("permit"), seq))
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

const fn prefix_len_to_mask(prefix_len: u8) -> Ipv4Addr {
    if prefix_len == 0 {
        Ipv4Addr::UNSPECIFIED
    } else {
        Ipv4Addr::from_bits(u32::MAX << (32 - prefix_len))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hier_config_core::Platform;

    #[test]
    fn xr_pbr_preindexed_class_map_lookup_extracts_src_dst_prefixes() {
        let mut tree = Tree::for_platform(Platform::CiscoXr);
        let cm_id = tree
            .add_child(
                tree.root,
                "class-map type traffic match-all WEB_TRAFFIC",
                false,
                false,
            )
            .expect("cm");
        tree.add_child(
            cm_id,
            "match source-address ipv4 10.10.0.0/16",
            false,
            false,
        )
        .expect("src");
        tree.add_child(
            cm_id,
            "match destination-address ipv4 192.0.2.0/24",
            false,
            false,
        )
        .expect("dst");

        let pm_id = tree
            .add_child(tree.root, "policy-map type pbr EDGE_PBR", false, false)
            .expect("pm");
        let cls_id = tree
            .add_child(pm_id, "class type traffic WEB_TRAFFIC", false, false)
            .expect("cls");
        tree.add_child(cls_id, "redirect ipv4 nexthop 198.51.100.1", false, false)
            .expect("nh");
        tree.add_child(pm_id, "end-policy-map", false, false)
            .expect("end");

        let index = crate::codec_util::TreeSectionIndex::build(&tree, str::to_string);
        assert_eq!(index.class_maps.len(), 1);
        assert_eq!(index.policy_maps.len(), 1);

        let mut model = NeutralConfig::new();
        let mut consumed = ConsumedNodes::new();
        lower_xr_pbr_policy_maps_indexed(&tree, &index, &mut model, &mut consumed);

        let pbr = model
            .pbr_policies()
            .and_then(|m| m.get("EDGE_PBR"))
            .expect("EDGE_PBR lowered");
        assert_eq!(pbr.entries.len(), 1);
        assert_eq!(pbr.entries[0].src_prefixes.len(), 1);
        assert_eq!(pbr.entries[0].dst_prefixes.len(), 1);
        assert_eq!(
            pbr.entries[0].set_next_hop,
            Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)))
        );
    }
}
