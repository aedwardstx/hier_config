//! Bidirectional firewall security-zone and zone-policy codec helpers for
//! Fortinet `FortiOS`, Cisco IOS Zone-Based Firewall (ZBFW), and Juniper Junos SRX.

use crate::platforms::cisco_ios::canonicalize_interface_name;
use hier_config_core::{NodeId, Tree};
use hier_config_ir::catalog::SharedStrSet;
use hier_config_ir::codec::{LowerError, RenderError};
use hier_config_ir::firewall::{
    SecurityZone, WebfilterProfile, WebfilterUrlAction, WebfilterUrlEntry, WebfilterUrlMatchType,
    ZonePolicyRule,
};
use hier_config_ir::primitives::{IpPrefix, IpProtocol, Ipv4Prefix, Ipv6Prefix};
use hier_config_ir::residual::ConsumedNodes;
use hier_config_ir::schema::{
    AclAction, IpAccessList, NeutralConfig, StructureId, StructureKind, StructureRef,
};
use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

// ============================================================================
// Shared parsing / quoting helpers
// ============================================================================

fn strip_quotes(s: &str) -> &str {
    let trimmed = s.trim();
    trimmed
        .strip_prefix('"')
        .and_then(|inner| inner.strip_suffix('"'))
        .unwrap_or(trimmed)
}

/// Splits a whitespace-separated list of optionally double-quoted tokens
/// (e.g. `"port1" "port2"` or `trust untrust`).
fn split_quoted_tokens(input: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;

    for ch in input.trim().chars() {
        match ch {
            '"' => {
                in_quotes = !in_quotes;
                if !in_quotes && !current.is_empty() {
                    out.push(std::mem::take(&mut current));
                }
            }
            c if c.is_whitespace() && !in_quotes => {
                if !current.is_empty() {
                    out.push(std::mem::take(&mut current));
                }
            }
            c => current.push(c),
        }
    }
    if !current.is_empty() {
        out.push(current);
    }
    out
}

fn format_quoted_list<'a, I>(items: I) -> String
where
    I: IntoIterator<Item = &'a str>,
{
    items
        .into_iter()
        .map(|item| format!("\"{item}\""))
        .collect::<Vec<_>>()
        .join(" ")
}

fn parse_ip_prefix_token(token: &str) -> Option<IpPrefix> {
    if let Ok(v4) = token.parse::<Ipv4Prefix>() {
        return Some(IpPrefix::V4(v4));
    }
    if let Ok(v6) = token.parse::<Ipv6Prefix>() {
        return Some(IpPrefix::V6(v6));
    }
    None
}

fn parse_fortios_subnet(rest: &str) -> Option<IpPrefix> {
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    match tokens.as_slice() {
        [cidr] => parse_ip_prefix_token(strip_quotes(cidr)),
        [ip_s, mask_s] => {
            let ip = ip_s.parse::<Ipv4Addr>().ok()?;
            let mask = mask_s.parse::<Ipv4Addr>().ok()?;
            let bits = mask.to_bits();
            let ones = bits.leading_ones();
            let zeros = bits.trailing_zeros();
            if ones + zeros == 32 {
                #[allow(clippy::cast_possible_truncation)]
                let len = ones as u8;
                Ipv4Prefix::new(ip, len).ok().map(IpPrefix::V4)
            } else {
                None
            }
        }
        _ => None,
    }
}

fn format_zone_policy_services(rule: &ZonePolicyRule) -> Vec<String> {
    if !rule.applications.is_empty() {
        return rule.applications.iter().map(str::to_owned).collect();
    }
    if rule.ip_protocols.is_empty() && rule.dst_ports.is_empty() {
        return vec!["ALL".to_string()];
    }
    let mut out = Vec::new();
    for proto in &rule.ip_protocols {
        match proto {
            IpProtocol::Tcp => {
                if rule.dst_ports.is_empty() {
                    out.push("TCP".to_string());
                } else {
                    for port in &rule.dst_ports {
                        out.push(port_to_service_name(true, port.start(), port.end()));
                    }
                }
            }
            IpProtocol::Udp => {
                if rule.dst_ports.is_empty() {
                    out.push("UDP".to_string());
                } else {
                    for port in &rule.dst_ports {
                        out.push(port_to_service_name(false, port.start(), port.end()));
                    }
                }
            }
            IpProtocol::Icmp => out.push("ALL_ICMP".to_string()),
            IpProtocol::Icmpv6 => out.push("ALL_ICMP6".to_string()),
            IpProtocol::Igmp => out.push("IGMP".to_string()),
            IpProtocol::Gre => out.push("GRE".to_string()),
            IpProtocol::Esp => out.push("ESP".to_string()),
            IpProtocol::Ah => out.push("AH".to_string()),
            IpProtocol::Ospf => out.push("OSPF".to_string()),
            IpProtocol::Any => out.push("ALL".to_string()),
            IpProtocol::Number(n) => out.push(format!("PROTO_{n}")),
        }
    }
    if out.is_empty() {
        out.push("ALL".to_string());
    }
    out
}

fn port_to_service_name(is_tcp: bool, start: u16, end: u16) -> String {
    if start == end {
        return match (is_tcp, start) {
            (true, 22) => "SSH".to_string(),
            (true, 23) => "TELNET".to_string(),
            (true, 25) => "SMTP".to_string(),
            (false, 53) => "DNS".to_string(),
            (true, 80) => "HTTP".to_string(),
            (false, 123) => "NTP".to_string(),
            (true, 179) => "BGP".to_string(),
            (true, 443) => "HTTPS".to_string(),
            (true, p) => format!("TCP_{p}"),
            (false, p) => format!("UDP_{p}"),
        };
    }
    if is_tcp {
        format!("TCP_{start}-{end}")
    } else {
        format!("UDP_{start}-{end}")
    }
}

// ============================================================================
// 1. Fortinet FortiOS: config system zone + config firewall policy
// ============================================================================

/// Canonicalizes a `config system zone` stanza for `FortiOS`.
///
/// # Errors
/// Returns [`LowerError`] if tree mutation fails.
pub fn canonicalize_fortios_system_zone(
    source: &Tree,
    src_parent: NodeId,
    dest: &mut Tree,
    dst_parent: NodeId,
) -> Result<(), LowerError> {
    let children: Vec<NodeId> = source.arena[src_parent].children.iter().collect();
    for child_id in children {
        let Some(node) = source.get(child_id) else {
            continue;
        };
        let text = node.text.trim();
        if text.is_empty() || text == "next" || text == "end" {
            continue;
        }
        if let Some(rest) = text.strip_prefix("edit ") {
            let zone_name = strip_quotes(rest);
            let edit_node =
                dest.add_child(dst_parent, &format!("edit \"{zone_name}\""), false, false)?;
            for sub_id in source.arena[child_id].children.iter() {
                let Some(sub) = source.get(sub_id) else {
                    continue;
                };
                let sub_text = sub.text.trim();
                if sub_text.is_empty()
                    || sub_text == "next"
                    || sub_text == "end"
                    || sub_text == "set status enable"
                    || sub_text == "set srcaddr-negate disable"
                    || sub_text == "set dstaddr-negate disable"
                    || sub_text == "set service-negate disable"
                {
                    continue;
                }
                let canonical = if let Some(ifaces) = sub_text.strip_prefix("set interface ") {
                    let mut list = split_quoted_tokens(ifaces);
                    list.sort();
                    let refs: Vec<&str> = list.iter().map(String::as_str).collect();
                    format!("set interface {}", format_quoted_list(refs))
                } else {
                    sub_text.to_string()
                };
                dest.add_child(edit_node, &canonical, false, false)?;
            }
        }
    }
    Ok(())
}

/// Canonicalizes a `config firewall policy` stanza for `FortiOS`.
///
/// # Errors
/// Returns [`LowerError`] if tree mutation fails.
pub fn canonicalize_fortios_firewall_policy(
    source: &Tree,
    src_parent: NodeId,
    dest: &mut Tree,
    dst_parent: NodeId,
) -> Result<(), LowerError> {
    let children: Vec<NodeId> = source.arena[src_parent].children.iter().collect();
    let mut next_edit_id: u32 = 1;
    for child_id in children {
        let Some(node) = source.get(child_id) else {
            continue;
        };
        let text = node.text.trim();
        if text.is_empty() || text == "next" || text == "end" {
            continue;
        }
        if text.starts_with("edit ") {
            let edit_node =
                dest.add_child(dst_parent, &format!("edit {next_edit_id}"), false, false)?;
            next_edit_id = next_edit_id.saturating_add(1);
            for sub_id in source.arena[child_id].children.iter() {
                let Some(sub) = source.get(sub_id) else {
                    continue;
                };
                let sub_text = sub.text.trim();
                if sub_text.is_empty()
                    || sub_text == "next"
                    || sub_text == "end"
                    || sub_text == "set status enable"
                    || sub_text == "set srcaddr-negate disable"
                    || sub_text == "set dstaddr-negate disable"
                    || sub_text == "set service-negate disable"
                {
                    continue;
                }
                let canonical = canonicalize_fortios_policy_leaf(sub_text);
                dest.add_child(edit_node, &canonical, false, false)?;
            }
        }
    }
    Ok(())
}

fn canonicalize_fortios_policy_leaf(text: &str) -> String {
    if let Some(rest) = text.strip_prefix("set name ") {
        return format!("set name \"{}\"", strip_quotes(rest));
    }
    for kw in [
        "set srcintf ",
        "set dstintf ",
        "set srcaddr ",
        "set dstaddr ",
        "set service ",
    ] {
        if let Some(rest) = text.strip_prefix(kw) {
            let tokens = split_quoted_tokens(rest);
            let refs: Vec<&str> = tokens.iter().map(String::as_str).collect();
            return format!("{kw}{}", format_quoted_list(refs));
        }
    }
    text.to_string()
}

fn scope_fortios_vdom_name(vdom: Option<&str>, name: &str) -> String {
    match vdom {
        Some(v) if !v.is_empty() => format!("{v}::{name}"),
        _ => name.to_string(),
    }
}

/// Collects `(section_node_id, optional_vdom_name)` pairs across both flat
/// (`config vdom` + sibling `edit <vdom>`) and nested (`config vdom` -> `edit <vdom>` -> `config ...`)
/// `FortiOS` configurations.
fn collect_fortios_vdom_sections(tree: &Tree) -> Vec<(NodeId, Option<String>)> {
    let mut sections = Vec::new();
    let mut current_flat_vdom: Option<String> = None;

    for child_id in tree.arena[tree.root].children.iter() {
        let Some(node) = tree.get(child_id) else {
            continue;
        };
        let text = node.text.trim();
        if text == "config global" {
            current_flat_vdom = None;
            for sub_id in tree.arena[child_id].children.iter() {
                sections.push((sub_id, None));
            }
            continue;
        }
        if text == "config vdom" {
            let mut has_nested_edits = false;
            for edit_id in tree.arena[child_id].children.iter() {
                let Some(edit_node) = tree.get(edit_id) else {
                    continue;
                };
                if let Some(rest) = edit_node.text.trim().strip_prefix("edit ") {
                    has_nested_edits = true;
                    let vdom_name = strip_quotes(rest).to_string();
                    if vdom_name.is_empty() {
                        continue;
                    }
                    for sub_id in tree.arena[edit_id].children.iter() {
                        sections.push((sub_id, Some(vdom_name.clone())));
                    }
                }
            }
            if !has_nested_edits {
                current_flat_vdom = None;
            }
            continue;
        }
        if let Some(rest) = text.strip_prefix("edit ") {
            let vdom_name = strip_quotes(rest).to_string();
            if !vdom_name.is_empty() {
                current_flat_vdom = Some(vdom_name);
            }
            continue;
        }
        sections.push((child_id, current_flat_vdom.clone()));
    }

    sections
}

/// Lowers `FortiOS` `config system zone`, `config firewall address`, and
/// `config firewall policy` stanzas into `model`.
pub fn lower_fortios_firewall(
    tree: &Tree,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let sections = collect_fortios_vdom_sections(tree);
    let mut address_book: BTreeMap<String, IpPrefix> = BTreeMap::new();
    let mut urlfilter_tables: BTreeMap<u32, Vec<WebfilterUrlEntry>> = BTreeMap::new();

    for &(child_id, ref vdom) in &sections {
        let Some(node) = tree.get(child_id) else {
            continue;
        };
        match node.text.trim() {
            "config system zone" => {
                lower_fortios_zones(tree, child_id, vdom.as_deref(), model, consumed);
            }
            "config firewall address" => {
                collect_fortios_addresses(tree, child_id, vdom.as_deref(), &mut address_book);
            }
            "config webfilter urlfilter" => {
                lower_fortios_webfilter_urlfilter(tree, child_id, &mut urlfilter_tables, consumed);
            }
            _ => {}
        }
    }

    for &(child_id, _) in &sections {
        let Some(node) = tree.get(child_id) else {
            continue;
        };
        if node.text.trim() == "config webfilter profile" {
            lower_fortios_webfilter_profiles(tree, child_id, &urlfilter_tables, model, consumed);
        }
    }

    for &(child_id, ref vdom) in &sections {
        let Some(node) = tree.get(child_id) else {
            continue;
        };
        if node.text.trim() == "config firewall policy" {
            lower_fortios_policies(
                tree,
                child_id,
                vdom.as_deref(),
                &address_book,
                model,
                consumed,
            );
        }
    }
}

fn lower_fortios_webfilter_urlfilter(
    tree: &Tree,
    section_id: NodeId,
    tables: &mut BTreeMap<u32, Vec<WebfilterUrlEntry>>,
    consumed: &mut ConsumedNodes,
) {
    for edit_id in tree.arena[section_id].children.iter() {
        let Some(edit_node) = tree.get(edit_id) else {
            continue;
        };
        let Some(id_rest) = edit_node.text.trim().strip_prefix("edit ") else {
            continue;
        };
        let Ok(table_id) = strip_quotes(id_rest).parse::<u32>() else {
            continue;
        };
        let mut entries = Vec::new();
        for child_id in tree.arena[edit_id].children.iter() {
            let Some(child) = tree.get(child_id) else {
                continue;
            };
            let text = child.text.trim();
            if text.starts_with("set name ") {
                consumed.mark(child_id);
            } else if text == "config entries" {
                lower_fortios_urlfilter_entries(tree, child_id, &mut entries, consumed);
            }
        }
        tables.insert(table_id, entries);
    }
}

fn lower_fortios_urlfilter_entries(
    tree: &Tree,
    entries_id: NodeId,
    out: &mut Vec<WebfilterUrlEntry>,
    consumed: &mut ConsumedNodes,
) {
    for entry_edit_id in tree.arena[entries_id].children.iter() {
        let Some(entry_node) = tree.get(entry_edit_id) else {
            continue;
        };
        if !entry_node.text.trim().starts_with("edit ") {
            continue;
        }
        let mut url = String::new();
        let mut match_type = WebfilterUrlMatchType::Simple;
        let mut action = WebfilterUrlAction::Block;
        let mut enabled = true;
        let mut matched_ids = Vec::new();

        for leaf_id in tree.arena[entry_edit_id].children.iter() {
            let Some(leaf) = tree.get(leaf_id) else {
                continue;
            };
            if !leaf.is_leaf() {
                continue;
            }
            let text = leaf.text.trim();
            if let Some(rest) = text.strip_prefix("set url ") {
                url = strip_quotes(rest).to_string();
                matched_ids.push(leaf_id);
            } else if let Some(rest) = text.strip_prefix("set type ") {
                match rest.trim() {
                    "simple" => {
                        match_type = WebfilterUrlMatchType::Simple;
                        matched_ids.push(leaf_id);
                    }
                    "wildcard" => {
                        match_type = WebfilterUrlMatchType::Wildcard;
                        matched_ids.push(leaf_id);
                    }
                    "regex" => {
                        match_type = WebfilterUrlMatchType::Regex;
                        matched_ids.push(leaf_id);
                    }
                    _ => {}
                }
            } else if let Some(rest) = text.strip_prefix("set action ") {
                match rest.trim() {
                    "allow" => {
                        action = WebfilterUrlAction::Allow;
                        matched_ids.push(leaf_id);
                    }
                    "block" => {
                        action = WebfilterUrlAction::Block;
                        matched_ids.push(leaf_id);
                    }
                    "exempt" => {
                        action = WebfilterUrlAction::Exempt;
                        matched_ids.push(leaf_id);
                    }
                    "monitor" => {
                        action = WebfilterUrlAction::Monitor;
                        matched_ids.push(leaf_id);
                    }
                    _ => {}
                }
            } else if let Some(rest) = text.strip_prefix("set status ") {
                match rest.trim() {
                    "enable" => {
                        enabled = true;
                        matched_ids.push(leaf_id);
                    }
                    "disable" => {
                        enabled = false;
                        matched_ids.push(leaf_id);
                    }
                    _ => {}
                }
            }
        }

        if !url.is_empty() {
            for id in matched_ids {
                consumed.mark(id);
            }
            let mut entry = WebfilterUrlEntry::new(url, match_type, action);
            entry.enabled = enabled;
            out.push(entry);
        }
    }
}

fn lower_fortios_webfilter_profiles(
    tree: &Tree,
    section_id: NodeId,
    tables: &BTreeMap<u32, Vec<WebfilterUrlEntry>>,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    for edit_id in tree.arena[section_id].children.iter() {
        let Some(edit_node) = tree.get(edit_id) else {
            continue;
        };
        let Some(rest) = edit_node.text.trim().strip_prefix("edit ") else {
            continue;
        };
        let name = strip_quotes(rest).to_string();
        if name.is_empty() {
            continue;
        }
        let mut profile = WebfilterProfile::new(&name);
        for child_id in tree.arena[edit_id].children.iter() {
            let Some(child) = tree.get(child_id) else {
                continue;
            };
            if child.text.trim() == "config web" {
                for web_leaf_id in tree.arena[child_id].children.iter() {
                    let Some(leaf) = tree.get(web_leaf_id) else {
                        continue;
                    };
                    if let Some(id_rest) = leaf.text.trim().strip_prefix("set urlfilter-table ")
                        && let Ok(table_id) = strip_quotes(id_rest).parse::<u32>()
                    {
                        profile.url_filter_id = Some(table_id);
                        if let Some(entries) = tables.get(&table_id) {
                            profile.entries.clone_from(entries);
                        }
                        consumed.mark(web_leaf_id);
                    }
                }
            }
        }
        model
            .security_mut()
            .webfilter_profiles
            .insert(name, profile);
    }
}

fn collect_fortios_addresses(
    tree: &Tree,
    section_id: NodeId,
    vdom: Option<&str>,
    address_book: &mut BTreeMap<String, IpPrefix>,
) {
    for edit_id in tree.arena[section_id].children.iter() {
        let Some(edit_node) = tree.get(edit_id) else {
            continue;
        };
        let Some(rest) = edit_node.text.trim().strip_prefix("edit ") else {
            continue;
        };
        let name = scope_fortios_vdom_name(vdom, strip_quotes(rest));
        for leaf_id in tree.arena[edit_id].children.iter() {
            let Some(leaf) = tree.get(leaf_id) else {
                continue;
            };
            if let Some(sub_rest) = leaf.text.trim().strip_prefix("set subnet ")
                && let Some(pfx) = parse_fortios_subnet(sub_rest)
            {
                address_book.insert(name.clone(), pfx);
            }
        }
    }
}

fn lower_fortios_zones(
    tree: &Tree,
    section_id: NodeId,
    vdom: Option<&str>,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    for edit_id in tree.arena[section_id].children.iter() {
        let Some(edit_node) = tree.get(edit_id) else {
            continue;
        };
        let Some(rest) = edit_node.text.trim().strip_prefix("edit ") else {
            continue;
        };
        let raw_name = strip_quotes(rest);
        if raw_name.is_empty() {
            continue;
        }
        let zone_name = scope_fortios_vdom_name(vdom, raw_name);
        let zone = model
            .security_mut()
            .security_zones
            .entry(zone_name.clone())
            .or_insert_with(|| SecurityZone::new(&zone_name));

        let children: Vec<NodeId> = tree.arena[edit_id].children.iter().collect();
        if children.is_empty() {
            consumed.mark(edit_id);
            continue;
        }
        for child_id in children {
            let Some(child) = tree.get(child_id) else {
                continue;
            };
            if !child.is_leaf() {
                continue;
            }
            let text = child.text.trim();
            if let Some(ifaces) = text.strip_prefix("set interface ") {
                for iface in split_quoted_tokens(ifaces) {
                    zone.interfaces.insert(iface);
                }
                consumed.mark(child_id);
            } else if let Some(action_str) = text.strip_prefix("set intrazone ") {
                match action_str.trim() {
                    "allow" => {
                        zone.intra_zone_action = AclAction::Permit;
                        consumed.mark(child_id);
                    }
                    "deny" => {
                        zone.intra_zone_action = AclAction::Deny;
                        consumed.mark(child_id);
                    }
                    _ => {}
                }
            }
        }
    }
}

fn lower_fortios_policies(
    tree: &Tree,
    section_id: NodeId,
    vdom: Option<&str>,
    address_book: &BTreeMap<String, IpPrefix>,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    for edit_id in tree.arena[section_id].children.iter() {
        let Some(edit_node) = tree.get(edit_id) else {
            continue;
        };
        let Some(id_rest) = edit_node.text.trim().strip_prefix("edit ") else {
            continue;
        };
        let fallback_name =
            scope_fortios_vdom_name(vdom, &format!("policy-{}", strip_quotes(id_rest)));
        let mut rule = ZonePolicyRule::new(fallback_name, AclAction::Deny);
        let mut matched_ids = Vec::new();

        for child_id in tree.arena[edit_id].children.iter() {
            let Some(child) = tree.get(child_id) else {
                continue;
            };
            if !child.is_leaf() {
                continue;
            }
            if lower_fortios_policy_leaf(child.text.trim(), vdom, address_book, model, &mut rule) {
                matched_ids.push(child_id);
            }
        }

        if !matched_ids.is_empty() {
            for id in matched_ids {
                consumed.mark(id);
            }
            consumed.record_definition(
                StructureId::new(StructureKind::FirewallPolicy, &rule.name),
                edit_id,
            );
            model
                .security_mut()
                .zone_policies
                .push(std::sync::Arc::new(rule));
        }
    }
}

fn lower_fortios_policy_leaf(
    text: &str,
    vdom: Option<&str>,
    address_book: &BTreeMap<String, IpPrefix>,
    model: &mut NeutralConfig,
    rule: &mut ZonePolicyRule,
) -> bool {
    if let Some(rest) = text.strip_prefix("set name ") {
        let name = strip_quotes(rest);
        if !name.is_empty() {
            rule.name = name.to_string();
        }
        return true;
    }
    if let Some(rest) = text.strip_prefix("set srcintf ") {
        collect_fortios_policy_zones(rest, vdom, model, &mut rule.src_zones);
        return true;
    }
    if let Some(rest) = text.strip_prefix("set dstintf ") {
        collect_fortios_policy_zones(rest, vdom, model, &mut rule.dst_zones);
        return true;
    }
    if let Some(rest) = text.strip_prefix("set srcaddr ") {
        collect_fortios_policy_addrs(
            rest,
            vdom,
            address_book,
            &mut rule.src_prefixes,
            &mut rule.src_object_groups,
        );
        return true;
    }
    if let Some(rest) = text.strip_prefix("set dstaddr ") {
        collect_fortios_policy_addrs(
            rest,
            vdom,
            address_book,
            &mut rule.dst_prefixes,
            &mut rule.dst_object_groups,
        );
        return true;
    }
    if let Some(rest) = text.strip_prefix("set service ") {
        for svc in split_quoted_tokens(rest) {
            if !svc.eq_ignore_ascii_case("ALL") {
                rule.applications.insert(svc);
            }
        }
        return true;
    }
    if let Some(rest) = text.strip_prefix("set internet-service ") {
        return matches!(rest.trim(), "enable" | "disable");
    }
    if let Some(rest) = text.strip_prefix("set internet-service-name ") {
        for svc in split_quoted_tokens(rest) {
            if !svc.is_empty() {
                rule.internet_services.insert(svc);
            }
        }
        return true;
    }
    if let Some(rest) = text.strip_prefix("set webfilter-profile ") {
        let profile = strip_quotes(rest);
        if !profile.is_empty() {
            rule.webfilter_profile = Some(profile.to_string());
        }
        return true;
    }
    lower_fortios_policy_flags(text, rule)
}

fn collect_fortios_policy_zones(
    rest: &str,
    vdom: Option<&str>,
    model: &mut NeutralConfig,
    target: &mut SharedStrSet,
) {
    for z in split_quoted_tokens(rest) {
        if !z.eq_ignore_ascii_case("any") {
            let scoped = scope_fortios_vdom_name(vdom, &z);
            if vdom.is_some()
                && model
                    .security_zones()
                    .is_some_and(|zmap| zmap.contains_key(&scoped))
            {
                target.insert(scoped);
            } else {
                ensure_implicit_zone(model, &z);
                target.insert(z);
            }
        }
    }
}

fn lower_fortios_policy_flags(text: &str, rule: &mut ZonePolicyRule) -> bool {
    if let Some(rest) = text.strip_prefix("set status ") {
        return match rest.trim() {
            "enable" => {
                rule.enabled = true;
                true
            }
            "disable" => {
                rule.enabled = false;
                true
            }
            _ => false,
        };
    }
    if let Some(rest) = text.strip_prefix("set action ") {
        return match rest.trim() {
            "accept" => {
                rule.action = AclAction::Permit;
                true
            }
            "deny" => {
                rule.action = AclAction::Deny;
                true
            }
            _ => false,
        };
    }
    if let Some(rest) = text.strip_prefix("set logtraffic ") {
        return match rest.trim() {
            "all" | "utm" => {
                rule.log = true;
                true
            }
            "disable" => {
                rule.log = false;
                true
            }
            _ => false,
        };
    }
    if let Some(rest) = text.strip_prefix("set srcaddr-negate ") {
        return match rest.trim() {
            "enable" => {
                rule.negate_src_addresses = true;
                true
            }
            "disable" => {
                rule.negate_src_addresses = false;
                true
            }
            _ => false,
        };
    }
    if let Some(rest) = text.strip_prefix("set dstaddr-negate ") {
        return match rest.trim() {
            "enable" => {
                rule.negate_dst_addresses = true;
                true
            }
            "disable" => {
                rule.negate_dst_addresses = false;
                true
            }
            _ => false,
        };
    }
    if let Some(rest) = text.strip_prefix("set service-negate ") {
        return match rest.trim() {
            "enable" => {
                rule.negate_services = true;
                true
            }
            "disable" => {
                rule.negate_services = false;
                true
            }
            _ => false,
        };
    }
    false
}

fn collect_fortios_policy_addrs(
    rest: &str,
    vdom: Option<&str>,
    address_book: &BTreeMap<String, IpPrefix>,
    target_prefixes: &mut Vec<IpPrefix>,
    target_groups: &mut SharedStrSet,
) {
    for tok in split_quoted_tokens(rest) {
        if tok.eq_ignore_ascii_case("all") {
            continue;
        }
        let scoped = scope_fortios_vdom_name(vdom, &tok);
        if let Some(pfx) = address_book.get(&scoped).copied() {
            target_prefixes.push(pfx);
            target_groups.insert(scoped);
        } else if vdom.is_some()
            && let Some(pfx) = address_book.get(&tok).copied()
        {
            target_prefixes.push(pfx);
            target_groups.insert(tok);
        } else if let Some(pfx) = parse_ip_prefix_token(&tok) {
            target_prefixes.push(pfx);
        } else {
            target_groups.insert(scoped);
        }
    }
}

fn format_fortios_policy_addrs(groups: &SharedStrSet, prefixes: &[IpPrefix]) -> String {
    if !groups.is_empty() {
        let refs: Vec<&str> = groups.iter().collect();
        format_quoted_list(refs)
    } else if !prefixes.is_empty() {
        let strings: Vec<String> = prefixes.iter().map(ToString::to_string).collect();
        let refs: Vec<&str> = strings.iter().map(String::as_str).collect();
        format_quoted_list(refs)
    } else {
        "\"all\"".to_string()
    }
}

fn ensure_implicit_zone(model: &mut NeutralConfig, zone_or_iface: &str) {
    if !model
        .security_zones()
        .is_some_and(|zmap| zmap.contains_key(zone_or_iface))
    {
        model.security_mut().security_zones.insert(
            zone_or_iface.to_string(),
            SecurityZone::new(zone_or_iface).with_interface(zone_or_iface),
        );
    }
}

fn is_implicit_single_interface_zone(zone: &SecurityZone) -> bool {
    zone.interfaces.len() == 1
        && zone.interfaces.contains(&zone.name)
        && zone.intra_zone_action == AclAction::Permit
}

/// Emits `FortiOS` `config system zone` and `config firewall policy` stanzas from `model`.
///
/// # Errors
/// Returns [`RenderError`] if tree mutation fails.
pub fn emit_fortios_firewall(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    let explicit_zones: Vec<&SecurityZone> = model
        .security_zones()
        .into_iter()
        .flat_map(BTreeMap::values)
        .filter(|z| !is_implicit_single_interface_zone(z))
        .collect();

    if !explicit_zones.is_empty() {
        let section = tree.add_child(tree.root, "config system zone", false, false)?;
        for zone in explicit_zones {
            let edit = tree.add_child(section, &format!("edit \"{}\"", zone.name), false, false)?;
            if !zone.interfaces.is_empty() {
                let refs: Vec<&str> = zone.interfaces.iter().map(String::as_str).collect();
                tree.add_child(
                    edit,
                    &format!("set interface {}", format_quoted_list(refs)),
                    false,
                    false,
                )?;
            }
            if zone.intra_zone_action == AclAction::Deny {
                tree.add_child(edit, "set intrazone deny", false, false)?;
            }
        }
    }

    if !model.zone_policies().is_empty() {
        let section = tree.add_child(tree.root, "config firewall policy", false, false)?;
        for (idx, rule) in model.zone_policies().iter().enumerate() {
            emit_fortios_policy_rule(tree, section, idx, rule)?;
        }
    }

    emit_fortios_webfilter(tree, model)?;

    Ok(())
}

fn emit_fortios_policy_rule(
    tree: &mut Tree,
    section: NodeId,
    idx: usize,
    rule: &ZonePolicyRule,
) -> Result<(), RenderError> {
    let edit = tree.add_child(section, &format!("edit {}", idx + 1), false, false)?;
    tree.add_child(edit, &format!("set name \"{}\"", rule.name), false, false)?;

    let src_line = if rule.src_zones.is_empty() {
        "set srcintf \"any\"".to_string()
    } else {
        let refs: Vec<&str> = rule.src_zones.iter().collect();
        format!("set srcintf {}", format_quoted_list(refs))
    };
    tree.add_child(edit, &src_line, false, false)?;

    let dst_line = if rule.dst_zones.is_empty() {
        "set dstintf \"any\"".to_string()
    } else {
        let refs: Vec<&str> = rule.dst_zones.iter().collect();
        format!("set dstintf {}", format_quoted_list(refs))
    };
    tree.add_child(edit, &dst_line, false, false)?;

    let src_addr_line = format!(
        "set srcaddr {}",
        format_fortios_policy_addrs(&rule.src_object_groups, &rule.src_prefixes)
    );
    tree.add_child(edit, &src_addr_line, false, false)?;
    if rule.negate_src_addresses {
        tree.add_child(edit, "set srcaddr-negate enable", false, false)?;
    }

    let dst_addr_line = format!(
        "set dstaddr {}",
        format_fortios_policy_addrs(&rule.dst_object_groups, &rule.dst_prefixes)
    );
    tree.add_child(edit, &dst_addr_line, false, false)?;
    if rule.negate_dst_addresses {
        tree.add_child(edit, "set dstaddr-negate enable", false, false)?;
    }

    let services = format_zone_policy_services(rule);
    let svc_refs: Vec<&str> = services.iter().map(String::as_str).collect();
    tree.add_child(
        edit,
        &format!("set service {}", format_quoted_list(svc_refs)),
        false,
        false,
    )?;
    if rule.negate_services {
        tree.add_child(edit, "set service-negate enable", false, false)?;
    }

    if !rule.internet_services.is_empty() {
        tree.add_child(edit, "set internet-service enable", false, false)?;
        let isdb_refs: Vec<&str> = rule.internet_services.iter().collect();
        tree.add_child(
            edit,
            &format!(
                "set internet-service-name {}",
                format_quoted_list(isdb_refs)
            ),
            false,
            false,
        )?;
    }

    if let Some(profile) = &rule.webfilter_profile {
        tree.add_child(
            edit,
            &format!("set webfilter-profile \"{profile}\""),
            false,
            false,
        )?;
    }

    let action_str = match rule.action {
        AclAction::Permit => "accept",
        AclAction::Deny => "deny",
    };
    tree.add_child(edit, &format!("set action {action_str}"), false, false)?;

    if !rule.enabled {
        tree.add_child(edit, "set status disable", false, false)?;
    }

    if rule.log {
        tree.add_child(edit, "set logtraffic all", false, false)?;
    }
    Ok(())
}

fn emit_fortios_webfilter(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    let Some(webfilter_profiles) = model.security.as_deref().map(|s| &s.webfilter_profiles) else {
        return Ok(());
    };
    if webfilter_profiles.is_empty() {
        return Ok(());
    }
    let mut urlfilter_section: Option<NodeId> = None;
    let mut emitted_tables: BTreeSet<u32> = BTreeSet::new();
    let mut next_table_id = 1u32;
    let mut profile_table_ids: BTreeMap<String, u32> = BTreeMap::new();

    for profile in webfilter_profiles.values() {
        if profile.entries.is_empty() {
            if let Some(id) = profile.url_filter_id {
                profile_table_ids.insert(profile.name.clone(), id);
            }
            continue;
        }
        let table_id = profile.url_filter_id.unwrap_or_else(|| {
            while emitted_tables.contains(&next_table_id) {
                next_table_id += 1;
            }
            let assigned = next_table_id;
            next_table_id += 1;
            assigned
        });
        profile_table_ids.insert(profile.name.clone(), table_id);
        if !emitted_tables.insert(table_id) {
            continue;
        }
        let section = if let Some(id) = urlfilter_section {
            id
        } else {
            let id = tree.add_child(tree.root, "config webfilter urlfilter", false, false)?;
            urlfilter_section = Some(id);
            id
        };
        let edit = tree.add_child(section, &format!("edit {table_id}"), false, false)?;
        let entries_node = tree.add_child(edit, "config entries", false, false)?;
        for (idx, entry) in profile.entries.iter().enumerate() {
            let entry_edit =
                tree.add_child(entries_node, &format!("edit {}", idx + 1), false, false)?;
            tree.add_child(
                entry_edit,
                &format!("set url \"{}\"", entry.url),
                false,
                false,
            )?;
            let type_str = match entry.match_type {
                WebfilterUrlMatchType::Simple => "simple",
                WebfilterUrlMatchType::Wildcard => "wildcard",
                WebfilterUrlMatchType::Regex => "regex",
            };
            tree.add_child(entry_edit, &format!("set type {type_str}"), false, false)?;
            let action_str = match entry.action {
                WebfilterUrlAction::Allow => "allow",
                WebfilterUrlAction::Block => "block",
                WebfilterUrlAction::Exempt => "exempt",
                WebfilterUrlAction::Monitor => "monitor",
            };
            tree.add_child(
                entry_edit,
                &format!("set action {action_str}"),
                false,
                false,
            )?;
            if !entry.enabled {
                tree.add_child(entry_edit, "set status disable", false, false)?;
            }
        }
    }

    let profile_section = tree.add_child(tree.root, "config webfilter profile", false, false)?;
    for profile in webfilter_profiles.values() {
        let edit = tree.add_child(
            profile_section,
            &format!("edit \"{}\"", profile.name),
            false,
            false,
        )?;
        if let Some(&table_id) = profile_table_ids.get(&profile.name) {
            let web_node = tree.add_child(edit, "config web", false, false)?;
            tree.add_child(
                web_node,
                &format!("set urlfilter-table {table_id}"),
                false,
                false,
            )?;
        }
    }
    Ok(())
}

// ============================================================================
// 2. Cisco IOS Zone-Based Firewall (ZBFW)
// ============================================================================

#[derive(Default)]
struct IosInspectClass {
    match_all: bool,
    protocols: BTreeSet<String>,
    ipv4_acls: Vec<String>,
    ipv6_acls: Vec<String>,
}

#[derive(Default)]
struct IosInspectPolicyEntry {
    class_name: String,
    action: Option<AclAction>,
    stateful: bool,
    log: bool,
}

/// Lowers Cisco IOS Zone-Based Firewall stanzas (`zone security`,
/// `interface ... / zone-member security`, `class-map type inspect`,
/// `policy-map type inspect`, and `zone-pair security`) into `model`.
pub fn lower_ios_zbfw(tree: &Tree, model: &mut NeutralConfig, consumed: &mut ConsumedNodes) {
    let mut inspect_classes: BTreeMap<String, IosInspectClass> = BTreeMap::new();
    let mut inspect_policies: BTreeMap<String, Vec<IosInspectPolicyEntry>> = BTreeMap::new();
    let mut zone_pairs: Vec<(String, String, String, Option<String>)> = Vec::new();

    for top_id in tree.arena[tree.root].children.iter() {
        let Some(node) = tree.get(top_id) else {
            continue;
        };
        let text = node.text.trim();

        if let Some(zone_name) = text.strip_prefix("zone security ").map(str::trim)
            && !zone_name.is_empty()
        {
            model
                .security_mut()
                .security_zones
                .entry(zone_name.to_string())
                .or_insert_with(|| SecurityZone::new(zone_name));
            consumed.mark(top_id);
        } else if let Some(iface_raw) = text.strip_prefix("interface ").map(str::trim) {
            lower_ios_interface_zone_members(tree, top_id, iface_raw, model, consumed);
        } else if let Some((class_name, match_all)) = parse_ios_inspect_class_header(text) {
            let cls = lower_ios_inspect_class(tree, top_id, match_all, consumed);
            inspect_classes.insert(class_name, cls);
        } else if let Some(pmap_name) = text.strip_prefix("policy-map type inspect ").map(str::trim)
            && !pmap_name.is_empty()
        {
            let entries = lower_ios_inspect_policy_map(tree, top_id, consumed);
            inspect_policies.insert(pmap_name.to_string(), entries);
        } else if let Some((pair_name, src_zone, dst_zone)) = parse_ios_zone_pair_header(text) {
            let svc_policy = lower_ios_zone_pair_children(tree, top_id, consumed);
            zone_pairs.push((pair_name, src_zone, dst_zone, svc_policy));
        }
    }

    synthesize_ios_zone_policies(zone_pairs, &inspect_policies, &inspect_classes, model);
}

fn lower_ios_interface_zone_members(
    tree: &Tree,
    iface_id: NodeId,
    iface_raw: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let mut iface_name_cache: Option<String> = None;
    for child_id in tree.arena[iface_id].children.iter() {
        let Some(child) = tree.get(child_id) else {
            continue;
        };
        if let Some(zone_name) = child
            .text
            .trim()
            .strip_prefix("zone-member security ")
            .map(str::trim)
            && !zone_name.is_empty()
        {
            let iface_name =
                iface_name_cache.get_or_insert_with(|| canonicalize_interface_name(iface_raw));
            model
                .security_mut()
                .security_zones
                .entry(zone_name.to_string())
                .or_insert_with(|| SecurityZone::new(zone_name))
                .interfaces
                .insert(iface_name.clone());
            consumed.mark(child_id);
        }
    }
}

fn lower_ios_inspect_class(
    tree: &Tree,
    class_id: NodeId,
    match_all: bool,
    consumed: &mut ConsumedNodes,
) -> IosInspectClass {
    let mut cls = IosInspectClass {
        match_all,
        ..IosInspectClass::default()
    };
    let mut all_consumed = true;
    for child_id in tree.arena[class_id].children.iter() {
        let Some(child) = tree.get(child_id) else {
            continue;
        };
        let line = child.text.trim();
        let ctoks: Vec<&str> = line.split_whitespace().collect();
        if let Some(proto) = line.strip_prefix("match protocol ").map(str::trim)
            && !proto.is_empty()
        {
            cls.protocols.insert(proto.to_string());
            consumed.mark(child_id);
        } else if let ["match", "access-group", "name", acl] | ["match", "access-group", acl] =
            ctoks.as_slice()
        {
            cls.ipv4_acls.push((*acl).to_string());
            consumed.mark(child_id);
        } else if let ["match", "ipv6", "access-group", acl] = ctoks.as_slice() {
            cls.ipv6_acls.push((*acl).to_string());
            consumed.mark(child_id);
        } else {
            all_consumed = false;
        }
    }
    if all_consumed {
        consumed.mark(class_id);
    }
    cls
}

fn lower_ios_zone_pair_children(
    tree: &Tree,
    pair_id: NodeId,
    consumed: &mut ConsumedNodes,
) -> Option<String> {
    let mut svc_policy = None;
    let mut matched_children = Vec::new();
    for child_id in tree.arena[pair_id].children.iter() {
        let Some(child) = tree.get(child_id) else {
            continue;
        };
        if let Some(pmap) = child
            .text
            .trim()
            .strip_prefix("service-policy type inspect ")
            .map(str::trim)
            && !pmap.is_empty()
        {
            svc_policy = Some(pmap.to_string());
            matched_children.push(child_id);
        }
    }
    for id in matched_children {
        consumed.mark(id);
    }
    if tree.arena[pair_id].children.is_empty() || svc_policy.is_some() {
        consumed.mark(pair_id);
    }
    svc_policy
}

fn populate_single_permit_acl_summary(rule: &mut ZonePolicyRule, acl: &IpAccessList) {
    if acl.lines.len() != 1 {
        return;
    }
    let ace = &acl.lines[0];
    if ace.action != AclAction::Permit
        || ace.src_object_group.is_some()
        || ace.dst_object_group.is_some()
        || ace.service_object_group.is_some()
        || !ace.src_ports.is_empty()
        || ace.tcp_flags.is_some()
        || ace.icmp_type.is_some()
        || ace.icmp_code.is_some()
        || !ace.dscps.is_empty()
        || ace.ttl.is_some()
        || ace.tracked
    {
        return;
    }
    if let Some(sp) = ace.src_prefix {
        rule.src_prefixes.push(IpPrefix::V4(sp));
    }
    if let Some(dp) = ace.dst_prefix {
        rule.dst_prefixes.push(IpPrefix::V4(dp));
    }
    if ace.protocol != IpProtocol::Any {
        rule.ip_protocols.push(ace.protocol);
    }
    rule.dst_ports.extend_from_slice(&ace.dst_ports);
}

fn synthesize_ios_zone_policies(
    zone_pairs: Vec<(String, String, String, Option<String>)>,
    inspect_policies: &BTreeMap<String, Vec<IosInspectPolicyEntry>>,
    inspect_classes: &BTreeMap<String, IosInspectClass>,
    model: &mut NeutralConfig,
) {
    let mut attached_classes: BTreeSet<String> = BTreeSet::new();
    for (pair_name, src_zone, dst_zone, svc_policy) in zone_pairs {
        model
            .security_mut()
            .security_zones
            .entry(src_zone.clone())
            .or_insert_with(|| SecurityZone::new(&src_zone));
        model
            .security_mut()
            .security_zones
            .entry(dst_zone.clone())
            .or_insert_with(|| SecurityZone::new(&dst_zone));

        if let Some(pmap_name) = svc_policy
            && let Some(entries) = inspect_policies.get(&pmap_name)
            && !entries.is_empty()
        {
            for (idx, entry) in entries.iter().enumerate() {
                let Some(action) = entry.action else {
                    continue;
                };
                attached_classes.insert(entry.class_name.clone());
                let rule_name = if entries.len() == 1 {
                    pair_name.clone()
                } else {
                    format!("{pair_name}-{}", idx + 1)
                };
                let mut rule = ZonePolicyRule::new(rule_name.clone(), action)
                    .with_src_zone(&src_zone)
                    .with_dst_zone(&dst_zone)
                    .with_stateful(entry.stateful)
                    .with_log(entry.log);
                if let Some(cls) = inspect_classes.get(&entry.class_name) {
                    rule.match_all_selectors = cls.match_all;
                    for proto in &cls.protocols {
                        rule.applications.insert(proto.clone());
                    }
                    for acl_name in &cls.ipv4_acls {
                        rule.match_ipv4_acls.push(acl_name.clone());
                        model.structure_references_mut().push(StructureRef {
                            target: StructureId::new(StructureKind::Ipv4Acl, acl_name),
                            context: format!("zone_policy {rule_name}"),
                            line_text: Some(format!("match access-group name {acl_name}")),
                        });
                    }
                    for acl_name in &cls.ipv6_acls {
                        rule.match_ipv6_acls.push(acl_name.clone());
                        model.structure_references_mut().push(StructureRef {
                            target: StructureId::new(StructureKind::Ipv6Acl, acl_name),
                            context: format!("zone_policy {rule_name}"),
                            line_text: Some(format!("match ipv6 access-group {acl_name}")),
                        });
                    }
                    if cls.protocols.is_empty()
                        && cls.ipv4_acls.len() == 1
                        && cls.ipv6_acls.is_empty()
                        && let Some(acl) = model.ipv4_acls().and_then(|m| m.get(&cls.ipv4_acls[0]))
                    {
                        populate_single_permit_acl_summary(&mut rule, acl);
                    }
                }
                model
                    .security_mut()
                    .zone_policies
                    .push(std::sync::Arc::new(rule));
            }
        } else {
            let rule = ZonePolicyRule::new(pair_name, AclAction::Permit)
                .with_src_zone(&src_zone)
                .with_dst_zone(&dst_zone)
                .with_stateful(true);
            model
                .security_mut()
                .zone_policies
                .push(std::sync::Arc::new(rule));
        }
    }

    for (class_name, cls) in inspect_classes {
        if attached_classes.contains(class_name) {
            continue;
        }
        for acl_name in &cls.ipv4_acls {
            model.structure_references_mut().push(StructureRef {
                target: StructureId::new(StructureKind::Ipv4Acl, acl_name),
                context: format!("class-map type inspect {class_name}"),
                line_text: Some(format!("match access-group name {acl_name}")),
            });
        }
        for acl_name in &cls.ipv6_acls {
            model.structure_references_mut().push(StructureRef {
                target: StructureId::new(StructureKind::Ipv6Acl, acl_name),
                context: format!("class-map type inspect {class_name}"),
                line_text: Some(format!("match ipv6 access-group {acl_name}")),
            });
        }
    }
}

fn parse_ios_inspect_class_header(text: &str) -> Option<(String, bool)> {
    let rest = text.strip_prefix("class-map type inspect ")?;
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    match tokens.as_slice() {
        ["match-all", name] | [name] => Some(((*name).to_string(), true)),
        ["match-any", name] => Some(((*name).to_string(), false)),
        _ => None,
    }
}

fn lower_ios_inspect_policy_map(
    tree: &Tree,
    pmap_id: NodeId,
    consumed: &mut ConsumedNodes,
) -> Vec<IosInspectPolicyEntry> {
    let mut entries = Vec::new();
    for class_id in tree.arena[pmap_id].children.iter() {
        let Some(class_node) = tree.get(class_id) else {
            continue;
        };
        let ctext = class_node.text.trim();
        let class_name = if let Some(rest) = ctext.strip_prefix("class type inspect ") {
            rest.trim().to_string()
        } else if let Some(rest) = ctext.strip_prefix("class ") {
            rest.trim().to_string()
        } else {
            continue;
        };

        let mut entry = IosInspectPolicyEntry {
            class_name,
            action: None,
            stateful: false,
            log: false,
        };
        for act_id in tree.arena[class_id].children.iter() {
            let Some(act_node) = tree.get(act_id) else {
                continue;
            };
            match act_node.text.trim() {
                "inspect" => {
                    entry.action = Some(AclAction::Permit);
                    entry.stateful = true;
                    consumed.mark(act_id);
                }
                "pass" => {
                    entry.action = Some(AclAction::Permit);
                    entry.stateful = false;
                    consumed.mark(act_id);
                }
                "drop" => {
                    entry.action = Some(AclAction::Deny);
                    entry.stateful = false;
                    consumed.mark(act_id);
                }
                "drop log" => {
                    entry.action = Some(AclAction::Deny);
                    entry.stateful = false;
                    entry.log = true;
                    consumed.mark(act_id);
                }
                _ => {}
            }
        }
        if entry.action.is_some() {
            consumed.mark(class_id);
            entries.push(entry);
        }
    }
    if !entries.is_empty() {
        consumed.mark(pmap_id);
    }
    entries
}

fn parse_ios_zone_pair_header(text: &str) -> Option<(String, String, String)> {
    let rest = text.strip_prefix("zone-pair security ")?;
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    match tokens.as_slice() {
        [name, "source", src, "destination", dst] => {
            Some(((*name).to_string(), (*src).to_string(), (*dst).to_string()))
        }
        _ => None,
    }
}

/// Emits `zone-member security <zone>` under a Cisco IOS interface node if `iface_name`
/// belongs to a [`SecurityZone`] in `model`.
///
/// # Errors
/// Returns [`RenderError`] if tree mutation fails.
pub fn emit_ios_interface_zone_member(
    tree: &mut Tree,
    iface_id: NodeId,
    iface_name: &str,
    model: &NeutralConfig,
) -> Result<(), RenderError> {
    for zone in model
        .security_zones()
        .into_iter()
        .flat_map(BTreeMap::values)
    {
        if zone.interfaces.contains(iface_name) {
            tree.add_child(
                iface_id,
                &format!("zone-member security {}", zone.name),
                true,
                true,
            )?;
            break;
        }
    }
    Ok(())
}

/// Emits Cisco IOS ZBFW `zone security`, `class-map type inspect`,
/// `policy-map type inspect`, and `zone-pair security` stanzas from `model`.
///
/// # Errors
/// Returns [`RenderError`] if tree mutation fails.
pub fn emit_ios_zbfw(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    for zone in model
        .security_zones()
        .into_iter()
        .flat_map(BTreeMap::values)
    {
        tree.add_child(
            tree.root,
            &format!("zone security {}", zone.name),
            true,
            true,
        )?;
    }

    for rule in model.zone_policies() {
        let class_name = format!("{}-class", rule.name);
        let pmap_name = format!("{}-pmap", rule.name);

        let has_class_selectors = !rule.applications.is_empty()
            || !rule.match_ipv4_acls.is_empty()
            || !rule.match_ipv6_acls.is_empty();
        if has_class_selectors {
            let mode = if rule.match_all_selectors {
                "match-all"
            } else {
                "match-any"
            };
            let cmap_id = tree.add_child(
                tree.root,
                &format!("class-map type inspect {mode} {class_name}"),
                true,
                true,
            )?;
            for acl in &rule.match_ipv4_acls {
                tree.add_child(
                    cmap_id,
                    &format!("match access-group name {acl}"),
                    true,
                    true,
                )?;
            }
            for acl in &rule.match_ipv6_acls {
                tree.add_child(
                    cmap_id,
                    &format!("match ipv6 access-group {acl}"),
                    true,
                    true,
                )?;
            }
            for app in &rule.applications {
                tree.add_child(cmap_id, &format!("match protocol {app}"), true, true)?;
            }
        }

        let pmap_id = tree.add_child(
            tree.root,
            &format!("policy-map type inspect {pmap_name}"),
            true,
            true,
        )?;
        let class_hdr = if has_class_selectors {
            format!("class type inspect {class_name}")
        } else {
            "class class-default".to_string()
        };
        let cls_id = tree.add_child(pmap_id, &class_hdr, true, true)?;
        let action_line = match (rule.action, rule.stateful, rule.log) {
            (AclAction::Permit, true, _) => "inspect",
            (AclAction::Permit, false, _) => "pass",
            (AclAction::Deny, _, true) => "drop log",
            (AclAction::Deny, _, false) => "drop",
        };
        tree.add_child(cls_id, action_line, true, true)?;

        let src_zones: Vec<&str> = if rule.src_zones.is_empty() {
            vec!["any"]
        } else {
            rule.src_zones.iter().collect()
        };
        let dst_zones: Vec<&str> = if rule.dst_zones.is_empty() {
            vec!["any"]
        } else {
            rule.dst_zones.iter().collect()
        };

        for src in &src_zones {
            for dst in &dst_zones {
                let zp_id = tree.add_child(
                    tree.root,
                    &format!(
                        "zone-pair security {} source {src} destination {dst}",
                        rule.name
                    ),
                    true,
                    true,
                )?;
                tree.add_child(
                    zp_id,
                    &format!("service-policy type inspect {pmap_name}"),
                    true,
                    true,
                )?;
            }
        }
    }

    Ok(())
}

// ============================================================================
// 3. Juniper Junos SRX: set security zones / set security policies
// ============================================================================

/// Accumulator for set-style Junos SRX `security` statements during lowering.
#[derive(Debug, Default)]
pub struct JunosFirewallLowerState {
    /// Address-book entries keyed by `(zone, address_name)`.
    address_book: BTreeMap<(String, String), IpPrefix>,
    /// Policy insertion order `(src_zone, dst_zone, policy_name)`.
    policy_order: Vec<(String, String, String)>,
    /// Accumulated policy builders keyed by `(src_zone, dst_zone, policy_name)`.
    policies: BTreeMap<(String, String, String), JunosSrxPolicyBuilder>,
}

#[derive(Debug, Default)]
struct JunosSrxPolicyBuilder {
    src_addrs: Vec<String>,
    dst_addrs: Vec<String>,
    applications: BTreeSet<String>,
    action: Option<AclAction>,
    log: bool,
}

/// Lowers a single `set security ...` token slice (after `"set"` and `"security"`)
/// into `model` / `state`. Returns `true` if recognized and consumed.
pub fn lower_junos_security_tokens(
    rest: &[&str],
    model: &mut NeutralConfig,
    state: &mut JunosFirewallLowerState,
) -> bool {
    match rest {
        [
            "zones",
            "security-zone",
            zone_name,
            "interfaces",
            iface_name,
        ] => {
            model
                .security_mut()
                .security_zones
                .entry((*zone_name).to_string())
                .or_insert_with(|| SecurityZone::new(*zone_name))
                .interfaces
                .insert((*iface_name).to_string());
            true
        }
        [
            "zones",
            "security-zone",
            zone_name,
            "address-book",
            "address",
            addr_name,
            prefix_str,
        ] => {
            if let Some(pfx) = parse_ip_prefix_token(prefix_str) {
                state
                    .address_book
                    .insert(((*zone_name).to_string(), (*addr_name).to_string()), pfx);
                true
            } else {
                false
            }
        }
        [
            "policies",
            "from-zone",
            src_zone,
            "to-zone",
            dst_zone,
            "policy",
            policy_name,
            tail @ ..,
        ] => {
            let key = (
                (*src_zone).to_string(),
                (*dst_zone).to_string(),
                (*policy_name).to_string(),
            );
            if !state.policies.contains_key(&key) {
                state.policy_order.push(key.clone());
            }
            let entry = state.policies.entry(key).or_default();
            match tail {
                ["match", "source-address", addr] => {
                    entry.src_addrs.push((*addr).to_string());
                    true
                }
                ["match", "destination-address", addr] => {
                    entry.dst_addrs.push((*addr).to_string());
                    true
                }
                ["match", "application", app] => {
                    if !app.eq_ignore_ascii_case("any") {
                        entry.applications.insert((*app).to_string());
                    }
                    true
                }
                ["then", "permit"] => {
                    entry.action = Some(AclAction::Permit);
                    true
                }
                ["then", "deny" | "reject"] => {
                    entry.action = Some(AclAction::Deny);
                    true
                }
                ["then", "log", "session-init" | "session-close"] => {
                    entry.log = true;
                    true
                }
                _ => false,
            }
        }
        _ => false,
    }
}

/// Finalizes accumulated Junos SRX policies into `model.zone_policies`.
pub fn finalize_junos_firewall(state: JunosFirewallLowerState, model: &mut NeutralConfig) {
    for key in state.policy_order {
        let Some(builder) = state.policies.get(&key) else {
            continue;
        };
        let (src_zone, dst_zone, policy_name) = key;
        let action = builder.action.unwrap_or(AclAction::Deny);
        let mut rule = ZonePolicyRule::new(policy_name, action)
            .with_stateful(true)
            .with_log(builder.log);

        if !src_zone.eq_ignore_ascii_case("any") {
            rule.src_zones.insert(src_zone.clone());
        }
        if !dst_zone.eq_ignore_ascii_case("any") {
            rule.dst_zones.insert(dst_zone.clone());
        }

        for addr in &builder.src_addrs {
            if addr.eq_ignore_ascii_case("any") {
                continue;
            }
            if let Some(pfx) = state
                .address_book
                .get(&(src_zone.clone(), addr.clone()))
                .copied()
                .or_else(|| parse_ip_prefix_token(addr))
            {
                rule.src_prefixes.push(pfx);
            }
        }

        for addr in &builder.dst_addrs {
            if addr.eq_ignore_ascii_case("any") {
                continue;
            }
            if let Some(pfx) = state
                .address_book
                .get(&(dst_zone.clone(), addr.clone()))
                .copied()
                .or_else(|| parse_ip_prefix_token(addr))
            {
                rule.dst_prefixes.push(pfx);
            }
        }

        rule.applications = builder.applications.iter().cloned().collect();
        model
            .security_mut()
            .zone_policies
            .push(std::sync::Arc::new(rule));
    }
}

/// Emits set-style Junos SRX `set security zones ...` and `set security policies ...`
/// commands into `tree`.
///
/// # Errors
/// Returns [`RenderError`] if tree mutation fails.
pub fn emit_junos_srx_firewall(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    for zone in model
        .security_zones()
        .into_iter()
        .flat_map(BTreeMap::values)
    {
        for iface in &zone.interfaces {
            tree.add_child(
                tree.root,
                &format!(
                    "set security zones security-zone {} interfaces {iface}",
                    zone.name
                ),
                false,
                false,
            )?;
        }
    }

    for rule in model.zone_policies() {
        emit_junos_srx_policy_rule(tree, rule)?;
    }

    Ok(())
}

fn emit_junos_srx_policy_rule(tree: &mut Tree, rule: &ZonePolicyRule) -> Result<(), RenderError> {
    let src_zones: Vec<&str> = if rule.src_zones.is_empty() {
        vec!["any"]
    } else {
        rule.src_zones.iter().collect()
    };
    let dst_zones: Vec<&str> = if rule.dst_zones.is_empty() {
        vec!["any"]
    } else {
        rule.dst_zones.iter().collect()
    };

    for src in &src_zones {
        for dst in &dst_zones {
            let prefix = format!(
                "set security policies from-zone {src} to-zone {dst} policy {}",
                rule.name
            );
            emit_junos_srx_match_addrs(tree, &prefix, "source-address", &rule.src_prefixes)?;
            emit_junos_srx_match_addrs(tree, &prefix, "destination-address", &rule.dst_prefixes)?;

            if rule.applications.is_empty() {
                tree.add_child(
                    tree.root,
                    &format!("{prefix} match application any"),
                    false,
                    false,
                )?;
            } else {
                for app in &rule.applications {
                    tree.add_child(
                        tree.root,
                        &format!("{prefix} match application {app}"),
                        false,
                        false,
                    )?;
                }
            }

            let action_kw = match rule.action {
                AclAction::Permit => "permit",
                AclAction::Deny => "deny",
            };
            tree.add_child(
                tree.root,
                &format!("{prefix} then {action_kw}"),
                false,
                false,
            )?;

            if rule.log {
                tree.add_child(
                    tree.root,
                    &format!("{prefix} then log session-init"),
                    false,
                    false,
                )?;
            }
        }
    }
    Ok(())
}

fn emit_junos_srx_match_addrs(
    tree: &mut Tree,
    prefix: &str,
    field: &str,
    addrs: &[IpPrefix],
) -> Result<(), RenderError> {
    if addrs.is_empty() {
        tree.add_child(
            tree.root,
            &format!("{prefix} match {field} any"),
            false,
            false,
        )?;
    } else {
        for pfx in addrs {
            tree.add_child(
                tree.root,
                &format!("{prefix} match {field} {pfx}"),
                false,
                false,
            )?;
        }
    }
    Ok(())
}
