//! Bidirectional firewall security-zone and zone-policy codec helpers for
//! Fortinet `FortiOS`, Cisco IOS Zone-Based Firewall (ZBFW), and Juniper Junos SRX.

use crate::canonicalize::{canonicalize_interface_name, mask_bits_to_plen};
use crate::codec_util::{TreeEm, walk_children_tokens_all_ok};
use hier_config_core::{NodeId, Tree};
use hier_config_ir::catalog::SharedStrSet;
use hier_config_ir::codec::{LowerError, RenderError};
use hier_config_ir::firewall::{
    ApplicationGroup, SecurityZone, WebfilterProfile, WebfilterUrlAction, WebfilterUrlEntry,
    WebfilterUrlMatchType, ZonePolicyRule,
};
use hier_config_ir::policy_fwd::{NatDirection, NatKind, NatRule};
use hier_config_ir::primitives::{IpPrefix, IpProtocol, Ipv4Prefix, Ipv6Prefix};
use hier_config_ir::residual::ConsumedNodes;
use hier_config_ir::routing::BgpProcess;
use hier_config_ir::schema::{AclAction, IpAccessList, NeutralConfig, StructureId, StructureKind};
use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

// ============================================================================
// Shared parsing / quoting helpers
// ============================================================================

fn security_zones(model: &NeutralConfig) -> impl Iterator<Item = &SecurityZone> {
    model
        .security_zones()
        .into_iter()
        .flat_map(BTreeMap::values)
}

fn child_texts(tree: &Tree, parent: NodeId) -> impl Iterator<Item = (NodeId, &str)> + '_ {
    tree.arena[parent]
        .children
        .iter()
        .filter_map(|id| tree.get(id).map(|n| (id, n.text.trim())))
}

pub fn leaf_texts(tree: &Tree, parent: NodeId) -> impl Iterator<Item = (NodeId, &str)> + '_ {
    tree.arena[parent].children.iter().filter_map(|id| {
        tree.get(id)
            .filter(|n| n.is_leaf())
            .map(|n| (id, n.text.trim()))
    })
}

fn edit_blocks(tree: &Tree, parent: NodeId) -> impl Iterator<Item = (NodeId, &str)> + '_ {
    child_texts(tree, parent).filter_map(|(id, text)| text.strip_prefix("edit ").map(|r| (id, r)))
}

/// Insertion-ordered map backed by a `Vec<K>` + `BTreeMap<K, V>`.
#[derive(Debug)]
pub struct OrderedMap<K, V> {
    pub order: Vec<K>,
    pub map: BTreeMap<K, V>,
}

impl<K, V> Default for OrderedMap<K, V> {
    fn default() -> Self {
        Self {
            order: Vec::new(),
            map: BTreeMap::new(),
        }
    }
}

impl<K: Ord + Clone, V: Default> OrderedMap<K, V> {
    pub fn entry_mut(&mut self, key: K) -> &mut V {
        if !self.map.contains_key(&key) {
            self.order.push(key.clone());
        }
        self.map.entry(key).or_default()
    }

    pub fn into_ordered_vec(mut self) -> Vec<(K, V)> {
        self.order
            .into_iter()
            .filter_map(|k| self.map.remove(&k).map(|v| (k, v)))
            .collect()
    }

    pub fn iter_ordered(&self) -> impl Iterator<Item = (&K, &V)> {
        self.order
            .iter()
            .filter_map(|k| self.map.get(k).map(|v| (k, v)))
    }
}

pub fn ensure_zone<'a>(model: &'a mut NeutralConfig, name: &str) -> &'a mut SecurityZone {
    model
        .security_mut()
        .security_zones
        .entry(name.to_string())
        .or_insert_with(|| SecurityZone::new(name))
}

pub use crate::codec_util::ensure_vrf;

pub fn ensure_app_group<'a>(model: &'a mut NeutralConfig, name: &str) -> &'a mut ApplicationGroup {
    model
        .security_mut()
        .application_groups
        .entry_mut_or_insert_with(name, || ApplicationGroup::new(name))
}

pub const fn new_nat_rule(
    name: String,
    direction: NatDirection,
    kind: NatKind,
    vrf: Option<String>,
) -> NatRule {
    NatRule {
        name,
        direction,
        kind,
        match_acl: None,
        match_prefix: None,
        translated_prefix: None,
        ip_protocol: None,
        match_port: None,
        translated_port: None,
        pool_name: None,
        interface: None,
        vrf,
        overload: false,
        match_route_map: None,
        reversible: false,
    }
}

pub fn set_bgp_redist_proto(proc: &mut BgpProcess, proto: &str, policy: Option<String>) {
    let (flag, slot) = match proto {
        "static" | "static-route" => (
            &mut proc.redistribute_static,
            &mut proc.redistribute_static_policy,
        ),
        "connect" | "connected" | "interface" | "direct" | "kernel" => (
            &mut proc.redistribute_connected,
            &mut proc.redistribute_connected_policy,
        ),
        "ospf" | "ospf2" | "ospf2ase" => (
            &mut proc.redistribute_ospf,
            &mut proc.redistribute_ospf_policy,
        ),
        "rip" => (
            &mut proc.redistribute_rip,
            &mut proc.redistribute_rip_policy,
        ),
        _ => return,
    };
    *flag = true;
    if policy.is_some() {
        *slot = policy;
    }
}

fn push_zone_policy(model: &mut NeutralConfig, rule: ZonePolicyRule) {
    model
        .security_mut()
        .zone_policies
        .push(std::sync::Arc::new(rule));
}

pub fn zones_or_any(zones: &SharedStrSet) -> Vec<&str> {
    if zones.is_empty() {
        vec!["any"]
    } else {
        zones.iter().collect()
    }
}

pub fn parse_enable_disable(s: &str) -> Option<bool> {
    match s.trim() {
        "enable" => Some(true),
        "disable" => Some(false),
        _ => None,
    }
}

pub use crate::codec_util::strip_quotes;

/// Splits a whitespace-separated list of optionally double-quoted tokens
/// (e.g. `"port1" "port2"` or `trust untrust`).
pub fn split_quoted_tokens(input: &str) -> Vec<String> {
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

pub fn format_quoted_list<'a, I>(items: I) -> String
where
    I: IntoIterator<Item = &'a str>,
{
    items
        .into_iter()
        .map(|item| format!("\"{item}\""))
        .collect::<Vec<_>>()
        .join(" ")
}

pub fn parse_ip_prefix_token(token: &str) -> Option<IpPrefix> {
    token
        .parse::<Ipv4Prefix>()
        .map(IpPrefix::V4)
        .or_else(|_| token.parse::<Ipv6Prefix>().map(IpPrefix::V6))
        .ok()
}

fn parse_fortios_subnet(rest: &str) -> Option<IpPrefix> {
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    match tokens.as_slice() {
        [cidr] => parse_ip_prefix_token(strip_quotes(cidr)),
        [ip_s, mask_s] => {
            let ip = ip_s.parse::<Ipv4Addr>().ok()?;
            let plen = mask_bits_to_plen(mask_s.parse::<Ipv4Addr>().ok()?.to_bits())?;
            Ipv4Prefix::new(ip, plen).ok().map(IpPrefix::V4)
        }
        _ => None,
    }
}

fn format_zone_policy_services(rule: &ZonePolicyRule) -> Vec<String> {
    if !rule.applications.is_empty() {
        return rule.applications.iter().map(str::to_owned).collect();
    }
    if rule.ip_protocols().is_empty() && rule.dst_ports().is_empty() {
        return vec!["ALL".to_string()];
    }
    let mut out = Vec::new();
    for proto in rule.ip_protocols() {
        match proto {
            IpProtocol::Tcp | IpProtocol::Udp => {
                let is_tcp = matches!(proto, IpProtocol::Tcp);
                if rule.dst_ports().is_empty() {
                    out.push(if is_tcp { "TCP" } else { "UDP" }.to_string());
                } else {
                    for port in rule.dst_ports() {
                        out.push(port_to_service_name(is_tcp, port.start(), port.end()));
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

fn is_ignorable_fortios_leaf(text: &str) -> bool {
    matches!(
        text,
        "" | "next"
            | "end"
            | "set status enable"
            | "set srcaddr-negate disable"
            | "set dstaddr-negate disable"
            | "set service-negate disable"
    )
}

fn canonicalize_fortios_edit_section(
    source: &Tree,
    src_parent: NodeId,
    dest: &mut Tree,
    dst_parent: NodeId,
    mut format_edit: impl FnMut(&str) -> String,
    mut format_leaf: impl FnMut(&str) -> String,
) -> Result<(), LowerError> {
    for (child_id, rest) in edit_blocks(source, src_parent) {
        let edit_node = dest.add_child(dst_parent, &format_edit(rest), false, false)?;
        for (_, sub_text) in child_texts(source, child_id) {
            if is_ignorable_fortios_leaf(sub_text) {
                continue;
            }
            dest.add_child(edit_node, &format_leaf(sub_text), false, false)?;
        }
    }
    Ok(())
}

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
    canonicalize_fortios_edit_section(
        source,
        src_parent,
        dest,
        dst_parent,
        |rest| format!("edit \"{}\"", strip_quotes(rest)),
        |sub_text| {
            if let Some(ifaces) = sub_text.strip_prefix("set interface ") {
                let mut list = split_quoted_tokens(ifaces);
                list.sort();
                let refs: Vec<&str> = list.iter().map(String::as_str).collect();
                format!("set interface {}", format_quoted_list(refs))
            } else {
                sub_text.to_string()
            }
        },
    )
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
    let mut next_edit_id: u32 = 1;
    canonicalize_fortios_edit_section(
        source,
        src_parent,
        dest,
        dst_parent,
        |_| {
            let line = format!("edit {next_edit_id}");
            next_edit_id = next_edit_id.saturating_add(1);
            line
        },
        canonicalize_fortios_policy_leaf,
    )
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

pub fn scope_fortios_vdom_name(vdom: Option<&str>, name: &str) -> String {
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

    for (child_id, text) in child_texts(tree, tree.root) {
        if text == "config global" {
            current_flat_vdom = None;
            for sub_id in tree.arena[child_id].children.iter() {
                sections.push((sub_id, None));
            }
            continue;
        }
        if text == "config vdom" {
            let mut has_nested_edits = false;
            for (edit_id, rest) in edit_blocks(tree, child_id) {
                has_nested_edits = true;
                let vdom_name = strip_quotes(rest).to_string();
                if vdom_name.is_empty() {
                    continue;
                }
                for sub_id in tree.arena[edit_id].children.iter() {
                    sections.push((sub_id, Some(vdom_name.clone())));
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
    let sections: Vec<(NodeId, Option<String>, &str)> = collect_fortios_vdom_sections(tree)
        .into_iter()
        .filter_map(|(id, vdom)| Some((id, vdom, tree.get(id)?.text.trim())))
        .collect();
    let mut address_book: BTreeMap<String, IpPrefix> = BTreeMap::new();
    let mut urlfilter_tables: BTreeMap<u32, Vec<WebfilterUrlEntry>> = BTreeMap::new();

    for &(child_id, ref vdom, text) in &sections {
        match text {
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
    for &(child_id, _, text) in &sections {
        if text == "config webfilter profile" {
            lower_fortios_webfilter_profiles(tree, child_id, &urlfilter_tables, model, consumed);
        }
    }
    for &(child_id, ref vdom, text) in &sections {
        if text == "config firewall policy" {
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
    for (edit_id, id_rest) in edit_blocks(tree, section_id) {
        let Ok(table_id) = strip_quotes(id_rest).parse::<u32>() else {
            continue;
        };
        let mut entries = Vec::new();
        for (child_id, text) in child_texts(tree, edit_id) {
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
    for (entry_edit_id, _) in edit_blocks(tree, entries_id) {
        let mut url = String::new();
        let mut match_type = WebfilterUrlMatchType::Simple;
        let mut action = WebfilterUrlAction::Block;
        let mut enabled = true;
        let mut matched_ids = Vec::new();

        for (leaf_id, text) in leaf_texts(tree, entry_edit_id) {
            let Some((key, rest)) = text.strip_prefix("set ").and_then(|s| s.split_once(' '))
            else {
                continue;
            };
            let val = rest.trim();
            let matched = match key {
                "url" => {
                    url = strip_quotes(val).to_string();
                    true
                }
                "type" => match val {
                    "simple" => Some(WebfilterUrlMatchType::Simple),
                    "wildcard" => Some(WebfilterUrlMatchType::Wildcard),
                    "regex" => Some(WebfilterUrlMatchType::Regex),
                    _ => None,
                }
                .is_some_and(|t| {
                    match_type = t;
                    true
                }),
                "action" => match val {
                    "allow" => Some(WebfilterUrlAction::Allow),
                    "block" => Some(WebfilterUrlAction::Block),
                    "exempt" => Some(WebfilterUrlAction::Exempt),
                    "monitor" => Some(WebfilterUrlAction::Monitor),
                    _ => None,
                }
                .is_some_and(|a| {
                    action = a;
                    true
                }),
                "status" => parse_enable_disable(val).is_some_and(|v| {
                    enabled = v;
                    true
                }),
                _ => false,
            };
            if matched {
                matched_ids.push(leaf_id);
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
    for (edit_id, rest) in edit_blocks(tree, section_id) {
        let name = strip_quotes(rest).to_string();
        if name.is_empty() {
            continue;
        }
        let mut profile = WebfilterProfile::new(&name);
        for (child_id, text) in child_texts(tree, edit_id) {
            if text != "config web" {
                continue;
            }
            for (web_leaf_id, leaf_text) in child_texts(tree, child_id) {
                if let Some(id_rest) = leaf_text.strip_prefix("set urlfilter-table ")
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
    for (edit_id, rest) in edit_blocks(tree, section_id) {
        let name = scope_fortios_vdom_name(vdom, strip_quotes(rest));
        for (_, leaf_text) in child_texts(tree, edit_id) {
            if let Some(sub_rest) = leaf_text.strip_prefix("set subnet ")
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
    for (edit_id, rest) in edit_blocks(tree, section_id) {
        let raw_name = strip_quotes(rest);
        if raw_name.is_empty() {
            continue;
        }
        let zone_name = scope_fortios_vdom_name(vdom, raw_name);
        let zone = ensure_zone(model, &zone_name);

        if tree.arena[edit_id].children.is_empty() {
            consumed.mark(edit_id);
            continue;
        }
        for (child_id, text) in leaf_texts(tree, edit_id) {
            if let Some(ifaces) = text.strip_prefix("set interface ") {
                zone.interfaces.extend(split_quoted_tokens(ifaces));
                consumed.mark(child_id);
            } else if let Some(action_str) = text.strip_prefix("set intrazone ") {
                match action_str.trim() {
                    "allow" => zone.intra_zone_action = AclAction::Permit,
                    "deny" => zone.intra_zone_action = AclAction::Deny,
                    _ => continue,
                }
                consumed.mark(child_id);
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
    for (edit_id, id_rest) in edit_blocks(tree, section_id) {
        let fallback_name =
            scope_fortios_vdom_name(vdom, &format!("policy-{}", strip_quotes(id_rest)));
        let mut rule = ZonePolicyRule::new(fallback_name, AclAction::Deny);
        let mut matched_ids = Vec::new();

        for (child_id, text) in leaf_texts(tree, edit_id) {
            if lower_fortios_policy_leaf(text, vdom, address_book, model, &mut rule) {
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
            push_zone_policy(model, rule);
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
    let Some((key, rest)) = text.strip_prefix("set ").and_then(|s| s.split_once(' ')) else {
        return false;
    };
    match key {
        "name" => {
            let name = strip_quotes(rest);
            if !name.is_empty() {
                rule.name = name.into();
            }
        }
        "srcintf" => collect_fortios_policy_zones(rest, vdom, model, &mut rule.src_zones),
        "dstintf" => collect_fortios_policy_zones(rest, vdom, model, &mut rule.dst_zones),
        "srcaddr" | "srcaddr6" => {
            let mut tmp_prefixes = Vec::new();
            collect_fortios_policy_addrs(
                rest,
                vdom,
                address_book,
                &mut tmp_prefixes,
                &mut rule.src_object_groups,
            );
            if !tmp_prefixes.is_empty() {
                rule.extras_mut().src_prefixes.extend(tmp_prefixes);
            }
        }
        "dstaddr" | "dstaddr6" => {
            let mut tmp_prefixes = Vec::new();
            collect_fortios_policy_addrs(
                rest,
                vdom,
                address_book,
                &mut tmp_prefixes,
                &mut rule.dst_object_groups,
            );
            if !tmp_prefixes.is_empty() {
                rule.extras_mut().dst_prefixes.extend(tmp_prefixes);
            }
        }
        "service" => {
            for svc in split_quoted_tokens(rest) {
                if !svc.eq_ignore_ascii_case("ALL") {
                    let scoped = scope_fortios_vdom_name(vdom, &svc);
                    if vdom.is_some()
                        && model.security.as_deref().is_some_and(|sec| {
                            sec.service_object_groups.contains_key(scoped.as_str())
                                || sec.application_groups.contains_key(scoped.as_str())
                        })
                    {
                        rule.applications.insert(scoped);
                    } else {
                        rule.applications.insert(svc);
                    }
                }
            }
        }
        "internet-service" => return matches!(rest.trim(), "enable" | "disable"),
        "internet-service-name" => {
            let items: Vec<String> = split_quoted_tokens(rest)
                .into_iter()
                .filter(|s| !s.is_empty())
                .collect();
            if !items.is_empty() {
                rule.extras_mut().internet_services.extend(items);
            }
        }
        "webfilter-profile" => {
            let profile = strip_quotes(rest);
            if !profile.is_empty() {
                rule.extras_mut().webfilter_profile = Some(profile.into());
            }
        }
        "nat" | "ippool" => return matches!(rest.trim(), "enable" | "disable"),
        "poolname" | "comments" => return !strip_quotes(rest).is_empty(),
        _ => return lower_fortios_policy_flags(key, rest.trim(), rule),
    }
    true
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

fn lower_fortios_policy_flags(key: &str, val: &str, rule: &mut ZonePolicyRule) -> bool {
    match key {
        "status" | "srcaddr-negate" | "dstaddr-negate" | "service-negate" => {
            parse_enable_disable(val).is_some_and(|v| {
                match key {
                    "status" => rule.enabled = v,
                    "srcaddr-negate" => rule.negate_src_addresses = v,
                    "dstaddr-negate" => rule.negate_dst_addresses = v,
                    _ => rule.negate_services = v,
                }
                true
            })
        }
        "action" => match val {
            "accept" => {
                rule.action = AclAction::Permit;
                true
            }
            "deny" => {
                rule.action = AclAction::Deny;
                true
            }
            _ => false,
        },
        "logtraffic" => match val {
            "all" | "utm" => {
                rule.log = true;
                true
            }
            "disable" => {
                rule.log = false;
                true
            }
            _ => false,
        },
        _ => false,
    }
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
    let mut em = TreeEm(tree);
    let explicit_zones: Vec<&SecurityZone> = security_zones(model)
        .filter(|z| !is_implicit_single_interface_zone(z))
        .collect();

    if !explicit_zones.is_empty() {
        let section = em.r_new("config system zone")?;
        for zone in explicit_zones {
            let edit = em.c_new(section, &format!("edit \"{}\"", zone.name))?;
            if !zone.interfaces.is_empty() {
                let refs: Vec<&str> = zone.interfaces.iter().map(String::as_str).collect();
                em.c_new(edit, &format!("set interface {}", format_quoted_list(refs)))?;
            }
            em.c_if(
                edit,
                zone.intra_zone_action == AclAction::Deny,
                "set intrazone deny",
            )?;
        }
    }

    if !model.zone_policies().is_empty() {
        let section = em.r_new("config firewall policy")?;
        for (idx, rule) in model.zone_policies().iter().enumerate() {
            emit_fortios_policy_rule(&mut em, section, idx, rule)?;
        }
    }

    emit_fortios_webfilter(&mut em, model)
}

fn format_fortios_zone_set(key: &str, zones: &SharedStrSet) -> String {
    if zones.is_empty() {
        format!("set {key} \"any\"")
    } else {
        format!("set {key} {}", format_quoted_list(zones.iter()))
    }
}

fn emit_fortios_policy_rule(
    em: &mut TreeEm<'_>,
    section: NodeId,
    idx: usize,
    rule: &ZonePolicyRule,
) -> Result<(), RenderError> {
    let edit = em.c_new(section, &format!("edit {}", idx + 1))?;
    em.c_new(edit, &format!("set name \"{}\"", rule.name))?;
    em.c_new(edit, &format_fortios_zone_set("srcintf", &rule.src_zones))?;
    em.c_new(edit, &format_fortios_zone_set("dstintf", &rule.dst_zones))?;

    for (key, groups, prefixes, negate) in [
        (
            "srcaddr",
            &rule.src_object_groups,
            rule.src_prefixes(),
            rule.negate_src_addresses,
        ),
        (
            "dstaddr",
            &rule.dst_object_groups,
            rule.dst_prefixes(),
            rule.negate_dst_addresses,
        ),
    ] {
        em.c_new(
            edit,
            &format!(
                "set {key} {}",
                format_fortios_policy_addrs(groups, prefixes)
            ),
        )?;
        if negate {
            em.c_new(edit, &format!("set {key}-negate enable"))?;
        }
    }

    let services = format_zone_policy_services(rule);
    em.c_new(
        edit,
        &format!(
            "set service {}",
            format_quoted_list(services.iter().map(String::as_str))
        ),
    )?;
    if rule.negate_services {
        em.c_new(edit, "set service-negate enable")?;
    }
    if !rule.internet_services().is_empty() {
        em.c_new(edit, "set internet-service enable")?;
        em.c_new(
            edit,
            &format!(
                "set internet-service-name {}",
                format_quoted_list(rule.internet_services().iter())
            ),
        )?;
    }
    if let Some(profile) = rule.webfilter_profile() {
        em.c_new(edit, &format!("set webfilter-profile \"{profile}\""))?;
    }
    let act = match rule.action {
        AclAction::Permit => "accept",
        AclAction::Deny => "deny",
    };
    em.c_new(edit, &format!("set action {act}"))?;
    if !rule.enabled {
        em.c_new(edit, "set status disable")?;
    }
    if rule.log {
        em.c_new(edit, "set logtraffic all")?;
    }
    Ok(())
}

fn emit_fortios_webfilter(em: &mut TreeEm<'_>, model: &NeutralConfig) -> Result<(), RenderError> {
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
        let section = match urlfilter_section {
            Some(id) => id,
            None => *urlfilter_section.insert(em.r_new("config webfilter urlfilter")?),
        };
        let edit = em.c_new(section, &format!("edit {table_id}"))?;
        let entries_node = em.c_new(edit, "config entries")?;
        for (idx, entry) in profile.entries.iter().enumerate() {
            let entry_edit = em.c_new(entries_node, &format!("edit {}", idx + 1))?;
            em.c_new(entry_edit, &format!("set url \"{}\"", entry.url))?;
            let type_str = match entry.match_type {
                WebfilterUrlMatchType::Simple => "simple",
                WebfilterUrlMatchType::Wildcard => "wildcard",
                WebfilterUrlMatchType::Regex => "regex",
            };
            em.c_new(entry_edit, &format!("set type {type_str}"))?;
            let action_str = match entry.action {
                WebfilterUrlAction::Allow => "allow",
                WebfilterUrlAction::Block => "block",
                WebfilterUrlAction::Exempt => "exempt",
                WebfilterUrlAction::Monitor => "monitor",
            };
            em.c_new(entry_edit, &format!("set action {action_str}"))?;
            if !entry.enabled {
                em.c_new(entry_edit, "set status disable")?;
            }
        }
    }

    let profile_section = em.r_new("config webfilter profile")?;
    for profile in webfilter_profiles.values() {
        let edit = em.c_new(profile_section, &format!("edit \"{}\"", profile.name))?;
        if let Some(&table_id) = profile_table_ids.get(&profile.name) {
            let web_node = em.c_new(edit, "config web")?;
            em.c_new(web_node, &format!("set urlfilter-table {table_id}"))?;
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
    let index = crate::codec_util::TreeSectionIndex::build(tree, canonicalize_interface_name);
    lower_ios_zbfw_indexed(tree, &index, model, consumed);
}

pub fn lower_ios_zbfw_indexed(
    tree: &Tree,
    index: &crate::codec_util::TreeSectionIndex,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    if index.zones.is_empty()
        && index.class_maps.is_empty()
        && index.policy_maps.is_empty()
        && index.interfaces.is_empty()
    {
        return;
    }
    let mut inspect_classes: BTreeMap<String, IosInspectClass> = BTreeMap::new();
    let mut inspect_policies: BTreeMap<String, Vec<IosInspectPolicyEntry>> = BTreeMap::new();
    let mut zone_pairs: Vec<(String, String, String, Option<String>)> = Vec::new();

    for &top_id in &index.zones {
        let text = tree.arena[top_id].text.trim();
        if let Some(zone_name) = text.strip_prefix("zone security ").map(str::trim)
            && !zone_name.is_empty()
        {
            ensure_zone(model, zone_name);
            consumed.mark(top_id);
        } else if let Some((pair_name, src_zone, dst_zone)) = parse_ios_zone_pair_header(text) {
            let svc_policy = lower_ios_zone_pair_children(tree, top_id, consumed);
            zone_pairs.push((pair_name, src_zone, dst_zone, svc_policy));
        }
    }
    for iface in &index.interfaces {
        lower_ios_interface_zone_members_canonical(
            tree,
            iface.node_id,
            &iface.canonical_name,
            model,
            consumed,
        );
    }
    for &top_id in &index.class_maps {
        let text = tree.arena[top_id].text.trim();
        if let Some((class_name, match_all)) = parse_ios_inspect_class_header(text) {
            let cls = lower_ios_inspect_class(tree, top_id, match_all, consumed);
            inspect_classes.insert(class_name, cls);
        }
    }
    for &top_id in &index.policy_maps {
        let text = tree.arena[top_id].text.trim();
        if let Some(pmap_name) = text.strip_prefix("policy-map type inspect ").map(str::trim)
            && !pmap_name.is_empty()
        {
            let entries = lower_ios_inspect_policy_map(tree, top_id, consumed);
            inspect_policies.insert(pmap_name.to_string(), entries);
        }
    }

    synthesize_ios_zone_policies(zone_pairs, &inspect_policies, &inspect_classes, model);
}

fn lower_ios_interface_zone_members_canonical(
    tree: &Tree,
    iface_id: NodeId,
    iface_name: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    for (child_id, text) in child_texts(tree, iface_id) {
        if let Some(zone_name) = text.strip_prefix("zone-member security ").map(str::trim)
            && !zone_name.is_empty()
        {
            ensure_zone(model, zone_name)
                .interfaces
                .insert(iface_name.to_string());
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
    walk_children_tokens_all_ok(tree, class_id, consumed, |_, ctoks, _| match ctoks {
        ["match", "protocol", rest @ ..] if !rest.is_empty() => {
            cls.protocols.insert(rest.join(" "));
            true
        }
        ["match", "access-group", "name", acl] | ["match", "access-group", acl] => {
            cls.ipv4_acls.push((*acl).to_string());
            true
        }
        ["match", "ipv6", "access-group", acl] => {
            cls.ipv6_acls.push((*acl).to_string());
            true
        }
        _ => false,
    });
    cls
}

fn lower_ios_zone_pair_children(
    tree: &Tree,
    pair_id: NodeId,
    consumed: &mut ConsumedNodes,
) -> Option<String> {
    let mut svc_policy = None;
    let mut matched_children = Vec::new();
    for (child_id, text) in child_texts(tree, pair_id) {
        if let Some(pmap) = text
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
        rule.extras_mut().src_prefixes.push(IpPrefix::V4(sp));
    }
    if let Some(dp) = ace.dst_prefix {
        rule.extras_mut().dst_prefixes.push(IpPrefix::V4(dp));
    }
    if ace.protocol != IpProtocol::Any {
        rule.extras_mut().ip_protocols.push(ace.protocol);
    }
    if !ace.dst_ports.is_empty() {
        rule.extras_mut()
            .dst_ports
            .extend_from_slice(&ace.dst_ports);
    }
}

fn synthesize_ios_zone_policies(
    zone_pairs: Vec<(String, String, String, Option<String>)>,
    inspect_policies: &BTreeMap<String, Vec<IosInspectPolicyEntry>>,
    inspect_classes: &BTreeMap<String, IosInspectClass>,
    model: &mut NeutralConfig,
) {
    for (pair_name, src_zone, dst_zone, svc_policy) in zone_pairs {
        ensure_zone(model, &src_zone);
        ensure_zone(model, &dst_zone);

        if let Some(pmap_name) = svc_policy
            && let Some(entries) = inspect_policies.get(&pmap_name)
            && !entries.is_empty()
        {
            for (idx, entry) in entries.iter().enumerate() {
                let Some(action) = entry.action else {
                    continue;
                };
                let rule_name = if entries.len() == 1 {
                    pair_name.clone()
                } else {
                    format!("{pair_name}-{}", idx + 1)
                };
                let mut rule = ZonePolicyRule::new(rule_name, action)
                    .with_src_zone(&src_zone)
                    .with_dst_zone(&dst_zone)
                    .with_stateful(entry.stateful)
                    .with_log(entry.log);
                if let Some(cls) = inspect_classes.get(&entry.class_name) {
                    rule.match_all_selectors = cls.match_all;
                    rule.applications.extend(cls.protocols.iter().cloned());
                    if !cls.ipv4_acls.is_empty() {
                        rule.extras_mut()
                            .match_ipv4_acls
                            .extend(cls.ipv4_acls.iter().cloned());
                    }
                    if !cls.ipv6_acls.is_empty() {
                        rule.extras_mut()
                            .match_ipv6_acls
                            .extend(cls.ipv6_acls.iter().cloned());
                    }
                    if cls.protocols.is_empty()
                        && cls.ipv4_acls.len() == 1
                        && cls.ipv6_acls.is_empty()
                        && let Some(acl) = model.ipv4_acls().and_then(|m| m.get(&cls.ipv4_acls[0]))
                    {
                        populate_single_permit_acl_summary(&mut rule, acl);
                    }
                }
                push_zone_policy(model, rule);
            }
        } else {
            let rule = ZonePolicyRule::new(pair_name, AclAction::Permit)
                .with_src_zone(&src_zone)
                .with_dst_zone(&dst_zone)
                .with_stateful(true);
            push_zone_policy(model, rule);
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
    for (class_id, ctext) in child_texts(tree, pmap_id) {
        let Some(class_name) = ctext
            .strip_prefix("class type inspect ")
            .or_else(|| ctext.strip_prefix("class "))
            .map(|s| s.trim().to_string())
        else {
            continue;
        };

        let mut entry = IosInspectPolicyEntry {
            class_name,
            ..IosInspectPolicyEntry::default()
        };
        for (act_id, act_text) in child_texts(tree, class_id) {
            let (action, stateful, log) = match act_text {
                "inspect" => (AclAction::Permit, true, false),
                "pass" => (AclAction::Permit, false, false),
                "drop" => (AclAction::Deny, false, false),
                "drop log" => (AclAction::Deny, false, true),
                _ => continue,
            };
            entry.action = Some(action);
            entry.stateful = stateful;
            entry.log = log;
            consumed.mark(act_id);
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
    let mut em = TreeEm(tree);
    if let Some(zone) = security_zones(model).find(|z| z.interfaces.contains(iface_name)) {
        em.c(iface_id, &format!("zone-member security {}", zone.name))?;
    }
    Ok(())
}

/// Emits Cisco IOS ZBFW `zone security`, `class-map type inspect`,
/// `policy-map type inspect`, and `zone-pair security` stanzas from `model`.
///
/// # Errors
/// Returns [`RenderError`] if tree mutation fails.
pub fn emit_ios_zbfw(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    let mut em = TreeEm(tree);
    for zone in security_zones(model) {
        em.r(&format!("zone security {}", zone.name))?;
    }

    for rule in model.zone_policies() {
        let class_name = format!("{}-class", rule.name);
        let pmap_name = format!("{}-pmap", rule.name);
        let has_class_selectors = !rule.applications.is_empty()
            || !rule.match_ipv4_acls().is_empty()
            || !rule.match_ipv6_acls().is_empty();
        if has_class_selectors {
            let mode = if rule.match_all_selectors {
                "match-all"
            } else {
                "match-any"
            };
            let cmap_id = em.r(&format!("class-map type inspect {mode} {class_name}"))?;
            for acl in rule.match_ipv4_acls() {
                em.c(cmap_id, &format!("match access-group name {acl}"))?;
            }
            for acl in rule.match_ipv6_acls() {
                em.c(cmap_id, &format!("match ipv6 access-group {acl}"))?;
            }
            for app in &rule.applications {
                em.c(cmap_id, &format!("match protocol {app}"))?;
            }
        }

        let pmap_id = em.r(&format!("policy-map type inspect {pmap_name}"))?;
        let class_hdr = if has_class_selectors {
            format!("class type inspect {class_name}")
        } else {
            "class class-default".to_string()
        };
        let cls_id = em.c(pmap_id, &class_hdr)?;
        let action_line = match (rule.action, rule.stateful, rule.log) {
            (AclAction::Permit, true, _) => "inspect",
            (AclAction::Permit, false, _) => "pass",
            (AclAction::Deny, _, true) => "drop log",
            (AclAction::Deny, _, false) => "drop",
        };
        em.c(cls_id, action_line)?;

        for src in zones_or_any(&rule.src_zones) {
            for dst in zones_or_any(&rule.dst_zones) {
                let zp_id = em.r(&format!(
                    "zone-pair security {} source {src} destination {dst}",
                    rule.name
                ))?;
                em.c(zp_id, &format!("service-policy type inspect {pmap_name}"))?;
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
    /// Accumulated policy builders keyed by `(src_zone, dst_zone, policy_name)`.
    policies: OrderedMap<(String, String, String), JunosSrxPolicyBuilder>,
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
            ensure_zone(model, zone_name)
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
            let entry = state.policies.entry_mut((
                (*src_zone).to_string(),
                (*dst_zone).to_string(),
                (*policy_name).to_string(),
            ));
            match tail {
                [
                    "match",
                    dir @ ("source-address" | "destination-address"),
                    addr,
                ] => {
                    if *dir == "source-address" {
                        entry.src_addrs.push((*addr).to_string());
                    } else {
                        entry.dst_addrs.push((*addr).to_string());
                    }
                    true
                }
                ["match", "application", app] => {
                    if !app.eq_ignore_ascii_case("any") {
                        entry.applications.insert((*app).to_string());
                    }
                    true
                }
                ["then", act @ ("permit" | "deny" | "reject")] => {
                    entry.action = Some(if *act == "permit" {
                        AclAction::Permit
                    } else {
                        AclAction::Deny
                    });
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

fn resolve_junos_addrs(
    address_book: &BTreeMap<(String, String), IpPrefix>,
    zone: &str,
    addrs: &[String],
    out: &mut Vec<IpPrefix>,
) {
    for addr in addrs {
        if addr.eq_ignore_ascii_case("any") {
            continue;
        }
        if let Some(pfx) = address_book
            .get(&(zone.to_string(), addr.clone()))
            .copied()
            .or_else(|| parse_ip_prefix_token(addr))
        {
            out.push(pfx);
        }
    }
}

/// Finalizes accumulated Junos SRX policies into `model.zone_policies`.
pub fn finalize_junos_firewall(state: JunosFirewallLowerState, model: &mut NeutralConfig) {
    for ((src_zone, dst_zone, policy_name), builder) in state.policies.into_ordered_vec() {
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

        let mut src_pfx = Vec::new();
        resolve_junos_addrs(
            &state.address_book,
            &src_zone,
            &builder.src_addrs,
            &mut src_pfx,
        );
        if !src_pfx.is_empty() {
            rule.extras_mut().src_prefixes.extend(src_pfx);
        }
        let mut dst_pfx = Vec::new();
        resolve_junos_addrs(
            &state.address_book,
            &dst_zone,
            &builder.dst_addrs,
            &mut dst_pfx,
        );
        if !dst_pfx.is_empty() {
            rule.extras_mut().dst_prefixes.extend(dst_pfx);
        }

        rule.applications = builder.applications.iter().cloned().collect();
        push_zone_policy(model, rule);
    }
}

/// Emits set-style Junos SRX `set security zones ...` and `set security policies ...`
/// commands into `tree`.
///
/// # Errors
/// Returns [`RenderError`] if tree mutation fails.
pub fn emit_junos_srx_firewall(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    let mut em = TreeEm(tree);
    for zone in security_zones(model) {
        for iface in &zone.interfaces {
            em.r_new(&format!(
                "set security zones security-zone {} interfaces {iface}",
                zone.name
            ))?;
        }
    }
    for rule in model.zone_policies() {
        emit_junos_srx_policy_rule(&mut em, rule)?;
    }
    Ok(())
}

fn emit_junos_srx_policy_rule(
    em: &mut TreeEm<'_>,
    rule: &ZonePolicyRule,
) -> Result<(), RenderError> {
    let src_zones = zones_or_any(&rule.src_zones);
    let dst_zones = zones_or_any(&rule.dst_zones);

    for src in &src_zones {
        for dst in &dst_zones {
            let prefix = format!(
                "set security policies from-zone {src} to-zone {dst} policy {}",
                rule.name
            );
            emit_junos_srx_match_values(em, &prefix, "source-address", rule.src_prefixes())?;
            emit_junos_srx_match_values(em, &prefix, "destination-address", rule.dst_prefixes())?;
            let apps: Vec<&str> = rule.applications.iter().collect();
            emit_junos_srx_match_values(em, &prefix, "application", &apps)?;

            let action_kw = match rule.action {
                AclAction::Permit => "permit",
                AclAction::Deny => "deny",
            };
            em.r_new(&format!("{prefix} then {action_kw}"))?;
            if rule.log {
                em.r_new(&format!("{prefix} then log session-init"))?;
            }
        }
    }
    Ok(())
}

fn emit_junos_srx_match_values<T: std::fmt::Display>(
    em: &mut TreeEm<'_>,
    prefix: &str,
    field: &str,
    values: &[T],
) -> Result<(), RenderError> {
    if values.is_empty() {
        em.r_new(&format!("{prefix} match {field} any"))?;
    } else {
        for val in values {
            em.r_new(&format!("{prefix} match {field} {val}"))?;
        }
    }
    Ok(())
}
