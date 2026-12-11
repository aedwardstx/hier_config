//! Bidirectional Cisco IOS / IOS-XE [`PlatformCodec`] implementation.
//!
//! Covers tree canonicalization (interface name expansion, ACL port alias
//! normalization, VRF/ACL header unification), lowering to [`NeutralConfig`]
//! with [`ConsumedNodes`] tracking, and canonical Cisco IOS [`Tree`] emission.

use crate::codec::{LowerError, PlatformCodec, RenderError};
use crate::primitives::{IpPrefix, IpProtocol, Ipv4Prefix, Ipv6Prefix, PortRange, TcpFlags};
use crate::residual::ConsumedNodes;
use crate::schema::{
    AclAction, AclLine, DEFAULT_VRF, IpAccessList, Ipv6AccessList, Ipv6AclLine, NeutralConfig,
    NeutralInterface, NeutralVlan, NeutralVrf, StaticRoute, StaticRouteNextHop, StructureId,
    StructureKind, StructureRef, SwitchportMode,
};
use crate::secret::SecretValue;
use hier_config_core::{NodeId, Platform, Tree};
use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Bidirectional [`PlatformCodec`] for Cisco IOS / IOS-XE (`Platform::CiscoIos`).
#[derive(Debug, Clone, Copy, Default)]
pub struct CiscoIosCodec;

/// Shared static [`CiscoIosCodec`] instance registered for [`Platform::CiscoIos`].
pub static CISCO_IOS_CODEC: CiscoIosCodec = CiscoIosCodec;

const MIN_VLAN_ID: u16 = 1;
const MAX_VLAN_ID: u16 = 4094;
const ACL_SEQ_STEP: u32 = 10;

/// Expands abbreviated Cisco IOS interface names to canonical full names.
///
/// Covers standard IOS prefixes (`Fa`, `Gi`, `Te`, `Twe`, `Fo`, `Hu`, `Po`,
/// `Lo`, `Vl`, `Tu`, `Eth`) and normalizes casing (including `Port-channel`).
/// Names without a recognized prefix or numeric suffix are returned unchanged.
pub fn canonicalize_interface_name(raw: &str) -> String {
    let trimmed = raw.trim();
    let Some(digit_idx) = trimmed.find(|c: char| c.is_ascii_digit()) else {
        return trimmed.to_string();
    };
    let (prefix, suffix) = trimmed.split_at(digit_idx);
    let prefix_trimmed = prefix.trim_end();
    let canonical_prefix = match prefix_trimmed.to_ascii_lowercase().as_str() {
        "fa" | "fast" | "fastethernet" => "FastEthernet",
        "gi" | "gig" | "gigabitethernet" => "GigabitEthernet",
        "te" | "ten" | "tengigabitethernet" => "TenGigabitEthernet",
        "twe" | "twentyfivegige" | "twentyfivegigabitethernet" => "TwentyFiveGigE",
        "fo" | "forty" | "fortygigabitethernet" => "FortyGigabitEthernet",
        "hu" | "hundred" | "hundredgige" | "hundredgigabitethernet" => "HundredGigE",
        "po" | "port-channel" | "portchannel" => "Port-channel",
        "lo" | "loopback" => "Loopback",
        "vl" | "vlan" => "Vlan",
        "tu" | "tunnel" => "Tunnel",
        "e" | "eth" | "ethernet" => "Ethernet",
        "null" => "Null",
        _ => return trimmed.to_string(),
    };
    format!("{canonical_prefix}{suffix}")
}

/// Resolves a numeric L4 port or common Cisco IOS TCP/UDP port alias to its
/// numeric port value (`0..=65535`).
pub fn canonicalize_l4_port(token: &str) -> Option<u16> {
    let trimmed = token.trim();
    if let Ok(port) = trimmed.parse::<u16>() {
        return Some(port);
    }
    match trimmed.to_ascii_lowercase().as_str() {
        "echo" => Some(7),
        "discard" => Some(9),
        "daytime" => Some(13),
        "chargen" => Some(19),
        "ftp-data" => Some(20),
        "ftp" => Some(21),
        "ssh" => Some(22),
        "telnet" => Some(23),
        "smtp" => Some(25),
        "time" => Some(37),
        "nameserver" => Some(42),
        "whois" | "nicname" => Some(43),
        "tacacs" => Some(49),
        "domain" => Some(53),
        "bootps" => Some(67),
        "bootpc" => Some(68),
        "tftp" => Some(69),
        "gopher" => Some(70),
        "finger" => Some(79),
        "www" | "http" => Some(80),
        "pop2" => Some(109),
        "pop3" => Some(110),
        "sunrpc" => Some(111),
        "ident" => Some(113),
        "nntp" => Some(119),
        "ntp" => Some(123),
        "netbios-ns" => Some(137),
        "netbios-dgm" => Some(138),
        "netbios-ss" => Some(139),
        "imap" | "imap4" => Some(143),
        "snmp" => Some(161),
        "snmptrap" => Some(162),
        "xdmcp" => Some(177),
        "bgp" => Some(179),
        "irc" => Some(194),
        "dnsix" => Some(195),
        "mobile-ip" => Some(434),
        "https" => Some(443),
        "pim-auto-rp" => Some(496),
        "isakmp" => Some(500),
        "biff" => Some(512),
        "who" | "login" => Some(513),
        "syslog" | "cmd" => Some(514),
        "lpd" => Some(515),
        "talk" => Some(517),
        "rip" => Some(520),
        "uucp" => Some(540),
        "klogin" => Some(543),
        "kshell" => Some(544),
        "ldp" => Some(646),
        "radius" => Some(1812),
        "radius-acct" => Some(1813),
        "non500-isakmp" => Some(4500),
        _ => None,
    }
}

impl PlatformCodec for CiscoIosCodec {
    fn platform(&self) -> Platform {
        Platform::CiscoIos
    }

    fn canonicalize_tree(&self, tree: &Tree) -> Result<Tree, LowerError> {
        let mut cloned = tree.clone();
        canonicalize_numbered_acls(&mut cloned)?;

        let top_ids: Vec<NodeId> = cloned.arena[cloned.root].children.iter().collect();
        for id in top_ids {
            let text = cloned.arena[id].text.to_string();
            if let Some(rest) = text.strip_prefix("hostname ") {
                let canonical = format!("hostname {}", rest.trim());
                cloned.set_text(id, &canonical);
            } else if let Some(rest) = text.strip_prefix("interface ") {
                let canonical = format!("interface {}", canonicalize_interface_name(rest));
                cloned.set_text(id, &canonical);
                canonicalize_interface_stanza(&mut cloned, id);
            } else if let Some(rest) = text.strip_prefix("ip vrf ") {
                let name = rest.trim();
                if !name.is_empty() && !name.contains(char::is_whitespace) {
                    cloned.set_text(id, &format!("vrf definition {name}"));
                    canonicalize_vrf_stanza(&mut cloned, id)?;
                }
            } else if text.starts_with("vrf definition ") {
                canonicalize_vrf_stanza(&mut cloned, id)?;
            } else if text.starts_with("vlan ") {
                canonicalize_vlan_stanza(&mut cloned, id);
            } else if let Some(rest) = text.strip_prefix("ip access-list standard ") {
                let name = rest.trim();
                if !name.is_empty() {
                    cloned.set_text(id, &format!("ip access-list extended {name}"));
                    canonicalize_ipv4_acl_stanza(&mut cloned, id, true);
                }
            } else if text.starts_with("ip access-list extended ") {
                canonicalize_ipv4_acl_stanza(&mut cloned, id, false);
            } else if text.starts_with("ipv6 access-list ") {
                canonicalize_ipv6_acl_stanza(&mut cloned, id);
            } else if text.starts_with("ip route ") {
                if let Some(route) = parse_ipv4_static_route(&text)
                    && let Ok(canonical) = format_ipv4_static_route(&route)
                {
                    cloned.set_text(id, &canonical);
                }
            } else if text.starts_with("ipv6 route ")
                && let Some(route) = parse_ipv6_static_route(&text)
                && let Ok(canonical) = format_ipv6_static_route(&route)
            {
                cloned.set_text(id, &canonical);
            }
        }
        Ok(cloned)
    }

    fn lower(
        &self,
        canonical_tree: &Tree,
        consumed: &mut ConsumedNodes,
    ) -> Result<NeutralConfig, LowerError> {
        let mut model = NeutralConfig::new();
        let top_ids: Vec<NodeId> = canonical_tree.arena[canonical_tree.root]
            .children
            .iter()
            .collect();

        for top_id in top_ids {
            let text = canonical_tree.arena[top_id].text.as_ref();
            if let Some(host) = text.strip_prefix("hostname ") {
                let host = host.trim();
                if !host.is_empty() {
                    model.hostname = Some(host.to_string());
                    consumed.mark(top_id);
                }
            } else if text.starts_with("vrf definition ") || text.starts_with("ip vrf ") {
                lower_vrf(canonical_tree, top_id, &mut model, consumed);
            } else if text.starts_with("vlan ") {
                lower_vlan(canonical_tree, top_id, &mut model, consumed);
            } else if text.starts_with("interface ") {
                lower_interface(canonical_tree, top_id, &mut model, consumed);
            } else if text.starts_with("ip access-list ") {
                lower_ipv4_acl(canonical_tree, top_id, &mut model, consumed);
            } else if text.starts_with("ipv6 access-list ") {
                lower_ipv6_acl(canonical_tree, top_id, &mut model, consumed);
            } else if text.starts_with("ip route ") {
                if lower_ipv4_static_route(text, &mut model) {
                    consumed.mark(top_id);
                }
            } else if text.starts_with("ipv6 route ") {
                if lower_ipv6_static_route(text, &mut model) {
                    consumed.mark(top_id);
                }
            } else if lower_secret(text, &mut model) {
                consumed.mark(top_id);
            }
        }

        model.structure_references.sort_by(|a, b| {
            a.context
                .cmp(&b.context)
                .then_with(|| a.target.cmp(&b.target))
                .then_with(|| a.line_text.cmp(&b.line_text))
        });

        Ok(model)
    }

    fn emit(&self, model: &NeutralConfig) -> Result<Tree, RenderError> {
        let mut tree = Tree::for_platform(Platform::CiscoIos);

        if let Some(hostname) = &model.hostname {
            tree.add_child(tree.root, &format!("hostname {hostname}"), true, true)?;
        }

        emit_secrets(&mut tree, model)?;
        emit_vrfs(&mut tree, model)?;
        emit_vlans(&mut tree, model)?;
        emit_ipv4_acls(&mut tree, model)?;
        emit_ipv6_acls(&mut tree, model)?;
        emit_interfaces(&mut tree, model)?;
        emit_static_routes(&mut tree, model)?;

        Ok(tree)
    }
}

// ---------------------------------------------------------------------------
// Mask, VLAN, and port helpers
// ---------------------------------------------------------------------------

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

const fn wildcard_to_prefix_len(wildcard: Ipv4Addr) -> Option<u8> {
    let inverted = Ipv4Addr::from_bits(!wildcard.to_bits());
    mask_to_prefix_len(inverted)
}

fn parse_vlan_list(spec: &str) -> Option<BTreeSet<u16>> {
    let mut vlans = BTreeSet::new();
    for part in spec.split(',') {
        let part = part.trim();
        if part.is_empty() {
            return None;
        }
        if let Some((start_s, end_s)) = part.split_once('-') {
            let start = start_s.trim().parse::<u16>().ok()?;
            let end = end_s.trim().parse::<u16>().ok()?;
            if start < MIN_VLAN_ID || end > MAX_VLAN_ID || start > end {
                return None;
            }
            for id in start..=end {
                vlans.insert(id);
            }
        } else {
            let id = part.parse::<u16>().ok()?;
            if !(MIN_VLAN_ID..=MAX_VLAN_ID).contains(&id) {
                return None;
            }
            vlans.insert(id);
        }
    }
    (!vlans.is_empty()).then_some(vlans)
}

fn format_vlan_list(vlans: &BTreeSet<u16>) -> String {
    let mut out = String::new();
    let mut iter = vlans.iter().copied();
    let Some(mut range_start) = iter.next() else {
        return out;
    };
    let mut range_end = range_start;

    for vlan in iter {
        if vlan != range_end.saturating_add(1) {
            append_vlan_range(&mut out, range_start, range_end);
            range_start = vlan;
        }
        range_end = vlan;
    }
    append_vlan_range(&mut out, range_start, range_end);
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

fn parse_ipv4_interface_addr(text: &str) -> Option<(Ipv4Prefix, bool)> {
    let rest = text.strip_prefix("ip address ")?;
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    match tokens.as_slice() {
        [cidr] => Some((cidr.parse::<Ipv4Prefix>().ok()?, false)),
        [cidr, "secondary"] => Some((cidr.parse::<Ipv4Prefix>().ok()?, true)),
        [ip_s, mask_s] => {
            let ip = ip_s.parse::<Ipv4Addr>().ok()?;
            let mask = mask_s.parse::<Ipv4Addr>().ok()?;
            let len = mask_to_prefix_len(mask)?;
            Some((Ipv4Prefix::new(ip, len).ok()?, false))
        }
        [ip_s, mask_s, "secondary"] => {
            let ip = ip_s.parse::<Ipv4Addr>().ok()?;
            let mask = mask_s.parse::<Ipv4Addr>().ok()?;
            let len = mask_to_prefix_len(mask)?;
            Some((Ipv4Prefix::new(ip, len).ok()?, true))
        }
        _ => None,
    }
}

fn parse_dot1q_encap(text: &str) -> Option<u16> {
    let tokens: Vec<&str> = text.split_whitespace().collect();
    if tokens.len() == 3
        && tokens[0].eq_ignore_ascii_case("encapsulation")
        && tokens[1].eq_ignore_ascii_case("dot1q")
    {
        let vlan = tokens[2].parse::<u16>().ok()?;
        if (MIN_VLAN_ID..=MAX_VLAN_ID).contains(&vlan) {
            return Some(vlan);
        }
    }
    None
}

fn parse_channel_group(text: &str) -> Option<u32> {
    let rest = text.strip_prefix("channel-group ")?;
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    match tokens.as_slice() {
        [id_s] | [id_s, "mode", _] => id_s.parse::<u32>().ok(),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Canonicalization helpers
// ---------------------------------------------------------------------------

fn canonicalize_vrf_stanza(tree: &mut Tree, vrf_id: NodeId) -> Result<(), LowerError> {
    let child_ids: Vec<NodeId> = tree.arena[vrf_id].children.iter().collect();
    for child_id in child_ids {
        let text = tree.arena[child_id].text.to_string();
        if let Some(rt) = text.strip_prefix("route-target both ") {
            let rt = rt.trim();
            if !rt.is_empty() {
                tree.add_child(vrf_id, &format!("route-target import {rt}"), true, true)?;
                tree.add_child(vrf_id, &format!("route-target export {rt}"), true, true)?;
                tree.delete_child(child_id);
            }
        }
    }
    Ok(())
}

fn canonicalize_vlan_stanza(tree: &mut Tree, vlan_id: NodeId) {
    let child_ids: Vec<NodeId> = tree.arena[vlan_id].children.iter().collect();
    let has_shutdown = child_ids
        .iter()
        .any(|&id| tree.arena[id].text.trim() == "shutdown");
    if !has_shutdown {
        for child_id in child_ids {
            if tree.arena[child_id].text.trim() == "no shutdown" {
                tree.delete_child(child_id);
            }
        }
    }
}

fn canonicalize_interface_stanza(tree: &mut Tree, iface_id: NodeId) {
    let child_ids: Vec<NodeId> = tree.arena[iface_id].children.iter().collect();
    let has_shutdown = child_ids
        .iter()
        .any(|&id| tree.arena[id].text.trim() == "shutdown");

    let mut allowed_vlans = BTreeSet::new();
    let mut allowed_vlan_nodes: Vec<NodeId> = Vec::new();

    for child_id in child_ids {
        let text = tree.arena[child_id].text.to_string();
        if text.trim() == "no shutdown" && !has_shutdown {
            tree.delete_child(child_id);
        } else if let Some(vrf) = text.strip_prefix("ip vrf forwarding ") {
            tree.set_text(child_id, &format!("vrf forwarding {}", vrf.trim()));
        } else if let Some((prefix, secondary)) = parse_ipv4_interface_addr(&text) {
            let suffix = if secondary { " secondary" } else { "" };
            let canonical = format!("ip address {} {}{suffix}", prefix.addr(), prefix.mask());
            tree.set_text(child_id, &canonical);
        } else if let Some(rest) = text.strip_prefix("ipv6 address ") {
            let tokens: Vec<&str> = rest.split_whitespace().collect();
            if tokens.len() == 1
                && let Ok(prefix) = tokens[0].parse::<Ipv6Prefix>()
            {
                tree.set_text(child_id, &format!("ipv6 address {prefix}"));
            }
        } else if let Some(vlan) = parse_dot1q_encap(&text) {
            tree.set_text(child_id, &format!("encapsulation dot1Q {vlan}"));
        } else if let Some(group_id) = parse_channel_group(&text) {
            tree.set_text(child_id, &format!("channel-group {group_id} mode active"));
        } else if let Some(spec) = text
            .strip_prefix("switchport trunk allowed vlan add ")
            .or_else(|| text.strip_prefix("switchport trunk allowed vlan "))
            && let Some(parsed) = parse_vlan_list(spec)
        {
            allowed_vlans.extend(parsed);
            allowed_vlan_nodes.push(child_id);
        }
    }

    if let Some((&first_id, extra_ids)) = allowed_vlan_nodes.split_first() {
        let canonical = format!(
            "switchport trunk allowed vlan {}",
            format_vlan_list(&allowed_vlans)
        );
        tree.set_text(first_id, &canonical);
        for &extra_id in extra_ids {
            tree.delete_child(extra_id);
        }
    }
}

fn canonicalize_ipv4_acl_stanza(tree: &mut Tree, acl_id: NodeId, is_standard: bool) {
    let child_ids: Vec<NodeId> = tree.arena[acl_id].children.as_slice().to_vec();
    for (idx, &child_id) in child_ids.iter().enumerate() {
        let text = tree.arena[child_id].text.to_string();
        let default_seq = u32::try_from(idx + 1)
            .unwrap_or(u32::MAX / ACL_SEQ_STEP)
            .saturating_mul(ACL_SEQ_STEP);
        if let Some(line) = parse_ipv4_acl_line(&text, is_standard) {
            let canonical = format_ipv4_acl_line(&line, default_seq);
            tree.set_text(child_id, &canonical);
        }
    }
}

fn canonicalize_ipv6_acl_stanza(tree: &mut Tree, acl_id: NodeId) {
    let child_ids: Vec<NodeId> = tree.arena[acl_id].children.iter().collect();
    for child_id in child_ids {
        let text = tree.arena[child_id].text.to_string();
        if let Some(line) = parse_ipv6_acl_line(&text) {
            let canonical = format_ipv6_acl_line(&line);
            tree.set_text(child_id, &canonical);
        }
    }
}

fn canonicalize_numbered_acls(tree: &mut Tree) -> Result<(), LowerError> {
    let top_ids: Vec<NodeId> = tree.arena[tree.root].children.iter().collect();
    let mut grouped: std::collections::BTreeMap<String, Vec<(NodeId, AclLine)>> =
        std::collections::BTreeMap::new();

    for top_id in top_ids {
        let text = tree.arena[top_id].text.as_ref();
        let Some(rest) = text.strip_prefix("access-list ") else {
            continue;
        };
        let Some((num_s, body)) = rest.split_once(char::is_whitespace) else {
            continue;
        };
        let Ok(num) = num_s.parse::<u32>() else {
            continue;
        };
        let is_standard = matches!(num, 1..=99 | 1300..=1999);
        let is_extended = matches!(num, 100..=199 | 2000..=2699);
        if !is_standard && !is_extended {
            continue;
        }
        if let Some(line) = parse_ipv4_acl_line(body.trim(), is_standard) {
            grouped
                .entry(num_s.to_string())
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
            tree.add_child(acl_id, &formatted, true, true)?;
            tree.delete_child(old_id);
        }
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Lowering helpers
// ---------------------------------------------------------------------------

fn lower_vrf(tree: &Tree, vrf_id: NodeId, model: &mut NeutralConfig, consumed: &mut ConsumedNodes) {
    let text = tree.arena[vrf_id].text.as_ref();
    let name = text
        .strip_prefix("vrf definition ")
        .or_else(|| text.strip_prefix("ip vrf "))
        .map_or_default(str::trim);
    if name.is_empty() || name.contains(char::is_whitespace) {
        return;
    }

    consumed.mark(vrf_id);
    model
        .defined_structures
        .insert(StructureId::new(StructureKind::Vrf, name));

    let vrf = model
        .vrfs
        .entry(name.to_string())
        .or_insert_with(|| NeutralVrf {
            name: name.to_string(),
            ..NeutralVrf::default()
        });

    for child_id in tree.arena[vrf_id].children.iter() {
        let child = tree.arena[child_id].text.as_ref();
        if let Some(desc) = child.strip_prefix("description ") {
            vrf.description = Some(desc.trim().to_string());
            consumed.mark(child_id);
        } else if let Some(rd) = child.strip_prefix("rd ") {
            vrf.route_distinguisher = Some(rd.trim().to_string());
            consumed.mark(child_id);
        } else if let Some(rt) = child.strip_prefix("route-target import ") {
            vrf.import_route_targets.insert(rt.trim().to_string());
            consumed.mark(child_id);
        } else if let Some(rt) = child.strip_prefix("route-target export ") {
            vrf.export_route_targets.insert(rt.trim().to_string());
            consumed.mark(child_id);
        } else if let Some(rt) = child.strip_prefix("route-target both ") {
            let trimmed = rt.trim().to_string();
            vrf.import_route_targets.insert(trimmed.clone());
            vrf.export_route_targets.insert(trimmed);
            consumed.mark(child_id);
        }
    }
}

fn lower_vlan(
    tree: &Tree,
    vlan_id_node: NodeId,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let text = tree.arena[vlan_id_node].text.as_ref();
    let Some(id_str) = text.strip_prefix("vlan ").map(str::trim) else {
        return;
    };
    let Ok(id) = id_str.parse::<u16>() else {
        return;
    };
    if !(MIN_VLAN_ID..=MAX_VLAN_ID).contains(&id) {
        return;
    }

    consumed.mark(vlan_id_node);
    model
        .defined_structures
        .insert(StructureId::new(StructureKind::Vlan, id.to_string()));

    let vlan = model
        .vlans
        .entry(id)
        .or_insert_with(|| NeutralVlan::new(id));

    for child_id in tree.arena[vlan_id_node].children.iter() {
        let child = tree.arena[child_id].text.as_ref();
        if let Some(name) = child.strip_prefix("name ") {
            vlan.name = Some(name.trim().to_string());
            consumed.mark(child_id);
        } else if child.trim() == "shutdown" {
            vlan.active = false;
            consumed.mark(child_id);
        } else if child.trim() == "no shutdown" {
            vlan.active = true;
            consumed.mark(child_id);
        }
    }
}

fn lower_interface(
    tree: &Tree,
    iface_id: NodeId,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let text = tree.arena[iface_id].text.as_ref();
    let Some(raw_name) = text.strip_prefix("interface ") else {
        return;
    };
    let name = canonicalize_interface_name(raw_name);
    if name.is_empty() {
        return;
    }

    consumed.mark(iface_id);
    model
        .defined_structures
        .insert(StructureId::new(StructureKind::Interface, &name));

    let mut iface = model
        .interfaces
        .remove(&name)
        .unwrap_or_else(|| NeutralInterface::new(&name));
    let mut refs = Vec::new();

    for child_id in tree.arena[iface_id].children.iter() {
        let child = tree.arena[child_id].text.as_ref();
        if lower_interface_child(child, &mut iface, &mut refs) {
            consumed.mark(child_id);
        }
    }

    model.structure_references.extend(refs);
    model.interfaces.insert(name, iface);
}

fn lower_interface_child(
    child: &str,
    iface: &mut NeutralInterface,
    refs: &mut Vec<StructureRef>,
) -> bool {
    let trimmed = child.trim();
    if let Some(desc) = child.strip_prefix("description ") {
        iface.description = Some(desc.trim().to_string());
        return true;
    }
    if trimmed == "shutdown" {
        iface.enabled = false;
        return true;
    }
    if trimmed == "no shutdown" {
        iface.enabled = true;
        return true;
    }
    if let Some(vrf) = child
        .strip_prefix("vrf forwarding ")
        .or_else(|| child.strip_prefix("ip vrf forwarding "))
    {
        let vrf_name = vrf.trim().to_string();
        if !vrf_name.is_empty() {
            refs.push(StructureRef {
                target: StructureId::new(StructureKind::Vrf, &vrf_name),
                context: format!("interface {} vrf", iface.name),
                line_text: Some(child.to_string()),
            });
            iface.vrf = Some(vrf_name);
            return true;
        }
    }
    if let Some(mtu_s) = child.strip_prefix("mtu ")
        && let Ok(mtu) = mtu_s.trim().parse::<u32>()
    {
        iface.mtu = Some(mtu);
        return true;
    }
    if let Some((prefix, _secondary)) = parse_ipv4_interface_addr(child) {
        iface.ipv4_addresses.push(prefix);
        return true;
    }
    if let Some(rest) = child.strip_prefix("ipv6 address ") {
        let tokens: Vec<&str> = rest.split_whitespace().collect();
        if tokens.len() == 1
            && let Ok(prefix) = tokens[0].parse::<Ipv6Prefix>()
        {
            iface.ipv6_addresses.push(prefix);
            return true;
        }
    }
    lower_interface_l2_and_acl(child, trimmed, iface, refs)
}

fn lower_interface_l2_and_acl(
    child: &str,
    trimmed: &str,
    iface: &mut NeutralInterface,
    refs: &mut Vec<StructureRef>,
) -> bool {
    if let Some(vlan) = parse_dot1q_encap(child) {
        iface.native_vlan = Some(vlan);
        refs.push(StructureRef {
            target: StructureId::new(StructureKind::Vlan, vlan.to_string()),
            context: format!("interface {} encapsulation_dot1q", iface.name),
            line_text: Some(child.to_string()),
        });
        return true;
    }
    if trimmed == "switchport mode access" {
        iface.switchport_mode = Some(SwitchportMode::Access);
        return true;
    }
    if trimmed == "switchport mode trunk" {
        iface.switchport_mode = Some(SwitchportMode::Trunk);
        return true;
    }
    if trimmed == "no switchport" {
        iface.switchport_mode = Some(SwitchportMode::Routed);
        return true;
    }
    if let Some(vlan_s) = child.strip_prefix("switchport access vlan ")
        && let Ok(vlan) = vlan_s.trim().parse::<u16>()
        && (MIN_VLAN_ID..=MAX_VLAN_ID).contains(&vlan)
    {
        iface.access_vlan = Some(vlan);
        refs.push(StructureRef {
            target: StructureId::new(StructureKind::Vlan, vlan.to_string()),
            context: format!("interface {} access_vlan", iface.name),
            line_text: Some(child.to_string()),
        });
        return true;
    }
    if let Some(vlan_s) = child.strip_prefix("switchport trunk native vlan ")
        && let Ok(vlan) = vlan_s.trim().parse::<u16>()
        && (MIN_VLAN_ID..=MAX_VLAN_ID).contains(&vlan)
    {
        iface.native_vlan = Some(vlan);
        refs.push(StructureRef {
            target: StructureId::new(StructureKind::Vlan, vlan.to_string()),
            context: format!("interface {} native_vlan", iface.name),
            line_text: Some(child.to_string()),
        });
        return true;
    }
    if let Some(spec) = child
        .strip_prefix("switchport trunk allowed vlan add ")
        .or_else(|| child.strip_prefix("switchport trunk allowed vlan "))
        && let Some(vlans) = parse_vlan_list(spec)
    {
        iface.allowed_vlans.extend(vlans);
        return true;
    }
    if let Some(group_id) = parse_channel_group(child) {
        let bundle = format!("Port-channel{group_id}");
        refs.push(StructureRef {
            target: StructureId::new(StructureKind::Interface, &bundle),
            context: format!("interface {} bundle_id", iface.name),
            line_text: Some(child.to_string()),
        });
        iface.bundle_id = Some(bundle);
        return true;
    }
    lower_interface_acl(child, iface, refs)
}

fn lower_interface_acl(
    child: &str,
    iface: &mut NeutralInterface,
    refs: &mut Vec<StructureRef>,
) -> bool {
    if let Some(rest) = child.strip_prefix("ip access-group ") {
        let tokens: Vec<&str> = rest.split_whitespace().collect();
        if let [acl_name, dir] = tokens.as_slice() {
            match *dir {
                "in" => {
                    iface.ingress_ipv4_acl = Some((*acl_name).to_string());
                    refs.push(StructureRef {
                        target: StructureId::new(StructureKind::Ipv4Acl, *acl_name),
                        context: format!("interface {} ingress_ipv4_acl", iface.name),
                        line_text: Some(child.to_string()),
                    });
                    return true;
                }
                "out" => {
                    iface.egress_ipv4_acl = Some((*acl_name).to_string());
                    refs.push(StructureRef {
                        target: StructureId::new(StructureKind::Ipv4Acl, *acl_name),
                        context: format!("interface {} egress_ipv4_acl", iface.name),
                        line_text: Some(child.to_string()),
                    });
                    return true;
                }
                _ => {}
            }
        }
    }
    if let Some(rest) = child.strip_prefix("ipv6 traffic-filter ") {
        let tokens: Vec<&str> = rest.split_whitespace().collect();
        if let [acl_name, dir] = tokens.as_slice() {
            match *dir {
                "in" => {
                    iface.ingress_ipv6_acl = Some((*acl_name).to_string());
                    refs.push(StructureRef {
                        target: StructureId::new(StructureKind::Ipv6Acl, *acl_name),
                        context: format!("interface {} ingress_ipv6_acl", iface.name),
                        line_text: Some(child.to_string()),
                    });
                    return true;
                }
                "out" => {
                    iface.egress_ipv6_acl = Some((*acl_name).to_string());
                    refs.push(StructureRef {
                        target: StructureId::new(StructureKind::Ipv6Acl, *acl_name),
                        context: format!("interface {} egress_ipv6_acl", iface.name),
                        line_text: Some(child.to_string()),
                    });
                    return true;
                }
                _ => {}
            }
        }
    }
    false
}

fn lower_ipv4_acl(
    tree: &Tree,
    acl_id: NodeId,
    model: &mut NeutralConfig,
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
    model
        .defined_structures
        .insert(StructureId::new(StructureKind::Ipv4Acl, name));

    let acl = model
        .ipv4_acls
        .entry(name.to_string())
        .or_insert_with(|| IpAccessList {
            name: name.to_string(),
            lines: Vec::new(),
        });

    for child_id in tree.arena[acl_id].children.iter() {
        let child = tree.arena[child_id].text.as_ref();
        if let Some(line) = parse_ipv4_acl_line(child, is_standard) {
            acl.lines.push(line);
            consumed.mark(child_id);
        }
    }
}

fn lower_ipv6_acl(
    tree: &Tree,
    acl_id: NodeId,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let text = tree.arena[acl_id].text.as_ref();
    let Some(name) = text.strip_prefix("ipv6 access-list ").map(str::trim) else {
        return;
    };
    if name.is_empty() {
        return;
    }

    consumed.mark(acl_id);
    model
        .defined_structures
        .insert(StructureId::new(StructureKind::Ipv6Acl, name));

    let acl = model
        .ipv6_acls
        .entry(name.to_string())
        .or_insert_with(|| Ipv6AccessList {
            name: name.to_string(),
            lines: Vec::new(),
        });

    for child_id in tree.arena[acl_id].children.iter() {
        let child = tree.arena[child_id].text.as_ref();
        if let Some(line) = parse_ipv6_acl_line(child) {
            acl.lines.push(line);
            consumed.mark(child_id);
        }
    }
}

fn lower_ipv4_static_route(text: &str, model: &mut NeutralConfig) -> bool {
    let Some(route) = parse_ipv4_static_route(text) else {
        return false;
    };
    if route.vrf != DEFAULT_VRF {
        model.structure_references.push(StructureRef {
            target: StructureId::new(StructureKind::Vrf, &route.vrf),
            context: format!("static_route {}", route.prefix),
            line_text: Some(text.to_string()),
        });
    }
    model.static_routes.push(route);
    true
}

fn lower_ipv6_static_route(text: &str, model: &mut NeutralConfig) -> bool {
    let Some(route) = parse_ipv6_static_route(text) else {
        return false;
    };
    if route.vrf != DEFAULT_VRF {
        model.structure_references.push(StructureRef {
            target: StructureId::new(StructureKind::Vrf, &route.vrf),
            context: format!("static_route {}", route.prefix),
            line_text: Some(text.to_string()),
        });
    }
    model.static_routes.push(route);
    true
}

fn lower_secret(text: &str, model: &mut NeutralConfig) -> bool {
    if let Some(rest) = text.strip_prefix("enable secret ") {
        let trimmed = rest.trim();
        if !trimmed.is_empty() {
            model
                .secrets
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
                model.secrets.insert(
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
// Static route parsing & formatting
// ---------------------------------------------------------------------------

fn parse_ipv4_static_route(text: &str) -> Option<StaticRoute> {
    let rest = text.strip_prefix("ip route ")?;
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    let mut idx = 0;

    let vrf = if tokens.get(idx) == Some(&"vrf") {
        let vrf_name = *tokens.get(idx + 1)?;
        idx += 2;
        vrf_name.to_string()
    } else {
        DEFAULT_VRF.to_string()
    };

    let dest_ip = tokens.get(idx)?.parse::<Ipv4Addr>().ok()?;
    let mask = tokens.get(idx + 1)?.parse::<Ipv4Addr>().ok()?;
    let prefix_len = mask_to_prefix_len(mask)?;
    let prefix = IpPrefix::V4(Ipv4Prefix::new(dest_ip, prefix_len).ok()?.canonical());
    idx += 2;

    let target = *tokens.get(idx)?;
    idx += 1;
    let next_hop = if target.eq_ignore_ascii_case("null0") {
        StaticRouteNextHop::Discard
    } else if let Ok(nh_ip) = target.parse::<Ipv4Addr>() {
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(nh_ip),
        }
    } else {
        let iface = canonicalize_interface_name(target);
        if let Some(next_tok) = tokens.get(idx)
            && let Ok(nh_ip) = next_tok.parse::<Ipv4Addr>()
        {
            idx += 1;
            StaticRouteNextHop::InterfaceAndIp {
                interface: iface,
                address: IpAddr::V4(nh_ip),
            }
        } else {
            StaticRouteNextHop::Interface { interface: iface }
        }
    };

    let (admin_distance, tag) = parse_route_options(&tokens[idx..])?;
    Some(StaticRoute {
        vrf,
        prefix,
        next_hop,
        admin_distance,
        tag,
    })
}

fn parse_ipv6_static_route(text: &str) -> Option<StaticRoute> {
    let rest = text.strip_prefix("ipv6 route ")?;
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    let mut idx = 0;

    let vrf = if tokens.get(idx) == Some(&"vrf") {
        let vrf_name = *tokens.get(idx + 1)?;
        idx += 2;
        vrf_name.to_string()
    } else {
        DEFAULT_VRF.to_string()
    };

    let prefix = IpPrefix::V6(tokens.get(idx)?.parse::<Ipv6Prefix>().ok()?.canonical());
    idx += 1;

    let target = *tokens.get(idx)?;
    idx += 1;
    let next_hop = if target.eq_ignore_ascii_case("null0") {
        StaticRouteNextHop::Discard
    } else if let Ok(nh_ip) = target.parse::<Ipv6Addr>() {
        StaticRouteNextHop::Ip {
            address: IpAddr::V6(nh_ip),
        }
    } else {
        let iface = canonicalize_interface_name(target);
        if let Some(next_tok) = tokens.get(idx)
            && let Ok(nh_ip) = next_tok.parse::<Ipv6Addr>()
        {
            idx += 1;
            StaticRouteNextHop::InterfaceAndIp {
                interface: iface,
                address: IpAddr::V6(nh_ip),
            }
        } else {
            StaticRouteNextHop::Interface { interface: iface }
        }
    };

    let (admin_distance, tag) = parse_route_options(&tokens[idx..])?;
    Some(StaticRoute {
        vrf,
        prefix,
        next_hop,
        admin_distance,
        tag,
    })
}

fn parse_route_options(tokens: &[&str]) -> Option<(Option<u8>, Option<u32>)> {
    let mut admin_distance = None;
    let mut tag = None;
    let mut idx = 0;
    while idx < tokens.len() {
        if tokens[idx] == "tag" {
            let val = tokens.get(idx + 1)?.parse::<u32>().ok()?;
            if tag.is_some() {
                return None;
            }
            tag = Some(val);
            idx += 2;
        } else if let Ok(dist) = tokens[idx].parse::<u8>() {
            if admin_distance.is_some() {
                return None;
            }
            admin_distance = Some(dist);
            idx += 1;
        } else {
            return None;
        }
    }
    Some((admin_distance, tag))
}

fn format_ipv4_static_route(route: &StaticRoute) -> Result<String, RenderError> {
    let IpPrefix::V4(prefix) = route.prefix else {
        return Err(RenderError::UnsupportedFeature {
            platform: Platform::CiscoIos,
            feature: "ipv4_static_route_prefix".to_string(),
        });
    };
    let mut line = String::from("ip route");
    if route.vrf != DEFAULT_VRF {
        let _ = write!(line, " vrf {}", route.vrf);
    }
    let _ = write!(line, " {} {}", prefix.network(), prefix.mask());
    append_static_next_hop(&mut line, &route.next_hop)?;
    if let Some(dist) = route.admin_distance {
        let _ = write!(line, " {dist}");
    }
    if let Some(tag) = route.tag {
        let _ = write!(line, " tag {tag}");
    }
    Ok(line)
}

fn format_ipv6_static_route(route: &StaticRoute) -> Result<String, RenderError> {
    let IpPrefix::V6(prefix) = route.prefix else {
        return Err(RenderError::UnsupportedFeature {
            platform: Platform::CiscoIos,
            feature: "ipv6_static_route_prefix".to_string(),
        });
    };
    let mut line = String::from("ipv6 route");
    if route.vrf != DEFAULT_VRF {
        let _ = write!(line, " vrf {}", route.vrf);
    }
    let _ = write!(line, " {}", prefix.canonical());
    append_static_next_hop(&mut line, &route.next_hop)?;
    if let Some(dist) = route.admin_distance {
        let _ = write!(line, " {dist}");
    }
    if let Some(tag) = route.tag {
        let _ = write!(line, " tag {tag}");
    }
    Ok(line)
}

fn append_static_next_hop(line: &mut String, nh: &StaticRouteNextHop) -> Result<(), RenderError> {
    match nh {
        StaticRouteNextHop::Ip { address } => {
            let _ = write!(line, " {address}");
            Ok(())
        }
        StaticRouteNextHop::Interface { interface } => {
            let _ = write!(line, " {}", canonicalize_interface_name(interface));
            Ok(())
        }
        StaticRouteNextHop::InterfaceAndIp { interface, address } => {
            let _ = write!(
                line,
                " {} {address}",
                canonicalize_interface_name(interface)
            );
            Ok(())
        }
        StaticRouteNextHop::Discard => {
            line.push_str(" Null0");
            Ok(())
        }
        StaticRouteNextHop::NextVrf { .. } => Err(RenderError::UnsupportedFeature {
            platform: Platform::CiscoIos,
            feature: "static_route.next_vrf".to_string(),
        }),
    }
}

// ---------------------------------------------------------------------------
// ACL parsing & formatting
// ---------------------------------------------------------------------------

fn parse_action(token: &str) -> Option<AclAction> {
    match token {
        "permit" => Some(AclAction::Permit),
        "deny" => Some(AclAction::Deny),
        _ => None,
    }
}

const fn format_action(action: AclAction) -> &'static str {
    match action {
        AclAction::Permit => "permit",
        AclAction::Deny => "deny",
    }
}

enum ParsedPrefix<T> {
    Any,
    Prefix(T),
}

impl<T> ParsedPrefix<T> {
    fn into_option(self) -> Option<T> {
        match self {
            Self::Any => None,
            Self::Prefix(p) => Some(p),
        }
    }
}

struct ParsedAclTail {
    tcp_flags: Option<TcpFlags>,
    icmp_type: Option<u8>,
    icmp_code: Option<u8>,
    log: bool,
}

fn parse_ipv4_acl_prefix(
    tokens: &[&str],
    idx: &mut usize,
    allow_bare_ip: bool,
) -> Option<ParsedPrefix<Ipv4Prefix>> {
    let tok = *tokens.get(*idx)?;
    if tok == "any" {
        *idx += 1;
        return Some(ParsedPrefix::Any);
    }
    if tok == "host" {
        let ip = tokens.get(*idx + 1)?.parse::<Ipv4Addr>().ok()?;
        *idx += 2;
        return Some(ParsedPrefix::Prefix(Ipv4Prefix::new(ip, 32).ok()?));
    }
    let ip = tok.parse::<Ipv4Addr>().ok()?;
    if let Some(next_tok) = tokens.get(*idx + 1)
        && let Ok(wildcard) = next_tok.parse::<Ipv4Addr>()
    {
        let prefix_len = wildcard_to_prefix_len(wildcard)?;
        *idx += 2;
        if prefix_len == 0 {
            return Some(ParsedPrefix::Any);
        }
        return Some(ParsedPrefix::Prefix(
            Ipv4Prefix::new(ip, prefix_len).ok()?.canonical(),
        ));
    }
    if allow_bare_ip {
        *idx += 1;
        return Some(ParsedPrefix::Prefix(Ipv4Prefix::new(ip, 32).ok()?));
    }
    None
}

fn format_ipv4_acl_prefix(prefix: Option<Ipv4Prefix>) -> String {
    match prefix {
        None => "any".to_string(),
        Some(p) if p.prefix_len() == 0 => "any".to_string(),
        Some(p) if p.prefix_len() == 32 => format!("host {}", p.addr()),
        Some(p) => format!("{} {}", p.network(), p.host_mask()),
    }
}

fn parse_ipv6_acl_prefix(tokens: &[&str], idx: &mut usize) -> Option<ParsedPrefix<Ipv6Prefix>> {
    let tok = *tokens.get(*idx)?;
    if tok == "any" {
        *idx += 1;
        return Some(ParsedPrefix::Any);
    }
    if tok == "host" {
        let ip = tokens.get(*idx + 1)?.parse::<Ipv6Addr>().ok()?;
        *idx += 2;
        return Some(ParsedPrefix::Prefix(Ipv6Prefix::new(ip, 128).ok()?));
    }
    let prefix = tok.parse::<Ipv6Prefix>().ok()?;
    *idx += 1;
    if prefix.prefix_len() == 0 {
        Some(ParsedPrefix::Any)
    } else {
        Some(ParsedPrefix::Prefix(prefix.canonical()))
    }
}

fn format_ipv6_acl_prefix(prefix: Option<Ipv6Prefix>) -> String {
    match prefix {
        None => "any".to_string(),
        Some(p) if p.prefix_len() == 0 => "any".to_string(),
        Some(p) => p.canonical().to_string(),
    }
}

fn parse_port_clause(tokens: &[&str], idx: &mut usize) -> Option<Vec<PortRange>> {
    let op = *tokens.get(*idx)?;
    match op {
        "eq" => {
            let port = canonicalize_l4_port(tokens.get(*idx + 1)?)?;
            *idx += 2;
            Some(vec![PortRange::single(port)])
        }
        "gt" => {
            let port = canonicalize_l4_port(tokens.get(*idx + 1)?)?;
            if port == u16::MAX {
                return None;
            }
            *idx += 2;
            Some(vec![PortRange::new(port + 1, u16::MAX).ok()?])
        }
        "lt" => {
            let port = canonicalize_l4_port(tokens.get(*idx + 1)?)?;
            if port == 0 {
                return None;
            }
            *idx += 2;
            Some(vec![PortRange::new(0, port - 1).ok()?])
        }
        "range" => {
            let lo = canonicalize_l4_port(tokens.get(*idx + 1)?)?;
            let hi = canonicalize_l4_port(tokens.get(*idx + 2)?)?;
            *idx += 3;
            Some(vec![PortRange::new(lo, hi).ok()?])
        }
        "neq" => {
            let port = canonicalize_l4_port(tokens.get(*idx + 1)?)?;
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

fn format_port_clause(ports: &[PortRange]) -> Option<String> {
    match ports {
        [single] => {
            if single.start() == single.end() {
                Some(format!("eq {}", single.start()))
            } else {
                Some(format!("range {} {}", single.start(), single.end()))
            }
        }
        [lo, hi]
            if lo.start() == 0
                && hi.end() == u16::MAX
                && lo.end().checked_add(2) == Some(hi.start()) =>
        {
            Some(format!("neq {}", lo.end() + 1))
        }
        _ => None,
    }
}

fn parse_acl_tail(tokens: &[&str], idx: &mut usize, protocol: IpProtocol) -> Option<ParsedAclTail> {
    let mut tcp_bits: u8 = 0;
    let mut icmp_type: Option<u8> = None;
    let mut icmp_code: Option<u8> = None;
    let mut log = false;

    while *idx < tokens.len() {
        let tok = tokens[*idx];
        if tok == "log" && !log {
            log = true;
            *idx += 1;
        } else if protocol == IpProtocol::Tcp
            && let Some(bit) = tcp_flag_bit(tok)
        {
            tcp_bits |= bit;
            *idx += 1;
        } else if matches!(protocol, IpProtocol::Icmp | IpProtocol::Icmpv6)
            && icmp_type.is_none()
            && let Ok(t) = tok.parse::<u8>()
        {
            icmp_type = Some(t);
            *idx += 1;
            if let Some(code_tok) = tokens.get(*idx)
                && let Ok(c) = code_tok.parse::<u8>()
            {
                icmp_code = Some(c);
                *idx += 1;
            }
        } else {
            return None;
        }
    }

    let tcp_flags = (tcp_bits != 0).then(|| TcpFlags::require_all(tcp_bits));
    Some(ParsedAclTail {
        tcp_flags,
        icmp_type,
        icmp_code,
        log,
    })
}

fn tcp_flag_bit(token: &str) -> Option<u8> {
    match token {
        "fin" => Some(TcpFlags::FIN),
        "syn" => Some(TcpFlags::SYN),
        "rst" => Some(TcpFlags::RST),
        "psh" => Some(TcpFlags::PSH),
        "ack" => Some(TcpFlags::ACK),
        "urg" => Some(TcpFlags::URG),
        _ => None,
    }
}

fn append_acl_tail(
    out: &mut String,
    tcp_flags: Option<TcpFlags>,
    icmp_type: Option<u8>,
    icmp_code: Option<u8>,
    log: bool,
) {
    if let Some(flags) = tcp_flags {
        let required = flags.mask & flags.value;
        for (bit, name) in [
            (TcpFlags::SYN, "syn"),
            (TcpFlags::ACK, "ack"),
            (TcpFlags::FIN, "fin"),
            (TcpFlags::RST, "rst"),
            (TcpFlags::PSH, "psh"),
            (TcpFlags::URG, "urg"),
        ] {
            if (required & bit) != 0 {
                let _ = write!(out, " {name}");
            }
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

fn parse_ipv4_acl_line(text: &str, is_standard: bool) -> Option<AclLine> {
    let tokens: Vec<&str> = text.split_whitespace().collect();
    if tokens.is_empty() {
        return None;
    }
    let mut idx = 0;
    let sequence = if let Ok(seq) = tokens[0].parse::<u32>() {
        idx = 1;
        Some(seq)
    } else {
        None
    };

    let action = parse_action(tokens.get(idx)?)?;
    idx += 1;

    if is_standard {
        let src_prefix = parse_ipv4_acl_prefix(&tokens, &mut idx, true)?.into_option();
        let log = match tokens.get(idx..) {
            Some([]) => false,
            Some(["log"]) => true,
            _ => return None,
        };
        return Some(AclLine {
            name: None,
            sequence,
            action,
            protocol: IpProtocol::Any,
            src_prefix,
            dst_prefix: None,
            src_ports: Vec::new(),
            dst_ports: Vec::new(),
            tcp_flags: None,
            icmp_type: None,
            icmp_code: None,
            log,
        });
    }

    let protocol = tokens.get(idx)?.parse::<IpProtocol>().ok()?;
    idx += 1;

    let src_prefix = parse_ipv4_acl_prefix(&tokens, &mut idx, false)?.into_option();
    let src_ports = if matches!(protocol, IpProtocol::Tcp | IpProtocol::Udp) {
        parse_port_clause(&tokens, &mut idx).unwrap_or_default()
    } else {
        Vec::new()
    };

    let dst_prefix = parse_ipv4_acl_prefix(&tokens, &mut idx, false)?.into_option();
    let dst_ports = if matches!(protocol, IpProtocol::Tcp | IpProtocol::Udp) {
        parse_port_clause(&tokens, &mut idx).unwrap_or_default()
    } else {
        Vec::new()
    };

    let tail = parse_acl_tail(&tokens, &mut idx, protocol)?;

    Some(AclLine {
        name: None,
        sequence,
        action,
        protocol,
        src_prefix,
        dst_prefix,
        src_ports,
        dst_ports,
        tcp_flags: tail.tcp_flags,
        icmp_type: tail.icmp_type,
        icmp_code: tail.icmp_code,
        log: tail.log,
    })
}

fn format_ipv4_protocol(protocol: IpProtocol) -> String {
    match protocol {
        IpProtocol::Any => "ip".to_string(),
        other => other.to_string(),
    }
}

fn format_ipv4_acl_line(line: &AclLine, default_seq: u32) -> String {
    let seq = line.sequence.unwrap_or(default_seq);
    let mut out = format!(
        "{seq} {} {} {}",
        format_action(line.action),
        format_ipv4_protocol(line.protocol),
        format_ipv4_acl_prefix(line.src_prefix),
    );
    if let Some(src_p) = format_port_clause(&line.src_ports) {
        let _ = write!(out, " {src_p}");
    }
    let _ = write!(out, " {}", format_ipv4_acl_prefix(line.dst_prefix));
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

fn parse_ipv6_acl_line(text: &str) -> Option<Ipv6AclLine> {
    let tokens: Vec<&str> = text.split_whitespace().collect();
    if tokens.is_empty() {
        return None;
    }
    let mut idx = 0;
    if tokens.first() == Some(&"sequence")
        && tokens.get(1).and_then(|s| s.parse::<u32>().ok()).is_some()
    {
        idx = 2;
    }

    let action = parse_action(tokens.get(idx)?)?;
    idx += 1;

    let proto_tok = *tokens.get(idx)?;
    let protocol = match proto_tok.to_ascii_lowercase().as_str() {
        "ipv6" | "any" => IpProtocol::Any,
        "icmp" | "icmpv6" | "icmp6" => IpProtocol::Icmpv6,
        _ => proto_tok.parse::<IpProtocol>().ok()?,
    };
    idx += 1;

    let src_prefix = parse_ipv6_acl_prefix(&tokens, &mut idx)?.into_option();
    let src_ports = if matches!(protocol, IpProtocol::Tcp | IpProtocol::Udp) {
        parse_port_clause(&tokens, &mut idx).unwrap_or_default()
    } else {
        Vec::new()
    };

    let dst_prefix = parse_ipv6_acl_prefix(&tokens, &mut idx)?.into_option();
    let dst_ports = if matches!(protocol, IpProtocol::Tcp | IpProtocol::Udp) {
        parse_port_clause(&tokens, &mut idx).unwrap_or_default()
    } else {
        Vec::new()
    };

    let tail = parse_acl_tail(&tokens, &mut idx, protocol)?;

    Some(Ipv6AclLine {
        name: None,
        sequence: None,
        action,
        protocol,
        src_prefix,
        dst_prefix,
        src_ports,
        dst_ports,
        tcp_flags: tail.tcp_flags,
        icmp_type: tail.icmp_type,
        icmp_code: tail.icmp_code,
        log: tail.log,
    })
}

fn format_ipv6_protocol(protocol: IpProtocol) -> String {
    match protocol {
        IpProtocol::Any => "ipv6".to_string(),
        IpProtocol::Icmpv6 => "icmp".to_string(),
        other => other.to_string(),
    }
}

fn format_ipv6_acl_line(line: &Ipv6AclLine) -> String {
    let mut out = format!(
        "{} {} {}",
        format_action(line.action),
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

// ---------------------------------------------------------------------------
// Emission helpers
// ---------------------------------------------------------------------------

fn emit_secrets(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    for (key, value) in &model.secrets {
        if key == "enable_secret" {
            tree.add_child(
                tree.root,
                &format!("enable secret {}", value.reveal()),
                true,
                true,
            )?;
        } else if let Some(rest) = key.strip_prefix("username:")
            && let Some((user, kind)) = rest.split_once(':')
            && (kind == "secret" || kind == "password")
        {
            tree.add_child(
                tree.root,
                &format!("username {user} {kind} {}", value.reveal()),
                true,
                true,
            )?;
        }
    }
    Ok(())
}

fn emit_vrfs(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    for vrf in model.vrfs.values() {
        let vrf_id = tree.add_child(
            tree.root,
            &format!("vrf definition {}", vrf.name),
            true,
            true,
        )?;
        if let Some(desc) = &vrf.description {
            tree.add_child(vrf_id, &format!("description {desc}"), true, true)?;
        }
        if let Some(rd) = &vrf.route_distinguisher {
            tree.add_child(vrf_id, &format!("rd {rd}"), true, true)?;
        }
        for rt in &vrf.import_route_targets {
            tree.add_child(vrf_id, &format!("route-target import {rt}"), true, true)?;
        }
        for rt in &vrf.export_route_targets {
            tree.add_child(vrf_id, &format!("route-target export {rt}"), true, true)?;
        }
    }
    Ok(())
}

fn emit_vlans(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    for vlan in model.vlans.values() {
        let vlan_id = tree.add_child(tree.root, &format!("vlan {}", vlan.id), true, true)?;
        if let Some(name) = &vlan.name {
            tree.add_child(vlan_id, &format!("name {name}"), true, true)?;
        }
        if !vlan.active {
            tree.add_child(vlan_id, "shutdown", true, true)?;
        }
    }
    Ok(())
}

fn emit_ipv4_acls(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    for acl in model.ipv4_acls.values() {
        let acl_id = tree.add_child(
            tree.root,
            &format!("ip access-list extended {}", acl.name),
            true,
            true,
        )?;
        for (idx, line) in acl.lines.iter().enumerate() {
            let default_seq = u32::try_from(idx + 1)
                .unwrap_or(u32::MAX / ACL_SEQ_STEP)
                .saturating_mul(ACL_SEQ_STEP);
            let rendered = format_ipv4_acl_line(line, default_seq);
            tree.add_child(acl_id, &rendered, true, true)?;
        }
    }
    Ok(())
}

fn emit_ipv6_acls(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    for acl in model.ipv6_acls.values() {
        let acl_id = tree.add_child(
            tree.root,
            &format!("ipv6 access-list {}", acl.name),
            true,
            true,
        )?;
        for line in &acl.lines {
            let rendered = format_ipv6_acl_line(line);
            tree.add_child(acl_id, &rendered, true, true)?;
        }
    }
    Ok(())
}

fn emit_interfaces(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    for iface in model.interfaces.values() {
        let canonical_name = canonicalize_interface_name(&iface.name);
        let iface_id = tree.add_child(
            tree.root,
            &format!("interface {canonical_name}"),
            true,
            true,
        )?;

        if let Some(desc) = &iface.description {
            tree.add_child(iface_id, &format!("description {desc}"), true, true)?;
        }
        if let Some(mtu) = iface.mtu {
            tree.add_child(iface_id, &format!("mtu {mtu}"), true, true)?;
        }

        let is_subinterface = canonical_name.contains('.');
        if is_subinterface && let Some(vlan) = iface.native_vlan {
            tree.add_child(iface_id, &format!("encapsulation dot1Q {vlan}"), true, true)?;
        }

        if let Some(vrf) = &iface.vrf {
            tree.add_child(iface_id, &format!("vrf forwarding {vrf}"), true, true)?;
        }

        for (idx, prefix) in iface.ipv4_addresses.iter().enumerate() {
            let suffix = if idx == 0 { "" } else { " secondary" };
            let line = format!("ip address {} {}{suffix}", prefix.addr(), prefix.mask());
            tree.add_child(iface_id, &line, true, true)?;
        }

        for prefix in &iface.ipv6_addresses {
            tree.add_child(iface_id, &format!("ipv6 address {prefix}"), true, true)?;
        }

        emit_interface_l2_and_acl(tree, iface_id, iface, is_subinterface)?;

        if !iface.enabled {
            tree.add_child(iface_id, "shutdown", true, true)?;
        }
    }
    Ok(())
}

fn emit_interface_l2_and_acl(
    tree: &mut Tree,
    iface_id: NodeId,
    iface: &NeutralInterface,
    is_subinterface: bool,
) -> Result<(), RenderError> {
    match iface.switchport_mode {
        Some(SwitchportMode::Access) => {
            tree.add_child(iface_id, "switchport mode access", true, true)?;
        }
        Some(SwitchportMode::Trunk) => {
            tree.add_child(iface_id, "switchport mode trunk", true, true)?;
        }
        Some(SwitchportMode::Routed) => {
            tree.add_child(iface_id, "no switchport", true, true)?;
        }
        None => {}
    }
    if let Some(vlan) = iface.access_vlan {
        tree.add_child(
            iface_id,
            &format!("switchport access vlan {vlan}"),
            true,
            true,
        )?;
    }
    if !is_subinterface && let Some(vlan) = iface.native_vlan {
        tree.add_child(
            iface_id,
            &format!("switchport trunk native vlan {vlan}"),
            true,
            true,
        )?;
    }
    if !iface.allowed_vlans.is_empty() {
        tree.add_child(
            iface_id,
            &format!(
                "switchport trunk allowed vlan {}",
                format_vlan_list(&iface.allowed_vlans)
            ),
            true,
            true,
        )?;
    }
    if let Some(bundle) = &iface.bundle_id {
        let group_id = extract_bundle_number(bundle);
        tree.add_child(
            iface_id,
            &format!("channel-group {group_id} mode active"),
            true,
            true,
        )?;
    }
    if let Some(acl) = &iface.ingress_ipv4_acl {
        tree.add_child(iface_id, &format!("ip access-group {acl} in"), true, true)?;
    }
    if let Some(acl) = &iface.egress_ipv4_acl {
        tree.add_child(iface_id, &format!("ip access-group {acl} out"), true, true)?;
    }
    if let Some(acl) = &iface.ingress_ipv6_acl {
        tree.add_child(
            iface_id,
            &format!("ipv6 traffic-filter {acl} in"),
            true,
            true,
        )?;
    }
    if let Some(acl) = &iface.egress_ipv6_acl {
        tree.add_child(
            iface_id,
            &format!("ipv6 traffic-filter {acl} out"),
            true,
            true,
        )?;
    }
    Ok(())
}

fn extract_bundle_number(bundle: &str) -> &str {
    bundle
        .find(|c: char| c.is_ascii_digit())
        .map_or(bundle, |idx| &bundle[idx..])
}

fn emit_static_routes(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    for route in &model.static_routes {
        let line = match route.prefix {
            IpPrefix::V4(_) => format_ipv4_static_route(route)?,
            IpPrefix::V6(_) => format_ipv6_static_route(route)?,
        };
        tree.add_child(tree.root, &line, true, true)?;
    }
    Ok(())
}
