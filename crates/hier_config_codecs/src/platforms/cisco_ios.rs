//! Bidirectional Cisco IOS / IOS-XE [`PlatformCodec`] implementation.
//!
//! Covers tree canonicalization (interface name expansion, ACL port alias
//! normalization, VRF/ACL header unification), lowering to [`NeutralConfig`]
//! with [`ConsumedNodes`] tracking, and canonical Cisco IOS [`Tree`] emission.

use super::ios_family::{
    self, IosDialect, format_vlan_ranges as format_vlan_list, mask_to_prefix_len, parse_vlan_list,
    wildcard_to_prefix_len,
};
use crate::evpn_topo_codecs::{
    emit_fhrp_lines, emit_tunnel_lines, emit_vlan_rewrite_line, lower_fhrp_line, lower_tunnel_line,
    lower_vlan_rewrite_line,
};
use crate::nac_codecs::{
    emit_ios_nac_global, emit_ios_nac_interface_lines, lower_ios_nac_global_line,
    lower_ios_nac_interface_line,
};
use crate::policy_fwd::{
    emit_policy_fwd, lower_interface_pbr_leaf, lower_policy_fwd_top_node,
    parse_acl_network_object_group, parse_acl_service_object_group, synthesize_pbr_policies,
};
use crate::stp_codecs::{
    emit_stp_global, emit_stp_interface_lines, lower_stp_global_line, lower_stp_interface_line,
};
use hier_config_core::{NodeId, Platform, Tree};
use hier_config_ir::codec::{LowerError, PlatformCodec, RenderError};
use hier_config_ir::eigrp_rip::{EigrpRedistributeEntry, EigrpSeedMetric};
use hier_config_ir::firewall::CbacInspectGroup;
use hier_config_ir::isis::{
    IsisAddressFamily, IsisL2ToL1LeakPolicy, IsisLevel, IsisMetricStyle, IsisNetAddress,
    IsisProcess, IsisRedistributeProtocol, IsisRedistributeRule, IsisSummaryAddress,
};
use hier_config_ir::primitives::{
    IpPrefix, IpProtocol, Ipv4Prefix, Ipv6Prefix, PortRange, TcpFlags,
};
use hier_config_ir::residual::ConsumedNodes;
use hier_config_ir::routing::{
    BgpNeighbor, BgpPeerGroup, BgpProcess, OspfProcess, parse_ospf_area,
};
use hier_config_ir::schema::{
    AclAction, AclLine, DEFAULT_VRF, IpAccessList, Ipv6AccessList, Ipv6AclLine, NeutralConfig,
    NeutralInterface, NeutralVlan, NeutralVrf, RoutePolicy, RoutePolicyAction,
    RoutePolicyStatement, StaticRoute, StaticRouteNextHop, StructureId, StructureKind,
    StructureRef, SwitchportMode,
};
use hier_config_ir::secret::SecretValue;
use hier_config_ir::stp::{StpConfig, StpMode};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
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

fn canonicalize_interface_name_cow(raw: &str) -> Cow<'_, str> {
    let trimmed = raw.trim();
    let Some(digit_idx) = trimmed.find(|c: char| c.is_ascii_digit()) else {
        return Cow::Borrowed(trimmed);
    };
    let (prefix, suffix) = trimmed.split_at(digit_idx);
    let prefix_trimmed = prefix.trim_end();
    let canonical_prefix = if prefix_trimmed.eq_ignore_ascii_case("fa")
        || prefix_trimmed.eq_ignore_ascii_case("fast")
        || prefix_trimmed.eq_ignore_ascii_case("fastethernet")
    {
        "FastEthernet"
    } else if prefix_trimmed.eq_ignore_ascii_case("gi")
        || prefix_trimmed.eq_ignore_ascii_case("gig")
        || prefix_trimmed.eq_ignore_ascii_case("gigabitethernet")
    {
        "GigabitEthernet"
    } else if prefix_trimmed.eq_ignore_ascii_case("te")
        || prefix_trimmed.eq_ignore_ascii_case("ten")
        || prefix_trimmed.eq_ignore_ascii_case("tengigabitethernet")
    {
        "TenGigabitEthernet"
    } else if prefix_trimmed.eq_ignore_ascii_case("twe")
        || prefix_trimmed.eq_ignore_ascii_case("twentyfivegige")
        || prefix_trimmed.eq_ignore_ascii_case("twentyfivegigabitethernet")
    {
        "TwentyFiveGigE"
    } else if prefix_trimmed.eq_ignore_ascii_case("fo")
        || prefix_trimmed.eq_ignore_ascii_case("forty")
        || prefix_trimmed.eq_ignore_ascii_case("fortygigabitethernet")
    {
        "FortyGigabitEthernet"
    } else if prefix_trimmed.eq_ignore_ascii_case("hu")
        || prefix_trimmed.eq_ignore_ascii_case("hundred")
        || prefix_trimmed.eq_ignore_ascii_case("hundredgige")
        || prefix_trimmed.eq_ignore_ascii_case("hundredgigabitethernet")
    {
        "HundredGigE"
    } else if prefix_trimmed.eq_ignore_ascii_case("po")
        || prefix_trimmed.eq_ignore_ascii_case("port-channel")
        || prefix_trimmed.eq_ignore_ascii_case("portchannel")
    {
        "Port-channel"
    } else if prefix_trimmed.eq_ignore_ascii_case("lo")
        || prefix_trimmed.eq_ignore_ascii_case("loopback")
    {
        "Loopback"
    } else if prefix_trimmed.eq_ignore_ascii_case("vl")
        || prefix_trimmed.eq_ignore_ascii_case("vlan")
    {
        "Vlan"
    } else if prefix_trimmed.eq_ignore_ascii_case("tu")
        || prefix_trimmed.eq_ignore_ascii_case("tunnel")
    {
        "Tunnel"
    } else if prefix_trimmed.eq_ignore_ascii_case("e")
        || prefix_trimmed.eq_ignore_ascii_case("eth")
        || prefix_trimmed.eq_ignore_ascii_case("ethernet")
    {
        "Ethernet"
    } else if prefix_trimmed.eq_ignore_ascii_case("appgi")
        || prefix_trimmed.eq_ignore_ascii_case("appgigabitethernet")
    {
        "AppGigabitEthernet"
    } else if prefix_trimmed.eq_ignore_ascii_case("null") {
        "Null"
    } else {
        return Cow::Borrowed(trimmed);
    };
    if prefix == canonical_prefix {
        Cow::Borrowed(trimmed)
    } else {
        Cow::Owned(format!("{canonical_prefix}{suffix}"))
    }
}

/// Expands abbreviated Cisco IOS interface names to canonical full names.
///
/// Covers standard IOS prefixes (`Fa`, `Gi`, `Te`, `Twe`, `Fo`, `Hu`, `Po`,
/// `Lo`, `Vl`, `Tu`, `Eth`) and normalizes casing (including `Port-channel`).
/// Names without a recognized prefix or numeric suffix are returned unchanged.
pub fn canonicalize_interface_name(raw: &str) -> String {
    canonicalize_interface_name_cow(raw).into_owned()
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

    crate::impl_management_and_vendor_ext_hooks!();

    fn canonicalize_tree(&self, tree: &Tree) -> Result<Tree, LowerError> {
        self.canonicalize_owned_tree(tree.clone())
    }

    fn canonicalize_owned_tree(&self, mut tree: Tree) -> Result<Tree, LowerError> {
        let has_numbered_acl = tree.arena[tree.root]
            .children
            .iter()
            .any(|id| tree.arena[id].text.starts_with("access-list "));
        if has_numbered_acl {
            canonicalize_numbered_acls(&mut tree)?;
        }

        let top_ids: Vec<NodeId> = tree.arena[tree.root].children.iter().collect();
        for id in top_ids {
            canonicalize_top_node(&mut tree, id)?;
        }
        Ok(tree)
    }

    fn lower(
        &self,
        canonical_tree: &Tree,
        vendor_ext: &mut Option<Box<hier_config_ir::VendorExtension>>,
        consumed: &mut ConsumedNodes,
    ) -> Result<NeutralConfig, LowerError> {
        let mut model = NeutralConfig::new();
        let mut pending_ospf_costs: Vec<(String, u32, NodeId)> = Vec::new();
        let mut pending_ospf_areas: Vec<(String, String, u32, NodeId)> = Vec::new();
        let iface_templates = collect_ios_interface_templates(canonical_tree);
        let mut applied_templates: BTreeSet<String> = BTreeSet::new();
        let mut saw_primary_config = false;

        for top_id in canonical_tree.arena[canonical_tree.root].children.iter() {
            let text = canonical_tree.arena[top_id].text.trim();
            if is_ios_sso_standby_separator(text, saw_primary_config) {
                break;
            }
            if text.starts_with("hostname ")
                || text.starts_with("interface ")
                || text.starts_with("vrf definition ")
                || text.starts_with("router ")
            {
                saw_primary_config = true;
            }
            lower_top_node(
                canonical_tree,
                top_id,
                &iface_templates,
                &mut applied_templates,
                &mut model,
                vendor_ext,
                consumed,
                &mut pending_ospf_costs,
                &mut pending_ospf_areas,
            );
        }
        consume_applied_ios_templates(
            canonical_tree,
            &iface_templates,
            &applied_templates,
            consumed,
        );

        ios_family::attach_pending_iface_ospf(
            &mut model,
            consumed,
            pending_ospf_costs,
            pending_ospf_areas
                .into_iter()
                .map(|(i, p, a, n)| (i, Some(p), a, n))
                .collect(),
        );
        crate::ospf_vrf_codecs::lower_ios_eos_ospf_interface_network_types(
            canonical_tree,
            &mut model,
            consumed,
            canonicalize_interface_name,
        );
        crate::ospf_vrf_codecs::lower_ios_eos_bfd_templates_and_interfaces(
            canonical_tree,
            &mut model,
            consumed,
            canonicalize_interface_name,
        );
        crate::eigrp_rip_codecs::lower_eigrp_rip_and_interface_metrics(
            canonical_tree,
            &mut model,
            consumed,
            canonicalize_interface_name,
        );
        lower_ios_eigrp_extras(canonical_tree, &mut model, consumed);
        crate::ipv6_routing_codecs::lower_ospfv3_processes_and_interfaces(
            canonical_tree,
            &mut model,
            consumed,
            canonicalize_interface_name,
        );
        synthesize_pbr_policies(canonical_tree, &mut model, consumed);
        crate::firewall_codecs::lower_ios_zbfw(canonical_tree, &mut model, consumed);
        lower_ios_cbac_inspection(canonical_tree, &mut model, vendor_ext, consumed);
        lower_ios_crypto_keyring_and_isakmp(canonical_tree, &mut model);
        lower_ios_qos_class_maps(canonical_tree, &mut model, consumed);

        model.structure_references_mut().sort_by(|a, b| {
            a.context
                .cmp(&b.context)
                .then_with(|| a.target.cmp(&b.target))
                .then_with(|| a.line_text.cmp(&b.line_text))
        });

        Ok(model)
    }

    fn emit(
        &self,
        model: &NeutralConfig,
        vendor_ext: Option<&hier_config_ir::VendorExtension>,
    ) -> Result<Tree, RenderError> {
        let mut tree =
            Tree::new((*hier_config_core::Driver::cached_for_platform(Platform::CiscoIos)).clone());

        if let Some(hostname) = &model.system.hostname {
            tree.add_child(tree.root, &format!("hostname {hostname}"), true, true)?;
        }

        emit_secrets(&mut tree, model)?;
        ios_family::emit_vrfs(&mut tree, model, IosDialect::CiscoIos)?;
        ios_family::emit_vlans(&mut tree, model, IosDialect::CiscoIos)?;
        emit_stp_global(&mut tree, model, false)?;
        if model.stp().is_some_and(|s| s.mode != StpMode::Disabled) {
            tree.add_child(tree.root, "spanning-tree extend system-id", true, true)?;
        }
        emit_ios_nac_global(&mut tree, model)?;
        emit_ipv4_acls(&mut tree, model)?;
        emit_ipv6_acls(&mut tree, model)?;
        ios_family::emit_prefix_lists(&mut tree, &model.policy.prefix_lists, IosDialect::CiscoIos)?;
        ios_family::emit_community_lists(
            &mut tree,
            &model.policy.community_lists,
            IosDialect::CiscoIos,
        )?;
        ios_family::emit_as_path_lists(&mut tree, &model.policy.as_path_lists, true)?;
        ios_family::emit_route_policies(
            &mut tree,
            &model.policy.route_policies,
            &model.policy.community_lists,
            IosDialect::CiscoIos,
            None,
        )?;
        crate::ospf_vrf_codecs::emit_ios_eos_bfd_templates(&mut tree, model, true)?;
        emit_interfaces(&mut tree, model, vendor_ext)?;
        ios_family::emit_ospf_processes(&mut tree, model, IosDialect::CiscoIos)?;
        crate::ipv6_routing_codecs::emit_ios_eos_ospfv3_processes(&mut tree, model, true)?;
        emit_isis_processes(&mut tree, model)?;
        crate::eigrp_rip_codecs::emit_eigrp_and_rip_processes(&mut tree, model, true)?;
        emit_ios_eigrp_extras(&mut tree, model)?;
        emit_bgp_processes(&mut tree, model)?;
        ios_family::emit_track_objects(
            &mut tree,
            &model.routing.track_objects,
            IosDialect::CiscoIos,
        )?;
        emit_static_routes(&mut tree, model)?;
        emit_policy_fwd(&mut tree, model)?;
        emit_ios_cbac_groups(&mut tree, vendor_ext)?;
        ios_family::emit_qos_class_maps(&mut tree, model, IosDialect::CiscoIos)?;
        crate::firewall_codecs::emit_ios_zbfw(&mut tree, model)?;
        crate::emit_platform_management_and_ext(self.platform(), model, vendor_ext, &mut tree)?;

        Ok(tree)
    }
}

// ---------------------------------------------------------------------------
// Mask, VLAN, and port helpers
// ---------------------------------------------------------------------------

fn parse_ipv4_interface_addr(text: &str) -> Option<(Ipv4Prefix, bool)> {
    let rest = text.strip_prefix("ip address ")?;
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    match tokens.as_slice() {
        [cidr] => Some((cidr.parse::<Ipv4Prefix>().ok()?, false)),
        [cidr, "secondary"] => Some((cidr.parse::<Ipv4Prefix>().ok()?, true)),
        [ip_s, mask_s] => {
            let ip = ip_s.parse::<Ipv4Addr>().ok()?;
            let len = if let Some(len_s) = mask_s.strip_prefix('/') {
                len_s.parse::<u8>().ok()?
            } else {
                let mask = mask_s.parse::<Ipv4Addr>().ok()?;
                mask_to_prefix_len(mask)?
            };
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

fn is_vrf_address_family_header(text: &str) -> bool {
    matches!(
        text.trim(),
        "address-family ipv4"
            | "address-family ipv4 unicast"
            | "address-family ipv6"
            | "address-family ipv6 unicast"
    )
}

fn canonicalize_vrf_stanza(tree: &mut Tree, vrf_id: NodeId) -> Result<(), LowerError> {
    let child_ids: Vec<NodeId> = tree.arena[vrf_id].children.iter().collect();
    for child_id in child_ids {
        let text = tree.arena[child_id].text.to_string();
        if let Some(rt) = text.strip_prefix("route-target both ") {
            let rt = rt.trim();
            if !rt.is_empty() {
                ios_family::add_line_t(tree, vrf_id, &format!("route-target import {rt}"))?;
                ios_family::add_line_t(tree, vrf_id, &format!("route-target export {rt}"))?;
                tree.delete_child(child_id);
            }
        } else if is_vrf_address_family_header(&text) {
            let gc_ids: Vec<NodeId> = tree.arena[child_id].children.iter().collect();
            for gc_id in gc_ids {
                let gc_text = tree.arena[gc_id].text.to_string();
                if let Some(rt) = gc_text.strip_prefix("route-target both ") {
                    let rt = rt.trim();
                    if !rt.is_empty() {
                        ios_family::add_line_t(
                            tree,
                            child_id,
                            &format!("route-target import {rt}"),
                        )?;
                        ios_family::add_line_t(
                            tree,
                            child_id,
                            &format!("route-target export {rt}"),
                        )?;
                        tree.delete_child(gc_id);
                    }
                }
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

#[allow(clippy::cognitive_complexity)]
fn canonicalize_interface_stanza(tree: &mut Tree, iface_id: NodeId) {
    let child_ids: Vec<NodeId> = tree.arena[iface_id].children.iter().collect();
    let has_shutdown = child_ids
        .iter()
        .any(|&id| tree.arena[id].text.trim() == "shutdown");

    let mut allowed_vlans = BTreeSet::new();
    let mut allowed_vlan_nodes: Vec<NodeId> = Vec::new();

    for child_id in child_ids {
        let text = tree.arena[child_id].text.as_ref();
        if text.trim() == "no shutdown" && !has_shutdown {
            tree.delete_child(child_id);
        } else if let Some(vrf) = text
            .strip_prefix("ip vrf forwarding ")
            .or_else(|| text.strip_prefix("vrf "))
            .filter(|v| !v.starts_with("forwarding ") && !v.trim().contains(char::is_whitespace))
        {
            let canonical = format!("vrf forwarding {}", vrf.trim());
            if tree.arena[child_id].text.as_ref() != canonical {
                tree.set_text(child_id, &canonical);
            }
        } else if let Some((prefix, secondary)) = parse_ipv4_interface_addr(text) {
            let suffix = if secondary { " secondary" } else { "" };
            let canonical = format!("ip address {} {}{suffix}", prefix.addr(), prefix.mask());
            if tree.arena[child_id].text.as_ref() != canonical {
                tree.set_text(child_id, &canonical);
            }
        } else if let Some(rest) = text.strip_prefix("ipv6 address ") {
            let mut iter = rest.split_whitespace();
            if let (Some(tok), None) = (iter.next(), iter.next())
                && let Ok(prefix) = tok.parse::<Ipv6Prefix>()
            {
                let canonical = format!("ipv6 address {prefix}");
                if tree.arena[child_id].text.as_ref() != canonical {
                    tree.set_text(child_id, &canonical);
                }
            }
        } else if let Some(vlan) = parse_dot1q_encap(text) {
            let canonical = format!("encapsulation dot1Q {vlan}");
            if tree.arena[child_id].text.as_ref() != canonical {
                tree.set_text(child_id, &canonical);
            }
        } else if let Some(group_id) = parse_channel_group(text) {
            let canonical = format!("channel-group {group_id} mode active");
            if tree.arena[child_id].text.as_ref() != canonical {
                tree.set_text(child_id, &canonical);
            }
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
        if tree.arena[first_id].text.as_ref() != canonical {
            tree.set_text(first_id, &canonical);
        }
        for &extra_id in extra_ids {
            tree.delete_child(extra_id);
        }
    }
}

fn canonicalize_ipv4_acl_stanza(tree: &mut Tree, acl_id: NodeId, is_standard: bool) {
    let child_ids: Vec<NodeId> = tree.arena[acl_id].children.as_slice().to_vec();
    for (idx, &child_id) in child_ids.iter().enumerate() {
        let default_seq = u32::try_from(idx + 1)
            .unwrap_or(u32::MAX / ACL_SEQ_STEP)
            .saturating_mul(ACL_SEQ_STEP);
        let updated = {
            let text = tree.arena[child_id].text.as_ref();
            parse_ipv4_acl_line(text, is_standard).and_then(|line| {
                let canonical = format_ipv4_acl_line(&line, default_seq);
                (canonical != text).then_some(canonical)
            })
        };
        if let Some(canonical) = updated {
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
        .defined_structures_mut()
        .insert(StructureId::new(StructureKind::Vrf, name));

    let vrf = model
        .vrfs
        .entry(name.to_string())
        .or_insert_with(|| NeutralVrf {
            name: name.to_string(),
            ..NeutralVrf::default()
        });

    let mut all_af_refs = Vec::new();
    for child_id in tree.arena[vrf_id].children.iter() {
        let child = tree.arena[child_id].text.as_ref();
        if let Some(desc) = child.strip_prefix("description ") {
            vrf.description = Some(desc.trim().to_string());
            consumed.mark(child_id);
        } else if let Some(rd) = child.strip_prefix("rd ") {
            vrf.route_distinguisher = Some(rd.trim().to_string());
            consumed.mark(child_id);
        } else if let Some(rt) = child.strip_prefix("route-target import ") {
            if let Some(clean_rt) = parse_ios_route_target_value(rt) {
                vrf.import_route_targets.insert(clean_rt);
                consumed.mark(child_id);
            }
        } else if let Some(rt) = child.strip_prefix("route-target export ") {
            if let Some(clean_rt) = parse_ios_route_target_value(rt) {
                vrf.export_route_targets.insert(clean_rt);
                consumed.mark(child_id);
            }
        } else if let Some(rt) = child.strip_prefix("route-target both ") {
            if let Some(clean_rt) = parse_ios_route_target_value(rt) {
                vrf.import_route_targets.insert(clean_rt.clone());
                vrf.export_route_targets.insert(clean_rt);
                consumed.mark(child_id);
            }
        } else if child.trim() == "exit-address-family" && tree.arena[child_id].is_leaf() {
            consumed.mark(child_id);
        } else if is_vrf_address_family_header(child) {
            let mut af_refs = Vec::new();
            lower_vrf_address_family(tree, child_id, name, vrf, &mut af_refs, consumed);
            all_af_refs.extend(af_refs);
        }
    }
    model.structure_references_mut().extend(all_af_refs);
    crate::ospf_vrf_codecs::lower_ios_vrf_leak_children(tree, vrf_id, name, model, consumed);
}

fn lower_vrf_address_family(
    tree: &Tree,
    af_id: NodeId,
    vrf_name: &str,
    vrf: &mut NeutralVrf,
    refs: &mut Vec<StructureRef>,
    consumed: &mut ConsumedNodes,
) {
    let af_header = tree.arena[af_id].text.trim();
    let canonical_af = if af_header.starts_with("address-family ipv6") {
        "address-family ipv6"
    } else {
        "address-family ipv4"
    };
    if tree.arena[af_id].is_leaf() {
        consumed.mark(af_id);
        ios_family::push_ref(
            refs,
            StructureKind::Vrf,
            vrf_name,
            format!("vrf {vrf_name} {canonical_af}"),
            canonical_af,
        );
        return;
    }
    let mut any_consumed = false;
    let mut had_route_target = false;
    for gc_id in tree.arena[af_id].children.iter() {
        let gc = tree.arena[gc_id].text.trim();
        if let Some(rt) = gc.strip_prefix("route-target import ") {
            if let Some(clean_rt) = parse_ios_route_target_value(rt) {
                vrf.import_route_targets.insert(clean_rt);
                consumed.mark(gc_id);
                any_consumed = true;
                had_route_target = true;
            }
        } else if let Some(rt) = gc.strip_prefix("route-target export ") {
            if let Some(clean_rt) = parse_ios_route_target_value(rt) {
                vrf.export_route_targets.insert(clean_rt);
                consumed.mark(gc_id);
                any_consumed = true;
                had_route_target = true;
            }
        } else if let Some(rt) = gc.strip_prefix("route-target both ") {
            if let Some(clean_rt) = parse_ios_route_target_value(rt) {
                vrf.import_route_targets.insert(clean_rt.clone());
                vrf.export_route_targets.insert(clean_rt);
                consumed.mark(gc_id);
                any_consumed = true;
                had_route_target = true;
            }
        } else if gc == "exit-address-family" {
            consumed.mark(gc_id);
            any_consumed = true;
        }
    }
    if any_consumed {
        consumed.mark(af_id);
        if !had_route_target {
            ios_family::push_ref(
                refs,
                StructureKind::Vrf,
                vrf_name,
                format!("vrf {vrf_name} {canonical_af}"),
                canonical_af,
            );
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
        .defined_structures_mut()
        .insert(StructureId::new(StructureKind::Vlan, id.to_string()));

    let vlan = model
        .switching_mut()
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

#[allow(clippy::too_many_arguments)]
fn lower_interface(
    tree: &Tree,
    iface_id: NodeId,
    iface_templates: &BTreeMap<String, (NodeId, Vec<String>)>,
    applied_templates: &mut BTreeSet<String>,
    model: &mut NeutralConfig,
    vendor_ext: &mut Option<Box<hier_config_ir::VendorExtension>>,
    consumed: &mut ConsumedNodes,
    pending_ospf_costs: &mut Vec<(String, u32, NodeId)>,
    pending_ospf_areas: &mut Vec<(String, String, u32, NodeId)>,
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
        .defined_structures_mut()
        .insert(StructureId::new(StructureKind::Interface, &name));

    let mut iface = model
        .interfaces
        .remove(&name)
        .unwrap_or_else(|| NeutralInterface::new(&name));
    let mut refs = Vec::new();

    let mut cbac_in: Option<String> = None;
    let mut cbac_out: Option<String> = None;

    // First apply any inherited IOS-XE `source template <name>` lines (#5858)
    // so explicit interface-local commands below override template defaults.
    let mut tpl_refs = Vec::new();
    for child_id in tree.arena[iface_id].children.iter() {
        let child = tree.arena[child_id].text.trim();
        if let Some(tpl_name) = child.strip_prefix("source template ").map(str::trim)
            && let Some((_, tpl_lines)) = iface_templates.get(tpl_name)
        {
            applied_templates.insert(tpl_name.to_string());
            for tpl_line in tpl_lines {
                let _ = lower_interface_child(
                    tpl_line,
                    &mut iface,
                    &mut tpl_refs,
                    &mut cbac_in,
                    &mut cbac_out,
                );
            }
            consumed.mark(child_id);
        }
    }

    for child_id in tree.arena[iface_id].children.iter() {
        let child = tree.arena[child_id].text.as_ref();
        if child.trim().starts_with("source template ") {
            continue;
        }
        if lower_interface_child(child, &mut iface, &mut refs, &mut cbac_in, &mut cbac_out) {
            consumed.mark(child_id);
        } else if let Some(cost_s) = child.strip_prefix("ip ospf cost ")
            && let Ok(cost) = cost_s.trim().parse::<u32>()
        {
            pending_ospf_costs.push((name.clone(), cost, child_id));
        } else if let Some(rest) = child.strip_prefix("ip ospf ") {
            let tokens: Vec<&str> = rest.split_whitespace().collect();
            if tokens.len() == 3
                && tokens[1] == "area"
                && let Some(area) = parse_ospf_area(tokens[2])
            {
                pending_ospf_areas.push((name.clone(), tokens[0].to_string(), area, child_id));
            }
        }
    }

    // Keep template structure refs only for contexts not overridden by interface-local lines.
    for tref in tpl_refs {
        if !refs.iter().any(|r| r.context == tref.context) {
            refs.push(tref);
        }
    }
    if let Some(grp) = cbac_in {
        vendor_ext
            .get_or_insert_with(|| {
                Box::new(hier_config_ir::VendorExtension::for_platform(
                    Platform::CiscoIos,
                ))
            })
            .data_mut()
            .interface_cbac_in
            .insert(name.clone(), grp);
    }
    if let Some(grp) = cbac_out {
        vendor_ext
            .get_or_insert_with(|| {
                Box::new(hier_config_ir::VendorExtension::for_platform(
                    Platform::CiscoIos,
                ))
            })
            .data_mut()
            .interface_cbac_out
            .insert(name.clone(), grp);
    }
    model.structure_references_mut().extend(refs);
    model.interfaces.insert(name, iface);
}

#[allow(clippy::too_many_lines)]
fn lower_interface_child(
    child: &str,
    iface: &mut NeutralInterface,
    refs: &mut Vec<StructureRef>,
    cbac_in: &mut Option<String>,
    cbac_out: &mut Option<String>,
) -> bool {
    let trimmed = child.trim();
    if let Some(desc) = child.strip_prefix("description ") {
        iface.set_description(desc.trim().to_string());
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
    if trimmed == "ip local-proxy-arp" {
        iface.l3_mut().local_proxy_arp = true;
        return true;
    }
    if trimmed == "no ip local-proxy-arp" {
        iface.l3_mut().local_proxy_arp = false;
        return true;
    }
    if trimmed == "no snmp trap link-status" {
        iface.protocols_mut().snmp_trap_link_status = Some(false);
        return true;
    }
    if trimmed == "snmp trap link-status" {
        iface.protocols_mut().snmp_trap_link_status = Some(true);
        return true;
    }
    if lower_ios_urpf_line(trimmed, iface) {
        return true;
    }
    if let Some(rest) = trimmed.strip_prefix("ip inspect ") {
        let toks: Vec<&str> = rest.split_whitespace().collect();
        match toks.as_slice() {
            [cbac_name, "in"] => {
                *cbac_in = Some((*cbac_name).to_string());
                return true;
            }
            [cbac_name, "out"] => {
                *cbac_out = Some((*cbac_name).to_string());
                return true;
            }
            _ => {}
        }
    }
    if matches!(trimmed, "ip proxy-arp" | "no ip proxy-arp") {
        // Not stored on `NeutralInterface`; preserve in residual for lossless round-trip.
        return false;
    }
    if lower_fhrp_line(trimmed, iface)
        || lower_tunnel_line(trimmed, iface)
        || lower_vlan_rewrite_line(trimmed, iface)
        || lower_stp_interface_line(trimmed, iface)
        || lower_ios_nac_interface_line(trimmed, iface)
    {
        return true;
    }
    if let Some(vrf) = child
        .strip_prefix("vrf forwarding ")
        .or_else(|| child.strip_prefix("ip vrf forwarding "))
        .or_else(|| {
            child
                .strip_prefix("vrf ")
                .filter(|v| !v.trim().contains(char::is_whitespace))
        })
    {
        let vrf_name = vrf.trim().to_string();
        if !vrf_name.is_empty() {
            ios_family::push_ref(
                refs,
                StructureKind::Vrf,
                &vrf_name,
                format!("interface {} vrf", iface.name),
                child,
            );
            iface.l3_mut().vrf = Some(vrf_name);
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
        iface.l3_mut().ipv4_addresses.push(prefix);
        return true;
    }
    if let Some(rest) = child.strip_prefix("ipv6 address ") {
        let tokens: Vec<&str> = rest.split_whitespace().collect();
        if tokens.len() == 1
            && let Ok(prefix) = tokens[0].parse::<Ipv6Prefix>()
        {
            iface.l3_mut().ipv6_addresses.push(prefix);
            return true;
        }
    }
    ios_family::lower_interface_isis(trimmed, iface, IosDialect::CiscoIos)
        || crate::mpls_codecs::lower_ios_eos_mpls_interface_leaf(trimmed, iface)
        || lower_interface_l2_and_acl(child, trimmed, iface, refs)
}

fn lower_interface_l2_and_acl(
    child: &str,
    trimmed: &str,
    iface: &mut NeutralInterface,
    refs: &mut Vec<StructureRef>,
) -> bool {
    if let Some(vlan) = parse_dot1q_encap(child) {
        iface.l2_mut().native_vlan = Some(vlan);
        refs.push(StructureRef {
            target: StructureId::new(StructureKind::Vlan, vlan.to_string()),
            context: format!("interface {} encapsulation_dot1q", iface.name),
            line_text: Some(child.to_string()),
        });
        return true;
    }
    if trimmed == "switchport mode access" {
        iface.l2_mut().mode = Some(SwitchportMode::Access);
        return true;
    }
    if trimmed == "switchport mode trunk" {
        iface.l2_mut().mode = Some(SwitchportMode::Trunk);
        return true;
    }
    if trimmed == "no switchport" {
        iface.l2_mut().mode = Some(SwitchportMode::Routed);
        return true;
    }
    if let Some(vlan_s) = child.strip_prefix("switchport access vlan ")
        && let Ok(vlan) = vlan_s.trim().parse::<u16>()
        && (MIN_VLAN_ID..=MAX_VLAN_ID).contains(&vlan)
    {
        iface.l2_mut().access_vlan = Some(vlan);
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
        iface.l2_mut().native_vlan = Some(vlan);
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
        iface.l2_mut().allowed_vlans.extend(vlans);
        return true;
    }
    if let Some(group_id) = parse_channel_group(child) {
        let bundle = format!("Port-channel{group_id}");
        ios_family::push_ref(
            refs,
            StructureKind::Interface,
            &bundle,
            format!("interface {} bundle_id", iface.name),
            child,
        );
        iface.set_bundle_id(bundle);
        return true;
    }
    if lower_interface_pbr_leaf(child, iface, refs) {
        return true;
    }
    if lower_interface_services_leaf(trimmed, iface) {
        return true;
    }
    lower_interface_acl(child, iface, refs)
}

fn lower_interface_services_leaf(trimmed: &str, iface: &mut NeutralInterface) -> bool {
    if let Some(vlan_s) = trimmed.strip_prefix("switchport voice vlan ")
        && let Ok(vlan) = vlan_s.trim().parse::<u16>()
        && (MIN_VLAN_ID..=MAX_VLAN_ID).contains(&vlan)
    {
        iface.services_mut().voice_vlan = Some(vlan);
        return true;
    }
    if let Some(ip_s) = trimmed.strip_prefix("ip helper-address ")
        && let Ok(ip) = ip_s.trim().parse::<IpAddr>()
    {
        let helper = hier_config_ir::DhcpHelperAddress {
            address: ip,
            source_interface: None,
            vrf: None,
        };
        let helpers = &mut iface.services_mut().dhcp_helpers;
        if !helpers.contains(&helper) {
            helpers.push(helper);
        }
        return true;
    }
    if let Some(mode) = trimmed.strip_prefix("udld port ") {
        let m = mode.trim();
        if !m.is_empty() {
            iface.services_mut().udld_mode = Some(m.to_string());
            return true;
        }
    }
    if trimmed == "no ip redirects" {
        iface.services_mut().ip_redirects = Some(false);
        return true;
    }
    if trimmed == "no ipv6 redirects" {
        iface.services_mut().ipv6_redirects = Some(false);
        return true;
    }
    if let Some(pol) = trimmed.strip_prefix("service-policy input ") {
        let name = pol.trim();
        if !name.is_empty() {
            iface.services_mut().service_policy_in = Some(name.to_string());
            return true;
        }
    }
    if let Some(pol) = trimmed.strip_prefix("service-policy output ") {
        let name = pol.trim();
        if !name.is_empty() {
            iface.services_mut().service_policy_out = Some(name.to_string());
            return true;
        }
    }
    if matches!(
        trimmed,
        "switchport"
            | "nmsp attachment suppress"
            | "negotiation auto"
            | "trust device cisco-phone"
            | "auto qos voip cisco-phone"
    ) {
        iface.services_mut().extra_flags.insert(trimmed.to_string());
        return true;
    }
    false
}

fn lower_ios_qos_class_maps(tree: &Tree, model: &mut NeutralConfig, consumed: &mut ConsumedNodes) {
    for top_id in tree.arena[tree.root].children.iter() {
        if consumed.is_consumed(top_id) {
            continue;
        }
        let text = tree.arena[top_id].text.trim();
        let tokens: Vec<&str> = text.split_whitespace().collect();
        if tokens.len() < 3 || tokens[0] != "class-map" {
            continue;
        }
        let (match_mode, name_idx) = match tokens[1] {
            "match-any" => (hier_config_ir::QosClassMatchMode::MatchAny, 2),
            "match-all" => (hier_config_ir::QosClassMatchMode::MatchAll, 2),
            _ => continue,
        };
        let class_name = tokens[name_idx..].join(" ");
        let mut cm = hier_config_ir::QosClassMap::new(class_name.clone(), match_mode);
        let mut all_ok = true;
        for cid in tree.arena[top_id].children.iter() {
            let cline = tree.arena[cid].text.trim();
            if let Some(desc) = cline.strip_prefix("description ") {
                cm.description = Some(desc.to_string());
                consumed.mark(cid);
            } else if let Some(dscp_s) = cline
                .strip_prefix("match dscp ")
                .or_else(|| cline.strip_prefix("match ip dscp "))
            {
                let vals: Option<Vec<u8>> = dscp_s
                    .split_whitespace()
                    .map(hier_config_ir::parse_dscp_value)
                    .collect();
                if let Some(v) = vals
                    && !v.is_empty()
                {
                    cm.clauses
                        .push(hier_config_ir::QosClassMatchClause::positive(
                            hier_config_ir::QosMatchCriterion::Dscp(v),
                        ));
                    consumed.mark(cid);
                } else {
                    all_ok = false;
                }
            } else if let Some(cos_s) = cline.strip_prefix("match cos ") {
                let vals: Option<Vec<u8>> = cos_s
                    .split_whitespace()
                    .map(|t| t.parse::<u8>().ok().filter(|v| *v <= 7))
                    .collect();
                if let Some(v) = vals
                    && !v.is_empty()
                {
                    cm.clauses
                        .push(hier_config_ir::QosClassMatchClause::positive(
                            hier_config_ir::QosMatchCriterion::Cos(v),
                        ));
                    consumed.mark(cid);
                } else {
                    all_ok = false;
                }
            } else if let Some(acl_s) = cline.strip_prefix("match access-group name ") {
                let acl = acl_s.trim();
                if acl.is_empty() {
                    all_ok = false;
                } else {
                    cm.clauses
                        .push(hier_config_ir::QosClassMatchClause::positive(
                            hier_config_ir::QosMatchCriterion::Ipv4AccessGroup(acl.to_string()),
                        ));
                    consumed.mark(cid);
                }
            } else {
                all_ok = false;
            }
        }
        if all_ok || cm.description.is_some() || !cm.clauses.is_empty() {
            model
                .services_mut()
                .qos_class_maps
                .insert(class_name.clone(), cm);
            model
                .defined_structures_mut()
                .insert(StructureId::new(StructureKind::QosClassMap, class_name));
            if all_ok {
                consumed.mark(top_id);
            }
        }
    }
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
                    iface.security_mut().ingress_ipv4_acl = Some((*acl_name).to_string());
                    ios_family::push_ref(
                        refs,
                        StructureKind::Ipv4Acl,
                        *acl_name,
                        format!("interface {} ingress_ipv4_acl", iface.name),
                        child,
                    );
                    return true;
                }
                "out" => {
                    iface.security_mut().egress_ipv4_acl = Some((*acl_name).to_string());
                    ios_family::push_ref(
                        refs,
                        StructureKind::Ipv4Acl,
                        *acl_name,
                        format!("interface {} egress_ipv4_acl", iface.name),
                        child,
                    );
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
                    iface.security_mut().ingress_ipv6_acl = Some((*acl_name).to_string());
                    ios_family::push_ref(
                        refs,
                        StructureKind::Ipv6Acl,
                        *acl_name,
                        format!("interface {} ingress_ipv6_acl", iface.name),
                        child,
                    );
                    return true;
                }
                "out" => {
                    iface.security_mut().egress_ipv6_acl = Some((*acl_name).to_string());
                    ios_family::push_ref(
                        refs,
                        StructureKind::Ipv6Acl,
                        *acl_name,
                        format!("interface {} egress_ipv6_acl", iface.name),
                        child,
                    );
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
    consumed.record_definition(StructureId::new(StructureKind::Ipv4Acl, name), acl_id);
    model
        .defined_structures_mut()
        .insert(StructureId::new(StructureKind::Ipv4Acl, name));

    let acl = model
        .security_mut()
        .ipv4_acls
        .entry(name.to_string())
        .or_insert_with(|| IpAccessList {
            name: name.to_string(),
            lines: Vec::new(),
        });

    let mut tokens: Vec<&str> = Vec::with_capacity(16);
    for child_id in tree.arena[acl_id].children.iter() {
        let child = tree.arena[child_id].text.as_ref();
        if let Some(line) = parse_ipv4_acl_line_with_buf(child, is_standard, &mut tokens) {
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
    consumed.record_definition(StructureId::new(StructureKind::Ipv6Acl, name), acl_id);
    model
        .defined_structures_mut()
        .insert(StructureId::new(StructureKind::Ipv6Acl, name));

    let acl = model
        .security_mut()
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
        ios_family::push_ref(
            model.structure_references_mut(),
            StructureKind::Vrf,
            &route.vrf,
            format!("static_route {}", route.prefix),
            text,
        );
    }
    model.routing.static_routes.push(route);
    true
}

fn lower_ipv6_static_route(text: &str, model: &mut NeutralConfig) -> bool {
    let Some(route) = parse_ipv6_static_route(text) else {
        return false;
    };
    if route.vrf != DEFAULT_VRF {
        ios_family::push_ref(
            model.structure_references_mut(),
            StructureKind::Vrf,
            &route.vrf,
            format!("static_route {}", route.prefix),
            text,
        );
    }
    model.routing.static_routes.push(route);
    true
}

fn lower_secret(text: &str, model: &mut NeutralConfig) -> bool {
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
    if target.eq_ignore_ascii_case("permanent") {
        return None;
    }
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

    let (admin_distance, tag, track_id) = parse_route_options(&tokens[idx..])?;
    Some(StaticRoute {
        vrf,
        prefix,
        next_hop,
        admin_distance,
        tag,
        track_id,
        as_path: Vec::new(),
        color: None,
        color2: None,
        no_resolve: false,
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
    if target.eq_ignore_ascii_case("permanent") {
        return None;
    }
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

    let (admin_distance, tag, track_id) = parse_route_options(&tokens[idx..])?;
    Some(StaticRoute {
        vrf,
        prefix,
        next_hop,
        admin_distance,
        tag,
        track_id,
        as_path: Vec::new(),
        color: None,
        color2: None,
        no_resolve: false,
    })
}

fn parse_route_options(tokens: &[&str]) -> Option<(Option<u8>, Option<u32>, Option<u32>)> {
    let mut admin_distance = None;
    let mut tag = None;
    let mut track_id = None;
    let mut idx = 0;
    while idx < tokens.len() {
        if tokens[idx] == "tag" {
            let val = tokens.get(idx + 1)?.parse::<u32>().ok()?;
            if tag.is_some() {
                return None;
            }
            tag = Some(val);
            idx += 2;
        } else if tokens[idx] == "track" {
            let val = tokens.get(idx + 1)?.parse::<u32>().ok()?;
            if track_id.is_some() {
                return None;
            }
            track_id = Some(val);
            idx += 2;
        } else if tokens[idx].eq_ignore_ascii_case("permanent") {
            idx += 1;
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
    Some((admin_distance, tag, track_id))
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
    if let Some(track) = route.track_id {
        let _ = write!(line, " track {track}");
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
    if let Some(track) = route.track_id {
        let _ = write!(line, " track {track}");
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
    if tok.contains('/')
        && let Ok(prefix) = tok.parse::<Ipv4Prefix>()
    {
        *idx += 1;
        return if prefix.prefix_len() == 0 {
            Some(ParsedPrefix::Any)
        } else {
            Some(ParsedPrefix::Prefix(prefix.canonical()))
        };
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

fn parse_eq_ports(tokens: &[&str], idx: &mut usize) -> Option<Vec<PortRange>> {
    let first = canonicalize_l4_port(tokens.get(*idx + 1)?)?;
    *idx += 2;
    let mut ranges = vec![PortRange::single(first)];
    while let Some(next_tok) = tokens.get(*idx) {
        if let Some(port) = canonicalize_l4_port(next_tok) {
            ranges.push(PortRange::single(port));
            *idx += 1;
        } else {
            break;
        }
    }
    Some(ranges)
}

fn parse_port_clause(tokens: &[&str], idx: &mut usize) -> Option<Vec<PortRange>> {
    let op = *tokens.get(*idx)?;
    match op {
        "eq" => parse_eq_ports(tokens, idx),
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

fn parse_acl_tail(tokens: &[&str], idx: &mut usize, protocol: IpProtocol) -> Option<ParsedAclTail> {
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
            && let Some(bit) = tcp_flag_bit(tok)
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
                && let Some(code_tok) = tokens.get(*idx)
                && let Ok(code) = code_tok.parse::<u8>()
            {
                icmp_code = Some(code);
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

fn parse_icmp_type_token(token: &str) -> Option<(u8, Option<u8>)> {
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
    let mut tokens: Vec<&str> = Vec::with_capacity(16);
    parse_ipv4_acl_line_with_buf(text, is_standard, &mut tokens)
}

fn parse_standard_ipv4_acl_line(
    sequence: Option<u32>,
    action: AclAction,
    tokens: &[&str],
    idx: &mut usize,
) -> Option<AclLine> {
    let src_prefix = parse_ipv4_acl_prefix(tokens, idx, true)?.into_option();
    let log = match tokens.get(*idx..) {
        Some([]) => false,
        Some(["log" | "log-input"]) => true,
        _ => return None,
    };
    Some(AclLine {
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
        src_object_group: None,
        dst_object_group: None,
        service_object_group: None,
        dscps: Vec::new(),
        ttl: None,
        tracked: false,
        interface_match: None,
    })
}

fn parse_ipv4_acl_line_with_buf<'a>(
    text: &'a str,
    is_standard: bool,
    tokens: &mut Vec<&'a str>,
) -> Option<AclLine> {
    tokens.clear();
    tokens.extend(text.split_whitespace());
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

    let (src_prefix, src_object_group) =
        if let Some(grp) = parse_acl_network_object_group(tokens, &mut idx) {
            (None, Some(grp))
        } else {
            (
                parse_ipv4_acl_prefix(tokens, &mut idx, false)?.into_option(),
                None,
            )
        };
    let src_ports = if matches!(protocol, IpProtocol::Tcp | IpProtocol::Udp) {
        parse_port_clause(tokens, &mut idx).unwrap_or_default()
    } else {
        Vec::new()
    };

    let (dst_prefix, dst_object_group) =
        if let Some(grp) = parse_acl_network_object_group(tokens, &mut idx) {
            (None, Some(grp))
        } else {
            (
                parse_ipv4_acl_prefix(tokens, &mut idx, false)?.into_option(),
                None,
            )
        };
    let dst_ports = if matches!(protocol, IpProtocol::Tcp | IpProtocol::Udp) {
        parse_port_clause(tokens, &mut idx).unwrap_or_default()
    } else {
        Vec::new()
    };

    let tail = parse_acl_tail(tokens, &mut idx, protocol)?;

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
        src_object_group,
        dst_object_group,
        service_object_group,
        dscps: Vec::new(),
        ttl: None,
        tracked: false,
        interface_match: None,
    })
}

fn append_ipv4_acl_prefix(out: &mut String, prefix: Option<Ipv4Prefix>) {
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

fn format_ipv4_acl_line(line: &AclLine, default_seq: u32) -> String {
    let seq = line.sequence.unwrap_or(default_seq);
    let mut out = String::with_capacity(64);
    let _ = write!(out, "{seq} {} ", format_action(line.action));
    if let Some(grp) = &line.service_object_group {
        out.push_str("object-group ");
        out.push_str(grp);
    } else {
        match line.protocol {
            IpProtocol::Any => out.push_str("ip"),
            IpProtocol::Tcp => out.push_str("tcp"),
            IpProtocol::Udp => out.push_str("udp"),
            IpProtocol::Icmp => out.push_str("icmp"),
            other => {
                let _ = write!(out, "{other}");
            }
        }
    }
    out.push(' ');
    if let Some(grp) = &line.src_object_group {
        out.push_str("object-group ");
        out.push_str(grp);
    } else {
        append_ipv4_acl_prefix(&mut out, line.src_prefix);
    }
    if let Some(src_p) = format_port_clause(&line.src_ports) {
        out.push(' ');
        out.push_str(&src_p);
    }
    out.push(' ');
    if let Some(grp) = &line.dst_object_group {
        out.push_str("object-group ");
        out.push_str(grp);
    } else {
        append_ipv4_acl_prefix(&mut out, line.dst_prefix);
    }
    if let Some(dst_p) = format_port_clause(&line.dst_ports) {
        out.push(' ');
        out.push_str(&dst_p);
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
        src_object_group: None,
        dst_object_group: None,
        service_object_group: None,
        dscps: Vec::new(),
        ttl: None,
        tracked: false,
        interface_match: None,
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
    let Some(secrets) = model.secrets.as_deref() else {
        return Ok(());
    };
    for (key, value) in secrets {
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

fn emit_ipv4_acls(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    for acl in model.ipv4_acls().into_iter().flat_map(BTreeMap::values) {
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
            ios_family::add_line_t(tree, acl_id, &rendered)?;
        }
    }
    Ok(())
}

fn emit_ipv6_acls(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    for acl in model.ipv6_acls().into_iter().flat_map(BTreeMap::values) {
        let acl_id = tree.add_child(
            tree.root,
            &format!("ipv6 access-list {}", acl.name),
            true,
            true,
        )?;
        for line in &acl.lines {
            let rendered = format_ipv6_acl_line(line);
            ios_family::add_line_t(tree, acl_id, &rendered)?;
        }
    }
    Ok(())
}

fn emit_interfaces(
    tree: &mut Tree,
    model: &NeutralConfig,
    vendor_ext: Option<&hier_config_ir::VendorExtension>,
) -> Result<(), RenderError> {
    for iface in model.interfaces.values() {
        let canonical_name = canonicalize_interface_name(&iface.name);
        let iface_id = tree.add_child(
            tree.root,
            &format!("interface {canonical_name}"),
            true,
            true,
        )?;

        if let Some(desc) = &iface.description {
            ios_family::add_line_t(tree, iface_id, &format!("description {desc}"))?;
        }
        if let Some(mtu) = iface.mtu {
            ios_family::add_line_t(tree, iface_id, &format!("mtu {mtu}"))?;
        }

        let is_subinterface = canonical_name.contains('.');
        if is_subinterface && let Some(vlan) = iface.native_vlan() {
            ios_family::add_line_t(tree, iface_id, &format!("encapsulation dot1Q {vlan}"))?;
        }

        if let Some(vrf) = iface.vrf() {
            ios_family::add_line_t(tree, iface_id, &format!("vrf forwarding {vrf}"))?;
        }

        for (idx, prefix) in iface.ipv4_addresses().iter().enumerate() {
            let suffix = if idx == 0 { "" } else { " secondary" };
            let line = format!("ip address {} {}{suffix}", prefix.addr(), prefix.mask());
            ios_family::add_line_t(tree, iface_id, &line)?;
        }

        for prefix in iface.ipv6_addresses() {
            ios_family::add_line_t(tree, iface_id, &format!("ipv6 address {prefix}"))?;
        }

        emit_interface_l2_and_acl(tree, iface_id, iface, is_subinterface)?;
        crate::firewall_codecs::emit_ios_interface_zone_member(
            tree,
            iface_id,
            &canonical_name,
            model,
        )?;

        for ospf in &model.routing.ospf_processes {
            if let Some(&area) = ospf.interface_areas.get(&canonical_name) {
                ios_family::add_line_t(
                    tree,
                    iface_id,
                    &format!("ip ospf {} area {area}", ospf.process_id),
                )?;
            }
            if let Some(&cost) = ospf.interface_costs.get(&canonical_name) {
                ios_family::add_line_t(tree, iface_id, &format!("ip ospf cost {cost}"))?;
            }
        }
        crate::ospf_vrf_codecs::emit_ios_eos_interface_ospf_network_type(
            tree,
            iface_id,
            &canonical_name,
            iface.vrf().unwrap_or(DEFAULT_VRF),
            model,
            true,
        )?;

        ios_family::emit_interface_isis(tree, iface_id, iface, IosDialect::CiscoIos)?;
        crate::ospf_vrf_codecs::emit_ios_eos_interface_bfd(tree, iface_id, iface, true)?;
        crate::eigrp_rip_codecs::emit_interface_eigrp_metrics(tree, iface_id, iface, true)?;
        crate::ipv6_routing_codecs::emit_ios_eos_interface_ospfv3(tree, iface_id, iface, true)?;
        emit_vlan_rewrite_line(tree, iface_id, iface, true)?;
        emit_fhrp_lines(tree, iface_id, iface, false)?;
        emit_tunnel_lines(tree, iface_id, iface)?;
        emit_stp_interface_lines(tree, iface_id, iface)?;
        emit_ios_nac_interface_lines(tree, iface_id, iface)?;

        emit_ios_interface_security_and_state(tree, iface_id, &canonical_name, iface, vendor_ext)?;
    }
    Ok(())
}

fn emit_ios_interface_security_and_state(
    tree: &mut Tree,
    iface_id: NodeId,
    canonical_name: &str,
    iface: &NeutralInterface,
    vendor_ext: Option<&hier_config_ir::VendorExtension>,
) -> Result<(), RenderError> {
    if iface.local_proxy_arp() {
        tree.add_child(iface_id, "ip local-proxy-arp", true, true)?;
    }
    emit_ios_urpf_line(tree, iface_id, iface, true)?;
    if let Some(cbac) = vendor_ext.and_then(|ve| ve.data().interface_cbac_in.get(canonical_name)) {
        ios_family::add_line_t(tree, iface_id, &format!("ip inspect {cbac} in"))?;
    }
    if let Some(cbac) = vendor_ext.and_then(|ve| ve.data().interface_cbac_out.get(canonical_name)) {
        ios_family::add_line_t(tree, iface_id, &format!("ip inspect {cbac} out"))?;
    }
    match iface.snmp_trap_link_status() {
        Some(false) => {
            tree.add_child(iface_id, "no snmp trap link-status", true, true)?;
        }
        Some(true) => {
            tree.add_child(iface_id, "snmp trap link-status", true, true)?;
        }
        None => {}
    }
    if !iface.enabled {
        ios_family::add_line_t(tree, iface_id, "shutdown")?;
    }
    Ok(())
}

#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn emit_interface_l2_and_acl(
    tree: &mut Tree,
    iface_id: NodeId,
    iface: &NeutralInterface,
    is_subinterface: bool,
) -> Result<(), RenderError> {
    match iface.switchport_mode() {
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
    if let Some(vlan) = iface.access_vlan() {
        ios_family::add_line_t(tree, iface_id, &format!("switchport access vlan {vlan}"))?;
    }
    if !is_subinterface && let Some(vlan) = iface.native_vlan() {
        ios_family::add_line_t(
            tree,
            iface_id,
            &format!("switchport trunk native vlan {vlan}"),
        )?;
    }
    if let Some(allowed) = iface.allowed_vlans() {
        ios_family::add_line_t(
            tree,
            iface_id,
            &format!(
                "switchport trunk allowed vlan {}",
                format_vlan_list(&allowed.to_btree_set())
            ),
        )?;
    }
    if let Some(bundle) = &iface.bundle_id {
        let group_id = extract_bundle_number(bundle);
        ios_family::add_line_t(
            tree,
            iface_id,
            &format!("channel-group {group_id} mode active"),
        )?;
    }
    if let Some(acl) = iface.ingress_ipv4_acl() {
        ios_family::add_line_t(tree, iface_id, &format!("ip access-group {acl} in"))?;
    }
    if let Some(acl) = iface.egress_ipv4_acl() {
        ios_family::add_line_t(tree, iface_id, &format!("ip access-group {acl} out"))?;
    }
    if let Some(acl) = iface.ingress_ipv6_acl() {
        ios_family::add_line_t(tree, iface_id, &format!("ipv6 traffic-filter {acl} in"))?;
    }
    if let Some(acl) = iface.egress_ipv6_acl() {
        ios_family::add_line_t(tree, iface_id, &format!("ipv6 traffic-filter {acl} out"))?;
    }
    if let Some(svc) = iface.services() {
        if let Some(vid) = svc.voice_vlan {
            ios_family::add_line_t(tree, iface_id, &format!("switchport voice vlan {vid}"))?;
        }
        for helper in &svc.dhcp_helpers {
            ios_family::add_line_t(
                tree,
                iface_id,
                &format!("ip helper-address {}", helper.address),
            )?;
        }
        if let Some(mode) = &svc.udld_mode {
            ios_family::add_line_t(tree, iface_id, &format!("udld port {mode}"))?;
        }
        if svc.ip_redirects == Some(false) {
            tree.add_child(iface_id, "no ip redirects", true, true)?;
        }
        if svc.ipv6_redirects == Some(false) {
            tree.add_child(iface_id, "no ipv6 redirects", true, true)?;
        }
        if let Some(pol) = &svc.service_policy_in {
            ios_family::add_line_t(tree, iface_id, &format!("service-policy input {pol}"))?;
        }
        if let Some(pol) = &svc.service_policy_out {
            ios_family::add_line_t(tree, iface_id, &format!("service-policy output {pol}"))?;
        }
        for flag in &svc.extra_flags {
            ios_family::add_line_t(tree, iface_id, flag)?;
        }
    }
    if let Some(pbr) = iface.pbr_policy() {
        ios_family::add_line_t(tree, iface_id, &format!("ip policy route-map {pbr}"))?;
    }
    Ok(())
}

fn extract_bundle_number(bundle: &str) -> &str {
    bundle
        .find(|c: char| c.is_ascii_digit())
        .map_or(bundle, |idx| &bundle[idx..])
}

fn emit_static_routes(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    for route in &model.routing.static_routes {
        let line = match route.prefix {
            IpPrefix::V4(_) => format_ipv4_static_route(route)?,
            IpPrefix::V6(_) => format_ipv6_static_route(route)?,
        };
        tree.add_child(tree.root, &line, true, true)?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Routing canonicalization, lowering, and emission (OSPF, BGP, Route Policies)
// ---------------------------------------------------------------------------

fn canonicalize_ospf_stanza(tree: &mut Tree, ospf_id: NodeId) {
    let child_ids: Vec<NodeId> = tree.arena[ospf_id].children.iter().collect();
    for child_id in child_ids {
        let text = tree.arena[child_id].text.to_string();
        if let Some(rest) = text.strip_prefix("passive-interface ") {
            let trimmed = rest.trim();
            if trimmed != "default" {
                let canonical =
                    format!("passive-interface {}", canonicalize_interface_name(trimmed));
                tree.set_text(child_id, &canonical);
            }
        } else if let Some(rest) = text.strip_prefix("no passive-interface ") {
            let canonical = format!(
                "no passive-interface {}",
                canonicalize_interface_name(rest.trim())
            );
            tree.set_text(child_id, &canonical);
        } else if let Some(rest) = text.strip_prefix("network ") {
            let tokens: Vec<&str> = rest.split_whitespace().collect();
            if tokens.len() == 4
                && tokens[2] == "area"
                && let (Ok(ip), Ok(wildcard), Some(area)) = (
                    tokens[0].parse::<Ipv4Addr>(),
                    tokens[1].parse::<Ipv4Addr>(),
                    parse_ospf_area(tokens[3]),
                )
                && let Some(len) = wildcard_to_prefix_len(wildcard)
                && let Ok(prefix) = Ipv4Prefix::new(ip, len)
            {
                let canonical_prefix = prefix.canonical();
                let canonical_wc = Ipv4Addr::from_bits(!canonical_prefix.mask().to_bits());
                tree.set_text(
                    child_id,
                    &format!(
                        "network {} {canonical_wc} area {area}",
                        canonical_prefix.addr()
                    ),
                );
            }
        } else if text.trim() == "redistribute connected subnets" {
            tree.set_text(child_id, "redistribute connected");
        } else if text.trim() == "redistribute static subnets" {
            tree.set_text(child_id, "redistribute static");
        }
    }
}

fn canonicalize_bgp_stanza(tree: &mut Tree, bgp_id: NodeId) {
    let child_ids: Vec<NodeId> = tree.arena[bgp_id].children.iter().collect();
    for child_id in child_ids {
        let text = tree.arena[child_id].text.to_string();
        if text.starts_with("address-family ipv4") || text.starts_with("address-family ipv6") {
            canonicalize_bgp_stanza(tree, child_id);
            continue;
        }
        if let Some(canonical) = canonicalize_bgp_child_line(&text) {
            tree.set_text(child_id, &canonical);
        }
    }
}

fn canonicalize_bgp_child_line(text: &str) -> Option<String> {
    let tokens: Vec<&str> = text.split_whitespace().collect();
    match tokens.as_slice() {
        ["neighbor", peer_s, "update-source", iface] => Some(format!(
            "neighbor {peer_s} update-source {}",
            canonicalize_interface_name(iface)
        )),
        ["neighbor", peer_s, "ebgp-multihop"] => {
            Some(format!("neighbor {peer_s} ebgp-multihop 255"))
        }
        ["neighbor", peer_s, "password", "0", pw] => {
            Some(format!("neighbor {peer_s} password {pw}"))
        }
        ["network", cidr] if cidr.contains('/') => {
            let prefix = cidr.parse::<Ipv4Prefix>().ok()?.canonical();
            Some(format!("network {} mask {}", prefix.addr(), prefix.mask()))
        }
        ["network", ip_s, "mask", mask_s] => {
            let ip = ip_s.parse::<Ipv4Addr>().ok()?;
            let mask = mask_s.parse::<Ipv4Addr>().ok()?;
            let len = mask_to_prefix_len(mask)?;
            let prefix = Ipv4Prefix::new(ip, len).ok()?.canonical();
            Some(format!("network {} mask {}", prefix.addr(), prefix.mask()))
        }
        ["aggregate-address", ip_s, mask_s] => {
            let ip = ip_s.parse::<Ipv4Addr>().ok()?;
            let mask = mask_s.parse::<Ipv4Addr>().ok()?;
            let len = mask_to_prefix_len(mask)?;
            let prefix = Ipv4Prefix::new(ip, len).ok()?.canonical();
            Some(format!(
                "aggregate-address {} {}",
                prefix.addr(),
                prefix.mask()
            ))
        }
        ["aggregate-address", ip_s, mask_s, "summary-only"] => {
            let ip = ip_s.parse::<Ipv4Addr>().ok()?;
            let mask = mask_s.parse::<Ipv4Addr>().ok()?;
            let len = mask_to_prefix_len(mask)?;
            let prefix = Ipv4Prefix::new(ip, len).ok()?.canonical();
            Some(format!(
                "aggregate-address {} {} summary-only",
                prefix.addr(),
                prefix.mask()
            ))
        }
        _ => None,
    }
}

fn lower_ospf_process(
    tree: &Tree,
    ospf_id: NodeId,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let text = tree.arena[ospf_id].text.as_ref();
    let Some(rest) = text.strip_prefix("router ospf ") else {
        return;
    };
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    let (proc_id, vrf) = match tokens.as_slice() {
        [id] => ((*id).to_string(), DEFAULT_VRF.to_string()),
        [id, "vrf", vrf_name] => {
            ios_family::push_ref(
                model.structure_references_mut(),
                StructureKind::Vrf,
                *vrf_name,
                format!("router ospf {id} vrf"),
                text,
            );
            ((*id).to_string(), (*vrf_name).to_string())
        }
        _ => return,
    };

    consumed.mark(ospf_id);
    let mut proc = OspfProcess::new(proc_id);
    proc.vrf = vrf;

    for child_id in tree.arena[ospf_id].children.iter() {
        let child = tree.arena[child_id].text.trim();
        if crate::ospf_vrf_codecs::lower_ios_eos_ospf_advanced_child(child, &mut proc, model)
            || lower_ospf_distance(child, &mut proc)
            || ios_family::lower_ospf_child(child, &mut proc, IosDialect::CiscoIos)
        {
            consumed.mark(child_id);
        }
    }

    model.routing.ospf_processes.push(proc);
}

fn lower_ospf_distance(child: &str, proc: &mut OspfProcess) -> bool {
    let Some(rest) = child.strip_prefix("distance ") else {
        return false;
    };
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    match tokens.as_slice() {
        [ad_s] => {
            if let Ok(ad) = ad_s.parse::<u8>() {
                proc.advanced_mut().admin_distance = Some(ad);
                return true;
            }
            false
        }
        ["ospf", clauses @ ..] if !clauses.is_empty() && clauses.len().is_multiple_of(2) => {
            let mut intra: Option<u8> = None;
            let mut inter: Option<u8> = None;
            let mut external: Option<u8> = None;
            for pair in clauses.as_chunks::<2>().0 {
                let Ok(ad) = pair[1].parse::<u8>() else {
                    return false;
                };
                match pair[0] {
                    "intra-area" => intra = Some(ad),
                    "inter-area" => inter = Some(ad),
                    "external" => external = Some(ad),
                    _ => return false,
                }
            }
            let adv = proc.advanced_mut();
            if let Some(int_ad) = intra.or(inter) {
                adv.admin_distance = Some(int_ad);
            }
            if let Some(ext_ad) = external {
                adv.external_admin_distance = Some(ext_ad);
            }
            true
        }
        _ => false,
    }
}

fn lower_bgp_process(
    tree: &Tree,
    bgp_id: NodeId,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let text = tree.arena[bgp_id].text.as_ref();
    let Some(as_s) = text.strip_prefix("router bgp ").map(str::trim) else {
        return;
    };
    let Ok(local_as) = as_s.parse::<u32>() else {
        return;
    };

    consumed.mark(bgp_id);
    let mut default_proc = BgpProcess::new(local_as);
    let mut vrf_procs: BTreeMap<String, BgpProcess> = BTreeMap::new();

    for child_id in tree.arena[bgp_id].children.iter() {
        let child_text = tree.arena[child_id].text.trim();
        if matches!(
            child_text,
            "address-family ipv6" | "address-family ipv6 unicast"
        ) {
            crate::ipv6_routing_codecs::lower_ios_eos_bgp_ipv6_af(
                tree,
                child_id,
                &mut default_proc,
                model.structure_references_mut(),
                consumed,
                true,
            );
            continue;
        }
        if matches!(
            child_text,
            "address-family ipv4"
                | "address-family ipv4 unicast"
                | "address-family vpnv4"
                | "address-family vpnv4 unicast"
        ) {
            let mut all_consumed = true;
            let mut exit_node: Option<NodeId> = None;
            for af_child_id in tree.arena[child_id].children.iter() {
                let af_text = tree.arena[af_child_id].text.trim();
                if af_text == "exit-address-family" {
                    exit_node = Some(af_child_id);
                    continue;
                }
                if lower_bgp_child(af_text, &mut default_proc, model.structure_references_mut()) {
                    consumed.mark(af_child_id);
                } else {
                    all_consumed = false;
                }
            }
            if all_consumed {
                if let Some(exit_id) = exit_node {
                    consumed.mark(exit_id);
                }
                consumed.mark(child_id);
            }
            continue;
        }
        if let Some(vrf_name) = child_text
            .strip_prefix("address-family ipv4 vrf ")
            .or_else(|| child_text.strip_prefix("address-family ipv6 vrf "))
            .map(str::trim)
            && !vrf_name.is_empty()
        {
            ios_family::push_ref(
                model.structure_references_mut(),
                StructureKind::Vrf,
                vrf_name,
                format!("router bgp {local_as} vrf"),
                child_text,
            );
            let vrf_proc = vrf_procs.entry(vrf_name.to_string()).or_insert_with(|| {
                let mut p = BgpProcess::new(local_as);
                p.vrf = vrf_name.to_string();
                p
            });
            consumed.mark(child_id);
            for af_child_id in tree.arena[child_id].children.iter() {
                let af_text = tree.arena[af_child_id].text.trim();
                if af_text == "exit-address-family"
                    || lower_bgp_child(af_text, vrf_proc, model.structure_references_mut())
                {
                    consumed.mark(af_child_id);
                }
            }
            continue;
        }
        if lower_bgp_child(
            child_text,
            &mut default_proc,
            model.structure_references_mut(),
        ) {
            consumed.mark(child_id);
        }
    }

    apply_dynamic_bgp_loopback_multihop(&mut default_proc);
    default_proc.resolve_peer_group_inheritance();
    for vrf_proc in vrf_procs.values_mut() {
        apply_dynamic_bgp_loopback_multihop(vrf_proc);
        vrf_proc.resolve_peer_group_inheritance();
    }

    model.routing.bgp_processes.push(default_proc);
    model.routing.bgp_processes.extend(vrf_procs.into_values());
}

/// Passive dynamic eBGP listeners (`bgp listen range ... peer-group <pg>`)
/// sourced from a Loopback interface accept multihop eBGP connections initiated
/// by remote peers even when `ebgp-multihop` is only configured on the active
/// peer (matching Batfish `DynamicBgpTest`).
fn apply_dynamic_bgp_loopback_multihop(proc: &mut BgpProcess) {
    let local_as = proc.local_as;
    for dyn_range in &proc.dynamic_peer_ranges {
        if let Some(pg) = proc.peer_groups.get_mut(&dyn_range.peer_group)
            && pg.ebgp_multihop.is_none()
            && pg.remote_as.is_some_and(|ras| ras != local_as)
            && pg.update_source.as_deref().is_some_and(|src| {
                src.len() >= 8 && src.as_bytes()[..8].eq_ignore_ascii_case(b"loopback")
            })
        {
            pg.ebgp_multihop = Some(255);
        }
    }
}

fn lower_bgp_child(child: &str, proc: &mut BgpProcess, refs: &mut Vec<StructureRef>) -> bool {
    ios_family::lower_bgp_child(
        child,
        IosDialect::CiscoIos,
        proc,
        refs,
        lower_bgp_neighbor_line,
        Some(|rest, _full, p, r| lower_bgp_redistribute(rest, p, r)),
    )
}

fn extract_route_map_from_tail<'a>(tail: &[&'a str]) -> Result<Option<&'a str>, ()> {
    let mut idx = 0;
    let mut route_map = None;
    while idx < tail.len() {
        match tail[idx] {
            "route-map" => {
                let rm = *tail.get(idx + 1).ok_or(())?;
                route_map = Some(rm);
                idx += 2;
            }
            "metric" => {
                let _ = tail
                    .get(idx + 1)
                    .ok_or(())?
                    .parse::<u32>()
                    .map_err(|_| ())?;
                idx += 2;
            }
            "match" => {
                idx += 1;
                let mut matched = false;
                while let Some(&tok) = tail.get(idx) {
                    if matches!(tok, "internal" | "external" | "nssa-external" | "1" | "2") {
                        matched = true;
                        idx += 1;
                    } else {
                        break;
                    }
                }
                if !matched {
                    return Err(());
                }
            }
            _ => return Err(()),
        }
    }
    Ok(route_map)
}

fn lower_bgp_redistribute(rest: &str, proc: &mut BgpProcess, refs: &mut Vec<StructureRef>) -> bool {
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    match tokens.as_slice() {
        ["connected", tail @ ..] => {
            let Ok(rm) = extract_route_map_from_tail(tail) else {
                return false;
            };
            proc.redistribute_connected = true;
            if let Some(rm) = rm {
                proc.redistribute_connected_policy = Some(rm.to_string());
                refs.push(StructureRef {
                    target: StructureId::new(StructureKind::RoutePolicy, rm),
                    context: format!("router bgp {} redistribute connected", proc.local_as),
                    line_text: Some(format!("redistribute connected route-map {rm}")),
                });
            }
            true
        }
        ["static", tail @ ..] => {
            let Ok(rm) = extract_route_map_from_tail(tail) else {
                return false;
            };
            proc.redistribute_static = true;
            if let Some(rm) = rm {
                proc.redistribute_static_policy = Some(rm.to_string());
                refs.push(StructureRef {
                    target: StructureId::new(StructureKind::RoutePolicy, rm),
                    context: format!("router bgp {} redistribute static", proc.local_as),
                    line_text: Some(format!("redistribute static route-map {rm}")),
                });
            }
            true
        }
        ["ospf", id, tail @ ..] => {
            let Ok(rm) = extract_route_map_from_tail(tail) else {
                return false;
            };
            proc.redistribute_ospf = true;
            if let Some(rm) = rm {
                proc.redistribute_ospf_policy = Some(rm.to_string());
                refs.push(StructureRef {
                    target: StructureId::new(StructureKind::RoutePolicy, rm),
                    context: format!("router bgp {} redistribute ospf", proc.local_as),
                    line_text: Some(format!("redistribute ospf {id} route-map {rm}")),
                });
            }
            true
        }
        ["rip", tail @ ..] => {
            let Ok(rm) = extract_route_map_from_tail(tail) else {
                return false;
            };
            proc.redistribute_rip = true;
            if let Some(rm) = rm {
                proc.redistribute_rip_policy = Some(rm.to_string());
                refs.push(StructureRef {
                    target: StructureId::new(StructureKind::RoutePolicy, rm),
                    context: format!("router bgp {} redistribute rip", proc.local_as),
                    line_text: Some(format!("redistribute rip route-map {rm}")),
                });
            }
            true
        }
        ["eigrp", asn_s, tail @ ..] if asn_s.parse::<u32>().is_ok() => {
            let Ok(rm) = extract_route_map_from_tail(tail) else {
                return false;
            };
            proc.redistribute_eigrp = true;
            if let Some(rm) = rm {
                proc.redistribute_eigrp_policy = Some(rm.to_string());
                refs.push(StructureRef {
                    target: StructureId::new(StructureKind::RoutePolicy, rm),
                    context: format!("router bgp {} redistribute eigrp", proc.local_as),
                    line_text: Some(format!("redistribute eigrp {asn_s} route-map {rm}")),
                });
            }
            true
        }
        _ => false,
    }
}

fn lower_ios_eigrp_extras(tree: &Tree, model: &mut NeutralConfig, consumed: &mut ConsumedNodes) {
    for top_id in tree.arena[tree.root].children.iter() {
        let text = tree.arena[top_id].text.trim();
        let Some(rest) = text.strip_prefix("router eigrp ") else {
            continue;
        };
        let tokens: Vec<&str> = rest.split_whitespace().collect();
        let Ok(asn) = tokens.first().copied().unwrap_or_default().parse::<u32>() else {
            continue;
        };
        let base_vrf = match tokens.as_slice() {
            [_] => DEFAULT_VRF,
            [_, "vrf", vrf] => *vrf,
            _ => continue,
        };
        for child_id in tree.arena[top_id].children.iter() {
            let child_text = tree.arena[child_id].text.trim();
            let sub_tokens: Vec<&str> = child_text.split_whitespace().collect();
            let vrf_override = match sub_tokens.as_slice() {
                ["address-family", "ipv4", "vrf", vrf]
                | ["address-family", "ipv4", "unicast", "vrf", vrf]
                | ["vrf", vrf] => Some(*vrf),
                _ => None,
            };
            let mut refs = Vec::new();
            if let Some(vrf_name) = vrf_override {
                if let Some(proc) = model
                    .routing
                    .eigrp_processes
                    .iter_mut()
                    .find(|p| p.asn == asn && p.vrf == vrf_name)
                {
                    for gc_id in tree.arena[child_id].children.iter() {
                        if lower_ios_eigrp_extra_line(
                            tree.arena[gc_id].text.trim(),
                            proc,
                            &mut refs,
                        ) {
                            consumed.mark(gc_id);
                        }
                    }
                }
            } else if let Some(proc) = model
                .routing
                .eigrp_processes
                .iter_mut()
                .find(|p| p.asn == asn && p.vrf == base_vrf)
                && lower_ios_eigrp_extra_line(child_text, proc, &mut refs)
            {
                consumed.mark(child_id);
            }
            model.structure_references_mut().extend(refs);
        }
    }
}

fn parse_eigrp_seed_metric(tokens: &[&str]) -> Option<EigrpSeedMetric> {
    let [bw_s, dly_s, rel_s, ld_s, mtu_s] = tokens else {
        return None;
    };
    Some(EigrpSeedMetric {
        bandwidth_kbps: bw_s.parse::<u32>().ok()?,
        delay_tens_usec: dly_s.parse::<u32>().ok()?,
        reliability: rel_s.parse::<u8>().ok()?,
        load: ld_s.parse::<u8>().ok()?,
        mtu: mtu_s.parse::<u16>().ok()?,
    })
}

#[allow(clippy::too_many_lines)]
fn lower_ios_eigrp_extra_line(
    line: &str,
    proc: &mut hier_config_ir::EigrpProcess,
    refs: &mut Vec<StructureRef>,
) -> bool {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    match tokens.as_slice() {
        ["default-metric", rest @ ..] => {
            if let Some(metric) = parse_eigrp_seed_metric(rest) {
                proc.default_metric = Some(metric);
                return true;
            }
            false
        }
        ["redistribute", "connected", ..] => {
            proc.redistribute_connected = true;
            true
        }
        ["redistribute", "static", ..] => {
            proc.redistribute_static = true;
            true
        }
        ["redistribute", "bgp", asn_s] => {
            if asn_s.parse::<u32>().is_ok() {
                proc.redistribute_bgp = true;
                return true;
            }
            false
        }
        ["redistribute", "eigrp", src_asn_s, tail @ ..] => {
            let Ok(src_asn) = src_asn_s.parse::<u32>() else {
                return false;
            };
            let mut metric = None;
            let mut route_map = None;
            let mut idx = 0;
            while idx < tail.len() {
                match tail[idx] {
                    "metric" => {
                        let Some(slice) = tail.get(idx + 1..idx + 6) else {
                            return false;
                        };
                        let Some(parsed) = parse_eigrp_seed_metric(slice) else {
                            return false;
                        };
                        metric = Some(parsed);
                        idx += 6;
                    }
                    "route-map" => {
                        let Some(&rm) = tail.get(idx + 1) else {
                            return false;
                        };
                        route_map = Some(rm.to_string());
                        ios_family::push_ref(
                            refs,
                            StructureKind::RoutePolicy,
                            rm,
                            format!("router eigrp {} redistribute eigrp {src_asn}", proc.asn),
                            line,
                        );
                        idx += 2;
                    }
                    _ => return false,
                }
            }
            proc.add_redistribute_eigrp(src_asn, EigrpRedistributeEntry { metric, route_map });
            true
        }
        ["eigrp", "stub", tail @ ..] => {
            if let Some(pos) = tail.iter().position(|t| *t == "leak-map")
                && let Some(&rm) = tail.get(pos + 1)
            {
                ios_family::push_ref(
                    refs,
                    StructureKind::RoutePolicy,
                    rm,
                    format!("router eigrp {} eigrp stub leak-map", proc.asn),
                    line,
                );
            }
            // Not stored on `EigrpProcess`; preserve in residual for lossless round-trip.
            false
        }
        ["distribute-list", "prefix", pl, "in" | "out", ..] => {
            ios_family::push_ref(
                refs,
                StructureKind::PrefixList,
                *pl,
                format!("router eigrp {} distribute-list", proc.asn),
                line,
            );
            // Keep in residual so Strict round-trip preserves the StructureRef.
            false
        }
        ["distribute-list", "route-map", rm, "in" | "out", ..] => {
            ios_family::push_ref(
                refs,
                StructureKind::RoutePolicy,
                *rm,
                format!("router eigrp {} distribute-list", proc.asn),
                line,
            );
            false
        }
        ["distribute-list", acl, "in" | "out", ..]
            if *acl != "prefix" && *acl != "route-map" && *acl != "gateway" =>
        {
            ios_family::push_ref(
                refs,
                StructureKind::Ipv4Acl,
                *acl,
                format!("router eigrp {} distribute-list", proc.asn),
                line,
            );
            false
        }
        _ => false,
    }
}

fn emit_ios_eigrp_extras(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    for proc in &model.routing.eigrp_processes {
        if proc.default_metric.is_none() && proc.redistribute_eigrp.is_empty() {
            continue;
        }
        let parent_id = if proc.wide_metrics {
            let router_id = tree.add_child(
                tree.root,
                &format!("router eigrp WIDE_{}", proc.asn),
                true,
                true,
            )?;
            let af_header = if proc.vrf == DEFAULT_VRF {
                format!("address-family ipv4 unicast autonomous-system {}", proc.asn)
            } else {
                format!(
                    "address-family ipv4 unicast vrf {} autonomous-system {}",
                    proc.vrf, proc.asn
                )
            };
            tree.add_child(router_id, &af_header, true, true)?
        } else {
            let router_id =
                tree.add_child(tree.root, &format!("router eigrp {}", proc.asn), true, true)?;
            if proc.vrf == DEFAULT_VRF {
                router_id
            } else {
                tree.add_child(
                    router_id,
                    &format!("address-family ipv4 vrf {}", proc.vrf),
                    true,
                    true,
                )?
            }
        };
        if let Some(m) = proc.default_metric {
            ios_family::add_line_t(
                tree,
                parent_id,
                &format!(
                    "default-metric {} {} {} {} {}",
                    m.bandwidth_kbps, m.delay_tens_usec, m.reliability, m.load, m.mtu
                ),
            )?;
        }
        for (&src_asn, entry) in &proc.redistribute_eigrp {
            let mut line = format!("redistribute eigrp {src_asn}");
            if let Some(m) = entry.metric {
                let _ = write!(
                    line,
                    " metric {} {} {} {} {}",
                    m.bandwidth_kbps, m.delay_tens_usec, m.reliability, m.load, m.mtu
                );
            }
            if let Some(rm) = &entry.route_map {
                let _ = write!(line, " route-map {rm}");
            }
            ios_family::add_line_t(tree, parent_id, &line)?;
        }
    }
    Ok(())
}

fn lower_bgp_neighbor_line(
    rest: &str,
    full_line: &str,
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
        return ios_family::apply_bgp_neighbor_tokens(
            peer_ip,
            &tokens,
            full_line,
            IosDialect::CiscoIos,
            proc,
            refs,
        );
    }

    // Peer-group definition or attribute line: `neighbor <pg> ...`
    if let Some(desc) = tail.strip_prefix("description ") {
        proc.peer_groups
            .entry(peer_s.to_string())
            .or_insert_with(|| BgpPeerGroup::new(peer_s))
            .description = Some(desc.trim().to_string());
        return true;
    }
    let tokens: Vec<&str> = tail.split_whitespace().collect();
    ios_family::apply_bgp_peer_group_tokens(
        peer_s,
        &tokens,
        full_line,
        IosDialect::CiscoIos,
        proc,
        refs,
    )
}

fn canonicalize_top_node(cloned: &mut Tree, id: NodeId) -> Result<(), LowerError> {
    let text = cloned.arena[id].text.as_ref();
    if let Some(rest) = text.strip_prefix("hostname ") {
        let trimmed = rest.trim();
        if trimmed.len() != rest.len() {
            let canonical = format!("hostname {trimmed}");
            cloned.set_text(id, &canonical);
        }
    } else if let Some(rest) = text.strip_prefix("interface ") {
        let canon_if = canonicalize_interface_name_cow(rest);
        if matches!(canon_if, Cow::Owned(_)) || canon_if.len() != rest.len() {
            let canonical = format!("interface {canon_if}");
            if cloned.arena[id].text.as_ref() != canonical {
                cloned.set_text(id, &canonical);
            }
        }
        canonicalize_interface_stanza(cloned, id);
    } else if let Some(rest) = text.strip_prefix("ip vrf ") {
        let name = rest.trim();
        if !name.is_empty() && !name.contains(char::is_whitespace) {
            let canonical = format!("vrf definition {name}");
            cloned.set_text(id, &canonical);
            canonicalize_vrf_stanza(cloned, id)?;
        }
    } else if text.starts_with("vrf definition ") {
        canonicalize_vrf_stanza(cloned, id)?;
    } else if text.starts_with("vlan ") {
        canonicalize_vlan_stanza(cloned, id);
    } else {
        canonicalize_top_acl_and_routing(cloned, id);
    }
    Ok(())
}

fn canonicalize_top_acl_and_routing(cloned: &mut Tree, id: NodeId) {
    let text = cloned.arena[id].text.as_ref();
    if let Some(rest) = text.strip_prefix("ip access-list standard ") {
        let name = rest.trim();
        if !name.is_empty() {
            let canonical = format!("ip access-list extended {name}");
            cloned.set_text(id, &canonical);
            canonicalize_ipv4_acl_stanza(cloned, id, true);
        }
    } else if text.starts_with("ip access-list extended ") {
        canonicalize_ipv4_acl_stanza(cloned, id, false);
    } else if text.starts_with("ipv6 access-list ") {
        canonicalize_ipv6_acl_stanza(cloned, id);
    } else if text.starts_with("ip route ") {
        if let Some(route) = parse_ipv4_static_route(text)
            && let Ok(canonical) = format_ipv4_static_route(&route)
            && cloned.arena[id].text.as_ref() != canonical
        {
            cloned.set_text(id, &canonical);
        }
    } else if text.starts_with("ipv6 route ") {
        if let Some(route) = parse_ipv6_static_route(text)
            && let Ok(canonical) = format_ipv6_static_route(&route)
            && cloned.arena[id].text.as_ref() != canonical
        {
            cloned.set_text(id, &canonical);
        }
    } else if text.starts_with("router ospf ") {
        canonicalize_ospf_stanza(cloned, id);
    } else if text == "router isis" || text.starts_with("router isis ") {
        canonicalize_isis_stanza(cloned, id);
    } else if text.starts_with("router bgp ") {
        canonicalize_bgp_stanza(cloned, id);
    }
}

#[allow(clippy::too_many_arguments)]
fn lower_top_node(
    tree: &Tree,
    top_id: NodeId,
    iface_templates: &BTreeMap<String, (NodeId, Vec<String>)>,
    applied_templates: &mut BTreeSet<String>,
    model: &mut NeutralConfig,
    vendor_ext: &mut Option<Box<hier_config_ir::VendorExtension>>,
    consumed: &mut ConsumedNodes,
    pending_ospf_costs: &mut Vec<(String, u32, NodeId)>,
    pending_ospf_areas: &mut Vec<(String, String, u32, NodeId)>,
) {
    let text = tree.arena[top_id].text.as_ref();
    if let Some(host) = text.strip_prefix("hostname ") {
        let host = host.trim();
        if !host.is_empty() {
            // Keep first active hostname so duplicate/standby SSO headers cannot overwrite (#9385).
            if model.system.hostname.is_none() {
                model.system.hostname = Some(host.to_string());
            }
            consumed.mark(top_id);
        }
    } else if text.trim() == "redundancy" {
        // Redundancy stanzas (`mode sso`, `main-cpu`, `auto-sync`) have no IR fields;
        // keep them in residual so `to_hconfig()` preserves them losslessly (#9385).
    } else if text.starts_with("vrf definition ") || text.starts_with("ip vrf ") {
        lower_vrf(tree, top_id, model, consumed);
    } else if text.starts_with("vlan ") {
        lower_vlan(tree, top_id, model, consumed);
    } else if tree.arena[top_id].is_leaf() && text.trim() == "spanning-tree extend system-id" {
        model
            .switching_mut()
            .stp
            .get_or_insert_with(StpConfig::default);
        consumed.mark(top_id);
    } else if tree.arena[top_id].is_leaf()
        && (lower_stp_global_line(text, model) || lower_ios_nac_global_line(text, model))
    {
        consumed.mark(top_id);
    } else if text.starts_with("interface ") {
        lower_interface(
            tree,
            top_id,
            iface_templates,
            applied_templates,
            model,
            vendor_ext,
            consumed,
            pending_ospf_costs,
            pending_ospf_areas,
        );
    } else if text.starts_with("ip access-list ") {
        lower_ipv4_acl(tree, top_id, model, consumed);
    } else if text.starts_with("ipv6 access-list ") {
        lower_ipv6_acl(tree, top_id, model, consumed);
    } else if !lower_policy_fwd_top_node(tree, top_id, model, consumed, canonicalize_interface_name)
        && !crate::mpls_codecs::lower_ios_eos_mpls_top_node(tree, top_id, text, model, consumed)
    {
        lower_top_routing_and_secrets(tree, top_id, text, model, consumed);
    }
}

#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
fn lower_top_routing_and_secrets(
    tree: &Tree,
    top_id: NodeId,
    text: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    if let Some(rest) = text.strip_prefix("ip policy-list ") {
        lower_ios_policy_list(tree, top_id, rest.trim(), model, consumed);
        return;
    }
    if let Some(rm_name) = text
        .strip_prefix("ip local policy route-map ")
        .map(str::trim)
    {
        if !rm_name.is_empty() && !rm_name.contains(char::is_whitespace) {
            model.structure_references_mut().push(StructureRef {
                target: StructureId::new(StructureKind::RoutePolicy, rm_name),
                context: "ip local policy route-map".to_string(),
                line_text: Some(text.to_string()),
            });
        }
        return;
    }
    if text.starts_with("ip prefix-list ") {
        if ios_family::lower_prefix_list_line(text, model) {
            consumed.mark(top_id);
            if let Some(pl_name) = text
                .strip_prefix("ip prefix-list ")
                .and_then(|r| r.split_whitespace().next())
            {
                consumed.record_definition(
                    StructureId::new(StructureKind::PrefixList, pl_name),
                    top_id,
                );
            }
        } else if !tree.arena[top_id].children.is_empty() {
            let pl_name = text.trim_start_matches("ip prefix-list ").trim();
            if !pl_name.is_empty() && !pl_name.contains(char::is_whitespace) {
                let mut all_ok = true;
                let mut any_ok = false;
                for cid in tree.arena[top_id].children.iter() {
                    let ctext = tree.arena[cid].text.trim();
                    let synthetic = format!("ip prefix-list {pl_name} {ctext}");
                    if ios_family::lower_prefix_list_line(&synthetic, model) {
                        consumed.mark(cid);
                        any_ok = true;
                    } else {
                        all_ok = false;
                    }
                }
                if any_ok {
                    consumed.record_definition(
                        StructureId::new(StructureKind::PrefixList, pl_name),
                        top_id,
                    );
                }
                if all_ok {
                    consumed.mark(top_id);
                }
            }
        }
    } else if text.starts_with("ip extcommunity-list ") {
        if let Some(name) =
            ios_family::lower_extcommunity_list_line(text, IosDialect::CiscoIos, model)
        {
            consumed.mark(top_id);
            consumed
                .record_definition(StructureId::new(StructureKind::CommunityList, name), top_id);
        }
    } else if text.starts_with("ip community-list ") {
        if ios_family::lower_community_list_line(text, IosDialect::CiscoIos, model) {
            consumed.mark(top_id);
            let tokens: Vec<&str> = text
                .trim_start_matches("ip community-list ")
                .split_whitespace()
                .collect();
            let cl_name = match tokens.as_slice() {
                ["standard" | "expanded", name, ..] | [name, ..] => Some(*name),
                _ => None,
            };
            if let Some(name) = cl_name {
                consumed.record_definition(
                    StructureId::new(StructureKind::CommunityList, name),
                    top_id,
                );
            }
        }
    } else if text.starts_with("ip as-path access-list ") {
        if ios_family::lower_as_path_list_line(text, model) {
            consumed.mark(top_id);
            if let Some(ap_name) = text
                .strip_prefix("ip as-path access-list ")
                .and_then(|r| r.split_whitespace().next())
            {
                consumed.record_definition(
                    StructureId::new(StructureKind::AsPathAccessList, ap_name),
                    top_id,
                );
            }
        }
    } else if text.starts_with("route-map ") {
        ios_family::lower_route_map_stanza(
            tree,
            top_id,
            tree.arena[top_id].text.as_ref(),
            IosDialect::CiscoIos,
            model,
            consumed,
        );
    } else if text.starts_with("track ") {
        if ios_family::lower_track_line(text, IosDialect::CiscoIos, model) {
            consumed.mark(top_id);
        }
    } else if text.starts_with("router ") {
        lower_top_router_protocol(tree, top_id, text, model, consumed);
    } else if text.starts_with("ip route ") {
        if lower_ipv4_static_route(text, model) {
            consumed.mark(top_id);
        }
    } else if text.starts_with("ipv6 route ") {
        if lower_ipv6_static_route(text, model) {
            consumed.mark(top_id);
        }
    } else if lower_secret(text, model) {
        consumed.mark(top_id);
    }
}

fn lower_top_router_protocol(
    tree: &Tree,
    top_id: NodeId,
    text: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    if text.starts_with("router ospf ") {
        lower_ospf_process(tree, top_id, model, consumed);
    } else if text == "router isis" || text.starts_with("router isis ") {
        lower_isis_process(tree, top_id, model, consumed);
    } else if text.starts_with("router bgp ") {
        lower_bgp_process(tree, top_id, model, consumed);
    }
}

fn emit_bgp_processes(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    let mut by_as: BTreeMap<u32, Vec<&BgpProcess>> = BTreeMap::new();
    for proc in &model.routing.bgp_processes {
        by_as.entry(proc.local_as).or_default().push(proc);
    }

    let default_ospf_id = model
        .routing
        .ospf_processes
        .first()
        .map_or("1", |p| p.process_id.as_str());

    for (local_as, procs) in by_as {
        let bgp_id = tree.add_child(tree.root, &format!("router bgp {local_as}"), true, true)?;
        for proc in procs {
            let parent_id = if proc.vrf == DEFAULT_VRF {
                bgp_id
            } else {
                tree.add_child(
                    bgp_id,
                    &format!("address-family ipv4 vrf {}", proc.vrf),
                    true,
                    true,
                )?
            };
            let default_eigrp_asn = model
                .routing
                .eigrp_processes
                .iter()
                .find(|p| p.vrf == proc.vrf)
                .or_else(|| model.routing.eigrp_processes.first())
                .map_or(1, |p| p.asn);
            emit_bgp_process_body(tree, parent_id, proc, default_ospf_id, default_eigrp_asn)?;
        }
    }
    Ok(())
}

fn emit_bgp_bestpath_knobs(
    tree: &mut Tree,
    parent_id: NodeId,
    proc: &BgpProcess,
) -> Result<(), RenderError> {
    if proc.multipath_relax {
        tree.add_child(
            parent_id,
            "bgp bestpath as-path multipath-relax",
            true,
            true,
        )?;
    }
    if proc.bestpath_med_missing_as_worst {
        tree.add_child(parent_id, "bgp bestpath med missing-as-worst", true, true)?;
    }
    if proc.deterministic_med {
        tree.add_child(parent_id, "bgp deterministic-med", true, true)?;
    }
    if proc.always_compare_med {
        tree.add_child(parent_id, "bgp always-compare-med", true, true)?;
    }
    if proc.auto_summary {
        tree.add_child(parent_id, "auto-summary", true, true)?;
    }
    Ok(())
}

fn emit_bgp_process_knobs(
    tree: &mut Tree,
    parent_id: NodeId,
    proc: &BgpProcess,
) -> Result<(), RenderError> {
    if let Some(rid) = proc.router_id {
        ios_family::add_line_t(tree, parent_id, &format!("bgp router-id {rid}"))?;
    }
    if let Some(cid) = proc.confederation_id {
        ios_family::add_line_t(
            tree,
            parent_id,
            &format!("bgp confederation identifier {cid}"),
        )?;
    }
    if !proc.confederation_peers.is_empty() {
        let peers = proc
            .confederation_peers
            .iter()
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join(" ");
        ios_family::add_line_t(tree, parent_id, &format!("bgp confederation peers {peers}"))?;
    }
    for dyn_range in &proc.dynamic_peer_ranges {
        ios_family::add_line_t(
            tree,
            parent_id,
            &format!(
                "bgp listen range {} peer-group {}",
                dyn_range.listen_range, dyn_range.peer_group
            ),
        )?;
    }
    emit_bgp_bestpath_knobs(tree, parent_id, proc)?;
    for inj in &proc.conditional_injections {
        let line = if inj.copy_attributes {
            format!(
                "bgp inject-map {} exist-map {} copy-attributes",
                inj.inject_map, inj.exist_map
            )
        } else {
            format!(
                "bgp inject-map {} exist-map {}",
                inj.inject_map, inj.exist_map
            )
        };
        ios_family::add_line_t(tree, parent_id, &line)?;
    }
    if proc.redistribute_internal {
        tree.add_child(parent_id, "bgp redistribute-internal", true, true)?;
    }
    if let Some(limit) = proc.maxas_limit {
        ios_family::add_line_t(tree, parent_id, &format!("bgp maxas-limit {limit}"))?;
    }
    if let Some(lp) = proc.default_local_preference {
        ios_family::add_line_t(
            tree,
            parent_id,
            &format!("bgp default local-preference {lp}"),
        )?;
    }
    if proc.distance_ebgp.is_some() || proc.distance_ibgp.is_some() || proc.distance_local.is_some()
    {
        let ebgp = proc.distance_ebgp.unwrap_or(20);
        let ibgp = proc.distance_ibgp.unwrap_or(200);
        let local = proc.distance_local.unwrap_or(200);
        ios_family::add_line_t(
            tree,
            parent_id,
            &format!("distance bgp {ebgp} {ibgp} {local}"),
        )?;
    }
    Ok(())
}

fn emit_bgp_process_body(
    tree: &mut Tree,
    parent_id: NodeId,
    proc: &BgpProcess,
    default_ospf_id: &str,
    default_eigrp_asn: u32,
) -> Result<(), RenderError> {
    emit_bgp_process_knobs(tree, parent_id, proc)?;
    for pg in proc.peer_groups.values() {
        ios_family::emit_bgp_peer_group(tree, parent_id, pg, IosDialect::CiscoIos)?;
    }
    for nbr in proc.neighbors.values() {
        let pg = nbr
            .peer_group
            .as_deref()
            .and_then(|name| proc.peer_groups.get(name));
        ios_family::emit_bgp_neighbor(tree, parent_id, nbr, pg, IosDialect::CiscoIos)?;
    }
    for prefix in &proc.networks {
        let rm_suffix = proc
            .network_policies
            .get(prefix)
            .map_or_else(String::new, |rm| format!(" route-map {rm}"));
        let line = match prefix {
            IpPrefix::V4(v4) => {
                let c = v4.canonical();
                format!("network {} mask {}{rm_suffix}", c.addr(), c.mask())
            }
            IpPrefix::V6(v6) => format!("network {v6}{rm_suffix}"),
        };
        ios_family::add_line_t(tree, parent_id, &line)?;
    }
    for agg in &proc.aggregates {
        let suffix = if agg.summary_only {
            " summary-only"
        } else {
            ""
        };
        let line = match agg.prefix {
            IpPrefix::V4(v4) => {
                let c = v4.canonical();
                format!("aggregate-address {} {}{suffix}", c.addr(), c.mask())
            }
            IpPrefix::V6(v6) => format!("aggregate-address {v6}{suffix}"),
        };
        ios_family::add_line_t(tree, parent_id, &line)?;
    }
    if let Some(mp) = proc.maximum_paths {
        ios_family::add_line_t(tree, parent_id, &format!("maximum-paths {mp}"))?;
    } else if let Some(mp) = proc.maximum_paths_ebgp {
        ios_family::add_line_t(tree, parent_id, &format!("maximum-paths {mp}"))?;
    }
    if let Some(mp) = proc.maximum_paths_ibgp {
        ios_family::add_line_t(tree, parent_id, &format!("maximum-paths ibgp {mp}"))?;
    }
    if let Some(mp) = proc.maximum_paths_eibgp {
        ios_family::add_line_t(tree, parent_id, &format!("maximum-paths eibgp {mp}"))?;
    }
    emit_bgp_redistributions(tree, parent_id, proc, default_ospf_id, default_eigrp_asn)?;
    crate::ipv6_routing_codecs::emit_ios_eos_bgp_ipv6_af(tree, parent_id, proc, true, true)
}

fn emit_bgp_redistributions(
    tree: &mut Tree,
    parent_id: NodeId,
    proc: &BgpProcess,
    default_ospf_id: &str,
    default_eigrp_asn: u32,
) -> Result<(), RenderError> {
    if proc.redistribute_connected {
        let line = proc.redistribute_connected_policy.as_ref().map_or_else(
            || "redistribute connected".to_string(),
            |rm| format!("redistribute connected route-map {rm}"),
        );
        ios_family::add_line_t(tree, parent_id, &line)?;
    }
    if proc.redistribute_static {
        let line = proc.redistribute_static_policy.as_ref().map_or_else(
            || "redistribute static".to_string(),
            |rm| format!("redistribute static route-map {rm}"),
        );
        ios_family::add_line_t(tree, parent_id, &line)?;
    }
    if proc.redistribute_ospf {
        let line = proc.redistribute_ospf_policy.as_ref().map_or_else(
            || format!("redistribute ospf {default_ospf_id}"),
            |rm| format!("redistribute ospf {default_ospf_id} route-map {rm}"),
        );
        ios_family::add_line_t(tree, parent_id, &line)?;
    }
    if proc.redistribute_rip {
        let line = proc.redistribute_rip_policy.as_ref().map_or_else(
            || "redistribute rip".to_string(),
            |rm| format!("redistribute rip route-map {rm}"),
        );
        ios_family::add_line_t(tree, parent_id, &line)?;
    }
    if proc.redistribute_eigrp {
        let line = proc.redistribute_eigrp_policy.as_ref().map_or_else(
            || format!("redistribute eigrp {default_eigrp_asn}"),
            |rm| format!("redistribute eigrp {default_eigrp_asn} route-map {rm}"),
        );
        ios_family::add_line_t(tree, parent_id, &line)?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// IS-IS lowering and canonical emission
// ---------------------------------------------------------------------------

fn canonicalize_isis_stanza(tree: &mut Tree, isis_id: NodeId) {
    let child_ids: Vec<NodeId> = tree.arena[isis_id].children.iter().collect();
    for cid in child_ids {
        let text = tree.arena[cid].text.trim().to_string();
        if text == "is-type level-1-2" {
            tree.delete_child(cid);
        }
    }
}

fn parse_ios_isis_header(text: &str) -> Option<(String, Option<String>)> {
    if text == "router isis" {
        return Some((String::new(), None));
    }
    let rest = text.strip_prefix("router isis ")?;
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    match tokens.as_slice() {
        [tag] => Some(((*tag).to_string(), None)),
        ["vrf", vrf] => Some((String::new(), Some((*vrf).to_string()))),
        [tag, "vrf", vrf] => Some(((*tag).to_string(), Some((*vrf).to_string()))),
        _ => None,
    }
}

fn lower_isis_process(
    tree: &Tree,
    isis_id: NodeId,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let text = tree.arena[isis_id].text.as_ref().trim();
    let Some((tag, inline_vrf)) = parse_ios_isis_header(text) else {
        return;
    };

    consumed.mark(isis_id);
    let mut proc = IsisProcess::new(tag);
    if let Some(vrf_name) = inline_vrf {
        ios_family::push_ref(
            model.structure_references_mut(),
            StructureKind::Vrf,
            &vrf_name,
            format!("router isis {} vrf", proc.tag),
            text,
        );
        proc.vrf = vrf_name;
    }

    for child_id in tree.arena[isis_id].children.iter() {
        let child = tree.arena[child_id].text.trim();
        if lower_isis_child(child, &mut proc, model) {
            consumed.mark(child_id);
        } else if child == "address-family ipv6" || child == "address-family ipv6 unicast" {
            proc.ipv6_enabled = true;
            consumed.mark(child_id);
            lower_isis_ipv6_af(tree, child_id, &mut proc, model, consumed);
        } else if child.starts_with("address-family ") {
            for grand_id in tree.arena[child_id].children.iter() {
                let grand = tree.arena[grand_id].text.trim();
                if grand.starts_with("redistribute ") {
                    record_isis_route_map_refs(grand, &proc.tag, "redistribute", model);
                } else if grand.starts_with("fast-reroute per-prefix ") {
                    record_isis_route_map_refs(grand, &proc.tag, "fast-reroute", model);
                }
            }
        }
    }

    model.routing.isis_processes.push(proc);
}

fn lower_isis_ipv6_af(
    tree: &Tree,
    af_id: NodeId,
    proc: &mut IsisProcess,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    for grand_id in tree.arena[af_id].children.iter() {
        let grand = tree.arena[grand_id].text.trim();
        if grand == "exit-address-family" {
            consumed.mark(grand_id);
        } else if grand == "multi-topology" {
            proc.ipv6_multi_topology = true;
            consumed.mark(grand_id);
        } else if let Some(summary) = parse_ios_isis_summary(grand, true) {
            proc.summary_addresses.push(summary);
            consumed.mark(grand_id);
        } else if grand.starts_with("redistribute ") {
            if lower_isis_redistribute(grand, IsisAddressFamily::Ipv6, proc, model) {
                consumed.mark(grand_id);
            } else {
                record_isis_route_map_refs(grand, &proc.tag, "redistribute", model);
            }
        } else if grand.starts_with("fast-reroute per-prefix ") {
            record_isis_route_map_refs(grand, &proc.tag, "fast-reroute", model);
        }
    }
}

fn parse_ios_isis_metric_style(child: &str) -> Option<IsisMetricStyle> {
    let rest = child.strip_prefix("metric-style ")?;
    let first = rest.split_whitespace().next()?;
    match first {
        "narrow" => Some(IsisMetricStyle::Narrow),
        "wide" => Some(IsisMetricStyle::Wide),
        "transition" => Some(IsisMetricStyle::Transition),
        _ => None,
    }
}

fn parse_ios_isis_summary(line: &str, ipv6: bool) -> Option<IsisSummaryAddress> {
    let rest = line
        .strip_prefix("summary-address ")
        .or_else(|| line.strip_prefix("summary-prefix "))?;
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    if ipv6 {
        let pfx: Ipv6Prefix = tokens.first()?.parse().ok()?;
        let level = tokens
            .get(1)
            .and_then(|t| ios_family::parse_isis_level(t))
            .unwrap_or(IsisLevel::Level2);
        return Some(IsisSummaryAddress {
            prefix: IpPrefix::V6(pfx.canonical()),
            level,
        });
    }
    if let Some(first) = tokens.first()
        && let Ok(pfx) = first.parse::<Ipv4Prefix>()
    {
        let level = tokens
            .get(1)
            .and_then(|t| ios_family::parse_isis_level(t))
            .unwrap_or(IsisLevel::Level2);
        return Some(IsisSummaryAddress {
            prefix: IpPrefix::V4(pfx.canonical()),
            level,
        });
    }
    if tokens.len() >= 2
        && let Ok(ip) = tokens[0].parse::<Ipv4Addr>()
        && let Ok(mask) = tokens[1].parse::<Ipv4Addr>()
        && let Some(pfx_len) = ipv4_mask_to_prefix_len(mask)
        && let Ok(pfx) = Ipv4Prefix::new(ip, pfx_len)
    {
        let level = tokens
            .get(2)
            .and_then(|t| ios_family::parse_isis_level(t))
            .unwrap_or(IsisLevel::Level2);
        return Some(IsisSummaryAddress {
            prefix: IpPrefix::V4(pfx.canonical()),
            level,
        });
    }
    None
}

fn ipv4_mask_to_prefix_len(mask: Ipv4Addr) -> Option<u8> {
    let bits = u32::from(mask);
    let len = bits.leading_ones();
    let expected = if len == 0 { 0 } else { !0u32 << (32 - len) };
    (bits == expected).then(|| u8::try_from(len).ok()).flatten()
}

fn parse_ios_isis_l2_to_l1_leak(
    tokens: &[&str],
    default_af: IsisAddressFamily,
    proc: &mut IsisProcess,
    model: &mut NeutralConfig,
    line: &str,
) -> bool {
    // Matches forms:
    //   redistribute isis [ip|ipv6] level-2 into level-1 [route-map RM | distribute-list ...]
    let mut idx = 2; // after "redistribute", "isis"
    let mut af = default_af;
    if tokens.get(idx) == Some(&"ip") {
        af = IsisAddressFamily::Ipv4;
        idx += 1;
    } else if tokens.get(idx) == Some(&"ipv6") {
        af = IsisAddressFamily::Ipv6;
        idx += 1;
    }
    if tokens.get(idx..idx + 3) != Some(&["level-2", "into", "level-1"][..]) {
        return false;
    }
    idx += 3;
    let mut policy = IsisL2ToL1LeakPolicy {
        address_family: af,
        ..IsisL2ToL1LeakPolicy::default()
    };
    while idx < tokens.len() {
        match tokens[idx] {
            "route-map" if idx + 1 < tokens.len() => {
                let name = tokens[idx + 1];
                policy.route_map = Some(name.to_string());
                ios_family::push_ref(
                    model.structure_references_mut(),
                    StructureKind::RoutePolicy,
                    name,
                    format!("router isis {} redistribute", proc.tag),
                    line,
                );
                idx += 2;
            }
            "distribute-list" if idx + 2 < tokens.len() && tokens[idx + 1] == "prefix-list" => {
                let name = tokens[idx + 2];
                policy.prefix_list = Some(name.to_string());
                ios_family::push_ref(
                    model.structure_references_mut(),
                    StructureKind::PrefixList,
                    name,
                    format!("router isis {} redistribute", proc.tag),
                    line,
                );
                idx += 3;
            }
            "distribute-list" if idx + 1 < tokens.len() => {
                let name = tokens[idx + 1];
                policy.acl = Some(name.to_string());
                idx += 2;
            }
            _ => idx += 1,
        }
    }
    proc.l2_to_l1_leaks.push(policy);
    true
}

fn parse_ios_isis_redist_tail(
    tokens: &[&str],
    mut idx: usize,
) -> (IsisLevel, Option<u32>, Option<String>) {
    let mut level = IsisLevel::Level2;
    let mut metric = None;
    let mut route_map = None;
    while idx < tokens.len() {
        if let Some(lvl) = ios_family::parse_isis_level(tokens[idx]) {
            level = lvl;
            idx += 1;
        } else if tokens[idx] == "metric" && idx + 1 < tokens.len() {
            metric = tokens[idx + 1].parse::<u32>().ok();
            idx += 2;
        } else if tokens[idx] == "route-map" && idx + 1 < tokens.len() {
            route_map = Some(tokens[idx + 1].to_string());
            idx += 2;
        } else {
            idx += 1;
        }
    }
    (level, metric, route_map)
}

fn lower_isis_redistribute(
    line: &str,
    af: IsisAddressFamily,
    proc: &mut IsisProcess,
    model: &mut NeutralConfig,
) -> bool {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    if tokens.len() < 2 || tokens[0] != "redistribute" {
        return false;
    }
    if tokens[1] == "isis" && parse_ios_isis_l2_to_l1_leak(&tokens, af, proc, model, line) {
        return true;
    }
    record_isis_route_map_refs(line, &proc.tag, "redistribute", model);

    let (protocol, source_process, tail_idx) = match tokens[1] {
        "connected" => {
            if af != IsisAddressFamily::Ipv6 {
                proc.redistribute_connected = true;
                if tokens.len() == 2 {
                    return true;
                }
            }
            (IsisRedistributeProtocol::Connected, None, 2)
        }
        "static" => {
            if af != IsisAddressFamily::Ipv6 {
                proc.redistribute_static = true;
                if tokens.len() == 2 {
                    return true;
                }
            }
            (IsisRedistributeProtocol::Static, None, 2)
        }
        "bgp" => {
            proc.redistribute_bgp = true;
            let (src, next) = match tokens.get(2) {
                Some(t) if t.chars().all(|c| c.is_ascii_digit()) => (Some((*t).to_string()), 3),
                _ => (None, 2),
            };
            (IsisRedistributeProtocol::Bgp, src, next)
        }
        "ospf" | "ospfv3" => {
            proc.redistribute_ospf = true;
            let (src, next) = match tokens.get(2) {
                Some(t) if t.chars().all(|c| c.is_ascii_digit()) => (Some((*t).to_string()), 3),
                _ => (None, 2),
            };
            (IsisRedistributeProtocol::Ospf, src, next)
        }
        "isis" => {
            // Inter-process redistribution: `redistribute isis [<src_tag>] [level-*] [metric M] [route-map RM]`
            let (src, next) = match tokens.get(2) {
                Some(t)
                    if ios_family::parse_isis_level(t).is_none()
                        && *t != "metric"
                        && *t != "route-map"
                        && *t != "ip"
                        && *t != "ipv6" =>
                {
                    (Some((*t).to_string()), 3)
                }
                _ => (None, 2),
            };
            (IsisRedistributeProtocol::Isis, src, next)
        }
        _ => return false,
    };

    let (level, metric, route_map) = parse_ios_isis_redist_tail(&tokens, tail_idx);
    proc.redistributions.push(IsisRedistributeRule {
        protocol,
        source_process,
        level,
        metric,
        route_map,
        address_family: af,
    });
    true
}

fn lower_isis_child(child: &str, proc: &mut IsisProcess, model: &mut NeutralConfig) -> bool {
    if let Some(net_s) = child.strip_prefix("net ")
        && let Some(net) = IsisNetAddress::parse(net_s.trim())
    {
        proc.net_address = Some(net);
        return true;
    }
    if let Some(lvl_s) = child.strip_prefix("is-type ")
        && let Some(level) = ios_family::parse_isis_level(lvl_s.trim())
    {
        proc.level = level;
        return true;
    }
    if let Some(style) = parse_ios_isis_metric_style(child) {
        proc.metric_style = style;
        return true;
    }
    if let Some(summary) = parse_ios_isis_summary(child, false) {
        proc.summary_addresses.push(summary);
        return true;
    }
    if let Some(vrf_s) = child.strip_prefix("vrf ") {
        let vrf_name = vrf_s.trim();
        if !vrf_name.is_empty() && !vrf_name.contains(char::is_whitespace) {
            ios_family::push_ref(
                model.structure_references_mut(),
                StructureKind::Vrf,
                vrf_name,
                format!("router isis {} vrf", proc.tag),
                child,
            );
            proc.vrf = vrf_name.to_string();
            return true;
        }
    }
    if child == "passive-interface default" {
        proc.passive_interface_default = true;
        return true;
    }
    if let Some(iface) = child.strip_prefix("passive-interface ") {
        let name = canonicalize_interface_name(iface.trim());
        if !name.is_empty() {
            proc.passive_interfaces.insert(name);
            return true;
        }
    }
    if let Some(iface) = child.strip_prefix("no passive-interface ") {
        let name = canonicalize_interface_name(iface.trim());
        if !name.is_empty() {
            proc.active_interfaces.insert(name);
            return true;
        }
    }
    if child.starts_with("redistribute ") {
        return lower_isis_redistribute(child, IsisAddressFamily::Ipv4, proc, model);
    }
    if child.starts_with("fast-reroute per-prefix ") {
        record_isis_route_map_refs(child, &proc.tag, "fast-reroute", model);
        return false;
    }
    false
}

fn record_isis_route_map_refs(line: &str, proc_tag: &str, ctx: &str, model: &mut NeutralConfig) {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    for pair in tokens.windows(2) {
        if pair[0] == "route-map" && !pair[1].is_empty() {
            ios_family::push_ref(
                model.structure_references_mut(),
                StructureKind::RoutePolicy,
                pair[1],
                format!("router isis {proc_tag} {ctx}"),
                line,
            );
        }
    }
}

fn format_ios_isis_redist_rule(rule: &IsisRedistributeRule) -> String {
    let mut parts = vec!["redistribute".to_string()];
    match rule.protocol {
        IsisRedistributeProtocol::Connected => parts.push("connected".to_string()),
        IsisRedistributeProtocol::Static => parts.push("static".to_string()),
        IsisRedistributeProtocol::Bgp => {
            parts.push("bgp".to_string());
            if let Some(src) = &rule.source_process {
                parts.push(src.clone());
            }
        }
        IsisRedistributeProtocol::Ospf => {
            parts.push("ospf".to_string());
            if let Some(src) = &rule.source_process {
                parts.push(src.clone());
            }
        }
        IsisRedistributeProtocol::Isis => {
            parts.push("isis".to_string());
            if let Some(src) = &rule.source_process {
                parts.push(src.clone());
            }
        }
    }
    if rule.level != IsisLevel::Level2 {
        parts.push(ios_family::format_isis_level(rule.level, true).to_string());
    }
    if let Some(m) = rule.metric {
        parts.push("metric".to_string());
        parts.push(m.to_string());
    }
    if let Some(rm) = &rule.route_map {
        parts.push("route-map".to_string());
        parts.push(rm.clone());
    }
    parts.join(" ")
}

fn format_ios_isis_leak(leak: &IsisL2ToL1LeakPolicy, ipv6_af: bool) -> String {
    let mut parts = vec![
        "redistribute".to_string(),
        "isis".to_string(),
        if ipv6_af {
            "ipv6".to_string()
        } else {
            "ip".to_string()
        },
        "level-2".to_string(),
        "into".to_string(),
        "level-1".to_string(),
    ];
    if let Some(rm) = &leak.route_map {
        parts.push("route-map".to_string());
        parts.push(rm.clone());
    }
    if let Some(pl) = &leak.prefix_list {
        parts.push("distribute-list".to_string());
        parts.push("prefix-list".to_string());
        parts.push(pl.clone());
    }
    if let Some(acl) = &leak.acl {
        parts.push("distribute-list".to_string());
        parts.push(acl.clone());
    }
    parts.join(" ")
}

fn emit_isis_ipv4_body(
    tree: &mut Tree,
    isis_id: NodeId,
    proc: &IsisProcess,
) -> Result<(), RenderError> {
    for summary in &proc.summary_addresses {
        if let IpPrefix::V4(v4) = summary.prefix {
            let mut line = format!("summary-address {} {}", v4.addr(), v4.mask());
            if summary.level != IsisLevel::Level2 {
                line.push(' ');
                line.push_str(ios_family::format_isis_level(summary.level, true));
            }
            ios_family::add_line_t(tree, isis_id, &line)?;
        }
    }
    let has_v4_conn_rule = proc.redistributions.iter().any(|r| {
        r.address_family != IsisAddressFamily::Ipv6
            && r.protocol == IsisRedistributeProtocol::Connected
    });
    let has_v4_static_rule = proc.redistributions.iter().any(|r| {
        r.address_family != IsisAddressFamily::Ipv6
            && r.protocol == IsisRedistributeProtocol::Static
    });
    if proc.redistribute_connected && !has_v4_conn_rule {
        tree.add_child(isis_id, "redistribute connected", true, true)?;
    }
    if proc.redistribute_static && !has_v4_static_rule {
        tree.add_child(isis_id, "redistribute static", true, true)?;
    }
    for rule in &proc.redistributions {
        if rule.address_family != IsisAddressFamily::Ipv6 {
            let line = format_ios_isis_redist_rule(rule);
            ios_family::add_line_t(tree, isis_id, &line)?;
        }
    }
    for leak in &proc.l2_to_l1_leaks {
        if leak.address_family != IsisAddressFamily::Ipv6 {
            let line = format_ios_isis_leak(leak, false);
            ios_family::add_line_t(tree, isis_id, &line)?;
        }
    }
    Ok(())
}

fn emit_isis_ipv6_af(
    tree: &mut Tree,
    isis_id: NodeId,
    proc: &IsisProcess,
) -> Result<(), RenderError> {
    let has_v6_content = proc.ipv6_enabled
        || proc.ipv6_multi_topology
        || proc
            .summary_addresses
            .iter()
            .any(|s| matches!(s.prefix, IpPrefix::V6(_)))
        || proc
            .redistributions
            .iter()
            .any(|r| r.address_family == IsisAddressFamily::Ipv6)
        || proc
            .l2_to_l1_leaks
            .iter()
            .any(|l| l.address_family == IsisAddressFamily::Ipv6);
    if !has_v6_content {
        return Ok(());
    }
    let af_id = tree.add_child(isis_id, "address-family ipv6", true, true)?;
    if proc.ipv6_multi_topology {
        tree.add_child(af_id, "multi-topology", true, true)?;
    }
    for summary in &proc.summary_addresses {
        if let IpPrefix::V6(v6) = summary.prefix {
            let mut line = format!("summary-prefix {v6}");
            if summary.level != IsisLevel::Level2 {
                line.push(' ');
                line.push_str(ios_family::format_isis_level(summary.level, true));
            }
            ios_family::add_line_t(tree, af_id, &line)?;
        }
    }
    for rule in &proc.redistributions {
        if rule.address_family == IsisAddressFamily::Ipv6 {
            let line = format_ios_isis_redist_rule(rule);
            ios_family::add_line_t(tree, af_id, &line)?;
        }
    }
    for leak in &proc.l2_to_l1_leaks {
        if leak.address_family == IsisAddressFamily::Ipv6 {
            let line = format_ios_isis_leak(leak, true);
            ios_family::add_line_t(tree, af_id, &line)?;
        }
    }
    tree.add_child(af_id, "exit-address-family", true, true)?;
    Ok(())
}

fn emit_isis_processes(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    for proc in &model.routing.isis_processes {
        let header = if proc.tag.is_empty() || proc.tag == DEFAULT_VRF {
            "router isis".to_string()
        } else {
            format!("router isis {}", proc.tag)
        };
        let isis_id = tree.add_child(tree.root, &header, true, true)?;
        if proc.vrf != DEFAULT_VRF {
            ios_family::add_line_t(tree, isis_id, &format!("vrf {}", proc.vrf))?;
        }
        if let Some(net) = &proc.net_address {
            ios_family::add_line_t(tree, isis_id, &format!("net {net}"))?;
        }
        if proc.level != IsisLevel::Level1_2 {
            ios_family::add_line_t(
                tree,
                isis_id,
                &format!(
                    "is-type {}",
                    ios_family::format_isis_level(proc.level, true)
                ),
            )?;
        }
        if proc.metric_style != IsisMetricStyle::Wide {
            ios_family::add_line_t(
                tree,
                isis_id,
                &format!("metric-style {}", proc.metric_style.as_str()),
            )?;
        }
        if proc.passive_interface_default {
            tree.add_child(isis_id, "passive-interface default", true, true)?;
        }
        for iface in &proc.passive_interfaces {
            ios_family::add_line_t(tree, isis_id, &format!("passive-interface {iface}"))?;
        }
        for iface in &proc.active_interfaces {
            ios_family::add_line_t(tree, isis_id, &format!("no passive-interface {iface}"))?;
        }
        emit_isis_ipv4_body(tree, isis_id, proc)?;
        emit_isis_ipv6_af(tree, isis_id, proc)?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// IOS-XE EVPN VRF route-target stitching (#8816), templates (#5858),
// SSO redundancy headers (#9385), ip policy-list (#8761), VRF crypto
// keyring/ISAKMP (#8104), and ZBFW ACL / CBAC inspection (#1260, #1296)
// ---------------------------------------------------------------------------

/// Parses an IOS/IOS-XE VRF `route-target` value, stripping optional trailing
/// `stitching` keyword used in EVPN VRF stitching (#8816).
fn parse_ios_route_target_value(raw: &str) -> Option<String> {
    let toks: Vec<&str> = raw.split_whitespace().collect();
    match toks.as_slice() {
        [rt] | [rt, "stitching"] if !rt.is_empty() => Some((*rt).to_string()),
        _ => None,
    }
}

/// Collects IOS-XE `template <name>` stanzas for `source template <name>` inheritance (#5858).
fn collect_ios_interface_templates(tree: &Tree) -> BTreeMap<String, (NodeId, Vec<String>)> {
    let mut out = BTreeMap::new();
    for top_id in tree.arena[tree.root].children.iter() {
        let text = tree.arena[top_id].text.trim();
        let Some(name) = text.strip_prefix("template ").map(str::trim) else {
            continue;
        };
        if name.is_empty() || name.contains(char::is_whitespace) {
            continue;
        }
        let lines: Vec<String> = tree.arena[top_id]
            .children
            .iter()
            .map(|cid| tree.arena[cid].text.trim().to_string())
            .collect();
        out.insert(name.to_string(), (top_id, lines));
    }
    out
}

fn consume_applied_ios_templates(
    tree: &Tree,
    templates: &BTreeMap<String, (NodeId, Vec<String>)>,
    applied: &BTreeSet<String>,
    consumed: &mut ConsumedNodes,
) {
    for tpl_name in applied {
        if let Some((node_id, _)) = templates.get(tpl_name) {
            consumed.mark_subtree(tree, *node_id);
        }
    }
}

/// Detects duplicate/standby IOS-XE SSO / WLC config section headers so standby
/// dumps do not overwrite primary hostname or interfaces (#9385).
fn is_ios_sso_standby_separator(line: &str, saw_primary_config: bool) -> bool {
    if !saw_primary_config {
        return false;
    }
    let lower = line.to_ascii_lowercase();
    lower.starts_with("standby configuration")
        || lower.starts_with("current configuration")
        || lower.starts_with("building configuration")
        || lower.starts_with("--- standby")
}

/// Lowers IOS `ip policy-list <name> permit|deny` stanzas into [`RoutePolicy`]
/// and records prefix-list / ACL / community / AS-path structure references (#8761).
fn lower_ios_policy_list(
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
    let mut refs = Vec::new();
    let mut all_ok = true;
    for cid in tree.arena[top_id].children.iter() {
        let line = tree.arena[cid].text.trim();
        if ios_family::lower_route_map_child(line, name, IosDialect::CiscoIos, &mut stmt, &mut refs)
        {
            consumed.mark(cid);
        } else {
            all_ok = false;
        }
    }
    if all_ok {
        consumed.mark(top_id);
    }
    model.structure_references_mut().extend(refs);
    model
        .defined_structures_mut()
        .insert(StructureId::new(StructureKind::RoutePolicy, name));
    consumed.record_definition(StructureId::new(StructureKind::RoutePolicy, name), top_id);
    let pol = model
        .policy_mut()
        .route_policies
        .entry(name.to_string())
        .or_insert_with(|| RoutePolicy {
            name: name.to_string(),
            statements: Vec::new(),
        });
    pol.statements.push(stmt);
}

/// Resolves VRF-scoped `crypto keyring <name> [vrf <vrf>]` definitions,
/// `crypto isakmp profile <prof>` keyring/VRF references, and `crypto ipsec profile`
/// PSK auto-binding onto tunnel interfaces (#8104).
fn lower_ios_crypto_keyring_and_isakmp(tree: &Tree, model: &mut NeutralConfig) {
    let mut keyrings: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut keyring_psks: BTreeMap<(String, String), Vec<(String, String)>> = BTreeMap::new();
    collect_ios_crypto_keyrings(tree, model, &mut keyrings, &mut keyring_psks);
    let isakmp_resolved = resolve_ios_isakmp_profiles(tree, model, &keyrings);
    let ipsec_to_isakmp = collect_ios_ipsec_profile_map(tree);
    bind_ios_tunnel_keyring_psks(model, &ipsec_to_isakmp, &isakmp_resolved, &keyring_psks);
}

fn collect_ios_crypto_keyrings(
    tree: &Tree,
    model: &mut NeutralConfig,
    keyrings: &mut BTreeMap<String, BTreeSet<String>>,
    keyring_psks: &mut BTreeMap<(String, String), Vec<(String, String)>>,
) {
    for top_id in tree.arena[tree.root].children.iter() {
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
            ios_family::push_ref(
                model.structure_references_mut(),
                StructureKind::Vrf,
                vrf,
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

fn resolve_ios_isakmp_profiles(
    tree: &Tree,
    model: &mut NeutralConfig,
    keyrings: &BTreeMap<String, BTreeSet<String>>,
) -> BTreeMap<String, (String, String)> {
    let mut isakmp_resolved: BTreeMap<String, (String, String)> = BTreeMap::new();
    for top_id in tree.arena[tree.root].children.iter() {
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
                ios_family::push_ref(
                    model.structure_references_mut(),
                    StructureKind::Vrf,
                    vrf,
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
                    model.structure_references_mut().push(StructureRef {
                        target: StructureId::new(StructureKind::Vrf, vrf),
                        context: format!("crypto isakmp profile {prof_name} keyring {kr_name}"),
                        line_text: Some(format!("keyring {kr_name}")),
                    });
                }
                isakmp_resolved.insert(prof_name.to_string(), (kr_name, vrf.to_string()));
            }
        }
    }
    isakmp_resolved
}

fn collect_ios_ipsec_profile_map(tree: &Tree) -> BTreeMap<String, String> {
    let mut ipsec_to_isakmp: BTreeMap<String, String> = BTreeMap::new();
    for top_id in tree.arena[tree.root].children.iter() {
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

fn bind_ios_tunnel_keyring_psks(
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
fn lower_ios_cbac_inspection(
    tree: &Tree,
    model: &mut NeutralConfig,
    vendor_ext: &mut Option<Box<hier_config_ir::VendorExtension>>,
    consumed: &mut ConsumedNodes,
) {
    for top_id in tree.arena[tree.root].children.iter() {
        let text = tree.arena[top_id].text.trim();
        let Some(rest) = text.strip_prefix("ip inspect name ") else {
            continue;
        };
        let toks: Vec<&str> = rest.split_whitespace().collect();
        if toks.len() >= 2 {
            let group_name = toks[0];
            let proto = toks[1].to_ascii_lowercase();
            vendor_ext
                .get_or_insert_with(|| {
                    Box::new(hier_config_ir::VendorExtension::for_platform(
                        Platform::CiscoIos,
                    ))
                })
                .data_mut()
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

fn emit_ios_cbac_groups(
    tree: &mut Tree,
    vendor_ext: Option<&hier_config_ir::VendorExtension>,
) -> Result<(), RenderError> {
    let Some(ext) = vendor_ext else {
        return Ok(());
    };
    for grp in ext.data().cbac_groups.values() {
        for proto in &grp.protocols {
            tree.add_child(
                tree.root,
                &format!("ip inspect name {} {proto}", grp.name),
                true,
                true,
            )?;
        }
    }
    Ok(())
}

pub(crate) fn lower_ios_urpf_line(trimmed: &str, iface: &mut NeutralInterface) -> bool {
    ios_family::lower_urpf_line(trimmed, iface, IosDialect::CiscoIos)
}

pub(crate) fn emit_ios_urpf_line(
    tree: &mut Tree,
    iface_id: NodeId,
    iface: &NeutralInterface,
    dedup: bool,
) -> Result<(), RenderError> {
    ios_family::emit_urpf_line(tree, iface_id, iface, IosDialect::CiscoIos, dedup)
}
