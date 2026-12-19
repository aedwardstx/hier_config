//! Bidirectional Cisco IOS / IOS-XE [`PlatformCodec`] implementation.
//!
//! Covers tree canonicalization (interface name expansion, ACL port alias
//! normalization, VRF/ACL header unification), lowering to [`NeutralConfig`]
//! with [`ConsumedNodes`] tracking, and canonical Cisco IOS [`Tree`] emission.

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
    IsisAddressFamily, IsisInterfaceConfig, IsisL2ToL1LeakPolicy, IsisLevel, IsisMetricStyle,
    IsisNetAddress, IsisNetworkType, IsisProcess, IsisRedistributeProtocol, IsisRedistributeRule,
    IsisSummaryAddress,
};
use hier_config_ir::primitives::{
    IpPrefix, IpProtocol, Ipv4Prefix, Ipv6Prefix, PortRange, TcpFlags,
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
    NeutralInterface, NeutralVlan, NeutralVrf, PrefixList, PrefixListEntry, RoutePolicy,
    RoutePolicyAction, RoutePolicyStatement, StaticRoute, StaticRouteNextHop, StructureId,
    StructureKind, StructureRef, SwitchportMode, UrpfMode,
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

        attach_pending_iface_ospf(&mut model, consumed, pending_ospf_costs, pending_ospf_areas);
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
        emit_vrfs(&mut tree, model)?;
        emit_vlans(&mut tree, model)?;
        emit_stp_global(&mut tree, model, false)?;
        if model.stp().is_some_and(|s| s.mode != StpMode::Disabled) {
            tree.add_child(tree.root, "spanning-tree extend system-id", true, true)?;
        }
        emit_ios_nac_global(&mut tree, model)?;
        emit_ipv4_acls(&mut tree, model)?;
        emit_ipv6_acls(&mut tree, model)?;
        emit_prefix_lists(&mut tree, model)?;
        emit_community_lists(&mut tree, model)?;
        emit_as_path_lists(&mut tree, model)?;
        emit_route_policies(&mut tree, model)?;
        crate::ospf_vrf_codecs::emit_ios_eos_bfd_templates(&mut tree, model, true)?;
        emit_interfaces(&mut tree, model, vendor_ext)?;
        emit_ospf_processes(&mut tree, model)?;
        crate::ipv6_routing_codecs::emit_ios_eos_ospfv3_processes(&mut tree, model, true)?;
        emit_isis_processes(&mut tree, model)?;
        crate::eigrp_rip_codecs::emit_eigrp_and_rip_processes(&mut tree, model, true)?;
        emit_ios_eigrp_extras(&mut tree, model)?;
        emit_bgp_processes(&mut tree, model)?;
        emit_track_objects(&mut tree, model)?;
        emit_static_routes(&mut tree, model)?;
        emit_policy_fwd(&mut tree, model)?;
        emit_ios_cbac_groups(&mut tree, vendor_ext)?;
        emit_ios_qos_class_maps(&mut tree, model)?;
        crate::firewall_codecs::emit_ios_zbfw(&mut tree, model)?;
        crate::emit_platform_management_and_ext(self.platform(), model, vendor_ext, &mut tree)?;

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
                tree.add_child(vrf_id, &format!("route-target import {rt}"), true, true)?;
                tree.add_child(vrf_id, &format!("route-target export {rt}"), true, true)?;
                tree.delete_child(child_id);
            }
        } else if is_vrf_address_family_header(&text) {
            let gc_ids: Vec<NodeId> = tree.arena[child_id].children.iter().collect();
            for gc_id in gc_ids {
                let gc_text = tree.arena[gc_id].text.to_string();
                if let Some(rt) = gc_text.strip_prefix("route-target both ") {
                    let rt = rt.trim();
                    if !rt.is_empty() {
                        tree.add_child(child_id, &format!("route-target import {rt}"), true, true)?;
                        tree.add_child(child_id, &format!("route-target export {rt}"), true, true)?;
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
        refs.push(StructureRef {
            target: StructureId::new(StructureKind::Vrf, vrf_name),
            context: format!("vrf {vrf_name} {canonical_af}"),
            line_text: Some(canonical_af.to_string()),
        });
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
            refs.push(StructureRef {
                target: StructureId::new(StructureKind::Vrf, vrf_name),
                context: format!("vrf {vrf_name} {canonical_af}"),
                line_text: Some(canonical_af.to_string()),
            });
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
            refs.push(StructureRef {
                target: StructureId::new(StructureKind::Vrf, &vrf_name),
                context: format!("interface {} vrf", iface.name),
                line_text: Some(child.to_string()),
            });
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
    lower_interface_isis(trimmed, iface)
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
        refs.push(StructureRef {
            target: StructureId::new(StructureKind::Interface, &bundle),
            context: format!("interface {} bundle_id", iface.name),
            line_text: Some(child.to_string()),
        });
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

fn emit_ios_qos_class_maps(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    let Some(qos_maps) = model.services.as_deref().map(|s| &s.qos_class_maps) else {
        return Ok(());
    };
    for cm in qos_maps.values() {
        let mode_str = match cm.match_mode {
            hier_config_ir::QosClassMatchMode::MatchAll => "match-all",
            hier_config_ir::QosClassMatchMode::MatchAny => "match-any",
        };
        let hdr = tree.add_child(
            tree.root,
            &format!("class-map {mode_str} {}", cm.name),
            true,
            true,
        )?;
        if let Some(desc) = &cm.description {
            tree.add_child(hdr, &format!("description {desc}"), true, true)?;
        }
        for clause in &cm.clauses {
            match &clause.criterion {
                hier_config_ir::QosMatchCriterion::Dscp(vals) => {
                    let s: Vec<String> = vals
                        .iter()
                        .map(|v| hier_config_ir::format_dscp_value(*v))
                        .collect();
                    tree.add_child(hdr, &format!("match dscp {}", s.join(" ")), true, true)?;
                }
                hier_config_ir::QosMatchCriterion::Cos(vals) => {
                    let s: Vec<String> = vals.iter().map(u8::to_string).collect();
                    tree.add_child(hdr, &format!("match cos {}", s.join(" ")), true, true)?;
                }
                hier_config_ir::QosMatchCriterion::Ipv4AccessGroup(acl) => {
                    tree.add_child(hdr, &format!("match access-group name {acl}"), true, true)?;
                }
                _ => {}
            }
        }
    }
    Ok(())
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
                    refs.push(StructureRef {
                        target: StructureId::new(StructureKind::Ipv4Acl, *acl_name),
                        context: format!("interface {} ingress_ipv4_acl", iface.name),
                        line_text: Some(child.to_string()),
                    });
                    return true;
                }
                "out" => {
                    iface.security_mut().egress_ipv4_acl = Some((*acl_name).to_string());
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
                    iface.security_mut().ingress_ipv6_acl = Some((*acl_name).to_string());
                    refs.push(StructureRef {
                        target: StructureId::new(StructureKind::Ipv6Acl, *acl_name),
                        context: format!("interface {} ingress_ipv6_acl", iface.name),
                        line_text: Some(child.to_string()),
                    });
                    return true;
                }
                "out" => {
                    iface.security_mut().egress_ipv6_acl = Some((*acl_name).to_string());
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
        model.structure_references_mut().push(StructureRef {
            target: StructureId::new(StructureKind::Vrf, &route.vrf),
            context: format!("static_route {}", route.prefix),
            line_text: Some(text.to_string()),
        });
    }
    model.routing.static_routes.push(route);
    true
}

fn lower_ipv6_static_route(text: &str, model: &mut NeutralConfig) -> bool {
    let Some(route) = parse_ipv6_static_route(text) else {
        return false;
    };
    if route.vrf != DEFAULT_VRF {
        model.structure_references_mut().push(StructureRef {
            target: StructureId::new(StructureKind::Vrf, &route.vrf),
            context: format!("static_route {}", route.prefix),
            line_text: Some(text.to_string()),
        });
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
        for af in ["address-family ipv4", "address-family ipv6"] {
            let ctx = format!("vrf {} {af}", vrf.name);
            if model.structure_references.as_deref().is_some_and(|refs| {
                refs.iter()
                    .any(|r| r.target.kind == StructureKind::Vrf && r.context == ctx)
            }) {
                tree.add_child(vrf_id, af, true, true)?;
            }
        }
        crate::ospf_vrf_codecs::emit_ios_vrf_leak_children(tree, vrf_id, &vrf.name, model)?;
    }
    Ok(())
}

fn emit_vlans(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    for vlan in model.vlans().into_iter().flat_map(BTreeMap::values) {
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
            tree.add_child(acl_id, &rendered, true, true)?;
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
            tree.add_child(acl_id, &rendered, true, true)?;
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
            tree.add_child(iface_id, &format!("description {desc}"), true, true)?;
        }
        if let Some(mtu) = iface.mtu {
            tree.add_child(iface_id, &format!("mtu {mtu}"), true, true)?;
        }

        let is_subinterface = canonical_name.contains('.');
        if is_subinterface && let Some(vlan) = iface.native_vlan() {
            tree.add_child(iface_id, &format!("encapsulation dot1Q {vlan}"), true, true)?;
        }

        if let Some(vrf) = iface.vrf() {
            tree.add_child(iface_id, &format!("vrf forwarding {vrf}"), true, true)?;
        }

        for (idx, prefix) in iface.ipv4_addresses().iter().enumerate() {
            let suffix = if idx == 0 { "" } else { " secondary" };
            let line = format!("ip address {} {}{suffix}", prefix.addr(), prefix.mask());
            tree.add_child(iface_id, &line, true, true)?;
        }

        for prefix in iface.ipv6_addresses() {
            tree.add_child(iface_id, &format!("ipv6 address {prefix}"), true, true)?;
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
                tree.add_child(
                    iface_id,
                    &format!("ip ospf {} area {area}", ospf.process_id),
                    true,
                    true,
                )?;
            }
            if let Some(&cost) = ospf.interface_costs.get(&canonical_name) {
                tree.add_child(iface_id, &format!("ip ospf cost {cost}"), true, true)?;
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

        emit_interface_isis(tree, iface_id, iface)?;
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
        tree.add_child(iface_id, &format!("ip inspect {cbac} in"), true, true)?;
    }
    if let Some(cbac) = vendor_ext.and_then(|ve| ve.data().interface_cbac_out.get(canonical_name)) {
        tree.add_child(iface_id, &format!("ip inspect {cbac} out"), true, true)?;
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
        tree.add_child(iface_id, "shutdown", true, true)?;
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
        tree.add_child(
            iface_id,
            &format!("switchport access vlan {vlan}"),
            true,
            true,
        )?;
    }
    if !is_subinterface && let Some(vlan) = iface.native_vlan() {
        tree.add_child(
            iface_id,
            &format!("switchport trunk native vlan {vlan}"),
            true,
            true,
        )?;
    }
    if let Some(allowed) = iface.allowed_vlans() {
        tree.add_child(
            iface_id,
            &format!(
                "switchport trunk allowed vlan {}",
                format_vlan_list(&allowed.to_btree_set())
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
    if let Some(acl) = iface.ingress_ipv4_acl() {
        tree.add_child(iface_id, &format!("ip access-group {acl} in"), true, true)?;
    }
    if let Some(acl) = iface.egress_ipv4_acl() {
        tree.add_child(iface_id, &format!("ip access-group {acl} out"), true, true)?;
    }
    if let Some(acl) = iface.ingress_ipv6_acl() {
        tree.add_child(
            iface_id,
            &format!("ipv6 traffic-filter {acl} in"),
            true,
            true,
        )?;
    }
    if let Some(acl) = iface.egress_ipv6_acl() {
        tree.add_child(
            iface_id,
            &format!("ipv6 traffic-filter {acl} out"),
            true,
            true,
        )?;
    }
    if let Some(svc) = iface.services() {
        if let Some(vid) = svc.voice_vlan {
            tree.add_child(
                iface_id,
                &format!("switchport voice vlan {vid}"),
                true,
                true,
            )?;
        }
        for helper in &svc.dhcp_helpers {
            tree.add_child(
                iface_id,
                &format!("ip helper-address {}", helper.address),
                true,
                true,
            )?;
        }
        if let Some(mode) = &svc.udld_mode {
            tree.add_child(iface_id, &format!("udld port {mode}"), true, true)?;
        }
        if svc.ip_redirects == Some(false) {
            tree.add_child(iface_id, "no ip redirects", true, true)?;
        }
        if svc.ipv6_redirects == Some(false) {
            tree.add_child(iface_id, "no ipv6 redirects", true, true)?;
        }
        if let Some(pol) = &svc.service_policy_in {
            tree.add_child(iface_id, &format!("service-policy input {pol}"), true, true)?;
        }
        if let Some(pol) = &svc.service_policy_out {
            tree.add_child(
                iface_id,
                &format!("service-policy output {pol}"),
                true,
                true,
            )?;
        }
        for flag in &svc.extra_flags {
            tree.add_child(iface_id, flag, true, true)?;
        }
    }
    if let Some(pbr) = iface.pbr_policy() {
        tree.add_child(iface_id, &format!("ip policy route-map {pbr}"), true, true)?;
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

fn attach_pending_iface_ospf(
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
    costs: Vec<(String, u32, NodeId)>,
    areas: Vec<(String, String, u32, NodeId)>,
) {
    for (iface_name, proc_id, area, node_id) in areas {
        if let Some(ospf) = model
            .routing
            .ospf_processes
            .iter_mut()
            .find(|p| p.process_id == proc_id)
        {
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

fn lower_prefix_list_line(text: &str, model: &mut NeutralConfig) -> bool {
    let Some(rest) = text.strip_prefix("ip prefix-list ") else {
        return false;
    };
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    if tokens.len() < 3 {
        return false;
    }
    let name = tokens[0];
    let mut idx = 1;
    let sequence = if tokens.get(idx) == Some(&"seq") {
        let Some(seq_s) = tokens.get(idx + 1) else {
            return false;
        };
        let Ok(seq) = seq_s.parse::<u32>() else {
            return false;
        };
        idx += 2;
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

pub(crate) fn is_cisco_extcommunity_list(cl: &CommunityList) -> bool {
    !cl.entries.is_empty()
        && cl.entries.iter().all(|e| {
            !e.communities.is_empty()
                && e.communities.iter().all(|c| {
                    c.starts_with("rt:") || c.starts_with("soo:") || c.starts_with("extcomm:")
                })
        })
}

fn lower_extcommunity_list_line(text: &str, model: &mut NeutralConfig) -> Option<String> {
    let rest = text.strip_prefix("ip extcommunity-list ")?;
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    let (expanded, name, idx) = match tokens.as_slice() {
        ["standard", name, ..] => (false, *name, 2),
        ["expanded" | "regexp", name, ..] => (true, *name, 2),
        [name, "permit" | "deny", ..] => {
            let is_exp = name
                .parse::<u16>()
                .is_ok_and(|num| (100..=500).contains(&num));
            (is_exp, *name, 1)
        }
        _ => return None,
    };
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
    if expanded {
        cl.expanded = true;
    }
    cl.entries.push(CommunityListEntry {
        action,
        communities,
    });
    Some(name.to_string())
}

fn lower_community_list_line(text: &str, model: &mut NeutralConfig) -> bool {
    let Some(rest) = text.strip_prefix("ip community-list ") else {
        return false;
    };
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    let (expanded, name, idx) = match tokens.as_slice() {
        ["standard", name, ..] => (false, *name, 2),
        ["expanded", name, ..] => (true, *name, 2),
        [name, "permit" | "deny", ..] => (false, *name, 1),
        _ => return false,
    };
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
    if expanded {
        cl.expanded = true;
    }
    cl.entries.push(CommunityListEntry {
        action,
        communities,
    });
    true
}

fn lower_as_path_list_line(text: &str, model: &mut NeutralConfig) -> bool {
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

fn lower_route_map(
    tree: &Tree,
    rm_id: NodeId,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let text = tree.arena[rm_id].text.as_ref();
    let Some(rest) = text.strip_prefix("route-map ") else {
        return;
    };
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    let (name, action, sequence) = match tokens.as_slice() {
        [name, act_s, seq_s] => {
            let action = match *act_s {
                "permit" => RoutePolicyAction::Permit,
                "deny" => RoutePolicyAction::Deny,
                _ => return,
            };
            let Ok(seq) = seq_s.parse::<u32>() else {
                return;
            };
            (*name, action, Some(seq))
        }
        _ => return,
    };

    consumed.mark(rm_id);
    consumed.record_definition(StructureId::new(StructureKind::RoutePolicy, name), rm_id);
    model
        .defined_structures_mut()
        .insert(StructureId::new(StructureKind::RoutePolicy, name));

    let mut stmt = RoutePolicyStatement {
        sequence,
        ..RoutePolicyStatement::new(action)
    };

    for child_id in tree.arena[rm_id].children.iter() {
        let child = tree.arena[child_id].text.trim();
        if lower_route_map_child(child, name, &mut stmt, model.structure_references_mut()) {
            consumed.mark(child_id);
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
fn lower_route_map_child(
    child: &str,
    rm_name: &str,
    stmt: &mut RoutePolicyStatement,
    refs: &mut Vec<StructureRef>,
) -> bool {
    if let Some(pl) = child
        .strip_prefix("match ip address prefix-list ")
        .or_else(|| child.strip_prefix("match ip address ip prefix-list "))
    {
        let pl_name = pl.trim();
        if !pl_name.is_empty() && !pl_name.contains(char::is_whitespace) {
            stmt.match_prefix_lists.push(pl_name.to_string());
            refs.push(StructureRef {
                target: StructureId::new(StructureKind::PrefixList, pl_name),
                context: format!("route-map {rm_name} match_prefix_list"),
                line_text: Some(child.to_string()),
            });
            return true;
        }
    } else if let Some(acls_s) = child.strip_prefix("match ip address ") {
        let acl_tokens: Vec<&str> = acls_s.split_whitespace().collect();
        if !acl_tokens.is_empty() && acl_tokens[0] != "prefix-list" {
            for acl_name in acl_tokens {
                stmt.match_acls.push(acl_name.to_string());
                refs.push(StructureRef {
                    target: StructureId::new(StructureKind::Ipv4Acl, acl_name),
                    context: format!("route-map {rm_name} match_acl"),
                    line_text: Some(child.to_string()),
                });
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
                refs.push(StructureRef {
                    target: StructureId::new(StructureKind::CommunityList, cl_name),
                    context: format!("route-map {rm_name} match_community"),
                    line_text: Some(child.to_string()),
                });
            }
            return true;
        }
    } else if let Some(ap) = child.strip_prefix("match as-path ") {
        let ap_name = ap.trim();
        if !ap_name.is_empty() && !ap_name.contains(char::is_whitespace) {
            stmt.match_as_path_lists.push(ap_name.to_string());
            return true;
        }
    } else if let Some(w_s) = child.strip_prefix("set weight ")
        && let Ok(w) = w_s.trim().parse::<u32>()
    {
        stmt.set_weight = Some(w);
        return true;
    } else if let Some(lp_s) = child.strip_prefix("set local-preference ") {
        let trimmed_lp = lp_s.trim();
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
    } else if let Some(rest) = child.strip_prefix("set as-path prepend ") {
        let asns: Option<Vec<u32>> = rest
            .split_whitespace()
            .map(|tok| tok.parse::<u32>().ok())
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
    } else if let Some(callee) = child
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
    } else if crate::eigrp_rip_codecs::lower_route_map_metric_and_source_protocol(child, stmt) {
        return true;
    }
    false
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
            model.structure_references_mut().push(StructureRef {
                target: StructureId::new(StructureKind::Vrf, *vrf_name),
                context: format!("router ospf {id} vrf"),
                line_text: Some(text.to_string()),
            });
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
            || lower_ospf_child(child, &mut proc)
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

fn lower_ospf_child(child: &str, proc: &mut OspfProcess) -> bool {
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
    if let Some(rest) = child.strip_prefix("network ") {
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
    if child == "redistribute connected" || child == "redistribute connected subnets" {
        proc.redistribute_connected = true;
        return true;
    }
    if child == "redistribute static" || child == "redistribute static subnets" {
        proc.redistribute_static = true;
        return true;
    }
    false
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
            model.structure_references_mut().push(StructureRef {
                target: StructureId::new(StructureKind::Vrf, vrf_name),
                context: format!("router bgp {local_as} vrf"),
                line_text: Some(child_text.to_string()),
            });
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

#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
fn lower_bgp_child(child: &str, proc: &mut BgpProcess, refs: &mut Vec<StructureRef>) -> bool {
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
    if let Some(peers_s) = child.strip_prefix("bgp confederation peers ") {
        let mut asns = Vec::new();
        let mut ok = true;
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
                ok = false;
                break;
            }
        }
        if ok && !asns.is_empty() {
            for asn in asns {
                if !proc.confederation_peers.contains(&asn) {
                    proc.confederation_peers.push(asn);
                }
            }
            return true;
        }
    }
    if let Some(rest) = child.strip_prefix("bgp listen range ") {
        let tokens: Vec<&str> = rest.split_whitespace().collect();
        match tokens.as_slice() {
            [prefix_s, "peer-group", pg_name] => {
                if let Ok(listen_range) = prefix_s.parse::<IpPrefix>() {
                    proc.dynamic_peer_ranges.push(BgpDynamicPeerRange {
                        listen_range,
                        peer_group: (*pg_name).to_string(),
                    });
                    return true;
                }
            }
            [prefix_s, "peer-group", pg_name, "remote-as", asn_s] => {
                if let (Ok(listen_range), Ok(asn)) =
                    (prefix_s.parse::<IpPrefix>(), asn_s.parse::<u32>())
                {
                    proc.peer_groups
                        .entry((*pg_name).to_string())
                        .or_insert_with(|| BgpPeerGroup::new(*pg_name))
                        .remote_as = Some(asn);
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
    if child == "bgp bestpath as-path multipath-relax" {
        proc.multipath_relax = true;
        return true;
    }
    if child == "no bgp bestpath as-path multipath-relax" {
        proc.multipath_relax = false;
        return true;
    }
    if child == "bgp bestpath med missing-as-worst" {
        proc.bestpath_med_missing_as_worst = true;
        return true;
    }
    if child == "no bgp bestpath med missing-as-worst" {
        proc.bestpath_med_missing_as_worst = false;
        return true;
    }
    if child == "bgp deterministic-med" {
        proc.deterministic_med = true;
        return true;
    }
    if child == "no bgp deterministic-med" {
        proc.deterministic_med = false;
        return true;
    }
    if child == "bgp always-compare-med" {
        proc.always_compare_med = true;
        return true;
    }
    if child == "no bgp always-compare-med" {
        proc.always_compare_med = false;
        return true;
    }
    if child == "auto-summary" {
        proc.auto_summary = true;
        return true;
    }
    if child == "no auto-summary" {
        proc.auto_summary = false;
        return true;
    }
    if let Some(rest) = child.strip_prefix("bgp inject-map ") {
        let tokens: Vec<&str> = rest.split_whitespace().collect();
        match tokens.as_slice() {
            [inject_map, "exist-map", exist_map]
            | [inject_map, "exist-map", exist_map, "copy-attributes"] => {
                let copy_attributes = tokens.len() == 4;
                proc.conditional_injections.push(BgpConditionalInjection {
                    inject_map: (*inject_map).to_string(),
                    exist_map: (*exist_map).to_string(),
                    copy_attributes,
                });
                let local_as = proc.local_as;
                refs.push(StructureRef {
                    target: StructureId::new(StructureKind::RoutePolicy, *inject_map),
                    context: format!("router bgp {local_as} bgp inject-map"),
                    line_text: Some(child.to_string()),
                });
                refs.push(StructureRef {
                    target: StructureId::new(StructureKind::RoutePolicy, *exist_map),
                    context: format!("router bgp {local_as} bgp inject-map exist-map"),
                    line_text: Some(child.to_string()),
                });
                return true;
            }
            _ => {}
        }
    }
    if child == "bgp redistribute-internal" {
        proc.redistribute_internal = true;
        return true;
    }
    if child == "no bgp redistribute-internal" {
        proc.redistribute_internal = false;
        return true;
    }
    if let Some(limit_s) = child.strip_prefix("bgp maxas-limit ")
        && let Ok(limit) = limit_s.trim().parse::<u32>()
    {
        proc.maxas_limit = Some(limit);
        return true;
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
        return lower_bgp_neighbor_line(rest, child, proc, refs);
    }
    if let Some(rest) = child.strip_prefix("network ") {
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
                        refs.push(StructureRef {
                            target: StructureId::new(StructureKind::RoutePolicy, *rm),
                            context: format!("router bgp {} network route-map", proc.local_as),
                            line_text: Some(child.to_string()),
                        });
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
                        refs.push(StructureRef {
                            target: StructureId::new(StructureKind::RoutePolicy, *rm),
                            context: format!("router bgp {} network route-map", proc.local_as),
                            line_text: Some(child.to_string()),
                        });
                    }
                    return true;
                }
            }
            _ => {}
        }
    }
    if let Some(rest) = child.strip_prefix("aggregate-address ") {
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
            [ip_s, mask_s] | [ip_s, mask_s, "summary-only"] => {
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
    }
    if let Some(rest) = child.strip_prefix("maximum-paths ") {
        let tokens: Vec<&str> = rest.split_whitespace().collect();
        match tokens.as_slice() {
            [n_s] => {
                if let Ok(n) = n_s.parse::<u32>() {
                    proc.maximum_paths = Some(n);
                    return true;
                }
            }
            ["ebgp", n_s] => {
                if let Ok(n) = n_s.parse::<u32>() {
                    proc.maximum_paths_ebgp = Some(n);
                    return true;
                }
            }
            ["ibgp", n_s] => {
                if let Ok(n) = n_s.parse::<u32>() {
                    proc.maximum_paths_ibgp = Some(n);
                    return true;
                }
            }
            ["eibgp", n_s] => {
                if let Ok(n) = n_s.parse::<u32>() {
                    proc.maximum_paths_eibgp = Some(n);
                    return true;
                }
            }
            _ => {}
        }
    }
    if let Some(rest) = child.strip_prefix("redistribute ") {
        return lower_bgp_redistribute(rest, proc, refs);
    }
    false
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
                        refs.push(StructureRef {
                            target: StructureId::new(StructureKind::RoutePolicy, rm),
                            context: format!(
                                "router eigrp {} redistribute eigrp {src_asn}",
                                proc.asn
                            ),
                            line_text: Some(line.to_string()),
                        });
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
                refs.push(StructureRef {
                    target: StructureId::new(StructureKind::RoutePolicy, rm),
                    context: format!("router eigrp {} eigrp stub leak-map", proc.asn),
                    line_text: Some(line.to_string()),
                });
            }
            // Not stored on `EigrpProcess`; preserve in residual for lossless round-trip.
            false
        }
        ["distribute-list", "prefix", pl, "in" | "out", ..] => {
            refs.push(StructureRef {
                target: StructureId::new(StructureKind::PrefixList, *pl),
                context: format!("router eigrp {} distribute-list", proc.asn),
                line_text: Some(line.to_string()),
            });
            // Keep in residual so Strict round-trip preserves the StructureRef.
            false
        }
        ["distribute-list", "route-map", rm, "in" | "out", ..] => {
            refs.push(StructureRef {
                target: StructureId::new(StructureKind::RoutePolicy, *rm),
                context: format!("router eigrp {} distribute-list", proc.asn),
                line_text: Some(line.to_string()),
            });
            false
        }
        ["distribute-list", acl, "in" | "out", ..]
            if *acl != "prefix" && *acl != "route-map" && *acl != "gateway" =>
        {
            refs.push(StructureRef {
                target: StructureId::new(StructureKind::Ipv4Acl, *acl),
                context: format!("router eigrp {} distribute-list", proc.asn),
                line_text: Some(line.to_string()),
            });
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
            tree.add_child(
                parent_id,
                &format!(
                    "default-metric {} {} {} {} {}",
                    m.bandwidth_kbps, m.delay_tens_usec, m.reliability, m.load, m.mtu
                ),
                true,
                true,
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
            tree.add_child(parent_id, &line, true, true)?;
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
        return apply_bgp_neighbor_tokens(peer_ip, &tokens, full_line, proc, refs);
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
    apply_bgp_peer_group_tokens(peer_s, &tokens, full_line, proc, refs)
}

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

#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
fn apply_bgp_peer_group_tokens(
    pg_name: &str,
    tokens: &[&str],
    full_line: &str,
    proc: &mut BgpProcess,
    refs: &mut Vec<StructureRef>,
) -> bool {
    let local_as = proc.local_as;
    if tokens == ["peer-group"] {
        proc.peer_groups
            .entry(pg_name.to_string())
            .or_insert_with(|| BgpPeerGroup::new(pg_name));
        return true;
    }
    // Only treat as a peer-group attribute if the group was declared or if it's a known attribute.
    let pg = proc
        .peer_groups
        .entry(pg_name.to_string())
        .or_insert_with(|| BgpPeerGroup::new(pg_name));
    match tokens {
        ["remote-as", asn_s] => {
            if let Ok(asn) = asn_s.parse::<u32>() {
                pg.remote_as = Some(asn);
                true
            } else {
                false
            }
        }
        ["update-source", iface] => {
            pg.update_source = Some(canonicalize_interface_name(iface));
            true
        }
        ["ebgp-multihop"] => {
            pg.ebgp_multihop = Some(255);
            true
        }
        ["ebgp-multihop", ttl_s] => {
            if let Ok(ttl) = ttl_s.parse::<u8>() {
                pg.ebgp_multihop = Some(ttl);
                true
            } else {
                false
            }
        }
        ["password", pw] => {
            pg.password = Some(SecretValue::new(*pw));
            true
        }
        ["password", enc @ ("0" | "7"), pw] => {
            let stored = if *enc == "0" {
                (*pw).to_string()
            } else {
                format!("{enc} {pw}")
            };
            pg.password = Some(SecretValue::new(stored));
            true
        }
        ["route-map", rm_name, dir @ ("in" | "out")] => {
            if *dir == "in" {
                pg.import_policy = Some((*rm_name).to_string());
            } else {
                pg.export_policy = Some((*rm_name).to_string());
            }
            refs.push(StructureRef {
                target: StructureId::new(StructureKind::RoutePolicy, *rm_name),
                context: format!("router bgp {local_as} neighbor {pg_name} route-map {dir}"),
                line_text: Some(full_line.to_string()),
            });
            true
        }
        ["next-hop-self"] => {
            pg.next_hop_self = true;
            true
        }
        ["route-reflector-client"] => {
            pg.route_reflector_client = true;
            true
        }
        ["send-community"] | ["send-community", "standard" | "both" | "extended"] => {
            pg.send_community = true;
            true
        }
        ["default-originate"] => {
            pg.default_originate = true;
            true
        }
        ["default-originate", "route-map", rm_name] => {
            pg.default_originate = true;
            pg.default_originate_route_map = Some((*rm_name).to_string());
            refs.push(StructureRef {
                target: StructureId::new(StructureKind::RoutePolicy, *rm_name),
                context: format!("router bgp {local_as} neighbor {pg_name} default-originate"),
                line_text: Some(full_line.to_string()),
            });
            true
        }
        ["additional-paths" | "add-path", "send"] => {
            pg.add_path_send = true;
            true
        }
        ["additional-paths" | "add-path", "receive"] => {
            pg.add_path_receive = true;
            true
        }
        ["additional-paths" | "add-path", "send", "receive"]
        | ["additional-paths" | "add-path", "receive", "send"] => {
            pg.add_path_send = true;
            pg.add_path_receive = true;
            true
        }
        ["local-as", asn_s, rest @ ..] => {
            if let Ok(asn) = asn_s.parse::<u32>() {
                pg.local_as = Some(asn);
                for tok in rest {
                    if *tok == "no-prepend" {
                        pg.local_as_no_prepend = true;
                    } else if *tok == "replace-as" {
                        pg.local_as_replace_as = true;
                    }
                }
                true
            } else {
                false
            }
        }
        ["allowas-in"] => {
            pg.allowas_in = Some(3);
            true
        }
        ["allowas-in", count_s] => {
            if let Ok(c) = count_s.parse::<u8>() {
                pg.allowas_in = Some(c);
                true
            } else {
                false
            }
        }
        ["remove-private-as" | "remove-private-AS", rest @ ..] => {
            if let Some((all, replace_as)) = parse_remove_private_as_flags(rest) {
                pg.remove_private_as = true;
                pg.remove_private_as_all |= all;
                pg.remove_private_as_replace_as |= replace_as;
                true
            } else {
                false
            }
        }
        ["filter-list", list_name, dir @ ("in" | "out")] => {
            if *dir == "in" {
                pg.filter_list_in = Some((*list_name).to_string());
            } else {
                pg.filter_list_out = Some((*list_name).to_string());
            }
            refs.push(StructureRef {
                target: StructureId::new(StructureKind::AsPathAccessList, *list_name),
                context: format!("router bgp {local_as} neighbor {pg_name} filter-list {dir}"),
                line_text: Some(full_line.to_string()),
            });
            true
        }
        [
            "advertise-map",
            adv_map,
            kind @ ("exist-map" | "non-exist-map"),
            cond_map,
        ] => {
            pg.conditional_advertisements
                .push(BgpConditionalAdvertisement {
                    advertise_map: (*adv_map).to_string(),
                    condition_map: (*cond_map).to_string(),
                    advertise_when_exists: *kind == "exist-map",
                });
            refs.push(StructureRef {
                target: StructureId::new(StructureKind::RoutePolicy, *adv_map),
                context: format!("router bgp {local_as} neighbor {pg_name} advertise-map"),
                line_text: Some(full_line.to_string()),
            });
            refs.push(StructureRef {
                target: StructureId::new(StructureKind::RoutePolicy, *cond_map),
                context: format!("router bgp {local_as} neighbor {pg_name} {kind}"),
                line_text: Some(full_line.to_string()),
            });
            true
        }
        ["weight", w_s] => {
            if let Ok(w) = w_s.parse::<u32>() {
                pg.weight = Some(w);
                true
            } else {
                false
            }
        }
        ["distribute-list", acl_name, dir @ ("in" | "out")] => {
            if *dir == "in" {
                pg.distribute_list_in = Some((*acl_name).to_string());
            } else {
                pg.distribute_list_out = Some((*acl_name).to_string());
            }
            true
        }
        ["shutdown"] => {
            pg.enabled = false;
            true
        }
        ["capability", "extended-nexthop"] | ["extended-nexthop"] => {
            pg.extended_nexthop = true;
            true
        }
        ["activate"] => true,
        _ => false,
    }
}

#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
fn apply_bgp_neighbor_tokens(
    peer_ip: IpAddr,
    tokens: &[&str],
    full_line: &str,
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
            true
        }
        ["remote-as", asn_s] => {
            if let Ok(asn) = asn_s.parse::<u32>() {
                nbr.remote_as = Some(asn);
                true
            } else {
                false
            }
        }
        ["update-source", iface] => {
            nbr.update_source = Some(canonicalize_interface_name(iface));
            true
        }
        ["ebgp-multihop"] => {
            nbr.ebgp_multihop = Some(255);
            true
        }
        ["ebgp-multihop", ttl_s] => {
            if let Ok(ttl) = ttl_s.parse::<u8>() {
                nbr.ebgp_multihop = Some(ttl);
                true
            } else {
                false
            }
        }
        ["password", pw] => {
            nbr.password = Some(SecretValue::new(*pw));
            true
        }
        ["password", enc @ ("0" | "7"), pw] => {
            let stored = if *enc == "0" {
                (*pw).to_string()
            } else {
                format!("{enc} {pw}")
            };
            nbr.password = Some(SecretValue::new(stored));
            true
        }
        ["route-map", rm_name, dir @ ("in" | "out")] => {
            if *dir == "in" {
                nbr.import_policy = Some((*rm_name).to_string());
            } else {
                nbr.export_policy = Some((*rm_name).to_string());
            }
            refs.push(StructureRef {
                target: StructureId::new(StructureKind::RoutePolicy, *rm_name),
                context: format!("router bgp {local_as} neighbor {peer_ip} route-map {dir}"),
                line_text: Some(full_line.to_string()),
            });
            true
        }
        ["next-hop-self"] => {
            nbr.next_hop_self = true;
            true
        }
        ["route-reflector-client"] => {
            nbr.route_reflector_client = true;
            true
        }
        ["send-community"] | ["send-community", "standard" | "both" | "extended"] => {
            nbr.send_community = true;
            true
        }
        ["default-originate"] => {
            nbr.default_originate = true;
            true
        }
        ["default-originate", "route-map", rm_name] => {
            nbr.default_originate = true;
            nbr.default_originate_route_map = Some((*rm_name).to_string());
            refs.push(StructureRef {
                target: StructureId::new(StructureKind::RoutePolicy, *rm_name),
                context: format!("router bgp {local_as} neighbor {peer_ip} default-originate"),
                line_text: Some(full_line.to_string()),
            });
            true
        }
        ["additional-paths" | "add-path", "send"] => {
            nbr.add_path_send = true;
            true
        }
        ["additional-paths" | "add-path", "receive"] => {
            nbr.add_path_receive = true;
            true
        }
        ["additional-paths" | "add-path", "send", "receive"]
        | ["additional-paths" | "add-path", "receive", "send"] => {
            nbr.add_path_send = true;
            nbr.add_path_receive = true;
            true
        }
        ["local-as", asn_s, rest @ ..] => {
            if let Ok(asn) = asn_s.parse::<u32>() {
                nbr.local_as = Some(asn);
                for tok in rest {
                    if *tok == "no-prepend" {
                        nbr.local_as_no_prepend = true;
                    } else if *tok == "replace-as" {
                        nbr.local_as_replace_as = true;
                    }
                }
                true
            } else {
                false
            }
        }
        ["allowas-in"] => {
            nbr.allowas_in = Some(3);
            true
        }
        ["allowas-in", count_s] => {
            if let Ok(c) = count_s.parse::<u8>() {
                nbr.allowas_in = Some(c);
                true
            } else {
                false
            }
        }
        ["remove-private-as" | "remove-private-AS", rest @ ..] => {
            if let Some((all, replace_as)) = parse_remove_private_as_flags(rest) {
                nbr.remove_private_as = true;
                nbr.remove_private_as_all |= all;
                nbr.remove_private_as_replace_as |= replace_as;
                true
            } else {
                false
            }
        }
        ["filter-list", list_name, dir @ ("in" | "out")] => {
            if *dir == "in" {
                nbr.filter_list_in = Some((*list_name).to_string());
            } else {
                nbr.filter_list_out = Some((*list_name).to_string());
            }
            refs.push(StructureRef {
                target: StructureId::new(StructureKind::AsPathAccessList, *list_name),
                context: format!("router bgp {local_as} neighbor {peer_ip} filter-list {dir}"),
                line_text: Some(full_line.to_string()),
            });
            true
        }
        [
            "advertise-map",
            adv_map,
            kind @ ("exist-map" | "non-exist-map"),
            cond_map,
        ] => {
            nbr.conditional_advertisements
                .push(BgpConditionalAdvertisement {
                    advertise_map: (*adv_map).to_string(),
                    condition_map: (*cond_map).to_string(),
                    advertise_when_exists: *kind == "exist-map",
                });
            refs.push(StructureRef {
                target: StructureId::new(StructureKind::RoutePolicy, *adv_map),
                context: format!("router bgp {local_as} neighbor {peer_ip} advertise-map"),
                line_text: Some(full_line.to_string()),
            });
            refs.push(StructureRef {
                target: StructureId::new(StructureKind::RoutePolicy, *cond_map),
                context: format!("router bgp {local_as} neighbor {peer_ip} {kind}"),
                line_text: Some(full_line.to_string()),
            });
            true
        }
        ["weight", w_s] => {
            if let Ok(w) = w_s.parse::<u32>() {
                nbr.weight = Some(w);
                true
            } else {
                false
            }
        }
        ["distribute-list", acl_name, dir @ ("in" | "out")] => {
            if *dir == "in" {
                nbr.distribute_list_in = Some((*acl_name).to_string());
            } else {
                nbr.distribute_list_out = Some((*acl_name).to_string());
            }
            true
        }
        ["activate"] => {
            nbr.activated = Some(true);
            true
        }
        ["capability", "extended-nexthop"] | ["extended-nexthop"] => {
            nbr.extended_nexthop = true;
            true
        }
        ["shutdown"] => {
            nbr.enabled = false;
            true
        }
        _ => false,
    }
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
        if lower_prefix_list_line(text, model) {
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
                    if lower_prefix_list_line(&synthetic, model) {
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
        if let Some(name) = lower_extcommunity_list_line(text, model) {
            consumed.mark(top_id);
            consumed
                .record_definition(StructureId::new(StructureKind::CommunityList, name), top_id);
        }
    } else if text.starts_with("ip community-list ") {
        if lower_community_list_line(text, model) {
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
        if lower_as_path_list_line(text, model) {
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
        lower_route_map(tree, top_id, model, consumed);
    } else if text.starts_with("track ") {
        if lower_track_line(text, model) {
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

fn emit_prefix_lists(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    for pl in model.policy.prefix_lists.values() {
        for entry in &pl.entries {
            let mut line = format!("ip prefix-list {}", pl.name);
            if let Some(seq) = entry.sequence {
                let _ = write!(line, " seq {seq}");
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
            tree.add_child(tree.root, &line, true, true)?;
        }
    }
    Ok(())
}

fn emit_community_lists(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    for cl in model.policy.community_lists.values() {
        let is_ext = is_cisco_extcommunity_list(cl);
        let kind = if cl.expanded { "expanded" } else { "standard" };
        for entry in &cl.entries {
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
                format!("ip extcommunity-list {kind} {} {act} {body}", cl.name)
            } else {
                format!(
                    "ip community-list {kind} {} {act} {}",
                    cl.name,
                    entry.communities.join(" ")
                )
            };
            tree.add_child(tree.root, &line, true, true)?;
        }
    }
    Ok(())
}

fn emit_as_path_lists(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    for ap in model.policy.as_path_lists.values() {
        for entry in &ap.entries {
            let act = match entry.action {
                AclAction::Permit => "permit",
                AclAction::Deny => "deny",
            };
            let line = format!("ip as-path access-list {} {act} {}", ap.name, entry.regex);
            tree.add_child(tree.root, &line, true, true)?;
        }
    }
    Ok(())
}

#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
fn emit_route_policies(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    for policy in model.policy.route_policies.values() {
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
            let rm_id = tree.add_child(
                tree.root,
                &format!("route-map {} {act} {seq}", policy.name),
                true,
                true,
            )?;
            for pl in &stmt.match_prefix_lists {
                tree.add_child(
                    rm_id,
                    &format!("match ip address prefix-list {pl}"),
                    true,
                    true,
                )?;
            }
            for acl in &stmt.match_acls {
                tree.add_child(rm_id, &format!("match ip address {acl}"), true, true)?;
            }
            for cl in &stmt.match_communities {
                let kw = if model
                    .policy
                    .community_lists
                    .get(cl)
                    .is_some_and(is_cisco_extcommunity_list)
                {
                    "extcommunity"
                } else {
                    "community"
                };
                tree.add_child(rm_id, &format!("match {kw} {cl}"), true, true)?;
            }
            for ap in &stmt.match_as_path_lists {
                tree.add_child(rm_id, &format!("match as-path {ap}"), true, true)?;
            }
            crate::eigrp_rip_codecs::emit_route_map_metric_and_source_protocol(
                tree, rm_id, stmt, true,
            )?;
            if let Some(w) = stmt.set_weight {
                tree.add_child(rm_id, &format!("set weight {w}"), true, true)?;
            }
            if let Some(op) = stmt.set_local_preference_op {
                let line = match op {
                    MetricOp::Set(n) => format!("set local-preference {n}"),
                    MetricOp::Add(n) => format!("set local-preference +{n}"),
                    MetricOp::Subtract(n) => format!("set local-preference -{n}"),
                };
                tree.add_child(rm_id, &line, true, true)?;
            } else if let Some(lp) = stmt.set_local_preference {
                tree.add_child(rm_id, &format!("set local-preference {lp}"), true, true)?;
            }
            if let Some(op) = stmt.set_metric_op {
                let line = match op {
                    MetricOp::Set(n) => format!("set metric {n}"),
                    MetricOp::Add(n) => format!("set metric +{n}"),
                    MetricOp::Subtract(n) => format!("set metric -{n}"),
                };
                tree.add_child(rm_id, &line, true, true)?;
            } else if let Some(med) = stmt.set_metric {
                tree.add_child(rm_id, &format!("set metric {med}"), true, true)?;
            }
            if let Some(nh) = stmt.set_next_hop {
                tree.add_child(rm_id, &format!("set ip next-hop {nh}"), true, true)?;
            }
            if !stmt.set_as_path_prepend.is_empty() {
                let asns = stmt
                    .set_as_path_prepend
                    .iter()
                    .map(u32::to_string)
                    .collect::<Vec<_>>()
                    .join(" ");
                tree.add_child(rm_id, &format!("set as-path prepend {asns}"), true, true)?;
            }
            if !stmt.set_communities.is_empty() {
                let (ext, std_c): (Vec<&str>, Vec<&str>) = stmt
                    .set_communities
                    .iter()
                    .map(String::as_str)
                    .partition(|c| c.starts_with("rt:") || c.starts_with("soo:"));
                if !std_c.is_empty() {
                    tree.add_child(
                        rm_id,
                        &format!("set community {}", std_c.join(" ")),
                        true,
                        true,
                    )?;
                }
                if !ext.is_empty() {
                    tree.add_child(
                        rm_id,
                        &format!("set extcommunity {}", format_cisco_extcomm_literals(&ext)),
                        true,
                        true,
                    )?;
                }
            }
            if !stmt.add_communities.is_empty() {
                let (ext, std_c): (Vec<&str>, Vec<&str>) = stmt
                    .add_communities
                    .iter()
                    .map(String::as_str)
                    .partition(|c| c.starts_with("rt:") || c.starts_with("soo:"));
                if !std_c.is_empty() {
                    tree.add_child(
                        rm_id,
                        &format!("set community {} additive", std_c.join(" ")),
                        true,
                        true,
                    )?;
                }
                if !ext.is_empty() {
                    tree.add_child(
                        rm_id,
                        &format!(
                            "set extcommunity {} additive",
                            format_cisco_extcomm_literals(&ext)
                        ),
                        true,
                        true,
                    )?;
                }
            }
            for del in &stmt.delete_communities {
                tree.add_child(rm_id, &format!("set comm-list {del} delete"), true, true)?;
            }
            if let Some(origin) = stmt.set_origin {
                let origin_s = match origin {
                    BgpOrigin::Igp => "igp",
                    BgpOrigin::Egp => "egp",
                    BgpOrigin::Incomplete => "incomplete",
                };
                tree.add_child(rm_id, &format!("set origin {origin_s}"), true, true)?;
            }
            if let Some(tag) = stmt.set_tag {
                tree.add_child(rm_id, &format!("set tag {tag}"), true, true)?;
            }
            if let Some(callee) = &stmt.call_policy {
                tree.add_child(rm_id, &format!("call {callee}"), true, true)?;
            }
            if let Some(cont) = stmt.continue_seq {
                let line = if cont == 0 {
                    "continue".to_string()
                } else {
                    format!("continue {cont}")
                };
                tree.add_child(rm_id, &line, true, true)?;
            }
        }
    }
    Ok(())
}

fn emit_ospf_processes(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    for proc in &model.routing.ospf_processes {
        let header = if proc.vrf == DEFAULT_VRF {
            format!("router ospf {}", proc.process_id)
        } else {
            format!("router ospf {} vrf {}", proc.process_id, proc.vrf)
        };
        let ospf_id = tree.add_child(tree.root, &header, true, true)?;
        if let Some(rid) = proc.router_id {
            tree.add_child(ospf_id, &format!("router-id {rid}"), true, true)?;
        }
        if proc.passive_interface_default {
            tree.add_child(ospf_id, "passive-interface default", true, true)?;
        }
        for iface in &proc.passive_interfaces {
            tree.add_child(ospf_id, &format!("passive-interface {iface}"), true, true)?;
        }
        for iface in &proc.active_interfaces {
            tree.add_child(
                ospf_id,
                &format!("no passive-interface {iface}"),
                true,
                true,
            )?;
        }
        for net in &proc.networks {
            let wc = Ipv4Addr::from_bits(!net.prefix.mask().to_bits());
            tree.add_child(
                ospf_id,
                &format!("network {} {wc} area {}", net.prefix.addr(), net.area),
                true,
                true,
            )?;
        }
        crate::ospf_vrf_codecs::emit_ios_eos_ospf_advanced_children(
            tree, ospf_id, proc, model, true,
        )?;
        if let Some(adv) = proc.advanced.as_deref() {
            match (adv.admin_distance, adv.external_admin_distance) {
                (Some(int_ad), Some(ext_ad)) => {
                    tree.add_child(
                        ospf_id,
                        &format!(
                            "distance ospf intra-area {int_ad} inter-area {int_ad} external {ext_ad}"
                        ),
                        true,
                        true,
                    )?;
                }
                (None, Some(ext_ad)) => {
                    tree.add_child(
                        ospf_id,
                        &format!("distance ospf external {ext_ad}"),
                        true,
                        true,
                    )?;
                }
                (Some(int_ad), None) => {
                    tree.add_child(ospf_id, &format!("distance {int_ad}"), true, true)?;
                }
                (None, None) => {}
            }
        }
    }
    Ok(())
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
        tree.add_child(parent_id, &format!("bgp router-id {rid}"), true, true)?;
    }
    if let Some(cid) = proc.confederation_id {
        tree.add_child(
            parent_id,
            &format!("bgp confederation identifier {cid}"),
            true,
            true,
        )?;
    }
    if !proc.confederation_peers.is_empty() {
        let peers = proc
            .confederation_peers
            .iter()
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join(" ");
        tree.add_child(
            parent_id,
            &format!("bgp confederation peers {peers}"),
            true,
            true,
        )?;
    }
    for dyn_range in &proc.dynamic_peer_ranges {
        tree.add_child(
            parent_id,
            &format!(
                "bgp listen range {} peer-group {}",
                dyn_range.listen_range, dyn_range.peer_group
            ),
            true,
            true,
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
        tree.add_child(parent_id, &line, true, true)?;
    }
    if proc.redistribute_internal {
        tree.add_child(parent_id, "bgp redistribute-internal", true, true)?;
    }
    if let Some(limit) = proc.maxas_limit {
        tree.add_child(parent_id, &format!("bgp maxas-limit {limit}"), true, true)?;
    }
    if let Some(lp) = proc.default_local_preference {
        tree.add_child(
            parent_id,
            &format!("bgp default local-preference {lp}"),
            true,
            true,
        )?;
    }
    if proc.distance_ebgp.is_some() || proc.distance_ibgp.is_some() || proc.distance_local.is_some()
    {
        let ebgp = proc.distance_ebgp.unwrap_or(20);
        let ibgp = proc.distance_ibgp.unwrap_or(200);
        let local = proc.distance_local.unwrap_or(200);
        tree.add_child(
            parent_id,
            &format!("distance bgp {ebgp} {ibgp} {local}"),
            true,
            true,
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
        emit_bgp_peer_group(tree, parent_id, pg)?;
    }
    for nbr in proc.neighbors.values() {
        let pg = nbr
            .peer_group
            .as_deref()
            .and_then(|name| proc.peer_groups.get(name));
        emit_bgp_neighbor(tree, parent_id, nbr, pg)?;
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
        tree.add_child(parent_id, &line, true, true)?;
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
        tree.add_child(parent_id, &line, true, true)?;
    }
    if let Some(mp) = proc.maximum_paths {
        tree.add_child(parent_id, &format!("maximum-paths {mp}"), true, true)?;
    } else if let Some(mp) = proc.maximum_paths_ebgp {
        tree.add_child(parent_id, &format!("maximum-paths {mp}"), true, true)?;
    }
    if let Some(mp) = proc.maximum_paths_ibgp {
        tree.add_child(parent_id, &format!("maximum-paths ibgp {mp}"), true, true)?;
    }
    if let Some(mp) = proc.maximum_paths_eibgp {
        tree.add_child(parent_id, &format!("maximum-paths eibgp {mp}"), true, true)?;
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
        tree.add_child(parent_id, &line, true, true)?;
    }
    if proc.redistribute_static {
        let line = proc.redistribute_static_policy.as_ref().map_or_else(
            || "redistribute static".to_string(),
            |rm| format!("redistribute static route-map {rm}"),
        );
        tree.add_child(parent_id, &line, true, true)?;
    }
    if proc.redistribute_ospf {
        let line = proc.redistribute_ospf_policy.as_ref().map_or_else(
            || format!("redistribute ospf {default_ospf_id}"),
            |rm| format!("redistribute ospf {default_ospf_id} route-map {rm}"),
        );
        tree.add_child(parent_id, &line, true, true)?;
    }
    if proc.redistribute_rip {
        let line = proc.redistribute_rip_policy.as_ref().map_or_else(
            || "redistribute rip".to_string(),
            |rm| format!("redistribute rip route-map {rm}"),
        );
        tree.add_child(parent_id, &line, true, true)?;
    }
    if proc.redistribute_eigrp {
        let line = proc.redistribute_eigrp_policy.as_ref().map_or_else(
            || format!("redistribute eigrp {default_eigrp_asn}"),
            |rm| format!("redistribute eigrp {default_eigrp_asn} route-map {rm}"),
        );
        tree.add_child(parent_id, &line, true, true)?;
    }
    Ok(())
}

#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
fn emit_bgp_peer_group(
    tree: &mut Tree,
    parent_id: NodeId,
    pg: &BgpPeerGroup,
) -> Result<(), RenderError> {
    let name = &pg.name;
    tree.add_child(
        parent_id,
        &format!("neighbor {name} peer-group"),
        true,
        true,
    )?;
    if let Some(remote_as) = pg.remote_as {
        tree.add_child(
            parent_id,
            &format!("neighbor {name} remote-as {remote_as}"),
            true,
            true,
        )?;
    }
    if let Some(desc) = &pg.description {
        tree.add_child(
            parent_id,
            &format!("neighbor {name} description {desc}"),
            true,
            true,
        )?;
    }
    if let Some(src) = &pg.update_source {
        tree.add_child(
            parent_id,
            &format!("neighbor {name} update-source {src}"),
            true,
            true,
        )?;
    }
    if let Some(ttl) = pg.ebgp_multihop {
        tree.add_child(
            parent_id,
            &format!("neighbor {name} ebgp-multihop {ttl}"),
            true,
            true,
        )?;
    }
    if let Some(pw) = &pg.password {
        tree.add_child(
            parent_id,
            &format!("neighbor {name} password {}", pw.reveal()),
            true,
            true,
        )?;
    }
    if let Some(rm) = &pg.import_policy {
        tree.add_child(
            parent_id,
            &format!("neighbor {name} route-map {rm} in"),
            true,
            true,
        )?;
    }
    if let Some(rm) = &pg.export_policy {
        tree.add_child(
            parent_id,
            &format!("neighbor {name} route-map {rm} out"),
            true,
            true,
        )?;
    }
    if pg.next_hop_self {
        tree.add_child(
            parent_id,
            &format!("neighbor {name} next-hop-self"),
            true,
            true,
        )?;
    }
    if pg.route_reflector_client {
        tree.add_child(
            parent_id,
            &format!("neighbor {name} route-reflector-client"),
            true,
            true,
        )?;
    }
    if pg.send_community {
        tree.add_child(
            parent_id,
            &format!("neighbor {name} send-community"),
            true,
            true,
        )?;
    }
    if pg.default_originate {
        let line = pg.default_originate_route_map.as_ref().map_or_else(
            || format!("neighbor {name} default-originate"),
            |rm| format!("neighbor {name} default-originate route-map {rm}"),
        );
        tree.add_child(parent_id, &line, true, true)?;
    }
    if pg.add_path_send && pg.add_path_receive {
        tree.add_child(
            parent_id,
            &format!("neighbor {name} additional-paths send receive"),
            true,
            true,
        )?;
    } else if pg.add_path_send {
        tree.add_child(
            parent_id,
            &format!("neighbor {name} additional-paths send"),
            true,
            true,
        )?;
    } else if pg.add_path_receive {
        tree.add_child(
            parent_id,
            &format!("neighbor {name} additional-paths receive"),
            true,
            true,
        )?;
    }
    if let Some(las) = pg.local_as {
        let mut line = format!("neighbor {name} local-as {las}");
        if pg.local_as_no_prepend {
            line.push_str(" no-prepend");
        }
        if pg.local_as_replace_as {
            line.push_str(" replace-as");
        }
        tree.add_child(parent_id, &line, true, true)?;
    }
    if let Some(cnt) = pg.allowas_in {
        tree.add_child(
            parent_id,
            &format!("neighbor {name} allowas-in {cnt}"),
            true,
            true,
        )?;
    }
    if pg.remove_private_as || pg.remove_private_as_all || pg.remove_private_as_replace_as {
        let mut line = format!("neighbor {name} remove-private-as");
        if pg.remove_private_as_all {
            line.push_str(" all");
        }
        if pg.remove_private_as_replace_as {
            line.push_str(" replace-as");
        }
        tree.add_child(parent_id, &line, true, true)?;
    }
    if let Some(fl) = &pg.filter_list_in {
        tree.add_child(
            parent_id,
            &format!("neighbor {name} filter-list {fl} in"),
            true,
            true,
        )?;
    }
    if let Some(fl) = &pg.filter_list_out {
        tree.add_child(
            parent_id,
            &format!("neighbor {name} filter-list {fl} out"),
            true,
            true,
        )?;
    }
    for cond in &pg.conditional_advertisements {
        let kind = if cond.advertise_when_exists {
            "exist-map"
        } else {
            "non-exist-map"
        };
        tree.add_child(
            parent_id,
            &format!(
                "neighbor {name} advertise-map {} {kind} {}",
                cond.advertise_map, cond.condition_map
            ),
            true,
            true,
        )?;
    }
    if let Some(w) = pg.weight {
        tree.add_child(
            parent_id,
            &format!("neighbor {name} weight {w}"),
            true,
            true,
        )?;
    }
    if let Some(dl) = &pg.distribute_list_in {
        tree.add_child(
            parent_id,
            &format!("neighbor {name} distribute-list {dl} in"),
            true,
            true,
        )?;
    }
    if let Some(dl) = &pg.distribute_list_out {
        tree.add_child(
            parent_id,
            &format!("neighbor {name} distribute-list {dl} out"),
            true,
            true,
        )?;
    }
    if pg.extended_nexthop {
        tree.add_child(
            parent_id,
            &format!("neighbor {name} capability extended-nexthop"),
            true,
            true,
        )?;
    }
    if !pg.enabled {
        tree.add_child(parent_id, &format!("neighbor {name} shutdown"), true, true)?;
    }
    Ok(())
}

fn emit_bgp_neighbor(
    tree: &mut Tree,
    parent_id: NodeId,
    nbr: &BgpNeighbor,
    pg: Option<&BgpPeerGroup>,
) -> Result<(), RenderError> {
    let ip = nbr.peer_ip;
    if let Some(group_name) = &nbr.peer_group {
        tree.add_child(
            parent_id,
            &format!("neighbor {ip} peer-group {group_name}"),
            true,
            true,
        )?;
    }
    if let Some(remote_as) = nbr.remote_as
        && pg.and_then(|g| g.remote_as) != Some(remote_as)
    {
        tree.add_child(
            parent_id,
            &format!("neighbor {ip} remote-as {remote_as}"),
            true,
            true,
        )?;
    }
    if let Some(desc) = &nbr.description
        && pg.and_then(|g| g.description.as_deref()) != Some(desc.as_str())
    {
        tree.add_child(
            parent_id,
            &format!("neighbor {ip} description {desc}"),
            true,
            true,
        )?;
    }
    if let Some(src) = &nbr.update_source
        && pg.and_then(|g| g.update_source.as_deref()) != Some(src.as_str())
    {
        tree.add_child(
            parent_id,
            &format!("neighbor {ip} update-source {src}"),
            true,
            true,
        )?;
    }
    if let Some(ttl) = nbr.ebgp_multihop
        && pg.and_then(|g| g.ebgp_multihop) != Some(ttl)
    {
        tree.add_child(
            parent_id,
            &format!("neighbor {ip} ebgp-multihop {ttl}"),
            true,
            true,
        )?;
    }
    if let Some(pw) = &nbr.password
        && pg.and_then(|g| g.password.as_ref()) != Some(pw)
    {
        tree.add_child(
            parent_id,
            &format!("neighbor {ip} password {}", pw.reveal()),
            true,
            true,
        )?;
    }
    if let Some(rm) = &nbr.import_policy
        && pg.and_then(|g| g.import_policy.as_deref()) != Some(rm.as_str())
    {
        tree.add_child(
            parent_id,
            &format!("neighbor {ip} route-map {rm} in"),
            true,
            true,
        )?;
    }
    if let Some(rm) = &nbr.export_policy
        && pg.and_then(|g| g.export_policy.as_deref()) != Some(rm.as_str())
    {
        tree.add_child(
            parent_id,
            &format!("neighbor {ip} route-map {rm} out"),
            true,
            true,
        )?;
    }
    emit_bgp_neighbor_flags(tree, parent_id, nbr, pg)
}

#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
fn emit_bgp_neighbor_flags(
    tree: &mut Tree,
    parent_id: NodeId,
    nbr: &BgpNeighbor,
    pg: Option<&BgpPeerGroup>,
) -> Result<(), RenderError> {
    let ip = nbr.peer_ip;
    if nbr.next_hop_self && !pg.is_some_and(|g| g.next_hop_self) {
        tree.add_child(
            parent_id,
            &format!("neighbor {ip} next-hop-self"),
            true,
            true,
        )?;
    }
    if nbr.route_reflector_client && !pg.is_some_and(|g| g.route_reflector_client) {
        tree.add_child(
            parent_id,
            &format!("neighbor {ip} route-reflector-client"),
            true,
            true,
        )?;
    }
    if nbr.send_community && !pg.is_some_and(|g| g.send_community) {
        tree.add_child(
            parent_id,
            &format!("neighbor {ip} send-community"),
            true,
            true,
        )?;
    }
    if nbr.default_originate
        && (!pg.is_some_and(|g| g.default_originate)
            || pg.and_then(|g| g.default_originate_route_map.as_deref())
                != nbr.default_originate_route_map.as_deref())
    {
        let line = nbr.default_originate_route_map.as_ref().map_or_else(
            || format!("neighbor {ip} default-originate"),
            |rm| format!("neighbor {ip} default-originate route-map {rm}"),
        );
        tree.add_child(parent_id, &line, true, true)?;
    }
    let emit_ap_send = nbr.add_path_send && !pg.is_some_and(|g| g.add_path_send);
    let emit_ap_recv = nbr.add_path_receive && !pg.is_some_and(|g| g.add_path_receive);
    if emit_ap_send && emit_ap_recv {
        tree.add_child(
            parent_id,
            &format!("neighbor {ip} additional-paths send receive"),
            true,
            true,
        )?;
    } else if emit_ap_send {
        tree.add_child(
            parent_id,
            &format!("neighbor {ip} additional-paths send"),
            true,
            true,
        )?;
    } else if emit_ap_recv {
        tree.add_child(
            parent_id,
            &format!("neighbor {ip} additional-paths receive"),
            true,
            true,
        )?;
    }
    if let Some(las) = nbr.local_as
        && pg.and_then(|g| g.local_as) != Some(las)
    {
        let mut line = format!("neighbor {ip} local-as {las}");
        if nbr.local_as_no_prepend {
            line.push_str(" no-prepend");
        }
        if nbr.local_as_replace_as {
            line.push_str(" replace-as");
        }
        tree.add_child(parent_id, &line, true, true)?;
    }
    if let Some(cnt) = nbr.allowas_in
        && pg.and_then(|g| g.allowas_in) != Some(cnt)
    {
        tree.add_child(
            parent_id,
            &format!("neighbor {ip} allowas-in {cnt}"),
            true,
            true,
        )?;
    }
    let rpa_any =
        nbr.remove_private_as || nbr.remove_private_as_all || nbr.remove_private_as_replace_as;
    let pg_rpa_matches = pg.is_some_and(|g| {
        g.remove_private_as == nbr.remove_private_as
            && g.remove_private_as_all == nbr.remove_private_as_all
            && g.remove_private_as_replace_as == nbr.remove_private_as_replace_as
    });
    if rpa_any && !pg_rpa_matches {
        let mut line = format!("neighbor {ip} remove-private-as");
        if nbr.remove_private_as_all {
            line.push_str(" all");
        }
        if nbr.remove_private_as_replace_as {
            line.push_str(" replace-as");
        }
        tree.add_child(parent_id, &line, true, true)?;
    }
    if let Some(fl) = &nbr.filter_list_in
        && pg.and_then(|g| g.filter_list_in.as_deref()) != Some(fl.as_str())
    {
        tree.add_child(
            parent_id,
            &format!("neighbor {ip} filter-list {fl} in"),
            true,
            true,
        )?;
    }
    if let Some(fl) = &nbr.filter_list_out
        && pg.and_then(|g| g.filter_list_out.as_deref()) != Some(fl.as_str())
    {
        tree.add_child(
            parent_id,
            &format!("neighbor {ip} filter-list {fl} out"),
            true,
            true,
        )?;
    }
    for cond in &nbr.conditional_advertisements {
        if pg.is_some_and(|g| g.conditional_advertisements.contains(cond)) {
            continue;
        }
        let kind = if cond.advertise_when_exists {
            "exist-map"
        } else {
            "non-exist-map"
        };
        tree.add_child(
            parent_id,
            &format!(
                "neighbor {ip} advertise-map {} {kind} {}",
                cond.advertise_map, cond.condition_map
            ),
            true,
            true,
        )?;
    }
    if let Some(w) = nbr.weight
        && pg.and_then(|g| g.weight) != Some(w)
    {
        tree.add_child(parent_id, &format!("neighbor {ip} weight {w}"), true, true)?;
    }
    if let Some(dl) = &nbr.distribute_list_in
        && pg.and_then(|g| g.distribute_list_in.as_deref()) != Some(dl.as_str())
    {
        tree.add_child(
            parent_id,
            &format!("neighbor {ip} distribute-list {dl} in"),
            true,
            true,
        )?;
    }
    if let Some(dl) = &nbr.distribute_list_out
        && pg.and_then(|g| g.distribute_list_out.as_deref()) != Some(dl.as_str())
    {
        tree.add_child(
            parent_id,
            &format!("neighbor {ip} distribute-list {dl} out"),
            true,
            true,
        )?;
    }
    if nbr.extended_nexthop && !pg.is_some_and(|g| g.extended_nexthop) {
        tree.add_child(
            parent_id,
            &format!("neighbor {ip} capability extended-nexthop"),
            true,
            true,
        )?;
    }
    if nbr.activated == Some(true) {
        tree.add_child(parent_id, &format!("neighbor {ip} activate"), true, true)?;
    }
    if !nbr.enabled && pg.is_none_or(|g| g.enabled) {
        tree.add_child(parent_id, &format!("neighbor {ip} shutdown"), true, true)?;
    }
    Ok(())
}

fn lower_track_line(text: &str, model: &mut NeutralConfig) -> bool {
    let Some(rest) = text.strip_prefix("track ") else {
        return false;
    };
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    let Some(id) = tokens.first().and_then(|s| s.parse::<u32>().ok()) else {
        return false;
    };
    let kind = match tokens.get(1..) {
        Some(["interface", iface, "line-protocol"]) => TrackKind::InterfaceLineProtocol {
            interface: canonicalize_interface_name(iface),
        },
        Some(
            ["ip", "route", cidr, "reachability"] | ["ip", "route", cidr, "reachability", "hmm"],
        ) => {
            let Ok(prefix) = cidr.parse::<IpPrefix>() else {
                return false;
            };
            TrackKind::IpRouteReachability { prefix, vrf: None }
        }
        Some(["ip", "route", ip_s, mask_s, "reachability"]) => {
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

fn emit_track_objects(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    for track in model.routing.track_objects.values() {
        let line = match &track.kind {
            TrackKind::InterfaceLineProtocol { interface } => {
                format!("track {} interface {interface} line-protocol", track.id)
            }
            TrackKind::IpRouteReachability { prefix, .. } => match prefix {
                IpPrefix::V4(v4) => {
                    let c = v4.canonical();
                    format!(
                        "track {} ip route {} {} reachability",
                        track.id,
                        c.addr(),
                        c.mask()
                    )
                }
                IpPrefix::V6(v6) => format!("track {} ip route {v6} reachability", track.id),
            },
            TrackKind::IpSlaReachability { sla_id, .. } => {
                format!("track {} ip sla {sla_id} reachability", track.id)
            }
        };
        tree.add_child(tree.root, &line, true, true)?;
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

fn parse_ios_isis_level(token: &str) -> Option<IsisLevel> {
    match token {
        "level-1" => Some(IsisLevel::Level1),
        "level-2" | "level-2-only" => Some(IsisLevel::Level2),
        "level-1-2" => Some(IsisLevel::Level1_2),
        _ => None,
    }
}

const fn format_ios_isis_level(level: IsisLevel) -> &'static str {
    match level {
        IsisLevel::Level1 => "level-1",
        IsisLevel::Level2 => "level-2-only",
        IsisLevel::Level1_2 => "level-1-2",
    }
}

#[allow(clippy::too_many_lines)]
fn lower_interface_isis(trimmed: &str, iface: &mut NeutralInterface) -> bool {
    if trimmed == "ip router isis" || trimmed == "ipv6 router isis" {
        iface
            .protocols_mut()
            .isis
            .get_or_insert_with(IsisInterfaceConfig::default);
        return true;
    }
    if let Some(tag) = trimmed
        .strip_prefix("ip router isis ")
        .or_else(|| trimmed.strip_prefix("ipv6 router isis "))
    {
        let tag = tag.trim();
        if !tag.is_empty() && !tag.contains(char::is_whitespace) {
            let cfg = iface
                .protocols_mut()
                .isis
                .get_or_insert_with(IsisInterfaceConfig::default);
            cfg.process_tag = Some(tag.to_string());
            return true;
        }
    }
    if let Some(lvl_s) = trimmed.strip_prefix("isis circuit-type ")
        && let Some(level) = parse_ios_isis_level(lvl_s.trim())
    {
        let cfg = iface
            .protocols_mut()
            .isis
            .get_or_insert_with(IsisInterfaceConfig::default);
        cfg.level = Some(level);
        return true;
    }
    if let Some(rest) = trimmed.strip_prefix("isis metric ") {
        let tokens: Vec<&str> = rest.split_whitespace().collect();
        match tokens.as_slice() {
            [m_s] => {
                if let Ok(m) = m_s.parse::<u32>() {
                    let cfg = iface
                        .protocols_mut()
                        .isis
                        .get_or_insert_with(IsisInterfaceConfig::default);
                    cfg.metric_l1 = Some(m);
                    cfg.metric_l2 = Some(m);
                    return true;
                }
            }
            [m_s, "level-1"] => {
                if let Ok(m) = m_s.parse::<u32>() {
                    let cfg = iface
                        .protocols_mut()
                        .isis
                        .get_or_insert_with(IsisInterfaceConfig::default);
                    cfg.metric_l1 = Some(m);
                    return true;
                }
            }
            [m_s, "level-2"] => {
                if let Ok(m) = m_s.parse::<u32>() {
                    let cfg = iface
                        .protocols_mut()
                        .isis
                        .get_or_insert_with(IsisInterfaceConfig::default);
                    cfg.metric_l2 = Some(m);
                    return true;
                }
            }
            _ => {}
        }
    }
    if trimmed == "isis network point-to-point" {
        let cfg = iface
            .protocols_mut()
            .isis
            .get_or_insert_with(IsisInterfaceConfig::default);
        cfg.network_type = Some(IsisNetworkType::PointToPoint);
        return true;
    }
    if trimmed == "isis network broadcast" {
        let cfg = iface
            .protocols_mut()
            .isis
            .get_or_insert_with(IsisInterfaceConfig::default);
        cfg.network_type = Some(IsisNetworkType::Broadcast);
        return true;
    }
    if trimmed == "isis passive" {
        let cfg = iface
            .protocols_mut()
            .isis
            .get_or_insert_with(IsisInterfaceConfig::default);
        cfg.passive = true;
        return true;
    }
    if let Some(key) = trimmed
        .strip_prefix("isis password ")
        .or_else(|| trimmed.strip_prefix("isis authentication key-chain "))
    {
        let key = key.trim();
        if !key.is_empty() {
            let cfg = iface
                .protocols_mut()
                .isis
                .get_or_insert_with(IsisInterfaceConfig::default);
            cfg.authentication_key = Some(SecretValue::new(key));
            return true;
        }
    }
    false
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
        model.structure_references_mut().push(StructureRef {
            target: StructureId::new(StructureKind::Vrf, &vrf_name),
            context: format!("router isis {} vrf", proc.tag),
            line_text: Some(text.to_string()),
        });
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
            .and_then(|t| parse_ios_isis_level(t))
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
            .and_then(|t| parse_ios_isis_level(t))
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
            .and_then(|t| parse_ios_isis_level(t))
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
                model.structure_references_mut().push(StructureRef {
                    target: StructureId::new(StructureKind::RoutePolicy, name),
                    context: format!("router isis {} redistribute", proc.tag),
                    line_text: Some(line.to_string()),
                });
                idx += 2;
            }
            "distribute-list" if idx + 2 < tokens.len() && tokens[idx + 1] == "prefix-list" => {
                let name = tokens[idx + 2];
                policy.prefix_list = Some(name.to_string());
                model.structure_references_mut().push(StructureRef {
                    target: StructureId::new(StructureKind::PrefixList, name),
                    context: format!("router isis {} redistribute", proc.tag),
                    line_text: Some(line.to_string()),
                });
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
        if let Some(lvl) = parse_ios_isis_level(tokens[idx]) {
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
                    if parse_ios_isis_level(t).is_none()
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
        && let Some(level) = parse_ios_isis_level(lvl_s.trim())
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
            model.structure_references_mut().push(StructureRef {
                target: StructureId::new(StructureKind::Vrf, vrf_name),
                context: format!("router isis {} vrf", proc.tag),
                line_text: Some(child.to_string()),
            });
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
            model.structure_references_mut().push(StructureRef {
                target: StructureId::new(StructureKind::RoutePolicy, pair[1]),
                context: format!("router isis {proc_tag} {ctx}"),
                line_text: Some(line.to_string()),
            });
        }
    }
}

fn emit_interface_isis(
    tree: &mut Tree,
    iface_id: NodeId,
    iface: &NeutralInterface,
) -> Result<(), RenderError> {
    let Some(cfg) = iface.isis() else {
        return Ok(());
    };
    let v6_only = iface.ipv4_addresses().is_empty() && !iface.ipv6_addresses().is_empty();
    let enable_prefix = if v6_only {
        "ipv6 router isis"
    } else {
        "ip router isis"
    };
    let enable_line = match cfg.process_tag.as_deref() {
        Some(tag) if !tag.is_empty() && tag != DEFAULT_VRF => format!("{enable_prefix} {tag}"),
        _ => enable_prefix.to_string(),
    };
    tree.add_child(iface_id, &enable_line, true, true)?;
    if let Some(level) = cfg.level {
        tree.add_child(
            iface_id,
            &format!("isis circuit-type {}", format_ios_isis_level(level)),
            true,
            true,
        )?;
    }
    match (cfg.metric_l1, cfg.metric_l2) {
        (Some(m1), Some(m2)) if m1 == m2 => {
            tree.add_child(iface_id, &format!("isis metric {m1}"), true, true)?;
        }
        (m1, m2) => {
            if let Some(m) = m1 {
                tree.add_child(iface_id, &format!("isis metric {m} level-1"), true, true)?;
            }
            if let Some(m) = m2 {
                tree.add_child(iface_id, &format!("isis metric {m} level-2"), true, true)?;
            }
        }
    }
    if let Some(net_type) = cfg.network_type {
        let line = match net_type {
            IsisNetworkType::PointToPoint => "isis network point-to-point",
            IsisNetworkType::Broadcast => "isis network broadcast",
        };
        tree.add_child(iface_id, line, true, true)?;
    }
    if cfg.passive {
        tree.add_child(iface_id, "isis passive", true, true)?;
    }
    if let Some(key) = &cfg.authentication_key {
        tree.add_child(
            iface_id,
            &format!("isis password {}", key.reveal()),
            true,
            true,
        )?;
    }
    Ok(())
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
        parts.push(format_ios_isis_level(rule.level).to_string());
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
                line.push_str(format_ios_isis_level(summary.level));
            }
            tree.add_child(isis_id, &line, true, true)?;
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
            tree.add_child(isis_id, &line, true, true)?;
        }
    }
    for leak in &proc.l2_to_l1_leaks {
        if leak.address_family != IsisAddressFamily::Ipv6 {
            let line = format_ios_isis_leak(leak, false);
            tree.add_child(isis_id, &line, true, true)?;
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
                line.push_str(format_ios_isis_level(summary.level));
            }
            tree.add_child(af_id, &line, true, true)?;
        }
    }
    for rule in &proc.redistributions {
        if rule.address_family == IsisAddressFamily::Ipv6 {
            let line = format_ios_isis_redist_rule(rule);
            tree.add_child(af_id, &line, true, true)?;
        }
    }
    for leak in &proc.l2_to_l1_leaks {
        if leak.address_family == IsisAddressFamily::Ipv6 {
            let line = format_ios_isis_leak(leak, true);
            tree.add_child(af_id, &line, true, true)?;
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
            tree.add_child(isis_id, &format!("vrf {}", proc.vrf), true, true)?;
        }
        if let Some(net) = &proc.net_address {
            tree.add_child(isis_id, &format!("net {net}"), true, true)?;
        }
        if proc.level != IsisLevel::Level1_2 {
            tree.add_child(
                isis_id,
                &format!("is-type {}", format_ios_isis_level(proc.level)),
                true,
                true,
            )?;
        }
        if proc.metric_style != IsisMetricStyle::Wide {
            tree.add_child(
                isis_id,
                &format!("metric-style {}", proc.metric_style.as_str()),
                true,
                true,
            )?;
        }
        if proc.passive_interface_default {
            tree.add_child(isis_id, "passive-interface default", true, true)?;
        }
        for iface in &proc.passive_interfaces {
            tree.add_child(isis_id, &format!("passive-interface {iface}"), true, true)?;
        }
        for iface in &proc.active_interfaces {
            tree.add_child(
                isis_id,
                &format!("no passive-interface {iface}"),
                true,
                true,
            )?;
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
        if lower_route_map_child(line, name, &mut stmt, &mut refs) {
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
            model.structure_references_mut().push(StructureRef {
                target: StructureId::new(StructureKind::Vrf, vrf),
                context: format!("crypto keyring {kr_name} vrf"),
                line_text: Some(text.to_string()),
            });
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
                model.structure_references_mut().push(StructureRef {
                    target: StructureId::new(StructureKind::Vrf, vrf),
                    context: format!("crypto isakmp profile {prof_name} vrf"),
                    line_text: Some(line.to_string()),
                });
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

/// Parses Cisco IOS / NX-OS / Arista EOS `ip|ipv6 verify unicast ...` into `iface` (#8078).
pub(crate) fn lower_ios_urpf_line(trimmed: &str, iface: &mut NeutralInterface) -> bool {
    let toks: Vec<&str> = trimmed.split_whitespace().collect();
    match toks.as_slice() {
        ["no", "ip" | "ipv6", "verify", "unicast", ..] => {
            iface.l3_mut().urpf_mode = Some(UrpfMode::Disabled);
            iface.l3_mut().urpf_allow_default = false;
            true
        }
        ["ip" | "ipv6", "verify", "unicast", "reverse-path"] => {
            iface.l3_mut().urpf_mode = Some(UrpfMode::Strict);
            iface.l3_mut().urpf_allow_default = false;
            true
        }
        [
            "ip" | "ipv6",
            "verify",
            "unicast",
            "source",
            "reachable-via",
            via @ ("rx" | "any"),
            rest @ ..,
        ] => {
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

/// Emits Cisco IOS / NX-OS / Arista EOS `ip|ipv6 verify unicast ...` onto `iface_id` (#8078).
pub(crate) fn emit_ios_urpf_line(
    tree: &mut Tree,
    iface_id: NodeId,
    iface: &NeutralInterface,
    dedup: bool,
) -> Result<(), RenderError> {
    let Some(mode) = iface.urpf_mode() else {
        return Ok(());
    };
    let af = if iface.ipv4_addresses().is_empty() && !iface.ipv6_addresses().is_empty() {
        "ipv6"
    } else {
        "ip"
    };
    let allow_def = if iface.urpf_allow_default() {
        " allow-default"
    } else {
        ""
    };
    match mode {
        UrpfMode::Strict => {
            tree.add_child(
                iface_id,
                &format!("{af} verify unicast source reachable-via rx{allow_def}"),
                dedup,
                dedup,
            )?;
        }
        UrpfMode::Loose => {
            tree.add_child(
                iface_id,
                &format!("{af} verify unicast source reachable-via any{allow_def}"),
                dedup,
                dedup,
            )?;
        }
        UrpfMode::Disabled => {}
    }
    Ok(())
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
