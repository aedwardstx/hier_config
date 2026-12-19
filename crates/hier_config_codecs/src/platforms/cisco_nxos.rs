//! Bidirectional vendor-neutral codec for Cisco NX-OS (`Platform::CiscoNxos`).
//!
//! Covers hostname, VRFs (`vrf context`), VLANs, physical/SVI/loopback/port-channel
//! interfaces, IPv4/IPv6 addresses, dot1q access/trunk settings, LAG membership,
//! IPv4/IPv6 ACLs, and global/VRF static routes.

use crate::evpn_topo_codecs::{
    emit_nxos_nve, emit_nxos_vpc_domain, emit_tunnel_lines, emit_vlan_rewrite_line,
    lower_fhrp_line, lower_nxos_nve_stanza, lower_nxos_vpc_domain, lower_tunnel_line,
    lower_vlan_rewrite_line,
};
use crate::ospf_vrf_codecs::{
    emit_ios_eos_interface_ospf_network_type, emit_ios_eos_ospf_advanced_children,
    lower_ios_eos_ospf_advanced_child, lower_ios_eos_ospf_interface_network_types,
};
use crate::platforms::arista_eos::canonicalize_port_token_cow;
use crate::platforms::cisco_ios::{
    emit_ios_urpf_line, format_cisco_extcomm_literals, is_cisco_extcommunity_list,
    lower_ios_urpf_line, parse_cisco_extcomm_literals,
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
use hier_config_ir::evpn::{DEFAULT_FHRP_PRIORITY, FhrpProtocol, FirstHopRedundancyGroup};
use hier_config_ir::primitives::{
    IpPrefix, IpProtocol, Ipv4Prefix, Ipv6Prefix, PortRange, TcpFlags,
};
use hier_config_ir::residual::ConsumedNodes;
use hier_config_ir::routing::{
    BgpNeighbor, BgpOrigin, BgpProcess, CommunityList, CommunityListEntry, MetricOp, OspfArea,
    OspfProcess, TrackKind, TrackObject, parse_ospf_area,
};
use hier_config_ir::schema::{
    AclAction, AclLine, DEFAULT_VRF, IpAccessList, Ipv6AccessList, Ipv6AclLine, NeutralConfig,
    NeutralInterface, NeutralVlan, NeutralVrf, PrefixList, PrefixListEntry, RoutePolicy,
    RoutePolicyAction, RoutePolicyStatement, StaticRoute, StaticRouteNextHop, StructureId,
    StructureKind, StructureRef, SwitchportMode,
};
use hier_config_ir::stp::{StpConfig, StpInterfaceConfig};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Bidirectional [`PlatformCodec`] implementation for Cisco NX-OS.
#[derive(Debug, Clone, Copy, Default)]
pub struct CiscoNxosCodec;

/// Shared static [`CiscoNxosCodec`] instance registered for [`Platform::CiscoNxos`].
pub static CISCO_NXOS_CODEC: CiscoNxosCodec = CiscoNxosCodec;

const ACL_SEQ_STEP: u32 = 10;

impl PlatformCodec for CiscoNxosCodec {
    fn platform(&self) -> Platform {
        Platform::CiscoNxos
    }

    crate::impl_management_and_vendor_ext_hooks!();

    fn canonicalize_tree(&self, tree: &Tree) -> Result<Tree, LowerError> {
        self.canonicalize_owned_tree(tree.clone())
    }

    fn canonicalize_owned_tree(&self, mut tree: Tree) -> Result<Tree, LowerError> {
        let root_children: Vec<NodeId> = tree.arena[tree.root].children.iter().collect();
        let mut community_seq_counts: BTreeMap<String, u32> = BTreeMap::new();

        for child_id in root_children {
            canonicalize_nxos_root_node_in_place(&mut tree, child_id, &mut community_seq_counts);
        }

        Ok(tree)
    }

    fn lower(
        &self,
        canonical_tree: &Tree,
        _vendor_ext: &mut Option<Box<hier_config_ir::VendorExtension>>,
        consumed: &mut ConsumedNodes,
    ) -> Result<NeutralConfig, LowerError> {
        let mut model = NeutralConfig::new();

        for child_id in canonical_tree.arena[canonical_tree.root].children.iter() {
            lower_nxos_root_node(canonical_tree, child_id, &mut model, consumed);
        }
        reconcile_nxos_evpn_vxlan(&mut model);
        lower_ios_eos_ospf_interface_network_types(
            canonical_tree,
            &mut model,
            consumed,
            canonicalize_nxos_interface_name,
        );
        crate::eigrp_rip_codecs::lower_eigrp_rip_and_interface_metrics(
            canonical_tree,
            &mut model,
            consumed,
            canonicalize_nxos_interface_name,
        );
        lower_nxos_eigrp_extras(canonical_tree, &mut model, consumed);
        crate::ipv6_routing_codecs::lower_ospfv3_processes_and_interfaces(
            canonical_tree,
            &mut model,
            consumed,
            canonicalize_nxos_interface_name,
        );
        synthesize_pbr_policies(canonical_tree, &mut model, consumed);
        lower_nxos_isis(canonical_tree, &mut model);

        model.structure_references_mut().sort_by(|a, b| {
            (&a.target, &a.context, &a.line_text).cmp(&(&b.target, &b.context, &b.line_text))
        });

        Ok(model)
    }

    fn emit(
        &self,
        model: &NeutralConfig,
        vendor_ext: Option<&hier_config_ir::VendorExtension>,
    ) -> Result<Tree, RenderError> {
        let mut tree = Tree::for_platform(Platform::CiscoNxos);

        if let Some(hostname) = &model.system.hostname {
            tree.add_child(tree.root, &format!("hostname {hostname}"), false, false)?;
        }

        emit_vlans(&mut tree, model)?;
        emit_stp_global(&mut tree, model, false)?;
        emit_vrfs_and_vrf_routes(&mut tree, model)?;
        if let Some(acls) = model.ipv4_acls() {
            emit_ipv4_acls(&mut tree, acls)?;
        }
        if let Some(acls) = model.ipv6_acls() {
            emit_ipv6_acls(&mut tree, acls)?;
        }
        emit_nxos_prefix_lists(&mut tree, &model.policy.prefix_lists)?;
        emit_nxos_community_lists(&mut tree, &model.policy.community_lists)?;
        emit_nxos_route_policies(
            &mut tree,
            &model.policy.route_policies,
            &model.policy.community_lists,
        )?;
        emit_interfaces(&mut tree, model)?;
        emit_nxos_nve(&mut tree, model)?;
        emit_nxos_evpn(&mut tree, model)?;
        emit_nxos_vpc_domain(&mut tree, model)?;
        crate::eigrp_rip_codecs::emit_eigrp_and_rip_processes(&mut tree, model, false)?;
        emit_nxos_ospf_processes(&mut tree, model)?;
        crate::ipv6_routing_codecs::emit_nxos_ospfv3_processes(&mut tree, model)?;
        emit_nxos_bgp_processes(&mut tree, &model.routing.bgp_processes, model)?;
        emit_nxos_track_objects(&mut tree, &model.routing.track_objects)?;
        emit_global_static_routes(&mut tree, &model.routing.static_routes)?;
        emit_policy_fwd(&mut tree, model)?;
        crate::emit_platform_management_and_ext(self.platform(), model, vendor_ext, &mut tree)?;

        Ok(tree)
    }
}

fn canonicalize_nxos_root_node_in_place(
    tree: &mut Tree,
    child_id: NodeId,
    community_seq_counts: &mut BTreeMap<String, u32>,
) {
    let trimmed = tree.arena[child_id].text.trim();
    if trimmed.is_empty() {
        tree.delete_child(child_id);
        return;
    }

    if let Some(rest) = trimmed.strip_prefix("interface ") {
        let raw_name = rest.trim();
        let canonical_name = canonicalize_nxos_interface_name_cow(raw_name);
        if matches!(canonical_name, Cow::Owned(_))
            || tree.arena[child_id].text.as_ref() != trimmed
            || raw_name.len() != rest.len()
        {
            let header = format!("interface {canonical_name}");
            if tree.arena[child_id].text.as_ref() != header {
                tree.set_text(child_id, &header);
            }
        }
        canonicalize_interface_children_in_place(tree, child_id);
        return;
    }

    if trimmed.starts_with("ip route ") || trimmed.starts_with("ipv6 route ") {
        let canonical = canonicalize_static_route_line_cow(trimmed);
        if tree.arena[child_id].text.as_ref() != canonical.as_ref() {
            let owned = canonical.into_owned();
            tree.set_text(child_id, &owned);
        }
        return;
    }

    if trimmed.starts_with("ip community-list ") || trimmed.starts_with("ip extcommunity-list ") {
        if let Some(canonical) =
            canonicalize_nxos_community_list_line(trimmed, community_seq_counts)
            && tree.arena[child_id].text.as_ref() != canonical
        {
            tree.set_text(child_id, &canonical);
        }
        return;
    }

    if tree.arena[child_id].text.as_ref() != trimmed {
        let owned = trimmed.to_string();
        tree.set_text(child_id, &owned);
    }

    let text = tree.arena[child_id].text.as_ref();
    if text.starts_with("vrf context ") {
        canonicalize_vrf_children_in_place(tree, child_id);
    } else if text.starts_with("ip access-list ") || text.starts_with("ipv6 access-list ") {
        canonicalize_acl_children_in_place(tree, child_id, text.starts_with("ipv6 "));
    } else if text.starts_with("vlan ") {
        canonicalize_vlan_children_in_place(tree, child_id);
    }
}

fn canonicalize_nxos_interface_name_cow(raw: &str) -> Cow<'_, str> {
    let trimmed = raw.trim();
    let Some(digit_idx) = trimmed.find(|c: char| c.is_ascii_digit()) else {
        return Cow::Borrowed(trimmed);
    };
    let (prefix, suffix) = trimmed.split_at(digit_idx);
    let canonical = if prefix.eq_ignore_ascii_case("ethernet")
        || prefix.eq_ignore_ascii_case("eth")
        || prefix.eq_ignore_ascii_case("et")
    {
        "Ethernet"
    } else if prefix.eq_ignore_ascii_case("port-channel")
        || prefix.eq_ignore_ascii_case("portchannel")
        || prefix.eq_ignore_ascii_case("po")
    {
        "port-channel"
    } else if prefix.eq_ignore_ascii_case("loopback") || prefix.eq_ignore_ascii_case("lo") {
        "loopback"
    } else if prefix.eq_ignore_ascii_case("vlan") || prefix.eq_ignore_ascii_case("vl") {
        "Vlan"
    } else if prefix.eq_ignore_ascii_case("mgmt") {
        "mgmt"
    } else if prefix.eq_ignore_ascii_case("null") {
        "Null"
    } else {
        return Cow::Borrowed(trimmed);
    };
    if prefix == canonical {
        Cow::Borrowed(trimmed)
    } else {
        Cow::Owned(format!("{canonical}{suffix}"))
    }
}

/// Expands abbreviated Cisco NX-OS interface names to canonical form.
///
/// Uses `port-channel` (lowercase) to match `CiscoNxosInterfaceOps::bundle_prefix`.
#[must_use]
pub fn canonicalize_nxos_interface_name(raw: &str) -> String {
    canonicalize_nxos_interface_name_cow(raw).into_owned()
}

fn canonicalize_vlan_children_in_place(tree: &mut Tree, parent_id: NodeId) {
    let children: Vec<NodeId> = tree.arena[parent_id].children.iter().collect();
    for child_id in children {
        let text = tree.arena[child_id].text.trim();
        if text == "no shutdown" || text == "state active" {
            tree.delete_child(child_id);
            continue;
        }
        if text == "shutdown" {
            tree.set_text(child_id, "state suspend");
        } else if tree.arena[child_id].text.as_ref() != text {
            let owned = text.to_string();
            tree.set_text(child_id, &owned);
        }
    }
}

fn canonicalize_vrf_children_in_place(tree: &mut Tree, parent_id: NodeId) {
    let children: Vec<NodeId> = tree.arena[parent_id].children.iter().collect();
    for child_id in children {
        let text = tree.arena[child_id].text.trim();
        if text.starts_with("ip route ") || text.starts_with("ipv6 route ") {
            let canonical = canonicalize_static_route_line_cow(text);
            if tree.arena[child_id].text.as_ref() != canonical.as_ref() {
                let owned = canonical.into_owned();
                tree.set_text(child_id, &owned);
            }
            continue;
        }
        if tree.arena[child_id].text.as_ref() != text {
            let owned = text.to_string();
            tree.set_text(child_id, &owned);
        }
    }
}

fn canonicalize_interface_children_in_place(tree: &mut Tree, parent_id: NodeId) {
    let children: Vec<NodeId> = tree.arena[parent_id].children.iter().collect();
    let has_explicit_switchport_mode = children.iter().any(|&id| {
        let t = tree.arena[id].text.trim();
        t == "switchport mode access" || t == "switchport mode trunk"
    });

    let mut allowed_vlans = BTreeSet::new();
    let mut allowed_vlan_nodes: Vec<NodeId> = Vec::new();

    for &child_id in &children {
        if let Some(rest) = tree.arena[child_id]
            .text
            .trim()
            .strip_prefix("switchport trunk allowed vlan ")
        {
            let trimmed = rest.strip_prefix("add ").unwrap_or(rest).trim();
            if let Some(vlans) = parse_vlan_list(trimmed) {
                allowed_vlans.extend(vlans);
                allowed_vlan_nodes.push(child_id);
            }
        }
    }

    let first_allowed_id = allowed_vlan_nodes.first().copied();

    for child_id in children {
        let text = tree.arena[child_id].text.trim();

        if text == "no shutdown" {
            tree.delete_child(child_id);
            continue;
        }
        if text == "switchport" {
            if has_explicit_switchport_mode {
                tree.delete_child(child_id);
            } else {
                tree.set_text(child_id, "switchport mode access");
            }
            continue;
        }
        if !allowed_vlans.is_empty() && allowed_vlan_nodes.contains(&child_id) {
            if first_allowed_id == Some(child_id) {
                let canonical = format!(
                    "switchport trunk allowed vlan {}",
                    format_vlan_ranges(&allowed_vlans)
                );
                if tree.arena[child_id].text.as_ref() != canonical {
                    tree.set_text(child_id, &canonical);
                }
            } else {
                tree.delete_child(child_id);
            }
            continue;
        }

        let canonical_line = canonicalize_nxos_interface_leaf_line_cow(text);

        if tree.arena[child_id].text.as_ref() != canonical_line.as_ref() {
            let owned = canonical_line.into_owned();
            tree.set_text(child_id, &owned);
        }

        if tree.arena[child_id].text.trim().starts_with("hsrp ")
            && !tree.arena[child_id].children.is_empty()
        {
            canonicalize_nxos_hsrp_children_in_place(tree, child_id);
        }
    }

    ensure_nxos_hsrp_version_line(tree, parent_id);
}

fn canonicalize_nxos_interface_leaf_line_cow(text: &str) -> Cow<'_, str> {
    if let Some(rest) = text.strip_prefix("ip address ") {
        canonicalize_ip_address_line_cow(text, rest.trim())
    } else if let Some(group_id) = parse_channel_group(text) {
        Cow::Owned(format!("channel-group {group_id} mode active"))
    } else if let Some(rest) = text.strip_prefix("ipv6 access-group ") {
        Cow::Owned(format!("ipv6 traffic-filter {}", rest.trim()))
    } else if text.starts_with("hsrp version ") {
        Cow::Borrowed("hsrp version 2")
    } else {
        Cow::Borrowed(text)
    }
}

fn ensure_nxos_hsrp_version_line(tree: &mut Tree, parent_id: NodeId) {
    let has_hsrp_group = tree.arena[parent_id].children.iter().any(|cid| {
        let t = tree.arena[cid].text.trim();
        t.strip_prefix("hsrp ")
            .and_then(|s| s.trim().parse::<u16>().ok())
            .is_some()
    });
    let has_hsrp_version = tree.arena[parent_id]
        .children
        .iter()
        .any(|cid| tree.arena[cid].text.trim().starts_with("hsrp version "));
    if has_hsrp_group && !has_hsrp_version {
        let _ = tree.add_child(parent_id, "hsrp version 2", false, false);
    }
}

fn canonicalize_nxos_hsrp_children_in_place(tree: &mut Tree, hsrp_id: NodeId) {
    let children: Vec<NodeId> = tree.arena[hsrp_id].children.iter().collect();
    for cid in children {
        let trimmed = tree.arena[cid].text.trim();
        let canonical: Cow<'_, str> = if trimmed == "preempt" || trimmed.starts_with("preempt ") {
            Cow::Borrowed("preempt")
        } else {
            Cow::Borrowed(trimmed)
        };
        if tree.arena[cid].text.as_ref() != canonical.as_ref() {
            let owned = canonical.into_owned();
            tree.set_text(cid, &owned);
        }
    }
}

fn canonicalize_nxos_community_list_line(
    text: &str,
    seq_counts: &mut BTreeMap<String, u32>,
) -> Option<String> {
    let (prefix_kw, rest) = if let Some(r) = text.strip_prefix("ip community-list ") {
        ("ip community-list", r)
    } else {
        let r = text.strip_prefix("ip extcommunity-list ")?;
        ("ip extcommunity-list", r)
    };
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    let (kind, name, mut idx) = match tokens.as_slice() {
        ["standard", name, ..] => ("standard", *name, 2),
        ["expanded", name, ..] => ("expanded", *name, 2),
        _ => return None,
    };
    if tokens.get(idx) == Some(&"seq")
        && idx + 1 < tokens.len()
        && tokens[idx + 1].parse::<u32>().is_ok()
    {
        idx += 2;
    }
    let action = match tokens.get(idx).copied() {
        Some("permit") => "permit",
        Some("deny") => "deny",
        _ => return None,
    };
    let vals = tokens.get(idx + 1..)?;
    if vals.is_empty() {
        return None;
    }
    let count = seq_counts.entry(format!("{prefix_kw}:{name}")).or_insert(0);
    *count += 1;
    let seq = count.saturating_mul(10);
    Some(format!(
        "{prefix_kw} {kind} {name} seq {seq} {action} {}",
        vals.join(" ")
    ))
}

fn canonicalize_ip_address_line_cow<'a>(full_line: &'a str, rest: &str) -> Cow<'a, str> {
    let mut iter = rest.split_whitespace();
    let Some(first) = iter.next() else {
        return Cow::Borrowed(full_line);
    };
    let Some(second) = iter.next() else {
        return Cow::Borrowed(full_line);
    };
    if let (Ok(ip), Ok(mask)) = (first.parse::<Ipv4Addr>(), second.parse::<Ipv4Addr>())
        && let Some(prefix_len) = mask_to_prefix_len(mask)
    {
        let mut line = format!("ip address {ip}/{prefix_len}");
        for extra in iter {
            line.push(' ');
            line.push_str(extra);
        }
        return Cow::Owned(line);
    }
    Cow::Borrowed(full_line)
}

fn route_tail_needs_reorder(tail: &[&str]) -> bool {
    let mut saw_tag_or_track = false;
    let mut idx = 0;
    while idx < tail.len() {
        let tok = tail[idx];
        if (tok == "tag" || tok == "track") && idx + 1 < tail.len() {
            saw_tag_or_track = true;
            idx += 2;
            continue;
        }
        if saw_tag_or_track && tok.parse::<u8>().is_ok() {
            return true;
        }
        idx += 1;
    }
    false
}

fn append_parsed_route_tail(out: &mut String, parsed: &ParsedRouteTail) {
    let (next_hop, ad, tag, track) = parsed;
    match next_hop {
        StaticRouteNextHop::Ip { address } => {
            let _ = write!(out, " {address}");
        }
        StaticRouteNextHop::Interface { interface } => {
            let _ = write!(out, " {interface}");
        }
        StaticRouteNextHop::InterfaceAndIp { interface, address } => {
            let _ = write!(out, " {interface} {address}");
        }
        StaticRouteNextHop::Discard => {
            out.push_str(" Null0");
        }
        StaticRouteNextHop::NextVrf { vrf } => {
            let _ = write!(out, " vrf {vrf}");
        }
    }
    if let Some(ad_val) = ad {
        let _ = write!(out, " {ad_val}");
    }
    if let Some(tag_val) = tag {
        let _ = write!(out, " tag {tag_val}");
    }
    if let Some(track_val) = track {
        let _ = write!(out, " track {track_val}");
    }
}

fn canonicalize_static_route_line_cow(text: &str) -> Cow<'_, str> {
    let tokens: Vec<&str> = text.split_whitespace().collect();
    if tokens.len() < 4 {
        return Cow::Borrowed(text);
    }
    let is_v6 = tokens[0] == "ipv6";
    let idx = 2;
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
        && matches!(
            canonicalize_nxos_interface_name_cow(tokens[nh_idx]),
            Cow::Owned(_)
        );
    let needs_tail_reorder = route_tail_needs_reorder(tokens.get(nh_idx + 1..).unwrap_or(&[]));

    if !needs_mask_conv
        && !needs_nh_conv
        && !needs_tail_reorder
        && !text.contains("  ")
        && !text.contains('\t')
    {
        return Cow::Borrowed(text);
    }

    let mut out = String::with_capacity(text.len());
    out.push_str(tokens[0]);
    out.push(' ');
    out.push_str(tokens[1]);
    let mut cur = 2;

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
        out.push(' ');
        out.push_str(tokens[cur]);
        cur += 1;
    }

    if let Some(parsed) = parse_route_tail(&tokens[nh_idx..]) {
        append_parsed_route_tail(&mut out, &parsed);
        return Cow::Owned(out);
    }

    if cur < tokens.len() {
        let nh = tokens[cur];
        out.push(' ');
        if nh.parse::<IpAddr>().is_ok() {
            out.push_str(nh);
        } else {
            out.push_str(&canonicalize_nxos_interface_name_cow(nh));
        }
        cur += 1;
    }

    for extra in &tokens[cur..] {
        out.push(' ');
        out.push_str(extra);
    }

    Cow::Owned(out)
}

fn canonicalize_acl_children_in_place(tree: &mut Tree, parent_id: NodeId, is_v6: bool) {
    let children: Vec<NodeId> = tree.arena[parent_id].children.as_slice().to_vec();
    for (idx, &child_id) in children.iter().enumerate() {
        let default_seq = u32::try_from(idx + 1)
            .unwrap_or(u32::MAX / ACL_SEQ_STEP)
            .saturating_mul(ACL_SEQ_STEP);
        let updated = {
            let raw = tree.arena[child_id].text.as_ref();
            let canonical = canonicalize_acl_line_cow(raw.trim(), is_v6, default_seq);
            (raw != canonical.as_ref()).then(|| canonical.into_owned())
        };
        if let Some(owned) = updated {
            tree.set_text(child_id, &owned);
        }
    }
}

fn nxos_acl_tokens_need_canonicalization(tokens: &[&str], is_v6: bool) -> bool {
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
        } else if tok == "established" {
            return true;
        }
        i += 1;
    }
    false
}

fn canonicalize_acl_line_cow(line: &str, is_v6: bool, default_seq: u32) -> Cow<'_, str> {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    if tokens.is_empty() {
        return Cow::Borrowed("");
    }
    let has_seq = tokens[0].parse::<u32>().is_ok();
    let starts_with_action = matches!(tokens[0], "permit" | "deny");
    let changed = (!has_seq && starts_with_action)
        || line.contains("  ")
        || line.contains('\t')
        || nxos_acl_tokens_need_canonicalization(&tokens, is_v6);

    if !changed {
        return Cow::Borrowed(line);
    }

    let mut out = String::with_capacity(line.len() + 12);
    if !has_seq && starts_with_action {
        let _ = write!(out, "{default_seq}");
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
        if tok == "established" {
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
// Lowering helpers
// ---------------------------------------------------------------------------

fn lower_nxos_root_node(
    tree: &Tree,
    child_id: NodeId,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let Some(node) = tree.get(child_id) else {
        return;
    };
    let text = node.text.trim();

    if let Some(rest) = text.strip_prefix("hostname ") {
        let host = rest.trim();
        if !host.is_empty() {
            model.system.hostname = Some(host.to_string());
            consumed.mark(child_id);
        }
    } else if let Some(rest) = text.strip_prefix("vrf context ") {
        lower_vrf_stanza(tree, child_id, rest.trim(), model, consumed);
    } else if let Some(rest) = text.strip_prefix("vlan ") {
        lower_vlan_stanza(tree, child_id, rest.trim(), model, consumed);
    } else if let Some(rest) = text.strip_prefix("interface ") {
        let iface = rest.trim();
        if iface
            .as_bytes()
            .get(..3)
            .is_some_and(|b| b.eq_ignore_ascii_case(b"nve"))
        {
            lower_nxos_nve_stanza(tree, child_id, model, consumed);
        } else {
            lower_interface_stanza(tree, child_id, iface, model, consumed);
        }
    } else if let Some(rest) = text.strip_prefix("vpc domain ") {
        lower_nxos_vpc_domain(tree, child_id, rest.trim(), model, consumed);
        // Unmodeled vPC domain options (`role priority`, `peer-gateway`, `auto-recovery`,
        // `delay restore`, etc.) are not stored on `MlagDomain`; keep them in residual
        // so `to_hconfig()` preserves them losslessly.
    } else if let Some(rest) = text.strip_prefix("ip route ") {
        if node.is_leaf() && lower_ipv4_static_route(DEFAULT_VRF, rest.trim(), text, model) {
            consumed.mark(child_id);
        }
    } else if let Some(rest) = text.strip_prefix("ipv6 route ") {
        if node.is_leaf() && lower_ipv6_static_route(DEFAULT_VRF, rest.trim(), text, model) {
            consumed.mark(child_id);
        }
    } else if let Some(rest) = text.strip_prefix("ip access-list ") {
        lower_ipv4_acl_stanza(tree, child_id, rest.trim(), model, consumed);
    } else if let Some(rest) = text.strip_prefix("ipv6 access-list ") {
        lower_ipv6_acl_stanza(tree, child_id, rest.trim(), model, consumed);
    } else if !lower_policy_fwd_top_node(
        tree,
        child_id,
        model,
        consumed,
        canonicalize_nxos_interface_name,
    ) {
        lower_nxos_routing_root(tree, child_id, node.is_leaf(), text, model, consumed);
    }
}

fn lower_nxos_stp_global_line(text: &str, model: &mut NeutralConfig) -> bool {
    let tokens: Vec<&str> = text.split_whitespace().collect();
    let recognized = matches!(
        tokens.as_slice(),
        ["spanning-tree", "port", "type", "edge" | "network"]
            | [
                "spanning-tree",
                "port",
                "type",
                "edge" | "network",
                "default"
            ]
            | [
                "spanning-tree",
                "port",
                "type",
                "edge",
                "bpduguard" | "bpdufilter"
            ]
            | [
                "spanning-tree",
                "port",
                "type",
                "edge",
                "bpduguard" | "bpdufilter",
                "default"
            ]
            | ["spanning-tree", "loopguard", "default"]
    );
    if recognized {
        model
            .switching_mut()
            .stp
            .get_or_insert_with(StpConfig::default);
    }
    // Keep unmodeled global STP port-type/guard defaults in residual for lossless round-trip.
    false
}

fn lower_nxos_policy_list_root(
    child_id: NodeId,
    is_leaf: bool,
    text: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) -> bool {
    if text.starts_with("ip prefix-list ") {
        if is_leaf && lower_nxos_prefix_list_line(text, model) {
            consumed.mark(child_id);
            if let Some(pl_name) = text
                .strip_prefix("ip prefix-list ")
                .and_then(|r| r.split_whitespace().next())
            {
                consumed.record_definition(
                    StructureId::new(StructureKind::PrefixList, pl_name),
                    child_id,
                );
            }
        }
        return true;
    }
    if text.starts_with("ip extcommunity-list ") {
        if is_leaf && let Some(name) = lower_nxos_extcommunity_list_line(text, model) {
            consumed.mark(child_id);
            consumed.record_definition(
                StructureId::new(StructureKind::CommunityList, name),
                child_id,
            );
        }
        return true;
    }
    if text.starts_with("ip community-list ") {
        if is_leaf && lower_nxos_community_list_line(text, model) {
            consumed.mark(child_id);
            let tokens: Vec<&str> = text
                .trim_start_matches("ip community-list ")
                .split_whitespace()
                .collect();
            if let ["standard" | "expanded", name, ..] = tokens.as_slice() {
                consumed.record_definition(
                    StructureId::new(StructureKind::CommunityList, *name),
                    child_id,
                );
            }
        }
        return true;
    }
    false
}

fn lower_nxos_routing_root(
    tree: &Tree,
    child_id: NodeId,
    is_leaf: bool,
    text: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    if is_leaf && (lower_stp_global_line(text, model) || lower_nxos_stp_global_line(text, model)) {
        consumed.mark(child_id);
        return;
    }
    if lower_nxos_policy_list_root(child_id, is_leaf, text, model, consumed) {
        return;
    }
    if text == "evpn" {
        lower_nxos_evpn_stanza(tree, child_id, model, consumed);
    } else if text.starts_with("route-map ") {
        lower_nxos_route_map(tree, child_id, text, model, consumed);
    } else if text.starts_with("no route-map ") {
        if lower_nxos_no_route_map(text, model) {
            consumed.mark(child_id);
        }
    } else if let Some(rest) = text.strip_prefix("router ospf ") {
        lower_nxos_ospf(tree, child_id, rest.trim(), model, consumed);
    } else if let Some(rest) = text.strip_prefix("router bgp ") {
        lower_nxos_bgp(tree, child_id, rest.trim(), model, consumed);
    } else if text.starts_with("track ") && is_leaf && lower_nxos_track(text, model) {
        consumed.mark(child_id);
    }
}

fn lower_nxos_prefix_list_line(text: &str, model: &mut NeutralConfig) -> bool {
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

fn lower_nxos_extcommunity_list_line(text: &str, model: &mut NeutralConfig) -> Option<String> {
    let rest = text.strip_prefix("ip extcommunity-list ")?;
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    let (expanded, name, mut idx) = match tokens.as_slice() {
        ["standard", name, ..] => (false, *name, 2),
        ["expanded", name, ..] => (true, *name, 2),
        [name, "permit" | "deny", ..] => (false, *name, 1),
        _ => return None,
    };
    if tokens.get(idx) == Some(&"seq")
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
    let entry = model
        .policy_mut()
        .community_lists
        .entry(name.to_string())
        .or_insert_with(|| CommunityList {
            name: name.to_string(),
            expanded,
            entries: Vec::new(),
        });
    entry.expanded = expanded;
    entry.entries.push(CommunityListEntry {
        action,
        communities,
    });
    Some(name.to_string())
}

fn lower_nxos_community_list_line(text: &str, model: &mut NeutralConfig) -> bool {
    let Some(rest) = text.strip_prefix("ip community-list ") else {
        return false;
    };
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    let (expanded, name, mut idx) = match tokens.as_slice() {
        ["standard", name, ..] => (false, *name, 2),
        ["expanded", name, ..] => (true, *name, 2),
        _ => return false,
    };
    if tokens.get(idx) == Some(&"seq")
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

    let entry = model
        .policy_mut()
        .community_lists
        .entry(name.to_string())
        .or_insert_with(|| CommunityList {
            name: name.to_string(),
            expanded,
            entries: Vec::new(),
        });
    entry.expanded = expanded;
    entry.entries.push(CommunityListEntry {
        action,
        communities,
    });
    true
}

fn lower_vrf_stanza(
    tree: &Tree,
    node_id: NodeId,
    vrf_name: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    if vrf_name.is_empty() || vrf_name.contains(char::is_whitespace) {
        return;
    }
    model
        .defined_structures_mut()
        .insert(StructureId::new(StructureKind::Vrf, vrf_name));
    model
        .vrfs
        .entry(vrf_name.to_string())
        .or_insert_with(|| NeutralVrf {
            name: vrf_name.to_string(),
            ..NeutralVrf::default()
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
            if matches!(
                child.text.trim(),
                "address-family ipv4 unicast" | "address-family ipv6 unicast"
            ) {
                lower_vrf_ipv4_af(tree, child_id, vrf_name, model, consumed);
            }
            continue;
        }
        let text = child.text.trim();
        if let Some(desc) = text.strip_prefix("description ") {
            if let Some(vrf) = model.vrfs.get_mut(vrf_name) {
                vrf.description = Some(desc.trim().to_string());
                consumed.mark(child_id);
            }
        } else if let Some(rd) = text.strip_prefix("rd ") {
            if let Some(vrf) = model.vrfs.get_mut(vrf_name) {
                vrf.route_distinguisher = Some(rd.trim().to_string());
                consumed.mark(child_id);
            }
        } else if let Some(vni_s) = text.strip_prefix("vni ")
            && let Ok(vni) = vni_s.trim().parse::<u32>()
        {
            let entry = model
                .overlays_mut()
                .vxlan_vnis
                .entry(vni)
                .or_insert_with(|| hier_config_ir::VxlanVniConfig::l3(vni, vrf_name));
            entry.is_l3 = true;
            entry.vrf = Some(vrf_name.to_string());
            consumed.mark(child_id);
        } else if let Some(rest) = text.strip_prefix("ip route ") {
            if lower_ipv4_static_route(vrf_name, rest.trim(), text, model) {
                consumed.mark(child_id);
            }
        } else if let Some(rest) = text.strip_prefix("ipv6 route ")
            && lower_ipv6_static_route(vrf_name, rest.trim(), text, model)
        {
            consumed.mark(child_id);
        }
    }
}

fn lower_vrf_ipv4_af(
    tree: &Tree,
    af_id: NodeId,
    vrf_name: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let mut af_all_ok = true;
    for af_cid in tree.arena[af_id].children.iter() {
        let Some(af_child) = tree.get(af_cid) else {
            continue;
        };
        let toks: Vec<&str> = af_child.text.split_whitespace().collect();
        let matched = match toks.as_slice() {
            ["route-target", "import", rt] | ["route-target", "import", rt, "evpn"] => {
                if let Some(vrf) = model.vrfs.get_mut(vrf_name) {
                    vrf.import_route_targets.insert((*rt).to_string());
                }
                true
            }
            ["route-target", "export", rt] | ["route-target", "export", rt, "evpn"] => {
                if let Some(vrf) = model.vrfs.get_mut(vrf_name) {
                    vrf.export_route_targets.insert((*rt).to_string());
                }
                true
            }
            ["route-target", "both", rt] | ["route-target", "both", rt, "evpn"] => {
                if let Some(vrf) = model.vrfs.get_mut(vrf_name) {
                    vrf.import_route_targets.insert((*rt).to_string());
                    vrf.export_route_targets.insert((*rt).to_string());
                }
                true
            }
            _ => false,
        };
        if matched {
            consumed.mark(af_cid);
        } else {
            af_all_ok = false;
        }
    }
    if af_all_ok {
        consumed.mark(af_id);
    }
}

fn parse_nxos_vlan_range_list(rest: &str) -> Option<Vec<u16>> {
    let mut ids = Vec::new();
    for part in rest.split(',') {
        let part = part.trim();
        if let Some((a, b)) = part.split_once('-') {
            let start = a.trim().parse::<u16>().ok()?;
            let end = b.trim().parse::<u16>().ok()?;
            if start == 0 || end > 4094 || start > end {
                return None;
            }
            ids.extend(start..=end);
        } else {
            let vid = part.parse::<u16>().ok()?;
            if vid == 0 || vid > 4094 {
                return None;
            }
            ids.push(vid);
        }
    }
    (!ids.is_empty()).then_some(ids)
}

#[allow(clippy::cognitive_complexity)]
fn lower_vlan_stanza(
    tree: &Tree,
    node_id: NodeId,
    rest: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let children: Vec<NodeId> = tree.arena[node_id].children.iter().collect();
    if children.is_empty() && (rest.contains(',') || rest.contains('-')) {
        if let Some(ids) = parse_nxos_vlan_range_list(rest) {
            for vid in ids {
                model
                    .switching_mut()
                    .vlans
                    .entry(vid)
                    .or_insert_with(|| NeutralVlan::new(vid));
                model
                    .defined_structures_mut()
                    .insert(StructureId::new(StructureKind::Vlan, vid.to_string()));
            }
            consumed.mark(node_id);
        }
        return;
    }

    let Ok(vlan_id) = rest.parse::<u16>() else {
        return;
    };
    if vlan_id == 0 || vlan_id > 4094 {
        return;
    }

    model
        .defined_structures_mut()
        .insert(StructureId::new(StructureKind::Vlan, vlan_id.to_string()));
    model
        .switching_mut()
        .vlans
        .entry(vlan_id)
        .or_insert_with(|| NeutralVlan::new(vlan_id));

    if children.is_empty() {
        consumed.mark(node_id);
        return;
    }

    let mut all_consumed = true;
    for child_id in children {
        let Some(child) = tree.get(child_id) else {
            continue;
        };
        if !child.is_leaf() {
            all_consumed = false;
            continue;
        }
        let text = child.text.trim();
        if let Some(name) = text.strip_prefix("name ") {
            if let Some(vlan) = model.switching_mut().vlans.get_mut(&vlan_id) {
                vlan.name = Some(name.trim().to_string());
            }
            consumed.mark(child_id);
        } else if text == "state suspend" || text == "shutdown" {
            if let Some(vlan) = model.switching_mut().vlans.get_mut(&vlan_id) {
                vlan.active = false;
            }
            consumed.mark(child_id);
        } else if text == "state active" || text == "no shutdown" {
            if let Some(vlan) = model.switching_mut().vlans.get_mut(&vlan_id) {
                vlan.active = true;
            }
            consumed.mark(child_id);
        } else if matches!(
            text,
            "private-vlan primary" | "private-vlan community" | "private-vlan isolated"
        ) {
            if let Some(mode) = text.strip_prefix("private-vlan ") {
                if let Some(vlan) = model.switching_mut().vlans.get_mut(&vlan_id) {
                    vlan.extensions_mut().private_vlan_mode = Some(mode.to_string());
                }
                consumed.mark(child_id);
            }
        } else if let Some(assoc) = text.strip_prefix("private-vlan association ") {
            if let Some(vlan) = model.switching_mut().vlans.get_mut(&vlan_id) {
                vlan.extensions_mut().private_vlan_association = Some(assoc.trim().to_string());
            }
            consumed.mark(child_id);
        } else if let Some(vni_s) = text.strip_prefix("vn-segment ")
            && let Ok(vni) = vni_s.trim().parse::<u32>()
        {
            let entry = model
                .overlays_mut()
                .vxlan_vnis
                .entry(vni)
                .or_insert_with(|| hier_config_ir::VxlanVniConfig::l2(vni, vlan_id));
            entry.is_l3 = false;
            entry.vlan = Some(vlan_id);
            consumed.mark(child_id);
        } else {
            all_consumed = false;
        }
    }
    if all_consumed {
        consumed.mark(node_id);
    }
}

#[allow(clippy::cognitive_complexity)]
#[allow(clippy::too_many_lines)]
fn lower_interface_stanza(
    tree: &Tree,
    node_id: NodeId,
    raw_name: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let name = canonicalize_nxos_interface_name(raw_name);
    if name.is_empty() {
        return;
    }

    model
        .defined_structures_mut()
        .insert(StructureId::new(StructureKind::Interface, &name));
    let iface = model
        .interfaces
        .entry(name.clone())
        .or_insert_with(|| NeutralInterface::new(&name));

    let children: Vec<NodeId> = tree.arena[node_id].children.iter().collect();
    if children.is_empty() {
        consumed.mark(node_id);
        return;
    }

    let mut refs = Vec::new();
    let mut vpc_peer_link = false;
    let mut vpc_id: Option<u32> = None;
    let mut has_stp_network = false;
    let mut ospf_area_binding: Option<(String, u32)> = None;
    let mut ospf_cost: Option<u32> = None;
    let mut ospf_passive: Option<bool> = None;
    for child_id in children {
        let Some(child) = tree.get(child_id) else {
            continue;
        };
        let text = child.text.trim();
        if !child.is_leaf() {
            if let Some(group_s) = text.strip_prefix("hsrp ")
                && let Ok(group_id) = group_s.trim().parse::<u16>()
            {
                lower_nxos_hsrp_stanza(tree, child_id, group_id, iface, consumed);
            }
            continue;
        }
        if text.starts_with("hsrp version ") || lower_interface_leaf(text, &name, iface, &mut refs)
        {
            consumed.mark(child_id);
        } else if let Some(binding) = parse_nxos_interface_ospf_area(text) {
            ospf_area_binding = Some(binding);
            consumed.mark(child_id);
        } else if let Some(cost_s) = text.strip_prefix("ip ospf cost ")
            && let Ok(cost) = cost_s.trim().parse::<u32>()
        {
            ospf_cost = Some(cost);
            consumed.mark(child_id);
        } else if text == "ip ospf passive-interface" {
            ospf_passive = Some(true);
            consumed.mark(child_id);
        } else if text == "no ip ospf passive-interface" {
            ospf_passive = Some(false);
            consumed.mark(child_id);
        } else if text == "spanning-tree port type network" {
            has_stp_network = true;
            let stp = iface
                .protocols_mut()
                .stp
                .get_or_insert_with(StpInterfaceConfig::default);
            stp.network_port = true;
            stp.portfast = false;
            consumed.mark(child_id);
        } else if text == "vpc peer-link" {
            vpc_peer_link = true;
            consumed.mark(child_id);
        } else if let Some(id_s) = text.strip_prefix("vpc ")
            && let Ok(id) = id_s.trim().parse::<u32>()
        {
            vpc_id = Some(id);
            consumed.mark(child_id);
        }
    }
    let iface_vrf = iface.vrf().unwrap_or(DEFAULT_VRF).to_string();
    apply_nxos_interface_ospf(
        model,
        &name,
        &iface_vrf,
        ospf_area_binding,
        ospf_cost,
        ospf_passive,
    );
    if has_stp_network {
        model
            .switching_mut()
            .stp
            .get_or_insert_with(StpConfig::default);
    }
    if vpc_peer_link {
        model
            .switching_mut()
            .mlag
            .get_or_insert_with(hier_config_ir::MlagDomain::default)
            .peer_link = Some(name.clone());
    }
    if let Some(id) = vpc_id {
        model
            .switching_mut()
            .mlag
            .get_or_insert_with(hier_config_ir::MlagDomain::default)
            .member_lags
            .insert(id, name);
    }
    model.structure_references_mut().extend(refs);
}

fn lower_nxos_hsrp_stanza(
    tree: &Tree,
    hsrp_id: NodeId,
    group_id: u16,
    iface: &mut NeutralInterface,
    consumed: &mut ConsumedNodes,
) {
    let mut virtual_ip: Option<IpAddr> = None;
    let mut priority = DEFAULT_FHRP_PRIORITY;
    let mut preempt = false;
    let mut any_modeled = false;

    for cid in tree.arena[hsrp_id].children.iter() {
        let Some(child) = tree.get(cid) else {
            continue;
        };
        if !child.is_leaf() {
            continue;
        }
        let text = child.text.trim();
        let tokens: Vec<&str> = text.split_whitespace().collect();
        match tokens.as_slice() {
            ["ip", ip_s] => {
                if let Ok(ip) = ip_s.parse::<IpAddr>() {
                    virtual_ip = Some(ip);
                    any_modeled = true;
                    consumed.mark(cid);
                }
            }
            ["priority", prio_s, ..] => {
                if let Ok(p) = prio_s.parse::<u16>() {
                    priority = p;
                    any_modeled = true;
                    if tokens.len() == 2 {
                        consumed.mark(cid);
                    }
                }
            }
            ["preempt", ..] => {
                preempt = true;
                any_modeled = true;
                consumed.mark(cid);
            }
            ["authentication", "text", secret] => {
                iface
                    .services_mut()
                    .hsrp_auth_text
                    .insert(group_id, hier_config_ir::SecretValue::new(*secret));
                any_modeled = true;
                consumed.mark(cid);
            }
            // Leave other unmodeled HSRP sub-commands unconsumed so `ResidualConfig`
            // preserves them losslessly under `hsrp <group>`.
            _ => {}
        }
    }

    if any_modeled {
        let vip = virtual_ip.unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        if let Some(existing) = iface
            .protocols_mut()
            .fhrp_groups
            .iter_mut()
            .find(|g| g.protocol == FhrpProtocol::Hsrp && g.group_id == group_id)
        {
            if virtual_ip.is_some() {
                existing.virtual_ip = vip;
            }
            if priority != DEFAULT_FHRP_PRIORITY {
                existing.priority = priority;
            }
            if preempt {
                existing.preempt = true;
            }
        } else {
            iface
                .protocols_mut()
                .fhrp_groups
                .push(FirstHopRedundancyGroup {
                    protocol: FhrpProtocol::Hsrp,
                    group_id,
                    virtual_ip: vip,
                    priority,
                    preempt,
                });
        }
    }
}

fn emit_nxos_fhrp_lines(
    tree: &mut Tree,
    parent: NodeId,
    iface: &NeutralInterface,
) -> Result<(), RenderError> {
    let mut groups = iface.fhrp_groups().to_vec();
    groups.sort();
    let has_hsrp = groups.iter().any(|g| g.protocol == FhrpProtocol::Hsrp);
    if has_hsrp {
        tree.add_child(parent, "hsrp version 2", false, false)?;
    }
    for g in groups {
        match g.protocol {
            FhrpProtocol::Hsrp => {
                let hsrp_node =
                    tree.add_child(parent, &format!("hsrp {}", g.group_id), false, false)?;
                if g.preempt {
                    tree.add_child(hsrp_node, "preempt", false, false)?;
                }
                if g.priority != DEFAULT_FHRP_PRIORITY {
                    tree.add_child(hsrp_node, &format!("priority {}", g.priority), false, false)?;
                }
                if g.virtual_ip != IpAddr::V4(Ipv4Addr::UNSPECIFIED) {
                    tree.add_child(hsrp_node, &format!("ip {}", g.virtual_ip), false, false)?;
                }
                if let Some(sec) = iface
                    .services()
                    .and_then(|s| s.hsrp_auth_text.get(&g.group_id))
                {
                    tree.add_child(
                        hsrp_node,
                        &format!("authentication text {}", sec.reveal()),
                        false,
                        false,
                    )?;
                }
            }
            FhrpProtocol::Vrrp => {
                tree.add_child(
                    parent,
                    &format!("vrrp {} ip {}", g.group_id, g.virtual_ip),
                    false,
                    false,
                )?;
                if g.priority != DEFAULT_FHRP_PRIORITY {
                    tree.add_child(
                        parent,
                        &format!("vrrp {} priority {}", g.group_id, g.priority),
                        false,
                        false,
                    )?;
                }
                if g.preempt {
                    tree.add_child(
                        parent,
                        &format!("vrrp {} preempt", g.group_id),
                        false,
                        false,
                    )?;
                }
            }
        }
    }
    Ok(())
}

fn lower_interface_leaf(
    text: &str,
    iface_name: &str,
    iface: &mut NeutralInterface,
    refs: &mut Vec<StructureRef>,
) -> bool {
    if lower_interface_l3_leaf(text, iface_name, iface, refs) {
        return true;
    }
    if lower_fhrp_line(text, iface)
        || lower_tunnel_line(text, iface)
        || lower_vlan_rewrite_line(text, iface)
        || lower_stp_interface_line(text, iface)
        || lower_nxos_stp_interface_line(text, iface)
        || lower_interface_pbr_leaf(text, iface, refs)
    {
        return true;
    }
    if lower_interface_l2_and_acl_leaf(text, iface_name, iface, refs) {
        return true;
    }
    lower_nxos_interface_services_leaf(text, iface)
}

fn lower_nxos_interface_services_leaf(text: &str, iface: &mut NeutralInterface) -> bool {
    if let Some(ip_s) = text.strip_prefix("ip dhcp relay address ")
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
    if text == "no ip redirects" {
        iface.services_mut().ip_redirects = Some(false);
        return true;
    }
    if text == "no ipv6 redirects" {
        iface.services_mut().ipv6_redirects = Some(false);
        return true;
    }
    if let Some(sp) = text.strip_prefix("speed ") {
        let val = sp.trim();
        if !val.is_empty() {
            iface.services_mut().speed = Some(val.to_string());
            return true;
        }
    }
    if text.starts_with("ip flow monitor ") {
        let list = &mut iface.services_mut().flow_monitors;
        if !list.iter().any(|x| x == text) {
            list.push(text.to_string());
        }
        return true;
    }
    if let Some(rest) = text.strip_prefix("bind interface ") {
        iface
            .services_mut()
            .extra_kv
            .insert("bind interface".to_string(), rest.trim().to_string());
        return true;
    }
    if let Some(rest) = text.strip_prefix("fex associate ") {
        iface
            .services_mut()
            .extra_kv
            .insert("fex associate".to_string(), rest.trim().to_string());
        return true;
    }
    if let Some(rest) = text.strip_prefix("switchport description ") {
        iface.services_mut().switchport_description = Some(rest.trim().to_string());
        return true;
    }
    if matches!(
        text,
        "switchport mode fex-fabric"
            | "switchport trunk mode on"
            | "logging event port link-status"
    ) {
        iface.services_mut().extra_flags.insert(text.to_string());
        return true;
    }
    false
}

fn lower_nxos_stp_interface_line(text: &str, iface: &mut NeutralInterface) -> bool {
    let tokens: Vec<&str> = text.split_whitespace().collect();
    match tokens.as_slice() {
        ["spanning-tree", "port", "type", "edge", "trunk"] => {
            let stp = iface
                .protocols_mut()
                .stp
                .get_or_insert_with(StpInterfaceConfig::default);
            stp.portfast = true;
            stp.network_port = false;
            true
        }
        ["spanning-tree", "port", "type", "edge", "bpdufilter"] => {
            let stp = iface
                .protocols_mut()
                .stp
                .get_or_insert_with(StpInterfaceConfig::default);
            stp.portfast = true;
            stp.bpdu_filter = true;
            stp.network_port = false;
            true
        }
        ["spanning-tree", "port", "type", "edge", "bpduguard"] => {
            let stp = iface
                .protocols_mut()
                .stp
                .get_or_insert_with(StpInterfaceConfig::default);
            stp.portfast = true;
            stp.bpdu_guard = true;
            stp.network_port = false;
            true
        }
        ["spanning-tree", "port", "type", "normal"] => {
            if let Some(stp) = iface.protocols.as_deref_mut().and_then(|p| p.stp.as_mut()) {
                stp.portfast = false;
                stp.network_port = false;
            }
            true
        }
        ["spanning-tree", "bpduguard", "disable"] => {
            if let Some(stp) = iface.protocols.as_deref_mut().and_then(|p| p.stp.as_mut()) {
                stp.bpdu_guard = false;
            }
            true
        }
        ["spanning-tree", "guard", "none"] => {
            if let Some(stp) = iface.protocols.as_deref_mut().and_then(|p| p.stp.as_mut()) {
                stp.root_guard = false;
                stp.loop_guard = false;
            }
            true
        }
        _ => false,
    }
}

fn lower_interface_l3_leaf(
    text: &str,
    iface_name: &str,
    iface: &mut NeutralInterface,
    refs: &mut Vec<StructureRef>,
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
    if let Some(rest) = text.strip_prefix("vrf member ") {
        let vrf_name = rest.trim();
        if !vrf_name.is_empty() && !vrf_name.contains(char::is_whitespace) {
            iface.l3_mut().vrf = Some(vrf_name.to_string());
            refs.push(StructureRef {
                target: StructureId::new(StructureKind::Vrf, vrf_name),
                context: format!("interface {iface_name} vrf"),
                line_text: Some(text.to_string()),
            });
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
        let tokens: Vec<&str> = rest.split_whitespace().collect();
        if let Some(first) = tokens.first()
            && let Ok(prefix) = first.parse::<Ipv4Prefix>()
            && (tokens.len() == 1 || (tokens.len() == 2 && tokens[1] == "secondary"))
        {
            iface.l3_mut().ipv4_addresses.push(prefix);
            return true;
        }
        return false;
    }
    if text == "ip forward" {
        iface.l3_mut().ipv4_forwarding_enabled = true;
        return true;
    }
    if let Some(rest) = text.strip_prefix("ipv6 address ") {
        let tokens: Vec<&str> = rest.split_whitespace().collect();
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

fn lower_interface_l2_and_acl_leaf(
    text: &str,
    iface_name: &str,
    iface: &mut NeutralInterface,
    refs: &mut Vec<StructureRef>,
) -> bool {
    if text == "no switchport" {
        iface.l2_mut().mode = Some(SwitchportMode::Routed);
        return true;
    }
    if text == "switchport mode access" {
        iface.l2_mut().mode = Some(SwitchportMode::Access);
        return true;
    }
    if text == "switchport mode trunk" {
        iface.l2_mut().mode = Some(SwitchportMode::Trunk);
        return true;
    }
    if let Some(rest) = text.strip_prefix("switchport access vlan ") {
        if let Ok(vid) = rest.trim().parse::<u16>() {
            iface.l2_mut().access_vlan = Some(vid);
            refs.push(StructureRef {
                target: StructureId::new(StructureKind::Vlan, vid.to_string()),
                context: format!("interface {iface_name} access_vlan"),
                line_text: Some(text.to_string()),
            });
            return true;
        }
        return false;
    }
    if let Some(rest) = text.strip_prefix("switchport trunk native vlan ") {
        if let Ok(vid) = rest.trim().parse::<u16>() {
            iface.l2_mut().native_vlan = Some(vid);
            refs.push(StructureRef {
                target: StructureId::new(StructureKind::Vlan, vid.to_string()),
                context: format!("interface {iface_name} native_vlan"),
                line_text: Some(text.to_string()),
            });
            return true;
        }
        return false;
    }
    if let Some(rest) = text.strip_prefix("switchport trunk allowed vlan ") {
        let raw_list = rest.strip_prefix("add ").unwrap_or(rest).trim();
        if let Some(vlans) = parse_vlan_list(raw_list) {
            for vid in vlans {
                iface.l2_mut().allowed_vlans.insert(vid);
                refs.push(StructureRef {
                    target: StructureId::new(StructureKind::Vlan, vid.to_string()),
                    context: format!("interface {iface_name} allowed_vlans"),
                    line_text: Some(text.to_string()),
                });
            }
            return true;
        }
        return false;
    }
    if let Some(group_id) = parse_channel_group(text) {
        let bundle_name = format!("port-channel{group_id}");
        iface.set_bundle_id(bundle_name.clone());
        refs.push(StructureRef {
            target: StructureId::new(StructureKind::Interface, bundle_name),
            context: format!("interface {iface_name} bundle_id"),
            line_text: Some(text.to_string()),
        });
        return true;
    }
    if let Some(rest) = text.strip_prefix("ip access-group ") {
        return lower_access_group(rest, text, iface_name, iface, refs, false);
    }
    if let Some(rest) = text
        .strip_prefix("ipv6 traffic-filter ")
        .or_else(|| text.strip_prefix("ipv6 access-group "))
    {
        return lower_access_group(rest, text, iface_name, iface, refs, true);
    }
    false
}

fn parse_channel_group(text: &str) -> Option<u32> {
    let rest = text.strip_prefix("channel-group ")?;
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    match tokens.as_slice() {
        [id_s] | [id_s, "mode", _] => id_s.parse::<u32>().ok(),
        _ => None,
    }
}

fn lower_access_group(
    rest: &str,
    line_text: &str,
    iface_name: &str,
    iface: &mut NeutralInterface,
    refs: &mut Vec<StructureRef>,
    is_v6: bool,
) -> bool {
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    if tokens.len() != 2 {
        return false;
    }
    let acl_name = tokens[0];
    let dir = tokens[1];
    let (kind, field_label) = match (is_v6, dir) {
        (false, "in") => {
            iface.security_mut().ingress_ipv4_acl = Some(acl_name.to_string());
            (StructureKind::Ipv4Acl, "ingress_ipv4_acl")
        }
        (false, "out") => {
            iface.security_mut().egress_ipv4_acl = Some(acl_name.to_string());
            (StructureKind::Ipv4Acl, "egress_ipv4_acl")
        }
        (true, "in") => {
            iface.security_mut().ingress_ipv6_acl = Some(acl_name.to_string());
            (StructureKind::Ipv6Acl, "ingress_ipv6_acl")
        }
        (true, "out") => {
            iface.security_mut().egress_ipv6_acl = Some(acl_name.to_string());
            (StructureKind::Ipv6Acl, "egress_ipv6_acl")
        }
        _ => return false,
    };
    refs.push(StructureRef {
        target: StructureId::new(kind, acl_name),
        context: format!("interface {iface_name} {field_label}"),
        line_text: Some(line_text.to_string()),
    });
    true
}

fn lower_ipv4_static_route(
    vrf: &str,
    rest: &str,
    line_text: &str,
    model: &mut NeutralConfig,
) -> bool {
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    if tokens.len() < 2 {
        return false;
    }
    let Ok(prefix) = tokens[0].parse::<Ipv4Prefix>() else {
        return false;
    };
    let Some((next_hop, admin_distance, tag, track_id)) = parse_route_tail(&tokens[1..]) else {
        return false;
    };
    if let StaticRouteNextHop::Interface { ref interface }
    | StaticRouteNextHop::InterfaceAndIp { ref interface, .. } = next_hop
    {
        model.structure_references_mut().push(StructureRef {
            target: StructureId::new(StructureKind::Interface, interface.clone()),
            context: "static_route next_hop".to_string(),
            line_text: Some(line_text.to_string()),
        });
    }
    model.routing.static_routes.push(StaticRoute {
        vrf: vrf.to_string(),
        prefix: IpPrefix::V4(prefix),
        next_hop,
        admin_distance,
        tag,
        track_id,
        as_path: Vec::new(),
        color: None,
        color2: None,
        no_resolve: false,
    });
    true
}

fn lower_ipv6_static_route(
    vrf: &str,
    rest: &str,
    line_text: &str,
    model: &mut NeutralConfig,
) -> bool {
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    if tokens.len() < 2 {
        return false;
    }
    let Ok(prefix) = tokens[0].parse::<Ipv6Prefix>() else {
        return false;
    };
    let Some((next_hop, admin_distance, tag, track_id)) = parse_route_tail(&tokens[1..]) else {
        return false;
    };
    if let StaticRouteNextHop::Interface { ref interface }
    | StaticRouteNextHop::InterfaceAndIp { ref interface, .. } = next_hop
    {
        model.structure_references_mut().push(StructureRef {
            target: StructureId::new(StructureKind::Interface, interface.clone()),
            context: "static_route next_hop".to_string(),
            line_text: Some(line_text.to_string()),
        });
    }
    model.routing.static_routes.push(StaticRoute {
        vrf: vrf.to_string(),
        prefix: IpPrefix::V6(prefix),
        next_hop,
        admin_distance,
        tag,
        track_id,
        as_path: Vec::new(),
        color: None,
        color2: None,
        no_resolve: false,
    });
    true
}

type ParsedRouteTail = (StaticRouteNextHop, Option<u8>, Option<u32>, Option<u32>);

fn parse_route_tail(tokens: &[&str]) -> Option<ParsedRouteTail> {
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
        let iface = canonicalize_nxos_interface_name(first);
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
        } else if tokens[idx] == "track" && idx + 1 < tokens.len() {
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

fn lower_ipv4_acl_stanza(
    tree: &Tree,
    node_id: NodeId,
    name: &str,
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
        if let Some(line) = parse_ipv4_acl_line(child.text.trim()) {
            acl.lines.push(line);
            consumed.mark(child_id);
        }
    }
}

fn lower_ipv6_acl_stanza(
    tree: &Tree,
    node_id: NodeId,
    name: &str,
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
        if let Some(line) = parse_ipv6_acl_line(child.text.trim()) {
            acl.lines.push(line);
            consumed.mark(child_id);
        }
    }
}

fn parse_ipv4_acl_line(line: &str) -> Option<AclLine> {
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
            let p = parse_acl_protocol(tokens.get(idx)?, false)?;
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

    let (tcp_flags, icmp_type, icmp_code, log) = parse_acl_tail(&tokens[idx..], protocol)?;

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

fn parse_ipv6_acl_line(line: &str) -> Option<Ipv6AclLine> {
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

    let protocol = parse_acl_protocol(tokens.get(idx)?, true)?;
    idx += 1;

    let src_prefix = parse_v6_endpoint(&tokens, &mut idx).ok()?;
    let src_ports = parse_port_matcher(&tokens, &mut idx);
    let dst_prefix = parse_v6_endpoint(&tokens, &mut idx).ok()?;
    let dst_ports = parse_port_matcher(&tokens, &mut idx);

    let (tcp_flags, icmp_type, icmp_code, log) = parse_acl_tail(&tokens[idx..], protocol)?;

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

fn parse_acl_protocol(tok: &str, is_v6: bool) -> Option<IpProtocol> {
    match tok.to_ascii_lowercase().as_str() {
        "ip" if !is_v6 => Some(IpProtocol::Any),
        "ipv6" if is_v6 => Some(IpProtocol::Any),
        other => other.parse::<IpProtocol>().ok(),
    }
}

fn parse_v4_endpoint(tokens: &[&str], idx: &mut usize) -> Result<Option<Ipv4Prefix>, ()> {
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

fn parse_v6_endpoint(tokens: &[&str], idx: &mut usize) -> Result<Option<Ipv6Prefix>, ()> {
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

fn parse_port_matcher(tokens: &[&str], idx: &mut usize) -> Vec<PortRange> {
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

fn parse_port(tok: &str) -> Option<u16> {
    canonicalize_port_token_cow(tok).parse::<u16>().ok()
}

type AclTail = (Option<TcpFlags>, Option<u8>, Option<u8>, bool);

fn parse_acl_tail(tokens: &[&str], protocol: IpProtocol) -> Option<AclTail> {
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

// ---------------------------------------------------------------------------
// Emission helpers
// ---------------------------------------------------------------------------

fn emit_vlans(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    for vlan in model.vlans().into_iter().flat_map(BTreeMap::values) {
        let node = tree.add_child(tree.root, &format!("vlan {}", vlan.id), false, false)?;
        if let Some(name) = &vlan.name {
            tree.add_child(node, &format!("name {name}"), false, false)?;
        }
        if !vlan.active {
            tree.add_child(node, "state suspend", false, false)?;
        }
        if let Some(ext) = &vlan.extensions {
            if let Some(ref mode) = ext.private_vlan_mode {
                tree.add_child(node, &format!("private-vlan {mode}"), false, false)?;
            }
            if let Some(ref assoc) = ext.private_vlan_association {
                tree.add_child(
                    node,
                    &format!("private-vlan association {assoc}"),
                    false,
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
            tree.add_child(node, &format!("vn-segment {}", vni.vni), false, false)?;
        }
    }
    Ok(())
}

fn emit_vrfs_and_vrf_routes(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    let mut vrf_names: BTreeSet<String> = model.vrfs.keys().cloned().collect();
    for route in &model.routing.static_routes {
        if route.vrf != DEFAULT_VRF {
            vrf_names.insert(route.vrf.clone());
        }
    }

    for vrf_name in vrf_names {
        let node = tree.add_child(tree.root, &format!("vrf context {vrf_name}"), false, false)?;
        if let Some(vrf) = model.vrfs.get(&vrf_name) {
            if let Some(desc) = &vrf.description {
                tree.add_child(node, &format!("description {desc}"), false, false)?;
            }
            if let Some(rd) = &vrf.route_distinguisher {
                tree.add_child(node, &format!("rd {rd}"), false, false)?;
            }
            if !vrf.import_route_targets.is_empty() || !vrf.export_route_targets.is_empty() {
                let af_node = tree.add_child(node, "address-family ipv4 unicast", false, false)?;
                for rt in &vrf.import_route_targets {
                    tree.add_child(af_node, &format!("route-target import {rt}"), false, false)?;
                }
                for rt in &vrf.export_route_targets {
                    tree.add_child(af_node, &format!("route-target export {rt}"), false, false)?;
                }
            }
        }
        if let Some(vni) = model
            .vxlan_vnis()
            .into_iter()
            .flat_map(BTreeMap::values)
            .find(|v| v.is_l3 && v.vrf.as_deref() == Some(vrf_name.as_str()))
        {
            tree.add_child(node, &format!("vni {}", vni.vni), false, false)?;
        }
        for route in model
            .routing
            .static_routes
            .iter()
            .filter(|r| r.vrf == vrf_name)
        {
            let line = format_static_route(route)?;
            tree.add_child(node, &line, false, false)?;
        }
    }
    Ok(())
}

fn emit_interfaces(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    for iface in model.interfaces.values() {
        let node = tree.add_child(
            tree.root,
            &format!("interface {}", iface.name),
            false,
            false,
        )?;
        emit_interface_l2_and_meta(tree, node, iface)?;
        emit_interface_l3_and_acl(tree, node, iface)?;
        emit_nxos_interface_ospf(tree, node, iface, model)?;
        emit_ios_eos_interface_ospf_network_type(
            tree,
            node,
            &iface.name,
            iface.vrf().unwrap_or(DEFAULT_VRF),
            model,
            false,
        )?;
        if let Some(mlag) = model.mlag() {
            if mlag.peer_link.as_deref() == Some(iface.name.as_str()) {
                tree.add_child(node, "vpc peer-link", false, false)?;
            }
            for (&id, member) in &mlag.member_lags {
                if member == &iface.name {
                    tree.add_child(node, &format!("vpc {id}"), false, false)?;
                }
            }
        }
    }
    Ok(())
}

fn emit_interface_l2_and_meta(
    tree: &mut Tree,
    node: NodeId,
    iface: &NeutralInterface,
) -> Result<(), RenderError> {
    if let Some(desc) = &iface.description {
        tree.add_child(node, &format!("description {desc}"), false, false)?;
    }
    if let Some(vrf) = iface.vrf() {
        tree.add_child(node, &format!("vrf member {vrf}"), false, false)?;
    }
    if let Some(mtu) = iface.mtu {
        tree.add_child(node, &format!("mtu {mtu}"), false, false)?;
    }
    match iface.switchport_mode() {
        Some(SwitchportMode::Routed) => {
            tree.add_child(node, "no switchport", false, false)?;
        }
        Some(SwitchportMode::Access) => {
            tree.add_child(node, "switchport mode access", false, false)?;
        }
        Some(SwitchportMode::Trunk) => {
            tree.add_child(node, "switchport mode trunk", false, false)?;
        }
        None => {}
    }
    if let Some(vid) = iface.access_vlan() {
        tree.add_child(node, &format!("switchport access vlan {vid}"), false, false)?;
    }
    if let Some(vid) = iface.native_vlan() {
        tree.add_child(
            node,
            &format!("switchport trunk native vlan {vid}"),
            false,
            false,
        )?;
    }
    if let Some(allowed) = iface.allowed_vlans() {
        tree.add_child(
            node,
            &format!(
                "switchport trunk allowed vlan {}",
                format_vlan_ranges(&allowed.to_btree_set())
            ),
            false,
            false,
        )?;
    }
    if let Some(bundle) = &iface.bundle_id
        && let Some(num) = extract_bundle_number(bundle)
    {
        tree.add_child(
            node,
            &format!("channel-group {num} mode active"),
            false,
            false,
        )?;
    }
    emit_vlan_rewrite_line(tree, node, iface, false)?;
    emit_nxos_fhrp_lines(tree, node, iface)?;
    emit_tunnel_lines(tree, node, iface)?;
    emit_stp_interface_lines(tree, node, iface)?;
    crate::eigrp_rip_codecs::emit_interface_eigrp_metrics(tree, node, iface, false)?;
    crate::ipv6_routing_codecs::emit_nxos_interface_ospfv3(tree, node, iface)?;
    emit_nxos_interface_services(tree, node, iface)
}

fn emit_nxos_interface_services(
    tree: &mut Tree,
    node: NodeId,
    iface: &NeutralInterface,
) -> Result<(), RenderError> {
    let Some(svc) = iface.services() else {
        return Ok(());
    };
    for helper in &svc.dhcp_helpers {
        tree.add_child(
            node,
            &format!("ip dhcp relay address {}", helper.address),
            false,
            false,
        )?;
    }
    if svc.ip_redirects == Some(false) {
        tree.add_child(node, "no ip redirects", false, false)?;
    }
    if svc.ipv6_redirects == Some(false) {
        tree.add_child(node, "no ipv6 redirects", false, false)?;
    }
    if let Some(sp) = &svc.speed {
        tree.add_child(node, &format!("speed {sp}"), false, false)?;
    }
    for fm in &svc.flow_monitors {
        tree.add_child(node, fm, false, false)?;
    }
    for (k, v) in &svc.extra_kv {
        tree.add_child(node, &format!("{k} {v}"), false, false)?;
    }
    if let Some(ref sd) = svc.switchport_description {
        tree.add_child(node, &format!("switchport description {sd}"), false, false)?;
    }
    for flag in &svc.extra_flags {
        tree.add_child(node, flag, false, false)?;
    }
    Ok(())
}

fn emit_interface_l3_and_acl(
    tree: &mut Tree,
    node: NodeId,
    iface: &NeutralInterface,
) -> Result<(), RenderError> {
    for (idx, addr) in iface.ipv4_addresses().iter().enumerate() {
        let line = if idx == 0 {
            format!("ip address {addr}")
        } else {
            format!("ip address {addr} secondary")
        };
        tree.add_child(node, &line, false, false)?;
    }
    for addr in iface.ipv6_addresses() {
        tree.add_child(node, &format!("ipv6 address {addr}"), false, false)?;
    }
    if iface.ipv4_forwarding_enabled() {
        tree.add_child(node, "ip forward", false, false)?;
    }
    if let Some(acl) = iface.ingress_ipv4_acl() {
        tree.add_child(node, &format!("ip access-group {acl} in"), false, false)?;
    }
    if let Some(acl) = iface.egress_ipv4_acl() {
        tree.add_child(node, &format!("ip access-group {acl} out"), false, false)?;
    }
    if let Some(acl) = iface.ingress_ipv6_acl() {
        tree.add_child(node, &format!("ipv6 traffic-filter {acl} in"), false, false)?;
    }
    if let Some(pbr) = iface.pbr_policy() {
        tree.add_child(node, &format!("ip policy route-map {pbr}"), false, false)?;
    }
    if let Some(acl) = iface.egress_ipv6_acl() {
        tree.add_child(
            node,
            &format!("ipv6 traffic-filter {acl} out"),
            false,
            false,
        )?;
    }
    emit_ios_urpf_line(tree, node, iface, false)?;
    match iface.snmp_trap_link_status() {
        Some(false) => {
            tree.add_child(node, "no snmp trap link-status", false, false)?;
        }
        Some(true) => {
            tree.add_child(node, "snmp trap link-status", false, false)?;
        }
        None => {}
    }
    if !iface.enabled {
        tree.add_child(node, "shutdown", false, false)?;
    }
    Ok(())
}

fn emit_global_static_routes(tree: &mut Tree, routes: &[StaticRoute]) -> Result<(), RenderError> {
    for route in routes.iter().filter(|r| r.vrf == DEFAULT_VRF) {
        let line = format_static_route(route)?;
        tree.add_child(tree.root, &line, false, false)?;
    }
    Ok(())
}

fn format_static_route(route: &StaticRoute) -> Result<String, RenderError> {
    let mut line = match route.prefix {
        IpPrefix::V4(v4) => format!("ip route {v4}"),
        IpPrefix::V6(v6) => format!("ipv6 route {v6}"),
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
            line.push_str(" Null0");
        }
        StaticRouteNextHop::NextVrf { .. } => {
            return Err(RenderError::UnsupportedFeature {
                platform: Platform::CiscoNxos,
                feature: "static_route.next_vrf".to_string(),
            });
        }
    }
    if let Some(ad) = route.admin_distance {
        let _ = write!(line, " {ad}");
    }
    if let Some(tag) = route.tag {
        let _ = write!(line, " tag {tag}");
    }
    if let Some(track) = route.track_id {
        let _ = write!(line, " track {track}");
    }
    Ok(line)
}

fn emit_ipv4_acls(
    tree: &mut Tree,
    acls: &BTreeMap<String, IpAccessList>,
) -> Result<(), RenderError> {
    for acl in acls.values() {
        let parent = tree.add_child(
            tree.root,
            &format!("ip access-list {}", acl.name),
            false,
            false,
        )?;
        for (idx, line) in acl.lines.iter().enumerate() {
            let seq = line.sequence.unwrap_or_else(|| {
                u32::try_from(idx + 1)
                    .unwrap_or(u32::MAX / ACL_SEQ_STEP)
                    .saturating_mul(ACL_SEQ_STEP)
            });
            let text = format_ipv4_acl_line(line, seq);
            tree.add_child(parent, &text, false, false)?;
        }
    }
    Ok(())
}

fn emit_ipv6_acls(
    tree: &mut Tree,
    acls: &BTreeMap<String, Ipv6AccessList>,
) -> Result<(), RenderError> {
    for acl in acls.values() {
        let parent = tree.add_child(
            tree.root,
            &format!("ipv6 access-list {}", acl.name),
            false,
            false,
        )?;
        for (idx, line) in acl.lines.iter().enumerate() {
            let seq = line.sequence.unwrap_or_else(|| {
                u32::try_from(idx + 1)
                    .unwrap_or(u32::MAX / ACL_SEQ_STEP)
                    .saturating_mul(ACL_SEQ_STEP)
            });
            let text = format_ipv6_acl_line(line, seq);
            tree.add_child(parent, &text, false, false)?;
        }
    }
    Ok(())
}

fn format_ipv4_acl_line(line: &AclLine, seq: u32) -> String {
    let mut parts = vec![
        seq.to_string(),
        match line.action {
            AclAction::Permit => "permit".to_string(),
            AclAction::Deny => "deny".to_string(),
        },
        line.service_object_group.as_ref().map_or_else(
            || match line.protocol {
                IpProtocol::Any => "ip".to_string(),
                other => other.to_string(),
            },
            |grp| format!("object-group {grp}"),
        ),
        line.src_object_group.as_ref().map_or_else(
            || {
                line.src_prefix
                    .map_or_else(|| "any".to_string(), |p| p.to_string())
            },
            |grp| format!("addrgroup {grp}"),
        ),
    ];
    append_port_tokens(&mut parts, &line.src_ports);
    parts.push(line.dst_object_group.as_ref().map_or_else(
        || {
            line.dst_prefix
                .map_or_else(|| "any".to_string(), |p| p.to_string())
        },
        |grp| format!("addrgroup {grp}"),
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

fn format_ipv6_acl_line(line: &Ipv6AclLine, seq: u32) -> String {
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

fn append_port_tokens(tokens: &mut Vec<String>, port_ranges: &[PortRange]) {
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

fn append_acl_tail_tokens(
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
// Utility helpers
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

fn extract_bundle_number(bundle_name: &str) -> Option<u32> {
    let idx = bundle_name.find(|c: char| c.is_ascii_digit())?;
    bundle_name[idx..].parse::<u32>().ok()
}

fn parse_vlan_list(spec: &str) -> Option<BTreeSet<u16>> {
    let mut set = BTreeSet::new();
    for part in spec.split(',') {
        let part = part.trim();
        if part.is_empty() {
            return None;
        }
        if let Some((start_s, end_s)) = part.split_once('-') {
            let start = start_s.trim().parse::<u16>().ok()?;
            let end = end_s.trim().parse::<u16>().ok()?;
            if start == 0 || end > 4094 || start > end {
                return None;
            }
            for id in start..=end {
                set.insert(id);
            }
        } else {
            let id = part.parse::<u16>().ok()?;
            if id == 0 || id > 4094 {
                return None;
            }
            set.insert(id);
        }
    }
    (!set.is_empty()).then_some(set)
}

fn format_vlan_ranges(vlans: &BTreeSet<u16>) -> String {
    let mut out = String::new();
    let mut iter = vlans.iter().copied();
    let Some(mut start) = iter.next() else {
        return out;
    };
    let mut end = start;
    for v in iter {
        if v != end + 1 {
            append_range(&mut out, start, end);
            start = v;
        }
        end = v;
    }
    append_range(&mut out, start, end);
    out
}

fn append_range(out: &mut String, start: u16, end: u16) {
    if !out.is_empty() {
        out.push(',');
    }
    if start == end {
        let _ = write!(out, "{start}");
    } else {
        let _ = write!(out, "{start}-{end}");
    }
}

// ---------------------------------------------------------------------------
// NX-OS route-map, router bgp, and track
// ---------------------------------------------------------------------------

#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
fn lower_nxos_route_map(
    tree: &Tree,
    node_id: NodeId,
    text: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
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
        let line = child.text.trim();
        let matched = if let Some(pl) = line.strip_prefix("match ip address prefix-list ") {
            stmt.match_prefix_lists.push(pl.trim().to_string());
            true
        } else if let Some(ifaces_s) = line.strip_prefix("match interface ") {
            let ifaces: Vec<String> = ifaces_s
                .split_whitespace()
                .map(canonicalize_nxos_interface_name)
                .filter(|s| !s.is_empty())
                .collect();
            if ifaces.is_empty() {
                false
            } else {
                stmt.match_interfaces.extend(ifaces);
                true
            }
        } else if let Some(cl) = line
            .strip_prefix("match community ")
            .or_else(|| line.strip_prefix("match extcommunity "))
        {
            let names: Vec<&str> = cl
                .split_whitespace()
                .filter(|t| *t != "exact-match")
                .collect();
            if names.is_empty() {
                false
            } else {
                for cl_name in names {
                    stmt.match_communities.push(cl_name.to_string());
                    model.structure_references_mut().push(StructureRef {
                        target: StructureId::new(StructureKind::CommunityList, cl_name),
                        context: format!("route-map {name} match_community"),
                        line_text: Some(line.to_string()),
                    });
                }
                true
            }
        } else if let Some(w_s) = line.strip_prefix("set weight ")
            && let Ok(w) = w_s.trim().parse::<u32>()
        {
            stmt.set_weight = Some(w);
            true
        } else if let Some(lp_s) = line.strip_prefix("set local-preference ") {
            let trimmed_lp = lp_s.trim();
            if let Some(plus) = trimmed_lp.strip_prefix('+')
                && let Ok(delta) = plus.parse::<u32>()
            {
                stmt.set_local_preference_op = Some(MetricOp::Add(delta));
                true
            } else if let Some(minus) = trimmed_lp.strip_prefix('-')
                && let Ok(delta) = minus.parse::<u32>()
            {
                stmt.set_local_preference_op = Some(MetricOp::Subtract(delta));
                true
            } else if let Ok(lp) = trimmed_lp.parse::<u32>() {
                stmt.set_local_preference = Some(lp);
                true
            } else {
                false
            }
        } else if let Some(prepend_s) = line.strip_prefix("set as-path prepend ") {
            let mut asns = Vec::new();
            let mut ok = true;
            for tok in prepend_s.split_whitespace() {
                if tok.eq_ignore_ascii_case("auto") {
                    asns.push(0);
                } else if let Ok(asn) = tok.parse::<u32>() {
                    asns.push(asn);
                } else {
                    ok = false;
                    break;
                }
            }
            if ok && !asns.is_empty() {
                stmt.set_as_path_prepend = asns;
                true
            } else {
                false
            }
        } else if let Some(nh_s) = line.strip_prefix("set ip next-hop ")
            && let Ok(nh) = nh_s.trim().parse::<IpAddr>()
        {
            stmt.set_next_hop = Some(nh);
            true
        } else if let Some(med_s) = line.strip_prefix("set metric ") {
            let trimmed_med = med_s.trim();
            if let Some(plus) = trimmed_med.strip_prefix('+')
                && let Ok(delta) = plus.parse::<u32>()
            {
                stmt.set_metric_op = Some(MetricOp::Add(delta));
                true
            } else if let Some(minus) = trimmed_med.strip_prefix('-')
                && let Ok(delta) = minus.parse::<u32>()
            {
                stmt.set_metric_op = Some(MetricOp::Subtract(delta));
                true
            } else if let Ok(med) = trimmed_med.parse::<u32>() {
                stmt.set_metric = Some(med);
                true
            } else {
                false
            }
        } else if let Some(ext_rest) = line.strip_prefix("set extcommunity ") {
            let ext_tokens: Vec<&str> = ext_rest.split_whitespace().collect();
            let (additive, body) =
                if ext_tokens.last() == Some(&"additive") && ext_tokens.len() >= 2 {
                    (true, &ext_tokens[..ext_tokens.len() - 1])
                } else {
                    (false, ext_tokens.as_slice())
                };
            if let Some(parsed) = parse_cisco_extcomm_literals(body) {
                if additive {
                    stmt.add_communities.extend(parsed);
                } else {
                    stmt.set_communities.extend(parsed);
                }
                true
            } else {
                false
            }
        } else if let Some(comm_rest) = line.strip_prefix("set community ") {
            let comm_tokens: Vec<&str> = comm_rest.split_whitespace().collect();
            if comm_tokens.last() == Some(&"additive") && comm_tokens.len() >= 2 {
                for tok in &comm_tokens[..comm_tokens.len() - 1] {
                    stmt.add_communities.push((*tok).to_string());
                }
                true
            } else if !comm_tokens.is_empty() {
                stmt.set_communities = comm_tokens.iter().map(|s| (*s).to_string()).collect();
                true
            } else {
                false
            }
        } else if let Some(del) = line.strip_prefix("set comm-list ") {
            let toks: Vec<&str> = del.split_whitespace().collect();
            if let [cl_name, "delete"] = toks.as_slice() {
                stmt.delete_communities.push((*cl_name).to_string());
                true
            } else {
                false
            }
        } else if let Some(origin_s) = line.strip_prefix("set origin ") {
            match origin_s.trim() {
                "igp" => {
                    stmt.set_origin = Some(BgpOrigin::Igp);
                    true
                }
                "egp" => {
                    stmt.set_origin = Some(BgpOrigin::Egp);
                    true
                }
                "incomplete" => {
                    stmt.set_origin = Some(BgpOrigin::Incomplete);
                    true
                }
                _ => false,
            }
        } else if let Some(tag_s) = line.strip_prefix("set tag ")
            && let Ok(tag) = tag_s.trim().parse::<u32>()
        {
            stmt.set_tag = Some(tag);
            true
        } else if line == "continue" {
            stmt.continue_seq = Some(0);
            stmt.on_match = hier_config_ir::TermFlow::NextTerm {
                target_seq: None,
                match_original: true,
            };
            true
        } else if let Some(seq_s) = line.strip_prefix("continue ")
            && let Ok(seq) = seq_s.trim().parse::<u32>()
        {
            stmt.continue_seq = Some(seq);
            stmt.on_match = hier_config_ir::TermFlow::NextTerm {
                target_seq: if seq == 0 { None } else { Some(seq) },
                match_original: true,
            };
            true
        } else {
            crate::eigrp_rip_codecs::lower_route_map_metric_and_source_protocol(line, &mut stmt)
        };
        if matched {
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

fn emit_nxos_prefix_lists(
    tree: &mut Tree,
    prefix_lists: &BTreeMap<String, PrefixList>,
) -> Result<(), RenderError> {
    for pl in prefix_lists.values() {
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
            tree.add_child(tree.root, &line, false, false)?;
        }
    }
    Ok(())
}

fn emit_nxos_community_lists(
    tree: &mut Tree,
    community_lists: &BTreeMap<String, CommunityList>,
) -> Result<(), RenderError> {
    for cl in community_lists.values() {
        let is_ext = is_cisco_extcommunity_list(cl);
        let kind = if cl.expanded { "expanded" } else { "standard" };
        for (idx, entry) in cl.entries.iter().enumerate() {
            let seq = u32::try_from(idx + 1).unwrap_or(1).saturating_mul(10);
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
                format!(
                    "ip extcommunity-list {kind} {} seq {seq} {act} {body}",
                    cl.name
                )
            } else {
                format!(
                    "ip community-list {kind} {} seq {seq} {act} {}",
                    cl.name,
                    entry.communities.join(" ")
                )
            };
            tree.add_child(tree.root, &line, false, false)?;
        }
    }
    Ok(())
}

#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
fn emit_nxos_route_policies(
    tree: &mut Tree,
    policies: &BTreeMap<String, RoutePolicy>,
    community_lists: &BTreeMap<String, CommunityList>,
) -> Result<(), RenderError> {
    for policy in policies.values() {
        for (idx, stmt) in policy.statements.iter().enumerate() {
            let seq = stmt
                .sequence
                .unwrap_or_else(|| u32::try_from(idx + 1).unwrap_or(1).saturating_mul(10));
            let act = match stmt.action {
                RoutePolicyAction::Permit => "permit",
                RoutePolicyAction::Deny => "deny",
            };
            let rm_id = tree.add_child(
                tree.root,
                &format!("route-map {} {act} {seq}", policy.name),
                false,
                false,
            )?;
            for pl in &stmt.match_prefix_lists {
                tree.add_child(
                    rm_id,
                    &format!("match ip address prefix-list {pl}"),
                    false,
                    false,
                )?;
            }
            if !stmt.match_interfaces.is_empty() {
                tree.add_child(
                    rm_id,
                    &format!("match interface {}", stmt.match_interfaces.join(" ")),
                    false,
                    false,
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
                tree.add_child(rm_id, &format!("match {kw} {cl}"), false, false)?;
            }
            crate::eigrp_rip_codecs::emit_route_map_metric_and_source_protocol(
                tree, rm_id, stmt, false,
            )?;
            if let Some(w) = stmt.set_weight {
                tree.add_child(rm_id, &format!("set weight {w}"), false, false)?;
            }
            if let Some(op) = stmt.set_local_preference_op {
                let line = match op {
                    MetricOp::Set(n) => format!("set local-preference {n}"),
                    MetricOp::Add(n) => format!("set local-preference +{n}"),
                    MetricOp::Subtract(n) => format!("set local-preference -{n}"),
                };
                tree.add_child(rm_id, &line, false, false)?;
            } else if let Some(lp) = stmt.set_local_preference {
                tree.add_child(rm_id, &format!("set local-preference {lp}"), false, false)?;
            }
            if !stmt.set_as_path_prepend.is_empty() {
                let asns = stmt
                    .set_as_path_prepend
                    .iter()
                    .map(|&asn| {
                        if asn == 0 {
                            "auto".to_string()
                        } else {
                            asn.to_string()
                        }
                    })
                    .collect::<Vec<_>>()
                    .join(" ");
                tree.add_child(rm_id, &format!("set as-path prepend {asns}"), false, false)?;
            }
            if let Some(nh) = stmt.set_next_hop {
                tree.add_child(rm_id, &format!("set ip next-hop {nh}"), false, false)?;
            }
            if let Some(op) = stmt.set_metric_op {
                let line = match op {
                    MetricOp::Set(n) => format!("set metric {n}"),
                    MetricOp::Add(n) => format!("set metric +{n}"),
                    MetricOp::Subtract(n) => format!("set metric -{n}"),
                };
                tree.add_child(rm_id, &line, false, false)?;
            } else if let Some(med) = stmt.set_metric {
                tree.add_child(rm_id, &format!("set metric {med}"), false, false)?;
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
                        false,
                        false,
                    )?;
                }
                if !ext.is_empty() {
                    tree.add_child(
                        rm_id,
                        &format!("set extcommunity {}", format_cisco_extcomm_literals(&ext)),
                        false,
                        false,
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
                        false,
                        false,
                    )?;
                }
                if !ext.is_empty() {
                    tree.add_child(
                        rm_id,
                        &format!(
                            "set extcommunity {} additive",
                            format_cisco_extcomm_literals(&ext)
                        ),
                        false,
                        false,
                    )?;
                }
            }
            for del in &stmt.delete_communities {
                tree.add_child(rm_id, &format!("set comm-list {del} delete"), false, false)?;
            }
            if let Some(origin) = stmt.set_origin {
                let origin_s = match origin {
                    BgpOrigin::Igp => "igp",
                    BgpOrigin::Egp => "egp",
                    BgpOrigin::Incomplete => "incomplete",
                };
                tree.add_child(rm_id, &format!("set origin {origin_s}"), false, false)?;
            }
            if let Some(tag) = stmt.set_tag {
                tree.add_child(rm_id, &format!("set tag {tag}"), false, false)?;
            }
            if let Some(cont) = stmt.continue_seq {
                let line = if cont == 0 {
                    "continue".to_string()
                } else {
                    format!("continue {cont}")
                };
                tree.add_child(rm_id, &line, false, false)?;
            }
        }
    }
    Ok(())
}

#[allow(clippy::cognitive_complexity)]
#[allow(clippy::too_many_lines)]
fn lower_nxos_bgp(
    tree: &Tree,
    node_id: NodeId,
    as_s: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let Ok(local_as) = as_s.parse::<u32>() else {
        return;
    };
    let mut proc = BgpProcess::new(local_as);
    // Cisco NX-OS redistributes both eBGP and iBGP routes into IGPs by default (LV#24).
    proc.redistribute_internal = true;
    let mut vrf_procs: Vec<BgpProcess> = Vec::new();
    let mut all_ok = true;

    for cid in tree.arena[node_id].children.iter() {
        let Some(child) = tree.get(cid) else {
            continue;
        };
        let line = child.text.trim();
        if let Some(rid_s) = line.strip_prefix("router-id ")
            && let Ok(rid) = rid_s.trim().parse::<Ipv4Addr>()
        {
            proc.router_id = Some(rid);
            consumed.mark(cid);
        } else if let Some(cid_s) = line
            .strip_prefix("confederation identifier ")
            .or_else(|| line.strip_prefix("bgp confederation identifier "))
            && let Ok(confed_id) = cid_s.trim().parse::<u32>()
        {
            proc.confederation_id = Some(confed_id);
            consumed.mark(cid);
        } else if let Some(peers_s) = line
            .strip_prefix("confederation peers ")
            .or_else(|| line.strip_prefix("bgp confederation peers "))
        {
            let mut peer_asns = Vec::new();
            let mut ok = true;
            for tok in peers_s.split_whitespace() {
                if let Some((a_s, b_s)) = tok.split_once('-')
                    && let (Ok(a), Ok(b)) = (a_s.parse::<u32>(), b_s.parse::<u32>())
                    && a <= b
                    && b.saturating_sub(a) <= 4096
                {
                    peer_asns.extend(a..=b);
                } else if let Ok(asn) = tok.parse::<u32>() {
                    peer_asns.push(asn);
                } else {
                    ok = false;
                    break;
                }
            }
            if ok && !peer_asns.is_empty() {
                for asn in peer_asns {
                    if !proc.confederation_peers.contains(&asn) {
                        proc.confederation_peers.push(asn);
                    }
                }
                consumed.mark(cid);
            } else {
                all_ok = false;
            }
        } else if line == "bestpath as-path multipath-relax" {
            proc.multipath_relax = true;
            consumed.mark(cid);
        } else if line == "bestpath med missing-as-worst" {
            proc.bestpath_med_missing_as_worst = true;
            consumed.mark(cid);
        } else if line == "bestpath med deterministic" || line == "bgp deterministic-med" {
            proc.deterministic_med = true;
            consumed.mark(cid);
        } else if line == "bestpath med always-compare-med" || line == "bgp always-compare-med" {
            proc.always_compare_med = true;
            consumed.mark(cid);
        } else if let Some(lp_s) = line.strip_prefix("default-local-preference ")
            && let Ok(lp) = lp_s.trim().parse::<u32>()
        {
            proc.default_local_preference = Some(lp);
            consumed.mark(cid);
        } else if line == "address-family ipv6 unicast" {
            if crate::ipv6_routing_codecs::lower_nxos_bgp_ipv6_af(tree, cid, &mut proc, consumed) {
                consumed.mark(cid);
            } else {
                all_ok = false;
            }
        } else if line == "address-family ipv4 unicast" {
            if lower_nxos_bgp_af(tree, cid, &mut proc, consumed) {
                consumed.mark(cid);
            } else {
                all_ok = false;
            }
        } else if let Some(vrf_s) = line.strip_prefix("vrf ") {
            let vrf_name = vrf_s.trim();
            if vrf_name.is_empty() {
                all_ok = false;
            } else {
                let (vrf_proc, vrf_ok) = lower_nxos_bgp_vrf(
                    tree,
                    cid,
                    local_as,
                    vrf_name,
                    model.structure_references_mut(),
                    consumed,
                );
                if vrf_ok {
                    consumed.mark(cid);
                } else {
                    all_ok = false;
                }
                vrf_procs.push(vrf_proc);
            }
        } else if let Some((peer_ip, inline_remote_as)) = parse_nxos_bgp_neighbor_header(line) {
            if lower_nxos_bgp_neighbor_stanza(
                tree,
                cid,
                peer_ip,
                &mut proc,
                model.structure_references_mut(),
                consumed,
            ) {
                consumed.mark(cid);
            } else {
                all_ok = false;
            }
            if let Some(ras) = inline_remote_as {
                let nbr = proc
                    .neighbors
                    .entry(peer_ip)
                    .or_insert_with(|| BgpNeighbor::new(peer_ip));
                if nbr.remote_as.is_none() {
                    nbr.remote_as = Some(ras);
                }
            }
        } else if let Some(tmpl_name) = line.strip_prefix("template peer ").map(str::trim)
            && !tmpl_name.is_empty()
        {
            lower_nxos_bgp_template_peer(tree, cid, tmpl_name, &mut proc);
            all_ok = false;
        } else {
            all_ok = false;
        }
    }
    proc.resolve_peer_group_inheritance();
    for vp in &mut vrf_procs {
        for nbr in vp.neighbors.values_mut() {
            if let Some(pg_name) = nbr.peer_group.as_deref()
                && !vp.peer_groups.contains_key(pg_name)
                && let Some(gpg) = proc.peer_groups.get(pg_name)
            {
                nbr.apply_peer_group(gpg);
            }
        }
        vp.resolve_peer_group_inheritance();
    }
    if all_ok {
        consumed.mark(node_id);
    }
    model.routing.bgp_processes.push(proc);
    model.routing.bgp_processes.extend(vrf_procs);
}

#[allow(clippy::cognitive_complexity)]
fn lower_nxos_bgp_vrf(
    tree: &Tree,
    cid: NodeId,
    local_as: u32,
    vrf_name: &str,
    refs: &mut Vec<StructureRef>,
    consumed: &mut ConsumedNodes,
) -> (BgpProcess, bool) {
    let mut vrf_proc = BgpProcess::new(local_as);
    vrf_proc.vrf = vrf_name.to_string();
    vrf_proc.redistribute_internal = true;
    let mut vrf_ok = true;
    for vcid in tree.arena[cid].children.iter() {
        let Some(vchild) = tree.get(vcid) else {
            continue;
        };
        let vline = vchild.text.trim();
        if let Some(rid_s) = vline.strip_prefix("router-id ")
            && let Ok(rid) = rid_s.trim().parse::<Ipv4Addr>()
        {
            vrf_proc.router_id = Some(rid);
            consumed.mark(vcid);
        } else if vline == "bestpath med missing-as-worst" {
            vrf_proc.bestpath_med_missing_as_worst = true;
            consumed.mark(vcid);
        } else if vline == "bestpath med deterministic" || vline == "bgp deterministic-med" {
            vrf_proc.deterministic_med = true;
            consumed.mark(vcid);
        } else if vline == "bestpath med always-compare-med" || vline == "bgp always-compare-med" {
            vrf_proc.always_compare_med = true;
            consumed.mark(vcid);
        } else if let Some(lp_s) = vline.strip_prefix("default-local-preference ")
            && let Ok(lp) = lp_s.trim().parse::<u32>()
        {
            vrf_proc.default_local_preference = Some(lp);
            consumed.mark(vcid);
        } else if vline == "address-family ipv4 unicast" {
            if lower_nxos_bgp_af(tree, vcid, &mut vrf_proc, consumed) {
                consumed.mark(vcid);
            } else {
                vrf_ok = false;
            }
        } else if vline == "address-family ipv6 unicast" {
            if crate::ipv6_routing_codecs::lower_nxos_bgp_ipv6_af(
                tree,
                vcid,
                &mut vrf_proc,
                consumed,
            ) {
                consumed.mark(vcid);
            } else {
                vrf_ok = false;
            }
        } else if let Some((peer_ip, inline_remote_as)) = parse_nxos_bgp_neighbor_header(vline) {
            if lower_nxos_bgp_neighbor_stanza(tree, vcid, peer_ip, &mut vrf_proc, refs, consumed) {
                consumed.mark(vcid);
            } else {
                vrf_ok = false;
            }
            if let Some(ras) = inline_remote_as {
                let nbr = vrf_proc
                    .neighbors
                    .entry(peer_ip)
                    .or_insert_with(|| BgpNeighbor::new(peer_ip));
                if nbr.remote_as.is_none() {
                    nbr.remote_as = Some(ras);
                }
            }
        } else if let Some(tmpl_name) = vline.strip_prefix("template peer ").map(str::trim)
            && !tmpl_name.is_empty()
        {
            lower_nxos_bgp_template_peer(tree, vcid, tmpl_name, &mut vrf_proc);
            vrf_ok = false;
        } else {
            vrf_ok = false;
        }
    }
    (vrf_proc, vrf_ok)
}

#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
fn lower_nxos_bgp_af(
    tree: &Tree,
    af_id: NodeId,
    proc: &mut BgpProcess,
    consumed: &mut ConsumedNodes,
) -> bool {
    let mut af_ok = true;
    for af_cid in tree.arena[af_id].children.iter() {
        let Some(af_n) = tree.get(af_cid) else {
            continue;
        };
        let af_line = af_n.text.trim();
        if let Some(net_s) = af_line.strip_prefix("network ") {
            let net_toks: Vec<&str> = net_s.split_whitespace().collect();
            match net_toks.as_slice() {
                [cidr] | [cidr, "route-map", _] => {
                    if let Ok(p) = cidr.parse::<IpPrefix>() {
                        let canon = p.canonical();
                        proc.networks.push(canon);
                        if let [_, "route-map", rm] = net_toks.as_slice() {
                            proc.network_policies.insert(canon, (*rm).to_string());
                        }
                        consumed.mark(af_cid);
                    } else {
                        af_ok = false;
                    }
                }
                _ => af_ok = false,
            }
        } else if let Some(mp_s) = af_line.strip_prefix("maximum-paths ") {
            let mp_tokens: Vec<&str> = mp_s.split_whitespace().collect();
            match mp_tokens.as_slice() {
                [n_s] if n_s.parse::<u32>().is_ok() => {
                    proc.maximum_paths = n_s.parse::<u32>().ok();
                    consumed.mark(af_cid);
                }
                ["ibgp", n_s] if n_s.parse::<u32>().is_ok() => {
                    proc.maximum_paths_ibgp = n_s.parse::<u32>().ok();
                    consumed.mark(af_cid);
                }
                ["eibgp", n_s] if n_s.parse::<u32>().is_ok() => {
                    proc.maximum_paths_eibgp = n_s.parse::<u32>().ok();
                    consumed.mark(af_cid);
                }
                _ => {
                    af_ok = false;
                }
            }
        } else if let Some(dist_s) = af_line.strip_prefix("distance ") {
            let dist_tokens: Vec<&str> = dist_s.split_whitespace().collect();
            if let [ebgp_s, ibgp_s, local_s] = dist_tokens.as_slice()
                && let (Ok(ebgp), Ok(ibgp), Ok(local)) = (
                    ebgp_s.parse::<u8>(),
                    ibgp_s.parse::<u8>(),
                    local_s.parse::<u8>(),
                )
            {
                proc.distance_ebgp = Some(ebgp);
                proc.distance_ibgp = Some(ibgp);
                proc.distance_local = Some(local);
                consumed.mark(af_cid);
            } else {
                af_ok = false;
            }
        } else if let Some(lp_s) = af_line.strip_prefix("default-local-preference ")
            && let Ok(lp) = lp_s.trim().parse::<u32>()
        {
            proc.default_local_preference = Some(lp);
            consumed.mark(af_cid);
        } else if af_line == "redistribute direct" || af_line.starts_with("redistribute direct ") {
            proc.redistribute_connected = true;
            if let Some(rm) = af_line
                .split_whitespace()
                .collect::<Vec<_>>()
                .windows(2)
                .find_map(|w| (w[0] == "route-map").then_some(w[1]))
            {
                proc.redistribute_connected_policy = Some(rm.to_string());
            }
            consumed.mark(af_cid);
        } else if af_line == "redistribute static" || af_line.starts_with("redistribute static ") {
            proc.redistribute_static = true;
            if let Some(rm) = af_line
                .split_whitespace()
                .collect::<Vec<_>>()
                .windows(2)
                .find_map(|w| (w[0] == "route-map").then_some(w[1]))
            {
                proc.redistribute_static_policy = Some(rm.to_string());
            }
            consumed.mark(af_cid);
        } else if af_line == "redistribute ospf" || af_line.starts_with("redistribute ospf ") {
            proc.redistribute_ospf = true;
            if let Some(rm) = af_line
                .split_whitespace()
                .collect::<Vec<_>>()
                .windows(2)
                .find_map(|w| (w[0] == "route-map").then_some(w[1]))
            {
                proc.redistribute_ospf_policy = Some(rm.to_string());
            }
            consumed.mark(af_cid);
        } else if af_line == "redistribute rip" || af_line.starts_with("redistribute rip ") {
            proc.redistribute_rip = true;
            if let Some(rm) = af_line
                .split_whitespace()
                .collect::<Vec<_>>()
                .windows(2)
                .find_map(|w| (w[0] == "route-map").then_some(w[1]))
            {
                proc.redistribute_rip_policy = Some(rm.to_string());
            }
            consumed.mark(af_cid);
        } else if af_line == "redistribute eigrp" || af_line.starts_with("redistribute eigrp ") {
            proc.redistribute_eigrp = true;
            if let Some(rm) = af_line
                .split_whitespace()
                .collect::<Vec<_>>()
                .windows(2)
                .find_map(|w| (w[0] == "route-map").then_some(w[1]))
            {
                proc.redistribute_eigrp_policy = Some(rm.to_string());
            }
            consumed.mark(af_cid);
        } else {
            af_ok = false;
        }
    }
    af_ok
}

fn lower_nxos_bgp_neighbor_stanza(
    tree: &Tree,
    cid: NodeId,
    peer_ip: IpAddr,
    proc: &mut BgpProcess,
    refs: &mut Vec<StructureRef>,
    consumed: &mut ConsumedNodes,
) -> bool {
    let mut nbr = BgpNeighbor::new(peer_ip);
    let mut nbr_ok = true;
    for ncid in tree.arena[cid].children.iter() {
        let Some(nc) = tree.get(ncid) else {
            continue;
        };
        let nline = nc.text.trim();
        if nline == "address-family ipv6 unicast"
            && let IpAddr::V6(v6_peer) = peer_ip
        {
            if crate::ipv6_routing_codecs::lower_nxos_bgp_neighbor_ipv6_af(
                tree, ncid, v6_peer, proc, refs, consumed,
            ) {
                consumed.mark(ncid);
            } else {
                nbr_ok = false;
            }
            continue;
        }
        if lower_nxos_bgp_neighbor_line(tree, ncid, nline, &mut nbr, consumed) {
            consumed.mark(ncid);
        } else {
            nbr_ok = false;
        }
    }
    proc.neighbors.insert(peer_ip, nbr);
    nbr_ok
}

fn lower_nxos_bgp_neighbor_line(
    tree: &Tree,
    ncid: NodeId,
    nline: &str,
    nbr: &mut BgpNeighbor,
    consumed: &mut ConsumedNodes,
) -> bool {
    if let Some(asn_s) = nline.strip_prefix("remote-as ")
        && let Ok(asn) = asn_s.trim().parse::<u32>()
    {
        nbr.remote_as = Some(asn);
        return true;
    }
    if let Some(desc) = nline.strip_prefix("description ") {
        nbr.description = Some(desc.trim().to_string());
        return true;
    }
    if let Some(src) = nline.strip_prefix("update-source ") {
        nbr.update_source = Some(canonicalize_nxos_interface_name(src.trim()));
        return true;
    }
    if let Some(ttl_s) = nline.strip_prefix("ebgp-multihop ")
        && let Ok(ttl) = ttl_s.trim().parse::<u8>()
    {
        nbr.ebgp_multihop = Some(ttl);
        return true;
    }
    if let Some(rest) = nline.strip_prefix("local-as ") {
        let toks: Vec<&str> = rest.split_whitespace().collect();
        if let Some(Ok(asn)) = toks.first().map(|s| s.parse::<u32>()) {
            nbr.local_as = Some(asn);
            for tok in &toks[1..] {
                if *tok == "no-prepend" {
                    nbr.local_as_no_prepend = true;
                } else if *tok == "replace-as" {
                    nbr.local_as_replace_as = true;
                }
            }
            return true;
        }
    }
    if nline == "capability extended-nexthop" || nline == "extended-nexthop" {
        nbr.extended_nexthop = true;
        return true;
    }
    if nline == "remove-private-as" {
        nbr.remove_private_as = true;
        return true;
    }
    if nline == "shutdown" {
        nbr.enabled = false;
        return true;
    }
    if let Some(pg) = nline.strip_prefix("inherit peer ").map(str::trim)
        && !pg.is_empty()
        && !pg.contains(char::is_whitespace)
    {
        nbr.peer_group = Some(pg.to_string());
        return false;
    }
    if nline == "address-family ipv4 unicast" || nline == "address-family ipv6 unicast" {
        if nline == "address-family ipv4 unicast" && nbr.peer_ip.is_ipv6() {
            nbr.activated = Some(true);
        }
        return lower_nxos_bgp_neighbor_af(tree, ncid, nbr, consumed);
    }
    false
}

#[allow(clippy::cognitive_complexity)]
fn lower_nxos_bgp_template_peer(tree: &Tree, cid: NodeId, tmpl_name: &str, proc: &mut BgpProcess) {
    let mut dummy = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    dummy.send_community = false;
    let mut scratch_consumed = ConsumedNodes::new();
    for tcid in tree.arena[cid].children.iter() {
        let Some(tc) = tree.get(tcid) else {
            continue;
        };
        let tline = tc.text.trim();
        let _ = lower_nxos_bgp_neighbor_line(tree, tcid, tline, &mut dummy, &mut scratch_consumed);
    }
    if let Some(parent_name) = dummy.peer_group.as_deref()
        && let Some(parent_pg) = proc.peer_groups.get(parent_name).cloned()
    {
        dummy.apply_peer_group(&parent_pg);
    }
    let pg = proc
        .peer_groups
        .entry(tmpl_name.to_string())
        .or_insert_with(|| hier_config_ir::BgpPeerGroup::new(tmpl_name));
    if dummy.remote_as.is_some() {
        pg.remote_as = dummy.remote_as;
    }
    if dummy.description.is_some() {
        pg.description = dummy.description;
    }
    if dummy.update_source.is_some() {
        pg.update_source = dummy.update_source;
    }
    if dummy.ebgp_multihop.is_some() {
        pg.ebgp_multihop = dummy.ebgp_multihop;
    }
    if dummy.import_policy.is_some() {
        pg.import_policy = dummy.import_policy;
    }
    if dummy.export_policy.is_some() {
        pg.export_policy = dummy.export_policy;
    }
    if dummy.next_hop_self {
        pg.next_hop_self = true;
    }
    if dummy.route_reflector_client {
        pg.route_reflector_client = true;
    }
    if dummy.send_community {
        pg.send_community = true;
    }
    if dummy.default_originate {
        pg.default_originate = true;
    }
    if dummy.default_originate_route_map.is_some() {
        pg.default_originate_route_map = dummy.default_originate_route_map;
    }
    if dummy.allowas_in.is_some() {
        pg.allowas_in = dummy.allowas_in;
    }
    if dummy.remove_private_as {
        pg.remove_private_as = true;
    }
    if dummy.weight.is_some() {
        pg.weight = dummy.weight;
    }
    if !dummy.enabled {
        pg.enabled = false;
    }
}

fn lower_nxos_bgp_neighbor_af(
    tree: &Tree,
    ncid: NodeId,
    nbr: &mut BgpNeighbor,
    consumed: &mut ConsumedNodes,
) -> bool {
    let mut af_ok = true;
    for af_id in tree.arena[ncid].children.iter() {
        let Some(af_n) = tree.get(af_id) else {
            continue;
        };
        let toks: Vec<&str> = af_n.text.split_whitespace().collect();
        let ok = match toks.as_slice() {
            ["route-map", name, "in"] => {
                nbr.import_policy = Some((*name).to_string());
                true
            }
            ["route-map", name, "out"] => {
                nbr.export_policy = Some((*name).to_string());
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
            ["soft-reconfiguration", "inbound"] => {
                nbr.soft_reconfiguration_inbound = true;
                true
            }
            ["soft-reconfiguration", "inbound", "always"] => {
                nbr.soft_reconfiguration_inbound = true;
                nbr.soft_reconfiguration_inbound_always = true;
                true
            }
            ["default-originate"] => {
                nbr.default_originate = true;
                true
            }
            ["default-originate", "route-map", rm] => {
                nbr.default_originate = true;
                nbr.default_originate_route_map = Some((*rm).to_string());
                true
            }
            ["allowas-in"] => {
                nbr.allowas_in = Some(3);
                true
            }
            ["allowas-in", c_s] => c_s.parse::<u8>().is_ok_and(|c| {
                nbr.allowas_in = Some(c);
                true
            }),
            ["capability", "extended-nexthop"] | ["extended-nexthop"] => {
                nbr.extended_nexthop = true;
                true
            }
            ["weight", w_s] => w_s.parse::<u32>().is_ok_and(|w| {
                nbr.weight = Some(w);
                true
            }),
            _ => false,
        };
        if ok {
            consumed.mark(af_id);
        } else {
            af_ok = false;
        }
    }
    af_ok
}

fn emit_nxos_bgp_med_and_lp(
    tree: &mut Tree,
    parent_id: NodeId,
    proc: &BgpProcess,
) -> Result<(), RenderError> {
    if proc.bestpath_med_missing_as_worst {
        tree.add_child(parent_id, "bestpath med missing-as-worst", false, false)?;
    }
    if proc.deterministic_med {
        tree.add_child(parent_id, "bestpath med deterministic", false, false)?;
    }
    if proc.always_compare_med {
        tree.add_child(parent_id, "bestpath med always-compare-med", false, false)?;
    }
    if let Some(lp) = proc.default_local_preference {
        tree.add_child(
            parent_id,
            &format!("default-local-preference {lp}"),
            false,
            false,
        )?;
    }
    Ok(())
}

#[allow(clippy::cognitive_complexity)]
fn emit_nxos_bgp_processes(
    tree: &mut Tree,
    procs: &[BgpProcess],
    model: &NeutralConfig,
) -> Result<(), RenderError> {
    for proc in procs {
        if proc.vrf != DEFAULT_VRF {
            continue;
        }
        let bgp_id = tree.add_child(
            tree.root,
            &format!("router bgp {}", proc.local_as),
            false,
            false,
        )?;
        if let Some(rid) = proc.router_id {
            tree.add_child(bgp_id, &format!("router-id {rid}"), false, false)?;
        }
        if let Some(cid) = proc.confederation_id {
            tree.add_child(
                bgp_id,
                &format!("confederation identifier {cid}"),
                false,
                false,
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
                bgp_id,
                &format!("confederation peers {peers}"),
                false,
                false,
            )?;
        }
        if proc.multipath_relax {
            tree.add_child(bgp_id, "bestpath as-path multipath-relax", false, false)?;
        }
        emit_nxos_bgp_med_and_lp(tree, bgp_id, proc)?;
        emit_nxos_bgp_ipv4_af(tree, bgp_id, proc, model)?;
        crate::ipv6_routing_codecs::emit_nxos_bgp_ipv6_af(tree, bgp_id, proc)?;
        for nbr in proc.neighbors.values() {
            let v6_nbr = match nbr.peer_ip {
                IpAddr::V6(v6) => proc.ipv6_unicast.as_ref().and_then(|c| c.neighbor(v6)),
                IpAddr::V4(_) => None,
            };
            emit_nxos_bgp_neighbor(tree, bgp_id, nbr, v6_nbr)?;
        }
        for vrf_proc in procs
            .iter()
            .filter(|vp| vp.local_as == proc.local_as && vp.vrf != DEFAULT_VRF)
        {
            let vrf_id = tree.add_child(bgp_id, &format!("vrf {}", vrf_proc.vrf), false, false)?;
            if let Some(rid) = vrf_proc.router_id {
                tree.add_child(vrf_id, &format!("router-id {rid}"), false, false)?;
            }
            emit_nxos_bgp_med_and_lp(tree, vrf_id, vrf_proc)?;
            emit_nxos_bgp_ipv4_af(tree, vrf_id, vrf_proc, model)?;
            crate::ipv6_routing_codecs::emit_nxos_bgp_ipv6_af(tree, vrf_id, vrf_proc)?;
            for nbr in vrf_proc.neighbors.values() {
                let v6_nbr = match nbr.peer_ip {
                    IpAddr::V6(v6) => vrf_proc.ipv6_unicast.as_ref().and_then(|c| c.neighbor(v6)),
                    IpAddr::V4(_) => None,
                };
                emit_nxos_bgp_neighbor(tree, vrf_id, nbr, v6_nbr)?;
            }
        }
    }
    Ok(())
}

fn emit_nxos_bgp_ipv4_af(
    tree: &mut Tree,
    parent_id: NodeId,
    proc: &BgpProcess,
    model: &NeutralConfig,
) -> Result<(), RenderError> {
    let has_distance = proc.distance_ebgp.is_some()
        || proc.distance_ibgp.is_some()
        || proc.distance_local.is_some();
    if proc.networks.is_empty()
        && proc.maximum_paths.is_none()
        && proc.maximum_paths_ibgp.is_none()
        && proc.maximum_paths_eibgp.is_none()
        && !has_distance
        && !proc.redistribute_connected
        && !proc.redistribute_static
        && !proc.redistribute_ospf
        && !proc.redistribute_rip
        && !proc.redistribute_eigrp
    {
        return Ok(());
    }
    let af_id = tree.add_child(parent_id, "address-family ipv4 unicast", false, false)?;
    if let Some(mp) = proc.maximum_paths {
        tree.add_child(af_id, &format!("maximum-paths {mp}"), false, false)?;
    }
    if let Some(mp) = proc.maximum_paths_ibgp {
        tree.add_child(af_id, &format!("maximum-paths ibgp {mp}"), false, false)?;
    }
    if let Some(mp) = proc.maximum_paths_eibgp {
        tree.add_child(af_id, &format!("maximum-paths eibgp {mp}"), false, false)?;
    }
    if has_distance {
        let ebgp = proc.distance_ebgp.unwrap_or(20);
        let ibgp = proc.distance_ibgp.unwrap_or(200);
        let local = proc.distance_local.unwrap_or(200);
        tree.add_child(
            af_id,
            &format!("distance {ebgp} {ibgp} {local}"),
            false,
            false,
        )?;
    }
    for net in &proc.networks {
        let line = proc.network_policies.get(net).map_or_else(
            || format!("network {net}"),
            |rm| format!("network {net} route-map {rm}"),
        );
        tree.add_child(af_id, &line, false, false)?;
    }
    if proc.redistribute_connected {
        let line = proc.redistribute_connected_policy.as_ref().map_or_else(
            || "redistribute direct".to_string(),
            |rm| format!("redistribute direct route-map {rm}"),
        );
        tree.add_child(af_id, &line, false, false)?;
    }
    if proc.redistribute_static {
        let line = proc.redistribute_static_policy.as_ref().map_or_else(
            || "redistribute static".to_string(),
            |rm| format!("redistribute static route-map {rm}"),
        );
        tree.add_child(af_id, &line, false, false)?;
    }
    if proc.redistribute_ospf {
        let line = proc.redistribute_ospf_policy.as_ref().map_or_else(
            || "redistribute ospf 1".to_string(),
            |rm| format!("redistribute ospf 1 route-map {rm}"),
        );
        tree.add_child(af_id, &line, false, false)?;
    }
    if proc.redistribute_rip {
        let line = proc.redistribute_rip_policy.as_ref().map_or_else(
            || "redistribute rip".to_string(),
            |rm| format!("redistribute rip route-map {rm}"),
        );
        tree.add_child(af_id, &line, false, false)?;
    }
    if proc.redistribute_eigrp {
        let eigrp_asn = model
            .routing
            .eigrp_processes
            .iter()
            .find(|ep| ep.vrf == proc.vrf)
            .map_or(1, |ep| ep.asn);
        let line = proc.redistribute_eigrp_policy.as_ref().map_or_else(
            || format!("redistribute eigrp {eigrp_asn}"),
            |rm| format!("redistribute eigrp {eigrp_asn} route-map {rm}"),
        );
        tree.add_child(af_id, &line, false, false)?;
    }
    Ok(())
}

fn emit_nxos_bgp_neighbor(
    tree: &mut Tree,
    bgp_id: NodeId,
    nbr: &BgpNeighbor,
    v6_nbr: Option<&hier_config_ir::BgpIpv6Neighbor>,
) -> Result<(), RenderError> {
    let nbr_id = tree.add_child(bgp_id, &format!("neighbor {}", nbr.peer_ip), false, false)?;
    if let Some(ras) = nbr.remote_as {
        tree.add_child(nbr_id, &format!("remote-as {ras}"), false, false)?;
    }
    if let Some(desc) = &nbr.description {
        tree.add_child(nbr_id, &format!("description {desc}"), false, false)?;
    }
    if let Some(src) = &nbr.update_source {
        tree.add_child(nbr_id, &format!("update-source {src}"), false, false)?;
    }
    if let Some(ttl) = nbr.ebgp_multihop {
        tree.add_child(nbr_id, &format!("ebgp-multihop {ttl}"), false, false)?;
    }
    if let Some(las) = nbr.local_as {
        let mut line = format!("local-as {las}");
        if nbr.local_as_no_prepend {
            line.push_str(" no-prepend");
        }
        if nbr.local_as_replace_as {
            line.push_str(" replace-as");
        }
        tree.add_child(nbr_id, &line, false, false)?;
    }
    if nbr.extended_nexthop {
        tree.add_child(nbr_id, "capability extended-nexthop", false, false)?;
    }
    if nbr.remove_private_as {
        tree.add_child(nbr_id, "remove-private-as", false, false)?;
    }
    if !nbr.enabled {
        tree.add_child(nbr_id, "shutdown", false, false)?;
    }
    if let Some(v6) = v6_nbr {
        if nbr.activated == Some(true) {
            emit_nxos_bgp_neighbor_af(tree, nbr_id, nbr)?;
        }
        crate::ipv6_routing_codecs::emit_nxos_bgp_neighbor_ipv6_af(tree, nbr_id, v6)
    } else {
        emit_nxos_bgp_neighbor_af(tree, nbr_id, nbr)
    }
}

fn emit_nxos_bgp_neighbor_af(
    tree: &mut Tree,
    nbr_id: NodeId,
    nbr: &BgpNeighbor,
) -> Result<(), RenderError> {
    let af_id = tree.add_child(nbr_id, "address-family ipv4 unicast", false, false)?;
    if let Some(rm) = &nbr.import_policy {
        tree.add_child(af_id, &format!("route-map {rm} in"), false, false)?;
    }
    if let Some(rm) = &nbr.export_policy {
        tree.add_child(af_id, &format!("route-map {rm} out"), false, false)?;
    }
    if nbr.next_hop_self {
        tree.add_child(af_id, "next-hop-self", false, false)?;
    }
    if nbr.route_reflector_client {
        tree.add_child(af_id, "route-reflector-client", false, false)?;
    }
    if nbr.send_community {
        tree.add_child(af_id, "send-community", false, false)?;
    }
    if nbr.soft_reconfiguration_inbound_always {
        tree.add_child(af_id, "soft-reconfiguration inbound always", false, false)?;
    } else if nbr.soft_reconfiguration_inbound {
        tree.add_child(af_id, "soft-reconfiguration inbound", false, false)?;
    }
    if nbr.default_originate {
        let line = nbr.default_originate_route_map.as_ref().map_or_else(
            || "default-originate".to_string(),
            |rm| format!("default-originate route-map {rm}"),
        );
        tree.add_child(af_id, &line, false, false)?;
    }
    if let Some(c) = nbr.allowas_in {
        tree.add_child(af_id, &format!("allowas-in {c}"), false, false)?;
    }
    if let Some(w) = nbr.weight {
        tree.add_child(af_id, &format!("weight {w}"), false, false)?;
    }
    Ok(())
}

fn lower_nxos_track(text: &str, model: &mut NeutralConfig) -> bool {
    let Some(rest) = text.strip_prefix("track ") else {
        return false;
    };
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    let Some(id) = tokens.first().and_then(|s| s.parse::<u32>().ok()) else {
        return false;
    };
    let kind = match tokens.get(1..) {
        Some(["interface", iface, "line-protocol"]) => TrackKind::InterfaceLineProtocol {
            interface: canonicalize_nxos_interface_name(iface),
        },
        Some(
            ["ip", "route", cidr, "reachability"] | ["ip", "route", cidr, "reachability", "hmm"],
        ) => {
            let Ok(prefix) = cidr.parse::<IpPrefix>() else {
                return false;
            };
            TrackKind::IpRouteReachability { prefix, vrf: None }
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

fn emit_nxos_track_objects(
    tree: &mut Tree,
    tracks: &BTreeMap<u32, TrackObject>,
) -> Result<(), RenderError> {
    for track in tracks.values() {
        let line = match &track.kind {
            TrackKind::InterfaceLineProtocol { interface } => {
                format!("track {} interface {interface} line-protocol", track.id)
            }
            TrackKind::IpRouteReachability { prefix, .. } => {
                format!("track {} ip route {prefix} reachability", track.id)
            }
            TrackKind::IpSlaReachability { sla_id, .. } => {
                format!("track {} ip sla {sla_id} reachability", track.id)
            }
        };
        tree.add_child(tree.root, &line, false, false)?;
    }
    Ok(())
}

fn apply_nxos_interface_ospf(
    model: &mut NeutralConfig,
    iface_name: &str,
    iface_vrf: &str,
    ospf_area_binding: Option<(String, u32)>,
    ospf_cost: Option<u32>,
    ospf_passive: Option<bool>,
) {
    let proc = if let Some((pid, area_id)) = ospf_area_binding {
        let proc = ensure_nxos_ospf_process(model, &pid, iface_vrf);
        proc.interface_areas.insert(iface_name.to_owned(), area_id);
        proc.areas.entry(area_id).or_insert(OspfArea {
            id: area_id,
            stub: false,
            nssa: false,
        });
        proc
    } else if (ospf_cost.is_some() || ospf_passive.is_some())
        && let Some(proc) = model
            .routing
            .ospf_processes
            .iter_mut()
            .find(|p| p.vrf == iface_vrf)
    {
        proc
    } else {
        return;
    };
    if let Some(cost) = ospf_cost {
        proc.interface_costs.insert(iface_name.to_owned(), cost);
    }
    match ospf_passive {
        Some(true) => {
            proc.passive_interfaces.insert(iface_name.to_owned());
        }
        Some(false) => {
            proc.active_interfaces.insert(iface_name.to_owned());
        }
        None => {}
    }
}

fn ensure_nxos_ospf_process<'a>(
    model: &'a mut NeutralConfig,
    process_id: &str,
    vrf: &str,
) -> &'a mut OspfProcess {
    if let Some(idx) = model
        .routing
        .ospf_processes
        .iter()
        .position(|p| p.process_id == process_id && p.vrf == vrf)
    {
        return &mut model.routing.ospf_processes[idx];
    }
    let mut proc = OspfProcess::new(process_id);
    proc.vrf = vrf.to_string();
    model.routing.ospf_processes.push(proc);
    let last = model.routing.ospf_processes.len() - 1;
    &mut model.routing.ospf_processes[last]
}

fn parse_nxos_interface_ospf_area(text: &str) -> Option<(String, u32)> {
    let rest = text.strip_prefix("ip router ospf ")?;
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    if tokens.len() >= 3 && tokens[1] == "area" {
        let area_id = parse_ospf_area(tokens[2])?;
        return Some((tokens[0].to_string(), area_id));
    }
    None
}

fn lower_nxos_ospf(
    tree: &Tree,
    node_id: NodeId,
    process_id: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    if process_id.is_empty() || process_id.contains(char::is_whitespace) {
        return;
    }
    let _ = ensure_nxos_ospf_process(model, process_id, DEFAULT_VRF);
    let children: Vec<NodeId> = tree.arena[node_id].children.iter().collect();
    if children.is_empty() {
        consumed.mark(node_id);
        return;
    }
    lower_nxos_ospf_children(tree, &children, process_id, DEFAULT_VRF, model, consumed);
}

fn lower_nxos_ospf_children(
    tree: &Tree,
    children: &[NodeId],
    process_id: &str,
    vrf: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    for &child_id in children {
        let Some(child) = tree.get(child_id) else {
            continue;
        };
        let text = child.text.trim();
        if let Some(vrf_name) = text.strip_prefix("vrf ") {
            let vrf_name = vrf_name.trim();
            if !vrf_name.is_empty() && !vrf_name.contains(char::is_whitespace) {
                let _ = ensure_nxos_ospf_process(model, process_id, vrf_name);
                let sub: Vec<NodeId> = child.children.iter().collect();
                if sub.is_empty() {
                    consumed.mark(child_id);
                } else {
                    lower_nxos_ospf_children(tree, &sub, process_id, vrf_name, model, consumed);
                    if sub.iter().all(|&sid| consumed.is_consumed(sid)) {
                        consumed.mark(child_id);
                    }
                }
                continue;
            }
        }
        if text == "address-family ipv4 unicast" || text == "address-family ipv4" {
            let sub: Vec<NodeId> = child.children.iter().collect();
            if sub.is_empty() {
                consumed.mark(child_id);
            } else {
                lower_nxos_ospf_children(tree, &sub, process_id, vrf, model, consumed);
                if sub.iter().all(|&sid| consumed.is_consumed(sid)) {
                    consumed.mark(child_id);
                }
            }
            continue;
        }
        if !child.is_leaf() {
            continue;
        }
        let idx = model
            .routing
            .ospf_processes
            .iter()
            .position(|p| p.process_id == process_id && p.vrf == vrf)
            .unwrap_or_else(|| {
                let mut p = OspfProcess::new(process_id);
                p.vrf = vrf.to_string();
                model.routing.ospf_processes.push(p);
                model.routing.ospf_processes.len() - 1
            });
        let mut placeholder = OspfProcess::new(process_id);
        placeholder.vrf = vrf.to_string();
        let mut proc = std::mem::replace(&mut model.routing.ospf_processes[idx], placeholder);
        let handled = if let Some(rid_s) = text.strip_prefix("router-id ") {
            rid_s.trim().parse::<Ipv4Addr>().is_ok_and(|rid| {
                proc.router_id = Some(rid);
                true
            })
        } else if text == "passive-interface default" {
            proc.passive_interface_default = true;
            true
        } else if let Some(iface_s) = text.strip_prefix("passive-interface ") {
            proc.passive_interfaces
                .insert(canonicalize_nxos_interface_name(iface_s.trim()));
            true
        } else if let Some(iface_s) = text.strip_prefix("no passive-interface ") {
            proc.active_interfaces
                .insert(canonicalize_nxos_interface_name(iface_s.trim()));
            true
        } else {
            lower_ios_eos_ospf_advanced_child(text, &mut proc, model)
        };
        model.routing.ospf_processes[idx] = proc;
        if handled {
            consumed.mark(child_id);
        }
    }
}

fn emit_nxos_interface_ospf(
    tree: &mut Tree,
    node: NodeId,
    iface: &NeutralInterface,
    model: &NeutralConfig,
) -> Result<(), RenderError> {
    let iface_vrf = iface.vrf().unwrap_or(DEFAULT_VRF);
    for proc in &model.routing.ospf_processes {
        if proc.vrf != iface_vrf {
            continue;
        }
        if let Some(&area_id) = proc.interface_areas.get(&iface.name) {
            let area_str = Ipv4Addr::from(area_id);
            tree.add_child(
                node,
                &format!("ip router ospf {} area {area_str}", proc.process_id),
                false,
                false,
            )?;
        }
        if let Some(&cost) = proc.interface_costs.get(&iface.name) {
            tree.add_child(node, &format!("ip ospf cost {cost}"), false, false)?;
        }
        if proc.passive_interfaces.contains(&iface.name) {
            tree.add_child(node, "ip ospf passive-interface", false, false)?;
        } else if proc.active_interfaces.contains(&iface.name) {
            tree.add_child(node, "no ip ospf passive-interface", false, false)?;
        }
    }
    Ok(())
}

fn emit_nxos_ospf_processes(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    let mut pid_order: Vec<&str> = Vec::new();
    let mut by_pid: BTreeMap<&str, Vec<&OspfProcess>> = BTreeMap::new();
    for proc in &model.routing.ospf_processes {
        let pid = proc.process_id.as_str();
        let entry = by_pid.entry(pid).or_default();
        if entry.is_empty() {
            pid_order.push(pid);
        }
        entry.push(proc);
    }
    for pid in pid_order {
        let Some(procs) = by_pid.get(pid) else {
            continue;
        };
        let ospf_node = tree.add_child(tree.root, &format!("router ospf {pid}"), false, false)?;
        for &proc in procs {
            let target = if proc.vrf == DEFAULT_VRF {
                ospf_node
            } else {
                tree.add_child(ospf_node, &format!("vrf {}", proc.vrf), false, false)?
            };
            if let Some(rid) = proc.router_id {
                tree.add_child(target, &format!("router-id {rid}"), false, false)?;
            }
            if proc.passive_interface_default {
                tree.add_child(target, "passive-interface default", false, false)?;
            }
            emit_ios_eos_ospf_advanced_children(tree, target, proc, model, false)?;
        }
    }
    Ok(())
}

fn parse_nxos_bgp_neighbor_header(line: &str) -> Option<(IpAddr, Option<u32>)> {
    let rest = line.strip_prefix("neighbor ")?;
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    match tokens.as_slice() {
        [ip_s] => ip_s.parse::<IpAddr>().ok().map(|ip| (ip, None)),
        [ip_s, "remote-as", asn_s] => {
            let ip = ip_s.parse::<IpAddr>().ok()?;
            let asn = asn_s.parse::<u32>().ok()?;
            Some((ip, Some(asn)))
        }
        _ => None,
    }
}

/// Lowers NX-OS `no route-map <name>` and `no route-map <name> [permit|deny] <seq>` negations.
fn lower_nxos_no_route_map(text: &str, model: &mut NeutralConfig) -> bool {
    let Some(rest) = text.strip_prefix("no route-map ") else {
        return false;
    };
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    match tokens.as_slice() {
        [name] => {
            model.policy_mut().route_policies.remove(*name);
            model
                .defined_structures_mut()
                .remove(&StructureId::new(StructureKind::RoutePolicy, *name));
            true
        }
        [name, "permit" | "deny", seq_s] | [name, seq_s] => {
            let Ok(seq) = seq_s.parse::<u32>() else {
                return false;
            };
            if let Some(policy) = model.policy_mut().route_policies.get_mut(*name) {
                policy.statements.retain(|stmt| stmt.sequence != Some(seq));
                if policy.statements.is_empty() {
                    model.policy_mut().route_policies.remove(*name);
                    model
                        .defined_structures_mut()
                        .remove(&StructureId::new(StructureKind::RoutePolicy, *name));
                }
            }
            true
        }
        _ => false,
    }
}

/// Lowers top-level NX-OS `evpn` -> `vni <vni> l2` stanza into `model.vxlan_vnis`.
fn lower_nxos_evpn_stanza(
    tree: &Tree,
    node_id: NodeId,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let mut all_ok = true;
    for cid in tree.arena[node_id].children.iter() {
        let Some(child) = tree.get(cid) else {
            continue;
        };
        let tokens: Vec<&str> = child.text.split_whitespace().collect();
        let ["vni", vni_s, "l2"] = tokens.as_slice() else {
            all_ok = false;
            continue;
        };
        let Ok(vni) = vni_s.parse::<u32>() else {
            all_ok = false;
            continue;
        };
        let entry = model
            .overlays_mut()
            .vxlan_vnis
            .entry(vni)
            .or_insert_with(|| hier_config_ir::VxlanVniConfig::l2(vni, 0));
        entry.is_l3 = false;
        let vni_ok = lower_nxos_evpn_vni_children(tree, cid, entry, consumed);
        if vni_ok {
            consumed.mark(cid);
        } else {
            all_ok = false;
        }
    }
    if all_ok {
        consumed.mark(node_id);
    }
}

fn lower_nxos_evpn_vni_children(
    tree: &Tree,
    vni_node: NodeId,
    entry: &mut hier_config_ir::VxlanVniConfig,
    consumed: &mut ConsumedNodes,
) -> bool {
    let mut vni_ok = true;
    for sub_id in tree.arena[vni_node].children.iter() {
        let Some(sub) = tree.get(sub_id) else {
            continue;
        };
        let sub_tokens: Vec<&str> = sub.text.split_whitespace().collect();
        let matched = match sub_tokens.as_slice() {
            ["rd", rd] => {
                entry.route_distinguisher = Some((*rd).to_string());
                true
            }
            ["route-target", "import", rt] => {
                entry.import_rts.insert((*rt).to_string());
                true
            }
            ["route-target", "export", rt] => {
                entry.export_rts.insert((*rt).to_string());
                true
            }
            ["route-target", "both", rt] => {
                entry.import_rts.insert((*rt).to_string());
                entry.export_rts.insert((*rt).to_string());
                true
            }
            _ => false,
        };
        if matched {
            consumed.mark(sub_id);
        } else {
            vni_ok = false;
        }
    }
    vni_ok
}

/// Reconciles NX-OS EVPN/VXLAN state across `interface nve`, `vlan`, `vrf context`, and `evpn`:
/// - Canonicalizes `source_interface` names (e.g. `loopback1` -> `Loopback1`) so `resolve_vtep_ip` matches.
/// - Propagates VRF RD and import/export route-targets onto L3 VNIs while preserving `vrf` RTs verbatim.
fn reconcile_nxos_evpn_vxlan(model: &mut NeutralConfig) {
    let Some(overlays) = model.overlays.as_deref_mut() else {
        return;
    };
    for cfg in overlays.vxlan_vnis.values_mut() {
        if let Some(src) = cfg.source_interface.as_deref() {
            cfg.source_interface = Some(canonicalize_nxos_interface_name(src));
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

/// Emits top-level NX-OS `evpn` -> `vni <vni> l2` stanza when L2 VNIs have RD/RTs.
fn emit_nxos_evpn(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    let l2_evpn_vnis: Vec<&hier_config_ir::VxlanVniConfig> = model
        .vxlan_vnis()
        .into_iter()
        .flat_map(BTreeMap::values)
        .filter(|v| {
            !v.is_l3
                && (v.route_distinguisher.is_some()
                    || !v.import_rts.is_empty()
                    || !v.export_rts.is_empty())
        })
        .collect();
    if l2_evpn_vnis.is_empty() {
        return Ok(());
    }
    let evpn_node = tree.add_child(tree.root, "evpn", false, false)?;
    for cfg in l2_evpn_vnis {
        let vni_node = tree.add_child(evpn_node, &format!("vni {} l2", cfg.vni), false, false)?;
        if let Some(rd) = &cfg.route_distinguisher {
            tree.add_child(vni_node, &format!("rd {rd}"), false, false)?;
        }
        for rt in &cfg.import_rts {
            tree.add_child(vni_node, &format!("route-target import {rt}"), false, false)?;
        }
        for rt in &cfg.export_rts {
            tree.add_child(vni_node, &format!("route-target export {rt}"), false, false)?;
        }
    }
    Ok(())
}

/// Lowers NX-OS-specific EIGRP commands not covered by the shared helper:
/// - 6-coefficient `metric weights <tos> <k1> <k2> <k3> <k4> <k5> <k6>` (wide metrics)
/// - `address-family ipv4 unicast` child blocks inside default/VRF `router eigrp`
/// - Named `router eigrp <tag>` with `autonomous-system <asn>`
fn lower_nxos_eigrp_extras(tree: &Tree, model: &mut NeutralConfig, consumed: &mut ConsumedNodes) {
    for top_id in tree.arena[tree.root].children.iter() {
        let text = tree.arena[top_id].text.trim();
        let Some(rest) = text.strip_prefix("router eigrp ") else {
            continue;
        };
        let header_toks: Vec<&str> = rest.split_whitespace().collect();
        let Some(&tag) = header_toks.first() else {
            continue;
        };
        let header_asn = tag.parse::<u32>().ok();
        let resolved_asn = header_asn.or_else(|| find_nxos_eigrp_asn(tree, top_id));
        let Some(asn) = resolved_asn else {
            continue;
        };

        let is_named = header_asn.is_none();
        if is_named {
            consumed.mark(top_id);
            bind_nxos_named_eigrp_interfaces(tree, tag, asn, model, consumed);
        }

        for child_id in tree.arena[top_id].children.iter() {
            let child_text = tree.arena[child_id].text.trim();
            if let Some(vrf_name) = parse_nxos_eigrp_vrf(child_text) {
                let proc = ensure_nxos_eigrp_process(model, asn, vrf_name);
                if is_named {
                    proc.wide_metrics = true;
                }
                apply_nxos_eigrp_block_extras(tree, child_id, proc, consumed);
            } else if child_text == "address-family ipv4 unicast" {
                let proc = ensure_nxos_eigrp_process(model, asn, DEFAULT_VRF);
                if is_named {
                    proc.wide_metrics = true;
                }
                apply_nxos_eigrp_block_extras(tree, child_id, proc, consumed);
            } else if let Some(proc) = find_nxos_eigrp_process_mut(model, asn, DEFAULT_VRF) {
                if is_named {
                    proc.wide_metrics = true;
                }
                if apply_nxos_eigrp_leaf_extra(child_text, proc) {
                    consumed.mark(child_id);
                }
            } else if is_named {
                let proc = ensure_nxos_eigrp_process(model, asn, DEFAULT_VRF);
                proc.wide_metrics = true;
                if apply_nxos_eigrp_leaf_extra(child_text, proc) {
                    consumed.mark(child_id);
                }
            }
        }
    }
}

fn bind_nxos_named_eigrp_interfaces(
    tree: &Tree,
    tag: &str,
    asn: u32,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let router_line = format!("ip router eigrp {tag}");
    let passive_line = format!("ip passive-interface eigrp {tag}");
    for top_id in tree.arena[tree.root].children.iter() {
        let Some(raw_ifname) = tree.arena[top_id].text.trim().strip_prefix("interface ") else {
            continue;
        };
        let cname = canonicalize_nxos_interface_name(raw_ifname.trim());
        let Some(iface) = model.interfaces.get_mut(&cname) else {
            continue;
        };
        for cid in tree.arena[top_id].children.iter() {
            let line = tree.arena[cid].text.trim();
            if line == router_line {
                iface.protocols_mut().eigrp.get_or_insert_default().asn = Some(asn);
                consumed.mark(cid);
            } else if line == passive_line {
                let e = iface.protocols_mut().eigrp.get_or_insert_default();
                e.asn = Some(asn);
                e.passive = true;
                consumed.mark(cid);
            }
        }
    }
}

fn find_nxos_eigrp_asn(tree: &Tree, top_id: NodeId) -> Option<u32> {
    for cid in tree.arena[top_id].children.iter() {
        let text = tree.arena[cid].text.trim();
        if let Some(asn_s) = text.strip_prefix("autonomous-system ")
            && let Ok(asn) = asn_s.trim().parse::<u32>()
        {
            return Some(asn);
        }
        if let Some(nested) = find_nxos_eigrp_asn(tree, cid) {
            return Some(nested);
        }
    }
    None
}

fn parse_nxos_eigrp_vrf(line: &str) -> Option<&str> {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    match tokens.as_slice() {
        ["vrf", vrf]
        | ["address-family", "ipv4", "vrf", vrf]
        | ["address-family", "ipv4", "unicast", "vrf", vrf] => Some(*vrf),
        _ => None,
    }
}

fn find_nxos_eigrp_process_mut<'a>(
    model: &'a mut NeutralConfig,
    asn: u32,
    vrf: &str,
) -> Option<&'a mut hier_config_ir::EigrpProcess> {
    model
        .routing
        .eigrp_processes
        .iter_mut()
        .find(|p| p.asn == asn && p.vrf == vrf)
}

fn ensure_nxos_eigrp_process<'a>(
    model: &'a mut NeutralConfig,
    asn: u32,
    vrf: &str,
) -> &'a mut hier_config_ir::EigrpProcess {
    if let Some(pos) = model
        .routing
        .eigrp_processes
        .iter()
        .position(|p| p.asn == asn && p.vrf == vrf)
    {
        return &mut model.routing.eigrp_processes[pos];
    }
    let mut proc = hier_config_ir::EigrpProcess::new(asn);
    proc.vrf = vrf.to_string();
    model.routing.eigrp_processes.push(proc);
    let last = model.routing.eigrp_processes.len() - 1;
    &mut model.routing.eigrp_processes[last]
}

fn apply_nxos_eigrp_block_extras(
    tree: &Tree,
    block_id: NodeId,
    proc: &mut hier_config_ir::EigrpProcess,
    consumed: &mut ConsumedNodes,
) {
    for sub_id in tree.arena[block_id].children.iter() {
        let sub_text = tree.arena[sub_id].text.trim();
        if sub_text == "address-family ipv4 unicast" {
            apply_nxos_eigrp_block_extras(tree, sub_id, proc, consumed);
        } else if apply_nxos_eigrp_leaf_extra(sub_text, proc) {
            consumed.mark(sub_id);
        }
    }
}

fn parse_nxos_eigrp_k_values(tokens: &[&str]) -> Option<hier_config_ir::EigrpKValues> {
    let (tos, k1, k2, k3, k4, k5, k6) = match tokens {
        ["metric", "weights", tos, k1, k2, k3, k4, k5] => (*tos, *k1, *k2, *k3, *k4, *k5, "0"),
        ["metric", "weights", tos, k1, k2, k3, k4, k5, k6] => (*tos, *k1, *k2, *k3, *k4, *k5, *k6),
        _ => return None,
    };
    if tos != "0" {
        return None;
    }
    Some(hier_config_ir::EigrpKValues::new_wide(
        k1.parse::<u8>().ok()?,
        k2.parse::<u8>().ok()?,
        k3.parse::<u8>().ok()?,
        k4.parse::<u8>().ok()?,
        k5.parse::<u8>().ok()?,
        k6.parse::<u8>().ok()?,
    ))
}

fn apply_nxos_eigrp_leaf_extra(line: &str, proc: &mut hier_config_ir::EigrpProcess) -> bool {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    if let Some(k_values) = parse_nxos_eigrp_k_values(&tokens) {
        proc.k_values = k_values;
        return true;
    }
    match tokens.as_slice() {
        ["autonomous-system", asn_s] => asn_s.parse::<u32>().is_ok(),
        ["router-id", rid] | ["eigrp", "router-id", rid] => {
            if let Ok(ip) = rid.parse::<Ipv4Addr>() {
                proc.router_id = Some(ip);
                true
            } else {
                false
            }
        }
        ["metric", "rib-scale", scale] => {
            if let Ok(val) = scale.parse::<u8>()
                && val > 0
            {
                proc.rib_scale = Some(val);
                true
            } else {
                false
            }
        }
        ["auto-summary"] => {
            proc.auto_summary = true;
            true
        }
        ["redistribute", "direct" | "connected", tail @ ..] => {
            proc.redistribute_connected = true;
            if let ["route-map", rm] = tail {
                proc.redistribute_connected_policy = Some((*rm).to_string());
            }
            true
        }
        ["redistribute", "static", tail @ ..] => {
            proc.redistribute_static = true;
            if let ["route-map", rm] = tail {
                proc.redistribute_static_policy = Some((*rm).to_string());
            }
            true
        }
        ["redistribute", "bgp", tail @ ..] => {
            proc.redistribute_bgp = true;
            if let Some(rm) = tail
                .windows(2)
                .find_map(|w| (w[0] == "route-map").then_some(w[1]))
            {
                proc.redistribute_bgp_policy = Some(rm.to_string());
            }
            true
        }
        ["redistribute", "ospf", _, tail @ ..] => {
            proc.redistribute_ospf = true;
            if let ["route-map", rm] = tail {
                proc.redistribute_ospf_policy = Some((*rm).to_string());
            }
            true
        }
        ["redistribute", "ospf"] => {
            proc.redistribute_ospf = true;
            true
        }
        _ => false,
    }
}

fn lower_nxos_isis(tree: &Tree, model: &mut NeutralConfig) {
    for root_id in tree.arena[tree.root].children.iter() {
        let Some(node) = tree.get(root_id) else {
            continue;
        };
        let text = node.text.trim();
        if let Some(rest) = text.strip_prefix("router isis") {
            lower_nxos_isis_process(tree, root_id, rest.trim(), model);
        } else if let Some(rest) = text.strip_prefix("interface ") {
            lower_nxos_isis_interface(tree, root_id, rest.trim(), model);
        }
    }
}

fn lower_nxos_isis_process(tree: &Tree, root_id: NodeId, tag: &str, model: &mut NeutralConfig) {
    use hier_config_ir::isis::{IsisLevel, IsisNetAddress, IsisProcess};

    let proc_idx = model
        .routing
        .isis_processes
        .iter()
        .position(|p| p.tag == tag && p.vrf == DEFAULT_VRF)
        .unwrap_or_else(|| {
            model
                .routing
                .isis_processes
                .push(IsisProcess::new(tag.to_string()));
            model.routing.isis_processes.len() - 1
        });
    for sub_id in tree.arena[root_id].children.iter() {
        let Some(sub) = tree.get(sub_id) else {
            continue;
        };
        let line = sub.text.trim();
        let Some(proc) = model.routing.isis_processes.get_mut(proc_idx) else {
            break;
        };
        if let Some(net_s) = line.strip_prefix("net ") {
            proc.net_address = IsisNetAddress::parse(net_s.trim());
        } else if let Some(lvl_s) = line.strip_prefix("is-type ") {
            proc.level = match lvl_s.trim() {
                "level-1" => IsisLevel::Level1,
                "level-2" | "level-2-only" => IsisLevel::Level2,
                _ => IsisLevel::Level1_2,
            };
        }
    }
}

fn lower_nxos_isis_interface(
    tree: &Tree,
    root_id: NodeId,
    raw_ifname: &str,
    model: &mut NeutralConfig,
) {
    use hier_config_ir::isis::{IsisInterfaceConfig, IsisLevel, IsisNetworkType};

    let ifname = canonicalize_nxos_interface_name(raw_ifname);
    let mut isis_tag: Option<String> = None;
    let mut level: Option<IsisLevel> = None;
    let mut net_type: Option<IsisNetworkType> = None;
    let mut passive = false;
    let mut metric_l1: Option<u32> = None;
    let mut metric_l2: Option<u32> = None;
    for sub_id in tree.arena[root_id].children.iter() {
        let Some(sub) = tree.get(sub_id) else {
            continue;
        };
        let line = sub.text.trim();
        if let Some(t) = line
            .strip_prefix("ip router isis")
            .or_else(|| line.strip_prefix("ipv6 router isis"))
        {
            isis_tag = Some(t.trim().to_string());
        } else if let Some(ct) = line.strip_prefix("isis circuit-type ") {
            level = Some(match ct.trim() {
                "level-1" => IsisLevel::Level1,
                "level-2" | "level-2-only" => IsisLevel::Level2,
                _ => IsisLevel::Level1_2,
            });
        } else if line == "isis network point-to-point" {
            net_type = Some(IsisNetworkType::PointToPoint);
        } else if line.starts_with("isis passive-interface") {
            passive = true;
        } else if let Some(m_rest) = line.strip_prefix("isis metric ") {
            let mtoks: Vec<&str> = m_rest.split_whitespace().collect();
            if let Some(Ok(m)) = mtoks.first().map(|v| v.parse::<u32>()) {
                match mtoks.get(1).copied() {
                    Some("level-1") => metric_l1 = Some(m),
                    Some("level-2") => metric_l2 = Some(m),
                    _ => {
                        metric_l1 = Some(m);
                        metric_l2 = Some(m);
                    }
                }
            }
        }
    }
    let (Some(tag), Some(iface)) = (isis_tag, model.interfaces.get_mut(&ifname)) else {
        return;
    };
    let cfg = iface
        .protocols_mut()
        .isis
        .get_or_insert_with(|| IsisInterfaceConfig::new(Some(tag.clone())));
    cfg.process_tag = Some(tag);
    cfg.level = level.or(cfg.level);
    cfg.network_type = net_type.or(cfg.network_type);
    if passive {
        cfg.passive = true;
    }
    cfg.metric_l1 = metric_l1.or(cfg.metric_l1);
    cfg.metric_l2 = metric_l2.or(cfg.metric_l2);
}
