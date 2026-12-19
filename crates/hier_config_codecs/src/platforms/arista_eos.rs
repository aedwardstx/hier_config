//! Bidirectional vendor-neutral codec for Arista EOS (`Platform::AristaEos`).

use crate::evpn_topo_codecs::{
    emit_eos_mlag, emit_eos_vxlan, emit_fhrp_lines, emit_tunnel_lines, emit_vlan_rewrite_line,
    lower_eos_mlag_stanza, lower_eos_vxlan_stanza, lower_fhrp_line, lower_tunnel_line,
    lower_vlan_rewrite_line,
};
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
use hier_config_ir::isis::{
    IsisInterfaceConfig, IsisLevel, IsisNetAddress, IsisNetworkType, IsisProcess,
};
use hier_config_ir::primitives::{
    IpPrefix, IpProtocol, Ipv4Prefix, Ipv6Prefix, PortRange, TcpFlags, TtlMatch, format_dscp_value,
    parse_dscp_value,
};
use hier_config_ir::residual::ConsumedNodes;
use hier_config_ir::routing::{
    AsPathAccessList, AsPathAccessListEntry, BgpAggregate, BgpDynamicPeerRange, BgpNeighbor,
    BgpOrigin, BgpPeerGroup, BgpProcess, CommunityList, CommunityListEntry, MetricOp, OspfArea,
    OspfNetwork, OspfProcess, TrackKind, TrackObject, parse_ospf_area,
};
use hier_config_ir::schema::{
    AclAction, AclLine, DEFAULT_VRF, IpAccessList, Ipv6AccessList, Ipv6AclLine, NeutralConfig,
    NeutralInterface, NeutralVlan, NeutralVrf, PrefixList, PrefixListEntry, RoutePolicy,
    RoutePolicyAction, RoutePolicyStatement, StaticRoute, StaticRouteNextHop, StructureId,
    StructureKind, StructureRef, SwitchportMode,
};
use hier_config_ir::secret::SecretValue;
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Bidirectional [`PlatformCodec`] implementation for Arista EOS.
#[derive(Debug, Clone, Copy, Default)]
pub struct AristaEosCodec;

/// Shared static [`AristaEosCodec`] instance registered in [`crate::codec_for_platform`].
pub static ARISTA_EOS_CODEC: AristaEosCodec = AristaEosCodec;

impl PlatformCodec for AristaEosCodec {
    fn platform(&self) -> Platform {
        Platform::AristaEos
    }

    crate::impl_management_and_vendor_ext_hooks!();

    fn canonicalize_tree(&self, tree: &Tree) -> Result<Tree, LowerError> {
        self.canonicalize_owned_tree(tree.clone())
    }

    fn canonicalize_owned_tree(&self, mut tree: Tree) -> Result<Tree, LowerError> {
        let root_children: Vec<NodeId> = tree.arena[tree.root].children.iter().collect();

        for child_id in root_children {
            canonicalize_eos_root_node_in_place(&mut tree, child_id);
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
        let mut ip_routing_vrf_nodes: Vec<(NodeId, String)> = Vec::new();
        let mut no_ip_routing_vrf_nodes: Vec<(NodeId, String)> = Vec::new();
        let mut pending_ospf_costs: Vec<(String, u32, NodeId)> = Vec::new();
        let mut pending_ospf_areas: Vec<(String, u32, NodeId)> = Vec::new();

        for child_id in canonical_tree.arena[canonical_tree.root].children.iter() {
            lower_eos_root_node(
                canonical_tree,
                child_id,
                &mut model,
                vendor_ext,
                consumed,
                &mut ip_routing_vrf_nodes,
                &mut no_ip_routing_vrf_nodes,
                &mut pending_ospf_costs,
                &mut pending_ospf_areas,
            );
        }

        attach_eos_iface_ospf(&mut model, consumed, pending_ospf_costs, pending_ospf_areas);
        reconcile_eos_evpn_vxlan(&mut model);
        materialize_eos_import_localpref_policies(&mut model);
        lower_eos_tacacs_vrf_refs(canonical_tree, &mut model, consumed);
        validate_eos_source_nat_acls(&mut model);
        crate::ospf_vrf_codecs::lower_ios_eos_ospf_interface_network_types(
            canonical_tree,
            &mut model,
            consumed,
            canonicalize_eos_interface_name,
        );
        crate::ospf_vrf_codecs::lower_ios_eos_bfd_templates_and_interfaces(
            canonical_tree,
            &mut model,
            consumed,
            canonicalize_eos_interface_name,
        );
        crate::eigrp_rip_codecs::lower_eigrp_rip_and_interface_metrics(
            canonical_tree,
            &mut model,
            consumed,
            canonicalize_eos_interface_name,
        );
        crate::ipv6_routing_codecs::lower_ospfv3_processes_and_interfaces(
            canonical_tree,
            &mut model,
            consumed,
            canonicalize_eos_interface_name,
        );
        synthesize_pbr_policies(canonical_tree, &mut model, consumed);

        for (node_id, vrf_name) in ip_routing_vrf_nodes {
            model
                .vrfs
                .entry(vrf_name.clone())
                .or_insert_with(|| NeutralVrf {
                    name: vrf_name.clone(),
                    ..NeutralVrf::default()
                });
            model
                .defined_structures_mut()
                .insert(StructureId::new(StructureKind::Vrf, vrf_name.clone()));
            model.structure_references_mut().push(StructureRef {
                target: StructureId::new(StructureKind::Vrf, vrf_name.clone()),
                context: format!("ip routing vrf {vrf_name}"),
                line_text: Some(format!("ip routing vrf {vrf_name}")),
            });
            consumed.mark(node_id);
        }
        for (node_id, vrf_name) in no_ip_routing_vrf_nodes {
            model
                .vrfs
                .entry(vrf_name.clone())
                .or_insert_with(|| NeutralVrf {
                    name: vrf_name.clone(),
                    ..NeutralVrf::default()
                });
            model
                .defined_structures_mut()
                .insert(StructureId::new(StructureKind::Vrf, vrf_name.clone()));
            model.structure_references_mut().push(StructureRef {
                target: StructureId::new(StructureKind::Vrf, vrf_name.clone()),
                context: format!("no ip routing vrf {vrf_name}"),
                line_text: Some(format!("no ip routing vrf {vrf_name}")),
            });
            consumed.mark(node_id);
        }

        model.structure_references_mut().sort_by(|a, b| {
            (&a.target, &a.context, &a.line_text).cmp(&(&b.target, &b.context, &b.line_text))
        });

        Ok(model)
    }

    #[allow(clippy::too_many_lines)]
    fn emit(
        &self,
        model: &NeutralConfig,
        vendor_ext: Option<&hier_config_ir::VendorExtension>,
    ) -> Result<Tree, RenderError> {
        let mut tree = Tree::for_platform(Platform::AristaEos);

        if let Some(hostname) = &model.system.hostname {
            tree.add_child(tree.root, &format!("hostname {hostname}"), false, false)?;
        }
        if let Some(varp_mac) =
            vendor_ext.and_then(|ve| ve.data().varp_virtual_router_mac.as_deref())
        {
            tree.add_child(
                tree.root,
                &format!("ip virtual-router mac-address {varp_mac}"),
                false,
                false,
            )?;
        }

        if let Some(vlans) = model.vlans() {
            emit_vlans(&mut tree, vlans)?;
        }
        emit_stp_global(&mut tree, model, true)?;
        emit_vrfs(&mut tree, &model.vrfs)?;
        if let Some(acls) = model.ipv4_acls() {
            emit_ipv4_acls(&mut tree, acls)?;
        }
        if let Some(acls) = model.ipv6_acls() {
            emit_ipv6_acls(&mut tree, acls)?;
        }
        emit_prefix_lists(&mut tree, &model.policy.prefix_lists)?;
        emit_community_lists(&mut tree, &model.policy.community_lists)?;
        emit_as_path_lists(&mut tree, &model.policy.as_path_lists)?;
        emit_route_policies(
            &mut tree,
            &model.policy.route_policies,
            &model.policy.community_lists,
        )?;
        crate::ospf_vrf_codecs::emit_ios_eos_bfd_templates(&mut tree, model, false)?;
        emit_interfaces(&mut tree, model)?;
        emit_eos_vxlan(&mut tree, model)?;
        emit_eos_mlag(&mut tree, model)?;

        let routed_vrfs = ipv4_routed_vrfs(model);
        let explicit_ip_routing_vrfs: BTreeSet<&str> = model
            .structure_references
            .as_deref()
            .into_iter()
            .flatten()
            .filter_map(|r| {
                if r.target.kind == StructureKind::Vrf
                    && r.context == format!("ip routing vrf {}", r.target.name)
                {
                    Some(r.target.name.as_str())
                } else {
                    None
                }
            })
            .collect();
        let no_ip_routing_vrfs: BTreeSet<&str> = model
            .structure_references
            .as_deref()
            .into_iter()
            .flatten()
            .filter_map(|r| {
                if r.target.kind == StructureKind::Vrf
                    && r.context == format!("no ip routing vrf {}", r.target.name)
                {
                    Some(r.target.name.as_str())
                } else {
                    None
                }
            })
            .collect();
        for vrf_name in model.vrfs.keys() {
            if no_ip_routing_vrfs.contains(vrf_name.as_str()) {
                tree.add_child(
                    tree.root,
                    &format!("no ip routing vrf {vrf_name}"),
                    false,
                    false,
                )?;
            } else if explicit_ip_routing_vrfs.contains(vrf_name.as_str())
                || routed_vrfs.contains(vrf_name)
            {
                tree.add_child(
                    tree.root,
                    &format!("ip routing vrf {vrf_name}"),
                    false,
                    false,
                )?;
            }
        }

        emit_ospf_processes(&mut tree, &model.routing.ospf_processes, model)?;
        crate::ipv6_routing_codecs::emit_ios_eos_ospfv3_processes(&mut tree, model, false)?;
        emit_isis_processes(&mut tree, &model.routing.isis_processes)?;
        crate::eigrp_rip_codecs::emit_eigrp_and_rip_processes(&mut tree, model, false)?;
        let empty_vnis = BTreeMap::new();
        emit_bgp_processes(
            &mut tree,
            &model.routing.bgp_processes,
            model.vxlan_vnis().unwrap_or(&empty_vnis),
        )?;
        emit_eos_track_objects(&mut tree, &model.routing.track_objects)?;
        emit_static_routes(&mut tree, &model.routing.static_routes)?;
        emit_policy_fwd(&mut tree, model)?;
        crate::emit_platform_management_and_ext(self.platform(), model, vendor_ext, &mut tree)?;

        Ok(tree)
    }
}

/// Zero-allocation variant of [`canonicalize_eos_interface_name`].
pub(crate) fn canonicalize_eos_interface_name_cow(raw: &str) -> Cow<'_, str> {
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
    } else if prefix.eq_ignore_ascii_case("port-channel") || prefix.eq_ignore_ascii_case("po") {
        "Port-Channel"
    } else if prefix.eq_ignore_ascii_case("loopback") || prefix.eq_ignore_ascii_case("lo") {
        "Loopback"
    } else if prefix.eq_ignore_ascii_case("vlan") || prefix.eq_ignore_ascii_case("vl") {
        "Vlan"
    } else if prefix.eq_ignore_ascii_case("management")
        || prefix.eq_ignore_ascii_case("mgmt")
        || prefix.eq_ignore_ascii_case("ma")
    {
        "Management"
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

/// Expands abbreviated Arista EOS interface names to their canonical long form.
#[must_use]
pub fn canonicalize_eos_interface_name(raw: &str) -> String {
    canonicalize_eos_interface_name_cow(raw).into_owned()
}

fn canonicalize_eos_root_node_in_place(tree: &mut Tree, child_id: NodeId) {
    let trimmed = tree.arena[child_id].text.trim();
    if trimmed.is_empty() {
        tree.delete_child(child_id);
        return;
    }

    if let Some(rest) = trimmed.strip_prefix("interface ") {
        let raw_name = rest.trim();
        if raw_name.eq_ignore_ascii_case("defaults") {
            if tree.arena[child_id].text.as_ref() != trimmed {
                let owned = trimmed.to_string();
                tree.set_text(child_id, &owned);
            }
            return;
        }
        let canonical_name = canonicalize_eos_interface_name_cow(raw_name);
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

    if tree.arena[child_id].text.as_ref() != trimmed {
        let owned = trimmed.to_string();
        tree.set_text(child_id, &owned);
    }

    let text = tree.arena[child_id].text.as_ref();
    if text.starts_with("ip access-list ") || text.starts_with("ipv6 access-list ") {
        canonicalize_acl_children_in_place(tree, child_id, text.starts_with("ipv6 "));
    } else if text.starts_with("router ospf ") {
        canonicalize_ospf_children_in_place(tree, child_id);
    } else if text.starts_with("router isis ") {
        canonicalize_isis_children_in_place(tree, child_id);
    } else if text.starts_with("router bgp ") {
        canonicalize_bgp_children_in_place(tree, child_id);
    }
}

const EOS_PORT_ALIASES: &[(&str, &str)] = &[
    ("ftp-data", "20"),
    ("ftp", "21"),
    ("ssh", "22"),
    ("telnet", "23"),
    ("smtp", "25"),
    ("domain", "53"),
    ("dns", "53"),
    ("bootps", "67"),
    ("bootpc", "68"),
    ("tftp", "69"),
    ("www", "80"),
    ("http", "80"),
    ("pop3", "110"),
    ("ntp", "123"),
    ("snmp", "161"),
    ("snmptrap", "162"),
    ("bgp", "179"),
    ("ldap", "389"),
    ("https", "443"),
    ("syslog", "514"),
    ("ldaps", "636"),
];

/// Zero-allocation variant of [`canonicalize_port_token`].
pub(crate) fn canonicalize_port_token_cow(token: &str) -> Cow<'_, str> {
    if token.bytes().all(|b| b.is_ascii_digit()) {
        return Cow::Borrowed(token);
    }
    for &(alias, num) in EOS_PORT_ALIASES {
        if token.eq_ignore_ascii_case(alias) {
            return Cow::Borrowed(num);
        }
    }
    Cow::Borrowed(token)
}

/// Maps well-known Arista EOS L4 port aliases to their canonical numeric ports.
#[must_use]
pub fn canonicalize_port_token(token: &str) -> String {
    canonicalize_port_token_cow(token).into_owned()
}

fn canonicalize_interface_children_in_place(tree: &mut Tree, parent_id: NodeId) {
    let children: Vec<NodeId> = tree.arena[parent_id].children.iter().collect();
    let has_explicit_switchport_mode = children.iter().any(|&id| {
        let t = tree.arena[id].text.trim();
        t == "switchport mode access" || t == "switchport mode trunk"
    });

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

        let canonical_line: Cow<'_, str> = if let Some(rest) = text.strip_prefix("vrf forwarding ")
        {
            Cow::Owned(format!("vrf {}", rest.trim()))
        } else if let Some(rest) = text.strip_prefix("ip address ") {
            canonicalize_ip_address_line_cow(text, rest.trim())
        } else if let Some(rest) = text.strip_prefix("switchport trunk allowed vlan ") {
            Cow::Owned(canonicalize_allowed_vlan_line(rest.trim()))
        } else {
            Cow::Borrowed(text)
        };

        if tree.arena[child_id].text.as_ref() != canonical_line.as_ref() {
            let owned = canonical_line.into_owned();
            tree.set_text(child_id, &owned);
        }
    }
}

fn canonicalize_ip_address_line_cow<'a>(full_line: &'a str, rest: &str) -> Cow<'a, str> {
    let (is_virtual, effective_rest) = match rest.strip_prefix("virtual ") {
        Some(after) => (true, after.trim()),
        None => (false, rest),
    };
    let mut iter = effective_rest.split_whitespace();
    let Some(first) = iter.next() else {
        return Cow::Borrowed(full_line);
    };
    if let Some(second) = iter.next() {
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
        if is_virtual && first.parse::<Ipv4Prefix>().is_ok() {
            let mut line = format!("ip address {first} {second}");
            for extra in iter {
                line.push(' ');
                line.push_str(extra);
            }
            return Cow::Owned(line);
        }
    } else if is_virtual && first.parse::<Ipv4Prefix>().is_ok() {
        return Cow::Owned(format!("ip address {first}"));
    }
    Cow::Borrowed(full_line)
}

fn canonicalize_allowed_vlan_line(rest: &str) -> String {
    let trimmed = rest.strip_prefix("add ").unwrap_or(rest).trim();
    if let Some(vlans) = parse_vlan_list(trimmed)
        && !vlans.is_empty()
    {
        return format!(
            "switchport trunk allowed vlan {}",
            format_vlan_ranges(&vlans)
        );
    }
    format!("switchport trunk allowed vlan {rest}")
}

fn canonicalize_static_route_line_cow(text: &str) -> Cow<'_, str> {
    let tokens: Vec<&str> = text.split_whitespace().collect();
    if tokens.len() < 4 {
        return Cow::Borrowed(text);
    }
    let is_v6 = tokens[0] == "ipv6";
    let mut idx = 2;
    if tokens.get(idx) == Some(&"vrf") && idx + 1 < tokens.len() {
        idx += 2;
    }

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
            canonicalize_eos_interface_name_cow(tokens[nh_idx]),
            Cow::Owned(_)
        );

    if !needs_mask_conv && !needs_nh_conv && !text.contains("  ") && !text.contains('\t') {
        return Cow::Borrowed(text);
    }

    let mut out = String::with_capacity(text.len());
    out.push_str(tokens[0]);
    out.push(' ');
    out.push_str(tokens[1]);

    let mut cur = 2;
    if tokens.get(cur) == Some(&"vrf") && cur + 1 < tokens.len() {
        out.push_str(" vrf ");
        out.push_str(tokens[cur + 1]);
        cur += 2;
    }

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

    if cur < tokens.len() {
        let nh = tokens[cur];
        out.push(' ');
        if nh.parse::<IpAddr>().is_ok() {
            out.push_str(nh);
        } else {
            out.push_str(&canonicalize_eos_interface_name_cow(nh));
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
    let children: Vec<NodeId> = tree.arena[parent_id].children.iter().collect();
    for child_id in children {
        let canonical_line = canonicalize_acl_line_cow(tree.arena[child_id].text.trim(), is_v6);
        if tree.arena[child_id].text.as_ref() != canonical_line.as_ref() {
            let owned = canonical_line.into_owned();
            tree.set_text(child_id, &owned);
        }
    }
}

fn acl_tokens_need_canonicalization(tokens: &[&str], is_v6: bool) -> bool {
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
        } else if tok == "dscp" && i + 1 < tokens.len() {
            if let Some(d) = parse_dscp_value(tokens[i + 1])
                && format_dscp_value(d) != tokens[i + 1]
            {
                return true;
            }
            i += 2;
            continue;
        } else if matches!(tok, "ttl" | "hop-limit") && i + 2 < tokens.len() {
            if is_v6 && tok == "ttl" {
                return true;
            }
            if tokens[i + 1] == "range" && i + 3 < tokens.len() {
                i += 4;
            } else {
                i += 3;
            }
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
        }
        i += 1;
    }
    false
}

fn canonicalize_acl_dscp_or_ttl(
    tokens: &[&str],
    i: usize,
    is_v6: bool,
    out: &mut String,
) -> Option<usize> {
    let tok = tokens[i];
    if tok == "dscp" && i + 1 < tokens.len() {
        out.push_str("dscp ");
        if let Some(d) = parse_dscp_value(tokens[i + 1]) {
            out.push_str(&format_dscp_value(d));
        } else {
            out.push_str(tokens[i + 1]);
        }
        return Some(2);
    }
    if matches!(tok, "ttl" | "hop-limit") && i + 2 < tokens.len() {
        out.push_str(if is_v6 { "hop-limit" } else { "ttl" });
        out.push(' ');
        out.push_str(tokens[i + 1]);
        out.push(' ');
        out.push_str(tokens[i + 2]);
        if tokens[i + 1] == "range" && i + 3 < tokens.len() {
            out.push(' ');
            out.push_str(tokens[i + 3]);
            return Some(4);
        }
        return Some(3);
    }
    None
}

fn canonicalize_acl_line_cow(line: &str, is_v6: bool) -> Cow<'_, str> {
    if line.is_empty() {
        return Cow::Borrowed("");
    }
    let tokens: Vec<&str> = line.split_whitespace().collect();
    if tokens.is_empty() {
        return Cow::Borrowed("");
    }
    let changed = line.contains("  ")
        || line.contains('\t')
        || acl_tokens_need_canonicalization(&tokens, is_v6);
    if !changed {
        return Cow::Borrowed(line);
    }

    let mut out = String::with_capacity(line.len() + 8);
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
        if let Some(step) = canonicalize_acl_dscp_or_ttl(&tokens, i, is_v6, &mut out) {
            i += step;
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
        out.push_str(tok);
        i += 1;
    }
    Cow::Owned(out)
}

#[allow(clippy::cognitive_complexity, clippy::too_many_arguments)]
fn lower_eos_root_node(
    tree: &Tree,
    child_id: NodeId,
    model: &mut NeutralConfig,
    vendor_ext: &mut Option<Box<hier_config_ir::VendorExtension>>,
    consumed: &mut ConsumedNodes,
    ip_routing_vrf_nodes: &mut Vec<(NodeId, String)>,
    no_ip_routing_vrf_nodes: &mut Vec<(NodeId, String)>,
    pending_ospf_costs: &mut Vec<(String, u32, NodeId)>,
    pending_ospf_areas: &mut Vec<(String, u32, NodeId)>,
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
    } else if let Some(rest) = text
        .strip_prefix("vrf instance ")
        .or_else(|| text.strip_prefix("vrf definition "))
    {
        lower_vrf_stanza(tree, child_id, rest.trim(), model, consumed);
    } else if let Some(rest) = text.strip_prefix("ip routing vrf ") {
        let vrf_name = rest.trim();
        if !vrf_name.is_empty() && node.is_leaf() {
            ip_routing_vrf_nodes.push((child_id, vrf_name.to_string()));
        }
    } else if let Some(rest) = text.strip_prefix("no ip routing vrf ") {
        let vrf_name = rest.trim();
        if !vrf_name.is_empty() && node.is_leaf() {
            no_ip_routing_vrf_nodes.push((child_id, vrf_name.to_string()));
        }
    } else if let Some(rest) = text.strip_prefix("vlan ") {
        lower_vlan_stanza(tree, child_id, rest.trim(), model, consumed);
    } else if node.is_leaf() && lower_stp_global_line(text, model) {
        consumed.mark(child_id);
    } else if let Some(rest) = text.strip_prefix("interface ") {
        lower_eos_interface_or_vxlan(
            tree,
            child_id,
            rest.trim(),
            model,
            consumed,
            pending_ospf_costs,
            pending_ospf_areas,
        );
    } else if let Some(rest) = text.strip_prefix("ip virtual-router mac-address ") {
        let mac = rest.trim();
        if !mac.is_empty() && node.is_leaf() {
            vendor_ext
                .get_or_insert_with(|| {
                    Box::new(hier_config_ir::VendorExtension::for_platform(
                        Platform::AristaEos,
                    ))
                })
                .data_mut()
                .varp_virtual_router_mac = Some(mac.to_string());
            consumed.mark(child_id);
        }
    } else if text == "mlag configuration" {
        lower_eos_mlag_stanza(tree, child_id, model, consumed);
    } else if let Some(rest) = text.strip_prefix("ip route ") {
        if node.is_leaf() && lower_ipv4_static_route(rest.trim(), text, model) {
            consumed.mark(child_id);
        }
    } else if let Some(rest) = text.strip_prefix("ipv6 route ") {
        if node.is_leaf() && lower_ipv6_static_route(rest.trim(), text, model) {
            consumed.mark(child_id);
        }
    } else if text.starts_with("track ") {
        if node.is_leaf() && lower_eos_track_line(text, model) {
            consumed.mark(child_id);
        }
    } else if let Some(rest) = text.strip_prefix("ip access-list ") {
        lower_ipv4_acl_stanza(tree, child_id, rest.trim(), model, consumed);
    } else if let Some(rest) = text.strip_prefix("ipv6 access-list ") {
        lower_ipv6_acl_stanza(tree, child_id, rest.trim(), model, consumed);
    } else if text.starts_with("ip nat pool ") && !node.is_leaf() {
        lower_eos_nat_pool_stanza(tree, child_id, text, model, consumed);
    } else if !lower_policy_fwd_top_node(
        tree,
        child_id,
        model,
        consumed,
        canonicalize_eos_interface_name,
    ) && !crate::mpls_codecs::lower_ios_eos_mpls_top_node(
        tree, child_id, text, model, consumed,
    ) && !crate::srv6_codecs::lower_eos_router_te_srv6(
        tree, child_id, text, model, consumed,
    ) {
        lower_eos_routing_root(tree, child_id, node.is_leaf(), text, model, consumed);
    }
}

fn lower_eos_routing_root(
    tree: &Tree,
    child_id: NodeId,
    is_leaf: bool,
    text: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    if text.starts_with("ip prefix-list ") || text.starts_with("ipv6 prefix-list ") {
        lower_prefix_list_node(tree, child_id, text, model, consumed);
    } else if text.starts_with("ip extcommunity-list ") {
        if is_leaf && let Some(name) = lower_eos_extcommunity_list_line(text, model) {
            consumed.mark(child_id);
            consumed.record_definition(
                StructureId::new(StructureKind::CommunityList, name),
                child_id,
            );
        }
    } else if text.starts_with("ip community-list ") {
        if is_leaf && lower_community_list_line(text, model) {
            consumed.mark(child_id);
            let tokens: Vec<&str> = text
                .trim_start_matches("ip community-list ")
                .split_whitespace()
                .collect();
            let cl_name = match tokens.as_slice() {
                ["standard" | "regexp" | "expanded", name, ..] | [name, ..] => Some(*name),
                _ => None,
            };
            if let Some(name) = cl_name {
                consumed.record_definition(
                    StructureId::new(StructureKind::CommunityList, name),
                    child_id,
                );
            }
        }
    } else if text.starts_with("ip as-path access-list ") {
        if is_leaf && lower_as_path_list_line(text, model) {
            consumed.mark(child_id);
            if let Some(ap_name) = text
                .strip_prefix("ip as-path access-list ")
                .and_then(|r| r.split_whitespace().next())
            {
                consumed.record_definition(
                    StructureId::new(StructureKind::AsPathAccessList, ap_name),
                    child_id,
                );
            }
        }
    } else if text.starts_with("route-map ") {
        lower_route_map_stanza(tree, child_id, text, model, consumed);
    } else if text.starts_with("router ospf ") {
        lower_ospf_stanza(tree, child_id, text, model, consumed);
    } else if text.starts_with("router isis ") {
        lower_isis_stanza(tree, child_id, text, model, consumed);
    } else if text.starts_with("router bgp ") {
        lower_bgp_stanza(tree, child_id, text, model, consumed);
    }
}

fn lower_vrf_stanza(
    tree: &Tree,
    node_id: NodeId,
    vrf_name: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    if vrf_name.is_empty() {
        return;
    }
    model
        .defined_structures_mut()
        .insert(StructureId::new(StructureKind::Vrf, vrf_name));
    let vrf = model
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
            continue;
        }
        let text = child.text.trim();
        if let Some(desc) = text.strip_prefix("description ") {
            vrf.description = Some(desc.trim().to_string());
            consumed.mark(child_id);
        } else if let Some(rd) = text.strip_prefix("rd ") {
            vrf.route_distinguisher = Some(rd.trim().to_string());
            consumed.mark(child_id);
        } else if let Some(rt) = text.strip_prefix("route-target import ") {
            let rt_s = rt.trim().to_string();
            vrf.import_route_targets.insert(rt_s.clone());
            vrf.leak_policy_mut().import_route_targets.insert(rt_s);
            consumed.mark(child_id);
        } else if let Some(rt) = text.strip_prefix("route-target export ") {
            let rt_s = rt.trim().to_string();
            vrf.export_route_targets.insert(rt_s.clone());
            vrf.leak_policy_mut().export_route_targets.insert(rt_s);
            consumed.mark(child_id);
        }
    }
}

fn lower_vlan_stanza(
    tree: &Tree,
    node_id: NodeId,
    rest: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let Ok(vlan_id) = rest.parse::<u16>() else {
        return;
    };
    if vlan_id == 0 || vlan_id > 4094 {
        return;
    }

    model
        .defined_structures_mut()
        .insert(StructureId::new(StructureKind::Vlan, vlan_id.to_string()));
    let vlan = model
        .switching_mut()
        .vlans
        .entry(vlan_id)
        .or_insert_with(|| NeutralVlan::new(vlan_id));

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
        let text = child.text.trim();
        if let Some(name) = text.strip_prefix("name ") {
            vlan.name = Some(name.trim().to_string());
            consumed.mark(child_id);
        } else if text == "state suspend" {
            vlan.active = false;
            consumed.mark(child_id);
        } else if text == "state active" {
            vlan.active = true;
            consumed.mark(child_id);
        } else if let Some(tg) = text.strip_prefix("trunk group ") {
            let tg_name = tg.trim().to_string();
            if !tg_name.is_empty() {
                let groups = &mut vlan.extensions_mut().trunk_groups;
                if !groups.contains(&tg_name) {
                    groups.push(tg_name);
                }
                consumed.mark(child_id);
            }
        }
    }
}

fn lower_eos_interface_or_vxlan(
    tree: &Tree,
    node_id: NodeId,
    raw_name: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
    pending_ospf_costs: &mut Vec<(String, u32, NodeId)>,
    pending_ospf_areas: &mut Vec<(String, u32, NodeId)>,
) {
    if raw_name.eq_ignore_ascii_case("defaults") {
        return;
    }
    if raw_name.to_ascii_lowercase().starts_with("vxlan") {
        lower_eos_vxlan_stanza(tree, node_id, model, consumed);
    } else {
        lower_interface_stanza(
            tree,
            node_id,
            raw_name,
            model,
            consumed,
            pending_ospf_costs,
            pending_ospf_areas,
        );
    }
}

fn lower_interface_stanza(
    tree: &Tree,
    node_id: NodeId,
    raw_name: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
    pending_ospf_costs: &mut Vec<(String, u32, NodeId)>,
    pending_ospf_areas: &mut Vec<(String, u32, NodeId)>,
) {
    let name = canonicalize_eos_interface_name(raw_name);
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

    let mut refs: Vec<StructureRef> = Vec::new();
    let mut mlag_id: Option<u32> = None;
    let mut pending_nat_rules: Vec<hier_config_ir::NatRule> = Vec::new();
    for child_id in children {
        let Some(child) = tree.get(child_id) else {
            continue;
        };
        if !child.is_leaf() {
            continue;
        }
        let text = child.text.trim();
        if lower_interface_leaf(text, &name, iface, &mut refs) {
            consumed.mark(child_id);
        } else if let Some(id_s) = text.strip_prefix("mlag ")
            && let Ok(id) = id_s.trim().parse::<u32>()
        {
            mlag_id = Some(id);
            consumed.mark(child_id);
        } else if let Some(cost_s) = text.strip_prefix("ip ospf cost ")
            && let Ok(cost) = cost_s.trim().parse::<u32>()
        {
            pending_ospf_costs.push((name.clone(), cost, child_id));
        } else if let Some(area_s) = text.strip_prefix("ip ospf area ")
            && let Some(area) = parse_ospf_area(area_s.trim())
        {
            pending_ospf_areas.push((name.clone(), area, child_id));
        } else if lower_eos_interface_nat_line(text, &name, &mut pending_nat_rules, &mut refs) {
            consumed.mark(child_id);
        }
    }
    model.security_mut().nat_rules.extend(pending_nat_rules);
    if let Some(id) = mlag_id {
        model
            .switching_mut()
            .mlag
            .get_or_insert_with(hier_config_ir::MlagDomain::default)
            .member_lags
            .insert(id, name);
    }
    model.structure_references_mut().extend(refs);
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
    if lower_interface_isis_leaf(text, iface) {
        return true;
    }
    if crate::mpls_codecs::lower_ios_eos_mpls_interface_leaf(text, iface) {
        return true;
    }
    if lower_fhrp_line(text, iface)
        || lower_tunnel_line(text, iface)
        || lower_vlan_rewrite_line(text, iface)
        || lower_stp_interface_line(text, iface)
    {
        return true;
    }
    if lower_interface_l2_and_acl_leaf(text, iface_name, iface, refs) {
        return true;
    }
    lower_eos_interface_services_leaf(text, iface)
}

fn lower_eos_interface_services_leaf(text: &str, iface: &mut NeutralInterface) -> bool {
    if let Some(rest) = text.strip_prefix("ip helper-address ") {
        let tokens: Vec<&str> = rest.split_whitespace().collect();
        if let Some(ip_s) = tokens.first()
            && let Ok(ip) = ip_s.parse::<IpAddr>()
        {
            let source_interface =
                if tokens.len() >= 3 && tokens[1].eq_ignore_ascii_case("source-interface") {
                    Some(tokens[2].to_string())
                } else {
                    None
                };
            let helper = hier_config_ir::DhcpHelperAddress {
                address: ip,
                source_interface,
                vrf: None,
            };
            let helpers = &mut iface.services_mut().dhcp_helpers;
            if !helpers.contains(&helper) {
                helpers.push(helper);
            }
            return true;
        }
    }
    if text == "sflow enable" {
        iface.services_mut().sflow_enabled = Some(true);
        return true;
    }
    if text == "no sflow enable" {
        iface.services_mut().sflow_enabled = Some(false);
        return true;
    }
    if let Some(li) = text.strip_prefix("pim ipv4 local-interface ") {
        let val = li.trim();
        if !val.is_empty() {
            iface.services_mut().pim_local_interface = Some(val.to_string());
            return true;
        }
    }
    if let Some(sp) = text.strip_prefix("speed ") {
        let val = sp.trim();
        if !val.is_empty() {
            iface.services_mut().speed = Some(val.to_string());
            return true;
        }
    }
    if let Some(rest) = text.strip_prefix("port-channel lacp fallback ") {
        if let Some(t_s) = rest.strip_prefix("timeout ")
            && let Ok(secs) = t_s.trim().parse::<u32>()
        {
            iface.services_mut().lacp_fallback_timeout = Some(secs);
            return true;
        }
        let mode = rest.trim();
        if matches!(mode, "individual" | "static") {
            iface.services_mut().lacp_fallback_mode = Some(mode.to_string());
            return true;
        }
    }
    if let Some(rest) = text.strip_prefix("storm-control ") {
        let tokens: Vec<&str> = rest.split_whitespace().collect();
        if tokens.len() >= 3 && tokens[1] == "level" {
            iface
                .services_mut()
                .storm_control
                .insert(tokens[0].to_string(), tokens[2..].join(" "));
            return true;
        }
    }
    false
}

#[allow(clippy::too_many_lines)]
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
    if let Some(rest) = text
        .strip_prefix("vrf forwarding ")
        .or_else(|| text.strip_prefix("vrf "))
    {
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
        if let Some(donor) = rest.strip_prefix("unnumbered ").map(str::trim)
            && !donor.is_empty()
        {
            iface.l3_mut().unnumbered_donor = Some(canonicalize_eos_interface_name(donor));
            return false;
        }
        let effective = rest.strip_prefix("virtual ").unwrap_or(rest).trim();
        let tokens: Vec<&str> = effective.split_whitespace().collect();
        if let Some(first) = tokens.first()
            && let Ok(prefix) = first.parse::<Ipv4Prefix>()
            && (tokens.len() == 1 || (tokens.len() == 2 && tokens[1] == "secondary"))
        {
            iface.l3_mut().ipv4_addresses.push(prefix);
            return true;
        }
        if tokens.len() >= 2
            && (tokens.len() == 2 || (tokens.len() == 3 && tokens[2] == "secondary"))
            && let (Ok(ip), Ok(mask)) =
                (tokens[0].parse::<Ipv4Addr>(), tokens[1].parse::<Ipv4Addr>())
            && let Some(len) = mask_to_prefix_len(mask)
            && let Ok(prefix) = Ipv4Prefix::new(ip, len)
        {
            iface.l3_mut().ipv4_addresses.push(prefix);
            return true;
        }
        return false;
    }
    if let Some(donor) = text.strip_prefix("ip unnumbered ").map(str::trim)
        && !donor.is_empty()
    {
        iface.l3_mut().unnumbered_donor = Some(canonicalize_eos_interface_name(donor));
        return false;
    }
    if text == "ipv6 enable" {
        iface.l3_mut().ipv4_forwarding_enabled = true;
        return false;
    }
    if let Some(rest) = text.strip_prefix("ip virtual-router address ") {
        let tok = rest.trim();
        if let Ok(prefix) = tok.parse::<Ipv4Prefix>() {
            iface.l3_mut().ipv4_addresses.push(prefix);
            return true;
        }
        if let Ok(ip) = tok.parse::<Ipv4Addr>() {
            let prefix_len = iface
                .ipv4_addresses()
                .first()
                .copied()
                .map_or(32, Ipv4Prefix::prefix_len);
            if let Ok(prefix) = Ipv4Prefix::new(ip, prefix_len) {
                iface.l3_mut().ipv4_addresses.push(prefix);
                return true;
            }
        }
        return false;
    }
    if let Some(rest) = text.strip_prefix("ipv6 address ") {
        let effective = rest.strip_prefix("virtual ").unwrap_or(rest).trim();
        let tokens: Vec<&str> = effective.split_whitespace().collect();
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
    if let Some(rest) = text.strip_prefix("channel-group ") {
        let tokens: Vec<&str> = rest.split_whitespace().collect();
        if tokens.len() == 3
            && tokens[1] == "mode"
            && let Ok(group_id) = tokens[0].parse::<u32>()
        {
            let bundle_name = format!("Port-Channel{group_id}");
            iface.set_bundle_id(bundle_name.clone());
            refs.push(StructureRef {
                target: StructureId::new(StructureKind::Interface, bundle_name),
                context: format!("interface {iface_name} bundle_id"),
                line_text: Some(text.to_string()),
            });
            return true;
        }
        return false;
    }
    if lower_interface_pbr_leaf(text, iface, refs) {
        return true;
    }
    if let Some(rest) = text.strip_prefix("ip access-group ") {
        return lower_access_group(rest, text, iface_name, iface, refs, false);
    }
    if let Some(rest) = text.strip_prefix("ipv6 access-group ") {
        return lower_access_group(rest, text, iface_name, iface, refs, true);
    }

    false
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

fn lower_ipv4_static_route(rest: &str, full_line: &str, model: &mut NeutralConfig) -> bool {
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    if tokens.len() < 2 {
        return false;
    }
    let mut idx = 0;
    let vrf = if tokens[0] == "vrf" {
        if tokens.len() < 4 {
            return false;
        }
        idx = 2;
        tokens[1].to_string()
    } else {
        DEFAULT_VRF.to_string()
    };

    let prefix = if let Ok(p) = tokens[idx].parse::<Ipv4Prefix>() {
        idx += 1;
        p
    } else if idx + 1 < tokens.len()
        && let (Ok(net), Ok(mask)) = (
            tokens[idx].parse::<Ipv4Addr>(),
            tokens[idx + 1].parse::<Ipv4Addr>(),
        )
        && let Some(plen) = mask_to_prefix_len(mask)
        && let Ok(p) = Ipv4Prefix::new(net, plen)
    {
        idx += 2;
        p
    } else {
        return false;
    };
    if idx >= tokens.len() {
        return false;
    }

    let next_hop = if tokens[idx].eq_ignore_ascii_case("null0") {
        idx += 1;
        StaticRouteNextHop::Discard
    } else if let Ok(ip) = tokens[idx].parse::<Ipv4Addr>() {
        idx += 1;
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(ip),
        }
    } else {
        let iface = parse_eos_route_interface(&tokens, &mut idx);
        if idx < tokens.len()
            && let Ok(ip) = tokens[idx].parse::<Ipv4Addr>()
        {
            idx += 1;
            StaticRouteNextHop::InterfaceAndIp {
                interface: iface,
                address: IpAddr::V4(ip),
            }
        } else {
            StaticRouteNextHop::Interface { interface: iface }
        }
    };

    let Some((admin_distance, tag, track_id)) = parse_route_suffix(&tokens[idx..]) else {
        return false;
    };

    if vrf != DEFAULT_VRF {
        model.structure_references_mut().push(StructureRef {
            target: StructureId::new(StructureKind::Vrf, &vrf),
            context: format!("static_route {prefix} vrf"),
            line_text: Some(full_line.to_string()),
        });
    }

    model.routing.static_routes.push(StaticRoute {
        vrf,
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

fn lower_ipv6_static_route(rest: &str, full_line: &str, model: &mut NeutralConfig) -> bool {
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    if tokens.len() < 2 {
        return false;
    }
    let mut idx = 0;
    let vrf = if tokens[0] == "vrf" {
        if tokens.len() < 4 {
            return false;
        }
        idx = 2;
        tokens[1].to_string()
    } else {
        DEFAULT_VRF.to_string()
    };

    let Ok(prefix) = tokens[idx].parse::<Ipv6Prefix>() else {
        return false;
    };
    idx += 1;
    if idx >= tokens.len() {
        return false;
    }

    let next_hop = if tokens[idx].eq_ignore_ascii_case("null0") {
        idx += 1;
        StaticRouteNextHop::Discard
    } else if let Ok(ip) = tokens[idx].parse::<Ipv6Addr>() {
        idx += 1;
        StaticRouteNextHop::Ip {
            address: IpAddr::V6(ip),
        }
    } else {
        let iface = parse_eos_route_interface(&tokens, &mut idx);
        if idx < tokens.len()
            && let Ok(ip) = tokens[idx].parse::<Ipv6Addr>()
        {
            idx += 1;
            StaticRouteNextHop::InterfaceAndIp {
                interface: iface,
                address: IpAddr::V6(ip),
            }
        } else {
            StaticRouteNextHop::Interface { interface: iface }
        }
    };

    let Some((admin_distance, tag, track_id)) = parse_route_suffix(&tokens[idx..]) else {
        return false;
    };

    if vrf != DEFAULT_VRF {
        model.structure_references_mut().push(StructureRef {
            target: StructureId::new(StructureKind::Vrf, &vrf),
            context: format!("static_route {prefix} vrf"),
            line_text: Some(full_line.to_string()),
        });
    }

    model.routing.static_routes.push(StaticRoute {
        vrf,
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

fn parse_eos_route_interface(tokens: &[&str], idx: &mut usize) -> String {
    let first = tokens[*idx];
    *idx += 1;
    let is_split_prefix = matches!(
        first.to_ascii_lowercase().as_str(),
        "ethernet"
            | "eth"
            | "et"
            | "management"
            | "mgmt"
            | "ma"
            | "port-channel"
            | "po"
            | "vlan"
            | "vl"
            | "loopback"
            | "lo"
            | "tunnel"
            | "tu"
            | "vxlan"
    );
    if is_split_prefix
        && *idx < tokens.len()
        && tokens[*idx].starts_with(|c: char| c.is_ascii_digit())
        && tokens[*idx].parse::<IpAddr>().is_err()
    {
        let combined = format!("{first}{}", tokens[*idx]);
        *idx += 1;
        return canonicalize_eos_interface_name(&combined);
    }
    canonicalize_eos_interface_name(first)
}

fn parse_route_suffix(tokens: &[&str]) -> Option<(Option<u8>, Option<u32>, Option<u32>)> {
    let mut admin_distance = None;
    let mut tag = None;
    let mut track_id = None;
    let mut i = 0;
    while i < tokens.len() {
        if tokens[i] == "tag" {
            let val = tokens.get(i + 1)?.parse::<u32>().ok()?;
            tag = Some(val);
            i += 2;
        } else if tokens[i] == "track" {
            let val = tokens.get(i + 1)?.parse::<u32>().ok()?;
            track_id = Some(val);
            i += 2;
        } else if tokens[i] == "name" {
            let _label = tokens.get(i + 1)?;
            i += 2;
        } else if let Ok(ad) = tokens[i].parse::<u8>()
            && admin_distance.is_none()
        {
            admin_distance = Some(ad);
            i += 1;
        } else {
            return None;
        }
    }
    Some((admin_distance, tag, track_id))
}

fn lower_ipv4_acl_stanza(
    tree: &Tree,
    node_id: NodeId,
    rest: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    let acl_name = match tokens.as_slice() {
        [name] | ["standard" | "extended", name] => *name,
        _ => return,
    };

    model
        .defined_structures_mut()
        .insert(StructureId::new(StructureKind::Ipv4Acl, acl_name));
    consumed.record_definition(StructureId::new(StructureKind::Ipv4Acl, acl_name), node_id);
    let acl = model
        .security_mut()
        .ipv4_acls
        .entry(acl_name.to_string())
        .or_insert_with(|| IpAccessList {
            name: acl_name.to_string(),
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
        if let Some(line) = parse_eos_ipv4_acl_line(child.text.trim()) {
            acl.lines.push(line);
            consumed.mark(child_id);
        }
    }
}

fn lower_ipv6_acl_stanza(
    tree: &Tree,
    node_id: NodeId,
    rest: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    let acl_name = match tokens.as_slice() {
        [name] | ["standard" | "extended", name] => *name,
        _ => return,
    };

    model
        .defined_structures_mut()
        .insert(StructureId::new(StructureKind::Ipv6Acl, acl_name));
    consumed.record_definition(StructureId::new(StructureKind::Ipv6Acl, acl_name), node_id);
    let acl = model
        .security_mut()
        .ipv6_acls
        .entry(acl_name.to_string())
        .or_insert_with(|| Ipv6AccessList {
            name: acl_name.to_string(),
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
        if let Some(line) = parse_eos_ipv6_acl_line(child.text.trim()) {
            acl.lines.push(line);
            consumed.mark(child_id);
        }
    }
}

struct AclTailOptions {
    tcp_flags: Option<TcpFlags>,
    icmp_type: Option<u8>,
    icmp_code: Option<u8>,
    dscps: Vec<u8>,
    ttl: Option<TtlMatch>,
    tracked: bool,
    log: bool,
}

fn parse_eos_ipv4_acl_line(text: &str) -> Option<AclLine> {
    let tokens: Vec<&str> = text.split_whitespace().collect();
    let (sequence, mut idx) = parse_acl_sequence(&tokens);
    let action = parse_acl_action(tokens.get(idx)?)?;
    idx += 1;

    let (protocol, service_object_group) =
        if let Some(svc_grp) = parse_acl_service_object_group(&tokens, &mut idx) {
            (IpProtocol::Any, Some(svc_grp))
        } else {
            let p = tokens.get(idx)?.parse::<IpProtocol>().ok()?;
            idx += 1;
            (p, None)
        };

    let (src_prefix, src_object_group, after_src) =
        if let Some(grp) = parse_acl_network_object_group(&tokens, &mut idx) {
            (None, Some(grp), idx)
        } else {
            let (p, next_idx) = parse_ipv4_acl_addr(&tokens, idx)?;
            (p, None, next_idx)
        };
    let (src_ports, after_src_ports) = parse_acl_port_clause(&tokens, after_src)?;
    let mut dst_idx = after_src_ports;
    let (dst_prefix, dst_object_group, after_dst) =
        if let Some(grp) = parse_acl_network_object_group(&tokens, &mut dst_idx) {
            (None, Some(grp), dst_idx)
        } else {
            let (p, next_idx) = parse_ipv4_acl_addr(&tokens, dst_idx)?;
            (p, None, next_idx)
        };
    let (dst_ports, after_dst_ports) = parse_acl_port_clause(&tokens, after_dst)?;
    let tail = parse_acl_tail_options(&tokens[after_dst_ports..])?;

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
        dscps: tail.dscps,
        ttl: tail.ttl,
        tracked: tail.tracked,
        interface_match: None,
    })
}

fn parse_eos_ipv6_acl_line(text: &str) -> Option<Ipv6AclLine> {
    let tokens: Vec<&str> = text.split_whitespace().collect();
    let (sequence, mut idx) = parse_acl_sequence(&tokens);
    let action = parse_acl_action(tokens.get(idx)?)?;
    idx += 1;

    let protocol = tokens.get(idx)?.parse::<IpProtocol>().ok()?;
    idx += 1;

    let (src_prefix, after_src) = parse_ipv6_acl_addr(&tokens, idx)?;
    let (src_ports, after_src_ports) = parse_acl_port_clause(&tokens, after_src)?;
    let (dst_prefix, after_dst) = parse_ipv6_acl_addr(&tokens, after_src_ports)?;
    let (dst_ports, after_dst_ports) = parse_acl_port_clause(&tokens, after_dst)?;
    let tail = parse_acl_tail_options(&tokens[after_dst_ports..])?;

    Some(Ipv6AclLine {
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
        src_object_group: None,
        dst_object_group: None,
        service_object_group: None,
        dscps: tail.dscps,
        ttl: tail.ttl,
        tracked: tail.tracked,
        interface_match: None,
    })
}

fn parse_acl_sequence(tokens: &[&str]) -> (Option<u32>, usize) {
    if let Some(first) = tokens.first()
        && let Ok(seq) = first.parse::<u32>()
    {
        (Some(seq), 1)
    } else {
        (None, 0)
    }
}

fn parse_acl_action(token: &str) -> Option<AclAction> {
    match token {
        "permit" => Some(AclAction::Permit),
        "deny" => Some(AclAction::Deny),
        _ => None,
    }
}

fn parse_ipv4_acl_addr(tokens: &[&str], idx: usize) -> Option<(Option<Ipv4Prefix>, usize)> {
    let tok = *tokens.get(idx)?;
    if tok == "any" {
        return Some((None, idx + 1));
    }
    if tok == "host" {
        let addr = tokens.get(idx + 1)?.parse::<Ipv4Addr>().ok()?;
        let prefix = Ipv4Prefix::new(addr, 32).ok()?;
        return Some((Some(prefix), idx + 2));
    }
    if let Ok(prefix) = tok.parse::<Ipv4Prefix>() {
        return Some((Some(prefix), idx + 1));
    }
    if let Ok(addr) = tok.parse::<Ipv4Addr>()
        && let Some(mask_tok) = tokens.get(idx + 1)
        && let Ok(wildcard) = mask_tok.parse::<Ipv4Addr>()
        && let Some(prefix_len) = wildcard_to_prefix_len(wildcard)
    {
        let prefix = Ipv4Prefix::new(addr, prefix_len).ok()?;
        return Some((Some(prefix), idx + 2));
    }
    None
}

fn parse_ipv6_acl_addr(tokens: &[&str], idx: usize) -> Option<(Option<Ipv6Prefix>, usize)> {
    let tok = *tokens.get(idx)?;
    if tok == "any" {
        return Some((None, idx + 1));
    }
    if tok == "host" {
        let addr = tokens.get(idx + 1)?.parse::<Ipv6Addr>().ok()?;
        let prefix = Ipv6Prefix::new(addr, 128).ok()?;
        return Some((Some(prefix), idx + 2));
    }
    if let Ok(prefix) = tok.parse::<Ipv6Prefix>() {
        return Some((Some(prefix), idx + 1));
    }
    None
}

fn parse_acl_port_clause(tokens: &[&str], idx: usize) -> Option<(Vec<PortRange>, usize)> {
    let Some(&op) = tokens.get(idx) else {
        return Some((Vec::new(), idx));
    };
    match op {
        "eq" => {
            let port = canonicalize_port_token(tokens.get(idx + 1)?)
                .parse::<u16>()
                .ok()?;
            Some((vec![PortRange::single(port)], idx + 2))
        }
        "range" => {
            let start = canonicalize_port_token(tokens.get(idx + 1)?)
                .parse::<u16>()
                .ok()?;
            let end = canonicalize_port_token(tokens.get(idx + 2)?)
                .parse::<u16>()
                .ok()?;
            let range = PortRange::new(start, end).ok()?;
            Some((vec![range], idx + 3))
        }
        "lt" => {
            let bound = canonicalize_port_token(tokens.get(idx + 1)?)
                .parse::<u16>()
                .ok()?;
            let end = bound.checked_sub(1)?;
            let range = PortRange::new(0, end).ok()?;
            Some((vec![range], idx + 2))
        }
        "gt" => {
            let bound = canonicalize_port_token(tokens.get(idx + 1)?)
                .parse::<u16>()
                .ok()?;
            let start = bound.checked_add(1)?;
            let range = PortRange::new(start, u16::MAX).ok()?;
            Some((vec![range], idx + 2))
        }
        _ => Some((Vec::new(), idx)),
    }
}

fn parse_acl_ttl_clause(tokens: &[&str], i: usize) -> Option<(TtlMatch, usize)> {
    let op = *tokens.get(i + 1)?;
    match op {
        "eq" => Some((TtlMatch::eq(tokens.get(i + 2)?.parse::<u8>().ok()?), 3)),
        "neq" => Some((TtlMatch::neq(tokens.get(i + 2)?.parse::<u8>().ok()?), 3)),
        "gt" => Some((TtlMatch::gt(tokens.get(i + 2)?.parse::<u8>().ok()?)?, 3)),
        "lt" => Some((TtlMatch::lt(tokens.get(i + 2)?.parse::<u8>().ok()?)?, 3)),
        "range" => {
            let lo = tokens.get(i + 2)?.parse::<u8>().ok()?;
            let hi = tokens.get(i + 3)?.parse::<u8>().ok()?;
            Some((TtlMatch::range(lo, hi)?, 4))
        }
        _ => None,
    }
}

fn tcp_flag_token_bit(tok: &str) -> Option<u8> {
    match tok {
        "syn" => Some(TcpFlags::SYN),
        "ack" => Some(TcpFlags::ACK),
        "fin" => Some(TcpFlags::FIN),
        "rst" => Some(TcpFlags::RST),
        "psh" => Some(TcpFlags::PSH),
        "urg" => Some(TcpFlags::URG),
        _ => None,
    }
}

fn parse_acl_tail_options(tokens: &[&str]) -> Option<AclTailOptions> {
    let mut tcp_bits: u8 = 0;
    let mut icmp_type = None;
    let mut icmp_code = None;
    let mut dscps = Vec::new();
    let mut ttl = None;
    let mut tracked = false;
    let mut log = false;
    let mut i = 0;

    while i < tokens.len() {
        let tok = tokens[i];
        if let Some(bit) = tcp_flag_token_bit(tok) {
            tcp_bits |= bit;
            i += 1;
            continue;
        }
        match tok {
            "log" => {
                log = true;
                i += 1;
            }
            "tracked" => {
                tracked = true;
                i += 1;
            }
            "dscp" => {
                let d = parse_dscp_value(tokens.get(i + 1)?)?;
                if !dscps.contains(&d) {
                    dscps.push(d);
                }
                i += 2;
            }
            "ttl" | "hop-limit" => {
                let (parsed_ttl, step) = parse_acl_ttl_clause(tokens, i)?;
                ttl = Some(parsed_ttl);
                i += step;
            }
            "echo" => {
                icmp_type = Some(8);
                i += 1;
            }
            "echo-reply" => {
                icmp_type = Some(0);
                i += 1;
            }
            other => {
                let num = other.parse::<u8>().ok()?;
                if icmp_type.is_none() {
                    icmp_type = Some(num);
                } else if icmp_code.is_none() {
                    icmp_code = Some(num);
                } else {
                    return None;
                }
                i += 1;
            }
        }
    }

    let tcp_flags = (tcp_bits != 0).then(|| TcpFlags::require_all(tcp_bits));
    Some(AclTailOptions {
        tcp_flags,
        icmp_type,
        icmp_code,
        dscps,
        ttl,
        tracked,
        log,
    })
}

fn ipv4_routed_vrfs(model: &NeutralConfig) -> BTreeSet<String> {
    let mut vrfs = BTreeSet::new();
    for iface in model.interfaces.values() {
        if let Some(vrf) = iface.vrf()
            && !iface.ipv4_addresses().is_empty()
        {
            vrfs.insert(vrf.to_string());
        }
    }
    for route in &model.routing.static_routes {
        if route.vrf != DEFAULT_VRF && route.prefix.is_ipv4() {
            vrfs.insert(route.vrf.clone());
        }
    }
    vrfs
}

fn emit_vlans(tree: &mut Tree, vlans: &BTreeMap<u16, NeutralVlan>) -> Result<(), RenderError> {
    for vlan in vlans.values() {
        let parent = tree.add_child(tree.root, &format!("vlan {}", vlan.id), false, false)?;
        if let Some(name) = &vlan.name {
            tree.add_child(parent, &format!("name {name}"), false, false)?;
        }
        if !vlan.active {
            tree.add_child(parent, "state suspend", false, false)?;
        }
        if let Some(ext) = &vlan.extensions {
            for tg in &ext.trunk_groups {
                tree.add_child(parent, &format!("trunk group {tg}"), false, false)?;
            }
        }
    }
    Ok(())
}

fn emit_vrfs(tree: &mut Tree, vrfs: &BTreeMap<String, NeutralVrf>) -> Result<(), RenderError> {
    for vrf in vrfs.values() {
        let parent = tree.add_child(
            tree.root,
            &format!("vrf instance {}", vrf.name),
            false,
            false,
        )?;
        if let Some(desc) = &vrf.description {
            tree.add_child(parent, &format!("description {desc}"), false, false)?;
        }
        if let Some(rd) = &vrf.route_distinguisher {
            tree.add_child(parent, &format!("rd {rd}"), false, false)?;
        }
        for rt in &vrf.import_route_targets {
            tree.add_child(parent, &format!("route-target import {rt}"), false, false)?;
        }
        for rt in &vrf.export_route_targets {
            tree.add_child(parent, &format!("route-target export {rt}"), false, false)?;
        }
    }
    Ok(())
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
        for line in &acl.lines {
            let text = format_eos_ipv4_acl_line(line);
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
        for line in &acl.lines {
            let text = format_eos_ipv6_acl_line(line);
            tree.add_child(parent, &text, false, false)?;
        }
    }
    Ok(())
}

fn format_eos_ipv4_acl_line(line: &AclLine) -> String {
    let mut parts = Vec::new();
    if let Some(seq) = line.sequence {
        parts.push(seq.to_string());
    }
    parts.push(match line.action {
        AclAction::Permit => "permit".to_string(),
        AclAction::Deny => "deny".to_string(),
    });
    parts.push(line.service_object_group.as_ref().map_or_else(
        || match line.protocol {
            IpProtocol::Any => "ip".to_string(),
            other => other.to_string(),
        },
        |grp| format!("object-group {grp}"),
    ));
    parts.push(line.src_object_group.as_ref().map_or_else(
        || {
            line.src_prefix
                .map_or_else(|| "any".to_string(), |p| p.to_string())
        },
        |grp| format!("object-group {grp}"),
    ));
    if let Some(port_clause) = format_port_ranges(&line.src_ports) {
        parts.push(port_clause);
    }
    parts.push(line.dst_object_group.as_ref().map_or_else(
        || {
            line.dst_prefix
                .map_or_else(|| "any".to_string(), |p| p.to_string())
        },
        |grp| format!("object-group {grp}"),
    ));
    if let Some(port_clause) = format_port_ranges(&line.dst_ports) {
        parts.push(port_clause);
    }
    append_acl_tail_options(
        &mut parts,
        line.tcp_flags,
        line.icmp_type,
        line.icmp_code,
        &line.dscps,
        line.ttl,
        line.tracked,
        false,
        line.log,
    );
    parts.join(" ")
}

fn format_eos_ipv6_acl_line(line: &Ipv6AclLine) -> String {
    let mut parts = Vec::new();
    if let Some(seq) = line.sequence {
        parts.push(seq.to_string());
    }
    parts.push(match line.action {
        AclAction::Permit => "permit".to_string(),
        AclAction::Deny => "deny".to_string(),
    });
    parts.push(match line.protocol {
        IpProtocol::Any => "ipv6".to_string(),
        other => other.to_string(),
    });
    parts.push(
        line.src_prefix
            .map_or_else(|| "any".to_string(), |p| p.to_string()),
    );
    if let Some(port_clause) = format_port_ranges(&line.src_ports) {
        parts.push(port_clause);
    }
    parts.push(
        line.dst_prefix
            .map_or_else(|| "any".to_string(), |p| p.to_string()),
    );
    if let Some(port_clause) = format_port_ranges(&line.dst_ports) {
        parts.push(port_clause);
    }
    append_acl_tail_options(
        &mut parts,
        line.tcp_flags,
        line.icmp_type,
        line.icmp_code,
        &line.dscps,
        line.ttl,
        line.tracked,
        true,
        line.log,
    );
    parts.join(" ")
}

fn format_port_ranges(ranges: &[PortRange]) -> Option<String> {
    let first = ranges.first()?;
    if first.start() == first.end() {
        Some(format!("eq {}", first.start()))
    } else if first.start() == 0 {
        first.end().checked_add(1).map(|ub| format!("lt {ub}"))
    } else if first.end() == u16::MAX {
        first.start().checked_sub(1).map(|lb| format!("gt {lb}"))
    } else {
        Some(format!("range {} {}", first.start(), first.end()))
    }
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

fn append_tcp_flag_names(parts: &mut Vec<String>, flags: TcpFlags) {
    let bits = flags.value & flags.mask;
    for (mask, name) in [
        (TcpFlags::SYN, "syn"),
        (TcpFlags::ACK, "ack"),
        (TcpFlags::FIN, "fin"),
        (TcpFlags::RST, "rst"),
        (TcpFlags::PSH, "psh"),
        (TcpFlags::URG, "urg"),
    ] {
        if bits & mask != 0 {
            parts.push(name.to_string());
        }
    }
}

#[allow(clippy::too_many_arguments, clippy::fn_params_excessive_bools)]
fn append_acl_tail_options(
    parts: &mut Vec<String>,
    tcp_flags: Option<TcpFlags>,
    icmp_type: Option<u8>,
    icmp_code: Option<u8>,
    dscps: &[u8],
    ttl: Option<TtlMatch>,
    tracked: bool,
    is_v6: bool,
    log: bool,
) {
    if let Some(flags) = tcp_flags {
        append_tcp_flag_names(parts, flags);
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
}

fn emit_interfaces(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    for iface in model.interfaces.values() {
        let parent = tree.add_child(
            tree.root,
            &format!("interface {}", iface.name),
            false,
            false,
        )?;
        emit_interface_l2_and_general(tree, parent, iface)?;
        emit_interface_l3_and_acls(tree, parent, iface)?;
        for ospf in &model.routing.ospf_processes {
            if let Some(&area) = ospf.interface_areas.get(&iface.name) {
                tree.add_child(parent, &format!("ip ospf area {area}"), false, false)?;
            }
            if let Some(&cost) = ospf.interface_costs.get(&iface.name) {
                tree.add_child(parent, &format!("ip ospf cost {cost}"), false, false)?;
            }
        }
        crate::ospf_vrf_codecs::emit_ios_eos_interface_ospf_network_type(
            tree,
            parent,
            &iface.name,
            iface.vrf().unwrap_or(DEFAULT_VRF),
            model,
            false,
        )?;
        emit_interface_isis(tree, parent, iface)?;
        crate::ospf_vrf_codecs::emit_ios_eos_interface_bfd(tree, parent, iface, false)?;
        crate::eigrp_rip_codecs::emit_interface_eigrp_metrics(tree, parent, iface, false)?;
        crate::ipv6_routing_codecs::emit_ios_eos_interface_ospfv3(tree, parent, iface, false)?;
        if let Some(mlag) = model.mlag() {
            for (&id, member) in &mlag.member_lags {
                if member == &iface.name {
                    tree.add_child(parent, &format!("mlag {id}"), false, false)?;
                }
            }
        }
    }
    Ok(())
}

fn emit_interface_l2_and_general(
    tree: &mut Tree,
    parent: NodeId,
    iface: &NeutralInterface,
) -> Result<(), RenderError> {
    if let Some(desc) = &iface.description {
        tree.add_child(parent, &format!("description {desc}"), false, false)?;
    }
    if let Some(vrf) = iface.vrf() {
        tree.add_child(parent, &format!("vrf {vrf}"), false, false)?;
    }
    if let Some(mtu) = iface.mtu {
        tree.add_child(parent, &format!("mtu {mtu}"), false, false)?;
    }
    if let Some(mode) = iface.switchport_mode() {
        let cmd = match mode {
            SwitchportMode::Access => "switchport mode access",
            SwitchportMode::Trunk => "switchport mode trunk",
            SwitchportMode::Routed => "no switchport",
        };
        tree.add_child(parent, cmd, false, false)?;
    }
    if let Some(vid) = iface.access_vlan() {
        tree.add_child(
            parent,
            &format!("switchport access vlan {vid}"),
            false,
            false,
        )?;
    }
    if let Some(vid) = iface.native_vlan() {
        tree.add_child(
            parent,
            &format!("switchport trunk native vlan {vid}"),
            false,
            false,
        )?;
    }
    if let Some(allowed) = iface.allowed_vlans() {
        tree.add_child(
            parent,
            &format!(
                "switchport trunk allowed vlan {}",
                format_vlan_ranges(&allowed.to_btree_set())
            ),
            false,
            false,
        )?;
    }
    if let Some(bundle) = &iface.bundle_id
        && let Some(group_num) = extract_trailing_digits(bundle)
    {
        tree.add_child(
            parent,
            &format!("channel-group {group_num} mode active"),
            false,
            false,
        )?;
    }
    emit_vlan_rewrite_line(tree, parent, iface, false)?;
    emit_fhrp_lines(tree, parent, iface, true)?;
    emit_tunnel_lines(tree, parent, iface)?;
    emit_stp_interface_lines(tree, parent, iface)?;
    emit_eos_interface_services(tree, parent, iface)
}

fn emit_eos_interface_services(
    tree: &mut Tree,
    parent: NodeId,
    iface: &NeutralInterface,
) -> Result<(), RenderError> {
    let Some(svc) = iface.services() else {
        return Ok(());
    };
    for helper in &svc.dhcp_helpers {
        let line = match &helper.source_interface {
            Some(si) => format!("ip helper-address {} source-interface {si}", helper.address),
            None => format!("ip helper-address {}", helper.address),
        };
        tree.add_child(parent, &line, false, false)?;
    }
    match svc.sflow_enabled {
        Some(true) => {
            tree.add_child(parent, "sflow enable", false, false)?;
        }
        Some(false) => {
            tree.add_child(parent, "no sflow enable", false, false)?;
        }
        None => {}
    }
    if let Some(li) = &svc.pim_local_interface {
        tree.add_child(
            parent,
            &format!("pim ipv4 local-interface {li}"),
            false,
            false,
        )?;
    }
    if let Some(sp) = &svc.speed {
        tree.add_child(parent, &format!("speed {sp}"), false, false)?;
    }
    if let Some(mode) = &svc.lacp_fallback_mode {
        tree.add_child(
            parent,
            &format!("port-channel lacp fallback {mode}"),
            false,
            false,
        )?;
    }
    if let Some(secs) = svc.lacp_fallback_timeout {
        tree.add_child(
            parent,
            &format!("port-channel lacp fallback timeout {secs}"),
            false,
            false,
        )?;
    }
    for (kind, lvl) in &svc.storm_control {
        tree.add_child(
            parent,
            &format!("storm-control {kind} level {lvl}"),
            false,
            false,
        )?;
    }
    Ok(())
}

fn emit_interface_l3_and_acls(
    tree: &mut Tree,
    parent: NodeId,
    iface: &NeutralInterface,
) -> Result<(), RenderError> {
    for (idx, addr) in iface.ipv4_addresses().iter().enumerate() {
        let cmd = if idx == 0 {
            format!("ip address {addr}")
        } else {
            format!("ip address {addr} secondary")
        };
        tree.add_child(parent, &cmd, false, false)?;
    }
    for addr in iface.ipv6_addresses() {
        tree.add_child(parent, &format!("ipv6 address {addr}"), false, false)?;
    }
    if let Some(acl) = iface.ingress_ipv4_acl() {
        tree.add_child(parent, &format!("ip access-group {acl} in"), false, false)?;
    }
    if let Some(acl) = iface.egress_ipv4_acl() {
        tree.add_child(parent, &format!("ip access-group {acl} out"), false, false)?;
    }
    if let Some(acl) = iface.ingress_ipv6_acl() {
        tree.add_child(parent, &format!("ipv6 access-group {acl} in"), false, false)?;
    }
    if let Some(acl) = iface.egress_ipv6_acl() {
        tree.add_child(
            parent,
            &format!("ipv6 access-group {acl} out"),
            false,
            false,
        )?;
    }
    if let Some(pbr) = iface.pbr_policy() {
        tree.add_child(parent, &format!("ip policy route-map {pbr}"), false, false)?;
    }
    emit_ios_urpf_line(tree, parent, iface, false)?;
    match iface.snmp_trap_link_status() {
        Some(false) => {
            tree.add_child(parent, "no snmp trap link-status", false, false)?;
        }
        Some(true) => {
            tree.add_child(parent, "snmp trap link-status", false, false)?;
        }
        None => {}
    }
    if !iface.enabled {
        tree.add_child(parent, "shutdown", false, false)?;
    }
    Ok(())
}

fn emit_static_routes(tree: &mut Tree, routes: &[StaticRoute]) -> Result<(), RenderError> {
    for route in routes {
        let mut line = match route.prefix {
            IpPrefix::V4(_) => String::from("ip route "),
            IpPrefix::V6(_) => String::from("ipv6 route "),
        };
        if route.vrf != DEFAULT_VRF {
            let _ = write!(line, "vrf {} ", route.vrf);
        }
        let _ = write!(line, "{} ", route.prefix);
        match &route.next_hop {
            StaticRouteNextHop::Ip { address } => {
                let _ = write!(line, "{address}");
            }
            StaticRouteNextHop::Interface { interface } => {
                line.push_str(interface);
            }
            StaticRouteNextHop::InterfaceAndIp { interface, address } => {
                let _ = write!(line, "{interface} {address}");
            }
            StaticRouteNextHop::Discard => {
                line.push_str("Null0");
            }
            StaticRouteNextHop::NextVrf { vrf } => {
                return Err(RenderError::UnsupportedFeature {
                    platform: Platform::AristaEos,
                    feature: format!("next-vrf static route ({vrf})"),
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
        tree.add_child(tree.root, &line, false, false)?;
    }
    Ok(())
}

fn mask_to_prefix_len(mask: Ipv4Addr) -> Option<u8> {
    let bits = mask.to_bits();
    let ones = bits.leading_ones();
    let expected = if ones == 0 {
        0
    } else {
        u32::MAX.checked_shl(32 - ones).unwrap_or(0)
    };
    if bits == expected {
        u8::try_from(ones).ok()
    } else {
        None
    }
}

fn wildcard_to_prefix_len(wildcard: Ipv4Addr) -> Option<u8> {
    mask_to_prefix_len(Ipv4Addr::from_bits(!wildcard.to_bits()))
}

fn parse_vlan_list(raw: &str) -> Option<BTreeSet<u16>> {
    let mut vlans = BTreeSet::new();
    for part in raw.split(',') {
        let token = part.trim();
        if token.is_empty() {
            return None;
        }
        if let Some((start_str, end_str)) = token.split_once('-') {
            let start = start_str.trim().parse::<u16>().ok()?;
            let end = end_str.trim().parse::<u16>().ok()?;
            if start == 0 || end > 4094 || start > end {
                return None;
            }
            for vid in start..=end {
                vlans.insert(vid);
            }
        } else {
            let vid = token.parse::<u16>().ok()?;
            if vid == 0 || vid > 4094 {
                return None;
            }
            vlans.insert(vid);
        }
    }
    Some(vlans)
}

fn format_vlan_ranges(vlans: &BTreeSet<u16>) -> String {
    let mut parts = Vec::new();
    let mut iter = vlans.iter().copied();
    let Some(mut start) = iter.next() else {
        return String::new();
    };
    let mut end = start;
    for vid in iter {
        if vid != end + 1 {
            parts.push(if start == end {
                start.to_string()
            } else {
                format!("{start}-{end}")
            });
            start = vid;
        }
        end = vid;
    }
    parts.push(if start == end {
        start.to_string()
    } else {
        format!("{start}-{end}")
    });
    parts.join(",")
}

fn extract_trailing_digits(s: &str) -> Option<&str> {
    let idx = s.rfind(|c: char| !c.is_ascii_digit()).map_or(0, |i| i + 1);
    let digits = &s[idx..];
    (!digits.is_empty()).then_some(digits)
}

// ---------------------------------------------------------------------------
// EOS Routing canonicalization, lowering, and emission (OSPF, BGP, Policies)
// ---------------------------------------------------------------------------

fn canonicalize_ospf_children_in_place(tree: &mut Tree, parent_id: NodeId) {
    let children: Vec<NodeId> = tree.arena[parent_id].children.iter().collect();
    for child_id in children {
        let text = tree.arena[child_id].text.trim();
        let canonical: Cow<'_, str> = if let Some(rest) = text.strip_prefix("passive-interface ") {
            let trimmed = rest.trim();
            if trimmed == "default" {
                Cow::Borrowed(text)
            } else {
                let canon_if = canonicalize_eos_interface_name_cow(trimmed);
                if matches!(canon_if, Cow::Borrowed(_)) && trimmed.len() == rest.len() {
                    Cow::Borrowed(text)
                } else {
                    Cow::Owned(format!("passive-interface {canon_if}"))
                }
            }
        } else if let Some(rest) = text.strip_prefix("no passive-interface ") {
            let trimmed = rest.trim();
            let canon_if = canonicalize_eos_interface_name_cow(trimmed);
            if matches!(canon_if, Cow::Borrowed(_)) && trimmed.len() == rest.len() {
                Cow::Borrowed(text)
            } else {
                Cow::Owned(format!("no passive-interface {canon_if}"))
            }
        } else if let Some(rest) = text.strip_prefix("network ") {
            canonicalize_eos_ospf_network(rest).map_or(Cow::Borrowed(text), Cow::Owned)
        } else {
            Cow::Borrowed(text)
        };
        if tree.arena[child_id].text.as_ref() != canonical.as_ref() {
            let owned = canonical.into_owned();
            tree.set_text(child_id, &owned);
        }
    }
}

fn canonicalize_eos_ospf_network(rest: &str) -> Option<String> {
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    match tokens.as_slice() {
        [cidr, "area", area_s] => {
            let prefix = cidr.parse::<Ipv4Prefix>().ok()?.canonical();
            let area = parse_ospf_area(area_s)?;
            Some(format!("network {prefix} area {area}"))
        }
        [ip_s, wc_s, "area", area_s] => {
            let ip = ip_s.parse::<Ipv4Addr>().ok()?;
            let wc = wc_s.parse::<Ipv4Addr>().ok()?;
            let len = wildcard_to_prefix_len(wc)?;
            let prefix = Ipv4Prefix::new(ip, len).ok()?.canonical();
            let area = parse_ospf_area(area_s)?;
            Some(format!("network {prefix} area {area}"))
        }
        _ => None,
    }
}

fn canonicalize_bgp_children_in_place(tree: &mut Tree, parent_id: NodeId) {
    let children: Vec<NodeId> = tree.arena[parent_id].children.iter().collect();
    for child_id in children {
        let text = tree.arena[child_id].text.trim();
        let canonical = canonicalize_eos_bgp_line(text);
        if let Some(canon) = canonical {
            if tree.arena[child_id].text.as_ref() != canon {
                tree.set_text(child_id, &canon);
            }
        } else if tree.arena[child_id].text.as_ref() != text {
            let owned = text.to_string();
            tree.set_text(child_id, &owned);
        }
        if tree.arena[child_id].is_branch() {
            canonicalize_bgp_children_in_place(tree, child_id);
        }
    }
}

fn canonicalize_eos_bgp_line(text: &str) -> Option<String> {
    let tokens: Vec<&str> = text.split_whitespace().collect();
    match tokens.as_slice() {
        ["neighbor", peer_s, "update-source", iface] => Some(format!(
            "neighbor {peer_s} update-source {}",
            canonicalize_eos_interface_name(iface)
        )),
        ["neighbor", peer_s, "update-source", kind, num] => Some(format!(
            "neighbor {peer_s} update-source {}",
            canonicalize_eos_interface_name(&format!("{kind}{num}"))
        )),
        ["neighbor", peer_s, "ebgp-multihop"] if peer_s.parse::<IpAddr>().is_ok() => {
            Some(format!("neighbor {peer_s} ebgp-multihop 255"))
        }
        ["neighbor", peer_s, "password", "0", pw] if peer_s.parse::<IpAddr>().is_ok() => {
            Some(format!("neighbor {peer_s} password {pw}"))
        }
        ["network", ip_s, "mask", mask_s] => {
            let ip = ip_s.parse::<Ipv4Addr>().ok()?;
            let mask = mask_s.parse::<Ipv4Addr>().ok()?;
            let len = mask_to_prefix_len(mask)?;
            let prefix = Ipv4Prefix::new(ip, len).ok()?.canonical();
            Some(format!("network {prefix}"))
        }
        _ => None,
    }
}

fn attach_eos_iface_ospf(
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
    costs: Vec<(String, u32, NodeId)>,
    areas: Vec<(String, u32, NodeId)>,
) {
    for (iface_name, area, node_id) in areas {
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

fn lower_prefix_list_node(
    tree: &Tree,
    node_id: NodeId,
    text: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let Some(rest) = text
        .strip_prefix("ip prefix-list ")
        .or_else(|| text.strip_prefix("ipv6 prefix-list "))
    else {
        return;
    };
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    if tokens.len() == 1 {
        let name = tokens[0];
        let children: Vec<NodeId> = tree.arena[node_id].children.iter().collect();
        let mut any = false;
        let mut all_consumed = true;
        for cid in children {
            if let Some(child) = tree.get(cid)
                && child.is_leaf()
                && parse_eos_prefix_list_entry(name, child.text.trim(), model)
            {
                consumed.mark(cid);
                any = true;
            } else {
                all_consumed = false;
            }
        }
        if any {
            consumed.record_definition(StructureId::new(StructureKind::PrefixList, name), node_id);
        }
        if any && all_consumed {
            consumed.mark(node_id);
        }
        return;
    }

    if let Some((name, tail)) = rest.split_once(char::is_whitespace)
        && parse_eos_prefix_list_entry(name, tail.trim(), model)
    {
        consumed.mark(node_id);
        consumed.record_definition(StructureId::new(StructureKind::PrefixList, name), node_id);
    }
}

fn parse_eos_prefix_list_entry(name: &str, entry_text: &str, model: &mut NeutralConfig) -> bool {
    let tokens: Vec<&str> = entry_text.split_whitespace().collect();
    if tokens.len() < 2 {
        return false;
    }
    let mut idx = 0;
    let sequence = if tokens.get(idx) == Some(&"seq") {
        let Some(seq_s) = tokens.get(idx + 1) else {
            return false;
        };
        let Ok(seq) = seq_s.parse::<u32>() else {
            return false;
        };
        idx += 2;
        Some(seq)
    } else if let Some(Ok(seq)) = tokens.get(idx).map(|s| s.parse::<u32>()) {
        idx += 1;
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
            Some("eq") => {
                let Some(val) = tokens.get(idx + 1).and_then(|s| s.parse::<u8>().ok()) else {
                    return false;
                };
                min_prefix_len = Some(val);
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

fn lower_eos_extcommunity_list_line(text: &str, model: &mut NeutralConfig) -> Option<String> {
    let rest = text.strip_prefix("ip extcommunity-list ")?;
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    let (expanded, name, idx) = match tokens.as_slice() {
        ["standard", name, ..] => (false, *name, 2),
        ["regexp" | "expanded", name, ..] => (true, *name, 2),
        [name, "permit" | "deny", ..] => (false, *name, 1),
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

fn lower_community_list_line(text: &str, model: &mut NeutralConfig) -> bool {
    let Some(rest) = text.strip_prefix("ip community-list ") else {
        return false;
    };
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    let (expanded, name, idx) = match tokens.as_slice() {
        ["standard", name, ..] => (false, *name, 2),
        ["regexp" | "expanded", name, ..] => (true, *name, 2),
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

fn lower_route_map_stanza(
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
        if !child.is_leaf() {
            continue;
        }
        let child_text = child.text.trim();
        if lower_eos_route_map_child(
            child_text,
            name,
            &mut stmt,
            model.structure_references_mut(),
        ) {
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

#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
fn lower_eos_route_map_child(
    child: &str,
    rm_name: &str,
    stmt: &mut RoutePolicyStatement,
    refs: &mut Vec<StructureRef>,
) -> bool {
    if crate::eigrp_rip_codecs::lower_route_map_metric_and_source_protocol(child, stmt) {
        return true;
    }
    if let Some(pl) = child.strip_prefix("match ip address prefix-list ") {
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
    } else if let Some(lp_s) = child.strip_prefix("set local-preference ")
        && let Ok(lp) = lp_s.trim().parse::<u32>()
    {
        stmt.set_local_preference = Some(lp);
        return true;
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
    } else if let Some(rest) = child.strip_prefix("set as-path match all replacement ")
        && let Ok(asn) = rest.trim().parse::<u32>()
    {
        stmt.set_as_path_replace_all = Some(asn);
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
    } else if let Some(rest) = child.strip_prefix("set community community-list ") {
        let tokens: Vec<&str> = rest.split_whitespace().collect();
        if let [cl_name, "delete"] = tokens.as_slice() {
            stmt.delete_communities.push((*cl_name).to_string());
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
    } else if let Some(callee) = child.strip_prefix("sub-route-map ") {
        let callee = callee.trim();
        if !callee.is_empty() && !callee.contains(char::is_whitespace) {
            stmt.call_policy = Some(callee.to_string());
            refs.push(StructureRef {
                target: StructureId::new(StructureKind::RoutePolicy, callee),
                context: format!("route-map {rm_name} sub-route-map"),
                line_text: Some(child.to_string()),
            });
            return true;
        }
    }
    false
}

fn lower_ospf_stanza(
    tree: &Tree,
    node_id: NodeId,
    text: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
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

    consumed.mark(node_id);
    let mut proc = OspfProcess::new(proc_id);
    proc.vrf = vrf;

    for cid in tree.arena[node_id].children.iter() {
        let Some(child) = tree.get(cid) else {
            continue;
        };
        if !child.is_leaf() {
            continue;
        }
        if crate::ospf_vrf_codecs::lower_ios_eos_ospf_advanced_child(
            child.text.trim(),
            &mut proc,
            model,
        ) || lower_eos_ospf_child(child.text.trim(), &mut proc)
        {
            consumed.mark(cid);
        }
    }

    model.routing.ospf_processes.push(proc);
}

fn lower_eos_ospf_child(child: &str, proc: &mut OspfProcess) -> bool {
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
        let name = canonicalize_eos_interface_name(iface.trim());
        if !name.is_empty() {
            proc.passive_interfaces.insert(name);
            return true;
        }
    }
    if let Some(iface) = child.strip_prefix("no passive-interface ") {
        let name = canonicalize_eos_interface_name(iface.trim());
        if !name.is_empty() {
            proc.active_interfaces.insert(name);
            return true;
        }
    }
    if let Some(rest) = child.strip_prefix("network ") {
        let tokens: Vec<&str> = rest.split_whitespace().collect();
        let parsed = match tokens.as_slice() {
            [cidr, "area", area_s] => cidr.parse::<Ipv4Prefix>().ok().zip(parse_ospf_area(area_s)),
            [ip_s, wc_s, "area", area_s] => {
                if let (Ok(ip), Ok(wc), Some(area)) = (
                    ip_s.parse::<Ipv4Addr>(),
                    wc_s.parse::<Ipv4Addr>(),
                    parse_ospf_area(area_s),
                ) && let Some(len) = wildcard_to_prefix_len(wc)
                    && let Ok(p) = Ipv4Prefix::new(ip, len)
                {
                    Some((p, area))
                } else {
                    None
                }
            }
            _ => None,
        };
        if let Some((prefix, area)) = parsed {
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
    if child == "redistribute connected" {
        proc.redistribute_connected = true;
        return true;
    }
    if child == "redistribute static" {
        proc.redistribute_static = true;
        return true;
    }
    false
}

#[allow(clippy::too_many_lines)]
fn lower_bgp_stanza(
    tree: &Tree,
    node_id: NodeId,
    text: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let Some(as_s) = text.strip_prefix("router bgp ").map(str::trim) else {
        return;
    };
    let Ok(local_as) = as_s.parse::<u32>() else {
        return;
    };

    consumed.mark(node_id);
    let mut default_proc = BgpProcess::new(local_as);
    // LV#152, LV#7, LV#6, LV#141: Arista EOS assigns weight 0 to locally originated BGP routes
    // and Incomplete origin (`?`) to `aggregate-address` routes by default.
    default_proc.default_local_weight = Some(0);
    default_proc.default_aggregate_origin = Some(BgpOrigin::Incomplete);
    default_proc.undefined_route_map_permits = true;
    default_proc.aggregate_from_main_rib = true;
    let mut vrf_procs: BTreeMap<String, BgpProcess> = BTreeMap::new();

    for cid in tree.arena[node_id].children.iter() {
        let Some(child) = tree.get(cid) else {
            continue;
        };
        let child_text = child.text.trim();
        if matches!(
            child_text,
            "address-family ipv6" | "address-family ipv6 unicast"
        ) {
            crate::ipv6_routing_codecs::lower_ios_eos_bgp_ipv6_af(
                tree,
                cid,
                &mut default_proc,
                model.structure_references_mut(),
                consumed,
                false,
            );
            continue;
        }
        if matches!(
            child_text,
            "address-family ipv4" | "address-family ipv4 unicast"
        ) {
            let mut all_consumed = true;
            for af_cid in tree.arena[cid].children.iter() {
                if let Some(af_child) = tree.get(af_cid)
                    && af_child.is_leaf()
                    && lower_eos_bgp_child(
                        af_child.text.trim(),
                        &mut default_proc,
                        model.structure_references_mut(),
                    )
                {
                    consumed.mark(af_cid);
                } else {
                    all_consumed = false;
                }
            }
            if all_consumed {
                consumed.mark(cid);
            }
            continue;
        }
        if let Some(vlan_s) = child_text.strip_prefix("vlan ").map(str::trim)
            && let Ok(vlan_id) = vlan_s.parse::<u16>()
            && (1..=4094).contains(&vlan_id)
        {
            lower_eos_bgp_evpn_vlan(tree, cid, local_as, vlan_id, model, consumed);
            continue;
        }
        if let Some(vrf_name) = child_text.strip_prefix("vrf ").map(str::trim)
            && !vrf_name.is_empty()
        {
            lower_eos_bgp_vrf_stanza(
                tree,
                cid,
                local_as,
                vrf_name,
                child_text,
                &mut vrf_procs,
                model,
                consumed,
            );
            continue;
        }
        if child.is_leaf()
            && lower_eos_bgp_child(
                child_text,
                &mut default_proc,
                model.structure_references_mut(),
            )
        {
            consumed.mark(cid);
        }
    }

    default_proc.resolve_peer_group_inheritance();
    resolve_eos_vrf_bgp_peer_groups(&default_proc, &mut vrf_procs);

    model.routing.bgp_processes.push(default_proc);
    model.routing.bgp_processes.extend(vrf_procs.into_values());
}

#[allow(clippy::too_many_arguments)]
fn lower_eos_bgp_vrf_stanza(
    tree: &Tree,
    cid: NodeId,
    local_as: u32,
    vrf_name: &str,
    child_text: &str,
    vrf_procs: &mut BTreeMap<String, BgpProcess>,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    model.structure_references_mut().push(StructureRef {
        target: StructureId::new(StructureKind::Vrf, vrf_name),
        context: format!("router bgp {local_as} vrf"),
        line_text: Some(child_text.to_string()),
    });
    let vrf_proc = vrf_procs.entry(vrf_name.to_string()).or_insert_with(|| {
        let mut p = BgpProcess::new(local_as);
        p.vrf = vrf_name.to_string();
        p.default_local_weight = Some(0);
        p.default_aggregate_origin = Some(BgpOrigin::Incomplete);
        p.undefined_route_map_permits = true;
        p.aggregate_from_main_rib = true;
        p
    });
    consumed.mark(cid);
    for vrf_cid in tree.arena[cid].children.iter() {
        let Some(vc) = tree.get(vrf_cid) else {
            continue;
        };
        let vc_text = vc.text.trim();
        if matches!(
            vc_text,
            "address-family ipv4" | "address-family ipv4 unicast"
        ) {
            lower_eos_bgp_ipv4_af_children(tree, vrf_cid, vrf_proc, model, consumed);
        } else if matches!(
            vc_text,
            "address-family ipv6" | "address-family ipv6 unicast"
        ) {
            crate::ipv6_routing_codecs::lower_ios_eos_bgp_ipv6_af(
                tree,
                vrf_cid,
                vrf_proc,
                model.structure_references_mut(),
                consumed,
                false,
            );
        } else if vc.is_leaf()
            && let Some(rd) = vc_text.strip_prefix("rd ").map(str::trim)
            && !rd.is_empty()
        {
            model
                .vrfs
                .entry(vrf_name.to_string())
                .or_insert_with(|| NeutralVrf {
                    name: vrf_name.to_string(),
                    ..NeutralVrf::default()
                })
                .route_distinguisher = Some(rd.to_string());
            consumed.mark(vrf_cid);
        } else if vc.is_leaf()
            && lower_eos_bgp_child(vc_text, vrf_proc, model.structure_references_mut())
        {
            consumed.mark(vrf_cid);
        }
    }
    crate::ospf_vrf_codecs::lower_eos_bgp_vrf_route_targets(tree, cid, vrf_name, model, consumed);
}

fn lower_eos_bgp_ipv4_af_children(
    tree: &Tree,
    af_node: NodeId,
    proc: &mut BgpProcess,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let mut all_af_consumed = true;
    for af_cid in tree.arena[af_node].children.iter() {
        if let Some(af_child) = tree.get(af_cid)
            && af_child.is_leaf()
            && lower_eos_bgp_child(af_child.text.trim(), proc, model.structure_references_mut())
        {
            consumed.mark(af_cid);
        } else {
            all_af_consumed = false;
        }
    }
    if all_af_consumed {
        consumed.mark(af_node);
    }
}

fn resolve_eos_vrf_bgp_peer_groups(
    default_proc: &BgpProcess,
    vrf_procs: &mut BTreeMap<String, BgpProcess>,
) {
    for vrf_proc in vrf_procs.values_mut() {
        for nbr in vrf_proc.neighbors.values_mut() {
            if let Some(pg_name) = nbr.peer_group.as_deref()
                && !vrf_proc.peer_groups.contains_key(pg_name)
                && let Some(global_pg) = default_proc.peer_groups.get(pg_name)
            {
                nbr.apply_peer_group(global_pg);
            }
        }
        vrf_proc.resolve_peer_group_inheritance();
    }
}

fn lower_eos_bgp_evpn_vlan(
    tree: &Tree,
    vlan_node_id: NodeId,
    local_as: u32,
    vlan_id: u16,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    model.structure_references_mut().push(StructureRef {
        target: StructureId::new(StructureKind::Vlan, vlan_id.to_string()),
        context: format!("router bgp {local_as} vlan"),
        line_text: Some(format!("vlan {vlan_id}")),
    });

    let existing_vni_key = model
        .vxlan_vnis()
        .into_iter()
        .flatten()
        .find(|(_, v)| !v.is_l3 && v.vlan == Some(vlan_id))
        .map(|(&k, _)| k);
    let vni_key = existing_vni_key.unwrap_or_else(|| u32::from(vlan_id));
    let vni_cfg = model
        .overlays_mut()
        .vxlan_vnis
        .entry(vni_key)
        .or_insert_with(|| hier_config_ir::VxlanVniConfig::l2(vni_key, vlan_id));

    let mut all_consumed = true;
    for cid in tree.arena[vlan_node_id].children.iter() {
        let Some(child) = tree.get(cid) else {
            continue;
        };
        if !child.is_leaf() {
            all_consumed = false;
            continue;
        }
        let text = child.text.trim();
        if let Some(rd) = text.strip_prefix("rd ").map(str::trim)
            && !rd.is_empty()
        {
            vni_cfg.route_distinguisher = Some(rd.to_string());
            consumed.mark(cid);
        } else if let Some(rt) = text.strip_prefix("route-target both ").map(str::trim)
            && !rt.is_empty()
        {
            vni_cfg.import_rts.insert(rt.to_string());
            vni_cfg.export_rts.insert(rt.to_string());
            consumed.mark(cid);
        } else if let Some(rt) = text.strip_prefix("route-target import ").map(str::trim)
            && !rt.is_empty()
        {
            vni_cfg.import_rts.insert(rt.to_string());
            consumed.mark(cid);
        } else if let Some(rt) = text.strip_prefix("route-target export ").map(str::trim)
            && !rt.is_empty()
        {
            vni_cfg.export_rts.insert(rt.to_string());
            consumed.mark(cid);
        } else if text == "redistribute learned" {
            consumed.mark(cid);
        } else {
            all_consumed = false;
        }
    }
    if all_consumed {
        consumed.mark(vlan_node_id);
    }
}

#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
fn lower_eos_bgp_child(child: &str, proc: &mut BgpProcess, refs: &mut Vec<StructureRef>) -> bool {
    if let Some(rid_s) = child
        .strip_prefix("router-id ")
        .or_else(|| child.strip_prefix("bgp router-id "))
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
        let mut all_valid = true;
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
                all_valid = false;
                break;
            }
        }
        if all_valid && !asns.is_empty() {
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
            [prefix_s, "peer-group", pg_name, tail @ ..]
            | [prefix_s, "peer", "group", pg_name, tail @ ..] => {
                if let Ok(listen_range) = prefix_s.parse::<IpPrefix>() {
                    if let ["remote-as", asn_s, ..] = tail
                        && let Ok(asn) = asn_s.parse::<u32>()
                    {
                        proc.peer_groups
                            .entry((*pg_name).to_string())
                            .or_insert_with(|| BgpPeerGroup::new(*pg_name))
                            .remote_as = Some(asn);
                    }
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
    if let Some(rest) = child.strip_prefix("maximum-paths ") {
        let tokens: Vec<&str> = rest.split_whitespace().collect();
        match tokens.as_slice() {
            ["ibgp", n_s, ..] => {
                if let Ok(n) = n_s.parse::<u32>() {
                    proc.maximum_paths_ibgp = Some(n);
                    return true;
                }
            }
            ["eibgp", n_s, ..] => {
                if let Ok(n) = n_s.parse::<u32>() {
                    proc.maximum_paths_eibgp = Some(n);
                    return true;
                }
            }
            _ => {
                if let Some(Ok(n)) = tokens.first().map(|s| s.parse::<u32>()) {
                    proc.maximum_paths = Some(n);
                    return true;
                }
            }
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
            [cidr, tail @ ..] if tail.contains(&"advertise-only") => {
                if let Ok(prefix) = cidr.parse::<IpPrefix>() {
                    let canon = prefix.canonical();
                    let summary_only = tail.contains(&"summary-only");
                    if let Some(existing) = proc.aggregates.iter_mut().find(|a| a.prefix == canon) {
                        existing.summary_only |= summary_only;
                    } else {
                        proc.aggregates.push(BgpAggregate {
                            prefix: canon,
                            summary_only,
                            aggregator: None,
                            attribute_policy: None,
                        });
                    }
                    proc.advertise_only_aggregates.insert(canon);
                    return tail
                        .iter()
                        .all(|t| matches!(*t, "advertise-only" | "summary-only"));
                }
            }
            _ => {}
        }
    }
    if let Some(rest) = child.strip_prefix("neighbor ") {
        return lower_eos_bgp_neighbor(rest, child, proc, refs);
    }
    if let Some(rest) = child.strip_prefix("network ") {
        let tokens: Vec<&str> = rest.split_whitespace().collect();
        match tokens.as_slice() {
            [cidr] | [cidr, "route-map", _] => {
                if let Ok(prefix) = cidr.parse::<IpPrefix>() {
                    let canon = prefix.canonical();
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
            _ => {}
        }
    }
    if let Some(rest) = child.strip_prefix("redistribute ") {
        let tokens: Vec<&str> = rest.split_whitespace().collect();
        match tokens.as_slice() {
            ["connected"] => {
                proc.redistribute_connected = true;
                return true;
            }
            ["connected", "route-map", rm] => {
                proc.redistribute_connected = true;
                proc.redistribute_connected_policy = Some((*rm).to_string());
                refs.push(StructureRef {
                    target: StructureId::new(StructureKind::RoutePolicy, *rm),
                    context: format!("router bgp {} redistribute connected", proc.local_as),
                    line_text: Some(child.to_string()),
                });
                return true;
            }
            ["static"] => {
                proc.redistribute_static = true;
                return true;
            }
            ["static", "route-map", rm] => {
                proc.redistribute_static = true;
                proc.redistribute_static_policy = Some((*rm).to_string());
                refs.push(StructureRef {
                    target: StructureId::new(StructureKind::RoutePolicy, *rm),
                    context: format!("router bgp {} redistribute static", proc.local_as),
                    line_text: Some(child.to_string()),
                });
                return true;
            }
            ["ospf"] => {
                proc.redistribute_ospf = true;
                return true;
            }
            ["ospf", "route-map", rm] => {
                proc.redistribute_ospf = true;
                proc.redistribute_ospf_policy = Some((*rm).to_string());
                refs.push(StructureRef {
                    target: StructureId::new(StructureKind::RoutePolicy, *rm),
                    context: format!("router bgp {} redistribute ospf", proc.local_as),
                    line_text: Some(child.to_string()),
                });
                return true;
            }
            ["rip"] => {
                proc.redistribute_rip = true;
                return true;
            }
            ["rip", "route-map", rm] => {
                proc.redistribute_rip = true;
                proc.redistribute_rip_policy = Some((*rm).to_string());
                refs.push(StructureRef {
                    target: StructureId::new(StructureKind::RoutePolicy, *rm),
                    context: format!("router bgp {} redistribute rip", proc.local_as),
                    line_text: Some(child.to_string()),
                });
                return true;
            }
            _ => {}
        }
    }
    false
}

fn lower_eos_bgp_neighbor(
    rest: &str,
    full_line: &str,
    proc: &mut BgpProcess,
    refs: &mut Vec<StructureRef>,
) -> bool {
    if let Some(if_rest) = rest.strip_prefix("interface ") {
        let toks: Vec<&str> = if_rest.split_whitespace().collect();
        if let Some(&raw_if) = toks.first() {
            let cname = canonicalize_eos_interface_name(raw_if);
            let entry = proc
                .interface_neighbors
                .entry(cname.clone())
                .or_insert_with(|| hier_config_ir::BgpInterfaceNeighbor {
                    interface: cname,
                    peer_group: None,
                    remote_as: None,
                    remote_as_external: false,
                    extended_nexthop: true,
                });
            for w in toks[1..].windows(2) {
                match w[0] {
                    "peer-group" => {
                        entry.peer_group = Some(w[1].to_string());
                        proc.peer_groups
                            .entry(w[1].to_string())
                            .or_insert_with(|| BgpPeerGroup::new(w[1]));
                    }
                    "remote-as" => {
                        if w[1].eq_ignore_ascii_case("external") {
                            entry.remote_as_external = true;
                        } else if let Ok(asn) = w[1].parse::<u32>() {
                            entry.remote_as = Some(asn);
                        }
                    }
                    _ => {}
                }
            }
            return false;
        }
    }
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
        return apply_eos_bgp_neighbor_tokens(peer_ip, &tokens, full_line, proc, refs);
    }

    if let Some(desc) = tail.strip_prefix("description ") {
        proc.peer_groups
            .entry(peer_s.to_string())
            .or_insert_with(|| BgpPeerGroup::new(peer_s))
            .description = Some(desc.trim().to_string());
        return true;
    }
    let tokens: Vec<&str> = tail.split_whitespace().collect();
    apply_eos_bgp_peer_group_tokens(peer_s, &tokens, full_line, proc, refs)
}

#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
fn apply_eos_bgp_peer_group_tokens(
    pg_name: &str,
    tokens: &[&str],
    full_line: &str,
    proc: &mut BgpProcess,
    refs: &mut Vec<StructureRef>,
) -> bool {
    let local_as = proc.local_as;
    if tokens == ["peer", "group"] || tokens == ["peer-group"] {
        proc.peer_groups
            .entry(pg_name.to_string())
            .or_insert_with(|| BgpPeerGroup::new(pg_name));
        return true;
    }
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
            pg.update_source = Some(canonicalize_eos_interface_name(iface));
            true
        }
        ["update-source", kind, num] => {
            pg.update_source = Some(canonicalize_eos_interface_name(&format!("{kind}{num}")));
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
        ["next-hop-self"] | ["next-hop-self", "all"] => {
            pg.next_hop_self = true;
            true
        }
        ["route-reflector-client"] => {
            pg.route_reflector_client = true;
            true
        }
        ["send-community", rest @ ..]
            if rest
                .iter()
                .all(|t| matches!(*t, "standard" | "extended" | "large" | "both")) =>
        {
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
        ["remove-private-as" | "remove-private-AS"] => {
            pg.remove_private_as = true;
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
        ["import-localpref", lp_s] => {
            if let Ok(lp) = lp_s.parse::<u32>() {
                if pg.import_policy.is_none() {
                    pg.import_policy = Some(format!("{EOS_IMPORT_LOCALPREF_PREFIX}{lp}"));
                }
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
        ["capability", "extended-nexthop"] | ["extended-nexthop" | "next-hop-v6"] => {
            pg.extended_nexthop = true;
            true
        }
        ["activate"] => true,
        _ => false,
    }
}

#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
fn apply_eos_bgp_neighbor_tokens(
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
        ["peer", "group", pg_name] | ["peer-group", pg_name] => {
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
            nbr.update_source = Some(canonicalize_eos_interface_name(iface));
            true
        }
        ["update-source", kind, num] => {
            nbr.update_source = Some(canonicalize_eos_interface_name(&format!("{kind}{num}")));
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
        ["import-localpref", lp_s] => {
            if let Ok(lp) = lp_s.parse::<u32>() {
                let synth = format!("{EOS_IMPORT_LOCALPREF_PREFIX}{lp}");
                if nbr.import_policy.is_none() {
                    nbr.import_policy = Some(synth);
                } else if !nbr.import_policy_chain.contains(&synth) {
                    nbr.import_policy_chain.push(synth);
                }
                true
            } else {
                false
            }
        }
        ["next-hop-self"] | ["next-hop-self", "all"] => {
            nbr.next_hop_self = true;
            true
        }
        ["route-reflector-client"] => {
            nbr.route_reflector_client = true;
            true
        }
        ["send-community", rest @ ..]
            if rest
                .iter()
                .all(|t| matches!(*t, "standard" | "extended" | "large" | "both")) =>
        {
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
        ["remove-private-as" | "remove-private-AS"] => {
            nbr.remove_private_as = true;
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
        ["capability", "extended-nexthop"] | ["extended-nexthop" | "next-hop-v6"] => {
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

fn emit_prefix_lists(
    tree: &mut Tree,
    prefix_lists: &BTreeMap<String, PrefixList>,
) -> Result<(), RenderError> {
    for pl in prefix_lists.values() {
        for entry in &pl.entries {
            let family = match entry.prefix {
                IpPrefix::V4(_) => "ip",
                IpPrefix::V6(_) => "ipv6",
            };
            let mut line = format!("{family} prefix-list {}", pl.name);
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

fn emit_community_lists(
    tree: &mut Tree,
    community_lists: &BTreeMap<String, CommunityList>,
) -> Result<(), RenderError> {
    for cl in community_lists.values() {
        let is_ext = is_cisco_extcommunity_list(cl);
        for entry in &cl.entries {
            let act = match entry.action {
                AclAction::Permit => "permit",
                AclAction::Deny => "deny",
            };
            let line = if is_ext {
                if cl.expanded {
                    let body = entry
                        .communities
                        .iter()
                        .map(|c| c.strip_prefix("extcomm:").unwrap_or(c.as_str()))
                        .collect::<Vec<_>>()
                        .join(" ");
                    format!("ip extcommunity-list regexp {} {act} {body}", cl.name)
                } else {
                    let refs: Vec<&str> = entry.communities.iter().map(String::as_str).collect();
                    format!(
                        "ip extcommunity-list {} {act} {}",
                        cl.name,
                        format_cisco_extcomm_literals(&refs)
                    )
                }
            } else if cl.expanded {
                format!(
                    "ip community-list regexp {} {act} {}",
                    cl.name,
                    entry.communities.join(" ")
                )
            } else {
                format!(
                    "ip community-list {} {act} {}",
                    cl.name,
                    entry.communities.join(" ")
                )
            };
            tree.add_child(tree.root, &line, false, false)?;
        }
    }
    Ok(())
}

fn emit_as_path_lists(
    tree: &mut Tree,
    as_path_lists: &BTreeMap<String, AsPathAccessList>,
) -> Result<(), RenderError> {
    for ap in as_path_lists.values() {
        for entry in &ap.entries {
            let act = match entry.action {
                AclAction::Permit => "permit",
                AclAction::Deny => "deny",
            };
            let line = format!("ip as-path access-list {} {act} {}", ap.name, entry.regex);
            tree.add_child(tree.root, &line, false, false)?;
        }
    }
    Ok(())
}

#[allow(clippy::cognitive_complexity)]
#[allow(clippy::too_many_lines)]
fn emit_route_policies(
    tree: &mut Tree,
    policies: &BTreeMap<String, RoutePolicy>,
    community_lists: &BTreeMap<String, CommunityList>,
) -> Result<(), RenderError> {
    for policy in policies.values() {
        if policy.name.starts_with(EOS_IMPORT_LOCALPREF_PREFIX) {
            continue;
        }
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
            for ap in &stmt.match_as_path_lists {
                tree.add_child(rm_id, &format!("match as-path {ap}"), false, false)?;
            }
            crate::eigrp_rip_codecs::emit_route_map_metric_and_source_protocol(
                tree, rm_id, stmt, false,
            )?;
            if let Some(w) = stmt.set_weight {
                tree.add_child(rm_id, &format!("set weight {w}"), false, false)?;
            }
            if let Some(lp) = stmt.set_local_preference {
                tree.add_child(rm_id, &format!("set local-preference {lp}"), false, false)?;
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
            if let Some(nh) = stmt.set_next_hop {
                tree.add_child(rm_id, &format!("set ip next-hop {nh}"), false, false)?;
            }
            if !stmt.set_as_path_prepend.is_empty() {
                let asns = stmt
                    .set_as_path_prepend
                    .iter()
                    .map(u32::to_string)
                    .collect::<Vec<_>>()
                    .join(" ");
                tree.add_child(rm_id, &format!("set as-path prepend {asns}"), false, false)?;
            }
            if let Some(asn) = stmt.set_as_path_replace_all {
                tree.add_child(
                    rm_id,
                    &format!("set as-path match all replacement {asn}"),
                    false,
                    false,
                )?;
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
                tree.add_child(
                    rm_id,
                    &format!("set community community-list {del} delete"),
                    false,
                    false,
                )?;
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
            if let Some(callee) = &stmt.call_policy {
                tree.add_child(rm_id, &format!("sub-route-map {callee}"), false, false)?;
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

fn emit_ospf_processes(
    tree: &mut Tree,
    procs: &[OspfProcess],
    model: &NeutralConfig,
) -> Result<(), RenderError> {
    for proc in procs {
        let header = if proc.vrf == DEFAULT_VRF {
            format!("router ospf {}", proc.process_id)
        } else {
            format!("router ospf {} vrf {}", proc.process_id, proc.vrf)
        };
        let ospf_id = tree.add_child(tree.root, &header, false, false)?;
        if let Some(rid) = proc.router_id {
            tree.add_child(ospf_id, &format!("router-id {rid}"), false, false)?;
        }
        if proc.passive_interface_default {
            tree.add_child(ospf_id, "passive-interface default", false, false)?;
        }
        for iface in &proc.passive_interfaces {
            tree.add_child(ospf_id, &format!("passive-interface {iface}"), false, false)?;
        }
        for iface in &proc.active_interfaces {
            tree.add_child(
                ospf_id,
                &format!("no passive-interface {iface}"),
                false,
                false,
            )?;
        }
        for net in &proc.networks {
            tree.add_child(
                ospf_id,
                &format!("network {} area {}", net.prefix, net.area),
                false,
                false,
            )?;
        }
        crate::ospf_vrf_codecs::emit_ios_eos_ospf_advanced_children(
            tree, ospf_id, proc, model, false,
        )?;
    }
    Ok(())
}

fn emit_eos_bgp_evpn_vlans(
    tree: &mut Tree,
    bgp_id: NodeId,
    vxlan_vnis: &BTreeMap<u32, hier_config_ir::VxlanVniConfig>,
) -> Result<(), RenderError> {
    let mut by_vlan: BTreeMap<u16, &hier_config_ir::VxlanVniConfig> = BTreeMap::new();
    for vni in vxlan_vnis.values() {
        if !vni.is_l3
            && let Some(vlan_id) = vni.vlan
            && (vni.route_distinguisher.is_some()
                || !vni.import_rts.is_empty()
                || !vni.export_rts.is_empty())
        {
            by_vlan.insert(vlan_id, vni);
        }
    }

    for (vlan_id, vni) in by_vlan {
        let vlan_node = tree.add_child(bgp_id, &format!("vlan {vlan_id}"), false, false)?;
        if let Some(rd) = &vni.route_distinguisher {
            tree.add_child(vlan_node, &format!("rd {rd}"), false, false)?;
        }
        let both: BTreeSet<&String> = vni.import_rts.intersection(&vni.export_rts).collect();
        for rt in &both {
            tree.add_child(vlan_node, &format!("route-target both {rt}"), false, false)?;
        }
        for rt in &vni.import_rts {
            if !both.contains(rt) {
                tree.add_child(
                    vlan_node,
                    &format!("route-target import {rt}"),
                    false,
                    false,
                )?;
            }
        }
        for rt in &vni.export_rts {
            if !both.contains(rt) {
                tree.add_child(
                    vlan_node,
                    &format!("route-target export {rt}"),
                    false,
                    false,
                )?;
            }
        }
        tree.add_child(vlan_node, "redistribute learned", false, false)?;
    }
    Ok(())
}

#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
fn emit_bgp_processes(
    tree: &mut Tree,
    procs: &[BgpProcess],
    vxlan_vnis: &BTreeMap<u32, hier_config_ir::VxlanVniConfig>,
) -> Result<(), RenderError> {
    let mut by_as: BTreeMap<u32, Vec<&BgpProcess>> = BTreeMap::new();
    for proc in procs {
        by_as.entry(proc.local_as).or_default().push(proc);
    }
    let mut emitted_evpn_vlans = false;

    for (local_as, group) in by_as {
        let bgp_id = tree.add_child(tree.root, &format!("router bgp {local_as}"), false, false)?;
        if !emitted_evpn_vlans {
            emitted_evpn_vlans = true;
            emit_eos_bgp_evpn_vlans(tree, bgp_id, vxlan_vnis)?;
        }
        for proc in group {
            let parent_id = if proc.vrf == DEFAULT_VRF {
                bgp_id
            } else {
                tree.add_child(bgp_id, &format!("vrf {}", proc.vrf), false, false)?
            };
            if let Some(rid) = proc.router_id {
                tree.add_child(parent_id, &format!("router-id {rid}"), false, false)?;
            }
            if let Some(cid) = proc.confederation_id {
                tree.add_child(
                    parent_id,
                    &format!("bgp confederation identifier {cid}"),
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
                    parent_id,
                    &format!("bgp confederation peers {peers}"),
                    false,
                    false,
                )?;
            }
            for dyn_range in &proc.dynamic_peer_ranges {
                tree.add_child(
                    parent_id,
                    &format!(
                        "bgp listen range {} peer-group {}",
                        dyn_range.listen_range, dyn_range.peer_group
                    ),
                    false,
                    false,
                )?;
            }
            if proc.multipath_relax {
                tree.add_child(
                    parent_id,
                    "bgp bestpath as-path multipath-relax",
                    false,
                    false,
                )?;
            }
            if proc.bestpath_med_missing_as_worst {
                tree.add_child(parent_id, "bgp bestpath med missing-as-worst", false, false)?;
            }
            if proc.deterministic_med {
                tree.add_child(parent_id, "bgp deterministic-med", false, false)?;
            }
            if proc.always_compare_med {
                tree.add_child(parent_id, "bgp always-compare-med", false, false)?;
            }
            if let Some(lp) = proc.default_local_preference {
                tree.add_child(
                    parent_id,
                    &format!("bgp default local-preference {lp}"),
                    false,
                    false,
                )?;
            }
            if proc.distance_ebgp.is_some()
                || proc.distance_ibgp.is_some()
                || proc.distance_local.is_some()
            {
                let ebgp = proc.distance_ebgp.unwrap_or(20);
                let ibgp = proc.distance_ibgp.unwrap_or(200);
                let local = proc.distance_local.unwrap_or(200);
                tree.add_child(
                    parent_id,
                    &format!("distance bgp {ebgp} {ibgp} {local}"),
                    false,
                    false,
                )?;
            }
            if let Some(mp) = proc.maximum_paths {
                tree.add_child(parent_id, &format!("maximum-paths {mp}"), false, false)?;
            }
            if let Some(mp) = proc.maximum_paths_ibgp {
                tree.add_child(parent_id, &format!("maximum-paths ibgp {mp}"), false, false)?;
            }
            if let Some(mp) = proc.maximum_paths_eibgp {
                tree.add_child(
                    parent_id,
                    &format!("maximum-paths eibgp {mp}"),
                    false,
                    false,
                )?;
            }
            for agg in &proc.aggregates {
                let mut line = format!("aggregate-address {}", agg.prefix);
                if agg.summary_only {
                    line.push_str(" summary-only");
                }
                if proc.advertise_only_aggregates.contains(&agg.prefix) {
                    line.push_str(" advertise-only");
                }
                tree.add_child(parent_id, &line, false, false)?;
            }
            for pg in proc.peer_groups.values() {
                emit_eos_bgp_peer_group(tree, parent_id, pg)?;
            }
            for nbr in proc.neighbors.values() {
                let pg = nbr
                    .peer_group
                    .as_deref()
                    .and_then(|name| proc.peer_groups.get(name));
                emit_eos_bgp_neighbor(tree, parent_id, nbr, pg)?;
            }
            for prefix in &proc.networks {
                let line = proc.network_policies.get(prefix).map_or_else(
                    || format!("network {prefix}"),
                    |rm| format!("network {prefix} route-map {rm}"),
                );
                tree.add_child(parent_id, &line, false, false)?;
            }
            if proc.redistribute_connected {
                let line = proc.redistribute_connected_policy.as_ref().map_or_else(
                    || "redistribute connected".to_string(),
                    |rm| format!("redistribute connected route-map {rm}"),
                );
                tree.add_child(parent_id, &line, false, false)?;
            }
            if proc.redistribute_static {
                let line = proc.redistribute_static_policy.as_ref().map_or_else(
                    || "redistribute static".to_string(),
                    |rm| format!("redistribute static route-map {rm}"),
                );
                tree.add_child(parent_id, &line, false, false)?;
            }
            if proc.redistribute_ospf {
                let line = proc.redistribute_ospf_policy.as_ref().map_or_else(
                    || "redistribute ospf".to_string(),
                    |rm| format!("redistribute ospf route-map {rm}"),
                );
                tree.add_child(parent_id, &line, false, false)?;
            }
            if proc.redistribute_rip {
                let line = proc.redistribute_rip_policy.as_ref().map_or_else(
                    || "redistribute rip".to_string(),
                    |rm| format!("redistribute rip route-map {rm}"),
                );
                tree.add_child(parent_id, &line, false, false)?;
            }
            crate::ipv6_routing_codecs::emit_ios_eos_bgp_ipv6_af(
                tree, parent_id, proc, false, false,
            )?;
        }
    }
    Ok(())
}

#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
fn emit_eos_bgp_peer_group(
    tree: &mut Tree,
    parent_id: NodeId,
    pg: &BgpPeerGroup,
) -> Result<(), RenderError> {
    let name = &pg.name;
    tree.add_child(
        parent_id,
        &format!("neighbor {name} peer group"),
        false,
        false,
    )?;
    if let Some(remote_as) = pg.remote_as {
        tree.add_child(
            parent_id,
            &format!("neighbor {name} remote-as {remote_as}"),
            false,
            false,
        )?;
    }
    if let Some(desc) = &pg.description {
        tree.add_child(
            parent_id,
            &format!("neighbor {name} description {desc}"),
            false,
            false,
        )?;
    }
    if let Some(src) = &pg.update_source {
        tree.add_child(
            parent_id,
            &format!("neighbor {name} update-source {src}"),
            false,
            false,
        )?;
    }
    if let Some(ttl) = pg.ebgp_multihop {
        tree.add_child(
            parent_id,
            &format!("neighbor {name} ebgp-multihop {ttl}"),
            false,
            false,
        )?;
    }
    if let Some(pw) = &pg.password {
        tree.add_child(
            parent_id,
            &format!("neighbor {name} password {}", pw.reveal()),
            false,
            false,
        )?;
    }
    if let Some(rm) = &pg.import_policy {
        let line = if let Some(lp) = rm.strip_prefix(EOS_IMPORT_LOCALPREF_PREFIX) {
            format!("neighbor {name} import-localpref {lp}")
        } else {
            format!("neighbor {name} route-map {rm} in")
        };
        tree.add_child(parent_id, &line, false, false)?;
    }
    if let Some(rm) = &pg.export_policy {
        tree.add_child(
            parent_id,
            &format!("neighbor {name} route-map {rm} out"),
            false,
            false,
        )?;
    }
    if pg.next_hop_self {
        tree.add_child(
            parent_id,
            &format!("neighbor {name} next-hop-self"),
            false,
            false,
        )?;
    }
    if pg.route_reflector_client {
        tree.add_child(
            parent_id,
            &format!("neighbor {name} route-reflector-client"),
            false,
            false,
        )?;
    }
    if pg.send_community {
        tree.add_child(
            parent_id,
            &format!("neighbor {name} send-community"),
            false,
            false,
        )?;
    }
    if pg.default_originate {
        let line = pg.default_originate_route_map.as_ref().map_or_else(
            || format!("neighbor {name} default-originate"),
            |rm| format!("neighbor {name} default-originate route-map {rm}"),
        );
        tree.add_child(parent_id, &line, false, false)?;
    }
    if pg.add_path_send && pg.add_path_receive {
        tree.add_child(
            parent_id,
            &format!("neighbor {name} additional-paths send receive"),
            false,
            false,
        )?;
    } else if pg.add_path_send {
        tree.add_child(
            parent_id,
            &format!("neighbor {name} additional-paths send"),
            false,
            false,
        )?;
    } else if pg.add_path_receive {
        tree.add_child(
            parent_id,
            &format!("neighbor {name} additional-paths receive"),
            false,
            false,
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
        tree.add_child(parent_id, &line, false, false)?;
    }
    if let Some(cnt) = pg.allowas_in {
        tree.add_child(
            parent_id,
            &format!("neighbor {name} allowas-in {cnt}"),
            false,
            false,
        )?;
    }
    if pg.remove_private_as {
        tree.add_child(
            parent_id,
            &format!("neighbor {name} remove-private-as"),
            false,
            false,
        )?;
    }
    if let Some(w) = pg.weight {
        tree.add_child(
            parent_id,
            &format!("neighbor {name} weight {w}"),
            false,
            false,
        )?;
    }
    if let Some(dl) = &pg.distribute_list_in {
        tree.add_child(
            parent_id,
            &format!("neighbor {name} distribute-list {dl} in"),
            false,
            false,
        )?;
    }
    if let Some(dl) = &pg.distribute_list_out {
        tree.add_child(
            parent_id,
            &format!("neighbor {name} distribute-list {dl} out"),
            false,
            false,
        )?;
    }
    if pg.extended_nexthop {
        tree.add_child(
            parent_id,
            &format!("neighbor {name} capability extended-nexthop"),
            false,
            false,
        )?;
    }
    if !pg.enabled {
        tree.add_child(
            parent_id,
            &format!("neighbor {name} shutdown"),
            false,
            false,
        )?;
    }
    Ok(())
}

fn emit_eos_bgp_neighbor(
    tree: &mut Tree,
    parent_id: NodeId,
    nbr: &BgpNeighbor,
    pg: Option<&BgpPeerGroup>,
) -> Result<(), RenderError> {
    let ip = nbr.peer_ip;
    if let Some(group_name) = &nbr.peer_group {
        tree.add_child(
            parent_id,
            &format!("neighbor {ip} peer group {group_name}"),
            false,
            false,
        )?;
    }
    if let Some(remote_as) = nbr.remote_as
        && pg.and_then(|g| g.remote_as) != Some(remote_as)
    {
        tree.add_child(
            parent_id,
            &format!("neighbor {ip} remote-as {remote_as}"),
            false,
            false,
        )?;
    }
    if let Some(desc) = &nbr.description
        && pg.and_then(|g| g.description.as_deref()) != Some(desc.as_str())
    {
        tree.add_child(
            parent_id,
            &format!("neighbor {ip} description {desc}"),
            false,
            false,
        )?;
    }
    if let Some(src) = &nbr.update_source
        && pg.and_then(|g| g.update_source.as_deref()) != Some(src.as_str())
    {
        tree.add_child(
            parent_id,
            &format!("neighbor {ip} update-source {src}"),
            false,
            false,
        )?;
    }
    if let Some(ttl) = nbr.ebgp_multihop
        && pg.and_then(|g| g.ebgp_multihop) != Some(ttl)
    {
        tree.add_child(
            parent_id,
            &format!("neighbor {ip} ebgp-multihop {ttl}"),
            false,
            false,
        )?;
    }
    if let Some(pw) = &nbr.password
        && pg.and_then(|g| g.password.as_ref()) != Some(pw)
    {
        tree.add_child(
            parent_id,
            &format!("neighbor {ip} password {}", pw.reveal()),
            false,
            false,
        )?;
    }
    if let Some(rm) = &nbr.import_policy
        && pg.and_then(|g| g.import_policy.as_deref()) != Some(rm.as_str())
    {
        let line = if let Some(lp) = rm.strip_prefix(EOS_IMPORT_LOCALPREF_PREFIX) {
            format!("neighbor {ip} import-localpref {lp}")
        } else {
            format!("neighbor {ip} route-map {rm} in")
        };
        tree.add_child(parent_id, &line, false, false)?;
    }
    if let Some(rm) = &nbr.export_policy
        && pg.and_then(|g| g.export_policy.as_deref()) != Some(rm.as_str())
    {
        tree.add_child(
            parent_id,
            &format!("neighbor {ip} route-map {rm} out"),
            false,
            false,
        )?;
    }
    emit_eos_bgp_neighbor_flags(tree, parent_id, nbr, pg)
}

#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
fn emit_eos_bgp_neighbor_flags(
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
            false,
            false,
        )?;
    }
    if nbr.route_reflector_client && !pg.is_some_and(|g| g.route_reflector_client) {
        tree.add_child(
            parent_id,
            &format!("neighbor {ip} route-reflector-client"),
            false,
            false,
        )?;
    }
    if nbr.send_community && !pg.is_some_and(|g| g.send_community) {
        tree.add_child(
            parent_id,
            &format!("neighbor {ip} send-community"),
            false,
            false,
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
        tree.add_child(parent_id, &line, false, false)?;
    }
    let emit_ap_send = nbr.add_path_send && !pg.is_some_and(|g| g.add_path_send);
    let emit_ap_recv = nbr.add_path_receive && !pg.is_some_and(|g| g.add_path_receive);
    if emit_ap_send && emit_ap_recv {
        tree.add_child(
            parent_id,
            &format!("neighbor {ip} additional-paths send receive"),
            false,
            false,
        )?;
    } else if emit_ap_send {
        tree.add_child(
            parent_id,
            &format!("neighbor {ip} additional-paths send"),
            false,
            false,
        )?;
    } else if emit_ap_recv {
        tree.add_child(
            parent_id,
            &format!("neighbor {ip} additional-paths receive"),
            false,
            false,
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
        tree.add_child(parent_id, &line, false, false)?;
    }
    if let Some(cnt) = nbr.allowas_in
        && pg.and_then(|g| g.allowas_in) != Some(cnt)
    {
        tree.add_child(
            parent_id,
            &format!("neighbor {ip} allowas-in {cnt}"),
            false,
            false,
        )?;
    }
    if nbr.extended_nexthop && !pg.is_some_and(|g| g.extended_nexthop) {
        tree.add_child(
            parent_id,
            &format!("neighbor {ip} capability extended-nexthop"),
            false,
            false,
        )?;
    }
    if nbr.remove_private_as && !pg.is_some_and(|g| g.remove_private_as) {
        tree.add_child(
            parent_id,
            &format!("neighbor {ip} remove-private-as"),
            false,
            false,
        )?;
    }
    if let Some(w) = nbr.weight
        && pg.and_then(|g| g.weight) != Some(w)
    {
        tree.add_child(
            parent_id,
            &format!("neighbor {ip} weight {w}"),
            false,
            false,
        )?;
    }
    if let Some(dl) = &nbr.distribute_list_in
        && pg.and_then(|g| g.distribute_list_in.as_deref()) != Some(dl.as_str())
    {
        tree.add_child(
            parent_id,
            &format!("neighbor {ip} distribute-list {dl} in"),
            false,
            false,
        )?;
    }
    if let Some(dl) = &nbr.distribute_list_out
        && pg.and_then(|g| g.distribute_list_out.as_deref()) != Some(dl.as_str())
    {
        tree.add_child(
            parent_id,
            &format!("neighbor {ip} distribute-list {dl} out"),
            false,
            false,
        )?;
    }
    if nbr.activated == Some(true) {
        tree.add_child(parent_id, &format!("neighbor {ip} activate"), false, false)?;
    }
    if !nbr.enabled && pg.is_none_or(|g| g.enabled) {
        tree.add_child(parent_id, &format!("neighbor {ip} shutdown"), false, false)?;
    }
    Ok(())
}

fn lower_eos_track_line(text: &str, model: &mut NeutralConfig) -> bool {
    let Some(rest) = text.strip_prefix("track ") else {
        return false;
    };
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    let Some(id) = tokens.first().and_then(|s| s.parse::<u32>().ok()) else {
        return false;
    };
    let kind = match tokens.get(1..) {
        Some(["interface", iface, "line-protocol"]) => TrackKind::InterfaceLineProtocol {
            interface: canonicalize_eos_interface_name(iface),
        },
        Some(["ip", "route", cidr, "reachability"]) => {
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

fn emit_eos_track_objects(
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

// ---------------------------------------------------------------------------
// IS-IS lowering and canonical emission
// ---------------------------------------------------------------------------

fn canonicalize_isis_children_in_place(tree: &mut Tree, parent_id: NodeId) {
    let children: Vec<NodeId> = tree.arena[parent_id].children.iter().collect();
    for child_id in children {
        let text = tree.arena[child_id].text.trim();
        if text == "is-type level-1-2" {
            tree.delete_child(child_id);
            continue;
        }
        if tree.arena[child_id].text.as_ref() != text {
            let owned = text.to_string();
            tree.set_text(child_id, &owned);
        }
    }
}

fn parse_eos_isis_level(token: &str) -> Option<IsisLevel> {
    match token {
        "level-1" => Some(IsisLevel::Level1),
        "level-2" | "level-2-only" => Some(IsisLevel::Level2),
        "level-1-2" => Some(IsisLevel::Level1_2),
        _ => None,
    }
}

const fn format_eos_isis_level(level: IsisLevel) -> &'static str {
    match level {
        IsisLevel::Level1 => "level-1",
        IsisLevel::Level2 => "level-2",
        IsisLevel::Level1_2 => "level-1-2",
    }
}

fn lower_interface_isis_leaf(text: &str, iface: &mut NeutralInterface) -> bool {
    if let Some(tag) = text.strip_prefix("isis enable ") {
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
    if let Some(lvl_s) = text.strip_prefix("isis circuit-type ")
        && let Some(level) = parse_eos_isis_level(lvl_s.trim())
    {
        let cfg = iface
            .protocols_mut()
            .isis
            .get_or_insert_with(IsisInterfaceConfig::default);
        cfg.level = Some(level);
        return true;
    }
    if let Some(rest) = text.strip_prefix("isis metric ") {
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
    if text == "isis network point-to-point" {
        let cfg = iface
            .protocols_mut()
            .isis
            .get_or_insert_with(IsisInterfaceConfig::default);
        cfg.network_type = Some(IsisNetworkType::PointToPoint);
        return true;
    }
    if text == "isis network broadcast" {
        let cfg = iface
            .protocols_mut()
            .isis
            .get_or_insert_with(IsisInterfaceConfig::default);
        cfg.network_type = Some(IsisNetworkType::Broadcast);
        return true;
    }
    if text == "isis passive" {
        let cfg = iface
            .protocols_mut()
            .isis
            .get_or_insert_with(IsisInterfaceConfig::default);
        cfg.passive = true;
        return true;
    }
    if let Some(rest) = text.strip_prefix("isis authentication key ") {
        let tokens: Vec<&str> = rest.split_whitespace().collect();
        let key_opt = match tokens.as_slice() {
            [k] | ["0" | "7", k] => Some(*k),
            _ => None,
        };
        if let Some(key) = key_opt {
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

fn lower_isis_stanza(
    tree: &Tree,
    isis_id: NodeId,
    text: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let Some(rest) = text.strip_prefix("router isis ") else {
        return;
    };
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    let (tag, vrf) = match tokens.as_slice() {
        [tag] => ((*tag).to_string(), DEFAULT_VRF.to_string()),
        [tag, "vrf", vrf_name] => {
            model.structure_references_mut().push(StructureRef {
                target: StructureId::new(StructureKind::Vrf, *vrf_name),
                context: format!("router isis {tag} vrf"),
                line_text: Some(text.to_string()),
            });
            ((*tag).to_string(), (*vrf_name).to_string())
        }
        _ => return,
    };

    consumed.mark(isis_id);
    let mut proc = IsisProcess::new(tag);
    proc.vrf = vrf;

    for child_id in tree.arena[isis_id].children.iter() {
        let Some(node) = tree.get(child_id) else {
            continue;
        };
        let child = node.text.trim();
        if node.is_branch() && child == "address-family ipv4 unicast" {
            let mut all_consumed = true;
            for af_child in tree.arena[child_id].children.iter() {
                let af_text = tree.arena[af_child].text.trim();
                if lower_isis_child(af_text, &mut proc, model) {
                    consumed.mark(af_child);
                } else {
                    all_consumed = false;
                }
            }
            if all_consumed {
                consumed.mark(child_id);
            }
        } else if lower_isis_child(child, &mut proc, model) {
            consumed.mark(child_id);
        }
    }

    model.routing.isis_processes.push(proc);
}

fn lower_isis_child(child: &str, proc: &mut IsisProcess, model: &mut NeutralConfig) -> bool {
    if let Some(net_s) = child.strip_prefix("net ")
        && let Some(net) = IsisNetAddress::parse(net_s.trim())
    {
        proc.net_address = Some(net);
        return true;
    }
    if let Some(lvl_s) = child.strip_prefix("is-type ")
        && let Some(level) = parse_eos_isis_level(lvl_s.trim())
    {
        proc.level = level;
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
        let name = canonicalize_eos_interface_name(iface.trim());
        if !name.is_empty() {
            proc.passive_interfaces.insert(name);
            return true;
        }
    }
    if let Some(iface) = child.strip_prefix("no passive-interface ") {
        let name = canonicalize_eos_interface_name(iface.trim());
        if !name.is_empty() {
            proc.active_interfaces.insert(name);
            return true;
        }
    }
    if child == "redistribute connected" || child.starts_with("redistribute connected ") {
        proc.redistribute_connected = true;
        return true;
    }
    if child == "redistribute static" || child.starts_with("redistribute static ") {
        proc.redistribute_static = true;
        return true;
    }
    false
}

fn emit_interface_isis(
    tree: &mut Tree,
    parent: NodeId,
    iface: &NeutralInterface,
) -> Result<(), RenderError> {
    let Some(cfg) = iface.isis() else {
        return Ok(());
    };
    let tag = cfg
        .process_tag
        .as_deref()
        .filter(|t| !t.is_empty())
        .unwrap_or(DEFAULT_VRF);
    tree.add_child(parent, &format!("isis enable {tag}"), false, false)?;
    if let Some(level) = cfg.level {
        tree.add_child(
            parent,
            &format!("isis circuit-type {}", format_eos_isis_level(level)),
            false,
            false,
        )?;
    }
    match (cfg.metric_l1, cfg.metric_l2) {
        (Some(m1), Some(m2)) if m1 == m2 => {
            tree.add_child(parent, &format!("isis metric {m1}"), false, false)?;
        }
        (m1, m2) => {
            if let Some(m) = m1 {
                tree.add_child(parent, &format!("isis metric {m} level-1"), false, false)?;
            }
            if let Some(m) = m2 {
                tree.add_child(parent, &format!("isis metric {m} level-2"), false, false)?;
            }
        }
    }
    if let Some(net_type) = cfg.network_type {
        let line = match net_type {
            IsisNetworkType::PointToPoint => "isis network point-to-point",
            IsisNetworkType::Broadcast => "isis network broadcast",
        };
        tree.add_child(parent, line, false, false)?;
    }
    if cfg.passive {
        tree.add_child(parent, "isis passive", false, false)?;
    }
    if let Some(key) = &cfg.authentication_key {
        tree.add_child(
            parent,
            &format!("isis authentication key {}", key.reveal()),
            false,
            false,
        )?;
    }
    Ok(())
}

fn emit_isis_processes(tree: &mut Tree, procs: &[IsisProcess]) -> Result<(), RenderError> {
    for proc in procs {
        let tag = if proc.tag.is_empty() {
            DEFAULT_VRF
        } else {
            proc.tag.as_str()
        };
        let header = if proc.vrf == DEFAULT_VRF {
            format!("router isis {tag}")
        } else {
            format!("router isis {tag} vrf {}", proc.vrf)
        };
        let isis_id = tree.add_child(tree.root, &header, false, false)?;
        if let Some(net) = &proc.net_address {
            tree.add_child(isis_id, &format!("net {net}"), false, false)?;
        }
        if proc.level != IsisLevel::Level1_2 {
            tree.add_child(
                isis_id,
                &format!("is-type {}", format_eos_isis_level(proc.level)),
                false,
                false,
            )?;
        }
        if proc.passive_interface_default {
            tree.add_child(isis_id, "passive-interface default", false, false)?;
        }
        for iface in &proc.passive_interfaces {
            tree.add_child(isis_id, &format!("passive-interface {iface}"), false, false)?;
        }
        for iface in &proc.active_interfaces {
            tree.add_child(
                isis_id,
                &format!("no passive-interface {iface}"),
                false,
                false,
            )?;
        }
        if proc.redistribute_connected {
            tree.add_child(isis_id, "redistribute connected", false, false)?;
        }
        if proc.redistribute_static {
            tree.add_child(isis_id, "redistribute static", false, false)?;
        }
    }
    Ok(())
}

const EOS_IMPORT_LOCALPREF_PREFIX: &str = "__eos_import_localpref_";

/// Reconciles EOS EVPN/VXLAN state across `interface Vxlan1`, `vrf instance`, and `router bgp`:
/// - Canonicalizes `source_interface` names (e.g. `loopback1` -> `Loopback1`).
/// - Propagates VRF RD and import/export route-targets onto L3 VNIs.
fn reconcile_eos_evpn_vxlan(model: &mut NeutralConfig) {
    let Some(overlays) = model.overlays.as_deref_mut() else {
        return;
    };
    for cfg in overlays.vxlan_vnis.values_mut() {
        if let Some(src) = cfg.source_interface.as_deref() {
            cfg.source_interface = Some(canonicalize_eos_interface_name(src));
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

/// Materializes synthetic route-policies for EOS `neighbor <x> import-localpref <lp>`
/// directives so dataplane BGP import applies `set_local_preference = Some(lp)`.
fn materialize_eos_import_localpref_policies(model: &mut NeutralConfig) {
    let mut needed_lps: BTreeSet<u32> = BTreeSet::new();
    for proc in &model.routing.bgp_processes {
        for pg in proc.peer_groups.values() {
            if let Some(lp) = parse_import_localpref_policy(pg.import_policy.as_deref()) {
                needed_lps.insert(lp);
            }
        }
        for nbr in proc.neighbors.values() {
            if let Some(lp) = parse_import_localpref_policy(nbr.import_policy.as_deref()) {
                needed_lps.insert(lp);
            }
            for pol in &nbr.import_policy_chain {
                if let Some(lp) = parse_import_localpref_policy(Some(pol.as_str())) {
                    needed_lps.insert(lp);
                }
            }
        }
    }
    for lp in needed_lps {
        let name = format!("{EOS_IMPORT_LOCALPREF_PREFIX}{lp}");
        let mut stmt = RoutePolicyStatement::new(RoutePolicyAction::Permit);
        stmt.sequence = Some(10);
        stmt.set_local_preference = Some(lp);
        model.policy_mut().route_policies.insert(
            name.clone(),
            RoutePolicy {
                name,
                statements: vec![stmt],
            },
        );
    }
}

fn parse_import_localpref_policy(name: Option<&str>) -> Option<u32> {
    name?
        .strip_prefix(EOS_IMPORT_LOCALPREF_PREFIX)?
        .parse()
        .ok()
}

/// Populates `model.aaa_servers` and VRF structure references from EOS
/// `aaa group server tacacs+ <group>` (`server <ip> [vrf <vrf>]`) and
/// `tacacs-server host <ip> [vrf <vrf>]` directives (#8156).
#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
fn lower_eos_tacacs_vrf_refs(tree: &Tree, model: &mut NeutralConfig, consumed: &mut ConsumedNodes) {
    for top_id in tree.arena[tree.root].children.iter() {
        let text = tree.arena[top_id].text.trim();
        if let Some(group_name) = text
            .strip_prefix("aaa group server tacacs+ ")
            .map(str::trim)
            && !group_name.is_empty()
        {
            let mut all_children_clean = true;
            for cid in tree.arena[top_id].children.iter() {
                if !tree.arena[cid].is_leaf() {
                    all_children_clean = false;
                    continue;
                }
                let line = tree.arena[cid].text.trim();
                let tokens: Vec<&str> = line.split_whitespace().collect();
                match tokens.as_slice() {
                    ["server", addr] => {
                        let grp = model
                            .management_mut()
                            .aaa
                            .server_groups
                            .entry(group_name.to_string())
                            .or_insert_with(|| hier_config_ir::AaaServerGroup {
                                name: group_name.to_string(),
                                protocol: hier_config_ir::AaaGroupProtocol::TacacsPlus,
                                vrf: None,
                                source_iface: None,
                                servers: Vec::new(),
                            });
                        if !grp.servers.iter().any(|s| s.host == *addr) {
                            grp.servers.push(hier_config_ir::AaaGroupMember {
                                host: (*addr).to_string(),
                                port: None,
                                key: None,
                                timeout_secs: None,
                                ..hier_config_ir::AaaGroupMember::default()
                            });
                        }
                        consumed.mark(cid);
                    }
                    ["server", addr, "vrf", vrf_name] => {
                        model.structure_references_mut().push(StructureRef {
                            target: StructureId::new(StructureKind::Vrf, *vrf_name),
                            context: format!("aaa group server tacacs+ {group_name} server"),
                            line_text: Some(line.to_string()),
                        });
                        let grp = model
                            .management_mut()
                            .aaa
                            .server_groups
                            .entry(group_name.to_string())
                            .or_insert_with(|| hier_config_ir::AaaServerGroup {
                                name: group_name.to_string(),
                                protocol: hier_config_ir::AaaGroupProtocol::TacacsPlus,
                                vrf: Some((*vrf_name).to_string()),
                                source_iface: None,
                                servers: Vec::new(),
                            });
                        if grp.vrf.is_none() {
                            grp.vrf = Some((*vrf_name).to_string());
                        }
                        if !grp.servers.iter().any(|s| s.host == *addr) {
                            grp.servers.push(hier_config_ir::AaaGroupMember {
                                host: (*addr).to_string(),
                                port: None,
                                key: None,
                                timeout_secs: None,
                                ..hier_config_ir::AaaGroupMember::default()
                            });
                        }
                        consumed.mark(cid);
                    }
                    ["server", addr, "vrf", vrf_name, ..] => {
                        model.structure_references_mut().push(StructureRef {
                            target: StructureId::new(StructureKind::Vrf, *vrf_name),
                            context: format!("aaa group server tacacs+ {group_name} server"),
                            line_text: Some(line.to_string()),
                        });
                        let grp = model
                            .management_mut()
                            .aaa
                            .server_groups
                            .entry(group_name.to_string())
                            .or_insert_with(|| hier_config_ir::AaaServerGroup {
                                name: group_name.to_string(),
                                protocol: hier_config_ir::AaaGroupProtocol::TacacsPlus,
                                vrf: Some((*vrf_name).to_string()),
                                source_iface: None,
                                servers: Vec::new(),
                            });
                        if grp.vrf.is_none() {
                            grp.vrf = Some((*vrf_name).to_string());
                        }
                        if !grp.servers.iter().any(|s| s.host == *addr) {
                            grp.servers.push(hier_config_ir::AaaGroupMember {
                                host: (*addr).to_string(),
                                port: None,
                                key: None,
                                timeout_secs: None,
                                ..hier_config_ir::AaaGroupMember::default()
                            });
                        }
                        all_children_clean = false;
                    }
                    _ => {
                        all_children_clean = false;
                    }
                }
            }
            if all_children_clean {
                consumed.mark(top_id);
            }
        } else if text.starts_with("tacacs-server host ") {
            let tokens: Vec<&str> = text.split_whitespace().collect();
            if let Some(&addr) = tokens.get(2) {
                let vrf_opt = tokens
                    .iter()
                    .position(|&t| t == "vrf")
                    .and_then(|pos| tokens.get(pos + 1).copied());
                if let Some(vrf_name) = vrf_opt {
                    model.structure_references_mut().push(StructureRef {
                        target: StructureId::new(StructureKind::Vrf, vrf_name),
                        context: "tacacs-server host vrf".to_string(),
                        line_text: Some(text.to_string()),
                    });
                }
                let grp = model
                    .management_mut()
                    .aaa
                    .server_groups
                    .entry("tacacs+".to_string())
                    .or_insert_with(|| hier_config_ir::AaaServerGroup {
                        name: "tacacs+".to_string(),
                        protocol: hier_config_ir::AaaGroupProtocol::TacacsPlus,
                        vrf: vrf_opt.map(ToString::to_string),
                        source_iface: None,
                        servers: Vec::new(),
                    });
                if !grp.servers.iter().any(|s| s.host == addr) {
                    grp.servers.push(hier_config_ir::AaaGroupMember {
                        host: addr.to_string(),
                        port: None,
                        key: None,
                        timeout_secs: None,
                        ..hier_config_ir::AaaGroupMember::default()
                    });
                }
            }
        }
    }
}

/// Lowers EOS stanza-style `ip nat pool <name> prefix-length <len>` with child `range <start> <end>`.
fn lower_eos_nat_pool_stanza(
    tree: &Tree,
    node_id: NodeId,
    text: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let tokens: Vec<&str> = text.split_whitespace().collect();
    let ["ip", "nat", "pool", name, "prefix-length", len_s] = tokens.as_slice() else {
        return;
    };
    let Ok(prefix_len) = len_s.parse::<u8>() else {
        return;
    };
    if prefix_len > 32 {
        return;
    }
    let mut range: Option<(Ipv4Addr, Ipv4Addr)> = None;
    let mut range_node: Option<NodeId> = None;
    for cid in tree.arena[node_id].children.iter() {
        let sub_toks: Vec<&str> = tree.arena[cid].text.split_whitespace().collect();
        if let ["range", start_s, end_s] = sub_toks.as_slice()
            && let (Ok(start_ip), Ok(end_ip)) =
                (start_s.parse::<Ipv4Addr>(), end_s.parse::<Ipv4Addr>())
        {
            range = Some((start_ip, end_ip));
            range_node = Some(cid);
        }
    }
    let Some((start_ip, end_ip)) = range else {
        return;
    };
    model.security_mut().nat_pools.insert(
        (*name).to_string(),
        hier_config_ir::NatPool {
            name: (*name).to_string(),
            start_ip,
            end_ip,
            prefix_len,
        },
    );
    if let Some(rn) = range_node {
        consumed.mark(rn);
    }
    consumed.mark(node_id);
    consumed.record_definition(StructureId::new(StructureKind::NatPool, *name), node_id);
}

/// Lowers EOS interface-level `ip nat source ...` commands into `model.nat_rules`.
fn lower_eos_interface_nat_line(
    text: &str,
    iface_name: &str,
    nat_rules: &mut Vec<hier_config_ir::NatRule>,
    refs: &mut Vec<StructureRef>,
) -> bool {
    let Some(rest) = text.strip_prefix("ip nat source ") else {
        return false;
    };
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    let rule_idx = nat_rules.len() + 1;
    match tokens.as_slice() {
        ["dynamic", "access-list", acl, "pool", pool]
        | ["dynamic", "access-list", acl, "pool", pool, "overload"] => {
            let overload = tokens.last() == Some(&"overload");
            refs.push(StructureRef {
                target: StructureId::new(StructureKind::Ipv4Acl, *acl),
                context: format!("interface {iface_name} ip nat source"),
                line_text: Some(text.to_string()),
            });
            refs.push(StructureRef {
                target: StructureId::new(StructureKind::NatPool, *pool),
                context: format!("interface {iface_name} ip nat source pool"),
                line_text: Some(text.to_string()),
            });
            nat_rules.push(hier_config_ir::NatRule {
                name: format!("eos_snat_pool_{iface_name}_{rule_idx}"),
                direction: hier_config_ir::NatDirection::Source,
                kind: hier_config_ir::NatKind::DynamicPool,
                match_acl: Some((*acl).to_string()),
                match_prefix: None,
                translated_prefix: None,
                ip_protocol: None,
                match_port: None,
                translated_port: None,
                pool_name: Some((*pool).to_string()),
                interface: Some(iface_name.to_string()),
                vrf: None,
                overload,
                match_route_map: None,
                reversible: false,
            });
            true
        }
        ["dynamic", "access-list", acl, "overload"] => {
            refs.push(StructureRef {
                target: StructureId::new(StructureKind::Ipv4Acl, *acl),
                context: format!("interface {iface_name} ip nat source"),
                line_text: Some(text.to_string()),
            });
            nat_rules.push(hier_config_ir::NatRule {
                name: format!("eos_snat_iface_{iface_name}_{rule_idx}"),
                direction: hier_config_ir::NatDirection::Source,
                kind: hier_config_ir::NatKind::DynamicPool,
                match_acl: Some((*acl).to_string()),
                match_prefix: None,
                translated_prefix: None,
                ip_protocol: None,
                match_port: None,
                translated_port: None,
                pool_name: None,
                interface: Some(iface_name.to_string()),
                vrf: None,
                overload: true,
                match_route_map: None,
                reversible: false,
            });
            true
        }
        ["static", local_s, global_s] => {
            let (Ok(local_ip), Ok(global_ip)) =
                (local_s.parse::<Ipv4Addr>(), global_s.parse::<Ipv4Addr>())
            else {
                return false;
            };
            let (Ok(match_p), Ok(trans_p)) = (
                Ipv4Prefix::new(local_ip, 32),
                Ipv4Prefix::new(global_ip, 32),
            ) else {
                return false;
            };
            nat_rules.push(hier_config_ir::NatRule {
                name: format!("eos_snat_static_{iface_name}_{rule_idx}"),
                direction: hier_config_ir::NatDirection::Source,
                kind: hier_config_ir::NatKind::Static,
                match_acl: None,
                match_prefix: Some(IpPrefix::V4(match_p)),
                translated_prefix: Some(IpPrefix::V4(trans_p)),
                ip_protocol: None,
                match_port: None,
                translated_port: None,
                pool_name: None,
                interface: Some(iface_name.to_string()),
                vrf: None,
                overload: false,
                match_route_map: None,
                reversible: false,
            });
            true
        }
        _ => false,
    }
}

/// Validates EOS dynamic source NAT ACL constraints (#7047):
/// EOS dynamic source NAT ACLs may only match source IP addresses (no destination prefix,
/// no destination object-group, and no L4 port constraints). Rules referencing a defined
/// ACL that violates these constraints are rejected while retaining their structure references.
fn validate_eos_source_nat_acls(model: &mut NeutralConfig) {
    let Some(sec) = model.security.as_deref_mut() else {
        return;
    };
    let acls = &sec.ipv4_acls;
    sec.nat_rules.retain(|rule| {
        if rule.direction != hier_config_ir::NatDirection::Source
            || rule.kind != hier_config_ir::NatKind::DynamicPool
        {
            return true;
        }
        let Some(acl_name) = rule.match_acl.as_deref() else {
            return true;
        };
        let Some(acl) = acls.get(acl_name) else {
            return true;
        };
        is_valid_eos_source_nat_acl(acl)
    });
}

fn is_valid_eos_source_nat_acl(acl: &IpAccessList) -> bool {
    !acl.lines.is_empty() && acl.lines.iter().all(is_valid_eos_source_nat_acl_line)
}

const fn is_valid_eos_source_nat_acl_line(line: &AclLine) -> bool {
    let no_dst = line.dst_prefix.is_none() && line.dst_object_group.is_none();
    let no_ports = line.src_ports.is_empty() && line.dst_ports.is_empty();
    no_dst && no_ports
}
