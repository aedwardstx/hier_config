//! Bidirectional vendor-neutral codec for Arista EOS (`Platform::AristaEos`).

use super::ios_family::{
    self, IosDialect, format_vlan_ranges, mask_to_prefix_len, parse_vlan_list,
    wildcard_to_prefix_len,
};
use crate::evpn_topo_codecs::{
    emit_eos_mlag, emit_eos_vxlan, emit_fhrp_lines, emit_tunnel_lines, emit_vlan_rewrite_line,
    lower_eos_mlag_stanza, lower_eos_vxlan_stanza, lower_fhrp_line, lower_tunnel_line,
    lower_vlan_rewrite_line,
};
use crate::policy_fwd::{
    emit_policy_fwd, lower_policy_fwd_top_node, parse_acl_network_object_group,
    parse_acl_service_object_group, synthesize_pbr_policies,
};
use crate::stp_codecs::{
    emit_stp_global, emit_stp_interface_lines, lower_stp_global_line, lower_stp_interface_line,
};
use hier_config_core::{NodeId, Platform, Tree};
use hier_config_ir::codec::{LowerError, PlatformCodec, RenderError};
use hier_config_ir::isis::{IsisLevel, IsisNetAddress, IsisProcess};
use hier_config_ir::primitives::{
    IpPrefix, IpProtocol, Ipv4Prefix, Ipv6Prefix, PortRange, TcpFlags, TtlMatch, format_dscp_value,
    parse_dscp_value,
};
use hier_config_ir::residual::ConsumedNodes;
use hier_config_ir::routing::{
    BgpNeighbor, BgpOrigin, BgpPeerGroup, BgpProcess, OspfProcess, parse_ospf_area,
};
use hier_config_ir::schema::{
    AclAction, AclLine, DEFAULT_VRF, IpAccessList, Ipv6AccessList, Ipv6AclLine, NeutralConfig,
    NeutralInterface, NeutralVlan, NeutralVrf, RoutePolicy, RoutePolicyAction,
    RoutePolicyStatement, StaticRoute, StaticRouteNextHop, StructureId, StructureKind,
    StructureRef, SwitchportMode,
};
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

        ios_family::attach_pending_iface_ospf(
            &mut model,
            consumed,
            pending_ospf_costs,
            pending_ospf_areas
                .into_iter()
                .map(|(i, a, n)| (i, None, a, n))
                .collect(),
        );
        ios_family::reconcile_evpn_vxlan(&mut model, IosDialect::AristaEos);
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

        ios_family::emit_vlans(&mut tree, model, IosDialect::AristaEos)?;
        emit_stp_global(&mut tree, model, true)?;
        ios_family::emit_vrfs(&mut tree, model, IosDialect::AristaEos)?;
        if let Some(acls) = model.ipv4_acls() {
            emit_ipv4_acls(&mut tree, acls)?;
        }
        if let Some(acls) = model.ipv6_acls() {
            emit_ipv6_acls(&mut tree, acls)?;
        }
        ios_family::emit_prefix_lists(
            &mut tree,
            &model.policy.prefix_lists,
            IosDialect::AristaEos,
        )?;
        ios_family::emit_community_lists(
            &mut tree,
            &model.policy.community_lists,
            IosDialect::AristaEos,
        )?;
        ios_family::emit_as_path_lists(&mut tree, &model.policy.as_path_lists, false)?;
        ios_family::emit_route_policies(
            &mut tree,
            &model.policy.route_policies,
            &model.policy.community_lists,
            IosDialect::AristaEos,
            Some(EOS_IMPORT_LOCALPREF_PREFIX),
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

        ios_family::emit_ospf_processes(&mut tree, model, IosDialect::AristaEos)?;
        crate::ipv6_routing_codecs::emit_ios_eos_ospfv3_processes(&mut tree, model, false)?;
        emit_isis_processes(&mut tree, &model.routing.isis_processes)?;
        crate::eigrp_rip_codecs::emit_eigrp_and_rip_processes(&mut tree, model, false)?;
        let empty_vnis = BTreeMap::new();
        emit_bgp_processes(
            &mut tree,
            &model.routing.bgp_processes,
            model.vxlan_vnis().unwrap_or(&empty_vnis),
        )?;
        ios_family::emit_track_objects(
            &mut tree,
            &model.routing.track_objects,
            IosDialect::AristaEos,
        )?;
        emit_static_routes(&mut tree, &model.routing.static_routes)?;
        emit_policy_fwd(&mut tree, model)?;
        crate::emit_platform_management_and_ext(self.platform(), model, vendor_ext, &mut tree)?;

        Ok(tree)
    }
}

/// Zero-allocation variant of [`canonicalize_eos_interface_name`].
pub(crate) fn canonicalize_eos_interface_name_cow(raw: &str) -> Cow<'_, str> {
    const TABLE: &[(&str, &str)] = &[
        ("ethernet", "Ethernet"),
        ("eth", "Ethernet"),
        ("et", "Ethernet"),
        ("port-channel", "Port-Channel"),
        ("po", "Port-Channel"),
        ("loopback", "Loopback"),
        ("lo", "Loopback"),
        ("vlan", "Vlan"),
        ("vl", "Vlan"),
        ("management", "Management"),
        ("mgmt", "Management"),
        ("ma", "Management"),
        ("null", "Null"),
    ];
    ios_family::canonicalize_interface_name_by_table(raw, TABLE)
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
        ios_family::canonicalize_acl_children_in_place(
            tree,
            child_id,
            text.starts_with("ipv6 "),
            IosDialect::AristaEos,
        );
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
        if node.is_leaf() && lower_static_route(false, rest.trim(), text, model) {
            consumed.mark(child_id);
        }
    } else if let Some(rest) = text.strip_prefix("ipv6 route ") {
        if node.is_leaf() && lower_static_route(true, rest.trim(), text, model) {
            consumed.mark(child_id);
        }
    } else if text.starts_with("track ") {
        if node.is_leaf() && ios_family::lower_track_line(text, IosDialect::AristaEos, model) {
            consumed.mark(child_id);
        }
    } else if let Some(rest) = text.strip_prefix("ip access-list ") {
        lower_acl_stanza(tree, child_id, rest.trim(), false, model, consumed);
    } else if let Some(rest) = text.strip_prefix("ipv6 access-list ") {
        lower_acl_stanza(tree, child_id, rest.trim(), true, model, consumed);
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
        if is_leaf
            && let Some(name) =
                ios_family::lower_extcommunity_list_line(text, IosDialect::AristaEos, model)
        {
            consumed.mark(child_id);
            consumed.record_definition(
                StructureId::new(StructureKind::CommunityList, name),
                child_id,
            );
        }
    } else if text.starts_with("ip community-list ") {
        if is_leaf && ios_family::lower_community_list_line(text, IosDialect::AristaEos, model) {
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
        if is_leaf && ios_family::lower_as_path_list_line(text, model) {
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
        ios_family::lower_route_map_stanza(
            tree,
            child_id,
            text,
            IosDialect::AristaEos,
            model,
            consumed,
        );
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
    if ios_family::lower_interface_l3_leaf(text, iface_name, iface, refs, IosDialect::AristaEos) {
        return true;
    }
    if ios_family::lower_interface_isis(text, iface, IosDialect::AristaEos) {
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
    if ios_family::lower_interface_l2_and_acl_leaf(
        text,
        iface_name,
        iface,
        refs,
        IosDialect::AristaEos,
    ) {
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

fn lower_static_route(is_v6: bool, rest: &str, full_line: &str, model: &mut NeutralConfig) -> bool {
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

    let prefix = if is_v6 {
        let Ok(p) = tokens[idx].parse::<Ipv6Prefix>() else {
            return false;
        };
        idx += 1;
        IpPrefix::V6(p)
    } else if let Ok(p) = tokens[idx].parse::<Ipv4Prefix>() {
        idx += 1;
        IpPrefix::V4(p)
    } else if idx + 1 < tokens.len()
        && let (Ok(net), Ok(mask)) = (
            tokens[idx].parse::<Ipv4Addr>(),
            tokens[idx + 1].parse::<Ipv4Addr>(),
        )
        && let Some(plen) = mask_to_prefix_len(mask)
        && let Ok(p) = Ipv4Prefix::new(net, plen)
    {
        idx += 2;
        IpPrefix::V4(p)
    } else {
        return false;
    };
    if idx >= tokens.len() {
        return false;
    }

    let next_hop = if tokens[idx].eq_ignore_ascii_case("null0") {
        idx += 1;
        StaticRouteNextHop::Discard
    } else if let Ok(ip) = tokens[idx].parse::<IpAddr>()
        && ip.is_ipv6() == is_v6
    {
        idx += 1;
        StaticRouteNextHop::Ip { address: ip }
    } else {
        let iface = parse_eos_route_interface(&tokens, &mut idx);
        if idx < tokens.len()
            && let Ok(ip) = tokens[idx].parse::<IpAddr>()
            && ip.is_ipv6() == is_v6
        {
            idx += 1;
            StaticRouteNextHop::InterfaceAndIp {
                interface: iface,
                address: ip,
            }
        } else {
            StaticRouteNextHop::Interface { interface: iface }
        }
    };

    let Some((admin_distance, tag, track_id)) = parse_route_suffix(&tokens[idx..]) else {
        return false;
    };

    if vrf != DEFAULT_VRF {
        ios_family::push_ref(
            model.structure_references_mut(),
            StructureKind::Vrf,
            &vrf,
            format!("static_route {prefix} vrf"),
            full_line,
        );
    }

    model.routing.static_routes.push(StaticRoute {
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

fn lower_acl_stanza(
    tree: &Tree,
    node_id: NodeId,
    rest: &str,
    is_v6: bool,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    let acl_name = match tokens.as_slice() {
        ["standard" | "extended", name] | [name] => *name,
        _ => return,
    };
    let kind = if is_v6 {
        StructureKind::Ipv6Acl
    } else {
        StructureKind::Ipv4Acl
    };
    model
        .defined_structures_mut()
        .insert(StructureId::new(kind, acl_name));
    consumed.record_definition(StructureId::new(kind, acl_name), node_id);
    let children: Vec<NodeId> = tree.arena[node_id].children.iter().collect();
    if is_v6 {
        let acl = model
            .security_mut()
            .ipv6_acls
            .entry(acl_name.to_string())
            .or_insert_with(|| Ipv6AccessList {
                name: acl_name.to_string(),
                lines: Vec::new(),
            });
        if children.is_empty() {
            consumed.mark(node_id);
            return;
        }
        for child_id in children {
            if let Some(child) = tree.get(child_id)
                && child.is_leaf()
                && let Some(line) = parse_eos_ipv6_acl_line(child.text.trim())
            {
                acl.lines.push(line);
                consumed.mark(child_id);
            }
        }
    } else {
        let acl = model
            .security_mut()
            .ipv4_acls
            .entry(acl_name.to_string())
            .or_insert_with(|| IpAccessList {
                name: acl_name.to_string(),
                lines: Vec::new(),
            });
        if children.is_empty() {
            consumed.mark(node_id);
            return;
        }
        for child_id in children {
            if let Some(child) = tree.get(child_id)
                && child.is_leaf()
                && let Some(line) = parse_eos_ipv4_acl_line(child.text.trim())
            {
                acl.lines.push(line);
                consumed.mark(child_id);
            }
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

fn emit_ipv4_acls(
    tree: &mut Tree,
    acls: &BTreeMap<String, IpAccessList>,
) -> Result<(), RenderError> {
    for acl in acls.values() {
        let parent =
            ios_family::add_line_f(tree, tree.root, &format!("ip access-list {}", acl.name))?;
        for line in &acl.lines {
            let text = format_eos_ipv4_acl_line(line);
            ios_family::add_line_f(tree, parent, &text)?;
        }
    }
    Ok(())
}

fn emit_ipv6_acls(
    tree: &mut Tree,
    acls: &BTreeMap<String, Ipv6AccessList>,
) -> Result<(), RenderError> {
    for acl in acls.values() {
        let parent =
            ios_family::add_line_f(tree, tree.root, &format!("ipv6 access-list {}", acl.name))?;
        for line in &acl.lines {
            let text = format_eos_ipv6_acl_line(line);
            ios_family::add_line_f(tree, parent, &text)?;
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
        let parent = ios_family::add_line_f(tree, tree.root, &format!("interface {}", iface.name))?;
        emit_interface_l2_and_general(tree, parent, iface)?;
        ios_family::emit_interface_l3_and_acls(tree, parent, iface, IosDialect::AristaEos)?;
        for ospf in &model.routing.ospf_processes {
            if let Some(&area) = ospf.interface_areas.get(&iface.name) {
                ios_family::add_line_f(tree, parent, &format!("ip ospf area {area}"))?;
            }
            if let Some(&cost) = ospf.interface_costs.get(&iface.name) {
                ios_family::add_line_f(tree, parent, &format!("ip ospf cost {cost}"))?;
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
        ios_family::emit_interface_isis(tree, parent, iface, IosDialect::AristaEos)?;
        crate::ospf_vrf_codecs::emit_ios_eos_interface_bfd(tree, parent, iface, false)?;
        crate::eigrp_rip_codecs::emit_interface_eigrp_metrics(tree, parent, iface, false)?;
        crate::ipv6_routing_codecs::emit_ios_eos_interface_ospfv3(tree, parent, iface, false)?;
        if let Some(mlag) = model.mlag() {
            for (&id, member) in &mlag.member_lags {
                if member == &iface.name {
                    ios_family::add_line_f(tree, parent, &format!("mlag {id}"))?;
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
        ios_family::add_line_f(tree, parent, &format!("description {desc}"))?;
    }
    if let Some(vrf) = iface.vrf() {
        ios_family::add_line_f(tree, parent, &format!("vrf {vrf}"))?;
    }
    if let Some(mtu) = iface.mtu {
        ios_family::add_line_f(tree, parent, &format!("mtu {mtu}"))?;
    }
    if let Some(mode) = iface.switchport_mode() {
        let cmd = match mode {
            SwitchportMode::Access => "switchport mode access",
            SwitchportMode::Trunk => "switchport mode trunk",
            SwitchportMode::Routed => "no switchport",
        };
        ios_family::add_line_f(tree, parent, cmd)?;
    }
    if let Some(vid) = iface.access_vlan() {
        ios_family::add_line_f(tree, parent, &format!("switchport access vlan {vid}"))?;
    }
    if let Some(vid) = iface.native_vlan() {
        ios_family::add_line_f(tree, parent, &format!("switchport trunk native vlan {vid}"))?;
    }
    if let Some(allowed) = iface.allowed_vlans() {
        ios_family::add_line_f(
            tree,
            parent,
            &format!(
                "switchport trunk allowed vlan {}",
                format_vlan_ranges(&allowed.to_btree_set())
            ),
        )?;
    }
    if let Some(bundle) = &iface.bundle_id
        && let Some(group_num) = extract_trailing_digits(bundle)
    {
        ios_family::add_line_f(
            tree,
            parent,
            &format!("channel-group {group_num} mode active"),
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
        ios_family::add_line_f(tree, parent, &line)?;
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
        ios_family::add_line_f(tree, parent, &format!("pim ipv4 local-interface {li}"))?;
    }
    if let Some(sp) = &svc.speed {
        ios_family::add_line_f(tree, parent, &format!("speed {sp}"))?;
    }
    if let Some(mode) = &svc.lacp_fallback_mode {
        ios_family::add_line_f(tree, parent, &format!("port-channel lacp fallback {mode}"))?;
    }
    if let Some(secs) = svc.lacp_fallback_timeout {
        ios_family::add_line_f(
            tree,
            parent,
            &format!("port-channel lacp fallback timeout {secs}"),
        )?;
    }
    for (kind, lvl) in &svc.storm_control {
        ios_family::add_line_f(tree, parent, &format!("storm-control {kind} level {lvl}"))?;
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
        ios_family::add_line_f(tree, tree.root, &line)?;
    }
    Ok(())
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
                && ios_family::parse_prefix_list_entry(name, child.text.trim(), true, model)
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
        && ios_family::parse_prefix_list_entry(name, tail.trim(), true, model)
    {
        consumed.mark(node_id);
        consumed.record_definition(StructureId::new(StructureKind::PrefixList, name), node_id);
    }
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
        ) || ios_family::lower_ospf_child(child.text.trim(), &mut proc, IosDialect::AristaEos)
        {
            consumed.mark(cid);
        }
    }

    model.routing.ospf_processes.push(proc);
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

fn lower_eos_bgp_child(child: &str, proc: &mut BgpProcess, refs: &mut Vec<StructureRef>) -> bool {
    ios_family::lower_bgp_child(
        child,
        IosDialect::AristaEos,
        proc,
        refs,
        lower_eos_bgp_neighbor,
        None,
    )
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
        return ios_family::apply_bgp_neighbor_tokens(
            peer_ip,
            &tokens,
            full_line,
            IosDialect::AristaEos,
            proc,
            refs,
        );
    }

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
        IosDialect::AristaEos,
        proc,
        refs,
    )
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
        let vlan_node = ios_family::add_line_f(tree, bgp_id, &format!("vlan {vlan_id}"))?;
        if let Some(rd) = &vni.route_distinguisher {
            ios_family::add_line_f(tree, vlan_node, &format!("rd {rd}"))?;
        }
        let both: BTreeSet<&String> = vni.import_rts.intersection(&vni.export_rts).collect();
        for rt in &both {
            ios_family::add_line_f(tree, vlan_node, &format!("route-target both {rt}"))?;
        }
        for rt in &vni.import_rts {
            if !both.contains(rt) {
                ios_family::add_line_f(tree, vlan_node, &format!("route-target import {rt}"))?;
            }
        }
        for rt in &vni.export_rts {
            if !both.contains(rt) {
                ios_family::add_line_f(tree, vlan_node, &format!("route-target export {rt}"))?;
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
        let bgp_id = ios_family::add_line_f(tree, tree.root, &format!("router bgp {local_as}"))?;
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
                ios_family::add_line_f(tree, parent_id, &format!("router-id {rid}"))?;
            }
            if let Some(cid) = proc.confederation_id {
                ios_family::add_line_f(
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
                ios_family::add_line_f(
                    tree,
                    parent_id,
                    &format!("bgp confederation peers {peers}"),
                )?;
            }
            for dyn_range in &proc.dynamic_peer_ranges {
                ios_family::add_line_f(
                    tree,
                    parent_id,
                    &format!(
                        "bgp listen range {} peer-group {}",
                        dyn_range.listen_range, dyn_range.peer_group
                    ),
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
                ios_family::add_line_f(
                    tree,
                    parent_id,
                    &format!("bgp default local-preference {lp}"),
                )?;
            }
            if proc.distance_ebgp.is_some()
                || proc.distance_ibgp.is_some()
                || proc.distance_local.is_some()
            {
                let ebgp = proc.distance_ebgp.unwrap_or(20);
                let ibgp = proc.distance_ibgp.unwrap_or(200);
                let local = proc.distance_local.unwrap_or(200);
                ios_family::add_line_f(
                    tree,
                    parent_id,
                    &format!("distance bgp {ebgp} {ibgp} {local}"),
                )?;
            }
            if let Some(mp) = proc.maximum_paths {
                ios_family::add_line_f(tree, parent_id, &format!("maximum-paths {mp}"))?;
            }
            if let Some(mp) = proc.maximum_paths_ibgp {
                ios_family::add_line_f(tree, parent_id, &format!("maximum-paths ibgp {mp}"))?;
            }
            if let Some(mp) = proc.maximum_paths_eibgp {
                ios_family::add_line_f(tree, parent_id, &format!("maximum-paths eibgp {mp}"))?;
            }
            for agg in &proc.aggregates {
                let mut line = format!("aggregate-address {}", agg.prefix);
                if agg.summary_only {
                    line.push_str(" summary-only");
                }
                if proc.advertise_only_aggregates.contains(&agg.prefix) {
                    line.push_str(" advertise-only");
                }
                ios_family::add_line_f(tree, parent_id, &line)?;
            }
            for pg in proc.peer_groups.values() {
                ios_family::emit_bgp_peer_group(tree, parent_id, pg, IosDialect::AristaEos)?;
            }
            for nbr in proc.neighbors.values() {
                let pg = nbr
                    .peer_group
                    .as_deref()
                    .and_then(|name| proc.peer_groups.get(name));
                ios_family::emit_bgp_neighbor(tree, parent_id, nbr, pg, IosDialect::AristaEos)?;
            }
            for prefix in &proc.networks {
                let line = proc.network_policies.get(prefix).map_or_else(
                    || format!("network {prefix}"),
                    |rm| format!("network {prefix} route-map {rm}"),
                );
                ios_family::add_line_f(tree, parent_id, &line)?;
            }
            if proc.redistribute_connected {
                let line = proc.redistribute_connected_policy.as_ref().map_or_else(
                    || "redistribute connected".to_string(),
                    |rm| format!("redistribute connected route-map {rm}"),
                );
                ios_family::add_line_f(tree, parent_id, &line)?;
            }
            if proc.redistribute_static {
                let line = proc.redistribute_static_policy.as_ref().map_or_else(
                    || "redistribute static".to_string(),
                    |rm| format!("redistribute static route-map {rm}"),
                );
                ios_family::add_line_f(tree, parent_id, &line)?;
            }
            if proc.redistribute_ospf {
                let line = proc.redistribute_ospf_policy.as_ref().map_or_else(
                    || "redistribute ospf".to_string(),
                    |rm| format!("redistribute ospf route-map {rm}"),
                );
                ios_family::add_line_f(tree, parent_id, &line)?;
            }
            if proc.redistribute_rip {
                let line = proc.redistribute_rip_policy.as_ref().map_or_else(
                    || "redistribute rip".to_string(),
                    |rm| format!("redistribute rip route-map {rm}"),
                );
                ios_family::add_line_f(tree, parent_id, &line)?;
            }
            crate::ipv6_routing_codecs::emit_ios_eos_bgp_ipv6_af(
                tree, parent_id, proc, false, false,
            )?;
        }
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
            ios_family::push_ref(
                model.structure_references_mut(),
                StructureKind::Vrf,
                *vrf_name,
                format!("router isis {tag} vrf"),
                text,
            );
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
        && let Some(level) = ios_family::parse_isis_level(lvl_s.trim())
    {
        proc.level = level;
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
        let isis_id = ios_family::add_line_f(tree, tree.root, &header)?;
        if let Some(net) = &proc.net_address {
            ios_family::add_line_f(tree, isis_id, &format!("net {net}"))?;
        }
        if proc.level != IsisLevel::Level1_2 {
            ios_family::add_line_f(
                tree,
                isis_id,
                &format!(
                    "is-type {}",
                    ios_family::format_isis_level(proc.level, false)
                ),
            )?;
        }
        if proc.passive_interface_default {
            tree.add_child(isis_id, "passive-interface default", false, false)?;
        }
        for iface in &proc.passive_interfaces {
            ios_family::add_line_f(tree, isis_id, &format!("passive-interface {iface}"))?;
        }
        for iface in &proc.active_interfaces {
            ios_family::add_line_f(tree, isis_id, &format!("no passive-interface {iface}"))?;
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
                        ios_family::push_ref(
                            model.structure_references_mut(),
                            StructureKind::Vrf,
                            *vrf_name,
                            format!("aaa group server tacacs+ {group_name} server"),
                            line,
                        );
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
                        ios_family::push_ref(
                            model.structure_references_mut(),
                            StructureKind::Vrf,
                            *vrf_name,
                            format!("aaa group server tacacs+ {group_name} server"),
                            line,
                        );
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
#[allow(clippy::too_many_lines)]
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
            ios_family::push_ref(
                refs,
                StructureKind::Ipv4Acl,
                *acl,
                format!("interface {iface_name} ip nat source"),
                text,
            );
            ios_family::push_ref(
                refs,
                StructureKind::NatPool,
                *pool,
                format!("interface {iface_name} ip nat source pool"),
                text,
            );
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
            ios_family::push_ref(
                refs,
                StructureKind::Ipv4Acl,
                *acl,
                format!("interface {iface_name} ip nat source"),
                text,
            );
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
