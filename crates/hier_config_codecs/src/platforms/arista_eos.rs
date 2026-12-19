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
use hier_config_ir::isis::{IsisLevel, IsisProcess};
use hier_config_ir::primitives::{
    IpPrefix, IpProtocol, Ipv4Prefix, Ipv6Prefix, PortRange, TcpFlags, TtlMatch, format_dscp_value,
    parse_dscp_value,
};
use hier_config_ir::residual::ConsumedNodes;
use hier_config_ir::routing::{BgpOrigin, BgpPeerGroup, BgpProcess, OspfProcess, parse_ospf_area};
use hier_config_ir::schema::{
    AclAction, AclLine, DEFAULT_VRF, IpAccessList, Ipv6AccessList, Ipv6AclLine, NeutralConfig,
    NeutralInterface, NeutralVlan, NeutralVrf, RoutePolicy, RoutePolicyAction,
    RoutePolicyStatement, StaticRoute, StaticRouteNextHop, StructureId, StructureKind,
    StructureRef,
};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};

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
        ios_family::expand_vlan_ranges_in_place(&mut tree)?;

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

        let routed_vrfs = ipv4_routed_vrfs(&model);
        for (prefix, nodes) in [
            ("ip routing vrf", ip_routing_vrf_nodes),
            ("no ip routing vrf", no_ip_routing_vrf_nodes),
        ] {
            for (node_id, vrf_name) in nodes {
                let vrf = model
                    .vrfs
                    .entry(vrf_name.clone())
                    .or_insert_with(|| NeutralVrf {
                        name: vrf_name.clone(),
                        ..NeutralVrf::default()
                    });
                if prefix == "no ip routing vrf" {
                    vrf.ipv4_routing = Some(false);
                } else if !routed_vrfs.contains(&vrf_name) {
                    vrf.ipv4_routing = Some(true);
                }
                let ctx = format!("{prefix} {vrf_name}");
                ios_family::push_ref(
                    &mut Vec::new(),
                    StructureKind::Vrf,
                    vrf_name,
                    ctx.clone(),
                    &ctx,
                );
                consumed.mark(node_id);
            }
        }

        crate::qos_codecs::lower_qos_policy_maps(
            canonical_tree,
            &mut model,
            consumed,
            &mut Vec::new(),
        );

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
            Some(ios_family::EOS_IMPORT_LOCALPREF_PREFIX),
        )?;
        crate::ospf_vrf_codecs::emit_ios_eos_bfd_templates(&mut tree, model, false)?;
        emit_interfaces(&mut tree, model)?;
        emit_eos_vxlan(&mut tree, model)?;
        emit_eos_mlag(&mut tree, model)?;

        let routed_vrfs = ipv4_routed_vrfs(model);
        let root = tree.root;
        for (vrf_name, vrf) in &model.vrfs {
            if vrf.ipv4_routing == Some(false) {
                ios_family::add_line_f(&mut tree, root, &format!("no ip routing vrf {vrf_name}"))?;
            } else if vrf.ipv4_routing == Some(true) || routed_vrfs.contains(vrf_name) {
                ios_family::add_line_f(&mut tree, root, &format!("ip routing vrf {vrf_name}"))?;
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
        emit_static_routes(&mut tree, &model.routing.static_routes, vendor_ext)?;
        emit_policy_fwd(&mut tree, model)?;
        crate::qos_codecs::emit_qos_policy_maps(&mut tree, model, false, false)?;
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
    } else if let Some(rest) = text.strip_prefix("sflow vrf ")
        && let Some(canonical) = canonicalize_eos_sflow_vrf(rest)
    {
        tree.set_text(child_id, &canonical);
    }
}

fn canonicalize_eos_sflow_vrf(rest: &str) -> Option<String> {
    let toks: Vec<&str> = rest.split_whitespace().collect();
    if toks.len() >= 3 && toks[1].eq_ignore_ascii_case("destination") {
        if let Some(port) = toks.get(3).filter(|p| p.parse::<u16>().is_ok()) {
            Some(format!(
                "sflow destination {} {port} vrf {}",
                toks[2], toks[0]
            ))
        } else {
            Some(format!("sflow destination {} vrf {}", toks[2], toks[0]))
        }
    } else if toks.len() == 3 && toks[1].eq_ignore_ascii_case("source-interface") {
        Some(format!("sflow source-interface {}", toks[2]))
    } else {
        None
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
        matches!(
            t,
            "switchport mode access" | "switchport mode trunk" | "switchport mode dot1q-tunnel"
        )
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
            ios_family::canonicalize_ip_address_line_cow(text, rest.trim(), true)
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
    ios_family::canonicalize_cidr_static_route_line_cow(
        text,
        IosDialect::AristaEos,
        canonicalize_eos_interface_name_cow,
        None,
        None,
    )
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
        if node.is_leaf() && lower_static_route(false, rest.trim(), text, model, vendor_ext) {
            consumed.mark(child_id);
        }
    } else if let Some(rest) = text.strip_prefix("ipv6 route ") {
        if node.is_leaf() && lower_static_route(true, rest.trim(), text, model, vendor_ext) {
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
    } else if ios_family::lower_policy_list_root(
        tree,
        child_id,
        is_leaf,
        text,
        IosDialect::AristaEos,
        model,
        consumed,
    ) {
        // Handled by shared policy-list root lowering.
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
    let vrf = model
        .vrfs
        .entry(vrf_name.to_string())
        .or_insert_with(|| NeutralVrf {
            name: vrf_name.to_string(),
            ..NeutralVrf::default()
        });

    if tree.arena[node_id].children.is_empty() {
        consumed.mark(node_id);
        return;
    }

    for (child_id, text, is_leaf) in ios_family::child_nodes(tree, node_id) {
        if !is_leaf {
            continue;
        }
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

fn apply_eos_vlan_leaf(text: &str, vlan_ids: &[u16], model: &mut NeutralConfig) -> bool {
    if let Some(name) = text.strip_prefix("name ") {
        let name_str = name.trim().to_string();
        for &vlan_id in vlan_ids {
            if let Some(vlan) = model.switching_mut().vlans.get_mut(&vlan_id) {
                vlan.name = Some(name_str.clone());
            }
        }
        return true;
    }
    if matches!(text, "state suspend" | "state active") {
        let active = text == "state active";
        for &vlan_id in vlan_ids {
            if let Some(vlan) = model.switching_mut().vlans.get_mut(&vlan_id) {
                vlan.active = Some(active);
            }
        }
        return true;
    }
    if let Some(tg_name) = text.strip_prefix("trunk group ").map(str::trim)
        && !tg_name.is_empty()
    {
        for &vlan_id in vlan_ids {
            if let Some(vlan) = model.switching_mut().vlans.get_mut(&vlan_id) {
                let groups = &mut vlan.extensions_mut().trunk_groups;
                if !groups.iter().any(|g| g == tg_name) {
                    groups.push(tg_name.to_string());
                }
            }
        }
        return true;
    }
    false
}

fn lower_vlan_stanza(
    tree: &Tree,
    node_id: NodeId,
    rest: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let vlan_ids: Vec<u16> = if let Ok(vlan_id) = rest.parse::<u16>() {
        if vlan_id == 0 || vlan_id > 4094 {
            return;
        }
        vec![vlan_id]
    } else if (rest.contains(',') || rest.contains('-'))
        && let Some(ids) = parse_vlan_list(rest)
        && !ids.is_empty()
    {
        ids.into_iter().collect()
    } else {
        return;
    };
    for &vlan_id in &vlan_ids {
        model
            .switching_mut()
            .vlans
            .entry(vlan_id)
            .or_insert_with(|| NeutralVlan::new(vlan_id));
    }
    if tree.arena[node_id].children.is_empty() {
        consumed.mark(node_id);
        return;
    }
    let mut all_consumed = true;
    for (child_id, text, is_leaf) in ios_family::child_nodes(tree, node_id) {
        if is_leaf && apply_eos_vlan_leaf(text, &vlan_ids, model) {
            consumed.mark(child_id);
        } else {
            all_consumed = false;
        }
    }
    if all_consumed {
        consumed.mark(node_id);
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
    let iface = model
        .interfaces
        .entry(name.clone())
        .or_insert_with(|| NeutralInterface::new(&name));
    if tree.arena[node_id].children.is_empty() {
        consumed.mark(node_id);
        return;
    }
    let (mut refs, mut mlag_id, mut pim_local_if, mut pending_nat_rules) =
        (Vec::new(), None, None, Vec::new());
    for (child_id, text, is_leaf) in ios_family::child_nodes(tree, node_id) {
        if !is_leaf {
            continue;
        }
        if lower_interface_leaf(text, &name, iface, &mut refs)
            || lower_eos_interface_nat_line(text, &name, &mut pending_nat_rules, &mut refs)
        {
            consumed.mark(child_id);
        } else if let Some(val) = text
            .strip_prefix("pim ipv4 local-interface ")
            .map(str::trim)
            && !val.is_empty()
        {
            pim_local_if = Some(val.to_string());
            consumed.mark(child_id);
        } else if let Some(id) = ios_family::strip_parse::<u32>(text, "mlag ") {
            mlag_id = Some(id);
            consumed.mark(child_id);
        } else if let Some(cost) = ios_family::strip_parse::<u32>(text, "ip ospf cost ") {
            pending_ospf_costs.push((name.clone(), cost, child_id));
        } else if let Some(area) = text
            .strip_prefix("ip ospf area ")
            .and_then(|s| parse_ospf_area(s.trim()))
        {
            pending_ospf_areas.push((name.clone(), area, child_id));
        }
    }
    model.security_mut().nat_rules.extend(pending_nat_rules);
    if let Some(li) = pim_local_if {
        model
            .multicast_mut()
            .interface_mut(&name)
            .pim_local_interface = Some(li);
    }
    if let Some(id) = mlag_id {
        model
            .switching_mut()
            .mlag
            .get_or_insert_with(hier_config_ir::MlagDomain::default)
            .member_lags
            .insert(id, name);
    }
}

fn lower_interface_leaf(
    text: &str,
    iface_name: &str,
    iface: &mut NeutralInterface,
    refs: &mut Vec<StructureRef>,
) -> bool {
    ios_family::lower_interface_l3_leaf(text, iface_name, iface, refs, IosDialect::AristaEos)
        || ios_family::lower_interface_isis(text, iface, IosDialect::AristaEos)
        || crate::mpls_codecs::lower_ios_eos_mpls_interface_leaf(text, iface)
        || lower_fhrp_line(text, iface)
        || lower_tunnel_line(text, iface)
        || lower_vlan_rewrite_line(text, iface)
        || lower_stp_interface_line(text, iface)
        || ios_family::lower_interface_l2_and_acl_leaf(
            text,
            iface_name,
            iface,
            refs,
            IosDialect::AristaEos,
        )
        || ios_family::lower_interface_services_leaf(text, iface, IosDialect::AristaEos)
}

fn lower_static_route(
    is_v6: bool,
    rest: &str,
    full_line: &str,
    model: &mut NeutralConfig,
    vendor_ext: &mut Option<Box<hier_config_ir::VendorExtension>>,
) -> bool {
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

    let Some((admin_distance, tag, track_id, route_name)) = parse_route_suffix(&tokens[idx..])
    else {
        return false;
    };

    if vrf != DEFAULT_VRF {
        ios_family::push_ref(
            &mut Vec::new(),
            StructureKind::Vrf,
            &vrf,
            format!("static_route {prefix} vrf"),
            full_line,
        );
    }

    let route = StaticRoute {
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
    };
    if let Some(name) = route_name {
        store_eos_route_name(&route, name, vendor_ext);
    }
    model.routing.static_routes.push(route);
    true
}

fn store_eos_route_name(
    route: &StaticRoute,
    name: String,
    vendor_ext: &mut Option<Box<hier_config_ir::VendorExtension>>,
) {
    if let Ok(base) = ios_family::format_cidr_static_route(route, IosDialect::AristaEos) {
        vendor_ext
            .get_or_insert_with(|| {
                Box::new(hier_config_ir::VendorExtension::for_platform(
                    Platform::AristaEos,
                ))
            })
            .data_mut()
            .extra_attributes
            .insert(format!("static_route_name:{base}"), name);
    }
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

type ParsedRouteSuffix = (Option<u8>, Option<u32>, Option<u32>, Option<String>);

fn parse_route_suffix(tokens: &[&str]) -> Option<ParsedRouteSuffix> {
    let mut admin_distance = None;
    let mut tag = None;
    let mut track_id = None;
    let mut route_name = None;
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
        } else if tokens[i] == "name" && route_name.is_none() {
            let (name, used) = ios_family::parse_route_name_tokens(&tokens[i + 1..])?;
            route_name = Some(name);
            i += 1 + used;
        } else if let Ok(ad) = tokens[i].parse::<u8>()
            && admin_distance.is_none()
        {
            admin_distance = Some(ad);
            i += 1;
        } else {
            return None;
        }
    }
    Some((admin_distance, tag, track_id, route_name))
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
    if is_v6 {
        ios_family::lower_ipv6_acl_stanza_with(
            tree,
            node_id,
            acl_name,
            model,
            consumed,
            parse_eos_ipv6_acl_line,
        );
    } else {
        ios_family::lower_ipv4_acl_stanza_with(
            tree,
            node_id,
            acl_name,
            model,
            consumed,
            parse_eos_ipv4_acl_line,
        );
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

fn parse_eos_v4_endpoint_or_group(
    tokens: &[&str],
    idx: &mut usize,
) -> Option<(Option<Ipv4Prefix>, Option<String>)> {
    if let Some(grp) = parse_acl_network_object_group(tokens, idx) {
        Some((None, Some(grp)))
    } else {
        Some((parse_ipv4_acl_addr(tokens, idx)?, None))
    }
}

fn parse_eos_ipv4_acl_line(text: &str) -> Option<AclLine> {
    let tokens: Vec<&str> = text.split_whitespace().collect();
    let (sequence, mut idx) = ios_family::parse_acl_sequence(&tokens);
    let action = ios_family::parse_acl_action(tokens.get(idx)?)?;
    idx += 1;

    let (protocol, service_object_group) =
        if let Some(svc_grp) = parse_acl_service_object_group(&tokens, &mut idx) {
            (IpProtocol::Any, Some(svc_grp))
        } else {
            let p = tokens.get(idx)?.parse::<IpProtocol>().ok()?;
            idx += 1;
            (p, None)
        };

    let (src_prefix, src_object_group) = parse_eos_v4_endpoint_or_group(&tokens, &mut idx)?;
    let src_ports = parse_acl_port_clause(&tokens, &mut idx)?;
    let (dst_prefix, dst_object_group) = parse_eos_v4_endpoint_or_group(&tokens, &mut idx)?;
    let dst_ports = parse_acl_port_clause(&tokens, &mut idx)?;
    let tail = parse_acl_tail_options(&tokens[idx..])?;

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
    let (sequence, mut idx) = ios_family::parse_acl_sequence(&tokens);
    let action = ios_family::parse_acl_action(tokens.get(idx)?)?;
    idx += 1;

    let protocol = tokens.get(idx)?.parse::<IpProtocol>().ok()?;
    idx += 1;

    let src_prefix = ios_family::parse_v6_endpoint(&tokens, &mut idx).ok()?;
    let src_ports = parse_acl_port_clause(&tokens, &mut idx)?;
    let dst_prefix = ios_family::parse_v6_endpoint(&tokens, &mut idx).ok()?;
    let dst_ports = parse_acl_port_clause(&tokens, &mut idx)?;
    let tail = parse_acl_tail_options(&tokens[idx..])?;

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

#[allow(clippy::option_option)]
fn parse_ipv4_acl_addr(tokens: &[&str], idx: &mut usize) -> Option<Option<Ipv4Prefix>> {
    if let Ok(ep) = ios_family::parse_v4_endpoint(tokens, idx) {
        return Some(ep);
    }
    let addr = tokens.get(*idx)?.parse::<Ipv4Addr>().ok()?;
    let wildcard = tokens.get(*idx + 1)?.parse::<Ipv4Addr>().ok()?;
    let prefix_len = wildcard_to_prefix_len(wildcard)?;
    let prefix = Ipv4Prefix::new(addr, prefix_len).ok()?;
    *idx += 2;
    Some(Some(prefix))
}

fn parse_acl_port_clause(tokens: &[&str], idx: &mut usize) -> Option<Vec<PortRange>> {
    let Some(&op) = tokens.get(*idx) else {
        return Some(Vec::new());
    };
    if !matches!(op, "eq" | "range" | "lt" | "gt") {
        return Some(Vec::new());
    }
    let before = *idx;
    let parsed = ios_family::parse_port_matcher(tokens, idx);
    (*idx > before).then_some(parsed)
}

fn parse_acl_ttl_clause(tokens: &[&str], i: usize) -> Option<(TtlMatch, usize)> {
    let op = *tokens.get(i + 1)?;
    let a = tokens.get(i + 2)?.parse::<u8>().ok()?;
    match op {
        "eq" => Some((TtlMatch::eq(a), 3)),
        "neq" => Some((TtlMatch::neq(a), 3)),
        "gt" => Some((TtlMatch::gt(a)?, 3)),
        "lt" => Some((TtlMatch::lt(a)?, 3)),
        "range" => Some((
            TtlMatch::range(a, tokens.get(i + 3)?.parse::<u8>().ok()?)?,
            4,
        )),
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
        if let Some(bit) = ios_family::tcp_flag_token_bit(tok) {
            tcp_bits |= bit;
            i += 1;
            continue;
        }
        match tok {
            "log" => log = true,
            "tracked" => tracked = true,
            "dscp" => {
                let d = parse_dscp_value(tokens.get(i + 1)?)?;
                if !dscps.contains(&d) {
                    dscps.push(d);
                }
                i += 1;
            }
            "ttl" | "hop-limit" => {
                let (parsed_ttl, step) = parse_acl_ttl_clause(tokens, i)?;
                ttl = Some(parsed_ttl);
                i += step - 1;
            }
            "echo" => icmp_type = Some(8),
            "echo-reply" => icmp_type = Some(0),
            other => {
                let num = other.parse::<u8>().ok()?;
                if icmp_type.is_none() {
                    icmp_type = Some(num);
                } else if icmp_code.is_none() {
                    icmp_code = Some(num);
                } else {
                    return None;
                }
            }
        }
        i += 1;
    }

    Some(AclTailOptions {
        tcp_flags: (tcp_bits != 0).then(|| TcpFlags::require_all(tcp_bits)),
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
            ios_family::add_line_f(tree, parent, &format_eos_ipv4_acl_line(line))?;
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
            ios_family::add_line_f(tree, parent, &format_eos_ipv6_acl_line(line))?;
        }
    }
    Ok(())
}

fn format_eos_endpoint<T: std::fmt::Display>(prefix: Option<T>, obj_group: Option<&str>) -> String {
    obj_group.map_or_else(
        || prefix.map_or_else(|| "any".to_string(), |p| p.to_string()),
        |grp| format!("object-group {grp}"),
    )
}

fn format_eos_ipv4_acl_line(line: &AclLine) -> String {
    format_eos_acl_line_parts(
        line.sequence,
        line.action,
        line.service_object_group.as_deref(),
        line.protocol,
        "ip",
        format_eos_endpoint(line.src_prefix, line.src_object_group.as_deref()),
        &line.src_ports,
        format_eos_endpoint(line.dst_prefix, line.dst_object_group.as_deref()),
        &line.dst_ports,
        line.tcp_flags,
        line.icmp_type,
        line.icmp_code,
        &line.dscps,
        line.ttl,
        line.tracked,
        false,
        line.log,
    )
}

fn format_eos_ipv6_acl_line(line: &Ipv6AclLine) -> String {
    format_eos_acl_line_parts(
        line.sequence,
        line.action,
        None,
        line.protocol,
        "ipv6",
        format_eos_endpoint(line.src_prefix, None),
        &line.src_ports,
        format_eos_endpoint(line.dst_prefix, None),
        &line.dst_ports,
        line.tcp_flags,
        line.icmp_type,
        line.icmp_code,
        &line.dscps,
        line.ttl,
        line.tracked,
        true,
        line.log,
    )
}

#[allow(clippy::too_many_arguments, clippy::fn_params_excessive_bools)]
fn format_eos_acl_line_parts(
    sequence: Option<u32>,
    action: AclAction,
    service_object_group: Option<&str>,
    protocol: IpProtocol,
    any_proto: &str,
    src: String,
    src_ports: &[PortRange],
    dst: String,
    dst_ports: &[PortRange],
    tcp_flags: Option<TcpFlags>,
    icmp_type: Option<u8>,
    icmp_code: Option<u8>,
    dscps: &[u8],
    ttl: Option<TtlMatch>,
    tracked: bool,
    is_v6: bool,
    log: bool,
) -> String {
    let mut parts = Vec::with_capacity(14);
    if let Some(seq) = sequence {
        parts.push(seq.to_string());
    }
    parts.push(ios_family::format_acl_action(action).to_string());
    parts.push(service_object_group.map_or_else(
        || match protocol {
            IpProtocol::Any => any_proto.to_string(),
            other => other.to_string(),
        },
        |grp| format!("object-group {grp}"),
    ));
    parts.push(src);
    ios_family::append_port_tokens(&mut parts, src_ports);
    parts.push(dst);
    ios_family::append_port_tokens(&mut parts, dst_ports);
    if let Some(flags) = tcp_flags {
        ios_family::append_tcp_flag_tokens(&mut parts, flags, true);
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
    parts.join(" ")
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

fn emit_interfaces(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    for iface in model.interfaces.values() {
        let parent = ios_family::add_line_f(tree, tree.root, &format!("interface {}", iface.name))?;
        emit_interface_l2_and_general(tree, parent, iface)?;
        ios_family::emit_interface_l3_and_acls(tree, parent, iface, IosDialect::AristaEos)?;
        if let Some(donor) = iface.unnumbered_donor() {
            ios_family::add_line_f(tree, parent, &format!("ip address unnumbered {donor}"))?;
        }
        if iface
            .l3
            .as_deref()
            .is_some_and(|l3| l3.ipv4_forwarding_enabled)
        {
            ios_family::add_line_f(tree, parent, "ipv6 enable")?;
        }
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
        if let Some(li) = model
            .multicast()
            .and_then(|mc| mc.interfaces.get(&iface.name))
            .and_then(|i| i.pim_local_interface.as_deref())
        {
            ios_family::add_line_f(tree, parent, &format!("pim ipv4 local-interface {li}"))?;
        }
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
    let mut e = ios_family::Emitter::new(tree, false);
    e.opt_str(parent, iface.description.as_deref(), "description")?;
    e.opt_str(parent, iface.vrf(), "vrf")?;
    e.opt(parent, iface.mtu, "mtu")?;
    ios_family::emit_interface_switchport_and_bundle(
        e.tree,
        parent,
        iface,
        false,
        IosDialect::AristaEos,
    )?;
    emit_vlan_rewrite_line(e.tree, parent, iface, false)?;
    emit_fhrp_lines(e.tree, parent, iface, true)?;
    emit_tunnel_lines(e.tree, parent, iface)?;
    emit_stp_interface_lines(e.tree, parent, iface)?;
    emit_eos_interface_services(e.tree, parent, iface)
}

fn emit_eos_interface_services(
    tree: &mut Tree,
    parent: NodeId,
    iface: &NeutralInterface,
) -> Result<(), RenderError> {
    let Some(svc) = iface.services() else {
        return Ok(());
    };
    let mut e = ios_family::Emitter::new(tree, false);
    for helper in &svc.dhcp_helpers {
        let line = match &helper.source_interface {
            Some(si) => format!("ip helper-address {} source-interface {si}", helper.address),
            None => format!("ip helper-address {}", helper.address),
        };
        e.line(parent, &line)?;
    }
    if let Some(enabled) = svc.sflow_enabled {
        e.line(
            parent,
            if enabled {
                "sflow enable"
            } else {
                "no sflow enable"
            },
        )?;
    }
    e.opt_str(parent, svc.speed.as_deref(), "speed")?;
    e.opt_str(
        parent,
        svc.lacp_fallback_mode.as_deref(),
        "port-channel lacp fallback",
    )?;
    e.opt(
        parent,
        svc.lacp_fallback_timeout,
        "port-channel lacp fallback timeout",
    )?;
    for (kind, lvl) in &svc.storm_control {
        e.line(parent, &format!("storm-control {kind} level {lvl}"))?;
    }
    Ok(())
}

fn emit_static_routes(
    tree: &mut Tree,
    routes: &[StaticRoute],
    vendor_ext: Option<&hier_config_ir::VendorExtension>,
) -> Result<(), RenderError> {
    for route in routes {
        let base = ios_family::format_cidr_static_route(route, IosDialect::AristaEos)?;
        let route_name = vendor_ext
            .and_then(|ext| {
                ext.data()
                    .extra_attributes
                    .get(&format!("static_route_name:{base}"))
            })
            .map(String::as_str);
        let line = ios_family::format_cidr_static_route_with_name(
            route,
            IosDialect::AristaEos,
            route_name,
        )?;
        ios_family::add_line_f(tree, tree.root, &line)?;
    }
    Ok(())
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
                &mut Vec::new(),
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
    let mut evpn_activated_pgs: Vec<String> = Vec::new();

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
                &mut Vec::new(),
                consumed,
                false,
            );
            continue;
        }
        if child_text == "address-family evpn" {
            lower_eos_bgp_evpn_af(
                tree,
                cid,
                &mut default_proc,
                &mut evpn_activated_pgs,
                consumed,
            );
            continue;
        }
        if matches!(
            child_text,
            "address-family ipv4" | "address-family ipv4 unicast"
        ) {
            lower_eos_bgp_ipv4_af_children(tree, cid, &mut default_proc, model, consumed);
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
        if child.is_leaf() && lower_eos_bgp_child(child_text, &mut default_proc, &mut Vec::new()) {
            consumed.mark(cid);
        }
    }

    for pg_name in &evpn_activated_pgs {
        for nbr in default_proc.neighbors.values_mut() {
            if nbr.peer_group.as_deref() == Some(pg_name.as_str()) && nbr.activated.is_none() {
                nbr.activated = Some(true);
            }
        }
    }
    default_proc.resolve_peer_group_inheritance();
    resolve_eos_vrf_bgp_peer_groups(&default_proc, &mut vrf_procs);

    model.routing.bgp_processes.push(default_proc);
    model.routing.bgp_processes.extend(vrf_procs.into_values());
}

fn lower_eos_bgp_evpn_af(
    tree: &Tree,
    af_id: NodeId,
    default_proc: &mut BgpProcess,
    evpn_activated_pgs: &mut Vec<String>,
    consumed: &mut ConsumedNodes,
) {
    let mut all_ok = true;
    for af_cid in tree.arena[af_id].children.iter() {
        let af_text = tree.arena[af_cid].text.trim();
        let toks: Vec<&str> = af_text.split_whitespace().collect();
        if let ["neighbor", peer_s, "activate"] = toks.as_slice() {
            if let Ok(ip) = peer_s.parse::<IpAddr>() {
                default_proc
                    .neighbors
                    .entry(ip)
                    .or_insert_with(|| hier_config_ir::BgpNeighbor::new(ip))
                    .activated = Some(true);
                consumed.mark(af_cid);
            } else {
                default_proc
                    .peer_groups
                    .entry((*peer_s).to_string())
                    .or_insert_with(|| BgpPeerGroup::new(*peer_s));
                evpn_activated_pgs.push((*peer_s).to_string());
                all_ok = false;
            }
        } else {
            all_ok = false;
        }
    }
    if all_ok {
        consumed.mark(af_id);
    }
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
        &mut Vec::new(),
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
    for (vrf_cid, vc_text, is_leaf) in ios_family::child_nodes(tree, cid) {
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
                &mut Vec::new(),
                consumed,
                false,
            );
        } else if is_leaf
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
        } else if is_leaf && lower_eos_bgp_child(vc_text, vrf_proc, &mut Vec::new()) {
            consumed.mark(vrf_cid);
        }
    }
    crate::ospf_vrf_codecs::lower_eos_bgp_vrf_route_targets(tree, cid, vrf_name, model, consumed);
}

fn lower_eos_bgp_ipv4_af_children(
    tree: &Tree,
    af_node: NodeId,
    proc: &mut BgpProcess,
    _model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let all_ok = ios_family::lower_children_with(tree, af_node, consumed, |_, text, is_leaf, _| {
        is_leaf && lower_eos_bgp_child(text, proc, &mut Vec::new())
    });
    if all_ok {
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
    _local_as: u32,
    vlan_id: u16,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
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

    let all_consumed =
        ios_family::lower_children_with(tree, vlan_node_id, consumed, |_, text, is_leaf, _| {
            if !is_leaf {
                return false;
            }
            if let Some(rd) = text.strip_prefix("rd ").map(str::trim)
                && !rd.is_empty()
            {
                vni_cfg.route_distinguisher = Some(rd.to_string());
                true
            } else if let Some(rt) = text.strip_prefix("route-target both ").map(str::trim)
                && !rt.is_empty()
            {
                vni_cfg.import_rts.insert(rt.to_string());
                vni_cfg.export_rts.insert(rt.to_string());
                true
            } else if let Some(rt) = text.strip_prefix("route-target import ").map(str::trim)
                && !rt.is_empty()
            {
                vni_cfg.import_rts.insert(rt.to_string());
                true
            } else if let Some(rt) = text.strip_prefix("route-target export ").map(str::trim)
                && !rt.is_empty()
            {
                vni_cfg.export_rts.insert(rt.to_string());
                true
            } else {
                text == "redistribute learned"
            }
        });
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
                    enabled: None,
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
    ios_family::lower_bgp_neighbor_line(rest, full_line, IosDialect::AristaEos, proc, refs)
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
            ios_family::emit_bgp_process_knobs(tree, parent_id, proc, IosDialect::AristaEos)?;
            ios_family::emit_bgp_maximum_paths(tree, parent_id, proc, IosDialect::AristaEos)?;
            ios_family::emit_bgp_aggregates(tree, parent_id, proc, IosDialect::AristaEos)?;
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
            ios_family::emit_bgp_networks(tree, parent_id, proc, IosDialect::AristaEos)?;
            ios_family::emit_bgp_redistributions(
                tree,
                parent_id,
                proc,
                IosDialect::AristaEos,
                None,
                None,
            )?;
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
                &mut Vec::new(),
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
    if ios_family::lower_isis_child_common(child, IosDialect::AristaEos, proc, model) {
        return true;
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
    let mut e = ios_family::Emitter::new(tree, false);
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
        let isis_id = e.line(e.tree.root, &header)?;
        e.opt(isis_id, proc.net_address.as_ref(), "net")?;
        if proc.level != IsisLevel::Level1_2 {
            e.line(
                isis_id,
                &format!(
                    "is-type {}",
                    ios_family::format_isis_level(proc.level, false)
                ),
            )?;
        }
        e.flag(
            isis_id,
            proc.passive_interface_default,
            "passive-interface default",
        )?;
        for iface in &proc.passive_interfaces {
            e.line(isis_id, &format!("passive-interface {iface}"))?;
        }
        for iface in &proc.active_interfaces {
            e.line(isis_id, &format!("no passive-interface {iface}"))?;
        }
        e.flags(
            isis_id,
            &[
                (proc.redistribute_connected, "redistribute connected"),
                (proc.redistribute_static, "redistribute static"),
            ],
        )?;
    }
    Ok(())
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
        let name = format!("{}{lp}", ios_family::EOS_IMPORT_LOCALPREF_PREFIX);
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
        .strip_prefix(ios_family::EOS_IMPORT_LOCALPREF_PREFIX)?
        .parse()
        .ok()
}

/// Populates `model.aaa_servers` and VRF structure references from EOS
/// `aaa group server tacacs+ <group>` (`server <ip> [vrf <vrf>]`) and
/// `tacacs-server host <ip> [vrf <vrf>]` directives (#8156).
fn lower_eos_tacacs_vrf_refs(tree: &Tree, model: &mut NeutralConfig, consumed: &mut ConsumedNodes) {
    fn add_tacacs_server(
        model: &mut NeutralConfig,
        group_name: &str,
        addr: &str,
        vrf_opt: Option<&str>,
    ) {
        let grp = model
            .management_mut()
            .aaa
            .server_groups
            .entry(group_name.to_string())
            .or_insert_with(|| hier_config_ir::AaaServerGroup {
                name: group_name.to_string(),
                protocol: hier_config_ir::AaaGroupProtocol::TacacsPlus,
                vrf: vrf_opt.map(ToString::to_string),
                source_iface: None,
                servers: Vec::new(),
            });
        if grp.vrf.is_none()
            && let Some(v) = vrf_opt
        {
            grp.vrf = Some(v.to_string());
        }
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
                        add_tacacs_server(model, group_name, addr, None);
                        consumed.mark(cid);
                    }
                    ["server", addr, "vrf", vrf_name, rest @ ..] => {
                        ios_family::push_ref(
                            &mut Vec::new(),
                            StructureKind::Vrf,
                            *vrf_name,
                            format!("aaa group server tacacs+ {group_name} server"),
                            line,
                        );
                        add_tacacs_server(model, group_name, addr, Some(vrf_name));
                        if rest.is_empty() {
                            consumed.mark(cid);
                        } else {
                            all_children_clean = false;
                        }
                    }
                    _ => all_children_clean = false,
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
                    ios_family::push_ref(
                        &mut Vec::new(),
                        StructureKind::Vrf,
                        vrf_name,
                        "tacacs-server host vrf".to_string(),
                        text,
                    );
                }
                add_tacacs_server(model, "tacacs+", addr, vrf_opt);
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
    let base = |name: String, kind: hier_config_ir::NatKind| hier_config_ir::NatRule {
        name,
        direction: hier_config_ir::NatDirection::Source,
        kind,
        match_acl: None,
        match_prefix: None,
        translated_prefix: None,
        ip_protocol: None,
        match_port: None,
        translated_port: None,
        pool_name: None,
        interface: Some(iface_name.to_string()),
        vrf: None,
        overload: false,
        match_route_map: None,
        reversible: false,
    };
    match tokens.as_slice() {
        ["dynamic", "access-list", acl, "pool", pool]
        | ["dynamic", "access-list", acl, "pool", pool, "overload"] => {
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
            let mut rule = base(
                format!("eos_snat_pool_{iface_name}_{rule_idx}"),
                hier_config_ir::NatKind::DynamicPool,
            );
            rule.match_acl = Some((*acl).to_string());
            rule.pool_name = Some((*pool).to_string());
            rule.overload = tokens.last() == Some(&"overload");
            nat_rules.push(rule);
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
            let mut rule = base(
                format!("eos_snat_iface_{iface_name}_{rule_idx}"),
                hier_config_ir::NatKind::DynamicPool,
            );
            rule.match_acl = Some((*acl).to_string());
            rule.overload = true;
            nat_rules.push(rule);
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
            let mut rule = base(
                format!("eos_snat_static_{iface_name}_{rule_idx}"),
                hier_config_ir::NatKind::Static,
            );
            rule.match_prefix = Some(IpPrefix::V4(match_p));
            rule.translated_prefix = Some(IpPrefix::V4(trans_p));
            nat_rules.push(rule);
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
