//! Bidirectional vendor-neutral codec for Cisco IOS-XR (`Platform::CiscoXr`).
//!
//! Covers hostname, VRFs (`vrf <name>`), physical/subinterface/bundle/loopback
//! interfaces, IPv4/IPv6 addresses, dot1q subinterface encapsulation,
//! `Bundle-Ether` membership, `router static` (global and per-VRF IPv4/IPv6),
//! and `ipv4 access-list` / `ipv6 access-list` definitions.

use crate::platforms::ios_family::{
    self, IosDialect, copy_children_verbatim, extract_bundle_number, mask_to_prefix_len,
};
use crate::policy_fwd::{
    emit_policy_fwd, lower_interface_pbr_leaf, lower_policy_fwd_top_node, synthesize_pbr_policies,
};
use hier_config_core::{NodeId, Platform, Tree};
use hier_config_ir::bfd::InterfaceBfdConfig;
use hier_config_ir::codec::{LowerError, PlatformCodec, RenderError};
use hier_config_ir::isis::{
    IsisFlexAlgo, IsisInterfaceConfig, IsisLevel, IsisMetricStyle, IsisNetAddress, IsisNetworkType,
    IsisProcess,
};
use hier_config_ir::primitives::{IpPrefix, IpProtocol, Ipv4Prefix, Ipv6Prefix, parse_dscp_value};
use hier_config_ir::qos::{QosClassMap, QosClassMatchClause, QosClassMatchMode, QosMatchCriterion};
use hier_config_ir::residual::ConsumedNodes;
use hier_config_ir::routing::{
    AsPathAccessList, AsPathAccessListEntry, BgpNeighbor, BgpPeerGroup, BgpProcess, CommunityList,
    CommunityListEntry, OspfArea, OspfProcess, RouterIdSelectionOrder, TrackKind, TrackObject,
    format_ospf_area_dotted, parse_ospf_area,
};
use hier_config_ir::schema::{
    AclAction, DEFAULT_VRF, NeutralConfig, NeutralInterface, NeutralVrf, PrefixList,
    PrefixListEntry, RoutePolicy, RoutePolicyAction, RoutePolicyStatement, StaticRoute,
    StaticRouteNextHop, StructureId, StructureKind, StructureRef,
};
use hier_config_ir::vrf_leak::{
    OspfAdvancedConfig, OspfAreaType, OspfExternalMetricType, OspfNetworkType,
    OspfRedistributePolicy, OspfRedistributeSource,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr};

/// Bidirectional [`PlatformCodec`] implementation for Cisco IOS-XR.
#[derive(Debug, Clone, Copy, Default)]
pub struct CiscoXrCodec;

/// Shared static [`CiscoXrCodec`] instance registered for [`Platform::CiscoXr`].
pub static CISCO_XR_CODEC: CiscoXrCodec = CiscoXrCodec;

const ACL_SEQ_STEP: u32 = 10;

impl PlatformCodec for CiscoXrCodec {
    fn platform(&self) -> Platform {
        Platform::CiscoXr
    }

    crate::impl_management_and_vendor_ext_hooks!();

    fn canonicalize_tree(&self, tree: &Tree) -> Result<Tree, LowerError> {
        let mut out = Tree::new(tree.driver.clone());
        let root_children: Vec<NodeId> = tree.arena[tree.root].children.iter().collect();

        for child_id in root_children {
            let Some(node) = tree.get(child_id) else {
                continue;
            };
            let text = node.text.trim();
            if text.is_empty() {
                continue;
            }

            if let Some(rest) = text.strip_prefix("interface ") {
                let canonical_name = canonicalize_xr_interface_name(rest.trim());
                let header = format!("interface {canonical_name}");
                let new_parent = out.add_child(out.root, &header, false, false)?;
                canonicalize_interface_children(tree, child_id, &mut out, new_parent)?;
                continue;
            }

            if text.starts_with("ipv4 access-list ") || text.starts_with("ipv6 access-list ") {
                let new_parent = out.add_child(out.root, text, false, false)?;
                canonicalize_acl_children(
                    tree,
                    child_id,
                    &mut out,
                    new_parent,
                    text.starts_with("ipv6 "),
                )?;
                continue;
            }

            if text == "router static" {
                let new_parent = out.add_child(out.root, text, false, false)?;
                canonicalize_router_static_children(tree, child_id, &mut out, new_parent)?;
                continue;
            }

            let new_parent = out.add_child(out.root, text, false, false)?;
            copy_children_verbatim(tree, child_id, &mut out, new_parent)?;
        }

        Ok(out)
    }

    fn lower(
        &self,
        canonical_tree: &Tree,
        _vendor_ext: &mut Option<Box<hier_config_ir::VendorExtension>>,
        consumed: &mut ConsumedNodes,
    ) -> Result<NeutralConfig, LowerError> {
        let mut model = NeutralConfig::new();
        let root_children: Vec<NodeId> = canonical_tree.arena[canonical_tree.root]
            .children
            .iter()
            .collect();

        let param_rpl_templates = collect_xr_param_rpl_templates(canonical_tree, &root_children);
        let mut instantiated_rpl_templates = BTreeSet::new();
        let mut rpl = XrRplCtx {
            templates: &param_rpl_templates,
            instantiated: &mut instantiated_rpl_templates,
        };

        for &child_id in &root_children {
            lower_xr_root_node(canonical_tree, child_id, &mut rpl, &mut model, consumed);
        }
        finalize_xr_param_rpl_templates(canonical_tree, &rpl, &mut model, consumed);
        synthesize_pbr_policies(canonical_tree, &mut model, consumed);
        crate::qos_codecs::lower_qos_policy_maps(
            canonical_tree,
            &mut model,
            consumed,
            &mut Vec::new(),
        );

        Ok(model)
    }

    fn emit(
        &self,
        model: &NeutralConfig,
        vendor_ext: Option<&hier_config_ir::VendorExtension>,
    ) -> Result<Tree, RenderError> {
        let mut tree = Tree::for_platform(Platform::CiscoXr);

        if let Some(hostname) = &model.system.hostname {
            tree.add_child(tree.root, &format!("hostname {hostname}"), false, false)?;
        }

        ios_family::emit_vrfs(&mut tree, model, IosDialect::CiscoXr)?;
        if let Some(acls) = model.ipv4_acls() {
            ios_family::emit_cidr_ipv4_acls(&mut tree, acls, IosDialect::CiscoXr)?;
        }
        if let Some(acls) = model.ipv6_acls() {
            ios_family::emit_cidr_ipv6_acls(&mut tree, acls)?;
        }
        emit_xr_prefix_sets(&mut tree, &model.policy.prefix_lists)?;
        emit_xr_as_path_sets(&mut tree, &model.policy.as_path_lists)?;
        emit_xr_community_sets(&mut tree, &model.policy.community_lists)?;
        emit_xr_route_policies(&mut tree, &model.policy.route_policies)?;
        ios_family::emit_qos_class_maps(&mut tree, model, IosDialect::CiscoXr)?;
        crate::qos_codecs::emit_qos_policy_maps(&mut tree, model, false, true)?;
        emit_interfaces(&mut tree, &model.interfaces)?;
        emit_xr_ospf_processes(&mut tree, model)?;
        emit_xr_isis_processes(&mut tree, &model.routing.isis_processes, &model.interfaces)?;
        emit_xr_bgp_processes(&mut tree, &model.routing.bgp_processes)?;
        emit_xr_track_objects(&mut tree, &model.routing.track_objects)?;
        emit_router_static(&mut tree, &model.routing.static_routes)?;
        crate::mpls_codecs::emit_xr_mpls_config(&mut tree, model)?;
        emit_policy_fwd(&mut tree, model)?;
        crate::emit_platform_management_and_ext(self.platform(), model, vendor_ext, &mut tree)?;

        Ok(tree)
    }
}

const XR_IFACE_PREFIXES: &[(&str, &str)] = &[
    ("gigabitethernet", "GigabitEthernet"),
    ("gi", "GigabitEthernet"),
    ("tengige", "TenGigE"),
    ("tengigabitethernet", "TenGigE"),
    ("te", "TenGigE"),
    ("twentyfivegige", "TwentyFiveGigE"),
    ("tf", "TwentyFiveGigE"),
    ("fortygige", "FortyGigE"),
    ("fo", "FortyGigE"),
    ("hundredgige", "HundredGigE"),
    ("hu", "HundredGigE"),
    ("bundle-ether", "Bundle-Ether"),
    ("be", "Bundle-Ether"),
    ("loopback", "Loopback"),
    ("lo", "Loopback"),
    ("mgmteth", "MgmtEth"),
    ("null", "Null"),
];

/// Expands abbreviated Cisco IOS-XR interface names to canonical long form.
#[must_use]
pub fn canonicalize_xr_interface_name(raw: &str) -> String {
    ios_family::canonicalize_interface_name_by_table(raw, XR_IFACE_PREFIXES).into_owned()
}

fn canonicalize_interface_children(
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
        if text == "no shutdown" {
            continue;
        }
        let canonical_line = if let Some((prefix, secondary)) = parse_xr_ipv4_address(text) {
            let suffix = if secondary { " secondary" } else { "" };
            format!("ipv4 address {} {}{suffix}", prefix.addr(), prefix.mask())
        } else if let Some(rest) = text.strip_prefix("ipv6 address ") {
            let tokens: Vec<&str> = rest.split_whitespace().collect();
            if tokens.len() == 1
                && let Ok(prefix) = tokens[0].parse::<Ipv6Prefix>()
            {
                format!("ipv6 address {prefix}")
            } else {
                text.to_string()
            }
        } else if let Some(vlan) = parse_dot1q_encap(text) {
            format!("encapsulation dot1q {vlan}")
        } else if let Some(bundle_num) = parse_bundle_id(text) {
            format!("bundle id {bundle_num} mode active")
        } else {
            text.to_string()
        };

        let new_id = dest.add_child(dst_parent, &canonical_line, false, false)?;
        if node.is_branch() {
            copy_children_verbatim(source, child_id, dest, new_id)?;
        }
    }
    Ok(())
}

fn canonicalize_router_static_children(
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
        let new_id = dest.add_child(dst_parent, text, false, false)?;
        if text == "address-family ipv4 unicast" || text == "address-family ipv6 unicast" {
            canonicalize_af_static_routes(source, child_id, dest, new_id)?;
        } else if text.starts_with("vrf ") {
            canonicalize_router_static_children(source, child_id, dest, new_id)?;
        } else if node.is_branch() {
            copy_children_verbatim(source, child_id, dest, new_id)?;
        }
    }
    Ok(())
}

fn canonicalize_af_static_routes(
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
        let tokens: Vec<&str> = text.split_whitespace().collect();
        let canonical = if tokens.len() >= 2 {
            let mut out = vec![tokens[0].to_string()];
            if tokens[1].eq_ignore_ascii_case("null0") {
                out.push("Null0".to_string());
            } else if tokens[1].parse::<IpAddr>().is_ok() {
                out.push(tokens[1].to_string());
            } else {
                out.push(canonicalize_xr_interface_name(tokens[1]));
            }
            for extra in &tokens[2..] {
                out.push((*extra).to_string());
            }
            out.join(" ")
        } else {
            text.to_string()
        };
        let new_id = dest.add_child(dst_parent, &canonical, false, false)?;
        if node.is_branch() {
            copy_children_verbatim(source, child_id, dest, new_id)?;
        }
    }
    Ok(())
}

fn canonicalize_acl_children(
    source: &Tree,
    src_parent: NodeId,
    dest: &mut Tree,
    dst_parent: NodeId,
    is_v6: bool,
) -> Result<(), LowerError> {
    let children: Vec<NodeId> = source.arena[src_parent].children.iter().collect();
    for (idx, child_id) in children.into_iter().enumerate() {
        let Some(node) = source.get(child_id) else {
            continue;
        };
        let default_seq = u32::try_from(idx + 1)
            .unwrap_or(u32::MAX / ACL_SEQ_STEP)
            .saturating_mul(ACL_SEQ_STEP);
        let canonical_line = ios_family::canonicalize_acl_line_cow(
            node.text.trim(),
            is_v6,
            Some(default_seq),
            IosDialect::CiscoXr,
        );
        let new_id = dest.add_child(dst_parent, &canonical_line, false, false)?;
        if node.is_branch() {
            copy_children_verbatim(source, child_id, dest, new_id)?;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Lowering helpers
// ---------------------------------------------------------------------------

#[allow(clippy::cognitive_complexity)]
#[allow(clippy::too_many_lines)]
fn lower_xr_root_node(
    tree: &Tree,
    child_id: NodeId,
    rpl: &mut XrRplCtx<'_>,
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
    } else if let Some(rest) = text.strip_prefix("vrf ") {
        lower_vrf_stanza(tree, child_id, rest.trim(), model, consumed);
    } else if let Some(rest) = text.strip_prefix("interface ") {
        let if_trimmed = rest.trim();
        if if_trimmed.to_ascii_lowercase().starts_with("tunnel-te")
            && crate::mpls_codecs::lower_xr_tunnel_te(
                tree,
                child_id,
                if_trimmed,
                model,
                consumed,
                canonicalize_xr_interface_name,
            )
        {
            return;
        }
        lower_interface_stanza(tree, child_id, if_trimmed, model, consumed);
    } else if text == "router static" {
        lower_router_static(tree, child_id, DEFAULT_VRF, model, consumed);
    } else if let Some(rest) = text.strip_prefix("ipv4 access-list ") {
        ios_family::lower_cidr_ipv4_acl_stanza(
            tree,
            child_id,
            rest.trim(),
            IosDialect::CiscoXr,
            model,
            consumed,
        );
    } else if let Some(rest) = text.strip_prefix("ipv6 access-list ") {
        ios_family::lower_cidr_ipv6_acl_stanza(
            tree,
            child_id,
            rest.trim(),
            IosDialect::CiscoXr,
            model,
            consumed,
        );
    } else if let Some(rest) = text.strip_prefix("prefix-set ") {
        lower_xr_prefix_set(tree, child_id, rest.trim(), model, consumed);
    } else if let Some(rest) = text.strip_prefix("as-path-set ") {
        lower_xr_as_path_set(tree, child_id, rest.trim(), model, consumed);
    } else if let Some(rest) = text.strip_prefix("community-set ") {
        lower_xr_community_set(tree, child_id, rest.trim(), model, consumed);
    } else if let Some(rest) = text.strip_prefix("extcommunity-set ") {
        lower_xr_extcommunity_set(tree, child_id, rest.trim(), model, consumed);
    } else if let Some(rest) = text.strip_prefix("route-policy ") {
        if parse_xr_param_rpl_header(rest.trim()).is_none() {
            lower_xr_route_policy(tree, child_id, rest.trim(), rpl, model, consumed);
        }
    } else if let Some(rest) = text.strip_prefix("router bgp ") {
        lower_xr_bgp(tree, child_id, rest.trim(), rpl, model, consumed);
    } else if let Some(rest) = text.strip_prefix("router ospf ") {
        lower_xr_ospf(tree, child_id, rest.trim(), model, consumed);
    } else if let Some(rest) = text.strip_prefix("router isis ") {
        lower_xr_isis(tree, child_id, rest.trim(), model, consumed);
    } else if text == "router isis" {
        lower_xr_isis(tree, child_id, "", model, consumed);
    } else if let Some(rest) = text.strip_prefix("class-map ") {
        lower_xr_class_map(tree, child_id, rest.trim(), model, consumed);
    } else if text == "end-class-map" {
        consumed.mark(child_id);
    } else if let Some(rest) = text.strip_prefix("track ") {
        lower_xr_track(tree, child_id, rest.trim(), model, consumed);
    } else if crate::mpls_codecs::lower_xr_mpls_top_node(
        tree,
        child_id,
        text,
        model,
        consumed,
        canonicalize_xr_interface_name,
    ) {
        // Consumed by `mpls_codecs`.
    } else {
        let _ = lower_policy_fwd_top_node(
            tree,
            child_id,
            model,
            consumed,
            canonicalize_xr_interface_name,
        );
    }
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
        if is_leaf && let Some(desc) = text.strip_prefix("description ") {
            vrf.description = Some(desc.trim().to_string());
            consumed.mark(child_id);
        }
    }
    crate::ospf_vrf_codecs::lower_xr_vrf_leak_children(tree, node_id, vrf_name, model, consumed);
}

fn lower_interface_stanza(
    tree: &Tree,
    node_id: NodeId,
    raw_name: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let name = canonicalize_xr_interface_name(raw_name);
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
    let mut refs = Vec::new();
    for (child_id, text, is_leaf) in ios_family::child_nodes(tree, node_id) {
        if is_leaf && lower_interface_leaf(text, &name, iface, &mut refs) {
            consumed.mark(child_id);
        }
    }
}

#[allow(clippy::too_many_lines)]
fn lower_interface_leaf(
    text: &str,
    iface_name: &str,
    iface: &mut NeutralInterface,
    refs: &mut Vec<StructureRef>,
) -> bool {
    if text.starts_with("flow ipv4 monitor ") || text.starts_with("flow ipv6 monitor ") {
        let list = &mut iface.services_mut().flow_monitors;
        if !list.iter().any(|x| x == text) {
            list.push(text.to_string());
        }
        return true;
    }
    match text {
        "cdp" => {
            iface.services_mut().cdp_enabled = Some(true);
            return true;
        }
        "shutdown" => {
            iface.enabled = Some(false);
            return true;
        }
        "no shutdown" => {
            iface.enabled = None;
            return true;
        }
        _ => {}
    }
    if lower_interface_pbr_leaf(text, iface, refs)
        || ios_family::lower_urpf_line(text, iface, IosDialect::CiscoXr)
    {
        return true;
    }
    if let Some(desc) = text.strip_prefix("description ") {
        iface.set_description(desc.trim().to_string());
        return true;
    }
    if let Some(vrf_name) = text.strip_prefix("vrf ").map(str::trim) {
        if !vrf_name.is_empty() && !vrf_name.contains(char::is_whitespace) {
            iface.l3_mut().vrf = Some(vrf_name.to_string());
            ios_family::push_ref(
                refs,
                StructureKind::Vrf,
                vrf_name,
                format!("interface {iface_name} vrf"),
                text,
            );
            return true;
        }
        return false;
    }
    if let Some(mtu) = ios_family::strip_parse::<u32>(text, "mtu ") {
        iface.mtu = Some(mtu);
        return true;
    }
    if let Some((prefix, _)) = parse_xr_ipv4_address(text) {
        iface.l3_mut().ipv4_addresses.push(prefix);
        return true;
    }
    if let Some(prefix) = ios_family::strip_parse::<Ipv6Prefix>(text, "ipv6 address ") {
        iface.l3_mut().ipv6_addresses.push(prefix);
        return true;
    }
    if let Some(vlan) = parse_dot1q_encap(text) {
        iface.l2_mut().native_vlan = Some(vlan);
        ios_family::push_ref(
            refs,
            StructureKind::Vlan,
            vlan.to_string(),
            format!("interface {iface_name} encapsulation_dot1q"),
            text,
        );
        return true;
    }
    if let Some(bundle_num) = parse_bundle_id(text) {
        let bundle_name = format!("Bundle-Ether{bundle_num}");
        iface.set_bundle_id(bundle_name.clone());
        ios_family::push_ref(
            refs,
            StructureKind::Interface,
            bundle_name,
            format!("interface {iface_name} bundle_id"),
            text,
        );
        return true;
    }
    if let Some(rest) = text.strip_prefix("ipv4 access-group ") {
        return ios_family::lower_access_group(
            rest,
            text,
            iface_name,
            iface,
            refs,
            false,
            IosDialect::CiscoXr,
        );
    }
    if let Some(rest) = text.strip_prefix("ipv6 access-group ") {
        return ios_family::lower_access_group(
            rest,
            text,
            iface_name,
            iface,
            refs,
            true,
            IosDialect::CiscoXr,
        );
    }
    iface_name.starts_with("Bundle-Ether") && lower_xr_bundle_ether_leaf(text)
}

fn lower_xr_bundle_ether_leaf(text: &str) -> bool {
    let tokens: Vec<&str> = text.split_whitespace().collect();
    match tokens.as_slice() {
        ["lacp", "mode", "active" | "passive"] | ["lacp", "period", "short" | "long"] => true,
        ["bundle", "minimum-active" | "maximum-active", "links", n] => n.parse::<u32>().is_ok(),
        _ => false,
    }
}

fn lower_router_static(
    tree: &Tree,
    parent_id: NodeId,
    vrf_name: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    for (child_id, text, _) in ios_family::child_nodes(tree, parent_id) {
        if text == "address-family ipv4 unicast" {
            lower_af_static_routes(tree, child_id, vrf_name, false, model, consumed);
        } else if text == "address-family ipv6 unicast" {
            lower_af_static_routes(tree, child_id, vrf_name, true, model, consumed);
        } else if vrf_name == DEFAULT_VRF
            && let Some(nested_vrf) = text.strip_prefix("vrf ").map(str::trim)
            && !nested_vrf.is_empty()
            && !nested_vrf.contains(char::is_whitespace)
        {
            ios_family::push_ref(
                &mut Vec::new(),
                StructureKind::Vrf,
                nested_vrf,
                "router static vrf".to_string(),
                text,
            );
            lower_router_static(tree, child_id, nested_vrf, model, consumed);
        }
    }
}

fn lower_af_static_routes(
    tree: &Tree,
    af_id: NodeId,
    vrf_name: &str,
    is_v6: bool,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    for (child_id, text, is_leaf) in ios_family::child_nodes(tree, af_id) {
        if !is_leaf {
            continue;
        }
        let tokens: Vec<&str> = text.split_whitespace().collect();
        if tokens.len() < 2 {
            continue;
        }
        let Some(prefix) = (if is_v6 {
            tokens[0].parse::<Ipv6Prefix>().ok().map(IpPrefix::V6)
        } else {
            tokens[0].parse::<Ipv4Prefix>().ok().map(IpPrefix::V4)
        }) else {
            continue;
        };
        let Some((next_hop, admin_distance, tag, _)) =
            ios_family::parse_route_tail(&tokens[1..], IosDialect::CiscoXr)
        else {
            continue;
        };
        if let StaticRouteNextHop::Interface { ref interface }
        | StaticRouteNextHop::InterfaceAndIp { ref interface, .. } = next_hop
        {
            ios_family::push_ref(
                &mut Vec::new(),
                StructureKind::Interface,
                interface.clone(),
                "static_route next_hop".to_string(),
                text,
            );
        }
        model.routing.static_routes.push(StaticRoute {
            vrf: vrf_name.to_string(),
            prefix,
            next_hop,
            admin_distance,
            tag,
            track_id: None,
            as_path: Vec::new(),
            color: None,
            color2: None,
            no_resolve: false,
        });
        consumed.mark(child_id);
    }
}

// ---------------------------------------------------------------------------
// Emission helpers
// ---------------------------------------------------------------------------

fn emit_interfaces(
    tree: &mut Tree,
    interfaces: &BTreeMap<String, NeutralInterface>,
) -> Result<(), RenderError> {
    let mut e = ios_family::Emitter::new(tree, false);
    for iface in interfaces.values() {
        let node = e.line(e.tree.root, &format!("interface {}", iface.name))?;
        e.opt_str(node, iface.description.as_deref(), "description")?;
        e.opt_str(node, iface.vrf(), "vrf")?;
        e.opt(node, iface.mtu, "mtu")?;
        e.opt(node, iface.native_vlan(), "encapsulation dot1q")?;
        if let Some(num) = iface.bundle_id().and_then(extract_bundle_number) {
            e.line(node, &format!("bundle id {num} mode active"))?;
        }
        for (idx, addr) in iface.ipv4_addresses().iter().enumerate() {
            let suffix = if idx == 0 { "" } else { " secondary" };
            e.line(
                node,
                &format!("ipv4 address {} {}{suffix}", addr.addr(), addr.mask()),
            )?;
        }
        for addr in iface.ipv6_addresses() {
            e.line(node, &format!("ipv6 address {addr}"))?;
        }
        emit_interface_acls_and_pbr(e.tree, node, iface)?;
        ios_family::emit_urpf_line(e.tree, node, iface, IosDialect::CiscoXr, false)?;
        e.flag(node, !iface.is_enabled(), "shutdown")?;
    }
    Ok(())
}

fn emit_interface_acls_and_pbr(
    tree: &mut Tree,
    node: NodeId,
    iface: &NeutralInterface,
) -> Result<(), RenderError> {
    let mut e = ios_family::Emitter::new(tree, false);
    e.opt_fmt(node, iface.ingress_ipv4_acl(), |a| {
        format!("ipv4 access-group {a} ingress")
    })?;
    e.opt_fmt(node, iface.egress_ipv4_acl(), |a| {
        format!("ipv4 access-group {a} egress")
    })?;
    e.opt_fmt(node, iface.ingress_ipv6_acl(), |a| {
        format!("ipv6 access-group {a} ingress")
    })?;
    e.opt_fmt(node, iface.egress_ipv6_acl(), |a| {
        format!("ipv6 access-group {a} egress")
    })?;
    if let Some(svc) = iface.services() {
        for fm in &svc.flow_monitors {
            e.line(node, fm)?;
        }
        e.flag(node, svc.cdp_enabled == Some(true), "cdp")?;
    }
    e.opt_str(node, iface.pbr_policy(), "service-policy type pbr input")
}

fn emit_router_static(tree: &mut Tree, routes: &[StaticRoute]) -> Result<(), RenderError> {
    if routes.is_empty() {
        return Ok(());
    }
    let router_node = ios_family::add_line_f(tree, tree.root, "router static")?;
    emit_af_routes_for_vrf(tree, router_node, routes, DEFAULT_VRF)?;
    let named_vrfs: BTreeSet<&str> = routes
        .iter()
        .map(|r| r.vrf.as_str())
        .filter(|&v| v != DEFAULT_VRF)
        .collect();
    for vrf_name in named_vrfs {
        let vrf_node = ios_family::add_line_f(tree, router_node, &format!("vrf {vrf_name}"))?;
        emit_af_routes_for_vrf(tree, vrf_node, routes, vrf_name)?;
    }
    Ok(())
}

fn emit_af_routes_for_vrf(
    tree: &mut Tree,
    parent_node: NodeId,
    routes: &[StaticRoute],
    vrf_name: &str,
) -> Result<(), RenderError> {
    for (is_v6, af_header) in [
        (false, "address-family ipv4 unicast"),
        (true, "address-family ipv6 unicast"),
    ] {
        let matching: Vec<&StaticRoute> = routes
            .iter()
            .filter(|r| r.vrf == vrf_name && r.prefix.is_ipv6() == is_v6)
            .collect();
        if !matching.is_empty() {
            let af_node = ios_family::add_line_f(tree, parent_node, af_header)?;
            for route in matching {
                let line = ios_family::format_cidr_static_route(route, IosDialect::CiscoXr)?;
                ios_family::add_line_f(tree, af_node, &line)?;
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Parsing helpers
// ---------------------------------------------------------------------------

fn parse_xr_ipv4_address(text: &str) -> Option<(Ipv4Prefix, bool)> {
    let rest = text.strip_prefix("ipv4 address ")?;
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    match tokens.as_slice() {
        [cidr] | [cidr, "secondary"] => Some((cidr.parse::<Ipv4Prefix>().ok()?, tokens.len() == 2)),
        [ip_s, mask_s] | [ip_s, mask_s, "secondary"] => {
            let len = mask_to_prefix_len(mask_s.parse::<Ipv4Addr>().ok()?)?;
            Some((
                Ipv4Prefix::new(ip_s.parse::<Ipv4Addr>().ok()?, len).ok()?,
                tokens.len() == 3,
            ))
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
        if (1..=4094).contains(&vlan) {
            return Some(vlan);
        }
    }
    None
}

fn parse_bundle_id(text: &str) -> Option<u32> {
    let rest = text.strip_prefix("bundle id ")?;
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    match tokens.as_slice() {
        [id_s] | [id_s, "mode", _] => id_s.parse::<u32>().ok(),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// IOS-XR prefix-set, route-policy (RPL), router bgp, and track
// ---------------------------------------------------------------------------

fn strip_xr_regex_pattern(line: &str) -> Option<String> {
    let rest = line
        .strip_prefix("ios-regex ")
        .or_else(|| line.strip_prefix("dfa-regex "))?;
    let pat = rest.trim().trim_matches('\'').trim_matches('"').to_string();
    (!pat.is_empty()).then_some(pat)
}

fn lower_xr_prefix_set(
    tree: &Tree,
    node_id: NodeId,
    name: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    if name.is_empty() || name.contains(char::is_whitespace) {
        return;
    }
    let mut entries = Vec::new();
    let all_ok = ios_family::lower_children_with(tree, node_id, consumed, |_, raw, _, _| {
        let raw_line = raw.split('#').next().unwrap_or("").trim();
        if raw_line.is_empty() || raw_line == "end-set" {
            return true;
        }
        let mut line_ok = true;
        let mut parsed_any = false;
        for part in raw_line.split(',') {
            let item = part.trim();
            if item.is_empty() {
                continue;
            }
            let tokens: Vec<&str> = item.split_whitespace().collect();
            let Some(prefix) = tokens.first().and_then(|s| s.parse::<IpPrefix>().ok()) else {
                line_ok = false;
                continue;
            };
            let (mut min_len, mut max_len, mut idx) = (None, None, 1);
            while idx < tokens.len() {
                let val = tokens.get(idx + 1).and_then(|s| s.parse::<u8>().ok());
                match tokens[idx] {
                    "ge" => {
                        min_len = val;
                        idx += 2;
                    }
                    "le" => {
                        max_len = val;
                        idx += 2;
                    }
                    "eq" => {
                        (min_len, max_len) = (val, val);
                        idx += 2;
                    }
                    _ => idx += 1,
                }
            }
            entries.push(PrefixListEntry {
                sequence: None,
                action: AclAction::Permit,
                prefix,
                min_prefix_len: min_len,
                max_prefix_len: max_len,
            });
            parsed_any = true;
        }
        line_ok && parsed_any
    });
    if all_ok {
        consumed.mark(node_id);
    }
    consumed.record_definition(StructureId::new(StructureKind::PrefixList, name), node_id);
    model.policy_mut().prefix_lists.insert(
        name.to_string(),
        PrefixList {
            name: name.to_string(),
            entries,
        },
    );
}

fn emit_xr_prefix_sets(
    tree: &mut Tree,
    prefix_lists: &BTreeMap<String, PrefixList>,
) -> Result<(), RenderError> {
    let mut e = ios_family::Emitter::new(tree, false);
    for pl in prefix_lists.values() {
        let header_id = e.line(e.tree.root, &format!("prefix-set {}", pl.name))?;
        for entry in &pl.entries {
            let mut line = format!("{}", entry.prefix);
            if let Some(ge) = entry.min_prefix_len {
                let _ = write!(line, " ge {ge}");
            }
            if let Some(le) = entry.max_prefix_len {
                let _ = write!(line, " le {le}");
            }
            e.line(header_id, &line)?;
        }
        e.line(header_id, "end-set")?;
    }
    Ok(())
}

fn lower_xr_as_path_set(
    tree: &Tree,
    node_id: NodeId,
    name: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    if name.is_empty() || name.contains(char::is_whitespace) {
        return;
    }
    let mut entries = Vec::new();
    let all_ok = ios_family::lower_children_with(tree, node_id, consumed, |_, raw, _, _| {
        let line = raw.trim_end_matches(',').trim();
        if line == "end-set" {
            return true;
        }
        strip_xr_regex_pattern(line).is_some_and(|regex| {
            entries.push(AsPathAccessListEntry {
                action: AclAction::Permit,
                regex,
            });
            true
        })
    });
    if all_ok {
        consumed.mark(node_id);
    }
    consumed.record_definition(
        StructureId::new(StructureKind::AsPathAccessList, name),
        node_id,
    );
    model.policy_mut().as_path_lists.insert(
        name.to_string(),
        AsPathAccessList {
            name: name.to_string(),
            entries,
        },
    );
}

fn emit_xr_as_path_sets(
    tree: &mut Tree,
    lists: &BTreeMap<String, AsPathAccessList>,
) -> Result<(), RenderError> {
    let mut e = ios_family::Emitter::new(tree, false);
    for apl in lists.values() {
        let header_id = e.line(e.tree.root, &format!("as-path-set {}", apl.name))?;
        for entry in &apl.entries {
            e.line(header_id, &format!("ios-regex '{}'", entry.regex))?;
        }
        e.line(header_id, "end-set")?;
    }
    Ok(())
}

fn lower_xr_community_set(
    tree: &Tree,
    node_id: NodeId,
    name: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    if name.is_empty() || name.contains(char::is_whitespace) {
        return;
    }
    lower_xr_community_set_inner(tree, node_id, name, None, model, consumed);
}

fn lower_xr_extcommunity_set(
    tree: &Tree,
    node_id: NodeId,
    rest: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    if let [kind, name] = tokens.as_slice()
        && matches!(*kind, "rt" | "soo" | "opaque" | "cost" | "bandwidth")
    {
        lower_xr_community_set_inner(tree, node_id, name, Some(kind), model, consumed);
    }
}

fn lower_xr_community_set_inner(
    tree: &Tree,
    node_id: NodeId,
    name: &str,
    ext_kind: Option<&str>,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let mut entries = Vec::new();
    let mut expanded = false;
    let all_ok = ios_family::lower_children_with(tree, node_id, consumed, |_, raw_text, _, _| {
        let raw = if ext_kind.is_some() {
            raw_text.split('#').next().unwrap_or("").trim()
        } else {
            raw_text.trim()
        };
        let line = raw.trim_end_matches(',').trim();
        if (ext_kind.is_some() && line.is_empty()) || line == "end-set" {
            return true;
        }
        if line.starts_with("ios-regex ") || line.starts_with("dfa-regex ") {
            return strip_xr_regex_pattern(line).is_some_and(|pat| {
                expanded = true;
                entries.push(CommunityListEntry {
                    action: AclAction::Permit,
                    communities: vec![pat],
                });
                true
            });
        }
        let comms: Vec<String> = if let Some(kind) = ext_kind {
            line.split(|c: char| c == ',' || c.is_whitespace())
                .map(str::trim)
                .filter(|t| !t.is_empty())
                .map(|t| format!("{kind}:{t}"))
                .collect()
        } else {
            line.split_whitespace()
                .map(|t| t.trim_end_matches(',').to_string())
                .filter(|t| !t.is_empty())
                .collect()
        };
        if comms.is_empty() {
            return false;
        }
        entries.push(CommunityListEntry {
            action: AclAction::Permit,
            communities: comms,
        });
        true
    });
    if all_ok {
        consumed.mark(node_id);
    }
    consumed.record_definition(
        StructureId::new(StructureKind::CommunityList, name),
        node_id,
    );
    model.policy_mut().community_lists.insert(
        name.to_string(),
        CommunityList {
            name: name.to_string(),
            expanded,
            entries,
        },
    );
}

fn emit_xr_community_sets(
    tree: &mut Tree,
    lists: &BTreeMap<String, CommunityList>,
) -> Result<(), RenderError> {
    let mut e = ios_family::Emitter::new(tree, false);
    for cl in lists.values() {
        let is_rt_extcomm = !cl.expanded
            && !cl.entries.is_empty()
            && cl.entries.iter().all(|ent| {
                !ent.communities.is_empty() && ent.communities.iter().all(|c| c.starts_with("rt:"))
            });
        let header = if is_rt_extcomm {
            format!("extcommunity-set rt {}", cl.name)
        } else {
            format!("community-set {}", cl.name)
        };
        let header_id = e.line(e.tree.root, &header)?;
        for entry in &cl.entries {
            if entry.communities.is_empty() {
                continue;
            }
            let line = if cl.expanded {
                format!("ios-regex '{}'", entry.communities.join(" "))
            } else if is_rt_extcomm {
                entry
                    .communities
                    .iter()
                    .map(|c| c.strip_prefix("rt:").unwrap_or(c.as_str()))
                    .collect::<Vec<_>>()
                    .join(" ")
            } else {
                entry.communities.join(" ")
            };
            e.line(header_id, &line)?;
        }
        e.line(header_id, "end-set")?;
    }
    Ok(())
}

/// Parsed parameterized IOS-XR RPL template (`route-policy NAME($p1, $p2)`).
#[derive(Debug, Clone)]
struct XrParamRplTemplate {
    node_id: NodeId,
    params: Vec<String>,
}

struct XrRplCtx<'a> {
    templates: &'a BTreeMap<String, XrParamRplTemplate>,
    instantiated: &'a mut BTreeSet<String>,
}

fn parse_xr_rpl_paren_args(raw: &str, trim_quotes: bool) -> Option<(String, Vec<String>)> {
    let trimmed = raw.trim();
    let open = trimmed.find('(')?;
    let close = trimmed.rfind(')')?;
    if close <= open || close + 1 != trimmed.len() {
        return None;
    }
    let name = trimmed[..open].trim();
    if name.is_empty() || name.contains(char::is_whitespace) {
        return None;
    }
    let args: Vec<String> = trimmed[open + 1..close]
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| {
            if trim_quotes {
                s.trim_matches('\'').trim_matches('"')
            } else {
                s
            }
            .to_string()
        })
        .collect();
    (!args.is_empty()).then(|| (name.to_string(), args))
}

fn parse_xr_param_rpl_header(header: &str) -> Option<(String, Vec<String>)> {
    parse_xr_rpl_paren_args(header, false).filter(|(_, p)| p.iter().any(|x| x.starts_with('$')))
}

fn parse_xr_rpl_call(expr: &str) -> Option<(String, Vec<String>)> {
    parse_xr_rpl_paren_args(expr, true)
}

fn collect_xr_param_rpl_templates(
    tree: &Tree,
    root_children: &[NodeId],
) -> BTreeMap<String, XrParamRplTemplate> {
    let mut out = BTreeMap::new();
    for &cid in root_children {
        let Some(node) = tree.get(cid) else {
            continue;
        };
        let Some(rest) = node.text.trim().strip_prefix("route-policy ") else {
            continue;
        };
        if let Some((name, params)) = parse_xr_param_rpl_header(rest.trim()) {
            out.insert(
                name,
                XrParamRplTemplate {
                    node_id: cid,
                    params,
                },
            );
        }
    }
    out
}

fn substitute_rpl_params(line: &str, bindings: &[(String, String)]) -> String {
    let mut out = line.to_string();
    // Sort by parameter length descending so `$p10` is substituted before `$p1`.
    let mut ordered: Vec<&(String, String)> = bindings.iter().collect();
    ordered.sort_by_key(|a| std::cmp::Reverse(a.0.len()));
    for (param, val) in ordered {
        out = out.replace(param.as_str(), val.as_str());
    }
    out
}

fn instantiate_xr_param_rpl(
    tree: &Tree,
    call_expr: &str,
    rpl: &mut XrRplCtx<'_>,
    model: &mut NeutralConfig,
) -> Option<String> {
    let (base_name, args) = parse_xr_rpl_call(call_expr)?;
    let template = rpl.templates.get(&base_name)?;
    if template.params.len() != args.len() {
        return None;
    }
    let concrete_name = format!("{base_name}({})", args.join(","));
    rpl.instantiated.insert(base_name);
    if model.policy.route_policies.contains_key(&concrete_name) {
        return Some(concrete_name);
    }

    let bindings: Vec<(String, String)> = template.params.iter().cloned().zip(args).collect();

    let mut statements = Vec::new();
    let mut current: Option<RoutePolicyStatement> = None;
    for cid in tree.arena[template.node_id].children.iter() {
        if !lower_xr_rpl_child(
            tree,
            cid,
            &bindings,
            rpl,
            &mut current,
            &mut statements,
            model,
            None,
        ) {
            return None;
        }
    }
    if let Some(stmt) = current.take() {
        statements.push(stmt);
    }

    record_xr_route_policy_refs(&concrete_name, &statements, model);
    model.policy_mut().route_policies.insert(
        concrete_name.clone(),
        RoutePolicy {
            name: concrete_name.clone(),
            statements,
        },
    );
    Some(concrete_name)
}

fn finalize_xr_param_rpl_templates(
    tree: &Tree,
    rpl: &XrRplCtx<'_>,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    for (base_name, template) in rpl.templates {
        if rpl.instantiated.contains(base_name) {
            consumed.mark_subtree(tree, template.node_id);
        } else {
            ios_family::define_structure(
                model,
                consumed,
                StructureKind::RoutePolicy,
                base_name,
                template.node_id,
            );
        }
    }
}

fn record_xr_route_policy_refs(
    name: &str,
    statements: &[RoutePolicyStatement],
    _model: &mut NeutralConfig,
) {
    let _ctx = format!("route-policy {name}");
    let push = |_kind: StructureKind, _target: &str| {};
    for stmt in statements {
        for pl in stmt
            .match_prefix_lists
            .iter()
            .chain(&stmt.match_not_prefix_lists)
        {
            push(StructureKind::PrefixList, pl);
        }
        for cl in stmt
            .match_communities
            .iter()
            .chain(&stmt.match_not_communities)
        {
            push(StructureKind::CommunityList, cl);
        }
        if let Some(callee) = &stmt.call_policy {
            push(StructureKind::RoutePolicy, callee);
        }
    }
}

fn lower_xr_route_policy(
    tree: &Tree,
    node_id: NodeId,
    name: &str,
    rpl: &mut XrRplCtx<'_>,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    if name.is_empty() || name.contains(char::is_whitespace) {
        return;
    }
    let mut statements = Vec::new();
    let mut current: Option<RoutePolicyStatement> = None;
    let mut all_ok = true;

    for cid in tree.arena[node_id].children.iter() {
        if !lower_xr_rpl_child(
            tree,
            cid,
            &[],
            rpl,
            &mut current,
            &mut statements,
            model,
            Some(consumed),
        ) {
            all_ok = false;
        }
    }
    if let Some(stmt) = current.take() {
        statements.push(stmt);
    }
    if all_ok {
        consumed.mark(node_id);
    }
    record_xr_route_policy_refs(name, &statements, model);
    ios_family::define_structure(model, consumed, StructureKind::RoutePolicy, name, node_id);
    model.policy_mut().route_policies.insert(
        name.to_string(),
        RoutePolicy {
            name: name.to_string(),
            statements,
        },
    );
}

#[allow(clippy::too_many_arguments)]
fn lower_xr_rpl_child(
    tree: &Tree,
    cid: NodeId,
    bindings: &[(String, String)],
    rpl: &mut XrRplCtx<'_>,
    current: &mut Option<RoutePolicyStatement>,
    statements: &mut Vec<RoutePolicyStatement>,
    model: &mut NeutralConfig,
    mut consumed: Option<&mut ConsumedNodes>,
) -> bool {
    let Some(child) = tree.get(cid) else {
        return true;
    };
    let line_owned =
        (!bindings.is_empty()).then(|| substitute_rpl_params(child.text.trim(), bindings));
    let line = line_owned.as_deref().unwrap_or_else(|| child.text.trim());
    if line == "end-policy" || line == "endif" {
        if let Some(stmt) = current.take() {
            statements.push(stmt);
        }
        if let Some(c) = consumed {
            c.mark(cid);
        }
        return true;
    }
    if let Some(cond) = line
        .strip_prefix("if ")
        .or_else(|| line.strip_prefix("elseif "))
        .or_else(|| (line == "else").then_some(""))
    {
        if let Some(stmt) = current.take() {
            statements.push(stmt);
        }
        let mut stmt = RoutePolicyStatement::new(RoutePolicyAction::Permit);
        if !cond.is_empty()
            && !parse_rpl_condition(cond.strip_suffix(" then").unwrap_or(cond).trim(), &mut stmt)
        {
            return false;
        }
        *current = Some(stmt);
        let ok = lower_xr_rpl_branch(
            tree,
            cid,
            bindings,
            rpl,
            current,
            statements,
            model,
            consumed.as_deref_mut(),
        );
        if ok && let Some(c) = consumed {
            c.mark(cid);
        }
        return ok;
    }
    let target =
        current.get_or_insert_with(|| RoutePolicyStatement::new(RoutePolicyAction::Permit));
    if apply_rpl_action_line_with_params(tree, line, target, rpl, model) {
        if let Some(c) = consumed {
            c.mark(cid);
        }
        if matches!(line, "drop" | "done" | "pass")
            && let Some(stmt) = current.take()
        {
            statements.push(stmt);
        }
        true
    } else {
        false
    }
}

#[allow(clippy::too_many_arguments)]
fn lower_xr_rpl_branch(
    tree: &Tree,
    branch_id: NodeId,
    bindings: &[(String, String)],
    rpl: &mut XrRplCtx<'_>,
    current: &mut Option<RoutePolicyStatement>,
    statements: &mut Vec<RoutePolicyStatement>,
    model: &mut NeutralConfig,
    mut consumed: Option<&mut ConsumedNodes>,
) -> bool {
    let mut branch_ok = true;
    for gcid in tree.arena[branch_id].children.iter() {
        let Some(gc) = tree.get(gcid) else {
            continue;
        };
        if !gc.is_leaf() {
            if consumed.is_none() {
                return false;
            }
            branch_ok = false;
            continue;
        }
        let owned = (!bindings.is_empty()).then(|| substitute_rpl_params(gc.text.trim(), bindings));
        let gline = owned.as_deref().unwrap_or_else(|| gc.text.trim());
        let target =
            current.get_or_insert_with(|| RoutePolicyStatement::new(RoutePolicyAction::Permit));
        if apply_rpl_action_line_with_params(tree, gline, target, rpl, model) {
            if let Some(c) = consumed.as_deref_mut() {
                c.mark(gcid);
            }
            if matches!(gline, "drop" | "done" | "pass")
                && let Some(stmt) = current.take()
            {
                statements.push(stmt);
            }
        } else if consumed.is_none() {
            return false;
        } else {
            branch_ok = false;
        }
    }
    branch_ok
}

fn apply_rpl_action_line_with_params(
    tree: &Tree,
    line: &str,
    stmt: &mut RoutePolicyStatement,
    rpl: &mut XrRplCtx<'_>,
    model: &mut NeutralConfig,
) -> bool {
    if let Some(callee) = line.strip_prefix("apply ").map(str::trim)
        && let Some(concrete) = instantiate_xr_param_rpl(tree, callee, rpl, model)
    {
        stmt.call_policy = Some(concrete);
        return true;
    }
    apply_rpl_action_line(line, stmt)
}

fn parse_rpl_condition(cond: &str, stmt: &mut RoutePolicyStatement) -> bool {
    fn strip_parens(mut s: &str) -> &str {
        while s.starts_with('(') && s.ends_with(')') {
            s = s[1..s.len() - 1].trim();
        }
        s
    }
    let clauses: Vec<&str> = strip_parens(cond.trim())
        .split(" and ")
        .map(str::trim)
        .collect();
    if clauses.is_empty() {
        return false;
    }
    for clause in clauses {
        let clause = strip_parens(clause);
        let (negated, inner) = clause
            .strip_prefix("not ")
            .map_or((false, clause), |rest| (true, rest.trim()));
        if let Some(set_name) = inner.strip_prefix("destination in ") {
            let dst = if negated {
                &mut stmt.match_not_prefix_lists
            } else {
                &mut stmt.match_prefix_lists
            };
            dst.push(set_name.trim().to_string());
        } else if let Some(cl_name) = inner
            .strip_prefix("community matches-any ")
            .or_else(|| inner.strip_prefix("extcommunity rt matches-any "))
            .or_else(|| inner.strip_prefix("extcommunity rt matches-every "))
        {
            let dst = if negated {
                &mut stmt.match_not_communities
            } else {
                &mut stmt.match_communities
            };
            dst.push(cl_name.trim().to_string());
        } else if let Some(rest) = inner.strip_prefix("as-path length ") {
            let toks: Vec<&str> = rest.split_whitespace().collect();
            match toks.as_slice() {
                ["ge", n_s] if n_s.parse::<u32>().is_ok() => {
                    stmt.match_as_path_length_ge = n_s.parse().ok();
                }
                ["le", n_s] if n_s.parse::<u32>().is_ok() => {
                    stmt.match_as_path_length_le = n_s.parse().ok();
                }
                _ => return false,
            }
        } else if let Some(rest) = inner.strip_prefix("as-path passes-through ") {
            let asn = rest.trim().trim_matches('\'').trim_matches('"');
            let regex = format!("_{asn}_");
            if negated {
                stmt.match_not_as_path_regex = Some(regex);
            } else {
                stmt.match_as_path_regex = Some(regex);
            }
        } else {
            return false;
        }
    }
    true
}

fn apply_rpl_action_line(line: &str, stmt: &mut RoutePolicyStatement) -> bool {
    match line {
        "pass" | "done" => {
            stmt.action = RoutePolicyAction::Permit;
            return true;
        }
        "drop" => {
            stmt.action = RoutePolicyAction::Deny;
            return true;
        }
        _ => {}
    }
    if let Some(lp) = ios_family::strip_parse::<u32>(line, "set local-preference ") {
        stmt.set_local_preference = Some(lp);
        return true;
    }
    if let Some(med) = ios_family::strip_parse::<u32>(line, "set med ") {
        stmt.set_metric = Some(med);
        return true;
    }
    if let Some(nh) = ios_family::strip_parse::<IpAddr>(line, "set next-hop ") {
        stmt.set_next_hop = Some(nh);
        return true;
    }
    if let Some(rest) = line.strip_prefix("prepend as-path ") {
        let asns: Option<Vec<u32>> = rest
            .split_whitespace()
            .map(|t| t.parse::<u32>().ok())
            .collect();
        if let Some(list) = asns
            && !list.is_empty()
        {
            stmt.set_as_path_prepend = list;
            return true;
        }
    }
    if let Some(rest) = line.strip_prefix("set community ") {
        let additive = rest.ends_with(" additive");
        let inner = rest
            .strip_suffix(" additive")
            .unwrap_or(rest)
            .trim()
            .trim_start_matches('(')
            .trim_end_matches(')');
        let comms: Vec<String> = inner
            .split(|c: char| c == ',' || c.is_whitespace())
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .collect();
        if !comms.is_empty() {
            if additive {
                stmt.add_communities.extend(comms);
            } else {
                stmt.set_communities = comms;
            }
            return true;
        }
    }
    if let Some(del) = line.strip_prefix("delete community in ") {
        stmt.delete_communities.push(del.trim().to_string());
        return true;
    }
    if let Some(o) = line
        .strip_prefix("set origin ")
        .and_then(ios_family::parse_bgp_origin)
    {
        stmt.set_origin = Some(o);
        return true;
    }
    if let Some(tag) = ios_family::strip_parse::<u32>(line, "set tag ") {
        stmt.set_tag = Some(tag);
        return true;
    }
    if let Some(callee) = line.strip_prefix("apply ").map(str::trim)
        && !callee.is_empty()
        && !callee.contains(char::is_whitespace)
    {
        stmt.call_policy = Some(callee.to_string());
        return true;
    }
    false
}

#[allow(clippy::cognitive_complexity)]
fn emit_xr_route_policies(
    tree: &mut Tree,
    policies: &BTreeMap<String, RoutePolicy>,
) -> Result<(), RenderError> {
    let mut e = ios_family::Emitter::new(tree, false);
    for pol in policies.values() {
        let pol_id = e.line(e.tree.root, &format!("route-policy {}", pol.name))?;
        for stmt in &pol.statements {
            let mut conds = Vec::new();
            for pl in &stmt.match_prefix_lists {
                conds.push(format!("destination in {pl}"));
            }
            for pl in &stmt.match_not_prefix_lists {
                conds.push(format!("not destination in {pl}"));
            }
            for cl in &stmt.match_communities {
                conds.push(format!("community matches-any {cl}"));
            }
            for cl in &stmt.match_not_communities {
                conds.push(format!("not community matches-any {cl}"));
            }
            if let Some(min_len) = stmt.match_as_path_length_ge {
                conds.push(format!("as-path length ge {min_len}"));
            }
            if let Some(max_len) = stmt.match_as_path_length_le {
                conds.push(format!("as-path length le {max_len}"));
            }
            if let Some(re) = &stmt.match_as_path_regex {
                conds.push(format!("as-path passes-through '{}'", re.trim_matches('_')));
            }
            if let Some(re) = &stmt.match_not_as_path_regex {
                conds.push(format!(
                    "not as-path passes-through '{}'",
                    re.trim_matches('_')
                ));
            }
            let has_if = !conds.is_empty();
            if has_if {
                e.line(pol_id, &format!("if {} then", conds.join(" and ")))?;
            }
            e.opt(pol_id, stmt.set_local_preference, "set local-preference")?;
            e.opt(pol_id, stmt.set_metric, "set med")?;
            e.opt(pol_id, stmt.set_next_hop, "set next-hop")?;
            if !stmt.set_as_path_prepend.is_empty() {
                e.line(
                    pol_id,
                    &format!(
                        "prepend as-path {}",
                        ios_family::join_display(&stmt.set_as_path_prepend)
                    ),
                )?;
            }
            if !stmt.set_communities.is_empty() {
                e.line(
                    pol_id,
                    &format!("set community ({})", stmt.set_communities.join(", ")),
                )?;
            }
            if !stmt.add_communities.is_empty() {
                e.line(
                    pol_id,
                    &format!(
                        "set community ({}) additive",
                        stmt.add_communities.join(", ")
                    ),
                )?;
            }
            for del in &stmt.delete_communities {
                e.line(pol_id, &format!("delete community in {del}"))?;
            }
            e.opt_fmt(pol_id, stmt.set_origin, |o| {
                format!("set origin {}", ios_family::format_bgp_origin(o))
            })?;
            e.opt(pol_id, stmt.set_tag, "set tag")?;
            e.opt_str(pol_id, stmt.call_policy.as_deref(), "apply")?;
            e.line(
                pol_id,
                match stmt.action {
                    RoutePolicyAction::Permit => "pass",
                    RoutePolicyAction::Deny => "drop",
                },
            )?;
            e.flag(pol_id, has_if, "endif")?;
        }
        e.line(pol_id, "end-policy")?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn lower_xr_bgp_common_child(
    tree: &Tree,
    cid: NodeId,
    line: &str,
    allow_vpn_af: bool,
    proc: &mut BgpProcess,
    rpl: &mut XrRplCtx<'_>,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) -> Option<bool> {
    if let Some(rid) = ios_family::strip_parse::<Ipv4Addr>(line, "bgp router-id ") {
        proc.router_id = Some(rid);
        consumed.mark(cid);
        return Some(true);
    }
    if let Some(secs) = ios_family::strip_parse::<u32>(line, "bgp update-delay ") {
        proc.update_delay_seconds = Some(secs);
        consumed.mark(cid);
        return Some(true);
    }
    let (negated, base) = line
        .strip_prefix("no ")
        .map_or((false, line), |b| (true, b));
    match base {
        "update wait-for-convergence" => {
            proc.update_wait_for_convergence = !negated;
            consumed.mark(cid);
            return Some(true);
        }
        "update wait-install" => {
            proc.update_wait_install = !negated;
            consumed.mark(cid);
            return Some(true);
        }
        _ => {}
    }
    let is_af = matches!(
        line,
        "address-family ipv4 unicast" | "address-family ipv6 unicast"
    ) || (allow_vpn_af
        && matches!(
            line,
            "address-family vpnv4 unicast" | "address-family vpnv6 unicast"
        ));
    if is_af {
        let ok = lower_xr_bgp_af(tree, cid, proc, model, consumed);
        if ok {
            consumed.mark(cid);
        }
        return Some(ok);
    }
    if let Some(pg_name) = line.strip_prefix("neighbor-group ").map(str::trim)
        && !pg_name.is_empty()
        && !pg_name.contains(char::is_whitespace)
    {
        let ok = lower_xr_bgp_peer_group_stanza(tree, cid, pg_name, proc, rpl, model, consumed);
        if ok {
            consumed.mark(cid);
        }
        return Some(ok);
    }
    if let Some(peer_ip) = ios_family::strip_parse::<IpAddr>(line, "neighbor ") {
        let ok = lower_xr_bgp_neighbor_stanza(tree, cid, peer_ip, proc, rpl, model, consumed);
        if ok {
            consumed.mark(cid);
        }
        return Some(ok);
    }
    None
}

fn lower_xr_bgp(
    tree: &Tree,
    node_id: NodeId,
    as_s: &str,
    rpl: &mut XrRplCtx<'_>,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let Ok(local_as) = as_s.parse::<u32>() else {
        return;
    };
    let mut proc = BgpProcess::new(local_as);
    let mut all_ok = true;
    for (cid, line, _) in ios_family::child_nodes(tree, node_id) {
        if let Some(ok) =
            lower_xr_bgp_common_child(tree, cid, line, true, &mut proc, rpl, model, consumed)
        {
            all_ok &= ok;
        } else if let Some(confed_id) =
            ios_family::strip_parse::<u32>(line, "bgp confederation identifier ")
        {
            proc.confederation_id = Some(confed_id);
            consumed.mark(cid);
        } else if line == "bgp confederation peers" {
            let peers_ok =
                ios_family::lower_children_with(tree, cid, consumed, |_, pline, _, _| {
                    pline.parse::<u32>().is_ok_and(|asn| {
                        if !proc.confederation_peers.contains(&asn) {
                            proc.confederation_peers.push(asn);
                        }
                        true
                    })
                });
            if peers_ok {
                consumed.mark(cid);
            } else {
                all_ok = false;
            }
        } else if line == "bgp bestpath as-path multipath-relax" {
            proc.multipath_relax = true;
            consumed.mark(cid);
        } else if let Some(vrf_name) = line.strip_prefix("vrf ").map(str::trim)
            && !vrf_name.is_empty()
            && !vrf_name.contains(char::is_whitespace)
        {
            if lower_xr_bgp_vrf_stanza(tree, cid, local_as, vrf_name, rpl, model, consumed) {
                consumed.mark(cid);
            } else {
                all_ok = false;
            }
        } else {
            all_ok = false;
        }
    }
    if all_ok {
        consumed.mark(node_id);
    }
    model.routing.bgp_processes.push(proc);
}

fn lower_xr_bgp_vrf_stanza(
    tree: &Tree,
    vrf_id: NodeId,
    local_as: u32,
    vrf_name: &str,
    rpl: &mut XrRplCtx<'_>,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) -> bool {
    let mut vrf_proc = BgpProcess::new(local_as);
    vrf_proc.vrf = vrf_name.to_string();
    ios_family::push_ref(
        &mut Vec::new(),
        StructureKind::Vrf,
        vrf_name,
        format!("router bgp {local_as} vrf"),
        &format!("vrf {vrf_name}"),
    );

    let mut vrf_ok = true;
    for (cid, line, _) in ios_family::child_nodes(tree, vrf_id) {
        if let Some(ok) =
            lower_xr_bgp_common_child(tree, cid, line, false, &mut vrf_proc, rpl, model, consumed)
        {
            vrf_ok &= ok;
        } else if let Some(rd_s) = line.strip_prefix("rd ").map(str::trim)
            && !rd_s.is_empty()
            && let Some(vrf) = model.vrfs.get_mut(vrf_name)
        {
            vrf.route_distinguisher = Some(rd_s.to_string());
            consumed.mark(cid);
        } else {
            vrf_ok = false;
        }
    }
    model.routing.bgp_processes.push(vrf_proc);
    vrf_ok
}

fn lower_xr_bgp_af(
    tree: &Tree,
    af_id: NodeId,
    proc: &mut BgpProcess,
    _model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) -> bool {
    ios_family::lower_children_with(tree, af_id, consumed, |af_cid, af_line, _, consumed| {
        if let Some(p) = ios_family::strip_parse::<IpPrefix>(af_line, "network ") {
            proc.networks.push(p);
            true
        } else if let Some(mp) = ios_family::strip_parse::<u32>(af_line, "maximum-paths ebgp ")
            .or_else(|| ios_family::strip_parse::<u32>(af_line, "maximum-paths ibgp "))
        {
            proc.maximum_paths = Some(mp);
            true
        } else if let Some(rest) = af_line.strip_prefix("redistribute ") {
            let (flag, tail) = if let Some(t) = rest.strip_prefix("connected") {
                (&mut proc.redistribute_connected, t)
            } else if let Some(t) = rest.strip_prefix("static") {
                (&mut proc.redistribute_static, t)
            } else {
                return false;
            };
            if tail.is_empty() {
                *flag = true;
                true
            } else if let Some(rp) = tail.strip_prefix(" route-policy ").map(str::trim)
                && !rp.is_empty()
                && !rp.contains(char::is_whitespace)
            {
                *flag = true;
                ios_family::push_ref(
                    &mut Vec::new(),
                    StructureKind::RoutePolicy,
                    rp,
                    format!("router bgp {} vrf {} redistribute", proc.local_as, proc.vrf),
                    af_line,
                );
                true
            } else {
                false
            }
        } else if af_line == "update wait-install" {
            proc.update_wait_install = true;
            true
        } else if af_line == "no update wait-install" {
            proc.update_wait_install = false;
            true
        } else if af_line == "update wait-for-convergence" {
            proc.update_wait_for_convergence = true;
            true
        } else if af_line == "no update wait-for-convergence" {
            proc.update_wait_for_convergence = false;
            true
        } else if af_line == "segment-routing srv6" {
            crate::srv6_codecs::lower_xr_bgp_srv6_block(
                tree,
                af_cid,
                &mut proc.srv6_locator,
                &mut proc.srv6_alloc_mode,
                consumed,
            )
        } else {
            false
        }
    })
}

fn lower_xr_bgp_peer_group_stanza(
    tree: &Tree,
    cid: NodeId,
    pg_name: &str,
    proc: &mut BgpProcess,
    rpl: &mut XrRplCtx<'_>,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) -> bool {
    let mut pg = BgpPeerGroup::new(pg_name);
    let pg_ok = ios_family::lower_children_with(tree, cid, consumed, |ncid, nline, _, consumed| {
        lower_xr_bgp_peer_group_line(tree, ncid, nline, &mut pg, rpl, model, consumed)
    });
    proc.peer_groups.insert(pg_name.to_string(), pg);
    pg_ok
}

macro_rules! lower_xr_bgp_peer_line_common {
    ($tree:expr, $ncid:expr, $nline:expr, $peer:expr, $rpl:expr, $model:expr, $consumed:expr) => {{
        if let Some(asn) = ios_family::strip_parse::<u32>($nline, "remote-as ") {
            $peer.remote_as = Some(asn);
            return true;
        }
        if let Some(desc) = $nline.strip_prefix("description ") {
            $peer.description = Some(desc.trim().to_string());
            return true;
        }
        if let Some(src) = $nline.strip_prefix("update-source ") {
            $peer.update_source = Some(canonicalize_xr_interface_name(src.trim()));
            return true;
        }
        if let Some(ttl) = ios_family::strip_parse::<u8>($nline, "ebgp-multihop ") {
            $peer.ebgp_multihop = Some(ttl);
            return true;
        }
        if let Some(rest) = $nline.strip_prefix("local-as ") {
            let toks: Vec<&str> = rest.split_whitespace().collect();
            if let Some(Ok(asn)) = toks.first().map(|s| s.parse::<u32>()) {
                $peer.local_as = Some(asn);
                for &tok in &toks[1..] {
                    if tok == "no-prepend" {
                        $peer.local_as_no_prepend = true;
                    } else if tok == "replace-as" {
                        $peer.local_as_replace_as = true;
                    }
                }
                return true;
            }
        }
        if matches!(
            $nline,
            "capability extended-nexthop" | "extended-nexthop" | "extended-nexthop-encoding"
        ) {
            $peer.extended_nexthop = true;
            return true;
        }
        if $nline == "shutdown" {
            $peer.enabled = Some(false);
            return true;
        }
        if matches!(
            $nline,
            "address-family ipv4 unicast"
                | "address-family ipv6 unicast"
                | "address-family vpnv4 unicast"
                | "address-family vpnv6 unicast"
        ) {
            return ios_family::lower_children_with($tree, $ncid, $consumed, |_, af_line, _, _| {
                if let Some(rest) = af_line.strip_prefix("route-policy ") {
                    if let Some((expr, is_in)) = rest
                        .strip_suffix(" in")
                        .map(|e| (e, true))
                        .or_else(|| rest.strip_suffix(" out").map(|e| (e, false)))
                    {
                        let resolved = instantiate_xr_param_rpl($tree, expr, $rpl, $model)
                            .unwrap_or_else(|| expr.trim().to_string());
                        if is_in {
                            $peer.import_policy = Some(resolved);
                        } else {
                            $peer.export_policy = Some(resolved);
                        }
                        return true;
                    }
                }
                let toks: Vec<&str> = af_line.split_whitespace().collect();
                match toks.as_slice() {
                    ["route-policy", name, "in"] => {
                        $peer.import_policy = Some((*name).to_string());
                        true
                    }
                    ["route-policy", name, "out"] => {
                        $peer.export_policy = Some((*name).to_string());
                        true
                    }
                    ["next-hop-self"] => {
                        $peer.next_hop_self = true;
                        true
                    }
                    ["route-reflector-client"] => {
                        $peer.route_reflector_client = true;
                        true
                    }
                    ["send-community-ebgp"] => {
                        $peer.send_community = true;
                        true
                    }
                    ["send-extended-community-ebgp"] => {
                        $peer.send_extended_community = true;
                        true
                    }
                    ["soft-reconfiguration", "inbound"] => {
                        $peer.soft_reconfiguration_inbound = true;
                        true
                    }
                    ["soft-reconfiguration", "inbound", "always"] => {
                        $peer.soft_reconfiguration_inbound = true;
                        $peer.soft_reconfiguration_inbound_always = true;
                        true
                    }
                    ["default-originate"] => {
                        $peer.default_originate = true;
                        true
                    }
                    ["default-originate", "route-policy", rm] => {
                        $peer.default_originate = true;
                        $peer.default_originate_route_map = Some((*rm).to_string());
                        true
                    }
                    ["allowas-in"] => {
                        $peer.allowas_in = Some(3);
                        true
                    }
                    ["allowas-in", c_s] => c_s.parse::<u8>().is_ok_and(|c| {
                        $peer.allowas_in = Some(c);
                        true
                    }),
                    ["as-override"] => {
                        $peer.as_override = true;
                        true
                    }
                    ["maximum-prefix", rest @ ..] => ios_family::parse_bgp_maximum_prefix(rest)
                        .is_some_and(|mp| {
                            $peer.maximum_prefix = Some(mp);
                            true
                        }),
                    ["remove-private-as" | "remove-private-AS"] => {
                        $peer.remove_private_as = true;
                        true
                    }
                    ["extended-nexthop-encoding" | "extended-nexthop"]
                    | ["capability", "extended-nexthop"] => {
                        $peer.extended_nexthop = true;
                        true
                    }
                    ["weight", w_s] => w_s.parse::<u32>().is_ok_and(|w| {
                        $peer.weight = Some(w);
                        true
                    }),
                    _ => false,
                }
            });
        }
        false
    }};
}

#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
fn lower_xr_bgp_peer_group_line(
    tree: &Tree,
    ncid: NodeId,
    nline: &str,
    pg: &mut BgpPeerGroup,
    rpl: &mut XrRplCtx<'_>,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) -> bool {
    lower_xr_bgp_peer_line_common!(tree, ncid, nline, pg, rpl, model, consumed)
}

fn lower_xr_bgp_neighbor_stanza(
    tree: &Tree,
    cid: NodeId,
    peer_ip: IpAddr,
    proc: &mut BgpProcess,
    rpl: &mut XrRplCtx<'_>,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) -> bool {
    let mut nbr = BgpNeighbor::new(peer_ip);
    let nbr_ok =
        ios_family::lower_children_with(tree, cid, consumed, |ncid, nline, _, consumed| {
            lower_xr_bgp_neighbor_line(tree, ncid, nline, &mut nbr, rpl, model, consumed)
        });
    proc.neighbors.insert(peer_ip, nbr);
    nbr_ok
}

#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
fn lower_xr_bgp_neighbor_line(
    tree: &Tree,
    ncid: NodeId,
    nline: &str,
    nbr: &mut BgpNeighbor,
    rpl: &mut XrRplCtx<'_>,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) -> bool {
    if let Some(pg_name) = nline.strip_prefix("use neighbor-group ").map(str::trim)
        && !pg_name.is_empty()
        && !pg_name.contains(char::is_whitespace)
    {
        nbr.peer_group = Some(pg_name.to_string());
        return true;
    }
    if matches!(
        nline,
        "address-family ipv4 unicast" | "address-family ipv6 unicast"
    ) {
        nbr.activated = Some(true);
    }
    lower_xr_bgp_peer_line_common!(tree, ncid, nline, nbr, rpl, model, consumed)
}

fn emit_xr_bgp_af_body(
    tree: &mut Tree,
    parent_id: NodeId,
    proc: &BgpProcess,
    always_emit: bool,
) -> Result<(), RenderError> {
    let has_af = proc.maximum_paths.is_some()
        || !proc.networks.is_empty()
        || proc.redistribute_connected
        || proc.redistribute_static;
    if !always_emit && !has_af {
        return Ok(());
    }
    let mut e = ios_family::Emitter::new(tree, false);
    let af_id = e.line(parent_id, "address-family ipv4 unicast")?;
    e.opt(af_id, proc.maximum_paths, "maximum-paths ebgp")?;
    for net in &proc.networks {
        e.line(af_id, &format!("network {net}"))?;
    }
    e.flags(
        af_id,
        &[
            (proc.redistribute_connected, "redistribute connected"),
            (proc.redistribute_static, "redistribute static"),
        ],
    )
}

fn emit_xr_bgp_vrf_process(
    tree: &mut Tree,
    bgp_nodes: &mut BTreeMap<u32, NodeId>,
    proc: &BgpProcess,
) -> Result<(), RenderError> {
    let bgp_id = if let Some(&id) = bgp_nodes.get(&proc.local_as) {
        id
    } else {
        let id = ios_family::add_line_f(tree, tree.root, &format!("router bgp {}", proc.local_as))?;
        bgp_nodes.insert(proc.local_as, id);
        id
    };
    let mut e = ios_family::Emitter::new(tree, false);
    let vrf_id = e.line(bgp_id, &format!("vrf {}", proc.vrf))?;
    e.opt(vrf_id, proc.router_id, "bgp router-id")?;
    e.opt(vrf_id, proc.update_delay_seconds, "bgp update-delay")?;
    e.flags(
        vrf_id,
        &[
            (
                proc.update_wait_for_convergence,
                "update wait-for-convergence",
            ),
            (proc.update_wait_install, "update wait-install"),
        ],
    )?;
    emit_xr_bgp_af_body(e.tree, vrf_id, proc, false)?;
    for pg in proc.peer_groups.values() {
        emit_xr_bgp_peer_group(e.tree, vrf_id, pg)?;
    }
    for nbr in proc.neighbors.values() {
        emit_xr_bgp_neighbor(e.tree, vrf_id, nbr)?;
    }
    Ok(())
}

fn emit_xr_bgp_processes(tree: &mut Tree, procs: &[BgpProcess]) -> Result<(), RenderError> {
    let mut bgp_nodes: BTreeMap<u32, NodeId> = BTreeMap::new();
    for proc in procs.iter().filter(|p| p.vrf == DEFAULT_VRF) {
        let mut e = ios_family::Emitter::new(tree, false);
        let bgp_id = e.line(e.tree.root, &format!("router bgp {}", proc.local_as))?;
        bgp_nodes.insert(proc.local_as, bgp_id);
        e.opt(bgp_id, proc.router_id, "bgp router-id")?;
        e.opt(bgp_id, proc.update_delay_seconds, "bgp update-delay")?;
        e.flags(
            bgp_id,
            &[
                (
                    proc.update_wait_for_convergence,
                    "update wait-for-convergence",
                ),
                (proc.update_wait_install, "update wait-install"),
            ],
        )?;
        e.opt(
            bgp_id,
            proc.confederation_id,
            "bgp confederation identifier",
        )?;
        if !proc.confederation_peers.is_empty() {
            let peers_id = e.line(bgp_id, "bgp confederation peers")?;
            for &asn in &proc.confederation_peers {
                e.line(peers_id, &asn.to_string())?;
            }
        }
        e.flag(
            bgp_id,
            proc.multipath_relax,
            "bgp bestpath as-path multipath-relax",
        )?;
        emit_xr_bgp_af_body(e.tree, bgp_id, proc, true)?;
        for pg in proc.peer_groups.values() {
            emit_xr_bgp_peer_group(e.tree, bgp_id, pg)?;
        }
        for nbr in proc.neighbors.values() {
            emit_xr_bgp_neighbor(e.tree, bgp_id, nbr)?;
        }
    }
    for proc in procs.iter().filter(|p| p.vrf != DEFAULT_VRF) {
        emit_xr_bgp_vrf_process(tree, &mut bgp_nodes, proc)?;
    }
    Ok(())
}

macro_rules! emit_xr_bgp_peer_common {
    ($tree:expr, $peer_id:expr, $peer:expr, $extra_has_af:expr) => {{
        let mut e = ios_family::Emitter::new($tree, false);
        e.opt($peer_id, $peer.remote_as, "remote-as")?;
        e.opt_str($peer_id, $peer.description.as_deref(), "description")?;
        e.opt_str($peer_id, $peer.update_source.as_deref(), "update-source")?;
        e.opt($peer_id, $peer.ebgp_multihop, "ebgp-multihop")?;
        if let Some(las) = $peer.local_as {
            let mut line = format!("local-as {las}");
            if $peer.local_as_no_prepend {
                line.push_str(" no-prepend");
            }
            if $peer.local_as_replace_as {
                line.push_str(" replace-as");
            }
            e.line($peer_id, &line)?;
        }
        e.flag($peer_id, !$peer.is_enabled(), "shutdown")?;
        let has_af = $extra_has_af
            || $peer.import_policy.is_some()
            || $peer.export_policy.is_some()
            || $peer.next_hop_self
            || $peer.route_reflector_client
            || $peer.default_originate
            || $peer.allowas_in.is_some()
            || $peer.as_override
            || $peer.maximum_prefix.is_some()
            || $peer.remove_private_as
            || $peer.extended_nexthop
            || $peer.weight.is_some();
        if has_af {
            let af_id = e.line($peer_id, "address-family ipv4 unicast")?;
            e.opt_fmt(af_id, $peer.import_policy.as_deref(), |p| {
                format!("route-policy {p} in")
            })?;
            e.opt_fmt(af_id, $peer.export_policy.as_deref(), |p| {
                format!("route-policy {p} out")
            })?;
            e.flags(
                af_id,
                &[
                    ($peer.next_hop_self, "next-hop-self"),
                    ($peer.route_reflector_client, "route-reflector-client"),
                    ($peer.send_community, "send-community-ebgp"),
                    (
                        $peer.send_extended_community,
                        "send-extended-community-ebgp",
                    ),
                    (
                        $peer.soft_reconfiguration_inbound_always,
                        "soft-reconfiguration inbound always",
                    ),
                    (
                        !$peer.soft_reconfiguration_inbound_always
                            && $peer.soft_reconfiguration_inbound,
                        "soft-reconfiguration inbound",
                    ),
                ],
            )?;
            if $peer.default_originate {
                let line = $peer.default_originate_route_map.as_ref().map_or_else(
                    || "default-originate".to_string(),
                    |rm| format!("default-originate route-policy {rm}"),
                );
                e.line(af_id, &line)?;
            }
            e.opt(af_id, $peer.allowas_in, "allowas-in")?;
            e.flag(af_id, $peer.as_override, "as-override")?;
            if let Some(mp) = $peer.maximum_prefix {
                e.line(af_id, &ios_family::format_bgp_maximum_prefix(mp))?;
            }
            e.flags(
                af_id,
                &[
                    ($peer.remove_private_as, "remove-private-as"),
                    ($peer.extended_nexthop, "extended-nexthop-encoding"),
                ],
            )?;
            e.opt(af_id, $peer.weight, "weight")?;
        }
    }};
}

#[allow(clippy::cognitive_complexity)]
fn emit_xr_bgp_peer_group(
    tree: &mut Tree,
    bgp_id: NodeId,
    pg: &BgpPeerGroup,
) -> Result<(), RenderError> {
    let pg_id = ios_family::add_line_f(tree, bgp_id, &format!("neighbor-group {}", pg.name))?;
    emit_xr_bgp_peer_common!(tree, pg_id, pg, false);
    Ok(())
}

#[allow(clippy::cognitive_complexity)]
fn emit_xr_bgp_neighbor(
    tree: &mut Tree,
    bgp_id: NodeId,
    nbr: &BgpNeighbor,
) -> Result<(), RenderError> {
    let nbr_id = ios_family::add_line_f(tree, bgp_id, &format!("neighbor {}", nbr.peer_ip))?;
    if let Some(pg) = &nbr.peer_group {
        ios_family::add_line_f(tree, nbr_id, &format!("use neighbor-group {pg}"))?;
    }
    emit_xr_bgp_peer_common!(tree, nbr_id, nbr, nbr.activated == Some(true));
    Ok(())
}

fn lower_xr_track(
    tree: &Tree,
    node_id: NodeId,
    id_s: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let Ok(id) = id_s.parse::<u32>() else {
        return;
    };
    for cid in tree.arena[node_id].children.iter() {
        let Some(child) = tree.get(cid) else {
            continue;
        };
        let line = child.text.trim();
        let toks: Vec<&str> = line.split_whitespace().collect();
        let kind = match toks.as_slice() {
            ["type", "line-protocol", "state", "interface", iface] => {
                Some(TrackKind::InterfaceLineProtocol {
                    interface: canonicalize_xr_interface_name(iface),
                })
            }
            ["type", "route", "reachability", cidr] => cidr
                .parse::<IpPrefix>()
                .ok()
                .map(|prefix| TrackKind::IpRouteReachability { prefix, vrf: None }),
            _ => None,
        };
        if let Some(k) = kind {
            model
                .routing
                .track_objects
                .insert(id, TrackObject::new(id, k));
            consumed.mark(cid);
            consumed.mark(node_id);
        }
    }
}

fn emit_xr_track_objects(
    tree: &mut Tree,
    tracks: &BTreeMap<u32, TrackObject>,
) -> Result<(), RenderError> {
    for track in tracks.values() {
        let tid = ios_family::add_line_f(tree, tree.root, &format!("track {}", track.id))?;
        match &track.kind {
            TrackKind::InterfaceLineProtocol { interface } => {
                ios_family::add_line_f(
                    tree,
                    tid,
                    &format!("type line-protocol state interface {interface}"),
                )?;
            }
            TrackKind::IpRouteReachability { prefix, .. } => {
                ios_family::add_line_f(tree, tid, &format!("type route reachability {prefix}"))?;
            }
            TrackKind::IpSlaReachability { sla_id, .. } => {
                ios_family::add_line_f(tree, tid, &format!("type rtr {sla_id} reachability"))?;
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// IOS-XR router isis (including SR-MPLS, Flex-Algo, prefix-SID, TI-LFA) (#10136)
// ---------------------------------------------------------------------------

fn lower_xr_isis_af(
    tree: &Tree,
    af_id: NodeId,
    proc: &mut IsisProcess,
    consumed: &mut ConsumedNodes,
) -> bool {
    let mut all_ok = true;
    for cid in tree.arena[af_id].children.iter() {
        let Some(child) = tree.get(cid) else {
            continue;
        };
        let line = child.text.trim();
        if line == "redistribute connected" || line.starts_with("redistribute connected ") {
            proc.redistribute_connected = true;
            consumed.mark(cid);
        } else if line == "redistribute static" || line.starts_with("redistribute static ") {
            proc.redistribute_static = true;
            consumed.mark(cid);
        } else if line == "metric-style narrow" {
            proc.metric_style = IsisMetricStyle::Narrow;
            proc.explicit_metric_style = Some(IsisMetricStyle::Narrow);
            consumed.mark(cid);
        } else if line == "metric-style wide" {
            proc.metric_style = IsisMetricStyle::Wide;
            proc.explicit_metric_style = Some(IsisMetricStyle::Wide);
            consumed.mark(cid);
        } else if line == "microloop avoidance segment-routing" {
            proc.microloop_avoidance_sr = true;
            consumed.mark(cid);
        } else if !lower_xr_isis_af_sr(tree, cid, line, proc, consumed) {
            all_ok = false;
        }
    }
    if all_ok {
        consumed.mark(af_id);
    }
    all_ok
}

fn lower_xr_isis_af_sr(
    tree: &Tree,
    cid: NodeId,
    line: &str,
    proc: &mut IsisProcess,
    consumed: &mut ConsumedNodes,
) -> bool {
    if line == "segment-routing srv6" {
        return crate::srv6_codecs::lower_xr_isis_srv6_block(
            tree,
            cid,
            &mut proc.srv6_locators,
            consumed,
        );
    }
    if line == "segment-routing mpls" {
        proc.sr_mpls_enabled = true;
        let Some(child) = tree.get(cid) else {
            return true;
        };
        if !child.is_branch() {
            consumed.mark(cid);
            return true;
        }
        let mut sr_ok = true;
        for scid in tree.arena[cid].children.iter() {
            if tree
                .get(scid)
                .is_some_and(|sn| sn.text.trim() == "sr-prefer")
            {
                proc.sr_mpls_prefer = true;
                consumed.mark(scid);
            } else {
                sr_ok = false;
            }
        }
        if sr_ok {
            consumed.mark(cid);
        }
        return sr_ok;
    }
    if line == "segment-routing mpls sr-prefer" {
        proc.sr_mpls_enabled = true;
        proc.sr_mpls_prefer = true;
        consumed.mark(cid);
        return true;
    }
    if let Some(rest) = line.strip_prefix("segment-routing global-block ") {
        let parts: Vec<&str> = rest.split_whitespace().collect();
        if let [low_s, high_s] = parts.as_slice()
            && let (Ok(low), Ok(high)) = (low_s.parse::<u32>(), high_s.parse::<u32>())
        {
            proc.srgb = Some(hier_config_ir::LabelBlock::new(low, high));
            consumed.mark(cid);
            return true;
        }
    }
    false
}

fn lower_xr_isis_interface_af(
    tree: &Tree,
    af_id: NodeId,
    cfg: &mut IsisInterfaceConfig,
    ldp_igp_sync: &mut bool,
    consumed: &mut ConsumedNodes,
) -> bool {
    let all_ok =
        ios_family::lower_children_with(tree, af_id, consumed, |cid, line, is_leaf, consumed| {
            let toks: Vec<&str> = line.split_whitespace().collect();
            match toks.as_slice() {
                ["metric", val] => val.parse::<u32>().is_ok_and(|m| {
                    cfg.metric_l1 = Some(m);
                    cfg.metric_l2 = Some(m);
                    true
                }),
                ["metric", val, "level", lvl @ ("1" | "2")] => val.parse::<u32>().is_ok_and(|m| {
                    if *lvl == "1" {
                        cfg.metric_l1 = Some(m);
                    } else {
                        cfg.metric_l2 = Some(m);
                    }
                    true
                }),
                ["prefix-sid", rest @ ..] => crate::mpls_codecs::parse_sr_prefix_sid_tokens(rest)
                    .is_some_and(|sid| {
                        cfg.prefix_sids.push(sid);
                        true
                    }),
                ["fast-reroute", "per-prefix"] => {
                    cfg.frr_per_prefix = true;
                    is_leaf || lower_xr_isis_interface_frr_branch(tree, cid, cfg, consumed)
                }
                ["mpls", "ldp", "sync"] => {
                    *ldp_igp_sync = true;
                    true
                }
                ["fast-reroute", "per-prefix", "ti-lfa"]
                | ["fast-reroute", "per-prefix", "ti-lfa", "enable"] => {
                    cfg.frr_per_prefix = true;
                    cfg.frr_ti_lfa = true;
                    cfg.ti_lfa.get_or_insert_with(Default::default).enabled = true;
                    true
                }
                [
                    "fast-reroute",
                    "per-prefix",
                    "tiebreaker",
                    kind_tok,
                    "index",
                    idx_s,
                ] => {
                    crate::mpls_codecs::parse_ti_lfa_tiebreaker(kind_tok, idx_s).is_some_and(|tb| {
                        crate::mpls_codecs::record_isis_iface_tiebreaker(cfg, tb);
                        true
                    })
                }
                _ => false,
            }
        });
    if all_ok {
        consumed.mark(af_id);
    }
    all_ok
}

fn lower_xr_isis_interface_frr_branch(
    tree: &Tree,
    cid: NodeId,
    cfg: &mut IsisInterfaceConfig,
    consumed: &mut ConsumedNodes,
) -> bool {
    ios_family::lower_children_with(tree, cid, consumed, |_, line, _, _| {
        let stoks: Vec<&str> = line.split_whitespace().collect();
        match stoks.as_slice() {
            ["ti-lfa"] | ["ti-lfa", "enable"] => {
                cfg.frr_ti_lfa = true;
                true
            }
            ["tiebreaker", kind_tok, "index", idx_s] => {
                crate::mpls_codecs::parse_ti_lfa_tiebreaker(kind_tok, idx_s).is_some_and(|tb| {
                    crate::mpls_codecs::record_isis_iface_tiebreaker(cfg, tb);
                    true
                })
            }
            _ => false,
        }
    })
}

fn lower_xr_isis_interface(
    tree: &Tree,
    iface_node_id: NodeId,
    raw_iface: &str,
    proc: &mut IsisProcess,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) -> bool {
    let iface_name = canonicalize_xr_interface_name(raw_iface);
    let iface = model
        .interfaces
        .entry(iface_name.clone())
        .or_insert_with(|| NeutralInterface::new(iface_name.clone()));
    let tag_opt = (!proc.tag.is_empty()).then(|| proc.tag.clone());
    let cfg = iface
        .protocols_mut()
        .isis
        .get_or_insert_with(|| IsisInterfaceConfig::new(tag_opt));

    let mut iface_ldp_sync = false;
    let all_ok =
        ios_family::lower_children_with(tree, iface_node_id, consumed, |cid, line, _, consumed| {
            match line {
                "passive" => {
                    cfg.passive = true;
                    proc.passive_interfaces.insert(iface_name.clone());
                    true
                }
                "point-to-point" => {
                    cfg.network_type = Some(IsisNetworkType::PointToPoint);
                    true
                }
                "hello-padding disable" => {
                    cfg.hello_padding_disable = true;
                    true
                }
                "bfd fast-detect ipv4" | "bfd fast-detect" => {
                    cfg.bfd = Some(InterfaceBfdConfig {
                        enabled: true,
                        timers: None,
                        profile: None,
                    });
                    true
                }
                "address-family ipv4 unicast" | "address-family ipv6 unicast" => {
                    let mut ldp_sync = false;
                    let ok = lower_xr_isis_interface_af(tree, cid, cfg, &mut ldp_sync, consumed);
                    iface_ldp_sync |= ldp_sync;
                    ok
                }
                _ => line
                    .strip_prefix("circuit-type ")
                    .and_then(|s| ios_family::parse_isis_level(s.trim()))
                    .is_some_and(|lvl| {
                        cfg.level = Some(lvl);
                        true
                    }),
            }
        });
    if iface_ldp_sync {
        iface.mpls_mut().ldp_igp_sync = true;
    }
    if all_ok {
        consumed.mark(iface_node_id);
    }
    all_ok
}

fn lower_xr_isis_affinity_map(
    tree: &Tree,
    map_id: NodeId,
    proc: &mut IsisProcess,
    consumed: &mut ConsumedNodes,
) -> bool {
    let all_ok = ios_family::lower_children_with(tree, map_id, consumed, |_, line, _, _| {
        let toks: Vec<&str> = line.split_whitespace().collect();
        if let ["name", name, "bit-position", bit_s] = toks.as_slice()
            && let Ok(bit) = bit_s.parse::<u8>()
        {
            proc.affinity_map.insert((*name).to_string(), bit);
            true
        } else {
            false
        }
    });
    if all_ok {
        consumed.mark(map_id);
    }
    all_ok
}

fn lower_xr_isis_flex_algo(
    tree: &Tree,
    fa_id: NodeId,
    algo_id: u8,
    proc: &mut IsisProcess,
    consumed: &mut ConsumedNodes,
) -> bool {
    let mut fa = proc
        .flex_algos
        .remove(&algo_id)
        .unwrap_or_else(|| IsisFlexAlgo {
            id: algo_id,
            ..IsisFlexAlgo::default()
        });
    let all_ok = ios_family::lower_children_with(tree, fa_id, consumed, |_, line, _, _| {
        let toks: Vec<&str> = line.split_whitespace().collect();
        match toks.as_slice() {
            ["metric-type", mt] => {
                fa.metric_type = Some((*mt).to_string());
                true
            }
            ["priority", prio_s] => prio_s.parse::<u8>().is_ok_and(|p| {
                fa.priority = Some(p);
                true
            }),
            ["advertise-definition"] => {
                fa.advertise_definition = true;
                true
            }
            [
                "affinity",
                kind @ ("exclude-any" | "include-any" | "include-all"),
                names @ ..,
            ] if !names.is_empty() => {
                let dst = match *kind {
                    "exclude-any" => &mut fa.affinity_exclude_any,
                    "include-any" => &mut fa.affinity_include_any,
                    _ => &mut fa.affinity_include_all,
                };
                for &n in names {
                    let s = n.to_string();
                    if !dst.contains(&s) {
                        dst.push(s);
                    }
                }
                true
            }
            _ => false,
        }
    });
    proc.flex_algos.insert(algo_id, fa);
    if all_ok {
        consumed.mark(fa_id);
    }
    all_ok
}

fn lower_xr_isis(
    tree: &Tree,
    node_id: NodeId,
    tag: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let mut proc = IsisProcess::new(tag);
    let mut all_ok = true;

    for cid in tree.arena[node_id].children.iter() {
        if let Some(child) = tree.get(cid)
            && !lower_xr_isis_child(tree, cid, child.text.trim(), &mut proc, model, consumed)
        {
            all_ok = false;
        }
    }

    if all_ok {
        consumed.mark(node_id);
    }
    model.routing.isis_processes.push(proc);
}

fn lower_xr_isis_child(
    tree: &Tree,
    cid: NodeId,
    line: &str,
    proc: &mut IsisProcess,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) -> bool {
    if let Some(net_s) = line.strip_prefix("net ")
        && let Some(net) = IsisNetAddress::parse(net_s.trim())
    {
        proc.net_address = Some(net);
        consumed.mark(cid);
        return true;
    }
    if let Some(lvl_s) = line.strip_prefix("is-type ")
        && let Some(lvl) = ios_family::parse_isis_level(lvl_s.trim())
    {
        proc.level = lvl;
        consumed.mark(cid);
        return true;
    }
    if line == "distribute link-state" || line.starts_with("distribute link-state ") {
        proc.distribute_link_state = true;
        consumed.mark(cid);
        return true;
    }
    if let Some(nsf_s) = line.strip_prefix("nsf ") {
        let mode = nsf_s.trim();
        if mode.is_empty() {
            return false;
        }
        proc.nsf_mode = Some(mode.to_string());
        consumed.mark(cid);
        return true;
    }
    if line == "log adjacency changes" {
        proc.log_adjacency_changes = true;
        consumed.mark(cid);
        return true;
    }
    if line == "affinity-map" {
        return lower_xr_isis_affinity_map(tree, cid, proc, consumed);
    }
    if let Some(rest) = line.strip_prefix("affinity-map name ") {
        let toks: Vec<&str> = rest.split_whitespace().collect();
        if let [name, "bit-position", bit_s] = toks.as_slice()
            && let Ok(bit) = bit_s.parse::<u8>()
        {
            proc.affinity_map.insert((*name).to_string(), bit);
            consumed.mark(cid);
            return true;
        }
        return false;
    }
    if let Some(fa_s) = line.strip_prefix("flex-algo ")
        && let Ok(algo_id) = fa_s.trim().parse::<u8>()
    {
        return lower_xr_isis_flex_algo(tree, cid, algo_id, proc, consumed);
    }
    if line == "address-family ipv4 unicast" || line == "address-family ipv6 unicast" {
        return lower_xr_isis_af(tree, cid, proc, consumed);
    }
    if let Some(iface_s) = line.strip_prefix("interface ") {
        return lower_xr_isis_interface(tree, cid, iface_s.trim(), proc, model, consumed);
    }
    false
}

fn emit_xr_isis_interface(
    tree: &mut Tree,
    proc_id: NodeId,
    iface_name: &str,
    cfg: &IsisInterfaceConfig,
) -> Result<(), RenderError> {
    let mut e = ios_family::Emitter::new(tree, false);
    let iface_id = e.line(proc_id, &format!("interface {iface_name}"))?;
    e.flag(iface_id, cfg.passive, "passive")?;
    e.opt_fmt(iface_id, cfg.level, |lvl| {
        format!("circuit-type {}", ios_family::format_isis_level(lvl, true))
    })?;
    e.flags(
        iface_id,
        &[
            (
                cfg.network_type == Some(IsisNetworkType::PointToPoint),
                "point-to-point",
            ),
            (cfg.hello_padding_disable, "hello-padding disable"),
            (
                cfg.bfd.as_ref().is_some_and(|b| b.enabled),
                "bfd fast-detect ipv4",
            ),
        ],
    )?;
    let has_af = cfg.metric_l1.is_some()
        || cfg.metric_l2.is_some()
        || !cfg.prefix_sids.is_empty()
        || cfg.frr_per_prefix
        || cfg.frr_ti_lfa
        || cfg.frr_tiebreaker_node_protecting.is_some();
    if has_af {
        emit_xr_isis_interface_af(e.tree, iface_id, cfg)?;
    }
    Ok(())
}

fn emit_xr_isis_interface_af(
    tree: &mut Tree,
    iface_id: NodeId,
    cfg: &IsisInterfaceConfig,
) -> Result<(), RenderError> {
    let mut e = ios_family::Emitter::new(tree, false);
    let af_id = e.line(iface_id, "address-family ipv4 unicast")?;
    for sid in &cfg.prefix_sids {
        e.line(af_id, &crate::mpls_codecs::format_xr_prefix_sid(sid))?;
    }
    e.flags(
        af_id,
        &[
            (
                cfg.frr_per_prefix
                    || cfg.frr_ti_lfa
                    || cfg.frr_tiebreaker_node_protecting.is_some(),
                "fast-reroute per-prefix",
            ),
            (cfg.frr_ti_lfa, "fast-reroute per-prefix ti-lfa"),
        ],
    )?;
    if let Some(tl) = &cfg.ti_lfa
        && !tl.tiebreakers.is_empty()
    {
        for tb in &tl.tiebreakers {
            let k = match tb.kind {
                hier_config_ir::TiLfaTiebreakerKind::NodeProtecting => "node-protecting",
                hier_config_ir::TiLfaTiebreakerKind::SrlgDisjoint => "srlg-disjoint",
                hier_config_ir::TiLfaTiebreakerKind::LowestBackupMetric => "lowest-backup-metric",
                hier_config_ir::TiLfaTiebreakerKind::LinecardDisjoint => "linecard-disjoint",
            };
            e.line(
                af_id,
                &format!("fast-reroute per-prefix tiebreaker {k} index {}", tb.index),
            )?;
        }
    } else {
        e.opt(
            af_id,
            cfg.frr_tiebreaker_node_protecting,
            "fast-reroute per-prefix tiebreaker node-protecting index",
        )?;
    }
    match (cfg.metric_l1, cfg.metric_l2) {
        (Some(m1), Some(m2)) if m1 == m2 => {
            e.line(af_id, &format!("metric {m1}"))?;
        }
        (m1, m2) => {
            e.opt_fmt(af_id, m1, |m| format!("metric {m} level 1"))?;
            e.opt_fmt(af_id, m2, |m| format!("metric {m} level 2"))?;
        }
    }
    Ok(())
}

fn emit_xr_isis_processes(
    tree: &mut Tree,
    processes: &[IsisProcess],
    interfaces: &BTreeMap<String, NeutralInterface>,
) -> Result<(), RenderError> {
    for proc in processes {
        let mut e = ios_family::Emitter::new(tree, false);
        let header = if proc.tag.is_empty() {
            "router isis".to_string()
        } else {
            format!("router isis {}", proc.tag)
        };
        let proc_id = e.line(e.tree.root, &header)?;
        if proc.level != IsisLevel::Level1_2 {
            e.line(
                proc_id,
                &format!(
                    "is-type {}",
                    ios_family::format_isis_level(proc.level, true)
                ),
            )?;
        }
        e.opt_str(
            proc_id,
            proc.net_address.as_ref().map(|n| n.raw.as_str()),
            "net",
        )?;
        e.flag(proc_id, proc.distribute_link_state, "distribute link-state")?;
        e.opt_str(proc_id, proc.nsf_mode.as_deref(), "nsf")?;
        e.flag(proc_id, proc.log_adjacency_changes, "log adjacency changes")?;
        if !proc.affinity_map.is_empty() {
            let am_id = e.line(proc_id, "affinity-map")?;
            for (name, bit) in &proc.affinity_map {
                e.line(am_id, &format!("name {name} bit-position {bit}"))?;
            }
        }
        for fa in proc.flex_algos.values() {
            emit_xr_isis_flex_algo(e.tree, proc_id, fa)?;
        }
        emit_xr_isis_af(e.tree, proc_id, proc)?;
        for (iface_name, iface) in interfaces {
            if let Some(cfg) = iface.isis()
                && proc.matches_interface_tag(cfg.process_tag.as_deref())
            {
                emit_xr_isis_interface(e.tree, proc_id, iface_name, cfg)?;
            }
        }
    }
    Ok(())
}

fn emit_xr_isis_flex_algo(
    tree: &mut Tree,
    proc_id: NodeId,
    fa: &IsisFlexAlgo,
) -> Result<(), RenderError> {
    let mut e = ios_family::Emitter::new(tree, false);
    let fa_id = e.line(proc_id, &format!("flex-algo {}", fa.id))?;
    e.opt_str(fa_id, fa.metric_type.as_deref(), "metric-type")?;
    e.opt(fa_id, fa.priority, "priority")?;
    e.flag(fa_id, fa.advertise_definition, "advertise-definition")?;
    for (list, kw) in [
        (&fa.affinity_exclude_any, "exclude-any"),
        (&fa.affinity_include_any, "include-any"),
        (&fa.affinity_include_all, "include-all"),
    ] {
        if !list.is_empty() {
            e.line(fa_id, &format!("affinity {kw} {}", list.join(" ")))?;
        }
    }
    Ok(())
}

fn emit_xr_isis_af(
    tree: &mut Tree,
    proc_id: NodeId,
    proc: &IsisProcess,
) -> Result<(), RenderError> {
    let has_af = proc.explicit_metric_style.is_some()
        || proc.microloop_avoidance_sr
        || proc.sr_mpls_enabled
        || proc.srgb.is_some()
        || proc.redistribute_connected
        || proc.redistribute_static;
    if !has_af {
        return Ok(());
    }
    let mut e = ios_family::Emitter::new(tree, false);
    let af_id = e.line(proc_id, "address-family ipv4 unicast")?;
    e.opt_fmt(af_id, proc.srgb, |s| {
        format!("segment-routing global-block {} {}", s.start, s.end)
    })?;
    e.opt_fmt(af_id, proc.explicit_metric_style, |ms| {
        let s = match ms {
            IsisMetricStyle::Wide => "wide",
            IsisMetricStyle::Narrow => "narrow",
            IsisMetricStyle::Transition => "transition",
        };
        format!("metric-style {s}")
    })?;
    e.flags(
        af_id,
        &[
            (
                proc.microloop_avoidance_sr,
                "microloop avoidance segment-routing",
            ),
            (proc.sr_mpls_enabled, "segment-routing mpls"),
            (proc.sr_mpls_prefer, "segment-routing mpls sr-prefer"),
            (proc.redistribute_connected, "redistribute connected"),
            (proc.redistribute_static, "redistribute static"),
        ],
    )
}

// ---------------------------------------------------------------------------
// IOS-XR `router ospf <name>` (#7868, LV#51)
// ---------------------------------------------------------------------------

fn lower_xr_ospf(
    tree: &Tree,
    node_id: NodeId,
    process_id: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    if process_id.is_empty() || process_id.contains(char::is_whitespace) {
        return;
    }
    let mut base_proc = OspfProcess::new(process_id);
    base_proc.router_id_selection = RouterIdSelectionOrder::LowestLoopbackIndex;
    let mut vrf_procs: Vec<OspfProcess> = Vec::new();
    let mut all_ok = true;
    let mut has_base_children = false;

    for cid in tree.arena[node_id].children.iter() {
        let Some(child) = tree.get(cid) else {
            continue;
        };
        let line = child.text.trim();
        if let Some(vrf_s) = line.strip_prefix("vrf ")
            && !vrf_s.trim().is_empty()
            && !vrf_s.trim().contains(char::is_whitespace)
        {
            let vrf_name = vrf_s.trim();
            ios_family::push_ref(
                &mut Vec::new(),
                StructureKind::Vrf,
                vrf_name,
                format!("router ospf {process_id} vrf"),
                line,
            );
            let mut vproc = OspfProcess::new(process_id);
            vproc.vrf = vrf_name.to_string();
            vproc.router_id_selection = RouterIdSelectionOrder::LowestLoopbackIndex;
            let mut vrf_ok = true;
            for vcid in tree.arena[cid].children.iter() {
                if !lower_xr_ospf_child(tree, vcid, &mut vproc, model, consumed) {
                    vrf_ok = false;
                }
            }
            if vrf_ok {
                consumed.mark(cid);
            } else {
                all_ok = false;
            }
            vrf_procs.push(vproc);
        } else {
            has_base_children = true;
            if !lower_xr_ospf_child(tree, cid, &mut base_proc, model, consumed) {
                all_ok = false;
            }
        }
    }

    if all_ok {
        consumed.mark(node_id);
    }
    if has_base_children || vrf_procs.is_empty() {
        model.routing.ospf_processes.push(base_proc);
    }
    model.routing.ospf_processes.extend(vrf_procs);
}

fn lower_xr_ospf_child(
    tree: &Tree,
    cid: NodeId,
    proc: &mut OspfProcess,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) -> bool {
    let Some(child) = tree.get(cid) else {
        return true;
    };
    let line = child.text.trim();
    if let Some(rid_s) = line.strip_prefix("router-id ")
        && let Ok(rid) = rid_s.trim().parse::<Ipv4Addr>()
    {
        proc.router_id = Some(rid);
        consumed.mark(cid);
        return true;
    }
    if line == "passive enable" || line == "passive" {
        proc.passive_interface_default = true;
        consumed.mark(cid);
        return true;
    }
    if let Some(area_rest) = line.strip_prefix("area ") {
        let toks: Vec<&str> = area_rest.split_whitespace().collect();
        if let [area_s] = toks.as_slice()
            && let Some(area_id) = parse_ospf_area(area_s)
        {
            proc.areas.entry(area_id).or_insert(OspfArea {
                id: area_id,
                stub: false,
                nssa: false,
            });
            let ok = lower_xr_ospf_area_stanza(tree, cid, area_id, proc, model, consumed);
            if ok {
                consumed.mark(cid);
            }
            return ok;
        }
    }
    if let Some(rest) = line.strip_prefix("redistribute ") {
        if lower_xr_ospf_redistribute(rest, line, proc, model) {
            consumed.mark(cid);
            return true;
        }
        return false;
    }
    if crate::ospf_vrf_codecs::lower_ios_eos_ospf_advanced_child(line, proc, model) {
        consumed.mark(cid);
        return true;
    }
    false
}

fn lower_xr_ospf_redistribute(
    rest: &str,
    full_line: &str,
    proc: &mut OspfProcess,
    _model: &mut NeutralConfig,
) -> bool {
    let toks: Vec<&str> = rest.split_whitespace().collect();
    let Some(&src_tok) = toks.first() else {
        return false;
    };
    let (source, eigrp_asn, mut idx) = match src_tok {
        "connected" => (Some(OspfRedistributeSource::Connected), None, 1usize),
        "static" => (Some(OspfRedistributeSource::Static), None, 1usize),
        "bgp" => {
            let next = if toks.get(1).is_some_and(|t| t.parse::<u32>().is_ok()) {
                2
            } else {
                1
            };
            (Some(OspfRedistributeSource::Bgp), None, next)
        }
        "eigrp" => {
            let Some(asn) = toks.get(1).and_then(|t| t.parse::<u32>().ok()) else {
                return false;
            };
            (None, Some(asn), 2)
        }
        _ => return false,
    };
    let mut policy = OspfRedistributePolicy {
        enabled: true,
        route_map: None,
        metric: None,
        metric_type: OspfExternalMetricType::E2,
    };
    while idx < toks.len() {
        match toks[idx] {
            "metric" => {
                let Some(m) = toks.get(idx + 1).and_then(|s| s.parse::<u32>().ok()) else {
                    return false;
                };
                policy.metric = Some(m);
                idx += 2;
            }
            "metric-type" => {
                policy.metric_type = match toks.get(idx + 1).copied() {
                    Some("1") => OspfExternalMetricType::E1,
                    Some("2") => OspfExternalMetricType::E2,
                    _ => return false,
                };
                idx += 2;
            }
            "route-policy" | "route-map" => {
                let Some(&rp) = toks.get(idx + 1) else {
                    return false;
                };
                policy.route_map = Some(rp.to_string());
                ios_family::push_ref(
                    &mut Vec::new(),
                    StructureKind::RoutePolicy,
                    rp,
                    format!("router ospf {} redistribute {src_tok}", proc.process_id),
                    full_line,
                );
                idx += 2;
            }
            _ => return false,
        }
    }
    if let Some(asn) = eigrp_asn {
        proc.advanced_mut().redistribute_eigrp.insert(asn, policy);
        return true;
    }
    let Some(source) = source else {
        return false;
    };
    match source {
        OspfRedistributeSource::Connected => proc.redistribute_connected = true,
        OspfRedistributeSource::Static => proc.redistribute_static = true,
        OspfRedistributeSource::Bgp => {}
    }
    if source == OspfRedistributeSource::Bgp
        || policy.route_map.is_some()
        || policy.metric.is_some()
        || policy.metric_type != OspfExternalMetricType::E2
    {
        proc.advanced_mut()
            .redistribute_policies
            .insert(source, policy);
    }
    true
}

fn lower_xr_ospf_area_stanza(
    tree: &Tree,
    area_node_id: NodeId,
    area_id: u32,
    proc: &mut OspfProcess,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) -> bool {
    let mut all_ok = true;
    let mut area_default_cost: Option<u32> = None;
    let mut area_ifaces: Vec<String> = Vec::new();

    for cid in tree.arena[area_node_id].children.iter() {
        let Some(child) = tree.get(cid) else {
            continue;
        };
        let line = child.text.trim();
        if line == "stub" || line == "stub no-summary" {
            if let Some(a) = proc.areas.get_mut(&area_id) {
                a.stub = true;
            }
            if line == "stub no-summary" {
                proc.advanced_mut()
                    .area_types
                    .insert(area_id, OspfAreaType::TotallyStubby);
            }
            consumed.mark(cid);
        } else if line == "nssa" || line.starts_with("nssa ") {
            if let Some(a) = proc.areas.get_mut(&area_id) {
                a.nssa = true;
            }
            let toks: Vec<&str> = line.split_whitespace().collect();
            let adv = proc.advanced_mut();
            for &t in &toks[1..] {
                match t {
                    "no-summary" => {
                        adv.area_types.insert(area_id, OspfAreaType::TotallyNssa);
                    }
                    "no-redistribution" => {
                        adv.nssa_no_redistribution.insert(area_id);
                    }
                    "default-information-originate" => {
                        adv.nssa_default_originate.insert(area_id);
                    }
                    _ => {}
                }
            }
            consumed.mark(cid);
        } else if line == "passive" || line == "passive enable" {
            proc.passive_interface_default = true;
            consumed.mark(cid);
        } else if let Some(cost_s) = line.strip_prefix("cost ")
            && let Ok(c) = cost_s.trim().parse::<u32>()
        {
            area_default_cost = Some(c);
            consumed.mark(cid);
        } else if let Some(raw_if) = line.strip_prefix("interface ") {
            let iface_name = canonicalize_xr_interface_name(raw_if.trim());
            model
                .interfaces
                .entry(iface_name.clone())
                .or_insert_with(|| NeutralInterface::new(iface_name.clone()));
            proc.interface_areas.insert(iface_name.clone(), area_id);
            area_ifaces.push(iface_name.clone());
            if lower_xr_ospf_interface_stanza(tree, cid, &iface_name, proc, model, consumed) {
                consumed.mark(cid);
            } else {
                all_ok = false;
            }
        } else {
            all_ok = false;
        }
    }

    if let Some(def_cost) = area_default_cost {
        for ifname in area_ifaces {
            proc.interface_costs.entry(ifname).or_insert(def_cost);
        }
    }
    all_ok
}

fn lower_xr_ospf_interface_stanza(
    tree: &Tree,
    iface_node_id: NodeId,
    iface_name: &str,
    proc: &mut OspfProcess,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) -> bool {
    let mut all_ok = true;
    for cid in tree.arena[iface_node_id].children.iter() {
        let Some(child) = tree.get(cid) else {
            continue;
        };
        let line = child.text.trim();
        let toks: Vec<&str> = line.split_whitespace().collect();
        let ok = match toks.as_slice() {
            ["cost", c_s] => {
                if let Ok(c) = c_s.parse::<u32>() {
                    proc.interface_costs.insert(iface_name.to_string(), c);
                    true
                } else {
                    false
                }
            }
            ["cost-fallback", c_s] => {
                if let Ok(c) = c_s.parse::<u32>() {
                    proc.advanced_mut()
                        .ospf_cost_fallback
                        .insert(iface_name.to_string(), (c, None));
                    true
                } else {
                    false
                }
            }
            ["cost-fallback", c_s, "threshold-bandwidth", bw_s] => {
                if let (Ok(c), Ok(bw)) = (c_s.parse::<u32>(), bw_s.parse::<u64>()) {
                    proc.advanced_mut()
                        .ospf_cost_fallback
                        .insert(iface_name.to_string(), (c, Some(bw)));
                    true
                } else {
                    false
                }
            }
            ["passive"] | ["passive", "enable"] => {
                proc.passive_interfaces.insert(iface_name.to_string());
                true
            }
            ["passive", "disable"] | ["no", "passive"] => {
                proc.active_interfaces.insert(iface_name.to_string());
                true
            }
            ["network", "point-to-point"] => {
                proc.advanced_mut()
                    .ospf_network_type
                    .insert(iface_name.to_string(), OspfNetworkType::PointToPoint);
                true
            }
            ["network", "broadcast"] => {
                proc.advanced_mut()
                    .ospf_network_type
                    .insert(iface_name.to_string(), OspfNetworkType::Broadcast);
                true
            }
            _ => lower_xr_ospf_interface_timers_and_bfd(toks.as_slice(), iface_name, proc, model),
        };
        if ok {
            consumed.mark(cid);
        } else {
            all_ok = false;
        }
    }
    all_ok
}

fn lower_xr_ospf_interface_timers_and_bfd(
    toks: &[&str],
    iface_name: &str,
    proc: &mut OspfProcess,
    _model: &mut NeutralConfig,
) -> bool {
    match toks {
        ["mtu-ignore"] | ["mtu-ignore", "enable"] => {
            proc.advanced_mut()
                .ospf_mtu_ignore
                .insert(iface_name.to_string());
            true
        }
        ["bfd", "fast-detect"] | ["bfd", "fast-detect", "ipv4"] => {
            proc.advanced_mut().bfd_interfaces.insert(
                iface_name.to_string(),
                InterfaceBfdConfig {
                    enabled: true,
                    timers: None,
                    profile: None,
                },
            );
            true
        }
        ["priority", p_s] => p_s.parse::<u8>().is_ok_and(|p| {
            proc.advanced_mut()
                .ospf_priority
                .insert(iface_name.to_string(), p);
            true
        }),
        ["hello-interval", h_s] => h_s.parse::<u16>().is_ok_and(|h| {
            proc.advanced_mut()
                .ospf_hello_interval
                .insert(iface_name.to_string(), h);
            true
        }),
        ["dead-interval", d_s] => d_s.parse::<u16>().is_ok_and(|d| {
            proc.advanced_mut()
                .ospf_dead_interval
                .insert(iface_name.to_string(), d);
            true
        }),
        _ => false,
    }
}

fn emit_xr_ospf_processes(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    if model.routing.ospf_processes.is_empty() {
        return Ok(());
    }
    let mut by_pid: BTreeMap<&str, Vec<&OspfProcess>> = BTreeMap::new();
    for proc in &model.routing.ospf_processes {
        by_pid
            .entry(proc.process_id.as_str())
            .or_default()
            .push(proc);
    }
    for (pid, procs) in by_pid {
        let ospf_id = ios_family::add_line_f(tree, tree.root, &format!("router ospf {pid}"))?;
        for proc in procs {
            let target_id = if proc.vrf == DEFAULT_VRF {
                ospf_id
            } else {
                tree.add_child(ospf_id, &format!("vrf {}", proc.vrf), false, false)?
            };
            emit_xr_ospf_body(tree, target_id, proc, model)?;
        }
    }
    Ok(())
}

fn emit_xr_ospf_default_originate(
    tree: &mut Tree,
    parent_id: NodeId,
    def: &hier_config_ir::OspfDefaultOriginate,
) -> Result<(), RenderError> {
    let mut line = String::from("default-information originate");
    if def.always {
        line.push_str(" always");
    }
    if let Some(m) = def.metric {
        let _ = std::fmt::Write::write_fmt(&mut line, format_args!(" metric {m}"));
    }
    if matches!(def.metric_type, OspfExternalMetricType::E1) {
        line.push_str(" metric-type 1");
    }
    if let Some(rp) = &def.route_map {
        let _ = std::fmt::Write::write_fmt(&mut line, format_args!(" route-policy {rp}"));
    }
    ios_family::add_line_f(tree, parent_id, &line)?;
    Ok(())
}

fn emit_xr_ospf_body(
    tree: &mut Tree,
    parent_id: NodeId,
    proc: &OspfProcess,
    model: &NeutralConfig,
) -> Result<(), RenderError> {
    let adv = proc.advanced.as_deref();
    let mut e = ios_family::Emitter::new(tree, false);
    e.opt(parent_id, proc.router_id, "router-id")?;
    e.flag(parent_id, proc.passive_interface_default, "passive enable")?;
    if let Some(def) = adv.and_then(|a| a.default_information_originate.as_ref()) {
        emit_xr_ospf_default_originate(e.tree, parent_id, def)?;
    }
    for (enabled, src, kw) in [
        (
            proc.redistribute_connected,
            OspfRedistributeSource::Connected,
            "connected",
        ),
        (
            proc.redistribute_static,
            OspfRedistributeSource::Static,
            "static",
        ),
    ] {
        if enabled {
            let line = adv
                .and_then(|a| a.redistribute_policies.get(&src))
                .and_then(|p| p.route_map.as_ref())
                .map_or_else(
                    || format!("redistribute {kw}"),
                    |rp| format!("redistribute {kw} route-policy {rp}"),
                );
            e.line(parent_id, &line)?;
        }
    }
    if let Some(bgp_pol) =
        adv.and_then(|a| a.redistribute_policies.get(&OspfRedistributeSource::Bgp))
        && bgp_pol.enabled
    {
        let bgp_asn = model
            .routing
            .bgp_processes
            .iter()
            .find(|b| b.vrf == proc.vrf)
            .or_else(|| model.routing.bgp_processes.first())
            .map_or(65000, |b| b.local_as);
        let line = bgp_pol.route_map.as_ref().map_or_else(
            || format!("redistribute bgp {bgp_asn}"),
            |rp| format!("redistribute bgp {bgp_asn} route-policy {rp}"),
        );
        e.line(parent_id, &line)?;
    }
    let mut area_ids: BTreeSet<u32> = proc.areas.keys().copied().collect();
    area_ids.extend(proc.interface_areas.values().copied());
    for area_id in area_ids {
        let area_node = e.line(
            parent_id,
            &format!("area {}", format_ospf_area_dotted(area_id)),
        )?;
        if let Some(area) = proc.areas.get(&area_id) {
            let ty = adv.map_or(
                if area.stub {
                    OspfAreaType::Stub
                } else if area.nssa {
                    OspfAreaType::Nssa
                } else {
                    OspfAreaType::Normal
                },
                |a| a.effective_area_type(area_id, Some(area)),
            );
            match ty {
                OspfAreaType::Normal => {}
                OspfAreaType::Stub => {
                    e.line(area_node, "stub")?;
                }
                OspfAreaType::TotallyStubby => {
                    e.line(area_node, "stub no-summary")?;
                }
                OspfAreaType::Nssa => {
                    e.line(area_node, "nssa")?;
                }
                OspfAreaType::TotallyNssa => {
                    e.line(area_node, "nssa no-summary")?;
                }
            }
        }
        for (ifname, &if_area) in &proc.interface_areas {
            if if_area == area_id {
                emit_xr_ospf_interface_stanza(e.tree, area_node, ifname, proc, adv)?;
            }
        }
    }
    Ok(())
}

fn emit_xr_ospf_interface_stanza(
    tree: &mut Tree,
    area_node: NodeId,
    ifname: &str,
    proc: &OspfProcess,
    adv: Option<&OspfAdvancedConfig>,
) -> Result<(), RenderError> {
    let mut e = ios_family::Emitter::new(tree, false);
    let if_node = e.line(area_node, &format!("interface {ifname}"))?;
    e.opt(if_node, proc.interface_costs.get(ifname).copied(), "cost")?;
    e.opt_fmt(
        if_node,
        adv.and_then(|a| a.ospf_cost_fallback.get(ifname)).copied(),
        |(fb_cost, thresh_opt)| match thresh_opt {
            Some(bw) => format!("cost-fallback {fb_cost} threshold-bandwidth {bw}"),
            None => format!("cost-fallback {fb_cost}"),
        },
    )?;
    e.flags(
        if_node,
        &[
            (proc.passive_interfaces.contains(ifname), "passive enable"),
            (
                !proc.passive_interfaces.contains(ifname)
                    && proc.active_interfaces.contains(ifname),
                "passive disable",
            ),
            (
                adv.is_some_and(|a| {
                    a.ospf_network_type.get(ifname) == Some(&OspfNetworkType::PointToPoint)
                }),
                "network point-to-point",
            ),
            (
                adv.is_some_and(|a| {
                    a.ospf_network_type.get(ifname) == Some(&OspfNetworkType::Broadcast)
                }),
                "network broadcast",
            ),
            (
                adv.is_some_and(|a| a.ospf_mtu_ignore.contains(ifname)),
                "mtu-ignore enable",
            ),
            (
                adv.is_some_and(|a| a.bfd_interfaces.get(ifname).is_some_and(|b| b.enabled)),
                "bfd fast-detect",
            ),
        ],
    )
}

// ---------------------------------------------------------------------------
// IOS-XR class-map with negated match criteria (#1835)
// ---------------------------------------------------------------------------

fn lower_xr_class_map(
    tree: &Tree,
    node_id: NodeId,
    header_rest: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let toks: Vec<&str> = header_rest.split_whitespace().collect();
    let (class_type, match_mode, class_name) = match toks.as_slice() {
        ["match-any", name] => (None, QosClassMatchMode::MatchAny, *name),
        ["match-all", name] | [name] => (None, QosClassMatchMode::MatchAll, *name),
        ["type", ctype, "match-any", name] => (
            Some((*ctype).to_string()),
            QosClassMatchMode::MatchAny,
            *name,
        ),
        ["type", ctype, "match-all", name] | ["type", ctype, name] => (
            Some((*ctype).to_string()),
            QosClassMatchMode::MatchAll,
            *name,
        ),
        _ => return,
    };

    let mut clauses = Vec::new();
    let mut child_ids = Vec::new();
    let mut all_modeled = true;

    for cid in tree.arena[node_id].children.iter() {
        let Some(child) = tree.get(cid) else {
            continue;
        };
        let line = child.text.trim();
        if line == "end-class-map" {
            child_ids.push(cid);
            continue;
        }
        if let Some((clause, _opt_ref)) = parse_xr_qos_match_clause(line, class_name) {
            clauses.push(clause);
            child_ids.push(cid);
        } else {
            all_modeled = false;
            let _ = extract_xr_class_map_acl_ref_fallback(line, class_name);
        }
    }

    if !all_modeled {
        return;
    }

    let sid = StructureId::new(StructureKind::QosClassMap, class_name);
    consumed.record_definition(sid, node_id);
    consumed.mark(node_id);
    for cid in child_ids {
        consumed.mark(cid);
    }
    model.services_mut().qos_class_maps.insert(
        class_name.to_string(),
        QosClassMap {
            name: class_name.to_string(),
            match_mode,
            class_type,
            description: None,
            clauses,
        },
    );
}

fn parse_nonempty_tokens<T>(rest: &str, f: impl Fn(&str) -> Option<T>) -> Option<Vec<T>> {
    let vals: Option<Vec<T>> = rest.split_whitespace().map(f).collect();
    vals.filter(|v| !v.is_empty())
}

fn parse_xr_qos_access_group(
    acl_rest: &str,
    class_name: &str,
    negated: bool,
    prefix_kw: &str,
) -> Option<(QosClassMatchClause, Option<StructureRef>)> {
    let acl_toks: Vec<&str> = acl_rest.split_whitespace().collect();
    match acl_toks.as_slice() {
        ["ipv4", acl_name] | [acl_name] => Some((
            QosClassMatchClause {
                negated,
                criterion: QosMatchCriterion::Ipv4AccessGroup((*acl_name).to_string()),
            },
            Some(StructureRef {
                target: StructureId::new(StructureKind::Ipv4Acl, *acl_name),
                context: format!("class-map {class_name}"),
                line_text: Some(format!("{prefix_kw} access-group ipv4 {acl_name}")),
            }),
        )),
        ["ipv6", acl_name] => Some((
            QosClassMatchClause {
                negated,
                criterion: QosMatchCriterion::Ipv6AccessGroup((*acl_name).to_string()),
            },
            Some(StructureRef {
                target: StructureId::new(StructureKind::Ipv6Acl, *acl_name),
                context: format!("class-map {class_name}"),
                line_text: Some(format!("{prefix_kw} access-group ipv6 {acl_name}")),
            }),
        )),
        _ => None,
    }
}

fn parse_xr_qos_match_clause(
    line: &str,
    class_name: &str,
) -> Option<(QosClassMatchClause, Option<StructureRef>)> {
    let after_match = line.strip_prefix("match ")?.trim();
    let (negated, inner) = if let Some(rest) = after_match.strip_prefix("not ") {
        (true, rest.trim())
    } else {
        (false, after_match)
    };
    let prefix_kw = if negated { "match not" } else { "match" };

    if let Some(acl_rest) = inner.strip_prefix("access-group ") {
        return parse_xr_qos_access_group(acl_rest, class_name, negated, prefix_kw);
    }
    let criterion = if let Some(rest) = inner.strip_prefix("dscp ") {
        QosMatchCriterion::Dscp(parse_nonempty_tokens(rest, parse_dscp_value)?)
    } else if let Some(rest) = inner.strip_prefix("cos ") {
        QosMatchCriterion::Cos(parse_nonempty_tokens(rest, |t| {
            t.parse::<u8>().ok().filter(|&c| c <= 7)
        })?)
    } else if let Some(rest) = inner.strip_prefix("precedence ") {
        QosMatchCriterion::Precedence(parse_nonempty_tokens(rest, parse_ip_precedence)?)
    } else if let Some(rest) = inner.strip_prefix("qos-group ") {
        QosMatchCriterion::QosGroup(parse_nonempty_tokens(rest, |t| t.parse::<u16>().ok())?)
    } else {
        let rest = inner.strip_prefix("protocol ")?;
        QosMatchCriterion::Protocol(rest.trim().parse::<IpProtocol>().ok()?)
    };
    Some((QosClassMatchClause { negated, criterion }, None))
}

fn parse_ip_precedence(tok: &str) -> Option<u8> {
    match tok.to_ascii_lowercase().as_str() {
        "routine" => Some(0),
        "priority" => Some(1),
        "immediate" => Some(2),
        "flash" => Some(3),
        "flash-override" => Some(4),
        "critical" => Some(5),
        "internet" => Some(6),
        "network" => Some(7),
        other => other.parse::<u8>().ok().filter(|&v| v <= 7),
    }
}

fn extract_xr_class_map_acl_ref_fallback(line: &str, class_name: &str) -> Option<StructureRef> {
    let after_match = line.strip_prefix("match ")?;
    let inner = after_match
        .strip_prefix("not ")
        .unwrap_or(after_match)
        .trim();
    let acl_rest = inner.strip_prefix("access-group ")?;
    let (_, mut opt_ref) = parse_xr_qos_access_group(acl_rest, class_name, false, "match")?;
    if let Some(r) = &mut opt_ref {
        r.line_text = Some(line.to_string());
    }
    opt_ref
}
