//! Bidirectional vendor-neutral codec for Cisco IOS-XR (`Platform::CiscoXr`).
//!
//! Covers hostname, VRFs (`vrf <name>`), physical/subinterface/bundle/loopback
//! interfaces, IPv4/IPv6 addresses, dot1q subinterface encapsulation,
//! `Bundle-Ether` membership, `router static` (global and per-VRF IPv4/IPv6),
//! and `ipv4 access-list` / `ipv6 access-list` definitions.

use crate::platforms::arista_eos::canonicalize_port_token;
use crate::policy_fwd::{
    emit_policy_fwd, lower_interface_pbr_leaf, lower_policy_fwd_top_node,
    parse_acl_network_object_group, parse_acl_service_object_group, synthesize_pbr_policies,
};
use hier_config_core::{NodeId, Platform, Tree};
use hier_config_ir::bfd::InterfaceBfdConfig;
use hier_config_ir::codec::{LowerError, PlatformCodec, RenderError};
use hier_config_ir::isis::{
    IsisFlexAlgo, IsisInterfaceConfig, IsisLevel, IsisMetricStyle, IsisNetAddress, IsisNetworkType,
    IsisProcess,
};
use hier_config_ir::primitives::{
    IpPrefix, IpProtocol, Ipv4Prefix, Ipv6Prefix, PortRange, TcpFlags, format_dscp_value,
    parse_dscp_value,
};
use hier_config_ir::qos::{QosClassMap, QosClassMatchClause, QosClassMatchMode, QosMatchCriterion};
use hier_config_ir::residual::ConsumedNodes;
use hier_config_ir::routing::{
    AsPathAccessList, AsPathAccessListEntry, BgpNeighbor, BgpOrigin, BgpPeerGroup, BgpProcess,
    CommunityList, CommunityListEntry, OspfArea, OspfProcess, RouterIdSelectionOrder, TrackKind,
    TrackObject, format_ospf_area_dotted, parse_ospf_area,
};
use hier_config_ir::schema::{
    AclAction, AclLine, DEFAULT_VRF, IpAccessList, Ipv6AccessList, Ipv6AclLine, NeutralConfig,
    NeutralInterface, NeutralVrf, PrefixList, PrefixListEntry, RoutePolicy, RoutePolicyAction,
    RoutePolicyStatement, StaticRoute, StaticRouteNextHop, StructureId, StructureKind,
    StructureRef, UrpfMode,
};
use hier_config_ir::vrf_leak::{
    OspfAdvancedConfig, OspfAreaType, OspfExternalMetricType, OspfNetworkType,
    OspfRedistributePolicy, OspfRedistributeSource,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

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

        for &child_id in &root_children {
            lower_xr_root_node(
                canonical_tree,
                child_id,
                &param_rpl_templates,
                &mut instantiated_rpl_templates,
                &mut model,
                consumed,
            );
        }
        finalize_xr_param_rpl_templates(
            canonical_tree,
            &param_rpl_templates,
            &instantiated_rpl_templates,
            &mut model,
            consumed,
        );
        synthesize_pbr_policies(canonical_tree, &mut model, consumed);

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
        let mut tree = Tree::for_platform(Platform::CiscoXr);

        if let Some(hostname) = &model.system.hostname {
            tree.add_child(tree.root, &format!("hostname {hostname}"), false, false)?;
        }

        emit_vrfs(&mut tree, model)?;
        if let Some(acls) = model.ipv4_acls() {
            emit_ipv4_acls(&mut tree, acls)?;
        }
        if let Some(acls) = model.ipv6_acls() {
            emit_ipv6_acls(&mut tree, acls)?;
        }
        emit_xr_prefix_sets(&mut tree, &model.policy.prefix_lists)?;
        emit_xr_as_path_sets(&mut tree, &model.policy.as_path_lists)?;
        emit_xr_community_sets(&mut tree, &model.policy.community_lists)?;
        emit_xr_route_policies(&mut tree, &model.policy.route_policies)?;
        if let Some(qcm) = model.qos_class_maps() {
            emit_xr_qos_class_maps(&mut tree, qcm)?;
        }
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

/// Expands abbreviated Cisco IOS-XR interface names to canonical long form.
#[must_use]
pub fn canonicalize_xr_interface_name(raw: &str) -> String {
    let trimmed = raw.trim();
    let lower = trimmed.to_ascii_lowercase();

    let prefixes: &[(&str, &str)] = &[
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

    for (abbr, canonical) in prefixes {
        if let Some(suffix) = lower.strip_prefix(abbr)
            && suffix.starts_with(|c: char| c.is_ascii_digit())
        {
            return format!("{canonical}{suffix}");
        }
    }

    trimmed.to_string()
}

fn copy_children_verbatim(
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
        let new_id = dest.add_child(dst_parent, &node.text, false, false)?;
        if node.is_branch() {
            copy_children_verbatim(source, child_id, dest, new_id)?;
        }
    }
    Ok(())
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
        let canonical_line = canonicalize_acl_line(node.text.trim(), is_v6, default_seq);
        let new_id = dest.add_child(dst_parent, &canonical_line, false, false)?;
        if node.is_branch() {
            copy_children_verbatim(source, child_id, dest, new_id)?;
        }
    }
    Ok(())
}

fn canonicalize_acl_line(line: &str, is_v6: bool, default_seq: u32) -> String {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    if tokens.is_empty() {
        return String::new();
    }
    let has_seq = tokens[0].parse::<u32>().is_ok();
    let starts_with_action = matches!(tokens[0], "permit" | "deny");
    let mut out: Vec<String> = Vec::with_capacity(tokens.len() + 1);
    if !has_seq && starts_with_action {
        out.push(default_seq.to_string());
    }

    let mut i = 0;
    while i < tokens.len() {
        let tok = tokens[i];
        if tok == "host" && i + 1 < tokens.len() {
            let next = tokens[i + 1];
            if !is_v6 && next.parse::<Ipv4Addr>().is_ok() {
                out.push(format!("{next}/32"));
                i += 2;
                continue;
            }
            if is_v6 && next.parse::<Ipv6Addr>().is_ok() {
                out.push(format!("{next}/128"));
                i += 2;
                continue;
            }
        }
        if matches!(tok, "eq" | "neq" | "lt" | "gt") && i + 1 < tokens.len() {
            out.push(tok.to_string());
            out.push(canonicalize_port_token(tokens[i + 1]));
            i += 2;
            continue;
        }
        if tok == "range" && i + 2 < tokens.len() {
            out.push(tok.to_string());
            out.push(canonicalize_port_token(tokens[i + 1]));
            out.push(canonicalize_port_token(tokens[i + 2]));
            i += 3;
            continue;
        }
        if tok == "established" {
            out.push("rst".to_string());
            out.push("ack".to_string());
            i += 1;
            continue;
        }
        out.push(tok.to_string());
        i += 1;
    }
    out.join(" ")
}

// ---------------------------------------------------------------------------
// Lowering helpers
// ---------------------------------------------------------------------------

#[allow(clippy::cognitive_complexity)]
fn lower_xr_root_node(
    tree: &Tree,
    child_id: NodeId,
    param_templates: &BTreeMap<String, XrParamRplTemplate>,
    instantiated: &mut BTreeSet<String>,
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
        lower_ipv4_acl_stanza(tree, child_id, rest.trim(), model, consumed);
    } else if let Some(rest) = text.strip_prefix("ipv6 access-list ") {
        lower_ipv6_acl_stanza(tree, child_id, rest.trim(), model, consumed);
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
            lower_xr_route_policy(
                tree,
                child_id,
                rest.trim(),
                param_templates,
                instantiated,
                model,
                consumed,
            );
        }
    } else if let Some(rest) = text.strip_prefix("router bgp ") {
        lower_xr_bgp(
            tree,
            child_id,
            rest.trim(),
            param_templates,
            instantiated,
            model,
            consumed,
        );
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
        }
    }
    model.structure_references_mut().extend(refs);
}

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
    if text == "cdp" {
        iface.services_mut().cdp_enabled = Some(true);
        return true;
    }
    if lower_interface_pbr_leaf(text, iface, refs) {
        return true;
    }
    if let Some(desc) = text.strip_prefix("description ") {
        iface.set_description(desc.trim().to_string());
        return true;
    }
    if lower_xr_urpf_line(text, iface) {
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
    if let Some(rest) = text.strip_prefix("vrf ") {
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
    if let Some((prefix, _secondary)) = parse_xr_ipv4_address(text) {
        iface.l3_mut().ipv4_addresses.push(prefix);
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
    if let Some(vlan) = parse_dot1q_encap(text) {
        iface.l2_mut().native_vlan = Some(vlan);
        refs.push(StructureRef {
            target: StructureId::new(StructureKind::Vlan, vlan.to_string()),
            context: format!("interface {iface_name} encapsulation_dot1q"),
            line_text: Some(text.to_string()),
        });
        return true;
    }
    if let Some(bundle_num) = parse_bundle_id(text) {
        let bundle_name = format!("Bundle-Ether{bundle_num}");
        iface.set_bundle_id(bundle_name.clone());
        refs.push(StructureRef {
            target: StructureId::new(StructureKind::Interface, bundle_name),
            context: format!("interface {iface_name} bundle_id"),
            line_text: Some(text.to_string()),
        });
        return true;
    }
    if let Some(rest) = text.strip_prefix("ipv4 access-group ") {
        return lower_xr_access_group(rest, text, iface_name, iface, refs, false);
    }
    if let Some(rest) = text.strip_prefix("ipv6 access-group ") {
        return lower_xr_access_group(rest, text, iface_name, iface, refs, true);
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

fn lower_xr_access_group(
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
        (false, "ingress") => {
            iface.security_mut().ingress_ipv4_acl = Some(acl_name.to_string());
            (StructureKind::Ipv4Acl, "ingress_ipv4_acl")
        }
        (false, "egress") => {
            iface.security_mut().egress_ipv4_acl = Some(acl_name.to_string());
            (StructureKind::Ipv4Acl, "egress_ipv4_acl")
        }
        (true, "ingress") => {
            iface.security_mut().ingress_ipv6_acl = Some(acl_name.to_string());
            (StructureKind::Ipv6Acl, "ingress_ipv6_acl")
        }
        (true, "egress") => {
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

fn lower_router_static(
    tree: &Tree,
    parent_id: NodeId,
    vrf_name: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let children: Vec<NodeId> = tree.arena[parent_id].children.iter().collect();
    for child_id in children {
        let Some(child) = tree.get(child_id) else {
            continue;
        };
        let text = child.text.trim();
        if text == "address-family ipv4 unicast" {
            lower_af_static_routes(tree, child_id, vrf_name, false, model, consumed);
        } else if text == "address-family ipv6 unicast" {
            lower_af_static_routes(tree, child_id, vrf_name, true, model, consumed);
        } else if let Some(rest) = text.strip_prefix("vrf ")
            && vrf_name == DEFAULT_VRF
        {
            let nested_vrf = rest.trim();
            if !nested_vrf.is_empty() && !nested_vrf.contains(char::is_whitespace) {
                model.structure_references_mut().push(StructureRef {
                    target: StructureId::new(StructureKind::Vrf, nested_vrf),
                    context: "router static vrf".to_string(),
                    line_text: Some(text.to_string()),
                });
                lower_router_static(tree, child_id, nested_vrf, model, consumed);
            }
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
    let children: Vec<NodeId> = tree.arena[af_id].children.iter().collect();
    for child_id in children {
        let Some(child) = tree.get(child_id) else {
            continue;
        };
        if !child.is_leaf() {
            continue;
        }
        let text = child.text.trim();
        let tokens: Vec<&str> = text.split_whitespace().collect();
        if tokens.len() < 2 {
            continue;
        }
        let prefix = if is_v6 {
            let Ok(v6) = tokens[0].parse::<Ipv6Prefix>() else {
                continue;
            };
            IpPrefix::V6(v6)
        } else {
            let Ok(v4) = tokens[0].parse::<Ipv4Prefix>() else {
                continue;
            };
            IpPrefix::V4(v4)
        };

        let Some((next_hop, admin_distance, tag)) = parse_route_tail(&tokens[1..]) else {
            continue;
        };
        if let StaticRouteNextHop::Interface { ref interface }
        | StaticRouteNextHop::InterfaceAndIp { ref interface, .. } = next_hop
        {
            model.structure_references_mut().push(StructureRef {
                target: StructureId::new(StructureKind::Interface, interface.clone()),
                context: "static_route next_hop".to_string(),
                line_text: Some(text.to_string()),
            });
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

fn parse_route_tail(tokens: &[&str]) -> Option<(StaticRouteNextHop, Option<u8>, Option<u32>)> {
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
        let iface = canonicalize_xr_interface_name(first);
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

    while idx < tokens.len() {
        if tokens[idx] == "tag" && idx + 1 < tokens.len() {
            tag = Some(tokens[idx + 1].parse::<u32>().ok()?);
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

    Some((next_hop, admin_distance, tag))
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
        "ipv4" | "ip" if !is_v6 => Some(IpProtocol::Any),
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
    canonicalize_port_token(tok).parse::<u16>().ok()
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

fn emit_vrfs(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    for vrf in model.vrfs.values() {
        let node = tree.add_child(tree.root, &format!("vrf {}", vrf.name), false, false)?;
        if let Some(desc) = &vrf.description {
            tree.add_child(node, &format!("description {desc}"), false, false)?;
        }
        crate::ospf_vrf_codecs::emit_xr_vrf_leak_children(tree, node, vrf, model)?;
    }
    Ok(())
}

fn emit_interfaces(
    tree: &mut Tree,
    interfaces: &BTreeMap<String, NeutralInterface>,
) -> Result<(), RenderError> {
    for iface in interfaces.values() {
        let node = tree.add_child(
            tree.root,
            &format!("interface {}", iface.name),
            false,
            false,
        )?;
        if let Some(desc) = &iface.description {
            tree.add_child(node, &format!("description {desc}"), false, false)?;
        }
        if let Some(vrf) = iface.vrf() {
            tree.add_child(node, &format!("vrf {vrf}"), false, false)?;
        }
        if let Some(mtu) = iface.mtu {
            tree.add_child(node, &format!("mtu {mtu}"), false, false)?;
        }
        if let Some(vlan) = iface.native_vlan() {
            tree.add_child(node, &format!("encapsulation dot1q {vlan}"), false, false)?;
        }
        if let Some(bundle) = &iface.bundle_id
            && let Some(num) = extract_bundle_number(bundle)
        {
            tree.add_child(node, &format!("bundle id {num} mode active"), false, false)?;
        }
        for (idx, addr) in iface.ipv4_addresses().iter().enumerate() {
            let suffix = if idx == 0 { "" } else { " secondary" };
            let line = format!("ipv4 address {} {}{suffix}", addr.addr(), addr.mask());
            tree.add_child(node, &line, false, false)?;
        }
        for addr in iface.ipv6_addresses() {
            tree.add_child(node, &format!("ipv6 address {addr}"), false, false)?;
        }
        emit_interface_acls_and_pbr(tree, node, iface)?;
        emit_xr_urpf_line(tree, node, iface)?;
        if !iface.enabled {
            tree.add_child(node, "shutdown", false, false)?;
        }
    }
    Ok(())
}

fn emit_interface_acls_and_pbr(
    tree: &mut Tree,
    node: NodeId,
    iface: &NeutralInterface,
) -> Result<(), RenderError> {
    if let Some(acl) = iface.ingress_ipv4_acl() {
        tree.add_child(
            node,
            &format!("ipv4 access-group {acl} ingress"),
            false,
            false,
        )?;
    }
    if let Some(acl) = iface.egress_ipv4_acl() {
        tree.add_child(
            node,
            &format!("ipv4 access-group {acl} egress"),
            false,
            false,
        )?;
    }
    if let Some(acl) = iface.ingress_ipv6_acl() {
        tree.add_child(
            node,
            &format!("ipv6 access-group {acl} ingress"),
            false,
            false,
        )?;
    }
    if let Some(acl) = iface.egress_ipv6_acl() {
        tree.add_child(
            node,
            &format!("ipv6 access-group {acl} egress"),
            false,
            false,
        )?;
    }
    if let Some(svc) = iface.services() {
        for fm in &svc.flow_monitors {
            tree.add_child(node, fm, false, false)?;
        }
        if svc.cdp_enabled == Some(true) {
            tree.add_child(node, "cdp", false, false)?;
        }
    }
    if let Some(pbr) = iface.pbr_policy() {
        tree.add_child(
            node,
            &format!("service-policy type pbr input {pbr}"),
            false,
            false,
        )?;
    }
    Ok(())
}

fn emit_router_static(tree: &mut Tree, routes: &[StaticRoute]) -> Result<(), RenderError> {
    if routes.is_empty() {
        return Ok(());
    }
    let router_node = tree.add_child(tree.root, "router static", false, false)?;

    // Global VRF routes
    emit_af_routes_for_vrf(tree, router_node, routes, DEFAULT_VRF)?;

    // Named VRF routes
    let named_vrfs: BTreeSet<&str> = routes
        .iter()
        .map(|r| r.vrf.as_str())
        .filter(|&v| v != DEFAULT_VRF)
        .collect();
    for vrf_name in named_vrfs {
        let vrf_node = tree.add_child(router_node, &format!("vrf {vrf_name}"), false, false)?;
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
    let v4_routes: Vec<&StaticRoute> = routes
        .iter()
        .filter(|r| r.vrf == vrf_name && r.prefix.is_ipv4())
        .collect();
    if !v4_routes.is_empty() {
        let af_node = tree.add_child(parent_node, "address-family ipv4 unicast", false, false)?;
        for route in v4_routes {
            let line = format_xr_static_route(route)?;
            tree.add_child(af_node, &line, false, false)?;
        }
    }

    let v6_routes: Vec<&StaticRoute> = routes
        .iter()
        .filter(|r| r.vrf == vrf_name && r.prefix.is_ipv6())
        .collect();
    if !v6_routes.is_empty() {
        let af_node = tree.add_child(parent_node, "address-family ipv6 unicast", false, false)?;
        for route in v6_routes {
            let line = format_xr_static_route(route)?;
            tree.add_child(af_node, &line, false, false)?;
        }
    }
    Ok(())
}

fn format_xr_static_route(route: &StaticRoute) -> Result<String, RenderError> {
    let mut line = route.prefix.to_string();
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
                platform: Platform::CiscoXr,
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
    Ok(line)
}

fn emit_ipv4_acls(
    tree: &mut Tree,
    acls: &BTreeMap<String, IpAccessList>,
) -> Result<(), RenderError> {
    for acl in acls.values() {
        let parent = tree.add_child(
            tree.root,
            &format!("ipv4 access-list {}", acl.name),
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
                IpProtocol::Any => "ipv4".to_string(),
                other => other.to_string(),
            },
            |grp| format!("object-group {grp}"),
        ),
        line.src_object_group.as_ref().map_or_else(
            || {
                line.src_prefix
                    .map_or_else(|| "any".to_string(), |p| p.to_string())
            },
            |grp| format!("net-group {grp}"),
        ),
    ];
    append_port_tokens(&mut parts, &line.src_ports);
    parts.push(line.dst_object_group.as_ref().map_or_else(
        || {
            line.dst_prefix
                .map_or_else(|| "any".to_string(), |p| p.to_string())
        },
        |grp| format!("net-group {grp}"),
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
// Parsing helpers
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

fn parse_xr_ipv4_address(text: &str) -> Option<(Ipv4Prefix, bool)> {
    let rest = text.strip_prefix("ipv4 address ")?;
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

fn extract_bundle_number(bundle_name: &str) -> Option<u32> {
    let idx = bundle_name.find(|c: char| c.is_ascii_digit())?;
    bundle_name[idx..].parse::<u32>().ok()
}

// ---------------------------------------------------------------------------
// IOS-XR prefix-set, route-policy (RPL), router bgp, and track
// ---------------------------------------------------------------------------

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
    let mut all_ok = true;
    for cid in tree.arena[node_id].children.iter() {
        let Some(child) = tree.get(cid) else {
            continue;
        };
        let raw_line = child.text.split('#').next().unwrap_or("").trim();
        if raw_line.is_empty() || raw_line == "end-set" {
            consumed.mark(cid);
            continue;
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
            let mut min_len = None;
            let mut max_len = None;
            let mut idx = 1;
            while idx < tokens.len() {
                match tokens.get(idx).copied() {
                    Some("ge") => {
                        min_len = tokens.get(idx + 1).and_then(|s| s.parse::<u8>().ok());
                        idx += 2;
                    }
                    Some("le") => {
                        max_len = tokens.get(idx + 1).and_then(|s| s.parse::<u8>().ok());
                        idx += 2;
                    }
                    Some("eq") => {
                        let exact = tokens.get(idx + 1).and_then(|s| s.parse::<u8>().ok());
                        min_len = exact;
                        max_len = exact;
                        idx += 2;
                    }
                    _ => {
                        idx += 1;
                    }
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
        if line_ok && parsed_any {
            consumed.mark(cid);
        } else {
            all_ok = false;
        }
    }
    if all_ok {
        consumed.mark(node_id);
    }
    model
        .defined_structures_mut()
        .insert(StructureId::new(StructureKind::PrefixList, name));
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
    for pl in prefix_lists.values() {
        let header_id =
            tree.add_child(tree.root, &format!("prefix-set {}", pl.name), false, false)?;
        for entry in &pl.entries {
            let mut line = format!("{}", entry.prefix);
            if let Some(ge) = entry.min_prefix_len {
                let _ = write!(line, " ge {ge}");
            }
            if let Some(le) = entry.max_prefix_len {
                let _ = write!(line, " le {le}");
            }
            tree.add_child(header_id, &line, false, false)?;
        }
        tree.add_child(header_id, "end-set", false, false)?;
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
    let mut all_ok = true;
    for cid in tree.arena[node_id].children.iter() {
        let Some(child) = tree.get(cid) else {
            continue;
        };
        let line = child.text.trim().trim_end_matches(',').trim();
        if line == "end-set" {
            consumed.mark(cid);
            continue;
        }
        if let Some(rest) = line
            .strip_prefix("ios-regex ")
            .or_else(|| line.strip_prefix("dfa-regex "))
        {
            let pat = rest.trim().trim_matches('\'').trim_matches('"').to_string();
            if !pat.is_empty() {
                entries.push(AsPathAccessListEntry {
                    action: AclAction::Permit,
                    regex: pat,
                });
                consumed.mark(cid);
                continue;
            }
        }
        all_ok = false;
    }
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
    for apl in lists.values() {
        let header_id = tree.add_child(
            tree.root,
            &format!("as-path-set {}", apl.name),
            false,
            false,
        )?;
        for entry in &apl.entries {
            tree.add_child(
                header_id,
                &format!("ios-regex '{}'", entry.regex),
                false,
                false,
            )?;
        }
        tree.add_child(header_id, "end-set", false, false)?;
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
    let mut entries = Vec::new();
    let mut expanded = false;
    let mut all_ok = true;
    for cid in tree.arena[node_id].children.iter() {
        let Some(child) = tree.get(cid) else {
            continue;
        };
        let line = child.text.trim().trim_end_matches(',').trim();
        if line == "end-set" {
            consumed.mark(cid);
            continue;
        }
        if let Some(rest) = line
            .strip_prefix("ios-regex ")
            .or_else(|| line.strip_prefix("dfa-regex "))
        {
            let pat = rest.trim().trim_matches('\'').trim_matches('"').to_string();
            if !pat.is_empty() {
                expanded = true;
                entries.push(CommunityListEntry {
                    action: AclAction::Permit,
                    communities: vec![pat],
                });
                consumed.mark(cid);
                continue;
            }
            all_ok = false;
            continue;
        }
        let comms: Vec<String> = line
            .split_whitespace()
            .map(|t| t.trim_end_matches(',').to_string())
            .filter(|t| !t.is_empty())
            .collect();
        if comms.is_empty() {
            all_ok = false;
            continue;
        }
        entries.push(CommunityListEntry {
            action: AclAction::Permit,
            communities: comms,
        });
        consumed.mark(cid);
    }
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

fn lower_xr_extcommunity_set(
    tree: &Tree,
    node_id: NodeId,
    rest: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    let (kind, name) = match tokens.as_slice() {
        [kind, name] if matches!(*kind, "rt" | "soo" | "opaque" | "cost" | "bandwidth") => {
            (*kind, *name)
        }
        _ => return,
    };
    let mut entries = Vec::new();
    let mut expanded = false;
    let mut all_ok = true;
    for cid in tree.arena[node_id].children.iter() {
        let Some(child) = tree.get(cid) else {
            continue;
        };
        let raw_line = child.text.split('#').next().unwrap_or("").trim();
        let line = raw_line.trim_end_matches(',').trim();
        if line.is_empty() || line == "end-set" {
            consumed.mark(cid);
            continue;
        }
        if let Some(regex_rest) = line
            .strip_prefix("ios-regex ")
            .or_else(|| line.strip_prefix("dfa-regex "))
        {
            let pat = regex_rest
                .trim()
                .trim_matches('\'')
                .trim_matches('"')
                .to_string();
            if !pat.is_empty() {
                expanded = true;
                entries.push(CommunityListEntry {
                    action: AclAction::Permit,
                    communities: vec![pat],
                });
                consumed.mark(cid);
                continue;
            }
            all_ok = false;
            continue;
        }
        let comms: Vec<String> = line
            .split(|c: char| c == ',' || c.is_whitespace())
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .map(|t| format!("{kind}:{t}"))
            .collect();
        if comms.is_empty() {
            all_ok = false;
            continue;
        }
        entries.push(CommunityListEntry {
            action: AclAction::Permit,
            communities: comms,
        });
        consumed.mark(cid);
    }
    if all_ok {
        consumed.mark(node_id);
    }
    model
        .defined_structures_mut()
        .insert(StructureId::new(StructureKind::CommunityList, name));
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
    for cl in lists.values() {
        let is_rt_extcomm = !cl.expanded
            && !cl.entries.is_empty()
            && cl.entries.iter().all(|e| {
                !e.communities.is_empty() && e.communities.iter().all(|c| c.starts_with("rt:"))
            });
        let header = if is_rt_extcomm {
            format!("extcommunity-set rt {}", cl.name)
        } else {
            format!("community-set {}", cl.name)
        };
        let header_id = tree.add_child(tree.root, &header, false, false)?;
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
            tree.add_child(header_id, &line, false, false)?;
        }
        tree.add_child(header_id, "end-set", false, false)?;
    }
    Ok(())
}

/// Parsed parameterized IOS-XR RPL template (`route-policy NAME($p1, $p2)`).
#[derive(Debug, Clone)]
struct XrParamRplTemplate {
    node_id: NodeId,
    params: Vec<String>,
}

fn parse_xr_param_rpl_header(header: &str) -> Option<(String, Vec<String>)> {
    let open = header.find('(')?;
    let close = header.rfind(')')?;
    if close <= open || close + 1 != header.len() {
        return None;
    }
    let name = header[..open].trim();
    if name.is_empty() || name.contains(char::is_whitespace) {
        return None;
    }
    let params: Vec<String> = header[open + 1..close]
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect();
    if params.is_empty() || !params.iter().any(|p| p.starts_with('$')) {
        return None;
    }
    Some((name.to_string(), params))
}

fn parse_xr_rpl_call(expr: &str) -> Option<(String, Vec<String>)> {
    let trimmed = expr.trim();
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
        .map(|s| s.trim_matches('\'').trim_matches('"').to_string())
        .collect();
    if args.is_empty() {
        return None;
    }
    Some((name.to_string(), args))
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
    param_templates: &BTreeMap<String, XrParamRplTemplate>,
    instantiated: &mut BTreeSet<String>,
    model: &mut NeutralConfig,
) -> Option<String> {
    let (base_name, args) = parse_xr_rpl_call(call_expr)?;
    let template = param_templates.get(&base_name)?;
    if template.params.len() != args.len() {
        return None;
    }
    let concrete_name = format!("{base_name}({})", args.join(","));
    instantiated.insert(base_name);
    if model.policy.route_policies.contains_key(&concrete_name) {
        return Some(concrete_name);
    }

    let bindings: Vec<(String, String)> = template.params.iter().cloned().zip(args).collect();

    let mut statements = Vec::new();
    let mut current: Option<RoutePolicyStatement> = None;
    for cid in tree.arena[template.node_id].children.iter() {
        if !lower_xr_substituted_rpl_child(
            tree,
            cid,
            &bindings,
            param_templates,
            instantiated,
            &mut current,
            &mut statements,
            model,
        ) {
            return None;
        }
    }
    if let Some(stmt) = current.take() {
        statements.push(stmt);
    }

    record_xr_route_policy_refs(&concrete_name, &statements, model);
    model
        .defined_structures_mut()
        .insert(StructureId::new(StructureKind::RoutePolicy, &concrete_name));
    model.policy_mut().route_policies.insert(
        concrete_name.clone(),
        RoutePolicy {
            name: concrete_name.clone(),
            statements,
        },
    );
    Some(concrete_name)
}

#[allow(clippy::too_many_arguments)]
fn lower_xr_substituted_rpl_branch(
    tree: &Tree,
    branch_id: NodeId,
    bindings: &[(String, String)],
    param_templates: &BTreeMap<String, XrParamRplTemplate>,
    instantiated: &mut BTreeSet<String>,
    current: &mut Option<RoutePolicyStatement>,
    statements: &mut Vec<RoutePolicyStatement>,
    model: &mut NeutralConfig,
) -> bool {
    for gcid in tree.arena[branch_id].children.iter() {
        let Some(gc) = tree.get(gcid) else {
            continue;
        };
        if !gc.is_leaf() {
            return false;
        }
        let gline = substitute_rpl_params(gc.text.trim(), bindings);
        let target =
            current.get_or_insert_with(|| RoutePolicyStatement::new(RoutePolicyAction::Permit));
        if !apply_rpl_action_line_with_params(
            tree,
            &gline,
            target,
            param_templates,
            instantiated,
            model,
        ) {
            return false;
        }
        if matches!(gline.as_str(), "drop" | "done" | "pass")
            && let Some(done_stmt) = current.take()
        {
            statements.push(done_stmt);
        }
    }
    true
}

#[allow(clippy::too_many_arguments)]
fn lower_xr_substituted_rpl_child(
    tree: &Tree,
    cid: NodeId,
    bindings: &[(String, String)],
    param_templates: &BTreeMap<String, XrParamRplTemplate>,
    instantiated: &mut BTreeSet<String>,
    current: &mut Option<RoutePolicyStatement>,
    statements: &mut Vec<RoutePolicyStatement>,
    model: &mut NeutralConfig,
) -> bool {
    let Some(child) = tree.get(cid) else {
        return true;
    };
    let line = substitute_rpl_params(child.text.trim(), bindings);
    if line == "end-policy" || line == "endif" {
        if let Some(stmt) = current.take() {
            statements.push(stmt);
        }
        return true;
    }
    if let Some(cond) = line
        .strip_prefix("if ")
        .or_else(|| line.strip_prefix("elseif "))
    {
        if let Some(stmt) = current.take() {
            statements.push(stmt);
        }
        let cond = cond.strip_suffix(" then").unwrap_or(cond).trim();
        let mut stmt = RoutePolicyStatement::new(RoutePolicyAction::Permit);
        if !parse_rpl_condition(cond, &mut stmt) {
            return false;
        }
        *current = Some(stmt);
        return lower_xr_substituted_rpl_branch(
            tree,
            cid,
            bindings,
            param_templates,
            instantiated,
            current,
            statements,
            model,
        );
    }
    if line == "else" {
        if let Some(stmt) = current.take() {
            statements.push(stmt);
        }
        *current = Some(RoutePolicyStatement::new(RoutePolicyAction::Permit));
        return lower_xr_substituted_rpl_branch(
            tree,
            cid,
            bindings,
            param_templates,
            instantiated,
            current,
            statements,
            model,
        );
    }
    let target =
        current.get_or_insert_with(|| RoutePolicyStatement::new(RoutePolicyAction::Permit));
    if apply_rpl_action_line_with_params(tree, &line, target, param_templates, instantiated, model)
    {
        if matches!(line.as_str(), "drop" | "done" | "pass")
            && let Some(done_stmt) = current.take()
        {
            statements.push(done_stmt);
        }
        true
    } else {
        false
    }
}

fn finalize_xr_param_rpl_templates(
    tree: &Tree,
    param_templates: &BTreeMap<String, XrParamRplTemplate>,
    instantiated: &BTreeSet<String>,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    for (base_name, template) in param_templates {
        if instantiated.contains(base_name) {
            consumed.mark_subtree(tree, template.node_id);
        } else {
            model
                .defined_structures_mut()
                .insert(StructureId::new(StructureKind::RoutePolicy, base_name));
            consumed.record_definition(
                StructureId::new(StructureKind::RoutePolicy, base_name),
                template.node_id,
            );
        }
    }
}

fn record_xr_route_policy_refs(
    name: &str,
    statements: &[RoutePolicyStatement],
    model: &mut NeutralConfig,
) {
    for stmt in statements {
        for pl in stmt
            .match_prefix_lists
            .iter()
            .chain(&stmt.match_not_prefix_lists)
        {
            model.structure_references_mut().push(StructureRef {
                target: StructureId::new(StructureKind::PrefixList, pl),
                context: format!("route-policy {name}"),
                line_text: None,
            });
        }
        for cl in stmt
            .match_communities
            .iter()
            .chain(&stmt.match_not_communities)
        {
            model.structure_references_mut().push(StructureRef {
                target: StructureId::new(StructureKind::CommunityList, cl),
                context: format!("route-policy {name}"),
                line_text: None,
            });
        }
        if let Some(callee) = &stmt.call_policy {
            model.structure_references_mut().push(StructureRef {
                target: StructureId::new(StructureKind::RoutePolicy, callee),
                context: format!("route-policy {name}"),
                line_text: None,
            });
        }
    }
}

fn lower_xr_route_policy(
    tree: &Tree,
    node_id: NodeId,
    name: &str,
    param_templates: &BTreeMap<String, XrParamRplTemplate>,
    instantiated: &mut BTreeSet<String>,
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
        if !lower_xr_route_policy_child(
            tree,
            cid,
            param_templates,
            instantiated,
            &mut current,
            &mut statements,
            model,
            consumed,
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
    model
        .defined_structures_mut()
        .insert(StructureId::new(StructureKind::RoutePolicy, name));
    consumed.record_definition(StructureId::new(StructureKind::RoutePolicy, name), node_id);
    model.policy_mut().route_policies.insert(
        name.to_string(),
        RoutePolicy {
            name: name.to_string(),
            statements,
        },
    );
}

#[allow(clippy::too_many_arguments)]
fn lower_xr_route_policy_child(
    tree: &Tree,
    cid: NodeId,
    param_templates: &BTreeMap<String, XrParamRplTemplate>,
    instantiated: &mut BTreeSet<String>,
    current: &mut Option<RoutePolicyStatement>,
    statements: &mut Vec<RoutePolicyStatement>,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) -> bool {
    let Some(child) = tree.get(cid) else {
        return true;
    };
    let line = child.text.trim();
    if line == "end-policy" || line == "endif" {
        if let Some(stmt) = current.take() {
            statements.push(stmt);
        }
        consumed.mark(cid);
        return true;
    }
    if let Some(cond) = line
        .strip_prefix("if ")
        .or_else(|| line.strip_prefix("elseif "))
    {
        if let Some(stmt) = current.take() {
            statements.push(stmt);
        }
        let cond = cond.strip_suffix(" then").unwrap_or(cond).trim();
        let mut stmt = RoutePolicyStatement::new(RoutePolicyAction::Permit);
        if !parse_rpl_condition(cond, &mut stmt) {
            return false;
        }
        *current = Some(stmt);
        if lower_xr_rpl_branch_children(
            tree,
            cid,
            param_templates,
            instantiated,
            current,
            statements,
            model,
            consumed,
        ) {
            consumed.mark(cid);
            return true;
        }
        return false;
    }
    if line == "else" {
        if let Some(stmt) = current.take() {
            statements.push(stmt);
        }
        *current = Some(RoutePolicyStatement::new(RoutePolicyAction::Permit));
        if lower_xr_rpl_branch_children(
            tree,
            cid,
            param_templates,
            instantiated,
            current,
            statements,
            model,
            consumed,
        ) {
            consumed.mark(cid);
            return true;
        }
        return false;
    }
    let target =
        current.get_or_insert_with(|| RoutePolicyStatement::new(RoutePolicyAction::Permit));
    if apply_rpl_action_line_with_params(tree, line, target, param_templates, instantiated, model) {
        consumed.mark(cid);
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
fn lower_xr_rpl_branch_children(
    tree: &Tree,
    branch_id: NodeId,
    param_templates: &BTreeMap<String, XrParamRplTemplate>,
    instantiated: &mut BTreeSet<String>,
    current: &mut Option<RoutePolicyStatement>,
    statements: &mut Vec<RoutePolicyStatement>,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) -> bool {
    let mut branch_ok = true;
    for gcid in tree.arena[branch_id].children.iter() {
        let Some(grandchild) = tree.get(gcid) else {
            continue;
        };
        if !grandchild.is_leaf() {
            branch_ok = false;
            continue;
        }
        let gline = grandchild.text.trim();
        let target =
            current.get_or_insert_with(|| RoutePolicyStatement::new(RoutePolicyAction::Permit));
        if apply_rpl_action_line_with_params(
            tree,
            gline,
            target,
            param_templates,
            instantiated,
            model,
        ) {
            consumed.mark(gcid);
            if matches!(gline, "drop" | "done" | "pass")
                && let Some(stmt) = current.take()
            {
                statements.push(stmt);
            }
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
    param_templates: &BTreeMap<String, XrParamRplTemplate>,
    instantiated: &mut BTreeSet<String>,
    model: &mut NeutralConfig,
) -> bool {
    if let Some(callee) = line.strip_prefix("apply ") {
        let callee = callee.trim();
        if let Some(concrete) =
            instantiate_xr_param_rpl(tree, callee, param_templates, instantiated, model)
        {
            stmt.call_policy = Some(concrete);
            return true;
        }
    }
    apply_rpl_action_line(line, stmt)
}

fn parse_rpl_condition(cond: &str, stmt: &mut RoutePolicyStatement) -> bool {
    let mut trimmed = cond.trim();
    while trimmed.starts_with('(') && trimmed.ends_with(')') {
        trimmed = trimmed[1..trimmed.len() - 1].trim();
    }
    let clauses: Vec<&str> = trimmed.split(" and ").map(str::trim).collect();
    if clauses.is_empty() {
        return false;
    }
    for clause in clauses {
        let mut clause = clause;
        while clause.starts_with('(') && clause.ends_with(')') {
            clause = clause[1..clause.len() - 1].trim();
        }
        let (negated, inner) = clause
            .strip_prefix("not ")
            .map_or((false, clause), |rest| (true, rest.trim()));
        if let Some(set_name) = inner.strip_prefix("destination in ") {
            let set_name = set_name.trim();
            if negated {
                stmt.match_not_prefix_lists.push(set_name.to_string());
            } else {
                stmt.match_prefix_lists.push(set_name.to_string());
            }
        } else if let Some(cl_name) = inner
            .strip_prefix("community matches-any ")
            .or_else(|| inner.strip_prefix("extcommunity rt matches-any "))
            .or_else(|| inner.strip_prefix("extcommunity rt matches-every "))
        {
            let cl_name = cl_name.trim();
            if negated {
                stmt.match_not_communities.push(cl_name.to_string());
            } else {
                stmt.match_communities.push(cl_name.to_string());
            }
        } else if let Some(rest) = inner.strip_prefix("as-path length ") {
            let toks: Vec<&str> = rest.split_whitespace().collect();
            match toks.as_slice() {
                ["ge", n_s] => {
                    let Ok(n) = n_s.parse::<u32>() else {
                        return false;
                    };
                    stmt.match_as_path_length_ge = Some(n);
                }
                ["le", n_s] => {
                    let Ok(n) = n_s.parse::<u32>() else {
                        return false;
                    };
                    stmt.match_as_path_length_le = Some(n);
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
    if line == "pass" || line == "done" {
        stmt.action = RoutePolicyAction::Permit;
        return true;
    }
    if line == "drop" {
        stmt.action = RoutePolicyAction::Deny;
        return true;
    }
    if let Some(lp_s) = line.strip_prefix("set local-preference ")
        && let Ok(lp) = lp_s.trim().parse::<u32>()
    {
        stmt.set_local_preference = Some(lp);
        return true;
    }
    if let Some(med_s) = line.strip_prefix("set med ")
        && let Ok(med) = med_s.trim().parse::<u32>()
    {
        stmt.set_metric = Some(med);
        return true;
    }
    if let Some(nh_s) = line.strip_prefix("set next-hop ")
        && let Ok(nh) = nh_s.trim().parse::<IpAddr>()
    {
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
    if let Some(origin_s) = line.strip_prefix("set origin ") {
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
    }
    if let Some(tag_s) = line.strip_prefix("set tag ")
        && let Ok(tag) = tag_s.trim().parse::<u32>()
    {
        stmt.set_tag = Some(tag);
        return true;
    }
    if let Some(callee) = line.strip_prefix("apply ") {
        let callee = callee.trim();
        if !callee.is_empty() && !callee.contains(char::is_whitespace) {
            stmt.call_policy = Some(callee.to_string());
            return true;
        }
    }
    false
}

#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
fn emit_xr_route_policies(
    tree: &mut Tree,
    policies: &BTreeMap<String, RoutePolicy>,
) -> Result<(), RenderError> {
    for pol in policies.values() {
        let pol_id = tree.add_child(
            tree.root,
            &format!("route-policy {}", pol.name),
            false,
            false,
        )?;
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
                let trimmed = re.trim_matches('_');
                conds.push(format!("as-path passes-through '{trimmed}'"));
            }
            if let Some(re) = &stmt.match_not_as_path_regex {
                let trimmed = re.trim_matches('_');
                conds.push(format!("not as-path passes-through '{trimmed}'"));
            }
            let has_if = !conds.is_empty();
            if has_if {
                tree.add_child(
                    pol_id,
                    &format!("if {} then", conds.join(" and ")),
                    false,
                    false,
                )?;
            }
            if let Some(lp) = stmt.set_local_preference {
                tree.add_child(pol_id, &format!("set local-preference {lp}"), false, false)?;
            }
            if let Some(med) = stmt.set_metric {
                tree.add_child(pol_id, &format!("set med {med}"), false, false)?;
            }
            if let Some(nh) = stmt.set_next_hop {
                tree.add_child(pol_id, &format!("set next-hop {nh}"), false, false)?;
            }
            if !stmt.set_as_path_prepend.is_empty() {
                let asns = stmt
                    .set_as_path_prepend
                    .iter()
                    .map(u32::to_string)
                    .collect::<Vec<_>>()
                    .join(" ");
                tree.add_child(pol_id, &format!("prepend as-path {asns}"), false, false)?;
            }
            if !stmt.set_communities.is_empty() {
                tree.add_child(
                    pol_id,
                    &format!("set community ({})", stmt.set_communities.join(", ")),
                    false,
                    false,
                )?;
            }
            if !stmt.add_communities.is_empty() {
                tree.add_child(
                    pol_id,
                    &format!(
                        "set community ({}) additive",
                        stmt.add_communities.join(", ")
                    ),
                    false,
                    false,
                )?;
            }
            for del in &stmt.delete_communities {
                tree.add_child(pol_id, &format!("delete community in {del}"), false, false)?;
            }
            if let Some(origin) = stmt.set_origin {
                let origin_s = match origin {
                    BgpOrigin::Igp => "igp",
                    BgpOrigin::Egp => "egp",
                    BgpOrigin::Incomplete => "incomplete",
                };
                tree.add_child(pol_id, &format!("set origin {origin_s}"), false, false)?;
            }
            if let Some(tag) = stmt.set_tag {
                tree.add_child(pol_id, &format!("set tag {tag}"), false, false)?;
            }
            if let Some(callee) = &stmt.call_policy {
                tree.add_child(pol_id, &format!("apply {callee}"), false, false)?;
            }
            let verdict = match stmt.action {
                RoutePolicyAction::Permit => "pass",
                RoutePolicyAction::Deny => "drop",
            };
            tree.add_child(pol_id, verdict, false, false)?;
            if has_if {
                tree.add_child(pol_id, "endif", false, false)?;
            }
        }
        tree.add_child(pol_id, "end-policy", false, false)?;
    }
    Ok(())
}

#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
fn lower_xr_bgp(
    tree: &Tree,
    node_id: NodeId,
    as_s: &str,
    param_templates: &BTreeMap<String, XrParamRplTemplate>,
    instantiated: &mut BTreeSet<String>,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let Ok(local_as) = as_s.parse::<u32>() else {
        return;
    };
    let mut proc = BgpProcess::new(local_as);
    let mut all_ok = true;

    for cid in tree.arena[node_id].children.iter() {
        let Some(child) = tree.get(cid) else {
            continue;
        };
        let line = child.text.trim();
        if let Some(rid_s) = line.strip_prefix("bgp router-id ")
            && let Ok(rid) = rid_s.trim().parse::<Ipv4Addr>()
        {
            proc.router_id = Some(rid);
            consumed.mark(cid);
        } else if let Some(cid_s) = line.strip_prefix("bgp confederation identifier ")
            && let Ok(confed_id) = cid_s.trim().parse::<u32>()
        {
            proc.confederation_id = Some(confed_id);
            consumed.mark(cid);
        } else if line == "bgp confederation peers" {
            let mut peers_ok = true;
            for pid in tree.arena[cid].children.iter() {
                if let Some(pn) = tree.get(pid)
                    && let Ok(asn) = pn.text.trim().parse::<u32>()
                {
                    if !proc.confederation_peers.contains(&asn) {
                        proc.confederation_peers.push(asn);
                    }
                    consumed.mark(pid);
                } else {
                    peers_ok = false;
                }
            }
            if peers_ok {
                consumed.mark(cid);
            } else {
                all_ok = false;
            }
        } else if line == "bgp bestpath as-path multipath-relax" {
            proc.multipath_relax = true;
            consumed.mark(cid);
        } else if matches!(
            line,
            "address-family ipv4 unicast"
                | "address-family ipv6 unicast"
                | "address-family vpnv4 unicast"
                | "address-family vpnv6 unicast"
        ) {
            if lower_xr_bgp_af(tree, cid, &mut proc, model, consumed) {
                consumed.mark(cid);
            } else {
                all_ok = false;
            }
        } else if let Some(vrf_name) = line.strip_prefix("vrf ")
            && !vrf_name.trim().is_empty()
            && !vrf_name.trim().contains(char::is_whitespace)
        {
            if lower_xr_bgp_vrf_stanza(
                tree,
                cid,
                local_as,
                vrf_name.trim(),
                param_templates,
                instantiated,
                model,
                consumed,
            ) {
                consumed.mark(cid);
            } else {
                all_ok = false;
            }
        } else if let Some(pg_name) = line.strip_prefix("neighbor-group ")
            && !pg_name.trim().is_empty()
            && !pg_name.trim().contains(char::is_whitespace)
        {
            if lower_xr_bgp_peer_group_stanza(
                tree,
                cid,
                pg_name.trim(),
                &mut proc,
                param_templates,
                instantiated,
                model,
                consumed,
            ) {
                consumed.mark(cid);
            } else {
                all_ok = false;
            }
        } else if let Some(ip_s) = line.strip_prefix("neighbor ")
            && let Ok(peer_ip) = ip_s.trim().parse::<IpAddr>()
        {
            if lower_xr_bgp_neighbor_stanza(
                tree,
                cid,
                peer_ip,
                &mut proc,
                param_templates,
                instantiated,
                model,
                consumed,
            ) {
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

#[allow(clippy::too_many_arguments)]
fn lower_xr_bgp_vrf_stanza(
    tree: &Tree,
    vrf_id: NodeId,
    local_as: u32,
    vrf_name: &str,
    param_templates: &BTreeMap<String, XrParamRplTemplate>,
    instantiated: &mut BTreeSet<String>,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) -> bool {
    let mut vrf_proc = BgpProcess::new(local_as);
    vrf_proc.vrf = vrf_name.to_string();
    model.structure_references_mut().push(StructureRef {
        target: StructureId::new(StructureKind::Vrf, vrf_name),
        context: format!("router bgp {local_as} vrf"),
        line_text: Some(format!("vrf {vrf_name}")),
    });

    let mut vrf_ok = true;
    for cid in tree.arena[vrf_id].children.iter() {
        let Some(child) = tree.get(cid) else {
            continue;
        };
        let line = child.text.trim();
        if let Some(rid_s) = line.strip_prefix("bgp router-id ")
            && let Ok(rid) = rid_s.trim().parse::<Ipv4Addr>()
        {
            vrf_proc.router_id = Some(rid);
            consumed.mark(cid);
        } else if let Some(rd_s) = line.strip_prefix("rd ") {
            let rd = rd_s.trim();
            if !rd.is_empty()
                && let Some(vrf) = model.vrfs.get_mut(vrf_name)
            {
                vrf.route_distinguisher = Some(rd.to_string());
                consumed.mark(cid);
            } else {
                vrf_ok = false;
            }
        } else if line == "address-family ipv4 unicast" || line == "address-family ipv6 unicast" {
            if lower_xr_bgp_af(tree, cid, &mut vrf_proc, model, consumed) {
                consumed.mark(cid);
            } else {
                vrf_ok = false;
            }
        } else if let Some(pg_name) = line.strip_prefix("neighbor-group ")
            && !pg_name.trim().is_empty()
            && !pg_name.trim().contains(char::is_whitespace)
        {
            if lower_xr_bgp_peer_group_stanza(
                tree,
                cid,
                pg_name.trim(),
                &mut vrf_proc,
                param_templates,
                instantiated,
                model,
                consumed,
            ) {
                consumed.mark(cid);
            } else {
                vrf_ok = false;
            }
        } else if let Some(ip_s) = line.strip_prefix("neighbor ")
            && let Ok(peer_ip) = ip_s.trim().parse::<IpAddr>()
        {
            if lower_xr_bgp_neighbor_stanza(
                tree,
                cid,
                peer_ip,
                &mut vrf_proc,
                param_templates,
                instantiated,
                model,
                consumed,
            ) {
                consumed.mark(cid);
            } else {
                vrf_ok = false;
            }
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
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) -> bool {
    let mut af_ok = true;
    for af_cid in tree.arena[af_id].children.iter() {
        let Some(af_n) = tree.get(af_cid) else {
            continue;
        };
        let af_line = af_n.text.trim();
        if let Some(net_s) = af_line.strip_prefix("network ")
            && let Ok(p) = net_s.trim().parse::<IpPrefix>()
        {
            proc.networks.push(p);
            consumed.mark(af_cid);
        } else if let Some(mp_s) = af_line
            .strip_prefix("maximum-paths ebgp ")
            .or_else(|| af_line.strip_prefix("maximum-paths ibgp "))
            && let Ok(mp) = mp_s.trim().parse::<u32>()
        {
            proc.maximum_paths = Some(mp);
            consumed.mark(af_cid);
        } else if af_line == "redistribute connected" {
            proc.redistribute_connected = true;
            consumed.mark(af_cid);
        } else if let Some(rp_name) = af_line.strip_prefix("redistribute connected route-policy ")
            && !rp_name.trim().is_empty()
            && !rp_name.trim().contains(char::is_whitespace)
        {
            proc.redistribute_connected = true;
            model.structure_references_mut().push(StructureRef {
                target: StructureId::new(StructureKind::RoutePolicy, rp_name.trim()),
                context: format!("router bgp {} vrf {} redistribute", proc.local_as, proc.vrf),
                line_text: Some(af_line.to_string()),
            });
            consumed.mark(af_cid);
        } else if af_line == "redistribute static" {
            proc.redistribute_static = true;
            consumed.mark(af_cid);
        } else if let Some(rp_name) = af_line.strip_prefix("redistribute static route-policy ")
            && !rp_name.trim().is_empty()
            && !rp_name.trim().contains(char::is_whitespace)
        {
            proc.redistribute_static = true;
            model.structure_references_mut().push(StructureRef {
                target: StructureId::new(StructureKind::RoutePolicy, rp_name.trim()),
                context: format!("router bgp {} vrf {} redistribute", proc.local_as, proc.vrf),
                line_text: Some(af_line.to_string()),
            });
            consumed.mark(af_cid);
        } else if af_line == "segment-routing srv6" {
            if !crate::srv6_codecs::lower_xr_bgp_srv6_block(
                tree,
                af_cid,
                &mut proc.srv6_locator,
                &mut proc.srv6_alloc_mode,
                consumed,
            ) {
                af_ok = false;
            }
        } else {
            af_ok = false;
        }
    }
    af_ok
}

#[allow(clippy::too_many_arguments)]
fn lower_xr_bgp_peer_group_stanza(
    tree: &Tree,
    cid: NodeId,
    pg_name: &str,
    proc: &mut BgpProcess,
    param_templates: &BTreeMap<String, XrParamRplTemplate>,
    instantiated: &mut BTreeSet<String>,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) -> bool {
    let mut pg = BgpPeerGroup::new(pg_name);
    let mut pg_ok = true;
    for ncid in tree.arena[cid].children.iter() {
        let Some(nc) = tree.get(ncid) else {
            continue;
        };
        if lower_xr_bgp_peer_group_line(
            tree,
            ncid,
            nc.text.trim(),
            &mut pg,
            param_templates,
            instantiated,
            model,
            consumed,
        ) {
            consumed.mark(ncid);
        } else {
            pg_ok = false;
        }
    }
    proc.peer_groups.insert(pg_name.to_string(), pg);
    pg_ok
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn lower_xr_bgp_peer_group_line(
    tree: &Tree,
    ncid: NodeId,
    nline: &str,
    pg: &mut BgpPeerGroup,
    param_templates: &BTreeMap<String, XrParamRplTemplate>,
    instantiated: &mut BTreeSet<String>,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) -> bool {
    if let Some(asn_s) = nline.strip_prefix("remote-as ")
        && let Ok(asn) = asn_s.trim().parse::<u32>()
    {
        pg.remote_as = Some(asn);
        return true;
    }
    if let Some(desc) = nline.strip_prefix("description ") {
        pg.description = Some(desc.trim().to_string());
        return true;
    }
    if let Some(src) = nline.strip_prefix("update-source ") {
        pg.update_source = Some(canonicalize_xr_interface_name(src.trim()));
        return true;
    }
    if let Some(ttl_s) = nline.strip_prefix("ebgp-multihop ")
        && let Ok(ttl) = ttl_s.trim().parse::<u8>()
    {
        pg.ebgp_multihop = Some(ttl);
        return true;
    }
    if let Some(rest) = nline.strip_prefix("local-as ") {
        return lower_xr_bgp_peer_group_local_as(rest, pg);
    }
    if nline == "capability extended-nexthop"
        || nline == "extended-nexthop"
        || nline == "extended-nexthop-encoding"
    {
        pg.extended_nexthop = true;
        return true;
    }
    if nline == "shutdown" {
        pg.enabled = false;
        return true;
    }
    if matches!(
        nline,
        "address-family ipv4 unicast"
            | "address-family ipv6 unicast"
            | "address-family vpnv4 unicast"
            | "address-family vpnv6 unicast"
    ) {
        let mut af_ok = true;
        for af_id in tree.arena[ncid].children.iter() {
            let Some(af_n) = tree.get(af_id) else {
                continue;
            };
            let af_line = af_n.text.trim();
            if let Some(rest) = af_line.strip_prefix("route-policy ") {
                if let Some(expr) = rest.strip_suffix(" in") {
                    let resolved =
                        instantiate_xr_param_rpl(tree, expr, param_templates, instantiated, model)
                            .unwrap_or_else(|| expr.trim().to_string());
                    pg.import_policy = Some(resolved);
                    consumed.mark(af_id);
                    continue;
                }
                if let Some(expr) = rest.strip_suffix(" out") {
                    let resolved =
                        instantiate_xr_param_rpl(tree, expr, param_templates, instantiated, model)
                            .unwrap_or_else(|| expr.trim().to_string());
                    pg.export_policy = Some(resolved);
                    consumed.mark(af_id);
                    continue;
                }
            }
            let toks: Vec<&str> = af_line.split_whitespace().collect();
            let ok = match toks.as_slice() {
                ["route-policy", name, "in"] => {
                    pg.import_policy = Some((*name).to_string());
                    true
                }
                ["route-policy", name, "out"] => {
                    pg.export_policy = Some((*name).to_string());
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
                ["send-community-ebgp"] => {
                    pg.send_community = true;
                    true
                }
                ["send-extended-community-ebgp"] => {
                    pg.send_extended_community = true;
                    true
                }
                ["soft-reconfiguration", "inbound"] => {
                    pg.soft_reconfiguration_inbound = true;
                    true
                }
                ["soft-reconfiguration", "inbound", "always"] => {
                    pg.soft_reconfiguration_inbound = true;
                    pg.soft_reconfiguration_inbound_always = true;
                    true
                }
                ["default-originate"] => {
                    pg.default_originate = true;
                    true
                }
                ["default-originate", "route-policy", rm] => {
                    pg.default_originate = true;
                    pg.default_originate_route_map = Some((*rm).to_string());
                    true
                }
                ["allowas-in"] => {
                    pg.allowas_in = Some(3);
                    true
                }
                ["allowas-in", c_s] => c_s.parse::<u8>().is_ok_and(|c| {
                    pg.allowas_in = Some(c);
                    true
                }),
                ["remove-private-as" | "remove-private-AS"] => {
                    pg.remove_private_as = true;
                    true
                }
                ["extended-nexthop-encoding" | "extended-nexthop"]
                | ["capability", "extended-nexthop"] => {
                    pg.extended_nexthop = true;
                    true
                }
                ["weight", w_s] => w_s.parse::<u32>().is_ok_and(|w| {
                    pg.weight = Some(w);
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
        return af_ok;
    }
    false
}

#[allow(clippy::too_many_arguments)]
fn lower_xr_bgp_neighbor_stanza(
    tree: &Tree,
    cid: NodeId,
    peer_ip: IpAddr,
    proc: &mut BgpProcess,
    param_templates: &BTreeMap<String, XrParamRplTemplate>,
    instantiated: &mut BTreeSet<String>,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) -> bool {
    let mut nbr = BgpNeighbor::new(peer_ip);
    let mut nbr_ok = true;
    for ncid in tree.arena[cid].children.iter() {
        let Some(nc) = tree.get(ncid) else {
            continue;
        };
        if lower_xr_bgp_neighbor_line(
            tree,
            ncid,
            nc.text.trim(),
            &mut nbr,
            param_templates,
            instantiated,
            model,
            consumed,
        ) {
            consumed.mark(ncid);
        } else {
            nbr_ok = false;
        }
    }
    proc.neighbors.insert(peer_ip, nbr);
    nbr_ok
}

#[allow(
    clippy::cognitive_complexity,
    clippy::too_many_lines,
    clippy::too_many_arguments
)]
fn lower_xr_bgp_neighbor_line(
    tree: &Tree,
    ncid: NodeId,
    nline: &str,
    nbr: &mut BgpNeighbor,
    param_templates: &BTreeMap<String, XrParamRplTemplate>,
    instantiated: &mut BTreeSet<String>,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) -> bool {
    if let Some(pg_name) = nline.strip_prefix("use neighbor-group ") {
        let pg_name = pg_name.trim();
        if !pg_name.is_empty() && !pg_name.contains(char::is_whitespace) {
            nbr.peer_group = Some(pg_name.to_string());
            return true;
        }
    }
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
        nbr.update_source = Some(canonicalize_xr_interface_name(src.trim()));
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
    if nline == "capability extended-nexthop"
        || nline == "extended-nexthop"
        || nline == "extended-nexthop-encoding"
    {
        nbr.extended_nexthop = true;
        return true;
    }
    if nline == "shutdown" {
        nbr.enabled = false;
        return true;
    }
    if matches!(
        nline,
        "address-family ipv4 unicast"
            | "address-family ipv6 unicast"
            | "address-family vpnv4 unicast"
            | "address-family vpnv6 unicast"
    ) {
        nbr.activated = Some(true);
        let mut af_ok = true;
        for af_id in tree.arena[ncid].children.iter() {
            let Some(af_n) = tree.get(af_id) else {
                continue;
            };
            let af_line = af_n.text.trim();
            if let Some(rest) = af_line.strip_prefix("route-policy ") {
                if let Some(expr) = rest.strip_suffix(" in") {
                    let resolved =
                        instantiate_xr_param_rpl(tree, expr, param_templates, instantiated, model)
                            .unwrap_or_else(|| expr.trim().to_string());
                    nbr.import_policy = Some(resolved);
                    consumed.mark(af_id);
                    continue;
                }
                if let Some(expr) = rest.strip_suffix(" out") {
                    let resolved =
                        instantiate_xr_param_rpl(tree, expr, param_templates, instantiated, model)
                            .unwrap_or_else(|| expr.trim().to_string());
                    nbr.export_policy = Some(resolved);
                    consumed.mark(af_id);
                    continue;
                }
            }
            let toks: Vec<&str> = af_line.split_whitespace().collect();
            let ok = match toks.as_slice() {
                ["route-policy", name, "in"] => {
                    nbr.import_policy = Some((*name).to_string());
                    true
                }
                ["route-policy", name, "out"] => {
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
                ["send-community-ebgp"] => {
                    nbr.send_community = true;
                    true
                }
                ["send-extended-community-ebgp"] => {
                    nbr.send_extended_community = true;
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
                ["default-originate", "route-policy", rm] => {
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
                ["remove-private-as" | "remove-private-AS"] => {
                    nbr.remove_private_as = true;
                    true
                }
                ["extended-nexthop-encoding" | "extended-nexthop"]
                | ["capability", "extended-nexthop"] => {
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
        return af_ok;
    }
    false
}

fn emit_xr_bgp_af_body(
    tree: &mut Tree,
    parent_id: NodeId,
    proc: &BgpProcess,
    always_emit: bool,
) -> Result<(), RenderError> {
    let has_af_content = proc.maximum_paths.is_some()
        || !proc.networks.is_empty()
        || proc.redistribute_connected
        || proc.redistribute_static;
    if !always_emit && !has_af_content {
        return Ok(());
    }
    let af_id = tree.add_child(parent_id, "address-family ipv4 unicast", false, false)?;
    if let Some(mp) = proc.maximum_paths {
        tree.add_child(af_id, &format!("maximum-paths ebgp {mp}"), false, false)?;
    }
    for net in &proc.networks {
        tree.add_child(af_id, &format!("network {net}"), false, false)?;
    }
    if proc.redistribute_connected {
        tree.add_child(af_id, "redistribute connected", false, false)?;
    }
    if proc.redistribute_static {
        tree.add_child(af_id, "redistribute static", false, false)?;
    }
    Ok(())
}

fn emit_xr_bgp_vrf_process(
    tree: &mut Tree,
    bgp_nodes: &mut BTreeMap<u32, NodeId>,
    proc: &BgpProcess,
) -> Result<(), RenderError> {
    let bgp_id = if let Some(&id) = bgp_nodes.get(&proc.local_as) {
        id
    } else {
        let id = tree.add_child(
            tree.root,
            &format!("router bgp {}", proc.local_as),
            false,
            false,
        )?;
        bgp_nodes.insert(proc.local_as, id);
        id
    };
    let vrf_id = tree.add_child(bgp_id, &format!("vrf {}", proc.vrf), false, false)?;
    if let Some(rid) = proc.router_id {
        tree.add_child(vrf_id, &format!("bgp router-id {rid}"), false, false)?;
    }
    emit_xr_bgp_af_body(tree, vrf_id, proc, false)?;
    for pg in proc.peer_groups.values() {
        emit_xr_bgp_peer_group(tree, vrf_id, pg)?;
    }
    for nbr in proc.neighbors.values() {
        emit_xr_bgp_neighbor(tree, vrf_id, nbr)?;
    }
    Ok(())
}

fn emit_xr_bgp_processes(tree: &mut Tree, procs: &[BgpProcess]) -> Result<(), RenderError> {
    let mut bgp_nodes: BTreeMap<u32, NodeId> = BTreeMap::new();
    for proc in procs.iter().filter(|p| p.vrf == DEFAULT_VRF) {
        let bgp_id = tree.add_child(
            tree.root,
            &format!("router bgp {}", proc.local_as),
            false,
            false,
        )?;
        bgp_nodes.insert(proc.local_as, bgp_id);
        if let Some(rid) = proc.router_id {
            tree.add_child(bgp_id, &format!("bgp router-id {rid}"), false, false)?;
        }
        if let Some(cid) = proc.confederation_id {
            tree.add_child(
                bgp_id,
                &format!("bgp confederation identifier {cid}"),
                false,
                false,
            )?;
        }
        if !proc.confederation_peers.is_empty() {
            let peers_id = tree.add_child(bgp_id, "bgp confederation peers", false, false)?;
            for &asn in &proc.confederation_peers {
                tree.add_child(peers_id, &asn.to_string(), false, false)?;
            }
        }
        if proc.multipath_relax {
            tree.add_child(bgp_id, "bgp bestpath as-path multipath-relax", false, false)?;
        }
        emit_xr_bgp_af_body(tree, bgp_id, proc, true)?;
        for pg in proc.peer_groups.values() {
            emit_xr_bgp_peer_group(tree, bgp_id, pg)?;
        }
        for nbr in proc.neighbors.values() {
            emit_xr_bgp_neighbor(tree, bgp_id, nbr)?;
        }
    }
    for proc in procs.iter().filter(|p| p.vrf != DEFAULT_VRF) {
        emit_xr_bgp_vrf_process(tree, &mut bgp_nodes, proc)?;
    }
    Ok(())
}

fn emit_xr_bgp_peer_group(
    tree: &mut Tree,
    bgp_id: NodeId,
    pg: &BgpPeerGroup,
) -> Result<(), RenderError> {
    let pg_id = tree.add_child(bgp_id, &format!("neighbor-group {}", pg.name), false, false)?;
    if let Some(ras) = pg.remote_as {
        tree.add_child(pg_id, &format!("remote-as {ras}"), false, false)?;
    }
    if let Some(desc) = &pg.description {
        tree.add_child(pg_id, &format!("description {desc}"), false, false)?;
    }
    if let Some(src) = &pg.update_source {
        tree.add_child(pg_id, &format!("update-source {src}"), false, false)?;
    }
    if let Some(ttl) = pg.ebgp_multihop {
        tree.add_child(pg_id, &format!("ebgp-multihop {ttl}"), false, false)?;
    }
    if let Some(las) = pg.local_as {
        let mut line = format!("local-as {las}");
        if pg.local_as_no_prepend {
            line.push_str(" no-prepend");
        }
        if pg.local_as_replace_as {
            line.push_str(" replace-as");
        }
        tree.add_child(pg_id, &line, false, false)?;
    }
    if !pg.enabled {
        tree.add_child(pg_id, "shutdown", false, false)?;
    }
    emit_xr_bgp_peer_group_af(tree, pg_id, pg)
}

fn emit_xr_bgp_peer_group_af(
    tree: &mut Tree,
    pg_id: NodeId,
    pg: &BgpPeerGroup,
) -> Result<(), RenderError> {
    let has_af = pg.import_policy.is_some()
        || pg.export_policy.is_some()
        || pg.next_hop_self
        || pg.route_reflector_client
        || pg.default_originate
        || pg.allowas_in.is_some()
        || pg.remove_private_as
        || pg.extended_nexthop
        || pg.weight.is_some();
    if !has_af {
        return Ok(());
    }
    let pg_af_id = tree.add_child(pg_id, "address-family ipv4 unicast", false, false)?;
    if let Some(pol) = &pg.import_policy {
        tree.add_child(pg_af_id, &format!("route-policy {pol} in"), false, false)?;
    }
    if let Some(pol) = &pg.export_policy {
        tree.add_child(pg_af_id, &format!("route-policy {pol} out"), false, false)?;
    }
    if pg.next_hop_self {
        tree.add_child(pg_af_id, "next-hop-self", false, false)?;
    }
    if pg.route_reflector_client {
        tree.add_child(pg_af_id, "route-reflector-client", false, false)?;
    }
    if pg.send_community {
        tree.add_child(pg_af_id, "send-community-ebgp", false, false)?;
    }
    if pg.send_extended_community {
        tree.add_child(pg_af_id, "send-extended-community-ebgp", false, false)?;
    }
    if pg.soft_reconfiguration_inbound_always {
        tree.add_child(
            pg_af_id,
            "soft-reconfiguration inbound always",
            false,
            false,
        )?;
    } else if pg.soft_reconfiguration_inbound {
        tree.add_child(pg_af_id, "soft-reconfiguration inbound", false, false)?;
    }
    if pg.default_originate {
        let line = pg.default_originate_route_map.as_ref().map_or_else(
            || "default-originate".to_string(),
            |rm| format!("default-originate route-policy {rm}"),
        );
        tree.add_child(pg_af_id, &line, false, false)?;
    }
    if let Some(c) = pg.allowas_in {
        tree.add_child(pg_af_id, &format!("allowas-in {c}"), false, false)?;
    }
    if pg.remove_private_as {
        tree.add_child(pg_af_id, "remove-private-as", false, false)?;
    }
    if pg.extended_nexthop {
        tree.add_child(pg_af_id, "extended-nexthop-encoding", false, false)?;
    }
    if let Some(w) = pg.weight {
        tree.add_child(pg_af_id, &format!("weight {w}"), false, false)?;
    }
    Ok(())
}

fn emit_xr_bgp_neighbor(
    tree: &mut Tree,
    bgp_id: NodeId,
    nbr: &BgpNeighbor,
) -> Result<(), RenderError> {
    let nbr_id = tree.add_child(bgp_id, &format!("neighbor {}", nbr.peer_ip), false, false)?;
    if let Some(pg) = &nbr.peer_group {
        tree.add_child(nbr_id, &format!("use neighbor-group {pg}"), false, false)?;
    }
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
    if !nbr.enabled {
        tree.add_child(nbr_id, "shutdown", false, false)?;
    }
    emit_xr_bgp_neighbor_af(tree, nbr_id, nbr)
}

fn emit_xr_bgp_neighbor_af(
    tree: &mut Tree,
    nbr_id: NodeId,
    nbr: &BgpNeighbor,
) -> Result<(), RenderError> {
    let has_af = nbr.activated == Some(true)
        || nbr.import_policy.is_some()
        || nbr.export_policy.is_some()
        || nbr.next_hop_self
        || nbr.route_reflector_client
        || nbr.default_originate
        || nbr.allowas_in.is_some()
        || nbr.remove_private_as
        || nbr.extended_nexthop
        || nbr.weight.is_some();
    if !has_af {
        return Ok(());
    }
    let nbr_af_id = tree.add_child(nbr_id, "address-family ipv4 unicast", false, false)?;
    if let Some(pol) = &nbr.import_policy {
        tree.add_child(nbr_af_id, &format!("route-policy {pol} in"), false, false)?;
    }
    if let Some(pol) = &nbr.export_policy {
        tree.add_child(nbr_af_id, &format!("route-policy {pol} out"), false, false)?;
    }
    if nbr.next_hop_self {
        tree.add_child(nbr_af_id, "next-hop-self", false, false)?;
    }
    if nbr.route_reflector_client {
        tree.add_child(nbr_af_id, "route-reflector-client", false, false)?;
    }
    if nbr.send_community {
        tree.add_child(nbr_af_id, "send-community-ebgp", false, false)?;
    }
    if nbr.send_extended_community {
        tree.add_child(nbr_af_id, "send-extended-community-ebgp", false, false)?;
    }
    if nbr.soft_reconfiguration_inbound_always {
        tree.add_child(
            nbr_af_id,
            "soft-reconfiguration inbound always",
            false,
            false,
        )?;
    } else if nbr.soft_reconfiguration_inbound {
        tree.add_child(nbr_af_id, "soft-reconfiguration inbound", false, false)?;
    }
    if nbr.default_originate {
        let line = nbr.default_originate_route_map.as_ref().map_or_else(
            || "default-originate".to_string(),
            |rm| format!("default-originate route-policy {rm}"),
        );
        tree.add_child(nbr_af_id, &line, false, false)?;
    }
    if let Some(c) = nbr.allowas_in {
        tree.add_child(nbr_af_id, &format!("allowas-in {c}"), false, false)?;
    }
    if nbr.remove_private_as {
        tree.add_child(nbr_af_id, "remove-private-as", false, false)?;
    }
    if nbr.extended_nexthop {
        tree.add_child(nbr_af_id, "extended-nexthop-encoding", false, false)?;
    }
    if let Some(w) = nbr.weight {
        tree.add_child(nbr_af_id, &format!("weight {w}"), false, false)?;
    }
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
        let tid = tree.add_child(tree.root, &format!("track {}", track.id), false, false)?;
        match &track.kind {
            TrackKind::InterfaceLineProtocol { interface } => {
                tree.add_child(
                    tid,
                    &format!("type line-protocol state interface {interface}"),
                    false,
                    false,
                )?;
            }
            TrackKind::IpRouteReachability { prefix, .. } => {
                tree.add_child(
                    tid,
                    &format!("type route reachability {prefix}"),
                    false,
                    false,
                )?;
            }
            TrackKind::IpSlaReachability { sla_id, .. } => {
                tree.add_child(
                    tid,
                    &format!("type rtr {sla_id} reachability"),
                    false,
                    false,
                )?;
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// IOS-XR router isis (including SR-MPLS, Flex-Algo, prefix-SID, TI-LFA) (#10136)
// ---------------------------------------------------------------------------

fn parse_xr_isis_level(token: &str) -> Option<IsisLevel> {
    match token {
        "level-1" => Some(IsisLevel::Level1),
        "level-2-only" | "level-2" => Some(IsisLevel::Level2),
        "level-1-2" => Some(IsisLevel::Level1_2),
        _ => None,
    }
}

const fn format_xr_isis_level(level: IsisLevel) -> &'static str {
    match level {
        IsisLevel::Level1 => "level-1",
        IsisLevel::Level2 => "level-2-only",
        IsisLevel::Level1_2 => "level-1-2",
    }
}

fn lower_xr_bgp_peer_group_local_as(rest: &str, pg: &mut BgpPeerGroup) -> bool {
    let toks: Vec<&str> = rest.split_whitespace().collect();
    let Some(Ok(asn)) = toks.first().map(|s| s.parse::<u32>()) else {
        return false;
    };
    pg.local_as = Some(asn);
    for tok in &toks[1..] {
        if *tok == "no-prepend" {
            pg.local_as_no_prepend = true;
        } else if *tok == "replace-as" {
            pg.local_as_replace_as = true;
        }
    }
    true
}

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
    let mut all_ok = true;
    for cid in tree.arena[af_id].children.iter() {
        let Some(child) = tree.get(cid) else {
            continue;
        };
        let line = child.text.trim();
        let toks: Vec<&str> = line.split_whitespace().collect();
        match toks.as_slice() {
            ["metric", val] if val.parse::<u32>().is_ok() => {
                if let Ok(m) = val.parse::<u32>() {
                    cfg.metric_l1 = Some(m);
                    cfg.metric_l2 = Some(m);
                    consumed.mark(cid);
                }
            }
            ["metric", val, "level", lvl] if val.parse::<u32>().is_ok() => {
                if let Ok(m) = val.parse::<u32>() {
                    match *lvl {
                        "1" => {
                            cfg.metric_l1 = Some(m);
                            consumed.mark(cid);
                        }
                        "2" => {
                            cfg.metric_l2 = Some(m);
                            consumed.mark(cid);
                        }
                        _ => all_ok = false,
                    }
                }
            }
            ["prefix-sid", rest @ ..] => {
                if lower_xr_isis_prefix_sid(rest, cfg) {
                    consumed.mark(cid);
                } else {
                    all_ok = false;
                }
            }
            ["fast-reroute", "per-prefix"] => {
                cfg.frr_per_prefix = true;
                if child.is_branch() {
                    if lower_xr_isis_interface_frr_branch(tree, cid, cfg, consumed) {
                        consumed.mark(cid);
                    } else {
                        all_ok = false;
                    }
                } else {
                    consumed.mark(cid);
                }
            }
            ["mpls", "ldp", "sync"] => {
                *ldp_igp_sync = true;
                consumed.mark(cid);
            }
            ["fast-reroute", "per-prefix", "ti-lfa"]
            | ["fast-reroute", "per-prefix", "ti-lfa", "enable"] => {
                cfg.frr_per_prefix = true;
                cfg.frr_ti_lfa = true;
                cfg.ti_lfa
                    .get_or_insert_with(hier_config_ir::TiLfaConfig::default)
                    .enabled = true;
                consumed.mark(cid);
            }
            [
                "fast-reroute",
                "per-prefix",
                "tiebreaker",
                kind_tok,
                "index",
                idx_s,
            ] => {
                if let Some(tb) = crate::mpls_codecs::parse_ti_lfa_tiebreaker(kind_tok, idx_s) {
                    crate::mpls_codecs::record_isis_iface_tiebreaker(cfg, tb);
                    consumed.mark(cid);
                } else {
                    all_ok = false;
                }
            }
            _ => all_ok = false,
        }
    }
    if all_ok {
        consumed.mark(af_id);
    }
    all_ok
}

fn lower_xr_isis_prefix_sid(rest: &[&str], cfg: &mut IsisInterfaceConfig) -> bool {
    if let Some(sid) = crate::mpls_codecs::parse_sr_prefix_sid_tokens(rest) {
        cfg.prefix_sids.push(sid);
        true
    } else {
        false
    }
}

fn lower_xr_isis_interface_frr_branch(
    tree: &Tree,
    cid: NodeId,
    cfg: &mut IsisInterfaceConfig,
    consumed: &mut ConsumedNodes,
) -> bool {
    let mut frr_ok = true;
    for scid in tree.arena[cid].children.iter() {
        let Some(sn) = tree.get(scid) else {
            continue;
        };
        let stoks: Vec<&str> = sn.text.split_whitespace().collect();
        match stoks.as_slice() {
            ["ti-lfa"] | ["ti-lfa", "enable"] => {
                cfg.frr_ti_lfa = true;
                consumed.mark(scid);
            }
            ["tiebreaker", kind_tok, "index", idx_s] => {
                if let Some(tb) = crate::mpls_codecs::parse_ti_lfa_tiebreaker(kind_tok, idx_s) {
                    crate::mpls_codecs::record_isis_iface_tiebreaker(cfg, tb);
                    consumed.mark(scid);
                } else {
                    frr_ok = false;
                }
            }
            _ => frr_ok = false,
        }
    }
    frr_ok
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
    model
        .defined_structures_mut()
        .insert(StructureId::new(StructureKind::Interface, &iface_name));
    let iface = model
        .interfaces
        .entry(iface_name.clone())
        .or_insert_with(|| NeutralInterface::new(iface_name.clone()));
    let tag_opt = if proc.tag.is_empty() {
        None
    } else {
        Some(proc.tag.clone())
    };
    let cfg = iface
        .protocols_mut()
        .isis
        .get_or_insert_with(|| IsisInterfaceConfig::new(tag_opt));

    let mut all_ok = true;
    let mut iface_ldp_sync = false;
    for cid in tree.arena[iface_node_id].children.iter() {
        let Some(child) = tree.get(cid) else {
            continue;
        };
        let line = child.text.trim();
        if line == "passive" {
            cfg.passive = true;
            proc.passive_interfaces.insert(iface_name.clone());
            consumed.mark(cid);
        } else if line == "point-to-point" {
            cfg.network_type = Some(IsisNetworkType::PointToPoint);
            consumed.mark(cid);
        } else if line == "hello-padding disable" {
            cfg.hello_padding_disable = true;
            consumed.mark(cid);
        } else if line == "bfd fast-detect ipv4" || line == "bfd fast-detect" {
            cfg.bfd = Some(InterfaceBfdConfig {
                enabled: true,
                timers: None,
                profile: None,
            });
            consumed.mark(cid);
        } else if let Some(lvl_s) = line.strip_prefix("circuit-type ")
            && let Some(lvl) = parse_xr_isis_level(lvl_s.trim())
        {
            cfg.level = Some(lvl);
            consumed.mark(cid);
        } else if line == "address-family ipv4 unicast" || line == "address-family ipv6 unicast" {
            let mut ldp_sync = false;
            if !lower_xr_isis_interface_af(tree, cid, cfg, &mut ldp_sync, consumed) {
                all_ok = false;
            }
            if ldp_sync {
                iface_ldp_sync = true;
            }
        } else {
            all_ok = false;
        }
    }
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
    let mut all_ok = true;
    for cid in tree.arena[map_id].children.iter() {
        let Some(child) = tree.get(cid) else {
            continue;
        };
        let toks: Vec<&str> = child.text.split_whitespace().collect();
        if let ["name", name, "bit-position", bit_s] = toks.as_slice()
            && let Ok(bit) = bit_s.parse::<u8>()
        {
            proc.affinity_map.insert((*name).to_string(), bit);
            consumed.mark(cid);
        } else {
            all_ok = false;
        }
    }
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
    let mut all_ok = true;
    for cid in tree.arena[fa_id].children.iter() {
        let Some(child) = tree.get(cid) else {
            continue;
        };
        let toks: Vec<&str> = child.text.split_whitespace().collect();
        match toks.as_slice() {
            ["metric-type", mt] => {
                fa.metric_type = Some((*mt).to_string());
                consumed.mark(cid);
            }
            ["priority", prio_s] => {
                if let Ok(p) = prio_s.parse::<u8>() {
                    fa.priority = Some(p);
                    consumed.mark(cid);
                } else {
                    all_ok = false;
                }
            }
            ["advertise-definition"] => {
                fa.advertise_definition = true;
                consumed.mark(cid);
            }
            ["affinity", "exclude-any", names @ ..] if !names.is_empty() => {
                for &n in names {
                    let s = n.to_string();
                    if !fa.affinity_exclude_any.contains(&s) {
                        fa.affinity_exclude_any.push(s);
                    }
                }
                consumed.mark(cid);
            }
            ["affinity", "include-any", names @ ..] if !names.is_empty() => {
                for &n in names {
                    let s = n.to_string();
                    if !fa.affinity_include_any.contains(&s) {
                        fa.affinity_include_any.push(s);
                    }
                }
                consumed.mark(cid);
            }
            ["affinity", "include-all", names @ ..] if !names.is_empty() => {
                for &n in names {
                    let s = n.to_string();
                    if !fa.affinity_include_all.contains(&s) {
                        fa.affinity_include_all.push(s);
                    }
                }
                consumed.mark(cid);
            }
            _ => all_ok = false,
        }
    }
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
        && let Some(lvl) = parse_xr_isis_level(lvl_s.trim())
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
    let iface_id = tree.add_child(proc_id, &format!("interface {iface_name}"), false, false)?;
    if cfg.passive {
        tree.add_child(iface_id, "passive", false, false)?;
    }
    if let Some(lvl) = cfg.level {
        tree.add_child(
            iface_id,
            &format!("circuit-type {}", format_xr_isis_level(lvl)),
            false,
            false,
        )?;
    }
    if cfg.network_type == Some(IsisNetworkType::PointToPoint) {
        tree.add_child(iface_id, "point-to-point", false, false)?;
    }
    if cfg.hello_padding_disable {
        tree.add_child(iface_id, "hello-padding disable", false, false)?;
    }
    if cfg.bfd.as_ref().is_some_and(|b| b.enabled) {
        tree.add_child(iface_id, "bfd fast-detect ipv4", false, false)?;
    }
    let has_af = cfg.metric_l1.is_some()
        || cfg.metric_l2.is_some()
        || !cfg.prefix_sids.is_empty()
        || cfg.frr_per_prefix
        || cfg.frr_ti_lfa
        || cfg.frr_tiebreaker_node_protecting.is_some();
    if has_af {
        emit_xr_isis_interface_af(tree, iface_id, cfg)?;
    }
    Ok(())
}

fn emit_xr_isis_interface_af(
    tree: &mut Tree,
    iface_id: NodeId,
    cfg: &IsisInterfaceConfig,
) -> Result<(), RenderError> {
    let af_id = tree.add_child(iface_id, "address-family ipv4 unicast", false, false)?;
    for sid in &cfg.prefix_sids {
        let line = crate::mpls_codecs::format_xr_prefix_sid(sid);
        tree.add_child(af_id, &line, false, false)?;
    }
    if cfg.frr_per_prefix || cfg.frr_ti_lfa || cfg.frr_tiebreaker_node_protecting.is_some() {
        tree.add_child(af_id, "fast-reroute per-prefix", false, false)?;
    }
    if cfg.frr_ti_lfa {
        tree.add_child(af_id, "fast-reroute per-prefix ti-lfa", false, false)?;
    }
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
            tree.add_child(
                af_id,
                &format!("fast-reroute per-prefix tiebreaker {k} index {}", tb.index),
                false,
                false,
            )?;
        }
    } else if let Some(tb) = cfg.frr_tiebreaker_node_protecting {
        tree.add_child(
            af_id,
            &format!("fast-reroute per-prefix tiebreaker node-protecting index {tb}"),
            false,
            false,
        )?;
    }
    match (cfg.metric_l1, cfg.metric_l2) {
        (Some(m1), Some(m2)) if m1 == m2 => {
            tree.add_child(af_id, &format!("metric {m1}"), false, false)?;
        }
        (m1, m2) => {
            if let Some(m) = m1 {
                tree.add_child(af_id, &format!("metric {m} level 1"), false, false)?;
            }
            if let Some(m) = m2 {
                tree.add_child(af_id, &format!("metric {m} level 2"), false, false)?;
            }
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
        let header = if proc.tag.is_empty() {
            "router isis".to_string()
        } else {
            format!("router isis {}", proc.tag)
        };
        let proc_id = tree.add_child(tree.root, &header, false, false)?;
        if proc.level != IsisLevel::Level1_2 {
            tree.add_child(
                proc_id,
                &format!("is-type {}", format_xr_isis_level(proc.level)),
                false,
                false,
            )?;
        }
        if let Some(net) = &proc.net_address {
            tree.add_child(proc_id, &format!("net {}", net.raw), false, false)?;
        }
        if proc.distribute_link_state {
            tree.add_child(proc_id, "distribute link-state", false, false)?;
        }
        if let Some(nsf) = &proc.nsf_mode {
            tree.add_child(proc_id, &format!("nsf {nsf}"), false, false)?;
        }
        if proc.log_adjacency_changes {
            tree.add_child(proc_id, "log adjacency changes", false, false)?;
        }
        if !proc.affinity_map.is_empty() {
            let am_id = tree.add_child(proc_id, "affinity-map", false, false)?;
            for (name, bit) in &proc.affinity_map {
                tree.add_child(
                    am_id,
                    &format!("name {name} bit-position {bit}"),
                    false,
                    false,
                )?;
            }
        }
        for fa in proc.flex_algos.values() {
            emit_xr_isis_flex_algo(tree, proc_id, fa)?;
        }
        emit_xr_isis_af(tree, proc_id, proc)?;
        for (iface_name, iface) in interfaces {
            if let Some(cfg) = iface.isis()
                && proc.matches_interface_tag(cfg.process_tag.as_deref())
            {
                emit_xr_isis_interface(tree, proc_id, iface_name, cfg)?;
            }
        }
    }
    Ok(())
}

fn lower_xr_urpf_line(text: &str, iface: &mut NeutralInterface) -> bool {
    let toks: Vec<&str> = text.split_whitespace().collect();
    match toks.as_slice() {
        ["no", "ipv4" | "ipv6", "verify", "unicast", ..] => {
            iface.l3_mut().urpf_mode = Some(UrpfMode::Disabled);
            iface.l3_mut().urpf_allow_default = false;
            true
        }
        [
            "ipv4" | "ipv6",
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

fn emit_xr_urpf_line(
    tree: &mut Tree,
    node: NodeId,
    iface: &NeutralInterface,
) -> Result<(), RenderError> {
    let Some(mode) = iface.urpf_mode() else {
        return Ok(());
    };
    let af = if iface.ipv4_addresses().is_empty() && !iface.ipv6_addresses().is_empty() {
        "ipv6"
    } else {
        "ipv4"
    };
    let allow_def = if iface.urpf_allow_default() {
        " allow-default"
    } else {
        ""
    };
    match mode {
        UrpfMode::Strict => {
            tree.add_child(
                node,
                &format!("{af} verify unicast source reachable-via rx{allow_def}"),
                false,
                false,
            )?;
        }
        UrpfMode::Loose => {
            tree.add_child(
                node,
                &format!("{af} verify unicast source reachable-via any{allow_def}"),
                false,
                false,
            )?;
        }
        UrpfMode::Disabled => {}
    }
    Ok(())
}

fn emit_xr_isis_flex_algo(
    tree: &mut Tree,
    proc_id: NodeId,
    fa: &IsisFlexAlgo,
) -> Result<(), RenderError> {
    let fa_id = tree.add_child(proc_id, &format!("flex-algo {}", fa.id), false, false)?;
    if let Some(mt) = &fa.metric_type {
        tree.add_child(fa_id, &format!("metric-type {mt}"), false, false)?;
    }
    if let Some(prio) = fa.priority {
        tree.add_child(fa_id, &format!("priority {prio}"), false, false)?;
    }
    if fa.advertise_definition {
        tree.add_child(fa_id, "advertise-definition", false, false)?;
    }
    if !fa.affinity_exclude_any.is_empty() {
        let joined = fa.affinity_exclude_any.join(" ");
        tree.add_child(
            fa_id,
            &format!("affinity exclude-any {joined}"),
            false,
            false,
        )?;
    }
    if !fa.affinity_include_any.is_empty() {
        let joined = fa.affinity_include_any.join(" ");
        tree.add_child(
            fa_id,
            &format!("affinity include-any {joined}"),
            false,
            false,
        )?;
    }
    if !fa.affinity_include_all.is_empty() {
        let joined = fa.affinity_include_all.join(" ");
        tree.add_child(
            fa_id,
            &format!("affinity include-all {joined}"),
            false,
            false,
        )?;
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
    let af_id = tree.add_child(proc_id, "address-family ipv4 unicast", false, false)?;
    if let Some(srgb) = proc.srgb {
        tree.add_child(
            af_id,
            &format!("segment-routing global-block {} {}", srgb.start, srgb.end),
            false,
            false,
        )?;
    }
    if let Some(ms) = proc.explicit_metric_style {
        let ms_s = match ms {
            IsisMetricStyle::Wide => "wide",
            IsisMetricStyle::Narrow => "narrow",
            IsisMetricStyle::Transition => "transition",
        };
        tree.add_child(af_id, &format!("metric-style {ms_s}"), false, false)?;
    }
    if proc.microloop_avoidance_sr {
        tree.add_child(af_id, "microloop avoidance segment-routing", false, false)?;
    }
    if proc.sr_mpls_enabled {
        tree.add_child(af_id, "segment-routing mpls", false, false)?;
    }
    if proc.sr_mpls_prefer {
        tree.add_child(af_id, "segment-routing mpls sr-prefer", false, false)?;
    }
    if proc.redistribute_connected {
        tree.add_child(af_id, "redistribute connected", false, false)?;
    }
    if proc.redistribute_static {
        tree.add_child(af_id, "redistribute static", false, false)?;
    }
    Ok(())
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
            model.structure_references_mut().push(StructureRef {
                target: StructureId::new(StructureKind::Vrf, vrf_name),
                context: format!("router ospf {process_id} vrf"),
                line_text: Some(line.to_string()),
            });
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
    model: &mut NeutralConfig,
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
                model.structure_references_mut().push(StructureRef {
                    target: StructureId::new(StructureKind::RoutePolicy, rp),
                    context: format!("router ospf {} redistribute {src_tok}", proc.process_id),
                    line_text: Some(full_line.to_string()),
                });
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
                .defined_structures_mut()
                .insert(StructureId::new(StructureKind::Interface, &iface_name));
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
        let ospf_id = tree.add_child(tree.root, &format!("router ospf {pid}"), false, false)?;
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
    tree.add_child(parent_id, &line, false, false)?;
    Ok(())
}

fn emit_xr_ospf_body(
    tree: &mut Tree,
    parent_id: NodeId,
    proc: &OspfProcess,
    model: &NeutralConfig,
) -> Result<(), RenderError> {
    let adv = proc.advanced.as_deref();
    if let Some(rid) = proc.router_id {
        tree.add_child(parent_id, &format!("router-id {rid}"), false, false)?;
    }
    if proc.passive_interface_default {
        tree.add_child(parent_id, "passive enable", false, false)?;
    }
    if let Some(def) = adv.and_then(|a| a.default_information_originate.as_ref()) {
        emit_xr_ospf_default_originate(tree, parent_id, def)?;
    }
    if proc.redistribute_connected {
        let line = adv
            .and_then(|a| {
                a.redistribute_policies
                    .get(&OspfRedistributeSource::Connected)
            })
            .and_then(|p| p.route_map.as_ref())
            .map_or_else(
                || "redistribute connected".to_string(),
                |rp| format!("redistribute connected route-policy {rp}"),
            );
        tree.add_child(parent_id, &line, false, false)?;
    }
    if proc.redistribute_static {
        let line = adv
            .and_then(|a| a.redistribute_policies.get(&OspfRedistributeSource::Static))
            .and_then(|p| p.route_map.as_ref())
            .map_or_else(
                || "redistribute static".to_string(),
                |rp| format!("redistribute static route-policy {rp}"),
            );
        tree.add_child(parent_id, &line, false, false)?;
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
        tree.add_child(parent_id, &line, false, false)?;
    }
    let mut area_ids: BTreeSet<u32> = proc.areas.keys().copied().collect();
    for &aid in proc.interface_areas.values() {
        area_ids.insert(aid);
    }
    for area_id in area_ids {
        let area_s = format_ospf_area_dotted(area_id);
        let area_node = tree.add_child(parent_id, &format!("area {area_s}"), false, false)?;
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
                    tree.add_child(area_node, "stub", false, false)?;
                }
                OspfAreaType::TotallyStubby => {
                    tree.add_child(area_node, "stub no-summary", false, false)?;
                }
                OspfAreaType::Nssa => {
                    tree.add_child(area_node, "nssa", false, false)?;
                }
                OspfAreaType::TotallyNssa => {
                    tree.add_child(area_node, "nssa no-summary", false, false)?;
                }
            }
        }
        for (ifname, &if_area) in &proc.interface_areas {
            if if_area == area_id {
                emit_xr_ospf_interface_stanza(tree, area_node, ifname, proc, adv)?;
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
    let if_node = tree.add_child(area_node, &format!("interface {ifname}"), false, false)?;
    if let Some(&cost) = proc.interface_costs.get(ifname) {
        tree.add_child(if_node, &format!("cost {cost}"), false, false)?;
    }
    if let Some(&(fb_cost, thresh_opt)) = adv.and_then(|a| a.ospf_cost_fallback.get(ifname)) {
        let line = match thresh_opt {
            Some(bw) => format!("cost-fallback {fb_cost} threshold-bandwidth {bw}"),
            None => format!("cost-fallback {fb_cost}"),
        };
        tree.add_child(if_node, &line, false, false)?;
    }
    if proc.passive_interfaces.contains(ifname) {
        tree.add_child(if_node, "passive enable", false, false)?;
    } else if proc.active_interfaces.contains(ifname) {
        tree.add_child(if_node, "passive disable", false, false)?;
    }
    if let Some(&nt) = adv.and_then(|a| a.ospf_network_type.get(ifname)) {
        match nt {
            OspfNetworkType::PointToPoint => {
                tree.add_child(if_node, "network point-to-point", false, false)?;
            }
            OspfNetworkType::Broadcast => {
                tree.add_child(if_node, "network broadcast", false, false)?;
            }
            OspfNetworkType::Loopback => {}
        }
    }
    if adv.is_some_and(|a| a.ospf_mtu_ignore.contains(ifname)) {
        tree.add_child(if_node, "mtu-ignore enable", false, false)?;
    }
    if adv.is_some_and(|a| a.bfd_interfaces.get(ifname).is_some_and(|b| b.enabled)) {
        tree.add_child(if_node, "bfd fast-detect", false, false)?;
    }
    Ok(())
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
    let mut pending_refs = Vec::new();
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
        if let Some((clause, opt_ref)) = parse_xr_qos_match_clause(line, class_name) {
            clauses.push(clause);
            if let Some(r) = opt_ref {
                pending_refs.push(r);
            }
            child_ids.push(cid);
        } else {
            all_modeled = false;
            if let Some(opt_ref) = extract_xr_class_map_acl_ref_fallback(line, class_name) {
                pending_refs.push(opt_ref);
            }
        }
    }

    model.structure_references_mut().extend(pending_refs);
    if !all_modeled {
        return;
    }

    let sid = StructureId::new(StructureKind::QosClassMap, class_name);
    model.defined_structures_mut().insert(sid.clone());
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
    let acl_toks: Vec<&str> = acl_rest.split_whitespace().collect();
    match acl_toks.as_slice() {
        ["ipv4", acl_name] | [acl_name] => Some(StructureRef {
            target: StructureId::new(StructureKind::Ipv4Acl, *acl_name),
            context: format!("class-map {class_name}"),
            line_text: Some(line.to_string()),
        }),
        ["ipv6", acl_name] => Some(StructureRef {
            target: StructureId::new(StructureKind::Ipv6Acl, *acl_name),
            context: format!("class-map {class_name}"),
            line_text: Some(line.to_string()),
        }),
        _ => None,
    }
}

fn emit_xr_qos_class_maps(
    tree: &mut Tree,
    class_maps: &BTreeMap<String, QosClassMap>,
) -> Result<(), RenderError> {
    for cm in class_maps.values() {
        let mode = match cm.match_mode {
            QosClassMatchMode::MatchAll => "match-all",
            QosClassMatchMode::MatchAny => "match-any",
        };
        let header = match &cm.class_type {
            Some(ct) => format!("class-map type {ct} {mode} {}", cm.name),
            None => format!("class-map {mode} {}", cm.name),
        };
        let parent = tree.add_child(tree.root, &header, false, false)?;
        for clause in &cm.clauses {
            let prefix = if clause.negated { "match not" } else { "match" };
            let line = match &clause.criterion {
                QosMatchCriterion::Dscp(vals) => {
                    let s = vals
                        .iter()
                        .map(|&v| format_dscp_value(v))
                        .collect::<Vec<_>>()
                        .join(" ");
                    format!("{prefix} dscp {s}")
                }
                QosMatchCriterion::Cos(vals) => {
                    let s = vals.iter().map(u8::to_string).collect::<Vec<_>>().join(" ");
                    format!("{prefix} cos {s}")
                }
                QosMatchCriterion::Precedence(vals) => {
                    let s = vals.iter().map(u8::to_string).collect::<Vec<_>>().join(" ");
                    format!("{prefix} precedence {s}")
                }
                QosMatchCriterion::Ipv4AccessGroup(acl) => {
                    format!("{prefix} access-group ipv4 {acl}")
                }
                QosMatchCriterion::Ipv6AccessGroup(acl) => {
                    format!("{prefix} access-group ipv6 {acl}")
                }
                QosMatchCriterion::Protocol(proto) => format!("{prefix} protocol {proto}"),
                QosMatchCriterion::QosGroup(vals) => {
                    let s = vals
                        .iter()
                        .map(u16::to_string)
                        .collect::<Vec<_>>()
                        .join(" ");
                    format!("{prefix} qos-group {s}")
                }
            };
            tree.add_child(parent, &line, false, false)?;
        }
        tree.add_child(parent, "end-class-map", false, false)?;
    }
    Ok(())
}
