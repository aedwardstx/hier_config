//! Bidirectional vendor-neutral codec for Fortinet `FortiOS` (`Platform::FortinetFortios`).
//!
//! Covers `config system global` (`set hostname`), `config system interface`
//! (`edit "<name>"` with IPv4, description, admin status, MTU, VDOM/VRF), and
//! `config router static` / `config router static6`.

use hier_config_core::{NodeId, Platform, Tree};
use hier_config_ir::codec::{LowerError, PlatformCodec, RenderError};
use hier_config_ir::evpn::TunnelConfig;
use hier_config_ir::firewall::{ApplicationGroup, SecurityZone};
use hier_config_ir::load_balancer::{LoadBalancerPool, PoolMember, VirtualServer};
use hier_config_ir::policy_fwd::{
    NatDirection, NatKind, NatPool, NatRule, NetworkObjectGroup, PbrEntry, PbrPolicy,
    ServiceObjectEntry, ServiceObjectGroup,
};
use hier_config_ir::primitives::{IpPrefix, IpProtocol, Ipv4Prefix, Ipv6Prefix, PortRange};
use hier_config_ir::residual::ConsumedNodes;
use hier_config_ir::routing::{
    BgpAggregate, BgpNeighbor, BgpOrigin, BgpPeerGroup, BgpProcess, OspfArea, OspfNetwork,
    OspfProcess, format_ospf_area_dotted, parse_ospf_area,
};
use hier_config_ir::schema::{
    AclAction, DEFAULT_VRF, NeutralConfig, NeutralInterface, NeutralVrf, PrefixList,
    PrefixListEntry, RoutePolicy, RoutePolicyAction, RoutePolicyStatement, StaticRoute,
    StaticRouteNextHop, StructureId, StructureKind, StructureRef,
};
use hier_config_ir::secret::SecretValue;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};

/// Bidirectional [`PlatformCodec`] implementation for Fortinet `FortiOS`.
#[derive(Debug, Clone, Copy, Default)]
pub struct FortinetFortiosCodec;

/// Shared static [`FortinetFortiosCodec`] instance registered for [`Platform::FortinetFortios`].
pub static FORTINET_FORTIOS_CODEC: FortinetFortiosCodec = FortinetFortiosCodec;

fn promote_single_root_vdom(model: &mut NeutralConfig, has_vdom_stanza: bool) {
    if has_vdom_stanza
        || model.interfaces.is_empty()
        || !model.interfaces.values().all(|i| i.vrf() == Some("root"))
    {
        return;
    }
    for bgp in &mut model.routing.bgp_processes {
        if bgp.vrf == DEFAULT_VRF {
            bgp.vrf = "root".to_string();
        }
    }
    for ospf in &mut model.routing.ospf_processes {
        if ospf.vrf == DEFAULT_VRF {
            ospf.vrf = "root".to_string();
        }
    }
    for route in &mut model.routing.static_routes {
        if route.vrf == DEFAULT_VRF {
            route.vrf = "root".to_string();
        }
    }
}

impl PlatformCodec for FortinetFortiosCodec {
    fn platform(&self) -> Platform {
        Platform::FortinetFortios
    }

    crate::impl_management_and_vendor_ext_hooks!();

    fn redact_secret_line(&self, line: &str) -> String {
        let base = hier_config_ir::redact_secret_line(line);
        if let Some((prefix, _)) = base.split_once(" ENC ") {
            return format!("{prefix} ENC <REDACTED>");
        }
        base
    }

    fn canonicalize_tree(&self, tree: &Tree) -> Result<Tree, LowerError> {
        let mut out = Tree::new(tree.driver.clone());
        let root_children: Vec<NodeId> = tree.arena[tree.root].children.iter().collect();

        for child_id in root_children {
            let Some(node) = tree.get(child_id) else {
                continue;
            };
            let text = node.text.trim();
            if text.is_empty() || text == "end" || text == "next" || text.starts_with('#') {
                continue;
            }

            let new_parent = out.add_child(out.root, text, false, false)?;
            canonicalize_fortios_section(tree, child_id, text, &mut out, new_parent)?;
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

        let has_vdom_stanza = root_children.iter().any(|&cid| {
            canonical_tree
                .get(cid)
                .is_some_and(|n| n.text.trim() == "config vdom")
        });
        let mut current_flat_vdom: Option<String> = None;
        for child_id in root_children {
            let Some(node) = canonical_tree.get(child_id) else {
                continue;
            };
            let text = node.text.trim();
            if text == "config global" {
                current_flat_vdom = None;
                for sub_id in canonical_tree.arena[child_id].children.iter() {
                    lower_fortios_section(canonical_tree, sub_id, None, &mut model, consumed);
                }
                continue;
            }
            if text == "config vdom" {
                let mut has_nested_edits = false;
                for edit_id in canonical_tree.arena[child_id].children.iter() {
                    let Some(edit_node) = canonical_tree.get(edit_id) else {
                        continue;
                    };
                    if let Some(rest) = edit_node.text.trim().strip_prefix("edit ") {
                        has_nested_edits = true;
                        let vdom_name = strip_quotes(rest).to_string();
                        if vdom_name.is_empty() {
                            continue;
                        }
                        ensure_vdom_vrf(&mut model, &vdom_name);
                        for sub_id in canonical_tree.arena[edit_id].children.iter() {
                            lower_fortios_section(
                                canonical_tree,
                                sub_id,
                                Some(&vdom_name),
                                &mut model,
                                consumed,
                            );
                        }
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
                    ensure_vdom_vrf(&mut model, &vdom_name);
                    current_flat_vdom = Some(vdom_name);
                }
                continue;
            }
            lower_fortios_section(
                canonical_tree,
                child_id,
                current_flat_vdom.as_deref(),
                &mut model,
                consumed,
            );
        }

        promote_single_root_vdom(&mut model, has_vdom_stanza);

        crate::firewall_codecs::lower_fortios_firewall(canonical_tree, &mut model, consumed);
        bind_fortios_policy_application_lists(canonical_tree, &mut model, consumed);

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
        let mut tree = Tree::for_platform(Platform::FortinetFortios);

        if let Some(hostname) = &model.system.hostname {
            let global = tree.add_child(tree.root, "config system global", false, false)?;
            tree.add_child(
                global,
                &format!("set hostname \"{hostname}\""),
                false,
                false,
            )?;
        }

        emit_interfaces(&mut tree, &model.interfaces)?;
        emit_vpn_ipsec_phase1(&mut tree, &model.interfaces)?;
        if let Some(sec) = model.security.as_deref() {
            emit_firewall_object_groups(&mut tree, &sec.network_object_groups)?;
            emit_firewall_service_custom(&mut tree, &sec.service_object_groups)?;
            emit_firewall_service_groups(&mut tree, &sec.application_groups)?;
        }
        emit_firewall_nat(&mut tree, model)?;
        emit_router_prefix_lists(&mut tree, &model.policy.prefix_lists)?;
        emit_router_route_maps(&mut tree, &model.policy.route_policies)?;
        emit_router_bgp(&mut tree, &model.routing.bgp_processes)?;
        emit_router_ospf(&mut tree, &model.routing.ospf_processes)?;
        emit_static_routes(&mut tree, &model.routing.static_routes)?;
        crate::firewall_codecs::emit_fortios_firewall(&mut tree, model)?;
        crate::emit_platform_management_and_ext(self.platform(), model, vendor_ext, &mut tree)?;

        Ok(tree)
    }
}

// ---------------------------------------------------------------------------
// Canonicalization helpers
// ---------------------------------------------------------------------------

fn scope_vdom_name(vdom: Option<&str>, name: &str) -> String {
    match vdom {
        Some(v) if !v.is_empty() => format!("{v}::{name}"),
        _ => name.to_string(),
    }
}

fn ensure_vdom_vrf(model: &mut NeutralConfig, vdom: &str) {
    if vdom.is_empty() {
        return;
    }
    model
        .vrfs
        .entry(vdom.to_string())
        .or_insert_with(|| NeutralVrf {
            name: vdom.to_string(),
            ..NeutralVrf::default()
        });
    model
        .defined_structures_mut()
        .insert(StructureId::new(StructureKind::Vrf, vdom));
}

fn canonicalize_fortios_section(
    tree: &Tree,
    child_id: NodeId,
    text: &str,
    out: &mut Tree,
    new_parent: NodeId,
) -> Result<(), LowerError> {
    match text {
        "config global" => {
            for sub_id in tree.arena[child_id].children.iter() {
                let Some(sub) = tree.get(sub_id) else {
                    continue;
                };
                let sub_text = sub.text.trim();
                if sub_text.is_empty() || sub_text == "end" || sub_text == "next" {
                    continue;
                }
                let sub_parent = out.add_child(new_parent, sub_text, false, false)?;
                canonicalize_fortios_section(tree, sub_id, sub_text, out, sub_parent)?;
            }
        }
        "config vdom" => {
            for edit_id in tree.arena[child_id].children.iter() {
                let Some(edit_node) = tree.get(edit_id) else {
                    continue;
                };
                let edit_text = edit_node.text.trim();
                if edit_text.is_empty() || edit_text == "end" || edit_text == "next" {
                    continue;
                }
                if let Some(rest) = edit_text.strip_prefix("edit ") {
                    let vdom_name = strip_quotes(rest);
                    let edit_out =
                        out.add_child(new_parent, &format!("edit \"{vdom_name}\""), false, false)?;
                    for sub_id in tree.arena[edit_id].children.iter() {
                        let Some(sub) = tree.get(sub_id) else {
                            continue;
                        };
                        let sub_text = sub.text.trim();
                        if sub_text.is_empty() || sub_text == "end" || sub_text == "next" {
                            continue;
                        }
                        let sub_parent = out.add_child(edit_out, sub_text, false, false)?;
                        canonicalize_fortios_section(tree, sub_id, sub_text, out, sub_parent)?;
                    }
                } else {
                    let sub_out = out.add_child(new_parent, edit_text, false, false)?;
                    if edit_node.is_branch() {
                        copy_children_strip_delimiters(tree, edit_id, out, sub_out)?;
                    }
                }
            }
        }
        "config system global" => {
            canonicalize_system_global(tree, child_id, out, new_parent)?;
        }
        "config system interface" => {
            canonicalize_system_interface(tree, child_id, out, new_parent)?;
        }
        "config router static" => {
            canonicalize_router_static(tree, child_id, out, new_parent, false)?;
        }
        "config router static6" => {
            canonicalize_router_static(tree, child_id, out, new_parent, true)?;
        }
        "config firewall address" => {
            canonicalize_firewall_address(tree, child_id, out, new_parent)?;
        }
        "config firewall addrgrp" | "config firewall service group" => {
            canonicalize_firewall_addrgrp(tree, child_id, out, new_parent)?;
        }
        "config firewall vip" => {
            canonicalize_firewall_vip(tree, child_id, out, new_parent)?;
        }
        "config firewall ippool" => {
            canonicalize_firewall_ippool(tree, child_id, out, new_parent)?;
        }
        "config router bgp" => {
            canonicalize_router_bgp(tree, child_id, out, new_parent)?;
        }
        "config router ospf" => {
            canonicalize_router_ospf(tree, child_id, out, new_parent)?;
        }
        "config system zone" => {
            crate::firewall_codecs::canonicalize_fortios_system_zone(
                tree, child_id, out, new_parent,
            )?;
        }
        "config firewall policy" => {
            crate::firewall_codecs::canonicalize_fortios_firewall_policy(
                tree, child_id, out, new_parent,
            )?;
        }
        _ => {
            copy_children_strip_delimiters(tree, child_id, out, new_parent)?;
        }
    }
    Ok(())
}

fn lower_fortios_section(
    canonical_tree: &Tree,
    child_id: NodeId,
    vdom: Option<&str>,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let Some(node) = canonical_tree.get(child_id) else {
        return;
    };
    match node.text.trim() {
        "config system global" => {
            lower_system_global(canonical_tree, child_id, model, consumed);
        }
        "config system interface" => {
            lower_system_interface(canonical_tree, child_id, vdom, model, consumed);
        }
        "config system sdwan" | "config system virtual-wan-link" => {
            lower_system_sdwan(canonical_tree, child_id, vdom, model, consumed);
        }
        "config router static" => {
            lower_router_static(canonical_tree, child_id, false, vdom, model, consumed);
        }
        "config router static6" => {
            lower_router_static(canonical_tree, child_id, true, vdom, model, consumed);
        }
        "config router prefix-list" => {
            lower_router_prefix_list(canonical_tree, child_id, false, vdom, model, consumed);
        }
        "config router prefix-list6" => {
            lower_router_prefix_list(canonical_tree, child_id, true, vdom, model, consumed);
        }
        "config router route-map" => {
            lower_router_route_map(canonical_tree, child_id, vdom, model, consumed);
        }
        "config router policy" => {
            lower_router_policy(canonical_tree, child_id, vdom, model, consumed);
        }
        "config firewall address" => {
            lower_firewall_address(canonical_tree, child_id, vdom, model, consumed);
        }
        "config firewall wildcard-fqdn custom" => {
            lower_firewall_wildcard_fqdn(canonical_tree, child_id, vdom, model, consumed);
        }
        "config firewall addrgrp" => {
            lower_firewall_addrgrp(canonical_tree, child_id, vdom, model, consumed);
        }
        "config firewall service custom" => {
            lower_firewall_service_custom(canonical_tree, child_id, vdom, model, consumed);
        }
        "config firewall service group" => {
            lower_firewall_service_group(canonical_tree, child_id, model, consumed);
        }
        "config application list" => {
            lower_application_list(canonical_tree, child_id, model, consumed);
        }
        "config firewall vip" => {
            lower_firewall_vip(canonical_tree, child_id, vdom, model, consumed);
        }
        "config firewall ippool" => {
            lower_firewall_ippool(canonical_tree, child_id, vdom, model, consumed);
        }
        "config firewall central-snat-map" => {
            lower_firewall_central_snat(canonical_tree, child_id, vdom, model, consumed);
        }
        "config router bgp" => {
            lower_router_bgp(canonical_tree, child_id, vdom, model, consumed);
        }
        "config router ospf" => {
            lower_router_ospf(canonical_tree, child_id, vdom, model, consumed);
        }
        "config vpn ipsec phase1-interface" | "config vpn ipsec phase1" => {
            lower_vpn_ipsec_phase1(canonical_tree, child_id, vdom, model, consumed);
        }
        "config vpn ipsec phase2-interface" | "config vpn ipsec phase2" => {
            lower_vpn_ipsec_phase2(canonical_tree, child_id, vdom, model, consumed);
        }
        _ => {}
    }
}

fn strip_quotes(s: &str) -> &str {
    let trimmed = s.trim();
    trimmed
        .strip_prefix('"')
        .and_then(|inner| inner.strip_suffix('"'))
        .unwrap_or(trimmed)
}

fn copy_children_strip_delimiters(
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
        if text.is_empty() || text == "next" || text == "end" {
            continue;
        }
        let new_id = dest.add_child(dst_parent, text, false, false)?;
        if node.is_branch() {
            copy_children_strip_delimiters(source, child_id, dest, new_id)?;
        }
    }
    Ok(())
}

fn canonicalize_system_global(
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
        if text.is_empty() || text == "next" || text == "end" {
            continue;
        }
        let canonical = if let Some(rest) = text.strip_prefix("set hostname ") {
            format!("set hostname \"{}\"", strip_quotes(rest))
        } else {
            text.to_string()
        };
        let new_id = dest.add_child(dst_parent, &canonical, false, false)?;
        if node.is_branch() {
            copy_children_strip_delimiters(source, child_id, dest, new_id)?;
        }
    }
    Ok(())
}

fn canonicalize_system_interface(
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
        if text.is_empty() || text == "next" || text == "end" {
            continue;
        }
        if let Some(rest) = text.strip_prefix("edit ") {
            let iface_name = strip_quotes(rest);
            let edit_node =
                dest.add_child(dst_parent, &format!("edit \"{iface_name}\""), false, false)?;
            canonicalize_interface_edit_children(source, child_id, dest, edit_node)?;
        } else {
            let new_id = dest.add_child(dst_parent, text, false, false)?;
            if node.is_branch() {
                copy_children_strip_delimiters(source, child_id, dest, new_id)?;
            }
        }
    }
    Ok(())
}

fn canonicalize_interface_edit_children(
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
        if text.is_empty() || text == "next" || text == "end" || text == "set status up" {
            continue;
        }
        let canonical = if let Some(prefix) = parse_fortios_ipv4(text, "set ip ") {
            format!("set ip {} {}", prefix.addr(), prefix.mask())
        } else if let Some(rest) = text.strip_prefix("set description ") {
            format!("set description \"{}\"", strip_quotes(rest))
        } else if let Some(rest) = text.strip_prefix("set vdom ") {
            format!("set vdom \"{}\"", strip_quotes(rest))
        } else if let Some(rest) = text.strip_prefix("set interface ") {
            format!("set interface \"{}\"", strip_quotes(rest))
        } else if let Some(rest) = text.strip_prefix("set member ") {
            let mut members = split_quoted_tokens(rest);
            members.sort();
            let refs: Vec<&str> = members.iter().map(String::as_str).collect();
            format!("set member {}", format_quoted_list(refs))
        } else {
            text.to_string()
        };
        let new_id = dest.add_child(dst_parent, &canonical, false, false)?;
        if node.is_branch() {
            if text == "config ipv6" {
                canonicalize_interface_ipv6_block(source, child_id, dest, new_id)?;
            } else {
                copy_children_strip_delimiters(source, child_id, dest, new_id)?;
            }
        }
    }
    Ok(())
}

fn canonicalize_interface_ipv6_block(
    source: &Tree,
    src_parent: NodeId,
    dest: &mut Tree,
    dst_parent: NodeId,
) -> Result<(), LowerError> {
    for sub_id in source.arena[src_parent].children.iter() {
        let Some(sub) = source.get(sub_id) else {
            continue;
        };
        let sub_text = sub.text.trim();
        if sub_text.is_empty() || sub_text == "next" || sub_text == "end" {
            continue;
        }
        let canonical = if let Some(rest) = sub_text.strip_prefix("set ip6-address ")
            && let Ok(v6) = strip_quotes(rest).parse::<Ipv6Prefix>()
        {
            format!("set ip6-address {v6}")
        } else {
            sub_text.to_string()
        };
        let new_id = dest.add_child(dst_parent, &canonical, false, false)?;
        if sub.is_branch() {
            copy_children_strip_delimiters(source, sub_id, dest, new_id)?;
        }
    }
    Ok(())
}

fn canonicalize_router_static(
    source: &Tree,
    src_parent: NodeId,
    dest: &mut Tree,
    dst_parent: NodeId,
    is_v6: bool,
) -> Result<(), LowerError> {
    let children: Vec<NodeId> = source.arena[src_parent].children.iter().collect();
    let mut next_edit_id: u32 = 1;
    for child_id in children {
        let Some(node) = source.get(child_id) else {
            continue;
        };
        let text = node.text.trim();
        if text.is_empty() || text == "next" || text == "end" {
            continue;
        }
        if text.starts_with("edit ") {
            let edit_node =
                dest.add_child(dst_parent, &format!("edit {next_edit_id}"), false, false)?;
            next_edit_id = next_edit_id.saturating_add(1);
            canonicalize_static_edit_children(source, child_id, dest, edit_node, is_v6)?;
        } else {
            let new_id = dest.add_child(dst_parent, text, false, false)?;
            if node.is_branch() {
                copy_children_strip_delimiters(source, child_id, dest, new_id)?;
            }
        }
    }
    Ok(())
}

fn canonicalize_static_edit_children(
    source: &Tree,
    src_parent: NodeId,
    dest: &mut Tree,
    dst_parent: NodeId,
    is_v6: bool,
) -> Result<(), LowerError> {
    let children: Vec<NodeId> = source.arena[src_parent].children.iter().collect();
    for child_id in children {
        let Some(node) = source.get(child_id) else {
            continue;
        };
        let text = node.text.trim();
        if text.is_empty() || text == "next" || text == "end" {
            continue;
        }
        let canonical = if !is_v6 && let Some(prefix) = parse_fortios_ipv4(text, "set dst ") {
            format!("set dst {} {}", prefix.addr(), prefix.mask())
        } else if is_v6
            && let Some(rest) = text.strip_prefix("set dst ")
            && let Ok(prefix) = rest.trim().parse::<Ipv6Prefix>()
        {
            format!("set dst {prefix}")
        } else if let Some(rest) = text.strip_prefix("set device ") {
            format!("set device \"{}\"", strip_quotes(rest))
        } else {
            text.to_string()
        };
        let new_id = dest.add_child(dst_parent, &canonical, false, false)?;
        if node.is_branch() {
            copy_children_strip_delimiters(source, child_id, dest, new_id)?;
        }
    }
    Ok(())
}

fn canonicalize_firewall_address(
    source: &Tree,
    src_parent: NodeId,
    dest: &mut Tree,
    dst_parent: NodeId,
) -> Result<(), LowerError> {
    for child_id in source.arena[src_parent].children.iter() {
        let Some(node) = source.get(child_id) else {
            continue;
        };
        let text = node.text.trim();
        if text.is_empty() || text == "next" || text == "end" {
            continue;
        }
        if let Some(rest) = text.strip_prefix("edit ") {
            let addr_name = strip_quotes(rest);
            let edit_node =
                dest.add_child(dst_parent, &format!("edit \"{addr_name}\""), false, false)?;
            for sub_id in source.arena[child_id].children.iter() {
                let Some(sub) = source.get(sub_id) else {
                    continue;
                };
                let sub_text = sub.text.trim();
                if sub_text.is_empty() || sub_text == "next" || sub_text == "end" {
                    continue;
                }
                let canonical = if let Some(pfx) = parse_fortios_ipv4(sub_text, "set subnet ") {
                    format!("set subnet {} {}", pfx.addr(), pfx.mask())
                } else if let Some(fqdn_rest) = sub_text.strip_prefix("set fqdn ") {
                    format!("set fqdn \"{}\"", strip_quotes(fqdn_rest))
                } else {
                    sub_text.to_string()
                };
                dest.add_child(edit_node, &canonical, false, false)?;
            }
        } else {
            let new_id = dest.add_child(dst_parent, text, false, false)?;
            if node.is_branch() {
                copy_children_strip_delimiters(source, child_id, dest, new_id)?;
            }
        }
    }
    Ok(())
}

fn canonicalize_firewall_addrgrp(
    source: &Tree,
    src_parent: NodeId,
    dest: &mut Tree,
    dst_parent: NodeId,
) -> Result<(), LowerError> {
    for child_id in source.arena[src_parent].children.iter() {
        let Some(node) = source.get(child_id) else {
            continue;
        };
        let text = node.text.trim();
        if text.is_empty() || text == "next" || text == "end" {
            continue;
        }
        if let Some(rest) = text.strip_prefix("edit ") {
            let grp_name = strip_quotes(rest);
            let edit_node =
                dest.add_child(dst_parent, &format!("edit \"{grp_name}\""), false, false)?;
            for sub_id in source.arena[child_id].children.iter() {
                let Some(sub) = source.get(sub_id) else {
                    continue;
                };
                let sub_text = sub.text.trim();
                if sub_text.is_empty() || sub_text == "next" || sub_text == "end" {
                    continue;
                }
                let canonical = if let Some(m_rest) = sub_text.strip_prefix("set member ") {
                    let members = split_quoted_tokens(m_rest);
                    let refs: Vec<&str> = members.iter().map(String::as_str).collect();
                    format!("set member {}", format_quoted_list(refs))
                } else {
                    sub_text.to_string()
                };
                dest.add_child(edit_node, &canonical, false, false)?;
            }
        } else {
            let new_id = dest.add_child(dst_parent, text, false, false)?;
            if node.is_branch() {
                copy_children_strip_delimiters(source, child_id, dest, new_id)?;
            }
        }
    }
    Ok(())
}

fn canonicalize_firewall_vip(
    source: &Tree,
    src_parent: NodeId,
    dest: &mut Tree,
    dst_parent: NodeId,
) -> Result<(), LowerError> {
    for child_id in source.arena[src_parent].children.iter() {
        let Some(node) = source.get(child_id) else {
            continue;
        };
        let text = node.text.trim();
        if text.is_empty() || text == "next" || text == "end" {
            continue;
        }
        if let Some(rest) = text.strip_prefix("edit ") {
            let name = strip_quotes(rest);
            let edit_node =
                dest.add_child(dst_parent, &format!("edit \"{name}\""), false, false)?;
            for sub_id in source.arena[child_id].children.iter() {
                let Some(sub) = source.get(sub_id) else {
                    continue;
                };
                let sub_text = sub.text.trim();
                if sub_text.is_empty() || sub_text == "next" || sub_text == "end" {
                    continue;
                }
                let canonical = if let Some(val) = sub_text.strip_prefix("set mappedip ") {
                    format!("set mappedip \"{}\"", strip_quotes(val))
                } else if let Some(val) = sub_text.strip_prefix("set extintf ") {
                    format!("set extintf \"{}\"", strip_quotes(val))
                } else {
                    sub_text.to_string()
                };
                dest.add_child(edit_node, &canonical, false, false)?;
            }
        } else {
            let new_id = dest.add_child(dst_parent, text, false, false)?;
            if node.is_branch() {
                copy_children_strip_delimiters(source, child_id, dest, new_id)?;
            }
        }
    }
    Ok(())
}

fn canonicalize_firewall_ippool(
    source: &Tree,
    src_parent: NodeId,
    dest: &mut Tree,
    dst_parent: NodeId,
) -> Result<(), LowerError> {
    for child_id in source.arena[src_parent].children.iter() {
        let Some(node) = source.get(child_id) else {
            continue;
        };
        let text = node.text.trim();
        if text.is_empty() || text == "next" || text == "end" {
            continue;
        }
        if let Some(rest) = text.strip_prefix("edit ") {
            let name = strip_quotes(rest);
            let edit_node =
                dest.add_child(dst_parent, &format!("edit \"{name}\""), false, false)?;
            copy_children_strip_delimiters(source, child_id, dest, edit_node)?;
        } else {
            let new_id = dest.add_child(dst_parent, text, false, false)?;
            if node.is_branch() {
                copy_children_strip_delimiters(source, child_id, dest, new_id)?;
            }
        }
    }
    Ok(())
}

fn canonicalize_router_bgp(
    source: &Tree,
    src_parent: NodeId,
    dest: &mut Tree,
    dst_parent: NodeId,
) -> Result<(), LowerError> {
    for child_id in source.arena[src_parent].children.iter() {
        let Some(node) = source.get(child_id) else {
            continue;
        };
        let text = node.text.trim();
        if text.is_empty() || text == "next" || text == "end" {
            continue;
        }
        if let Some(proto_rest) = text.strip_prefix("config redistribute ") {
            let proto = strip_quotes(proto_rest);
            let sub_parent = dest.add_child(
                dst_parent,
                &format!("config redistribute \"{proto}\""),
                false,
                false,
            )?;
            canonicalize_redistribute_children(source, child_id, dest, sub_parent)?;
        } else if text == "config neighbor" {
            let sub_parent = dest.add_child(dst_parent, text, false, false)?;
            canonicalize_bgp_neighbor_block(source, child_id, dest, sub_parent)?;
        } else if text == "config network" || text == "config aggregate-address" {
            let sub_parent = dest.add_child(dst_parent, text, false, false)?;
            canonicalize_numbered_prefix_block(source, child_id, dest, sub_parent)?;
        } else {
            let new_id = dest.add_child(dst_parent, text, false, false)?;
            if node.is_branch() {
                copy_children_strip_delimiters(source, child_id, dest, new_id)?;
            }
        }
    }
    Ok(())
}

fn canonicalize_bgp_neighbor_block(
    source: &Tree,
    src_parent: NodeId,
    dest: &mut Tree,
    dst_parent: NodeId,
) -> Result<(), LowerError> {
    for child_id in source.arena[src_parent].children.iter() {
        let Some(node) = source.get(child_id) else {
            continue;
        };
        let text = node.text.trim();
        if text.is_empty() || text == "next" || text == "end" {
            continue;
        }
        if let Some(rest) = text.strip_prefix("edit ") {
            let peer = strip_quotes(rest);
            let edit_node =
                dest.add_child(dst_parent, &format!("edit \"{peer}\""), false, false)?;
            for sub_id in source.arena[child_id].children.iter() {
                let Some(sub) = source.get(sub_id) else {
                    continue;
                };
                let sub_text = sub.text.trim();
                if sub_text.is_empty() || sub_text == "next" || sub_text == "end" {
                    continue;
                }
                let canonical = canonicalize_bgp_neighbor_leaf(sub_text);
                dest.add_child(edit_node, &canonical, false, false)?;
            }
        } else {
            let new_id = dest.add_child(dst_parent, text, false, false)?;
            if node.is_branch() {
                copy_children_strip_delimiters(source, child_id, dest, new_id)?;
            }
        }
    }
    Ok(())
}

fn canonicalize_bgp_neighbor_leaf(text: &str) -> String {
    for kw in [
        "set description ",
        "set update-source ",
        "set route-map-in ",
        "set route-map-out ",
        "set default-originate-routemap ",
    ] {
        if let Some(rest) = text.strip_prefix(kw) {
            return format!("{kw}\"{}\"", strip_quotes(rest));
        }
    }
    text.to_string()
}

fn canonicalize_numbered_prefix_block(
    source: &Tree,
    src_parent: NodeId,
    dest: &mut Tree,
    dst_parent: NodeId,
) -> Result<(), LowerError> {
    let mut next_edit_id: u32 = 1;
    for child_id in source.arena[src_parent].children.iter() {
        let Some(node) = source.get(child_id) else {
            continue;
        };
        let text = node.text.trim();
        if text.is_empty() || text == "next" || text == "end" {
            continue;
        }
        if text.starts_with("edit ") {
            let edit_node =
                dest.add_child(dst_parent, &format!("edit {next_edit_id}"), false, false)?;
            next_edit_id = next_edit_id.saturating_add(1);
            for sub_id in source.arena[child_id].children.iter() {
                let Some(sub) = source.get(sub_id) else {
                    continue;
                };
                let sub_text = sub.text.trim();
                if sub_text.is_empty() || sub_text == "next" || sub_text == "end" {
                    continue;
                }
                let canonical = if let Some(pfx) = parse_fortios_ipv4(sub_text, "set prefix ") {
                    format!("set prefix {} {}", pfx.addr(), pfx.mask())
                } else if let Some(area_rest) = sub_text.strip_prefix("set area ")
                    && let Some(area) = parse_ospf_area(strip_quotes(area_rest))
                {
                    format!("set area {}", format_ospf_area_dotted(area))
                } else {
                    sub_text.to_string()
                };
                dest.add_child(edit_node, &canonical, false, false)?;
            }
        } else {
            let new_id = dest.add_child(dst_parent, text, false, false)?;
            if node.is_branch() {
                copy_children_strip_delimiters(source, child_id, dest, new_id)?;
            }
        }
    }
    Ok(())
}

fn canonicalize_redistribute_children(
    source: &Tree,
    src_parent: NodeId,
    dest: &mut Tree,
    dst_parent: NodeId,
) -> Result<(), LowerError> {
    for sub_id in source.arena[src_parent].children.iter() {
        let Some(sub) = source.get(sub_id) else {
            continue;
        };
        let sub_text = sub.text.trim();
        if sub_text.is_empty() || sub_text == "next" || sub_text == "end" {
            continue;
        }
        let canonical = if let Some(rm_rest) = sub_text.strip_prefix("set route-map ") {
            format!("set route-map \"{}\"", strip_quotes(rm_rest))
        } else {
            sub_text.to_string()
        };
        dest.add_child(dst_parent, &canonical, false, false)?;
    }
    Ok(())
}

fn canonicalize_router_ospf(
    source: &Tree,
    src_parent: NodeId,
    dest: &mut Tree,
    dst_parent: NodeId,
) -> Result<(), LowerError> {
    for child_id in source.arena[src_parent].children.iter() {
        let Some(node) = source.get(child_id) else {
            continue;
        };
        let text = node.text.trim();
        if text.is_empty() || text == "next" || text == "end" {
            continue;
        }
        if let Some(proto_rest) = text.strip_prefix("config redistribute ") {
            let proto = strip_quotes(proto_rest);
            let sub_parent = dest.add_child(
                dst_parent,
                &format!("config redistribute \"{proto}\""),
                false,
                false,
            )?;
            canonicalize_redistribute_children(source, child_id, dest, sub_parent)?;
        } else if let Some(pass_rest) = text.strip_prefix("set passive-interface ") {
            let mut ifaces = split_quoted_tokens(pass_rest);
            ifaces.sort();
            let refs: Vec<&str> = ifaces.iter().map(String::as_str).collect();
            dest.add_child(
                dst_parent,
                &format!("set passive-interface {}", format_quoted_list(refs)),
                false,
                false,
            )?;
        } else if text == "config area" {
            let sub_parent = dest.add_child(dst_parent, text, false, false)?;
            canonicalize_ospf_area_block(source, child_id, dest, sub_parent)?;
        } else if text == "config ospf-interface" {
            let sub_parent = dest.add_child(dst_parent, text, false, false)?;
            canonicalize_ospf_interface_block(source, child_id, dest, sub_parent)?;
        } else if text == "config network" {
            let sub_parent = dest.add_child(dst_parent, text, false, false)?;
            canonicalize_numbered_prefix_block(source, child_id, dest, sub_parent)?;
        } else {
            let new_id = dest.add_child(dst_parent, text, false, false)?;
            if node.is_branch() {
                copy_children_strip_delimiters(source, child_id, dest, new_id)?;
            }
        }
    }
    Ok(())
}

fn canonicalize_ospf_area_block(
    source: &Tree,
    src_parent: NodeId,
    dest: &mut Tree,
    dst_parent: NodeId,
) -> Result<(), LowerError> {
    for child_id in source.arena[src_parent].children.iter() {
        let Some(node) = source.get(child_id) else {
            continue;
        };
        let text = node.text.trim();
        if text.is_empty() || text == "next" || text == "end" {
            continue;
        }
        if let Some(rest) = text.strip_prefix("edit ")
            && let Some(area) = parse_ospf_area(strip_quotes(rest))
        {
            let edit_node = dest.add_child(
                dst_parent,
                &format!("edit {}", format_ospf_area_dotted(area)),
                false,
                false,
            )?;
            copy_children_strip_delimiters(source, child_id, dest, edit_node)?;
        } else {
            let new_id = dest.add_child(dst_parent, text, false, false)?;
            if node.is_branch() {
                copy_children_strip_delimiters(source, child_id, dest, new_id)?;
            }
        }
    }
    Ok(())
}

fn canonicalize_ospf_interface_block(
    source: &Tree,
    src_parent: NodeId,
    dest: &mut Tree,
    dst_parent: NodeId,
) -> Result<(), LowerError> {
    for child_id in source.arena[src_parent].children.iter() {
        let Some(node) = source.get(child_id) else {
            continue;
        };
        let text = node.text.trim();
        if text.is_empty() || text == "next" || text == "end" {
            continue;
        }
        if let Some(rest) = text.strip_prefix("edit ") {
            let name = strip_quotes(rest);
            let edit_node =
                dest.add_child(dst_parent, &format!("edit \"{name}\""), false, false)?;
            for sub_id in source.arena[child_id].children.iter() {
                let Some(sub) = source.get(sub_id) else {
                    continue;
                };
                let sub_text = sub.text.trim();
                if sub_text.is_empty() || sub_text == "next" || sub_text == "end" {
                    continue;
                }
                let canonical = if let Some(if_rest) = sub_text.strip_prefix("set interface ") {
                    format!("set interface \"{}\"", strip_quotes(if_rest))
                } else if let Some(area_rest) = sub_text.strip_prefix("set area ")
                    && let Some(area) = parse_ospf_area(strip_quotes(area_rest))
                {
                    format!("set area {}", format_ospf_area_dotted(area))
                } else {
                    sub_text.to_string()
                };
                dest.add_child(edit_node, &canonical, false, false)?;
            }
        } else {
            let new_id = dest.add_child(dst_parent, text, false, false)?;
            if node.is_branch() {
                copy_children_strip_delimiters(source, child_id, dest, new_id)?;
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Lowering helpers
// ---------------------------------------------------------------------------

fn lower_system_global(
    tree: &Tree,
    node_id: NodeId,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    for child_id in tree.arena[node_id].children.iter() {
        let Some(child) = tree.get(child_id) else {
            continue;
        };
        if !child.is_leaf() {
            continue;
        }
        if let Some(rest) = child.text.trim().strip_prefix("set hostname ") {
            let host = strip_quotes(rest);
            if !host.is_empty() {
                model.system.hostname = Some(host.to_string());
                consumed.mark(child_id);
            }
        }
    }
}

fn lower_system_interface(
    tree: &Tree,
    node_id: NodeId,
    vdom: Option<&str>,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let edits: Vec<NodeId> = tree.arena[node_id].children.iter().collect();
    for edit_id in edits {
        let Some(edit_node) = tree.get(edit_id) else {
            continue;
        };
        let Some(rest) = edit_node.text.trim().strip_prefix("edit ") else {
            continue;
        };
        let name = strip_quotes(rest).to_string();
        if name.is_empty() {
            continue;
        }
        model
            .defined_structures_mut()
            .insert(StructureId::new(StructureKind::Interface, &name));
        let iface = model
            .interfaces
            .entry(name.clone())
            .or_insert_with(|| NeutralInterface::new(&name));
        if iface.vrf().is_none()
            && let Some(v) = vdom
        {
            iface.l3_mut().vrf = Some(v.to_string());
        }

        let children: Vec<NodeId> = tree.arena[edit_id].children.iter().collect();
        if children.is_empty() {
            consumed.mark(edit_id);
            continue;
        }

        let mut refs = Vec::new();
        let mut agg_members: Vec<String> = Vec::new();
        for child_id in children {
            let Some(child) = tree.get(child_id) else {
                continue;
            };
            let text = child.text.trim();
            if text == "config ipv6" {
                lower_interface_ipv6(tree, child_id, iface, consumed);
                continue;
            }
            if text == "config secondaryip" {
                lower_interface_secondary_ip(tree, child_id, iface, consumed);
                continue;
            }
            if !child.is_leaf() {
                continue;
            }
            if let Some(m_rest) = text.strip_prefix("set member ") {
                let members = split_quoted_tokens(m_rest);
                if !members.is_empty() {
                    agg_members.extend(members);
                    consumed.mark(child_id);
                }
            } else if lower_interface_leaf(text, &name, iface, &mut refs) {
                consumed.mark(child_id);
            }
        }
        if let Some(vrf_name) = iface.vrf().map(str::to_string) {
            ensure_vdom_vrf(model, &vrf_name);
        }
        for member_name in agg_members {
            model
                .defined_structures_mut()
                .insert(StructureId::new(StructureKind::Interface, &member_name));
            let member = model
                .interfaces
                .entry(member_name.clone())
                .or_insert_with(|| NeutralInterface::new(&member_name));
            member.set_bundle_id(name.clone());
            refs.push(StructureRef {
                target: StructureId::new(StructureKind::Interface, &name),
                context: format!("interface {member_name} bundle_id"),
                line_text: Some(format!("set interface \"{name}\"")),
            });
        }
        model.structure_references_mut().extend(refs);
    }
}

fn lower_interface_ipv6(
    tree: &Tree,
    ipv6_node_id: NodeId,
    iface: &mut NeutralInterface,
    consumed: &mut ConsumedNodes,
) {
    let children: Vec<NodeId> = tree.arena[ipv6_node_id].children.iter().collect();
    if children.is_empty() {
        consumed.mark(ipv6_node_id);
        return;
    }
    for sub_id in children {
        let Some(sub) = tree.get(sub_id) else {
            continue;
        };
        let text = sub.text.trim();
        if sub.is_leaf() {
            if let Some(rest) = text.strip_prefix("set ip6-address ")
                && let Ok(v6) = strip_quotes(rest).parse::<Ipv6Prefix>()
            {
                let is_unset = v6.addr().is_unspecified() && v6.prefix_len() == 0;
                if !is_unset && !iface.ipv6_addresses().contains(&v6) {
                    iface.l3_mut().ipv6_addresses.push(v6);
                }
                consumed.mark(sub_id);
            }
        } else if text == "config ip6-extra-addr" {
            for edit_id in tree.arena[sub_id].children.iter() {
                let Some(edit_node) = tree.get(edit_id) else {
                    continue;
                };
                if let Some(rest) = edit_node.text.trim().strip_prefix("edit ") {
                    if let Ok(v6) = strip_quotes(rest).parse::<Ipv6Prefix>() {
                        if !iface.ipv6_addresses().contains(&v6) {
                            iface.l3_mut().ipv6_addresses.push(v6);
                        }
                        consumed.mark(edit_id);
                        continue;
                    }
                    for leaf_id in tree.arena[edit_id].children.iter() {
                        let Some(leaf) = tree.get(leaf_id) else {
                            continue;
                        };
                        if let Some(pfx_rest) = leaf.text.trim().strip_prefix("set prefix ")
                            && let Ok(v6) = strip_quotes(pfx_rest).parse::<Ipv6Prefix>()
                        {
                            if !iface.ipv6_addresses().contains(&v6) {
                                iface.l3_mut().ipv6_addresses.push(v6);
                            }
                            consumed.mark(leaf_id);
                        }
                    }
                }
            }
        }
    }
}

fn lower_interface_secondary_ip(
    tree: &Tree,
    sec_node_id: NodeId,
    iface: &mut NeutralInterface,
    consumed: &mut ConsumedNodes,
) {
    for edit_id in tree.arena[sec_node_id].children.iter() {
        let Some(edit_node) = tree.get(edit_id) else {
            continue;
        };
        if !edit_node.text.trim().starts_with("edit ") {
            continue;
        }
        for leaf_id in tree.arena[edit_id].children.iter() {
            let Some(leaf) = tree.get(leaf_id) else {
                continue;
            };
            if leaf.is_leaf()
                && let Some(prefix) = parse_fortios_ipv4(leaf.text.trim(), "set ip ")
            {
                let is_unset = prefix.addr().is_unspecified() && prefix.prefix_len() == 0;
                if !is_unset && !iface.ipv4_addresses().contains(&prefix) {
                    iface.l3_mut().ipv4_addresses.push(prefix);
                }
                consumed.mark(leaf_id);
            }
        }
    }
}

fn lower_interface_leaf(
    text: &str,
    iface_name: &str,
    iface: &mut NeutralInterface,
    refs: &mut Vec<StructureRef>,
) -> bool {
    if let Some(prefix) = parse_fortios_ipv4(text, "set ip ") {
        let is_unset = prefix.addr().is_unspecified() && prefix.prefix_len() == 0;
        if !is_unset && !iface.ipv4_addresses().contains(&prefix) {
            iface.l3_mut().ipv4_addresses.push(prefix);
        }
        return true;
    }
    if let Some(rest) = text.strip_prefix("set description ") {
        iface.set_description(strip_quotes(rest).to_string());
        return true;
    }
    if matches!(text, "set status down" | "set status disable") {
        iface.enabled = false;
        return true;
    }
    if matches!(text, "set status up" | "set status enable") {
        iface.enabled = true;
        return true;
    }
    if let Some(rest) = text.strip_prefix("set mtu ")
        && let Ok(mtu) = rest.trim().parse::<u32>()
    {
        iface.mtu = Some(mtu);
        return true;
    }
    if let Some(rest) = text.strip_prefix("set vdom ") {
        let vdom = strip_quotes(rest);
        if !vdom.is_empty() {
            iface.l3_mut().vrf = Some(vdom.to_string());
            refs.push(StructureRef {
                target: StructureId::new(StructureKind::Vrf, vdom),
                context: format!("interface {iface_name} vrf"),
                line_text: Some(text.to_string()),
            });
            return true;
        }
    }
    if let Some(rest) = text.strip_prefix("set vrf ")
        && let Ok(vrf_id) = rest.trim().parse::<u32>()
    {
        if vrf_id > 0 {
            let vrf_s = vrf_id.to_string();
            iface.l3_mut().vrf = Some(vrf_s.clone());
            refs.push(StructureRef {
                target: StructureId::new(StructureKind::Vrf, &vrf_s),
                context: format!("interface {iface_name} vrf"),
                line_text: Some(text.to_string()),
            });
        }
        return false;
    }
    if text == "set type aggregate" {
        return true;
    }
    if text == "set type tunnel" {
        iface
            .tunnel
            .get_or_insert_with(|| Box::new(TunnelConfig::default()));
        return true;
    }
    if let Some(rest) = text.strip_prefix("set vlanid ")
        && let Ok(vid) = rest.trim().parse::<u16>()
        && (1..=4094).contains(&vid)
    {
        iface.l2_mut().native_vlan = Some(vid);
        refs.push(StructureRef {
            target: StructureId::new(StructureKind::Vlan, vid.to_string()),
            context: format!("interface {iface_name} vlanid"),
            line_text: Some(text.to_string()),
        });
        return true;
    }
    if let Some(rest) = text.strip_prefix("set interface ") {
        let parent = strip_quotes(rest);
        if !parent.is_empty() {
            iface.set_bundle_id(parent.to_string());
            refs.push(StructureRef {
                target: StructureId::new(StructureKind::Interface, parent),
                context: format!("interface {iface_name} bundle_id"),
                line_text: Some(format!("set interface \"{parent}\"")),
            });
            return true;
        }
    }
    false
}

#[derive(Default)]
struct FortiStaticRouteDraft {
    prefix: Option<IpPrefix>,
    gateway: Option<IpAddr>,
    device: Option<String>,
    blackhole: bool,
    distance: Option<u8>,
}

fn lower_router_static_leaf(text: &str, is_v6: bool, draft: &mut FortiStaticRouteDraft) -> bool {
    if !is_v6 && let Some(v4) = parse_fortios_ipv4(text, "set dst ") {
        draft.prefix = Some(IpPrefix::V4(v4));
        return true;
    }
    if is_v6
        && let Some(rest) = text.strip_prefix("set dst ")
        && let Ok(v6) = rest.trim().parse::<Ipv6Prefix>()
    {
        draft.prefix = Some(IpPrefix::V6(v6));
        return true;
    }
    if let Some(rest) = text.strip_prefix("set gateway ")
        && let Ok(ip) = rest.trim().parse::<IpAddr>()
    {
        if !ip.is_unspecified() {
            draft.gateway = Some(ip);
        }
        return true;
    }
    if let Some(rest) = text.strip_prefix("set device ") {
        let dev = strip_quotes(rest);
        if !dev.is_empty() {
            draft.device = Some(dev.to_string());
            return true;
        }
    }
    if text == "set blackhole enable" {
        draft.blackhole = true;
        return true;
    }
    if let Some(rest) = text.strip_prefix("set distance ")
        && let Ok(ad) = rest.trim().parse::<u8>()
    {
        draft.distance = Some(ad);
        return true;
    }
    false
}

fn lower_router_static(
    tree: &Tree,
    node_id: NodeId,
    is_v6: bool,
    vdom: Option<&str>,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let edits: Vec<NodeId> = tree.arena[node_id].children.iter().collect();
    for edit_id in edits {
        let Some(edit_node) = tree.get(edit_id) else {
            continue;
        };
        if !edit_node.text.trim().starts_with("edit ") {
            continue;
        }

        let mut draft = FortiStaticRouteDraft::default();
        let mut matched_ids = Vec::new();
        for child_id in tree.arena[edit_id].children.iter() {
            let Some(child) = tree.get(child_id) else {
                continue;
            };
            if child.is_leaf() && lower_router_static_leaf(child.text.trim(), is_v6, &mut draft) {
                matched_ids.push(child_id);
            }
        }

        let prefix = if let Some(p) = draft.prefix {
            p
        } else if draft.blackhole || draft.gateway.is_some() || draft.device.is_some() {
            if is_v6 {
                let Ok(v6_def) = "::/0".parse::<Ipv6Prefix>() else {
                    continue;
                };
                IpPrefix::V6(v6_def)
            } else {
                let Ok(v4_def) = Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0) else {
                    continue;
                };
                IpPrefix::V4(v4_def)
            }
        } else {
            continue;
        };
        let route_vrf = vdom.unwrap_or(DEFAULT_VRF).to_string();
        let next_hop = if draft.blackhole {
            StaticRouteNextHop::Discard
        } else {
            match (draft.device, draft.gateway) {
                (Some(interface), Some(address)) => {
                    model.structure_references_mut().push(StructureRef {
                        target: StructureId::new(StructureKind::Interface, &interface),
                        context: "static_route next_hop".to_string(),
                        line_text: Some(format!("set device \"{interface}\"")),
                    });
                    StaticRouteNextHop::InterfaceAndIp { interface, address }
                }
                (None, Some(address)) => StaticRouteNextHop::Ip { address },
                (Some(interface), None) => {
                    model.structure_references_mut().push(StructureRef {
                        target: StructureId::new(StructureKind::Interface, &interface),
                        context: "static_route next_hop".to_string(),
                        line_text: Some(format!("set device \"{interface}\"")),
                    });
                    StaticRouteNextHop::Interface { interface }
                }
                (None, None) => continue,
            }
        };

        for id in matched_ids {
            consumed.mark(id);
        }
        model.routing.static_routes.push(StaticRoute {
            vrf: route_vrf,
            prefix,
            next_hop,
            admin_distance: draft.distance,
            tag: None,
            track_id: None,
            as_path: Vec::new(),
            color: None,
            color2: None,
            no_resolve: false,
        });
    }
}

fn lower_firewall_address(
    tree: &Tree,
    node_id: NodeId,
    vdom: Option<&str>,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    for edit_id in tree.arena[node_id].children.iter() {
        let Some(edit_node) = tree.get(edit_id) else {
            continue;
        };
        let Some(rest) = edit_node.text.trim().strip_prefix("edit ") else {
            continue;
        };
        let raw_name = strip_quotes(rest);
        if raw_name.is_empty() {
            continue;
        }
        let name = scope_vdom_name(vdom, raw_name);
        consumed.record_definition(
            StructureId::new(StructureKind::NetworkObjectGroup, &name),
            edit_id,
        );
        let group = std::sync::Arc::make_mut(
            model
                .security_mut()
                .network_object_groups
                .entry(name.clone())
                .or_insert_with(|| std::sync::Arc::new(NetworkObjectGroup::new(&name))),
        );

        let children: Vec<NodeId> = tree.arena[edit_id].children.iter().collect();
        if children.is_empty() {
            consumed.mark(edit_id);
            continue;
        }

        let mut start_ip: Option<Ipv4Addr> = None;
        let mut end_ip: Option<Ipv4Addr> = None;
        let mut range_ids: Vec<NodeId> = Vec::new();

        for child_id in children {
            let Some(child) = tree.get(child_id) else {
                continue;
            };
            if !child.is_leaf() {
                continue;
            }
            let text = child.text.trim();
            if let Some(pfx) = parse_fortios_ipv4(text, "set subnet ") {
                group.prefixes.push(pfx);
                consumed.mark(child_id);
            } else if let Some(fqdn_rest) = text.strip_prefix("set fqdn ") {
                let fqdn = strip_quotes(fqdn_rest);
                if !fqdn.is_empty() && !group.fqdns.iter().any(|f| f.eq_ignore_ascii_case(fqdn)) {
                    group.fqdns.push(fqdn.to_string());
                }
                consumed.mark(child_id);
            } else if matches!(
                text,
                "set type ipmask" | "set type iprange" | "set type fqdn"
            ) {
                consumed.mark(child_id);
            } else if let Some(ip_s) = text.strip_prefix("set start-ip ")
                && let Ok(ip) = ip_s.trim().parse::<Ipv4Addr>()
            {
                start_ip = Some(ip);
                range_ids.push(child_id);
            } else if let Some(ip_s) = text.strip_prefix("set end-ip ")
                && let Ok(ip) = ip_s.trim().parse::<Ipv4Addr>()
            {
                end_ip = Some(ip);
                range_ids.push(child_id);
            }
        }

        if let (Some(s), Some(e)) = (start_ip, end_ip) {
            group.prefixes.extend(ipv4_range_to_prefixes(s, e));
            for id in range_ids {
                consumed.mark(id);
            }
        }
    }
}

fn lower_firewall_wildcard_fqdn(
    tree: &Tree,
    node_id: NodeId,
    vdom: Option<&str>,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    for edit_id in tree.arena[node_id].children.iter() {
        let Some(edit_node) = tree.get(edit_id) else {
            continue;
        };
        let Some(rest) = edit_node.text.trim().strip_prefix("edit ") else {
            continue;
        };
        let raw_name = strip_quotes(rest);
        if raw_name.is_empty() {
            continue;
        }
        let name = scope_vdom_name(vdom, raw_name);
        consumed.record_definition(
            StructureId::new(StructureKind::NetworkObjectGroup, &name),
            edit_id,
        );
        let group = std::sync::Arc::make_mut(
            model
                .security_mut()
                .network_object_groups
                .entry(name.clone())
                .or_insert_with(|| std::sync::Arc::new(NetworkObjectGroup::new(&name))),
        );
        let children: Vec<NodeId> = tree.arena[edit_id].children.iter().collect();
        if children.is_empty() {
            consumed.mark(edit_id);
            continue;
        }
        for child_id in children {
            let Some(child) = tree.get(child_id) else {
                continue;
            };
            if !child.is_leaf() {
                continue;
            }
            let text = child.text.trim();
            if let Some(fqdn_rest) = text.strip_prefix("set wildcard-fqdn ") {
                let fqdn = strip_quotes(fqdn_rest);
                if !fqdn.is_empty() && !group.fqdns.iter().any(|f| f.eq_ignore_ascii_case(fqdn)) {
                    group.fqdns.push(fqdn.to_string());
                }
                consumed.mark(child_id);
            }
        }
    }
}

fn lower_firewall_addrgrp(
    tree: &Tree,
    node_id: NodeId,
    vdom: Option<&str>,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    for edit_id in tree.arena[node_id].children.iter() {
        let Some(edit_node) = tree.get(edit_id) else {
            continue;
        };
        let Some(rest) = edit_node.text.trim().strip_prefix("edit ") else {
            continue;
        };
        let raw_name = strip_quotes(rest);
        if raw_name.is_empty() {
            continue;
        }
        let name = scope_vdom_name(vdom, raw_name);
        consumed.record_definition(
            StructureId::new(StructureKind::NetworkObjectGroup, &name),
            edit_id,
        );
        let group = std::sync::Arc::make_mut(
            model
                .security_mut()
                .network_object_groups
                .entry(name.clone())
                .or_insert_with(|| std::sync::Arc::new(NetworkObjectGroup::new(&name))),
        );

        let children: Vec<NodeId> = tree.arena[edit_id].children.iter().collect();
        if children.is_empty() {
            consumed.mark(edit_id);
            continue;
        }

        for child_id in children {
            let Some(child) = tree.get(child_id) else {
                continue;
            };
            if !child.is_leaf() {
                continue;
            }
            if let Some(m_rest) = child.text.trim().strip_prefix("set member ") {
                let members: Vec<String> = split_quoted_tokens(m_rest)
                    .into_iter()
                    .map(|m| scope_vdom_name(vdom, &m))
                    .collect();
                if !members.is_empty() {
                    group.nested_groups.extend(members);
                    consumed.mark(child_id);
                }
            }
        }
    }
}

fn lower_firewall_service_group(
    tree: &Tree,
    node_id: NodeId,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    for edit_id in tree.arena[node_id].children.iter() {
        let Some(edit_node) = tree.get(edit_id) else {
            continue;
        };
        let Some(rest) = edit_node.text.trim().strip_prefix("edit ") else {
            continue;
        };
        let name = strip_quotes(rest).to_string();
        if name.is_empty() {
            continue;
        }
        let group = model
            .security_mut()
            .application_groups
            .entry(name.clone())
            .or_insert_with(|| ApplicationGroup::new(&name));
        let children: Vec<NodeId> = tree.arena[edit_id].children.iter().collect();
        if children.is_empty() {
            consumed.mark(edit_id);
            continue;
        }
        for child_id in children {
            let Some(child) = tree.get(child_id) else {
                continue;
            };
            if !child.is_leaf() {
                continue;
            }
            if let Some(m_rest) = child.text.trim().strip_prefix("set member ") {
                let members = split_quoted_tokens(m_rest);
                for member in members {
                    if !group.members.contains(&member) {
                        group.members.push(member);
                    }
                }
                consumed.mark(child_id);
            }
        }
    }
}

fn lower_application_list(
    tree: &Tree,
    node_id: NodeId,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    for edit_id in tree.arena[node_id].children.iter() {
        let Some(edit_node) = tree.get(edit_id) else {
            continue;
        };
        let Some(rest) = edit_node.text.trim().strip_prefix("edit ") else {
            continue;
        };
        let name = strip_quotes(rest).to_string();
        if name.is_empty() {
            continue;
        }
        let mut members: Vec<String> = Vec::new();
        let mut matched_ids: Vec<NodeId> = Vec::new();
        collect_fortios_app_list_members(tree, edit_id, &mut members, &mut matched_ids);
        if !members.is_empty() {
            let group = model
                .security_mut()
                .application_groups
                .entry(name.clone())
                .or_insert_with(|| ApplicationGroup::new(&name));
            for member in members {
                if !group.members.contains(&member) {
                    group.members.push(member);
                }
            }
            for id in matched_ids {
                consumed.mark(id);
            }
        }
    }
}

fn collect_fortios_app_list_members(
    tree: &Tree,
    parent_id: NodeId,
    members: &mut Vec<String>,
    matched_ids: &mut Vec<NodeId>,
) {
    for child_id in tree.arena[parent_id].children.iter() {
        let Some(child) = tree.get(child_id) else {
            continue;
        };
        let text = child.text.trim();
        if child.is_leaf() {
            if let Some(rest) = text
                .strip_prefix("set application ")
                .or_else(|| text.strip_prefix("set member "))
            {
                members.extend(split_quoted_tokens(rest));
                matched_ids.push(child_id);
            }
        } else {
            collect_fortios_app_list_members(tree, child_id, members, matched_ids);
        }
    }
}

fn bind_fortios_policy_application_lists(
    tree: &Tree,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    for root_child in tree.arena[tree.root].children.iter() {
        let Some(node) = tree.get(root_child) else {
            continue;
        };
        if node.text.trim() != "config firewall policy" {
            continue;
        }
        for edit_id in tree.arena[root_child].children.iter() {
            let Some(edit_node) = tree.get(edit_id) else {
                continue;
            };
            let Some(id_rest) = edit_node.text.trim().strip_prefix("edit ") else {
                continue;
            };
            let mut policy_name = format!("policy-{}", strip_quotes(id_rest));
            let mut app_lists: Vec<(String, NodeId)> = Vec::new();
            for leaf_id in tree.arena[edit_id].children.iter() {
                let Some(leaf) = tree.get(leaf_id) else {
                    continue;
                };
                if !leaf.is_leaf() {
                    continue;
                }
                let text = leaf.text.trim();
                if let Some(rest) = text.strip_prefix("set name ") {
                    let n = strip_quotes(rest);
                    if !n.is_empty() {
                        policy_name = n.to_string();
                    }
                } else if let Some(rest) = text.strip_prefix("set application-list ") {
                    let list_name = strip_quotes(rest);
                    if !list_name.is_empty() {
                        app_lists.push((list_name.to_string(), leaf_id));
                    }
                }
            }
            if !app_lists.is_empty()
                && let Some(rule_arc) = model
                    .security_mut()
                    .zone_policies
                    .iter_mut()
                    .find(|r| r.name == policy_name)
            {
                let rule = std::sync::Arc::make_mut(rule_arc);
                for (list_name, leaf_id) in app_lists {
                    rule.applications.insert(list_name);
                    consumed.mark(leaf_id);
                }
            }
        }
    }
}

fn parse_fortios_first_ipv4(raw: &str) -> Option<Ipv4Addr> {
    let cleaned = strip_quotes(raw);
    let first = cleaned.split('-').next()?.trim();
    first.parse::<Ipv4Addr>().ok()
}

fn parse_fortios_first_port(raw: &str) -> Option<u16> {
    let cleaned = strip_quotes(raw);
    let first = cleaned.split('-').next()?.trim();
    first.parse::<u16>().ok()
}

#[derive(Default)]
struct FortiVipEntry {
    extip: Option<Ipv4Addr>,
    mappedip: Option<Ipv4Addr>,
    extintf: Option<String>,
    portforward: bool,
    protocol: Option<u8>,
    extport: Option<u16>,
    mappedport: Option<u16>,
}

fn parse_fortios_vip_leaf(text: &str, entry: &mut FortiVipEntry) -> bool {
    if let Some(val) = text.strip_prefix("set extip ")
        && let Some(ip) = parse_fortios_first_ipv4(val)
    {
        entry.extip = Some(ip);
        return true;
    }
    if let Some(val) = text.strip_prefix("set mappedip ")
        && let Some(ip) = parse_fortios_first_ipv4(val)
    {
        entry.mappedip = Some(ip);
        return true;
    }
    if let Some(val) = text.strip_prefix("set extintf ") {
        let iface = strip_quotes(val);
        if !iface.is_empty() && !iface.eq_ignore_ascii_case("any") {
            entry.extintf = Some(iface.to_string());
        }
        return true;
    }
    if text == "set portforward enable" {
        entry.portforward = true;
        return true;
    }
    if text == "set portforward disable" {
        entry.portforward = false;
        return true;
    }
    if let Some(val) = text.strip_prefix("set protocol ") {
        match strip_quotes(val).to_ascii_lowercase().as_str() {
            "tcp" => {
                entry.protocol = Some(6);
                return true;
            }
            "udp" => {
                entry.protocol = Some(17);
                return true;
            }
            _ => return false,
        }
    }
    if let Some(val) = text.strip_prefix("set extport ")
        && let Some(p) = parse_fortios_first_port(val)
    {
        entry.extport = Some(p);
        return true;
    }
    if let Some(val) = text.strip_prefix("set mappedport ")
        && let Some(p) = parse_fortios_first_port(val)
    {
        entry.mappedport = Some(p);
        return true;
    }
    false
}

fn lower_firewall_vip(
    tree: &Tree,
    node_id: NodeId,
    vdom: Option<&str>,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    for edit_id in tree.arena[node_id].children.iter() {
        let Some(edit_node) = tree.get(edit_id) else {
            continue;
        };
        let Some(rest) = edit_node.text.trim().strip_prefix("edit ") else {
            continue;
        };
        let raw_name = strip_quotes(rest);
        if raw_name.is_empty() {
            continue;
        }
        let name = scope_vdom_name(vdom, raw_name);

        let mut entry = FortiVipEntry::default();
        let mut matched_ids: Vec<NodeId> = Vec::new();
        for child_id in tree.arena[edit_id].children.iter() {
            let Some(child) = tree.get(child_id) else {
                continue;
            };
            if child.is_leaf() && parse_fortios_vip_leaf(child.text.trim(), &mut entry) {
                matched_ids.push(child_id);
            }
        }

        if let (Some(ext), Some(mapped)) = (entry.extip, entry.mappedip)
            && let (Ok(ext_pfx), Ok(mapped_pfx)) =
                (Ipv4Prefix::new(ext, 32), Ipv4Prefix::new(mapped, 32))
        {
            model.security_mut().nat_rules.push(NatRule {
                name: name.clone(),
                direction: NatDirection::Destination,
                kind: NatKind::Static,
                match_acl: None,
                match_prefix: Some(IpPrefix::V4(ext_pfx)),
                translated_prefix: Some(IpPrefix::V4(mapped_pfx)),
                ip_protocol: entry.protocol,
                match_port: entry.extport,
                translated_port: entry.mappedport.or(entry.extport),
                pool_name: None,
                interface: entry.extintf,
                vrf: vdom.map(str::to_string),
                overload: entry.portforward,
                match_route_map: None,
                reversible: false,
            });

            if entry.portforward {
                let pool_name = format!("{name}_pool");
                let mut pool = LoadBalancerPool::new(&pool_name);
                pool.members.push(PoolMember::new(
                    IpAddr::V4(mapped),
                    entry.mappedport.or(entry.extport).unwrap_or(0),
                ));
                model
                    .services_mut()
                    .lb_pools
                    .insert(pool_name.clone(), pool);

                let mut vs = VirtualServer::new(&name, IpAddr::V4(ext), pool_name);
                vs.vip_port = entry.extport;
                vs.protocol = entry.protocol;
                model
                    .services_mut()
                    .virtual_servers
                    .insert(name.clone(), vs);
                model
                    .defined_structures_mut()
                    .insert(StructureId::new(StructureKind::VirtualServer, &name));
            }

            for id in matched_ids {
                consumed.mark(id);
            }
        }
    }
}

fn lower_firewall_ippool(
    tree: &Tree,
    node_id: NodeId,
    vdom: Option<&str>,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    for edit_id in tree.arena[node_id].children.iter() {
        let Some(edit_node) = tree.get(edit_id) else {
            continue;
        };
        let Some(rest) = edit_node.text.trim().strip_prefix("edit ") else {
            continue;
        };
        let raw_name = strip_quotes(rest);
        if raw_name.is_empty() {
            continue;
        }
        let name = scope_vdom_name(vdom, raw_name);

        let mut start_ip: Option<Ipv4Addr> = None;
        let mut end_ip: Option<Ipv4Addr> = None;
        let mut overload = true;
        let mut matched_ids: Vec<NodeId> = Vec::new();

        for child_id in tree.arena[edit_id].children.iter() {
            let Some(child) = tree.get(child_id) else {
                continue;
            };
            if !child.is_leaf() {
                continue;
            }
            let text = child.text.trim();
            if let Some(val) = text.strip_prefix("set startip ")
                && let Ok(ip) = strip_quotes(val).parse::<Ipv4Addr>()
            {
                start_ip = Some(ip);
                matched_ids.push(child_id);
            } else if let Some(val) = text.strip_prefix("set endip ")
                && let Ok(ip) = strip_quotes(val).parse::<Ipv4Addr>()
            {
                end_ip = Some(ip);
                matched_ids.push(child_id);
            } else if let Some(val) = text.strip_prefix("set type ") {
                overload = !strip_quotes(val).eq_ignore_ascii_case("one-to-one");
                matched_ids.push(child_id);
            }
        }

        if let Some(start) = start_ip {
            let end = end_ip.unwrap_or(start);
            let prefixes = ipv4_range_to_prefixes(start, end);
            let translated_pfx = prefixes
                .first()
                .copied()
                .or_else(|| Ipv4Prefix::new(start, 32).ok());
            let prefix_len = translated_pfx.map_or(32, Ipv4Prefix::prefix_len);

            model.security_mut().nat_pools.insert(
                name.clone(),
                NatPool {
                    name: name.clone(),
                    start_ip: start,
                    end_ip: end,
                    prefix_len,
                },
            );
            model
                .defined_structures_mut()
                .insert(StructureId::new(StructureKind::NatPool, &name));
            model.security_mut().nat_rules.push(NatRule {
                name: name.clone(),
                direction: NatDirection::Source,
                kind: NatKind::DynamicPool,
                match_acl: None,
                match_prefix: None,
                translated_prefix: translated_pfx.map(IpPrefix::V4),
                ip_protocol: None,
                match_port: None,
                translated_port: None,
                pool_name: Some(name),
                interface: None,
                vrf: vdom.map(str::to_string),
                overload,
                match_route_map: None,
                reversible: false,
            });
            for id in matched_ids {
                consumed.mark(id);
            }
        }
    }
}

fn emit_firewall_service_groups(
    tree: &mut Tree,
    groups: &BTreeMap<String, ApplicationGroup>,
) -> Result<(), RenderError> {
    if groups.is_empty() {
        return Ok(());
    }
    let section = tree.add_child(tree.root, "config firewall service group", false, false)?;
    for group in groups.values() {
        let edit = tree.add_child(section, &format!("edit \"{}\"", group.name), false, false)?;
        if !group.members.is_empty() {
            let refs: Vec<&str> = group.members.iter().map(String::as_str).collect();
            tree.add_child(
                edit,
                &format!("set member {}", format_quoted_list(refs)),
                false,
                false,
            )?;
        }
    }
    Ok(())
}

fn emit_firewall_nat(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    let vips: Vec<&NatRule> = model
        .nat_rules()
        .iter()
        .filter(|r| r.direction == NatDirection::Destination)
        .collect();
    if !vips.is_empty() {
        let section = tree.add_child(tree.root, "config firewall vip", false, false)?;
        for vip in vips {
            let edit = tree.add_child(section, &format!("edit \"{}\"", vip.name), false, false)?;
            if let Some(ext) = vip.match_ipv4_prefix() {
                tree.add_child(edit, &format!("set extip {}", ext.addr()), false, false)?;
            }
            if let Some(mapped) = vip.translated_ipv4_prefix() {
                tree.add_child(
                    edit,
                    &format!("set mappedip \"{}\"", mapped.addr()),
                    false,
                    false,
                )?;
            }
            if let Some(iface) = &vip.interface {
                tree.add_child(edit, &format!("set extintf \"{iface}\""), false, false)?;
            }
            if let Some(vs) = model.virtual_servers().and_then(|m| m.get(&vip.name)) {
                tree.add_child(edit, "set portforward enable", false, false)?;
                if let Some(proto) = vs.protocol {
                    let pname = if proto == 17 { "udp" } else { "tcp" };
                    tree.add_child(edit, &format!("set protocol {pname}"), false, false)?;
                }
                if let Some(ep) = vs.vip_port {
                    tree.add_child(edit, &format!("set extport {ep}"), false, false)?;
                }
                if let Some(pool) = model.lb_pools().and_then(|m| m.get(&vs.pool_name))
                    && let Some(member) = pool.members.first()
                    && member.port != 0
                {
                    tree.add_child(
                        edit,
                        &format!("set mappedport {}", member.port),
                        false,
                        false,
                    )?;
                }
            }
        }
    }

    if let Some(nat_pools) = model.nat_pools()
        && !nat_pools.is_empty()
    {
        let section = tree.add_child(tree.root, "config firewall ippool", false, false)?;
        for pool in nat_pools.values() {
            let edit = tree.add_child(section, &format!("edit \"{}\"", pool.name), false, false)?;
            tree.add_child(
                edit,
                &format!("set startip {}", pool.start_ip),
                false,
                false,
            )?;
            tree.add_child(edit, &format!("set endip {}", pool.end_ip), false, false)?;
        }
    }
    Ok(())
}

fn lower_router_bgp(
    tree: &Tree,
    node_id: NodeId,
    vdom: Option<&str>,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let mut bgp = BgpProcess::new(0);
    if let Some(v) = vdom {
        bgp.vrf = v.to_string();
    }
    let mut saw_any = false;
    let mut refs: Vec<StructureRef> = Vec::new();

    for child_id in tree.arena[node_id].children.iter() {
        let Some(child) = tree.get(child_id) else {
            continue;
        };
        let text = child.text.trim();
        let matched = if child.is_leaf() {
            lower_bgp_root_leaf(text, &mut bgp) && {
                consumed.mark(child_id);
                true
            }
        } else {
            lower_bgp_sub_block(tree, child_id, text, vdom, &mut bgp, &mut refs, consumed)
        };
        saw_any |= matched;
    }

    if saw_any {
        model.structure_references_mut().extend(refs);
        model.routing.bgp_processes.push(bgp);
    }
}

fn lower_bgp_root_leaf(text: &str, bgp: &mut BgpProcess) -> bool {
    if let Some(as_s) = text.strip_prefix("set as ")
        && let Ok(asn) = as_s.trim().parse::<u32>()
    {
        bgp.local_as = asn;
        return true;
    }
    if let Some(rid_s) = text.strip_prefix("set router-id ")
        && let Ok(rid) = rid_s.trim().parse::<Ipv4Addr>()
    {
        bgp.router_id = Some(rid);
        return true;
    }
    false
}

fn lower_bgp_sub_block(
    tree: &Tree,
    child_id: NodeId,
    text: &str,
    vdom: Option<&str>,
    bgp: &mut BgpProcess,
    refs: &mut Vec<StructureRef>,
    consumed: &mut ConsumedNodes,
) -> bool {
    match text {
        "config neighbor" => lower_bgp_neighbors(tree, child_id, vdom, bgp, refs, consumed),
        "config neighbor-group" => {
            lower_bgp_neighbor_groups(tree, child_id, vdom, bgp, refs, consumed)
        }
        "config network" => lower_bgp_networks(tree, child_id, false, bgp, consumed),
        "config network6" => lower_bgp_networks(tree, child_id, true, bgp, consumed),
        "config aggregate-address" => lower_bgp_aggregates(tree, child_id, bgp, consumed),
        _ => text.strip_prefix("config redistribute ").is_some_and(|r| {
            lower_bgp_redistribute(tree, child_id, strip_quotes(r), vdom, bgp, refs, consumed)
        }),
    }
}

fn lower_bgp_neighbor_groups(
    tree: &Tree,
    section_id: NodeId,
    vdom: Option<&str>,
    bgp: &mut BgpProcess,
    refs: &mut Vec<StructureRef>,
    consumed: &mut ConsumedNodes,
) -> bool {
    let mut matched_any = false;
    for edit_id in tree.arena[section_id].children.iter() {
        let Some(edit_node) = tree.get(edit_id) else {
            continue;
        };
        let Some(rest) = edit_node.text.trim().strip_prefix("edit ") else {
            continue;
        };
        let group_name = strip_quotes(rest).to_string();
        if group_name.is_empty() {
            continue;
        }
        let grp = bgp
            .peer_groups
            .entry(group_name.clone())
            .or_insert_with(|| BgpPeerGroup::new(&group_name));
        matched_any = true;
        for child_id in tree.arena[edit_id].children.iter() {
            let Some(child) = tree.get(child_id) else {
                continue;
            };
            if !child.is_leaf() {
                continue;
            }
            if lower_bgp_peer_group_leaf(child.text.trim(), &group_name, vdom, grp, refs) {
                consumed.mark(child_id);
            }
        }
    }
    matched_any
}

fn lower_bgp_peer_group_leaf(
    text: &str,
    group_name: &str,
    vdom: Option<&str>,
    grp: &mut BgpPeerGroup,
    refs: &mut Vec<StructureRef>,
) -> bool {
    if let Some(as_s) = text.strip_prefix("set remote-as ")
        && let Ok(asn) = as_s.trim().parse::<u32>()
    {
        grp.remote_as = Some(asn);
        return true;
    }
    if text == "set next-hop-self enable" {
        grp.next_hop_self = true;
        return true;
    }
    if text == "set next-hop-self disable" {
        grp.next_hop_self = false;
        return true;
    }
    if let Some(rm_rest) = text.strip_prefix("set route-map-in ") {
        let rm = scope_vdom_name(vdom, strip_quotes(rm_rest));
        if !rm.is_empty() {
            grp.import_policy = Some(rm.clone());
            refs.push(StructureRef {
                target: StructureId::new(StructureKind::RoutePolicy, &rm),
                context: format!("bgp neighbor-group {group_name} import_policy"),
                line_text: Some(format!("set route-map-in \"{rm}\"")),
            });
            return true;
        }
    }
    if let Some(rm_rest) = text.strip_prefix("set route-map-out ") {
        let rm = scope_vdom_name(vdom, strip_quotes(rm_rest));
        if !rm.is_empty() {
            grp.export_policy = Some(rm.clone());
            refs.push(StructureRef {
                target: StructureId::new(StructureKind::RoutePolicy, &rm),
                context: format!("bgp neighbor-group {group_name} export_policy"),
                line_text: Some(format!("set route-map-out \"{rm}\"")),
            });
            return true;
        }
    }
    false
}

fn lower_bgp_neighbors(
    tree: &Tree,
    section_id: NodeId,
    vdom: Option<&str>,
    bgp: &mut BgpProcess,
    refs: &mut Vec<StructureRef>,
    consumed: &mut ConsumedNodes,
) -> bool {
    let mut matched_any = false;
    for edit_id in tree.arena[section_id].children.iter() {
        let Some(edit_node) = tree.get(edit_id) else {
            continue;
        };
        let Some(rest) = edit_node.text.trim().strip_prefix("edit ") else {
            continue;
        };
        let Ok(peer_ip) = strip_quotes(rest).parse::<IpAddr>() else {
            continue;
        };
        let nbr = bgp
            .neighbors
            .entry(peer_ip)
            .or_insert_with(|| BgpNeighbor::new(peer_ip));
        matched_any = true;

        let children: Vec<NodeId> = tree.arena[edit_id].children.iter().collect();
        if children.is_empty() {
            consumed.mark(edit_id);
            continue;
        }
        for child_id in children {
            let Some(child) = tree.get(child_id) else {
                continue;
            };
            if !child.is_leaf() {
                continue;
            }
            if lower_bgp_neighbor_leaf(child.text.trim(), peer_ip, vdom, nbr, refs) {
                consumed.mark(child_id);
            }
        }
    }
    matched_any
}

fn lower_bgp_neighbor_leaf(
    text: &str,
    peer_ip: IpAddr,
    vdom: Option<&str>,
    nbr: &mut BgpNeighbor,
    refs: &mut Vec<StructureRef>,
) -> bool {
    if let Some(as_s) = text.strip_prefix("set remote-as ")
        && let Ok(asn) = as_s.trim().parse::<u32>()
    {
        nbr.remote_as = Some(asn);
        return true;
    }
    if let Some(desc) = text.strip_prefix("set description ") {
        nbr.description = Some(strip_quotes(desc).to_string());
        return true;
    }
    if let Some(src_rest) = text.strip_prefix("set update-source ") {
        let src = strip_quotes(src_rest);
        if !src.is_empty() {
            nbr.update_source = Some(src.to_string());
            refs.push(StructureRef {
                target: StructureId::new(StructureKind::Interface, src),
                context: format!("bgp neighbor {peer_ip} update_source"),
                line_text: Some(format!("set update-source \"{src}\"")),
            });
            return true;
        }
    }
    if text == "set ebgp-enforce-multihop enable" {
        if nbr.ebgp_multihop.is_none() {
            nbr.ebgp_multihop = Some(255);
        }
        return true;
    }
    if let Some(ttl_s) = text.strip_prefix("set ebgp-multihop-ttl ")
        && let Ok(ttl) = ttl_s.trim().parse::<u8>()
    {
        nbr.ebgp_multihop = Some(ttl);
        return true;
    }
    if text == "set next-hop-self enable" {
        nbr.next_hop_self = true;
        return true;
    }
    if text == "set next-hop-self disable" {
        nbr.next_hop_self = false;
        return true;
    }
    if text == "set route-reflector-client enable" {
        nbr.route_reflector_client = true;
        return true;
    }
    if matches!(
        text,
        "set send-community both" | "set send-community standard" | "set send-community extended"
    ) {
        nbr.send_community = true;
        return true;
    }
    if lower_bgp_neighbor_policy_leaf(text, peer_ip, vdom, nbr, refs) {
        return true;
    }
    lower_bgp_neighbor_advanced_leaf(text, nbr)
}

fn lower_bgp_neighbor_policy_leaf(
    text: &str,
    peer_ip: IpAddr,
    vdom: Option<&str>,
    nbr: &mut BgpNeighbor,
    refs: &mut Vec<StructureRef>,
) -> bool {
    if let Some(rm_rest) = text.strip_prefix("set route-map-in ") {
        let rm = scope_vdom_name(vdom, strip_quotes(rm_rest));
        if !rm.is_empty() {
            nbr.import_policy = Some(rm.clone());
            refs.push(StructureRef {
                target: StructureId::new(StructureKind::RoutePolicy, &rm),
                context: format!("bgp neighbor {peer_ip} import_policy"),
                line_text: Some(format!("set route-map-in \"{rm}\"")),
            });
            return true;
        }
    }
    if let Some(rm_rest) = text.strip_prefix("set route-map-out ") {
        let rm = scope_vdom_name(vdom, strip_quotes(rm_rest));
        if !rm.is_empty() {
            nbr.export_policy = Some(rm.clone());
            refs.push(StructureRef {
                target: StructureId::new(StructureKind::RoutePolicy, &rm),
                context: format!("bgp neighbor {peer_ip} export_policy"),
                line_text: Some(format!("set route-map-out \"{rm}\"")),
            });
            return true;
        }
    }
    if let Some(pl_rest) = text.strip_prefix("set prefix-list-in ") {
        let pl = scope_vdom_name(vdom, strip_quotes(pl_rest));
        if !pl.is_empty() {
            nbr.distribute_list_in = Some(pl.clone());
            refs.push(StructureRef {
                target: StructureId::new(StructureKind::PrefixList, &pl),
                context: format!("bgp neighbor {peer_ip} prefix_list_in"),
                line_text: Some(format!("set prefix-list-in \"{pl}\"")),
            });
            return true;
        }
    }
    if let Some(pl_rest) = text.strip_prefix("set prefix-list-out ") {
        let pl = scope_vdom_name(vdom, strip_quotes(pl_rest));
        if !pl.is_empty() {
            nbr.distribute_list_out = Some(pl.clone());
            refs.push(StructureRef {
                target: StructureId::new(StructureKind::PrefixList, &pl),
                context: format!("bgp neighbor {peer_ip} prefix_list_out"),
                line_text: Some(format!("set prefix-list-out \"{pl}\"")),
            });
            return true;
        }
    }
    if let Some(grp_rest) = text.strip_prefix("set neighbor-group ") {
        let grp = strip_quotes(grp_rest);
        if !grp.is_empty() {
            nbr.peer_group = Some(grp.to_string());
            return true;
        }
    }
    false
}

fn lower_bgp_neighbor_advanced_leaf(text: &str, nbr: &mut BgpNeighbor) -> bool {
    if text == "set default-originate enable" {
        nbr.default_originate = true;
        return true;
    }
    if let Some(rm_rest) = text.strip_prefix("set default-originate-routemap ") {
        let rm = strip_quotes(rm_rest);
        if !rm.is_empty() {
            nbr.default_originate = true;
            nbr.default_originate_route_map = Some(rm.to_string());
            return true;
        }
    }
    if let Some(las_s) = text.strip_prefix("set local-as ")
        && let Ok(asn) = las_s.trim().parse::<u32>()
    {
        nbr.local_as = Some(asn);
        return true;
    }
    if text == "set local-as-no-prepend enable" {
        nbr.local_as_no_prepend = true;
        return true;
    }
    if text == "set local-as-replace-as enable" {
        nbr.local_as_replace_as = true;
        return true;
    }
    if let Some(n_s) = text.strip_prefix("set allowas-in ")
        && let Ok(n) = n_s.trim().parse::<u8>()
    {
        nbr.allowas_in = Some(n);
        return true;
    }
    if text == "set remove-private-as enable" {
        nbr.remove_private_as = true;
        return true;
    }
    if let Some(w_s) = text.strip_prefix("set weight ")
        && let Ok(w) = w_s.trim().parse::<u32>()
    {
        nbr.weight = Some(w);
        return true;
    }
    if text == "set shutdown enable" {
        nbr.enabled = false;
        return true;
    }
    if text == "set shutdown disable" {
        nbr.enabled = true;
        return true;
    }
    if text == "set activate enable" {
        nbr.activated = Some(true);
        return true;
    }
    if text == "set activate disable" {
        nbr.activated = Some(false);
        return true;
    }
    false
}

fn lower_bgp_networks(
    tree: &Tree,
    section_id: NodeId,
    is_v6: bool,
    bgp: &mut BgpProcess,
    consumed: &mut ConsumedNodes,
) -> bool {
    let mut matched_any = false;
    for edit_id in tree.arena[section_id].children.iter() {
        let Some(edit_node) = tree.get(edit_id) else {
            continue;
        };
        if !edit_node.text.trim().starts_with("edit ") {
            continue;
        }
        for child_id in tree.arena[edit_id].children.iter() {
            let Some(child) = tree.get(child_id) else {
                continue;
            };
            if !child.is_leaf() {
                continue;
            }
            let text = child.text.trim();
            if !is_v6 && let Some(v4) = parse_fortios_ipv4(text, "set prefix ") {
                bgp.networks.push(IpPrefix::V4(v4));
                consumed.mark(child_id);
                matched_any = true;
            } else if is_v6
                && let Some(rest) = text.strip_prefix("set prefix6 ")
                && let Ok(v6) = rest.trim().parse::<Ipv6Prefix>()
            {
                bgp.networks.push(IpPrefix::V6(v6));
                consumed.mark(child_id);
                matched_any = true;
            }
        }
    }
    matched_any
}

fn lower_bgp_aggregates(
    tree: &Tree,
    section_id: NodeId,
    bgp: &mut BgpProcess,
    consumed: &mut ConsumedNodes,
) -> bool {
    let mut matched_any = false;
    for edit_id in tree.arena[section_id].children.iter() {
        let Some(edit_node) = tree.get(edit_id) else {
            continue;
        };
        if !edit_node.text.trim().starts_with("edit ") {
            continue;
        }
        let mut prefix: Option<IpPrefix> = None;
        let mut summary_only = false;
        let mut matched_ids = Vec::new();
        for child_id in tree.arena[edit_id].children.iter() {
            let Some(child) = tree.get(child_id) else {
                continue;
            };
            if !child.is_leaf() {
                continue;
            }
            let text = child.text.trim();
            if let Some(v4) = parse_fortios_ipv4(text, "set prefix ") {
                prefix = Some(IpPrefix::V4(v4));
                matched_ids.push(child_id);
            } else if text == "set summary-only enable" {
                summary_only = true;
                matched_ids.push(child_id);
            }
        }
        if let Some(prefix) = prefix {
            bgp.aggregates.push(BgpAggregate {
                prefix,
                summary_only,
                aggregator: None,
                attribute_policy: None,
            });
            for id in matched_ids {
                consumed.mark(id);
            }
            matched_any = true;
        }
    }
    matched_any
}

fn lower_bgp_redistribute(
    tree: &Tree,
    section_id: NodeId,
    proto: &str,
    vdom: Option<&str>,
    bgp: &mut BgpProcess,
    refs: &mut Vec<StructureRef>,
    consumed: &mut ConsumedNodes,
) -> bool {
    if !matches!(proto, "connected" | "static" | "ospf") {
        return false;
    }
    let mut enabled = false;
    let mut policy: Option<String> = None;
    let mut matched_ids = Vec::new();

    for child_id in tree.arena[section_id].children.iter() {
        let Some(child) = tree.get(child_id) else {
            continue;
        };
        if !child.is_leaf() {
            continue;
        }
        let text = child.text.trim();
        if text == "set status enable" {
            enabled = true;
            matched_ids.push(child_id);
        } else if text == "set status disable" {
            enabled = false;
            matched_ids.push(child_id);
        } else if let Some(rm_rest) = text.strip_prefix("set route-map ") {
            let rm = scope_vdom_name(vdom, strip_quotes(rm_rest));
            if !rm.is_empty() {
                policy = Some(rm);
                matched_ids.push(child_id);
            }
        }
    }

    if matched_ids.is_empty() {
        return false;
    }
    for id in matched_ids {
        consumed.mark(id);
    }
    if enabled {
        if let Some(rm) = &policy {
            refs.push(StructureRef {
                target: StructureId::new(StructureKind::RoutePolicy, rm),
                context: format!("bgp redistribute {proto}"),
                line_text: Some(format!("set route-map \"{rm}\"")),
            });
        }
        match proto {
            "connected" => {
                bgp.redistribute_connected = true;
                bgp.redistribute_connected_policy = policy;
            }
            "static" => {
                bgp.redistribute_static = true;
                bgp.redistribute_static_policy = policy;
            }
            "ospf" => {
                bgp.redistribute_ospf = true;
                bgp.redistribute_ospf_policy = policy;
            }
            _ => {}
        }
    }
    true
}

fn lower_router_ospf(
    tree: &Tree,
    node_id: NodeId,
    vdom: Option<&str>,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let mut ospf = OspfProcess::new("default");
    if let Some(v) = vdom {
        ospf.vrf = v.to_string();
    }
    let mut saw_any = false;

    for child_id in tree.arena[node_id].children.iter() {
        let Some(child) = tree.get(child_id) else {
            continue;
        };
        let text = child.text.trim();
        let matched = if child.is_leaf() {
            lower_ospf_root_leaf(text, &mut ospf) && {
                consumed.mark(child_id);
                true
            }
        } else {
            lower_ospf_sub_block(tree, child_id, text, &mut ospf, consumed)
        };
        saw_any |= matched;
    }

    if saw_any {
        model.routing.ospf_processes.push(ospf);
    }
}

fn lower_ospf_root_leaf(text: &str, ospf: &mut OspfProcess) -> bool {
    if let Some(rid_s) = text.strip_prefix("set router-id ")
        && let Ok(rid) = rid_s.trim().parse::<Ipv4Addr>()
    {
        ospf.router_id = Some(rid);
        return true;
    }
    if let Some(pass_rest) = text.strip_prefix("set passive-interface ") {
        let ifaces = split_quoted_tokens(pass_rest);
        if !ifaces.is_empty() {
            ospf.passive_interfaces.extend(ifaces);
            return true;
        }
    }
    false
}

fn lower_ospf_sub_block(
    tree: &Tree,
    child_id: NodeId,
    text: &str,
    ospf: &mut OspfProcess,
    consumed: &mut ConsumedNodes,
) -> bool {
    match text {
        "config area" => lower_ospf_areas(tree, child_id, ospf, consumed),
        "config ospf-interface" => lower_ospf_interfaces(tree, child_id, ospf, consumed),
        "config network" => lower_ospf_networks(tree, child_id, ospf, consumed),
        _ => text
            .strip_prefix("config redistribute ")
            .is_some_and(|proto_rest| {
                lower_ospf_redistribute(tree, child_id, strip_quotes(proto_rest), ospf, consumed)
            }),
    }
}

fn lower_ospf_areas(
    tree: &Tree,
    section_id: NodeId,
    ospf: &mut OspfProcess,
    consumed: &mut ConsumedNodes,
) -> bool {
    let mut matched_any = false;
    for edit_id in tree.arena[section_id].children.iter() {
        let Some(edit_node) = tree.get(edit_id) else {
            continue;
        };
        let Some(rest) = edit_node.text.trim().strip_prefix("edit ") else {
            continue;
        };
        let Some(area_id) = parse_ospf_area(strip_quotes(rest)) else {
            continue;
        };
        let area = ospf.areas.entry(area_id).or_insert(OspfArea {
            id: area_id,
            stub: false,
            nssa: false,
        });
        matched_any = true;

        let children: Vec<NodeId> = tree.arena[edit_id].children.iter().collect();
        if children.is_empty() {
            consumed.mark(edit_id);
            continue;
        }
        for child_id in children {
            let Some(child) = tree.get(child_id) else {
                continue;
            };
            if !child.is_leaf() {
                continue;
            }
            match child.text.trim() {
                "set type stub" => {
                    area.stub = true;
                    area.nssa = false;
                    consumed.mark(child_id);
                }
                "set type nssa" => {
                    area.nssa = true;
                    area.stub = false;
                    consumed.mark(child_id);
                }
                "set type regular" => {
                    area.stub = false;
                    area.nssa = false;
                    consumed.mark(child_id);
                }
                _ => {}
            }
        }
    }
    matched_any
}

fn lower_ospf_interfaces(
    tree: &Tree,
    section_id: NodeId,
    ospf: &mut OspfProcess,
    consumed: &mut ConsumedNodes,
) -> bool {
    let mut matched_any = false;
    for edit_id in tree.arena[section_id].children.iter() {
        let Some(edit_node) = tree.get(edit_id) else {
            continue;
        };
        if !edit_node.text.trim().starts_with("edit ") {
            continue;
        }
        let mut iface_name: Option<String> = None;
        let mut cost: Option<u32> = None;
        let mut area: Option<u32> = None;
        let mut matched_ids = Vec::new();

        for child_id in tree.arena[edit_id].children.iter() {
            let Some(child) = tree.get(child_id) else {
                continue;
            };
            if !child.is_leaf() {
                continue;
            }
            let text = child.text.trim();
            if let Some(if_rest) = text.strip_prefix("set interface ") {
                let name = strip_quotes(if_rest);
                if !name.is_empty() {
                    iface_name = Some(name.to_string());
                    matched_ids.push(child_id);
                }
            } else if let Some(c_s) = text.strip_prefix("set cost ")
                && let Ok(c) = c_s.trim().parse::<u32>()
            {
                cost = Some(c);
                matched_ids.push(child_id);
            } else if let Some(a_rest) = text.strip_prefix("set area ")
                && let Some(a) = parse_ospf_area(strip_quotes(a_rest))
            {
                area = Some(a);
                matched_ids.push(child_id);
            }
        }

        if let Some(iface) = iface_name
            && (cost.is_some() || area.is_some())
        {
            if let Some(c) = cost {
                ospf.interface_costs.insert(iface.clone(), c);
            }
            if let Some(a) = area {
                ospf.interface_areas.insert(iface, a);
            }
            for id in matched_ids {
                consumed.mark(id);
            }
            matched_any = true;
        }
    }
    matched_any
}

fn lower_ospf_networks(
    tree: &Tree,
    section_id: NodeId,
    ospf: &mut OspfProcess,
    consumed: &mut ConsumedNodes,
) -> bool {
    let mut matched_any = false;
    for edit_id in tree.arena[section_id].children.iter() {
        let Some(edit_node) = tree.get(edit_id) else {
            continue;
        };
        if !edit_node.text.trim().starts_with("edit ") {
            continue;
        }
        let mut prefix: Option<Ipv4Prefix> = None;
        let mut area: Option<u32> = None;
        let mut matched_ids = Vec::new();

        for child_id in tree.arena[edit_id].children.iter() {
            let Some(child) = tree.get(child_id) else {
                continue;
            };
            if !child.is_leaf() {
                continue;
            }
            let text = child.text.trim();
            if let Some(pfx) = parse_fortios_ipv4(text, "set prefix ") {
                prefix = Some(pfx);
                matched_ids.push(child_id);
            } else if let Some(a_rest) = text.strip_prefix("set area ")
                && let Some(a) = parse_ospf_area(strip_quotes(a_rest))
            {
                area = Some(a);
                matched_ids.push(child_id);
            }
        }

        if let Some(prefix) = prefix {
            let eff_area = area.unwrap_or(0);
            ospf.areas.entry(eff_area).or_insert(OspfArea {
                id: eff_area,
                stub: false,
                nssa: false,
            });
            ospf.networks.push(OspfNetwork {
                prefix,
                area: eff_area,
            });
            if area.is_some() {
                for id in matched_ids {
                    consumed.mark(id);
                }
                matched_any = true;
            }
        }
    }
    matched_any
}

fn lower_ospf_redistribute(
    tree: &Tree,
    section_id: NodeId,
    proto: &str,
    ospf: &mut OspfProcess,
    consumed: &mut ConsumedNodes,
) -> bool {
    if !matches!(proto, "connected" | "static") {
        return false;
    }
    let mut enabled = false;
    let mut matched_ids = Vec::new();
    for child_id in tree.arena[section_id].children.iter() {
        let Some(child) = tree.get(child_id) else {
            continue;
        };
        if !child.is_leaf() {
            continue;
        }
        match child.text.trim() {
            "set status enable" => {
                enabled = true;
                matched_ids.push(child_id);
            }
            "set status disable" => {
                enabled = false;
                matched_ids.push(child_id);
            }
            _ => {}
        }
    }
    if matched_ids.is_empty() {
        return false;
    }
    for id in matched_ids {
        consumed.mark(id);
    }
    if enabled {
        match proto {
            "connected" => ospf.redistribute_connected = true,
            "static" => ospf.redistribute_static = true,
            _ => {}
        }
    }
    true
}

// ---------------------------------------------------------------------------
// Emission helpers
// ---------------------------------------------------------------------------

fn emit_interfaces(
    tree: &mut Tree,
    interfaces: &BTreeMap<String, NeutralInterface>,
) -> Result<(), RenderError> {
    if interfaces.is_empty() {
        return Ok(());
    }
    let mut agg_members: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for iface in interfaces.values() {
        if let Some(parent) = iface.bundle_id()
            && iface.native_vlan().is_none()
            && iface.tunnel.is_none()
            && interfaces.contains_key(parent)
        {
            agg_members
                .entry(parent)
                .or_default()
                .push(iface.name.as_str());
        }
    }

    let section = tree.add_child(tree.root, "config system interface", false, false)?;
    for iface in interfaces.values() {
        let edit = tree.add_child(section, &format!("edit \"{}\"", iface.name), false, false)?;
        if let Some(vrf) = iface.vrf() {
            tree.add_child(edit, &format!("set vdom \"{vrf}\""), false, false)?;
        }
        if iface.tunnel.is_some() {
            tree.add_child(edit, "set type tunnel", false, false)?;
        } else if let Some(members) = agg_members.get(iface.name.as_str()) {
            tree.add_child(edit, "set type aggregate", false, false)?;
            tree.add_child(
                edit,
                &format!("set member {}", format_quoted_list(members.iter().copied())),
                false,
                false,
            )?;
        }
        if let Some(vid) = iface.native_vlan() {
            tree.add_child(edit, &format!("set vlanid {vid}"), false, false)?;
        }
        if let Some(parent) = iface.bundle_id()
            && (iface.native_vlan().is_some()
                || iface.tunnel.is_some()
                || !interfaces.contains_key(parent))
        {
            tree.add_child(edit, &format!("set interface \"{parent}\""), false, false)?;
        }
        if let Some(primary) = iface.ipv4_addresses().first() {
            tree.add_child(
                edit,
                &format!("set ip {} {}", primary.addr(), primary.mask()),
                false,
                false,
            )?;
        }
        if iface.ipv4_addresses().len() > 1 {
            tree.add_child(edit, "set secondary-IP enable", false, false)?;
            let sec = tree.add_child(edit, "config secondaryip", false, false)?;
            for (idx, extra) in iface.ipv4_addresses().iter().skip(1).enumerate() {
                let sec_edit = tree.add_child(sec, &format!("edit {}", idx + 1), false, false)?;
                tree.add_child(
                    sec_edit,
                    &format!("set ip {} {}", extra.addr(), extra.mask()),
                    false,
                    false,
                )?;
            }
        }
        emit_interface_ipv6(tree, edit, iface.ipv6_addresses())?;
        if let Some(desc) = &iface.description {
            tree.add_child(edit, &format!("set description \"{desc}\""), false, false)?;
        }
        if let Some(mtu) = iface.mtu {
            tree.add_child(edit, &format!("set mtu {mtu}"), false, false)?;
        }
        if !iface.enabled {
            tree.add_child(edit, "set status down", false, false)?;
        }
    }
    Ok(())
}

fn emit_interface_ipv6(
    tree: &mut Tree,
    edit: NodeId,
    ipv6_addresses: &[Ipv6Prefix],
) -> Result<(), RenderError> {
    if ipv6_addresses.is_empty() {
        return Ok(());
    }
    let ipv6_sec = tree.add_child(edit, "config ipv6", false, false)?;
    if let Some(primary) = ipv6_addresses.first() {
        tree.add_child(
            ipv6_sec,
            &format!("set ip6-address {primary}"),
            false,
            false,
        )?;
    }
    if ipv6_addresses.len() > 1 {
        let extra_sec = tree.add_child(ipv6_sec, "config ip6-extra-addr", false, false)?;
        for (idx, extra) in ipv6_addresses.iter().skip(1).enumerate() {
            let extra_edit =
                tree.add_child(extra_sec, &format!("edit {}", idx + 1), false, false)?;
            tree.add_child(extra_edit, &format!("set prefix {extra}"), false, false)?;
        }
    }
    Ok(())
}

fn emit_firewall_object_groups(
    tree: &mut Tree,
    groups: &hier_config_ir::CatalogMap<NetworkObjectGroup>,
) -> Result<(), RenderError> {
    let wildcard_fqdn_groups: Vec<&NetworkObjectGroup> = groups
        .values()
        .map(std::sync::Arc::as_ref)
        .filter(|g| {
            g.prefixes.is_empty()
                && g.nested_groups.is_empty()
                && !g.fqdns.is_empty()
                && g.fqdns.iter().all(|f| f.starts_with("*."))
        })
        .collect();
    let addr_groups: Vec<&NetworkObjectGroup> = groups
        .values()
        .map(std::sync::Arc::as_ref)
        .filter(|g| {
            (!g.prefixes.is_empty() || g.nested_groups.is_empty())
                && !(g.prefixes.is_empty()
                    && g.nested_groups.is_empty()
                    && !g.fqdns.is_empty()
                    && g.fqdns.iter().all(|f| f.starts_with("*.")))
        })
        .collect();
    if !addr_groups.is_empty() {
        let section = tree.add_child(tree.root, "config firewall address", false, false)?;
        for group in addr_groups {
            let edit =
                tree.add_child(section, &format!("edit \"{}\"", group.name), false, false)?;
            if !group.prefixes.is_empty() {
                tree.add_child(edit, "set type ipmask", false, false)?;
                for pfx in &group.prefixes {
                    tree.add_child(
                        edit,
                        &format!("set subnet {} {}", pfx.addr(), pfx.mask()),
                        false,
                        false,
                    )?;
                }
            } else if !group.fqdns.is_empty() {
                tree.add_child(edit, "set type fqdn", false, false)?;
                for fqdn in &group.fqdns {
                    tree.add_child(edit, &format!("set fqdn \"{fqdn}\""), false, false)?;
                }
            }
        }
    }
    if !wildcard_fqdn_groups.is_empty() {
        let section = tree.add_child(
            tree.root,
            "config firewall wildcard-fqdn custom",
            false,
            false,
        )?;
        for group in wildcard_fqdn_groups {
            let edit =
                tree.add_child(section, &format!("edit \"{}\"", group.name), false, false)?;
            for fqdn in &group.fqdns {
                tree.add_child(edit, &format!("set wildcard-fqdn \"{fqdn}\""), false, false)?;
            }
        }
    }

    let nested_groups: Vec<&NetworkObjectGroup> = groups
        .values()
        .map(std::sync::Arc::as_ref)
        .filter(|g| !g.nested_groups.is_empty())
        .collect();
    if !nested_groups.is_empty() {
        let section = tree.add_child(tree.root, "config firewall addrgrp", false, false)?;
        for group in nested_groups {
            let edit =
                tree.add_child(section, &format!("edit \"{}\"", group.name), false, false)?;
            let refs: Vec<&str> = group.nested_groups.iter().map(String::as_str).collect();
            tree.add_child(
                edit,
                &format!("set member {}", format_quoted_list(refs)),
                false,
                false,
            )?;
        }
    }

    Ok(())
}

fn emit_router_bgp(tree: &mut Tree, processes: &[BgpProcess]) -> Result<(), RenderError> {
    for bgp in processes {
        let section = tree.add_child(tree.root, "config router bgp", false, false)?;
        tree.add_child(section, &format!("set as {}", bgp.local_as), false, false)?;
        if let Some(rid) = bgp.router_id {
            tree.add_child(section, &format!("set router-id {rid}"), false, false)?;
        }
        emit_bgp_neighbors(tree, section, &bgp.neighbors)?;
        emit_bgp_networks(tree, section, &bgp.networks)?;
        emit_bgp_aggregates(tree, section, &bgp.aggregates)?;
        emit_bgp_redistribute(tree, section, bgp)?;
    }
    Ok(())
}

fn emit_bgp_neighbors(
    tree: &mut Tree,
    parent: NodeId,
    neighbors: &BTreeMap<IpAddr, BgpNeighbor>,
) -> Result<(), RenderError> {
    if neighbors.is_empty() {
        return Ok(());
    }
    let section = tree.add_child(parent, "config neighbor", false, false)?;
    for nbr in neighbors.values() {
        let edit = tree.add_child(section, &format!("edit \"{}\"", nbr.peer_ip), false, false)?;
        if let Some(ras) = nbr.remote_as {
            tree.add_child(edit, &format!("set remote-as {ras}"), false, false)?;
        }
        if let Some(desc) = &nbr.description {
            tree.add_child(edit, &format!("set description \"{desc}\""), false, false)?;
        }
        if let Some(src) = &nbr.update_source {
            tree.add_child(edit, &format!("set update-source \"{src}\""), false, false)?;
        }
        if let Some(ttl) = nbr.ebgp_multihop {
            if ttl == 255 {
                tree.add_child(edit, "set ebgp-enforce-multihop enable", false, false)?;
            } else {
                tree.add_child(edit, &format!("set ebgp-multihop-ttl {ttl}"), false, false)?;
            }
        }
        if nbr.next_hop_self {
            tree.add_child(edit, "set next-hop-self enable", false, false)?;
        }
        if nbr.route_reflector_client {
            tree.add_child(edit, "set route-reflector-client enable", false, false)?;
        }
        if nbr.send_community {
            tree.add_child(edit, "set send-community both", false, false)?;
        }
        if let Some(rm) = &nbr.import_policy {
            tree.add_child(edit, &format!("set route-map-in \"{rm}\""), false, false)?;
        }
        if let Some(rm) = &nbr.export_policy {
            tree.add_child(edit, &format!("set route-map-out \"{rm}\""), false, false)?;
        }
        emit_bgp_neighbor_advanced(tree, edit, nbr)?;
    }
    Ok(())
}

fn emit_bgp_neighbor_advanced(
    tree: &mut Tree,
    edit: NodeId,
    nbr: &BgpNeighbor,
) -> Result<(), RenderError> {
    if nbr.default_originate {
        tree.add_child(edit, "set default-originate enable", false, false)?;
    }
    if let Some(rm) = &nbr.default_originate_route_map {
        tree.add_child(
            edit,
            &format!("set default-originate-routemap \"{rm}\""),
            false,
            false,
        )?;
    }
    if let Some(las) = nbr.local_as {
        tree.add_child(edit, &format!("set local-as {las}"), false, false)?;
    }
    if nbr.local_as_no_prepend {
        tree.add_child(edit, "set local-as-no-prepend enable", false, false)?;
    }
    if nbr.local_as_replace_as {
        tree.add_child(edit, "set local-as-replace-as enable", false, false)?;
    }
    if let Some(n) = nbr.allowas_in {
        tree.add_child(edit, &format!("set allowas-in {n}"), false, false)?;
    }
    if nbr.remove_private_as {
        tree.add_child(edit, "set remove-private-as enable", false, false)?;
    }
    if let Some(w) = nbr.weight {
        tree.add_child(edit, &format!("set weight {w}"), false, false)?;
    }
    if !nbr.enabled {
        tree.add_child(edit, "set shutdown enable", false, false)?;
    }
    if let Some(act) = nbr.activated {
        let state = if act { "enable" } else { "disable" };
        tree.add_child(edit, &format!("set activate {state}"), false, false)?;
    }
    Ok(())
}

fn emit_bgp_networks(
    tree: &mut Tree,
    parent: NodeId,
    networks: &[IpPrefix],
) -> Result<(), RenderError> {
    let v4: Vec<Ipv4Prefix> = networks
        .iter()
        .filter_map(|p| match *p {
            IpPrefix::V4(v4) => Some(v4),
            IpPrefix::V6(_) => None,
        })
        .collect();
    if !v4.is_empty() {
        let section = tree.add_child(parent, "config network", false, false)?;
        for (idx, pfx) in v4.into_iter().enumerate() {
            let edit = tree.add_child(section, &format!("edit {}", idx + 1), false, false)?;
            tree.add_child(
                edit,
                &format!("set prefix {} {}", pfx.addr(), pfx.mask()),
                false,
                false,
            )?;
        }
    }
    let v6: Vec<Ipv6Prefix> = networks
        .iter()
        .filter_map(|p| match *p {
            IpPrefix::V6(v6) => Some(v6),
            IpPrefix::V4(_) => None,
        })
        .collect();
    if !v6.is_empty() {
        let section = tree.add_child(parent, "config network6", false, false)?;
        for (idx, pfx) in v6.into_iter().enumerate() {
            let edit = tree.add_child(section, &format!("edit {}", idx + 1), false, false)?;
            tree.add_child(edit, &format!("set prefix6 {pfx}"), false, false)?;
        }
    }
    Ok(())
}

fn emit_bgp_aggregates(
    tree: &mut Tree,
    parent: NodeId,
    aggregates: &[BgpAggregate],
) -> Result<(), RenderError> {
    if aggregates.is_empty() {
        return Ok(());
    }
    let section = tree.add_child(parent, "config aggregate-address", false, false)?;
    for (idx, agg) in aggregates.iter().enumerate() {
        let edit = tree.add_child(section, &format!("edit {}", idx + 1), false, false)?;
        if let IpPrefix::V4(v4) = agg.prefix {
            tree.add_child(
                edit,
                &format!("set prefix {} {}", v4.addr(), v4.mask()),
                false,
                false,
            )?;
        }
        if agg.summary_only {
            tree.add_child(edit, "set summary-only enable", false, false)?;
        }
    }
    Ok(())
}

fn emit_bgp_redistribute(
    tree: &mut Tree,
    parent: NodeId,
    bgp: &BgpProcess,
) -> Result<(), RenderError> {
    for (enabled, proto, policy) in [
        (
            bgp.redistribute_connected,
            "connected",
            &bgp.redistribute_connected_policy,
        ),
        (
            bgp.redistribute_static,
            "static",
            &bgp.redistribute_static_policy,
        ),
        (bgp.redistribute_ospf, "ospf", &bgp.redistribute_ospf_policy),
    ] {
        if enabled {
            let sec = tree.add_child(
                parent,
                &format!("config redistribute \"{proto}\""),
                false,
                false,
            )?;
            tree.add_child(sec, "set status enable", false, false)?;
            if let Some(rm) = policy {
                tree.add_child(sec, &format!("set route-map \"{rm}\""), false, false)?;
            }
        }
    }
    Ok(())
}

fn emit_router_ospf(tree: &mut Tree, processes: &[OspfProcess]) -> Result<(), RenderError> {
    for ospf in processes {
        let section = tree.add_child(tree.root, "config router ospf", false, false)?;
        if let Some(rid) = ospf.router_id {
            tree.add_child(section, &format!("set router-id {rid}"), false, false)?;
        }
        if !ospf.passive_interfaces.is_empty() {
            let refs: Vec<&str> = ospf.passive_interfaces.iter().map(String::as_str).collect();
            tree.add_child(
                section,
                &format!("set passive-interface {}", format_quoted_list(refs)),
                false,
                false,
            )?;
        }
        emit_ospf_areas(tree, section, &ospf.areas)?;
        emit_ospf_interfaces(tree, section, ospf)?;
        emit_ospf_networks(tree, section, &ospf.networks)?;
        if ospf.redistribute_connected {
            let sec = tree.add_child(section, "config redistribute \"connected\"", false, false)?;
            tree.add_child(sec, "set status enable", false, false)?;
        }
        if ospf.redistribute_static {
            let sec = tree.add_child(section, "config redistribute \"static\"", false, false)?;
            tree.add_child(sec, "set status enable", false, false)?;
        }
    }
    Ok(())
}

fn emit_ospf_areas(
    tree: &mut Tree,
    section: NodeId,
    areas: &BTreeMap<u32, OspfArea>,
) -> Result<(), RenderError> {
    if areas.is_empty() {
        return Ok(());
    }
    let area_sec = tree.add_child(section, "config area", false, false)?;
    for area in areas.values() {
        let edit = tree.add_child(
            area_sec,
            &format!("edit {}", format_ospf_area_dotted(area.id)),
            false,
            false,
        )?;
        if area.stub {
            tree.add_child(edit, "set type stub", false, false)?;
        } else if area.nssa {
            tree.add_child(edit, "set type nssa", false, false)?;
        }
    }
    Ok(())
}

fn emit_ospf_interfaces(
    tree: &mut Tree,
    section: NodeId,
    ospf: &OspfProcess,
) -> Result<(), RenderError> {
    let ospf_ifaces: BTreeSet<&str> = ospf
        .interface_costs
        .keys()
        .chain(ospf.interface_areas.keys())
        .map(String::as_str)
        .collect();
    if ospf_ifaces.is_empty() {
        return Ok(());
    }
    let if_sec = tree.add_child(section, "config ospf-interface", false, false)?;
    for iface in ospf_ifaces {
        let edit = tree.add_child(if_sec, &format!("edit \"{iface}\""), false, false)?;
        tree.add_child(edit, &format!("set interface \"{iface}\""), false, false)?;
        if let Some(&cost) = ospf.interface_costs.get(iface) {
            tree.add_child(edit, &format!("set cost {cost}"), false, false)?;
        }
        if let Some(&area) = ospf.interface_areas.get(iface) {
            tree.add_child(
                edit,
                &format!("set area {}", format_ospf_area_dotted(area)),
                false,
                false,
            )?;
        }
    }
    Ok(())
}

fn emit_ospf_networks(
    tree: &mut Tree,
    section: NodeId,
    networks: &[OspfNetwork],
) -> Result<(), RenderError> {
    if networks.is_empty() {
        return Ok(());
    }
    let net_sec = tree.add_child(section, "config network", false, false)?;
    for (idx, net) in networks.iter().enumerate() {
        let edit = tree.add_child(net_sec, &format!("edit {}", idx + 1), false, false)?;
        tree.add_child(
            edit,
            &format!("set prefix {} {}", net.prefix.addr(), net.prefix.mask()),
            false,
            false,
        )?;
        tree.add_child(
            edit,
            &format!("set area {}", format_ospf_area_dotted(net.area)),
            false,
            false,
        )?;
    }
    Ok(())
}

fn emit_static_routes(tree: &mut Tree, routes: &[StaticRoute]) -> Result<(), RenderError> {
    let v4_routes: Vec<&StaticRoute> = routes.iter().filter(|r| r.prefix.is_ipv4()).collect();
    if !v4_routes.is_empty() {
        let section = tree.add_child(tree.root, "config router static", false, false)?;
        for (idx, route) in v4_routes.into_iter().enumerate() {
            let edit_num = idx + 1;
            let edit = tree.add_child(section, &format!("edit {edit_num}"), false, false)?;
            if let IpPrefix::V4(v4) = route.prefix {
                tree.add_child(
                    edit,
                    &format!("set dst {} {}", v4.addr(), v4.mask()),
                    false,
                    false,
                )?;
            }
            emit_route_next_hop(tree, edit, route)?;
        }
    }

    let v6_routes: Vec<&StaticRoute> = routes.iter().filter(|r| r.prefix.is_ipv6()).collect();
    if !v6_routes.is_empty() {
        let section = tree.add_child(tree.root, "config router static6", false, false)?;
        for (idx, route) in v6_routes.into_iter().enumerate() {
            let edit_num = idx + 1;
            let edit = tree.add_child(section, &format!("edit {edit_num}"), false, false)?;
            tree.add_child(edit, &format!("set dst {}", route.prefix), false, false)?;
            emit_route_next_hop(tree, edit, route)?;
        }
    }

    Ok(())
}

fn emit_route_next_hop(
    tree: &mut Tree,
    edit: NodeId,
    route: &StaticRoute,
) -> Result<(), RenderError> {
    match &route.next_hop {
        StaticRouteNextHop::Ip { address } => {
            tree.add_child(edit, &format!("set gateway {address}"), false, false)?;
        }
        StaticRouteNextHop::Interface { interface } => {
            tree.add_child(edit, &format!("set device \"{interface}\""), false, false)?;
        }
        StaticRouteNextHop::InterfaceAndIp { interface, address } => {
            tree.add_child(edit, &format!("set gateway {address}"), false, false)?;
            tree.add_child(edit, &format!("set device \"{interface}\""), false, false)?;
        }
        StaticRouteNextHop::Discard => {
            tree.add_child(edit, "set blackhole enable", false, false)?;
        }
        StaticRouteNextHop::NextVrf { .. } => {
            return Err(RenderError::UnsupportedFeature {
                platform: Platform::FortinetFortios,
                feature: "static_route.next_vrf".to_string(),
            });
        }
    }
    if let Some(ad) = route.admin_distance {
        tree.add_child(edit, &format!("set distance {ad}"), false, false)?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Prefix-list, route-map, IPsec VPN, SD-WAN, PBR, and FortiOS 7.4+ lowering/emit
// ---------------------------------------------------------------------------

fn lower_router_prefix_list(
    tree: &Tree,
    node_id: NodeId,
    is_v6: bool,
    vdom: Option<&str>,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    for edit_id in tree.arena[node_id].children.iter() {
        let Some(edit_node) = tree.get(edit_id) else {
            continue;
        };
        let Some(rest) = edit_node.text.trim().strip_prefix("edit ") else {
            continue;
        };
        let raw_name = strip_quotes(rest);
        if raw_name.is_empty() {
            continue;
        }
        let name = scope_vdom_name(vdom, raw_name);
        let mut pl = PrefixList {
            name: name.clone(),
            entries: Vec::new(),
        };
        let mut saw_rule = false;

        for sub_id in tree.arena[edit_id].children.iter() {
            let Some(sub) = tree.get(sub_id) else {
                continue;
            };
            if sub.text.trim() != "config rule" {
                continue;
            }
            for rule_id in tree.arena[sub_id].children.iter() {
                let Some(rule_node) = tree.get(rule_id) else {
                    continue;
                };
                let Some(seq_rest) = rule_node.text.trim().strip_prefix("edit ") else {
                    continue;
                };
                let seq = strip_quotes(seq_rest).parse::<u32>().ok();
                if let Some(entry) = lower_prefix_list_rule(tree, rule_id, seq, is_v6, consumed) {
                    pl.entries.push(entry);
                    saw_rule = true;
                }
            }
        }

        if saw_rule || tree.arena[edit_id].children.is_empty() {
            model
                .defined_structures_mut()
                .insert(StructureId::new(StructureKind::PrefixList, &name));
            model.policy_mut().prefix_lists.insert(name, pl);
        }
    }
}

struct PrefixListRuleDraft {
    action: AclAction,
    prefix: Option<IpPrefix>,
    min_prefix_len: Option<u8>,
    max_prefix_len: Option<u8>,
}

fn lower_prefix_list_rule_leaf(text: &str, is_v6: bool, draft: &mut PrefixListRuleDraft) -> bool {
    if let Some(act_s) = text.strip_prefix("set action ") {
        return match strip_quotes(act_s) {
            "permit" => {
                draft.action = AclAction::Permit;
                true
            }
            "deny" => {
                draft.action = AclAction::Deny;
                true
            }
            _ => false,
        };
    }
    if let Some(pfx_rest) = text
        .strip_prefix("set prefix ")
        .or_else(|| text.strip_prefix("set prefix6 "))
    {
        if let Some(pfx) = parse_fortios_prefix_list_target(text, pfx_rest, is_v6) {
            draft.prefix = Some(pfx);
            return true;
        }
        return false;
    }
    if let Some(ge_s) = text.strip_prefix("set ge ")
        && let Ok(ge) = ge_s.trim().parse::<u8>()
    {
        if ge > 0 {
            draft.min_prefix_len = Some(ge);
        }
        return true;
    }
    if let Some(le_s) = text.strip_prefix("set le ")
        && let Ok(le) = le_s.trim().parse::<u8>()
    {
        if le > 0 {
            draft.max_prefix_len = Some(le);
        }
        return true;
    }
    false
}

fn parse_fortios_prefix_list_target(text: &str, pfx_rest: &str, is_v6: bool) -> Option<IpPrefix> {
    let trimmed = strip_quotes(pfx_rest);
    if trimmed.eq_ignore_ascii_case("any") {
        return Some(if is_v6 {
            IpPrefix::V6(Ipv6Prefix::new(std::net::Ipv6Addr::UNSPECIFIED, 0).ok()?)
        } else {
            IpPrefix::V4(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0).ok()?)
        });
    }
    if is_v6 {
        trimmed.parse::<Ipv6Prefix>().ok().map(IpPrefix::V6)
    } else {
        parse_fortios_ipv4(text, "set prefix ").map(IpPrefix::V4)
    }
}

fn lower_prefix_list_rule(
    tree: &Tree,
    rule_id: NodeId,
    sequence: Option<u32>,
    is_v6: bool,
    consumed: &mut ConsumedNodes,
) -> Option<PrefixListEntry> {
    let mut draft = PrefixListRuleDraft {
        action: AclAction::Permit,
        prefix: None,
        min_prefix_len: None,
        max_prefix_len: None,
    };
    let mut matched_ids = Vec::new();

    for leaf_id in tree.arena[rule_id].children.iter() {
        let Some(leaf) = tree.get(leaf_id) else {
            continue;
        };
        if leaf.is_leaf() && lower_prefix_list_rule_leaf(leaf.text.trim(), is_v6, &mut draft) {
            matched_ids.push(leaf_id);
        }
    }

    let prefix = draft.prefix?;
    for id in matched_ids {
        consumed.mark(id);
    }
    Some(PrefixListEntry {
        sequence,
        action: draft.action,
        prefix,
        min_prefix_len: draft.min_prefix_len,
        max_prefix_len: draft.max_prefix_len,
    })
}

fn lower_router_route_map(
    tree: &Tree,
    node_id: NodeId,
    vdom: Option<&str>,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    for edit_id in tree.arena[node_id].children.iter() {
        let Some(edit_node) = tree.get(edit_id) else {
            continue;
        };
        let Some(rest) = edit_node.text.trim().strip_prefix("edit ") else {
            continue;
        };
        let raw_name = strip_quotes(rest);
        if raw_name.is_empty() {
            continue;
        }
        let name = scope_vdom_name(vdom, raw_name);
        let mut policy = RoutePolicy {
            name: name.clone(),
            statements: Vec::new(),
        };
        let mut refs: Vec<StructureRef> = Vec::new();

        for sub_id in tree.arena[edit_id].children.iter() {
            let Some(sub) = tree.get(sub_id) else {
                continue;
            };
            if sub.text.trim() != "config rule" {
                continue;
            }
            for rule_id in tree.arena[sub_id].children.iter() {
                let Some(rule_node) = tree.get(rule_id) else {
                    continue;
                };
                let Some(seq_rest) = rule_node.text.trim().strip_prefix("edit ") else {
                    continue;
                };
                let seq = strip_quotes(seq_rest).parse::<u32>().ok();
                if let Some(stmt) =
                    lower_route_map_rule(tree, rule_id, &name, seq, vdom, &mut refs, consumed)
                {
                    policy.statements.push(stmt);
                }
            }
        }

        model
            .defined_structures_mut()
            .insert(StructureId::new(StructureKind::RoutePolicy, &name));
        model.structure_references_mut().extend(refs);
        model.policy_mut().route_policies.insert(name, policy);
    }
}

fn lower_route_map_rule(
    tree: &Tree,
    rule_id: NodeId,
    rm_name: &str,
    sequence: Option<u32>,
    vdom: Option<&str>,
    refs: &mut Vec<StructureRef>,
    consumed: &mut ConsumedNodes,
) -> Option<RoutePolicyStatement> {
    let mut stmt = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    stmt.sequence = sequence;
    let mut community_additive = false;
    let mut raw_communities: Vec<String> = Vec::new();
    let mut matched_ids = Vec::new();

    for leaf_id in tree.arena[rule_id].children.iter() {
        let Some(leaf) = tree.get(leaf_id) else {
            continue;
        };
        if !leaf.is_leaf() {
            continue;
        }
        let text = leaf.text.trim();
        if lower_route_map_match_leaf(text, rm_name, vdom, &mut stmt, refs)
            || lower_route_map_set_leaf(
                text,
                &mut stmt,
                &mut raw_communities,
                &mut community_additive,
            )
        {
            matched_ids.push(leaf_id);
        }
    }

    if !raw_communities.is_empty() {
        if community_additive {
            stmt.add_communities.extend(raw_communities);
        } else {
            stmt.set_communities.extend(raw_communities);
        }
    }

    if matched_ids.is_empty() && !tree.arena[rule_id].children.is_empty() {
        return None;
    }
    for id in matched_ids {
        consumed.mark(id);
    }
    Some(stmt)
}

fn lower_route_map_match_leaf(
    text: &str,
    rm_name: &str,
    vdom: Option<&str>,
    stmt: &mut RoutePolicyStatement,
    refs: &mut Vec<StructureRef>,
) -> bool {
    if let Some(act_s) = text.strip_prefix("set action ") {
        match strip_quotes(act_s) {
            "permit" => {
                stmt.action = RoutePolicyAction::Permit;
                return true;
            }
            "deny" => {
                stmt.action = RoutePolicyAction::Deny;
                return true;
            }
            _ => return false,
        }
    }
    if let Some(pl_rest) = text
        .strip_prefix("set match-ip-address ")
        .or_else(|| text.strip_prefix("set match-ip6-address "))
    {
        let raw_pl = strip_quotes(pl_rest);
        if !raw_pl.is_empty() {
            let scoped = scope_vdom_name(vdom, raw_pl);
            stmt.match_prefix_lists.push(scoped.clone());
            refs.push(StructureRef {
                target: StructureId::new(StructureKind::PrefixList, &scoped),
                context: format!("route-map {rm_name} match-ip-address"),
                line_text: Some(text.to_string()),
            });
            return true;
        }
    }
    if let Some(cl_rest) = text.strip_prefix("set match-community ") {
        let cl = strip_quotes(cl_rest);
        if !cl.is_empty() {
            stmt.match_communities.push(cl.to_string());
            return true;
        }
    }
    if let Some(apl_rest) = text.strip_prefix("set match-as-path ") {
        let apl = strip_quotes(apl_rest);
        if !apl.is_empty() {
            stmt.match_as_path_lists.push(apl.to_string());
            return true;
        }
    }
    if let Some(if_rest) = text.strip_prefix("set match-interface ") {
        let iface = strip_quotes(if_rest);
        if !iface.is_empty() {
            stmt.match_interfaces.push(iface.to_string());
            return true;
        }
    }
    false
}

fn lower_route_map_set_leaf(
    text: &str,
    stmt: &mut RoutePolicyStatement,
    raw_communities: &mut Vec<String>,
    community_additive: &mut bool,
) -> bool {
    if let Some(lp_s) = text.strip_prefix("set set-local-preference ")
        && let Ok(lp) = lp_s.trim().parse::<u32>()
    {
        stmt.set_local_preference = Some(lp);
        return true;
    }
    if let Some(m_s) = text.strip_prefix("set set-metric ")
        && let Ok(metric) = m_s.trim().parse::<u32>()
    {
        stmt.set_metric = Some(metric);
        return true;
    }
    if let Some(nh_s) = text.strip_prefix("set set-ip-nexthop ")
        && let Ok(ip) = strip_quotes(nh_s).parse::<IpAddr>()
    {
        stmt.set_next_hop = Some(ip);
        return true;
    }
    if let Some(as_rest) = text.strip_prefix("set set-aspath ") {
        let asns: Vec<u32> = split_quoted_tokens(as_rest)
            .into_iter()
            .flat_map(|tok| {
                tok.split_whitespace()
                    .filter_map(|p| p.parse::<u32>().ok())
                    .collect::<Vec<_>>()
            })
            .collect();
        if !asns.is_empty() {
            stmt.set_as_path_prepend.extend(asns);
            return true;
        }
    }
    if let Some(comm_rest) = text.strip_prefix("set set-community ") {
        let comms = split_quoted_tokens(comm_rest);
        if !comms.is_empty() {
            raw_communities.extend(comms);
            return true;
        }
    }
    if text == "set set-community-additive enable" {
        *community_additive = true;
        return true;
    }
    if text == "set set-community-additive disable" {
        *community_additive = false;
        return true;
    }
    if let Some(orig_s) = text.strip_prefix("set set-origin ") {
        let origin = match strip_quotes(orig_s) {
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
    if let Some(tag_s) = text.strip_prefix("set set-tag ")
        && let Ok(tag) = tag_s.trim().parse::<u32>()
    {
        stmt.set_tag = Some(tag);
        return true;
    }
    false
}

fn lower_vpn_ipsec_phase1(
    tree: &Tree,
    node_id: NodeId,
    vdom: Option<&str>,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    for edit_id in tree.arena[node_id].children.iter() {
        let Some(edit_node) = tree.get(edit_id) else {
            continue;
        };
        let Some(rest) = edit_node.text.trim().strip_prefix("edit ") else {
            continue;
        };
        let raw_name = strip_quotes(rest);
        if raw_name.is_empty() {
            continue;
        }
        let name = scope_vdom_name(vdom, raw_name);
        model
            .defined_structures_mut()
            .insert(StructureId::new(StructureKind::Interface, &name));
        let iface = model
            .interfaces
            .entry(name.clone())
            .or_insert_with(|| NeutralInterface::new(&name));
        if iface.vrf().is_none()
            && let Some(v) = vdom
        {
            iface.l3_mut().vrf = Some(v.to_string());
        }
        let mut tunnel = iface.tunnel.take().unwrap_or_default();
        let mut refs: Vec<StructureRef> = Vec::new();

        for leaf_id in tree.arena[edit_id].children.iter() {
            let Some(leaf) = tree.get(leaf_id) else {
                continue;
            };
            if !leaf.is_leaf() {
                continue;
            }
            let text = leaf.text.trim();
            if lower_ipsec_phase1_leaf(text, &name, iface, &mut tunnel, &mut refs) {
                consumed.mark(leaf_id);
            }
        }
        if tunnel.ipsec_profile.is_none() {
            tunnel.ipsec_profile = Some(name);
        }
        iface.tunnel = Some(tunnel);
        model.structure_references_mut().extend(refs);
    }
}

fn lower_ipsec_phase1_leaf(
    text: &str,
    vpn_name: &str,
    iface: &mut NeutralInterface,
    tunnel: &mut TunnelConfig,
    refs: &mut Vec<StructureRef>,
) -> bool {
    if let Some(rest) = text.strip_prefix("set interface ") {
        let underlay = strip_quotes(rest);
        if !underlay.is_empty() {
            iface.set_bundle_id(underlay.to_string());
            refs.push(StructureRef {
                target: StructureId::new(StructureKind::Interface, underlay),
                context: format!("vpn ipsec phase1 {vpn_name} interface"),
                line_text: Some(text.to_string()),
            });
            return true;
        }
    }
    if let Some(rest) = text.strip_prefix("set remote-gw ")
        && let Ok(ip) = strip_quotes(rest).parse::<IpAddr>()
    {
        tunnel.destination_ip = Some(ip);
        return true;
    }
    if let Some(rest) = text.strip_prefix("set local-gw ")
        && let Ok(ip) = strip_quotes(rest).parse::<IpAddr>()
    {
        if !ip.is_unspecified() {
            tunnel.source_ip = Some(ip);
        }
        return true;
    }
    if let Some(rest) = text.strip_prefix("set proposal ") {
        let prop = strip_quotes(rest);
        if !prop.is_empty() {
            tunnel.ipsec_profile = Some(prop.to_string());
            return true;
        }
    }
    if let Some(rest) = text.strip_prefix("set psksecret ") {
        let raw_psk = strip_quotes(rest);
        if !raw_psk.is_empty() {
            tunnel.pre_shared_key = Some(SecretValue::new(raw_psk));
            return true;
        }
    }
    // Preserve non-IR phase1 metadata (`localid-type`, `localid`, `ike-version`, `peertype`, etc.)
    // in residual while recognizing them cleanly.
    false
}

fn lower_vpn_ipsec_phase2(
    tree: &Tree,
    node_id: NodeId,
    vdom: Option<&str>,
    model: &mut NeutralConfig,
    _consumed: &mut ConsumedNodes,
) {
    for edit_id in tree.arena[node_id].children.iter() {
        let Some(edit_node) = tree.get(edit_id) else {
            continue;
        };
        let Some(rest) = edit_node.text.trim().strip_prefix("edit ") else {
            continue;
        };
        let raw_name = strip_quotes(rest);
        if raw_name.is_empty() {
            continue;
        }
        let mut phase1_name: Option<String> = None;
        let mut proposal: Option<String> = None;
        let mut dst_subnet: Option<Ipv4Prefix> = None;

        for leaf_id in tree.arena[edit_id].children.iter() {
            let Some(leaf) = tree.get(leaf_id) else {
                continue;
            };
            if !leaf.is_leaf() {
                continue;
            }
            let text = leaf.text.trim();
            if let Some(p1) = text.strip_prefix("set phase1name ") {
                let p1_clean = strip_quotes(p1);
                if !p1_clean.is_empty() {
                    phase1_name = Some(scope_vdom_name(vdom, p1_clean));
                }
            } else if let Some(prop) = text.strip_prefix("set proposal ") {
                let p = strip_quotes(prop);
                if !p.is_empty() {
                    proposal = Some(p.to_string());
                }
            } else if let Some(pfx) = parse_fortios_ipv4(text, "set dst-subnet ") {
                dst_subnet = Some(pfx);
            }
        }

        if let Some(p1) = phase1_name {
            model.structure_references_mut().push(StructureRef {
                target: StructureId::new(StructureKind::Interface, &p1),
                context: format!("vpn ipsec phase2 {raw_name} phase1name"),
                line_text: Some(format!("set phase1name \"{p1}\"")),
            });
            let iface = model
                .interfaces
                .entry(p1.clone())
                .or_insert_with(|| NeutralInterface::new(&p1));
            let tunnel = iface
                .tunnel
                .get_or_insert_with(|| Box::new(TunnelConfig::default()));
            if tunnel.ipsec_profile.is_none() {
                tunnel.ipsec_profile = proposal.or_else(|| Some(raw_name.to_string()));
            }
            // Note: dst_subnet is parsed & validated; phase2 leaves stay in residual for lossless round-trip.
            let _ = dst_subnet;
        }
    }
}

fn lower_firewall_service_custom(
    tree: &Tree,
    node_id: NodeId,
    vdom: Option<&str>,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    for edit_id in tree.arena[node_id].children.iter() {
        let Some(edit_node) = tree.get(edit_id) else {
            continue;
        };
        let Some(rest) = edit_node.text.trim().strip_prefix("edit ") else {
            continue;
        };
        let raw_name = strip_quotes(rest);
        if raw_name.is_empty() {
            continue;
        }
        let name = scope_vdom_name(vdom, raw_name);
        let mut group = ServiceObjectGroup::new(&name);
        let mut matched_ids = Vec::new();

        for leaf_id in tree.arena[edit_id].children.iter() {
            let Some(leaf) = tree.get(leaf_id) else {
                continue;
            };
            if !leaf.is_leaf() {
                continue;
            }
            let text = leaf.text.trim();
            if let Some(pr) = text.strip_prefix("set tcp-portrange ") {
                for spec in split_quoted_tokens(pr) {
                    if let Some(range) = parse_fortios_port_spec(&spec) {
                        group.entries.push(ServiceObjectEntry {
                            protocol: IpProtocol::Tcp,
                            src_ports: Vec::new(),
                            dst_ports: vec![range],
                            icmp_type: None,
                            icmp_code: None,
                        });
                    }
                }
                matched_ids.push(leaf_id);
            } else if let Some(pr) = text.strip_prefix("set udp-portrange ") {
                for spec in split_quoted_tokens(pr) {
                    if let Some(range) = parse_fortios_port_spec(&spec) {
                        group.entries.push(ServiceObjectEntry {
                            protocol: IpProtocol::Udp,
                            src_ports: Vec::new(),
                            dst_ports: vec![range],
                            icmp_type: None,
                            icmp_code: None,
                        });
                    }
                }
                matched_ids.push(leaf_id);
            } else if let Some(proto_s) = text.strip_prefix("set protocol ")
                && strip_quotes(proto_s).eq_ignore_ascii_case("ICMP")
            {
                group.entries.push(ServiceObjectEntry {
                    protocol: IpProtocol::Icmp,
                    src_ports: Vec::new(),
                    dst_ports: Vec::new(),
                    icmp_type: None,
                    icmp_code: None,
                });
                matched_ids.push(leaf_id);
            }
        }

        if !group.entries.is_empty() {
            for id in matched_ids {
                consumed.mark(id);
            }
            model
                .defined_structures_mut()
                .insert(StructureId::new(StructureKind::ServiceObjectGroup, &name));
            model
                .security_mut()
                .service_object_groups
                .insert(name, std::sync::Arc::new(group));
        }
    }
}

fn parse_fortios_port_spec(spec: &str) -> Option<PortRange> {
    // FortiOS portrange format: "443", "8000-8080", or "8000-8080:1024-65535" (dst:src)
    let dst_part = spec.split(':').next()?;
    if let Some((start_s, end_s)) = dst_part.split_once('-') {
        let start = start_s.parse::<u16>().ok()?;
        let end = end_s.parse::<u16>().ok()?;
        PortRange::new(start, end).ok()
    } else {
        let port = dst_part.parse::<u16>().ok()?;
        PortRange::new(port, port).ok()
    }
}

fn lower_system_sdwan(
    tree: &Tree,
    node_id: NodeId,
    vdom: Option<&str>,
    model: &mut NeutralConfig,
    _consumed: &mut ConsumedNodes,
) {
    let mut zone_members: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for sub_id in tree.arena[node_id].children.iter() {
        let Some(sub) = tree.get(sub_id) else {
            continue;
        };
        match sub.text.trim() {
            "config zone" => collect_sdwan_zones(tree, sub_id, vdom, &mut zone_members),
            "config members" => collect_sdwan_members(tree, sub_id, vdom, &mut zone_members),
            _ => {}
        }
    }

    for (zname, ifaces) in zone_members {
        let zone = model
            .security_mut()
            .security_zones
            .entry(zname.clone())
            .or_insert_with(|| SecurityZone::new(&zname));
        for iface in ifaces {
            zone.interfaces.insert(iface);
        }
    }
}

fn collect_sdwan_zones(
    tree: &Tree,
    sub_id: NodeId,
    vdom: Option<&str>,
    zone_members: &mut BTreeMap<String, Vec<String>>,
) {
    for edit_id in tree.arena[sub_id].children.iter() {
        if let Some(edit) = tree.get(edit_id)
            && let Some(rest) = edit.text.trim().strip_prefix("edit ")
        {
            let zname = scope_vdom_name(vdom, strip_quotes(rest));
            if !zname.is_empty() {
                zone_members.entry(zname).or_default();
            }
        }
    }
}

fn collect_sdwan_members(
    tree: &Tree,
    sub_id: NodeId,
    vdom: Option<&str>,
    zone_members: &mut BTreeMap<String, Vec<String>>,
) {
    for edit_id in tree.arena[sub_id].children.iter() {
        let mut iface_name: Option<String> = None;
        let mut zone_name = scope_vdom_name(vdom, "virtual-wan-link");
        for leaf_id in tree.arena[edit_id].children.iter() {
            let Some(leaf) = tree.get(leaf_id) else {
                continue;
            };
            let ltext = leaf.text.trim();
            if let Some(rest) = ltext.strip_prefix("set interface ") {
                let i = strip_quotes(rest);
                if !i.is_empty() {
                    iface_name = Some(i.to_string());
                }
            } else if let Some(rest) = ltext.strip_prefix("set zone ") {
                let z = strip_quotes(rest);
                if !z.is_empty() {
                    zone_name = scope_vdom_name(vdom, z);
                }
            }
        }
        if let Some(iface) = iface_name {
            zone_members.entry(zone_name).or_default().push(iface);
        }
    }
}

fn lower_router_policy(
    tree: &Tree,
    node_id: NodeId,
    vdom: Option<&str>,
    model: &mut NeutralConfig,
    _consumed: &mut ConsumedNodes,
) {
    let policy_name = scope_vdom_name(vdom, "fortios-pbr");
    let mut pbr = PbrPolicy::new(&policy_name);
    for edit_id in tree.arena[node_id].children.iter() {
        let Some(edit) = tree.get(edit_id) else {
            continue;
        };
        let Some(seq_rest) = edit.text.trim().strip_prefix("edit ") else {
            continue;
        };
        let seq = strip_quotes(seq_rest).parse::<u32>().unwrap_or(10);
        let mut entry = PbrEntry {
            sequence: Some(seq),
            match_acl: None,
            set_next_hop: None,
            set_next_vrf: None,
            drop: false,
        };
        let mut input_dev: Option<String> = None;
        for leaf_id in tree.arena[edit_id].children.iter() {
            let Some(leaf) = tree.get(leaf_id) else {
                continue;
            };
            let text = leaf.text.trim();
            if let Some(rest) = text.strip_prefix("set gateway ")
                && let Ok(ip) = strip_quotes(rest).parse::<IpAddr>()
                && !ip.is_unspecified()
            {
                entry.set_next_hop = Some(ip);
            } else if let Some(rest) = text.strip_prefix("set action ")
                && strip_quotes(rest).eq_ignore_ascii_case("stop-policy-routing")
            {
                entry.drop = true;
            } else if let Some(rest) = text.strip_prefix("set input-device ") {
                let dev = strip_quotes(rest);
                if !dev.is_empty() {
                    input_dev = Some(dev.to_string());
                }
            }
        }
        if entry.set_next_hop.is_some() || entry.drop {
            pbr.entries.push(entry);
            if let Some(dev) = input_dev
                && let Some(iface) = model.interfaces.get_mut(&dev)
            {
                iface.security_mut().pbr_policy = Some(policy_name.clone());
            }
        }
    }
    if !pbr.entries.is_empty() {
        model.overlays_mut().pbr_policies.insert(policy_name, pbr);
    }
}

fn lower_firewall_central_snat(
    tree: &Tree,
    node_id: NodeId,
    vdom: Option<&str>,
    model: &mut NeutralConfig,
    _consumed: &mut ConsumedNodes,
) {
    for edit_id in tree.arena[node_id].children.iter() {
        let Some(edit) = tree.get(edit_id) else {
            continue;
        };
        let Some(id_rest) = edit.text.trim().strip_prefix("edit ") else {
            continue;
        };
        let rule_id = strip_quotes(id_rest);
        let name = scope_vdom_name(vdom, &format!("central-snat-{rule_id}"));
        let mut dst_intf: Option<String> = None;
        let mut pool_name: Option<String> = None;
        let mut nat_enabled = true;

        for leaf_id in tree.arena[edit_id].children.iter() {
            let Some(leaf) = tree.get(leaf_id) else {
                continue;
            };
            let text = leaf.text.trim();
            if let Some(rest) = text.strip_prefix("set dstintf ") {
                dst_intf = split_quoted_tokens(rest).into_iter().next();
            } else if let Some(rest) = text.strip_prefix("set nat-ippool ") {
                pool_name = split_quoted_tokens(rest)
                    .into_iter()
                    .next()
                    .map(|p| scope_vdom_name(vdom, &p));
            } else if text == "set nat disable" {
                nat_enabled = false;
            }
        }

        if nat_enabled && (dst_intf.is_some() || pool_name.is_some()) {
            let translated_prefix = pool_name
                .as_ref()
                .and_then(|p| model.nat_pools().and_then(|m| m.get(p)))
                .and_then(|pool| Ipv4Prefix::new(pool.start_ip, pool.prefix_len).ok())
                .map(IpPrefix::V4);
            model.security_mut().nat_rules.push(NatRule {
                name,
                direction: NatDirection::Source,
                kind: NatKind::DynamicPool,
                match_acl: None,
                match_prefix: None,
                translated_prefix,
                ip_protocol: None,
                match_port: None,
                translated_port: None,
                pool_name,
                interface: dst_intf,
                vrf: vdom.map(str::to_string),
                overload: true,
                match_route_map: None,
                reversible: false,
            });
        }
    }
}

fn emit_router_prefix_lists(
    tree: &mut Tree,
    prefix_lists: &BTreeMap<String, PrefixList>,
) -> Result<(), RenderError> {
    if prefix_lists.is_empty() {
        return Ok(());
    }
    let section = tree.add_child(tree.root, "config router prefix-list", false, false)?;
    for pl in prefix_lists.values() {
        let edit = tree.add_child(section, &format!("edit \"{}\"", pl.name), false, false)?;
        if !pl.entries.is_empty() {
            let rules = tree.add_child(edit, "config rule", false, false)?;
            for (idx, entry) in pl.entries.iter().enumerate() {
                let seq = entry
                    .sequence
                    .unwrap_or_else(|| u32::try_from(idx + 1).unwrap_or(u32::MAX));
                let rule_edit = tree.add_child(rules, &format!("edit {seq}"), false, false)?;
                let act = match entry.action {
                    AclAction::Permit => "permit",
                    AclAction::Deny => "deny",
                };
                tree.add_child(rule_edit, &format!("set action {act}"), false, false)?;
                match entry.prefix {
                    IpPrefix::V4(v4) => {
                        if v4.addr().is_unspecified() && v4.prefix_len() == 0 {
                            tree.add_child(rule_edit, "set prefix any", false, false)?;
                        } else {
                            tree.add_child(
                                rule_edit,
                                &format!("set prefix {} {}", v4.addr(), v4.mask()),
                                false,
                                false,
                            )?;
                        }
                    }
                    IpPrefix::V6(v6) => {
                        tree.add_child(rule_edit, &format!("set prefix6 {v6}"), false, false)?;
                    }
                }
                if let Some(ge) = entry.min_prefix_len {
                    tree.add_child(rule_edit, &format!("set ge {ge}"), false, false)?;
                }
                if let Some(le) = entry.max_prefix_len {
                    tree.add_child(rule_edit, &format!("set le {le}"), false, false)?;
                }
            }
        }
    }
    Ok(())
}

fn emit_router_route_maps(
    tree: &mut Tree,
    route_policies: &BTreeMap<String, RoutePolicy>,
) -> Result<(), RenderError> {
    if route_policies.is_empty() {
        return Ok(());
    }
    let section = tree.add_child(tree.root, "config router route-map", false, false)?;
    for rp in route_policies.values() {
        let edit = tree.add_child(section, &format!("edit \"{}\"", rp.name), false, false)?;
        if !rp.statements.is_empty() {
            let rules = tree.add_child(edit, "config rule", false, false)?;
            for (idx, stmt) in rp.statements.iter().enumerate() {
                let seq = stmt
                    .sequence
                    .unwrap_or_else(|| u32::try_from((idx + 1) * 10).unwrap_or(u32::MAX));
                let rule_edit = tree.add_child(rules, &format!("edit {seq}"), false, false)?;
                emit_route_map_statement_matches(tree, rule_edit, stmt)?;
                emit_route_map_statement_sets(tree, rule_edit, stmt)?;
            }
        }
    }
    Ok(())
}

fn emit_route_map_statement_matches(
    tree: &mut Tree,
    rule_edit: NodeId,
    stmt: &RoutePolicyStatement,
) -> Result<(), RenderError> {
    let act = match stmt.action {
        RoutePolicyAction::Permit => "permit",
        RoutePolicyAction::Deny => "deny",
    };
    tree.add_child(rule_edit, &format!("set action {act}"), false, false)?;
    for pl in &stmt.match_prefix_lists {
        tree.add_child(
            rule_edit,
            &format!("set match-ip-address \"{pl}\""),
            false,
            false,
        )?;
    }
    for cl in &stmt.match_communities {
        tree.add_child(
            rule_edit,
            &format!("set match-community \"{cl}\""),
            false,
            false,
        )?;
    }
    for apl in &stmt.match_as_path_lists {
        tree.add_child(
            rule_edit,
            &format!("set match-as-path \"{apl}\""),
            false,
            false,
        )?;
    }
    for iface in &stmt.match_interfaces {
        tree.add_child(
            rule_edit,
            &format!("set match-interface \"{iface}\""),
            false,
            false,
        )?;
    }
    Ok(())
}

fn emit_route_map_statement_sets(
    tree: &mut Tree,
    rule_edit: NodeId,
    stmt: &RoutePolicyStatement,
) -> Result<(), RenderError> {
    if let Some(lp) = stmt.set_local_preference {
        tree.add_child(
            rule_edit,
            &format!("set set-local-preference {lp}"),
            false,
            false,
        )?;
    }
    if let Some(metric) = stmt.set_metric {
        tree.add_child(rule_edit, &format!("set set-metric {metric}"), false, false)?;
    }
    if let Some(nh) = stmt.set_next_hop {
        tree.add_child(rule_edit, &format!("set set-ip-nexthop {nh}"), false, false)?;
    }
    if !stmt.set_as_path_prepend.is_empty() {
        let as_str = stmt
            .set_as_path_prepend
            .iter()
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join(" ");
        tree.add_child(
            rule_edit,
            &format!("set set-aspath \"{as_str}\""),
            false,
            false,
        )?;
    }
    if !stmt.set_communities.is_empty() {
        let comms = format_quoted_list(stmt.set_communities.iter().map(String::as_str));
        tree.add_child(
            rule_edit,
            &format!("set set-community {comms}"),
            false,
            false,
        )?;
    } else if !stmt.add_communities.is_empty() {
        let comms = format_quoted_list(stmt.add_communities.iter().map(String::as_str));
        tree.add_child(
            rule_edit,
            &format!("set set-community {comms}"),
            false,
            false,
        )?;
        tree.add_child(rule_edit, "set set-community-additive enable", false, false)?;
    }
    if let Some(origin) = stmt.set_origin {
        let o = match origin {
            BgpOrigin::Igp => "igp",
            BgpOrigin::Egp => "egp",
            BgpOrigin::Incomplete => "incomplete",
        };
        tree.add_child(rule_edit, &format!("set set-origin {o}"), false, false)?;
    }
    if let Some(tag) = stmt.set_tag {
        tree.add_child(rule_edit, &format!("set set-tag {tag}"), false, false)?;
    }
    Ok(())
}

fn emit_vpn_ipsec_phase1(
    tree: &mut Tree,
    interfaces: &BTreeMap<String, NeutralInterface>,
) -> Result<(), RenderError> {
    let ipsec_tunnels: Vec<&NeutralInterface> = interfaces
        .values()
        .filter(|iface| {
            iface.tunnel.as_ref().is_some_and(|t| {
                t.destination_ip.is_some()
                    || t.source_ip.is_some()
                    || t.ipsec_profile.is_some()
                    || t.pre_shared_key.is_some()
            })
        })
        .collect();
    if ipsec_tunnels.is_empty() {
        return Ok(());
    }
    let section = tree.add_child(tree.root, "config vpn ipsec phase1-interface", false, false)?;
    for iface in ipsec_tunnels {
        let Some(tunnel) = &iface.tunnel else {
            continue;
        };
        let edit = tree.add_child(section, &format!("edit \"{}\"", iface.name), false, false)?;
        if let Some(underlay) = &iface.bundle_id {
            tree.add_child(edit, &format!("set interface \"{underlay}\""), false, false)?;
        }
        if let Some(dst) = tunnel.destination_ip {
            tree.add_child(edit, &format!("set remote-gw {dst}"), false, false)?;
        }
        if let Some(src) = tunnel.source_ip {
            tree.add_child(edit, &format!("set local-gw {src}"), false, false)?;
        }
        if let Some(prop) = &tunnel.ipsec_profile {
            tree.add_child(edit, &format!("set proposal {prop}"), false, false)?;
        }
        if let Some(psk) = &tunnel.pre_shared_key {
            tree.add_child(
                edit,
                &format!("set psksecret {}", psk.reveal()),
                false,
                false,
            )?;
        }
    }
    Ok(())
}

fn emit_firewall_service_custom(
    tree: &mut Tree,
    services: &hier_config_ir::catalog::CatalogMap<ServiceObjectGroup>,
) -> Result<(), RenderError> {
    if services.is_empty() {
        return Ok(());
    }
    let section = tree.add_child(tree.root, "config firewall service custom", false, false)?;
    for svc in services.values() {
        let edit = tree.add_child(section, &format!("edit \"{}\"", svc.name), false, false)?;
        let mut tcp_ports = Vec::new();
        let mut udp_ports = Vec::new();
        let mut has_icmp = false;
        for entry in &svc.entries {
            match entry.protocol {
                IpProtocol::Tcp => {
                    for p in &entry.dst_ports {
                        tcp_ports.push(if p.start() == p.end() {
                            p.start().to_string()
                        } else {
                            format!("{}-{}", p.start(), p.end())
                        });
                    }
                }
                IpProtocol::Udp => {
                    for p in &entry.dst_ports {
                        udp_ports.push(if p.start() == p.end() {
                            p.start().to_string()
                        } else {
                            format!("{}-{}", p.start(), p.end())
                        });
                    }
                }
                IpProtocol::Icmp => has_icmp = true,
                _ => {}
            }
        }
        if has_icmp {
            tree.add_child(edit, "set protocol ICMP", false, false)?;
        }
        if !tcp_ports.is_empty() {
            tree.add_child(
                edit,
                &format!("set tcp-portrange {}", tcp_ports.join(" ")),
                false,
                false,
            )?;
        }
        if !udp_ports.is_empty() {
            tree.add_child(
                edit,
                &format!("set udp-portrange {}", udp_ports.join(" ")),
                false,
                false,
            )?;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Parsing helpers
// ---------------------------------------------------------------------------

fn parse_fortios_ipv4(text: &str, prefix_kw: &str) -> Option<Ipv4Prefix> {
    let rest = text.strip_prefix(prefix_kw)?;
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    match tokens.as_slice() {
        [cidr] => cidr.parse::<Ipv4Prefix>().ok(),
        [ip_s, mask_s] => {
            let ip = ip_s.parse::<Ipv4Addr>().ok()?;
            let mask = mask_s.parse::<Ipv4Addr>().ok()?;
            let len = mask_to_prefix_len(mask)?;
            Ipv4Prefix::new(ip, len).ok()
        }
        _ => None,
    }
}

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

fn split_quoted_tokens(input: &str) -> Vec<String> {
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

fn format_quoted_list<'a, I>(items: I) -> String
where
    I: IntoIterator<Item = &'a str>,
{
    items
        .into_iter()
        .map(|item| format!("\"{item}\""))
        .collect::<Vec<_>>()
        .join(" ")
}

fn ipv4_range_to_prefixes(start: Ipv4Addr, end: Ipv4Addr) -> Vec<Ipv4Prefix> {
    let mut s = start.to_bits();
    let e = end.to_bits();
    let mut out = Vec::new();
    if s > e {
        return out;
    }
    loop {
        let max_align = if s == 0 { 32 } else { s.trailing_zeros() };
        let remaining = u64::from(e) - u64::from(s) + 1;
        let max_rem = remaining.ilog2();
        let host_bits = max_align.min(max_rem);
        #[allow(clippy::cast_possible_truncation)]
        let prefix_len = (32 - host_bits) as u8;
        if let Ok(pfx) = Ipv4Prefix::new(Ipv4Addr::from_bits(s), prefix_len) {
            out.push(pfx);
        }
        let block = 1u64 << host_bits;
        if u64::from(s) + block > u64::from(e) {
            break;
        }
        #[allow(clippy::cast_possible_truncation)]
        {
            s = (u64::from(s) + block) as u32;
        }
    }
    out
}
