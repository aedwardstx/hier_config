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
        for (child_id, text, _) in non_delim_children(tree, tree.root) {
            if text.starts_with('#') {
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
        let has_vdom_stanza =
            child_entries(canonical_tree, canonical_tree.root).any(|(_, t, _)| t == "config vdom");
        let mut current_flat_vdom: Option<String> = None;

        for (child_id, text, _) in child_entries(canonical_tree, canonical_tree.root) {
            if text == "config global" {
                current_flat_vdom = None;
                for sub_id in canonical_tree.arena[child_id].children.iter() {
                    lower_fortios_section(canonical_tree, sub_id, None, &mut model, consumed);
                }
            } else if text == "config vdom" {
                let mut has_nested_edits = false;
                for (edit_id, vdom_name) in any_edit_blocks(canonical_tree, child_id) {
                    has_nested_edits = true;
                    if vdom_name.is_empty() {
                        continue;
                    }
                    ensure_vdom_vrf(&mut model, vdom_name);
                    for sub_id in canonical_tree.arena[edit_id].children.iter() {
                        lower_fortios_section(
                            canonical_tree,
                            sub_id,
                            Some(vdom_name),
                            &mut model,
                            consumed,
                        );
                    }
                }
                if !has_nested_edits {
                    current_flat_vdom = None;
                }
            } else if let Some(vdom_name) = strip_set_quoted(text, "edit ") {
                ensure_vdom_vrf(&mut model, vdom_name);
                current_flat_vdom = Some(vdom_name.to_string());
            } else if !text.starts_with("edit ") {
                lower_fortios_section(
                    canonical_tree,
                    child_id,
                    current_flat_vdom.as_deref(),
                    &mut model,
                    consumed,
                );
            }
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
            let root = tree.root;
            let global = add_line(&mut tree, root, "config system global")?;
            emit_set_quoted(&mut tree, global, "hostname", hostname)?;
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
// Tree traversal & canonicalization helpers
// ---------------------------------------------------------------------------

fn child_entries(tree: &Tree, parent: NodeId) -> impl Iterator<Item = (NodeId, &str, bool)> {
    tree.arena[parent]
        .children
        .iter()
        .filter_map(|id| tree.get(id).map(|n| (id, n.text.trim(), n.is_branch())))
}

fn non_delim_children(tree: &Tree, parent: NodeId) -> impl Iterator<Item = (NodeId, &str, bool)> {
    child_entries(tree, parent)
        .filter(|&(_, text, _)| !text.is_empty() && text != "next" && text != "end")
}

fn leaf_children(tree: &Tree, parent: NodeId) -> impl Iterator<Item = (NodeId, &str)> {
    tree.arena[parent].children.iter().filter_map(|id| {
        tree.get(id)
            .filter(|n| n.is_leaf())
            .map(|n| (id, n.text.trim()))
    })
}

fn edit_blocks(tree: &Tree, parent: NodeId) -> impl Iterator<Item = (NodeId, &str)> {
    child_entries(tree, parent).filter_map(|(id, text, _)| {
        let name = strip_quotes(text.strip_prefix("edit ")?);
        (!name.is_empty()).then_some((id, name))
    })
}

fn any_edit_blocks(tree: &Tree, parent: NodeId) -> impl Iterator<Item = (NodeId, &str)> {
    child_entries(tree, parent)
        .filter_map(|(id, text, _)| Some((id, strip_quotes(text.strip_prefix("edit ")?))))
}

fn mark_all(consumed: &mut ConsumedNodes, ids: &[NodeId]) {
    for &id in ids {
        consumed.mark(id);
    }
}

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
            for (sub_id, sub_text, _) in non_delim_children(tree, child_id) {
                let sub_parent = out.add_child(new_parent, sub_text, false, false)?;
                canonicalize_fortios_section(tree, sub_id, sub_text, out, sub_parent)?;
            }
        }
        "config vdom" => canonicalize_quoted_edit_section(
            tree,
            child_id,
            out,
            new_parent,
            |src, edit_id, dst, edit_out| {
                for (sub_id, sub_text, _) in non_delim_children(src, edit_id) {
                    let sub_parent = dst.add_child(edit_out, sub_text, false, false)?;
                    canonicalize_fortios_section(src, sub_id, sub_text, dst, sub_parent)?;
                }
                Ok(())
            },
        )?,
        "config system global" => {
            canonicalize_mapped_block(tree, child_id, out, new_parent, |t| {
                Some(
                    canonicalize_quoted_set(t, &["set hostname "]).unwrap_or_else(|| t.to_string()),
                )
            })?;
        }
        "config system interface" => {
            canonicalize_quoted_edit_section(
                tree,
                child_id,
                out,
                new_parent,
                canonicalize_interface_edit_children,
            )?;
        }
        "config router static" | "config router static6" => {
            let is_v6 = text == "config router static6";
            canonicalize_numbered_edit_section(
                tree,
                child_id,
                out,
                new_parent,
                |src, edit_id, dst, edit_out| {
                    canonicalize_mapped_block(src, edit_id, dst, edit_out, |t| {
                        Some(canonicalize_static_leaf(t, is_v6))
                    })
                },
            )?;
        }
        "config firewall address" => {
            canonicalize_quoted_edit_leaves(tree, child_id, out, new_parent, |t| {
                canonicalize_ipv4_set(t, "set subnet ")
                    .or_else(|| canonicalize_quoted_set(t, &["set fqdn "]))
                    .unwrap_or_else(|| t.to_string())
            })?;
        }
        "config firewall addrgrp" | "config firewall service group" => {
            canonicalize_quoted_edit_leaves(tree, child_id, out, new_parent, |t| {
                canonicalize_quoted_list_set(t, "set member ", false)
                    .unwrap_or_else(|| t.to_string())
            })?;
        }
        "config firewall vip" => {
            canonicalize_quoted_edit_leaves(tree, child_id, out, new_parent, |t| {
                canonicalize_quoted_set(t, &["set mappedip ", "set extintf "])
                    .unwrap_or_else(|| t.to_string())
            })?;
        }
        "config firewall ippool" => {
            canonicalize_quoted_edit_section(
                tree,
                child_id,
                out,
                new_parent,
                copy_children_strip_delimiters,
            )?;
        }
        "config router bgp" => canonicalize_router_bgp(tree, child_id, out, new_parent)?,
        "config router ospf" => canonicalize_router_ospf(tree, child_id, out, new_parent)?,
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
        _ => copy_children_strip_delimiters(tree, child_id, out, new_parent)?,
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
    for (child_id, text, is_branch) in non_delim_children(source, src_parent) {
        let new_id = dest.add_child(dst_parent, text, false, false)?;
        if is_branch {
            copy_children_strip_delimiters(source, child_id, dest, new_id)?;
        }
    }
    Ok(())
}

fn canonicalize_quoted_set(text: &str, prefixes: &[&str]) -> Option<String> {
    for kw in prefixes {
        if let Some(rest) = text.strip_prefix(kw) {
            return Some(format!("{kw}\"{}\"", strip_quotes(rest)));
        }
    }
    None
}

fn canonicalize_ipv4_set(text: &str, prefix_kw: &str) -> Option<String> {
    let pfx = parse_fortios_ipv4(text, prefix_kw)?;
    Some(format!("{prefix_kw}{} {}", pfx.addr(), pfx.mask()))
}

fn canonicalize_ospf_area_set(text: &str) -> Option<String> {
    let area = parse_ospf_area(strip_quotes(text.strip_prefix("set area ")?))?;
    Some(format!("set area {}", format_ospf_area_dotted(area)))
}

fn canonicalize_quoted_list_set(text: &str, prefix_kw: &str, sort: bool) -> Option<String> {
    let rest = text.strip_prefix(prefix_kw)?;
    let mut items = split_quoted_tokens(rest);
    if sort {
        items.sort();
    }
    let refs: Vec<&str> = items.iter().map(String::as_str).collect();
    Some(format!("{prefix_kw}{}", format_quoted_list(refs)))
}

fn canonicalize_mapped_block<F>(
    source: &Tree,
    src_parent: NodeId,
    dest: &mut Tree,
    dst_parent: NodeId,
    mut map_line: F,
) -> Result<(), LowerError>
where
    F: FnMut(&str) -> Option<String>,
{
    for (child_id, text, is_branch) in non_delim_children(source, src_parent) {
        let Some(canonical) = map_line(text) else {
            continue;
        };
        let new_id = dest.add_child(dst_parent, &canonical, false, false)?;
        if is_branch {
            copy_children_strip_delimiters(source, child_id, dest, new_id)?;
        }
    }
    Ok(())
}

fn canonicalize_flat_leaves<F>(
    source: &Tree,
    src_parent: NodeId,
    dest: &mut Tree,
    dst_parent: NodeId,
    mut map_line: F,
) -> Result<(), LowerError>
where
    F: FnMut(&str) -> String,
{
    for (_, text, _) in non_delim_children(source, src_parent) {
        let canonical = map_line(text);
        dest.add_child(dst_parent, &canonical, false, false)?;
    }
    Ok(())
}

fn canonicalize_quoted_edit_section<F>(
    source: &Tree,
    src_parent: NodeId,
    dest: &mut Tree,
    dst_parent: NodeId,
    mut on_edit: F,
) -> Result<(), LowerError>
where
    F: FnMut(&Tree, NodeId, &mut Tree, NodeId) -> Result<(), LowerError>,
{
    for (child_id, text, is_branch) in non_delim_children(source, src_parent) {
        if let Some(rest) = text.strip_prefix("edit ") {
            let name = strip_quotes(rest);
            let edit_node =
                dest.add_child(dst_parent, &format!("edit \"{name}\""), false, false)?;
            on_edit(source, child_id, dest, edit_node)?;
        } else {
            let new_id = dest.add_child(dst_parent, text, false, false)?;
            if is_branch {
                copy_children_strip_delimiters(source, child_id, dest, new_id)?;
            }
        }
    }
    Ok(())
}

fn canonicalize_quoted_edit_leaves<F>(
    source: &Tree,
    src_parent: NodeId,
    dest: &mut Tree,
    dst_parent: NodeId,
    mut map_line: F,
) -> Result<(), LowerError>
where
    F: FnMut(&str) -> String,
{
    canonicalize_quoted_edit_section(source, src_parent, dest, dst_parent, |s, cid, d, en| {
        canonicalize_flat_leaves(s, cid, d, en, &mut map_line)
    })
}

fn canonicalize_numbered_edit_section<F>(
    source: &Tree,
    src_parent: NodeId,
    dest: &mut Tree,
    dst_parent: NodeId,
    mut on_edit: F,
) -> Result<(), LowerError>
where
    F: FnMut(&Tree, NodeId, &mut Tree, NodeId) -> Result<(), LowerError>,
{
    let mut next_edit_id: u32 = 1;
    for (child_id, text, is_branch) in non_delim_children(source, src_parent) {
        if text.starts_with("edit ") {
            let edit_node =
                dest.add_child(dst_parent, &format!("edit {next_edit_id}"), false, false)?;
            next_edit_id = next_edit_id.saturating_add(1);
            on_edit(source, child_id, dest, edit_node)?;
        } else {
            let new_id = dest.add_child(dst_parent, text, false, false)?;
            if is_branch {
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
    for (child_id, text, is_branch) in non_delim_children(source, src_parent) {
        if text == "set status up" {
            continue;
        }
        let canonical = canonicalize_ipv4_set(text, "set ip ")
            .or_else(|| {
                canonicalize_quoted_set(text, &["set description ", "set vdom ", "set interface "])
            })
            .or_else(|| canonicalize_quoted_list_set(text, "set member ", true))
            .unwrap_or_else(|| text.to_string());
        let new_id = dest.add_child(dst_parent, &canonical, false, false)?;
        if is_branch {
            if text == "config ipv6" {
                canonicalize_mapped_block(source, child_id, dest, new_id, |t| {
                    Some(
                        t.strip_prefix("set ip6-address ")
                            .and_then(|r| strip_quotes(r).parse::<Ipv6Prefix>().ok())
                            .map_or_else(|| t.to_string(), |v6| format!("set ip6-address {v6}")),
                    )
                })?;
            } else {
                copy_children_strip_delimiters(source, child_id, dest, new_id)?;
            }
        }
    }
    Ok(())
}

fn canonicalize_static_leaf(text: &str, is_v6: bool) -> String {
    if !is_v6 && let Some(canon) = canonicalize_ipv4_set(text, "set dst ") {
        return canon;
    }
    if is_v6
        && let Some(rest) = text.strip_prefix("set dst ")
        && let Ok(prefix) = rest.trim().parse::<Ipv6Prefix>()
    {
        return format!("set dst {prefix}");
    }
    canonicalize_quoted_set(text, &["set device "]).unwrap_or_else(|| text.to_string())
}

fn canonicalize_redistribute_block(
    source: &Tree,
    child_id: NodeId,
    proto_rest: &str,
    dest: &mut Tree,
    dst_parent: NodeId,
) -> Result<(), LowerError> {
    let proto = strip_quotes(proto_rest);
    let sub_parent = dest.add_child(
        dst_parent,
        &format!("config redistribute \"{proto}\""),
        false,
        false,
    )?;
    canonicalize_flat_leaves(source, child_id, dest, sub_parent, |t| {
        canonicalize_quoted_set(t, &["set route-map "]).unwrap_or_else(|| t.to_string())
    })
}

fn canonicalize_numbered_prefix_block(
    source: &Tree,
    src_parent: NodeId,
    dest: &mut Tree,
    dst_parent: NodeId,
) -> Result<(), LowerError> {
    canonicalize_numbered_edit_section(source, src_parent, dest, dst_parent, |s, cid, d, en| {
        canonicalize_flat_leaves(s, cid, d, en, |t| {
            canonicalize_ipv4_set(t, "set prefix ")
                .or_else(|| canonicalize_ospf_area_set(t))
                .unwrap_or_else(|| t.to_string())
        })
    })
}

fn canonicalize_router_bgp(
    source: &Tree,
    src_parent: NodeId,
    dest: &mut Tree,
    dst_parent: NodeId,
) -> Result<(), LowerError> {
    for (child_id, text, is_branch) in non_delim_children(source, src_parent) {
        if let Some(proto_rest) = text.strip_prefix("config redistribute ") {
            canonicalize_redistribute_block(source, child_id, proto_rest, dest, dst_parent)?;
        } else if text == "config neighbor" {
            let sub_parent = dest.add_child(dst_parent, text, false, false)?;
            canonicalize_quoted_edit_leaves(source, child_id, dest, sub_parent, |t| {
                canonicalize_quoted_set(
                    t,
                    &[
                        "set description ",
                        "set update-source ",
                        "set route-map-in ",
                        "set route-map-out ",
                        "set default-originate-routemap ",
                    ],
                )
                .unwrap_or_else(|| t.to_string())
            })?;
        } else if text == "config network" || text == "config aggregate-address" {
            let sub_parent = dest.add_child(dst_parent, text, false, false)?;
            canonicalize_numbered_prefix_block(source, child_id, dest, sub_parent)?;
        } else {
            let new_id = dest.add_child(dst_parent, text, false, false)?;
            if is_branch {
                copy_children_strip_delimiters(source, child_id, dest, new_id)?;
            }
        }
    }
    Ok(())
}

fn canonicalize_router_ospf(
    source: &Tree,
    src_parent: NodeId,
    dest: &mut Tree,
    dst_parent: NodeId,
) -> Result<(), LowerError> {
    for (child_id, text, is_branch) in non_delim_children(source, src_parent) {
        if let Some(proto_rest) = text.strip_prefix("config redistribute ") {
            canonicalize_redistribute_block(source, child_id, proto_rest, dest, dst_parent)?;
        } else if let Some(canon) =
            canonicalize_quoted_list_set(text, "set passive-interface ", true)
        {
            dest.add_child(dst_parent, &canon, false, false)?;
        } else if text == "config area" {
            let sub_parent = dest.add_child(dst_parent, text, false, false)?;
            for (aid, atext, abranch) in non_delim_children(source, child_id) {
                if let Some(rest) = atext.strip_prefix("edit ")
                    && let Some(area) = parse_ospf_area(strip_quotes(rest))
                {
                    let edit_node = dest.add_child(
                        sub_parent,
                        &format!("edit {}", format_ospf_area_dotted(area)),
                        false,
                        false,
                    )?;
                    copy_children_strip_delimiters(source, aid, dest, edit_node)?;
                } else {
                    let new_id = dest.add_child(sub_parent, atext, false, false)?;
                    if abranch {
                        copy_children_strip_delimiters(source, aid, dest, new_id)?;
                    }
                }
            }
        } else if text == "config ospf-interface" {
            let sub_parent = dest.add_child(dst_parent, text, false, false)?;
            canonicalize_quoted_edit_leaves(source, child_id, dest, sub_parent, |t| {
                canonicalize_quoted_set(t, &["set interface "])
                    .or_else(|| canonicalize_ospf_area_set(t))
                    .unwrap_or_else(|| t.to_string())
            })?;
        } else if text == "config network" {
            let sub_parent = dest.add_child(dst_parent, text, false, false)?;
            canonicalize_numbered_prefix_block(source, child_id, dest, sub_parent)?;
        } else {
            let new_id = dest.add_child(dst_parent, text, false, false)?;
            if is_branch {
                copy_children_strip_delimiters(source, child_id, dest, new_id)?;
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Lowering helpers
// ---------------------------------------------------------------------------

fn push_ref(
    refs: &mut Vec<StructureRef>,
    kind: StructureKind,
    target: &str,
    context: String,
    line_text: String,
) {
    refs.push(StructureRef {
        target: StructureId::new(kind, target),
        context,
        line_text: Some(line_text),
    });
}

fn strip_set_quoted<'a>(text: &'a str, kw: &str) -> Option<&'a str> {
    let val = strip_quotes(text.strip_prefix(kw)?);
    (!val.is_empty()).then_some(val)
}

fn strip_set_parsed<T: std::str::FromStr>(text: &str, kw: &str) -> Option<T> {
    strip_quotes(text.strip_prefix(kw)?).parse::<T>().ok()
}

fn strip_enable_disable(text: &str, kw: &str) -> Option<bool> {
    match text.strip_prefix(kw)? {
        "enable" => Some(true),
        "disable" => Some(false),
        _ => None,
    }
}

fn parse_fortios_first<T: std::str::FromStr>(raw: &str) -> Option<T> {
    strip_quotes(raw)
        .split('-')
        .next()?
        .trim()
        .parse::<T>()
        .ok()
}

fn push_ipv4_if_set(iface: &mut NeutralInterface, prefix: Ipv4Prefix) {
    let is_unset = prefix.addr().is_unspecified() && prefix.prefix_len() == 0;
    if !is_unset && !iface.ipv4_addresses().contains(&prefix) {
        iface.l3_mut().ipv4_addresses.push(prefix);
    }
}

fn push_ipv6_if_set(iface: &mut NeutralInterface, prefix: Ipv6Prefix) {
    let is_unset = prefix.addr().is_unspecified() && prefix.prefix_len() == 0;
    if !is_unset && !iface.ipv6_addresses().contains(&prefix) {
        iface.l3_mut().ipv6_addresses.push(prefix);
    }
}

fn ensure_network_object_group<'a>(
    model: &'a mut NeutralConfig,
    consumed: &mut ConsumedNodes,
    edit_id: NodeId,
    vdom: Option<&str>,
    raw_name: &str,
) -> &'a mut NetworkObjectGroup {
    let name = scope_vdom_name(vdom, raw_name);
    consumed.record_definition(
        StructureId::new(StructureKind::NetworkObjectGroup, &name),
        edit_id,
    );
    std::sync::Arc::make_mut(
        model
            .security_mut()
            .network_object_groups
            .entry(name.clone())
            .or_insert_with(|| std::sync::Arc::new(NetworkObjectGroup::new(&name))),
    )
}

fn lower_system_global(
    tree: &Tree,
    node_id: NodeId,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    for (child_id, text) in leaf_children(tree, node_id) {
        if let Some(host) = strip_set_quoted(text, "set hostname ") {
            model.system.hostname = Some(host.to_string());
            consumed.mark(child_id);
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
    for (edit_id, name) in edit_blocks(tree, node_id) {
        model
            .defined_structures_mut()
            .insert(StructureId::new(StructureKind::Interface, name));
        let iface = model
            .interfaces
            .entry(name.to_string())
            .or_insert_with(|| NeutralInterface::new(name));
        if iface.vrf().is_none()
            && let Some(v) = vdom
        {
            iface.l3_mut().vrf = Some(v.to_string());
        }

        if tree.arena[edit_id].children.is_empty() {
            consumed.mark(edit_id);
            continue;
        }

        let mut refs = Vec::new();
        let mut agg_members: Vec<String> = Vec::new();
        for (child_id, text, is_branch) in child_entries(tree, edit_id) {
            if text == "config ipv6" {
                lower_interface_ipv6(tree, child_id, iface, consumed);
            } else if text == "config secondaryip" {
                lower_interface_secondary_ip(tree, child_id, iface, consumed);
            } else if !is_branch {
                if let Some(m_rest) = text.strip_prefix("set member ") {
                    let members = split_quoted_tokens(m_rest);
                    if !members.is_empty() {
                        agg_members.extend(members);
                        consumed.mark(child_id);
                    }
                } else if lower_interface_leaf(text, name, iface, &mut refs) {
                    consumed.mark(child_id);
                }
            }
        }
        if let Some(vrf_name) = iface.vrf().map(str::to_string) {
            ensure_vdom_vrf(model, &vrf_name);
        }
        for member_name in agg_members {
            model
                .defined_structures_mut()
                .insert(StructureId::new(StructureKind::Interface, &member_name));
            model
                .interfaces
                .entry(member_name.clone())
                .or_insert_with(|| NeutralInterface::new(&member_name))
                .set_bundle_id(name.to_string());
            push_ref(
                &mut refs,
                StructureKind::Interface,
                name,
                format!("interface {member_name} bundle_id"),
                format!("set interface \"{name}\""),
            );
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
    if tree.arena[ipv6_node_id].children.is_empty() {
        consumed.mark(ipv6_node_id);
        return;
    }
    for (sub_id, text, is_branch) in child_entries(tree, ipv6_node_id) {
        if !is_branch {
            if let Some(v6) = strip_set_parsed::<Ipv6Prefix>(text, "set ip6-address ") {
                push_ipv6_if_set(iface, v6);
                consumed.mark(sub_id);
            }
        } else if text == "config ip6-extra-addr" {
            for (edit_id, rest) in any_edit_blocks(tree, sub_id) {
                if let Ok(v6) = rest.parse::<Ipv6Prefix>() {
                    if !iface.ipv6_addresses().contains(&v6) {
                        iface.l3_mut().ipv6_addresses.push(v6);
                    }
                    consumed.mark(edit_id);
                    continue;
                }
                for (leaf_id, leaf_text) in child_entries(tree, edit_id).map(|(id, t, _)| (id, t)) {
                    if let Some(v6) = strip_set_parsed::<Ipv6Prefix>(leaf_text, "set prefix ") {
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

fn lower_interface_secondary_ip(
    tree: &Tree,
    sec_node_id: NodeId,
    iface: &mut NeutralInterface,
    consumed: &mut ConsumedNodes,
) {
    for (edit_id, _) in any_edit_blocks(tree, sec_node_id) {
        for (leaf_id, text) in leaf_children(tree, edit_id) {
            if let Some(prefix) = parse_fortios_ipv4(text, "set ip ") {
                push_ipv4_if_set(iface, prefix);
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
        push_ipv4_if_set(iface, prefix);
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
    if let Some(mtu) = strip_set_parsed::<u32>(text, "set mtu ") {
        iface.mtu = Some(mtu);
        return true;
    }
    if let Some(vdom) = strip_set_quoted(text, "set vdom ") {
        iface.l3_mut().vrf = Some(vdom.to_string());
        push_ref(
            refs,
            StructureKind::Vrf,
            vdom,
            format!("interface {iface_name} vrf"),
            text.to_string(),
        );
        return true;
    }
    if let Some(vrf_id) = strip_set_parsed::<u32>(text, "set vrf ") {
        if vrf_id > 0 {
            let vrf_s = vrf_id.to_string();
            iface.l3_mut().vrf = Some(vrf_s.clone());
            push_ref(
                refs,
                StructureKind::Vrf,
                &vrf_s,
                format!("interface {iface_name} vrf"),
                text.to_string(),
            );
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
    if let Some(vid) = strip_set_parsed::<u16>(text, "set vlanid ")
        && (1..=4094).contains(&vid)
    {
        iface.l2_mut().native_vlan = Some(vid);
        push_ref(
            refs,
            StructureKind::Vlan,
            &vid.to_string(),
            format!("interface {iface_name} vlanid"),
            text.to_string(),
        );
        return true;
    }
    if let Some(parent) = strip_set_quoted(text, "set interface ") {
        iface.set_bundle_id(parent.to_string());
        push_ref(
            refs,
            StructureKind::Interface,
            parent,
            format!("interface {iface_name} bundle_id"),
            format!("set interface \"{parent}\""),
        );
        return true;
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
    if is_v6 && let Some(v6) = strip_set_parsed::<Ipv6Prefix>(text, "set dst ") {
        draft.prefix = Some(IpPrefix::V6(v6));
        return true;
    }
    if let Some(ip) = strip_set_parsed::<IpAddr>(text, "set gateway ") {
        if !ip.is_unspecified() {
            draft.gateway = Some(ip);
        }
        return true;
    }
    if let Some(dev) = strip_set_quoted(text, "set device ") {
        draft.device = Some(dev.to_string());
        return true;
    }
    if text == "set blackhole enable" {
        draft.blackhole = true;
        return true;
    }
    if let Some(ad) = strip_set_parsed::<u8>(text, "set distance ") {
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
    for (edit_id, _) in any_edit_blocks(tree, node_id) {
        let mut draft = FortiStaticRouteDraft::default();
        let mut matched_ids = Vec::new();
        for (child_id, text) in leaf_children(tree, edit_id) {
            if lower_router_static_leaf(text, is_v6, &mut draft) {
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
        let next_hop = if draft.blackhole {
            StaticRouteNextHop::Discard
        } else {
            if let Some(interface) = &draft.device {
                push_ref(
                    model.structure_references_mut(),
                    StructureKind::Interface,
                    interface,
                    "static_route next_hop".to_string(),
                    format!("set device \"{interface}\""),
                );
            }
            match (draft.device, draft.gateway) {
                (Some(interface), Some(address)) => {
                    StaticRouteNextHop::InterfaceAndIp { interface, address }
                }
                (None, Some(address)) => StaticRouteNextHop::Ip { address },
                (Some(interface), None) => StaticRouteNextHop::Interface { interface },
                (None, None) => continue,
            }
        };

        mark_all(consumed, &matched_ids);
        model.routing.static_routes.push(StaticRoute {
            vrf: vdom.unwrap_or(DEFAULT_VRF).to_string(),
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
    for (edit_id, raw_name) in edit_blocks(tree, node_id) {
        let group = ensure_network_object_group(model, consumed, edit_id, vdom, raw_name);
        if tree.arena[edit_id].children.is_empty() {
            consumed.mark(edit_id);
            continue;
        }

        let mut start_ip: Option<Ipv4Addr> = None;
        let mut end_ip: Option<Ipv4Addr> = None;
        let mut range_ids: Vec<NodeId> = Vec::new();

        for (child_id, text) in leaf_children(tree, edit_id) {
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
            } else if let Some(ip) = strip_set_parsed::<Ipv4Addr>(text, "set start-ip ") {
                start_ip = Some(ip);
                range_ids.push(child_id);
            } else if let Some(ip) = strip_set_parsed::<Ipv4Addr>(text, "set end-ip ") {
                end_ip = Some(ip);
                range_ids.push(child_id);
            }
        }

        if let (Some(s), Some(e)) = (start_ip, end_ip) {
            group.prefixes.extend(ipv4_range_to_prefixes(s, e));
            mark_all(consumed, &range_ids);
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
    for (edit_id, raw_name) in edit_blocks(tree, node_id) {
        let group = ensure_network_object_group(model, consumed, edit_id, vdom, raw_name);
        if tree.arena[edit_id].children.is_empty() {
            consumed.mark(edit_id);
            continue;
        }
        for (child_id, text) in leaf_children(tree, edit_id) {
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
    for (edit_id, raw_name) in edit_blocks(tree, node_id) {
        let group = ensure_network_object_group(model, consumed, edit_id, vdom, raw_name);
        if tree.arena[edit_id].children.is_empty() {
            consumed.mark(edit_id);
            continue;
        }
        for (child_id, text) in leaf_children(tree, edit_id) {
            if let Some(m_rest) = text.strip_prefix("set member ") {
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
    for (edit_id, name) in edit_blocks(tree, node_id) {
        let group = model
            .security_mut()
            .application_groups
            .entry(name.to_string())
            .or_insert_with(|| ApplicationGroup::new(name));
        if tree.arena[edit_id].children.is_empty() {
            consumed.mark(edit_id);
            continue;
        }
        for (child_id, text) in leaf_children(tree, edit_id) {
            if let Some(m_rest) = text.strip_prefix("set member ") {
                for member in split_quoted_tokens(m_rest) {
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
    for (edit_id, name) in edit_blocks(tree, node_id) {
        let mut members: Vec<String> = Vec::new();
        let mut matched_ids: Vec<NodeId> = Vec::new();
        collect_fortios_app_list_members(tree, edit_id, &mut members, &mut matched_ids);
        if !members.is_empty() {
            let group = model
                .security_mut()
                .application_groups
                .entry(name.to_string())
                .or_insert_with(|| ApplicationGroup::new(name));
            for member in members {
                if !group.members.contains(&member) {
                    group.members.push(member);
                }
            }
            mark_all(consumed, &matched_ids);
        }
    }
}

fn collect_fortios_app_list_members(
    tree: &Tree,
    parent_id: NodeId,
    members: &mut Vec<String>,
    matched_ids: &mut Vec<NodeId>,
) {
    for (child_id, text, is_branch) in child_entries(tree, parent_id) {
        if is_branch {
            collect_fortios_app_list_members(tree, child_id, members, matched_ids);
        } else if let Some(rest) = text
            .strip_prefix("set application ")
            .or_else(|| text.strip_prefix("set member "))
        {
            members.extend(split_quoted_tokens(rest));
            matched_ids.push(child_id);
        }
    }
}

fn bind_fortios_policy_application_lists(
    tree: &Tree,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    for (root_child, text, _) in child_entries(tree, tree.root) {
        if text != "config firewall policy" {
            continue;
        }
        for (edit_id, id_str) in any_edit_blocks(tree, root_child) {
            let mut policy_name = format!("policy-{id_str}");
            let mut app_lists: Vec<(String, NodeId)> = Vec::new();
            for (leaf_id, ltext) in leaf_children(tree, edit_id) {
                if let Some(n) = strip_set_quoted(ltext, "set name ") {
                    policy_name = n.to_string();
                } else if let Some(list_name) = strip_set_quoted(ltext, "set application-list ") {
                    app_lists.push((list_name.to_string(), leaf_id));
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
        && let Some(ip) = parse_fortios_first::<Ipv4Addr>(val)
    {
        entry.extip = Some(ip);
        return true;
    }
    if let Some(val) = text.strip_prefix("set mappedip ")
        && let Some(ip) = parse_fortios_first::<Ipv4Addr>(val)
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
    if let Some(pf) = strip_enable_disable(text, "set portforward ") {
        entry.portforward = pf;
        return true;
    }
    if let Some(val) = text.strip_prefix("set protocol ") {
        entry.protocol = match strip_quotes(val).to_ascii_lowercase().as_str() {
            "tcp" => Some(6),
            "udp" => Some(17),
            _ => return false,
        };
        return true;
    }
    if let Some(val) = text.strip_prefix("set extport ")
        && let Some(p) = parse_fortios_first::<u16>(val)
    {
        entry.extport = Some(p);
        return true;
    }
    if let Some(val) = text.strip_prefix("set mappedport ")
        && let Some(p) = parse_fortios_first::<u16>(val)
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
    for (edit_id, raw_name) in edit_blocks(tree, node_id) {
        let name = scope_vdom_name(vdom, raw_name);
        let mut entry = FortiVipEntry::default();
        let mut matched_ids: Vec<NodeId> = Vec::new();
        for (child_id, text) in leaf_children(tree, edit_id) {
            if parse_fortios_vip_leaf(text, &mut entry) {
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

            mark_all(consumed, &matched_ids);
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
    for (edit_id, raw_name) in edit_blocks(tree, node_id) {
        let name = scope_vdom_name(vdom, raw_name);
        let mut start_ip: Option<Ipv4Addr> = None;
        let mut end_ip: Option<Ipv4Addr> = None;
        let mut overload = true;
        let mut matched_ids: Vec<NodeId> = Vec::new();

        for (child_id, text) in leaf_children(tree, edit_id) {
            if let Some(ip) = strip_set_parsed::<Ipv4Addr>(text, "set startip ") {
                start_ip = Some(ip);
                matched_ids.push(child_id);
            } else if let Some(ip) = strip_set_parsed::<Ipv4Addr>(text, "set endip ") {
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
            mark_all(consumed, &matched_ids);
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
    let section = add_line(tree, tree.root, "config firewall service group")?;
    for group in groups.values() {
        let edit = add_edit(tree, section, &group.name)?;
        if !group.members.is_empty() {
            emit_set_quoted_list(
                tree,
                edit,
                "member",
                group.members.iter().map(String::as_str),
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
        let section = add_line(tree, tree.root, "config firewall vip")?;
        for vip in vips {
            let edit = add_edit(tree, section, &vip.name)?;
            emit_set_opt(
                tree,
                edit,
                "extip",
                vip.match_ipv4_prefix().map(Ipv4Prefix::addr),
            )?;
            if let Some(mapped) = vip.translated_ipv4_prefix() {
                emit_set_quoted(tree, edit, "mappedip", &mapped.addr().to_string())?;
            }
            emit_set_quoted_opt(tree, edit, "extintf", vip.interface.as_deref())?;
            if let Some(vs) = model.virtual_servers().and_then(|m| m.get(&vip.name)) {
                add_line(tree, edit, "set portforward enable")?;
                emit_set_opt(
                    tree,
                    edit,
                    "protocol",
                    vs.protocol.map(|p| if p == 17 { "udp" } else { "tcp" }),
                )?;
                emit_set_opt(tree, edit, "extport", vs.vip_port)?;
                if let Some(pool) = model.lb_pools().and_then(|m| m.get(&vs.pool_name))
                    && let Some(member) = pool.members.first()
                    && member.port != 0
                {
                    emit_set(tree, edit, "mappedport", member.port)?;
                }
            }
        }
    }

    if let Some(nat_pools) = model.nat_pools()
        && !nat_pools.is_empty()
    {
        let section = add_line(tree, tree.root, "config firewall ippool")?;
        for pool in nat_pools.values() {
            let edit = add_edit(tree, section, &pool.name)?;
            emit_set(tree, edit, "startip", pool.start_ip)?;
            emit_set(tree, edit, "endip", pool.end_ip)?;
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

    for (child_id, text, is_branch) in child_entries(tree, node_id) {
        let matched = if is_branch {
            lower_bgp_sub_block(tree, child_id, text, vdom, &mut bgp, &mut refs, consumed)
        } else {
            lower_bgp_root_leaf(text, &mut bgp) && {
                consumed.mark(child_id);
                true
            }
        };
        saw_any |= matched;
    }

    if saw_any {
        model.structure_references_mut().extend(refs);
        model.routing.bgp_processes.push(bgp);
    }
}

fn lower_bgp_root_leaf(text: &str, bgp: &mut BgpProcess) -> bool {
    if let Some(asn) = strip_set_parsed::<u32>(text, "set as ") {
        bgp.local_as = asn;
        return true;
    }
    if let Some(rid) = strip_set_parsed::<Ipv4Addr>(text, "set router-id ") {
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

fn lower_scoped_policy_ref(
    text: &str,
    kw: &str,
    vdom: Option<&str>,
    kind: StructureKind,
    context: String,
    slot: &mut Option<String>,
    refs: &mut Vec<StructureRef>,
) -> bool {
    let Some(rest) = text.strip_prefix(kw) else {
        return false;
    };
    let name = scope_vdom_name(vdom, strip_quotes(rest));
    if name.is_empty() {
        return false;
    }
    *slot = Some(name.clone());
    push_ref(refs, kind, &name, context, format!("{kw}\"{name}\""));
    true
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
    for (edit_id, group_name) in edit_blocks(tree, section_id) {
        let grp = bgp
            .peer_groups
            .entry(group_name.to_string())
            .or_insert_with(|| BgpPeerGroup::new(group_name));
        matched_any = true;
        for (child_id, text) in leaf_children(tree, edit_id) {
            if lower_bgp_peer_group_leaf(text, group_name, vdom, grp, refs) {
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
    if let Some(asn) = strip_set_parsed::<u32>(text, "set remote-as ") {
        grp.remote_as = Some(asn);
        return true;
    }
    if let Some(nhs) = strip_enable_disable(text, "set next-hop-self ") {
        grp.next_hop_self = nhs;
        return true;
    }
    lower_scoped_policy_ref(
        text,
        "set route-map-in ",
        vdom,
        StructureKind::RoutePolicy,
        format!("bgp neighbor-group {group_name} import_policy"),
        &mut grp.import_policy,
        refs,
    ) || lower_scoped_policy_ref(
        text,
        "set route-map-out ",
        vdom,
        StructureKind::RoutePolicy,
        format!("bgp neighbor-group {group_name} export_policy"),
        &mut grp.export_policy,
        refs,
    )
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
    for (edit_id, peer_str) in edit_blocks(tree, section_id) {
        let Ok(peer_ip) = peer_str.parse::<IpAddr>() else {
            continue;
        };
        let nbr = bgp
            .neighbors
            .entry(peer_ip)
            .or_insert_with(|| BgpNeighbor::new(peer_ip));
        matched_any = true;

        if tree.arena[edit_id].children.is_empty() {
            consumed.mark(edit_id);
            continue;
        }
        for (child_id, text) in leaf_children(tree, edit_id) {
            if lower_bgp_neighbor_leaf(text, peer_ip, vdom, nbr, refs) {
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
    if let Some(asn) = strip_set_parsed::<u32>(text, "set remote-as ") {
        nbr.remote_as = Some(asn);
        return true;
    }
    if let Some(desc) = text.strip_prefix("set description ") {
        nbr.description = Some(strip_quotes(desc).to_string());
        return true;
    }
    if let Some(src) = strip_set_quoted(text, "set update-source ") {
        nbr.update_source = Some(src.to_string());
        push_ref(
            refs,
            StructureKind::Interface,
            src,
            format!("bgp neighbor {peer_ip} update_source"),
            format!("set update-source \"{src}\""),
        );
        return true;
    }
    if text == "set ebgp-enforce-multihop enable" {
        if nbr.ebgp_multihop.is_none() {
            nbr.ebgp_multihop = Some(255);
        }
        return true;
    }
    if let Some(ttl) = strip_set_parsed::<u8>(text, "set ebgp-multihop-ttl ") {
        nbr.ebgp_multihop = Some(ttl);
        return true;
    }
    if let Some(nhs) = strip_enable_disable(text, "set next-hop-self ") {
        nbr.next_hop_self = nhs;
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
    lower_bgp_neighbor_policy_leaf(text, peer_ip, vdom, nbr, refs)
        || lower_bgp_neighbor_advanced_leaf(text, nbr)
}

fn lower_bgp_neighbor_policy_leaf(
    text: &str,
    peer_ip: IpAddr,
    vdom: Option<&str>,
    nbr: &mut BgpNeighbor,
    refs: &mut Vec<StructureRef>,
) -> bool {
    if lower_scoped_policy_ref(
        text,
        "set route-map-in ",
        vdom,
        StructureKind::RoutePolicy,
        format!("bgp neighbor {peer_ip} import_policy"),
        &mut nbr.import_policy,
        refs,
    ) || lower_scoped_policy_ref(
        text,
        "set route-map-out ",
        vdom,
        StructureKind::RoutePolicy,
        format!("bgp neighbor {peer_ip} export_policy"),
        &mut nbr.export_policy,
        refs,
    ) || lower_scoped_policy_ref(
        text,
        "set prefix-list-in ",
        vdom,
        StructureKind::PrefixList,
        format!("bgp neighbor {peer_ip} prefix_list_in"),
        &mut nbr.distribute_list_in,
        refs,
    ) || lower_scoped_policy_ref(
        text,
        "set prefix-list-out ",
        vdom,
        StructureKind::PrefixList,
        format!("bgp neighbor {peer_ip} prefix_list_out"),
        &mut nbr.distribute_list_out,
        refs,
    ) {
        return true;
    }
    if let Some(grp) = strip_set_quoted(text, "set neighbor-group ") {
        nbr.peer_group = Some(grp.to_string());
        return true;
    }
    false
}

fn lower_bgp_neighbor_advanced_leaf(text: &str, nbr: &mut BgpNeighbor) -> bool {
    if text == "set default-originate enable" {
        nbr.default_originate = true;
        return true;
    }
    if let Some(rm) = strip_set_quoted(text, "set default-originate-routemap ") {
        nbr.default_originate = true;
        nbr.default_originate_route_map = Some(rm.to_string());
        return true;
    }
    if let Some(asn) = strip_set_parsed::<u32>(text, "set local-as ") {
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
    if let Some(n) = strip_set_parsed::<u8>(text, "set allowas-in ") {
        nbr.allowas_in = Some(n);
        return true;
    }
    if text == "set remove-private-as enable" {
        nbr.remove_private_as = true;
        return true;
    }
    if let Some(w) = strip_set_parsed::<u32>(text, "set weight ") {
        nbr.weight = Some(w);
        return true;
    }
    if let Some(shut) = strip_enable_disable(text, "set shutdown ") {
        nbr.enabled = !shut;
        return true;
    }
    if let Some(act) = strip_enable_disable(text, "set activate ") {
        nbr.activated = Some(act);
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
    for (edit_id, _) in any_edit_blocks(tree, section_id) {
        for (child_id, text) in leaf_children(tree, edit_id) {
            if !is_v6 && let Some(v4) = parse_fortios_ipv4(text, "set prefix ") {
                bgp.networks.push(IpPrefix::V4(v4));
                consumed.mark(child_id);
                matched_any = true;
            } else if is_v6 && let Some(v6) = strip_set_parsed::<Ipv6Prefix>(text, "set prefix6 ") {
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
    for (edit_id, _) in any_edit_blocks(tree, section_id) {
        let mut prefix: Option<IpPrefix> = None;
        let mut summary_only = false;
        let mut matched_ids = Vec::new();
        for (child_id, text) in leaf_children(tree, edit_id) {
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
            mark_all(consumed, &matched_ids);
            matched_any = true;
        }
    }
    matched_any
}

fn lower_redistribute_status(
    tree: &Tree,
    section_id: NodeId,
    vdom: Option<&str>,
    allow_route_map: bool,
    consumed: &mut ConsumedNodes,
) -> Option<(bool, Option<String>)> {
    let mut enabled = false;
    let mut policy: Option<String> = None;
    let mut matched_ids = Vec::new();
    for (child_id, text) in leaf_children(tree, section_id) {
        if let Some(st) = strip_enable_disable(text, "set status ") {
            enabled = st;
            matched_ids.push(child_id);
        } else if allow_route_map && let Some(rm_rest) = text.strip_prefix("set route-map ") {
            let rm = scope_vdom_name(vdom, strip_quotes(rm_rest));
            if !rm.is_empty() {
                policy = Some(rm);
                matched_ids.push(child_id);
            }
        }
    }
    if matched_ids.is_empty() {
        return None;
    }
    mark_all(consumed, &matched_ids);
    Some((enabled, policy))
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
    let Some((enabled, policy)) = lower_redistribute_status(tree, section_id, vdom, true, consumed)
    else {
        return false;
    };
    if enabled {
        if let Some(rm) = &policy {
            push_ref(
                refs,
                StructureKind::RoutePolicy,
                rm,
                format!("bgp redistribute {proto}"),
                format!("set route-map \"{rm}\""),
            );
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

    for (child_id, text, is_branch) in child_entries(tree, node_id) {
        let matched = if is_branch {
            lower_ospf_sub_block(tree, child_id, text, &mut ospf, consumed)
        } else {
            lower_ospf_root_leaf(text, &mut ospf) && {
                consumed.mark(child_id);
                true
            }
        };
        saw_any |= matched;
    }

    if saw_any {
        model.routing.ospf_processes.push(ospf);
    }
}

fn lower_ospf_root_leaf(text: &str, ospf: &mut OspfProcess) -> bool {
    if let Some(rid) = strip_set_parsed::<Ipv4Addr>(text, "set router-id ") {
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
    for (edit_id, area_str) in edit_blocks(tree, section_id) {
        let Some(area_id) = parse_ospf_area(area_str) else {
            continue;
        };
        let area = ospf.areas.entry(area_id).or_insert(OspfArea {
            id: area_id,
            stub: false,
            nssa: false,
        });
        matched_any = true;

        if tree.arena[edit_id].children.is_empty() {
            consumed.mark(edit_id);
            continue;
        }
        for (child_id, text) in leaf_children(tree, edit_id) {
            match text {
                "set type stub" => (area.stub, area.nssa) = (true, false),
                "set type nssa" => (area.stub, area.nssa) = (false, true),
                "set type regular" => (area.stub, area.nssa) = (false, false),
                _ => continue,
            }
            consumed.mark(child_id);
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
    for (edit_id, _) in any_edit_blocks(tree, section_id) {
        let mut iface_name: Option<String> = None;
        let mut cost: Option<u32> = None;
        let mut area: Option<u32> = None;
        let mut matched_ids = Vec::new();

        for (child_id, text) in leaf_children(tree, edit_id) {
            if let Some(name) = strip_set_quoted(text, "set interface ") {
                iface_name = Some(name.to_string());
                matched_ids.push(child_id);
            } else if let Some(c) = strip_set_parsed::<u32>(text, "set cost ") {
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
            mark_all(consumed, &matched_ids);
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
    for (edit_id, _) in any_edit_blocks(tree, section_id) {
        let mut prefix: Option<Ipv4Prefix> = None;
        let mut area: Option<u32> = None;
        let mut matched_ids = Vec::new();

        for (child_id, text) in leaf_children(tree, edit_id) {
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
                mark_all(consumed, &matched_ids);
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
    let Some((enabled, _)) = lower_redistribute_status(tree, section_id, None, false, consumed)
    else {
        return false;
    };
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

fn add_line(tree: &mut Tree, parent: NodeId, line: &str) -> Result<NodeId, RenderError> {
    Ok(tree.add_child(parent, line, false, false)?)
}

fn add_edit(tree: &mut Tree, section: NodeId, name: &str) -> Result<NodeId, RenderError> {
    add_line(tree, section, &format!("edit \"{name}\""))
}

fn add_edit_num(
    tree: &mut Tree,
    section: NodeId,
    num: impl std::fmt::Display,
) -> Result<NodeId, RenderError> {
    add_line(tree, section, &format!("edit {num}"))
}

fn emit_set(
    tree: &mut Tree,
    parent: NodeId,
    key: &str,
    val: impl std::fmt::Display,
) -> Result<(), RenderError> {
    add_line(tree, parent, &format!("set {key} {val}"))?;
    Ok(())
}

fn emit_set_quoted(
    tree: &mut Tree,
    parent: NodeId,
    key: &str,
    val: &str,
) -> Result<(), RenderError> {
    add_line(tree, parent, &format!("set {key} \"{val}\""))?;
    Ok(())
}

fn emit_set_opt<T: std::fmt::Display>(
    tree: &mut Tree,
    parent: NodeId,
    key: &str,
    val: Option<T>,
) -> Result<(), RenderError> {
    if let Some(v) = val {
        emit_set(tree, parent, key, v)?;
    }
    Ok(())
}

fn emit_set_quoted_opt(
    tree: &mut Tree,
    parent: NodeId,
    key: &str,
    val: Option<&str>,
) -> Result<(), RenderError> {
    if let Some(v) = val {
        emit_set_quoted(tree, parent, key, v)?;
    }
    Ok(())
}

fn emit_set_enable(
    tree: &mut Tree,
    parent: NodeId,
    key: &str,
    enabled: bool,
) -> Result<(), RenderError> {
    if enabled {
        add_line(tree, parent, &format!("set {key} enable"))?;
    }
    Ok(())
}

fn emit_set_ipv4(
    tree: &mut Tree,
    parent: NodeId,
    key: &str,
    pfx: Ipv4Prefix,
) -> Result<(), RenderError> {
    add_line(
        tree,
        parent,
        &format!("set {key} {} {}", pfx.addr(), pfx.mask()),
    )?;
    Ok(())
}

fn emit_set_quoted_list<'a, I>(
    tree: &mut Tree,
    parent: NodeId,
    key: &str,
    items: I,
) -> Result<(), RenderError>
where
    I: IntoIterator<Item = &'a str>,
{
    add_line(
        tree,
        parent,
        &format!("set {key} {}", format_quoted_list(items)),
    )?;
    Ok(())
}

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

    let section = add_line(tree, tree.root, "config system interface")?;
    for iface in interfaces.values() {
        let edit = add_edit(tree, section, &iface.name)?;
        emit_set_quoted_opt(tree, edit, "vdom", iface.vrf())?;
        if iface.tunnel.is_some() {
            add_line(tree, edit, "set type tunnel")?;
        } else if let Some(members) = agg_members.get(iface.name.as_str()) {
            add_line(tree, edit, "set type aggregate")?;
            emit_set_quoted_list(tree, edit, "member", members.iter().copied())?;
        }
        emit_set_opt(tree, edit, "vlanid", iface.native_vlan())?;
        if let Some(parent) = iface.bundle_id()
            && (iface.native_vlan().is_some()
                || iface.tunnel.is_some()
                || !interfaces.contains_key(parent))
        {
            emit_set_quoted(tree, edit, "interface", parent)?;
        }
        if let Some(&primary) = iface.ipv4_addresses().first() {
            emit_set_ipv4(tree, edit, "ip", primary)?;
        }
        if iface.ipv4_addresses().len() > 1 {
            add_line(tree, edit, "set secondary-IP enable")?;
            let sec = add_line(tree, edit, "config secondaryip")?;
            for (idx, &extra) in iface.ipv4_addresses().iter().skip(1).enumerate() {
                let sec_edit = add_edit_num(tree, sec, idx + 1)?;
                emit_set_ipv4(tree, sec_edit, "ip", extra)?;
            }
        }
        emit_interface_ipv6(tree, edit, iface.ipv6_addresses())?;
        emit_set_quoted_opt(tree, edit, "description", iface.description.as_deref())?;
        emit_set_opt(tree, edit, "mtu", iface.mtu)?;
        if !iface.enabled {
            add_line(tree, edit, "set status down")?;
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
    let ipv6_sec = add_line(tree, edit, "config ipv6")?;
    emit_set_opt(tree, ipv6_sec, "ip6-address", ipv6_addresses.first())?;
    if ipv6_addresses.len() > 1 {
        let extra_sec = add_line(tree, ipv6_sec, "config ip6-extra-addr")?;
        for (idx, extra) in ipv6_addresses.iter().skip(1).enumerate() {
            let extra_edit = add_edit_num(tree, extra_sec, idx + 1)?;
            emit_set(tree, extra_edit, "prefix", extra)?;
        }
    }
    Ok(())
}

fn is_wildcard_fqdn_group(g: &NetworkObjectGroup) -> bool {
    g.prefixes.is_empty()
        && g.nested_groups.is_empty()
        && !g.fqdns.is_empty()
        && g.fqdns.iter().all(|f| f.starts_with("*."))
}

fn emit_firewall_object_groups(
    tree: &mut Tree,
    groups: &hier_config_ir::CatalogMap<NetworkObjectGroup>,
) -> Result<(), RenderError> {
    let wildcard_fqdn_groups: Vec<&NetworkObjectGroup> = groups
        .values()
        .map(std::sync::Arc::as_ref)
        .filter(|g| is_wildcard_fqdn_group(g))
        .collect();
    let addr_groups: Vec<&NetworkObjectGroup> = groups
        .values()
        .map(std::sync::Arc::as_ref)
        .filter(|g| {
            (!g.prefixes.is_empty() || g.nested_groups.is_empty()) && !is_wildcard_fqdn_group(g)
        })
        .collect();
    if !addr_groups.is_empty() {
        let section = add_line(tree, tree.root, "config firewall address")?;
        for group in addr_groups {
            let edit = add_edit(tree, section, &group.name)?;
            if !group.prefixes.is_empty() {
                add_line(tree, edit, "set type ipmask")?;
                for &pfx in &group.prefixes {
                    emit_set_ipv4(tree, edit, "subnet", pfx)?;
                }
            } else if !group.fqdns.is_empty() {
                add_line(tree, edit, "set type fqdn")?;
                for fqdn in &group.fqdns {
                    emit_set_quoted(tree, edit, "fqdn", fqdn)?;
                }
            }
        }
    }
    if !wildcard_fqdn_groups.is_empty() {
        let section = add_line(tree, tree.root, "config firewall wildcard-fqdn custom")?;
        for group in wildcard_fqdn_groups {
            let edit = add_edit(tree, section, &group.name)?;
            for fqdn in &group.fqdns {
                emit_set_quoted(tree, edit, "wildcard-fqdn", fqdn)?;
            }
        }
    }

    let nested_groups: Vec<&NetworkObjectGroup> = groups
        .values()
        .map(std::sync::Arc::as_ref)
        .filter(|g| !g.nested_groups.is_empty())
        .collect();
    if !nested_groups.is_empty() {
        let section = add_line(tree, tree.root, "config firewall addrgrp")?;
        for group in nested_groups {
            let edit = add_edit(tree, section, &group.name)?;
            emit_set_quoted_list(
                tree,
                edit,
                "member",
                group.nested_groups.iter().map(String::as_str),
            )?;
        }
    }

    Ok(())
}

fn emit_router_bgp(tree: &mut Tree, processes: &[BgpProcess]) -> Result<(), RenderError> {
    for bgp in processes {
        let section = add_line(tree, tree.root, "config router bgp")?;
        emit_set(tree, section, "as", bgp.local_as)?;
        emit_set_opt(tree, section, "router-id", bgp.router_id)?;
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
    let section = add_line(tree, parent, "config neighbor")?;
    for nbr in neighbors.values() {
        let edit = add_edit(tree, section, &nbr.peer_ip.to_string())?;
        emit_set_opt(tree, edit, "remote-as", nbr.remote_as)?;
        emit_set_quoted_opt(tree, edit, "description", nbr.description.as_deref())?;
        emit_set_quoted_opt(tree, edit, "update-source", nbr.update_source.as_deref())?;
        if let Some(ttl) = nbr.ebgp_multihop {
            if ttl == 255 {
                add_line(tree, edit, "set ebgp-enforce-multihop enable")?;
            } else {
                emit_set(tree, edit, "ebgp-multihop-ttl", ttl)?;
            }
        }
        emit_set_enable(tree, edit, "next-hop-self", nbr.next_hop_self)?;
        emit_set_enable(
            tree,
            edit,
            "route-reflector-client",
            nbr.route_reflector_client,
        )?;
        if nbr.send_community {
            add_line(tree, edit, "set send-community both")?;
        }
        emit_set_quoted_opt(tree, edit, "route-map-in", nbr.import_policy.as_deref())?;
        emit_set_quoted_opt(tree, edit, "route-map-out", nbr.export_policy.as_deref())?;
        emit_bgp_neighbor_advanced(tree, edit, nbr)?;
    }
    Ok(())
}

fn emit_bgp_neighbor_advanced(
    tree: &mut Tree,
    edit: NodeId,
    nbr: &BgpNeighbor,
) -> Result<(), RenderError> {
    emit_set_enable(tree, edit, "default-originate", nbr.default_originate)?;
    emit_set_quoted_opt(
        tree,
        edit,
        "default-originate-routemap",
        nbr.default_originate_route_map.as_deref(),
    )?;
    emit_set_opt(tree, edit, "local-as", nbr.local_as)?;
    emit_set_enable(tree, edit, "local-as-no-prepend", nbr.local_as_no_prepend)?;
    emit_set_enable(tree, edit, "local-as-replace-as", nbr.local_as_replace_as)?;
    emit_set_opt(tree, edit, "allowas-in", nbr.allowas_in)?;
    emit_set_enable(tree, edit, "remove-private-as", nbr.remove_private_as)?;
    emit_set_opt(tree, edit, "weight", nbr.weight)?;
    emit_set_enable(tree, edit, "shutdown", !nbr.enabled)?;
    emit_set_opt(
        tree,
        edit,
        "activate",
        nbr.activated.map(|a| if a { "enable" } else { "disable" }),
    )?;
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
        let section = add_line(tree, parent, "config network")?;
        for (idx, pfx) in v4.into_iter().enumerate() {
            let edit = add_edit_num(tree, section, idx + 1)?;
            emit_set_ipv4(tree, edit, "prefix", pfx)?;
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
        let section = add_line(tree, parent, "config network6")?;
        for (idx, pfx) in v6.into_iter().enumerate() {
            let edit = add_edit_num(tree, section, idx + 1)?;
            emit_set(tree, edit, "prefix6", pfx)?;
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
    let section = add_line(tree, parent, "config aggregate-address")?;
    for (idx, agg) in aggregates.iter().enumerate() {
        let edit = add_edit_num(tree, section, idx + 1)?;
        if let IpPrefix::V4(v4) = agg.prefix {
            emit_set_ipv4(tree, edit, "prefix", v4)?;
        }
        emit_set_enable(tree, edit, "summary-only", agg.summary_only)?;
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
            let sec = add_line(tree, parent, &format!("config redistribute \"{proto}\""))?;
            add_line(tree, sec, "set status enable")?;
            emit_set_quoted_opt(tree, sec, "route-map", policy.as_deref())?;
        }
    }
    Ok(())
}

fn emit_router_ospf(tree: &mut Tree, processes: &[OspfProcess]) -> Result<(), RenderError> {
    for ospf in processes {
        let section = add_line(tree, tree.root, "config router ospf")?;
        emit_set_opt(tree, section, "router-id", ospf.router_id)?;
        if !ospf.passive_interfaces.is_empty() {
            emit_set_quoted_list(
                tree,
                section,
                "passive-interface",
                ospf.passive_interfaces.iter().map(String::as_str),
            )?;
        }
        emit_ospf_areas(tree, section, &ospf.areas)?;
        emit_ospf_interfaces(tree, section, ospf)?;
        emit_ospf_networks(tree, section, &ospf.networks)?;
        for (enabled, proto) in [
            (ospf.redistribute_connected, "connected"),
            (ospf.redistribute_static, "static"),
        ] {
            if enabled {
                let sec = add_line(tree, section, &format!("config redistribute \"{proto}\""))?;
                add_line(tree, sec, "set status enable")?;
            }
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
    let area_sec = add_line(tree, section, "config area")?;
    for area in areas.values() {
        let edit = add_edit_num(tree, area_sec, format_ospf_area_dotted(area.id))?;
        if area.stub {
            add_line(tree, edit, "set type stub")?;
        } else if area.nssa {
            add_line(tree, edit, "set type nssa")?;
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
    let if_sec = add_line(tree, section, "config ospf-interface")?;
    for iface in ospf_ifaces {
        let edit = add_edit(tree, if_sec, iface)?;
        emit_set_quoted(tree, edit, "interface", iface)?;
        emit_set_opt(tree, edit, "cost", ospf.interface_costs.get(iface).copied())?;
        emit_set_opt(
            tree,
            edit,
            "area",
            ospf.interface_areas
                .get(iface)
                .copied()
                .map(format_ospf_area_dotted),
        )?;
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
    let net_sec = add_line(tree, section, "config network")?;
    for (idx, net) in networks.iter().enumerate() {
        let edit = add_edit_num(tree, net_sec, idx + 1)?;
        emit_set_ipv4(tree, edit, "prefix", net.prefix)?;
        emit_set(tree, edit, "area", format_ospf_area_dotted(net.area))?;
    }
    Ok(())
}

fn emit_static_routes(tree: &mut Tree, routes: &[StaticRoute]) -> Result<(), RenderError> {
    let v4_routes: Vec<&StaticRoute> = routes.iter().filter(|r| r.prefix.is_ipv4()).collect();
    if !v4_routes.is_empty() {
        let section = add_line(tree, tree.root, "config router static")?;
        for (idx, route) in v4_routes.into_iter().enumerate() {
            let edit = add_edit_num(tree, section, idx + 1)?;
            if let IpPrefix::V4(v4) = route.prefix {
                emit_set_ipv4(tree, edit, "dst", v4)?;
            }
            emit_route_next_hop(tree, edit, route)?;
        }
    }

    let v6_routes: Vec<&StaticRoute> = routes.iter().filter(|r| r.prefix.is_ipv6()).collect();
    if !v6_routes.is_empty() {
        let section = add_line(tree, tree.root, "config router static6")?;
        for (idx, route) in v6_routes.into_iter().enumerate() {
            let edit = add_edit_num(tree, section, idx + 1)?;
            emit_set(tree, edit, "dst", route.prefix)?;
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
        StaticRouteNextHop::Ip { address } => emit_set(tree, edit, "gateway", address)?,
        StaticRouteNextHop::Interface { interface } => {
            emit_set_quoted(tree, edit, "device", interface)?;
        }
        StaticRouteNextHop::InterfaceAndIp { interface, address } => {
            emit_set(tree, edit, "gateway", address)?;
            emit_set_quoted(tree, edit, "device", interface)?;
        }
        StaticRouteNextHop::Discard => {
            add_line(tree, edit, "set blackhole enable")?;
        }
        StaticRouteNextHop::NextVrf { .. } => {
            return Err(RenderError::UnsupportedFeature {
                platform: Platform::FortinetFortios,
                feature: "static_route.next_vrf".to_string(),
            });
        }
    }
    emit_set_opt(tree, edit, "distance", route.admin_distance)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Prefix-list, route-map, IPsec VPN, SD-WAN, PBR, and FortiOS 7.4+ lowering/emit
// ---------------------------------------------------------------------------

fn for_each_config_rule(
    tree: &Tree,
    edit_id: NodeId,
    mut on_rule: impl FnMut(NodeId, Option<u32>),
) {
    for (sub_id, text, _) in child_entries(tree, edit_id) {
        if text != "config rule" {
            continue;
        }
        for (rule_id, seq_str) in any_edit_blocks(tree, sub_id) {
            on_rule(rule_id, seq_str.parse::<u32>().ok());
        }
    }
}

fn lower_router_prefix_list(
    tree: &Tree,
    node_id: NodeId,
    is_v6: bool,
    vdom: Option<&str>,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    for (edit_id, raw_name) in edit_blocks(tree, node_id) {
        let name = scope_vdom_name(vdom, raw_name);
        let mut pl = PrefixList {
            name: name.clone(),
            entries: Vec::new(),
        };
        let mut saw_rule = false;

        for_each_config_rule(tree, edit_id, |rule_id, seq| {
            if let Some(entry) = lower_prefix_list_rule(tree, rule_id, seq, is_v6, consumed) {
                pl.entries.push(entry);
                saw_rule = true;
            }
        });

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
        draft.action = match strip_quotes(act_s) {
            "permit" => AclAction::Permit,
            "deny" => AclAction::Deny,
            _ => return false,
        };
        return true;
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
    if let Some(ge) = strip_set_parsed::<u8>(text, "set ge ") {
        if ge > 0 {
            draft.min_prefix_len = Some(ge);
        }
        return true;
    }
    if let Some(le) = strip_set_parsed::<u8>(text, "set le ") {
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

    for (leaf_id, text) in leaf_children(tree, rule_id) {
        if lower_prefix_list_rule_leaf(text, is_v6, &mut draft) {
            matched_ids.push(leaf_id);
        }
    }

    let prefix = draft.prefix?;
    mark_all(consumed, &matched_ids);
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
    for (edit_id, raw_name) in edit_blocks(tree, node_id) {
        let name = scope_vdom_name(vdom, raw_name);
        let mut policy = RoutePolicy {
            name: name.clone(),
            statements: Vec::new(),
        };
        let mut refs: Vec<StructureRef> = Vec::new();

        for_each_config_rule(tree, edit_id, |rule_id, seq| {
            if let Some(stmt) =
                lower_route_map_rule(tree, rule_id, &name, seq, vdom, &mut refs, consumed)
            {
                policy.statements.push(stmt);
            }
        });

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

    for (leaf_id, text) in leaf_children(tree, rule_id) {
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
    mark_all(consumed, &matched_ids);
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
        stmt.action = match strip_quotes(act_s) {
            "permit" => RoutePolicyAction::Permit,
            "deny" => RoutePolicyAction::Deny,
            _ => return false,
        };
        return true;
    }
    if let Some(pl_rest) = text
        .strip_prefix("set match-ip-address ")
        .or_else(|| text.strip_prefix("set match-ip6-address "))
    {
        let raw_pl = strip_quotes(pl_rest);
        if !raw_pl.is_empty() {
            let scoped = scope_vdom_name(vdom, raw_pl);
            stmt.match_prefix_lists.push(scoped.clone());
            push_ref(
                refs,
                StructureKind::PrefixList,
                &scoped,
                format!("route-map {rm_name} match-ip-address"),
                text.to_string(),
            );
            return true;
        }
    }
    if let Some(cl) = strip_set_quoted(text, "set match-community ") {
        stmt.match_communities.push(cl.to_string());
        return true;
    }
    if let Some(apl) = strip_set_quoted(text, "set match-as-path ") {
        stmt.match_as_path_lists.push(apl.to_string());
        return true;
    }
    if let Some(iface) = strip_set_quoted(text, "set match-interface ") {
        stmt.match_interfaces.push(iface.to_string());
        return true;
    }
    false
}

fn lower_route_map_set_leaf(
    text: &str,
    stmt: &mut RoutePolicyStatement,
    raw_communities: &mut Vec<String>,
    community_additive: &mut bool,
) -> bool {
    if let Some(lp) = strip_set_parsed::<u32>(text, "set set-local-preference ") {
        stmt.set_local_preference = Some(lp);
        return true;
    }
    if let Some(metric) = strip_set_parsed::<u32>(text, "set set-metric ") {
        stmt.set_metric = Some(metric);
        return true;
    }
    if let Some(ip) = strip_set_parsed::<IpAddr>(text, "set set-ip-nexthop ") {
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
    if let Some(add) = strip_enable_disable(text, "set set-community-additive ") {
        *community_additive = add;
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
    if let Some(tag) = strip_set_parsed::<u32>(text, "set set-tag ") {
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
    for (edit_id, raw_name) in edit_blocks(tree, node_id) {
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

        for (leaf_id, text) in leaf_children(tree, edit_id) {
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
    if let Some(underlay) = strip_set_quoted(text, "set interface ") {
        iface.set_bundle_id(underlay.to_string());
        push_ref(
            refs,
            StructureKind::Interface,
            underlay,
            format!("vpn ipsec phase1 {vpn_name} interface"),
            text.to_string(),
        );
        return true;
    }
    if let Some(ip) = strip_set_parsed::<IpAddr>(text, "set remote-gw ") {
        tunnel.destination_ip = Some(ip);
        return true;
    }
    if let Some(ip) = strip_set_parsed::<IpAddr>(text, "set local-gw ") {
        if !ip.is_unspecified() {
            tunnel.source_ip = Some(ip);
        }
        return true;
    }
    if let Some(prop) = strip_set_quoted(text, "set proposal ") {
        tunnel.ipsec_profile = Some(prop.to_string());
        return true;
    }
    if let Some(raw_psk) = strip_set_quoted(text, "set psksecret ") {
        tunnel.pre_shared_key = Some(SecretValue::new(raw_psk));
        return true;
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
    for (edit_id, raw_name) in edit_blocks(tree, node_id) {
        let mut phase1_name: Option<String> = None;
        let mut proposal: Option<String> = None;
        let mut dst_subnet: Option<Ipv4Prefix> = None;

        for (_, text) in leaf_children(tree, edit_id) {
            if let Some(p1_clean) = strip_set_quoted(text, "set phase1name ") {
                phase1_name = Some(scope_vdom_name(vdom, p1_clean));
            } else if let Some(p) = strip_set_quoted(text, "set proposal ") {
                proposal = Some(p.to_string());
            } else if let Some(pfx) = parse_fortios_ipv4(text, "set dst-subnet ") {
                dst_subnet = Some(pfx);
            }
        }

        if let Some(p1) = phase1_name {
            push_ref(
                model.structure_references_mut(),
                StructureKind::Interface,
                &p1,
                format!("vpn ipsec phase2 {raw_name} phase1name"),
                format!("set phase1name \"{p1}\""),
            );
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

fn push_service_portranges(group: &mut ServiceObjectGroup, protocol: IpProtocol, rest: &str) {
    for spec in split_quoted_tokens(rest) {
        if let Some(range) = parse_fortios_port_spec(&spec) {
            group.entries.push(ServiceObjectEntry {
                protocol,
                src_ports: Vec::new(),
                dst_ports: vec![range],
                icmp_type: None,
                icmp_code: None,
            });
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
    for (edit_id, raw_name) in edit_blocks(tree, node_id) {
        let name = scope_vdom_name(vdom, raw_name);
        let mut group = ServiceObjectGroup::new(&name);
        let mut matched_ids = Vec::new();

        for (leaf_id, text) in leaf_children(tree, edit_id) {
            if let Some(pr) = text.strip_prefix("set tcp-portrange ") {
                push_service_portranges(&mut group, IpProtocol::Tcp, pr);
                matched_ids.push(leaf_id);
            } else if let Some(pr) = text.strip_prefix("set udp-portrange ") {
                push_service_portranges(&mut group, IpProtocol::Udp, pr);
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
            mark_all(consumed, &matched_ids);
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
    for (sub_id, text, _) in child_entries(tree, node_id) {
        match text {
            "config zone" => {
                for (_, raw_z) in edit_blocks(tree, sub_id) {
                    zone_members
                        .entry(scope_vdom_name(vdom, raw_z))
                        .or_default();
                }
            }
            "config members" => {
                for edit_id in tree.arena[sub_id].children.iter() {
                    let mut iface_name: Option<String> = None;
                    let mut zone_name = scope_vdom_name(vdom, "virtual-wan-link");
                    for (_, ltext, _) in child_entries(tree, edit_id) {
                        if let Some(i) = strip_set_quoted(ltext, "set interface ") {
                            iface_name = Some(i.to_string());
                        } else if let Some(z) = strip_set_quoted(ltext, "set zone ") {
                            zone_name = scope_vdom_name(vdom, z);
                        }
                    }
                    if let Some(iface) = iface_name {
                        zone_members.entry(zone_name).or_default().push(iface);
                    }
                }
            }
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

fn lower_router_policy(
    tree: &Tree,
    node_id: NodeId,
    vdom: Option<&str>,
    model: &mut NeutralConfig,
    _consumed: &mut ConsumedNodes,
) {
    let policy_name = scope_vdom_name(vdom, "fortios-pbr");
    let mut pbr = PbrPolicy::new(&policy_name);
    for (edit_id, seq_str) in any_edit_blocks(tree, node_id) {
        let mut entry = PbrEntry {
            sequence: Some(seq_str.parse::<u32>().unwrap_or(10)),
            match_acl: None,
            set_next_hop: None,
            set_next_vrf: None,
            drop: false,
        };
        let mut input_dev: Option<String> = None;
        for (_, text, _) in child_entries(tree, edit_id) {
            if let Some(ip) = strip_set_parsed::<IpAddr>(text, "set gateway ")
                && !ip.is_unspecified()
            {
                entry.set_next_hop = Some(ip);
            } else if let Some(rest) = text.strip_prefix("set action ")
                && strip_quotes(rest).eq_ignore_ascii_case("stop-policy-routing")
            {
                entry.drop = true;
            } else if let Some(dev) = strip_set_quoted(text, "set input-device ") {
                input_dev = Some(dev.to_string());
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
    for (edit_id, rule_id) in any_edit_blocks(tree, node_id) {
        let name = scope_vdom_name(vdom, &format!("central-snat-{rule_id}"));
        let mut dst_intf: Option<String> = None;
        let mut pool_name: Option<String> = None;
        let mut nat_enabled = true;

        for (_, text, _) in child_entries(tree, edit_id) {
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
    let section = add_line(tree, tree.root, "config router prefix-list")?;
    for pl in prefix_lists.values() {
        let edit = add_edit(tree, section, &pl.name)?;
        if !pl.entries.is_empty() {
            let rules = add_line(tree, edit, "config rule")?;
            for (idx, entry) in pl.entries.iter().enumerate() {
                let seq = entry
                    .sequence
                    .unwrap_or_else(|| u32::try_from(idx + 1).unwrap_or(u32::MAX));
                let rule_edit = add_edit_num(tree, rules, seq)?;
                let act = match entry.action {
                    AclAction::Permit => "permit",
                    AclAction::Deny => "deny",
                };
                emit_set(tree, rule_edit, "action", act)?;
                match entry.prefix {
                    IpPrefix::V4(v4) if v4.addr().is_unspecified() && v4.prefix_len() == 0 => {
                        add_line(tree, rule_edit, "set prefix any")?;
                    }
                    IpPrefix::V4(v4) => emit_set_ipv4(tree, rule_edit, "prefix", v4)?,
                    IpPrefix::V6(v6) => emit_set(tree, rule_edit, "prefix6", v6)?,
                }
                emit_set_opt(tree, rule_edit, "ge", entry.min_prefix_len)?;
                emit_set_opt(tree, rule_edit, "le", entry.max_prefix_len)?;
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
    let section = add_line(tree, tree.root, "config router route-map")?;
    for rp in route_policies.values() {
        let edit = add_edit(tree, section, &rp.name)?;
        if !rp.statements.is_empty() {
            let rules = add_line(tree, edit, "config rule")?;
            for (idx, stmt) in rp.statements.iter().enumerate() {
                let seq = stmt
                    .sequence
                    .unwrap_or_else(|| u32::try_from((idx + 1) * 10).unwrap_or(u32::MAX));
                let rule_edit = add_edit_num(tree, rules, seq)?;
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
    emit_set(tree, rule_edit, "action", act)?;
    for (key, items) in [
        ("match-ip-address", &stmt.match_prefix_lists),
        ("match-community", &stmt.match_communities),
        ("match-as-path", &stmt.match_as_path_lists),
        ("match-interface", &stmt.match_interfaces),
    ] {
        for item in items {
            emit_set_quoted(tree, rule_edit, key, item)?;
        }
    }
    Ok(())
}

fn emit_route_map_statement_sets(
    tree: &mut Tree,
    rule_edit: NodeId,
    stmt: &RoutePolicyStatement,
) -> Result<(), RenderError> {
    emit_set_opt(
        tree,
        rule_edit,
        "set-local-preference",
        stmt.set_local_preference,
    )?;
    emit_set_opt(tree, rule_edit, "set-metric", stmt.set_metric)?;
    emit_set_opt(tree, rule_edit, "set-ip-nexthop", stmt.set_next_hop)?;
    if !stmt.set_as_path_prepend.is_empty() {
        let as_str = stmt
            .set_as_path_prepend
            .iter()
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join(" ");
        emit_set_quoted(tree, rule_edit, "set-aspath", &as_str)?;
    }
    if !stmt.set_communities.is_empty() {
        emit_set_quoted_list(
            tree,
            rule_edit,
            "set-community",
            stmt.set_communities.iter().map(String::as_str),
        )?;
    } else if !stmt.add_communities.is_empty() {
        emit_set_quoted_list(
            tree,
            rule_edit,
            "set-community",
            stmt.add_communities.iter().map(String::as_str),
        )?;
        add_line(tree, rule_edit, "set set-community-additive enable")?;
    }
    emit_set_opt(
        tree,
        rule_edit,
        "set-origin",
        stmt.set_origin.map(|o| match o {
            BgpOrigin::Igp => "igp",
            BgpOrigin::Egp => "egp",
            BgpOrigin::Incomplete => "incomplete",
        }),
    )?;
    emit_set_opt(tree, rule_edit, "set-tag", stmt.set_tag)?;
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
    let section = add_line(tree, tree.root, "config vpn ipsec phase1-interface")?;
    for iface in ipsec_tunnels {
        let Some(tunnel) = &iface.tunnel else {
            continue;
        };
        let edit = add_edit(tree, section, &iface.name)?;
        emit_set_quoted_opt(tree, edit, "interface", iface.bundle_id.as_deref())?;
        emit_set_opt(tree, edit, "remote-gw", tunnel.destination_ip)?;
        emit_set_opt(tree, edit, "local-gw", tunnel.source_ip)?;
        emit_set_opt(tree, edit, "proposal", tunnel.ipsec_profile.as_deref())?;
        emit_set_opt(
            tree,
            edit,
            "psksecret",
            tunnel.pre_shared_key.as_ref().map(SecretValue::reveal),
        )?;
    }
    Ok(())
}

fn format_port_range(p: PortRange) -> String {
    if p.start() == p.end() {
        p.start().to_string()
    } else {
        format!("{}-{}", p.start(), p.end())
    }
}

fn emit_firewall_service_custom(
    tree: &mut Tree,
    services: &hier_config_ir::catalog::CatalogMap<ServiceObjectGroup>,
) -> Result<(), RenderError> {
    if services.is_empty() {
        return Ok(());
    }
    let section = add_line(tree, tree.root, "config firewall service custom")?;
    for svc in services.values() {
        let edit = add_edit(tree, section, &svc.name)?;
        let mut tcp_ports = Vec::new();
        let mut udp_ports = Vec::new();
        let mut has_icmp = false;
        for entry in &svc.entries {
            match entry.protocol {
                IpProtocol::Tcp => {
                    tcp_ports.extend(entry.dst_ports.iter().copied().map(format_port_range));
                }
                IpProtocol::Udp => {
                    udp_ports.extend(entry.dst_ports.iter().copied().map(format_port_range));
                }
                IpProtocol::Icmp => has_icmp = true,
                _ => {}
            }
        }
        if has_icmp {
            add_line(tree, edit, "set protocol ICMP")?;
        }
        if !tcp_ports.is_empty() {
            emit_set(tree, edit, "tcp-portrange", tcp_ports.join(" "))?;
        }
        if !udp_ports.is_empty() {
            emit_set(tree, edit, "udp-portrange", udp_ports.join(" "))?;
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
