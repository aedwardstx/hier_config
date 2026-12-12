//! Bidirectional vendor-neutral codec for Fortinet `FortiOS` (`Platform::FortinetFortios`).
//!
//! Covers `config system global` (`set hostname`), `config system interface`
//! (`edit "<name>"` with IPv4, description, admin status, MTU, VDOM/VRF), and
//! `config router static` / `config router static6`.

use hier_config_core::{NodeId, Platform, Tree};
use hier_config_ir::codec::{LowerError, PlatformCodec, RenderError};
use hier_config_ir::primitives::{IpPrefix, Ipv4Prefix, Ipv6Prefix};
use hier_config_ir::residual::ConsumedNodes;
use hier_config_ir::schema::{
    DEFAULT_VRF, NeutralConfig, NeutralInterface, StaticRoute, StaticRouteNextHop, StructureId,
    StructureKind, StructureRef,
};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};

/// Bidirectional [`PlatformCodec`] implementation for Fortinet `FortiOS`.
#[derive(Debug, Clone, Copy, Default)]
pub struct FortinetFortiosCodec;

/// Shared static [`FortinetFortiosCodec`] instance registered for [`Platform::FortinetFortios`].
pub static FORTINET_FORTIOS_CODEC: FortinetFortiosCodec = FortinetFortiosCodec;

impl PlatformCodec for FortinetFortiosCodec {
    fn platform(&self) -> Platform {
        Platform::FortinetFortios
    }

    fn canonicalize_tree(&self, tree: &Tree) -> Result<Tree, LowerError> {
        let mut out = Tree::new(tree.driver.clone());
        let root_children: Vec<NodeId> = tree.arena[tree.root].children.iter().collect();

        for child_id in root_children {
            let Some(node) = tree.get(child_id) else {
                continue;
            };
            let text = node.text.trim();
            if text.is_empty() || text == "end" || text == "next" {
                continue;
            }

            let new_parent = out.add_child(out.root, text, false, false)?;
            match text {
                "config system global" => {
                    canonicalize_system_global(tree, child_id, &mut out, new_parent)?;
                }
                "config system interface" => {
                    canonicalize_system_interface(tree, child_id, &mut out, new_parent)?;
                }
                "config router static" => {
                    canonicalize_router_static(tree, child_id, &mut out, new_parent, false)?;
                }
                "config router static6" => {
                    canonicalize_router_static(tree, child_id, &mut out, new_parent, true)?;
                }
                "config system zone" => {
                    crate::firewall_codecs::canonicalize_fortios_system_zone(
                        tree, child_id, &mut out, new_parent,
                    )?;
                }
                "config firewall policy" => {
                    crate::firewall_codecs::canonicalize_fortios_firewall_policy(
                        tree, child_id, &mut out, new_parent,
                    )?;
                }
                _ => {
                    copy_children_strip_delimiters(tree, child_id, &mut out, new_parent)?;
                }
            }
        }

        Ok(out)
    }

    fn lower(
        &self,
        canonical_tree: &Tree,
        consumed: &mut ConsumedNodes,
    ) -> Result<NeutralConfig, LowerError> {
        let mut model = NeutralConfig::new();
        let root_children: Vec<NodeId> = canonical_tree.arena[canonical_tree.root]
            .children
            .iter()
            .collect();

        for child_id in root_children {
            let Some(node) = canonical_tree.get(child_id) else {
                continue;
            };
            match node.text.trim() {
                "config system global" => {
                    lower_system_global(canonical_tree, child_id, &mut model, consumed);
                }
                "config system interface" => {
                    lower_system_interface(canonical_tree, child_id, &mut model, consumed);
                }
                "config router static" => {
                    lower_router_static(canonical_tree, child_id, false, &mut model, consumed);
                }
                "config router static6" => {
                    lower_router_static(canonical_tree, child_id, true, &mut model, consumed);
                }
                _ => {}
            }
        }

        crate::firewall_codecs::lower_fortios_firewall(canonical_tree, &mut model, consumed);

        model.structure_references.sort_by(|a, b| {
            (&a.target, &a.context, &a.line_text).cmp(&(&b.target, &b.context, &b.line_text))
        });

        Ok(model)
    }

    fn emit(&self, model: &NeutralConfig) -> Result<Tree, RenderError> {
        let mut tree = Tree::for_platform(Platform::FortinetFortios);

        if let Some(hostname) = &model.hostname {
            let global = tree.add_child(tree.root, "config system global", false, false)?;
            tree.add_child(
                global,
                &format!("set hostname \"{hostname}\""),
                false,
                false,
            )?;
        }

        emit_interfaces(&mut tree, &model.interfaces)?;
        emit_static_routes(&mut tree, &model.static_routes)?;
        crate::firewall_codecs::emit_fortios_firewall(&mut tree, model)?;

        Ok(tree)
    }
}

// ---------------------------------------------------------------------------
// Canonicalization helpers
// ---------------------------------------------------------------------------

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
                model.hostname = Some(host.to_string());
                consumed.mark(child_id);
            }
        }
    }
}

fn lower_system_interface(
    tree: &Tree,
    node_id: NodeId,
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
            .defined_structures
            .insert(StructureId::new(StructureKind::Interface, &name));
        let iface = model
            .interfaces
            .entry(name.clone())
            .or_insert_with(|| NeutralInterface::new(&name));

        let children: Vec<NodeId> = tree.arena[edit_id].children.iter().collect();
        if children.is_empty() {
            consumed.mark(edit_id);
            continue;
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
        model.structure_references.extend(refs);
    }
}

fn lower_interface_leaf(
    text: &str,
    iface_name: &str,
    iface: &mut NeutralInterface,
    refs: &mut Vec<StructureRef>,
) -> bool {
    if let Some(prefix) = parse_fortios_ipv4(text, "set ip ") {
        iface.ipv4_addresses.push(prefix);
        return true;
    }
    if let Some(rest) = text.strip_prefix("set description ") {
        iface.description = Some(strip_quotes(rest).to_string());
        return true;
    }
    if text == "set status down" {
        iface.enabled = false;
        return true;
    }
    if text == "set status up" {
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
            iface.vrf = Some(vdom.to_string());
            refs.push(StructureRef {
                target: StructureId::new(StructureKind::Vrf, vdom),
                context: format!("interface {iface_name} vrf"),
                line_text: Some(text.to_string()),
            });
            return true;
        }
    }
    false
}

fn lower_router_static(
    tree: &Tree,
    node_id: NodeId,
    is_v6: bool,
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

        let mut prefix: Option<IpPrefix> = None;
        let mut gateway: Option<IpAddr> = None;
        let mut device: Option<String> = None;
        let mut blackhole = false;
        let mut distance: Option<u8> = None;
        let mut matched_ids = Vec::new();

        for child_id in tree.arena[edit_id].children.iter() {
            let Some(child) = tree.get(child_id) else {
                continue;
            };
            if !child.is_leaf() {
                continue;
            }
            let text = child.text.trim();
            if !is_v6 && let Some(v4) = parse_fortios_ipv4(text, "set dst ") {
                prefix = Some(IpPrefix::V4(v4));
                matched_ids.push(child_id);
            } else if is_v6
                && let Some(rest) = text.strip_prefix("set dst ")
                && let Ok(v6) = rest.trim().parse::<Ipv6Prefix>()
            {
                prefix = Some(IpPrefix::V6(v6));
                matched_ids.push(child_id);
            } else if let Some(rest) = text.strip_prefix("set gateway ")
                && let Ok(ip) = rest.trim().parse::<IpAddr>()
            {
                gateway = Some(ip);
                matched_ids.push(child_id);
            } else if let Some(rest) = text.strip_prefix("set device ") {
                let dev = strip_quotes(rest);
                if !dev.is_empty() {
                    device = Some(dev.to_string());
                    matched_ids.push(child_id);
                }
            } else if text == "set blackhole enable" {
                blackhole = true;
                matched_ids.push(child_id);
            } else if let Some(rest) = text.strip_prefix("set distance ")
                && let Ok(ad) = rest.trim().parse::<u8>()
            {
                distance = Some(ad);
                matched_ids.push(child_id);
            }
        }

        let Some(prefix) = prefix else {
            continue;
        };

        let next_hop = if blackhole {
            StaticRouteNextHop::Discard
        } else {
            match (device, gateway) {
                (Some(interface), Some(address)) => {
                    model.structure_references.push(StructureRef {
                        target: StructureId::new(StructureKind::Interface, &interface),
                        context: "static_route next_hop".to_string(),
                        line_text: Some(format!("set device \"{interface}\"")),
                    });
                    StaticRouteNextHop::InterfaceAndIp { interface, address }
                }
                (None, Some(address)) => StaticRouteNextHop::Ip { address },
                (Some(interface), None) => {
                    model.structure_references.push(StructureRef {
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
        model.static_routes.push(StaticRoute {
            vrf: DEFAULT_VRF.to_string(),
            prefix,
            next_hop,
            admin_distance: distance,
            tag: None,
            track_id: None,
        });
    }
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
    let section = tree.add_child(tree.root, "config system interface", false, false)?;
    for iface in interfaces.values() {
        let edit = tree.add_child(section, &format!("edit \"{}\"", iface.name), false, false)?;
        if let Some(vrf) = &iface.vrf {
            tree.add_child(edit, &format!("set vdom \"{vrf}\""), false, false)?;
        }
        for addr in &iface.ipv4_addresses {
            tree.add_child(
                edit,
                &format!("set ip {} {}", addr.addr(), addr.mask()),
                false,
                false,
            )?;
        }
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
