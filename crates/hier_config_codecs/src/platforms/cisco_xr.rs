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
use hier_config_ir::codec::{LowerError, PlatformCodec, RenderError};
use hier_config_ir::primitives::{
    IpPrefix, IpProtocol, Ipv4Prefix, Ipv6Prefix, PortRange, TcpFlags,
};
use hier_config_ir::residual::ConsumedNodes;
use hier_config_ir::schema::{
    AclAction, AclLine, DEFAULT_VRF, IpAccessList, Ipv6AccessList, Ipv6AclLine, NeutralConfig,
    NeutralInterface, NeutralVrf, StaticRoute, StaticRouteNextHop, StructureId, StructureKind,
    StructureRef,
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
        consumed: &mut ConsumedNodes,
    ) -> Result<NeutralConfig, LowerError> {
        let mut model = NeutralConfig::new();
        let root_children: Vec<NodeId> = canonical_tree.arena[canonical_tree.root]
            .children
            .iter()
            .collect();

        for child_id in root_children {
            lower_xr_root_node(canonical_tree, child_id, &mut model, consumed);
        }
        synthesize_pbr_policies(canonical_tree, &mut model, consumed);

        model.structure_references.sort_by(|a, b| {
            (&a.target, &a.context, &a.line_text).cmp(&(&b.target, &b.context, &b.line_text))
        });

        Ok(model)
    }

    fn emit(&self, model: &NeutralConfig) -> Result<Tree, RenderError> {
        let mut tree = Tree::for_platform(Platform::CiscoXr);

        if let Some(hostname) = &model.hostname {
            tree.add_child(tree.root, &format!("hostname {hostname}"), false, false)?;
        }

        emit_vrfs(&mut tree, model)?;
        emit_ipv4_acls(&mut tree, &model.ipv4_acls)?;
        emit_ipv6_acls(&mut tree, &model.ipv6_acls)?;
        emit_interfaces(&mut tree, &model.interfaces)?;
        emit_router_static(&mut tree, &model.static_routes)?;
        emit_policy_fwd(&mut tree, model)?;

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

fn lower_xr_root_node(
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
            model.hostname = Some(host.to_string());
            consumed.mark(child_id);
        }
    } else if let Some(rest) = text.strip_prefix("vrf ") {
        lower_vrf_stanza(tree, child_id, rest.trim(), model, consumed);
    } else if let Some(rest) = text.strip_prefix("interface ") {
        lower_interface_stanza(tree, child_id, rest.trim(), model, consumed);
    } else if text == "router static" {
        lower_router_static(tree, child_id, DEFAULT_VRF, model, consumed);
    } else if let Some(rest) = text.strip_prefix("ipv4 access-list ") {
        lower_ipv4_acl_stanza(tree, child_id, rest.trim(), model, consumed);
    } else if let Some(rest) = text.strip_prefix("ipv6 access-list ") {
        lower_ipv6_acl_stanza(tree, child_id, rest.trim(), model, consumed);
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
    model
        .defined_structures
        .insert(StructureId::new(StructureKind::Vrf, vrf_name));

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
        .defined_structures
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
    model.structure_references.extend(refs);
}

fn lower_interface_leaf(
    text: &str,
    iface_name: &str,
    iface: &mut NeutralInterface,
    refs: &mut Vec<StructureRef>,
) -> bool {
    if lower_interface_pbr_leaf(text, iface, refs) {
        return true;
    }
    if let Some(desc) = text.strip_prefix("description ") {
        iface.description = Some(desc.trim().to_string());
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
            iface.vrf = Some(vrf_name.to_string());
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
        iface.ipv4_addresses.push(prefix);
        return true;
    }
    if let Some(rest) = text.strip_prefix("ipv6 address ") {
        let tokens: Vec<&str> = rest.split_whitespace().collect();
        if tokens.len() == 1
            && let Ok(prefix) = tokens[0].parse::<Ipv6Prefix>()
        {
            iface.ipv6_addresses.push(prefix);
            return true;
        }
        return false;
    }
    if let Some(vlan) = parse_dot1q_encap(text) {
        iface.native_vlan = Some(vlan);
        refs.push(StructureRef {
            target: StructureId::new(StructureKind::Vlan, vlan.to_string()),
            context: format!("interface {iface_name} encapsulation_dot1q"),
            line_text: Some(text.to_string()),
        });
        return true;
    }
    if let Some(bundle_num) = parse_bundle_id(text) {
        let bundle_name = format!("Bundle-Ether{bundle_num}");
        iface.bundle_id = Some(bundle_name.clone());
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
    false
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
            iface.ingress_ipv4_acl = Some(acl_name.to_string());
            (StructureKind::Ipv4Acl, "ingress_ipv4_acl")
        }
        (false, "egress") => {
            iface.egress_ipv4_acl = Some(acl_name.to_string());
            (StructureKind::Ipv4Acl, "egress_ipv4_acl")
        }
        (true, "ingress") => {
            iface.ingress_ipv6_acl = Some(acl_name.to_string());
            (StructureKind::Ipv6Acl, "ingress_ipv6_acl")
        }
        (true, "egress") => {
            iface.egress_ipv6_acl = Some(acl_name.to_string());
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
                model.structure_references.push(StructureRef {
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
            model.structure_references.push(StructureRef {
                target: StructureId::new(StructureKind::Interface, interface.clone()),
                context: "static_route next_hop".to_string(),
                line_text: Some(text.to_string()),
            });
        }
        model.static_routes.push(StaticRoute {
            vrf: vrf_name.to_string(),
            prefix,
            next_hop,
            admin_distance,
            tag,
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
    let acl = model
        .ipv4_acls
        .entry(name.to_string())
        .or_insert_with(|| IpAccessList {
            name: name.to_string(),
            lines: Vec::new(),
        });
    model
        .defined_structures
        .insert(StructureId::new(StructureKind::Ipv4Acl, name));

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
    let acl = model
        .ipv6_acls
        .entry(name.to_string())
        .or_insert_with(|| Ipv6AccessList {
            name: name.to_string(),
            lines: Vec::new(),
        });
    model
        .defined_structures
        .insert(StructureId::new(StructureKind::Ipv6Acl, name));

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
        if let Some(vrf) = &iface.vrf {
            tree.add_child(node, &format!("vrf {vrf}"), false, false)?;
        }
        if let Some(mtu) = iface.mtu {
            tree.add_child(node, &format!("mtu {mtu}"), false, false)?;
        }
        if let Some(vlan) = iface.native_vlan {
            tree.add_child(node, &format!("encapsulation dot1q {vlan}"), false, false)?;
        }
        if let Some(bundle) = &iface.bundle_id
            && let Some(num) = extract_bundle_number(bundle)
        {
            tree.add_child(node, &format!("bundle id {num} mode active"), false, false)?;
        }
        for (idx, addr) in iface.ipv4_addresses.iter().enumerate() {
            let suffix = if idx == 0 { "" } else { " secondary" };
            let line = format!("ipv4 address {} {}{suffix}", addr.addr(), addr.mask());
            tree.add_child(node, &line, false, false)?;
        }
        for addr in &iface.ipv6_addresses {
            tree.add_child(node, &format!("ipv6 address {addr}"), false, false)?;
        }
        emit_interface_acls_and_pbr(tree, node, iface)?;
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
    if let Some(acl) = &iface.ingress_ipv4_acl {
        tree.add_child(
            node,
            &format!("ipv4 access-group {acl} ingress"),
            false,
            false,
        )?;
    }
    if let Some(acl) = &iface.egress_ipv4_acl {
        tree.add_child(
            node,
            &format!("ipv4 access-group {acl} egress"),
            false,
            false,
        )?;
    }
    if let Some(acl) = &iface.ingress_ipv6_acl {
        tree.add_child(
            node,
            &format!("ipv6 access-group {acl} ingress"),
            false,
            false,
        )?;
    }
    if let Some(acl) = &iface.egress_ipv6_acl {
        tree.add_child(
            node,
            &format!("ipv6 access-group {acl} egress"),
            false,
            false,
        )?;
    }
    if let Some(pbr) = &iface.pbr_policy {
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
