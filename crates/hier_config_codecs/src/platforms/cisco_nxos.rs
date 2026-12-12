//! Bidirectional vendor-neutral codec for Cisco NX-OS (`Platform::CiscoNxos`).
//!
//! Covers hostname, VRFs (`vrf context`), VLANs, physical/SVI/loopback/port-channel
//! interfaces, IPv4/IPv6 addresses, dot1q access/trunk settings, LAG membership,
//! IPv4/IPv6 ACLs, and global/VRF static routes.

use crate::evpn_topo_codecs::{
    emit_fhrp_lines, emit_nxos_nve, emit_nxos_vpc_domain, emit_tunnel_lines,
    emit_vlan_rewrite_line, lower_fhrp_line, lower_nxos_nve_stanza, lower_nxos_vpc_domain,
    lower_tunnel_line, lower_vlan_rewrite_line,
};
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
    NeutralInterface, NeutralVlan, NeutralVrf, StaticRoute, StaticRouteNextHop, StructureId,
    StructureKind, StructureRef, SwitchportMode,
};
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
                let canonical_name = canonicalize_nxos_interface_name(rest.trim());
                let header = format!("interface {canonical_name}");
                let new_parent = out.add_child(out.root, &header, false, false)?;
                canonicalize_interface_children(tree, child_id, &mut out, new_parent)?;
                continue;
            }

            if text.starts_with("vrf context ") {
                let new_parent = out.add_child(out.root, text, false, false)?;
                canonicalize_vrf_children(tree, child_id, &mut out, new_parent)?;
                continue;
            }

            if text.starts_with("ip access-list ") || text.starts_with("ipv6 access-list ") {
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

            if text.starts_with("ip route ") || text.starts_with("ipv6 route ") {
                let canonical_line = canonicalize_static_route_line(text);
                let new_parent = out.add_child(out.root, &canonical_line, false, false)?;
                copy_children_verbatim(tree, child_id, &mut out, new_parent)?;
                continue;
            }

            if text.starts_with("vlan ") {
                let new_parent = out.add_child(out.root, text, false, false)?;
                canonicalize_vlan_children(tree, child_id, &mut out, new_parent)?;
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
            lower_nxos_root_node(canonical_tree, child_id, &mut model, consumed);
        }
        synthesize_pbr_policies(canonical_tree, &mut model, consumed);

        model.structure_references.sort_by(|a, b| {
            (&a.target, &a.context, &a.line_text).cmp(&(&b.target, &b.context, &b.line_text))
        });

        Ok(model)
    }

    fn emit(&self, model: &NeutralConfig) -> Result<Tree, RenderError> {
        let mut tree = Tree::for_platform(Platform::CiscoNxos);

        if let Some(hostname) = &model.hostname {
            tree.add_child(tree.root, &format!("hostname {hostname}"), false, false)?;
        }

        emit_vlans(&mut tree, model)?;
        emit_vrfs_and_vrf_routes(&mut tree, model)?;
        emit_ipv4_acls(&mut tree, &model.ipv4_acls)?;
        emit_ipv6_acls(&mut tree, &model.ipv6_acls)?;
        emit_interfaces(&mut tree, model)?;
        emit_nxos_nve(&mut tree, model)?;
        emit_nxos_vpc_domain(&mut tree, model)?;
        emit_global_static_routes(&mut tree, &model.static_routes)?;
        emit_policy_fwd(&mut tree, model)?;

        Ok(tree)
    }
}

/// Expands abbreviated Cisco NX-OS interface names to canonical form.
///
/// Uses `port-channel` (lowercase) to match `CiscoNxosInterfaceOps::bundle_prefix`.
#[must_use]
pub fn canonicalize_nxos_interface_name(raw: &str) -> String {
    let trimmed = raw.trim();
    let lower = trimmed.to_ascii_lowercase();

    let prefixes: &[(&str, &str)] = &[
        ("ethernet", "Ethernet"),
        ("eth", "Ethernet"),
        ("et", "Ethernet"),
        ("port-channel", "port-channel"),
        ("portchannel", "port-channel"),
        ("po", "port-channel"),
        ("loopback", "loopback"),
        ("lo", "loopback"),
        ("vlan", "Vlan"),
        ("vl", "Vlan"),
        ("mgmt", "mgmt"),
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

fn canonicalize_vlan_children(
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
        if text == "no shutdown" || text == "state active" {
            continue;
        }
        let canonical = if text == "shutdown" {
            "state suspend"
        } else {
            text
        };
        let new_id = dest.add_child(dst_parent, canonical, false, false)?;
        if node.is_branch() {
            copy_children_verbatim(source, child_id, dest, new_id)?;
        }
    }
    Ok(())
}

fn canonicalize_vrf_children(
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
        if text.starts_with("ip route ") || text.starts_with("ipv6 route ") {
            let canonical_line = canonicalize_static_route_line(text);
            let new_id = dest.add_child(dst_parent, &canonical_line, false, false)?;
            if node.is_branch() {
                copy_children_verbatim(source, child_id, dest, new_id)?;
            }
            continue;
        }
        let new_id = dest.add_child(dst_parent, text, false, false)?;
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
    let has_explicit_switchport_mode = children.iter().any(|&id| {
        source.get(id).is_some_and(|n| {
            let t = n.text.trim();
            t == "switchport mode access" || t == "switchport mode trunk"
        })
    });

    let mut allowed_vlans = BTreeSet::new();
    let mut emitted_allowed = false;

    for child_id in &children {
        if let Some(node) = source.get(*child_id)
            && let Some(rest) = node
                .text
                .trim()
                .strip_prefix("switchport trunk allowed vlan ")
        {
            let trimmed = rest.strip_prefix("add ").unwrap_or(rest).trim();
            if let Some(vlans) = parse_vlan_list(trimmed) {
                allowed_vlans.extend(vlans);
            }
        }
    }

    for child_id in children {
        let Some(node) = source.get(child_id) else {
            continue;
        };
        let text = node.text.trim();

        if text == "no shutdown" {
            continue;
        }
        if text == "switchport" {
            if !has_explicit_switchport_mode {
                dest.add_child(dst_parent, "switchport mode access", false, false)?;
            }
            continue;
        }
        if let Some(rest) = text.strip_prefix("switchport trunk allowed vlan ") {
            let trimmed = rest.strip_prefix("add ").unwrap_or(rest).trim();
            if parse_vlan_list(trimmed).is_some() && !allowed_vlans.is_empty() {
                if !emitted_allowed {
                    let canonical = format!(
                        "switchport trunk allowed vlan {}",
                        format_vlan_ranges(&allowed_vlans)
                    );
                    dest.add_child(dst_parent, &canonical, false, false)?;
                    emitted_allowed = true;
                }
                continue;
            }
        }

        let canonical_line = if let Some(rest) = text.strip_prefix("ip address ") {
            canonicalize_ip_address_line(rest.trim())
        } else if let Some(group_id) = parse_channel_group(text) {
            format!("channel-group {group_id} mode active")
        } else if let Some(rest) = text.strip_prefix("ipv6 access-group ") {
            format!("ipv6 traffic-filter {}", rest.trim())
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

fn canonicalize_ip_address_line(rest: &str) -> String {
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    if tokens.len() >= 2
        && let (Ok(ip), Ok(mask)) = (tokens[0].parse::<Ipv4Addr>(), tokens[1].parse::<Ipv4Addr>())
        && let Some(prefix_len) = mask_to_prefix_len(mask)
    {
        let mut line = format!("ip address {ip}/{prefix_len}");
        for extra in &tokens[2..] {
            line.push(' ');
            line.push_str(extra);
        }
        return line;
    }
    format!("ip address {rest}")
}

fn canonicalize_static_route_line(text: &str) -> String {
    let tokens: Vec<&str> = text.split_whitespace().collect();
    if tokens.len() < 4 {
        return text.to_string();
    }
    let is_v6 = tokens[0] == "ipv6";
    let mut idx = 2;
    let mut out = vec![tokens[0].to_string(), tokens[1].to_string()];

    if !is_v6
        && idx + 1 < tokens.len()
        && let (Ok(net), Ok(mask)) = (
            tokens[idx].parse::<Ipv4Addr>(),
            tokens[idx + 1].parse::<Ipv4Addr>(),
        )
        && let Some(prefix_len) = mask_to_prefix_len(mask)
    {
        out.push(format!("{net}/{prefix_len}"));
        idx += 2;
    } else if idx < tokens.len() {
        out.push(tokens[idx].to_string());
        idx += 1;
    }

    if idx < tokens.len() {
        let nh = tokens[idx];
        if nh.parse::<IpAddr>().is_ok() {
            out.push(nh.to_string());
        } else {
            out.push(canonicalize_nxos_interface_name(nh));
        }
        idx += 1;
    }

    for extra in &tokens[idx..] {
        out.push((*extra).to_string());
    }

    out.join(" ")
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
            model.hostname = Some(host.to_string());
            consumed.mark(child_id);
        }
    } else if let Some(rest) = text.strip_prefix("vrf context ") {
        lower_vrf_stanza(tree, child_id, rest.trim(), model, consumed);
    } else if let Some(rest) = text.strip_prefix("vlan ") {
        lower_vlan_stanza(tree, child_id, rest.trim(), model, consumed);
    } else if let Some(rest) = text.strip_prefix("interface ") {
        if rest.trim().to_ascii_lowercase().starts_with("nve") {
            lower_nxos_nve_stanza(tree, child_id, model, consumed);
        } else {
            lower_interface_stanza(tree, child_id, rest.trim(), model, consumed);
        }
    } else if let Some(rest) = text.strip_prefix("vpc domain ") {
        lower_nxos_vpc_domain(tree, child_id, rest.trim(), model, consumed);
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
    } else {
        let _ = lower_policy_fwd_top_node(
            tree,
            child_id,
            model,
            consumed,
            canonicalize_nxos_interface_name,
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
        .defined_structures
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

    let vlan = model
        .vlans
        .entry(vlan_id)
        .or_insert_with(|| NeutralVlan::new(vlan_id));
    model
        .defined_structures
        .insert(StructureId::new(StructureKind::Vlan, vlan_id.to_string()));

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
        } else if text == "state suspend" || text == "shutdown" {
            vlan.active = false;
            consumed.mark(child_id);
        } else if text == "state active" || text == "no shutdown" {
            vlan.active = true;
            consumed.mark(child_id);
        } else if let Some(vni_s) = text.strip_prefix("vn-segment ")
            && let Ok(vni) = vni_s.trim().parse::<u32>()
        {
            let entry = model
                .vxlan_vnis
                .entry(vni)
                .or_insert_with(|| hier_config_ir::VxlanVniConfig::l2(vni, vlan_id));
            entry.is_l3 = false;
            entry.vlan = Some(vlan_id);
            consumed.mark(child_id);
        }
    }
}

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
    let mut vpc_peer_link = false;
    let mut vpc_id: Option<u32> = None;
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
    if vpc_peer_link {
        model
            .mlag
            .get_or_insert_with(hier_config_ir::MlagDomain::default)
            .peer_link = Some(name.clone());
    }
    if let Some(id) = vpc_id {
        model
            .mlag
            .get_or_insert_with(hier_config_ir::MlagDomain::default)
            .member_lags
            .insert(id, name);
    }
    model.structure_references.extend(refs);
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
        || lower_interface_pbr_leaf(text, iface, refs)
    {
        return true;
    }
    lower_interface_l2_and_acl_leaf(text, iface_name, iface, refs)
}

fn lower_interface_l3_leaf(
    text: &str,
    iface_name: &str,
    iface: &mut NeutralInterface,
    refs: &mut Vec<StructureRef>,
) -> bool {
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
    if let Some(rest) = text.strip_prefix("vrf member ") {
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
    if let Some(rest) = text.strip_prefix("ip address ") {
        let tokens: Vec<&str> = rest.split_whitespace().collect();
        if let Some(first) = tokens.first()
            && let Ok(prefix) = first.parse::<Ipv4Prefix>()
            && (tokens.len() == 1 || (tokens.len() == 2 && tokens[1] == "secondary"))
        {
            iface.ipv4_addresses.push(prefix);
            return true;
        }
        return false;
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
    false
}

fn lower_interface_l2_and_acl_leaf(
    text: &str,
    iface_name: &str,
    iface: &mut NeutralInterface,
    refs: &mut Vec<StructureRef>,
) -> bool {
    if text == "no switchport" {
        iface.switchport_mode = Some(SwitchportMode::Routed);
        return true;
    }
    if text == "switchport mode access" {
        iface.switchport_mode = Some(SwitchportMode::Access);
        return true;
    }
    if text == "switchport mode trunk" {
        iface.switchport_mode = Some(SwitchportMode::Trunk);
        return true;
    }
    if let Some(rest) = text.strip_prefix("switchport access vlan ") {
        if let Ok(vid) = rest.trim().parse::<u16>() {
            iface.access_vlan = Some(vid);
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
            iface.native_vlan = Some(vid);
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
                iface.allowed_vlans.insert(vid);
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
        iface.bundle_id = Some(bundle_name.clone());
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
            iface.ingress_ipv4_acl = Some(acl_name.to_string());
            (StructureKind::Ipv4Acl, "ingress_ipv4_acl")
        }
        (false, "out") => {
            iface.egress_ipv4_acl = Some(acl_name.to_string());
            (StructureKind::Ipv4Acl, "egress_ipv4_acl")
        }
        (true, "in") => {
            iface.ingress_ipv6_acl = Some(acl_name.to_string());
            (StructureKind::Ipv6Acl, "ingress_ipv6_acl")
        }
        (true, "out") => {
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
    let Some((next_hop, admin_distance, tag)) = parse_route_tail(&tokens[1..]) else {
        return false;
    };
    if let StaticRouteNextHop::Interface { ref interface }
    | StaticRouteNextHop::InterfaceAndIp { ref interface, .. } = next_hop
    {
        model.structure_references.push(StructureRef {
            target: StructureId::new(StructureKind::Interface, interface.clone()),
            context: "static_route next_hop".to_string(),
            line_text: Some(line_text.to_string()),
        });
    }
    model.static_routes.push(StaticRoute {
        vrf: vrf.to_string(),
        prefix: IpPrefix::V4(prefix),
        next_hop,
        admin_distance,
        tag,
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
    let Some((next_hop, admin_distance, tag)) = parse_route_tail(&tokens[1..]) else {
        return false;
    };
    if let StaticRouteNextHop::Interface { ref interface }
    | StaticRouteNextHop::InterfaceAndIp { ref interface, .. } = next_hop
    {
        model.structure_references.push(StructureRef {
            target: StructureId::new(StructureKind::Interface, interface.clone()),
            context: "static_route next_hop".to_string(),
            line_text: Some(line_text.to_string()),
        });
    }
    model.static_routes.push(StaticRoute {
        vrf: vrf.to_string(),
        prefix: IpPrefix::V6(prefix),
        next_hop,
        admin_distance,
        tag,
    });
    true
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

fn emit_vlans(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    for vlan in model.vlans.values() {
        let node = tree.add_child(tree.root, &format!("vlan {}", vlan.id), false, false)?;
        if let Some(name) = &vlan.name {
            tree.add_child(node, &format!("name {name}"), false, false)?;
        }
        if !vlan.active {
            tree.add_child(node, "state suspend", false, false)?;
        }
        if let Some(vni) = model
            .vxlan_vnis
            .values()
            .find(|v| !v.is_l3 && v.vlan == Some(vlan.id))
        {
            tree.add_child(node, &format!("vn-segment {}", vni.vni), false, false)?;
        }
    }
    Ok(())
}

fn emit_vrfs_and_vrf_routes(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    let mut vrf_names: BTreeSet<String> = model.vrfs.keys().cloned().collect();
    for route in &model.static_routes {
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
        }
        if let Some(vni) = model
            .vxlan_vnis
            .values()
            .find(|v| v.is_l3 && v.vrf.as_deref() == Some(vrf_name.as_str()))
        {
            tree.add_child(node, &format!("vni {}", vni.vni), false, false)?;
        }
        for route in model.static_routes.iter().filter(|r| r.vrf == vrf_name) {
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
        if let Some(mlag) = &model.mlag {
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
    if let Some(vrf) = &iface.vrf {
        tree.add_child(node, &format!("vrf member {vrf}"), false, false)?;
    }
    if let Some(mtu) = iface.mtu {
        tree.add_child(node, &format!("mtu {mtu}"), false, false)?;
    }
    match iface.switchport_mode {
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
    if let Some(vid) = iface.access_vlan {
        tree.add_child(node, &format!("switchport access vlan {vid}"), false, false)?;
    }
    if let Some(vid) = iface.native_vlan {
        tree.add_child(
            node,
            &format!("switchport trunk native vlan {vid}"),
            false,
            false,
        )?;
    }
    if !iface.allowed_vlans.is_empty() {
        tree.add_child(
            node,
            &format!(
                "switchport trunk allowed vlan {}",
                format_vlan_ranges(&iface.allowed_vlans)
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
    emit_fhrp_lines(tree, node, iface, false)?;
    emit_tunnel_lines(tree, node, iface)?;
    Ok(())
}

fn emit_interface_l3_and_acl(
    tree: &mut Tree,
    node: NodeId,
    iface: &NeutralInterface,
) -> Result<(), RenderError> {
    for (idx, addr) in iface.ipv4_addresses.iter().enumerate() {
        let line = if idx == 0 {
            format!("ip address {addr}")
        } else {
            format!("ip address {addr} secondary")
        };
        tree.add_child(node, &line, false, false)?;
    }
    for addr in &iface.ipv6_addresses {
        tree.add_child(node, &format!("ipv6 address {addr}"), false, false)?;
    }
    if let Some(acl) = &iface.ingress_ipv4_acl {
        tree.add_child(node, &format!("ip access-group {acl} in"), false, false)?;
    }
    if let Some(acl) = &iface.egress_ipv4_acl {
        tree.add_child(node, &format!("ip access-group {acl} out"), false, false)?;
    }
    if let Some(acl) = &iface.ingress_ipv6_acl {
        tree.add_child(node, &format!("ipv6 traffic-filter {acl} in"), false, false)?;
    }
    if let Some(pbr) = &iface.pbr_policy {
        tree.add_child(node, &format!("ip policy route-map {pbr}"), false, false)?;
    }
    if let Some(acl) = &iface.egress_ipv6_acl {
        tree.add_child(
            node,
            &format!("ipv6 traffic-filter {acl} out"),
            false,
            false,
        )?;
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
