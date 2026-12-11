//! Bidirectional vendor-neutral codec for Arista EOS (`Platform::AristaEos`).

use crate::codec::{LowerError, PlatformCodec, RenderError};
use crate::primitives::{IpPrefix, IpProtocol, Ipv4Prefix, Ipv6Prefix, PortRange, TcpFlags};
use crate::residual::ConsumedNodes;
use crate::schema::{
    AclAction, AclLine, DEFAULT_VRF, IpAccessList, Ipv6AccessList, Ipv6AclLine, NeutralConfig,
    NeutralInterface, NeutralVlan, NeutralVrf, StaticRoute, StaticRouteNextHop, StructureId,
    StructureKind, StructureRef, SwitchportMode,
};
use hier_config_core::{NodeId, Platform, Tree};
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
                let canonical_name = canonicalize_eos_interface_name(rest.trim());
                let header = format!("interface {canonical_name}");
                let new_parent = out.add_child(out.root, &header, false, false)?;
                canonicalize_interface_children(tree, child_id, &mut out, new_parent)?;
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
        let mut ip_routing_vrf_nodes: Vec<(NodeId, String)> = Vec::new();
        let root_children: Vec<NodeId> = canonical_tree.arena[canonical_tree.root]
            .children
            .iter()
            .collect();

        for child_id in root_children {
            lower_eos_root_node(
                canonical_tree,
                child_id,
                &mut model,
                consumed,
                &mut ip_routing_vrf_nodes,
            );
        }

        let routed_vrfs = ipv4_routed_vrfs(&model);
        for (node_id, vrf_name) in ip_routing_vrf_nodes {
            if model.vrfs.contains_key(&vrf_name) && routed_vrfs.contains(&vrf_name) {
                model.structure_references.push(StructureRef {
                    target: StructureId::new(StructureKind::Vrf, vrf_name.clone()),
                    context: format!("ip routing vrf {vrf_name}"),
                    line_text: Some(format!("ip routing vrf {vrf_name}")),
                });
                consumed.mark(node_id);
            }
        }

        model.structure_references.sort_by(|a, b| {
            (&a.target, &a.context, &a.line_text).cmp(&(&b.target, &b.context, &b.line_text))
        });

        Ok(model)
    }

    fn emit(&self, model: &NeutralConfig) -> Result<Tree, RenderError> {
        let mut tree = Tree::for_platform(Platform::AristaEos);

        if let Some(hostname) = &model.hostname {
            tree.add_child(tree.root, &format!("hostname {hostname}"), false, false)?;
        }

        emit_vlans(&mut tree, &model.vlans)?;
        emit_vrfs(&mut tree, &model.vrfs)?;
        emit_ipv4_acls(&mut tree, &model.ipv4_acls)?;
        emit_ipv6_acls(&mut tree, &model.ipv6_acls)?;
        emit_interfaces(&mut tree, &model.interfaces)?;

        let routed_vrfs = ipv4_routed_vrfs(model);
        for vrf_name in model.vrfs.keys() {
            if routed_vrfs.contains(vrf_name) {
                tree.add_child(
                    tree.root,
                    &format!("ip routing vrf {vrf_name}"),
                    false,
                    false,
                )?;
            }
        }

        emit_static_routes(&mut tree, &model.static_routes)?;

        Ok(tree)
    }
}

/// Expands abbreviated Arista EOS interface names to their canonical long form.
#[must_use]
pub fn canonicalize_eos_interface_name(raw: &str) -> String {
    let trimmed = raw.trim();
    let lower = trimmed.to_ascii_lowercase();

    let prefixes: &[(&str, &str)] = &[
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

    for (abbr, canonical) in prefixes {
        if let Some(suffix) = lower.strip_prefix(abbr)
            && suffix.starts_with(|c: char| c.is_ascii_digit())
        {
            return format!("{canonical}{suffix}");
        }
    }

    trimmed.to_string()
}

/// Maps well-known Arista EOS L4 port aliases to their canonical numeric ports.
#[must_use]
pub fn canonicalize_port_token(token: &str) -> String {
    let lower = token.to_ascii_lowercase();
    let mapped = match lower.as_str() {
        "ftp-data" => Some(20_u16),
        "ftp" => Some(21),
        "ssh" => Some(22),
        "telnet" => Some(23),
        "smtp" => Some(25),
        "domain" | "dns" => Some(53),
        "bootps" => Some(67),
        "bootpc" => Some(68),
        "tftp" => Some(69),
        "www" | "http" => Some(80),
        "pop3" => Some(110),
        "ntp" => Some(123),
        "snmp" => Some(161),
        "snmptrap" => Some(162),
        "bgp" => Some(179),
        "ldap" => Some(389),
        "https" => Some(443),
        "syslog" => Some(514),
        "ldaps" => Some(636),
        _ => None,
    };
    mapped.map_or_else(|| token.to_string(), |p| p.to_string())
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
    let has_explicit_switchport_mode = children.iter().any(|&id| {
        source.get(id).is_some_and(|n| {
            let t = n.text.trim();
            t == "switchport mode access" || t == "switchport mode trunk"
        })
    });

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

        let canonical_line = if let Some(rest) = text.strip_prefix("vrf forwarding ") {
            format!("vrf {}", rest.trim())
        } else if let Some(rest) = text.strip_prefix("ip address ") {
            canonicalize_ip_address_line(rest.trim())
        } else if let Some(rest) = text.strip_prefix("switchport trunk allowed vlan ") {
            canonicalize_allowed_vlan_line(rest.trim())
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

fn canonicalize_static_route_line(text: &str) -> String {
    let tokens: Vec<&str> = text.split_whitespace().collect();
    if tokens.len() < 4 {
        return text.to_string();
    }
    let is_v6 = tokens[0] == "ipv6";
    let mut idx = 2;
    let mut out = vec![tokens[0].to_string(), tokens[1].to_string()];

    if tokens.get(idx) == Some(&"vrf") && idx + 1 < tokens.len() {
        out.push("vrf".to_string());
        out.push(tokens[idx + 1].to_string());
        idx += 2;
    }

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
            out.push(canonicalize_eos_interface_name(nh));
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
    for child_id in children {
        let Some(node) = source.get(child_id) else {
            continue;
        };
        let canonical_line = canonicalize_acl_line(node.text.trim(), is_v6);
        let new_id = dest.add_child(dst_parent, &canonical_line, false, false)?;
        if node.is_branch() {
            copy_children_verbatim(source, child_id, dest, new_id)?;
        }
    }
    Ok(())
}

fn canonicalize_acl_line(line: &str, is_v6: bool) -> String {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    if tokens.is_empty() {
        return String::new();
    }
    let mut out: Vec<String> = Vec::with_capacity(tokens.len());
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
        out.push(tok.to_string());
        i += 1;
    }
    out.join(" ")
}

fn lower_eos_root_node(
    tree: &Tree,
    child_id: NodeId,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
    ip_routing_vrf_nodes: &mut Vec<(NodeId, String)>,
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
    } else if let Some(rest) = text.strip_prefix("vlan ") {
        lower_vlan_stanza(tree, child_id, rest.trim(), model, consumed);
    } else if let Some(rest) = text.strip_prefix("interface ") {
        lower_interface_stanza(tree, child_id, rest.trim(), model, consumed);
    } else if let Some(rest) = text.strip_prefix("ip route ") {
        if node.is_leaf() && lower_ipv4_static_route(rest.trim(), text, model) {
            consumed.mark(child_id);
        }
    } else if let Some(rest) = text.strip_prefix("ipv6 route ") {
        if node.is_leaf() && lower_ipv6_static_route(rest.trim(), text, model) {
            consumed.mark(child_id);
        }
    } else if let Some(rest) = text.strip_prefix("ip access-list ") {
        lower_ipv4_acl_stanza(tree, child_id, rest.trim(), model, consumed);
    } else if let Some(rest) = text.strip_prefix("ipv6 access-list ") {
        lower_ipv6_acl_stanza(tree, child_id, rest.trim(), model, consumed);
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
        } else if let Some(rd) = text.strip_prefix("rd ") {
            vrf.route_distinguisher = Some(rd.trim().to_string());
            consumed.mark(child_id);
        } else if let Some(rt) = text.strip_prefix("route-target import ") {
            vrf.import_route_targets.insert(rt.trim().to_string());
            consumed.mark(child_id);
        } else if let Some(rt) = text.strip_prefix("route-target export ") {
            vrf.export_route_targets.insert(rt.trim().to_string());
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
        } else if text == "state suspend" {
            vlan.active = false;
            consumed.mark(child_id);
        } else if text == "state active" {
            vlan.active = true;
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
    let name = canonicalize_eos_interface_name(raw_name);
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

    let mut refs: Vec<StructureRef> = Vec::new();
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
    if lower_interface_l3_leaf(text, iface_name, iface, refs) {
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
    if let Some(rest) = text
        .strip_prefix("vrf forwarding ")
        .or_else(|| text.strip_prefix("vrf "))
    {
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
    if let Some(rest) = text.strip_prefix("channel-group ") {
        let tokens: Vec<&str> = rest.split_whitespace().collect();
        if tokens.len() == 3
            && tokens[1] == "mode"
            && let Ok(group_id) = tokens[0].parse::<u32>()
        {
            let bundle_name = format!("Port-Channel{group_id}");
            iface.bundle_id = Some(bundle_name.clone());
            refs.push(StructureRef {
                target: StructureId::new(StructureKind::Interface, bundle_name),
                context: format!("interface {iface_name} bundle_id"),
                line_text: Some(text.to_string()),
            });
            return true;
        }
        return false;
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

    let Ok(prefix) = tokens[idx].parse::<Ipv4Prefix>() else {
        return false;
    };
    idx += 1;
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
        let iface = canonicalize_eos_interface_name(tokens[idx]);
        idx += 1;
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

    let Some((admin_distance, tag)) = parse_route_suffix(&tokens[idx..]) else {
        return false;
    };

    if vrf != DEFAULT_VRF {
        model.structure_references.push(StructureRef {
            target: StructureId::new(StructureKind::Vrf, &vrf),
            context: format!("static_route {prefix} vrf"),
            line_text: Some(full_line.to_string()),
        });
    }

    model.static_routes.push(StaticRoute {
        vrf,
        prefix: IpPrefix::V4(prefix),
        next_hop,
        admin_distance,
        tag,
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
        let iface = canonicalize_eos_interface_name(tokens[idx]);
        idx += 1;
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

    let Some((admin_distance, tag)) = parse_route_suffix(&tokens[idx..]) else {
        return false;
    };

    if vrf != DEFAULT_VRF {
        model.structure_references.push(StructureRef {
            target: StructureId::new(StructureKind::Vrf, &vrf),
            context: format!("static_route {prefix} vrf"),
            line_text: Some(full_line.to_string()),
        });
    }

    model.static_routes.push(StaticRoute {
        vrf,
        prefix: IpPrefix::V6(prefix),
        next_hop,
        admin_distance,
        tag,
    });
    true
}

fn parse_route_suffix(tokens: &[&str]) -> Option<(Option<u8>, Option<u32>)> {
    let mut admin_distance = None;
    let mut tag = None;
    let mut i = 0;
    while i < tokens.len() {
        if tokens[i] == "tag" {
            let val = tokens.get(i + 1)?.parse::<u32>().ok()?;
            tag = Some(val);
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
    Some((admin_distance, tag))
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
        .defined_structures
        .insert(StructureId::new(StructureKind::Ipv4Acl, acl_name));
    let acl = model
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
        .defined_structures
        .insert(StructureId::new(StructureKind::Ipv6Acl, acl_name));
    let acl = model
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
    log: bool,
}

fn parse_eos_ipv4_acl_line(text: &str) -> Option<AclLine> {
    let tokens: Vec<&str> = text.split_whitespace().collect();
    let (sequence, mut idx) = parse_acl_sequence(&tokens);
    let action = parse_acl_action(tokens.get(idx)?)?;
    idx += 1;

    let protocol = tokens.get(idx)?.parse::<IpProtocol>().ok()?;
    idx += 1;

    let (src_prefix, after_src) = parse_ipv4_acl_addr(&tokens, idx)?;
    let (src_ports, after_src_ports) = parse_acl_port_clause(&tokens, after_src)?;
    let (dst_prefix, after_dst) = parse_ipv4_acl_addr(&tokens, after_src_ports)?;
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

fn parse_acl_tail_options(tokens: &[&str]) -> Option<AclTailOptions> {
    let mut tcp_bits: u8 = 0;
    let mut icmp_type = None;
    let mut icmp_code = None;
    let mut log = false;
    let mut i = 0;

    while i < tokens.len() {
        match tokens[i] {
            "log" => {
                log = true;
                i += 1;
            }
            "syn" => {
                tcp_bits |= TcpFlags::SYN;
                i += 1;
            }
            "ack" => {
                tcp_bits |= TcpFlags::ACK;
                i += 1;
            }
            "fin" => {
                tcp_bits |= TcpFlags::FIN;
                i += 1;
            }
            "rst" => {
                tcp_bits |= TcpFlags::RST;
                i += 1;
            }
            "psh" => {
                tcp_bits |= TcpFlags::PSH;
                i += 1;
            }
            "urg" => {
                tcp_bits |= TcpFlags::URG;
                i += 1;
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
                if let Ok(num) = other.parse::<u8>() {
                    if icmp_type.is_none() {
                        icmp_type = Some(num);
                        i += 1;
                    } else if icmp_code.is_none() {
                        icmp_code = Some(num);
                        i += 1;
                    } else {
                        return None;
                    }
                } else {
                    return None;
                }
            }
        }
    }

    let tcp_flags = (tcp_bits != 0).then(|| TcpFlags::require_all(tcp_bits));
    Some(AclTailOptions {
        tcp_flags,
        icmp_type,
        icmp_code,
        log,
    })
}

fn ipv4_routed_vrfs(model: &NeutralConfig) -> BTreeSet<String> {
    let mut vrfs = BTreeSet::new();
    for iface in model.interfaces.values() {
        if let Some(vrf) = &iface.vrf
            && !iface.ipv4_addresses.is_empty()
        {
            vrfs.insert(vrf.clone());
        }
    }
    for route in &model.static_routes {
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
    parts.push(match line.protocol {
        IpProtocol::Any => "ip".to_string(),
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

fn append_acl_tail_options(
    parts: &mut Vec<String>,
    tcp_flags: Option<TcpFlags>,
    icmp_type: Option<u8>,
    icmp_code: Option<u8>,
    log: bool,
) {
    if let Some(flags) = tcp_flags {
        let bits = flags.value & flags.mask;
        if bits & TcpFlags::SYN != 0 {
            parts.push("syn".to_string());
        }
        if bits & TcpFlags::ACK != 0 {
            parts.push("ack".to_string());
        }
        if bits & TcpFlags::FIN != 0 {
            parts.push("fin".to_string());
        }
        if bits & TcpFlags::RST != 0 {
            parts.push("rst".to_string());
        }
        if bits & TcpFlags::PSH != 0 {
            parts.push("psh".to_string());
        }
        if bits & TcpFlags::URG != 0 {
            parts.push("urg".to_string());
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

fn emit_interfaces(
    tree: &mut Tree,
    interfaces: &BTreeMap<String, NeutralInterface>,
) -> Result<(), RenderError> {
    for iface in interfaces.values() {
        let parent = tree.add_child(
            tree.root,
            &format!("interface {}", iface.name),
            false,
            false,
        )?;
        emit_interface_l2_and_general(tree, parent, iface)?;
        emit_interface_l3_and_acls(tree, parent, iface)?;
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
    if let Some(vrf) = &iface.vrf {
        tree.add_child(parent, &format!("vrf {vrf}"), false, false)?;
    }
    if let Some(mtu) = iface.mtu {
        tree.add_child(parent, &format!("mtu {mtu}"), false, false)?;
    }
    if let Some(mode) = iface.switchport_mode {
        let cmd = match mode {
            SwitchportMode::Access => "switchport mode access",
            SwitchportMode::Trunk => "switchport mode trunk",
            SwitchportMode::Routed => "no switchport",
        };
        tree.add_child(parent, cmd, false, false)?;
    }
    if let Some(vid) = iface.access_vlan {
        tree.add_child(
            parent,
            &format!("switchport access vlan {vid}"),
            false,
            false,
        )?;
    }
    if let Some(vid) = iface.native_vlan {
        tree.add_child(
            parent,
            &format!("switchport trunk native vlan {vid}"),
            false,
            false,
        )?;
    }
    if !iface.allowed_vlans.is_empty() {
        tree.add_child(
            parent,
            &format!(
                "switchport trunk allowed vlan {}",
                format_vlan_ranges(&iface.allowed_vlans)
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
    Ok(())
}

fn emit_interface_l3_and_acls(
    tree: &mut Tree,
    parent: NodeId,
    iface: &NeutralInterface,
) -> Result<(), RenderError> {
    for (idx, addr) in iface.ipv4_addresses.iter().enumerate() {
        let cmd = if idx == 0 {
            format!("ip address {addr}")
        } else {
            format!("ip address {addr} secondary")
        };
        tree.add_child(parent, &cmd, false, false)?;
    }
    for addr in &iface.ipv6_addresses {
        tree.add_child(parent, &format!("ipv6 address {addr}"), false, false)?;
    }
    if let Some(acl) = &iface.ingress_ipv4_acl {
        tree.add_child(parent, &format!("ip access-group {acl} in"), false, false)?;
    }
    if let Some(acl) = &iface.egress_ipv4_acl {
        tree.add_child(parent, &format!("ip access-group {acl} out"), false, false)?;
    }
    if let Some(acl) = &iface.ingress_ipv6_acl {
        tree.add_child(parent, &format!("ipv6 access-group {acl} in"), false, false)?;
    }
    if let Some(acl) = &iface.egress_ipv6_acl {
        tree.add_child(
            parent,
            &format!("ipv6 access-group {acl} out"),
            false,
            false,
        )?;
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
