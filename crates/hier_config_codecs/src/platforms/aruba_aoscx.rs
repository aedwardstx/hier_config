//! Bidirectional vendor-neutral codec for Aruba AOS-CX (`Platform::ArubaAoscx`).
//!
//! Covers hostname, VLANs, physical/LAG/SVI interfaces (`interface 1/1/1`,
//! `interface lag <id>`, `interface vlan <id>`), L2 switching (`no routing`,
//! `vlan access <id>`, `vlan trunk native <id>`, `vlan trunk allowed <list>`),
//! LAG membership (`lag <id>`), admin state (`shutdown` / `disable` / `no shutdown`),
//! IPv4/IPv6 addressing, MTU, VSX / `vsx-sync` (`model.mlag`), and global/interface
//! Spanning Tree (`spanning-tree`, `spanning-tree vlan <id>`).

use crate::stp_codecs::{emit_stp_interface_lines, lower_stp_interface_line};
use hier_config_core::{NodeId, Platform, Tree};
use hier_config_ir::codec::{LowerError, PlatformCodec, RenderError};
use hier_config_ir::evpn::MlagDomain;
use hier_config_ir::primitives::{Ipv4Prefix, Ipv6Prefix};
use hier_config_ir::residual::ConsumedNodes;
use hier_config_ir::schema::{
    NeutralConfig, NeutralInterface, NeutralVlan, StructureId, StructureKind, StructureRef,
    SwitchportMode,
};
use hier_config_ir::stp::{DEFAULT_STP_BRIDGE_PRIORITY, StpConfig, StpInterfaceConfig, StpMode};
use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr};

/// Bidirectional [`PlatformCodec`] implementation for Aruba AOS-CX (`Platform::ArubaAoscx`).
#[derive(Debug, Clone, Copy, Default)]
pub struct ArubaAoscxCodec;

/// Shared static [`ArubaAoscxCodec`] instance registered for [`Platform::ArubaAoscx`].
pub static ARUBA_AOSCX_CODEC: ArubaAoscxCodec = ArubaAoscxCodec;

impl PlatformCodec for ArubaAoscxCodec {
    fn platform(&self) -> Platform {
        Platform::ArubaAoscx
    }

    fn canonicalize_tree(&self, tree: &Tree) -> Result<Tree, LowerError> {
        canonicalize_aoscx(tree)
    }

    fn lower(
        &self,
        canonical_tree: &Tree,
        consumed: &mut ConsumedNodes,
    ) -> Result<NeutralConfig, LowerError> {
        let mut model = NeutralConfig::new();

        for child_id in canonical_tree.arena[canonical_tree.root].children.iter() {
            lower_aoscx_root_node(canonical_tree, child_id, &mut model, consumed);
        }

        model.structure_references.sort_by(|a, b| {
            (&a.target, &a.context, &a.line_text).cmp(&(&b.target, &b.context, &b.line_text))
        });

        Ok(model)
    }

    fn emit(&self, model: &NeutralConfig) -> Result<Tree, RenderError> {
        let mut tree = Tree::for_platform(Platform::ArubaAoscx);

        if let Some(hostname) = &model.hostname {
            tree.add_child(tree.root, &format!("hostname {hostname}"), false, false)?;
        }

        emit_aoscx_vlans(&mut tree, model)?;
        emit_aoscx_stp_global(&mut tree, model)?;
        emit_aoscx_vsx(&mut tree, model)?;
        emit_aoscx_interfaces(&mut tree, model)?;

        Ok(tree)
    }
}

// ---------------------------------------------------------------------------
// Canonicalization
// ---------------------------------------------------------------------------

fn canonicalize_aoscx(tree: &Tree) -> Result<Tree, LowerError> {
    let mut out = Tree::new(tree.driver.clone());

    for child_id in tree.arena[tree.root].children.iter() {
        let Some(node) = tree.get(child_id) else {
            continue;
        };
        let text = node.text.trim();
        if text.is_empty() {
            continue;
        }
        if let Some(rest) = text.strip_prefix("hostname ") {
            let host = rest.trim();
            if !host.is_empty() {
                out.add_child(out.root, &format!("hostname {host}"), false, false)?;
                continue;
            }
        }
        if let Some(rest) = text.strip_prefix("vlan ")
            && let Ok(vid) = rest.trim().parse::<u16>()
            && (1..=4094).contains(&vid)
        {
            let new_parent = out.add_child(out.root, &format!("vlan {vid}"), false, false)?;
            canonicalize_aoscx_vlan(tree, child_id, &mut out, new_parent)?;
            continue;
        }
        if let Some(rest) = text.strip_prefix("interface ") {
            let iface_name = rest.trim();
            let header = format!("interface {iface_name}");
            let new_parent = out.add_child(out.root, &header, false, false)?;
            canonicalize_aoscx_interface(tree, child_id, &mut out, new_parent)?;
            continue;
        }
        if text == "spanning-tree mode rpvst" || text == "spanning-tree mode rapid-pvst" {
            out.add_child(out.root, "spanning-tree", false, false)?;
            continue;
        }
        let new_parent = out.add_child(out.root, text, false, false)?;
        copy_children_verbatim(tree, child_id, &mut out, new_parent)?;
    }

    Ok(out)
}

fn canonicalize_aoscx_vlan(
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
        if text == "no shutdown" {
            continue;
        }
        let canonical = if text == "disable" { "shutdown" } else { text };
        let new_id = dest.add_child(dst_parent, canonical, false, false)?;
        if node.is_branch() {
            copy_children_verbatim(source, child_id, dest, new_id)?;
        }
    }
    Ok(())
}

fn canonicalize_aoscx_interface(
    source: &Tree,
    src_parent: NodeId,
    dest: &mut Tree,
    dst_parent: NodeId,
) -> Result<(), LowerError> {
    let children: Vec<NodeId> = source.arena[src_parent].children.iter().collect();

    let mut allowed_vlans = BTreeSet::new();
    let mut allowed_nodes: Vec<NodeId> = Vec::new();
    for &cid in &children {
        if let Some(node) = source.get(cid)
            && let Some(rest) = node.text.trim().strip_prefix("vlan trunk allowed ")
            && let Some(vlans) = parse_vlan_list(rest.trim())
        {
            allowed_vlans.extend(vlans);
            allowed_nodes.push(cid);
        }
    }
    let first_allowed = allowed_nodes.first().copied();

    for cid in children {
        let Some(node) = source.get(cid) else {
            continue;
        };
        let text = node.text.trim();
        if text == "no shutdown" {
            continue;
        }
        if !allowed_vlans.is_empty() && allowed_nodes.contains(&cid) {
            if first_allowed == Some(cid) {
                let line = format!("vlan trunk allowed {}", format_vlan_ranges(&allowed_vlans));
                dest.add_child(dst_parent, &line, false, false)?;
            }
            continue;
        }
        let canonical = if text == "disable" {
            "shutdown".to_string()
        } else if let Some(prefix) = parse_ipv4_cmd(text) {
            format!("ip address {prefix}")
        } else if let Some(rest) = text.strip_prefix("ipv6 address ")
            && let Ok(prefix) = rest.trim().parse::<Ipv6Prefix>()
        {
            format!("ipv6 address {prefix}")
        } else {
            text.to_string()
        };
        let new_id = dest.add_child(dst_parent, &canonical, false, false)?;
        if node.is_branch() {
            copy_children_verbatim(source, cid, dest, new_id)?;
        }
    }

    Ok(())
}

fn copy_children_verbatim(
    source: &Tree,
    src_parent: NodeId,
    dest: &mut Tree,
    dst_parent: NodeId,
) -> Result<(), LowerError> {
    for child_id in source.arena[src_parent].children.iter() {
        let Some(node) = source.get(child_id) else {
            continue;
        };
        let new_id = dest.add_child(dst_parent, node.text.trim(), false, false)?;
        if node.is_branch() {
            copy_children_verbatim(source, child_id, dest, new_id)?;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Lowering
// ---------------------------------------------------------------------------

fn lower_aoscx_root_node(
    tree: &Tree,
    child_id: NodeId,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let Some(node) = tree.get(child_id) else {
        return;
    };
    let text = node.text.trim();

    if let Some(host) = text.strip_prefix("hostname ").map(str::trim)
        && node.is_leaf()
        && !host.is_empty()
    {
        model.hostname = Some(host.to_string());
        consumed.mark(child_id);
    } else if let Some(rest) = text.strip_prefix("vlan ") {
        lower_aoscx_vlan_stanza(tree, child_id, rest.trim(), model, consumed);
    } else if let Some(rest) = text.strip_prefix("interface ") {
        lower_aoscx_interface_stanza(tree, child_id, rest.trim(), model, consumed);
    } else if text == "vsx" {
        lower_aoscx_vsx_stanza(tree, child_id, model, consumed);
    } else if (text == "vsx-sync" || text.starts_with("vsx-sync ")) && node.is_leaf() {
        model.mlag.get_or_insert_with(MlagDomain::default).domain_id = text.to_string();
        consumed.mark(child_id);
    } else if node.is_leaf() && lower_aoscx_stp_global_line(text, model) {
        consumed.mark(child_id);
    }
}

fn lower_aoscx_vlan_stanza(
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

    let mut all_consumed = true;
    for cid in children {
        let Some(child) = tree.get(cid) else {
            continue;
        };
        if !child.is_leaf() {
            all_consumed = false;
            continue;
        }
        let text = child.text.trim();
        if let Some(name) = text.strip_prefix("name ").map(str::trim) {
            vlan.name = Some(name.to_string());
            consumed.mark(cid);
        } else if text == "shutdown" || text == "disable" {
            vlan.active = false;
            consumed.mark(cid);
        } else if text == "no shutdown" {
            vlan.active = true;
            consumed.mark(cid);
        } else {
            all_consumed = false;
        }
    }
    if all_consumed {
        consumed.mark(node_id);
    }
}

fn lower_aoscx_vsx_stanza(
    tree: &Tree,
    node_id: NodeId,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let mlag = model.mlag.get_or_insert_with(|| MlagDomain {
        domain_id: "vsx".to_string(),
        ..MlagDomain::default()
    });
    if mlag.domain_id.is_empty() {
        mlag.domain_id = "vsx".to_string();
    }

    let children: Vec<NodeId> = tree.arena[node_id].children.iter().collect();
    if children.is_empty() {
        consumed.mark(node_id);
        return;
    }

    let mut all_consumed = true;
    for cid in children {
        let Some(child) = tree.get(cid) else {
            continue;
        };
        if !child.is_leaf() {
            all_consumed = false;
            continue;
        }
        let text = child.text.trim();
        if let Some(link) = text.strip_prefix("inter-switch-link ").map(str::trim)
            && !link.is_empty()
        {
            mlag.peer_link = Some(link.to_string());
            consumed.mark(cid);
        } else if let Some(rest) = text.strip_prefix("keepalive peer ") {
            let tokens: Vec<&str> = rest.split_whitespace().collect();
            if tokens.len() == 1
                && let Ok(ip) = tokens[0].parse::<IpAddr>()
            {
                mlag.peer_address = Some(ip);
                consumed.mark(cid);
            } else {
                all_consumed = false;
            }
        } else if text == "vsx-sync" || text.starts_with("vsx-sync ") {
            mlag.domain_id = text.to_string();
            consumed.mark(cid);
        } else {
            all_consumed = false;
        }
    }
    if all_consumed {
        consumed.mark(node_id);
    }
}

fn lower_aoscx_stp_global_line(text: &str, model: &mut NeutralConfig) -> bool {
    if text == "no spanning-tree" {
        let stp = model
            .stp
            .get_or_insert_with(|| StpConfig::new(StpMode::Disabled));
        stp.mode = StpMode::Disabled;
        return true;
    }
    if text == "spanning-tree" {
        model
            .stp
            .get_or_insert_with(|| StpConfig::new(StpMode::RapidPvst));
        return true;
    }
    let tokens: Vec<&str> = text.split_whitespace().collect();
    if tokens.first() != Some(&"spanning-tree") {
        return false;
    }
    match tokens.as_slice() {
        ["spanning-tree", "mode", mode_str] => {
            let mode = match mode_str.to_ascii_lowercase().as_str() {
                "pvst" => StpMode::Pvst,
                "rpvst" | "rapid-pvst" => StpMode::RapidPvst,
                "mst" | "mstp" => StpMode::Mstp,
                "none" | "disabled" => StpMode::Disabled,
                _ => return false,
            };
            let stp = model.stp.get_or_insert_with(|| StpConfig::new(mode));
            stp.mode = mode;
            true
        }
        ["spanning-tree", "priority", prio_s] => {
            let Ok(prio) = prio_s.parse::<u16>() else {
                return false;
            };
            let stp = model
                .stp
                .get_or_insert_with(|| StpConfig::new(StpMode::RapidPvst));
            stp.bridge_priority = Some(prio);
            true
        }
        ["spanning-tree", "vlan", vlan_spec] => {
            let Some(vlans) = parse_vlan_list(vlan_spec) else {
                return false;
            };
            let stp = model
                .stp
                .get_or_insert_with(|| StpConfig::new(StpMode::RapidPvst));
            for vid in vlans {
                stp.vlan_priorities
                    .entry(vid)
                    .or_insert(DEFAULT_STP_BRIDGE_PRIORITY);
            }
            true
        }
        ["spanning-tree", "vlan", vlan_spec, "priority", prio_s] => {
            let Some(vlans) = parse_vlan_list(vlan_spec) else {
                return false;
            };
            let Ok(prio) = prio_s.parse::<u16>() else {
                return false;
            };
            let stp = model
                .stp
                .get_or_insert_with(|| StpConfig::new(StpMode::RapidPvst));
            for vid in vlans {
                stp.vlan_priorities.insert(vid, prio);
            }
            true
        }
        _ => false,
    }
}

fn lower_aoscx_interface_stanza(
    tree: &Tree,
    node_id: NodeId,
    raw_name: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let name = raw_name.trim().to_string();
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
    let mut all_consumed = true;
    for cid in children {
        let Some(child) = tree.get(cid) else {
            continue;
        };
        if !child.is_leaf() {
            all_consumed = false;
            continue;
        }
        let text = child.text.trim();
        if lower_aoscx_interface_leaf(text, &name, iface, &mut refs) {
            consumed.mark(cid);
        } else {
            all_consumed = false;
        }
    }
    if all_consumed {
        consumed.mark(node_id);
    }
    model.structure_references.extend(refs);
}

fn lower_aoscx_interface_leaf(
    text: &str,
    iface_name: &str,
    iface: &mut NeutralInterface,
    refs: &mut Vec<StructureRef>,
) -> bool {
    lower_aoscx_interface_l3_leaf(text, iface)
        || lower_aoscx_interface_l2_leaf(text, iface_name, iface, refs)
        || lower_aoscx_interface_stp_leaf(text, iface)
}

fn lower_aoscx_interface_l3_leaf(text: &str, iface: &mut NeutralInterface) -> bool {
    if let Some(desc) = text.strip_prefix("description ") {
        iface.description = Some(desc.trim().to_string());
        return true;
    }
    if text == "shutdown" || text == "disable" {
        iface.enabled = false;
        return true;
    }
    if text == "no shutdown" {
        iface.enabled = true;
        return true;
    }
    if let Some(mtu_s) = text.strip_prefix("mtu ")
        && let Ok(mtu) = mtu_s.trim().parse::<u32>()
    {
        iface.mtu = Some(mtu);
        return true;
    }
    if let Some(prefix) = parse_ipv4_cmd(text) {
        iface.ipv4_addresses.push(prefix);
        return true;
    }
    if let Some(rest) = text.strip_prefix("ipv6 address ")
        && let Ok(prefix) = rest.trim().parse::<Ipv6Prefix>()
    {
        iface.ipv6_addresses.push(prefix);
        return true;
    }
    false
}

fn lower_aoscx_interface_l2_leaf(
    text: &str,
    iface_name: &str,
    iface: &mut NeutralInterface,
    refs: &mut Vec<StructureRef>,
) -> bool {
    if text == "no routing" {
        if iface.switchport_mode.is_none() {
            iface.switchport_mode = Some(SwitchportMode::Access);
        }
        return true;
    }
    if let Some(rest) = text.strip_prefix("vlan access ")
        && let Ok(vid) = rest.trim().parse::<u16>()
        && (1..=4094).contains(&vid)
    {
        iface.switchport_mode = Some(SwitchportMode::Access);
        iface.access_vlan = Some(vid);
        refs.push(StructureRef {
            target: StructureId::new(StructureKind::Vlan, vid.to_string()),
            context: format!("interface {iface_name} access_vlan"),
            line_text: Some(text.to_string()),
        });
        return true;
    }
    if let Some(rest) = text.strip_prefix("vlan trunk native ")
        && let Ok(vid) = rest.trim().parse::<u16>()
        && (1..=4094).contains(&vid)
    {
        iface.switchport_mode = Some(SwitchportMode::Trunk);
        iface.native_vlan = Some(vid);
        refs.push(StructureRef {
            target: StructureId::new(StructureKind::Vlan, vid.to_string()),
            context: format!("interface {iface_name} native_vlan"),
            line_text: Some(text.to_string()),
        });
        return true;
    }
    if let Some(rest) = text.strip_prefix("vlan trunk allowed ")
        && let Some(vlans) = parse_vlan_list(rest.trim())
    {
        iface.switchport_mode = Some(SwitchportMode::Trunk);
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
    if let Some(rest) = text.strip_prefix("lag ")
        && let Ok(lag_id) = rest.trim().parse::<u32>()
    {
        let bundle = format!("lag {lag_id}");
        iface.bundle_id = Some(bundle.clone());
        refs.push(StructureRef {
            target: StructureId::new(StructureKind::Interface, bundle),
            context: format!("interface {iface_name} bundle_id"),
            line_text: Some(text.to_string()),
        });
        return true;
    }
    false
}

fn lower_aoscx_interface_stp_leaf(text: &str, iface: &mut NeutralInterface) -> bool {
    if text == "spanning-tree admin-edge" {
        iface
            .stp
            .get_or_insert_with(StpInterfaceConfig::default)
            .portfast = true;
        return true;
    }
    if text == "spanning-tree bpdu-guard" {
        iface
            .stp
            .get_or_insert_with(StpInterfaceConfig::default)
            .bpdu_guard = true;
        return true;
    }
    if text == "spanning-tree root-guard" {
        iface
            .stp
            .get_or_insert_with(StpInterfaceConfig::default)
            .root_guard = true;
        return true;
    }
    lower_stp_interface_line(text, iface)
}

// ---------------------------------------------------------------------------
// Emission
// ---------------------------------------------------------------------------

fn emit_aoscx_vlans(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    for vlan in model.vlans.values() {
        let node = tree.add_child(tree.root, &format!("vlan {}", vlan.id), false, false)?;
        if let Some(name) = &vlan.name {
            tree.add_child(node, &format!("name {name}"), false, false)?;
        }
        if !vlan.active {
            tree.add_child(node, "shutdown", false, false)?;
        }
    }
    Ok(())
}

fn emit_aoscx_stp_global(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    let Some(stp) = &model.stp else {
        return Ok(());
    };
    if stp.mode == StpMode::Disabled {
        tree.add_child(tree.root, "no spanning-tree", false, false)?;
        return Ok(());
    }
    match stp.mode {
        StpMode::RapidPvst => {
            tree.add_child(tree.root, "spanning-tree", false, false)?;
        }
        StpMode::Mstp => {
            tree.add_child(tree.root, "spanning-tree mode mstp", false, false)?;
        }
        StpMode::Pvst => {
            tree.add_child(tree.root, "spanning-tree mode pvst", false, false)?;
        }
        StpMode::Disabled => {}
    }
    if let Some(prio) = stp.bridge_priority {
        tree.add_child(
            tree.root,
            &format!("spanning-tree priority {prio}"),
            false,
            false,
        )?;
    }
    for (&vlan, &prio) in &stp.vlan_priorities {
        if prio == DEFAULT_STP_BRIDGE_PRIORITY {
            tree.add_child(
                tree.root,
                &format!("spanning-tree vlan {vlan}"),
                false,
                false,
            )?;
        } else {
            tree.add_child(
                tree.root,
                &format!("spanning-tree vlan {vlan} priority {prio}"),
                false,
                false,
            )?;
        }
    }
    Ok(())
}

fn emit_aoscx_vsx(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    let Some(mlag) = &model.mlag else {
        return Ok(());
    };
    let is_standalone_sync = (mlag.domain_id == "vsx-sync"
        || mlag.domain_id.starts_with("vsx-sync "))
        && mlag.peer_link.is_none()
        && mlag.peer_address.is_none()
        && mlag.local_interface.is_none();

    if is_standalone_sync {
        tree.add_child(tree.root, &mlag.domain_id, false, false)?;
        return Ok(());
    }

    let vsx_node = tree.add_child(tree.root, "vsx", false, false)?;
    if let Some(peer_link) = &mlag.peer_link {
        tree.add_child(
            vsx_node,
            &format!("inter-switch-link {peer_link}"),
            false,
            false,
        )?;
    }
    if let Some(peer_ip) = mlag.peer_address {
        tree.add_child(vsx_node, &format!("keepalive peer {peer_ip}"), false, false)?;
    }
    if mlag.domain_id == "vsx-sync" || mlag.domain_id.starts_with("vsx-sync ") {
        tree.add_child(vsx_node, &mlag.domain_id, false, false)?;
    }
    Ok(())
}

fn emit_aoscx_interfaces(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    for iface in model.interfaces.values() {
        let node = tree.add_child(
            tree.root,
            &format!("interface {}", iface.name),
            false,
            false,
        )?;
        if let Some(desc) = &iface.description {
            tree.add_child(node, &format!("description {desc}"), false, false)?;
        }
        if let Some(mtu) = iface.mtu {
            tree.add_child(node, &format!("mtu {mtu}"), false, false)?;
        }
        if matches!(
            iface.switchport_mode,
            Some(SwitchportMode::Access | SwitchportMode::Trunk)
        ) {
            tree.add_child(node, "no routing", false, false)?;
        }
        if let Some(vid) = iface.access_vlan {
            tree.add_child(node, &format!("vlan access {vid}"), false, false)?;
        }
        if let Some(vid) = iface.native_vlan {
            tree.add_child(node, &format!("vlan trunk native {vid}"), false, false)?;
        }
        if !iface.allowed_vlans.is_empty() {
            let ranges = format_vlan_ranges(&iface.allowed_vlans);
            tree.add_child(node, &format!("vlan trunk allowed {ranges}"), false, false)?;
        }
        if let Some(bundle) = &iface.bundle_id
            && let Some(lag_id) = bundle.strip_prefix("lag ").or_else(|| {
                let digits: String = bundle
                    .chars()
                    .rev()
                    .take_while(char::is_ascii_digit)
                    .collect();
                if digits.is_empty() {
                    None
                } else {
                    Some(&bundle[bundle.len() - digits.len()..])
                }
            })
        {
            tree.add_child(node, &format!("lag {lag_id}"), false, false)?;
        }
        for addr in &iface.ipv4_addresses {
            tree.add_child(node, &format!("ip address {addr}"), false, false)?;
        }
        for addr in &iface.ipv6_addresses {
            tree.add_child(node, &format!("ipv6 address {addr}"), false, false)?;
        }
        emit_stp_interface_lines(tree, node, iface)?;
        if !iface.enabled {
            tree.add_child(node, "shutdown", false, false)?;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Parsing / formatting helpers
// ---------------------------------------------------------------------------

fn parse_ipv4_cmd(text: &str) -> Option<Ipv4Prefix> {
    let rest = text.strip_prefix("ip address ")?;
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

fn parse_vlan_list(spec: &str) -> Option<Vec<u16>> {
    let mut vlans = Vec::new();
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
            for vid in start..=end {
                vlans.push(vid);
            }
        } else {
            let vid = part.parse::<u16>().ok()?;
            if vid == 0 || vid > 4094 {
                return None;
            }
            vlans.push(vid);
        }
    }
    (!vlans.is_empty()).then_some(vlans)
}

fn format_vlan_ranges(vlans: &BTreeSet<u16>) -> String {
    let mut out = String::new();
    let mut iter = vlans.iter().copied();
    let Some(mut start) = iter.next() else {
        return out;
    };
    let mut end = start;
    for vid in iter {
        if vid != end + 1 {
            if !out.is_empty() {
                out.push(',');
            }
            if start == end {
                let _ = write!(out, "{start}");
            } else {
                let _ = write!(out, "{start}-{end}");
            }
            start = vid;
        }
        end = vid;
    }
    if !out.is_empty() {
        out.push(',');
    }
    if start == end {
        let _ = write!(out, "{start}");
    } else {
        let _ = write!(out, "{start}-{end}");
    }
    out
}
