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
use hier_config_ir::primitives::{IpPrefix, IpProtocol, Ipv4Prefix, Ipv6Prefix, PortRange};
use hier_config_ir::residual::ConsumedNodes;
use hier_config_ir::routing::{
    BgpAggregate, BgpNeighbor, BgpProcess, OspfArea, OspfProcess, parse_ospf_area,
};
use hier_config_ir::schema::{
    AclAction, AclLine, DEFAULT_VRF, IpAccessList, NeutralConfig, NeutralInterface, NeutralVlan,
    NeutralVrf, PrefixList, PrefixListEntry, StaticRoute, StaticRouteNextHop, StructureId,
    StructureKind, StructureRef, SwitchportMode,
};
use hier_config_ir::stp::{DEFAULT_STP_BRIDGE_PRIORITY, StpConfig, StpInterfaceConfig, StpMode};
use std::collections::{BTreeMap, BTreeSet};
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

    crate::impl_management_and_vendor_ext_hooks!();

    fn canonicalize_tree(&self, tree: &Tree) -> Result<Tree, LowerError> {
        canonicalize_aoscx(tree)
    }

    fn lower(
        &self,
        canonical_tree: &Tree,
        vendor_ext: &mut Option<Box<hier_config_ir::VendorExtension>>,
        consumed: &mut ConsumedNodes,
    ) -> Result<NeutralConfig, LowerError> {
        let mut model = NeutralConfig::new();

        for child_id in canonical_tree.arena[canonical_tree.root].children.iter() {
            lower_aoscx_root_node(canonical_tree, child_id, &mut model, vendor_ext, consumed);
        }

        Ok(model)
    }

    fn emit(
        &self,
        model: &NeutralConfig,
        vendor_ext: Option<&hier_config_ir::VendorExtension>,
    ) -> Result<Tree, RenderError> {
        let mut tree = Tree::for_platform(Platform::ArubaAoscx);

        if let Some(hostname) = &model.system.hostname {
            tree.add_child(tree.root, &format!("hostname {hostname}"), false, false)?;
        }

        emit_aoscx_vrfs(&mut tree, model)?;
        emit_aoscx_vlans(&mut tree, model)?;
        emit_aoscx_stp_global(&mut tree, model)?;
        emit_aoscx_vsx(&mut tree, model)?;
        emit_aoscx_ipv4_acls(&mut tree, model)?;
        emit_aoscx_prefix_lists(&mut tree, model)?;
        emit_aoscx_interfaces(&mut tree, model, vendor_ext)?;
        emit_aoscx_static_routes(&mut tree, model)?;
        emit_aoscx_ospf(&mut tree, model)?;
        emit_aoscx_bgp(&mut tree, model)?;
        crate::emit_platform_management_and_ext(self.platform(), model, vendor_ext, &mut tree)?;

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
            let host = rest.trim().trim_matches('"');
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
        if let Some(route) = parse_aoscx_static_route(text)
            && let Ok(canonical_line) = format_aoscx_static_route(&route)
        {
            out.add_child(out.root, &canonical_line, false, false)?;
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
        {
            let spec = rest.trim();
            if spec.eq_ignore_ascii_case("all") {
                allowed_vlans.extend(1..=4094);
                allowed_nodes.push(cid);
            } else if let Some(vlans) = parse_vlan_list(spec) {
                allowed_vlans.extend(vlans);
                allowed_nodes.push(cid);
            }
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
                let line = if allowed_vlans.len() == 4094 {
                    "vlan trunk allowed all".to_string()
                } else {
                    format!("vlan trunk allowed {}", format_vlan_ranges(&allowed_vlans))
                };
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
    vendor_ext: &mut Option<Box<hier_config_ir::VendorExtension>>,
    consumed: &mut ConsumedNodes,
) {
    let Some(node) = tree.get(child_id) else {
        return;
    };
    let text = node.text.trim();

    if let Some(host) = text
        .strip_prefix("hostname ")
        .map(|s| s.trim().trim_matches('"'))
        && node.is_leaf()
        && !host.is_empty()
    {
        model.system.hostname = Some(host.to_string());
        consumed.mark(child_id);
    } else if let Some(rest) = text.strip_prefix("vrf ") {
        lower_aoscx_vrf_stanza(tree, child_id, rest.trim(), model, consumed);
    } else if let Some(rest) = text.strip_prefix("vlan ") {
        lower_aoscx_vlan_stanza(tree, child_id, rest.trim(), model, consumed);
    } else if let Some(rest) = text.strip_prefix("interface ") {
        lower_aoscx_interface_stanza(tree, child_id, rest.trim(), model, vendor_ext, consumed);
    } else if let Some(rest) = text.strip_prefix("access-list ip ") {
        lower_aoscx_ipv4_acl_stanza(tree, child_id, rest.trim(), model, consumed);
    } else if let Some(rest) = text.strip_prefix("ip prefix-list ")
        && node.is_leaf()
        && lower_aoscx_prefix_list_line(rest, model)
    {
        consumed.mark(child_id);
    } else if let Some(rest) = text.strip_prefix("router ospf ") {
        lower_aoscx_ospf_stanza(tree, child_id, rest.trim(), model, consumed);
    } else if let Some(rest) = text.strip_prefix("router bgp ") {
        lower_aoscx_bgp_stanza(tree, child_id, rest.trim(), model, consumed);
    } else if let Some(rest) = text.strip_prefix("trunk ")
        && node.is_leaf()
        && lower_arubaos_switch_trunk_line(rest, model)
    {
        consumed.mark(child_id);
    } else if node.is_leaf() && lower_aoscx_static_route(text, model) {
        consumed.mark(child_id);
    } else if text == "vsx" {
        lower_aoscx_vsx_stanza(tree, child_id, model, consumed);
    } else if (text == "vsx-sync" || text.starts_with("vsx-sync ")) && node.is_leaf() {
        model
            .switching_mut()
            .mlag
            .get_or_insert_with(MlagDomain::default)
            .domain_id = text.to_string();
        consumed.mark(child_id);
    } else if node.is_leaf() && lower_aoscx_stp_global_line(text, model) {
        consumed.mark(child_id);
    }
}

#[allow(clippy::cognitive_complexity)]
#[allow(clippy::too_many_lines)]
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

    model
        .switching_mut()
        .vlans
        .entry(vlan_id)
        .or_insert_with(|| NeutralVlan::new(vlan_id));

    let children: Vec<NodeId> = tree.arena[node_id].children.iter().collect();
    if children.is_empty() {
        consumed.mark(node_id);
        return;
    }

    let mut all_consumed = true;
    let mut igmp_snooping_enabled = false;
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
            if let Some(vlan) = model.switching_mut().vlans.get_mut(&vlan_id) {
                vlan.name = Some(name.trim_matches('"').to_string());
            }
            consumed.mark(cid);
        } else if text == "shutdown" || text == "disable" {
            if let Some(vlan) = model.switching_mut().vlans.get_mut(&vlan_id) {
                vlan.active = Some(false);
            }
            consumed.mark(cid);
        } else if text == "no shutdown" {
            if let Some(vlan) = model.switching_mut().vlans.get_mut(&vlan_id) {
                vlan.active = Some(true);
            }
            consumed.mark(cid);
        } else if text == "vsx-sync" {
            let mlag = model
                .switching_mut()
                .mlag
                .get_or_insert_with(|| MlagDomain {
                    domain_id: "vsx-sync".to_string(),
                    ..MlagDomain::default()
                });
            if mlag.domain_id.is_empty() || mlag.domain_id == "vsx" {
                mlag.domain_id = "vsx-sync".to_string();
            }
            consumed.mark(cid);
        } else if text == "ip igmp snooping enable" {
            igmp_snooping_enabled = true;
            consumed.mark(cid);
        } else if let Some(prefix) = parse_ipv4_cmd(text) {
            // ArubaOS-Switch SVI IP configured inside `vlan <id>`
            let svi_name = format!("vlan {vlan_id}");
            let svi = model
                .interfaces
                .entry(svi_name.clone())
                .or_insert_with(|| NeutralInterface::new(&svi_name));
            if !svi.ipv4_addresses().contains(&prefix) {
                svi.l3_mut().ipv4_addresses.push(prefix);
            }
            consumed.mark(cid);
        } else if let Some(ports_s) = text.strip_prefix("untagged ") {
            for port in expand_arubaos_switch_ports(ports_s) {
                let p = model
                    .interfaces
                    .entry(port.clone())
                    .or_insert_with(|| NeutralInterface::new(&port));
                p.l2_mut().mode = Some(SwitchportMode::Access);
                p.l2_mut().access_vlan = Some(vlan_id);
            }
            consumed.mark(cid);
        } else if let Some(ports_s) = text.strip_prefix("tagged ") {
            for port in expand_arubaos_switch_ports(ports_s) {
                let p = model
                    .interfaces
                    .entry(port.clone())
                    .or_insert_with(|| NeutralInterface::new(&port));
                p.l2_mut().mode = Some(SwitchportMode::Trunk);
                p.l2_mut().allowed_vlans.insert(vlan_id);
            }
            consumed.mark(cid);
        } else {
            all_consumed = false;
        }
    }
    if igmp_snooping_enabled {
        model
            .multicast_mut()
            .igmp_snooping_vlans
            .entry(vlan_id)
            .or_default()
            .enabled = true;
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
    let mlag = model
        .switching_mut()
        .mlag
        .get_or_insert_with(|| MlagDomain {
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
            .switching_mut()
            .stp
            .get_or_insert_with(|| StpConfig::new(StpMode::Disabled));
        stp.mode = StpMode::Disabled;
        return true;
    }
    if text == "spanning-tree" {
        model
            .switching_mut()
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
            let stp = model
                .switching_mut()
                .stp
                .get_or_insert_with(|| StpConfig::new(mode));
            stp.mode = mode;
            true
        }
        ["spanning-tree", "priority", prio_s] => {
            let Ok(prio) = prio_s.parse::<u16>() else {
                return false;
            };
            let stp = model
                .switching_mut()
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
                .switching_mut()
                .stp
                .get_or_insert_with(|| StpConfig::new(StpMode::RapidPvst));
            for vid in vlans {
                stp.vlan_priorities
                    .entry(vid)
                    .or_insert(DEFAULT_STP_BRIDGE_PRIORITY);
            }
            true
        }
        ["spanning-tree", "vlan", vlan_spec, "hello-time", secs_s] => {
            let Some(vlans) = parse_vlan_list(vlan_spec) else {
                return false;
            };
            let Ok(secs) = secs_s.parse::<u8>() else {
                return false;
            };
            let stp = model
                .switching_mut()
                .stp
                .get_or_insert_with(|| StpConfig::new(StpMode::RapidPvst));
            for vid in vlans {
                stp.vlan_hello_times.insert(vid, secs);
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
                .switching_mut()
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

fn parse_aoscx_mc_lag(raw_name: &str) -> Option<(u32, String)> {
    let tokens: Vec<&str> = raw_name.split_whitespace().collect();
    if let [kw, num_s, mc] = tokens.as_slice()
        && kw.eq_ignore_ascii_case("lag")
        && mc.eq_ignore_ascii_case("multi-chassis")
        && let Ok(lag_id) = num_s.parse::<u32>()
    {
        Some((lag_id, format!("lag {lag_id}")))
    } else {
        None
    }
}

fn lower_aoscx_interface_stanza(
    tree: &Tree,
    node_id: NodeId,
    raw_name: &str,
    model: &mut NeutralConfig,
    vendor_ext: &mut Option<Box<hier_config_ir::VendorExtension>>,
    consumed: &mut ConsumedNodes,
) {
    let trimmed = raw_name.trim();
    if trimmed.is_empty() {
        return;
    }

    let name = if let Some((lag_id, canonical_lag)) = parse_aoscx_mc_lag(trimmed) {
        let mlag = model
            .switching_mut()
            .mlag
            .get_or_insert_with(|| MlagDomain {
                domain_id: "vsx".to_string(),
                ..MlagDomain::default()
            });
        if mlag.domain_id.is_empty() {
            mlag.domain_id = "vsx".to_string();
        }
        mlag.member_lags.insert(lag_id, canonical_lag.clone());
        canonical_lag
    } else {
        trimmed.to_string()
    };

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
    let mut ospf_bindings: Vec<(String, Option<u32>, Option<u32>, bool)> = Vec::new();
    let mut pim_sparse = false;
    let mut igmp_enabled = false;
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
        if text == "ip pim-sparse enable" {
            pim_sparse = true;
            consumed.mark(cid);
        } else if text == "ip igmp enable" {
            igmp_enabled = true;
            consumed.mark(cid);
        } else if lower_aoscx_interface_leaf(text, &name, iface, vendor_ext, &mut refs)
            || lower_aoscx_interface_ospf_leaf(text, &mut ospf_bindings)
        {
            consumed.mark(cid);
        } else {
            all_consumed = false;
        }
    }
    if all_consumed {
        consumed.mark(node_id);
    }
    let iface_vrf = iface.vrf().unwrap_or(DEFAULT_VRF).to_string();
    apply_aoscx_interface_multicast(model, &name, pim_sparse, igmp_enabled);
    for (pid, area_opt, cost_opt, passive) in ospf_bindings {
        let proc = ensure_aoscx_ospf(model, &pid, &iface_vrf);
        if let Some(area) = area_opt {
            proc.areas.entry(area).or_insert(OspfArea {
                id: area,
                stub: false,
                nssa: false,
            });
            proc.interface_areas.insert(name.clone(), area);
        }
        if let Some(cost) = cost_opt {
            proc.interface_costs.insert(name.clone(), cost);
        }
        if passive {
            proc.passive_interfaces.insert(name.clone());
        }
    }
}

fn apply_aoscx_interface_multicast(
    model: &mut NeutralConfig,
    name: &str,
    pim_sparse: bool,
    igmp_enabled: bool,
) {
    if !pim_sparse && !igmp_enabled {
        return;
    }
    let mc_if = model.multicast_mut().interface_mut(name);
    if pim_sparse {
        mc_if.pim_mode = Some(hier_config_ir::PimMode::Sparse);
    }
    if igmp_enabled {
        mc_if.igmp_enabled = true;
    }
}

fn lower_aoscx_interface_leaf(
    text: &str,
    iface_name: &str,
    iface: &mut NeutralInterface,
    vendor_ext: &mut Option<Box<hier_config_ir::VendorExtension>>,
    refs: &mut Vec<StructureRef>,
) -> bool {
    lower_aoscx_interface_l3_leaf(text, iface_name, iface, refs)
        || lower_aoscx_interface_l2_leaf(text, iface_name, iface, refs)
        || lower_aoscx_interface_stp_leaf(text, iface)
        || lower_aoscx_interface_services_leaf(text, iface_name, iface, vendor_ext)
}

fn upsert_aoscx_active_gateway(
    iface: &mut NeutralInterface,
    update: impl FnOnce(&mut hier_config_ir::FirstHopRedundancyGroup),
) {
    let groups = &mut iface.protocols_mut().fhrp_groups;
    if let Some(existing) = groups
        .iter_mut()
        .find(|g| g.protocol == hier_config_ir::FhrpProtocol::ActiveGateway && g.group_id == 0)
    {
        update(existing);
    } else {
        let mut group = hier_config_ir::FirstHopRedundancyGroup {
            protocol: hier_config_ir::FhrpProtocol::ActiveGateway,
            group_id: 0,
            virtual_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            priority: hier_config_ir::DEFAULT_FHRP_PRIORITY,
            preempt: false,
            virtual_mac: None,
            auth: None,
        };
        update(&mut group);
        groups.push(group);
    }
}

fn lower_aoscx_interface_services_leaf(
    text: &str,
    iface_name: &str,
    iface: &mut NeutralInterface,
    vendor_ext: &mut Option<Box<hier_config_ir::VendorExtension>>,
) -> bool {
    if let Some(ip_s) = text.strip_prefix("ip helper-address ")
        && let Ok(ip) = ip_s.trim().parse::<IpAddr>()
    {
        let helper = hier_config_ir::DhcpHelperAddress {
            address: ip,
            source_interface: None,
            vrf: None,
        };
        let helpers = &mut iface.services_mut().dhcp_helpers;
        if !helpers.contains(&helper) {
            helpers.push(helper);
        }
        return true;
    }
    if let Some(mtu_s) = text.strip_prefix("ip mtu ")
        && mtu_s.trim().parse::<u32>().is_ok()
    {
        vendor_ext
            .get_or_insert_with(|| {
                Box::new(hier_config_ir::VendorExtension::for_platform(
                    Platform::ArubaAoscx,
                ))
            })
            .data_mut()
            .interface_extra_kv
            .entry(iface_name.to_string())
            .or_default()
            .insert("ip mtu".to_string(), mtu_s.trim().to_string());
        return true;
    }
    if let Some(mac_s) = text.strip_prefix("active-gateway ip mac ") {
        let mac = mac_s.trim();
        if !mac.is_empty() {
            upsert_aoscx_active_gateway(iface, |g| g.virtual_mac = Some(mac.to_string()));
            return true;
        }
    }
    if let Some(ip_s) = text.strip_prefix("active-gateway ip ")
        && let Ok(ip) = ip_s.trim().parse::<Ipv4Addr>()
    {
        upsert_aoscx_active_gateway(iface, |g| g.virtual_ip = IpAddr::V4(ip));
        return true;
    }
    if text == "loop-protect" {
        iface.services_mut().loop_protect = true;
        return true;
    }
    if let Some(vlans) = text.strip_prefix("loop-protect vlan ") {
        let v = vlans.trim();
        if !v.is_empty() {
            iface.services_mut().loop_protect_vlans = Some(v.to_string());
            return true;
        }
    }
    if let Some(trust) = text.strip_prefix("qos trust ") {
        let m = trust.trim();
        if !m.is_empty() {
            iface.services_mut().qos_trust = Some(m.to_string());
            return true;
        }
    }
    if let Some(rest) = text.strip_prefix("vsx-sync ") {
        let v = rest.trim();
        if !v.is_empty() {
            vendor_ext
                .get_or_insert_with(|| {
                    Box::new(hier_config_ir::VendorExtension::for_platform(
                        Platform::ArubaAoscx,
                    ))
                })
                .data_mut()
                .interface_extra_kv
                .entry(iface_name.to_string())
                .or_default()
                .insert("vsx-sync".to_string(), v.to_string());
            return true;
        }
    }
    false
}

fn lower_aoscx_interface_l3_leaf(
    text: &str,
    iface_name: &str,
    iface: &mut NeutralInterface,
    refs: &mut Vec<StructureRef>,
) -> bool {
    if let Some(desc) = text.strip_prefix("description ") {
        iface.set_description(desc.trim().to_string());
        return true;
    }
    if text == "shutdown" || text == "disable" {
        iface.enabled = Some(false);
        return true;
    }
    if text == "no shutdown" {
        iface.enabled = Some(true);
        return true;
    }
    if let Some(vrf_s) = text.strip_prefix("vrf attach ") {
        let vrf = vrf_s.trim();
        if !vrf.is_empty() {
            iface.l3_mut().vrf = Some(vrf.to_string());
            refs.push(StructureRef {
                target: StructureId::new(StructureKind::Vrf, vrf),
                context: format!("interface {iface_name} vrf"),
                line_text: Some(format!("vrf attach {vrf}")),
            });
            return true;
        }
    }
    if let Some(mtu_s) = text.strip_prefix("mtu ")
        && let Ok(mtu) = mtu_s.trim().parse::<u32>()
    {
        iface.mtu = Some(mtu);
        return true;
    }
    if let Some(prefix) = parse_ipv4_cmd(text) {
        iface.l3_mut().ipv4_addresses.push(prefix);
        return true;
    }
    if let Some(rest) = text.strip_prefix("ipv6 address ")
        && let Ok(prefix) = rest.trim().parse::<Ipv6Prefix>()
    {
        iface.l3_mut().ipv6_addresses.push(prefix);
        return true;
    }
    if let Some(rest) = text.strip_prefix("apply access-list ip ") {
        let toks: Vec<&str> = rest.split_whitespace().collect();
        if let [acl, dir] = toks.as_slice() {
            match *dir {
                "in" => {
                    iface.security_mut().ingress_ipv4_acl = Some((*acl).to_string());
                    refs.push(StructureRef {
                        target: StructureId::new(StructureKind::Ipv4Acl, *acl),
                        context: format!("interface {iface_name} ingress_ipv4_acl"),
                        line_text: Some(text.to_string()),
                    });
                    return true;
                }
                "out" => {
                    iface.security_mut().egress_ipv4_acl = Some((*acl).to_string());
                    refs.push(StructureRef {
                        target: StructureId::new(StructureKind::Ipv4Acl, *acl),
                        context: format!("interface {iface_name} egress_ipv4_acl"),
                        line_text: Some(text.to_string()),
                    });
                    return true;
                }
                _ => {}
            }
        }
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
        if iface.switchport_mode().is_none() {
            iface.l2_mut().mode = Some(SwitchportMode::Access);
        }
        return true;
    }
    if let Some(rest) = text.strip_prefix("vlan access ")
        && let Ok(vid) = rest.trim().parse::<u16>()
        && (1..=4094).contains(&vid)
    {
        iface.l2_mut().mode = Some(SwitchportMode::Access);
        iface.l2_mut().access_vlan = Some(vid);
        refs.push(StructureRef {
            target: StructureId::new(StructureKind::Vlan, vid.to_string()),
            context: format!("interface {iface_name} access_vlan"),
            line_text: Some(text.to_string()),
        });
        return true;
    }
    if let Some(rest) = text.strip_prefix("vlan trunk native ") {
        let tokens: Vec<&str> = rest.split_whitespace().collect();
        let vid_opt = match tokens.as_slice() {
            [vid_s] | [vid_s, "tag"] => vid_s.parse::<u16>().ok(),
            _ => None,
        };
        if let Some(vid) = vid_opt
            && (1..=4094).contains(&vid)
        {
            iface.l2_mut().mode = Some(SwitchportMode::Trunk);
            iface.l2_mut().native_vlan = Some(vid);
            refs.push(StructureRef {
                target: StructureId::new(StructureKind::Vlan, vid.to_string()),
                context: format!("interface {iface_name} native_vlan"),
                line_text: Some(format!("vlan trunk native {vid}")),
            });
            return true;
        }
    }
    if let Some(rest) = text.strip_prefix("vlan trunk allowed ") {
        let spec = rest.trim();
        if spec.eq_ignore_ascii_case("all") {
            iface.l2_mut().mode = Some(SwitchportMode::Trunk);
            iface.l2_mut().allowed_vlans.extend(1..=4094);
            return true;
        }
        if let Some(vlans) = parse_vlan_list(spec) {
            iface.l2_mut().mode = Some(SwitchportMode::Trunk);
            for vid in vlans {
                iface.l2_mut().allowed_vlans.insert(vid);
                refs.push(StructureRef {
                    target: StructureId::new(StructureKind::Vlan, vid.to_string()),
                    context: format!("interface {iface_name} allowed_vlans"),
                    line_text: Some(text.to_string()),
                });
            }
            return true;
        }
    }
    if let Some(rest) = text.strip_prefix("lag ")
        && let Ok(lag_id) = rest.trim().parse::<u32>()
    {
        let bundle = format!("lag {lag_id}");
        iface.set_bundle_id(bundle.clone());
        refs.push(StructureRef {
            target: StructureId::new(StructureKind::Interface, bundle),
            context: format!("interface {iface_name} bundle_id"),
            line_text: Some(text.to_string()),
        });
        return true;
    }
    matches!(
        text,
        "lacp mode active" | "lacp mode passive" | "lacp rate fast" | "lacp rate slow"
    )
}

fn lower_aoscx_interface_stp_leaf(text: &str, iface: &mut NeutralInterface) -> bool {
    if text == "spanning-tree admin-edge" {
        iface
            .protocols_mut()
            .stp
            .get_or_insert_with(StpInterfaceConfig::default)
            .portfast = true;
        return true;
    }
    if text == "spanning-tree bpdu-guard" {
        iface
            .protocols_mut()
            .stp
            .get_or_insert_with(StpInterfaceConfig::default)
            .bpdu_guard = true;
        return true;
    }
    if text == "spanning-tree root-guard" {
        iface
            .protocols_mut()
            .stp
            .get_or_insert_with(StpInterfaceConfig::default)
            .root_guard = true;
        return true;
    }
    lower_stp_interface_line(text, iface)
}

fn lower_aoscx_vrf_stanza(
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
    let vrf = model
        .vrfs
        .entry(name.clone())
        .or_insert_with(|| NeutralVrf {
            name,
            ..NeutralVrf::default()
        });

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
        if let Some(desc) = text.strip_prefix("description ").map(str::trim)
            && !desc.is_empty()
        {
            vrf.description = Some(desc.to_string());
            consumed.mark(cid);
        } else if let Some(rd) = text.strip_prefix("rd ").map(str::trim)
            && !rd.is_empty()
        {
            vrf.route_distinguisher = Some(rd.to_string());
            consumed.mark(cid);
        } else {
            all_consumed = false;
        }
    }
    if all_consumed {
        consumed.mark(node_id);
    }
}

fn lower_aoscx_static_route(text: &str, model: &mut NeutralConfig) -> bool {
    let Some(route) = parse_aoscx_static_route(text) else {
        return false;
    };
    let _canonical = format_aoscx_static_route(&route).ok();

    model.routing.static_routes.push(route);
    true
}

fn lower_aoscx_bgp_stanza(
    tree: &Tree,
    node_id: NodeId,
    raw_as: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let Ok(local_as) = raw_as.trim().parse::<u32>() else {
        return;
    };
    let mut default_bgp = BgpProcess::new(local_as);
    let mut vrf_processes: Vec<BgpProcess> = Vec::new();
    let mut refs: Vec<StructureRef> = Vec::new();

    let children: Vec<NodeId> = tree.arena[node_id].children.iter().collect();
    if children.is_empty() {
        model.routing.bgp_processes.push(default_bgp);
        consumed.mark(node_id);
        return;
    }

    let mut all_consumed = true;
    for cid in children {
        let Some(child) = tree.get(cid) else {
            continue;
        };
        let text = child.text.trim();
        if let Some(vrf_name) = text.strip_prefix("vrf ").map(str::trim)
            && !vrf_name.is_empty()
            && !child.is_leaf()
        {
            let mut vrf_bgp = BgpProcess::new(local_as);
            vrf_bgp.vrf = vrf_name.to_string();
            refs.push(StructureRef {
                target: StructureId::new(StructureKind::Vrf, vrf_name),
                context: format!("router bgp {local_as} vrf"),
                line_text: Some(format!("vrf {vrf_name}")),
            });
            if !lower_aoscx_bgp_scope(tree, cid, &mut vrf_bgp, &mut refs, consumed) {
                all_consumed = false;
            }
            vrf_processes.push(vrf_bgp);
        } else if text == "address-family ipv4 unicast" && !child.is_leaf() {
            if !lower_aoscx_bgp_af_ipv4(tree, cid, &mut default_bgp, &mut refs, consumed) {
                all_consumed = false;
            }
        } else if child.is_leaf() && lower_aoscx_bgp_leaf(text, &mut default_bgp, &mut refs) {
            consumed.mark(cid);
        } else {
            all_consumed = false;
        }
    }

    if all_consumed {
        consumed.mark(node_id);
    }
    let has_default_content = default_bgp.router_id.is_some()
        || !default_bgp.neighbors.is_empty()
        || !default_bgp.networks.is_empty()
        || !default_bgp.aggregates.is_empty()
        || default_bgp.redistribute_connected
        || default_bgp.redistribute_static
        || default_bgp.redistribute_ospf
        || default_bgp.maximum_paths.is_some()
        || vrf_processes.is_empty();
    if has_default_content {
        model.routing.bgp_processes.push(default_bgp);
    }
    model.routing.bgp_processes.extend(vrf_processes);
}

fn lower_aoscx_bgp_scope(
    tree: &Tree,
    scope_id: NodeId,
    bgp: &mut BgpProcess,
    refs: &mut Vec<StructureRef>,
    consumed: &mut ConsumedNodes,
) -> bool {
    let children: Vec<NodeId> = tree.arena[scope_id].children.iter().collect();
    if children.is_empty() {
        consumed.mark(scope_id);
        return true;
    }
    let mut all_consumed = true;
    for cid in children {
        let Some(child) = tree.get(cid) else {
            continue;
        };
        let text = child.text.trim();
        if text == "address-family ipv4 unicast" && !child.is_leaf() {
            if !lower_aoscx_bgp_af_ipv4(tree, cid, bgp, refs, consumed) {
                all_consumed = false;
            }
        } else if child.is_leaf() && lower_aoscx_bgp_leaf(text, bgp, refs) {
            consumed.mark(cid);
        } else {
            all_consumed = false;
        }
    }
    if all_consumed {
        consumed.mark(scope_id);
    }
    all_consumed
}

fn lower_aoscx_bgp_af_ipv4(
    tree: &Tree,
    af_id: NodeId,
    bgp: &mut BgpProcess,
    refs: &mut Vec<StructureRef>,
    consumed: &mut ConsumedNodes,
) -> bool {
    let children: Vec<NodeId> = tree.arena[af_id].children.iter().collect();
    if children.is_empty() {
        consumed.mark(af_id);
        return true;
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
        if lower_aoscx_bgp_leaf(child.text.trim(), bgp, refs) {
            consumed.mark(cid);
        } else {
            all_consumed = false;
        }
    }
    if all_consumed {
        consumed.mark(af_id);
    }
    all_consumed
}

fn lower_aoscx_bgp_leaf(text: &str, bgp: &mut BgpProcess, refs: &mut Vec<StructureRef>) -> bool {
    if let Some(rid_s) = text
        .strip_prefix("bgp router-id ")
        .or_else(|| text.strip_prefix("router-id "))
        && let Ok(rid) = rid_s.trim().parse::<Ipv4Addr>()
    {
        bgp.router_id = Some(rid);
        return true;
    }
    if let Some(rest) = text.strip_prefix("network ") {
        if let Ok(v4) = rest.trim().parse::<Ipv4Prefix>() {
            bgp.networks.push(IpPrefix::V4(v4));
            return true;
        }
        if let Ok(v6) = rest.trim().parse::<Ipv6Prefix>() {
            bgp.networks.push(IpPrefix::V6(v6));
            return true;
        }
    }
    if let Some(rest) = text.strip_prefix("aggregate-address ") {
        let tokens: Vec<&str> = rest.split_whitespace().collect();
        if let Some(first) = tokens.first()
            && let Ok(v4) = first.parse::<Ipv4Prefix>()
        {
            let summary_only = tokens.contains(&"summary-only");
            bgp.aggregates.push(BgpAggregate {
                prefix: IpPrefix::V4(v4),
                summary_only,
                aggregator: None,
                attribute_policy: None,
            });
            return true;
        }
    }
    if let Some(mp_s) = text.strip_prefix("maximum-paths ")
        && let Ok(mp) = mp_s.trim().parse::<u32>()
    {
        bgp.maximum_paths = Some(mp);
        return true;
    }
    if let Some(rest) = text.strip_prefix("redistribute ") {
        return lower_aoscx_bgp_redistribute(rest, bgp, refs);
    }
    if let Some(rest) = text.strip_prefix("no neighbor ") {
        let tokens: Vec<&str> = rest.split_whitespace().collect();
        if let [ip_s, kw] = tokens.as_slice()
            && let Ok(peer_ip) = ip_s.parse::<IpAddr>()
        {
            let nbr = bgp
                .neighbors
                .entry(peer_ip)
                .or_insert_with(|| BgpNeighbor::new(peer_ip));
            match *kw {
                "activate" => {
                    nbr.activated = Some(false);
                    return true;
                }
                "shutdown" => {
                    nbr.enabled = true;
                    return true;
                }
                _ => {}
            }
        }
        return false;
    }
    if let Some(rest) = text.strip_prefix("neighbor ") {
        return lower_aoscx_bgp_neighbor_leaf(rest, bgp, refs);
    }
    false
}

fn lower_aoscx_bgp_redistribute(
    rest: &str,
    bgp: &mut BgpProcess,
    refs: &mut Vec<StructureRef>,
) -> bool {
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    let (proto, policy) = match tokens.as_slice() {
        [p] => (*p, None),
        [p, "route-map", rm] => (*p, Some((*rm).to_string())),
        _ => return false,
    };
    if !matches!(proto, "connected" | "static" | "ospf") {
        return false;
    }
    if let Some(rm) = &policy {
        refs.push(StructureRef {
            target: StructureId::new(StructureKind::RoutePolicy, rm),
            context: format!("bgp redistribute {proto}"),
            line_text: Some(format!("redistribute {proto} route-map {rm}")),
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
        _ => return false,
    }
    true
}

fn lower_aoscx_bgp_neighbor_leaf(
    rest: &str,
    bgp: &mut BgpProcess,
    refs: &mut Vec<StructureRef>,
) -> bool {
    let mut split = rest.splitn(2, char::is_whitespace);
    let Some(ip_s) = split.next() else {
        return false;
    };
    let Ok(peer_ip) = ip_s.parse::<IpAddr>() else {
        return false;
    };
    let Some(tail) = split.next().map(str::trim) else {
        return false;
    };
    let nbr = bgp
        .neighbors
        .entry(peer_ip)
        .or_insert_with(|| BgpNeighbor::new(peer_ip));

    if let Some(as_s) = tail.strip_prefix("remote-as ")
        && let Ok(asn) = as_s.trim().parse::<u32>()
    {
        nbr.remote_as = Some(asn);
        return true;
    }
    if let Some(desc) = tail.strip_prefix("description ") {
        nbr.description = Some(desc.trim().to_string());
        return true;
    }
    if let Some(src) = tail.strip_prefix("update-source ").map(str::trim)
        && !src.is_empty()
    {
        nbr.update_source = Some(src.to_string());
        refs.push(StructureRef {
            target: StructureId::new(StructureKind::Interface, src),
            context: format!("bgp neighbor {peer_ip} update_source"),
            line_text: Some(format!("neighbor {peer_ip} update-source {src}")),
        });
        return true;
    }
    if tail == "ebgp-multihop" {
        nbr.ebgp_multihop = Some(255);
        return true;
    }
    if let Some(ttl_s) = tail.strip_prefix("ebgp-multihop ")
        && let Ok(ttl) = ttl_s.trim().parse::<u8>()
    {
        nbr.ebgp_multihop = Some(ttl);
        return true;
    }
    if tail == "activate" {
        nbr.activated = Some(true);
        return true;
    }
    if tail == "next-hop-self" {
        nbr.next_hop_self = true;
        return true;
    }
    if tail == "route-reflector-client" {
        nbr.route_reflector_client = true;
        return true;
    }
    if tail == "send-community" || tail.starts_with("send-community ") {
        nbr.send_community = true;
        return true;
    }
    if tail == "shutdown" {
        nbr.enabled = false;
        return true;
    }
    if tail == "remove-private-as" {
        nbr.remove_private_as = true;
        return true;
    }
    lower_aoscx_bgp_neighbor_policy_leaf(tail, peer_ip, nbr, refs)
}

fn lower_aoscx_bgp_neighbor_policy_leaf(
    tail: &str,
    peer_ip: IpAddr,
    nbr: &mut BgpNeighbor,
    refs: &mut Vec<StructureRef>,
) -> bool {
    if let Some(w_s) = tail.strip_prefix("weight ")
        && let Ok(w) = w_s.trim().parse::<u32>()
    {
        nbr.weight = Some(w);
        return true;
    }
    if let Some(rm_rest) = tail.strip_prefix("route-map ") {
        let tokens: Vec<&str> = rm_rest.split_whitespace().collect();
        if let [rm, dir] = tokens.as_slice() {
            match *dir {
                "in" => {
                    nbr.import_policy = Some((*rm).to_string());
                    refs.push(StructureRef {
                        target: StructureId::new(StructureKind::RoutePolicy, *rm),
                        context: format!("bgp neighbor {peer_ip} import_policy"),
                        line_text: Some(format!("neighbor {peer_ip} route-map {rm} in")),
                    });
                    return true;
                }
                "out" => {
                    nbr.export_policy = Some((*rm).to_string());
                    refs.push(StructureRef {
                        target: StructureId::new(StructureKind::RoutePolicy, *rm),
                        context: format!("bgp neighbor {peer_ip} export_policy"),
                        line_text: Some(format!("neighbor {peer_ip} route-map {rm} out")),
                    });
                    return true;
                }
                _ => {}
            }
        }
    }
    if tail == "default-originate" {
        nbr.default_originate = true;
        return true;
    }
    if let Some(rm) = tail
        .strip_prefix("default-originate route-map ")
        .map(str::trim)
        && !rm.is_empty()
    {
        nbr.default_originate = true;
        nbr.default_originate_route_map = Some(rm.to_string());
        return true;
    }
    if let Some(las_rest) = tail.strip_prefix("local-as ") {
        let tokens: Vec<&str> = las_rest.split_whitespace().collect();
        if let Some(first) = tokens.first()
            && let Ok(asn) = first.parse::<u32>()
        {
            nbr.local_as = Some(asn);
            nbr.local_as_no_prepend = tokens.contains(&"no-prepend");
            nbr.local_as_replace_as = tokens.contains(&"replace-as");
            return true;
        }
    }
    if tail == "allowas-in" {
        nbr.allowas_in = Some(3);
        return true;
    }
    if let Some(n_s) = tail.strip_prefix("allowas-in ")
        && let Ok(n) = n_s.trim().parse::<u8>()
    {
        nbr.allowas_in = Some(n);
        return true;
    }
    false
}

// ---------------------------------------------------------------------------
// Emission
// ---------------------------------------------------------------------------

fn emit_aoscx_vrfs(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    for vrf in model.vrfs.values() {
        let node = tree.add_child(tree.root, &format!("vrf {}", vrf.name), false, false)?;
        if let Some(desc) = &vrf.description {
            tree.add_child(node, &format!("description {desc}"), false, false)?;
        }
        if let Some(rd) = &vrf.route_distinguisher {
            tree.add_child(node, &format!("rd {rd}"), false, false)?;
        }
    }
    Ok(())
}

fn emit_aoscx_vlans(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    for vlan in model.vlans().into_iter().flat_map(BTreeMap::values) {
        let node = tree.add_child(tree.root, &format!("vlan {}", vlan.id), false, false)?;
        if let Some(name) = &vlan.name {
            tree.add_child(node, &format!("name {name}"), false, false)?;
        }
        if !vlan.is_active() {
            tree.add_child(node, "shutdown", false, false)?;
        }
        if model
            .multicast()
            .and_then(|m| m.igmp_snooping_vlans.get(&vlan.id))
            .is_some_and(|s| s.enabled)
        {
            tree.add_child(node, "ip igmp snooping enable", false, false)?;
        }
    }
    Ok(())
}

fn emit_aoscx_stp_global(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    let Some(stp) = model.stp() else {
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
    for (&vlan, &secs) in &stp.vlan_hello_times {
        tree.add_child(
            tree.root,
            &format!("spanning-tree vlan {vlan} hello-time {secs}"),
            false,
            false,
        )?;
    }
    Ok(())
}

fn emit_aoscx_vsx(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    let Some(mlag) = model.mlag() else {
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

    let is_mc_lag_only = mlag.domain_id == "vsx"
        && mlag.peer_link.is_none()
        && mlag.peer_address.is_none()
        && mlag.local_interface.is_none()
        && !mlag.member_lags.is_empty();
    if is_mc_lag_only {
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

fn emit_aoscx_interfaces(
    tree: &mut Tree,
    model: &NeutralConfig,
    vendor_ext: Option<&hier_config_ir::VendorExtension>,
) -> Result<(), RenderError> {
    for iface in model.interfaces.values() {
        let is_mc_lag = iface.name.starts_with("lag ")
            && model
                .mlag()
                .is_some_and(|m| m.member_lags.values().any(|v| v == &iface.name));
        let header = if is_mc_lag {
            format!("interface {} multi-chassis", iface.name)
        } else {
            format!("interface {}", iface.name)
        };
        let node = tree.add_child(tree.root, &header, false, false)?;
        if let Some(desc) = &iface.description {
            tree.add_child(node, &format!("description {desc}"), false, false)?;
        }
        if let Some(vrf) = iface.vrf() {
            tree.add_child(node, &format!("vrf attach {vrf}"), false, false)?;
        }
        if let Some(mtu) = iface.mtu {
            tree.add_child(node, &format!("mtu {mtu}"), false, false)?;
        }
        emit_aoscx_interface_l2(tree, node, model, iface, vendor_ext)?;
        for addr in iface.ipv4_addresses() {
            tree.add_child(node, &format!("ip address {addr}"), false, false)?;
        }
        for addr in iface.ipv6_addresses() {
            tree.add_child(node, &format!("ipv6 address {addr}"), false, false)?;
        }
        emit_stp_interface_lines(tree, node, iface)?;
        if let Some(acl) = iface.ingress_ipv4_acl() {
            tree.add_child(
                node,
                &format!("apply access-list ip {acl} in"),
                false,
                false,
            )?;
        }
        if let Some(acl) = iface.egress_ipv4_acl() {
            tree.add_child(
                node,
                &format!("apply access-list ip {acl} out"),
                false,
                false,
            )?;
        }
        for ospf in &model.routing.ospf_processes {
            if let Some(&area) = ospf.interface_areas.get(&iface.name) {
                tree.add_child(
                    node,
                    &format!("ip ospf {} area {area}", ospf.process_id),
                    false,
                    false,
                )?;
            }
            if let Some(&cost) = ospf.interface_costs.get(&iface.name) {
                tree.add_child(node, &format!("ip ospf cost {cost}"), false, false)?;
            }
            if ospf.passive_interfaces.contains(&iface.name) {
                tree.add_child(node, "ip ospf passive", false, false)?;
            }
        }
        if !iface.is_enabled() {
            tree.add_child(node, "shutdown", false, false)?;
        }
    }
    Ok(())
}

fn emit_aoscx_interface_l2(
    tree: &mut Tree,
    node: NodeId,
    model: &NeutralConfig,
    iface: &NeutralInterface,
    vendor_ext: Option<&hier_config_ir::VendorExtension>,
) -> Result<(), RenderError> {
    if matches!(
        iface.switchport_mode(),
        Some(SwitchportMode::Access | SwitchportMode::Trunk)
    ) {
        tree.add_child(node, "no routing", false, false)?;
    }
    if let Some(vid) = iface.access_vlan() {
        tree.add_child(node, &format!("vlan access {vid}"), false, false)?;
    }
    if let Some(vid) = iface.native_vlan() {
        tree.add_child(node, &format!("vlan trunk native {vid}"), false, false)?;
    }
    if let Some(allowed) = iface.allowed_vlans() {
        let line = if allowed.len() == 4094 {
            "vlan trunk allowed all".to_string()
        } else {
            format!(
                "vlan trunk allowed {}",
                format_vlan_ranges(&allowed.to_btree_set())
            )
        };
        tree.add_child(node, &line, false, false)?;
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
    emit_aoscx_interface_services(tree, node, model, iface, vendor_ext)
}

fn emit_aoscx_interface_mcast_and_ag(
    tree: &mut Tree,
    node: NodeId,
    model: &NeutralConfig,
    iface: &NeutralInterface,
) -> Result<(), RenderError> {
    if let Some(mc_if) = model
        .multicast()
        .and_then(|mc| mc.interfaces.get(&iface.name))
    {
        if mc_if.pim_mode == Some(hier_config_ir::PimMode::Sparse) {
            tree.add_child(node, "ip pim-sparse enable", false, false)?;
        }
        if mc_if.igmp_enabled {
            tree.add_child(node, "ip igmp enable", false, false)?;
        }
    }
    for g in iface.fhrp_groups() {
        if g.protocol == hier_config_ir::FhrpProtocol::ActiveGateway {
            if g.virtual_ip != IpAddr::V4(Ipv4Addr::UNSPECIFIED) {
                tree.add_child(
                    node,
                    &format!("active-gateway ip {}", g.virtual_ip),
                    false,
                    false,
                )?;
            }
            if let Some(mac) = &g.virtual_mac {
                tree.add_child(node, &format!("active-gateway ip mac {mac}"), false, false)?;
            }
        }
    }
    Ok(())
}

fn emit_aoscx_interface_services(
    tree: &mut Tree,
    node: NodeId,
    model: &NeutralConfig,
    iface: &NeutralInterface,
    vendor_ext: Option<&hier_config_ir::VendorExtension>,
) -> Result<(), RenderError> {
    if let Some(svc) = iface.services() {
        for helper in &svc.dhcp_helpers {
            tree.add_child(
                node,
                &format!("ip helper-address {}", helper.address),
                false,
                false,
            )?;
        }
    }
    emit_aoscx_interface_mcast_and_ag(tree, node, model, iface)?;
    if let Some(svc) = iface.services() {
        if svc.loop_protect {
            tree.add_child(node, "loop-protect", false, false)?;
        }
        if let Some(vlans) = &svc.loop_protect_vlans {
            tree.add_child(node, &format!("loop-protect vlan {vlans}"), false, false)?;
        }
        if let Some(trust) = &svc.qos_trust {
            tree.add_child(node, &format!("qos trust {trust}"), false, false)?;
        }
    }
    if let Some(kv) = vendor_ext.and_then(|ve| ve.data().interface_extra_kv.get(&iface.name)) {
        for (k, v) in kv {
            tree.add_child(node, &format!("{k} {v}"), false, false)?;
        }
    }
    Ok(())
}

fn emit_aoscx_static_routes(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    for route in &model.routing.static_routes {
        let line = format_aoscx_static_route(route)?;
        tree.add_child(tree.root, &line, false, false)?;
    }
    Ok(())
}

fn emit_aoscx_bgp(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    if model.routing.bgp_processes.is_empty() {
        return Ok(());
    }
    let mut by_as: BTreeMap<u32, Vec<&BgpProcess>> = BTreeMap::new();
    for bgp in &model.routing.bgp_processes {
        by_as.entry(bgp.local_as).or_default().push(bgp);
    }

    for (local_as, procs) in by_as {
        let root_bgp =
            tree.add_child(tree.root, &format!("router bgp {local_as}"), false, false)?;
        for bgp in procs.iter().filter(|p| p.vrf == DEFAULT_VRF) {
            emit_aoscx_bgp_scope(tree, root_bgp, bgp)?;
        }
        for bgp in procs.iter().filter(|p| p.vrf != DEFAULT_VRF) {
            let vrf_node = tree.add_child(root_bgp, &format!("vrf {}", bgp.vrf), false, false)?;
            emit_aoscx_bgp_scope(tree, vrf_node, bgp)?;
        }
    }
    Ok(())
}

fn emit_aoscx_bgp_scope(
    tree: &mut Tree,
    parent: NodeId,
    bgp: &BgpProcess,
) -> Result<(), RenderError> {
    if let Some(rid) = bgp.router_id {
        tree.add_child(parent, &format!("bgp router-id {rid}"), false, false)?;
    }
    for nbr in bgp.neighbors.values() {
        let ip = nbr.peer_ip;
        if let Some(ras) = nbr.remote_as {
            tree.add_child(
                parent,
                &format!("neighbor {ip} remote-as {ras}"),
                false,
                false,
            )?;
        }
        if let Some(desc) = &nbr.description {
            tree.add_child(
                parent,
                &format!("neighbor {ip} description {desc}"),
                false,
                false,
            )?;
        }
        if let Some(src) = &nbr.update_source {
            tree.add_child(
                parent,
                &format!("neighbor {ip} update-source {src}"),
                false,
                false,
            )?;
        }
        if let Some(ttl) = nbr.ebgp_multihop {
            tree.add_child(
                parent,
                &format!("neighbor {ip} ebgp-multihop {ttl}"),
                false,
                false,
            )?;
        }
        if let Some(las) = nbr.local_as {
            let mut line = format!("neighbor {ip} local-as {las}");
            if nbr.local_as_no_prepend {
                line.push_str(" no-prepend");
            }
            if nbr.local_as_replace_as {
                line.push_str(" replace-as");
            }
            tree.add_child(parent, &line, false, false)?;
        }
        if !nbr.enabled {
            tree.add_child(parent, &format!("neighbor {ip} shutdown"), false, false)?;
        }
    }

    let needs_af = bgp.neighbors.values().any(|n| {
        n.activated.is_some()
            || n.next_hop_self
            || n.route_reflector_client
            || n.send_community
            || n.import_policy.is_some()
            || n.export_policy.is_some()
            || n.default_originate
            || n.allowas_in.is_some()
            || n.remove_private_as
            || n.weight.is_some()
    }) || !bgp.networks.is_empty()
        || !bgp.aggregates.is_empty()
        || bgp.maximum_paths.is_some()
        || bgp.redistribute_connected
        || bgp.redistribute_static
        || bgp.redistribute_ospf;

    if needs_af {
        let af = tree.add_child(parent, "address-family ipv4 unicast", false, false)?;
        emit_aoscx_bgp_af_ipv4(tree, af, bgp)?;
    }
    Ok(())
}

fn emit_aoscx_bgp_af_ipv4(
    tree: &mut Tree,
    af: NodeId,
    bgp: &BgpProcess,
) -> Result<(), RenderError> {
    for nbr in bgp.neighbors.values() {
        emit_aoscx_bgp_af_neighbor(tree, af, nbr)?;
    }
    for net in &bgp.networks {
        tree.add_child(af, &format!("network {net}"), false, false)?;
    }
    for agg in &bgp.aggregates {
        let suffix = if agg.summary_only {
            " summary-only"
        } else {
            ""
        };
        tree.add_child(
            af,
            &format!("aggregate-address {}{suffix}", agg.prefix),
            false,
            false,
        )?;
    }
    if let Some(mp) = bgp.maximum_paths {
        tree.add_child(af, &format!("maximum-paths {mp}"), false, false)?;
    }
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
            let line = match policy {
                Some(rm) => format!("redistribute {proto} route-map {rm}"),
                None => format!("redistribute {proto}"),
            };
            tree.add_child(af, &line, false, false)?;
        }
    }
    Ok(())
}

fn emit_aoscx_bgp_af_neighbor(
    tree: &mut Tree,
    af: NodeId,
    nbr: &BgpNeighbor,
) -> Result<(), RenderError> {
    let ip = nbr.peer_ip;
    match nbr.activated {
        Some(true) => {
            tree.add_child(af, &format!("neighbor {ip} activate"), false, false)?;
        }
        Some(false) => {
            tree.add_child(af, &format!("no neighbor {ip} activate"), false, false)?;
        }
        None => {}
    }
    if nbr.next_hop_self {
        tree.add_child(af, &format!("neighbor {ip} next-hop-self"), false, false)?;
    }
    if nbr.route_reflector_client {
        tree.add_child(
            af,
            &format!("neighbor {ip} route-reflector-client"),
            false,
            false,
        )?;
    }
    if nbr.send_community {
        tree.add_child(af, &format!("neighbor {ip} send-community"), false, false)?;
    }
    if let Some(rm) = &nbr.import_policy {
        tree.add_child(
            af,
            &format!("neighbor {ip} route-map {rm} in"),
            false,
            false,
        )?;
    }
    if let Some(rm) = &nbr.export_policy {
        tree.add_child(
            af,
            &format!("neighbor {ip} route-map {rm} out"),
            false,
            false,
        )?;
    }
    if nbr.default_originate {
        let line = match &nbr.default_originate_route_map {
            Some(rm) => format!("neighbor {ip} default-originate route-map {rm}"),
            None => format!("neighbor {ip} default-originate"),
        };
        tree.add_child(af, &line, false, false)?;
    }
    if let Some(n) = nbr.allowas_in {
        tree.add_child(af, &format!("neighbor {ip} allowas-in {n}"), false, false)?;
    }
    if nbr.remove_private_as {
        tree.add_child(
            af,
            &format!("neighbor {ip} remove-private-as"),
            false,
            false,
        )?;
    }
    if let Some(w) = nbr.weight {
        tree.add_child(af, &format!("neighbor {ip} weight {w}"), false, false)?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Parsing / formatting helpers
// ---------------------------------------------------------------------------

fn parse_aoscx_static_route(text: &str) -> Option<StaticRoute> {
    let (is_v6, rest) = if let Some(r) = text.strip_prefix("ip route ") {
        (false, r)
    } else {
        let r = text.strip_prefix("ipv6 route ")?;
        (true, r)
    };

    let tokens: Vec<&str> = rest.split_whitespace().collect();
    if tokens.len() < 2 {
        return None;
    }
    let mut idx = 0usize;
    let mut vrf = DEFAULT_VRF.to_string();
    if tokens.get(idx) == Some(&"vrf")
        && let Some(&vrf_name) = tokens.get(idx + 1)
    {
        vrf = vrf_name.to_string();
        idx += 2;
    }

    let prefix = parse_aoscx_route_prefix(&tokens, &mut idx, is_v6)?;
    let next_hop = parse_aoscx_route_next_hop(&tokens, &mut idx)?;

    let mut admin_distance: Option<u8> = None;
    let mut tag: Option<u32> = None;
    while idx < tokens.len() {
        match tokens[idx] {
            "vrf" if idx + 1 < tokens.len() => {
                vrf = tokens[idx + 1].to_string();
                idx += 2;
            }
            "distance" if idx + 1 < tokens.len() => {
                admin_distance = tokens[idx + 1].parse::<u8>().ok();
                idx += 2;
            }
            "tag" if idx + 1 < tokens.len() => {
                tag = tokens[idx + 1].parse::<u32>().ok();
                idx += 2;
            }
            _ => return None,
        }
    }

    Some(StaticRoute {
        vrf,
        prefix,
        next_hop,
        admin_distance,
        tag,
        track_id: None,
        as_path: Vec::new(),
        color: None,
        color2: None,
        no_resolve: false,
    })
}

fn parse_aoscx_route_prefix(tokens: &[&str], idx: &mut usize, is_v6: bool) -> Option<IpPrefix> {
    if is_v6 {
        let pfx = tokens.get(*idx)?.parse::<Ipv6Prefix>().ok()?;
        *idx += 1;
        return Some(IpPrefix::V6(pfx));
    }
    if let Ok(v4) = tokens.get(*idx)?.parse::<Ipv4Prefix>() {
        *idx += 1;
        return Some(IpPrefix::V4(v4));
    }
    let ip = tokens.get(*idx)?.parse::<Ipv4Addr>().ok()?;
    let mask = tokens.get(*idx + 1)?.parse::<Ipv4Addr>().ok()?;
    let len = mask_to_prefix_len(mask)?;
    *idx += 2;
    Some(IpPrefix::V4(Ipv4Prefix::new(ip, len).ok()?))
}

fn parse_aoscx_route_next_hop(tokens: &[&str], idx: &mut usize) -> Option<StaticRouteNextHop> {
    let nh_tok = *tokens.get(*idx)?;
    *idx += 1;
    if matches!(nh_tok, "blackhole" | "nullroute" | "reject" | "Null0") {
        return Some(StaticRouteNextHop::Discard);
    }
    if let Ok(address) = nh_tok.parse::<IpAddr>() {
        return Some(StaticRouteNextHop::Ip { address });
    }
    let mut iface = nh_tok.to_string();
    if matches!(nh_tok, "vlan" | "lag" | "loopback")
        && let Some(&num) = tokens.get(*idx)
        && num.chars().all(|c| c.is_ascii_digit())
    {
        iface.push(' ');
        iface.push_str(num);
        *idx += 1;
    }
    if let Some(&maybe_ip) = tokens.get(*idx)
        && let Ok(address) = maybe_ip.parse::<IpAddr>()
    {
        *idx += 1;
        Some(StaticRouteNextHop::InterfaceAndIp {
            interface: iface,
            address,
        })
    } else {
        Some(StaticRouteNextHop::Interface { interface: iface })
    }
}

fn format_aoscx_static_route(route: &StaticRoute) -> Result<String, RenderError> {
    let kw = if route.prefix.is_ipv6() {
        "ipv6 route"
    } else {
        "ip route"
    };
    let nh = match &route.next_hop {
        StaticRouteNextHop::Ip { address } => address.to_string(),
        StaticRouteNextHop::Interface { interface } => interface.clone(),
        StaticRouteNextHop::InterfaceAndIp { interface, address } => {
            format!("{interface} {address}")
        }
        StaticRouteNextHop::Discard => "blackhole".to_string(),
        StaticRouteNextHop::NextVrf { .. } => {
            return Err(RenderError::UnsupportedFeature {
                platform: Platform::ArubaAoscx,
                feature: "static_route.next_vrf".to_string(),
            });
        }
    };
    let mut line = format!("{kw} {} {nh}", route.prefix);
    if route.vrf != DEFAULT_VRF {
        let _ = write!(line, " vrf {}", route.vrf);
    }
    if let Some(ad) = route.admin_distance {
        let _ = write!(line, " distance {ad}");
    }
    if let Some(tag) = route.tag {
        let _ = write!(line, " tag {tag}");
    }
    Ok(line)
}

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

// ---------------------------------------------------------------------------
// Aruba AOS-CX ACLs, Prefix Lists, OSPF, and ArubaOS-Switch basics (#9474)
// ---------------------------------------------------------------------------

fn ensure_aoscx_ospf<'a>(
    model: &'a mut NeutralConfig,
    process_id: &str,
    vrf: &str,
) -> &'a mut OspfProcess {
    if let Some(pos) = model
        .routing
        .ospf_processes
        .iter()
        .position(|p| p.process_id == process_id && p.vrf == vrf)
    {
        return &mut model.routing.ospf_processes[pos];
    }
    let mut proc = OspfProcess::new(process_id);
    proc.vrf = vrf.to_string();
    model.routing.ospf_processes.push(proc);
    let last = model.routing.ospf_processes.len() - 1;
    &mut model.routing.ospf_processes[last]
}

fn lower_aoscx_interface_ospf_leaf(
    text: &str,
    out: &mut Vec<(String, Option<u32>, Option<u32>, bool)>,
) -> bool {
    let toks: Vec<&str> = text.split_whitespace().collect();
    match toks.as_slice() {
        ["ip", "ospf", pid, "area", area_s] => {
            if let Some(area) = parse_ospf_area(area_s) {
                out.push(((*pid).to_string(), Some(area), None, false));
                return true;
            }
            false
        }
        ["ip", "ospf", "cost", cost_s] => {
            if let Ok(cost) = cost_s.parse::<u32>() {
                out.push(("1".to_string(), None, Some(cost), false));
                return true;
            }
            false
        }
        ["ip", "ospf", "passive"] => {
            out.push(("1".to_string(), None, None, true));
            true
        }
        _ => false,
    }
}

fn lower_aoscx_ospf_stanza(
    tree: &Tree,
    node_id: NodeId,
    rest: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let toks: Vec<&str> = rest.split_whitespace().collect();
    let Some(&pid) = toks.first() else {
        return;
    };
    let vrf = if toks.len() >= 3 && toks[1] == "vrf" {
        toks[2]
    } else {
        DEFAULT_VRF
    };
    let proc = ensure_aoscx_ospf(model, pid, vrf);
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
        let ctoks: Vec<&str> = text.split_whitespace().collect();
        match ctoks.as_slice() {
            ["router-id", rid_s] => {
                if let Ok(rid) = rid_s.parse::<Ipv4Addr>() {
                    proc.router_id = Some(rid);
                    consumed.mark(cid);
                } else {
                    all_consumed = false;
                }
            }
            ["area", area_s, ..] => {
                if let Some(area) = parse_ospf_area(area_s) {
                    let stub = ctoks.contains(&"stub");
                    let nssa = ctoks.contains(&"nssa");
                    let entry = proc.areas.entry(area).or_insert(OspfArea {
                        id: area,
                        stub: false,
                        nssa: false,
                    });
                    entry.stub |= stub;
                    entry.nssa |= nssa;
                    consumed.mark(cid);
                } else {
                    all_consumed = false;
                }
            }
            ["passive-interface", "default"] => {
                proc.passive_interface_default = true;
                consumed.mark(cid);
            }
            ["redistribute", "connected", ..] => {
                proc.redistribute_connected = true;
                consumed.mark(cid);
            }
            ["redistribute", "static", ..] => {
                proc.redistribute_static = true;
                consumed.mark(cid);
            }
            _ => {
                all_consumed = false;
            }
        }
    }
    if all_consumed {
        consumed.mark(node_id);
    }
}

fn lower_aoscx_ipv4_acl_stanza(
    tree: &Tree,
    node_id: NodeId,
    name: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    if name.is_empty() {
        return;
    }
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
    let mut all_consumed = true;
    for cid in children {
        let Some(child) = tree.get(cid) else {
            continue;
        };
        if !child.is_leaf() {
            all_consumed = false;
            continue;
        }
        if let Some(line) = parse_aoscx_acl_line(child.text.trim()) {
            acl.lines.push(line);
            consumed.mark(cid);
        } else {
            all_consumed = false;
        }
    }
    if all_consumed {
        consumed.mark(node_id);
    }
}

fn parse_aoscx_acl_line(text: &str) -> Option<AclLine> {
    let toks: Vec<&str> = text.split_whitespace().collect();
    let mut idx = 0;
    let sequence = toks.first().and_then(|t| t.parse::<u32>().ok());
    if sequence.is_some() {
        idx += 1;
    }
    let action = match *toks.get(idx)? {
        "permit" => AclAction::Permit,
        "deny" => AclAction::Deny,
        _ => return None,
    };
    idx += 1;
    let protocol = match *toks.get(idx)? {
        "any" | "ip" => IpProtocol::Any,
        "tcp" => IpProtocol::Tcp,
        "udp" => IpProtocol::Udp,
        "icmp" => IpProtocol::Icmp,
        other => other.parse::<u8>().ok().map(IpProtocol::Number)?,
    };
    idx += 1;
    let src_prefix = parse_aoscx_acl_addr(&toks, &mut idx)?;
    let dst_prefix = parse_aoscx_acl_addr(&toks, &mut idx)?;
    let mut dst_ports = Vec::new();
    let mut log = false;
    while idx < toks.len() {
        match toks[idx] {
            "eq" if idx + 1 < toks.len() => {
                if let Ok(p) = toks[idx + 1].parse::<u16>() {
                    dst_ports.push(PortRange::single(p));
                }
                idx += 2;
            }
            "range" if idx + 2 < toks.len() => {
                if let (Ok(lo), Ok(hi)) =
                    (toks[idx + 1].parse::<u16>(), toks[idx + 2].parse::<u16>())
                    && let Ok(pr) = PortRange::new(lo, hi)
                {
                    dst_ports.push(pr);
                }
                idx += 3;
            }
            "log" => {
                log = true;
                idx += 1;
            }
            _ => idx += 1,
        }
    }
    Some(AclLine {
        name: None,
        sequence,
        action,
        protocol,
        src_prefix,
        dst_prefix,
        src_ports: Vec::new(),
        dst_ports,
        tcp_flags: None,
        icmp_type: None,
        icmp_code: None,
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

#[allow(clippy::option_option)]
fn parse_aoscx_acl_addr(toks: &[&str], idx: &mut usize) -> Option<Option<Ipv4Prefix>> {
    let tok = *toks.get(*idx)?;
    *idx += 1;
    if tok == "any" {
        return Some(None);
    }
    if tok == "host" {
        let ip = toks.get(*idx)?.parse::<Ipv4Addr>().ok()?;
        *idx += 1;
        return Some(Ipv4Prefix::new(ip, 32).ok());
    }
    if let Ok(cidr) = tok.parse::<Ipv4Prefix>() {
        return Some(Some(cidr));
    }
    if let Ok(ip) = tok.parse::<Ipv4Addr>() {
        return Some(Ipv4Prefix::new(ip, 32).ok());
    }
    None
}

fn lower_aoscx_prefix_list_line(rest: &str, model: &mut NeutralConfig) -> bool {
    let toks: Vec<&str> = rest.split_whitespace().collect();
    if toks.len() < 4 {
        return false;
    }
    let name = toks[0].to_string();
    let (seq, idx) = if toks[1] == "seq" && toks.len() >= 6 {
        (toks[2].parse::<u32>().ok(), 3)
    } else {
        (None, 1)
    };
    let action = match toks.get(idx).copied() {
        Some("permit") => AclAction::Permit,
        Some("deny") => AclAction::Deny,
        _ => return false,
    };
    let Some(Ok(v4)) = toks.get(idx + 1).map(|s| s.parse::<Ipv4Prefix>()) else {
        return false;
    };
    let mut ge = None;
    let mut le = None;
    let mut k = idx + 2;
    while k + 1 < toks.len() {
        if toks[k] == "ge" {
            ge = toks[k + 1].parse::<u8>().ok();
        } else if toks[k] == "le" {
            le = toks[k + 1].parse::<u8>().ok();
        }
        k += 2;
    }
    let pl = model
        .policy_mut()
        .prefix_lists
        .entry(name.clone())
        .or_insert_with(|| PrefixList {
            name,
            entries: Vec::new(),
        });
    pl.entries.push(PrefixListEntry {
        sequence: seq,
        action,
        prefix: IpPrefix::V4(v4),
        min_prefix_len: ge,
        max_prefix_len: le,
    });
    true
}

fn expand_arubaos_switch_ports(spec: &str) -> Vec<String> {
    let mut out = Vec::new();
    for part in spec.split(',') {
        let p = part.trim();
        if p.is_empty() {
            continue;
        }
        if let Some((a, b)) = p.split_once('-')
            && let (Ok(lo), Ok(hi)) = (a.parse::<u32>(), b.parse::<u32>())
            && lo <= hi
            && hi - lo <= 128
        {
            for n in lo..=hi {
                out.push(n.to_string());
            }
            continue;
        }
        out.push(p.to_string());
    }
    out
}

fn lower_arubaos_switch_trunk_line(rest: &str, model: &mut NeutralConfig) -> bool {
    let toks: Vec<&str> = rest.split_whitespace().collect();
    if toks.len() < 2 {
        return false;
    }
    let ports = expand_arubaos_switch_ports(toks[0]);
    let lag_name = toks[1].to_string();
    model
        .interfaces
        .entry(lag_name.clone())
        .or_insert_with(|| NeutralInterface::new(&lag_name));
    for port in ports {
        let iface = model
            .interfaces
            .entry(port.clone())
            .or_insert_with(|| NeutralInterface::new(&port));
        iface.set_bundle_id(lag_name.clone());
    }
    true
}

fn emit_aoscx_ipv4_acls(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    for acl in model.ipv4_acls().into_iter().flat_map(BTreeMap::values) {
        let node = tree.add_child(
            tree.root,
            &format!("access-list ip {}", acl.name),
            false,
            false,
        )?;
        for (idx, line) in acl.lines.iter().enumerate() {
            let seq = line
                .sequence
                .unwrap_or_else(|| u32::try_from((idx + 1) * 10).unwrap_or(u32::MAX));
            let act = match line.action {
                AclAction::Permit => "permit",
                AclAction::Deny => "deny",
            };
            let proto = match line.protocol {
                IpProtocol::Tcp => "tcp".to_string(),
                IpProtocol::Udp => "udp".to_string(),
                IpProtocol::Icmp => "icmp".to_string(),
                IpProtocol::Number(n) => n.to_string(),
                _ => "any".to_string(),
            };
            let src = line
                .src_prefix
                .map_or_else(|| "any".to_string(), |p| p.to_string());
            let dst = line
                .dst_prefix
                .map_or_else(|| "any".to_string(), |p| p.to_string());
            let mut text = format!("{seq} {act} {proto} {src} {dst}");
            if let Some(pr) = line.dst_ports.first() {
                if pr.start() == pr.end() {
                    let _ = write!(text, " eq {}", pr.start());
                } else {
                    let _ = write!(text, " range {} {}", pr.start(), pr.end());
                }
            }
            if line.log {
                text.push_str(" log");
            }
            tree.add_child(node, &text, false, false)?;
        }
    }
    Ok(())
}

fn emit_aoscx_prefix_lists(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    for pl in model.policy.prefix_lists.values() {
        for (idx, entry) in pl.entries.iter().enumerate() {
            let seq = entry
                .sequence
                .unwrap_or_else(|| u32::try_from((idx + 1) * 10).unwrap_or(u32::MAX));
            let act = match entry.action {
                AclAction::Permit => "permit",
                AclAction::Deny => "deny",
            };
            let mut line = format!(
                "ip prefix-list {} seq {seq} {act} {}",
                pl.name, entry.prefix
            );
            if let Some(ge) = entry.min_prefix_len {
                let _ = write!(line, " ge {ge}");
            }
            if let Some(le) = entry.max_prefix_len {
                let _ = write!(line, " le {le}");
            }
            tree.add_child(tree.root, &line, false, false)?;
        }
    }
    Ok(())
}

fn emit_aoscx_ospf(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    for proc in &model.routing.ospf_processes {
        let header = if proc.vrf == DEFAULT_VRF {
            format!("router ospf {}", proc.process_id)
        } else {
            format!("router ospf {} vrf {}", proc.process_id, proc.vrf)
        };
        let node = tree.add_child(tree.root, &header, false, false)?;
        if let Some(rid) = proc.router_id {
            tree.add_child(node, &format!("router-id {rid}"), false, false)?;
        }
        for area in proc.areas.values() {
            let mut line = format!("area {}", area.id);
            if area.stub {
                line.push_str(" stub");
            } else if area.nssa {
                line.push_str(" nssa");
            }
            tree.add_child(node, &line, false, false)?;
        }
        if proc.passive_interface_default {
            tree.add_child(node, "passive-interface default", false, false)?;
        }
        if proc.redistribute_connected {
            tree.add_child(node, "redistribute connected", false, false)?;
        }
        if proc.redistribute_static {
            tree.add_child(node, "redistribute static", false, false)?;
        }
    }
    Ok(())
}
