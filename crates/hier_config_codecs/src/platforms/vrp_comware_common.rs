//! Shared VRP / Comware CLI bidirectional codec engine.
//!
//! Unifies HP/H3C Comware 5 & 7 (`Platform::HpComware5`) and Huawei VRP
//! (`Platform::HuaweiVrp`) behind [`VrpDialect`]. Vendor-specific extensions
//! (such as Huawei USG firewall zones, security policies, and NAT) plug in via
//! optional hooks so both codecs stay concise without duplicating the core
//! canonicalizer, lowering, or emission logic.

use crate::platforms::ios_family::add_line_f;
use hier_config_core::{NodeId, Platform, Tree};
use hier_config_ir::codec::{LowerError, RenderError};
use hier_config_ir::primitives::{IpPrefix, IpProtocol, Ipv4Prefix, Ipv6Prefix, PortRange};
use hier_config_ir::residual::ConsumedNodes;
use hier_config_ir::routing::{
    BgpNeighbor, BgpProcess, OspfArea, OspfNetwork, OspfProcess, parse_ospf_area,
};
use hier_config_ir::schema::{
    AclAction, AclLine, DEFAULT_VRF, IpAccessList, NeutralConfig, NeutralInterface, NeutralVlan,
    NeutralVrf, StaticRoute, StaticRouteNextHop, StructureId, StructureKind, StructureRef,
    SwitchportMode,
};
use hier_config_ir::stp::{StpConfig, StpInterfaceConfig, StpMode};
use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr};

/// Dialect selector for the shared VRP / Comware codec engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum VrpDialect {
    /// HP / H3C Comware 5 & 7 (`Platform::HpComware5`).
    Comware5,
    /// Huawei VRP (`Platform::HuaweiVrp`).
    HuaweiVrp,
}

impl VrpDialect {
    const fn platform(self) -> Platform {
        match self {
            Self::Comware5 => Platform::HpComware5,
            Self::HuaweiVrp => Platform::HuaweiVrp,
        }
    }
}

/// Optional root-node lowering hook for dialect-specific top-level stanzas.
pub(crate) type RootLowerHook =
    fn(&Tree, NodeId, &str, bool, &mut NeutralConfig, &mut ConsumedNodes) -> bool;

/// Optional emission hook invoked after emitting interfaces and before static routes.
pub(crate) type PostInterfaceEmitHook = fn(&mut Tree, &NeutralConfig) -> Result<(), RenderError>;

// ---------------------------------------------------------------------------
// Public entry points
// ---------------------------------------------------------------------------

pub(crate) fn canonicalize(tree: &Tree, dialect: VrpDialect) -> Result<Tree, LowerError> {
    let mut out = Tree::new(tree.driver.clone());
    for child_id in tree.arena[tree.root].children.iter() {
        let Some(node) = tree.get(child_id) else {
            continue;
        };
        let text = node.text.trim();
        if text.is_empty() || text == "#" {
            continue;
        }
        if let Some(rest) = text.strip_prefix("sysname ") {
            let host = rest.trim();
            if !host.is_empty() {
                out.add_child(out.root, &format!("sysname {host}"), false, false)?;
                continue;
            }
        }
        if let Some(rest) = text.strip_prefix("interface ") {
            let header = format!("interface {}", rest.trim());
            let new_parent = out.add_child(out.root, &header, false, false)?;
            canonicalize_interface(tree, child_id, &mut out, new_parent, dialect)?;
            continue;
        }
        if let Some(rest) = text.strip_prefix("ip route-static ")
            && let Some(route) = parse_static_route(rest)
            && let Some(line) = format_static_route(&route)
        {
            out.add_child(out.root, &line, false, false)?;
            continue;
        }
        let new_parent = out.add_child(out.root, text, false, false)?;
        copy_children_verbatim(tree, child_id, &mut out, new_parent)?;
    }
    Ok(out)
}

pub(crate) fn lower(
    canonical_tree: &Tree,
    dialect: VrpDialect,
    consumed: &mut ConsumedNodes,
    extra_root_lower: Option<RootLowerHook>,
) -> NeutralConfig {
    let mut model = NeutralConfig::new();
    for child_id in canonical_tree.arena[canonical_tree.root].children.iter() {
        lower_root_node(
            canonical_tree,
            child_id,
            dialect,
            extra_root_lower,
            &mut model,
            consumed,
        );
    }
    model
}

pub(crate) fn emit(
    model: &NeutralConfig,
    vendor_ext: Option<&hier_config_ir::VendorExtension>,
    dialect: VrpDialect,
    post_interface_emit: Option<PostInterfaceEmitHook>,
) -> Result<Tree, RenderError> {
    let platform = dialect.platform();
    let mut tree = Tree::for_platform(platform);
    if let Some(hostname) = &model.system.hostname {
        tree.add_child(tree.root, &format!("sysname {hostname}"), false, false)?;
    }
    emit_vrfs(&mut tree, model, dialect)?;
    emit_vlans(&mut tree, model)?;
    emit_stp_global(&mut tree, model, dialect)?;
    emit_acls(&mut tree, model, dialect)?;
    emit_interfaces(&mut tree, model, dialect)?;
    if let Some(hook) = post_interface_emit {
        hook(&mut tree, model)?;
    }
    emit_static_routes(&mut tree, model)?;
    emit_ospf(&mut tree, model, dialect)?;
    emit_bgp(&mut tree, model, dialect)?;
    crate::emit_platform_management_and_ext(platform, model, vendor_ext, &mut tree)?;
    Ok(tree)
}

// ---------------------------------------------------------------------------
// Canonicalization helpers
// ---------------------------------------------------------------------------

fn canonicalize_interface(
    source: &Tree,
    src_parent: NodeId,
    dest: &mut Tree,
    dst_parent: NodeId,
    dialect: VrpDialect,
) -> Result<(), LowerError> {
    let children: Vec<NodeId> = source.arena[src_parent].children.iter().collect();
    let has_link_type = dialect == VrpDialect::Comware5
        && children.iter().any(|&cid| {
            source
                .get(cid)
                .is_some_and(|n| n.text.trim().starts_with("port link-type "))
        });
    for child_id in children {
        let Some(node) = source.get(child_id) else {
            continue;
        };
        let text = node.text.trim();
        if text == "undo shutdown" {
            continue;
        }
        if dialect == VrpDialect::Comware5 && text == "port link-mode bridge" {
            if !has_link_type {
                dest.add_child(dst_parent, "port link-type access", false, false)?;
            }
            continue;
        }
        let canonical = if let Some(prefix) = parse_ipv4_cmd(text) {
            format!("ip address {} {}", prefix.addr(), prefix.mask())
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

fn lower_root_node(
    tree: &Tree,
    child_id: NodeId,
    dialect: VrpDialect,
    extra_root_lower: Option<RootLowerHook>,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let Some(node) = tree.get(child_id) else {
        return;
    };
    let text = node.text.trim();

    if let Some(host) = text.strip_prefix("sysname ").map(str::trim)
        && node.is_leaf()
        && !host.is_empty()
    {
        model.system.hostname = Some(host.to_string());
        consumed.mark(child_id);
    } else if dialect == VrpDialect::HuaweiVrp
        && let Some(rest) = text.strip_prefix("vlan batch ")
        && node.is_leaf()
    {
        for vid in parse_vlan_tokens(rest) {
            model
                .switching_mut()
                .vlans
                .entry(vid)
                .or_insert_with(|| NeutralVlan::new(vid));
            model
                .defined_structures_mut()
                .insert(StructureId::new(StructureKind::Vlan, vid.to_string()));
        }
        consumed.mark(child_id);
    } else if let Some(rest) = text.strip_prefix("vlan ") {
        lower_vlan_stanza(tree, child_id, rest.trim(), dialect, model, consumed);
    } else if let Some(rest) = text.strip_prefix("ip vpn-instance ") {
        lower_vrf_stanza(tree, child_id, rest.trim(), dialect, model, consumed);
    } else if let Some(rest) = text.strip_prefix("interface ") {
        lower_interface_stanza(tree, child_id, rest.trim(), dialect, model, consumed);
    } else if let Some(rest) = text.strip_prefix("ip route-static ")
        && node.is_leaf()
        && lower_static_route(rest, model)
    {
        consumed.mark(child_id);
    } else if text == "ospf" || text.starts_with("ospf ") {
        lower_ospf_stanza(tree, child_id, text, dialect, model, consumed);
    } else if let Some(rest) = text.strip_prefix("bgp ") {
        lower_bgp_stanza(tree, child_id, rest.trim(), dialect, model, consumed);
    } else if let Some(rest) = text.strip_prefix("acl ") {
        lower_acl_stanza(tree, child_id, rest.trim(), dialect, model, consumed);
    } else if let Some(hook) = extra_root_lower
        && hook(tree, child_id, text, node.is_leaf(), model, consumed)
    {
        // Handled by dialect-specific root lowering hook.
    } else if node.is_leaf() && lower_stp_global(text, dialect, model) {
        consumed.mark(child_id);
    }
}

pub(crate) fn lower_children(
    tree: &Tree,
    node_id: NodeId,
    consumed: &mut ConsumedNodes,
    mut f: impl FnMut(NodeId, &str, bool, &mut ConsumedNodes) -> bool,
) -> bool {
    let mut all_ok = true;
    for cid in tree.arena[node_id].children.iter() {
        let Some(child) = tree.get(cid) else {
            continue;
        };
        if !f(cid, child.text.trim(), child.is_leaf(), consumed) {
            all_ok = false;
        }
    }
    if all_ok {
        consumed.mark(node_id);
    }
    all_ok
}

pub(crate) fn lower_leaf_children(
    tree: &Tree,
    node_id: NodeId,
    consumed: &mut ConsumedNodes,
    mut f: impl FnMut(&str) -> bool,
) -> bool {
    lower_children(tree, node_id, consumed, |cid, t, is_leaf, c| {
        if is_leaf && f(t) {
            c.mark(cid);
            true
        } else {
            false
        }
    })
}

fn lower_vlan_stanza(
    tree: &Tree,
    node_id: NodeId,
    rest: &str,
    dialect: VrpDialect,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let vlans: Vec<u16> = match dialect {
        VrpDialect::Comware5 => parse_vlan_tokens(rest),
        VrpDialect::HuaweiVrp => match rest.parse::<u16>() {
            Ok(vid) if (1..=4094).contains(&vid) => vec![vid],
            _ => return,
        },
    };
    if vlans.is_empty() {
        return;
    }
    for &vid in &vlans {
        model
            .switching_mut()
            .vlans
            .entry(vid)
            .or_insert_with(|| NeutralVlan::new(vid));
        model
            .defined_structures_mut()
            .insert(StructureId::new(StructureKind::Vlan, vid.to_string()));
    }
    lower_children(tree, node_id, consumed, |cid, t, _, c| {
        if let Some(name) = t
            .strip_prefix("name ")
            .or_else(|| t.strip_prefix("description "))
            .map(str::trim)
        {
            if vlans.len() == 1
                && let Some(v) = model.switching_mut().vlans.get_mut(&vlans[0])
            {
                v.name = Some(name.to_string());
            }
            c.mark(cid);
            true
        } else {
            false
        }
    });
}

fn lower_vrf_leaf(t: &str, vrf: &mut NeutralVrf) -> bool {
    if let Some(rd) = t.strip_prefix("route-distinguisher ").map(str::trim) {
        vrf.route_distinguisher = Some(rd.to_string());
        true
    } else if let Some(rest) = t.strip_prefix("vpn-target ") {
        parse_vpn_target(rest, vrf);
        true
    } else {
        false
    }
}

fn lower_vrf_stanza(
    tree: &Tree,
    node_id: NodeId,
    name: &str,
    dialect: VrpDialect,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    if name.is_empty() {
        return;
    }
    model
        .defined_structures_mut()
        .insert(StructureId::new(StructureKind::Vrf, name));
    let vrf = model
        .vrfs
        .entry(name.to_string())
        .or_insert_with(|| NeutralVrf {
            name: name.to_string(),
            ..NeutralVrf::default()
        });
    lower_children(tree, node_id, consumed, |cid, t, is_leaf, c| {
        if lower_vrf_leaf(t, vrf) {
            c.mark(cid);
            true
        } else if dialect == VrpDialect::HuaweiVrp && t == "ipv4-family" && !is_leaf {
            lower_children(tree, cid, c, |sid, st, _, c| {
                if lower_vrf_leaf(st, vrf) {
                    c.mark(sid);
                    true
                } else {
                    false
                }
            })
        } else {
            false
        }
    });
}

fn parse_vpn_target(rest: &str, vrf: &mut NeutralVrf) {
    let toks: Vec<&str> = rest.split_whitespace().collect();
    if toks.len() < 2 {
        return;
    }
    let dir = toks[toks.len() - 1];
    for &rt in &toks[..toks.len() - 1] {
        match dir {
            "import-extcommunity" => {
                vrf.import_route_targets.insert(rt.to_string());
            }
            "export-extcommunity" => {
                vrf.export_route_targets.insert(rt.to_string());
            }
            "both" => {
                vrf.import_route_targets.insert(rt.to_string());
                vrf.export_route_targets.insert(rt.to_string());
            }
            _ => {}
        }
    }
}

fn lower_stp_global(text: &str, dialect: VrpDialect, model: &mut NeutralConfig) -> bool {
    let is_disable = match dialect {
        VrpDialect::Comware5 => text == "undo stp global enable" || text == "undo stp enable",
        VrpDialect::HuaweiVrp => text == "stp disable",
    };
    if is_disable {
        let stp = model
            .switching_mut()
            .stp
            .get_or_insert_with(|| StpConfig::new(StpMode::Disabled));
        stp.mode = StpMode::Disabled;
        return true;
    }
    let is_enable = match dialect {
        VrpDialect::Comware5 => text == "stp global enable" || text == "stp enable",
        VrpDialect::HuaweiVrp => text == "stp enable",
    };
    if is_enable {
        model
            .switching_mut()
            .stp
            .get_or_insert_with(|| StpConfig::new(StpMode::Mstp));
        return true;
    }
    let toks: Vec<&str> = text.split_whitespace().collect();
    match toks.as_slice() {
        ["stp", "mode", mode_s] => {
            let mode = match (dialect, mode_s.to_ascii_lowercase().as_str()) {
                (_, "stp") | (VrpDialect::Comware5, "pvst") => StpMode::Pvst,
                (_, "rstp") => StpMode::RapidPvst,
                (_, "mstp") => StpMode::Mstp,
                _ => return false,
            };
            model
                .switching_mut()
                .stp
                .get_or_insert_with(|| StpConfig::new(mode))
                .mode = mode;
            true
        }
        ["stp", "priority", prio_s] => {
            let Ok(prio) = prio_s.parse::<u16>() else {
                return false;
            };
            model
                .switching_mut()
                .stp
                .get_or_insert_with(|| StpConfig::new(StpMode::Mstp))
                .bridge_priority = Some(prio);
            true
        }
        _ => false,
    }
}

fn lower_interface_stanza(
    tree: &Tree,
    node_id: NodeId,
    name: &str,
    dialect: VrpDialect,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    if name.is_empty() {
        return;
    }
    model
        .defined_structures_mut()
        .insert(StructureId::new(StructureKind::Interface, name));
    let iface = model
        .interfaces
        .entry(name.to_string())
        .or_insert_with(|| NeutralInterface::new(name));
    let mut refs: Vec<StructureRef> = Vec::new();
    lower_leaf_children(tree, node_id, consumed, |t| {
        lower_interface_leaf(t, name, dialect, iface, &mut refs)
    });
    model.structure_references_mut().extend(refs);
}

fn lower_interface_leaf(
    text: &str,
    iface_name: &str,
    dialect: VrpDialect,
    iface: &mut NeutralInterface,
    refs: &mut Vec<StructureRef>,
) -> bool {
    if let Some(desc) = text.strip_prefix("description ") {
        iface.set_description(desc.trim().to_string());
        return true;
    }
    if text == "shutdown" {
        iface.enabled = false;
        return true;
    }
    if text == "undo shutdown" {
        iface.enabled = true;
        return true;
    }
    if let Some(mtu_s) = text.strip_prefix("mtu ")
        && let Ok(mtu) = mtu_s.trim().parse::<u32>()
    {
        iface.mtu = Some(mtu);
        return true;
    }
    if let Some(vrf) = text.strip_prefix("ip binding vpn-instance ").map(str::trim)
        && !vrf.is_empty()
    {
        iface.l3_mut().vrf = Some(vrf.to_string());
        refs.push(StructureRef {
            target: StructureId::new(StructureKind::Vrf, vrf),
            context: format!("interface {iface_name} vrf"),
            line_text: Some(text.to_string()),
        });
        return true;
    }
    if let Some(pfx) = parse_ipv4_cmd(text) {
        if !iface.ipv4_addresses().contains(&pfx) {
            iface.l3_mut().ipv4_addresses.push(pfx);
        }
        return true;
    }
    if let Some(rest) = text.strip_prefix("ipv6 address ")
        && let Some(Ok(pfx6)) = rest.split_whitespace().next().map(str::parse::<Ipv6Prefix>)
    {
        if !iface.ipv6_addresses().contains(&pfx6) {
            iface.l3_mut().ipv6_addresses.push(pfx6);
        }
        return true;
    }
    lower_interface_l2_stp_acl(text, iface_name, dialect, iface, refs)
}

struct VrpSyntax {
    routed_cmd: &'static str,
    access_vlan_cmd: &'static str,
    trunk_vlan_cmd: &'static str,
    lag_cmd: &'static str,
    lag_bundle_prefix: &'static str,
    edged_cmd: &'static str,
    stp_disable_cmd: &'static str,
    stp_pvst_mode: &'static str,
    bgp_af_header: &'static str,
}

const COMWARE_SYNTAX: VrpSyntax = VrpSyntax {
    routed_cmd: "port link-mode route",
    access_vlan_cmd: "port access vlan",
    trunk_vlan_cmd: "port trunk permit vlan",
    lag_cmd: "port link-aggregation group",
    lag_bundle_prefix: "Bridge-Aggregation",
    edged_cmd: "stp edged-port",
    stp_disable_cmd: "undo stp global enable",
    stp_pvst_mode: "pvst",
    bgp_af_header: "address-family ipv4 unicast",
};

const HUAWEI_SYNTAX: VrpSyntax = VrpSyntax {
    routed_cmd: "undo portswitch",
    access_vlan_cmd: "port default vlan",
    trunk_vlan_cmd: "port trunk allow-pass vlan",
    lag_cmd: "eth-trunk",
    lag_bundle_prefix: "Eth-Trunk",
    edged_cmd: "stp edged-port enable",
    stp_disable_cmd: "stp disable",
    stp_pvst_mode: "stp",
    bgp_af_header: "ipv4-family unicast",
};

impl VrpDialect {
    const fn syntax(self) -> &'static VrpSyntax {
        match self {
            Self::Comware5 => &COMWARE_SYNTAX,
            Self::HuaweiVrp => &HUAWEI_SYNTAX,
        }
    }
}

fn lower_interface_l2_stp_acl(
    text: &str,
    iface_name: &str,
    dialect: VrpDialect,
    iface: &mut NeutralInterface,
    refs: &mut Vec<StructureRef>,
) -> bool {
    let syn = dialect.syntax();
    if text == syn.routed_cmd {
        iface.l2_mut().mode = Some(SwitchportMode::Routed);
        return true;
    }
    if dialect == VrpDialect::Comware5 && text == "port link-mode bridge" {
        if iface.switchport_mode().is_none() {
            iface.l2_mut().mode = Some(SwitchportMode::Access);
        }
        return true;
    }
    if let Some(mode) = text.strip_prefix("port link-type ").map(str::trim) {
        iface.l2_mut().mode = Some(match mode {
            "access" => SwitchportMode::Access,
            "trunk" | "hybrid" => SwitchportMode::Trunk,
            _ => return false,
        });
        return true;
    }
    if let Some(rest) = text
        .strip_prefix(syn.access_vlan_cmd)
        .and_then(|r| r.strip_prefix(' '))
        && let Ok(vid) = rest.trim().parse::<u16>()
    {
        let l2 = iface.l2_mut();
        l2.mode = Some(SwitchportMode::Access);
        l2.access_vlan = Some(vid);
        return true;
    }
    if let Some(vid_s) = text.strip_prefix("port trunk pvid vlan ")
        && let Ok(vid) = vid_s.trim().parse::<u16>()
    {
        let l2 = iface.l2_mut();
        l2.mode = Some(SwitchportMode::Trunk);
        l2.native_vlan = Some(vid);
        return true;
    }
    if let Some(rest) = text
        .strip_prefix(syn.trunk_vlan_cmd)
        .and_then(|r| r.strip_prefix(' '))
    {
        let l2 = iface.l2_mut();
        l2.mode = Some(SwitchportMode::Trunk);
        if rest.trim().eq_ignore_ascii_case("all") {
            l2.allowed_vlans.extend(1..=4094);
        } else {
            l2.allowed_vlans.extend(parse_vlan_tokens(rest));
        }
        return true;
    }
    if let Some(id_s) = text
        .strip_prefix(syn.lag_cmd)
        .and_then(|r| r.strip_prefix(' '))
        && let Ok(id) = id_s.trim().parse::<u32>()
    {
        iface.set_bundle_id(format!("{}{id}", syn.lag_bundle_prefix));
        return true;
    }
    if text == syn.edged_cmd || (dialect == VrpDialect::Comware5 && text == "stp edged-port enable")
    {
        iface
            .protocols_mut()
            .stp
            .get_or_insert_with(StpInterfaceConfig::default)
            .portfast = true;
        return true;
    }
    if text == "stp root-protection" {
        iface
            .protocols_mut()
            .stp
            .get_or_insert_with(StpInterfaceConfig::default)
            .root_guard = true;
        return true;
    }
    if let Some(cost_s) = text.strip_prefix("stp cost ")
        && let Ok(cost) = cost_s.trim().parse::<u32>()
    {
        iface
            .protocols_mut()
            .stp
            .get_or_insert_with(StpInterfaceConfig::default)
            .cost = Some(cost);
        return true;
    }
    lower_interface_acl_binding(text, iface_name, dialect, iface, refs)
}

fn lower_interface_acl_binding(
    text: &str,
    iface_name: &str,
    dialect: VrpDialect,
    iface: &mut NeutralInterface,
    refs: &mut Vec<StructureRef>,
) -> bool {
    let parsed = match dialect {
        VrpDialect::Comware5 => text.strip_prefix("packet-filter ").and_then(|rest| {
            let toks: Vec<&str> = rest.split_whitespace().collect();
            // Comware v5: `packet-filter <acl> inbound|outbound`
            // Comware v7: `packet-filter [ipv4] [name] <acl> inbound|outbound`
            match toks.as_slice() {
                [acl, dir] | ["ipv4" | "name", acl, dir] | ["ipv4", "name", acl, dir] => {
                    Some((*dir, *acl))
                }
                _ => None,
            }
        }),
        VrpDialect::HuaweiVrp => text.strip_prefix("traffic-filter ").and_then(|rest| {
            let toks: Vec<&str> = rest.split_whitespace().collect();
            match toks.as_slice() {
                [d, "acl", acl] | [d, "acl", "name", acl] => Some((*d, *acl)),
                _ => None,
            }
        }),
    };
    let Some((dir, acl_name)) = parsed else {
        return false;
    };
    let (slot, ctx_dir) = match dir {
        "inbound" => (&mut iface.security_mut().ingress_ipv4_acl, "ingress"),
        "outbound" => (&mut iface.security_mut().egress_ipv4_acl, "egress"),
        _ => return false,
    };
    *slot = Some(acl_name.to_string());
    refs.push(StructureRef {
        target: StructureId::new(StructureKind::Ipv4Acl, acl_name),
        context: format!("interface {iface_name} {ctx_dir}_ipv4_acl"),
        line_text: Some(text.to_string()),
    });
    true
}

fn lower_static_route(rest: &str, model: &mut NeutralConfig) -> bool {
    let Some(route) = parse_static_route(rest) else {
        return false;
    };
    model.routing.static_routes.push(route);
    true
}

fn parse_static_route(rest: &str) -> Option<StaticRoute> {
    let toks: Vec<&str> = rest.split_whitespace().collect();
    let mut idx = 0;
    let mut vrf = DEFAULT_VRF.to_string();
    if toks.get(idx) == Some(&"vpn-instance")
        && let Some(&v) = toks.get(idx + 1)
    {
        vrf = v.to_string();
        idx += 2;
    }
    let ip = toks.get(idx).and_then(|s| s.parse::<Ipv4Addr>().ok())?;
    let plen = toks.get(idx + 1).and_then(|s| parse_mask_or_plen(s))?;
    let prefix = Ipv4Prefix::new(ip, plen).ok()?;
    idx += 2;
    let &nh_tok = toks.get(idx)?;
    idx += 1;
    let next_hop = if nh_tok.eq_ignore_ascii_case("null0") {
        StaticRouteNextHop::Discard
    } else if let Ok(nh_ip) = nh_tok.parse::<IpAddr>() {
        StaticRouteNextHop::Ip { address: nh_ip }
    } else if let Some(&maybe_ip) = toks.get(idx)
        && let Ok(nh_ip) = maybe_ip.parse::<IpAddr>()
    {
        idx += 1;
        StaticRouteNextHop::InterfaceAndIp {
            interface: nh_tok.to_string(),
            address: nh_ip,
        }
    } else {
        StaticRouteNextHop::Interface {
            interface: nh_tok.to_string(),
        }
    };
    let mut ad = None;
    while idx + 1 < toks.len() {
        if toks[idx] == "preference" {
            ad = toks[idx + 1].parse::<u8>().ok();
            idx += 2;
        } else {
            idx += 1;
        }
    }
    Some(StaticRoute {
        vrf,
        prefix: IpPrefix::V4(prefix),
        next_hop,
        admin_distance: ad,
        tag: None,
        track_id: None,
        as_path: Vec::new(),
        color: None,
        color2: None,
        no_resolve: false,
    })
}

fn format_static_route(route: &StaticRoute) -> Option<String> {
    let IpPrefix::V4(v4) = route.prefix else {
        return None;
    };
    let mut line = String::from("ip route-static");
    if route.vrf != DEFAULT_VRF {
        let _ = write!(line, " vpn-instance {}", route.vrf);
    }
    let _ = write!(line, " {} {}", v4.addr(), v4.mask());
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
        StaticRouteNextHop::Discard => line.push_str(" NULL0"),
        StaticRouteNextHop::NextVrf { .. } => return None,
    }
    if let Some(ad) = route.admin_distance {
        let _ = write!(line, " preference {ad}");
    }
    Some(line)
}

#[allow(clippy::cognitive_complexity)]
fn lower_ospf_stanza(
    tree: &Tree,
    node_id: NodeId,
    header: &str,
    dialect: VrpDialect,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let toks: Vec<&str> = header.split_whitespace().collect();
    let mut pid = "1".to_string();
    let mut router_id = None;
    let mut vrf = DEFAULT_VRF.to_string();
    let mut i = 1;
    while i < toks.len() {
        match toks[i] {
            "router-id" if i + 1 < toks.len() => {
                router_id = toks[i + 1].parse::<Ipv4Addr>().ok();
                i += 2;
            }
            "vpn-instance" if i + 1 < toks.len() => {
                vrf = toks[i + 1].to_string();
                i += 2;
            }
            other if i == 1 && other.chars().all(|c| c.is_ascii_digit()) => {
                pid = other.to_string();
                i += 1;
            }
            _ => i += 1,
        }
    }
    let mut proc = OspfProcess::new(&pid);
    proc.vrf = vrf;
    proc.router_id = router_id;

    lower_children(tree, node_id, consumed, |cid, t, _, c| {
        if let Some(area_s) = t.strip_prefix("area ").map(str::trim)
            && let Some(area_id) = parse_ospf_area(area_s)
        {
            proc.areas.entry(area_id).or_insert(OspfArea {
                id: area_id,
                stub: false,
                nssa: false,
            });
            lower_children(tree, cid, c, |sub_id, st, _, c| {
                let ok = if let Some(net_rest) = st.strip_prefix("network ")
                    && let Some(pfx) = parse_ip_wildcard_prefix(net_rest)
                {
                    proc.networks.push(OspfNetwork {
                        prefix: pfx,
                        area: area_id,
                    });
                    true
                } else if dialect == VrpDialect::HuaweiVrp && (st == "stub" || st == "nssa") {
                    if let Some(a) = proc.areas.get_mut(&area_id) {
                        if st == "stub" {
                            a.stub = true;
                        } else {
                            a.nssa = true;
                        }
                    }
                    true
                } else {
                    false
                };
                if ok {
                    c.mark(sub_id);
                }
                ok
            })
        } else if let Some(iface) = t.strip_prefix("silent-interface ").map(str::trim) {
            if iface == "all" {
                proc.passive_interface_default = true;
            } else {
                proc.passive_interfaces.insert(iface.to_string());
            }
            c.mark(cid);
            true
        } else if dialect == VrpDialect::HuaweiVrp && t.starts_with("import-route direct") {
            proc.redistribute_connected = true;
            c.mark(cid);
            true
        } else if dialect == VrpDialect::HuaweiVrp && t.starts_with("import-route static") {
            proc.redistribute_static = true;
            c.mark(cid);
            true
        } else {
            false
        }
    });
    model.routing.ospf_processes.push(proc);
}

fn lower_bgp_stanza(
    tree: &Tree,
    node_id: NodeId,
    raw_as: &str,
    dialect: VrpDialect,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let Ok(asn) = raw_as.parse::<u32>() else {
        return;
    };
    let mut proc = BgpProcess::new(asn);
    lower_children(tree, node_id, consumed, |cid, t, is_leaf, c| {
        let is_af = match dialect {
            VrpDialect::Comware5 => {
                t == "address-family ipv4 unicast" || t == "ipv4-family unicast"
            }
            VrpDialect::HuaweiVrp => t == "ipv4-family unicast",
        };
        if is_af && !is_leaf {
            lower_children(tree, cid, c, |sid, st, _, c| {
                if lower_bgp_leaf(st, &mut proc) {
                    c.mark(sid);
                    true
                } else {
                    false
                }
            })
        } else if is_leaf && lower_bgp_leaf(t, &mut proc) {
            c.mark(cid);
            true
        } else {
            false
        }
    });
    model.routing.bgp_processes.push(proc);
}

fn lower_bgp_leaf(text: &str, proc: &mut BgpProcess) -> bool {
    let toks: Vec<&str> = text.split_whitespace().collect();
    match toks.as_slice() {
        ["router-id", rid_s] => rid_s.parse::<Ipv4Addr>().is_ok_and(|rid| {
            proc.router_id = Some(rid);
            true
        }),
        ["peer", ip_s, rest @ ..] => {
            let Ok(ip) = ip_s.parse::<IpAddr>() else {
                return false;
            };
            let nbr = proc
                .neighbors
                .entry(ip)
                .or_insert_with(|| BgpNeighbor::new(ip));
            match rest {
                ["as-number", ras_s] => ras_s.parse::<u32>().is_ok_and(|ras| {
                    nbr.remote_as = Some(ras);
                    true
                }),
                ["description", words @ ..] if !words.is_empty() => {
                    nbr.description = Some(words.join(" "));
                    true
                }
                ["connect-interface", iface, ..] => {
                    nbr.update_source = Some((*iface).to_string());
                    true
                }
                ["enable"] => {
                    nbr.activated = Some(true);
                    true
                }
                ["route-policy", rm, "import"] => {
                    nbr.import_policy = Some((*rm).to_string());
                    true
                }
                ["route-policy", rm, "export"] => {
                    nbr.export_policy = Some((*rm).to_string());
                    true
                }
                _ => false,
            }
        }
        ["network", ip_s, mask_s, ..] => {
            if let (Ok(ip), Some(plen)) = (ip_s.parse::<Ipv4Addr>(), parse_mask_or_plen(mask_s))
                && let Ok(pfx) = Ipv4Prefix::new(ip, plen)
            {
                let ip_pfx = IpPrefix::V4(pfx);
                if !proc.networks.contains(&ip_pfx) {
                    proc.networks.push(ip_pfx);
                }
                true
            } else {
                false
            }
        }
        ["import-route", proto, ..] => match *proto {
            "direct" => {
                proc.redistribute_connected = true;
                true
            }
            "static" => {
                proc.redistribute_static = true;
                true
            }
            "ospf" => {
                proc.redistribute_ospf = true;
                true
            }
            _ => false,
        },
        _ => false,
    }
}

fn lower_acl_stanza(
    tree: &Tree,
    node_id: NodeId,
    rest: &str,
    dialect: VrpDialect,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let toks: Vec<&str> = rest.split_whitespace().collect();
    let name = match dialect {
        VrpDialect::Comware5 => match toks.as_slice() {
            // Comware v5: `acl number 3000`
            // Comware v7: `acl advanced 3000`, `acl basic 2000`, `acl advanced name CORP`
            ["number", id, ..]
            | ["basic" | "advanced", id]
            | ["basic" | "advanced", "name", id, ..] => (*id).to_string(),
            _ => return,
        },
        VrpDialect::HuaweiVrp => match toks.as_slice() {
            ["number" | "name", id, ..] | [id] => (*id).to_string(),
            _ => return,
        },
    };
    model
        .defined_structures_mut()
        .insert(StructureId::new(StructureKind::Ipv4Acl, &name));
    let acl = model
        .security_mut()
        .ipv4_acls
        .entry(name.clone())
        .or_insert_with(|| IpAccessList {
            name,
            lines: Vec::new(),
        });
    lower_leaf_children(tree, node_id, consumed, |t| {
        parse_acl_rule(t).is_some_and(|line| {
            acl.lines.push(line);
            true
        })
    });
}

fn parse_acl_rule(text: &str) -> Option<AclLine> {
    let toks: Vec<&str> = text.split_whitespace().collect();
    if toks.first() != Some(&"rule") {
        return None;
    }
    let mut idx = 1;
    let sequence = toks.get(idx).and_then(|t| t.parse::<u32>().ok());
    if sequence.is_some() {
        idx += 1;
    }
    let action = match *toks.get(idx)? {
        "permit" => AclAction::Permit,
        "deny" => AclAction::Deny,
        _ => return None,
    };
    idx += 1;
    let mut protocol = IpProtocol::Any;
    if let Some(p) = toks.get(idx).and_then(|&t| match t {
        "ip" => Some(IpProtocol::Any),
        "tcp" => Some(IpProtocol::Tcp),
        "udp" => Some(IpProtocol::Udp),
        "icmp" => Some(IpProtocol::Icmp),
        _ => None,
    }) {
        protocol = p;
        idx += 1;
    }
    let mut src_prefix = None;
    let mut dst_prefix = None;
    let mut dst_ports = Vec::new();
    while idx < toks.len() {
        match toks[idx] {
            kw @ ("source" | "destination") => {
                if toks.get(idx + 1) == Some(&"any") {
                    idx += 2;
                } else if let (Some(ip_s), Some(wild_s)) = (toks.get(idx + 1), toks.get(idx + 2))
                    && let Some(pfx) = parse_ip_wildcard_pair(ip_s, wild_s)
                {
                    if kw == "source" {
                        src_prefix = Some(pfx);
                    } else {
                        dst_prefix = Some(pfx);
                    }
                    idx += 3;
                } else {
                    idx += 1;
                }
            }
            "destination-port"
                if toks.get(idx + 1) == Some(&"eq")
                    && let Some(p) = toks.get(idx + 2).and_then(|s| s.parse::<u16>().ok()) =>
            {
                dst_ports.push(PortRange::single(p));
                idx += 3;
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
        log: false,
        src_object_group: None,
        dst_object_group: None,
        service_object_group: None,
        dscps: Vec::new(),
        ttl: None,
        tracked: false,
        interface_match: None,
    })
}

// ---------------------------------------------------------------------------
// Emission
// ---------------------------------------------------------------------------

fn emit_vrfs(
    tree: &mut Tree,
    model: &NeutralConfig,
    dialect: VrpDialect,
) -> Result<(), RenderError> {
    for vrf in model.vrfs.values() {
        let node = add_line_f(tree, tree.root, &format!("ip vpn-instance {}", vrf.name))?;
        let parent = match dialect {
            VrpDialect::Comware5 => node,
            VrpDialect::HuaweiVrp => tree.add_child(node, "ipv4-family", false, false)?,
        };
        if let Some(rd) = &vrf.route_distinguisher {
            add_line_f(tree, parent, &format!("route-distinguisher {rd}"))?;
        }
        for (dir, rts) in [
            ("import-extcommunity", &vrf.import_route_targets),
            ("export-extcommunity", &vrf.export_route_targets),
        ] {
            for rt in rts {
                add_line_f(tree, parent, &format!("vpn-target {rt} {dir}"))?;
            }
        }
    }
    Ok(())
}

fn emit_vlans(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    for vlan in model
        .vlans()
        .into_iter()
        .flat_map(std::collections::BTreeMap::values)
    {
        let node = add_line_f(tree, tree.root, &format!("vlan {}", vlan.id))?;
        if let Some(name) = &vlan.name {
            add_line_f(tree, node, &format!("name {name}"))?;
        }
    }
    Ok(())
}

fn emit_stp_global(
    tree: &mut Tree,
    model: &NeutralConfig,
    dialect: VrpDialect,
) -> Result<(), RenderError> {
    let Some(stp) = model.stp() else {
        return Ok(());
    };
    let syn = dialect.syntax();
    if stp.mode == StpMode::Disabled {
        add_line_f(tree, tree.root, syn.stp_disable_cmd)?;
        return Ok(());
    }
    let mode_s = match stp.mode {
        StpMode::Pvst => syn.stp_pvst_mode,
        StpMode::RapidPvst => "rstp",
        StpMode::Mstp => "mstp",
        StpMode::Disabled => return Ok(()),
    };
    add_line_f(tree, tree.root, &format!("stp mode {mode_s}"))?;
    if let Some(prio) = stp.bridge_priority {
        add_line_f(tree, tree.root, &format!("stp priority {prio}"))?;
    }
    Ok(())
}

fn emit_acls(
    tree: &mut Tree,
    model: &NeutralConfig,
    dialect: VrpDialect,
) -> Result<(), RenderError> {
    for acl in model
        .ipv4_acls()
        .into_iter()
        .flat_map(std::collections::BTreeMap::values)
    {
        let header = if acl.name.chars().all(|c| c.is_ascii_digit()) {
            format!("acl number {}", acl.name)
        } else {
            match dialect {
                VrpDialect::Comware5 => format!("acl advanced name {}", acl.name),
                VrpDialect::HuaweiVrp => format!("acl name {}", acl.name),
            }
        };
        let node = add_line_f(tree, tree.root, &header)?;
        for (idx, line) in acl.lines.iter().enumerate() {
            let seq = line
                .sequence
                .unwrap_or_else(|| u32::try_from((idx + 1) * 5).unwrap_or(u32::MAX));
            let act = match line.action {
                AclAction::Permit => "permit",
                AclAction::Deny => "deny",
            };
            let proto = match line.protocol {
                IpProtocol::Tcp => "tcp",
                IpProtocol::Udp => "udp",
                IpProtocol::Icmp => "icmp",
                _ => "ip",
            };
            let mut text = format!("rule {seq} {act} {proto}");
            if let Some(src) = line.src_prefix {
                let wild = Ipv4Addr::from(!src.mask().to_bits());
                let _ = write!(text, " source {} {wild}", src.addr());
            }
            if let Some(dst) = line.dst_prefix {
                let wild = Ipv4Addr::from(!dst.mask().to_bits());
                let _ = write!(text, " destination {} {wild}", dst.addr());
            }
            if let Some(pr) = line.dst_ports.first() {
                let _ = write!(text, " destination-port eq {}", pr.start());
            }
            add_line_f(tree, node, &text)?;
        }
    }
    Ok(())
}

#[allow(clippy::cognitive_complexity)]
fn emit_interfaces(
    tree: &mut Tree,
    model: &NeutralConfig,
    dialect: VrpDialect,
) -> Result<(), RenderError> {
    for iface in model.interfaces.values() {
        let node = add_line_f(tree, tree.root, &format!("interface {}", iface.name))?;
        if let Some(desc) = &iface.description {
            add_line_f(tree, node, &format!("description {desc}"))?;
        }
        if let Some(vrf) = iface.vrf() {
            add_line_f(tree, node, &format!("ip binding vpn-instance {vrf}"))?;
        }
        if let Some(mtu) = iface.mtu {
            add_line_f(tree, node, &format!("mtu {mtu}"))?;
        }
        emit_interface_l2(tree, node, iface, dialect)?;
        for addr in iface.ipv4_addresses() {
            add_line_f(
                tree,
                node,
                &format!("ip address {} {}", addr.addr(), addr.mask()),
            )?;
        }
        for addr in iface.ipv6_addresses() {
            add_line_f(tree, node, &format!("ipv6 address {addr}"))?;
        }
        if let Some(stp) = iface.stp() {
            if stp.portfast {
                add_line_f(tree, node, dialect.syntax().edged_cmd)?;
            }
            if stp.root_guard {
                add_line_f(tree, node, "stp root-protection")?;
            }
            if let Some(cost) = stp.cost {
                add_line_f(tree, node, &format!("stp cost {cost}"))?;
            }
        }
        for (dir, acl) in [
            ("inbound", iface.ingress_ipv4_acl()),
            ("outbound", iface.egress_ipv4_acl()),
        ] {
            if let Some(acl) = acl {
                let line = match dialect {
                    VrpDialect::Comware5 => format!("packet-filter {acl} {dir}"),
                    VrpDialect::HuaweiVrp => format!("traffic-filter {dir} acl {acl}"),
                };
                add_line_f(tree, node, &line)?;
            }
        }
        if !iface.enabled {
            add_line_f(tree, node, "shutdown")?;
        }
    }
    Ok(())
}

fn emit_interface_l2(
    tree: &mut Tree,
    node: NodeId,
    iface: &NeutralInterface,
    dialect: VrpDialect,
) -> Result<(), RenderError> {
    let syn = dialect.syntax();
    match iface.switchport_mode() {
        Some(SwitchportMode::Routed) => {
            add_line_f(tree, node, syn.routed_cmd)?;
        }
        Some(SwitchportMode::Access) => {
            add_line_f(tree, node, "port link-type access")?;
            if let Some(vid) = iface.access_vlan() {
                add_line_f(tree, node, &format!("{} {vid}", syn.access_vlan_cmd))?;
            }
        }
        Some(SwitchportMode::Trunk) => {
            add_line_f(tree, node, "port link-type trunk")?;
            if let Some(vid) = iface.native_vlan() {
                add_line_f(tree, node, &format!("port trunk pvid vlan {vid}"))?;
            }
            if let Some(allowed) = iface.allowed_vlans() {
                let line = if allowed.len() == 4094 {
                    format!("{} all", syn.trunk_vlan_cmd)
                } else {
                    format!(
                        "{} {}",
                        syn.trunk_vlan_cmd,
                        format_vlans(&allowed.to_btree_set())
                    )
                };
                add_line_f(tree, node, &line)?;
            }
        }
        None => {}
    }
    if let Some(bundle) = &iface.bundle_id
        && let Some(id) = bundle.strip_prefix(syn.lag_bundle_prefix)
    {
        add_line_f(tree, node, &format!("{} {id}", syn.lag_cmd))?;
    }
    Ok(())
}

fn emit_static_routes(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    for route in &model.routing.static_routes {
        if let Some(line) = format_static_route(route) {
            add_line_f(tree, tree.root, &line)?;
        }
    }
    Ok(())
}

fn emit_ospf(
    tree: &mut Tree,
    model: &NeutralConfig,
    dialect: VrpDialect,
) -> Result<(), RenderError> {
    for proc in &model.routing.ospf_processes {
        let mut header = format!("ospf {}", proc.process_id);
        if let Some(rid) = proc.router_id {
            let _ = write!(header, " router-id {rid}");
        }
        if proc.vrf != DEFAULT_VRF {
            let _ = write!(header, " vpn-instance {}", proc.vrf);
        }
        let node = add_line_f(tree, tree.root, &header)?;
        if proc.passive_interface_default {
            tree.add_child(node, "silent-interface all", false, false)?;
        }
        for iface in &proc.passive_interfaces {
            add_line_f(tree, node, &format!("silent-interface {iface}"))?;
        }
        if dialect == VrpDialect::HuaweiVrp {
            if proc.redistribute_connected {
                tree.add_child(node, "import-route direct", false, false)?;
            }
            if proc.redistribute_static {
                tree.add_child(node, "import-route static", false, false)?;
            }
        }
        for area in proc.areas.values() {
            let anode = add_line_f(tree, node, &format!("area {}", area.id))?;
            if dialect == VrpDialect::HuaweiVrp {
                if area.stub {
                    add_line_f(tree, anode, "stub")?;
                } else if area.nssa {
                    add_line_f(tree, anode, "nssa")?;
                }
            }
            for net in proc.networks.iter().filter(|n| n.area == area.id) {
                let wild = Ipv4Addr::from(!net.prefix.mask().to_bits());
                add_line_f(
                    tree,
                    anode,
                    &format!("network {} {wild}", net.prefix.addr()),
                )?;
            }
        }
    }
    Ok(())
}

#[allow(clippy::cognitive_complexity)]
fn emit_bgp(
    tree: &mut Tree,
    model: &NeutralConfig,
    dialect: VrpDialect,
) -> Result<(), RenderError> {
    for proc in &model.routing.bgp_processes {
        let node = add_line_f(tree, tree.root, &format!("bgp {}", proc.local_as))?;
        if let Some(rid) = proc.router_id {
            add_line_f(tree, node, &format!("router-id {rid}"))?;
        }
        for nbr in proc.neighbors.values() {
            if let Some(ras) = nbr.remote_as {
                add_line_f(tree, node, &format!("peer {} as-number {ras}", nbr.peer_ip))?;
            }
            if let Some(desc) = &nbr.description {
                add_line_f(
                    tree,
                    node,
                    &format!("peer {} description {desc}", nbr.peer_ip),
                )?;
            }
            if let Some(src) = &nbr.update_source {
                add_line_f(
                    tree,
                    node,
                    &format!("peer {} connect-interface {src}", nbr.peer_ip),
                )?;
            }
        }
        let af = add_line_f(tree, node, dialect.syntax().bgp_af_header)?;
        for net in &proc.networks {
            if let IpPrefix::V4(v4) = net {
                add_line_f(tree, af, &format!("network {} {}", v4.addr(), v4.mask()))?;
            }
        }
        for (flag, cmd) in [
            (proc.redistribute_connected, "import-route direct"),
            (proc.redistribute_static, "import-route static"),
            (proc.redistribute_ospf, "import-route ospf"),
        ] {
            if flag {
                add_line_f(tree, af, cmd)?;
            }
        }
        for nbr in proc.neighbors.values() {
            if nbr.activated == Some(true) {
                add_line_f(tree, af, &format!("peer {} enable", nbr.peer_ip))?;
            }
            for (dir, pol) in [
                ("import", &nbr.import_policy),
                ("export", &nbr.export_policy),
            ] {
                if let Some(rm) = pol {
                    add_line_f(
                        tree,
                        af,
                        &format!("peer {} route-policy {rm} {dir}", nbr.peer_ip),
                    )?;
                }
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Parsing helpers
// ---------------------------------------------------------------------------

fn parse_ipv4_cmd(text: &str) -> Option<Ipv4Prefix> {
    let rest = text.strip_prefix("ip address ")?;
    let toks: Vec<&str> = rest.split_whitespace().collect();
    match toks.as_slice() {
        [cidr] => cidr.parse::<Ipv4Prefix>().ok(),
        [ip_s, mask_s, ..] => {
            let ip = ip_s.parse::<Ipv4Addr>().ok()?;
            let plen = parse_mask_or_plen(mask_s)?;
            Ipv4Prefix::new(ip, plen).ok()
        }
        _ => None,
    }
}

pub(crate) fn mask_bits_to_plen(bits: u32) -> Option<u8> {
    let ones = bits.leading_ones();
    (ones + bits.trailing_zeros() == 32)
        .then(|| u8::try_from(ones).ok())
        .flatten()
}

pub(crate) fn parse_mask_or_plen(tok: &str) -> Option<u8> {
    if let Ok(plen) = tok.parse::<u8>()
        && plen <= 32
    {
        return Some(plen);
    }
    mask_bits_to_plen(tok.parse::<Ipv4Addr>().ok()?.to_bits())
}

fn parse_ip_wildcard_prefix(rest: &str) -> Option<Ipv4Prefix> {
    let mut it = rest.split_whitespace();
    parse_ip_wildcard_pair(it.next()?, it.next()?)
}

fn parse_ip_wildcard_pair(ip_s: &str, wild_s: &str) -> Option<Ipv4Prefix> {
    let ip = ip_s.parse::<Ipv4Addr>().ok()?;
    let plen = mask_bits_to_plen(!wild_s.parse::<Ipv4Addr>().ok()?.to_bits())?;
    Ipv4Prefix::new(ip, plen).ok()
}

fn parse_vlan_tokens(spec: &str) -> Vec<u16> {
    let toks: Vec<&str> = spec.split_whitespace().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < toks.len() {
        if let Ok(start) = toks[i].parse::<u16>() {
            if toks.get(i + 1) == Some(&"to")
                && let Some(Ok(end)) = toks.get(i + 2).map(|s| s.parse::<u16>())
                && start <= end
                && end <= 4094
            {
                for v in start..=end {
                    out.push(v);
                }
                i += 3;
                continue;
            }
            if (1..=4094).contains(&start) {
                out.push(start);
            }
        }
        i += 1;
    }
    out
}

fn format_vlans(vlans: &BTreeSet<u16>) -> String {
    vlans
        .iter()
        .map(u16::to_string)
        .collect::<Vec<_>>()
        .join(" ")
}
