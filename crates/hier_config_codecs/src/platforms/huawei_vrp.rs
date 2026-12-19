//! Bidirectional vendor-neutral codec for Huawei VRP (`Platform::HuaweiVrp`).
//!
//! Covers `sysname`, VLANs (`vlan <id>`, `vlan batch`), VRFs (`ip vpn-instance`),
//! interfaces (L2 access/trunk/hybrid, `eth-trunk` LAGs, IPv4/IPv6 addressing,
//! MTU, VRF binding, interface STP, `traffic-filter` ACL bindings), global STP,
//! static routes (`ip route-static`), OSPF (`ospf`), BGP (`bgp`), and IPv4 ACLs
//! (`acl [number] <id>` / `acl name <name>`).

use hier_config_core::{NodeId, Platform, Tree};
use hier_config_ir::codec::{LowerError, PlatformCodec, RenderError};
use hier_config_ir::firewall::{SecurityZone, ZonePolicyRule};
use hier_config_ir::policy_fwd::{NatDirection, NatKind, NatPool, NatRule};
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
use std::sync::Arc;

/// Bidirectional [`PlatformCodec`] for Huawei VRP (`Platform::HuaweiVrp`).
#[derive(Debug, Clone, Copy, Default)]
pub struct HuaweiVrpCodec;

/// Shared static [`HuaweiVrpCodec`] instance registered for [`Platform::HuaweiVrp`].
pub static HUAWEI_VRP_CODEC: HuaweiVrpCodec = HuaweiVrpCodec;

impl PlatformCodec for HuaweiVrpCodec {
    fn platform(&self) -> Platform {
        Platform::HuaweiVrp
    }

    crate::impl_management_and_vendor_ext_hooks!();

    fn canonicalize_tree(&self, tree: &Tree) -> Result<Tree, LowerError> {
        canonicalize_vrp(tree)
    }

    fn lower(
        &self,
        canonical_tree: &Tree,
        _vendor_ext: &mut Option<Box<hier_config_ir::VendorExtension>>,
        consumed: &mut ConsumedNodes,
    ) -> Result<NeutralConfig, LowerError> {
        let mut model = NeutralConfig::new();
        for child_id in canonical_tree.arena[canonical_tree.root].children.iter() {
            lower_vrp_root_node(canonical_tree, child_id, &mut model, consumed);
        }
        Ok(model)
    }

    fn emit(
        &self,
        model: &NeutralConfig,
        vendor_ext: Option<&hier_config_ir::VendorExtension>,
    ) -> Result<Tree, RenderError> {
        let mut tree = Tree::for_platform(Platform::HuaweiVrp);
        if let Some(hostname) = &model.system.hostname {
            tree.add_child(tree.root, &format!("sysname {hostname}"), false, false)?;
        }
        emit_vrp_vrfs(&mut tree, model)?;
        emit_vrp_vlans(&mut tree, model)?;
        emit_vrp_stp_global(&mut tree, model)?;
        emit_vrp_acls(&mut tree, model)?;
        emit_vrp_interfaces(&mut tree, model)?;
        emit_vrp_firewall_zones(&mut tree, model)?;
        emit_vrp_security_policy(&mut tree, model)?;
        emit_vrp_nat_pools(&mut tree, model)?;
        emit_vrp_nat_policy(&mut tree, model)?;
        emit_vrp_nat_servers(&mut tree, model)?;
        emit_vrp_static_routes(&mut tree, model)?;
        emit_vrp_ospf(&mut tree, model)?;
        emit_vrp_bgp(&mut tree, model)?;
        crate::emit_platform_management_and_ext(self.platform(), model, vendor_ext, &mut tree)?;
        Ok(tree)
    }
}

// ---------------------------------------------------------------------------
// Canonicalization
// ---------------------------------------------------------------------------

fn canonicalize_vrp(tree: &Tree) -> Result<Tree, LowerError> {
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
            canonicalize_vrp_interface(tree, child_id, &mut out, new_parent)?;
            continue;
        }
        if let Some(rest) = text.strip_prefix("ip route-static ")
            && let Some(route) = parse_vrp_static_route(rest)
            && let Some(line) = format_vrp_static_route(&route)
        {
            out.add_child(out.root, &line, false, false)?;
            continue;
        }
        let new_parent = out.add_child(out.root, text, false, false)?;
        copy_children_verbatim(tree, child_id, &mut out, new_parent)?;
    }
    Ok(out)
}

fn canonicalize_vrp_interface(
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
        if text == "undo shutdown" {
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

fn lower_vrp_root_node(
    tree: &Tree,
    child_id: NodeId,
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
    } else if let Some(rest) = text.strip_prefix("vlan batch ")
        && node.is_leaf()
    {
        for vid in parse_vrp_vlan_tokens(rest) {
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
        lower_vrp_vlan_stanza(tree, child_id, rest.trim(), model, consumed);
    } else if let Some(rest) = text.strip_prefix("ip vpn-instance ") {
        lower_vrp_vrf_stanza(tree, child_id, rest.trim(), model, consumed);
    } else if let Some(rest) = text.strip_prefix("interface ") {
        lower_vrp_interface_stanza(tree, child_id, rest.trim(), model, consumed);
    } else if let Some(rest) = text.strip_prefix("ip route-static ")
        && node.is_leaf()
        && lower_vrp_static_route(rest, model)
    {
        consumed.mark(child_id);
    } else if text == "ospf" || text.starts_with("ospf ") {
        lower_vrp_ospf_stanza(tree, child_id, text, model, consumed);
    } else if let Some(rest) = text.strip_prefix("bgp ") {
        lower_vrp_bgp_stanza(tree, child_id, rest.trim(), model, consumed);
    } else if let Some(rest) = text.strip_prefix("acl ") {
        lower_vrp_acl_stanza(tree, child_id, rest.trim(), model, consumed);
    } else if lower_vrp_firewall_root_node(tree, child_id, text, node.is_leaf(), model, consumed) {
        // Handled by firewall / NAT lowering helper.
    } else if node.is_leaf() && lower_vrp_stp_global(text, model) {
        consumed.mark(child_id);
    }
}

fn lower_vrp_firewall_root_node(
    tree: &Tree,
    child_id: NodeId,
    text: &str,
    is_leaf: bool,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) -> bool {
    if let Some(rest) = text.strip_prefix("firewall zone ") {
        lower_vrp_firewall_zone_stanza(tree, child_id, rest.trim(), model, consumed);
        return true;
    }
    if text == "security-policy" {
        lower_vrp_security_policy_stanza(tree, child_id, model, consumed);
        return true;
    }
    if text == "nat-policy" {
        lower_vrp_nat_policy_stanza(tree, child_id, model, consumed);
        return true;
    }
    if let Some(rest) = text.strip_prefix("nat address-group ") {
        lower_vrp_nat_pool_stanza(tree, child_id, rest.trim(), model, consumed);
        return true;
    }
    if let Some(rest) = text.strip_prefix("nat server ")
        && is_leaf
        && lower_vrp_nat_server(rest, model)
    {
        consumed.mark(child_id);
        return true;
    }
    false
}

fn lower_vrp_vlan_stanza(
    tree: &Tree,
    node_id: NodeId,
    rest: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let Ok(vid) = rest.parse::<u16>() else {
        return;
    };
    if vid == 0 || vid > 4094 {
        return;
    }
    model
        .defined_structures_mut()
        .insert(StructureId::new(StructureKind::Vlan, vid.to_string()));
    let vlan = model
        .switching_mut()
        .vlans
        .entry(vid)
        .or_insert_with(|| NeutralVlan::new(vid));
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
        let t = child.text.trim();
        if let Some(name) = t
            .strip_prefix("name ")
            .or_else(|| t.strip_prefix("description "))
            .map(str::trim)
        {
            vlan.name = Some(name.to_string());
            consumed.mark(cid);
        } else {
            all_consumed = false;
        }
    }
    if all_consumed {
        consumed.mark(node_id);
    }
}

fn lower_vrp_vrf_stanza(
    tree: &Tree,
    node_id: NodeId,
    name: &str,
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
        let t = child.text.trim();
        if let Some(rd) = t.strip_prefix("route-distinguisher ").map(str::trim) {
            vrf.route_distinguisher = Some(rd.to_string());
            consumed.mark(cid);
        } else if let Some(rest) = t.strip_prefix("vpn-target ") {
            parse_vrp_vpn_target(rest, vrf);
            consumed.mark(cid);
        } else if t == "ipv4-family" && !child.is_leaf() {
            let mut sub_all = true;
            for sub_id in tree.arena[cid].children.iter() {
                if let Some(sub) = tree.get(sub_id) {
                    let st = sub.text.trim();
                    if let Some(rd) = st.strip_prefix("route-distinguisher ").map(str::trim) {
                        vrf.route_distinguisher = Some(rd.to_string());
                        consumed.mark(sub_id);
                    } else if let Some(rest) = st.strip_prefix("vpn-target ") {
                        parse_vrp_vpn_target(rest, vrf);
                        consumed.mark(sub_id);
                    } else {
                        sub_all = false;
                    }
                }
            }
            if sub_all {
                consumed.mark(cid);
            } else {
                all_consumed = false;
            }
        } else {
            all_consumed = false;
        }
    }
    if all_consumed {
        consumed.mark(node_id);
    }
}

fn parse_vrp_vpn_target(rest: &str, vrf: &mut NeutralVrf) {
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

fn lower_vrp_stp_global(text: &str, model: &mut NeutralConfig) -> bool {
    if text == "stp disable" {
        let stp = model
            .switching_mut()
            .stp
            .get_or_insert_with(|| StpConfig::new(StpMode::Disabled));
        stp.mode = StpMode::Disabled;
        return true;
    }
    if text == "stp enable" {
        model
            .switching_mut()
            .stp
            .get_or_insert_with(|| StpConfig::new(StpMode::Mstp));
        return true;
    }
    let toks: Vec<&str> = text.split_whitespace().collect();
    match toks.as_slice() {
        ["stp", "mode", mode_s] => {
            let mode = match mode_s.to_ascii_lowercase().as_str() {
                "stp" => StpMode::Pvst,
                "rstp" => StpMode::RapidPvst,
                "mstp" => StpMode::Mstp,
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

fn lower_vrp_interface_stanza(
    tree: &Tree,
    node_id: NodeId,
    name: &str,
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
        let t = child.text.trim();
        if lower_vrp_interface_leaf(t, name, iface, &mut refs) {
            consumed.mark(cid);
        } else {
            all_consumed = false;
        }
    }
    if all_consumed {
        consumed.mark(node_id);
    }
    model.structure_references_mut().extend(refs);
}

fn lower_vrp_interface_leaf(
    text: &str,
    iface_name: &str,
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
    lower_vrp_interface_l2_stp_acl(text, iface_name, iface, refs)
}

fn lower_vrp_interface_l2_stp_acl(
    text: &str,
    iface_name: &str,
    iface: &mut NeutralInterface,
    refs: &mut Vec<StructureRef>,
) -> bool {
    if text == "undo portswitch" {
        iface.l2_mut().mode = Some(SwitchportMode::Routed);
        return true;
    }
    if let Some(mode) = text.strip_prefix("port link-type ").map(str::trim) {
        match mode {
            "access" => iface.l2_mut().mode = Some(SwitchportMode::Access),
            "trunk" | "hybrid" => iface.l2_mut().mode = Some(SwitchportMode::Trunk),
            _ => return false,
        }
        return true;
    }
    if let Some(vid_s) = text.strip_prefix("port default vlan ")
        && let Ok(vid) = vid_s.trim().parse::<u16>()
    {
        iface.l2_mut().mode = Some(SwitchportMode::Access);
        iface.l2_mut().access_vlan = Some(vid);
        return true;
    }
    if let Some(vid_s) = text.strip_prefix("port trunk pvid vlan ")
        && let Ok(vid) = vid_s.trim().parse::<u16>()
    {
        iface.l2_mut().mode = Some(SwitchportMode::Trunk);
        iface.l2_mut().native_vlan = Some(vid);
        return true;
    }
    if let Some(rest) = text.strip_prefix("port trunk allow-pass vlan ") {
        iface.l2_mut().mode = Some(SwitchportMode::Trunk);
        if rest.trim().eq_ignore_ascii_case("all") {
            iface.l2_mut().allowed_vlans.extend(1..=4094);
        } else {
            for vid in parse_vrp_vlan_tokens(rest) {
                iface.l2_mut().allowed_vlans.insert(vid);
            }
        }
        return true;
    }
    if let Some(id_s) = text.strip_prefix("eth-trunk ")
        && let Ok(id) = id_s.trim().parse::<u32>()
    {
        iface.set_bundle_id(format!("Eth-Trunk{id}"));
        return true;
    }
    if text == "stp edged-port enable" {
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
    if let Some(rest) = text.strip_prefix("traffic-filter ") {
        let toks: Vec<&str> = rest.split_whitespace().collect();
        let (dir, acl_name) = match toks.as_slice() {
            [d, "acl", acl] | [d, "acl", "name", acl] => (*d, *acl),
            _ => return false,
        };
        match dir {
            "inbound" => {
                iface.security_mut().ingress_ipv4_acl = Some(acl_name.to_string());
                refs.push(StructureRef {
                    target: StructureId::new(StructureKind::Ipv4Acl, acl_name),
                    context: format!("interface {iface_name} ingress_ipv4_acl"),
                    line_text: Some(text.to_string()),
                });
                return true;
            }
            "outbound" => {
                iface.security_mut().egress_ipv4_acl = Some(acl_name.to_string());
                refs.push(StructureRef {
                    target: StructureId::new(StructureKind::Ipv4Acl, acl_name),
                    context: format!("interface {iface_name} egress_ipv4_acl"),
                    line_text: Some(text.to_string()),
                });
                return true;
            }
            _ => {}
        }
    }
    false
}

fn lower_vrp_static_route(rest: &str, model: &mut NeutralConfig) -> bool {
    let Some(route) = parse_vrp_static_route(rest) else {
        return false;
    };
    model.routing.static_routes.push(route);
    true
}

fn parse_vrp_static_route(rest: &str) -> Option<StaticRoute> {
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

fn format_vrp_static_route(route: &StaticRoute) -> Option<String> {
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
fn lower_vrp_ospf_stanza(
    tree: &Tree,
    node_id: NodeId,
    header: &str,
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

    let mut all_consumed = true;
    for cid in tree.arena[node_id].children.iter() {
        let Some(child) = tree.get(cid) else {
            continue;
        };
        let t = child.text.trim();
        if let Some(area_s) = t.strip_prefix("area ").map(str::trim)
            && let Some(area_id) = parse_ospf_area(area_s)
        {
            proc.areas.entry(area_id).or_insert(OspfArea {
                id: area_id,
                stub: false,
                nssa: false,
            });
            let mut sub_all = true;
            for sub_id in tree.arena[cid].children.iter() {
                if let Some(sub) = tree.get(sub_id) {
                    let st = sub.text.trim();
                    if let Some(net_rest) = st.strip_prefix("network ")
                        && let Some(pfx) = parse_ip_wildcard_prefix(net_rest)
                    {
                        proc.networks.push(OspfNetwork {
                            prefix: pfx,
                            area: area_id,
                        });
                        consumed.mark(sub_id);
                    } else if st == "stub" {
                        if let Some(a) = proc.areas.get_mut(&area_id) {
                            a.stub = true;
                        }
                        consumed.mark(sub_id);
                    } else if st == "nssa" {
                        if let Some(a) = proc.areas.get_mut(&area_id) {
                            a.nssa = true;
                        }
                        consumed.mark(sub_id);
                    } else {
                        sub_all = false;
                    }
                }
            }
            if sub_all {
                consumed.mark(cid);
            } else {
                all_consumed = false;
            }
        } else if let Some(iface) = t.strip_prefix("silent-interface ").map(str::trim) {
            if iface == "all" {
                proc.passive_interface_default = true;
            } else {
                proc.passive_interfaces.insert(iface.to_string());
            }
            consumed.mark(cid);
        } else if t.starts_with("import-route direct") {
            proc.redistribute_connected = true;
            consumed.mark(cid);
        } else if t.starts_with("import-route static") {
            proc.redistribute_static = true;
            consumed.mark(cid);
        } else {
            all_consumed = false;
        }
    }
    if all_consumed {
        consumed.mark(node_id);
    }
    model.routing.ospf_processes.push(proc);
}

fn lower_vrp_bgp_stanza(
    tree: &Tree,
    node_id: NodeId,
    raw_as: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let Ok(asn) = raw_as.parse::<u32>() else {
        return;
    };
    let mut proc = BgpProcess::new(asn);
    let mut all_consumed = true;

    for cid in tree.arena[node_id].children.iter() {
        let Some(child) = tree.get(cid) else {
            continue;
        };
        let t = child.text.trim();
        if t == "ipv4-family unicast" && !child.is_leaf() {
            let mut sub_all = true;
            for sub_id in tree.arena[cid].children.iter() {
                if let Some(sub) = tree.get(sub_id)
                    && lower_vrp_bgp_leaf(sub.text.trim(), &mut proc)
                {
                    consumed.mark(sub_id);
                } else {
                    sub_all = false;
                }
            }
            if sub_all {
                consumed.mark(cid);
            } else {
                all_consumed = false;
            }
        } else if child.is_leaf() && lower_vrp_bgp_leaf(t, &mut proc) {
            consumed.mark(cid);
        } else {
            all_consumed = false;
        }
    }
    if all_consumed {
        consumed.mark(node_id);
    }
    model.routing.bgp_processes.push(proc);
}

fn lower_vrp_bgp_leaf(text: &str, proc: &mut BgpProcess) -> bool {
    let toks: Vec<&str> = text.split_whitespace().collect();
    match toks.as_slice() {
        ["router-id", rid_s] => {
            if let Ok(rid) = rid_s.parse::<Ipv4Addr>() {
                proc.router_id = Some(rid);
                return true;
            }
            false
        }
        ["peer", ip_s, "as-number", ras_s] => {
            if let (Ok(ip), Ok(ras)) = (ip_s.parse::<IpAddr>(), ras_s.parse::<u32>()) {
                proc.neighbors
                    .entry(ip)
                    .or_insert_with(|| BgpNeighbor::new(ip))
                    .remote_as = Some(ras);
                return true;
            }
            false
        }
        ["peer", ip_s, "description", rest @ ..] if !rest.is_empty() => {
            if let Ok(ip) = ip_s.parse::<IpAddr>() {
                proc.neighbors
                    .entry(ip)
                    .or_insert_with(|| BgpNeighbor::new(ip))
                    .description = Some(rest.join(" "));
                return true;
            }
            false
        }
        ["peer", ip_s, "connect-interface", iface, ..] => {
            if let Ok(ip) = ip_s.parse::<IpAddr>() {
                proc.neighbors
                    .entry(ip)
                    .or_insert_with(|| BgpNeighbor::new(ip))
                    .update_source = Some((*iface).to_string());
                return true;
            }
            false
        }
        ["peer", ip_s, "enable"] => {
            if let Ok(ip) = ip_s.parse::<IpAddr>() {
                proc.neighbors
                    .entry(ip)
                    .or_insert_with(|| BgpNeighbor::new(ip))
                    .activated = Some(true);
                return true;
            }
            false
        }
        ["peer", ip_s, "route-policy", rm, dir] => {
            if let Ok(ip) = ip_s.parse::<IpAddr>() {
                let nbr = proc
                    .neighbors
                    .entry(ip)
                    .or_insert_with(|| BgpNeighbor::new(ip));
                match *dir {
                    "import" => nbr.import_policy = Some((*rm).to_string()),
                    "export" => nbr.export_policy = Some((*rm).to_string()),
                    _ => return false,
                }
                return true;
            }
            false
        }
        ["network", ip_s, mask_s, ..] => {
            if let (Ok(ip), Some(plen)) = (ip_s.parse::<Ipv4Addr>(), parse_mask_or_plen(mask_s))
                && let Ok(pfx) = Ipv4Prefix::new(ip, plen)
            {
                let ip_pfx = IpPrefix::V4(pfx);
                if !proc.networks.contains(&ip_pfx) {
                    proc.networks.push(ip_pfx);
                }
                return true;
            }
            false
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

fn lower_vrp_acl_stanza(
    tree: &Tree,
    node_id: NodeId,
    rest: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let toks: Vec<&str> = rest.split_whitespace().collect();
    let name = match toks.as_slice() {
        ["number" | "name", id, ..] | [id] => (*id).to_string(),
        _ => return,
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
    let mut all_consumed = true;
    for cid in tree.arena[node_id].children.iter() {
        let Some(child) = tree.get(cid) else {
            continue;
        };
        if child.is_leaf()
            && let Some(line) = parse_vrp_acl_rule(child.text.trim())
        {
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

fn parse_vrp_acl_rule(text: &str) -> Option<AclLine> {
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
    if let Some(&proto_tok) = toks.get(idx) {
        match proto_tok {
            "ip" => {
                protocol = IpProtocol::Any;
                idx += 1;
            }
            "tcp" => {
                protocol = IpProtocol::Tcp;
                idx += 1;
            }
            "udp" => {
                protocol = IpProtocol::Udp;
                idx += 1;
            }
            "icmp" => {
                protocol = IpProtocol::Icmp;
                idx += 1;
            }
            _ => {}
        }
    }
    let mut src_prefix = None;
    let mut dst_prefix = None;
    let mut dst_ports = Vec::new();
    while idx < toks.len() {
        match toks[idx] {
            "source" => {
                if toks.get(idx + 1) == Some(&"any") {
                    idx += 2;
                } else if let (Some(ip_s), Some(wild_s)) = (toks.get(idx + 1), toks.get(idx + 2))
                    && let Some(pfx) = parse_ip_wildcard_pair(ip_s, wild_s)
                {
                    src_prefix = Some(pfx);
                    idx += 3;
                } else {
                    idx += 1;
                }
            }
            "destination" => {
                if toks.get(idx + 1) == Some(&"any") {
                    idx += 2;
                } else if let (Some(ip_s), Some(wild_s)) = (toks.get(idx + 1), toks.get(idx + 2))
                    && let Some(pfx) = parse_ip_wildcard_pair(ip_s, wild_s)
                {
                    dst_prefix = Some(pfx);
                    idx += 3;
                } else {
                    idx += 1;
                }
            }
            "destination-port" => {
                if toks.get(idx + 1) == Some(&"eq")
                    && let Some(p) = toks.get(idx + 2).and_then(|s| s.parse::<u16>().ok())
                {
                    dst_ports.push(PortRange::single(p));
                    idx += 3;
                } else {
                    idx += 1;
                }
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
// Huawei USG / VRP Firewall: zones, security-policy, nat-policy, nat server
// ---------------------------------------------------------------------------

fn lower_vrp_firewall_zone_stanza(
    tree: &Tree,
    node_id: NodeId,
    rest: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let name = rest
        .strip_prefix("name ")
        .unwrap_or(rest)
        .split_whitespace()
        .next()
        .unwrap_or("");
    if name.is_empty() {
        return;
    }
    let zone = model
        .security_mut()
        .security_zones
        .entry(name.to_string())
        .or_insert_with(|| SecurityZone::new(name));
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
        let t = child.text.trim();
        if child.is_leaf()
            && let Some(iface) = t.strip_prefix("add interface ").map(str::trim)
            && !iface.is_empty()
        {
            zone.interfaces.insert(iface.to_string());
            consumed.mark(cid);
        } else {
            all_consumed = false;
        }
    }
    if all_consumed {
        consumed.mark(node_id);
    }
}

fn lower_vrp_security_policy_stanza(
    tree: &Tree,
    node_id: NodeId,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let mut all_consumed = true;
    for cid in tree.arena[node_id].children.iter() {
        let Some(child) = tree.get(cid) else {
            continue;
        };
        let t = child.text.trim();
        if let Some(rname) = t.strip_prefix("rule name ").map(str::trim)
            && !rname.is_empty()
        {
            if !lower_vrp_security_rule(tree, cid, rname, model, consumed) {
                all_consumed = false;
            }
        } else {
            all_consumed = false;
        }
    }
    if all_consumed {
        consumed.mark(node_id);
    }
}

fn lower_vrp_security_rule(
    tree: &Tree,
    rule_id: NodeId,
    rname: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) -> bool {
    let mut rule = ZonePolicyRule::new(rname, AclAction::Deny);
    let mut all_consumed = true;

    for sub_id in tree.arena[rule_id].children.iter() {
        let Some(sub) = tree.get(sub_id) else {
            continue;
        };
        if sub.is_leaf() && apply_vrp_security_rule_leaf(sub.text.trim(), &mut rule) {
            consumed.mark(sub_id);
        } else {
            all_consumed = false;
        }
    }
    if all_consumed {
        consumed.mark(rule_id);
    }
    rule.ip_protocols.sort();
    rule.dst_ports.sort();
    model.security_mut().zone_policies.push(Arc::new(rule));
    all_consumed
}

fn apply_vrp_security_rule_leaf(text: &str, rule: &mut ZonePolicyRule) -> bool {
    if let Some(z) = text.strip_prefix("source-zone ").map(str::trim)
        && !z.is_empty()
    {
        if !z.eq_ignore_ascii_case("any") {
            rule.src_zones.insert(z.to_string());
        }
        return true;
    }
    if let Some(z) = text.strip_prefix("destination-zone ").map(str::trim)
        && !z.is_empty()
    {
        if !z.eq_ignore_ascii_case("any") {
            rule.dst_zones.insert(z.to_string());
        }
        return true;
    }
    if let Some(rest) = text.strip_prefix("source-address ") {
        return apply_vrp_policy_address(rest, &mut rule.src_prefixes, &mut rule.src_object_groups);
    }
    if let Some(rest) = text.strip_prefix("destination-address ") {
        return apply_vrp_policy_address(rest, &mut rule.dst_prefixes, &mut rule.dst_object_groups);
    }
    if let Some(svc) = text.strip_prefix("service ").map(str::trim)
        && !svc.is_empty()
    {
        if !svc.eq_ignore_ascii_case("any") {
            rule.applications.insert(svc.to_string());
            apply_vrp_well_known_service(svc, rule);
        }
        return true;
    }
    match text {
        "action permit" => {
            rule.action = AclAction::Permit;
            true
        }
        "action deny" => {
            rule.action = AclAction::Deny;
            true
        }
        "disable" => {
            rule.enabled = false;
            true
        }
        "enable" => {
            rule.enabled = true;
            true
        }
        _ => false,
    }
}

fn apply_vrp_policy_address(
    rest: &str,
    prefixes: &mut Vec<IpPrefix>,
    groups: &mut hier_config_ir::catalog::SharedStrSet,
) -> bool {
    let trimmed = rest.trim();
    if trimmed.eq_ignore_ascii_case("any") {
        return true;
    }
    if let Some(grp) = trimmed.strip_prefix("address-set ").map(str::trim)
        && !grp.is_empty()
    {
        groups.insert(grp.to_string());
        return true;
    }
    if let Some(pfx) = parse_vrp_address_spec(trimmed) {
        let ip_pfx = IpPrefix::V4(pfx);
        if !prefixes.contains(&ip_pfx) {
            prefixes.push(ip_pfx);
        }
        return true;
    }
    false
}

fn parse_vrp_address_spec(spec: &str) -> Option<Ipv4Prefix> {
    let toks: Vec<&str> = spec.split_whitespace().collect();
    match toks.as_slice() {
        [cidr] => {
            if cidr.contains('/') {
                cidr.parse::<Ipv4Prefix>().ok()
            } else {
                let ip = cidr.parse::<Ipv4Addr>().ok()?;
                Ipv4Prefix::new(ip, 32).ok()
            }
        }
        [ip_s, mask_s] | [ip_s, "mask", mask_s] => {
            let ip = ip_s.parse::<Ipv4Addr>().ok()?;
            let plen = parse_mask_or_plen(mask_s)?;
            Ipv4Prefix::new(ip, plen).ok()
        }
        _ => None,
    }
}

fn apply_vrp_well_known_service(svc: &str, rule: &mut ZonePolicyRule) {
    let lower = svc.to_ascii_lowercase();
    let (proto, port) = match lower.as_str() {
        "http" | "www" => (IpProtocol::Tcp, Some(80)),
        "https" => (IpProtocol::Tcp, Some(443)),
        "ssh" => (IpProtocol::Tcp, Some(22)),
        "telnet" => (IpProtocol::Tcp, Some(23)),
        "ftp" => (IpProtocol::Tcp, Some(21)),
        "smtp" => (IpProtocol::Tcp, Some(25)),
        "dns" => (IpProtocol::Udp, Some(53)),
        "icmp" => (IpProtocol::Icmp, None),
        _ => return,
    };
    if !rule.ip_protocols.contains(&proto) {
        rule.ip_protocols.push(proto);
    }
    if let Some(p) = port {
        let pr = PortRange::single(p);
        if !rule.dst_ports.contains(&pr) {
            rule.dst_ports.push(pr);
        }
    }
}

fn lower_vrp_nat_pool_stanza(
    tree: &Tree,
    node_id: NodeId,
    rest: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let Some(name) = rest.split_whitespace().next() else {
        return;
    };
    let mut start_ip: Option<Ipv4Addr> = None;
    let mut end_ip: Option<Ipv4Addr> = None;
    let mut all_consumed = true;

    for cid in tree.arena[node_id].children.iter() {
        let Some(child) = tree.get(cid) else {
            continue;
        };
        let toks: Vec<&str> = child.text.split_whitespace().collect();
        if child.is_leaf()
            && let ["section", _, s, e] = toks.as_slice()
            && let (Ok(sip), Ok(eip)) = (s.parse::<Ipv4Addr>(), e.parse::<Ipv4Addr>())
        {
            start_ip = Some(sip);
            end_ip = Some(eip);
            consumed.mark(cid);
        } else {
            all_consumed = false;
        }
    }
    if let (Some(s), Some(e)) = (start_ip, end_ip) {
        model.security_mut().nat_pools.insert(
            name.to_string(),
            NatPool {
                name: name.to_string(),
                start_ip: s,
                end_ip: e,
                prefix_len: 32,
            },
        );
        if all_consumed {
            consumed.mark(node_id);
        }
    }
}

fn lower_vrp_nat_policy_stanza(
    tree: &Tree,
    node_id: NodeId,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let mut all_consumed = true;
    for cid in tree.arena[node_id].children.iter() {
        let Some(child) = tree.get(cid) else {
            continue;
        };
        let t = child.text.trim();
        if let Some(rname) = t.strip_prefix("rule name ").map(str::trim)
            && !rname.is_empty()
        {
            if !lower_vrp_nat_policy_rule(tree, cid, rname, model, consumed) {
                all_consumed = false;
            }
        } else {
            all_consumed = false;
        }
    }
    if all_consumed {
        consumed.mark(node_id);
    }
}

enum VrpNatAction {
    SourceEasyIp,
    SourcePool { pool: String, overload: bool },
    DestinationStatic { ip: Ipv4Addr },
}

fn parse_vrp_nat_action(text: &str) -> Option<VrpNatAction> {
    let toks: Vec<&str> = text.split_whitespace().collect();
    match toks.as_slice() {
        ["action", "source-nat", "easy-ip"] => Some(VrpNatAction::SourceEasyIp),
        ["action", "source-nat", "address-group", pool] => Some(VrpNatAction::SourcePool {
            pool: (*pool).to_string(),
            overload: true,
        }),
        ["action", "source-nat", "address-group", pool, "no-pat"] => {
            Some(VrpNatAction::SourcePool {
                pool: (*pool).to_string(),
                overload: false,
            })
        }
        [
            "action",
            "destination-nat",
            "static",
            "address-to-address",
            "address",
            ip_s,
            ..,
        ] => {
            let ip = ip_s.parse::<Ipv4Addr>().ok()?;
            Some(VrpNatAction::DestinationStatic { ip })
        }
        _ => None,
    }
}

fn lower_vrp_nat_policy_rule(
    tree: &Tree,
    rule_id: NodeId,
    rname: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) -> bool {
    let mut dst_zone: Option<String> = None;
    let mut src_prefix: Option<Ipv4Prefix> = None;
    let mut dst_prefix: Option<Ipv4Prefix> = None;
    let mut action: Option<VrpNatAction> = None;
    let mut consumed_children: Vec<NodeId> = Vec::new();
    let mut all_consumed = true;

    for sub_id in tree.arena[rule_id].children.iter() {
        let Some(sub) = tree.get(sub_id) else {
            continue;
        };
        let t = sub.text.trim();
        if !sub.is_leaf() {
            all_consumed = false;
            continue;
        }
        if let Some(z) = t.strip_prefix("destination-zone ").map(str::trim)
            && !z.is_empty()
        {
            dst_zone = Some(z.to_string());
            consumed_children.push(sub_id);
        } else if let Some(rest) = t.strip_prefix("source-address ")
            && let Some(pfx) = parse_vrp_address_spec(rest.trim())
        {
            src_prefix = Some(pfx);
            consumed_children.push(sub_id);
        } else if let Some(rest) = t.strip_prefix("destination-address ")
            && let Some(pfx) = parse_vrp_address_spec(rest.trim())
        {
            dst_prefix = Some(pfx);
            consumed_children.push(sub_id);
        } else if let Some(act) = parse_vrp_nat_action(t) {
            action = Some(act);
            consumed_children.push(sub_id);
        } else {
            all_consumed = false;
        }
    }

    let Some(act) = action else {
        return false;
    };
    for cid in consumed_children {
        consumed.mark(cid);
    }
    if all_consumed {
        consumed.mark(rule_id);
    }

    push_vrp_nat_policy_rule(rname, act, dst_zone, src_prefix, dst_prefix, model);
    all_consumed
}

fn push_vrp_nat_policy_rule(
    rname: &str,
    act: VrpNatAction,
    dst_zone: Option<String>,
    src_prefix: Option<Ipv4Prefix>,
    dst_prefix: Option<Ipv4Prefix>,
    model: &mut NeutralConfig,
) {
    match act {
        VrpNatAction::SourceEasyIp => {
            model.security_mut().nat_rules.push(NatRule {
                name: rname.to_string(),
                direction: NatDirection::Source,
                kind: NatKind::DynamicPool,
                match_acl: None,
                match_prefix: src_prefix.map(IpPrefix::V4),
                translated_prefix: None,
                ip_protocol: None,
                match_port: None,
                translated_port: None,
                pool_name: None,
                interface: dst_zone,
                vrf: None,
                overload: true,
                match_route_map: None,
                reversible: false,
            });
        }
        VrpNatAction::SourcePool { pool, overload } => {
            model.security_mut().nat_rules.push(NatRule {
                name: rname.to_string(),
                direction: NatDirection::Source,
                kind: NatKind::DynamicPool,
                match_acl: None,
                match_prefix: src_prefix.map(IpPrefix::V4),
                translated_prefix: None,
                ip_protocol: None,
                match_port: None,
                translated_port: None,
                pool_name: Some(pool),
                interface: dst_zone,
                vrf: None,
                overload,
                match_route_map: None,
                reversible: false,
            });
        }
        VrpNatAction::DestinationStatic { ip } => {
            if let Ok(t_pfx) = Ipv4Prefix::new(ip, 32) {
                model.security_mut().nat_rules.push(NatRule {
                    name: rname.to_string(),
                    direction: NatDirection::Destination,
                    kind: NatKind::Static,
                    match_acl: None,
                    match_prefix: dst_prefix.map(IpPrefix::V4),
                    translated_prefix: Some(IpPrefix::V4(t_pfx)),
                    ip_protocol: None,
                    match_port: None,
                    translated_port: None,
                    pool_name: None,
                    interface: dst_zone,
                    vrf: None,
                    overload: false,
                    match_route_map: None,
                    reversible: false,
                });
            }
        }
    }
}

fn parse_vrp_port_token(tok: &str) -> Option<u16> {
    if let Ok(p) = tok.parse::<u16>() {
        return Some(p);
    }
    match tok.to_ascii_lowercase().as_str() {
        "ftp" => Some(21),
        "ssh" => Some(22),
        "telnet" => Some(23),
        "smtp" => Some(25),
        "dns" => Some(53),
        "www" | "http" => Some(80),
        "https" => Some(443),
        _ => None,
    }
}

fn lower_vrp_nat_server(rest: &str, model: &mut NeutralConfig) -> bool {
    let toks: Vec<&str> = rest.split_whitespace().collect();
    if toks.is_empty() {
        return false;
    }
    let mut idx = 0;
    let mut name: Option<String> = None;
    let first_is_kw = matches!(
        toks[0],
        "zone" | "protocol" | "global" | "inside" | "vpn-instance"
    );
    if !first_is_kw {
        name = Some(toks[0].to_string());
        idx = 1;
    }

    let mut zone: Option<String> = None;
    let mut vrf: Option<String> = None;
    let mut ip_protocol: Option<u8> = None;
    let mut global_ip: Option<Ipv4Addr> = None;
    let mut global_port: Option<u16> = None;
    let mut inside_ip: Option<Ipv4Addr> = None;
    let mut inside_port: Option<u16> = None;

    while idx < toks.len() {
        match toks[idx] {
            "zone" if idx + 1 < toks.len() => {
                zone = Some(toks[idx + 1].to_string());
                idx += 2;
            }
            "vpn-instance" if idx + 1 < toks.len() => {
                vrf = Some(toks[idx + 1].to_string());
                idx += 2;
            }
            "protocol" if idx + 1 < toks.len() => {
                ip_protocol = match toks[idx + 1].to_ascii_lowercase().as_str() {
                    "tcp" => Some(6),
                    "udp" => Some(17),
                    "icmp" => Some(1),
                    other => other.parse::<u8>().ok(),
                };
                idx += 2;
            }
            "global" if idx + 1 < toks.len() => {
                if let Ok(ip) = toks[idx + 1].parse::<Ipv4Addr>() {
                    global_ip = Some(ip);
                    idx += 2;
                    if idx < toks.len()
                        && let Some(p) = parse_vrp_port_token(toks[idx])
                    {
                        global_port = Some(p);
                        idx += 1;
                    }
                } else {
                    idx += 1;
                }
            }
            "inside" if idx + 1 < toks.len() => {
                if let Ok(ip) = toks[idx + 1].parse::<Ipv4Addr>() {
                    inside_ip = Some(ip);
                    idx += 2;
                    if idx < toks.len()
                        && let Some(p) = parse_vrp_port_token(toks[idx])
                    {
                        inside_port = Some(p);
                        idx += 1;
                    }
                } else {
                    idx += 1;
                }
            }
            _ => idx += 1,
        }
    }

    let (Some(g_ip), Some(i_ip)) = (global_ip, inside_ip) else {
        return false;
    };
    let (Ok(g_pfx), Ok(i_pfx)) = (Ipv4Prefix::new(g_ip, 32), Ipv4Prefix::new(i_ip, 32)) else {
        return false;
    };
    let rule_name = name.unwrap_or_else(|| match global_port {
        Some(p) => format!("nat-server-{g_ip}-{p}"),
        None => format!("nat-server-{g_ip}"),
    });
    model.security_mut().nat_rules.push(NatRule {
        name: rule_name,
        direction: NatDirection::Destination,
        kind: NatKind::Static,
        match_acl: None,
        match_prefix: Some(IpPrefix::V4(g_pfx)),
        translated_prefix: Some(IpPrefix::V4(i_pfx)),
        ip_protocol,
        match_port: global_port,
        translated_port: inside_port,
        pool_name: None,
        interface: zone,
        vrf,
        overload: false,
        match_route_map: None,
        reversible: false,
    });
    true
}

// ---------------------------------------------------------------------------
// Emission
// ---------------------------------------------------------------------------

fn emit_vrp_vrfs(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    for vrf in model.vrfs.values() {
        let node = tree.add_child(
            tree.root,
            &format!("ip vpn-instance {}", vrf.name),
            false,
            false,
        )?;
        let af = tree.add_child(node, "ipv4-family", false, false)?;
        if let Some(rd) = &vrf.route_distinguisher {
            tree.add_child(af, &format!("route-distinguisher {rd}"), false, false)?;
        }
        for rt in &vrf.import_route_targets {
            tree.add_child(
                af,
                &format!("vpn-target {rt} import-extcommunity"),
                false,
                false,
            )?;
        }
        for rt in &vrf.export_route_targets {
            tree.add_child(
                af,
                &format!("vpn-target {rt} export-extcommunity"),
                false,
                false,
            )?;
        }
    }
    Ok(())
}

fn emit_vrp_vlans(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    for vlan in model
        .vlans()
        .into_iter()
        .flat_map(std::collections::BTreeMap::values)
    {
        let node = tree.add_child(tree.root, &format!("vlan {}", vlan.id), false, false)?;
        if let Some(name) = &vlan.name {
            tree.add_child(node, &format!("name {name}"), false, false)?;
        }
    }
    Ok(())
}

fn emit_vrp_stp_global(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    let Some(stp) = model.stp() else {
        return Ok(());
    };
    if stp.mode == StpMode::Disabled {
        tree.add_child(tree.root, "stp disable", false, false)?;
        return Ok(());
    }
    let mode_s = match stp.mode {
        StpMode::Pvst => "stp",
        StpMode::RapidPvst => "rstp",
        StpMode::Mstp => "mstp",
        StpMode::Disabled => return Ok(()),
    };
    tree.add_child(tree.root, &format!("stp mode {mode_s}"), false, false)?;
    if let Some(prio) = stp.bridge_priority {
        tree.add_child(tree.root, &format!("stp priority {prio}"), false, false)?;
    }
    Ok(())
}

fn emit_vrp_acls(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    for acl in model
        .ipv4_acls()
        .into_iter()
        .flat_map(std::collections::BTreeMap::values)
    {
        let header = if acl.name.chars().all(|c| c.is_ascii_digit()) {
            format!("acl number {}", acl.name)
        } else {
            format!("acl name {}", acl.name)
        };
        let node = tree.add_child(tree.root, &header, false, false)?;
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
            tree.add_child(node, &text, false, false)?;
        }
    }
    Ok(())
}

fn emit_vrp_interfaces(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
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
        if let Some(vrf) = iface.vrf() {
            tree.add_child(
                node,
                &format!("ip binding vpn-instance {vrf}"),
                false,
                false,
            )?;
        }
        if let Some(mtu) = iface.mtu {
            tree.add_child(node, &format!("mtu {mtu}"), false, false)?;
        }
        emit_vrp_interface_l2(tree, node, iface)?;
        for addr in iface.ipv4_addresses() {
            tree.add_child(
                node,
                &format!("ip address {} {}", addr.addr(), addr.mask()),
                false,
                false,
            )?;
        }
        for addr in iface.ipv6_addresses() {
            tree.add_child(node, &format!("ipv6 address {addr}"), false, false)?;
        }
        if let Some(stp) = iface.stp() {
            if stp.portfast {
                tree.add_child(node, "stp edged-port enable", false, false)?;
            }
            if stp.root_guard {
                tree.add_child(node, "stp root-protection", false, false)?;
            }
            if let Some(cost) = stp.cost {
                tree.add_child(node, &format!("stp cost {cost}"), false, false)?;
            }
        }
        if let Some(acl) = iface.ingress_ipv4_acl() {
            tree.add_child(
                node,
                &format!("traffic-filter inbound acl {acl}"),
                false,
                false,
            )?;
        }
        if let Some(acl) = iface.egress_ipv4_acl() {
            tree.add_child(
                node,
                &format!("traffic-filter outbound acl {acl}"),
                false,
                false,
            )?;
        }
        if !iface.enabled {
            tree.add_child(node, "shutdown", false, false)?;
        }
    }
    Ok(())
}

fn emit_vrp_interface_l2(
    tree: &mut Tree,
    node: NodeId,
    iface: &NeutralInterface,
) -> Result<(), RenderError> {
    match iface.switchport_mode() {
        Some(SwitchportMode::Routed) => {
            tree.add_child(node, "undo portswitch", false, false)?;
        }
        Some(SwitchportMode::Access) => {
            tree.add_child(node, "port link-type access", false, false)?;
            if let Some(vid) = iface.access_vlan() {
                tree.add_child(node, &format!("port default vlan {vid}"), false, false)?;
            }
        }
        Some(SwitchportMode::Trunk) => {
            tree.add_child(node, "port link-type trunk", false, false)?;
            if let Some(vid) = iface.native_vlan() {
                tree.add_child(node, &format!("port trunk pvid vlan {vid}"), false, false)?;
            }
            if let Some(allowed) = iface.allowed_vlans() {
                let line = if allowed.len() == 4094 {
                    "port trunk allow-pass vlan all".to_string()
                } else {
                    format!(
                        "port trunk allow-pass vlan {}",
                        format_vrp_vlans(&allowed.to_btree_set())
                    )
                };
                tree.add_child(node, &line, false, false)?;
            }
        }
        None => {}
    }
    if let Some(bundle) = &iface.bundle_id
        && let Some(id) = bundle.strip_prefix("Eth-Trunk")
    {
        tree.add_child(node, &format!("eth-trunk {id}"), false, false)?;
    }
    Ok(())
}

fn emit_vrp_firewall_zones(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    for zone in model
        .security_zones()
        .into_iter()
        .flat_map(std::collections::BTreeMap::values)
    {
        let node = tree.add_child(
            tree.root,
            &format!("firewall zone {}", zone.name),
            false,
            false,
        )?;
        for iface in &zone.interfaces {
            tree.add_child(node, &format!("add interface {iface}"), false, false)?;
        }
    }
    Ok(())
}

fn emit_vrp_security_policy(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    if model.zone_policies().is_empty() {
        return Ok(());
    }
    let root = tree.add_child(tree.root, "security-policy", false, false)?;
    for rule in model.zone_policies() {
        let rnode = tree.add_child(root, &format!("rule name {}", rule.name), false, false)?;
        for z in &rule.src_zones {
            tree.add_child(rnode, &format!("source-zone {z}"), false, false)?;
        }
        for z in &rule.dst_zones {
            tree.add_child(rnode, &format!("destination-zone {z}"), false, false)?;
        }
        for pfx in &rule.src_prefixes {
            if let IpPrefix::V4(v4) = pfx {
                tree.add_child(
                    rnode,
                    &format!("source-address {} {}", v4.addr(), v4.mask()),
                    false,
                    false,
                )?;
            }
        }
        for grp in &rule.src_object_groups {
            tree.add_child(
                rnode,
                &format!("source-address address-set {grp}"),
                false,
                false,
            )?;
        }
        for pfx in &rule.dst_prefixes {
            if let IpPrefix::V4(v4) = pfx {
                tree.add_child(
                    rnode,
                    &format!("destination-address {} {}", v4.addr(), v4.mask()),
                    false,
                    false,
                )?;
            }
        }
        for grp in &rule.dst_object_groups {
            tree.add_child(
                rnode,
                &format!("destination-address address-set {grp}"),
                false,
                false,
            )?;
        }
        for app in &rule.applications {
            tree.add_child(rnode, &format!("service {app}"), false, false)?;
        }
        if !rule.enabled {
            tree.add_child(rnode, "disable", false, false)?;
        }
        let act = match rule.action {
            AclAction::Permit => "action permit",
            AclAction::Deny => "action deny",
        };
        tree.add_child(rnode, act, false, false)?;
    }
    Ok(())
}

fn emit_vrp_nat_pools(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    for pool in model
        .nat_pools()
        .into_iter()
        .flat_map(std::collections::BTreeMap::values)
    {
        let node = tree.add_child(
            tree.root,
            &format!("nat address-group {}", pool.name),
            false,
            false,
        )?;
        tree.add_child(
            node,
            &format!("section 0 {} {}", pool.start_ip, pool.end_ip),
            false,
            false,
        )?;
    }
    Ok(())
}

fn emit_vrp_nat_policy(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    let snat_rules: Vec<&NatRule> = model
        .nat_rules()
        .iter()
        .filter(|r| r.direction == NatDirection::Source)
        .collect();
    if snat_rules.is_empty() {
        return Ok(());
    }
    let root = tree.add_child(tree.root, "nat-policy", false, false)?;
    for rule in snat_rules {
        let rnode = tree.add_child(root, &format!("rule name {}", rule.name), false, false)?;
        if let Some(zone) = &rule.interface {
            tree.add_child(rnode, &format!("destination-zone {zone}"), false, false)?;
        }
        if let Some(IpPrefix::V4(v4)) = rule.match_prefix {
            tree.add_child(
                rnode,
                &format!("source-address {} {}", v4.addr(), v4.mask()),
                false,
                false,
            )?;
        }
        if let Some(pool) = &rule.pool_name {
            let line = if rule.overload {
                format!("action source-nat address-group {pool}")
            } else {
                format!("action source-nat address-group {pool} no-pat")
            };
            tree.add_child(rnode, &line, false, false)?;
        } else {
            tree.add_child(rnode, "action source-nat easy-ip", false, false)?;
        }
    }
    Ok(())
}

fn emit_vrp_nat_servers(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    for rule in model.nat_rules() {
        if rule.direction != NatDirection::Destination {
            continue;
        }
        let (Some(IpPrefix::V4(g_pfx)), Some(IpPrefix::V4(i_pfx))) =
            (rule.match_prefix, rule.translated_prefix)
        else {
            continue;
        };
        let mut line = format!("nat server {}", rule.name);
        if let Some(zone) = &rule.interface {
            let _ = write!(line, " zone {zone}");
        }
        if let Some(proto) = rule.ip_protocol {
            match proto {
                6 => line.push_str(" protocol tcp"),
                17 => line.push_str(" protocol udp"),
                1 => line.push_str(" protocol icmp"),
                other => {
                    let _ = write!(line, " protocol {other}");
                }
            }
        }
        let _ = write!(line, " global {}", g_pfx.addr());
        if let Some(gp) = rule.match_port {
            let _ = write!(line, " {gp}");
        }
        let _ = write!(line, " inside {}", i_pfx.addr());
        if let Some(ip_port) = rule.translated_port {
            let _ = write!(line, " {ip_port}");
        }
        if let Some(vrf) = &rule.vrf {
            let _ = write!(line, " vpn-instance {vrf}");
        }
        tree.add_child(tree.root, &line, false, false)?;
    }
    Ok(())
}

fn emit_vrp_static_routes(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    for route in &model.routing.static_routes {
        let IpPrefix::V4(v4) = route.prefix else {
            continue;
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
            StaticRouteNextHop::NextVrf { .. } => continue,
        }
        if let Some(ad) = route.admin_distance {
            let _ = write!(line, " preference {ad}");
        }
        tree.add_child(tree.root, &line, false, false)?;
    }
    Ok(())
}

fn emit_vrp_ospf(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    for proc in &model.routing.ospf_processes {
        let mut header = format!("ospf {}", proc.process_id);
        if let Some(rid) = proc.router_id {
            let _ = write!(header, " router-id {rid}");
        }
        if proc.vrf != DEFAULT_VRF {
            let _ = write!(header, " vpn-instance {}", proc.vrf);
        }
        let node = tree.add_child(tree.root, &header, false, false)?;
        if proc.passive_interface_default {
            tree.add_child(node, "silent-interface all", false, false)?;
        }
        for iface in &proc.passive_interfaces {
            tree.add_child(node, &format!("silent-interface {iface}"), false, false)?;
        }
        if proc.redistribute_connected {
            tree.add_child(node, "import-route direct", false, false)?;
        }
        if proc.redistribute_static {
            tree.add_child(node, "import-route static", false, false)?;
        }
        for area in proc.areas.values() {
            let anode = tree.add_child(node, &format!("area {}", area.id), false, false)?;
            if area.stub {
                tree.add_child(anode, "stub", false, false)?;
            } else if area.nssa {
                tree.add_child(anode, "nssa", false, false)?;
            }
            for net in proc.networks.iter().filter(|n| n.area == area.id) {
                let wild = Ipv4Addr::from(!net.prefix.mask().to_bits());
                tree.add_child(
                    anode,
                    &format!("network {} {wild}", net.prefix.addr()),
                    false,
                    false,
                )?;
            }
        }
    }
    Ok(())
}

#[allow(clippy::cognitive_complexity)]
fn emit_vrp_bgp(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    for proc in &model.routing.bgp_processes {
        let node = tree.add_child(tree.root, &format!("bgp {}", proc.local_as), false, false)?;
        if let Some(rid) = proc.router_id {
            tree.add_child(node, &format!("router-id {rid}"), false, false)?;
        }
        for nbr in proc.neighbors.values() {
            if let Some(ras) = nbr.remote_as {
                tree.add_child(
                    node,
                    &format!("peer {} as-number {ras}", nbr.peer_ip),
                    false,
                    false,
                )?;
            }
            if let Some(desc) = &nbr.description {
                tree.add_child(
                    node,
                    &format!("peer {} description {desc}", nbr.peer_ip),
                    false,
                    false,
                )?;
            }
            if let Some(src) = &nbr.update_source {
                tree.add_child(
                    node,
                    &format!("peer {} connect-interface {src}", nbr.peer_ip),
                    false,
                    false,
                )?;
            }
        }
        let af = tree.add_child(node, "ipv4-family unicast", false, false)?;
        for net in &proc.networks {
            if let IpPrefix::V4(v4) = net {
                tree.add_child(
                    af,
                    &format!("network {} {}", v4.addr(), v4.mask()),
                    false,
                    false,
                )?;
            }
        }
        if proc.redistribute_connected {
            tree.add_child(af, "import-route direct", false, false)?;
        }
        if proc.redistribute_static {
            tree.add_child(af, "import-route static", false, false)?;
        }
        if proc.redistribute_ospf {
            tree.add_child(af, "import-route ospf", false, false)?;
        }
        for nbr in proc.neighbors.values() {
            if nbr.activated == Some(true) {
                tree.add_child(af, &format!("peer {} enable", nbr.peer_ip), false, false)?;
            }
            if let Some(rm) = &nbr.import_policy {
                tree.add_child(
                    af,
                    &format!("peer {} route-policy {rm} import", nbr.peer_ip),
                    false,
                    false,
                )?;
            }
            if let Some(rm) = &nbr.export_policy {
                tree.add_child(
                    af,
                    &format!("peer {} route-policy {rm} export", nbr.peer_ip),
                    false,
                    false,
                )?;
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

fn parse_mask_or_plen(tok: &str) -> Option<u8> {
    if let Ok(plen) = tok.parse::<u8>()
        && plen <= 32
    {
        return Some(plen);
    }
    let mask = tok.parse::<Ipv4Addr>().ok()?;
    let bits = mask.to_bits();
    let ones = bits.leading_ones();
    let zeros = bits.trailing_zeros();
    if ones + zeros == 32 {
        u8::try_from(ones).ok()
    } else {
        None
    }
}

fn parse_ip_wildcard_prefix(rest: &str) -> Option<Ipv4Prefix> {
    let toks: Vec<&str> = rest.split_whitespace().collect();
    if toks.len() < 2 {
        return None;
    }
    parse_ip_wildcard_pair(toks[0], toks[1])
}

fn parse_ip_wildcard_pair(ip_s: &str, wild_s: &str) -> Option<Ipv4Prefix> {
    let ip = ip_s.parse::<Ipv4Addr>().ok()?;
    let wild = wild_s.parse::<Ipv4Addr>().ok()?;
    let mask_bits = !wild.to_bits();
    let ones = mask_bits.leading_ones();
    let zeros = mask_bits.trailing_zeros();
    if ones + zeros == 32 {
        let plen = u8::try_from(ones).ok()?;
        Ipv4Prefix::new(ip, plen).ok()
    } else {
        None
    }
}

fn parse_vrp_vlan_tokens(spec: &str) -> Vec<u16> {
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

fn format_vrp_vlans(vlans: &BTreeSet<u16>) -> String {
    vlans
        .iter()
        .map(u16::to_string)
        .collect::<Vec<_>>()
        .join(" ")
}
