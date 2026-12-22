//! Full bidirectional [`PlatformCodec`] for HP `ProCurve` / ArubaOS-Switch
//! (`Platform::HpProcurve`).
//!
//! Models HP `ProCurve` VLAN-centric SVIs (`vlan <id>` with `ip address`),
//! dual-syntax L2 switchport assignments (`untagged`/`tagged` under `vlan` or
//! `untagged vlan`/`tagged vlan` under `interface`), port-range expansion
//! (`1-12,24`, `A1-A4,Trk1`), LAG trunks (`trunk <ports> trk<N> lacp|trunk`),
//! RSTP/MSTP (`spanning-tree`), `ip routing`, static routes, OSPF, RIP, and
//! IPv4 ACLs, while preserving all unmodeled vendor lines losslessly in
//! [`hier_config_ir::ResidualConfig`].

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::cli_helpers::{self as ios_family, mask_to_prefix_len, wildcard_to_prefix_len};
use crate::nac_codecs::{
    emit_procurve_nac, lower_procurve_nac_global_leaf, lower_procurve_nac_section,
};
use hier_config_core::{NodeId, Platform, Tree};
use hier_config_ir::codec::{LowerError, PlatformCodec, RenderError};
use hier_config_ir::eigrp_rip::RipProcess;
use hier_config_ir::nac::NacUserRole;
use hier_config_ir::primitives::{IpPrefix, IpProtocol, Ipv4Prefix, Ipv6Prefix, PortRange};
use hier_config_ir::residual::ConsumedNodes;
use hier_config_ir::routing::{OspfArea, OspfNetwork, OspfProcess, parse_ospf_area};
use hier_config_ir::schema::{
    AclAction, AclLine, DEFAULT_VRF, IpAccessList, Ipv6AccessList, Ipv6AclLine, NeutralConfig,
    NeutralInterface, NeutralVlan, StaticRoute, StaticRouteNextHop, StructureId, StructureKind,
    SwitchportMode,
};
use hier_config_ir::stp::{StpConfig, StpInterfaceConfig, StpMode};

/// Full bidirectional [`PlatformCodec`] for HP `ProCurve` (`Platform::HpProcurve`).
#[derive(Debug, Clone, Copy, Default)]
pub struct HpProcurveCodec;

/// Shared static [`HpProcurveCodec`] instance.
pub static HP_PROCURVE_CODEC: HpProcurveCodec = HpProcurveCodec;

pub use crate::canonicalize::expand_procurve_port_list;

fn unquote(raw: &str) -> String {
    crate::codec_util::strip_quotes(raw).to_string()
}

fn parse_ipv4_prefix_tokens(tokens: &[&str]) -> Option<(Ipv4Prefix, usize)> {
    let first = *tokens.first()?;
    if first.contains('/') {
        let pfx = first.parse::<Ipv4Prefix>().ok()?;
        return Some((pfx, 1));
    }
    if tokens.len() >= 2 {
        let ip = first.parse::<Ipv4Addr>().ok()?;
        let mask = tokens[1].parse::<Ipv4Addr>().ok()?;
        let plen = mask_to_prefix_len(mask)?;
        let pfx = Ipv4Prefix::new(ip, plen).ok()?;
        return Some((pfx, 2));
    }
    None
}

fn format_ipv4_mask(prefix: Ipv4Prefix) -> (Ipv4Addr, Ipv4Addr) {
    let len = prefix.prefix_len();
    let mask_u32 = if len == 0 {
        0_u32
    } else {
        !0_u32 << (32 - len)
    };
    (prefix.addr(), Ipv4Addr::from(mask_u32))
}

fn canonicalize_children(
    src: &Tree,
    src_parent: NodeId,
    dst: &mut Tree,
    dst_parent: NodeId,
) -> Result<(), LowerError> {
    for child_id in src.arena[src_parent].children.iter() {
        let Some(node) = src.get(child_id) else {
            continue;
        };
        let trimmed = node.text.trim();
        if trimmed.is_empty()
            || trimmed.starts_with(';')
            || trimmed.starts_with('!')
            || trimmed.eq_ignore_ascii_case("exit")
        {
            continue;
        }
        let new_id = dst.add_child(dst_parent, trimmed, false, false)?;
        if node.is_branch() {
            canonicalize_children(src, child_id, dst, new_id)?;
        }
    }
    Ok(())
}

impl PlatformCodec for HpProcurveCodec {
    fn platform(&self) -> Platform {
        Platform::HpProcurve
    }

    crate::impl_management_and_vendor_ext_hooks!();

    fn canonicalize_tree(&self, tree: &Tree) -> Result<Tree, LowerError> {
        let mut out = Tree::new(tree.driver.clone());
        let root = out.root;
        canonicalize_children(tree, tree.root, &mut out, root)?;
        Ok(out)
    }

    fn lower(
        &self,
        canonical_tree: &Tree,
        _vendor_ext: &mut Option<Box<hier_config_ir::VendorExtension>>,
        consumed: &mut ConsumedNodes,
    ) -> Result<NeutralConfig, LowerError> {
        let mut model = NeutralConfig::new();
        for child_id in canonical_tree.arena[canonical_tree.root].children.iter() {
            let Some(node) = canonical_tree.get(child_id) else {
                continue;
            };
            let text = node.text.trim();
            if node.is_leaf() {
                if lower_global_leaf(text, &mut model) {
                    consumed.mark(child_id);
                }
            } else {
                lower_section(canonical_tree, child_id, text, &mut model, consumed);
            }
        }
        Ok(model)
    }

    fn emit(
        &self,
        model: &NeutralConfig,
        vendor_ext: Option<&hier_config_ir::VendorExtension>,
    ) -> Result<Tree, RenderError> {
        let mut tree = Tree::for_platform(Platform::HpProcurve);
        let root = tree.root;

        if let Some(hostname) = &model.system.hostname {
            ios_family::add_line_f(&mut tree, root, &format!("hostname \"{hostname}\""))?;
        }
        match model.system.ip_forwarding {
            Some(false) => {
                tree.add_child(root, "no ip routing", false, false)?;
            }
            Some(true) => {
                tree.add_child(root, "ip routing", false, false)?;
            }
            None => {}
        }

        emit_stp(&mut tree, root, model)?;
        emit_procurve_nac(&mut tree, root, model)?;
        emit_acls(&mut tree, root, model)?;
        emit_vlans(&mut tree, root, model)?;
        emit_interfaces(&mut tree, root, model)?;
        emit_routes(&mut tree, root, model)?;
        emit_routing_protocols(&mut tree, root, model)?;
        crate::emit_platform_management_and_ext(self.platform(), model, vendor_ext, &mut tree)?;

        Ok(tree)
    }
}

fn lower_global_leaf(text: &str, model: &mut NeutralConfig) -> bool {
    if let Some(rest) = text.strip_prefix("hostname ") {
        let name = unquote(rest);
        if !name.is_empty() {
            model.system.hostname = Some(name);
            return true;
        }
    }
    if text.eq_ignore_ascii_case("ip routing") {
        model.system.ip_forwarding = Some(true);
        return true;
    }
    if text.eq_ignore_ascii_case("no ip routing") {
        model.system.ip_forwarding = Some(false);
        return true;
    }
    if text.starts_with("ip route ") {
        return lower_static_route(text, model);
    }
    if let Some(rest) = text.strip_prefix("ip default-gateway ") {
        return lower_default_gateway(rest, model);
    }
    if text.eq_ignore_ascii_case("spanning-tree") || text.starts_with("spanning-tree ") {
        return lower_spanning_tree(text, model);
    }
    if text.starts_with("trunk ") {
        return lower_trunk(text, model);
    }
    if let Some(port_spec) = text.strip_prefix("interface ") {
        let ports = expand_procurve_port_list(port_spec.trim());
        if !ports.is_empty() {
            for port in ports {
                model
                    .interfaces
                    .entry(port.clone())
                    .or_insert_with(|| NeutralInterface::new(port.clone()));
            }
            return true;
        }
    }
    lower_procurve_nac_global_leaf(text, model) || lower_procurve_nac_extra_leaf(text, model)
}

fn ensure_iface<'a>(model: &'a mut NeutralConfig, name: &str) -> &'a mut NeutralInterface {
    model
        .interfaces
        .entry(name.to_string())
        .or_insert_with(|| NeutralInterface::new(name.to_string()))
}

fn ensure_defined_iface<'a>(model: &'a mut NeutralConfig, name: &str) -> &'a mut NeutralInterface {
    ensure_iface(model, name)
}

fn for_each_port(
    model: &mut NeutralConfig,
    ports: &[String],
    mut f: impl FnMut(&mut NeutralInterface),
) {
    for port in ports {
        if let Some(iface) = model.interfaces.get_mut(port) {
            f(iface);
        }
    }
}

fn lower_procurve_nac_extra_leaf(text: &str, model: &mut NeutralConfig) -> bool {
    let Some(rest) = text.trim().strip_prefix("aaa port-access ") else {
        return false;
    };
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    let [kind, port_spec, subcmd, val] = tokens.as_slice() else {
        return false;
    };
    let is_dot1x =
        kind.eq_ignore_ascii_case("authenticator") && subcmd.eq_ignore_ascii_case("client-limit");
    let is_mab =
        kind.eq_ignore_ascii_case("mac-based") && subcmd.eq_ignore_ascii_case("addr-limit");
    if (!is_dot1x && !is_mab) || val.parse::<u16>().is_err() || !looks_like_port_spec(port_spec) {
        return false;
    }
    let ports = expand_procurve_port_list(port_spec);
    if ports.is_empty() {
        return false;
    }
    for port in ports {
        let nac = ensure_defined_iface(model, &port)
            .protocols_mut()
            .nac_policy
            .get_or_insert_with(hier_config_ir::SwitchportNacPolicy::default);
        if is_dot1x {
            nac.dot1x_enabled = true;
        } else {
            nac.mab_enabled = true;
        }
    }
    true
}

fn looks_like_port_spec(spec: &str) -> bool {
    if spec.is_empty() {
        return false;
    }
    if spec.eq_ignore_ascii_case("all") {
        return true;
    }
    spec.split(',').all(|part| {
        let tok = part.trim();
        !tok.is_empty() && tok.chars().any(|c| c.is_ascii_digit())
    })
}

fn lower_section(
    tree: &Tree,
    section_id: NodeId,
    header: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    if let Some(vlan_str) = header.strip_prefix("vlan ")
        && let Ok(vlan_id) = vlan_str.trim().parse::<u16>()
    {
        lower_vlan_section(tree, section_id, vlan_id, model, consumed);
        return;
    }
    if let Some(port_spec) = header.strip_prefix("interface ") {
        let ports = expand_procurve_port_list(port_spec.trim());
        if !ports.is_empty() {
            lower_interface_section(tree, section_id, &ports, model, consumed);
            return;
        }
    }
    if let Some(rest) = header
        .strip_prefix("ip access-list extended ")
        .or_else(|| header.strip_prefix("ip access-list standard "))
    {
        let acl_name = unquote(rest);
        if !acl_name.is_empty() {
            lower_acl_section(tree, section_id, &acl_name, false, model, consumed);
            return;
        }
    }
    if let Some(rest) = header
        .strip_prefix("ipv6 access-list extended ")
        .or_else(|| header.strip_prefix("ipv6 access-list "))
    {
        let acl_name = unquote(rest);
        if !acl_name.is_empty() {
            lower_acl_section(tree, section_id, &acl_name, true, model, consumed);
            return;
        }
    }
    if let Some(rest) = header.strip_prefix("policy user ") {
        let policy_name = unquote(rest);
        if !policy_name.is_empty() {
            lower_policy_user_section(tree, section_id, &policy_name, model, consumed);
            return;
        }
    }
    if header.eq_ignore_ascii_case("router ospf") {
        lower_ospf_section(tree, section_id, model, consumed);
        return;
    }
    if header.eq_ignore_ascii_case("router rip") {
        lower_rip_section(tree, section_id, model, consumed);
        return;
    }
    let _ = lower_procurve_nac_section(tree, section_id, header, model, consumed);
}

fn lower_vlan_section(
    tree: &Tree,
    section_id: NodeId,
    vlan_id: u16,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    model
        .switching_mut()
        .vlans
        .entry(vlan_id)
        .or_insert_with(|| NeutralVlan::new(vlan_id));
    let svi_name = format!("Vlan{vlan_id}");
    let has_static_ipv6 = tree.arena[section_id].children.iter().any(|cid| {
        tree.get(cid)
            .and_then(|c| c.text.trim().strip_prefix("ipv6 address "))
            .is_some_and(|rest| rest.trim().parse::<Ipv6Prefix>().is_ok())
    });
    let mut all_consumed = true;

    for child_id in tree.arena[section_id].children.iter() {
        let Some(child) = tree.get(child_id) else {
            continue;
        };
        if lower_vlan_section_line(
            child.text.trim(),
            vlan_id,
            &svi_name,
            has_static_ipv6,
            model,
        ) {
            consumed.mark(child_id);
        } else {
            all_consumed = false;
        }
    }

    if all_consumed {
        consumed.mark(section_id);
    }
}

fn lower_vlan_section_line(
    line: &str,
    vlan_id: u16,
    svi_name: &str,
    has_static_ipv6: bool,
    model: &mut NeutralConfig,
) -> bool {
    if let Some(rest) = line.strip_prefix("name ") {
        if let Some(v) = model.switching_mut().vlans.get_mut(&vlan_id) {
            v.name = Some(unquote(rest));
        }
        true
    } else if line.eq_ignore_ascii_case("voice") {
        if let Some(v) = model.switching_mut().vlans.get_mut(&vlan_id) {
            v.extensions_mut().voice = true;
        }
        true
    } else if lower_vlan_ip_address(line, svi_name, has_static_ipv6, model) {
        true
    } else if let Some(rest) = line.strip_prefix("untagged ") {
        for port in expand_procurve_port_list(rest) {
            assign_untagged_vlan(model, &port, vlan_id);
        }
        true
    } else if let Some(rest) = line.strip_prefix("tagged ") {
        for port in expand_procurve_port_list(rest) {
            assign_tagged_vlan(model, &port, vlan_id);
        }
        true
    } else if let Some(rest) = line.strip_prefix("ip access-group ") {
        apply_acl_attachment(model, svi_name, rest, false)
    } else if let Some(rest) = line.strip_prefix("ipv6 access-group ") {
        apply_acl_attachment(model, svi_name, rest, true)
    } else if let Some(rest) = line.strip_prefix("ip ospf ") {
        lower_vlan_ospf(model, rest)
    } else {
        false
    }
}

fn lower_vlan_ip_address(
    line: &str,
    svi_name: &str,
    has_static_ipv6: bool,
    model: &mut NeutralConfig,
) -> bool {
    if let Some(rest) = line.strip_prefix("ip address ") {
        let tokens: Vec<&str> = rest.split_whitespace().collect();
        if let Some((pfx, _)) = parse_ipv4_prefix_tokens(&tokens) {
            let svi = ensure_iface(model, svi_name);
            if !svi.ipv4_addresses().contains(&pfx) {
                svi.l3_mut().ipv4_addresses.push(pfx);
            }
            return true;
        }
        return false;
    }
    if line.eq_ignore_ascii_case("no ip address") {
        return true;
    }
    if let Some(rest) = line.strip_prefix("ipv6 address ") {
        let trimmed = rest.trim();
        if let Ok(pfx) = trimmed.parse::<Ipv6Prefix>() {
            let svi = ensure_iface(model, svi_name);
            if !svi.ipv6_addresses().contains(&pfx) {
                svi.l3_mut().ipv6_addresses.push(pfx);
            }
            return true;
        }
        if let Some(dhcp_rest) = trimmed.strip_prefix("dhcp") {
            let mode = dhcp_rest.trim();
            if mode.is_empty()
                || mode.eq_ignore_ascii_case("full")
                || mode.eq_ignore_ascii_case("rapid-commit")
            {
                ensure_iface(model, svi_name).services_mut().ipv6_dhcp_mode =
                    Some(mode.to_ascii_lowercase());
                return true;
            }
        }
        return false;
    }
    if line.eq_ignore_ascii_case("ipv6 enable") {
        if !has_static_ipv6 {
            ensure_iface(model, svi_name).services_mut().ipv6_enabled = true;
        }
        return true;
    }
    false
}

fn lower_children_all(
    tree: &Tree,
    section_id: NodeId,
    consumed: &mut ConsumedNodes,
    mut f: impl FnMut(&str) -> bool,
) {
    let mut all_consumed = true;
    for child_id in tree.arena[section_id].children.iter() {
        let Some(child) = tree.get(child_id) else {
            continue;
        };
        if f(child.text.trim()) {
            consumed.mark(child_id);
        } else {
            all_consumed = false;
        }
    }
    if all_consumed {
        consumed.mark(section_id);
    }
}

#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
fn lower_interface_section(
    tree: &Tree,
    section_id: NodeId,
    ports: &[String],
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    for port in ports {
        let _ = ensure_defined_iface(model, port);
    }
    lower_children_all(tree, section_id, consumed, |line| {
        if let Some(rest) = line.strip_prefix("name ") {
            let desc = unquote(rest);
            for_each_port(model, ports, |i| i.set_description(desc.clone()));
            true
        } else if line.eq_ignore_ascii_case("disable") || line.eq_ignore_ascii_case("enable") {
            let en = line.eq_ignore_ascii_case("enable");
            for_each_port(model, ports, |i| i.enabled = Some(en));
            true
        } else if let Some(rest) = line.strip_prefix("ip address ") {
            let tokens: Vec<&str> = rest.split_whitespace().collect();
            parse_ipv4_prefix_tokens(&tokens).is_some_and(|(pfx, _)| {
                for_each_port(model, ports, |i| {
                    crate::codec_util::push_unique(&mut i.l3_mut().ipv4_addresses, pfx);
                });
                true
            })
        } else if line.eq_ignore_ascii_case("qinq port-type customer-network")
            || line.eq_ignore_ascii_case("switchport mode dot1q-tunnel")
        {
            for_each_port(model, ports, |i| {
                i.l2_mut().mode = Some(SwitchportMode::Dot1qTunnel);
            });
            true
        } else if let Some(rest) = line.strip_prefix("untagged vlan ") {
            rest.trim().parse::<u16>().is_ok_and(|vid| {
                for port in ports {
                    assign_untagged_vlan(model, port, vid);
                }
                true
            })
        } else if let Some(rest) = line.strip_prefix("tagged vlan ") {
            let mut ok = false;
            for tok in rest.split([',', ' ']) {
                if let Ok(vid) = tok.trim().parse::<u16>() {
                    for port in ports {
                        assign_tagged_vlan(model, port, vid);
                    }
                    ok = true;
                }
            }
            ok
        } else if line.eq_ignore_ascii_case("no power-over-ethernet")
            || line.eq_ignore_ascii_case("power-over-ethernet")
        {
            let poe = !line.to_ascii_lowercase().starts_with("no ");
            for_each_port(model, ports, |i| i.services_mut().poe_enabled = Some(poe));
            true
        } else if let Some(rest) = line.strip_prefix("ip access-group ") {
            ports
                .iter()
                .all(|port| apply_acl_attachment(model, port, rest, false))
        } else if let Some(rest) = line.strip_prefix("ipv6 access-group ") {
            ports
                .iter()
                .all(|port| apply_acl_attachment(model, port, rest, true))
        } else {
            false
        }
    });
}

fn assign_untagged_vlan(model: &mut NeutralConfig, port: &str, vlan_id: u16) {
    let l2 = ensure_iface(model, port).l2_mut();
    if l2.mode == Some(SwitchportMode::Trunk) {
        l2.native_vlan = Some(vlan_id);
        l2.allowed_vlans.insert(vlan_id);
    } else {
        if l2.mode != Some(SwitchportMode::Dot1qTunnel) {
            l2.mode = Some(SwitchportMode::Access);
        }
        l2.access_vlan = Some(vlan_id);
    }
}

fn assign_tagged_vlan(model: &mut NeutralConfig, port: &str, vlan_id: u16) {
    let l2 = ensure_iface(model, port).l2_mut();
    if l2.mode == Some(SwitchportMode::Access)
        && let Some(prev) = l2.access_vlan.take()
    {
        l2.native_vlan = Some(prev);
        l2.allowed_vlans.insert(prev);
    }
    l2.mode = Some(SwitchportMode::Trunk);
    l2.allowed_vlans.insert(vlan_id);
}

fn apply_acl_attachment(
    model: &mut NeutralConfig,
    iface_name: &str,
    rest: &str,
    is_v6: bool,
) -> bool {
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    if tokens.len() < 2 {
        return false;
    }
    let dir = tokens.last().copied().unwrap_or_default();
    let acl_name = unquote(&tokens[..tokens.len() - 1].join(" "));
    if acl_name.is_empty() {
        return false;
    }
    let iface = model
        .interfaces
        .entry(iface_name.to_string())
        .or_insert_with(|| NeutralInterface::new(iface_name.to_string()));
    match dir.to_ascii_lowercase().as_str() {
        "in" | "vlan-in" | "vlan" => {
            if is_v6 {
                iface.security_mut().ingress_ipv6_acl = Some(acl_name);
            } else {
                iface.security_mut().ingress_ipv4_acl = Some(acl_name);
            }
            true
        }
        "out" => {
            if is_v6 {
                iface.security_mut().egress_ipv6_acl = Some(acl_name);
            } else {
                iface.security_mut().egress_ipv4_acl = Some(acl_name);
            }
            true
        }
        _ => false,
    }
}

fn lower_default_gateway(rest: &str, model: &mut NeutralConfig) -> bool {
    let Ok(gw) = rest.trim().parse::<Ipv4Addr>() else {
        return false;
    };
    let Ok(prefix) = Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0) else {
        return false;
    };
    model.routing_mut().static_routes.push(StaticRoute {
        vrf: DEFAULT_VRF.to_string(),
        prefix: IpPrefix::V4(prefix),
        next_hop: StaticRouteNextHop::Ip {
            address: IpAddr::V4(gw),
        },
        admin_distance: None,
        tag: None,
        track_id: None,
        as_path: Vec::new(),
        color: None,
        color2: None,
        no_resolve: false,
    });
    true
}

fn lower_static_route(text: &str, model: &mut NeutralConfig) -> bool {
    let tokens: Vec<&str> = text
        .strip_prefix("ip route ")
        .unwrap_or_default()
        .split_whitespace()
        .collect();
    let Some((prefix, used)) = parse_ipv4_prefix_tokens(&tokens) else {
        return false;
    };
    let rest = &tokens[used..];
    if rest.is_empty() {
        return false;
    }

    let (next_hop, mut idx) = if let Ok(nh_ip) = rest[0].parse::<Ipv4Addr>() {
        (
            StaticRouteNextHop::Ip {
                address: IpAddr::V4(nh_ip),
            },
            1,
        )
    } else if rest[0].eq_ignore_ascii_case("reject") || rest[0].eq_ignore_ascii_case("blackhole") {
        (StaticRouteNextHop::Discard, 1)
    } else if rest[0].eq_ignore_ascii_case("vlan") && rest.len() >= 2 {
        (
            StaticRouteNextHop::Interface {
                interface: format!("Vlan{}", rest[1]),
            },
            2,
        )
    } else {
        (
            StaticRouteNextHop::Interface {
                interface: rest[0].to_string(),
            },
            1,
        )
    };

    let mut admin_distance: Option<u8> = None;
    while idx < rest.len() {
        if rest[idx].eq_ignore_ascii_case("distance") && idx + 1 < rest.len() {
            admin_distance = rest[idx + 1].parse::<u8>().ok();
            idx += 2;
        } else if rest[idx].eq_ignore_ascii_case("metric") && idx + 1 < rest.len() {
            idx += 2;
        } else {
            idx += 1;
        }
    }

    model.routing_mut().static_routes.push(StaticRoute {
        vrf: DEFAULT_VRF.to_string(),
        prefix: IpPrefix::V4(prefix),
        next_hop,
        admin_distance,
        tag: None,
        track_id: None,
        as_path: Vec::new(),
        color: None,
        color2: None,
        no_resolve: false,
    });
    true
}

#[allow(clippy::cognitive_complexity)]
fn lower_spanning_tree(text: &str, model: &mut NeutralConfig) -> bool {
    fn ensure_stp(m: &mut NeutralConfig, mode: StpMode) -> &mut StpConfig {
        m.switching_mut()
            .stp
            .get_or_insert_with(|| StpConfig::new(mode))
    }
    let tokens: Vec<&str> = text.split_whitespace().collect();
    if tokens.len() == 1 {
        ensure_stp(model, StpMode::RapidPvst);
        return true;
    }
    match tokens[1].to_ascii_lowercase().as_str() {
        "mode" if tokens.len() >= 3 => {
            let mode = match tokens[2].to_ascii_lowercase().as_str() {
                "rapid-pvst" | "rapid-pvst+" | "rstp" => StpMode::RapidPvst,
                "mstp" | "mst" => StpMode::Mstp,
                "pvst" | "stp" => StpMode::Pvst,
                _ => return false,
            };
            ensure_stp(model, mode).mode = mode;
            true
        }
        "force-version" if tokens.len() >= 3 => {
            let mode = if tokens[2].starts_with("mstp") {
                StpMode::Mstp
            } else if tokens[2].starts_with("rstp") {
                StpMode::RapidPvst
            } else {
                StpMode::Pvst
            };
            ensure_stp(model, StpMode::RapidPvst).mode = mode;
            true
        }
        "priority" if tokens.len() >= 3 => tokens[2].parse::<u16>().is_ok_and(|prio| {
            ensure_stp(model, StpMode::RapidPvst).bridge_priority =
                Some(if prio <= 15 { prio * 4096 } else { prio });
            true
        }),
        "vlan"
            if tokens.len() >= 5
                && tokens[3].eq_ignore_ascii_case("priority")
                && let (Ok(vid), Ok(prio)) =
                    (tokens[2].parse::<u16>(), tokens[4].parse::<u16>()) =>
        {
            ensure_stp(model, StpMode::RapidPvst)
                .vlan_priorities
                .insert(vid, if prio <= 15 { prio * 4096 } else { prio });
            true
        }
        "bpdu-protection-timeout" if tokens.len() >= 3 => {
            tokens[2].parse::<u16>().is_ok_and(|secs| {
                ensure_stp(model, StpMode::RapidPvst).bpdu_protection_timeout_secs = Some(secs);
                true
            })
        }
        port_tok => {
            if !looks_like_port_spec(port_tok) || tokens.len() < 3 {
                return false;
            }
            let ports = expand_procurve_port_list(port_tok);
            let Some(parsed) = parse_procurve_stp_port_attrs(&tokens[2..]) else {
                return false;
            };
            if ports.is_empty() {
                return false;
            }
            ensure_stp(model, StpMode::RapidPvst);
            for port in ports {
                let iface = model
                    .interfaces
                    .entry(port.clone())
                    .or_insert_with(|| NeutralInterface::new(port));
                let cfg = iface
                    .protocols_mut()
                    .stp
                    .get_or_insert_with(StpInterfaceConfig::default);
                if parsed.cost.is_some() {
                    cfg.cost = parsed.cost;
                }
                if parsed.port_priority.is_some() {
                    cfg.port_priority = parsed.port_priority;
                }
                cfg.portfast |= parsed.portfast;
                cfg.bpdu_guard |= parsed.bpdu_guard;
                cfg.bpdu_filter |= parsed.bpdu_filter;
                cfg.root_guard |= parsed.root_guard;
            }
            true
        }
    }
}

fn parse_procurve_stp_port_attrs(tokens: &[&str]) -> Option<StpInterfaceConfig> {
    if tokens.is_empty() {
        return None;
    }
    let mut cfg = StpInterfaceConfig::default();
    let mut idx = 0;
    while idx < tokens.len() {
        match tokens[idx].to_ascii_lowercase().as_str() {
            "path-cost" if idx + 1 < tokens.len() => {
                cfg.cost = Some(tokens[idx + 1].parse::<u32>().ok()?);
                idx += 2;
            }
            "priority" if idx + 1 < tokens.len() => {
                cfg.port_priority = Some(tokens[idx + 1].parse::<u8>().ok()?);
                idx += 2;
            }
            "admin-edge-port" => {
                cfg.portfast = true;
                idx += 1;
            }
            "bpdu-protection" => {
                cfg.bpdu_guard = true;
                idx += 1;
            }
            "bpdu-filter" => {
                cfg.bpdu_filter = true;
                idx += 1;
            }
            "root-guard" => {
                cfg.root_guard = true;
                idx += 1;
            }
            _ => return None,
        }
    }
    Some(cfg)
}

fn lower_trunk(text: &str, model: &mut NeutralConfig) -> bool {
    let tokens: Vec<&str> = text.split_whitespace().collect();
    if tokens.len() < 3 {
        return false;
    }
    let members = expand_procurve_port_list(tokens[1]);
    let lag_name = tokens[2].to_string();
    model
        .interfaces
        .entry(lag_name.clone())
        .or_insert_with(|| NeutralInterface::new(lag_name.clone()));
    for member in members {
        let iface = model
            .interfaces
            .entry(member.clone())
            .or_insert_with(|| NeutralInterface::new(member));
        iface.set_bundle_id(lag_name.clone());
    }
    true
}

fn lower_acl_section(
    tree: &Tree,
    section_id: NodeId,
    acl_name: &str,
    is_v6: bool,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let mut auto_seq: u32 = 10;
    let mut v4_lines = Vec::new();
    let mut v6_lines = Vec::new();
    for child_id in tree.arena[section_id].children.iter() {
        let Some(child) = tree.get(child_id) else {
            continue;
        };
        if is_v6 {
            if let Some(acl_line) = parse_procurve_ipv6_acl_line(child.text.trim(), auto_seq) {
                auto_seq = acl_line.sequence.unwrap_or(auto_seq).saturating_add(10);
                v6_lines.push(acl_line);
                consumed.mark(child_id);
            }
        } else if let Some(acl_line) = parse_procurve_acl_line(child.text.trim(), auto_seq) {
            auto_seq = acl_line.sequence.unwrap_or(auto_seq).saturating_add(10);
            v4_lines.push(acl_line);
            consumed.mark(child_id);
        }
    }
    let has_lines = if is_v6 {
        !v6_lines.is_empty()
    } else {
        !v4_lines.is_empty()
    };
    if has_lines {
        let kind = if is_v6 {
            model.security_mut().ipv6_acls.insert(
                acl_name.to_string(),
                Ipv6AccessList {
                    name: acl_name.to_string(),
                    lines: v6_lines,
                },
            );
            StructureKind::Ipv6Acl
        } else {
            model.security_mut().ipv4_acls.insert(
                acl_name.to_string(),
                IpAccessList {
                    name: acl_name.to_string(),
                    lines: v4_lines,
                },
            );
            StructureKind::Ipv4Acl
        };
        consumed.record_definition(StructureId::new(kind, acl_name), section_id);
        consumed.mark(section_id);
    }
}

fn parse_procurve_port(tok: &str) -> Option<u16> {
    if let Ok(p) = tok.parse::<u16>() {
        return Some(p);
    }
    match tok.to_ascii_lowercase().as_str() {
        "ftp-data" => Some(20),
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
    }
}

fn parse_procurve_port_clause(tokens: &[&str]) -> Option<(PortRange, usize)> {
    let op = tokens.first()?.to_ascii_lowercase();
    match op.as_str() {
        "eq" if tokens.len() >= 2 => {
            let port = parse_procurve_port(tokens[1])?;
            Some((PortRange::new(port, port).ok()?, 2))
        }
        "range" if tokens.len() >= 3 => {
            let start = parse_procurve_port(tokens[1])?;
            let end = parse_procurve_port(tokens[2])?;
            Some((PortRange::new(start, end).ok()?, 3))
        }
        "lt" if tokens.len() >= 2 => {
            let port = parse_procurve_port(tokens[1])?;
            if port == 0 {
                return None;
            }
            Some((PortRange::new(0, port - 1).ok()?, 2))
        }
        "gt" if tokens.len() >= 2 => {
            let port = parse_procurve_port(tokens[1])?;
            if port == u16::MAX {
                return None;
            }
            Some((PortRange::new(port + 1, u16::MAX).ok()?, 2))
        }
        _ => None,
    }
}

fn parse_procurve_protocol(tok: &str, is_v6: bool) -> Option<IpProtocol> {
    match tok.to_ascii_lowercase().as_str() {
        "ip" if !is_v6 => Some(IpProtocol::Any),
        "ipv6" if is_v6 => Some(IpProtocol::Any),
        "tcp" => Some(IpProtocol::Tcp),
        "udp" => Some(IpProtocol::Udp),
        "icmp" if !is_v6 => Some(IpProtocol::Icmp),
        "icmp" | "icmpv6" if is_v6 => Some(IpProtocol::Icmpv6),
        "igmp" => Some(IpProtocol::Igmp),
        "gre" => Some(IpProtocol::Gre),
        "esp" => Some(IpProtocol::Esp),
        "ah" => Some(IpProtocol::Ah),
        "ospf" => Some(IpProtocol::Ospf),
        other => other.parse::<u8>().ok().map(IpProtocol::Number),
    }
}

macro_rules! parse_procurve_acl_impl {
    ($line:expr, $default_seq:expr, $is_v6:expr, $parse_addr:ident, $ty:ident, $blank:ident) => {{
        let tokens: Vec<&str> = $line.split_whitespace().collect();
        if tokens.len() < 2 {
            return None;
        }
        let (seq, idx) = if let Ok(s) = tokens[0].parse::<u32>() {
            (s, 1)
        } else {
            ($default_seq, 0)
        };
        let action = match tokens.get(idx)?.to_ascii_lowercase().as_str() {
            "permit" => AclAction::Permit,
            "deny" => AclAction::Deny,
            _ => return None,
        };
        let proto_tok = tokens.get(idx + 1)?;
        let (protocol, mut cursor) = match parse_procurve_protocol(proto_tok, $is_v6) {
            Some(proto) => (proto, idx + 2),
            None => (IpProtocol::Any, idx + 1),
        };

        let (src_prefix, src_used) = $parse_addr(&tokens[cursor..])?;
        cursor += src_used;

        let mut src_ports = Vec::new();
        if cursor < tokens.len()
            && let Some((range, used)) = parse_procurve_port_clause(&tokens[cursor..])
        {
            src_ports.push(range);
            cursor += used;
        }

        let (dst_prefix, dst_used) = if cursor < tokens.len() {
            $parse_addr(&tokens[cursor..]).unwrap_or((None, 0))
        } else {
            (None, 0)
        };
        cursor += dst_used;

        let mut dst_ports = Vec::new();
        if cursor < tokens.len()
            && let Some((range, used)) = parse_procurve_port_clause(&tokens[cursor..])
        {
            dst_ports.push(range);
            cursor += used;
        }

        let mut log = false;
        while cursor < tokens.len() {
            if tokens[cursor].eq_ignore_ascii_case("log") {
                log = true;
                cursor += 1;
            } else {
                return None;
            }
        }

        Some($ty {
            src_prefix,
            dst_prefix,
            src_ports,
            dst_ports,
            log,
            ..crate::codec_util::$blank(Some(seq), action, protocol)
        })
    }};
}

fn parse_procurve_acl_line(line: &str, default_seq: u32) -> Option<AclLine> {
    parse_procurve_acl_impl!(
        line,
        default_seq,
        false,
        parse_acl_addr,
        AclLine,
        blank_acl_line
    )
}

fn parse_acl_addr(tokens: &[&str]) -> Option<(Option<Ipv4Prefix>, usize)> {
    let first = *tokens.first()?;
    if first.eq_ignore_ascii_case("any") {
        return Some((None, 1));
    }
    if first.eq_ignore_ascii_case("host") && tokens.len() >= 2 {
        let ip = tokens[1].parse::<Ipv4Addr>().ok()?;
        let pfx = Ipv4Prefix::new(ip, 32).ok()?;
        return Some((Some(pfx), 2));
    }
    if first.contains('/') {
        let pfx = first.parse::<Ipv4Prefix>().ok()?;
        return Some((Some(pfx), 1));
    }
    if let Ok(ip) = first.parse::<Ipv4Addr>() {
        if tokens.len() >= 2
            && let Ok(mask_or_wc) = tokens[1].parse::<Ipv4Addr>()
            && let Some(plen) =
                mask_to_prefix_len(mask_or_wc).or_else(|| wildcard_to_prefix_len(mask_or_wc))
        {
            let pfx = Ipv4Prefix::new(ip, plen).ok()?;
            return Some((Some(pfx), 2));
        }
        let pfx = Ipv4Prefix::new(ip, 32).ok()?;
        return Some((Some(pfx), 1));
    }
    None
}

fn parse_procurve_ipv6_acl_line(line: &str, default_seq: u32) -> Option<Ipv6AclLine> {
    parse_procurve_acl_impl!(
        line,
        default_seq,
        true,
        parse_ipv6_acl_addr,
        Ipv6AclLine,
        blank_ipv6_acl_line
    )
}

fn parse_ipv6_acl_addr(tokens: &[&str]) -> Option<(Option<Ipv6Prefix>, usize)> {
    let first = *tokens.first()?;
    if first.eq_ignore_ascii_case("any") {
        return Some((None, 1));
    }
    if first.eq_ignore_ascii_case("host") && tokens.len() >= 2 {
        let ip = tokens[1].parse::<Ipv6Addr>().ok()?;
        let pfx = Ipv6Prefix::new(ip, 128).ok()?;
        return Some((Some(pfx), 2));
    }
    if first.contains('/') {
        let pfx = first.parse::<Ipv6Prefix>().ok()?;
        return Some((Some(pfx), 1));
    }
    if let Ok(ip) = first.parse::<Ipv6Addr>() {
        let pfx = Ipv6Prefix::new(ip, 128).ok()?;
        return Some((Some(pfx), 1));
    }
    None
}

fn lower_policy_user_section(
    tree: &Tree,
    section_id: NodeId,
    policy_name: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let mut rules = Vec::new();
    let mut all_consumed = true;
    let mut auto_seq = 10_u32;

    for child_id in tree.arena[section_id].children.iter() {
        let Some(child) = tree.get(child_id) else {
            continue;
        };
        if let Some((seq, canonical_rule)) =
            parse_procurve_policy_user_line(child.text.trim(), auto_seq)
        {
            auto_seq = seq.saturating_add(10);
            rules.push(canonical_rule);
            consumed.mark(child_id);
        } else {
            all_consumed = false;
        }
    }

    consumed.record_definition(
        StructureId::new(StructureKind::NacUserRole, policy_name),
        section_id,
    );
    let role = model
        .services_mut()
        .nac_user_roles
        .entry(policy_name.to_string())
        .or_insert_with(|| NacUserRole::new(policy_name));
    if !rules.is_empty() {
        role.policy = Some(rules.join("; "));
    }
    if all_consumed {
        consumed.mark(section_id);
    }
}

fn parse_procurve_policy_user_line(line: &str, default_seq: u32) -> Option<(u32, String)> {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    if tokens.len() < 5 {
        return None;
    }
    let (seq, idx) = if let Ok(s) = tokens[0].parse::<u32>() {
        (s, 1)
    } else {
        (default_seq, 0)
    };
    if !tokens.get(idx)?.eq_ignore_ascii_case("class") {
        return None;
    }
    let family = tokens.get(idx + 1)?.to_ascii_lowercase();
    if family != "ipv4" && family != "ipv6" {
        return None;
    }
    let action_pos = tokens
        .iter()
        .enumerate()
        .skip(idx + 3)
        .find(|(_, tok)| tok.eq_ignore_ascii_case("action"))
        .map(|(pos, _)| pos)?;
    let action_tokens = tokens.get(action_pos + 1..)?;
    if action_tokens.is_empty() {
        return None;
    }
    let cls_raw = tokens[idx + 2..action_pos].join(" ");
    let cls = unquote(&cls_raw);
    if cls.is_empty() {
        return None;
    }
    let action = match action_tokens {
        [act] if act.eq_ignore_ascii_case("permit") || act.eq_ignore_ascii_case("deny") => {
            act.to_ascii_lowercase()
        }
        [act, target] if act.eq_ignore_ascii_case("redirect") && !target.is_empty() => {
            format!("redirect {}", target.to_ascii_lowercase())
        }
        _ => return None,
    };
    Some((seq, format!("{seq} class {family} {cls} action {action}")))
}

fn ensure_default_ospf(model: &mut NeutralConfig) -> &mut OspfProcess {
    if model.routing.ospf_processes.is_empty() {
        model
            .routing_mut()
            .ospf_processes
            .push(OspfProcess::new("1"));
    }
    &mut model.routing_mut().ospf_processes[0]
}

fn lower_vlan_ospf(model: &mut NeutralConfig, rest: &str) -> bool {
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    if tokens.len() < 3 || !tokens[1].eq_ignore_ascii_case("area") {
        return false;
    }
    let Ok(ip) = tokens[0].parse::<Ipv4Addr>() else {
        return false;
    };
    let Some(area_id) = parse_ospf_area(tokens[2]) else {
        return false;
    };
    let Ok(prefix) = Ipv4Prefix::new(ip, 32) else {
        return false;
    };
    let proc = ensure_default_ospf(model);
    proc.areas.entry(area_id).or_insert_with(|| OspfArea {
        id: area_id,
        stub: false,
        nssa: false,
    });
    proc.networks.push(OspfNetwork {
        prefix,
        area: area_id,
    });
    true
}

fn lower_ospf_section(
    tree: &Tree,
    section_id: NodeId,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let proc = ensure_default_ospf(model);
    lower_children_all(tree, section_id, consumed, |line| {
        if line.eq_ignore_ascii_case("enable") {
            true
        } else if let Some(rest) = line.strip_prefix("area ") {
            let area_tok = rest.split_whitespace().next().unwrap_or_default();
            parse_ospf_area(area_tok)
                .map(|area_id| {
                    proc.areas.entry(area_id).or_insert(OspfArea {
                        id: area_id,
                        stub: false,
                        nssa: false,
                    });
                })
                .is_some()
        } else if let Some(rest) = line.strip_prefix("router-id ") {
            rest.trim()
                .parse::<Ipv4Addr>()
                .map(|rid| proc.router_id = Some(rid))
                .is_ok()
        } else {
            false
        }
    });
}

fn lower_rip_section(
    tree: &Tree,
    section_id: NodeId,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    if model.routing.rip_processes.is_empty() {
        model.routing_mut().rip_processes.push(RipProcess::new());
    }
    let proc = &mut model.routing_mut().rip_processes[0];
    lower_children_all(tree, section_id, consumed, |line| {
        if line.eq_ignore_ascii_case("enable") {
            true
        } else if let Some(rest) = line.strip_prefix("network ") {
            rest.trim()
                .parse::<Ipv4Prefix>()
                .map(|pfx| proc.networks.push(pfx))
                .is_ok()
        } else {
            false
        }
    });
}

// ---------------------------------------------------------------------------
// Emission helpers
// ---------------------------------------------------------------------------

fn emit_stp(tree: &mut Tree, root: NodeId, model: &NeutralConfig) -> Result<(), RenderError> {
    let Some(stp) = model.stp() else {
        return Ok(());
    };
    let mut e = ios_family::Emitter::new(tree, false);
    e.line(root, "spanning-tree")?;
    let force_ver = match stp.mode {
        StpMode::Mstp => "mstp-operation",
        StpMode::RapidPvst => "rstp-operation",
        StpMode::Pvst | StpMode::Disabled => "stp-operation",
    };
    e.line(root, &format!("spanning-tree force-version {force_ver}"))?;
    e.opt(
        root,
        stp.bridge_priority.map(|p| p / 4096),
        "spanning-tree priority",
    )?;
    for (vid, prio) in &stp.vlan_priorities {
        e.line(
            root,
            &format!("spanning-tree vlan {vid} priority {}", prio / 4096),
        )?;
    }
    e.opt(
        root,
        stp.bpdu_protection_timeout_secs,
        "spanning-tree bpdu-protection-timeout",
    )?;
    for (port, iface) in &model.interfaces {
        let Some(cfg) = iface.stp() else {
            continue;
        };
        e.opt_fmt(root, cfg.cost, |c| {
            format!("spanning-tree {port} path-cost {c}")
        })?;
        e.opt_fmt(root, cfg.port_priority, |p| {
            format!("spanning-tree {port} priority {p}")
        })?;
        for (cond, kw) in [
            (cfg.portfast, "admin-edge-port"),
            (cfg.bpdu_guard, "bpdu-protection"),
            (cfg.bpdu_filter, "bpdu-filter"),
            (cfg.root_guard, "root-guard"),
        ] {
            if cond {
                e.line(root, &format!("spanning-tree {port} {kw}"))?;
            }
        }
    }
    Ok(())
}

fn format_procurve_port_clause(ports: &[PortRange]) -> String {
    ports.first().map_or_else(String::new, |r| {
        if r.start() == r.end() {
            format!(" eq {}", r.start())
        } else {
            format!(" range {} {}", r.start(), r.end())
        }
    })
}

fn format_procurve_protocol(protocol: IpProtocol, is_v6: bool) -> String {
    match protocol {
        IpProtocol::Any if is_v6 => "ipv6".to_string(),
        IpProtocol::Any => "ip".to_string(),
        other => other.to_string(),
    }
}

macro_rules! emit_procurve_acl_list {
    ($tree:expr, $root:expr, $acls:expr, $hdr_fmt:literal, $is_v6:expr, $fmt_addr:expr) => {{
        for acl in $acls
            .into_iter()
            .flat_map(hier_config_ir::CatalogMap::values)
        {
            let hdr = ios_family::add_line_f($tree, $root, &format!($hdr_fmt, acl.name))?;
            for (idx, line) in acl.lines.iter().enumerate() {
                let seq = line
                    .sequence
                    .unwrap_or_else(|| u32::try_from((idx + 1) * 10).unwrap_or(u32::MAX));
                let act = match line.action {
                    AclAction::Permit => "permit",
                    AclAction::Deny => "deny",
                };
                let proto = format_procurve_protocol(line.protocol, $is_v6);
                let src = $fmt_addr(line.src_prefix);
                let sp = format_procurve_port_clause(&line.src_ports);
                let dst = $fmt_addr(line.dst_prefix);
                let dp = format_procurve_port_clause(&line.dst_ports);
                let log_sfx = if line.log { " log" } else { "" };
                ios_family::add_line_f(
                    $tree,
                    hdr,
                    &format!("{seq} {act} {proto} {src}{sp} {dst}{dp}{log_sfx}"),
                )?;
            }
        }
    }};
}

fn emit_acls(tree: &mut Tree, root: NodeId, model: &NeutralConfig) -> Result<(), RenderError> {
    emit_procurve_acl_list!(
        tree,
        root,
        model.ipv4_acls(),
        "ip access-list extended \"{}\"",
        false,
        |p: Option<Ipv4Prefix>| p.map_or_else(
            || "any".to_string(),
            |p| {
                let (ip, mask) = format_ipv4_mask(p);
                format!("{ip} {mask}")
            }
        )
    );
    emit_procurve_acl_list!(
        tree,
        root,
        model.ipv6_acls(),
        "ipv6 access-list \"{}\"",
        true,
        |p: Option<Ipv6Prefix>| p.map_or_else(|| "any".to_string(), |p| p.to_string())
    );
    Ok(())
}

fn emit_iface_acls(
    tree: &mut Tree,
    parent: NodeId,
    iface: &NeutralInterface,
) -> Result<(), RenderError> {
    for (cmd, dir, acl) in [
        ("ip access-group", "in", iface.ingress_ipv4_acl()),
        ("ip access-group", "out", iface.egress_ipv4_acl()),
        ("ipv6 access-group", "in", iface.ingress_ipv6_acl()),
        ("ipv6 access-group", "out", iface.egress_ipv6_acl()),
    ] {
        if let Some(acl) = acl {
            ios_family::add_line_f(tree, parent, &format!("{cmd} \"{acl}\" {dir}"))?;
        }
    }
    Ok(())
}

fn emit_vlans(tree: &mut Tree, root: NodeId, model: &NeutralConfig) -> Result<(), RenderError> {
    for (vid, vlan) in model.vlans().into_iter().flatten() {
        let vh = ios_family::add_line_f(tree, root, &format!("vlan {vid}"))?;
        if let Some(name) = &vlan.name {
            ios_family::add_line_f(tree, vh, &format!("name \"{name}\""))?;
        }
        if vlan.extensions.as_deref().is_some_and(|e| e.voice) {
            ios_family::add_line_f(tree, vh, "voice")?;
        }
        let svi_name = format!("Vlan{vid}");
        if let Some(svi) = model.interfaces.get(&svi_name) {
            for pfx in svi.ipv4_addresses() {
                let (ip, mask) = format_ipv4_mask(*pfx);
                ios_family::add_line_f(tree, vh, &format!("ip address {ip} {mask}"))?;
            }
            let svc_v6_en = svi.services().is_some_and(|s| s.ipv6_enabled);
            if !svi.ipv6_addresses().is_empty() || svc_v6_en {
                tree.add_child(vh, "ipv6 enable", false, false)?;
                for pfx in svi.ipv6_addresses() {
                    ios_family::add_line_f(tree, vh, &format!("ipv6 address {pfx}"))?;
                }
            }
            if let Some(mode) = svi.services().and_then(|s| s.ipv6_dhcp_mode.as_deref()) {
                let cmd = if mode.is_empty() {
                    "ipv6 address dhcp".to_string()
                } else {
                    format!("ipv6 address dhcp {mode}")
                };
                ios_family::add_line_f(tree, vh, &cmd)?;
            }
            emit_iface_acls(tree, vh, svi)?;
        }
    }
    Ok(())
}

fn emit_interfaces(
    tree: &mut Tree,
    root: NodeId,
    model: &NeutralConfig,
) -> Result<(), RenderError> {
    let emitted_svis: BTreeSet<String> = model
        .vlans()
        .into_iter()
        .flat_map(std::collections::BTreeMap::keys)
        .map(|vid| format!("Vlan{vid}"))
        .collect();

    for iface in model.interfaces.values() {
        if emitted_svis.contains(iface.name.as_str()) {
            continue;
        }
        let ih = ios_family::add_line_f(tree, root, &format!("interface {}", iface.name))?;
        if let Some(desc) = &iface.description {
            ios_family::add_line_f(tree, ih, &format!("name \"{desc}\""))?;
        }
        for pfx in iface.ipv4_addresses() {
            let (ip, mask) = format_ipv4_mask(*pfx);
            ios_family::add_line_f(tree, ih, &format!("ip address {ip} {mask}"))?;
        }
        if iface.switchport_mode() == Some(SwitchportMode::Dot1qTunnel) {
            ios_family::add_line_f(tree, ih, "qinq port-type customer-network")?;
        }
        if let Some(vid) = iface.access_vlan().or_else(|| iface.native_vlan()) {
            ios_family::add_line_f(tree, ih, &format!("untagged vlan {vid}"))?;
        }
        for vid in iface.allowed_vlans().into_iter().flatten() {
            if Some(vid) != iface.native_vlan() {
                ios_family::add_line_f(tree, ih, &format!("tagged vlan {vid}"))?;
            }
        }
        emit_iface_acls(tree, ih, iface)?;
        if let Some(svc) = iface.services() {
            match svc.poe_enabled {
                Some(false) => {
                    tree.add_child(ih, "no power-over-ethernet", false, false)?;
                }
                Some(true) => {
                    tree.add_child(ih, "power-over-ethernet", false, false)?;
                }
                None => {}
            }
        }
        if !iface.is_enabled() {
            ios_family::add_line_f(tree, ih, "disable")?;
        }
    }
    Ok(())
}

fn emit_routes(tree: &mut Tree, root: NodeId, model: &NeutralConfig) -> Result<(), RenderError> {
    for route in &model.routing.static_routes {
        let IpPrefix::V4(v4_pfx) = route.prefix else {
            continue;
        };
        let (ip, mask) = format_ipv4_mask(v4_pfx);
        let nh = match &route.next_hop {
            StaticRouteNextHop::Ip { address }
            | StaticRouteNextHop::InterfaceAndIp { address, .. } => address.to_string(),
            StaticRouteNextHop::Interface { interface } => interface.clone(),
            StaticRouteNextHop::Discard => "reject".to_string(),
            StaticRouteNextHop::NextVrf { vrf } => vrf.clone(),
        };
        let ad = route
            .admin_distance
            .map_or_else(String::new, |d| format!(" distance {d}"));
        ios_family::add_line_f(tree, root, &format!("ip route {ip} {mask} {nh}{ad}"))?;
    }
    Ok(())
}

fn emit_routing_protocols(
    tree: &mut Tree,
    root: NodeId,
    model: &NeutralConfig,
) -> Result<(), RenderError> {
    let mut e = ios_family::Emitter::new(tree, false);
    if let Some(ospf) = model.routing.ospf_processes.first() {
        let oh = e.line(root, "router ospf")?;
        for area_id in ospf.areas.keys() {
            e.line(oh, &format!("area {area_id}"))?;
        }
        e.opt(oh, ospf.router_id, "router-id")?;
        e.line(oh, "enable")?;
    }
    if let Some(rip) = model.routing.rip_processes.first() {
        let rh = e.line(root, "router rip")?;
        for net in &rip.networks {
            e.line(rh, &format!("network {net}"))?;
        }
        e.line(rh, "enable")?;
    }
    Ok(())
}
