//! Bidirectional vendor-neutral codec for Aruba AOS-CX (`Platform::ArubaAoscx`).
//!
//! Covers hostname, VLANs, physical/LAG/SVI interfaces (`interface 1/1/1`,
//! `interface lag <id>`, `interface vlan <id>`), L2 switching (`no routing`,
//! `vlan access <id>`, `vlan trunk native <id>`, `vlan trunk allowed <list>`),
//! LAG membership (`lag <id>`), admin state (`shutdown` / `disable` / `no shutdown`),
//! IPv4/IPv6 addressing, MTU, VSX / `vsx-sync` (`model.mlag`), and global/interface
//! Spanning Tree (`spanning-tree`, `spanning-tree vlan <id>`).

use crate::cli_helpers::{
    self as ios_family, IosDialect, copy_children_verbatim, format_vlan_ranges, mask_to_prefix_len,
    parse_vlan_list,
};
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
    NeutralVrf, StaticRoute, StaticRouteNextHop, SwitchportMode,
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

        ios_family::emit_vrfs(&mut tree, model, IosDialect::ArubaAoscx)?;
        ios_family::emit_vlans(&mut tree, model, IosDialect::ArubaAoscx)?;
        emit_aoscx_stp_global(&mut tree, model)?;
        emit_aoscx_vsx(&mut tree, model)?;
        emit_aoscx_ipv4_acls(&mut tree, model)?;
        ios_family::emit_prefix_lists(
            &mut tree,
            &model.policy.prefix_lists,
            IosDialect::ArubaAoscx,
        )?;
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
            && let Ok(canonical_line) =
                ios_family::format_cidr_static_route(&route, IosDialect::ArubaAoscx)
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
    } else if text.starts_with("ip prefix-list ")
        && node.is_leaf()
        && ios_family::lower_prefix_list_line(text, model)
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
        append_vsx_sync_features(ensure_vsx_mlag(model, "vsx"), text);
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

    let mut igmp_snooping_enabled = false;
    lower_leaf_stanza(tree, node_id, consumed, |text| {
        if let Some(name) = text.strip_prefix("name ").map(str::trim) {
            if let Some(vlan) = model.switching_mut().vlans.get_mut(&vlan_id) {
                vlan.name = Some(name.trim_matches('"').to_string());
            }
        } else if text == "shutdown" || text == "disable" {
            if let Some(vlan) = model.switching_mut().vlans.get_mut(&vlan_id) {
                vlan.active = Some(false);
            }
        } else if text == "no shutdown" {
            if let Some(vlan) = model.switching_mut().vlans.get_mut(&vlan_id) {
                vlan.active = None;
            }
        } else if text == "vsx-sync" {
            let _ = ensure_vsx_mlag(model, "vsx");
        } else if text == "ip igmp snooping enable" {
            igmp_snooping_enabled = true;
        } else if let Some(prefix) = parse_ipv4_cmd(text) {
            let svi = crate::codec_util::ensure_interface(model, &format!("vlan {vlan_id}"));
            crate::codec_util::push_unique(&mut svi.l3_mut().ipv4_addresses, prefix);
        } else if let Some(ports_s) = text.strip_prefix("untagged ") {
            for port in expand_arubaos_switch_ports(ports_s) {
                let p = crate::codec_util::ensure_interface(model, &port);
                p.l2_mut().mode = Some(SwitchportMode::Access);
                p.l2_mut().access_vlan = Some(vlan_id);
            }
        } else if let Some(ports_s) = text.strip_prefix("tagged ") {
            for port in expand_arubaos_switch_ports(ports_s) {
                let p = crate::codec_util::ensure_interface(model, &port);
                p.l2_mut().mode = Some(SwitchportMode::Trunk);
                p.l2_mut().allowed_vlans.insert(vlan_id);
            }
        } else {
            return false;
        }
        true
    });
    if igmp_snooping_enabled {
        model
            .multicast_mut()
            .igmp_snooping_vlans
            .entry(vlan_id)
            .or_default()
            .enabled = true;
    }
}

fn ensure_vsx_mlag<'a>(model: &'a mut NeutralConfig, default_domain: &str) -> &'a mut MlagDomain {
    let mlag = model
        .switching_mut()
        .mlag
        .get_or_insert_with(|| MlagDomain {
            domain_id: default_domain.to_string(),
            ..MlagDomain::default()
        });
    if mlag.domain_id.is_empty() {
        mlag.domain_id = default_domain.to_string();
    }
    mlag
}

fn lower_leaf_stanza(
    tree: &Tree,
    node_id: NodeId,
    consumed: &mut ConsumedNodes,
    mut on_leaf: impl FnMut(&str) -> bool,
) -> bool {
    let children: Vec<NodeId> = tree.arena[node_id].children.iter().collect();
    if children.is_empty() {
        consumed.mark(node_id);
        return true;
    }
    let mut all_consumed = true;
    for cid in children {
        let Some(child) = tree.get(cid) else {
            continue;
        };
        if child.is_leaf() && on_leaf(child.text.trim()) {
            consumed.mark(cid);
        } else {
            all_consumed = false;
        }
    }
    if all_consumed {
        consumed.mark(node_id);
    }
    all_consumed
}

fn append_vsx_sync_features(mlag: &mut MlagDomain, text: &str) {
    if let Some(rest) = text.strip_prefix("vsx-sync ") {
        mlag.sync_features.retain(|f| !f.is_empty());
        for feat in rest.split_whitespace() {
            if !mlag.sync_features.iter().any(|f| f == feat) {
                mlag.sync_features.push(feat.to_string());
            }
        }
    } else if text == "vsx-sync" && mlag.sync_features.is_empty() {
        mlag.sync_features.push(String::new());
    }
}

fn lower_aoscx_vsx_stanza(
    tree: &Tree,
    node_id: NodeId,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let mlag = ensure_vsx_mlag(model, "vsx");
    lower_leaf_stanza(tree, node_id, consumed, |text| {
        if let Some(mac) = text.strip_prefix("system-mac ").map(str::trim)
            && !mac.is_empty()
        {
            mlag.system_mac = Some(mac.to_string());
            if mlag.domain_id.is_empty() || mlag.domain_id == "vsx" {
                mlag.domain_id = mac.to_string();
            }
            true
        } else if let Some(role) = text.strip_prefix("role ").map(str::trim)
            && matches!(role, "primary" | "secondary")
        {
            mlag.role = Some(role.to_string());
            true
        } else if let Some(link) = text.strip_prefix("inter-switch-link ").map(str::trim)
            && !link.is_empty()
        {
            mlag.peer_link = Some(link.to_string());
            true
        } else if let Some(rest) = text.strip_prefix("keepalive peer ") {
            let tokens: Vec<&str> = rest.split_whitespace().collect();
            let Some(peer_ip) = tokens.first().and_then(|s| s.parse::<IpAddr>().ok()) else {
                return false;
            };
            let mut src_ip = None;
            let mut vrf = None;
            let mut idx = 1;
            while idx < tokens.len() {
                match (tokens[idx], tokens.get(idx + 1).copied()) {
                    ("source", Some(ip_s)) => {
                        let Ok(ip) = ip_s.parse::<IpAddr>() else {
                            return false;
                        };
                        src_ip = Some(ip);
                        idx += 2;
                    }
                    ("vrf", Some(vrf_s)) => {
                        vrf = Some(vrf_s.to_string());
                        idx += 2;
                    }
                    _ => return false,
                }
            }
            mlag.peer_address = Some(peer_ip);
            if let Some(src) = src_ip {
                mlag.keepalive_source = Some(src);
            }
            if let Some(v) = vrf {
                mlag.keepalive_vrf = Some(v);
            }
            true
        } else if text == "vsx-sync" || text.starts_with("vsx-sync ") {
            append_vsx_sync_features(mlag, text);
            true
        } else {
            false
        }
    });
}

fn lower_aoscx_stp_global_line(text: &str, model: &mut NeutralConfig) -> bool {
    fn ensure_stp(m: &mut NeutralConfig, mode: StpMode) -> &mut StpConfig {
        m.switching_mut()
            .stp
            .get_or_insert_with(|| StpConfig::new(mode))
    }
    if text == "no spanning-tree" {
        ensure_stp(model, StpMode::Disabled).mode = StpMode::Disabled;
        return true;
    }
    if text == "spanning-tree" {
        ensure_stp(model, StpMode::RapidPvst);
        return true;
    }
    let tokens: Vec<&str> = text.split_whitespace().collect();
    match tokens.as_slice() {
        ["spanning-tree", "mode", mode_str] => {
            let mode = match mode_str.to_ascii_lowercase().as_str() {
                "pvst" => StpMode::Pvst,
                "rpvst" | "rapid-pvst" => StpMode::RapidPvst,
                "mst" | "mstp" => StpMode::Mstp,
                "none" | "disabled" => StpMode::Disabled,
                _ => return false,
            };
            ensure_stp(model, mode).mode = mode;
            true
        }
        ["spanning-tree", "priority", prio_s] => prio_s.parse::<u16>().is_ok_and(|prio| {
            ensure_stp(model, StpMode::RapidPvst).bridge_priority = Some(prio);
            true
        }),
        ["spanning-tree", "vlan", vlan_spec] => parse_vlan_list(vlan_spec).is_some_and(|vlans| {
            let stp = ensure_stp(model, StpMode::RapidPvst);
            for vid in vlans {
                stp.vlan_priorities
                    .entry(vid)
                    .or_insert(DEFAULT_STP_BRIDGE_PRIORITY);
            }
            true
        }),
        ["spanning-tree", "vlan", vlan_spec, "hello-time", secs_s] => {
            let (Some(vlans), Ok(secs)) = (parse_vlan_list(vlan_spec), secs_s.parse::<u8>()) else {
                return false;
            };
            let stp = ensure_stp(model, StpMode::RapidPvst);
            for vid in vlans {
                stp.vlan_hello_times.insert(vid, secs);
            }
            true
        }
        ["spanning-tree", "vlan", vlan_spec, "priority", prio_s] => {
            let (Some(vlans), Ok(prio)) = (parse_vlan_list(vlan_spec), prio_s.parse::<u16>())
            else {
                return false;
            };
            let stp = ensure_stp(model, StpMode::RapidPvst);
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
        ensure_vsx_mlag(model, "vsx")
            .member_lags
            .insert(lag_id, canonical_lag.clone());
        canonical_lag
    } else {
        trimmed.to_string()
    };

    let iface = crate::codec_util::ensure_interface(model, &name);
    let mut ospf_bindings: Vec<(String, Option<u32>, Option<u32>, bool)> = Vec::new();
    let (mut pim_sparse, mut igmp_enabled) = (false, false);
    lower_leaf_stanza(tree, node_id, consumed, |text| {
        if text == "ip pim-sparse enable" {
            pim_sparse = true;
            true
        } else if text == "ip igmp enable" {
            igmp_enabled = true;
            true
        } else {
            lower_aoscx_interface_leaf(text, &name, iface, vendor_ext)
                || lower_aoscx_interface_ospf_leaf(text, &mut ospf_bindings)
        }
    });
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

fn lower_aoscx_interface_leaf(
    text: &str,
    iface_name: &str,
    iface: &mut NeutralInterface,
    vendor_ext: &mut Option<Box<hier_config_ir::VendorExtension>>,
) -> bool {
    lower_aoscx_interface_l3_leaf(text, iface)
        || lower_aoscx_interface_l2_leaf(text, iface)
        || lower_aoscx_interface_stp_leaf(text, iface)
        || lower_aoscx_interface_services_leaf(text, iface_name, iface, vendor_ext)
}

fn set_aoscx_extra_kv(
    vendor_ext: &mut Option<Box<hier_config_ir::VendorExtension>>,
    iface_name: &str,
    key: &str,
    val: &str,
) {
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
        .insert(key.to_string(), val.to_string());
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
        crate::codec_util::push_unique(
            &mut iface.services_mut().dhcp_helpers,
            hier_config_ir::DhcpHelperAddress {
                address: ip,
                source_interface: None,
                vrf: None,
            },
        );
        return true;
    }
    if let Some(mtu_s) = text.strip_prefix("ip mtu ")
        && mtu_s.trim().parse::<u32>().is_ok()
    {
        set_aoscx_extra_kv(vendor_ext, iface_name, "ip mtu", mtu_s.trim());
        return true;
    }
    if let Some(mac) = text
        .strip_prefix("active-gateway ip mac ")
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        upsert_aoscx_active_gateway(iface, |g| g.virtual_mac = Some(mac.to_string()));
        return true;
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
    if let Some(v) = text
        .strip_prefix("loop-protect vlan ")
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        iface.services_mut().loop_protect_vlans = Some(v.to_string());
        return true;
    }
    if let Some(m) = text
        .strip_prefix("qos trust ")
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        iface.services_mut().qos_trust = Some(m.to_string());
        return true;
    }
    if let Some(v) = text
        .strip_prefix("vsx-sync ")
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        set_aoscx_extra_kv(vendor_ext, iface_name, "vsx-sync", v);
        return true;
    }
    false
}

fn lower_aoscx_interface_l3_leaf(text: &str, iface: &mut NeutralInterface) -> bool {
    if let Some(desc) = text.strip_prefix("description ") {
        iface.set_description(desc.trim().to_string());
        return true;
    }
    if text == "shutdown" || text == "disable" {
        iface.enabled = Some(false);
        return true;
    }
    if text == "no shutdown" {
        iface.enabled = None;
        return true;
    }
    if let Some(vrf_s) = text.strip_prefix("vrf attach ") {
        let vrf = vrf_s.trim();
        if !vrf.is_empty() {
            iface.l3_mut().vrf = Some(vrf.to_string());
            return true;
        }
    }
    if let Some(mtu) = ios_family::strip_parse::<u32>(text, "mtu ") {
        iface.mtu = Some(mtu);
        return true;
    }
    if let Some(prefix) = parse_ipv4_cmd(text) {
        iface.l3_mut().ipv4_addresses.push(prefix);
        return true;
    }
    if let Some(prefix) = ios_family::strip_parse::<Ipv6Prefix>(text, "ipv6 address ") {
        iface.l3_mut().ipv6_addresses.push(prefix);
        return true;
    }
    if let Some(rest) = text.strip_prefix("apply access-list ip ") {
        let toks: Vec<&str> = rest.split_whitespace().collect();
        if let [acl, dir @ ("in" | "out")] = toks.as_slice() {
            if *dir == "in" {
                iface.security_mut().ingress_ipv4_acl = Some((*acl).to_string());
            } else {
                iface.security_mut().egress_ipv4_acl = Some((*acl).to_string());
            }
            return true;
        }
    }
    false
}

fn lower_aoscx_interface_l2_leaf(text: &str, iface: &mut NeutralInterface) -> bool {
    if text == "no routing" {
        if iface.switchport_mode().is_none() {
            iface.l2_mut().mode = Some(SwitchportMode::Access);
        }
        return true;
    }
    if text == "qinq" || text == "switchport mode dot1q-tunnel" {
        iface.l2_mut().mode = Some(SwitchportMode::Dot1qTunnel);
        return true;
    }
    if let Some(vid) = ios_family::strip_parse::<u16>(text, "vlan access ")
        && (1..=4094).contains(&vid)
    {
        if iface.switchport_mode() != Some(SwitchportMode::Dot1qTunnel) {
            iface.l2_mut().mode = Some(SwitchportMode::Access);
        }
        iface.l2_mut().access_vlan = Some(vid);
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
            iface.l2_mut().allowed_vlans.extend(vlans);
            return true;
        }
    }
    if let Some(lag_id) = ios_family::strip_parse::<u32>(text, "lag ") {
        iface.set_bundle_id(format!("lag {lag_id}"));
        return true;
    }
    matches!(
        text,
        "lacp mode active" | "lacp mode passive" | "lacp rate fast" | "lacp rate slow"
    )
}

fn lower_aoscx_interface_stp_leaf(text: &str, iface: &mut NeutralInterface) -> bool {
    if matches!(
        text,
        "spanning-tree admin-edge" | "spanning-tree bpdu-guard" | "spanning-tree root-guard"
    ) {
        let stp = iface
            .protocols_mut()
            .stp
            .get_or_insert_with(StpInterfaceConfig::default);
        match text {
            "spanning-tree admin-edge" => stp.portfast = true,
            "spanning-tree bpdu-guard" => stp.bpdu_guard = true,
            _ => stp.root_guard = true,
        }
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
    lower_leaf_stanza(tree, node_id, consumed, |text| {
        if let Some(desc) = text.strip_prefix("description ").map(str::trim)
            && !desc.is_empty()
        {
            vrf.description = Some(desc.to_string());
            true
        } else if let Some(rd) = text.strip_prefix("rd ").map(str::trim)
            && !rd.is_empty()
        {
            vrf.route_distinguisher = Some(rd.to_string());
            true
        } else {
            false
        }
    });
}

fn lower_aoscx_static_route(text: &str, model: &mut NeutralConfig) -> bool {
    let Some(route) = parse_aoscx_static_route(text) else {
        return false;
    };
    let _canonical = ios_family::format_cidr_static_route(&route, IosDialect::ArubaAoscx).ok();
    model.routing_mut().static_routes.push(route);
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

    let children: Vec<NodeId> = tree.arena[node_id].children.iter().collect();
    if children.is_empty() {
        model.routing_mut().bgp_processes.push(default_bgp);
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
            if !lower_aoscx_bgp_scope(tree, cid, &mut vrf_bgp, consumed) {
                all_consumed = false;
            }
            vrf_processes.push(vrf_bgp);
        } else if text == "address-family ipv4 unicast" && !child.is_leaf() {
            if !lower_aoscx_bgp_af_ipv4(tree, cid, &mut default_bgp, consumed) {
                all_consumed = false;
            }
        } else if child.is_leaf() && lower_aoscx_bgp_leaf(text, &mut default_bgp) {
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
        model.routing_mut().bgp_processes.push(default_bgp);
    }
    model.routing_mut().bgp_processes.extend(vrf_processes);
}

fn lower_aoscx_bgp_scope(
    tree: &Tree,
    scope_id: NodeId,
    bgp: &mut BgpProcess,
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
            if !lower_aoscx_bgp_af_ipv4(tree, cid, bgp, consumed) {
                all_consumed = false;
            }
        } else if child.is_leaf() && lower_aoscx_bgp_leaf(text, bgp) {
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
    consumed: &mut ConsumedNodes,
) -> bool {
    lower_leaf_stanza(tree, af_id, consumed, |text| {
        lower_aoscx_bgp_leaf(text, bgp)
    })
}

fn lower_aoscx_bgp_leaf(text: &str, bgp: &mut BgpProcess) -> bool {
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
        return lower_aoscx_bgp_redistribute(rest, bgp);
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
                    nbr.enabled = Some(true);
                    return true;
                }
                _ => {}
            }
        }
        return false;
    }
    if let Some(rest) = text.strip_prefix("neighbor ") {
        return lower_aoscx_bgp_neighbor_leaf(rest, bgp);
    }
    false
}

fn lower_aoscx_bgp_redistribute(rest: &str, bgp: &mut BgpProcess) -> bool {
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    let (proto, policy) = match tokens.as_slice() {
        [p] => (*p, None),
        [p, "route-map", rm] => (*p, Some((*rm).to_string())),
        _ => return false,
    };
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

fn lower_aoscx_bgp_neighbor_leaf(rest: &str, bgp: &mut BgpProcess) -> bool {
    let mut split = rest.splitn(2, char::is_whitespace);
    let (Some(ip_s), Some(tail)) = (split.next(), split.next().map(str::trim)) else {
        return false;
    };
    let Ok(peer_ip) = ip_s.parse::<IpAddr>() else {
        return false;
    };
    if let Some(desc) = tail.strip_prefix("description ") {
        bgp.neighbors
            .entry(peer_ip)
            .or_insert_with(|| BgpNeighbor::new(peer_ip))
            .description = Some(desc.trim().to_string());
        return true;
    }
    if let Some(src) = tail.strip_prefix("update-source ").map(str::trim)
        && !src.is_empty()
    {
        bgp.neighbors
            .entry(peer_ip)
            .or_insert_with(|| BgpNeighbor::new(peer_ip))
            .update_source = Some(src.to_string());
        return true;
    }
    let tokens: Vec<&str> = tail.split_whitespace().collect();
    ios_family::apply_bgp_neighbor_tokens(peer_ip, &tokens, IosDialect::ArubaAoscx, bgp)
}

// ---------------------------------------------------------------------------
// Emission
// ---------------------------------------------------------------------------

fn emit_aoscx_stp_global(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    let Some(stp) = model.stp() else {
        return Ok(());
    };
    let mut e = ios_family::Emitter::new(tree, false);
    let root = e.tree.root;
    let mode_line = match stp.mode {
        StpMode::Disabled => return e.line(root, "no spanning-tree").map(|_| ()),
        StpMode::RapidPvst => "spanning-tree",
        StpMode::Mstp => "spanning-tree mode mstp",
        StpMode::Pvst => "spanning-tree mode pvst",
    };
    e.line(root, mode_line)?;
    e.opt(root, stp.bridge_priority, "spanning-tree priority")?;
    for (&vlan, &prio) in &stp.vlan_priorities {
        if prio == DEFAULT_STP_BRIDGE_PRIORITY {
            e.line(root, &format!("spanning-tree vlan {vlan}"))?;
        } else {
            e.line(root, &format!("spanning-tree vlan {vlan} priority {prio}"))?;
        }
    }
    for (&vlan, &secs) in &stp.vlan_hello_times {
        e.line(
            root,
            &format!("spanning-tree vlan {vlan} hello-time {secs}"),
        )?;
    }
    Ok(())
}

fn emit_aoscx_vsx(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    let Some(mlag) = model.mlag() else {
        return Ok(());
    };
    let mut e = ios_family::Emitter::new(tree, false);
    let root = e.tree.root;
    let has_sync = !mlag.sync_features.is_empty();
    let has_vsx_body = mlag.system_mac.is_some()
        || mlag.role.is_some()
        || mlag.peer_link.is_some()
        || mlag.peer_address.is_some()
        || mlag.local_interface.is_some();
    if has_sync && !has_vsx_body {
        let joined = mlag.sync_features.join(" ");
        let sync_line = if joined.is_empty() {
            "vsx-sync".to_string()
        } else {
            format!("vsx-sync {joined}")
        };
        e.line(root, &sync_line)?;
        return Ok(());
    }
    if !has_vsx_body && !has_sync && !mlag.member_lags.is_empty() {
        return Ok(());
    }
    let vsx_node = e.line(root, "vsx")?;
    e.opt_str(vsx_node, mlag.system_mac.as_deref(), "system-mac")?;
    e.opt_str(vsx_node, mlag.peer_link.as_deref(), "inter-switch-link")?;
    e.opt_str(vsx_node, mlag.role.as_deref(), "role")?;
    if let Some(peer) = mlag.peer_address {
        let mut line = format!("keepalive peer {peer}");
        if let Some(src) = mlag.keepalive_source {
            let _ = std::fmt::Write::write_fmt(&mut line, format_args!(" source {src}"));
        }
        if let Some(vrf) = &mlag.keepalive_vrf {
            let _ = std::fmt::Write::write_fmt(&mut line, format_args!(" vrf {vrf}"));
        }
        e.line(vsx_node, &line)?;
    }
    if has_sync {
        let joined = mlag.sync_features.join(" ");
        let sync_line = if joined.is_empty() {
            "vsx-sync".to_string()
        } else {
            format!("vsx-sync {joined}")
        };
        e.line(vsx_node, &sync_line)?;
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
        let mut e = ios_family::Emitter::new(tree, false);
        let node = e.line(e.tree.root, &header)?;
        e.opt_str(node, iface.description.as_deref(), "description")?;
        e.opt_str(node, iface.vrf(), "vrf attach")?;
        e.opt(node, iface.mtu, "mtu")?;
        emit_aoscx_interface_l2(e.tree, node, model, iface, vendor_ext)?;
        for addr in iface.ipv4_addresses() {
            e.line(node, &format!("ip address {addr}"))?;
        }
        for addr in iface.ipv6_addresses() {
            e.line(node, &format!("ipv6 address {addr}"))?;
        }
        emit_stp_interface_lines(e.tree, node, iface)?;
        e.opt_fmt(node, iface.ingress_ipv4_acl(), |a| {
            format!("apply access-list ip {a} in")
        })?;
        e.opt_fmt(node, iface.egress_ipv4_acl(), |a| {
            format!("apply access-list ip {a} out")
        })?;
        for ospf in &model.routing.ospf_processes {
            e.opt_fmt(
                node,
                ospf.interface_areas.get(iface.name.as_str()),
                |area| format!("ip ospf {} area {area}", ospf.process_id),
            )?;
            e.opt(
                node,
                ospf.interface_costs.get(iface.name.as_str()).copied(),
                "ip ospf cost",
            )?;
            e.flag(
                node,
                ospf.passive_interfaces.contains(iface.name.as_str()),
                "ip ospf passive",
            )?;
        }
        e.flag(node, !iface.is_enabled(), "shutdown")?;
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
    let mut e = ios_family::Emitter::new(tree, false);
    e.flags(
        node,
        &[
            (
                matches!(
                    iface.switchport_mode(),
                    Some(
                        SwitchportMode::Access
                            | SwitchportMode::Trunk
                            | SwitchportMode::Dot1qTunnel
                    )
                ),
                "no routing",
            ),
            (
                iface.switchport_mode() == Some(SwitchportMode::Dot1qTunnel),
                "qinq",
            ),
        ],
    )?;
    e.opt(node, iface.access_vlan(), "vlan access")?;
    e.opt(node, iface.native_vlan(), "vlan trunk native")?;
    e.opt_fmt(node, iface.allowed_vlans(), |allowed| {
        if allowed.len() == 4094 {
            "vlan trunk allowed all".to_string()
        } else {
            format!(
                "vlan trunk allowed {}",
                format_vlan_ranges(&allowed.to_btree_set())
            )
        }
    })?;
    e.opt(
        node,
        iface.bundle_id.as_deref().and_then(|b| {
            b.strip_prefix("lag ")
                .map(str::to_string)
                .or_else(|| ios_family::extract_bundle_number(b).map(|n| n.to_string()))
        }),
        "lag",
    )?;
    emit_aoscx_interface_services(e.tree, node, model, iface, vendor_ext)
}

fn emit_aoscx_interface_mcast_and_ag(
    tree: &mut Tree,
    node: NodeId,
    model: &NeutralConfig,
    iface: &NeutralInterface,
) -> Result<(), RenderError> {
    let mut e = ios_family::Emitter::new(tree, false);
    if let Some(mc_if) = model
        .multicast()
        .and_then(|mc| mc.interfaces.get(iface.name.as_str()))
    {
        e.flags(
            node,
            &[
                (
                    mc_if.pim_mode == Some(hier_config_ir::PimMode::Sparse),
                    "ip pim-sparse enable",
                ),
                (mc_if.igmp_enabled, "ip igmp enable"),
            ],
        )?;
    }
    for g in iface
        .fhrp_groups()
        .iter()
        .filter(|g| g.protocol == hier_config_ir::FhrpProtocol::ActiveGateway)
    {
        e.opt(
            node,
            (g.virtual_ip != IpAddr::V4(Ipv4Addr::UNSPECIFIED)).then_some(g.virtual_ip),
            "active-gateway ip",
        )?;
        e.opt_str(node, g.virtual_mac.as_deref(), "active-gateway ip mac")?;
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
    let mut e = ios_family::Emitter::new(tree, false);
    if let Some(svc) = iface.services() {
        for helper in &svc.dhcp_helpers {
            e.line(node, &format!("ip helper-address {}", helper.address))?;
        }
    }
    emit_aoscx_interface_mcast_and_ag(e.tree, node, model, iface)?;
    if let Some(svc) = iface.services() {
        e.flag(node, svc.loop_protect, "loop-protect")?;
        e.opt_str(node, svc.loop_protect_vlans.as_deref(), "loop-protect vlan")?;
        e.opt_str(node, svc.qos_trust.as_deref(), "qos trust")?;
    }
    if let Some(kv) =
        vendor_ext.and_then(|ve| ve.data().interface_extra_kv.get(iface.name.as_str()))
    {
        for (k, v) in kv {
            e.line(node, &format!("{k} {v}"))?;
        }
    }
    Ok(())
}

fn emit_aoscx_static_routes(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    for route in &model.routing.static_routes {
        let line = ios_family::format_cidr_static_route(route, IosDialect::ArubaAoscx)?;
        ios_family::add_line_f(tree, tree.root, &line)?;
    }
    Ok(())
}

fn emit_aoscx_bgp(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    let mut by_as: BTreeMap<u32, Vec<&BgpProcess>> = BTreeMap::new();
    for bgp in &model.routing.bgp_processes {
        by_as.entry(bgp.local_as).or_default().push(bgp);
    }
    for (local_as, procs) in by_as {
        let root_bgp = ios_family::add_line_f(tree, tree.root, &format!("router bgp {local_as}"))?;
        for bgp in procs.iter().filter(|p| p.vrf == DEFAULT_VRF) {
            emit_aoscx_bgp_scope(tree, root_bgp, bgp)?;
        }
        for bgp in procs.iter().filter(|p| p.vrf != DEFAULT_VRF) {
            let vrf_node = ios_family::add_line_f(tree, root_bgp, &format!("vrf {}", bgp.vrf))?;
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
    let mut e = ios_family::Emitter::new(tree, false);
    e.opt(parent, bgp.router_id, "bgp router-id")?;
    for nbr in bgp.neighbors.values() {
        let p = format!("neighbor {}", nbr.peer_ip);
        e.opt(parent, nbr.remote_as, &format!("{p} remote-as"))?;
        e.opt_str(
            parent,
            nbr.description.as_deref(),
            &format!("{p} description"),
        )?;
        e.opt_str(
            parent,
            nbr.update_source.as_deref(),
            &format!("{p} update-source"),
        )?;
        e.opt(parent, nbr.ebgp_multihop, &format!("{p} ebgp-multihop"))?;
        if let Some(las) = nbr.local_as {
            let mut line = format!("{p} local-as {las}");
            crate::codec_util::push_flag(&mut line, nbr.local_as_no_prepend, " no-prepend");
            crate::codec_util::push_flag(&mut line, nbr.local_as_replace_as, " replace-as");
            e.line(parent, &line)?;
        }
        e.flag(parent, !nbr.is_enabled(), &format!("{p} shutdown"))?;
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
            || n.maximum_prefix.is_some()
            || n.remove_private_as
            || n.weight.is_some()
    }) || !bgp.networks.is_empty()
        || !bgp.aggregates.is_empty()
        || bgp.maximum_paths.is_some()
        || bgp.redistribute_connected
        || bgp.redistribute_static
        || bgp.redistribute_ospf;

    if needs_af {
        let af = e.line(parent, "address-family ipv4 unicast")?;
        emit_aoscx_bgp_af_ipv4(e.tree, af, bgp)?;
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
    ios_family::emit_bgp_networks(tree, af, bgp, IosDialect::ArubaAoscx)?;
    ios_family::emit_bgp_aggregates(tree, af, bgp, IosDialect::ArubaAoscx)?;
    ios_family::emit_bgp_maximum_paths(tree, af, bgp, IosDialect::ArubaAoscx)?;
    ios_family::emit_bgp_redistributions(tree, af, bgp, IosDialect::ArubaAoscx, None, None)
}

fn emit_aoscx_bgp_af_neighbor(
    tree: &mut Tree,
    af: NodeId,
    nbr: &BgpNeighbor,
) -> Result<(), RenderError> {
    let mut e = ios_family::Emitter::new(tree, false);
    let p = format!("neighbor {}", nbr.peer_ip);
    e.flags(
        af,
        &[
            (nbr.activated == Some(true), &format!("{p} activate")),
            (nbr.activated == Some(false), &format!("no {p} activate")),
            (nbr.next_hop_self, &format!("{p} next-hop-self")),
            (
                nbr.route_reflector_client,
                &format!("{p} route-reflector-client"),
            ),
            (nbr.send_community, &format!("{p} send-community")),
        ],
    )?;
    e.opt_fmt(af, nbr.import_policy.as_deref(), |rm| {
        format!("{p} route-map {rm} in")
    })?;
    e.opt_fmt(af, nbr.export_policy.as_deref(), |rm| {
        format!("{p} route-map {rm} out")
    })?;
    if nbr.default_originate {
        let line = nbr.default_originate_route_map.as_deref().map_or_else(
            || format!("{p} default-originate"),
            |rm| format!("{p} default-originate route-map {rm}"),
        );
        e.line(af, &line)?;
    }
    e.opt(af, nbr.allowas_in, &format!("{p} allowas-in"))?;
    e.opt_fmt(af, nbr.maximum_prefix, |mp| {
        format!("{p} {}", ios_family::format_bgp_maximum_prefix(mp))
    })?;
    e.flag(af, nbr.remove_private_as, &format!("{p} remove-private-as"))?;
    e.opt(af, nbr.weight, &format!("{p} weight"))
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

fn parse_ipv4_cmd(text: &str) -> Option<Ipv4Prefix> {
    let tokens: Vec<&str> = text
        .strip_prefix("ip address ")?
        .split_whitespace()
        .collect();
    crate::codec_util::parse_ipv4_cmd(&tokens)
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
        return &mut model.routing_mut().ospf_processes[pos];
    }
    let mut proc = OspfProcess::new(process_id);
    proc.vrf = vrf.to_string();
    model.routing_mut().ospf_processes.push(proc);
    let last = model.routing.ospf_processes.len() - 1;
    &mut model.routing_mut().ospf_processes[last]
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
    lower_leaf_stanza(tree, node_id, consumed, |text| {
        let ctoks: Vec<&str> = text.split_whitespace().collect();
        match ctoks.as_slice() {
            ["router-id", rid_s] => rid_s
                .parse::<Ipv4Addr>()
                .map(|rid| proc.router_id = Some(rid))
                .is_ok(),
            ["area", area_s, ..] => parse_ospf_area(area_s)
                .map(|area| {
                    let entry = proc.areas.entry(area).or_insert(OspfArea {
                        id: area,
                        stub: false,
                        nssa: false,
                    });
                    entry.stub |= ctoks.contains(&"stub");
                    entry.nssa |= ctoks.contains(&"nssa");
                })
                .is_some(),
            ["passive-interface", "default"] => {
                proc.passive_interface_default = true;
                true
            }
            ["redistribute", "connected", ..] => {
                proc.redistribute_connected = true;
                true
            }
            ["redistribute", "static", ..] => {
                proc.redistribute_static = true;
                true
            }
            _ => false,
        }
    });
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
        .entry_mut_or_insert_with(name, || IpAccessList {
            name: name.to_string(),
            lines: Vec::new(),
        });
    lower_leaf_stanza(tree, node_id, consumed, |text| {
        parse_aoscx_acl_line(text)
            .map(|line| acl.lines.push(line))
            .is_some()
    });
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
        src_prefix,
        dst_prefix,
        dst_ports,
        log,
        ..crate::codec_util::blank_acl_line(sequence, action, protocol)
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
    for acl in model.ipv4_acls_or_empty().values() {
        let node =
            ios_family::add_line_f(tree, tree.root, &format!("access-list ip {}", acl.name))?;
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
            ios_family::add_line_f(tree, node, &text)?;
        }
    }
    Ok(())
}

fn emit_aoscx_ospf(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    let mut e = ios_family::Emitter::new(tree, false);
    for proc in &model.routing.ospf_processes {
        let header = if proc.vrf == DEFAULT_VRF {
            format!("router ospf {}", proc.process_id)
        } else {
            format!("router ospf {} vrf {}", proc.process_id, proc.vrf)
        };
        let node = e.line(e.tree.root, &header)?;
        e.opt(node, proc.router_id, "router-id")?;
        for area in proc.areas.values() {
            let suffix = if area.stub {
                " stub"
            } else if area.nssa {
                " nssa"
            } else {
                ""
            };
            e.line(node, &format!("area {}{suffix}", area.id))?;
        }
        e.flags(
            node,
            &[
                (proc.passive_interface_default, "passive-interface default"),
                (proc.redistribute_connected, "redistribute connected"),
                (proc.redistribute_static, "redistribute static"),
            ],
        )?;
    }
    Ok(())
}
