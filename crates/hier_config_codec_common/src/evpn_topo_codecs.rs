//! Shared bidirectional lowering and emission helpers for EVPN/VXLAN, MLAG/vPC,
//! FHRP (VRRP/HSRP), GRE/IPsec tunnels, and 802.1Q VLAN tag rewrites across
//! EOS, NX-OS, IOS, and Junos codecs.

use crate::ospf_vrf_codecs::{TreeEmitter, add_raw as add_line};
use hier_config_core::{NodeId, Tree};
use hier_config_ir::codec::RenderError;
use hier_config_ir::evpn::{
    DEFAULT_FHRP_PRIORITY, DEFAULT_VXLAN_UDP_PORT, FhrpProtocol, FirstHopRedundancyGroup,
    MlagDomain, TunnelConfig, TunnelMode, VlanRewrite, VxlanVniConfig,
};
use hier_config_ir::residual::ConsumedNodes;
use hier_config_ir::schema::{NeutralConfig, NeutralInterface};
use hier_config_ir::secret::SecretValue;
use std::collections::BTreeSet;
use std::net::IpAddr;

fn tunnel_mut(iface: &mut NeutralInterface) -> &mut TunnelConfig {
    iface
        .tunnel
        .get_or_insert_with(|| Box::new(TunnelConfig::default()))
}

fn parse_ip_list(tokens: &[&str]) -> Vec<IpAddr> {
    tokens
        .iter()
        .filter_map(|t| t.parse::<IpAddr>().ok())
        .collect()
}

fn parse_ip_or_prefix(s: &str) -> Option<IpAddr> {
    s.parse::<IpAddr>().ok().or_else(|| {
        s.parse::<hier_config_ir::primitives::IpPrefix>()
            .ok()
            .map(hier_config_ir::primitives::IpPrefix::addr)
    })
}

fn for_each_leaf_child(tree: &Tree, node_id: NodeId, mut f: impl FnMut(NodeId, &str)) {
    let children: Vec<NodeId> = tree.arena[node_id].children.iter().collect();
    for child_id in children {
        if let Some(child) = tree.get(child_id)
            && child.is_leaf()
        {
            f(child_id, child.text.trim());
        }
    }
}

fn mark_if_empty(tree: &Tree, node_id: NodeId, consumed: &mut ConsumedNodes) {
    if tree.arena[node_id].children.is_empty() {
        consumed.mark(node_id);
    }
}

// ---------------------------------------------------------------------------
// FHRP (VRRP / HSRP) helpers (IOS / EOS / NX-OS)
// ---------------------------------------------------------------------------

/// Attempts to lower a CLI interface line for VRRP or HSRP (`standby` / `vrrp`).
///
/// Returns `true` if the line was recognized and consumed into `iface.fhrp_groups()`.
pub fn lower_fhrp_line(text: &str, iface: &mut NeutralInterface) -> bool {
    let tokens: Vec<&str> = text.split_whitespace().collect();
    if tokens.len() < 3 {
        return false;
    }
    let protocol = match tokens[0] {
        "vrrp" => FhrpProtocol::Vrrp,
        "standby" => FhrpProtocol::Hsrp,
        _ => return false,
    };
    let Ok(group_id) = tokens[1].parse::<u16>() else {
        return false;
    };

    match tokens[2] {
        "ip" | "ipv4" if tokens.len() >= 4 => {
            let Ok(vip) = tokens[3].parse::<IpAddr>() else {
                return false;
            };
            upsert_fhrp_group(iface, protocol, group_id, |g| {
                g.virtual_ip = vip;
            });
            true
        }
        "priority" | "priority-level" if tokens.len() >= 4 => {
            let Ok(prio) = tokens[3].parse::<u16>() else {
                return false;
            };
            upsert_fhrp_group(iface, protocol, group_id, |g| {
                g.priority = prio;
            });
            true
        }
        "preempt" => {
            upsert_fhrp_group(iface, protocol, group_id, |g| {
                g.preempt = true;
            });
            true
        }
        _ => false,
    }
}

fn upsert_fhrp_group(
    iface: &mut NeutralInterface,
    protocol: FhrpProtocol,
    group_id: u16,
    update: impl FnOnce(&mut FirstHopRedundancyGroup),
) {
    if let Some(existing) = iface
        .protocols_mut()
        .fhrp_groups
        .iter_mut()
        .find(|g| g.protocol == protocol && g.group_id == group_id)
    {
        update(existing);
    } else {
        let mut group = FirstHopRedundancyGroup {
            protocol,
            group_id,
            virtual_ip: IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
            priority: DEFAULT_FHRP_PRIORITY,
            preempt: false,
            virtual_mac: None,
            auth: None,
        };
        update(&mut group);
        iface.protocols_mut().fhrp_groups.push(group);
    }
}

/// Emits VRRP/HSRP lines under an interface stanza for IOS/EOS/NX-OS.
///
/// # Errors
///
/// Propagates [`RenderError`] if tree insertion fails.
pub fn emit_fhrp_lines(
    tree: &mut Tree,
    parent: NodeId,
    iface: &NeutralInterface,
    is_eos: bool,
) -> Result<(), RenderError> {
    let mut groups = iface.fhrp_groups().to_vec();
    groups.sort_by_key(|g| (g.protocol, g.group_id, g.virtual_ip));
    for g in groups {
        let (kw, ip_kw, prio_kw) = match g.protocol {
            FhrpProtocol::Vrrp if is_eos => ("vrrp", "ipv4", "priority-level"),
            FhrpProtocol::Vrrp => ("vrrp", "ip", "priority"),
            FhrpProtocol::Hsrp => ("standby", "ip", "priority"),
            FhrpProtocol::ActiveGateway => continue,
        };
        add_line(
            tree,
            parent,
            &format!("{kw} {} {ip_kw} {}", g.group_id, g.virtual_ip),
        )?;
        if g.priority != DEFAULT_FHRP_PRIORITY {
            add_line(
                tree,
                parent,
                &format!("{kw} {} {prio_kw} {}", g.group_id, g.priority),
            )?;
        }
        if g.preempt {
            add_line(tree, parent, &format!("{kw} {} preempt", g.group_id))?;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Tunnel (GRE / IPsec) helpers (IOS / EOS / NX-OS)
// ---------------------------------------------------------------------------

/// Attempts to lower a CLI interface line for GRE/IPsec tunnel configuration.
///
/// Preserves pre-shared keys inside [`SecretValue`] for redaction by default.
pub fn lower_tunnel_line(text: &str, iface: &mut NeutralInterface) -> bool {
    if let Some(rest) = text.strip_prefix("tunnel source ") {
        return rest.trim().parse::<IpAddr>().is_ok_and(|ip| {
            tunnel_mut(iface).source_ip = Some(ip);
            true
        });
    }
    if let Some(rest) = text.strip_prefix("tunnel destination ") {
        return rest.trim().parse::<IpAddr>().is_ok_and(|ip| {
            tunnel_mut(iface).destination_ip = Some(ip);
            true
        });
    }
    if let Some(rest) = text.strip_prefix("tunnel mode ") {
        let mode = match rest.trim() {
            "gre ip" | "gre" => TunnelMode::GreIp,
            "gre multipoint" => TunnelMode::GreMultipoint,
            "gre ipv6" => TunnelMode::GreIpv6,
            "gre multipoint ipv6" => TunnelMode::GreMultipointIpv6,
            "ipip" => TunnelMode::Ipip,
            "ipsec ipv4" => TunnelMode::IpsecIpv4,
            "ipsec ipv6" => TunnelMode::IpsecIpv6,
            _ => return false,
        };
        tunnel_mut(iface).mode = Some(mode);
        return true;
    }
    if let Some(rest) = text.strip_prefix("tunnel key ") {
        return rest.trim().parse::<u32>().is_ok_and(|key| {
            tunnel_mut(iface).tunnel_key = Some(key);
            true
        });
    }
    if let Some(rest) = text.strip_prefix("tunnel protection ipsec profile ") {
        let profile = rest.trim();
        if !profile.is_empty() {
            tunnel_mut(iface).ipsec_profile = Some(profile.to_string());
            return true;
        }
        return false;
    }
    if let Some(rest) = text
        .strip_prefix("tunnel ipsec pre-shared-key ")
        .or_else(|| text.strip_prefix("ipsec pre-shared-key "))
    {
        let psk = rest.trim();
        if !psk.is_empty() {
            tunnel_mut(iface).pre_shared_key = Some(SecretValue::new(psk));
            return true;
        }
    }
    false
}

/// Emits GRE/IPsec tunnel lines under an interface stanza for IOS/EOS/NX-OS.
///
/// # Errors
///
/// Propagates [`RenderError`] if tree insertion fails.
pub fn emit_tunnel_lines(
    tree: &mut Tree,
    parent: NodeId,
    iface: &NeutralInterface,
) -> Result<(), RenderError> {
    let Some(tun) = &iface.tunnel else {
        return Ok(());
    };
    let mut em = TreeEmitter { tree, idemp: false };
    em.opt(parent, "tunnel source", tun.source_ip)?;
    em.opt(parent, "tunnel destination", tun.destination_ip)?;
    em.opt(
        parent,
        "tunnel mode",
        tun.mode.map(|m| match m {
            TunnelMode::GreIp => "gre ip",
            TunnelMode::GreMultipoint => "gre multipoint",
            TunnelMode::GreIpv6 => "gre ipv6",
            TunnelMode::GreMultipointIpv6 => "gre multipoint ipv6",
            TunnelMode::Ipip => "ipip",
            TunnelMode::IpsecIpv4 => "ipsec ipv4",
            TunnelMode::IpsecIpv6 => "ipsec ipv6",
        }),
    )?;
    em.opt(parent, "tunnel key", tun.tunnel_key)?;
    em.opt(
        parent,
        "tunnel protection ipsec profile",
        tun.ipsec_profile.as_deref(),
    )?;
    em.opt(
        parent,
        "tunnel ipsec pre-shared-key",
        tun.pre_shared_key.as_ref().map(SecretValue::reveal),
    )
}

// ---------------------------------------------------------------------------
// VLAN tag rewrite helpers (IOS / EOS / NX-OS)
// ---------------------------------------------------------------------------

/// Attempts to lower a CLI interface line for 802.1Q VLAN tag push/pop/swap.
pub fn lower_vlan_rewrite_line(text: &str, iface: &mut NeutralInterface) -> bool {
    let tokens: Vec<&str> = text.split_whitespace().collect();
    let rewrite = match tokens.as_slice() {
        ["switchport", "vlan", "mapping", "dot1q-tunnel", vid] => {
            vid.parse::<u16>().ok().map(VlanRewrite::Push)
        }
        ["switchport", "vlan", "mapping", from, to] => from
            .parse::<u16>()
            .ok()
            .zip(to.parse::<u16>().ok())
            .map(|(f, t)| VlanRewrite::Swap(f, t)),
        ["rewrite", "ingress", "tag", "push", proto, vid, ..]
            if proto.eq_ignore_ascii_case("dot1q") =>
        {
            vid.parse::<u16>().ok().map(VlanRewrite::Push)
        }
        ["rewrite", "ingress", "tag", "pop", _, ..] => Some(VlanRewrite::Pop),
        [
            "rewrite",
            "ingress",
            "tag",
            "translate",
            _,
            proto,
            from,
            to,
            ..,
        ] if proto.eq_ignore_ascii_case("dot1q") => from
            .parse::<u16>()
            .ok()
            .zip(to.parse::<u16>().ok())
            .map(|(f, t)| VlanRewrite::Swap(f, t)),
        _ => None,
    };
    if let Some(rw) = rewrite {
        iface.l2_mut().vlan_rewrite = Some(rw);
        return true;
    }
    false
}

/// Emits 802.1Q VLAN tag rewrite commands under an interface stanza.
///
/// # Errors
///
/// Propagates [`RenderError`] if tree insertion fails.
pub fn emit_vlan_rewrite_line(
    tree: &mut Tree,
    parent: NodeId,
    iface: &NeutralInterface,
    use_ios_rewrite_syntax: bool,
) -> Result<(), RenderError> {
    let Some(rewrite) = iface.vlan_rewrite() else {
        return Ok(());
    };
    let line = match (rewrite, use_ios_rewrite_syntax) {
        (VlanRewrite::Push(vid), true) => format!("rewrite ingress tag push dot1q {vid} symmetric"),
        (VlanRewrite::Pop, _) => "rewrite ingress tag pop 1 symmetric".to_string(),
        (VlanRewrite::Swap(from, to), true) => {
            format!("rewrite ingress tag translate 1-to-1 dot1q {from} {to} symmetric")
        }
        (VlanRewrite::Push(vid), false) => format!("switchport vlan mapping dot1q-tunnel {vid}"),
        (VlanRewrite::Swap(from, to), false) => format!("switchport vlan mapping {from} {to}"),
    };
    add_line(tree, parent, &line)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Arista EOS VXLAN (`interface Vxlan<N>`) & MLAG (`mlag configuration`)
// ---------------------------------------------------------------------------

#[derive(Default)]
struct EosVxlanAccum {
    source_interface: Option<String>,
    udp_port: u16,
    global_flood_vteps: BTreeSet<IpAddr>,
    per_vlan_flood: Vec<(u16, Vec<IpAddr>)>,
    per_vrf_mcast: Vec<(String, IpAddr)>,
    per_vlan_mcast: Vec<(u16, IpAddr)>,
    created_vnis: Vec<u32>,
}

fn lower_eos_vxlan_leaf(text: &str, model: &mut NeutralConfig, acc: &mut EosVxlanAccum) -> bool {
    let tokens: Vec<&str> = text.split_whitespace().collect();
    if let Some(src) = text.strip_prefix("vxlan source-interface ") {
        acc.source_interface = Some(src.trim().to_string());
        return true;
    }
    if let Some(port_s) = text.strip_prefix("vxlan udp-port ")
        && let Ok(port) = port_s.trim().parse::<u16>()
    {
        acc.udp_port = port;
        return true;
    }
    match tokens.as_slice() {
        ["vxlan", "vlan", vlan_s, "vni", vni_s] => {
            if let (Ok(vlan), Ok(vni)) = (vlan_s.parse::<u16>(), vni_s.parse::<u32>()) {
                let entry = model
                    .overlays_mut()
                    .vxlan_vnis
                    .entry(vni)
                    .or_insert_with(|| VxlanVniConfig::l2(vni, vlan));
                entry.is_l3 = false;
                entry.vlan = Some(vlan);
                acc.created_vnis.push(vni);
                return true;
            }
        }
        ["vxlan", "vrf", vrf_name, "vni", vni_s] => {
            if let Ok(vni) = vni_s.parse::<u32>() {
                let entry = model
                    .overlays_mut()
                    .vxlan_vnis
                    .entry(vni)
                    .or_insert_with(|| VxlanVniConfig::l3(vni, *vrf_name));
                entry.is_l3 = true;
                entry.vrf = Some((*vrf_name).to_string());
                acc.created_vnis.push(vni);
                return true;
            }
        }
        ["vxlan", "flood", "vtep", rest @ ..] => {
            let ips = parse_ip_list(rest);
            if !ips.is_empty() {
                acc.global_flood_vteps.extend(ips);
                return true;
            }
        }
        ["vxlan", "vlan", vlan_s, "flood", "vtep", rest @ ..] => {
            if let Ok(vlan) = vlan_s.parse::<u16>() {
                let ips = parse_ip_list(rest);
                if !ips.is_empty() {
                    acc.per_vlan_flood.push((vlan, ips));
                    return true;
                }
            }
        }
        ["vxlan", "vrf", vrf_name, "multicast", "group", ip_s] => {
            if let Ok(ip) = ip_s.parse::<IpAddr>() {
                acc.per_vrf_mcast.push(((*vrf_name).to_string(), ip));
                return true;
            }
        }
        ["vxlan", "vlan", vlan_s, "multicast", "group", ip_s] => {
            if let (Ok(vlan), Ok(ip)) = (vlan_s.parse::<u16>(), ip_s.parse::<IpAddr>()) {
                acc.per_vlan_mcast.push((vlan, ip));
                return true;
            }
        }
        _ => {}
    }
    false
}

/// Lowers an Arista EOS `interface Vxlan<N>` stanza into `model.vxlan_vnis`.
pub fn lower_eos_vxlan_stanza(
    tree: &Tree,
    node_id: NodeId,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let mut acc = EosVxlanAccum {
        udp_port: DEFAULT_VXLAN_UDP_PORT,
        ..EosVxlanAccum::default()
    };

    for_each_leaf_child(tree, node_id, |child_id, text| {
        if lower_eos_vxlan_leaf(text, model, &mut acc) {
            consumed.mark(child_id);
        }
    });

    for vni in acc.created_vnis {
        if let Some(cfg) = model.overlays_mut().vxlan_vnis.get_mut(&vni) {
            if acc.source_interface.is_some() {
                cfg.source_interface.clone_from(&acc.source_interface);
            }
            cfg.udp_port = acc.udp_port;
            cfg.flood_vteps
                .extend(acc.global_flood_vteps.iter().copied());
        }
    }

    for (vlan, ips) in acc.per_vlan_flood {
        for cfg in model.overlays_mut().vxlan_vnis.values_mut() {
            if !cfg.is_l3 && cfg.vlan == Some(vlan) {
                cfg.flood_vteps.extend(ips.iter().copied());
            }
        }
    }

    for (vrf_name, mcast_ip) in acc.per_vrf_mcast {
        for cfg in model.overlays_mut().vxlan_vnis.values_mut() {
            if cfg.is_l3 && cfg.vrf.as_deref() == Some(vrf_name.as_str()) {
                cfg.multicast_group = Some(mcast_ip);
            }
        }
    }

    for (vlan, mcast_ip) in acc.per_vlan_mcast {
        for cfg in model.overlays_mut().vxlan_vnis.values_mut() {
            if !cfg.is_l3 && cfg.vlan == Some(vlan) {
                cfg.multicast_group = Some(mcast_ip);
            }
        }
    }

    mark_if_empty(tree, node_id, consumed);
}

/// Emits an Arista EOS `interface Vxlan1` stanza if `model.vxlan_vnis` is non-empty.
///
/// # Errors
///
/// Propagates [`RenderError`] if tree insertion fails.
pub fn emit_eos_vxlan(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    let Some(vxlan_vnis) = model.vxlan_vnis() else {
        return Ok(());
    };
    if vxlan_vnis.is_empty() {
        return Ok(());
    }
    let parent = add_line(tree, tree.root, "interface Vxlan1")?;
    if let Some(src) = vxlan_vnis
        .values()
        .find_map(|v| v.source_interface.as_deref())
    {
        add_line(tree, parent, &format!("vxlan source-interface {src}"))?;
    }
    let udp_port = vxlan_vnis
        .values()
        .map(|v| v.udp_port)
        .next()
        .unwrap_or(DEFAULT_VXLAN_UDP_PORT);
    add_line(tree, parent, &format!("vxlan udp-port {udp_port}"))?;

    for cfg in vxlan_vnis.values() {
        if cfg.is_l3 {
            if let Some(vrf) = &cfg.vrf {
                add_line(tree, parent, &format!("vxlan vrf {vrf} vni {}", cfg.vni))?;
                if let Some(mcast) = cfg.multicast_group {
                    add_line(
                        tree,
                        parent,
                        &format!("vxlan vrf {vrf} multicast group {mcast}"),
                    )?;
                }
            }
        } else if let Some(vlan) = cfg.vlan {
            add_line(tree, parent, &format!("vxlan vlan {vlan} vni {}", cfg.vni))?;
            if let Some(mcast) = cfg.multicast_group {
                add_line(
                    tree,
                    parent,
                    &format!("vxlan vlan {vlan} multicast group {mcast}"),
                )?;
            }
            if !cfg.flood_vteps.is_empty() {
                let vteps: Vec<String> = cfg.flood_vteps.iter().map(ToString::to_string).collect();
                add_line(
                    tree,
                    parent,
                    &format!("vxlan vlan {vlan} flood vtep {}", vteps.join(" ")),
                )?;
            }
        }
    }
    Ok(())
}

/// Lowers an Arista EOS `mlag configuration` stanza into `model.mlag`.
pub fn lower_eos_mlag_stanza(
    tree: &Tree,
    node_id: NodeId,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let mlag = model
        .switching_mut()
        .mlag
        .get_or_insert_with(MlagDomain::default);
    for_each_leaf_child(tree, node_id, |child_id, text| {
        let matched = if let Some(id) = text.strip_prefix("domain-id ") {
            mlag.domain_id = id.trim().to_string();
            true
        } else if let Some(iface) = text.strip_prefix("local-interface ") {
            mlag.local_interface = Some(iface.trim().to_string());
            true
        } else if let Some(addr) = text.strip_prefix("peer-address ")
            && let Ok(ip) = addr.trim().parse::<IpAddr>()
        {
            mlag.peer_address = Some(ip);
            true
        } else if let Some(link) = text.strip_prefix("peer-link ") {
            mlag.peer_link = Some(link.trim().to_string());
            true
        } else if text == "reload-delay mode lacp standby" {
            mlag.reload_delay_lacp_standby = true;
            true
        } else {
            false
        };
        if matched {
            consumed.mark(child_id);
        }
    });
    mark_if_empty(tree, node_id, consumed);
}

/// Emits an Arista EOS `mlag configuration` stanza when `model.mlag` is present.
///
/// # Errors
///
/// Propagates [`RenderError`] if tree insertion fails.
pub fn emit_eos_mlag(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    let Some(mlag) = model.mlag() else {
        return Ok(());
    };
    let mut em = TreeEmitter { tree, idemp: false };
    let parent = em.root("mlag configuration")?;
    em.opt(
        parent,
        "domain-id",
        (!mlag.domain_id.is_empty()).then_some(mlag.domain_id.as_str()),
    )?;
    em.opt(parent, "local-interface", mlag.local_interface.as_deref())?;
    em.opt(parent, "peer-address", mlag.peer_address)?;
    em.opt(parent, "peer-link", mlag.peer_link.as_deref())?;
    em.add_if(
        parent,
        mlag.reload_delay_lacp_standby,
        "reload-delay mode lacp standby",
    )
}

// ---------------------------------------------------------------------------
// Cisco NX-OS NVE (`interface nve<N>`) & vPC (`vpc domain <id>`)
// ---------------------------------------------------------------------------

/// Lowers a Cisco NX-OS `interface nve<N>` stanza into `model.vxlan_vnis`.
pub fn lower_nxos_nve_stanza(
    tree: &Tree,
    node_id: NodeId,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let mut source_interface: Option<String> = None;
    let mut touched_vnis: Vec<u32> = Vec::new();
    let children: Vec<NodeId> = tree.arena[node_id].children.iter().collect();

    for child_id in children {
        let Some(child) = tree.get(child_id) else {
            continue;
        };
        let text = child.text.trim();
        if let Some(src) = text.strip_prefix("source-interface ") {
            source_interface = Some(src.trim().to_string());
            consumed.mark(child_id);
        } else if let Some(rest) = text.strip_prefix("member vni ") {
            let tokens: Vec<&str> = rest.split_whitespace().collect();
            let Some(vni) = tokens.first().and_then(|t| t.parse::<u32>().ok()) else {
                continue;
            };
            let associate_vrf = tokens.get(1) == Some(&"associate-vrf");
            let entry = model
                .overlays_mut()
                .vxlan_vnis
                .entry(vni)
                .or_insert_with(|| {
                    if associate_vrf {
                        VxlanVniConfig::l3(vni, String::new())
                    } else {
                        VxlanVniConfig::l2(vni, 0)
                    }
                });
            if associate_vrf {
                entry.is_l3 = true;
                entry.vlan = None;
            }

            if child.is_leaf() {
                consumed.mark(child_id);
            } else {
                let sub_children: Vec<NodeId> = tree.arena[child_id].children.iter().collect();
                for sub_id in sub_children {
                    let Some(sub) = tree.get(sub_id) else {
                        continue;
                    };
                    let sub_text = sub.text.trim();
                    if sub_text == "associate-vrf" {
                        entry.is_l3 = true;
                        entry.vlan = None;
                        consumed.mark(sub_id);
                    } else if let Some(peer_s) = sub_text.strip_prefix("peer-ip ")
                        && let Ok(ip) = peer_s.trim().parse::<IpAddr>()
                    {
                        entry.flood_vteps.insert(ip);
                        consumed.mark(sub_id);
                    }
                    // `ingress-replication ...` has no IR field yet; keep in residual for lossless round-trip.
                }
                mark_if_empty(tree, child_id, consumed);
            }
            touched_vnis.push(vni);
        }
    }

    if let Some(src) = source_interface {
        for vni in touched_vnis {
            if let Some(cfg) = model.overlays_mut().vxlan_vnis.get_mut(&vni) {
                cfg.source_interface = Some(src.clone());
            }
        }
    }

    mark_if_empty(tree, node_id, consumed);
}

/// Emits a Cisco NX-OS `interface nve1` stanza when `model.vxlan_vnis` is non-empty.
///
/// # Errors
///
/// Propagates [`RenderError`] if tree insertion fails.
pub fn emit_nxos_nve(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    let Some(vxlan_vnis) = model.vxlan_vnis() else {
        return Ok(());
    };
    if vxlan_vnis.is_empty() {
        return Ok(());
    }
    let parent = add_line(tree, tree.root, "interface nve1")?;
    if let Some(src) = vxlan_vnis
        .values()
        .find_map(|v| v.source_interface.as_deref())
    {
        add_line(tree, parent, &format!("source-interface {src}"))?;
    }
    for cfg in vxlan_vnis.values() {
        if cfg.is_l3 {
            add_line(
                tree,
                parent,
                &format!("member vni {} associate-vrf", cfg.vni),
            )?;
        } else {
            let member = add_line(tree, parent, &format!("member vni {}", cfg.vni))?;
            for vtep in &cfg.flood_vteps {
                add_line(tree, member, &format!("peer-ip {vtep}"))?;
            }
        }
    }
    Ok(())
}

/// Lowers a Cisco NX-OS `vpc domain <id>` stanza into `model.mlag`.
pub fn lower_nxos_vpc_domain(
    tree: &Tree,
    node_id: NodeId,
    domain_id: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let mlag = model
        .switching_mut()
        .mlag
        .get_or_insert_with(MlagDomain::default);
    mlag.domain_id = domain_id.trim().to_string();

    for_each_leaf_child(tree, node_id, |child_id, text| {
        if let Some(rest) = text.strip_prefix("peer-keepalive destination ")
            && let Some(ip) = rest
                .split_whitespace()
                .next()
                .and_then(|t| t.parse::<IpAddr>().ok())
        {
            mlag.peer_address = Some(ip);
            consumed.mark(child_id);
        }
    });
    mark_if_empty(tree, node_id, consumed);
}

/// Emits a Cisco NX-OS `vpc domain <id>` stanza when `model.mlag` is present.
///
/// # Errors
///
/// Propagates [`RenderError`] if tree insertion fails.
pub fn emit_nxos_vpc_domain(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    let Some(mlag) = model.mlag() else {
        return Ok(());
    };
    if mlag.domain_id.is_empty() {
        return Ok(());
    }
    let parent = add_line(tree, tree.root, &format!("vpc domain {}", mlag.domain_id))?;
    if let Some(peer_ip) = mlag.peer_address {
        add_line(
            tree,
            parent,
            &format!("peer-keepalive destination {peer_ip}"),
        )?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Junos FHRP, VLAN rewrite, and tunnel helpers
// ---------------------------------------------------------------------------

/// Lowers Junos `set interfaces <if> unit <u> ...` tokens for VRRP, tunnel, and VLAN rewrite.
pub fn lower_junos_unit_evpn_topo(rest: &[&str], iface: &mut NeutralInterface) -> bool {
    // `family inet address <cidr> vrrp-group <id> virtual-address <ip>`
    // `family inet address <cidr> vrrp-group <id> priority <prio>`
    // `family inet address <cidr> vrrp-group <id> preempt`
    if rest.len() >= 6
        && rest[0] == "family"
        && rest[1] == "inet"
        && rest[2] == "address"
        && rest[4] == "vrrp-group"
        && let Ok(group_id) = rest[5].parse::<u16>()
    {
        match rest.get(6..) {
            Some(["virtual-address", ip_s]) => {
                if let Ok(ip) = ip_s.parse::<IpAddr>() {
                    upsert_fhrp_group(iface, FhrpProtocol::Vrrp, group_id, |g| {
                        g.virtual_ip = ip;
                    });
                    return true;
                }
            }
            Some(["priority", prio_s]) => {
                if let Ok(prio) = prio_s.parse::<u16>() {
                    upsert_fhrp_group(iface, FhrpProtocol::Vrrp, group_id, |g| {
                        g.priority = prio;
                    });
                    return true;
                }
            }
            Some(["preempt"]) => {
                upsert_fhrp_group(iface, FhrpProtocol::Vrrp, group_id, |g| {
                    g.preempt = true;
                });
                return true;
            }
            _ => {}
        }
    }

    // `tunnel source <ip>` / `tunnel destination <ip>` / `tunnel key <u32>`
    match rest {
        ["tunnel", "source", ip_s] => {
            if let Some(ip) = parse_ip_or_prefix(ip_s) {
                tunnel_mut(iface).source_ip = Some(ip);
                return true;
            }
        }
        ["tunnel", "destination", ip_s] => {
            if let Some(ip) = parse_ip_or_prefix(ip_s) {
                tunnel_mut(iface).destination_ip = Some(ip);
                return true;
            }
        }
        ["tunnel", "key", key_s] => {
            if let Ok(key) = key_s.parse::<u32>() {
                tunnel_mut(iface).tunnel_key = Some(key);
                return true;
            }
        }
        ["input-vlan-map", "pop"] => {
            iface.l2_mut().vlan_rewrite = Some(VlanRewrite::Pop);
            return true;
        }
        ["input-vlan-map", "push", "vlan-id", vid_s] => {
            if let Ok(vid) = vid_s.parse::<u16>() {
                iface.l2_mut().vlan_rewrite = Some(VlanRewrite::Push(vid));
                return true;
            }
        }
        ["input-vlan-map", "swap", "vlan-id", from_s, to_s] => {
            if let (Ok(from), Ok(to)) = (from_s.parse::<u16>(), to_s.parse::<u16>()) {
                iface.l2_mut().vlan_rewrite = Some(VlanRewrite::Swap(from, to));
                return true;
            }
        }
        _ => {}
    }

    false
}

/// Emits Junos `set interfaces <phys> unit <u> ...` lines for FHRP, tunnel, and VLAN rewrite.
///
/// # Errors
///
/// Propagates [`RenderError`] if tree insertion fails.
pub fn emit_junos_unit_evpn_topo(
    tree: &mut Tree,
    phys: &str,
    unit: &str,
    iface: &NeutralInterface,
) -> Result<(), RenderError> {
    let unit_prefix = format!("set interfaces {phys} unit {unit}");
    let mut groups = iface.fhrp_groups().to_vec();
    groups.sort_by_key(|g| (g.protocol, g.group_id, g.virtual_ip));
    for g in groups {
        if g.group_id == 0 {
            emit_junos_unit_vga(tree, &unit_prefix, iface, g.virtual_ip)?;
            continue;
        }
        if let Some(first_v4) = iface.ipv4_addresses().first() {
            let base = format!(
                "{unit_prefix} family inet address {first_v4} vrrp-group {}",
                g.group_id
            );
            add_line(
                tree,
                tree.root,
                &format!("{base} virtual-address {}", g.virtual_ip),
            )?;
            if g.priority != DEFAULT_FHRP_PRIORITY {
                add_line(tree, tree.root, &format!("{base} priority {}", g.priority))?;
            }
            if g.preempt {
                add_line(tree, tree.root, &format!("{base} preempt"))?;
            }
        }
    }

    let mut em = TreeEmitter { tree, idemp: false };
    let root = em.tree.root;
    if let Some(tun) = &iface.tunnel {
        em.opt(root, &format!("{unit_prefix} tunnel source"), tun.source_ip)?;
        em.opt(
            root,
            &format!("{unit_prefix} tunnel destination"),
            tun.destination_ip,
        )?;
        em.opt(root, &format!("{unit_prefix} tunnel key"), tun.tunnel_key)?;
    }

    if let Some(rw) = iface.vlan_rewrite() {
        let suffix = match rw {
            VlanRewrite::Pop => "pop".to_string(),
            VlanRewrite::Push(vid) => format!("push vlan-id {vid}"),
            VlanRewrite::Swap(from, to) => format!("swap vlan-id {from} {to}"),
        };
        em.root(&format!("{unit_prefix} input-vlan-map {suffix}"))?;
    }

    Ok(())
}

fn emit_junos_unit_vga(
    tree: &mut Tree,
    unit_prefix: &str,
    iface: &NeutralInterface,
    vip: IpAddr,
) -> Result<(), RenderError> {
    let entry = match vip {
        IpAddr::V4(vip4) => iface
            .ipv4_addresses()
            .iter()
            .find(|p| p.contains(vip4))
            .or_else(|| iface.ipv4_addresses().first())
            .map(|a| ("inet", a.to_string())),
        IpAddr::V6(vip6) => iface
            .ipv6_addresses()
            .iter()
            .find(|p| p.contains(vip6))
            .or_else(|| iface.ipv6_addresses().first())
            .map(|a| ("inet6", a.to_string())),
    };
    if let Some((family, addr)) = entry {
        add_line(
            tree,
            tree.root,
            &format!("{unit_prefix} family {family} address {addr} virtual-gateway-address {vip}"),
        )?;
    }
    Ok(())
}
