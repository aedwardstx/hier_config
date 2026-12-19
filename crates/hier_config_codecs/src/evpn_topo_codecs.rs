//! Shared bidirectional lowering and emission helpers for EVPN/VXLAN, MLAG/vPC,
//! FHRP (VRRP/HSRP), GRE/IPsec tunnels, and 802.1Q VLAN tag rewrites across
//! EOS, NX-OS, IOS, and Junos codecs.

use hier_config_core::{NodeId, Tree};
use hier_config_ir::codec::RenderError;
use hier_config_ir::evpn::{
    DEFAULT_FHRP_PRIORITY, DEFAULT_VXLAN_UDP_PORT, FhrpProtocol, FirstHopRedundancyGroup,
    MlagDomain, TunnelConfig, VlanRewrite, VxlanVniConfig,
};
use hier_config_ir::residual::ConsumedNodes;
use hier_config_ir::schema::{NeutralConfig, NeutralInterface};
use hier_config_ir::secret::SecretValue;
use std::collections::BTreeSet;
use std::net::IpAddr;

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
        tree.add_child(
            parent,
            &format!("{kw} {} {ip_kw} {}", g.group_id, g.virtual_ip),
            false,
            false,
        )?;
        if g.priority != DEFAULT_FHRP_PRIORITY {
            tree.add_child(
                parent,
                &format!("{kw} {} {prio_kw} {}", g.group_id, g.priority),
                false,
                false,
            )?;
        }
        if g.preempt {
            tree.add_child(
                parent,
                &format!("{kw} {} preempt", g.group_id),
                false,
                false,
            )?;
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
        if let Ok(ip) = rest.trim().parse::<IpAddr>() {
            iface
                .tunnel
                .get_or_insert_with(|| Box::new(TunnelConfig::default()))
                .source_ip = Some(ip);
            return true;
        }
        return false;
    }
    if let Some(rest) = text.strip_prefix("tunnel destination ") {
        if let Ok(ip) = rest.trim().parse::<IpAddr>() {
            iface
                .tunnel
                .get_or_insert_with(|| Box::new(TunnelConfig::default()))
                .destination_ip = Some(ip);
            return true;
        }
        return false;
    }
    if let Some(rest) = text.strip_prefix("tunnel key ") {
        if let Ok(key) = rest.trim().parse::<u32>() {
            iface
                .tunnel
                .get_or_insert_with(|| Box::new(TunnelConfig::default()))
                .tunnel_key = Some(key);
            return true;
        }
        return false;
    }
    if let Some(rest) = text.strip_prefix("tunnel protection ipsec profile ") {
        let profile = rest.trim();
        if !profile.is_empty() {
            iface
                .tunnel
                .get_or_insert_with(|| Box::new(TunnelConfig::default()))
                .ipsec_profile = Some(profile.to_string());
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
            iface
                .tunnel
                .get_or_insert_with(|| Box::new(TunnelConfig::default()))
                .pre_shared_key = Some(SecretValue::new(psk));
            return true;
        }
        return false;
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
    if let Some(src) = tun.source_ip {
        tree.add_child(parent, &format!("tunnel source {src}"), false, false)?;
    }
    if let Some(dst) = tun.destination_ip {
        tree.add_child(parent, &format!("tunnel destination {dst}"), false, false)?;
    }
    if let Some(key) = tun.tunnel_key {
        tree.add_child(parent, &format!("tunnel key {key}"), false, false)?;
    }
    if let Some(profile) = &tun.ipsec_profile {
        tree.add_child(
            parent,
            &format!("tunnel protection ipsec profile {profile}"),
            false,
            false,
        )?;
    }
    if let Some(psk) = &tun.pre_shared_key {
        tree.add_child(
            parent,
            &format!("tunnel ipsec pre-shared-key {}", psk.reveal()),
            false,
            false,
        )?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// VLAN tag rewrite helpers (IOS / EOS / NX-OS)
// ---------------------------------------------------------------------------

/// Attempts to lower a CLI interface line for 802.1Q VLAN tag push/pop/swap.
pub fn lower_vlan_rewrite_line(text: &str, iface: &mut NeutralInterface) -> bool {
    let tokens: Vec<&str> = text.split_whitespace().collect();
    // `switchport vlan mapping <from> <to>`
    if tokens.len() == 5
        && tokens[0] == "switchport"
        && tokens[1] == "vlan"
        && tokens[2] == "mapping"
        && let (Ok(from), Ok(to)) = (tokens[3].parse::<u16>(), tokens[4].parse::<u16>())
    {
        iface.l2_mut().vlan_rewrite = Some(VlanRewrite::Swap(from, to));
        return true;
    }
    // `switchport vlan mapping dot1q-tunnel <vid>`
    if tokens.len() == 5
        && tokens[0] == "switchport"
        && tokens[1] == "vlan"
        && tokens[2] == "mapping"
        && tokens[3] == "dot1q-tunnel"
        && let Ok(vid) = tokens[4].parse::<u16>()
    {
        iface.l2_mut().vlan_rewrite = Some(VlanRewrite::Push(vid));
        return true;
    }
    // `rewrite ingress tag push dot1q <vid> [symmetric]`
    if tokens.len() >= 6
        && tokens[0] == "rewrite"
        && tokens[1] == "ingress"
        && tokens[2] == "tag"
        && tokens[3] == "push"
        && tokens[4].eq_ignore_ascii_case("dot1q")
        && let Ok(vid) = tokens[5].parse::<u16>()
    {
        iface.l2_mut().vlan_rewrite = Some(VlanRewrite::Push(vid));
        return true;
    }
    // `rewrite ingress tag pop 1 [symmetric]`
    if tokens.len() >= 5
        && tokens[0] == "rewrite"
        && tokens[1] == "ingress"
        && tokens[2] == "tag"
        && tokens[3] == "pop"
    {
        iface.l2_mut().vlan_rewrite = Some(VlanRewrite::Pop);
        return true;
    }
    // `rewrite ingress tag translate 1-to-1 dot1q <from> <to> [symmetric]`
    if tokens.len() >= 8
        && tokens[0] == "rewrite"
        && tokens[1] == "ingress"
        && tokens[2] == "tag"
        && tokens[3] == "translate"
        && tokens[5].eq_ignore_ascii_case("dot1q")
        && let (Ok(from), Ok(to)) = (tokens[6].parse::<u16>(), tokens[7].parse::<u16>())
    {
        iface.l2_mut().vlan_rewrite = Some(VlanRewrite::Swap(from, to));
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
    tree.add_child(parent, &line, false, false)?;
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
            let ips: Vec<IpAddr> = rest
                .iter()
                .filter_map(|t| t.parse::<IpAddr>().ok())
                .collect();
            if !ips.is_empty() {
                acc.global_flood_vteps.extend(ips);
                return true;
            }
        }
        ["vxlan", "vlan", vlan_s, "flood", "vtep", rest @ ..] => {
            if let Ok(vlan) = vlan_s.parse::<u16>() {
                let ips: Vec<IpAddr> = rest
                    .iter()
                    .filter_map(|t| t.parse::<IpAddr>().ok())
                    .collect();
                if !ips.is_empty() {
                    acc.per_vlan_flood.push((vlan, ips));
                    return true;
                }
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

    let children: Vec<NodeId> = tree.arena[node_id].children.iter().collect();
    for child_id in children {
        let Some(child) = tree.get(child_id) else {
            continue;
        };
        if child.is_leaf() && lower_eos_vxlan_leaf(child.text.trim(), model, &mut acc) {
            consumed.mark(child_id);
        }
    }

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

    if tree.arena[node_id].children.is_empty() {
        consumed.mark(node_id);
    }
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
    let parent = tree.add_child(tree.root, "interface Vxlan1", false, false)?;
    if let Some(src) = vxlan_vnis
        .values()
        .find_map(|v| v.source_interface.as_deref())
    {
        tree.add_child(
            parent,
            &format!("vxlan source-interface {src}"),
            false,
            false,
        )?;
    }
    let udp_port = vxlan_vnis
        .values()
        .map(|v| v.udp_port)
        .next()
        .unwrap_or(DEFAULT_VXLAN_UDP_PORT);
    tree.add_child(parent, &format!("vxlan udp-port {udp_port}"), false, false)?;

    for cfg in vxlan_vnis.values() {
        if cfg.is_l3 {
            if let Some(vrf) = &cfg.vrf {
                tree.add_child(
                    parent,
                    &format!("vxlan vrf {vrf} vni {}", cfg.vni),
                    false,
                    false,
                )?;
            }
        } else if let Some(vlan) = cfg.vlan {
            tree.add_child(
                parent,
                &format!("vxlan vlan {vlan} vni {}", cfg.vni),
                false,
                false,
            )?;
            if !cfg.flood_vteps.is_empty() {
                let vteps: Vec<String> = cfg.flood_vteps.iter().map(ToString::to_string).collect();
                tree.add_child(
                    parent,
                    &format!("vxlan vlan {vlan} flood vtep {}", vteps.join(" ")),
                    false,
                    false,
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
    let children: Vec<NodeId> = tree.arena[node_id].children.iter().collect();
    for child_id in children {
        let Some(child) = tree.get(child_id) else {
            continue;
        };
        if !child.is_leaf() {
            continue;
        }
        let text = child.text.trim();
        if let Some(id) = text.strip_prefix("domain-id ") {
            mlag.domain_id = id.trim().to_string();
            consumed.mark(child_id);
        } else if let Some(iface) = text.strip_prefix("local-interface ") {
            mlag.local_interface = Some(iface.trim().to_string());
            consumed.mark(child_id);
        } else if let Some(addr) = text.strip_prefix("peer-address ")
            && let Ok(ip) = addr.trim().parse::<IpAddr>()
        {
            mlag.peer_address = Some(ip);
            consumed.mark(child_id);
        } else if let Some(link) = text.strip_prefix("peer-link ") {
            mlag.peer_link = Some(link.trim().to_string());
            consumed.mark(child_id);
        } else if text == "reload-delay mode lacp standby" {
            mlag.reload_delay_lacp_standby = true;
            consumed.mark(child_id);
        }
    }
    if tree.arena[node_id].children.is_empty() {
        consumed.mark(node_id);
    }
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
    let parent = tree.add_child(tree.root, "mlag configuration", false, false)?;
    if !mlag.domain_id.is_empty() {
        tree.add_child(
            parent,
            &format!("domain-id {}", mlag.domain_id),
            false,
            false,
        )?;
    }
    if let Some(local_if) = &mlag.local_interface {
        tree.add_child(parent, &format!("local-interface {local_if}"), false, false)?;
    }
    if let Some(peer_ip) = mlag.peer_address {
        tree.add_child(parent, &format!("peer-address {peer_ip}"), false, false)?;
    }
    if let Some(peer_link) = &mlag.peer_link {
        tree.add_child(parent, &format!("peer-link {peer_link}"), false, false)?;
    }
    if mlag.reload_delay_lacp_standby {
        tree.add_child(parent, "reload-delay mode lacp standby", false, false)?;
    }
    Ok(())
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
                if tree.arena[child_id].children.is_empty() {
                    consumed.mark(child_id);
                }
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

    if tree.arena[node_id].children.is_empty() {
        consumed.mark(node_id);
    }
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
    let parent = tree.add_child(tree.root, "interface nve1", false, false)?;
    if let Some(src) = vxlan_vnis
        .values()
        .find_map(|v| v.source_interface.as_deref())
    {
        tree.add_child(parent, &format!("source-interface {src}"), false, false)?;
    }
    for cfg in vxlan_vnis.values() {
        if cfg.is_l3 {
            tree.add_child(
                parent,
                &format!("member vni {} associate-vrf", cfg.vni),
                false,
                false,
            )?;
        } else {
            let member =
                tree.add_child(parent, &format!("member vni {}", cfg.vni), false, false)?;
            for vtep in &cfg.flood_vteps {
                tree.add_child(member, &format!("peer-ip {vtep}"), false, false)?;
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

    let children: Vec<NodeId> = tree.arena[node_id].children.iter().collect();
    for child_id in children {
        let Some(child) = tree.get(child_id) else {
            continue;
        };
        if !child.is_leaf() {
            continue;
        }
        let text = child.text.trim();
        if let Some(rest) = text.strip_prefix("peer-keepalive destination ") {
            let tokens: Vec<&str> = rest.split_whitespace().collect();
            if let Some(ip) = tokens.first().and_then(|t| t.parse::<IpAddr>().ok()) {
                mlag.peer_address = Some(ip);
                consumed.mark(child_id);
            }
        }
    }
    if tree.arena[node_id].children.is_empty() {
        consumed.mark(node_id);
    }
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
    let parent = tree.add_child(
        tree.root,
        &format!("vpc domain {}", mlag.domain_id),
        false,
        false,
    )?;
    if let Some(peer_ip) = mlag.peer_address {
        tree.add_child(
            parent,
            &format!("peer-keepalive destination {peer_ip}"),
            false,
            false,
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
            let parsed_ip = ip_s.parse::<IpAddr>().ok().or_else(|| {
                ip_s.parse::<hier_config_ir::primitives::IpPrefix>()
                    .ok()
                    .map(hier_config_ir::primitives::IpPrefix::addr)
            });
            if let Some(ip) = parsed_ip {
                iface
                    .tunnel
                    .get_or_insert_with(|| Box::new(TunnelConfig::default()))
                    .source_ip = Some(ip);
                return true;
            }
        }
        ["tunnel", "destination", ip_s] => {
            let parsed_ip = ip_s.parse::<IpAddr>().ok().or_else(|| {
                ip_s.parse::<hier_config_ir::primitives::IpPrefix>()
                    .ok()
                    .map(hier_config_ir::primitives::IpPrefix::addr)
            });
            if let Some(ip) = parsed_ip {
                iface
                    .tunnel
                    .get_or_insert_with(|| Box::new(TunnelConfig::default()))
                    .destination_ip = Some(ip);
                return true;
            }
        }
        ["tunnel", "key", key_s] => {
            if let Ok(key) = key_s.parse::<u32>() {
                iface
                    .tunnel
                    .get_or_insert_with(|| Box::new(TunnelConfig::default()))
                    .tunnel_key = Some(key);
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
    let mut groups = iface.fhrp_groups().to_vec();
    groups.sort_by_key(|g| (g.protocol, g.group_id, g.virtual_ip));
    for g in groups {
        if g.group_id == 0 {
            emit_junos_unit_vga(tree, phys, unit, iface, g.virtual_ip)?;
            continue;
        }
        if let Some(first_v4) = iface.ipv4_addresses().first() {
            let base = format!(
                "set interfaces {phys} unit {unit} family inet address {first_v4} vrrp-group {}",
                g.group_id
            );
            tree.add_child(
                tree.root,
                &format!("{base} virtual-address {}", g.virtual_ip),
                false,
                false,
            )?;
            if g.priority != DEFAULT_FHRP_PRIORITY {
                tree.add_child(
                    tree.root,
                    &format!("{base} priority {}", g.priority),
                    false,
                    false,
                )?;
            }
            if g.preempt {
                tree.add_child(tree.root, &format!("{base} preempt"), false, false)?;
            }
        }
    }

    if let Some(tun) = &iface.tunnel {
        if let Some(src) = tun.source_ip {
            tree.add_child(
                tree.root,
                &format!("set interfaces {phys} unit {unit} tunnel source {src}"),
                false,
                false,
            )?;
        }
        if let Some(dst) = tun.destination_ip {
            tree.add_child(
                tree.root,
                &format!("set interfaces {phys} unit {unit} tunnel destination {dst}"),
                false,
                false,
            )?;
        }
        if let Some(key) = tun.tunnel_key {
            tree.add_child(
                tree.root,
                &format!("set interfaces {phys} unit {unit} tunnel key {key}"),
                false,
                false,
            )?;
        }
    }

    if let Some(rw) = iface.vlan_rewrite() {
        let line = match rw {
            VlanRewrite::Pop => format!("set interfaces {phys} unit {unit} input-vlan-map pop"),
            VlanRewrite::Push(vid) => {
                format!("set interfaces {phys} unit {unit} input-vlan-map push vlan-id {vid}")
            }
            VlanRewrite::Swap(from, to) => {
                format!("set interfaces {phys} unit {unit} input-vlan-map swap vlan-id {from} {to}")
            }
        };
        tree.add_child(tree.root, &line, false, false)?;
    }

    Ok(())
}

fn emit_junos_unit_vga(
    tree: &mut Tree,
    phys: &str,
    unit: &str,
    iface: &NeutralInterface,
    vip: IpAddr,
) -> Result<(), RenderError> {
    match vip {
        IpAddr::V4(vip4) => {
            if let Some(addr4) = iface
                .ipv4_addresses()
                .iter()
                .find(|p| p.contains(vip4))
                .or_else(|| iface.ipv4_addresses().first())
            {
                tree.add_child(
                    tree.root,
                    &format!(
                        "set interfaces {phys} unit {unit} family inet address {addr4} virtual-gateway-address {vip4}"
                    ),
                    false,
                    false,
                )?;
            }
        }
        IpAddr::V6(vip6) => {
            if let Some(addr6) = iface
                .ipv6_addresses()
                .iter()
                .find(|p| p.contains(vip6))
                .or_else(|| iface.ipv6_addresses().first())
            {
                tree.add_child(
                    tree.root,
                    &format!(
                        "set interfaces {phys} unit {unit} family inet6 address {addr6} virtual-gateway-address {vip6}"
                    ),
                    false,
                    false,
                )?;
            }
        }
    }
    Ok(())
}
