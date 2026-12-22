#[allow(clippy::wildcard_imports)]
use super::*;

#[allow(clippy::too_many_lines)]
pub(super) fn lower_common_iface_tokens(
    name: &str,
    rest: &[&str],
    model: &mut NeutralConfig,
    state: &mut JunosLowerState,
) -> Option<bool> {
    match rest {
        ["apply-groups", groups @ ..] if !groups.is_empty() => {
            ensure_interface(model, name);
            let entry = state
                .iface_apply_groups
                .entry(name.to_string())
                .or_default();
            entry.extend(iter_bracketed(groups).map(str::to_string));
            Some(false)
        }
        ["description", desc_parts @ ..] if !desc_parts.is_empty() => {
            ensure_interface(model, name).set_description(clean_junos_description(desc_parts));
            Some(true)
        }
        ["disable"] => {
            ensure_interface(model, name).enabled = Some(false);
            Some(true)
        }
        [kw @ ("no-traps" | "traps")] => {
            ensure_interface(model, name)
                .protocols_mut()
                .snmp_trap_link_status = Some(*kw == "traps");
            Some(true)
        }
        _ => None,
    }
}

pub(super) fn lower_native_vlan(
    iface_name: &str,
    vid_str: &str,
    ctx: &mut JunosLowerCtx<'_>,
) -> bool {
    if let Some(vid) = parse_vlan_id(vid_str) {
        ctx.iface(iface_name).l2_mut().native_vlan = Some(vid);
        ctx.rref(
            StructureKind::Vlan,
            vid.to_string(),
            format!("interface {iface_name} native_vlan"),
        );
        true
    } else {
        ctx.iface(iface_name);
        ctx.state.pending_native_vlans.push((
            iface_name.to_string(),
            vid_str.to_string(),
            ctx.node_id,
        ));
        false
    }
}

pub(super) fn lower_interface_tokens(
    phys_name: &str,
    rest: &[&str],
    ctx: &mut JunosLowerCtx<'_>,
) -> bool {
    if let Some(res) = lower_common_iface_tokens(phys_name, rest, ctx.model, ctx.state) {
        return res;
    }
    match rest {
        ["mtu", s] => s.parse::<u32>().is_ok_and(|m| {
            ctx.iface(phys_name).mtu = Some(m);
            true
        }),
        [
            "ether-options" | "gigether-options",
            "802.3ad" | "redundant-parent",
            ae_name,
        ] => {
            ctx.iface(phys_name).set_bundle_id((*ae_name).to_string());
            ctx.rref(
                StructureKind::Interface,
                *ae_name,
                format!("interface {phys_name} bundle_id"),
            );
            true
        }
        ["native-vlan-id", vid_str] => lower_native_vlan(phys_name, vid_str, ctx),
        ["esi", esi_rest @ ..] => {
            lower_junos_interface_esi(phys_name, esi_rest, ctx.model);
            false
        }
        ["aggregated-ether-options", "lacp", ..] => {
            ctx.iface(phys_name);
            false
        }
        ["tunnel", ..] => lower_junos_unit_evpn_topo(rest, ctx.iface(phys_name)),
        ["unit", unit_str, unit_rest @ ..] => {
            lower_unit_tokens(&format!("{phys_name}.{unit_str}"), unit_rest, ctx)
        }
        _ => false,
    }
}

pub(super) fn lower_unit_tokens(
    logical_name: &str,
    rest: &[&str],
    ctx: &mut JunosLowerCtx<'_>,
) -> bool {
    if let Some(res) = lower_common_iface_tokens(logical_name, rest, ctx.model, ctx.state) {
        return res;
    }
    match rest {
        [
            "encapsulation",
            "vlan-bridge" | "ethernet" | "frame-relay" | "vlan",
        ] => {
            ctx.iface(logical_name);
            false
        }
        ["peer-unit", peer_u] => {
            ctx.iface(logical_name);
            if !ctx.forwarding_only
                && let Some((phys, _)) = logical_name.split_once('.')
            {
                let peer_iface = format!("{phys}.{peer_u}");
                vext(ctx.vendor_ext)
                    .interface_peers
                    .insert(logical_name.to_string(), peer_iface.clone());
                ctx.rref(
                    StructureKind::Interface,
                    peer_iface,
                    format!("interface {logical_name} peer-unit"),
                );
            }
            false
        }
        ["vlan-rewrite", "translate", from_s, to_s] => {
            lower_junos_vlan_rewrite_translate(logical_name, from_s, to_s, ctx.model)
        }
        ["vlan-id", vid_str] => vid_str.parse::<u16>().is_ok_and(|vid| {
            ctx.iface(logical_name).l2_mut().access_vlan = Some(vid);
            ctx.rref(
                StructureKind::Vlan,
                vid.to_string(),
                format!("interface {logical_name} access_vlan"),
            );
            true
        }),
        ["family", family, family_rest @ ..] => {
            lower_junos_unit_evpn_topo(rest, ctx.iface(logical_name))
                || lower_unit_family_tokens(logical_name, family, family_rest, ctx)
        }
        _ => lower_junos_unit_evpn_topo(rest, ctx.iface(logical_name)),
    }
}

pub(super) fn lower_junos_interface_esi(
    phys_name: &str,
    esi_rest: &[&str],
    model: &mut NeutralConfig,
) {
    let iface = ensure_interface(model, phys_name);
    let cfg = iface
        .protocols_mut()
        .evpn_esi
        .get_or_insert_with(hier_config_ir::EvpnEsiConfig::default);
    match esi_rest {
        ["all-active"] => cfg.all_active = Some(true),
        ["single-active"] => cfg.all_active = Some(false),
        [val] if val.contains(':') || *val == "auto-derive" => {
            cfg.esi = Some((*val).to_string());
        }
        ["auto-derive", ..] => {
            cfg.esi = Some("auto-derive".to_string());
        }
        _ => {}
    }
}

pub(super) fn lower_junos_static_arp(
    logical_name: &str,
    cidr: &str,
    arp_ip: &str,
    arp_rest: &[&str],
    model: &mut NeutralConfig,
) {
    let iface = ensure_interface(model, logical_name);
    if let Ok(prefix) = cidr.parse::<Ipv4Prefix>() {
        push_unique(&mut iface.l3_mut().ipv4_addresses, prefix);
    }
    let l2_iface = find_kw_value(arp_rest, "l2-interface");
    let mac_addr = find_kw_value(arp_rest, "mac");
    if let Ok(ip) = arp_ip.parse::<IpAddr>() {
        if let Some(existing) = iface
            .l3_mut()
            .static_arp_entries
            .iter_mut()
            .find(|e| e.ip == ip)
        {
            if let Some(m) = mac_addr {
                existing.mac = Some(m.to_string());
            }
            if let Some(l2) = l2_iface {
                existing.l2_interface = Some(l2.to_string());
            }
        } else {
            iface
                .l3_mut()
                .static_arp_entries
                .push(hier_config_ir::StaticArpEntry {
                    ip,
                    mac: mac_addr.map(str::to_string),
                    l2_interface: l2_iface.map(str::to_string),
                });
        }
    }
    if let Some(l2_if) = l2_iface {
        ensure_interface(model, l2_if);
    }
}

pub(super) fn register_junos_vga(iface: &mut NeutralInterface, vip: IpAddr) {
    if !iface
        .fhrp_groups()
        .iter()
        .any(|g| g.group_id == 0 && g.virtual_ip == vip)
    {
        iface
            .protocols_mut()
            .fhrp_groups
            .push(FirstHopRedundancyGroup {
                protocol: FhrpProtocol::Vrrp,
                group_id: 0,
                virtual_ip: vip,
                priority: 255,
                preempt: true,
                auth: None,
                virtual_mac: None,
            });
    }
}

pub(super) fn lower_unit_inet_vga(
    logical_name: &str,
    is_v6: bool,
    cidr: &str,
    vga_s: &str,
    model: &mut NeutralConfig,
) -> bool {
    let Ok(vip) = vga_s.parse::<IpAddr>() else {
        return false;
    };
    let iface = ensure_interface(model, logical_name);
    if is_v6 {
        let Ok(prefix) = cidr.parse::<Ipv6Prefix>() else {
            return false;
        };
        push_unique(&mut iface.l3_mut().ipv6_addresses, prefix);
    } else {
        let Ok(prefix) = cidr.parse::<Ipv4Prefix>() else {
            return false;
        };
        push_unique(&mut iface.l3_mut().ipv4_addresses, prefix);
    }
    register_junos_vga(iface, vip);
    true
}

#[allow(clippy::too_many_lines)]
pub(super) fn lower_unit_family_tokens(
    logical_name: &str,
    family: &str,
    rest: &[&str],
    ctx: &mut JunosLowerCtx<'_>,
) -> bool {
    match (family, rest) {
        ("inet", ["address", cidr]) => {
            return cidr.parse::<Ipv4Prefix>().is_ok_and(|pfx| {
                push_unique(&mut ctx.iface(logical_name).l3_mut().ipv4_addresses, pfx);
                true
            });
        }
        ("inet", ["address", cidr, "virtual-gateway-address", vga_s, ..]) => {
            return lower_unit_inet_vga(logical_name, false, cidr, vga_s, ctx.model);
        }
        ("inet", ["address", cidr, "arp", arp_ip, arp_rest @ ..]) => {
            lower_junos_static_arp(logical_name, cidr, arp_ip, arp_rest, ctx.model);
            return false;
        }
        ("inet6", ["address", cidr]) => {
            return cidr.parse::<Ipv6Prefix>().is_ok_and(|pfx| {
                push_unique(&mut ctx.iface(logical_name).l3_mut().ipv6_addresses, pfx);
                true
            });
        }
        ("inet6", ["address", cidr, "virtual-gateway-address", vga_s, ..]) => {
            return lower_unit_inet_vga(logical_name, true, cidr, vga_s, ctx.model);
        }
        ("inet", ["dhcp", ..]) | ("iso", []) => {
            ctx.iface(logical_name);
        }
        ("iso", ["address", net_s]) => {
            return IsisNetAddress::parse(net_s).is_some_and(|net| {
                ctx.iface(logical_name);
                ctx.state.isis.get_or_insert_default().net_address = Some(net);
                true
            });
        }
        ("inet", ["mtu", mtu_str]) => {
            return set_parsed_opt(&mut ctx.iface(logical_name).mtu, mtu_str);
        }
        ("inet" | "inet6", ["rpf-check"]) => {
            ctx.iface(logical_name).l3_mut().urpf_mode = Some(UrpfMode::Strict);
        }
        ("inet" | "inet6", ["rpf-check", "mode", "loose"]) => {
            ctx.iface(logical_name).l3_mut().urpf_mode = Some(UrpfMode::Loose);
        }
        ("inet" | "inet6", ["filter", filter_rest @ ..]) => {
            return lower_unit_filter_tokens(logical_name, family, filter_rest, ctx);
        }
        ("ethernet-switching", []) => {
            ctx.iface(logical_name)
                .l2_mut()
                .mode
                .get_or_insert(SwitchportMode::Access);
        }
        ("ethernet-switching", ["interface-mode" | "port-mode", m @ ("access" | "trunk")]) => {
            ctx.iface(logical_name).l2_mut().mode = Some(if *m == "access" {
                SwitchportMode::Access
            } else {
                SwitchportMode::Trunk
            });
        }
        ("ethernet-switching", ["native-vlan-id", vid_str]) => {
            return lower_native_vlan(logical_name, vid_str, ctx);
        }
        ("ethernet-switching", ["vlan-rewrite", "translate", from_s, to_s]) => {
            return lower_junos_vlan_rewrite_translate(logical_name, from_s, to_s, ctx.model);
        }
        ("ethernet-switching", ["vlan", "members", members @ ..]) if !members.is_empty() => {
            ctx.iface(logical_name);
            for cleaned in iter_bracketed(members) {
                ctx.state.pending_iface_vlans.push((
                    logical_name.to_string(),
                    cleaned.to_string(),
                    ctx.node_id,
                    ctx.line.to_string(),
                ));
            }
            return false;
        }
        _ => return false,
    }
    true
}

pub(super) fn lower_unit_filter_tokens(
    logical_name: &str,
    family: &str,
    filter_rest: &[&str],
    ctx: &mut JunosLowerCtx<'_>,
) -> bool {
    match filter_rest {
        ["group", grp] => {
            if ctx.forwarding_only {
                ctx.consumed.mark_skipped_by_mode(ctx.node_id);
                return false;
            }
            ensure_interface(ctx.model, logical_name);
            vext(ctx.vendor_ext)
                .interface_filter_groups
                .insert(logical_name.to_string(), (*grp).to_string());
            true
        }
        [dir @ ("input" | "output"), acl_name]
        | [dir @ ("input" | "output"), "filter-name", acl_name] => {
            lower_unit_filter_ref(logical_name, family, dir, acl_name, ctx.model, true);
            true
        }
        [list_dir @ ("input-list" | "output-list"), list_tokens @ ..]
            if !list_tokens.is_empty() =>
        {
            let dir = if *list_dir == "input-list" {
                "input"
            } else {
                "output"
            };
            let mut any = false;
            for acl_name in iter_bracketed(list_tokens) {
                let kind = if family == "inet6" {
                    StructureKind::Ipv6Acl
                } else {
                    StructureKind::Ipv4Acl
                };
                lower_unit_filter_ref(logical_name, family, dir, acl_name, ctx.model, false);
                ctx.rref(
                    kind,
                    acl_name,
                    format!("interface:{logical_name}:{family}:{list_dir}"),
                );
                any = true;
            }
            any
        }
        _ => false,
    }
}

pub(super) fn lower_unit_filter_ref(
    logical_name: &str,
    family: &str,
    dir: &str,
    acl_name: &str,
    model: &mut NeutralConfig,
    overwrite: bool,
) {
    let sec = ensure_interface(model, logical_name).security_mut();
    let slot = match (family, dir) {
        ("inet", "input") => &mut sec.ingress_ipv4_acl,
        ("inet", _) => &mut sec.egress_ipv4_acl,
        (_, "input") => &mut sec.ingress_ipv6_acl,
        _ => &mut sec.egress_ipv6_acl,
    };
    if overwrite || slot.is_none() {
        *slot = Some(acl_name.to_string());
    }
}

pub(super) fn lower_vlan_stanza(
    vlan_name: &str,
    rest: &[&str],
    ctx: &mut JunosLowerCtx<'_>,
) -> bool {
    match rest {
        ["vlan-id", vid_str] => return lower_vlan_tokens(vlan_name, vid_str, ctx.model),
        ["vxlan", "vni", vni_s] => {
            return vni_s.parse::<u32>().is_ok_and(|vni| {
                ctx.state
                    .pending_vlan_vnis
                    .push((vlan_name.to_string(), vni));
                true
            });
        }
        ["vxlan", "encapsulate-inner-vlan"] => {
            ctx.state
                .encapsulate_inner_vlan_vlans
                .insert(vlan_name.to_string());
            return false;
        }
        ["interface", iface_name] => {
            ctx.iface(iface_name);
            ctx.state
                .pending_vlan_ifaces
                .push((vlan_name.to_string(), (*iface_name).to_string()));
        }
        ["l3-interface", irb_name] => {
            ctx.iface(irb_name);
            ctx.state
                .pending_vlan_l3_ifaces
                .push((vlan_name.to_string(), (*irb_name).to_string()));
        }
        ["switch-options", "interface", iface_name] => {
            ctx.iface(iface_name);
            ctx.state
                .pending_vlan_switch_opts
                .entry(vlan_name.to_string())
                .or_default()
                .insert((*iface_name).to_string());
        }
        ["forwarding-options", "dhcp-security", dhcp_rest @ ..] => {
            return lower_vlan_dhcp_security(vlan_name, dhcp_rest, ctx.state);
        }
        _ => return false,
    }
    true
}

pub(super) fn lower_vlan_dhcp_security(
    vlan_name: &str,
    rest: &[&str],
    state: &mut JunosLowerState,
) -> bool {
    let entry = state
        .pending_vlan_dhcp_sec
        .entry(vlan_name.to_string())
        .or_default();
    match rest {
        ["mine-dhcp-client-options"] => entry.mine_v4 = true,
        ["mine-dhcpv6-client-options"] => entry.mine_v6 = true,
        ["group", gname, "overrides", ov @ ..] if !ov.is_empty() => {
            entry
                .groups
                .entry((*gname).to_string())
                .or_default()
                .overrides = Some(ov.join(" "));
        }
        ["group", gname, "interface", iface] => {
            entry
                .groups
                .entry((*gname).to_string())
                .or_default()
                .interfaces
                .insert((*iface).to_string());
        }
        _ => return false,
    }
    true
}

pub(super) fn lower_junos_mac_limit(
    target: &str,
    rest: &[&str],
    state: &mut JunosLowerState,
) -> bool {
    let entry = state
        .pending_mac_limits
        .entry(target.to_string())
        .or_default();
    match rest {
        [limit_s] => set_parsed_opt(&mut entry.0, limit_s),
        ["packet-action", act @ ..] if !act.is_empty() => {
            entry.1 = Some(act.join(" "));
            true
        }
        _ => false,
    }
}

pub(super) fn lower_junos_dot1x_interface(
    target: &str,
    rest: &[&str],
    state: &mut JunosLowerState,
) -> bool {
    if rest.is_empty() {
        return false;
    }
    let nac = state.pending_dot1x.entry(target.to_string()).or_default();
    nac.dot1x_enabled = true;
    let mut i = 0;
    while i < rest.len() {
        let next = rest.get(i + 1).copied();
        match (rest[i], next) {
            ("mac-radius", _) => {
                nac.mab_enabled = true;
                return true;
            }
            ("no-reauthentication", _) => {
                nac.periodic_reauth = false;
                i += 1;
            }
            ("supplicant", Some(v)) => {
                nac.host_mode = Some(v.to_string());
                i += 2;
            }
            ("reauthentication", Some(v)) if set_parsed_opt(&mut nac.reauth_period_secs, v) => {
                nac.periodic_reauth = true;
                i += 2;
            }
            ("quiet-period", Some(v)) if set_parsed_opt(&mut nac.quiet_period_secs, v) => i += 2,
            ("transmit-period", Some(v)) if set_parsed_opt(&mut nac.tx_period_secs, v) => i += 2,
            ("supplicant-timeout", Some(v))
                if set_parsed_opt(&mut nac.supplicant_timeout_secs, v) =>
            {
                i += 2;
            }
            ("maximum-requests", Some(v)) if set_parsed_opt(&mut nac.max_reauth_req, v) => i += 2,
            ("retries", Some(v)) if set_parsed_opt(&mut nac.retries, v) => i += 2,
            ("server-fail", Some(_)) => {
                nac.critical_auth_action = Some(rest[i + 1..].join(" "));
                return true;
            }
            ("server-reject-vlan" | "guest-vlan", Some(_)) => i += 2,
            _ => return false,
        }
    }
    true
}

pub(super) fn expand_target_interfaces(state: &JunosLowerState, target: &str) -> Vec<String> {
    state
        .resolved_range_members
        .get(target)
        .filter(|m| !m.is_empty())
        .cloned()
        .unwrap_or_else(|| vec![target.to_string()])
}

#[allow(clippy::cognitive_complexity)]
pub(super) fn finalize_junos_vlan_extensions_and_switch_opts(
    state: &mut JunosLowerState,
    model: &mut NeutralConfig,
) {
    let vlan_name_to_id = vlan_name_map(model);

    for (vname, dhcp) in std::mem::take(&mut state.pending_vlan_dhcp_sec) {
        if let Some(&vid) = vlan_name_to_id.get(&vname)
            && let Some(vlan) = model.switching_mut().vlans.get_mut(&vid)
        {
            let ext = vlan.extensions_mut();
            ext.dhcp_snooping_mine_v4 |= dhcp.mine_v4;
            ext.dhcp_snooping_mine_v6 |= dhcp.mine_v6;
            for (gname, grp) in dhcp.groups {
                let dst = ext.dhcp_snooping_groups.entry(gname).or_default();
                merge_opt(&mut dst.overrides, grp.overrides);
                dst.interfaces.extend(grp.interfaces);
            }
        }
    }

    for (vname, ifaces) in std::mem::take(&mut state.pending_vlan_switch_opts) {
        if let Some(&vid) = vlan_name_to_id.get(&vname)
            && let Some(vlan) = model.switching_mut().vlans.get_mut(&vid)
        {
            vlan.extensions_mut()
                .switch_options_interfaces
                .extend(ifaces);
        }
    }

    for (target, nac_patch) in std::mem::take(&mut state.pending_dot1x) {
        for iface_name in expand_target_interfaces(state, &target) {
            let dst = ensure_interface(model, &iface_name)
                .protocols_mut()
                .nac_policy
                .get_or_insert_with(hier_config_ir::SwitchportNacPolicy::default);
            dst.dot1x_enabled |= nac_patch.dot1x_enabled;
            dst.mab_enabled |= nac_patch.mab_enabled;
            dst.periodic_reauth |= nac_patch.periodic_reauth;
            merge_opt(&mut dst.host_mode, nac_patch.host_mode.clone());
            merge_opt(&mut dst.reauth_period_secs, nac_patch.reauth_period_secs);
            merge_opt(&mut dst.quiet_period_secs, nac_patch.quiet_period_secs);
            merge_opt(&mut dst.tx_period_secs, nac_patch.tx_period_secs);
            merge_opt(
                &mut dst.supplicant_timeout_secs,
                nac_patch.supplicant_timeout_secs,
            );
            merge_opt(&mut dst.max_reauth_req, nac_patch.max_reauth_req);
            merge_opt(&mut dst.retries, nac_patch.retries);
            merge_opt(
                &mut dst.critical_auth_action,
                nac_patch.critical_auth_action.clone(),
            );
        }
    }

    for (target, (limit, action)) in std::mem::take(&mut state.pending_mac_limits) {
        for iface_name in expand_target_interfaces(state, &target) {
            let l2 = ensure_interface(model, &iface_name).l2_mut();
            merge_opt(&mut l2.mac_limit, limit);
            merge_opt(&mut l2.mac_limit_action, action.clone());
        }
    }

    for (target, vlan_tok) in std::mem::take(&mut state.pending_voice_vlans) {
        if let Some(vid) =
            parse_vlan_id(&vlan_tok).or_else(|| vlan_name_to_id.get(&vlan_tok).copied())
        {
            for iface_name in expand_target_interfaces(state, &target) {
                ensure_interface(model, &iface_name)
                    .services_mut()
                    .voice_vlan = Some(vid);
            }
        }
    }

    for (target, fc) in std::mem::take(&mut state.pending_voice_fcs) {
        for iface_name in expand_target_interfaces(state, &target) {
            ensure_interface(model, &iface_name)
                .services_mut()
                .voice_forwarding_class = Some(fc.clone());
        }
    }

    for (target, enabled) in std::mem::take(&mut state.pending_poe) {
        for iface_name in expand_target_interfaces(state, &target) {
            ensure_interface(model, &iface_name)
                .services_mut()
                .poe_enabled = Some(enabled);
        }
    }

    if state.stp_bpdu_block_on_edge {
        for iface in model.interfaces.values_mut() {
            if let Some(stp) = iface
                .protocols
                .as_mut()
                .and_then(|p| Arc::make_mut(p).stp.as_mut())
                && stp.portfast
            {
                stp.bpdu_guard = true;
            }
        }
    }
}

pub(super) fn lower_vlan_tokens(vlan_name: &str, vid_str: &str, model: &mut NeutralConfig) -> bool {
    let Some(vid) = parse_vlan_id(vid_str) else {
        return false;
    };
    model
        .switching_mut()
        .vlans
        .entry(vid)
        .or_insert_with(|| NeutralVlan::new(vid))
        .name = Some(vlan_name.to_string());
    true
}

pub(super) fn resolve_junos_vlan_name(model: &NeutralConfig, vlan_name: &str) -> Option<u16> {
    parse_vlan_id(vlan_name).or_else(|| {
        model.vlans().and_then(|vlans| {
            vlans.values().find_map(|v| {
                (v.name.as_deref() == Some(vlan_name) || format!("vlan{}", v.id) == vlan_name)
                    .then_some(v.id)
            })
        })
    })
}

#[allow(clippy::cognitive_complexity)]
pub(super) fn finalize_junos_evpn_vnis(state: &mut JunosLowerState, model: &mut NeutralConfig) {
    let pending_vlan_vnis = std::mem::take(&mut state.pending_vlan_vnis);
    let pending_vlan_ifaces = std::mem::take(&mut state.pending_vlan_ifaces);
    let pending_vlan_l3_ifaces = std::mem::take(&mut state.pending_vlan_l3_ifaces);
    let vtep_source_interface = state.vtep_source_interface.as_deref();
    let vrf_vtep_source_interfaces = &state.vrf_vtep_source_interfaces;
    let evpn_vni_rts = &state.evpn_vni_rts;
    for (vlan_name, vni) in pending_vlan_vnis {
        if let Some(vid) = resolve_junos_vlan_name(model, &vlan_name) {
            model
                .overlays_mut()
                .vxlan_vnis
                .entry(vni)
                .or_insert_with(|| VxlanVniConfig::l2(vni, vid));
        }
    }

    for (vlan_name, iface_name) in pending_vlan_ifaces {
        if let Some(vid) = resolve_junos_vlan_name(model, &vlan_name)
            && let Some(iface) = model.interfaces.get_mut(&iface_name)
            && iface.access_vlan().is_none()
            && iface.switchport_mode().is_none()
        {
            iface.l2_mut().access_vlan = Some(vid);
        }
    }
    let _ = pending_vlan_l3_ifaces;

    let lookup_vtep_ip = |src: &str| {
        let iface = model.interfaces.get(src).or_else(|| {
            src.strip_suffix(".0")
                .and_then(|base| model.interfaces.get(base))
        })?;
        iface.ipv4_addresses().first().map(|p| IpAddr::V4(p.addr()))
    };
    let resolved_vtep_ip = vtep_source_interface.and_then(lookup_vtep_ip);

    if let Some(overlays) = model.overlays.as_deref_mut() {
        for cfg in overlays.vxlan_vnis.values_mut() {
            let vrf_src = cfg
                .vrf
                .as_deref()
                .and_then(|v| vrf_vtep_source_interfaces.get(v))
                .map(String::as_str);
            let eff_src = vrf_src.or(vtep_source_interface);
            if cfg.source_interface.is_none() {
                cfg.source_interface = eff_src.map(str::to_string);
            }
            if cfg.vtep_ip.is_none() {
                cfg.vtep_ip = eff_src.and_then(lookup_vtep_ip).or(resolved_vtep_ip);
            }
            if let Some(rts) = evpn_vni_rts.get(&cfg.vni) {
                cfg.import_rts.extend(rts.iter().cloned());
                cfg.export_rts.extend(rts.iter().cloned());
            }
            if cfg.is_l3
                && let Some(vrf_name) = cfg.vrf.as_deref()
                && let Some(vrf) = model.vrfs.get(vrf_name)
            {
                if cfg.route_distinguisher.is_none() {
                    cfg.route_distinguisher.clone_from(&vrf.route_distinguisher);
                }
                if cfg.import_rts.is_empty() {
                    cfg.import_rts
                        .extend(vrf.import_route_targets.iter().cloned());
                }
                if cfg.export_rts.is_empty() {
                    cfg.export_rts
                        .extend(vrf.export_route_targets.iter().cloned());
                }
            }
        }
    }
}

pub(super) fn resolve_junos_vlan_member_token(
    member: &str,
    vlan_name_to_id: &BTreeMap<String, u16>,
    defined_vlans: &BTreeMap<u16, NeutralVlan>,
) -> Vec<u16> {
    if member.eq_ignore_ascii_case("all") {
        return defined_vlans.keys().copied().collect();
    }
    if let Some((start_s, end_s)) = member.split_once('-')
        && let (Some(start), Some(end)) = (parse_vlan_id(start_s), parse_vlan_id(end_s))
        && start <= end
    {
        return (start..=end).collect();
    }
    if let Some(vid) = parse_vlan_id(member) {
        return vec![vid];
    }
    vlan_name_to_id.get(member).copied().into_iter().collect()
}

pub(super) fn finalize_pending_iface_vlans(
    state: &mut JunosLowerState,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let pending = std::mem::take(&mut state.pending_iface_vlans);
    let pending_native = std::mem::take(&mut state.pending_native_vlans);
    let vlan_name_to_id = vlan_name_map(model);

    for (iface_name, raw_vlan, node_id) in pending_native {
        if let Some(vid) =
            parse_vlan_id(&raw_vlan).or_else(|| vlan_name_to_id.get(&raw_vlan).copied())
            && let Some(iface) = model.interfaces.get_mut(&iface_name)
        {
            iface.l2_mut().native_vlan.get_or_insert(vid);
            consumed.mark(node_id);
        }
    }

    // In Junos ELS, `set interfaces <phys> native-vlan-id <vid>` applies to `<phys>.0`
    // carrying `family ethernet-switching` (#7289).
    let phys_natives: Vec<(String, u16)> = model
        .interfaces
        .iter()
        .filter_map(|(name, iface)| {
            (!name.contains('.'))
                .then(|| iface.native_vlan().map(|v| (name.clone(), v)))
                .flatten()
        })
        .collect();
    for (phys, vid) in phys_natives {
        if let Some(unit0) = model.interfaces.get_mut(&format!("{phys}.0")) {
            unit0.l2_mut().native_vlan.get_or_insert(vid);
        }
    }

    let empty_vlans = BTreeMap::new();
    for (iface_name, member, node_id, line_text) in pending {
        let resolved_vids = resolve_junos_vlan_member_token(
            &member,
            &vlan_name_to_id,
            model.vlans().unwrap_or(&empty_vlans),
        );
        if resolved_vids.is_empty() {
            continue;
        }
        if let Some(iface) = model.interfaces.get_mut(&iface_name) {
            if iface.switchport_mode().is_none() {
                iface.l2_mut().mode = if iface.native_vlan().is_some()
                    || resolved_vids.len() > 1
                    || iface.allowed_vlans().is_some_and(|v| !v.is_empty())
                    || iface.access_vlan().is_some()
                {
                    Some(SwitchportMode::Trunk)
                } else {
                    Some(SwitchportMode::Access)
                };
            }
            for vid in resolved_vids {
                if iface.l2_mut().mode == Some(SwitchportMode::Access)
                    && iface.access_vlan().is_none()
                {
                    iface.l2_mut().access_vlan = Some(vid);
                } else {
                    iface.l2_mut().allowed_vlans.insert(vid);
                }
                consumed.record_reference_line(
                    StructureId::new(StructureKind::Vlan, vid.to_string()),
                    format!("interface {iface_name} vlan_members"),
                    &line_text,
                );
            }
            consumed.mark(node_id);
        }
    }
}

pub(super) fn expand_junos_member_range(start_iface: &str, end_iface: &str) -> Vec<String> {
    fn split_trailing_num(s: &str) -> Option<(&str, u32)> {
        let digit_start = s.rfind(|c: char| !c.is_ascii_digit()).map_or(0, |i| i + 1);
        if digit_start >= s.len() {
            return None;
        }
        let num = s[digit_start..].parse::<u32>().ok()?;
        Some((&s[..digit_start], num))
    }

    if let (Some((p1, n1)), Some((p2, n2))) = (
        split_trailing_num(start_iface),
        split_trailing_num(end_iface),
    ) && p1 == p2
        && n1 <= n2
        && n2 - n1 <= 256
    {
        return (n1..=n2).map(|n| format!("{p1}{n}")).collect();
    }
    Vec::new()
}

#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
pub(super) fn lower_interface_range_tokens(
    range_name: &str,
    rest: &[&str],
    ctx: &mut JunosLowerCtx<'_>,
) -> bool {
    let range = ctx
        .state
        .interface_ranges
        .entry(range_name.to_string())
        .or_default();
    let record_range = match rest {
        ["member", iface] => {
            if iface.contains(['*', '?', '[']) {
                let expanded = expand_junos_char_class_pattern(iface);
                if expanded.is_empty() {
                    push_unique(&mut range.member_patterns, (*iface).to_string());
                } else {
                    for concrete in expanded {
                        push_unique(&mut range.members, concrete);
                    }
                }
            } else {
                push_unique(&mut range.members, (*iface).to_string());
            }
            true
        }
        ["disable"] => {
            range.phys_disabled = true;
            true
        }
        ["mtu", mtu_str] => set_parsed_opt(&mut range.phys_mtu, mtu_str),
        ["description", desc_parts @ ..] if !desc_parts.is_empty() => {
            range.phys_description = Some(clean_junos_description(desc_parts));
            true
        }
        ["member-range", start_iface, "to", end_iface] => {
            for expanded in expand_junos_member_range(start_iface, end_iface) {
                push_unique(&mut range.members, expanded);
            }
            true
        }
        ["native-vlan-id", vid_or_name] => {
            range.phys_native_vlan = Some(((*vid_or_name).to_string(), ctx.node_id));
            false
        }
        [
            "unit",
            unit_str,
            "family",
            "ethernet-switching",
            es_rest @ ..,
        ] => {
            let unit = range.units.entry((*unit_str).to_string()).or_default();
            let rec = match es_rest {
                [] => {
                    unit.switchport_mode.get_or_insert(SwitchportMode::Access);
                    true
                }
                ["interface-mode" | "port-mode", m @ ("access" | "trunk")] => {
                    unit.switchport_mode = Some(if *m == "access" {
                        SwitchportMode::Access
                    } else {
                        SwitchportMode::Trunk
                    });
                    true
                }
                ["native-vlan-id", vid_or_name] => {
                    unit.native_vlan = Some(((*vid_or_name).to_string(), ctx.node_id));
                    false
                }
                ["vlan", "members", members @ ..] if !members.is_empty() => {
                    for cleaned in iter_bracketed(members) {
                        unit.vlan_members.push((
                            cleaned.to_string(),
                            ctx.node_id,
                            ctx.line.to_string(),
                        ));
                    }
                    false
                }
                _ => false,
            };
            if rec {
                unit.node_ids.push(ctx.node_id);
            }
            false
        }
        [
            "unit",
            unit_str,
            "family",
            family @ ("inet" | "inet6"),
            "filter",
            filter_rest @ ..,
        ] => {
            let unit = range.units.entry((*unit_str).to_string()).or_default();
            let rec = match filter_rest {
                [dir @ ("input" | "output"), acl_name]
                | [dir @ ("input" | "output"), "filter-name", acl_name] => {
                    unit.filters.push((
                        (*family).to_string(),
                        (*dir).to_string(),
                        (*acl_name).to_string(),
                    ));
                    true
                }
                [list_dir @ ("input-list" | "output-list"), list_tokens @ ..]
                    if !list_tokens.is_empty() =>
                {
                    let dir = if *list_dir == "input-list" {
                        "input"
                    } else {
                        "output"
                    };
                    for cleaned in iter_bracketed(list_tokens) {
                        unit.filters.push((
                            (*family).to_string(),
                            dir.to_string(),
                            cleaned.to_string(),
                        ));
                    }
                    true
                }
                _ => false,
            };
            if rec {
                unit.node_ids.push(ctx.node_id);
            }
            false
        }
        _ => false,
    };
    if record_range {
        range.node_ids.push(ctx.node_id);
    }
    false
}

#[allow(clippy::cognitive_complexity)]
pub(super) fn expand_interface_ranges(
    state: &mut JunosLowerState,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let ranges = std::mem::take(&mut state.interface_ranges);
    let pending_iface_vlans = &mut state.pending_iface_vlans;
    let pending_native_vlans = &mut state.pending_native_vlans;
    let known_phys_ifaces: BTreeSet<String> = model
        .interfaces
        .keys()
        .map(|name| {
            name.split_once('.')
                .map_or(name.as_str(), |(p, _)| p)
                .to_string()
        })
        .collect();

    for (range_name, mut range) in ranges {
        for pat in &range.member_patterns {
            for phys in &known_phys_ifaces {
                if junos_wildcard_matches(pat, phys) {
                    push_unique(&mut range.members, phys.clone());
                }
            }
        }
        state
            .resolved_range_members
            .insert(range_name, range.members.clone());
        if range.members.is_empty() {
            continue;
        }
        for &nid in &range.node_ids {
            consumed.mark(nid);
        }
        for member in &range.members {
            if range.phys_disabled || range.phys_mtu.is_some() || range.phys_description.is_some() {
                let phys_iface = ensure_interface(model, member);
                if range.phys_disabled {
                    phys_iface.enabled = Some(false);
                }
                if phys_iface.mtu.is_none()
                    && let Some(mtu) = range.phys_mtu
                {
                    phys_iface.mtu = Some(mtu);
                }
                if phys_iface.description.is_none()
                    && let Some(ref desc) = range.phys_description
                {
                    phys_iface.set_description(desc.clone());
                }
            }
            if let Some((ref nv_tok, nid)) = range.phys_native_vlan {
                ensure_interface(model, member);
                pending_native_vlans.push((member.clone(), nv_tok.clone(), nid));
            }
            for (unit_str, unit_cfg) in &range.units {
                let logical_name = format!("{member}.{unit_str}");
                let iface = ensure_interface(model, &logical_name);
                if iface.switchport_mode().is_none()
                    && let Some(mode) = unit_cfg.switchport_mode
                {
                    iface.l2_mut().mode = Some(mode);
                }
                if let Some((ref nv_tok, nid)) = unit_cfg.native_vlan {
                    pending_native_vlans.push((logical_name.clone(), nv_tok.clone(), nid));
                }
                for (vlan_tok, nid, line) in &unit_cfg.vlan_members {
                    pending_iface_vlans.push((
                        logical_name.clone(),
                        vlan_tok.clone(),
                        *nid,
                        line.clone(),
                    ));
                }
                for (family, dir, acl_name) in &unit_cfg.filters {
                    lower_unit_filter_ref(&logical_name, family, dir, acl_name, model, false);
                }
                for &nid in &unit_cfg.node_ids {
                    consumed.mark(nid);
                }
            }
        }
    }
}

pub(super) fn ensure_junos_stp_mode(proto: &str, model: &mut NeutralConfig) {
    if model.stp().is_some() {
        return;
    }
    let mode = match proto {
        "stp" => StpMode::Pvst,
        "mstp" => StpMode::Mstp,
        _ => StpMode::RapidPvst,
    };
    model.switching_mut().stp = Some(StpConfig::new(mode));
}

pub(super) fn finalize_stp_interface_all(attrs: &[Vec<String>], model: &mut NeutralConfig) {
    fn ensure_stp(iface: &mut NeutralInterface) -> &mut StpInterfaceConfig {
        iface
            .protocols_mut()
            .stp
            .get_or_insert_with(StpInterfaceConfig::default)
    }
    if attrs.is_empty() {
        return;
    }
    for iface in model.interfaces.values_mut() {
        for attr in attrs {
            let refs: Vec<&str> = attr.iter().map(String::as_str).collect();
            match refs.as_slice() {
                ["edge"] => ensure_stp(iface).portfast = true,
                ["no-root-port"] => ensure_stp(iface).root_guard = true,
                ["cost", s] => {
                    set_parsed_opt(&mut ensure_stp(iface).cost, s);
                }
                ["priority", s] => {
                    set_parsed_opt(&mut ensure_stp(iface).port_priority, s);
                }
                _ => {}
            }
        }
    }
}

pub(super) fn lower_junos_evpn_protocol_tokens(rest: &[&str], state: &mut JunosLowerState) -> bool {
    if let ["vni-options", "vni", vni_s, "vrf-target", rt] = rest
        && let Ok(vni) = vni_s.parse::<u32>()
    {
        state
            .evpn_vni_rts
            .entry(vni)
            .or_default()
            .insert(rt.strip_prefix("target:").unwrap_or(rt).to_string());
    }
    // Keep EVPN protocol stanza lines in residual for lossless round-tripping (#5036).
    false
}

pub(super) fn lower_junos_vlan_rewrite_translate(
    logical_name: &str,
    from_s: &str,
    to_s: &str,
    model: &mut NeutralConfig,
) -> bool {
    if let (Some(from), Some(to)) = (parse_vlan_id(from_s), parse_vlan_id(to_s)) {
        ensure_interface(model, logical_name).l2_mut().vlan_rewrite =
            Some(VlanRewrite::Swap(from, to));
    }
    // Keep exact `vlan-rewrite translate` line in residual so strict render preserves it (#6576).
    false
}
