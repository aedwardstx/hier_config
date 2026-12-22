use super::cisco_ios::{
    emit_cisco_tail_blocks, emit_cisco_vrf_mdt_if_named, format_pmsi_spec_tokens, iface_mut,
    lower_cisco_ios_multicast, lower_cisco_mroute_line, lower_cisco_msdp_line,
    lower_cisco_pim_global_line, parse_pmsi_spec_tokens,
};
use super::*;

pub(super) fn lower_fortios_multicast(
    tree: &Tree,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let top_ids: Vec<NodeId> = tree.arena[tree.root].children.iter().collect();
    for top_id in top_ids {
        let Some(node) = tree.get(top_id) else {
            continue;
        };
        if node.text.trim() != "config router multicast" {
            continue;
        }
        let mut any = false;
        let child_ids: Vec<NodeId> = tree.arena[top_id].children.iter().collect();
        for cid in child_ids {
            let Some(cn) = tree.get(cid) else {
                continue;
            };
            let ct = cn.text.trim();
            if ct == "set multicast-routing enable" {
                model.multicast_mut().vrf_mut(DEFAULT_VRF).enabled = true;
                consumed.mark(cid);
                any = true;
            } else if ct == "config pim-sm-global" {
                let sub_ids: Vec<NodeId> = tree.arena[cid].children.iter().collect();
                for sid in sub_ids {
                    let Some(sn) = tree.get(sid) else {
                        continue;
                    };
                    if sn.text.trim() != "config rp-address" {
                        continue;
                    }
                    let edit_ids: Vec<NodeId> = tree.arena[sid].children.iter().collect();
                    for eid in edit_ids {
                        let mut rp_ip_str: Option<String> = None;
                        let mut group_acl: Option<String> = None;
                        for pid in tree.arena[eid].children.iter() {
                            let Some(pn) = tree.get(pid) else {
                                continue;
                            };
                            let pt = pn.text.trim();
                            if let Some(rest) = pt.strip_prefix("set ip-address ") {
                                rp_ip_str = Some(rest.trim().trim_matches('"').to_string());
                            } else if let Some(rest) = pt.strip_prefix("set group ") {
                                group_acl = Some(rest.trim().trim_matches('"').to_string());
                            }
                        }
                        if let Some(ip_s) = rp_ip_str
                            && push_static_rp(
                                model,
                                DEFAULT_VRF,
                                &ip_s,
                                group_acl,
                                Vec::new(),
                                false,
                                false,
                            )
                        {
                            consumed.mark_subtree(tree, eid);
                            any = true;
                        }
                    }
                    if any {
                        consumed.mark(sid);
                    }
                }
                if any {
                    consumed.mark(cid);
                }
            }
        }
        if any {
            consumed.mark(top_id);
        }
    }
}

pub(super) fn emit_fortios_multicast(
    mcast: &MulticastConfig,
    em: &mut Em<'_>,
) -> Result<(), RenderError> {
    let Some(vrf) = mcast.vrfs.get(DEFAULT_VRF) else {
        return Ok(());
    };
    if !vrf.enabled && vrf.rp_config.static_rps.is_empty() {
        return Ok(());
    }
    let root = em.r("config router multicast")?;
    if vrf.enabled {
        em.c(root, "set multicast-routing enable")?;
    }
    if !vrf.rp_config.static_rps.is_empty() {
        let pim = em.c(root, "config pim-sm-global")?;
        let rpa = em.c(pim, "config rp-address")?;
        for (idx, rp) in vrf.rp_config.static_rps.iter().enumerate() {
            let edit = em.c(rpa, &format!("edit {}", idx + 1))?;
            em.c(edit, &format!("set ip-address {}", rp.rp_addr))?;
            if let Some(ref grp) = rp.group_acl {
                em.c(edit, &format!("set group \"{grp}\""))?;
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Juniper Junos & Nokia SR Linux Shared IGMP/MLD Helper + Dialect Codecs
// ---------------------------------------------------------------------------

fn lower_set_igmp_mld_tail(
    icfg: &mut InterfaceMulticastConfig,
    is_mld: bool,
    tail: &[&str],
) -> bool {
    match tail {
        ["version", v_s] => v_s.parse::<u8>().is_ok_and(|v| {
            *(if is_mld {
                &mut icfg.mld_version
            } else {
                &mut icfg.igmp_version
            }) = Some(v);
            true
        }),
        ["static", "group", grp_s, gtail @ ..] | ["static-group", grp_s, gtail @ ..] => {
            parse_group_join(grp_s, gtail).is_some_and(|j| {
                icfg.static_joins.push(j);
                true
            })
        }
        _ => false,
    }
}

pub(super) fn lower_junos_set_tokens(toks: &[&str], model: &mut NeutralConfig) -> bool {
    let (vrf_name, rest) = if toks.len() >= 3 && toks[0] == "routing-instances" {
        (toks[1], &toks[2..])
    } else {
        (DEFAULT_VRF, toks)
    };
    match rest {
        [
            "protocols",
            "pim",
            "rp",
            "static",
            "address",
            ip_s,
            tail @ ..,
        ] => ip_s.parse::<IpAddr>().is_ok_and(|rp_addr| {
            let vrf = model.multicast_mut().vrf_mut(vrf_name);
            if rp_addr.is_ipv6() {
                vrf.ipv6_enabled = true;
            } else {
                vrf.enabled = true;
            }
            let gps = find_kw_value(tail, "group-ranges")
                .and_then(parse_ip_prefix)
                .into_iter()
                .collect();
            push_static_rp_merged(
                vrf,
                rp_addr,
                gps,
                has_kw(tail, "bidirectional"),
                has_kw(tail, "override"),
            );
            true
        }),
        [
            "protocols",
            "pim",
            "rp",
            "bootstrap-priority",
            prio_s,
            "source-interface",
            iface,
        ] => prio_s.parse::<u8>().is_ok_and(|priority| {
            let vrf = vrf_mut(model, vrf_name);
            vrf.enabled = true;
            set_bsr(vrf, iface, DEFAULT_BSR_HASH_MASK_LEN_V4, priority, None)
        }),
        [
            "protocols",
            "pim",
            "rp",
            "local",
            "interface",
            iface,
            tail @ ..,
        ] => {
            let vrf = vrf_mut(model, vrf_name);
            vrf.enabled = true;
            push_rp_cand(
                vrf,
                iface,
                None,
                Vec::new(),
                parse_kv(tail, "priority").unwrap_or(DEFAULT_RP_CANDIDATE_PRIORITY),
                has_kw(tail, "bidirectional"),
                None,
            )
        }
        ["protocols", "pim", "interface", iface_name, tail @ ..] => {
            model.multicast_mut().vrf_mut(vrf_name).enabled = true;
            let icfg = model.multicast_mut().interface_mut(iface_name);
            match tail {
                ["mode", mode_s] => {
                    if let Some(m) = parse_pim_mode(mode_s) {
                        icfg.pim_mode = Some(m);
                    }
                }
                ["family", "inet6", "mode", mode_s] => {
                    if let Some(m) = parse_pim_mode(mode_s) {
                        icfg.pim_v6_mode = Some(m);
                    }
                }
                ["priority", p_s] => {
                    icfg.pim_mode.get_or_insert(PimMode::Sparse);
                    if let Ok(p) = p_s.parse() {
                        icfg.dr_priority = p;
                    }
                }
                ["bfd-liveness-detection", ..] => {
                    icfg.pim_mode.get_or_insert(PimMode::Sparse);
                    icfg.bfd_enabled = true;
                }
                _ => {
                    icfg.pim_mode.get_or_insert(PimMode::Sparse);
                }
            }
            true
        }
        [
            "protocols",
            proto @ ("igmp" | "mld"),
            "interface",
            iface_name,
            tail @ ..,
        ] => lower_set_igmp_mld_tail(
            model.multicast_mut().interface_mut(iface_name),
            *proto == "mld",
            tail,
        ),
        ["protocols", "msdp", tail @ ..] => {
            let msdp = msdp_mut(model, vrf_name);
            match tail {
                ["local-address", iface] => {
                    msdp.originator_id = Some((*iface).to_string());
                    true
                }
                ["peer", ip_s, ptail @ ..] => ip_s.parse::<IpAddr>().is_ok_and(|peer_ip| {
                    let peer = ensure_msdp_peer(&mut msdp.peers, peer_ip);
                    if let Some(mg) = find_kw_value(ptail, "group") {
                        peer.mesh_group = Some(mg.to_string());
                    }
                    if let Some(sec) = find_kw_value(ptail, "authentication-key") {
                        peer.password = Some(SecretValue::new(sec));
                    }
                    if has_kw(ptail, "default-peer") {
                        peer.default_peer = true;
                    }
                    true
                }),
                _ => false,
            }
        }
        ["protocols", "mvpn", tail @ ..] => {
            let mvpn = mvpn_mut(model, vrf_name);
            mvpn.mode = MvpnSignalingMode::BgpNgMvpnRfc6514;
            if has_kw(tail, "spt-only") {
                mvpn.mode = MvpnSignalingMode::BgpNgMvpnSptOnly;
                mvpn.rpt_spt_mode = false;
            }
            if has_kw(tail, "unicast-umh-election") {
                mvpn.umh_selection = UmhSelection::BgpSingleForwarder;
            }
            true
        }
        ["provider-tunnel", tail @ ..] => {
            let spec = match tail {
                ["ldp-p2mp", ..] => Some(PmsiTunnelSpec::MldpP2mp {
                    in_band_signaling: false,
                    recursive_fec: false,
                }),
                ["rsvp-te", "label-switched-path-template", tmpl] => {
                    Some(PmsiTunnelSpec::RsvpTeP2mp {
                        template_name: (*tmpl).to_string(),
                    })
                }
                ["ingress-replication", ..] => Some(PmsiTunnelSpec::IngressReplication {
                    label_mode: IrLabelMode::PerVrf,
                }),
                ["bier", "sub-domain", sd_s, btail @ ..] => {
                    sd_s.parse::<u8>().ok().map(|sub_domain_id| {
                        let bsl = parse_kv::<u16>(btail, "bsl")
                            .and_then(BitStringLength::from_bits)
                            .unwrap_or(BitStringLength::Bsl256);
                        PmsiTunnelSpec::Bier { sub_domain_id, bsl }
                    })
                }
                ["sr-p2mp", id_s] => id_s
                    .parse::<u32>()
                    .ok()
                    .map(|tree_id| PmsiTunnelSpec::SrTreeSid { tree_id }),
                _ => None,
            };
            spec.is_some_and(|s| {
                mvpn_mut(model, vrf_name).default_mdt_or_ipmsi = Some(s);
                true
            })
        }
        ["protocols", "evpn", tail @ ..]
            if has_kw(tail, "igmp-snooping") || has_kw(tail, "smet") || has_kw(tail, "oism") =>
        {
            let evpn = model.multicast_mut().evpn_mut();
            if has_kw(tail, "oism") {
                evpn.oism_enabled = true;
                evpn.sbd_vni = parse_kv(tail, "sbd-vni");
            } else {
                evpn.igmp_snooping_proxy = true;
                evpn.smet_enabled = true;
            }
            true
        }
        _ => false,
    }
}

pub(super) fn emit_junos_multicast(
    mcast: &MulticastConfig,
    em: &mut Em<'_>,
) -> Result<(), RenderError> {
    for (vrf_name, vrf) in &mcast.vrfs {
        let pfx = if vrf_name == DEFAULT_VRF {
            "set".to_string()
        } else {
            format!("set routing-instances {vrf_name}")
        };
        for rp in &vrf.rp_config.static_rps {
            let mut base = format!("{pfx} protocols pim rp static address {}", rp.rp_addr);
            push_flag(&mut base, rp.bidir, " bidirectional");
            push_flag(&mut base, rp.override_dynamic, " override");
            if rp.group_prefixes.is_empty() {
                em.r(&base)?;
            } else {
                for gp in &rp.group_prefixes {
                    em.r(&format!("{base} group-ranges {gp}"))?;
                }
            }
        }
        if let Some(bsr) = &vrf.rp_config.bsr_candidate {
            em.r(&format!(
                "{pfx} protocols pim rp bootstrap-priority {} source-interface {}",
                bsr.priority, bsr.source_iface
            ))?;
        }
        for cand in &vrf.rp_config.rp_candidates {
            let mut line = format!(
                "{pfx} protocols pim rp local interface {} priority {}",
                cand.source_iface, cand.priority
            );
            push_flag(&mut line, cand.bidir, " bidirectional");
            em.r(&line)?;
        }
        if let Some(msdp) = &vrf.msdp {
            em.r_opt(
                &format!("{pfx} protocols msdp local-address "),
                msdp.originator_id.as_deref(),
            )?;
            for peer in &msdp.peers {
                let mut pline = format!("{pfx} protocols msdp peer {}", peer.peer_ip);
                push_opt(&mut pline, "group ", peer.mesh_group.as_deref());
                push_flag(&mut pline, peer.default_peer, " default-peer");
                push_opt(
                    &mut pline,
                    "authentication-key ",
                    peer.password.as_ref().map(SecretValue::reveal),
                );
                em.r(&pline)?;
            }
        }
        if vrf_name != DEFAULT_VRF {
            if let Some(mvpn) = &vrf.mvpn {
                em.r(&format!(
                    "{pfx} protocols mvpn{}",
                    if mvpn.rpt_spt_mode {
                        ""
                    } else {
                        " mvpn-mode spt-only"
                    }
                ))?;
                em.r_if(
                    mvpn.umh_selection == UmhSelection::BgpSingleForwarder,
                    &format!("{pfx} protocols mvpn unicast-umh-election"),
                )?;
                if let Some(tunnel) = &mvpn.default_mdt_or_ipmsi {
                    let pt = match tunnel {
                        PmsiTunnelSpec::MldpP2mp { .. } => "ldp-p2mp".to_string(),
                        PmsiTunnelSpec::RsvpTeP2mp { template_name } => {
                            format!("rsvp-te label-switched-path-template {template_name}")
                        }
                        PmsiTunnelSpec::IngressReplication { .. } => {
                            "ingress-replication".to_string()
                        }
                        PmsiTunnelSpec::Bier { sub_domain_id, bsl } => {
                            if *bsl == BitStringLength::Bsl256 {
                                format!("bier sub-domain {sub_domain_id}")
                            } else {
                                format!("bier sub-domain {sub_domain_id} bsl {}", bsl.bits())
                            }
                        }
                        PmsiTunnelSpec::SrTreeSid { tree_id } => format!("sr-p2mp {tree_id}"),
                        _ => String::new(),
                    };
                    if !pt.is_empty() {
                        em.r(&format!("{pfx} provider-tunnel {pt}"))?;
                    }
                }
            }
        }
    }

    for (iface_name, icfg) in &mcast.interfaces {
        if let Some(mode) = icfg.pim_mode {
            let p = format!("set protocols pim interface {iface_name}");
            em.r(&format!("{p} mode {}", cisco_pim_mode_str(mode)))?;
            if icfg.dr_priority != DEFAULT_PIM_DR_PRIORITY {
                em.r(&format!("{p} priority {}", icfg.dr_priority))?;
            }
            em.r_if(icfg.bfd_enabled, &format!("{p} bfd-liveness-detection"))?;
        }
        em.r_opt(
            &format!("set protocols pim interface {iface_name} family inet6 mode "),
            icfg.pim_v6_mode.map(cisco_pim_mode_str),
        )?;
        em.r_opt(
            &format!("set protocols igmp interface {iface_name} version "),
            icfg.igmp_version,
        )?;
        em.r_opt(
            &format!("set protocols mld interface {iface_name} version "),
            icfg.mld_version,
        )?;
        for join in &icfg.static_joins {
            let proto = if join.group.is_ipv6() { "mld" } else { "igmp" };
            em.r(&format_join_line(
                &format!("set protocols {proto} interface {iface_name} static group"),
                join,
            ))?;
        }
    }

    if let Some(evpn) = &mcast.evpn {
        em.r_if(
            evpn.smet_enabled || evpn.igmp_snooping_proxy,
            "set protocols evpn igmp-snooping proxy",
        )?;
        if evpn.oism_enabled {
            let mut line = "set protocols evpn oism".to_string();
            push_opt(&mut line, "sbd-vni ", evpn.sbd_vni);
            em.r(&line)?;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Nokia SR Linux (SRL — flat `set [/] network-instance ...` + block fallback)
// ---------------------------------------------------------------------------

pub(super) fn lower_srl_multicast(
    tree: &Tree,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    walk_children(tree, tree.root, |nid, toks| {
        let rest = match toks {
            ["set", "/", tail @ ..] | ["set", tail @ ..] => tail,
            other => other,
        };
        if lower_srl_set_tokens(rest, model) {
            consumed.mark(nid);
        } else if let ["network-instance", vrf_name, ..] = toks {
            walk_children(tree, nid, |cid, ct| {
                if ct == ["protocols", "pim"] {
                    model.multicast_mut().vrf_mut(vrf_name).enabled = true;
                    consumed.mark(cid);
                }
            });
        }
    });
}

fn lower_srl_set_tokens(toks: &[&str], model: &mut NeutralConfig) -> bool {
    match toks {
        ["network-instance", vrf_name, "protocols", "pim", tail @ ..] => {
            model.multicast_mut().vrf_mut(vrf_name).enabled = true;
            match tail {
                [] | ["admin-state", "enable"] => true,
                ["ssm", "range", acl] => set_ssm_acl(vrf_mut(model, vrf_name), acl, "default"),
                ["rp", "static-rp", ip_s, rtail @ ..] => push_static_rp(
                    model,
                    vrf_name,
                    ip_s,
                    None,
                    rtail.iter().filter_map(|s| parse_ip_prefix(s)).collect(),
                    has_kw(rtail, "bidir"),
                    has_kw(rtail, "override"),
                ),
                ["interface", iface_name, itail @ ..] => {
                    let icfg = model.multicast_mut().interface_mut(iface_name);
                    icfg.pim_mode.get_or_insert(PimMode::Sparse);
                    match itail {
                        ["mode", m_s] => {
                            if let Some(m) = parse_pim_mode(m_s) {
                                icfg.pim_mode = Some(m);
                            }
                        }
                        ["dr-priority", p_s] => {
                            if let Ok(p) = p_s.parse() {
                                icfg.dr_priority = p;
                            }
                        }
                        _ => {}
                    }
                    true
                }
                _ => false,
            }
        }
        [
            "network-instance",
            _vrf_name,
            "protocols",
            proto @ ("igmp" | "mld"),
            "interface",
            iface_name,
            tail @ ..,
        ] => lower_set_igmp_mld_tail(
            model.multicast_mut().interface_mut(iface_name),
            *proto == "mld",
            tail,
        ),
        [
            "network-instance",
            vrf_name,
            "protocols",
            "bgp-vpn",
            "mvpn",
            tail @ ..,
        ] => {
            let mvpn = mvpn_mut(model, vrf_name);
            let spt_only = has_kw(tail, "spt-only");
            mvpn.mode = if spt_only {
                MvpnSignalingMode::BgpNgMvpnSptOnly
            } else {
                MvpnSignalingMode::BgpNgMvpnRfc6514
            };
            if spt_only {
                mvpn.rpt_spt_mode = false;
            }
            if let Some(spec) = parse_pmsi_spec_tokens(tail) {
                mvpn.default_mdt_or_ipmsi = Some(spec);
            }
            true
        }
        [
            "network-instance",
            _vrf,
            "protocols",
            "bgp-evpn",
            "igmp-snooping-proxy",
        ] => {
            let evpn = model.multicast_mut().evpn_mut();
            evpn.igmp_snooping_proxy = true;
            evpn.smet_enabled = true;
            true
        }
        _ => false,
    }
}

pub(super) fn emit_srl_multicast(
    mcast: &MulticastConfig,
    em: &mut Em<'_>,
) -> Result<(), RenderError> {
    for (vrf_name, vrf) in &mcast.vrfs {
        let ni = format!("set network-instance {vrf_name} protocols");
        em.r_if(vrf.enabled, &format!("{ni} pim admin-state enable"))?;
        if vrf.ssm_enabled {
            let rng = vrf.ssm_policy_acl.as_deref().unwrap_or("default");
            em.r(&format!("{ni} pim ssm range {rng}"))?;
        }
        for rp in &vrf.rp_config.static_rps {
            let line = format_static_rp_line(
                &format!("{ni} pim rp static-rp "),
                rp,
                "",
                "",
                " bidir",
                " override",
            );
            em.r(&line)?;
        }
        if let Some(mvpn) = &vrf.mvpn {
            let mut line = format!("{ni} bgp-vpn mvpn");
            if let Some(spec) = &mvpn.default_mdt_or_ipmsi {
                let _ = write!(line, " {}", format_pmsi_spec_tokens(spec, false));
            }
            push_flag(&mut line, !mvpn.rpt_spt_mode, " spt-only");
            em.r(&line)?;
        }
    }
    let def_ni = "set network-instance default protocols";
    for (iface_name, icfg) in &mcast.interfaces {
        if let Some(mode) = icfg.pim_mode {
            let p = format!("{def_ni} pim interface {iface_name}");
            em.r(&format!("{p} mode {}", cisco_pim_mode_str(mode)))?;
            if icfg.dr_priority != DEFAULT_PIM_DR_PRIORITY {
                em.r(&format!("{p} dr-priority {}", icfg.dr_priority))?;
            }
        }
        em.r_opt(
            &format!("{def_ni} igmp interface {iface_name} version "),
            icfg.igmp_version,
        )?;
        em.r_opt(
            &format!("{def_ni} mld interface {iface_name} version "),
            icfg.mld_version,
        )?;
        for join in &icfg.static_joins {
            let proto = if join.group.is_ipv6() { "mld" } else { "igmp" };
            em.r(&format_join_line(
                &format!("{def_ni} {proto} interface {iface_name} static-group"),
                join,
            ))?;
        }
    }
    if let Some(evpn) = &mcast.evpn {
        em.r_if(
            evpn.smet_enabled || evpn.igmp_snooping_proxy,
            &format!("{def_ni} bgp-evpn igmp-snooping-proxy"),
        )?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Aruba AOS-CX (`router pim [vrf <vrf>]` + interface `ip pim-sparse` + IOS fallback)
// ---------------------------------------------------------------------------

pub(super) fn lower_aoscx_multicast(
    tree: &Tree,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    lower_cisco_ios_multicast(tree, model, consumed);
    walk_children(tree, tree.root, |nid, toks| match toks {
        ["router", "pim", tail @ ..] => {
            let vrf_name = find_kw_value(tail, "vrf").unwrap_or(DEFAULT_VRF);
            vrf_mut(model, vrf_name).enabled = true;
            walk_ok(tree, nid, consumed, |ct| match ct {
                ["enable"] => true,
                ["rp-address", ip_s, rtail @ ..] => push_static_rp(
                    model,
                    vrf_name,
                    ip_s,
                    None,
                    rtail.iter().filter_map(|s| parse_ip_prefix(s)).collect(),
                    has_kw(rtail, "bidir"),
                    has_kw(rtail, "override"),
                ),
                ["bsr-candidate", "source-ip-interface", iface, btail @ ..] => set_bsr(
                    vrf_mut(model, vrf_name),
                    iface,
                    parse_kv(btail, "hash-mask-length").unwrap_or(DEFAULT_BSR_HASH_MASK_LEN_V4),
                    parse_kv(btail, "priority").unwrap_or(DEFAULT_BSR_PRIORITY),
                    None,
                ),
                ["rp-candidate", "source-ip-interface", iface, rtail @ ..] => push_rp_cand(
                    vrf_mut(model, vrf_name),
                    iface,
                    None,
                    find_kw_value(rtail, "group-prefix")
                        .and_then(parse_ip_prefix)
                        .into_iter()
                        .collect(),
                    parse_kv(rtail, "priority").unwrap_or(DEFAULT_RP_CANDIDATE_PRIORITY),
                    false,
                    None,
                ),
                ["ssm", "range", rng] => set_ssm_acl(vrf_mut(model, vrf_name), rng, "default"),
                _ => false,
            });
            consumed.mark(nid);
        }
        ["interface", iface_name, ..] => {
            walk_ok(tree, nid, consumed, |ct| match ct {
                ["ip", "pim-sparse", "dr-priority", p_s] => p_s.parse().is_ok_and(|p| {
                    let icfg = iface_mut(model, iface_name);
                    icfg.pim_mode.get_or_insert(PimMode::Sparse);
                    icfg.dr_priority = p;
                    true
                }),
                ["ip", "pim-sparse", "hello-interval", s_s] => s_s.parse().is_ok_and(|s| {
                    let icfg = iface_mut(model, iface_name);
                    icfg.pim_mode.get_or_insert(PimMode::Sparse);
                    icfg.hello_interval_secs = s;
                    true
                }),
                _ => false,
            });
        }
        _ => {}
    });
}

// ---------------------------------------------------------------------------
// Huawei VRP & HP Comware5 (`multicast routing-enable`, `pim`, `msdp`, `igmp`)
// ---------------------------------------------------------------------------

pub(super) fn lower_vrp_multicast(
    tree: &Tree,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    lower_cisco_ios_multicast(tree, model, consumed);
    walk_children(tree, tree.root, |nid, toks| match toks {
        ["multicast", "routing-enable"] => {
            model.multicast_mut().default_vrf_mut().enabled = true;
            consumed.mark(nid);
        }
        ["multicast", "ipv6", "routing-enable"] => {
            model.multicast_mut().default_vrf_mut().ipv6_enabled = true;
            consumed.mark(nid);
        }
        ["pim", tail @ ..] => {
            let vrf_name = find_kw_value(tail, "vpn-instance").unwrap_or(DEFAULT_VRF);
            vrf_mut(model, vrf_name).enabled = true;
            walk_ok(tree, nid, consumed, |ct| match ct {
                ["static-rp", ip_s, rtail @ ..] => {
                    let group_acl = rtail
                        .first()
                        .copied()
                        .filter(|t| !t.eq_ignore_ascii_case("preferred"))
                        .map(str::to_string);
                    push_static_rp(
                        model,
                        vrf_name,
                        ip_s,
                        group_acl,
                        Vec::new(),
                        false,
                        has_kw(rtail, "preferred"),
                    )
                }
                ["c-bsr", iface, btail @ ..] => set_bsr(
                    vrf_mut(model, vrf_name),
                    iface,
                    btail
                        .first()
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(DEFAULT_BSR_HASH_MASK_LEN_V4),
                    btail
                        .get(1)
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(DEFAULT_BSR_PRIORITY),
                    None,
                ),
                ["c-rp", iface, rtail @ ..] => push_rp_cand(
                    vrf_mut(model, vrf_name),
                    iface,
                    find_kw_value(rtail, "group-policy").map(str::to_string),
                    Vec::new(),
                    parse_kv(rtail, "priority").unwrap_or(DEFAULT_RP_CANDIDATE_PRIORITY),
                    false,
                    None,
                ),
                ["ssm-policy", acl] => set_ssm_acl(vrf_mut(model, vrf_name), acl, "default"),
                _ => false,
            });
            consumed.mark(nid);
        }
        ["msdp", tail @ ..] => {
            let vrf_name = find_kw_value(tail, "vpn-instance").unwrap_or(DEFAULT_VRF);
            let msdp = msdp_mut(model, vrf_name);
            walk_ok(tree, nid, consumed, |ct| match ct {
                ["originating-rp", iface] => set_str(&mut msdp.originator_id, iface),
                ["peer", ip_s, "connect-interface", iface] => {
                    with_msdp_peer(&mut msdp.peers, ip_s, |p| {
                        p.connect_source = Some((*iface).to_string());
                    })
                }
                ["peer", ip_s, "mesh-group", mg] => with_msdp_peer(&mut msdp.peers, ip_s, |p| {
                    p.mesh_group = Some((*mg).to_string());
                }),
                ["peer", ip_s, "cipher", sec_s] => with_msdp_peer(&mut msdp.peers, ip_s, |p| {
                    p.password = Some(SecretValue::new(*sec_s));
                }),
                ["static-rpf-peer", ip_s] => {
                    with_msdp_peer(&mut msdp.peers, ip_s, |p| p.default_peer = true)
                }
                _ => false,
            });
            consumed.mark(nid);
        }
        ["interface", iface_name, ..] => {
            walk_ok(tree, nid, consumed, |ct| match ct {
                ["pim", mode_s] => set_iface_pim_mode(model, iface_name, false, mode_s),
                ["pim", "ipv6", mode_s] => set_iface_pim_mode(model, iface_name, true, mode_s),
                ["pim", "hello-option", "dr-priority", p_s] => {
                    parse_into_iface(model, iface_name, p_s, |i, v| i.dr_priority = v)
                }
                ["igmp", "enable"] => {
                    iface_mut(model, iface_name).igmp_version.get_or_insert(2);
                    true
                }
                ["igmp", "version", v_s] => {
                    parse_into_iface(model, iface_name, v_s, |i, v| i.igmp_version = Some(v))
                }
                ["igmp", "static-group", grp_s, gtail @ ..] => {
                    push_iface_join(model, iface_name, grp_s, gtail, true)
                }
                _ => false,
            });
        }
        _ => {}
    });
}

pub(super) fn emit_vrp_multicast(
    mcast: &MulticastConfig,
    model: &NeutralConfig,
    em: &mut Em<'_>,
) -> Result<(), RenderError> {
    if let Some(def) = mcast.vrfs.get(DEFAULT_VRF) {
        em.r_if(def.enabled, "multicast routing-enable")?;
        em.r_if(def.ipv6_enabled, "multicast ipv6 routing-enable")?;
    }
    for (vrf_name, vrf) in &mcast.vrfs {
        let vpn_sfx = if vrf_name == DEFAULT_VRF {
            String::new()
        } else {
            format!(" vpn-instance {vrf_name}")
        };
        if !vrf.rp_config.static_rps.is_empty()
            || vrf.rp_config.bsr_candidate.is_some()
            || !vrf.rp_config.rp_candidates.is_empty()
            || vrf.ssm_enabled
            || (vrf_name != DEFAULT_VRF && vrf.enabled)
        {
            let pim_node = em.r(&format!("pim{vpn_sfx}"))?;
            for rp in &vrf.rp_config.static_rps {
                let mut line = format!("static-rp {}", rp.rp_addr);
                push_opt(&mut line, "", rp.group_acl.as_deref());
                push_flag(&mut line, rp.override_dynamic, " preferred");
                em.c(pim_node, &line)?;
            }
            if let Some(bsr) = &vrf.rp_config.bsr_candidate {
                em.c(
                    pim_node,
                    &format!(
                        "c-bsr {} {} {}",
                        bsr.source_iface, bsr.hash_mask_len, bsr.priority
                    ),
                )?;
            }
            for cand in &vrf.rp_config.rp_candidates {
                let mut line = format!("c-rp {} priority {}", cand.source_iface, cand.priority);
                push_opt(&mut line, "group-policy ", cand.group_acl.as_deref());
                em.c(pim_node, &line)?;
            }
            if vrf.ssm_enabled {
                let pol = vrf.ssm_policy_acl.as_deref().unwrap_or("default");
                em.c(pim_node, &format!("ssm-policy {pol}"))?;
            }
        }
        if let Some(msdp) = vrf.msdp.as_ref().filter(|m| !m.is_empty()) {
            let mnode = em.r(&format!("msdp{vpn_sfx}"))?;
            em.c_opt(mnode, "originating-rp ", msdp.originator_id.as_deref())?;
            for peer in &msdp.peers {
                let ip = peer.peer_ip;
                em.c_opt(
                    mnode,
                    &format!("peer {ip} connect-interface "),
                    peer.connect_source.as_deref(),
                )?;
                em.c_opt(
                    mnode,
                    &format!("peer {ip} mesh-group "),
                    peer.mesh_group.as_deref(),
                )?;
                em.c_opt(
                    mnode,
                    &format!("peer {ip} cipher "),
                    peer.password.as_ref().map(SecretValue::reveal),
                )?;
                em.c_if(mnode, peer.default_peer, &format!("static-rpf-peer {ip}"))?;
            }
        }
        emit_cisco_vrf_mdt_if_named(vrf_name, vrf, em)?;
    }
    for (iface_name, icfg) in &mcast.interfaces {
        let in_node = em.r(&format!("interface {iface_name}"))?;
        em.c_opt(in_node, "pim ", icfg.pim_mode.map(vrp_pim_mode_str))?;
        em.c_opt(in_node, "pim ipv6 ", icfg.pim_v6_mode.map(vrp_pim_mode_str))?;
        if icfg.dr_priority != DEFAULT_PIM_DR_PRIORITY {
            em.c(
                in_node,
                &format!("pim hello-option dr-priority {}", icfg.dr_priority),
            )?;
        }
        em.c_opt(in_node, "igmp version ", icfg.igmp_version)?;
        for join in &icfg.static_joins {
            em.c(in_node, &format_join_line("igmp static-group", join))?;
        }
    }
    emit_cisco_tail_blocks(mcast, model, em)
}

// ---------------------------------------------------------------------------
// VyOS (`set protocols pim / pim6 / igmp ...`)
// ---------------------------------------------------------------------------

pub(super) fn lower_vyos_set_tokens(toks: &[&str], model: &mut NeutralConfig) -> bool {
    let (vrf_name, rest) = if toks.len() >= 3 && toks[0] == "vrf" && toks[1] == "name" {
        (toks[2], &toks[3..])
    } else {
        (DEFAULT_VRF, toks)
    };
    match rest {
        [
            "protocols",
            proto @ ("pim" | "pim6"),
            "rp",
            "address",
            ip_s,
            "group",
            pfx_s,
        ] => {
            if let (Ok(rp_addr), Some(gp)) = (ip_s.parse::<IpAddr>(), parse_ip_prefix(pfx_s)) {
                let vrf = model.multicast_mut().vrf_mut(vrf_name);
                if *proto == "pim6" {
                    vrf.ipv6_enabled = true;
                } else {
                    vrf.enabled = true;
                }
                push_static_rp_merged(vrf, rp_addr, vec![gp], false, false);
                true
            } else {
                false
            }
        }
        ["protocols", proto @ ("pim" | "pim6"), "rp", "address", ip_s] => {
            let ok = push_static_rp(model, vrf_name, ip_s, None, Vec::new(), false, false);
            if ok {
                enable_vrf_af(vrf_mut(model, vrf_name), *proto == "pim6");
            }
            ok
        }
        [
            "protocols",
            "pim",
            "spt-switchover",
            "infinity-and-beyond",
            tail @ ..,
        ] => {
            let vrf = vrf_mut(model, vrf_name);
            vrf.enabled = true;
            vrf.spt_switchover = find_kw_value(tail, "prefix-list")
                .map_or(SptThreshold::Infinity, |pl| {
                    SptThreshold::InfinityAcl(pl.to_string())
                });
            true
        }
        [
            "protocols",
            proto @ ("pim" | "pim6"),
            "interface",
            iface_name,
            tail @ ..,
        ] => {
            let is_v6 = *proto == "pim6";
            enable_vrf_af(vrf_mut(model, vrf_name), is_v6);
            let icfg = iface_mut(model, iface_name);
            pim_mode_slot(icfg, is_v6).get_or_insert(PimMode::Sparse);
            match tail {
                [] => true,
                ["passive"] => {
                    *pim_mode_slot(icfg, is_v6) = Some(PimMode::Passive);
                    true
                }
                ["dr-priority", p_s] => set_parsed(&mut icfg.dr_priority, p_s),
                ["hello", s_s] => set_parsed(&mut icfg.hello_interval_secs, s_s),
                ["bfd"] => {
                    icfg.bfd_enabled = true;
                    true
                }
                ["igmp", "version", v_s] => set_parsed_opt(&mut icfg.igmp_version, v_s),
                ["igmp" | "mld", "join", grp_s, gtail @ ..] => {
                    push_join(&mut icfg.static_joins, grp_s, gtail)
                }
                _ => false,
            }
        }
        _ => false,
    }
}

pub(super) fn emit_vyos_multicast(
    mcast: &MulticastConfig,
    em: &mut Em<'_>,
) -> Result<(), RenderError> {
    for (vrf_name, vrf) in &mcast.vrfs {
        let pfx = if vrf_name == DEFAULT_VRF {
            "set".to_string()
        } else {
            format!("set vrf name {vrf_name}")
        };
        for rp in &vrf.rp_config.static_rps {
            let proto = if rp.rp_addr.is_ipv6() { "pim6" } else { "pim" };
            let base = format!("{pfx} protocols {proto} rp address {}", rp.rp_addr);
            if rp.group_prefixes.is_empty() {
                em.r(&base)?;
            } else {
                for gp in &rp.group_prefixes {
                    em.r(&format!("{base} group {gp}"))?;
                }
            }
        }
        match &vrf.spt_switchover {
            SptThreshold::Infinity => {
                em.r(&format!(
                    "{pfx} protocols pim spt-switchover infinity-and-beyond"
                ))?;
            }
            SptThreshold::InfinityAcl(acl) => {
                em.r(&format!(
                    "{pfx} protocols pim spt-switchover infinity-and-beyond prefix-list {acl}"
                ))?;
            }
            _ => {}
        }
    }
    for (iface_name, icfg) in &mcast.interfaces {
        if let Some(mode) = icfg.pim_mode {
            let p = format!("set protocols pim interface {iface_name}");
            let sfx = if mode == PimMode::Passive {
                " passive"
            } else {
                ""
            };
            em.r(&format!("{p}{sfx}"))?;
            if icfg.dr_priority != DEFAULT_PIM_DR_PRIORITY {
                em.r(&format!("{p} dr-priority {}", icfg.dr_priority))?;
            }
            if icfg.hello_interval_secs != DEFAULT_PIM_HELLO_INTERVAL_SECS {
                em.r(&format!("{p} hello {}", icfg.hello_interval_secs))?;
            }
            em.r_if(icfg.bfd_enabled, &format!("{p} bfd"))?;
        }
        if let Some(mode) = icfg.pim_v6_mode {
            let sfx = if mode == PimMode::Passive {
                " passive"
            } else {
                ""
            };
            em.r(&format!("set protocols pim6 interface {iface_name}{sfx}"))?;
        }
        em.r_opt(
            &format!("set protocols pim interface {iface_name} igmp version "),
            icfg.igmp_version,
        )?;
        for join in &icfg.static_joins {
            let (p_cmd, m_cmd) = if join.group.is_ipv6() {
                ("pim6", "mld")
            } else {
                ("pim", "igmp")
            };
            em.r(&format_join_line(
                &format!("set protocols {p_cmd} interface {iface_name} {m_cmd} join"),
                join,
            ))?;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Standalone text helpers for FRR, Cumulus NCLU & Nokia SR-OS
// ---------------------------------------------------------------------------

/// Parses Cumulus NCLU (`net add ... pim / igmp`) multicast lines into `model.multicast`.
pub fn lower_nclu_multicast_lines(text: &str, model: &mut NeutralConfig) {
    for raw in text.lines() {
        let toks: Vec<&str> = raw.split_whitespace().collect();
        match toks.as_slice() {
            ["net", "add", "pim", "rp", ip_s, tail @ ..] => {
                if push_static_rp(
                    model,
                    DEFAULT_VRF,
                    ip_s,
                    None,
                    tail.iter().filter_map(|s| parse_ip_prefix(s)).collect(),
                    false,
                    false,
                ) {
                    model.multicast_mut().default_vrf_mut().enabled = true;
                }
            }
            ["net", "add", "interface", iface, "pim", ..] => {
                model.multicast_mut().default_vrf_mut().enabled = true;
                model.multicast_mut().interface_mut(iface).pim_mode = Some(PimMode::Sparse);
            }
            [
                "net",
                "add",
                "interface",
                iface,
                "igmp",
                "join",
                grp_s,
                tail @ ..,
            ] => {
                if let Ok(group) = grp_s.parse::<IpAddr>() {
                    let source = tail.first().and_then(|s| s.parse().ok());
                    model
                        .multicast_mut()
                        .interface_mut(iface)
                        .igmp_join_groups
                        .push(MulticastGroupJoin { group, source });
                }
            }
            _ => {}
        }
    }
    finalize_multicast(model);
}

/// Parses FRR `pimd` / `bgpd` multicast lines directly into `model.multicast`.
pub fn lower_frr_multicast_lines(text: &str, model: &mut NeutralConfig) {
    let (mut cur_iface, mut in_mbgp_v4, mut in_mvpn_v4) = (None::<String>, false, false);
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('!') || line.starts_with('#') {
            continue;
        }
        let toks: Vec<&str> = line.split_whitespace().collect();
        if !raw.starts_with(' ') && !raw.starts_with('\t') {
            (cur_iface, in_mbgp_v4, in_mvpn_v4) = (None, false, false);
        }
        match toks.as_slice() {
            ["interface", name, ..] => cur_iface = Some((*name).to_string()),
            ["ip", "pim", "rp", ip_s, tail @ ..] if cur_iface.is_none() => {
                if push_static_rp(
                    model,
                    DEFAULT_VRF,
                    ip_s,
                    None,
                    tail.iter().filter_map(|s| parse_ip_prefix(s)).collect(),
                    false,
                    false,
                ) {
                    model.multicast_mut().default_vrf_mut().enabled = true;
                }
            }
            ["ip", "pim", "ssm", "prefix-list", pl] if cur_iface.is_none() => {
                let vrf = model.multicast_mut().default_vrf_mut();
                vrf.enabled = true;
                vrf.ssm_enabled = true;
                vrf.ssm_policy_acl = Some((*pl).to_string());
            }
            ["ip", "pim", ..] if cur_iface.is_none() => {
                let _ = lower_cisco_pim_global_line(&toks, model, false);
                model.multicast_mut().default_vrf_mut().enabled = true;
            }
            ["ipv6", "pim", ..] if cur_iface.is_none() => {
                let _ = lower_cisco_pim_global_line(&toks, model, true);
                model.multicast_mut().default_vrf_mut().ipv6_enabled = true;
            }
            ["ip" | "ipv6", "pim"] | ["ip" | "ipv6", "pim", "sm" | "ssm" | "passive"]
                if cur_iface.is_some() =>
            {
                if let Some(iface) = &cur_iface {
                    let is_v6 = toks[0] == "ipv6";
                    let m = toks
                        .get(2)
                        .and_then(|s| parse_pim_mode(s))
                        .unwrap_or(PimMode::Sparse);
                    if is_v6 {
                        model.multicast_mut().interface_mut(iface).pim_v6_mode = Some(m);
                        model.multicast_mut().default_vrf_mut().ipv6_enabled = true;
                    } else {
                        model.multicast_mut().interface_mut(iface).pim_mode = Some(m);
                        model.multicast_mut().default_vrf_mut().enabled = true;
                    }
                }
            }
            ["ip", "igmp"] if cur_iface.is_some() => {
                if let Some(iface) = &cur_iface {
                    model.multicast_mut().interface_mut(iface).igmp_version = Some(3);
                }
            }
            ["ip", "igmp", "version", v_s] if cur_iface.is_some() => {
                if let (Some(iface), Ok(v)) = (&cur_iface, v_s.parse::<u8>()) {
                    model.multicast_mut().interface_mut(iface).igmp_version = Some(v);
                }
            }
            ["ip", "igmp", "join", grp_s, ..] if cur_iface.is_some() => {
                if let (Some(iface), Ok(group)) = (&cur_iface, grp_s.parse::<IpAddr>()) {
                    let source = toks.get(4).and_then(|s| s.parse().ok());
                    model
                        .multicast_mut()
                        .interface_mut(iface)
                        .igmp_join_groups
                        .push(MulticastGroupJoin { group, source });
                }
            }
            ["ip", "mroute", ..] => {
                let _ = lower_cisco_mroute_line(&toks, model, false);
            }
            ["ip", "msdp", ..] => {
                let _ = lower_cisco_msdp_line(&toks, model);
            }
            ["address-family", "ipv4", "multicast"] => (in_mbgp_v4, in_mvpn_v4) = (true, false),
            ["address-family", "ipv4", "mvpn"] => (in_mbgp_v4, in_mvpn_v4) = (false, true),
            ["address-family", "l2vpn", "evpn"] | ["exit-address-family"] => {
                (in_mbgp_v4, in_mvpn_v4) = (false, false);
            }
            ["neighbor", ip_s, "activate"] if in_mbgp_v4 || in_mvpn_v4 => {
                if let Ok(peer_ip) = ip_s.parse::<IpAddr>() {
                    if in_mbgp_v4 {
                        ensure_mbgp_nbr(
                            &mut model.multicast_mut().mbgp_mut().neighbors,
                            peer_ip,
                            false,
                        )
                        .activate_v4 = true;
                    } else {
                        ensure_mvpn_nbr(
                            &mut model.multicast_mut().mvpn_bgp_mut().neighbors,
                            peer_ip,
                            false,
                        )
                        .activate_v4 = true;
                    }
                }
            }
            _ => {}
        }
    }
    finalize_multicast(model);
}

/// Emits FRR `pimd` / `bgpd` multicast configuration lines from `model`.
#[must_use]
pub fn emit_frr_multicast_lines(model: &NeutralConfig) -> String {
    let Some(mcast) = model.multicast() else {
        return String::new();
    };
    let mut lines = Vec::new();
    if let Some(def) = mcast.vrfs.get(DEFAULT_VRF) {
        for rp in &def.rp_config.static_rps {
            lines.push(format_static_rp_line("ip pim rp ", rp, "", "", "", ""));
        }
        if let Some(acl) = &def.ssm_policy_acl {
            lines.push(format!("ip pim ssm prefix-list {acl}"));
        }
        for mr in &def.static_mroutes {
            if let Some(nh) = mr.rpf_neighbor {
                lines.push(format!("ip mroute {} {nh}", mr.source_prefix));
            }
        }
        if let Some(msdp) = &def.msdp {
            for peer in &msdp.peers {
                let mut l = format!("ip msdp peer {}", peer.peer_ip);
                push_opt(&mut l, "connect-source ", peer.connect_source.as_deref());
                lines.push(l);
            }
        }
    }
    for (ifn, icfg) in &mcast.interfaces {
        lines.push(format!("interface {ifn}"));
        if let Some(m) = icfg.pim_mode {
            lines.push(format!(" ip pim {}", vrp_pim_mode_str(m)));
        }
        if let Some(v) = icfg.igmp_version {
            lines.push(format!(" ip igmp version {v}"));
        }
        for j in &icfg.igmp_join_groups {
            let mut l = format!(" ip igmp join {}", j.group);
            push_opt(&mut l, "", j.source);
            lines.push(l);
        }
    }
    lines.join("\n")
}

/// Parses Nokia SR-OS `pim` / `igmp` / `mvpn` / `mldp` / `p2mp` / `bier` lines into `model.multicast`.
pub fn lower_sros_multicast_lines(text: &str, model: &mut NeutralConfig) {
    let (mut in_pim, mut in_igmp, mut in_mvpn) = (false, false, false);
    let (mut cur_iface, mut cur_vrf) = (None::<String>, DEFAULT_VRF.to_string());
    for raw in text.lines() {
        let toks: Vec<&str> = raw
            .trim()
            .trim_end_matches('{')
            .split_whitespace()
            .collect();
        match toks.as_slice() {
            ["router"] | ["configure", "router"] => {
                (cur_vrf, in_pim, in_igmp, in_mvpn, cur_iface) =
                    (DEFAULT_VRF.to_string(), false, false, false, None);
            }
            ["vprn", id, tail @ ..] => {
                let explicit_name = find_kw_value(tail, "name").map(|s| s.trim_matches('"'));
                cur_vrf = explicit_name.map_or_else(
                    || {
                        if model.vrfs.contains_key(*id) {
                            (*id).to_string()
                        } else {
                            format!("vprn-{id}")
                        }
                    },
                    str::to_string,
                );
                (in_pim, in_igmp, in_mvpn, cur_iface) = (false, false, false, None);
            }
            ["pim"] => {
                (in_pim, in_igmp, in_mvpn) = (true, false, false);
                model.multicast_mut().vrf_mut(&cur_vrf).enabled = true;
            }
            ["igmp"] => (in_igmp, in_pim) = (true, false),
            ["mvpn"] => {
                (in_mvpn, in_pim, in_igmp) = (true, false, false);
                mvpn_mut(model, &cur_vrf).mode = MvpnSignalingMode::BgpNgMvpnRfc6514;
            }
            ["interface", if_raw, ..] if in_pim || in_igmp => {
                let ifn = if_raw.trim_matches('"').to_string();
                if in_pim {
                    model.multicast_mut().interface_mut(&ifn).pim_mode = Some(PimMode::Sparse);
                }
                cur_iface = Some(ifn);
            }
            ["priority", p_s] if in_pim && cur_iface.is_some() => {
                if let (Some(ifn), Ok(p)) = (&cur_iface, p_s.parse()) {
                    model.multicast_mut().interface_mut(ifn).dr_priority = p;
                }
            }
            ["version", v_s] if in_igmp && cur_iface.is_some() => {
                if let (Some(ifn), Ok(v)) = (&cur_iface, v_s.parse()) {
                    model.multicast_mut().interface_mut(ifn).igmp_version = Some(v);
                }
            }
            ["address", ip_s] if in_pim => {
                push_static_rp(model, &cur_vrf, ip_s, None, Vec::new(), false, false);
            }
            ["mldp"] if in_mvpn => {
                mvpn_mut(model, &cur_vrf).default_mdt_or_ipmsi = Some(PmsiTunnelSpec::MldpP2mp {
                    in_band_signaling: false,
                    recursive_fec: false,
                });
                model.multicast_mut().mpls_mut().mldp_enabled = true;
            }
            ["rsvp-p2mp", tmpl] | ["rsvp", "lsp-template", tmpl] if in_mvpn => {
                let name = tmpl.trim_matches('"').to_string();
                mvpn_mut(model, &cur_vrf).default_mdt_or_ipmsi = Some(PmsiTunnelSpec::RsvpTeP2mp {
                    template_name: name.clone(),
                });
                model
                    .multicast_mut()
                    .mpls_mut()
                    .rsvp_p2mp_tunnels
                    .push(RsvpP2mpTunnel {
                        name,
                        tunnel_id: 1,
                        source: None,
                        leaves: Vec::new(),
                        metric_type: TeMetricType::Te,
                        affinity_include: 0,
                        affinity_exclude: 0,
                        bandwidth_kbps: None,
                        fast_reroute_link_node: true,
                    });
            }
            ["umh-selection", mode_s] if in_mvpn => {
                if let Some(um) = parse_umh_mode(mode_s) {
                    mvpn_mut(model, &cur_vrf).umh_selection = um;
                }
            }
            ["exit" | "}"] => {
                if cur_iface.is_some() {
                    cur_iface = None;
                } else if in_mvpn {
                    in_mvpn = false;
                } else if in_pim {
                    in_pim = false;
                } else if in_igmp {
                    in_igmp = false;
                }
            }
            _ => {}
        }
    }
    finalize_multicast(model);
}
