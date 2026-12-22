use super::cisco_ios::{
    emit_cisco_bgp_multicast, emit_cisco_igmp_snooping, emit_cisco_interfaces_multicast,
    emit_cisco_ios_multicast_inner, emit_cisco_mpls_multicast, emit_cisco_tail_blocks,
    emit_cisco_vrf_mdt, emit_cisco_vrf_mdt_if_named, emit_cisco_vrf_pim_and_msdp,
    emit_evpn_multicast_block, iface_mut, lower_cisco_bgp_multicast, lower_cisco_ios_multicast,
    lower_cisco_vrf_mdt, lower_evpn_multicast_block, lower_flat_rsvp_p2mp_line,
    lower_flat_sr_tree_policy_line,
};
use super::*;

// ---------------------------------------------------------------------------
// Cisco IOS-XR
// ---------------------------------------------------------------------------

pub(super) fn lower_xr_multicast(
    tree: &Tree,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    walk_children(tree, tree.root, |nid, toks| match toks {
        ["multicast-routing"] => lower_xr_multicast_routing_block(tree, nid, model, consumed),
        ["router", "pim"] => lower_xr_router_pim_block(tree, nid, model, consumed),
        ["router", "igmp"] => lower_xr_router_igmp_or_mld_block(tree, nid, false, model, consumed),
        ["router", "mld"] => lower_xr_router_igmp_or_mld_block(tree, nid, true, model, consumed),
        ["router", "msdp"] => {
            lower_xr_msdp_vrf_children(tree, nid, DEFAULT_VRF, model, consumed);
            consumed.mark(nid);
        }
        ["mpls", "ldp"] => walk_children(tree, nid, |cid, ctoks| {
            if ctoks.first() == Some(&"mldp") {
                let mpls = model.multicast_mut().mpls_mut();
                mpls.mldp_enabled = true;
                walk_children(tree, cid, |gcid, gt| {
                    if has_kw(gt, "mofrr") {
                        mpls.mldp_mofrr = true;
                        consumed.mark(gcid);
                    } else if has_kw(gt, "recursive-forwarding") {
                        mpls.mldp_recursive_fec = true;
                        consumed.mark(gcid);
                    } else if has_kw(gt, "in-band-signaling") {
                        mpls.mldp_in_band = true;
                        consumed.mark(gcid);
                    }
                });
                consumed.mark(cid);
            }
        }),
        ["mpls", "traffic-eng", "p2mp-tunnel", ..] => {
            if lower_flat_rsvp_p2mp_line(&toks[3..], model) {
                consumed.mark(nid);
            }
        }
        ["segment-routing", "traffic-eng", "p2mp-policy", ..] => {
            if lower_flat_sr_tree_policy_line(tree, nid, &toks[3..], model, consumed) {
                consumed.mark(nid);
            }
        }
        ["bier"] => lower_xr_bier_block(tree, nid, model, consumed),
        ["evpn"] => lower_evpn_multicast_block(tree, nid, model, consumed),
        ["router", "bgp", _asn] => lower_cisco_bgp_multicast(tree, nid, model, consumed),
        _ => {}
    });
}

fn lower_xr_vrf_af_blocks(
    tree: &Tree,
    blk_id: NodeId,
    consumed: &mut ConsumedNodes,
    mut on_af: impl FnMut(NodeId, &str, bool, &mut ConsumedNodes),
) {
    let mut all_ok = true;
    walk_children(tree, blk_id, |cid, toks| match toks {
        ["address-family", af @ ("ipv4" | "ipv6")] => {
            on_af(cid, DEFAULT_VRF, *af == "ipv6", consumed);
            consumed.mark(cid);
        }
        ["vrf", vrf_name] => {
            walk_children(tree, cid, |gcid, gt| {
                if let ["address-family", af @ ("ipv4" | "ipv6")] = gt {
                    on_af(gcid, vrf_name, *af == "ipv6", consumed);
                    consumed.mark(gcid);
                }
            });
            consumed.mark(cid);
        }
        _ => all_ok = false,
    });
    if all_ok {
        consumed.mark(blk_id);
    }
}

fn lower_xr_multicast_routing_block(
    tree: &Tree,
    mr_id: NodeId,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    lower_xr_vrf_af_blocks(tree, mr_id, consumed, |af_id, vrf_name, is_v6, consumed| {
        let vrf = model.multicast_mut().vrf_mut(vrf_name);
        if is_v6 {
            vrf.ipv6_enabled = true;
        } else {
            vrf.enabled = true;
        }
        if vrf_name == DEFAULT_VRF {
            walk_children(tree, af_id, |gcid, gt| {
                if gt == ["interface", "all", "enable"] {
                    consumed.mark(gcid);
                } else if gt.first() == Some(&"mdt") {
                    lower_cisco_vrf_mdt(tree, af_id, DEFAULT_VRF, model, consumed);
                    consumed.mark(gcid);
                }
            });
        } else {
            lower_cisco_vrf_mdt(tree, af_id, vrf_name, model, consumed);
        }
    });
}

fn lower_xr_router_pim_block(
    tree: &Tree,
    pim_id: NodeId,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    lower_xr_vrf_af_blocks(
        tree,
        pim_id,
        consumed,
        |af_id, vrf_name, is_v6, consumed| {
            lower_xr_pim_af_children(tree, af_id, vrf_name, is_v6, model, consumed);
        },
    );
}

fn lower_xr_pim_af_children(
    tree: &Tree,
    af_id: NodeId,
    vrf_name: &str,
    is_v6: bool,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    walk_children(tree, af_id, |cid, toks| {
        let ok = match toks {
            ["rp-address", ip_s, tail @ ..] => {
                let group_acl = tail
                    .first()
                    .copied()
                    .filter(|t| {
                        !t.eq_ignore_ascii_case("bidir") && !t.eq_ignore_ascii_case("override")
                    })
                    .map(str::to_string);
                push_static_rp(
                    model,
                    vrf_name,
                    ip_s,
                    group_acl,
                    Vec::new(),
                    has_kw(tail, "bidir"),
                    has_kw(tail, "override"),
                )
            }
            ["embedded-rp"] => {
                vrf_mut(model, vrf_name).rp_config.embedded_rp_v6 = true;
                true
            }
            ["ssm", "range", acl] => set_ssm_acl(vrf_mut(model, vrf_name), acl, ""),
            ["ssm", "allow-override" | "default"] => {
                vrf_mut(model, vrf_name).ssm_enabled = true;
                true
            }
            ["bsr", "candidate-bsr", iface, tail @ ..] => set_bsr(
                vrf_mut(model, vrf_name),
                iface,
                tail.first()
                    .and_then(|t| t.parse().ok())
                    .unwrap_or(DEFAULT_BSR_HASH_MASK_LEN_V4),
                tail.get(1)
                    .and_then(|t| t.parse().ok())
                    .unwrap_or(DEFAULT_BSR_PRIORITY),
                None,
            ),
            ["bsr", "candidate-rp", iface, tail @ ..] => push_rp_cand(
                vrf_mut(model, vrf_name),
                iface,
                find_kw_value(tail, "group-list").map(str::to_string),
                Vec::new(),
                parse_kv(tail, "priority").unwrap_or(DEFAULT_RP_CANDIDATE_PRIORITY),
                has_kw(tail, "bidir"),
                None,
            ),
            ["interface", iface_name] => {
                let icfg = iface_mut(model, iface_name);
                *pim_mode_slot(icfg, is_v6) = Some(PimMode::Sparse);
                walk_ok(tree, cid, consumed, |gt| match gt {
                    ["dr-priority", p_s] => set_parsed(&mut icfg.dr_priority, p_s),
                    ["hello-interval", s_s] => set_parsed(&mut icfg.hello_interval_secs, s_s),
                    ["bfd", "fast-detect"] => {
                        icfg.bfd_enabled = true;
                        true
                    }
                    ["enable" | "sparse-mode"] => true,
                    ["mode", m_s] => set_pim_mode(pim_mode_slot(icfg, is_v6), m_s),
                    _ => false,
                });
                true
            }
            _ => false,
        };
        if ok {
            consumed.mark(cid);
        }
    });
}

fn lower_xr_router_igmp_or_mld_block(
    tree: &Tree,
    blk_id: NodeId,
    is_mld: bool,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    walk_children(tree, blk_id, |cid, toks| {
        if let ["interface", iface_name] = toks {
            walk_ok(tree, cid, consumed, |gt| {
                let icfg = iface_mut(model, iface_name);
                match gt {
                    ["version", v_s] => set_parsed_opt(
                        if is_mld {
                            &mut icfg.mld_version
                        } else {
                            &mut icfg.igmp_version
                        },
                        v_s,
                    ),
                    ["static-group", grp_s, tail @ ..] => {
                        push_join(&mut icfg.static_joins, grp_s, tail)
                    }
                    ["join-group", grp_s, tail @ ..] => {
                        push_join(&mut icfg.igmp_join_groups, grp_s, tail)
                    }
                    _ => false,
                }
            });
            consumed.mark(cid);
        }
    });
    consumed.mark(blk_id);
}

fn lower_xr_msdp_vrf_children(
    tree: &Tree,
    parent_id: NodeId,
    vrf_name: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    walk_children(tree, parent_id, |cid, toks| {
        let ok = match toks {
            ["vrf", sub_vrf] => {
                lower_xr_msdp_vrf_children(tree, cid, sub_vrf, model, consumed);
                true
            }
            ["originator-id", iface] => {
                set_str(&mut msdp_mut(model, vrf_name).originator_id, iface)
            }
            ["default-peer", ip_s] => {
                with_msdp_peer(&mut msdp_mut(model, vrf_name).peers, ip_s, |p| {
                    p.default_peer = true;
                })
            }
            ["peer", ip_s] => with_msdp_peer(&mut msdp_mut(model, vrf_name).peers, ip_s, |peer| {
                walk_ok(tree, cid, consumed, |gt| match gt {
                    ["connect-source", iface] => set_str(&mut peer.connect_source, iface),
                    ["mesh-group", grp] => set_str(&mut peer.mesh_group, grp),
                    ["sa-filter", "in", acl] => set_str(&mut peer.sa_filter_in, acl),
                    ["sa-filter", "out", acl] => set_str(&mut peer.sa_filter_out, acl),
                    ["password", ..] => gt.last().is_some_and(|sec| {
                        peer.password = Some(SecretValue::new(*sec));
                        true
                    }),
                    _ => false,
                });
            }),
            _ => false,
        };
        if ok {
            consumed.mark(cid);
        }
    });
}

pub(super) fn lower_xr_bier_block(
    tree: &Tree,
    bier_id: NodeId,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    walk_children(tree, bier_id, |cid, toks| {
        if let ["sub-domain", sd_s] = toks {
            if let Ok(sub_domain_id) = sd_s.parse::<u8>() {
                let mut sd = BierSubDomainConfig {
                    sub_domain_id,
                    bfr_id: 0,
                    bfr_prefix: IpPrefix::V4(
                        Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 32).expect("valid"),
                    ),
                    bsl: BitStringLength::Bsl256,
                    encap: BierEncap::Mpls {
                        label_block: LabelBlock::new(16_000, 16_015),
                    },
                    underlay_igp: BierUnderlay::Isis,
                };
                walk_children(tree, cid, |gcid, gt| {
                    let ok = match gt {
                        ["bfr-id", id_s] => id_s.parse().is_ok_and(|v| {
                            sd.bfr_id = v;
                            true
                        }),
                        ["bfr-prefix", pfx_s] => parse_ip_prefix(pfx_s).is_some_and(|p| {
                            sd.bfr_prefix = p;
                            true
                        }),
                        ["bit-string-length", bits_s] => bits_s
                            .parse::<u16>()
                            .ok()
                            .and_then(BitStringLength::from_bits)
                            .is_some_and(|b| {
                                sd.bsl = b;
                                true
                            }),
                        ["encapsulation", "mpls", start_s, end_s] => {
                            if let (Ok(s), Ok(e)) = (start_s.parse(), end_s.parse()) {
                                sd.encap = BierEncap::Mpls {
                                    label_block: LabelBlock::new(s, e),
                                };
                                true
                            } else {
                                false
                            }
                        }
                        ["encapsulation", "ipv6"] => {
                            sd.encap = BierEncap::Ipv6;
                            true
                        }
                        ["underlay", u_s] => {
                            sd.underlay_igp = parse_bier_underlay(u_s);
                            true
                        }
                        _ => false,
                    };
                    if ok {
                        consumed.mark(gcid);
                    }
                });
                model
                    .multicast_mut()
                    .mpls_mut()
                    .bier_domains
                    .insert(sub_domain_id, sd);
                consumed.mark(cid);
            }
        }
    });
    consumed.mark(bier_id);
}

pub(super) fn emit_xr_multicast(
    mcast: &MulticastConfig,
    model: &NeutralConfig,
    em: &mut Em<'_>,
) -> Result<(), RenderError> {
    if mcast
        .vrfs
        .values()
        .any(|v| v.enabled || v.ipv6_enabled || v.mvpn.is_some())
    {
        let mr_node = em.r("multicast-routing")?;
        for (vrf_name, vrf) in &mcast.vrfs {
            if !vrf.enabled && !vrf.ipv6_enabled && vrf.mvpn.is_none() {
                continue;
            }
            let parent = em.vrf_node(mr_node, vrf_name)?;
            if vrf.enabled || vrf.mvpn.is_some() {
                let af4 = em.c(parent, "address-family ipv4")?;
                if let Some(mvpn) = &vrf.mvpn {
                    emit_cisco_vrf_mdt(af4, mvpn, em)?;
                }
            }
            em.c_if(parent, vrf.ipv6_enabled, "address-family ipv6")?;
        }
    }

    let has_pim_vrfs = mcast
        .vrfs
        .values()
        .any(|v| !v.rp_config.is_empty() || v.ssm_enabled || v.ssm_policy_acl.is_some());
    let has_pim_ifaces = mcast
        .interfaces
        .values()
        .any(|i| i.pim_mode.is_some() || i.pim_v6_mode.is_some());
    if has_pim_vrfs || has_pim_ifaces {
        let pim_node = em.r("router pim")?;
        let mut vrf_keys: BTreeSet<&str> = mcast.vrfs.keys().map(String::as_str).collect();
        if has_pim_ifaces {
            vrf_keys.insert(DEFAULT_VRF);
        }
        for vrf_name in vrf_keys {
            let vrf_opt = mcast.vrfs.get(vrf_name);
            let parent = em.vrf_node(pim_node, vrf_name)?;
            for is_v6 in [false, true] {
                let has_rp = vrf_opt.is_some_and(|v| {
                    v.rp_config
                        .static_rps
                        .iter()
                        .any(|r| r.rp_addr.is_ipv6() == is_v6)
                        || if is_v6 {
                            v.rp_config.embedded_rp_v6
                        } else {
                            v.rp_config.bsr_candidate.is_some()
                                || !v.rp_config.rp_candidates.is_empty()
                                || v.ssm_enabled
                                || v.ssm_policy_acl.is_some()
                        }
                });
                let has_if = vrf_name == DEFAULT_VRF
                    && mcast.interfaces.values().any(|i| {
                        if is_v6 {
                            i.pim_v6_mode.is_some()
                        } else {
                            i.pim_mode.is_some()
                        }
                    });
                if !has_rp && !has_if {
                    continue;
                }
                let af = em.c(
                    parent,
                    if is_v6 {
                        "address-family ipv6"
                    } else {
                        "address-family ipv4"
                    },
                )?;
                if let Some(vrf) = vrf_opt {
                    for rp in vrf
                        .rp_config
                        .static_rps
                        .iter()
                        .filter(|r| r.rp_addr.is_ipv6() == is_v6)
                    {
                        let mut line = format!("rp-address {}", rp.rp_addr);
                        push_opt(&mut line, "", rp.group_acl.as_deref());
                        push_flag(&mut line, rp.bidir, " bidir");
                        push_flag(&mut line, rp.override_dynamic, " override");
                        em.c(af, &line)?;
                    }
                    if is_v6 {
                        em.c_if(af, vrf.rp_config.embedded_rp_v6, "embedded-rp")?;
                    } else {
                        if let Some(acl) = &vrf.ssm_policy_acl {
                            em.c(af, &format!("ssm range {acl}"))?;
                        } else if vrf.ssm_enabled {
                            em.c(af, "ssm default")?;
                        }
                        if let Some(bsr) = &vrf.rp_config.bsr_candidate {
                            em.c(
                                af,
                                &format!(
                                    "bsr candidate-bsr {} {} {}",
                                    bsr.source_iface, bsr.hash_mask_len, bsr.priority
                                ),
                            )?;
                        }
                        for cand in &vrf.rp_config.rp_candidates {
                            let mut line = format!("bsr candidate-rp {}", cand.source_iface);
                            push_opt(&mut line, "group-list ", cand.group_acl.as_deref());
                            if cand.priority != DEFAULT_RP_CANDIDATE_PRIORITY {
                                let _ = write!(line, " priority {}", cand.priority);
                            }
                            push_flag(&mut line, cand.bidir, " bidir");
                            em.c(af, &line)?;
                        }
                    }
                }
                if vrf_name == DEFAULT_VRF {
                    for (iface_name, icfg) in &mcast.interfaces {
                        let mode_opt = if is_v6 {
                            icfg.pim_v6_mode
                        } else {
                            icfg.pim_mode
                        };
                        if let Some(mode) = mode_opt {
                            let in_node = em.c(af, &format!("interface {iface_name}"))?;
                            em.c(in_node, "enable")?;
                            if mode != PimMode::Sparse {
                                em.c(in_node, &format!("mode {}", cisco_pim_mode_str(mode)))?;
                            }
                            if !is_v6 {
                                if icfg.dr_priority != DEFAULT_PIM_DR_PRIORITY {
                                    em.c(in_node, &format!("dr-priority {}", icfg.dr_priority))?;
                                }
                                if icfg.hello_interval_secs != DEFAULT_PIM_HELLO_INTERVAL_SECS {
                                    em.c(
                                        in_node,
                                        &format!("hello-interval {}", icfg.hello_interval_secs),
                                    )?;
                                }
                                em.c_if(in_node, icfg.bfd_enabled, "bfd fast-detect")?;
                            }
                        }
                    }
                }
            }
        }
    }

    emit_xr_igmp_or_mld(mcast, false, em)?;
    emit_xr_igmp_or_mld(mcast, true, em)?;

    if mcast
        .vrfs
        .values()
        .any(|v| v.msdp.as_ref().is_some_and(|m| !m.is_empty()))
    {
        let msdp_node = em.r("router msdp")?;
        for (vrf_name, vrf) in &mcast.vrfs {
            let Some(msdp) = vrf.msdp.as_ref().filter(|m| !m.is_empty()) else {
                continue;
            };
            let parent = em.vrf_node(msdp_node, vrf_name)?;
            em.c_opt(parent, "originator-id ", msdp.originator_id.as_deref())?;
            for peer in &msdp.peers {
                em.c_if(
                    parent,
                    peer.default_peer,
                    &format!("default-peer {}", peer.peer_ip),
                )?;
                let pnode = em.c(parent, &format!("peer {}", peer.peer_ip))?;
                em.c_opt(pnode, "connect-source ", peer.connect_source.as_deref())?;
                em.c_opt(pnode, "mesh-group ", peer.mesh_group.as_deref())?;
                em.c_opt(pnode, "sa-filter in ", peer.sa_filter_in.as_deref())?;
                em.c_opt(pnode, "sa-filter out ", peer.sa_filter_out.as_deref())?;
                em.c_opt(
                    pnode,
                    "password ",
                    peer.password.as_ref().map(SecretValue::reveal),
                )?;
            }
        }
    }

    if let Some(mpls) = &mcast.mpls {
        if mpls.mldp_enabled || mpls.mldp_mofrr || mpls.mldp_recursive_fec || mpls.mldp_in_band {
            let ldp_node = em.r("mpls ldp")?;
            let mldp_node = em.c(ldp_node, "mldp")?;
            em.c_if(mldp_node, mpls.mldp_in_band, "in-band-signaling")?;
            em.c_if(mldp_node, mpls.mldp_mofrr, "mofrr")?;
            em.c_if(mldp_node, mpls.mldp_recursive_fec, "recursive-forwarding")?;
        }
        let mut rest_mpls = mpls.clone();
        rest_mpls.mldp_enabled = false;
        rest_mpls.mldp_in_band = false;
        rest_mpls.mldp_recursive_fec = false;
        rest_mpls.mldp_mofrr = false;
        emit_cisco_mpls_multicast(&rest_mpls, em)?;
    }
    if let Some(evpn) = &mcast.evpn {
        emit_evpn_multicast_block(evpn, em)?;
    }
    emit_cisco_bgp_multicast(mcast, model, em)
}

fn emit_xr_igmp_or_mld(
    mcast: &MulticastConfig,
    is_mld: bool,
    em: &mut Em<'_>,
) -> Result<(), RenderError> {
    let any_match = mcast.interfaces.values().any(|i| {
        (if is_mld {
            i.mld_version.is_some()
        } else {
            i.igmp_version.is_some()
        }) || i
            .static_joins
            .iter()
            .chain(&i.igmp_join_groups)
            .any(|j| j.group.is_ipv6() == is_mld)
    });
    if !any_match {
        return Ok(());
    }
    let blk_node = em.r(if is_mld { "router mld" } else { "router igmp" })?;
    for (iface_name, icfg) in &mcast.interfaces {
        let ver = if is_mld {
            icfg.mld_version
        } else {
            icfg.igmp_version
        };
        let sjoins: Vec<_> = icfg
            .static_joins
            .iter()
            .filter(|j| j.group.is_ipv6() == is_mld)
            .collect();
        let jjoins: Vec<_> = icfg
            .igmp_join_groups
            .iter()
            .filter(|j| j.group.is_ipv6() == is_mld)
            .collect();
        if ver.is_none() && sjoins.is_empty() && jjoins.is_empty() {
            continue;
        }
        let in_node = em.c(blk_node, &format!("interface {iface_name}"))?;
        em.c_opt(in_node, "version ", ver)?;
        for join in sjoins {
            em.c(in_node, &format_join_line("static-group", join))?;
        }
        for join in jjoins {
            em.c(in_node, &format_join_line("join-group", join))?;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Cisco NX-OS & Arista EOS
// ---------------------------------------------------------------------------

pub(super) fn lower_nxos_multicast(
    tree: &Tree,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    lower_cisco_ios_multicast(tree, model, consumed);
    walk_children(tree, tree.root, |nid, toks| {
        if let ["vrf", "context", vrf_name] = toks {
            walk_ok(tree, nid, consumed, |ctoks| match ctoks {
                [
                    proto @ ("ip" | "ipv6"),
                    "pim",
                    "ssm",
                    "range",
                    "route-map",
                    rm,
                ] => {
                    let _ = proto;
                    let vrf = vrf_mut(model, vrf_name);
                    vrf.ssm_enabled = true;
                    vrf.ssm_policy_acl = Some(format!("route-map {rm}"));
                    true
                }
                [proto @ ("ip" | "ipv6"), "pim", "ssm", "range", arg] => {
                    let vrf = vrf_mut(model, vrf_name);
                    vrf.ssm_enabled = true;
                    if *proto == "ipv6" {
                        if let Ok(p6) = arg.parse::<Ipv6Prefix>() {
                            push_unique(&mut vrf.ssm_ranges_v6, p6);
                        } else {
                            vrf.ssm_policy_acl = Some((*arg).to_string());
                        }
                    } else if let Ok(p4) = arg.parse::<Ipv4Prefix>() {
                        push_unique(&mut vrf.ssm_ranges_v4, p4);
                    } else {
                        vrf.ssm_policy_acl = Some((*arg).to_string());
                    }
                    true
                }
                _ => false,
            });
            return;
        }
        let ok = match toks {
            ["feature", "pim"] => {
                model.multicast_mut().default_vrf_mut().enabled = true;
                true
            }
            ["feature", "msdp"] => {
                let _ = msdp_mut(model, DEFAULT_VRF);
                true
            }
            ["feature", "ngmvpn"] => {
                mvpn_mut(model, DEFAULT_VRF).mode = MvpnSignalingMode::BgpNgMvpnRfc6514;
                true
            }
            _ => false,
        };
        if ok {
            consumed.mark(nid);
        }
    });
}

pub(super) fn emit_nxos_multicast(
    mcast: &MulticastConfig,
    model: &NeutralConfig,
    em: &mut Em<'_>,
) -> Result<(), RenderError> {
    em.r_if(mcast.vrfs.values().any(|v| v.enabled), "feature pim")?;
    em.r_if(
        mcast
            .vrfs
            .values()
            .any(|v| v.msdp.as_ref().is_some_and(|m| !m.is_empty())),
        "feature msdp",
    )?;
    em.r_if(
        mcast.vrfs.values().any(|v| v.mvpn.is_some()),
        "feature ngmvpn",
    )?;
    emit_cisco_ios_multicast_inner(mcast, model, em, false, true)
}

pub(super) fn lower_eos_multicast(
    tree: &Tree,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    lower_cisco_ios_multicast(tree, model, consumed);
    walk_children(tree, tree.root, |nid, toks| match toks {
        ["router", "multicast"] => {
            walk_children(tree, nid, |cid, ct| match ct {
                ["ipv4" | "routing" | "ipv6"] => {
                    let vrf = model.multicast_mut().default_vrf_mut();
                    if ct == ["ipv6"] {
                        vrf.ipv6_enabled = true;
                    } else {
                        vrf.enabled = true;
                    }
                    consumed.mark(cid);
                    walk_children(tree, cid, |gcid, gt| {
                        if gt == ["routing"] {
                            consumed.mark(gcid);
                        }
                    });
                }
                ["vrf", vrf_name] => {
                    consumed.mark(cid);
                    walk_children(tree, cid, |gcid, gt| {
                        if matches!(gt, ["ipv4" | "ipv6"]) {
                            let vrf = model.multicast_mut().vrf_mut(vrf_name);
                            if gt == ["ipv6"] {
                                vrf.ipv6_enabled = true;
                            } else {
                                vrf.enabled = true;
                            }
                            consumed.mark(gcid);
                            for gg in tree.arena[gcid].children.iter() {
                                consumed.mark(gg);
                            }
                        }
                    });
                }
                _ => {}
            });
            consumed.mark(nid);
        }
        ["router", "pim", "sparse-mode"] => {
            lower_eos_pim_children(tree, nid, DEFAULT_VRF, model, consumed);
            consumed.mark(nid);
        }
        ["interface", iface_name, ..] => {
            walk_ok(tree, nid, consumed, |ct| match ct {
                ["pim", "ipv4", "bfd"] => {
                    iface_mut(model, iface_name).bfd_enabled = true;
                    true
                }
                ["pim", "ipv4", mode_s] => set_iface_pim_mode(model, iface_name, false, mode_s),
                ["pim", "ipv6", mode_s] => set_iface_pim_mode(model, iface_name, true, mode_s),
                ["pim", "ipv4", "dr-priority", p_s] => {
                    parse_into_iface(model, iface_name, p_s, |i, v| i.dr_priority = v)
                }
                _ => false,
            });
        }
        _ => {}
    });
}

fn lower_eos_pim_children(
    tree: &Tree,
    parent_id: NodeId,
    vrf_name: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    walk_children(tree, parent_id, |cid, ct| match ct {
        ["vrf", sub_vrf] => {
            lower_eos_pim_children(tree, cid, sub_vrf, model, consumed);
            consumed.mark(cid);
        }
        ["ipv4" | "ipv6"] => {
            walk_ok(tree, cid, consumed, |gt| match gt {
                ["rp", "address", ip_s, tail @ ..] => push_static_rp(
                    model,
                    vrf_name,
                    ip_s,
                    find_kw_value(tail, "access-list").map(str::to_string),
                    tail.iter().filter_map(|t| parse_ip_prefix(t)).collect(),
                    has_kw(tail, "bidir"),
                    has_kw(tail, "override"),
                ),
                ["ssm", "range", acl] => set_ssm_acl(vrf_mut(model, vrf_name), acl, "standard"),
                _ => false,
            });
            consumed.mark(cid);
        }
        _ => {}
    });
}

pub(super) fn emit_eos_multicast(
    mcast: &MulticastConfig,
    model: &NeutralConfig,
    em: &mut Em<'_>,
) -> Result<(), RenderError> {
    if mcast.vrfs.values().any(|v| v.enabled || v.ipv6_enabled) {
        let rm = em.r("router multicast")?;
        for (vrf_name, vrf) in &mcast.vrfs {
            if !vrf.enabled && !vrf.ipv6_enabled {
                continue;
            }
            let parent = em.vrf_node(rm, vrf_name)?;
            if vrf.enabled {
                let ipv4 = em.c(parent, "ipv4")?;
                em.c(ipv4, "routing")?;
            }
            if vrf.ipv6_enabled {
                let ipv6 = em.c(parent, "ipv6")?;
                em.c(ipv6, "routing")?;
            }
        }
    }
    for (vrf_name, vrf) in &mcast.vrfs {
        let has_eos_rp = !vrf.rp_config.static_rps.is_empty()
            || (vrf.ssm_enabled && vrf.ssm_ranges_v4.is_empty() && vrf.ssm_ranges_v6.is_empty());
        if has_eos_rp {
            let rpim = em.r("router pim sparse-mode")?;
            let parent = em.vrf_node(rpim, vrf_name)?;
            for (is_v6, af_name) in [(false, "ipv4"), (true, "ipv6")] {
                let rps: Vec<_> = vrf
                    .rp_config
                    .static_rps
                    .iter()
                    .filter(|r| r.rp_addr.is_ipv6() == is_v6)
                    .collect();
                let emit_ssm = !is_v6 && vrf.ssm_enabled && vrf.ssm_ranges_v4.is_empty();
                if rps.is_empty() && (is_v6 || !vrf.ssm_enabled) {
                    continue;
                }
                let af = em.c(parent, af_name)?;
                for rp in rps {
                    let line = format_static_rp_line(
                        "rp address ",
                        rp,
                        "access-list ",
                        "",
                        " bidir",
                        " override",
                    );
                    em.c(af, &line)?;
                }
                if emit_ssm {
                    let rng = vrf.ssm_policy_acl.as_deref().unwrap_or("standard");
                    em.c(af, &format!("ssm range {rng}"))?;
                }
            }
        }
        let mut rem_vrf = vrf.clone();
        rem_vrf.enabled = false;
        rem_vrf.ipv6_enabled = false;
        rem_vrf.rp_config.static_rps.clear();
        if rem_vrf.ssm_ranges_v4.is_empty() && rem_vrf.ssm_ranges_v6.is_empty() {
            rem_vrf.ssm_enabled = false;
            rem_vrf.ssm_policy_acl = None;
        }
        emit_cisco_vrf_pim_and_msdp(vrf_name, &rem_vrf, em, false)?;
        emit_cisco_vrf_mdt_if_named(vrf_name, vrf, em)?;
    }
    for (iface_name, icfg) in &mcast.interfaces {
        let in_node = em.r(&format!("interface {iface_name}"))?;
        em.c_opt(in_node, "pim ipv4 ", icfg.pim_mode.map(cisco_pim_mode_str))?;
        em.c_opt(
            in_node,
            "pim ipv6 ",
            icfg.pim_v6_mode.map(cisco_pim_mode_str),
        )?;
        if icfg.dr_priority != DEFAULT_PIM_DR_PRIORITY {
            em.c(
                in_node,
                &format!("pim ipv4 dr-priority {}", icfg.dr_priority),
            )?;
        }
        em.c_if(in_node, icfg.bfd_enabled, "pim ipv4 bfd")?;
        let mut rem_if = icfg.clone();
        rem_if.pim_mode = None;
        rem_if.pim_v6_mode = None;
        rem_if.dr_priority = DEFAULT_PIM_DR_PRIORITY;
        rem_if.bfd_enabled = false;
        if rem_if != InterfaceMulticastConfig::default() {
            let mut single = BTreeMap::new();
            single.insert(iface_name.clone(), rem_if);
            emit_cisco_interfaces_multicast(&single, em)?;
        }
    }
    emit_cisco_igmp_snooping(&mcast.igmp_snooping_vlans, model, em, false)?;
    emit_cisco_tail_blocks(mcast, model, em)
}
