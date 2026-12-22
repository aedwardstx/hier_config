use super::cisco_xr_nxos_eos::lower_xr_bier_block;
use super::*;

// ---------------------------------------------------------------------------
// Cisco IOS / IOS-XE (and Cisco-like baseline platforms)
// ---------------------------------------------------------------------------

pub(super) fn lower_cisco_ios_multicast(
    tree: &Tree,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    walk_children(tree, tree.root, |nid, toks| {
        let ok = match toks {
            ["ip", "multicast-routing", ..] => {
                model
                    .multicast_mut()
                    .vrf_mut(find_kw_value(toks, "vrf").unwrap_or(DEFAULT_VRF))
                    .enabled = true;
                true
            }
            ["ipv6", "multicast-routing", ..] => {
                model
                    .multicast_mut()
                    .vrf_mut(find_kw_value(toks, "vrf").unwrap_or(DEFAULT_VRF))
                    .ipv6_enabled = true;
                true
            }
            ["ip", "multicast", ..] => {
                let (vrf_name, rest) = split_vrf(toks, 2);
                match rest {
                    ["multipath", ..] => {
                        model.multicast_mut().vrf_mut(vrf_name).multipath_mode =
                            if has_kw(rest, "s-g-hash") {
                                MulticastEcmpMode::SourceGroupHash
                            } else {
                                MulticastEcmpMode::SourceHash
                            };
                        true
                    }
                    ["rpf", "select", mode_s, ..] => parse_rpf_mode(mode_s).is_some_and(|rm| {
                        model.multicast_mut().vrf_mut(vrf_name).rpf_lookup_mode = rm;
                        true
                    }),
                    _ => false,
                }
            }
            ["ip", "pim", ..] => lower_cisco_pim_global_line(toks, model, false),
            ["ipv6", "pim", ..] => lower_cisco_pim_global_line(toks, model, true),
            ["ip", "mroute", ..] => lower_cisco_mroute_line(toks, model, false),
            ["ipv6", "mroute", ..] => lower_cisco_mroute_line(toks, model, true),
            ["ip", "msdp", ..] => lower_cisco_msdp_line(toks, model),
            ["no", "ip", "igmp", "snooping", ..] | ["ip", "igmp", "snooping", ..] => {
                lower_cisco_igmp_snooping_line(toks, model)
            }
            ["mpls", "mldp", ..] => {
                let mpls = model.multicast_mut().mpls_mut();
                if has_kw(toks, "mofrr") {
                    mpls.mldp_mofrr = true;
                } else if has_kw(toks, "recursive-fec") {
                    mpls.mldp_recursive_fec = true;
                } else if has_kw(toks, "in-band") {
                    mpls.mldp_in_band = true;
                } else {
                    mpls.mldp_enabled = true;
                }
                true
            }
            ["mpls", "traffic-eng", "p2mp-tunnel", ..] => {
                lower_flat_rsvp_p2mp_line(&toks[3..], model)
            }
            ["segment-routing", "traffic-eng", "p2mp-policy", ..] => {
                lower_flat_sr_tree_policy_line(tree, nid, &toks[3..], model, consumed)
            }
            ["bier"] => {
                lower_xr_bier_block(tree, nid, model, consumed);
                false
            }
            ["evpn"] => {
                lower_evpn_multicast_block(tree, nid, model, consumed);
                false
            }
            ["interface", iface_name, ..] => {
                lower_cisco_interface_multicast(tree, nid, iface_name, model, consumed);
                false
            }
            ["vrf", "definition", vrf_name] | ["ip", "vrf", vrf_name] => {
                lower_cisco_vrf_mdt(tree, nid, vrf_name, model, consumed);
                false
            }
            ["router", "bgp", _asn] => {
                lower_cisco_bgp_multicast(tree, nid, model, consumed);
                false
            }
            _ => false,
        };
        if ok {
            consumed.mark(nid);
        }
    });
}

pub(super) fn lower_evpn_multicast_block(
    tree: &Tree,
    evpn_id: NodeId,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let (mut all_ok, mut touched) = (true, false);
    walk_children(tree, evpn_id, |cid, ctoks| {
        let ok = match ctoks {
            ["igmp-snooping", "proxy", "smet"] => {
                let evpn = model.multicast_mut().evpn_mut();
                evpn.igmp_snooping_proxy = true;
                evpn.smet_enabled = true;
                true
            }
            ["igmp-snooping", "proxy"] => {
                model.multicast_mut().evpn_mut().igmp_snooping_proxy = true;
                true
            }
            ["mld-snooping", "proxy"] => {
                model.multicast_mut().evpn_mut().mld_snooping_proxy = true;
                true
            }
            ["smet"] => {
                model.multicast_mut().evpn_mut().smet_enabled = true;
                true
            }
            ["oism", tail @ ..] => {
                let evpn = model.multicast_mut().evpn_mut();
                evpn.oism_enabled = true;
                evpn.sbd_vni = parse_kv(tail, "sbd-vni");
                true
            }
            ["underlay-tunnel", tail @ ..] => parse_pmsi_spec_tokens(tail).is_some_and(|spec| {
                model.multicast_mut().evpn_mut().underlay_tunnel = Some(spec);
                true
            }),
            _ => false,
        };
        if ok {
            touched = true;
            consumed.mark(cid);
        } else {
            all_ok = false;
        }
    });
    if touched && all_ok {
        consumed.mark(evpn_id);
    }
}

pub(super) fn lower_flat_rsvp_p2mp_line(toks: &[&str], model: &mut NeutralConfig) -> bool {
    let Some(&name) = toks.first() else {
        return false;
    };
    let leaves = find_kw_value(toks, "leaves").map_or_default(|csv| {
        csv.split(',')
            .filter_map(|x| x.parse::<Ipv4Addr>().ok())
            .collect()
    });
    model
        .multicast_mut()
        .mpls_mut()
        .rsvp_p2mp_tunnels
        .push(RsvpP2mpTunnel {
            name: name.to_string(),
            tunnel_id: parse_kv(toks, "id").unwrap_or(1),
            source: parse_kv(toks, "source"),
            leaves,
            metric_type: find_kw_value(toks, "metric")
                .map_or(TeMetricType::Te, parse_te_metric_type),
            affinity_include: parse_kv(toks, "affinity-include").unwrap_or(0),
            affinity_exclude: parse_kv(toks, "affinity-exclude").unwrap_or(0),
            bandwidth_kbps: parse_kv(toks, "bandwidth"),
            fast_reroute_link_node: has_kw(toks, "fast-reroute"),
        });
    true
}

pub(super) fn lower_flat_sr_tree_policy_line(
    tree: &Tree,
    pol_id: NodeId,
    toks: &[&str],
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) -> bool {
    let Some(tree_id) = toks.first().and_then(|s| s.parse::<u32>().ok()) else {
        return false;
    };
    let Some(root_ip) = parse_kv::<IpAddr>(toks, "root") else {
        return false;
    };
    let leaves: BTreeSet<IpAddr> = find_kw_value(toks, "leaves")
        .map_or_default(|csv| csv.split(',').filter_map(|x| x.parse().ok()).collect());
    let mut replication_segments = BTreeMap::new();
    walk_children(tree, pol_id, |cid, ct| {
        if let ["node", node_name, tail @ ..] = ct {
            let mut downstream_branches = Vec::new();
            walk_children(tree, cid, |gcid, gt| {
                if let ["branch", nh_s, btail @ ..] = gt {
                    if let Ok(next_hop) = nh_s.parse::<IpAddr>() {
                        downstream_branches.push(SrReplicationBranch {
                            next_hop,
                            out_iface: find_kw_value(btail, "iface").map(str::to_string),
                            out_label: parse_kv(btail, "out-label"),
                            out_srv6_sid: parse_kv(btail, "out-sid"),
                        });
                        consumed.mark(gcid);
                    }
                }
            });
            replication_segments.insert(
                (*node_name).to_string(),
                SrReplicationNode {
                    incoming_label: parse_kv(tail, "in-label"),
                    incoming_srv6_sid: parse_kv(tail, "in-sid"),
                    downstream_branches,
                    is_leaf: has_kw(tail, "leaf"),
                },
            );
            consumed.mark(cid);
        }
    });
    model
        .multicast_mut()
        .mpls_mut()
        .sr_p2mp_policies
        .push(SrTreePolicy {
            tree_id,
            root: root_ip,
            leaves,
            replication_segments,
        });
    true
}

pub(super) fn lower_cisco_pim_global_line(
    toks: &[&str],
    model: &mut NeutralConfig,
    _is_v6: bool,
) -> bool {
    let (vrf_name, rest) = split_vrf(toks, 2);
    if rest.is_empty() {
        return false;
    }
    let vrf = model.multicast_mut().vrf_mut(vrf_name);
    match rest {
        ["rp-address", ip_s, tail @ ..] => {
            let Ok(rp_addr) = ip_s.parse::<IpAddr>() else {
                return false;
            };
            let (mut group_prefixes, mut group_acl, mut idx) = (Vec::new(), None, 0usize);
            while idx < tail.len() {
                let tok = tail[idx];
                if tok.eq_ignore_ascii_case("bidir") || tok.eq_ignore_ascii_case("override") {
                    idx += 1;
                } else if tok.eq_ignore_ascii_case("group-prefix") {
                    if let Some(ps) = tail.get(idx + 1).and_then(|s| parse_ip_prefix(s)) {
                        group_prefixes.push(ps);
                        idx += 2;
                    } else {
                        idx += 1;
                    }
                } else {
                    group_acl.get_or_insert_with(|| tok.to_string());
                    idx += 1;
                }
            }
            vrf.rp_config.static_rps.push(StaticRpEntry {
                rp_addr,
                group_acl,
                group_prefixes,
                bidir: has_kw(tail, "bidir"),
                override_dynamic: has_kw(tail, "override"),
            });
            true
        }
        ["ssm", "default"] => {
            vrf.ssm_enabled = true;
            true
        }
        ["ssm", "range", acl] => {
            vrf.ssm_enabled = true;
            vrf.ssm_policy_acl = Some((*acl).to_string());
            true
        }
        ["ssm", "range-prefix", pfx_s] => parse_ip_prefix(pfx_s).is_some_and(|p| {
            vrf.ssm_enabled = true;
            match p {
                IpPrefix::V4(v4) => vrf.ssm_ranges_v4.push(v4),
                IpPrefix::V6(v6) => vrf.ssm_ranges_v6.push(v6),
            }
            true
        }),
        ["spt-threshold", "infinity", tail @ ..] => {
            vrf.spt_switchover = find_kw_value(tail, "group-list")
                .map_or(SptThreshold::Infinity, |acl| {
                    SptThreshold::InfinityAcl(acl.to_string())
                });
            true
        }
        ["spt-threshold", kbps_s, ..] => kbps_s.parse::<u64>().is_ok_and(|kbps| {
            vrf.spt_switchover = if kbps == 0 {
                SptThreshold::Immediate
            } else {
                SptThreshold::RateKbps(kbps)
            };
            true
        }),
        ["bsr-candidate", iface, tail @ ..] => {
            vrf.rp_config.bsr_candidate = Some(BsrCandidate {
                source_iface: (*iface).to_string(),
                hash_mask_len: tail
                    .first()
                    .and_then(|t| t.parse().ok())
                    .unwrap_or(DEFAULT_BSR_HASH_MASK_LEN_V4),
                priority: tail
                    .get(1)
                    .and_then(|t| t.parse().ok())
                    .unwrap_or(DEFAULT_BSR_PRIORITY),
                scope_prefix: find_kw_value(tail, "scope-prefix").and_then(parse_ip_prefix),
            });
            true
        }
        ["rp-candidate", iface, tail @ ..] => {
            vrf.rp_config
                .rp_candidates
                .push(parse_rp_candidate(iface, tail));
            true
        }
        ["send-rp-announce", iface, tail @ ..] => {
            vrf.rp_config
                .auto_rp_candidates
                .push(parse_rp_candidate(iface, tail));
            true
        }
        ["send-rp-discovery", iface, ..] => {
            vrf.rp_config.auto_rp_mapping_agent = Some((*iface).to_string());
            true
        }
        ["autorp", "listener"] => {
            vrf.rp_config.auto_rp_listener = true;
            true
        }
        ["embedded-rp"] => {
            vrf.rp_config.embedded_rp_v6 = true;
            true
        }
        ["anycast-rp", rp_s, peer_s] => {
            if let (Ok(rp_ip), Ok(peer_ip)) = (rp_s.parse::<IpAddr>(), peer_s.parse::<IpAddr>()) {
                vrf.rp_config
                    .anycast_rp_peers
                    .entry(rp_ip)
                    .or_default()
                    .insert(peer_ip);
                true
            } else {
                false
            }
        }
        _ => false,
    }
}

pub(super) fn lower_cisco_mroute_line(
    toks: &[&str],
    model: &mut NeutralConfig,
    is_v6: bool,
) -> bool {
    let (vrf_name, rest) = split_vrf(toks, 2);
    let (source_prefix, tail) = if !is_v6 && rest.len() >= 3 {
        if let Some(p4) = parse_v4_prefix_from_mask(rest[0], rest[1]) {
            (IpPrefix::V4(p4), &rest[2..])
        } else if let Some(p) = parse_ip_prefix(rest[0]) {
            (p, &rest[1..])
        } else {
            return false;
        }
    } else if rest.len() >= 2 {
        let Some(p) = parse_ip_prefix(rest[0]) else {
            return false;
        };
        (p, &rest[1..])
    } else {
        return false;
    };
    let (mut rpf_neighbor, mut rpf_iface, mut admin_distance) = (None, None, 0u8);
    for tok in tail {
        if let Ok(ip) = tok.parse::<IpAddr>() {
            rpf_neighbor = Some(ip);
        } else if let Ok(ad) = tok.parse::<u8>() {
            admin_distance = ad;
        } else {
            rpf_iface.get_or_insert_with(|| (*tok).to_string());
        }
    }
    model
        .multicast_mut()
        .vrf_mut(vrf_name)
        .static_mroutes
        .push(StaticMroute {
            source_prefix,
            rpf_neighbor,
            rpf_iface,
            admin_distance,
        });
    true
}

pub(super) fn lower_cisco_msdp_line(toks: &[&str], model: &mut NeutralConfig) -> bool {
    let (vrf_name, rest) = split_vrf(toks, 2);
    let msdp = msdp_mut(model, vrf_name);
    match rest {
        ["originator-id", iface] => {
            msdp.originator_id = Some((*iface).to_string());
            true
        }
        ["peer", ip_s, tail @ ..] => with_msdp_peer(&mut msdp.peers, ip_s, |p| {
            if let Some(cs) = find_kw_value(tail, "connect-source") {
                p.connect_source = Some(cs.to_string());
            }
        }),
        ["mesh-group", grp, ip_s] => with_msdp_peer(&mut msdp.peers, ip_s, |p| {
            p.mesh_group = Some((*grp).to_string());
        }),
        ["password", "peer", ip_s, tail @ ..] => tail.last().is_some_and(|secret| {
            with_msdp_peer(&mut msdp.peers, ip_s, |p| {
                p.password = Some(SecretValue::new(*secret));
            })
        }),
        ["sa-filter", dir, ip_s, "list", acl] => {
            if !dir.eq_ignore_ascii_case("in") && !dir.eq_ignore_ascii_case("out") {
                return false;
            }
            with_msdp_peer(&mut msdp.peers, ip_s, |p| {
                if dir.eq_ignore_ascii_case("in") {
                    p.sa_filter_in = Some((*acl).to_string());
                } else {
                    p.sa_filter_out = Some((*acl).to_string());
                }
            })
        }
        ["default-peer", ip_s, ..] => {
            with_msdp_peer(&mut msdp.peers, ip_s, |p| p.default_peer = true)
        }
        _ => false,
    }
}

pub(super) fn lower_cisco_igmp_snooping_line(toks: &[&str], model: &mut NeutralConfig) -> bool {
    let Some(vlan_id) = parse_kv::<u16>(toks, "vlan") else {
        return false;
    };
    let is_negated = toks.first().is_some_and(|t| t.eq_ignore_ascii_case("no"));
    let entry = model
        .multicast_mut()
        .igmp_snooping_vlans
        .entry(vlan_id)
        .or_default();
    if is_negated {
        if has_kw(toks, "flood-unknown") {
            entry.flood_unknown_multicast = false;
        } else {
            entry.enabled = false;
        }
        return true;
    }
    if has_kw(toks, "querier") {
        entry.querier_enabled = true;
        entry.querier_ip = parse_kv(toks, "address");
    } else if has_kw(toks, "immediate-leave") {
        entry.immediate_leave = true;
    } else if let Some(iface) = find_kw_value(toks, "interface") {
        if has_kw(toks, "mrouter") {
            entry.static_mrouter_ifaces.insert(iface.to_string());
        } else if let Some(grp) = parse_kv::<IpAddr>(toks, "static") {
            entry
                .static_member_ports
                .entry(grp)
                .or_default()
                .insert(iface.to_string());
        }
    }
    true
}

pub(super) fn iface_mut<'a>(
    model: &'a mut NeutralConfig,
    name: &str,
) -> &'a mut InterfaceMulticastConfig {
    model.multicast_mut().interface_mut(name)
}

pub(super) fn lower_cisco_interface_multicast(
    tree: &Tree,
    iface_id: NodeId,
    iface_name: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    walk_ok(tree, iface_id, consumed, |toks| match toks {
        ["ip", "pim", "bfd"] => {
            iface_mut(model, iface_name).bfd_enabled = true;
            true
        }
        ["ip", "pim", "query-interval" | "hello-interval", s] => {
            parse_into_iface(model, iface_name, s, |i, v| i.hello_interval_secs = v)
        }
        ["ip", "pim", "authentication-key", sec_s, ..] => {
            iface_mut(model, iface_name).pim_auth_key = Some(SecretValue::new(*sec_s));
            true
        }
        ["ip", "pim", mode_s] => set_iface_pim_mode(model, iface_name, false, mode_s),
        ["ipv6", "pim", mode_s] => set_iface_pim_mode(model, iface_name, true, mode_s),
        ["ip", "pim", "dr-priority", p] => {
            parse_into_iface(model, iface_name, p, |i, v| i.dr_priority = v)
        }
        ["ip", "multicast", "boundary", acl, ..] => {
            set_str(&mut iface_mut(model, iface_name).boundary_acl, acl)
        }
        ["ip", "multicast", "ttl-threshold", t] => {
            parse_into_iface(model, iface_name, t, |i, v| i.ttl_threshold = v)
        }
        ["ip", "igmp", "version", v] => {
            parse_into_iface(model, iface_name, v, |i, ver| i.igmp_version = Some(ver))
        }
        ["ipv6", "mld", "version", v] => {
            parse_into_iface(model, iface_name, v, |i, ver| i.mld_version = Some(ver))
        }
        ["ip", "igmp", "static-group", grp_s, tail @ ..]
        | ["ipv6", "mld", "static-group", grp_s, tail @ ..] => {
            push_iface_join(model, iface_name, grp_s, tail, true)
        }
        ["ip", "igmp", "join-group", grp_s, tail @ ..]
        | ["ipv6", "mld", "join-group", grp_s, tail @ ..] => {
            push_iface_join(model, iface_name, grp_s, tail, false)
        }
        ["ip", "igmp", "ssm-map", "static", acl, src_s] => {
            parse_into_iface(model, iface_name, src_s, |i, source_ip| {
                i.ssm_maps.push(IgmpSsmMap {
                    group_acl: (*acl).to_string(),
                    source_ip,
                });
            })
        }
        _ => false,
    });
}

pub(super) fn parse_pmsi_spec_tokens(toks: &[&str]) -> Option<PmsiTunnelSpec> {
    match toks {
        ["mpls", "mldp", tail @ ..] => Some(PmsiTunnelSpec::MldpP2mp {
            in_band_signaling: has_kw(tail, "in-band"),
            recursive_fec: has_kw(tail, "recursive-fec"),
        }),
        ["mpls", "rsvp-te", tmpl, ..] => Some(PmsiTunnelSpec::RsvpTeP2mp {
            template_name: (*tmpl).to_string(),
        }),
        ["sr-p2mp", id_s, ..] => id_s
            .parse::<u32>()
            .ok()
            .map(|tree_id| PmsiTunnelSpec::SrTreeSid { tree_id }),
        ["bier", "sub-domain", sd_s, tail @ ..] => Some(PmsiTunnelSpec::Bier {
            sub_domain_id: sd_s.parse().ok()?,
            bsl: parse_kv::<u16>(tail, "bsl")
                .and_then(BitStringLength::from_bits)
                .unwrap_or(BitStringLength::Bsl256),
        }),
        ["ingress-replication", tail @ ..] => Some(PmsiTunnelSpec::IngressReplication {
            label_mode: if has_kw(tail, "per-tunnel") {
                IrLabelMode::PerTunnel
            } else {
                IrLabelMode::PerVrf
            },
        }),
        ["pim-ssm", pool_s, ..] => {
            parse_ip_prefix(pool_s).map(|group_pool| PmsiTunnelSpec::PimSsmProvider { group_pool })
        }
        [grp_s, ..] => {
            if let Ok(group) = grp_s.parse::<IpAddr>() {
                Some(PmsiTunnelSpec::GreDefaultMdt { group })
            } else if grp_s.contains('/') {
                parse_ip_prefix(grp_s)
                    .map(|group_pool| PmsiTunnelSpec::PimSsmProvider { group_pool })
            } else {
                None
            }
        }
        _ => None,
    }
}

pub(super) fn format_pmsi_spec_tokens(spec: &PmsiTunnelSpec, is_data: bool) -> String {
    match spec {
        PmsiTunnelSpec::GreDefaultMdt { group } => group.to_string(),
        PmsiTunnelSpec::PimSsmProvider { group_pool } => format!("pim-ssm {group_pool}"),
        PmsiTunnelSpec::MldpP2mp {
            in_band_signaling,
            recursive_fec,
        } => {
            let mut s = "mpls mldp".to_string();
            push_flag(&mut s, *in_band_signaling, " in-band");
            push_flag(&mut s, *recursive_fec, " recursive-fec");
            s
        }
        PmsiTunnelSpec::IngressReplication { label_mode } => match (is_data, label_mode) {
            (false, IrLabelMode::PerTunnel) => "ingress-replication per-tunnel".to_string(),
            (true, IrLabelMode::PerVrf) => "ingress-replication per-vrf".to_string(),
            _ => "ingress-replication".to_string(),
        },
        PmsiTunnelSpec::Bier { sub_domain_id, bsl } => {
            format!("bier sub-domain {sub_domain_id} bsl {}", bsl.bits())
        }
        PmsiTunnelSpec::RsvpTeP2mp { template_name } => format!("mpls rsvp-te {template_name}"),
        PmsiTunnelSpec::SrTreeSid { tree_id } => format!("sr-p2mp {tree_id}"),
    }
}

pub(super) fn lower_cisco_vrf_mdt(
    tree: &Tree,
    vrf_id: NodeId,
    vrf_name: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    walk_ok(tree, vrf_id, consumed, |toks| match toks {
        ["mdt", "default", rest @ ..] => parse_pmsi_spec_tokens(rest).is_some_and(|spec| {
            let mvpn = mvpn_mut(model, vrf_name);
            if matches!(spec, PmsiTunnelSpec::GreDefaultMdt { .. }) {
                mvpn.mode = MvpnSignalingMode::DraftRosenGre;
            }
            mvpn.default_mdt_or_ipmsi = Some(spec);
            true
        }),
        ["mdt", "overlay", "use-bgp", ..] => {
            let mvpn = mvpn_mut(model, vrf_name);
            let spt_only = has_kw(toks, "spt-only");
            mvpn.mode = if spt_only {
                MvpnSignalingMode::BgpNgMvpnSptOnly
            } else {
                MvpnSignalingMode::BgpNgMvpnRfc6514
            };
            mvpn.rpt_spt_mode = !spt_only;
            true
        }
        ["mdt", "umh-selection", mode_s] => parse_umh_mode(mode_s).is_some_and(|um| {
            mvpn_mut(model, vrf_name).umh_selection = um;
            true
        }),
        ["mdt", "auto-discovery-only"] => {
            mvpn_mut(model, vrf_name).auto_discovery_only = true;
            true
        }
        ["mdt", "vrf-route-import", rt] => {
            set_str(&mut mvpn_mut(model, vrf_name).vrf_import_rt_override, rt)
        }
        ["mdt", "data", rest @ ..] => {
            let acl_match = find_kw_value(rest, "list").map(str::to_string);
            let tunnel = match parse_pmsi_spec_tokens(rest) {
                Some(PmsiTunnelSpec::IngressReplication { .. }) => {
                    PmsiTunnelSpec::IngressReplication {
                        label_mode: if has_kw(rest, "per-vrf") {
                            IrLabelMode::PerVrf
                        } else {
                            IrLabelMode::PerTunnel
                        },
                    }
                }
                Some(spec) => spec,
                None => PmsiTunnelSpec::IngressReplication {
                    label_mode: IrLabelMode::PerTunnel,
                },
            };
            let name = find_kw_value(rest, "name")
                .map(str::to_string)
                .or_else(|| acl_match.clone())
                .unwrap_or_else(|| "data-mdt".to_string());
            mvpn_mut(model, vrf_name)
                .data_mdt_or_spmsi
                .push(SPmsiPolicySpec {
                    name,
                    c_source_prefix: find_kw_value(rest, "source-prefix").and_then(parse_ip_prefix),
                    c_group_prefix: find_kw_value(rest, "group-prefix").and_then(parse_ip_prefix),
                    acl_match,
                    threshold_kbps: parse_kv(rest, "threshold"),
                    tunnel,
                    max_tunnels: parse_kv(rest, "max-tunnels"),
                });
            true
        }
        _ => false,
    });
}

pub(super) fn lower_cisco_bgp_multicast(
    tree: &Tree,
    bgp_id: NodeId,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    walk_children(tree, bgp_id, |cid, toks| {
        if let [
            "address-family",
            af @ ("ipv4" | "ipv6"),
            kind @ ("multicast" | "mvpn"),
        ] = toks
        {
            let (is_v6, is_mvpn) = (*af == "ipv6", *kind == "mvpn");
            walk_children_tokens_all_ok(tree, cid, consumed, |_, ctoks, _| {
                if is_mvpn {
                    match ctoks {
                        ["neighbor", ip_s, "activate"] => with_mvpn_nbr(model, ip_s, is_v6, |n| {
                            *(if is_v6 {
                                &mut n.activate_v6
                            } else {
                                &mut n.activate_v4
                            }) = true;
                        }),
                        ["neighbor", ip_s, "route-reflector-client"] => {
                            with_mvpn_nbr(model, ip_s, is_v6, |n| n.route_reflector_client = true)
                        }
                        ["neighbor", ip_s, "route-map", rm, dir @ ("in" | "out")] => {
                            with_mvpn_nbr(model, ip_s, is_v6, |n| {
                                *(if *dir == "in" {
                                    &mut n.import_policy
                                } else {
                                    &mut n.export_policy
                                }) = Some((*rm).to_string());
                            })
                        }
                        ["retain", "route-target", "all"] => {
                            model.multicast_mut().mvpn_bgp_mut().retain_route_target_all = true;
                            true
                        }
                        ["exit-address-family"] => true,
                        _ => false,
                    }
                } else {
                    match ctoks {
                        ["network", net_s, "mask", mask_s, ..] => {
                            parse_v4_prefix_from_mask(net_s, mask_s).is_some_and(|v4| {
                                model.multicast_mut().mbgp_mut().networks_v4.push(v4);
                                true
                            })
                        }
                        ["network", pfx_s, ..] => {
                            let parsed = pfx_s.parse::<IpPrefix>().ok().or_else(|| {
                                if let Ok(v4) = pfx_s.parse::<Ipv4Addr>() {
                                    let plen = match v4.octets()[0] {
                                        0 => 0,
                                        1..=127 => 8,
                                        128..=191 => 16,
                                        192..=223 => 24,
                                        _ => 32,
                                    };
                                    Ipv4Prefix::new(v4, plen).ok().map(IpPrefix::V4)
                                } else {
                                    parse_ip_prefix(pfx_s)
                                }
                            });
                            parsed.is_some_and(|p| {
                                let mbgp = model.multicast_mut().mbgp_mut();
                                match p {
                                    IpPrefix::V4(v4) => mbgp.networks_v4.push(v4),
                                    IpPrefix::V6(v6) => mbgp.networks_v6.push(v6),
                                }
                                true
                            })
                        }
                        ["neighbor", ip_s, "activate"] => with_mbgp_nbr(model, ip_s, is_v6, |n| {
                            *(if is_v6 {
                                &mut n.activate_v6
                            } else {
                                &mut n.activate_v4
                            }) = true;
                        }),
                        ["neighbor", ip_s, "remote-as", asn_s] => {
                            asn_s.parse::<u32>().is_ok_and(|asn| {
                                with_mbgp_nbr(model, ip_s, is_v6, |n| n.remote_as = Some(asn))
                            })
                        }
                        ["neighbor", ip_s, "password", sec_s, ..] => {
                            with_mbgp_nbr(model, ip_s, is_v6, |n| {
                                n.password = Some(SecretValue::new(*sec_s));
                            })
                        }
                        ["neighbor", ip_s, "route-map", rm, dir @ ("in" | "out")] => {
                            with_mbgp_nbr(model, ip_s, is_v6, |n| {
                                *(if *dir == "in" {
                                    &mut n.import_policy
                                } else {
                                    &mut n.export_policy
                                }) = Some((*rm).to_string());
                            })
                        }
                        ["exit-address-family"] => true,
                        _ => false,
                    }
                }
            });
        }
    });
}

pub(super) fn emit_cisco_ios_multicast_inner(
    mcast: &MulticastConfig,
    model: &NeutralConfig,
    em: &mut Em<'_>,
    skip_model_vlan_snoop: bool,
    nxos_vrf_context: bool,
) -> Result<(), RenderError> {
    for (vrf_name, vrf) in &mcast.vrfs {
        let vt = vrf_tok(vrf_name);
        em.r_if(vrf.enabled, &format!("ip multicast-routing{vt}"))?;
        em.r_if(vrf.ipv6_enabled, &format!("ipv6 multicast-routing{vt}"))?;
        if vrf.rpf_lookup_mode != RpfLookupMode::LongestPrefixAcrossAll {
            em.r(&format!(
                "ip multicast{vt} rpf select {}",
                rpf_mode_str(vrf.rpf_lookup_mode)
            ))?;
        }
        if vrf.multipath_mode != MulticastEcmpMode::Disabled {
            let suffix = match vrf.multipath_mode {
                MulticastEcmpMode::SourceGroupHash => " s-g-hash",
                MulticastEcmpMode::SourceHash | MulticastEcmpMode::Disabled => "",
            };
            em.r(&format!("ip multicast{vt} multipath{suffix}"))?;
        }
        emit_cisco_vrf_pim_and_msdp(vrf_name, vrf, em, nxos_vrf_context)?;
        emit_cisco_vrf_mdt_if_named(vrf_name, vrf, em)?;
    }
    emit_cisco_interfaces_multicast(&mcast.interfaces, em)?;
    emit_cisco_igmp_snooping(&mcast.igmp_snooping_vlans, model, em, skip_model_vlan_snoop)?;
    emit_cisco_tail_blocks(mcast, model, em)
}

pub(super) fn emit_cisco_vrf_mdt_if_named(
    vrf_name: &str,
    vrf: &VrfMulticastConfig,
    em: &mut Em<'_>,
) -> Result<(), RenderError> {
    if let Some(mvpn) = &vrf.mvpn {
        if vrf_name != DEFAULT_VRF {
            let vrf_node = em.r(&format!("vrf definition {vrf_name}"))?;
            emit_cisco_vrf_mdt(vrf_node, mvpn, em)?;
        }
    }
    Ok(())
}

pub(super) fn emit_cisco_tail_blocks(
    mcast: &MulticastConfig,
    model: &NeutralConfig,
    em: &mut Em<'_>,
) -> Result<(), RenderError> {
    if let Some(mpls) = &mcast.mpls {
        emit_cisco_mpls_multicast(mpls, em)?;
    }
    if let Some(evpn) = &mcast.evpn {
        emit_evpn_multicast_block(evpn, em)?;
    }
    emit_cisco_bgp_multicast(mcast, model, em)
}

pub(super) fn emit_cisco_interfaces_multicast(
    interfaces: &BTreeMap<String, InterfaceMulticastConfig>,
    em: &mut Em<'_>,
) -> Result<(), RenderError> {
    for (iface_name, icfg) in interfaces {
        let n = em.r(&format!("interface {iface_name}"))?;
        if !(em.0.driver.platform == Platform::ArubaAoscx && icfg.pim_mode == Some(PimMode::Sparse))
        {
            em.c_opt(n, "ip pim ", icfg.pim_mode.map(cisco_pim_mode_str))?;
        }
        em.c_opt(n, "ipv6 pim ", icfg.pim_v6_mode.map(cisco_pim_mode_str))?;
        if icfg.dr_priority != DEFAULT_PIM_DR_PRIORITY {
            em.c(n, &format!("ip pim dr-priority {}", icfg.dr_priority))?;
        }
        if icfg.hello_interval_secs != DEFAULT_PIM_HELLO_INTERVAL_SECS {
            em.c(
                n,
                &format!("ip pim query-interval {}", icfg.hello_interval_secs),
            )?;
        }
        em.c_if(n, icfg.bfd_enabled, "ip pim bfd")?;
        em.c_opt(
            n,
            "ip pim authentication-key ",
            icfg.pim_auth_key.as_ref().map(SecretValue::reveal),
        )?;
        em.c_opt(n, "ip multicast boundary ", icfg.boundary_acl.as_deref())?;
        if icfg.ttl_threshold != DEFAULT_MULTICAST_TTL_THRESHOLD {
            em.c(
                n,
                &format!("ip multicast ttl-threshold {}", icfg.ttl_threshold),
            )?;
        }
        em.c_opt(n, "ip igmp version ", icfg.igmp_version)?;
        em.c_opt(n, "ipv6 mld version ", icfg.mld_version)?;
        for (joins, v4_cmd, v6_cmd) in [
            (
                &icfg.static_joins,
                "ip igmp static-group",
                "ipv6 mld static-group",
            ),
            (
                &icfg.igmp_join_groups,
                "ip igmp join-group",
                "ipv6 mld join-group",
            ),
        ] {
            for join in joins {
                let cmd = if join.group.is_ipv6() { v6_cmd } else { v4_cmd };
                em.c(n, &format_join_line(cmd, join))?;
            }
        }
        for ssm_map in &icfg.ssm_maps {
            em.c(
                n,
                &format!(
                    "ip igmp ssm-map static {} {}",
                    ssm_map.group_acl, ssm_map.source_ip
                ),
            )?;
        }
    }
    Ok(())
}

pub(super) fn emit_cisco_igmp_snooping(
    vlans: &BTreeMap<u16, IgmpSnoopingVlanConfig>,
    model: &NeutralConfig,
    em: &mut Em<'_>,
    skip_model_vlan_snoop: bool,
) -> Result<(), RenderError> {
    for (vlan_id, snoop) in vlans {
        let mut emitted_any = false;
        let pfx = format!("ip igmp snooping vlan {vlan_id}");
        if !snoop.enabled {
            em.r(&format!("no {pfx}"))?;
            emitted_any = true;
        }
        if snoop.querier_enabled {
            let mut line = format!("{pfx} querier");
            push_opt(&mut line, "address ", snoop.querier_ip);
            em.r(&line)?;
            emitted_any = true;
        }
        if snoop.immediate_leave {
            em.r(&format!("{pfx} immediate-leave"))?;
            emitted_any = true;
        }
        if !snoop.flood_unknown_multicast {
            em.r(&format!("no {pfx} flood-unknown"))?;
            emitted_any = true;
        }
        for mrouter in &snoop.static_mrouter_ifaces {
            em.r(&format!("{pfx} mrouter interface {mrouter}"))?;
            emitted_any = true;
        }
        for (grp, ports) in &snoop.static_member_ports {
            for port in ports {
                em.r(&format!("{pfx} static {grp} interface {port}"))?;
                emitted_any = true;
            }
        }
        let already_in_vlan_stanza =
            skip_model_vlan_snoop && model.vlans().is_some_and(|m| m.contains_key(vlan_id));
        em.r_if(
            !emitted_any && snoop.enabled && !already_in_vlan_stanza,
            &pfx,
        )?;
    }
    Ok(())
}

pub(super) fn emit_cisco_mpls_multicast(
    mpls: &MplsMulticastConfig,
    em: &mut Em<'_>,
) -> Result<(), RenderError> {
    em.r_if(mpls.mldp_enabled, "mpls mldp")?;
    em.r_if(mpls.mldp_in_band, "mpls mldp in-band")?;
    em.r_if(mpls.mldp_recursive_fec, "mpls mldp recursive-fec")?;
    em.r_if(mpls.mldp_mofrr, "mpls mldp mofrr")?;
    for tun in &mpls.rsvp_p2mp_tunnels {
        let mut line = format!(
            "mpls traffic-eng p2mp-tunnel {} id {} metric {}",
            tun.name,
            tun.tunnel_id,
            te_metric_type_str(tun.metric_type)
        );
        push_opt(&mut line, "source ", tun.source);
        if !tun.leaves.is_empty() {
            let csv: Vec<String> = tun.leaves.iter().map(ToString::to_string).collect();
            let _ = write!(line, " leaves {}", csv.join(","));
        }
        push_opt(
            &mut line,
            "affinity-include ",
            (tun.affinity_include != 0).then_some(tun.affinity_include),
        );
        push_opt(
            &mut line,
            "affinity-exclude ",
            (tun.affinity_exclude != 0).then_some(tun.affinity_exclude),
        );
        push_opt(&mut line, "bandwidth ", tun.bandwidth_kbps);
        push_flag(&mut line, tun.fast_reroute_link_node, " fast-reroute");
        em.r(&line)?;
    }
    for pol in &mpls.sr_p2mp_policies {
        let mut hdr = format!(
            "segment-routing traffic-eng p2mp-policy {} root {}",
            pol.tree_id, pol.root
        );
        if !pol.leaves.is_empty() {
            let csv: Vec<String> = pol.leaves.iter().map(ToString::to_string).collect();
            let _ = write!(hdr, " leaves {}", csv.join(","));
        }
        let pol_node = em.r(&hdr)?;
        for (node_name, seg) in &pol.replication_segments {
            let mut nline = format!("node {node_name}");
            push_opt(&mut nline, "in-label ", seg.incoming_label);
            push_opt(&mut nline, "in-sid ", seg.incoming_srv6_sid);
            push_flag(&mut nline, seg.is_leaf, " leaf");
            let seg_node = em.c(pol_node, &nline)?;
            for br in &seg.downstream_branches {
                let mut bline = format!("branch {}", br.next_hop);
                push_opt(&mut bline, "iface ", br.out_iface.as_deref());
                push_opt(&mut bline, "out-label ", br.out_label);
                push_opt(&mut bline, "out-sid ", br.out_srv6_sid);
                em.c(seg_node, &bline)?;
            }
        }
    }
    if !mpls.bier_domains.is_empty() {
        emit_bier_block(&mpls.bier_domains, em)?;
    }
    Ok(())
}

pub(super) fn emit_bier_block(
    domains: &BTreeMap<u8, BierSubDomainConfig>,
    em: &mut Em<'_>,
) -> Result<(), RenderError> {
    let bier_node = em.r("bier")?;
    for (sd_id, sd) in domains {
        let sd_node = em.c(bier_node, &format!("sub-domain {sd_id}"))?;
        em.c(sd_node, &format!("bfr-id {}", sd.bfr_id))?;
        em.c(sd_node, &format!("bfr-prefix {}", sd.bfr_prefix))?;
        em.c(sd_node, &format!("bit-string-length {}", sd.bsl.bits()))?;
        match sd.encap {
            BierEncap::Mpls { label_block } => {
                em.c(
                    sd_node,
                    &format!(
                        "encapsulation mpls {} {}",
                        label_block.start, label_block.end
                    ),
                )?;
            }
            BierEncap::Ipv6 => {
                em.c(sd_node, "encapsulation ipv6")?;
            }
        }
        if sd.underlay_igp != BierUnderlay::Isis {
            em.c(
                sd_node,
                &format!("underlay {}", bier_underlay_str(sd.underlay_igp)),
            )?;
        }
    }
    Ok(())
}

pub(super) fn emit_evpn_multicast_block(
    evpn: &EvpnMulticastConfig,
    em: &mut Em<'_>,
) -> Result<(), RenderError> {
    if evpn.is_empty() {
        return Ok(());
    }
    let n = em.r("evpn")?;
    if evpn.igmp_snooping_proxy && evpn.smet_enabled {
        em.c(n, "igmp-snooping proxy smet")?;
    } else {
        em.c_if(n, evpn.igmp_snooping_proxy, "igmp-snooping proxy")?;
        em.c_if(n, evpn.smet_enabled, "smet")?;
    }
    em.c_if(n, evpn.mld_snooping_proxy, "mld-snooping proxy")?;
    if evpn.oism_enabled {
        let mut line = "oism".to_string();
        push_opt(&mut line, "sbd-vni ", evpn.sbd_vni);
        em.c(n, &line)?;
    }
    if let Some(ut) = &evpn.underlay_tunnel {
        em.c(
            n,
            &format!("underlay-tunnel {}", format_pmsi_spec_tokens(ut, false)),
        )?;
    }
    Ok(())
}

pub(super) fn emit_cisco_vrf_pim_and_msdp(
    vrf_name: &str,
    vrf: &VrfMulticastConfig,
    em: &mut Em<'_>,
    nxos_vrf_context: bool,
) -> Result<(), RenderError> {
    let vt = vrf_tok(vrf_name);
    if vrf.ssm_enabled {
        let (parent, ssm_vt, pfx_kw) = if nxos_vrf_context && vrf_name != DEFAULT_VRF {
            (em.r(&format!("vrf context {vrf_name}"))?, "", "range")
        } else {
            (em.0.root, vt.as_str(), "range-prefix")
        };
        if let Some(acl) = &vrf.ssm_policy_acl {
            em.c(parent, &format!("ip pim{ssm_vt} ssm range {acl}"))?;
        } else if vrf.ssm_ranges_v4.is_empty() && vrf.ssm_ranges_v6.is_empty() {
            em.c(parent, &format!("ip pim{ssm_vt} ssm default"))?;
        }
        for p4 in &vrf.ssm_ranges_v4 {
            em.c(parent, &format!("ip pim{ssm_vt} ssm {pfx_kw} {p4}"))?;
        }
        for p6 in &vrf.ssm_ranges_v6 {
            em.c(parent, &format!("ipv6 pim{ssm_vt} ssm {pfx_kw} {p6}"))?;
        }
    }
    match &vrf.spt_switchover {
        SptThreshold::Immediate => {}
        SptThreshold::Infinity => {
            em.r(&format!("ip pim{vt} spt-threshold infinity"))?;
        }
        SptThreshold::InfinityAcl(acl) => {
            em.r(&format!(
                "ip pim{vt} spt-threshold infinity group-list {acl}"
            ))?;
        }
        SptThreshold::RateKbps(kbps) => {
            em.r(&format!("ip pim{vt} spt-threshold {kbps}"))?;
        }
    }
    for rp in &vrf.rp_config.static_rps {
        let proto = if rp.rp_addr.is_ipv6() { "ipv6" } else { "ip" };
        let line = format_static_rp_line(
            &format!("{proto} pim{vt} rp-address "),
            rp,
            "",
            "group-prefix ",
            " bidir",
            " override",
        );
        em.r(&line)?;
    }
    if let Some(bsr) = &vrf.rp_config.bsr_candidate {
        let mut line = format!(
            "ip pim{vt} bsr-candidate {} {} {}",
            bsr.source_iface, bsr.hash_mask_len, bsr.priority
        );
        push_opt(&mut line, "scope-prefix ", bsr.scope_prefix);
        em.r(&line)?;
    }
    for cand in &vrf.rp_config.rp_candidates {
        emit_cisco_rp_candidate(em, &vt, "rp-candidate", cand)?;
    }
    for cand in &vrf.rp_config.auto_rp_candidates {
        emit_cisco_rp_candidate(em, &vt, "send-rp-announce", cand)?;
    }
    em.r_opt(
        &format!("ip pim{vt} send-rp-discovery "),
        vrf.rp_config.auto_rp_mapping_agent.as_deref(),
    )?;
    em.r_if(
        vrf.rp_config.auto_rp_listener,
        &format!("ip pim{vt} autorp listener"),
    )?;
    em.r_if(
        vrf.rp_config.embedded_rp_v6,
        &format!("ipv6 pim{vt} embedded-rp"),
    )?;
    for (rp_ip, peers) in &vrf.rp_config.anycast_rp_peers {
        for peer_ip in peers {
            em.r(&format!("ip pim{vt} anycast-rp {rp_ip} {peer_ip}"))?;
        }
    }
    for mr in &vrf.static_mroutes {
        let proto = match mr.source_prefix {
            IpPrefix::V4(_) => "ip",
            IpPrefix::V6(_) => "ipv6",
        };
        let mut line = format!("{proto} mroute{vt} {}", mr.source_prefix);
        push_opt(&mut line, "", mr.rpf_neighbor);
        push_opt(&mut line, "", mr.rpf_iface.as_deref());
        push_opt(
            &mut line,
            "",
            (mr.admin_distance > 0).then_some(mr.admin_distance),
        );
        em.r(&line)?;
    }
    if let Some(msdp) = &vrf.msdp {
        em.r_opt(
            &format!("ip msdp{vt} originator-id "),
            msdp.originator_id.as_deref(),
        )?;
        for peer in &msdp.peers {
            let mut line = format!("ip msdp{vt} peer {}", peer.peer_ip);
            push_opt(&mut line, "connect-source ", peer.connect_source.as_deref());
            em.r(&line)?;
            if let Some(mg) = &peer.mesh_group {
                em.r(&format!("ip msdp{vt} mesh-group {mg} {}", peer.peer_ip))?;
            }
            if let Some(acl) = &peer.sa_filter_in {
                em.r(&format!(
                    "ip msdp{vt} sa-filter in {} list {acl}",
                    peer.peer_ip
                ))?;
            }
            if let Some(acl) = &peer.sa_filter_out {
                em.r(&format!(
                    "ip msdp{vt} sa-filter out {} list {acl}",
                    peer.peer_ip
                ))?;
            }
            em.r_if(
                peer.default_peer,
                &format!("ip msdp{vt} default-peer {}", peer.peer_ip),
            )?;
            if let Some(pwd) = &peer.password {
                em.r(&format!(
                    "ip msdp{vt} password peer {} {}",
                    peer.peer_ip,
                    pwd.reveal()
                ))?;
            }
        }
    }
    Ok(())
}

pub(super) fn emit_cisco_vrf_mdt(
    vrf_node: NodeId,
    mvpn: &MvpnVrfConfig,
    em: &mut Em<'_>,
) -> Result<(), RenderError> {
    if let Some(tunnel) = &mvpn.default_mdt_or_ipmsi {
        em.c(
            vrf_node,
            &format!("mdt default {}", format_pmsi_spec_tokens(tunnel, false)),
        )?;
    }
    match mvpn.mode {
        MvpnSignalingMode::BgpNgMvpnRfc6514 => {
            em.c(vrf_node, "mdt overlay use-bgp")?;
        }
        MvpnSignalingMode::BgpNgMvpnSptOnly => {
            em.c(vrf_node, "mdt overlay use-bgp spt-only")?;
        }
        MvpnSignalingMode::DraftRosenGre => {}
    }
    if mvpn.umh_selection != UmhSelection::HighestPeIp {
        em.c(
            vrf_node,
            &format!("mdt umh-selection {}", umh_mode_str(mvpn.umh_selection)),
        )?;
    }
    em.c_if(
        vrf_node,
        mvpn.auto_discovery_only,
        "mdt auto-discovery-only",
    )?;
    em.c_opt(
        vrf_node,
        "mdt vrf-route-import ",
        mvpn.vrf_import_rt_override.as_deref(),
    )?;
    for spmsi in &mvpn.data_mdt_or_spmsi {
        let mut line = format!("mdt data {}", format_pmsi_spec_tokens(&spmsi.tunnel, true));
        push_opt(&mut line, "source-prefix ", spmsi.c_source_prefix);
        push_opt(&mut line, "group-prefix ", spmsi.c_group_prefix);
        push_opt(&mut line, "threshold ", spmsi.threshold_kbps);
        push_opt(&mut line, "list ", spmsi.acl_match.as_deref());
        push_opt(&mut line, "max-tunnels ", spmsi.max_tunnels);
        let default_name = spmsi.acl_match.as_deref().unwrap_or("data-mdt");
        if spmsi.name != default_name {
            let _ = write!(line, " name {}", spmsi.name);
        }
        em.c(vrf_node, &line)?;
    }
    Ok(())
}

pub(super) fn emit_cisco_bgp_multicast(
    mcast: &MulticastConfig,
    model: &NeutralConfig,
    em: &mut Em<'_>,
) -> Result<(), RenderError> {
    let has_mbgp = mcast.mbgp.as_ref().is_some_and(|m| !m.is_empty());
    let has_mvpn = mcast.mvpn_bgp.as_ref().is_some_and(|m| !m.is_empty());
    if !has_mbgp && !has_mvpn {
        return Ok(());
    }
    let asn = model
        .routing
        .bgp_processes
        .first()
        .map_or(65000, |b| b.local_as);
    let bgp_node = em.r(&format!("router bgp {asn}"))?;
    if let Some(mbgp) = &mcast.mbgp {
        for (is_v6, af_hdr) in [
            (false, "address-family ipv4 multicast"),
            (true, "address-family ipv6 multicast"),
        ] {
            let has_nets = if is_v6 {
                !mbgp.networks_v6.is_empty()
            } else {
                !mbgp.networks_v4.is_empty()
            };
            let has_nbrs = mbgp
                .neighbors
                .iter()
                .any(|n| if is_v6 { n.activate_v6 } else { n.activate_v4 });
            if !has_nets && !has_nbrs {
                continue;
            }
            let af = em.c(bgp_node, af_hdr)?;
            if is_v6 {
                for net in &mbgp.networks_v6 {
                    em.c(af, &format!("network {net}"))?;
                }
            } else {
                for net in &mbgp.networks_v4 {
                    em.c(af, &format!("network {net}"))?;
                }
            }
            for nbr in mbgp
                .neighbors
                .iter()
                .filter(|n| if is_v6 { n.activate_v6 } else { n.activate_v4 })
            {
                let ip = nbr.peer_ip;
                em.c_opt(af, &format!("neighbor {ip} remote-as "), nbr.remote_as)?;
                em.c_opt(
                    af,
                    &format!("neighbor {ip} password "),
                    nbr.password.as_ref().map(SecretValue::reveal),
                )?;
                em.c(af, &format!("neighbor {ip} activate"))?;
                if let Some(pol) = &nbr.import_policy {
                    em.c(af, &format!("neighbor {ip} route-map {pol} in"))?;
                }
                if let Some(pol) = &nbr.export_policy {
                    em.c(af, &format!("neighbor {ip} route-map {pol} out"))?;
                }
            }
        }
    }
    if let Some(mvpn) = &mcast.mvpn_bgp {
        for (is_v6, af_hdr) in [
            (false, "address-family ipv4 mvpn"),
            (true, "address-family ipv6 mvpn"),
        ] {
            let emit_retain = !is_v6 && mvpn.retain_route_target_all;
            let has_nbrs = mvpn
                .neighbors
                .iter()
                .any(|n| if is_v6 { n.activate_v6 } else { n.activate_v4 });
            if !emit_retain && !has_nbrs {
                continue;
            }
            let af = em.c(bgp_node, af_hdr)?;
            em.c_if(af, emit_retain, "retain route-target all")?;
            for nbr in mvpn
                .neighbors
                .iter()
                .filter(|n| if is_v6 { n.activate_v6 } else { n.activate_v4 })
            {
                let ip = nbr.peer_ip;
                em.c(af, &format!("neighbor {ip} activate"))?;
                em.c_if(
                    af,
                    nbr.route_reflector_client,
                    &format!("neighbor {ip} route-reflector-client"),
                )?;
                if let Some(pol) = &nbr.import_policy {
                    em.c(af, &format!("neighbor {ip} route-map {pol} in"))?;
                }
                if let Some(pol) = &nbr.export_policy {
                    em.c(af, &format!("neighbor {ip} route-map {pol} out"))?;
                }
            }
        }
    }
    Ok(())
}
