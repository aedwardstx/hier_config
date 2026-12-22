use super::overlay::{
    CachedEpochOverlay, EpochStateDigest, build_epoch_cycle_report,
    build_epoch_snapshot_and_topology, collect_managed_tunnel_interfaces, make_obstruction,
    mark_igp_blocked, verify_control_plane_packet, verify_stage1_link_protocols,
};
use super::tunnels::{
    find_local_bgp_source_ip, resolve_bgp_peer_device_and_nbr, verify_stage2_tunnels_and_mpls,
};
use super::{
    AdjacencyObstructionReport, AdjacencyProtocol, Arc, BTreeMap, BTreeSet, BgpNeighbor,
    BgpProcess, BgpSessionCheckItem, BgpSessionVerificationResult, BgpVerificationIndex,
    ControlPlaneFilters, ControlPlaneOutput, DEFAULT_VRF, Dataplane, EpochConvergenceWorkspace,
    FhrpProtocol, FinalConvergedTuple, Flow, FxHashMap, IpAddr, Ipv4Addr, MAX_CONVERGENCE_EPOCHS,
    MplsDataplane, NetworkSnapshot, NodeInterface, ObstructionBlame, ObstructionCause, OnceLock,
    PacketProbeOutcome, ResidualLineIndex, RouteArena, SYNTHETIC_L3VPN_VNI_BASE, SdWanOverlayEdge,
    SharedPackedRibMap, StrictConvergenceBundle, SynthesizedTopology, TcpFlags, TrackEvaluator,
    TunnelEdge, VrfFib, VxlanDstReachCache, bgp_neighbor_bfd_enabled, bgp_neighbor_ttl_security,
    build_probe_dataplane, collect_effective_neighbors_with_dynamic,
    compute_mpls_dataplane_with_filters, converge_control_plane_with_workspace,
    dev_has_direct_link_non_acl_hazards, eval_direct_link_ingress_acl, fib_any_path_reaches_memo,
    is_bgp_neighbor_passive, snapshot_has_strict_convergence_hazards, synthesize_tunnel_edges,
    verify_control_plane_packet_fib_only,
};

pub(super) fn verify_bgp_session_internal_with_index(
    base_snapshot: &NetworkSnapshot,
    probe_dp: &Dataplane,
    local_node: &str,
    vrf: &str,
    peer_ip: IpAddr,
    hypothetical_remote: Option<(&str, u32)>,
    down_tunnel_causes: &BTreeMap<(String, String), String>,
    index: Option<&BgpVerificationIndex<'_>>,
    resolved_peer_out: Option<&mut Option<(String, String, IpAddr)>>,
) -> BgpSessionVerificationResult {
    let mut checks = Vec::new();
    let Some(local_dev) = base_snapshot.device(local_node) else {
        return BgpSessionVerificationResult {
            established: false,
            checks: vec![BgpSessionCheckItem {
                name: "local_device_exists".to_string(),
                passed: false,
                detail: format!("unknown device '{local_node}'"),
            }],
            forward_traces: Vec::new(),
            return_traces: Vec::new(),
            obstruction: None,
        };
    };

    let bgp_opt = local_dev
        .neutral
        .routing
        .bgp_processes
        .iter()
        .find(|p| p.vrf == vrf);

    let (local_as, eff_nbr) = if let Some(bgp) = bgp_opt {
        let found = if let Some(idx) = index {
            idx.effective_nbrs
                .get(&(local_node, bgp.vrf.as_str()))
                .and_then(|v| v.iter().find(|n| n.peer_ip == peer_ip).cloned())
        } else {
            collect_effective_neighbors_with_dynamic(
                local_node,
                &local_dev.neutral,
                bgp,
                base_snapshot,
            )
            .into_iter()
            .find(|n| n.peer_ip == peer_ip)
        };
        let found = found.or_else(|| {
            // Check IPv6 unicast activated_neighbors if configured only there
            if let IpAddr::V6(v6) = peer_ip
                && let Some(v6_cfg) = &bgp.ipv6_unicast
                && v6_cfg.neighbor(v6).is_some()
            {
                let mut n = BgpNeighbor::new(peer_ip);
                n.remote_as = hypothetical_remote
                    .map(|(_, ras)| ras)
                    .or(Some(bgp.local_as));
                Some(n)
            } else if let Some((_, ras)) = hypothetical_remote {
                let mut n = BgpNeighbor::new(peer_ip);
                n.remote_as = Some(ras);
                Some(n)
            } else {
                None
            }
        });
        let Some(nbr) = found else {
            return BgpSessionVerificationResult {
                established: false,
                checks: vec![BgpSessionCheckItem {
                    name: "neighbor_configured".to_string(),
                    passed: false,
                    detail: format!("neighbor {peer_ip} not configured on {local_node} VRF {vrf}"),
                }],
                forward_traces: Vec::new(),
                return_traces: Vec::new(),
                obstruction: None,
            };
        };
        (bgp.local_as, nbr)
    } else if let Some((_, ras)) = hypothetical_remote {
        let mut n = BgpNeighbor::new(peer_ip);
        n.remote_as = Some(ras);
        (65000, n)
    } else {
        return BgpSessionVerificationResult {
            established: false,
            checks: vec![BgpSessionCheckItem {
                name: "bgp_process_exists".to_string(),
                passed: false,
                detail: format!("no BGP process in VRF '{vrf}' on {local_node}"),
            }],
            forward_traces: Vec::new(),
            return_traces: Vec::new(),
            obstruction: None,
        };
    };

    if !eff_nbr.is_enabled() {
        return BgpSessionVerificationResult {
            established: false,
            checks: vec![BgpSessionCheckItem {
                name: "neighbor_enabled".to_string(),
                passed: false,
                detail: format!("neighbor {peer_ip} is administratively shutdown"),
            }],
            forward_traces: Vec::new(),
            return_traces: Vec::new(),
            obstruction: None,
        };
    }

    // External BGP announcements peer outside the modeled snapshot (`ExternalBgpAnnouncement`) -> skip internal peer check!
    if probe_dp
        .snapshot()
        .external_bgp_announcements()
        .iter()
        .any(|ann| {
            ann.dst_node == local_node
                && ann.dst_vrf == vrf
                && (ann.src_ip == Some(peer_ip) || ann.next_hop_ip == peer_ip)
        })
    {
        return BgpSessionVerificationResult {
            established: true,
            checks: vec![BgpSessionCheckItem {
                name: "external_bgp_announcement_peer".to_string(),
                passed: true,
                detail: "modeled external BGP injector peer".to_string(),
            }],
            forward_traces: Vec::new(),
            return_traces: Vec::new(),
            obstruction: None,
        };
    }

    let local_session_vrf = eff_nbr.session_vrf.as_deref().unwrap_or(vrf);
    let (local_ip_opt, local_src_if) = find_local_bgp_source_ip(
        probe_dp,
        local_node,
        local_dev,
        local_session_vrf,
        &eff_nbr,
        index,
    );

    // 1. Parent Tunnel Down check (`BlockedByParentTunnelDown`)!
    if let Some(ref src_if) = local_src_if
        && let Some(cause_str) = down_tunnel_causes.get(&(local_node.to_string(), src_if.clone()))
    {
        let obs = make_obstruction(
            AdjacencyProtocol::Bgp,
            local_node,
            vrf,
            Some(src_if.clone()),
            local_ip_opt,
            None,
            None,
            Some(peer_ip),
            ObstructionCause::BlockedByParentTunnelDown {
                tunnel_iface: src_if.clone(),
                underlay_cause: cause_str.clone(),
            },
            format!(
                "BGP neighbor {peer_ip} rides parent tunnel {local_node}[{src_if}] which is operationally down: {cause_str}"
            ),
            Some(ObstructionBlame {
                device: local_node.to_string(),
                interface: Some(src_if.clone()),
                vrf: Some(vrf.to_string()),
                rule_name: None,
                matched_line: None,
            }),
            None,
            Vec::new(),
        );
        checks.push(BgpSessionCheckItem {
            name: "parent_interface_up".to_string(),
            passed: false,
            detail: obs.summary.clone(),
        });
        return BgpSessionVerificationResult {
            established: false,
            checks,
            forward_traces: Vec::new(),
            return_traces: Vec::new(),
            obstruction: Some(obs),
        };
    }

    let Some(local_ip) = local_ip_opt else {
        let obs = make_obstruction(
            AdjacencyProtocol::Bgp,
            local_node,
            vrf,
            local_src_if,
            None,
            None,
            None,
            Some(peer_ip),
            ObstructionCause::NoUnderlayRoute,
            format!(
                "unable to resolve local BGP source IP toward {peer_ip} on {local_node} ({vrf})"
            ),
            Some(ObstructionBlame {
                device: local_node.to_string(),
                interface: None,
                vrf: Some(vrf.to_string()),
                rule_name: None,
                matched_line: None,
            }),
            None,
            Vec::new(),
        );
        checks.push(BgpSessionCheckItem {
            name: "local_source_ip".to_string(),
            passed: false,
            detail: obs.summary.clone(),
        });
        return BgpSessionVerificationResult {
            established: false,
            checks,
            forward_traces: Vec::new(),
            return_traces: Vec::new(),
            obstruction: Some(obs),
        };
    };
    checks.push(BgpSessionCheckItem {
        name: "local_source_ip".to_string(),
        passed: true,
        detail: format!("resolved local source IP {local_ip}"),
    });

    // Resolve remote peer device & reciprocal BGP neighbor!
    let dummy_proc = BgpProcess::new(local_as);
    let peer_resolved = resolve_bgp_peer_device_and_nbr(
        base_snapshot,
        probe_dp.topology(),
        local_node,
        vrf,
        bgp_opt.unwrap_or(&dummy_proc),
        &eff_nbr,
        local_ip,
        index,
    );

    let (peer_node, peer_dev, peer_vrf, peer_bgp_vrf, peer_as, peer_nbr, remote_iface) =
        if let Some((pn, pd, pb, pnbr, pif)) = peer_resolved {
            let p_sess_vrf = pnbr.session_vrf.clone().unwrap_or_else(|| pb.vrf.clone());
            (
                pn.to_string(),
                pd,
                p_sess_vrf,
                pb.vrf.clone(),
                pb.local_as,
                pnbr,
                pif,
            )
        } else if let Some((hyp_node, hyp_as)) = hypothetical_remote
            && let Some(pd) = base_snapshot.device(hyp_node)
        {
            let mut hn = BgpNeighbor::new(local_ip);
            hn.remote_as = Some(local_as);
            hn.ebgp_multihop = eff_nbr.ebgp_multihop;
            (
                hyp_node.to_string(),
                pd,
                vrf.to_string(),
                vrf.to_string(),
                hyp_as,
                hn,
                None,
            )
        } else {
            // Check if peer IP belongs to a down tunnel on another device!
            for ((d_node, d_if), cause_str) in down_tunnel_causes {
                if let Some(d_dev) = base_snapshot.device(d_node)
                    && let Some(iface) = d_dev.neutral.interfaces.get(d_if)
                {
                    let owns = match peer_ip {
                        IpAddr::V4(v4) => iface.ipv4_addresses().iter().any(|p| p.addr() == v4),
                        IpAddr::V6(v6) => iface.ipv6_addresses().iter().any(|p| p.addr() == v6),
                    };
                    if owns {
                        let obs = make_obstruction(
                            AdjacencyProtocol::Bgp,
                            local_node,
                            vrf,
                            local_src_if,
                            Some(local_ip),
                            Some(d_node.clone()),
                            Some(d_if.clone()),
                            Some(peer_ip),
                            ObstructionCause::BlockedByParentTunnelDown {
                                tunnel_iface: d_if.clone(),
                                underlay_cause: cause_str.clone(),
                            },
                            format!(
                                "remote BGP peer {peer_ip} is on down tunnel {d_node}[{d_if}]: {cause_str}"
                            ),
                            None,
                            None,
                            Vec::new(),
                        );
                        return BgpSessionVerificationResult {
                            established: false,
                            checks,
                            forward_traces: Vec::new(),
                            return_traces: Vec::new(),
                            obstruction: Some(obs),
                        };
                    }
                }
            }
            let obs = make_obstruction(
                AdjacencyProtocol::Bgp,
                local_node,
                vrf,
                local_src_if,
                Some(local_ip),
                None,
                None,
                Some(peer_ip),
                ObstructionCause::ConfigIncompatible {
                    detail: format!("no reciprocal BGP neighbor for {local_ip} at {peer_ip}"),
                },
                format!("no reciprocal BGP neighbor found for {local_ip} <-> {peer_ip}"),
                None,
                None,
                Vec::new(),
            );
            checks.push(BgpSessionCheckItem {
                name: "reciprocal_peer".to_string(),
                passed: false,
                detail: obs.summary.clone(),
            });
            return BgpSessionVerificationResult {
                established: false,
                checks,
                forward_traces: Vec::new(),
                return_traces: Vec::new(),
                obstruction: Some(obs),
            };
        };

    if let Some(slot) = resolved_peer_out {
        *slot = Some((peer_node.clone(), peer_bgp_vrf, local_ip));
    }

    // Check remote tunnel interface operational status too!
    if let Some(ref pif) = remote_iface
        && let Some(cause_str) = down_tunnel_causes.get(&(peer_node.clone(), pif.clone()))
    {
        let obs = make_obstruction(
            AdjacencyProtocol::Bgp,
            local_node,
            vrf,
            local_src_if,
            Some(local_ip),
            Some(peer_node.clone()),
            Some(pif.clone()),
            Some(peer_ip),
            ObstructionCause::BlockedByParentTunnelDown {
                tunnel_iface: pif.clone(),
                underlay_cause: cause_str.clone(),
            },
            format!("remote BGP interface {peer_node}[{pif}] is operationally down: {cause_str}"),
            None,
            None,
            Vec::new(),
        );
        return BgpSessionVerificationResult {
            established: false,
            checks,
            forward_traces: Vec::new(),
            return_traces: Vec::new(),
            obstruction: Some(obs),
        };
    }

    // 2. TCP MD5 authentication match (`password`)
    let pw1 = eff_nbr
        .password
        .as_ref()
        .map(hier_config_ir::SecretValue::reveal);
    let pw2 = peer_nbr
        .password
        .as_ref()
        .map(hier_config_ir::SecretValue::reveal);
    if pw1 != pw2 {
        let obs = make_obstruction(
            AdjacencyProtocol::Bgp,
            local_node,
            vrf,
            local_src_if,
            Some(local_ip),
            Some(peer_node),
            remote_iface,
            Some(peer_ip),
            ObstructionCause::AuthMismatch,
            "BGP TCP-AO / MD5 password mismatch".to_string(),
            Some(ObstructionBlame {
                device: local_node.to_string(),
                interface: None,
                vrf: Some(vrf.to_string()),
                rule_name: None,
                matched_line: None,
            }),
            None,
            Vec::new(),
        );
        checks.push(BgpSessionCheckItem {
            name: "tcp_md5_auth".to_string(),
            passed: false,
            detail: obs.summary.clone(),
        });
        return BgpSessionVerificationResult {
            established: false,
            checks,
            forward_traces: Vec::new(),
            return_traces: Vec::new(),
            obstruction: Some(obs),
        };
    }
    checks.push(BgpSessionCheckItem {
        name: "tcp_md5_auth".to_string(),
        passed: true,
        detail: "authentication compatible".to_string(),
    });

    // 3. Active vs Passive TCP initiator check (`BothPeersPassive`)!
    let local_res_lines = index.map(|idx| idx.residual_lines.lines_for(local_node));
    let peer_res_lines = index.map(|idx| idx.residual_lines.lines_for(&peer_node));
    let local_passive = is_bgp_neighbor_passive(local_dev, peer_ip, local_res_lines);
    let peer_passive = is_bgp_neighbor_passive(peer_dev, local_ip, peer_res_lines);
    if local_passive && peer_passive {
        let obs = make_obstruction(
            AdjacencyProtocol::Bgp,
            local_node,
            vrf,
            local_src_if,
            Some(local_ip),
            Some(peer_node.clone()),
            remote_iface,
            Some(peer_ip),
            ObstructionCause::BothPeersPassive,
            format!(
                "both {local_node} and {peer_node} configure BGP transport passive; neither initiates TCP/179 SYN"
            ),
            Some(ObstructionBlame {
                device: local_node.to_string(),
                interface: None,
                vrf: Some(vrf.to_string()),
                rule_name: None,
                matched_line: None,
            }),
            None,
            Vec::new(),
        );
        checks.push(BgpSessionCheckItem {
            name: "tcp_initiator".to_string(),
            passed: false,
            detail: obs.summary.clone(),
        });
        return BgpSessionVerificationResult {
            established: false,
            checks,
            forward_traces: Vec::new(),
            return_traces: Vec::new(),
            obstruction: Some(obs),
        };
    }
    checks.push(BgpSessionCheckItem {
        name: "tcp_initiator".to_string(),
        passed: true,
        detail: format!("local_passive={local_passive}, peer_passive={peer_passive}"),
    });

    // 4. TTL & GTSM (`ttl-security hops M` / `ebgp-multihop N`) computation!
    let effective_local_as = eff_nbr.local_as.unwrap_or(local_as);
    let effective_peer_as = peer_nbr.local_as.unwrap_or(peer_as);
    let is_ebgp = effective_local_as != effective_peer_as;
    let gtsm_local = bgp_neighbor_ttl_security(local_dev, peer_ip, local_res_lines);
    let gtsm_peer = bgp_neighbor_ttl_security(peer_dev, local_ip, peer_res_lines);

    let ttl_from_local = if gtsm_local.is_some() {
        255u8
    } else if is_ebgp {
        eff_nbr.ebgp_multihop.unwrap_or(1).max(1)
    } else {
        64u8
    };
    let ttl_from_peer = if gtsm_peer.is_some() {
        255u8
    } else if is_ebgp {
        peer_nbr.ebgp_multihop.unwrap_or(1).max(1)
    } else {
        64u8
    };

    // Determine protocol tag (`Evpn` / `MpBgp` / `Bgp`).
    let proto_tag = if local_dev
        .neutral
        .vxlan_vnis()
        .is_some_and(|m| !m.is_empty())
        && vrf == DEFAULT_VRF
    {
        AdjacencyProtocol::Evpn
    } else if vrf != DEFAULT_VRF || peer_ip.is_ipv6() {
        AdjacencyProtocol::MpBgp
    } else {
        AdjacencyProtocol::Bgp
    };

    // 5. Evaluate active TCP/179 initiator directions (`local -> peer` if `!local_passive`, `peer -> local` if `!peer_passive`)!
    let mut dirs_to_try: Vec<bool> = Vec::new();
    if !local_passive {
        dirs_to_try.push(true);
    }
    if !peer_passive {
        dirs_to_try.push(false);
    }

    let mut chosen_fwd_traces = Vec::new();
    let mut chosen_ret_traces = Vec::new();
    let mut verified_max_hops: u8 = 0;
    let mut first_dir_fail: Option<AdjacencyObstructionReport> = None;
    let mut half_ecmp_warning: Option<AdjacencyObstructionReport> = None;
    let mut session_up = false;

    for local_initiates in dirs_to_try {
        let (
            init_node,
            init_vrf,
            init_ip,
            init_ttl,
            list_node,
            list_vrf,
            list_ip,
            list_ttl,
            list_gtsm,
            init_gtsm,
        ) = if local_initiates {
            (
                local_node,
                local_session_vrf,
                local_ip,
                ttl_from_local,
                peer_node.as_str(),
                peer_vrf.as_str(),
                peer_ip,
                ttl_from_peer,
                gtsm_peer,
                gtsm_local,
            )
        } else {
            (
                peer_node.as_str(),
                peer_vrf.as_str(),
                peer_ip,
                ttl_from_peer,
                local_node,
                local_session_vrf,
                local_ip,
                ttl_from_local,
                gtsm_local,
                gtsm_peer,
            )
        };

        let syn_flow = Flow {
            src_ip: init_ip,
            dst_ip: list_ip,
            ip_protocol: 6,
            src_port: 49152,
            dst_port: 179,
            icmp_type: 0,
            icmp_code: 0,
            tcp_flags: TcpFlags::from_bits(TcpFlags::SYN),
        };
        let syn_ack_flow = Flow {
            src_ip: list_ip,
            dst_ip: init_ip,
            ip_protocol: 6,
            src_port: 179,
            dst_port: 49152,
            icmp_type: 0,
            icmp_code: 0,
            tcp_flags: TcpFlags::from_bits(TcpFlags::SYN | TcpFlags::ACK),
        };

        // Fast path A: directly-connected 1-hop BGP peer with no non-ACL hazards (O(1), zero FIB/Traceroute)!
        if let Some(idx) = index
            && list_gtsm.is_none()
            && init_gtsm.is_none()
            && let Some(&(_, init_if, edge_dst, list_if)) =
                idx.direct_edge_src.get(&(init_node, init_vrf, list_ip))
            && edge_dst == list_node
            && let (Some(init_dev_ref), Some(list_dev_ref)) = (
                probe_dp.snapshot().device(init_node),
                probe_dp.snapshot().device(list_node),
            )
            && let (Some(i_if), Some(l_if)) = (
                init_dev_ref.neutral.interfaces.get(init_if),
                list_dev_ref.neutral.interfaces.get(list_if),
            )
            && !dev_has_direct_link_non_acl_hazards(init_dev_ref, init_ip, list_ip)
            && !dev_has_direct_link_non_acl_hazards(list_dev_ref, init_ip, list_ip)
        {
            let syn_deny =
                eval_direct_link_ingress_acl(list_node, list_dev_ref, l_if, list_vrf, syn_flow);
            let ack_deny = if syn_deny.is_none() {
                eval_direct_link_ingress_acl(init_node, init_dev_ref, i_if, init_vrf, syn_ack_flow)
            } else {
                None
            };
            if syn_deny.is_none() && ack_deny.is_none() {
                verified_max_hops = 1;
                session_up = true;
                break;
            }
            if let Some((cause, blame, det)) = syn_deny.or(ack_deny) {
                if first_dir_fail.is_none() {
                    first_dir_fail = Some(make_obstruction(
                        proto_tag,
                        local_node,
                        vrf,
                        local_src_if.clone(),
                        Some(local_ip),
                        Some(peer_node.clone()),
                        remote_iface.clone(),
                        Some(peer_ip),
                        cause,
                        format!("BGP TCP/179 ({init_node} -> {list_node}) obstructed: {det}"),
                        blame,
                        Some(syn_flow),
                        Vec::new(),
                    ));
                }
                continue;
            }
        }

        // Fast path B: filter-free snapshot (e.g. SP Backbone IS-IS + iBGP) -> fast FIB-only BFS reachability!
        if let Some(idx) = index
            && idx.snapshot_filter_free
            && let Some(syn_summary) = verify_control_plane_packet_fib_only(
                probe_dp,
                init_node,
                init_vrf,
                list_node,
                list_ip,
                init_ttl,
                &idx.l3_adj,
            )
            && let Some(ack_summary) = verify_control_plane_packet_fib_only(
                probe_dp,
                list_node,
                list_vrf,
                init_node,
                init_ip,
                list_ttl,
                &idx.l3_adj,
            )
        {
            let syn_hops = syn_summary.max_hops;
            let ack_hops = ack_summary.max_hops;
            let gtsm_ok = list_gtsm.is_none_or(|h| {
                let min_exp = 255u8.saturating_sub(h.saturating_sub(1));
                init_ttl.saturating_sub(syn_hops.saturating_sub(1)) >= min_exp
            }) && init_gtsm.is_none_or(|h| {
                let min_exp = 255u8.saturating_sub(h.saturating_sub(1));
                list_ttl.saturating_sub(ack_hops.saturating_sub(1)) >= min_exp
            });
            let multihop_ok = !is_ebgp
                || (syn_hops <= 1 && ack_hops <= 1)
                || (ttl_from_local >= syn_hops.max(ack_hops)
                    && ttl_from_peer >= syn_hops.max(ack_hops));
            if gtsm_ok && multihop_ok {
                verified_max_hops = syn_hops.max(ack_hops);
                session_up = true;
                break;
            }
        }

        let syn_res = verify_control_plane_packet(
            probe_dp,
            init_node,
            init_vrf,
            Some(list_node),
            syn_flow,
            init_ttl,
            0,
            false,
            false,
        );
        let ack_res = verify_control_plane_packet(
            probe_dp,
            list_node,
            list_vrf,
            Some(init_node),
            syn_ack_flow,
            list_ttl,
            0,
            false,
            false,
        );

        // Check GTSM (`ttl-security hops M`) on both SYN arrival at listener & SYN-ACK arrival at initiator!
        let mut gtsm_fail: Option<(ObstructionCause, String, String)> = None;
        if syn_res.any_permitted
            && let Some(hops) = list_gtsm
        {
            let min_expected = 255u8.saturating_sub(hops.saturating_sub(1));
            let transit_decrements = syn_res.max_hops.saturating_sub(1);
            let observed = init_ttl.saturating_sub(transit_decrements);
            if observed < min_expected {
                gtsm_fail = Some((
                    ObstructionCause::GtsmTtlTooLow {
                        min_expected_ttl: min_expected,
                        observed_ttl: observed,
                    },
                    list_node.to_string(),
                    format!(
                        "GTSM ttl-security on {list_node} expects TTL >= {min_expected} (hops={hops}), observed {observed}"
                    ),
                ));
            }
        }
        if gtsm_fail.is_none()
            && ack_res.any_permitted
            && let Some(hops) = init_gtsm
        {
            let min_expected = 255u8.saturating_sub(hops.saturating_sub(1));
            let transit_decrements = ack_res.max_hops.saturating_sub(1);
            let observed = list_ttl.saturating_sub(transit_decrements);
            if observed < min_expected {
                gtsm_fail = Some((
                    ObstructionCause::GtsmTtlTooLow {
                        min_expected_ttl: min_expected,
                        observed_ttl: observed,
                    },
                    init_node.to_string(),
                    format!(
                        "GTSM ttl-security on {init_node} expects TTL >= {min_expected} (hops={hops}), observed {observed}"
                    ),
                ));
            }
        }

        // Also check eBGP multihop missing on listener even when initiator set `ebgp-multihop N`!
        if gtsm_fail.is_none()
            && is_ebgp
            && (syn_res.max_hops > 1 || ack_res.max_hops > 1)
            && (ttl_from_local < syn_res.max_hops.max(ack_res.max_hops)
                || ttl_from_peer < syn_res.max_hops.max(ack_res.max_hops))
        {
            let req = syn_res.max_hops.max(ack_res.max_hops);
            let cfg_ttl = ttl_from_local.min(ttl_from_peer);
            gtsm_fail = Some((
                ObstructionCause::TtlExceededMultihop {
                    configured_ttl: cfg_ttl,
                    required_hops: req,
                },
                if ttl_from_local <= ttl_from_peer {
                    local_node.to_string()
                } else {
                    peer_node.clone()
                },
                format!("multi-hop eBGP requires >= {req} hops, configured TTL={cfg_ttl}"),
            ));
        }

        if let Some((gtsm_cause, blame_node, det)) = gtsm_fail {
            if first_dir_fail.is_none() {
                first_dir_fail = Some(make_obstruction(
                    proto_tag,
                    local_node,
                    vrf,
                    local_src_if.clone(),
                    Some(local_ip),
                    Some(peer_node.clone()),
                    remote_iface.clone(),
                    Some(peer_ip),
                    gtsm_cause,
                    det,
                    Some(ObstructionBlame {
                        device: blame_node,
                        interface: None,
                        vrf: Some(vrf.to_string()),
                        rule_name: None,
                        matched_line: None,
                    }),
                    Some(syn_flow),
                    syn_res.traces,
                ));
            }
            continue;
        }

        if syn_res.any_permitted && ack_res.any_permitted {
            chosen_fwd_traces.clone_from(&syn_res.traces);
            chosen_ret_traces.clone_from(&ack_res.traces);
            verified_max_hops = syn_res.max_hops.max(ack_res.max_hops);
            if !syn_res.all_permitted || !ack_res.all_permitted {
                let (c, b, d, fl, meta, trs) = if syn_res.all_permitted {
                    (
                        ack_res
                            .failure_cause
                            .unwrap_or(ObstructionCause::HalfEcmpBlocked {
                                permitted_branches: ack_res.permitted_branches,
                                total_branches: ack_res.total_branches,
                            }),
                        ack_res.blame,
                        ack_res.detail,
                        syn_ack_flow,
                        ack_res.witness_meta,
                        ack_res.traces,
                    )
                } else {
                    (
                        syn_res
                            .failure_cause
                            .unwrap_or(ObstructionCause::HalfEcmpBlocked {
                                permitted_branches: syn_res.permitted_branches,
                                total_branches: syn_res.total_branches,
                            }),
                        syn_res.blame,
                        syn_res.detail,
                        syn_flow,
                        syn_res.witness_meta,
                        syn_res.traces,
                    )
                };
                half_ecmp_warning = Some(
                    make_obstruction(
                        proto_tag,
                        local_node,
                        vrf,
                        local_src_if.clone(),
                        Some(local_ip),
                        Some(peer_node.clone()),
                        remote_iface.clone(),
                        Some(peer_ip),
                        c,
                        d,
                        b,
                        Some(fl),
                        trs,
                    )
                    .with_witness_meta(meta),
                );
            }
            session_up = true;
            break;
        }

        if first_dir_fail.is_none() {
            let (cause, blame, det, fl, meta, trs) = if syn_res.any_permitted {
                (
                    ack_res
                        .failure_cause
                        .unwrap_or(ObstructionCause::NoUnderlayRoute),
                    ack_res.blame,
                    format!(
                        "TCP/179 SYN-ACK ({list_node} -> {init_node}) failed: {}",
                        ack_res.detail
                    ),
                    syn_ack_flow,
                    ack_res.witness_meta,
                    ack_res.traces.clone(),
                )
            } else {
                (
                    syn_res
                        .failure_cause
                        .unwrap_or(ObstructionCause::NoUnderlayRoute),
                    syn_res.blame,
                    format!(
                        "TCP/179 SYN ({init_node} -> {list_node}) failed: {}",
                        syn_res.detail
                    ),
                    syn_flow,
                    syn_res.witness_meta,
                    syn_res.traces.clone(),
                )
            };
            chosen_fwd_traces = syn_res.traces;
            chosen_ret_traces = ack_res.traces;
            first_dir_fail = Some(
                make_obstruction(
                    proto_tag,
                    local_node,
                    vrf,
                    local_src_if.clone(),
                    Some(local_ip),
                    Some(peer_node.clone()),
                    remote_iface.clone(),
                    Some(peer_ip),
                    cause,
                    det,
                    blame,
                    Some(fl),
                    trs,
                )
                .with_witness_meta(meta),
            );
        }
    }

    if !session_up {
        let obs = first_dir_fail;
        checks.push(BgpSessionCheckItem {
            name: "tcp_179_handshake".to_string(),
            passed: false,
            detail: obs.as_ref().map_or_else(
                || "TCP/179 handshake failed".to_string(),
                |o| o.summary.clone(),
            ),
        });
        return BgpSessionVerificationResult {
            established: false,
            checks,
            forward_traces: chosen_fwd_traces,
            return_traces: chosen_ret_traces,
            obstruction: obs,
        };
    }
    checks.push(BgpSessionCheckItem {
        name: "tcp_179_handshake".to_string(),
        passed: true,
        detail: "bidirectional TCP/179 handshake verified".to_string(),
    });

    // 6. Bound BFD fate-sharing check (`UDP/3784` single-hop `TTL=255`, `UDP/4784` multi-hop `TTL=64`)!
    if bgp_neighbor_bfd_enabled(local_dev, peer_ip, local_res_lines)
        || bgp_neighbor_bfd_enabled(peer_dev, local_ip, peer_res_lines)
    {
        let is_multihop_bfd = (is_ebgp && eff_nbr.ebgp_multihop.unwrap_or(1) > 1)
            || verified_max_hops > 1
            || chosen_fwd_traces.first().is_some_and(|t| t.hops.len() > 2);
        let (bfd_port, bfd_ttl) = if is_multihop_bfd {
            (4784u16, 64u8)
        } else {
            (3784u16, 255u8)
        };
        let bfd_fwd_flow = Flow {
            src_ip: local_ip,
            dst_ip: peer_ip,
            ip_protocol: 17,
            src_port: 49152,
            dst_port: bfd_port,
            icmp_type: 0,
            icmp_code: 0,
            tcp_flags: TcpFlags::default(),
        };
        let bfd_fwd = verify_control_plane_packet(
            probe_dp,
            local_node,
            vrf,
            Some(&peer_node),
            bfd_fwd_flow,
            bfd_ttl,
            0,
            false,
            false,
        );
        let bfd_rev_flow = Flow {
            src_ip: peer_ip,
            dst_ip: local_ip,
            ..bfd_fwd_flow
        };
        let bfd_rev = verify_control_plane_packet(
            probe_dp,
            &peer_node,
            &peer_vrf,
            Some(local_node),
            bfd_rev_flow,
            bfd_ttl,
            0,
            false,
            false,
        );
        if !bfd_fwd.any_permitted || !bfd_rev.any_permitted {
            let (det, blame, fl, trs) = if bfd_fwd.any_permitted {
                (bfd_rev.detail, bfd_rev.blame, bfd_rev_flow, bfd_rev.traces)
            } else {
                (bfd_fwd.detail, bfd_fwd.blame, bfd_fwd_flow, bfd_fwd.traces)
            };
            let obs = make_obstruction(
                proto_tag,
                local_node,
                vrf,
                local_src_if,
                Some(local_ip),
                Some(peer_node),
                remote_iface,
                Some(peer_ip),
                ObstructionCause::BfdSessionDown {
                    detail: det.clone(),
                },
                format!("BGP session torn down by BFD UDP/{bfd_port} fate-sharing: {det}"),
                blame,
                Some(fl),
                trs,
            );
            checks.push(BgpSessionCheckItem {
                name: "bfd_fate_sharing".to_string(),
                passed: false,
                detail: obs.summary.clone(),
            });
            return BgpSessionVerificationResult {
                established: false,
                checks,
                forward_traces: chosen_fwd_traces,
                return_traces: chosen_ret_traces,
                obstruction: Some(obs),
            };
        }
        checks.push(BgpSessionCheckItem {
            name: "bfd_fate_sharing".to_string(),
            passed: true,
            detail: format!("BFD UDP/{bfd_port} verified"),
        });
    }

    BgpSessionVerificationResult {
        established: true,
        checks,
        forward_traces: chosen_fwd_traces,
        return_traces: chosen_ret_traces,
        obstruction: half_ecmp_warning,
    }
}

pub(super) fn verify_stage3_bgp_and_vxlan(
    base_snapshot: &NetworkSnapshot,
    probe_dp: &Dataplane,
    residual_lines: &ResidualLineIndex<'_>,
    down_tunnel_causes: &BTreeMap<(String, String), String>,
    filters: &mut ControlPlaneFilters,
    emit_reports: bool,
    obstructions: &mut Vec<AdjacencyObstructionReport>,
) {
    let mut checked_bgp: BTreeSet<(String, String, IpAddr)> = BTreeSet::new();
    let index = BgpVerificationIndex::build(base_snapshot, probe_dp.topology(), residual_lines);

    for (node, dev) in base_snapshot.devices() {
        for bgp in &dev.neutral.routing.bgp_processes {
            let mut peers: Vec<IpAddr> = index
                .effective_nbrs
                .get(&(node.as_str(), bgp.vrf.as_str()))
                .into_iter()
                .flat_map(|v| v.iter())
                .filter(|n| n.is_enabled())
                .map(|n| n.peer_ip)
                .collect();
            if let Some(v6_cfg) = &bgp.ipv6_unicast {
                for n6 in &v6_cfg.activated_neighbors {
                    let ip6 = IpAddr::V6(n6.peer_ip);
                    if !peers.contains(&ip6) {
                        peers.push(ip6);
                    }
                }
            }
            for peer_ip in peers {
                if !checked_bgp.insert((node.clone(), bgp.vrf.clone(), peer_ip)) {
                    continue;
                }
                let mut resolved_peer: Option<(String, String, IpAddr)> = None;
                let res = verify_bgp_session_internal_with_index(
                    base_snapshot,
                    probe_dp,
                    node,
                    &bgp.vrf,
                    peer_ip,
                    None,
                    down_tunnel_causes,
                    Some(&index),
                    Some(&mut resolved_peer),
                );
                let resolved_rvrf = resolved_peer.as_ref().map(|(_, rvrf, _)| rvrf.clone());
                if let Some((rn, rvrf, lip)) = resolved_peer {
                    checked_bgp.insert((rn.clone(), rvrf.clone(), lip));
                    if !res.established {
                        filters.blocked_bgp_sessions.insert((rn, rvrf, lip));
                    }
                }
                if !res.established {
                    filters
                        .blocked_bgp_sessions
                        .insert((node.clone(), bgp.vrf.clone(), peer_ip));
                    if let Some(ref obs) = res.obstruction
                        && let (Some(rn), Some(lip)) = (&obs.remote_node, obs.local_ip)
                    {
                        let remote_vrf = resolved_rvrf.unwrap_or_else(|| bgp.vrf.clone());
                        filters
                            .blocked_bgp_sessions
                            .insert((rn.clone(), remote_vrf.clone(), lip));
                        checked_bgp.insert((rn.clone(), remote_vrf, lip));
                    }
                    if emit_reports && let Some(obs) = res.obstruction {
                        obstructions.push(obs);
                    }
                } else if emit_reports && let Some(warn_obs) = res.obstruction {
                    // HalfEcmpBlocked warning surfaced even though surviving branch keeps session up!
                    obstructions.push(warn_obs);
                }
            }
        }
    }

    // VXLAN outer `UDP/<udp_port>` (`4789`) verification across `vxlan_edges` (`vni < SYNTHETIC_L3VPN_VNI_BASE`).
    // Deduplicate probes by `(node1, vtep1, node2, vtep2, udp_port)` since all VNIs between the
    // same VTEP pair share the identical outer `UDP/<udp_port>` packet!
    let vxlan_edges = &probe_dp.topology().vxlan_edges;
    if !vxlan_edges.is_empty() {
        // Memoized destination-based FIB reachability for filter-free snapshots:
        // maps `(node, vrf)` -> `Some(true)` if any active FIB branch reaches `expected_dst_node` within 64 hops.
        type VxlanProbeKey<'a> = (&'a str, &'a str, IpAddr, &'a str, IpAddr, u16);
        let mut vxlan_dst_reach_cache: VxlanDstReachCache<'_> = FxHashMap::default();
        let mut vxlan_probe_cache: FxHashMap<VxlanProbeKey<'_>, Option<PacketProbeOutcome>> =
            FxHashMap::default();
        let mut emitted_vxlan_pairs: rustc_hash::FxHashSet<VxlanProbeKey<'_>> =
            rustc_hash::FxHashSet::default();
        let omit_vxlan_traces = vxlan_edges.len() > 2_000;

        // Precompute per-device uniform underlay VRF once so multi-VNI VXLAN edge loops
        // avoid repeated `BTreeMap` device lookups and per-VNI map scans.
        let mut device_uniform_underlay: FxHashMap<&str, Option<&str>> =
            FxHashMap::with_capacity_and_hasher(
                base_snapshot.devices().len(),
                rustc_hash::FxBuildHasher,
            );
        for (node, dev) in base_snapshot.devices() {
            let uniform = if let Some(vnis) = dev.neutral.vxlan_vnis() {
                let mut cur: Option<&str> = None;
                let mut ok = true;
                for cfg in vnis.values() {
                    let vrf = cfg
                        .source_interface
                        .as_deref()
                        .and_then(|s| dev.neutral.interfaces.get(s))
                        .and_then(|i| i.vrf())
                        .unwrap_or(DEFAULT_VRF);
                    match cur {
                        None => cur = Some(vrf),
                        Some(prev) if prev == vrf => {}
                        Some(_) => {
                            ok = false;
                            break;
                        }
                    }
                }
                if ok {
                    Some(cur.unwrap_or(DEFAULT_VRF))
                } else {
                    None
                }
            } else {
                Some(DEFAULT_VRF)
            };
            device_uniform_underlay.insert(node.as_str(), uniform);
        }

        let mut fib_cache: FxHashMap<(&str, &str), Option<&VrfFib>> = FxHashMap::default();
        let mut vxlan_ok_pairs: rustc_hash::FxHashSet<(&str, &str, &str, IpAddr)> =
            rustc_hash::FxHashSet::default();
        let mut last_ok: Option<(&str, &str, &str, IpAddr)> = None;

        for ve in vxlan_edges {
            if ve.vni >= SYNTHETIC_L3VPN_VNI_BASE {
                continue;
            }
            let underlay_vrf = match device_uniform_underlay.get(ve.node1.as_str()) {
                Some(Some(vrf)) => *vrf,
                Some(None) => base_snapshot.device(&ve.node1).map_or(DEFAULT_VRF, |dev| {
                    crate::evpn::resolve_underlay_vrf_for_config(&dev.neutral, ve.vni)
                }),
                None => DEFAULT_VRF,
            };
            if index.snapshot_filter_free {
                let reach_key = (ve.node1.as_str(), underlay_vrf, ve.node2.as_str(), ve.vtep2);
                if last_ok == Some(reach_key) || vxlan_ok_pairs.contains(&reach_key) {
                    continue;
                }
                let dst_cache = vxlan_dst_reach_cache
                    .entry((ve.vtep2, ve.node2.as_str()))
                    .or_default();
                if fib_any_path_reaches_memo(
                    probe_dp,
                    ve.node1.as_str(),
                    underlay_vrf,
                    ve.node2.as_str(),
                    ve.vtep2,
                    64,
                    &index.l3_adj,
                    &mut fib_cache,
                    dst_cache,
                ) {
                    vxlan_ok_pairs.insert(reach_key);
                    last_ok = Some(reach_key);
                    continue;
                }
            }
            let key = (
                ve.node1.as_str(),
                underlay_vrf,
                ve.vtep1,
                ve.node2.as_str(),
                ve.vtep2,
                ve.udp_port,
            );
            let cached = vxlan_probe_cache.entry(key).or_insert_with(|| {
                let flow = Flow {
                    src_ip: ve.vtep1,
                    dst_ip: ve.vtep2,
                    ip_protocol: 17,
                    src_port: 49152,
                    dst_port: ve.udp_port,
                    icmp_type: 0,
                    icmp_code: 0,
                    tcp_flags: TcpFlags::default(),
                };
                let res = verify_control_plane_packet(
                    probe_dp,
                    &ve.node1,
                    underlay_vrf,
                    Some(&ve.node2),
                    flow,
                    64,
                    0,
                    false,
                    false,
                );
                if res.any_permitted { None } else { Some(res) }
            });
            if let Some(res) = cached {
                if ve.is_l3 {
                    filters
                        .blocked_vxlan_vteps
                        .insert((ve.node1.clone(), ve.vtep2, ve.vni));
                }
                if emit_reports && emitted_vxlan_pairs.insert(key) {
                    let flow = Flow {
                        src_ip: ve.vtep1,
                        dst_ip: ve.vtep2,
                        ip_protocol: 17,
                        src_port: 49152,
                        dst_port: ve.udp_port,
                        icmp_type: 0,
                        icmp_code: 0,
                        tcp_flags: TcpFlags::default(),
                    };
                    obstructions.push(
                        make_obstruction(
                            AdjacencyProtocol::Vxlan,
                            &ve.node1,
                            ve.vrf.as_deref().unwrap_or(underlay_vrf),
                            None,
                            Some(ve.vtep1),
                            Some(ve.node2.clone()),
                            None,
                            Some(ve.vtep2),
                            ObstructionCause::VxlanUnderlayBlocked {
                                vni: ve.vni,
                                detail: res.detail.clone(),
                            },
                            format!(
                                "VXLAN VNI {} outer UDP/{} {} ({}) -> {} ({}) blocked: {}",
                                ve.vni,
                                ve.udp_port,
                                ve.node1,
                                ve.vtep1,
                                ve.node2,
                                ve.vtep2,
                                res.detail
                            ),
                            res.blame.clone(),
                            Some(flow),
                            if omit_vxlan_traces {
                                Vec::new()
                            } else {
                                res.traces.clone()
                            },
                        )
                        .with_witness_meta(res.witness_meta),
                    );
                }
            }
        }
    }
}

pub(super) fn emit_parent_tunnel_down_protocol_obstructions(
    base_snapshot: &NetworkSnapshot,
    down_tunnel_causes: &BTreeMap<(String, String), String>,
    obstructions: &mut Vec<AdjacencyObstructionReport>,
) {
    for ((node, tun_if), underlay_cause) in down_tunnel_causes {
        let Some(dev) = base_snapshot.device(node) else {
            continue;
        };
        let Some(iface) = dev.neutral.interfaces.get(tun_if) else {
            continue;
        };
        let vrf = iface.vrf().unwrap_or(DEFAULT_VRF);
        let local_ip = iface
            .ipv4_addresses()
            .first()
            .map(|p| IpAddr::V4(p.addr()))
            .or_else(|| iface.ipv6_addresses().first().map(|p| IpAddr::V6(p.addr())));

        let mut bound_protos = Vec::new();
        if dev.neutral.routing.ospf_processes.iter().any(|p| {
            p.area_for_interface(tun_if, iface.ipv4_addresses())
                .is_some()
        }) {
            bound_protos.push(AdjacencyProtocol::Ospfv2);
        }
        if iface.ospfv3().is_some() {
            bound_protos.push(AdjacencyProtocol::Ospfv3);
        }
        if iface.eigrp().is_some()
            || dev.neutral.routing.eigrp_processes.iter().any(|p| {
                iface
                    .ipv4_addresses()
                    .iter()
                    .any(|ip| p.networks.iter().any(|n| n.prefix.contains(ip.addr())))
            })
        {
            bound_protos.push(AdjacencyProtocol::Eigrp);
        }
        if iface.isis().is_some() {
            bound_protos.push(AdjacencyProtocol::Isis);
        }
        if iface.bfd().is_some_and(|b| b.enabled) {
            bound_protos.push(AdjacencyProtocol::Bfd);
        }
        if dev.neutral.multicast().is_some_and(|m| {
            m.interfaces
                .get(tun_if)
                .is_some_and(|im| im.pim_mode.is_some() || im.pim_v6_mode.is_some())
        }) {
            bound_protos.push(AdjacencyProtocol::Pim);
        }

        for proto in bound_protos {
            obstructions.push(make_obstruction(
                proto,
                node,
                vrf,
                Some(tun_if.clone()),
                local_ip,
                None,
                None,
                None,
                ObstructionCause::BlockedByParentTunnelDown {
                    tunnel_iface: tun_if.clone(),
                    underlay_cause: underlay_cause.clone(),
                },
                format!(
                    "{} on {node}[{tun_if}] blocked because parent tunnel is down: {underlay_cause}",
                    proto.as_str()
                ),
                Some(ObstructionBlame {
                    device: node.clone(),
                    interface: Some(tun_if.clone()),
                    vrf: Some(vrf.to_string()),
                    rule_name: None,
                    matched_line: None,
                }),
                None,
                Vec::new(),
            ));
        }
    }
}

// ===========================================================================
// Main 4-Stage Multi-Epoch Convergence Driver (`Epoch 1..=8`)
// ===========================================================================

pub(super) fn extract_cp_parts(
    mut cp: ControlPlaneOutput,
) -> (ControlPlaneOutput, Arc<RouteArena>, SharedPackedRibMap) {
    let arena = Arc::new(std::mem::take(&mut cp.route_arena));
    let ribs = Arc::new(std::mem::take(&mut cp.packed_ribs));
    (cp, arena, ribs)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn run_cp_in_workspace(
    snapshot: &NetworkSnapshot,
    topology: &SynthesizedTopology,
    max_iterations: usize,
    tracks: &TrackEvaluator,
    enable_bgp_fast_paths: bool,
    tie_break_seed: Option<u64>,
    filters: &ControlPlaneFilters,
    workspace: &mut EpochConvergenceWorkspace,
) -> (ControlPlaneOutput, Arc<RouteArena>, SharedPackedRibMap) {
    let mut cp = converge_control_plane_with_workspace(
        snapshot,
        topology,
        max_iterations,
        tracks,
        enable_bgp_fast_paths,
        tie_break_seed,
        filters,
        workspace,
    );
    let arena = Arc::new(std::mem::take(&mut workspace.route_arena));
    let ribs = Arc::new(std::mem::take(&mut cp.packed_ribs));
    (cp, arena, ribs)
}

pub(super) fn reclaim_workspace_arena(
    workspace: &mut EpochConvergenceWorkspace,
    arena: Arc<RouteArena>,
) {
    if let Ok(owned) = Arc::try_unwrap(arena) {
        workspace.route_arena = owned;
    }
}

/// Lightweight pre-convergence direct-link ACL filter for Epoch 1 (zero RIBs/FIBs).
/// Detects directly-connected IGP/BGP links unambiguously denied by an inbound interface ACL
/// so `converge_control_plane_with_filters` converges in a single pass instead of 2-4 passes.
pub(super) fn pre_filter_direct_links(
    snapshot: &NetworkSnapshot,
    topo: &SynthesizedTopology,
    filters: &mut ControlPlaneFilters,
) {
    let mut checked_edges: BTreeSet<(&str, &str, &str, &str, bool)> = BTreeSet::new();
    for edge in topo.layer3.edges() {
        let is_v6 = edge.ip1.is_ipv6();
        let key = if (edge.node1.node.as_str(), edge.node1.interface.as_str())
            <= (edge.node2.node.as_str(), edge.node2.interface.as_str())
        {
            (
                edge.node1.node.as_str(),
                edge.node1.interface.as_str(),
                edge.node2.node.as_str(),
                edge.node2.interface.as_str(),
                is_v6,
            )
        } else {
            (
                edge.node2.node.as_str(),
                edge.node2.interface.as_str(),
                edge.node1.node.as_str(),
                edge.node1.interface.as_str(),
                is_v6,
            )
        };
        if !checked_edges.insert(key) {
            continue;
        }
        let (Some(dev1), Some(dev2)) = (
            snapshot.device(&edge.node1.node),
            snapshot.device(&edge.node2.node),
        ) else {
            continue;
        };
        let (Some(if1), Some(if2)) = (
            dev1.neutral.interfaces.get(&edge.node1.interface),
            dev2.neutral.interfaces.get(&edge.node2.interface),
        ) else {
            continue;
        };
        let has_acl = if is_v6 {
            if1.ingress_ipv6_acl().is_some() || if2.ingress_ipv6_acl().is_some()
        } else {
            if1.ingress_ipv4_acl().is_some() || if2.ingress_ipv4_acl().is_some()
        };
        if !has_acl
            || !edge.inline_nfv_chain.is_empty()
            || dev_has_direct_link_non_acl_hazards(dev1, edge.ip1, edge.ip2)
            || dev_has_direct_link_non_acl_hazards(dev2, edge.ip1, edge.ip2)
        {
            continue;
        }
        let check_proto = |proto: u8, sp: u16, dp: u16, flags: TcpFlags| -> bool {
            let fwd = Flow {
                src_ip: edge.ip1,
                dst_ip: edge.ip2,
                ip_protocol: proto,
                src_port: sp,
                dst_port: dp,
                icmp_type: 0,
                icmp_code: 0,
                tcp_flags: flags,
            };
            let rev = Flow {
                src_ip: edge.ip2,
                dst_ip: edge.ip1,
                ip_protocol: proto,
                src_port: dp,
                dst_port: sp,
                icmp_type: 0,
                icmp_code: 0,
                tcp_flags: flags,
            };
            eval_direct_link_ingress_acl(&edge.node2.node, dev2, if2, &edge.vrf, fwd).is_some()
                || eval_direct_link_ingress_acl(&edge.node1.node, dev1, if1, &edge.vrf, rev)
                    .is_some()
        };
        // OSPFv2 (proto 89)
        if !is_v6 {
            let ospf_both = dev1.neutral.routing.ospf_processes.iter().any(|p| {
                p.vrf == edge.vrf
                    && p.area_for_interface(&if1.name, if1.ipv4_addresses())
                        .is_some()
                    && !p.passive_interfaces.contains(if1.name.as_str())
            }) && dev2.neutral.routing.ospf_processes.iter().any(|p| {
                p.vrf == edge.vrf
                    && p.area_for_interface(&if2.name, if2.ipv4_addresses())
                        .is_some()
                    && !p.passive_interfaces.contains(if2.name.as_str())
            });
            if ospf_both && check_proto(89, 0, 0, TcpFlags::default()) {
                mark_igp_blocked(filters, edge);
            }
        }
        // Direct-link BGP TCP/179 (only if BOTH initiator directions are denied by ingress ACL)
        let syn_fwd = Flow {
            src_ip: edge.ip1,
            dst_ip: edge.ip2,
            ip_protocol: 6,
            src_port: 49152,
            dst_port: 179,
            icmp_type: 0,
            icmp_code: 0,
            tcp_flags: TcpFlags::from_bits(TcpFlags::SYN),
        };
        let ack_rev = Flow {
            src_ip: edge.ip2,
            dst_ip: edge.ip1,
            ip_protocol: 6,
            src_port: 179,
            dst_port: 49152,
            icmp_type: 0,
            icmp_code: 0,
            tcp_flags: TcpFlags::from_bits(TcpFlags::SYN | TcpFlags::ACK),
        };
        let dir1_blocked =
            eval_direct_link_ingress_acl(&edge.node2.node, dev2, if2, &edge.vrf, syn_fwd).is_some()
                || eval_direct_link_ingress_acl(&edge.node1.node, dev1, if1, &edge.vrf, ack_rev)
                    .is_some();
        if dir1_blocked {
            let syn_rev = Flow {
                src_ip: edge.ip2,
                dst_ip: edge.ip1,
                ip_protocol: 6,
                src_port: 49152,
                dst_port: 179,
                icmp_type: 0,
                icmp_code: 0,
                tcp_flags: TcpFlags::from_bits(TcpFlags::SYN),
            };
            let ack_fwd = Flow {
                src_ip: edge.ip1,
                dst_ip: edge.ip2,
                ip_protocol: 6,
                src_port: 179,
                dst_port: 49152,
                icmp_type: 0,
                icmp_code: 0,
                tcp_flags: TcpFlags::from_bits(TcpFlags::SYN | TcpFlags::ACK),
            };
            let dir2_blocked =
                eval_direct_link_ingress_acl(&edge.node1.node, dev1, if1, &edge.vrf, syn_rev)
                    .is_some()
                    || eval_direct_link_ingress_acl(
                        &edge.node2.node,
                        dev2,
                        if2,
                        &edge.vrf,
                        ack_fwd,
                    )
                    .is_some();
            if dir2_blocked {
                filters.blocked_bgp_sessions.insert((
                    edge.node1.node.clone(),
                    edge.vrf.clone(),
                    edge.ip2,
                ));
                filters.blocked_bgp_sessions.insert((
                    edge.node2.node.clone(),
                    edge.vrf.clone(),
                    edge.ip1,
                ));
            }
        }
    }
}

pub(crate) fn converge_strict_multi_epoch(
    snapshot: &Arc<NetworkSnapshot>,
    raw_topology: Arc<SynthesizedTopology>,
    max_iterations: usize,
    tracks: &TrackEvaluator,
    tie_break_seed: Option<u64>,
) -> StrictConvergenceBundle {
    // Fast path for clean topologies without filters/NAT/tunnels/MPLS/FHRP/BFD/multihop/vendor_ext!
    if !snapshot_has_strict_convergence_hazards(snapshot, &raw_topology) {
        let cp = match tie_break_seed {
            Some(seed) => crate::control_plane::converge_control_plane_with_tracks_and_opts_seeded(
                snapshot,
                &raw_topology,
                max_iterations,
                tracks,
                false,
                Some(seed),
            ),
            None => crate::control_plane::converge_control_plane_with_tracks(
                snapshot,
                &raw_topology,
                max_iterations,
                tracks,
            ),
        };
        let (cp, route_arena, packed_ribs) = extract_cp_parts(cp);
        let mpls = Arc::new(MplsDataplane::empty());
        return StrictConvergenceBundle {
            topology: raw_topology,
            cp,
            route_arena,
            packed_ribs,
            compiled_fibs: None,
            mpls,
            obstructions: Vec::new(),
            epochs: 1,
            blocked_pim_ifaces: BTreeSet::new(),
            blocked_msdp_peers: BTreeSet::new(),
            final_filters: ControlPlaneFilters::default(),
            down_tunnel_interfaces: Vec::new(),
        };
    }

    // Stage 0: Physical L1/L2/STP/MLAG; all managed tunnels start `oper_down`.
    let managed_tunnels = collect_managed_tunnel_interfaces(snapshot);
    let all_candidate_tunnels = synthesize_tunnel_edges(snapshot);
    let all_candidate_sdwan = raw_topology.sdwan_overlay_edges.clone();

    let mut active_tunnels: Vec<TunnelEdge> = Vec::new();
    let mut computed_tunnel_mtus: BTreeMap<(String, String), u32> = BTreeMap::new();
    let mut active_sdwan: Vec<SdWanOverlayEdge> = all_candidate_sdwan
        .iter()
        .filter(|sde| {
            let wired_1 = !raw_topology
                .layer3
                .neighbors(&NodeInterface::new(sde.node1.clone(), sde.iface1.clone()))
                .is_empty();
            let wired_2 = !raw_topology
                .layer3
                .neighbors(&NodeInterface::new(sde.node2.clone(), sde.iface2.clone()))
                .is_empty();
            !(wired_1 && wired_2)
        })
        .cloned()
        .collect();

    let mut recursive_locked_down: BTreeSet<(String, String)> = BTreeSet::new();
    let mut filters = ControlPlaneFilters::default();
    if snapshot.devices().len() >= 32
        && all_candidate_tunnels.is_empty()
        && all_candidate_sdwan.is_empty()
    {
        pre_filter_direct_links(snapshot, &raw_topology, &mut filters);
    }
    let mut blocked_ldp_sessions: BTreeSet<(String, String, String)> = BTreeSet::new();
    let mut blocked_rsvp_links: BTreeSet<(String, String, String)> = BTreeSet::new();
    let mut blocked_pim_ifaces: BTreeSet<(String, String)> = BTreeSet::new();
    let mut blocked_msdp_peers: BTreeSet<(String, IpAddr)> = BTreeSet::new();

    // Pre-evaluate FHRP hello ACL check on L2 segments (VRRP proto 112 -> 224.0.0.18, HSRP UDP/1985/2029 -> 224.0.0.2/102).
    let fhrp_hello_check = |ep1: &NodeInterface,
                            ep2: &NodeInterface,
                            proto: FhrpProtocol,
                            vip: IpAddr|
     -> Option<String> {
        let (dev1, dev2) = (snapshot.device(&ep1.node)?, snapshot.device(&ep2.node)?);
        let (if1, if2) = (
            dev1.neutral.interfaces.get(&ep1.interface)?,
            dev2.neutral.interfaces.get(&ep2.interface)?,
        );
        let src_ip = if vip.is_ipv6() {
            if1.ipv6_addresses().first().map(|p| IpAddr::V6(p.addr()))?
        } else {
            if1.ipv4_addresses().first().map(|p| IpAddr::V4(p.addr()))?
        };
        let (dst_ip, ip_proto, port) = match (proto, vip.is_ipv6()) {
            (FhrpProtocol::Vrrp, false) => (IpAddr::V4(Ipv4Addr::new(224, 0, 0, 18)), 112u8, 0u16),
            (FhrpProtocol::Vrrp, true) => ("ff02::12".parse().ok()?, 112u8, 0u16),
            (FhrpProtocol::Hsrp, false) => (IpAddr::V4(Ipv4Addr::new(224, 0, 0, 2)), 17u8, 1985u16),
            (FhrpProtocol::Hsrp, true) => ("ff02::66".parse().ok()?, 17u8, 2029u16),
            (FhrpProtocol::ActiveGateway, _) => return None,
        };
        let flow = Flow {
            src_ip,
            dst_ip,
            ip_protocol: ip_proto,
            src_port: port,
            dst_port: port,
            icmp_type: 0,
            icmp_code: 0,
            tcp_flags: TcpFlags::default(),
        };
        // Check receiver inbound interface ACL + CoPP on `dev2[ep2.interface]`!
        if flow.src_ip.is_ipv6() {
            if let Some(acl_name) = if2.ingress_ipv6_acl()
                && let Some(acl) = dev2.neutral.ipv6_acls().and_then(|m| m.get(acl_name))
            {
                let res = crate::acl::test_ipv6_filter_with_config(&dev2.neutral, acl, flow);
                if res.action == hier_config_ir::AclAction::Deny {
                    return Some(format!(
                        "ingress IPv6 ACL '{acl_name}' on {}[{}] denied FHRP hello",
                        ep2.node, ep2.interface
                    ));
                }
            }
        } else if let Some(acl_name) = if2.ingress_ipv4_acl()
            && let Some(acl) = dev2.neutral.ipv4_acls().and_then(|m| m.get(acl_name))
        {
            let res = crate::acl::test_filter_with_config(&dev2.neutral, acl, flow);
            if res.action == hier_config_ir::AclAction::Deny {
                return Some(format!(
                    "ingress ACL '{acl_name}' on {}[{}] denied FHRP hello",
                    ep2.node, ep2.interface
                ));
            }
        }
        None
    };

    let residual_lines = ResidualLineIndex::from_snapshot(snapshot);
    let mut workspace = EpochConvergenceWorkspace::new();
    let mut cached_overlay: Option<CachedEpochOverlay> = None;
    let mut carried_cp: Option<(
        usize,
        usize,
        ControlPlaneFilters,
        ControlPlaneOutput,
        Arc<RouteArena>,
        SharedPackedRibMap,
    )> = None;

    let mut final_epoch_snap = Arc::clone(snapshot);
    let mut final_topo = Arc::clone(&raw_topology);
    let mut final_cp: Option<FinalConvergedTuple> = None;
    let mut final_split_brains = Vec::new();
    let mut final_epoch_obstructions: Option<Vec<AdjacencyObstructionReport>> = None;
    let mut epochs_run = 0usize;

    let initial_digest = EpochStateDigest {
        active_tunnels: active_tunnels.clone(),
        computed_tunnel_mtus: computed_tunnel_mtus.clone(),
        active_sdwan: active_sdwan.clone(),
        blocked_igp_links: filters.blocked_igp_links.clone(),
        blocked_ospfv3_links: filters.blocked_ospfv3_links.clone(),
        blocked_ospf_vlinks: filters.blocked_ospf_vlinks.clone(),
        ospf_sham_links: filters.ospf_sham_links.clone(),
        blocked_bgp_sessions: filters.blocked_bgp_sessions.clone(),
        blocked_vxlan_vteps: filters.blocked_vxlan_vteps.clone(),
        blocked_ldp_sessions: blocked_ldp_sessions.clone(),
        blocked_rsvp_links: blocked_rsvp_links.clone(),
        blocked_pim_ifaces: blocked_pim_ifaces.clone(),
        blocked_msdp_peers: blocked_msdp_peers.clone(),
        final_split_brains: Vec::new(),
    };
    let mut seen_epoch_states: Vec<EpochStateDigest> = vec![initial_digest];
    let mut epoch_converged = false;
    let mut detected_epoch_cycle: Option<crate::control_plane::EpochCycleReport> = None;

    for epoch in 1..=MAX_CONVERGENCE_EPOCHS {
        epochs_run = epoch;
        // Reclaim previous epoch's RouteArena into the persistent workspace before advancing.
        if let Some((_, prev_arena, _, _)) = final_cp.take() {
            reclaim_workspace_arena(&mut workspace, prev_arena);
        }
        final_epoch_obstructions = None;

        let (epoch_snap, epoch_topo, split_brains) = build_epoch_snapshot_and_topology(
            snapshot,
            &raw_topology,
            &managed_tunnels,
            &active_tunnels,
            &computed_tunnel_mtus,
            &active_sdwan,
            tracks,
            &mut cached_overlay,
            fhrp_hello_check,
        );
        final_split_brains = split_brains;

        // Stage 1: Verify link/tunnel IGPs, single-hop BFD, OSPF virtual/sham-links, PIM/MSDP.
        let mut next_filters = ControlPlaneFilters {
            blocked_bgp_sessions: filters.blocked_bgp_sessions.clone(),
            blocked_vxlan_vteps: filters.blocked_vxlan_vteps.clone(),
            ..ControlPlaneFilters::default()
        };
        let mut igp_only_filters = ControlPlaneFilters {
            blocked_igp_links: filters.blocked_igp_links.clone(),
            blocked_ospfv3_links: filters.blocked_ospfv3_links.clone(),
            blocked_ospf_vlinks: filters.blocked_ospf_vlinks.clone(),
            ospf_sham_links: filters.ospf_sham_links.clone(),
            blocked_bgp_sessions: filters.blocked_bgp_sessions.clone(),
            blocked_vxlan_vteps: filters.blocked_vxlan_vteps.clone(),
        };

        let snap_ptr = Arc::as_ptr(&epoch_snap) as usize;
        let topo_ptr = Arc::as_ptr(&epoch_topo) as usize;
        let (cp_initial, probe_arena, probe_ribs) =
            if let Some((c_snap, c_topo, c_filters, c_cp, c_arena, c_ribs)) = carried_cp.take() {
                if c_snap == snap_ptr && c_topo == topo_ptr && c_filters == igp_only_filters {
                    (c_cp, c_arena, c_ribs)
                } else {
                    drop(c_cp);
                    drop(c_ribs);
                    reclaim_workspace_arena(&mut workspace, c_arena);
                    run_cp_in_workspace(
                        &epoch_snap,
                        &epoch_topo,
                        max_iterations,
                        tracks,
                        tie_break_seed.is_none(),
                        tie_break_seed,
                        &igp_only_filters,
                        &mut workspace,
                    )
                }
            } else {
                run_cp_in_workspace(
                    &epoch_snap,
                    &epoch_topo,
                    max_iterations,
                    tracks,
                    tie_break_seed.is_none(),
                    tie_break_seed,
                    &igp_only_filters,
                    &mut workspace,
                )
            };
        let probe_dp = build_probe_dataplane(
            &epoch_snap,
            &epoch_topo,
            &probe_arena,
            &probe_ribs,
            None,
            tracks,
        );

        let mut epoch_obstructions = Vec::new();
        let mut next_pim = BTreeSet::new();
        let mut next_msdp = BTreeSet::new();
        verify_stage1_link_protocols(
            &epoch_snap,
            &probe_dp,
            &residual_lines,
            &mut next_filters,
            &mut next_pim,
            &mut next_msdp,
            true,
            &mut epoch_obstructions,
        );

        // If Stage 1 discovered new IGP blocks or sham-links, re-converge RIBs before Stage 2/3!
        let (stage2_dp, mut cur_cp, mut cur_arena, mut cur_ribs, mut cur_fib_map) =
            if next_filters.blocked_igp_links != igp_only_filters.blocked_igp_links
                || next_filters.blocked_ospfv3_links != igp_only_filters.blocked_ospfv3_links
                || next_filters.blocked_ospf_vlinks != igp_only_filters.blocked_ospf_vlinks
                || next_filters.ospf_sham_links != igp_only_filters.ospf_sham_links
            {
                // Drop initial probe & RIB and reclaim RouteArena into workspace before re-converging!
                drop(probe_dp);
                reclaim_workspace_arena(&mut workspace, probe_arena);
                drop(probe_ribs);
                drop(cp_initial);
                epoch_obstructions.clear();

                igp_only_filters
                    .blocked_igp_links
                    .clone_from(&next_filters.blocked_igp_links);
                igp_only_filters
                    .blocked_ospfv3_links
                    .clone_from(&next_filters.blocked_ospfv3_links);
                igp_only_filters
                    .blocked_ospf_vlinks
                    .clone_from(&next_filters.blocked_ospf_vlinks);
                igp_only_filters
                    .ospf_sham_links
                    .clone_from(&next_filters.ospf_sham_links);
                let (cp2, a2, r2) = run_cp_in_workspace(
                    &epoch_snap,
                    &epoch_topo,
                    max_iterations,
                    tracks,
                    tie_break_seed.is_none(),
                    tie_break_seed,
                    &igp_only_filters,
                    &mut workspace,
                );
                let dp2 = build_probe_dataplane(&epoch_snap, &epoch_topo, &a2, &r2, None, tracks);
                // Re-collect Stage 1 obstructions on updated state
                verify_stage1_link_protocols(
                    &epoch_snap,
                    &dp2,
                    &residual_lines,
                    &mut ControlPlaneFilters::default(),
                    &mut BTreeSet::new(),
                    &mut BTreeSet::new(),
                    true,
                    &mut epoch_obstructions,
                );
                (dp2, cp2, a2, r2, None)
            } else {
                (probe_dp, cp_initial, probe_arena, probe_ribs, None)
            };

        // Stage 2: Verify GRE/IPsec/SD-WAN tunnels in `fvrf` (with `%TUN-5-RECURDOWN` guard) + LDP/RSVP-TE!
        let mut next_ldp = BTreeSet::new();
        let mut next_rsvp = BTreeSet::new();
        let tun_out = verify_stage2_tunnels_and_mpls(
            snapshot,
            &stage2_dp,
            &all_candidate_tunnels,
            &all_candidate_sdwan,
            &mut recursive_locked_down,
            &mut next_ldp,
            &mut next_rsvp,
            true,
            &mut epoch_obstructions,
        );
        let down_tunnel_causes = tun_out.down_tunnel_causes;

        // If tunnel state changed in Stage 2, immediately advance to next epoch with updated tunnels
        // so overlay Stage 1 (OSPF/EIGRP/BFD) and Stage 3 (BGP) run over the newly UP (or locked-down) tunnels!
        if (tun_out.active_tunnels != active_tunnels || tun_out.active_sdwan != active_sdwan)
            && epoch < MAX_CONVERGENCE_EPOCHS
        {
            drop(stage2_dp);
            drop(cur_cp);
            drop(cur_ribs);
            reclaim_workspace_arena(&mut workspace, cur_arena);
            active_tunnels = tun_out.active_tunnels;
            computed_tunnel_mtus = tun_out.computed_tunnel_mtus;
            active_sdwan = tun_out.active_sdwan;
            filters = next_filters;
            continue;
        }
        active_tunnels = tun_out.active_tunnels;
        computed_tunnel_mtus = tun_out.computed_tunnel_mtus;
        active_sdwan = tun_out.active_sdwan;

        emit_parent_tunnel_down_protocol_obstructions(
            snapshot,
            &down_tunnel_causes,
            &mut epoch_obstructions,
        );

        // Stage 3: Verify BGP / MP-BGP / EVPN / VXLAN sessions over current FIBs + ACLs + CoPP + BFD!
        next_filters.blocked_bgp_sessions.clear();
        next_filters.blocked_vxlan_vteps.clear();
        verify_stage3_bgp_and_vxlan(
            snapshot,
            &stage2_dp,
            &residual_lines,
            &down_tunnel_causes,
            &mut next_filters,
            true,
            &mut epoch_obstructions,
        );

        let bgp_filters_changed = next_filters.blocked_bgp_sessions
            != igp_only_filters.blocked_bgp_sessions
            || next_filters.blocked_vxlan_vteps != igp_only_filters.blocked_vxlan_vteps;
        drop(stage2_dp);
        if bgp_filters_changed {
            // Reclaim RouteArena into workspace before re-converging!
            cur_fib_map = None;
            reclaim_workspace_arena(&mut workspace, cur_arena);
            drop(cur_ribs);
            drop(cur_cp);
            let (cp3, a3, r3) = run_cp_in_workspace(
                &epoch_snap,
                &epoch_topo,
                max_iterations,
                tracks,
                tie_break_seed.is_none(),
                tie_break_seed,
                &next_filters,
                &mut workspace,
            );
            cur_cp = cp3;
            cur_arena = a3;
            cur_ribs = r3;
        }

        let cur_digest = EpochStateDigest {
            active_tunnels: active_tunnels.clone(),
            computed_tunnel_mtus: computed_tunnel_mtus.clone(),
            active_sdwan: active_sdwan.clone(),
            blocked_igp_links: next_filters.blocked_igp_links.clone(),
            blocked_ospfv3_links: next_filters.blocked_ospfv3_links.clone(),
            blocked_ospf_vlinks: next_filters.blocked_ospf_vlinks.clone(),
            ospf_sham_links: next_filters.ospf_sham_links.clone(),
            blocked_bgp_sessions: next_filters.blocked_bgp_sessions.clone(),
            blocked_vxlan_vteps: next_filters.blocked_vxlan_vteps.clone(),
            blocked_ldp_sessions: next_ldp.clone(),
            blocked_rsvp_links: next_rsvp.clone(),
            blocked_pim_ifaces: next_pim.clone(),
            blocked_msdp_peers: next_msdp.clone(),
            final_split_brains: final_split_brains.clone(),
        };

        filters = next_filters;
        blocked_ldp_sessions = next_ldp;
        blocked_rsvp_links = next_rsvp;
        blocked_pim_ifaces = next_pim;
        blocked_msdp_peers = next_msdp;
        final_epoch_snap = epoch_snap;
        final_topo = epoch_topo;

        // Check if newly converged BGP routes now enable any remaining candidate tunnel!
        if !all_candidate_tunnels.is_empty()
            && active_tunnels.len() < all_candidate_tunnels.len()
            && epoch < MAX_CONVERGENCE_EPOCHS
        {
            let post_bgp_dp = build_probe_dataplane(
                &final_epoch_snap,
                &final_topo,
                &cur_arena,
                &cur_ribs,
                cur_fib_map.as_ref(),
                tracks,
            );
            let post_tun = verify_stage2_tunnels_and_mpls(
                snapshot,
                &post_bgp_dp,
                &all_candidate_tunnels,
                &all_candidate_sdwan,
                &mut recursive_locked_down,
                &mut BTreeSet::new(),
                &mut BTreeSet::new(),
                false,
                &mut Vec::new(),
            );
            drop(post_bgp_dp);
            if post_tun.active_tunnels != active_tunnels || post_tun.active_sdwan != active_sdwan {
                drop(cur_cp);
                drop(cur_ribs);
                reclaim_workspace_arena(&mut workspace, cur_arena);
                active_tunnels = post_tun.active_tunnels;
                computed_tunnel_mtus = post_tun.computed_tunnel_mtus;
                active_sdwan = post_tun.active_sdwan;
                if seen_epoch_states.last() != Some(&cur_digest) {
                    seen_epoch_states.push(cur_digest);
                }
                continue;
            }
        }

        if seen_epoch_states.last() == Some(&cur_digest) {
            final_cp = Some((cur_cp, cur_arena, cur_ribs, cur_fib_map));
            if !bgp_filters_changed {
                final_epoch_obstructions = Some(epoch_obstructions);
            }
            epoch_converged = true;
            break;
        }
        if let Some(cycle_start) = seen_epoch_states
            .iter()
            .position(|prev| prev == &cur_digest)
        {
            final_cp = Some((cur_cp, cur_arena, cur_ribs, cur_fib_map));
            if !bgp_filters_changed {
                final_epoch_obstructions = Some(epoch_obstructions);
            }
            let cycle_len = seen_epoch_states.len() - cycle_start;
            detected_epoch_cycle = Some(build_epoch_cycle_report(
                &seen_epoch_states[cycle_start..],
                cycle_len,
            ));
            epoch_converged = false;
            break;
        }
        seen_epoch_states.push(cur_digest);
        if epoch < MAX_CONVERGENCE_EPOCHS {
            // Carry freshly converged `cur_cp` into the next epoch so Epoch N+1 skips
            // redundant cold recomputation when `(epoch_snap, epoch_topo, filters)` matches!
            carried_cp = Some((
                snap_ptr,
                topo_ptr,
                filters.clone(),
                cur_cp,
                cur_arena,
                cur_ribs,
            ));
        } else {
            final_cp = Some((cur_cp, cur_arena, cur_ribs, cur_fib_map));
            if !bgp_filters_changed {
                final_epoch_obstructions = Some(epoch_obstructions);
            }
        }
    }

    if let Some((_, _, _, c_cp, c_arena, c_ribs)) = carried_cp.take() {
        if final_cp.is_none() {
            final_cp = Some((c_cp, c_arena, c_ribs, None));
        } else {
            drop(c_cp);
            drop(c_ribs);
            reclaim_workspace_arena(&mut workspace, c_arena);
        }
    }

    let (mut cp, route_arena, packed_ribs, compiled_fibs) = final_cp.unwrap_or_else(|| {
        let (cp0, a0, r0) = run_cp_in_workspace(
            &final_epoch_snap,
            &final_topo,
            max_iterations,
            tracks,
            tie_break_seed.is_none(),
            tie_break_seed,
            &filters,
            &mut workspace,
        );
        (cp0, a0, r0, None)
    });
    if !epoch_converged {
        cp.report.converged = false;
        cp.report.epoch_cycle =
            detected_epoch_cycle.or_else(|| Some(build_epoch_cycle_report(&seen_epoch_states, 0)));
    }

    // Final diagnostic pass on converged state to emit deterministic `AdjacencyObstructionReport`s!
    // Reuses `final_epoch_obstructions` when the final epoch did not re-converge after probing.
    let mut obstructions = Vec::new();
    for sb in &final_split_brains {
        let proto = match sb.protocol {
            FhrpProtocol::Vrrp | FhrpProtocol::ActiveGateway => AdjacencyProtocol::Vrrp,
            FhrpProtocol::Hsrp => AdjacencyProtocol::Hsrp,
        };
        let ep1 = sb.active_endpoints.first();
        let ep2 = sb.active_endpoints.get(1);
        obstructions.push(make_obstruction(
            proto,
            ep1.map_or("", |e| e.node.as_str()),
            &sb.vrf,
            ep1.map(|e| e.interface.clone()),
            Some(sb.virtual_ip),
            ep2.map(|e| e.node.clone()),
            ep2.map(|e| e.interface.clone()),
            Some(sb.virtual_ip),
            ObstructionCause::FhrpSplitBrain {
                group_id: sb.group_id,
                virtual_ip: sb.virtual_ip,
            },
            format!(
                "FHRP group {} ({}) dual-Active split-brain across {:?}: {}",
                sb.group_id, sb.virtual_ip, sb.active_endpoints, sb.blocking_detail
            ),
            ep2.map(|e| ObstructionBlame {
                device: e.node.clone(),
                interface: Some(e.interface.clone()),
                vrf: Some(sb.vrf.clone()),
                rule_name: None,
                matched_line: None,
            }),
            None,
            Vec::new(),
        ));
    }

    if let Some(mut reused) = final_epoch_obstructions {
        obstructions.append(&mut reused);
    } else {
        let final_probe_dp = build_probe_dataplane(
            &final_epoch_snap,
            &final_topo,
            &route_arena,
            &packed_ribs,
            compiled_fibs.as_ref(),
            tracks,
        );
        verify_stage1_link_protocols(
            &final_epoch_snap,
            &final_probe_dp,
            &residual_lines,
            &mut ControlPlaneFilters::default(),
            &mut BTreeSet::new(),
            &mut BTreeSet::new(),
            true,
            &mut obstructions,
        );
        let final_tun_out = verify_stage2_tunnels_and_mpls(
            snapshot,
            &final_probe_dp,
            &all_candidate_tunnels,
            &all_candidate_sdwan,
            &mut recursive_locked_down.clone(),
            &mut BTreeSet::new(),
            &mut BTreeSet::new(),
            true,
            &mut obstructions,
        );
        emit_parent_tunnel_down_protocol_obstructions(
            snapshot,
            &final_tun_out.down_tunnel_causes,
            &mut obstructions,
        );
        verify_stage3_bgp_and_vxlan(
            snapshot,
            &final_probe_dp,
            &residual_lines,
            &final_tun_out.down_tunnel_causes,
            &mut ControlPlaneFilters::default(),
            true,
            &mut obstructions,
        );
    }

    // Deterministic sort & deduplicate obstructions.
    obstructions.sort_by(|a, b| {
        (
            a.protocol,
            &a.local_node,
            &a.vrf,
            &a.local_interface,
            &a.remote_node,
            &a.cause_code,
        )
            .cmp(&(
                b.protocol,
                &b.local_node,
                &b.vrf,
                &b.local_interface,
                &b.remote_node,
                &b.cause_code,
            ))
    });
    obstructions.dedup_by(|a, b| {
        a.protocol == b.protocol
            && a.local_node == b.local_node
            && a.vrf == b.vrf
            && a.local_interface == b.local_interface
            && a.remote_node == b.remote_node
            && a.remote_ip == b.remote_ip
            && a.cause == b.cause
    });

    let mpls = Arc::new(compute_mpls_dataplane_with_filters(
        &final_epoch_snap,
        &final_topo,
        &cp.isis_adjacencies,
        &blocked_ldp_sessions,
        &blocked_rsvp_links,
    ));

    let down_tunnel_interfaces: Vec<(String, String)> = if managed_tunnels.is_empty() {
        Vec::new()
    } else {
        let active_tun_ifaces: BTreeSet<(String, String)> = active_tunnels
            .iter()
            .flat_map(|te| {
                [
                    (te.node1.node.clone(), te.node1.interface.clone()),
                    (te.node2.node.clone(), te.node2.interface.clone()),
                ]
            })
            .collect();
        managed_tunnels
            .iter()
            .filter(|k| !active_tun_ifaces.contains(*k))
            .cloned()
            .collect()
    };

    let _ = OnceLock::<()>::new();
    StrictConvergenceBundle {
        topology: final_topo,
        cp,
        route_arena,
        packed_ribs,
        compiled_fibs,
        mpls,
        obstructions,
        epochs: epochs_run,
        blocked_pim_ifaces,
        blocked_msdp_peers,
        final_filters: filters,
        down_tunnel_interfaces,
    }
}
