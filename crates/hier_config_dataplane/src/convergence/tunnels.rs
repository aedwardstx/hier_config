use super::epochs::verify_bgp_session_internal_with_index;
use super::overlay::{
    TunnelProbeFailure, eval_link_hello_pair, fib_resolves_via_interfaces, make_obstruction,
    verify_control_plane_packet,
};
use super::{
    AdjacencyObstructionReport, AdjacencyProtocol, BTreeMap, BTreeSet, BgpNeighbor, BgpProcess,
    BgpSessionVerificationResult, BgpVerificationIndex, ControlPlaneFilters, DEFAULT_VRF,
    Dataplane, Flow, IpAddr, Ipv4Addr, NetworkSnapshot, NeutralDeviceConfig, NeutralInterface,
    NodeInterface, ObstructionBlame, ObstructionCause, OspfShamLinkSpec, SdWanOverlayEdge,
    SynthesizedTopology, TcpFlags, TrafficEngineeringDb, TunnelEdge,
    collect_effective_neighbors_with_dynamic, compute_isis_adjacencies, hop_egress_iface,
    infer_ospf_router_id_for_process, parse_configured_sham_links, resolve_local_bgp_ip,
    resolve_tunnel_underlay_vrf, snapshot_has_mpls, tunnel_encap_overhead_bytes, vendor_extra_attr,
};

pub(super) fn find_ospf_router_endpoint(
    snapshot: &NetworkSnapshot,
    vrf: &str,
    router_id: Ipv4Addr,
) -> Option<(String, IpAddr)> {
    for (name, dev) in snapshot.devices() {
        for proc in &dev.neutral.routing.ospf_processes {
            if proc.vrf == vrf
                && infer_ospf_router_id_for_process(&dev.neutral, proc) == Some(router_id)
            {
                let ip = dev
                    .neutral
                    .interfaces
                    .values()
                    .filter(|i| i.is_enabled() && i.vrf().unwrap_or(DEFAULT_VRF) == vrf)
                    .flat_map(NeutralInterface::ipv4_addresses)
                    .map(|p| IpAddr::V4(p.addr()))
                    .find(|ip| *ip == IpAddr::V4(router_id))
                    .or_else(|| {
                        dev.neutral
                            .interfaces
                            .values()
                            .filter(|i| i.is_enabled() && i.vrf().unwrap_or(DEFAULT_VRF) == vrf)
                            .flat_map(NeutralInterface::ipv4_addresses)
                            .next()
                            .map(|p| IpAddr::V4(p.addr()))
                    })?;
                return Some((name.clone(), ip));
            }
        }
    }
    None
}

pub(super) fn verify_multihop_ospf_msdp_mlag(
    snapshot: &NetworkSnapshot,
    probe_dp: &Dataplane,
    filters: &mut ControlPlaneFilters,
    blocked_msdp_peers: &mut BTreeSet<(String, IpAddr)>,
    emit_reports: bool,
    obstructions: &mut Vec<AdjacencyObstructionReport>,
) {
    // OSPF virtual-links (`IP proto 89` unicast across transit area).
    for (node, dev) in snapshot.devices() {
        for proc in &dev.neutral.routing.ospf_processes {
            let Some(adv) = proc.advanced.as_deref() else {
                continue;
            };
            if adv.virtual_links.is_empty() {
                continue;
            }
            let Some(local_rid) = infer_ospf_router_id_for_process(&dev.neutral, proc) else {
                continue;
            };
            let Some((_, local_ip)) = find_ospf_router_endpoint(snapshot, &proc.vrf, local_rid)
            else {
                continue;
            };
            for vl in &adv.virtual_links {
                let Some((peer_node, peer_ip)) =
                    find_ospf_router_endpoint(snapshot, &proc.vrf, vl.peer_router_id)
                else {
                    continue;
                };
                if node >= &peer_node {
                    continue;
                }
                let flow = Flow {
                    src_ip: local_ip,
                    dst_ip: peer_ip,
                    ip_protocol: 89,
                    src_port: 0,
                    dst_port: 0,
                    icmp_type: 0,
                    icmp_code: 0,
                    tcp_flags: TcpFlags::default(),
                };
                let res = verify_control_plane_packet(
                    probe_dp,
                    node,
                    &proc.vrf,
                    Some(&peer_node),
                    flow,
                    64,
                    0,
                    false,
                    false,
                );
                if let Some(cause) = res.failure_cause {
                    filters.blocked_ospf_vlinks.insert((
                        node.clone(),
                        proc.vrf.clone(),
                        peer_node.clone(),
                    ));
                    filters.blocked_ospf_vlinks.insert((
                        peer_node.clone(),
                        proc.vrf.clone(),
                        node.clone(),
                    ));
                    if emit_reports {
                        obstructions.push(make_obstruction(
                            AdjacencyProtocol::Ospfv2,
                            node,
                            &proc.vrf,
                            None,
                            Some(local_ip),
                            Some(peer_node),
                            None,
                            Some(peer_ip),
                            cause,
                            format!("OSPF virtual-link unicast proto 89 blocked: {}", res.detail),
                            res.blame,
                            Some(flow),
                            res.traces,
                        ));
                    }
                }
            }
        }
    }

    // OSPF sham-links (`vendor_ext` `ospf_sham_link:<vrf>:<area>`).
    filters.ospf_sham_links.clear();
    let sham_cfgs = parse_configured_sham_links(snapshot);
    for sl in &sham_cfgs {
        let Some(peer) = sham_cfgs.iter().find(|o| {
            o.local_node != sl.local_node
                && o.vrf == sl.vrf
                && o.area == sl.area
                && o.local_ip == sl.remote_ip
                && o.remote_ip == sl.local_ip
        }) else {
            continue;
        };
        let flow = Flow {
            src_ip: sl.local_ip,
            dst_ip: sl.remote_ip,
            ip_protocol: 89,
            src_port: 0,
            dst_port: 0,
            icmp_type: 0,
            icmp_code: 0,
            tcp_flags: TcpFlags::default(),
        };
        let res = verify_control_plane_packet(
            probe_dp,
            &sl.local_node,
            &sl.vrf,
            Some(&peer.local_node),
            flow,
            64,
            0,
            false,
            false,
        );
        if let Some(cause) = res.failure_cause {
            if emit_reports && sl.local_node < peer.local_node {
                obstructions.push(make_obstruction(
                    AdjacencyProtocol::Ospfv2,
                    &sl.local_node,
                    &sl.vrf,
                    None,
                    Some(sl.local_ip),
                    Some(peer.local_node.clone()),
                    None,
                    Some(sl.remote_ip),
                    cause,
                    format!("OSPF sham-link proto 89 blocked: {}", res.detail),
                    res.blame,
                    Some(flow),
                    res.traces,
                ));
            }
        } else {
            let egress_iface = res
                .traces
                .first()
                .and_then(|t| t.hops.first())
                .and_then(hop_egress_iface)
                .unwrap_or_else(|| "Loopback0".to_string());
            filters.ospf_sham_links.push(OspfShamLinkSpec {
                local_node: sl.local_node.clone(),
                remote_node: peer.local_node.clone(),
                vrf: sl.vrf.clone(),
                area: sl.area,
                cost: sl.cost,
                egress_iface,
                peer_ip: sl.remote_ip,
            });
        }
    }

    // MSDP (`TCP/639`).
    for (node, dev) in snapshot.devices() {
        let Some(mcast) = dev.neutral.multicast() else {
            continue;
        };
        for (msdp_vrf, vrf_mcast) in &mcast.vrfs {
            let Some(ref msdp_cfg) = vrf_mcast.msdp else {
                continue;
            };
            for msdp in &msdp_cfg.peers {
                let Some(local_ip) = msdp.connect_source.as_deref().and_then(|ifn| {
                    dev.neutral
                        .interfaces
                        .get(ifn)
                        .filter(|i| i.is_enabled())
                        .and_then(|i| i.ipv4_addresses().first().map(|p| IpAddr::V4(p.addr())))
                }) else {
                    continue;
                };
                let peer_node = probe_dp
                    .topology()
                    .ip_owners
                    .owners_of(msdp_vrf, msdp.peer_ip)
                    .and_then(|s| s.iter().next().map(|ni| ni.node.clone()));
                let syn_flow = Flow {
                    src_ip: local_ip,
                    dst_ip: msdp.peer_ip,
                    ip_protocol: 6,
                    src_port: 49152,
                    dst_port: 639,
                    icmp_type: 0,
                    icmp_code: 0,
                    tcp_flags: TcpFlags::from_bits(TcpFlags::SYN),
                };
                let res = verify_control_plane_packet(
                    probe_dp,
                    node,
                    msdp_vrf,
                    peer_node.as_deref(),
                    syn_flow,
                    64,
                    0,
                    false,
                    false,
                );
                if let Some(cause) = res.failure_cause {
                    let node_has_links = probe_dp
                        .topology()
                        .layer3
                        .edges()
                        .iter()
                        .any(|e| e.node1.node == *node || e.node2.node == *node);
                    let peer_has_links = peer_node.as_deref().is_some_and(|pn| {
                        probe_dp
                            .topology()
                            .layer3
                            .edges()
                            .iter()
                            .any(|e| e.node1.node == pn || e.node2.node == pn)
                    });
                    if matches!(cause, ObstructionCause::NoUnderlayRoute)
                        && (!node_has_links || !peer_has_links)
                    {
                        continue;
                    }
                    blocked_msdp_peers.insert((node.clone(), msdp.peer_ip));
                    if emit_reports {
                        obstructions.push(make_obstruction(
                            AdjacencyProtocol::Msdp,
                            node,
                            msdp_vrf,
                            msdp.connect_source.clone(),
                            Some(local_ip),
                            peer_node,
                            None,
                            Some(msdp.peer_ip),
                            cause,
                            format!("MSDP TCP/639 peering blocked: {}", res.detail),
                            res.blame,
                            Some(syn_flow),
                            res.traces,
                        ));
                    }
                }
            }
        }
    }

    // MLAG keepalive (`UDP/3200`) when both peers configure `peer_address` + `local_interface` IPs.
    if emit_reports {
        for pair in &probe_dp.topology().mlag_pairs {
            let (Some(d1), Some(d2)) = (snapshot.device(&pair.node1), snapshot.device(&pair.node2))
            else {
                continue;
            };
            let (Some(m1), Some(m2)) = (d1.neutral.mlag(), d2.neutral.mlag()) else {
                continue;
            };
            let (Some(peer_ip1), Some(peer_ip2)) = (m1.peer_address, m2.peer_address) else {
                continue;
            };
            let vrf1 = m1
                .local_interface
                .as_deref()
                .and_then(|ifn| d1.neutral.interfaces.get(ifn))
                .and_then(|i| i.vrf())
                .unwrap_or(DEFAULT_VRF);
            let flow = Flow {
                src_ip: peer_ip2,
                dst_ip: peer_ip1,
                ip_protocol: 17,
                src_port: 3200,
                dst_port: 3200,
                icmp_type: 0,
                icmp_code: 0,
                tcp_flags: TcpFlags::default(),
            };
            let res = verify_control_plane_packet(
                probe_dp,
                &pair.node1,
                vrf1,
                Some(&pair.node2),
                flow,
                64,
                0,
                false,
                false,
            );
            if let Some(cause) = res.failure_cause {
                obstructions.push(make_obstruction(
                    AdjacencyProtocol::MlagKeepalive,
                    &pair.node1,
                    vrf1,
                    m1.local_interface.clone(),
                    Some(peer_ip2),
                    Some(pair.node2.clone()),
                    m2.local_interface.clone(),
                    Some(peer_ip1),
                    cause,
                    format!("MLAG peer-keepalive UDP/3200 blocked: {}", res.detail),
                    res.blame,
                    Some(flow),
                    res.traces,
                ));
            }
        }
    }
}

// ===========================================================================
// Stage 2: GRE/IPsec/SD-WAN Tunnel Verification & LDP/RSVP-TE Transport
// ===========================================================================

pub(super) struct Stage2TunnelOutcome {
    pub(super) active_tunnels: Vec<TunnelEdge>,
    pub(super) computed_tunnel_mtus: BTreeMap<(String, String), u32>,
    pub(super) active_sdwan: Vec<SdWanOverlayEdge>,
    pub(super) down_tunnel_causes: BTreeMap<(String, String), String>,
}

pub(super) fn verify_stage2_tunnels_and_mpls(
    base_snapshot: &NetworkSnapshot,
    probe_dp: &Dataplane,
    all_candidate_tunnels: &[TunnelEdge],
    all_candidate_sdwan: &[SdWanOverlayEdge],
    recursive_locked_down: &mut BTreeSet<(String, String)>,
    blocked_ldp_sessions: &mut BTreeSet<(String, String, String)>,
    blocked_rsvp_links: &mut BTreeSet<(String, String, String)>,
    emit_reports: bool,
    obstructions: &mut Vec<AdjacencyObstructionReport>,
) -> Stage2TunnelOutcome {
    let mut active_tunnels = Vec::new();
    let mut computed_tunnel_mtus = BTreeMap::new();
    let mut down_tunnel_causes: BTreeMap<(String, String), String> = BTreeMap::new();

    // Emit IPsec config/PSK mismatches captured by topology `down_ipsec_tunnels` (`synthesize_tunnel_edges` skips them).
    if emit_reports {
        for ep in &probe_dp.topology().down_ipsec_tunnels {
            if let Some(dev) = base_snapshot.device(&ep.node)
                && let Some(iface) = dev.neutral.interfaces.get(&ep.interface)
                && let Some(tun) = iface.tunnel.as_deref()
            {
                let reason =
                    "IPsec profile or pre-shared-key mismatch with remote endpoint".to_string();
                down_tunnel_causes.insert((ep.node.clone(), ep.interface.clone()), reason.clone());
                obstructions.push(make_obstruction(
                    AdjacencyProtocol::IpsecTunnel,
                    &ep.node,
                    iface.vrf().unwrap_or(DEFAULT_VRF),
                    Some(ep.interface.clone()),
                    tun.source_ip,
                    None,
                    None,
                    tun.destination_ip,
                    ObstructionCause::AuthMismatch,
                    reason,
                    Some(ObstructionBlame {
                        device: ep.node.clone(),
                        interface: Some(ep.interface.clone()),
                        vrf: Some(iface.vrf().unwrap_or(DEFAULT_VRF).to_string()),
                        rule_name: tun.ipsec_profile.clone(),
                        matched_line: None,
                    }),
                    None,
                    Vec::new(),
                ));
            }
        }
    }

    // Deduplicate undirected tunnel pairs `(min_ep, max_ep)` while inserting both directed TunnelEdges when UP.
    let mut checked_pairs: BTreeSet<(NodeInterface, NodeInterface)> = BTreeSet::new();
    for te in all_candidate_tunnels {
        let pair_key = if te.node1 <= te.node2 {
            (te.node1.clone(), te.node2.clone())
        } else {
            (te.node2.clone(), te.node1.clone())
        };
        if !checked_pairs.insert(pair_key) {
            continue;
        }
        let rev_edge = all_candidate_tunnels
            .iter()
            .find(|o| o.node1 == te.node2 && o.node2 == te.node1);

        let key1 = (te.node1.node.clone(), te.node1.interface.clone());
        let key2 = (te.node2.node.clone(), te.node2.interface.clone());
        let is_ipsec = base_snapshot
            .device(&te.node1.node)
            .and_then(|d| d.neutral.interfaces.get(&te.node1.interface))
            .and_then(|i| i.tunnel.as_deref())
            .is_some_and(|t| {
                t.ipsec_profile.is_some()
                    || t.pre_shared_key.is_some()
                    || matches!(
                        t.mode,
                        Some(
                            hier_config_ir::TunnelMode::IpsecIpv4
                                | hier_config_ir::TunnelMode::IpsecIpv6
                        )
                    )
            });
        let proto = if is_ipsec {
            AdjacencyProtocol::IpsecTunnel
        } else {
            AdjacencyProtocol::GreTunnel
        };

        let fvrf1 = resolve_tunnel_underlay_vrf(
            base_snapshot,
            &te.node1.node,
            &te.node1.interface,
            te.source_ip,
        );
        let fvrf2 = resolve_tunnel_underlay_vrf(
            base_snapshot,
            &te.node2.node,
            &te.node2.interface,
            te.destination_ip,
        );

        // 1. Recursive-Tunnel Loop Guard (`%TUN-5-RECURDOWN`):
        let self_ifaces1: BTreeSet<String> = BTreeSet::from([te.node1.interface.clone()]);
        let self_ifaces2: BTreeSet<String> = BTreeSet::from([te.node2.interface.clone()]);
        if recursive_locked_down.contains(&key1)
            || fib_resolves_via_interfaces(
                probe_dp,
                &te.node1.node,
                &fvrf1,
                te.destination_ip,
                &self_ifaces1,
            )
        {
            recursive_locked_down.insert(key1.clone());
            recursive_locked_down.insert(key2.clone());
            let msg = format!(
                "%TUN-5-RECURDOWN: {}[{}] destination {} recursively resolves through {}",
                te.node1.node, te.node1.interface, te.destination_ip, te.node1.interface
            );
            down_tunnel_causes.insert(key1, msg.clone());
            down_tunnel_causes.insert(key2, msg.clone());
            if emit_reports {
                obstructions.push(make_obstruction(
                    proto,
                    &te.node1.node,
                    &fvrf1,
                    Some(te.node1.interface.clone()),
                    Some(te.source_ip),
                    Some(te.node2.node.clone()),
                    Some(te.node2.interface.clone()),
                    Some(te.destination_ip),
                    ObstructionCause::TunnelRecursiveRoutingLoop {
                        tunnel_iface: te.node1.interface.clone(),
                    },
                    msg,
                    Some(ObstructionBlame {
                        device: te.node1.node.clone(),
                        interface: Some(te.node1.interface.clone()),
                        vrf: Some(fvrf1.clone()),
                        rule_name: None,
                        matched_line: None,
                    }),
                    None,
                    Vec::new(),
                ));
            }
            continue;
        }
        if recursive_locked_down.contains(&key2)
            || fib_resolves_via_interfaces(
                probe_dp,
                &te.node2.node,
                &fvrf2,
                te.source_ip,
                &self_ifaces2,
            )
        {
            recursive_locked_down.insert(key1.clone());
            recursive_locked_down.insert(key2.clone());
            let msg = format!(
                "%TUN-5-RECURDOWN: {}[{}] destination {} recursively resolves through {}",
                te.node2.node, te.node2.interface, te.source_ip, te.node2.interface
            );
            down_tunnel_causes.insert(key1, msg.clone());
            down_tunnel_causes.insert(key2, msg.clone());
            if emit_reports {
                obstructions.push(make_obstruction(
                    proto,
                    &te.node2.node,
                    &fvrf2,
                    Some(te.node2.interface.clone()),
                    Some(te.destination_ip),
                    Some(te.node1.node.clone()),
                    Some(te.node1.interface.clone()),
                    Some(te.source_ip),
                    ObstructionCause::TunnelRecursiveRoutingLoop {
                        tunnel_iface: te.node2.interface.clone(),
                    },
                    msg,
                    Some(ObstructionBlame {
                        device: te.node2.node.clone(),
                        interface: Some(te.node2.interface.clone()),
                        vrf: Some(fvrf2.clone()),
                        rule_name: None,
                        matched_line: None,
                    }),
                    None,
                    Vec::new(),
                ));
            }
            continue;
        }

        // 2. Underlay packet probes (IKE `UDP/500` + `ESP proto 50` for IPsec; `GRE proto 47` for GRE).
        let probes: Vec<(u8, u16, u16, bool)> = if is_ipsec {
            vec![(17, 500, 500, true), (50, 0, 0, false)]
        } else {
            vec![(47, 0, 0, false)]
        };
        let mut tunnel_fail: Option<TunnelProbeFailure> = None;
        let mut min_underlay_mtu = 1500u32;

        for (ip_proto, sp, dp_port, allow_natt_port) in probes {
            let fwd_flow = Flow {
                src_ip: te.source_ip,
                dst_ip: te.destination_ip,
                ip_protocol: ip_proto,
                src_port: sp,
                dst_port: dp_port,
                icmp_type: 0,
                icmp_code: 0,
                tcp_flags: TcpFlags::default(),
            };
            let mut fwd = verify_control_plane_packet(
                probe_dp,
                &te.node1.node,
                &fvrf1,
                Some(&te.node2.node),
                fwd_flow,
                64,
                0,
                false,
                allow_natt_port,
            );
            // IPsec NAT-T fallback: if UDP/500 or ESP/50 fails due to NAT or port filter, try UDP/4500!
            if is_ipsec && !fwd.any_permitted {
                let natt_flow = Flow {
                    ip_protocol: 17,
                    src_port: 4500,
                    dst_port: 4500,
                    ..fwd_flow
                };
                let natt_res = verify_control_plane_packet(
                    probe_dp,
                    &te.node1.node,
                    &fvrf1,
                    Some(&te.node2.node),
                    natt_flow,
                    64,
                    0,
                    false,
                    true,
                );
                if natt_res.any_permitted {
                    fwd = natt_res;
                }
            }
            if !fwd.any_permitted {
                tunnel_fail = Some((
                    true,
                    fwd.failure_cause
                        .unwrap_or(ObstructionCause::NoUnderlayRoute),
                    fwd.blame,
                    fwd.detail,
                    fwd_flow,
                    fwd.traces,
                ));
                break;
            }
            min_underlay_mtu = min_underlay_mtu.min(fwd.min_mtu_along_path);

            let rev_flow = Flow {
                src_ip: te.destination_ip,
                dst_ip: te.source_ip,
                ip_protocol: ip_proto,
                src_port: dp_port,
                dst_port: sp,
                icmp_type: 0,
                icmp_code: 0,
                tcp_flags: TcpFlags::default(),
            };
            let mut rev = verify_control_plane_packet(
                probe_dp,
                &te.node2.node,
                &fvrf2,
                Some(&te.node1.node),
                rev_flow,
                64,
                0,
                false,
                allow_natt_port,
            );
            if is_ipsec && !rev.any_permitted {
                let natt_rev = Flow {
                    ip_protocol: 17,
                    src_port: 4500,
                    dst_port: 4500,
                    ..rev_flow
                };
                let natt_rev_probe = verify_control_plane_packet(
                    probe_dp,
                    &te.node2.node,
                    &fvrf2,
                    Some(&te.node1.node),
                    natt_rev,
                    64,
                    0,
                    false,
                    true,
                );
                if natt_rev_probe.any_permitted {
                    rev = natt_rev_probe;
                }
            }
            if !rev.any_permitted {
                tunnel_fail = Some((
                    false,
                    rev.failure_cause
                        .unwrap_or(ObstructionCause::NoUnderlayRoute),
                    rev.blame,
                    rev.detail,
                    rev_flow,
                    rev.traces,
                ));
                break;
            }
            min_underlay_mtu = min_underlay_mtu.min(rev.min_mtu_along_path);
        }

        if let Some((is_fwd, cause, blame, det, fl, trs)) = tunnel_fail {
            down_tunnel_causes.insert(key1, det.clone());
            down_tunnel_causes.insert(key2, det.clone());
            if emit_reports {
                let (ln, lv, lif, lip, rn, rif, rip) = if is_fwd {
                    (
                        &te.node1.node,
                        &fvrf1,
                        Some(te.node1.interface.clone()),
                        Some(te.source_ip),
                        Some(te.node2.node.clone()),
                        Some(te.node2.interface.clone()),
                        Some(te.destination_ip),
                    )
                } else {
                    (
                        &te.node2.node,
                        &fvrf2,
                        Some(te.node2.interface.clone()),
                        Some(te.destination_ip),
                        Some(te.node1.node.clone()),
                        Some(te.node1.interface.clone()),
                        Some(te.source_ip),
                    )
                };
                obstructions.push(make_obstruction(
                    proto,
                    ln,
                    lv,
                    lif,
                    lip,
                    rn,
                    rif,
                    rip,
                    cause,
                    format!("tunnel underlay unreachable/blocked: {det}"),
                    blame,
                    Some(fl),
                    trs,
                ));
            }
        } else {
            // Tunnel verified UP! Compute encap-adjusted inner MTU!
            if let Some(d1) = base_snapshot.device(&te.node1.node)
                && let Some(if1) = d1.neutral.interfaces.get(&te.node1.interface)
            {
                let ovh = tunnel_encap_overhead_bytes(if1);
                computed_tunnel_mtus.insert(key1, min_underlay_mtu.saturating_sub(ovh).max(576));
            }
            if let Some(d2) = base_snapshot.device(&te.node2.node)
                && let Some(if2) = d2.neutral.interfaces.get(&te.node2.interface)
            {
                let ovh = tunnel_encap_overhead_bytes(if2);
                computed_tunnel_mtus.insert(key2, min_underlay_mtu.saturating_sub(ovh).max(576));
            }
            active_tunnels.push(te.clone());
            if let Some(rev) = rev_edge {
                active_tunnels.push(rev.clone());
            }
        }
    }
    active_tunnels.sort();
    active_tunnels.dedup();

    // 3. SD-WAN overlay edges (`UDP/4500` when both physical transport interfaces are wired in L3 underlay).
    let mut active_sdwan = Vec::new();
    for sde in all_candidate_sdwan {
        let wired_1 = !probe_dp
            .topology()
            .layer3
            .neighbors(&NodeInterface::new(sde.node1.clone(), sde.iface1.clone()))
            .is_empty();
        let wired_2 = !probe_dp
            .topology()
            .layer3
            .neighbors(&NodeInterface::new(sde.node2.clone(), sde.iface2.clone()))
            .is_empty();
        if !(wired_1 && wired_2) {
            // Abstract SD-WAN transport color cloud without modeled underlay ISP links -> keep active.
            active_sdwan.push(sde.clone());
            continue;
        }
        let if1_ip = base_snapshot
            .device(&sde.node1)
            .and_then(|d| d.neutral.interfaces.get(&sde.iface1))
            .filter(|i| i.is_enabled())
            .and_then(|i| {
                i.ipv4_addresses().first().map(|p| {
                    (
                        IpAddr::V4(p.addr()),
                        i.vrf().unwrap_or(DEFAULT_VRF).to_string(),
                    )
                })
            });
        let if2_ip = base_snapshot
            .device(&sde.node2)
            .and_then(|d| d.neutral.interfaces.get(&sde.iface2))
            .filter(|i| i.is_enabled())
            .and_then(|i| {
                i.ipv4_addresses().first().map(|p| {
                    (
                        IpAddr::V4(p.addr()),
                        i.vrf().unwrap_or(DEFAULT_VRF).to_string(),
                    )
                })
            });
        let Some(((ip1, vrf1), (ip2, _vrf2))) = if1_ip.zip(if2_ip) else {
            active_sdwan.push(sde.clone());
            continue;
        };
        let flow = Flow {
            src_ip: ip1,
            dst_ip: ip2,
            ip_protocol: 17,
            src_port: 4500,
            dst_port: 4500,
            icmp_type: 0,
            icmp_code: 0,
            tcp_flags: TcpFlags::default(),
        };
        let res = verify_control_plane_packet(
            probe_dp,
            &sde.node1,
            &vrf1,
            Some(&sde.node2),
            flow,
            64,
            0,
            false,
            true,
        );
        if res.any_permitted {
            active_sdwan.push(sde.clone());
        } else if emit_reports && sde.node1 < sde.node2 {
            obstructions.push(make_obstruction(
                AdjacencyProtocol::SdWanTunnel,
                &sde.node1,
                &vrf1,
                Some(sde.iface1.clone()),
                Some(ip1),
                Some(sde.node2.clone()),
                Some(sde.iface2.clone()),
                Some(ip2),
                res.failure_cause
                    .unwrap_or(ObstructionCause::NoUnderlayRoute),
                format!(
                    "SD-WAN color '{}' UDP/4500 tunnel blocked: {}",
                    sde.color, res.detail
                ),
                res.blame,
                Some(flow),
                res.traces,
            ));
        }
    }

    // 4. LDP (`UDP/646` hello + `Loopback0 <-> Loopback0` `TCP/646` transport) & RSVP-TE (`IP proto 46`).
    if snapshot_has_mpls(base_snapshot) {
        verify_mpls_ldp_and_rsvp(
            base_snapshot,
            probe_dp,
            blocked_ldp_sessions,
            blocked_rsvp_links,
            emit_reports,
            obstructions,
        );
    }

    Stage2TunnelOutcome {
        active_tunnels,
        computed_tunnel_mtus,
        active_sdwan,
        down_tunnel_causes,
    }
}

pub(super) fn verify_mpls_ldp_and_rsvp(
    snapshot: &NetworkSnapshot,
    probe_dp: &Dataplane,
    blocked_ldp_sessions: &mut BTreeSet<(String, String, String)>,
    blocked_rsvp_links: &mut BTreeSet<(String, String, String)>,
    emit_reports: bool,
    obstructions: &mut Vec<AdjacencyObstructionReport>,
) {
    let isis_adjs = compute_isis_adjacencies(snapshot, probe_dp.topology());
    let ted = TrafficEngineeringDb::from_snapshot(snapshot, probe_dp.topology(), &isis_adjs);
    let mut checked: BTreeSet<(String, String, String)> = BTreeSet::new();

    for (node, links) in &ted.links_by_node {
        for link in links {
            if node > &link.to {
                continue;
            }
            if !checked.insert((node.clone(), link.from_iface.clone(), link.to.clone())) {
                continue;
            }
            let (Some(d1), Some(d2)) = (snapshot.device(node), snapshot.device(&link.to)) else {
                continue;
            };
            let (Some(from_ip), Some(to_ip)) = (link.from_ip, link.to_ip) else {
                continue;
            };
            // LDP check (`UDP/646` link hello + `TCP/646` between LDP router-IDs / transport IPs).
            let rev_ldp = ted.links_by_node.get(&link.to).is_some_and(|rv| {
                rv.iter()
                    .any(|r| r.from_iface == link.to_iface && r.to == *node && r.ldp_enabled)
            });
            if link.ldp_enabled && rev_ldp {
                // Auth check (`vendor_ext.extra_attributes["ldp_password"]`)
                let pw1 = vendor_extra_attr(d1, "ldp_password");
                let pw2 = vendor_extra_attr(d2, "ldp_password");
                if pw1 != pw2 {
                    blocked_ldp_sessions.insert((
                        node.clone(),
                        link.from_iface.clone(),
                        link.to.clone(),
                    ));
                    if emit_reports {
                        obstructions.push(make_obstruction(
                            AdjacencyProtocol::Ldp,
                            node,
                            DEFAULT_VRF,
                            Some(link.from_iface.clone()),
                            Some(from_ip),
                            Some(link.to.clone()),
                            Some(link.to_iface.clone()),
                            Some(to_ip),
                            ObstructionCause::AuthMismatch,
                            "LDP MD5 authentication password mismatch".to_string(),
                            None,
                            None,
                            Vec::new(),
                        ));
                    }
                } else if let Some((_c, blame, det, fl, trs)) = eval_link_hello_pair(
                    probe_dp,
                    node,
                    &link.from_iface,
                    from_ip,
                    &link.to,
                    &link.to_iface,
                    to_ip,
                    DEFAULT_VRF,
                    17,
                    646,
                    646,
                    0,
                ) {
                    blocked_ldp_sessions.insert((
                        node.clone(),
                        link.from_iface.clone(),
                        link.to.clone(),
                    ));
                    if emit_reports {
                        obstructions.push(make_obstruction(
                            AdjacencyProtocol::Ldp,
                            node,
                            DEFAULT_VRF,
                            Some(link.from_iface.clone()),
                            Some(from_ip),
                            Some(link.to.clone()),
                            Some(link.to_iface.clone()),
                            Some(to_ip),
                            ObstructionCause::LdpSessionBlocked {
                                detail: det.clone(),
                            },
                            format!("LDP UDP/646 discovery hello blocked: {det}"),
                            blame,
                            Some(fl),
                            trs,
                        ));
                    }
                } else if let (Some(&rid1), Some(&rid2)) = (
                    ted.node_router_id.get(node),
                    ted.node_router_id.get(&link.to),
                ) {
                    // Verify TCP/646 transport session between LDP transport addresses!
                    let (initiator, init_ip, listener, list_ip) = if rid1 >= rid2 {
                        (node.as_str(), rid1, link.to.as_str(), rid2)
                    } else {
                        (link.to.as_str(), rid2, node.as_str(), rid1)
                    };
                    let syn_flow = Flow {
                        src_ip: init_ip,
                        dst_ip: list_ip,
                        ip_protocol: 6,
                        src_port: 49152,
                        dst_port: 646,
                        icmp_type: 0,
                        icmp_code: 0,
                        tcp_flags: TcpFlags::from_bits(TcpFlags::SYN),
                    };
                    let syn = verify_control_plane_packet(
                        probe_dp,
                        initiator,
                        DEFAULT_VRF,
                        Some(listener),
                        syn_flow,
                        64,
                        0,
                        false,
                        false,
                    );
                    let ack_flow = Flow {
                        src_ip: list_ip,
                        dst_ip: init_ip,
                        ip_protocol: 6,
                        src_port: 646,
                        dst_port: 49152,
                        icmp_type: 0,
                        icmp_code: 0,
                        tcp_flags: TcpFlags::from_bits(TcpFlags::SYN | TcpFlags::ACK),
                    };
                    let ack = verify_control_plane_packet(
                        probe_dp,
                        listener,
                        DEFAULT_VRF,
                        Some(initiator),
                        ack_flow,
                        64,
                        0,
                        false,
                        false,
                    );
                    if !syn.any_permitted || !ack.any_permitted {
                        blocked_ldp_sessions.insert((
                            node.clone(),
                            link.from_iface.clone(),
                            link.to.clone(),
                        ));
                        if emit_reports {
                            let (det, blame, fl, trs) = if syn.any_permitted {
                                (ack.detail, ack.blame, ack_flow, ack.traces)
                            } else {
                                (syn.detail, syn.blame, syn_flow, syn.traces)
                            };
                            obstructions.push(make_obstruction(
                                AdjacencyProtocol::Ldp,
                                initiator,
                                DEFAULT_VRF,
                                None,
                                Some(init_ip),
                                Some(listener.to_string()),
                                None,
                                Some(list_ip),
                                ObstructionCause::LdpSessionBlocked { detail: det.clone() },
                                format!("LDP TCP/646 transport session {init_ip} <-> {list_ip} blocked: {det}"),
                                blame,
                                Some(fl),
                                trs,
                            ));
                        }
                    }
                }
            }

            // RSVP-TE check (`IP proto 46`).
            if link.rsvp_enabled
                && let Some((cause, blame, det, fl, trs)) = eval_link_hello_pair(
                    probe_dp,
                    node,
                    &link.from_iface,
                    from_ip,
                    &link.to,
                    &link.to_iface,
                    to_ip,
                    DEFAULT_VRF,
                    46,
                    0,
                    0,
                    0,
                )
            {
                blocked_rsvp_links.insert((node.clone(), link.from_iface.clone(), link.to.clone()));
                if emit_reports {
                    obstructions.push(make_obstruction(
                        AdjacencyProtocol::RsvpTe,
                        node,
                        DEFAULT_VRF,
                        Some(link.from_iface.clone()),
                        Some(from_ip),
                        Some(link.to.clone()),
                        Some(link.to_iface.clone()),
                        Some(to_ip),
                        cause,
                        format!("RSVP-TE IP proto 46 blocked: {det}"),
                        blame,
                        Some(fl),
                        trs,
                    ));
                }
            }
        }
    }
}

// ===========================================================================
// Stage 3: Strict BGP / MP-BGP / EVPN / VXLAN Session Verifier
// ===========================================================================

pub(super) fn bgp_asn_compatible(
    local_bgp: &BgpProcess,
    local_nbr: &BgpNeighbor,
    peer_bgp: &BgpProcess,
    peer_nbr: &BgpNeighbor,
) -> bool {
    let Some(local_remote_as) = local_nbr.remote_as else {
        return true;
    };
    let Some(peer_remote_as) = peer_nbr.remote_as else {
        return true;
    };
    if let (Some(l_cid), Some(p_cid)) = (local_bgp.confederation_id, peer_bgp.confederation_id)
        && l_cid == p_cid
        && local_nbr.local_as.is_none()
        && peer_nbr.local_as.is_none()
        && local_remote_as == peer_bgp.local_as
        && peer_remote_as == local_bgp.local_as
        && (local_bgp.local_as == peer_bgp.local_as
            || (local_bgp.confederation_peers.contains(&peer_bgp.local_as)
                && peer_bgp.confederation_peers.contains(&local_bgp.local_as)))
    {
        return true;
    }
    if local_nbr.local_as.is_none()
        && peer_nbr.local_as.is_none()
        && local_remote_as == peer_bgp.local_as
        && peer_remote_as == local_bgp.local_as
    {
        return true;
    }
    let local_presented = local_nbr
        .local_as
        .or(local_bgp.confederation_id)
        .unwrap_or(local_bgp.local_as);
    let peer_presented = peer_nbr
        .local_as
        .or(peer_bgp.confederation_id)
        .unwrap_or(peer_bgp.local_as);
    local_remote_as == peer_presented && peer_remote_as == local_presented
}

pub(super) fn resolve_bgp_peer_device_and_nbr<'a>(
    snapshot: &'a NetworkSnapshot,
    topology: &'a SynthesizedTopology,
    local_node: &str,
    local_vrf: &str,
    local_bgp: &BgpProcess,
    local_nbr: &BgpNeighbor,
    local_ip: IpAddr,
    index: Option<&BgpVerificationIndex<'a>>,
) -> Option<(
    &'a str,
    &'a NeutralDeviceConfig,
    &'a BgpProcess,
    BgpNeighbor,
    Option<String>,
)> {
    let local_session_vrf = local_nbr.session_vrf.as_deref().unwrap_or(local_vrf);
    // Link-local fe80::%iface peer resolution over L3 / L1 topology!
    if let IpAddr::V6(v6) = local_nbr.peer_ip
        && crate::ipv6_routing::is_ipv6_link_local(v6)
    {
        for edge in topology.layer3.edges() {
            if edge.node1.node == local_node
                && edge.vrf == local_session_vrf
                && edge.ip2 == local_nbr.peer_ip
                && let Some(peer_dev) = snapshot.device(&edge.node2.node)
            {
                for pb in &peer_dev.neutral.routing.bgp_processes {
                    if pb.vrf == edge.vrf {
                        let found = if let Some(idx) = index {
                            idx.effective_nbrs
                                .get(&(edge.node2.node.as_str(), pb.vrf.as_str()))
                                .and_then(|v| v.iter().find(|n| n.peer_ip == edge.ip1).cloned())
                        } else {
                            collect_effective_neighbors_with_dynamic(
                                &edge.node2.node,
                                &peer_dev.neutral,
                                pb,
                                snapshot,
                            )
                            .into_iter()
                            .find(|n| n.peer_ip == edge.ip1)
                        };
                        if let Some(pn) = found {
                            return Some((
                                edge.node2.node.as_str(),
                                peer_dev,
                                pb,
                                pn,
                                Some(edge.node2.interface.clone()),
                            ));
                        }
                    }
                }
            }
        }
    }

    // O(1) indexed lookup when `BgpVerificationIndex` is available!
    if let Some(idx) = index {
        if let Some(owners) = idx.ip_to_owners.get(&local_nbr.peer_ip) {
            for same_vrf_pass in [true, false] {
                for &(peer_name, if_name, peer_vrf) in owners {
                    if peer_name == local_node || (peer_vrf == local_session_vrf) != same_vrf_pass {
                        continue;
                    }
                    let Some(peer_dev) = snapshot.device(peer_name) else {
                        continue;
                    };
                    for pb in &peer_dev.neutral.routing.bgp_processes {
                        if let Some(peer_nbrs) =
                            idx.effective_nbrs.get(&(peer_name, pb.vrf.as_str()))
                            && let Some(pn) = peer_nbrs.iter().find(|n| {
                                let pn_sess_vrf =
                                    n.session_vrf.as_deref().unwrap_or(pb.vrf.as_str());
                                pn_sess_vrf == peer_vrf
                                    && n.peer_ip == local_ip
                                    && bgp_asn_compatible(local_bgp, local_nbr, pb, n)
                            })
                        {
                            return Some((
                                peer_name,
                                peer_dev,
                                pb,
                                pn.clone(),
                                Some(if_name.to_string()),
                            ));
                        }
                    }
                }
            }
        }
        return None;
    }

    // Check direct L3 neighbors first, then same-VRF owners, then cross-VRF owners!
    for same_vrf_pass in [true, false] {
        for (peer_name, peer_dev) in snapshot.devices() {
            if peer_name == local_node {
                continue;
            }
            for (if_name, iface) in &peer_dev.neutral.interfaces {
                if !iface.is_enabled() {
                    continue;
                }
                let peer_vrf = iface.vrf().unwrap_or(DEFAULT_VRF);
                if (peer_vrf == local_session_vrf) != same_vrf_pass {
                    continue;
                }
                let owns = match local_nbr.peer_ip {
                    IpAddr::V4(v4) => iface.ipv4_addresses().iter().any(|p| p.addr() == v4),
                    IpAddr::V6(v6) => iface.ipv6_addresses().iter().any(|p| p.addr() == v6),
                };
                if !owns {
                    continue;
                }
                for pb in &peer_dev.neutral.routing.bgp_processes {
                    let peer_nbrs = collect_effective_neighbors_with_dynamic(
                        peer_name,
                        &peer_dev.neutral,
                        pb,
                        snapshot,
                    );
                    if let Some(pn) = peer_nbrs.into_iter().find(|n| {
                        let pn_sess_vrf = n.session_vrf.as_deref().unwrap_or(pb.vrf.as_str());
                        pn_sess_vrf == peer_vrf
                            && n.peer_ip == local_ip
                            && bgp_asn_compatible(local_bgp, local_nbr, pb, n)
                    }) {
                        return Some((peer_name.as_str(), peer_dev, pb, pn, Some(if_name.clone())));
                    }
                }
            }
        }
    }
    None
}

pub(super) fn find_local_bgp_source_ip(
    probe_dp: &Dataplane,
    local_node: &str,
    local_dev: &NeutralDeviceConfig,
    vrf: &str,
    nbr: &BgpNeighbor,
    index: Option<&BgpVerificationIndex<'_>>,
) -> (Option<IpAddr>, Option<String>) {
    if let Some(ip) = nbr.local_address {
        let if_name = local_dev
            .neutral
            .interfaces
            .iter()
            .find(|(_, i)| match ip {
                IpAddr::V4(v4) => i.ipv4_addresses().iter().any(|p| p.addr() == v4),
                IpAddr::V6(v6) => i.ipv6_addresses().iter().any(|p| p.addr() == v6),
            })
            .map(|(n, _)| n.clone());
        return (Some(ip), if_name);
    }
    if let Some(src_if) = &nbr.update_source {
        if let Some(iface) = local_dev.neutral.interfaces.get(src_if) {
            let ip = match nbr.peer_ip {
                IpAddr::V4(_) => iface.ipv4_addresses().first().map(|p| IpAddr::V4(p.addr())),
                IpAddr::V6(_) => iface.ipv6_addresses().first().map(|p| IpAddr::V6(p.addr())),
            };
            return (ip, Some(src_if.clone()));
        }
        return (None, Some(src_if.clone()));
    }
    // O(1) direct L3 edge lookup when indexed!
    if let Some(idx) = index
        && let Some(&(lip, lif, _, _)) = idx.direct_edge_src.get(&(local_node, vrf, nbr.peer_ip))
    {
        return (Some(lip), Some(lif.to_string()));
    }
    // Connected subnet match first (including down tunnels so we can blame parent tunnel!)
    for (if_name, iface) in &local_dev.neutral.interfaces {
        if iface.vrf().unwrap_or(DEFAULT_VRF) != vrf {
            continue;
        }
        match nbr.peer_ip {
            IpAddr::V4(pv4) => {
                if let Some(p) = iface
                    .ipv4_addresses()
                    .iter()
                    .find(|p| p.canonical().contains(pv4))
                {
                    return (Some(IpAddr::V4(p.addr())), Some(if_name.clone()));
                }
            }
            IpAddr::V6(pv6) => {
                if crate::ipv6_routing::is_ipv6_link_local(pv6) {
                    for edge in probe_dp.topology().layer3.edges() {
                        if edge.node1.node == local_node
                            && edge.node1.interface == *if_name
                            && edge.ip2 == nbr.peer_ip
                        {
                            return (Some(edge.ip1), Some(if_name.clone()));
                        }
                    }
                } else if let Some(p) = iface
                    .ipv6_addresses()
                    .iter()
                    .find(|p| p.canonical().contains(pv6))
                {
                    return (Some(IpAddr::V6(p.addr())), Some(if_name.clone()));
                }
            }
        }
    }
    // Recursive RIB-derived outgoing interface IP
    if let Some(rib) = probe_dp.vrf_rib(local_node, vrf)
        && let Some(ip) = resolve_local_bgp_ip(&local_dev.neutral, vrf, nbr, Some(rib))
    {
        return (Some(ip), None);
    }
    (None, None)
}

/// Evaluates full hardware-faithful BGP session bring-up between `(local_node, vrf)` and `peer_ip`.
#[must_use]
pub(crate) fn verify_bgp_session_internal(
    base_snapshot: &NetworkSnapshot,
    probe_dp: &Dataplane,
    local_node: &str,
    vrf: &str,
    peer_ip: IpAddr,
    hypothetical_remote: Option<(&str, u32)>,
    down_tunnel_causes: &BTreeMap<(String, String), String>,
) -> BgpSessionVerificationResult {
    verify_bgp_session_internal_with_index(
        base_snapshot,
        probe_dp,
        local_node,
        vrf,
        peer_ip,
        hypothetical_remote,
        down_tunnel_causes,
        None,
        None,
    )
}
