use super::tunnels::verify_multihop_ospf_msdp_mlag;
use super::{
    AdjacencyObstructionReport, AdjacencyProtocol, Arc, BTreeMap, BTreeSet, ControlPlaneFilters,
    DEFAULT_CONTROL_PLANE_DSCP_CS6, Dataplane, FhrpProtocol, FibAction, Flow, FlowDisposition,
    IpAddr, IpOwners, Layer3Topology, NetworkSnapshot, NeutralDeviceConfig, NeutralInterface,
    NodeInterface, ObstructionBlame, ObstructionCause, OspfShamLinkSpec, PacketProbeOutcome,
    ResidualLineIndex, SdWanOverlayEdge, StartLocation, SynthesizedTopology, TcpFlags, Trace,
    TraceHopStep, TracerouteEngine, TrackEvaluator, TunnelEdge,
    dev_has_direct_link_non_acl_hazards, eval_direct_link_ingress_acl, hop_egress_iface,
    hop_ingress_iface, isis_hello_padding_disabled, resolve_fhrp_active_owners_with_checks,
    resolve_isis_bfd_endpoint, resolve_isis_interface_binding, snapshot_has_fhrp,
    vendor_extra_attr, vendor_iface_kv,
};

pub(super) fn extract_trace_blame_and_cause(
    trace: &Trace,
    configured_ttl: u8,
    expected_dst_node: Option<&str>,
    _original_flow: Flow,
    allow_nat_port_rewrite: bool,
) -> (ObstructionCause, Option<ObstructionBlame>, String) {
    // 1. Check transit NAT 5-tuple mutation first!
    for hop in &trace.hops {
        for step in &hop.steps {
            match step {
                TraceHopStep::Transformed {
                    rule_name,
                    direction,
                    original_ip,
                    translated_ip,
                } if *original_ip != *translated_ip => {
                    return (
                        ObstructionCause::NatCorrupted5Tuple {
                            nat_node: hop.node.clone(),
                            rule_name: rule_name.clone(),
                        },
                        Some(ObstructionBlame {
                            device: hop.node.clone(),
                            interface: hop_egress_iface(hop).or_else(|| hop_ingress_iface(hop)),
                            vrf: Some(hop.vrf.clone()),
                            rule_name: Some(rule_name.clone()),
                            matched_line: None,
                        }),
                        format!(
                            "NAT ({direction:?}) rule '{rule_name}' on {} rewrote {} -> {}, corrupting peering 5-tuple",
                            hop.node, original_ip, translated_ip
                        ),
                    );
                }
                TraceHopStep::LoadBalanced {
                    virtual_server,
                    vip,
                    member_ip,
                    ..
                } if !allow_nat_port_rewrite => {
                    return (
                        ObstructionCause::NatCorrupted5Tuple {
                            nat_node: hop.node.clone(),
                            rule_name: virtual_server.clone(),
                        },
                        Some(ObstructionBlame {
                            device: hop.node.clone(),
                            interface: hop_ingress_iface(hop),
                            vrf: Some(hop.vrf.clone()),
                            rule_name: Some(virtual_server.clone()),
                            matched_line: None,
                        }),
                        format!(
                            "VIP '{virtual_server}' on {} rewrote {vip} -> {member_ip}, corrupting peering 5-tuple",
                            hop.node
                        ),
                    );
                }
                TraceHopStep::Nat64Translated { rule_name, .. } => {
                    return (
                        ObstructionCause::NatCorrupted5Tuple {
                            nat_node: hop.node.clone(),
                            rule_name: rule_name.clone(),
                        },
                        Some(ObstructionBlame {
                            device: hop.node.clone(),
                            interface: hop_ingress_iface(hop),
                            vrf: Some(hop.vrf.clone()),
                            rule_name: Some(rule_name.clone()),
                            matched_line: None,
                        }),
                        format!(
                            "NAT64 rule '{rule_name}' on {} translated peering packet",
                            hop.node
                        ),
                    );
                }
                _ => {}
            }
        }
    }

    // 2. Check CoPP / lo0 receive filter drop!
    for hop in trace.hops.iter().rev() {
        for step in &hop.steps {
            if let TraceHopStep::CoppOrLo0Evaluated {
                filter_name,
                permitted: false,
                matched_line,
            } = step
            {
                return (
                    ObstructionCause::BlockedByCoppOrLo0,
                    Some(ObstructionBlame {
                        device: hop.node.clone(),
                        interface: hop_ingress_iface(hop),
                        vrf: Some(hop.vrf.clone()),
                        rule_name: Some(filter_name.clone()),
                        matched_line: *matched_line,
                    }),
                    format!(
                        "control-plane / lo0 receive filter '{filter_name}' on {} denied packet",
                        hop.node
                    ),
                );
            }
        }
    }

    // 3. Check zone-pair firewall drop!
    for hop in trace.hops.iter().rev() {
        for step in &hop.steps {
            if let TraceHopStep::DeniedByZonePolicy {
                src_zone,
                dst_zone,
                rule_name,
            } = step
            {
                return (
                    ObstructionCause::BlockedByZonePolicy,
                    Some(ObstructionBlame {
                        device: hop.node.clone(),
                        interface: hop_egress_iface(hop).or_else(|| hop_ingress_iface(hop)),
                        vrf: Some(hop.vrf.clone()),
                        rule_name: rule_name.clone(),
                        matched_line: None,
                    }),
                    format!(
                        "zone-pair {src_zone} -> {dst_zone} on {} denied packet (rule: {})",
                        hop.node,
                        rule_name.as_deref().unwrap_or("default-deny")
                    ),
                );
            }
        }
    }

    // 4. Check ingress / egress interface ACL drops!
    for hop in trace.hops.iter().rev() {
        for step in &hop.steps {
            match step {
                TraceHopStep::DeniedByIngressAcl {
                    acl_name,
                    matched_line,
                } => {
                    let iface = hop_ingress_iface(hop);
                    return (
                        ObstructionCause::BlockedByAcl,
                        Some(ObstructionBlame {
                            device: hop.node.clone(),
                            interface: iface.clone(),
                            vrf: Some(hop.vrf.clone()),
                            rule_name: Some(acl_name.clone()),
                            matched_line: *matched_line,
                        }),
                        format!(
                            "ingress ACL '{acl_name}' on {}[{}] denied packet",
                            hop.node,
                            iface.as_deref().unwrap_or("in")
                        ),
                    );
                }
                TraceHopStep::DeniedByEgressAcl {
                    acl_name,
                    matched_line,
                } => {
                    let iface = hop_egress_iface(hop);
                    return (
                        ObstructionCause::BlockedByAcl,
                        Some(ObstructionBlame {
                            device: hop.node.clone(),
                            interface: iface.clone(),
                            vrf: Some(hop.vrf.clone()),
                            rule_name: Some(acl_name.clone()),
                            matched_line: *matched_line,
                        }),
                        format!(
                            "egress ACL '{acl_name}' on {}[{}] denied packet",
                            hop.node,
                            iface.as_deref().unwrap_or("out")
                        ),
                    );
                }
                TraceHopStep::MtuExceeded {
                    interface,
                    packet_size_bytes,
                    encap_overhead_bytes,
                    effective_mtu,
                    ..
                } => {
                    let total_sz = packet_size_bytes.saturating_add(*encap_overhead_bytes);
                    return (
                        ObstructionCause::MtuMismatch {
                            local_mtu: total_sz,
                            remote_mtu: *effective_mtu,
                        },
                        Some(ObstructionBlame {
                            device: hop.node.clone(),
                            interface: Some(interface.clone()),
                            vrf: Some(hop.vrf.clone()),
                            rule_name: None,
                            matched_line: None,
                        }),
                        format!(
                            "packet size {total_sz}B exceeds MTU {effective_mtu}B on {}[{interface}]",
                            hop.node
                        ),
                    );
                }
                _ => {}
            }
        }
    }

    // 5. Remaining dispositions (TTL, NullRouted, NoRoute, wrong receiver).
    let last_hop = trace.hops.last();
    let blame_dev = last_hop.map_or_else(String::new, |h| h.node.clone());
    let blame_vrf = last_hop.map(|h| h.vrf.clone());
    match trace.disposition {
        FlowDisposition::TtlExceeded => {
            let hops = u8::try_from(trace.hops.len())
                .unwrap_or(u8::MAX)
                .max(configured_ttl.saturating_add(1));
            (
                ObstructionCause::TtlExceededMultihop {
                    configured_ttl,
                    required_hops: hops,
                },
                Some(ObstructionBlame {
                    device: blame_dev.clone(),
                    interface: last_hop.and_then(hop_ingress_iface),
                    vrf: blame_vrf,
                    rule_name: None,
                    matched_line: None,
                }),
                format!("TTL {configured_ttl} expired at {blame_dev} before reaching destination"),
            )
        }
        FlowDisposition::NullRouted => (
            ObstructionCause::NullRouted,
            Some(ObstructionBlame {
                device: blame_dev.clone(),
                interface: None,
                vrf: blame_vrf,
                rule_name: None,
                matched_line: None,
            }),
            format!("matched Null0 / discard route on {blame_dev}"),
        ),
        FlowDisposition::Accepted => {
            if let Some(exp) = expected_dst_node
                && last_hop.is_some_and(|h| h.node != exp)
            {
                return (
                    ObstructionCause::NoUnderlayRoute,
                    Some(ObstructionBlame {
                        device: blame_dev.clone(),
                        interface: None,
                        vrf: blame_vrf,
                        rule_name: None,
                        matched_line: None,
                    }),
                    format!("packet accepted on {blame_dev} instead of expected peer {exp}"),
                );
            }
            (
                ObstructionCause::NoUnderlayRoute,
                None,
                "control-plane packet did not complete".to_string(),
            )
        }
        other => (
            ObstructionCause::NoUnderlayRoute,
            (!blame_dev.is_empty()).then_some(ObstructionBlame {
                device: blame_dev.clone(),
                interface: last_hop.and_then(hop_egress_iface),
                vrf: blame_vrf,
                rule_name: None,
                matched_line: None,
            }),
            format!("underlay disposition {other:?} at {blame_dev}"),
        ),
    }
}

pub(super) fn find_unlinked_peer_ingress_interface<'a>(
    probe_dp: &Dataplane,
    src_node: &str,
    expected_dst_node: Option<&'a str>,
    dst_ip: IpAddr,
    traces: &[Trace],
) -> Option<(&'a str, String)> {
    if probe_dp.snapshot().raw_layer1().is_some() || traces.len() != 1 || traces[0].hops.len() != 1
    {
        return None;
    }
    if !matches!(
        traces[0].disposition,
        FlowDisposition::DeliveredToSubnet | FlowDisposition::NeighborUnreachable
    ) {
        return None;
    }
    let exp_node = expected_dst_node?;
    let eg_if = hop_egress_iface(&traces[0].hops[0])?;
    if !probe_dp
        .topology()
        .layer3
        .neighbors(&NodeInterface::new(src_node, &eg_if))
        .is_empty()
    {
        return None;
    }
    let exp_dev = probe_dp.snapshot().device(exp_node)?;
    exp_dev
        .neutral
        .interfaces
        .iter()
        .find(|(if_name, iface)| {
            iface.is_enabled()
                && match dst_ip {
                    IpAddr::V4(v4) => iface.ipv4_addresses().iter().any(|p| p.addr() == v4),
                    IpAddr::V6(v6) => iface.ipv6_addresses().iter().any(|p| p.addr() == v6),
                }
                && probe_dp
                    .topology()
                    .layer3
                    .neighbors(&NodeInterface::new(exp_node, if_name.as_str()))
                    .is_empty()
        })
        .map(|(dst_if, _)| (exp_node, dst_if.clone()))
}

pub(super) fn verify_control_plane_packet(
    probe_dp: &Dataplane,
    src_node: &str,
    src_vrf: &str,
    expected_dst_node: Option<&str>,
    flow: Flow,
    initial_ttl: u8,
    packet_size_bytes: u32,
    df_bit: bool,
    allow_nat_port_rewrite: bool,
) -> PacketProbeOutcome {
    let meta = crate::linux_tc::PacketMeta {
        dscp: DEFAULT_CONTROL_PLANE_DSCP_CS6,
        ttl: Some(initial_ttl),
        ..crate::linux_tc::PacketMeta::default()
    };

    // Optional local-output ACL on originating router (`vendor_ext.extra_attributes["local_output_ipv4_acl"]`).
    if let Some(src_dev) = probe_dp.snapshot().device(src_node) {
        let local_out_key = if flow.src_ip.is_ipv6() {
            "local_output_ipv6_acl"
        } else {
            "local_output_ipv4_acl"
        };
        if let Some(acl_name) = vendor_extra_attr(src_dev, local_out_key) {
            let denied = if flow.src_ip.is_ipv6() {
                src_dev
                    .neutral
                    .ipv6_acls()
                    .and_then(|m| m.get(acl_name))
                    .map(|acl| {
                        crate::acl::test_ipv6_filter_full(
                            Some(&src_dev.neutral),
                            acl,
                            flow,
                            meta,
                            None,
                            None,
                        )
                    })
            } else {
                src_dev
                    .neutral
                    .ipv4_acls()
                    .and_then(|m| m.get(acl_name))
                    .map(|acl| {
                        crate::acl::test_filter_full(
                            Some(&src_dev.neutral),
                            acl,
                            flow,
                            meta,
                            None,
                            None,
                        )
                    })
            };
            if let Some(res) = denied
                && res.action == hier_config_ir::AclAction::Deny
            {
                return PacketProbeOutcome {
                    all_permitted: false,
                    any_permitted: false,
                    permitted_branches: 0,
                    total_branches: 1,
                    max_hops: 0,
                    min_mtu_along_path: 1500,
                    failure_cause: Some(ObstructionCause::BlockedByAcl),
                    blame: Some(ObstructionBlame {
                        device: src_node.to_string(),
                        interface: None,
                        vrf: Some(src_vrf.to_string()),
                        rule_name: Some(acl_name.to_string()),
                        matched_line: res.matched_line,
                    }),
                    detail: format!(
                        "local-output ACL '{acl_name}' on {src_node} denied originated control-plane packet"
                    ),
                    traces: Vec::new(),
                    witness_meta: Some(meta),
                };
            }
        }
    }

    let mut eng = TracerouteEngine::new(probe_dp).with_router_originated_control_plane(true);
    if packet_size_bytes > 0 {
        eng = eng.with_packet_size(packet_size_bytes, df_bit);
    }
    let start = StartLocation::NodeVrf {
        node: src_node.to_string(),
        vrf: src_vrf.to_string(),
    };
    let mut traces = eng.trace_with_meta(&start, flow, meta);
    // When `raw_layer1` is absent and an overlapping cross-VRF subnet suppressed L3 edge
    // synthesis on both endpoints (e.g. a PE reusing 11.1.1.1/24 across two customer VRFs),
    // deliver directly into the expected peer's matching connected interface while still
    // enforcing all inbound interface ACL, zone firewall, NAT, and CoPP/lo0 filters.
    if let Some((exp_node, dst_if)) = find_unlinked_peer_ingress_interface(
        probe_dp,
        src_node,
        expected_dst_node,
        flow.dst_ip,
        &traces,
    ) {
        let enter = StartLocation::Interface {
            node: exp_node.to_string(),
            interface: dst_if,
        };
        let mut enter_traces = eng.trace_with_meta(&enter, flow, meta);
        if let Some(mut et) = enter_traces.pop() {
            traces[0].hops.append(&mut et.hops);
            traces[0].disposition = et.disposition;
        }
    }
    let total_branches = traces.len();
    let mut permitted_branches = 0usize;
    let mut max_hops = 0u8;
    let mut min_mtu = u32::MAX;
    let mut first_fail: Option<(ObstructionCause, Option<ObstructionBlame>, String)> = None;

    for tr in &traces {
        let l3_hops = tr
            .hops
            .iter()
            .filter(|h| {
                !h.steps
                    .iter()
                    .any(|s| matches!(s, TraceHopStep::TransparentNfvBridge { .. }))
            })
            .count();
        let hops = u8::try_from(l3_hops.saturating_sub(1)).unwrap_or(u8::MAX);
        max_hops = max_hops.max(hops);

        for h in &tr.hops {
            if let Some(eg_if) = hop_egress_iface(h)
                && let Some(dev) = probe_dp.snapshot().device(&h.node)
            {
                let mtu = hier_config_ir::effective_mtu(dev, &eg_if).mtu;
                min_mtu = min_mtu.min(mtu);
            }
        }

        let reaches_dst = tr.disposition == FlowDisposition::Accepted
            && expected_dst_node.is_none_or(|exp| tr.hops.last().is_some_and(|h| h.node == exp));
        let (cause, blame, detail) = extract_trace_blame_and_cause(
            tr,
            initial_ttl,
            expected_dst_node,
            flow,
            allow_nat_port_rewrite,
        );
        let nat_corrupted = matches!(cause, ObstructionCause::NatCorrupted5Tuple { .. });
        if reaches_dst && !nat_corrupted {
            permitted_branches += 1;
        } else if first_fail.is_none() {
            first_fail = Some((cause, blame, detail));
        }
    }

    if min_mtu == u32::MAX {
        min_mtu = 1500;
    }

    let all_permitted = total_branches > 0 && permitted_branches == total_branches;
    let any_permitted = permitted_branches > 0;
    let (failure_cause, blame, detail) = if all_permitted {
        (None, None, "all branches delivered cleanly".to_string())
    } else if any_permitted {
        let (_, b, d) = first_fail.unwrap_or_else(|| {
            (
                ObstructionCause::BlockedByAcl,
                None,
                "ECMP branch blocked".to_string(),
            )
        });
        (
            Some(ObstructionCause::HalfEcmpBlocked {
                permitted_branches,
                total_branches,
            }),
            b,
            format!(
                "partial ECMP blackhole ({permitted_branches}/{total_branches} branches permitted): {d}"
            ),
        )
    } else if let Some((c, b, d)) = first_fail {
        (Some(c), b, d)
    } else {
        (
            Some(ObstructionCause::NoUnderlayRoute),
            None,
            "no route found".to_string(),
        )
    };

    PacketProbeOutcome {
        all_permitted,
        any_permitted,
        permitted_branches,
        total_branches,
        max_hops,
        min_mtu_along_path: min_mtu,
        failure_cause,
        blame,
        detail,
        traces,
        witness_meta: Some(meta),
    }
}

pub(super) fn make_obstruction(
    protocol: AdjacencyProtocol,
    local_node: &str,
    vrf: &str,
    local_interface: Option<String>,
    local_ip: Option<IpAddr>,
    remote_node: Option<String>,
    remote_interface: Option<String>,
    remote_ip: Option<IpAddr>,
    cause: ObstructionCause,
    summary: String,
    blame: Option<ObstructionBlame>,
    witness_flow: Option<Flow>,
    witness_traces: Vec<Trace>,
) -> AdjacencyObstructionReport {
    let cause_code = cause.cause_code(protocol).to_string();
    let witness_meta = witness_flow.map(|_| crate::linux_tc::PacketMeta {
        dscp: DEFAULT_CONTROL_PLANE_DSCP_CS6,
        ..crate::linux_tc::PacketMeta::default()
    });
    AdjacencyObstructionReport {
        protocol,
        local_node: local_node.to_string(),
        vrf: vrf.to_string(),
        local_interface,
        local_ip,
        remote_node,
        remote_interface,
        remote_ip,
        cause,
        cause_code,
        summary,
        blame,
        witness_flow,
        witness_meta,
        witness_traces,
    }
}

// ===========================================================================
// Recursive-Tunnel Detection (`%TUN-5-RECURDOWN`) & Epoch Snapshot Synthesis
// ===========================================================================

pub(super) fn fib_resolves_via_interfaces(
    dp: &Dataplane,
    node: &str,
    vrf: &str,
    dst_ip: IpAddr,
    forbidden_ifaces: &BTreeSet<String>,
) -> bool {
    let mut visited_vrfs = BTreeSet::new();
    let mut cur_vrf = vrf.to_string();
    for _ in 0..8 {
        if !visited_vrfs.insert(cur_vrf.clone()) {
            break;
        }
        let Some(fib) = dp.vrf_fib(node, &cur_vrf) else {
            return false;
        };
        let Some(actions) = fib.lookup(dst_ip) else {
            return false;
        };
        let mut next_vrf_target = None;
        for act in actions {
            match act {
                FibAction::Forward { egress_iface, .. }
                | FibAction::DeliverToSubnet {
                    iface: egress_iface,
                } => {
                    if forbidden_ifaces.contains(egress_iface) {
                        return true;
                    }
                }
                FibAction::NextVrf(nv) => {
                    next_vrf_target = Some(nv.clone());
                }
                FibAction::Accept | FibAction::DropNullRoute => {}
            }
        }
        if let Some(nv) = next_vrf_target {
            cur_vrf = nv;
        } else {
            break;
        }
    }
    false
}

pub(super) fn collect_managed_tunnel_interfaces(
    snapshot: &NetworkSnapshot,
) -> BTreeSet<(String, String)> {
    if snapshot.devices().len() <= 1 {
        return BTreeSet::new();
    }
    let mut set = BTreeSet::new();
    for (node, dev) in snapshot.devices() {
        for (if_name, iface) in &dev.neutral.interfaces {
            if iface.is_enabled()
                && iface
                    .tunnel
                    .as_ref()
                    .and_then(|t| t.destination_ip)
                    .is_some()
            {
                set.insert((node.clone(), if_name.clone()));
            }
        }
    }
    set
}

/// Lightweight per-epoch interface overlay capturing operationally down tunnels
/// and dynamic encap-derived tunnel MTUs without cloning `NetworkSnapshot` when
/// empty or unchanged across epochs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct EpochOverlayView {
    pub(crate) down_tunnels: BTreeSet<(String, String)>,
    pub(crate) computed_mtus: BTreeMap<(String, String), u32>,
}

impl EpochOverlayView {
    pub(crate) fn from_epoch_state(
        managed_tunnels: &BTreeSet<(String, String)>,
        active_tunnel_edges: &[TunnelEdge],
        computed_tunnel_mtus: &BTreeMap<(String, String), u32>,
    ) -> Self {
        let active_tun_ifaces: BTreeSet<(&str, &str)> = active_tunnel_edges
            .iter()
            .flat_map(|te| {
                [
                    (te.node1.node.as_str(), te.node1.interface.as_str()),
                    (te.node2.node.as_str(), te.node2.interface.as_str()),
                ]
            })
            .collect();
        let down_tunnels = managed_tunnels
            .iter()
            .filter(|(n, i)| !active_tun_ifaces.contains(&(n.as_str(), i.as_str())))
            .cloned()
            .collect();
        Self {
            down_tunnels,
            computed_mtus: computed_tunnel_mtus.clone(),
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.down_tunnels.is_empty() && self.computed_mtus.is_empty()
    }

    #[cfg(test)]
    pub(crate) fn is_iface_down(&self, node: &str, iface: &str) -> bool {
        self.down_tunnels
            .contains(&(node.to_string(), iface.to_string()))
    }

    #[cfg(test)]
    pub(crate) fn effective_mtu(
        &self,
        node: &str,
        iface: &str,
        base_mtu: Option<u32>,
    ) -> Option<u32> {
        base_mtu.or_else(|| {
            self.computed_mtus
                .get(&(node.to_string(), iface.to_string()))
                .copied()
        })
    }

    /// Materializes an `Arc<NetworkSnapshot>` with overlay overrides applied,
    /// returning `Arc::clone(base)` with zero cloning when `self.is_empty()`.
    pub(crate) fn apply_to_snapshot(&self, base: &Arc<NetworkSnapshot>) -> Arc<NetworkSnapshot> {
        if self.is_empty() {
            return Arc::clone(base);
        }
        let mut cloned = (**base).clone();
        for (node, if_name) in &self.down_tunnels {
            if let Some(iface) = cloned
                .devices_mut()
                .get_mut(node)
                .and_then(|dev| dev.neutral.interfaces.get_mut(if_name))
            {
                iface.enabled = Some(false);
            }
        }
        for ((node, if_name), &mtu) in &self.computed_mtus {
            if !self.down_tunnels.contains(&(node.clone(), if_name.clone()))
                && let Some(iface) = cloned
                    .devices_mut()
                    .get_mut(node)
                    .and_then(|dev| dev.neutral.interfaces.get_mut(if_name))
                && iface.mtu.is_none()
            {
                iface.mtu = Some(mtu);
            }
        }
        Arc::new(cloned)
    }
}

pub(super) struct CachedEpochOverlay {
    pub(super) overlay: EpochOverlayView,
    pub(super) active_tunnels: Vec<TunnelEdge>,
    pub(super) active_sdwan: Vec<SdWanOverlayEdge>,
    pub(super) epoch_snap: Arc<NetworkSnapshot>,
    pub(super) epoch_topo: Arc<SynthesizedTopology>,
    pub(super) split_brains: Vec<hier_config_topology::FhrpSplitBrainRecord>,
}

#[allow(clippy::too_many_arguments)]
pub(super) fn build_epoch_snapshot_and_topology(
    base_snapshot: &Arc<NetworkSnapshot>,
    base_topo: &Arc<SynthesizedTopology>,
    managed_tunnels: &BTreeSet<(String, String)>,
    active_tunnel_edges: &[TunnelEdge],
    computed_tunnel_mtus: &BTreeMap<(String, String), u32>,
    active_sdwan_edges: &[SdWanOverlayEdge],
    tracks: &TrackEvaluator,
    cached: &mut Option<CachedEpochOverlay>,
    fhrp_hello_check: impl Fn(&NodeInterface, &NodeInterface, FhrpProtocol, IpAddr) -> Option<String>,
) -> (
    Arc<NetworkSnapshot>,
    Arc<SynthesizedTopology>,
    Vec<hier_config_topology::FhrpSplitBrainRecord>,
) {
    // O(1) fast path when there are no tunnels, no changed SD-WAN overlay edges, and no FHRP split-brains.
    let no_tunnel_or_sdwan_change = managed_tunnels.is_empty()
        && active_tunnel_edges.is_empty()
        && base_topo.tunnel_edges.is_empty()
        && computed_tunnel_mtus.is_empty()
        && active_sdwan_edges.len() == base_topo.sdwan_overlay_edges.len();
    if no_tunnel_or_sdwan_change && !snapshot_has_fhrp(base_snapshot) {
        return (Arc::clone(base_snapshot), Arc::clone(base_topo), Vec::new());
    }

    let overlay = EpochOverlayView::from_epoch_state(
        managed_tunnels,
        active_tunnel_edges,
        computed_tunnel_mtus,
    );
    if let Some(hit) = cached.as_ref()
        && hit.overlay == overlay
        && hit.active_tunnels == active_tunnel_edges
        && hit.active_sdwan == active_sdwan_edges
    {
        return (
            Arc::clone(&hit.epoch_snap),
            Arc::clone(&hit.epoch_topo),
            hit.split_brains.clone(),
        );
    }

    let epoch_snap = overlay.apply_to_snapshot(base_snapshot);

    let (fhrp_active, split_brains) = resolve_fhrp_active_owners_with_checks(
        &epoch_snap,
        &base_topo.layer2,
        |_node, tid| tracks.is_override_down(tid),
        fhrp_hello_check,
    );

    // If no tunnels/SD-WAN changed and no FHRP split-brains occurred (and no track overrides are active),
    // `base_topo` already has the exact Layer3Topology and IpOwners — skip redundant re-synthesis!
    let epoch_topo =
        if no_tunnel_or_sdwan_change && split_brains.is_empty() && !tracks.has_overrides() {
            Arc::clone(base_topo)
        } else {
            let layer3 = Layer3Topology::synthesize_with_tunnels(
                &epoch_snap,
                &base_topo.layer2,
                active_tunnel_edges,
            );
            let ip_owners = IpOwners::synthesize_with_tunnels_and_fhrp(
                &epoch_snap,
                active_tunnel_edges,
                fhrp_active,
            );
            let mut topo = (**base_topo).clone();
            topo.layer3 = layer3;
            topo.ip_owners = ip_owners;
            topo.tunnel_edges = active_tunnel_edges.to_vec();
            topo.sdwan_overlay_edges = active_sdwan_edges.to_vec();
            Arc::new(topo)
        };

    *cached = Some(CachedEpochOverlay {
        overlay,
        active_tunnels: active_tunnel_edges.to_vec(),
        active_sdwan: active_sdwan_edges.to_vec(),
        epoch_snap: Arc::clone(&epoch_snap),
        epoch_topo: Arc::clone(&epoch_topo),
        split_brains: split_brains.clone(),
    });
    (epoch_snap, epoch_topo, split_brains)
}

// ===========================================================================
// Stage 1: Link & Tunnel IGPs, BFD, FHRP, PIM/MSDP & MLAG Keepalive
// ===========================================================================

pub(super) type LinkHelloFailure = (
    ObstructionCause,
    Option<ObstructionBlame>,
    String,
    Flow,
    Vec<Trace>,
);

pub(super) type TunnelProbeFailure = (
    bool,
    ObstructionCause,
    Option<ObstructionBlame>,
    String,
    Flow,
    Vec<Trace>,
);

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct EpochStateDigest {
    pub(super) active_tunnels: Vec<TunnelEdge>,
    pub(super) computed_tunnel_mtus: BTreeMap<(String, String), u32>,
    pub(super) active_sdwan: Vec<SdWanOverlayEdge>,
    pub(super) blocked_igp_links: BTreeSet<(String, String, String)>,
    pub(super) blocked_ospfv3_links: BTreeSet<(String, String, String)>,
    pub(super) blocked_ospf_vlinks: BTreeSet<(String, String, String)>,
    pub(super) ospf_sham_links: Vec<OspfShamLinkSpec>,
    pub(super) blocked_bgp_sessions: BTreeSet<(String, String, IpAddr)>,
    pub(super) blocked_vxlan_vteps: BTreeSet<(String, IpAddr, u32)>,
    pub(super) blocked_ldp_sessions: BTreeSet<(String, String, String)>,
    pub(super) blocked_rsvp_links: BTreeSet<(String, String, String)>,
    pub(super) blocked_pim_ifaces: BTreeSet<(String, String)>,
    pub(super) blocked_msdp_peers: BTreeSet<(String, IpAddr)>,
    pub(super) final_split_brains: Vec<hier_config_topology::FhrpSplitBrainRecord>,
}

pub(super) fn build_epoch_cycle_report(
    cycle_states: &[EpochStateDigest],
    cycle_length: usize,
) -> crate::control_plane::EpochCycleReport {
    let mut tunnel_counts: BTreeMap<(String, String), usize> = BTreeMap::new();
    let mut bgp_counts: BTreeMap<(String, String, IpAddr), usize> = BTreeMap::new();
    let n = cycle_states.len();
    for state in cycle_states {
        let mut seen_tunnels: BTreeSet<(String, String)> = BTreeSet::new();
        for te in &state.active_tunnels {
            seen_tunnels.insert((te.node1.node.clone(), te.node1.interface.clone()));
            seen_tunnels.insert((te.node2.node.clone(), te.node2.interface.clone()));
        }
        for key in seen_tunnels {
            *tunnel_counts.entry(key).or_insert(0) += 1;
        }
        for sess in &state.blocked_bgp_sessions {
            *bgp_counts.entry(sess.clone()).or_insert(0) += 1;
        }
    }
    let flapping_tunnels: Vec<(String, String)> = tunnel_counts
        .into_iter()
        .filter(|&(_, count)| count > 0 && count < n)
        .map(|(k, _)| k)
        .collect();
    let flapping_bgp_sessions: Vec<(String, String, IpAddr)> = bgp_counts
        .into_iter()
        .filter(|&(_, count)| count > 0 && count < n)
        .map(|(k, _)| k)
        .collect();
    crate::control_plane::EpochCycleReport {
        cycle_length,
        flapping_tunnels,
        flapping_bgp_sessions,
    }
}

pub(super) fn eval_link_hello_pair(
    probe_dp: &Dataplane,
    n1: &str,
    if1: &str,
    ip1: IpAddr,
    n2: &str,
    if2: &str,
    ip2: IpAddr,
    vrf: &str,
    ip_protocol: u8,
    src_port: u16,
    dst_port: u16,
    packet_size: u32,
) -> Option<LinkHelloFailure> {
    let flow_fwd = Flow {
        src_ip: ip1,
        dst_ip: ip2,
        ip_protocol,
        src_port,
        dst_port,
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags: TcpFlags::default(),
    };
    let flow_rev = Flow {
        src_ip: ip2,
        dst_ip: ip1,
        ip_protocol,
        src_port,
        dst_port,
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags: TcpFlags::default(),
    };
    // Direct-link O(1) fast path: when neither endpoint has NAT/zone-policy/CoPP/lo0/local-output-ACL
    // and packet_size fits interface MTUs, a directly-connected router-originated hello only hits the
    // receiver's ingress ACL!
    let snap = probe_dp.snapshot();
    if let (Some(dev1), Some(dev2)) = (snap.device(n1), snap.device(n2))
        && let (Some(iface1), Some(iface2)) = (
            dev1.neutral.interfaces.get(if1),
            dev2.neutral.interfaces.get(if2),
        )
        && !dev_has_direct_link_non_acl_hazards(dev1, ip1, ip2)
        && !dev_has_direct_link_non_acl_hazards(dev2, ip1, ip2)
        && probe_dp
            .topology()
            .layer3
            .neighbors(&NodeInterface::new(n1, if1))
            .iter()
            .all(|e| e.inline_nfv_chain.is_empty())
        && (packet_size == 0
            || (packet_size <= hier_config_ir::effective_mtu(dev1, if1).mtu
                && packet_size <= hier_config_ir::effective_mtu(dev2, if2).mtu))
    {
        if let Some((cause, blame, detail)) =
            eval_direct_link_ingress_acl(n2, dev2, iface2, vrf, flow_fwd)
        {
            return Some((cause, blame, detail, flow_fwd, Vec::new()));
        }
        if let Some((cause, blame, detail)) =
            eval_direct_link_ingress_acl(n1, dev1, iface1, vrf, flow_rev)
        {
            return Some((cause, blame, detail, flow_rev, Vec::new()));
        }
        return None;
    }

    let fwd = verify_control_plane_packet(
        probe_dp,
        n1,
        vrf,
        Some(n2),
        flow_fwd,
        1,
        packet_size,
        packet_size > 0,
        false,
    );
    if let Some(cause) = fwd.failure_cause {
        return Some((cause, fwd.blame, fwd.detail, flow_fwd, fwd.traces));
    }
    let rev = verify_control_plane_packet(
        probe_dp,
        n2,
        vrf,
        Some(n1),
        flow_rev,
        1,
        packet_size,
        packet_size > 0,
        false,
    );
    rev.failure_cause
        .map(|cause| (cause, rev.blame, rev.detail, flow_rev, rev.traces))
}

#[allow(clippy::too_many_arguments)]
pub(super) fn verify_stage1_link_protocols(
    snapshot: &NetworkSnapshot,
    probe_dp: &Dataplane,
    residual_lines: &ResidualLineIndex<'_>,
    filters: &mut ControlPlaneFilters,
    blocked_pim_ifaces: &mut BTreeSet<(String, String)>,
    blocked_msdp_peers: &mut BTreeSet<(String, IpAddr)>,
    emit_reports: bool,
    obstructions: &mut Vec<AdjacencyObstructionReport>,
) {
    let topo = probe_dp.topology();
    let mut checked_undirected: BTreeSet<(String, String, String, String, bool)> = BTreeSet::new();

    for edge in topo.layer3.edges() {
        let is_v6 = edge.ip1.is_ipv6();
        let canonical = if (&edge.node1.node, &edge.node1.interface)
            <= (&edge.node2.node, &edge.node2.interface)
        {
            (
                edge.node1.node.clone(),
                edge.node1.interface.clone(),
                edge.node2.node.clone(),
                edge.node2.interface.clone(),
                is_v6,
            )
        } else {
            (
                edge.node2.node.clone(),
                edge.node2.interface.clone(),
                edge.node1.node.clone(),
                edge.node1.interface.clone(),
                is_v6,
            )
        };
        if !checked_undirected.insert(canonical) {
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

        // 1. Single-hop BFD (`UDP/3784`, `TTL = 255`) fate-sharing check on shared L3 link.
        let bfd1 = if1.bfd().is_some_and(|b| b.enabled);
        let bfd2 = if2.bfd().is_some_and(|b| b.enabled);
        let mut link_bfd_failed: Option<(Option<ObstructionBlame>, String, Flow, Vec<Trace>)> =
            None;
        if bfd1 && bfd2 {
            let bfd_flow = Flow {
                src_ip: edge.ip1,
                dst_ip: edge.ip2,
                ip_protocol: 17,
                src_port: 49152,
                dst_port: 3784,
                icmp_type: 0,
                icmp_code: 0,
                tcp_flags: TcpFlags::default(),
            };
            let bfd_fwd = verify_control_plane_packet(
                probe_dp,
                &edge.node1.node,
                &edge.vrf,
                Some(&edge.node2.node),
                bfd_flow,
                255,
                0,
                false,
                false,
            );
            let bfd_rev_flow = Flow {
                src_ip: edge.ip2,
                dst_ip: edge.ip1,
                ..bfd_flow
            };
            let bfd_rev = verify_control_plane_packet(
                probe_dp,
                &edge.node2.node,
                &edge.vrf,
                Some(&edge.node1.node),
                bfd_rev_flow,
                255,
                0,
                false,
                false,
            );
            if bfd_fwd.failure_cause.is_some() {
                link_bfd_failed = Some((
                    bfd_fwd.blame.clone(),
                    bfd_fwd.detail.clone(),
                    bfd_flow,
                    bfd_fwd.traces.clone(),
                ));
                if emit_reports {
                    obstructions.push(make_obstruction(
                        AdjacencyProtocol::Bfd,
                        &edge.node1.node,
                        &edge.vrf,
                        Some(edge.node1.interface.clone()),
                        Some(edge.ip1),
                        Some(edge.node2.node.clone()),
                        Some(edge.node2.interface.clone()),
                        Some(edge.ip2),
                        bfd_fwd
                            .failure_cause
                            .unwrap_or(ObstructionCause::BlockedByAcl),
                        format!(
                            "BFD UDP/3784 session {}[{}] <-> {}[{}] blocked: {}",
                            edge.node1.node,
                            edge.node1.interface,
                            edge.node2.node,
                            edge.node2.interface,
                            bfd_fwd.detail
                        ),
                        bfd_fwd.blame,
                        Some(bfd_flow),
                        bfd_fwd.traces,
                    ));
                }
            } else if bfd_rev.failure_cause.is_some() {
                link_bfd_failed = Some((
                    bfd_rev.blame.clone(),
                    bfd_rev.detail.clone(),
                    bfd_rev_flow,
                    bfd_rev.traces.clone(),
                ));
                if emit_reports {
                    obstructions.push(make_obstruction(
                        AdjacencyProtocol::Bfd,
                        &edge.node2.node,
                        &edge.vrf,
                        Some(edge.node2.interface.clone()),
                        Some(edge.ip2),
                        Some(edge.node1.node.clone()),
                        Some(edge.node1.interface.clone()),
                        Some(edge.ip1),
                        bfd_rev
                            .failure_cause
                            .unwrap_or(ObstructionCause::BlockedByAcl),
                        format!(
                            "BFD UDP/3784 session {}[{}] <-> {}[{}] blocked: {}",
                            edge.node2.node,
                            edge.node2.interface,
                            edge.node1.node,
                            edge.node1.interface,
                            bfd_rev.detail
                        ),
                        bfd_rev.blame,
                        Some(bfd_rev_flow),
                        bfd_rev.traces,
                    ));
                }
            }
        }

        // 2. OSPFv2 (`IP proto 89`) on IPv4 links.
        if edge.ip1.is_ipv4() {
            let ospf1 = dev1.neutral.routing.ospf_processes.iter().find(|p| {
                p.vrf == edge.vrf
                    && p.area_for_interface(&if1.name, if1.ipv4_addresses())
                        .is_some()
                    && !p.passive_interfaces.contains(if1.name.as_str())
            });
            let ospf2 = dev2.neutral.routing.ospf_processes.iter().find(|p| {
                p.vrf == edge.vrf
                    && p.area_for_interface(&if2.name, if2.ipv4_addresses())
                        .is_some()
                    && !p.passive_interfaces.contains(if2.name.as_str())
            });
            if let (Some(p1), Some(p2)) = (ospf1, ospf2) {
                let a1 = p1
                    .area_for_interface(&if1.name, if1.ipv4_addresses())
                    .unwrap_or(0);
                let a2 = p2
                    .area_for_interface(&if2.name, if2.ipv4_addresses())
                    .unwrap_or(0);
                // Auth check on interface OSPF auth (`vendor_ext.interface_extra_kv[if_name]["ospf_auth_key"]`)
                let auth1 = vendor_iface_kv(dev1, &if1.name, "ospf_auth_key");
                let auth2 = vendor_iface_kv(dev2, &if2.name, "ospf_auth_key");
                if auth1 != auth2 {
                    mark_igp_blocked(filters, edge);
                    if emit_reports {
                        obstructions.push(make_obstruction(
                            AdjacencyProtocol::Ospfv2,
                            &edge.node1.node,
                            &edge.vrf,
                            Some(edge.node1.interface.clone()),
                            Some(edge.ip1),
                            Some(edge.node2.node.clone()),
                            Some(edge.node2.interface.clone()),
                            Some(edge.ip2),
                            ObstructionCause::AuthMismatch,
                            format!(
                                "OSPFv2 authentication mismatch on {}[{}] <-> {}[{}]",
                                edge.node1.node,
                                edge.node1.interface,
                                edge.node2.node,
                                edge.node2.interface
                            ),
                            Some(ObstructionBlame {
                                device: edge.node1.node.clone(),
                                interface: Some(edge.node1.interface.clone()),
                                vrf: Some(edge.vrf.clone()),
                                rule_name: None,
                                matched_line: None,
                            }),
                            None,
                            Vec::new(),
                        ));
                    }
                } else if a1 != a2 {
                    mark_igp_blocked(filters, edge);
                    if emit_reports {
                        obstructions.push(make_obstruction(
                            AdjacencyProtocol::Ospfv2,
                            &edge.node1.node,
                            &edge.vrf,
                            Some(edge.node1.interface.clone()),
                            Some(edge.ip1),
                            Some(edge.node2.node.clone()),
                            Some(edge.node2.interface.clone()),
                            Some(edge.ip2),
                            ObstructionCause::AreaOrStubFlagMismatch {
                                detail: format!("OSPF area mismatch ({a1} vs {a2})"),
                            },
                            format!("OSPFv2 area mismatch ({a1} vs {a2})"),
                            None,
                            None,
                            Vec::new(),
                        ));
                    }
                } else if let Some((ref blame, ref det, ref fl, ref trs)) = link_bfd_failed
                    && (p1.advanced.as_deref().is_some_and(|a| {
                        a.bfd_all_interfaces
                            || a.bfd_interfaces
                                .get(if1.name.as_str())
                                .is_some_and(|b| b.enabled)
                    }) || p2.advanced.as_deref().is_some_and(|a| {
                        a.bfd_all_interfaces
                            || a.bfd_interfaces
                                .get(if2.name.as_str())
                                .is_some_and(|b| b.enabled)
                    }))
                {
                    mark_igp_blocked(filters, edge);
                    if emit_reports {
                        obstructions.push(make_obstruction(
                            AdjacencyProtocol::Ospfv2,
                            &edge.node1.node,
                            &edge.vrf,
                            Some(edge.node1.interface.clone()),
                            Some(edge.ip1),
                            Some(edge.node2.node.clone()),
                            Some(edge.node2.interface.clone()),
                            Some(edge.ip2),
                            ObstructionCause::BfdSessionDown {
                                detail: det.clone(),
                            },
                            format!("OSPFv2 torn down by BFD fate-sharing: {det}"),
                            blame.clone(),
                            Some(*fl),
                            trs.clone(),
                        ));
                    }
                } else if let Some((cause, blame, det, fl, trs)) = eval_link_hello_pair(
                    probe_dp,
                    &edge.node1.node,
                    &edge.node1.interface,
                    edge.ip1,
                    &edge.node2.node,
                    &edge.node2.interface,
                    edge.ip2,
                    &edge.vrf,
                    89,
                    0,
                    0,
                    0,
                ) {
                    mark_igp_blocked(filters, edge);
                    if emit_reports {
                        obstructions.push(make_obstruction(
                            AdjacencyProtocol::Ospfv2,
                            &edge.node1.node,
                            &edge.vrf,
                            Some(edge.node1.interface.clone()),
                            Some(edge.ip1),
                            Some(edge.node2.node.clone()),
                            Some(edge.node2.interface.clone()),
                            Some(edge.ip2),
                            cause,
                            format!("OSPFv2 IP proto 89 blocked: {det}"),
                            blame,
                            Some(fl),
                            trs,
                        ));
                    }
                }
            }
        }

        // 3. OSPFv3 (`IP proto 89`) on IPv6 links.
        if edge.ip1.is_ipv6()
            && if1.ospfv3().is_some()
            && if2.ospfv3().is_some()
            && let Some((cause, blame, det, fl, trs)) = eval_link_hello_pair(
                probe_dp,
                &edge.node1.node,
                &edge.node1.interface,
                edge.ip1,
                &edge.node2.node,
                &edge.node2.interface,
                edge.ip2,
                &edge.vrf,
                89,
                0,
                0,
                0,
            )
        {
            filters.blocked_ospfv3_links.insert((
                edge.node1.node.clone(),
                edge.node1.interface.clone(),
                edge.node2.node.clone(),
            ));
            filters.blocked_ospfv3_links.insert((
                edge.node2.node.clone(),
                edge.node2.interface.clone(),
                edge.node1.node.clone(),
            ));
            if emit_reports {
                obstructions.push(make_obstruction(
                    AdjacencyProtocol::Ospfv3,
                    &edge.node1.node,
                    &edge.vrf,
                    Some(edge.node1.interface.clone()),
                    Some(edge.ip1),
                    Some(edge.node2.node.clone()),
                    Some(edge.node2.interface.clone()),
                    Some(edge.ip2),
                    cause,
                    format!("OSPFv3 IP proto 89 blocked: {det}"),
                    blame,
                    Some(fl),
                    trs,
                ));
            }
        }

        // 4. EIGRP (`IP proto 88`).
        if edge.ip1.is_ipv4() {
            let eigrp_on = |dev: &NeutralDeviceConfig, iface: &NeutralInterface| {
                iface.eigrp().is_some_and(|e| !e.passive)
                    || dev.neutral.routing.eigrp_processes.iter().any(|p| {
                        p.vrf == edge.vrf
                            && !p.passive_interfaces.contains(iface.name.as_str())
                            && iface
                                .ipv4_addresses()
                                .iter()
                                .any(|ip| p.networks.iter().any(|n| n.prefix.contains(ip.addr())))
                    })
            };
            if eigrp_on(dev1, if1) && eigrp_on(dev2, if2) {
                let k1 = vendor_iface_kv(dev1, &if1.name, "eigrp_auth_keychain");
                let k2 = vendor_iface_kv(dev2, &if2.name, "eigrp_auth_keychain");
                if k1 != k2 {
                    mark_igp_blocked(filters, edge);
                    if emit_reports {
                        obstructions.push(make_obstruction(
                            AdjacencyProtocol::Eigrp,
                            &edge.node1.node,
                            &edge.vrf,
                            Some(edge.node1.interface.clone()),
                            Some(edge.ip1),
                            Some(edge.node2.node.clone()),
                            Some(edge.node2.interface.clone()),
                            Some(edge.ip2),
                            ObstructionCause::AuthMismatch,
                            "EIGRP authentication keychain mismatch".to_string(),
                            None,
                            None,
                            Vec::new(),
                        ));
                    }
                } else if let Some((cause, blame, det, fl, trs)) = eval_link_hello_pair(
                    probe_dp,
                    &edge.node1.node,
                    &edge.node1.interface,
                    edge.ip1,
                    &edge.node2.node,
                    &edge.node2.interface,
                    edge.ip2,
                    &edge.vrf,
                    88,
                    0,
                    0,
                    0,
                ) {
                    mark_igp_blocked(filters, edge);
                    if emit_reports {
                        obstructions.push(make_obstruction(
                            AdjacencyProtocol::Eigrp,
                            &edge.node1.node,
                            &edge.vrf,
                            Some(edge.node1.interface.clone()),
                            Some(edge.ip1),
                            Some(edge.node2.node.clone()),
                            Some(edge.node2.interface.clone()),
                            Some(edge.ip2),
                            cause,
                            format!("EIGRP IP proto 88 blocked: {det}"),
                            blame,
                            Some(fl),
                            trs,
                        ));
                    }
                }
            }
        }

        // 5. RIP (`UDP/520`).
        if edge.ip1.is_ipv4() {
            let rip_on = |dev: &NeutralDeviceConfig, iface: &NeutralInterface| {
                dev.neutral.routing.rip_processes.iter().any(|p| {
                    p.vrf == edge.vrf
                        && !p.passive_interfaces.contains(iface.name.as_str())
                        && iface
                            .ipv4_addresses()
                            .iter()
                            .any(|ip| p.networks.iter().any(|n| n.contains(ip.addr())))
                })
            };
            if rip_on(dev1, if1)
                && rip_on(dev2, if2)
                && let Some((cause, blame, det, fl, trs)) = eval_link_hello_pair(
                    probe_dp,
                    &edge.node1.node,
                    &edge.node1.interface,
                    edge.ip1,
                    &edge.node2.node,
                    &edge.node2.interface,
                    edge.ip2,
                    &edge.vrf,
                    17,
                    520,
                    520,
                    0,
                )
            {
                mark_igp_blocked(filters, edge);
                if emit_reports {
                    obstructions.push(make_obstruction(
                        AdjacencyProtocol::Rip,
                        &edge.node1.node,
                        &edge.vrf,
                        Some(edge.node1.interface.clone()),
                        Some(edge.ip1),
                        Some(edge.node2.node.clone()),
                        Some(edge.node2.interface.clone()),
                        Some(edge.ip2),
                        cause,
                        format!("RIP UDP/520 blocked: {det}"),
                        blame,
                        Some(fl),
                        trs,
                    ));
                }
            }
        }

        // 6. IS-IS padded IIH CLNS MTU (`>= 1497` unless `hello-padding disable`) + BFD fate-sharing.
        let isis1 = resolve_isis_interface_binding(&dev1.neutral, &if1.name);
        let isis2 = resolve_isis_interface_binding(&dev2.neutral, &if2.name);
        if let (Some(b1), Some(b2)) = (isis1, isis2)
            && !b1.config.passive
            && !b2.config.passive
        {
            let mtu1 = hier_config_ir::effective_mtu(dev1, &if1.name).mtu;
            let mtu2 = hier_config_ir::effective_mtu(dev2, &if2.name).mtu;
            let pad_off = isis_hello_padding_disabled(
                dev1,
                &if1.name,
                Some(residual_lines.lines_for(&edge.node1.node)),
            ) && isis_hello_padding_disabled(
                dev2,
                &if2.name,
                Some(residual_lines.lines_for(&edge.node2.node)),
            );
            if !pad_off && (mtu1 < 1497 || mtu2 < 1497 || mtu1 != mtu2) {
                mark_igp_blocked(filters, edge);
                if emit_reports {
                    obstructions.push(make_obstruction(
                        AdjacencyProtocol::Isis,
                        &edge.node1.node,
                        &edge.vrf,
                        Some(edge.node1.interface.clone()),
                        Some(edge.ip1),
                        Some(edge.node2.node.clone()),
                        Some(edge.node2.interface.clone()),
                        Some(edge.ip2),
                        ObstructionCause::MtuMismatch {
                            local_mtu: mtu1,
                            remote_mtu: mtu2,
                        },
                        format!(
                            "IS-IS padded IIH CLNS frame drops across MTU ({mtu1}B vs {mtu2}B; requires >= 1497B and matching link MTU unless hello-padding disabled)"
                        ),
                        Some(ObstructionBlame {
                            device: if mtu1 <= mtu2 {
                                edge.node1.node.clone()
                            } else {
                                edge.node2.node.clone()
                            },
                            interface: Some(if mtu1 <= mtu2 {
                                edge.node1.interface.clone()
                            } else {
                                edge.node2.interface.clone()
                            }),
                            vrf: Some(edge.vrf.clone()),
                            rule_name: None,
                            matched_line: None,
                        }),
                        None,
                        Vec::new(),
                    ));
                }
            } else if let Some((ref blame, ref det, ref fl, ref trs)) = link_bfd_failed
                && (resolve_isis_bfd_endpoint(&dev1.neutral, &b1).is_some()
                    || resolve_isis_bfd_endpoint(&dev2.neutral, &b2).is_some())
            {
                mark_igp_blocked(filters, edge);
                if emit_reports {
                    obstructions.push(make_obstruction(
                        AdjacencyProtocol::Isis,
                        &edge.node1.node,
                        &edge.vrf,
                        Some(edge.node1.interface.clone()),
                        Some(edge.ip1),
                        Some(edge.node2.node.clone()),
                        Some(edge.node2.interface.clone()),
                        Some(edge.ip2),
                        ObstructionCause::BfdSessionDown {
                            detail: det.clone(),
                        },
                        format!("IS-IS adjacency torn down by BFD fate-sharing: {det}"),
                        blame.clone(),
                        Some(*fl),
                        trs.clone(),
                    ));
                }
            }
        }

        // 7. PIM (`IP proto 103`).
        let pim_on = |dev: &NeutralDeviceConfig, if_name: &str| {
            dev.neutral.multicast().is_some_and(|m| {
                m.interfaces
                    .get(if_name)
                    .is_some_and(|im| im.pim_mode.is_some() || im.pim_v6_mode.is_some())
            })
        };
        if pim_on(dev1, &if1.name)
            && pim_on(dev2, &if2.name)
            && let Some((cause, blame, det, fl, trs)) = eval_link_hello_pair(
                probe_dp,
                &edge.node1.node,
                &edge.node1.interface,
                edge.ip1,
                &edge.node2.node,
                &edge.node2.interface,
                edge.ip2,
                &edge.vrf,
                103,
                0,
                0,
                0,
            )
        {
            blocked_pim_ifaces.insert((edge.node1.node.clone(), edge.node1.interface.clone()));
            blocked_pim_ifaces.insert((edge.node2.node.clone(), edge.node2.interface.clone()));
            if emit_reports {
                obstructions.push(make_obstruction(
                    AdjacencyProtocol::Pim,
                    &edge.node1.node,
                    &edge.vrf,
                    Some(edge.node1.interface.clone()),
                    Some(edge.ip1),
                    Some(edge.node2.node.clone()),
                    Some(edge.node2.interface.clone()),
                    Some(edge.ip2),
                    cause,
                    format!("PIM IP proto 103 hello blocked: {det}"),
                    blame,
                    Some(fl),
                    trs,
                ));
            }
        }
    }

    // 8. Multi-hop OSPF virtual-links, OSPF sham-links, MSDP (`TCP/639`), & MLAG keepalive!
    verify_multihop_ospf_msdp_mlag(
        snapshot,
        probe_dp,
        filters,
        blocked_msdp_peers,
        emit_reports,
        obstructions,
    );
}

pub(super) fn mark_igp_blocked(
    filters: &mut ControlPlaneFilters,
    edge: &hier_config_topology::Layer3Edge,
) {
    filters.blocked_igp_links.insert((
        edge.node1.node.clone(),
        edge.node1.interface.clone(),
        edge.node2.node.clone(),
    ));
    filters.blocked_igp_links.insert((
        edge.node2.node.clone(),
        edge.node2.interface.clone(),
        edge.node1.node.clone(),
    ));
}
