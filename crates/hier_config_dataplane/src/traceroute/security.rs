use super::{
    AclAction, BTreeMap, CbacSessionEntry, CompiledUrpf, DEFAULT_VRF, Dataplane, FilterResult,
    FirewallSessionTable, Flow, FlowDisposition, HopState, IpAccessList, IpAddr, Ipv6AccessList,
    NatDirection, NatSessionEntry, NodeInterface, PacketMeta, ReturnSessionOutcome,
    ReturnSessionStatus, StartLocation, Trace, TraceHopStep, TracerouteEngine, UrpfMode,
    apply_concrete_nat, device_is_stateful_firewall, evaluate_zone_pair_full_with_index,
    evaluate_zone_pair_full_with_meta, firewall_nodes_share_state, interface_security_zone,
    resolve_effective_urpf_compiled, resolve_firewall_ha_group, resolve_local_accept_zone,
    rewrite_flow_nat_dir, test_filter_full_with_resolutions,
    test_ipv6_filter_full_with_resolutions, urpf_actions_pass,
};

impl TracerouteEngine<'_> {
    pub(super) fn record_cbac_session(
        &self,
        node: &str,
        iface: &str,
        on_egress: bool,
        flow: Flow,
        sessions: Option<&mut FirewallSessionTable>,
    ) {
        let Some(table) = sessions else {
            return;
        };
        let Some(device) = self.dataplane.snapshot().device(node) else {
            return;
        };
        if device.neutral.firewall_sessions().enabled
            && device.neutral.firewall_sessions().match_return_flows
            && device
                .neutral
                .security_zones()
                .is_none_or(BTreeMap::is_empty)
        {
            table.insert_forward_session(node, flow, "conntrack", "conntrack", "conntrack");
        }
        let Some(ext) = device
            .vendor_ext
            .as_deref()
            .map(hier_config_ir::VendorExtension::data)
        else {
            return;
        };
        let group_name = if on_egress {
            ext.interface_cbac_out.get(iface).map(String::as_str)
        } else {
            ext.interface_cbac_in.get(iface).map(String::as_str)
        };
        let Some(group_name) = group_name else {
            return;
        };
        let Some(group) = ext.cbac_groups.get(group_name) else {
            return;
        };
        if group.matches_packet(flow.ip_protocol, flow.src_port, flow.dst_port) {
            table.insert_cbac_session(CbacSessionEntry {
                node: node.to_string(),
                inspected_iface: iface.to_string(),
                inspected_on_egress: on_egress,
                src_ip: flow.src_ip,
                dst_ip: flow.dst_ip,
                ip_protocol: flow.ip_protocol,
                src_port: flow.src_port,
                dst_port: flow.dst_port,
                group_name: group.name.clone(),
            });
        }
    }

    pub(super) fn check_urpf(
        &self,
        node: &str,
        vrf: &str,
        ingress_iface: &str,
        flow: Flow,
        compiled: &CompiledUrpf,
        steps: &mut Vec<TraceHopStep>,
    ) -> bool {
        let (mode, allow_default) = resolve_effective_urpf_compiled(
            self.dataplane,
            self.urpf,
            Some(compiled),
            node,
            ingress_iface,
        );
        if mode == UrpfMode::Disabled {
            return true;
        }
        let passed = self
            .dataplane
            .vrf_fib(node, vrf)
            .and_then(|fib| fib.lookup_with_prefix_len(flow.src_ip))
            .is_some_and(|(plen, actions)| {
                (plen > 0 || allow_default) && urpf_actions_pass(actions, ingress_iface, mode)
            });
        if !passed {
            steps.push(TraceHopStep::DeniedByUrpf {
                interface: ingress_iface.to_string(),
                mode,
                src_ip: flow.src_ip,
            });
            return false;
        }
        true
    }

    pub(super) fn check_zone_pair(
        &self,
        hop: HopState<'_>,
        config: &hier_config_ir::NeutralConfig,
        src_zone: &str,
        dst_zone: &str,
        mut sessions: Option<&mut FirewallSessionTable>,
        steps: &mut Vec<TraceHopStep>,
    ) -> bool {
        if self.ignore_filters {
            steps.push(TraceHopStep::FilterSkipped {
                filter_name: format!("zone_policy:{src_zone}->{dst_zone}"),
                direction: "zone_policy".to_string(),
            });
            return true;
        }
        let policy_flow = effective_zone_policy_flow(config, hop.flow, hop.meta);
        let (decision, cond_step) = if let Some(index) = self.dataplane.zone_policy_index(hop.node)
        {
            evaluate_zone_pair_full_with_index(
                Some(self.dataplane.snapshot()),
                hop.node,
                config,
                index,
                src_zone,
                dst_zone,
                policy_flow,
                hop.meta,
                sessions.as_deref_mut(),
                Some(self.dataplane.snapshot().resolutions()),
                self.l7_context,
                self.l7_assumption_mode,
            )
        } else {
            evaluate_zone_pair_full_with_meta(
                Some(self.dataplane.snapshot()),
                hop.node,
                config,
                src_zone,
                dst_zone,
                policy_flow,
                hop.meta,
                sessions.as_deref_mut(),
                Some(self.dataplane.snapshot().resolutions()),
                self.l7_context,
                self.l7_assumption_mode,
            )
        };
        if let Some(cs) = cond_step {
            steps.push(cs);
        }
        record_zone_decision(
            self.dataplane.snapshot(),
            hop.node,
            config,
            hop.flow,
            policy_flow,
            hop.meta.pre_dnat_flow,
            decision,
            sessions,
            steps,
        )
    }

    pub(super) fn check_accept_zone_policy(
        &self,
        hop: HopState<'_>,
        sessions: Option<&mut FirewallSessionTable>,
        steps: &mut Vec<TraceHopStep>,
    ) -> bool {
        let Some(ingress) = hop.ingress_iface else {
            return true;
        };
        let Some(device) = self.dataplane.snapshot().device(hop.node) else {
            return true;
        };
        let src_zone_name = self
            .dataplane
            .zone_policy_index(hop.node)
            .and_then(|idx| idx.interface_zone(ingress))
            .or_else(|| interface_security_zone(&device.neutral, ingress).map(|z| z.name.as_str()));
        let Some(src_zone) = src_zone_name else {
            return true;
        };
        let Some(dst_zone) = resolve_local_accept_zone(&device.neutral, hop.vrf, hop.flow.dst_ip)
        else {
            return true;
        };
        if dst_zone == src_zone {
            return true;
        }
        self.check_zone_pair(hop, &device.neutral, src_zone, dst_zone, sessions, steps)
    }

    pub(super) fn check_zone_policy(
        &self,
        hop: HopState<'_>,
        egress_iface: &str,
        sessions: Option<&mut FirewallSessionTable>,
        steps: &mut Vec<TraceHopStep>,
    ) -> bool {
        let Some(device) = self.dataplane.snapshot().device(hop.node) else {
            return true;
        };
        let cfg = &device.neutral;
        let Some(index) = self.dataplane.zone_policy_index(hop.node) else {
            return true;
        };
        let Some((src_zone, dst_zone)) = hop.ingress_iface.and_then(|ing| {
            Some((
                index.interface_zone(ing)?,
                index.interface_zone(egress_iface)?,
            ))
        }) else {
            return true;
        };
        self.check_zone_pair(hop, cfg, src_zone, dst_zone, sessions, steps)
    }

    pub(super) fn check_interface_acl(
        &self,
        hop: &mut HopState<'_>,
        iface: &str,
        ingress: bool,
        sessions: Option<&FirewallSessionTable>,
        steps: &mut Vec<TraceHopStep>,
    ) -> bool {
        if self.ignore_filters {
            if let Some(acl_name) =
                self.lookup_acl_name(hop.node, iface, ingress, hop.flow.dst_ip.is_ipv6())
            {
                steps.push(TraceHopStep::FilterSkipped {
                    filter_name: acl_name,
                    direction: if ingress { "ingress" } else { "egress" }.to_string(),
                });
            }
            return true;
        }
        if sessions.is_some_and(|s| {
            s.has_tracked_session_ha(self.dataplane.snapshot(), hop.node, hop.flow)
        }) {
            hop.meta.tracked = true;
        }
        let acl_step = |permitted: bool, acl_name: String, matched_line: Option<usize>| match (
            ingress, permitted,
        ) {
            (true, true) => TraceHopStep::PermittedByIngressAcl {
                acl_name,
                matched_line,
            },
            (false, true) => TraceHopStep::PermittedByEgressAcl {
                acl_name,
                matched_line,
            },
            (true, false) => TraceHopStep::DeniedByIngressAcl {
                acl_name,
                matched_line,
            },
            (false, false) => TraceHopStep::DeniedByEgressAcl {
                acl_name,
                matched_line,
            },
        };
        if sessions
            .and_then(|s| {
                s.find_cbac_return_session_ha(
                    self.dataplane.snapshot(),
                    hop.node,
                    iface,
                    ingress,
                    hop.flow,
                )
            })
            .is_some()
        {
            if let Some(acl_name) =
                self.lookup_acl_name(hop.node, iface, ingress, hop.flow.dst_ip.is_ipv6())
            {
                steps.push(acl_step(true, acl_name, None));
            }
            return true;
        }
        if let Some((acl_name, res)) =
            self.eval_interface_acl(hop.node, iface, ingress, hop.flow, hop.meta, None)
        {
            let permitted = res.action != AclAction::Deny;
            steps.push(acl_step(permitted, acl_name, res.matched_line));
            return permitted;
        }
        true
    }

    pub(super) fn apply_nat_step(
        &self,
        hop: HopState<'_>,
        iface: Option<&str>,
        direction: NatDirection,
        sessions: Option<&mut FirewallSessionTable>,
        steps: &mut Vec<TraceHopStep>,
    ) -> Flow {
        let Some(device) = self.dataplane.snapshot().device(hop.node) else {
            return hop.flow;
        };
        if let Some(table) = sessions.as_deref()
            && let Some(entry) =
                table.find_reverse_nat_ha(self.dataplane.snapshot(), hop.node, direction, hop.flow)
        {
            let port = matches!(hop.flow.ip_protocol, 6 | 17).then_some(entry.original_port);
            let rewritten = rewrite_flow_nat_dir(hop.flow, direction, entry.original_ip, port);
            steps.push(TraceHopStep::Transformed {
                rule_name: format!("reverse_nat:{}", entry.rule_name),
                direction,
                original_ip: entry.translated_ip,
                translated_ip: entry.original_ip,
            });
            return rewritten;
        }
        if let Some(tr) = apply_concrete_nat(&device.neutral, hop.vrf, iface, direction, hop.flow) {
            if let Some(table) = sessions {
                let (orig_port, trans_port) = match direction {
                    NatDirection::Source => (hop.flow.src_port, tr.flow.src_port),
                    NatDirection::Destination => (hop.flow.dst_port, tr.flow.dst_port),
                };
                table.insert_nat_session(NatSessionEntry {
                    node: hop.node.to_string(),
                    forward_direction: direction,
                    original_ip: tr.original_ip,
                    translated_ip: tr.translated_ip,
                    original_port: orig_port,
                    translated_port: trans_port,
                    ip_protocol: hop.flow.ip_protocol,
                    rule_name: tr.rule_name.clone(),
                });
            }
            steps.push(TraceHopStep::Transformed {
                rule_name: tr.rule_name,
                direction: tr.direction,
                original_ip: tr.original_ip,
                translated_ip: tr.translated_ip,
            });
            return tr.flow;
        }
        hop.flow
    }

    pub(super) fn lookup_acl_name(
        &self,
        node: &str,
        iface: &str,
        ingress: bool,
        is_v6: bool,
    ) -> Option<String> {
        if is_v6 {
            lookup_ipv6_acl(self.dataplane, node, iface, ingress).map(|acl| acl.name.clone())
        } else {
            lookup_ipv4_acl(self.dataplane, node, iface, ingress).map(|acl| acl.name.clone())
        }
    }

    pub(super) fn junos_protect_re_acl_name(&self, hop: HopState<'_>) -> Option<String> {
        let is_v6 = hop.flow.dst_ip.is_ipv6();
        let lo_name = find_junos_protect_re_iface(
            self.dataplane,
            hop.node,
            hop.vrf,
            hop.ingress_iface,
            is_v6,
        )?;
        self.lookup_acl_name(hop.node, lo_name, true, is_v6)
    }

    /// Evaluates Junos `lo0` / `lo0.<unit>` input firewall filter (protect-RE) for
    /// control-plane / device-destined traffic (`FibAction::Accept`) (#2764).
    pub(super) fn eval_junos_protect_re_filter(
        &self,
        hop: HopState<'_>,
    ) -> Option<(String, FilterResult)> {
        let lo_name = find_junos_protect_re_iface(
            self.dataplane,
            hop.node,
            hop.vrf,
            hop.ingress_iface,
            hop.flow.dst_ip.is_ipv6(),
        )?;
        self.eval_interface_acl(
            hop.node,
            lo_name,
            true,
            hop.flow,
            hop.meta,
            hop.ingress_iface,
        )
    }

    pub(super) fn defined_copp_acl_name(&self, hop: HopState<'_>) -> Option<String> {
        let dev = self.dataplane.snapshot().device(hop.node)?;
        let copp = &dev.neutral.management.as_deref()?.copp;
        if hop.flow.dst_ip.is_ipv6() {
            let name = copp.host_protect_acl_v6.as_deref()?;
            dev.neutral
                .ipv6_acls()
                .and_then(|m| m.get(name))
                .map(|a| a.name.clone())
        } else {
            let name = copp.host_protect_acl_v4.as_deref()?;
            dev.neutral
                .ipv4_acls()
                .and_then(|m| m.get(name))
                .map(|a| a.name.clone())
        }
    }

    pub(super) fn eval_defined_copp_filter(
        &self,
        hop: HopState<'_>,
    ) -> Option<(String, FilterResult)> {
        let dev = self.dataplane.snapshot().device(hop.node)?;
        let copp = &dev.neutral.management.as_deref()?.copp;
        let resolutions = Some(self.dataplane.snapshot().resolutions());
        if hop.flow.dst_ip.is_ipv6() {
            let name = copp.host_protect_acl_v6.as_deref()?;
            let acl = dev.neutral.ipv6_acls()?.get(name)?;
            let res = test_ipv6_filter_full_with_resolutions(
                Some(&dev.neutral),
                resolutions,
                acl,
                hop.flow,
                hop.meta,
                hop.ingress_iface,
                self.interface_filter_ctx,
            );
            Some((acl.name.clone(), res))
        } else {
            let name = copp.host_protect_acl_v4.as_deref()?;
            let acl = dev.neutral.ipv4_acls()?.get(name)?;
            let res = test_filter_full_with_resolutions(
                Some(&dev.neutral),
                resolutions,
                acl,
                hop.flow,
                hop.meta,
                hop.ingress_iface,
                self.interface_filter_ctx,
            );
            Some((acl.name.clone(), res))
        }
    }

    pub(super) fn has_local_output_policy(&self, node: &str) -> bool {
        let Some(dev) = self.dataplane.snapshot().device(node) else {
            return false;
        };
        if dev
            .neutral
            .management
            .as_deref()
            .is_some_and(|m| m.copp.service_policy_out.is_some())
        {
            return true;
        }
        dev.vendor_ext
            .as_deref()
            .is_some_and(|ve| ve.data().extra_attributes.contains_key("local_output_acl"))
    }

    pub(super) fn eval_interface_acl(
        &self,
        node: &str,
        iface: &str,
        ingress: bool,
        flow: Flow,
        meta: PacketMeta,
        match_iface: Option<&str>,
    ) -> Option<(String, FilterResult)> {
        let effective_iface = match_iface.unwrap_or(iface);
        let snap = self.dataplane.snapshot();
        let device_cfg = snap.device(node).map(|d| &d.neutral);
        let resolutions = Some(snap.resolutions());
        if flow.dst_ip.is_ipv4() {
            let acl = lookup_ipv4_acl(self.dataplane, node, iface, ingress)?;
            let res = test_filter_full_with_resolutions(
                device_cfg,
                resolutions,
                acl,
                flow,
                meta,
                Some(effective_iface),
                self.interface_filter_ctx,
            );
            Some((acl.name.clone(), res))
        } else {
            let acl = lookup_ipv6_acl(self.dataplane, node, iface, ingress)?;
            let res = test_ipv6_filter_full_with_resolutions(
                device_cfg,
                resolutions,
                acl,
                flow,
                meta,
                Some(effective_iface),
                self.interface_filter_ctx,
            );
            Some((acl.name.clone(), res))
        }
    }
}

pub(crate) fn resolve_start_location(
    dataplane: &Dataplane,
    start: &StartLocation,
) -> Option<(String, String, Option<String>)> {
    match start {
        StartLocation::NodeVrf { node, vrf } => {
            dataplane.vrf_fib(node, vrf)?;
            Some((node.clone(), vrf.clone(), None))
        }
        StartLocation::Interface { node, interface } => {
            let endpoint = NodeInterface::new(node.clone(), interface.clone());
            if !dataplane.snapshot().is_interface_enabled(&endpoint) {
                return None;
            }
            let vrf = lookup_interface_vrf(dataplane, node, interface)?;
            Some((node.clone(), vrf, Some(interface.clone())))
        }
    }
}

pub(crate) fn lookup_interface_vrf(
    dataplane: &Dataplane,
    node: &str,
    interface: &str,
) -> Option<String> {
    if let Some(device) = dataplane.snapshot().device(node) {
        let iface = device.neutral.interfaces.get(interface)?;
        return Some(iface.vrf().unwrap_or(DEFAULT_VRF).to_string());
    }
    if let Some(host) = dataplane.snapshot().host(node)
        && host.interface == interface
    {
        return Some(host.effective_vrf().to_string());
    }
    None
}

pub(crate) fn find_junos_protect_re_iface<'a>(
    dataplane: &'a Dataplane,
    node: &str,
    vrf: &str,
    ingress_iface: Option<&str>,
    is_v6: bool,
) -> Option<&'a str> {
    let device = dataplane.snapshot().device(node)?;
    device
        .neutral
        .interfaces
        .values()
        .find(|iface| {
            let is_lo0 = iface.name == "lo0" || iface.name.starts_with("lo0.");
            let same_vrf = iface.vrf().unwrap_or(DEFAULT_VRF) == vrf;
            let has_acl = if is_v6 {
                iface.ingress_ipv6_acl().is_some()
            } else {
                iface.ingress_ipv4_acl().is_some()
            };
            iface.is_enabled()
                && is_lo0
                && ingress_iface != Some(iface.name.as_str())
                && same_vrf
                && has_acl
        })
        .map(|iface| iface.name.as_str())
}

macro_rules! impl_lookup_acl {
    ($fn_name:ident, $acl_ty:ty, $ing:ident, $eg:ident, $map:ident) => {
        pub(crate) fn $fn_name<'a>(
            dataplane: &'a Dataplane,
            node: &str,
            iface: &str,
            ingress: bool,
        ) -> Option<&'a $acl_ty> {
            if let Some(device) = dataplane.snapshot().device(node) {
                let ic = device.neutral.interfaces.get(iface)?;
                let name = if ingress { ic.$ing() } else { ic.$eg() }?;
                return device
                    .neutral
                    .$map()
                    .and_then(|m| m.get(name))
                    .map(std::sync::Arc::as_ref);
            }
            let host = dataplane
                .snapshot()
                .host(node)
                .filter(|h| h.interface == iface)?;
            if ingress {
                host.$ing.as_ref()
            } else {
                host.$eg.as_ref()
            }
        }
    };
}

impl_lookup_acl!(
    lookup_ipv4_acl,
    IpAccessList,
    ingress_ipv4_acl,
    egress_ipv4_acl,
    ipv4_acls
);
impl_lookup_acl!(
    lookup_ipv6_acl,
    Ipv6AccessList,
    ingress_ipv6_acl,
    egress_ipv6_acl,
    ipv6_acls
);

pub(super) fn effective_zone_policy_flow(
    config: &hier_config_ir::NeutralConfig,
    flow: Flow,
    meta: PacketMeta,
) -> Flow {
    if config.firewall_sessions().pre_nat_zone_policy {
        meta.pre_dnat_flow.unwrap_or(flow)
    } else {
        flow
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn record_zone_decision(
    snapshot: &hier_config_topology::NetworkSnapshot,
    node: &str,
    config: &hier_config_ir::NeutralConfig,
    flow: Flow,
    policy_flow: Flow,
    pre_dnat_flow: Option<Flow>,
    decision: crate::firewall::ZonePolicyDecision,
    sessions: Option<&mut FirewallSessionTable>,
    steps: &mut Vec<TraceHopStep>,
) -> bool {
    if decision.action == AclAction::Deny {
        if config.firewall_sessions().enabled
            && config.firewall_sessions().match_return_flows
            && let Some(table) = sessions.as_deref()
        {
            let hit = (policy_flow != flow)
                .then(|| {
                    table.find_return_session_ha(
                        snapshot,
                        node,
                        flow,
                        &decision.src_zone,
                        &decision.dst_zone,
                    )
                })
                .flatten()
                .or_else(|| {
                    pre_dnat_flow
                        .filter(|&pre| pre != policy_flow && pre != flow)
                        .and_then(|pre| {
                            table.find_return_session_ha(
                                snapshot,
                                node,
                                pre,
                                &decision.src_zone,
                                &decision.dst_zone,
                            )
                        })
                });
            if let Some(ret) = hit {
                steps.push(TraceHopStep::PermittedByZonePolicy {
                    src_zone: decision.src_zone,
                    dst_zone: decision.dst_zone,
                    rule_name: Some(ret.rule_name.clone()),
                    matched_session: true,
                });
                return true;
            }
        }
        steps.push(TraceHopStep::DeniedByZonePolicy {
            src_zone: decision.src_zone,
            dst_zone: decision.dst_zone,
            rule_name: decision.rule_name,
        });
        return false;
    }
    if policy_flow != flow
        && decision.stateful
        && !decision.matched_session
        && config.firewall_sessions().enabled
        && let Some(table) = sessions
    {
        table.insert_forward_session(
            node,
            flow,
            &decision.src_zone,
            &decision.dst_zone,
            decision.rule_name.as_deref().unwrap_or(""),
        );
    }
    steps.push(TraceHopStep::PermittedByZonePolicy {
        src_zone: decision.src_zone,
        dst_zone: decision.dst_zone,
        rule_name: decision.rule_name,
        matched_session: decision.matched_session,
    });
    true
}

/// Reconstructs the effective post-NAT [`Flow`] that arrived at the final hop of `trace`
/// by replaying any [`TraceHopStep::Transformed`] and [`TraceHopStep::LoadBalanced`] steps
/// (including L4 port translations recorded in `sessions`) (#8859).
pub(super) fn effective_final_flow_for_trace(
    initial: Flow,
    trace: &Trace,
    sessions: &FirewallSessionTable,
) -> Flow {
    let mut flow = initial;
    for hop in &trace.hops {
        for step in &hop.steps {
            match step {
                TraceHopStep::Transformed {
                    rule_name,
                    direction,
                    original_ip,
                    translated_ip,
                } => {
                    let nat_port = sessions.nat_entries().iter().find(|e| {
                        e.node == hop.node
                            && e.rule_name == *rule_name
                            && e.forward_direction == *direction
                            && e.original_ip == *original_ip
                            && e.translated_ip == *translated_ip
                    });
                    flow = rewrite_flow_nat_dir(
                        flow,
                        *direction,
                        *translated_ip,
                        nat_port.map(|e| e.translated_port),
                    );
                }
                TraceHopStep::Nat64Translated {
                    translated_src,
                    translated_dst,
                    ..
                } => {
                    flow.src_ip = *translated_src;
                    flow.dst_ip = *translated_dst;
                    if flow.ip_protocol == 58 {
                        flow.ip_protocol = 1;
                        if flow.icmp_type == 128 {
                            flow.icmp_type = 8;
                        } else if flow.icmp_type == 129 {
                            flow.icmp_type = 0;
                        }
                    }
                }
                TraceHopStep::LoadBalanced {
                    member_ip,
                    member_port,
                    snat_ip,
                    ..
                } => {
                    flow.dst_ip = *member_ip;
                    flow.dst_port = *member_port;
                    if let Some(snat) = snat_ip {
                        flow.src_ip = *snat;
                    }
                }
                _ => {}
            }
        }
    }
    flow
}

pub(super) fn dedup_consecutive_nodes<'a>(nodes: &[&'a str]) -> Vec<&'a str> {
    let mut out = Vec::with_capacity(nodes.len());
    for &n in nodes {
        if out.last().copied() != Some(n) {
            out.push(n);
        }
    }
    out
}

pub(super) fn collect_conditional_predicates(traces: &[Trace]) -> Vec<String> {
    let mut out = Vec::new();
    for tr in traces {
        for hop in &tr.hops {
            for step in &hop.steps {
                if let TraceHopStep::ConditionalL7Match { predicates, .. } = step {
                    for p in predicates {
                        if !out.contains(p) {
                            out.push(p.clone());
                        }
                    }
                }
            }
        }
    }
    out
}

pub(super) fn trace_nd_passed(trace: &Trace) -> bool {
    trace.hops.iter().all(|h| {
        h.steps.iter().all(|s| match s {
            TraceHopStep::Ipv6NeighborDiscoveryChecked { permitted, .. } => *permitted,
            _ => true,
        })
    })
}

pub(super) fn classify_reverse_trace_firewall_outcome(
    snapshot: &hier_config_topology::NetworkSnapshot,
    fwd_nodes: &[&str],
    rtrace: &mut Trace,
    overall_status: &mut ReturnSessionStatus,
) {
    for hop in &mut rtrace.hops {
        let matched_stateful = hop.steps.iter().any(|s| {
            matches!(
                s,
                TraceHopStep::PermittedByZonePolicy {
                    matched_session: true,
                    ..
                }
            )
        });
        if matched_stateful {
            let ha_grp = resolve_firewall_ha_group(snapshot, &hop.node);
            let on_fwd_exact = fwd_nodes.contains(&hop.node.as_str());
            let detail = if on_fwd_exact {
                format!("matched forward stateful session on {}", hop.node)
            } else {
                format!(
                    "matched HA-synced forward stateful session on {} (cluster {})",
                    hop.node,
                    ha_grp.as_deref().unwrap_or("ha")
                )
            };
            hop.steps.push(TraceHopStep::StatefulReturnDecision {
                outcome: ReturnSessionOutcome::StatefulSessionPermitted,
                firewall_node: hop.node.clone(),
                ha_group: ha_grp,
                detail,
            });
            if *overall_status != ReturnSessionStatus::AsymmetricFirewallDrop {
                *overall_status = ReturnSessionStatus::StatefulSessionPermitted;
            }
        }
    }

    if matches!(
        rtrace.disposition,
        FlowDisposition::DeniedIn | FlowDisposition::DeniedOut
    ) && let Some(drop_hop) = rtrace.hops.last_mut()
    {
        let dev_cfg = snapshot.device(&drop_hop.node).map(|d| &d.neutral);
        let match_return_enabled = dev_cfg.is_some_and(|m| {
            m.firewall_sessions().enabled && m.firewall_sessions().match_return_flows
        });
        let shared_with_fwd = fwd_nodes
            .iter()
            .any(|fn_name| firewall_nodes_share_state(snapshot, fn_name, &drop_hop.node));

        if match_return_enabled
            && device_is_stateful_firewall(snapshot, &drop_hop.node)
            && !shared_with_fwd
        {
            let ha_grp = resolve_firewall_ha_group(snapshot, &drop_hop.node);
            drop_hop.steps.push(TraceHopStep::StatefulReturnDecision {
                outcome: ReturnSessionOutcome::AsymmetricFirewallDrop,
                firewall_node: drop_hop.node.clone(),
                ha_group: ha_grp,
                detail: format!(
                    "asymmetric return hit stateful firewall {} with no forward session or HA state sync",
                    drop_hop.node
                ),
            });
            rtrace.disposition = FlowDisposition::AsymmetricFirewallDrop;
            *overall_status = ReturnSessionStatus::AsymmetricFirewallDrop;
        }
    } else if rtrace.disposition.is_successful()
        && *overall_status == ReturnSessionStatus::NotApplicable
        && rtrace
            .hops
            .iter()
            .any(|h| device_is_stateful_firewall(snapshot, &h.node))
    {
        *overall_status = ReturnSessionStatus::StatelessPermitted;
    }
}

pub(super) fn reverse_start_for_trace(trace: &Trace) -> Option<StartLocation> {
    let last_hop = trace.hops.last()?;
    match trace.disposition {
        FlowDisposition::Accepted => Some(StartLocation::node_vrf(
            last_hop.node.clone(),
            last_hop.vrf.clone(),
        )),
        FlowDisposition::DeliveredToSubnet | FlowDisposition::ExitsNetwork => {
            last_hop.steps.iter().rev().find_map(|step| match step {
                TraceHopStep::DeliveredToSubnet { egress_iface }
                | TraceHopStep::ExitsNetwork { egress_iface } => Some(StartLocation::interface(
                    last_hop.node.clone(),
                    egress_iface.clone(),
                )),
                _ => None,
            })
        }
        _ => None,
    }
}

pub(super) fn record_tc_nat_steps(
    transforms: &[(NatDirection, IpAddr, IpAddr)],
    dir_label: &str,
    iface: &str,
    steps: &mut Vec<TraceHopStep>,
) {
    for &(direction, original_ip, translated_ip) in transforms {
        steps.push(TraceHopStep::Transformed {
            rule_name: format!("tc_{dir_label}_{iface}"),
            direction,
            original_ip,
            translated_ip,
        });
    }
}
