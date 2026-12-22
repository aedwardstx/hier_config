use super::overlays::sync_bos_bits;
use super::security::{
    classify_reverse_trace_firewall_outcome, collect_conditional_predicates,
    dedup_consecutive_nodes, effective_final_flow_for_trace, lookup_interface_vrf,
    record_tc_nat_steps, resolve_start_location, reverse_start_for_trace, trace_nd_passed,
};
use super::{
    AclAction, BidirectionalTraceResult, CompactVisitKey, CompiledFailureMask, CompiledUrpf,
    ConcreteLbDecision, DEFAULT_VRF, FibAction, FirewallSessionTable, Flow, FlowDisposition,
    FlowWitness, HopState, IpAddr, Layer3Edge, LinuxPolicyDecision, MplsTtlMode, NatDirection,
    NatSessionEntry, NodeInterface, OverlayFrame, PacketEnvelope, PacketMeta, ResolvedPbrAction,
    ReturnSessionStatus, SYNTHETIC_L3VPN_VNI_BASE, StartLocation, StaticArpResolution, TcDirection,
    TcOutcome, TcpFlags, Trace, TraceCtx, TraceDag, TraceDagLeaf, TraceDagNode, TraceHop,
    TraceHopStep, TracerouteEngine, VisitStack, build_return_flow, check_packet_mtu,
    eval_concrete_inline_nfv_chain_with_meta, eval_concrete_lb_with_meta, eval_concrete_nat64_ha,
    eval_concrete_pbr_detailed, eval_linux_mangle, eval_linux_policy_rules, eval_tc_filters,
    is_ipv6_link_local, local_proxy_arp_edges, resolve_remote_vtep_vrf, resolve_static_arp_target,
    resolve_vtep_ip, tunnel_encap_overhead_bytes, verify_ipv6_nd_on_link, verify_ipv6_pmtud_return,
};

impl TracerouteEngine<'_> {
    /// Traces `flow` starting at `start` with an initial 6-bit IP DSCP value.
    pub fn trace_with_dscp(&self, start: &StartLocation, flow: Flow, dscp: u8) -> Vec<Trace> {
        self.trace_internal(start, flow, PacketMeta::with_dscp(dscp), None)
    }

    /// Traces `flow` starting at `start` with explicit initial [`PacketMeta`].
    pub fn trace_with_meta(
        &self,
        start: &StartLocation,
        flow: Flow,
        meta: PacketMeta,
    ) -> Vec<Trace> {
        self.trace_internal(start, flow, meta, None)
    }

    /// Traces a [`FlowWitness`] (`Flow` + [`PacketMeta`]) starting at `start`.
    pub fn trace_witness(
        &self,
        start: &StartLocation,
        witness: impl Into<FlowWitness>,
    ) -> Vec<Trace> {
        let w = witness.into();
        self.trace_with_meta(start, w.flow, w.meta)
    }

    /// Traces `flow` starting at `start` while recording new stateful firewall sessions
    /// and matching return flows against `sessions`.
    pub fn trace_with_sessions(
        &self,
        start: &StartLocation,
        flow: Flow,
        sessions: &mut FirewallSessionTable,
    ) -> Vec<Trace> {
        self.trace_internal(start, flow, PacketMeta::default(), Some(sessions))
    }

    /// Traces `flow` in the forward direction, captures branch-isolated stateful firewall and NAT
    /// sessions created along each forward ECMP branch, and automatically traces the return flow
    /// using the post-NAT final packet header strictly against that branch's own sessions
    /// (#8859, #8904), distinguishing symmetric HA session permit vs. `AsymmetricFirewallDrop`.
    pub fn trace_bidirectional(
        &self,
        start: &StartLocation,
        flow: Flow,
    ) -> Vec<BidirectionalTraceResult> {
        self.trace_bidirectional_witness(start, FlowWitness::from_flow(flow))
    }

    /// Traces a [`FlowWitness`] (`Flow` + [`PacketMeta`]) bidirectionally with branch-isolated
    /// stateful firewall and NAT session tracking.
    #[allow(clippy::too_many_lines)]
    pub fn trace_bidirectional_witness(
        &self,
        start: &StartLocation,
        witness: impl Into<FlowWitness>,
    ) -> Vec<BidirectionalTraceResult> {
        let w = witness.into();
        let flow = w.flow;
        let forward_branches = self.trace_internal_with_branch_sessions(start, flow, w.meta);
        let mut out = Vec::with_capacity(forward_branches.len());

        for (fwd, branch_sessions) in forward_branches {
            let fwd_cond = collect_conditional_predicates(std::slice::from_ref(&fwd));
            let fwd_nd_ok = self.check_ipv6_nd.then(|| trace_nd_passed(&fwd));
            if let Some(rev_start) = reverse_start_for_trace(&fwd) {
                let effective_fwd = effective_final_flow_for_trace(flow, &fwd, &branch_sessions);
                let rev_flow = build_return_flow(effective_fwd);
                let mut rev_sessions = branch_sessions;
                rev_sessions.set_return_trace(true);
                let mut rev_engine = *self;
                rev_engine.mpls_label_stack = &[];
                rev_engine.scoped_egress_iface = None;
                let mut rev_traces =
                    rev_engine.trace_with_sessions(&rev_start, rev_flow, &mut rev_sessions);

                let fwd_nodes: Vec<&str> = fwd.hops.iter().map(|h| h.node.as_str()).collect();
                let mut return_session_status = ReturnSessionStatus::NotApplicable;
                let mut asymmetric_return = false;

                for rtrace in &mut rev_traces {
                    let rev_nodes_reversed: Vec<&str> =
                        rtrace.hops.iter().rev().map(|h| h.node.as_str()).collect();
                    if dedup_consecutive_nodes(&fwd_nodes)
                        != dedup_consecutive_nodes(&rev_nodes_reversed)
                    {
                        asymmetric_return = true;
                    }
                    if self.stateful_return_check {
                        classify_reverse_trace_firewall_outcome(
                            self.dataplane.snapshot(),
                            &fwd_nodes,
                            rtrace,
                            &mut return_session_status,
                        );
                    }
                }

                let pmtud_ok = if self.check_ipv6_pmtud && flow.src_ip.is_ipv6() {
                    Some(verify_ipv6_pmtud_return(
                        self.dataplane,
                        flow,
                        &fwd,
                        &rev_sessions,
                    ))
                } else {
                    None
                };
                let nd_ok = fwd_nd_ok.map(|f_ok| f_ok && rev_traces.iter().all(trace_nd_passed));
                let mut all_cond = fwd_cond;
                for p in collect_conditional_predicates(&rev_traces) {
                    if !all_cond.contains(&p) {
                        all_cond.push(p);
                    }
                }

                out.push(BidirectionalTraceResult {
                    forward_flow: flow,
                    forward_trace: fwd,
                    reverse_flow: Some(rev_flow),
                    reverse_traces: rev_traces,
                    sessions: rev_sessions,
                    return_session_status,
                    asymmetric_return,
                    ipv6_pmtud_ok: pmtud_ok,
                    ipv6_nd_ok: nd_ok,
                    conditional_predicates: all_cond,
                });
            } else {
                out.push(BidirectionalTraceResult {
                    forward_flow: flow,
                    forward_trace: fwd,
                    reverse_flow: None,
                    reverse_traces: Vec::new(),
                    sessions: branch_sessions,
                    return_session_status: ReturnSessionStatus::NotApplicable,
                    asymmetric_return: false,
                    ipv6_pmtud_ok: None,
                    ipv6_nd_ok: fwd_nd_ok,
                    conditional_predicates: fwd_cond,
                });
            }
        }
        out
    }

    pub(super) fn trace_internal(
        &self,
        start: &StartLocation,
        flow: Flow,
        meta: PacketMeta,
        sessions: Option<&mut FirewallSessionTable>,
    ) -> Vec<Trace> {
        let env = PacketEnvelope::new(flow, meta).with_color(self.color);
        self.trace_envelope_core(start, env, sessions, false)
            .0
            .materialize_traces()
    }

    pub(super) fn trace_internal_with_branch_sessions(
        &self,
        start: &StartLocation,
        flow: Flow,
        meta: PacketMeta,
    ) -> Vec<(Trace, FirewallSessionTable)> {
        let mut initial = FirewallSessionTable::new();
        let env = PacketEnvelope::new(flow, meta).with_color(self.color);
        let (dag, branch_sessions) = self.trace_envelope_core(start, env, Some(&mut initial), true);
        let traces = dag.materialize_traces();
        let sessions = branch_sessions.unwrap_or_default();
        traces
            .into_iter()
            .enumerate()
            .map(|(i, trace)| {
                let s = sessions.get(i).cloned().unwrap_or_default();
                (trace, s)
            })
            .collect()
    }

    pub(super) fn trace_envelope_core(
        &self,
        start: &StartLocation,
        mut envelope: PacketEnvelope,
        sessions: Option<&mut FirewallSessionTable>,
        capture_branch_sessions: bool,
    ) -> (TraceDag, Option<Vec<FirewallSessionTable>>) {
        let early_empty = |disposition: FlowDisposition| {
            let dag = TraceDag {
                nodes: Vec::new(),
                leaves: vec![TraceDagLeaf {
                    tail_node: None,
                    disposition,
                }],
                truncated: false,
                total_branches_explored: 1,
            };
            let bs = capture_branch_sessions.then(|| vec![FirewallSessionTable::new()]);
            (dag, bs)
        };
        let flow = envelope.inner_flow;
        let meta = envelope.meta;
        if flow.src_ip.is_ipv6() != flow.dst_ip.is_ipv6() {
            return early_empty(FlowDisposition::InsufficientInfo);
        }
        let Some((node, vrf, ingress_iface)) = resolve_start_location(self.dataplane, start) else {
            return early_empty(FlowDisposition::InsufficientInfo);
        };
        if self.is_node_failed(&node)
            || ingress_iface
                .as_deref()
                .is_some_and(|iface| self.is_edge_failed(&node, iface))
        {
            return early_empty(FlowDisposition::InsufficientInfo);
        }
        if meta.ttl == Some(0) {
            let dag = TraceDag {
                nodes: vec![TraceDagNode {
                    parent: None,
                    hop: TraceHop {
                        node,
                        vrf,
                        steps: vec![TraceHopStep::TtlExceeded {
                            interface: ingress_iface,
                        }],
                    },
                }],
                leaves: vec![TraceDagLeaf {
                    tail_node: Some(0),
                    disposition: FlowDisposition::TtlExceeded,
                }],
                truncated: false,
                total_branches_explored: 1,
            };
            let bs = capture_branch_sessions.then(|| vec![FirewallSessionTable::new()]);
            return (dag, bs);
        }
        if envelope.overlay_stack.is_empty() && !self.mpls_label_stack.is_empty() {
            let init_ttl = match self.mpls_ttl_mode {
                MplsTtlMode::Pipe => 255,
                MplsTtlMode::Uniform => meta.effective_ttl(),
            };
            let tc = meta.dscp >> 3;
            let mut stack: Vec<crate::mpls::MplsLabelEntry> = self
                .mpls_label_stack
                .iter()
                .rev()
                .map(|&label| crate::mpls::MplsLabelEntry {
                    label,
                    tc,
                    bos: false,
                    ttl: init_ttl,
                })
                .collect();
            sync_bos_bits(&mut stack);
            envelope.overlay_stack.push(OverlayFrame::Mpls {
                stack,
                service_label: None,
                expected_egress_pe: None,
            });
        }
        let interner = self.dataplane.interner();
        let working_sessions = sessions.as_deref().cloned();
        let mut ctx = TraceCtx {
            visited: VisitStack::new(),
            failure_mask: CompiledFailureMask::compile(interner, self.fail_nodes, self.fail_edges),
            compiled_urpf: CompiledUrpf::compile(interner, self.urpf),
            dag: TraceDag::default(),
            current_parent: None,
            max_branches: self.max_branches.max(1),
            working_sessions,
            union_sessions: sessions,
            branch_sessions: capture_branch_sessions.then(Vec::new),
        };
        let hop = HopState {
            node: &node,
            vrf: &vrf,
            ingress_iface: ingress_iface.as_deref(),
            flow,
            meta,
            depth: 0,
        };
        self.visit_envelope(hop, envelope, &mut ctx);
        (ctx.dag, ctx.branch_sessions)
    }

    pub(super) fn visit_envelope(
        &self,
        hop: HopState<'_>,
        envelope: PacketEnvelope,
        ctx: &mut TraceCtx<'_>,
    ) {
        if ctx.is_truncated() {
            ctx.dag.truncated = true;
            return;
        }
        let cp = ctx.checkpoint_sessions();
        match envelope.overlay_stack.top() {
            Some(OverlayFrame::Mpls { .. }) => self.visit_mpls_hop(hop, envelope, ctx),
            Some(OverlayFrame::Srv6(_)) => self.visit_srv6_hop(hop, envelope, ctx),
            None => self.visit_hop_inner(hop, envelope.bgp_color, ctx),
        }
        ctx.rollback_sessions(cp);
    }

    pub(super) fn visit_hop(&self, hop: HopState<'_>, ctx: &mut TraceCtx<'_>) {
        if ctx.is_truncated() {
            ctx.dag.truncated = true;
            return;
        }
        let cp = ctx.checkpoint_sessions();
        self.visit_hop_inner(hop, self.color, ctx);
        ctx.rollback_sessions(cp);
    }

    #[allow(clippy::too_many_lines)]
    pub(super) fn visit_hop_inner(
        &self,
        mut hop: HopState<'_>,
        bgp_color: Option<u32>,
        ctx: &mut TraceCtx<'_>,
    ) {
        let key = CompactVisitKey::native(
            self.dataplane.interner(),
            hop.node,
            hop.vrf,
            hop.ingress_iface,
        );
        if hop.depth >= self.max_hops || ctx.visited.contains(key) {
            ctx.push_hop(hop, vec![TraceHopStep::LoopDetected], FlowDisposition::Loop);
            return;
        }

        let mut steps = Vec::new();
        if let Some(iface) = hop.ingress_iface {
            steps.push(TraceHopStep::EnteredInterface {
                interface: iface.to_string(),
            });

            // Linux `tc` ingress filters run before netfilter/ACL/routing.
            match self.apply_tc(&mut hop, iface, TcDirection::Ingress, &mut steps) {
                TcOutcome::Dropped => {
                    ctx.push_hop(hop, steps, FlowDisposition::DeniedIn);
                    return;
                }
                TcOutcome::Continue(Some(target_iface)) => {
                    let mark = ctx.visited.push(key);
                    self.handle_forward(hop, &target_iface, None, steps, ctx);
                    ctx.visited.pop(mark);
                    return;
                }
                TcOutcome::Continue(None) => {}
            }

            hop.meta = self.apply_linux_mangle(hop);

            if !self.check_urpf(
                hop.node,
                hop.vrf,
                iface,
                hop.flow,
                &ctx.compiled_urpf,
                &mut steps,
            ) || !self.check_interface_acl(&mut hop, iface, true, ctx.sessions_ref(), &mut steps)
            {
                ctx.push_hop(hop, steps, FlowDisposition::DeniedIn);
                return;
            }

            self.record_cbac_session(hop.node, iface, false, hop.flow, ctx.sessions_mut());
        } else {
            hop.meta = self.apply_linux_mangle(hop);
        }

        let pre_dnat_flow = hop.flow;
        if let Some(device) = self.dataplane.snapshot().device(hop.node)
            && let Some((nat64_flow, nat64_step)) = eval_concrete_nat64_ha(
                Some(self.dataplane.snapshot()),
                &device.neutral,
                hop.node,
                hop.vrf,
                hop.ingress_iface,
                None,
                hop.flow,
                ctx.sessions_mut(),
            )
        {
            steps.push(nat64_step);
            hop.flow = nat64_flow;
        } else {
            hop.flow = self.apply_nat_step(
                hop,
                hop.ingress_iface,
                NatDirection::Destination,
                ctx.sessions_mut(),
                &mut steps,
            );
        }
        hop.meta.pre_dnat_flow = (hop.flow != pre_dnat_flow).then_some(pre_dnat_flow);
        if let Some(iface) = hop.ingress_iface
            && hop.flow != pre_dnat_flow
        {
            self.record_cbac_session(hop.node, iface, false, hop.flow, ctx.sessions_mut());
        }

        let mark = ctx.visited.push(key);
        self.route_after_dnat(hop, bgp_color, steps, ctx);
        ctx.visited.pop(mark);
    }

    pub(super) fn route_after_dnat(
        &self,
        hop: HopState<'_>,
        bgp_color: Option<u32>,
        mut steps: Vec<TraceHopStep>,
        ctx: &mut TraceCtx<'_>,
    ) {
        let is_local_accept = self
            .dataplane
            .vrf_fib(hop.node, hop.vrf)
            .and_then(|fib| fib.lookup(hop.flow.dst_ip))
            .is_some_and(|actions| actions.contains(&FibAction::Accept));
        if !is_local_accept
            && let Some(iface) = hop.ingress_iface
            && let Some(pbr_decision) = eval_concrete_pbr_detailed(
                self.dataplane,
                hop.node,
                hop.vrf,
                iface,
                hop.flow,
                hop.meta,
            )
        {
            steps.push(TraceHopStep::PbrMatched {
                policy_name: pbr_decision.policy_name,
                sequence: pbr_decision.sequence,
                entry_name: pbr_decision.entry_name,
                action: pbr_decision.action_kind,
                selected_next_hop: pbr_decision.selected_next_hop,
                target: pbr_decision.target,
                failover: pbr_decision.failover,
                fell_back_to_fib: pbr_decision.fell_back_to_fib,
            });
            if let Some(pbr_action) = &pbr_decision.resolved_action {
                self.execute_pbr_action(hop, pbr_action, &steps, ctx);
                return;
            }
        }

        if let Some(lb_decision) =
            eval_concrete_lb_with_meta(self.dataplane, hop.node, hop.vrf, hop.flow, hop.meta)
        {
            self.execute_lb_decision(hop, lb_decision, &steps, ctx);
            return;
        }

        // Linux policy routing (`ip rule`) table selection / blackhole / unreachable.
        if let Some((priority, decision)) = eval_linux_policy_rules(
            self.dataplane,
            hop.node,
            hop.ingress_iface,
            hop.flow,
            hop.meta,
        ) {
            let table = match &decision {
                LinuxPolicyDecision::LookupTable(t) => Some(t.clone()),
                LinuxPolicyDecision::Blackhole | LinuxPolicyDecision::Unreachable => None,
            };
            steps.push(TraceHopStep::LinuxPolicyRuleMatched { priority, table });
            match decision {
                LinuxPolicyDecision::Blackhole => {
                    self.execute_fib_action(hop, &FibAction::DropNullRoute, &steps, ctx);
                    return;
                }
                LinuxPolicyDecision::Unreachable => {
                    ctx.push_no_route(hop, steps);
                    return;
                }
                LinuxPolicyDecision::LookupTable(target_vrf) => {
                    if let Some(actions) = self
                        .dataplane
                        .vrf_fib(hop.node, &target_vrf)
                        .and_then(|fib| fib.lookup(hop.flow.dst_ip))
                    {
                        let target_hop = HopState {
                            vrf: &target_vrf,
                            ..hop
                        };
                        for action in actions {
                            if ctx.is_truncated() {
                                ctx.dag.truncated = true;
                                break;
                            }
                            self.execute_fib_action(target_hop, action, &steps, ctx);
                        }
                        return;
                    }
                }
            }
        }

        if !is_local_accept && self.try_impose_overlay(hop, bgp_color, &steps, ctx) {
            return;
        }

        self.route_via_fib(hop, &steps, ctx);
    }

    pub(super) fn apply_linux_mangle(&self, hop: HopState<'_>) -> PacketMeta {
        if let Some(device) = self.dataplane.snapshot().device(hop.node)
            && device
                .vendor_ext
                .as_deref()
                .is_some_and(|ve| !ve.data().linux_mangle_rules.is_empty())
        {
            eval_linux_mangle(device, hop.ingress_iface, hop.flow, hop.meta)
        } else {
            hop.meta
        }
    }

    pub(super) fn route_via_fib(
        &self,
        hop: HopState<'_>,
        steps: &[TraceHopStep],
        ctx: &mut TraceCtx<'_>,
    ) {
        if let IpAddr::V6(v6) = hop.flow.dst_ip
            && is_ipv6_link_local(v6)
        {
            if self.device_owns_ip(hop.node, Some(hop.vrf), hop.flow.dst_ip)
                || self.device_owns_link_local(hop.node, hop.vrf, v6)
            {
                self.execute_fib_action(hop, &FibAction::Accept, steps, ctx);
                return;
            }
            if let Some(ll_iface) = self.find_link_local_egress_iface(hop, v6) {
                self.execute_fib_action(
                    hop,
                    &FibAction::Forward {
                        egress_iface: ll_iface,
                        arp_ip: Some(hop.flow.dst_ip),
                    },
                    steps,
                    ctx,
                );
                return;
            }
        }

        let Some(actions) = self
            .dataplane
            .vrf_fib(hop.node, hop.vrf)
            .and_then(|fib| fib.lookup(hop.flow.dst_ip))
        else {
            ctx.push_no_route(hop, steps.to_vec());
            return;
        };

        for action in actions {
            if ctx.is_truncated() {
                ctx.dag.truncated = true;
                break;
            }
            self.execute_fib_action(hop, action, steps, ctx);
        }
    }

    pub(super) fn device_owns_link_local(
        &self,
        node: &str,
        vrf: &str,
        v6: std::net::Ipv6Addr,
    ) -> bool {
        let Some(dev) = self.dataplane.snapshot().device(node) else {
            return false;
        };
        dev.neutral.interfaces.values().any(|i| {
            i.is_enabled()
                && i.vrf().unwrap_or(DEFAULT_VRF) == vrf
                && (i.ipv6_addresses().iter().any(|p| p.addr() == v6)
                    || hier_config_topology::deterministic_link_local_ipv6(node, &i.name) == v6)
        })
    }

    pub(super) fn find_link_local_egress_iface(
        &self,
        hop: HopState<'_>,
        dst_ll: std::net::Ipv6Addr,
    ) -> Option<String> {
        let scoped = if hop.depth == 0 {
            self.scoped_egress_iface
        } else {
            None
        };
        let interner = self.dataplane.interner();
        if let Some(vrf_id) = interner.vrf_id_by_name(hop.node, hop.vrf) {
            for &eg_gid in self.dataplane.link_local_egress_ifaces(vrf_id, dst_ll) {
                let (_, iface_name) = interner.iface_parts(eg_gid);
                if scoped.is_none_or(|req_if| iface_name == req_if) {
                    return Some(iface_name.to_string());
                }
            }
            return None;
        }
        for edge in self.dataplane.topology().layer3.edges() {
            if edge.node1.node != hop.node || edge.vrf != hop.vrf {
                continue;
            }
            if let Some(req_if) = scoped
                && edge.node1.interface != req_if
            {
                continue;
            }
            if edge.ip2 == IpAddr::V6(dst_ll)
                || hier_config_topology::deterministic_link_local_ipv6(
                    &edge.node2.node,
                    &edge.node2.interface,
                ) == dst_ll
            {
                return Some(edge.node1.interface.clone());
            }
        }
        None
    }

    pub(super) fn execute_lb_decision(
        &self,
        hop: HopState<'_>,
        decision: ConcreteLbDecision,
        base_steps: &[TraceHopStep],
        ctx: &mut TraceCtx<'_>,
    ) {
        match decision {
            ConcreteLbDecision::DeniedBySourceAcl {
                acl_name,
                matched_line,
            } => {
                let mut steps = base_steps.to_vec();
                steps.push(TraceHopStep::DeniedByIngressAcl {
                    acl_name,
                    matched_line,
                });
                ctx.push_hop(hop, steps, FlowDisposition::DeniedIn);
            }
            ConcreteLbDecision::NoHealthyMembers => {
                ctx.push_no_route(hop, base_steps.to_vec());
            }
            ConcreteLbDecision::FanOut(branches) => {
                for branch in branches {
                    if ctx.is_truncated() {
                        ctx.dag.truncated = true;
                        break;
                    }
                    let cp = ctx.checkpoint_sessions();
                    let mut steps = base_steps.to_vec();
                    let vs_name = branch.virtual_server.clone();
                    steps.push(TraceHopStep::LoadBalanced {
                        virtual_server: branch.virtual_server,
                        pool: branch.pool,
                        vip: branch.vip,
                        member_ip: branch.member_ip,
                        member_port: branch.member_port,
                        snat_ip: branch.snat_ip,
                    });
                    if let Some(table) = ctx.sessions_mut() {
                        table.insert_nat_session(NatSessionEntry {
                            node: hop.node.to_string(),
                            forward_direction: NatDirection::Destination,
                            original_ip: hop.flow.dst_ip,
                            translated_ip: branch.rewritten_flow.dst_ip,
                            original_port: hop.flow.dst_port,
                            translated_port: branch.rewritten_flow.dst_port,
                            ip_protocol: hop.flow.ip_protocol,
                            rule_name: format!("lb_vip:{vs_name}"),
                        });
                        if let Some(snat_ip) = branch.snat_ip {
                            table.insert_nat_session(NatSessionEntry {
                                node: hop.node.to_string(),
                                forward_direction: NatDirection::Source,
                                original_ip: hop.flow.src_ip,
                                translated_ip: snat_ip,
                                original_port: hop.flow.src_port,
                                translated_port: branch.rewritten_flow.src_port,
                                ip_protocol: hop.flow.ip_protocol,
                                rule_name: format!("lb_snat:{vs_name}"),
                            });
                        }
                    }
                    if let Some(action) = &branch.fib_action {
                        let branch_hop = HopState {
                            flow: branch.rewritten_flow,
                            ..hop
                        };
                        self.execute_fib_action(branch_hop, action, &steps, ctx);
                    } else {
                        ctx.push_no_route(hop, steps);
                    }
                    ctx.rollback_sessions(cp);
                }
            }
        }
    }

    pub(super) fn execute_pbr_action(
        &self,
        hop: HopState<'_>,
        pbr_action: &ResolvedPbrAction,
        steps: &[TraceHopStep],
        ctx: &mut TraceCtx<'_>,
    ) {
        let single;
        let actions: &[FibAction] = match pbr_action {
            ResolvedPbrAction::Drop => {
                single = [FibAction::DropNullRoute];
                &single
            }
            ResolvedPbrAction::NextVrf(next_vrf) => {
                single = [FibAction::NextVrf(next_vrf.clone())];
                &single
            }
            ResolvedPbrAction::Forward(pbr_actions) => pbr_actions,
        };
        for action in actions {
            if ctx.is_truncated() {
                ctx.dag.truncated = true;
                break;
            }
            self.execute_fib_action(hop, action, steps, ctx);
        }
    }

    pub(super) fn accept_fib_hop(
        &self,
        hop: HopState<'_>,
        mut steps: Vec<TraceHopStep>,
        ctx: &mut TraceCtx<'_>,
    ) {
        if !self.check_accept_zone_policy(hop, ctx.sessions_mut(), &mut steps) {
            ctx.push_hop(hop, steps, FlowDisposition::DeniedIn);
            return;
        }
        if self.ignore_filters {
            if let Some(acl_name) = self.junos_protect_re_acl_name(hop) {
                steps.push(TraceHopStep::FilterSkipped {
                    filter_name: acl_name,
                    direction: "protect_re".to_string(),
                });
            }
            if let Some(copp_name) = self.defined_copp_acl_name(hop) {
                steps.push(TraceHopStep::FilterSkipped {
                    filter_name: copp_name,
                    direction: "protect_re".to_string(),
                });
            }
        } else {
            for eval_res in [
                self.eval_junos_protect_re_filter(hop),
                self.eval_defined_copp_filter(hop),
            ]
            .into_iter()
            .flatten()
            {
                let (filter_name, res) = eval_res;
                let permitted = res.action != AclAction::Deny;
                steps.push(TraceHopStep::CoppOrLo0Evaluated {
                    filter_name: filter_name.clone(),
                    permitted,
                    matched_line: res.matched_line,
                });
                if !permitted {
                    steps.push(TraceHopStep::DeniedByIngressAcl {
                        acl_name: filter_name,
                        matched_line: res.matched_line,
                    });
                    ctx.push_hop(hop, steps, FlowDisposition::DeniedIn);
                    return;
                }
                steps.push(TraceHopStep::PermittedByIngressAcl {
                    acl_name: filter_name,
                    matched_line: res.matched_line,
                });
            }
        }
        steps.push(TraceHopStep::Accepted {
            vrf: hop.vrf.to_string(),
        });
        ctx.push_hop(hop, steps, FlowDisposition::Accepted);
    }

    pub(super) fn execute_fib_action(
        &self,
        hop: HopState<'_>,
        action: &FibAction,
        base_steps: &[TraceHopStep],
        ctx: &mut TraceCtx<'_>,
    ) {
        let cp = ctx.checkpoint_sessions();
        self.execute_fib_action_inner(hop, action, base_steps, ctx);
        ctx.rollback_sessions(cp);
    }

    pub(super) fn execute_fib_action_inner(
        &self,
        hop: HopState<'_>,
        action: &FibAction,
        base_steps: &[TraceHopStep],
        ctx: &mut TraceCtx<'_>,
    ) {
        let mut steps = base_steps.to_vec();
        steps.push(TraceHopStep::Routed {
            vrf: hop.vrf.to_string(),
            action: action.clone(),
        });

        match action {
            FibAction::Accept => self.accept_fib_hop(hop, steps, ctx),
            FibAction::DropNullRoute => {
                steps.push(TraceHopStep::NullRouted {
                    vrf: hop.vrf.to_string(),
                });
                ctx.push_hop(hop, steps, FlowDisposition::NullRouted);
            }
            FibAction::NextVrf(next_vrf) => {
                let prev_parent = ctx.push_intermediate_hop(TraceHop {
                    node: hop.node.to_string(),
                    vrf: hop.vrf.to_string(),
                    steps,
                });
                self.visit_hop(
                    HopState {
                        vrf: next_vrf,
                        ingress_iface: None,
                        depth: hop.depth + 1,
                        ..hop
                    },
                    ctx,
                );
                ctx.current_parent = prev_parent;
            }
            FibAction::DeliverToSubnet { iface } => {
                self.handle_deliver_to_subnet(hop, iface, steps, ctx);
            }
            FibAction::Forward {
                egress_iface,
                arp_ip,
            } => {
                self.handle_forward(hop, egress_iface, *arp_ip, steps, ctx);
            }
        }
    }

    pub(super) fn apply_egress_pipeline<'b>(
        &self,
        mut hop: HopState<'b>,
        egress_iface: &str,
        steps: &mut Vec<TraceHopStep>,
        ctx: &mut TraceCtx<'_>,
    ) -> Option<(HopState<'b>, String)> {
        if !self.check_zone_policy(hop, egress_iface, ctx.sessions_mut(), steps) {
            ctx.push_hop(hop, std::mem::take(steps), FlowDisposition::DeniedOut);
            return None;
        }
        let pre_snat_flow = hop.flow;
        let already_nat64_translated = hop
            .meta
            .pre_dnat_flow
            .is_some_and(|pre| pre.src_ip.is_ipv4() != hop.flow.src_ip.is_ipv4());
        if !already_nat64_translated
            && let Some(device) = self.dataplane.snapshot().device(hop.node)
            && let Some((nat64_flow, nat64_step)) = eval_concrete_nat64_ha(
                Some(self.dataplane.snapshot()),
                &device.neutral,
                hop.node,
                hop.vrf,
                hop.ingress_iface,
                Some(egress_iface),
                hop.flow,
                ctx.sessions_mut(),
            )
        {
            steps.push(nat64_step);
            hop.flow = nat64_flow;
        } else {
            hop.flow = self.apply_nat_step(
                hop,
                Some(egress_iface),
                NatDirection::Source,
                ctx.sessions_mut(),
                steps,
            );
        }
        let skip_hop0_user_egress_acl = self.router_originated_control_plane
            && hop.depth == 0
            && hop.ingress_iface.is_none()
            && !self.has_local_output_policy(hop.node);
        if !skip_hop0_user_egress_acl
            && !self.check_interface_acl(&mut hop, egress_iface, false, ctx.sessions_ref(), steps)
        {
            ctx.push_hop(hop, std::mem::take(steps), FlowDisposition::DeniedOut);
            return None;
        }
        let tun_overhead = self
            .dataplane
            .snapshot()
            .device(hop.node)
            .and_then(|d| d.neutral.interfaces.get(egress_iface))
            .map_or(0, tunnel_encap_overhead_bytes);
        if let Some(mtu_step) = check_packet_mtu(
            self.dataplane.snapshot(),
            hop.node,
            egress_iface,
            (self.packet_size_bytes, tun_overhead, 0),
            self.df_bit,
            hop.flow.dst_ip.is_ipv6(),
        ) {
            steps.push(mtu_step);
            ctx.push_hop(hop, std::mem::take(steps), FlowDisposition::MtuExceeded);
            return None;
        }
        self.record_cbac_session(hop.node, egress_iface, true, hop.flow, ctx.sessions_mut());
        if hop.flow != pre_snat_flow {
            self.record_cbac_session(
                hop.node,
                egress_iface,
                true,
                pre_snat_flow,
                ctx.sessions_mut(),
            );
        }
        let TcOutcome::Continue(redirect_iface) =
            self.apply_tc(&mut hop, egress_iface, TcDirection::Egress, steps)
        else {
            ctx.push_hop(hop, std::mem::take(steps), FlowDisposition::DeniedOut);
            return None;
        };
        let effective_iface = redirect_iface.unwrap_or_else(|| egress_iface.to_string());
        Some((hop, effective_iface))
    }

    pub(super) fn try_resolve_static_arp(
        &self,
        hop: HopState<'_>,
        effective_iface: &str,
        target_ip: IpAddr,
        steps: &mut Vec<TraceHopStep>,
        ctx: &mut TraceCtx<'_>,
    ) -> bool {
        let Some(arp_res) =
            resolve_static_arp_target(self.dataplane, hop.node, effective_iface, target_ip)
        else {
            return false;
        };
        match arp_res {
            StaticArpResolution::Peers {
                egress_iface: resolved_iface,
                peers,
            } => {
                self.transmit_iter(
                    hop,
                    &resolved_iface,
                    peers.iter().map(|p| (p, hop.vrf, &[][..])),
                    steps,
                    ctx,
                );
            }
            StaticArpResolution::Deliver {
                egress_iface: resolved_iface,
            } => {
                steps.push(TraceHopStep::DeliveredToSubnet {
                    egress_iface: resolved_iface,
                });
                ctx.push_hop(
                    hop,
                    std::mem::take(steps),
                    FlowDisposition::DeliveredToSubnet,
                );
            }
        }
        true
    }

    pub(super) fn handle_deliver_to_subnet(
        &self,
        hop: HopState<'_>,
        iface: &str,
        mut steps: Vec<TraceHopStep>,
        ctx: &mut TraceCtx<'_>,
    ) {
        let Some((hop, effective_iface)) = self.apply_egress_pipeline(hop, iface, &mut steps, ctx)
        else {
            return;
        };

        let endpoint = NodeInterface::new(hop.node.to_string(), effective_iface.clone());
        let matching_peers: Vec<&Layer3Edge> = self
            .dataplane
            .topology()
            .layer3
            .neighbors(&endpoint)
            .into_iter()
            .filter(|edge| {
                edge.ip2 == hop.flow.dst_ip
                    && !self.is_edge_failed_ctx(ctx, hop.node, &effective_iface)
                    && !self.is_edge_failed_ctx(ctx, &edge.node2.node, &edge.node2.interface)
            })
            .collect();

        if self.check_ipv6_nd && hop.flow.dst_ip.is_ipv6() {
            let peer_ep = matching_peers.first().map(|e| &e.node2);
            let (permitted, blocking_acl) =
                verify_ipv6_nd_on_link(self.dataplane, hop.node, &effective_iface, peer_ep);
            steps.push(TraceHopStep::Ipv6NeighborDiscoveryChecked {
                interface: effective_iface.clone(),
                permitted,
                blocking_acl,
            });
            if !permitted {
                steps.push(TraceHopStep::NeighborUnreachable {
                    egress_iface: effective_iface,
                    arp_ip: hop.flow.dst_ip,
                });
                ctx.push_hop(hop, steps, FlowDisposition::NeighborUnreachable);
                return;
            }
        }

        if matching_peers.is_empty() {
            self.finish_deliver_without_direct_peer(hop, &effective_iface, steps, ctx);
            return;
        }

        self.transmit_to_peers(hop, &effective_iface, &matching_peers, &steps, ctx);
    }

    pub(super) fn finish_deliver_without_direct_peer(
        &self,
        hop: HopState<'_>,
        effective_iface: &str,
        mut steps: Vec<TraceHopStep>,
        ctx: &mut TraceCtx<'_>,
    ) {
        if self.try_resolve_static_arp(hop, effective_iface, hop.flow.dst_ip, &mut steps, ctx) {
            return;
        }

        let proxy_peers: Vec<&Layer3Edge> = local_proxy_arp_edges(
            self.dataplane,
            hop.node,
            effective_iface,
            hop.ingress_iface,
            hop.flow.dst_ip.is_ipv6(),
        )
        .into_iter()
        .filter_map(|(edge, peer_if)| {
            let in_peer_subnet = match hop.flow.dst_ip {
                IpAddr::V4(v4) => peer_if.ipv4_addresses().iter().any(|p| p.contains(v4)),
                IpAddr::V6(v6) => peer_if.ipv6_addresses().iter().any(|p| p.contains(v6)),
            };
            (in_peer_subnet && hop.flow.dst_ip != edge.ip1).then_some(edge)
        })
        .collect();
        if !proxy_peers.is_empty() {
            self.transmit_to_peers(hop, effective_iface, &proxy_peers, &steps, ctx);
            return;
        }

        if self.dataplane.is_ip_owned(hop.flow.dst_ip) {
            steps.push(TraceHopStep::NeighborUnreachable {
                egress_iface: effective_iface.to_string(),
                arp_ip: hop.flow.dst_ip,
            });
            ctx.push_hop(hop, steps, FlowDisposition::NeighborUnreachable);
        } else {
            steps.push(TraceHopStep::DeliveredToSubnet {
                egress_iface: effective_iface.to_string(),
            });
            ctx.push_hop(hop, steps, FlowDisposition::DeliveredToSubnet);
        }
    }

    #[allow(clippy::too_many_lines)]
    pub(super) fn handle_forward(
        &self,
        hop: HopState<'_>,
        egress_iface: &str,
        arp_ip: Option<IpAddr>,
        mut steps: Vec<TraceHopStep>,
        ctx: &mut TraceCtx<'_>,
    ) {
        let Some((hop, effective_iface)) =
            self.apply_egress_pipeline(hop, egress_iface, &mut steps, ctx)
        else {
            return;
        };

        let endpoint = NodeInterface::new(hop.node.to_string(), effective_iface.clone());
        let peer_is_v6 = arp_ip.map_or_else(|| hop.flow.dst_ip.is_ipv6(), |ip| ip.is_ipv6());
        let all_peers: Vec<&Layer3Edge> = self
            .dataplane
            .topology()
            .layer3
            .neighbors(&endpoint)
            .into_iter()
            .filter(|edge| {
                !self.is_edge_failed_ctx(ctx, hop.node, &effective_iface)
                    && !self.is_edge_failed_ctx(ctx, &edge.node2.node, &edge.node2.interface)
                    && (edge.ip2.is_ipv6() == peer_is_v6
                        || arp_ip.is_some_and(|ip| {
                            if let IpAddr::V6(v6) = ip {
                                is_ipv6_link_local(v6)
                                    && hier_config_topology::deterministic_link_local_ipv6(
                                        &edge.node2.node,
                                        &edge.node2.interface,
                                    ) == v6
                            } else {
                                false
                            }
                        }))
            })
            .collect();

        if let Some(target_ip) = arp_ip {
            if self.try_handle_evpn_vtep_forward(hop, target_ip, &steps, ctx) {
                return;
            }
            let matching: Vec<&Layer3Edge> = all_peers
                .into_iter()
                .filter(|edge| {
                    edge.ip2 == target_ip
                        || (if let IpAddr::V6(v6) = target_ip {
                            is_ipv6_link_local(v6)
                                && hier_config_topology::deterministic_link_local_ipv6(
                                    &edge.node2.node,
                                    &edge.node2.interface,
                                ) == v6
                        } else {
                            false
                        })
                })
                .collect();
            if self.check_ipv6_nd && target_ip.is_ipv6() {
                let peer_ep = matching.first().map(|e| &e.node2);
                let (permitted, blocking_acl) =
                    verify_ipv6_nd_on_link(self.dataplane, hop.node, &effective_iface, peer_ep);
                steps.push(TraceHopStep::Ipv6NeighborDiscoveryChecked {
                    interface: effective_iface.clone(),
                    permitted,
                    blocking_acl,
                });
                if !permitted {
                    steps.push(TraceHopStep::NeighborUnreachable {
                        egress_iface: effective_iface,
                        arp_ip: target_ip,
                    });
                    ctx.push_hop(hop, steps, FlowDisposition::NeighborUnreachable);
                    return;
                }
            }
            if matching.is_empty() {
                if self.try_resolve_static_arp(hop, &effective_iface, target_ip, &mut steps, ctx) {
                    return;
                }
                steps.push(TraceHopStep::NeighborUnreachable {
                    egress_iface: effective_iface,
                    arp_ip: target_ip,
                });
                ctx.push_hop(hop, steps, FlowDisposition::NeighborUnreachable);
                return;
            }
            self.transmit_to_peers(hop, &effective_iface, &matching, &steps, ctx);
            return;
        }

        // Interface-only static route: prefer exact dst_ip peer, else any L3 neighbor, else ExitsNetwork.
        let exact: Vec<&Layer3Edge> = all_peers
            .iter()
            .copied()
            .filter(|edge| edge.ip2 == hop.flow.dst_ip)
            .collect();
        let chosen = if exact.is_empty() { all_peers } else { exact };
        if chosen.is_empty() {
            let topo_tunnels = &self.dataplane.topology().tunnel_edges;
            let tunnel_indices = self
                .dataplane
                .interner()
                .iface_id_by_name(hop.node, &effective_iface)
                .map_or(&[][..], |gid| self.dataplane.tunnel_edges_for_src(gid));
            if !tunnel_indices.is_empty() {
                self.transmit_iter(
                    hop,
                    &effective_iface,
                    tunnel_indices.iter().map(|&idx| {
                        let te = &topo_tunnels[idx];
                        (&te.node2, te.vrf.as_str(), &[][..])
                    }),
                    &steps,
                    ctx,
                );
                return;
            }
            steps.push(TraceHopStep::ExitsNetwork {
                egress_iface: effective_iface,
            });
            ctx.push_hop(hop, steps, FlowDisposition::ExitsNetwork);
            return;
        }

        self.transmit_to_peers(hop, &effective_iface, &chosen, &steps, ctx);
    }

    #[allow(clippy::too_many_lines)]
    pub(super) fn try_handle_evpn_vtep_forward(
        &self,
        hop: HopState<'_>,
        vtep_ip: IpAddr,
        steps: &[TraceHopStep],
        ctx: &mut TraceCtx<'_>,
    ) -> bool {
        let Some(evpn_rib) = self.dataplane.evpn_rib(hop.node) else {
            return false;
        };
        let matching_r5 = evpn_rib
            .type5_routes
            .iter()
            .filter(|r| {
                r.vrf == hop.vrf
                    && r.vtep_ip == vtep_ip
                    && crate::firewall::ip_prefix_contains(r.prefix, hop.flow.dst_ip)
            })
            .max_by_key(|r| r.prefix.prefix_len());
        let Some(r5) = matching_r5 else {
            return false;
        };

        // Synthetic L3VPN (`vpnv4` / `vpnv6`) route over MPLS or SRv6 core!
        if r5.vni >= SYNTHETIC_L3VPN_VNI_BASE {
            if self.dataplane.srv6().is_active
                && let Some(headend) = self.dataplane.srv6().lookup_headend(
                    hop.node,
                    hop.vrf,
                    hop.flow.dst_ip,
                    self.color,
                )
            {
                let mut frr_engine = *self;
                frr_engine.fast_reroute = true;
                frr_engine.impose_srv6_headend(hop, headend, self.color, steps, true, ctx);
                return true;
            }
            if self.dataplane.mpls().is_active {
                let target_vrf = self
                    .dataplane
                    .snapshot()
                    .device(&r5.origin_node)
                    .and_then(|dev| resolve_remote_vtep_vrf(&dev.neutral, r5))
                    .unwrap_or_else(|| r5.vrf.clone());
                let svc_label = 24_000u32.saturating_add(r5.vni - SYNTHETIC_L3VPN_VNI_BASE);
                let Some(ftn) =
                    self.dataplane
                        .mpls()
                        .lookup_ftn(hop.node, DEFAULT_VRF, vtep_ip, self.color)
                else {
                    let mut broken_steps = steps.to_vec();
                    broken_steps.push(TraceHopStep::MplsLspBroken {
                        reason: format!(
                            "missing MPLS transport FTN for BGP VPN next-hop {vtep_ip} ({}) at {}",
                            r5.origin_node, hop.node
                        ),
                        next_hop_node: Some(r5.origin_node.clone()),
                        egress_iface: None,
                    });
                    ctx.push_hop(hop, broken_steps, FlowDisposition::MplsLspBroken);
                    return true;
                };
                let svc_tuple = (svc_label, format!("vpn:{target_vrf}"));
                let mut frr_engine = *self;
                frr_engine.fast_reroute = true;
                frr_engine.impose_mpls_ftn(
                    hop,
                    ftn,
                    Some(&svc_tuple),
                    Some(&r5.origin_node),
                    self.color,
                    steps,
                    true,
                    ctx,
                );
                return true;
            }
        }

        let local_vtep_ip = self
            .dataplane
            .snapshot()
            .device(hop.node)
            .and_then(|dev| {
                dev.neutral
                    .vxlan_vnis()
                    .and_then(|m| {
                        m.values()
                            .find(|cfg| cfg.is_l3 && cfg.vrf.as_deref() == Some(hop.vrf))
                    })
                    .and_then(|cfg| resolve_vtep_ip(&dev.neutral, cfg))
            })
            .unwrap_or(hop.flow.src_ip);

        let udp_port = self
            .dataplane
            .snapshot()
            .device(hop.node)
            .and_then(|dev| dev.neutral.vxlan_vnis()?.get(&r5.vni))
            .map_or(4_789, |cfg| cfg.udp_port);

        let outer_flow = Flow {
            src_ip: local_vtep_ip,
            dst_ip: vtep_ip,
            ip_protocol: 17,
            src_port: 49_152,
            dst_port: udp_port,
            icmp_type: 0,
            icmp_code: 0,
            tcp_flags: TcpFlags::default(),
        };
        let vxlan_overhead: u32 = if vtep_ip.is_ipv6() { 70 } else { 50 };
        let underlay_engine = if self.packet_size_bytes > 0 {
            self.with_packet_size(
                self.packet_size_bytes.saturating_add(vxlan_overhead),
                self.df_bit || vtep_ip.is_ipv6(),
            )
        } else {
            *self
        };
        let underlay_traces = underlay_engine.trace(
            &StartLocation::NodeVrf {
                node: hop.node.to_string(),
                vrf: DEFAULT_VRF.to_string(),
            },
            outer_flow,
        );

        let prev_parent = ctx.push_intermediate_hop(TraceHop {
            node: hop.node.to_string(),
            vrf: hop.vrf.to_string(),
            steps: steps.to_vec(),
        });

        if underlay_traces.is_empty() {
            ctx.record_current_leaf(FlowDisposition::NoRoute);
            ctx.current_parent = prev_parent;
            return true;
        }

        let overlay_parent = ctx.current_parent;
        for utrace in underlay_traces {
            if ctx.is_truncated() {
                ctx.dag.truncated = true;
                break;
            }
            ctx.current_parent = overlay_parent;
            let remote_node = utrace.hops.last().map(|h| h.node.clone());
            for uhop in utrace.hops {
                let _ = ctx.push_intermediate_hop(uhop);
            }

            if utrace.disposition == FlowDisposition::Accepted
                && let Some(remote) = remote_node
                && let Some(target_vrf) = self
                    .dataplane
                    .snapshot()
                    .device(&remote)
                    .and_then(|dev| resolve_remote_vtep_vrf(&dev.neutral, r5))
            {
                self.visit_hop(
                    HopState {
                        node: &remote,
                        vrf: &target_vrf,
                        ingress_iface: None,
                        depth: hop.depth + 1,
                        ..hop
                    },
                    ctx,
                );
            } else {
                let disp = if utrace.disposition == FlowDisposition::Accepted {
                    FlowDisposition::NoRoute
                } else {
                    utrace.disposition
                };
                ctx.record_current_leaf(disp);
            }
        }

        ctx.current_parent = prev_parent;
        true
    }

    pub(super) fn apply_tc(
        &self,
        hop: &mut HopState<'_>,
        iface: &str,
        dir: TcDirection,
        steps: &mut Vec<TraceHopStep>,
    ) -> TcOutcome {
        let Some(device) = self.dataplane.snapshot().device(hop.node) else {
            return TcOutcome::Continue(None);
        };
        if device
            .vendor_ext
            .as_deref()
            .is_none_or(|ve| ve.data().linux_tc.filters.is_empty())
        {
            return TcOutcome::Continue(None);
        }
        let tc_res = eval_tc_filters(device, iface, dir, hop.flow, hop.meta);
        let dir_label = match dir {
            TcDirection::Ingress => "ingress",
            TcDirection::Egress => "egress",
        };
        record_tc_nat_steps(&tc_res.nat_transforms, dir_label, iface, steps);
        hop.flow = tc_res.flow;
        hop.meta = tc_res.meta;
        if tc_res.dropped {
            steps.push(TraceHopStep::TcDropped {
                interface: iface.to_string(),
                direction: dir,
                priority: tc_res.drop_priority.unwrap_or(0),
            });
            return TcOutcome::Dropped;
        }
        if dir == TcDirection::Egress
            && let Some(cid) = tc_res.class_handle
        {
            steps.push(TraceHopStep::TcClassified {
                interface: iface.to_string(),
                class_handle: cid,
            });
        }
        if let Some(target_iface) = tc_res.redirect_iface {
            steps.push(TraceHopStep::TcRedirected {
                from_iface: iface.to_string(),
                target_iface: target_iface.clone(),
            });
            return TcOutcome::Continue(Some(target_iface));
        }
        TcOutcome::Continue(None)
    }

    pub(super) fn transmit_to_peers(
        &self,
        hop: HopState<'_>,
        egress_iface: &str,
        peers: &[&Layer3Edge],
        base_steps: &[TraceHopStep],
        ctx: &mut TraceCtx<'_>,
    ) {
        self.transmit_iter(
            hop,
            egress_iface,
            peers
                .iter()
                .map(|p| (&p.node2, p.vrf.as_str(), p.inline_nfv_chain.as_slice())),
            base_steps,
            ctx,
        );
    }

    pub(super) fn transmit_iter<'b>(
        &self,
        hop: HopState<'_>,
        egress_iface: &str,
        peers: impl IntoIterator<
            Item = (
                &'b NodeInterface,
                &'b str,
                &'b [hier_config_topology::InlineNfvHop],
            ),
        >,
        base_steps: &[TraceHopStep],
        ctx: &mut TraceCtx<'_>,
    ) {
        let is_origin_hop = hop.depth == 0 && hop.ingress_iface.is_none();
        if !is_origin_hop && hop.meta.ttl.is_some_and(|t| t <= 1) {
            let mut steps = base_steps.to_vec();
            steps.push(TraceHopStep::TtlExceeded {
                interface: Some(egress_iface.to_string()),
            });
            ctx.push_hop(hop, steps, FlowDisposition::TtlExceeded);
            return;
        }
        let next_ttl = if is_origin_hop {
            hop.meta.effective_ttl()
        } else {
            hop.meta.effective_ttl().saturating_sub(1)
        };
        let next_meta = PacketMeta {
            fwmark: 0,
            pre_dnat_flow: None,
            tracked: false,
            ttl: Some(next_ttl),
            ..hop.meta
        };
        for (peer, fallback_vrf, inline_nfv_chain) in peers {
            if ctx.is_truncated() {
                ctx.dag.truncated = true;
                break;
            }
            if self.is_edge_failed_ctx(ctx, hop.node, egress_iface)
                || self.is_edge_failed_ctx(ctx, &peer.node, &peer.interface)
            {
                let mut steps = base_steps.to_vec();
                steps.push(TraceHopStep::NeighborUnreachable {
                    egress_iface: egress_iface.to_string(),
                    arp_ip: hop.flow.dst_ip,
                });
                ctx.push_hop(hop, steps, FlowDisposition::NeighborUnreachable);
                continue;
            }
            let mut steps = base_steps.to_vec();
            steps.push(TraceHopStep::Transmitted {
                egress_iface: egress_iface.to_string(),
                next_hop_node: peer.node.clone(),
                next_hop_iface: peer.interface.clone(),
            });
            let prev_parent = ctx.push_intermediate_hop(TraceHop {
                node: hop.node.to_string(),
                vrf: hop.vrf.to_string(),
                steps,
            });
            let mut peer_meta = next_meta;
            if !inline_nfv_chain.is_empty() {
                let nfv_eval = eval_concrete_inline_nfv_chain_with_meta(
                    self.dataplane,
                    inline_nfv_chain,
                    hop.flow,
                    peer_meta,
                );
                for nfv_hop in nfv_eval.hops {
                    let _ = ctx.push_intermediate_hop(nfv_hop);
                }
                if !nfv_eval.permitted {
                    ctx.record_current_leaf(FlowDisposition::DeniedIn);
                    ctx.current_parent = prev_parent;
                    continue;
                }
                if let Some(dscp) = nfv_eval.rewritten_dscp {
                    peer_meta.dscp = dscp;
                }
            }
            let next_vrf = lookup_interface_vrf(self.dataplane, &peer.node, &peer.interface)
                .unwrap_or_else(|| fallback_vrf.to_string());
            self.visit_hop(
                HopState {
                    node: &peer.node,
                    vrf: &next_vrf,
                    ingress_iface: Some(&peer.interface),
                    flow: hop.flow,
                    meta: peer_meta,
                    depth: hop.depth + 1,
                },
                ctx,
            );
            ctx.current_parent = prev_parent;
        }
    }
}
