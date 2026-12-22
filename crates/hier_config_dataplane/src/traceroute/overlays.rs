use super::{
    BTreeSet, CompactVisitKey, DEFAULT_VRF, Flow, FlowDisposition, HopState, IpAddr, MplsTtlMode,
    NatDirection, NodeInterface, OverlayFrame, OverlayPreference, OverlayStack, PacketEnvelope,
    PacketMeta, Srv6PacketState, StartLocation, TcpFlags, Trace, TraceCtx, TraceHop, TraceHopStep,
    TracerouteEngine, check_packet_mtu, collect_mpls_bypassed_acl_steps,
};

impl TracerouteEngine<'_> {
    /// Traces `flow` through the converged `SRv6` dataplane (`H.Encaps.Red`, RFC 9800 `uSID`
    /// `NEXT-C-SID` shift-and-forward, RFC 9252 L3VPN `uDT4`/`uDT6`/`uDT46`, `End.DX4`/`End.DX6`,
    /// `uB6.Encaps`/`End.B6.Encaps`, and RFC 9855 `SRv6` TI-LFA fast-reroute cutover).
    ///
    /// Thin delegator into [`Self::trace_envelope`]; falls back to native IP routing when `SRv6`
    /// is inactive or no headend entry matches at `start`.
    pub fn trace_srv6(
        &self,
        start: &StartLocation,
        flow: Flow,
        color: Option<u32>,
        failed_edges: &[(String, String)],
        fast_reroute: bool,
    ) -> Vec<Trace> {
        let mut merged_edges = self.fail_edges.cloned().unwrap_or_default();
        for edge in failed_edges {
            merged_edges.insert(edge.clone());
        }
        let empty_nodes = BTreeSet::new();
        let mut engine = *self;
        engine.color = color.or(self.color);
        engine.fast_reroute = fast_reroute || self.fast_reroute;
        engine.overlay_preference = OverlayPreference::Srv6First;
        if !merged_edges.is_empty() {
            engine.fail_edges = Some(&merged_edges);
            if engine.fail_nodes.is_none() {
                engine.fail_nodes = Some(&empty_nodes);
            }
        }
        engine.trace_envelope(
            start,
            PacketEnvelope::new(flow, PacketMeta::default()).with_color(engine.color),
        )
    }

    /// Traces `flow` through the converged MPLS dataplane (LDP, SR-MPLS, RSVP-TE, SR-TE/ODN,
    /// static LSPs, and RFC 9855 TI-LFA fast-reroute cutover).
    ///
    /// Thin delegator into [`Self::trace_envelope`]; falls back to native IP routing when no
    /// MPLS FTN matches at `start`.
    pub fn trace_mpls(
        &self,
        start: &StartLocation,
        flow: Flow,
        color: Option<u32>,
        failed_edges: &[(String, String)],
        fast_reroute: bool,
    ) -> Vec<Trace> {
        let mut merged_edges = self.fail_edges.cloned().unwrap_or_default();
        for edge in failed_edges {
            merged_edges.insert(edge.clone());
        }
        let empty_nodes = BTreeSet::new();
        let mut engine = *self;
        engine.color = color.or(self.color);
        engine.fast_reroute = fast_reroute || self.fast_reroute;
        engine.overlay_preference = OverlayPreference::MplsFirst;
        if !merged_edges.is_empty() {
            engine.fail_edges = Some(&merged_edges);
            if engine.fail_nodes.is_none() {
                engine.fail_nodes = Some(&empty_nodes);
            }
        }
        engine.trace_envelope(
            start,
            PacketEnvelope::new(flow, PacketMeta::default()).with_color(engine.color),
        )
    }

    pub(super) fn resolve_peer_ingress_iface(
        &self,
        node: &str,
        egress_iface: &str,
        next_hop_node: &str,
    ) -> String {
        let interner = self.dataplane.interner();
        if let (Some(src_gid), Some(peer_nid)) = (
            interner.iface_id_by_name(node, egress_iface),
            interner.node_id(next_hop_node),
        ) && let Some(peer_gid) = self.dataplane.l3_peer_ingress_iface(src_gid, peer_nid)
        {
            return interner.iface_parts(peer_gid).1.to_string();
        }
        let ep = NodeInterface::new(node.to_string(), egress_iface.to_string());
        self.dataplane
            .topology()
            .layer3
            .neighbors(&ep)
            .into_iter()
            .find(|e| e.node2.node == next_hop_node)
            .map_or_default(|e| e.node2.interface.clone())
    }

    pub(super) fn finish_decapsulated_egress(
        &self,
        hop: HopState<'_>,
        steps: Vec<TraceHopStep>,
        check_vrf: bool,
        ctx: &mut TraceCtx<'_>,
    ) {
        if self.device_owns_ip(hop.node, check_vrf.then_some(hop.vrf), hop.flow.dst_ip) {
            self.accept_fib_hop(hop, steps, ctx);
            return;
        }
        self.route_via_fib(hop, &steps, ctx);
    }

    pub(super) fn try_impose_srv6(
        &self,
        hop: HopState<'_>,
        bgp_color: Option<u32>,
        steps: &[TraceHopStep],
        ctx: &mut TraceCtx<'_>,
    ) -> bool {
        let srv6 = self.dataplane.srv6();
        if !srv6.is_active {
            return false;
        }
        let Some(headend) = srv6.lookup_headend(hop.node, hop.vrf, hop.flow.dst_ip, bgp_color)
        else {
            return false;
        };
        if headend.carriers.is_empty() {
            return false;
        }
        self.impose_srv6_headend(hop, headend, bgp_color, steps, false, ctx);
        true
    }

    pub(super) fn try_impose_mpls(
        &self,
        hop: HopState<'_>,
        bgp_color: Option<u32>,
        steps: &[TraceHopStep],
        ctx: &mut TraceCtx<'_>,
    ) -> bool {
        let mpls = self.dataplane.mpls();
        if !mpls.is_active {
            return false;
        }
        let Some(ftn) = mpls.lookup_ftn(hop.node, hop.vrf, hop.flow.dst_ip, bgp_color) else {
            return false;
        };
        self.impose_mpls_ftn(hop, ftn, None, None, bgp_color, steps, false, ctx);
        true
    }

    pub(super) fn try_impose_overlay(
        &self,
        hop: HopState<'_>,
        bgp_color: Option<u32>,
        steps: &[TraceHopStep],
        ctx: &mut TraceCtx<'_>,
    ) -> bool {
        if self.overlay_preference == OverlayPreference::MplsFirst {
            if self.try_impose_mpls(hop, bgp_color, steps, ctx) {
                return true;
            }
            return self.try_impose_srv6(hop, bgp_color, steps, ctx);
        }
        if self.try_impose_srv6(hop, bgp_color, steps, ctx) {
            return true;
        }
        self.try_impose_mpls(hop, bgp_color, steps, ctx)
    }

    #[allow(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        clippy::cognitive_complexity
    )]
    pub(super) fn impose_mpls_ftn(
        &self,
        hop: HopState<'_>,
        ftn: &crate::mpls::FtnEntry,
        service_label: Option<&(u32, String)>,
        expected_egress_pe: Option<&str>,
        bgp_color: Option<u32>,
        base_steps: &[TraceHopStep],
        already_egress_checked: bool,
        ctx: &mut TraceCtx<'_>,
    ) {
        if ftn.primary.is_empty() {
            let mut steps = base_steps.to_vec();
            steps.push(TraceHopStep::MplsLspBroken {
                reason: format!("empty FTN primary action for FEC {}", ftn.prefix),
                next_hop_node: None,
                egress_iface: None,
            });
            ctx.push_hop(hop, steps, FlowDisposition::MplsLspBroken);
            return;
        }

        let is_origin_hop = hop.depth == 0 && hop.ingress_iface.is_none();
        if !is_origin_hop && hop.meta.effective_ttl() <= 1 {
            let mut steps = base_steps.to_vec();
            steps.push(TraceHopStep::TtlExceeded {
                interface: hop.ingress_iface.map(ToString::to_string),
            });
            ctx.push_hop(hop, steps, FlowDisposition::TtlExceeded);
            return;
        }

        let next_inner_ttl = if is_origin_hop {
            hop.meta.effective_ttl()
        } else {
            hop.meta.effective_ttl().saturating_sub(1)
        };
        let pushed_ttl = match self.mpls_ttl_mode {
            MplsTtlMode::Pipe => 255,
            MplsTtlMode::Uniform => next_inner_ttl,
        };
        let tc = hop.meta.dscp >> 3;
        let next_meta = PacketMeta {
            fwmark: 0,
            pre_dnat_flow: None,
            tracked: false,
            ttl: Some(next_inner_ttl),
            ..hop.meta
        };

        let eff_frr = self.fast_reroute;

        for prim in &ftn.primary {
            if ctx.is_truncated() {
                ctx.dag.truncated = true;
                break;
            }
            let cp = ctx.checkpoint_sessions();
            let mut steps = base_steps.to_vec();
            let Some(chosen_action) = self.select_mpls_action_with_mask(
                prim,
                &ftn.backup_frr,
                hop.node,
                eff_frr,
                ctx,
                &mut steps,
            ) else {
                steps.push(TraceHopStep::MplsLspBroken {
                    reason: format!(
                        "primary MPLS link failed and no TI-LFA backup for {}",
                        ftn.prefix
                    ),
                    next_hop_node: prim.next_hop_node().map(str::to_string),
                    egress_iface: prim.egress_iface().map(str::to_string),
                });
                let disp = if self.fail_edges.is_some_and(|e| !e.is_empty()) {
                    FlowDisposition::InsufficientInfo
                } else {
                    FlowDisposition::MplsLspBroken
                };
                ctx.push_hop(hop, steps, disp);
                ctx.rollback_sessions(cp);
                continue;
            };

            let mut eff_hop = hop;
            if !already_egress_checked && let Some(eg) = chosen_action.egress_iface() {
                if !self.check_zone_policy(eff_hop, eg, ctx.sessions_mut(), &mut steps) {
                    ctx.push_hop(eff_hop, steps, FlowDisposition::DeniedOut);
                    ctx.rollback_sessions(cp);
                    continue;
                }
                eff_hop.flow = self.apply_nat_step(
                    eff_hop,
                    Some(eg),
                    NatDirection::Source,
                    ctx.sessions_mut(),
                    &mut steps,
                );
            }

            let cur_next = chosen_action.next_hop_node().map(str::to_string);
            let mut pushed_all: Vec<u32> = Vec::new();
            let mut stack: Vec<crate::mpls::MplsLabelEntry> = Vec::new();
            let start_egress = match chosen_action {
                crate::mpls::NhlfeAction::Push {
                    labels,
                    egress_iface,
                    ..
                } => {
                    pushed_all.extend(labels.iter().copied());
                    if let Some((svc_lbl, _)) = service_label {
                        pushed_all.push(*svc_lbl);
                    }
                    steps.push(TraceHopStep::MplsLabelPushed {
                        labels: pushed_all.clone(),
                        protocol: ftn.protocol,
                        fec: service_label
                            .map_or_else(|| format!("{}", ftn.prefix), |(_, fec)| fec.clone()),
                    });
                    for &lbl in pushed_all.iter().rev() {
                        stack.push(crate::mpls::MplsLabelEntry {
                            label: lbl,
                            tc,
                            bos: false,
                            ttl: pushed_ttl,
                        });
                    }
                    sync_bos_bits(&mut stack);
                    Some(egress_iface.clone())
                }
                crate::mpls::NhlfeAction::PopForward { egress_iface, .. } => {
                    if let Some((svc_lbl, fec)) = service_label {
                        pushed_all.push(*svc_lbl);
                        steps.push(TraceHopStep::MplsLabelPushed {
                            labels: pushed_all.clone(),
                            protocol: ftn.protocol,
                            fec: fec.clone(),
                        });
                        stack.push(crate::mpls::MplsLabelEntry {
                            label: *svc_lbl,
                            tc,
                            bos: true,
                            ttl: pushed_ttl,
                        });
                    }
                    Some(egress_iface.clone())
                }
                _ => None,
            };

            if let Some(ref eg) = start_egress {
                // If no labels are on the wire (PopForward with empty stack), native egress ACLs apply.
                if stack.is_empty()
                    && !self.check_interface_acl(
                        &mut eff_hop,
                        eg,
                        false,
                        ctx.sessions_ref(),
                        &mut steps,
                    )
                {
                    ctx.push_hop(eff_hop, steps, FlowDisposition::DeniedOut);
                    ctx.rollback_sessions(cp);
                    continue;
                }
                if let Some(mtu_step) = check_packet_mtu(
                    self.dataplane.snapshot(),
                    eff_hop.node,
                    eg,
                    (
                        self.packet_size_bytes,
                        u32::try_from(stack.len()).unwrap_or(0).saturating_mul(4),
                        stack.len(),
                    ),
                    self.df_bit,
                    eff_hop.flow.dst_ip.is_ipv6(),
                ) {
                    steps.push(mtu_step);
                    ctx.push_hop(eff_hop, steps, FlowDisposition::MtuExceeded);
                    ctx.rollback_sessions(cp);
                    continue;
                }
            }

            let Some(next_node) = cur_next else {
                ctx.push_hop(eff_hop, steps, FlowDisposition::InsufficientInfo);
                ctx.rollback_sessions(cp);
                continue;
            };

            let next_ingress_iface = start_egress
                .as_deref()
                .map(|eg| self.resolve_peer_ingress_iface(eff_hop.node, eg, &next_node))
                .filter(|s| !s.is_empty());

            if let Some(ref eg) = start_egress {
                steps.push(TraceHopStep::Transmitted {
                    egress_iface: eg.clone(),
                    next_hop_node: next_node.clone(),
                    next_hop_iface: next_ingress_iface.clone().unwrap_or_default(),
                });
            }

            let prev_parent = ctx.push_intermediate_hop(TraceHop {
                node: eff_hop.node.to_string(),
                vrf: eff_hop.vrf.to_string(),
                steps,
            });
            let next_env = PacketEnvelope {
                inner_flow: eff_hop.flow,
                meta: next_meta,
                bgp_color,
                overlay_stack: OverlayStack::One(OverlayFrame::Mpls {
                    stack,
                    service_label: service_label.cloned(),
                    expected_egress_pe: expected_egress_pe.map(str::to_string),
                }),
            };
            self.visit_envelope(
                HopState {
                    node: &next_node,
                    vrf: DEFAULT_VRF,
                    ingress_iface: next_ingress_iface.as_deref(),
                    flow: eff_hop.flow,
                    meta: next_meta,
                    depth: eff_hop.depth + 1,
                },
                next_env,
                ctx,
            );
            ctx.current_parent = prev_parent;
            ctx.rollback_sessions(cp);
        }
    }

    #[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
    pub(super) fn visit_mpls_hop(
        &self,
        hop: HopState<'_>,
        mut envelope: PacketEnvelope,
        ctx: &mut TraceCtx<'_>,
    ) {
        let Some(OverlayFrame::Mpls {
            mut stack,
            service_label,
            expected_egress_pe,
        }) = envelope.overlay_stack.pop()
        else {
            return;
        };

        if self.is_node_failed_ctx(ctx, hop.node) {
            ctx.push_hop(
                hop,
                vec![TraceHopStep::MplsLspBroken {
                    reason: "transit MPLS node failed".to_string(),
                    next_hop_node: None,
                    egress_iface: None,
                }],
                FlowDisposition::MplsLspBroken,
            );
            return;
        }

        let key = CompactVisitKey::mpls(self.dataplane.interner(), hop.node, &stack);
        if hop.depth >= self.max_hops || ctx.visited.contains(key) {
            ctx.push_hop(hop, vec![TraceHopStep::LoopDetected], FlowDisposition::Loop);
            return;
        }

        // 1. Egress L3VPN PE synthetic service label pop -> resume IP lookup in target VRF.
        if let Some(ref egress_pe) = expected_egress_pe
            && hop.node == egress_pe
            && let Some((svc_lbl, ref target_vrf_fec)) = service_label
            && stack.last().is_some_and(|e| e.label == svc_lbl)
        {
            let popped = stack.pop().unwrap_or_else(|| unreachable!());
            let mut next_meta = envelope.meta;
            if self.mpls_ttl_mode == MplsTtlMode::Uniform {
                next_meta.ttl = Some(popped.ttl);
            }
            let target_vrf = target_vrf_fec
                .strip_prefix("vpn:")
                .unwrap_or(DEFAULT_VRF)
                .to_string();
            let mut steps = Vec::new();
            if let Some(ing) = hop.ingress_iface {
                steps.push(TraceHopStep::EnteredInterface {
                    interface: ing.to_string(),
                });
            }
            steps.push(TraceHopStep::MplsLabelPopped {
                in_label: svc_lbl,
                remaining_stack: Vec::new(),
                disposition: "ultimate_hop".to_string(),
            });
            let mark = ctx.visited.push(key);
            self.finish_decapsulated_egress(
                HopState {
                    vrf: &target_vrf,
                    meta: next_meta,
                    ..hop
                },
                steps,
                true,
                ctx,
            );
            ctx.visited.pop(mark);
            return;
        }

        // 2. Empty label stack (PHP arrived): verify egress PE and resume native IP delivery.
        let Some(top_entry) = stack.pop() else {
            if let Some(ref egress_pe) = expected_egress_pe
                && hop.node != egress_pe
            {
                ctx.push_hop(
                    hop,
                    vec![TraceHopStep::MplsLspBroken {
                        reason: format!(
                            "unlabeled PHP arrived at transit router {} before egress PE {egress_pe}",
                            hop.node
                        ),
                        next_hop_node: Some(egress_pe.clone()),
                        egress_iface: None,
                    }],
                    FlowDisposition::MplsLspBroken,
                );
                return;
            }
            let mut steps = Vec::new();
            if let Some(ing) = hop.ingress_iface {
                steps.push(TraceHopStep::EnteredInterface {
                    interface: ing.to_string(),
                });
            }
            let mark = ctx.visited.push(key);
            self.finish_decapsulated_egress(hop, steps, false, ctx);
            ctx.visited.pop(mark);
            return;
        };

        if top_entry.ttl == 0 {
            ctx.push_hop(
                hop,
                vec![TraceHopStep::TtlExceeded {
                    interface: hop.ingress_iface.map(ToString::to_string),
                }],
                FlowDisposition::TtlExceeded,
            );
            return;
        }

        // 3. Explicit-Null (`0` / `2`) at egress PE before LFIB lookup.
        if matches!(
            top_entry.label,
            crate::mpls::MPLS_EXPLICIT_NULL_V4 | crate::mpls::MPLS_EXPLICIT_NULL_V6
        ) {
            let mut next_meta = envelope.meta;
            if self.mpls_ttl_mode == MplsTtlMode::Uniform {
                if let Some(inner_top) = stack.last_mut() {
                    inner_top.ttl = top_entry.ttl;
                } else {
                    next_meta.ttl = Some(top_entry.ttl);
                }
            }
            sync_bos_bits(&mut stack);
            let steps = vec![TraceHopStep::MplsLabelPopped {
                in_label: top_entry.label,
                remaining_stack: stack.iter().rev().map(|e| e.label).collect(),
                disposition: "explicit_null".to_string(),
            }];
            let mark = ctx.visited.push(key);
            let prev_parent = ctx.push_intermediate_hop(TraceHop {
                node: hop.node.to_string(),
                vrf: hop.vrf.to_string(),
                steps,
            });
            envelope.meta = next_meta;
            envelope.overlay_stack.push(OverlayFrame::Mpls {
                stack,
                service_label,
                expected_egress_pe,
            });
            self.visit_envelope(
                HopState {
                    ingress_iface: None,
                    meta: next_meta,
                    depth: hop.depth + 1,
                    ..hop
                },
                envelope,
                ctx,
            );
            ctx.current_parent = prev_parent;
            ctx.visited.pop(mark);
            return;
        }

        let mpls = self.dataplane.mpls();
        let Some(lfib_entry) = mpls.lookup_lfib(hop.node, top_entry.label) else {
            let mut steps = Vec::new();
            if let Some(ing) = hop.ingress_iface {
                steps.push(TraceHopStep::EnteredInterface {
                    interface: ing.to_string(),
                });
            }
            steps.push(TraceHopStep::MplsLspBroken {
                reason: format!(
                    "missing LFIB entry for label {} at {}",
                    top_entry.label, hop.node
                ),
                next_hop_node: None,
                egress_iface: None,
            });
            ctx.push_hop(hop, steps, FlowDisposition::MplsLspBroken);
            return;
        };

        if lfib_entry.primary.is_empty() {
            let mut steps = Vec::new();
            if let Some(ing) = hop.ingress_iface {
                steps.push(TraceHopStep::EnteredInterface {
                    interface: ing.to_string(),
                });
            }
            steps.push(TraceHopStep::MplsLspBroken {
                reason: format!(
                    "empty LFIB action for label {} at {}",
                    top_entry.label, hop.node
                ),
                next_hop_node: None,
                egress_iface: None,
            });
            ctx.push_hop(hop, steps, FlowDisposition::MplsLspBroken);
            return;
        }

        let mark = ctx.visited.push(key);
        let eff_frr = self.fast_reroute;

        for prim_act in &lfib_entry.primary {
            if ctx.is_truncated() {
                ctx.dag.truncated = true;
                break;
            }
            let cp = ctx.checkpoint_sessions();
            let mut steps = Vec::new();
            if let Some(ing) = hop.ingress_iface {
                steps.push(TraceHopStep::EnteredInterface {
                    interface: ing.to_string(),
                });
            }
            let Some(act) = self.select_mpls_action_with_mask(
                prim_act,
                &lfib_entry.backup_frr,
                hop.node,
                eff_frr,
                ctx,
                &mut steps,
            ) else {
                let disp = if self.fail_edges.is_some_and(|e| !e.is_empty()) {
                    FlowDisposition::InsufficientInfo
                } else {
                    FlowDisposition::MplsLspBroken
                };
                ctx.push_hop(hop, steps, disp);
                ctx.rollback_sessions(cp);
                continue;
            };

            if let crate::mpls::NhlfeAction::PopAndLookup { vrf } = act {
                let mut branch_stack = stack.clone();
                let mut next_meta = envelope.meta;
                if self.mpls_ttl_mode == MplsTtlMode::Uniform {
                    if let Some(inner_top) = branch_stack.last_mut() {
                        inner_top.ttl = top_entry.ttl;
                    } else {
                        next_meta.ttl = Some(top_entry.ttl);
                    }
                }
                sync_bos_bits(&mut branch_stack);
                steps.push(TraceHopStep::MplsLabelPopped {
                    in_label: top_entry.label,
                    remaining_stack: branch_stack.iter().rev().map(|e| e.label).collect(),
                    disposition: "ultimate_hop".to_string(),
                });
                if branch_stack.is_empty() {
                    self.finish_decapsulated_egress(
                        HopState {
                            vrf,
                            meta: next_meta,
                            ..hop
                        },
                        steps,
                        true,
                        ctx,
                    );
                } else {
                    let prev_parent = ctx.push_intermediate_hop(TraceHop {
                        node: hop.node.to_string(),
                        vrf: vrf.clone(),
                        steps,
                    });
                    let mut next_env = envelope.clone();
                    next_env.meta = next_meta;
                    next_env.overlay_stack.push(OverlayFrame::Mpls {
                        stack: branch_stack,
                        service_label: service_label.clone(),
                        expected_egress_pe: expected_egress_pe.clone(),
                    });
                    self.visit_envelope(
                        HopState {
                            vrf,
                            ingress_iface: None,
                            meta: next_meta,
                            depth: hop.depth + 1,
                            ..hop
                        },
                        next_env,
                        ctx,
                    );
                    ctx.current_parent = prev_parent;
                }
                ctx.rollback_sessions(cp);
                continue;
            }

            // Forwarding MPLS action (`PopForward` / `Swap` / `SwapAndPush` / `Push`):
            // check top MPLS TTL expiration before forwarding!
            if top_entry.ttl <= 1 {
                steps.push(TraceHopStep::TtlExceeded {
                    interface: act.egress_iface().map(str::to_string),
                });
                ctx.push_hop(hop, steps, FlowDisposition::TtlExceeded);
                ctx.rollback_sessions(cp);
                continue;
            }
            let dec_ttl = top_entry.ttl - 1;
            let mut branch_stack = stack.clone();
            let mut next_meta = envelope.meta;

            let (egress_iface, next_hop_node) = match act {
                crate::mpls::NhlfeAction::PopForward {
                    egress_iface,
                    next_hop_node,
                    ..
                } => {
                    if self.mpls_ttl_mode == MplsTtlMode::Uniform {
                        if let Some(inner_top) = branch_stack.last_mut() {
                            inner_top.ttl = dec_ttl;
                        } else {
                            next_meta.ttl = Some(dec_ttl);
                        }
                    }
                    sync_bos_bits(&mut branch_stack);
                    steps.push(TraceHopStep::MplsLabelPopped {
                        in_label: top_entry.label,
                        remaining_stack: branch_stack.iter().rev().map(|e| e.label).collect(),
                        disposition: if branch_stack.is_empty() {
                            "php"
                        } else {
                            "adj_sid"
                        }
                        .to_string(),
                    });
                    (egress_iface.as_str(), next_hop_node)
                }
                crate::mpls::NhlfeAction::Swap {
                    out_label,
                    egress_iface,
                    next_hop_node,
                    ..
                }
                | crate::mpls::NhlfeAction::SwapAndPush {
                    swap_label: out_label,
                    egress_iface,
                    next_hop_node,
                    ..
                } => {
                    steps.push(TraceHopStep::MplsLabelSwapped {
                        in_label: top_entry.label,
                        out_label: *out_label,
                        protocol: lfib_entry.protocol,
                    });
                    branch_stack.push(crate::mpls::MplsLabelEntry {
                        label: *out_label,
                        tc: top_entry.tc,
                        bos: false,
                        ttl: dec_ttl,
                    });
                    if let crate::mpls::NhlfeAction::SwapAndPush { push_labels, .. } = act {
                        let repair_ttl = match self.mpls_ttl_mode {
                            MplsTtlMode::Pipe => 255,
                            MplsTtlMode::Uniform => dec_ttl,
                        };
                        steps.push(TraceHopStep::MplsLabelPushed {
                            labels: push_labels.clone(),
                            protocol: lfib_entry.protocol,
                            fec: lfib_entry.fec.clone(),
                        });
                        for &lbl in push_labels.iter().rev() {
                            branch_stack.push(crate::mpls::MplsLabelEntry {
                                label: lbl,
                                tc: top_entry.tc,
                                bos: false,
                                ttl: repair_ttl,
                            });
                        }
                    }
                    sync_bos_bits(&mut branch_stack);
                    (egress_iface.as_str(), next_hop_node)
                }
                crate::mpls::NhlfeAction::Push {
                    labels,
                    egress_iface,
                    next_hop_node,
                    ..
                } => {
                    let push_ttl = match self.mpls_ttl_mode {
                        MplsTtlMode::Pipe => 255,
                        MplsTtlMode::Uniform => dec_ttl,
                    };
                    steps.push(TraceHopStep::MplsLabelPushed {
                        labels: labels.clone(),
                        protocol: lfib_entry.protocol,
                        fec: lfib_entry.fec.clone(),
                    });
                    for &lbl in labels.iter().rev() {
                        branch_stack.push(crate::mpls::MplsLabelEntry {
                            label: lbl,
                            tc: top_entry.tc,
                            bos: false,
                            ttl: push_ttl,
                        });
                    }
                    sync_bos_bits(&mut branch_stack);
                    (egress_iface.as_str(), next_hop_node)
                }
                crate::mpls::NhlfeAction::PopAndLookup { .. } => unreachable!(),
            };

            let is_pure_label_switch = !branch_stack.is_empty();
            if is_pure_label_switch {
                steps.extend(collect_mpls_bypassed_acl_steps(
                    self.dataplane,
                    hop.node,
                    hop.ingress_iface,
                    egress_iface,
                    hop.flow.dst_ip.is_ipv6(),
                ));
            } else {
                // Packet arrived labeled (ingress L3 ACL bypassed), but PHP exposed native
                // unlabeled IP on egress: evaluate native egress L3 ACL!
                if let Some(ing) = hop.ingress_iface
                    && let Some(acl_name) =
                        self.lookup_acl_name(hop.node, ing, true, hop.flow.dst_ip.is_ipv6())
                {
                    steps.push(TraceHopStep::MplsBypassedL3Acl {
                        interface: ing.to_string(),
                        acl_name,
                        direction: "ingress".to_string(),
                    });
                }
                let mut egr_hop = HopState {
                    meta: next_meta,
                    ..hop
                };
                if !self.check_interface_acl(
                    &mut egr_hop,
                    egress_iface,
                    false,
                    ctx.sessions_ref(),
                    &mut steps,
                ) {
                    ctx.push_hop(egr_hop, steps, FlowDisposition::DeniedOut);
                    ctx.rollback_sessions(cp);
                    continue;
                }
            }

            if let Some(mtu_step) = check_packet_mtu(
                self.dataplane.snapshot(),
                hop.node,
                egress_iface,
                (
                    self.packet_size_bytes,
                    u32::try_from(branch_stack.len())
                        .unwrap_or(0)
                        .saturating_mul(4),
                    branch_stack.len(),
                ),
                self.df_bit,
                hop.flow.dst_ip.is_ipv6(),
            ) {
                steps.push(mtu_step);
                ctx.push_hop(hop, steps, FlowDisposition::MtuExceeded);
                ctx.rollback_sessions(cp);
                continue;
            }

            let Some(next) = next_hop_node else {
                ctx.push_hop(hop, steps, FlowDisposition::InsufficientInfo);
                ctx.rollback_sessions(cp);
                continue;
            };
            let next_ingress = self.resolve_peer_ingress_iface(hop.node, egress_iface, next);
            steps.push(TraceHopStep::Transmitted {
                egress_iface: egress_iface.to_string(),
                next_hop_node: next.clone(),
                next_hop_iface: next_ingress.clone(),
            });
            let prev_parent = ctx.push_intermediate_hop(TraceHop {
                node: hop.node.to_string(),
                vrf: DEFAULT_VRF.to_string(),
                steps,
            });
            let mut next_env = envelope.clone();
            next_env.meta = next_meta;
            next_env.overlay_stack.push(OverlayFrame::Mpls {
                stack: branch_stack,
                service_label: service_label.clone(),
                expected_egress_pe: expected_egress_pe.clone(),
            });
            self.visit_envelope(
                HopState {
                    node: next,
                    vrf: DEFAULT_VRF,
                    ingress_iface: (!next_ingress.is_empty()).then_some(next_ingress.as_str()),
                    flow: hop.flow,
                    meta: next_meta,
                    depth: hop.depth + 1,
                },
                next_env,
                ctx,
            );
            ctx.current_parent = prev_parent;
            ctx.rollback_sessions(cp);
        }
        ctx.visited.pop(mark);
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub(super) fn impose_srv6_headend(
        &self,
        hop: HopState<'_>,
        headend: &crate::srv6::Srv6HeadendEntry,
        bgp_color: Option<u32>,
        base_steps: &[TraceHopStep],
        already_egress_checked: bool,
        ctx: &mut TraceCtx<'_>,
    ) {
        let Some(&first_da) = headend.carriers.first() else {
            return;
        };
        let srv6 = self.dataplane.srv6();
        let next_hops: Vec<crate::srv6::sid_table::Srv6NextHop> = if headend.next_hops.is_empty() {
            vec![crate::srv6::sid_table::Srv6NextHop {
                egress_iface: headend.first_hop_iface.clone(),
                next_hop_node: headend.first_hop_node.clone(),
            }]
        } else {
            headend.next_hops.clone()
        };
        let eff_frr = self.fast_reroute;

        for nh in &next_hops {
            if ctx.is_truncated() {
                ctx.dag.truncated = true;
                break;
            }
            let cp = ctx.checkpoint_sessions();
            let mut steps = base_steps.to_vec();
            let mut eff_hop = hop;
            let mut carriers = headend.carriers.clone();
            let mut cur_da = first_da;

            let failed_primary = self.is_edge_failed_ctx(ctx, hop.node, &nh.egress_iface)
                || self.is_node_failed_ctx(ctx, &nh.next_hop_node);
            let (egress_iface, next_node) = if failed_primary {
                if eff_frr
                    && let Some(frr) = srv6.ti_lfa_backups.iter().find(|b| {
                        b.plr == hop.node
                            && b.protected_iface == nh.egress_iface
                            && b.dest_node == headend.egress_node
                            && !self.is_edge_failed_ctx(ctx, hop.node, &b.backup_iface)
                            && !self.is_node_failed_ctx(ctx, &b.backup_neighbor)
                    })
                    && let Some(&repair_da) = frr.usid_carriers.first()
                {
                    steps.push(TraceHopStep::Srv6FastRerouted {
                        protected_iface: frr.protected_iface.clone(),
                        backup_iface: frr.backup_iface.clone(),
                        repair_sids: frr.usid_carriers.clone(),
                        protection: frr.protection,
                    });
                    let mut combined = frr.usid_carriers.clone();
                    combined.extend(carriers.iter().copied());
                    carriers = combined;
                    cur_da = repair_da;
                    (frr.backup_iface.clone(), frr.backup_neighbor.clone())
                } else {
                    ctx.push_hop(eff_hop, steps, FlowDisposition::InsufficientInfo);
                    ctx.rollback_sessions(cp);
                    continue;
                }
            } else {
                (nh.egress_iface.clone(), nh.next_hop_node.clone())
            };

            if !already_egress_checked {
                if !self.check_zone_policy(eff_hop, &egress_iface, ctx.sessions_mut(), &mut steps) {
                    ctx.push_hop(eff_hop, steps, FlowDisposition::DeniedOut);
                    ctx.rollback_sessions(cp);
                    continue;
                }
                eff_hop.flow = self.apply_nat_step(
                    eff_hop,
                    Some(&egress_iface),
                    NatDirection::Source,
                    ctx.sessions_mut(),
                    &mut steps,
                );
            }

            let state = Srv6PacketState {
                outer_src: headend.outer_src,
                cur_da,
                srh_present: carriers.len() > 1,
                carriers,
                carrier_idx: 0,
                outer_hop_limit: crate::linux_tc::DEFAULT_PACKET_TTL,
                egress_vrf_hint: Some(headend.egress_vrf.clone()),
            };

            // Evaluate outer IPv6 egress ACL on underlay interface.
            let outer_flow = build_srv6_outer_flow(&state, eff_hop.flow.dst_ip.is_ipv6());
            let mut outer_hop = HopState {
                flow: outer_flow,
                meta: PacketMeta::default().with_ttl(state.outer_hop_limit),
                ..eff_hop
            };
            if !self.check_interface_acl(
                &mut outer_hop,
                &egress_iface,
                false,
                ctx.sessions_ref(),
                &mut steps,
            ) {
                ctx.push_hop(eff_hop, steps, FlowDisposition::DeniedOut);
                ctx.rollback_sessions(cp);
                continue;
            }

            // Exact RFC 8754/8986 SRv6 encap MTU check.
            if let Some(mtu_step) = check_packet_mtu(
                self.dataplane.snapshot(),
                eff_hop.node,
                &egress_iface,
                (self.packet_size_bytes, srv6_encap_overhead_bytes(&state), 0),
                true,
                true,
            ) {
                steps.push(mtu_step);
                ctx.push_hop(eff_hop, steps, FlowDisposition::MtuExceeded);
                ctx.rollback_sessions(cp);
                continue;
            }

            steps.push(TraceHopStep::Srv6Encapsulated {
                outer_src: state.outer_src,
                outer_dst: state.cur_da,
                srh_sids: state.carriers.get(1..).unwrap_or(&[]).to_vec(),
                behavior: "H.Encaps.Red".to_string(),
            });
            let next_ingress =
                self.resolve_peer_ingress_iface(eff_hop.node, &egress_iface, &next_node);
            steps.push(TraceHopStep::Transmitted {
                egress_iface,
                next_hop_node: next_node.clone(),
                next_hop_iface: next_ingress.clone(),
            });

            let prev_parent = ctx.push_intermediate_hop(TraceHop {
                node: eff_hop.node.to_string(),
                vrf: eff_hop.vrf.to_string(),
                steps,
            });
            let next_env = PacketEnvelope {
                inner_flow: eff_hop.flow,
                meta: eff_hop.meta,
                bgp_color,
                overlay_stack: OverlayStack::One(OverlayFrame::Srv6(state)),
            };
            self.visit_envelope(
                HopState {
                    node: &next_node,
                    vrf: DEFAULT_VRF,
                    ingress_iface: (!next_ingress.is_empty()).then_some(next_ingress.as_str()),
                    flow: eff_hop.flow,
                    meta: eff_hop.meta,
                    depth: eff_hop.depth + 1,
                },
                next_env,
                ctx,
            );
            ctx.current_parent = prev_parent;
            ctx.rollback_sessions(cp);
        }
    }

    #[allow(clippy::too_many_lines)]
    pub(super) fn visit_srv6_hop(
        &self,
        hop: HopState<'_>,
        mut envelope: PacketEnvelope,
        ctx: &mut TraceCtx<'_>,
    ) {
        let Some(OverlayFrame::Srv6(mut state)) = envelope.overlay_stack.pop() else {
            return;
        };

        if self.is_node_failed_ctx(ctx, hop.node) {
            ctx.push_hop(hop, Vec::new(), FlowDisposition::NeighborUnreachable);
            return;
        }

        let key = CompactVisitKey::srv6(
            self.dataplane.interner(),
            hop.node,
            state.cur_da,
            state.carrier_idx,
        );
        if hop.depth >= self.max_hops || ctx.visited.contains(key) {
            ctx.push_hop(hop, vec![TraceHopStep::LoopDetected], FlowDisposition::Loop);
            return;
        }

        if state.outer_hop_limit == 0 {
            ctx.push_hop(
                hop,
                vec![TraceHopStep::TtlExceeded {
                    interface: hop.ingress_iface.map(ToString::to_string),
                }],
                FlowDisposition::TtlExceeded,
            );
            return;
        }

        let mut steps = Vec::new();
        let outer_flow = build_srv6_outer_flow(&state, envelope.inner_flow.dst_ip.is_ipv6());
        let outer_meta = PacketMeta {
            ttl: Some(state.outer_hop_limit),
            ..envelope.meta
        };

        if let Some(ing) = hop.ingress_iface {
            steps.push(TraceHopStep::EnteredInterface {
                interface: ing.to_string(),
            });
            let mut ing_hop = HopState {
                flow: outer_flow,
                meta: outer_meta,
                ..hop
            };
            if !self.check_interface_acl(&mut ing_hop, ing, true, ctx.sessions_ref(), &mut steps) {
                ctx.push_hop(hop, steps, FlowDisposition::DeniedIn);
                return;
            }
        }

        let srv6 = self.dataplane.srv6();
        let mark = ctx.visited.push(key);

        // 1. Check local SRv6 MySID table on `hop.node`.
        if let Some(sid_entry) = srv6.lookup_local_sid(hop.node, state.cur_da) {
            match sid_entry.behavior {
                hier_config_ir::Srv6Behavior::EndDt4
                | hier_config_ir::Srv6Behavior::UDt4
                | hier_config_ir::Srv6Behavior::EndDt6
                | hier_config_ir::Srv6Behavior::UDt6
                | hier_config_ir::Srv6Behavior::EndDt46
                | hier_config_ir::Srv6Behavior::UDt46 => {
                    let target_vrf = sid_entry
                        .vrf
                        .clone()
                        .or_else(|| state.egress_vrf_hint.clone())
                        .unwrap_or_else(|| DEFAULT_VRF.to_string());
                    steps.push(TraceHopStep::Srv6Decapsulated {
                        sid: state.cur_da,
                        vrf: target_vrf.clone(),
                    });
                    if envelope.overlay_stack.is_empty() {
                        self.finish_decapsulated_egress(
                            HopState {
                                vrf: &target_vrf,
                                flow: envelope.inner_flow,
                                meta: envelope.meta,
                                ..hop
                            },
                            steps,
                            true,
                            ctx,
                        );
                    } else {
                        let prev_parent = ctx.push_intermediate_hop(TraceHop {
                            node: hop.node.to_string(),
                            vrf: target_vrf.clone(),
                            steps,
                        });
                        self.visit_envelope(
                            HopState {
                                vrf: &target_vrf,
                                ingress_iface: None,
                                flow: envelope.inner_flow,
                                meta: envelope.meta,
                                depth: hop.depth + 1,
                                ..hop
                            },
                            envelope,
                            ctx,
                        );
                        ctx.current_parent = prev_parent;
                    }
                    ctx.visited.pop(mark);
                    return;
                }
                hier_config_ir::Srv6Behavior::EndDx4 | hier_config_ir::Srv6Behavior::EndDx6 => {
                    let target_vrf = sid_entry
                        .vrf
                        .clone()
                        .or_else(|| state.egress_vrf_hint.clone())
                        .unwrap_or_else(|| DEFAULT_VRF.to_string());
                    steps.push(TraceHopStep::Srv6Decapsulated {
                        sid: state.cur_da,
                        vrf: target_vrf.clone(),
                    });
                    let decapped_hop = HopState {
                        vrf: &target_vrf,
                        flow: envelope.inner_flow,
                        meta: envelope.meta,
                        ..hop
                    };
                    if let Some(ref eg) = sid_entry.egress_iface {
                        self.handle_forward(decapped_hop, eg, None, steps, ctx);
                    } else {
                        ctx.push_hop(decapped_hop, steps, FlowDisposition::InsufficientInfo);
                    }
                    ctx.visited.pop(mark);
                    return;
                }
                hier_config_ir::Srv6Behavior::EndB6Encaps
                | hier_config_ir::Srv6Behavior::UB6Encaps => {
                    let next_dst = sid_entry.target_carriers.first().copied();
                    let sl =
                        u8::try_from(state.carriers.len().saturating_sub(state.carrier_idx + 1))
                            .unwrap_or(0);
                    steps.push(TraceHopStep::Srv6SidExecuted {
                        sid: state.cur_da,
                        behavior: sid_entry.behavior,
                        next_dst,
                        segments_left: sl,
                    });
                    let Some(first_nested_da) = next_dst else {
                        ctx.push_hop(hop, steps, FlowDisposition::InsufficientInfo);
                        ctx.visited.pop(mark);
                        return;
                    };
                    // Advance underlying SRv6 state and push nested outer SRv6 carrier stack.
                    if let Some(nda) = advance_srv6_da(
                        state.cur_da,
                        sid_entry.format,
                        &state.carriers,
                        &mut state.carrier_idx,
                    ) {
                        state.cur_da = nda;
                        if state.carrier_idx + 1 >= state.carriers.len() {
                            state.srh_present = false;
                        }
                        envelope
                            .overlay_stack
                            .push(OverlayFrame::Srv6(state.clone()));
                    }
                    let nested = Srv6PacketState {
                        outer_src: state.outer_src,
                        cur_da: first_nested_da,
                        srh_present: sid_entry.target_carriers.len() > 1,
                        carriers: sid_entry.target_carriers.clone(),
                        carrier_idx: 0,
                        outer_hop_limit: crate::linux_tc::DEFAULT_PACKET_TTL,
                        egress_vrf_hint: state.egress_vrf_hint.clone(),
                    };
                    steps.push(TraceHopStep::Srv6Encapsulated {
                        outer_src: nested.outer_src,
                        outer_dst: nested.cur_da,
                        srh_sids: nested.carriers.get(1..).unwrap_or(&[]).to_vec(),
                        behavior: "H.Encaps.Red".to_string(),
                    });
                    self.forward_srv6_via_locator(hop, &envelope, &nested, steps, ctx);
                    ctx.visited.pop(mark);
                    return;
                }
                hier_config_ir::Srv6Behavior::UN
                | hier_config_ir::Srv6Behavior::End
                | hier_config_ir::Srv6Behavior::UA
                | hier_config_ir::Srv6Behavior::EndX => {
                    let is_adj = matches!(
                        sid_entry.behavior,
                        hier_config_ir::Srv6Behavior::UA | hier_config_ir::Srv6Behavior::EndX
                    );
                    let old_da = state.cur_da;
                    let advanced = advance_srv6_da(
                        old_da,
                        sid_entry.format,
                        &state.carriers,
                        &mut state.carrier_idx,
                    );
                    if state.carrier_idx + 1 >= state.carriers.len() {
                        state.srh_present = false;
                    }
                    let sl =
                        u8::try_from(state.carriers.len().saturating_sub(state.carrier_idx + 1))
                            .unwrap_or(0);
                    steps.push(TraceHopStep::Srv6SidExecuted {
                        sid: old_da,
                        behavior: sid_entry.behavior,
                        next_dst: if is_adj {
                            Some(advanced.unwrap_or(old_da))
                        } else {
                            advanced
                        },
                        segments_left: sl,
                    });
                    if is_adj {
                        if state.outer_hop_limit <= 1 {
                            steps.push(TraceHopStep::TtlExceeded {
                                interface: sid_entry.egress_iface.clone(),
                            });
                            ctx.push_hop(hop, steps, FlowDisposition::TtlExceeded);
                            ctx.visited.pop(mark);
                            return;
                        }
                        state.outer_hop_limit -= 1;
                        state.cur_da = advanced.unwrap_or(old_da);
                        let Some(ref next) = sid_entry.next_hop_node else {
                            ctx.push_hop(hop, steps, FlowDisposition::InsufficientInfo);
                            ctx.visited.pop(mark);
                            return;
                        };
                        let eg = sid_entry.egress_iface.clone().unwrap_or_default();
                        if self.is_edge_failed_ctx(ctx, hop.node, &eg)
                            || self.is_node_failed_ctx(ctx, next)
                        {
                            ctx.push_hop(hop, steps, FlowDisposition::NeighborUnreachable);
                            ctx.visited.pop(mark);
                            return;
                        }
                        let new_outer =
                            build_srv6_outer_flow(&state, envelope.inner_flow.dst_ip.is_ipv6());
                        let mut egr_hop = HopState {
                            flow: new_outer,
                            meta: PacketMeta::default().with_ttl(state.outer_hop_limit),
                            ..hop
                        };
                        if !eg.is_empty()
                            && !self.check_interface_acl(
                                &mut egr_hop,
                                &eg,
                                false,
                                ctx.sessions_ref(),
                                &mut steps,
                            )
                        {
                            ctx.push_hop(hop, steps, FlowDisposition::DeniedOut);
                            ctx.visited.pop(mark);
                            return;
                        }
                        if !eg.is_empty()
                            && let Some(mtu_step) = check_packet_mtu(
                                self.dataplane.snapshot(),
                                hop.node,
                                &eg,
                                (self.packet_size_bytes, srv6_encap_overhead_bytes(&state), 0),
                                true,
                                true,
                            )
                        {
                            steps.push(mtu_step);
                            ctx.push_hop(hop, steps, FlowDisposition::MtuExceeded);
                            ctx.visited.pop(mark);
                            return;
                        }
                        let next_ingress = self.resolve_peer_ingress_iface(hop.node, &eg, next);
                        steps.push(TraceHopStep::Transmitted {
                            egress_iface: eg,
                            next_hop_node: next.clone(),
                            next_hop_iface: next_ingress.clone(),
                        });
                        let prev_parent = ctx.push_intermediate_hop(TraceHop {
                            node: hop.node.to_string(),
                            vrf: DEFAULT_VRF.to_string(),
                            steps,
                        });
                        envelope.overlay_stack.push(OverlayFrame::Srv6(state));
                        self.visit_envelope(
                            HopState {
                                node: next,
                                vrf: DEFAULT_VRF,
                                ingress_iface: (!next_ingress.is_empty())
                                    .then_some(next_ingress.as_str()),
                                flow: envelope.inner_flow,
                                meta: envelope.meta,
                                depth: hop.depth + 1,
                            },
                            envelope,
                            ctx,
                        );
                        ctx.current_parent = prev_parent;
                        ctx.visited.pop(mark);
                        return;
                    }
                    if let Some(nda) = advanced {
                        state.cur_da = nda;
                        let prev_parent = ctx.push_intermediate_hop(TraceHop {
                            node: hop.node.to_string(),
                            vrf: DEFAULT_VRF.to_string(),
                            steps,
                        });
                        envelope.overlay_stack.push(OverlayFrame::Srv6(state));
                        self.visit_envelope(
                            HopState {
                                ingress_iface: None,
                                depth: hop.depth + 1,
                                ..hop
                            },
                            envelope,
                            ctx,
                        );
                        ctx.current_parent = prev_parent;
                        ctx.visited.pop(mark);
                        return;
                    }
                    self.accept_fib_hop(
                        HopState {
                            vrf: DEFAULT_VRF,
                            flow: outer_flow,
                            meta: outer_meta,
                            ..hop
                        },
                        steps,
                        ctx,
                    );
                    ctx.visited.pop(mark);
                    return;
                }
            }
        }

        // 2. Native IPv6 locator forwarding (with ECMP fanout, FailureMask, ACL, Hop-Limit, MTU).
        self.forward_srv6_via_locator(hop, &envelope, &state, steps, ctx);
        ctx.visited.pop(mark);
    }

    #[allow(clippy::too_many_lines)]
    pub(super) fn forward_srv6_via_locator(
        &self,
        hop: HopState<'_>,
        envelope: &PacketEnvelope,
        state: &Srv6PacketState,
        base_steps: Vec<TraceHopStep>,
        ctx: &mut TraceCtx<'_>,
    ) {
        if state.outer_hop_limit <= 1 {
            let mut steps = base_steps;
            steps.push(TraceHopStep::TtlExceeded { interface: None });
            ctx.push_hop(hop, steps, FlowDisposition::TtlExceeded);
            return;
        }
        let srv6 = self.dataplane.srv6();
        let Some(route) = srv6.lookup_locator_route(hop.node, state.cur_da) else {
            ctx.push_hop(hop, base_steps, FlowDisposition::NoRoute);
            return;
        };
        let next_hops: Vec<crate::srv6::sid_table::Srv6NextHop> = if route.next_hops.is_empty() {
            vec![crate::srv6::sid_table::Srv6NextHop {
                egress_iface: route.egress_iface.clone(),
                next_hop_node: route.next_hop_node.clone(),
            }]
        } else {
            route.next_hops.clone()
        };
        let eff_frr = self.fast_reroute;

        for nh in &next_hops {
            if ctx.is_truncated() {
                ctx.dag.truncated = true;
                break;
            }
            let cp = ctx.checkpoint_sessions();
            let mut steps = base_steps.clone();
            let mut next_state = state.clone();
            next_state.outer_hop_limit -= 1;

            let failed_primary = self.is_edge_failed_ctx(ctx, hop.node, &nh.egress_iface)
                || self.is_node_failed_ctx(ctx, &nh.next_hop_node);
            let (egress_iface, next_node) = if failed_primary {
                if eff_frr
                    && let Some(frr) = srv6.ti_lfa_backups.iter().find(|b| {
                        b.plr == hop.node
                            && b.protected_iface == nh.egress_iface
                            && b.dest_node == route.owner
                            && !self.is_edge_failed_ctx(ctx, hop.node, &b.backup_iface)
                            && !self.is_node_failed_ctx(ctx, &b.backup_neighbor)
                    })
                    && let Some(&repair_da) = frr.usid_carriers.first()
                {
                    steps.push(TraceHopStep::Srv6FastRerouted {
                        protected_iface: frr.protected_iface.clone(),
                        backup_iface: frr.backup_iface.clone(),
                        repair_sids: frr.usid_carriers.clone(),
                        protection: frr.protection,
                    });
                    let mut combined = frr.usid_carriers.clone();
                    combined.extend(
                        next_state
                            .carriers
                            .get(next_state.carrier_idx..)
                            .unwrap_or(&[])
                            .iter()
                            .copied(),
                    );
                    next_state.srh_present = combined.len() > 1;
                    next_state.carriers = combined;
                    next_state.carrier_idx = 0;
                    next_state.cur_da = repair_da;
                    (frr.backup_iface.clone(), frr.backup_neighbor.clone())
                } else {
                    ctx.push_hop(hop, steps, FlowDisposition::NeighborUnreachable);
                    ctx.rollback_sessions(cp);
                    continue;
                }
            } else {
                (nh.egress_iface.clone(), nh.next_hop_node.clone())
            };

            let outer_flow =
                build_srv6_outer_flow(&next_state, envelope.inner_flow.dst_ip.is_ipv6());
            let mut egr_hop = HopState {
                flow: outer_flow,
                meta: PacketMeta::default().with_ttl(next_state.outer_hop_limit),
                ..hop
            };
            if !self.check_interface_acl(
                &mut egr_hop,
                &egress_iface,
                false,
                ctx.sessions_ref(),
                &mut steps,
            ) {
                ctx.push_hop(hop, steps, FlowDisposition::DeniedOut);
                ctx.rollback_sessions(cp);
                continue;
            }
            if let Some(mtu_step) = check_packet_mtu(
                self.dataplane.snapshot(),
                hop.node,
                &egress_iface,
                (
                    self.packet_size_bytes,
                    srv6_encap_overhead_bytes(&next_state),
                    0,
                ),
                true,
                true,
            ) {
                steps.push(mtu_step);
                ctx.push_hop(hop, steps, FlowDisposition::MtuExceeded);
                ctx.rollback_sessions(cp);
                continue;
            }

            let next_ingress = self.resolve_peer_ingress_iface(hop.node, &egress_iface, &next_node);
            steps.push(TraceHopStep::Transmitted {
                egress_iface,
                next_hop_node: next_node.clone(),
                next_hop_iface: next_ingress.clone(),
            });
            let prev_parent = ctx.push_intermediate_hop(TraceHop {
                node: hop.node.to_string(),
                vrf: DEFAULT_VRF.to_string(),
                steps,
            });
            let mut next_env = envelope.clone();
            next_env.overlay_stack.push(OverlayFrame::Srv6(next_state));
            self.visit_envelope(
                HopState {
                    node: &next_node,
                    vrf: DEFAULT_VRF,
                    ingress_iface: (!next_ingress.is_empty()).then_some(next_ingress.as_str()),
                    flow: envelope.inner_flow,
                    meta: envelope.meta,
                    depth: hop.depth + 1,
                },
                next_env,
                ctx,
            );
            ctx.current_parent = prev_parent;
            ctx.rollback_sessions(cp);
        }
    }

    pub(super) fn select_mpls_action_with_mask<'b>(
        &self,
        prim: &'b crate::mpls::NhlfeAction,
        backups: &'b [crate::mpls::FrRerouteEntry],
        node: &str,
        fast_reroute: bool,
        ctx: &TraceCtx<'_>,
        steps: &mut Vec<TraceHopStep>,
    ) -> Option<&'b crate::mpls::NhlfeAction> {
        let failed = prim
            .egress_iface()
            .is_some_and(|eg| self.is_edge_failed_ctx(ctx, node, eg))
            || prim
                .next_hop_node()
                .is_some_and(|nh| self.is_node_failed_ctx(ctx, nh));
        if failed {
            if fast_reroute
                && let Some(eg) = prim.egress_iface()
                && let Some(frr) = backups.iter().find(|b| {
                    b.protected_iface == eg
                        && !self.is_edge_failed_ctx(ctx, node, &b.backup_iface)
                        && !self.is_node_failed_ctx(ctx, &b.backup_neighbor)
                })
            {
                steps.push(TraceHopStep::MplsFastRerouted {
                    protected_iface: frr.protected_iface.clone(),
                    backup_iface: frr.backup_iface.clone(),
                    repair_labels: frr.repair_labels.clone(),
                    protection: frr.protection,
                });
                return Some(&frr.action);
            }
            return None;
        }
        Some(prim)
    }
}

pub(super) fn sync_bos_bits(stack: &mut [crate::mpls::MplsLabelEntry]) {
    for (idx, entry) in stack.iter_mut().enumerate() {
        entry.bos = idx == 0;
    }
}

pub(super) const fn build_srv6_outer_flow(state: &Srv6PacketState, inner_is_v6: bool) -> Flow {
    Flow {
        src_ip: IpAddr::V6(state.outer_src),
        dst_ip: IpAddr::V6(state.cur_da),
        ip_protocol: if state.srh_present {
            43
        } else if inner_is_v6 {
            41
        } else {
            4
        },
        src_port: 0,
        dst_port: 0,
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags: TcpFlags::NONE,
    }
}

pub(super) fn srv6_encap_overhead_bytes(state: &Srv6PacketState) -> u32 {
    if state.srh_present {
        40u32.saturating_add(8).saturating_add(
            u32::try_from(state.carriers.len())
                .unwrap_or(0)
                .saturating_mul(16),
        )
    } else {
        40
    }
}

pub(super) fn advance_srv6_da(
    cur_da: std::net::Ipv6Addr,
    format: hier_config_ir::Srv6SidFormat,
    carriers: &[std::net::Ipv6Addr],
    carrier_idx: &mut usize,
) -> Option<std::net::Ipv6Addr> {
    if let Some(shifted) = crate::srv6::shift_usid_da(cur_da, format) {
        Some(shifted)
    } else if *carrier_idx + 1 < carriers.len() {
        *carrier_idx += 1;
        Some(carriers[*carrier_idx])
    } else {
        None
    }
}
