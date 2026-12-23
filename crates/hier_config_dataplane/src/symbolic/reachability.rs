use super::bidirectional::pullback_nat_result;
use super::diff::{
    PathConstraints, SymbolicFamily, compile_partition_from_shared_relative,
    compile_urpf_permit_bdd, encode_peer_interface_subnets, exact_host_owned_check,
    split_ipv4_ipv6,
};
use super::{
    Arc, BTreeMap, BddArena, BddId, BddLimitError, ConstrainedFibPlan, DstBounds, FibAction,
    FibPartition, Flow, FlowDisposition, FxHashMap, GC_MIN_LIVE_NODES, HeaderSpace, HopLoc,
    HsIpv4Prefix, HsIpv6Prefix, IpAddr, Ipv4, Ipv6, Layer3Edge, NatDirection, NodeId,
    NodeInterface, PropCtx, ReachabilityResult, ResolvedPbrAction, StartLocation,
    StaticArpResolution, SummaryTracker, SymbolicCaches, SymbolicReachabilityEngine, TcpFlags,
    TracerouteEngine, UrpfCacheKey, UrpfMode, VisitKey, VisitedPath, VrfFib, VrfSummary,
    apply_symbolic_inline_nfv_chain, compile_acl_to_bdds_with_config_for_interface,
    compile_ipv6_acl_to_bdds_with_config_for_interface, find_junos_protect_re_iface,
    local_proxy_arp_edges, lookup_interface_vrf, partition_symbolic_lb,
    partition_symbolic_nat_all_cached, partition_symbolic_pbr_cached, resolve_effective_urpf,
    resolve_start_location, resolve_static_arp_target, symbolic_lb_pullback,
};

impl SymbolicReachabilityEngine<'_> {
    /// Computes all-packets reachability from `start` restricted to `header_constraint`.
    ///
    /// # Errors
    /// Returns [`BddLimitError`] if BDD allocation exceeds `arena.max_nodes()`.
    pub fn reachability(
        &self,
        arena: &mut BddArena,
        start: &StartLocation,
        header_constraint: BddId,
    ) -> Result<ReachabilityResult, BddLimitError> {
        if header_constraint.is_false() {
            return Ok(ReachabilityResult::default());
        }
        let mut caches = SymbolicCaches::from_seed(
            arena,
            header_constraint,
            self.dataplane.interner(),
            self.fail_nodes,
            self.fail_edges,
            self.bdd_seed,
        )?;
        self.reachability_with_caches(arena, start, header_constraint, &mut caches)
    }

    /// Computes all-packets reachability across multiple `starts` in a single pass,
    /// sharing compiled ACL, security-zone, and FIB prefix BDD caches across all origins.
    ///
    /// # Errors
    /// Returns [`BddLimitError`] if BDD allocation exceeds `arena.max_nodes()`.
    pub fn reachability_many(
        &self,
        arena: &mut BddArena,
        starts: &[StartLocation],
        header_constraint: BddId,
    ) -> Result<Vec<ReachabilityResult>, BddLimitError> {
        self.run_many_starts(
            arena,
            starts,
            header_constraint,
            false,
            ReachabilityResult::default,
            |res| res,
            ReachabilityResult::collect_roots,
        )
    }

    /// Computes the [`FlowDisposition::Loop`] header-space BDD for each start in `starts`,
    /// eliding non-loop disposition unions/NAT preimages and memoizing loop-free VRF subtrees.
    ///
    /// # Errors
    /// Returns [`BddLimitError`] if BDD allocation exceeds `arena.max_nodes()`.
    pub fn loop_flows_many(
        &self,
        arena: &mut BddArena,
        starts: &[StartLocation],
        header_constraint: BddId,
    ) -> Result<Vec<BddId>, BddLimitError> {
        if starts.is_empty() {
            return Ok(Vec::new());
        }
        if header_constraint.is_false() {
            return Ok(vec![BddId::FALSE; starts.len()]);
        }
        if self.fail_nodes.is_none()
            && self.fail_edges.is_none()
            && self.urpf.is_none()
            && self.path_constraints.is_none_or(PathConstraints::is_empty)
            && self.dataplane.is_provably_loop_free_v4(self.max_hops)
        {
            return Ok(vec![BddId::FALSE; starts.len()]);
        }
        self.run_many_starts(
            arena,
            starts,
            header_constraint,
            true,
            || BddId::FALSE,
            |res| res.bdd_for(FlowDisposition::Loop),
            |&id, roots| roots.push(id),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn run_many_starts<T>(
        &self,
        arena: &mut BddArena,
        starts: &[StartLocation],
        header_constraint: BddId,
        only_loops: bool,
        empty_item: impl Fn() -> T,
        extract: impl Fn(ReachabilityResult) -> T,
        collect_item_roots: impl Fn(&T, &mut Vec<BddId>),
    ) -> Result<Vec<T>, BddLimitError> {
        if starts.is_empty() {
            return Ok(Vec::new());
        }
        if header_constraint.is_false() {
            return Ok((0..starts.len()).map(|_| empty_item()).collect());
        }
        let pinned_prefix = arena.allocated_slots();
        let mut caches = SymbolicCaches::from_seed(
            arena,
            header_constraint,
            self.dataplane.interner(),
            self.fail_nodes,
            self.fail_edges,
            self.bdd_seed,
        )?;
        caches.is_multi_start = starts.len() > 1;
        caches.only_loops = only_loops;
        let mut gc_threshold = arena.node_count().saturating_mul(2).max(GC_MIN_LIVE_NODES);
        let mut out = Vec::with_capacity(starts.len());
        for start in starts {
            let res =
                self.reachability_with_caches(arena, start, header_constraint, &mut caches)?;
            out.push(extract(res));
            if arena.node_count() >= gc_threshold {
                let mut roots = vec![header_constraint];
                caches.collect_roots(&mut roots);
                for item in &out {
                    collect_item_roots(item, &mut roots);
                }
                arena.collect_garbage_since(pinned_prefix, &roots);
                gc_threshold = arena.node_count().saturating_mul(2).max(GC_MIN_LIVE_NODES);
            }
        }
        Ok(out)
    }

    pub(super) fn reachability_with_caches(
        &self,
        arena: &mut BddArena,
        start: &StartLocation,
        header_constraint: BddId,
        caches: &mut SymbolicCaches,
    ) -> Result<ReachabilityResult, BddLimitError> {
        let mut result = ReachabilityResult::with_only_loops(caches.only_loops);
        if header_constraint.is_false() {
            return Ok(result);
        }

        let Some((node, vrf, ingress_iface)) = resolve_start_location(self.dataplane, start) else {
            result.record(arena, FlowDisposition::InsufficientInfo, header_constraint)?;
            return Ok(result);
        };
        let interner = self.dataplane.interner();
        if caches.is_node_failed(interner, &node)
            || ingress_iface
                .as_deref()
                .is_some_and(|iface| caches.is_edge_failed(interner, &node, iface))
        {
            result.record(arena, FlowDisposition::InsufficientInfo, header_constraint)?;
            return Ok(result);
        }

        let mut visited = VisitedPath::new(interner.vrf_count());
        let loc = HopLoc {
            node: &node,
            vrf: &vrf,
            ingress_iface: ingress_iface.as_deref(),
            depth: 0,
        };
        let mut ctx = PropCtx {
            arena,
            visited: &mut visited,
            caches,
            result: &mut result,
        };
        self.propagate(loc, header_constraint, &mut ctx)?;
        Ok(result)
    }

    pub(super) fn record_terminal(
        &self,
        ctx: &mut PropCtx<'_>,
        disposition: FlowDisposition,
        flows: BddId,
    ) -> Result<(), BddLimitError> {
        if flows.is_false() {
            return Ok(());
        }
        if ctx.caches.satisfies_path_constraints(self.path_constraints) {
            ctx.result.record(ctx.arena, disposition, flows)?;
        }
        Ok(())
    }

    pub(super) fn apply_urpf(
        &self,
        loc: HopLoc<'_>,
        ingress_iface: &str,
        flows: BddId,
        ctx: &mut PropCtx<'_>,
    ) -> Result<(BddId, BddId), BddLimitError> {
        let (mode, allow_default) =
            resolve_effective_urpf(self.dataplane, self.urpf, loc.node, ingress_iface);
        if mode == UrpfMode::Disabled {
            return Ok((flows, BddId::FALSE));
        }
        let interner = self.dataplane.interner();
        let cache_key = UrpfCacheKey {
            vrf: ctx.caches.resolve_vrf_id(interner, loc.node, loc.vrf),
            ingress_iface: ctx
                .caches
                .resolve_iface_id(interner, loc.node, ingress_iface),
            mode,
            allow_default,
        };
        let permit_bdd = if let Some(&cached) = ctx.caches.urpf_permits.get(&cache_key) {
            cached
        } else {
            let compiled = if let Some(fib) = self.dataplane.vrf_fib(loc.node, loc.vrf) {
                compile_urpf_permit_bdd(
                    ctx.arena,
                    fib,
                    ingress_iface,
                    mode,
                    allow_default,
                    ctx.caches.ipv4_only,
                    ctx.caches.ipv6_only,
                )?
            } else {
                BddId::FALSE
            };
            ctx.caches.urpf_permits.insert(cache_key, compiled);
            compiled
        };
        Ok((
            ctx.arena.and(flows, permit_bdd)?,
            ctx.arena.diff(flows, permit_bdd)?,
        ))
    }

    pub(super) fn propagate(
        &self,
        loc: HopLoc<'_>,
        flows: BddId,
        ctx: &mut PropCtx<'_>,
    ) -> Result<(), BddLimitError> {
        if flows.is_false() {
            return Ok(());
        }

        let interner = self.dataplane.interner();
        let vrf_key = ctx.caches.resolve_vrf_id(interner, loc.node, loc.vrf);
        ctx.caches
            .record_hop(ctx.arena, vrf_key, loc.depth, self.max_hops, flows)?;

        let ingress_id = loc
            .ingress_iface
            .map(|iface| ctx.caches.resolve_iface_id(interner, loc.node, iface));
        let visit_key = VisitKey {
            vrf: vrf_key,
            ingress_iface: ingress_id,
        };
        let already_visited_pos = ctx.visited.position(visit_key);
        if let Some(pos) = already_visited_pos
            && let Some(t) = ctx.caches.tracker.as_mut()
            && pos < t.outer_visited_len
        {
            t.hit_outer_ancestor = true;
        }
        if loc.depth >= self.max_hops || already_visited_pos.is_some() {
            return self.record_terminal(ctx, FlowDisposition::Loop, flows);
        }

        let after_ingress = if let Some(iface) = loc.ingress_iface {
            let (urpf_ok, urpf_denied) = self.apply_urpf(loc, iface, flows, ctx)?;
            self.record_terminal(ctx, FlowDisposition::DeniedIn, urpf_denied)?;
            if urpf_ok.is_false() {
                return Ok(());
            }
            let (permitted, denied) =
                self.apply_interface_acl(loc.node, iface, true, urpf_ok, None, ctx)?;
            self.record_terminal(ctx, FlowDisposition::DeniedIn, denied)?;
            permitted
        } else {
            flows
        };

        if after_ingress.is_false() {
            return Ok(());
        }

        if let Some(device) = self.dataplane.snapshot().device(loc.node)
            && !device.neutral.nat_rules().is_empty()
        {
            let (dnat_matches, unmatched) = partition_symbolic_nat_all_cached(
                ctx.arena,
                loc.node,
                &device.neutral,
                loc.vrf,
                loc.ingress_iface,
                NatDirection::Destination,
                after_ingress,
                &mut ctx.caches.nat_rule_matches,
            )?;
            let prev_dnat = ctx.caches.active_hop_dnat;
            for m in dnat_matches {
                ctx.caches.active_hop_dnat = Some(m);
                let step_res = ctx
                    .with_dnat_sub_result(|sub| self.route_after_dnat(loc, m.transformed(), sub));
                ctx.caches.active_hop_dnat = prev_dnat;
                let sub_result = step_res?;
                pullback_nat_result(ctx.arena, &m, &sub_result, ctx.result)?;
            }
            ctx.caches.active_hop_dnat = None;
            let unmatched_res = self.route_after_dnat(loc, unmatched, ctx);
            ctx.caches.active_hop_dnat = prev_dnat;
            return unmatched_res;
        }

        let prev_dnat = ctx.caches.active_hop_dnat.take();
        let plain_res = self.route_after_dnat(loc, after_ingress, ctx);
        ctx.caches.active_hop_dnat = prev_dnat;
        plain_res
    }

    pub(super) fn route_after_dnat(
        &self,
        loc: HopLoc<'_>,
        flows: BddId,
        ctx: &mut PropCtx<'_>,
    ) -> Result<(), BddLimitError> {
        if flows.is_false() {
            return Ok(());
        }

        let interner = self.dataplane.interner();
        let visit_key = VisitKey {
            vrf: ctx.caches.resolve_vrf_id(interner, loc.node, loc.vrf),
            ingress_iface: loc
                .ingress_iface
                .map(|iface| ctx.caches.resolve_iface_id(interner, loc.node, iface)),
        };
        ctx.visited.push(visit_key);

        let fib_flows = if let Some(iface) = loc.ingress_iface {
            let (pbr_actions, to_fib) = partition_symbolic_pbr_cached(
                ctx.arena,
                self.dataplane,
                loc.node,
                loc.vrf,
                iface,
                flows,
                &mut ctx.caches.pbr_entry_matches,
            )?;
            for (pbr_action, pbr_flows) in pbr_actions {
                let (v4_pbr, v6_pbr) = split_ipv4_ipv6(
                    ctx.arena,
                    pbr_flows,
                    ctx.caches.ipv4_only,
                    ctx.caches.ipv6_only,
                )?;
                match pbr_action {
                    ResolvedPbrAction::Drop => {
                        self.record_terminal(ctx, FlowDisposition::NullRouted, pbr_flows)?;
                    }
                    ResolvedPbrAction::NextVrf(next_vrf) => {
                        let next_loc = HopLoc {
                            vrf: &next_vrf,
                            ingress_iface: None,
                            depth: loc.depth + 1,
                            ..loc
                        };
                        self.propagate(next_loc, pbr_flows, ctx)?;
                    }
                    ResolvedPbrAction::Forward(actions) => {
                        for action in &actions {
                            for (fam_flows, is_v6) in [(v4_pbr, false), (v6_pbr, true)] {
                                if !fam_flows.is_false() {
                                    self.execute_symbolic_action(
                                        loc, action, fam_flows, is_v6, ctx,
                                    )?;
                                }
                            }
                        }
                    }
                }
            }
            to_fib
        } else {
            flows
        };

        let (linux_actions, fib_flows) = crate::linux_tc::partition_symbolic_linux_policy_rules(
            ctx.arena,
            self.dataplane,
            loc.node,
            loc.ingress_iface,
            fib_flows,
        )?;
        for (decision, l_flows) in linux_actions {
            match decision {
                crate::linux_tc::LinuxPolicyDecision::Blackhole => {
                    self.record_terminal(ctx, FlowDisposition::NullRouted, l_flows)?;
                }
                crate::linux_tc::LinuxPolicyDecision::Unreachable => {
                    self.record_terminal(ctx, FlowDisposition::NoRoute, l_flows)?;
                }
                crate::linux_tc::LinuxPolicyDecision::LookupTable(target_vrf) => {
                    let target_loc = HopLoc {
                        vrf: &target_vrf,
                        ..loc
                    };
                    self.route_vrf_fib_stage(target_loc, l_flows, ctx)?;
                }
            }
        }

        if fib_flows.is_false() {
            ctx.visited.pop();
            return Ok(());
        }

        let step_res = self.route_vrf_fib_stage(loc, fib_flows, ctx);
        ctx.visited.pop();
        step_res
    }

    pub(super) fn route_vrf_fib_stage(
        &self,
        loc: HopLoc<'_>,
        fib_flows: BddId,
        ctx: &mut PropCtx<'_>,
    ) -> Result<(), BddLimitError> {
        let no_path_constraints = self.path_constraints.is_none_or(PathConstraints::is_empty)
            && self.fail_nodes.is_none()
            && self.fail_edges.is_none();
        let dev = self.dataplane.snapshot().device(loc.node);
        let needs_ingress_scope = dev.is_some_and(|d| {
            !d.neutral.security_zones().is_none_or(BTreeMap::is_empty)
                || !d.neutral.zone_policies().is_empty()
                || !d.neutral.nat_rules().is_empty()
        });
        let no_bidir_cache = ctx.caches.bidir_fwd.is_none() && ctx.caches.bidir_rev.is_none();
        let device_memo_safe = || {
            dev.is_none_or(|d| {
                d.neutral.virtual_servers().is_none_or(BTreeMap::is_empty)
                    && d.neutral.interfaces.values().all(|i| !i.local_proxy_arp())
                    && d.neutral
                        .ipv4_acls_or_empty()
                        .values()
                        .all(|a| a.lines.iter().all(|l| l.interface_match.is_none()))
                    && d.neutral
                        .ipv6_acls_or_empty()
                        .values()
                        .all(|a| a.lines.iter().all(|l| l.interface_match.is_none()))
            })
        };
        let memo_eligible = no_path_constraints
            && no_bidir_cache
            && (loc.depth >= 1 || ctx.caches.is_multi_start)
            && device_memo_safe();

        if memo_eligible {
            let interner = self.dataplane.interner();
            let vrf_key = ctx.caches.resolve_vrf_id(interner, loc.node, loc.vrf);
            let ingress_scope = if needs_ingress_scope {
                loc.ingress_iface
                    .map(|iface| ctx.caches.resolve_iface_id(interner, loc.node, iface))
            } else {
                None
            };
            let exact_key = (vrf_key, ingress_scope, fib_flows);
            if let Some(summary) = ctx.caches.exact_vrf_summaries.get(&exact_key).cloned()
                && Self::can_apply_vrf_summary(&summary, loc.depth, fib_flows, self.max_hops, ctx)?
            {
                return Self::apply_vrf_summary(&summary, loc.depth, self.max_hops, ctx);
            }

            // Record exact `(vrf_key, fib_flows)` summary in-place with zero extra traversal.
            let outer_tracker = ctx.caches.tracker.take();
            ctx.caches.tracker = Some(SummaryTracker::new(loc.depth, ctx.visited.len()));
            let mut sub_result = ReachabilityResult::with_only_loops(ctx.caches.only_loops);
            let build_res = ctx.with_sub_result(&mut sub_result, |sub| {
                self.route_vrf_fib_stage_inner(loc, fib_flows, sub)
            });
            let finished_tracker = ctx.caches.tracker.take();
            ctx.caches.tracker = outer_tracker;
            build_res?;

            if let Some(tracker) = finished_tracker {
                if let Some(outer) = ctx.caches.tracker.as_mut() {
                    outer.merge_sub(
                        ctx.arena,
                        loc.depth,
                        self.max_hops,
                        tracker.max_rel_depth,
                        tracker.hit_depth_cap,
                        tracker.hit_outer_ancestor,
                        tracker.touched_vrfs.iter().map(|(&k, &b)| (k, b)),
                    )?;
                }
                for (&disp, &disp_bdd) in sub_result.dispositions() {
                    ctx.result.record(ctx.arena, disp, disp_bdd)?;
                }
                if !tracker.hit_depth_cap && !tracker.hit_outer_ancestor {
                    let summary = Arc::new(VrfSummary {
                        result: sub_result,
                        max_rel_depth: tracker.max_rel_depth,
                        touched_vrfs: tracker.touched_vrfs.into_iter().collect(),
                    });
                    ctx.caches.exact_vrf_summaries.insert(exact_key, summary);
                }
            }
            return Ok(());
        }

        self.route_vrf_fib_stage_inner(loc, fib_flows, ctx)
    }

    pub(super) fn can_apply_vrf_summary(
        summary: &VrfSummary,
        depth: usize,
        flows: BddId,
        max_hops: usize,
        ctx: &mut PropCtx<'_>,
    ) -> Result<bool, BddLimitError> {
        if depth + summary.max_rel_depth >= max_hops {
            return Ok(false);
        }
        for &(t_vrf, anc_bdd) in &summary.touched_vrfs {
            if ctx.visited.contains_vrf(t_vrf) && !ctx.arena.and(flows, anc_bdd)?.is_false() {
                return Ok(false);
            }
        }
        Ok(true)
    }

    pub(super) fn apply_vrf_summary(
        summary: &VrfSummary,
        depth: usize,
        max_hops: usize,
        ctx: &mut PropCtx<'_>,
    ) -> Result<(), BddLimitError> {
        if let Some(t) = ctx.caches.tracker.as_mut() {
            t.merge_sub(
                ctx.arena,
                depth,
                max_hops,
                summary.max_rel_depth,
                false,
                false,
                summary.touched_vrfs.iter().copied(),
            )?;
        }
        for (&disp, &disp_bdd) in summary.result.dispositions() {
            ctx.result.record(ctx.arena, disp, disp_bdd)?;
        }
        Ok(())
    }

    pub(super) fn route_vrf_fib_stage_inner(
        &self,
        loc: HopLoc<'_>,
        fib_flows: BddId,
        ctx: &mut PropCtx<'_>,
    ) -> Result<(), BddLimitError> {
        let after_lb = if self
            .dataplane
            .snapshot()
            .device(loc.node)
            .is_some_and(|d| !d.neutral.virtual_servers().is_none_or(BTreeMap::is_empty))
        {
            self.apply_symbolic_lb(loc, fib_flows, ctx)?
        } else {
            fib_flows
        };
        if after_lb.is_false() {
            return Ok(());
        }

        let Some(fib) = self.dataplane.vrf_fib(loc.node, loc.vrf) else {
            return self.record_terminal(ctx, FlowDisposition::NoRoute, after_lb);
        };

        let (v4_flows, v6_flows) = split_ipv4_ipv6(
            ctx.arena,
            after_lb,
            ctx.caches.ipv4_only,
            ctx.caches.ipv6_only,
        )?;

        if !v4_flows.is_false() {
            self.route_fib_family::<Ipv4>(loc, fib, v4_flows, ctx)?;
        }
        if !v6_flows.is_false() {
            self.route_fib_family::<Ipv6>(loc, fib, v6_flows, ctx)?;
        }

        Ok(())
    }

    pub(super) fn apply_symbolic_lb(
        &self,
        loc: HopLoc<'_>,
        flows: BddId,
        ctx: &mut PropCtx<'_>,
    ) -> Result<BddId, BddLimitError> {
        let lb_part = partition_symbolic_lb(ctx.arena, self.dataplane, loc.node, loc.vrf, flows)?;
        self.record_terminal(ctx, FlowDisposition::DeniedIn, lb_part.denied_in)?;
        self.record_terminal(ctx, FlowDisposition::NoRoute, lb_part.no_route)?;
        for branch in &lb_part.branches {
            let Some(action) = &branch.fib_action else {
                self.record_terminal(ctx, FlowDisposition::NoRoute, branch.matched)?;
                continue;
            };
            let sub_result = ctx.with_dnat_sub_result(|sub| {
                self.execute_symbolic_action(
                    loc,
                    action,
                    branch.transformed,
                    branch.member_ip.is_ipv6(),
                    sub,
                )
            })?;
            for (&disp, &post_bdd) in sub_result.dispositions() {
                let pre_bdd = symbolic_lb_pullback(ctx.arena, branch, post_bdd)?;
                ctx.result.record(ctx.arena, disp, pre_bdd)?;
            }
        }
        Ok(lb_part.unmatched)
    }

    pub(super) fn route_fib_family<F: SymbolicFamily>(
        &self,
        loc: HopLoc<'_>,
        fib: &VrfFib,
        remaining: BddId,
        ctx: &mut PropCtx<'_>,
    ) -> Result<(), BddLimitError> {
        let key = ctx
            .caches
            .resolve_vrf_id(self.dataplane.interner(), loc.node, loc.vrf);

        if let Some(query_prefix) = F::dst_prefix_from_bdd(ctx.arena, remaining) {
            if F::prefix_len(query_prefix) == F::BITS {
                return self.execute_uniform_fib_actions(
                    loc,
                    fib.lookup(F::wrap_addr(F::prefix_addr(query_prefix))),
                    remaining,
                    F::IS_V6,
                    ctx,
                );
            }
            if !F::family_caches(ctx.caches).fib.contains_key(&key) {
                let plan_key = (key, query_prefix);
                let plan = if let Some(cached) =
                    F::family_caches(ctx.caches).constrained_fib.get(&plan_key)
                {
                    cached.clone()
                } else {
                    let built = F::build_constrained_plan(ctx.arena, fib, query_prefix)?;
                    F::family_caches(ctx.caches)
                        .constrained_fib
                        .insert(plan_key, built.clone());
                    built
                };
                match plan {
                    ConstrainedFibPlan::Uniform(actions) => {
                        let slice = (!actions.is_empty()).then_some(actions.as_ref());
                        return self.execute_uniform_fib_actions(
                            loc,
                            slice,
                            remaining,
                            F::IS_V6,
                            ctx,
                        );
                    }
                    ConstrainedFibPlan::Partition(partition) => {
                        return self.execute_fib_partition(
                            loc,
                            &partition,
                            remaining,
                            F::IS_V6,
                            ctx,
                        );
                    }
                    ConstrainedFibPlan::FallbackFull => {}
                }
            }
        }

        let partition = if let Some(cached) = F::family_caches(ctx.caches).fib.get(&key) {
            Arc::clone(cached)
        } else {
            let built = if Arc::strong_count(fib.relative_fib()) > 1
                && F::relative_entry_count(fib.relative_fib()) > 0
            {
                compile_partition_from_shared_relative::<F>(ctx.arena, fib, ctx.caches)?
            } else {
                Arc::new(F::compile_full_bdd_partition(fib, ctx.arena)?)
            };
            F::family_caches(ctx.caches)
                .fib
                .insert(key, Arc::clone(&built));
            built
        };

        self.execute_fib_partition(loc, &partition, remaining, F::IS_V6, ctx)
    }

    pub(super) fn execute_uniform_fib_actions(
        &self,
        loc: HopLoc<'_>,
        actions: Option<&[FibAction]>,
        remaining: BddId,
        is_v6: bool,
        ctx: &mut PropCtx<'_>,
    ) -> Result<(), BddLimitError> {
        let Some(actions) = actions.filter(|a| !a.is_empty()) else {
            return self.record_terminal(ctx, FlowDisposition::NoRoute, remaining);
        };
        for action in actions {
            self.execute_symbolic_action(loc, action, remaining, is_v6, ctx)?;
        }
        Ok(())
    }

    pub(super) fn execute_fib_partition(
        &self,
        loc: HopLoc<'_>,
        partition: &FibPartition,
        remaining: BddId,
        is_v6: bool,
        ctx: &mut PropCtx<'_>,
    ) -> Result<(), BddLimitError> {
        let no_route = ctx.arena.and(remaining, partition.1)?;
        self.record_terminal(ctx, FlowDisposition::NoRoute, no_route)?;
        for (action, action_bdd) in &partition.0 {
            let grouped_flows = ctx.arena.and(remaining, *action_bdd)?;
            if !grouped_flows.is_false() {
                self.execute_symbolic_action(loc, action, grouped_flows, is_v6, ctx)?;
            }
        }
        Ok(())
    }

    pub(super) fn execute_symbolic_action(
        &self,
        loc: HopLoc<'_>,
        action: &FibAction,
        flows: BddId,
        is_v6: bool,
        ctx: &mut PropCtx<'_>,
    ) -> Result<(), BddLimitError> {
        match action {
            FibAction::Accept => self.symbolic_accept(loc, flows, is_v6, ctx),
            FibAction::DropNullRoute => {
                self.record_terminal(ctx, FlowDisposition::NullRouted, flows)
            }
            FibAction::NextVrf(next_vrf) => self.propagate(
                HopLoc {
                    vrf: next_vrf,
                    ingress_iface: None,
                    depth: loc.depth + 1,
                    ..loc
                },
                flows,
                ctx,
            ),
            FibAction::DeliverToSubnet { iface } => {
                self.symbolic_deliver_to_subnet(loc, iface, flows, is_v6, ctx)
            }
            FibAction::Forward {
                egress_iface,
                arp_ip,
            } => self.symbolic_forward(loc, egress_iface, *arp_ip, flows, is_v6, ctx),
        }
    }

    pub(super) fn with_egress_pipeline(
        &self,
        loc: HopLoc<'_>,
        egress_iface: &str,
        flows: BddId,
        ctx: &mut PropCtx<'_>,
        mut body: impl FnMut(BddId, &mut PropCtx<'_>) -> Result<(), BddLimitError>,
    ) -> Result<(), BddLimitError> {
        let (flows, zone_denied, stateful_sess) =
            self.apply_zone_policy_with_session(loc, egress_iface, flows, ctx)?;
        self.record_terminal(ctx, FlowDisposition::DeniedOut, zone_denied)?;
        if flows.is_false() {
            return Ok(());
        }

        let pushed_session =
            if let (Some(sess), Some(fwd)) = (stateful_sess, ctx.caches.bidir_fwd.as_mut()) {
                fwd.path_sessions.push(sess);
                true
            } else {
                false
            };

        let is_transit = loc.ingress_iface.is_some();
        let mut run_after_snat = |sub_flows: BddId, sub_ctx: &mut PropCtx<'_>| {
            if sub_flows.is_false() {
                return Ok(());
            }
            let (egress_ok, denied) =
                self.apply_interface_acl(loc.node, egress_iface, false, sub_flows, None, sub_ctx)?;
            self.record_terminal(sub_ctx, FlowDisposition::DeniedOut, denied)?;
            if egress_ok.is_false() {
                return Ok(());
            }
            if is_transit
                && self
                    .path_constraints
                    .is_some_and(|pc| pc.forbidden_transit_nodes.contains(loc.node))
            {
                return Ok(());
            }
            let inserted_transit =
                is_transit && sub_ctx.caches.transited_nodes.insert(loc.node.to_string());
            let step_res = body(egress_ok, sub_ctx);
            if inserted_transit {
                sub_ctx.caches.transited_nodes.remove(loc.node);
            }
            step_res
        };

        let step_res = if let Some(device) = self.dataplane.snapshot().device(loc.node)
            && !device.neutral.nat_rules().is_empty()
        {
            let (snat_matches, unmatched) = partition_symbolic_nat_all_cached(
                ctx.arena,
                loc.node,
                &device.neutral,
                loc.vrf,
                Some(egress_iface),
                NatDirection::Source,
                flows,
                &mut ctx.caches.nat_rule_matches,
            )?;
            let mut err = None;
            for m in snat_matches {
                match ctx.with_nat_sub_result(|sub| run_after_snat(m.transformed(), sub)) {
                    Ok(sub_result) => {
                        if let Err(e) = pullback_nat_result(ctx.arena, &m, &sub_result, ctx.result)
                        {
                            err = Some(e);
                            break;
                        }
                    }
                    Err(e) => {
                        err = Some(e);
                        break;
                    }
                }
            }
            if let Some(e) = err {
                Err(e)
            } else {
                run_after_snat(unmatched, ctx)
            }
        } else {
            run_after_snat(flows, ctx)
        };
        if pushed_session && let Some(fwd) = ctx.caches.bidir_fwd.as_mut() {
            fwd.path_sessions.pop();
        }
        step_res
    }

    pub(super) fn propagate_to_matching_peers(
        &self,
        peers: &[&Layer3Edge],
        egress_ok: BddId,
        bounds: DstBounds,
        depth: usize,
        ctx: &mut PropCtx<'_>,
    ) -> Result<BddId, BddLimitError> {
        let mut any_peer_dst = BddId::FALSE;
        for peer in peers {
            if !bounds.contains(peer.ip2) {
                continue;
            }
            let peer_dst = ctx.caches.dst_host(ctx.arena, peer.ip2)?;
            any_peer_dst = ctx.arena.or(any_peer_dst, peer_dst)?;
            let to_peer = ctx.arena.and(egress_ok, peer_dst)?;
            if !to_peer.is_false() {
                self.propagate_across_edge(peer, to_peer, depth, ctx)?;
            }
        }
        ctx.arena.diff(egress_ok, any_peer_dst)
    }

    pub(super) fn symbolic_deliver_to_subnet(
        &self,
        loc: HopLoc<'_>,
        iface: &str,
        flows: BddId,
        is_v6: bool,
        ctx: &mut PropCtx<'_>,
    ) -> Result<(), BddLimitError> {
        self.with_egress_pipeline(loc, iface, flows, ctx, |egress_ok, ctx| {
            let endpoint = NodeInterface::new(loc.node.to_string(), iface.to_string());
            let interner = self.dataplane.interner();
            let src_failed = ctx.caches.is_edge_failed(interner, loc.node, iface);
            let peers: Vec<&Layer3Edge> = if src_failed {
                Vec::new()
            } else {
                self.dataplane
                    .topology()
                    .layer3
                    .neighbors(&endpoint)
                    .into_iter()
                    .filter(|edge| {
                        edge.ip2.is_ipv6() == is_v6
                            && !ctx.caches.is_edge_failed(
                                interner,
                                &edge.node2.node,
                                &edge.node2.interface,
                            )
                    })
                    .collect()
            };
            let bounds = DstBounds::extract(ctx.arena, egress_ok, is_v6);

            let mut arp_failed =
                self.propagate_to_matching_peers(&peers, egress_ok, bounds, loc.depth, ctx)?;
            if arp_failed.is_false() {
                return Ok(());
            }
            arp_failed = self
                .apply_symbolic_static_and_proxy_arp(loc, iface, arp_failed, is_v6, bounds, ctx)?;
            if arp_failed.is_false() {
                return Ok(());
            }
            if let Some(is_owned) =
                exact_host_owned_check(ctx.arena, arp_failed, is_v6, ctx.caches, self.dataplane)
            {
                let disp = if is_owned {
                    FlowDisposition::NeighborUnreachable
                } else {
                    if let Some(fwd) = ctx.caches.bidir_fwd.as_mut() {
                        fwd.record_branch(
                            ctx.arena,
                            StartLocation::interface(loc.node.to_string(), iface.to_string()),
                            arp_failed,
                        )?;
                    }
                    FlowDisposition::DeliveredToSubnet
                };
                return self.record_terminal(ctx, disp, arp_failed);
            }
            let owned_dst = ctx.caches.owned_dst_bdd_for_iface(
                ctx.arena,
                self.dataplane,
                loc.node,
                iface,
                is_v6,
            )?;
            let neighbor_unreachable = ctx.arena.and(arp_failed, owned_dst)?;
            let delivered = ctx.arena.diff(arp_failed, owned_dst)?;
            self.record_terminal(
                ctx,
                FlowDisposition::NeighborUnreachable,
                neighbor_unreachable,
            )?;
            if !delivered.is_false()
                && let Some(fwd) = ctx.caches.bidir_fwd.as_mut()
            {
                fwd.record_branch(
                    ctx.arena,
                    StartLocation::interface(loc.node.to_string(), iface.to_string()),
                    delivered,
                )?;
            }
            self.record_terminal(ctx, FlowDisposition::DeliveredToSubnet, delivered)
        })
    }

    pub(super) fn symbolic_forward(
        &self,
        loc: HopLoc<'_>,
        egress_iface: &str,
        arp_ip: Option<IpAddr>,
        flows: BddId,
        is_v6: bool,
        ctx: &mut PropCtx<'_>,
    ) -> Result<(), BddLimitError> {
        self.with_egress_pipeline(loc, egress_iface, flows, ctx, |egress_ok, ctx| {
            let endpoint = NodeInterface::new(loc.node.to_string(), egress_iface.to_string());
            let peer_is_v6 = arp_ip.map_or(is_v6, |ip| ip.is_ipv6());
            let interner = self.dataplane.interner();
            let src_failed = ctx.caches.is_edge_failed(interner, loc.node, egress_iface);
            let peers: Vec<&Layer3Edge> = if src_failed {
                Vec::new()
            } else {
                self.dataplane
                    .topology()
                    .layer3
                    .neighbors(&endpoint)
                    .into_iter()
                    .filter(|edge| {
                        edge.ip2.is_ipv6() == peer_is_v6
                            && !ctx.caches.is_edge_failed(
                                interner,
                                &edge.node2.node,
                                &edge.node2.interface,
                            )
                    })
                    .collect()
            };

            if let Some(target_ip) = arp_ip {
                let matching: Vec<&Layer3Edge> = peers
                    .into_iter()
                    .filter(|edge| edge.ip2 == target_ip)
                    .collect();
                if matching.is_empty() {
                    return self.finish_forward_missing_l3_peer(
                        loc,
                        egress_iface,
                        target_ip,
                        egress_ok,
                        ctx,
                    );
                }
                for peer in matching {
                    self.propagate_across_edge(peer, egress_ok, loc.depth, ctx)?;
                }
                return Ok(());
            }

            // Interface-only static route: exact dst_ip peer matches first, remaining flows
            // go to all peers (if any) or ExitsNetwork (if no peers exist).
            let bounds = DstBounds::extract(ctx.arena, egress_ok, is_v6);
            let unmatched =
                self.propagate_to_matching_peers(&peers, egress_ok, bounds, loc.depth, ctx)?;
            if unmatched.is_false() {
                return Ok(());
            }
            if peers.is_empty() {
                let tunnel_peers: Vec<&hier_config_topology::TunnelEdge> = self
                    .dataplane
                    .topology()
                    .tunnel_edges_from(&endpoint)
                    .collect();
                if !tunnel_peers.is_empty() {
                    for te in tunnel_peers {
                        let next_vrf = lookup_interface_vrf(
                            self.dataplane,
                            &te.node2.node,
                            &te.node2.interface,
                        )
                        .unwrap_or_else(|| te.vrf.clone());
                        let next_loc = HopLoc {
                            node: &te.node2.node,
                            vrf: &next_vrf,
                            ingress_iface: Some(&te.node2.interface),
                            depth: loc.depth + 1,
                        };
                        self.propagate(next_loc, unmatched, ctx)?;
                    }
                    return Ok(());
                }
                return self.record_terminal(ctx, FlowDisposition::ExitsNetwork, unmatched);
            }
            for peer in peers {
                self.propagate_across_edge(peer, unmatched, loc.depth, ctx)?;
            }
            Ok(())
        })
    }

    pub(super) fn propagate_across_edge(
        &self,
        peer: &Layer3Edge,
        flows: BddId,
        depth: usize,
        ctx: &mut PropCtx<'_>,
    ) -> Result<(), BddLimitError> {
        let forwarded = if peer.inline_nfv_chain.is_empty() {
            flows
        } else {
            let (permitted, denied) = apply_symbolic_inline_nfv_chain(
                ctx.arena,
                self.dataplane,
                &peer.inline_nfv_chain,
                flows,
            )?;
            self.record_terminal(ctx, FlowDisposition::DeniedIn, denied)?;
            permitted
        };
        if forwarded.is_false() {
            return Ok(());
        }
        let next_vrf =
            lookup_interface_vrf(self.dataplane, &peer.node2.node, &peer.node2.interface)
                .unwrap_or_else(|| peer.vrf.clone());
        let next_loc = HopLoc {
            node: &peer.node2.node,
            vrf: &next_vrf,
            ingress_iface: Some(&peer.node2.interface),
            depth: depth + 1,
        };
        self.propagate(next_loc, forwarded, ctx)
    }

    /// Evaluates Junos `lo0` / `lo0.<unit>` input firewall filter (protect-RE) for
    /// control-plane / device-destined traffic (`FibAction::Accept`) (#2764).
    pub(super) fn symbolic_accept(
        &self,
        loc: HopLoc<'_>,
        flows: BddId,
        is_v6: bool,
        ctx: &mut PropCtx<'_>,
    ) -> Result<(), BddLimitError> {
        if self.ignore_filters {
            return self.record_terminal(ctx, FlowDisposition::Accepted, flows);
        }
        let (flows, zone_denied) = self.apply_accept_zone_policy(loc, flows, is_v6, ctx)?;
        self.record_terminal(ctx, FlowDisposition::DeniedIn, zone_denied)?;
        if flows.is_false() {
            return Ok(());
        }
        let mut accepted = flows;
        if let Some(lo_name) =
            find_junos_protect_re_iface(self.dataplane, loc.node, loc.vrf, loc.ingress_iface, is_v6)
        {
            let (permitted, denied) = self.apply_interface_acl(
                loc.node,
                lo_name,
                true,
                accepted,
                loc.ingress_iface,
                ctx,
            )?;
            self.record_terminal(ctx, FlowDisposition::DeniedIn, denied)?;
            accepted = permitted;
            if accepted.is_false() {
                return Ok(());
            }
        }
        if let Some(dev) = self.dataplane.snapshot().device(loc.node)
            && let Some(mgmt) = dev.neutral.management.as_deref()
        {
            if is_v6 {
                if let Some(copp_name) = mgmt.copp.host_protect_acl_v6.as_deref()
                    && let Some(acl) = dev.neutral.ipv6_acls().and_then(|m| m.get(copp_name))
                {
                    let compiled = compile_ipv6_acl_to_bdds_with_config_for_interface(
                        ctx.arena,
                        Some(&dev.neutral),
                        acl,
                        loc.ingress_iface.unwrap_or("Loopback0"),
                        self.interface_filter_ctx,
                    )?;
                    let denied = ctx.arena.and(accepted, compiled.deny_bdd)?;
                    let permitted = ctx.arena.and(accepted, compiled.permit_bdd)?;
                    self.record_terminal(ctx, FlowDisposition::DeniedIn, denied)?;
                    accepted = permitted;
                }
            } else if let Some(copp_name) = mgmt.copp.host_protect_acl_v4.as_deref()
                && let Some(acl) = dev.neutral.ipv4_acls().and_then(|m| m.get(copp_name))
            {
                let compiled = compile_acl_to_bdds_with_config_for_interface(
                    ctx.arena,
                    Some(&dev.neutral),
                    acl,
                    loc.ingress_iface.unwrap_or("Loopback0"),
                    self.interface_filter_ctx,
                )?;
                let denied = ctx.arena.and(accepted, compiled.deny_bdd)?;
                let permitted = ctx.arena.and(accepted, compiled.permit_bdd)?;
                self.record_terminal(ctx, FlowDisposition::DeniedIn, denied)?;
                accepted = permitted;
            }
        }
        if !accepted.is_false()
            && let Some(fwd) = ctx.caches.bidir_fwd.as_mut()
        {
            fwd.record_branch(
                ctx.arena,
                StartLocation::node_vrf(loc.node.to_string(), loc.vrf.to_string()),
                accepted,
            )?;
        }
        self.record_terminal(ctx, FlowDisposition::Accepted, accepted)
    }

    pub(super) fn apply_symbolic_static_and_proxy_arp(
        &self,
        loc: HopLoc<'_>,
        iface: &str,
        mut arp_failed: BddId,
        is_v6: bool,
        bounds: DstBounds,
        ctx: &mut PropCtx<'_>,
    ) -> Result<BddId, BddLimitError> {
        arp_failed =
            self.apply_symbolic_static_arp_entries(loc, iface, arp_failed, is_v6, bounds, ctx)?;
        if arp_failed.is_false() {
            return Ok(arp_failed);
        }
        let proxy_edges =
            local_proxy_arp_edges(self.dataplane, loc.node, iface, loc.ingress_iface, is_v6);
        if proxy_edges.is_empty() {
            return Ok(arp_failed);
        }
        let mut proxy_covered = BddId::FALSE;
        for (edge, peer_if) in proxy_edges {
            let mut subnet_bdd =
                encode_peer_interface_subnets(ctx.arena, ctx.caches, peer_if, is_v6)?;
            let self_dst = ctx.caches.dst_host(ctx.arena, edge.ip1)?;
            subnet_bdd = ctx.arena.diff(subnet_bdd, self_dst)?;
            let to_proxy = ctx.arena.and(arp_failed, subnet_bdd)?;
            if !to_proxy.is_false() {
                proxy_covered = ctx.arena.or(proxy_covered, subnet_bdd)?;
                self.propagate_across_edge(edge, to_proxy, loc.depth, ctx)?;
            }
        }
        ctx.arena.diff(arp_failed, proxy_covered)
    }

    pub(super) fn apply_symbolic_static_arp_entries(
        &self,
        loc: HopLoc<'_>,
        iface: &str,
        mut arp_failed: BddId,
        is_v6: bool,
        bounds: DstBounds,
        ctx: &mut PropCtx<'_>,
    ) -> Result<BddId, BddLimitError> {
        let Some(iface_cfg) = self
            .dataplane
            .snapshot()
            .device(loc.node)
            .and_then(|d| d.neutral.interfaces.get(iface))
        else {
            return Ok(arp_failed);
        };
        let static_ips: Vec<IpAddr> = iface_cfg
            .static_arp_entries()
            .iter()
            .filter(|e| e.ip.is_ipv6() == is_v6)
            .map(|e| e.ip)
            .collect();
        for target_ip in static_ips {
            if !bounds.contains(target_ip) {
                continue;
            }
            let host_bdd = ctx.caches.dst_host(ctx.arena, target_ip)?;
            let matched = ctx.arena.and(arp_failed, host_bdd)?;
            if matched.is_false() {
                continue;
            }
            if let Some(arp_res) =
                resolve_static_arp_target(self.dataplane, loc.node, iface, target_ip)
            {
                arp_failed = ctx.arena.diff(arp_failed, host_bdd)?;
                self.dispatch_static_arp_resolution(loc.vrf, arp_res, matched, loc.depth, ctx)?;
            }
            if arp_failed.is_false() {
                break;
            }
        }
        Ok(arp_failed)
    }

    pub(super) fn finish_forward_missing_l3_peer(
        &self,
        loc: HopLoc<'_>,
        egress_iface: &str,
        target_ip: IpAddr,
        egress_ok: BddId,
        ctx: &mut PropCtx<'_>,
    ) -> Result<(), BddLimitError> {
        if let Some(rem_flows) =
            self.try_symbolic_evpn_or_l3vpn_forward(loc, target_ip, egress_ok, ctx)?
        {
            if rem_flows.is_false() {
                return Ok(());
            }
            if let Some(arp_res) =
                resolve_static_arp_target(self.dataplane, loc.node, egress_iface, target_ip)
            {
                return self
                    .dispatch_static_arp_resolution(loc.vrf, arp_res, rem_flows, loc.depth, ctx);
            }
            return self.record_terminal(ctx, FlowDisposition::NeighborUnreachable, rem_flows);
        }
        if let Some(arp_res) =
            resolve_static_arp_target(self.dataplane, loc.node, egress_iface, target_ip)
        {
            return self
                .dispatch_static_arp_resolution(loc.vrf, arp_res, egress_ok, loc.depth, ctx);
        }
        self.record_terminal(ctx, FlowDisposition::NeighborUnreachable, egress_ok)
    }

    #[allow(clippy::too_many_lines)]
    pub(super) fn try_symbolic_evpn_or_l3vpn_forward(
        &self,
        loc: HopLoc<'_>,
        vtep_ip: IpAddr,
        mut remaining: BddId,
        ctx: &mut PropCtx<'_>,
    ) -> Result<Option<BddId>, BddLimitError> {
        let compact = self.dataplane.compact_evpn_tables();
        let Some(dev_evpn) = compact.devices.get(loc.node) else {
            return Ok(None);
        };
        if dev_evpn.type5_entries.is_empty() {
            return Ok(None);
        }
        let vrf_key = ctx
            .caches
            .resolve_vrf_id(self.dataplane.interner(), loc.node, loc.vrf);
        let candidate_ids: Vec<u32> = {
            let vtep_map = ctx
                .caches
                .evpn_vtep_index
                .entry(vrf_key)
                .or_insert_with(|| {
                    let mut by_vtep: FxHashMap<IpAddr, Vec<u32>> = FxHashMap::default();
                    for (pool_idx, dst_vrf) in &dev_evpn.type5_entries {
                        if dst_vrf == loc.vrf
                            && let Some(r5) = compact.pool_type5.get(*pool_idx as usize)
                        {
                            by_vtep.entry(r5.vtep_ip).or_default().push(*pool_idx);
                        }
                    }
                    for list in by_vtep.values_mut() {
                        list.sort_by_key(|&idx| {
                            std::cmp::Reverse(compact.pool_type5[idx as usize].prefix.prefix_len())
                        });
                    }
                    by_vtep
                });
            let Some(ids) = vtep_map.get(&vtep_ip) else {
                return Ok(None);
            };
            ids.clone()
        };

        for pool_idx in candidate_ids {
            if remaining.is_false() {
                break;
            }
            let r5 = &compact.pool_type5[pool_idx as usize];
            let pfx_bdd = match r5.prefix {
                hier_config_ir::IpPrefix::V4(p4) => {
                    let hp = HsIpv4Prefix::new(p4.addr(), p4.prefix_len())
                        .unwrap_or_else(|_| unreachable!());
                    ctx.caches.v4.dst_prefix(ctx.arena, hp)?
                }
                hier_config_ir::IpPrefix::V6(p6) => {
                    let hp = HsIpv6Prefix::new(p6.addr(), p6.prefix_len())
                        .unwrap_or_else(|_| unreachable!());
                    ctx.caches.v6.dst_prefix(ctx.arena, hp)?
                }
            };
            let matched = ctx.arena.and(remaining, pfx_bdd)?;
            if matched.is_false() {
                continue;
            }
            remaining = ctx.arena.diff(remaining, pfx_bdd)?;

            let target_vrf = self
                .dataplane
                .snapshot()
                .device(&r5.origin_node)
                .and_then(|dev| crate::evpn::resolve_remote_vtep_vrf(&dev.neutral, r5))
                .unwrap_or_else(|| loc.vrf.to_owned());

            if r5.vni >= crate::evpn::SYNTHETIC_L3VPN_VNI_BASE
                && (self.dataplane.mpls().is_active || self.dataplane.srv6().is_active)
            {
                let Some(sample_flow) = HeaderSpace::sat_flow(ctx.arena, matched) else {
                    continue;
                };
                let mut tr_eng = TracerouteEngine::new(self.dataplane);
                if let (Some(fnodes), Some(fedges)) = (self.fail_nodes, self.fail_edges) {
                    tr_eng = tr_eng.with_failure_mask(fnodes, fedges);
                }
                if self.dataplane.mpls().is_active && !self.dataplane.srv6().is_active {
                    let Some(ftn) = self.dataplane.mpls().lookup_ftn(
                        loc.node,
                        hier_config_ir::DEFAULT_VRF,
                        vtep_ip,
                        None,
                    ) else {
                        self.record_terminal(ctx, FlowDisposition::MplsLspBroken, matched)?;
                        continue;
                    };
                    // Probe transport LSP continuity from `loc.node` to `r5.origin_node`.
                    let probe = Flow {
                        src_ip: vtep_ip,
                        dst_ip: vtep_ip,
                        ..sample_flow
                    };
                    let lsp_traces = tr_eng.trace_mpls(
                        &StartLocation::NodeVrf {
                            node: loc.node.to_string(),
                            vrf: hier_config_ir::DEFAULT_VRF.to_string(),
                        },
                        probe,
                        ftn.color,
                        &[],
                        true,
                    );
                    let lsp_reaches_pe = lsp_traces.iter().any(|t| {
                        t.disposition == FlowDisposition::Accepted
                            && t.hops.last().is_some_and(|h| h.node == r5.origin_node)
                    });
                    if !lsp_reaches_pe {
                        self.record_terminal(ctx, FlowDisposition::MplsLspBroken, matched)?;
                        continue;
                    }
                }
                let next_loc = HopLoc {
                    node: &r5.origin_node,
                    vrf: &target_vrf,
                    ingress_iface: None,
                    depth: loc.depth + 1,
                };
                self.propagate(next_loc, matched, ctx)?;
                continue;
            }

            // VXLAN Type-5: verify outer UDP/4789 underlay delivery from `loc.node` to `vtep_ip`.
            let local_vtep = self
                .dataplane
                .snapshot()
                .device(loc.node)
                .and_then(|dev| {
                    dev.neutral
                        .vxlan_vnis()
                        .and_then(|m| {
                            m.values()
                                .find(|cfg| cfg.is_l3 && cfg.vrf.as_deref() == Some(loc.vrf))
                        })
                        .and_then(|cfg| hier_config_topology::resolve_vtep_ip(&dev.neutral, cfg))
                })
                .unwrap_or(vtep_ip);
            let udp_port = self
                .dataplane
                .snapshot()
                .device(loc.node)
                .and_then(|dev| dev.neutral.vxlan_vnis()?.get(&r5.vni))
                .map_or(4_789, |cfg| cfg.udp_port);
            let interner = self.dataplane.interner();
            let loc_node_id = ctx.caches.resolve_node_id(interner, loc.node);
            let underlay_key = (loc_node_id, vtep_ip, udp_port);
            let outcomes = if let Some(cached) = ctx.caches.evpn_underlay_cache.get(&underlay_key) {
                cached.clone()
            } else {
                let outer_flow = Flow {
                    src_ip: local_vtep,
                    dst_ip: vtep_ip,
                    ip_protocol: 17,
                    src_port: 49_152,
                    dst_port: udp_port,
                    icmp_type: 0,
                    icmp_code: 0,
                    tcp_flags: TcpFlags::default(),
                };
                let mut tr_eng =
                    TracerouteEngine::new(self.dataplane).with_ignore_filters(self.ignore_filters);
                if let (Some(fnodes), Some(fedges)) = (self.fail_nodes, self.fail_edges) {
                    tr_eng = tr_eng.with_failure_mask(fnodes, fedges);
                }
                let utraces = tr_eng.trace(
                    &StartLocation::NodeVrf {
                        node: loc.node.to_string(),
                        vrf: hier_config_ir::DEFAULT_VRF.to_string(),
                    },
                    outer_flow,
                );
                let computed: Vec<(Option<NodeId>, FlowDisposition)> = utraces
                    .into_iter()
                    .map(|ut| {
                        let rem = (ut.disposition == FlowDisposition::Accepted)
                            .then(|| ut.hops.last().and_then(|h| interner.node_id(&h.node)))
                            .flatten();
                        (rem, ut.disposition)
                    })
                    .collect();
                ctx.caches
                    .evpn_underlay_cache
                    .insert(underlay_key, computed.clone());
                computed
            };
            for (rem_node_opt, disp) in outcomes {
                if disp == FlowDisposition::Accepted
                    && let Some(rem_node_id) = rem_node_opt
                {
                    let next_loc = HopLoc {
                        node: interner.node_name(rem_node_id),
                        vrf: &target_vrf,
                        ingress_iface: None,
                        depth: loc.depth + 1,
                    };
                    self.propagate(next_loc, matched, ctx)?;
                } else {
                    let term_disp = if disp == FlowDisposition::Accepted {
                        FlowDisposition::NoRoute
                    } else {
                        disp
                    };
                    self.record_terminal(ctx, term_disp, matched)?;
                }
            }
        }
        Ok(Some(remaining))
    }

    pub(super) fn dispatch_static_arp_resolution(
        &self,
        vrf: &str,
        arp_res: StaticArpResolution,
        flows: BddId,
        depth: usize,
        ctx: &mut PropCtx<'_>,
    ) -> Result<(), BddLimitError> {
        match arp_res {
            StaticArpResolution::Peers {
                peers: arp_peers, ..
            } => {
                for peer_ep in arp_peers {
                    let next_vrf =
                        lookup_interface_vrf(self.dataplane, &peer_ep.node, &peer_ep.interface)
                            .unwrap_or_else(|| vrf.to_string());
                    let next_loc = HopLoc {
                        node: &peer_ep.node,
                        vrf: &next_vrf,
                        ingress_iface: Some(&peer_ep.interface),
                        depth: depth + 1,
                    };
                    self.propagate(next_loc, flows, ctx)?;
                }
                Ok(())
            }
            StaticArpResolution::Deliver { .. } => {
                self.record_terminal(ctx, FlowDisposition::DeliveredToSubnet, flows)
            }
        }
    }
}
