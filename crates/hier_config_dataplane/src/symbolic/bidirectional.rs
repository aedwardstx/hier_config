use super::diff::{
    SymbolicFamily, collect_accept_ip_zones, eval_acl_restricted, intersect_compiled_zone_policy,
    nat_preimage, split_ipv4_ipv6,
};
use super::{
    AclCacheKey, BTreeMap, BTreeSet, BddArena, BddId, BddLimitError, BddVar, FlowDisposition,
    FlowWitness, FxHashMap, HeaderSpace, HopLoc, IpAddr, Ipv4, Ipv6, PropCtx, ReachabilityResult,
    StartLocation, SymbolicAnyNatMatch, SymbolicCaches, SymbolicReachabilityEngine, TcpFlags,
    TcpFlagsMatch, VAR_DST_IP_BASE, VAR_DST_PORT_BASE, VAR_SRC_IP_BASE, VAR_SRC_PORT_BASE,
    ZonePolicyIndex, device_is_stateful_firewall, lookup_ipv4_acl, lookup_ipv6_acl,
    resolve_firewall_ha_group,
};

/// Result of comparing symbolic reachability across a reference and a candidate [`Dataplane`].
/// Identifies the stateful session synchronization domain of a firewall device.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirewallHaKey {
    /// Synchronized HA cluster identifier (`ha_group` / `ha_cluster_id` / `session_sync_group`).
    HaGroup(String),
    /// Standalone (unsynchronized) firewall device name.
    SingleNode(String),
}

/// Key identifying a stateful firewall session domain and forward `(src_zone, dst_zone)` pair.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SymbolicSessionKey {
    /// Firewall HA synchronization group or standalone node name.
    pub ha_key: FirewallHaKey,
    /// Forward ingress security zone.
    pub src_zone: String,
    /// Forward egress security zone.
    pub dst_zone: String,
}

impl SymbolicSessionKey {
    /// Constructs a [`SymbolicSessionKey`] for `(node, src_zone, dst_zone)` using the
    /// snapshot's HA state-sync metadata (`resolve_firewall_ha_group`).
    #[must_use]
    pub fn for_node(
        snapshot: &hier_config_topology::NetworkSnapshot,
        node: &str,
        src_zone: &str,
        dst_zone: &str,
    ) -> Self {
        let ha_key = resolve_firewall_ha_group(snapshot, node).map_or_else(
            || FirewallHaKey::SingleNode(node.to_owned()),
            FirewallHaKey::HaGroup,
        );
        Self {
            ha_key,
            src_zone: src_zone.to_owned(),
            dst_zone: dst_zone.to_owned(),
        }
    }
}

/// Universal (`forall_ecmp`) vs. existential (`exists_ecmp`) stateful firewall session BDDs
/// accumulated across forward ECMP branches per `(firewall_ha_group, zone_pair)`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SymbolicFirewallSessionState {
    /// Flows for which *every* forward ECMP branch reaching the destination installed a
    /// stateful session on `(ha_key, src_zone, dst_zone)`.
    pub forall_ecmp_session_bdd: BTreeMap<SymbolicSessionKey, BddId>,
    /// Flows for which *at least one* forward ECMP branch reaching the destination installed
    /// a stateful session on `(ha_key, src_zone, dst_zone)`.
    pub exists_ecmp_session_bdd: BTreeMap<SymbolicSessionKey, BddId>,
}

/// Bidirectional symbolic reachability classification produced by
/// [`SymbolicReachabilityEngine::reachability_bidirectional`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BidirectionalDisposition {
    /// Forward traffic reaches the destination and return traffic is unconditionally
    /// permitted across every return ECMP branch (via stateless rules or universal
    /// `forall_ecmp` stateful firewall sessions).
    BidirectionalAccepted,
    /// Forward traffic reaches the destination, but return traffic matches only an
    /// existential (`exists_ecmp \ forall_ecmp`) firewall session or hits an unsynchronized
    /// stateful return firewall on at least one ECMP branch.
    PotentialAsymmetricFirewallDrop,
    /// Forward traffic fails to reach a destination (`Accepted` / `DeliveredToSubnet`).
    ForwardDropped,
    /// Forward traffic reaches a destination, but return traffic is dropped by routing/ACL
    /// (not by an unsynchronized stateful firewall).
    ReturnDropped,
}

/// Result of ECMP-safe symbolic bidirectional reachability verification returned by
/// [`SymbolicReachabilityEngine::reachability_bidirectional`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SymbolicBidirectionalResult {
    /// Per-[`BidirectionalDisposition`] header-space BDDs (in forward packet header space).
    pub dispositions: BTreeMap<BidirectionalDisposition, BddId>,
    /// Underlying forward-only [`ReachabilityResult`].
    pub forward_result: ReachabilityResult,
    /// Universal (`forall_ecmp`) and existential (`exists_ecmp`) forward stateful session BDDs.
    pub sessions: SymbolicFirewallSessionState,
}

impl SymbolicBidirectionalResult {
    /// Returns the forward-header-space BDD for `disposition` (`FALSE` if empty).
    #[must_use]
    pub fn bdd_for(&self, disposition: BidirectionalDisposition) -> BddId {
        self.dispositions
            .get(&disposition)
            .copied()
            .unwrap_or(BddId::FALSE)
    }

    /// Extracts one deterministic concrete [`FlowWitness`] for each non-empty
    /// [`BidirectionalDisposition`].
    #[must_use]
    pub fn witnesses(&self, arena: &BddArena) -> BTreeMap<BidirectionalDisposition, FlowWitness> {
        let mut out = BTreeMap::new();
        for (&disp, &bdd) in &self.dispositions {
            if let Some(w) = HeaderSpace::sat_witness(arena, bdd) {
                out.insert(disp, w);
            }
        }
        out
    }
}

pub(super) type ZoneEvalWithSession = (BddId, BddId, Option<(SymbolicSessionKey, BddId)>);

pub(super) struct ForwardBranchOutcome {
    pub(super) dest_start: StartLocation,
    pub(super) accepted_bdd: BddId,
    pub(super) sessions: BTreeMap<SymbolicSessionKey, BddId>,
}

#[derive(Default)]
pub(super) struct BidirForwardTracker {
    pub(super) path_sessions: Vec<(SymbolicSessionKey, BddId)>,
    pub(super) branches: Vec<ForwardBranchOutcome>,
}

impl BidirForwardTracker {
    pub(super) fn record_branch(
        &mut self,
        arena: &mut BddArena,
        dest_start: StartLocation,
        accepted_bdd: BddId,
    ) -> Result<(), BddLimitError> {
        let mut sessions: BTreeMap<SymbolicSessionKey, BddId> = BTreeMap::new();
        for (key, sess_bdd) in &self.path_sessions {
            let scoped = arena.and(*sess_bdd, accepted_bdd)?;
            if !scoped.is_false() {
                let entry = sessions.entry(key.clone()).or_insert(BddId::FALSE);
                *entry = arena.or(*entry, scoped)?;
            }
        }
        self.branches.push(ForwardBranchOutcome {
            dest_start,
            accepted_bdd,
            sessions,
        });
        Ok(())
    }
}

pub(super) struct BidirReverseTracker {
    pub(super) rev_forall: BTreeMap<SymbolicSessionKey, BddId>,
    pub(super) rev_exists: BTreeMap<SymbolicSessionKey, BddId>,
    pub(super) potential_asym_rev: BddId,
}

impl SymbolicReachabilityEngine<'_> {
    /// Computes ECMP-safe bidirectional symbolic reachability with universal (`forall_ecmp`)
    /// vs. existential (`exists_ecmp`) stateful firewall session tracking across HA/non-HA
    /// firewall pairs.
    ///
    /// - Flows matching `forall_ecmp` across every return ECMP branch are classified as
    ///   [`BidirectionalDisposition::BidirectionalAccepted`].
    /// - Flows matching `exists_ecmp \ forall_ecmp` (or hitting an unsynchronized return
    ///   firewall on at least one ECMP branch) are classified as
    ///   [`BidirectionalDisposition::PotentialAsymmetricFirewallDrop`].
    ///
    /// # Errors
    /// Returns [`BddLimitError`] if BDD allocation exceeds `arena.max_nodes()`.
    #[allow(clippy::too_many_lines)]
    pub fn reachability_bidirectional(
        &self,
        arena: &mut BddArena,
        start: &StartLocation,
        header_constraint: BddId,
    ) -> Result<SymbolicBidirectionalResult, BddLimitError> {
        let mut out = SymbolicBidirectionalResult::default();
        if header_constraint.is_false() {
            return Ok(out);
        }

        // 1. Forward pass recording per-ECMP-branch accepted flows and stateful firewall sessions.
        let mut fwd_caches = SymbolicCaches::from_seed(
            arena,
            header_constraint,
            self.dataplane.interner(),
            self.fail_nodes,
            self.fail_edges,
            self.bdd_seed,
        )?;
        fwd_caches.bidir_fwd = Some(BidirForwardTracker::default());
        let forward_result =
            self.reachability_with_caches(arena, start, header_constraint, &mut fwd_caches)?;
        let branches = fwd_caches
            .bidir_fwd
            .take()
            .map_or_else(Vec::new, |t| t.branches);

        // Group forward ECMP branches by reverse start location.
        let mut by_dest: BTreeMap<StartLocation, Vec<ForwardBranchOutcome>> = BTreeMap::new();
        for br in branches {
            by_dest.entry(br.dest_start.clone()).or_default().push(br);
        }

        let mut total_fwd_accepted = BddId::FALSE;
        let mut bidir_accepted = BddId::FALSE;
        let mut potential_asym = BddId::FALSE;
        let mut return_dropped = BddId::FALSE;
        let mut global_sessions = SymbolicFirewallSessionState::default();

        for (dest_start, dest_branches) in &by_dest {
            let mut dest_accepted = BddId::FALSE;
            let mut all_keys: BTreeSet<SymbolicSessionKey> = BTreeSet::new();
            for br in dest_branches {
                dest_accepted = arena.or(dest_accepted, br.accepted_bdd)?;
                for k in br.sessions.keys() {
                    all_keys.insert(k.clone());
                }
            }
            if dest_accepted.is_false() {
                continue;
            }
            total_fwd_accepted = arena.or(total_fwd_accepted, dest_accepted)?;

            // Compute universal (forall_ecmp) and existential (exists_ecmp) session BDDs.
            let mut rev_forall: BTreeMap<SymbolicSessionKey, BddId> = BTreeMap::new();
            let mut rev_exists: BTreeMap<SymbolicSessionKey, BddId> = BTreeMap::new();
            for key in &all_keys {
                let mut exists_bdd = BddId::FALSE;
                let mut forall_bdd = dest_accepted;
                for br in dest_branches {
                    let s = br.sessions.get(key).copied().unwrap_or(BddId::FALSE);
                    let br_s = arena.and(br.accepted_bdd, s)?;
                    exists_bdd = arena.or(exists_bdd, br_s)?;
                    // Branch `br` covers `f` universally iff `!br.accepted(f) || s(f)`.
                    let br_covers = arena.or(br.accepted_bdd.negate(), br_s)?;
                    forall_bdd = arena.and(forall_bdd, br_covers)?;
                }
                if !exists_bdd.is_false() {
                    let g_ex = global_sessions
                        .exists_ecmp_session_bdd
                        .entry(key.clone())
                        .or_insert(BddId::FALSE);
                    *g_ex = arena.or(*g_ex, exists_bdd)?;
                    rev_exists.insert(key.clone(), swap_5tuple_for_return(arena, exists_bdd)?);
                }
                if !forall_bdd.is_false() {
                    let g_fa = global_sessions
                        .forall_ecmp_session_bdd
                        .entry(key.clone())
                        .or_insert(BddId::FALSE);
                    *g_fa = arena.or(*g_fa, forall_bdd)?;
                    rev_forall.insert(key.clone(), swap_5tuple_for_return(arena, forall_bdd)?);
                }
            }

            // 2. Reverse symbolic pass from `dest_start` back toward `start`.
            let rev_flows = swap_5tuple_for_return(arena, dest_accepted)?;
            let mut rev_caches = SymbolicCaches::from_seed(
                arena,
                rev_flows,
                self.dataplane.interner(),
                self.fail_nodes,
                self.fail_edges,
                self.bdd_seed,
            )?;
            rev_caches.bidir_rev = Some(BidirReverseTracker {
                rev_forall,
                rev_exists,
                potential_asym_rev: BddId::FALSE,
            });
            let rev_res =
                self.reachability_with_caches(arena, dest_start, rev_flows, &mut rev_caches)?;
            let asym_rev = rev_caches
                .bidir_rev
                .take()
                .map_or(BddId::FALSE, |r| r.potential_asym_rev);

            let ret_ok_rev = rev_res.union_for(
                arena,
                &[
                    FlowDisposition::Accepted,
                    FlowDisposition::DeliveredToSubnet,
                    FlowDisposition::ExitsNetwork,
                ],
            )?;
            let mut ret_drop_rev = BddId::FALSE;
            for (&disp, &bdd) in rev_res.dispositions() {
                if !matches!(
                    disp,
                    FlowDisposition::Accepted
                        | FlowDisposition::DeliveredToSubnet
                        | FlowDisposition::ExitsNetwork
                ) {
                    ret_drop_rev = arena.or(ret_drop_rev, bdd)?;
                }
            }

            let asym_fwd = swap_5tuple_from_return(arena, asym_rev, dest_accepted)?;
            let ret_ok_fwd = swap_5tuple_from_return(arena, ret_ok_rev, dest_accepted)?;
            let ret_drop_fwd = swap_5tuple_from_return(arena, ret_drop_rev, dest_accepted)?;

            let any_bad_fwd = arena.or(asym_fwd, ret_drop_fwd)?;
            let ok_all_branches = arena.diff(ret_ok_fwd, any_bad_fwd)?;
            let pure_ret_rem = arena.diff(dest_accepted, ok_all_branches)?;
            let pure_ret_drop = arena.diff(pure_ret_rem, asym_fwd)?;

            bidir_accepted = arena.or(bidir_accepted, ok_all_branches)?;
            potential_asym = arena.or(potential_asym, asym_fwd)?;
            return_dropped = arena.or(return_dropped, pure_ret_drop)?;
        }

        // Remove any flow that hit an asymmetric drop on another destination branch from accepted.
        let clean_accepted = arena.diff(bidir_accepted, potential_asym)?;
        let forward_dropped = arena.diff(header_constraint, total_fwd_accepted)?;

        for (disp, bdd) in [
            (
                BidirectionalDisposition::BidirectionalAccepted,
                clean_accepted,
            ),
            (
                BidirectionalDisposition::PotentialAsymmetricFirewallDrop,
                potential_asym,
            ),
            (BidirectionalDisposition::ForwardDropped, forward_dropped),
            (BidirectionalDisposition::ReturnDropped, return_dropped),
        ] {
            if !bdd.is_false() {
                out.dispositions.insert(disp, bdd);
            }
        }
        out.forward_result = forward_result;
        out.sessions = global_sessions;
        Ok(out)
    }

    pub(super) fn apply_accept_zone_policy(
        &self,
        loc: HopLoc<'_>,
        flows: BddId,
        is_v6: bool,
        ctx: &mut PropCtx<'_>,
    ) -> Result<(BddId, BddId), BddLimitError> {
        let Some((config, src_zone)) =
            self.resolve_ingress_zone(loc.node, loc.ingress_iface, ctx.caches)
        else {
            return Ok((flows, BddId::FALSE));
        };
        let Some(fib) = self.dataplane.vrf_fib(loc.node, loc.vrf) else {
            return Ok((flows, BddId::FALSE));
        };

        let ip_zones = collect_accept_ip_zones(config, loc.vrf, fib, is_v6);
        if ip_zones.is_empty() {
            return Ok((flows, BddId::FALSE));
        }
        let first_dz = &ip_zones[0].1;
        if ip_zones.iter().any(|(_, dz)| dz != first_dz) {
            return self.partition_accept_flows_by_ip_zone(
                loc.node, config, &src_zone, ip_zones, flows, ctx,
            );
        }
        let Some(dst_zone) = first_dz.as_deref().filter(|&dz| dz != src_zone) else {
            return Ok((flows, BddId::FALSE));
        };
        self.apply_zone_pair_bdd(loc.node, config, &src_zone, dst_zone, flows, ctx)
    }

    pub(super) fn resolve_ingress_zone<'b>(
        &'b self,
        node: &str,
        ingress_iface: Option<&str>,
        caches: &mut SymbolicCaches,
    ) -> Option<(&'b hier_config_ir::NeutralConfig, String)> {
        let ingress = ingress_iface?;
        let config = &self.dataplane.snapshot().device(node)?.neutral;
        if config.security_zones().is_none_or(BTreeMap::is_empty)
            && config.zone_policies().is_empty()
        {
            return None;
        }
        let node_id = caches.resolve_node_id(self.dataplane.interner(), node);
        let src_zone = caches
            .zone_indices
            .entry(node_id)
            .or_insert_with(|| ZonePolicyIndex::from_config(config))
            .interface_zone(ingress)?
            .to_owned();
        Some((config, src_zone))
    }

    pub(super) fn apply_zone_pair_bdd(
        &self,
        node: &str,
        config: &hier_config_ir::NeutralConfig,
        src_zone: &str,
        dst_zone: &str,
        flows: BddId,
        ctx: &mut PropCtx<'_>,
    ) -> Result<(BddId, BddId), BddLimitError> {
        let (perm, deny, _) =
            self.apply_zone_pair_bdd_with_session(node, config, src_zone, dst_zone, flows, ctx)?;
        Ok((perm, deny))
    }

    pub(super) fn apply_zone_pair_bdd_with_session(
        &self,
        node: &str,
        config: &hier_config_ir::NeutralConfig,
        src_zone: &str,
        dst_zone: &str,
        flows: BddId,
        ctx: &mut PropCtx<'_>,
    ) -> Result<ZoneEvalWithSession, BddLimitError> {
        let pre_nat_dnat = config
            .firewall_sessions()
            .pre_nat_zone_policy
            .then_some(ctx.caches.active_hop_dnat)
            .flatten();
        let node_id = ctx.caches.resolve_node_id(self.dataplane.interner(), node);
        let z_idx = ctx
            .caches
            .zone_indices
            .entry(node_id)
            .or_insert_with(|| ZonePolicyIndex::from_config(config));
        let zone_cache = ctx.caches.zone_bdd_caches.entry(node_id).or_default();
        let compiled = z_idx.compile_zone_policy_cached(
            ctx.arena,
            config,
            src_zone,
            dst_zone,
            Some(self.dataplane.snapshot().resolutions()),
            zone_cache,
        )?;
        let (mut permitted, mut denied) =
            intersect_compiled_zone_policy(ctx.arena, flows, compiled, pre_nat_dnat)?;

        let snapshot = self.dataplane.snapshot();
        if let Some(rev) = ctx.caches.bidir_rev.as_mut()
            && !denied.is_false()
        {
            // Reverse zone transition (src_zone -> dst_zone) looks up the forward session
            // installed on (dst_zone -> src_zone) for this firewall / synced HA group.
            let rev_key = SymbolicSessionKey::for_node(snapshot, node, dst_zone, src_zone);
            let univ = rev
                .rev_forall
                .get(&rev_key)
                .copied()
                .unwrap_or(BddId::FALSE);
            let exist = rev
                .rev_exists
                .get(&rev_key)
                .copied()
                .unwrap_or(BddId::FALSE);
            let univ_permit = ctx.arena.and(denied, univ)?;
            let denied_exist = ctx.arena.and(denied, exist)?;
            let exist_only = ctx.arena.diff(denied_exist, univ)?;
            let handled = ctx.arena.or(univ_permit, exist_only)?;
            let no_sess_drop = ctx.arena.diff(denied, handled)?;
            if !exist_only.is_false() {
                rev.potential_asym_rev = ctx.arena.or(rev.potential_asym_rev, exist_only)?;
            }
            if !no_sess_drop.is_false()
                && device_is_stateful_firewall(snapshot, node)
                && !rev.rev_exists.is_empty()
            {
                rev.potential_asym_rev = ctx.arena.or(rev.potential_asym_rev, no_sess_drop)?;
                denied = BddId::FALSE;
            } else {
                denied = no_sess_drop;
            }
            permitted = ctx.arena.or(permitted, univ_permit)?;
            return Ok((permitted, denied, None));
        }

        let stateful_sess = if ctx.caches.bidir_fwd.is_some()
            && !compiled.stateful_permit_bdd.is_false()
            && !permitted.is_false()
        {
            let stateful_flows = ctx.arena.and(permitted, compiled.stateful_permit_bdd)?;
            (!stateful_flows.is_false()).then(|| {
                (
                    SymbolicSessionKey::for_node(snapshot, node, src_zone, dst_zone),
                    stateful_flows,
                )
            })
        } else {
            None
        };
        Ok((permitted, denied, stateful_sess))
    }

    pub(super) fn partition_accept_flows_by_ip_zone(
        &self,
        node: &str,
        config: &hier_config_ir::NeutralConfig,
        src_zone: &str,
        ip_zones: Vec<(IpAddr, Option<String>)>,
        flows: BddId,
        ctx: &mut PropCtx<'_>,
    ) -> Result<(BddId, BddId), BddLimitError> {
        let mut remaining = flows;
        let mut permitted = BddId::FALSE;
        let mut denied = BddId::FALSE;
        for (ip, dz_opt) in ip_zones {
            let host_bdd = ctx.caches.dst_host(ctx.arena, ip)?;
            let ip_flows = ctx.arena.and(remaining, host_bdd)?;
            if ip_flows.is_false() {
                continue;
            }
            remaining = ctx.arena.diff(remaining, host_bdd)?;
            let Some(dst_zone) = dz_opt.as_deref().filter(|&dz| dz != src_zone) else {
                permitted = ctx.arena.or(permitted, ip_flows)?;
                continue;
            };
            let (ip_perm, ip_deny) =
                self.apply_zone_pair_bdd(node, config, src_zone, dst_zone, ip_flows, ctx)?;
            permitted = ctx.arena.or(permitted, ip_perm)?;
            denied = ctx.arena.or(denied, ip_deny)?;
        }
        permitted = ctx.arena.or(permitted, remaining)?;
        Ok((permitted, denied))
    }

    pub(super) fn apply_zone_policy_with_session(
        &self,
        loc: HopLoc<'_>,
        egress_iface: &str,
        flows: BddId,
        ctx: &mut PropCtx<'_>,
    ) -> Result<ZoneEvalWithSession, BddLimitError> {
        if self.ignore_filters {
            return Ok((flows, BddId::FALSE, None));
        }
        let Some((config, src_zone)) =
            self.resolve_ingress_zone(loc.node, loc.ingress_iface, ctx.caches)
        else {
            return Ok((flows, BddId::FALSE, None));
        };
        let node_id = ctx
            .caches
            .resolve_node_id(self.dataplane.interner(), loc.node);
        let Some(dst_zone) = ctx
            .caches
            .zone_indices
            .get(&node_id)
            .and_then(|idx| idx.interface_zone(egress_iface))
            .map(str::to_owned)
        else {
            return Ok((flows, BddId::FALSE, None));
        };
        self.apply_zone_pair_bdd_with_session(loc.node, config, &src_zone, &dst_zone, flows, ctx)
    }

    pub(super) fn apply_interface_acl(
        &self,
        node: &str,
        iface: &str,
        ingress: bool,
        flows: BddId,
        match_iface: Option<&str>,
        ctx: &mut PropCtx<'_>,
    ) -> Result<(BddId, BddId), BddLimitError> {
        if self.ignore_filters {
            return Ok((flows, BddId::FALSE));
        }
        let v4_acl = lookup_ipv4_acl(self.dataplane, node, iface, ingress);
        let v6_acl = lookup_ipv6_acl(self.dataplane, node, iface, ingress);
        if v4_acl.is_none() && v6_acl.is_none() {
            return Ok((flows, BddId::FALSE));
        }

        let (v4_in, v6_in) =
            split_ipv4_ipv6(ctx.arena, flows, ctx.caches.ipv4_only, ctx.caches.ipv6_only)?;

        let has_line_iface_match = v4_acl
            .is_some_and(|a| a.lines.iter().any(|l| l.interface_match.is_some()))
            || v6_acl.is_some_and(|a| a.lines.iter().any(|l| l.interface_match.is_some()));
        let use_restricted = !ctx.caches.is_multi_start
            && ctx.caches.query_constraint != BddId::TRUE
            && self.interface_filter_ctx.is_none()
            && !has_line_iface_match;

        let (v4_perm, v4_deny) = self.eval_interface_acl_family::<Ipv4>(
            node,
            iface,
            ingress,
            v4_acl,
            v4_in,
            match_iface,
            use_restricted,
            ctx,
        )?;
        let (v6_perm, v6_deny) = self.eval_interface_acl_family::<Ipv6>(
            node,
            iface,
            ingress,
            v6_acl,
            v6_in,
            match_iface,
            use_restricted,
            ctx,
        )?;

        Ok((
            ctx.arena.or(v4_perm, v6_perm)?,
            ctx.arena.or(v4_deny, v6_deny)?,
        ))
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn eval_interface_acl_family<F: SymbolicFamily>(
        &self,
        node: &str,
        iface: &str,
        ingress: bool,
        acl: Option<&F::Acl>,
        flows_in: BddId,
        match_iface: Option<&str>,
        use_restricted: bool,
        ctx: &mut PropCtx<'_>,
    ) -> Result<(BddId, BddId), BddLimitError>
    where
        F::Acl: ToOwned<Owned: std::borrow::Borrow<F::Acl>>,
    {
        if flows_in.is_false() {
            return Ok((BddId::FALSE, BddId::FALSE));
        }
        let Some(acl) = acl else {
            return Ok((flows_in, BddId::FALSE));
        };
        let effective_iface = match_iface.unwrap_or(iface);
        let device_cfg = self.dataplane.snapshot().device(node).map(|d| &d.neutral);
        let resolutions = Some(self.dataplane.snapshot().resolutions());
        if !use_restricted {
            let interner = self.dataplane.interner();
            let key = AclCacheKey {
                iface: ctx.caches.resolve_iface_id(interner, node, iface),
                effective_iface: ctx.caches.resolve_iface_id(interner, node, effective_iface),
                ingress,
                is_v6: F::IS_V6,
            };
            if let Some(cached) = ctx.caches.acls.get(&key) {
                return Ok((
                    ctx.arena.and(flows_in, cached.permit_bdd)?,
                    ctx.arena.and(flows_in, cached.deny_bdd)?,
                ));
            }
            let compiled = if self.interface_filter_ctx.is_some() || F::acl_has_interface_match(acl)
            {
                F::compile_acl_for_interface(
                    ctx.arena,
                    device_cfg,
                    acl,
                    effective_iface,
                    self.interface_filter_ctx,
                    resolutions,
                )?
            } else {
                let lines = F::acl_lines(acl);
                if lines.len() > 64 {
                    return eval_acl_restricted::<F>(
                        ctx.arena,
                        device_cfg,
                        resolutions,
                        lines,
                        flows_in,
                    );
                }
                F::compile_acl_bdds(ctx.arena, device_cfg, acl, resolutions)?
            };
            let res = (
                ctx.arena.and(flows_in, compiled.permit_bdd)?,
                ctx.arena.and(flows_in, compiled.deny_bdd)?,
            );
            ctx.caches.acls.insert(key, compiled);
            return Ok(res);
        }
        eval_acl_restricted::<F>(
            ctx.arena,
            device_cfg,
            resolutions,
            F::acl_lines(acl),
            flows_in,
        )
    }
}

pub(super) fn swap_src_dst_var(var: BddVar) -> BddVar {
    if (VAR_DST_IP_BASE..VAR_DST_IP_BASE + 128).contains(&var) {
        VAR_SRC_IP_BASE + (var - VAR_DST_IP_BASE)
    } else if (VAR_SRC_IP_BASE..VAR_SRC_IP_BASE + 128).contains(&var) {
        VAR_DST_IP_BASE + (var - VAR_SRC_IP_BASE)
    } else if (VAR_DST_PORT_BASE..VAR_DST_PORT_BASE + 16).contains(&var) {
        VAR_SRC_PORT_BASE + (var - VAR_DST_PORT_BASE)
    } else if (VAR_SRC_PORT_BASE..VAR_SRC_PORT_BASE + 16).contains(&var) {
        VAR_DST_PORT_BASE + (var - VAR_SRC_PORT_BASE)
    } else {
        var
    }
}

pub(super) fn swap_src_dst_bdd(arena: &mut BddArena, id: BddId) -> Result<BddId, BddLimitError> {
    pub(super) fn rec(
        arena: &mut BddArena,
        id: BddId,
        memo: &mut FxHashMap<BddId, BddId>,
    ) -> Result<BddId, BddLimitError> {
        if id.is_terminal() {
            return Ok(id);
        }
        if id.is_complemented() {
            return Ok(rec(arena, id.negate(), memo)?.negate());
        }
        if let Some(&cached) = memo.get(&id) {
            return Ok(cached);
        }
        let Some((var, lo, hi)) = arena.node(id) else {
            return Ok(id);
        };
        let s_lo = rec(arena, lo, memo)?;
        let s_hi = rec(arena, hi, memo)?;
        let v_bdd = arena.var(swap_src_dst_var(var))?;
        let res = arena.ite(v_bdd, s_hi, s_lo)?;
        memo.insert(id, res);
        Ok(res)
    }

    let mut memo = FxHashMap::default();
    rec(arena, id, &mut memo)
}

/// Maps a forward header-space BDD into its canonical return-flow header-space BDD:
/// swaps `src_ip <-> dst_ip` and `src_port <-> dst_port`, and normalizes TCP return flags
/// to `SYN-ACK` / `ACK` (`ACK` set, not unsolicited pure `SYN`) to match `build_return_flow`.
pub(super) fn swap_5tuple_for_return(
    arena: &mut BddArena,
    fwd_bdd: BddId,
) -> Result<BddId, BddLimitError> {
    if fwd_bdd.is_false() {
        return Ok(BddId::FALSE);
    }
    let swapped = swap_src_dst_bdd(arena, fwd_bdd)?;
    let tcp = HeaderSpace::encode_ip_protocol(arena, 6)?;
    let tcp_part = arena.and(swapped, tcp)?;
    if tcp_part.is_false() {
        return Ok(swapped);
    }
    let non_tcp = arena.diff(swapped, tcp)?;
    let tcp_no_flags = arena.exists(tcp_part, &HeaderSpace::tcp_flags_vars())?;
    let syn_ack = HeaderSpace::encode_tcp_flags(
        arena,
        TcpFlagsMatch::exact(TcpFlags::from_bits(TcpFlags::SYN | TcpFlags::ACK)),
    )?;
    let tcp_ret = arena.and(tcp_no_flags, syn_ack)?;
    arena.or(non_tcp, tcp_ret)
}

/// Pulls a return-path header-space BDD back into the original forward flow space `fwd_domain`.
pub(super) fn swap_5tuple_from_return(
    arena: &mut BddArena,
    rev_bdd: BddId,
    fwd_domain: BddId,
) -> Result<BddId, BddLimitError> {
    if rev_bdd.is_false() || fwd_domain.is_false() {
        return Ok(BddId::FALSE);
    }
    let stripped = arena.exists(rev_bdd, &HeaderSpace::tcp_flags_vars())?;
    let swapped = swap_src_dst_bdd(arena, stripped)?;
    arena.and(swapped, fwd_domain)
}

pub(super) fn pullback_nat_result(
    arena: &mut BddArena,
    nat_match: &SymbolicAnyNatMatch,
    sub_result: &ReachabilityResult,
    target: &mut ReachabilityResult,
) -> Result<(), BddLimitError> {
    for (&disp, &post_bdd) in sub_result.dispositions() {
        let pre_bdd = nat_preimage(arena, *nat_match, post_bdd)?;
        target.record(arena, disp, pre_bdd)?;
    }
    Ok(())
}
