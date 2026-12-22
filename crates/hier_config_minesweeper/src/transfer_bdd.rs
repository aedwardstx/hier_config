//! DAG-Merged Symbolic Transfer-BDD Compiler (`TransferSummary`), Complete
//! [`EffectivePeerPolicy`] Pipeline, and Resource Budgets (`I-02`, `I-03`, `I-08`, `I-09`).
//!
//! Compiles any [`EffectivePolicy`] or [`EffectivePeerPolicy`] once over a shared
//! [`BddArena`] encoding `(PrefixClass, NextHopAtom, EnvPredicates, CommunityAtoms)`:
//! - Immediately prunes infeasible branches (`guard == BddId::FALSE`).
//! - Merges reconvergent `(stmt_idx, SymbolicTransformKey)` states via [`BddArena::or`]
//!   and [`SymbolicCommState::merge_with`] (`arena.ite`), collapsing $2^N$ additive
//!   `continue` / Junos `next term` diamonds into $O(N)$ frontier states.
//! - Supports negated policy references (`!callee`), Junos boolean subroutine
//!   expressions (`expr:...` with `&&`, `||`, `!`, `(...)`), all 8 environment
//!   predicates, affine `Uint32AffineTransform` metrics, and complete BGP peer
//!   pipelines (`distribute_list`, `filter_list`, `send_community`, `remove_private_as`,
//!   `as_override`, `allowas_in`, `suppress_peer_as_on_export`, `maxas_limit`,
//!   `default_local_preference`, `weight`, `next_hop_self`, `local_as_no_prepend`/
//!   `replace_as`, `undefined_route_map_permits`, and `ipv6_unicast`).

use std::collections::BTreeSet;
use std::hash::{Hash as _, Hasher as _};
use std::net::IpAddr;
use std::ops::RangeInclusive;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};

use hier_config_ir::{
    AsExpr, BgpOrigin, BgpPeerGroup, BgpProcess, BgpSessionContext, IpPrefix, NeutralConfig,
    PolicyEvalEnv, RouteMetricMatch, RoutePolicy, RoutePolicyAction, RoutePolicyStatement,
    RouteSourceProtocol, TermFlow, acl_matches_route_prefix, evaluate_policy_chain_with_env,
    evaluate_route_policy_with_env, ipv6_acl_matches_route_prefix, is_extended_community,
    matches_as_path_regex, prefix_list_matches,
};
use rustc_hash::{FxHashMap, FxHasher};

use hier_config_symbolic::bdd::{BddArena, BddId, BddVar};

use super::as_path_dfa::{AsPathGuard, AsPathOp, apply_as_path_ops, collect_as_path_refs};
use super::communities::{
    CommunityBasis, CommunityGuard, CommunityOp, CommunityReadMode, SymbolicCommState,
    build_community_universe, collect_community_refs,
};
use super::prefix_basis::{
    AddressFamilyScope, NextHopBasis, NextHopBddEncoding, PrefixBddEncoding, PrefixSpaceBasis,
    build_prefix_basis,
};
use super::scalars::{
    ConditionBasis, EnvPredicateBasis, EnvPredicateBddEncoding, InterfaceBasis,
    MetricIntervalBasis, OptionalU32Basis, ProtocolBasis, SourceProtocolBasis,
    Uint32AffineTransform, Uint32Transform, VrfInstanceBasis, effective_as_prepend,
    effective_as_replace_all, effective_lp_op,
};
use super::{
    BgpRouteConstraints, EffectivePolicy, MAX_POLICY_CALL_DEPTH, MinesweeperBudgets,
    MinesweeperError, MinesweeperStats, PolicyEvalOptions, PolicyRefs, RoutePolicyDiffWitness,
    RoutePolicyDirection, RoutePolicyWitness, StatementExtension, SymbolicBgpRoute,
};

/// Default hard cap on `BddArena` nodes during Minesweeper transfer compilation (`~3 MiB`).
pub const DEFAULT_MAX_MINESWEEPER_BDD_NODES: usize = 250_000;

/// Hard cap on active frontier states per statement boundary during DAG merging.
pub const MAX_ACTIVE_FRONTIER_STATES: usize = 4_096;

/// Legacy path-state struct preserved for crate-internal compatibility with `scalars.rs`.
#[derive(Debug, Clone, Default)]
#[allow(dead_code)]
pub(crate) struct SymbolicPathState {
    pub(crate) comm_guards: Vec<CommunityGuard>,
    pub(crate) as_guards: Vec<AsPathGuard>,
    pub(crate) comm_ops: Vec<CommunityOp>,
    pub(crate) as_ops: Vec<AsPathOp>,
    pub(crate) local_preference: Uint32Transform,
    pub(crate) metric: Uint32Transform,
    pub(crate) set_tag: Option<u32>,
    pub(crate) set_origin: Option<BgpOrigin>,
    pub(crate) set_next_hop: Option<IpAddr>,
    pub(crate) default_action: Option<RoutePolicyAction>,
    pub(crate) match_against_orig: bool,
}

/// Terminal control-flow outcome of a policy evaluation branch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum SymbolicOutcome {
    Permit,
    Deny,
    Fallthrough,
}

impl SymbolicOutcome {
    pub(crate) const fn action(self) -> RoutePolicyAction {
        match self {
            Self::Permit => RoutePolicyAction::Permit,
            Self::Deny | Self::Fallthrough => RoutePolicyAction::Deny,
        }
    }
}

/// Hashable representation of [`AsPathGuard`] for canonical DAG state merging.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct AsPathGuardKey {
    pub(crate) ops_before: Vec<AsPathOp>,
    pub(crate) local_as: Option<u32>,
    pub(crate) remote_as: Option<u32>,
    pub(crate) direction_in: bool,
    pub(crate) match_as_path_lists: Vec<String>,
    pub(crate) match_as_path_regex: Option<String>,
    pub(crate) match_not_as_path_regex: Option<String>,
    pub(crate) match_as_path_length_ge: Option<u32>,
    pub(crate) match_as_path_length_le: Option<u32>,
    pub(crate) expected: bool,
}

impl AsPathGuardKey {
    pub(crate) fn from_stmt(
        ops_before: Vec<AsPathOp>,
        session: BgpSessionContext,
        stmt: &RoutePolicyStatement,
        expected: bool,
    ) -> Self {
        Self {
            ops_before,
            local_as: session.local_as,
            remote_as: session.remote_as,
            direction_in: session.direction == RoutePolicyDirection::In,
            match_as_path_lists: stmt.match_as_path_lists.clone(),
            match_as_path_regex: stmt.match_as_path_regex.clone(),
            match_not_as_path_regex: stmt.match_not_as_path_regex.clone(),
            match_as_path_length_ge: stmt.match_as_path_length_ge,
            match_as_path_length_le: stmt.match_as_path_length_le,
            expected,
        }
    }

    pub(crate) fn to_guard(&self) -> AsPathGuard {
        AsPathGuard {
            ops_before: self.ops_before.clone(),
            session: BgpSessionContext {
                local_as: self.local_as,
                remote_as: self.remote_as,
                direction: if self.direction_in {
                    RoutePolicyDirection::In
                } else {
                    RoutePolicyDirection::Out
                },
            },
            match_as_path_lists: self.match_as_path_lists.clone(),
            match_as_path_regex: self.match_as_path_regex.clone(),
            match_not_as_path_regex: self.match_not_as_path_regex.clone(),
            match_as_path_length_ge: self.match_as_path_length_ge,
            match_as_path_length_le: self.match_as_path_length_le,
            expected: self.expected,
        }
    }
}

/// Residual `match_metric` guard evaluated after an intermediate `set_metric` transform.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct ExtraMedGuard {
    pub(crate) transform_before: Uint32AffineTransform,
    pub(crate) target: u32,
    pub(crate) deviation: u32,
    pub(crate) external_only: bool,
    pub(crate) expected: bool,
}

impl ExtraMedGuard {
    pub(crate) fn matches(self, input_med: u32, is_external: bool) -> bool {
        let cur = self.transform_before.eval(input_med);
        let mm = RouteMetricMatch {
            target: self.target,
            deviation: self.deviation,
            external_only: self.external_only,
        };
        mm.matches(cur, is_external) == self.expected
    }
}

/// Canonical non-community transform key used to merge reconvergent DAG states.
///
/// States sharing the same `SymbolicTransformKey` at the same statement boundary
/// merge their guards via `arena.or` and their community register files via
/// `SymbolicCommState::merge_with` (`arena.ite`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub(crate) struct SymbolicTransformKey {
    pub(crate) match_against_orig: bool,
    pub(crate) matched_permit: bool,
    pub(crate) default_action: Option<RoutePolicyAction>,
    pub(crate) local_preference: Uint32AffineTransform,
    pub(crate) metric: Uint32AffineTransform,
    pub(crate) set_tag: Option<u32>,
    pub(crate) set_origin: Option<BgpOrigin>,
    pub(crate) set_next_hop: Option<IpAddr>,
    pub(crate) set_next_hop_self: bool,
    pub(crate) set_weight: Option<u32>,
    pub(crate) set_color: Option<u32>,
    pub(crate) set_color2: Option<u32>,
    pub(crate) as_ops: Vec<AsPathOp>,
    pub(crate) as_guards: Vec<AsPathGuardKey>,
    pub(crate) extra_med_guards: Vec<ExtraMedGuard>,
}

/// A single symbolic execution state inside the DAG frontier.
#[derive(Debug, Clone)]
pub(crate) struct MergedState {
    pub(crate) guard: BddId,
    pub(crate) comm_state: SymbolicCommState,
    pub(crate) key: SymbolicTransformKey,
}

/// One merged terminal equivalence class in a compiled [`TransferSummary`].
#[derive(Debug, Clone)]
pub(crate) struct TerminalClass {
    pub(crate) outcome: SymbolicOutcome,
    pub(crate) guard: BddId,
    pub(crate) comm_state: SymbolicCommState,
    pub(crate) key: SymbolicTransformKey,
}

impl TerminalClass {
    pub(crate) const fn action(&self) -> RoutePolicyAction {
        self.outcome.action()
    }
}

/// Canonical DAG-merged symbolic transfer summary over a shared [`BddArena`].
#[derive(Debug, Clone)]
pub(crate) struct TransferSummary {
    pub(crate) classes: Vec<TerminalClass>,
    pub(crate) frontier_merges: usize,
}

/// Shared symbolic domain bases and contiguous [`BddArena`] encodings for a query.
#[allow(clippy::struct_excessive_bools)]
pub(crate) struct DomainContext {
    pub(crate) prefix_basis: PrefixSpaceBasis,
    pub(crate) prefix_enc: PrefixBddEncoding,
    pub(crate) next_hop_basis: NextHopBasis,
    pub(crate) next_hop_enc: NextHopBddEncoding,
    pub(crate) env_basis: EnvPredicateBasis,
    pub(crate) env_enc: EnvPredicateBddEncoding,
    pub(crate) comm_basis: CommunityBasis,
    pub(crate) comm_var_base: BddVar,
    pub(crate) initial_comm_state: SymbolicCommState,
    pub(crate) domain_guard: BddId,
    pub(crate) has_metric_matches: bool,
    pub(crate) has_color_matches: bool,
    pub(crate) has_color2_matches: bool,
    pub(crate) has_protocol_matches: bool,
    pub(crate) has_source_protocol_matches: bool,
    pub(crate) has_instance_matches: bool,
    pub(crate) has_interface_matches: bool,
}

/// Complete effective BGP peer/peer-group policy pipeline (`I-08`).
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct EffectivePeerPolicy {
    pub(crate) direction: RoutePolicyDirection,
    pub(crate) policy: EffectivePolicy,
    pub(crate) session: BgpSessionContext,
    pub(crate) distribute_list: Option<String>,
    pub(crate) filter_list: Option<String>,
    pub(crate) send_community: bool,
    pub(crate) send_extended_community: bool,
    pub(crate) next_hop_self: bool,
    pub(crate) weight: Option<u32>,
    pub(crate) default_local_preference: Option<u32>,
    pub(crate) local_as_override: Option<u32>,
    pub(crate) process_local_as: Option<u32>,
    pub(crate) local_as_no_prepend: bool,
    pub(crate) local_as_replace_as: bool,
    pub(crate) as_override: bool,
    pub(crate) remove_private_as: bool,
    pub(crate) remove_private_as_all: bool,
    pub(crate) remove_private_as_replace_as: bool,
    pub(crate) allowas_in: Option<u8>,
    pub(crate) suppress_peer_as_on_export: bool,
    pub(crate) advertise_peer_as: bool,
    pub(crate) maxas_limit: Option<u32>,
    pub(crate) undefined_route_map_permits: bool,
    pub(crate) ipv6_unicast: bool,
}

impl EffectivePeerPolicy {
    /// Wraps a plain [`EffectivePolicy`] (no peer-session pipeline modifiers).
    pub(crate) const fn from_plain_policy(
        policy: EffectivePolicy,
        session: BgpSessionContext,
    ) -> Self {
        Self {
            direction: session.direction,
            policy,
            session,
            distribute_list: None,
            filter_list: None,
            send_community: true,
            send_extended_community: true,
            next_hop_self: false,
            weight: None,
            default_local_preference: None,
            local_as_override: None,
            process_local_as: session.local_as,
            local_as_no_prepend: false,
            local_as_replace_as: false,
            as_override: false,
            remove_private_as: false,
            remove_private_as_all: false,
            remove_private_as_replace_as: false,
            allowas_in: None,
            suppress_peer_as_on_export: false,
            advertise_peer_as: false,
            maxas_limit: None,
            undefined_route_map_permits: false,
            ipv6_unicast: false,
        }
    }

    /// Resolves a complete [`EffectivePeerPolicy`] from a [`BgpProcess`] and [`BgpPeerGroup`].
    pub(crate) fn from_peer_group(
        bgp: &BgpProcess,
        pg: &BgpPeerGroup,
        direction: RoutePolicyDirection,
    ) -> Self {
        let policy = match direction {
            RoutePolicyDirection::In => {
                if !pg.import_policy_chain.is_empty() {
                    EffectivePolicy::Chain(pg.import_policy_chain.clone())
                } else if let Some(name) = &pg.import_policy {
                    EffectivePolicy::Single(name.clone())
                } else {
                    EffectivePolicy::PermitAll
                }
            }
            RoutePolicyDirection::Out => {
                if !pg.export_policy_chain.is_empty() {
                    EffectivePolicy::Chain(pg.export_policy_chain.clone())
                } else if let Some(name) = &pg.export_policy {
                    EffectivePolicy::Single(name.clone())
                } else {
                    EffectivePolicy::PermitAll
                }
            }
        };
        let effective_local_as = pg.local_as.unwrap_or(bgp.local_as);
        let session = BgpSessionContext {
            local_as: Some(effective_local_as),
            remote_as: pg.remote_as,
            direction,
        };
        let distribute_list = match direction {
            RoutePolicyDirection::In => pg.distribute_list_in.clone(),
            RoutePolicyDirection::Out => pg.distribute_list_out.clone(),
        };
        let filter_list = match direction {
            RoutePolicyDirection::In => pg.filter_list_in.clone(),
            RoutePolicyDirection::Out => pg.filter_list_out.clone(),
        };
        let ipv6_unicast = bgp.ipv6_unicast.as_ref().is_some_and(|v6| !v6.is_empty());
        Self {
            direction,
            policy,
            session,
            distribute_list,
            filter_list,
            send_community: pg.send_community,
            send_extended_community: pg.send_extended_community,
            next_hop_self: pg.next_hop_self,
            weight: pg.weight,
            default_local_preference: bgp.default_local_preference,
            local_as_override: pg.local_as,
            process_local_as: Some(bgp.local_as),
            local_as_no_prepend: pg.local_as_no_prepend,
            local_as_replace_as: pg.local_as_replace_as,
            as_override: pg.as_override,
            remove_private_as: pg.remove_private_as,
            remove_private_as_all: pg.remove_private_as_all,
            remove_private_as_replace_as: pg.remove_private_as_replace_as,
            allowas_in: pg.allowas_in,
            suppress_peer_as_on_export: pg.suppress_peer_as_on_export,
            advertise_peer_as: pg.advertise_peer_as,
            maxas_limit: bgp.maxas_limit,
            undefined_route_map_permits: bgp.undefined_route_map_permits,
            ipv6_unicast,
        }
    }

    pub(crate) fn display_name(&self) -> String {
        self.policy.display_name()
    }

    const fn is_ebgp(&self) -> bool {
        match (self.session.local_as, self.session.remote_as) {
            (Some(las), Some(ras)) => las != ras,
            _ => false,
        }
    }

    /// Returns whether inbound AS-path loop check is active on this peer.
    fn inbound_loop_check_active(&self) -> bool {
        self.direction == RoutePolicyDirection::In
            && self.session.local_as.is_some()
            && (self.allowas_in.is_some() || self.is_ebgp())
    }

    /// Returns the forbidden AS-path regex for inbound `allowas-in` loop detection
    /// (matches paths containing `local_as` more than `allowas_in.unwrap_or(0)` times).
    fn inbound_loop_forbidden_regex(&self) -> Option<String> {
        if !self.inbound_loop_check_active() {
            return None;
        }
        let las = self.session.local_as?;
        let allowed = usize::from(self.allowas_in.unwrap_or(0));
        if allowed == 0 {
            Some(format!("_{las}_"))
        } else {
            Some(format!("(^| ){las}( ([0-9]+ )*{las}){{{allowed}}}( |$)"))
        }
    }

    /// Returns the forbidden AS-path regex for outbound `suppress_peer_as_on_export`.
    fn outbound_peer_as_forbidden_regex(&self) -> Option<String> {
        if self.direction == RoutePolicyDirection::Out
            && self.suppress_peer_as_on_export
            && !self.advertise_peer_as
            && self.is_ebgp()
        {
            self.session.remote_as.map(|ras| format!("_{ras}_"))
        } else {
            None
        }
    }

    /// Computes post-policy AS-path operations applied by the peer pipeline.
    fn post_policy_as_ops(&self) -> Vec<AsPathOp> {
        let mut ops = Vec::new();
        match self.direction {
            RoutePolicyDirection::In => {
                if let Some(las) = self.local_as_override
                    && !self.local_as_no_prepend
                    && self.process_local_as != Some(las)
                {
                    ops.push(AsPathOp::Prepend(vec![AsExpr::Literal(las)]));
                }
            }
            RoutePolicyDirection::Out => {
                if self.remove_private_as {
                    let eff_local = self.session.local_as.or(self.process_local_as).unwrap_or(0);
                    ops.push(AsPathOp::RemovePrivateAs {
                        all: self.remove_private_as_all,
                        replace_as: self.remove_private_as_replace_as.then_some(eff_local),
                        retain_peer_as: self.session.remote_as,
                    });
                }
                if self.as_override
                    && let (Some(peer_as), Some(local_as)) =
                        (self.session.remote_as, self.session.local_as)
                {
                    ops.push(AsPathOp::AsOverride { peer_as, local_as });
                }
                if let Some(las) = self.local_as_override
                    && let Some(proc_as) = self.process_local_as
                    && las != proc_as
                {
                    if self.local_as_replace_as {
                        ops.push(AsPathOp::Prepend(vec![AsExpr::Literal(las)]));
                    } else {
                        ops.push(AsPathOp::Prepend(vec![
                            AsExpr::Literal(las),
                            AsExpr::Literal(proc_as),
                        ]));
                    }
                }
            }
        }
        ops
    }

    /// Collects all prefix-list, ACL, AS-path, and ASN references required by this peer pipeline.
    pub(crate) fn collect_refs(&self, config: &NeutralConfig, refs: &mut PolicyRefs) {
        if let Some(dl) = &self.distribute_list {
            if config.policy.prefix_lists.contains_key(dl) {
                refs.prefix_lists.insert(dl.clone());
            } else {
                refs.acls.insert(dl.clone());
            }
        }
        if let Some(fl) = &self.filter_list
            && let Some(apl) = config.policy.as_path_lists.get(fl)
        {
            for entry in &apl.entries {
                refs.regex_patterns.push(entry.regex.clone());
            }
        }
        if let Some(las) = self.session.local_as {
            refs.as_numbers.insert(las);
        }
        if let Some(ras) = self.session.remote_as {
            refs.as_numbers.insert(ras);
        }
        if let Some(las) = self.local_as_override {
            refs.as_numbers.insert(las);
        }
        if let Some(proc_as) = self.process_local_as {
            refs.as_numbers.insert(proc_as);
        }
        if let Some(re) = self.inbound_loop_forbidden_regex() {
            refs.regex_patterns.push(re);
        }
        if let Some(re) = self.outbound_peer_as_forbidden_regex() {
            refs.regex_patterns.push(re);
        }
    }

    /// Concrete evaluation of the full BGP peer pipeline for strict witness replay verification.
    #[allow(clippy::cognitive_complexity)]
    pub(crate) fn evaluate_concrete(
        &self,
        config: &NeutralConfig,
        route: &SymbolicBgpRoute,
        options: &PolicyEvalOptions,
    ) -> (RoutePolicyAction, Option<SymbolicBgpRoute>) {
        let mut ctx = route.to_policy_context();

        // Pre-policy inbound checks.
        if self.direction == RoutePolicyDirection::In {
            if let Some(limit) = self.maxas_limit
                && u32::try_from(ctx.as_path.len()).unwrap_or(u32::MAX) > limit
            {
                return (RoutePolicyAction::Deny, None);
            }
            if let Some(las) = self.session.local_as
                && self.inbound_loop_check_active()
            {
                let count = ctx.as_path.iter().filter(|&&a| a == las).count();
                if count > usize::from(self.allowas_in.unwrap_or(0)) {
                    return (RoutePolicyAction::Deny, None);
                }
            }
            if let Some(fl) = &self.filter_list
                && !eval_concrete_filter_list(config, fl, &ctx.as_path)
            {
                return (RoutePolicyAction::Deny, None);
            }
            if let Some(dl) = &self.distribute_list
                && !eval_concrete_distribute_list(config, dl, ctx.prefix)
            {
                return (RoutePolicyAction::Deny, None);
            }
            if let Some(w) = self.weight {
                ctx.weight = Some(w);
            }
            if let Some(dlp) = self.default_local_preference {
                ctx.local_preference = dlp;
            }
        } else {
            // Outbound pre-policy peer-AS suppression.
            if let Some(re) = self.outbound_peer_as_forbidden_regex()
                && matches_as_path_regex(&re, &ctx.as_path)
            {
                return (RoutePolicyAction::Deny, None);
            }
        }

        // Route-policy / chain evaluation via unified IR evaluator.
        let permitted = self.eval_inner_policy_concrete(config, route, &mut ctx, options);
        if !permitted {
            return (RoutePolicyAction::Deny, None);
        }

        // Post-policy outbound filters & attribute rewrites.
        if self.direction == RoutePolicyDirection::Out {
            if let Some(dl) = &self.distribute_list
                && !eval_concrete_distribute_list(config, dl, ctx.prefix)
            {
                return (RoutePolicyAction::Deny, None);
            }
            if let Some(fl) = &self.filter_list
                && !eval_concrete_filter_list(config, fl, &ctx.as_path)
            {
                return (RoutePolicyAction::Deny, None);
            }
        }

        let post_as_ops = self.post_policy_as_ops();
        if !post_as_ops.is_empty() {
            ctx.as_path = apply_as_path_ops(&ctx.as_path, &post_as_ops, self.session);
        }

        if self.direction == RoutePolicyDirection::Out {
            if self.next_hop_self {
                ctx.next_hop_self = true;
            }
            if !self.send_community {
                ctx.communities.retain(|c| is_extended_community(c));
            }
            if !self.send_extended_community {
                ctx.communities.retain(|c| !is_extended_community(c));
            }
        }

        let mut out_route = SymbolicBgpRoute::from_policy_context(&ctx, route.origin, route.tag);
        out_route.igp_metric = route.igp_metric;
        out_route
            .next_hop_interface
            .clone_from(&route.next_hop_interface);
        if route.protocol.is_none() && out_route.protocol.as_deref() == Some("bgp") {
            out_route.protocol = None;
        }
        if route.source_protocol.is_none()
            && out_route.source_protocol == Some(RouteSourceProtocol::Bgp)
        {
            out_route.source_protocol = None;
        }
        (RoutePolicyAction::Permit, Some(out_route))
    }

    fn eval_inner_policy_concrete(
        &self,
        config: &NeutralConfig,
        route: &SymbolicBgpRoute,
        ctx: &mut hier_config_ir::RoutePolicyContext,
        options: &PolicyEvalOptions,
    ) -> bool {
        if matches!(self.policy, EffectivePolicy::PermitAll) {
            return true;
        }
        let session = options.effective_session(config);
        let overrides = options.ir_statement_overrides();
        let mut env = PolicyEvalEnv::new(
            &config.policy.prefix_lists,
            &config.policy.community_lists,
            &config.policy.as_path_lists,
        )
        .with_ipv4_acls(config.ipv4_acls_or_empty())
        .with_ipv6_acls(config.ipv6_acls_or_empty())
        .with_all_policies(&config.policy.route_policies)
        .with_session(session)
        .with_vendor_semantics_override(options.vendor_semantics);
        if let Some(iface) = route.next_hop_interface.as_deref() {
            env = env.with_next_hop_interface(Some(iface));
        }
        if let Some(ref ov) = overrides {
            env = env.with_statement_overrides(ov);
        }

        match &self.policy {
            EffectivePolicy::PermitAll => true,
            EffectivePolicy::Single(raw_name) => {
                let (name, negated) = parse_negated_policy_ref(raw_name);
                match config.policy.route_policies.get(name) {
                    Some(pol) => {
                        let res = evaluate_route_policy_with_env(pol, ctx, &env);
                        if negated { !res } else { res }
                    }
                    None => self.undefined_route_map_permits,
                }
            }
            EffectivePolicy::Chain(names) => {
                if names.iter().any(|raw| {
                    let (name, _) = parse_negated_policy_ref(raw);
                    !config.policy.route_policies.contains_key(name)
                }) && self.undefined_route_map_permits
                {
                    let existing: Vec<String> = names
                        .iter()
                        .filter(|raw| {
                            let (name, _) = parse_negated_policy_ref(raw);
                            config.policy.route_policies.contains_key(name)
                        })
                        .cloned()
                        .collect();
                    if existing.is_empty() {
                        return true;
                    }
                    return evaluate_policy_chain_with_env(&existing, ctx, &env);
                }
                evaluate_policy_chain_with_env(names, ctx, &env)
            }
        }
    }
}

fn eval_concrete_distribute_list(config: &NeutralConfig, name: &str, prefix: IpPrefix) -> bool {
    if let Some(pl) = config.policy.prefix_lists.get(name) {
        return prefix_list_matches(pl, prefix);
    }
    match prefix {
        IpPrefix::V4(_) => config
            .ipv4_acls_or_empty()
            .get(name)
            .is_some_and(|acl| acl_matches_route_prefix(acl, prefix)),
        IpPrefix::V6(_) => config
            .ipv6_acls_or_empty()
            .get(name)
            .is_some_and(|acl| ipv6_acl_matches_route_prefix(acl, prefix)),
    }
}

fn eval_concrete_filter_list(config: &NeutralConfig, name: &str, as_path: &[u32]) -> bool {
    config
        .policy
        .as_path_lists
        .get(name)
        .is_some_and(|apl| apl.matches(as_path))
}

// ---------------------------------------------------------------------------
// Policy Reference & Expression Helpers (`!callee`, `expr:...`)
// ---------------------------------------------------------------------------

pub(crate) fn parse_negated_policy_ref(raw: &str) -> (&str, bool) {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix('!') {
        (rest.trim(), true)
    } else {
        (trimmed, false)
    }
}

fn tokenize_policy_expr(expr: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let chars: Vec<char> = expr.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c.is_whitespace() {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
            i += 1;
        } else if c == '(' || c == ')' || c == '!' {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
            out.push(c.to_string());
            i += 1;
        } else if (c == '&' || c == '|') && i + 1 < chars.len() && chars[i + 1] == c {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
            out.push(format!("{c}{c}"));
            i += 2;
        } else {
            cur.push(c);
            i += 1;
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn collect_reachable_policies<'a>(
    config: &'a NeutralConfig,
    eff_policies: &[&EffectivePeerPolicy],
) -> Vec<&'a RoutePolicy> {
    let mut visited = BTreeSet::new();
    let mut out = Vec::new();
    for eff in eff_policies {
        for raw in eff.policy.policy_names() {
            collect_reachable_policy_rec(config, raw, &mut visited, &mut out);
        }
    }
    out
}

fn collect_reachable_policy_rec<'a>(
    config: &'a NeutralConfig,
    raw_name: &str,
    visited: &mut BTreeSet<String>,
    out: &mut Vec<&'a RoutePolicy>,
) {
    let (name, _) = parse_negated_policy_ref(raw_name);
    if !visited.insert(name.to_string()) {
        return;
    }
    let Some(policy) = config.policy.route_policies.get(name) else {
        return;
    };
    out.push(policy);
    for stmt in &policy.statements {
        if let Some(callee) = &stmt.call_policy {
            collect_reachable_policy_rec(config, callee, visited, out);
        }
        for sub in &stmt.match_policies {
            if let Some(expr) = sub.strip_prefix("expr:") {
                for tok in tokenize_policy_expr(expr) {
                    if !matches!(tok.as_str(), "(" | ")" | "!" | "&&" | "||") {
                        collect_reachable_policy_rec(config, &tok, visited, out);
                    }
                }
            } else {
                collect_reachable_policy_rec(config, sub, visited, out);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Shared DomainContext Builder
// ---------------------------------------------------------------------------

#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    clippy::cognitive_complexity
)]
pub(crate) fn build_domain_context(
    arena: &mut BddArena,
    config: &NeutralConfig,
    eff_policies: &[&EffectivePeerPolicy],
    refs: &PolicyRefs,
    input: &BgpRouteConstraints,
    output: Option<&BgpRouteConstraints>,
    pinned_conditions: Option<BTreeSet<String>>,
    include_comm_sentinels: bool,
) -> Result<DomainContext, MinesweeperError> {
    let reachable_policies = collect_reachable_policies(config, eff_policies);

    // Collect policy set_next_hop literals for NextHopBasis and PrefixSpaceBasis IPv6 auto-detection.
    let mut set_next_hops = Vec::new();
    for pol in &reachable_policies {
        for stmt in &pol.statements {
            if let Some(nh) = stmt.set_next_hop {
                set_next_hops.push(nh);
            }
        }
    }

    let af_scope = if eff_policies.iter().any(|p| p.ipv6_unicast) {
        AddressFamilyScope::DualStack
    } else {
        AddressFamilyScope::Auto
    };
    let prefix_basis = build_prefix_basis(config, refs, input, output, af_scope, &set_next_hops);
    let prefix_enc = prefix_basis.encode_in_bdd(0);
    let out_nh: &[super::PrefixSpaceConstraint] =
        output.map_or(&[], |o| o.next_hop_prefixes.as_slice());
    let next_hop_basis = NextHopBasis::build(&input.next_hop_prefixes, out_nh, &set_next_hops);
    let next_hop_enc = next_hop_basis.encode_in_bdd(prefix_enc.next_var());

    // Build EnvPredicateBasis scanning all reachable policies and respecting pinned input constraints.
    let mut metric_matches = Vec::new();
    let mut colors = BTreeSet::new();
    let mut secondary_colors = BTreeSet::new();
    let mut instances = BTreeSet::new();
    let mut interfaces = BTreeSet::new();
    let mut cond_names = BTreeSet::new();
    let mut needs_external_var = false;
    let mut has_protocol_matches = false;
    let mut has_source_protocol_matches = false;

    for pol in &reachable_policies {
        for stmt in &pol.statements {
            if let Some(mm) = stmt.match_metric {
                metric_matches.push(mm);
                if mm.external_only {
                    needs_external_var = true;
                }
            }
            if let Some(c) = stmt.match_color {
                colors.insert(c);
            }
            if let Some(c2) = stmt.match_color2 {
                secondary_colors.insert(c2);
            }
            if !stmt.match_protocols.is_empty() {
                has_protocol_matches = true;
            }
            if !stmt.match_source_protocols.is_empty() {
                has_source_protocol_matches = true;
            }
            for inst in &stmt.match_instances {
                instances.insert(inst.clone());
            }
            for iface in &stmt.match_interfaces {
                interfaces.insert(iface.clone());
            }
            for cond in &stmt.match_conditions {
                let (cname, _) = parse_negated_policy_ref(cond);
                if !cname.is_empty() {
                    cond_names.insert(cname.to_string());
                }
            }
        }
    }
    if let Some(ref ic) = input.color {
        colors.insert(*ic.start());
        colors.insert(*ic.end());
    }
    if let Some(ref ic2) = input.color2 {
        secondary_colors.insert(*ic2.start());
        secondary_colors.insert(*ic2.end());
    }
    if let Some(oc) = output.and_then(|o| o.color.as_ref()) {
        colors.insert(*oc.start());
        colors.insert(*oc.end());
    }
    if let Some(oc2) = output.and_then(|o| o.color2.as_ref()) {
        secondary_colors.insert(*oc2.start());
        secondary_colors.insert(*oc2.end());
    }

    let eff_pinned_conditions = input.satisfied_conditions.clone().or(pinned_conditions);
    let pinned_proto_set: Option<BTreeSet<String>> = if let Some(ref p) = input.protocol {
        Some(BTreeSet::from([p.clone()]))
    } else if !has_protocol_matches {
        Some(BTreeSet::from(["bgp".to_string()]))
    } else {
        None
    };
    let pinned_src_proto_set: Option<BTreeSet<RouteSourceProtocol>> =
        if let Some(sp) = input.source_protocol {
            Some(BTreeSet::from([sp]))
        } else if !has_source_protocol_matches {
            Some(BTreeSet::from([RouteSourceProtocol::Bgp]))
        } else {
            None
        };
    let env_basis = EnvPredicateBasis {
        metric: MetricIntervalBasis::build(&metric_matches, input.med.as_ref()),
        color: OptionalU32Basis::build(&colors, None),
        color2: OptionalU32Basis::build(&secondary_colors, None),
        protocol: ProtocolBasis::build(pinned_proto_set.as_ref()),
        source_protocol: SourceProtocolBasis::build(pinned_src_proto_set.as_ref()),
        source_vrf: VrfInstanceBasis::build(&instances, input.source_vrf.as_deref()),
        next_hop_interface: InterfaceBasis::build(&interfaces, input.next_hop_interface.as_deref()),
        conditions: ConditionBasis::build(&cond_names, eff_pinned_conditions),
        pinned_is_external: input.is_external_route,
        needs_external_var,
    };
    let env_enc = env_basis.encode_in_bdd(next_hop_enc.next_var());

    // Build CommunityBasis over all referenced community lists, ops, and input/output constraints.
    let mut referenced_comm_lists = BTreeSet::new();
    let mut all_comm_ops: Vec<CommunityOp> = Vec::new();
    for pol in &reachable_policies {
        for stmt in &pol.statements {
            for name in stmt
                .match_communities
                .iter()
                .chain(&stmt.match_not_communities)
            {
                if config.policy.community_lists.contains_key(name) {
                    referenced_comm_lists.insert(name.clone());
                } else {
                    // Direct literal community match (not a named CommunityList):
                    // record as a singleton op so `CommunityBasis::build` keeps
                    // distinct direct-matched literals in separate `CommunityAtom`s.
                    all_comm_ops.push(CommunityOp::Add(vec![name.clone()]));
                }
            }
            if stmt.clear_communities {
                all_comm_ops.push(CommunityOp::ClearAll);
            }
            if !stmt.set_communities.is_empty() {
                all_comm_ops.push(CommunityOp::Set(stmt.set_communities.clone()));
            }
            if !stmt.delete_communities.is_empty() {
                all_comm_ops.push(CommunityOp::Delete(stmt.delete_communities.clone()));
            }
            if !stmt.add_communities.is_empty() {
                all_comm_ops.push(CommunityOp::Add(stmt.add_communities.clone()));
            }
        }
    }
    let comm_op_refs: Vec<&CommunityOp> = all_comm_ops.iter().collect();
    let need_sentinels = include_comm_sentinels
        || eff_policies.iter().any(|p| {
            p.direction == RoutePolicyDirection::Out
                && (!p.send_community || !p.send_extended_community)
        });
    let candidates = build_community_universe(refs, input, output, need_sentinels);
    let comm_basis = CommunityBasis::build(
        &candidates,
        &config.policy.community_lists,
        &referenced_comm_lists,
        &comm_op_refs,
        input,
        output,
    )?;

    let comm_var_base = env_enc.next_var();
    let initial_comm_state = SymbolicCommState::initial(arena, comm_var_base, comm_basis.len())?;

    // Conjoin valid domains and input route constraints into initial `domain_guard`.
    let mut domain_guard = prefix_enc.valid_domain_bdd(arena)?;
    let nh_dom = next_hop_enc.valid_domain_bdd(arena)?;
    domain_guard = arena.and(domain_guard, nh_dom)?;
    let env_dom = env_enc.valid_domain_bdd(arena)?;
    domain_guard = arena.and(domain_guard, env_dom)?;

    // Restrict input color / color2 ranges if constrained on `input`.
    if let Some(ref cr) = input.color {
        let cb = encode_optional_u32_range(arena, &env_basis.color, env_enc.color, cr)?;
        domain_guard = arena.and(domain_guard, cb)?;
    }
    if let Some(ref c2r) = input.color2 {
        let c2b = encode_optional_u32_range(arena, &env_basis.color2, env_enc.color2, c2r)?;
        domain_guard = arena.and(domain_guard, c2b)?;
    }

    // Encode input required & forbidden communities into `domain_guard`.
    for req in &input.required_communities {
        let lit = initial_comm_state.eval_literal(
            arena,
            &comm_basis,
            req,
            CommunityReadMode::ReadOriginal,
            &initial_comm_state,
        )?;
        domain_guard = arena.and(domain_guard, lit)?;
    }
    for forb in &input.forbidden_communities {
        let lit = initial_comm_state.eval_literal(
            arena,
            &comm_basis,
            forb,
            CommunityReadMode::ReadOriginal,
            &initial_comm_state,
        )?;
        domain_guard = arena.and(domain_guard, lit.negate())?;
    }

    Ok(DomainContext {
        prefix_basis,
        prefix_enc,
        next_hop_basis,
        next_hop_enc,
        env_basis,
        env_enc,
        comm_basis,
        comm_var_base,
        initial_comm_state,
        domain_guard,
        has_metric_matches: !metric_matches.is_empty(),
        has_color_matches: !colors.is_empty(),
        has_color2_matches: !secondary_colors.is_empty(),
        has_protocol_matches,
        has_source_protocol_matches,
        has_instance_matches: !instances.is_empty(),
        has_interface_matches: !interfaces.is_empty(),
    })
}

fn encode_optional_u32_range(
    arena: &mut BddArena,
    basis: &OptionalU32Basis,
    enc: super::scalars::OptionalU32BddEncoding,
    range: &RangeInclusive<u32>,
) -> Result<BddId, MinesweeperError> {
    let mut acc = BddId::FALSE;
    for (idx, &val_opt) in basis.atoms.iter().enumerate() {
        if let Some(v) = val_opt
            && range.contains(&v)
            && let Ok(ord) = u32::try_from(idx)
        {
            let cube = super::prefix_basis::encode_ordinal(arena, enc.var_base, enc.num_vars, ord)?;
            acc = arena.or(acc, cube)?;
        }
    }
    Ok(acc)
}

// ---------------------------------------------------------------------------
// State Frontier (Deterministic Insertion-Ordered DAG Merger)
// ---------------------------------------------------------------------------

#[derive(Default)]
struct StateFrontier {
    states: Vec<MergedState>,
    index: FxHashMap<SymbolicTransformKey, usize>,
}

impl StateFrontier {
    fn insert(
        &mut self,
        arena: &mut BddArena,
        state: MergedState,
        max_frontier: usize,
        merges: &mut usize,
    ) -> Result<(), MinesweeperError> {
        if state.guard.is_false() {
            return Ok(());
        }
        if let Some(&pos) = self.index.get(&state.key) {
            let existing = &mut self.states[pos];
            let merged_guard = arena.or(existing.guard, state.guard)?;
            let merged_comm =
                existing
                    .comm_state
                    .merge_with(arena, existing.guard, &state.comm_state)?;
            existing.guard = merged_guard;
            existing.comm_state = merged_comm;
            *merges += 1;
            return Ok(());
        }
        if self.states.len() >= max_frontier {
            return Err(MinesweeperError::FrontierBudgetExceeded {
                limit: max_frontier,
            });
        }
        let pos = self.states.len();
        self.index.insert(state.key.clone(), pos);
        self.states.push(state);
        Ok(())
    }
}

#[derive(Default)]
struct TerminalCollector {
    classes: Vec<TerminalClass>,
    index: FxHashMap<(SymbolicOutcome, SymbolicTransformKey), usize>,
}

impl TerminalCollector {
    fn insert(
        &mut self,
        arena: &mut BddArena,
        outcome: SymbolicOutcome,
        state: MergedState,
        merges: &mut usize,
    ) -> Result<(), MinesweeperError> {
        if state.guard.is_false() {
            return Ok(());
        }
        let map_key = (outcome, state.key.clone());
        if let Some(&pos) = self.index.get(&map_key) {
            let existing = &mut self.classes[pos];
            let merged_guard = arena.or(existing.guard, state.guard)?;
            let merged_comm =
                existing
                    .comm_state
                    .merge_with(arena, existing.guard, &state.comm_state)?;
            existing.guard = merged_guard;
            existing.comm_state = merged_comm;
            *merges += 1;
            return Ok(());
        }
        let pos = self.classes.len();
        self.index.insert(map_key, pos);
        self.classes.push(TerminalClass {
            outcome,
            guard: state.guard,
            comm_state: state.comm_state,
            key: state.key,
        });
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// DAG-Merged Compiler (`compile_peer_policy_transfer`)
// ---------------------------------------------------------------------------

struct CompilerCtx<'a> {
    config: &'a NeutralConfig,
    domain: &'a DomainContext,
    options: &'a PolicyEvalOptions,
    session: BgpSessionContext,
    max_frontier: usize,
    frontier_merges: usize,
}

/// Compiles an [`EffectivePeerPolicy`] (or plain [`EffectivePolicy`] wrapped via
/// [`EffectivePeerPolicy::from_plain_policy`]) into a DAG-merged [`TransferSummary`].
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
pub(crate) fn compile_peer_policy_transfer(
    arena: &mut BddArena,
    config: &NeutralConfig,
    domain: &DomainContext,
    eff: &EffectivePeerPolicy,
    options: &PolicyEvalOptions,
    max_frontier: usize,
) -> Result<TransferSummary, MinesweeperError> {
    if domain.domain_guard.is_false() {
        return Ok(TransferSummary {
            classes: Vec::new(),
            frontier_merges: 0,
        });
    }

    let mut compiler = CompilerCtx {
        config,
        domain,
        options,
        session: options.effective_session(config),
        max_frontier,
        frontier_merges: 0,
    };

    let mut active = vec![MergedState {
        guard: domain.domain_guard,
        comm_state: domain.initial_comm_state.clone(),
        key: SymbolicTransformKey::default(),
    }];
    let mut terminals = TerminalCollector::default();

    // 1. Pre-policy peer pipeline filters & defaults.
    if eff.direction == RoutePolicyDirection::In {
        if let Some(limit) = eff.maxas_limit {
            active = split_as_guard(
                arena,
                active,
                &AsPathGuardKey {
                    ops_before: Vec::new(),
                    local_as: eff.session.local_as,
                    remote_as: eff.session.remote_as,
                    direction_in: true,
                    match_as_path_lists: Vec::new(),
                    match_as_path_regex: None,
                    match_not_as_path_regex: None,
                    match_as_path_length_ge: None,
                    match_as_path_length_le: Some(limit),
                    expected: true,
                },
                &mut terminals,
                &mut compiler.frontier_merges,
            )?;
        }
        if let Some(loop_re) = eff.inbound_loop_forbidden_regex() {
            active = split_as_guard(
                arena,
                active,
                &AsPathGuardKey {
                    ops_before: Vec::new(),
                    local_as: eff.session.local_as,
                    remote_as: eff.session.remote_as,
                    direction_in: true,
                    match_as_path_lists: Vec::new(),
                    match_as_path_regex: None,
                    match_not_as_path_regex: Some(loop_re),
                    match_as_path_length_ge: None,
                    match_as_path_length_le: None,
                    expected: true,
                },
                &mut terminals,
                &mut compiler.frontier_merges,
            )?;
        }
        if let Some(fl) = &eff.filter_list {
            active = split_as_guard(
                arena,
                active,
                &AsPathGuardKey {
                    ops_before: Vec::new(),
                    local_as: eff.session.local_as,
                    remote_as: eff.session.remote_as,
                    direction_in: true,
                    match_as_path_lists: vec![fl.clone()],
                    match_as_path_regex: None,
                    match_not_as_path_regex: None,
                    match_as_path_length_ge: None,
                    match_as_path_length_le: None,
                    expected: true,
                },
                &mut terminals,
                &mut compiler.frontier_merges,
            )?;
        }
        if let Some(dl) = &eff.distribute_list {
            active = split_distribute_list(
                arena,
                domain,
                active,
                dl,
                &mut terminals,
                &mut compiler.frontier_merges,
            )?;
        }
        for st in &mut active {
            if let Some(w) = eff.weight {
                st.key.set_weight = Some(w);
            }
            if let Some(dlp) = eff.default_local_preference {
                st.key.local_preference = Uint32AffineTransform::constant(dlp);
            }
        }
    } else if let Some(peer_re) = eff.outbound_peer_as_forbidden_regex() {
        active = split_as_guard(
            arena,
            active,
            &AsPathGuardKey {
                ops_before: Vec::new(),
                local_as: eff.session.local_as,
                remote_as: eff.session.remote_as,
                direction_in: false,
                match_as_path_lists: Vec::new(),
                match_as_path_regex: None,
                match_not_as_path_regex: Some(peer_re),
                match_as_path_length_ge: None,
                match_as_path_length_le: None,
                expected: true,
            },
            &mut terminals,
            &mut compiler.frontier_merges,
        )?;
    }

    // 2. Compile inner route policy / chain.
    let mut permitted_states = Vec::new();
    match &eff.policy {
        EffectivePolicy::PermitAll => {
            permitted_states = active;
        }
        EffectivePolicy::Single(raw_name) => {
            let (name, negated) = parse_negated_policy_ref(raw_name);
            if let Some(policy) = config.policy.route_policies.get(name) {
                let results = compiler.compile_policy_dag(arena, policy, active, 0)?;
                for tc in results {
                    let base_ok = match tc.outcome {
                        SymbolicOutcome::Permit => true,
                        SymbolicOutcome::Deny => false,
                        SymbolicOutcome::Fallthrough => {
                            tc.key.default_action == Some(RoutePolicyAction::Permit)
                        }
                    };
                    let ok = if negated { !base_ok } else { base_ok };
                    let st = MergedState {
                        guard: tc.guard,
                        comm_state: tc.comm_state,
                        key: tc.key,
                    };
                    if ok {
                        permitted_states.push(st);
                    } else {
                        terminals.insert(
                            arena,
                            SymbolicOutcome::Deny,
                            st,
                            &mut compiler.frontier_merges,
                        )?;
                    }
                }
            } else if eff.undefined_route_map_permits {
                permitted_states = active;
            } else {
                for st in active {
                    terminals.insert(
                        arena,
                        SymbolicOutcome::Deny,
                        st,
                        &mut compiler.frontier_merges,
                    )?;
                }
            }
        }
        EffectivePolicy::Chain(names) => {
            let mut chain_active = active;
            let mut any_ran = false;
            for raw_name in names {
                let (name, negated) = parse_negated_policy_ref(raw_name);
                let Some(policy) = config.policy.route_policies.get(name) else {
                    if eff.undefined_route_map_permits {
                        continue;
                    }
                    for st in chain_active {
                        terminals.insert(
                            arena,
                            SymbolicOutcome::Deny,
                            st,
                            &mut compiler.frontier_merges,
                        )?;
                    }
                    chain_active = Vec::new();
                    break;
                };
                any_ran = true;
                let results = compiler.compile_policy_dag(arena, policy, chain_active, 0)?;
                let mut next_active = StateFrontier::default();
                for tc in results {
                    let eff_outcome = if negated {
                        match tc.outcome {
                            SymbolicOutcome::Permit => SymbolicOutcome::Deny,
                            SymbolicOutcome::Deny | SymbolicOutcome::Fallthrough => {
                                SymbolicOutcome::Permit
                            }
                        }
                    } else {
                        tc.outcome
                    };
                    let st = MergedState {
                        guard: tc.guard,
                        comm_state: tc.comm_state,
                        key: tc.key,
                    };
                    match eff_outcome {
                        SymbolicOutcome::Fallthrough => {
                            next_active.insert(
                                arena,
                                st,
                                compiler.max_frontier,
                                &mut compiler.frontier_merges,
                            )?;
                        }
                        SymbolicOutcome::Permit => permitted_states.push(st),
                        SymbolicOutcome::Deny => {
                            terminals.insert(
                                arena,
                                SymbolicOutcome::Deny,
                                st,
                                &mut compiler.frontier_merges,
                            )?;
                        }
                    }
                }
                chain_active = next_active.states;
                if chain_active.is_empty() {
                    break;
                }
            }
            for st in chain_active {
                let permit_fallthrough = (!any_ran && eff.undefined_route_map_permits)
                    || st.key.default_action == Some(RoutePolicyAction::Permit);
                if permit_fallthrough {
                    permitted_states.push(st);
                } else {
                    terminals.insert(
                        arena,
                        SymbolicOutcome::Deny,
                        st,
                        &mut compiler.frontier_merges,
                    )?;
                }
            }
        }
    }

    // 3. Post-policy outbound filters & peer-pipeline attribute rewrites.
    if eff.direction == RoutePolicyDirection::Out {
        if let Some(dl) = &eff.distribute_list {
            permitted_states = split_distribute_list(
                arena,
                domain,
                permitted_states,
                dl,
                &mut terminals,
                &mut compiler.frontier_merges,
            )?;
        }
        if let Some(fl) = &eff.filter_list {
            let mut next = Vec::new();
            for st in permitted_states {
                let ops_before = st.key.as_ops.clone();
                let mut ok_st = st.clone();
                ok_st.key.as_guards.push(AsPathGuardKey {
                    ops_before: ops_before.clone(),
                    local_as: eff.session.local_as,
                    remote_as: eff.session.remote_as,
                    direction_in: false,
                    match_as_path_lists: vec![fl.clone()],
                    match_as_path_regex: None,
                    match_not_as_path_regex: None,
                    match_as_path_length_ge: None,
                    match_as_path_length_le: None,
                    expected: true,
                });
                next.push(ok_st);

                let mut deny_st = st;
                deny_st.key.as_guards.push(AsPathGuardKey {
                    ops_before,
                    local_as: eff.session.local_as,
                    remote_as: eff.session.remote_as,
                    direction_in: false,
                    match_as_path_lists: vec![fl.clone()],
                    match_as_path_regex: None,
                    match_not_as_path_regex: None,
                    match_as_path_length_ge: None,
                    match_as_path_length_le: None,
                    expected: false,
                });
                terminals.insert(
                    arena,
                    SymbolicOutcome::Deny,
                    deny_st,
                    &mut compiler.frontier_merges,
                )?;
            }
            permitted_states = next;
        }
    }

    let post_as_ops = eff.post_policy_as_ops();
    for mut st in permitted_states {
        if !post_as_ops.is_empty() {
            st.key.as_ops.extend(post_as_ops.iter().cloned());
        }
        if eff.direction == RoutePolicyDirection::Out {
            if eff.next_hop_self {
                st.key.set_next_hop_self = true;
            }
            if !eff.send_community {
                for atom in domain.comm_basis.atoms() {
                    if !domain.comm_basis.is_extended(atom.id) {
                        st.comm_state.slots[atom.id.index()] = BddId::FALSE;
                    }
                }
            }
            if !eff.send_extended_community {
                for atom in domain.comm_basis.atoms() {
                    if domain.comm_basis.is_extended(atom.id) {
                        st.comm_state.slots[atom.id.index()] = BddId::FALSE;
                    }
                }
            }
        }
        terminals.insert(
            arena,
            SymbolicOutcome::Permit,
            st,
            &mut compiler.frontier_merges,
        )?;
    }

    Ok(TransferSummary {
        classes: terminals.classes,
        frontier_merges: compiler.frontier_merges,
    })
}

fn split_as_guard(
    arena: &mut BddArena,
    states: Vec<MergedState>,
    pos_guard: &AsPathGuardKey,
    terminals: &mut TerminalCollector,
    merges: &mut usize,
) -> Result<Vec<MergedState>, MinesweeperError> {
    let mut neg_guard = pos_guard.clone();
    neg_guard.expected = !pos_guard.expected;
    let mut next = Vec::with_capacity(states.len());
    for st in states {
        let mut ok_st = st.clone();
        ok_st.key.as_guards.push(pos_guard.clone());
        next.push(ok_st);

        let mut deny_st = st;
        deny_st.key.as_guards.push(neg_guard.clone());
        terminals.insert(arena, SymbolicOutcome::Deny, deny_st, merges)?;
    }
    Ok(next)
}

fn split_distribute_list(
    arena: &mut BddArena,
    domain: &DomainContext,
    states: Vec<MergedState>,
    dl_name: &str,
    terminals: &mut TerminalCollector,
    merges: &mut usize,
) -> Result<Vec<MergedState>, MinesweeperError> {
    let dl_bdd = domain.prefix_enc.encode_predicate(arena, |cid| {
        domain.prefix_basis.class_matches_prefix_list(cid, dl_name)
            || domain.prefix_basis.class_matches_acl(cid, dl_name)
    })?;
    let mut next = Vec::with_capacity(states.len());
    for st in states {
        let ok_guard = arena.and(st.guard, dl_bdd)?;
        let deny_guard = arena.and(st.guard, dl_bdd.negate())?;
        if !ok_guard.is_false() {
            next.push(MergedState {
                guard: ok_guard,
                comm_state: st.comm_state.clone(),
                key: st.key.clone(),
            });
        }
        if !deny_guard.is_false() {
            terminals.insert(
                arena,
                SymbolicOutcome::Deny,
                MergedState {
                    guard: deny_guard,
                    comm_state: st.comm_state,
                    key: st.key,
                },
                merges,
            )?;
        }
    }
    Ok(next)
}

impl CompilerCtx<'_> {
    #[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
    fn compile_policy_dag(
        &mut self,
        arena: &mut BddArena,
        policy: &RoutePolicy,
        initial_states: Vec<MergedState>,
        depth: usize,
    ) -> Result<Vec<TerminalClass>, MinesweeperError> {
        let mut terminals = TerminalCollector::default();
        if depth >= MAX_POLICY_CALL_DEPTH {
            for st in initial_states {
                terminals.insert(arena, SymbolicOutcome::Deny, st, &mut self.frontier_merges)?;
            }
            return Ok(terminals.classes);
        }

        let n = policy.statements.len();
        let mut frontiers: Vec<StateFrontier> = (0..=n).map(|_| StateFrontier::default()).collect();
        for mut st in initial_states {
            st.key.matched_permit = false;
            frontiers[0].insert(arena, st, self.max_frontier, &mut self.frontier_merges)?;
        }

        for idx in 0..n {
            let frontier = std::mem::take(&mut frontiers[idx]);
            if frontier.states.is_empty() {
                continue;
            }
            let stmt = &policy.statements[idx];
            let prefix_bdd = self.domain.prefix_enc.encode_stmt_prefix_match(
                arena,
                &self.domain.prefix_basis,
                stmt,
            )?;

            for state in frontier.states {
                let read_orig = state.key.match_against_orig
                    || self.options.vendor_semantics.matches_read_original();

                let (env_bdd, extra_med_opt) =
                    self.encode_stmt_env_for_state(arena, stmt, &state, read_orig)?;
                let comm_bdd = self.eval_stmt_comm_bdd(arena, stmt, &state, read_orig)?;

                let mut bdd_match = arena.and(prefix_bdd, env_bdd)?;
                bdd_match = arena.and(bdd_match, comm_bdd)?;

                let then_guard = arena.and(state.guard, bdd_match)?;
                let else_guard = arena.and(state.guard, bdd_match.negate())?;

                // Branch 2: BDD predicate fails -> advance to idx + 1.
                if !else_guard.is_false() {
                    frontiers[idx + 1].insert(
                        arena,
                        MergedState {
                            guard: else_guard,
                            comm_state: state.comm_state.clone(),
                            key: state.key.clone(),
                        },
                        self.max_frontier,
                        &mut self.frontier_merges,
                    )?;
                }

                if then_guard.is_false() {
                    continue;
                }

                // Branch 1: BDD predicate holds -> handle residual metric & AS-path guards.
                let mut post_guard_states = Vec::new();
                let mut base_then = MergedState {
                    guard: then_guard,
                    comm_state: state.comm_state,
                    key: state.key,
                };

                if let Some(mm) = extra_med_opt {
                    let mut fail_med = base_then.clone();
                    fail_med.key.extra_med_guards.push(ExtraMedGuard {
                        transform_before: fail_med.key.metric,
                        target: mm.target,
                        deviation: mm.deviation,
                        external_only: mm.external_only,
                        expected: false,
                    });
                    frontiers[idx + 1].insert(
                        arena,
                        fail_med,
                        self.max_frontier,
                        &mut self.frontier_merges,
                    )?;

                    base_then.key.extra_med_guards.push(ExtraMedGuard {
                        transform_before: base_then.key.metric,
                        target: mm.target,
                        deviation: mm.deviation,
                        external_only: mm.external_only,
                        expected: true,
                    });
                }

                if stmt_has_as_path_predicates(stmt) {
                    let ops_before = if read_orig {
                        Vec::new()
                    } else {
                        base_then.key.as_ops.clone()
                    };
                    let mut fail_as = base_then.clone();
                    fail_as.key.as_guards.push(AsPathGuardKey::from_stmt(
                        ops_before.clone(),
                        self.session,
                        stmt,
                        false,
                    ));
                    frontiers[idx + 1].insert(
                        arena,
                        fail_as,
                        self.max_frontier,
                        &mut self.frontier_merges,
                    )?;

                    base_then.key.as_guards.push(AsPathGuardKey::from_stmt(
                        ops_before,
                        self.session,
                        stmt,
                        true,
                    ));
                }
                post_guard_states.push(base_then);

                // Evaluate `match_policies` (including `!callee` and `expr:...`).
                let (matched_states, failed_sub_states) = if stmt.match_policies.is_empty() {
                    (post_guard_states, Vec::new())
                } else {
                    self.eval_match_policies_dag(
                        arena,
                        &stmt.match_policies,
                        post_guard_states,
                        depth,
                    )?
                };
                for st in failed_sub_states {
                    frontiers[idx + 1].insert(
                        arena,
                        st,
                        self.max_frontier,
                        &mut self.frontier_merges,
                    )?;
                }

                // Execute matched statement body and route to next frontier or terminal.
                for cur in matched_states {
                    self.execute_matched_statement(
                        arena,
                        policy,
                        stmt,
                        idx,
                        depth,
                        cur,
                        &mut frontiers,
                        &mut terminals,
                    )?;
                }
            }
        }

        // End of policy: states in `frontiers[n]` either Permit (if `matched_permit`) or Fallthrough.
        let end_frontier = std::mem::take(&mut frontiers[n]);
        for st in end_frontier.states {
            let outcome = if st.key.matched_permit {
                SymbolicOutcome::Permit
            } else {
                SymbolicOutcome::Fallthrough
            };
            terminals.insert(arena, outcome, st, &mut self.frontier_merges)?;
        }

        Ok(terminals.classes)
    }

    #[allow(clippy::too_many_lines)]
    fn encode_stmt_env_for_state(
        &self,
        arena: &mut BddArena,
        stmt: &RoutePolicyStatement,
        state: &MergedState,
        read_orig: bool,
    ) -> Result<(BddId, Option<RouteMetricMatch>), MinesweeperError> {
        let mut acc = BddId::TRUE;
        let mut extra_med: Option<RouteMetricMatch> = None;

        if let Some(mm) = stmt.match_metric {
            if !read_orig && state.key.metric != Uint32AffineTransform::identity() {
                // Intermediate metric was transformed; defer to exact `ExtraMedGuard` solver.
                extra_med = Some(mm);
            } else {
                let ext_bdd = match (
                    self.domain.env_basis.pinned_is_external,
                    self.domain.env_enc.external_var,
                ) {
                    (Some(true), _) => BddId::TRUE,
                    (Some(false), _) | (None, None) => BddId::FALSE,
                    (None, Some(v)) => arena.var(v)?,
                };
                let b = self.domain.env_enc.metric.encode_metric_match(
                    arena,
                    &self.domain.env_basis.metric,
                    mm,
                    ext_bdd,
                )?;
                acc = arena.and(acc, b)?;
            }
        }

        if let Some(mc) = stmt.match_color {
            let b = if !read_orig && let Some(set_c) = state.key.set_color {
                if set_c == mc {
                    BddId::TRUE
                } else {
                    BddId::FALSE
                }
            } else {
                self.domain
                    .env_enc
                    .color
                    .encode_eq(arena, &self.domain.env_basis.color, mc)?
            };
            acc = arena.and(acc, b)?;
        }

        if let Some(mc2) = stmt.match_color2 {
            let b = if !read_orig && let Some(set_c2) = state.key.set_color2 {
                if set_c2 == mc2 {
                    BddId::TRUE
                } else {
                    BddId::FALSE
                }
            } else {
                self.domain
                    .env_enc
                    .color2
                    .encode_eq(arena, &self.domain.env_basis.color2, mc2)?
            };
            acc = arena.and(acc, b)?;
        }

        if !stmt.match_protocols.is_empty() {
            let b = self.domain.env_enc.protocol.encode_match_protocols(
                arena,
                &self.domain.env_basis.protocol,
                &stmt.match_protocols,
            )?;
            acc = arena.and(acc, b)?;
        }
        if !stmt.match_source_protocols.is_empty() {
            let b = self
                .domain
                .env_enc
                .source_protocol
                .encode_match_source_protocols(
                    arena,
                    &self.domain.env_basis.source_protocol,
                    &stmt.match_source_protocols,
                )?;
            acc = arena.and(acc, b)?;
        }
        if !stmt.match_instances.is_empty() {
            let b = self.domain.env_enc.source_vrf.encode_match_instances(
                arena,
                &self.domain.env_basis.source_vrf,
                &stmt.match_instances,
            )?;
            acc = arena.and(acc, b)?;
        }
        if !stmt.match_interfaces.is_empty() {
            let b = self
                .domain
                .env_enc
                .next_hop_interface
                .encode_match_interfaces(
                    arena,
                    &self.domain.env_basis.next_hop_interface,
                    &stmt.match_interfaces,
                )?;
            acc = arena.and(acc, b)?;
        }
        if !stmt.match_conditions.is_empty() {
            let b = self.domain.env_enc.conditions.encode_match_conditions(
                arena,
                &self.domain.env_basis.conditions,
                &stmt.match_conditions,
            )?;
            acc = arena.and(acc, b)?;
        }

        Ok((acc, extra_med))
    }

    fn eval_stmt_comm_bdd(
        &self,
        arena: &mut BddArena,
        stmt: &RoutePolicyStatement,
        state: &MergedState,
        read_orig: bool,
    ) -> Result<BddId, MinesweeperError> {
        if !stmt_has_community_predicates(stmt) {
            return Ok(BddId::TRUE);
        }
        let read_mode = if read_orig {
            CommunityReadMode::ReadOriginal
        } else {
            CommunityReadMode::ReadIntermediate
        };
        let guard = CommunityGuard {
            ops_before: Vec::new(),
            match_communities: stmt.match_communities.clone(),
            match_not_communities: stmt.match_not_communities.clone(),
            expected: true,
        };
        let bdd = state.comm_state.eval_guard(
            arena,
            &self.domain.comm_basis,
            &guard,
            &self.config.policy.community_lists,
            read_mode,
            &self.domain.initial_comm_state,
        )?;
        Ok(bdd)
    }

    fn eval_match_policies_dag(
        &mut self,
        arena: &mut BddArena,
        match_policies: &[String],
        initial_states: Vec<MergedState>,
        depth: usize,
    ) -> Result<(Vec<MergedState>, Vec<MergedState>), MinesweeperError> {
        if depth >= MAX_POLICY_CALL_DEPTH {
            return Ok((Vec::new(), initial_states));
        }
        let mut cur_true = initial_states;
        let mut all_false = StateFrontier::default();

        for item in match_policies {
            if cur_true.is_empty() {
                break;
            }
            let (t, f) = if let Some(expr) = item.strip_prefix("expr:") {
                let toks = tokenize_policy_expr(expr);
                let mut pos = 0;
                self.eval_symbolic_or_expr(arena, &toks, &mut pos, cur_true, depth)?
            } else {
                self.eval_single_subroutine_dag(arena, item, cur_true, depth)?
            };
            cur_true = t;
            for fs in f {
                all_false.insert(arena, fs, self.max_frontier, &mut self.frontier_merges)?;
            }
        }
        Ok((cur_true, all_false.states))
    }

    fn eval_symbolic_or_expr(
        &mut self,
        arena: &mut BddArena,
        toks: &[String],
        pos: &mut usize,
        states: Vec<MergedState>,
        depth: usize,
    ) -> Result<(Vec<MergedState>, Vec<MergedState>), MinesweeperError> {
        let (mut true_states, mut false_states) =
            self.eval_symbolic_and_expr(arena, toks, pos, states, depth)?;
        while toks.get(*pos).map(String::as_str) == Some("||") {
            *pos += 1;
            if false_states.is_empty() {
                skip_policy_and_expr(toks, pos);
                continue;
            }
            let (rhs_t, rhs_f) =
                self.eval_symbolic_and_expr(arena, toks, pos, false_states, depth)?;
            let mut merged_t = StateFrontier::default();
            for st in true_states.into_iter().chain(rhs_t) {
                merged_t.insert(arena, st, self.max_frontier, &mut self.frontier_merges)?;
            }
            true_states = merged_t.states;
            false_states = rhs_f;
        }
        Ok((true_states, false_states))
    }

    fn eval_symbolic_and_expr(
        &mut self,
        arena: &mut BddArena,
        toks: &[String],
        pos: &mut usize,
        states: Vec<MergedState>,
        depth: usize,
    ) -> Result<(Vec<MergedState>, Vec<MergedState>), MinesweeperError> {
        let (mut true_states, mut false_states) =
            self.eval_symbolic_unary_expr(arena, toks, pos, states, depth)?;
        while toks.get(*pos).map(String::as_str) == Some("&&") {
            *pos += 1;
            if true_states.is_empty() {
                skip_policy_unary_expr(toks, pos);
                continue;
            }
            let (rhs_t, rhs_f) =
                self.eval_symbolic_unary_expr(arena, toks, pos, true_states, depth)?;
            let mut merged_f = StateFrontier::default();
            for st in false_states.into_iter().chain(rhs_f) {
                merged_f.insert(arena, st, self.max_frontier, &mut self.frontier_merges)?;
            }
            true_states = rhs_t;
            false_states = merged_f.states;
        }
        Ok((true_states, false_states))
    }

    fn eval_symbolic_unary_expr(
        &mut self,
        arena: &mut BddArena,
        toks: &[String],
        pos: &mut usize,
        states: Vec<MergedState>,
        depth: usize,
    ) -> Result<(Vec<MergedState>, Vec<MergedState>), MinesweeperError> {
        let Some(tok) = toks.get(*pos) else {
            return Ok((Vec::new(), states));
        };
        if tok == "!" {
            *pos += 1;
            let (t, f) = self.eval_symbolic_unary_expr(arena, toks, pos, states, depth)?;
            return Ok((f, t));
        }
        if tok == "(" {
            *pos += 1;
            let res = self.eval_symbolic_or_expr(arena, toks, pos, states, depth)?;
            if toks.get(*pos).map(String::as_str) == Some(")") {
                *pos += 1;
            }
            return Ok(res);
        }
        let name = tok.clone();
        *pos += 1;
        self.eval_single_subroutine_dag(arena, &name, states, depth)
    }

    fn eval_single_subroutine_dag(
        &mut self,
        arena: &mut BddArena,
        raw_callee: &str,
        states: Vec<MergedState>,
        depth: usize,
    ) -> Result<(Vec<MergedState>, Vec<MergedState>), MinesweeperError> {
        let (name, negated) = parse_negated_policy_ref(raw_callee);
        let Some(sub_pol) = self.config.policy.route_policies.get(name) else {
            return Ok((Vec::new(), states));
        };
        let mut true_frontier = StateFrontier::default();
        let mut false_frontier = StateFrontier::default();

        for st in states {
            let saved_default = st.key.default_action;
            let saved_matched_permit = st.key.matched_permit;
            let mut sub_in = st;
            sub_in.key.default_action = None;
            let sub_res = self.compile_policy_dag(arena, sub_pol, vec![sub_in], depth + 1)?;
            for tc in sub_res {
                let sub_default = tc.key.default_action;
                let base_ok = match tc.outcome {
                    SymbolicOutcome::Permit => true,
                    SymbolicOutcome::Deny => false,
                    SymbolicOutcome::Fallthrough => sub_default == Some(RoutePolicyAction::Permit),
                };
                let ok = if negated { !base_ok } else { base_ok };
                let mut out_st = MergedState {
                    guard: tc.guard,
                    comm_state: tc.comm_state,
                    key: tc.key,
                };
                out_st.key.default_action = sub_default.or(saved_default);
                out_st.key.matched_permit = saved_matched_permit;
                if ok {
                    true_frontier.insert(
                        arena,
                        out_st,
                        self.max_frontier,
                        &mut self.frontier_merges,
                    )?;
                } else {
                    false_frontier.insert(
                        arena,
                        out_st,
                        self.max_frontier,
                        &mut self.frontier_merges,
                    )?;
                }
            }
        }
        Ok((true_frontier.states, false_frontier.states))
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn execute_matched_statement(
        &mut self,
        arena: &mut BddArena,
        policy: &RoutePolicy,
        stmt: &RoutePolicyStatement,
        idx: usize,
        depth: usize,
        mut state: MergedState,
        frontiers: &mut [StateFrontier],
        terminals: &mut TerminalCollector,
    ) -> Result<(), MinesweeperError> {
        let flow = stmt.effective_on_match();
        let is_non_terminating_fallthrough =
            stmt.fallthrough || matches!(flow, TermFlow::NextPolicy { .. });
        if !is_non_terminating_fallthrough && stmt.action == RoutePolicyAction::Deny {
            terminals.insert(
                arena,
                SymbolicOutcome::Deny,
                state,
                &mut self.frontier_merges,
            )?;
            return Ok(());
        }

        let ext = self.options.extension_for(&policy.name, idx);
        self.apply_stmt_mutations(stmt, ext, &mut state);
        if let Some(def_act) = stmt.set_default_action {
            state.key.default_action = Some(def_act);
        }

        if stmt.fallthrough {
            match flow {
                TermFlow::NextPolicy { match_original } => {
                    if match_original {
                        state.key.match_against_orig = true;
                    }
                    terminals.insert(
                        arena,
                        SymbolicOutcome::Fallthrough,
                        state,
                        &mut self.frontier_merges,
                    )?;
                }
                TermFlow::NextTerm {
                    target_seq,
                    match_original,
                } => {
                    if match_original {
                        state.key.match_against_orig = true;
                    }
                    let next_idx = target_seq
                        .and_then(|seq| resolve_continue_target(policy, idx, seq))
                        .unwrap_or(idx + 1);
                    frontiers[next_idx].insert(
                        arena,
                        state,
                        self.max_frontier,
                        &mut self.frontier_merges,
                    )?;
                }
                TermFlow::Terminate => {
                    frontiers[idx + 1].insert(
                        arena,
                        state,
                        self.max_frontier,
                        &mut self.frontier_merges,
                    )?;
                }
            }
            return Ok(());
        }

        // Handle optional `call_policy` (with `!callee` support).
        let post_call_states = if let Some(raw_callee) = &stmt.call_policy {
            let (callee_name, negated) = parse_negated_policy_ref(raw_callee);
            let Some(callee) = self.config.policy.route_policies.get(callee_name) else {
                terminals.insert(
                    arena,
                    SymbolicOutcome::Deny,
                    state,
                    &mut self.frontier_merges,
                )?;
                return Ok(());
            };
            let saved_matched_permit = state.key.matched_permit;
            let callee_res = self.compile_policy_dag(arena, callee, vec![state], depth + 1)?;
            let mut permitted = Vec::new();
            for tc in callee_res {
                let base_ok = match tc.outcome {
                    SymbolicOutcome::Permit => true,
                    SymbolicOutcome::Deny => false,
                    SymbolicOutcome::Fallthrough => {
                        tc.key.default_action == Some(RoutePolicyAction::Permit)
                    }
                };
                let ok = if negated { !base_ok } else { base_ok };
                let mut st = MergedState {
                    guard: tc.guard,
                    comm_state: tc.comm_state,
                    key: tc.key,
                };
                st.key.matched_permit = saved_matched_permit;
                if ok {
                    permitted.push(st);
                } else {
                    terminals.insert(
                        arena,
                        SymbolicOutcome::Deny,
                        st,
                        &mut self.frontier_merges,
                    )?;
                }
            }
            permitted
        } else {
            vec![state]
        };

        for mut st in post_call_states {
            match flow {
                TermFlow::NextTerm {
                    target_seq,
                    match_original,
                } => {
                    if match_original {
                        st.key.match_against_orig = true;
                    }
                    if let Some(next_idx) =
                        resolve_continue_target(policy, idx, target_seq.unwrap_or(0))
                    {
                        st.key.matched_permit = true;
                        frontiers[next_idx].insert(
                            arena,
                            st,
                            self.max_frontier,
                            &mut self.frontier_merges,
                        )?;
                    } else {
                        terminals.insert(
                            arena,
                            SymbolicOutcome::Permit,
                            st,
                            &mut self.frontier_merges,
                        )?;
                    }
                }
                TermFlow::NextPolicy { match_original } => {
                    if match_original {
                        st.key.match_against_orig = true;
                    }
                    terminals.insert(
                        arena,
                        SymbolicOutcome::Fallthrough,
                        st,
                        &mut self.frontier_merges,
                    )?;
                }
                TermFlow::Terminate => {
                    terminals.insert(
                        arena,
                        SymbolicOutcome::Permit,
                        st,
                        &mut self.frontier_merges,
                    )?;
                }
            }
        }
        Ok(())
    }

    #[allow(clippy::cognitive_complexity)]
    fn apply_stmt_mutations(
        &self,
        stmt: &RoutePolicyStatement,
        ext: Option<&StatementExtension>,
        state: &mut MergedState,
    ) {
        let rmw_orig = self.options.vendor_semantics.writes_read_original();

        if let Some(w) = stmt.set_weight {
            state.key.set_weight = Some(w);
        }
        if let Some(lp_op) = effective_lp_op(stmt, ext) {
            let base = if rmw_orig {
                Uint32AffineTransform::identity()
            } else {
                state.key.local_preference
            };
            state.key.local_preference = base.apply_op(lp_op);
        }
        state.key.metric = state.key.metric.apply_statement_metric(stmt, ext, rmw_orig);

        if stmt.set_next_hop_self {
            state.key.set_next_hop_self = true;
        }
        if let Some(nh) = stmt.set_next_hop {
            state.key.set_next_hop = Some(nh);
        }
        if let Some(c) = stmt.set_color {
            state.key.set_color = Some(c);
        }
        if let Some(c2) = stmt.set_color2 {
            state.key.set_color2 = Some(c2);
        }
        if let Some(origin) = stmt.set_origin {
            state.key.set_origin = Some(origin);
        }
        if let Some(tag) = stmt.set_tag {
            state.key.set_tag = Some(tag);
        }

        // AS-path mutations.
        if let Some(rep_expr) = effective_as_replace_all(stmt, ext) {
            if rmw_orig {
                state.key.as_ops.clear();
            }
            state.key.as_ops.push(AsPathOp::ReplaceAll(rep_expr));
        }
        let prepend_exprs = effective_as_prepend(stmt, ext);
        if !prepend_exprs.is_empty() {
            if rmw_orig {
                state.key.as_ops.clear();
            }
            state.key.as_ops.push(AsPathOp::Prepend(prepend_exprs));
        }

        // Community mutations on the `BddArena` register file (`O(K)`, zero BDD allocs).
        let basis = &self.domain.comm_basis;
        let comm_lists = &self.config.policy.community_lists;
        if stmt.clear_communities {
            state.comm_state.clear_communities();
        }
        if !stmt.set_communities.is_empty() {
            state.comm_state.apply_op(
                basis,
                &CommunityOp::Set(stmt.set_communities.clone()),
                comm_lists,
            );
        }
        if !stmt.delete_communities.is_empty() {
            if rmw_orig {
                state.comm_state.clone_from(&self.domain.initial_comm_state);
            }
            state.comm_state.apply_op(
                basis,
                &CommunityOp::Delete(stmt.delete_communities.clone()),
                comm_lists,
            );
        }
        if !stmt.add_communities.is_empty() {
            if rmw_orig {
                state.comm_state.clone_from(&self.domain.initial_comm_state);
            }
            state.comm_state.apply_op(
                basis,
                &CommunityOp::Add(stmt.add_communities.clone()),
                comm_lists,
            );
        }
    }
}

fn skip_policy_and_expr(toks: &[String], pos: &mut usize) {
    skip_policy_unary_expr(toks, pos);
    while toks.get(*pos).map(String::as_str) == Some("&&") {
        *pos += 1;
        skip_policy_unary_expr(toks, pos);
    }
}

fn skip_policy_unary_expr(toks: &[String], pos: &mut usize) {
    while toks.get(*pos).map(String::as_str) == Some("!") {
        *pos += 1;
    }
    if toks.get(*pos).map(String::as_str) == Some("(") {
        *pos += 1;
        let mut depth = 1usize;
        while *pos < toks.len() && depth > 0 {
            if toks[*pos] == "(" {
                depth += 1;
            } else if toks[*pos] == ")" {
                depth -= 1;
            }
            *pos += 1;
        }
    } else if *pos < toks.len() {
        *pos += 1;
    }
}

const fn stmt_has_community_predicates(stmt: &RoutePolicyStatement) -> bool {
    !stmt.match_communities.is_empty() || !stmt.match_not_communities.is_empty()
}

const fn stmt_has_as_path_predicates(stmt: &RoutePolicyStatement) -> bool {
    !stmt.match_as_path_lists.is_empty()
        || stmt.match_as_path_regex.is_some()
        || stmt.match_not_as_path_regex.is_some()
        || stmt.match_as_path_length_ge.is_some()
        || stmt.match_as_path_length_le.is_some()
}

fn resolve_continue_target(policy: &RoutePolicy, idx: usize, target_seq: u32) -> Option<usize> {
    if target_seq == 0 {
        (idx + 1 < policy.statements.len()).then_some(idx + 1)
    } else {
        policy
            .statements
            .iter()
            .enumerate()
            .skip(idx + 1)
            .find(|(_, s)| s.sequence.is_some_and(|seq| seq >= target_seq))
            .map(|(i, _)| i)
    }
}

/// Collects policy references across a list of [`EffectivePeerPolicy`] pipelines.
pub(crate) fn collect_peer_policies_refs(
    config: &NeutralConfig,
    eff_policies: &[&EffectivePeerPolicy],
    refs: &mut PolicyRefs,
) {
    let reachable = collect_reachable_policies(config, eff_policies);
    for pol in reachable {
        for stmt in &pol.statements {
            for pl in &stmt.match_prefix_lists {
                refs.prefix_lists.insert(pl.clone());
            }
            for pl in &stmt.match_not_prefix_lists {
                refs.prefix_lists.insert(pl.clone());
            }
            for acl in &stmt.match_acls {
                refs.acls.insert(acl.clone());
                if config.policy.prefix_lists.contains_key(acl) {
                    refs.prefix_lists.insert(acl.clone());
                }
            }
            collect_community_refs(config, stmt, refs);
            collect_as_path_refs(config, stmt, refs);
        }
    }
    for eff in eff_policies {
        eff.collect_refs(config, refs);
    }
}

// ---------------------------------------------------------------------------
// Fleet PolicyTransferCache (`I-11`)
// ---------------------------------------------------------------------------

/// Computes a deterministic 64-bit digest over all IPv4 and IPv6 ACL definitions
/// referenced by `eff_policies` on `config`.
///
/// Fast-paths to `0` in `O(1)` when `config` defines no IPv4 or IPv6 ACLs.
pub(crate) fn compute_referenced_acl_digest(
    config: &NeutralConfig,
    eff_policies: &[&EffectivePeerPolicy],
) -> u64 {
    let v4_acls = config.ipv4_acls_or_empty();
    let v6_acls = config.ipv6_acls_or_empty();
    if v4_acls.is_empty() && v6_acls.is_empty() {
        return 0;
    }

    let mut acl_names: BTreeSet<&str> = BTreeSet::new();
    let reachable = collect_reachable_policies(config, eff_policies);
    for pol in reachable {
        for stmt in &pol.statements {
            for acl in &stmt.match_acls {
                acl_names.insert(acl.as_str());
            }
        }
    }
    for eff in eff_policies {
        if let Some(dl) = &eff.distribute_list {
            acl_names.insert(dl.as_str());
        }
    }
    if acl_names.is_empty() {
        return 0;
    }

    let mut hasher = FxHasher::default();
    for name in acl_names {
        name.hash(&mut hasher);
        if let Some(acl) = v4_acls.get(name) {
            1u8.hash(&mut hasher);
            acl.lines.len().hash(&mut hasher);
            for line in &acl.lines {
                line.action.hash(&mut hasher);
                line.src_prefix.hash(&mut hasher);
                line.dst_prefix.hash(&mut hasher);
            }
        }
        if let Some(acl6) = v6_acls.get(name) {
            2u8.hash(&mut hasher);
            acl6.lines.len().hash(&mut hasher);
            for line in &acl6.lines {
                line.action.hash(&mut hasher);
                line.src_prefix.hash(&mut hasher);
                line.dst_prefix.hash(&mut hasher);
            }
        }
    }
    hasher.finish()
}

/// Cache key for fleet-memoized `search_route_policy_all` queries.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct SearchCacheKey {
    pub(crate) policy_catalog_ptr: usize,
    pub(crate) acl_digest: u64,
    pub(crate) effective_policy: EffectivePeerPolicy,
    pub(crate) options: PolicyEvalOptions,
    pub(crate) input: BgpRouteConstraints,
    pub(crate) expected_action: RoutePolicyAction,
    pub(crate) output: Option<BgpRouteConstraints>,
    pub(crate) invert_output: bool,
    pub(crate) max_witnesses: usize,
    pub(crate) budgets: MinesweeperBudgets,
}

/// Cache key for fleet-memoized `compare_*` queries.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct CompareCacheKey {
    pub(crate) policy_catalog_ptr: usize,
    pub(crate) acl_digest: u64,
    pub(crate) effective_policy_a: EffectivePeerPolicy,
    pub(crate) effective_policy_b: EffectivePeerPolicy,
    pub(crate) label_a: String,
    pub(crate) label_b: String,
    pub(crate) options_a: PolicyEvalOptions,
    pub(crate) options_b: PolicyEvalOptions,
    pub(crate) input: BgpRouteConstraints,
}

type SearchCacheValue = (Vec<RoutePolicyWitness>, MinesweeperStats);
type CompareCacheValue = (Option<RoutePolicyDiffWitness>, MinesweeperStats);

/// Thread-safe snapshot-scoped memoization cache for Minesweeper symbolic
/// route-policy verification across fleet devices sharing `Arc<PolicyCatalog>`.
///
/// Keyed by `(Arc::as_ptr(&device.neutral.policy), acl_digest, effective_policy_key, options, ...)`,
/// eliminating redundant BDD/DFA compilation and witness synthesis across hundreds
/// of identical spine/leaf devices.
#[derive(Debug, Default)]
pub struct PolicyTransferCache {
    search_entries: RwLock<FxHashMap<SearchCacheKey, SearchCacheValue>>,
    compare_entries: RwLock<FxHashMap<CompareCacheKey, CompareCacheValue>>,
    hits: AtomicUsize,
    misses: AtomicUsize,
}

impl PolicyTransferCache {
    /// Creates an empty [`PolicyTransferCache`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of cache hits recorded across search and compare queries.
    #[must_use]
    pub fn hits(&self) -> usize {
        self.hits.load(Ordering::Relaxed)
    }

    /// Number of cache misses recorded across search and compare queries.
    #[must_use]
    pub fn misses(&self) -> usize {
        self.misses.load(Ordering::Relaxed)
    }

    /// Fraction of lookups served from cache (`0.0` when no lookups occurred).
    #[must_use]
    #[allow(clippy::cast_precision_loss)]
    pub fn hit_rate(&self) -> f64 {
        let h = self.hits();
        let total = h + self.misses();
        if total == 0 {
            0.0
        } else {
            h as f64 / total as f64
        }
    }

    /// Total number of cached query entries currently stored.
    #[must_use]
    pub fn len(&self) -> usize {
        let s = self.search_entries.read().map_or(0, |guard| guard.len());
        let c = self.compare_entries.read().map_or(0, |guard| guard.len());
        s + c
    }

    /// Returns `true` if no entries are currently cached.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Clears all cached entries and resets hit/miss counters.
    pub fn clear(&self) {
        if let Ok(mut guard) = self.search_entries.write() {
            guard.clear();
        }
        if let Ok(mut guard) = self.compare_entries.write() {
            guard.clear();
        }
        self.hits.store(0, Ordering::Relaxed);
        self.misses.store(0, Ordering::Relaxed);
    }

    pub(crate) fn policy_catalog_ptr(config: &NeutralConfig) -> usize {
        Arc::as_ptr(&config.policy) as usize
    }

    pub(crate) fn get_search(&self, key: &SearchCacheKey) -> Option<SearchCacheValue> {
        let guard = self.search_entries.read().ok()?;
        let found = guard.get(key).cloned();
        drop(guard);
        if let Some((witnesses, mut stats)) = found {
            self.hits.fetch_add(1, Ordering::Relaxed);
            stats.cache_hits = stats.cache_hits.saturating_add(1);
            Some((witnesses, stats))
        } else {
            None
        }
    }

    pub(crate) fn insert_search(&self, key: SearchCacheKey, value: SearchCacheValue) {
        self.misses.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut guard) = self.search_entries.write() {
            guard.insert(key, value);
        }
    }

    pub(crate) fn get_compare(&self, key: &CompareCacheKey) -> Option<CompareCacheValue> {
        let guard = self.compare_entries.read().ok()?;
        let found = guard.get(key).cloned();
        drop(guard);
        if let Some((diff, mut stats)) = found {
            self.hits.fetch_add(1, Ordering::Relaxed);
            stats.cache_hits = stats.cache_hits.saturating_add(1);
            Some((diff, stats))
        } else {
            None
        }
    }

    pub(crate) fn insert_compare(&self, key: CompareCacheKey, value: CompareCacheValue) {
        self.misses.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut guard) = self.compare_entries.write() {
            guard.insert(key, value);
        }
    }
}
