//! Pure-Rust Minesweeper symbolic BGP route-policy verification engine.
//!
//! Provides exact, deterministic symbolic verification of [`RoutePolicy`] definitions
//! without any external SMT solver dependency:
//! - [`search_route_policy`]: symbolically searches all feasible statement paths
//!   through a route policy (including `match_prefix_lists`, `match_acls`,
//!   `match_communities`, `match_as_path_lists`, `match_as_path_regex`,
//!   `match_as_path_length_{ge,le}`, `match_not_*`, `continue_seq`, `call_policy`,
//!   and all `set_*`/`add_*`/`delete_*` mutations) by partitioning the IPv4/IPv6
//!   prefix space into disjoint atomic prefix intervals and solving symbolic
//!   community, AS-path, and scalar-attribute constraints.
//! - [`compare_route_policies`]: proves semantic equivalence of two policies over a
//!   symbolic input space or produces a concrete [`RoutePolicyDiffWitness`].
//! - [`compare_peer_group_policies`]: compares effective inbound or outbound BGP
//!   route policies between two [`hier_config_ir::BgpPeerGroup`] definitions.
//!
//! Every synthesized witness is independently re-evaluated through
//! [`hier_config_ir::evaluate_route_policy_full`] (or
//! [`hier_config_ir::evaluate_policy_chain`]) to guarantee zero false witnesses.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ops::RangeInclusive;

use hier_config_ir::{
    BgpOrigin, CommunityList, IpAccessList, IpPrefix, Ipv4Prefix, Ipv6AccessList, Ipv6Prefix,
    NeutralConfig, PrefixList, RoutePolicy, RoutePolicyAction, RoutePolicyContext,
    RoutePolicyStatement, acl_matches_route_prefix, evaluate_policy_chain,
    evaluate_route_policy_full, ipv6_acl_matches_route_prefix, matches_as_path_regex,
    prefix_list_matches,
};
use serde::{Deserialize, Serialize};

/// Maximum policy-call nesting depth (mirrors `hier_config_ir`).
const MAX_POLICY_CALL_DEPTH: usize = 16;

/// Maximum free community atoms enumerated exhaustively per path.
const MAX_EXACT_COMMUNITY_ATOMS: usize = 12;

/// Default BGP local preference when unconstrained.
const DEFAULT_LOCAL_PREFERENCE: u32 = 100;

/// Default BGP MED when unconstrained.
const DEFAULT_MED: u32 = 0;

/// Default administrative route tag when unconstrained.
const DEFAULT_TAG: u32 = 0;

/// Default BGP ORIGIN when unconstrained.
const DEFAULT_ORIGIN: BgpOrigin = BgpOrigin::Igp;

// ---------------------------------------------------------------------------
// Public Data Types
// ---------------------------------------------------------------------------

/// Evaluation direction for BGP peer-group route policies.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "UPPERCASE")]
pub enum RoutePolicyDirection {
    /// Inbound route policy (`IN`).
    #[default]
    In,
    /// Outbound route policy (`OUT`).
    Out,
}

impl RoutePolicyDirection {
    /// Returns the canonical uppercase Batfish direction string (`"IN"` or `"OUT"`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::In => "IN",
            Self::Out => "OUT",
        }
    }
}

/// Symbolic prefix-space constraint matching prefixes contained within `prefix`
/// whose prefix length lies inside the optional `min_len..=max_len` bounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct PrefixSpaceConstraint {
    /// Enclosing IPv4 or IPv6 network prefix.
    pub prefix: IpPrefix,
    /// Optional minimum prefix length (`ge`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_len: Option<u8>,
    /// Optional maximum prefix length (`le`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_len: Option<u8>,
}

impl PrefixSpaceConstraint {
    /// Creates a [`PrefixSpaceConstraint`] with explicit optional `min_len` and `max_len`.
    pub const fn new(prefix: IpPrefix, min_len: Option<u8>, max_len: Option<u8>) -> Self {
        Self {
            prefix,
            min_len,
            max_len,
        }
    }

    /// Creates a constraint matching `prefix` at its exact prefix length.
    pub const fn exact(prefix: IpPrefix) -> Self {
        Self {
            prefix,
            min_len: None,
            max_len: None,
        }
    }

    /// Creates a constraint matching `prefix` and all more-specific sub-prefixes.
    pub const fn subtree(prefix: IpPrefix) -> Self {
        let base_len = prefix.prefix_len();
        let max_len = match prefix {
            IpPrefix::V4(_) => Ipv4Prefix::MAX_PREFIX_LEN,
            IpPrefix::V6(_) => Ipv6Prefix::MAX_PREFIX_LEN,
        };
        Self {
            prefix,
            min_len: Some(base_len),
            max_len: Some(max_len),
        }
    }

    /// Creates a constraint matching prefixes inside `prefix` with lengths in `range`.
    pub const fn with_range(prefix: IpPrefix, range: RangeInclusive<u8>) -> Self {
        Self {
            prefix,
            min_len: Some(*range.start()),
            max_len: Some(*range.end()),
        }
    }

    /// Constraint matching any IPv4 prefix (`0.0.0.0/0`, lengths `0..=32`).
    pub const fn any_v4() -> Self {
        let Ok(base) = Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0) else {
            unreachable!();
        };
        Self {
            prefix: IpPrefix::V4(base),
            min_len: Some(0),
            max_len: Some(Ipv4Prefix::MAX_PREFIX_LEN),
        }
    }

    /// Constraint matching any IPv6 prefix (`::/0`, lengths `0..=128`).
    pub const fn any_v6() -> Self {
        let Ok(base) = Ipv6Prefix::new(Ipv6Addr::UNSPECIFIED, 0) else {
            unreachable!();
        };
        Self {
            prefix: IpPrefix::V6(base),
            min_len: Some(0),
            max_len: Some(Ipv6Prefix::MAX_PREFIX_LEN),
        }
    }

    /// Returns the effective inclusive prefix-length range `[lo, hi]`, or `None` if empty.
    pub const fn effective_len_range(self) -> Option<(u8, u8)> {
        let base_len = self.prefix.prefix_len();
        let family_max = match self.prefix {
            IpPrefix::V4(_) => Ipv4Prefix::MAX_PREFIX_LEN,
            IpPrefix::V6(_) => Ipv6Prefix::MAX_PREFIX_LEN,
        };
        let (lo, hi) = match (self.min_len, self.max_len) {
            (None, None) => (base_len, base_len),
            (Some(ge), None) => (if ge < base_len { base_len } else { ge }, family_max),
            (None, Some(le)) => (base_len, if le > family_max { family_max } else { le }),
            (Some(ge), Some(le)) => (
                if ge < base_len { base_len } else { ge },
                if le > family_max { family_max } else { le },
            ),
        };
        if lo <= hi { Some((lo, hi)) } else { None }
    }

    /// Returns `true` if concrete `candidate` satisfies this prefix-space constraint.
    pub const fn matches(self, candidate: IpPrefix) -> bool {
        let Some((lo, hi)) = self.effective_len_range() else {
            return false;
        };
        let cand_len = candidate.prefix_len();
        if cand_len < lo || cand_len > hi {
            return false;
        }
        match (candidate, self.prefix) {
            (IpPrefix::V4(c), IpPrefix::V4(b)) => b.canonical().contains(c.canonical().addr()),
            (IpPrefix::V6(c), IpPrefix::V6(b)) => b.canonical().contains(c.canonical().addr()),
            _ => false,
        }
    }
}

/// Symbolic constraints on an input or output BGP route announcement.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BgpRouteConstraints {
    /// Allowed prefix spaces (empty = unconstrained IPv4 `0.0.0.0/0` lengths `0..=32`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub prefixes: Vec<PrefixSpaceConstraint>,
    /// Optional allowed range for BGP `LOCAL_PREF`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_preference: Option<RangeInclusive<u32>>,
    /// Optional allowed range for BGP `MED` (metric).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub med: Option<RangeInclusive<u32>>,
    /// Optional allowed range for administrative route `tag`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tag: Option<RangeInclusive<u32>>,
    /// Optional set of allowed BGP `ORIGIN` values.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origins: Option<BTreeSet<BgpOrigin>>,
    /// BGP communities that MUST be present on the route.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub required_communities: BTreeSet<String>,
    /// BGP communities that MUST NOT be present on the route.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub forbidden_communities: BTreeSet<String>,
    /// Optional Cisco/EOS/Junos-style AS-path regex that MUST match.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub as_path_regex: Option<String>,
    /// Optional allowed range for BGP AS-path length.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub as_path_length: Option<RangeInclusive<u32>>,
}

impl BgpRouteConstraints {
    /// Creates unconstrained [`BgpRouteConstraints`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Appends a [`PrefixSpaceConstraint`].
    #[must_use]
    pub fn with_prefix(mut self, constraint: PrefixSpaceConstraint) -> Self {
        self.prefixes.push(constraint);
        self
    }

    /// Sets the allowed `local_preference` range.
    #[must_use]
    pub const fn with_local_preference(mut self, range: RangeInclusive<u32>) -> Self {
        self.local_preference = Some(range);
        self
    }

    /// Sets the allowed `med` range.
    #[must_use]
    pub const fn with_med(mut self, range: RangeInclusive<u32>) -> Self {
        self.med = Some(range);
        self
    }

    /// Sets the allowed `tag` range.
    #[must_use]
    pub const fn with_tag(mut self, range: RangeInclusive<u32>) -> Self {
        self.tag = Some(range);
        self
    }

    /// Sets the allowed [`BgpOrigin`] values.
    #[must_use]
    pub fn with_origins(mut self, origins: BTreeSet<BgpOrigin>) -> Self {
        self.origins = Some(origins);
        self
    }

    /// Marks `community` as required.
    #[must_use]
    pub fn with_required_community(mut self, community: impl Into<String>) -> Self {
        self.required_communities.insert(community.into());
        self
    }

    /// Marks `community` as forbidden.
    #[must_use]
    pub fn with_forbidden_community(mut self, community: impl Into<String>) -> Self {
        self.forbidden_communities.insert(community.into());
        self
    }

    /// Sets the required AS-path regex.
    #[must_use]
    pub fn with_as_path_regex(mut self, regex: impl Into<String>) -> Self {
        self.as_path_regex = Some(regex.into());
        self
    }

    /// Sets the allowed AS-path length range.
    #[must_use]
    pub const fn with_as_path_length(mut self, range: RangeInclusive<u32>) -> Self {
        self.as_path_length = Some(range);
        self
    }

    /// Returns `true` if concrete `route` satisfies every constraint in `self`.
    pub fn matches(&self, route: &SymbolicBgpRoute) -> bool {
        if !self.prefixes.is_empty() && !self.prefixes.iter().any(|c| c.matches(route.prefix)) {
            return false;
        }
        if let Some(lp) = &self.local_preference
            && !lp.contains(&route.local_preference)
        {
            return false;
        }
        if let Some(med) = &self.med
            && !med.contains(&route.med)
        {
            return false;
        }
        if let Some(tag) = &self.tag
            && !tag.contains(&route.tag)
        {
            return false;
        }
        if let Some(origins) = &self.origins
            && !origins.contains(&route.origin)
        {
            return false;
        }
        if !self
            .required_communities
            .iter()
            .all(|c| route.communities.contains(c))
        {
            return false;
        }
        if self
            .forbidden_communities
            .iter()
            .any(|c| route.communities.contains(c))
        {
            return false;
        }
        if let Some(regex) = &self.as_path_regex
            && !matches_as_path_regex(regex, &route.as_path)
        {
            return false;
        }
        if let Some(len_range) = &self.as_path_length {
            let len = u32::try_from(route.as_path.len()).unwrap_or(u32::MAX);
            if !len_range.contains(&len) {
                return false;
            }
        }
        true
    }
}

/// Concrete witness BGP route synthesized by the Minesweeper symbolic solver.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SymbolicBgpRoute {
    /// Destination prefix.
    pub prefix: IpPrefix,
    /// BGP local preference.
    pub local_preference: u32,
    /// BGP MED / metric.
    pub med: u32,
    /// Administrative route tag.
    pub tag: u32,
    /// BGP ORIGIN attribute.
    pub origin: BgpOrigin,
    /// Attached BGP communities.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub communities: BTreeSet<String>,
    /// BGP AS path (most recent AS first).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub as_path: Vec<u32>,
    /// Optional next-hop IP address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_hop: Option<IpAddr>,
}

impl SymbolicBgpRoute {
    /// Converts this witness route into a [`RoutePolicyContext`] for concrete evaluation.
    pub fn to_policy_context(&self) -> RoutePolicyContext {
        RoutePolicyContext {
            prefix: self.prefix,
            local_preference: self.local_preference,
            metric: self.med,
            as_path: self.as_path.clone(),
            communities: self.communities.clone(),
            next_hop: self.next_hop,
            origin: Some(self.origin),
            tag: Some(self.tag),
        }
    }

    /// Reconstructs a [`SymbolicBgpRoute`] from a post-evaluation [`RoutePolicyContext`].
    pub fn from_policy_context(
        ctx: &RoutePolicyContext,
        fallback_origin: BgpOrigin,
        fallback_tag: u32,
    ) -> Self {
        Self {
            prefix: ctx.prefix,
            local_preference: ctx.local_preference,
            med: ctx.metric,
            tag: ctx.tag.unwrap_or(fallback_tag),
            origin: ctx.origin.unwrap_or(fallback_origin),
            communities: ctx.communities.clone(),
            as_path: ctx.as_path.clone(),
            next_hop: ctx.next_hop,
        }
    }
}

/// Concrete witness returned by [`search_route_policy`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoutePolicyWitness {
    /// Name of the evaluated route policy.
    pub policy_name: String,
    /// Concrete input route satisfying the input constraints.
    pub input_route: SymbolicBgpRoute,
    /// Policy decision (`Permit` or `Deny`).
    pub action: RoutePolicyAction,
    /// Concrete transformed output route when `action == Permit`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_route: Option<SymbolicBgpRoute>,
    /// Human-readable attribute differences between input and output routes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub differences: Vec<String>,
}

/// Concrete divergence witness returned by [`compare_route_policies`] or
/// [`compare_peer_group_policies`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoutePolicyDiffWitness {
    /// First policy (or peer-group) identifier.
    pub policy_a: String,
    /// Second policy (or peer-group) identifier.
    pub policy_b: String,
    /// Concrete input route on which the two policies diverge.
    pub input_route: SymbolicBgpRoute,
    /// Decision of `policy_a`.
    pub action_a: RoutePolicyAction,
    /// Decision of `policy_b`.
    pub action_b: RoutePolicyAction,
    /// Transformed output route of `policy_a` when `action_a == Permit`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_a: Option<SymbolicBgpRoute>,
    /// Transformed output route of `policy_b` when `action_b == Permit`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_b: Option<SymbolicBgpRoute>,
    /// Human-readable summary of how the two policies diverge on `input_route`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub differences: Vec<String>,
}

/// Structured query for [`search_route_policy`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchRoutePolicyQuery {
    /// Name of the route policy to verify.
    pub policy_name: String,
    /// Symbolic constraints on the input BGP route.
    pub input: BgpRouteConstraints,
    /// Expected policy action (`Permit` or `Deny`).
    pub expected_action: RoutePolicyAction,
    /// Optional symbolic constraints on the output BGP route (relevant when `Permit`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output: Option<BgpRouteConstraints>,
    /// When `true` and `output` is `Some`, searches for a permitted route whose output
    /// **violates** at least one constraint in `output` (e.g. "find any permitted route
    /// whose output `local_preference` is NOT 200 or still carries `65000:666`").
    #[serde(default)]
    pub invert_output: bool,
}

impl SearchRoutePolicyQuery {
    /// Creates a new [`SearchRoutePolicyQuery`] for `policy_name`.
    pub fn new(
        policy_name: impl Into<String>,
        input: BgpRouteConstraints,
        expected_action: RoutePolicyAction,
    ) -> Self {
        Self {
            policy_name: policy_name.into(),
            input,
            expected_action,
            output: None,
            invert_output: false,
        }
    }

    /// Attaches output constraints that a permitted witness route must satisfy.
    #[must_use]
    pub fn with_output(mut self, output: BgpRouteConstraints) -> Self {
        self.output = Some(output);
        self.invert_output = false;
        self
    }

    /// Attaches output constraints that a permitted witness route must **violate**.
    #[must_use]
    pub fn with_violated_output(mut self, output: BgpRouteConstraints) -> Self {
        self.output = Some(output);
        self.invert_output = true;
        self
    }

    /// Executes this query against `config`.
    pub fn execute(&self, config: &NeutralConfig) -> Option<RoutePolicyWitness> {
        search_route_policy_impl(
            config,
            &self.policy_name,
            &self.input,
            self.expected_action,
            self.output.as_ref(),
            self.invert_output,
        )
    }
}

// ---------------------------------------------------------------------------
// Public Entry Points
// ---------------------------------------------------------------------------

/// Symbolically searches `policy_name` in `config` for a concrete BGP route
/// satisfying `input` that yields `expected_action` (and satisfies `output`,
/// if provided).
///
/// Returns `Some(RoutePolicyWitness)` verified via [`evaluate_route_policy_full`],
/// or `None` if no such route exists.
pub fn search_route_policy(
    config: &NeutralConfig,
    policy_name: &str,
    input: &BgpRouteConstraints,
    expected_action: RoutePolicyAction,
    output: Option<&BgpRouteConstraints>,
) -> Option<RoutePolicyWitness> {
    search_route_policy_impl(config, policy_name, input, expected_action, output, false)
}

/// Symbolically compares `policy_a` and `policy_b` over `input` in `config`.
///
/// Returns `None` if the two policies are proven semantically equivalent over
/// `input` (identical permit/deny decision and identical transformed attributes),
/// or `Some(RoutePolicyDiffWitness)` with a concrete, double-checked input route
/// on which they diverge.
pub fn compare_route_policies(
    config: &NeutralConfig,
    policy_a: &str,
    policy_b: &str,
    input: &BgpRouteConstraints,
) -> Option<RoutePolicyDiffWitness> {
    let eff_a = EffectivePolicy::from_name(policy_a);
    let eff_b = EffectivePolicy::from_name(policy_b);
    compare_effective_policies(config, &eff_a, &eff_b, policy_a, policy_b, input)
}

/// Symbolically compares the effective `direction` (`In` or `Out`) BGP route
/// policies attached to `peer_group_a` and `peer_group_b` in `config`.
///
/// Returns `None` if both peer groups have semantically equivalent effective
/// policies over all routes, or `Some(RoutePolicyDiffWitness)` showing a concrete
/// diverging route.
pub fn compare_peer_group_policies(
    config: &NeutralConfig,
    peer_group_a: &str,
    peer_group_b: &str,
    direction: RoutePolicyDirection,
) -> Option<RoutePolicyDiffWitness> {
    compare_peer_group_policies_with_input(
        config,
        peer_group_a,
        peer_group_b,
        direction,
        &BgpRouteConstraints::default(),
    )
}

/// Variant of [`compare_peer_group_policies`] restricted to symbolic `input` constraints.
pub fn compare_peer_group_policies_with_input(
    config: &NeutralConfig,
    peer_group_a: &str,
    peer_group_b: &str,
    direction: RoutePolicyDirection,
    input: &BgpRouteConstraints,
) -> Option<RoutePolicyDiffWitness> {
    let eff_a = resolve_peer_group_policy(config, peer_group_a, direction);
    let eff_b = resolve_peer_group_policy(config, peer_group_b, direction);
    let label_a = format!("{peer_group_a}({})", eff_a.display_name());
    let label_b = format!("{peer_group_b}({})", eff_b.display_name());
    compare_effective_policies(config, &eff_a, &eff_b, &label_a, &label_b, input)
}

// ---------------------------------------------------------------------------
// Effective Policy Abstraction (Single / Chain / Implicit Permit-All)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum EffectivePolicy {
    PermitAll,
    Single(String),
    Chain(Vec<String>),
}

impl EffectivePolicy {
    fn from_name(name: &str) -> Self {
        Self::Single(name.to_string())
    }

    fn display_name(&self) -> String {
        match self {
            Self::PermitAll => "<permit-all>".to_string(),
            Self::Single(name) => name.clone(),
            Self::Chain(names) => names.join(" -> "),
        }
    }

    fn evaluate(
        &self,
        config: &NeutralConfig,
        route: &SymbolicBgpRoute,
    ) -> (RoutePolicyAction, Option<SymbolicBgpRoute>) {
        match self {
            Self::PermitAll => (RoutePolicyAction::Permit, Some(route.clone())),
            Self::Single(name) => {
                let Some(policy) = config.route_policies.get(name) else {
                    return (RoutePolicyAction::Deny, None);
                };
                let mut ctx = route.to_policy_context();
                let permitted = evaluate_route_policy_full(
                    policy,
                    &mut ctx,
                    &config.prefix_lists,
                    &config.community_lists,
                    &config.as_path_lists,
                    &config.ipv4_acls,
                    &config.route_policies,
                );
                if permitted {
                    let out = SymbolicBgpRoute::from_policy_context(&ctx, route.origin, route.tag);
                    (RoutePolicyAction::Permit, Some(out))
                } else {
                    (RoutePolicyAction::Deny, None)
                }
            }
            Self::Chain(names) => {
                let mut ctx = route.to_policy_context();
                let permitted = evaluate_policy_chain(
                    names,
                    &mut ctx,
                    &config.prefix_lists,
                    &config.community_lists,
                    &config.as_path_lists,
                    &config.ipv4_acls,
                    &config.route_policies,
                );
                if permitted {
                    let out = SymbolicBgpRoute::from_policy_context(&ctx, route.origin, route.tag);
                    (RoutePolicyAction::Permit, Some(out))
                } else {
                    (RoutePolicyAction::Deny, None)
                }
            }
        }
    }
}

fn resolve_peer_group_policy(
    config: &NeutralConfig,
    peer_group_name: &str,
    direction: RoutePolicyDirection,
) -> EffectivePolicy {
    for bgp in &config.bgp_processes {
        if let Some(pg) = bgp.peer_groups.get(peer_group_name) {
            return match direction {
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
        }
    }
    EffectivePolicy::PermitAll
}

// ---------------------------------------------------------------------------
// Symbolic Execution State & Path Representation
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum CommunityOp {
    Set(Vec<String>),
    Delete(Vec<String>),
    Add(Vec<String>),
}

#[derive(Debug, Clone)]
struct CommunityGuard {
    ops_before: Vec<CommunityOp>,
    match_communities: Vec<String>,
    match_not_communities: Vec<String>,
    expected: bool,
}

#[derive(Debug, Clone)]
struct AsPathGuard {
    prepend_before: Vec<u32>,
    match_as_path_lists: Vec<String>,
    match_as_path_regex: Option<String>,
    match_not_as_path_regex: Option<String>,
    match_as_path_length_ge: Option<u32>,
    match_as_path_length_le: Option<u32>,
    expected: bool,
}

#[derive(Debug, Clone, Default)]
struct SymbolicPathState {
    comm_guards: Vec<CommunityGuard>,
    as_guards: Vec<AsPathGuard>,
    comm_ops: Vec<CommunityOp>,
    prepended: Vec<u32>,
    set_local_preference: Option<u32>,
    set_metric: Option<u32>,
    set_tag: Option<u32>,
    set_origin: Option<BgpOrigin>,
    set_next_hop: Option<IpAddr>,
}

impl SymbolicPathState {
    fn apply_mutations(&mut self, stmt: &RoutePolicyStatement) {
        if let Some(lp) = stmt.set_local_preference {
            self.set_local_preference = Some(lp);
        }
        if let Some(med) = stmt.set_metric {
            self.set_metric = Some(med);
        }
        if let Some(nh) = stmt.set_next_hop {
            self.set_next_hop = Some(nh);
        }
        if !stmt.set_as_path_prepend.is_empty() {
            let mut next = stmt.set_as_path_prepend.clone();
            next.extend(self.prepended.iter().copied());
            self.prepended = next;
        }
        if !stmt.set_communities.is_empty() {
            self.comm_ops
                .push(CommunityOp::Set(stmt.set_communities.clone()));
        }
        if !stmt.delete_communities.is_empty() {
            self.comm_ops
                .push(CommunityOp::Delete(stmt.delete_communities.clone()));
        }
        if !stmt.add_communities.is_empty() {
            self.comm_ops
                .push(CommunityOp::Add(stmt.add_communities.clone()));
        }
        if let Some(origin) = stmt.set_origin {
            self.set_origin = Some(origin);
        }
        if let Some(tag) = stmt.set_tag {
            self.set_tag = Some(tag);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SymbolicOutcome {
    Permit,
    Deny,
    Fallthrough,
}

#[derive(Debug, Clone)]
struct TerminalPath {
    outcome: SymbolicOutcome,
    state: SymbolicPathState,
}

impl TerminalPath {
    const fn action(&self) -> RoutePolicyAction {
        match self.outcome {
            SymbolicOutcome::Permit => RoutePolicyAction::Permit,
            SymbolicOutcome::Deny | SymbolicOutcome::Fallthrough => RoutePolicyAction::Deny,
        }
    }
}

// ---------------------------------------------------------------------------
// Policy Reference Collector
// ---------------------------------------------------------------------------

#[derive(Debug, Default)]
struct PolicyRefs {
    prefix_lists: BTreeSet<String>,
    acls: BTreeSet<String>,
    community_atoms: BTreeSet<String>,
    as_numbers: BTreeSet<u32>,
    regex_patterns: Vec<String>,
}

fn collect_effective_refs(config: &NeutralConfig, eff: &EffectivePolicy, refs: &mut PolicyRefs) {
    let mut visited = BTreeSet::new();
    match eff {
        EffectivePolicy::PermitAll => {}
        EffectivePolicy::Single(name) => collect_policy_refs(config, name, &mut visited, refs),
        EffectivePolicy::Chain(names) => {
            for name in names {
                collect_policy_refs(config, name, &mut visited, refs);
            }
        }
    }
}

fn collect_policy_refs(
    config: &NeutralConfig,
    policy_name: &str,
    visited: &mut BTreeSet<String>,
    refs: &mut PolicyRefs,
) {
    if !visited.insert(policy_name.to_string()) {
        return;
    }
    let Some(policy) = config.route_policies.get(policy_name) else {
        return;
    };
    for stmt in &policy.statements {
        for pl in &stmt.match_prefix_lists {
            refs.prefix_lists.insert(pl.clone());
        }
        for pl in &stmt.match_not_prefix_lists {
            refs.prefix_lists.insert(pl.clone());
        }
        for acl in &stmt.match_acls {
            refs.acls.insert(acl.clone());
            if config.prefix_lists.contains_key(acl) {
                refs.prefix_lists.insert(acl.clone());
            }
        }
        collect_community_refs(config, stmt, refs);
        collect_as_path_refs(config, stmt, refs);
        if let Some(callee) = &stmt.call_policy {
            collect_policy_refs(config, callee, visited, refs);
        }
    }
}

fn collect_community_refs(
    config: &NeutralConfig,
    stmt: &RoutePolicyStatement,
    refs: &mut PolicyRefs,
) {
    let names = stmt
        .match_communities
        .iter()
        .chain(&stmt.match_not_communities)
        .chain(&stmt.delete_communities);
    for name in names {
        if let Some(cl) = config.community_lists.get(name) {
            extract_community_list_atoms(cl, &mut refs.community_atoms);
        } else {
            refs.community_atoms.insert(name.clone());
        }
    }
    for c in stmt.set_communities.iter().chain(&stmt.add_communities) {
        refs.community_atoms.insert(c.clone());
    }
}

fn extract_community_list_atoms(cl: &CommunityList, out: &mut BTreeSet<String>) {
    for entry in &cl.entries {
        if cl.expanded {
            let pattern = entry.communities.join(" ");
            for token in extract_community_tokens_from_regex(&pattern) {
                out.insert(token);
            }
        } else {
            for c in &entry.communities {
                out.insert(c.clone());
            }
        }
    }
}

fn extract_community_tokens_from_regex(pattern: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let bytes = pattern.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() {
            let start = i;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            if i < bytes.len() && bytes[i] == b':' {
                let colon = i;
                i += 1;
                let val_start = i;
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                }
                if i > val_start {
                    tokens.push(pattern[start..i].to_string());
                } else {
                    // e.g. `65001:.*` or `65001:[0-9]+` -> synthesize `65001:100` and `65001:0`
                    let asn = &pattern[start..colon];
                    tokens.push(format!("{asn}:100"));
                    tokens.push(format!("{asn}:0"));
                }
            }
        } else {
            i += 1;
        }
    }
    tokens
}

fn collect_as_path_refs(
    config: &NeutralConfig,
    stmt: &RoutePolicyStatement,
    refs: &mut PolicyRefs,
) {
    for ap_name in &stmt.match_as_path_lists {
        if let Some(ap) = config.as_path_lists.get(ap_name) {
            for entry in &ap.entries {
                refs.regex_patterns.push(entry.regex.clone());
                extract_asns_from_regex(&entry.regex, &mut refs.as_numbers);
            }
        }
    }
    if let Some(re) = &stmt.match_as_path_regex {
        refs.regex_patterns.push(re.clone());
        extract_asns_from_regex(re, &mut refs.as_numbers);
    }
    if let Some(re) = &stmt.match_not_as_path_regex {
        refs.regex_patterns.push(re.clone());
        extract_asns_from_regex(re, &mut refs.as_numbers);
    }
    for &asn in &stmt.set_as_path_prepend {
        refs.as_numbers.insert(asn);
    }
}

fn extract_asns_from_regex(pattern: &str, out: &mut BTreeSet<u32>) {
    let bytes = pattern.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() {
            let start = i;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            if let Ok(asn) = pattern[start..i].parse::<u32>() {
                out.insert(asn);
            }
        } else {
            i += 1;
        }
    }
}

// ---------------------------------------------------------------------------
// Domain 1: Exact Atomic Prefix-Space Partitioning (IPv4 & IPv6)
// ---------------------------------------------------------------------------

fn collect_atomic_prefixes(
    config: &NeutralConfig,
    refs: &PolicyRefs,
    input: &BgpRouteConstraints,
    output: Option<&BgpRouteConstraints>,
) -> Vec<IpPrefix> {
    let effective_input_prefixes: Vec<PrefixSpaceConstraint> = if input.prefixes.is_empty() {
        vec![PrefixSpaceConstraint::any_v4()]
    } else {
        input.prefixes.clone()
    };

    let has_v4 = effective_input_prefixes
        .iter()
        .any(|c| matches!(c.prefix, IpPrefix::V4(_)));
    let has_v6 = effective_input_prefixes
        .iter()
        .any(|c| matches!(c.prefix, IpPrefix::V6(_)));

    let mut raw_candidates = Vec::new();
    if has_v4 {
        raw_candidates.extend(atomic_v4_prefixes(
            config,
            refs,
            &effective_input_prefixes,
            output,
        ));
    }
    if has_v6 {
        raw_candidates.extend(atomic_v6_prefixes(
            config,
            refs,
            &effective_input_prefixes,
            output,
        ));
    }

    dedup_prefixes_by_signature(config, refs, output, raw_candidates)
}

fn collect_v4_boundaries(
    config: &NeutralConfig,
    refs: &PolicyRefs,
    input_prefixes: &[PrefixSpaceConstraint],
    output: Option<&BgpRouteConstraints>,
) -> Vec<u64> {
    let mut boundaries: BTreeSet<u64> = BTreeSet::from([0u64, u64::from(u32::MAX) + 1]);
    let mut add = |p: Ipv4Prefix| {
        boundaries.insert(u64::from(p.network().to_bits()));
        boundaries.insert(u64::from(p.broadcast().to_bits()) + 1);
    };
    for c in input_prefixes {
        if let IpPrefix::V4(v4) = c.prefix {
            add(v4);
        }
    }
    if let Some(out) = output {
        for c in &out.prefixes {
            if let IpPrefix::V4(v4) = c.prefix {
                add(v4);
            }
        }
    }
    for pl in refs
        .prefix_lists
        .iter()
        .filter_map(|n| config.prefix_lists.get(n))
    {
        for entry in &pl.entries {
            if let IpPrefix::V4(v4) = entry.prefix {
                add(v4);
            }
        }
    }
    for acl in refs.acls.iter().filter_map(|n| config.ipv4_acls.get(n)) {
        for line in &acl.lines {
            if let Some(sp) = line.src_prefix {
                add(sp);
            }
        }
    }
    boundaries.into_iter().collect()
}

fn atomic_v4_prefixes(
    config: &NeutralConfig,
    refs: &PolicyRefs,
    input_prefixes: &[PrefixSpaceConstraint],
    output: Option<&BgpRouteConstraints>,
) -> Vec<IpPrefix> {
    let pts = collect_v4_boundaries(config, refs, input_prefixes, output);
    let mut result = Vec::new();
    for win in pts.windows(2) {
        let lo = win[0];
        let hi = win[1] - 1;
        for len in 0..=Ipv4Prefix::MAX_PREFIX_LEN {
            let step: u64 = 1u64 << (Ipv4Prefix::MAX_PREFIX_LEN - len);
            let rem = lo % step;
            let aligned = if rem == 0 { lo } else { lo + (step - rem) };
            if aligned <= hi
                && let Ok(bits) = u32::try_from(aligned)
                && let Ok(v4) = Ipv4Prefix::new(Ipv4Addr::from_bits(bits), len)
            {
                let ip_prefix = IpPrefix::V4(v4);
                if input_prefixes.iter().any(|c| c.matches(ip_prefix)) {
                    result.push(ip_prefix);
                }
            }
        }
    }
    result
}

fn collect_v6_intervals(
    config: &NeutralConfig,
    refs: &PolicyRefs,
    input_prefixes: &[PrefixSpaceConstraint],
    output: Option<&BgpRouteConstraints>,
) -> Vec<(u128, u128)> {
    let mut starts: BTreeSet<u128> = BTreeSet::from([0u128]);
    let mut add = |p: Ipv6Prefix| {
        let lo = p.network().to_bits();
        let hi = lo | !p.mask_bits();
        starts.insert(lo);
        if let Some(next) = hi.checked_add(1) {
            starts.insert(next);
        }
    };
    for c in input_prefixes {
        if let IpPrefix::V6(v6) = c.prefix {
            add(v6);
        }
    }
    if let Some(out) = output {
        for c in &out.prefixes {
            if let IpPrefix::V6(v6) = c.prefix {
                add(v6);
            }
        }
    }
    for pl in refs
        .prefix_lists
        .iter()
        .filter_map(|n| config.prefix_lists.get(n))
    {
        for entry in &pl.entries {
            if let IpPrefix::V6(v6) = entry.prefix {
                add(v6);
            }
        }
    }

    let pts: Vec<u128> = starts.into_iter().collect();
    pts.iter()
        .enumerate()
        .map(|(idx, &lo)| {
            let hi = pts.get(idx + 1).map_or(u128::MAX, |&next| next - 1);
            (lo, hi)
        })
        .collect()
}

fn atomic_v6_prefixes(
    config: &NeutralConfig,
    refs: &PolicyRefs,
    input_prefixes: &[PrefixSpaceConstraint],
    output: Option<&BgpRouteConstraints>,
) -> Vec<IpPrefix> {
    let intervals = collect_v6_intervals(config, refs, input_prefixes, output);
    let mut result = Vec::new();
    for (lo, hi) in intervals {
        for len in 0..=Ipv6Prefix::MAX_PREFIX_LEN {
            let aligned_opt = align_v6_interval(lo, len);
            if let Some(aligned) = aligned_opt
                && aligned <= hi
                && let Ok(v6) = Ipv6Prefix::new(Ipv6Addr::from_bits(aligned), len)
            {
                let ip_prefix = IpPrefix::V6(v6);
                if input_prefixes.iter().any(|c| c.matches(ip_prefix)) {
                    result.push(ip_prefix);
                }
            }
        }
    }
    result
}

const fn align_v6_interval(lo: u128, len: u8) -> Option<u128> {
    if len == 0 {
        return if lo == 0 { Some(0) } else { None };
    }
    let step: u128 = 1u128 << (Ipv6Prefix::MAX_PREFIX_LEN - len);
    let rem = lo % step;
    if rem == 0 {
        Some(lo)
    } else {
        lo.checked_add(step - rem)
    }
}

fn dedup_prefixes_by_signature(
    config: &NeutralConfig,
    refs: &PolicyRefs,
    output: Option<&BgpRouteConstraints>,
    candidates: Vec<IpPrefix>,
) -> Vec<IpPrefix> {
    let pl_names: Vec<&String> = refs.prefix_lists.iter().collect();
    let acl_names: Vec<&String> = refs.acls.iter().collect();

    let mut seen: BTreeSet<Vec<bool>> = BTreeSet::new();
    let mut unique_prefixes = Vec::new();

    for cand in candidates {
        let mut sig = Vec::with_capacity(pl_names.len() + acl_names.len() + 1);
        for name in &pl_names {
            let m = config
                .prefix_lists
                .get(*name)
                .is_some_and(|pl| prefix_list_matches(pl, cand));
            sig.push(m);
        }
        for name in &acl_names {
            let m = if let Some(acl) = config.ipv4_acls.get(*name)
                && matches!(cand, IpPrefix::V4(_))
            {
                acl_matches_route_prefix(acl, cand)
            } else if let Some(acl6) = config.ipv6_acls.get(*name)
                && matches!(cand, IpPrefix::V6(_))
            {
                ipv6_acl_matches_route_prefix(acl6, cand)
            } else if let Some(pl) = config.prefix_lists.get(*name) {
                prefix_list_matches(pl, cand)
            } else {
                false
            };
            sig.push(m);
        }
        if let Some(out) = output
            && !out.prefixes.is_empty()
        {
            sig.push(out.prefixes.iter().any(|c| c.matches(cand)));
        }
        if seen.insert(sig) {
            unique_prefixes.push(cand);
        }
    }
    unique_prefixes
}

// ---------------------------------------------------------------------------
// Symbolic Path Enumeration for a Fixed Prefix Equivalence Class
// ---------------------------------------------------------------------------

fn prefix_predicates_match(
    stmt: &RoutePolicyStatement,
    prefix: IpPrefix,
    prefix_lists: &BTreeMap<String, PrefixList>,
    ipv4_acls: &BTreeMap<String, IpAccessList>,
    ipv6_acls: &BTreeMap<String, Ipv6AccessList>,
) -> bool {
    if !stmt.match_prefix_lists.is_empty()
        && !stmt.match_prefix_lists.iter().any(|name| {
            prefix_lists
                .get(name)
                .is_some_and(|pl| prefix_list_matches(pl, prefix))
        })
    {
        return false;
    }
    if !stmt.match_not_prefix_lists.is_empty()
        && stmt.match_not_prefix_lists.iter().any(|name| {
            prefix_lists
                .get(name)
                .is_some_and(|pl| prefix_list_matches(pl, prefix))
        })
    {
        return false;
    }
    if !stmt.match_acls.is_empty()
        && !stmt.match_acls.iter().any(|name| {
            if let Some(acl) = ipv4_acls.get(name)
                && matches!(prefix, IpPrefix::V4(_))
            {
                acl_matches_route_prefix(acl, prefix)
            } else if let Some(acl6) = ipv6_acls.get(name)
                && matches!(prefix, IpPrefix::V6(_))
            {
                ipv6_acl_matches_route_prefix(acl6, prefix)
            } else if let Some(pl) = prefix_lists.get(name) {
                prefix_list_matches(pl, prefix)
            } else {
                false
            }
        })
    {
        return false;
    }
    true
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

fn push_stmt_guards(state: &mut SymbolicPathState, stmt: &RoutePolicyStatement, expected: bool) {
    if stmt_has_community_predicates(stmt) {
        state.comm_guards.push(CommunityGuard {
            ops_before: state.comm_ops.clone(),
            match_communities: stmt.match_communities.clone(),
            match_not_communities: stmt.match_not_communities.clone(),
            expected,
        });
    }
    if stmt_has_as_path_predicates(stmt) {
        state.as_guards.push(AsPathGuard {
            prepend_before: state.prepended.clone(),
            match_as_path_lists: stmt.match_as_path_lists.clone(),
            match_as_path_regex: stmt.match_as_path_regex.clone(),
            match_not_as_path_regex: stmt.match_not_as_path_regex.clone(),
            match_as_path_length_ge: stmt.match_as_path_length_ge,
            match_as_path_length_le: stmt.match_as_path_length_le,
            expected,
        });
    }
}

fn enumerate_effective_paths(
    config: &NeutralConfig,
    eff: &EffectivePolicy,
    prefix: IpPrefix,
) -> Vec<TerminalPath> {
    match eff {
        EffectivePolicy::PermitAll => vec![TerminalPath {
            outcome: SymbolicOutcome::Permit,
            state: SymbolicPathState::default(),
        }],
        EffectivePolicy::Single(name) => {
            let Some(policy) = config.route_policies.get(name) else {
                return vec![TerminalPath {
                    outcome: SymbolicOutcome::Deny,
                    state: SymbolicPathState::default(),
                }];
            };
            let mut out = Vec::new();
            explore_policy(
                config,
                policy,
                prefix,
                0,
                0,
                false,
                0,
                SymbolicPathState::default(),
                &mut out,
            );
            out
        }
        EffectivePolicy::Chain(names) => {
            let mut active = vec![SymbolicPathState::default()];
            let mut finished = Vec::new();
            for name in names {
                let Some(policy) = config.route_policies.get(name) else {
                    for st in active {
                        finished.push(TerminalPath {
                            outcome: SymbolicOutcome::Deny,
                            state: st,
                        });
                    }
                    return finished;
                };
                let mut next_active = Vec::new();
                for st in active {
                    let mut paths = Vec::new();
                    explore_policy(config, policy, prefix, 0, 0, false, 0, st, &mut paths);
                    for p in paths {
                        match p.outcome {
                            SymbolicOutcome::Fallthrough => next_active.push(p.state),
                            SymbolicOutcome::Permit | SymbolicOutcome::Deny => finished.push(p),
                        }
                    }
                }
                active = next_active;
                if active.is_empty() {
                    break;
                }
            }
            for st in active {
                finished.push(TerminalPath {
                    outcome: SymbolicOutcome::Deny,
                    state: st,
                });
            }
            finished
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn explore_policy(
    config: &NeutralConfig,
    policy: &RoutePolicy,
    prefix: IpPrefix,
    idx: usize,
    steps: usize,
    matched_permit: bool,
    depth: usize,
    state: SymbolicPathState,
    out: &mut Vec<TerminalPath>,
) {
    if depth >= MAX_POLICY_CALL_DEPTH {
        out.push(TerminalPath {
            outcome: SymbolicOutcome::Deny,
            state,
        });
        return;
    }
    let max_steps = policy.statements.len().saturating_add(1);
    if idx >= policy.statements.len() || steps >= max_steps {
        let outcome = if matched_permit {
            SymbolicOutcome::Permit
        } else {
            SymbolicOutcome::Fallthrough
        };
        out.push(TerminalPath { outcome, state });
        return;
    }

    let stmt = &policy.statements[idx];
    if !prefix_predicates_match(
        stmt,
        prefix,
        &config.prefix_lists,
        &config.ipv4_acls,
        &config.ipv6_acls,
    ) {
        explore_policy(
            config,
            policy,
            prefix,
            idx + 1,
            steps + 1,
            matched_permit,
            depth,
            state,
            out,
        );
        return;
    }

    // Branch 1: Statement matches.
    {
        let mut match_state = state.clone();
        push_stmt_guards(&mut match_state, stmt, true);
        explore_matched_statement(
            config,
            policy,
            stmt,
            prefix,
            idx,
            steps,
            depth,
            match_state,
            out,
        );
    }

    // Branch 2: Statement does NOT match (only possible if comm or AS-path predicates exist).
    explore_unmatched_statement(
        config,
        policy,
        stmt,
        prefix,
        idx,
        steps,
        matched_permit,
        depth,
        state,
        out,
    );
}

#[allow(clippy::too_many_arguments)]
fn explore_unmatched_statement(
    config: &NeutralConfig,
    policy: &RoutePolicy,
    stmt: &RoutePolicyStatement,
    prefix: IpPrefix,
    idx: usize,
    steps: usize,
    matched_permit: bool,
    depth: usize,
    state: SymbolicPathState,
    out: &mut Vec<TerminalPath>,
) {
    let has_comm = stmt_has_community_predicates(stmt);
    let has_as = stmt_has_as_path_predicates(stmt);

    if has_comm && has_as {
        let mut fail_comm = state.clone();
        fail_comm.comm_guards.push(CommunityGuard {
            ops_before: fail_comm.comm_ops.clone(),
            match_communities: stmt.match_communities.clone(),
            match_not_communities: stmt.match_not_communities.clone(),
            expected: false,
        });
        explore_policy(
            config,
            policy,
            prefix,
            idx + 1,
            steps + 1,
            matched_permit,
            depth,
            fail_comm,
            out,
        );

        let mut fail_as = state;
        fail_as.comm_guards.push(CommunityGuard {
            ops_before: fail_as.comm_ops.clone(),
            match_communities: stmt.match_communities.clone(),
            match_not_communities: stmt.match_not_communities.clone(),
            expected: true,
        });
        fail_as.as_guards.push(AsPathGuard {
            prepend_before: fail_as.prepended.clone(),
            match_as_path_lists: stmt.match_as_path_lists.clone(),
            match_as_path_regex: stmt.match_as_path_regex.clone(),
            match_not_as_path_regex: stmt.match_not_as_path_regex.clone(),
            match_as_path_length_ge: stmt.match_as_path_length_ge,
            match_as_path_length_le: stmt.match_as_path_length_le,
            expected: false,
        });
        explore_policy(
            config,
            policy,
            prefix,
            idx + 1,
            steps + 1,
            matched_permit,
            depth,
            fail_as,
            out,
        );
    } else if has_comm || has_as {
        let mut skip_state = state;
        push_stmt_guards(&mut skip_state, stmt, false);
        explore_policy(
            config,
            policy,
            prefix,
            idx + 1,
            steps + 1,
            matched_permit,
            depth,
            skip_state,
            out,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn explore_matched_statement(
    config: &NeutralConfig,
    policy: &RoutePolicy,
    stmt: &RoutePolicyStatement,
    prefix: IpPrefix,
    idx: usize,
    steps: usize,
    depth: usize,
    mut state: SymbolicPathState,
    out: &mut Vec<TerminalPath>,
) {
    if stmt.action == RoutePolicyAction::Deny {
        out.push(TerminalPath {
            outcome: SymbolicOutcome::Deny,
            state,
        });
        return;
    }

    state.apply_mutations(stmt);

    let post_call_states: Vec<SymbolicPathState> = if let Some(callee_name) = &stmt.call_policy {
        let Some(callee) = config.route_policies.get(callee_name) else {
            out.push(TerminalPath {
                outcome: SymbolicOutcome::Deny,
                state,
            });
            return;
        };
        let mut callee_paths = Vec::new();
        explore_policy(
            config,
            callee,
            prefix,
            0,
            0,
            false,
            depth + 1,
            state,
            &mut callee_paths,
        );
        let mut permitted_states = Vec::new();
        for cp in callee_paths {
            if cp.outcome == SymbolicOutcome::Permit {
                permitted_states.push(cp.state);
            } else {
                out.push(TerminalPath {
                    outcome: SymbolicOutcome::Deny,
                    state: cp.state,
                });
            }
        }
        permitted_states
    } else {
        vec![state]
    };

    for st in post_call_states {
        if let Some(target_seq) = stmt.continue_seq {
            let next_idx = resolve_continue_target(policy, idx, target_seq);
            if let Some(next) = next_idx {
                explore_policy(
                    config,
                    policy,
                    prefix,
                    next,
                    steps + 1,
                    true,
                    depth,
                    st,
                    out,
                );
            } else {
                out.push(TerminalPath {
                    outcome: SymbolicOutcome::Permit,
                    state: st,
                });
            }
        } else {
            out.push(TerminalPath {
                outcome: SymbolicOutcome::Permit,
                state: st,
            });
        }
    }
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

// ---------------------------------------------------------------------------
// Domain 2: Community Constraint Solver
// ---------------------------------------------------------------------------

fn apply_community_ops(
    initial: &BTreeSet<String>,
    ops: &[CommunityOp],
    community_lists: &BTreeMap<String, CommunityList>,
) -> BTreeSet<String> {
    let mut current = initial.clone();
    for op in ops {
        match op {
            CommunityOp::Set(set_comms) => {
                current = set_comms.iter().cloned().collect();
            }
            CommunityOp::Delete(del_comms) => {
                for del in del_comms {
                    if let Some(cl) = community_lists.get(del) {
                        current.retain(|c| !cl.matches(&BTreeSet::from([c.clone()])));
                    } else {
                        current.remove(del);
                    }
                }
            }
            CommunityOp::Add(add_comms) => {
                for c in add_comms {
                    current.insert(c.clone());
                }
            }
        }
    }
    current
}

fn eval_community_guard(
    initial: &BTreeSet<String>,
    guard: &CommunityGuard,
    community_lists: &BTreeMap<String, CommunityList>,
) -> bool {
    let current = apply_community_ops(initial, &guard.ops_before, community_lists);
    let pos_ok = guard.match_communities.is_empty()
        || guard.match_communities.iter().any(|name| {
            community_lists
                .get(name)
                .map_or_else(|| current.contains(name), |cl| cl.matches(&current))
        });
    let neg_ok = guard.match_not_communities.is_empty()
        || !guard.match_not_communities.iter().any(|name| {
            community_lists
                .get(name)
                .map_or_else(|| current.contains(name), |cl| cl.matches(&current))
        });
    (pos_ok && neg_ok) == guard.expected
}

fn fresh_sentinel_community(existing: &BTreeSet<String>) -> String {
    for n in 65500u32..65535 {
        let cand = format!("65534:{n}");
        if !existing.contains(&cand) {
            return cand;
        }
    }
    "65534:65535".to_string()
}

fn build_community_universe(
    refs: &PolicyRefs,
    input: &BgpRouteConstraints,
    output: Option<&BgpRouteConstraints>,
    include_sentinel: bool,
) -> Vec<String> {
    let mut all = refs.community_atoms.clone();
    all.extend(input.required_communities.iter().cloned());
    all.extend(input.forbidden_communities.iter().cloned());
    if let Some(out) = output {
        all.extend(out.required_communities.iter().cloned());
        all.extend(out.forbidden_communities.iter().cloned());
    }
    if include_sentinel {
        all.insert(fresh_sentinel_community(&all));
    }
    all.into_iter().collect()
}

fn solve_communities(
    config: &NeutralConfig,
    guards: &[&CommunityGuard],
    universe: &[String],
    input: &BgpRouteConstraints,
    extra_check: impl Fn(&BTreeSet<String>) -> bool,
) -> Option<BTreeSet<String>> {
    if !input
        .required_communities
        .is_disjoint(&input.forbidden_communities)
    {
        return None;
    }

    let free: Vec<&String> = universe
        .iter()
        .filter(|c| {
            !input.required_communities.contains(*c) && !input.forbidden_communities.contains(*c)
        })
        .take(MAX_EXACT_COMMUNITY_ATOMS)
        .collect();

    let mut candidate = input.required_communities.clone();
    let total = 1usize << free.len();
    for mask in 0..total {
        candidate.clear();
        candidate.extend(input.required_communities.iter().cloned());
        for (bit, atom) in free.iter().enumerate() {
            if (mask & (1usize << bit)) != 0 {
                candidate.insert((*atom).clone());
            }
        }
        if guards
            .iter()
            .all(|g| eval_community_guard(&candidate, g, &config.community_lists))
            && extra_check(&candidate)
        {
            return Some(candidate);
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Domain 3: AS-Path Constraint Solver
// ---------------------------------------------------------------------------

fn eval_as_path_guard(initial: &[u32], guard: &AsPathGuard, config: &NeutralConfig) -> bool {
    let mut current = guard.prepend_before.clone();
    current.extend_from_slice(initial);

    let list_ok = guard.match_as_path_lists.is_empty()
        || guard.match_as_path_lists.iter().any(|name| {
            config
                .as_path_lists
                .get(name)
                .is_some_and(|ap| ap.matches(&current))
        });
    let re_ok = guard
        .match_as_path_regex
        .as_deref()
        .is_none_or(|re| matches_as_path_regex(re, &current));
    let not_re_ok = guard
        .match_not_as_path_regex
        .as_deref()
        .is_none_or(|re| !matches_as_path_regex(re, &current));
    let cur_len = u32::try_from(current.len()).unwrap_or(u32::MAX);
    let ge_ok = guard
        .match_as_path_length_ge
        .is_none_or(|min| cur_len >= min);
    let le_ok = guard
        .match_as_path_length_le
        .is_none_or(|max| cur_len <= max);

    (list_ok && re_ok && not_re_ok && ge_ok && le_ok) == guard.expected
}

fn compute_as_path_length_bounds(
    guards: &[&AsPathGuard],
    input: &BgpRouteConstraints,
    output_len: Option<(&RangeInclusive<u32>, usize)>,
) -> Option<(usize, usize)> {
    let mut min_len: u32 = input.as_path_length.as_ref().map_or(0, |r| *r.start());
    let mut max_len: u32 = input.as_path_length.as_ref().map_or(u32::MAX, |r| *r.end());

    for g in guards {
        if g.expected {
            let prep = u32::try_from(g.prepend_before.len()).unwrap_or(u32::MAX);
            if let Some(ge) = g.match_as_path_length_ge {
                min_len = min_len.max(ge.saturating_sub(prep));
            }
            if let Some(le) = g.match_as_path_length_le {
                if le < prep {
                    return None;
                }
                max_len = max_len.min(le - prep);
            }
        }
    }

    if let Some((out_range, total_prep)) = output_len {
        let prep = u32::try_from(total_prep).unwrap_or(u32::MAX);
        min_len = min_len.max(out_range.start().saturating_sub(prep));
        if *out_range.end() < prep {
            return None;
        }
        max_len = max_len.min(out_range.end() - prep);
    }

    if min_len > max_len {
        return None;
    }

    let lo = usize::try_from(min_len).unwrap_or(usize::MAX);
    let hi = usize::try_from(max_len).unwrap_or(usize::MAX);
    Some((lo, hi))
}

fn fresh_asns(existing: &BTreeSet<u32>) -> [u32; 2] {
    let mut out = [65500u32, 65501u32];
    let mut found = 0usize;
    for cand in 65500u32..65535 {
        if !existing.contains(&cand) {
            out[found] = cand;
            found += 1;
            if found == 2 {
                break;
            }
        }
    }
    out
}

fn build_as_path_candidates(
    refs: &PolicyRefs,
    input: &BgpRouteConstraints,
    output: Option<&BgpRouteConstraints>,
    min_len: usize,
    max_len: usize,
) -> Vec<Vec<u32>> {
    let mut asn_set = refs.as_numbers.clone();
    if let Some(re) = &input.as_path_regex {
        extract_asns_from_regex(re, &mut asn_set);
    }
    if let Some(out) = output
        && let Some(re) = &out.as_path_regex
    {
        extract_asns_from_regex(re, &mut asn_set);
    }
    let [fresh1, fresh2] = fresh_asns(&asn_set);

    let mut alphabet: Vec<u32> = asn_set.into_iter().take(12).collect();
    alphabet.push(fresh1);
    alphabet.push(fresh2);

    let mut candidates: Vec<Vec<u32>> = Vec::new();
    if min_len == 0 {
        candidates.push(Vec::new());
    }
    append_regex_as_path_candidates(
        refs,
        input,
        output,
        fresh1,
        min_len,
        max_len,
        &mut candidates,
    );
    append_short_as_path_candidates(&alphabet, min_len, max_len, &mut candidates);
    append_target_len_as_path_candidates(&alphabet, fresh1, min_len, max_len, &mut candidates);
    candidates
}

fn append_regex_as_path_candidates(
    refs: &PolicyRefs,
    input: &BgpRouteConstraints,
    output: Option<&BgpRouteConstraints>,
    fresh: u32,
    min_len: usize,
    max_len: usize,
    out_cands: &mut Vec<Vec<u32>>,
) {
    let mut all_patterns = refs.regex_patterns.clone();
    if let Some(re) = &input.as_path_regex {
        all_patterns.push(re.clone());
    }
    if let Some(out) = output
        && let Some(re) = &out.as_path_regex
    {
        all_patterns.push(re.clone());
    }
    for pat in &all_patterns {
        let seq = extract_asn_sequence(pat);
        if seq.is_empty() {
            continue;
        }
        if seq.len() >= min_len && seq.len() <= max_len {
            out_cands.push(seq.clone());
        }
        if seq.len() < min_len && min_len <= 16 && min_len <= max_len {
            let mut right_pad = seq.clone();
            right_pad.resize(min_len, fresh);
            out_cands.push(right_pad);

            let mut left_pad = vec![fresh; min_len - seq.len()];
            left_pad.extend_from_slice(&seq);
            out_cands.push(left_pad);
        }
    }
}

fn append_short_as_path_candidates(
    alphabet: &[u32],
    min_len: usize,
    max_len: usize,
    out_cands: &mut Vec<Vec<u32>>,
) {
    if min_len <= 1 && max_len >= 1 {
        for &a in alphabet {
            out_cands.push(vec![a]);
        }
    }
    if min_len <= 2 && max_len >= 2 {
        for &a in alphabet {
            for &b in alphabet {
                out_cands.push(vec![a, b]);
            }
        }
    }
    if min_len <= 3 && max_len >= 3 {
        let small: Vec<u32> = alphabet.iter().copied().take(6).collect();
        for &a in &small {
            for &b in &small {
                for &c in &small {
                    out_cands.push(vec![a, b, c]);
                }
            }
        }
    }
}

fn append_target_len_as_path_candidates(
    alphabet: &[u32],
    fresh: u32,
    min_len: usize,
    max_len: usize,
    out_cands: &mut Vec<Vec<u32>>,
) {
    let mut target_lens = BTreeSet::new();
    if min_len > 0 && min_len <= 32 {
        target_lens.insert(min_len);
    }
    if min_len.saturating_add(1) <= max_len && min_len < 32 {
        target_lens.insert(min_len + 1);
    }
    if max_len > 0 && max_len <= 16 {
        target_lens.insert(max_len);
    }
    for target in target_lens {
        if target < min_len || target > max_len {
            continue;
        }
        out_cands.push(vec![fresh; target]);
        for &a in alphabet {
            let mut front = vec![fresh; target];
            front[0] = a;
            out_cands.push(front);

            let mut back = vec![fresh; target];
            back[target - 1] = a;
            out_cands.push(back);

            if target >= 3 {
                let mut mid = vec![fresh; target];
                mid[target / 2] = a;
                out_cands.push(mid);
            }
        }
    }
}

fn extract_asn_sequence(pattern: &str) -> Vec<u32> {
    let mut seq = Vec::new();
    let bytes = pattern.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() {
            let start = i;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            if let Ok(asn) = pattern[start..i].parse::<u32>() {
                seq.push(asn);
            }
        } else {
            i += 1;
        }
    }
    seq
}

fn solve_as_path(
    config: &NeutralConfig,
    refs: &PolicyRefs,
    guards: &[&AsPathGuard],
    input: &BgpRouteConstraints,
    output: Option<&BgpRouteConstraints>,
    output_len_hint: Option<(&RangeInclusive<u32>, usize)>,
    extra_check: impl Fn(&[u32]) -> bool,
) -> Option<Vec<u32>> {
    let (min_len, max_len) = compute_as_path_length_bounds(guards, input, output_len_hint)?;

    let candidates = build_as_path_candidates(refs, input, output, min_len, max_len);
    for cand in candidates {
        if let Some(in_re) = &input.as_path_regex
            && !matches_as_path_regex(in_re, &cand)
        {
            continue;
        }
        if guards.iter().all(|g| eval_as_path_guard(&cand, g, config)) && extra_check(&cand) {
            return Some(cand);
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Domain 4: Scalar Attribute Solver
// ---------------------------------------------------------------------------

fn intersect_u32_range(
    a: &RangeInclusive<u32>,
    b: &RangeInclusive<u32>,
) -> Option<RangeInclusive<u32>> {
    let lo = (*a.start()).max(*b.start());
    let hi = (*a.end()).min(*b.end());
    (lo <= hi).then_some(lo..=hi)
}

fn pick_u32_from_range(range: &RangeInclusive<u32>, preferred: u32) -> u32 {
    if range.contains(&preferred) {
        preferred
    } else {
        *range.start()
    }
}

fn solve_scalar_u32(
    input_range: Option<&RangeInclusive<u32>>,
    overwritten: Option<u32>,
    output_range: Option<&RangeInclusive<u32>>,
    preferred: u32,
) -> Option<u32> {
    let full = 0..=u32::MAX;
    let in_r = input_range.unwrap_or(&full);
    if in_r.start() > in_r.end() {
        return None;
    }
    match (overwritten, output_range) {
        (Some(val), Some(out_r)) => out_r
            .contains(&val)
            .then(|| pick_u32_from_range(in_r, preferred)),
        (Some(_) | None, None) => Some(pick_u32_from_range(in_r, preferred)),
        (None, Some(out_r)) => {
            let inter = intersect_u32_range(in_r, out_r)?;
            Some(pick_u32_from_range(&inter, preferred))
        }
    }
}

fn pick_u32_not_equal(range: &RangeInclusive<u32>, forbidden: u32, preferred: u32) -> Option<u32> {
    if range.start() > range.end() {
        return None;
    }
    if preferred != forbidden && range.contains(&preferred) {
        return Some(preferred);
    }
    if *range.start() != forbidden {
        return Some(*range.start());
    }
    if *range.end() != forbidden {
        return Some(*range.end());
    }
    None
}

fn solve_origin(
    input_origins: Option<&BTreeSet<BgpOrigin>>,
    overwritten: Option<BgpOrigin>,
    output_origins: Option<&BTreeSet<BgpOrigin>>,
) -> Option<BgpOrigin> {
    let all = BTreeSet::from([BgpOrigin::Igp, BgpOrigin::Egp, BgpOrigin::Incomplete]);
    let in_set = input_origins.unwrap_or(&all);
    if in_set.is_empty() {
        return None;
    }
    let pick = |set: &BTreeSet<BgpOrigin>| -> Option<BgpOrigin> {
        if set.contains(&DEFAULT_ORIGIN) {
            Some(DEFAULT_ORIGIN)
        } else {
            set.iter().next().copied()
        }
    };
    match (overwritten, output_origins) {
        (Some(val), Some(out_set)) => out_set.contains(&val).then(|| pick(in_set)).flatten(),
        (Some(_) | None, None) => pick(in_set),
        (None, Some(out_set)) => {
            let inter: BTreeSet<BgpOrigin> = in_set.intersection(out_set).copied().collect();
            pick(&inter)
        }
    }
}

// ---------------------------------------------------------------------------
// Core Solver: search_route_policy_impl
// ---------------------------------------------------------------------------

fn search_route_policy_impl(
    config: &NeutralConfig,
    policy_name: &str,
    input: &BgpRouteConstraints,
    expected_action: RoutePolicyAction,
    output: Option<&BgpRouteConstraints>,
    invert_output: bool,
) -> Option<RoutePolicyWitness> {
    let eff = EffectivePolicy::from_name(policy_name);
    let mut refs = PolicyRefs::default();
    collect_effective_refs(config, &eff, &mut refs);

    let prefixes = collect_atomic_prefixes(config, &refs, input, output);
    let comm_universe = build_community_universe(&refs, input, output, false);

    for prefix in prefixes {
        let paths = enumerate_effective_paths(config, &eff, prefix);
        for path in paths {
            if path.action() != expected_action {
                continue;
            }
            let witness_opt = if expected_action == RoutePolicyAction::Permit {
                if let Some(out_c) = output {
                    if invert_output {
                        synthesize_for_violated_output(
                            config,
                            &refs,
                            &comm_universe,
                            prefix,
                            &path.state,
                            input,
                            out_c,
                        )
                    } else {
                        synthesize_for_output(
                            config,
                            &refs,
                            &comm_universe,
                            prefix,
                            &path.state,
                            input,
                            Some(out_c),
                        )
                    }
                } else {
                    synthesize_for_output(
                        config,
                        &refs,
                        &comm_universe,
                        prefix,
                        &path.state,
                        input,
                        None,
                    )
                }
            } else {
                synthesize_for_output(
                    config,
                    &refs,
                    &comm_universe,
                    prefix,
                    &path.state,
                    input,
                    None,
                )
            };

            if let Some(input_route) = witness_opt
                && let Some(verified) = verify_search_witness(
                    config,
                    &eff,
                    policy_name,
                    input_route,
                    input,
                    expected_action,
                    output,
                    invert_output,
                )
            {
                return Some(verified);
            }
        }
    }

    None
}

fn synthesize_for_output(
    config: &NeutralConfig,
    refs: &PolicyRefs,
    comm_universe: &[String],
    prefix: IpPrefix,
    state: &SymbolicPathState,
    input: &BgpRouteConstraints,
    output: Option<&BgpRouteConstraints>,
) -> Option<SymbolicBgpRoute> {
    if let Some(out_c) = output
        && !out_c.prefixes.is_empty()
        && !out_c.prefixes.iter().any(|c| c.matches(prefix))
    {
        return None;
    }

    let lp = solve_scalar_u32(
        input.local_preference.as_ref(),
        state.set_local_preference,
        output.and_then(|o| o.local_preference.as_ref()),
        DEFAULT_LOCAL_PREFERENCE,
    )?;
    let med = solve_scalar_u32(
        input.med.as_ref(),
        state.set_metric,
        output.and_then(|o| o.med.as_ref()),
        DEFAULT_MED,
    )?;
    let tag = solve_scalar_u32(
        input.tag.as_ref(),
        state.set_tag,
        output.and_then(|o| o.tag.as_ref()),
        DEFAULT_TAG,
    )?;
    let origin = solve_origin(
        input.origins.as_ref(),
        state.set_origin,
        output.and_then(|o| o.origins.as_ref()),
    )?;

    let comm_guards: Vec<&CommunityGuard> = state.comm_guards.iter().collect();
    let communities = solve_communities(config, &comm_guards, comm_universe, input, |cand| {
        let Some(out_c) = output else {
            return true;
        };
        let out_comms = apply_community_ops(cand, &state.comm_ops, &config.community_lists);
        out_c
            .required_communities
            .iter()
            .all(|c| out_comms.contains(c))
            && !out_c
                .forbidden_communities
                .iter()
                .any(|c| out_comms.contains(c))
    })?;

    let as_guards: Vec<&AsPathGuard> = state.as_guards.iter().collect();
    let out_len_hint = output
        .and_then(|o| o.as_path_length.as_ref())
        .map(|r| (r, state.prepended.len()));
    let as_path = solve_as_path(
        config,
        refs,
        &as_guards,
        input,
        output,
        out_len_hint,
        |cand| {
            let Some(out_c) = output else {
                return true;
            };
            let mut out_ap = state.prepended.clone();
            out_ap.extend_from_slice(cand);
            let re_ok = out_c
                .as_path_regex
                .as_deref()
                .is_none_or(|re| matches_as_path_regex(re, &out_ap));
            let len_ok = out_c.as_path_length.as_ref().is_none_or(|r| {
                let len = u32::try_from(out_ap.len()).unwrap_or(u32::MAX);
                r.contains(&len)
            });
            re_ok && len_ok
        },
    )?;

    Some(SymbolicBgpRoute {
        prefix,
        local_preference: lp,
        med,
        tag,
        origin,
        communities,
        as_path,
        next_hop: None,
    })
}

fn build_single_field_violation_constraints(
    out_c: &BgpRouteConstraints,
) -> Vec<BgpRouteConstraints> {
    let mut alts = Vec::new();
    if let Some(lp_r) = &out_c.local_preference {
        for sub in complement_u32_range(lp_r) {
            alts.push(BgpRouteConstraints::new().with_local_preference(sub));
        }
    }
    if let Some(med_r) = &out_c.med {
        for sub in complement_u32_range(med_r) {
            alts.push(BgpRouteConstraints::new().with_med(sub));
        }
    }
    if let Some(tag_r) = &out_c.tag {
        for sub in complement_u32_range(tag_r) {
            alts.push(BgpRouteConstraints::new().with_tag(sub));
        }
    }
    if let Some(allowed_origins) = &out_c.origins {
        let all = BTreeSet::from([BgpOrigin::Igp, BgpOrigin::Egp, BgpOrigin::Incomplete]);
        let forbidden: BTreeSet<BgpOrigin> = all.difference(allowed_origins).copied().collect();
        if !forbidden.is_empty() {
            alts.push(BgpRouteConstraints::new().with_origins(forbidden));
        }
    }
    for req in &out_c.required_communities {
        alts.push(BgpRouteConstraints::new().with_forbidden_community(req.clone()));
    }
    for forb in &out_c.forbidden_communities {
        alts.push(BgpRouteConstraints::new().with_required_community(forb.clone()));
    }
    alts
}

/// Synthesizes a route satisfying `input` and `state` whose output **violates**
/// at least one constraint in `out_c` (disjunction over individual field violations).
fn synthesize_for_violated_output(
    config: &NeutralConfig,
    refs: &PolicyRefs,
    comm_universe: &[String],
    prefix: IpPrefix,
    state: &SymbolicPathState,
    input: &BgpRouteConstraints,
    out_c: &BgpRouteConstraints,
) -> Option<SymbolicBgpRoute> {
    if !out_c.prefixes.is_empty() && !out_c.prefixes.iter().any(|c| c.matches(prefix)) {
        return synthesize_for_output(config, refs, comm_universe, prefix, state, input, None);
    }

    for alt in build_single_field_violation_constraints(out_c) {
        if let Some(r) = synthesize_for_output(
            config,
            refs,
            comm_universe,
            prefix,
            state,
            input,
            Some(&alt),
        ) {
            return Some(r);
        }
    }

    if out_c.as_path_regex.is_some() || out_c.as_path_length.is_some() {
        let base = synthesize_for_output(config, refs, comm_universe, prefix, state, input, None)?;
        let as_guards: Vec<&AsPathGuard> = state.as_guards.iter().collect();
        let bad_as_path =
            solve_as_path(config, refs, &as_guards, input, Some(out_c), None, |cand| {
                let mut out_ap = state.prepended.clone();
                out_ap.extend_from_slice(cand);
                let regex_fails = out_c
                    .as_path_regex
                    .as_deref()
                    .is_some_and(|re| !matches_as_path_regex(re, &out_ap));
                let len_fails = out_c.as_path_length.as_ref().is_some_and(|r| {
                    let len = u32::try_from(out_ap.len()).unwrap_or(u32::MAX);
                    !r.contains(&len)
                });
                regex_fails || len_fails
            })?;
        return Some(SymbolicBgpRoute {
            as_path: bad_as_path,
            ..base
        });
    }

    None
}

fn complement_u32_range(range: &RangeInclusive<u32>) -> Vec<RangeInclusive<u32>> {
    let mut out = Vec::new();
    if *range.start() > 0 {
        out.push(0..=(*range.start() - 1));
    }
    if *range.end() < u32::MAX {
        out.push((*range.end() + 1)..=u32::MAX);
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn verify_search_witness(
    config: &NeutralConfig,
    eff: &EffectivePolicy,
    policy_name: &str,
    input_route: SymbolicBgpRoute,
    input_constraints: &BgpRouteConstraints,
    expected_action: RoutePolicyAction,
    output_constraints: Option<&BgpRouteConstraints>,
    invert_output: bool,
) -> Option<RoutePolicyWitness> {
    if !input_constraints.matches(&input_route) {
        return None;
    }
    let (actual_action, actual_output) = eff.evaluate(config, &input_route);
    if actual_action != expected_action {
        return None;
    }
    if expected_action == RoutePolicyAction::Permit
        && let Some(out_c) = output_constraints
    {
        let out_route = actual_output.as_ref()?;
        let matched = out_c.matches(out_route);
        if matched == invert_output {
            return None;
        }
    }
    let differences = actual_output
        .as_ref()
        .map_or_default(|out| describe_route_differences(&input_route, out));

    Some(RoutePolicyWitness {
        policy_name: policy_name.to_string(),
        input_route,
        action: actual_action,
        output_route: actual_output,
        differences,
    })
}

// ---------------------------------------------------------------------------
// Core Solver: compare_effective_policies
// ---------------------------------------------------------------------------

fn compare_effective_policies(
    config: &NeutralConfig,
    eff_a: &EffectivePolicy,
    eff_b: &EffectivePolicy,
    label_a: &str,
    label_b: &str,
    input: &BgpRouteConstraints,
) -> Option<RoutePolicyDiffWitness> {
    let mut refs = PolicyRefs::default();
    collect_effective_refs(config, eff_a, &mut refs);
    collect_effective_refs(config, eff_b, &mut refs);

    let prefixes = collect_atomic_prefixes(config, &refs, input, None);
    let comm_universe = build_community_universe(&refs, input, None, true);

    for prefix in prefixes {
        let paths_a = enumerate_effective_paths(config, eff_a, prefix);
        let paths_b = enumerate_effective_paths(config, eff_b, prefix);

        for pa in &paths_a {
            for pb in &paths_b {
                if let Some(input_route) =
                    find_pair_divergence(config, &refs, &comm_universe, prefix, pa, pb, input)
                    && let Some(witness) = verify_diff_witness(
                        config,
                        eff_a,
                        eff_b,
                        label_a,
                        label_b,
                        input_route,
                        input,
                    )
                {
                    return Some(witness);
                }
            }
        }
    }

    None
}

fn find_pair_divergence(
    config: &NeutralConfig,
    refs: &PolicyRefs,
    comm_universe: &[String],
    prefix: IpPrefix,
    pa: &TerminalPath,
    pb: &TerminalPath,
    input: &BgpRouteConstraints,
) -> Option<SymbolicBgpRoute> {
    let act_a = pa.action();
    let act_b = pb.action();

    if act_a == RoutePolicyAction::Deny && act_b == RoutePolicyAction::Deny {
        return None;
    }

    let comm_guards: Vec<&CommunityGuard> = pa
        .state
        .comm_guards
        .iter()
        .chain(&pb.state.comm_guards)
        .collect();
    let as_guards: Vec<&AsPathGuard> = pa
        .state
        .as_guards
        .iter()
        .chain(&pb.state.as_guards)
        .collect();

    if act_a != act_b
        || pa.state.set_next_hop != pb.state.set_next_hop
        || pa.state.prepended != pb.state.prepended
    {
        return synthesize_joint_route(
            config,
            refs,
            comm_universe,
            prefix,
            &comm_guards,
            &as_guards,
            input,
            None,
        );
    }

    if let Some(mut base) = synthesize_joint_route(
        config,
        refs,
        comm_universe,
        prefix,
        &comm_guards,
        &as_guards,
        input,
        None,
    ) && apply_diverging_scalar(&mut base, &pa.state, &pb.state, input)
    {
        return Some(base);
    }

    synthesize_joint_route(
        config,
        refs,
        comm_universe,
        prefix,
        &comm_guards,
        &as_guards,
        input,
        Some((&pa.state.comm_ops, &pb.state.comm_ops)),
    )
}

fn apply_diverging_scalar(
    route: &mut SymbolicBgpRoute,
    sa: &SymbolicPathState,
    sb: &SymbolicPathState,
    input: &BgpRouteConstraints,
) -> bool {
    let full = 0..=u32::MAX;
    if let Some(lp) = find_diverging_u32(
        input.local_preference.as_ref().unwrap_or(&full),
        sa.set_local_preference,
        sb.set_local_preference,
        DEFAULT_LOCAL_PREFERENCE,
    ) {
        route.local_preference = lp;
        return true;
    }
    if let Some(med) = find_diverging_u32(
        input.med.as_ref().unwrap_or(&full),
        sa.set_metric,
        sb.set_metric,
        DEFAULT_MED,
    ) {
        route.med = med;
        return true;
    }
    if let Some(tag) = find_diverging_u32(
        input.tag.as_ref().unwrap_or(&full),
        sa.set_tag,
        sb.set_tag,
        DEFAULT_TAG,
    ) {
        route.tag = tag;
        return true;
    }
    if let Some(origin) =
        find_diverging_origin(input.origins.as_ref(), sa.set_origin, sb.set_origin)
    {
        route.origin = origin;
        return true;
    }
    false
}

#[allow(clippy::too_many_arguments)]
fn synthesize_joint_route(
    config: &NeutralConfig,
    refs: &PolicyRefs,
    comm_universe: &[String],
    prefix: IpPrefix,
    comm_guards: &[&CommunityGuard],
    as_guards: &[&AsPathGuard],
    input: &BgpRouteConstraints,
    require_comm_diff: Option<(&[CommunityOp], &[CommunityOp])>,
) -> Option<SymbolicBgpRoute> {
    let lp = solve_scalar_u32(
        input.local_preference.as_ref(),
        None,
        None,
        DEFAULT_LOCAL_PREFERENCE,
    )?;
    let med = solve_scalar_u32(input.med.as_ref(), None, None, DEFAULT_MED)?;
    let tag = solve_scalar_u32(input.tag.as_ref(), None, None, DEFAULT_TAG)?;
    let origin = solve_origin(input.origins.as_ref(), None, None)?;

    let communities = solve_communities(config, comm_guards, comm_universe, input, |cand| {
        let Some((ops_a, ops_b)) = require_comm_diff else {
            return true;
        };
        let out_a = apply_community_ops(cand, ops_a, &config.community_lists);
        let out_b = apply_community_ops(cand, ops_b, &config.community_lists);
        out_a != out_b
    })?;

    let as_path = solve_as_path(config, refs, as_guards, input, None, None, |_| true)?;

    Some(SymbolicBgpRoute {
        prefix,
        local_preference: lp,
        med,
        tag,
        origin,
        communities,
        as_path,
        next_hop: None,
    })
}

fn find_diverging_u32(
    input_range: &RangeInclusive<u32>,
    set_a: Option<u32>,
    set_b: Option<u32>,
    preferred: u32,
) -> Option<u32> {
    match (set_a, set_b) {
        (None, None) => None,
        (Some(a), Some(b)) => (a != b).then(|| pick_u32_from_range(input_range, preferred)),
        (Some(v), None) | (None, Some(v)) => pick_u32_not_equal(input_range, v, preferred),
    }
}

fn find_diverging_origin(
    input_origins: Option<&BTreeSet<BgpOrigin>>,
    set_a: Option<BgpOrigin>,
    set_b: Option<BgpOrigin>,
) -> Option<BgpOrigin> {
    let all = BTreeSet::from([BgpOrigin::Igp, BgpOrigin::Egp, BgpOrigin::Incomplete]);
    let allowed = input_origins.unwrap_or(&all);
    match (set_a, set_b) {
        (None, None) => None,
        (Some(a), Some(b)) => (a != b).then(|| allowed.iter().next().copied()).flatten(),
        (Some(v), None) | (None, Some(v)) => allowed.iter().copied().find(|&o| o != v),
    }
}

fn verify_diff_witness(
    config: &NeutralConfig,
    eff_a: &EffectivePolicy,
    eff_b: &EffectivePolicy,
    label_a: &str,
    label_b: &str,
    input_route: SymbolicBgpRoute,
    input_constraints: &BgpRouteConstraints,
) -> Option<RoutePolicyDiffWitness> {
    if !input_constraints.matches(&input_route) {
        return None;
    }
    let (action_a, output_a) = eff_a.evaluate(config, &input_route);
    let (action_b, output_b) = eff_b.evaluate(config, &input_route);

    let mut differences = Vec::new();
    if action_a != action_b {
        differences.push(format!("action: {action_a:?} != {action_b:?}"));
    } else if action_a == RoutePolicyAction::Permit
        && let (Some(oa), Some(ob)) = (&output_a, &output_b)
    {
        differences = describe_route_differences(oa, ob);
    }

    if differences.is_empty() {
        return None;
    }

    Some(RoutePolicyDiffWitness {
        policy_a: label_a.to_string(),
        policy_b: label_b.to_string(),
        input_route,
        action_a,
        action_b,
        output_a,
        output_b,
        differences,
    })
}

/// Computes human-readable attribute differences between two [`SymbolicBgpRoute`]s.
pub fn describe_route_differences(a: &SymbolicBgpRoute, b: &SymbolicBgpRoute) -> Vec<String> {
    let mut diffs = Vec::new();
    if a.local_preference != b.local_preference {
        diffs.push(format!(
            "local_preference: {} -> {}",
            a.local_preference, b.local_preference
        ));
    }
    if a.med != b.med {
        diffs.push(format!("med: {} -> {}", a.med, b.med));
    }
    if a.tag != b.tag {
        diffs.push(format!("tag: {} -> {}", a.tag, b.tag));
    }
    if a.origin != b.origin {
        diffs.push(format!("origin: {:?} -> {:?}", a.origin, b.origin));
    }
    if a.communities != b.communities {
        diffs.push(format!(
            "communities: {:?} -> {:?}",
            a.communities, b.communities
        ));
    }
    if a.as_path != b.as_path {
        diffs.push(format!("as_path: {:?} -> {:?}", a.as_path, b.as_path));
    }
    if a.next_hop != b.next_hop {
        diffs.push(format!("next_hop: {:?} -> {:?}", a.next_hop, b.next_hop));
    }
    diffs
}
