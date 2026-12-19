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

/// Reserved ASN (`0`, RFC 7607) treated as an inline [`AsExpr::AutoAs`] placeholder
/// inside [`RoutePolicyStatement::set_as_path_prepend`] and `set_as_path_replace_all`.
pub const AUTO_AS_PLACEHOLDER: u32 = 0;

/// Deterministic fallback local ASN when `AutoAs` / `LocalAs` is evaluated without
/// an explicit [`BgpSessionContext`] or configured `BgpProcess`.
const DEFAULT_FALLBACK_LOCAL_AS: u32 = 65_000;

/// Deterministic fallback remote/peer ASN when `AutoAs` / `RemoteAs` is evaluated
/// without an explicit [`BgpSessionContext`] or configured peer remote AS.
const DEFAULT_FALLBACK_REMOTE_AS: u32 = 65_001;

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
    /// Optional required AS-path prefix (most recent ASNs first, e.g. verifying
    /// `as-path-prepend` output).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub as_path_prefix: Option<Vec<u32>>,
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

    /// Sets the required AS-path prefix (most recent ASNs first).
    #[must_use]
    pub fn with_as_path_prefix(mut self, prefix: Vec<u32>) -> Self {
        self.as_path_prefix = Some(prefix);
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
        if let Some(prefix) = &self.as_path_prefix
            && !route.as_path.starts_with(prefix)
        {
            return false;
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
            color: None,
            color2: None,
            satisfied_conditions: hier_config_ir::empty_satisfied_conditions(),
            source_vrf: None,
            next_hop_self: false,
            protocol: Some("bgp"),
            weight: None,
            source_protocol: Some(hier_config_ir::RouteSourceProtocol::Bgp),
            is_external_route: false,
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

/// Symbolic AS number expression for `as-path-prepend` and `replace-all` actions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum AsExpr {
    /// Concrete 32-bit ASN (`0` is normalized to [`Self::AutoAs`]).
    Literal(u32),
    /// Batfish `AutoAs` placeholder: resolves to `local_as` on outbound (`Out`)
    /// sessions and `remote_as` on inbound (`In`) sessions, falling back cleanly
    /// when peer-AS context is absent.
    AutoAs,
    /// Explicit local BGP AS (`BgpProcess::local_as` or peer-group `local-as`).
    LocalAs,
    /// Explicit remote/peer BGP AS (`BgpPeerGroup::remote_as`).
    RemoteAs,
    /// Cisco `set as-path prepend last-as`: duplicates the most recent (first) ASN
    /// of the route's current AS path (no-op when the AS path is empty).
    LastAs,
}

impl AsExpr {
    /// Normalizes a raw `u32` ASN from [`RoutePolicyStatement`], mapping
    /// [`AUTO_AS_PLACEHOLDER`] (`0`) to [`Self::AutoAs`].
    pub const fn from_raw_asn(asn: u32) -> Self {
        if asn == AUTO_AS_PLACEHOLDER {
            Self::AutoAs
        } else {
            Self::Literal(asn)
        }
    }
}

/// BGP session AS context used to resolve [`AsExpr::AutoAs`], [`AsExpr::LocalAs`],
/// and [`AsExpr::RemoteAs`] during symbolic analysis and concrete witness verification.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct BgpSessionContext {
    /// Local BGP AS number (from `BgpProcess::local_as` or peer-group `local-as`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_as: Option<u32>,
    /// Remote/peer BGP AS number (from `BgpPeerGroup::remote_as` or neighbor `remote-as`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_as: Option<u32>,
    /// Evaluation direction (`In` or `Out`).
    #[serde(default)]
    pub direction: RoutePolicyDirection,
}

impl BgpSessionContext {
    /// Creates a new [`BgpSessionContext`] for `direction`.
    pub const fn new(direction: RoutePolicyDirection) -> Self {
        Self {
            local_as: None,
            remote_as: None,
            direction,
        }
    }

    /// Sets the local BGP AS number.
    #[must_use]
    pub const fn with_local_as(mut self, local_as: u32) -> Self {
        self.local_as = Some(local_as);
        self
    }

    /// Sets the remote/peer BGP AS number.
    #[must_use]
    pub const fn with_remote_as(mut self, remote_as: u32) -> Self {
        self.remote_as = Some(remote_as);
        self
    }

    /// Resolves `expr` against this session context and the route's `current_as_path`.
    pub fn resolve_as(
        self,
        expr: AsExpr,
        current_as_path: &[u32],
        fallback_local: u32,
        fallback_remote: u32,
    ) -> Option<u32> {
        match expr {
            AsExpr::Literal(AUTO_AS_PLACEHOLDER) | AsExpr::AutoAs => match self.direction {
                RoutePolicyDirection::Out => Some(self.local_as.unwrap_or(fallback_local)),
                RoutePolicyDirection::In => {
                    Some(self.remote_as.or(self.local_as).unwrap_or(fallback_remote))
                }
            },
            AsExpr::Literal(asn) => Some(asn),
            AsExpr::LocalAs => Some(self.local_as.unwrap_or(fallback_local)),
            AsExpr::RemoteAs => Some(self.remote_as.unwrap_or(fallback_remote)),
            AsExpr::LastAs => current_as_path.first().copied(),
        }
    }
}

/// Per-vendor read-modify-write evaluation override for multi-term BGP route policies
/// (`continue`, `next term`, `call_policy`, and policy chains, #8853).
///
/// Per-statement [`hier_config_ir::TermFlow`] is the canonical vendor-neutral IR representation;
/// this enum provides an explicit symbolic-evaluator override on [`PolicyEvalOptions`].
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub enum PolicyVendorSemantics {
    /// Mutate-in-place / read-intermediate semantics (Junos `next term`, Cisco
    /// IOS-XR RPL, FRR): subsequent `match` clauses and read-modify-write actions
    /// observe mutations performed by earlier terms.
    #[default]
    ReadIntermediate,
    /// Cisco IOS / Arista EOS / NX-OS `route-map ... continue` semantics:
    /// subsequent `match` clauses evaluate against the **original** input route,
    /// while write actions accumulate into the output route.
    ReadOriginalMatches,
    /// Full read-original semantics: both subsequent `match` clauses and
    /// read-modify-write actions read from the original input route.
    ReadOriginalAll,
}

impl PolicyVendorSemantics {
    /// Junos `policy-statement` semantics (`ReadIntermediate`).
    #[must_use]
    pub const fn junos() -> Self {
        Self::ReadIntermediate
    }

    /// Cisco IOS-XR RPL semantics (`ReadIntermediate`).
    #[must_use]
    pub const fn cisco_xr() -> Self {
        Self::ReadIntermediate
    }

    /// Cisco IOS `route-map ... continue` semantics (`ReadOriginalMatches`).
    #[must_use]
    pub const fn cisco_ios() -> Self {
        Self::ReadOriginalMatches
    }

    /// Arista EOS `route-map ... continue` semantics (`ReadOriginalMatches`).
    #[must_use]
    pub const fn arista_eos() -> Self {
        Self::ReadOriginalMatches
    }

    /// Cisco NX-OS `route-map ... continue` semantics (`ReadOriginalMatches`).
    #[must_use]
    pub const fn cisco_nxos() -> Self {
        Self::ReadOriginalMatches
    }

    /// Returns `true` if `match` clauses read the original input route rather than
    /// intermediate mutations.
    #[must_use]
    pub const fn matches_read_original(self) -> bool {
        matches!(self, Self::ReadOriginalMatches | Self::ReadOriginalAll)
    }

    /// Returns `true` if read-modify-write actions read the original input route
    /// rather than intermediate mutations.
    #[must_use]
    pub const fn writes_read_original(self) -> bool {
        matches!(self, Self::ReadOriginalAll)
    }
}

/// Relative or absolute 32-bit unsigned integer attribute update for BGP
/// `local-preference` and `MED` (saturating at `0` and `u32::MAX`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Uint32Op {
    /// Absolute assignment (`set local-preference <v>` / `set metric <v>`).
    Set(u32),
    /// Saturating relative addition (`local-preference add <d>` / `set metric +<d>`).
    Add(u32),
    /// Saturating relative subtraction (`local-preference subtract <d>` / `set metric -<d>`).
    Subtract(u32),
}

impl Uint32Op {
    /// Applies this operation to concrete value `v` using BGP saturating u32 arithmetic.
    pub const fn apply(self, v: u32) -> u32 {
        match self {
            Self::Set(val) => val,
            Self::Add(delta) => v.saturating_add(delta),
            Self::Subtract(delta) => v.saturating_sub(delta),
        }
    }
}

/// Per-statement Minesweeper extensions for relative integer arithmetic updates
/// and symbolic AS-path expressions (`AutoAs`, `LocalAs`, `RemoteAs`, `LastAs`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatementExtension {
    /// Optional relative/absolute `local-preference` update (overrides
    /// `RoutePolicyStatement::set_local_preference` when present).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_preference_op: Option<Uint32Op>,
    /// Optional relative/absolute `MED` update (overrides
    /// `RoutePolicyStatement::set_metric` when present).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub med_op: Option<Uint32Op>,
    /// Optional symbolic AS-path prepend list (overrides
    /// `RoutePolicyStatement::set_as_path_prepend` when non-empty).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub as_path_prepend: Vec<AsExpr>,
    /// Optional symbolic AS-path replace-all expression (overrides
    /// `RoutePolicyStatement::set_as_path_replace_all` when present).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub as_path_replace_all: Option<AsExpr>,
}

impl StatementExtension {
    /// Creates an empty [`StatementExtension`].
    pub const fn new() -> Self {
        Self {
            local_preference_op: None,
            med_op: None,
            as_path_prepend: Vec::new(),
            as_path_replace_all: None,
        }
    }

    /// Sets the relative/absolute `local-preference` operation.
    #[must_use]
    pub const fn with_local_preference_op(mut self, op: Uint32Op) -> Self {
        self.local_preference_op = Some(op);
        self
    }

    /// Sets the relative/absolute `MED` operation.
    #[must_use]
    pub const fn with_med_op(mut self, op: Uint32Op) -> Self {
        self.med_op = Some(op);
        self
    }

    /// Sets symbolic `as-path-prepend` expressions.
    #[must_use]
    pub fn with_as_path_prepend(mut self, exprs: Vec<AsExpr>) -> Self {
        self.as_path_prepend = exprs;
        self
    }

    /// Sets the symbolic `as-path replace-all` expression.
    #[must_use]
    pub const fn with_as_path_replace_all(mut self, expr: AsExpr) -> Self {
        self.as_path_replace_all = Some(expr);
        self
    }
}

/// Extended evaluation options for Minesweeper symbolic route-policy analysis.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyEvalOptions {
    /// Per-vendor read-modify-write semantics.
    #[serde(default)]
    pub vendor_semantics: PolicyVendorSemantics,
    /// Optional BGP session context for resolving `AutoAs` / `LocalAs` / `RemoteAs`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_context: Option<BgpSessionContext>,
    /// Per-statement symbolic extensions keyed by `(policy_name, statement_index)`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub statement_extensions: BTreeMap<(String, usize), StatementExtension>,
}

impl PolicyEvalOptions {
    /// Creates default [`PolicyEvalOptions`] (`ReadIntermediate`, no extensions).
    pub const fn new() -> Self {
        Self {
            vendor_semantics: PolicyVendorSemantics::ReadIntermediate,
            session_context: None,
            statement_extensions: BTreeMap::new(),
        }
    }

    /// Creates default [`PolicyEvalOptions`] (per-statement `TermFlow` governs semantics).
    #[must_use]
    pub const fn from_config(_config: &NeutralConfig) -> Self {
        Self::new()
    }

    /// Sets the per-vendor read-modify-write semantics.
    #[must_use]
    pub const fn with_vendor_semantics(mut self, semantics: PolicyVendorSemantics) -> Self {
        self.vendor_semantics = semantics;
        self
    }

    /// Sets the BGP session AS context.
    #[must_use]
    pub const fn with_session_context(mut self, session: BgpSessionContext) -> Self {
        self.session_context = Some(session);
        self
    }

    /// Attaches a [`StatementExtension`] to `(policy_name, stmt_idx)`.
    #[must_use]
    pub fn with_statement_extension(
        mut self,
        policy_name: impl Into<String>,
        stmt_idx: usize,
        ext: StatementExtension,
    ) -> Self {
        self.statement_extensions
            .insert((policy_name.into(), stmt_idx), ext);
        self
    }

    /// Resolves effective [`BgpSessionContext`] by filling missing `local_as` from
    /// `config.routing.bgp_processes` when available.
    fn effective_session(&self, config: &NeutralConfig) -> BgpSessionContext {
        let mut session = self.session_context.unwrap_or_default();
        if session.local_as.is_none() {
            session.local_as = config.routing.bgp_processes.first().map(|b| b.local_as);
        }
        session
    }

    fn extension_for(&self, policy_name: &str, stmt_idx: usize) -> Option<&StatementExtension> {
        self.statement_extensions
            .get(&(policy_name.to_string(), stmt_idx))
    }

    fn uses_extended_eval(&self, config: &NeutralConfig, eff: &EffectivePolicy) -> bool {
        if self.vendor_semantics != PolicyVendorSemantics::ReadIntermediate
            || !self.statement_extensions.is_empty()
        {
            return true;
        }
        eff.has_auto_as_placeholder(config)
    }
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
    /// Extended Minesweeper evaluation options (vendor semantics, session context,
    /// relative arithmetic / symbolic AS-path extensions).
    #[serde(default)]
    pub eval_options: PolicyEvalOptions,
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
            eval_options: PolicyEvalOptions::new(),
        }
    }

    /// Attaches extended Minesweeper evaluation options.
    #[must_use]
    pub fn with_eval_options(mut self, options: PolicyEvalOptions) -> Self {
        self.eval_options = options;
        self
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
            &self.eval_options,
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
    search_route_policy_impl(
        config,
        policy_name,
        input,
        expected_action,
        output,
        false,
        &PolicyEvalOptions::from_config(config),
    )
}

/// Variant of [`search_route_policy`] accepting explicit [`PolicyEvalOptions`]
/// (per-vendor read-modify-write semantics, BGP session AS context, and relative
/// arithmetic / symbolic AS-path statement extensions).
pub fn search_route_policy_with_options(
    config: &NeutralConfig,
    policy_name: &str,
    input: &BgpRouteConstraints,
    expected_action: RoutePolicyAction,
    output: Option<&BgpRouteConstraints>,
    options: &PolicyEvalOptions,
) -> Option<RoutePolicyWitness> {
    search_route_policy_impl(
        config,
        policy_name,
        input,
        expected_action,
        output,
        false,
        options,
    )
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
    let default_opts = PolicyEvalOptions::from_config(config);
    compare_route_policies_with_options(
        config,
        policy_a,
        policy_b,
        input,
        &default_opts,
        &default_opts,
    )
}

/// Variant of [`compare_route_policies`] accepting explicit [`PolicyEvalOptions`]
/// for each policy (enabling cross-vendor semantics comparison, `AutoAs` peer-AS
/// context, and relative LP/MED arithmetic).
pub fn compare_route_policies_with_options(
    config: &NeutralConfig,
    policy_a: &str,
    policy_b: &str,
    input: &BgpRouteConstraints,
    options_a: &PolicyEvalOptions,
    options_b: &PolicyEvalOptions,
) -> Option<RoutePolicyDiffWitness> {
    let eff_a = EffectivePolicy::from_name(policy_a);
    let eff_b = EffectivePolicy::from_name(policy_b);
    compare_effective_policies(
        config, &eff_a, &eff_b, policy_a, policy_b, input, options_a, options_b,
    )
}

/// Symbolically compares the effective `direction` (`In` or `Out`) BGP route
/// policies attached to `peer_group_a` and `peer_group_b` in `config`.
///
/// Preserves each peer group's `local_as` and `remote_as` context for `AutoAs`
/// resolution.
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
    compare_peer_group_policies_with_options(
        config,
        peer_group_a,
        peer_group_b,
        direction,
        input,
        &PolicyEvalOptions::from_config(config),
    )
}

/// Variant of [`compare_peer_group_policies_with_input`] accepting base
/// [`PolicyEvalOptions`] (vendor semantics and statement extensions), while
/// automatically binding each peer group's `local_as`/`remote_as` into its
/// [`BgpSessionContext`].
pub fn compare_peer_group_policies_with_options(
    config: &NeutralConfig,
    peer_group_a: &str,
    peer_group_b: &str,
    direction: RoutePolicyDirection,
    input: &BgpRouteConstraints,
    base_options: &PolicyEvalOptions,
) -> Option<RoutePolicyDiffWitness> {
    let (eff_a, session_a) = resolve_peer_group_policy_and_session(config, peer_group_a, direction);
    let (eff_b, session_b) = resolve_peer_group_policy_and_session(config, peer_group_b, direction);
    let mut opts_a = base_options.clone();
    let mut opts_b = base_options.clone();
    if opts_a.session_context.is_none() {
        opts_a.session_context = Some(session_a);
    }
    if opts_b.session_context.is_none() {
        opts_b.session_context = Some(session_b);
    }
    let label_a = format!("{peer_group_a}({})", eff_a.display_name());
    let label_b = format!("{peer_group_b}({})", eff_b.display_name());
    compare_effective_policies(
        config, &eff_a, &eff_b, &label_a, &label_b, input, &opts_a, &opts_b,
    )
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

    fn has_auto_as_placeholder(&self, config: &NeutralConfig) -> bool {
        let mut visited = BTreeSet::new();
        match self {
            Self::PermitAll => false,
            Self::Single(name) => policy_has_auto_as(config, name, &mut visited),
            Self::Chain(names) => names
                .iter()
                .any(|name| policy_has_auto_as(config, name, &mut visited)),
        }
    }

    fn evaluate_with_options(
        &self,
        config: &NeutralConfig,
        route: &SymbolicBgpRoute,
        options: &PolicyEvalOptions,
    ) -> (RoutePolicyAction, Option<SymbolicBgpRoute>) {
        if !options.uses_extended_eval(config, self) {
            return self.evaluate(config, route);
        }
        let session = options.effective_session(config);
        match self {
            Self::PermitAll => (RoutePolicyAction::Permit, Some(route.clone())),
            Self::Single(name) => {
                let Some(policy) = config.policy.route_policies.get(name) else {
                    return (RoutePolicyAction::Deny, None);
                };
                let orig = route.to_policy_context();
                let mut ctx = orig.clone();
                let mut chain_default_action = None;
                let outcome = evaluate_policy_outcome_with_options(
                    config,
                    policy,
                    &orig,
                    &mut ctx,
                    options,
                    session,
                    0,
                    &mut chain_default_action,
                );
                let permitted = match outcome {
                    SymbolicOutcome::Permit => true,
                    SymbolicOutcome::Deny => false,
                    SymbolicOutcome::Fallthrough => {
                        chain_default_action == Some(RoutePolicyAction::Permit)
                    }
                };
                if permitted {
                    let out = SymbolicBgpRoute::from_policy_context(&ctx, route.origin, route.tag);
                    (RoutePolicyAction::Permit, Some(out))
                } else {
                    (RoutePolicyAction::Deny, None)
                }
            }
            Self::Chain(names) => {
                let orig = route.to_policy_context();
                let mut ctx = orig.clone();
                let mut chain_default_action = None;
                for name in names {
                    let Some(policy) = config.policy.route_policies.get(name) else {
                        return (RoutePolicyAction::Deny, None);
                    };
                    let chain_orig = if options.vendor_semantics.matches_read_original() {
                        orig.clone()
                    } else {
                        ctx.clone()
                    };
                    let outcome = evaluate_policy_outcome_with_options(
                        config,
                        policy,
                        &chain_orig,
                        &mut ctx,
                        options,
                        session,
                        0,
                        &mut chain_default_action,
                    );
                    match outcome {
                        SymbolicOutcome::Permit => {
                            let out = SymbolicBgpRoute::from_policy_context(
                                &ctx,
                                route.origin,
                                route.tag,
                            );
                            return (RoutePolicyAction::Permit, Some(out));
                        }
                        SymbolicOutcome::Deny => return (RoutePolicyAction::Deny, None),
                        SymbolicOutcome::Fallthrough => {}
                    }
                }
                if chain_default_action == Some(RoutePolicyAction::Permit) {
                    let out = SymbolicBgpRoute::from_policy_context(&ctx, route.origin, route.tag);
                    (RoutePolicyAction::Permit, Some(out))
                } else {
                    (RoutePolicyAction::Deny, None)
                }
            }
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
                let Some(policy) = config.policy.route_policies.get(name) else {
                    return (RoutePolicyAction::Deny, None);
                };
                let mut ctx = route.to_policy_context();
                let permitted = evaluate_route_policy_full(
                    policy,
                    &mut ctx,
                    &config.policy.prefix_lists,
                    &config.policy.community_lists,
                    &config.policy.as_path_lists,
                    config.ipv4_acls_or_empty(),
                    &config.policy.route_policies,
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
                    &config.policy.prefix_lists,
                    &config.policy.community_lists,
                    &config.policy.as_path_lists,
                    config.ipv4_acls_or_empty(),
                    &config.policy.route_policies,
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

fn policy_has_auto_as(
    config: &NeutralConfig,
    policy_name: &str,
    visited: &mut BTreeSet<String>,
) -> bool {
    if !visited.insert(policy_name.to_string()) {
        return false;
    }
    let Some(policy) = config.policy.route_policies.get(policy_name) else {
        return false;
    };
    for stmt in &policy.statements {
        if stmt.set_as_path_prepend.contains(&AUTO_AS_PLACEHOLDER)
            || stmt.set_as_path_replace_all == Some(AUTO_AS_PLACEHOLDER)
        {
            return true;
        }
        if let Some(callee) = &stmt.call_policy
            && policy_has_auto_as(config, callee, visited)
        {
            return true;
        }
        for sub in &stmt.match_policies {
            if policy_has_auto_as(config, sub, visited) {
                return true;
            }
        }
    }
    false
}

#[allow(clippy::too_many_arguments)]
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn evaluate_policy_outcome_with_options(
    config: &NeutralConfig,
    policy: &RoutePolicy,
    orig_ctx: &RoutePolicyContext,
    ctx: &mut RoutePolicyContext,
    options: &PolicyEvalOptions,
    session: BgpSessionContext,
    depth: usize,
    chain_default_action: &mut Option<RoutePolicyAction>,
) -> SymbolicOutcome {
    if depth >= MAX_POLICY_CALL_DEPTH {
        return SymbolicOutcome::Deny;
    }
    let mut idx = 0usize;
    let mut steps = 0usize;
    let max_steps = policy.statements.len().saturating_add(1);
    let mut matched_permit = false;
    let mut match_against_orig = options.vendor_semantics.matches_read_original();

    while idx < policy.statements.len() && steps < max_steps {
        steps += 1;
        let stmt = &policy.statements[idx];
        let read_ctx: &RoutePolicyContext = if match_against_orig { orig_ctx } else { &*ctx };
        if !statement_matches_concrete(stmt, read_ctx, config, options, session, depth) {
            idx += 1;
            continue;
        }
        if let Some(def_act) = stmt.set_default_action {
            *chain_default_action = Some(def_act);
        }
        if stmt.action == RoutePolicyAction::Deny {
            return SymbolicOutcome::Deny;
        }
        let ext = options.extension_for(&policy.name, idx);
        apply_concrete_mutations_with_options(
            stmt,
            ext,
            orig_ctx,
            ctx,
            &config.policy.community_lists,
            options.vendor_semantics,
            session,
        );

        let flow = stmt.effective_on_match();
        if stmt.fallthrough {
            match flow {
                hier_config_ir::TermFlow::NextPolicy { .. } => {
                    return SymbolicOutcome::Fallthrough;
                }
                hier_config_ir::TermFlow::NextTerm {
                    target_seq,
                    match_original,
                } => {
                    if match_original {
                        match_against_orig = true;
                    }
                    if let Some(seq) = target_seq {
                        if let Some(next) = resolve_continue_target(policy, idx, seq) {
                            idx = next;
                            continue;
                        }
                        return SymbolicOutcome::Fallthrough;
                    }
                    idx += 1;
                    continue;
                }
                hier_config_ir::TermFlow::Terminate => {
                    idx += 1;
                    continue;
                }
            }
        }
        matched_permit = true;

        if let Some(callee_name) = &stmt.call_policy {
            let Some(callee) = config.policy.route_policies.get(callee_name) else {
                return SymbolicOutcome::Deny;
            };
            let callee_orig_owned = if options.vendor_semantics.matches_read_original() {
                orig_ctx.clone()
            } else {
                ctx.clone()
            };
            let mut sub_default = None;
            let callee_outcome = evaluate_policy_outcome_with_options(
                config,
                callee,
                &callee_orig_owned,
                ctx,
                options,
                session,
                depth + 1,
                &mut sub_default,
            );
            let callee_ok = match callee_outcome {
                SymbolicOutcome::Permit => true,
                SymbolicOutcome::Deny => false,
                SymbolicOutcome::Fallthrough => sub_default == Some(RoutePolicyAction::Permit),
            };
            if !callee_ok {
                return SymbolicOutcome::Deny;
            }
        }

        match flow {
            hier_config_ir::TermFlow::Terminate => return SymbolicOutcome::Permit,
            hier_config_ir::TermFlow::NextPolicy { .. } => return SymbolicOutcome::Fallthrough,
            hier_config_ir::TermFlow::NextTerm {
                target_seq,
                match_original,
            } => {
                if match_original {
                    match_against_orig = true;
                }
                let seq = target_seq.unwrap_or(0);
                if let Some(next) = resolve_continue_target(policy, idx, seq) {
                    idx = next;
                    continue;
                }
                return SymbolicOutcome::Permit;
            }
        }
    }

    if matched_permit {
        SymbolicOutcome::Permit
    } else {
        SymbolicOutcome::Fallthrough
    }
}

fn statement_matches_concrete(
    stmt: &RoutePolicyStatement,
    ctx: &RoutePolicyContext,
    config: &NeutralConfig,
    options: &PolicyEvalOptions,
    session: BgpSessionContext,
    depth: usize,
) -> bool {
    if !prefix_predicates_match(
        stmt,
        ctx.prefix,
        &config.policy.prefix_lists,
        config.ipv4_acls_or_empty(),
        config.ipv6_acls_or_empty(),
    ) {
        return false;
    }
    if !stmt.match_communities.is_empty()
        && !stmt.match_communities.iter().any(|c_name| {
            config.policy.community_lists.get(c_name).map_or_else(
                || ctx.communities.contains(c_name),
                |cl| cl.matches(&ctx.communities),
            )
        })
    {
        return false;
    }
    if stmt.match_not_communities.iter().any(|c_name| {
        config.policy.community_lists.get(c_name).map_or_else(
            || ctx.communities.contains(c_name),
            |cl| cl.matches(&ctx.communities),
        )
    }) {
        return false;
    }
    if !stmt.match_as_path_lists.is_empty()
        && !stmt.match_as_path_lists.iter().any(|ap_name| {
            config
                .policy
                .as_path_lists
                .get(ap_name)
                .is_some_and(|ap| ap.matches(&ctx.as_path))
        })
    {
        return false;
    }
    if let Some(regex) = &stmt.match_as_path_regex
        && !matches_as_path_regex(regex, &ctx.as_path)
    {
        return false;
    }
    if let Some(regex) = &stmt.match_not_as_path_regex
        && matches_as_path_regex(regex, &ctx.as_path)
    {
        return false;
    }
    let as_path_len = u32::try_from(ctx.as_path.len()).unwrap_or(u32::MAX);
    if let Some(min_len) = stmt.match_as_path_length_ge
        && as_path_len < min_len
    {
        return false;
    }
    if let Some(max_len) = stmt.match_as_path_length_le
        && as_path_len > max_len
    {
        return false;
    }
    if let Some(c) = stmt.match_color
        && ctx.color != Some(c)
    {
        return false;
    }
    if let Some(c2) = stmt.match_color2
        && ctx.color2 != Some(c2)
    {
        return false;
    }
    for pol_name in &stmt.match_policies {
        let Some(sub_pol) = config.policy.route_policies.get(pol_name) else {
            return false;
        };
        let mut sub_ctx = ctx.clone();
        let mut sub_default = None;
        let sub_out = evaluate_policy_outcome_with_options(
            config,
            sub_pol,
            ctx,
            &mut sub_ctx,
            options,
            session,
            depth + 1,
            &mut sub_default,
        );
        let ok = match sub_out {
            SymbolicOutcome::Permit => true,
            SymbolicOutcome::Deny => false,
            SymbolicOutcome::Fallthrough => sub_default == Some(RoutePolicyAction::Permit),
        };
        if !ok {
            return false;
        }
    }
    true
}

fn apply_concrete_as_path_mutations(
    stmt: &RoutePolicyStatement,
    ext: Option<&StatementExtension>,
    orig_ctx: &RoutePolicyContext,
    ctx: &mut RoutePolicyContext,
    rmw_orig: bool,
    session: BgpSessionContext,
) {
    if let Some(rep_expr) = effective_as_replace_all(stmt, ext) {
        let mut base = if rmw_orig {
            orig_ctx.as_path.clone()
        } else {
            ctx.as_path.clone()
        };
        if let Some(asn) = session.resolve_as(
            rep_expr,
            &base,
            DEFAULT_FALLBACK_LOCAL_AS,
            DEFAULT_FALLBACK_REMOTE_AS,
        ) {
            base.fill(asn);
        }
        ctx.as_path = base;
    }
    let prepend_exprs = effective_as_prepend(stmt, ext);
    if !prepend_exprs.is_empty() {
        let base = if rmw_orig {
            &orig_ctx.as_path
        } else {
            &ctx.as_path
        };
        let mut next = Vec::with_capacity(prepend_exprs.len() + base.len());
        for expr in prepend_exprs {
            if let Some(asn) = session.resolve_as(
                expr,
                base,
                DEFAULT_FALLBACK_LOCAL_AS,
                DEFAULT_FALLBACK_REMOTE_AS,
            ) {
                next.push(asn);
            }
        }
        next.extend(base.iter().copied());
        ctx.as_path = next;
    }
}

fn is_ext_comm(c: &str) -> bool {
    c.starts_with("rt:")
        || c.starts_with("soo:")
        || c.starts_with("target:")
        || c.starts_with("origin:")
}

fn apply_concrete_set_communities(
    stmt: &RoutePolicyStatement,
    ctx: &mut RoutePolicyContext,
    community_lists: &BTreeMap<String, CommunityList>,
) {
    if stmt.clear_communities {
        ctx.communities.retain(|c| is_ext_comm(c));
    }
    if stmt.set_communities.is_empty() {
        return;
    }
    let mut expanded = Vec::new();
    for item in &stmt.set_communities {
        for lit in hier_config_ir::routing::expand_community_list_literals(item, community_lists) {
            expanded.push(lit.to_string());
        }
    }
    let has_std = expanded.iter().any(|c| !is_ext_comm(c));
    let has_ext = expanded.iter().any(|c| is_ext_comm(c));
    if has_std && has_ext {
        ctx.communities = expanded.into_iter().collect();
    } else if has_ext {
        ctx.communities.retain(|c| !is_ext_comm(c));
        ctx.communities.extend(expanded);
    } else {
        ctx.communities.retain(|c| is_ext_comm(c));
        ctx.communities.extend(expanded);
    }
}

fn apply_concrete_community_mutations(
    stmt: &RoutePolicyStatement,
    orig_ctx: &RoutePolicyContext,
    ctx: &mut RoutePolicyContext,
    community_lists: &BTreeMap<String, CommunityList>,
    rmw_orig: bool,
) {
    apply_concrete_set_communities(stmt, ctx, community_lists);
    if !stmt.delete_communities.is_empty() {
        let mut base = if rmw_orig {
            orig_ctx.communities.clone()
        } else {
            ctx.communities.clone()
        };
        for del in &stmt.delete_communities {
            if del == "*" {
                base.clear();
            } else if let Some(cl) = community_lists.get(del) {
                base.retain(|c| !cl.matches(&BTreeSet::from([c.clone()])));
            } else {
                base.remove(del);
            }
        }
        ctx.communities = base;
    }
    if !stmt.add_communities.is_empty() {
        let mut base = if rmw_orig {
            orig_ctx.communities.clone()
        } else {
            ctx.communities.clone()
        };
        for comm in &stmt.add_communities {
            for lit in
                hier_config_ir::routing::expand_community_list_literals(comm, community_lists)
            {
                base.insert(lit.to_string());
            }
        }
        ctx.communities = base;
    }
}

fn apply_concrete_mutations_with_options(
    stmt: &RoutePolicyStatement,
    ext: Option<&StatementExtension>,
    orig_ctx: &RoutePolicyContext,
    ctx: &mut RoutePolicyContext,
    community_lists: &BTreeMap<String, CommunityList>,
    semantics: PolicyVendorSemantics,
    session: BgpSessionContext,
) {
    let rmw_orig = semantics.writes_read_original();

    if let Some(lp_op) = effective_lp_op(stmt, ext) {
        let base = if rmw_orig {
            orig_ctx.local_preference
        } else {
            ctx.local_preference
        };
        ctx.local_preference = lp_op.apply(base);
    }
    if let Some(med_op) = effective_med_op(stmt, ext) {
        let base = if rmw_orig {
            orig_ctx.metric
        } else {
            ctx.metric
        };
        ctx.metric = med_op.apply(base);
    } else if stmt.set_metric_multiplier.is_some() || stmt.set_metric_offset.is_some() {
        let base = if rmw_orig {
            orig_ctx.metric
        } else {
            ctx.metric
        };
        let mult = i128::from(stmt.set_metric_multiplier.unwrap_or(1));
        let off = i128::from(stmt.set_metric_offset.unwrap_or(0));
        let computed = (i128::from(base) * mult + off).clamp(0, i128::from(u32::MAX));
        ctx.metric = u32::try_from(computed).unwrap_or(u32::MAX);
    }
    if let Some(nh) = stmt.set_next_hop {
        ctx.next_hop = Some(nh);
    }
    if stmt.set_next_hop_self {
        ctx.next_hop_self = true;
    }
    apply_concrete_as_path_mutations(stmt, ext, orig_ctx, ctx, rmw_orig, session);
    apply_concrete_community_mutations(stmt, orig_ctx, ctx, community_lists, rmw_orig);
    if let Some(origin) = stmt.set_origin {
        ctx.origin = Some(origin);
    }
    if let Some(tag) = stmt.set_tag {
        ctx.tag = Some(tag);
    }
    if let Some(c) = stmt.set_color {
        ctx.color = Some(c);
    }
    if let Some(c2) = stmt.set_color2 {
        ctx.color2 = Some(c2);
    }
    if let Some(w) = stmt.set_weight {
        ctx.weight = Some(w);
    }
}

fn effective_lp_op(
    stmt: &RoutePolicyStatement,
    ext: Option<&StatementExtension>,
) -> Option<Uint32Op> {
    ext.and_then(|e| e.local_preference_op)
        .or_else(|| {
            stmt.set_local_preference_op.map(|op| match op {
                hier_config_ir::MetricOp::Set(v) => Uint32Op::Set(v),
                hier_config_ir::MetricOp::Add(v) => Uint32Op::Add(v),
                hier_config_ir::MetricOp::Subtract(v) => Uint32Op::Subtract(v),
            })
        })
        .or_else(|| stmt.set_local_preference.map(Uint32Op::Set))
}

fn effective_med_op(
    stmt: &RoutePolicyStatement,
    ext: Option<&StatementExtension>,
) -> Option<Uint32Op> {
    ext.and_then(|e| e.med_op)
        .or_else(|| {
            stmt.set_metric_op.map(|op| match op {
                hier_config_ir::MetricOp::Set(v) => Uint32Op::Set(v),
                hier_config_ir::MetricOp::Add(v) => Uint32Op::Add(v),
                hier_config_ir::MetricOp::Subtract(v) => Uint32Op::Subtract(v),
            })
        })
        .or_else(|| stmt.set_metric.map(Uint32Op::Set))
}

fn effective_as_replace_all(
    stmt: &RoutePolicyStatement,
    ext: Option<&StatementExtension>,
) -> Option<AsExpr> {
    ext.and_then(|e| e.as_path_replace_all)
        .or_else(|| stmt.set_as_path_replace_all.map(AsExpr::from_raw_asn))
}

fn effective_as_prepend(
    stmt: &RoutePolicyStatement,
    ext: Option<&StatementExtension>,
) -> Vec<AsExpr> {
    if let Some(e) = ext
        && !e.as_path_prepend.is_empty()
    {
        return e.as_path_prepend.clone();
    }
    stmt.set_as_path_prepend
        .iter()
        .copied()
        .map(AsExpr::from_raw_asn)
        .collect()
}

fn resolve_peer_group_policy_and_session(
    config: &NeutralConfig,
    peer_group_name: &str,
    direction: RoutePolicyDirection,
) -> (EffectivePolicy, BgpSessionContext) {
    for bgp in &config.routing.bgp_processes {
        if let Some(pg) = bgp.peer_groups.get(peer_group_name) {
            let eff = match direction {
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
            let session = BgpSessionContext {
                local_as: pg.local_as.or(Some(bgp.local_as)),
                remote_as: pg.remote_as,
                direction,
            };
            return (eff, session);
        }
    }
    let session = BgpSessionContext {
        local_as: config.routing.bgp_processes.first().map(|b| b.local_as),
        remote_as: None,
        direction,
    };
    (EffectivePolicy::PermitAll, session)
}

// ---------------------------------------------------------------------------
// Symbolic Execution State & Path Representation
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum CommunityOp {
    ClearStandard,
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

#[derive(Debug, Clone, PartialEq, Eq)]
enum AsPathOp {
    Prepend(Vec<AsExpr>),
    ReplaceAll(AsExpr),
}

fn apply_as_path_ops(initial: &[u32], ops: &[AsPathOp], session: BgpSessionContext) -> Vec<u32> {
    let mut current = initial.to_vec();
    for op in ops {
        match op {
            AsPathOp::ReplaceAll(expr) => {
                if let Some(asn) = session.resolve_as(
                    *expr,
                    &current,
                    DEFAULT_FALLBACK_LOCAL_AS,
                    DEFAULT_FALLBACK_REMOTE_AS,
                ) {
                    current.fill(asn);
                }
            }
            AsPathOp::Prepend(exprs) => {
                let mut next = Vec::with_capacity(exprs.len() + current.len());
                for expr in exprs {
                    if let Some(asn) = session.resolve_as(
                        *expr,
                        &current,
                        DEFAULT_FALLBACK_LOCAL_AS,
                        DEFAULT_FALLBACK_REMOTE_AS,
                    ) {
                        next.push(asn);
                    }
                }
                next.extend_from_slice(&current);
                current = next;
            }
        }
    }
    current
}

/// Computes `(min_added, max_added)` length delta contributed by `ops` when
/// applied to an input AS path, accounting for `LastAs` (which is a no-op on
/// an empty AS path).
fn as_path_ops_added_len_bounds(ops: &[AsPathOp]) -> (usize, usize) {
    let mut min_add = 0usize;
    let mut max_add = 0usize;
    let mut guaranteed_non_empty = false;
    for op in ops {
        if let AsPathOp::Prepend(exprs) = op {
            let mut stmt_non_last = 0usize;
            let mut stmt_last = 0usize;
            for expr in exprs {
                if matches!(expr, AsExpr::LastAs) {
                    stmt_last += 1;
                } else {
                    stmt_non_last += 1;
                }
            }
            min_add = min_add.saturating_add(stmt_non_last);
            if guaranteed_non_empty {
                min_add = min_add.saturating_add(stmt_last);
            }
            max_add = max_add.saturating_add(stmt_non_last + stmt_last);
            if stmt_non_last > 0 {
                guaranteed_non_empty = true;
            }
        }
    }
    (min_add, max_add)
}

/// Resolves the deterministic leading prefix produced by `ops` on an empty input
/// (used as a suffix-stripping hint for output AS-path regex/prefix synthesis).
fn resolved_literal_prepend_prefix(ops: &[AsPathOp], session: BgpSessionContext) -> Vec<u32> {
    apply_as_path_ops(&[], ops, session)
}

/// Exact closed-form representation of any sequence of BGP saturating 32-bit
/// unsigned operations (`Set`, `Add`, `Subtract`): `f(x) = clamp(x + delta, lo, hi)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Uint32Transform {
    delta: i64,
    lo: u32,
    hi: u32,
}

impl Default for Uint32Transform {
    fn default() -> Self {
        Self::identity()
    }
}

impl Uint32Transform {
    const fn identity() -> Self {
        Self {
            delta: 0,
            lo: 0,
            hi: u32::MAX,
        }
    }

    const fn constant(v: u32) -> Self {
        Self {
            delta: 0,
            lo: v,
            hi: v,
        }
    }

    fn apply_op(self, op: Uint32Op) -> Self {
        let max_shift = i64::from(u32::MAX) + 1;
        match op {
            Uint32Op::Set(v) => Self::constant(v),
            Uint32Op::Add(d) => Self {
                delta: (self.delta + i64::from(d)).clamp(-max_shift, max_shift),
                lo: self.lo.saturating_add(d),
                hi: self.hi.saturating_add(d),
            },
            Uint32Op::Subtract(d) => Self {
                delta: (self.delta - i64::from(d)).clamp(-max_shift, max_shift),
                lo: self.lo.saturating_sub(d),
                hi: self.hi.saturating_sub(d),
            },
        }
    }

    fn eval(self, x: u32) -> u32 {
        let shifted = i64::from(x) + self.delta;
        let clamped = shifted.clamp(i64::from(self.lo), i64::from(self.hi));
        u32::try_from(clamped).unwrap_or(self.hi)
    }

    fn preimage(self, out_range: &RangeInclusive<u32>) -> Option<RangeInclusive<u32>> {
        let out_lo = *out_range.start();
        let out_hi = *out_range.end();
        if out_lo > out_hi || self.hi < out_lo || self.lo > out_hi {
            return None;
        }
        let target_lo = out_lo.max(self.lo);
        let target_hi = out_hi.min(self.hi);
        let max_u32 = i64::from(u32::MAX);
        let pre_lo = if target_lo <= self.lo {
            0
        } else {
            let raw = (i64::from(target_lo) - self.delta).clamp(0, max_u32);
            u32::try_from(raw).unwrap_or(u32::MAX)
        };
        let pre_hi = if target_hi >= self.hi {
            u32::MAX
        } else {
            let raw = (i64::from(target_hi) - self.delta).clamp(0, max_u32);
            u32::try_from(raw).unwrap_or(0)
        };
        (pre_lo <= pre_hi).then_some(pre_lo..=pre_hi)
    }

    fn solve(
        self,
        input_range: Option<&RangeInclusive<u32>>,
        output_range: Option<&RangeInclusive<u32>>,
        preferred: u32,
    ) -> Option<u32> {
        let full = 0..=u32::MAX;
        let in_r = input_range.unwrap_or(&full);
        if in_r.start() > in_r.end() {
            return None;
        }
        let Some(out_r) = output_range else {
            return Some(pick_u32_from_range(in_r, preferred));
        };
        let pre = self.preimage(out_r)?;
        let inter = intersect_u32_range(in_r, &pre)?;
        Some(pick_u32_from_range(&inter, preferred))
    }

    fn find_diverging(
        self,
        other: Self,
        input_range: &RangeInclusive<u32>,
        preferred: u32,
    ) -> Option<u32> {
        let in_lo = *input_range.start();
        let in_hi = *input_range.end();
        if in_lo > in_hi {
            return None;
        }
        let mut cands = Vec::with_capacity(20);
        cands.push(preferred);
        cands.push(in_lo);
        cands.push(in_hi);
        cands.push(in_lo.saturating_add(1));
        cands.push(in_hi.saturating_sub(1));
        let max_u32 = i64::from(u32::MAX);
        for t in [self, other] {
            for bound in [t.lo, t.hi] {
                let bp = i64::from(bound) - t.delta;
                for off in [-1i64, 0, 1] {
                    if let Ok(v) = u32::try_from((bp + off).clamp(0, max_u32)) {
                        cands.push(v);
                    }
                }
            }
        }
        cands
            .into_iter()
            .find(|&x| input_range.contains(&x) && self.eval(x) != other.eval(x))
    }
}

#[derive(Debug, Clone)]
struct AsPathGuard {
    ops_before: Vec<AsPathOp>,
    session: BgpSessionContext,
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
    as_ops: Vec<AsPathOp>,
    local_preference: Uint32Transform,
    metric: Uint32Transform,
    set_tag: Option<u32>,
    set_origin: Option<BgpOrigin>,
    set_next_hop: Option<IpAddr>,
    default_action: Option<RoutePolicyAction>,
    match_against_orig: bool,
}

impl SymbolicPathState {
    fn apply_as_path_mutations(
        &mut self,
        stmt: &RoutePolicyStatement,
        ext: Option<&StatementExtension>,
        rmw_orig: bool,
    ) {
        if let Some(rep_expr) = effective_as_replace_all(stmt, ext) {
            if rmw_orig {
                self.as_ops.clear();
            }
            self.as_ops.push(AsPathOp::ReplaceAll(rep_expr));
        }
        let prepend_exprs = effective_as_prepend(stmt, ext);
        if !prepend_exprs.is_empty() {
            if rmw_orig {
                self.as_ops.clear();
            }
            self.as_ops.push(AsPathOp::Prepend(prepend_exprs));
        }
    }

    fn apply_community_mutations(&mut self, stmt: &RoutePolicyStatement, rmw_orig: bool) {
        if stmt.clear_communities {
            self.comm_ops.push(CommunityOp::ClearStandard);
        }
        if !stmt.set_communities.is_empty() {
            self.comm_ops
                .push(CommunityOp::Set(stmt.set_communities.clone()));
        }
        if !stmt.delete_communities.is_empty() {
            if rmw_orig {
                self.comm_ops.clear();
            }
            self.comm_ops
                .push(CommunityOp::Delete(stmt.delete_communities.clone()));
        }
        if !stmt.add_communities.is_empty() {
            if rmw_orig {
                self.comm_ops.clear();
            }
            self.comm_ops
                .push(CommunityOp::Add(stmt.add_communities.clone()));
        }
    }

    fn apply_mutations_with_options(
        &mut self,
        stmt: &RoutePolicyStatement,
        ext: Option<&StatementExtension>,
        semantics: PolicyVendorSemantics,
    ) {
        let rmw_orig = semantics.writes_read_original();

        if let Some(lp_op) = effective_lp_op(stmt, ext) {
            let base = if rmw_orig {
                Uint32Transform::identity()
            } else {
                self.local_preference
            };
            self.local_preference = base.apply_op(lp_op);
        }
        if let Some(med_op) = effective_med_op(stmt, ext) {
            let base = if rmw_orig {
                Uint32Transform::identity()
            } else {
                self.metric
            };
            self.metric = base.apply_op(med_op);
        } else if stmt.set_metric_multiplier.unwrap_or(1) == 1
            && let Some(off) = stmt.set_metric_offset
        {
            let base = if rmw_orig {
                Uint32Transform::identity()
            } else {
                self.metric
            };
            if let Ok(pos) = u32::try_from(off) {
                self.metric = base.apply_op(Uint32Op::Add(pos));
            } else if let Ok(neg) = u32::try_from(off.saturating_neg()) {
                self.metric = base.apply_op(Uint32Op::Subtract(neg));
            }
        }
        if let Some(nh) = stmt.set_next_hop {
            self.set_next_hop = Some(nh);
        }
        self.apply_as_path_mutations(stmt, ext, rmw_orig);
        self.apply_community_mutations(stmt, rmw_orig);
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
    let Some(policy) = config.policy.route_policies.get(policy_name) else {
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
            if config.policy.prefix_lists.contains_key(acl) {
                refs.prefix_lists.insert(acl.clone());
            }
        }
        collect_community_refs(config, stmt, refs);
        collect_as_path_refs(config, stmt, refs);
        if let Some(callee) = &stmt.call_policy {
            collect_policy_refs(config, callee, visited, refs);
        }
        for sub in &stmt.match_policies {
            collect_policy_refs(config, sub, visited, refs);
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
        if name == "*" {
            continue;
        }
        if let Some(cl) = config.policy.community_lists.get(name) {
            extract_community_list_atoms(cl, &mut refs.community_atoms);
        } else {
            refs.community_atoms.insert(name.clone());
        }
    }
    for c in stmt.set_communities.iter().chain(&stmt.add_communities) {
        if let Some(cl) = config.policy.community_lists.get(c) {
            extract_community_list_atoms(cl, &mut refs.community_atoms);
        } else {
            refs.community_atoms.insert(c.clone());
        }
    }
}

fn extract_community_list_atoms(cl: &CommunityList, out: &mut BTreeSet<String>) {
    for entry in &cl.entries {
        if cl.expanded {
            let stripped: Vec<&str> = entry
                .communities
                .iter()
                .map(|s| s.strip_prefix("extcomm:").unwrap_or(s.as_str()))
                .collect();
            let pattern = stripped.join(" ");
            let has_ext = entry.communities.iter().any(|s| s.starts_with("extcomm:"));
            for token in extract_community_tokens_from_regex(&pattern) {
                if has_ext && !is_ext_comm(&token) {
                    out.insert(format!("rt:{token}"));
                    out.insert(format!("soo:{token}"));
                } else {
                    out.insert(token);
                }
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

fn collect_options_refs(
    config: &NeutralConfig,
    options: &PolicyEvalOptions,
    refs: &mut PolicyRefs,
) {
    let session = options.effective_session(config);
    if let Some(local) = session.local_as {
        refs.as_numbers.insert(local);
    }
    if let Some(remote) = session.remote_as {
        refs.as_numbers.insert(remote);
    }
    for ext in options.statement_extensions.values() {
        for expr in &ext.as_path_prepend {
            if let AsExpr::Literal(asn) = *expr
                && asn != AUTO_AS_PLACEHOLDER
            {
                refs.as_numbers.insert(asn);
            }
        }
        if let Some(AsExpr::Literal(asn)) = ext.as_path_replace_all
            && asn != AUTO_AS_PLACEHOLDER
        {
            refs.as_numbers.insert(asn);
        }
    }
}

fn collect_as_path_refs(
    config: &NeutralConfig,
    stmt: &RoutePolicyStatement,
    refs: &mut PolicyRefs,
) {
    for ap_name in &stmt.match_as_path_lists {
        if let Some(ap) = config.policy.as_path_lists.get(ap_name) {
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
        if asn != AUTO_AS_PLACEHOLDER {
            refs.as_numbers.insert(asn);
        }
    }
    if let Some(asn) = stmt.set_as_path_replace_all
        && asn != AUTO_AS_PLACEHOLDER
    {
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
        .filter_map(|n| config.policy.prefix_lists.get(n))
    {
        for entry in &pl.entries {
            if let IpPrefix::V4(v4) = entry.prefix {
                add(v4);
            }
        }
    }
    for acl in refs
        .acls
        .iter()
        .filter_map(|n| config.ipv4_acls().and_then(|m| m.get(n)))
    {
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
        .filter_map(|n| config.policy.prefix_lists.get(n))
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
                .policy
                .prefix_lists
                .get(*name)
                .is_some_and(|pl| prefix_list_matches(pl, cand));
            sig.push(m);
        }
        for name in &acl_names {
            let m = if let Some(acl) = config.ipv4_acls().and_then(|m| m.get(*name))
                && matches!(cand, IpPrefix::V4(_))
            {
                acl_matches_route_prefix(acl, cand)
            } else if let Some(acl6) = config.ipv6_acls().and_then(|m| m.get(*name))
                && matches!(cand, IpPrefix::V6(_))
            {
                ipv6_acl_matches_route_prefix(acl6, cand)
            } else if let Some(pl) = config.policy.prefix_lists.get(*name) {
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
    if stmt.match_not_prefix_lists.iter().any(|name| {
        prefix_lists
            .get(name)
            .is_some_and(|pl| prefix_list_matches(pl, prefix))
    }) {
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

fn push_stmt_guards(
    state: &mut SymbolicPathState,
    stmt: &RoutePolicyStatement,
    expected: bool,
    semantics: PolicyVendorSemantics,
    session: BgpSessionContext,
) {
    let read_orig = state.match_against_orig || semantics.matches_read_original();
    if stmt_has_community_predicates(stmt) {
        state.comm_guards.push(CommunityGuard {
            ops_before: if read_orig {
                Vec::new()
            } else {
                state.comm_ops.clone()
            },
            match_communities: stmt.match_communities.clone(),
            match_not_communities: stmt.match_not_communities.clone(),
            expected,
        });
    }
    if stmt_has_as_path_predicates(stmt) {
        state.as_guards.push(AsPathGuard {
            ops_before: if read_orig {
                Vec::new()
            } else {
                state.as_ops.clone()
            },
            session,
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
    options: &PolicyEvalOptions,
) -> Vec<TerminalPath> {
    let session = options.effective_session(config);
    match eff {
        EffectivePolicy::PermitAll => vec![TerminalPath {
            outcome: SymbolicOutcome::Permit,
            state: SymbolicPathState::default(),
        }],
        EffectivePolicy::Single(name) => {
            let Some(policy) = config.policy.route_policies.get(name) else {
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
                options,
                session,
                SymbolicPathState::default(),
                &mut out,
            );
            for p in &mut out {
                if p.outcome == SymbolicOutcome::Fallthrough {
                    p.outcome = match p.state.default_action {
                        Some(RoutePolicyAction::Permit) => SymbolicOutcome::Permit,
                        _ => SymbolicOutcome::Deny,
                    };
                }
            }
            out
        }
        EffectivePolicy::Chain(names) => {
            let mut active = vec![SymbolicPathState::default()];
            let mut finished = Vec::new();
            for name in names {
                let Some(policy) = config.policy.route_policies.get(name) else {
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
                    explore_policy(
                        config, policy, prefix, 0, 0, false, 0, options, session, st, &mut paths,
                    );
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
                let outcome = match st.default_action {
                    Some(RoutePolicyAction::Permit) => SymbolicOutcome::Permit,
                    _ => SymbolicOutcome::Deny,
                };
                finished.push(TerminalPath { outcome, state: st });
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
    options: &PolicyEvalOptions,
    session: BgpSessionContext,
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
        &config.policy.prefix_lists,
        config.ipv4_acls_or_empty(),
        config.ipv6_acls_or_empty(),
    ) {
        explore_policy(
            config,
            policy,
            prefix,
            idx + 1,
            steps + 1,
            matched_permit,
            depth,
            options,
            session,
            state,
            out,
        );
        return;
    }

    // Branch 1: Statement matches.
    {
        let mut match_state = state.clone();
        push_stmt_guards(
            &mut match_state,
            stmt,
            true,
            options.vendor_semantics,
            session,
        );
        explore_matched_statement(
            config,
            policy,
            stmt,
            prefix,
            idx,
            steps,
            matched_permit,
            depth,
            options,
            session,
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
        options,
        session,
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
    options: &PolicyEvalOptions,
    session: BgpSessionContext,
    state: SymbolicPathState,
    out: &mut Vec<TerminalPath>,
) {
    let has_comm = stmt_has_community_predicates(stmt);
    let has_as = stmt_has_as_path_predicates(stmt);
    let read_orig = state.match_against_orig || options.vendor_semantics.matches_read_original();

    if has_comm && has_as {
        let mut fail_comm = state.clone();
        fail_comm.comm_guards.push(CommunityGuard {
            ops_before: if read_orig {
                Vec::new()
            } else {
                fail_comm.comm_ops.clone()
            },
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
            options,
            session,
            fail_comm,
            out,
        );

        let mut fail_as = state;
        fail_as.comm_guards.push(CommunityGuard {
            ops_before: if read_orig {
                Vec::new()
            } else {
                fail_as.comm_ops.clone()
            },
            match_communities: stmt.match_communities.clone(),
            match_not_communities: stmt.match_not_communities.clone(),
            expected: true,
        });
        fail_as.as_guards.push(AsPathGuard {
            ops_before: if read_orig {
                Vec::new()
            } else {
                fail_as.as_ops.clone()
            },
            session,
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
            options,
            session,
            fail_as,
            out,
        );
    } else if has_comm || has_as {
        let mut skip_state = state;
        push_stmt_guards(
            &mut skip_state,
            stmt,
            false,
            options.vendor_semantics,
            session,
        );
        explore_policy(
            config,
            policy,
            prefix,
            idx + 1,
            steps + 1,
            matched_permit,
            depth,
            options,
            session,
            skip_state,
            out,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn resolve_symbolic_match_policies(
    config: &NeutralConfig,
    policy: &RoutePolicy,
    match_policies: &[String],
    prefix: IpPrefix,
    idx: usize,
    steps: usize,
    matched_permit: bool,
    depth: usize,
    options: &PolicyEvalOptions,
    session: BgpSessionContext,
    initial_state: SymbolicPathState,
    out: &mut Vec<TerminalPath>,
) -> Vec<SymbolicPathState> {
    let mut active_states = vec![initial_state];
    for sub_name in match_policies {
        let Some(sub_pol) = config.policy.route_policies.get(sub_name) else {
            for st in active_states {
                explore_policy(
                    config,
                    policy,
                    prefix,
                    idx + 1,
                    steps + 1,
                    matched_permit,
                    depth,
                    options,
                    session,
                    st,
                    out,
                );
            }
            return Vec::new();
        };
        let mut next_matched = Vec::new();
        for st in active_states {
            let saved_ops = (
                st.comm_ops.clone(),
                st.as_ops.clone(),
                st.local_preference,
                st.metric,
                st.set_tag,
                st.set_origin,
                st.set_next_hop,
                st.default_action,
            );
            let mut sub_state = st;
            sub_state.default_action = None;
            let mut sub_paths = Vec::new();
            explore_policy(
                config,
                sub_pol,
                prefix,
                0,
                0,
                false,
                depth + 1,
                options,
                session,
                sub_state,
                &mut sub_paths,
            );
            for sp in sub_paths {
                let mut restored = sp.state;
                restored.comm_ops.clone_from(&saved_ops.0);
                restored.as_ops.clone_from(&saved_ops.1);
                restored.local_preference = saved_ops.2;
                restored.metric = saved_ops.3;
                restored.set_tag = saved_ops.4;
                restored.set_origin = saved_ops.5;
                restored.set_next_hop = saved_ops.6;
                let sub_ok = match sp.outcome {
                    SymbolicOutcome::Permit => true,
                    SymbolicOutcome::Deny => false,
                    SymbolicOutcome::Fallthrough => {
                        restored.default_action == Some(RoutePolicyAction::Permit)
                    }
                };
                restored.default_action = saved_ops.7;
                if sub_ok {
                    next_matched.push(restored);
                } else {
                    explore_policy(
                        config,
                        policy,
                        prefix,
                        idx + 1,
                        steps + 1,
                        matched_permit,
                        depth,
                        options,
                        session,
                        restored,
                        out,
                    );
                }
            }
        }
        active_states = next_matched;
        if active_states.is_empty() {
            return Vec::new();
        }
    }
    active_states
}

#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    clippy::cognitive_complexity
)]
fn explore_matched_statement(
    config: &NeutralConfig,
    policy: &RoutePolicy,
    stmt: &RoutePolicyStatement,
    prefix: IpPrefix,
    idx: usize,
    steps: usize,
    matched_permit: bool,
    depth: usize,
    options: &PolicyEvalOptions,
    session: BgpSessionContext,
    state: SymbolicPathState,
    out: &mut Vec<TerminalPath>,
) {
    let active_states = resolve_symbolic_match_policies(
        config,
        policy,
        &stmt.match_policies,
        prefix,
        idx,
        steps,
        matched_permit,
        depth,
        options,
        session,
        state,
        out,
    );
    for mut cur_state in active_states {
        if let Some(def_act) = stmt.set_default_action {
            cur_state.default_action = Some(def_act);
        }
        if stmt.action == RoutePolicyAction::Deny {
            out.push(TerminalPath {
                outcome: SymbolicOutcome::Deny,
                state: cur_state,
            });
            continue;
        }

        let ext = options.extension_for(&policy.name, idx);
        cur_state.apply_mutations_with_options(stmt, ext, options.vendor_semantics);

        let flow = stmt.effective_on_match();
        if stmt.fallthrough {
            match flow {
                hier_config_ir::TermFlow::NextPolicy { match_original } => {
                    if match_original {
                        cur_state.match_against_orig = true;
                    }
                    out.push(TerminalPath {
                        outcome: SymbolicOutcome::Fallthrough,
                        state: cur_state,
                    });
                }
                hier_config_ir::TermFlow::NextTerm {
                    target_seq,
                    match_original,
                } => {
                    if match_original {
                        cur_state.match_against_orig = true;
                    }
                    let next_idx = target_seq
                        .and_then(|seq| resolve_continue_target(policy, idx, seq))
                        .unwrap_or(idx + 1);
                    explore_policy(
                        config,
                        policy,
                        prefix,
                        next_idx,
                        steps + 1,
                        matched_permit,
                        depth,
                        options,
                        session,
                        cur_state,
                        out,
                    );
                }
                hier_config_ir::TermFlow::Terminate => {
                    explore_policy(
                        config,
                        policy,
                        prefix,
                        idx + 1,
                        steps + 1,
                        matched_permit,
                        depth,
                        options,
                        session,
                        cur_state,
                        out,
                    );
                }
            }
            continue;
        }

        let post_call_states: Vec<SymbolicPathState> = if let Some(callee_name) = &stmt.call_policy
        {
            let Some(callee) = config.policy.route_policies.get(callee_name) else {
                out.push(TerminalPath {
                    outcome: SymbolicOutcome::Deny,
                    state: cur_state,
                });
                continue;
            };
            let saved_def = cur_state.default_action;
            cur_state.default_action = None;
            let mut callee_paths = Vec::new();
            explore_policy(
                config,
                callee,
                prefix,
                0,
                0,
                false,
                depth + 1,
                options,
                session,
                cur_state,
                &mut callee_paths,
            );
            let mut permitted_states = Vec::new();
            for mut cp in callee_paths {
                let callee_ok = match cp.outcome {
                    SymbolicOutcome::Permit => true,
                    SymbolicOutcome::Deny => false,
                    SymbolicOutcome::Fallthrough => {
                        cp.state.default_action == Some(RoutePolicyAction::Permit)
                    }
                };
                cp.state.default_action = saved_def;
                if callee_ok {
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
            vec![cur_state]
        };

        for mut st in post_call_states {
            match flow {
                hier_config_ir::TermFlow::NextTerm {
                    target_seq,
                    match_original,
                } => {
                    if match_original {
                        st.match_against_orig = true;
                    }
                    let next_idx = resolve_continue_target(policy, idx, target_seq.unwrap_or(0));
                    if let Some(next) = next_idx {
                        explore_policy(
                            config,
                            policy,
                            prefix,
                            next,
                            steps + 1,
                            true,
                            depth,
                            options,
                            session,
                            st,
                            out,
                        );
                    } else {
                        out.push(TerminalPath {
                            outcome: SymbolicOutcome::Permit,
                            state: st,
                        });
                    }
                }
                hier_config_ir::TermFlow::NextPolicy { match_original } => {
                    if match_original {
                        st.match_against_orig = true;
                    }
                    out.push(TerminalPath {
                        outcome: SymbolicOutcome::Fallthrough,
                        state: st,
                    });
                }
                hier_config_ir::TermFlow::Terminate => {
                    out.push(TerminalPath {
                        outcome: SymbolicOutcome::Permit,
                        state: st,
                    });
                }
            }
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
            CommunityOp::ClearStandard => {
                current.retain(|c| is_ext_comm(c));
            }
            CommunityOp::Set(set_comms) => {
                let mut expanded = Vec::new();
                for item in set_comms {
                    for lit in hier_config_ir::routing::expand_community_list_literals(
                        item,
                        community_lists,
                    ) {
                        expanded.push(lit.to_string());
                    }
                }
                let has_std = expanded.iter().any(|c| !is_ext_comm(c));
                let has_ext = expanded.iter().any(|c| is_ext_comm(c));
                if has_std && has_ext {
                    current = expanded.into_iter().collect();
                } else if has_ext {
                    current.retain(|c| !is_ext_comm(c));
                    current.extend(expanded);
                } else {
                    current.retain(|c| is_ext_comm(c));
                    current.extend(expanded);
                }
            }
            CommunityOp::Delete(del_comms) => {
                for del in del_comms {
                    if del == "*" {
                        current.clear();
                    } else if let Some(cl) = community_lists.get(del) {
                        current.retain(|c| !cl.matches(&BTreeSet::from([c.clone()])));
                    } else {
                        current.remove(del);
                    }
                }
            }
            CommunityOp::Add(add_comms) => {
                for c in add_comms {
                    for lit in
                        hier_config_ir::routing::expand_community_list_literals(c, community_lists)
                    {
                        current.insert(lit.to_string());
                    }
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
            .all(|g| eval_community_guard(&candidate, g, &config.policy.community_lists))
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
    let current = apply_as_path_ops(initial, &guard.ops_before, guard.session);

    let list_ok = guard.match_as_path_lists.is_empty()
        || guard.match_as_path_lists.iter().any(|name| {
            config
                .policy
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
    output_len: Option<(&RangeInclusive<u32>, (usize, usize))>,
) -> Option<(usize, usize)> {
    let mut min_len: u32 = input.as_path_length.as_ref().map_or(0, |r| *r.start());
    let mut max_len: u32 = input.as_path_length.as_ref().map_or(u32::MAX, |r| *r.end());

    if let Some(in_pref) = &input.as_path_prefix {
        let pref_len = u32::try_from(in_pref.len()).unwrap_or(u32::MAX);
        min_len = min_len.max(pref_len);
    }

    for g in guards {
        if g.expected {
            let (min_add, max_add) = as_path_ops_added_len_bounds(&g.ops_before);
            let min_add_u32 = u32::try_from(min_add).unwrap_or(u32::MAX);
            let max_add_u32 = u32::try_from(max_add).unwrap_or(u32::MAX);
            if let Some(ge) = g.match_as_path_length_ge {
                min_len = min_len.max(ge.saturating_sub(max_add_u32));
            }
            if let Some(le) = g.match_as_path_length_le {
                if le < min_add_u32 {
                    return None;
                }
                max_len = max_len.min(le - min_add_u32);
            }
        }
    }

    if let Some((out_range, (min_add, max_add))) = output_len {
        let min_add_u32 = u32::try_from(min_add).unwrap_or(u32::MAX);
        let max_add_u32 = u32::try_from(max_add).unwrap_or(u32::MAX);
        min_len = min_len.max(out_range.start().saturating_sub(max_add_u32));
        if *out_range.end() < min_add_u32 {
            return None;
        }
        max_len = max_len.min(out_range.end() - min_add_u32);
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

#[allow(clippy::too_many_arguments)]
fn build_as_path_candidates(
    refs: &PolicyRefs,
    input: &BgpRouteConstraints,
    output: Option<&BgpRouteConstraints>,
    known_prepend: &[u32],
    extra_target_lens: &[usize],
    min_len: usize,
    max_len: usize,
) -> Vec<Vec<u32>> {
    let mut asn_set = refs.as_numbers.clone();
    if let Some(re) = &input.as_path_regex {
        extract_asns_from_regex(re, &mut asn_set);
    }
    if let Some(pref) = &input.as_path_prefix {
        asn_set.extend(pref.iter().copied());
    }
    if let Some(out) = output {
        if let Some(re) = &out.as_path_regex {
            extract_asns_from_regex(re, &mut asn_set);
        }
        if let Some(pref) = &out.as_path_prefix {
            asn_set.extend(pref.iter().copied());
        }
    }
    asn_set.extend(known_prepend.iter().copied());
    let [fresh1, fresh2] = fresh_asns(&asn_set);

    let mut alphabet: Vec<u32> = asn_set.into_iter().take(12).collect();
    alphabet.push(fresh1);
    alphabet.push(fresh2);

    let mut candidates: Vec<Vec<u32>> = Vec::new();
    if min_len == 0 {
        candidates.push(Vec::new());
    }
    append_prefix_as_path_candidates(
        input,
        output,
        known_prepend,
        fresh1,
        min_len,
        max_len,
        &mut candidates,
    );
    append_regex_as_path_candidates(
        refs,
        input,
        output,
        known_prepend,
        fresh1,
        min_len,
        max_len,
        &mut candidates,
    );
    append_short_as_path_candidates(&alphabet, min_len, max_len, &mut candidates);
    append_target_len_as_path_candidates(
        &alphabet,
        fresh1,
        min_len,
        max_len,
        extra_target_lens,
        &mut candidates,
    );
    candidates
}

fn push_padded_as_sequence(
    seq: &[u32],
    fresh: u32,
    min_len: usize,
    max_len: usize,
    out_cands: &mut Vec<Vec<u32>>,
) {
    if seq.len() >= min_len && seq.len() <= max_len {
        out_cands.push(seq.to_vec());
    }
    if seq.len() < min_len && min_len <= 16 && min_len <= max_len {
        let mut right_pad = seq.to_vec();
        right_pad.resize(min_len, fresh);
        out_cands.push(right_pad);

        let mut left_pad = vec![fresh; min_len - seq.len()];
        left_pad.extend_from_slice(seq);
        out_cands.push(left_pad);
    }
}

fn append_prefix_as_path_candidates(
    input: &BgpRouteConstraints,
    output: Option<&BgpRouteConstraints>,
    known_prepend: &[u32],
    fresh: u32,
    min_len: usize,
    max_len: usize,
    out_cands: &mut Vec<Vec<u32>>,
) {
    if let Some(in_pref) = &input.as_path_prefix {
        push_padded_as_sequence(in_pref, fresh, min_len, max_len, out_cands);
    }
    if let Some(out) = output
        && let Some(out_pref) = &out.as_path_prefix
    {
        push_padded_as_sequence(out_pref, fresh, min_len, max_len, out_cands);
        if !known_prepend.is_empty()
            && let Some(rest) = out_pref.strip_prefix(known_prepend)
        {
            push_padded_as_sequence(rest, fresh, min_len, max_len, out_cands);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn append_regex_as_path_candidates(
    refs: &PolicyRefs,
    input: &BgpRouteConstraints,
    output: Option<&BgpRouteConstraints>,
    known_prepend: &[u32],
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
        push_padded_as_sequence(&seq, fresh, min_len, max_len, out_cands);
        if !known_prepend.is_empty()
            && let Some(rest) = seq.strip_prefix(known_prepend)
        {
            push_padded_as_sequence(rest, fresh, min_len, max_len, out_cands);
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
    extra_target_lens: &[usize],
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
    for &t in extra_target_lens {
        if t > 0 && t <= 32 {
            target_lens.insert(t);
        }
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

#[allow(clippy::too_many_arguments)]
fn solve_as_path(
    config: &NeutralConfig,
    refs: &PolicyRefs,
    guards: &[&AsPathGuard],
    input: &BgpRouteConstraints,
    output: Option<&BgpRouteConstraints>,
    known_prepend: &[u32],
    extra_target_lens: &[usize],
    output_len_hint: Option<(&RangeInclusive<u32>, (usize, usize))>,
    extra_check: impl Fn(&[u32]) -> bool,
) -> Option<Vec<u32>> {
    let (min_len, max_len) = compute_as_path_length_bounds(guards, input, output_len_hint)?;

    let candidates = build_as_path_candidates(
        refs,
        input,
        output,
        known_prepend,
        extra_target_lens,
        min_len,
        max_len,
    );
    for cand in candidates {
        if let Some(in_re) = &input.as_path_regex
            && !matches_as_path_regex(in_re, &cand)
        {
            continue;
        }
        if let Some(in_pref) = &input.as_path_prefix
            && !cand.starts_with(in_pref)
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
    options: &PolicyEvalOptions,
) -> Option<RoutePolicyWitness> {
    let eff = EffectivePolicy::from_name(policy_name);
    let session = options.effective_session(config);
    let mut refs = PolicyRefs::default();
    collect_effective_refs(config, &eff, &mut refs);
    collect_options_refs(config, options, &mut refs);

    let prefixes = collect_atomic_prefixes(config, &refs, input, output);
    let comm_universe = build_community_universe(&refs, input, output, false);

    for prefix in prefixes {
        let paths = enumerate_effective_paths(config, &eff, prefix, options);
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
                            session,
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
                            session,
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
                        session,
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
                    session,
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
                    options,
                )
            {
                return Some(verified);
            }
        }
    }

    None
}

#[allow(clippy::too_many_arguments)]
fn synthesize_for_output(
    config: &NeutralConfig,
    refs: &PolicyRefs,
    comm_universe: &[String],
    prefix: IpPrefix,
    state: &SymbolicPathState,
    session: BgpSessionContext,
    input: &BgpRouteConstraints,
    output: Option<&BgpRouteConstraints>,
) -> Option<SymbolicBgpRoute> {
    if let Some(out_c) = output
        && !out_c.prefixes.is_empty()
        && !out_c.prefixes.iter().any(|c| c.matches(prefix))
    {
        return None;
    }

    let lp = state.local_preference.solve(
        input.local_preference.as_ref(),
        output.and_then(|o| o.local_preference.as_ref()),
        DEFAULT_LOCAL_PREFERENCE,
    )?;
    let med = state.metric.solve(
        input.med.as_ref(),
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
        let out_comms = apply_community_ops(cand, &state.comm_ops, &config.policy.community_lists);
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
    let added_bounds = as_path_ops_added_len_bounds(&state.as_ops);
    let known_prepend = resolved_literal_prepend_prefix(&state.as_ops, session);
    let out_len_hint = output
        .and_then(|o| o.as_path_length.as_ref())
        .map(|r| (r, added_bounds));
    let as_path = solve_as_path(
        config,
        refs,
        &as_guards,
        input,
        output,
        &known_prepend,
        &[],
        out_len_hint,
        |cand| {
            let Some(out_c) = output else {
                return true;
            };
            let out_ap = apply_as_path_ops(cand, &state.as_ops, session);
            let re_ok = out_c
                .as_path_regex
                .as_deref()
                .is_none_or(|re| matches_as_path_regex(re, &out_ap));
            let len_ok = out_c.as_path_length.as_ref().is_none_or(|r| {
                let len = u32::try_from(out_ap.len()).unwrap_or(u32::MAX);
                r.contains(&len)
            });
            let pref_ok = out_c
                .as_path_prefix
                .as_deref()
                .is_none_or(|pref| out_ap.starts_with(pref));
            re_ok && len_ok && pref_ok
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
#[allow(clippy::too_many_arguments)]
fn synthesize_for_violated_output(
    config: &NeutralConfig,
    refs: &PolicyRefs,
    comm_universe: &[String],
    prefix: IpPrefix,
    state: &SymbolicPathState,
    session: BgpSessionContext,
    input: &BgpRouteConstraints,
    out_c: &BgpRouteConstraints,
) -> Option<SymbolicBgpRoute> {
    if !out_c.prefixes.is_empty() && !out_c.prefixes.iter().any(|c| c.matches(prefix)) {
        return synthesize_for_output(
            config,
            refs,
            comm_universe,
            prefix,
            state,
            session,
            input,
            None,
        );
    }

    for alt in build_single_field_violation_constraints(out_c) {
        if let Some(r) = synthesize_for_output(
            config,
            refs,
            comm_universe,
            prefix,
            state,
            session,
            input,
            Some(&alt),
        ) {
            return Some(r);
        }
    }

    if out_c.as_path_regex.is_some()
        || out_c.as_path_length.is_some()
        || out_c.as_path_prefix.is_some()
    {
        let base = synthesize_for_output(
            config,
            refs,
            comm_universe,
            prefix,
            state,
            session,
            input,
            None,
        )?;
        let as_guards: Vec<&AsPathGuard> = state.as_guards.iter().collect();
        let known_prepend = resolved_literal_prepend_prefix(&state.as_ops, session);
        let (min_add, _) = as_path_ops_added_len_bounds(&state.as_ops);
        let mut extra_lens = Vec::new();
        if let Some(r) = &out_c.as_path_length {
            let over = usize::try_from(*r.end())
                .unwrap_or(usize::MAX)
                .saturating_add(1)
                .saturating_sub(min_add);
            if over <= 32 {
                extra_lens.push(over);
            }
        }
        let bad_as_path = solve_as_path(
            config,
            refs,
            &as_guards,
            input,
            Some(out_c),
            &known_prepend,
            &extra_lens,
            None,
            |cand| {
                let out_ap = apply_as_path_ops(cand, &state.as_ops, session);
                let regex_fails = out_c
                    .as_path_regex
                    .as_deref()
                    .is_some_and(|re| !matches_as_path_regex(re, &out_ap));
                let len_fails = out_c.as_path_length.as_ref().is_some_and(|r| {
                    let len = u32::try_from(out_ap.len()).unwrap_or(u32::MAX);
                    !r.contains(&len)
                });
                let pref_fails = out_c
                    .as_path_prefix
                    .as_deref()
                    .is_some_and(|pref| !out_ap.starts_with(pref));
                regex_fails || len_fails || pref_fails
            },
        )?;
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
    options: &PolicyEvalOptions,
) -> Option<RoutePolicyWitness> {
    if !input_constraints.matches(&input_route) {
        return None;
    }
    let (actual_action, actual_output) = eff.evaluate_with_options(config, &input_route, options);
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

#[allow(clippy::too_many_arguments)]
fn compare_effective_policies(
    config: &NeutralConfig,
    eff_a: &EffectivePolicy,
    eff_b: &EffectivePolicy,
    label_a: &str,
    label_b: &str,
    input: &BgpRouteConstraints,
    options_a: &PolicyEvalOptions,
    options_b: &PolicyEvalOptions,
) -> Option<RoutePolicyDiffWitness> {
    let session_a = options_a.effective_session(config);
    let session_b = options_b.effective_session(config);
    let mut refs = PolicyRefs::default();
    collect_effective_refs(config, eff_a, &mut refs);
    collect_effective_refs(config, eff_b, &mut refs);
    collect_options_refs(config, options_a, &mut refs);
    collect_options_refs(config, options_b, &mut refs);

    let prefixes = collect_atomic_prefixes(config, &refs, input, None);
    let comm_universe = build_community_universe(&refs, input, None, true);

    for prefix in prefixes {
        let paths_a = enumerate_effective_paths(config, eff_a, prefix, options_a);
        let paths_b = enumerate_effective_paths(config, eff_b, prefix, options_b);

        for pa in &paths_a {
            for pb in &paths_b {
                if let Some(input_route) = find_pair_divergence(
                    config,
                    &refs,
                    &comm_universe,
                    prefix,
                    pa,
                    pb,
                    session_a,
                    session_b,
                    input,
                ) && let Some(witness) = verify_diff_witness(
                    config,
                    eff_a,
                    eff_b,
                    label_a,
                    label_b,
                    input_route,
                    input,
                    options_a,
                    options_b,
                ) {
                    return Some(witness);
                }
            }
        }
    }

    None
}

#[allow(clippy::too_many_arguments)]
fn find_pair_divergence(
    config: &NeutralConfig,
    refs: &PolicyRefs,
    comm_universe: &[String],
    prefix: IpPrefix,
    pa: &TerminalPath,
    pb: &TerminalPath,
    session_a: BgpSessionContext,
    session_b: BgpSessionContext,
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

    if act_a != act_b || pa.state.set_next_hop != pb.state.set_next_hop {
        return synthesize_joint_route(
            config,
            refs,
            comm_universe,
            prefix,
            &comm_guards,
            &as_guards,
            input,
            None,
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
        None,
    ) && apply_diverging_scalar(&mut base, &pa.state, &pb.state, input)
    {
        return Some(base);
    }

    if let Some(as_diff) = synthesize_joint_route(
        config,
        refs,
        comm_universe,
        prefix,
        &comm_guards,
        &as_guards,
        input,
        None,
        Some((&pa.state.as_ops, session_a, &pb.state.as_ops, session_b)),
    ) {
        return Some(as_diff);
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
        None,
    )
}

fn apply_diverging_scalar(
    route: &mut SymbolicBgpRoute,
    sa: &SymbolicPathState,
    sb: &SymbolicPathState,
    input: &BgpRouteConstraints,
) -> bool {
    let full = 0..=u32::MAX;
    if let Some(lp) = sa.local_preference.find_diverging(
        sb.local_preference,
        input.local_preference.as_ref().unwrap_or(&full),
        DEFAULT_LOCAL_PREFERENCE,
    ) {
        route.local_preference = lp;
        return true;
    }
    if let Some(med) =
        sa.metric
            .find_diverging(sb.metric, input.med.as_ref().unwrap_or(&full), DEFAULT_MED)
    {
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
    require_as_diff: Option<(
        &[AsPathOp],
        BgpSessionContext,
        &[AsPathOp],
        BgpSessionContext,
    )>,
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
        let out_a = apply_community_ops(cand, ops_a, &config.policy.community_lists);
        let out_b = apply_community_ops(cand, ops_b, &config.policy.community_lists);
        out_a != out_b
    })?;

    let as_path = solve_as_path(
        config,
        refs,
        as_guards,
        input,
        None,
        &[],
        &[],
        None,
        |cand| {
            let Some((ops_a, sess_a, ops_b, sess_b)) = require_as_diff else {
                return true;
            };
            let out_a = apply_as_path_ops(cand, ops_a, sess_a);
            let out_b = apply_as_path_ops(cand, ops_b, sess_b);
            out_a != out_b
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

#[allow(clippy::too_many_arguments)]
fn verify_diff_witness(
    config: &NeutralConfig,
    eff_a: &EffectivePolicy,
    eff_b: &EffectivePolicy,
    label_a: &str,
    label_b: &str,
    input_route: SymbolicBgpRoute,
    input_constraints: &BgpRouteConstraints,
    options_a: &PolicyEvalOptions,
    options_b: &PolicyEvalOptions,
) -> Option<RoutePolicyDiffWitness> {
    if !input_constraints.matches(&input_route) {
        return None;
    }
    let (action_a, output_a) = eff_a.evaluate_with_options(config, &input_route, options_a);
    let (action_b, output_b) = eff_b.evaluate_with_options(config, &input_route, options_b);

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
