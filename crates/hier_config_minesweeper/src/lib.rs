//! Pure-Rust Minesweeper symbolic BGP route-policy verification engine.
//!
//! Provides exact, deterministic symbolic verification of `RoutePolicy` definitions
//! without any external SMT solver dependency:
//! - [`search_route_policy`] / [`try_search_route_policy`] / [`search_route_policy_all`]:
//!   compiles a route policy into a DAG-merged `TransferSummary` over a shared
//!   [`BddArena`] encoding `(PrefixClass, NextHopAtom,
//!   EnvPredicates, CommunityAtoms)` and solves symbolic AS-path constraints via a
//!   bounded product-DFA BFS solver and affine scalar constraints via exact `i128`
//!   preimages.
//! - [`compare_route_policies`] / [`try_compare_route_policies`]: proves semantic
//!   equivalence of two policies over a symbolic input space or produces a concrete
//!   [`RoutePolicyDiffWitness`].
//! - [`compare_peer_group_policies`] / [`compare_neighbor_policies`]: compares full
//!   effective inbound or outbound BGP peer pipelines (`distribute_list`, `filter_list`,
//!   `send_community`, `send_extended_community`, `next_hop_self`, `weight`,
//!   `local_as_no_prepend`/`replace_as`, `as_override`, `remove_private_as`,
//!   `allowas_in`, `suppress_peer_as_on_export`/`advertise_peer_as`,
//!   `default_local_preference`, `maxas_limit`, `undefined_route_map_permits`, and
//!   `ipv6_unicast`).
//!
//! Every synthesized witness is independently re-evaluated through the unified
//! concrete evaluator (`hier_config_ir::evaluate_route_policy_with_env` /
//! `evaluate_policy_chain_with_env`), surfacing any symbolic-vs-concrete mismatch
//! explicitly via [`MinesweeperError::WitnessReplayMismatch`] and
//! [`MinesweeperStats::witness_mismatch_count`].

#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::assert_is_empty))]

#[allow(dead_code)]
pub(crate) mod as_path_dfa;
#[allow(dead_code)]
pub(crate) mod communities;
mod cross_snapshot;
#[allow(dead_code)]
pub(crate) mod prefix_basis;
#[allow(dead_code)]
pub(crate) mod scalars;
pub(crate) mod transfer_bdd;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ops::RangeInclusive;

use hier_config_ir::{
    BgpNeighbor, BgpOrigin, BgpProcess, IpPrefix, Ipv4Prefix, Ipv6Prefix, NeutralConfig,
    PolicyStatementOverride, RoutePolicyAction, RoutePolicyContext, RouteSourceProtocol,
    matches_as_path_regex, route_communities_contain_equiv, route_protocol_token_matches,
};
use serde::{Deserialize, Serialize};

pub use cross_snapshot::{
    REFERENCE_NAME_PREFIX, compare_peer_group_policies_across, compare_route_policies_across,
    merge_reference_catalog, try_compare_peer_group_policies_across,
    try_compare_route_policies_across,
};
pub use hier_config_ir::{
    AUTO_AS_PLACEHOLDER, AsExpr, BgpSessionContext, PolicyVendorSemantics, RoutePolicyDirection,
};
pub use transfer_bdd::{
    DEFAULT_MAX_MINESWEEPER_BDD_NODES, MAX_ACTIVE_FRONTIER_STATES, PolicyTransferCache,
};

use hier_config_symbolic::bdd::{BddArena, BddId, BddLimitError, BddVar};

use self::as_path_dfa::{
    AsPathAutomatonError, AsPathGuard, OutputAsPathSpec, apply_as_path_ops, try_solve_as_path_exact,
};
use self::communities::{CommunityError, CommunityReadMode, SymbolicCommState};
use self::prefix_basis::{NextHopAtom, PrefixClassId, encode_ordinal, solve_next_hop_self};
use self::scalars::{
    ConcreteEnvAssignment, Uint32AffineTransform, complement_u32_range,
    find_diverging_med_plus_igp, find_diverging_optional_u32, intersect_u32_range,
    normalize_vrf_instance_name, pick_u32_from_range, solve_med_plus_igp, solve_optional_u32,
    solve_origin, solve_scalar_u32, u32_op_to_metric_op,
};
use self::transfer_bdd::{
    AsPathGuardKey, CompareCacheKey, DomainContext, EffectivePeerPolicy, ExtraMedGuard,
    SearchCacheKey, TerminalClass, TransferSummary, build_domain_context,
    collect_peer_policies_refs, compile_peer_policy_transfer, compute_referenced_acl_digest,
};

/// Maximum policy-call nesting depth (mirrors `hier_config_ir`).
pub(crate) const MAX_POLICY_CALL_DEPTH: usize = 16;

/// Default BGP local preference when unconstrained.
pub(crate) const DEFAULT_LOCAL_PREFERENCE: u32 = 100;

/// Default BGP MED when unconstrained.
pub(crate) const DEFAULT_MED: u32 = 0;

/// Default administrative route tag when unconstrained.
pub(crate) const DEFAULT_TAG: u32 = 0;

/// Default BGP ORIGIN when unconstrained.
pub(crate) const DEFAULT_ORIGIN: BgpOrigin = BgpOrigin::Igp;

// ---------------------------------------------------------------------------
// Typed Errors & Observability Telemetry
// ---------------------------------------------------------------------------

/// Typed resource-budget, syntax, or witness-replay error returned by Minesweeper
/// `try_*` entry points (never conflated with an unsatisfiability/equivalence proof).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MinesweeperError {
    /// Shared [`BddArena`] exceeded its configured node limit.
    BddBudgetExceeded {
        /// Configured hard node limit.
        limit: usize,
    },
    /// AS-path or community automaton exceeded its configured state budget.
    AutomatonBudgetExceeded {
        /// Resource name (`"nfa_states"`, `"dfa_states"`, `"product_dfa_states"`, `"comm_dfa_states"`).
        kind: &'static str,
        /// Configured hard state limit.
        limit: usize,
    },
    /// Active DAG frontier at a statement boundary exceeded [`MAX_ACTIVE_FRONTIER_STATES`].
    FrontierBudgetExceeded {
        /// Configured hard frontier limit.
        limit: usize,
    },
    /// Disjoint community atom count exceeded `MAX_COMMUNITY_ATOMS`.
    CommunityLimitExceeded {
        /// Configured hard atom limit.
        limit: usize,
        /// Observed atom count.
        actual: usize,
    },
    /// Syntactically invalid AS-path or community regex.
    InvalidRegex(String),
    /// Concrete witness replay disagreed with the symbolic Transfer-BDD prediction.
    WitnessReplayMismatch(String),
}

impl fmt::Display for MinesweeperError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BddBudgetExceeded { limit } => {
                write!(f, "minesweeper BDD node budget exceeded (limit {limit})")
            }
            Self::AutomatonBudgetExceeded { kind, limit } => {
                write!(f, "minesweeper automaton budget exceeded: {kind} > {limit}")
            }
            Self::FrontierBudgetExceeded { limit } => {
                write!(
                    f,
                    "minesweeper DAG frontier budget exceeded (limit {limit})"
                )
            }
            Self::CommunityLimitExceeded { limit, actual } => {
                write!(
                    f,
                    "minesweeper community atom limit exceeded ({actual} > {limit})"
                )
            }
            Self::InvalidRegex(msg) => write!(f, "invalid minesweeper regex: {msg}"),
            Self::WitnessReplayMismatch(msg) => {
                write!(f, "minesweeper concrete witness replay mismatch: {msg}")
            }
        }
    }
}

impl std::error::Error for MinesweeperError {}

impl From<BddLimitError> for MinesweeperError {
    fn from(err: BddLimitError) -> Self {
        Self::BddBudgetExceeded { limit: err.limit }
    }
}

impl From<AsPathAutomatonError> for MinesweeperError {
    fn from(err: AsPathAutomatonError) -> Self {
        match err {
            AsPathAutomatonError::InvalidRegex(msg) => Self::InvalidRegex(msg),
            AsPathAutomatonError::AutomatonBudgetExceeded { kind, limit } => {
                Self::AutomatonBudgetExceeded { kind, limit }
            }
        }
    }
}

impl From<CommunityError> for MinesweeperError {
    fn from(err: CommunityError) -> Self {
        match err {
            CommunityError::BddLimit(e) => Self::from(e),
            CommunityError::AtomLimitExceeded { limit, actual } => {
                Self::CommunityLimitExceeded { limit, actual }
            }
            CommunityError::DfaBudgetExceeded { limit } => Self::AutomatonBudgetExceeded {
                kind: "comm_dfa_states",
                limit,
            },
            CommunityError::InvalidRegex(msg) => Self::InvalidRegex(msg),
        }
    }
}

/// Resource budgets controlling [`BddArena`] node capacity and active DAG frontier
/// states during Minesweeper compilation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct MinesweeperBudgets {
    /// Hard cap on `BddArena` nodes (default [`DEFAULT_MAX_MINESWEEPER_BDD_NODES`]).
    pub max_bdd_nodes: usize,
    /// Hard cap on active frontier states per statement boundary (default [`MAX_ACTIVE_FRONTIER_STATES`]).
    pub max_frontier_states: usize,
}

impl Default for MinesweeperBudgets {
    fn default() -> Self {
        Self {
            max_bdd_nodes: DEFAULT_MAX_MINESWEEPER_BDD_NODES,
            max_frontier_states: MAX_ACTIVE_FRONTIER_STATES,
        }
    }
}

/// Telemetry & soundness-gate statistics emitted by Minesweeper queries.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MinesweeperStats {
    /// Number of realized prefix equivalence classes.
    pub prefix_classes: usize,
    /// Number of minimal disjoint community atoms.
    pub community_atoms: usize,
    /// Peak `BddArena` node count observed during compilation & synthesis.
    pub bdd_nodes_peak: usize,
    /// Peak DFA states observed (populated when automaton solving runs).
    pub dfa_states_peak: usize,
    /// Number of reconvergent DAG frontier merges performed during compilation.
    pub frontier_merges: usize,
    /// Number of `PolicyTransferCache` hits (used by fleet-level callers).
    pub cache_hits: usize,
    /// Number of synthesized witnesses verified cleanly by concrete replay.
    pub witness_verified_count: usize,
    /// Number of symbolic-vs-concrete witness replay mismatches (must always be `0`).
    pub witness_mismatch_count: usize,
}

// ---------------------------------------------------------------------------
// Public Data Types
// ---------------------------------------------------------------------------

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
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct BgpRouteConstraints {
    /// Allowed prefix spaces (empty = unconstrained IPv4 + auto-detected IPv6).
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
    /// Optional required AS-path prefix (most recent ASNs first).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub as_path_prefix: Option<Vec<u32>>,
    /// Optional allowed next-hop IP prefix spaces.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub next_hop_prefixes: Vec<PrefixSpaceConstraint>,
    /// Optional required `next_hop_self` flag state.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_hop_self: Option<bool>,
    /// Optional allowed range for Cisco/EOS BGP `weight`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub weight: Option<RangeInclusive<u32>>,
    /// Optional allowed range for SR-TE / Junos primary `color`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub color: Option<RangeInclusive<u32>>,
    /// Optional allowed range for Junos secondary `color2`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub color2: Option<RangeInclusive<u32>>,
    /// Optional allowed range for IGP next-hop cost (`igp_metric`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub igp_metric: Option<RangeInclusive<u32>>,
    /// Optional allowed range for saturating `med + igp_metric` (`med-plus-igp`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub med_plus_igp: Option<RangeInclusive<u32>>,
    /// Optional pinned next-hop interface name (`match_interfaces`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_hop_interface: Option<String>,
    /// Optional pinned route protocol token (`match_protocols`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
    /// Optional pinned source protocol (`match_source_protocols`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_protocol: Option<RouteSourceProtocol>,
    /// Optional pinned source VRF / routing instance (`match_instances`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_vrf: Option<String>,
    /// Optional pinned `is_external_route` flag (for OSPF/IS-IS external `match_metric`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_external_route: Option<bool>,
    /// Optional pinned set of satisfied `RouteExistenceCondition` names (`rib-has-route`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub satisfied_conditions: Option<BTreeSet<String>>,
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

    /// Appends a next-hop [`PrefixSpaceConstraint`].
    #[must_use]
    pub fn with_next_hop_prefix(mut self, constraint: PrefixSpaceConstraint) -> Self {
        self.next_hop_prefixes.push(constraint);
        self
    }

    /// Sets the required `next_hop_self` boolean state.
    #[must_use]
    pub const fn with_next_hop_self(mut self, flag: bool) -> Self {
        self.next_hop_self = Some(flag);
        self
    }

    /// Sets the allowed `weight` range.
    #[must_use]
    pub const fn with_weight(mut self, range: RangeInclusive<u32>) -> Self {
        self.weight = Some(range);
        self
    }

    /// Sets the allowed primary `color` range.
    #[must_use]
    pub const fn with_color(mut self, range: RangeInclusive<u32>) -> Self {
        self.color = Some(range);
        self
    }

    /// Sets the allowed secondary `color2` range.
    #[must_use]
    pub const fn with_color2(mut self, range: RangeInclusive<u32>) -> Self {
        self.color2 = Some(range);
        self
    }

    /// Sets the allowed `igp_metric` range.
    #[must_use]
    pub const fn with_igp_metric(mut self, range: RangeInclusive<u32>) -> Self {
        self.igp_metric = Some(range);
        self
    }

    /// Sets the allowed `med + igp_metric` (`med-plus-igp`) range.
    #[must_use]
    pub const fn with_med_plus_igp(mut self, range: RangeInclusive<u32>) -> Self {
        self.med_plus_igp = Some(range);
        self
    }

    /// Pins `next_hop_interface`.
    #[must_use]
    pub fn with_next_hop_interface(mut self, iface: impl Into<String>) -> Self {
        self.next_hop_interface = Some(iface.into());
        self
    }

    /// Pins `protocol` token.
    #[must_use]
    pub fn with_protocol(mut self, proto: impl Into<String>) -> Self {
        self.protocol = Some(proto.into());
        self
    }

    /// Pins `source_protocol`.
    #[must_use]
    pub const fn with_source_protocol(mut self, sp: RouteSourceProtocol) -> Self {
        self.source_protocol = Some(sp);
        self
    }

    /// Pins `source_vrf`.
    #[must_use]
    pub fn with_source_vrf(mut self, vrf: impl Into<String>) -> Self {
        self.source_vrf = Some(vrf.into());
        self
    }

    /// Pins `is_external_route`.
    #[must_use]
    pub const fn with_is_external_route(mut self, ext: bool) -> Self {
        self.is_external_route = Some(ext);
        self
    }

    /// Pins the exact set of satisfied `RouteExistenceCondition` names.
    #[must_use]
    pub fn with_satisfied_conditions(mut self, conds: BTreeSet<String>) -> Self {
        self.satisfied_conditions = Some(conds);
        self
    }

    /// Returns `true` if `as_path` satisfies all AS-path constraints in `self`.
    fn as_path_matches(&self, as_path: &[u32]) -> bool {
        self.as_path_regex
            .as_deref()
            .is_none_or(|re| matches_as_path_regex(re, as_path))
            && self.as_path_length.as_ref().is_none_or(|r| {
                let len = u32::try_from(as_path.len()).unwrap_or(u32::MAX);
                r.contains(&len)
            })
            && self
                .as_path_prefix
                .as_deref()
                .is_none_or(|pref| as_path.starts_with(pref))
    }

    /// Returns `true` if concrete `route` satisfies every constraint in `self`.
    pub fn matches(&self, route: &SymbolicBgpRoute) -> bool {
        let nh_atom = route.next_hop.map_or(NextHopAtom::None, NextHopAtom::Ip);
        (self.prefixes.is_empty() || self.prefixes.iter().any(|c| c.matches(route.prefix)))
            && self
                .local_preference
                .as_ref()
                .is_none_or(|r| r.contains(&route.local_preference))
            && self.med.as_ref().is_none_or(|r| r.contains(&route.med))
            && self.tag.as_ref().is_none_or(|r| r.contains(&route.tag))
            && self
                .origins
                .as_ref()
                .is_none_or(|s| s.contains(&route.origin))
            && self
                .required_communities
                .iter()
                .all(|c| route_communities_contain_equiv(&route.communities, c))
            && !self
                .forbidden_communities
                .iter()
                .any(|c| route_communities_contain_equiv(&route.communities, c))
            && self.as_path_matches(&route.as_path)
            && nh_atom.matches_constraints(&self.next_hop_prefixes)
            && self
                .next_hop_self
                .is_none_or(|req| route.next_hop_self == req)
            && self
                .weight
                .as_ref()
                .is_none_or(|r| route.weight.is_some_and(|w| r.contains(&w)))
            && self
                .color
                .as_ref()
                .is_none_or(|r| route.color.is_some_and(|c| r.contains(&c)))
            && self
                .color2
                .as_ref()
                .is_none_or(|r| route.color2.is_some_and(|c| r.contains(&c)))
            && self
                .igp_metric
                .as_ref()
                .is_none_or(|r| route.igp_metric.is_some_and(|igp| r.contains(&igp)))
            && self.med_plus_igp.as_ref().is_none_or(|r| {
                let sum = route.med.saturating_add(route.igp_metric.unwrap_or(0));
                r.contains(&sum)
            })
            && self.next_hop_interface.as_deref().is_none_or(|req| {
                route
                    .next_hop_interface
                    .as_deref()
                    .is_some_and(|actual| actual.eq_ignore_ascii_case(req))
            })
            && self.protocol.as_deref().is_none_or(|req| {
                route_protocol_token_matches(req, route.protocol.as_deref().unwrap_or("bgp"))
            })
            && self
                .source_protocol
                .is_none_or(|req| route.source_protocol == Some(req))
            && self.source_vrf.as_deref().is_none_or(|req| {
                let actual = route
                    .source_vrf
                    .as_deref()
                    .unwrap_or(hier_config_ir::DEFAULT_VRF);
                normalize_vrf_instance_name(req) == normalize_vrf_instance_name(actual)
            })
            && self
                .is_external_route
                .is_none_or(|req| route.is_external_route == req)
            && self
                .satisfied_conditions
                .as_ref()
                .is_none_or(|req| &route.satisfied_conditions == req)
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
    /// Whether `next-hop-self` is set on the route.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub next_hop_self: bool,
    /// Optional Cisco/EOS BGP administrative weight.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub weight: Option<u32>,
    /// Optional SR-TE / Junos primary color.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub color: Option<u32>,
    /// Optional Junos secondary color2.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub color2: Option<u32>,
    /// Optional IGP next-hop metric (for `med-plus-igp` verification).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub igp_metric: Option<u32>,
    /// Optional next-hop interface name (`match_interfaces`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_hop_interface: Option<String>,
    /// Optional route protocol token (`match_protocols`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
    /// Optional source protocol (`match_source_protocols`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_protocol: Option<RouteSourceProtocol>,
    /// Optional source VRF / routing instance (`match_instances`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_vrf: Option<String>,
    /// Whether this route is an OSPF/IS-IS external route (`match_metric external_only`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub is_external_route: bool,
    /// Satisfied `RouteExistenceCondition` names (`rib-has-route` / `match_conditions`).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub satisfied_conditions: BTreeSet<String>,
}

fn static_protocol_str(raw: Option<&str>) -> &'static str {
    match raw.map(str::to_ascii_lowercase).as_deref() {
        Some("ospf") => "ospf",
        Some("ospfv3") => "ospfv3",
        Some("isis") => "isis",
        Some("static") => "static",
        Some("connected") => "connected",
        Some("direct") => "direct",
        Some("rip") => "rip",
        Some("eigrp") => "eigrp",
        Some("local") => "local",
        Some("aggregate") => "aggregate",
        _ => "bgp",
    }
}

impl SymbolicBgpRoute {
    /// Converts this witness route into a [`RoutePolicyContext`] for concrete evaluation.
    pub fn to_policy_context(&self) -> RoutePolicyContext {
        let satisfied_conditions = if self.satisfied_conditions.is_empty() {
            hier_config_ir::empty_satisfied_conditions()
        } else {
            std::sync::Arc::new(self.satisfied_conditions.clone())
        };
        RoutePolicyContext {
            prefix: self.prefix,
            local_preference: self.local_preference,
            metric: self.med,
            as_path: self.as_path.clone(),
            communities: self.communities.clone(),
            next_hop: self.next_hop,
            origin: Some(self.origin),
            tag: Some(self.tag),
            color: self.color,
            color2: self.color2,
            satisfied_conditions,
            source_vrf: self.source_vrf.clone(),
            next_hop_self: self.next_hop_self,
            protocol: Some(static_protocol_str(self.protocol.as_deref())),
            weight: self.weight,
            source_protocol: self.source_protocol.or(Some(RouteSourceProtocol::Bgp)),
            is_external_route: self.is_external_route,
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
            next_hop_self: ctx.next_hop_self,
            weight: ctx.weight,
            color: ctx.color,
            color2: ctx.color2,
            igp_metric: None,
            next_hop_interface: None,
            protocol: ctx.protocol.map(str::to_string),
            source_protocol: ctx.source_protocol,
            source_vrf: ctx.source_vrf.clone(),
            is_external_route: ctx.is_external_route,
            satisfied_conditions: (*ctx.satisfied_conditions).clone(),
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
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct StatementExtension {
    /// Optional relative/absolute `local-preference` update.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_preference_op: Option<Uint32Op>,
    /// Optional relative/absolute `MED` update.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub med_op: Option<Uint32Op>,
    /// Optional symbolic AS-path prepend list.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub as_path_prepend: Vec<AsExpr>,
    /// Optional symbolic AS-path replace-all expression.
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

    fn to_ir_override(&self) -> PolicyStatementOverride {
        PolicyStatementOverride {
            local_preference_op: self.local_preference_op.map(u32_op_to_metric_op),
            med_op: self.med_op.map(u32_op_to_metric_op),
            as_path_prepend: self.as_path_prepend.clone(),
            as_path_replace_all: self.as_path_replace_all,
        }
    }
}

/// Extended evaluation options for Minesweeper symbolic route-policy analysis.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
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
    pub(crate) fn effective_session(&self, config: &NeutralConfig) -> BgpSessionContext {
        let mut session = self.session_context.unwrap_or_default();
        if session.local_as.is_none() {
            session.local_as = config.routing.bgp_processes.first().map(|b| b.local_as);
        }
        session
    }

    pub(crate) fn extension_for(
        &self,
        policy_name: &str,
        stmt_idx: usize,
    ) -> Option<&StatementExtension> {
        self.statement_extensions
            .get(&(policy_name.to_string(), stmt_idx))
    }

    pub(crate) fn ir_statement_overrides(
        &self,
    ) -> Option<BTreeMap<(String, usize), PolicyStatementOverride>> {
        if self.statement_extensions.is_empty() {
            return None;
        }
        Some(
            self.statement_extensions
                .iter()
                .map(|(k, v)| (k.clone(), v.to_ir_override()))
                .collect(),
        )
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
    /// **violates** at least one constraint in `output`.
    #[serde(default)]
    pub invert_output: bool,
    /// Extended Minesweeper evaluation options.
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
        unwrap_or_debug_assert_replay(try_search_route_policy(config, self))
    }
}

// ---------------------------------------------------------------------------
// Public Entry Points
// ---------------------------------------------------------------------------

fn unwrap_or_debug_assert_replay<T>(
    res: Result<(Option<T>, MinesweeperStats), MinesweeperError>,
) -> Option<T> {
    match res {
        Ok((val, stats)) => {
            debug_assert_eq!(
                stats.witness_mismatch_count, 0,
                "minesweeper witness replay mismatch count must be zero"
            );
            val
        }
        Err(MinesweeperError::WitnessReplayMismatch(msg)) => {
            debug_assert!(false, "minesweeper witness replay mismatch: {msg}");
            None
        }
        Err(_) => None,
    }
}

/// Symbolically searches `policy_name` in `config` for a concrete BGP route
/// satisfying `input` that yields `expected_action` (and satisfies `output`,
/// if provided).
pub fn search_route_policy(
    config: &NeutralConfig,
    policy_name: &str,
    input: &BgpRouteConstraints,
    expected_action: RoutePolicyAction,
    output: Option<&BgpRouteConstraints>,
) -> Option<RoutePolicyWitness> {
    search_route_policy_with_options(
        config,
        policy_name,
        input,
        expected_action,
        output,
        &PolicyEvalOptions::from_config(config),
    )
}

/// Variant of [`search_route_policy`] accepting explicit [`PolicyEvalOptions`].
pub fn search_route_policy_with_options(
    config: &NeutralConfig,
    policy_name: &str,
    input: &BgpRouteConstraints,
    expected_action: RoutePolicyAction,
    output: Option<&BgpRouteConstraints>,
    options: &PolicyEvalOptions,
) -> Option<RoutePolicyWitness> {
    let query = SearchRoutePolicyQuery {
        policy_name: policy_name.to_string(),
        input: input.clone(),
        expected_action,
        output: output.cloned(),
        invert_output: false,
        eval_options: options.clone(),
    };
    unwrap_or_debug_assert_replay(try_search_route_policy(config, &query))
}

/// Fallible variant of [`search_route_policy`] returning both the optional witness
/// and [`MinesweeperStats`], surfacing resource-budget and concrete-replay errors
/// explicitly as [`MinesweeperError`].
///
/// # Errors
/// Returns [`MinesweeperError`] if BDD/DFA/frontier budgets are exceeded, a regex
/// is invalid, or concrete witness replay disagrees with the symbolic prediction.
pub fn try_search_route_policy(
    config: &NeutralConfig,
    query: &SearchRoutePolicyQuery,
) -> Result<(Option<RoutePolicyWitness>, MinesweeperStats), MinesweeperError> {
    let (mut all, stats) = try_search_route_policy_all(config, query, 1)?;
    Ok((all.pop(), stats))
}

/// Symbolically searches `query` and returns up to `max_witnesses` distinct concrete
/// witnesses covering reachable `(TerminalClass, PrefixClass)` equivalence classes.
pub fn search_route_policy_all(
    config: &NeutralConfig,
    query: &SearchRoutePolicyQuery,
    max_witnesses: usize,
) -> Vec<RoutePolicyWitness> {
    match try_search_route_policy_all(config, query, max_witnesses) {
        Ok((witnesses, stats)) => {
            debug_assert_eq!(stats.witness_mismatch_count, 0);
            witnesses
        }
        Err(MinesweeperError::WitnessReplayMismatch(msg)) => {
            debug_assert!(false, "minesweeper witness replay mismatch: {msg}");
            Vec::new()
        }
        Err(_) => Vec::new(),
    }
}

/// Fallible variant of [`search_route_policy_all`] returning `(witnesses, stats)`
/// and surfacing resource-budget or witness-replay errors explicitly.
///
/// # Errors
/// Returns [`MinesweeperError`] if BDD/DFA/frontier budgets are exceeded, a regex
/// is invalid, or concrete witness replay disagrees with the symbolic prediction.
pub fn try_search_route_policy_all(
    config: &NeutralConfig,
    query: &SearchRoutePolicyQuery,
    max_witnesses: usize,
) -> Result<(Vec<RoutePolicyWitness>, MinesweeperStats), MinesweeperError> {
    try_search_route_policy_all_with_budgets(
        config,
        query,
        max_witnesses,
        MinesweeperBudgets::default(),
    )
}

/// Variant of [`try_search_route_policy_all`] accepting explicit [`MinesweeperBudgets`].
///
/// # Errors
/// Returns [`MinesweeperError`] if BDD/DFA/frontier budgets are exceeded, a regex
/// is invalid, or concrete witness replay disagrees with the symbolic prediction.
#[allow(clippy::too_many_lines)]
pub fn try_search_route_policy_all_with_budgets(
    config: &NeutralConfig,
    query: &SearchRoutePolicyQuery,
    max_witnesses: usize,
    budgets: MinesweeperBudgets,
) -> Result<(Vec<RoutePolicyWitness>, MinesweeperStats), MinesweeperError> {
    if max_witnesses == 0 {
        return Ok((Vec::new(), MinesweeperStats::default()));
    }
    let session = query.eval_options.effective_session(config);
    let eff = EffectivePeerPolicy::from_plain_policy(
        EffectivePolicy::from_name(&query.policy_name),
        session,
    );
    let mut refs = PolicyRefs::default();
    collect_peer_policies_refs(config, &[&eff], &mut refs);
    collect_options_refs(config, &query.eval_options, &mut refs);

    let mut arena = BddArena::with_max_nodes(budgets.max_bdd_nodes);
    let domain = build_domain_context(
        &mut arena,
        config,
        &[&eff],
        &refs,
        &query.input,
        query.output.as_ref(),
        None,
        query.invert_output,
    )?;

    let summary = compile_peer_policy_transfer(
        &mut arena,
        config,
        &domain,
        &eff,
        &query.eval_options,
        budgets.max_frontier_states,
    )?;

    let mut stats = MinesweeperStats {
        prefix_classes: domain.prefix_basis.len(),
        community_atoms: domain.comm_basis.len(),
        bdd_nodes_peak: arena.node_count(),
        dfa_states_peak: 0,
        frontier_merges: summary.frontier_merges,
        cache_hits: 0,
        witness_verified_count: 0,
        witness_mismatch_count: 0,
    };

    let mut witnesses = Vec::new();
    for tc in &summary.classes {
        if witnesses.len() >= max_witnesses {
            break;
        }
        if tc.action() != query.expected_action {
            continue;
        }
        let mut blocked_prefixes = BddId::TRUE;
        while witnesses.len() < max_witnesses {
            let synth_opt = match (
                query.expected_action,
                query.output.as_ref(),
                query.invert_output,
            ) {
                (RoutePolicyAction::Permit, Some(out_c), true) => synthesize_violated_for_class(
                    &mut arena,
                    config,
                    &domain,
                    &refs,
                    tc,
                    blocked_prefixes,
                    &query.input,
                    out_c,
                    session,
                )?,
                (RoutePolicyAction::Permit, out, false) => synthesize_for_class(
                    &mut arena,
                    config,
                    &domain,
                    &refs,
                    tc,
                    blocked_prefixes,
                    &query.input,
                    out,
                    session,
                )?,
                _ => synthesize_for_class(
                    &mut arena,
                    config,
                    &domain,
                    &refs,
                    tc,
                    blocked_prefixes,
                    &query.input,
                    None,
                    session,
                )?,
            };
            stats.bdd_nodes_peak = stats.bdd_nodes_peak.max(arena.node_count());
            let Some((input_route, prefix_cid)) = synth_opt else {
                break;
            };
            let verified = verify_search_witness_strict(
                config,
                &eff,
                &query.policy_name,
                input_route,
                &query.input,
                query.expected_action,
                query.output.as_ref(),
                query.invert_output,
                &query.eval_options,
                &mut stats,
            )?;
            witnesses.push(verified);
            if witnesses.len() >= max_witnesses {
                break;
            }
            let cid_bdd = domain.prefix_enc.encode_class(&mut arena, prefix_cid)?;
            blocked_prefixes = arena.and(blocked_prefixes, cid_bdd.negate())?;
            if blocked_prefixes.is_false() {
                break;
            }
        }
    }

    stats.bdd_nodes_peak = stats.bdd_nodes_peak.max(arena.node_count());
    Ok((witnesses, stats))
}

/// Fleet-cached variant of [`try_search_route_policy_all`] backed by [`PolicyTransferCache`].
///
/// # Errors
/// Returns [`MinesweeperError`] if BDD/DFA/frontier budgets are exceeded, a regex
/// is invalid, or concrete witness replay disagrees with the symbolic prediction.
pub fn try_search_route_policy_all_with_cache(
    config: &NeutralConfig,
    query: &SearchRoutePolicyQuery,
    max_witnesses: usize,
    cache: &PolicyTransferCache,
) -> Result<(Vec<RoutePolicyWitness>, MinesweeperStats), MinesweeperError> {
    if max_witnesses == 0 {
        return Ok((Vec::new(), MinesweeperStats::default()));
    }
    let budgets = MinesweeperBudgets::default();
    let session = query.eval_options.effective_session(config);
    let eff = EffectivePeerPolicy::from_plain_policy(
        EffectivePolicy::from_name(&query.policy_name),
        session,
    );
    let mut resolved_opts = query.eval_options.clone();
    resolved_opts.session_context = Some(session);
    let key = SearchCacheKey {
        policy_catalog_ptr: PolicyTransferCache::policy_catalog_ptr(config),
        acl_digest: compute_referenced_acl_digest(config, &[&eff]),
        effective_policy: eff,
        options: resolved_opts,
        input: query.input.clone(),
        expected_action: query.expected_action,
        output: query.output.clone(),
        invert_output: query.invert_output,
        max_witnesses,
        budgets,
    };
    if let Some(hit) = cache.get_search(&key) {
        return Ok(hit);
    }
    let res = try_search_route_policy_all_with_budgets(config, query, max_witnesses, budgets)?;
    cache.insert_search(key, res.clone());
    Ok(res)
}

/// Fleet-cached variant of [`search_route_policy_all`] backed by [`PolicyTransferCache`].
pub fn search_route_policy_all_with_cache(
    config: &NeutralConfig,
    query: &SearchRoutePolicyQuery,
    max_witnesses: usize,
    cache: &PolicyTransferCache,
) -> Vec<RoutePolicyWitness> {
    match try_search_route_policy_all_with_cache(config, query, max_witnesses, cache) {
        Ok((witnesses, stats)) => {
            debug_assert_eq!(stats.witness_mismatch_count, 0);
            witnesses
        }
        Err(MinesweeperError::WitnessReplayMismatch(msg)) => {
            debug_assert!(false, "minesweeper witness replay mismatch: {msg}");
            Vec::new()
        }
        Err(_) => Vec::new(),
    }
}

/// Symbolically compares `policy_a` and `policy_b` over `input` in `config`.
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
/// for each policy.
pub fn compare_route_policies_with_options(
    config: &NeutralConfig,
    policy_a: &str,
    policy_b: &str,
    input: &BgpRouteConstraints,
    options_a: &PolicyEvalOptions,
    options_b: &PolicyEvalOptions,
) -> Option<RoutePolicyDiffWitness> {
    unwrap_or_debug_assert_replay(try_compare_route_policies(
        config, policy_a, policy_b, input, options_a, options_b,
    ))
}

/// Fallible variant of [`compare_route_policies_with_options`] returning
/// `(Option<RoutePolicyDiffWitness>, MinesweeperStats)` and surfacing budget or
/// replay errors explicitly.
///
/// # Errors
/// Returns [`MinesweeperError`] on BDD/DFA/frontier budget exhaustion, invalid
/// regex, or witness replay mismatch.
pub fn try_compare_route_policies(
    config: &NeutralConfig,
    policy_a: &str,
    policy_b: &str,
    input: &BgpRouteConstraints,
    options_a: &PolicyEvalOptions,
    options_b: &PolicyEvalOptions,
) -> Result<(Option<RoutePolicyDiffWitness>, MinesweeperStats), MinesweeperError> {
    let eff_a = EffectivePeerPolicy::from_plain_policy(
        EffectivePolicy::from_name(policy_a),
        options_a.effective_session(config),
    );
    let eff_b = EffectivePeerPolicy::from_plain_policy(
        EffectivePolicy::from_name(policy_b),
        options_b.effective_session(config),
    );
    compare_effective_peer_policies(
        config, &eff_a, &eff_b, policy_a, policy_b, input, options_a, options_b,
    )
}

/// Fleet-cached variant of [`try_compare_route_policies`] backed by [`PolicyTransferCache`].
///
/// # Errors
/// Returns [`MinesweeperError`] on BDD/DFA/frontier budget exhaustion, invalid
/// regex, or witness replay mismatch.
pub fn try_compare_route_policies_with_cache(
    config: &NeutralConfig,
    policy_a: &str,
    policy_b: &str,
    input: &BgpRouteConstraints,
    options_a: &PolicyEvalOptions,
    options_b: &PolicyEvalOptions,
    cache: &PolicyTransferCache,
) -> Result<(Option<RoutePolicyDiffWitness>, MinesweeperStats), MinesweeperError> {
    let sess_a = options_a.effective_session(config);
    let sess_b = options_b.effective_session(config);
    let eff_a =
        EffectivePeerPolicy::from_plain_policy(EffectivePolicy::from_name(policy_a), sess_a);
    let eff_b =
        EffectivePeerPolicy::from_plain_policy(EffectivePolicy::from_name(policy_b), sess_b);
    let mut resolved_a = options_a.clone();
    resolved_a.session_context = Some(sess_a);
    let mut resolved_b = options_b.clone();
    resolved_b.session_context = Some(sess_b);
    let key = CompareCacheKey {
        policy_catalog_ptr: PolicyTransferCache::policy_catalog_ptr(config),
        acl_digest: compute_referenced_acl_digest(config, &[&eff_a, &eff_b]),
        effective_policy_a: eff_a.clone(),
        effective_policy_b: eff_b.clone(),
        label_a: policy_a.to_string(),
        label_b: policy_b.to_string(),
        options_a: resolved_a,
        options_b: resolved_b,
        input: input.clone(),
    };
    if let Some(hit) = cache.get_compare(&key) {
        return Ok(hit);
    }
    let res = compare_effective_peer_policies(
        config, &eff_a, &eff_b, policy_a, policy_b, input, options_a, options_b,
    )?;
    cache.insert_compare(key, res.clone());
    Ok(res)
}

/// Fleet-cached variant of [`compare_route_policies_with_options`] backed by [`PolicyTransferCache`].
pub fn compare_route_policies_with_cache(
    config: &NeutralConfig,
    policy_a: &str,
    policy_b: &str,
    input: &BgpRouteConstraints,
    options_a: &PolicyEvalOptions,
    options_b: &PolicyEvalOptions,
    cache: &PolicyTransferCache,
) -> Option<RoutePolicyDiffWitness> {
    unwrap_or_debug_assert_replay(try_compare_route_policies_with_cache(
        config, policy_a, policy_b, input, options_a, options_b, cache,
    ))
}

/// Symbolically compares the effective `direction` (`In` or `Out`) BGP route
/// policies and full peer-session pipelines attached to `peer_group_a` and
/// `peer_group_b` in `config`.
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
/// [`PolicyEvalOptions`].
pub fn compare_peer_group_policies_with_options(
    config: &NeutralConfig,
    peer_group_a: &str,
    peer_group_b: &str,
    direction: RoutePolicyDirection,
    input: &BgpRouteConstraints,
    base_options: &PolicyEvalOptions,
) -> Option<RoutePolicyDiffWitness> {
    unwrap_or_debug_assert_replay(try_compare_peer_group_policies(
        config,
        peer_group_a,
        peer_group_b,
        direction,
        input,
        base_options,
    ))
}

/// Fallible variant of [`compare_peer_group_policies_with_options`].
///
/// # Errors
/// Returns [`MinesweeperError`] on BDD/DFA/frontier budget exhaustion, invalid
/// regex, or witness replay mismatch.
pub fn try_compare_peer_group_policies(
    config: &NeutralConfig,
    peer_group_a: &str,
    peer_group_b: &str,
    direction: RoutePolicyDirection,
    input: &BgpRouteConstraints,
    base_options: &PolicyEvalOptions,
) -> Result<(Option<RoutePolicyDiffWitness>, MinesweeperStats), MinesweeperError> {
    let eff_a = resolve_peer_group_effective_policy(config, peer_group_a, direction);
    let eff_b = resolve_peer_group_effective_policy(config, peer_group_b, direction);
    let mut opts_a = base_options.clone();
    let mut opts_b = base_options.clone();
    if opts_a.session_context.is_none() {
        opts_a.session_context = Some(eff_a.session);
    }
    if opts_b.session_context.is_none() {
        opts_b.session_context = Some(eff_b.session);
    }
    let label_a = format!("{peer_group_a}({})", eff_a.display_name());
    let label_b = format!("{peer_group_b}({})", eff_b.display_name());
    compare_effective_peer_policies(
        config, &eff_a, &eff_b, &label_a, &label_b, input, &opts_a, &opts_b,
    )
}

/// Fleet-cached variant of [`try_compare_peer_group_policies`] backed by [`PolicyTransferCache`].
///
/// # Errors
/// Returns [`MinesweeperError`] on BDD/DFA/frontier budget exhaustion, invalid
/// regex, or witness replay mismatch.
pub fn try_compare_peer_group_policies_with_cache(
    config: &NeutralConfig,
    peer_group_a: &str,
    peer_group_b: &str,
    direction: RoutePolicyDirection,
    input: &BgpRouteConstraints,
    base_options: &PolicyEvalOptions,
    cache: &PolicyTransferCache,
) -> Result<(Option<RoutePolicyDiffWitness>, MinesweeperStats), MinesweeperError> {
    let eff_a = resolve_peer_group_effective_policy(config, peer_group_a, direction);
    let eff_b = resolve_peer_group_effective_policy(config, peer_group_b, direction);
    let mut opts_a = base_options.clone();
    let mut opts_b = base_options.clone();
    if opts_a.session_context.is_none() {
        opts_a.session_context = Some(eff_a.session);
    }
    if opts_b.session_context.is_none() {
        opts_b.session_context = Some(eff_b.session);
    }
    let label_a = format!("{peer_group_a}({})", eff_a.display_name());
    let label_b = format!("{peer_group_b}({})", eff_b.display_name());
    let key = CompareCacheKey {
        policy_catalog_ptr: PolicyTransferCache::policy_catalog_ptr(config),
        acl_digest: compute_referenced_acl_digest(config, &[&eff_a, &eff_b]),
        effective_policy_a: eff_a.clone(),
        effective_policy_b: eff_b.clone(),
        label_a: label_a.clone(),
        label_b: label_b.clone(),
        options_a: opts_a.clone(),
        options_b: opts_b.clone(),
        input: input.clone(),
    };
    if let Some(hit) = cache.get_compare(&key) {
        return Ok(hit);
    }
    let res = compare_effective_peer_policies(
        config, &eff_a, &eff_b, &label_a, &label_b, input, &opts_a, &opts_b,
    )?;
    cache.insert_compare(key, res.clone());
    Ok(res)
}

/// Fleet-cached variant of [`compare_peer_group_policies_with_options`] backed by [`PolicyTransferCache`].
pub fn compare_peer_group_policies_with_cache(
    config: &NeutralConfig,
    peer_group_a: &str,
    peer_group_b: &str,
    direction: RoutePolicyDirection,
    input: &BgpRouteConstraints,
    base_options: &PolicyEvalOptions,
    cache: &PolicyTransferCache,
) -> Option<RoutePolicyDiffWitness> {
    unwrap_or_debug_assert_replay(try_compare_peer_group_policies_with_cache(
        config,
        peer_group_a,
        peer_group_b,
        direction,
        input,
        base_options,
        cache,
    ))
}

/// Symbolically compares the effective `direction` (`In` or `Out`) BGP pipelines
/// attached to `neighbor_a` and `neighbor_b` in `config` (inheriting peer-group
/// settings and IPv6 unicast neighbor overrides when present).
pub fn compare_neighbor_policies(
    config: &NeutralConfig,
    neighbor_a: IpAddr,
    neighbor_b: IpAddr,
    direction: RoutePolicyDirection,
) -> Option<RoutePolicyDiffWitness> {
    compare_neighbor_policies_with_options(
        config,
        neighbor_a,
        neighbor_b,
        direction,
        &BgpRouteConstraints::default(),
        &PolicyEvalOptions::from_config(config),
    )
}

/// Variant of [`compare_neighbor_policies`] accepting input constraints and
/// [`PolicyEvalOptions`].
pub fn compare_neighbor_policies_with_options(
    config: &NeutralConfig,
    neighbor_a: IpAddr,
    neighbor_b: IpAddr,
    direction: RoutePolicyDirection,
    input: &BgpRouteConstraints,
    base_options: &PolicyEvalOptions,
) -> Option<RoutePolicyDiffWitness> {
    let eff_a = resolve_neighbor_effective_policy(config, neighbor_a, direction);
    let eff_b = resolve_neighbor_effective_policy(config, neighbor_b, direction);
    let mut opts_a = base_options.clone();
    let mut opts_b = base_options.clone();
    if opts_a.session_context.is_none() {
        opts_a.session_context = Some(eff_a.session);
    }
    if opts_b.session_context.is_none() {
        opts_b.session_context = Some(eff_b.session);
    }
    let label_a = format!("{neighbor_a}({})", eff_a.display_name());
    let label_b = format!("{neighbor_b}({})", eff_b.display_name());
    unwrap_or_debug_assert_replay(compare_effective_peer_policies(
        config, &eff_a, &eff_b, &label_a, &label_b, input, &opts_a, &opts_b,
    ))
}

// ---------------------------------------------------------------------------
// Effective Policy Abstraction & Peer Resolution
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum EffectivePolicy {
    PermitAll,
    Single(String),
    Chain(Vec<String>),
}

impl EffectivePolicy {
    fn from_name(name: &str) -> Self {
        Self::Single(name.to_string())
    }

    pub(crate) fn display_name(&self) -> String {
        match self {
            Self::PermitAll => "<permit-all>".to_string(),
            Self::Single(name) => name.clone(),
            Self::Chain(names) => names.join(" -> "),
        }
    }

    pub(crate) const fn policy_names(&self) -> &[String] {
        match self {
            Self::PermitAll => &[],
            Self::Single(name) => std::slice::from_ref(name),
            Self::Chain(names) => names.as_slice(),
        }
    }
}

fn resolve_peer_group_effective_policy(
    config: &NeutralConfig,
    peer_group_name: &str,
    direction: RoutePolicyDirection,
) -> EffectivePeerPolicy {
    for bgp in &config.routing.bgp_processes {
        if let Some(pg) = bgp.peer_groups.get(peer_group_name) {
            return EffectivePeerPolicy::from_peer_group(bgp, pg, direction);
        }
    }
    let session = BgpSessionContext {
        local_as: config.routing.bgp_processes.first().map(|b| b.local_as),
        remote_as: None,
        direction,
    };
    EffectivePeerPolicy::from_plain_policy(EffectivePolicy::PermitAll, session)
}

fn resolve_neighbor_effective_policy(
    config: &NeutralConfig,
    peer_ip: IpAddr,
    direction: RoutePolicyDirection,
) -> EffectivePeerPolicy {
    for bgp in &config.routing.bgp_processes {
        if let Some(nbr) = bgp.neighbors.get(&peer_ip) {
            return build_neighbor_effective_policy(bgp, nbr, direction);
        }
    }
    let session = BgpSessionContext {
        local_as: config.routing.bgp_processes.first().map(|b| b.local_as),
        remote_as: None,
        direction,
    };
    EffectivePeerPolicy::from_plain_policy(EffectivePolicy::PermitAll, session)
}

#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn build_neighbor_effective_policy(
    bgp: &BgpProcess,
    nbr: &BgpNeighbor,
    direction: RoutePolicyDirection,
) -> EffectivePeerPolicy {
    let pg = nbr
        .peer_group
        .as_deref()
        .and_then(|name| bgp.peer_groups.get(name));
    let v6_nbr = match nbr.peer_ip {
        IpAddr::V6(v6) => bgp
            .ipv6_unicast
            .as_ref()
            .and_then(|u| u.activated_neighbors.iter().find(|n| n.peer_ip == v6)),
        IpAddr::V4(_) => None,
    };

    let policy = match direction {
        RoutePolicyDirection::In => {
            if let Some(v6) = v6_nbr {
                if !v6.import_policy_chain.is_empty() {
                    EffectivePolicy::Chain(v6.import_policy_chain.clone())
                } else if let Some(name) = &v6.import_policy {
                    EffectivePolicy::Single(name.clone())
                } else if !nbr.import_policy_chain.is_empty() {
                    EffectivePolicy::Chain(nbr.import_policy_chain.clone())
                } else if let Some(name) = &nbr.import_policy {
                    EffectivePolicy::Single(name.clone())
                } else if let Some(pg) = pg
                    && !pg.import_policy_chain.is_empty()
                {
                    EffectivePolicy::Chain(pg.import_policy_chain.clone())
                } else if let Some(name) = pg.and_then(|p| p.import_policy.as_ref()) {
                    EffectivePolicy::Single(name.clone())
                } else {
                    EffectivePolicy::PermitAll
                }
            } else if !nbr.import_policy_chain.is_empty() {
                EffectivePolicy::Chain(nbr.import_policy_chain.clone())
            } else if let Some(name) = &nbr.import_policy {
                EffectivePolicy::Single(name.clone())
            } else if let Some(pg) = pg
                && !pg.import_policy_chain.is_empty()
            {
                EffectivePolicy::Chain(pg.import_policy_chain.clone())
            } else if let Some(name) = pg.and_then(|p| p.import_policy.as_ref()) {
                EffectivePolicy::Single(name.clone())
            } else {
                EffectivePolicy::PermitAll
            }
        }
        RoutePolicyDirection::Out => {
            if let Some(v6) = v6_nbr {
                if !v6.export_policy_chain.is_empty() {
                    EffectivePolicy::Chain(v6.export_policy_chain.clone())
                } else if let Some(name) = &v6.export_policy {
                    EffectivePolicy::Single(name.clone())
                } else if !nbr.export_policy_chain.is_empty() {
                    EffectivePolicy::Chain(nbr.export_policy_chain.clone())
                } else if let Some(name) = &nbr.export_policy {
                    EffectivePolicy::Single(name.clone())
                } else if let Some(pg) = pg
                    && !pg.export_policy_chain.is_empty()
                {
                    EffectivePolicy::Chain(pg.export_policy_chain.clone())
                } else if let Some(name) = pg.and_then(|p| p.export_policy.as_ref()) {
                    EffectivePolicy::Single(name.clone())
                } else {
                    EffectivePolicy::PermitAll
                }
            } else if !nbr.export_policy_chain.is_empty() {
                EffectivePolicy::Chain(nbr.export_policy_chain.clone())
            } else if let Some(name) = &nbr.export_policy {
                EffectivePolicy::Single(name.clone())
            } else if let Some(pg) = pg
                && !pg.export_policy_chain.is_empty()
            {
                EffectivePolicy::Chain(pg.export_policy_chain.clone())
            } else if let Some(name) = pg.and_then(|p| p.export_policy.as_ref()) {
                EffectivePolicy::Single(name.clone())
            } else {
                EffectivePolicy::PermitAll
            }
        }
    };

    let local_as_override = nbr.local_as.or_else(|| pg.and_then(|p| p.local_as));
    let remote_as = nbr.remote_as.or_else(|| pg.and_then(|p| p.remote_as));
    let session = BgpSessionContext {
        local_as: Some(local_as_override.unwrap_or(bgp.local_as)),
        remote_as,
        direction,
    };
    let distribute_list = match direction {
        RoutePolicyDirection::In => v6_nbr
            .and_then(|v| v.distribute_list_in.clone())
            .or_else(|| nbr.distribute_list_in.clone())
            .or_else(|| pg.and_then(|p| p.distribute_list_in.clone())),
        RoutePolicyDirection::Out => v6_nbr
            .and_then(|v| v.distribute_list_out.clone())
            .or_else(|| nbr.distribute_list_out.clone())
            .or_else(|| pg.and_then(|p| p.distribute_list_out.clone())),
    };
    let filter_list = match direction {
        RoutePolicyDirection::In => v6_nbr
            .and_then(|v| v.filter_list_in.clone())
            .or_else(|| nbr.filter_list_in.clone())
            .or_else(|| pg.and_then(|p| p.filter_list_in.clone())),
        RoutePolicyDirection::Out => v6_nbr
            .and_then(|v| v.filter_list_out.clone())
            .or_else(|| nbr.filter_list_out.clone())
            .or_else(|| pg.and_then(|p| p.filter_list_out.clone())),
    };
    EffectivePeerPolicy {
        direction,
        policy,
        session,
        distribute_list,
        filter_list,
        send_community: v6_nbr.is_some_and(|v| v.send_community)
            || nbr.send_community
            || pg.is_some_and(|p| p.send_community),
        send_extended_community: v6_nbr.is_some_and(|v| v.send_extended_community)
            || nbr.send_extended_community
            || pg.is_some_and(|p| p.send_extended_community),
        next_hop_self: v6_nbr.is_some_and(|v| v.next_hop_self)
            || nbr.next_hop_self
            || pg.is_some_and(|p| p.next_hop_self),
        weight: v6_nbr
            .and_then(|v| v.weight)
            .or(nbr.weight)
            .or_else(|| pg.and_then(|p| p.weight)),
        default_local_preference: bgp.default_local_preference,
        local_as_override,
        process_local_as: Some(bgp.local_as),
        local_as_no_prepend: nbr.local_as_no_prepend || pg.is_some_and(|p| p.local_as_no_prepend),
        local_as_replace_as: nbr.local_as_replace_as || pg.is_some_and(|p| p.local_as_replace_as),
        as_override: v6_nbr.is_some_and(|v| v.as_override)
            || nbr.as_override
            || pg.is_some_and(|p| p.as_override),
        remove_private_as: v6_nbr.is_some_and(|v| v.remove_private_as)
            || nbr.remove_private_as
            || pg.is_some_and(|p| p.remove_private_as),
        remove_private_as_all: nbr.remove_private_as_all
            || pg.is_some_and(|p| p.remove_private_as_all),
        remove_private_as_replace_as: nbr.remove_private_as_replace_as
            || pg.is_some_and(|p| p.remove_private_as_replace_as),
        allowas_in: v6_nbr
            .and_then(|v| v.allowas_in)
            .or(nbr.allowas_in)
            .or_else(|| pg.and_then(|p| p.allowas_in)),
        suppress_peer_as_on_export: nbr.suppress_peer_as_on_export
            || pg.is_some_and(|p| p.suppress_peer_as_on_export),
        advertise_peer_as: nbr.advertise_peer_as || pg.is_some_and(|p| p.advertise_peer_as),
        maxas_limit: bgp.maxas_limit,
        undefined_route_map_permits: bgp.undefined_route_map_permits,
        ipv6_unicast: v6_nbr.is_some()
            || bgp.ipv6_unicast.as_ref().is_some_and(|v6| !v6.is_empty()),
    }
}

// ---------------------------------------------------------------------------
// Policy Reference Collector
// ---------------------------------------------------------------------------

#[derive(Debug, Default)]
pub(crate) struct PolicyRefs {
    pub(crate) prefix_lists: BTreeSet<String>,
    pub(crate) acls: BTreeSet<String>,
    pub(crate) community_atoms: BTreeSet<String>,
    pub(crate) as_numbers: BTreeSet<u32>,
    pub(crate) regex_patterns: Vec<String>,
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

// ---------------------------------------------------------------------------
// Symbolic Witness Synthesis over TransferSummary + BddArena
// ---------------------------------------------------------------------------

fn encode_output_comm_bdd(
    arena: &mut BddArena,
    domain: &DomainContext,
    comm_state: &SymbolicCommState,
    out_c: &BgpRouteConstraints,
) -> Result<BddId, MinesweeperError> {
    let mut acc = BddId::TRUE;
    for req in &out_c.required_communities {
        let lit = comm_state.eval_literal(
            arena,
            &domain.comm_basis,
            req,
            CommunityReadMode::ReadIntermediate,
            &domain.initial_comm_state,
        )?;
        acc = arena.and(acc, lit)?;
    }
    for forb in &out_c.forbidden_communities {
        let lit = comm_state.eval_literal(
            arena,
            &domain.comm_basis,
            forb,
            CommunityReadMode::ReadIntermediate,
            &domain.initial_comm_state,
        )?;
        acc = arena.and(acc, lit.negate())?;
    }
    Ok(acc)
}

fn encode_output_next_hop_bdd(
    arena: &mut BddArena,
    domain: &DomainContext,
    set_next_hop: Option<IpAddr>,
    out_nh: &[PrefixSpaceConstraint],
) -> Result<BddId, MinesweeperError> {
    if out_nh.is_empty() {
        return Ok(BddId::TRUE);
    }
    if let Some(nh) = set_next_hop {
        return Ok(if NextHopAtom::Ip(nh).matches_constraints(out_nh) {
            BddId::TRUE
        } else {
            BddId::FALSE
        });
    }
    Ok(domain
        .next_hop_enc
        .encode_constraints(arena, &domain.next_hop_basis, out_nh)?)
}

fn encode_output_optional_u32_bdd(
    arena: &mut BddArena,
    basis: &scalars::OptionalU32Basis,
    enc: scalars::OptionalU32BddEncoding,
    set_val: Option<u32>,
    out_range: Option<&RangeInclusive<u32>>,
) -> Result<BddId, MinesweeperError> {
    let Some(r) = out_range else {
        return Ok(BddId::TRUE);
    };
    if let Some(v) = set_val {
        return Ok(if r.contains(&v) {
            BddId::TRUE
        } else {
            BddId::FALSE
        });
    }
    let mut acc = BddId::FALSE;
    for (idx, &opt) in basis.atoms.iter().enumerate() {
        if let Some(v) = opt
            && r.contains(&v)
            && let Ok(ord) = u32::try_from(idx)
        {
            let cube = encode_ordinal(arena, enc.var_base, enc.num_vars, ord)?;
            acc = arena.or(acc, cube)?;
        }
    }
    Ok(acc)
}

fn encode_compatible_metric_intervals(
    arena: &mut BddArena,
    domain: &DomainContext,
    tc: &TerminalClass,
    input: &BgpRouteConstraints,
    output: Option<&BgpRouteConstraints>,
) -> Result<BddId, MinesweeperError> {
    if domain.env_basis.metric.intervals.len() <= 1 && tc.key.extra_med_guards.is_empty() {
        return Ok(BddId::TRUE);
    }
    let mut acc = BddId::FALSE;
    for (idx, interval) in domain.env_basis.metric.intervals.iter().enumerate() {
        if solve_med_and_igp_in_interval(
            tc.key.metric,
            &tc.key.extra_med_guards,
            interval,
            input,
            output,
            domain.env_basis.pinned_is_external.unwrap_or(false),
        )
        .is_some()
            || (domain.env_basis.needs_external_var
                && domain.env_basis.pinned_is_external.is_none()
                && solve_med_and_igp_in_interval(
                    tc.key.metric,
                    &tc.key.extra_med_guards,
                    interval,
                    input,
                    output,
                    true,
                )
                .is_some())
        {
            let Ok(ord) = u32::try_from(idx) else {
                continue;
            };
            let cube = encode_ordinal(
                arena,
                domain.env_enc.metric.var_base,
                domain.env_enc.metric.num_vars,
                ord,
            )?;
            acc = arena.or(acc, cube)?;
        }
    }
    Ok(acc)
}

fn solve_med_and_igp_in_interval(
    metric_transform: Uint32AffineTransform,
    extra_guards: &[ExtraMedGuard],
    interval: &RangeInclusive<u32>,
    input: &BgpRouteConstraints,
    output: Option<&BgpRouteConstraints>,
    is_external: bool,
) -> Option<(u32, Option<u32>)> {
    let eff_in_med = match &input.med {
        Some(r) => intersect_u32_range(r, interval)?,
        None => interval.clone(),
    };
    let out_med = output.and_then(|o| o.med.as_ref());
    let out_med_plus_igp = output.and_then(|o| o.med_plus_igp.as_ref());
    let out_igp = output.and_then(|o| o.igp_metric.as_ref());

    // Intersect input & output `igp_metric` (IGP metric is not mutated by route policy).
    let eff_igp: Option<RangeInclusive<u32>> = match (&input.igp_metric, out_igp) {
        (Some(a), Some(b)) => Some(intersect_u32_range(a, b)?),
        (Some(a), None) => Some(a.clone()),
        (None, Some(b)) => Some(b.clone()),
        (None, None) => None,
    };

    // Fast path when `extra_guards` is empty.
    if extra_guards.is_empty() {
        if out_med_plus_igp.is_some() || input.med_plus_igp.is_some() {
            let (m, igp) = solve_med_plus_igp(
                metric_transform,
                Some(&eff_in_med),
                out_med,
                eff_igp.as_ref(),
                out_med_plus_igp.or(input.med_plus_igp.as_ref()),
                DEFAULT_MED,
                0,
            )?;
            if let Some(in_mpi) = &input.med_plus_igp
                && !in_mpi.contains(&m.saturating_add(igp))
            {
                return None;
            }
            return Some((m, Some(igp)));
        }
        let m = metric_transform.solve(Some(&eff_in_med), out_med, DEFAULT_MED)?;
        let igp = eff_igp.as_ref().map(|r| pick_u32_from_range(r, 0));
        return Some((m, igp));
    }

    // With `extra_med_guards`, compute preimage of `out_med` and scan candidate values.
    let mut search_range = eff_in_med;
    if let Some(om) = out_med {
        let pre = metric_transform.preimage(om)?;
        search_range = intersect_u32_range(&search_range, &pre)?;
    }
    let mut candidates = vec![
        *search_range.start(),
        *search_range.end(),
        pick_u32_from_range(&search_range, DEFAULT_MED),
    ];
    for g in extra_guards {
        let lo = g.target.saturating_sub(g.deviation);
        let hi = g.target.saturating_add(g.deviation);
        if let Some(pre) = g.transform_before.preimage(&(lo..=hi)) {
            candidates.push(*pre.start());
            candidates.push(*pre.end());
            candidates.push(pre.start().saturating_sub(1));
            candidates.push(pre.end().saturating_add(1));
        }
    }
    for cand in candidates {
        if search_range.contains(&cand) && extra_guards.iter().all(|g| g.matches(cand, is_external))
        {
            let igp = eff_igp.as_ref().map(|r| pick_u32_from_range(r, 0));
            return Some((cand, igp));
        }
    }
    None
}

struct DecodedBddRoute {
    prefix_cid: PrefixClassId,
    prefix: IpPrefix,
    next_hop: Option<IpAddr>,
    env: ConcreteEnvAssignment,
    communities: BTreeSet<String>,
}

fn decode_bdd_assignment(
    arena: &BddArena,
    domain: &DomainContext,
    guard: BddId,
) -> Option<DecodedBddRoute> {
    let raw = arena.sat_one(guard)?;
    let mut map: BTreeMap<BddVar, bool> = BTreeMap::new();
    for (v, b) in raw {
        map.insert(v, b);
    }
    let lookup = |v: BddVar| map.get(&v).copied().unwrap_or(false);

    let prefix_cid = domain.prefix_enc.decode_class(lookup)?;
    let prefix = *domain.prefix_basis.classes.get(prefix_cid as usize)?;
    let next_hop = domain
        .next_hop_enc
        .decode_atom(&domain.next_hop_basis, lookup)?
        .as_option();
    let env = domain.env_enc.decode(&domain.env_basis, lookup)?;

    let mut communities = BTreeSet::new();
    for (idx, atom) in domain.comm_basis.atoms().iter().enumerate() {
        let var = domain
            .comm_var_base
            .saturating_add(u16::try_from(idx).unwrap_or(u16::MAX));
        if lookup(var) {
            communities.insert(atom.representative.clone());
        }
    }

    Some(DecodedBddRoute {
        prefix_cid,
        prefix,
        next_hop,
        env,
        communities,
    })
}

fn apply_decoded_env(
    route: &mut SymbolicBgpRoute,
    env: ConcreteEnvAssignment,
    domain: &DomainContext,
) {
    route.color = env.color;
    route.color2 = env.color2;
    route.is_external_route = env.is_external_route;
    route.satisfied_conditions = env.satisfied_conditions;
    if domain.has_protocol_matches || env.protocol != "bgp" {
        route.protocol = Some(env.protocol.to_string());
    }
    if domain.has_source_protocol_matches || env.source_protocol != RouteSourceProtocol::Bgp {
        route.source_protocol = Some(env.source_protocol);
    }
    if domain.has_instance_matches || env.source_vrf.is_some() {
        route.source_vrf = env.source_vrf;
    }
    if domain.has_interface_matches || env.next_hop_interface.is_some() {
        route.next_hop_interface = env.next_hop_interface;
    }
}

#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    clippy::cognitive_complexity
)]
fn synthesize_for_class(
    arena: &mut BddArena,
    config: &NeutralConfig,
    domain: &DomainContext,
    refs: &PolicyRefs,
    tc: &TerminalClass,
    blocked_prefixes: BddId,
    input: &BgpRouteConstraints,
    output: Option<&BgpRouteConstraints>,
    session: BgpSessionContext,
) -> Result<Option<(SymbolicBgpRoute, PrefixClassId)>, MinesweeperError> {
    let mut guard = arena.and(tc.guard, blocked_prefixes)?;
    if guard.is_false() {
        return Ok(None);
    }

    // Solve non-BDD scalars first so infeasible classes fail fast.
    let Some(lp) = tc.key.local_preference.solve(
        input.local_preference.as_ref(),
        output.and_then(|o| o.local_preference.as_ref()),
        DEFAULT_LOCAL_PREFERENCE,
    ) else {
        return Ok(None);
    };
    let Some(tag) = solve_scalar_u32(
        input.tag.as_ref(),
        tc.key.set_tag,
        output.and_then(|o| o.tag.as_ref()),
        DEFAULT_TAG,
    ) else {
        return Ok(None);
    };
    let Some(origin) = solve_origin(
        input.origins.as_ref(),
        tc.key.set_origin,
        output.and_then(|o| o.origins.as_ref()),
    ) else {
        return Ok(None);
    };
    let Some(weight_atom) = solve_optional_u32(
        input.weight.as_ref(),
        tc.key.set_weight,
        output.and_then(|o| o.weight.as_ref()),
        None,
    ) else {
        return Ok(None);
    };
    let Some(next_hop_self) = solve_next_hop_self(
        input.next_hop_self,
        tc.key.set_next_hop_self,
        output.and_then(|o| o.next_hop_self),
    ) else {
        return Ok(None);
    };

    // Restrict BDD guard by output prefix, next-hop, color/color2, metric interval, and communities.
    if let Some(out_c) = output {
        if !out_c.prefixes.is_empty() {
            let pfx_ok = domain.prefix_enc.encode_predicate(arena, |cid| {
                let pfx = domain.prefix_basis.classes[cid as usize];
                out_c.prefixes.iter().any(|c| c.matches(pfx))
            })?;
            guard = arena.and(guard, pfx_ok)?;
            if guard.is_false() {
                return Ok(None);
            }
        }
        let nh_ok = encode_output_next_hop_bdd(
            arena,
            domain,
            tc.key.set_next_hop,
            &out_c.next_hop_prefixes,
        )?;
        guard = arena.and(guard, nh_ok)?;
        if guard.is_false() {
            return Ok(None);
        }
        let color_ok = encode_output_optional_u32_bdd(
            arena,
            &domain.env_basis.color,
            domain.env_enc.color,
            tc.key.set_color,
            out_c.color.as_ref(),
        )?;
        guard = arena.and(guard, color_ok)?;
        let secondary_color_ok = encode_output_optional_u32_bdd(
            arena,
            &domain.env_basis.color2,
            domain.env_enc.color2,
            tc.key.set_color2,
            out_c.color2.as_ref(),
        )?;
        guard = arena.and(guard, secondary_color_ok)?;
        let comm_ok = encode_output_comm_bdd(arena, domain, &tc.comm_state, out_c)?;
        guard = arena.and(guard, comm_ok)?;
        if guard.is_false() {
            return Ok(None);
        }
    }

    let med_iv_ok = encode_compatible_metric_intervals(arena, domain, tc, input, output)?;
    guard = arena.and(guard, med_iv_ok)?;
    if guard.is_false() {
        return Ok(None);
    }

    let Some(decoded) = decode_bdd_assignment(arena, domain, guard) else {
        return Ok(None);
    };

    let Some((med, igp_metric)) = solve_med_and_igp_in_interval(
        tc.key.metric,
        &tc.key.extra_med_guards,
        &decoded.env.metric_interval,
        input,
        output,
        decoded.env.is_external_route,
    ) else {
        return Ok(None);
    };

    // Solve AS-path via exact bounded product-DFA BFS.
    let owned_guards: Vec<AsPathGuard> = tc
        .key
        .as_guards
        .iter()
        .map(AsPathGuardKey::to_guard)
        .collect();
    let guard_refs: Vec<&AsPathGuard> = owned_guards.iter().collect();
    let out_spec = output.and_then(|o| {
        (o.as_path_regex.is_some() || o.as_path_length.is_some() || o.as_path_prefix.is_some())
            .then(|| OutputAsPathSpec {
                ops_final: &tc.key.as_ops,
                session,
                regex: o.as_path_regex.as_deref(),
                length: o.as_path_length.as_ref(),
                prefix: o.as_path_prefix.as_deref(),
                negated: false,
            })
    });
    let Some(as_path) =
        try_solve_as_path_exact(config, refs, &guard_refs, input, out_spec.as_ref(), &|_| {
            true
        })?
    else {
        return Ok(None);
    };

    let mut route = SymbolicBgpRoute {
        prefix: decoded.prefix,
        local_preference: lp,
        med,
        tag,
        origin,
        communities: decoded.communities,
        as_path,
        next_hop: decoded.next_hop,
        next_hop_self,
        weight: weight_atom.into_option(),
        color: None,
        color2: None,
        igp_metric,
        next_hop_interface: None,
        protocol: None,
        source_protocol: None,
        source_vrf: None,
        is_external_route: false,
        satisfied_conditions: BTreeSet::new(),
    };
    apply_decoded_env(&mut route, decoded.env, domain);
    Ok(Some((route, decoded.prefix_cid)))
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn synthesize_violated_for_class(
    arena: &mut BddArena,
    config: &NeutralConfig,
    domain: &DomainContext,
    refs: &PolicyRefs,
    tc: &TerminalClass,
    blocked_prefixes: BddId,
    input: &BgpRouteConstraints,
    out_c: &BgpRouteConstraints,
    session: BgpSessionContext,
) -> Result<Option<(SymbolicBgpRoute, PrefixClassId)>, MinesweeperError> {
    let base_guard = arena.and(tc.guard, blocked_prefixes)?;
    if base_guard.is_false() {
        return Ok(None);
    }

    // 1. Prefix violation.
    if !out_c.prefixes.is_empty() {
        let pfx_bad = domain.prefix_enc.encode_predicate(arena, |cid| {
            let pfx = domain.prefix_basis.classes[cid as usize];
            !out_c.prefixes.iter().any(|c| c.matches(pfx))
        })?;
        let g = arena.and(base_guard, pfx_bad)?;
        if !g.is_false()
            && let Some(res) =
                synthesize_for_class(arena, config, domain, refs, tc, g, input, None, session)?
        {
            return Ok(Some(res));
        }
    }

    // 2. Community violation directly in BddArena (handles 100+ communities in O(K)!).
    if !out_c.required_communities.is_empty() || !out_c.forbidden_communities.is_empty() {
        let comm_ok = encode_output_comm_bdd(arena, domain, &tc.comm_state, out_c)?;
        let comm_bad = arena.and(base_guard, comm_ok.negate())?;
        if !comm_bad.is_false()
            && let Some(res) = synthesize_for_class(
                arena, config, domain, refs, tc, comm_bad, input, None, session,
            )?
        {
            return Ok(Some(res));
        }
    }

    // 3. Next-hop violation.
    if !out_c.next_hop_prefixes.is_empty() {
        let nh_ok = encode_output_next_hop_bdd(
            arena,
            domain,
            tc.key.set_next_hop,
            &out_c.next_hop_prefixes,
        )?;
        let nh_bad = arena.and(base_guard, nh_ok.negate())?;
        if !nh_bad.is_false()
            && let Some(res) = synthesize_for_class(
                arena, config, domain, refs, tc, nh_bad, input, None, session,
            )?
        {
            return Ok(Some(res));
        }
    }

    // 4. Scalar single-field violations (LP, MED, tag, origin, weight, color, color2, next_hop_self, med_plus_igp).
    for alt in build_single_field_violation_constraints(out_c) {
        if let Some(res) = synthesize_for_class(
            arena,
            config,
            domain,
            refs,
            tc,
            blocked_prefixes,
            input,
            Some(&alt),
            session,
        )? {
            return Ok(Some(res));
        }
    }

    // 5. AS-path violation via negated `OutputAsPathSpec`.
    if out_c.as_path_regex.is_some()
        || out_c.as_path_length.is_some()
        || out_c.as_path_prefix.is_some()
    {
        let Some((mut base, cid)) = synthesize_for_class(
            arena,
            config,
            domain,
            refs,
            tc,
            blocked_prefixes,
            input,
            None,
            session,
        )?
        else {
            return Ok(None);
        };
        let owned_guards: Vec<AsPathGuard> = tc
            .key
            .as_guards
            .iter()
            .map(AsPathGuardKey::to_guard)
            .collect();
        let guard_refs: Vec<&AsPathGuard> = owned_guards.iter().collect();
        let neg_spec = OutputAsPathSpec {
            ops_final: &tc.key.as_ops,
            session,
            regex: out_c.as_path_regex.as_deref(),
            length: out_c.as_path_length.as_ref(),
            prefix: out_c.as_path_prefix.as_deref(),
            negated: true,
        };
        if let Some(bad_as) =
            try_solve_as_path_exact(config, refs, &guard_refs, input, Some(&neg_spec), &|cand| {
                !out_c.as_path_matches(&apply_as_path_ops(cand, &tc.key.as_ops, session))
            })?
        {
            base.as_path = bad_as;
            return Ok(Some((base, cid)));
        }
    }

    Ok(None)
}

fn build_single_field_violation_constraints(
    out_c: &BgpRouteConstraints,
) -> Vec<BgpRouteConstraints> {
    let mut alts = Vec::new();
    if let Some(lp_r) = &out_c.local_preference {
        alts.extend(
            complement_u32_range(lp_r)
                .into_iter()
                .map(|sub| BgpRouteConstraints::new().with_local_preference(sub)),
        );
    }
    if let Some(med_r) = &out_c.med {
        alts.extend(
            complement_u32_range(med_r)
                .into_iter()
                .map(|sub| BgpRouteConstraints::new().with_med(sub)),
        );
    }
    if let Some(tag_r) = &out_c.tag {
        alts.extend(
            complement_u32_range(tag_r)
                .into_iter()
                .map(|sub| BgpRouteConstraints::new().with_tag(sub)),
        );
    }
    if let Some(allowed_origins) = &out_c.origins {
        let all = BTreeSet::from([BgpOrigin::Igp, BgpOrigin::Egp, BgpOrigin::Incomplete]);
        let forbidden: BTreeSet<BgpOrigin> = all.difference(allowed_origins).copied().collect();
        if !forbidden.is_empty() {
            alts.push(BgpRouteConstraints::new().with_origins(forbidden));
        }
    }
    if let Some(nhs) = out_c.next_hop_self {
        alts.push(BgpRouteConstraints::new().with_next_hop_self(!nhs));
    }
    if let Some(wr) = &out_c.weight {
        alts.extend(
            complement_u32_range(wr)
                .into_iter()
                .map(|sub| BgpRouteConstraints::new().with_weight(sub)),
        );
    }
    if let Some(cr) = &out_c.color {
        alts.extend(
            complement_u32_range(cr)
                .into_iter()
                .map(|sub| BgpRouteConstraints::new().with_color(sub)),
        );
    }
    if let Some(c2r) = &out_c.color2 {
        alts.extend(
            complement_u32_range(c2r)
                .into_iter()
                .map(|sub| BgpRouteConstraints::new().with_color2(sub)),
        );
    }
    if let Some(mpi) = &out_c.med_plus_igp {
        alts.extend(
            complement_u32_range(mpi)
                .into_iter()
                .map(|sub| BgpRouteConstraints::new().with_med_plus_igp(sub)),
        );
    }
    alts
}

#[allow(clippy::too_many_arguments)]
fn verify_search_witness_strict(
    config: &NeutralConfig,
    eff: &EffectivePeerPolicy,
    policy_name: &str,
    input_route: SymbolicBgpRoute,
    input_constraints: &BgpRouteConstraints,
    expected_action: RoutePolicyAction,
    output_constraints: Option<&BgpRouteConstraints>,
    invert_output: bool,
    options: &PolicyEvalOptions,
    stats: &mut MinesweeperStats,
) -> Result<RoutePolicyWitness, MinesweeperError> {
    if !input_constraints.matches(&input_route) {
        stats.witness_mismatch_count += 1;
        return Err(MinesweeperError::WitnessReplayMismatch(format!(
            "synthesized input route for '{policy_name}' failed input_constraints.matches"
        )));
    }
    let (actual_action, actual_output) = eff.evaluate_concrete(config, &input_route, options);
    if actual_action != expected_action {
        stats.witness_mismatch_count += 1;
        return Err(MinesweeperError::WitnessReplayMismatch(format!(
            "policy '{policy_name}' concrete replay returned {actual_action:?}, expected {expected_action:?} for prefix {}",
            input_route.prefix
        )));
    }
    if expected_action == RoutePolicyAction::Permit
        && let Some(out_c) = output_constraints
    {
        let Some(out_route) = actual_output.as_ref() else {
            stats.witness_mismatch_count += 1;
            return Err(MinesweeperError::WitnessReplayMismatch(format!(
                "policy '{policy_name}' returned Permit without output_route"
            )));
        };
        let matched = out_c.matches(out_route);
        if matched == invert_output {
            stats.witness_mismatch_count += 1;
            return Err(MinesweeperError::WitnessReplayMismatch(format!(
                "policy '{policy_name}' output route failed output_constraints (invert={invert_output})"
            )));
        }
    }
    stats.witness_verified_count += 1;
    let differences = actual_output
        .as_ref()
        .map_or_default(|out| describe_route_differences(&input_route, out));

    Ok(RoutePolicyWitness {
        policy_name: policy_name.to_string(),
        input_route,
        action: actual_action,
        output_route: actual_output,
        differences,
    })
}

// ---------------------------------------------------------------------------
// Core Equivalence Solver: compare_effective_peer_policies
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
fn compare_effective_peer_policies(
    config: &NeutralConfig,
    eff_a: &EffectivePeerPolicy,
    eff_b: &EffectivePeerPolicy,
    label_a: &str,
    label_b: &str,
    input: &BgpRouteConstraints,
    options_a: &PolicyEvalOptions,
    options_b: &PolicyEvalOptions,
) -> Result<(Option<RoutePolicyDiffWitness>, MinesweeperStats), MinesweeperError> {
    let mut refs = PolicyRefs::default();
    collect_peer_policies_refs(config, &[eff_a, eff_b], &mut refs);
    collect_options_refs(config, options_a, &mut refs);
    collect_options_refs(config, options_b, &mut refs);

    let budgets = MinesweeperBudgets::default();
    let mut arena = BddArena::with_max_nodes(budgets.max_bdd_nodes);

    let domain = build_domain_context(
        &mut arena,
        config,
        &[eff_a, eff_b],
        &refs,
        input,
        None,
        None,
        true,
    )?;

    let summary_a: TransferSummary = compile_peer_policy_transfer(
        &mut arena,
        config,
        &domain,
        eff_a,
        options_a,
        budgets.max_frontier_states,
    )?;
    let summary_b: TransferSummary = compile_peer_policy_transfer(
        &mut arena,
        config,
        &domain,
        eff_b,
        options_b,
        budgets.max_frontier_states,
    )?;

    let mut stats = MinesweeperStats {
        prefix_classes: domain.prefix_basis.len(),
        community_atoms: domain.comm_basis.len(),
        bdd_nodes_peak: arena.node_count(),
        dfa_states_peak: 0,
        frontier_merges: summary_a.frontier_merges + summary_b.frontier_merges,
        cache_hits: 0,
        witness_verified_count: 0,
        witness_mismatch_count: 0,
    };

    let session_a = options_a.effective_session(config);
    let session_b = options_b.effective_session(config);

    for ca in &summary_a.classes {
        for cb in &summary_b.classes {
            if ca.action() == RoutePolicyAction::Deny && cb.action() == RoutePolicyAction::Deny {
                continue;
            }
            let joint_guard = arena.and(ca.guard, cb.guard)?;
            if joint_guard.is_false() {
                continue;
            }
            if let Some(input_route) = find_class_pair_divergence(
                &mut arena,
                config,
                &domain,
                &refs,
                joint_guard,
                ca,
                cb,
                input,
                session_a,
                session_b,
            )? {
                let witness = verify_diff_witness_strict(
                    config,
                    eff_a,
                    eff_b,
                    label_a,
                    label_b,
                    input_route,
                    input,
                    options_a,
                    options_b,
                    &mut stats,
                )?;
                stats.bdd_nodes_peak = stats.bdd_nodes_peak.max(arena.node_count());
                return Ok((Some(witness), stats));
            }
        }
    }

    stats.bdd_nodes_peak = stats.bdd_nodes_peak.max(arena.node_count());
    Ok((None, stats))
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn find_class_pair_divergence(
    arena: &mut BddArena,
    config: &NeutralConfig,
    domain: &DomainContext,
    refs: &PolicyRefs,
    joint_guard: BddId,
    ca: &TerminalClass,
    cb: &TerminalClass,
    input: &BgpRouteConstraints,
    session_a: BgpSessionContext,
    session_b: BgpSessionContext,
) -> Result<Option<SymbolicBgpRoute>, MinesweeperError> {
    let owned_guards: Vec<AsPathGuard> = ca
        .key
        .as_guards
        .iter()
        .chain(&cb.key.as_guards)
        .map(AsPathGuardKey::to_guard)
        .collect();
    let guard_refs: Vec<&AsPathGuard> = owned_guards.iter().collect();

    // Helper to materialize a joint route from a BDD guard + optional AS-path diff check.
    let materialize = |bdd_arena: &BddArena,
                       guard: BddId,
                       extra_as_check: &dyn Fn(&[u32]) -> bool|
     -> Result<Option<SymbolicBgpRoute>, MinesweeperError> {
        let Some(decoded) = decode_bdd_assignment(bdd_arena, domain, guard) else {
            return Ok(None);
        };
        let Some(lp) = solve_scalar_u32(
            input.local_preference.as_ref(),
            None,
            None,
            DEFAULT_LOCAL_PREFERENCE,
        ) else {
            return Ok(None);
        };
        let Some((med, igp_metric)) = solve_med_in_joint_interval(
            &ca.key.extra_med_guards,
            &cb.key.extra_med_guards,
            &decoded.env.metric_interval,
            input,
            decoded.env.is_external_route,
        ) else {
            return Ok(None);
        };
        let Some(tag) = solve_scalar_u32(input.tag.as_ref(), None, None, DEFAULT_TAG) else {
            return Ok(None);
        };
        let Some(origin) = solve_origin(input.origins.as_ref(), None, None) else {
            return Ok(None);
        };
        let Some(weight_atom) = solve_optional_u32(input.weight.as_ref(), None, None, None) else {
            return Ok(None);
        };
        let Some(next_hop_self) = solve_next_hop_self(input.next_hop_self, false, None) else {
            return Ok(None);
        };
        let Some(as_path) =
            try_solve_as_path_exact(config, refs, &guard_refs, input, None, extra_as_check)?
        else {
            return Ok(None);
        };

        let mut route = SymbolicBgpRoute {
            prefix: decoded.prefix,
            local_preference: lp,
            med,
            tag,
            origin,
            communities: decoded.communities,
            as_path,
            next_hop: decoded.next_hop,
            next_hop_self,
            weight: weight_atom.into_option(),
            color: None,
            color2: None,
            igp_metric,
            next_hop_interface: None,
            protocol: None,
            source_protocol: None,
            source_vrf: None,
            is_external_route: false,
            satisfied_conditions: BTreeSet::new(),
        };
        apply_decoded_env(&mut route, decoded.env, domain);
        Ok(Some(route))
    };

    // 1. Action divergence (Permit vs Deny).
    if ca.action() != cb.action() {
        return materialize(arena, joint_guard, &|_| true);
    }

    // 2. `next_hop_self` divergence (when input `next_hop_self` can be `false`).
    if ca.key.set_next_hop_self != cb.key.set_next_hop_self
        && input.next_hop_self != Some(true)
        && let Some(mut route) = materialize(arena, joint_guard, &|_| true)?
    {
        route.next_hop_self = false;
        return Ok(Some(route));
    }

    // 3. `next_hop` divergence.
    if ca.key.set_next_hop != cb.key.set_next_hop {
        let mut nh_diff = BddId::FALSE;
        for (idx, &atom) in domain.next_hop_basis.atoms.iter().enumerate() {
            let out_a = ca.key.set_next_hop.map_or(atom, NextHopAtom::Ip);
            let out_b = cb.key.set_next_hop.map_or(atom, NextHopAtom::Ip);
            if out_a != out_b
                && let Ok(ord) = u32::try_from(idx)
            {
                let cube = domain.next_hop_enc.encode_atom(arena, ord)?;
                nh_diff = arena.or(nh_diff, cube)?;
            }
        }
        let g = arena.and(joint_guard, nh_diff)?;
        if !g.is_false()
            && let Some(route) = materialize(arena, g, &|_| true)?
        {
            return Ok(Some(route));
        }
    }

    // 4. Scalar attribute divergences (LP, MED, med+igp, tag, origin, weight, color, color2).
    if let Some(mut route) = materialize(arena, joint_guard, &|_| true)? {
        let full = 0..=u32::MAX;
        if let Some(lp) = ca.key.local_preference.find_diverging(
            cb.key.local_preference,
            input.local_preference.as_ref().unwrap_or(&full),
            DEFAULT_LOCAL_PREFERENCE,
        ) {
            route.local_preference = lp;
            return Ok(Some(route));
        }
        // Check MED divergence across every compatible metric interval in `joint_guard`.
        if ca.key.metric != cb.key.metric {
            for (idx, interval) in domain.env_basis.metric.intervals.iter().enumerate() {
                let eff_med_range = match &input.med {
                    Some(r) => match intersect_u32_range(r, interval) {
                        Some(inter) => inter,
                        None => continue,
                    },
                    None => interval.clone(),
                };
                if let Some(med_val) =
                    ca.key
                        .metric
                        .find_diverging(cb.key.metric, &eff_med_range, DEFAULT_MED)
                {
                    let Ok(ord) = u32::try_from(idx) else {
                        continue;
                    };
                    let iv_bdd = encode_ordinal(
                        arena,
                        domain.env_enc.metric.var_base,
                        domain.env_enc.metric.num_vars,
                        ord,
                    )?;
                    let g = arena.and(joint_guard, iv_bdd)?;
                    if !g.is_false()
                        && let Some(mut r) = materialize(arena, g, &|_| true)?
                        && ca
                            .key
                            .extra_med_guards
                            .iter()
                            .chain(&cb.key.extra_med_guards)
                            .all(|eg| eg.matches(med_val, r.is_external_route))
                    {
                        r.med = med_val;
                        return Ok(Some(r));
                    }
                }
            }
            if let Some((med_val, igp_val)) = find_diverging_med_plus_igp(
                ca.key.metric,
                cb.key.metric,
                input.med.as_ref().unwrap_or(&full),
                input.igp_metric.as_ref().unwrap_or(&full),
                DEFAULT_MED,
                0,
            ) && !domain.has_metric_matches
                && ca.key.extra_med_guards.is_empty()
                && cb.key.extra_med_guards.is_empty()
            {
                route.med = med_val;
                route.igp_metric = Some(igp_val);
                return Ok(Some(route));
            }
        }
        if let Some(tag) = find_diverging_u32_scalar(
            input.tag.as_ref().unwrap_or(&full),
            ca.key.set_tag,
            cb.key.set_tag,
            DEFAULT_TAG,
        ) {
            route.tag = tag;
            return Ok(Some(route));
        }
        if let Some(origin) = find_diverging_origin_scalar(
            input.origins.as_ref(),
            ca.key.set_origin,
            cb.key.set_origin,
        ) {
            route.origin = origin;
            return Ok(Some(route));
        }
        if let Some(w_atom) =
            find_diverging_optional_u32(input.weight.as_ref(), ca.key.set_weight, cb.key.set_weight)
        {
            route.weight = w_atom.into_option();
            return Ok(Some(route));
        }
        if ca.key.set_color != cb.key.set_color {
            if let Some(c_diff_bdd) = encode_diverging_optional_u32_bdd(
                arena,
                &domain.env_basis.color,
                domain.env_enc.color,
                ca.key.set_color,
                cb.key.set_color,
            )? {
                let g = arena.and(joint_guard, c_diff_bdd)?;
                if !g.is_false()
                    && let Some(r) = materialize(arena, g, &|_| true)?
                {
                    return Ok(Some(r));
                }
            }
            if !domain.has_color_matches
                && let Some(c_atom) = find_diverging_optional_u32(
                    input.color.as_ref(),
                    ca.key.set_color,
                    cb.key.set_color,
                )
            {
                route.color = c_atom.into_option();
                return Ok(Some(route));
            }
        }
        if ca.key.set_color2 != cb.key.set_color2 {
            if let Some(c2_diff_bdd) = encode_diverging_optional_u32_bdd(
                arena,
                &domain.env_basis.color2,
                domain.env_enc.color2,
                ca.key.set_color2,
                cb.key.set_color2,
            )? {
                let g = arena.and(joint_guard, c2_diff_bdd)?;
                if !g.is_false()
                    && let Some(r) = materialize(arena, g, &|_| true)?
                {
                    return Ok(Some(r));
                }
            }
            if !domain.has_color2_matches
                && let Some(c2_atom) = find_diverging_optional_u32(
                    input.color2.as_ref(),
                    ca.key.set_color2,
                    cb.key.set_color2,
                )
            {
                route.color2 = c2_atom.into_option();
                return Ok(Some(route));
            }
        }
    }

    // 5. Community divergence directly in `BddArena` (`O(K)` for 100+ communities!).
    let comm_diff = ca.comm_state.diff_bdd(arena, &cb.comm_state)?;
    let comm_guard = arena.and(joint_guard, comm_diff)?;
    if !comm_guard.is_false()
        && let Some(route) = materialize(arena, comm_guard, &|_| true)?
    {
        return Ok(Some(route));
    }

    // 6. AS-path divergence via exact product-DFA BFS.
    if (ca.key.as_ops != cb.key.as_ops || session_a != session_b)
        && let Some(route) = materialize(arena, joint_guard, &|cand| {
            apply_as_path_ops(cand, &ca.key.as_ops, session_a)
                != apply_as_path_ops(cand, &cb.key.as_ops, session_b)
        })?
    {
        return Ok(Some(route));
    }

    Ok(None)
}

fn solve_med_in_joint_interval(
    guards_a: &[ExtraMedGuard],
    guards_b: &[ExtraMedGuard],
    interval: &RangeInclusive<u32>,
    input: &BgpRouteConstraints,
    is_external: bool,
) -> Option<(u32, Option<u32>)> {
    let eff_in_med = match &input.med {
        Some(r) => intersect_u32_range(r, interval)?,
        None => interval.clone(),
    };
    let igp = input.igp_metric.as_ref().map(|r| pick_u32_from_range(r, 0));
    if guards_a.is_empty() && guards_b.is_empty() {
        return Some((pick_u32_from_range(&eff_in_med, DEFAULT_MED), igp));
    }
    let all_guards: Vec<ExtraMedGuard> = guards_a.iter().chain(guards_b).copied().collect();
    solve_med_and_igp_in_interval(
        Uint32AffineTransform::identity(),
        &all_guards,
        &eff_in_med,
        input,
        None,
        is_external,
    )
}

fn encode_diverging_optional_u32_bdd(
    arena: &mut BddArena,
    basis: &scalars::OptionalU32Basis,
    enc: scalars::OptionalU32BddEncoding,
    set_a: Option<u32>,
    set_b: Option<u32>,
) -> Result<Option<BddId>, MinesweeperError> {
    let mut acc = BddId::FALSE;
    for (idx, &in_opt) in basis.atoms.iter().enumerate() {
        let out_a = set_a.or(in_opt);
        let out_b = set_b.or(in_opt);
        if out_a != out_b
            && let Ok(ord) = u32::try_from(idx)
        {
            let cube = encode_ordinal(arena, enc.var_base, enc.num_vars, ord)?;
            acc = arena.or(acc, cube)?;
        }
    }
    Ok((!acc.is_false()).then_some(acc))
}

fn find_diverging_u32_scalar(
    input_range: &RangeInclusive<u32>,
    set_a: Option<u32>,
    set_b: Option<u32>,
    preferred: u32,
) -> Option<u32> {
    match (set_a, set_b) {
        (None, None) => None,
        (Some(a), Some(b)) => (a != b).then(|| pick_u32_from_range(input_range, preferred)),
        (Some(v), None) | (None, Some(v)) => {
            if input_range.contains(&preferred) && preferred != v {
                Some(preferred)
            } else if *input_range.start() != v {
                Some(*input_range.start())
            } else if *input_range.end() != v {
                Some(*input_range.end())
            } else {
                None
            }
        }
    }
}

fn find_diverging_origin_scalar(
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
fn verify_diff_witness_strict(
    config: &NeutralConfig,
    eff_a: &EffectivePeerPolicy,
    eff_b: &EffectivePeerPolicy,
    label_a: &str,
    label_b: &str,
    input_route: SymbolicBgpRoute,
    input_constraints: &BgpRouteConstraints,
    options_a: &PolicyEvalOptions,
    options_b: &PolicyEvalOptions,
    stats: &mut MinesweeperStats,
) -> Result<RoutePolicyDiffWitness, MinesweeperError> {
    if !input_constraints.matches(&input_route) {
        stats.witness_mismatch_count += 1;
        return Err(MinesweeperError::WitnessReplayMismatch(format!(
            "diff witness between '{label_a}' and '{label_b}' failed input_constraints.matches"
        )));
    }
    let (action_a, output_a) = eff_a.evaluate_concrete(config, &input_route, options_a);
    let (action_b, output_b) = eff_b.evaluate_concrete(config, &input_route, options_b);

    let mut differences = Vec::new();
    if action_a != action_b {
        differences.push(format!("action: {action_a:?} != {action_b:?}"));
    } else if action_a == RoutePolicyAction::Permit
        && let (Some(oa), Some(ob)) = (&output_a, &output_b)
    {
        differences = describe_route_differences(oa, ob);
    }

    if differences.is_empty() {
        stats.witness_mismatch_count += 1;
        return Err(MinesweeperError::WitnessReplayMismatch(format!(
            "concrete replay of '{label_a}' vs '{label_b}' showed no divergence on prefix {}",
            input_route.prefix
        )));
    }

    stats.witness_verified_count += 1;
    Ok(RoutePolicyDiffWitness {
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
    macro_rules! diff_field {
        ($field:ident, $fmt:literal) => {
            if a.$field != b.$field {
                diffs.push(format!(
                    concat!(stringify!($field), ": ", $fmt, " -> ", $fmt),
                    a.$field, b.$field
                ));
            }
        };
    }
    diff_field!(local_preference, "{}");
    diff_field!(med, "{}");
    diff_field!(tag, "{}");
    diff_field!(origin, "{:?}");
    diff_field!(communities, "{:?}");
    diff_field!(as_path, "{:?}");
    diff_field!(next_hop, "{:?}");
    diff_field!(next_hop_self, "{}");
    diff_field!(weight, "{:?}");
    diff_field!(color, "{:?}");
    diff_field!(color2, "{:?}");
    diff_field!(igp_metric, "{:?}");
    diffs
}

#[cfg(test)]
mod tests {
    use super::*;
    use hier_config_ir::{
        AclAction, Ipv6AccessList, Ipv6AclLine, RoutePolicy, RoutePolicyStatement,
    };

    fn base_route(prefix: IpPrefix) -> SymbolicBgpRoute {
        SymbolicBgpRoute {
            prefix,
            local_preference: 100,
            med: 0,
            tag: 0,
            origin: BgpOrigin::Igp,
            communities: BTreeSet::new(),
            as_path: Vec::new(),
            next_hop: None,
            next_hop_self: false,
            weight: None,
            color: None,
            color2: None,
            igp_metric: None,
            next_hop_interface: None,
            protocol: None,
            source_protocol: None,
            source_vrf: None,
            is_external_route: false,
            satisfied_conditions: BTreeSet::new(),
        }
    }

    #[test]
    fn effective_policy_and_control_plane_evaluate_ipv6_acl() {
        let mut config = NeutralConfig::default();
        let mut line = Ipv6AclLine::new(AclAction::Permit);
        line.sequence = Some(10);
        line.src_prefix =
            Some(Ipv6Prefix::new("2001:db8:abcd::".parse::<Ipv6Addr>().unwrap(), 48).unwrap());
        config.security_mut().ipv6_acls.insert(
            "V6_ALLOW".to_string(),
            Ipv6AccessList {
                name: "V6_ALLOW".to_string(),
                lines: vec![line],
            },
        );
        let mut stmt = RoutePolicyStatement::new(RoutePolicyAction::Permit);
        stmt.sequence = Some(10);
        stmt.match_acls = vec!["V6_ALLOW".to_string()];
        stmt.set_local_preference = Some(300);
        let pol = RoutePolicy {
            name: "RM_V6".to_string(),
            statements: vec![stmt],
        };
        config
            .policy_mut()
            .route_policies
            .insert("RM_V6".to_string(), pol);

        let route = base_route("2001:db8:abcd::/48".parse::<IpPrefix>().unwrap());
        let session = BgpSessionContext::default();
        let eff = EffectivePeerPolicy::from_plain_policy(
            EffectivePolicy::Single("RM_V6".to_string()),
            session,
        );
        let (act, out) = eff.evaluate_concrete(&config, &route, &PolicyEvalOptions::new());
        assert_eq!(act, RoutePolicyAction::Permit);
        assert_eq!(out.unwrap().local_preference, 300);

        let eff_chain = EffectivePeerPolicy::from_plain_policy(
            EffectivePolicy::Chain(vec!["RM_V6".to_string()]),
            session,
        );
        let (act_c, out_c) =
            eff_chain.evaluate_concrete(&config, &route, &PolicyEvalOptions::new());
        assert_eq!(act_c, RoutePolicyAction::Permit);
        assert_eq!(out_c.unwrap().local_preference, 300);
    }

    #[test]
    fn route_constraints_match_rfc1997_well_known_community_aliases() {
        let mut route = base_route("10.0.0.0/24".parse::<IpPrefix>().unwrap());
        route.communities = BTreeSet::from(["65535:65281".to_string()]);
        let req = BgpRouteConstraints::new().with_required_community("no-export");
        assert!(req.matches(&route));

        let forb = BgpRouteConstraints::new().with_forbidden_community("no-export");
        assert!(!forb.matches(&route));
    }
}
