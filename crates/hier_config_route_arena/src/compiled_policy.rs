//! Precompiled, zero-unpack BGP route-policy evaluation over packed `u64` communities
//! and `&[u32]` AS-paths (`I-10`).
//!
//! [`CompiledPolicyStore`] compiles each unique `Arc<PolicyCatalog>` once per snapshot
//! (keyed by `Arc::as_ptr`) into dense ordinal-indexed matchers:
//! - [`CompiledPrefixList`]: pre-canonicalized IPv4/IPv6 network bits + masks.
//! - [`CompiledCommunityList`]: standard community lists pre-packed to `u64` with
//!   well-known alias normalization (`no-export` <-> `65535:65281`, etc.).
//! - [`CompiledAsPathList`]: structural AS-path regexes (`^$`, `.*`, `_ASN_`, `^ASN_`,
//!   `_ASN$`, `^ASN$`, `^[0-9]+$`) evaluated directly on `&[u32]`.
//! - [`CompiledRoutePolicy`]: compiled statements operating on [`PackedPolicyCtx`]
//!   with `Cow<'a, [u64]>` communities and `Cow<'a, [u32]>` AS-paths so read-only or
//!   denied routes perform **zero** heap allocations.
//!
//! Policies using rare features (ACL matches, subroutine calls, expanded regex
//! community lists, `match_original`, or extended-community literal additions)
//! cleanly return [`FastPolicyResult::Fallback`] so callers delegate to the
//! general `hier_config_ir` evaluator with 100% semantic parity.

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::net::IpAddr;
use std::sync::Arc;

use hier_config_ir::{
    AclAction, AsPathAccessList, BgpOrigin, CommunityList, DEFAULT_VRF, IpPrefix, MetricOp,
    NeutralConfig, PolicyCatalog, PrefixList, RouteMetricMatch, RoutePolicy, RoutePolicyAction,
    RoutePolicyStatement, RouteSourceProtocol, TermFlow, expand_community_list_literals,
    is_extended_community, matches_as_path_regex, route_protocol_token_matches,
    well_known_community_numeric,
};
use rustc_hash::FxHashMap;

use crate::route_arena::{
    BgpPathAttrArena, BgpPathAttrs, ExtCommunityId, RouteArena, pack_community,
};

// ---------------------------------------------------------------------------
// Precomputed packed u64 constants for well-known BGP communities
// ---------------------------------------------------------------------------

fn well_known_alias_for(comm: &str) -> Option<([u64; 3], u8, &'static str)> {
    let canonical = well_known_community_numeric(comm).or(match comm {
        "65535:65281" => Some("65535:65281"),
        "65535:65282" => Some("65535:65282"),
        "65535:65283" => Some("65535:65283"),
        "65535:65284" => Some("65535:65284"),
        "65535:0" => Some("65535:0"),
        _ => None,
    })?;
    let (packed, len) = match canonical {
        "65535:65281" => (
            [
                pack_community("no-export").unwrap_or(0),
                pack_community("65535:65281").unwrap_or(0),
                0,
            ],
            2u8,
        ),
        "65535:65282" => (
            [
                pack_community("no-advertise").unwrap_or(0),
                pack_community("65535:65282").unwrap_or(0),
                0,
            ],
            2u8,
        ),
        "65535:65283" => (
            [
                pack_community("no-export-subconfed").unwrap_or(0),
                pack_community("local-as").unwrap_or(0),
                pack_community("65535:65283").unwrap_or(0),
            ],
            3u8,
        ),
        "65535:65284" => ([pack_community("65535:65284").unwrap_or(0), 0, 0], 1u8),
        "65535:0" => (
            [
                pack_community("graceful-shutdown").unwrap_or(0),
                pack_community("65535:0").unwrap_or(0),
                0,
            ],
            2u8,
        ),
        _ => return None,
    };
    Some((packed, len, canonical))
}

#[inline]
fn packed_slice_contains(sorted_comms: &[u64], needle: u64) -> bool {
    if sorted_comms.len() <= 8 {
        sorted_comms.contains(&needle)
    } else {
        sorted_comms.binary_search(&needle).is_ok()
    }
}

/// Returns `true` if the packed/extended community slices carry RFC 8326
/// `GRACEFUL_SHUTDOWN` (`65535:0` / `graceful-shutdown` / `gshut`) without
/// formatting any strings.
#[must_use]
pub fn packed_has_graceful_shutdown(
    communities: &[u64],
    ext_communities: &[ExtCommunityId],
    extra_ext: &[Box<str>],
    path_attrs: &BgpPathAttrArena,
) -> bool {
    if !communities.is_empty() {
        let p_named = pack_community("graceful-shutdown").unwrap_or(0);
        let p_num = pack_community("65535:0").unwrap_or(0);
        if packed_slice_contains(communities, p_named) || packed_slice_contains(communities, p_num)
        {
            return true;
        }
    }
    for &id in ext_communities {
        if let Some(s) = path_attrs.get_ext_community(id)
            && (s == "65535:0"
                || s.eq_ignore_ascii_case("graceful-shutdown")
                || s.eq_ignore_ascii_case("gshut"))
        {
            return true;
        }
    }
    for s in extra_ext {
        if s.as_ref() == "65535:0"
            || s.eq_ignore_ascii_case("graceful-shutdown")
            || s.eq_ignore_ascii_case("gshut")
        {
            return true;
        }
    }
    false
}

/// Computes the BGP advertisement suppression bitmask (`no-advertise` / `no-export` /
/// `no-export-subconfed`) directly from packed `u64` and `ExtCommunityId` slices
/// with zero `String` allocations.
#[must_use]
pub fn packed_suppression_mask(
    communities: &[u64],
    ext_communities: &[ExtCommunityId],
    path_attrs: &BgpPathAttrArena,
    no_advertise_bit: u8,
    no_export_bit: u8,
    no_export_subconfed_bit: u8,
) -> u8 {
    let mut mask = 0u8;
    if !communities.is_empty() {
        let p_no_adv = pack_community("no-advertise").unwrap_or(0);
        let p_no_adv_num = pack_community("65535:65282").unwrap_or(0);
        let p_no_exp = pack_community("no-export").unwrap_or(0);
        let p_no_exp_num = pack_community("65535:65281").unwrap_or(0);
        let p_subconfed = pack_community("no-export-subconfed").unwrap_or(0);
        let p_local_as = pack_community("local-as").unwrap_or(0);
        let p_subconfed_num = pack_community("65535:65283").unwrap_or(0);
        for &c in communities {
            if c == p_no_adv || c == p_no_adv_num {
                mask |= no_advertise_bit;
            } else if c == p_no_exp || c == p_no_exp_num {
                mask |= no_export_bit;
            } else if c == p_subconfed || c == p_local_as || c == p_subconfed_num {
                mask |= no_export_subconfed_bit;
            }
        }
    }
    for &id in ext_communities {
        if let Some(comm) = path_attrs.get_ext_community(id) {
            if comm == "65535:65282"
                || comm.eq_ignore_ascii_case("no-advertise")
                || comm.eq_ignore_ascii_case("no_advertise")
            {
                mask |= no_advertise_bit;
            } else if comm == "65535:65281"
                || comm.eq_ignore_ascii_case("no-export")
                || comm.eq_ignore_ascii_case("no_export")
            {
                mask |= no_export_bit;
            } else if comm == "65535:65283"
                || comm.eq_ignore_ascii_case("local-as")
                || comm.eq_ignore_ascii_case("no-export-subconfed")
                || comm.eq_ignore_ascii_case("no_export_subconfed")
            {
                mask |= no_export_subconfed_bit;
            }
        }
    }
    mask
}

// ---------------------------------------------------------------------------
// Compiled PrefixList
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy)]
struct CompiledPrefixV4Entry {
    permit: bool,
    net: u32,
    mask: u32,
    prefix_len: u8,
    min_len: u8,
    max_len: u8,
}

#[derive(Debug, Clone, Copy)]
struct CompiledPrefixV6Entry {
    permit: bool,
    net: u128,
    mask: u128,
    prefix_len: u8,
    min_len: u8,
    max_len: u8,
}

#[derive(Debug, Clone)]
pub struct CompiledPrefixList {
    v4_entries: Box<[CompiledPrefixV4Entry]>,
    v6_entries: Box<[CompiledPrefixV6Entry]>,
}

impl CompiledPrefixList {
    fn compile(pl: &PrefixList) -> Self {
        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        for e in &pl.entries {
            let permit = e.action == AclAction::Permit;
            match e.prefix {
                IpPrefix::V4(p4) => {
                    let plen = p4.prefix_len();
                    let mask = if plen == 0 {
                        0u32
                    } else {
                        u32::MAX << (32 - u32::from(plen))
                    };
                    let net = p4.addr().to_bits() & mask;
                    let min_len = e.min_prefix_len.unwrap_or(plen);
                    let max_len = e
                        .max_prefix_len
                        .unwrap_or_else(|| if e.min_prefix_len.is_some() { 32 } else { plen });
                    v4.push(CompiledPrefixV4Entry {
                        permit,
                        net,
                        mask,
                        prefix_len: plen,
                        min_len,
                        max_len,
                    });
                }
                IpPrefix::V6(p6) => {
                    let plen = p6.prefix_len();
                    let mask = if plen == 0 {
                        0u128
                    } else {
                        u128::MAX << (128 - u32::from(plen))
                    };
                    let net = p6.addr().to_bits() & mask;
                    let min_len = e.min_prefix_len.unwrap_or(plen);
                    let max_len = e.max_prefix_len.unwrap_or_else(|| {
                        if e.min_prefix_len.is_some() {
                            128
                        } else {
                            plen
                        }
                    });
                    v6.push(CompiledPrefixV6Entry {
                        permit,
                        net,
                        mask,
                        prefix_len: plen,
                        min_len,
                        max_len,
                    });
                }
            }
        }
        Self {
            v4_entries: v4.into_boxed_slice(),
            v6_entries: v6.into_boxed_slice(),
        }
    }

    #[inline]
    #[must_use]
    pub fn matches(&self, prefix: IpPrefix) -> bool {
        match prefix {
            IpPrefix::V4(cand) => {
                let cand_len = cand.prefix_len();
                let cand_mask = if cand_len == 0 {
                    0u32
                } else {
                    u32::MAX << (32 - u32::from(cand_len))
                };
                let cand_net = cand.addr().to_bits() & cand_mask;
                for e in &self.v4_entries {
                    if cand_len >= e.prefix_len
                        && cand_len >= e.min_len
                        && cand_len <= e.max_len
                        && (cand_net & e.mask) == e.net
                    {
                        return e.permit;
                    }
                }
            }
            IpPrefix::V6(cand) => {
                let cand_len = cand.prefix_len();
                let cand_mask = if cand_len == 0 {
                    0u128
                } else {
                    u128::MAX << (128 - u32::from(cand_len))
                };
                let cand_net = cand.addr().to_bits() & cand_mask;
                for e in &self.v6_entries {
                    if cand_len >= e.prefix_len
                        && cand_len >= e.min_len
                        && cand_len <= e.max_len
                        && (cand_net & e.mask) == e.net
                    {
                        return e.permit;
                    }
                }
            }
        }
        false
    }
}

// ---------------------------------------------------------------------------
// Compiled CommunityList (zero-unpack u64 matching)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum CompiledCommunityTerm {
    Packed(u64),
    WellKnownAlias {
        packed: [u64; 3],
        packed_len: u8,
        canonical_numeric: &'static str,
    },
    ExtString(Box<str>),
}

impl CompiledCommunityTerm {
    fn compile(comm: &str) -> Self {
        if let Some((packed, packed_len, canonical_numeric)) = well_known_alias_for(comm) {
            return Self::WellKnownAlias {
                packed,
                packed_len,
                canonical_numeric,
            };
        }
        if let Some(p) = pack_community(comm) {
            Self::Packed(p)
        } else {
            Self::ExtString(comm.into())
        }
    }

    #[inline]
    fn matches_route(
        &self,
        packed_comms: &[u64],
        ext_comms: &[ExtCommunityId],
        path_attrs: &BgpPathAttrArena,
    ) -> bool {
        match self {
            Self::Packed(v) => packed_slice_contains(packed_comms, *v),
            Self::WellKnownAlias {
                packed,
                packed_len,
                canonical_numeric,
            } => {
                for &p in &packed[..usize::from(*packed_len)] {
                    if packed_slice_contains(packed_comms, p) {
                        return true;
                    }
                }
                for &id in ext_comms {
                    if let Some(s) = path_attrs.get_ext_community(id)
                        && (s == *canonical_numeric
                            || well_known_community_numeric(s) == Some(*canonical_numeric))
                    {
                        return true;
                    }
                }
                false
            }
            Self::ExtString(needle) => {
                for &id in ext_comms {
                    if let Some(s) = path_attrs.get_ext_community(id)
                        && s == needle.as_ref()
                    {
                        return true;
                    }
                }
                false
            }
        }
    }

    #[inline]
    fn matches_single_packed(&self, val: u64) -> bool {
        match self {
            Self::Packed(v) => *v == val,
            Self::WellKnownAlias {
                packed, packed_len, ..
            } => packed[..usize::from(*packed_len)].contains(&val),
            Self::ExtString(_) => false,
        }
    }

    #[inline]
    fn matches_single_ext(&self, ext_str: &str) -> bool {
        match self {
            Self::Packed(_) => false,
            Self::WellKnownAlias {
                canonical_numeric, ..
            } => {
                ext_str == *canonical_numeric
                    || well_known_community_numeric(ext_str) == Some(*canonical_numeric)
            }
            Self::ExtString(needle) => ext_str == needle.as_ref(),
        }
    }
}

#[derive(Debug, Clone)]
struct CompiledCommunityEntry {
    permit: bool,
    terms: Box<[CompiledCommunityTerm]>,
}

#[derive(Debug, Clone)]
enum CompiledCommunityList {
    Standard(Box<[CompiledCommunityEntry]>),
    Expanded,
}

impl CompiledCommunityList {
    fn compile(cl: &CommunityList) -> Self {
        if cl.expanded {
            return Self::Expanded;
        }
        let entries: Vec<CompiledCommunityEntry> = cl
            .entries
            .iter()
            .filter(|e| !e.communities.is_empty())
            .map(|e| CompiledCommunityEntry {
                permit: e.action == AclAction::Permit,
                terms: e
                    .communities
                    .iter()
                    .map(|c| CompiledCommunityTerm::compile(c))
                    .collect::<Vec<_>>()
                    .into_boxed_slice(),
            })
            .collect();
        Self::Standard(entries.into_boxed_slice())
    }

    #[inline]
    const fn is_standard(&self) -> bool {
        matches!(self, Self::Standard(_))
    }

    #[inline]
    fn matches_route(
        &self,
        packed_comms: &[u64],
        ext_comms: &[ExtCommunityId],
        path_attrs: &BgpPathAttrArena,
    ) -> bool {
        let Self::Standard(entries) = self else {
            return false;
        };
        for entry in entries {
            if entry
                .terms
                .iter()
                .all(|t| t.matches_route(packed_comms, ext_comms, path_attrs))
            {
                return entry.permit;
            }
        }
        false
    }

    #[inline]
    fn matches_single_packed(&self, val: u64) -> bool {
        let Self::Standard(entries) = self else {
            return false;
        };
        for entry in entries {
            if entry.terms.iter().all(|t| t.matches_single_packed(val)) {
                return entry.permit;
            }
        }
        false
    }

    #[inline]
    fn matches_single_ext(&self, ext_str: &str) -> bool {
        let Self::Standard(entries) = self else {
            return false;
        };
        for entry in entries {
            if entry.terms.iter().all(|t| t.matches_single_ext(ext_str)) {
                return entry.permit;
            }
        }
        false
    }
}

// ---------------------------------------------------------------------------
// Compiled AsPathAccessList & structural regexes (zero-alloc &[u32] matching)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum CompiledAsPathPattern {
    Any,
    Empty,
    Contains(u32),
    StartsWith(u32),
    EndsWith(u32),
    ExactSingle(u32),
    LenEq(usize),
    General(Box<str>),
}

impl CompiledAsPathPattern {
    fn compile(pattern: &str) -> Self {
        let trimmed = pattern.trim();
        if trimmed == ".*" {
            return Self::Any;
        }
        if trimmed == "^$" {
            return Self::Empty;
        }
        if trimmed == "^[0-9]+$" {
            return Self::LenEq(1);
        }
        if let Some(inner) = trimmed.strip_prefix('_').and_then(|s| s.strip_suffix('_'))
            && let Some(asn) = parse_plain_u32(inner)
        {
            return Self::Contains(asn);
        }
        if let Some(inner) = trimmed.strip_prefix('^').and_then(|s| s.strip_suffix('_'))
            && let Some(asn) = parse_plain_u32(inner)
        {
            return Self::StartsWith(asn);
        }
        if let Some(inner) = trimmed.strip_prefix('_').and_then(|s| s.strip_suffix('$'))
            && let Some(asn) = parse_plain_u32(inner)
        {
            return Self::EndsWith(asn);
        }
        if let Some(inner) = trimmed.strip_prefix('^').and_then(|s| s.strip_suffix('$'))
            && let Some(asn) = parse_plain_u32(inner)
        {
            return Self::ExactSingle(asn);
        }
        Self::General(pattern.into())
    }

    #[inline]
    fn matches(&self, as_path: &[u32]) -> bool {
        match self {
            Self::Any => true,
            Self::Empty => as_path.is_empty(),
            Self::Contains(asn) => as_path.contains(asn),
            Self::StartsWith(asn) => as_path.first() == Some(asn),
            Self::EndsWith(asn) => as_path.last() == Some(asn),
            Self::ExactSingle(asn) => as_path == [*asn],
            Self::LenEq(n) => as_path.len() == *n,
            Self::General(raw) => matches_as_path_regex(raw, as_path),
        }
    }
}

fn parse_plain_u32(s: &str) -> Option<u32> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if s.len() > 1 && s.starts_with('0') {
        return None;
    }
    s.parse::<u32>().ok()
}

#[derive(Debug, Clone)]
struct CompiledAsPathEntry {
    permit: bool,
    pattern: CompiledAsPathPattern,
}

#[derive(Debug, Clone)]
pub struct CompiledAsPathList {
    entries: Box<[CompiledAsPathEntry]>,
}

impl CompiledAsPathList {
    fn compile(ap: &AsPathAccessList) -> Self {
        let entries: Vec<CompiledAsPathEntry> = ap
            .entries
            .iter()
            .map(|e| CompiledAsPathEntry {
                permit: e.action == AclAction::Permit,
                pattern: CompiledAsPathPattern::compile(&e.regex),
            })
            .collect();
        Self {
            entries: entries.into_boxed_slice(),
        }
    }

    #[inline]
    #[must_use]
    pub fn matches(&self, as_path: &[u32]) -> bool {
        for e in &self.entries {
            if e.pattern.matches(as_path) {
                return e.permit;
            }
        }
        false
    }
}

// ---------------------------------------------------------------------------
// Compiled RoutePolicy & Statement
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum CompiledCommunityMatch {
    List(u32),
    Literal(CompiledCommunityTerm),
}

#[derive(Debug, Clone)]
enum CompiledCommunityDelete {
    All,
    List(u32),
    Literal(CompiledCommunityTerm),
}

#[derive(Debug, Clone)]
struct CompiledConditionMatch {
    name: Box<str>,
    negated: bool,
}

#[derive(Debug, Clone)]
#[allow(clippy::struct_excessive_bools)]
struct CompiledStatement {
    action: RoutePolicyAction,
    fallthrough: bool,
    flow: TermFlow,
    sequence: Option<u32>,
    // Match clauses
    match_prefix_lists: Box<[u32]>,
    match_prefix_lists_has_missing: bool,
    match_not_prefix_lists: Box<[u32]>,
    match_communities: Box<[CompiledCommunityMatch]>,
    match_not_communities: Box<[CompiledCommunityMatch]>,
    match_as_path_lists: Box<[u32]>,
    match_as_path_lists_has_missing: bool,
    match_as_path_regex: Option<CompiledAsPathPattern>,
    match_not_as_path_regex: Option<CompiledAsPathPattern>,
    match_as_path_length_ge: Option<u32>,
    match_as_path_length_le: Option<u32>,
    match_color: Option<u32>,
    match_color2: Option<u32>,
    match_conditions: Box<[CompiledConditionMatch]>,
    match_instances: Box<[Box<str>]>,
    match_protocols: Box<[Box<str>]>,
    match_metric: Option<RouteMetricMatch>,
    match_source_protocols: Box<[RouteSourceProtocol]>,
    match_interfaces: Box<[Box<str>]>,
    // Mutations
    set_weight: Option<u32>,
    set_local_preference_op: Option<MetricOp>,
    set_metric_op: Option<MetricOp>,
    set_metric_multiplier: Option<u32>,
    set_metric_offset: Option<i64>,
    set_next_hop_self: bool,
    set_next_hop: Option<IpAddr>,
    set_color: Option<u32>,
    set_color2: Option<u32>,
    set_origin: Option<BgpOrigin>,
    set_tag: Option<u32>,
    set_as_path_replace_all: Option<u32>,
    set_as_path_prepend: Box<[u32]>,
    clear_communities: bool,
    /// Pre-sorted packed `u64` communities for `set_communities` (when non-empty).
    set_communities: Option<Box<[u64]>>,
    delete_communities: Box<[CompiledCommunityDelete]>,
    /// Pre-sorted packed `u64` communities for `add_communities`.
    add_communities: Box<[u64]>,
}

#[derive(Debug, Clone)]
struct CompiledRoutePolicy {
    /// `Some(stmts)` when every statement in this policy can be evaluated on the
    /// zero-unpack fast path; `None` triggers clean fallback to `hier_config_ir`.
    fast_statements: Option<Box<[CompiledStatement]>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CompiledPolicyOutcome {
    Permit,
    Deny,
    Fallthrough,
}

/// Result of attempting zero-unpack fast-path policy evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FastPolicyResult {
    /// Policy evaluated on the fast path and permitted the route (mutating `ctx`).
    Permit,
    /// Policy evaluated on the fast path and denied the route.
    Deny,
    /// Policy uses an uncompiled feature (e.g. ACLs, subroutines, expanded regex
    /// community lists, or extended-community literal additions); caller should
    /// fall back to the general `hier_config_ir` evaluator.
    Fallback,
}

/// Copy-on-write packed BGP policy evaluation context.
///
/// Borrows `&[u64]` communities, `&[ExtCommunityId]` extended communities, and
/// `&[u32]` AS-paths directly from [`BgpPathAttrs`] or `SharedBgpAttrs` and only
/// allocates if a matching statement actually mutates them.
#[derive(Debug)]
pub struct PackedPolicyCtx<'a> {
    pub prefix: IpPrefix,
    pub local_preference: u32,
    pub metric: u32,
    pub as_path: Cow<'a, [u32]>,
    pub communities: Cow<'a, [u64]>,
    pub ext_communities: Cow<'a, [ExtCommunityId]>,
    pub next_hop: Option<IpAddr>,
    pub origin: Option<BgpOrigin>,
    pub tag: Option<u32>,
    pub color: Option<u32>,
    pub color2: Option<u32>,
    pub satisfied_conditions: &'a BTreeSet<String>,
    pub source_vrf: &'a str,
    pub next_hop_self: bool,
    pub protocol: &'static str,
    pub weight: Option<u32>,
    pub source_protocol: Option<RouteSourceProtocol>,
    pub is_external_route: bool,
}

impl<'a> PackedPolicyCtx<'a> {
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn from_path_attrs(
        prefix: IpPrefix,
        attrs: &'a BgpPathAttrs,
        next_hop: Option<IpAddr>,
        source_vrf: &'a str,
        satisfied_conditions: &'a BTreeSet<String>,
        protocol: &'static str,
    ) -> Self {
        Self {
            prefix,
            local_preference: attrs.local_pref,
            metric: attrs.med,
            as_path: Cow::Borrowed(&attrs.as_path),
            communities: Cow::Borrowed(&attrs.communities),
            ext_communities: Cow::Borrowed(&attrs.ext_communities),
            next_hop,
            origin: Some(attrs.origin),
            tag: attrs.tag,
            color: attrs.color,
            color2: attrs.color2,
            satisfied_conditions,
            source_vrf,
            next_hop_self: false,
            protocol,
            weight: None,
            source_protocol: Some(RouteSourceProtocol::Bgp),
            is_external_route: attrs.is_ebgp,
        }
    }
}

/// Precompiled policy catalog for one unique `Arc<PolicyCatalog>`.
#[derive(Debug, Clone)]
pub struct CompiledCatalog {
    /// Keeps the `Arc<PolicyCatalog>` alive so its pointer key cannot be reused.
    _keep_alive: Arc<PolicyCatalog>,
    prefix_lists: Box<[CompiledPrefixList]>,
    prefix_list_idx: FxHashMap<String, u32>,
    community_lists: Box<[CompiledCommunityList]>,
    as_path_lists: Box<[CompiledAsPathList]>,
    as_path_list_idx: FxHashMap<String, u32>,
    route_policies: Box<[CompiledRoutePolicy]>,
    route_policy_idx: FxHashMap<String, u32>,
}

impl CompiledCatalog {
    fn compile(catalog: Arc<PolicyCatalog>) -> Self {
        let mut prefix_lists = Vec::with_capacity(catalog.prefix_lists.len());
        let mut prefix_list_idx = FxHashMap::default();
        for (name, pl) in &catalog.prefix_lists {
            let id = u32::try_from(prefix_lists.len()).expect("prefix_list ordinal overflow");
            prefix_lists.push(CompiledPrefixList::compile(pl));
            prefix_list_idx.insert(name.to_string(), id);
        }

        let mut community_lists = Vec::with_capacity(catalog.community_lists.len());
        let mut community_list_idx = FxHashMap::default();
        for (name, cl) in &catalog.community_lists {
            let id = u32::try_from(community_lists.len()).expect("community_list ordinal overflow");
            community_lists.push(CompiledCommunityList::compile(cl));
            community_list_idx.insert(name.to_string(), id);
        }

        let mut as_path_lists = Vec::with_capacity(catalog.as_path_lists.len());
        let mut as_path_list_idx = FxHashMap::default();
        for (name, ap) in &catalog.as_path_lists {
            let id = u32::try_from(as_path_lists.len()).expect("as_path_list ordinal overflow");
            as_path_lists.push(CompiledAsPathList::compile(ap));
            as_path_list_idx.insert(name.to_string(), id);
        }

        let mut route_policies = Vec::with_capacity(catalog.route_policies.len());
        let mut route_policy_idx = FxHashMap::default();
        for (name, pol) in &catalog.route_policies {
            let id = u32::try_from(route_policies.len()).expect("route_policy ordinal overflow");
            let compiled = compile_route_policy(
                pol,
                &catalog,
                &prefix_list_idx,
                &community_lists,
                &community_list_idx,
                &as_path_list_idx,
            );
            route_policies.push(compiled);
            route_policy_idx.insert(name.to_string(), id);
        }

        Self {
            _keep_alive: catalog,
            prefix_lists: prefix_lists.into_boxed_slice(),
            prefix_list_idx,
            community_lists: community_lists.into_boxed_slice(),
            as_path_lists: as_path_lists.into_boxed_slice(),
            as_path_list_idx,
            route_policies: route_policies.into_boxed_slice(),
            route_policy_idx,
        }
    }

    #[inline]
    #[must_use]
    pub fn prefix_list(&self, name: &str) -> Option<&CompiledPrefixList> {
        let &id = self.prefix_list_idx.get(name)?;
        self.prefix_lists.get(id as usize)
    }

    #[inline]
    #[must_use]
    pub fn as_path_list(&self, name: &str) -> Option<&CompiledAsPathList> {
        let &id = self.as_path_list_idx.get(name)?;
        self.as_path_lists.get(id as usize)
    }

    fn eval_single_policy(
        &self,
        policy_name: &str,
        ctx: &mut PackedPolicyCtx<'_>,
        next_hop_interface: Option<&str>,
        initial_default: Option<RoutePolicyAction>,
        undefined_route_map_permits: bool,
        path_attrs: &BgpPathAttrArena,
    ) -> FastPolicyResult {
        let Some(&pol_id) = self.route_policy_idx.get(policy_name) else {
            return if undefined_route_map_permits {
                FastPolicyResult::Permit
            } else {
                FastPolicyResult::Deny
            };
        };
        let Some(stmts) = self.route_policies[pol_id as usize]
            .fast_statements
            .as_deref()
        else {
            return FastPolicyResult::Fallback;
        };
        match self.eval_statements(stmts, ctx, next_hop_interface, path_attrs) {
            CompiledPolicyOutcome::Permit => FastPolicyResult::Permit,
            CompiledPolicyOutcome::Deny => FastPolicyResult::Deny,
            CompiledPolicyOutcome::Fallthrough => {
                if matches!(initial_default, Some(RoutePolicyAction::Permit)) {
                    FastPolicyResult::Permit
                } else {
                    FastPolicyResult::Deny
                }
            }
        }
    }

    fn eval_chain(
        &self,
        chain: &[String],
        ctx: &mut PackedPolicyCtx<'_>,
        next_hop_interface: Option<&str>,
        initial_default: Option<RoutePolicyAction>,
        path_attrs: &BgpPathAttrArena,
    ) -> FastPolicyResult {
        // Pre-check that every policy in the chain is fast-evaluable BEFORE mutating `ctx`!
        let mut resolved: Vec<(Option<u32>, bool)> = Vec::with_capacity(chain.len());
        for raw in chain {
            let (name, negated) = parse_negated_ref(raw);
            if let Some(&pol_id) = self.route_policy_idx.get(name) {
                if self.route_policies[pol_id as usize]
                    .fast_statements
                    .is_none()
                {
                    return FastPolicyResult::Fallback;
                }
                resolved.push((Some(pol_id), negated));
            } else {
                resolved.push((None, negated));
            }
        }

        for (pol_id_opt, negated) in resolved {
            let Some(pol_id) = pol_id_opt else {
                return FastPolicyResult::Deny;
            };
            let stmts = self.route_policies[pol_id as usize]
                .fast_statements
                .as_deref()
                .expect("verified fast_statements");
            let outcome = self.eval_statements(stmts, ctx, next_hop_interface, path_attrs);
            let effective = if negated {
                match outcome {
                    CompiledPolicyOutcome::Permit => CompiledPolicyOutcome::Deny,
                    CompiledPolicyOutcome::Deny | CompiledPolicyOutcome::Fallthrough => {
                        CompiledPolicyOutcome::Permit
                    }
                }
            } else {
                outcome
            };
            match effective {
                CompiledPolicyOutcome::Permit => return FastPolicyResult::Permit,
                CompiledPolicyOutcome::Deny => return FastPolicyResult::Deny,
                CompiledPolicyOutcome::Fallthrough => {}
            }
        }
        if matches!(initial_default, Some(RoutePolicyAction::Permit)) {
            FastPolicyResult::Permit
        } else {
            FastPolicyResult::Deny
        }
    }

    fn eval_statements(
        &self,
        statements: &[CompiledStatement],
        ctx: &mut PackedPolicyCtx<'_>,
        next_hop_interface: Option<&str>,
        path_attrs: &BgpPathAttrArena,
    ) -> CompiledPolicyOutcome {
        let mut idx = 0usize;
        let mut steps = 0usize;
        let max_steps = statements.len().saturating_add(1);
        let mut matched_permit = false;

        while idx < statements.len() && steps < max_steps {
            steps += 1;
            let stmt = &statements[idx];
            if !self.statement_matches(stmt, ctx, next_hop_interface, path_attrs) {
                idx += 1;
                continue;
            }
            let is_non_terminating_fallthrough =
                stmt.fallthrough || matches!(stmt.flow, TermFlow::NextPolicy { .. });
            if !is_non_terminating_fallthrough && stmt.action == RoutePolicyAction::Deny {
                return CompiledPolicyOutcome::Deny;
            }
            self.apply_mutations(stmt, ctx, path_attrs);
            if stmt.fallthrough {
                match stmt.flow {
                    TermFlow::NextPolicy { .. } => return CompiledPolicyOutcome::Fallthrough,
                    TermFlow::NextTerm { target_seq, .. } => {
                        if let Some(seq) = target_seq {
                            if let Some(next) = find_compiled_continue_target(statements, idx, seq)
                            {
                                idx = next;
                                continue;
                            }
                            return CompiledPolicyOutcome::Fallthrough;
                        }
                        idx += 1;
                        continue;
                    }
                    TermFlow::Terminate => {
                        idx += 1;
                        continue;
                    }
                }
            }
            matched_permit = true;
            match stmt.flow {
                TermFlow::Terminate => return CompiledPolicyOutcome::Permit,
                TermFlow::NextPolicy { .. } => return CompiledPolicyOutcome::Fallthrough,
                TermFlow::NextTerm { target_seq, .. } => {
                    let seq = target_seq.unwrap_or(0);
                    if let Some(next) = find_compiled_continue_target(statements, idx, seq) {
                        idx = next;
                        continue;
                    }
                    return CompiledPolicyOutcome::Permit;
                }
            }
        }
        if matched_permit {
            CompiledPolicyOutcome::Permit
        } else {
            CompiledPolicyOutcome::Fallthrough
        }
    }

    #[allow(clippy::too_many_lines)]
    fn statement_matches(
        &self,
        stmt: &CompiledStatement,
        ctx: &PackedPolicyCtx<'_>,
        next_hop_interface: Option<&str>,
        path_attrs: &BgpPathAttrArena,
    ) -> bool {
        if (!stmt.match_prefix_lists.is_empty() || stmt.match_prefix_lists_has_missing)
            && !stmt
                .match_prefix_lists
                .iter()
                .any(|&id| self.prefix_lists[id as usize].matches(ctx.prefix))
        {
            return false;
        }
        if !stmt.match_not_prefix_lists.is_empty()
            && stmt
                .match_not_prefix_lists
                .iter()
                .any(|&id| self.prefix_lists[id as usize].matches(ctx.prefix))
        {
            return false;
        }
        if !stmt.match_communities.is_empty()
            && !stmt.match_communities.iter().any(|cm| match cm {
                CompiledCommunityMatch::List(id) => self.community_lists[*id as usize]
                    .matches_route(&ctx.communities, &ctx.ext_communities, path_attrs),
                CompiledCommunityMatch::Literal(term) => {
                    term.matches_route(&ctx.communities, &ctx.ext_communities, path_attrs)
                }
            })
        {
            return false;
        }
        if stmt.match_not_communities.iter().any(|cm| match cm {
            CompiledCommunityMatch::List(id) => self.community_lists[*id as usize].matches_route(
                &ctx.communities,
                &ctx.ext_communities,
                path_attrs,
            ),
            CompiledCommunityMatch::Literal(term) => {
                term.matches_route(&ctx.communities, &ctx.ext_communities, path_attrs)
            }
        }) {
            return false;
        }
        if (!stmt.match_as_path_lists.is_empty() || stmt.match_as_path_lists_has_missing)
            && !stmt
                .match_as_path_lists
                .iter()
                .any(|&id| self.as_path_lists[id as usize].matches(&ctx.as_path))
        {
            return false;
        }
        if let Some(pat) = &stmt.match_as_path_regex
            && !pat.matches(&ctx.as_path)
        {
            return false;
        }
        if let Some(pat) = &stmt.match_not_as_path_regex
            && pat.matches(&ctx.as_path)
        {
            return false;
        }
        let as_path_len = u32::try_from(ctx.as_path.len()).unwrap_or(u32::MAX);
        if stmt
            .match_as_path_length_ge
            .is_some_and(|min_len| as_path_len < min_len)
            || stmt
                .match_as_path_length_le
                .is_some_and(|max_len| as_path_len > max_len)
        {
            return false;
        }
        if let Some(mc) = stmt.match_color
            && ctx.color != Some(mc)
        {
            return false;
        }
        if let Some(mc2) = stmt.match_color2
            && ctx.color2 != Some(mc2)
        {
            return false;
        }
        if !stmt.match_conditions.is_empty()
            && !stmt.match_conditions.iter().all(|c| {
                let satisfied = ctx.satisfied_conditions.contains(c.name.as_ref());
                if c.negated { !satisfied } else { satisfied }
            })
        {
            return false;
        }
        if !stmt.match_instances.is_empty() {
            let eff_vrf = normalize_vrf_instance_name(ctx.source_vrf);
            if !stmt
                .match_instances
                .iter()
                .any(|inst| inst.as_ref() == eff_vrf)
            {
                return false;
            }
        }
        if !stmt.match_protocols.is_empty()
            && !stmt
                .match_protocols
                .iter()
                .any(|mp| route_protocol_token_matches(mp, ctx.protocol))
        {
            return false;
        }
        if let Some(mm) = stmt.match_metric
            && !mm.matches(ctx.metric, ctx.is_external_route)
        {
            return false;
        }
        if !stmt.match_source_protocols.is_empty()
            && !ctx
                .source_protocol
                .is_some_and(|sp| stmt.match_source_protocols.contains(&sp))
        {
            return false;
        }
        stmt.match_interfaces.is_empty()
            || next_hop_interface.is_some_and(|iface| {
                stmt.match_interfaces
                    .iter()
                    .any(|m| m.eq_ignore_ascii_case(iface))
            })
    }

    #[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
    fn apply_mutations(
        &self,
        stmt: &CompiledStatement,
        ctx: &mut PackedPolicyCtx<'_>,
        path_attrs: &BgpPathAttrArena,
    ) {
        if let Some(w) = stmt.set_weight {
            ctx.weight = Some(w);
        }
        if let Some(op) = stmt.set_local_preference_op {
            ctx.local_preference = apply_metric_op(ctx.local_preference, op);
        }
        if let Some(op) = stmt.set_metric_op {
            ctx.metric = apply_metric_op(ctx.metric, op);
        }
        if stmt.set_metric_multiplier.is_some() || stmt.set_metric_offset.is_some() {
            let mult = i128::from(stmt.set_metric_multiplier.unwrap_or(1));
            let off = i128::from(stmt.set_metric_offset.unwrap_or(0));
            let scaled = i128::from(ctx.metric)
                .saturating_mul(mult)
                .saturating_add(off)
                .clamp(0, i128::from(u32::MAX));
            ctx.metric = u32::try_from(scaled).unwrap_or(0);
        }
        if stmt.set_next_hop_self {
            ctx.next_hop_self = true;
        }
        if let Some(nh) = stmt.set_next_hop {
            ctx.next_hop = Some(nh);
        }
        if let Some(c) = stmt.set_color {
            ctx.color = Some(c);
        }
        if let Some(c2) = stmt.set_color2 {
            ctx.color2 = Some(c2);
        }
        if let Some(origin) = stmt.set_origin {
            ctx.origin = Some(origin);
        }
        if let Some(tag) = stmt.set_tag {
            ctx.tag = Some(tag);
        }

        // AS-path mutations (copy-on-write)
        if let Some(rep) = stmt.set_as_path_replace_all
            && !ctx.as_path.is_empty()
        {
            ctx.as_path.to_mut().fill(rep);
        }
        if !stmt.set_as_path_prepend.is_empty() {
            let mut next = Vec::with_capacity(stmt.set_as_path_prepend.len() + ctx.as_path.len());
            next.extend_from_slice(&stmt.set_as_path_prepend);
            next.extend_from_slice(&ctx.as_path);
            ctx.as_path = Cow::Owned(next);
        }

        // Community mutations (copy-on-write over sorted u64 slices)
        if stmt.clear_communities {
            if !ctx.communities.is_empty() {
                ctx.communities = Cow::Owned(Vec::new());
            }
            if !ctx.ext_communities.is_empty() {
                ctx.ext_communities = Cow::Owned(Vec::new());
            }
        }
        if let Some(set_comms) = &stmt.set_communities {
            // All literals in `set_communities` are standard u64 communities (extended
            // literals trigger compile-time fallback). Match `apply_set_communities`
            // `else` branch: if `!clear_communities`, retain only true extended
            // communities (`rt:` / `soo:` / `target:` / `origin:`) in `ext_communities`.
            if !stmt.clear_communities && !ctx.ext_communities.is_empty() {
                let any_non_ext = ctx.ext_communities.iter().any(|&id| {
                    path_attrs
                        .get_ext_community(id)
                        .is_none_or(|s| !is_extended_community(s))
                });
                if any_non_ext {
                    ctx.ext_communities.to_mut().retain(|&id| {
                        path_attrs
                            .get_ext_community(id)
                            .is_some_and(is_extended_community)
                    });
                }
            }
            ctx.communities = Cow::Owned(set_comms.to_vec());
        }
        if !stmt.delete_communities.is_empty() {
            for del in &stmt.delete_communities {
                match del {
                    CompiledCommunityDelete::All => {
                        if !ctx.communities.is_empty() {
                            ctx.communities = Cow::Owned(Vec::new());
                        }
                        if !ctx.ext_communities.is_empty() {
                            ctx.ext_communities = Cow::Owned(Vec::new());
                        }
                    }
                    CompiledCommunityDelete::List(id) => {
                        let cl = &self.community_lists[*id as usize];
                        if ctx.communities.iter().any(|&c| cl.matches_single_packed(c)) {
                            ctx.communities
                                .to_mut()
                                .retain(|&c| !cl.matches_single_packed(c));
                        }
                        if ctx.ext_communities.iter().any(|&eid| {
                            path_attrs
                                .get_ext_community(eid)
                                .is_some_and(|s| cl.matches_single_ext(s))
                        }) {
                            ctx.ext_communities.to_mut().retain(|&eid| {
                                path_attrs
                                    .get_ext_community(eid)
                                    .is_none_or(|s| !cl.matches_single_ext(s))
                            });
                        }
                    }
                    CompiledCommunityDelete::Literal(term) => {
                        if ctx
                            .communities
                            .iter()
                            .any(|&c| term.matches_single_packed(c))
                        {
                            ctx.communities
                                .to_mut()
                                .retain(|&c| !term.matches_single_packed(c));
                        }
                        if ctx.ext_communities.iter().any(|&eid| {
                            path_attrs
                                .get_ext_community(eid)
                                .is_some_and(|s| term.matches_single_ext(s))
                        }) {
                            ctx.ext_communities.to_mut().retain(|&eid| {
                                path_attrs
                                    .get_ext_community(eid)
                                    .is_none_or(|s| !term.matches_single_ext(s))
                            });
                        }
                    }
                }
            }
        }
        if !stmt.add_communities.is_empty() {
            // Only allocate if at least one community is not already present.
            let needs_insert = stmt
                .add_communities
                .iter()
                .any(|&c| !packed_slice_contains(&ctx.communities, c));
            if needs_insert {
                let vec = ctx.communities.to_mut();
                vec.extend_from_slice(&stmt.add_communities);
                vec.sort_unstable();
                vec.dedup();
            }
        }
    }
}

/// Snapshot-scoped store of precompiled [`CompiledCatalog`]s memoized by
/// `Arc::as_ptr(&model.policy)`.
#[derive(Debug, Default)]
pub struct CompiledPolicyStore {
    by_catalog_ptr: FxHashMap<usize, Arc<CompiledCatalog>>,
}

impl CompiledPolicyStore {
    /// Builds a [`CompiledPolicyStore`] covering every device in `snapshot`,
    /// compiling each unique `Arc<PolicyCatalog>` pointer at most once.
    #[must_use]
    pub fn from_snapshot(snapshot: &hier_config_topology::NetworkSnapshot) -> Self {
        let mut store = Self::default();
        for device in snapshot.devices().values() {
            store.ensure_compiled(&device.neutral.policy);
        }
        store
    }

    /// Compiles and caches `catalog` if not already present.
    pub fn ensure_compiled(&mut self, catalog: &Arc<PolicyCatalog>) -> &Arc<CompiledCatalog> {
        let key = Arc::as_ptr(catalog) as usize;
        self.by_catalog_ptr
            .entry(key)
            .or_insert_with(|| Arc::new(CompiledCatalog::compile(Arc::clone(catalog))))
    }

    /// Looks up the precompiled catalog for `model`.
    #[inline]
    #[must_use]
    pub fn catalog_for(&self, model: &NeutralConfig) -> Option<&CompiledCatalog> {
        let key = Arc::as_ptr(&model.policy) as usize;
        self.by_catalog_ptr.get(&key).map(Arc::as_ref)
    }

    /// Evaluates a neighbor single policy or policy chain on the zero-unpack fast path.
    ///
    /// Returns [`FastPolicyResult::Fallback`] if the catalog is not compiled or if any
    /// referenced policy contains an uncompiled clause.
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn eval_neighbor_policy(
        &self,
        config: &NeutralConfig,
        single: Option<&str>,
        chain: &[String],
        ctx: &mut PackedPolicyCtx<'_>,
        next_hop_interface: Option<&str>,
        route_arena: &RouteArena,
    ) -> FastPolicyResult {
        if chain.is_empty() && single.is_none() {
            return FastPolicyResult::Permit;
        }
        let Some(catalog) = self.catalog_for(config) else {
            return FastPolicyResult::Fallback;
        };
        let junos_bgp_default = if ctx.protocol == "bgp"
            && config.routing.bgp_processes.iter().any(|b| {
                b.export_active_rib_routes && b.deterministic_med && ctx.source_vrf == b.vrf
            }) {
            Some(RoutePolicyAction::Permit)
        } else {
            None
        };
        if !chain.is_empty() {
            return catalog.eval_chain(
                chain,
                ctx,
                next_hop_interface,
                junos_bgp_default,
                &route_arena.path_attrs,
            );
        }
        if let Some(name) = single {
            let undef_permits = config
                .routing
                .bgp_processes
                .iter()
                .any(|b| b.undefined_route_map_permits && ctx.source_vrf == b.vrf);
            return catalog.eval_single_policy(
                name,
                ctx,
                next_hop_interface,
                junos_bgp_default,
                undef_permits,
                &route_arena.path_attrs,
            );
        }
        FastPolicyResult::Permit
    }

    /// Number of unique compiled `PolicyCatalog`s stored.
    #[cfg(test)]
    #[must_use]
    pub fn catalog_count(&self) -> usize {
        self.by_catalog_ptr.len()
    }
}

// ---------------------------------------------------------------------------
// Compilation helpers
// ---------------------------------------------------------------------------

fn compile_route_policy(
    pol: &RoutePolicy,
    catalog: &PolicyCatalog,
    prefix_list_idx: &FxHashMap<String, u32>,
    community_lists: &[CompiledCommunityList],
    community_list_idx: &FxHashMap<String, u32>,
    as_path_list_idx: &FxHashMap<String, u32>,
) -> CompiledRoutePolicy {
    let mut compiled_stmts = Vec::with_capacity(pol.statements.len());
    for stmt in &pol.statements {
        let Some(cs) = compile_statement(
            stmt,
            catalog,
            prefix_list_idx,
            community_lists,
            community_list_idx,
            as_path_list_idx,
        ) else {
            return CompiledRoutePolicy {
                fast_statements: None,
            };
        };
        compiled_stmts.push(cs);
    }
    CompiledRoutePolicy {
        fast_statements: Some(compiled_stmts.into_boxed_slice()),
    }
}

#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn compile_statement(
    stmt: &RoutePolicyStatement,
    catalog: &PolicyCatalog,
    prefix_list_idx: &FxHashMap<String, u32>,
    community_lists: &[CompiledCommunityList],
    community_list_idx: &FxHashMap<String, u32>,
    as_path_list_idx: &FxHashMap<String, u32>,
) -> Option<CompiledStatement> {
    // Clauses that require fallback to the general IR evaluator:
    if !stmt.match_acls.is_empty()
        || !stmt.match_policies.is_empty()
        || stmt.call_policy.is_some()
        || stmt.set_default_action.is_some()
    {
        return None;
    }
    let flow = stmt.effective_on_match();
    if matches!(
        flow,
        TermFlow::NextTerm {
            match_original: true,
            ..
        } | TermFlow::NextPolicy {
            match_original: true
        }
    ) {
        return None;
    }

    // Prefix lists
    let mut match_prefix_lists = Vec::with_capacity(stmt.match_prefix_lists.len());
    let mut match_prefix_lists_has_missing = false;
    for name in &stmt.match_prefix_lists {
        if let Some(&id) = prefix_list_idx.get(name) {
            match_prefix_lists.push(id);
        } else {
            match_prefix_lists_has_missing = true;
        }
    }
    let mut match_not_prefix_lists = Vec::with_capacity(stmt.match_not_prefix_lists.len());
    for name in &stmt.match_not_prefix_lists {
        if let Some(&id) = prefix_list_idx.get(name) {
            match_not_prefix_lists.push(id);
        }
    }

    // Communities (fall back if any referenced community list is expanded regex)
    let mut match_communities = Vec::with_capacity(stmt.match_communities.len());
    for name in &stmt.match_communities {
        if let Some(&id) = community_list_idx.get(name) {
            if !community_lists[id as usize].is_standard() {
                return None;
            }
            match_communities.push(CompiledCommunityMatch::List(id));
        } else {
            match_communities.push(CompiledCommunityMatch::Literal(
                CompiledCommunityTerm::compile(name),
            ));
        }
    }
    let mut match_not_communities = Vec::with_capacity(stmt.match_not_communities.len());
    for name in &stmt.match_not_communities {
        if let Some(&id) = community_list_idx.get(name) {
            if !community_lists[id as usize].is_standard() {
                return None;
            }
            match_not_communities.push(CompiledCommunityMatch::List(id));
        } else {
            match_not_communities.push(CompiledCommunityMatch::Literal(
                CompiledCommunityTerm::compile(name),
            ));
        }
    }

    // AS-path lists
    let mut match_as_path_lists = Vec::with_capacity(stmt.match_as_path_lists.len());
    let mut match_as_path_lists_has_missing = false;
    for name in &stmt.match_as_path_lists {
        if let Some(&id) = as_path_list_idx.get(name) {
            match_as_path_lists.push(id);
        } else {
            match_as_path_lists_has_missing = true;
        }
    }

    // set_communities: expand community-list literals; fall back if any literal
    // is an extended community or not packable as u64.
    let set_communities = if stmt.set_communities.is_empty() {
        None
    } else {
        let mut packed_set = Vec::new();
        for tok in &stmt.set_communities {
            for lit in expand_community_list_literals(tok, &catalog.community_lists) {
                if is_extended_community(lit) {
                    return None;
                }
                let p = pack_community(lit)?;
                packed_set.push(p);
            }
        }
        packed_set.sort_unstable();
        packed_set.dedup();
        Some(packed_set.into_boxed_slice())
    };

    // delete_communities: fall back if referencing an expanded regex community list.
    let mut delete_communities = Vec::with_capacity(stmt.delete_communities.len());
    for del in &stmt.delete_communities {
        if del == "*" {
            delete_communities.push(CompiledCommunityDelete::All);
        } else if let Some(&id) = community_list_idx.get(del) {
            if !community_lists[id as usize].is_standard() {
                return None;
            }
            delete_communities.push(CompiledCommunityDelete::List(id));
        } else {
            delete_communities.push(CompiledCommunityDelete::Literal(
                CompiledCommunityTerm::compile(del),
            ));
        }
    }

    // add_communities: expand community-list literals; fall back if any literal
    // is not packable as u64.
    let mut add_communities = Vec::new();
    for tok in &stmt.add_communities {
        for lit in expand_community_list_literals(tok, &catalog.community_lists) {
            let p = pack_community(lit)?;
            add_communities.push(p);
        }
    }
    add_communities.sort_unstable();
    add_communities.dedup();

    let match_conditions: Vec<CompiledConditionMatch> = stmt
        .match_conditions
        .iter()
        .map(|cond| {
            let (name, negated) = parse_negated_ref(cond);
            CompiledConditionMatch {
                name: name.into(),
                negated,
            }
        })
        .collect();

    let match_instances: Vec<Box<str>> = stmt
        .match_instances
        .iter()
        .map(|inst| normalize_vrf_instance_name(inst).into())
        .collect();

    let match_protocols: Vec<Box<str>> = stmt
        .match_protocols
        .iter()
        .map(|p| p.as_str().into())
        .collect();

    let match_interfaces: Vec<Box<str>> = stmt
        .match_interfaces
        .iter()
        .map(|i| i.as_str().into())
        .collect();

    Some(CompiledStatement {
        action: stmt.action,
        fallthrough: stmt.fallthrough,
        flow,
        sequence: stmt.sequence,
        match_prefix_lists: match_prefix_lists.into_boxed_slice(),
        match_prefix_lists_has_missing,
        match_not_prefix_lists: match_not_prefix_lists.into_boxed_slice(),
        match_communities: match_communities.into_boxed_slice(),
        match_not_communities: match_not_communities.into_boxed_slice(),
        match_as_path_lists: match_as_path_lists.into_boxed_slice(),
        match_as_path_lists_has_missing,
        match_as_path_regex: stmt
            .match_as_path_regex
            .as_deref()
            .map(CompiledAsPathPattern::compile),
        match_not_as_path_regex: stmt
            .match_not_as_path_regex
            .as_deref()
            .map(CompiledAsPathPattern::compile),
        match_as_path_length_ge: stmt.match_as_path_length_ge,
        match_as_path_length_le: stmt.match_as_path_length_le,
        match_color: stmt.match_color,
        match_color2: stmt.match_color2,
        match_conditions: match_conditions.into_boxed_slice(),
        match_instances: match_instances.into_boxed_slice(),
        match_protocols: match_protocols.into_boxed_slice(),
        match_metric: stmt.match_metric,
        match_source_protocols: stmt.match_source_protocols.clone().into_boxed_slice(),
        match_interfaces: match_interfaces.into_boxed_slice(),
        set_weight: stmt.set_weight,
        set_local_preference_op: stmt
            .set_local_preference_op
            .or_else(|| stmt.set_local_preference.map(MetricOp::Set)),
        set_metric_op: stmt
            .set_metric_op
            .or_else(|| stmt.set_metric.map(MetricOp::Set)),
        set_metric_multiplier: stmt.set_metric_multiplier,
        set_metric_offset: stmt.set_metric_offset,
        set_next_hop_self: stmt.set_next_hop_self,
        set_next_hop: stmt.set_next_hop,
        set_color: stmt.set_color,
        set_color2: stmt.set_color2,
        set_origin: stmt.set_origin,
        set_tag: stmt.set_tag,
        set_as_path_replace_all: stmt.set_as_path_replace_all,
        set_as_path_prepend: stmt.set_as_path_prepend.clone().into_boxed_slice(),
        clear_communities: stmt.clear_communities,
        set_communities,
        delete_communities: delete_communities.into_boxed_slice(),
        add_communities: add_communities.into_boxed_slice(),
    })
}

fn parse_negated_ref(raw: &str) -> (&str, bool) {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix('!') {
        (rest.trim(), true)
    } else {
        (trimmed, false)
    }
}

fn normalize_vrf_instance_name(raw: &str) -> &str {
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("master")
        || trimmed.eq_ignore_ascii_case("inet.0")
        || trimmed.eq_ignore_ascii_case("inet6.0")
        || trimmed.eq_ignore_ascii_case("master.inet.0")
        || trimmed.eq_ignore_ascii_case("master.inet6.0")
    {
        DEFAULT_VRF
    } else {
        trimmed
            .strip_suffix(".inet.0")
            .or_else(|| trimmed.strip_suffix(".inet6.0"))
            .unwrap_or(trimmed)
    }
}

const fn apply_metric_op(base: u32, op: MetricOp) -> u32 {
    match op {
        MetricOp::Set(v) => v,
        MetricOp::Add(v) => base.saturating_add(v),
        MetricOp::Subtract(v) => base.saturating_sub(v),
    }
}

fn find_compiled_continue_target(
    statements: &[CompiledStatement],
    idx: usize,
    target_seq: u32,
) -> Option<usize> {
    if target_seq == 0 {
        (idx + 1 < statements.len()).then_some(idx + 1)
    } else {
        statements
            .iter()
            .enumerate()
            .skip(idx + 1)
            .find(|(_, s)| s.sequence.is_some_and(|seq| seq >= target_seq))
            .map(|(i, _)| i)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hier_config_ir::{
        AsPathAccessListEntry, CommunityListEntry, PolicyEvalEnv, PrefixListEntry,
        RoutePolicyContext, evaluate_policy_chain_with_env, evaluate_route_policy_with_env,
    };
    use proptest::prelude::*;

    fn build_model_with_catalog(catalog: PolicyCatalog) -> NeutralConfig {
        NeutralConfig {
            policy: Arc::new(catalog),
            ..Default::default()
        }
    }

    fn reconstruct_ctx_communities(
        ctx: &PackedPolicyCtx<'_>,
        arena: &RouteArena,
    ) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        for &p in ctx.communities.iter() {
            out.insert(crate::route_arena::unpack_community(p));
        }
        for &eid in ctx.ext_communities.iter() {
            if let Some(s) = arena.path_attrs.get_ext_community(eid) {
                out.insert(s.to_string());
            }
        }
        out
    }

    #[test]
    fn compiled_policy_store_deduplicates_shared_arc_policy_catalogs() {
        let mut catalog = PolicyCatalog::default();
        let mut stmt = RoutePolicyStatement::new(RoutePolicyAction::Permit);
        stmt.set_local_preference = Some(200);
        catalog.route_policies.insert(
            "SET_LP".to_string(),
            RoutePolicy {
                name: "SET_LP".to_string(),
                statements: vec![stmt],
            },
        );
        let shared = Arc::new(catalog);
        let mut store = CompiledPolicyStore::default();
        store.ensure_compiled(&shared);
        store.ensure_compiled(&Arc::clone(&shared));
        assert_eq!(store.catalog_count(), 1);
    }

    #[test]
    fn well_known_community_aliases_match_packed_and_numeric_equivalents() {
        let mut catalog = PolicyCatalog::default();
        catalog.community_lists.insert(
            "CL_NO_EXPORT".to_string(),
            CommunityList {
                name: "CL_NO_EXPORT".to_string(),
                expanded: false,
                entries: vec![CommunityListEntry {
                    action: AclAction::Permit,
                    communities: vec!["65535:65281".to_string()],
                }],
            },
        );
        let mut stmt = RoutePolicyStatement::new(RoutePolicyAction::Permit);
        stmt.match_communities = vec!["CL_NO_EXPORT".to_string()];
        stmt.set_local_preference = Some(150);
        stmt.add_communities = vec!["65001:999".to_string()];
        stmt.delete_communities = vec!["no-export".to_string()];
        catalog.route_policies.insert(
            "P1".to_string(),
            RoutePolicy {
                name: "P1".to_string(),
                statements: vec![stmt],
            },
        );

        let model = build_model_with_catalog(catalog);
        let mut store = CompiledPolicyStore::default();
        store.ensure_compiled(&model.policy);

        let mut arena = RouteArena::new();
        let (comms, ext) = arena
            .path_attrs
            .pack_communities(["no-export", "65001:100"]);
        let attrs = BgpPathAttrs {
            weight: 0,
            local_pref: 100,
            med: 0,
            origin: BgpOrigin::Igp,
            is_ebgp: true,
            locally_originated: false,
            tag: None,
            as_path: vec![65001].into_boxed_slice(),
            confed_as_path: Box::default(),
            communities: comms,
            ext_communities: ext,
            aggregator: None,
            color: None,
            color2: None,
        };
        let pfx: IpPrefix = "10.0.0.0/24".parse().unwrap();
        let conds = BTreeSet::new();
        let mut fast_ctx =
            PackedPolicyCtx::from_path_attrs(pfx, &attrs, None, DEFAULT_VRF, &conds, "bgp");
        let res = store.eval_neighbor_policy(&model, Some("P1"), &[], &mut fast_ctx, None, &arena);
        assert_eq!(res, FastPolicyResult::Permit);
        assert_eq!(fast_ctx.local_preference, 150);
        let got_comms = reconstruct_ctx_communities(&fast_ctx, &arena);
        assert_eq!(
            got_comms,
            BTreeSet::from(["65001:100".to_string(), "65001:999".to_string()])
        );
    }

    #[test]
    fn expanded_community_list_falls_back_cleanly() {
        let mut catalog = PolicyCatalog::default();
        catalog.community_lists.insert(
            "CL_REGEX".to_string(),
            CommunityList {
                name: "CL_REGEX".to_string(),
                expanded: true,
                entries: vec![CommunityListEntry {
                    action: AclAction::Permit,
                    communities: vec!["65001:.*".to_string()],
                }],
            },
        );
        let mut stmt = RoutePolicyStatement::new(RoutePolicyAction::Permit);
        stmt.match_communities = vec!["CL_REGEX".to_string()];
        catalog.route_policies.insert(
            "P_EXP".to_string(),
            RoutePolicy {
                name: "P_EXP".to_string(),
                statements: vec![stmt],
            },
        );
        let model = build_model_with_catalog(catalog);
        let mut store = CompiledPolicyStore::default();
        store.ensure_compiled(&model.policy);

        let arena = RouteArena::new();
        let attrs = BgpPathAttrs {
            weight: 0,
            local_pref: 100,
            med: 0,
            origin: BgpOrigin::Igp,
            is_ebgp: true,
            locally_originated: false,
            tag: None,
            as_path: Box::default(),
            confed_as_path: Box::default(),
            communities: Box::default(),
            ext_communities: Box::default(),
            aggregator: None,
            color: None,
            color2: None,
        };
        let pfx: IpPrefix = "10.0.0.0/24".parse().unwrap();
        let conds = BTreeSet::new();
        let mut fast_ctx =
            PackedPolicyCtx::from_path_attrs(pfx, &attrs, None, DEFAULT_VRF, &conds, "bgp");
        assert_eq!(
            store.eval_neighbor_policy(&model, Some("P_EXP"), &[], &mut fast_ctx, None, &arena),
            FastPolicyResult::Fallback
        );
    }

    #[test]
    fn as_path_structural_patterns_match_ir_evaluator() {
        let patterns = [
            ".*",
            "^$",
            "_65001_",
            "^65001_",
            "_65002$",
            "^65001$",
            "^[0-9]+$",
            "^65001 65002$",
        ];
        let paths: [&[u32]; 5] = [
            &[],
            &[65001],
            &[65001, 65002],
            &[65003, 65001, 65002],
            &[65002, 65001],
        ];
        for pat in patterns {
            let compiled = CompiledAsPathPattern::compile(pat);
            for path in paths {
                assert_eq!(
                    compiled.matches(path),
                    matches_as_path_regex(pat, path),
                    "mismatch for pattern {pat:?} on path {path:?}"
                );
            }
        }
    }

    fn arb_comm_str() -> impl Strategy<Value = String> {
        prop_oneof![
            Just("65001:100".to_string()),
            Just("65001:200".to_string()),
            Just("65002:300".to_string()),
            Just("no-export".to_string()),
            Just("65535:65281".to_string()),
            Just("no-advertise".to_string()),
            Just("local-as".to_string()),
            Just("graceful-shutdown".to_string()),
            Just("65535:0".to_string()),
            Just("rt:65001:100".to_string()),
        ]
    }

    fn arb_std_comm_str() -> impl Strategy<Value = String> {
        prop_oneof![
            Just("65001:100".to_string()),
            Just("65001:200".to_string()),
            Just("65002:300".to_string()),
            Just("no-export".to_string()),
            Just("65535:65281".to_string()),
            Just("graceful-shutdown".to_string()),
        ]
    }

    proptest! {
        #[test]
        fn differential_fast_path_matches_ir_evaluator_bit_for_bit(
            route_comms in prop::collection::vec(arb_comm_str(), 0..5),
            route_as_path in prop::collection::vec(65001u32..65005, 0..4),
            pfx_octet in 0u8..4,
            pfx_len in 24u8..27,
            lp_in in 50u32..200,
            med_in in 0u32..100,
            stmt_permit in any::<bool>(),
            fallthrough in any::<bool>(),
            use_clear in any::<bool>(),
            use_set in any::<bool>(),
            use_del in any::<bool>(),
            use_add in any::<bool>(),
            set_comm in arb_std_comm_str(),
            del_comm in arb_std_comm_str(),
            add_comm in arb_std_comm_str(),
            prepend_as in prop::option::of(65001u32..65005),
            match_comm_idx in 0usize..3,
            match_ap_idx in 0usize..4,
        ) {
            let mut catalog = PolicyCatalog::default();
            catalog.prefix_lists.insert(
                "PL1".to_string(),
                PrefixList {
                    name: "PL1".to_string(),
                    entries: vec![PrefixListEntry {
                        sequence: Some(10),
                        action: AclAction::Permit,
                        prefix: "10.0.0.0/22".parse().unwrap(),
                        min_prefix_len: Some(24),
                        max_prefix_len: Some(25),
                    }],
                },
            );
            catalog.community_lists.insert(
                "CL1".to_string(),
                CommunityList {
                    name: "CL1".to_string(),
                    expanded: false,
                    entries: vec![
                        CommunityListEntry {
                            action: AclAction::Deny,
                            communities: vec!["65002:300".to_string()],
                        },
                        CommunityListEntry {
                            action: AclAction::Permit,
                            communities: vec!["no-export".to_string()],
                        },
                        CommunityListEntry {
                            action: AclAction::Permit,
                            communities: vec!["65001:100".to_string()],
                        },
                    ],
                },
            );
            let ap_patterns = ["^$", "^65001_", "_65002_", "_65003$"];
            catalog.as_path_lists.insert(
                "AP1".to_string(),
                AsPathAccessList {
                    name: "AP1".to_string(),
                    entries: vec![AsPathAccessListEntry {
                        action: AclAction::Permit,
                        regex: ap_patterns[match_ap_idx].to_string(),
                    }],
                },
            );

            let mut s1 = RoutePolicyStatement::new(if stmt_permit {
                RoutePolicyAction::Permit
            } else {
                RoutePolicyAction::Deny
            });
            s1.sequence = Some(10);
            s1.fallthrough = fallthrough;
            s1.match_prefix_lists = vec!["PL1".to_string()];
            if match_comm_idx == 1 {
                s1.match_communities = vec!["CL1".to_string()];
            } else if match_comm_idx == 2 {
                s1.match_not_communities = vec!["CL1".to_string()];
            }
            s1.match_as_path_lists = vec!["AP1".to_string()];
            s1.set_local_preference = Some(180);
            s1.set_metric_op = Some(MetricOp::Add(15));
            s1.clear_communities = use_clear;
            if use_set {
                s1.set_communities = vec![set_comm];
            }
            if use_del {
                s1.delete_communities = vec![del_comm];
            }
            if use_add {
                s1.add_communities = vec![add_comm];
            }
            if let Some(asn) = prepend_as {
                s1.set_as_path_prepend = vec![asn];
            }

            let mut s2 = RoutePolicyStatement::new(RoutePolicyAction::Permit);
            s2.sequence = Some(20);
            s2.set_tag = Some(42);

            let pol = RoutePolicy {
                name: "DIFF_POL".to_string(),
                statements: vec![s1, s2],
            };
            catalog.route_policies.insert("DIFF_POL".to_string(), pol.clone());

            let model = build_model_with_catalog(catalog);
            let mut store = CompiledPolicyStore::default();
            store.ensure_compiled(&model.policy);

            let mut arena = RouteArena::new();
            let orig_set: BTreeSet<String> = route_comms.into_iter().collect();
            let (packed_comms, ext_comms) = arena
                .path_attrs
                .pack_communities(orig_set.iter().map(String::as_str));
            let attrs = BgpPathAttrs {
                weight: 0,
                local_pref: lp_in,
                med: med_in,
                origin: BgpOrigin::Igp,
                is_ebgp: true,
                locally_originated: false,
                tag: None,
                as_path: route_as_path.clone().into_boxed_slice(),
                confed_as_path: Box::default(),
                communities: packed_comms,
                ext_communities: ext_comms,
                aggregator: None,
                color: None,
                color2: None,
            };
            let prefix: IpPrefix = format!("10.0.{pfx_octet}.0/{pfx_len}").parse().unwrap();
            let conds = Arc::new(BTreeSet::new());

            // Reference IR evaluation
            let mut ir_ctx = RoutePolicyContext {
                prefix,
                local_preference: lp_in,
                metric: med_in,
                as_path: route_as_path,
                communities: orig_set,
                next_hop: None,
                origin: Some(BgpOrigin::Igp),
                tag: None,
                color: None,
                color2: None,
                satisfied_conditions: Arc::clone(&conds),
                source_vrf: Some(DEFAULT_VRF.to_string()),
                next_hop_self: false,
                protocol: Some("bgp"),
                weight: None,
                source_protocol: Some(RouteSourceProtocol::Bgp),
                is_external_route: true,
            };
            let env = PolicyEvalEnv::new(
                &model.policy.prefix_lists,
                &model.policy.community_lists,
                &model.policy.as_path_lists,
            )
            .with_all_policies(&model.policy.route_policies);
            let ir_permit = evaluate_route_policy_with_env(&pol, &mut ir_ctx, &env);

            // Fast-path evaluation (single policy)
            let mut fast_ctx = PackedPolicyCtx::from_path_attrs(
                prefix,
                &attrs,
                None,
                DEFAULT_VRF,
                &conds,
                "bgp",
            );
            let fast_res = store.eval_neighbor_policy(
                &model,
                Some("DIFF_POL"),
                &[],
                &mut fast_ctx,
                None,
                &arena,
            );
            prop_assert_ne!(fast_res, FastPolicyResult::Fallback);
            prop_assert_eq!(fast_res == FastPolicyResult::Permit, ir_permit);
            if ir_permit {
                prop_assert_eq!(fast_ctx.local_preference, ir_ctx.local_preference);
                prop_assert_eq!(fast_ctx.metric, ir_ctx.metric);
                prop_assert_eq!(fast_ctx.as_path.as_ref(), ir_ctx.as_path.as_slice());
                prop_assert_eq!(fast_ctx.tag, ir_ctx.tag);
                prop_assert_eq!(reconstruct_ctx_communities(&fast_ctx, &arena), ir_ctx.communities);
            }

            // Fast-path evaluation (policy chain)
            let mut ir_chain_ctx = RoutePolicyContext {
                prefix,
                local_preference: lp_in,
                metric: med_in,
                as_path: attrs.as_path.to_vec(),
                communities: arena.path_attrs.reconstruct_communities(&attrs),
                next_hop: None,
                origin: Some(BgpOrigin::Igp),
                tag: None,
                color: None,
                color2: None,
                satisfied_conditions: Arc::clone(&conds),
                source_vrf: Some(DEFAULT_VRF.to_string()),
                next_hop_self: false,
                protocol: Some("bgp"),
                weight: None,
                source_protocol: Some(RouteSourceProtocol::Bgp),
                is_external_route: true,
            };
            let chain = vec!["DIFF_POL".to_string()];
            let ir_chain_permit = evaluate_policy_chain_with_env(&chain, &mut ir_chain_ctx, &env);
            let mut fast_chain_ctx = PackedPolicyCtx::from_path_attrs(
                prefix,
                &attrs,
                None,
                DEFAULT_VRF,
                &conds,
                "bgp",
            );
            let fast_chain_res = store.eval_neighbor_policy(
                &model,
                None,
                &chain,
                &mut fast_chain_ctx,
                None,
                &arena,
            );
            prop_assert_eq!(fast_chain_res == FastPolicyResult::Permit, ir_chain_permit);
        }
    }
}
