//! Vendor-neutral dynamic routing protocol models (OSPF, BGP) and route-policy
//! matching primitives (`CommunityList`, `AsPathAccessList`, `PrefixList` matching,
//! and `RoutePolicy` evaluation).

use crate::primitives::{IpPrefix, Ipv4Prefix};
use crate::schema::{AclAction, DEFAULT_VRF, PrefixList, RoutePolicy, RoutePolicyAction};
use crate::secret::SecretValue;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr};

const fn default_true() -> bool {
    true
}

fn default_vrf_name() -> String {
    DEFAULT_VRF.to_string()
}

/// Parses an OSPF area identifier in either decimal integer (`0`) or dotted-quad
/// (`0.0.0.0`) notation into its canonical `u32` value.
pub fn parse_ospf_area(raw: &str) -> Option<u32> {
    let trimmed = raw.trim();
    if let Ok(num) = trimmed.parse::<u32>() {
        return Some(num);
    }
    trimmed.parse::<Ipv4Addr>().ok().map(Ipv4Addr::to_bits)
}

/// Formats an OSPF area ID as a dotted-quad string (e.g. `0` -> `0.0.0.0`).
#[must_use]
pub fn format_ospf_area_dotted(area: u32) -> String {
    Ipv4Addr::from_bits(area).to_string()
}

/// Single `network <prefix> area <area>` statement in an [`OspfProcess`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct OspfNetwork {
    /// IPv4 network prefix matched against interface addresses.
    pub prefix: Ipv4Prefix,
    /// OSPF area identifier (`0` = backbone `0.0.0.0`).
    pub area: u32,
}

/// Vendor-neutral OSPF area metadata.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OspfArea {
    /// OSPF area identifier (`0` = backbone `0.0.0.0`).
    pub id: u32,
    /// Whether this area is configured as a stub area.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub stub: bool,
    /// Whether this area is configured as an NSSA area.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub nssa: bool,
}

/// Vendor-neutral OSPF routing process configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OspfProcess {
    /// Process identifier (e.g. `"1"` on IOS/EOS, `"default"` on Junos).
    pub process_id: String,
    /// VRF owning this OSPF process (defaults to [`DEFAULT_VRF`]).
    #[serde(default = "default_vrf_name")]
    pub vrf: String,
    /// Explicit OSPF router ID, if configured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub router_id: Option<Ipv4Addr>,
    /// Configured OSPF areas keyed by numeric area ID.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub areas: BTreeMap<u32, OspfArea>,
    /// Network statements enabling OSPF on matching interfaces.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub networks: Vec<OspfNetwork>,
    /// Explicit interface-to-area bindings (e.g. `ip ospf 1 area 0` or Junos interface stanzas).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub interface_areas: BTreeMap<String, u32>,
    /// Interfaces explicitly marked passive (advertise subnet, do not form adjacencies).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub passive_interfaces: BTreeSet<String>,
    /// Whether `passive-interface default` is enabled.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub passive_interface_default: bool,
    /// Interfaces explicitly marked active (`no passive-interface <iface>`) when default is passive.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub active_interfaces: BTreeSet<String>,
    /// Per-interface OSPF cost overrides keyed by canonical interface name.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub interface_costs: BTreeMap<String, u32>,
    /// Whether directly connected routes are redistributed into OSPF.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub redistribute_connected: bool,
    /// Whether static routes are redistributed into OSPF.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub redistribute_static: bool,
}

impl OspfProcess {
    /// Creates a new [`OspfProcess`] in the default VRF.
    pub fn new(process_id: impl Into<String>) -> Self {
        Self {
            process_id: process_id.into(),
            vrf: DEFAULT_VRF.to_string(),
            router_id: None,
            areas: BTreeMap::new(),
            networks: Vec::new(),
            interface_areas: BTreeMap::new(),
            passive_interfaces: BTreeSet::new(),
            passive_interface_default: false,
            active_interfaces: BTreeSet::new(),
            interface_costs: BTreeMap::new(),
            redistribute_connected: false,
            redistribute_static: false,
        }
    }

    /// Returns `true` if `iface_name` is passive in this OSPF process.
    #[must_use]
    pub fn is_interface_passive(&self, iface_name: &str) -> bool {
        if self.passive_interface_default {
            !self.active_interfaces.contains(iface_name)
        } else {
            self.passive_interfaces.contains(iface_name)
        }
    }

    /// Resolves the OSPF area ID for `iface_name` given its configured IPv4 prefixes.
    #[must_use]
    pub fn area_for_interface(&self, iface_name: &str, ipv4_addrs: &[Ipv4Prefix]) -> Option<u32> {
        if let Some(&area) = self.interface_areas.get(iface_name) {
            return Some(area);
        }
        // Longest-prefix network statement match (standard IOS/EOS semantics).
        let mut best: Option<(u8, u32)> = None;
        for addr in ipv4_addrs {
            for net in &self.networks {
                if net.prefix.contains(addr.addr()) {
                    let len = net.prefix.prefix_len();
                    if best.is_none_or(|(best_len, _)| len > best_len) {
                        best = Some((len, net.area));
                    }
                }
            }
        }
        best.map(|(_, area)| area)
    }

    /// Returns the configured OSPF cost for `iface_name`, defaulting to `1`.
    #[must_use]
    pub fn cost_for_interface(&self, iface_name: &str) -> u32 {
        self.interface_costs.get(iface_name).copied().unwrap_or(1)
    }
}

/// Vendor-neutral BGP neighbor (peer) configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BgpNeighbor {
    /// Peer IPv4 or IPv6 address.
    pub peer_ip: IpAddr,
    /// Configured remote autonomous system number, if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_as: Option<u32>,
    /// Optional human-readable neighbor description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Optional local update-source interface name (e.g. `Loopback0`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub update_source: Option<String>,
    /// Optional explicit local IP address (used by Junos `local-address`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_address: Option<IpAddr>,
    /// Optional eBGP multihop TTL (`None` = directly connected 1-hop).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ebgp_multihop: Option<u8>,
    /// Optional inbound route-policy / route-map name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub import_policy: Option<String>,
    /// Optional outbound route-policy / route-map name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub export_policy: Option<String>,
    /// Optional BGP TCP MD5 authentication password, redacted by default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<SecretValue>,
    /// Whether `next-hop-self` is enabled for advertisements to this peer.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub next_hop_self: bool,
    /// Administrative status (`true` = enabled, `false` = shutdown).
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Optional Junos peer-group name for lossless round-trip.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_group: Option<String>,
}

impl BgpNeighbor {
    /// Creates an administratively enabled BGP neighbor for `peer_ip`.
    pub const fn new(peer_ip: IpAddr) -> Self {
        Self {
            peer_ip,
            remote_as: None,
            description: None,
            update_source: None,
            local_address: None,
            ebgp_multihop: None,
            import_policy: None,
            export_policy: None,
            password: None,
            next_hop_self: false,
            enabled: true,
            peer_group: None,
        }
    }
}

/// Vendor-neutral BGP routing process configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BgpProcess {
    /// Local autonomous system number.
    pub local_as: u32,
    /// VRF owning this BGP process (defaults to [`DEFAULT_VRF`]).
    #[serde(default = "default_vrf_name")]
    pub vrf: String,
    /// Explicit BGP router ID, if configured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub router_id: Option<Ipv4Addr>,
    /// Configured BGP neighbors keyed by peer IP address.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub neighbors: BTreeMap<IpAddr, BgpNeighbor>,
    /// Explicitly advertised `network` prefixes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub networks: Vec<IpPrefix>,
    /// Whether connected routes are redistributed into BGP.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub redistribute_connected: bool,
    /// Whether static routes are redistributed into BGP.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub redistribute_static: bool,
    /// Whether OSPF routes are redistributed into BGP.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub redistribute_ospf: bool,
    /// Optional policy applied when redistributing connected routes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redistribute_connected_policy: Option<String>,
    /// Optional policy applied when redistributing static routes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redistribute_static_policy: Option<String>,
    /// Optional policy applied when redistributing OSPF routes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redistribute_ospf_policy: Option<String>,
}

impl BgpProcess {
    /// Creates a new [`BgpProcess`] for `local_as` in the default VRF.
    pub fn new(local_as: u32) -> Self {
        Self {
            local_as,
            vrf: DEFAULT_VRF.to_string(),
            router_id: None,
            neighbors: BTreeMap::new(),
            networks: Vec::new(),
            redistribute_connected: false,
            redistribute_static: false,
            redistribute_ospf: false,
            redistribute_connected_policy: None,
            redistribute_static_policy: None,
            redistribute_ospf_policy: None,
        }
    }
}

/// Single entry inside a [`CommunityList`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommunityListEntry {
    /// Permit or deny action.
    pub action: AclAction,
    /// Communities required to match this entry (e.g. `["65001:100"]`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub communities: Vec<String>,
}

/// Named BGP community list used by [`RoutePolicy`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommunityList {
    /// Community-list name.
    pub name: String,
    /// Ordered match entries.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub entries: Vec<CommunityListEntry>,
}

impl CommunityList {
    /// Evaluates whether `route_communities` is permitted by this community list.
    ///
    /// An entry matches when all of its listed communities are present on the route.
    /// Returns `false` if no entry matches (implicit deny).
    #[must_use]
    pub fn matches(&self, route_communities: &BTreeSet<String>) -> bool {
        for entry in &self.entries {
            if !entry.communities.is_empty()
                && entry
                    .communities
                    .iter()
                    .all(|c| route_communities.contains(c))
            {
                return entry.action == AclAction::Permit;
            }
        }
        false
    }
}

/// Single entry inside an [`AsPathAccessList`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AsPathAccessListEntry {
    /// Permit or deny action.
    pub action: AclAction,
    /// Regular expression matched against the space-separated AS path.
    pub regex: String,
}

/// Named BGP AS-path access list used by [`RoutePolicy`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AsPathAccessList {
    /// AS-path access-list name.
    pub name: String,
    /// Ordered match entries.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub entries: Vec<AsPathAccessListEntry>,
}

impl AsPathAccessList {
    /// Evaluates whether `as_path` is permitted by this AS-path access list.
    #[must_use]
    pub fn matches(&self, as_path: &[u32]) -> bool {
        let formatted = format_as_path(as_path);
        for entry in &self.entries {
            if matches_as_path_regex_formatted(&entry.regex, &formatted) {
                return entry.action == AclAction::Permit;
            }
        }
        false
    }
}

/// Formats an AS path slice as a canonical space-separated string.
#[must_use]
pub fn format_as_path(as_path: &[u32]) -> String {
    let mut out = String::new();
    for (idx, asn) in as_path.iter().enumerate() {
        if idx > 0 {
            out.push(' ');
        }
        let _ = write!(out, "{asn}");
    }
    out
}

/// Evaluates a Cisco/EOS/Junos-style AS-path regex against `as_path`.
///
/// Translates the Cisco/EOS `_` delimiter token into `(?:^| |$)` so standard
/// patterns like `_65002_`, `^65001_`, and `^$` work identically across vendors.
#[must_use]
pub fn matches_as_path_regex(pattern: &str, as_path: &[u32]) -> bool {
    let formatted = format_as_path(as_path);
    matches_as_path_regex_formatted(pattern, &formatted)
}

fn matches_as_path_regex_formatted(pattern: &str, formatted: &str) -> bool {
    let translated = translate_as_path_regex(pattern);
    Regex::new(&translated).is_ok_and(|re| re.is_match(formatted))
}

fn translate_as_path_regex(pattern: &str) -> String {
    let mut out = String::with_capacity(pattern.len() + 16);
    for ch in pattern.chars() {
        if ch == '_' {
            out.push_str("(?:^| |$)");
        } else {
            out.push(ch);
        }
    }
    out
}

/// Evaluates whether `prefix` is permitted by `prefix_list`.
///
/// Implements standard IOS/EOS/Junos prefix-list matching with optional `ge`
/// (`min_prefix_len`) and `le` (`max_prefix_len`) bounds and implicit deny at end.
#[must_use]
pub fn prefix_list_matches(prefix_list: &PrefixList, prefix: IpPrefix) -> bool {
    let candidate_len = prefix.prefix_len();
    for entry in &prefix_list.entries {
        if prefix_matches_entry(
            prefix,
            candidate_len,
            entry.prefix,
            entry.min_prefix_len,
            entry.max_prefix_len,
        ) {
            return entry.action == AclAction::Permit;
        }
    }
    false
}

const fn prefix_matches_entry(
    candidate: IpPrefix,
    candidate_len: u8,
    base: IpPrefix,
    min_len: Option<u8>,
    max_len: Option<u8>,
) -> bool {
    let base_len = base.prefix_len();
    if candidate_len < base_len {
        return false;
    }
    let contained = match (candidate, base) {
        (IpPrefix::V4(c), IpPrefix::V4(b)) => b.canonical().contains(c.canonical().addr()),
        (IpPrefix::V6(c), IpPrefix::V6(b)) => b.canonical().contains(c.canonical().addr()),
        _ => false,
    };
    if !contained {
        return false;
    }

    match (min_len, max_len) {
        (None, None) => candidate_len == base_len,
        (Some(ge), None) => candidate_len >= ge,
        (None, Some(le)) => candidate_len >= base_len && candidate_len <= le,
        (Some(ge), Some(le)) => candidate_len >= ge && candidate_len <= le,
    }
}

/// Mutable BGP route attributes evaluated and transformed by a [`RoutePolicy`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoutePolicyContext {
    /// Destination prefix of the candidate route.
    pub prefix: IpPrefix,
    /// Current BGP local preference.
    pub local_preference: u32,
    /// Current BGP MED / metric.
    pub metric: u32,
    /// Current BGP AS path (most recent AS first).
    pub as_path: Vec<u32>,
    /// Current BGP communities attached to the route.
    pub communities: BTreeSet<String>,
    /// Optional next-hop IP override produced by the policy.
    pub next_hop: Option<IpAddr>,
}

/// Evaluates `policy` against `ctx`, mutating `ctx` in place on match and
/// returning `true` if the route is permitted or `false` if denied.
///
/// Matches standard route-map / policy-statement semantics: statements are
/// evaluated in order, the first matching statement applies its set actions and
/// returns its permit/deny decision, and if no statement matches the route is
/// implicitly denied.
#[must_use]
pub fn evaluate_route_policy(
    policy: &RoutePolicy,
    ctx: &mut RoutePolicyContext,
    prefix_lists: &BTreeMap<String, PrefixList>,
    community_lists: &BTreeMap<String, CommunityList>,
    as_path_lists: &BTreeMap<String, AsPathAccessList>,
) -> bool {
    for stmt in &policy.statements {
        // Match prefix-lists (if specified, at least one listed prefix-list must permit).
        if !stmt.match_prefix_lists.is_empty() {
            let matched = stmt.match_prefix_lists.iter().any(|pl_name| {
                prefix_lists
                    .get(pl_name)
                    .is_some_and(|pl| prefix_list_matches(pl, ctx.prefix))
            });
            if !matched {
                continue;
            }
        }

        // Match communities (named CommunityList or literal community string).
        if !stmt.match_communities.is_empty() {
            let matched = stmt.match_communities.iter().any(|c_name| {
                community_lists.get(c_name).map_or_else(
                    || ctx.communities.contains(c_name),
                    |cl| cl.matches(&ctx.communities),
                )
            });
            if !matched {
                continue;
            }
        }

        // Match named AS-path access lists.
        if !stmt.match_as_path_lists.is_empty() {
            let matched = stmt.match_as_path_lists.iter().any(|ap_name| {
                as_path_lists
                    .get(ap_name)
                    .is_some_and(|ap| ap.matches(&ctx.as_path))
            });
            if !matched {
                continue;
            }
        }

        // Match inline AS-path regex if specified.
        if let Some(regex) = &stmt.match_as_path_regex
            && !matches_as_path_regex(regex, &ctx.as_path)
        {
            continue;
        }

        // Statement matched: apply mutations on permit and return decision.
        if stmt.action == RoutePolicyAction::Deny {
            return false;
        }
        if let Some(lp) = stmt.set_local_preference {
            ctx.local_preference = lp;
        }
        if let Some(med) = stmt.set_metric {
            ctx.metric = med;
        }
        if let Some(nh) = stmt.set_next_hop {
            ctx.next_hop = Some(nh);
        }
        if !stmt.set_as_path_prepend.is_empty() {
            let mut prepended = stmt.set_as_path_prepend.clone();
            prepended.extend(ctx.as_path.iter().copied());
            ctx.as_path = prepended;
        }
        if !stmt.set_communities.is_empty() {
            ctx.communities = stmt.set_communities.iter().cloned().collect();
        }
        for comm in &stmt.add_communities {
            ctx.communities.insert(comm.clone());
        }
        return true;
    }

    false
}
