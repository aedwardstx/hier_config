//! Additional Batfish-analogous network verification questions:
//!
//! - [`IpOwnersQuestion`]: active IP-to-`(node, vrf, interface)` ownership including
//!   elected VRRP/HSRP virtual IP owners.
//! - [`UniqueIpAssignmentsQuestion`]: detects IP addresses owned by more than one
//!   active `(node, interface)` endpoint.
//! - [`LpmRoutesQuestion`]: longest-prefix-match lookup per `(node, vrf)` for a
//!   target IP address.
//! - [`BgpRibQuestion`]: converged BGP Loc-RIB including best and backup routes.
//! - [`TestRoutePoliciesQuestion`]: evaluates named [`hier_config_ir::RoutePolicy`]
//!   definitions against a synthetic [`RoutePolicyContext`].
//! - [`DifferentialRoutesQuestion`]: compares main RIB routes between a candidate
//!   snapshot [`Dataplane`] and a reference [`Dataplane`] (`routes differential=true`).

use std::borrow::Borrow;
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use hier_config_control_plane::BgpRoute;
use hier_config_dataplane::Dataplane;
use hier_config_ir::{FhrpProtocol, IpPrefix, Ipv4Prefix, Ipv6Prefix, RoutePolicyContext};
use hier_config_route_arena::{
    PackedRibEntry, PackedVrfRib, RibNextHop, RibRoute, RouteArena, RouteProtocol,
};
use hier_config_topology::{NetworkSnapshot, NodeInterface, SynthesizedTopology};
use serde::{Deserialize, Serialize};

use crate::answer::{AnswerRow, AnswerTable, AnswerValue};
use crate::dsl::{
    bgp_origin_name, eval_route_policy_for_model, matches_filter, route_protocol_name,
    sort_rows_by_str_cols, str_list,
};

fn merge_sorted_maps<'a, K: Ord, V>(
    left: &'a BTreeMap<K, V>,
    right: &'a BTreeMap<K, V>,
    mut visit: impl FnMut(&'a K, Option<&'a V>, Option<&'a V>),
) {
    let mut li = left.iter().peekable();
    let mut ri = right.iter().peekable();
    loop {
        match (li.peek(), ri.peek()) {
            (Some(&(lk, _)), Some(&(rk, _))) => match lk.cmp(rk) {
                Ordering::Less => {
                    let (k, lv) = li.next().unwrap_or_else(|| unreachable!());
                    visit(k, Some(lv), None);
                }
                Ordering::Greater => {
                    let (k, rv) = ri.next().unwrap_or_else(|| unreachable!());
                    visit(k, None, Some(rv));
                }
                Ordering::Equal => {
                    let (k, lv) = li.next().unwrap_or_else(|| unreachable!());
                    let (_, rv) = ri.next().unwrap_or_else(|| unreachable!());
                    visit(k, Some(lv), Some(rv));
                }
            },
            (Some(_), None) => {
                let (k, lv) = li.next().unwrap_or_else(|| unreachable!());
                visit(k, Some(lv), None);
            }
            (None, Some(_)) => {
                let (k, rv) = ri.next().unwrap_or_else(|| unreachable!());
                visit(k, None, Some(rv));
            }
            (None, None) => break,
        }
    }
}

const fn fhrp_protocol_name(protocol: FhrpProtocol) -> &'static str {
    match protocol {
        FhrpProtocol::Vrrp => "vrrp",
        FhrpProtocol::Hsrp => "hsrp",
        FhrpProtocol::ActiveGateway => "active_gateway",
    }
}

fn next_hop_parts(nh: &RibNextHop) -> (&'static str, Option<String>, Option<String>) {
    match nh {
        RibNextHop::Connected { interface } => ("connected", None, Some(interface.clone())),
        RibNextHop::Interface { interface } => ("interface", None, Some(interface.clone())),
        RibNextHop::Ip { address } => ("ip", Some(address.to_string()), None),
        RibNextHop::InterfaceAndIp { interface, address } => (
            "interface_and_ip",
            Some(address.to_string()),
            Some(interface.clone()),
        ),
        RibNextHop::Discard => ("discard", None, None),
        RibNextHop::NextVrf { vrf } => ("next_vrf", None, Some(vrf.clone())),
    }
}

fn find_ip_mask(v4s: &[Ipv4Prefix], v6s: &[Ipv6Prefix], ip: IpAddr) -> Option<u8> {
    match ip {
        IpAddr::V4(v4) => v4s.iter().find(|p| p.addr() == v4).map(|p| p.prefix_len()),
        IpAddr::V6(v6) => v6s.iter().find(|p| p.addr() == v6).map(|p| p.prefix_len()),
    }
}

fn lookup_interface_mask(snapshot: &NetworkSnapshot, ep: &NodeInterface, ip: IpAddr) -> u8 {
    snapshot
        .interface(ep)
        .and_then(|iface| find_ip_mask(iface.ipv4_addresses(), iface.ipv6_addresses(), ip))
        .or_else(|| {
            snapshot
                .host(&ep.node)
                .and_then(|h| find_ip_mask(&h.ipv4_addresses, &h.ipv6_addresses, ip))
        })
        .unwrap_or(match ip {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        })
}

// ---------------------------------------------------------------------------
// IpOwnersQuestion
// ---------------------------------------------------------------------------

define_question! {
    /// Batfish-analogous `ipOwners` question reporting active IP ownership across
    /// device interfaces, end-hosts, and elected VRRP/HSRP virtual IP owners.
    pub struct IpOwnersQuestion {
        /// Optional device/host name filter (empty inspects all nodes).
        nodes: Vec<String> => set with_nodes,
        /// Optional VRF name filter (empty inspects all VRFs).
        vrfs: Vec<String> => set with_vrfs,
        /// When `true`, only returns IP addresses owned by more than one active endpoint.
        duplicates_only: bool => const_set with_duplicates_only,
    }
}

impl IpOwnersQuestion {
    /// Executes the `ipOwners` query over `dataplane`.
    #[must_use]
    pub fn execute(&self, dataplane: &Dataplane) -> AnswerTable {
        self.execute_topology(dataplane.snapshot(), dataplane.topology())
    }

    /// Executes the `ipOwners` query directly against `snapshot` and `topology`.
    #[must_use]
    pub fn execute_topology(
        &self,
        snapshot: &NetworkSnapshot,
        topology: &SynthesizedTopology,
    ) -> AnswerTable {
        let columns = answer_columns! {
            "node": Str, "vrf": Str, "interface": Str, "ip": Str, "mask": Int,
            "active": Bool, "fhrp_protocol": Str,
        };

        let mut fhrp_lookup: BTreeMap<(String, IpAddr, String, String), FhrpProtocol> =
            BTreeMap::new();
        for fhrp in &topology.ip_owners.fhrp_active {
            fhrp_lookup.insert(
                (
                    fhrp.vrf.clone(),
                    fhrp.virtual_ip,
                    fhrp.active_node.clone(),
                    fhrp.active_interface.clone(),
                ),
                fhrp.protocol,
            );
        }

        let mut rows = Vec::new();
        for (vrf, ip_map) in &topology.ip_owners.owners {
            if !matches_filter(&self.vrfs, vrf) {
                continue;
            }
            for (&ip, endpoints) in ip_map {
                if self.duplicates_only && endpoints.len() < 2 {
                    continue;
                }
                for ep in endpoints {
                    if !matches_filter(&self.nodes, &ep.node) {
                        continue;
                    }
                    let mask = lookup_interface_mask(snapshot, ep, ip);
                    let fhrp = fhrp_lookup
                        .get(&(vrf.clone(), ip, ep.node.clone(), ep.interface.clone()))
                        .map(|p| fhrp_protocol_name(*p));
                    rows.push(answer_row! {
                        "node" => ep.node.as_str(), "vrf" => vrf.as_str(),
                        "interface" => ep.interface.as_str(),
                        "ip" => ip.to_string(), "mask" => i64::from(mask),
                        "active" => true, "fhrp_protocol" => fhrp,
                    });
                }
            }
        }

        sort_rows_by_str_cols(&mut rows, &["node", "vrf", "interface", "ip"]);

        AnswerTable::new("ip_owners", columns).with_rows(rows)
    }
}

// ---------------------------------------------------------------------------
// UniqueIpAssignmentsQuestion
// ---------------------------------------------------------------------------

define_question! {
    /// Batfish-analogous `uniqueIpAssignments` question identifying IP addresses
    /// assigned to more than one active `(node, interface)` endpoint.
    pub struct UniqueIpAssignmentsQuestion {
        /// Optional VRF filter (empty inspects all VRFs).
        vrfs: Vec<String> => set with_vrfs,
        /// Optional IP address filter (empty inspects all IPs).
        ips: Vec<IpAddr> => set with_ips,
    }
}

impl UniqueIpAssignmentsQuestion {
    /// Executes the `uniqueIpAssignments` query over `dataplane`.
    #[must_use]
    pub fn execute(&self, dataplane: &Dataplane) -> AnswerTable {
        self.execute_topology(dataplane.topology())
    }

    /// Executes the `uniqueIpAssignments` query directly against `topology`.
    #[must_use]
    pub fn execute_topology(&self, topology: &SynthesizedTopology) -> AnswerTable {
        let columns = answer_columns! {
            "ip": Str, "vrf": Str, "owners": List, "owner_count": Int,
        };

        // Aggregate owners per IP across matching VRFs so duplicate assignments
        // are reported cleanly in Batfish `duplicateIps` order.
        let mut by_ip_vrf: BTreeMap<(IpAddr, String), Vec<String>> = BTreeMap::new();
        for (vrf, ip_map) in &topology.ip_owners.owners {
            if !matches_filter(&self.vrfs, vrf) {
                continue;
            }
            for (&ip, endpoints) in ip_map {
                if !self.ips.is_empty() && !self.ips.contains(&ip) {
                    continue;
                }
                if endpoints.len() > 1 {
                    let owners: Vec<String> = endpoints
                        .iter()
                        .map(|ep| format!("{}[{}]", ep.node, ep.interface))
                        .collect();
                    by_ip_vrf.insert((ip, vrf.clone()), owners);
                }
            }
        }

        let rows = by_ip_vrf
            .into_iter()
            .map(|((ip, vrf), owners)| {
                let count = i64::try_from(owners.len()).unwrap_or(i64::MAX);
                answer_row! {
                    "ip" => ip.to_string(), "vrf" => vrf,
                    "owners" => str_list(owners), "owner_count" => count,
                }
            })
            .collect();

        AnswerTable::new("unique_ip_assignments", columns).with_rows(rows)
    }
}

// ---------------------------------------------------------------------------
// LpmRoutesQuestion
// ---------------------------------------------------------------------------

/// Batfish-analogous `lpmRoutes` question performing longest-prefix-match
/// lookup for a target IP address across `(node, vrf)` main RIBs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LpmRoutesQuestion {
    /// Target IPv4 or IPv6 address to look up.
    pub ip: IpAddr,
    /// Optional device/host name filter (empty inspects all nodes).
    pub nodes: Vec<String>,
    /// Optional VRF name filter (empty inspects all VRFs).
    pub vrfs: Vec<String>,
}

impl_question_builders!(LpmRoutesQuestion {
    set nodes: Vec<String> => with_nodes,
    set vrfs: Vec<String> => with_vrfs,
});

/// Zero-unpack longest-prefix match directly over a [`PackedVrfRib`] backed by [`RouteArena`],
/// probing only active prefix lengths via `v4_len_mask()` / `v6_len_mask()`.
pub(crate) fn longest_prefix_match_packed<'a>(
    packed: &'a PackedVrfRib,
    arena: &RouteArena,
    ip: IpAddr,
) -> Option<(IpPrefix, &'a [PackedRibEntry])> {
    if packed.is_empty() {
        return None;
    }
    match ip {
        IpAddr::V4(v4) => {
            let mut mask = arena.prefixes.v4_len_mask();
            if mask == 0 {
                return None;
            }
            let ip_bits = v4.to_bits();
            while mask != 0 {
                let len = u8::try_from(mask.ilog2()).unwrap_or_else(|_| unreachable!());
                mask &= !(1u64 << len);
                let masked = if len == 0 {
                    0
                } else {
                    ip_bits & (!0u32 << (32 - len))
                };
                let Some(prefix_id) = arena.prefixes.lookup_v4_bits(masked, len) else {
                    continue;
                };
                let hits = packed.lookup_prefix_id(prefix_id);
                if !hits.is_empty() {
                    let prefix = IpPrefix::V4(
                        Ipv4Prefix::new(Ipv4Addr::from_bits(masked), len)
                            .unwrap_or_else(|_| unreachable!()),
                    );
                    return Some((prefix, hits));
                }
            }
        }
        IpAddr::V6(v6) => {
            let v6_mask = arena.prefixes.v6_len_mask();
            if v6_mask == [0; 3] {
                return None;
            }
            let ip_bits = v6.to_bits();
            for word_idx in (0..3).rev() {
                let mut mask = v6_mask[word_idx];
                while mask != 0 {
                    let bit = mask.ilog2();
                    mask &= !(1u64 << bit);
                    let len = u8::try_from(word_idx * 64 + bit as usize)
                        .unwrap_or_else(|_| unreachable!());
                    let masked = if len == 0 {
                        0
                    } else {
                        ip_bits & (!0u128 << (128 - len))
                    };
                    let prefix = IpPrefix::V6(
                        Ipv6Prefix::new(Ipv6Addr::from_bits(masked), len)
                            .unwrap_or_else(|_| unreachable!()),
                    );
                    let hits = packed.lookup_prefix(prefix, arena);
                    if !hits.is_empty() {
                        return Some((prefix, hits));
                    }
                }
            }
        }
    }
    None
}

impl LpmRoutesQuestion {
    /// Creates a new [`LpmRoutesQuestion`] for target `ip`.
    #[must_use]
    pub const fn new(ip: IpAddr) -> Self {
        Self {
            ip,
            nodes: Vec::new(),
            vrfs: Vec::new(),
        }
    }

    /// Restricts lookup to the specified VRF names.
    /// Executes the longest-prefix-match lookup directly over `dataplane.packed_ribs()`.
    #[must_use]
    pub fn execute(&self, dataplane: &Dataplane) -> AnswerTable {
        let columns = answer_columns! {
            "node": Str, "vrf": Str, "ip": Str, "network": Str, "protocol": Str,
            "next_hop_type": Str, "next_hop_ip": Str, "next_hop_interface": Str,
            "admin_distance": Int, "metric": Int,
        };

        let arena = dataplane.route_arena().as_ref();
        let ip_str = self.ip.to_string();
        let mut rows = Vec::new();
        for (node, vrf_map) in dataplane.packed_ribs() {
            if !matches_filter(&self.nodes, node) {
                continue;
            }
            for (vrf, packed_rib) in vrf_map {
                if !matches_filter(&self.vrfs, vrf) {
                    continue;
                }
                let Some((prefix, entries)) =
                    longest_prefix_match_packed(packed_rib, arena, self.ip)
                else {
                    continue;
                };
                let matched_routes = unpack_packed_entries(packed_rib, arena, prefix, entries, &[]);
                let network = prefix.to_string();
                for route in &matched_routes {
                    let (nh_type, nh_ip, nh_iface) = next_hop_parts(&route.next_hop);
                    rows.push(answer_row! {
                        "node" => node.as_str(), "vrf" => vrf.as_str(),
                        "ip" => ip_str.as_str(),
                        "network" => network.as_str(),
                        "protocol" => route_protocol_name(route.protocol),
                        "next_hop_type" => nh_type, "next_hop_ip" => nh_ip,
                        "next_hop_interface" => nh_iface,
                        "admin_distance" => i64::from(route.admin_distance),
                        "metric" => i64::from(route.metric),
                    });
                }
            }
        }

        AnswerTable::new("lpm_routes", columns).with_rows(rows)
    }
}

// ---------------------------------------------------------------------------
// BgpRibQuestion
// ---------------------------------------------------------------------------

/// Batfish-analogous `bgpRib` question reporting active (best/ECMP) and
/// optionally backup BGP routes across `(node, vrf)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BgpRibQuestion {
    /// Optional device name filter (empty inspects all devices).
    pub nodes: Vec<String>,
    /// Optional VRF name filter (empty inspects all VRFs).
    pub vrfs: Vec<String>,
    /// Optional prefix filter.
    pub prefix: Option<IpPrefix>,
    /// Whether to include non-best backup BGP routes alongside best routes (`true` by default).
    pub include_backup: bool,
}

impl Default for BgpRibQuestion {
    fn default() -> Self {
        Self {
            nodes: Vec::new(),
            vrfs: Vec::new(),
            prefix: None,
            include_backup: true,
        }
    }
}

impl_question_builders!(BgpRibQuestion {
    new_default,
    set nodes: Vec<String> => with_nodes,
    set vrfs: Vec<String> => with_vrfs,
    const_some prefix: IpPrefix => with_prefix,
    const_set include_backup: bool => with_include_backup,
});

impl BgpRibQuestion {
    /// Executes the `bgpRib` query over `dataplane`.
    #[must_use]
    pub fn execute(&self, dataplane: &Dataplane) -> AnswerTable {
        let columns = answer_columns! {
            "node": Str, "vrf": Str, "network": Str, "status": Str, "best_path": Bool,
            "protocol": Str, "next_hop_ip": Str, "weight": Int,
            "local_preference": Int, "as_path": List, "origin_type": Str, "med": Int,
            "communities": List, "tag": Int, "originator_id": Str, "peer_ip": Str,
            "winning_reason": Str, "citation": Obj,
        };

        let citation_cache = crate::citations::CitationCache::new();
        let mut rows = Vec::new();
        for (node, vrf_tables) in dataplane.packed_bgp_loc_ribs() {
            if !matches_filter(&self.nodes, node) {
                continue;
            }
            for vrf in vrf_tables.keys() {
                if !matches_filter(&self.vrfs, vrf) {
                    continue;
                }
                self.collect_vrf_rows(dataplane, &citation_cache, node, vrf, &mut rows);
            }
        }

        AnswerTable::new("bgp_rib", columns).with_rows(rows)
    }

    fn collect_vrf_rows(
        &self,
        dataplane: &Dataplane,
        citation_cache: &crate::citations::CitationCache,
        node: &str,
        vrf: &str,
        rows: &mut Vec<AnswerRow>,
    ) {
        let Some(loc_map) = dataplane.bgp_routes(node, vrf) else {
            return;
        };
        let best_map = if dataplane.has_bgp_multipath_override(node, vrf) {
            dataplane.bgp_multipath_routes(node, vrf)
        } else {
            None
        };
        let backup_map = if self.include_backup {
            dataplane.backup_bgp_routes(node, vrf)
        } else {
            None
        };

        let mut ip_cache: Vec<(IpAddr, String)> = Vec::new();
        let mut rid_cache: Vec<(Ipv4Addr, String)> = Vec::new();

        let mut emit = |prefix: IpPrefix| {
            emit_bgp_prefix_rows(
                dataplane,
                citation_cache,
                node,
                vrf,
                prefix,
                loc_map,
                best_map,
                backup_map,
                &mut ip_cache,
                &mut rid_cache,
                rows,
            );
        };

        if let Some(filter_prefix) = self.prefix {
            emit(filter_prefix);
            return;
        }

        let same_keys = best_map.is_none_or(|m| m.len() == loc_map.len())
            && backup_map.is_none_or(|m| m.len() == loc_map.len());
        if same_keys {
            for &prefix in loc_map.keys() {
                emit(prefix);
            }
            return;
        }

        let mut prefixes: BTreeSet<IpPrefix> = loc_map.keys().copied().collect();
        if let Some(m) = best_map {
            prefixes.extend(m.keys().copied());
        }
        if let Some(m) = backup_map {
            prefixes.extend(m.keys().copied());
        }
        for prefix in prefixes {
            emit(prefix);
        }
    }
}

fn cached_str<K: Copy + Eq + std::fmt::Display>(cache: &mut Vec<(K, String)>, key: K) -> String {
    if let Some((_, s)) = cache.iter().find(|(k, _)| *k == key) {
        return s.clone();
    }
    let s = key.to_string();
    if cache.len() < 32 {
        cache.push((key, s.clone()));
    }
    s
}

#[allow(clippy::too_many_arguments)]
fn emit_bgp_prefix_rows(
    dataplane: &Dataplane,
    citation_cache: &crate::citations::CitationCache,
    node: &str,
    vrf: &str,
    prefix: IpPrefix,
    loc_map: &BTreeMap<IpPrefix, BgpRoute>,
    best_map: Option<&BTreeMap<IpPrefix, Vec<BgpRoute>>>,
    backup_map: Option<&BTreeMap<IpPrefix, Vec<BgpRoute>>>,
    ip_cache: &mut Vec<(IpAddr, String)>,
    rid_cache: &mut Vec<(Ipv4Addr, String)>,
    rows: &mut Vec<AnswerRow>,
) {
    let snapshot = dataplane.snapshot();
    let single_best = loc_map.get(&prefix);
    let mp_slice = best_map.and_then(|m| m.get(&prefix)).map(Vec::as_slice);
    let backup_slice = backup_map.and_then(|m| m.get(&prefix)).map(Vec::as_slice);
    if mp_slice.is_none() && single_best.is_none() && backup_slice.is_none() {
        return;
    }
    let network = prefix.to_string();
    let best_slice: &[BgpRoute] = match (mp_slice, single_best) {
        (Some(mp), _) => mp,
        (None, Some(best)) => std::slice::from_ref(best),
        (None, None) => &[],
    };
    let best_idx = single_best
        .and_then(|best| best_slice.iter().position(|r| r == best))
        .unwrap_or(0);
    let backups = backup_slice.unwrap_or(&[]);
    for (idx, route) in best_slice.iter().enumerate() {
        let reason = crate::citations::compute_bgp_winning_reason_in_dataplane(
            route, backups, dataplane, node, vrf,
        );
        rows.push(bgp_route_row(
            snapshot,
            citation_cache,
            node,
            vrf,
            &network,
            route,
            "BEST",
            idx == best_idx,
            reason,
            ip_cache,
            rid_cache,
        ));
    }
    if let Some(candidates) = backup_slice {
        let best_ref = single_best.or_else(|| best_slice.first());
        for cand in candidates.iter().filter(|c| !best_slice.contains(c)) {
            let reason = best_ref.map_or("backup", |best| {
                crate::citations::compute_bgp_winning_reason_in_dataplane(
                    best,
                    std::slice::from_ref(cand),
                    dataplane,
                    node,
                    vrf,
                )
            });
            rows.push(bgp_route_row(
                snapshot,
                citation_cache,
                node,
                vrf,
                &network,
                cand,
                "BACKUP",
                false,
                reason,
                ip_cache,
                rid_cache,
            ));
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn bgp_route_row(
    snapshot: &NetworkSnapshot,
    citation_cache: &crate::citations::CitationCache,
    node: &str,
    vrf: &str,
    network: &str,
    route: &BgpRoute,
    status: &str,
    best_path: bool,
    winning_reason: &str,
    ip_cache: &mut Vec<(IpAddr, String)>,
    rid_cache: &mut Vec<(Ipv4Addr, String)>,
) -> AnswerRow {
    let proto = if route.locally_originated {
        "local"
    } else if route.is_ebgp {
        "ebgp"
    } else {
        "ibgp"
    };
    let as_path_vals: Vec<AnswerValue> = route
        .as_path
        .iter()
        .map(|&asn| AnswerValue::Int(i64::from(asn)))
        .collect();
    let peer_str = cached_str(ip_cache, route.peer_ip);
    let citation = citation_cache
        .resolve(
            snapshot,
            node,
            crate::citations::CitationKind::BgpNeighbor,
            if route.locally_originated {
                ""
            } else {
                &peer_str
            },
            None,
        )
        .map_or(AnswerValue::Null, |c| {
            crate::citations::citation_to_answer_value(&c)
        });

    answer_row! {
        "node" => node, "vrf" => vrf, "network" => network, "status" => status,
        "best_path" => best_path, "protocol" => proto,
        "next_hop_ip" => cached_str(ip_cache, route.next_hop),
        "weight" => i64::from(route.weight),
        "local_preference" => i64::from(route.local_preference),
        "as_path" => AnswerValue::List(as_path_vals),
        "origin_type" => bgp_origin_name(route.origin), "med" => i64::from(route.med),
        "communities" => str_list(route.communities.iter().cloned()),
        "tag" => route.tag.map(i64::from),
        "originator_id" => cached_str(rid_cache, route.origin_router_id),
        "peer_ip" => peer_str,
        "winning_reason" => winning_reason,
        "citation" => citation,
    }
}

// ---------------------------------------------------------------------------
// TestRoutePoliciesQuestion
// ---------------------------------------------------------------------------

/// Evaluation direction for [`TestRoutePoliciesQuestion`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum RoutePolicyDirection {
    /// Inbound route-policy evaluation (`IN`).
    #[default]
    In,
    /// Outbound route-policy evaluation (`OUT`).
    Out,
}

impl RoutePolicyDirection {
    /// Returns the canonical Batfish direction string (`"IN"` or `"OUT"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::In => "IN",
            Self::Out => "OUT",
        }
    }
}

/// Batfish-analogous `testRoutePolicies` question evaluating named
/// [`hier_config_ir::RoutePolicy`] definitions against a synthetic route input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TestRoutePoliciesQuestion {
    /// Optional device name filter (empty inspects all devices).
    pub nodes: Vec<String>,
    /// Optional route-policy name filter (empty inspects all policies on matching devices).
    pub policies: Vec<String>,
    /// Evaluation direction label (`IN` or `OUT`).
    pub direction: RoutePolicyDirection,
    /// Synthetic input route attributes.
    pub input_route: RoutePolicyContext,
}

impl_question_builders!(TestRoutePoliciesQuestion {
    set nodes: Vec<String> => with_nodes,
    set policies: Vec<String> => with_policies,
    const_set direction: RoutePolicyDirection => with_direction,
});

impl TestRoutePoliciesQuestion {
    /// Creates a new [`TestRoutePoliciesQuestion`] with synthetic `input_route`.
    #[must_use]
    pub const fn new(input_route: RoutePolicyContext) -> Self {
        Self {
            nodes: Vec::new(),
            policies: Vec::new(),
            direction: RoutePolicyDirection::In,
            input_route,
        }
    }

    /// Restricts evaluation to the specified route-policy names.
    /// Sets the evaluation direction (`IN` or `OUT`).
    /// Evaluates matching route policies across `snapshot` and returns an [`AnswerTable`].
    #[must_use]
    pub fn execute(&self, snapshot: &NetworkSnapshot) -> AnswerTable {
        let columns = answer_columns! {
            "node": Str, "policy_name": Str, "direction": Str, "input_prefix": Str,
            "action": Str, "output_local_preference": Int, "output_metric": Int,
            "output_as_path": List, "output_communities": List,
            "output_next_hop": Str, "output_origin": Str, "output_tag": Int,
        };

        let mut rows = Vec::new();
        for (node, device) in crate::dsl::filtered_devices(snapshot, &self.nodes) {
            let model = &device.neutral;
            for (policy_name, policy) in &model.policy.route_policies {
                if !matches_filter(&self.policies, policy_name) {
                    continue;
                }
                let mut ctx = self.input_route.clone();
                let permitted = eval_route_policy_for_model(policy, &mut ctx, model);
                let action = if permitted { "PERMIT" } else { "DENY" };
                let as_path_vals: Vec<AnswerValue> = ctx
                    .as_path
                    .iter()
                    .map(|&asn| AnswerValue::Int(i64::from(asn)))
                    .collect();

                rows.push(
                    answer_row! {
                        "node" => node.as_str(),
                        "policy_name" => policy_name.as_ref(),
                        "direction" => self.direction.as_str(),
                        "input_prefix" => self.input_route.prefix.to_string(),
                        "action" => action,
                        "output_local_preference" => permitted.then_some(i64::from(ctx.local_preference)),
                        "output_metric" => permitted.then_some(i64::from(ctx.metric)),
                        "output_as_path" => if permitted { AnswerValue::List(as_path_vals) } else { AnswerValue::Null },
                        "output_communities" => if permitted { str_list(ctx.communities.iter().cloned()) } else { AnswerValue::Null },
                        "output_next_hop" => permitted.then_some(ctx.next_hop).flatten().map(|ip| ip.to_string()),
                        "output_origin" => permitted.then_some(ctx.origin).flatten().map(bgp_origin_name),
                        "output_tag" => permitted.then_some(ctx.tag).flatten().map(i64::from),
                    },
                );
            }
        }

        AnswerTable::new("test_route_policies", columns).with_rows(rows)
    }
}

// ---------------------------------------------------------------------------
// DifferentialRoutesQuestion
// ---------------------------------------------------------------------------

define_question! {
    /// Batfish-analogous `routes differential=true` question comparing main RIB
    /// routes between a candidate snapshot [`Dataplane`] and a reference [`Dataplane`].
    pub struct DifferentialRoutesQuestion {
        /// Optional device/host name filter (empty inspects all nodes).
        nodes: Vec<String> => set with_nodes,
        /// Optional VRF name filter (empty inspects all VRFs).
        vrfs: Vec<String> => set with_vrfs,
        /// Optional protocol filter (empty inspects all protocols).
        protocols: Vec<RouteProtocol> => set with_protocols,
        /// Optional prefix filter.
        prefix: Option<IpPrefix> => const_some(IpPrefix) with_prefix,
    }
}

impl DifferentialRoutesQuestion {
    /// and returns a deterministic [`AnswerTable`] containing only added, removed,
    /// or changed routes.
    #[must_use]
    pub fn execute(&self, snapshot_dp: &Dataplane, reference_dp: &Dataplane) -> AnswerTable {
        let columns = answer_columns! {
            "node": Str, "vrf": Str, "network": Str, "entry_presence": Str,
            "snapshot_protocol": Str, "reference_protocol": Str,
            "snapshot_next_hop_type": Str, "snapshot_next_hop_ip": Str,
            "snapshot_next_hop_interface": Str, "reference_next_hop_type": Str,
            "reference_next_hop_ip": Str, "reference_next_hop_interface": Str,
            "snapshot_metric": Int, "reference_metric": Int,
            "snapshot_admin_distance": Int, "reference_admin_distance": Int,
            "snapshot_tag": Int, "reference_tag": Int,
        };

        let snap_arena = snapshot_dp.route_arena().as_ref();
        let ref_arena = reference_dp.route_arena().as_ref();
        let mut equal_shared_pairs: BTreeSet<(usize, usize)> = BTreeSet::new();
        let mut rows = Vec::new();

        merge_sorted_maps(
            snapshot_dp.packed_ribs(),
            reference_dp.packed_ribs(),
            |node, snap_vrfs_opt, ref_vrfs_opt| {
                if matches_filter(&self.nodes, node) {
                    self.diff_node_vrfs(
                        node,
                        snap_vrfs_opt,
                        ref_vrfs_opt,
                        snap_arena,
                        ref_arena,
                        &mut equal_shared_pairs,
                        &mut rows,
                    );
                }
            },
        );

        AnswerTable::new("differential_routes", columns).with_rows(rows)
    }

    #[allow(clippy::too_many_arguments)]
    fn diff_node_vrfs(
        &self,
        node: &str,
        snap_vrfs_opt: Option<&BTreeMap<String, PackedVrfRib>>,
        ref_vrfs_opt: Option<&BTreeMap<String, PackedVrfRib>>,
        snap_arena: &RouteArena,
        ref_arena: &RouteArena,
        equal_shared_pairs: &mut BTreeSet<(usize, usize)>,
        rows: &mut Vec<AnswerRow>,
    ) {
        let empty = BTreeMap::new();
        merge_sorted_maps(
            snap_vrfs_opt.unwrap_or(&empty),
            ref_vrfs_opt.unwrap_or(&empty),
            |vrf, sp_opt, rp_opt| {
                if matches_filter(&self.vrfs, vrf) {
                    self.diff_single_vrf(
                        node,
                        vrf,
                        sp_opt,
                        rp_opt,
                        snap_arena,
                        ref_arena,
                        equal_shared_pairs,
                        rows,
                    );
                }
            },
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn diff_single_vrf(
        &self,
        node: &str,
        vrf: &str,
        snap_packed: Option<&PackedVrfRib>,
        ref_packed: Option<&PackedVrfRib>,
        snap_arena: &RouteArena,
        ref_arena: &RouteArena,
        equal_shared_pairs: &mut BTreeSet<(usize, usize)>,
        rows: &mut Vec<AnswerRow>,
    ) {
        if let (Some(sp), Some(rp)) = (snap_packed, ref_packed)
            && packed_ribs_semantically_equal(sp, snap_arena, rp, ref_arena, equal_shared_pairs)
        {
            return;
        }

        if let Some(filter_prefix) = self.prefix {
            let snap_routes = snap_packed.map_or_else(Vec::new, |sp| {
                unpack_packed_prefix_routes(sp, snap_arena, filter_prefix, &self.protocols)
            });
            let ref_routes = ref_packed.map_or_else(Vec::new, |rp| {
                unpack_packed_prefix_routes(rp, ref_arena, filter_prefix, &self.protocols)
            });
            emit_diff_prefix_routes(
                node,
                vrf,
                filter_prefix,
                &snap_routes,
                &ref_routes,
                &[],
                rows,
            );
            return;
        }

        match (snap_packed, ref_packed) {
            (Some(sp), Some(rp)) => {
                diff_packed_rib_pair(
                    node,
                    vrf,
                    sp,
                    snap_arena,
                    rp,
                    ref_arena,
                    &self.protocols,
                    rows,
                );
            }
            (Some(sp), None) => {
                emit_packed_rib_only(node, vrf, sp, snap_arena, &self.protocols, true, rows);
            }
            (None, Some(rp)) => {
                emit_packed_rib_only(node, vrf, rp, ref_arena, &self.protocols, false, rows);
            }
            (None, None) => {}
        }
    }
}

fn collect_sorted_packed_entries(
    packed: &PackedVrfRib,
    arena: &RouteArena,
    protocols: &[RouteProtocol],
) -> Vec<(IpPrefix, PackedRibEntry)> {
    let mut entries = Vec::with_capacity(packed.len());
    for &entry in packed.iter() {
        if !protocols.is_empty() && !protocols.contains(&entry.protocol()) {
            continue;
        }
        if let Some(prefix) = arena.prefixes.get(entry.prefix) {
            entries.push((prefix, entry));
        }
    }
    entries.sort_unstable_by_key(|&(pfx, _)| pfx);
    entries
}

#[inline]
fn next_prefix_run(entries: &[(IpPrefix, PackedRibEntry)], start: usize) -> usize {
    let pfx = entries[start].0;
    let mut end = start + 1;
    while end < entries.len() && entries[end].0 == pfx {
        end += 1;
    }
    end
}

#[allow(clippy::too_many_arguments)]
fn diff_packed_rib_pair(
    node: &str,
    vrf: &str,
    sp: &PackedVrfRib,
    snap_arena: &RouteArena,
    rp: &PackedVrfRib,
    ref_arena: &RouteArena,
    protocols: &[RouteProtocol],
    rows: &mut Vec<AnswerRow>,
) {
    let snap_sorted = collect_sorted_packed_entries(sp, snap_arena, protocols);
    let ref_sorted = collect_sorted_packed_entries(rp, ref_arena, protocols);
    let same_bindings = sp.ifaces() == rp.ifaces()
        && sp.neighbors() == rp.neighbors()
        && sp.next_vrfs() == rp.next_vrfs();

    let mut si = 0usize;
    let mut ri = 0usize;
    while si < snap_sorted.len() && ri < ref_sorted.len() {
        let s_pfx = snap_sorted[si].0;
        let r_pfx = ref_sorted[ri].0;
        match s_pfx.cmp(&r_pfx) {
            Ordering::Less => {
                let s_end = next_prefix_run(&snap_sorted, si);
                let sr = unpack_packed_run(sp, snap_arena, s_pfx, &snap_sorted[si..s_end]);
                emit_diff_prefix_routes(node, vrf, s_pfx, &sr, &[], &[], rows);
                si = s_end;
            }
            Ordering::Greater => {
                let r_end = next_prefix_run(&ref_sorted, ri);
                let rr = unpack_packed_run(rp, ref_arena, r_pfx, &ref_sorted[ri..r_end]);
                emit_diff_prefix_routes(node, vrf, r_pfx, &[], &rr, &[], rows);
                ri = r_end;
            }
            Ordering::Equal => {
                let s_end = next_prefix_run(&snap_sorted, si);
                let r_end = next_prefix_run(&ref_sorted, ri);
                let s_run = &snap_sorted[si..s_end];
                let r_run = &ref_sorted[ri..r_end];
                let fast_equal = same_bindings
                    && s_run.len() == r_run.len()
                    && s_run.iter().zip(r_run.iter()).all(|(&(_, se), &(_, re))| {
                        packed_entry_eq(sp, snap_arena, rp, ref_arena, se, re)
                    });
                if !fast_equal {
                    let sr = unpack_packed_run(sp, snap_arena, s_pfx, s_run);
                    let rr = unpack_packed_run(rp, ref_arena, r_pfx, r_run);
                    emit_diff_prefix_routes(node, vrf, s_pfx, &sr, &rr, &[], rows);
                }
                si = s_end;
                ri = r_end;
            }
        }
    }
    while si < snap_sorted.len() {
        let s_pfx = snap_sorted[si].0;
        let s_end = next_prefix_run(&snap_sorted, si);
        let sr = unpack_packed_run(sp, snap_arena, s_pfx, &snap_sorted[si..s_end]);
        emit_diff_prefix_routes(node, vrf, s_pfx, &sr, &[], &[], rows);
        si = s_end;
    }
    while ri < ref_sorted.len() {
        let r_pfx = ref_sorted[ri].0;
        let r_end = next_prefix_run(&ref_sorted, ri);
        let rr = unpack_packed_run(rp, ref_arena, r_pfx, &ref_sorted[ri..r_end]);
        emit_diff_prefix_routes(node, vrf, r_pfx, &[], &rr, &[], rows);
        ri = r_end;
    }
}

fn emit_packed_rib_only(
    node: &str,
    vrf: &str,
    packed: &PackedVrfRib,
    arena: &RouteArena,
    protocols: &[RouteProtocol],
    in_snapshot: bool,
    rows: &mut Vec<AnswerRow>,
) {
    let sorted = collect_sorted_packed_entries(packed, arena, protocols);
    let mut idx = 0usize;
    while idx < sorted.len() {
        let pfx = sorted[idx].0;
        let end = next_prefix_run(&sorted, idx);
        let routes = unpack_packed_run(packed, arena, pfx, &sorted[idx..end]);
        if in_snapshot {
            emit_diff_prefix_routes(node, vrf, pfx, &routes, &[], &[], rows);
        } else {
            emit_diff_prefix_routes(node, vrf, pfx, &[], &routes, &[], rows);
        }
        idx = end;
    }
}

fn unpack_packed_run(
    packed: &PackedVrfRib,
    arena: &RouteArena,
    prefix: IpPrefix,
    run: &[(IpPrefix, PackedRibEntry)],
) -> Vec<RibRoute> {
    let mut out = Vec::with_capacity(run.len());
    let ifaces = packed.ifaces();
    let neighbors = packed.neighbors();
    let next_vrfs = packed.next_vrfs();
    for &(_, entry) in run {
        append_unpacked_entry(
            packed, arena, prefix, entry, ifaces, neighbors, next_vrfs, &mut out,
        );
    }
    out.sort();
    out.dedup();
    out
}

fn packed_entry_eq(
    snap: &PackedVrfRib,
    snap_arena: &RouteArena,
    reference: &PackedVrfRib,
    ref_arena: &RouteArena,
    se: PackedRibEntry,
    re: PackedRibEntry,
) -> bool {
    se.proto_ad == re.proto_ad
        && snap.decode_metric_tag(se) == reference.decode_metric_tag(re)
        && snap_arena.prefixes.get(se.prefix) == ref_arena.prefixes.get(re.prefix)
        && snap_arena.next_hop_groups.get(se.nh_group) == ref_arena.next_hop_groups.get(re.nh_group)
}

fn packed_entries_semantically_equal(
    snap: &PackedVrfRib,
    snap_arena: &RouteArena,
    reference: &PackedVrfRib,
    ref_arena: &RouteArena,
    snap_entries: &[PackedRibEntry],
    ref_entries: &[PackedRibEntry],
) -> (bool, bool) {
    if snap_entries.len() != ref_entries.len() {
        return (false, false);
    }
    let mut had_overflow = false;
    for (&se, &re) in snap_entries.iter().zip(ref_entries.iter()) {
        if ((se.metric_slot | re.metric_slot) & 0x8000) != 0 {
            had_overflow = true;
        }
        if !packed_entry_eq(snap, snap_arena, reference, ref_arena, se, re) {
            return (false, had_overflow);
        }
    }
    (true, had_overflow)
}

fn packed_ribs_semantically_equal(
    snap: &PackedVrfRib,
    snap_arena: &RouteArena,
    reference: &PackedVrfRib,
    ref_arena: &RouteArena,
    equal_shared_pairs: &mut BTreeSet<(usize, usize)>,
) -> bool {
    if std::ptr::eq(snap_arena, ref_arena) {
        return snap == reference;
    }
    if snap.len() != reference.len()
        || snap.ifaces() != reference.ifaces()
        || snap.neighbors() != reference.neighbors()
        || snap.next_vrfs() != reference.next_vrfs()
    {
        return false;
    }
    if snap.shadowed_remote().is_empty() && reference.shadowed_remote().is_empty() {
        let pair = (
            std::sync::Arc::as_ptr(snap.shared_remote()).cast::<()>() as usize,
            std::sync::Arc::as_ptr(reference.shared_remote()).cast::<()>() as usize,
        );
        let remote_ok = equal_shared_pairs.contains(&pair) || {
            let (eq, had_overflow) = packed_entries_semantically_equal(
                snap,
                snap_arena,
                reference,
                ref_arena,
                snap.shared_remote(),
                reference.shared_remote(),
            );
            if eq && !had_overflow {
                equal_shared_pairs.insert(pair);
            }
            eq
        };
        return remote_ok
            && packed_entries_semantically_equal(
                snap,
                snap_arena,
                reference,
                ref_arena,
                snap.local_entries(),
                reference.local_entries(),
            )
            .0;
    }
    snap.iter()
        .zip(reference.iter())
        .all(|(&se, &re)| packed_entry_eq(snap, snap_arena, reference, ref_arena, se, re))
}

fn unpack_packed_prefix_routes(
    packed: &PackedVrfRib,
    arena: &RouteArena,
    prefix: IpPrefix,
    protocols: &[RouteProtocol],
) -> Vec<RibRoute> {
    let entries = packed.lookup_prefix(prefix, arena);
    unpack_packed_entries(packed, arena, prefix, entries, protocols)
}

fn unpack_packed_entries(
    packed: &PackedVrfRib,
    arena: &RouteArena,
    prefix: IpPrefix,
    entries: &[PackedRibEntry],
    protocols: &[RouteProtocol],
) -> Vec<RibRoute> {
    if entries.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(entries.len());
    let ifaces = packed.ifaces();
    let neighbors = packed.neighbors();
    let next_vrfs = packed.next_vrfs();
    for &entry in entries {
        if !protocols.is_empty() && !protocols.contains(&entry.protocol()) {
            continue;
        }
        append_unpacked_entry(
            packed, arena, prefix, entry, ifaces, neighbors, next_vrfs, &mut out,
        );
    }
    out.sort();
    out.dedup();
    out
}

#[allow(clippy::too_many_arguments)]
fn append_unpacked_entry(
    packed: &PackedVrfRib,
    arena: &RouteArena,
    prefix: IpPrefix,
    entry: PackedRibEntry,
    ifaces: &[String],
    neighbors: &[IpAddr],
    next_vrfs: &[String],
    out: &mut Vec<RibRoute>,
) {
    let Some(nhs) = arena.next_hop_groups.get(entry.nh_group) else {
        return;
    };
    let (metric, tag) = packed.decode_metric_tag(entry);
    let proto = entry.protocol();
    let ad = entry.admin_distance();
    for &nh in nhs {
        let next_hop = match crate::dsl::decode_compact_next_hop(nh, ifaces, neighbors, next_vrfs) {
            ("connected", _, Some(iface), _) => RibNextHop::Connected {
                interface: iface.to_owned(),
            },
            ("interface_and_ip", Some(address), Some(iface), _) => RibNextHop::InterfaceAndIp {
                interface: iface.to_owned(),
                address,
            },
            ("interface", _, Some(iface), _) => RibNextHop::Interface {
                interface: iface.to_owned(),
            },
            ("ip", Some(address), _, _) => RibNextHop::Ip { address },
            ("discard", _, _, _) => RibNextHop::Discard,
            ("next_vrf", _, _, Some(vrf)) => RibNextHop::NextVrf {
                vrf: vrf.to_owned(),
            },
            _ => continue,
        };
        out.push(RibRoute {
            prefix,
            protocol: proto,
            admin_distance: ad,
            metric,
            next_hop,
            tag,
        });
    }
}

fn emit_diff_prefix_routes(
    node: &str,
    vrf: &str,
    prefix: IpPrefix,
    snap_slice: &[RibRoute],
    ref_slice: &[RibRoute],
    protocols: &[RouteProtocol],
    rows: &mut Vec<AnswerRow>,
) {
    if protocols.is_empty() {
        if snap_slice == ref_slice {
            return;
        }
        emit_diff_slices(node, vrf, prefix, snap_slice, ref_slice, rows);
        return;
    }
    let snap_filtered: Vec<&RibRoute> = snap_slice
        .iter()
        .filter(|r| protocols.contains(&r.protocol))
        .collect();
    let ref_filtered: Vec<&RibRoute> = ref_slice
        .iter()
        .filter(|r| protocols.contains(&r.protocol))
        .collect();
    if snap_filtered == ref_filtered {
        return;
    }
    emit_diff_slices(node, vrf, prefix, &snap_filtered, &ref_filtered, rows);
}

fn emit_diff_slices<T: Borrow<RibRoute>>(
    node: &str,
    vrf: &str,
    prefix: IpPrefix,
    snap_routes: &[T],
    ref_routes: &[T],
    rows: &mut Vec<AnswerRow>,
) {
    for idx in 0..snap_routes.len().max(ref_routes.len()) {
        let sr = snap_routes.get(idx).map(Borrow::borrow);
        let rr = ref_routes.get(idx).map(Borrow::borrow);
        if sr == rr {
            continue;
        }
        let presence = match (sr, rr) {
            (Some(_), Some(_)) => "Changed",
            (Some(_), None) => "Only in Snapshot",
            (None, Some(_)) => "Only in Reference",
            (None, None) => continue,
        };
        rows.push(diff_route_row(node, vrf, prefix, presence, sr, rr));
    }
}

fn diff_route_row(
    node: &str,
    vrf: &str,
    prefix: IpPrefix,
    presence: &str,
    snap: Option<&RibRoute>,
    reference: Option<&RibRoute>,
) -> AnswerRow {
    let (s_nh_type, s_nh_ip, s_nh_iface) = snap.map_or((None, None, None), |r| {
        let (t, ip, iface) = next_hop_parts(&r.next_hop);
        (Some(t), ip, iface)
    });
    let (r_nh_type, r_nh_ip, r_nh_iface) = reference.map_or((None, None, None), |r| {
        let (t, ip, iface) = next_hop_parts(&r.next_hop);
        (Some(t), ip, iface)
    });

    answer_row! {
        "node" => node, "vrf" => vrf, "network" => prefix.to_string(),
        "entry_presence" => presence,
        "snapshot_protocol" => snap.map(|r| route_protocol_name(r.protocol)),
        "reference_protocol" => reference.map(|r| route_protocol_name(r.protocol)),
        "snapshot_next_hop_type" => s_nh_type, "snapshot_next_hop_ip" => s_nh_ip,
        "snapshot_next_hop_interface" => s_nh_iface,
        "reference_next_hop_type" => r_nh_type, "reference_next_hop_ip" => r_nh_ip,
        "reference_next_hop_interface" => r_nh_iface,
        "snapshot_metric" => snap.map(|r| i64::from(r.metric)),
        "reference_metric" => reference.map(|r| i64::from(r.metric)),
        "snapshot_admin_distance" => snap.map(|r| i64::from(r.admin_distance)),
        "reference_admin_distance" => reference.map(|r| i64::from(r.admin_distance)),
        "snapshot_tag" => snap.and_then(|r| r.tag).map(i64::from),
        "reference_tag" => reference.and_then(|r| r.tag).map(i64::from),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{
        add_v4_iface, cfg, ip_pfx, push_static_ip, static_route, v4_ip, v4_pfx,
    };
    use hier_config_ir::{
        AclAction, BgpNeighbor, BgpProcess, DEFAULT_VRF, FirstHopRedundancyGroup,
        NeutralDeviceConfig, PrefixList, PrefixListEntry, RoutePolicy, RoutePolicyAction,
        RoutePolicyStatement, StaticRouteNextHop,
    };
    use hier_config_topology::HostEndpoint;
    use std::net::Ipv4Addr;

    #[test]
    fn ip_owners_and_unique_ip_assignments_include_vrrp_and_detect_duplicates() {
        let make_vrrp_router = |name: &str, eth_ip: &str, prio: u16| {
            let mut m = cfg(name);
            add_v4_iface(&mut m, "Ethernet1", eth_ip)
                .protocols_mut()
                .fhrp_groups
                .push(FirstHopRedundancyGroup {
                    protocol: FhrpProtocol::Vrrp,
                    group_id: 10,
                    virtual_ip: v4_ip("192.0.2.1"),
                    priority: prio,
                    preempt: true,
                    auth: None,
                    virtual_mac: None,
                });
            add_v4_iface(&mut m, "Loopback0", "198.51.100.1/32");
            NeutralDeviceConfig::from_model(m)
        };
        let host = HostEndpoint::new("h1", "eth0")
            .with_ipv4(v4_pfx("192.0.2.10/24"))
            .with_gateway_ipv4(Ipv4Addr::new(192, 0, 2, 1));

        let dp = Dataplane::from_snapshot(
            &NetworkSnapshot::new()
                .with_device("r1", make_vrrp_router("r1", "192.0.2.2/24", 120))
                .with_device("r2", make_vrrp_router("r2", "192.0.2.3/24", 100))
                .with_host(host),
        );

        let owners = IpOwnersQuestion::new().execute(&dp);
        assert!(owners.rows().iter().any(|r| {
            r.get("node") == Some(&AnswerValue::from("r1"))
                && r.get("ip") == Some(&AnswerValue::from("192.0.2.1"))
                && r.get("fhrp_protocol") == Some(&AnswerValue::from("vrrp"))
        }));
        assert!(!owners.rows().iter().any(|r| {
            r.get("node") == Some(&AnswerValue::from("r2"))
                && r.get("ip") == Some(&AnswerValue::from("192.0.2.1"))
        }));

        let dup_owners = IpOwnersQuestion::new()
            .with_duplicates_only(true)
            .with_vrfs(vec![DEFAULT_VRF.to_string()])
            .execute(&dp);
        assert_eq!(dup_owners.len(), 2);

        let unique = UniqueIpAssignmentsQuestion::new()
            .with_vrfs(vec![DEFAULT_VRF.to_string()])
            .execute(&dp);
        assert_eq!(unique.len(), 1);
        assert_eq!(
            unique.rows()[0].get("ip"),
            Some(&AnswerValue::from("198.51.100.1"))
        );
        assert_eq!(
            unique.rows()[0].get("owner_count"),
            Some(&AnswerValue::Int(2))
        );
    }

    #[test]
    fn lpm_routes_and_differential_routes_work_end_to_end() {
        let mut r1_base = cfg("r1");
        add_v4_iface(&mut r1_base, "Ethernet1", "192.0.2.1/30");
        push_static_ip(&mut r1_base, "203.0.113.0/24", "192.0.2.2");

        let mut r1_cand = r1_base.clone();
        let mut sr = static_route("203.0.113.128/25", StaticRouteNextHop::Discard);
        sr.tag = Some(42);
        r1_cand.routing_mut().static_routes.push(sr);

        let base_dp = Dataplane::from_snapshot(
            &NetworkSnapshot::new().with_device("r1", NeutralDeviceConfig::from_model(r1_base)),
        );
        let cand_dp = Dataplane::from_snapshot(
            &NetworkSnapshot::new().with_device("r1", NeutralDeviceConfig::from_model(r1_cand)),
        );

        let lpm = LpmRoutesQuestion::new(v4_ip("203.0.113.200"))
            .with_nodes(vec!["r1".to_string()])
            .with_vrfs(vec![DEFAULT_VRF.to_string()])
            .execute(&cand_dp);
        assert_eq!(lpm.len(), 1);
        assert_eq!(
            lpm.rows()[0].get("network"),
            Some(&AnswerValue::from("203.0.113.128/25"))
        );
        assert_eq!(
            lpm.rows()[0].get("next_hop_type"),
            Some(&AnswerValue::from("discard"))
        );

        let diff = DifferentialRoutesQuestion::new()
            .with_nodes(vec!["r1".to_string()])
            .execute(&cand_dp, &base_dp);
        assert_eq!(diff.len(), 1);
        assert_eq!(
            diff.rows()[0].get("entry_presence"),
            Some(&AnswerValue::from("Only in Snapshot"))
        );
        assert_eq!(
            diff.rows()[0].get("network"),
            Some(&AnswerValue::from("203.0.113.128/25"))
        );
        assert_eq!(
            diff.rows()[0].get("snapshot_tag"),
            Some(&AnswerValue::Int(42))
        );

        let rev = DifferentialRoutesQuestion::new()
            .with_protocols(vec![RouteProtocol::Static])
            .execute(&base_dp, &cand_dp);
        assert_eq!(rev.len(), 1);
        assert_eq!(
            rev.rows()[0].get("entry_presence"),
            Some(&AnswerValue::from("Only in Reference"))
        );
    }

    #[test]
    fn bgp_rib_includes_best_and_backup_routes() {
        let mut r1 = cfg("r1");
        add_v4_iface(&mut r1, "Ethernet1", "192.0.2.1/30");
        add_v4_iface(&mut r1, "Ethernet2", "192.0.2.5/30");
        let mut stmt_lp = RoutePolicyStatement::new(RoutePolicyAction::Permit);
        stmt_lp.sequence = Some(10);
        stmt_lp.set_local_preference = Some(200);
        r1.policy_mut().route_policies.insert(
            "LP_HIGH".to_string(),
            RoutePolicy {
                name: "LP_HIGH".to_string(),
                statements: vec![stmt_lp],
            },
        );
        let mut bgp1 = BgpProcess::new(65001);
        bgp1.router_id = Some(Ipv4Addr::new(198, 51, 100, 1));
        for (peer, ras, imp) in [
            ("192.0.2.2", 65002, Some("LP_HIGH")),
            ("192.0.2.6", 65003, None),
        ] {
            let mut n = BgpNeighbor::new(v4_ip(peer));
            n.remote_as = Some(ras);
            n.import_policy = imp.map(str::to_string);
            bgp1.neighbors.insert(n.peer_ip, n);
        }
        r1.routing_mut().bgp_processes.push(bgp1);

        let make_adv = |name: &str, eth: &str, lo: &str, asn: u32, rid: u8, peer: &str| {
            let mut m = cfg(name);
            add_v4_iface(&mut m, "Ethernet1", eth);
            add_v4_iface(&mut m, "Loopback0", lo);
            let mut bgp = BgpProcess::new(asn);
            bgp.router_id = Some(Ipv4Addr::new(198, 51, 100, rid));
            bgp.networks.push(ip_pfx("203.0.113.0/24"));
            let mut n = BgpNeighbor::new(v4_ip(peer));
            n.remote_as = Some(65001);
            bgp.neighbors.insert(n.peer_ip, n);
            m.routing_mut().bgp_processes.push(bgp);
            NeutralDeviceConfig::from_model(m)
        };

        let dp = Dataplane::from_snapshot(
            &NetworkSnapshot::new()
                .with_device("r1", NeutralDeviceConfig::from_model(r1))
                .with_device(
                    "r2",
                    make_adv(
                        "r2",
                        "192.0.2.2/30",
                        "203.0.113.1/24",
                        65002,
                        2,
                        "192.0.2.1",
                    ),
                )
                .with_device(
                    "r3",
                    make_adv(
                        "r3",
                        "192.0.2.6/30",
                        "203.0.113.2/24",
                        65003,
                        3,
                        "192.0.2.5",
                    ),
                ),
        );

        let target = ip_pfx("203.0.113.0/24");
        let full_rib = BgpRibQuestion::new()
            .with_nodes(vec!["r1".to_string()])
            .with_prefix(target)
            .execute(&dp);
        assert_eq!(full_rib.len(), 2, "expected 1 BEST + 1 BACKUP route");
        for (status, lp) in [("BEST", 200), ("BACKUP", 100)] {
            assert!(full_rib.rows().iter().any(|r| {
                r.get("status") == Some(&AnswerValue::from(status))
                    && r.get("local_preference") == Some(&AnswerValue::Int(lp))
            }));
        }

        let best_only = BgpRibQuestion::new()
            .with_nodes(vec!["r1".to_string()])
            .with_prefix(target)
            .with_include_backup(false)
            .execute(&dp);
        assert_eq!(best_only.len(), 1);
    }

    #[test]
    fn test_route_policies_evaluates_permit_mutations_and_deny() {
        let mut r1 = cfg("r1");
        r1.policy_mut().prefix_lists.insert(
            "ALLOWED".to_string(),
            PrefixList {
                name: "ALLOWED".to_string(),
                entries: vec![PrefixListEntry {
                    sequence: Some(10),
                    action: AclAction::Permit,
                    prefix: ip_pfx("198.51.100.0/24"),
                    min_prefix_len: None,
                    max_prefix_len: Some(28),
                }],
            },
        );
        let mut stmt = RoutePolicyStatement::new(RoutePolicyAction::Permit);
        stmt.sequence = Some(10);
        stmt.match_prefix_lists = vec!["ALLOWED".to_string()];
        stmt.set_local_preference = Some(250);
        stmt.set_communities = vec!["65001:100".to_string()];
        stmt.set_tag = Some(77);
        r1.policy_mut().route_policies.insert(
            "INBOUND".to_string(),
            RoutePolicy {
                name: "INBOUND".to_string(),
                statements: vec![stmt],
            },
        );
        let snap = NetworkSnapshot::new().with_device("r1", NeutralDeviceConfig::from_model(r1));

        let res_permit =
            TestRoutePoliciesQuestion::new(RoutePolicyContext::new(ip_pfx("198.51.100.0/25")))
                .with_nodes(vec!["r1".to_string()])
                .with_policies(vec!["INBOUND".to_string()])
                .with_direction(RoutePolicyDirection::In)
                .execute(&snap);
        assert_eq!(res_permit.len(), 1);
        assert_eq!(
            res_permit.rows()[0].get("action"),
            Some(&AnswerValue::from("PERMIT"))
        );
        assert_eq!(
            res_permit.rows()[0].get("output_local_preference"),
            Some(&AnswerValue::Int(250))
        );
        assert_eq!(
            res_permit.rows()[0].get("output_tag"),
            Some(&AnswerValue::Int(77))
        );

        let res_deny =
            TestRoutePoliciesQuestion::new(RoutePolicyContext::new(ip_pfx("203.0.113.0/24")))
                .with_direction(RoutePolicyDirection::Out)
                .execute(&snap);
        assert_eq!(res_deny.len(), 1);
        assert_eq!(
            res_deny.rows()[0].get("action"),
            Some(&AnswerValue::from("DENY"))
        );
        assert_eq!(
            res_deny.rows()[0].get("output_local_preference"),
            Some(&AnswerValue::Null)
        );
    }

    #[test]
    fn packed_lpm_and_differential_routes_handle_v6_ecmp_changed_and_vrf_only() {
        let mut r1_base = cfg("r1");
        add_v4_iface(&mut r1_base, "Ethernet1", "192.0.2.1/30")
            .l3_mut()
            .ipv6_addresses
            .push("2001:db8:1::1/64".parse().expect("v6"));
        add_v4_iface(&mut r1_base, "Ethernet2", "192.0.2.5/30");
        push_static_ip(&mut r1_base, "0.0.0.0/0", "192.0.2.2");
        push_static_ip(&mut r1_base, "10.50.0.0/16", "192.0.2.2");
        r1_base.routing_mut().static_routes.push(static_route(
            "2001:db8:dead::/48",
            StaticRouteNextHop::Ip {
                address: "2001:db8:1::2".parse().expect("v6 nh"),
            },
        ));

        let mut r1_cand = r1_base.clone();
        // Add second ECMP static next-hop for 10.50.0.0/16 (changes route).
        push_static_ip(&mut r1_cand, "10.50.0.0/16", "192.0.2.6");
        // Add more specific IPv6 /64 route.
        r1_cand.routing_mut().static_routes.push(static_route(
            "2001:db8:dead:beef::/64",
            StaticRouteNextHop::Discard,
        ));
        // Add a brand new VRF only in candidate.
        r1_cand.vrfs.insert(
            "CUST_A".to_string(),
            hier_config_ir::VrfConfig::new("CUST_A"),
        );
        let mut vrf_sr = static_route("172.16.99.0/24", StaticRouteNextHop::Discard);
        vrf_sr.vrf = "CUST_A".to_string();
        r1_cand.routing_mut().static_routes.push(vrf_sr);

        let base_dp = Dataplane::from_snapshot(
            &NetworkSnapshot::new().with_device("r1", NeutralDeviceConfig::from_model(r1_base)),
        );
        let cand_dp = Dataplane::from_snapshot(
            &NetworkSnapshot::new().with_device("r1", NeutralDeviceConfig::from_model(r1_cand)),
        );

        // 1. IPv4 ECMP LPM returns both next-hops without unpacking VrfRib.
        let ecmp_lpm = LpmRoutesQuestion::new(v4_ip("10.50.1.1")).execute(&cand_dp);
        assert_eq!(ecmp_lpm.len(), 2);
        assert!(
            ecmp_lpm
                .rows()
                .iter()
                .all(|r| { r.get("network") == Some(&AnswerValue::from("10.50.0.0/16")) })
        );

        // 2. IPv4 default-route fallback LPM.
        let default_lpm = LpmRoutesQuestion::new(v4_ip("198.51.100.99")).execute(&cand_dp);
        assert_eq!(default_lpm.len(), 1);
        assert_eq!(
            default_lpm.rows()[0].get("network"),
            Some(&AnswerValue::from("0.0.0.0/0"))
        );

        // 3. IPv6 longest-prefix match prefers /64 over /48.
        let v6_lpm =
            LpmRoutesQuestion::new("2001:db8:dead:beef::42".parse().expect("v6")).execute(&cand_dp);
        assert_eq!(v6_lpm.len(), 1);
        assert_eq!(
            v6_lpm.rows()[0].get("network"),
            Some(&AnswerValue::from("2001:db8:dead:beef::/64"))
        );
        assert_eq!(
            v6_lpm.rows()[0].get("next_hop_type"),
            Some(&AnswerValue::from("discard"))
        );

        // 4. DifferentialRoutesQuestion detects ECMP addition, IPv6 /64 addition, and CUST_A VRF-only route.
        let diff = DifferentialRoutesQuestion::new().execute(&cand_dp, &base_dp);
        assert_eq!(diff.len(), 3, "expected 3 diff rows, got {:?}", diff.rows());
        assert!(diff.rows().iter().any(|r| {
            r.get("vrf") == Some(&AnswerValue::from("CUST_A"))
                && r.get("network") == Some(&AnswerValue::from("172.16.99.0/24"))
                && r.get("entry_presence") == Some(&AnswerValue::from("Only in Snapshot"))
        }));
        assert!(diff.rows().iter().any(|r| {
            r.get("network") == Some(&AnswerValue::from("2001:db8:dead:beef::/64"))
                && r.get("entry_presence") == Some(&AnswerValue::from("Only in Snapshot"))
        }));
        assert!(diff.rows().iter().any(|r| {
            r.get("network") == Some(&AnswerValue::from("10.50.0.0/16"))
                && r.get("entry_presence") == Some(&AnswerValue::from("Only in Snapshot"))
        }));

        // 5. Reverse diff reports CUST_A VRF route as Only in Reference.
        let rev_vrf = DifferentialRoutesQuestion::new()
            .with_vrfs(vec!["CUST_A".to_string()])
            .execute(&base_dp, &cand_dp);
        assert_eq!(rev_vrf.len(), 1);
        assert_eq!(
            rev_vrf.rows()[0].get("entry_presence"),
            Some(&AnswerValue::from("Only in Reference"))
        );
    }
}
