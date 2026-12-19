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

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use hier_config_dataplane::{
    BgpRoute, CompactNextHop, Dataplane, PackedVrfRib, RibNextHop, RibRoute, RouteArena,
    RouteProtocol,
};
use hier_config_ir::{
    BgpOrigin, FhrpProtocol, IpPrefix, RoutePolicyContext, evaluate_route_policy_full,
};
use hier_config_topology::{NetworkSnapshot, NodeInterface, SynthesizedTopology};
use serde::{Deserialize, Serialize};

use crate::answer::{AnswerColumn, AnswerColumnType, AnswerRow, AnswerTable, AnswerValue};

const fn route_protocol_name(protocol: RouteProtocol) -> &'static str {
    match protocol {
        RouteProtocol::Connected => "connected",
        RouteProtocol::Static => "static",
        RouteProtocol::Ospf => "ospf",
        RouteProtocol::OspfInterArea => "ospf_inter_area",
        RouteProtocol::OspfE1 => "ospf_e1",
        RouteProtocol::OspfE2 => "ospf_e2",
        RouteProtocol::IsisL1 => "isis_l1",
        RouteProtocol::IsisL2 => "isis_l2",
        RouteProtocol::EigrpInternal => "eigrp_internal",
        RouteProtocol::EigrpExternal => "eigrp_external",
        RouteProtocol::Rip => "rip",
        RouteProtocol::Ebgp => "ebgp",
        RouteProtocol::Ibgp => "ibgp",
        RouteProtocol::EvpnType5 => "evpn_type5",
    }
}

const fn bgp_origin_name(origin: BgpOrigin) -> &'static str {
    match origin {
        BgpOrigin::Igp => "igp",
        BgpOrigin::Egp => "egp",
        BgpOrigin::Incomplete => "incomplete",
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

fn lookup_interface_mask(snapshot: &NetworkSnapshot, ep: &NodeInterface, ip: IpAddr) -> u8 {
    if let Some(iface) = snapshot.interface(ep) {
        match ip {
            IpAddr::V4(v4) => {
                if let Some(p) = iface.ipv4_addresses().iter().find(|p| p.addr() == v4) {
                    return p.prefix_len();
                }
            }
            IpAddr::V6(v6) => {
                if let Some(p) = iface.ipv6_addresses().iter().find(|p| p.addr() == v6) {
                    return p.prefix_len();
                }
            }
        }
    }
    if let Some(host) = snapshot.host(&ep.node) {
        match ip {
            IpAddr::V4(v4) => {
                if let Some(p) = host.ipv4_addresses.iter().find(|p| p.addr() == v4) {
                    return p.prefix_len();
                }
            }
            IpAddr::V6(v6) => {
                if let Some(p) = host.ipv6_addresses.iter().find(|p| p.addr() == v6) {
                    return p.prefix_len();
                }
            }
        }
    }
    match ip {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    }
}

// ---------------------------------------------------------------------------
// IpOwnersQuestion
// ---------------------------------------------------------------------------

/// Batfish-analogous `ipOwners` question reporting active IP ownership across
/// device interfaces, end-hosts, and elected VRRP/HSRP virtual IP owners.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IpOwnersQuestion {
    /// Optional device/host name filter (empty inspects all nodes).
    pub nodes: Vec<String>,
    /// Optional VRF name filter (empty inspects all VRFs).
    pub vrfs: Vec<String>,
    /// When `true`, only returns IP addresses owned by more than one active endpoint.
    pub duplicates_only: bool,
}

impl IpOwnersQuestion {
    /// Creates a new [`IpOwnersQuestion`] inspecting all nodes and VRFs.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Restricts results to the specified node names.
    #[must_use]
    pub fn with_nodes(mut self, nodes: Vec<String>) -> Self {
        self.nodes = nodes;
        self
    }

    /// Restricts results to the specified VRF names.
    #[must_use]
    pub fn with_vrfs(mut self, vrfs: Vec<String>) -> Self {
        self.vrfs = vrfs;
        self
    }

    /// Restricts results to IP addresses owned by more than one active endpoint.
    #[must_use]
    pub const fn with_duplicates_only(mut self, duplicates_only: bool) -> Self {
        self.duplicates_only = duplicates_only;
        self
    }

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
        let columns = vec![
            AnswerColumn::new("node", AnswerColumnType::String),
            AnswerColumn::new("vrf", AnswerColumnType::String),
            AnswerColumn::new("interface", AnswerColumnType::String),
            AnswerColumn::new("ip", AnswerColumnType::String),
            AnswerColumn::new("mask", AnswerColumnType::Integer),
            AnswerColumn::new("active", AnswerColumnType::Boolean),
            AnswerColumn::new("fhrp_protocol", AnswerColumnType::String),
        ];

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
            if !self.vrfs.is_empty() && !self.vrfs.iter().any(|v| v == vrf) {
                continue;
            }
            for (&ip, endpoints) in ip_map {
                if self.duplicates_only && endpoints.len() < 2 {
                    continue;
                }
                for ep in endpoints {
                    if !self.nodes.is_empty() && !self.nodes.iter().any(|n| n == &ep.node) {
                        continue;
                    }
                    let mask = lookup_interface_mask(snapshot, ep, ip);
                    let fhrp = fhrp_lookup
                        .get(&(vrf.clone(), ip, ep.node.clone(), ep.interface.clone()))
                        .map(|p| fhrp_protocol_name(*p));
                    rows.push(
                        AnswerRow::new()
                            .with_value("node", ep.node.as_str())
                            .with_value("vrf", vrf.as_str())
                            .with_value("interface", ep.interface.as_str())
                            .with_value("ip", ip.to_string())
                            .with_value("mask", i64::from(mask))
                            .with_value("active", true)
                            .with_value("fhrp_protocol", fhrp),
                    );
                }
            }
        }

        rows.sort_by(|a, b| ip_owner_sort_key(a).cmp(&ip_owner_sort_key(b)));

        AnswerTable::new("ip_owners", columns).with_rows(rows)
    }
}

fn ip_owner_sort_key(r: &AnswerRow) -> (&str, &str, &str, &str) {
    (
        r.get("node")
            .and_then(AnswerValue::as_str)
            .unwrap_or_default(),
        r.get("vrf")
            .and_then(AnswerValue::as_str)
            .unwrap_or_default(),
        r.get("interface")
            .and_then(AnswerValue::as_str)
            .unwrap_or_default(),
        r.get("ip")
            .and_then(AnswerValue::as_str)
            .unwrap_or_default(),
    )
}

// ---------------------------------------------------------------------------
// UniqueIpAssignmentsQuestion
// ---------------------------------------------------------------------------

/// Batfish-analogous `uniqueIpAssignments` question identifying IP addresses
/// assigned to more than one active `(node, interface)` endpoint.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UniqueIpAssignmentsQuestion {
    /// Optional VRF filter (empty inspects all VRFs).
    pub vrfs: Vec<String>,
    /// Optional IP address filter (empty inspects all IPs).
    pub ips: Vec<IpAddr>,
}

impl UniqueIpAssignmentsQuestion {
    /// Creates a new [`UniqueIpAssignmentsQuestion`] inspecting all VRFs and IPs.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Restricts inspection to the specified VRFs.
    #[must_use]
    pub fn with_vrfs(mut self, vrfs: Vec<String>) -> Self {
        self.vrfs = vrfs;
        self
    }

    /// Restricts inspection to the specified IP addresses.
    #[must_use]
    pub fn with_ips(mut self, ips: Vec<IpAddr>) -> Self {
        self.ips = ips;
        self
    }

    /// Executes the `uniqueIpAssignments` query over `dataplane`.
    #[must_use]
    pub fn execute(&self, dataplane: &Dataplane) -> AnswerTable {
        self.execute_topology(dataplane.topology())
    }

    /// Executes the `uniqueIpAssignments` query directly against `topology`.
    #[must_use]
    pub fn execute_topology(&self, topology: &SynthesizedTopology) -> AnswerTable {
        let columns = vec![
            AnswerColumn::new("ip", AnswerColumnType::String),
            AnswerColumn::new("vrf", AnswerColumnType::String),
            AnswerColumn::new("owners", AnswerColumnType::List),
            AnswerColumn::new("owner_count", AnswerColumnType::Integer),
        ];

        // Aggregate owners per IP across matching VRFs so duplicate assignments
        // are reported cleanly in Batfish `duplicateIps` order.
        let mut by_ip_vrf: BTreeMap<(IpAddr, String), Vec<String>> = BTreeMap::new();
        for (vrf, ip_map) in &topology.ip_owners.owners {
            if !self.vrfs.is_empty() && !self.vrfs.iter().any(|v| v == vrf) {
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

        let mut rows = Vec::with_capacity(by_ip_vrf.len());
        for ((ip, vrf), owners) in by_ip_vrf {
            let count = i64::try_from(owners.len()).unwrap_or(i64::MAX);
            let owner_vals: Vec<AnswerValue> =
                owners.into_iter().map(AnswerValue::String).collect();
            rows.push(
                AnswerRow::new()
                    .with_value("ip", ip.to_string())
                    .with_value("vrf", vrf)
                    .with_value("owners", AnswerValue::List(owner_vals))
                    .with_value("owner_count", count),
            );
        }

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

    /// Restricts lookup to the specified node names.
    #[must_use]
    pub fn with_nodes(mut self, nodes: Vec<String>) -> Self {
        self.nodes = nodes;
        self
    }

    /// Restricts lookup to the specified VRF names.
    #[must_use]
    pub fn with_vrfs(mut self, vrfs: Vec<String>) -> Self {
        self.vrfs = vrfs;
        self
    }

    /// Executes the longest-prefix-match lookup over `dataplane`.
    #[must_use]
    pub fn execute(&self, dataplane: &Dataplane) -> AnswerTable {
        let columns = vec![
            AnswerColumn::new("node", AnswerColumnType::String),
            AnswerColumn::new("vrf", AnswerColumnType::String),
            AnswerColumn::new("ip", AnswerColumnType::String),
            AnswerColumn::new("network", AnswerColumnType::String),
            AnswerColumn::new("protocol", AnswerColumnType::String),
            AnswerColumn::new("next_hop_type", AnswerColumnType::String),
            AnswerColumn::new("next_hop_ip", AnswerColumnType::String),
            AnswerColumn::new("next_hop_interface", AnswerColumnType::String),
            AnswerColumn::new("admin_distance", AnswerColumnType::Integer),
            AnswerColumn::new("metric", AnswerColumnType::Integer),
        ];

        let arena = dataplane.route_arena();
        let mut rows = Vec::new();
        for (node, vrf_map) in dataplane.packed_ribs() {
            if !self.nodes.is_empty() && !self.nodes.iter().any(|n| n == node) {
                continue;
            }
            for (vrf, packed_rib) in vrf_map {
                if !self.vrfs.is_empty() && !self.vrfs.iter().any(|v| v == vrf) {
                    continue;
                }
                let rib = packed_rib.to_vrf_rib(arena);
                let Some((prefix, matched_routes)) = rib.longest_prefix_match(self.ip) else {
                    continue;
                };
                for route in matched_routes {
                    let (nh_type, nh_ip, nh_iface) = next_hop_parts(&route.next_hop);
                    rows.push(
                        AnswerRow::new()
                            .with_value("node", node.as_str())
                            .with_value("vrf", vrf.as_str())
                            .with_value("ip", self.ip.to_string())
                            .with_value("network", prefix.to_string())
                            .with_value("protocol", route_protocol_name(route.protocol))
                            .with_value("next_hop_type", nh_type)
                            .with_value("next_hop_ip", nh_ip)
                            .with_value("next_hop_interface", nh_iface)
                            .with_value("admin_distance", i64::from(route.admin_distance))
                            .with_value("metric", i64::from(route.metric)),
                    );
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

impl BgpRibQuestion {
    /// Creates a new [`BgpRibQuestion`] returning both best and backup BGP routes.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Restricts results to the specified device names.
    #[must_use]
    pub fn with_nodes(mut self, nodes: Vec<String>) -> Self {
        self.nodes = nodes;
        self
    }

    /// Restricts results to the specified VRF names.
    #[must_use]
    pub fn with_vrfs(mut self, vrfs: Vec<String>) -> Self {
        self.vrfs = vrfs;
        self
    }

    /// Restricts results to a single canonical prefix.
    #[must_use]
    pub const fn with_prefix(mut self, prefix: IpPrefix) -> Self {
        self.prefix = Some(prefix);
        self
    }

    /// Controls whether non-best backup BGP routes are included in the output.
    #[must_use]
    pub const fn with_include_backup(mut self, include_backup: bool) -> Self {
        self.include_backup = include_backup;
        self
    }

    /// Executes the `bgpRib` query over `dataplane`.
    #[must_use]
    pub fn execute(&self, dataplane: &Dataplane) -> AnswerTable {
        let columns = vec![
            AnswerColumn::new("node", AnswerColumnType::String),
            AnswerColumn::new("vrf", AnswerColumnType::String),
            AnswerColumn::new("network", AnswerColumnType::String),
            AnswerColumn::new("status", AnswerColumnType::String),
            AnswerColumn::new("best_path", AnswerColumnType::Boolean),
            AnswerColumn::new("protocol", AnswerColumnType::String),
            AnswerColumn::new("next_hop_ip", AnswerColumnType::String),
            AnswerColumn::new("weight", AnswerColumnType::Integer),
            AnswerColumn::new("local_preference", AnswerColumnType::Integer),
            AnswerColumn::new("as_path", AnswerColumnType::List),
            AnswerColumn::new("origin_type", AnswerColumnType::String),
            AnswerColumn::new("med", AnswerColumnType::Integer),
            AnswerColumn::new("communities", AnswerColumnType::List),
            AnswerColumn::new("tag", AnswerColumnType::Integer),
            AnswerColumn::new("originator_id", AnswerColumnType::String),
            AnswerColumn::new("peer_ip", AnswerColumnType::String),
        ];

        let mut rows = Vec::new();
        for (node, vrf_tables) in dataplane.packed_bgp_loc_ribs() {
            if !self.nodes.is_empty() && !self.nodes.iter().any(|n| n == node) {
                continue;
            }
            for vrf in vrf_tables.keys() {
                if !self.vrfs.is_empty() && !self.vrfs.iter().any(|fv| fv == vrf) {
                    continue;
                }
                self.collect_vrf_rows(dataplane, node, vrf, &mut rows);
            }
        }

        AnswerTable::new("bgp_rib", columns).with_rows(rows)
    }

    fn collect_vrf_rows(
        &self,
        dataplane: &Dataplane,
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
        let mut rid_cache: Vec<(std::net::Ipv4Addr, String)> = Vec::new();

        if let Some(filter_prefix) = self.prefix {
            emit_bgp_prefix_rows(
                node,
                vrf,
                filter_prefix,
                loc_map,
                best_map,
                backup_map,
                &mut ip_cache,
                &mut rid_cache,
                rows,
            );
            return;
        }

        let same_keys = best_map.is_none_or(|m| m.len() == loc_map.len())
            && backup_map.is_none_or(|m| m.len() == loc_map.len());
        if same_keys {
            for &prefix in loc_map.keys() {
                emit_bgp_prefix_rows(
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
            emit_bgp_prefix_rows(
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
        }
    }
}

fn cached_ip_str(cache: &mut Vec<(IpAddr, String)>, ip: IpAddr) -> String {
    if let Some((_, s)) = cache.iter().find(|(k, _)| *k == ip) {
        return s.clone();
    }
    let s = ip.to_string();
    if cache.len() < 32 {
        cache.push((ip, s.clone()));
    }
    s
}

fn cached_rid_str(
    cache: &mut Vec<(std::net::Ipv4Addr, String)>,
    rid: std::net::Ipv4Addr,
) -> String {
    if let Some((_, s)) = cache.iter().find(|(k, _)| *k == rid) {
        return s.clone();
    }
    let s = rid.to_string();
    if cache.len() < 32 {
        cache.push((rid, s.clone()));
    }
    s
}

#[allow(clippy::too_many_arguments)]
fn emit_bgp_prefix_rows(
    node: &str,
    vrf: &str,
    prefix: IpPrefix,
    loc_map: &BTreeMap<IpPrefix, BgpRoute>,
    best_map: Option<&BTreeMap<IpPrefix, Vec<BgpRoute>>>,
    backup_map: Option<&BTreeMap<IpPrefix, Vec<BgpRoute>>>,
    ip_cache: &mut Vec<(IpAddr, String)>,
    rid_cache: &mut Vec<(std::net::Ipv4Addr, String)>,
    rows: &mut Vec<AnswerRow>,
) {
    let single_best = loc_map.get(&prefix);
    let mp_slice = best_map.and_then(|m| m.get(&prefix)).map(Vec::as_slice);
    let backup_slice = backup_map.and_then(|m| m.get(&prefix)).map(Vec::as_slice);
    if mp_slice.is_none() && single_best.is_none() && backup_slice.is_none() {
        return;
    }
    let network = prefix.to_string();

    if let Some(mp) = mp_slice {
        let best_idx = single_best
            .and_then(|best| mp.iter().position(|r| r == best))
            .unwrap_or(0);
        for (idx, route) in mp.iter().enumerate() {
            rows.push(bgp_route_row(
                node,
                vrf,
                &network,
                route,
                "BEST",
                idx == best_idx,
                ip_cache,
                rid_cache,
            ));
        }
        if let Some(candidates) = backup_slice {
            for cand in candidates {
                if !mp.contains(cand) {
                    rows.push(bgp_route_row(
                        node, vrf, &network, cand, "BACKUP", false, ip_cache, rid_cache,
                    ));
                }
            }
        }
    } else if let Some(best) = single_best {
        rows.push(bgp_route_row(
            node, vrf, &network, best, "BEST", true, ip_cache, rid_cache,
        ));
        if let Some(candidates) = backup_slice {
            for cand in candidates {
                if cand != best {
                    rows.push(bgp_route_row(
                        node, vrf, &network, cand, "BACKUP", false, ip_cache, rid_cache,
                    ));
                }
            }
        }
    } else if let Some(candidates) = backup_slice {
        for cand in candidates {
            rows.push(bgp_route_row(
                node, vrf, &network, cand, "BACKUP", false, ip_cache, rid_cache,
            ));
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn bgp_route_row(
    node: &str,
    vrf: &str,
    network: &str,
    route: &BgpRoute,
    status: &str,
    best_path: bool,
    ip_cache: &mut Vec<(IpAddr, String)>,
    rid_cache: &mut Vec<(std::net::Ipv4Addr, String)>,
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
    let communities: Vec<AnswerValue> = route
        .communities
        .iter()
        .cloned()
        .map(AnswerValue::String)
        .collect();

    AnswerRow::new()
        .with_value("node", node)
        .with_value("vrf", vrf)
        .with_value("network", network)
        .with_value("status", status)
        .with_value("best_path", best_path)
        .with_value("protocol", proto)
        .with_value("next_hop_ip", cached_ip_str(ip_cache, route.next_hop))
        .with_value("weight", i64::from(route.weight))
        .with_value("local_preference", i64::from(route.local_preference))
        .with_value("as_path", AnswerValue::List(as_path_vals))
        .with_value("origin_type", bgp_origin_name(route.origin))
        .with_value("med", i64::from(route.med))
        .with_value("communities", AnswerValue::List(communities))
        .with_value("tag", route.tag.map(i64::from))
        .with_value(
            "originator_id",
            cached_rid_str(rid_cache, route.origin_router_id),
        )
        .with_value("peer_ip", cached_ip_str(ip_cache, route.peer_ip))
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

    /// Restricts evaluation to the specified device names.
    #[must_use]
    pub fn with_nodes(mut self, nodes: Vec<String>) -> Self {
        self.nodes = nodes;
        self
    }

    /// Restricts evaluation to the specified route-policy names.
    #[must_use]
    pub fn with_policies(mut self, policies: Vec<String>) -> Self {
        self.policies = policies;
        self
    }

    /// Sets the evaluation direction (`IN` or `OUT`).
    #[must_use]
    pub const fn with_direction(mut self, direction: RoutePolicyDirection) -> Self {
        self.direction = direction;
        self
    }

    /// Evaluates matching route policies across `snapshot` and returns an [`AnswerTable`].
    #[must_use]
    pub fn execute(&self, snapshot: &NetworkSnapshot) -> AnswerTable {
        let columns = vec![
            AnswerColumn::new("node", AnswerColumnType::String),
            AnswerColumn::new("policy_name", AnswerColumnType::String),
            AnswerColumn::new("direction", AnswerColumnType::String),
            AnswerColumn::new("input_prefix", AnswerColumnType::String),
            AnswerColumn::new("action", AnswerColumnType::String),
            AnswerColumn::new("output_local_preference", AnswerColumnType::Integer),
            AnswerColumn::new("output_metric", AnswerColumnType::Integer),
            AnswerColumn::new("output_as_path", AnswerColumnType::List),
            AnswerColumn::new("output_communities", AnswerColumnType::List),
            AnswerColumn::new("output_next_hop", AnswerColumnType::String),
            AnswerColumn::new("output_origin", AnswerColumnType::String),
            AnswerColumn::new("output_tag", AnswerColumnType::Integer),
        ];

        let mut rows = Vec::new();
        for (node, device) in snapshot.devices() {
            if !self.nodes.is_empty() && !self.nodes.iter().any(|n| n == node) {
                continue;
            }
            let model = &device.neutral;
            for (policy_name, policy) in &model.policy.route_policies {
                if !self.policies.is_empty() && !self.policies.iter().any(|p| p == policy_name) {
                    continue;
                }
                let mut ctx = self.input_route.clone();
                let permitted = evaluate_route_policy_full(
                    policy,
                    &mut ctx,
                    &model.policy.prefix_lists,
                    &model.policy.community_lists,
                    &model.policy.as_path_lists,
                    model.ipv4_acls_or_empty(),
                    &model.policy.route_policies,
                );
                let action = if permitted { "PERMIT" } else { "DENY" };
                let as_path_vals: Vec<AnswerValue> = ctx
                    .as_path
                    .iter()
                    .map(|&asn| AnswerValue::Int(i64::from(asn)))
                    .collect();

                rows.push(
                    AnswerRow::new()
                        .with_value("node", node.as_str())
                        .with_value("policy_name", policy_name.as_str())
                        .with_value("direction", self.direction.as_str())
                        .with_value("input_prefix", self.input_route.prefix.to_string())
                        .with_value("action", action)
                        .with_value(
                            "output_local_preference",
                            permitted.then_some(i64::from(ctx.local_preference)),
                        )
                        .with_value("output_metric", permitted.then_some(i64::from(ctx.metric)))
                        .with_value(
                            "output_as_path",
                            if permitted {
                                AnswerValue::List(as_path_vals)
                            } else {
                                AnswerValue::Null
                            },
                        )
                        .with_value(
                            "output_communities",
                            if permitted {
                                AnswerValue::List(
                                    ctx.communities
                                        .iter()
                                        .cloned()
                                        .map(AnswerValue::String)
                                        .collect(),
                                )
                            } else {
                                AnswerValue::Null
                            },
                        )
                        .with_value(
                            "output_next_hop",
                            permitted
                                .then(|| ctx.next_hop.map(|ip| ip.to_string()))
                                .flatten(),
                        )
                        .with_value(
                            "output_origin",
                            permitted
                                .then(|| ctx.origin.map(|o| bgp_origin_name(o).to_string()))
                                .flatten(),
                        )
                        .with_value(
                            "output_tag",
                            permitted.then(|| ctx.tag.map(i64::from)).flatten(),
                        ),
                );
            }
        }

        AnswerTable::new("test_route_policies", columns).with_rows(rows)
    }
}

// ---------------------------------------------------------------------------
// DifferentialRoutesQuestion
// ---------------------------------------------------------------------------

/// Batfish-analogous `routes differential=true` question comparing main RIB
/// routes between a candidate snapshot [`Dataplane`] and a reference [`Dataplane`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DifferentialRoutesQuestion {
    /// Optional device/host name filter (empty inspects all nodes).
    pub nodes: Vec<String>,
    /// Optional VRF name filter (empty inspects all VRFs).
    pub vrfs: Vec<String>,
    /// Optional protocol filter (empty inspects all protocols).
    pub protocols: Vec<RouteProtocol>,
    /// Optional prefix filter.
    pub prefix: Option<IpPrefix>,
}

impl DifferentialRoutesQuestion {
    /// Creates a new [`DifferentialRoutesQuestion`] comparing all nodes, VRFs, and protocols.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Restricts comparison to the specified node names.
    #[must_use]
    pub fn with_nodes(mut self, nodes: Vec<String>) -> Self {
        self.nodes = nodes;
        self
    }

    /// Restricts comparison to the specified VRF names.
    #[must_use]
    pub fn with_vrfs(mut self, vrfs: Vec<String>) -> Self {
        self.vrfs = vrfs;
        self
    }

    /// Restricts comparison to the specified route protocols.
    #[must_use]
    pub fn with_protocols(mut self, protocols: Vec<RouteProtocol>) -> Self {
        self.protocols = protocols;
        self
    }

    /// Restricts comparison to a single canonical prefix.
    #[must_use]
    pub const fn with_prefix(mut self, prefix: IpPrefix) -> Self {
        self.prefix = Some(prefix);
        self
    }

    /// Compares `snapshot_dp` (candidate/current) against `reference_dp` (baseline)
    /// and returns a deterministic [`AnswerTable`] containing only added, removed,
    /// or changed routes.
    #[must_use]
    pub fn execute(&self, snapshot_dp: &Dataplane, reference_dp: &Dataplane) -> AnswerTable {
        let columns = vec![
            AnswerColumn::new("node", AnswerColumnType::String),
            AnswerColumn::new("vrf", AnswerColumnType::String),
            AnswerColumn::new("network", AnswerColumnType::String),
            AnswerColumn::new("entry_presence", AnswerColumnType::String),
            AnswerColumn::new("snapshot_protocol", AnswerColumnType::String),
            AnswerColumn::new("reference_protocol", AnswerColumnType::String),
            AnswerColumn::new("snapshot_next_hop_type", AnswerColumnType::String),
            AnswerColumn::new("snapshot_next_hop_ip", AnswerColumnType::String),
            AnswerColumn::new("snapshot_next_hop_interface", AnswerColumnType::String),
            AnswerColumn::new("reference_next_hop_type", AnswerColumnType::String),
            AnswerColumn::new("reference_next_hop_ip", AnswerColumnType::String),
            AnswerColumn::new("reference_next_hop_interface", AnswerColumnType::String),
            AnswerColumn::new("snapshot_metric", AnswerColumnType::Integer),
            AnswerColumn::new("reference_metric", AnswerColumnType::Integer),
            AnswerColumn::new("snapshot_admin_distance", AnswerColumnType::Integer),
            AnswerColumn::new("reference_admin_distance", AnswerColumnType::Integer),
            AnswerColumn::new("snapshot_tag", AnswerColumnType::Integer),
            AnswerColumn::new("reference_tag", AnswerColumnType::Integer),
        ];

        let snap_arena = snapshot_dp.route_arena().as_ref();
        let ref_arena = reference_dp.route_arena().as_ref();
        let mut equal_shared_pairs: BTreeSet<(usize, usize)> = BTreeSet::new();
        let mut rows = Vec::new();

        let mut snap_nodes = snapshot_dp.packed_ribs().iter().peekable();
        let mut ref_nodes = reference_dp.packed_ribs().iter().peekable();
        loop {
            let next_node = match (snap_nodes.peek(), ref_nodes.peek()) {
                (Some(&(sn, _)), Some(&(rn, _))) => match sn.cmp(rn) {
                    Ordering::Less => {
                        let (n, sv) = snap_nodes.next().unwrap_or_else(|| unreachable!());
                        (n.as_str(), Some(sv), None)
                    }
                    Ordering::Greater => {
                        let (n, rv) = ref_nodes.next().unwrap_or_else(|| unreachable!());
                        (n.as_str(), None, Some(rv))
                    }
                    Ordering::Equal => {
                        let (n, sv) = snap_nodes.next().unwrap_or_else(|| unreachable!());
                        let (_, rv) = ref_nodes.next().unwrap_or_else(|| unreachable!());
                        (n.as_str(), Some(sv), Some(rv))
                    }
                },
                (Some(_), None) => {
                    let (n, sv) = snap_nodes.next().unwrap_or_else(|| unreachable!());
                    (n.as_str(), Some(sv), None)
                }
                (None, Some(_)) => {
                    let (n, rv) = ref_nodes.next().unwrap_or_else(|| unreachable!());
                    (n.as_str(), None, Some(rv))
                }
                (None, None) => break,
            };

            let (node, snap_vrfs_opt, ref_vrfs_opt) = next_node;
            if !self.nodes.is_empty() && !self.nodes.iter().any(|n| n == node) {
                continue;
            }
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
        let mut snap_vrfs = snap_vrfs_opt.unwrap_or(&empty).iter().peekable();
        let mut ref_vrfs = ref_vrfs_opt.unwrap_or(&empty).iter().peekable();

        loop {
            let (vrf, sp_opt, rp_opt) = match (snap_vrfs.peek(), ref_vrfs.peek()) {
                (Some(&(sv, _)), Some(&(rv, _))) => match sv.cmp(rv) {
                    Ordering::Less => {
                        let (v, sp) = snap_vrfs.next().unwrap_or_else(|| unreachable!());
                        (v.as_str(), Some(sp), None)
                    }
                    Ordering::Greater => {
                        let (v, rp) = ref_vrfs.next().unwrap_or_else(|| unreachable!());
                        (v.as_str(), None, Some(rp))
                    }
                    Ordering::Equal => {
                        let (v, sp) = snap_vrfs.next().unwrap_or_else(|| unreachable!());
                        let (_, rp) = ref_vrfs.next().unwrap_or_else(|| unreachable!());
                        (v.as_str(), Some(sp), Some(rp))
                    }
                },
                (Some(_), None) => {
                    let (v, sp) = snap_vrfs.next().unwrap_or_else(|| unreachable!());
                    (v.as_str(), Some(sp), None)
                }
                (None, Some(_)) => {
                    let (v, rp) = ref_vrfs.next().unwrap_or_else(|| unreachable!());
                    (v.as_str(), None, Some(rp))
                }
                (None, None) => break,
            };

            if !self.vrfs.is_empty() && !self.vrfs.iter().any(|fv| fv == vrf) {
                continue;
            }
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
                let snap_rib = sp.to_vrf_rib(snap_arena);
                let ref_rib = rp.to_vrf_rib(ref_arena);
                let mut si = snap_rib.routes().iter().peekable();
                let mut ri = ref_rib.routes().iter().peekable();
                loop {
                    let (prefix, sr_slice, rr_slice) = match (si.peek(), ri.peek()) {
                        (Some(&(&sp_pfx, _)), Some(&(&rp_pfx, _))) => match sp_pfx.cmp(&rp_pfx) {
                            Ordering::Less => {
                                let (&p, sr) = si.next().unwrap_or_else(|| unreachable!());
                                (p, sr.as_slice(), &[][..])
                            }
                            Ordering::Greater => {
                                let (&p, rr) = ri.next().unwrap_or_else(|| unreachable!());
                                (p, &[][..], rr.as_slice())
                            }
                            Ordering::Equal => {
                                let (&p, sr) = si.next().unwrap_or_else(|| unreachable!());
                                let (_, rr) = ri.next().unwrap_or_else(|| unreachable!());
                                (p, sr.as_slice(), rr.as_slice())
                            }
                        },
                        (Some(_), None) => {
                            let (&p, sr) = si.next().unwrap_or_else(|| unreachable!());
                            (p, sr.as_slice(), &[][..])
                        }
                        (None, Some(_)) => {
                            let (&p, rr) = ri.next().unwrap_or_else(|| unreachable!());
                            (p, &[][..], rr.as_slice())
                        }
                        (None, None) => break,
                    };
                    emit_diff_prefix_routes(
                        node,
                        vrf,
                        prefix,
                        sr_slice,
                        rr_slice,
                        &self.protocols,
                        rows,
                    );
                }
            }
            (Some(sp), None) => {
                let snap_rib = sp.to_vrf_rib(snap_arena);
                for (&prefix, sr) in snap_rib.routes() {
                    emit_diff_prefix_routes(node, vrf, prefix, sr, &[], &self.protocols, rows);
                }
            }
            (None, Some(rp)) => {
                let ref_rib = rp.to_vrf_rib(ref_arena);
                for (&prefix, rr) in ref_rib.routes() {
                    emit_diff_prefix_routes(node, vrf, prefix, &[], rr, &self.protocols, rows);
                }
            }
            (None, None) => {}
        }
    }
}

fn packed_entries_semantically_equal(
    snap: &PackedVrfRib,
    snap_arena: &RouteArena,
    reference: &PackedVrfRib,
    ref_arena: &RouteArena,
    snap_entries: &[hier_config_dataplane::PackedRibEntry],
    ref_entries: &[hier_config_dataplane::PackedRibEntry],
) -> (bool, bool) {
    if snap_entries.len() != ref_entries.len() {
        return (false, false);
    }
    let mut had_overflow = false;
    for (se, re) in snap_entries.iter().zip(ref_entries.iter()) {
        if ((se.metric_slot | re.metric_slot) & 0x8000) != 0 {
            had_overflow = true;
        }
        if se.proto_ad != re.proto_ad
            || snap.decode_metric_tag(*se) != reference.decode_metric_tag(*re)
            || snap_arena.prefixes.get(se.prefix) != ref_arena.prefixes.get(re.prefix)
            || snap_arena.next_hop_groups.get(se.nh_group)
                != ref_arena.next_hop_groups.get(re.nh_group)
        {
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
        let remote_ok = if equal_shared_pairs.contains(&pair) {
            true
        } else {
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
    for (se, re) in snap.iter().zip(reference.iter()) {
        if se.proto_ad != re.proto_ad
            || snap.decode_metric_tag(*se) != reference.decode_metric_tag(*re)
            || snap_arena.prefixes.get(se.prefix) != ref_arena.prefixes.get(re.prefix)
            || snap_arena.next_hop_groups.get(se.nh_group)
                != ref_arena.next_hop_groups.get(re.nh_group)
        {
            return false;
        }
    }
    true
}

fn unpack_packed_prefix_routes(
    packed: &PackedVrfRib,
    arena: &RouteArena,
    prefix: IpPrefix,
    protocols: &[RouteProtocol],
) -> Vec<RibRoute> {
    let entries = packed.lookup_prefix(prefix, arena);
    if entries.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    for entry in entries {
        let proto = entry.protocol();
        if !protocols.is_empty() && !protocols.contains(&proto) {
            continue;
        }
        let Some(nhs) = arena.next_hop_groups.get(entry.nh_group) else {
            continue;
        };
        let (metric, tag) = packed.decode_metric_tag(*entry);
        let ifaces = packed.ifaces();
        let neighbors = packed.neighbors();
        let next_vrfs = packed.next_vrfs();
        for &nh in nhs {
            let next_hop = match nh {
                CompactNextHop::Connected { iface } => RibNextHop::Connected {
                    interface: ifaces
                        .get(usize::from(iface.0))
                        .cloned()
                        .unwrap_or_default(),
                },
                CompactNextHop::Forward { iface, neighbor } => {
                    let interface = ifaces
                        .get(usize::from(iface.0))
                        .cloned()
                        .unwrap_or_default();
                    if neighbor.is_none() {
                        RibNextHop::Interface { interface }
                    } else if let Some(&address) = neighbors.get(usize::from(neighbor.0)) {
                        RibNextHop::InterfaceAndIp { interface, address }
                    } else {
                        RibNextHop::Interface { interface }
                    }
                }
                CompactNextHop::Ip { neighbor } => {
                    let Some(&address) = neighbors.get(usize::from(neighbor.0)) else {
                        continue;
                    };
                    RibNextHop::Ip { address }
                }
                CompactNextHop::Discard => RibNextHop::Discard,
                CompactNextHop::NextVrf { vrf } => RibNextHop::NextVrf {
                    vrf: next_vrfs
                        .get(usize::from(vrf.0))
                        .cloned()
                        .unwrap_or_default(),
                },
            };
            out.push(RibRoute {
                prefix,
                protocol: proto,
                admin_distance: entry.admin_distance(),
                metric,
                next_hop,
                tag,
            });
        }
    }
    out.sort();
    out.dedup();
    out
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
    emit_diff_ref_slices(node, vrf, prefix, &snap_filtered, &ref_filtered, rows);
}

fn emit_diff_slices(
    node: &str,
    vrf: &str,
    prefix: IpPrefix,
    snap_routes: &[RibRoute],
    ref_routes: &[RibRoute],
    rows: &mut Vec<AnswerRow>,
) {
    match (snap_routes.is_empty(), ref_routes.is_empty()) {
        (false, true) => {
            for sr in snap_routes {
                rows.push(diff_route_row(
                    node,
                    vrf,
                    prefix,
                    "Only in Snapshot",
                    Some(sr),
                    None,
                ));
            }
        }
        (true, false) => {
            for rr in ref_routes {
                rows.push(diff_route_row(
                    node,
                    vrf,
                    prefix,
                    "Only in Reference",
                    None,
                    Some(rr),
                ));
            }
        }
        (false, false) => {
            let max_len = snap_routes.len().max(ref_routes.len());
            for idx in 0..max_len {
                let sr = snap_routes.get(idx);
                let rr = ref_routes.get(idx);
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
        (true, true) => {}
    }
}

fn emit_diff_ref_slices(
    node: &str,
    vrf: &str,
    prefix: IpPrefix,
    snap_routes: &[&RibRoute],
    ref_routes: &[&RibRoute],
    rows: &mut Vec<AnswerRow>,
) {
    match (snap_routes.is_empty(), ref_routes.is_empty()) {
        (false, true) => {
            for &sr in snap_routes {
                rows.push(diff_route_row(
                    node,
                    vrf,
                    prefix,
                    "Only in Snapshot",
                    Some(sr),
                    None,
                ));
            }
        }
        (true, false) => {
            for &rr in ref_routes {
                rows.push(diff_route_row(
                    node,
                    vrf,
                    prefix,
                    "Only in Reference",
                    None,
                    Some(rr),
                ));
            }
        }
        (false, false) => {
            let max_len = snap_routes.len().max(ref_routes.len());
            for idx in 0..max_len {
                let sr = snap_routes.get(idx).copied();
                let rr = ref_routes.get(idx).copied();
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
        (true, true) => {}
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

    AnswerRow::new()
        .with_value("node", node)
        .with_value("vrf", vrf)
        .with_value("network", prefix.to_string())
        .with_value("entry_presence", presence)
        .with_value(
            "snapshot_protocol",
            snap.map(|r| route_protocol_name(r.protocol)),
        )
        .with_value(
            "reference_protocol",
            reference.map(|r| route_protocol_name(r.protocol)),
        )
        .with_value("snapshot_next_hop_type", s_nh_type)
        .with_value("snapshot_next_hop_ip", s_nh_ip)
        .with_value("snapshot_next_hop_interface", s_nh_iface)
        .with_value("reference_next_hop_type", r_nh_type)
        .with_value("reference_next_hop_ip", r_nh_ip)
        .with_value("reference_next_hop_interface", r_nh_iface)
        .with_value("snapshot_metric", snap.map(|r| i64::from(r.metric)))
        .with_value("reference_metric", reference.map(|r| i64::from(r.metric)))
        .with_value(
            "snapshot_admin_distance",
            snap.map(|r| i64::from(r.admin_distance)),
        )
        .with_value(
            "reference_admin_distance",
            reference.map(|r| i64::from(r.admin_distance)),
        )
        .with_value("snapshot_tag", snap.and_then(|r| r.tag).map(i64::from))
        .with_value(
            "reference_tag",
            reference.and_then(|r| r.tag).map(i64::from),
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    use hier_config_ir::{
        AclAction, BgpNeighbor, BgpProcess, DEFAULT_VRF, FirstHopRedundancyGroup, Ipv4Prefix,
        NeutralConfig, NeutralDeviceConfig, NeutralInterface, PrefixList, PrefixListEntry,
        ResidualConfig, RoutePolicy, RoutePolicyAction, RoutePolicyStatement, StaticRoute,
        StaticRouteNextHop,
    };
    use hier_config_topology::HostEndpoint;

    fn make_model(hostname: &str) -> NeutralConfig {
        let mut cfg = NeutralConfig::new();
        cfg.system.hostname = Some(hostname.to_string());
        cfg
    }

    fn make_device(model: NeutralConfig) -> NeutralDeviceConfig {
        NeutralDeviceConfig::new(model, ResidualConfig::empty())
    }

    fn make_interface(name: &str, ip: &str) -> NeutralInterface {
        let mut iface = NeutralInterface::new(name);
        iface
            .l3_mut()
            .ipv4_addresses
            .push(ip.parse().expect("ipv4 prefix"));
        iface
    }

    #[test]
    fn ip_owners_and_unique_ip_assignments_include_vrrp_and_detect_duplicates() {
        let mut r1 = make_model("r1");
        let mut r1_eth0 = make_interface("Ethernet1", "192.0.2.2/24");
        r1_eth0
            .protocols_mut()
            .fhrp_groups
            .push(FirstHopRedundancyGroup {
                protocol: FhrpProtocol::Vrrp,
                group_id: 10,
                virtual_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
                priority: 120,
                preempt: true,
                virtual_mac: None,
                auth: None,
            });
        r1.interfaces.insert("Ethernet1".to_string(), r1_eth0);
        r1.interfaces.insert(
            "Loopback0".to_string(),
            make_interface("Loopback0", "198.51.100.1/32"),
        );

        let mut r2 = make_model("r2");
        let mut r2_eth0 = make_interface("Ethernet1", "192.0.2.3/24");
        r2_eth0
            .protocols_mut()
            .fhrp_groups
            .push(FirstHopRedundancyGroup {
                protocol: FhrpProtocol::Vrrp,
                group_id: 10,
                virtual_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
                priority: 100,
                preempt: true,
                virtual_mac: None,
                auth: None,
            });
        r2.interfaces.insert("Ethernet1".to_string(), r2_eth0);
        // Intentional duplicate loopback IP on r2
        r2.interfaces.insert(
            "Loopback0".to_string(),
            make_interface("Loopback0", "198.51.100.1/32"),
        );

        let host = HostEndpoint::new("h1", "eth0")
            .with_ipv4("192.0.2.10/24".parse().expect("host ip"))
            .with_gateway_ipv4(Ipv4Addr::new(192, 0, 2, 1));

        let snap = NetworkSnapshot::new()
            .with_device("r1", make_device(r1))
            .with_device("r2", make_device(r2))
            .with_host(host);
        let dp = Dataplane::from_snapshot(&snap);

        let owners = IpOwnersQuestion::new().execute(&dp);
        // r1 elected active for VRRP VIP 192.0.2.1
        assert!(owners.rows().iter().any(|r| {
            r.get("node") == Some(&AnswerValue::String("r1".to_string()))
                && r.get("ip") == Some(&AnswerValue::String("192.0.2.1".to_string()))
                && r.get("fhrp_protocol") == Some(&AnswerValue::String("vrrp".to_string()))
        }));
        // r2 must NOT be listed as active VRRP owner
        assert!(!owners.rows().iter().any(|r| {
            r.get("node") == Some(&AnswerValue::String("r2".to_string()))
                && r.get("ip") == Some(&AnswerValue::String("192.0.2.1".to_string()))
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
            Some(&AnswerValue::String("198.51.100.1".to_string()))
        );
        assert_eq!(
            unique.rows()[0].get("owner_count"),
            Some(&AnswerValue::Int(2))
        );
    }

    #[test]
    fn lpm_routes_and_differential_routes_work_end_to_end() {
        let mut r1_base = make_model("r1");
        r1_base.interfaces.insert(
            "Ethernet1".to_string(),
            make_interface("Ethernet1", "192.0.2.1/30"),
        );
        r1_base.routing.static_routes.push(StaticRoute {
            vrf: DEFAULT_VRF.to_string(),
            prefix: "203.0.113.0/24".parse().expect("p"),
            next_hop: StaticRouteNextHop::Ip {
                address: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)),
            },
            admin_distance: None,
            tag: None,
            track_id: None,
            as_path: Vec::new(),
            color: None,
            color2: None,
            no_resolve: false,
        });

        let mut r1_cand = r1_base.clone();
        r1_cand.routing.static_routes.push(StaticRoute {
            vrf: DEFAULT_VRF.to_string(),
            prefix: "203.0.113.128/25".parse().expect("p25"),
            next_hop: StaticRouteNextHop::Discard,
            admin_distance: None,
            tag: Some(42),
            track_id: None,
            as_path: Vec::new(),
            color: None,
            color2: None,
            no_resolve: false,
        });

        let base_snap = NetworkSnapshot::new().with_device("r1", make_device(r1_base));
        let cand_snap = NetworkSnapshot::new().with_device("r1", make_device(r1_cand));
        let base_dp = Dataplane::from_snapshot(&base_snap);
        let cand_dp = Dataplane::from_snapshot(&cand_snap);

        // LPM lookup on cand_dp matches more-specific /25 discard route.
        let lpm = LpmRoutesQuestion::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 200)))
            .with_nodes(vec!["r1".to_string()])
            .with_vrfs(vec![DEFAULT_VRF.to_string()])
            .execute(&cand_dp);
        assert_eq!(lpm.len(), 1);
        assert_eq!(
            lpm.rows()[0].get("network"),
            Some(&AnswerValue::String("203.0.113.128/25".to_string()))
        );
        assert_eq!(
            lpm.rows()[0].get("next_hop_type"),
            Some(&AnswerValue::String("discard".to_string()))
        );

        // Differential routes detects the added /25 route.
        let diff = DifferentialRoutesQuestion::new()
            .with_nodes(vec!["r1".to_string()])
            .execute(&cand_dp, &base_dp);
        assert_eq!(diff.len(), 1);
        assert_eq!(
            diff.rows()[0].get("entry_presence"),
            Some(&AnswerValue::String("Only in Snapshot".to_string()))
        );
        assert_eq!(
            diff.rows()[0].get("network"),
            Some(&AnswerValue::String("203.0.113.128/25".to_string()))
        );
        assert_eq!(
            diff.rows()[0].get("snapshot_tag"),
            Some(&AnswerValue::Int(42))
        );

        // Reverse direction reports Only in Reference.
        let rev = DifferentialRoutesQuestion::new()
            .with_protocols(vec![RouteProtocol::Static])
            .execute(&base_dp, &cand_dp);
        assert_eq!(rev.len(), 1);
        assert_eq!(
            rev.rows()[0].get("entry_presence"),
            Some(&AnswerValue::String("Only in Reference".to_string()))
        );
    }

    #[test]
    fn bgp_rib_includes_best_and_backup_routes() {
        // r1 peers with r2 (LP 200) and r3 (LP 100), both advertising 203.0.113.0/24.
        let mut r1 = make_model("r1");
        r1.interfaces.insert(
            "Ethernet1".to_string(),
            make_interface("Ethernet1", "192.0.2.1/30"),
        );
        r1.interfaces.insert(
            "Ethernet2".to_string(),
            make_interface("Ethernet2", "192.0.2.5/30"),
        );
        let mut stmt_lp = RoutePolicyStatement::new(RoutePolicyAction::Permit);
        stmt_lp.sequence = Some(10);
        stmt_lp.set_local_preference = Some(200);
        let lp_high = RoutePolicy {
            name: "LP_HIGH".to_string(),
            statements: vec![stmt_lp],
        };
        r1.policy_mut()
            .route_policies
            .insert("LP_HIGH".to_string(), lp_high);
        let mut bgp1 = BgpProcess::new(65001);
        bgp1.router_id = Some(Ipv4Addr::new(198, 51, 100, 1));
        let mut n2 = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)));
        n2.remote_as = Some(65002);
        n2.import_policy = Some("LP_HIGH".to_string());
        let mut n3 = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 6)));
        n3.remote_as = Some(65003);
        bgp1.neighbors.insert(n2.peer_ip, n2);
        bgp1.neighbors.insert(n3.peer_ip, n3);
        r1.routing.bgp_processes.push(bgp1);

        let mut r2 = make_model("r2");
        r2.interfaces.insert(
            "Ethernet1".to_string(),
            make_interface("Ethernet1", "192.0.2.2/30"),
        );
        r2.interfaces.insert(
            "Loopback0".to_string(),
            make_interface("Loopback0", "203.0.113.1/24"),
        );
        let mut bgp2 = BgpProcess::new(65002);
        bgp2.router_id = Some(Ipv4Addr::new(198, 51, 100, 2));
        bgp2.networks.push("203.0.113.0/24".parse().expect("net"));
        let mut n1_from_2 = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)));
        n1_from_2.remote_as = Some(65001);
        bgp2.neighbors.insert(n1_from_2.peer_ip, n1_from_2);
        r2.routing.bgp_processes.push(bgp2);

        let mut r3 = make_model("r3");
        r3.interfaces.insert(
            "Ethernet1".to_string(),
            make_interface("Ethernet1", "192.0.2.6/30"),
        );
        r3.interfaces.insert(
            "Loopback0".to_string(),
            make_interface("Loopback0", "203.0.113.2/24"),
        );
        let mut bgp3 = BgpProcess::new(65003);
        bgp3.router_id = Some(Ipv4Addr::new(198, 51, 100, 3));
        bgp3.networks.push("203.0.113.0/24".parse().expect("net"));
        let mut n1_from_3 = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 5)));
        n1_from_3.remote_as = Some(65001);
        bgp3.neighbors.insert(n1_from_3.peer_ip, n1_from_3);
        r3.routing.bgp_processes.push(bgp3);

        let snap = NetworkSnapshot::new()
            .with_device("r1", make_device(r1))
            .with_device("r2", make_device(r2))
            .with_device("r3", make_device(r3));
        let dp = Dataplane::from_snapshot(&snap);

        let target: IpPrefix = "203.0.113.0/24".parse().expect("p");
        let full_rib = BgpRibQuestion::new()
            .with_nodes(vec!["r1".to_string()])
            .with_prefix(target)
            .execute(&dp);
        assert_eq!(full_rib.len(), 2, "expected 1 BEST + 1 BACKUP route");
        assert!(full_rib.rows().iter().any(|r| {
            r.get("status") == Some(&AnswerValue::String("BEST".to_string()))
                && r.get("local_preference") == Some(&AnswerValue::Int(200))
        }));
        assert!(full_rib.rows().iter().any(|r| {
            r.get("status") == Some(&AnswerValue::String("BACKUP".to_string()))
                && r.get("local_preference") == Some(&AnswerValue::Int(100))
        }));

        let best_only = BgpRibQuestion::new()
            .with_nodes(vec!["r1".to_string()])
            .with_prefix(target)
            .with_include_backup(false)
            .execute(&dp);
        assert_eq!(best_only.len(), 1);
    }

    #[test]
    fn test_route_policies_evaluates_permit_mutations_and_deny() {
        let mut r1 = make_model("r1");
        let pl = PrefixList {
            name: "ALLOWED".to_string(),
            entries: vec![PrefixListEntry {
                sequence: Some(10),
                action: AclAction::Permit,
                prefix: IpPrefix::V4(
                    Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24).expect("p"),
                ),
                min_prefix_len: None,
                max_prefix_len: Some(28),
            }],
        };
        r1.policy_mut()
            .prefix_lists
            .insert("ALLOWED".to_string(), pl);

        let mut stmt = RoutePolicyStatement::new(RoutePolicyAction::Permit);
        stmt.sequence = Some(10);
        stmt.match_prefix_lists = vec!["ALLOWED".to_string()];
        stmt.set_local_preference = Some(250);
        stmt.set_communities = vec!["65001:100".to_string()];
        stmt.set_tag = Some(77);
        let pol = RoutePolicy {
            name: "INBOUND".to_string(),
            statements: vec![stmt],
        };
        r1.policy_mut()
            .route_policies
            .insert("INBOUND".to_string(), pol);

        let snap = NetworkSnapshot::new().with_device("r1", make_device(r1));

        let permitted_ctx = RoutePolicyContext::new("198.51.100.0/25".parse().expect("p"));
        let res_permit = TestRoutePoliciesQuestion::new(permitted_ctx)
            .with_nodes(vec!["r1".to_string()])
            .with_policies(vec!["INBOUND".to_string()])
            .with_direction(RoutePolicyDirection::In)
            .execute(&snap);
        assert_eq!(res_permit.len(), 1);
        assert_eq!(
            res_permit.rows()[0].get("action"),
            Some(&AnswerValue::String("PERMIT".to_string()))
        );
        assert_eq!(
            res_permit.rows()[0].get("output_local_preference"),
            Some(&AnswerValue::Int(250))
        );
        assert_eq!(
            res_permit.rows()[0].get("output_tag"),
            Some(&AnswerValue::Int(77))
        );

        let denied_ctx = RoutePolicyContext::new("203.0.113.0/24".parse().expect("p"));
        let res_deny = TestRoutePoliciesQuestion::new(denied_ctx)
            .with_direction(RoutePolicyDirection::Out)
            .execute(&snap);
        assert_eq!(res_deny.len(), 1);
        assert_eq!(
            res_deny.rows()[0].get("action"),
            Some(&AnswerValue::String("DENY".to_string()))
        );
        assert_eq!(
            res_deny.rows()[0].get("output_local_preference"),
            Some(&AnswerValue::Null)
        );
    }
}
