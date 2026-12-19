//! Dynamic IPv6 control-plane convergence:
//! - **`OSPFv3`** (RFC 5340): multi-router intra-area Dijkstra SPF, ABR inter-area
//!   summary propagation, connected/static redistribution (`OspfE2`), and
//!   interface-bound next-hops (`RibNextHop::InterfaceAndIp`) supporting both
//!   global IPv6 and `fe80::` link-local next-hops (`AD = 110`).
//! - **MP-BGP IPv6 Unicast** (`address-family ipv6 unicast`): eBGP (`AD = 20`) and
//!   iBGP (`AD = 200`) route origination, advertisement, AS-path loop detection,
//!   iBGP split-horizon (with RR-client support), local-pref, MED, `RoutePolicy`
//!   import/export evaluation, `next-hop-self`, and `fe80::` link-local next-hops.
//!
//! Both passes are gated behind `ActiveProtocolFlags::{OSPFV3, BGP_V6}` in
//! [`crate::control_plane`] so IPv4-only snapshots incur zero runtime overhead.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use hier_config_ir::{
    BgpIpv6Neighbor, BgpNeighbor, BgpOrigin, BgpProcess, DEFAULT_VRF, IpPrefix, NeutralConfig,
    Ospfv3AddressFamily, Ospfv3InterfaceConfig, Ospfv3Process, RoutePolicyContext,
    RouteSourceProtocol, evaluate_route_policy_full,
};
use hier_config_topology::{NetworkSnapshot, SynthesizedTopology};
use rustc_hash::FxHashSet;

use crate::control_plane::{
    BgpRoute, DEFAULT_BGP_LOCAL_PREFERENCE, LOCAL_BGP_WEIGHT, effective_bgp_router_id,
    longest_prefix_match_packed,
};
use crate::rib::{
    EBGP_ADMIN_DISTANCE, IBGP_ADMIN_DISTANCE, OSPF_ADMIN_DISTANCE, RibNextHop, RibRoute,
    RouteProtocol, VrfRib,
};
use crate::route_arena::{PackedVrfRib, RouteArena};

const fn prefix_matches_ospfv3_af(prefix: IpPrefix, af: Ospfv3AddressFamily) -> bool {
    match (af, prefix) {
        (Ospfv3AddressFamily::Ipv6Unicast, IpPrefix::V6(v6)) => !is_ipv6_link_local(v6.addr()),
        (Ospfv3AddressFamily::Ipv4Unicast, IpPrefix::V4(_)) => true,
        _ => false,
    }
}

const fn is_redistributable_proto(
    proto: RouteProtocol,
    redist_connected: bool,
    redist_static: bool,
) -> bool {
    (redist_connected && matches!(proto, RouteProtocol::Connected))
        || (redist_static && matches!(proto, RouteProtocol::Static))
}

trait V6RibSource {
    fn has_prefix(&self, node: &str, vrf: &str, prefix: IpPrefix) -> bool;
    fn has_lpm(&self, node: &str, vrf: &str, ip: IpAddr) -> bool;
    fn redistributable_prefixes(
        &self,
        node: &str,
        vrf: &str,
        af: Ospfv3AddressFamily,
        redist_connected: bool,
        redist_static: bool,
    ) -> BTreeSet<IpPrefix>;
}

impl V6RibSource for BTreeMap<String, BTreeMap<String, VrfRib>> {
    fn has_prefix(&self, node: &str, vrf: &str, prefix: IpPrefix) -> bool {
        self.get(node)
            .and_then(|m| m.get(vrf))
            .is_some_and(|r| r.routes().contains_key(&prefix))
    }

    fn has_lpm(&self, node: &str, vrf: &str, ip: IpAddr) -> bool {
        self.get(node)
            .and_then(|m| m.get(vrf))
            .is_some_and(|r| r.longest_prefix_match(ip).is_some())
    }

    fn redistributable_prefixes(
        &self,
        node: &str,
        vrf: &str,
        af: Ospfv3AddressFamily,
        redist_connected: bool,
        redist_static: bool,
    ) -> BTreeSet<IpPrefix> {
        let mut out = BTreeSet::new();
        let Some(vrf_rib) = self.get(node).and_then(|m| m.get(vrf)) else {
            return out;
        };
        for (&prefix, routes) in vrf_rib.routes() {
            if prefix_matches_ospfv3_af(prefix, af)
                && routes
                    .iter()
                    .any(|r| is_redistributable_proto(r.protocol, redist_connected, redist_static))
            {
                out.insert(prefix);
            }
        }
        out
    }
}

impl V6RibSource
    for (
        &BTreeMap<String, BTreeMap<String, PackedVrfRib>>,
        &RouteArena,
    )
{
    fn has_prefix(&self, node: &str, vrf: &str, prefix: IpPrefix) -> bool {
        let (packed_ribs, route_arena) = *self;
        packed_ribs
            .get(node)
            .and_then(|m| m.get(vrf))
            .is_some_and(|r| !r.lookup_prefix(prefix, route_arena).is_empty())
    }

    fn has_lpm(&self, node: &str, vrf: &str, ip: IpAddr) -> bool {
        let (packed_ribs, route_arena) = *self;
        packed_ribs
            .get(node)
            .and_then(|m| m.get(vrf))
            .is_some_and(|r| longest_prefix_match_packed(r, route_arena, ip).is_some())
    }

    fn redistributable_prefixes(
        &self,
        node: &str,
        vrf: &str,
        af: Ospfv3AddressFamily,
        redist_connected: bool,
        redist_static: bool,
    ) -> BTreeSet<IpPrefix> {
        let mut out = BTreeSet::new();
        let (packed_ribs, route_arena) = *self;
        let Some(packed_rib) = packed_ribs.get(node).and_then(|m| m.get(vrf)) else {
            return out;
        };
        for entry in packed_rib.iter() {
            if is_redistributable_proto(entry.protocol(), redist_connected, redist_static)
                && let Some(prefix) = route_arena.prefixes.get(entry.prefix)
                && prefix_matches_ospfv3_af(prefix, af)
            {
                out.insert(prefix);
            }
        }
        out
    }
}

/// Default metric for routes redistributed into `OSPFv3` as Type-2 external (`OspfE2`).
pub const OSPFV3_DEFAULT_REDISTRIBUTE_METRIC: u32 = 20;

type NodeVrfKey = (String, String);

/// Converged `OSPFv3` routing tables keyed by `(device_name, vrf)` -> `IpPrefix` -> routes.
pub type Ospfv3Tables = BTreeMap<NodeVrfKey, BTreeMap<IpPrefix, Vec<Ospfv3RouteEntry>>>;

/// Converged MP-BGP IPv6 unicast Loc-RIB keyed by `(device_name, vrf)` -> `IpPrefix` -> best route.
pub type BgpV6Tables = BTreeMap<NodeVrfKey, BTreeMap<IpPrefix, BgpV6Route>>;

/// Single directed `OSPFv3` adjacency between two router interfaces in the same area and VRF.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Ospfv3Adjacency {
    /// Local device name.
    pub node: String,
    /// VRF name.
    pub vrf: String,
    /// Local egress interface name.
    pub iface: String,
    /// Remote neighbor device name.
    pub peer_node: String,
    /// Remote neighbor interface name.
    pub peer_iface: String,
    /// Remote neighbor IPv6 next-hop address (link-local preferred when present; `::` for IPv4-only links).
    pub peer_ip: Ipv6Addr,
    /// Effective next-hop IP address (`IpAddr::V6` for `ipv6-unicast`, `IpAddr::V4` or `IpAddr::V6` for `ipv4-unicast`).
    pub next_hop_ip: IpAddr,
    /// `OSPFv3` realm / address family (`Ipv6Unicast` or `Ipv4Unicast`, `#8321`).
    pub address_family: Ospfv3AddressFamily,
    /// Shared `OSPFv3` area ID.
    pub area: u32,
    /// Local interface `OSPFv3` cost (>= 1).
    pub cost: u32,
}

/// Single converged `OSPFv3` route entry installed into a router's VRF RIB.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Ospfv3RouteEntry {
    /// Canonical destination IPv6 prefix.
    pub prefix: IpPrefix,
    /// `OSPFv3` route type (`Ospf`, `OspfInterArea`, or `OspfE2`).
    pub protocol: RouteProtocol,
    /// Route metric (SPF cost for intra/inter-area; external metric for E2).
    pub cost: u32,
    /// Internal SPF cost to the advertising ASBR (tie-breaker for `OspfE2`).
    pub forwarder_cost: u32,
    /// Interface-bound IPv6 next-hop (`RibNextHop::InterfaceAndIp`).
    pub next_hop: RibNextHop,
}

/// Active MP-BGP IPv6 unicast route stored in a router's IPv6 BGP Loc-RIB.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BgpV6Route {
    /// Canonical destination IPv6 prefix.
    pub prefix: IpPrefix,
    /// BGP IPv6 next-hop address (global unicast or `fe80::` link-local).
    pub next_hop: Ipv6Addr,
    /// Bound egress interface when `next_hop` is link-local or directly connected.
    pub egress_iface: Option<String>,
    /// `true` if learned from an eBGP peer, `false` if iBGP or locally originated.
    pub is_ebgp: bool,
    /// BGP weight (highest preferred; `32768` for locally originated).
    pub weight: u32,
    /// BGP local preference (higher preferred).
    pub local_preference: u32,
    /// BGP AS path (most recent AS first).
    pub as_path: Vec<u32>,
    /// BGP ORIGIN attribute (lower preferred).
    pub origin: BgpOrigin,
    /// BGP MED (lower preferred).
    pub med: u32,
    /// Attached BGP communities.
    pub communities: BTreeSet<String>,
    /// Optional administrative route tag.
    pub tag: Option<u32>,
    /// Advertising BGP router ID (tie-breaker).
    pub origin_router_id: Ipv4Addr,
    /// Peer IPv6 address from which this route was received.
    pub peer_ip: Ipv6Addr,
    /// `true` if originated locally on this router.
    pub locally_originated: bool,
}

impl BgpV6Route {
    /// Converts this IPv6 BGP route into the unified [`BgpRoute`] view.
    #[must_use]
    pub fn to_bgp_route(&self) -> BgpRoute {
        BgpRoute {
            prefix: self.prefix,
            next_hop: IpAddr::V6(self.next_hop),
            is_ebgp: self.is_ebgp,
            weight: self.weight,
            local_preference: self.local_preference,
            as_path: self.as_path.clone(),
            confed_as_path: Vec::new(),
            origin: self.origin,
            med: self.med,
            communities: self.communities.clone(),
            tag: self.tag,
            origin_router_id: self.origin_router_id,
            peer_ip: IpAddr::V6(self.peer_ip),
            locally_originated: self.locally_originated,
            aggregator: None,
            color: None,
            color2: None,
        }
    }
}

/// Returns `true` if `addr` is an IPv6 link-local unicast address (`fe80::/10`).
#[must_use]
pub const fn is_ipv6_link_local(addr: Ipv6Addr) -> bool {
    (addr.segments()[0] & 0xffc0) == 0xfe80
}

// ===========================================================================
// OSPFv3 Convergence
// ===========================================================================

fn find_ospfv3_af_iface_cfg<'a>(
    model: &'a NeutralConfig,
    vrf: &str,
    af: Ospfv3AddressFamily,
    iface_name: &str,
    iface_ospfv3: Option<&'a Ospfv3InterfaceConfig>,
) -> Option<(&'a Ospfv3InterfaceConfig, bool)> {
    for proc in &model.routing.ospfv3_processes {
        if proc.vrf != vrf || proc.address_family != af {
            continue;
        }
        if let Some(cfg) = proc.interfaces.get(iface_name) {
            let passive = cfg.passive || proc.is_interface_passive(iface_name);
            return Some((cfg, passive));
        }
    }
    if af == Ospfv3AddressFamily::Ipv6Unicast
        && let Some(cfg) = iface_ospfv3
    {
        let passive = is_ospfv3_iface_passive(model, vrf, iface_name, cfg.passive);
        return Some((cfg, passive));
    }
    None
}

fn match_ospfv3_af_pair(
    model1: &NeutralConfig,
    vrf1: &str,
    iface1: &hier_config_ir::NeutralInterface,
    model2: &NeutralConfig,
    vrf2: &str,
    iface2: &hier_config_ir::NeutralInterface,
    af: Ospfv3AddressFamily,
) -> Option<(u32, u32)> {
    let iface1_cfg = (af == Ospfv3AddressFamily::Ipv6Unicast)
        .then(|| iface1.ospfv3())
        .flatten();
    let iface2_cfg = (af == Ospfv3AddressFamily::Ipv6Unicast)
        .then(|| iface2.ospfv3())
        .flatten();
    let (cfg1, p1) = find_ospfv3_af_iface_cfg(model1, vrf1, af, &iface1.name, iface1_cfg)?;
    let (cfg2, p2) = find_ospfv3_af_iface_cfg(model2, vrf2, af, &iface2.name, iface2_cfg)?;
    (!p1 && !p2 && cfg1.area == cfg2.area).then(|| (cfg1.area, cfg1.cost.unwrap_or(1).max(1)))
}

/// Computes all directed `OSPFv3` adjacencies from `snapshot` and `topology`.
#[must_use]
pub fn compute_ospfv3_adjacencies(
    snapshot: &NetworkSnapshot,
    topology: &SynthesizedTopology,
) -> Vec<Ospfv3Adjacency> {
    let mut best_by_link: BTreeMap<Ospfv3AdjKey, Ospfv3Adjacency> = BTreeMap::new();

    for edge in topology.layer3.edges() {
        let (Some(dev1), Some(dev2)) = (
            snapshot.devices().get(&edge.node1.node),
            snapshot.devices().get(&edge.node2.node),
        ) else {
            continue;
        };
        let (Some(iface1), Some(iface2)) = (
            dev1.neutral.interfaces.get(&edge.node1.interface),
            dev2.neutral.interfaces.get(&edge.node2.interface),
        ) else {
            continue;
        };
        if !iface1.is_enabled() || !iface2.is_enabled() {
            continue;
        }
        let vrf1 = iface1.vrf().unwrap_or(DEFAULT_VRF);
        let vrf2 = iface2.vrf().unwrap_or(DEFAULT_VRF);
        if vrf1 != edge.vrf || vrf2 != edge.vrf {
            continue;
        }

        // 1. IPv6 Unicast OSPFv3 adjacencies over IPv6 L3 edges.
        if let (IpAddr::V6(_), IpAddr::V6(ip2)) = (edge.ip1, edge.ip2)
            && let Some((area, cost)) = match_ospfv3_af_pair(
                &dev1.neutral,
                vrf1,
                iface1,
                &dev2.neutral,
                vrf2,
                iface2,
                Ospfv3AddressFamily::Ipv6Unicast,
            )
        {
            upsert_ospfv3_adjacency(
                &mut best_by_link,
                edge,
                Ospfv3AddressFamily::Ipv6Unicast,
                area,
                cost,
                ip2,
                IpAddr::V6(ip2),
                |existing| {
                    (is_ipv6_link_local(ip2) && !is_ipv6_link_local(existing.peer_ip))
                        || (is_ipv6_link_local(ip2) == is_ipv6_link_local(existing.peer_ip)
                            && ip2 < existing.peer_ip)
                },
            );
        }

        // 2. IPv4 Unicast (`realm ipv4-unicast`, #8321) OSPFv3 adjacencies over shared L3 links.
        if let Some((area, cost)) = match_ospfv3_af_pair(
            &dev1.neutral,
            vrf1,
            iface1,
            &dev2.neutral,
            vrf2,
            iface2,
            Ospfv3AddressFamily::Ipv4Unicast,
        ) {
            let nh_ip = match edge.ip2 {
                IpAddr::V4(v4) => IpAddr::V4(v4),
                IpAddr::V6(v6) => iface2
                    .ipv4_addresses()
                    .first()
                    .map_or(IpAddr::V6(v6), |p| IpAddr::V4(p.addr())),
            };
            let peer_v6 = match edge.ip2 {
                IpAddr::V6(v6) => v6,
                IpAddr::V4(_) => iface2
                    .ipv6_addresses()
                    .iter()
                    .find(|p| is_ipv6_link_local(p.addr()))
                    .or_else(|| iface2.ipv6_addresses().first())
                    .map_or(Ipv6Addr::UNSPECIFIED, |p| p.addr()),
            };
            upsert_ospfv3_adjacency(
                &mut best_by_link,
                edge,
                Ospfv3AddressFamily::Ipv4Unicast,
                area,
                cost,
                peer_v6,
                nh_ip,
                |existing| {
                    (nh_ip.is_ipv4() && existing.next_hop_ip.is_ipv6())
                        || (nh_ip.is_ipv4() == existing.next_hop_ip.is_ipv4()
                            && nh_ip < existing.next_hop_ip)
                },
            );
        }
    }

    best_by_link.into_values().collect()
}

type Ospfv3AdjKey = (
    Ospfv3AddressFamily,
    String,
    String,
    String,
    String,
    String,
    u32,
);

#[allow(clippy::too_many_arguments)]
fn upsert_ospfv3_adjacency(
    best_by_link: &mut BTreeMap<Ospfv3AdjKey, Ospfv3Adjacency>,
    edge: &hier_config_topology::Layer3Edge,
    address_family: Ospfv3AddressFamily,
    area: u32,
    cost: u32,
    peer_ip: Ipv6Addr,
    next_hop_ip: IpAddr,
    should_replace: impl FnOnce(&Ospfv3Adjacency) -> bool,
) {
    let key = (
        address_family,
        edge.node1.node.clone(),
        edge.vrf.clone(),
        edge.node1.interface.clone(),
        edge.node2.node.clone(),
        edge.node2.interface.clone(),
        area,
    );
    if best_by_link.get(&key).is_none_or(should_replace) {
        best_by_link.insert(
            key,
            Ospfv3Adjacency {
                node: edge.node1.node.clone(),
                vrf: edge.vrf.clone(),
                iface: edge.node1.interface.clone(),
                peer_node: edge.node2.node.clone(),
                peer_iface: edge.node2.interface.clone(),
                peer_ip,
                next_hop_ip,
                address_family,
                area,
                cost,
            },
        );
    }
}

fn is_ospfv3_iface_passive(
    model: &NeutralConfig,
    vrf: &str,
    iface_name: &str,
    iface_passive: bool,
) -> bool {
    if iface_passive {
        return true;
    }
    model.routing.ospfv3_processes.iter().any(|p| {
        p.vrf == vrf
            && p.address_family == Ospfv3AddressFamily::Ipv6Unicast
            && p.is_interface_passive(iface_name)
    })
}

#[derive(Debug, Clone)]
struct OriginatedV6Prefix {
    prefix: IpPrefix,
    area: u32,
    stub_cost: u32,
}

#[derive(Debug, Clone)]
struct OriginatedExternalV6 {
    prefix: IpPrefix,
    metric: u32,
}

/// Computes the full multi-router `OSPFv3` routing tables via per-area Dijkstra SPF,
/// ABR inter-area summary propagation, and Type-2 external redistribution.
#[must_use]
pub fn compute_next_ospfv3_tables(
    snapshot: &NetworkSnapshot,
    adjacencies: &[Ospfv3Adjacency],
    ribs: &BTreeMap<String, BTreeMap<String, VrfRib>>,
) -> Ospfv3Tables {
    compute_next_ospfv3_tables_with_source(snapshot, adjacencies, ribs)
}

#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
fn compute_next_ospfv3_tables_with_source<S: V6RibSource>(
    snapshot: &NetworkSnapshot,
    adjacencies: &[Ospfv3Adjacency],
    ribs: &S,
) -> Ospfv3Tables {
    type AfNodeVrfKey = (Ospfv3AddressFamily, String, String);
    // 1. Collect originated intra-area prefixes, external prefixes, and participating areas per (af, node, vrf).
    let mut intra_originated: BTreeMap<AfNodeVrfKey, Vec<OriginatedV6Prefix>> = BTreeMap::new();
    let mut external_originated: BTreeMap<AfNodeVrfKey, Vec<OriginatedExternalV6>> =
        BTreeMap::new();
    let mut node_areas: BTreeMap<AfNodeVrfKey, BTreeSet<u32>> = BTreeMap::new();
    let mut af_vrfs_seen: BTreeSet<(Ospfv3AddressFamily, String)> = BTreeSet::new();

    for (node, dev) in snapshot.devices() {
        for iface in dev.neutral.interfaces.values() {
            if !iface.is_enabled() {
                continue;
            }
            let vrf = iface.vrf().unwrap_or(DEFAULT_VRF).to_string();
            for af in [
                Ospfv3AddressFamily::Ipv6Unicast,
                Ospfv3AddressFamily::Ipv4Unicast,
            ] {
                let iface_cfg = (af == Ospfv3AddressFamily::Ipv6Unicast)
                    .then(|| iface.ospfv3())
                    .flatten();
                let Some((cfg, _passive)) =
                    find_ospfv3_af_iface_cfg(&dev.neutral, &vrf, af, &iface.name, iface_cfg)
                else {
                    continue;
                };
                af_vrfs_seen.insert((af, vrf.clone()));
                let key = (af, node.clone(), vrf.clone());
                node_areas.entry(key.clone()).or_default().insert(cfg.area);
                let stub_cost = cfg.cost.unwrap_or(1).max(1);
                let origs = intra_originated.entry(key).or_default();
                let mut push_orig = |prefix| {
                    origs.push(OriginatedV6Prefix {
                        prefix,
                        area: cfg.area,
                        stub_cost,
                    });
                };
                if af == Ospfv3AddressFamily::Ipv6Unicast {
                    for &p in iface.ipv6_addresses() {
                        if !is_ipv6_link_local(p.addr()) {
                            push_orig(IpPrefix::V6(p.canonical()));
                        }
                    }
                } else {
                    for &p in iface.ipv4_addresses() {
                        push_orig(IpPrefix::V4(p.canonical()));
                    }
                }
            }
        }

        for proc in &dev.neutral.routing.ospfv3_processes {
            let af = proc.address_family;
            if af == Ospfv3AddressFamily::Ipv6Multicast {
                continue;
            }
            af_vrfs_seen.insert((af, proc.vrf.clone()));
            let key = (af, node.clone(), proc.vrf.clone());
            if proc.redistribute_connected || proc.redistribute_static {
                for prefix in ribs.redistributable_prefixes(
                    node,
                    &proc.vrf,
                    af,
                    proc.redistribute_connected,
                    proc.redistribute_static,
                ) {
                    external_originated.entry(key.clone()).or_default().push(
                        OriginatedExternalV6 {
                            prefix,
                            metric: OSPFV3_DEFAULT_REDISTRIBUTE_METRIC,
                        },
                    );
                }
            }
        }
    }

    // 2. Index adjacencies by (af, vrf, area, node) and (af, vrf, node) for SPF.
    let mut area_graph: BTreeMap<
        (Ospfv3AddressFamily, String, u32),
        BTreeMap<String, Vec<&Ospfv3Adjacency>>,
    > = BTreeMap::new();
    let mut vrf_graph: BTreeMap<
        (Ospfv3AddressFamily, String),
        BTreeMap<String, Vec<&Ospfv3Adjacency>>,
    > = BTreeMap::new();
    for adj in adjacencies {
        area_graph
            .entry((adj.address_family, adj.vrf.clone(), adj.area))
            .or_default()
            .entry(adj.node.clone())
            .or_default()
            .push(adj);
        vrf_graph
            .entry((adj.address_family, adj.vrf.clone()))
            .or_default()
            .entry(adj.node.clone())
            .or_default()
            .push(adj);
    }

    // 3. Per-area Dijkstra SPF for intra-area routes.
    let mut candidates: BTreeMap<NodeVrfKey, BTreeMap<IpPrefix, Vec<Ospfv3RouteEntry>>> =
        BTreeMap::new();
    let mut best_intra_by_area: BTreeMap<(AfNodeVrfKey, u32), BTreeMap<IpPrefix, u32>> =
        BTreeMap::new();

    for (af_nv_key, origs) in &intra_originated {
        for orig in origs {
            best_intra_by_area
                .entry((af_nv_key.clone(), orig.area))
                .or_default()
                .entry(orig.prefix)
                .and_modify(|c| *c = (*c).min(orig.stub_cost))
                .or_insert(orig.stub_cost);
        }
    }

    for ((af, vrf, area), graph) in &area_graph {
        for_each_ospfv3_spf_pair(graph, |src, dst, path_cost, first_hops| {
            let src_nv_key = (src.to_string(), vrf.clone());
            let src_af_key = (*af, src.to_string(), vrf.clone());
            let dst_af_key = (*af, dst.to_string(), vrf.clone());
            let Some(origs) = intra_originated.get(&dst_af_key) else {
                return;
            };
            for orig in origs {
                if orig.area != *area {
                    continue;
                }
                let total_cost = path_cost.saturating_add(orig.stub_cost);
                best_intra_by_area
                    .entry((src_af_key.clone(), *area))
                    .or_default()
                    .entry(orig.prefix)
                    .and_modify(|c| *c = (*c).min(total_cost))
                    .or_insert(total_cost);
                push_ospfv3_candidates(
                    &mut candidates,
                    &src_nv_key,
                    orig.prefix,
                    RouteProtocol::Ospf,
                    total_cost,
                    0,
                    first_hops,
                );
            }
        });
    }

    // 4. ABR inter-area summary propagation (area X <-> area 0).
    let mut abr_summaries: BTreeMap<(AfNodeVrfKey, u32), BTreeMap<IpPrefix, u32>> = BTreeMap::new();
    for (af_nv_key, areas) in &node_areas {
        if !areas.contains(&0) || areas.len() < 2 {
            continue;
        }
        for &src_area in areas {
            let Some(prefixes) = best_intra_by_area.get(&(af_nv_key.clone(), src_area)) else {
                continue;
            };
            for &dst_area in areas {
                if dst_area == src_area || (src_area != 0 && dst_area != 0) {
                    continue;
                }
                for (&prefix, &cost) in prefixes {
                    abr_summaries
                        .entry((af_nv_key.clone(), dst_area))
                        .or_default()
                        .entry(prefix)
                        .and_modify(|c| *c = (*c).min(cost))
                        .or_insert(cost);
                }
            }
        }
    }

    for ((af, vrf, area), graph) in &area_graph {
        for_each_ospfv3_spf_pair(graph, |src, dst, path_cost, first_hops| {
            let src_nv_key = (src.to_string(), vrf.clone());
            let dst_af_key = (*af, dst.to_string(), vrf.clone());
            let Some(summaries) = abr_summaries.get(&(dst_af_key, *area)) else {
                return;
            };
            for (&prefix, &summary_cost) in summaries {
                push_ospfv3_candidates(
                    &mut candidates,
                    &src_nv_key,
                    prefix,
                    RouteProtocol::OspfInterArea,
                    path_cost.saturating_add(summary_cost),
                    0,
                    first_hops,
                );
            }
        });
    }

    // 5. Type-2 external routes (propagated across the AF+VRF OSPFv3 graph).
    if !external_originated.is_empty() {
        for (af, vrf) in &af_vrfs_seen {
            let Some(graph) = vrf_graph.get(&(*af, vrf.clone())) else {
                continue;
            };
            for_each_ospfv3_spf_pair(graph, |src, dst, path_cost, first_hops| {
                let src_nv_key = (src.to_string(), vrf.clone());
                let dst_af_key = (*af, dst.to_string(), vrf.clone());
                let Some(exts) = external_originated.get(&dst_af_key) else {
                    return;
                };
                for ext in exts {
                    push_ospfv3_candidates(
                        &mut candidates,
                        &src_nv_key,
                        ext.prefix,
                        RouteProtocol::OspfE2,
                        ext.metric,
                        path_cost,
                        first_hops,
                    );
                }
            });
        }
    }

    // 6. Select best OSPFv3 routes per (node, vrf, prefix) preserving ECMP ties.
    crate::eigrp_rip::select_best_routes(
        candidates,
        |r| (ospfv3_protocol_rank(r.protocol), r.cost, r.forwarder_cost),
        PartialEq::eq,
    )
}

fn for_each_ospfv3_spf_pair(
    graph: &BTreeMap<String, Vec<&Ospfv3Adjacency>>,
    mut f: impl FnMut(&str, &str, u32, &[(String, IpAddr)]),
) {
    for src in graph.keys() {
        let spf = run_ospfv3_dijkstra(src, graph);
        for (dst, (path_cost, first_hops)) in &spf {
            if dst != src {
                f(src, dst, *path_cost, first_hops);
            }
        }
    }
}
fn push_ospfv3_candidates(
    candidates: &mut BTreeMap<NodeVrfKey, BTreeMap<IpPrefix, Vec<Ospfv3RouteEntry>>>,
    src_nv_key: &NodeVrfKey,
    prefix: IpPrefix,
    protocol: RouteProtocol,
    cost: u32,
    forwarder_cost: u32,
    first_hops: &[(String, IpAddr)],
) {
    let bucket = candidates
        .entry(src_nv_key.clone())
        .or_default()
        .entry(prefix)
        .or_default();
    for (iface, peer_nh) in first_hops {
        bucket.push(Ospfv3RouteEntry {
            prefix,
            protocol,
            cost,
            forwarder_cost,
            next_hop: RibNextHop::InterfaceAndIp {
                interface: iface.clone(),
                address: *peer_nh,
            },
        });
    }
}

const fn ospfv3_protocol_rank(proto: RouteProtocol) -> u8 {
    match proto {
        RouteProtocol::Ospf => 0,
        RouteProtocol::OspfInterArea => 1,
        RouteProtocol::OspfE1 => 2,
        RouteProtocol::OspfE2 => 3,
        _ => 4,
    }
}

type SpfResult = BTreeMap<String, (u32, Vec<(String, IpAddr)>)>;

fn run_ospfv3_dijkstra(src: &str, graph: &BTreeMap<String, Vec<&Ospfv3Adjacency>>) -> SpfResult {
    let mut dist: BTreeMap<String, u32> = BTreeMap::new();
    let mut first_hops: BTreeMap<String, BTreeSet<(String, IpAddr)>> = BTreeMap::new();
    let mut heap: BinaryHeap<Reverse<(u32, String)>> = BinaryHeap::new();

    dist.insert(src.to_string(), 0);
    heap.push(Reverse((0, src.to_string())));

    while let Some(Reverse((d, u))) = heap.pop() {
        if dist.get(&u).is_some_and(|&best| d > best) {
            continue;
        }
        let Some(edges) = graph.get(&u) else {
            continue;
        };
        let u_hops: Vec<(String, IpAddr)> = first_hops
            .get(&u)
            .map_or_default(|s| s.iter().cloned().collect());

        for adj in edges {
            let next_cost = d.saturating_add(adj.cost);
            let hop_set: Vec<(String, IpAddr)> = if u == src {
                vec![(adj.iface.clone(), adj.next_hop_ip)]
            } else {
                u_hops.clone()
            };
            let prev = dist.get(&adj.peer_node).copied();
            if prev.is_none_or(|p| next_cost < p) {
                dist.insert(adj.peer_node.clone(), next_cost);
                let entry = first_hops.entry(adj.peer_node.clone()).or_default();
                entry.clear();
                entry.extend(hop_set);
                heap.push(Reverse((next_cost, adj.peer_node.clone())));
            } else if prev == Some(next_cost) {
                first_hops
                    .entry(adj.peer_node.clone())
                    .or_default()
                    .extend(hop_set);
            }
        }
    }

    let mut out = BTreeMap::new();
    for (node, cost) in dist {
        let hops = first_hops
            .remove(&node)
            .map_or_default(|s| s.into_iter().collect());
        out.insert(node, (cost, hops));
    }
    out
}

/// Appends converged `OSPFv3` routes for `device_name` into `dynamic_by_vrf`.
pub fn append_ospfv3_rib_routes(
    device_name: &str,
    ospfv3_tables: &Ospfv3Tables,
    dynamic_by_vrf: &mut BTreeMap<String, Vec<RibRoute>>,
) {
    crate::eigrp_rip::append_vrf_rib_routes(device_name, ospfv3_tables, dynamic_by_vrf, |r| {
        Some(RibRoute {
            prefix: r.prefix,
            protocol: r.protocol,
            admin_distance: OSPF_ADMIN_DISTANCE,
            metric: r.cost,
            next_hop: r.next_hop.clone(),
            tag: None,
        })
    });
}

/// Incrementally advances `ospfv3_tables` in place, skipping full Dijkstra SPF on
/// iterations `> 1` when no redistributing `OSPFv3` VRF RIB changed, and returning
/// the set of `(node, vrf)` keys whose `OSPFv3` table changed on this iteration.
pub(crate) fn step_ospfv3_tables_dirty(
    iter: usize,
    snapshot: &NetworkSnapshot,
    adjacencies: &[Ospfv3Adjacency],
    packed_ribs: &BTreeMap<String, BTreeMap<String, PackedVrfRib>>,
    route_arena: &RouteArena,
    prev_dirty_rib_vrfs: &FxHashSet<NodeVrfKey>,
    ospfv3_tables: &mut Ospfv3Tables,
) -> FxHashSet<NodeVrfKey> {
    if iter > 1 {
        let any_redist_dirty =
            prev_dirty_rib_vrfs.iter().any(|(dev_name, vrf)| {
                snapshot.devices().get(dev_name).is_some_and(|d| {
                    d.neutral.routing.ospfv3_processes.iter().any(|p| {
                        p.vrf == *vrf && (p.redistribute_connected || p.redistribute_static)
                    })
                })
            });
        if !any_redist_dirty {
            return FxHashSet::default();
        }
    }

    let rib_source = (packed_ribs, route_arena);
    let next = compute_next_ospfv3_tables_with_source(snapshot, adjacencies, &rib_source);
    crate::eigrp_rip::diff_replace_full(ospfv3_tables, next)
}

/// Incrementally advances `bgp_v6_tables` in place, skipping recomputation on
/// iterations `> 1` when neither any `BGPv6` VRF RIB nor any `BGPv6` table changed,
/// and returning the set of `(node, vrf)` keys whose `BGPv6` table changed.
#[allow(clippy::too_many_arguments)]
pub(crate) fn step_bgp_v6_tables_dirty(
    iter: usize,
    snapshot: &NetworkSnapshot,
    topology: &SynthesizedTopology,
    packed_ribs: &BTreeMap<String, BTreeMap<String, PackedVrfRib>>,
    route_arena: &RouteArena,
    prev_dirty_rib_vrfs: &FxHashSet<NodeVrfKey>,
    prev_dirty_bgp_v6_vrfs: &FxHashSet<NodeVrfKey>,
    bgp_v6_tables: &mut BgpV6Tables,
) -> FxHashSet<NodeVrfKey> {
    if iter > 1 && prev_dirty_bgp_v6_vrfs.is_empty() {
        let any_v6_rib_dirty = prev_dirty_rib_vrfs.iter().any(|(dev_name, vrf)| {
            snapshot.devices().get(dev_name).is_some_and(|d| {
                d.neutral.routing.bgp_processes.iter().any(|p| {
                    p.vrf == *vrf && p.ipv6_unicast.as_ref().is_some_and(|v6| !v6.is_empty())
                })
            })
        });
        if !any_v6_rib_dirty {
            return FxHashSet::default();
        }
    }

    let rib_source = (packed_ribs, route_arena);
    let next =
        compute_next_bgp_v6_tables_with_source(snapshot, topology, &rib_source, bgp_v6_tables);
    crate::eigrp_rip::diff_replace_full(bgp_v6_tables, next)
}

// ===========================================================================
// MP-BGP IPv6 Unicast Convergence
// ===========================================================================

#[derive(Debug, Clone)]
struct BgpV6Session {
    local_node: String,
    vrf: String,
    local_ip: Ipv6Addr,
    peer_node: String,
    peer_ip: Ipv6Addr,
    egress_iface: Option<String>,
    is_ebgp: bool,
    local_as: u32,
    peer_as: u32,
}

/// Computes the next MP-BGP IPv6 unicast iteration across all devices in `snapshot`.
#[must_use]
pub fn compute_next_bgp_v6_tables(
    snapshot: &NetworkSnapshot,
    topology: &SynthesizedTopology,
    ribs: &BTreeMap<String, BTreeMap<String, VrfRib>>,
    prev_tables: &BgpV6Tables,
) -> BgpV6Tables {
    compute_next_bgp_v6_tables_with_source(snapshot, topology, ribs, prev_tables)
}

#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
fn compute_next_bgp_v6_tables_with_source<S: V6RibSource>(
    snapshot: &NetworkSnapshot,
    topology: &SynthesizedTopology,
    ribs: &S,
    prev_tables: &BgpV6Tables,
) -> BgpV6Tables {
    // 1. Index global IPv6 interface addresses -> (node, vrf, iface) for non-link-local peer lookup.
    let mut v6_owner: BTreeMap<(String, Ipv6Addr), String> = BTreeMap::new();
    for (node, dev) in snapshot.devices() {
        for iface in dev.neutral.interfaces.values() {
            if !iface.is_enabled() {
                continue;
            }
            let vrf = iface.vrf().unwrap_or(DEFAULT_VRF);
            for &p in iface.ipv6_addresses() {
                if !is_ipv6_link_local(p.addr()) {
                    v6_owner.insert((vrf.to_string(), p.addr()), node.clone());
                }
            }
        }
    }

    // 2. Originate local IPv6 BGP routes per (node, vrf).
    let mut candidates: BTreeMap<NodeVrfKey, BTreeMap<IpPrefix, Vec<BgpV6Route>>> = BTreeMap::new();

    for (node, dev) in snapshot.devices() {
        for proc in &dev.neutral.routing.bgp_processes {
            let Some(v6_cfg) = &proc.ipv6_unicast else {
                continue;
            };
            if v6_cfg.is_empty() {
                continue;
            }
            let router_id = effective_bgp_router_id(&dev.neutral, proc);
            let nv_key = (node.clone(), proc.vrf.clone());

            let weight = proc.default_local_weight.unwrap_or(LOCAL_BGP_WEIGHT);
            let mut push_local = |prefix: IpPrefix, origin: BgpOrigin| {
                candidates
                    .entry(nv_key.clone())
                    .or_default()
                    .entry(prefix)
                    .or_default()
                    .push(BgpV6Route {
                        prefix,
                        next_hop: Ipv6Addr::UNSPECIFIED,
                        egress_iface: None,
                        is_ebgp: false,
                        weight,
                        local_preference: DEFAULT_BGP_LOCAL_PREFERENCE,
                        as_path: Vec::new(),
                        origin,
                        med: 0,
                        communities: BTreeSet::new(),
                        tag: None,
                        origin_router_id: router_id,
                        peer_ip: Ipv6Addr::UNSPECIFIED,
                        locally_originated: true,
                    });
            };

            // Explicitly configured `network <v6>` statements.
            for &net in &v6_cfg.networks {
                let prefix = IpPrefix::V6(net.canonical());
                if ribs.has_prefix(node, &proc.vrf, prefix) {
                    push_local(prefix, BgpOrigin::Igp);
                }
            }

            // Redistribution of connected / static IPv6 routes.
            if v6_cfg.redistribute_connected || v6_cfg.redistribute_static {
                for prefix in ribs.redistributable_prefixes(
                    node,
                    &proc.vrf,
                    Ospfv3AddressFamily::Ipv6Unicast,
                    v6_cfg.redistribute_connected,
                    v6_cfg.redistribute_static,
                ) {
                    push_local(prefix, BgpOrigin::Incomplete);
                }
            }
        }
    }

    // 3. Resolve established MP-BGP IPv6 sessions and exchange routes from prev_tables.
    for (node, dev) in snapshot.devices() {
        for proc in &dev.neutral.routing.bgp_processes {
            let Some(v6_cfg) = &proc.ipv6_unicast else {
                continue;
            };

            for local_v6_nbr in &v6_cfg.activated_neighbors {
                let Some(session) = resolve_bgp_v6_session(
                    topology,
                    &v6_owner,
                    ribs,
                    node,
                    &dev.neutral,
                    proc,
                    local_v6_nbr.peer_ip,
                ) else {
                    continue;
                };
                let Some(peer_dev) = snapshot.devices().get(&session.peer_node) else {
                    continue;
                };
                let Some(peer_proc) = peer_dev
                    .neutral
                    .routing
                    .bgp_processes
                    .iter()
                    .find(|p| p.vrf == session.vrf && p.local_as == session.peer_as)
                else {
                    continue;
                };
                let Some(peer_v6_cfg) = &peer_proc.ipv6_unicast else {
                    continue;
                };
                let Some(peer_v6_nbr) = peer_v6_cfg.neighbor(session.local_ip) else {
                    continue;
                };
                let peer_nbr = peer_proc.neighbors.get(&IpAddr::V6(session.local_ip));
                let local_nbr = proc.neighbors.get(&IpAddr::V6(session.peer_ip));

                let peer_nv_key = (session.peer_node.clone(), session.vrf.clone());
                let Some(peer_routes) = prev_tables.get(&peer_nv_key) else {
                    continue;
                };

                let peer_router_id = effective_bgp_router_id(&peer_dev.neutral, peer_proc);
                let is_rr_session = peer_nbr.is_some_and(|n| n.route_reflector_client)
                    || local_nbr.is_some_and(|n| n.route_reflector_client);
                let export_pol_name = peer_v6_nbr
                    .route_policy_out
                    .as_deref()
                    .or_else(|| peer_nbr.and_then(|n| n.export_policy.as_deref()));
                let import_pol_name = local_v6_nbr
                    .route_policy_in
                    .as_deref()
                    .or_else(|| local_nbr.and_then(|n| n.import_policy.as_deref()));
                let peer_next_hop_self =
                    peer_v6_nbr.next_hop_self || peer_nbr.is_some_and(|n| n.next_hop_self);

                let local_nv_key = (session.local_node.clone(), session.vrf.clone());

                for route in peer_routes.values() {
                    // iBGP split-horizon: do not re-advertise iBGP-learned routes to another iBGP peer
                    // unless route reflection is configured.
                    if !session.is_ebgp
                        && !route.locally_originated
                        && !route.is_ebgp
                        && !is_rr_session
                    {
                        continue;
                    }

                    // Build export RoutePolicyContext.
                    let mut ctx = RoutePolicyContext::new(route.prefix);
                    ctx.local_preference = if session.is_ebgp {
                        DEFAULT_BGP_LOCAL_PREFERENCE
                    } else {
                        route.local_preference
                    };
                    ctx.metric = route.med;
                    ctx.as_path.clone_from(&route.as_path);
                    ctx.communities.clone_from(&route.communities);
                    ctx.origin = Some(route.origin);
                    ctx.tag = route.tag;
                    ctx.source_protocol = Some(RouteSourceProtocol::Bgp);
                    ctx.is_external_route = route.is_ebgp;

                    if !eval_bgp_v6_policy(&peer_dev.neutral, export_pol_name, &mut ctx) {
                        continue;
                    }

                    // Prepend peer's ASN on eBGP export.
                    if session.is_ebgp {
                        ctx.as_path.insert(0, session.peer_as);
                    }

                    // AS-path loop detection on receiving router.
                    if ctx.as_path.contains(&session.local_as) {
                        continue;
                    }

                    // Determine next-hop and optional bound egress interface.
                    let (mut next_hop, mut egress_iface) =
                        if session.is_ebgp || route.locally_originated || peer_next_hop_self {
                            (session.peer_ip, session.egress_iface.clone())
                        } else {
                            (route.next_hop, None)
                        };
                    apply_v6_nh_override(ctx.next_hop, &mut next_hop, &mut egress_iface);

                    // Evaluate import policy on receiving router.
                    if import_pol_name.is_some() {
                        ctx.next_hop = None;
                        if !eval_bgp_v6_policy(&dev.neutral, import_pol_name, &mut ctx) {
                            continue;
                        }
                        apply_v6_nh_override(ctx.next_hop, &mut next_hop, &mut egress_iface);
                    }

                    // Verify next-hop reachability:
                    // - Bound interface (including fe80:: link-local on direct L3 link) is directly reachable.
                    // - Unbound link-local next-hop (e.g. iBGP without next-hop-self) is unreachable.
                    // - Global unicast next-hop must resolve in local VrfRib.
                    if egress_iface.is_none() {
                        if is_ipv6_link_local(next_hop) {
                            continue;
                        }
                        if !ribs.has_lpm(node, &proc.vrf, IpAddr::V6(next_hop)) {
                            continue;
                        }
                    }

                    let weight = ctx
                        .weight
                        .or_else(|| local_nbr.and_then(|n| n.weight))
                        .unwrap_or(0);
                    candidates
                        .entry(local_nv_key.clone())
                        .or_default()
                        .entry(route.prefix)
                        .or_default()
                        .push(BgpV6Route {
                            prefix: route.prefix,
                            next_hop,
                            egress_iface,
                            is_ebgp: session.is_ebgp,
                            weight,
                            local_preference: ctx.local_preference,
                            as_path: ctx.as_path,
                            origin: ctx.origin.unwrap_or(route.origin),
                            med: ctx.metric,
                            communities: ctx.communities,
                            tag: ctx.tag,
                            origin_router_id: peer_router_id,
                            peer_ip: session.peer_ip,
                            locally_originated: false,
                        });
                }
            }
        }
    }

    // 4. Deterministic RFC 4271 best-path selection per (node, vrf, prefix).
    let mut next_tables: BgpV6Tables = BTreeMap::new();
    for (nv_key, by_prefix) in candidates {
        let mut best_map: BTreeMap<IpPrefix, BgpV6Route> = BTreeMap::new();
        for (prefix, mut routes) in by_prefix {
            routes.sort_by(compare_bgp_v6_routes);
            if let Some(best) = routes.into_iter().next() {
                best_map.insert(prefix, best);
            }
        }
        if !best_map.is_empty() {
            next_tables.insert(nv_key, best_map);
        }
    }

    next_tables
}

fn eval_bgp_v6_policy(
    model: &NeutralConfig,
    pol_name: Option<&str>,
    ctx: &mut RoutePolicyContext,
) -> bool {
    let Some(name) = pol_name else {
        return true;
    };
    let Some(policy) = model.policy.route_policies.get(name) else {
        return true;
    };
    evaluate_route_policy_full(
        policy,
        ctx,
        &model.policy.prefix_lists,
        &model.policy.community_lists,
        &model.policy.as_path_lists,
        model.ipv4_acls_or_empty(),
        &model.policy.route_policies,
    )
}

fn apply_v6_nh_override(
    override_ip: Option<IpAddr>,
    next_hop: &mut Ipv6Addr,
    egress_iface: &mut Option<String>,
) {
    if let Some(IpAddr::V6(override_nh)) = override_ip {
        *next_hop = override_nh;
        if !is_ipv6_link_local(override_nh) {
            *egress_iface = None;
        }
    }
}

fn resolve_bgp_v6_session<S: V6RibSource>(
    topology: &SynthesizedTopology,
    v6_owner: &BTreeMap<(String, Ipv6Addr), String>,
    ribs: &S,
    local_node: &str,
    local_model: &NeutralConfig,
    local_proc: &BgpProcess,
    peer_ip: Ipv6Addr,
) -> Option<BgpV6Session> {
    let nbr = local_proc.neighbors.get(&IpAddr::V6(peer_ip))?;
    if !nbr.enabled {
        return None;
    }
    let peer_as = nbr.remote_as?;
    let is_ebgp = peer_as != local_proc.local_as;

    let make_session = |local_ip, peer_node, egress_iface| BgpV6Session {
        local_node: local_node.to_string(),
        vrf: local_proc.vrf.clone(),
        local_ip,
        peer_node,
        peer_ip,
        egress_iface,
        is_ebgp,
        local_as: local_proc.local_as,
        peer_as,
    };

    // 1. Check direct L3 edges first (mandatory for fe80:: link-local peers and 1-hop eBGP).
    for edge in topology.layer3.edges() {
        if edge.node1.node != local_node
            || edge.vrf != local_proc.vrf
            || edge.ip2 != IpAddr::V6(peer_ip)
        {
            continue;
        }
        let IpAddr::V6(local_ip) = edge.ip1 else {
            continue;
        };
        if let Some(src_iface) = &nbr.update_source
            && edge.node1.interface != *src_iface
        {
            continue;
        }
        return Some(make_session(
            local_ip,
            edge.node2.node.clone(),
            Some(edge.node1.interface.clone()),
        ));
    }

    // Link-local peers must be directly connected; 1-hop eBGP without multihop requires a direct L3 edge.
    if is_ipv6_link_local(peer_ip) || (is_ebgp && nbr.ebgp_multihop.is_none()) {
        return None;
    }

    // 2. Non-direct session (iBGP or multihop eBGP): verify reachability via VRF RIB.
    let peer_node = v6_owner.get(&(local_proc.vrf.clone(), peer_ip))?.clone();
    if !ribs.has_lpm(local_node, &local_proc.vrf, IpAddr::V6(peer_ip)) {
        return None;
    }

    let local_ip = resolve_local_bgp_v6_ip(local_model, &local_proc.vrf, nbr)?;
    Some(make_session(local_ip, peer_node, None))
}

fn first_global_v6(iface: &hier_config_ir::NeutralInterface) -> Option<Ipv6Addr> {
    iface
        .ipv6_addresses()
        .iter()
        .find(|p| !is_ipv6_link_local(p.addr()))
        .map(|p| p.addr())
}

fn resolve_local_bgp_v6_ip(
    model: &NeutralConfig,
    vrf: &str,
    nbr: &BgpNeighbor,
) -> Option<Ipv6Addr> {
    if let Some(IpAddr::V6(ip)) = nbr.local_address {
        return Some(ip);
    }
    if let Some(src_iface) = &nbr.update_source
        && let Some(iface) = model.interfaces.get(src_iface).filter(|i| i.is_enabled())
        && let Some(ip) = first_global_v6(iface)
    {
        return Some(ip);
    }
    model
        .interfaces
        .values()
        .filter(|i| i.is_enabled() && i.vrf().unwrap_or(DEFAULT_VRF) == vrf)
        .find_map(first_global_v6)
}

fn compare_bgp_v6_routes(a: &BgpV6Route, b: &BgpV6Route) -> std::cmp::Ordering {
    b.weight
        .cmp(&a.weight)
        .then_with(|| b.local_preference.cmp(&a.local_preference))
        .then_with(|| b.locally_originated.cmp(&a.locally_originated))
        .then_with(|| a.as_path.len().cmp(&b.as_path.len()))
        .then_with(|| a.origin.cmp(&b.origin))
        .then_with(|| a.med.cmp(&b.med))
        .then_with(|| b.is_ebgp.cmp(&a.is_ebgp))
        .then_with(|| a.origin_router_id.cmp(&b.origin_router_id))
        .then_with(|| a.peer_ip.cmp(&b.peer_ip))
}

/// Appends converged non-locally-originated MP-BGP IPv6 unicast routes for
/// `device_name` into `dynamic_by_vrf`.
pub fn append_bgp_v6_rib_routes(
    device_name: &str,
    bgp_v6_tables: &BgpV6Tables,
    dynamic_by_vrf: &mut BTreeMap<String, Vec<RibRoute>>,
) {
    let lower = (device_name.to_string(), String::new());
    for ((node, vrf), by_prefix) in bgp_v6_tables
        .range(lower..)
        .take_while(|((n, _), _)| n == device_name)
    {
        debug_assert_eq!(node, device_name);
        let target = dynamic_by_vrf.entry(vrf.clone()).or_default();
        for route in by_prefix.values() {
            if route.locally_originated {
                continue;
            }
            let (protocol, admin_distance) = if route.is_ebgp {
                (RouteProtocol::Ebgp, EBGP_ADMIN_DISTANCE)
            } else {
                (RouteProtocol::Ibgp, IBGP_ADMIN_DISTANCE)
            };
            let next_hop = route.egress_iface.as_ref().map_or_else(
                || RibNextHop::Ip {
                    address: IpAddr::V6(route.next_hop),
                },
                |iface| RibNextHop::InterfaceAndIp {
                    interface: iface.clone(),
                    address: IpAddr::V6(route.next_hop),
                },
            );
            target.push(RibRoute {
                prefix: route.prefix,
                protocol,
                admin_distance,
                metric: route.med,
                next_hop,
                tag: route.tag,
            });
        }
    }
}

/// Returns `true` if `snapshot` contains any `OSPFv3` process or interface binding.
#[must_use]
pub fn has_ospfv3(snapshot: &NetworkSnapshot) -> bool {
    snapshot.devices().values().any(|d| {
        !d.neutral.routing.ospfv3_processes.is_empty()
            || d.neutral.interfaces.values().any(|i| i.ospfv3().is_some())
    })
}

/// Returns `true` if `snapshot` contains any MP-BGP IPv6 unicast configuration.
#[must_use]
pub fn has_bgp_v6(snapshot: &NetworkSnapshot) -> bool {
    snapshot.devices().values().any(|d| {
        d.neutral
            .routing
            .bgp_processes
            .iter()
            .any(|p| p.ipv6_unicast.as_ref().is_some_and(|v6| !v6.is_empty()))
    })
}

/// Helper to check whether `BgpIpv6Neighbor` list contains `peer_ip`.
#[must_use]
pub fn is_bgp_v6_neighbor_activated(neighbors: &[BgpIpv6Neighbor], peer_ip: Ipv6Addr) -> bool {
    neighbors.iter().any(|n| n.peer_ip == peer_ip)
}

/// Helper returning all `OSPFv3` process IDs configured on `model` in `vrf`.
#[must_use]
pub fn ospfv3_processes_in_vrf<'a>(model: &'a NeutralConfig, vrf: &str) -> Vec<&'a Ospfv3Process> {
    model
        .routing
        .ospfv3_processes
        .iter()
        .filter(|p| p.vrf == vrf)
        .collect()
}
