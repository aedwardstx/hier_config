//! Per-VRF connected and static Routing Information Base (RIB) computation.
//!
//! Computes active routes per `(Device, VRF)` (and for [`HostEndpoint`]s) with:
//! - Connected routes from administratively enabled Layer 3 interfaces (`AD = 0`)
//! - Static routes (`AD = 1` default, or configured administrative distance)
//! - Administrative distance ranking and deterministic ECMP tie-breaking
//! - Recursive next-hop IP resolution with cycle and [`MAX_RECURSION_DEPTH`] guards
//! - `Null0`/discard routes and inter-VRF route leaking (`NextVrf`)

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use hier_config_ir::{
    DEFAULT_VRF, IpPrefix, Ipv4Prefix, Ipv6Prefix, NeutralConfig, StaticRoute, StaticRouteNextHop,
    SwitchportMode,
};
use hier_config_topology::HostEndpoint;
use serde::{Deserialize, Serialize};

/// Administrative distance for directly connected routes.
pub const CONNECTED_ADMIN_DISTANCE: u8 = 0;

/// Default administrative distance for static routes when not explicitly configured.
pub const DEFAULT_STATIC_ADMIN_DISTANCE: u8 = 1;

/// Administrative distance for external BGP (eBGP) routes.
pub const EBGP_ADMIN_DISTANCE: u8 = 20;

/// Administrative distance for OSPF routes.
pub const OSPF_ADMIN_DISTANCE: u8 = 110;

/// Administrative distance for IS-IS routes.
pub const ISIS_ADMIN_DISTANCE: u8 = 115;

/// Administrative distance for internal BGP (iBGP) routes.
pub const IBGP_ADMIN_DISTANCE: u8 = 200;

/// Administrative distance for EVPN Type-5 (symmetric IRB) routes.
pub const EVPN_ADMIN_DISTANCE: u8 = 200;

/// Maximum recursive next-hop resolution depth to prevent unbounded recursion.
pub const MAX_RECURSION_DEPTH: usize = 16;

/// Protocol source for a [`RibRoute`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteProtocol {
    /// Directly connected interface subnet.
    Connected,
    /// Administratively configured static route.
    Static,
    /// OSPF intra-area route.
    Ospf,
    /// OSPF inter-area summary route.
    OspfInterArea,
    /// OSPF Type-1 external route (cumulative internal + external cost).
    OspfE1,
    /// OSPF Type-2 external route (external metric + forwarder cost tie-breaker).
    OspfE2,
    /// IS-IS Level 1 (intra-area) route.
    IsisL1,
    /// IS-IS Level 2 (inter-area backbone) route.
    IsisL2,
    /// External BGP (eBGP) route.
    Ebgp,
    /// Internal BGP (iBGP) route.
    Ibgp,
    /// BGP EVPN Type-5 (IP prefix / symmetric IRB) route.
    EvpnType5,
}

/// Forwarding target stored in a [`RibRoute`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RibNextHop {
    /// Directly connected interface subnet.
    Connected {
        /// Canonical egress interface name.
        interface: String,
    },
    /// Next-hop IP address requiring recursive RIB lookup.
    Ip {
        /// Next-hop IP address.
        address: IpAddr,
    },
    /// Egress interface without an explicit next-hop IP.
    Interface {
        /// Canonical egress interface name.
        interface: String,
    },
    /// Explicit egress interface paired with a next-hop IP.
    InterfaceAndIp {
        /// Canonical egress interface name.
        interface: String,
        /// Next-hop IP address.
        address: IpAddr,
    },
    /// Discard / `Null0` blackhole route.
    Discard,
    /// Inter-VRF route leaking target.
    NextVrf {
        /// Target VRF name.
        vrf: String,
    },
}

/// Concrete forwarding target produced after resolving a [`RibNextHop`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ResolvedNextHop {
    /// Forward out `egress_iface`, optionally ARP/ND-ing for `arp_ip`.
    Forward {
        /// Canonical egress interface name.
        egress_iface: String,
        /// Explicit next-hop IP to resolve via L2/L3 neighbor lookup, or `None` for interface-only.
        arp_ip: Option<IpAddr>,
    },
    /// Deliver to a directly connected subnet on `iface`.
    DeliverToSubnet {
        /// Canonical egress interface name.
        iface: String,
    },
    /// Drop matching packets (`Null0` / discard).
    DropNullRoute,
    /// Continue forwarding lookup in another VRF.
    NextVrf {
        /// Target VRF name.
        vrf: String,
    },
}

/// Single active route entry in a [`VrfRib`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct RibRoute {
    /// Canonical destination prefix (host bits cleared).
    pub prefix: IpPrefix,
    /// Route source protocol.
    pub protocol: RouteProtocol,
    /// Administrative distance (lower is preferred).
    pub admin_distance: u8,
    /// Route metric (lower is preferred on AD tie).
    pub metric: u32,
    /// Next-hop target.
    pub next_hop: RibNextHop,
    /// Optional administrative route tag.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tag: Option<u32>,
}

/// Per-VRF Routing Information Base holding active best routes keyed by canonical prefix.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VrfRib {
    vrf: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    routes: BTreeMap<IpPrefix, Vec<RibRoute>>,
}

impl VrfRib {
    /// Creates an empty [`VrfRib`] for `vrf`.
    pub fn new(vrf: impl Into<String>) -> Self {
        Self {
            vrf: vrf.into(),
            routes: BTreeMap::new(),
        }
    }

    /// Returns the VRF name.
    pub fn vrf(&self) -> &str {
        &self.vrf
    }

    /// Returns the map of canonical prefixes to their winning ECMP route sets.
    pub const fn routes(&self) -> &BTreeMap<IpPrefix, Vec<RibRoute>> {
        &self.routes
    }

    /// Returns all active routes across all prefixes in deterministic order.
    pub fn all_routes(&self) -> Vec<&RibRoute> {
        self.routes.values().flat_map(|v| v.iter()).collect()
    }

    /// Returns the winning ECMP routes for `prefix`, if present.
    pub fn routes_for_prefix(&self, prefix: IpPrefix) -> Option<&[RibRoute]> {
        self.routes
            .get(&canonical_prefix(prefix))
            .map(Vec::as_slice)
    }

    /// Returns the number of distinct prefixes in this RIB.
    pub fn len(&self) -> usize {
        self.routes.len()
    }

    /// Returns `true` if this RIB contains no routes.
    pub fn is_empty(&self) -> bool {
        self.routes.is_empty()
    }

    /// Performs a longest-prefix match for `ip` against this RIB.
    pub fn longest_prefix_match(&self, ip: IpAddr) -> Option<(IpPrefix, &[RibRoute])> {
        let mut best: Option<(IpPrefix, &[RibRoute])> = None;
        for (&prefix, routes) in &self.routes {
            if !prefix_contains(prefix, ip) {
                continue;
            }
            let replace = match best {
                None => true,
                Some((best_prefix, _)) => prefix.prefix_len() > best_prefix.prefix_len(),
            };
            if replace {
                best = Some((prefix, routes.as_slice()));
            }
        }
        best
    }

    /// Resolves a [`RibRoute`] in this RIB into zero or more concrete [`ResolvedNextHop`]s.
    ///
    /// Guards against cyclic recursive next-hops and enforces [`MAX_RECURSION_DEPTH`].
    pub fn resolve_route(&self, route: &RibRoute) -> Vec<ResolvedNextHop> {
        let mut visited = BTreeSet::new();
        visited.insert(route.prefix);
        let mut out = BTreeSet::new();
        self.resolve_next_hop(&route.next_hop, 0, &mut visited, &mut out);
        out.into_iter().collect()
    }

    fn resolve_next_hop(
        &self,
        next_hop: &RibNextHop,
        depth: usize,
        visited: &mut BTreeSet<IpPrefix>,
        out: &mut BTreeSet<ResolvedNextHop>,
    ) {
        if depth > MAX_RECURSION_DEPTH {
            return;
        }
        match next_hop {
            RibNextHop::Connected { interface } => {
                out.insert(ResolvedNextHop::DeliverToSubnet {
                    iface: interface.clone(),
                });
            }
            RibNextHop::Interface { interface } => {
                out.insert(ResolvedNextHop::Forward {
                    egress_iface: interface.clone(),
                    arp_ip: None,
                });
            }
            RibNextHop::InterfaceAndIp { interface, address } => {
                out.insert(ResolvedNextHop::Forward {
                    egress_iface: interface.clone(),
                    arp_ip: Some(*address),
                });
            }
            RibNextHop::Discard => {
                out.insert(ResolvedNextHop::DropNullRoute);
            }
            RibNextHop::NextVrf { vrf } => {
                out.insert(ResolvedNextHop::NextVrf { vrf: vrf.clone() });
            }
            RibNextHop::Ip { address } => {
                self.resolve_recursive_ip(*address, depth, visited, out);
            }
        }
    }

    fn resolve_recursive_ip(
        &self,
        target_ip: IpAddr,
        depth: usize,
        visited: &mut BTreeSet<IpPrefix>,
        out: &mut BTreeSet<ResolvedNextHop>,
    ) {
        if depth >= MAX_RECURSION_DEPTH {
            return;
        }
        let Some((matched_prefix, routes)) = self.longest_prefix_match(target_ip) else {
            return;
        };
        if !visited.insert(matched_prefix) {
            return;
        }
        for route in routes {
            match &route.next_hop {
                RibNextHop::Connected { interface } | RibNextHop::Interface { interface } => {
                    out.insert(ResolvedNextHop::Forward {
                        egress_iface: interface.clone(),
                        arp_ip: Some(target_ip),
                    });
                }
                RibNextHop::InterfaceAndIp { interface, address } => {
                    out.insert(ResolvedNextHop::Forward {
                        egress_iface: interface.clone(),
                        arp_ip: Some(*address),
                    });
                }
                RibNextHop::Discard => {
                    out.insert(ResolvedNextHop::DropNullRoute);
                }
                RibNextHop::NextVrf { vrf } => {
                    out.insert(ResolvedNextHop::NextVrf { vrf: vrf.clone() });
                }
                RibNextHop::Ip { address } => {
                    self.resolve_recursive_ip(*address, depth + 1, visited, out);
                }
            }
        }
        visited.remove(&matched_prefix);
    }
}

/// Computes per-VRF connected and static RIBs for a single [`NeutralConfig`] device.
pub fn compute_device_ribs(config: &NeutralConfig) -> BTreeMap<String, VrfRib> {
    let mut vrf_names: BTreeSet<String> = BTreeSet::new();
    vrf_names.insert(DEFAULT_VRF.to_string());
    for vrf in config.vrfs.keys() {
        vrf_names.insert(vrf.clone());
    }
    for iface in config.interfaces.values() {
        if let Some(vrf) = &iface.vrf {
            vrf_names.insert(vrf.clone());
        }
    }
    for route in &config.static_routes {
        vrf_names.insert(route.vrf.clone());
    }
    for ospf in &config.ospf_processes {
        vrf_names.insert(ospf.vrf.clone());
    }
    for isis in &config.isis_processes {
        vrf_names.insert(isis.vrf.clone());
    }
    for bgp in &config.bgp_processes {
        vrf_names.insert(bgp.vrf.clone());
    }

    let enabled_ifaces: BTreeSet<&str> = config
        .interfaces
        .values()
        .filter(|iface| iface.enabled)
        .map(|iface| iface.name.as_str())
        .collect();

    let mut per_vrf_connected: BTreeMap<String, Vec<RibRoute>> = BTreeMap::new();
    for vrf in &vrf_names {
        per_vrf_connected.insert(vrf.clone(), Vec::new());
    }

    collect_connected_routes(config, &mut per_vrf_connected);

    let mut per_vrf_statics: BTreeMap<String, Vec<&StaticRoute>> = BTreeMap::new();
    for route in &config.static_routes {
        per_vrf_statics
            .entry(route.vrf.clone())
            .or_default()
            .push(route);
    }

    let mut ribs = BTreeMap::new();
    for vrf in vrf_names {
        let connected = per_vrf_connected.remove(&vrf).unwrap_or_default();
        let statics = per_vrf_statics.remove(&vrf).unwrap_or_default();
        let rib = build_vrf_rib(&vrf, connected, &statics, &enabled_ifaces);
        ribs.insert(vrf, rib);
    }
    ribs
}

/// Computes per-VRF RIBs for a [`HostEndpoint`] (connected subnet + optional default gateway).
pub fn compute_host_ribs(host: &HostEndpoint) -> BTreeMap<String, VrfRib> {
    let vrf = host.effective_vrf().to_string();
    let mut ribs = BTreeMap::new();
    if !host.enabled {
        ribs.insert(vrf.clone(), VrfRib::new(vrf));
        return ribs;
    }

    let mut candidates = Vec::new();
    for &prefix in &host.ipv4_addresses {
        candidates.push(RibRoute {
            prefix: IpPrefix::V4(prefix.canonical()),
            protocol: RouteProtocol::Connected,
            admin_distance: CONNECTED_ADMIN_DISTANCE,
            metric: 0,
            next_hop: RibNextHop::Connected {
                interface: host.interface.clone(),
            },
            tag: None,
        });
    }
    for &prefix in &host.ipv6_addresses {
        candidates.push(RibRoute {
            prefix: IpPrefix::V6(prefix.canonical()),
            protocol: RouteProtocol::Connected,
            admin_distance: CONNECTED_ADMIN_DISTANCE,
            metric: 0,
            next_hop: RibNextHop::Connected {
                interface: host.interface.clone(),
            },
            tag: None,
        });
    }
    if let Some(gw) = host.gateway_ipv4
        && let Ok(default_v4) = Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0)
    {
        candidates.push(RibRoute {
            prefix: IpPrefix::V4(default_v4),
            protocol: RouteProtocol::Static,
            admin_distance: DEFAULT_STATIC_ADMIN_DISTANCE,
            metric: 0,
            next_hop: RibNextHop::InterfaceAndIp {
                interface: host.interface.clone(),
                address: IpAddr::V4(gw),
            },
            tag: None,
        });
    }
    if let Some(gw) = host.gateway_ipv6
        && let Ok(default_v6) = Ipv6Prefix::new(Ipv6Addr::UNSPECIFIED, 0)
    {
        candidates.push(RibRoute {
            prefix: IpPrefix::V6(default_v6),
            protocol: RouteProtocol::Static,
            admin_distance: DEFAULT_STATIC_ADMIN_DISTANCE,
            metric: 0,
            next_hop: RibNextHop::InterfaceAndIp {
                interface: host.interface.clone(),
                address: IpAddr::V6(gw),
            },
            tag: None,
        });
    }

    ribs.insert(vrf.clone(), rank_routes(&vrf, &candidates));
    ribs
}

fn collect_connected_routes(
    config: &NeutralConfig,
    per_vrf_connected: &mut BTreeMap<String, Vec<RibRoute>>,
) {
    for iface in config.interfaces.values() {
        if !iface.enabled || iface.bundle_id.is_some() {
            continue;
        }
        if matches!(
            iface.switchport_mode,
            Some(SwitchportMode::Access | SwitchportMode::Trunk)
        ) {
            continue;
        }
        let vrf = iface.vrf.as_deref().unwrap_or(DEFAULT_VRF);
        let bucket = per_vrf_connected.entry(vrf.to_string()).or_default();
        for &prefix in &iface.ipv4_addresses {
            bucket.push(RibRoute {
                prefix: IpPrefix::V4(prefix.canonical()),
                protocol: RouteProtocol::Connected,
                admin_distance: CONNECTED_ADMIN_DISTANCE,
                metric: 0,
                next_hop: RibNextHop::Connected {
                    interface: iface.name.clone(),
                },
                tag: None,
            });
        }
        for &prefix in &iface.ipv6_addresses {
            bucket.push(RibRoute {
                prefix: IpPrefix::V6(prefix.canonical()),
                protocol: RouteProtocol::Connected,
                admin_distance: CONNECTED_ADMIN_DISTANCE,
                metric: 0,
                next_hop: RibNextHop::Connected {
                    interface: iface.name.clone(),
                },
                tag: None,
            });
        }
    }
}

fn build_vrf_rib(
    vrf: &str,
    connected: Vec<RibRoute>,
    statics: &[&StaticRoute],
    enabled_ifaces: &BTreeSet<&str>,
) -> VrfRib {
    build_vrf_rib_with_dynamic(vrf, connected, statics, &[], enabled_ifaces)
}

/// Builds a [`VrfRib`] combining connected, static, and dynamic (OSPF/BGP) routes,
/// resolving recursive next-hops against all active candidates.
pub(crate) fn build_vrf_rib_with_dynamic(
    vrf: &str,
    connected: Vec<RibRoute>,
    statics: &[&StaticRoute],
    dynamic: &[RibRoute],
    enabled_ifaces: &BTreeSet<&str>,
) -> VrfRib {
    let mut direct_candidates = connected;
    let mut recursive_candidates = Vec::new();

    for &sr in statics {
        let Some(route) = static_to_rib_route(sr, enabled_ifaces) else {
            continue;
        };
        if matches!(route.next_hop, RibNextHop::Ip { .. }) {
            recursive_candidates.push(route);
        } else {
            direct_candidates.push(route);
        }
    }

    for route in dynamic {
        if matches!(route.next_hop, RibNextHop::Ip { .. }) {
            recursive_candidates.push(route.clone());
        } else {
            direct_candidates.push(route.clone());
        }
    }

    let mut current_rib = rank_routes(vrf, &direct_candidates);
    for _ in 0..=MAX_RECURSION_DEPTH {
        let mut active_candidates = direct_candidates.clone();
        for route in &recursive_candidates {
            if !current_rib.resolve_route(route).is_empty() {
                active_candidates.push(route.clone());
            }
        }
        let next_rib = rank_routes(vrf, &active_candidates);
        if next_rib == current_rib {
            break;
        }
        current_rib = next_rib;
    }

    current_rib
}

/// Recomputes per-VRF RIBs for `config` with additional per-VRF dynamic routes.
pub(crate) fn compute_device_ribs_with_dynamic(
    config: &NeutralConfig,
    dynamic_by_vrf: &BTreeMap<String, Vec<RibRoute>>,
) -> BTreeMap<String, VrfRib> {
    let mut vrf_names: BTreeSet<String> = BTreeSet::new();
    vrf_names.insert(DEFAULT_VRF.to_string());
    for vrf in config.vrfs.keys() {
        vrf_names.insert(vrf.clone());
    }
    for iface in config.interfaces.values() {
        if let Some(vrf) = &iface.vrf {
            vrf_names.insert(vrf.clone());
        }
    }
    for route in &config.static_routes {
        vrf_names.insert(route.vrf.clone());
    }
    for ospf in &config.ospf_processes {
        vrf_names.insert(ospf.vrf.clone());
    }
    for isis in &config.isis_processes {
        vrf_names.insert(isis.vrf.clone());
    }
    for bgp in &config.bgp_processes {
        vrf_names.insert(bgp.vrf.clone());
    }
    for vrf in dynamic_by_vrf.keys() {
        vrf_names.insert(vrf.clone());
    }

    let enabled_ifaces: BTreeSet<&str> = config
        .interfaces
        .values()
        .filter(|iface| iface.enabled)
        .map(|iface| iface.name.as_str())
        .collect();

    let mut per_vrf_connected: BTreeMap<String, Vec<RibRoute>> = BTreeMap::new();
    for vrf in &vrf_names {
        per_vrf_connected.insert(vrf.clone(), Vec::new());
    }
    collect_connected_routes(config, &mut per_vrf_connected);

    let mut per_vrf_statics: BTreeMap<String, Vec<&StaticRoute>> = BTreeMap::new();
    for route in &config.static_routes {
        per_vrf_statics
            .entry(route.vrf.clone())
            .or_default()
            .push(route);
    }

    let mut ribs = BTreeMap::new();
    for vrf in vrf_names {
        let connected = per_vrf_connected.remove(&vrf).unwrap_or_default();
        let statics = per_vrf_statics.remove(&vrf).unwrap_or_default();
        let dynamic = dynamic_by_vrf.get(&vrf).map_or(&[][..], Vec::as_slice);
        let rib = build_vrf_rib_with_dynamic(&vrf, connected, &statics, dynamic, &enabled_ifaces);
        ribs.insert(vrf, rib);
    }
    ribs
}

fn static_to_rib_route(sr: &StaticRoute, enabled_ifaces: &BTreeSet<&str>) -> Option<RibRoute> {
    let next_hop = match &sr.next_hop {
        StaticRouteNextHop::Ip { address } => RibNextHop::Ip { address: *address },
        StaticRouteNextHop::Interface { interface } => {
            if !enabled_ifaces.contains(interface.as_str()) {
                return None;
            }
            RibNextHop::Interface {
                interface: interface.clone(),
            }
        }
        StaticRouteNextHop::InterfaceAndIp { interface, address } => {
            if !enabled_ifaces.contains(interface.as_str()) {
                return None;
            }
            RibNextHop::InterfaceAndIp {
                interface: interface.clone(),
                address: *address,
            }
        }
        StaticRouteNextHop::Discard => RibNextHop::Discard,
        StaticRouteNextHop::NextVrf { vrf } => RibNextHop::NextVrf { vrf: vrf.clone() },
    };

    Some(RibRoute {
        prefix: canonical_prefix(sr.prefix),
        protocol: RouteProtocol::Static,
        admin_distance: sr.admin_distance.unwrap_or(DEFAULT_STATIC_ADMIN_DISTANCE),
        metric: 0,
        next_hop,
        tag: sr.tag,
    })
}

fn rank_routes(vrf: &str, candidates: &[RibRoute]) -> VrfRib {
    let mut grouped: BTreeMap<IpPrefix, Vec<RibRoute>> = BTreeMap::new();
    for route in candidates {
        grouped.entry(route.prefix).or_default().push(route.clone());
    }

    let mut winning = BTreeMap::new();
    for (prefix, mut routes) in grouped {
        let Some(best_ad) = routes.iter().map(|r| r.admin_distance).min() else {
            continue;
        };
        routes.retain(|r| r.admin_distance == best_ad);
        if let Some(best_ospf_rank) = routes
            .iter()
            .filter_map(|r| ospf_protocol_rank(r.protocol))
            .min()
        {
            routes.retain(|r| ospf_protocol_rank(r.protocol).is_none_or(|rk| rk == best_ospf_rank));
        }
        if routes.iter().any(|r| r.protocol == RouteProtocol::IsisL1) {
            routes.retain(|r| r.protocol != RouteProtocol::IsisL2);
        }
        let Some(best_metric) = routes.iter().map(|r| r.metric).min() else {
            continue;
        };
        routes.retain(|r| r.metric == best_metric);
        routes.sort();
        routes.dedup();
        winning.insert(prefix, routes);
    }

    VrfRib {
        vrf: vrf.to_string(),
        routes: winning,
    }
}

const fn ospf_protocol_rank(protocol: RouteProtocol) -> Option<u8> {
    match protocol {
        RouteProtocol::Ospf => Some(0),
        RouteProtocol::OspfInterArea => Some(1),
        RouteProtocol::OspfE1 => Some(2),
        RouteProtocol::OspfE2 => Some(3),
        _ => None,
    }
}

/// Returns the canonical (host-bits-cleared) form of an [`IpPrefix`].
pub const fn canonical_prefix(prefix: IpPrefix) -> IpPrefix {
    match prefix {
        IpPrefix::V4(v4) => IpPrefix::V4(v4.canonical()),
        IpPrefix::V6(v6) => IpPrefix::V6(v6.canonical()),
    }
}

/// Returns `true` if `ip` has the same address family as `prefix` and falls within it.
pub const fn prefix_contains(prefix: IpPrefix, ip: IpAddr) -> bool {
    match (prefix, ip) {
        (IpPrefix::V4(v4), IpAddr::V4(addr)) => v4.contains(addr),
        (IpPrefix::V6(v6), IpAddr::V6(addr)) => v6.contains(addr),
        _ => false,
    }
}
