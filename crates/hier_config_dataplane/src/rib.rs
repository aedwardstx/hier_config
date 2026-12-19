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
    DEFAULT_VRF, IpPrefix, Ipv4Prefix, Ipv6Prefix, NeutralConfig, RoutePolicy, RoutePolicyContext,
    RouteSourceProtocol, StaticRoute, StaticRouteNextHop, SwitchportMode, TrackKind, TrackObject,
    evaluate_route_policy_full,
};
use hier_config_topology::HostEndpoint;
use rustc_hash::{FxHashMap, FxHashSet};
use serde::{Deserialize, Serialize};

/// Administrative distance for directly connected routes.
pub const CONNECTED_ADMIN_DISTANCE: u8 = 0;

/// Default administrative distance for static routes when not explicitly configured.
pub const DEFAULT_STATIC_ADMIN_DISTANCE: u8 = 1;

/// Administrative distance for external BGP (eBGP) routes.
pub const EBGP_ADMIN_DISTANCE: u8 = 20;

/// Administrative distance for internal EIGRP routes.
pub const EIGRP_INTERNAL_AD: u8 = 90;

/// Administrative distance for OSPF routes.
pub const OSPF_ADMIN_DISTANCE: u8 = 110;

/// Administrative distance for IS-IS routes.
pub const ISIS_ADMIN_DISTANCE: u8 = 115;

/// Administrative distance for RIP routes.
pub const RIP_AD: u8 = 120;

/// Administrative distance for external EIGRP routes.
pub const EIGRP_EXTERNAL_AD: u8 = 170;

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
    /// EIGRP internal route (default AD 90).
    EigrpInternal,
    /// EIGRP external (redistributed) route (default AD 170).
    EigrpExternal,
    /// RIP route (default AD 120).
    Rip,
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
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct VrfRib {
    vrf: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    routes: BTreeMap<IpPrefix, Vec<RibRoute>>,
    #[serde(skip)]
    v4_len_mask: u64,
    #[serde(skip)]
    v6_len_mask: [u64; 3],
}

impl PartialEq for VrfRib {
    fn eq(&self, other: &Self) -> bool {
        self.vrf == other.vrf && self.routes == other.routes
    }
}

impl Eq for VrfRib {}

const fn record_prefix_len_mask(
    prefix: IpPrefix,
    v4_len_mask: &mut u64,
    v6_len_mask: &mut [u64; 3],
) {
    match prefix {
        IpPrefix::V4(v4) => {
            *v4_len_mask |= 1u64 << v4.prefix_len();
        }
        IpPrefix::V6(v6) => {
            let len = v6.prefix_len() as usize;
            v6_len_mask[len / 64] |= 1u64 << (len % 64);
        }
    }
}

impl VrfRib {
    /// Creates an empty [`VrfRib`] for `vrf`.
    pub fn new(vrf: impl Into<String>) -> Self {
        Self {
            vrf: vrf.into(),
            routes: BTreeMap::new(),
            v4_len_mask: 0,
            v6_len_mask: [0; 3],
        }
    }

    /// Constructs a [`VrfRib`] from a pre-built canonical prefix-to-routes map.
    pub(crate) fn from_routes_map(
        vrf: impl Into<String>,
        routes: BTreeMap<IpPrefix, Vec<RibRoute>>,
    ) -> Self {
        let mut rib = Self {
            vrf: vrf.into(),
            routes,
            v4_len_mask: 0,
            v6_len_mask: [0; 3],
        };
        rib.rebuild_len_masks();
        rib
    }

    /// Packs this RIB into a compact [`crate::route_arena::PackedVrfRib`] backed by `arena`.
    #[must_use]
    pub fn to_packed(
        &self,
        arena: &mut crate::route_arena::RouteArena,
    ) -> crate::route_arena::PackedVrfRib {
        crate::route_arena::PackedVrfRib::from_vrf_rib(self, arena)
    }

    fn rebuild_len_masks(&mut self) {
        self.v4_len_mask = 0;
        self.v6_len_mask = [0; 3];
        for &prefix in self.routes.keys() {
            record_prefix_len_mask(prefix, &mut self.v4_len_mask, &mut self.v6_len_mask);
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
        if self.routes.is_empty() {
            return None;
        }
        match ip {
            IpAddr::V4(v4) if self.v4_len_mask != 0 => {
                let ip_bits = v4.to_bits();
                let mut mask = self.v4_len_mask;
                while mask != 0 {
                    let len = u8::try_from(mask.ilog2()).unwrap_or_else(|_| unreachable!());
                    mask &= !(1u64 << len);
                    let net_bits = if len == 0 {
                        0
                    } else {
                        ip_bits & (!0u32 << (32 - len))
                    };
                    let prefix = IpPrefix::V4(
                        Ipv4Prefix::new(Ipv4Addr::from_bits(net_bits), len)
                            .unwrap_or_else(|_| unreachable!()),
                    );
                    if let Some(routes) = self.routes.get(&prefix) {
                        return Some((prefix, routes.as_slice()));
                    }
                }
                None
            }
            IpAddr::V6(v6) if self.v6_len_mask != [0; 3] => {
                let ip_bits = v6.to_bits();
                for word_idx in (0..3).rev() {
                    let mut mask = self.v6_len_mask[word_idx];
                    while mask != 0 {
                        let bit = mask.ilog2();
                        mask &= !(1u64 << bit);
                        let len = u8::try_from(word_idx * 64 + bit as usize)
                            .unwrap_or_else(|_| unreachable!());
                        let net_bits = if len == 0 {
                            0
                        } else {
                            ip_bits & (!0u128 << (128 - len))
                        };
                        let prefix = IpPrefix::V6(
                            Ipv6Prefix::new(Ipv6Addr::from_bits(net_bits), len)
                                .unwrap_or_else(|_| unreachable!()),
                        );
                        if let Some(routes) = self.routes.get(&prefix) {
                            return Some((prefix, routes.as_slice()));
                        }
                    }
                }
                None
            }
            _ => {
                // Fallback for VrfRib values deserialized via serde (where masks are 0)
                // or when the queried address family has no routes in this VRF.
                if self.v4_len_mask != 0 || self.v6_len_mask != [0; 3] {
                    return None;
                }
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
        }
    }

    /// Resolves a [`RibRoute`] in this RIB into zero or more concrete [`ResolvedNextHop`]s.
    ///
    /// Guards against cyclic recursive next-hops and enforces [`MAX_RECURSION_DEPTH`].
    pub fn resolve_route(&self, route: &RibRoute) -> Vec<ResolvedNextHop> {
        let mut out = Vec::new();
        self.resolve_route_into(route, &mut out);
        if out.len() > 1 {
            out.sort();
            out.dedup();
        }
        out
    }

    /// Appends resolved next-hops for `route` into `out` without allocating visited sets.
    pub(crate) fn resolve_route_into(&self, route: &RibRoute, out: &mut Vec<ResolvedNextHop>) {
        match &route.next_hop {
            RibNextHop::Connected { interface } => {
                out.push(ResolvedNextHop::DeliverToSubnet {
                    iface: interface.clone(),
                });
            }
            RibNextHop::Interface { interface } => {
                out.push(ResolvedNextHop::Forward {
                    egress_iface: interface.clone(),
                    arp_ip: None,
                });
            }
            RibNextHop::InterfaceAndIp { interface, address } => {
                out.push(ResolvedNextHop::Forward {
                    egress_iface: interface.clone(),
                    arp_ip: Some(*address),
                });
            }
            RibNextHop::Discard => {
                out.push(ResolvedNextHop::DropNullRoute);
            }
            RibNextHop::NextVrf { vrf } => {
                out.push(ResolvedNextHop::NextVrf { vrf: vrf.clone() });
            }
            RibNextHop::Ip { address } => {
                let mut visited = [route.prefix; MAX_RECURSION_DEPTH + 2];
                self.resolve_recursive_ip(*address, 0, &mut visited, 1, out);
            }
        }
    }

    /// Returns `true` if `route` resolves to at least one concrete next-hop, without allocating.
    pub(crate) fn can_resolve_route(&self, route: &RibRoute) -> bool {
        match &route.next_hop {
            RibNextHop::Connected { .. }
            | RibNextHop::Interface { .. }
            | RibNextHop::InterfaceAndIp { .. }
            | RibNextHop::Discard
            | RibNextHop::NextVrf { .. } => true,
            RibNextHop::Ip { address } => {
                let mut visited = [route.prefix; MAX_RECURSION_DEPTH + 2];
                self.can_resolve_recursive_ip(*address, 0, &mut visited, 1)
            }
        }
    }

    fn can_resolve_recursive_ip(
        &self,
        target_ip: IpAddr,
        depth: usize,
        visited: &mut [IpPrefix; MAX_RECURSION_DEPTH + 2],
        visited_len: usize,
    ) -> bool {
        if depth >= MAX_RECURSION_DEPTH {
            return false;
        }
        let Some((matched_prefix, routes)) = self.longest_prefix_match(target_ip) else {
            return false;
        };
        if visited[..visited_len].contains(&matched_prefix) {
            return false;
        }
        visited[visited_len] = matched_prefix;
        for route in routes {
            match &route.next_hop {
                RibNextHop::Connected { .. }
                | RibNextHop::Interface { .. }
                | RibNextHop::InterfaceAndIp { .. }
                | RibNextHop::Discard
                | RibNextHop::NextVrf { .. } => return true,
                RibNextHop::Ip { address } => {
                    if self.can_resolve_recursive_ip(*address, depth + 1, visited, visited_len + 1)
                    {
                        return true;
                    }
                }
            }
        }
        false
    }

    fn resolve_recursive_ip(
        &self,
        target_ip: IpAddr,
        depth: usize,
        visited: &mut [IpPrefix; MAX_RECURSION_DEPTH + 2],
        visited_len: usize,
        out: &mut Vec<ResolvedNextHop>,
    ) {
        if depth >= MAX_RECURSION_DEPTH {
            return;
        }
        let Some((matched_prefix, routes)) = self.longest_prefix_match(target_ip) else {
            return;
        };
        if visited[..visited_len].contains(&matched_prefix) {
            return;
        }
        visited[visited_len] = matched_prefix;
        for route in routes {
            match &route.next_hop {
                RibNextHop::Connected { interface } | RibNextHop::Interface { interface } => {
                    out.push(ResolvedNextHop::Forward {
                        egress_iface: interface.clone(),
                        arp_ip: Some(target_ip),
                    });
                }
                RibNextHop::InterfaceAndIp { interface, address } => {
                    out.push(ResolvedNextHop::Forward {
                        egress_iface: interface.clone(),
                        arp_ip: Some(*address),
                    });
                }
                RibNextHop::Discard => {
                    out.push(ResolvedNextHop::DropNullRoute);
                }
                RibNextHop::NextVrf { vrf } => {
                    out.push(ResolvedNextHop::NextVrf { vrf: vrf.clone() });
                }
                RibNextHop::Ip { address } => {
                    self.resolve_recursive_ip(*address, depth + 1, visited, visited_len + 1, out);
                }
            }
        }
    }
}

/// Evaluates [`TrackObject`] health to gate tracked static routes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrackEvaluator {
    /// Optional per-track-ID overrides (`true` = up, `false` = down), used to
    /// model dynamic IP SLA reachability transitions.
    overrides: BTreeMap<u32, bool>,
}

impl TrackEvaluator {
    /// Creates a new [`TrackEvaluator`] with no overrides (IP SLA trackers use `default_up`).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets an explicit up/down state override for `track_id`.
    #[must_use]
    pub fn with_override(mut self, track_id: u32, is_up: bool) -> Self {
        self.overrides.insert(track_id, is_up);
        self
    }

    /// Evaluates whether `track` is currently up on `config` given `ribs`.
    #[must_use]
    pub fn evaluate_object(
        &self,
        track: &TrackObject,
        config: &NeutralConfig,
        ribs: &BTreeMap<String, VrfRib>,
    ) -> bool {
        if let Some(&forced) = self.overrides.get(&track.id) {
            return forced;
        }
        match &track.kind {
            TrackKind::InterfaceLineProtocol { interface } => config
                .interfaces
                .get(interface)
                .is_some_and(hier_config_ir::InterfaceConfig::is_enabled),
            TrackKind::IpRouteReachability { prefix, vrf } => {
                let target_vrf = vrf.as_deref().unwrap_or(DEFAULT_VRF);
                let Some(rib) = ribs.get(target_vrf) else {
                    return false;
                };
                let canonical = canonical_prefix(*prefix);
                if let Some(routes) = rib.routes_for_prefix(canonical) {
                    return routes
                        .iter()
                        .any(|r| !matches!(r.next_hop, RibNextHop::Discard));
                }
                let addr = match canonical {
                    IpPrefix::V4(v4) => IpAddr::V4(v4.addr()),
                    IpPrefix::V6(v6) => IpAddr::V6(v6.addr()),
                };
                rib.longest_prefix_match(addr).is_some_and(|(_, routes)| {
                    routes
                        .iter()
                        .any(|r| !matches!(r.next_hop, RibNextHop::Discard))
                })
            }
            TrackKind::IpSlaReachability { .. } => track.default_up,
        }
    }

    /// Evaluates whether track `track_id` is up on `config`. Undefined track IDs default to up.
    #[must_use]
    pub fn is_track_up(
        &self,
        track_id: u32,
        config: &NeutralConfig,
        ribs: &BTreeMap<String, VrfRib>,
    ) -> bool {
        if let Some(&forced) = self.overrides.get(&track_id) {
            return forced;
        }
        config
            .routing
            .track_objects
            .get(&track_id)
            .is_none_or(|t| self.evaluate_object(t, config, ribs))
    }
}

/// Computes per-VRF connected and static RIBs for a single [`NeutralConfig`] device.
pub fn compute_device_ribs(config: &NeutralConfig) -> BTreeMap<String, VrfRib> {
    compute_device_ribs_with_dynamic_and_tracks(config, BTreeMap::new(), &TrackEvaluator::new())
}

/// Computes per-VRF connected and static RIBs using an explicit [`TrackEvaluator`].
pub fn compute_device_ribs_with_tracks(
    config: &NeutralConfig,
    tracks: &TrackEvaluator,
) -> BTreeMap<String, VrfRib> {
    compute_device_ribs_with_dynamic_and_tracks(config, BTreeMap::new(), tracks)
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

    ribs.insert(vrf.clone(), rank_routes_owned(&vrf, candidates));
    ribs
}

fn collect_connected_routes(
    config: &NeutralConfig,
    per_vrf_connected: &mut BTreeMap<String, Vec<RibRoute>>,
) {
    for iface in config.interfaces.values() {
        if !iface.is_enabled() || iface.bundle_id.is_some() {
            continue;
        }
        if matches!(
            iface.switchport_mode(),
            Some(SwitchportMode::Access | SwitchportMode::Trunk)
        ) {
            continue;
        }
        let vrf = iface.vrf().unwrap_or(DEFAULT_VRF);
        let bucket = per_vrf_connected.entry(vrf.to_string()).or_default();
        for &prefix in iface.ipv4_addresses() {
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
        for &prefix in iface.ipv6_addresses() {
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

#[derive(Clone)]
struct RecursiveCandidate {
    route: RibRoute,
    no_resolve: bool,
}

#[derive(Clone, Copy)]
enum ResolutionPolicyFilter<'a> {
    Unconstrained,
    Missing,
    Policy(&'a RoutePolicy),
}

const fn route_protocol_source(proto: RouteProtocol) -> (Option<RouteSourceProtocol>, bool) {
    match proto {
        RouteProtocol::Connected => (Some(RouteSourceProtocol::Connected), false),
        RouteProtocol::Static => (Some(RouteSourceProtocol::Static), false),
        RouteProtocol::Ebgp => (Some(RouteSourceProtocol::Bgp), true),
        RouteProtocol::Ibgp => (Some(RouteSourceProtocol::Bgp), false),
        RouteProtocol::Ospf | RouteProtocol::OspfInterArea => {
            (Some(RouteSourceProtocol::Ospf), false)
        }
        RouteProtocol::OspfE1 | RouteProtocol::OspfE2 => (Some(RouteSourceProtocol::Ospf), true),
        RouteProtocol::IsisL1 | RouteProtocol::IsisL2 => (Some(RouteSourceProtocol::Isis), false),
        RouteProtocol::EigrpInternal => (Some(RouteSourceProtocol::EigrpInternal), false),
        RouteProtocol::EigrpExternal => (Some(RouteSourceProtocol::EigrpExternal), true),
        RouteProtocol::Rip => (Some(RouteSourceProtocol::Rip), false),
        RouteProtocol::EvpnType5 => (None, false),
    }
}

fn can_resolve_with_policy(
    rib: &VrfRib,
    config: &NeutralConfig,
    pol: &RoutePolicy,
    target_ip: IpAddr,
    depth: usize,
    visited: &mut [IpPrefix; MAX_RECURSION_DEPTH + 2],
    visited_len: usize,
) -> bool {
    if depth >= MAX_RECURSION_DEPTH {
        return false;
    }
    let Some((matched_prefix, routes)) = rib.longest_prefix_match(target_ip) else {
        return false;
    };
    if visited[..visited_len].contains(&matched_prefix) {
        return false;
    }
    visited[visited_len] = matched_prefix;
    for r in routes {
        if r.protocol == RouteProtocol::Connected {
            return true;
        }
        let (source_protocol, is_external_route) = route_protocol_source(r.protocol);
        let mut ctx = RoutePolicyContext {
            prefix: matched_prefix,
            local_preference: 100,
            metric: r.metric,
            as_path: Vec::new(),
            communities: BTreeSet::new(),
            next_hop: None,
            origin: None,
            tag: r.tag,
            color: None,
            color2: None,
            satisfied_conditions: hier_config_ir::empty_satisfied_conditions(),
            source_vrf: None,
            next_hop_self: false,
            protocol: None,
            weight: None,
            source_protocol,
            is_external_route,
        };
        if !evaluate_route_policy_full(
            pol,
            &mut ctx,
            &config.policy.prefix_lists,
            &config.policy.community_lists,
            &config.policy.as_path_lists,
            config.ipv4_acls_or_empty(),
            &config.policy.route_policies,
        ) {
            continue;
        }
        match &r.next_hop {
            RibNextHop::Connected { .. }
            | RibNextHop::Interface { .. }
            | RibNextHop::InterfaceAndIp { .. }
            | RibNextHop::Discard
            | RibNextHop::NextVrf { .. } => return true,
            RibNextHop::Ip { address } => {
                if can_resolve_with_policy(
                    rib,
                    config,
                    pol,
                    *address,
                    depth + 1,
                    visited,
                    visited_len + 1,
                ) {
                    return true;
                }
            }
        }
    }
    false
}

/// Builds a [`VrfRib`] combining connected, static, and dynamic (OSPF/BGP) routes,
/// resolving recursive next-hops against all active candidates.
pub(crate) fn build_vrf_rib_with_dynamic(
    vrf: &str,
    connected: Vec<RibRoute>,
    statics: &[&StaticRoute],
    dynamic: Vec<RibRoute>,
    config: &NeutralConfig,
) -> VrfRib {
    let max_ecmp = config.vrfs.get(vrf).and_then(|v| v.max_ecmp_paths);
    let resolution_pol = match config
        .routing
        .bgp_processes
        .iter()
        .find(|p| p.vrf == vrf && p.resolution_import_policy.is_some())
        .and_then(|p| p.resolution_import_policy.as_deref())
    {
        None => ResolutionPolicyFilter::Unconstrained,
        Some(name) => config.policy.route_policies.get(name).map_or(
            ResolutionPolicyFilter::Missing,
            ResolutionPolicyFilter::Policy,
        ),
    };

    let mut direct_candidates = connected;
    direct_candidates.reserve(statics.len() + dynamic.len());
    let mut recursive_candidates: Vec<RecursiveCandidate> = Vec::new();

    for &sr in statics {
        let Some(route) = static_to_rib_route(sr, config) else {
            continue;
        };
        if matches!(route.next_hop, RibNextHop::Ip { .. }) {
            recursive_candidates.push(RecursiveCandidate {
                route,
                no_resolve: sr.no_resolve,
            });
        } else {
            direct_candidates.push(route);
        }
    }

    for route in dynamic {
        if matches!(route.next_hop, RibNextHop::Ip { .. }) {
            recursive_candidates.push(RecursiveCandidate {
                route,
                no_resolve: false,
            });
        } else {
            direct_candidates.push(route);
        }
    }

    let mut current_rib = rank_routes_vec_with_ecmp(vrf, direct_candidates, max_ecmp);
    if recursive_candidates.is_empty() {
        return current_rib;
    }

    // Group recursive candidates contiguously by prefix to avoid per-prefix Vec<usize> heap allocations.
    recursive_candidates.sort_unstable_by_key(|c| c.route.prefix);
    let mut rec_by_prefix: FxHashMap<IpPrefix, (usize, usize)> = FxHashMap::default();
    rec_by_prefix.reserve(recursive_candidates.len());
    let mut start = 0usize;
    while start < recursive_candidates.len() {
        let p = recursive_candidates[start].route.prefix;
        let mut end = start + 1;
        while end < recursive_candidates.len() && recursive_candidates[end].route.prefix == p {
            end += 1;
        }
        rec_by_prefix.insert(p, (start, end));
        start = end;
    }
    let direct_baseline: FxHashMap<IpPrefix, Vec<RibRoute>> = rec_by_prefix
        .keys()
        .filter_map(|&p| current_rib.routes.get(&p).map(|rs| (p, rs.clone())))
        .collect();

    let mut prev_active = vec![false; recursive_candidates.len()];
    let mut next_active = vec![false; recursive_candidates.len()];
    let mut ip_cache: FxHashMap<IpAddr, Option<(IpPrefix, bool, bool)>> = FxHashMap::default();
    let mut touched_prefixes: FxHashSet<IpPrefix> = FxHashSet::default();

    for _ in 0..=MAX_RECURSION_DEPTH {
        ip_cache.clear();
        let any_changed = evaluate_recursive_candidates(
            &current_rib,
            config,
            resolution_pol,
            &recursive_candidates,
            &prev_active,
            &mut next_active,
            &mut ip_cache,
        );
        if !any_changed {
            break;
        }
        apply_recursive_prefix_updates(
            &mut current_rib,
            &direct_baseline,
            &rec_by_prefix,
            &recursive_candidates,
            &prev_active,
            &next_active,
            &mut touched_prefixes,
            max_ecmp,
        );
        std::mem::swap(&mut prev_active, &mut next_active);
    }

    current_rib
}

fn evaluate_recursive_candidates(
    current_rib: &VrfRib,
    config: &NeutralConfig,
    resolution_pol: ResolutionPolicyFilter<'_>,
    recursive_candidates: &[RecursiveCandidate],
    prev_active: &[bool],
    next_active: &mut [bool],
    ip_cache: &mut FxHashMap<IpAddr, Option<(IpPrefix, bool, bool)>>,
) -> bool {
    let mut any_changed = false;
    for (idx, cand) in recursive_candidates.iter().enumerate() {
        let route = &cand.route;
        let resolvable = if let RibNextHop::Ip { address } = route.next_hop {
            let cached = *ip_cache.entry(address).or_insert_with(|| {
                current_rib
                    .longest_prefix_match(address)
                    .map(|(matched, rs)| {
                        let all_direct = !rs.is_empty()
                            && rs
                                .iter()
                                .all(|r| !matches!(r.next_hop, RibNextHop::Ip { .. }));
                        let any_connected =
                            rs.iter().any(|r| r.protocol == RouteProtocol::Connected);
                        (matched, all_direct, any_connected)
                    })
            });
            if cand.no_resolve {
                // LV#45: Junos `no-resolve` static routes ONLY resolve via directly connected subnets.
                matches!(cached, Some((matched, _, true)) if matched != route.prefix)
            } else {
                match resolution_pol {
                    ResolutionPolicyFilter::Missing => {
                        matches!(cached, Some((matched, _, true)) if matched != route.prefix)
                    }
                    ResolutionPolicyFilter::Policy(pol) => {
                        if matches!(cached, Some((matched, _, true)) if matched != route.prefix) {
                            true
                        } else {
                            let mut visited = [route.prefix; MAX_RECURSION_DEPTH + 2];
                            can_resolve_with_policy(
                                current_rib,
                                config,
                                pol,
                                address,
                                0,
                                &mut visited,
                                1,
                            )
                        }
                    }
                    ResolutionPolicyFilter::Unconstrained => match cached {
                        None => false,
                        Some((matched, true, _)) if matched != route.prefix => true,
                        _ => current_rib.can_resolve_route(route),
                    },
                }
            }
        } else {
            current_rib.can_resolve_route(route)
        };
        next_active[idx] = resolvable;
        if resolvable != prev_active[idx] {
            any_changed = true;
        }
    }
    any_changed
}

#[allow(clippy::too_many_arguments)]
fn apply_recursive_prefix_updates(
    current_rib: &mut VrfRib,
    direct_baseline: &FxHashMap<IpPrefix, Vec<RibRoute>>,
    rec_by_prefix: &FxHashMap<IpPrefix, (usize, usize)>,
    recursive_candidates: &[RecursiveCandidate],
    prev_active: &[bool],
    next_active: &[bool],
    touched_prefixes: &mut FxHashSet<IpPrefix>,
    max_ecmp: Option<u32>,
) {
    touched_prefixes.clear();
    for (idx, (&was, &now)) in prev_active.iter().zip(next_active.iter()).enumerate() {
        if was != now {
            touched_prefixes.insert(recursive_candidates[idx].route.prefix);
        }
    }

    let mut masks_dirty = false;
    for &prefix in touched_prefixes.iter() {
        let mut bucket: Vec<RibRoute> = Vec::new();
        if let Some(direct_routes) = direct_baseline.get(&prefix) {
            for r in direct_routes {
                insert_candidate_into_bucket(&mut bucket, r.clone());
            }
        }
        if let Some(&(start, end)) = rec_by_prefix.get(&prefix) {
            for idx in start..end {
                if next_active[idx] {
                    insert_candidate_into_bucket(
                        &mut bucket,
                        recursive_candidates[idx].route.clone(),
                    );
                }
            }
        }
        finalize_prefix_bucket_with_ecmp(&mut bucket, max_ecmp);
        if bucket.is_empty() {
            if current_rib.routes.remove(&prefix).is_some() {
                masks_dirty = true;
            }
        } else {
            let inserted_new = !current_rib.routes.contains_key(&prefix);
            current_rib.routes.insert(prefix, bucket);
            if inserted_new {
                record_prefix_len_mask(
                    prefix,
                    &mut current_rib.v4_len_mask,
                    &mut current_rib.v6_len_mask,
                );
            }
        }
    }
    if masks_dirty {
        current_rib.rebuild_len_masks();
    }
}

pub(crate) fn collect_base_device_vrf_names(config: &NeutralConfig) -> BTreeSet<String> {
    let mut vrf_names: BTreeSet<String> = BTreeSet::new();
    vrf_names.insert(DEFAULT_VRF.to_string());
    vrf_names.extend(config.vrfs.keys().cloned());
    vrf_names.extend(
        config
            .interfaces
            .values()
            .filter_map(|i| i.vrf().map(str::to_owned)),
    );
    vrf_names.extend(config.routing.static_routes.iter().map(|r| r.vrf.clone()));
    vrf_names.extend(config.routing.ospf_processes.iter().map(|p| p.vrf.clone()));
    vrf_names.extend(config.routing.isis_processes.iter().map(|p| p.vrf.clone()));
    vrf_names.extend(config.routing.bgp_processes.iter().map(|p| p.vrf.clone()));
    vrf_names
}

fn collect_device_vrf_names(
    config: &NeutralConfig,
    dynamic_by_vrf: &BTreeMap<String, Vec<RibRoute>>,
) -> BTreeSet<String> {
    let mut vrf_names = collect_base_device_vrf_names(config);
    vrf_names.extend(dynamic_by_vrf.keys().cloned());
    vrf_names
}

/// Recomputes per-VRF RIBs for `config` with additional per-VRF dynamic routes
/// and [`TrackEvaluator`] gating for tracked static routes.
pub(crate) fn compute_device_ribs_with_dynamic_and_tracks(
    config: &NeutralConfig,
    mut dynamic_by_vrf: BTreeMap<String, Vec<RibRoute>>,
    tracks: &TrackEvaluator,
) -> BTreeMap<String, VrfRib> {
    let vrf_names = collect_device_vrf_names(config, &dynamic_by_vrf);

    let mut per_vrf_connected: BTreeMap<String, Vec<RibRoute>> = BTreeMap::new();
    for vrf in &vrf_names {
        per_vrf_connected.insert(vrf.clone(), Vec::new());
    }
    collect_connected_routes(config, &mut per_vrf_connected);

    // First build baseline RIBs with untracked statics + dynamic routes so route-reachability
    // trackers can evaluate against them cleanly.
    let mut untracked_statics: BTreeMap<String, Vec<&StaticRoute>> = BTreeMap::new();
    let mut tracked_statics: Vec<&StaticRoute> = Vec::new();
    for route in &config.routing.static_routes {
        if route.track_id.is_some() {
            tracked_statics.push(route);
        } else {
            untracked_statics
                .entry(route.vrf.clone())
                .or_default()
                .push(route);
        }
    }

    if tracked_statics.is_empty() {
        let mut ribs = BTreeMap::new();
        for vrf in vrf_names {
            let connected = per_vrf_connected.remove(&vrf).unwrap_or_default();
            let statics = untracked_statics.remove(&vrf).unwrap_or_default();
            let dynamic = dynamic_by_vrf.remove(&vrf).unwrap_or_default();
            let rib = build_vrf_rib_with_dynamic(&vrf, connected, &statics, dynamic, config);
            ribs.insert(vrf, rib);
        }
        return ribs;
    }

    let mut ribs = BTreeMap::new();
    for vrf in &vrf_names {
        let connected = per_vrf_connected.get(vrf).cloned().unwrap_or_default();
        let statics = untracked_statics.get(vrf).map_or(&[][..], Vec::as_slice);
        let dynamic = dynamic_by_vrf.get(vrf).cloned().unwrap_or_default();
        let rib = build_vrf_rib_with_dynamic(vrf, connected, statics, dynamic, config);
        ribs.insert(vrf.clone(), rib);
    }

    let mut active_statics = untracked_statics;
    for route in tracked_statics {
        if let Some(tid) = route.track_id
            && tracks.is_track_up(tid, config, &ribs)
        {
            active_statics
                .entry(route.vrf.clone())
                .or_default()
                .push(route);
        }
    }

    let mut final_ribs = BTreeMap::new();
    for vrf in vrf_names {
        let connected = per_vrf_connected.remove(&vrf).unwrap_or_default();
        let statics = active_statics.remove(&vrf).unwrap_or_default();
        let dynamic = dynamic_by_vrf.remove(&vrf).unwrap_or_default();
        let rib = build_vrf_rib_with_dynamic(&vrf, connected, &statics, dynamic, config);
        final_ribs.insert(vrf, rib);
    }
    final_ribs
}

fn static_to_rib_route(sr: &StaticRoute, config: &NeutralConfig) -> Option<RibRoute> {
    let next_hop = match &sr.next_hop {
        StaticRouteNextHop::Ip { address } => RibNextHop::Ip { address: *address },
        StaticRouteNextHop::Interface { interface } => {
            if !config
                .interfaces
                .get(interface)
                .is_some_and(hier_config_ir::InterfaceConfig::is_enabled)
            {
                return None;
            }
            RibNextHop::Interface {
                interface: interface.clone(),
            }
        }
        StaticRouteNextHop::InterfaceAndIp { interface, address } => {
            if !config
                .interfaces
                .get(interface)
                .is_some_and(hier_config_ir::InterfaceConfig::is_enabled)
            {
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

fn insert_candidate_into_bucket(bucket: &mut Vec<RibRoute>, route: RibRoute) {
    if bucket.is_empty() {
        bucket.push(route);
        return;
    }
    let best_ad = bucket[0].admin_distance;
    if route.admin_distance > best_ad {
        return;
    }
    if route.admin_distance < best_ad {
        bucket.clear();
        bucket.push(route);
        return;
    }
    if bucket.len() == 1 && bucket[0].protocol == route.protocol {
        match route.metric.cmp(&bucket[0].metric) {
            std::cmp::Ordering::Greater => return,
            std::cmp::Ordering::Less => {
                bucket[0] = route;
                return;
            }
            std::cmp::Ordering::Equal => {
                if bucket[0] == route {
                    return;
                }
            }
        }
    }
    bucket.push(route);
}

fn finalize_prefix_bucket(routes: &mut Vec<RibRoute>) {
    if routes.len() <= 1 {
        return;
    }
    let Some(best_ad) = routes.iter().map(|r| r.admin_distance).min() else {
        return;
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
        return;
    };
    routes.retain(|r| r.metric == best_metric);
    routes.sort();
    routes.dedup();
}

fn finalize_prefix_bucket_with_ecmp(routes: &mut Vec<RibRoute>, max_ecmp: Option<u32>) {
    finalize_prefix_bucket(routes);
    if let Some(limit) = max_ecmp
        && limit >= 1
        && routes.len() > limit as usize
        && routes.iter().any(|r| {
            matches!(
                r.protocol,
                RouteProtocol::Ospf
                    | RouteProtocol::OspfInterArea
                    | RouteProtocol::OspfE1
                    | RouteProtocol::OspfE2
                    | RouteProtocol::IsisL1
                    | RouteProtocol::IsisL2
                    | RouteProtocol::EigrpInternal
                    | RouteProtocol::EigrpExternal
                    | RouteProtocol::Rip
            )
        })
    {
        routes.truncate(limit as usize);
    }
}

fn rank_routes_vec(vrf: &str, candidates: Vec<RibRoute>) -> VrfRib {
    rank_routes_vec_with_ecmp(vrf, candidates, None)
}

fn rank_routes_vec_with_ecmp(
    vrf: &str,
    mut candidates: Vec<RibRoute>,
    max_ecmp: Option<u32>,
) -> VrfRib {
    let mut v4_len_mask = 0u64;
    let mut v6_len_mask = [0u64; 3];
    if candidates.is_empty() {
        return VrfRib {
            vrf: vrf.to_string(),
            routes: BTreeMap::new(),
            v4_len_mask,
            v6_len_mask,
        };
    }

    // Sort by prefix so BTreeMap::from_iter bulk-loads in O(N) without random tree splits.
    candidates.sort_unstable_by_key(|r| r.prefix);
    let mut grouped: Vec<(IpPrefix, Vec<RibRoute>)> = Vec::with_capacity(candidates.len());
    let mut iter = candidates.into_iter();
    if let Some(first) = iter.next() {
        let mut cur_prefix = first.prefix;
        record_prefix_len_mask(cur_prefix, &mut v4_len_mask, &mut v6_len_mask);
        let mut cur_bucket = vec![first];
        for route in iter {
            if route.prefix == cur_prefix {
                insert_candidate_into_bucket(&mut cur_bucket, route);
            } else {
                finalize_prefix_bucket_with_ecmp(&mut cur_bucket, max_ecmp);
                grouped.push((cur_prefix, cur_bucket));
                cur_prefix = route.prefix;
                record_prefix_len_mask(cur_prefix, &mut v4_len_mask, &mut v6_len_mask);
                cur_bucket = vec![route];
            }
        }
        finalize_prefix_bucket_with_ecmp(&mut cur_bucket, max_ecmp);
        grouped.push((cur_prefix, cur_bucket));
    }

    VrfRib {
        vrf: vrf.to_string(),
        routes: grouped.into_iter().collect(),
        v4_len_mask,
        v6_len_mask,
    }
}

fn rank_routes_owned(vrf: &str, candidates: impl IntoIterator<Item = RibRoute>) -> VrfRib {
    rank_routes_vec(vrf, candidates.into_iter().collect())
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
