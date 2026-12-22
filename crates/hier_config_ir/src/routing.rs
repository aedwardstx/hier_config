//! Vendor-neutral dynamic routing protocol models (OSPF, BGP) and route-policy
//! matching primitives (`CommunityList`, `AsPathAccessList`, `PrefixList` matching,
//! and `RoutePolicy` evaluation).

use crate::bfd::BfdProfile;
use crate::catalog::CatalogMap;
use crate::eigrp_rip::{EigrpProcess, RipProcess};
use crate::ipv6_routing::{BgpIpv6UnicastConfig, Ospfv3Process};
use crate::isis::IsisProcess;
use crate::mpls::{LabelBlock, TiLfaConfig};
use crate::primitives::{IpPrefix, Ipv4Prefix};
use crate::schema::{
    AclAction, DEFAULT_VRF, IpAccessList, PrefixList, RoutePolicy, RoutePolicyAction, StaticRoute,
};
use crate::secret::SecretValue;
use crate::vrf_leak::OspfAdvancedConfig;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, OnceLock};

/// Cohesive device-level routing protocol domain (`routing: Box<RoutingConfig>`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoutingConfig {
    /// Configured static routes across VRFs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub static_routes: Vec<StaticRoute>,
    /// Configured BGP routing processes across VRFs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bgp_processes: Vec<BgpProcess>,
    /// Configured OSPF routing processes across VRFs (with [`OspfAdvancedConfig`] folded inline).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ospf_processes: Vec<OspfProcess>,
    /// Configured `OSPFv3` (IPv6) routing processes across VRFs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ospfv3_processes: Vec<Ospfv3Process>,
    /// Configured IS-IS routing processes across VRFs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub isis_processes: Vec<IsisProcess>,
    /// Configured EIGRP routing processes across VRFs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub eigrp_processes: Vec<EigrpProcess>,
    /// Configured RIP routing processes across VRFs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rip_processes: Vec<RipProcess>,
    /// Named vendor-independent BFD profiles (`bfd-template` / `bfd profile`) keyed by profile name.
    #[serde(
        default,
        skip_serializing_if = "BTreeMap::is_empty",
        deserialize_with = "crate::primitives::deserialize_keyed_btree_map"
    )]
    pub bfd_profiles: BTreeMap<String, BfdProfile>,
    /// Configured object trackers keyed by numeric track ID.
    #[serde(
        default,
        skip_serializing_if = "BTreeMap::is_empty",
        deserialize_with = "crate::primitives::deserialize_keyed_btree_map"
    )]
    pub track_objects: BTreeMap<u32, TrackObject>,
    /// Optional device-level IP, BGP (`MBGP` / `NG-MVPN` / `EVPN SMET`), and MPLS (`mLDP` / `P2MP-TE` / `Tree-SID` / `BIER`) multicast config.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub multicast: Option<Box<crate::multicast::MulticastConfig>>,
}

impl RoutingConfig {
    /// Returns `true` when no routing protocols, static routes, BFD profiles, or trackers are configured.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.static_routes.is_empty()
            && self.bgp_processes.is_empty()
            && self.ospf_processes.is_empty()
            && self.ospfv3_processes.is_empty()
            && self.isis_processes.is_empty()
            && self.eigrp_processes.is_empty()
            && self.rip_processes.is_empty()
            && self.bfd_profiles.is_empty()
            && self.track_objects.is_empty()
            && self.multicast.is_none()
    }

    /// Shrinks internal collection capacities to fit.
    pub fn shrink_to_fit(&mut self) {
        self.ospf_processes.shrink_to_fit();
        for proc in &mut self.ospf_processes {
            proc.networks.shrink_to_fit();
        }
        self.ospfv3_processes.shrink_to_fit();
        for proc in &mut self.ospfv3_processes {
            proc.summary_addresses.shrink_to_fit();
        }
        self.isis_processes.shrink_to_fit();
        self.eigrp_processes.shrink_to_fit();
        for proc in &mut self.eigrp_processes {
            proc.networks.shrink_to_fit();
        }
        self.rip_processes.shrink_to_fit();
        for proc in &mut self.rip_processes {
            proc.networks.shrink_to_fit();
        }
        self.bgp_processes.shrink_to_fit();
        for proc in &mut self.bgp_processes {
            proc.confederation_peers.shrink_to_fit();
            proc.dynamic_peer_ranges.shrink_to_fit();
            proc.networks.shrink_to_fit();
            proc.aggregates.shrink_to_fit();
            for pg in proc.peer_groups.values_mut() {
                pg.import_policy_chain.shrink_to_fit();
                pg.export_policy_chain.shrink_to_fit();
            }
            for nbr in proc.neighbors.values_mut() {
                nbr.import_policy_chain.shrink_to_fit();
                nbr.export_policy_chain.shrink_to_fit();
            }
            if let Some(v6) = &mut proc.ipv6_unicast {
                v6.networks.shrink_to_fit();
                v6.activated_neighbors.shrink_to_fit();
            }
        }
        self.static_routes.shrink_to_fit();
        for sr in &mut self.static_routes {
            sr.as_path.shrink_to_fit();
        }
    }
}

/// Content-addressable, `Arc`-shared routing policy catalog (`policy: Arc<PolicyCatalog>`).
///
/// Shared across identical spines/leaves via `FleetPolicyStore` so fleet-wide
/// policy definitions are allocated once in memory.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyCatalog {
    /// Configured prefix lists keyed by name (content-addressable via [`Arc`]).
    #[serde(
        default,
        skip_serializing_if = "CatalogMap::is_empty",
        deserialize_with = "crate::primitives::deserialize_keyed_catalog_map"
    )]
    pub prefix_lists: CatalogMap<PrefixList>,
    /// Configured BGP community lists keyed by name (content-addressable via [`Arc`]).
    #[serde(
        default,
        skip_serializing_if = "CatalogMap::is_empty",
        deserialize_with = "crate::primitives::deserialize_keyed_catalog_map"
    )]
    pub community_lists: CatalogMap<CommunityList>,
    /// Configured BGP AS-path access lists keyed by name (content-addressable via [`Arc`]).
    #[serde(
        default,
        skip_serializing_if = "CatalogMap::is_empty",
        deserialize_with = "crate::primitives::deserialize_keyed_catalog_map"
    )]
    pub as_path_lists: CatalogMap<AsPathAccessList>,
    /// Configured route policies keyed by name (content-addressable via [`Arc`]).
    #[serde(
        default,
        skip_serializing_if = "CatalogMap::is_empty",
        deserialize_with = "crate::primitives::deserialize_keyed_catalog_map"
    )]
    pub route_policies: CatalogMap<RoutePolicy>,
    /// Named route-existence conditions keyed by condition name (`policy-options condition`).
    #[serde(
        default,
        skip_serializing_if = "CatalogMap::is_empty",
        deserialize_with = "crate::primitives::deserialize_keyed_catalog_map"
    )]
    pub route_conditions: CatalogMap<RouteExistenceCondition>,
}

impl PolicyCatalog {
    /// Returns `true` when all policy maps are empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.prefix_lists.is_empty()
            && self.community_lists.is_empty()
            && self.as_path_lists.is_empty()
            && self.route_policies.is_empty()
            && self.route_conditions.is_empty()
    }

    /// Shrinks internal collection capacities to fit without materializing
    /// shared cohort overlays.
    pub fn shrink_to_fit(&mut self) {
        self.prefix_lists.shrink_unshared(|pl| {
            pl.entries.shrink_to_fit();
        });
        self.community_lists.shrink_unshared(|cl| {
            cl.entries.shrink_to_fit();
            for entry in &mut cl.entries {
                entry.communities.shrink_to_fit();
            }
        });
        self.as_path_lists.shrink_unshared(|apl| {
            apl.entries.shrink_to_fit();
        });
        self.route_policies.shrink_unshared(|rp| {
            rp.statements.shrink_to_fit();
            for stmt in &mut rp.statements {
                stmt.match_prefix_lists.shrink_to_fit();
                stmt.match_acls.shrink_to_fit();
                stmt.match_communities.shrink_to_fit();
                stmt.match_as_path_lists.shrink_to_fit();
                stmt.set_as_path_prepend.shrink_to_fit();
                stmt.set_communities.shrink_to_fit();
                stmt.add_communities.shrink_to_fit();
                stmt.delete_communities.shrink_to_fit();
                stmt.match_not_prefix_lists.shrink_to_fit();
                stmt.match_not_communities.shrink_to_fit();
                stmt.match_interfaces.shrink_to_fit();
                stmt.match_policies.shrink_to_fit();
                stmt.match_conditions.shrink_to_fit();
                stmt.match_instances.shrink_to_fit();
                stmt.match_protocols.shrink_to_fit();
                stmt.match_source_protocols.shrink_to_fit();
            }
        });
    }
}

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
#[serde(deny_unknown_fields)]
pub struct OspfNetwork {
    /// IPv4 network prefix matched against interface addresses.
    pub prefix: Ipv4Prefix,
    /// OSPF area identifier (`0` = backbone `0.0.0.0`).
    pub area: u32,
}

/// Vendor-neutral OSPF area metadata.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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

/// Automatic OSPF router-ID selection tie-breaking order when `router-id` is unconfigured (#7868).
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum RouterIdSelectionOrder {
    /// Highest IPv4 address on active loopback interfaces, then non-loopbacks (IOS / EOS / NX-OS / Junos default).
    #[default]
    HighestIp,
    /// Lowest numeric loopback index (`Loopback0` < `Loopback1` < `Loopback10`), then first active non-loopback (Cisco IOS-XR).
    LowestLoopbackIndex,
}

#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_default_router_id_selection(order: &RouterIdSelectionOrder) -> bool {
    matches!(order, RouterIdSelectionOrder::HighestIp)
}

/// Source routing protocol classification for route-map `match source-protocol` (#2070).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteSourceProtocol {
    /// Directly connected interface route.
    Connected,
    /// Static route.
    Static,
    /// BGP route (eBGP or iBGP).
    Bgp,
    /// OSPF route.
    Ospf,
    /// RIP route.
    Rip,
    /// Internal EIGRP route.
    EigrpInternal,
    /// External EIGRP route.
    EigrpExternal,
    /// IS-IS route.
    Isis,
}

/// Route-map `match metric [external] <target> [+- <deviation>]` predicate (#2070).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteMetricMatch {
    /// Target metric value (`<val>`).
    pub target: u32,
    /// Allowed symmetric deviation (`+- <dev>`; `0` for exact match).
    #[serde(default)]
    pub deviation: u32,
    /// When `true`, matches only external routes (`match metric external ...`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub external_only: bool,
}

impl RouteMetricMatch {
    /// Creates an exact metric matcher (`match metric [external] <target>`).
    #[must_use]
    pub const fn exact(target: u32, external_only: bool) -> Self {
        Self {
            target,
            deviation: 0,
            external_only,
        }
    }

    /// Creates a metric range matcher (`match metric [external] <target> +- <deviation>`).
    #[must_use]
    pub const fn with_deviation(target: u32, deviation: u32, external_only: bool) -> Self {
        Self {
            target,
            deviation,
            external_only,
        }
    }

    /// Returns `true` if `(route_metric, is_external)` satisfies this metric clause.
    #[must_use]
    pub const fn matches(self, route_metric: u32, is_external: bool) -> bool {
        if self.external_only && !is_external {
            return false;
        }
        let low = self.target.saturating_sub(self.deviation);
        let high = self.target.saturating_add(self.deviation);
        route_metric >= low && route_metric <= high
    }
}

/// Vendor-neutral OSPF routing process configuration.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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
    /// Automatic router-ID tie-breaking order when `router_id` is `None` (#7868).
    #[serde(default, skip_serializing_if = "is_default_router_id_selection")]
    pub router_id_selection: RouterIdSelectionOrder,
    /// Whether `segment-routing mpls` is enabled on this OSPF process (#10136).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub sr_mpls_enabled: bool,
    /// Whether `segment-routing mpls sr-prefer` is enabled on this OSPF process (#10136).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub sr_mpls_prefer: bool,
    /// Optional process-scoped `SRGB` override on this OSPF process (#10136).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub srgb: Option<LabelBlock>,
    /// Optional process-level `TI-LFA` configuration on this OSPF process (`RFC 9855`, `#10136`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ti_lfa: Option<TiLfaConfig>,
    /// Advanced OSPF process settings folded inline (timers, area types, ABR/ASBR policies, virtual links).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub advanced: Option<Box<OspfAdvancedConfig>>,
}

impl OspfProcess {
    /// Creates a new [`OspfProcess`] in the default VRF.
    pub fn new(process_id: impl Into<String>) -> Self {
        Self {
            process_id: process_id.into(),
            vrf: DEFAULT_VRF.to_string(),
            router_id_selection: RouterIdSelectionOrder::HighestIp,
            ..Self::default()
        }
    }

    /// Returns a mutable reference to this process's [`OspfAdvancedConfig`], allocating on demand.
    pub fn advanced_mut(&mut self) -> &mut OspfAdvancedConfig {
        self.advanced
            .get_or_insert_with(|| Box::new(OspfAdvancedConfig::default()))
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

/// BGP ORIGIN path attribute ranked per RFC 4271 (`Igp < Egp < Incomplete`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BgpOrigin {
    /// Originated via `network` statement (IGP).
    Igp,
    /// Originated via EGP.
    Egp,
    /// Originated via redistribution (Incomplete).
    Incomplete,
}

/// Returns `true` if `asn` falls within the RFC 6996 private AS number ranges
/// (`64512..=65534` or `4200000000..=4294967294`).
#[must_use]
pub const fn is_private_as(asn: u32) -> bool {
    (asn >= 64_512 && asn <= 65_534) || (asn >= 4_200_000_000 && asn <= 4_294_967_294)
}

/// Dynamic BGP peer listen range (`bgp listen range <prefix> peer-group <name>`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BgpDynamicPeerRange {
    /// Prefix of remote peer IPs allowed to establish dynamic sessions.
    pub listen_range: IpPrefix,
    /// Peer-group template applied to dynamically matched peers.
    pub peer_group: String,
}

/// Condition monitored by a [`TrackObject`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum TrackKind {
    /// Interface line-protocol status (`track <id> interface <iface> line-protocol`).
    InterfaceLineProtocol {
        /// Canonical interface name.
        interface: String,
    },
    /// IP route reachability (`track <id> ip route <prefix> reachability`).
    IpRouteReachability {
        /// Destination prefix to check in the RIB.
        prefix: IpPrefix,
        /// Optional VRF name (`None` defaults to `default`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        vrf: Option<String>,
    },
    /// IP SLA probe reachability (`track <id> ip sla <sla_id> reachability`).
    IpSlaReachability {
        /// Numeric IP SLA operation identifier.
        sla_id: u32,
        /// Optional probe target IP address.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target: Option<IpAddr>,
    },
}

/// Track object used to gate tracked static routes or conditional features.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrackObject {
    /// Numeric track identifier (`track <id> ...`).
    #[serde(default)]
    pub id: u32,
    /// Condition evaluated by this tracker.
    pub kind: TrackKind,
    /// Default state for external probes (e.g. IP SLA) when no runtime override is provided.
    #[serde(default = "default_true")]
    pub default_up: bool,
}

impl TrackObject {
    /// Creates a new [`TrackObject`] with `default_up = true`.
    pub const fn new(id: u32, kind: TrackKind) -> Self {
        Self {
            id,
            kind,
            default_up: true,
        }
    }
}

/// Vendor-neutral BGP peer-group template configuration.
/// Cisco IOS conditional BGP advertisement
/// (`neighbor <ip> advertise-map <AM> exist-map|non-exist-map <EM>`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BgpConditionalAdvertisement {
    /// Route-map selecting prefixes subject to conditional advertisement.
    pub advertise_map: String,
    /// Route-map (`exist-map` or `non-exist-map`) evaluated against the BGP table.
    pub condition_map: String,
    /// `true` for `exist-map` (advertise when matched), `false` for `non-exist-map`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub advertise_when_exists: bool,
}

/// Cisco IOS BGP conditional route injection
/// (`bgp inject-map <IM> exist-map <EM> [copy-attributes]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BgpConditionalInjection {
    /// Route-map selecting more-specific prefixes to originate.
    pub inject_map: String,
    /// Route-map matching the triggering aggregate route in BGP Loc-RIB.
    pub exist_map: String,
    /// Whether to copy BGP path attributes from the matched aggregate (`copy-attributes`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub copy_attributes: bool,
}

/// Unified per-address-family BGP peer attributes shared across [`BgpNeighbor`],
/// [`BgpPeerGroup`], and [`crate::BgpIpv6Neighbor`].
///
/// Projected via `.af_settings()` so codec and dataplane helpers operate on a single
/// canonical structure without `#[serde(flatten)]` (preserving `#[serde(deny_unknown_fields)]`
/// and flat JSON wire compatibility).
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BgpAfPeerSettings {
    /// Optional inbound route-policy / route-map name.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "route_policy_in"
    )]
    pub import_policy: Option<String>,
    /// Optional outbound route-policy / route-map name.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "route_policy_out"
    )]
    pub export_policy: Option<String>,
    /// Optional ordered inbound policy chain.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub import_policy_chain: Vec<String>,
    /// Optional ordered outbound policy chain.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub export_policy_chain: Vec<String>,
    /// Optional inbound distribute-list ACL/prefix-list name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub distribute_list_in: Option<String>,
    /// Optional outbound distribute-list ACL/prefix-list name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub distribute_list_out: Option<String>,
    /// Optional inbound AS-path filter-list name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filter_list_in: Option<String>,
    /// Optional outbound AS-path filter-list name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filter_list_out: Option<String>,
    /// Whether `next-hop-self` is enabled for advertisements.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub next_hop_self: bool,
    /// Whether this peer / group is a route-reflector client.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub route_reflector_client: bool,
    /// Whether standard BGP communities are sent.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub send_community: bool,
    /// Whether extended BGP communities are sent.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub send_extended_community: bool,
    /// Whether `soft-reconfiguration inbound` is enabled.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub soft_reconfiguration_inbound: bool,
    /// Whether `default-originate` is enabled.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub default_originate: bool,
    /// Optional route-map conditioning `default-originate`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_originate_route_map: Option<String>,
    /// Optional `allowas-in <count>` loop-detection threshold.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowas_in: Option<u8>,
    /// Whether `as-override` replaces peer ASN occurrences in exported AS-PATH with `local_as`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub as_override: bool,
    /// Optional per-peer received-prefix limit (`maximum-prefix` / Junos `prefix-limit`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maximum_prefix: Option<BgpMaximumPrefix>,
    /// Whether RFC 7911 BGP Add-Path send capability is enabled.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub add_path_send: bool,
    /// Whether RFC 7911 BGP Add-Path receive capability is enabled.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub add_path_receive: bool,
}

macro_rules! define_bgp_peer_struct {
    (
        $(#[$meta:meta])*
        pub struct $name:ident {
            $(#[$id_meta:meta])*
            pub $id_field:ident : $id_ty:ty,
            $(
                $(#[$extra_meta:meta])*
                pub $extra_field:ident : $extra_ty:ty = $extra_init:expr,
            )*
        }
        new($new_arg:ident : $new_arg_ty:ty => $new_id_expr:expr) [$($new_const:ident)?]
    ) => {
        $(#[$meta])*
        #[allow(clippy::struct_excessive_bools)]
        #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
        #[serde(deny_unknown_fields)]
        pub struct $name {
            $(#[$id_meta])*
            pub $id_field: $id_ty,
            /// Configured remote autonomous system number, if present.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub remote_as: Option<u32>,
            /// Optional human-readable description.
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
            #[serde(default, skip_serializing_if = "Option::is_none", alias = "route_policy_in")]
            pub import_policy: Option<String>,
            /// Optional outbound route-policy / route-map name.
            #[serde(default, skip_serializing_if = "Option::is_none", alias = "route_policy_out")]
            pub export_policy: Option<String>,
            /// Optional ordered inbound policy chain (e.g. Junos `import [ p1 p2 ]`).
            #[serde(default, skip_serializing_if = "Vec::is_empty")]
            pub import_policy_chain: Vec<String>,
            /// Optional ordered outbound policy chain (e.g. Junos `export [ p1 p2 ]`).
            #[serde(default, skip_serializing_if = "Vec::is_empty")]
            pub export_policy_chain: Vec<String>,
            /// Optional inbound distribute-list ACL/prefix-list name.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub distribute_list_in: Option<String>,
            /// Optional outbound distribute-list ACL/prefix-list name.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub distribute_list_out: Option<String>,
            /// Optional inbound AS-path filter-list name (`neighbor ... filter-list <acl> in`).
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub filter_list_in: Option<String>,
            /// Optional outbound AS-path filter-list name (`neighbor ... filter-list <acl> out`).
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub filter_list_out: Option<String>,
            /// Optional BGP TCP MD5 authentication password, redacted by default.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub password: Option<SecretValue>,
            /// Whether `next-hop-self` is enabled for advertisements.
            #[serde(default, skip_serializing_if = "std::ops::Not::not")]
            pub next_hop_self: bool,
            /// Whether this peer / group is an iBGP route-reflector client.
            #[serde(default, skip_serializing_if = "std::ops::Not::not")]
            pub route_reflector_client: bool,
            /// Whether standard BGP communities are sent.
            #[serde(default, skip_serializing_if = "std::ops::Not::not")]
            pub send_community: bool,
            /// Whether extended BGP communities are sent.
            #[serde(default, skip_serializing_if = "std::ops::Not::not")]
            pub send_extended_community: bool,
            /// Whether `soft-reconfiguration inbound` is enabled.
            #[serde(default, skip_serializing_if = "std::ops::Not::not")]
            pub soft_reconfiguration_inbound: bool,
            /// Whether `soft-reconfiguration inbound always` is enabled.
            #[serde(default, skip_serializing_if = "std::ops::Not::not")]
            pub soft_reconfiguration_inbound_always: bool,
            /// Whether `default-originate` (`0.0.0.0/0`) is enabled.
            #[serde(default, skip_serializing_if = "std::ops::Not::not")]
            pub default_originate: bool,
            /// Optional route-map gating or mutating `default-originate`.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub default_originate_route_map: Option<String>,
            /// Whether RFC 7911 BGP Add-Path send capability is enabled.
            #[serde(default, skip_serializing_if = "std::ops::Not::not")]
            pub add_path_send: bool,
            /// Whether RFC 7911 BGP Add-Path receive capability is enabled.
            #[serde(default, skip_serializing_if = "std::ops::Not::not")]
            pub add_path_receive: bool,
            /// Optional per-peer `local-as` override.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub local_as: Option<u32>,
            /// Whether `local-as ... no-prepend` is set.
            #[serde(default, skip_serializing_if = "std::ops::Not::not")]
            pub local_as_no_prepend: bool,
            /// Whether `local-as ... replace-as` is set.
            #[serde(default, skip_serializing_if = "std::ops::Not::not")]
            pub local_as_replace_as: bool,
            /// Optional `allowas-in <count>` loop-detection threshold.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub allowas_in: Option<u8>,
            /// Whether `as-override` replaces peer ASN occurrences in exported AS-PATH with `local_as`.
            #[serde(default, skip_serializing_if = "std::ops::Not::not")]
            pub as_override: bool,
            /// Whether `remove-private-as` is enabled on eBGP export.
            #[serde(default, skip_serializing_if = "std::ops::Not::not")]
            pub remove_private_as: bool,
            /// Whether `remove-private-as all` is enabled.
            #[serde(default, skip_serializing_if = "std::ops::Not::not")]
            pub remove_private_as_all: bool,
            /// Whether `remove-private-as all replace-as` is enabled.
            #[serde(default, skip_serializing_if = "std::ops::Not::not")]
            pub remove_private_as_replace_as: bool,
            /// Optional Cisco/EOS BGP `weight` applied to routes learned.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub weight: Option<u32>,
            /// Optional per-peer received-prefix limit (`maximum-prefix` / Junos `prefix-limit`).
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub maximum_prefix: Option<BgpMaximumPrefix>,
            $(
                $(#[$extra_meta])*
                pub $extra_field: $extra_ty,
            )*
            /// Whether RFC 5549 extended next-hop (IPv4 NLRI over IPv6 next-hop) is enabled.
            #[serde(default, skip_serializing_if = "std::ops::Not::not")]
            pub extended_nexthop: bool,
            /// Whether eBGP export suppresses routes whose post-`remove-private-as` AS path contains the peer's AS.
            #[serde(default, skip_serializing_if = "std::ops::Not::not")]
            pub suppress_peer_as_on_export: bool,
            /// Whether Junos `advertise-peer-as` disables export peer-AS suppression.
            #[serde(default, skip_serializing_if = "std::ops::Not::not")]
            pub advertise_peer_as: bool,
            /// Optional conditional BGP advertisement rules (`advertise-map` + `exist-map`/`non-exist-map`).
            #[serde(default, skip_serializing_if = "Vec::is_empty")]
            pub conditional_advertisements: Vec<BgpConditionalAdvertisement>,
            /// Administrative status (`None` = inherit / default enabled, `Some(true)` = explicitly enabled / `no shutdown`, `Some(false)` = shutdown).
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub enabled: Option<bool>,
        }

        impl $name {
            /// Creates an administratively enabled instance (`enabled: None`, defaulting to enabled).
            pub $($new_const)? fn new($new_arg: $new_arg_ty) -> Self {
                Self {
                    $id_field: $new_id_expr,
                    remote_as: None,
                    description: None,
                    update_source: None,
                    local_address: None,
                    ebgp_multihop: None,
                    import_policy: None,
                    export_policy: None,
                    import_policy_chain: Vec::new(),
                    export_policy_chain: Vec::new(),
                    distribute_list_in: None,
                    distribute_list_out: None,
                    filter_list_in: None,
                    filter_list_out: None,
                    password: None,
                    next_hop_self: false,
                    route_reflector_client: false,
                    send_community: false,
                    send_extended_community: false,
                    soft_reconfiguration_inbound: false,
                    soft_reconfiguration_inbound_always: false,
                    default_originate: false,
                    default_originate_route_map: None,
                    add_path_send: false,
                    add_path_receive: false,
                    local_as: None,
                    local_as_no_prepend: false,
                    local_as_replace_as: false,
                    allowas_in: None,
                    as_override: false,
                    remove_private_as: false,
                    remove_private_as_all: false,
                    remove_private_as_replace_as: false,
                    weight: None,
                    maximum_prefix: None,
                    $($extra_field: $extra_init,)*
                    extended_nexthop: false,
                    suppress_peer_as_on_export: false,
                    advertise_peer_as: false,
                    conditional_advertisements: Vec::new(),
                    enabled: None,
                }
            }

            /// Returns whether this BGP peer / group is administratively enabled (`true` unless `enabled == Some(false)`).
            #[must_use]
            pub const fn is_enabled(&self) -> bool {
                !matches!(self.enabled, Some(false))
            }

            /// Projects this peer's address-family attributes into a unified [`BgpAfPeerSettings`].
            #[must_use]
            pub fn af_settings(&self) -> BgpAfPeerSettings {
                BgpAfPeerSettings {
                    import_policy: self.import_policy.clone(),
                    export_policy: self.export_policy.clone(),
                    import_policy_chain: self.import_policy_chain.clone(),
                    export_policy_chain: self.export_policy_chain.clone(),
                    distribute_list_in: self.distribute_list_in.clone(),
                    distribute_list_out: self.distribute_list_out.clone(),
                    filter_list_in: self.filter_list_in.clone(),
                    filter_list_out: self.filter_list_out.clone(),
                    next_hop_self: self.next_hop_self,
                    route_reflector_client: self.route_reflector_client,
                    send_community: self.send_community,
                    send_extended_community: self.send_extended_community,
                    soft_reconfiguration_inbound: self.soft_reconfiguration_inbound,
                    default_originate: self.default_originate,
                    default_originate_route_map: self.default_originate_route_map.clone(),
                    allowas_in: self.allowas_in,
                    as_override: self.as_override,
                    maximum_prefix: self.maximum_prefix,
                    add_path_send: self.add_path_send,
                    add_path_receive: self.add_path_receive,
                }
            }
        }
    };
}

define_bgp_peer_struct!(
    /// Vendor-neutral BGP peer-group template inherited by concrete [`BgpNeighbor`]s.
    pub struct BgpPeerGroup {
        /// Peer-group name (e.g. `"as1"`, `"ebgp-peers"`).
        pub name: String,
    }
    new(name: impl Into<String> => name.into()) []
);

/// BGP per-peer received-prefix limit (`maximum-prefix` / Junos `prefix-limit`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BgpMaximumPrefix {
    /// Maximum number of prefixes accepted from the peer.
    pub limit: u32,
    /// Optional warning threshold percentage (`1..=100`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub threshold_pct: Option<u8>,
    /// Whether exceeding `limit` logs a warning instead of tearing down the session (`warning-only`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub warning_only: bool,
    /// Optional session restart timer in minutes after teardown (`restart <min>` / Junos `idle-timeout`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restart_minutes: Option<u16>,
}

impl BgpMaximumPrefix {
    /// Creates a [`BgpMaximumPrefix`] with only `limit` configured.
    #[must_use]
    pub const fn new(limit: u32) -> Self {
        Self {
            limit,
            threshold_pct: None,
            warning_only: false,
            restart_minutes: None,
        }
    }
}

/// BGP `AGGREGATOR` path attribute (`as-path aggregator <asn> <router_id>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BgpAggregator {
    /// Autonomous system number that formed the aggregate.
    pub asn: u32,
    /// IPv4 router ID of the aggregating speaker.
    pub router_id: Ipv4Addr,
}

/// Signed or absolute metric mutation operation (`set metric <val>|+<val>|-<val>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "op", content = "value", rename_all = "snake_case")]
pub enum MetricOp {
    /// Overwrite metric with an absolute value.
    Set(u32),
    /// Add delta to existing metric (`saturating_add`).
    Add(u32),
    /// Subtract delta from existing metric (`saturating_sub`).
    Subtract(u32),
}

/// Named route-existence condition (`policy-options condition <name> if-route-exists ...`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteExistenceCondition {
    /// Condition name.
    #[serde(default)]
    pub name: String,
    /// Exact prefix that must exist in the target RIB / BGP table.
    pub prefix: IpPrefix,
    /// VRF / routing table name (defaults to [`DEFAULT_VRF`]).
    #[serde(default = "default_vrf_name")]
    pub vrf: String,
}

/// BGP aggregate route entry (`aggregate-address <prefix> [summary-only]`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BgpAggregate {
    /// Canonical aggregate prefix.
    pub prefix: IpPrefix,
    /// Whether more-specific contributing routes are suppressed (`summary-only`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub summary_only: bool,
    /// Optional explicit `AGGREGATOR` attribute (`as-path aggregator <asn> <ip>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aggregator: Option<BgpAggregator>,
    /// Optional policy evaluating or modifying attributes of the aggregate route.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attribute_policy: Option<String>,
}

impl BgpAggregate {
    /// Creates a [`BgpAggregate`] with no explicit aggregator or attribute policy.
    #[must_use]
    pub const fn new(prefix: IpPrefix, summary_only: bool) -> Self {
        Self {
            prefix,
            summary_only,
            aggregator: None,
            attribute_policy: None,
        }
    }
}

define_bgp_peer_struct!(
    /// Vendor-neutral BGP neighbor (peer) configuration.
    pub struct BgpNeighbor {
        /// Peer IPv4 or IPv6 address.
        pub peer_ip: IpAddr,
        /// Optional explicit `address-family` activation state (`neighbor <ip> activate`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub activated: Option<bool> = None,
        /// Optional peer-group name for inheritance and lossless round-trip.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub peer_group: Option<String> = None,
        /// Optional VRF used to establish the BGP TCP session (Junos `forwarding-context`),
        /// when different from the owning [`BgpProcess::vrf`] where routes are exchanged.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub session_vrf: Option<String> = None,
        /// Whether to advertise the best eBGP candidate path to this iBGP peer even when
        /// an iBGP path is selected as overall best (Junos `advertise-external`).
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        pub advertise_external: bool = false,
    }
    new(peer_ip: IpAddr => peer_ip) [const]
);

impl BgpNeighbor {
    /// Merges unset defaults from `group` into this concrete neighbor.
    #[allow(clippy::cognitive_complexity)]
    pub fn apply_peer_group(&mut self, group: &BgpPeerGroup) {
        macro_rules! inherit_copy {
            ($($f:ident),* $(,)?) => {
                $(if self.$f.is_none() { self.$f = group.$f; })*
            };
        }
        macro_rules! inherit_clone {
            ($($f:ident),* $(,)?) => {
                $(if self.$f.is_none() { self.$f.clone_from(&group.$f); })*
            };
        }
        macro_rules! inherit_vec {
            ($($f:ident),* $(,)?) => {
                $(if self.$f.is_empty() && !group.$f.is_empty() { self.$f.clone_from(&group.$f); })*
            };
        }
        macro_rules! inherit_or {
            ($($f:ident),* $(,)?) => {
                $(self.$f |= group.$f;)*
            };
        }
        inherit_copy!(
            remote_as,
            local_address,
            ebgp_multihop,
            allowas_in,
            weight,
            maximum_prefix
        );
        inherit_clone!(
            description,
            update_source,
            import_policy,
            export_policy,
            distribute_list_in,
            distribute_list_out,
            filter_list_in,
            filter_list_out,
            password,
            default_originate_route_map,
        );
        inherit_vec!(
            import_policy_chain,
            export_policy_chain,
            conditional_advertisements
        );
        inherit_or!(
            next_hop_self,
            route_reflector_client,
            send_community,
            send_extended_community,
            soft_reconfiguration_inbound,
            soft_reconfiguration_inbound_always,
            default_originate,
            add_path_send,
            add_path_receive,
            as_override,
            remove_private_as,
            remove_private_as_all,
            remove_private_as_replace_as,
            extended_nexthop,
            suppress_peer_as_on_export,
            advertise_peer_as,
        );
        if self.local_as.is_none() {
            self.local_as = group.local_as;
            self.local_as_no_prepend |= group.local_as_no_prepend;
            self.local_as_replace_as |= group.local_as_replace_as;
        }
        if self.enabled.is_none() {
            self.enabled = group.enabled;
        }
    }
}

/// Unnumbered / RFC 5549 interface-scoped BGP neighbor (`neighbor interface <if> peer-group <pg>`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BgpInterfaceNeighbor {
    /// Local routed interface name on which BGP unnumbered peering runs.
    pub interface: String,
    /// Optional peer-group template inherited by this interface neighbor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_group: Option<String>,
    /// Optional explicit remote ASN (`None` when inherited or `remote_as_external == true`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_as: Option<u32>,
    /// Whether `remote-as external` is configured (matches any peer ASN != `local_as`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub remote_as_external: bool,
    /// Whether RFC 5549 IPv4-over-IPv6 extended next-hop is enabled.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub extended_nexthop: bool,
    /// Administrative status (`None` = inherit / default enabled, `Some(true)` = explicitly enabled, `Some(false)` = shutdown).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
}

impl BgpInterfaceNeighbor {
    /// Returns whether this interface-scoped BGP neighbor is administratively enabled (`true` unless `enabled == Some(false)`).
    #[must_use]
    pub const fn is_enabled(&self) -> bool {
        !matches!(self.enabled, Some(false))
    }
}

/// Vendor-neutral BGP routing process configuration.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BgpProcess {
    /// Local autonomous system number.
    pub local_as: u32,
    /// VRF owning this BGP process (defaults to [`DEFAULT_VRF`]).
    #[serde(default = "default_vrf_name")]
    pub vrf: String,
    /// Explicit BGP router ID, if configured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub router_id: Option<Ipv4Addr>,
    /// Optional BGP confederation identifier (RFC 5065).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confederation_id: Option<u32>,
    /// Confederation member peer ASNs (`bgp confederation peers ...`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub confederation_peers: Vec<u32>,
    /// Dynamic BGP peer listen ranges (`bgp listen range <prefix> peer-group <name>`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dynamic_peer_ranges: Vec<BgpDynamicPeerRange>,
    /// Whether `bgp bestpath as-path multipath-relax` is enabled.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub multipath_relax: bool,
    /// Configured BGP peer-group templates keyed by group name.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub peer_groups: BTreeMap<String, BgpPeerGroup>,
    /// Configured BGP neighbors keyed by peer IP address.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub neighbors: BTreeMap<IpAddr, BgpNeighbor>,
    /// Explicitly advertised `network` prefixes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub networks: Vec<IpPrefix>,
    /// Explicitly configured `aggregate-address` entries.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub aggregates: Vec<BgpAggregate>,
    /// Optional `maximum-paths <n>` ECMP limit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maximum_paths: Option<u32>,
    /// Optional `maximum-paths <n>` eBGP-only ECMP limit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maximum_paths_ebgp: Option<u32>,
    /// Optional `maximum-paths ibgp <n>` iBGP-only ECMP limit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maximum_paths_ibgp: Option<u32>,
    /// Optional `maximum-paths eibgp <n>` ECMP limit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maximum_paths_eibgp: Option<u32>,
    /// Optional administrative distance override for eBGP routes (default `20`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub distance_ebgp: Option<u8>,
    /// Optional administrative distance override for iBGP routes (default `200`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub distance_ibgp: Option<u8>,
    /// Optional administrative distance override for locally originated BGP routes (default `200`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub distance_local: Option<u8>,
    /// Optional `bgp maxas-limit <n>` rejecting received routes whose `AS_PATH` length exceeds `n`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maxas_limit: Option<u32>,
    /// Whether `bgp bestpath med missing-as-worst` is enabled (missing MED treated as `u32::MAX`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub bestpath_med_missing_as_worst: bool,
    /// Whether `bgp redistribute-internal` is enabled (allows iBGP routes to be redistributed into IGPs).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub redistribute_internal: bool,
    /// Optional `bgp default local-preference <n>` (defaults to `100` when `None`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_local_preference: Option<u32>,
    /// Whether connected routes are redistributed into BGP.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub redistribute_connected: bool,
    /// Whether static routes are redistributed into BGP.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub redistribute_static: bool,
    /// Whether OSPF routes are redistributed into BGP.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub redistribute_ospf: bool,
    /// Whether RIP routes are redistributed into BGP.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub redistribute_rip: bool,
    /// Whether EIGRP routes are redistributed into BGP.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub redistribute_eigrp: bool,
    /// Whether IS-IS routes are redistributed into BGP.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub redistribute_isis: bool,
    /// Optional policy applied when redistributing connected routes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redistribute_connected_policy: Option<String>,
    /// Optional policy applied when redistributing static routes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redistribute_static_policy: Option<String>,
    /// Optional policy applied when redistributing OSPF routes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redistribute_ospf_policy: Option<String>,
    /// Optional policy applied when redistributing RIP routes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redistribute_rip_policy: Option<String>,
    /// Optional policy applied when redistributing EIGRP routes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redistribute_eigrp_policy: Option<String>,
    /// Optional policy applied when redistributing IS-IS routes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redistribute_isis_policy: Option<String>,
    /// Optional MP-BGP IPv6 unicast (`address-family ipv6 unicast`) configuration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv6_unicast: Option<BgpIpv6UnicastConfig>,
    /// Whether `bgp deterministic-med` is enabled (groups paths by neighbor AS before cross-AS comparison).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub deterministic_med: bool,
    /// Whether `bgp always-compare-med` is enabled (compares MED across different neighbor ASes).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub always_compare_med: bool,
    /// Whether active main-RIB routes matching a neighbor's export policy are exported into BGP (Junos semantics).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub export_active_rib_routes: bool,
    /// Whether Cisco IOS `auto-summary` classful route origination is enabled.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub auto_summary: bool,
    /// Cisco IOS BGP conditional route injection rules (`bgp inject-map ... exist-map ...`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conditional_injections: Vec<BgpConditionalInjection>,
    /// Optional Junos `routing-options resolution rib <rib> import <policy>` constraining recursive next-hop resolution.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolution_import_policy: Option<String>,
    /// Optional administrative distance override for locally originated BGP aggregate discard routes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub distance_aggregate: Option<u8>,
    /// Explicit IR control for whether active BGP aggregates install a Null0/discard route in the main RIB (`None` = `true`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub install_aggregate_discard_route: Option<bool>,
    /// Vendor default BGP weight for locally originated routes (`None` = `32768`, `Some(0)` on Arista EOS).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_local_weight: Option<u32>,
    /// Vendor default BGP ORIGIN for `aggregate-address` routes (`None` = `Igp`, `Some(Incomplete)` on Arista EOS).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_aggregate_origin: Option<BgpOrigin>,
    /// Optional per-`network <prefix> route-map <name>` policies keyed by canonical prefix.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub network_policies: BTreeMap<IpPrefix, String>,
    /// Aggregate prefixes configured with `advertise-only` (advertised to peers without installing a local Null0 discard route).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub advertise_only_aggregates: BTreeSet<IpPrefix>,
    /// Whether `aggregate-address` matches contributors in the active main RIB in addition to BGP Loc-RIB (Arista EOS semantics).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub aggregate_from_main_rib: bool,
    /// Whether referencing an undefined `route-map` on a neighbor permits routes rather than denying them (Arista EOS semantics, LV#2/LV#3).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub undefined_route_map_permits: bool,
    /// Whether `no bgp network import-check` is configured (originates `network` statements without requiring a RIB match).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub network_import_check_disabled: bool,
    /// Interface-scoped BGP unnumbered neighbors keyed by canonical interface name.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub interface_neighbors: BTreeMap<String, BgpInterfaceNeighbor>,
    /// Optional `SRv6` locator name bound to this BGP process / VRF (RFC 9252).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub srv6_locator: Option<String>,
    /// Optional `SRv6` service SID allocation mode (`per-vrf` / `per-ce`, RFC 9252).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub srv6_alloc_mode: Option<crate::srv6::Srv6BgpAllocMode>,
    /// Whether BGP delays advertising routes to peers until initial convergence (`update wait-for-convergence`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub update_wait_for_convergence: bool,
    /// Whether BGP delays advertising routes to peers until they are installed in the RIB/FIB (`update wait-install`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub update_wait_install: bool,
    /// Optional BGP initial update delay timer in seconds (`bgp update-delay <seconds>` on Cisco IOS-XR).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub update_delay_seconds: Option<u32>,
}

impl BgpProcess {
    /// Creates a new [`BgpProcess`] for `local_as` in the default VRF.
    pub fn new(local_as: u32) -> Self {
        Self {
            local_as,
            vrf: DEFAULT_VRF.to_string(),
            ..Self::default()
        }
    }

    /// Sets the VRF name for this BGP process (fluent builder).
    #[must_use]
    pub fn with_vrf(mut self, vrf: impl Into<String>) -> Self {
        self.vrf = vrf.into();
        self
    }

    /// Sets the BGP router ID (fluent builder).
    #[must_use]
    pub const fn with_router_id(mut self, router_id: Ipv4Addr) -> Self {
        self.router_id = Some(router_id);
        self
    }

    /// Inserts or replaces a BGP neighbor keyed by `neighbor.peer_ip` (fluent builder).
    #[must_use]
    pub fn with_neighbor(mut self, neighbor: BgpNeighbor) -> Self {
        self.neighbors.insert(neighbor.peer_ip, neighbor);
        self
    }

    /// Appends an advertised network prefix if not already present (fluent builder).
    #[must_use]
    pub fn with_network(mut self, prefix: IpPrefix) -> Self {
        if !self.networks.contains(&prefix) {
            self.networks.push(prefix);
        }
        self
    }

    /// Sets the ECMP `maximum-paths` limit (fluent builder).
    #[must_use]
    pub const fn with_maximum_paths(mut self, paths: u32) -> Self {
        self.maximum_paths = Some(paths);
        self
    }

    /// Merges peer-group defaults into all concrete neighbors referencing a
    /// group in [`Self::peer_groups`].
    pub fn resolve_peer_group_inheritance(&mut self) {
        for nbr in self.neighbors.values_mut() {
            if let Some(pg_name) = &nbr.peer_group
                && let Some(pg) = self.peer_groups.get(pg_name)
            {
                nbr.apply_peer_group(pg);
            }
        }
    }

    /// Returns a resolved copy of `nbr` with any referenced peer-group defaults applied.
    #[must_use]
    pub fn effective_neighbor(&self, nbr: &BgpNeighbor) -> BgpNeighbor {
        let mut resolved = nbr.clone();
        if let Some(pg_name) = &nbr.peer_group
            && let Some(pg) = self.peer_groups.get(pg_name)
        {
            resolved.apply_peer_group(pg);
        }
        resolved
    }
}

/// Single entry inside a [`CommunityList`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommunityListEntry {
    /// Permit or deny action.
    pub action: AclAction,
    /// Communities required to match this entry (e.g. `["65001:100"]`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub communities: Vec<String>,
}

/// Named BGP community list used by [`RoutePolicy`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommunityList {
    /// Community-list name.
    #[serde(default)]
    pub name: String,
    /// `true` for expanded regex community lists (`ip community-list expanded ...`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub expanded: bool,
    /// Ordered match entries.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub entries: Vec<CommunityListEntry>,
}

impl CommunityList {
    /// Evaluates whether `route_communities` is permitted by this community list.
    ///
    /// - For standard lists (`expanded == false`), an entry matches when all of
    ///   its listed communities are present on the route.
    /// - For expanded lists (`expanded == true`), space-separated terms within
    ///   each entry are evaluated as a logical conjunction (AND) of Cisco-style
    ///   regexes (`_` -> `(?:^| |$)`) matched against the route's communities.
    ///
    /// Returns `false` if no entry matches (implicit deny).
    #[must_use]
    pub fn matches(&self, route_communities: &BTreeSet<String>) -> bool {
        if self.expanded {
            if self.entries.iter().any(|e| {
                e.communities
                    .first()
                    .is_some_and(|c| c.starts_with("extcomm:"))
            }) {
                return matches_expanded_extcommunity_entries(&self.entries, route_communities);
            }
            let formatted_owned: String;
            let formatted: &str = match route_communities.len() {
                0 => "",
                1 => route_communities.iter().next().map_or("", String::as_str),
                _ => {
                    formatted_owned = route_communities
                        .iter()
                        .map(String::as_str)
                        .collect::<Vec<_>>()
                        .join(" ");
                    formatted_owned.as_str()
                }
            };
            let numeric_owned: String = route_communities
                .iter()
                .map(|c| well_known_community_numeric(c).unwrap_or(c.as_str()))
                .collect::<Vec<_>>()
                .join(" ");
            let has_numeric_alias = numeric_owned != formatted;
            for entry in &self.entries {
                if entry.communities.is_empty() {
                    continue;
                }
                if entry.communities.len() == 1 {
                    let single = entry.communities[0].trim();
                    if !single.is_empty()
                        && ((single.starts_with('^') && single.ends_with('$'))
                            || !single.bytes().any(|b| b.is_ascii_whitespace()))
                    {
                        if matches_as_path_regex_formatted(single, formatted)
                            || (has_numeric_alias
                                && matches_as_path_regex_formatted(single, &numeric_owned))
                        {
                            return entry.action == AclAction::Permit;
                        }
                        continue;
                    }
                }
                let terms = split_expanded_community_terms(&entry.communities);
                if !terms.is_empty()
                    && terms.iter().all(|term| {
                        matches_as_path_regex_formatted(term, formatted)
                            || (has_numeric_alias
                                && matches_as_path_regex_formatted(term, &numeric_owned))
                    })
                {
                    return entry.action == AclAction::Permit;
                }
            }
            return false;
        }
        for entry in &self.entries {
            if !entry.communities.is_empty()
                && entry
                    .communities
                    .iter()
                    .all(|c| route_communities_contain_equiv(route_communities, c))
            {
                return entry.action == AclAction::Permit;
            }
        }
        false
    }
}

/// Returns the RFC 1997 / RFC 8326 canonical numeric `65535:NN` representation for
/// well-known BGP community aliases (`no-export`, `no-advertise`, `no-export-subconfed`,
/// `local-as`, `no-peer`, `graceful-shutdown` / `gshut`).
#[must_use]
pub const fn well_known_community_numeric(comm: &str) -> Option<&'static str> {
    if comm.eq_ignore_ascii_case("no-export") || comm.eq_ignore_ascii_case("no_export") {
        Some("65535:65281")
    } else if comm.eq_ignore_ascii_case("no-advertise") || comm.eq_ignore_ascii_case("no_advertise")
    {
        Some("65535:65282")
    } else if comm.eq_ignore_ascii_case("no-export-subconfed")
        || comm.eq_ignore_ascii_case("no_export_subconfed")
        || comm.eq_ignore_ascii_case("local-as")
    {
        Some("65535:65283")
    } else if comm.eq_ignore_ascii_case("no-peer") {
        Some("65535:65284")
    } else if comm.eq_ignore_ascii_case("graceful-shutdown") || comm.eq_ignore_ascii_case("gshut") {
        Some("65535:0")
    } else {
        None
    }
}

/// Returns `true` if `comm` is an extended BGP community (`rt:`, `soo:`, `target:`, or `origin:`).
#[must_use]
pub fn is_extended_community(comm: &str) -> bool {
    comm.starts_with("rt:")
        || comm.starts_with("soo:")
        || comm.starts_with("target:")
        || comm.starts_with("origin:")
}

/// Returns `true` if `lhs` and `rhs` denote the same BGP community, accounting for
/// RFC 1997 / RFC 8326 well-known community aliases (e.g. `"no-export"` <-> `"65535:65281"`).
#[must_use]
pub fn communities_equivalent(lhs: &str, rhs: &str) -> bool {
    if lhs == rhs {
        return true;
    }
    let lhs_num = well_known_community_numeric(lhs).unwrap_or(lhs);
    let rhs_num = well_known_community_numeric(rhs).unwrap_or(rhs);
    lhs_num == rhs_num
}

/// Returns `true` if `route_communities` contains `target` or an RFC 1997 well-known alias of it.
#[must_use]
pub fn route_communities_contain_equiv(route_communities: &BTreeSet<String>, target: &str) -> bool {
    if route_communities.contains(target) {
        return true;
    }
    let target_num = well_known_community_numeric(target).unwrap_or(target);
    route_communities
        .iter()
        .any(|c| well_known_community_numeric(c).unwrap_or(c.as_str()) == target_num)
}

fn matches_expanded_extcommunity_entries(
    entries: &[CommunityListEntry],
    route_communities: &BTreeSet<String>,
) -> bool {
    let mut lower_parts = Vec::new();
    let mut upper_parts = Vec::new();
    let mut bare_parts = Vec::new();
    for comm in route_communities {
        if let Some(val) = comm
            .strip_prefix("rt:")
            .or_else(|| comm.strip_prefix("target:"))
        {
            lower_parts.push(format!("rt:{val}"));
            upper_parts.push(format!("RT:{val}"));
            bare_parts.push(val.to_string());
        } else if let Some(val) = comm
            .strip_prefix("soo:")
            .or_else(|| comm.strip_prefix("origin:"))
        {
            lower_parts.push(format!("soo:{val}"));
            upper_parts.push(format!("SoO:{val}"));
            bare_parts.push(val.to_string());
        }
    }
    let lower_fmt = lower_parts.join(" ");
    let upper_fmt = upper_parts.join(" ");
    let bare_fmt = bare_parts.join(" ");

    for entry in entries {
        let Some(first) = entry.communities.first() else {
            continue;
        };
        let raw_pat = first.strip_prefix("extcomm:").unwrap_or(first).trim();
        if raw_pat.is_empty() {
            continue;
        }
        let terms = split_expanded_community_terms(&[raw_pat.to_string()]);
        if !terms.is_empty()
            && terms.iter().all(|term| {
                matches_as_path_regex_formatted(term, &lower_fmt)
                    || matches_as_path_regex_formatted(term, &upper_fmt)
                    || matches_as_path_regex_formatted(term, &bare_fmt)
            })
        {
            return entry.action == AclAction::Permit;
        }
    }
    false
}

fn split_expanded_community_terms(raw_terms: &[String]) -> Vec<String> {
    let mut terms = Vec::new();
    for raw in raw_terms {
        let mut current = String::new();
        let mut in_bracket = false;
        let mut paren_depth = 0usize;
        let mut escaped = false;
        for ch in raw.chars() {
            if escaped {
                current.push(ch);
                escaped = false;
                continue;
            }
            if ch == '\\' {
                current.push(ch);
                escaped = true;
                continue;
            }
            if ch == '[' {
                in_bracket = true;
                current.push(ch);
            } else if ch == ']' {
                in_bracket = false;
                current.push(ch);
            } else if ch == '(' && !in_bracket {
                paren_depth += 1;
                current.push(ch);
            } else if ch == ')' && !in_bracket {
                paren_depth = paren_depth.saturating_sub(1);
                current.push(ch);
            } else if ch.is_ascii_whitespace() && !in_bracket && paren_depth == 0 {
                if !current.is_empty() {
                    terms.push(std::mem::take(&mut current));
                }
            } else {
                current.push(ch);
            }
        }
        if !current.is_empty() {
            terms.push(current);
        }
    }
    terms
}

/// Single entry inside an [`AsPathAccessList`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AsPathAccessListEntry {
    /// Permit or deny action.
    pub action: AclAction,
    /// Regular expression matched against the space-separated AS path.
    pub regex: String,
}

/// Named BGP AS-path access list used by [`RoutePolicy`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AsPathAccessList {
    /// AS-path access-list name.
    #[serde(default)]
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
    let trimmed = pattern.trim();
    if trimmed == ".*" {
        return true;
    }
    if trimmed == "^$" {
        return as_path.is_empty();
    }
    if let Some(inner) = trimmed.strip_prefix('_').and_then(|s| s.strip_suffix('_'))
        && !inner.is_empty()
        && inner.bytes().all(|b| b.is_ascii_digit())
        && let Ok(asn) = inner.parse::<u32>()
    {
        return as_path.contains(&asn);
    }
    let formatted = format_as_path(as_path);
    matches_as_path_regex_formatted(pattern, &formatted)
}

fn cached_as_path_regex(pattern: &str) -> Option<Arc<Regex>> {
    if !pattern.contains('_') {
        return hier_config_core::regex_cache::regex(pattern);
    }
    thread_local! {
        static LOCAL: std::cell::RefCell<BTreeMap<Box<str>, Option<Arc<Regex>>>> =
            const { std::cell::RefCell::new(BTreeMap::new()) };
    }
    if let Some(hit) = LOCAL.with(|cell| cell.borrow().get(pattern).cloned()) {
        return hit;
    }
    let translated = translate_as_path_regex(pattern);
    let compiled = hier_config_core::regex_cache::regex(&translated);
    LOCAL.with(|cell| {
        let mut map = cell.borrow_mut();
        if map.len() < 512 {
            map.insert(pattern.into(), compiled.as_ref().map(Arc::clone));
        }
    });
    compiled
}

fn matches_as_path_regex_formatted(pattern: &str, formatted: &str) -> bool {
    cached_as_path_regex(pattern).is_some_and(|re| re.is_match(formatted))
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
    if let IpPrefix::V4(cand_v4) = prefix
        && prefix_list.entries.len() >= 8
    {
        let cand_net = cand_v4.canonical().addr().to_bits();
        let (chunks, remainder) = prefix_list.entries.as_chunks::<8>();
        for chunk in chunks {
            if chunk.iter().all(|e| matches!(e.prefix, IpPrefix::V4(_))) {
                let mut nets = [0u32; 8];
                let mut masks = [0u32; 8];
                let mut min_lens = [0u8; 8];
                let mut max_lens = [0u8; 8];
                for (i, entry) in chunk.iter().enumerate() {
                    if let IpPrefix::V4(b) = entry.prefix {
                        let base_len = b.prefix_len();
                        nets[i] = b.canonical().addr().to_bits();
                        masks[i] = b.mask_bits();
                        let (lo, hi) = match (entry.min_prefix_len, entry.max_prefix_len) {
                            (None, None) => (base_len, base_len),
                            (Some(ge), None) => (ge.max(base_len), 32),
                            (None, Some(le)) => (base_len, le),
                            (Some(ge), Some(le)) => (ge.max(base_len), le),
                        };
                        min_lens[i] = lo;
                        max_lens[i] = hi;
                    }
                }
                if let Some(hit) = hier_config_simd::first_matching_ipv4_prefix_rule_simd(
                    &nets,
                    &masks,
                    &min_lens,
                    &max_lens,
                    cand_net,
                    candidate_len,
                ) {
                    return chunk[hit].action == AclAction::Permit;
                }
                continue;
            }
            for entry in chunk {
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
        }
        for entry in remainder {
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
        return false;
    }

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

/// Returns a shared empty condition set to avoid heap allocation when constructing default [`RoutePolicyContext`]s.
#[must_use]
pub fn empty_satisfied_conditions() -> Arc<BTreeSet<String>> {
    static EMPTY: OnceLock<Arc<BTreeSet<String>>> = OnceLock::new();
    Arc::clone(EMPTY.get_or_init(|| Arc::new(BTreeSet::new())))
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
    /// Optional BGP ORIGIN override produced by the policy.
    pub origin: Option<BgpOrigin>,
    /// Optional administrative route tag.
    pub tag: Option<u32>,
    /// Optional Junos `color` attribute.
    pub color: Option<u32>,
    /// Optional Junos `color2` attribute.
    pub color2: Option<u32>,
    /// Satisfied `policy-options condition` names for the evaluating router.
    pub satisfied_conditions: Arc<BTreeSet<String>>,
    /// Optional originating routing-instance / VRF name (`from instance <vrf>`).
    pub source_vrf: Option<String>,
    /// Whether `then next-hop self` was matched during policy evaluation.
    pub next_hop_self: bool,
    /// Optional source protocol name (`"bgp"`, `"connected"`, `"static"`, `"ospf"`, `"isis"`, `"evpn"`, `"aggregate"`, `"local"`).
    pub protocol: Option<&'static str>,
    /// Optional BGP weight override set by the policy (`set weight <w>`).
    pub weight: Option<u32>,
    /// Optional source routing protocol for `match source-protocol` evaluation (#2070).
    pub source_protocol: Option<RouteSourceProtocol>,
    /// Whether the candidate route is an external route for `match metric external` (#2070).
    pub is_external_route: bool,
}

impl RoutePolicyContext {
    /// Creates a [`RoutePolicyContext`] for `prefix` with standard BGP defaults.
    #[must_use]
    pub fn new(prefix: IpPrefix) -> Self {
        Self {
            prefix,
            local_preference: 100,
            metric: 0,
            as_path: Vec::new(),
            communities: BTreeSet::new(),
            next_hop: None,
            origin: None,
            tag: None,
            color: None,
            color2: None,
            satisfied_conditions: empty_satisfied_conditions(),
            source_vrf: None,
            next_hop_self: false,
            protocol: None,
            weight: None,
            source_protocol: None,
            is_external_route: false,
        }
    }
}

/// Evaluates whether an IPv4 route `prefix` is permitted by `acl` under Cisco
/// IOS route-map `match ip address <acl>` semantics.
///
/// - For standard ACL lines (`dst_prefix` is `None`), `src_prefix` matches the
///   route's canonical network address.
/// - For extended ACL lines (e.g. `permit ip host 1.0.1.0 host 255.255.255.0`),
///   `src_prefix` matches the route's network address and `dst_prefix` matches
///   the route's subnet mask.
///
/// Returns `false` for IPv6 prefixes or if no ACL line matches (implicit deny).
#[must_use]
pub fn acl_matches_route_prefix(acl: &IpAccessList, prefix: IpPrefix) -> bool {
    let IpPrefix::V4(v4) = prefix else {
        return false;
    };
    let net = v4.canonical().addr();
    let mask = v4.mask();
    let tail = if acl.lines.len() >= 8 {
        let route_net = net.to_bits();
        let route_mask = mask.to_bits();
        let (chunks, remainder) = acl.lines.as_chunks::<8>();
        for chunk in chunks {
            let mut src_nets = [0u32; 8];
            let mut src_masks = [0u32; 8];
            let mut dst_nets = [0u32; 8];
            let mut dst_masks = [0u32; 8];
            for (i, line) in chunk.iter().enumerate() {
                if let Some(sp) = line.src_prefix {
                    src_nets[i] = sp.canonical().addr().to_bits();
                    src_masks[i] = sp.mask_bits();
                }
                if let Some(dp) = line.dst_prefix {
                    dst_nets[i] = dp.canonical().addr().to_bits();
                    dst_masks[i] = dp.mask_bits();
                }
            }
            if let Some(hit) = hier_config_simd::first_matching_ipv4_route_acl_simd(
                &src_nets, &src_masks, &dst_nets, &dst_masks, route_net, route_mask,
            ) {
                return chunk[hit].action == AclAction::Permit;
            }
        }
        remainder
    } else {
        &acl.lines
    };
    for line in tail {
        let src_ok = line
            .src_prefix
            .is_none_or(|sp| sp.canonical().contains(net));
        let dst_ok = line
            .dst_prefix
            .is_none_or(|dp| dp.canonical().contains(mask));
        if src_ok && dst_ok {
            return line.action == AclAction::Permit;
        }
    }
    false
}

/// Evaluates whether an IPv6 [`crate::schema::Ipv6AccessList`] permits a route
/// prefix (`match ipv6 address <acl>`).
#[must_use]
pub fn ipv6_acl_matches_route_prefix(
    acl: &crate::schema::Ipv6AccessList,
    prefix: IpPrefix,
) -> bool {
    let IpPrefix::V6(v6) = prefix else {
        return false;
    };
    let net = v6.canonical().addr();
    let mask_bits = if v6.prefix_len() == 0 {
        0u128
    } else {
        !0u128 << (128 - v6.prefix_len())
    };
    let mask = std::net::Ipv6Addr::from_bits(mask_bits);
    for line in &acl.lines {
        let src_ok = line
            .src_prefix
            .is_none_or(|sp| sp.canonical().contains(net));
        let dst_ok = line
            .dst_prefix
            .is_none_or(|dp| dp.canonical().contains(mask));
        if src_ok && dst_ok {
            return line.action == AclAction::Permit;
        }
    }
    false
}

/// Reserved ASN (`0`, RFC 7607) treated as an inline [`AsExpr::AutoAs`] placeholder
/// inside [`RoutePolicyStatement::set_as_path_prepend`] and `set_as_path_replace_all`.
pub const AUTO_AS_PLACEHOLDER: u32 = 0;

/// Deterministic fallback local ASN when `AutoAs` / `LocalAs` is evaluated without
/// an explicit [`BgpSessionContext`] or configured `BgpProcess`.
pub const DEFAULT_FALLBACK_LOCAL_AS: u32 = 65_000;

/// Deterministic fallback remote/peer ASN when `AutoAs` / `RemoteAs` is evaluated
/// without an explicit [`BgpSessionContext`] or configured peer remote AS.
pub const DEFAULT_FALLBACK_REMOTE_AS: u32 = 65_001;

/// Evaluation direction for BGP peer-group and neighbor route policies.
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
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::In => "IN",
            Self::Out => "OUT",
        }
    }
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
    /// Normalizes a raw `u32` ASN from [`crate::schema::RoutePolicyStatement`], mapping
    /// [`AUTO_AS_PLACEHOLDER`] (`0`) to [`Self::AutoAs`].
    #[must_use]
    pub const fn from_raw_asn(asn: u32) -> Self {
        if asn == AUTO_AS_PLACEHOLDER {
            Self::AutoAs
        } else {
            Self::Literal(asn)
        }
    }
}

/// BGP session AS context used to resolve [`AsExpr::AutoAs`], [`AsExpr::LocalAs`],
/// and [`AsExpr::RemoteAs`] during concrete and symbolic route-policy evaluation.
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
    #[must_use]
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
    #[must_use]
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
/// (`continue`, `next term`, `call_policy`, and policy chains).
///
/// Per-statement [`crate::schema::TermFlow`] is the canonical vendor-neutral IR representation;
/// this enum provides an explicit evaluator override on [`PolicyEvalEnv`].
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

/// Optional per-statement evaluation overrides (relative LP/MED arithmetic and
/// symbolic AS-path expressions) keyed by `(policy_name, statement_index)`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyStatementOverride {
    /// Optional relative/absolute `local-preference` update.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_preference_op: Option<MetricOp>,
    /// Optional relative/absolute `MED` update.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub med_op: Option<MetricOp>,
    /// Optional symbolic AS-path prepend expressions.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub as_path_prepend: Vec<AsExpr>,
    /// Optional symbolic AS-path replace-all expression.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub as_path_replace_all: Option<AsExpr>,
}

static EMPTY_IPV4_ACLS: CatalogMap<IpAccessList> = CatalogMap::new();
static EMPTY_IPV6_ACLS: CatalogMap<crate::schema::Ipv6AccessList> = CatalogMap::new();
static EMPTY_POLICIES: CatalogMap<RoutePolicy> = CatalogMap::new();

/// Unified concrete evaluation environment for [`evaluate_route_policy_with_env`]
/// and [`evaluate_policy_chain_with_env`].
#[derive(Debug, Clone, Copy)]
pub struct PolicyEvalEnv<'a> {
    /// Named IPv4/IPv6 prefix-lists.
    pub prefix_lists: &'a CatalogMap<PrefixList>,
    /// Named standard/expanded BGP community-lists.
    pub community_lists: &'a CatalogMap<CommunityList>,
    /// Named AS-path access-lists.
    pub as_path_lists: &'a CatalogMap<AsPathAccessList>,
    /// Named IPv4 access-lists for `match ip address <acl>`.
    pub ipv4_acls: &'a CatalogMap<IpAccessList>,
    /// Named IPv6 access-lists for `match ipv6 address <acl>`.
    pub ipv6_acls: &'a CatalogMap<crate::schema::Ipv6AccessList>,
    /// Named route-policies for `call_policy`, `match_policies`, and policy chains.
    pub all_policies: &'a CatalogMap<RoutePolicy>,
    /// Optional egress/next-hop interface name for `match_interfaces`.
    pub next_hop_interface: Option<&'a str>,
    /// Optional initial chain-level default action (e.g. Junos BGP protocol default).
    pub initial_default: Option<RoutePolicyAction>,
    /// When `true`, BGP-only match clauses fail on non-BGP routes (redistribution).
    pub reject_bgp_only_matches: bool,
    /// Optional BGP session context for resolving `AutoAs` / `LocalAs` / `RemoteAs`.
    pub session: Option<BgpSessionContext>,
    /// Optional vendor read-modify-write semantics override.
    pub vendor_semantics_override: Option<PolicyVendorSemantics>,
    /// Optional per-statement arithmetic / AS-path expression overrides.
    pub statement_overrides: Option<&'a BTreeMap<(String, usize), PolicyStatementOverride>>,
}

impl<'a> PolicyEvalEnv<'a> {
    /// Creates a [`PolicyEvalEnv`] with the required routing list tables and empty defaults.
    #[must_use]
    pub fn new(
        prefix_lists: &'a CatalogMap<PrefixList>,
        community_lists: &'a CatalogMap<CommunityList>,
        as_path_lists: &'a CatalogMap<AsPathAccessList>,
    ) -> Self {
        Self {
            prefix_lists,
            community_lists,
            as_path_lists,
            ipv4_acls: &EMPTY_IPV4_ACLS,
            ipv6_acls: &EMPTY_IPV6_ACLS,
            all_policies: &EMPTY_POLICIES,
            next_hop_interface: None,
            initial_default: None,
            reject_bgp_only_matches: false,
            session: None,
            vendor_semantics_override: None,
            statement_overrides: None,
        }
    }

    /// Sets the IPv4 access-list table.
    #[must_use]
    pub const fn with_ipv4_acls(mut self, ipv4_acls: &'a CatalogMap<IpAccessList>) -> Self {
        self.ipv4_acls = ipv4_acls;
        self
    }

    /// Sets the IPv6 access-list table.
    #[must_use]
    pub const fn with_ipv6_acls(
        mut self,
        ipv6_acls: &'a CatalogMap<crate::schema::Ipv6AccessList>,
    ) -> Self {
        self.ipv6_acls = ipv6_acls;
        self
    }

    /// Sets the full policy catalog for `call_policy`, `match_policies`, and chains.
    #[must_use]
    pub const fn with_all_policies(mut self, all_policies: &'a CatalogMap<RoutePolicy>) -> Self {
        self.all_policies = all_policies;
        self
    }

    /// Sets the route next-hop interface for `match_interfaces`.
    #[must_use]
    pub const fn with_next_hop_interface(mut self, next_hop_interface: Option<&'a str>) -> Self {
        self.next_hop_interface = next_hop_interface;
        self
    }

    /// Sets the initial chain-level default action.
    #[must_use]
    pub const fn with_initial_default(
        mut self,
        initial_default: Option<RoutePolicyAction>,
    ) -> Self {
        self.initial_default = initial_default;
        self
    }

    /// Enables or disables Cisco IOS redistribution non-BGP match rejection.
    #[must_use]
    pub const fn with_reject_bgp_only_matches(mut self, reject: bool) -> Self {
        self.reject_bgp_only_matches = reject;
        self
    }

    /// Sets the BGP session AS context for resolving `AutoAs` / `LocalAs` / `RemoteAs`.
    #[must_use]
    pub const fn with_session(mut self, session: BgpSessionContext) -> Self {
        self.session = Some(session);
        self
    }

    /// Sets an explicit vendor read-modify-write semantics override.
    #[must_use]
    pub const fn with_vendor_semantics_override(
        mut self,
        semantics: PolicyVendorSemantics,
    ) -> Self {
        self.vendor_semantics_override = Some(semantics);
        self
    }

    /// Sets per-statement arithmetic / AS-path expression overrides.
    #[must_use]
    pub const fn with_statement_overrides(
        mut self,
        overrides: &'a BTreeMap<(String, usize), PolicyStatementOverride>,
    ) -> Self {
        self.statement_overrides = Some(overrides);
        self
    }

    const fn effective_semantics(self) -> PolicyVendorSemantics {
        match self.vendor_semantics_override {
            Some(s) => s,
            None => PolicyVendorSemantics::ReadIntermediate,
        }
    }

    fn override_for(
        self,
        policy_name: &str,
        stmt_idx: usize,
    ) -> Option<&'a PolicyStatementOverride> {
        self.statement_overrides
            .and_then(|map| map.get(&(policy_name.to_string(), stmt_idx)))
    }

    fn eval_single_policy(
        self,
        policy: &RoutePolicy,
        ctx: &mut RoutePolicyContext,
        initial_default: Option<RoutePolicyAction>,
    ) -> bool {
        let mut chain_default_action = initial_default;
        let sem = self.effective_semantics();
        let captured_orig =
            (sem.matches_read_original() || sem.writes_read_original()).then(|| ctx.clone());
        match self.eval_policy_outcome(
            policy,
            captured_orig.as_ref(),
            ctx,
            &mut chain_default_action,
            0,
        ) {
            PolicyOutcome::Permit => true,
            PolicyOutcome::Deny => false,
            PolicyOutcome::Fallthrough => {
                matches!(chain_default_action, Some(RoutePolicyAction::Permit))
            }
        }
    }

    fn eval_chain(
        self,
        policy_names: &[String],
        ctx: &mut RoutePolicyContext,
        chain_default_action: &mut Option<RoutePolicyAction>,
        depth: usize,
    ) -> bool {
        if depth >= MAX_POLICY_CALL_DEPTH {
            return false;
        }
        let sem = self.effective_semantics();
        let captured_orig =
            (sem.matches_read_original() || sem.writes_read_original()).then(|| ctx.clone());
        for raw_name in policy_names {
            let (name, negated) = parse_negated_policy_ref(raw_name);
            let Some(pol) = self.all_policies.get(name) else {
                return false;
            };
            let outcome = self.eval_policy_outcome(
                pol,
                captured_orig.as_ref(),
                ctx,
                chain_default_action,
                depth,
            );
            let effective = if negated {
                match outcome {
                    PolicyOutcome::Permit => PolicyOutcome::Deny,
                    PolicyOutcome::Deny | PolicyOutcome::Fallthrough => PolicyOutcome::Permit,
                }
            } else {
                outcome
            };
            match effective {
                PolicyOutcome::Permit => return true,
                PolicyOutcome::Deny => return false,
                PolicyOutcome::Fallthrough => {}
            }
        }
        matches!(chain_default_action, Some(RoutePolicyAction::Permit))
    }

    fn eval_called_subpolicy(
        self,
        raw_callee: &str,
        parent_orig: Option<&RoutePolicyContext>,
        ctx: &mut RoutePolicyContext,
        chain_default_action: &mut Option<RoutePolicyAction>,
        depth: usize,
    ) -> bool {
        let (callee_name, negated) = parse_negated_policy_ref(raw_callee);
        let Some(callee) = self.all_policies.get(callee_name) else {
            return false;
        };
        let sem = self.effective_semantics();
        let callee_orig_owned = if sem.matches_read_original() || sem.writes_read_original() {
            Some(parent_orig.cloned().unwrap_or_else(|| ctx.clone()))
        } else {
            None
        };
        let callee_permitted = match self.eval_policy_outcome(
            callee,
            callee_orig_owned.as_ref(),
            ctx,
            chain_default_action,
            depth + 1,
        ) {
            PolicyOutcome::Permit => true,
            PolicyOutcome::Deny => false,
            PolicyOutcome::Fallthrough => {
                matches!(chain_default_action, Some(RoutePolicyAction::Permit))
            }
        };
        if negated {
            !callee_permitted
        } else {
            callee_permitted
        }
    }

    fn eval_single_subroutine(
        self,
        raw_callee: &str,
        parent_orig: Option<&RoutePolicyContext>,
        ctx: &mut RoutePolicyContext,
        chain_default_action: &mut Option<RoutePolicyAction>,
        depth: usize,
    ) -> bool {
        let (name, negated) = parse_negated_policy_ref(raw_callee);
        let Some(pol) = self.all_policies.get(name) else {
            return false;
        };
        let sem = self.effective_semantics();
        let sub_orig_owned = if sem.matches_read_original() || sem.writes_read_original() {
            Some(parent_orig.cloned().unwrap_or_else(|| ctx.clone()))
        } else {
            None
        };
        let mut sub_default: Option<RoutePolicyAction> = None;
        let outcome = self.eval_policy_outcome(
            pol,
            sub_orig_owned.as_ref(),
            ctx,
            &mut sub_default,
            depth + 1,
        );
        if let Some(def_act) = sub_default {
            *chain_default_action = Some(def_act);
        }
        let res = match outcome {
            PolicyOutcome::Permit => true,
            PolicyOutcome::Deny => false,
            PolicyOutcome::Fallthrough => matches!(sub_default, Some(RoutePolicyAction::Permit)),
        };
        if negated { !res } else { res }
    }

    fn eval_statement_match_policies(
        self,
        match_policies: &[String],
        parent_orig: Option<&RoutePolicyContext>,
        ctx: &mut RoutePolicyContext,
        chain_default_action: &mut Option<RoutePolicyAction>,
        depth: usize,
    ) -> bool {
        if depth >= MAX_POLICY_CALL_DEPTH {
            return false;
        }
        for item in match_policies {
            let ok = if let Some(expr) = item.strip_prefix("expr:") {
                let toks = tokenize_policy_expr(expr);
                let mut pos = 0;
                let mut eval_atom = |name: &str| {
                    self.eval_single_subroutine(name, parent_orig, ctx, chain_default_action, depth)
                };
                eval_policy_or_expr(&toks, &mut pos, &mut eval_atom)
            } else {
                self.eval_single_subroutine(item, parent_orig, ctx, chain_default_action, depth)
            };
            if !ok {
                return false;
            }
        }
        true
    }

    #[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
    fn eval_policy_outcome(
        self,
        policy: &RoutePolicy,
        initial_orig: Option<&RoutePolicyContext>,
        ctx: &mut RoutePolicyContext,
        chain_default_action: &mut Option<RoutePolicyAction>,
        depth: usize,
    ) -> PolicyOutcome {
        if depth >= MAX_POLICY_CALL_DEPTH {
            return PolicyOutcome::Deny;
        }
        let sem = self.effective_semantics();
        let rmw_orig = sem.writes_read_original();
        let mut idx = 0usize;
        let mut steps = 0usize;
        let max_steps = policy.statements.len().saturating_add(1);
        let mut matched_permit = false;
        let mut orig_ctx: Option<RoutePolicyContext> = initial_orig.cloned();
        let mut match_against_orig = sem.matches_read_original();

        while idx < policy.statements.len() && steps < max_steps {
            steps += 1;
            let stmt = &policy.statements[idx];
            if self.reject_bgp_only_matches
                && statement_rejected_for_non_bgp(
                    stmt,
                    if match_against_orig {
                        orig_ctx.as_ref().unwrap_or(&*ctx)
                    } else {
                        &*ctx
                    },
                )
            {
                idx += 1;
                continue;
            }
            if !stmt.match_policies.is_empty()
                && !self.eval_statement_match_policies(
                    &stmt.match_policies,
                    orig_ctx.as_ref(),
                    ctx,
                    chain_default_action,
                    depth,
                )
            {
                idx += 1;
                continue;
            }
            let match_ctx: &RoutePolicyContext = if match_against_orig {
                orig_ctx.as_ref().unwrap_or(&*ctx)
            } else {
                &*ctx
            };
            if !self.statement_matches_context(stmt, match_ctx) {
                idx += 1;
                continue;
            }
            let flow = stmt.effective_on_match();
            let is_non_terminating_fallthrough =
                stmt.fallthrough || matches!(flow, crate::schema::TermFlow::NextPolicy { .. });
            if !is_non_terminating_fallthrough && stmt.action == RoutePolicyAction::Deny {
                return PolicyOutcome::Deny;
            }
            if matches!(
                flow,
                crate::schema::TermFlow::NextTerm {
                    match_original: true,
                    ..
                } | crate::schema::TermFlow::NextPolicy {
                    match_original: true
                }
            ) && orig_ctx.is_none()
            {
                orig_ctx = Some(ctx.clone());
            }
            let stmt_override = self.override_for(&policy.name, idx);
            apply_statement_mutations_with_options(
                stmt,
                stmt_override,
                orig_ctx.as_ref(),
                ctx,
                self.community_lists,
                rmw_orig,
                self.session,
            );
            if let Some(def_act) = stmt.set_default_action {
                *chain_default_action = Some(def_act);
            }
            if stmt.fallthrough {
                match flow {
                    crate::schema::TermFlow::NextPolicy { .. } => {
                        return PolicyOutcome::Fallthrough;
                    }
                    crate::schema::TermFlow::NextTerm {
                        target_seq,
                        match_original,
                    } => {
                        if match_original {
                            match_against_orig = true;
                        }
                        if let Some(seq) = target_seq {
                            if let Some(next) =
                                find_continue_target_index(&policy.statements, idx, seq)
                            {
                                idx = next;
                                continue;
                            }
                            return PolicyOutcome::Fallthrough;
                        }
                        idx += 1;
                        continue;
                    }
                    crate::schema::TermFlow::Terminate => {
                        idx += 1;
                        continue;
                    }
                }
            }
            matched_permit = true;
            if let Some(raw_callee) = &stmt.call_policy
                && !self.eval_called_subpolicy(
                    raw_callee,
                    orig_ctx.as_ref(),
                    ctx,
                    chain_default_action,
                    depth,
                )
            {
                return PolicyOutcome::Deny;
            }
            match flow {
                crate::schema::TermFlow::Terminate => return PolicyOutcome::Permit,
                crate::schema::TermFlow::NextPolicy { .. } => return PolicyOutcome::Fallthrough,
                crate::schema::TermFlow::NextTerm {
                    target_seq,
                    match_original,
                } => {
                    if match_original {
                        match_against_orig = true;
                    }
                    let seq = target_seq.unwrap_or(0);
                    if let Some(next) = find_continue_target_index(&policy.statements, idx, seq) {
                        idx = next;
                        continue;
                    }
                    return PolicyOutcome::Permit;
                }
            }
        }
        if matched_permit {
            PolicyOutcome::Permit
        } else {
            PolicyOutcome::Fallthrough
        }
    }

    fn statement_matches_context(
        self,
        stmt: &crate::schema::RoutePolicyStatement,
        ctx: &RoutePolicyContext,
    ) -> bool {
        if !stmt.match_prefix_lists.is_empty()
            && !stmt.match_prefix_lists.iter().any(|pl_name| {
                self.prefix_lists
                    .get(pl_name)
                    .is_some_and(|pl| prefix_list_matches(pl, ctx.prefix))
            })
        {
            return false;
        }
        if !stmt.match_not_prefix_lists.is_empty()
            && stmt.match_not_prefix_lists.iter().any(|pl_name| {
                self.prefix_lists
                    .get(pl_name)
                    .is_some_and(|pl| prefix_list_matches(pl, ctx.prefix))
            })
        {
            return false;
        }
        if !stmt.match_acls.is_empty()
            && !stmt.match_acls.iter().any(|acl_name| {
                if let Some(acl) = self.ipv4_acls.get(acl_name)
                    && matches!(ctx.prefix, IpPrefix::V4(_))
                {
                    acl_matches_route_prefix(acl, ctx.prefix)
                } else if let Some(acl6) = self.ipv6_acls.get(acl_name)
                    && matches!(ctx.prefix, IpPrefix::V6(_))
                {
                    ipv6_acl_matches_route_prefix(acl6, ctx.prefix)
                } else if let Some(pl) = self.prefix_lists.get(acl_name) {
                    // Cisco IOS allows `match ip address <prefix-list-name>` in route-maps.
                    prefix_list_matches(pl, ctx.prefix)
                } else {
                    false
                }
            })
        {
            return false;
        }
        let comm_matches = |c_name: &String| {
            self.community_lists.get(c_name).map_or_else(
                || route_communities_contain_equiv(&ctx.communities, c_name),
                |cl| cl.matches(&ctx.communities),
            )
        };
        if !stmt.match_communities.is_empty() && !stmt.match_communities.iter().any(comm_matches) {
            return false;
        }
        if !stmt.match_not_communities.is_empty()
            && stmt.match_not_communities.iter().any(comm_matches)
        {
            return false;
        }
        if !stmt.match_as_path_lists.is_empty()
            && !stmt.match_as_path_lists.iter().any(|ap_name| {
                self.as_path_lists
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
        if stmt
            .match_as_path_length_ge
            .is_some_and(|min_len| as_path_len < min_len)
            || stmt
                .match_as_path_length_le
                .is_some_and(|max_len| as_path_len > max_len)
        {
            return false;
        }
        statement_matches_metadata(stmt, ctx, self.next_hop_interface)
    }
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
    prefix_lists: &CatalogMap<PrefixList>,
    community_lists: &CatalogMap<CommunityList>,
    as_path_lists: &CatalogMap<AsPathAccessList>,
) -> bool {
    evaluate_route_policy_with_acls(
        policy,
        ctx,
        prefix_lists,
        community_lists,
        as_path_lists,
        &EMPTY_IPV4_ACLS,
    )
}

/// Maximum policy-call nesting depth (`call <route-map>` / `apply <rpl>`).
const MAX_POLICY_CALL_DEPTH: usize = 16;

/// Evaluates `policy` against `ctx` with support for both `match ip address <acl>`
/// (against `ipv4_acls`) and `match ipv6 address <acl>` (against `ipv6_acls`).
#[must_use]
pub fn evaluate_route_policy_with_all_acls(
    policy: &RoutePolicy,
    ctx: &mut RoutePolicyContext,
    prefix_lists: &CatalogMap<PrefixList>,
    community_lists: &CatalogMap<CommunityList>,
    as_path_lists: &CatalogMap<AsPathAccessList>,
    ipv4_acls: &CatalogMap<IpAccessList>,
    ipv6_acls: &CatalogMap<crate::schema::Ipv6AccessList>,
) -> bool {
    evaluate_route_policy_full_with_all_acls(
        policy,
        ctx,
        prefix_lists,
        community_lists,
        as_path_lists,
        ipv4_acls,
        ipv6_acls,
        &EMPTY_POLICIES,
        None,
    )
}

/// Evaluates `policy` against `ctx` with support for `match ip address <acl>`
/// against `ipv4_acls`.
#[must_use]
pub fn evaluate_route_policy_with_acls(
    policy: &RoutePolicy,
    ctx: &mut RoutePolicyContext,
    prefix_lists: &CatalogMap<PrefixList>,
    community_lists: &CatalogMap<CommunityList>,
    as_path_lists: &CatalogMap<AsPathAccessList>,
    ipv4_acls: &CatalogMap<IpAccessList>,
) -> bool {
    evaluate_route_policy_full(
        policy,
        ctx,
        prefix_lists,
        community_lists,
        as_path_lists,
        ipv4_acls,
        &EMPTY_POLICIES,
    )
}

/// Evaluates `policy` against `ctx` with full support for `continue`,
/// `delete-community`, `set origin`/`tag`, RPL boolean/AS-path predicates,
/// and `call_policy` chaining across `all_policies`.
#[must_use]
pub fn evaluate_route_policy_full(
    policy: &RoutePolicy,
    ctx: &mut RoutePolicyContext,
    prefix_lists: &CatalogMap<PrefixList>,
    community_lists: &CatalogMap<CommunityList>,
    as_path_lists: &CatalogMap<AsPathAccessList>,
    ipv4_acls: &CatalogMap<IpAccessList>,
    all_policies: &CatalogMap<RoutePolicy>,
) -> bool {
    evaluate_route_policy_full_with_interface(
        policy,
        ctx,
        prefix_lists,
        community_lists,
        as_path_lists,
        ipv4_acls,
        all_policies,
        None,
    )
}

/// Evaluates `policy` against `ctx` with full support for `continue`,
/// `delete-community`, `set origin`/`tag`, RPL boolean/AS-path predicates,
/// `match interface`, and `call_policy` chaining across `all_policies`.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn evaluate_route_policy_full_with_interface(
    policy: &RoutePolicy,
    ctx: &mut RoutePolicyContext,
    prefix_lists: &CatalogMap<PrefixList>,
    community_lists: &CatalogMap<CommunityList>,
    as_path_lists: &CatalogMap<AsPathAccessList>,
    ipv4_acls: &CatalogMap<IpAccessList>,
    all_policies: &CatalogMap<RoutePolicy>,
    next_hop_interface: Option<&str>,
) -> bool {
    evaluate_route_policy_full_with_all_acls(
        policy,
        ctx,
        prefix_lists,
        community_lists,
        as_path_lists,
        ipv4_acls,
        &EMPTY_IPV6_ACLS,
        all_policies,
        next_hop_interface,
    )
}

/// Evaluates `policy` against `ctx` using a unified [`PolicyEvalEnv`] (supporting
/// IPv4 and IPv6 ACLs, `all_policies`, `next_hop_interface`, `initial_default`,
/// [`BgpSessionContext`], [`PolicyVendorSemantics`], and [`PolicyStatementOverride`]).
#[must_use]
pub fn evaluate_route_policy_with_env(
    policy: &RoutePolicy,
    ctx: &mut RoutePolicyContext,
    env: &PolicyEvalEnv<'_>,
) -> bool {
    env.eval_single_policy(policy, ctx, env.initial_default)
}

/// Evaluates an ordered policy chain against `ctx` using a unified [`PolicyEvalEnv`].
#[must_use]
pub fn evaluate_policy_chain_with_env(
    policy_names: &[String],
    ctx: &mut RoutePolicyContext,
    env: &PolicyEvalEnv<'_>,
) -> bool {
    let mut chain_default_action = env.initial_default;
    env.eval_chain(policy_names, ctx, &mut chain_default_action, 0)
}

/// Evaluates `policy` against `ctx` with full support for `continue`,
/// `call_policy` / `match_policies` across `all_policies`, `match_interfaces`,
/// and both `ipv4_acls` and `ipv6_acls`.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn evaluate_route_policy_full_with_all_acls(
    policy: &RoutePolicy,
    ctx: &mut RoutePolicyContext,
    prefix_lists: &CatalogMap<PrefixList>,
    community_lists: &CatalogMap<CommunityList>,
    as_path_lists: &CatalogMap<AsPathAccessList>,
    ipv4_acls: &CatalogMap<IpAccessList>,
    ipv6_acls: &CatalogMap<crate::schema::Ipv6AccessList>,
    all_policies: &CatalogMap<RoutePolicy>,
    next_hop_interface: Option<&str>,
) -> bool {
    let env = PolicyEvalEnv::new(prefix_lists, community_lists, as_path_lists)
        .with_ipv4_acls(ipv4_acls)
        .with_ipv6_acls(ipv6_acls)
        .with_all_policies(all_policies)
        .with_next_hop_interface(next_hop_interface);
    evaluate_route_policy_with_env(policy, ctx, &env)
}

/// Evaluates a BGP redistribution route-map against a non-BGP route (connected,
/// static, OSPF, RIP, EIGRP), enforcing Cisco IOS semantics where BGP-only match
/// clauses (`match community`, `match as-path`) do not match non-BGP routes.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn evaluate_redistribution_policy_with_interface(
    policy: &RoutePolicy,
    ctx: &mut RoutePolicyContext,
    prefix_lists: &CatalogMap<PrefixList>,
    community_lists: &CatalogMap<CommunityList>,
    as_path_lists: &CatalogMap<AsPathAccessList>,
    ipv4_acls: &CatalogMap<IpAccessList>,
    all_policies: &CatalogMap<RoutePolicy>,
    next_hop_interface: Option<&str>,
) -> bool {
    let env = PolicyEvalEnv::new(prefix_lists, community_lists, as_path_lists)
        .with_ipv4_acls(ipv4_acls)
        .with_all_policies(all_policies)
        .with_next_hop_interface(next_hop_interface)
        .with_reject_bgp_only_matches(true);
    evaluate_route_policy_with_env(policy, ctx, &env)
}

fn parse_negated_policy_ref(raw: &str) -> (&str, bool) {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix('!') {
        (rest.trim(), true)
    } else {
        (trimmed, false)
    }
}

/// Evaluates an ordered policy chain with an explicit initial chain-level
/// default action (e.g. Junos BGP protocol default `Some(Permit)` for BGP routes).
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn evaluate_policy_chain_with_default(
    policy_names: &[String],
    ctx: &mut RoutePolicyContext,
    prefix_lists: &CatalogMap<PrefixList>,
    community_lists: &CatalogMap<CommunityList>,
    as_path_lists: &CatalogMap<AsPathAccessList>,
    ipv4_acls: &CatalogMap<IpAccessList>,
    all_policies: &CatalogMap<RoutePolicy>,
    next_hop_interface: Option<&str>,
    initial_default: Option<RoutePolicyAction>,
) -> bool {
    let env = PolicyEvalEnv::new(prefix_lists, community_lists, as_path_lists)
        .with_ipv4_acls(ipv4_acls)
        .with_all_policies(all_policies)
        .with_next_hop_interface(next_hop_interface)
        .with_initial_default(initial_default);
    evaluate_policy_chain_with_env(policy_names, ctx, &env)
}

/// Evaluates `policy` with an explicit initial chain-level default action.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn evaluate_route_policy_full_with_default(
    policy: &RoutePolicy,
    ctx: &mut RoutePolicyContext,
    prefix_lists: &CatalogMap<PrefixList>,
    community_lists: &CatalogMap<CommunityList>,
    as_path_lists: &CatalogMap<AsPathAccessList>,
    ipv4_acls: &CatalogMap<IpAccessList>,
    all_policies: &CatalogMap<RoutePolicy>,
    next_hop_interface: Option<&str>,
    initial_default: Option<RoutePolicyAction>,
) -> bool {
    let env = PolicyEvalEnv::new(prefix_lists, community_lists, as_path_lists)
        .with_ipv4_acls(ipv4_acls)
        .with_all_policies(all_policies)
        .with_next_hop_interface(next_hop_interface)
        .with_initial_default(initial_default);
    evaluate_route_policy_with_env(policy, ctx, &env)
}

/// Evaluates an ordered policy chain (e.g. Junos `export [ p1 p2 ]`) with
/// optional route `next_hop_interface` context for `match interface`.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn evaluate_policy_chain_with_interface(
    policy_names: &[String],
    ctx: &mut RoutePolicyContext,
    prefix_lists: &CatalogMap<PrefixList>,
    community_lists: &CatalogMap<CommunityList>,
    as_path_lists: &CatalogMap<AsPathAccessList>,
    ipv4_acls: &CatalogMap<IpAccessList>,
    all_policies: &CatalogMap<RoutePolicy>,
    next_hop_interface: Option<&str>,
) -> bool {
    evaluate_policy_chain_with_default(
        policy_names,
        ctx,
        prefix_lists,
        community_lists,
        as_path_lists,
        ipv4_acls,
        all_policies,
        next_hop_interface,
        None,
    )
}

/// Evaluates an ordered policy chain (e.g. Junos `export [ p1 p2 ]`).
///
/// Each named policy is evaluated in order; the first policy whose statements
/// explicitly accept or reject terminates evaluation. If a policy does not
/// exist, it is treated as deny.
#[must_use]
pub fn evaluate_policy_chain(
    policy_names: &[String],
    ctx: &mut RoutePolicyContext,
    prefix_lists: &CatalogMap<PrefixList>,
    community_lists: &CatalogMap<CommunityList>,
    as_path_lists: &CatalogMap<AsPathAccessList>,
    ipv4_acls: &CatalogMap<IpAccessList>,
    all_policies: &CatalogMap<RoutePolicy>,
) -> bool {
    evaluate_policy_chain_with_interface(
        policy_names,
        ctx,
        prefix_lists,
        community_lists,
        as_path_lists,
        ipv4_acls,
        all_policies,
        None,
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PolicyOutcome {
    Permit,
    Deny,
    Fallthrough,
}

fn find_continue_target_index(
    statements: &[crate::schema::RoutePolicyStatement],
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

fn statement_rejected_for_non_bgp(
    stmt: &crate::schema::RoutePolicyStatement,
    ctx: &RoutePolicyContext,
) -> bool {
    (ctx.communities.is_empty() && statement_has_bgp_only_community_match(stmt))
        || (ctx.as_path.is_empty() && statement_has_bgp_only_as_path_match(stmt))
}

fn tokenize_policy_expr(expr: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let chars: Vec<char> = expr.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c.is_whitespace() {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
            i += 1;
        } else if c == '(' || c == ')' || c == '!' {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
            out.push(c.to_string());
            i += 1;
        } else if (c == '&' || c == '|') && i + 1 < chars.len() && chars[i + 1] == c {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
            out.push(format!("{c}{c}"));
            i += 2;
        } else {
            cur.push(c);
            i += 1;
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn eval_policy_or_expr<F: FnMut(&str) -> bool>(
    toks: &[String],
    pos: &mut usize,
    eval_atom: &mut F,
) -> bool {
    let mut lhs = eval_policy_and_expr(toks, pos, eval_atom);
    while toks.get(*pos).map(String::as_str) == Some("||") {
        *pos += 1;
        if lhs {
            skip_policy_and_expr(toks, pos);
        } else {
            lhs = eval_policy_and_expr(toks, pos, eval_atom);
        }
    }
    lhs
}

fn eval_policy_and_expr<F: FnMut(&str) -> bool>(
    toks: &[String],
    pos: &mut usize,
    eval_atom: &mut F,
) -> bool {
    let mut lhs = eval_policy_unary_expr(toks, pos, eval_atom);
    while toks.get(*pos).map(String::as_str) == Some("&&") {
        *pos += 1;
        if lhs {
            lhs = eval_policy_unary_expr(toks, pos, eval_atom);
        } else {
            skip_policy_unary_expr(toks, pos);
        }
    }
    lhs
}

fn eval_policy_unary_expr<F: FnMut(&str) -> bool>(
    toks: &[String],
    pos: &mut usize,
    eval_atom: &mut F,
) -> bool {
    let Some(tok) = toks.get(*pos) else {
        return false;
    };
    if tok == "!" {
        *pos += 1;
        return !eval_policy_unary_expr(toks, pos, eval_atom);
    }
    if tok == "(" {
        *pos += 1;
        let v = eval_policy_or_expr(toks, pos, eval_atom);
        if toks.get(*pos).map(String::as_str) == Some(")") {
            *pos += 1;
        }
        return v;
    }
    *pos += 1;
    eval_atom(tok)
}

fn skip_policy_and_expr(toks: &[String], pos: &mut usize) {
    skip_policy_unary_expr(toks, pos);
    while toks.get(*pos).map(String::as_str) == Some("&&") {
        *pos += 1;
        skip_policy_unary_expr(toks, pos);
    }
}

fn skip_policy_unary_expr(toks: &[String], pos: &mut usize) {
    while toks.get(*pos).map(String::as_str) == Some("!") {
        *pos += 1;
    }
    if toks.get(*pos).map(String::as_str) == Some("(") {
        *pos += 1;
        let mut depth = 1usize;
        while *pos < toks.len() && depth > 0 {
            if toks[*pos] == "(" {
                depth += 1;
            } else if toks[*pos] == ")" {
                depth -= 1;
            }
            *pos += 1;
        }
    } else if *pos < toks.len() {
        *pos += 1;
    }
}

const fn statement_has_bgp_only_community_match(
    stmt: &crate::schema::RoutePolicyStatement,
) -> bool {
    !stmt.match_communities.is_empty() || !stmt.match_not_communities.is_empty()
}

const fn statement_has_bgp_only_as_path_match(stmt: &crate::schema::RoutePolicyStatement) -> bool {
    !stmt.match_as_path_lists.is_empty()
        || stmt.match_as_path_regex.is_some()
        || stmt.match_not_as_path_regex.is_some()
        || stmt.match_as_path_length_ge.is_some()
        || stmt.match_as_path_length_le.is_some()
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

/// Returns `true` if a statement `match_protocols` token matches `ctx_proto`
/// (normalizing Junos `"direct"` <-> `"connected"` and `"ospf2"`/`"ospf3"` -> `"ospf"`).
#[must_use]
pub fn route_protocol_token_matches(stmt_proto: &str, ctx_proto: &str) -> bool {
    let norm = |s: &str| match s.trim().to_ascii_lowercase().as_str() {
        "direct" | "connected" => "connected".to_string(),
        "ospf" | "ospf2" | "ospf3" => "ospf".to_string(),
        other => other.to_string(),
    };
    norm(stmt_proto) == norm(ctx_proto)
}

/// Expands a community token in `set_communities` / `add_communities`: if `token` names a
/// non-regex (`!expanded`) [`CommunityList`], returns all literal communities from its
/// `Permit` entries; if it names a regex `CommunityList`, returns empty; otherwise returns `[token]`.
#[must_use]
pub fn expand_community_list_literals<'a>(
    token: &'a str,
    community_lists: &'a CatalogMap<CommunityList>,
) -> Vec<&'a str> {
    if let Some(cl) = community_lists.get(token) {
        if !cl.expanded {
            return cl
                .entries
                .iter()
                .filter(|e| e.action == AclAction::Permit)
                .flat_map(|e| e.communities.iter().map(String::as_str))
                .collect();
        }
        return Vec::new();
    }
    vec![token]
}

fn statement_matches_metadata(
    stmt: &crate::schema::RoutePolicyStatement,
    ctx: &RoutePolicyContext,
    next_hop_interface: Option<&str>,
) -> bool {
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
        && !stmt.match_conditions.iter().all(|cond| {
            let (cname, negated) = parse_negated_policy_ref(cond);
            let satisfied = ctx.satisfied_conditions.contains(cname);
            if negated { !satisfied } else { satisfied }
        })
    {
        return false;
    }

    if !stmt.match_instances.is_empty() {
        let eff_vrf = normalize_vrf_instance_name(ctx.source_vrf.as_deref().unwrap_or(DEFAULT_VRF));
        if !stmt
            .match_instances
            .iter()
            .any(|inst| normalize_vrf_instance_name(inst) == eff_vrf)
        {
            return false;
        }
    }

    if !stmt.match_protocols.is_empty()
        && !ctx.protocol.is_some_and(|cp| {
            stmt.match_protocols
                .iter()
                .any(|mp| route_protocol_token_matches(mp, cp))
        })
    {
        return false;
    }

    if !matches_metric_and_source_protocol(stmt, ctx) {
        return false;
    }

    stmt.match_interfaces.is_empty()
        || next_hop_interface.is_some_and(|iface| {
            stmt.match_interfaces
                .iter()
                .any(|m| m.eq_ignore_ascii_case(iface))
        })
}

fn matches_metric_and_source_protocol(
    stmt: &crate::schema::RoutePolicyStatement,
    ctx: &RoutePolicyContext,
) -> bool {
    if let Some(mm) = stmt.match_metric
        && !mm.matches(ctx.metric, ctx.is_external_route)
    {
        return false;
    }
    stmt.match_source_protocols.is_empty()
        || ctx
            .source_protocol
            .is_some_and(|sp| stmt.match_source_protocols.contains(&sp))
}

const fn apply_metric_op(base: u32, op: MetricOp) -> u32 {
    match op {
        MetricOp::Set(v) => v,
        MetricOp::Add(v) => base.saturating_add(v),
        MetricOp::Subtract(v) => base.saturating_sub(v),
    }
}

fn apply_scalar_mutations(
    stmt: &crate::schema::RoutePolicyStatement,
    stmt_override: Option<&PolicyStatementOverride>,
    orig_ctx: Option<&RoutePolicyContext>,
    ctx: &mut RoutePolicyContext,
    rmw_orig: bool,
) {
    if let Some(w) = stmt.set_weight {
        ctx.weight = Some(w);
    }
    let lp_op = stmt_override
        .and_then(|o| o.local_preference_op)
        .or(stmt.set_local_preference_op)
        .or_else(|| stmt.set_local_preference.map(MetricOp::Set));
    if let Some(op) = lp_op {
        let base = if rmw_orig {
            orig_ctx.map_or(ctx.local_preference, |o| o.local_preference)
        } else {
            ctx.local_preference
        };
        ctx.local_preference = apply_metric_op(base, op);
    }
    let med_override_op = stmt_override.and_then(|o| o.med_op);
    let med_op = med_override_op
        .or(stmt.set_metric_op)
        .or_else(|| stmt.set_metric.map(MetricOp::Set));
    if let Some(op) = med_op {
        let base = if rmw_orig {
            orig_ctx.map_or(ctx.metric, |o| o.metric)
        } else {
            ctx.metric
        };
        ctx.metric = apply_metric_op(base, op);
    }
    if med_override_op.is_none()
        && (stmt.set_metric_multiplier.is_some() || stmt.set_metric_offset.is_some())
    {
        let base = if rmw_orig {
            orig_ctx.map_or(ctx.metric, |o| o.metric)
        } else {
            ctx.metric
        };
        let mult = i128::from(stmt.set_metric_multiplier.unwrap_or(1));
        let off = i128::from(stmt.set_metric_offset.unwrap_or(0));
        let scaled = i128::from(base)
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
}

fn apply_set_communities(
    stmt: &crate::schema::RoutePolicyStatement,
    ctx: &mut RoutePolicyContext,
    community_lists: &CatalogMap<CommunityList>,
) {
    if stmt.set_communities.is_empty() {
        return;
    }
    let mut expanded_all = Vec::new();
    for tok in &stmt.set_communities {
        for lit in expand_community_list_literals(tok, community_lists) {
            expanded_all.push(lit.to_string());
        }
    }
    let all_ext = !expanded_all.is_empty() && expanded_all.iter().all(|c| is_extended_community(c));
    let has_std = expanded_all.iter().any(|c| !is_extended_community(c));
    let has_ext = expanded_all.iter().any(|c| is_extended_community(c));
    if all_ext && !stmt.clear_communities {
        ctx.communities.retain(|c| !is_extended_community(c));
        ctx.communities.extend(expanded_all);
    } else if has_std && has_ext {
        ctx.communities = expanded_all.into_iter().collect();
    } else {
        if !stmt.clear_communities {
            ctx.communities.retain(|c| is_extended_community(c));
        }
        ctx.communities.extend(expanded_all);
    }
}

fn apply_community_mutations(
    stmt: &crate::schema::RoutePolicyStatement,
    orig_ctx: Option<&RoutePolicyContext>,
    ctx: &mut RoutePolicyContext,
    community_lists: &CatalogMap<CommunityList>,
    rmw_orig: bool,
) {
    if stmt.clear_communities {
        ctx.communities.clear();
    }
    apply_set_communities(stmt, ctx, community_lists);
    if !stmt.delete_communities.is_empty() {
        let mut base = if rmw_orig {
            orig_ctx.map_or_else(|| ctx.communities.clone(), |o| o.communities.clone())
        } else {
            std::mem::take(&mut ctx.communities)
        };
        for del in &stmt.delete_communities {
            if del == "*" {
                base.clear();
            } else if let Some(cl) = community_lists.get(del) {
                base.retain(|c| !cl.matches(&BTreeSet::from([c.clone()])));
            } else {
                base.retain(|c| !communities_equivalent(c, del));
            }
        }
        ctx.communities = base;
    }
    if !stmt.add_communities.is_empty() {
        let mut base = if rmw_orig {
            orig_ctx.map_or_else(|| ctx.communities.clone(), |o| o.communities.clone())
        } else {
            std::mem::take(&mut ctx.communities)
        };
        for comm in &stmt.add_communities {
            for lit in expand_community_list_literals(comm, community_lists) {
                base.insert(lit.to_string());
            }
        }
        ctx.communities = base;
    }
}

fn apply_as_path_mutations(
    stmt: &crate::schema::RoutePolicyStatement,
    stmt_override: Option<&PolicyStatementOverride>,
    orig_ctx: Option<&RoutePolicyContext>,
    ctx: &mut RoutePolicyContext,
    rmw_orig: bool,
    session: Option<BgpSessionContext>,
) {
    let use_expr_eval = session.is_some() || stmt_override.is_some();
    if use_expr_eval {
        let eff_session = session.unwrap_or_default();
        let rep_expr = stmt_override
            .and_then(|o| o.as_path_replace_all)
            .or_else(|| stmt.set_as_path_replace_all.map(AsExpr::from_raw_asn));
        if let Some(expr) = rep_expr {
            let mut base = if rmw_orig {
                orig_ctx.map_or_else(|| ctx.as_path.clone(), |o| o.as_path.clone())
            } else {
                ctx.as_path.clone()
            };
            if let Some(asn) = eff_session.resolve_as(
                expr,
                &base,
                DEFAULT_FALLBACK_LOCAL_AS,
                DEFAULT_FALLBACK_REMOTE_AS,
            ) {
                base.fill(asn);
            }
            ctx.as_path = base;
        }
        let prepend_exprs: Vec<AsExpr> = match stmt_override {
            Some(o) if !o.as_path_prepend.is_empty() => o.as_path_prepend.clone(),
            _ => stmt
                .set_as_path_prepend
                .iter()
                .copied()
                .map(AsExpr::from_raw_asn)
                .collect(),
        };
        if !prepend_exprs.is_empty() {
            let base = if rmw_orig {
                orig_ctx.map_or(&ctx.as_path, |o| &o.as_path)
            } else {
                &ctx.as_path
            };
            let mut next = Vec::with_capacity(prepend_exprs.len() + base.len());
            for expr in prepend_exprs {
                if let Some(asn) = eff_session.resolve_as(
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
        return;
    }

    if let Some(replacement_as) = stmt.set_as_path_replace_all {
        if rmw_orig && let Some(orig) = orig_ctx {
            ctx.as_path.clone_from(&orig.as_path);
        }
        ctx.as_path.fill(replacement_as);
    }
    if !stmt.set_as_path_prepend.is_empty() {
        let base = if rmw_orig {
            orig_ctx.map_or(&ctx.as_path, |o| &o.as_path)
        } else {
            &ctx.as_path
        };
        let mut prepended = stmt.set_as_path_prepend.clone();
        prepended.extend(base.iter().copied());
        ctx.as_path = prepended;
    }
}

fn apply_statement_mutations_with_options(
    stmt: &crate::schema::RoutePolicyStatement,
    stmt_override: Option<&PolicyStatementOverride>,
    orig_ctx: Option<&RoutePolicyContext>,
    ctx: &mut RoutePolicyContext,
    community_lists: &CatalogMap<CommunityList>,
    rmw_orig: bool,
    session: Option<BgpSessionContext>,
) {
    apply_scalar_mutations(stmt, stmt_override, orig_ctx, ctx, rmw_orig);
    apply_as_path_mutations(stmt, stmt_override, orig_ctx, ctx, rmw_orig, session);
    apply_community_mutations(stmt, orig_ctx, ctx, community_lists, rmw_orig);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::primitives::Ipv6Prefix;
    use crate::schema::{Ipv6AccessList, Ipv6AclLine, RoutePolicyStatement, TermFlow};
    use std::net::Ipv6Addr;

    fn make_v4_ctx(prefix: &str) -> RoutePolicyContext {
        RoutePolicyContext::new(prefix.parse::<IpPrefix>().expect("valid v4 prefix"))
    }

    fn make_v6_ctx(prefix: &str) -> RoutePolicyContext {
        RoutePolicyContext::new(prefix.parse::<IpPrefix>().expect("valid v6 prefix"))
    }

    fn empty_env<'a>(
        pl: &'a CatalogMap<PrefixList>,
        cl: &'a CatalogMap<CommunityList>,
        ap: &'a CatalogMap<AsPathAccessList>,
    ) -> PolicyEvalEnv<'a> {
        PolicyEvalEnv::new(pl, cl, ap)
    }

    #[test]
    fn env_evaluator_matches_ipv6_acl_in_single_and_chain() {
        let (prefix_lists, community_lists, as_path_lists) =
            (CatalogMap::new(), CatalogMap::new(), CatalogMap::new());
        let mut ipv6_acls = CatalogMap::new();
        let mut line = Ipv6AclLine::new(AclAction::Permit);
        line.sequence = Some(10);
        line.src_prefix =
            Some(Ipv6Prefix::new("2001:db8:1::".parse::<Ipv6Addr>().unwrap(), 48).unwrap());
        ipv6_acls.insert_val(
            "ALLOW_V6",
            Ipv6AccessList {
                name: "ALLOW_V6".to_string(),
                lines: vec![line],
            },
        );
        let mut stmt = RoutePolicyStatement::new(RoutePolicyAction::Permit);
        stmt.sequence = Some(10);
        stmt.match_acls = vec!["ALLOW_V6".to_string()];
        stmt.set_local_preference = Some(250);
        let pol = RoutePolicy {
            name: "V6_POL".to_string(),
            statements: vec![stmt],
        };
        let mut all_policies = CatalogMap::new();
        all_policies.insert_val("V6_POL", pol.clone());

        let env = empty_env(&prefix_lists, &community_lists, &as_path_lists)
            .with_ipv6_acls(&ipv6_acls)
            .with_all_policies(&all_policies);

        let mut ctx = make_v6_ctx("2001:db8:1::/48");
        assert!(evaluate_route_policy_with_env(&pol, &mut ctx, &env));
        assert_eq!(ctx.local_preference, 250);

        let mut ctx_chain = make_v6_ctx("2001:db8:1::/48");
        assert!(evaluate_policy_chain_with_env(
            &["V6_POL".to_string()],
            &mut ctx_chain,
            &env,
        ));
        assert_eq!(ctx_chain.local_preference, 250);

        let mut ctx_miss = make_v6_ctx("2001:db8:2::/48");
        assert!(!evaluate_route_policy_with_env(&pol, &mut ctx_miss, &env));
    }

    #[test]
    fn env_evaluator_supports_negated_callee_and_expr_with_session_and_vendor_override() {
        let (prefix_lists, community_lists, as_path_lists) =
            (CatalogMap::new(), CatalogMap::new(), CatalogMap::new());
        let mut s_a = RoutePolicyStatement::new(RoutePolicyAction::Permit);
        s_a.sequence = Some(10);
        s_a.add_communities = vec!["65001:10".to_string()];
        let sub_a = RoutePolicy {
            name: "SUB_A".to_string(),
            statements: vec![s_a],
        };
        let mut s_b = RoutePolicyStatement::new(RoutePolicyAction::Deny);
        s_b.sequence = Some(10);
        let sub_b = RoutePolicy {
            name: "SUB_B".to_string(),
            statements: vec![s_b],
        };
        let mut s_main = RoutePolicyStatement::new(RoutePolicyAction::Permit);
        s_main.sequence = Some(10);
        s_main.match_policies = vec!["expr:SUB_A && !SUB_B".to_string()];
        s_main.call_policy = Some("!SUB_B".to_string());
        s_main.set_as_path_prepend = vec![AUTO_AS_PLACEHOLDER];
        let main_pol = RoutePolicy {
            name: "MAIN".to_string(),
            statements: vec![s_main],
        };
        let mut all_policies = CatalogMap::new();
        all_policies.insert_val("SUB_A", sub_a);
        all_policies.insert_val("SUB_B", sub_b);
        all_policies.insert_val("MAIN", main_pol.clone());

        let session = BgpSessionContext::new(RoutePolicyDirection::Out)
            .with_local_as(65_100)
            .with_remote_as(65_200);
        let env = empty_env(&prefix_lists, &community_lists, &as_path_lists)
            .with_all_policies(&all_policies)
            .with_session(session)
            .with_vendor_semantics_override(PolicyVendorSemantics::ReadOriginalMatches);

        let mut ctx = make_v4_ctx("10.0.0.0/24");
        ctx.as_path = vec![65_300];
        assert!(evaluate_route_policy_with_env(&main_pol, &mut ctx, &env));
        // Subroutine side effect from SUB_A is preserved.
        assert!(ctx.communities.contains("65001:10"));
        // AUTO_AS_PLACEHOLDER resolved to local_as (65100) for Out direction.
        assert_eq!(ctx.as_path, vec![65_100, 65_300]);
    }

    #[test]
    fn env_evaluator_preserves_non_terminating_deny_fallthrough() {
        let (prefix_lists, community_lists, as_path_lists) =
            (CatalogMap::new(), CatalogMap::new(), CatalogMap::new());
        let mut s1 = RoutePolicyStatement::new(RoutePolicyAction::Deny);
        s1.sequence = Some(10);
        s1.fallthrough = true;
        s1.set_local_preference = Some(180);
        let mut s2 = RoutePolicyStatement::new(RoutePolicyAction::Permit);
        s2.sequence = Some(20);
        let pol = RoutePolicy {
            name: "FALLTHROUGH_DENY".to_string(),
            statements: vec![s1, s2],
        };
        let env = empty_env(&prefix_lists, &community_lists, &as_path_lists)
            .with_vendor_semantics_override(PolicyVendorSemantics::ReadOriginalMatches);
        let mut ctx = make_v4_ctx("10.1.0.0/24");
        assert!(evaluate_route_policy_with_env(&pol, &mut ctx, &env));
        assert_eq!(ctx.local_preference, 180);
    }

    #[test]
    fn env_evaluator_checks_all_metadata_metric_and_condition_predicates() {
        let (prefix_lists, community_lists, as_path_lists) =
            (CatalogMap::new(), CatalogMap::new(), CatalogMap::new());
        let mut stmt = RoutePolicyStatement::new(RoutePolicyAction::Permit);
        stmt.sequence = Some(10);
        stmt.match_metric = Some(RouteMetricMatch {
            target: 100,
            deviation: 10,
            external_only: true,
        });
        stmt.match_color = Some(42);
        stmt.match_color2 = Some(7);
        stmt.match_conditions = vec!["HAS_DEFAULT".to_string(), "!BLOCKED".to_string()];
        stmt.match_instances = vec!["CUST_VRF".to_string()];
        stmt.match_protocols = vec!["bgp".to_string()];
        stmt.match_source_protocols = vec![RouteSourceProtocol::Bgp];
        stmt.match_interfaces = vec!["Ethernet1".to_string()];
        let pol = RoutePolicy {
            name: "META_POL".to_string(),
            statements: vec![stmt],
        };
        let env = empty_env(&prefix_lists, &community_lists, &as_path_lists)
            .with_next_hop_interface(Some("Ethernet1"))
            .with_vendor_semantics_override(PolicyVendorSemantics::ReadOriginalMatches);

        let mut ctx = make_v4_ctx("192.0.2.0/24");
        ctx.metric = 105;
        ctx.is_external_route = true;
        ctx.color = Some(42);
        ctx.color2 = Some(7);
        ctx.satisfied_conditions = Arc::new(BTreeSet::from(["HAS_DEFAULT".to_string()]));
        ctx.source_vrf = Some("CUST_VRF".to_string());
        ctx.protocol = Some("bgp");
        ctx.source_protocol = Some(RouteSourceProtocol::Bgp);
        assert!(evaluate_route_policy_with_env(&pol, &mut ctx, &env));

        let mut ctx_bad_iface = ctx.clone();
        let env_bad_iface = empty_env(&prefix_lists, &community_lists, &as_path_lists)
            .with_next_hop_interface(Some("Ethernet2"))
            .with_vendor_semantics_override(PolicyVendorSemantics::ReadOriginalMatches);
        assert!(!evaluate_route_policy_with_env(
            &pol,
            &mut ctx_bad_iface,
            &env_bad_iface
        ));
    }

    #[test]
    fn unified_community_helpers_extcomm_and_well_known() {
        assert!(is_extended_community("rt:65001:100"));
        assert!(is_extended_community("soo:65001:100"));
        assert!(is_extended_community("target:65001:100"));
        assert!(is_extended_community("origin:65001:100"));
        assert!(!is_extended_community("65001:100"));

        assert_eq!(
            well_known_community_numeric("no-export"),
            Some("65535:65281")
        );
        assert!(communities_equivalent("no-export", "65535:65281"));
        assert!(route_communities_contain_equiv(
            &BTreeSet::from(["65535:65281".to_string()]),
            "no-export",
        ));
    }

    #[test]
    fn unified_community_mutations_set_delete_wildcard_and_clear() {
        let (prefix_lists, community_lists, as_path_lists) =
            (CatalogMap::new(), CatalogMap::new(), CatalogMap::new());
        let env = empty_env(&prefix_lists, &community_lists, &as_path_lists);

        // 1. set_communities with standard retains Junos target:/origin: extended communities.
        let mut s_set = RoutePolicyStatement::new(RoutePolicyAction::Permit);
        s_set.sequence = Some(10);
        s_set.match_communities = vec!["no-export".to_string()];
        s_set.set_communities = vec!["65001:200".to_string()];
        let pol_set = RoutePolicy {
            name: "SET_STD".to_string(),
            statements: vec![s_set],
        };
        let mut ctx = make_v4_ctx("10.0.0.0/24");
        ctx.communities.insert("65535:65281".to_string());
        ctx.communities.insert("target:65001:99".to_string());
        assert!(evaluate_route_policy_with_env(&pol_set, &mut ctx, &env));
        assert!(ctx.communities.contains("65001:200"));
        assert!(ctx.communities.contains("target:65001:99"));
        assert!(!ctx.communities.contains("65535:65281"));

        // 2. delete_communities = ["*"] clears all communities.
        let mut s_del = RoutePolicyStatement::new(RoutePolicyAction::Permit);
        s_del.sequence = Some(10);
        s_del.delete_communities = vec!["*".to_string()];
        let pol_del_all = RoutePolicy {
            name: "DEL_ALL".to_string(),
            statements: vec![s_del],
        };
        assert!(evaluate_route_policy_with_env(&pol_del_all, &mut ctx, &env));
        assert!(ctx.communities.is_empty());

        // 3. clear_communities clears all communities (including extended).
        ctx.communities.insert("65001:1".to_string());
        ctx.communities.insert("origin:65001:2".to_string());
        let mut s_clear = RoutePolicyStatement::new(RoutePolicyAction::Permit);
        s_clear.sequence = Some(10);
        s_clear.clear_communities = true;
        s_clear.on_match = TermFlow::Terminate;
        let pol_clear = RoutePolicy {
            name: "CLEAR_ALL".to_string(),
            statements: vec![s_clear],
        };
        assert!(evaluate_route_policy_with_env(&pol_clear, &mut ctx, &env));
        assert!(ctx.communities.is_empty());
    }
}
