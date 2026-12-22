//! Vendor-neutral dynamic IPv6 routing protocol IR models:
//! - [`Ospfv3Process`] and per-interface [`Ospfv3InterfaceConfig`]
//! - MP-BGP IPv6 unicast address-family ([`BgpIpv6UnicastConfig`] and [`BgpIpv6Neighbor`])

use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

use crate::primitives::Ipv6Prefix;
use crate::routing::OspfArea;
use crate::schema::DEFAULT_VRF;

fn default_vrf_name() -> String {
    DEFAULT_VRF.to_string()
}

/// Address-family realm transported by an [`Ospfv3Process`] (RFC 5838 multi-AF `OSPFv3`, #8321).
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum Ospfv3AddressFamily {
    /// Standard IPv6 unicast `OSPFv3` (`ipv6-unicast`, default).
    #[default]
    Ipv6Unicast,
    /// Multi-AF `OSPFv3` transporting IPv4 unicast prefixes (`realm ipv4-unicast`).
    Ipv4Unicast,
    /// Multi-AF `OSPFv3` transporting IPv6 multicast prefixes (`realm ipv6-multicast`).
    Ipv6Multicast,
}

#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_default_ospfv3_af(af: &Ospfv3AddressFamily) -> bool {
    matches!(af, Ospfv3AddressFamily::Ipv6Unicast)
}

/// Vendor-neutral `OSPFv3` (RFC 5340 / RFC 5838) routing process configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ospfv3Process {
    /// Process identifier (e.g. `"1"` on IOS/EOS/NX-OS, `"default"` on Junos).
    pub process_id: String,
    /// VRF owning this `OSPFv3` process (defaults to [`DEFAULT_VRF`]).
    #[serde(default = "default_vrf_name")]
    pub vrf: String,
    /// Explicit 32-bit `OSPFv3` router ID, if configured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub router_id: Option<Ipv4Addr>,
    /// Configured `OSPFv3` areas keyed by numeric area ID.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub areas: BTreeMap<u32, OspfArea>,
    /// Interfaces explicitly marked passive (advertise prefix, do not form adjacencies).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub passive_interfaces: BTreeSet<String>,
    /// Whether directly connected routes are redistributed into `OSPFv3`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub redistribute_connected: bool,
    /// Whether static routes are redistributed into `OSPFv3`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub redistribute_static: bool,
    /// Address-family realm transported by this `OSPFv3` process (`Ipv6Unicast` by default, #8321).
    #[serde(default, skip_serializing_if = "is_default_ospfv3_af")]
    pub address_family: Ospfv3AddressFamily,
    /// Per-process `OSPFv3` interface bindings (allowing an interface to participate in multiple realms, #8321).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub interfaces: BTreeMap<String, Ospfv3InterfaceConfig>,
    /// Configured `OSPFv3` external summary-address prefixes (`summary-address <ipv6-prefix>`, #10089).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub summary_addresses: Vec<Ipv6Prefix>,
    /// Subset of `summary_addresses` configured with `not-advertise` (#10089).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub summary_not_advertise: BTreeSet<Ipv6Prefix>,
}

impl Ospfv3Process {
    /// Creates a new [`Ospfv3Process`] in the default VRF.
    pub fn new(process_id: impl Into<String>) -> Self {
        Self {
            process_id: process_id.into(),
            vrf: DEFAULT_VRF.to_string(),
            router_id: None,
            areas: BTreeMap::new(),
            passive_interfaces: BTreeSet::new(),
            redistribute_connected: false,
            redistribute_static: false,
            address_family: Ospfv3AddressFamily::Ipv6Unicast,
            interfaces: BTreeMap::new(),
            summary_addresses: Vec::new(),
            summary_not_advertise: BTreeSet::new(),
        }
    }

    /// Returns `true` if `iface_name` is passive in this `OSPFv3` process.
    #[must_use]
    pub fn is_interface_passive(&self, iface_name: &str) -> bool {
        self.passive_interfaces.contains(iface_name)
    }
}

/// Per-interface `OSPFv3` configuration attached to [`crate::NeutralInterface`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ospfv3InterfaceConfig {
    /// `OSPFv3` process identifier (e.g. `"1"` or `"default"`).
    pub process_id: String,
    /// `OSPFv3` area identifier (`0` = backbone `0.0.0.0`).
    pub area: u32,
    /// Optional explicit `OSPFv3` interface cost (`None` defaults to `1`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cost: Option<u32>,
    /// Whether this interface is passive for `OSPFv3`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub passive: bool,
}

impl Ospfv3InterfaceConfig {
    /// Creates a new [`Ospfv3InterfaceConfig`] binding an interface to `process_id` and `area`.
    pub fn new(process_id: impl Into<String>, area: u32) -> Self {
        Self {
            process_id: process_id.into(),
            area,
            cost: None,
            passive: false,
        }
    }
}

/// Activated MP-BGP IPv6 unicast neighbor entry inside [`BgpIpv6UnicastConfig`].
///
/// Mirrors the per-AF policy and session attributes of [`crate::BgpNeighbor`] so IPv4 and
/// IPv6 unicast address families remain symmetric across vendors and dataplane evaluation.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BgpIpv6Neighbor {
    /// Peer IPv6 address (global unicast or `fe80::` link-local).
    pub peer_ip: Ipv6Addr,
    /// Optional inbound route-policy / route-map name for IPv6 unicast.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "route_policy_in"
    )]
    pub import_policy: Option<String>,
    /// Optional outbound route-policy / route-map name for IPv6 unicast.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "route_policy_out"
    )]
    pub export_policy: Option<String>,
    /// Optional ordered inbound policy chain for IPv6 unicast.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub import_policy_chain: Vec<String>,
    /// Optional ordered outbound policy chain for IPv6 unicast.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub export_policy_chain: Vec<String>,
    /// Optional inbound distribute-list ACL/prefix-list filter for IPv6 unicast.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub distribute_list_in: Option<String>,
    /// Optional outbound distribute-list ACL/prefix-list filter for IPv6 unicast.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub distribute_list_out: Option<String>,
    /// Optional inbound AS-path filter-list name for IPv6 unicast.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filter_list_in: Option<String>,
    /// Optional outbound AS-path filter-list name for IPv6 unicast.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filter_list_out: Option<String>,
    /// Whether `next-hop-self` is enabled for IPv6 unicast advertisements to this peer.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub next_hop_self: bool,
    /// Whether this peer is an IPv6 unicast route-reflector client.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub route_reflector_client: bool,
    /// Whether standard communities are sent for IPv6 unicast.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub send_community: bool,
    /// Whether extended communities are sent for IPv6 unicast.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub send_extended_community: bool,
    /// Whether inbound `soft-reconfiguration inbound` is enabled for IPv6 unicast.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub soft_reconfiguration_inbound: bool,
    /// Whether `default-originate` (`::/0`) is enabled for IPv6 unicast.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub default_originate: bool,
    /// Optional route-map conditioning IPv6 `default-originate`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_originate_route_map: Option<String>,
    /// Optional `allowas-in <count>` override for IPv6 unicast.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowas_in: Option<u8>,
    /// Whether `as-override` replaces peer ASN occurrences in exported IPv6 AS-PATH with `local_as`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub as_override: bool,
    /// Optional default BGP weight override for IPv6 unicast routes from this peer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub weight: Option<u32>,
    /// Optional per-peer received-prefix limit for IPv6 unicast (`maximum-prefix` / `prefix-limit`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maximum_prefix: Option<crate::routing::BgpMaximumPrefix>,
    /// Whether RFC 7911 BGP Add-Path send capability is enabled for IPv6 unicast.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub add_path_send: bool,
    /// Whether RFC 7911 BGP Add-Path receive capability is enabled for IPv6 unicast.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub add_path_receive: bool,
    /// Whether `remove-private-as` is enabled for IPv6 unicast.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub remove_private_as: bool,
}

impl BgpIpv6Neighbor {
    /// Creates a newly activated IPv6 unicast neighbor for `peer_ip`.
    #[must_use]
    pub const fn new(peer_ip: Ipv6Addr) -> Self {
        Self {
            peer_ip,
            import_policy: None,
            export_policy: None,
            import_policy_chain: Vec::new(),
            export_policy_chain: Vec::new(),
            distribute_list_in: None,
            distribute_list_out: None,
            filter_list_in: None,
            filter_list_out: None,
            next_hop_self: false,
            route_reflector_client: false,
            send_community: false,
            send_extended_community: false,
            soft_reconfiguration_inbound: false,
            default_originate: false,
            default_originate_route_map: None,
            allowas_in: None,
            as_override: false,
            weight: None,
            maximum_prefix: None,
            add_path_send: false,
            add_path_receive: false,
            remove_private_as: false,
        }
    }

    /// Projects this IPv6 unicast neighbor's attributes into a unified [`crate::BgpAfPeerSettings`].
    #[must_use]
    pub fn af_settings(&self) -> crate::routing::BgpAfPeerSettings {
        crate::routing::BgpAfPeerSettings {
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

    /// Projects shared AF-level attributes from a unified [`crate::BgpNeighbor`] onto this
    /// IPv6 unicast activation entry when `nbr.peer_ip` is an IPv6 address.
    #[must_use]
    pub fn from_bgp_neighbor(nbr: &crate::routing::BgpNeighbor) -> Option<Self> {
        let std::net::IpAddr::V6(v6) = nbr.peer_ip else {
            return None;
        };
        Some(Self {
            peer_ip: v6,
            import_policy: nbr.import_policy.clone(),
            export_policy: nbr.export_policy.clone(),
            import_policy_chain: nbr.import_policy_chain.clone(),
            export_policy_chain: nbr.export_policy_chain.clone(),
            distribute_list_in: nbr.distribute_list_in.clone(),
            distribute_list_out: nbr.distribute_list_out.clone(),
            filter_list_in: nbr.filter_list_in.clone(),
            filter_list_out: nbr.filter_list_out.clone(),
            next_hop_self: nbr.next_hop_self,
            route_reflector_client: nbr.route_reflector_client,
            send_community: nbr.send_community,
            send_extended_community: nbr.send_extended_community,
            soft_reconfiguration_inbound: nbr.soft_reconfiguration_inbound,
            default_originate: nbr.default_originate,
            default_originate_route_map: nbr.default_originate_route_map.clone(),
            allowas_in: nbr.allowas_in,
            as_override: nbr.as_override,
            weight: nbr.weight,
            maximum_prefix: nbr.maximum_prefix,
            add_path_send: nbr.add_path_send,
            add_path_receive: nbr.add_path_receive,
            remove_private_as: nbr.remove_private_as,
        })
    }
}

/// MP-BGP `address-family ipv6 unicast` configuration attached to [`crate::BgpProcess`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BgpIpv6UnicastConfig {
    /// Explicitly advertised IPv6 `network` prefixes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub networks: Vec<Ipv6Prefix>,
    /// Peers activated under `address-family ipv6 unicast`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub activated_neighbors: Vec<BgpIpv6Neighbor>,
    /// Whether directly connected IPv6 routes are redistributed into MP-BGP IPv6 unicast.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub redistribute_connected: bool,
    /// Whether static IPv6 routes are redistributed into MP-BGP IPv6 unicast.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub redistribute_static: bool,
    /// Whether IS-IS IPv6 routes are redistributed into MP-BGP IPv6 unicast.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub redistribute_isis: bool,
    /// Optional policy applied when redistributing IS-IS IPv6 routes into MP-BGP IPv6 unicast.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redistribute_isis_policy: Option<String>,
}

impl BgpIpv6UnicastConfig {
    /// Returns `true` when no IPv6 unicast networks, activated neighbors, or redistributions exist.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.networks.is_empty()
            && self.activated_neighbors.is_empty()
            && !self.redistribute_connected
            && !self.redistribute_static
            && !self.redistribute_isis
            && self.redistribute_isis_policy.is_none()
    }

    /// Returns a reference to the activated neighbor entry for `peer_ip`, if present.
    #[must_use]
    pub fn neighbor(&self, peer_ip: Ipv6Addr) -> Option<&BgpIpv6Neighbor> {
        self.activated_neighbors
            .iter()
            .find(|nbr| nbr.peer_ip == peer_ip)
    }

    /// Returns a mutable reference to the activated neighbor entry for `peer_ip`,
    /// inserting a new [`BgpIpv6Neighbor`] if it is not yet activated.
    pub fn ensure_neighbor_mut(&mut self, peer_ip: Ipv6Addr) -> &mut BgpIpv6Neighbor {
        if let Some(pos) = self
            .activated_neighbors
            .iter()
            .position(|nbr| nbr.peer_ip == peer_ip)
        {
            return &mut self.activated_neighbors[pos];
        }
        self.activated_neighbors.push(BgpIpv6Neighbor::new(peer_ip));
        let last = self.activated_neighbors.len() - 1;
        &mut self.activated_neighbors[last]
    }
}
