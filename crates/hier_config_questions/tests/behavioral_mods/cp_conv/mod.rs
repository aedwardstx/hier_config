//! Vendor-neutral behavioral tests for Control Plane, Strict Convergence,
//! OSPF/IS-IS/EVPN/IPv6, EIGRP/RIP, VRF Leak, and RIB/FIB/RouteArena.

#![allow(
    clippy::too_many_lines,
    clippy::cognitive_complexity,
    clippy::similar_names,
    clippy::many_single_char_names,
    clippy::field_reassign_with_default,
    clippy::needless_update,
    clippy::assert_is_empty,
    clippy::cast_possible_truncation,
    clippy::decimal_bitwise_operands
)]

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use hier_config_control_plane::control_plane::BgpRoute;
use hier_config_control_plane::{
    eigrp_rip::append_eigrp_rib_routes, eigrp_rip::append_rip_rib_routes,
    eigrp_rip::compute_eigrp_adjacencies, eigrp_rip::compute_next_eigrp_tables,
    eigrp_rip::compute_next_rip_tables, eigrp_rip::compute_next_rip_tables_with_default_metric,
    eigrp_rip::eigrp_composite_metric, eigrp_rip::eigrp_k_values_compatible,
    eigrp_rip::rip_matching_interfaces, eigrp_rip::rip_redistribution_seed_hops,
};
use hier_config_control_plane::{
    ipv6_routing::append_bgp_v6_rib_routes, ipv6_routing::append_ospfv3_rib_routes,
    ipv6_routing::compute_next_bgp_v6_tables, ipv6_routing::compute_next_ospfv3_tables,
    ipv6_routing::compute_ospfv3_adjacencies, ipv6_routing::is_bgp_v6_neighbor_activated,
    ipv6_routing::is_ipv6_link_local, ipv6_routing::ospfv3_processes_in_vrf,
};
use hier_config_control_plane::{
    isis::compute_isis_adjacencies, isis::compute_isis_hold_time_secs,
    isis::evaluate_isis_bfd_compatibility, isis::resolve_isis_bfd_endpoint,
    isis::resolve_isis_interface_binding,
};
use hier_config_dataplane::Dataplane;
use hier_config_dataplane::evpn::{
    CompactEvpnTables, EvpnRib, elect_evpn_esi_designated_forwarders,
};
use hier_config_ir::isis::{
    IsisAddressFamily, IsisL2ToL1LeakPolicy, IsisRedistributeProtocol, IsisRedistributeRule,
    IsisSummaryAddress,
};
use hier_config_ir::vendor_ext::VendorExtension;
use hier_config_ir::{
    AclAction, BfdProfile, BfdTimers, BgpIpv6Neighbor, BgpIpv6UnicastConfig, BgpNeighbor,
    BgpOrigin, BgpProcess, EigrpKValues, EigrpNetwork, EigrpProcess, EvpnEsiConfig,
    InterfaceBfdConfig, IpPrefix, Ipv4Prefix, Ipv6Prefix, IsisInterfaceConfig, IsisLevel,
    IsisNetAddress, IsisNetworkType, IsisProcess, NeutralConfig, NeutralDeviceConfig,
    NeutralInterface, Ospfv3InterfaceConfig, Ospfv3Process, PrefixList, PrefixListEntry, RibGroup,
    RipProcess, RoutePolicy, RoutePolicyAction, RoutePolicyStatement, StaticRoute,
    StaticRouteNextHop, SwitchportMode, TrackKind, TrackObject, VrfConfig, VrfLeakConfig,
};
use hier_config_route_arena::vrf_leak::has_vrf_leaking;
use hier_config_route_arena::{
    fib::SharedFibCache, fib::VrfFib, fib::compile_device_fibs,
    fib::compile_device_fibs_from_packed_shared, fib::compile_device_fibs_shared,
    fib::compile_host_fibs, fib::compile_host_fibs_from_packed_shared,
    fib::compile_host_fibs_shared,
};
use hier_config_route_arena::{
    rib::TrackEvaluator, rib::VrfRib, rib::compute_device_ribs,
    rib::compute_device_ribs_with_tracks, rib::compute_host_ribs,
};
use hier_config_route_arena::{
    route_arena::BgpPathAttrs, route_arena::PackedBgpTable, route_arena::RouteArena,
    route_arena::SharedRibCache, route_arena::pack_community, route_arena::unpack_community,
};
use hier_config_topology::{
    HostEndpoint, Layer1Edge, Layer1Topology, NetworkSnapshot, NodeInterface,
};

fn v4p(s: &str) -> Ipv4Prefix {
    s.parse().expect("valid ipv4 prefix")
}

fn v6p(s: &str) -> Ipv6Prefix {
    s.parse().expect("valid ipv6 prefix")
}

fn ipp(s: &str) -> IpPrefix {
    s.parse().expect("valid ip prefix")
}

fn make_iface(
    name: &str,
    ipv4: Option<&str>,
    ipv6: Option<&str>,
    vrf: Option<&str>,
) -> NeutralInterface {
    let mut iface = NeutralInterface::new(name);
    if let Some(ip) = ipv4 {
        iface = iface.with_ipv4_address(v4p(ip));
    }
    if let Some(ip6) = ipv6 {
        iface = iface.with_ipv6_address(v6p(ip6));
    }
    if let Some(v) = vrf {
        iface = iface.with_vrf(v);
    }
    iface
}

fn make_l1_edge(n1: &str, i1: &str, n2: &str, i2: &str) -> Layer1Edge {
    Layer1Edge::new(NodeInterface::new(n1, i1), NodeInterface::new(n2, i2))
}

fn make_static(prefix: &str, next_hop: StaticRouteNextHop) -> StaticRoute {
    StaticRoute::new(ipp(prefix), next_hop)
}

mod batches_1_to_3;
mod control_plane_conv;
mod rounds_3_to_5;
