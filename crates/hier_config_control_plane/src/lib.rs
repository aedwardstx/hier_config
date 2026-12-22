//! Safe-Rust control-plane convergence, route arena, RIB/FIB compilation, and
//! IGP/BGP/EVPN protocol engines for `hier_config`.

#![forbid(unsafe_code)]

pub(crate) use hier_config_symbolic::dense_bitset;

pub(crate) use hier_config_route_arena::{
    DataplaneInterner, GlobalVrfId, NodeId, bgp_route, compiled_policy, parallel_chunk_flat_map,
    parallel_worker_count, rib, route_arena, vrf_leak,
};

pub mod control_plane;
pub mod eigrp_rip;
pub mod evpn;
pub mod ipv6_routing;
pub mod isis;
pub mod ospf_advanced;

pub use control_plane::{
    BgpRoute, DEFAULT_BGP_LOCAL_PREFERENCE, DataplaneReport, EpochCycleReport, LOCAL_BGP_WEIGHT,
    MAX_CONTROL_PLANE_ITERATIONS, effective_bgp_router_id, resolve_local_bgp_ip,
};
pub use eigrp_rip::{
    EigrpAdjacency, EigrpRouteEntry, EigrpTables, RIP_INFINITY, RIP_MAX_HOPS, RipRouteEntry,
    RipTables, compute_eigrp_adjacencies, eigrp_composite_metric,
};
pub use evpn::{
    CompactEvpnRib, CompactEvpnTables, EvpnEsiDesignatedForwarder, EvpnRib, EvpnTables,
    elect_evpn_esi_designated_forwarders,
};
pub use ipv6_routing::{
    BgpV6Route, BgpV6Tables, OSPFV3_DEFAULT_REDISTRIBUTE_METRIC, Ospfv3Adjacency, Ospfv3RouteEntry,
    Ospfv3Tables, compute_ospfv3_adjacencies, is_ipv6_link_local,
};
pub use isis::{
    DEFAULT_ISIS_PRIORITY, IsisAdjacency, IsisInterfaceBinding, compute_isis_adjacencies,
    compute_isis_hold_time_secs, effective_isis_priority, evaluate_isis_bfd_compatibility,
    resolve_isis_bfd_endpoint, resolve_isis_interface_binding,
};
pub use ospf_advanced::{
    OSPF_DEFAULT_ORIGINATE_METRIC, OSPF_DEFAULT_REDISTRIBUTE_METRIC, OSPF_MAX_METRIC_COST,
};
