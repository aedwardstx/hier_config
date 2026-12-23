//! Safe-Rust route arena, interner, RIB/FIB compilation, compiled BGP policy,
//! BMP store, VPN route tables, and VRF route leaking primitives for `hier_config`.

#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::assert_is_empty))]

pub(crate) use hier_config_symbolic::{bdd, header_space, ip_family};

pub mod bgp_route;
pub mod bmp_store;
pub mod compiled_policy;
pub mod fib;
pub mod interner;
pub mod parallel;
pub mod rib;
pub mod route_arena;
pub mod vpn_route;
pub mod vrf_leak;

pub use bgp_route::{BgpRoute, DEFAULT_BGP_LOCAL_PREFERENCE, LOCAL_BGP_WEIGHT};
pub use bmp_store::{
    BmpDiscrepancy, BmpDiscrepancyKind, BmpFeedIngestor, BmpOracleDiff, BmpStoreConfig,
    BmpStoreError, DataplaneMemoryStats, FactoredIndexMemoryStats,
};
pub use fib::{
    CompactBoundAction, FibAction, FibDeviceBinding, RelativeFibAction, RelativeVrfFib,
    SharedFibCache, SharedFibTrie, VrfFib, compile_device_fibs,
    compile_device_fibs_from_packed_shared, compile_device_fibs_shared, compile_host_fibs,
    compile_host_fibs_from_packed_shared, compile_host_fibs_shared,
};
pub use interner::{DataplaneInterner, GlobalIfaceId, GlobalVrfId, NodeId};
pub use parallel::{parallel_chunk_flat_map, parallel_worker_count, set_test_parallel_threshold};
pub use rib::{
    CONNECTED_ADMIN_DISTANCE, DEFAULT_STATIC_ADMIN_DISTANCE, EBGP_ADMIN_DISTANCE,
    EIGRP_EXTERNAL_AD, EIGRP_INTERNAL_AD, EVPN_ADMIN_DISTANCE, IBGP_ADMIN_DISTANCE,
    ISIS_ADMIN_DISTANCE, MAX_RECURSION_DEPTH, OSPF_ADMIN_DISTANCE, RIP_AD, ResolvedNextHop,
    RibNextHop, RibRoute, RouteProtocol, TrackEvaluator, VrfRib, canonical_prefix,
    compute_device_ribs, compute_device_ribs_with_tracks, compute_host_ribs, eval_model_policy,
    prefix_contains,
};
pub use route_arena::{
    BgpPathAttrArena, BgpPathAttrs, CompactNextHop, ExtCommunityId, IfaceOrdinal, NeighborSlot,
    NextHopGroupArena, NextHopGroupId, PackedBgpEntry, PackedBgpTable, PackedRibEntry,
    PackedVrfRib, PathAttrId, PrefixArena, PrefixId, RouteArena, SharedRibCache, VrfId,
    pack_community, unpack_community,
};
pub use vpn_route::{PackedVpnBgpEntry, PackedVpnTable, RouteDistinguisher, RouteTarget};
pub use vrf_leak::has_vrf_leaking;
