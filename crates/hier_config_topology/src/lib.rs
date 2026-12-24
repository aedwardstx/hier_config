//! Multi-device Layer 1, Layer 2, and Layer 3 network topology synthesis for
//! `hier_config`.
//!
//! This crate assembles vendor-neutral device configurations
//! ([`hier_config_ir::NeutralDeviceConfig`]), end-host definitions
//! ([`HostEndpoint`]), and optional explicit physical wiring
//! ([`Layer1Topology`]) into an immutable [`NetworkSnapshot`], then derives:
//!
//! 1. **Layer 1 (`layer1`)**: Active physical edges filtered by administrative
//!    status (`enabled`) on both endpoints.
//! 2. **Layer 2 (`layer2`)**: LAG/Port-Channel member collapse, access/trunk
//!    802.1Q VLAN intersection, SVI (`Vlan<N>` / `irb.<N>`) attachment, and
//!    connected broadcast domains.
//! 3. **Layer 3 (`layer3`)**: IPv4/IPv6 subnet and RFC 3021 `/31` / RFC 6164
//!    `/127` point-to-point adjacencies with strict VRF isolation and `/32` /
//!    `/128` loopback exclusion, scoped by L1/L2 reachability when explicit L1
//!    edges are supplied or inferred globally across shared subnets otherwise.

#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::assert_is_empty))]

pub mod acl_intern;
pub mod advanced;
pub mod fact_bundle;
pub mod fork;
pub mod isp;
pub mod layer1;
pub mod layer2;
pub mod layer3;
pub mod nfv_sdwan;
pub mod snapshot;
pub mod stp;

pub use acl_intern::{AclMemoryStats, FleetPolicyStats, FleetPolicyStore, SnapshotAclCache};
pub use advanced::{
    FhrpActiveOwner, FhrpSplitBrainRecord, IpOwners, MlagPeerPair, TunnelEdge, VxlanEdge,
    failed_ipsec_tunnel_interfaces, is_ipsec_tunnel_operationally_up,
    is_underlay_ip_reachable_fast, match_vlan_rewrite_pairs, parse_scoped_endpoint,
    resolve_fhrp_active_owners, resolve_fhrp_active_owners_with_checks,
    resolve_tunnel_underlay_vrf, resolve_vtep_ip, synthesize_mlag_pairs, synthesize_tunnel_edges,
    synthesize_tunnel_edges_with_reachability, synthesize_tunnel_l3_edges, synthesize_vxlan_edges,
};
pub use fact_bundle::{
    ArpEntry, DeviceFactBundle, EndpointLocation, FactBundleReport, InterfaceOperStatus,
    LldpNeighborEntry, MacTableEntry, OperationalFactBundle, canonicalize_mac_address,
};
pub use fork::{ForkDeactivations, SnapshotFork, SnapshotForkError, merge_snapshots};
pub use hier_config_ir::{
    DEFAULT_ETHERNET_IP_MTU, DEFAULT_GRE_IPV4_MTU, DEFAULT_IPSEC_TUNNEL_MTU, DEFAULT_LOOPBACK_MTU,
    DEFAULT_PROCURVE_JUMBO_MTU, EffectiveMtu, MtuSource, effective_mtu,
    effective_mtu_for_device_with_default, effective_mtu_with_ext,
};
pub use isp::{
    BgpPeerInfo, BorderInterfaceInfo, IspAnnouncement, IspAttachment, IspConfiguration, IspFilter,
    IspModelingSummary, IspNodeInfo, IspPeerEndpoint, IspPeeringInfo, NodeInterfacePair,
    apply_isp_configuration, apply_isp_configuration_json,
};
pub use layer1::{Layer1Edge, Layer1Topology, canonicalize_interface_name};
pub use layer2::{
    BroadcastDomainBoundary, EffectiveSwitchportSettings, Layer2Edge, Layer2Node, Layer2Topology,
    effective_switchport_settings, is_l3_boundary_interface, is_svi_operationally_up,
};
pub use layer3::{
    Layer3Edge, Layer3MtuMismatch, Layer3Topology, deterministic_link_local_ipv6,
    resolve_l3_endpoint_mtu,
};
pub use nfv_sdwan::{
    InlineNfvHop, MAX_INLINE_NFV_CHAIN_DEPTH, SdWanOverlayEdge, synthesize_sdwan_overlay_edges,
    synthesize_transparent_nfv_l3_edges,
};
pub use snapshot::{
    DeviceModelingCoverage, DeviceSource, ExternalBgpAnnouncement, HostEndpoint,
    InterfaceDependency, InterfaceDependencyType, IsdbServiceEndpoint, ModelingCoverageSummary,
    NetworkSnapshot, NodeInterface, RuntimeResolutions, SnapshotFileParseStatus,
    SynthesizedTopology,
};
pub use stp::{StpPortRole, StpPortState, StpTopology, StpVlanTopology};
