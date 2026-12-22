//! Safe-Rust forwarding-plane models (MPLS, `SRv6`, multicast, firewall zones,
//! NAT/object-groups, and core packet/trace types) for `hier_config`.

#![forbid(unsafe_code)]

pub(crate) use hier_config_control_plane::{control_plane, isis};
pub(crate) use hier_config_route_arena::{rib, route_arena};
pub(crate) use hier_config_symbolic::{acl, bdd, header_space, ip_family};

pub mod firewall;
pub mod mpls;
pub mod multicast;
pub mod nat;
pub mod srv6;
pub mod trace_types;

// Internal crate-local module aliases so moved submodules keep short paths.
pub(crate) use nat as nat_pbr;
pub(crate) use trace_types as linux_tc;
pub(crate) use trace_types as trace_extensions;

pub use firewall::{
    CbacSessionEntry, CompiledZonePolicy, FirewallSessionEntry, FirewallSessionTable,
    L7FlowContext, ZonePolicyDecision, ZonePolicyIndex, build_return_flow,
    compile_zone_policy_to_bdds, compile_zone_policy_to_bdds_with_resolutions,
    evaluate_zone_pair_full_with_index, evaluate_zone_pair_full_with_meta,
    evaluate_zone_pair_with_context, evaluate_zone_transition,
    evaluate_zone_transition_with_context, interface_security_zone, resolve_local_accept_zone,
    zone_policy_line_reachability, zone_policy_line_reachability_with_resolutions,
    zone_rule_matches_flow, zone_rule_matches_flow_with_context,
};
pub use mpls::{
    BierBiftEntry, BierBitString, BierBslMismatch, BierCollision, BierDataplane, CspfFailureReason,
    CspfHop, CspfPath, CspfRequest, ElectedFad, FlexAlgoNextHop, FlexAlgoSpfEntry, FlexAlgoTables,
    FrRerouteEntry, FtnEntry, LdpBlackhole, LdpSession, LfibEntry, MPLS_EXPLICIT_NULL_V4,
    MPLS_EXPLICIT_NULL_V6, MPLS_IMPLICIT_NULL, MldpTree, MlfibEntry, MplsDataplane, MplsFtn,
    MplsLabelEntry, MplsLfib, MplsMulticastDataplane, MplsMulticastLabelAction,
    MplsMulticastProtocol, MplsProtocol, MplsReplicationBranch, NhlfeAction, PrefixSidRecord,
    ResolvedAdjSid, ResolvedTeTunnel, RsvpP2mpResolvedTree, SrDomainIndex, TeTunnelStatus, TedLink,
    TiLfaProtectionType, TiLfaSid, TrafficEngineeringDb, compute_bier_dataplane,
    compute_mpls_dataplane, compute_mpls_multicast, solve_cspf,
};
pub use multicast::{
    EvpnSmetComparison, IncomingSource, MbgpRoute, MfibEntry, MsdpSaEntry, MulticastDataplane,
    MulticastDisposition, MulticastPhase, MulticastStats, MvpnDataplane, MvpnRoute, MvpnRouteType,
    OutgoingTarget, PmsiBinding, PmsiTunnelAttribute, ReplicationDag, ReplicationHop,
    ResolvedRpMapping, RpOrigin, RpfCandidate, RpfOutcome, RpfSource, UmhElectionRecord,
    compute_multicast_dataplane, converge_mbgp_safi2, converge_mvpn_and_evpn_smet,
    converge_rp_and_msdp, iface_blocks_multicast, is_group_in_ssm_range, resolve_rp_for_group,
    resolve_rpf, rfc5059_bsr_hash, snapshot_has_multicast, synthesize_mfibs, trace_multicast,
};
pub use nat::{
    NatTransformResult, SymbolicNatMatch, apply_concrete_nat, expand_ipv6_object_groups,
    expand_ipv6_object_groups_cow, expand_ipv6_object_groups_with_resolutions,
    expand_object_groups, expand_object_groups_cow, expand_object_groups_with_resolutions,
    partition_symbolic_nat, resolve_network_object_group,
    resolve_network_object_group_v4_with_resolutions,
    resolve_network_object_group_v6_with_resolutions,
    resolve_network_object_group_with_resolutions, resolve_service_object_group,
    symbolic_preimage_ipv4, symbolic_preimage_ipv6, symbolic_rewrite_ipv4, symbolic_rewrite_ipv6,
};
pub use srv6::{
    Srv6Dataplane, Srv6HeadendEntry, Srv6LocalSidEntry, Srv6LocalSidTable, Srv6LocatorRoute,
    Srv6ResolvedPolicy, Srv6TiLfaBackup, compute_srv6_dataplane, pack_usid_carriers, shift_usid_da,
    snapshot_has_srv6,
};
pub use trace_types::{
    BidirectionalTraceResult, DEFAULT_PACKET_TTL, FailureMask, FlowDisposition, L7AssumptionMode,
    LinuxPolicyDecision, MAX_TRACEROUTE_HOPS, Nat64SessionEntry, PacketMeta, ReturnSessionOutcome,
    ReturnSessionStatus, StartLocation, TcFilterOutcome, TcQosClassification, Trace, TraceHop,
    TraceHopStep, UrpfConfig, UrpfMode, canonical_linux_table, classify_tc_qos, eval_linux_mangle,
    eval_tc_filters, firewall_nodes_share_state, tc_match_flow,
};
