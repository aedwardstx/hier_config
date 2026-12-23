//! Vendor-neutral intermediate representation (IR) and residual tree envelope
//! for `hier_config`.
//!
//! This crate pairs a strongly typed [`NeutralConfig`] model with a
//! [`ResidualConfig`] backed by [`hier_config_core::Tree`] so same-vendor
//! round-trips (`Platform X -> NeutralDeviceConfig -> Platform X`) preserve
//! unmodeled vendor commands losslessly while cross-vendor rendering fails
//! closed by default under [`RenderMode::Strict`].

#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::assert_is_empty))]

#[macro_use]
mod macros;

pub mod bfd;
pub mod canonical_acl;
pub mod catalog;
pub mod codec;
pub mod device;
pub mod eigrp_rip;
pub mod evpn;
pub mod firewall;
pub mod interface;
pub mod ipv6_routing;
pub mod isis;
pub mod json_schema;
pub mod linux_tc;
pub mod load_balancer;
pub mod management;
pub mod merge;
pub mod mpls;
pub mod mtu;
pub mod multicast;
pub mod nac;
pub mod nfv_sdwan;
pub mod overlays;
pub mod policy_fwd;
pub mod primitives;
pub mod qos;
pub mod residual;
pub mod routing;
pub mod schema;
pub mod secret;
pub mod security;
pub mod semantic_diff;
pub mod services;
pub mod srv6;
pub mod stp;
pub mod structure_graph;
pub mod switching;
pub mod system;
pub mod validate;
pub mod vendor_ext;
pub mod vlan_set;
pub mod vrf_leak;

pub use bfd::{
    BfdCompatibilityError, BfdNegotiatedSession, BfdProfile, BfdProtocolBinding, BfdTimers,
    InterfaceBfdConfig, negotiate_bfd_session, resolve_bfd_timers,
};
pub use canonical_acl::{
    AclLineMeta, AclStore, CanonicalIpv4Acl, CanonicalIpv6Acl, PackedIpv4AclLine,
    PackedIpv6AclLine, SoaIpv4AclMatcher,
};
pub use catalog::{
    CatalogMap, CatalogMapIter, CatalogMapKeys, CatalogMapValues, SharedStr, SharedStrSet,
    SharedStrSetIter,
};
pub use codec::{
    LowerError, LoweringMode, LoweringOptions, MAX_ERROR_SAMPLE_LINEAGES, PlatformCodec,
    RenderError, RenderMode, RenderOutput, lower_tree_model_only_ref_with_codec,
    lower_tree_model_only_ref_with_codec_opts, lower_tree_model_only_with_codec,
    lower_tree_model_only_with_codec_opts, lower_tree_with_codec, lower_tree_with_codec_opts,
    render_tree_with_codec,
};
pub use device::{ConfigCitation, DeviceConfig, NeutralDeviceConfig, SourceProvenance};
pub use eigrp_rip::{
    DEFAULT_EIGRP_BANDWIDTH_KBPS, DEFAULT_EIGRP_DELAY_TENS_USEC, DEFAULT_EIGRP_EXTERNAL_AD,
    DEFAULT_EIGRP_INTERNAL_AD, DEFAULT_EIGRP_LOAD, DEFAULT_EIGRP_MTU, DEFAULT_EIGRP_RELIABILITY,
    DEFAULT_RIP_ADMIN_DISTANCE, DEFAULT_RIP_VERSION, EigrpInterfaceConfig, EigrpKValues,
    EigrpNetwork, EigrpProcess, EigrpRedistributeEntry, EigrpSeedMetric, RipProcess,
    ipv4_prefix_contains,
};
pub use evpn::{
    DEFAULT_FHRP_PRIORITY, DEFAULT_VXLAN_UDP_PORT, EvpnType2Route, EvpnType3Route, EvpnType5Route,
    FhrpProtocol, FirstHopRedundancyGroup, MlagDomain, TunnelConfig, TunnelMode, VlanRewrite,
    VxlanVniConfig,
};
pub use firewall::{
    CbacInspectGroup, FilterInterfaceMatch, FirewallSessionConfig, InterfaceFilterContext,
    IsdbServiceEndpoint, RuntimeResolutions, SecurityZone, WebfilterProfile, WebfilterUrlAction,
    WebfilterUrlEntry, WebfilterUrlMatchType, ZonePolicyRule, ZonePolicyRuleExtras,
    resolve_firewall_application,
};
pub use interface::{
    EvpnEsiConfig, InterfaceConfig, InterfaceProtocols, InterfaceSecurityConfig,
    Layer3InterfaceConfig, NeutralInterface, StaticArpEntry, SwitchportConfig, SwitchportMode,
    UrpfMode,
};
pub use ipv6_routing::{
    BgpIpv6Neighbor, BgpIpv6UnicastConfig, Ospfv3AddressFamily, Ospfv3InterfaceConfig,
    Ospfv3Process,
};
pub use isis::{
    DEFAULT_ISIS_METRIC, IsisFlexAlgo, IsisInterfaceConfig, IsisLevel, IsisNetAddress,
    IsisNetworkType, IsisProcess, SrPrefixSid,
};
pub use json_schema::NEUTRAL_CONFIG_SCHEMA_V1;
pub use linux_tc::{
    LinuxMangleRule, LinuxPolicyRule, LinuxRuleAction, LinuxTrafficControl, TcAction, TcClass,
    TcDirection, TcFilter, TcMatch, TcQdisc, TcQdiscKind,
};
pub use load_balancer::{LbAlgorithm, LoadBalancerPool, PoolMember, SnatMode, VirtualServer};
pub use management::{
    AaaGroupMember, AaaGroupProtocol, AaaLoginMethodList, AaaManagementConfig, AaaMethodList,
    AaaServerGroup, AccessServicesConfig, ControlPlanePolicingConfig, DnsServerEntry,
    FlowExportProtocol, FlowExporterConfig, LineAccessConfig, LocalUser, ManagementApiConfig,
    ManagementApiKind, ManagementConfig, NtpServerEntry, ObservabilityConfig, PkiConfig,
    PkiTrustpoint, SnmpCommunity, SnmpConfig, SnmpTrapHost, SnmpV3Group, SnmpV3SecurityLevel,
    SnmpV3User, SnmpV3View, SshServiceConfig, SyslogTarget, SystemIdentityConfig,
    TelemetryDestinationGroup, TelemetrySensorGroup, TelemetrySubscription, TimeAndNamingConfig,
    TlsSslProfile,
};
pub use merge::{ListMergePolicy, MergeOptions};
pub use mpls::{
    DEFAULT_DYNAMIC_LABEL_END, DEFAULT_DYNAMIC_LABEL_START, DEFAULT_MAXIMUM_SID_DEPTH,
    DEFAULT_SRGB_END, DEFAULT_SRGB_START, DEFAULT_SRLB_END, DEFAULT_SRLB_START, ExplicitPath,
    ExplicitPathHop, LabelBlock, LdpConfig, MPLS_LABEL_IMPLICIT_NULL,
    MPLS_LABEL_IPV4_EXPLICIT_NULL, MPLS_LABEL_IPV6_EXPLICIT_NULL, MplsConfig, MplsInterfaceConfig,
    RsvpPathOption, RsvpTeTunnel, SrAdjSid, SrCandidatePath, SrCandidatePathKind,
    SrExplicitSegment, SrOdnTemplate, SrTePolicy, StaticMplsLsp, TeMetricType, TiLfaConfig,
    TiLfaTiebreaker, TiLfaTiebreakerKind,
};
pub use mtu::{
    DEFAULT_ETHERNET_IP_MTU, DEFAULT_GRE_IPV4_MTU, DEFAULT_IPSEC_TUNNEL_MTU, DEFAULT_LOOPBACK_MTU,
    DEFAULT_PROCURVE_JUMBO_MTU, EffectiveMtu, MtuSource, effective_mtu,
    effective_mtu_for_device_with_default, effective_mtu_with_ext,
};
pub use multicast::{
    BierEncap, BierSubDomainConfig, BierUnderlay, BitStringLength, BsrCandidate,
    DEFAULT_BSR_HASH_MASK_LEN_V4, DEFAULT_BSR_PRIORITY, DEFAULT_IPV4_SSM_RANGE,
    DEFAULT_IPV6_SSM_RANGE, DEFAULT_MULTICAST_TTL_THRESHOLD, DEFAULT_PIM_DR_PRIORITY,
    DEFAULT_PIM_HELLO_INTERVAL_SECS, DEFAULT_RP_CANDIDATE_PRIORITY, EvpnMulticastConfig,
    IgmpSnoopingVlanConfig, IgmpSsmMap, InterfaceMulticastConfig, IrLabelMode, MbgpConfig,
    MbgpNeighbor, MplsMulticastConfig, MsdpPeer, MsdpVrfConfig, MulticastActiveSource,
    MulticastConfig, MulticastEcmpMode, MulticastGroupJoin, MvpnBgpConfig, MvpnBgpNeighbor,
    MvpnSignalingMode, MvpnVrfConfig, PimMode, PmsiTunnelSpec, RpCandidate, RpDiscoveryConfig,
    RpfLookupMode, RsvpP2mpTunnel, SPmsiPolicySpec, SptThreshold, SrReplicationBranch,
    SrReplicationNode, SrTreePolicy, StaticMroute, StaticRpEntry, UmhSelection, VrfMulticastConfig,
    extract_ipv6_embedded_rp, is_multicast_ip,
};
pub use nac::{NacPortControl, NacUserRole, SwitchportNacPolicy};
pub use nfv_sdwan::{
    LinkSlaMetrics, SdWanOverlayConfig, SdWanPathPolicy, SdWanSlaClass, SdWanTopologyMode,
    TransparentBridgeChain,
};
pub use overlays::OverlayTeConfig;
pub use policy_fwd::{
    NatDirection, NatKind, NatPool, NatRule, NetworkObjectGroup, NetworkObjectGroupExtra,
    NetworkObjectGroupPrefixesIter, PbrEntry, PbrNextHop, PbrPolicy, ServiceObjectEntry,
    ServiceObjectGroup,
};
pub use primitives::{
    IpPrefix, IpProtocol, Ipv4Prefix, Ipv6Prefix, KeyedEntity, PortRange, PortRangeError,
    PrefixError, TcpFlags, TtlMatch, deserialize_keyed_btree_map, deserialize_keyed_catalog_map,
    format_dscp_value, format_junos_dscp_value, parse_dscp_value,
};
pub use qos::{
    QosClassMap, QosClassMatchClause, QosClassMatchMode, QosMatchCriterion, QosPolicyClass,
    QosPolicyMap,
};
pub use residual::{ConsumedNodes, DefinitionProvenance, ResidualConfig};
pub use routing::{
    AUTO_AS_PLACEHOLDER, AsExpr, AsPathAccessList, AsPathAccessListEntry, BgpAfPeerSettings,
    BgpAggregate, BgpAggregator, BgpDynamicPeerRange, BgpInterfaceNeighbor, BgpMaximumPrefix,
    BgpNeighbor, BgpOrigin, BgpPeerGroup, BgpProcess, BgpSessionContext, CommunityList,
    CommunityListEntry, DEFAULT_FALLBACK_LOCAL_AS, DEFAULT_FALLBACK_REMOTE_AS, MetricOp, OspfArea,
    OspfNetwork, OspfProcess, PolicyCatalog, PolicyEvalEnv, PolicyStatementOverride,
    PolicyVendorSemantics, RouteExistenceCondition, RouteMetricMatch, RoutePolicyContext,
    RoutePolicyDirection, RouteSourceProtocol, RouterIdSelectionOrder, RoutingConfig, TrackKind,
    TrackObject, acl_matches_route_prefix, communities_equivalent, empty_satisfied_conditions,
    evaluate_policy_chain, evaluate_policy_chain_with_default, evaluate_policy_chain_with_env,
    evaluate_policy_chain_with_interface, evaluate_route_policy, evaluate_route_policy_full,
    evaluate_route_policy_full_with_all_acls, evaluate_route_policy_full_with_default,
    evaluate_route_policy_full_with_interface, evaluate_route_policy_with_acls,
    evaluate_route_policy_with_all_acls, evaluate_route_policy_with_env,
    expand_community_list_literals, format_as_path, format_ospf_area_dotted,
    ipv6_acl_matches_route_prefix, is_extended_community, is_private_as, matches_as_path_regex,
    parse_ospf_area, prefix_list_matches, route_communities_contain_equiv,
    route_protocol_token_matches, well_known_community_numeric,
};
pub use schema::{
    AclAction, AclEntry, AclLine, DEFAULT_VRF, DhcpHelperAddress, InterfaceServicesConfig,
    IpAccessList, Ipv6AccessList, Ipv6AclLine, NeutralConfig, NeutralVlan, NeutralVrf, PrefixList,
    PrefixListEntry, RoutePolicy, RoutePolicyAction, RoutePolicyStatement, StaticRoute,
    StaticRouteNextHop, StructureId, StructureKind, StructureRef, TermFlow, VlanDhcpSecurityGroup,
    VlanExtensions, VrfConfig, effective_interface_bandwidth_kbps,
    effective_interface_bandwidth_kbps_with_ext,
};
pub use secret::{
    REDACTION_PLACEHOLDER, SecretValue, redact_lineage, redact_secret_line, serialize_with_secrets,
};
pub use security::SecurityConfig;
pub use semantic_diff::{ChangeKind, SemanticDiff, SemanticDiffEntry};
pub use services::ServiceConfig;
pub use srv6::{
    Srv6Behavior, Srv6BgpAllocMode, Srv6CandidatePath, Srv6CandidatePathKind, Srv6Config,
    Srv6Locator, Srv6OdnTemplate, Srv6SidFormat, Srv6StaticSid, Srv6TePolicy,
};
pub use stp::{
    DEFAULT_STP_BRIDGE_PRIORITY, DEFAULT_STP_PORT_COST, DEFAULT_STP_PORT_PRIORITY, DeviceRole,
    StpConfig, StpInterfaceConfig, StpMode,
};
pub use structure_graph::StructureGraph;
pub use switching::{LldpConfig, SwitchingConfig};
pub use system::SystemIdentity;
pub use validate::{DiagnosticSeverity, IrDiagnostic};
pub use vendor_ext::{
    FabricRedundancyMode, PlatformExtensionData, TelemetryAgentPosture, VendorExtDisposition,
    VendorExtRow, VendorExtension, VtpMode,
};
pub use vlan_set::{VlanSet, VlanSetIter};
pub use vrf_leak::{
    CrossVrfRouteProvenance, DEFAULT_OSPF_ADMIN_DISTANCE, DEFAULT_OSPF_HELLO_INTERVAL_SECS,
    DEFAULT_OSPF_NBMA_HELLO_INTERVAL_SECS, DEFAULT_OSPF_PRIORITY, OspfAdvancedConfig, OspfAreaType,
    OspfDefaultOriginate, OspfExternalMetricType, OspfNetworkType, OspfRedistributePolicy,
    OspfRedistributeSource, RibGroup, VrfLeakConfig, VrfLeakMechanism, infer_ospf_router_id,
    infer_ospf_router_id_for_process, is_loopback_interface_name, ospf_advanced_key,
};
