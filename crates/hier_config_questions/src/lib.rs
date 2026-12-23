//! Batfish-analogous network verification questions, deterministic tabular
//! `AnswerTable` outputs, and composable `Assertion` evaluators for
//! `hier_config`.

#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::assert_is_empty))]

pub(crate) use hier_config_auditors::{resiliency_security, site_symmetry};
#[cfg(test)]
pub(crate) use hier_config_questions_core::test_support;
pub(crate) use hier_config_questions_core::{
    answer, assertions, batfish_questions, cache, citations, discovery, dsl, eigrp_rip,
    index_sidecar, questions, sandbox, skeleton, unknowns,
};

pub mod analysis_questions;
pub mod audit;
pub mod evpn;
pub mod firewall;
pub mod introspection_questions;
pub mod isis;
pub mod lazy_snapshot;
pub mod linux_tc;
pub mod load_balancer;
pub mod management_questions;
pub mod minesweeper;
pub mod mpls_questions;
pub mod multicast_questions;
pub mod nat;
pub mod network;
pub mod nfv_sdwan;
pub mod pbr;
pub mod policy_path;
pub mod routing_sessions;
pub mod srv6_questions;
pub mod stp;
pub mod vrrp_and_compat_questions;

pub use analysis_questions::{
    BidirectionalReachabilityQuestion, CompareFiltersQuestion, DestinationReachabilityQuestion,
    DetectLoopsQuestion, FilterTableQuestion, FindMatchingFilterLinesQuestion,
    LoopbackMultipathConsistencyQuestion, MultipathConsistencyQuestion, PrefixTracerQuestion,
    SubnetMultipathConsistencyQuestion, TableFilterOp, TablePredicate,
};
pub use audit::{
    AdjacencyProtocol, AuditFinding, AuditReport, EndpointSelector, NetworkAssertion,
    NetworkAuditSuite,
};
pub use evpn::{
    EvpnRibQuestion, IpsecEdgesQuestion, MlagPropertiesQuestion, VrrpHsrpPropertiesQuestion,
    VxlanEdgesQuestion, VxlanVniPropertiesQuestion,
};
pub use firewall::{ZonePoliciesQuestion, assert_stateful_bidirectional_reachability};
pub use introspection_questions::{
    A10VirtualServerConfigurationQuestion, AaaAuthenticationLoginQuestion,
    BgpPeerConfigurationQuestion, BgpProcessConfigurationQuestion, BgpSessionStatusQuestion,
    CompareSameNameQuestion, DefinedStructuresQuestion, EvpnL3VniPropertiesQuestion,
    F5BigipVipConfigurationQuestion, FileParseStatusQuestion, InitIssuesQuestion,
    InterfaceMtuQuestion, IpsecSessionStatusQuestion, MtuComparator, NamedStructuresQuestion,
    NodePropertiesQuestion, OspfAreaConfigurationQuestion, OspfInterfaceConfigurationQuestion,
    OspfProcessConfigurationQuestion, OutliersQuestion, ParseWarningQuestion,
    ReferencedStructuresQuestion, SnmpCommunityClientsQuestion, SwitchedVlanPropertiesQuestion,
    UserProvidedLayer1EdgesQuestion, ViConversionStatusQuestion, ViConversionWarningQuestion,
};
pub use isis::{
    IsisEdgesQuestion, IsisProcessConfigQuestion, IsisSessionCompatibilityQuestion,
    IsisSessionStatus,
};
pub use lazy_snapshot::{LazySnapshot, LazySnapshotStats, TraceReport, detect_platform_from_text};
pub use linux_tc::{LinuxTcQosQuestion, assert_qos_class};
pub use load_balancer::{VirtualServersQuestion, assert_vip_reaches_backends};
pub use management_questions::{
    ManagementPostureQuestion, TelemetryAndFlowQuestion, VendorExtensionsQuestion,
};
pub use minesweeper::{
    ComparePeerGroupPoliciesQuestion, CompareRoutePoliciesQuestion, SearchRoutePoliciesQuestion,
    assert_route_policies_equivalent, assert_route_policy_never_permits,
};
pub use mpls_questions::{MplsLfibQuestion, MplsTeTunnelsQuestion, TiLfaBackupsQuestion};
pub use multicast_questions::{
    EvpnMulticastSmetQuestion, MulticastRpStatusQuestion, MulticastRpfAuditQuestion,
    MulticastTreeQuestion, MvpnPmsiStatusQuestion,
};
pub use nat::NatRulesQuestion;
pub use network::{
    DeviceHandle, FlowChangeRecord, HygieneApi, Network, NodeSelector, NodeTarget, Packet,
    ReachabilityDiff, RoutingApi, SecurityApi, StagedNetwork, TopologyApi, Traffic, TryIntoIp,
};
pub use nfv_sdwan::{NfvChainsQuestion, SdWanPathsQuestion, assert_traffic_traverses_nfv};
pub use pbr::PbrPoliciesQuestion;
pub use policy_path::{
    PolicyFlowTuple, PolicyHopAction, PolicyPathHop, PolicyPathQuestion, PolicyPathReport,
    PolicyTracePath,
};
pub use routing_sessions::{
    AdjacencyObstructionsQuestion, BgpSessionCompatibilityQuestion, BgpSessionStatus,
    OspfSessionCompatibilityQuestion, OspfSessionStatus,
};
pub use srv6_questions::{
    Srv6LocatorsQuestion, Srv6SidTableQuestion, Srv6TePoliciesQuestion, Srv6TiLfaBackupsQuestion,
};
pub use stp::{StpTopologyQuestion, assert_stp_port_state, assert_stp_root_bridge};
pub use vrrp_and_compat_questions::{
    BgpEdgesQuestion, Layer3EdgesQuestion, OspfEdgesQuestion, TransferBddValidationQuestion,
    ViModelQuestion, VrrpPropertiesQuestion,
};
