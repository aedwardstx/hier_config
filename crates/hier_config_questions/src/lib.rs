//! Batfish-analogous network verification questions, deterministic tabular
//! [`AnswerTable`] outputs, and composable [`Assertion`] evaluators for
//! `hier_config`.

#![forbid(unsafe_code)]

#[macro_use]
mod dsl;
#[cfg(test)]
mod test_support;

pub mod analysis_questions;
pub mod answer;
pub mod assertions;
pub mod audit;
pub mod batfish_questions;
pub mod eigrp_rip;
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
pub mod policy_path;
pub mod questions;
pub mod resiliency_security;
pub mod routing_sessions;
pub mod site_symmetry;
pub mod specifiers;
pub mod srv6_questions;
pub mod stp;
pub mod unknowns;
pub mod vrrp_and_compat_questions;

pub use analysis_questions::{
    BidirectionalReachabilityQuestion, CompareFiltersQuestion, DestinationReachabilityQuestion,
    DetectLoopsQuestion, FilterTableQuestion, FindMatchingFilterLinesQuestion,
    LoopbackMultipathConsistencyQuestion, MultipathConsistencyQuestion, PrefixTracerQuestion,
    SubnetMultipathConsistencyQuestion, TableFilterOp, TablePredicate,
};
pub use answer::{AnswerColumn, AnswerColumnType, AnswerRow, AnswerTable, AnswerValue};
pub use assertions::{
    Assertion, AssertionResult, assert_all_flows_accepted, assert_disposition_equals,
    assert_no_flows_accepted, assert_no_shadowed_filter_lines, assert_row_count,
    assert_zero_undefined_references,
};
pub use audit::{
    AdjacencyProtocol, AuditFinding, AuditReport, EndpointSelector, NetworkAssertion,
    NetworkAuditSuite,
};
pub use batfish_questions::{
    BgpRibQuestion, DifferentialRoutesQuestion, IpOwnersQuestion, LpmRoutesQuestion,
    RoutePolicyDirection, TestRoutePoliciesQuestion, UniqueIpAssignmentsQuestion,
};
pub use eigrp_rip::EigrpEdgesQuestion;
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
pub use lazy_snapshot::{
    LazySnapshot, LazySnapshotStats, QuestionDemand, TraceReport, detect_platform_from_text,
};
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
pub use policy_path::{
    PolicyFlowTuple, PolicyHopAction, PolicyPathHop, PolicyPathQuestion, PolicyPathReport,
    PolicyTracePath,
};
pub use questions::{
    BidirectionalTrace, BidirectionalTracerouteQuestion, DifferentialReachabilityQuestion,
    EdgeType, EdgesQuestion, FilterLineReachabilityQuestion, HeaderConstraint,
    InterfacePropertiesQuestion, IpVersion, QuestionError, ReachabilityQuestion, RoutesQuestion,
    SearchFiltersQuestion, TestFiltersQuestion, TracerouteQuestion, UndefinedReferencesQuestion,
    UnusedStructuresQuestion, disposition_name,
};
pub use resiliency_security::{
    ControlPlaneSecurityFinding, ControlPlaneSecurityKind, ControlPlaneSecurityQuestion,
    FindingSeverity, LeakedRouteImpact, RecoverySloPolicy, ResiliencyIssue, ResiliencyIssueKind,
    ResiliencyProbeFlow, ResiliencyScannerQuestion, RouteLeakBlastRadius, RouteLeakScenario,
    RouteLeakSimulationQuestion, effective_interface_bandwidth_bps, find_resiliency_issues,
};
pub use routing_sessions::{
    BgpSessionCompatibilityQuestion, BgpSessionStatus, OspfSessionCompatibilityQuestion,
    OspfSessionStatus,
};
pub use site_symmetry::{
    DeviceStructuralSignature, SiteCohort, SiteSymmetryQuestion, SiteSymmetryReport,
    SnowflakeReport, extract_config_signature, extract_device_signature, jaccard_similarity,
};
pub use specifiers::{
    ResolveFilterSpecifierQuestion, ResolveInterfaceSpecifierQuestion, ResolveIpSpecifierQuestion,
    ResolveIpsOfLocationSpecifierQuestion, ResolveLocationSpecifierQuestion,
    ResolveNodeSpecifierQuestion, ResolvedLocation, SpecifierExpr, parse_specifier,
    resolve_interfaces, resolve_locations, resolve_nodes,
};
pub use srv6_questions::{
    Srv6LocatorsQuestion, Srv6SidTableQuestion, Srv6TePoliciesQuestion, Srv6TiLfaBackupsQuestion,
};
pub use stp::{StpTopologyQuestion, assert_stp_port_state, assert_stp_root_bridge};
pub use unknowns::{
    EpistemicVerdict, FleetUnknownsSummaryQuestion, RankedUnknown, ResidualCategory,
    ResidualImpact, UnknownEntry, UnknownsLedger, UnknownsLedgerQuestion,
    classify_residual_lineage, epistemic_verdict_for_devices, epistemic_verdict_for_traces,
};
pub use vrrp_and_compat_questions::{
    BgpEdgesQuestion, Layer3EdgesQuestion, OspfEdgesQuestion, TransferBddValidationQuestion,
    ViModelQuestion, VrrpPropertiesQuestion,
};
