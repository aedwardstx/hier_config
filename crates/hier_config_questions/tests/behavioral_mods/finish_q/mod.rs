//! Final finishing sprint: vendor-neutral behavioral coverage for
//! `hier_config_questions` (`answer.rs`, `questions.rs`, `analysis_questions.rs`,
//! `resiliency_security.rs`, `lazy_snapshot.rs`, `policy_path.rs`,
//! `routing_sessions.rs`, `specifiers.rs`, `audit.rs`).
//!
//! Zero vendor CLI codecs (`hier_config_codecs`) are invoked.

#![allow(
    clippy::too_many_lines,
    clippy::cognitive_complexity,
    clippy::similar_names,
    clippy::assert_is_empty,
    clippy::redundant_clone,
    clippy::significant_drop_tightening,
    clippy::cast_possible_truncation
)]

use hier_config_dataplane::{Dataplane, FlowDisposition, StartLocation};
use hier_config_ir::{
    AclAction, AclEntry, BgpNeighbor, BgpPeerGroup, BgpProcess, EigrpNetwork, EigrpProcess,
    IpAccessList, IpPrefix, IpProtocol, Ipv4Prefix, Ipv6AccessList, LoadBalancerPool, NacUserRole,
    NeutralConfig, NeutralDeviceConfig, NeutralInterface, OspfNetwork, OspfProcess, PbrEntry,
    PbrPolicy, PortRange, PrefixList, PrefixListEntry, ResidualConfig, RipProcess, RoutePolicy,
    RoutePolicyAction, RoutePolicyStatement, ServiceObjectEntry, ServiceObjectGroup, SnatMode,
    StaticRoute, StaticRouteNextHop, SwitchportMode, TcpFlags as IrTcpFlags, VirtualServer,
    ZonePolicyRule,
};
use hier_config_questions::{
    BidirectionalReachabilityQuestion, CompareFiltersQuestion, DestinationReachabilityQuestion,
    DetectLoopsQuestion, FilterTableQuestion, MultipathConsistencyQuestion, PrefixTracerQuestion,
    SubnetMultipathConsistencyQuestion,
};
use hier_config_questions_core::{
    DifferentialReachabilityQuestion, EdgeType, EdgesQuestion, FilterLineReachabilityQuestion,
    HeaderConstraint, InterfacePropertiesQuestion, QuestionError, ReachabilityQuestion,
    RoutesQuestion, SearchFiltersQuestion, TestFiltersQuestion, UndefinedReferencesQuestion,
    UnusedStructuresQuestion,
};
use hier_config_questions_core::{
    answer::AnswerColumn, answer::AnswerColumnType, answer::AnswerRow, answer::AnswerTable,
};
use hier_config_symbolic::{
    BddLimitError, Flow, HeaderError, Ipv4Prefix as HsIpv4Prefix, Ipv6Prefix as HsIpv6Prefix,
    PortRange as HsPortRange, TcpFlags, TcpFlagsMatch as HsTcpFlagsMatch,
};
use hier_config_topology::{HostEndpoint, Layer1Topology, NetworkSnapshot, NodeInterface};
use std::error::Error as _;
use std::net::{IpAddr, Ipv4Addr};

fn make_dev(neutral: NeutralConfig) -> NeutralDeviceConfig {
    NeutralDeviceConfig::new(neutral, ResidualConfig::empty())
}

fn add_l1_bidirectional(l1: &mut Layer1Topology, a: &str, a_if: &str, b: &str, b_if: &str) {
    l1.add_bidirectional_edge(NodeInterface::new(a, a_if), NodeInterface::new(b, b_if));
}

fn make_static(
    prefix: IpPrefix,
    next_hop: StaticRouteNextHop,
    ad: u8,
    tag: Option<u32>,
    vrf: &str,
    track_id: Option<u32>,
) -> StaticRoute {
    let mut sr = StaticRoute::new(prefix, next_hop);
    sr.admin_distance = Some(ad);
    sr.tag = tag;
    sr.vrf = vrf.to_string();
    sr.track_id = track_id;
    sr
}

mod audit_and_wave2;
mod core_questions;
mod routing_and_wave5;
