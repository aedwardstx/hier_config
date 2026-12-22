//! Batfish-analogous dataplane, reachability, filter, routing propagation, and
//! table post-processing analysis questions:
//!
//! - [`DetectLoopsQuestion`] (`detectLoops`)
//! - [`MultipathConsistencyQuestion`] (`multipathConsistency`)
//! - [`LoopbackMultipathConsistencyQuestion`] (`loopbackMultipathConsistency`)
//! - [`SubnetMultipathConsistencyQuestion`] (`subnetMultipathConsistency`)
//! - [`CompareFiltersQuestion`] (`compareFilters`)
//! - [`FindMatchingFilterLinesQuestion`] (`findMatchingFilterLines`)
//! - [`BidirectionalReachabilityQuestion`] (`bidirectionalReachability`)
//! - [`DestinationReachabilityQuestion`] (`destinationReachability`)
//! - [`PrefixTracerQuestion`] (`prefixTracer`)
//! - [`FilterTableQuestion`] (`filterTable`)

use hier_config_questions_core::{
    answer_columns, answer_row, define_question, impl_question_builders,
};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use hier_config_control_plane::BgpRoute;
use hier_config_core::regex_cache::MatchRegex;
use hier_config_dataplane::{
    Dataplane, FlowDisposition, MAX_TRACEROUTE_HOPS, StartLocation, SymbolicReachabilityEngine,
    Trace, TracerouteEngine,
};
use hier_config_forwarding::compile_zone_policy_to_bdds_with_resolutions;
use hier_config_ir::{
    AclAction, AclLine, BgpNeighbor, BgpProcess, DEFAULT_VRF, IpAccessList, IpPrefix as IrIpPrefix,
    IpProtocol, Ipv6AccessList, Ipv6AclLine, NatDirection, NeutralConfig, RoutePolicyContext,
    StaticRouteNextHop, acl_matches_route_prefix, evaluate_policy_chain,
    is_loopback_interface_name, prefix_list_matches,
};
use hier_config_route_arena::{
    CompactNextHop, FibAction, PrefixId, RouteProtocol, VrfFib, canonical_prefix,
};
use hier_config_symbolic::{
    BddArena, BddId, BddLimitError, DEFAULT_MAX_BDD_NODES, HeaderSpace, IpPrefix as HsIpPrefix,
    Ipv4Prefix as HsIpv4Prefix, Ipv6Prefix as HsIpv6Prefix, compile_acl_to_bdds,
    compile_ipv6_acl_to_bdds,
};
use hier_config_topology::{HostEndpoint, NetworkSnapshot};

use crate::answer::{AnswerColumn, AnswerRow, AnswerTable, AnswerValue};
use crate::dsl::{
    FAILURE_DISPOSITIONS, SUCCESS_DISPOSITIONS, acl_action_name, all_snapshot_start_locations,
    flow_to_value, format_start_location, matches_filter as matches_filter_list, trace_to_value,
    traces_to_value,
};
use crate::questions::{
    HeaderConstraint, QuestionError, disposition_name, expand_v4_acl_with_resolutions,
    expand_v6_acl_with_resolutions,
};
use crate::unknowns::UnknownsLedger;

// ============================================================================
// Shared formatting and collection helpers
// ============================================================================

const fn route_protocol_name(protocol: RouteProtocol) -> &'static str {
    match protocol {
        RouteProtocol::EigrpInternal => "eigrp",
        RouteProtocol::EigrpExternal => "eigrpEX",
        other => crate::dsl::route_protocol_name(other),
    }
}

fn format_ip_protocol(proto: IpProtocol) -> String {
    match proto {
        IpProtocol::Any => "ip".to_string(),
        IpProtocol::Icmp => "icmp".to_string(),
        IpProtocol::Icmpv6 => "icmpv6".to_string(),
        IpProtocol::Igmp => "igmp".to_string(),
        IpProtocol::Tcp => "tcp".to_string(),
        IpProtocol::Udp => "udp".to_string(),
        IpProtocol::Esp => "esp".to_string(),
        IpProtocol::Ah => "ah".to_string(),
        IpProtocol::Gre => "gre".to_string(),
        IpProtocol::Ospf => "ospf".to_string(),
        IpProtocol::Number(n) => format!("proto-{n}"),
    }
}

fn format_port_ranges(ports: &[hier_config_ir::PortRange]) -> String {
    let mut out = String::new();
    for (idx, r) in ports.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        if r.start() == r.end() {
            let _ = write!(out, "{}", r.start());
        } else {
            let _ = write!(out, "{}-{}", r.start(), r.end());
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn format_acl_line_common<P: std::fmt::Display>(
    sequence: Option<u32>,
    name: Option<&str>,
    action: AclAction,
    protocol: IpProtocol,
    src_prefix: Option<P>,
    src_ports: &[hier_config_ir::PortRange],
    dst_prefix: Option<P>,
    dst_ports: &[hier_config_ir::PortRange],
) -> String {
    let mut out = String::new();
    if let Some(seq) = sequence {
        let _ = write!(out, "{seq} ");
    }
    if let Some(n) = name {
        let _ = write!(out, "[{n}] ");
    }
    let _ = write!(
        out,
        "{} {}",
        acl_action_name(action),
        format_ip_protocol(protocol)
    );
    match src_prefix {
        Some(p) => {
            let _ = write!(out, " {p}");
        }
        None => out.push_str(" any"),
    }
    if !src_ports.is_empty() {
        let _ = write!(out, " sport {}", format_port_ranges(src_ports));
    }
    match dst_prefix {
        Some(p) => {
            let _ = write!(out, " {p}");
        }
        None => out.push_str(" any"),
    }
    if !dst_ports.is_empty() {
        let _ = write!(out, " dport {}", format_port_ranges(dst_ports));
    }
    out
}

fn format_ipv4_acl_line(line: &AclLine) -> String {
    format_acl_line_common(
        line.sequence,
        line.name.as_deref(),
        line.action,
        line.protocol,
        line.src_prefix,
        &line.src_ports,
        line.dst_prefix,
        &line.dst_ports,
    )
}

fn format_ipv6_acl_line(line: &Ipv6AclLine) -> String {
    format_acl_line_common(
        line.sequence,
        line.name.as_deref(),
        line.action,
        line.protocol,
        line.src_prefix,
        &line.src_ports,
        line.dst_prefix,
        &line.dst_ports,
    )
}

fn format_static_next_hop(nh: &StaticRouteNextHop) -> String {
    match nh {
        StaticRouteNextHop::Ip { address } => address.to_string(),
        StaticRouteNextHop::Interface { interface } => interface.clone(),
        StaticRouteNextHop::InterfaceAndIp { interface, address } => {
            format!("{address}@{interface}")
        }
        StaticRouteNextHop::Discard => "discard".to_string(),
        StaticRouteNextHop::NextVrf { vrf } => format!("vrf:{vrf}"),
    }
}

fn flow_traces_columns() -> Vec<AnswerColumn> {
    answer_columns! { "Flow": Obj, "Traces": List, "TraceCount": Int }
}

fn resolve_start_locations(
    snapshot: &NetworkSnapshot,
    explicit: &[StartLocation],
) -> Vec<StartLocation> {
    if explicit.is_empty() {
        all_snapshot_start_locations(snapshot)
    } else {
        explicit.to_vec()
    }
}

define_question! {
    /// Batfish-analogous `detectLoops` question that runs symbolic reachability across
    /// snapshot devices and VRFs targeting [`FlowDisposition::Loop`], extracting concrete
    /// loop witness flows and traces.
    pub struct DetectLoopsQuestion {
        /// Start locations to inspect (empty defaults to all devices/VRFs and hosts).
        start_locations: Vec<StartLocation> => push(StartLocation) with_start_location,
        /// Symbolic packet header constraint (default matches all packets).
        headers: HeaderConstraint => set with_headers,
        /// Optional hop-count cap override.
        max_hops: Option<usize> => const_some(usize) with_max_hops,
        /// Optional BDD node budget override.
        max_bdd_nodes: Option<usize> => const_some(usize) with_max_bdd_nodes,
    }
}

mod bidir_reachability;
mod detect_loops;
mod filters;
mod multipath;
mod prefix_tracer;
mod table_and_dest;

#[cfg(test)]
mod tests;

pub use bidir_reachability::BidirectionalReachabilityQuestion;
pub use filters::{CompareFiltersQuestion, FindMatchingFilterLinesQuestion};
pub use multipath::{
    LoopbackMultipathConsistencyQuestion, MultipathConsistencyQuestion,
    SubnetMultipathConsistencyQuestion,
};
pub use prefix_tracer::PrefixTracerQuestion;
use prefix_tracer::build_l3_neighbors_by_node;
pub use table_and_dest::{
    DestinationReachabilityQuestion, FilterTableQuestion, TableFilterOp, TablePredicate,
};
