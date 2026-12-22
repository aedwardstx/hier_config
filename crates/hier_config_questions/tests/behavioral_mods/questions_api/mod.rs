//! Vendor-neutral behavioral tests for `hier_config_questions` high-level APIs,
//! `Network`, `LazySnapshot`, `AnswerTable`, `Assertion`, `UnknownsLedger`,
//! `NetworkAuditSuite`, `specifiers`, `questions`, `analysis_questions`, and
//! remaining question modules. Zero vendor CLI codecs invoked.

#![allow(
    clippy::too_many_lines,
    clippy::cognitive_complexity,
    clippy::similar_names,
    clippy::assert_is_empty,
    clippy::redundant_clone,
    clippy::significant_drop_tightening,
    clippy::cast_possible_truncation
)]

use hier_config_core::{Driver, Platform, Tree};
use hier_config_dataplane::{Dataplane, FlowDisposition, StartLocation, TracerouteEngine};
use hier_config_ir::{
    AclAction, AclEntry, BgpNeighbor, BgpProcess, IpAccessList, IpProtocol, Ipv4Prefix,
    LoweringMode, NeutralConfig, NeutralDeviceConfig, NeutralInterface, OspfNetwork, OspfProcess,
    PortRange, ResidualConfig, RoutePolicy, RoutePolicyAction, RoutePolicyStatement, StaticRoute,
    StaticRouteNextHop,
};
use hier_config_questions::{
    LazySnapshot, Network, NetworkAssertion, NetworkAuditSuite, NodeSelector, NodeTarget, Packet,
    Traffic, TryIntoIp,
};
use hier_config_questions_core::{
    Assertion, AssertionResult, EpistemicVerdict, FleetUnknownsSummaryQuestion, HeaderConstraint,
    ResidualCategory, ResidualImpact, RoutesQuestion, UnknownsLedger, UnknownsLedgerQuestion,
    classify_residual_lineage, epistemic_verdict_for_devices, epistemic_verdict_for_traces,
};
use hier_config_questions_core::{
    answer::AnswerColumn, answer::AnswerColumnType, answer::AnswerRow, answer::AnswerTable,
    answer::AnswerValue,
};
use hier_config_symbolic::{Flow, Ipv4Prefix as HsIpv4Prefix, TcpFlags};
use hier_config_topology::{Layer1Topology, NetworkSnapshot, NodeInterface, OperationalFactBundle};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

fn build_acl(name: &str, lines: Vec<AclEntry<Ipv4Prefix>>) -> IpAccessList {
    IpAccessList {
        name: name.into(),
        lines,
    }
}

fn build_permit_tcp_line(dst: &str, dport: u16) -> AclEntry<Ipv4Prefix> {
    let pfx: Ipv4Prefix = dst.parse().expect("valid ipv4 prefix");
    let mut rule = AclEntry::new(AclAction::Permit);
    rule.protocol = IpProtocol::Tcp;
    rule.dst_prefix = Some(pfx);
    rule.dst_ports = vec![PortRange::single(dport)];
    rule
}

fn build_deny_tcp_line(dst: &str, dport: u16) -> AclEntry<Ipv4Prefix> {
    let pfx: Ipv4Prefix = dst.parse().expect("valid ipv4 prefix");
    let mut rule = AclEntry::new(AclAction::Deny);
    rule.protocol = IpProtocol::Tcp;
    rule.dst_prefix = Some(pfx);
    rule.dst_ports = vec![PortRange::single(dport)];
    rule
}

const fn build_permit_any_line() -> AclEntry<Ipv4Prefix> {
    AclEntry::new(AclAction::Permit)
}

fn build_neutral_fleet() -> (BTreeMap<String, NeutralDeviceConfig>, Layer1Topology) {
    let mut devices = BTreeMap::new();
    let mut l1 = Layer1Topology::new();

    // r1: edge router with OSPF, BGP, ACLs (with shadowed rule + unused ACL + undefined ACL ref), route policies
    let mut r1 = NeutralConfig::new().with_hostname("r1");
    let mut r1_eth0 = NeutralInterface::new("Ethernet0")
        .with_ipv4_address("10.0.12.1/30".parse().expect("r1 eth0"));
    r1_eth0.security_mut().egress_ipv4_acl = Some("EDGE_OUT".into());
    r1_eth0.security_mut().ingress_ipv4_acl = Some("MISSING_IN_ACL".into());
    r1.interfaces.insert("Ethernet0".into(), r1_eth0);
    r1.interfaces.insert(
        "Loopback0".into(),
        NeutralInterface::new("Loopback0")
            .with_ipv4_address("10.1.1.1/32".parse().expect("r1 lo0")),
    );
    r1.interfaces.insert(
        "Vlan10".into(),
        NeutralInterface::new("Vlan10")
            .with_ipv4_address("10.10.1.1/24".parse().expect("r1 vlan10")),
    );
    let mut ospf1 = OspfProcess::new("1");
    ospf1.router_id = Some(Ipv4Addr::new(10, 1, 1, 1));
    ospf1.networks.push(OspfNetwork {
        prefix: "10.0.0.0/8".parse().expect("ospf net"),
        area: 0,
    });
    r1.routing_mut().ospf_processes.push(ospf1);

    let mut bgp1 = BgpProcess::new(65001);
    bgp1.router_id = Some(Ipv4Addr::new(10, 1, 1, 1));
    bgp1.networks.push("10.10.1.0/24".parse().expect("bgp net"));
    let mut nbr1 = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 0, 12, 2)));
    nbr1.remote_as = Some(65002);
    bgp1.neighbors
        .insert(IpAddr::V4(Ipv4Addr::new(10, 0, 12, 2)), nbr1);
    r1.routing_mut().bgp_processes.push(bgp1);

    r1.security_mut().ipv4_acls.insert(
        "EDGE_OUT",
        build_acl(
            "EDGE_OUT",
            vec![
                build_permit_tcp_line("10.20.2.0/24", 443),
                build_deny_tcp_line("10.20.2.0/24", 22),
                build_permit_tcp_line("10.20.2.0/24", 443), // shadowed!
                build_permit_any_line(),
            ],
        ),
    );
    r1.security_mut().ipv4_acls.insert(
        "EDGE_OUT_ALT",
        build_acl(
            "EDGE_OUT_ALT",
            vec![
                build_permit_tcp_line("10.20.2.0/24", 443),
                build_permit_any_line(),
            ],
        ),
    );
    r1.security_mut().ipv4_acls.insert(
        "UNUSED_ACL",
        build_acl("UNUSED_ACL", vec![build_permit_any_line()]),
    );

    let mut stmt_a = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    stmt_a.sequence = Some(10);
    let rp_a = RoutePolicy {
        name: "RP_A".into(),
        statements: vec![stmt_a],
    };
    let mut stmt_b = RoutePolicyStatement::new(RoutePolicyAction::Deny);
    stmt_b.sequence = Some(10);
    let rp_b = RoutePolicy {
        name: "RP_B".into(),
        statements: vec![stmt_b],
    };
    r1.policy_mut().route_policies.insert("RP_A", rp_a);
    r1.policy_mut().route_policies.insert("RP_B", rp_b);

    devices.insert("r1".into(), NeutralDeviceConfig::from_model(r1));

    // r2: transit/core router connecting r1 and r3
    let mut r2 = NeutralConfig::new().with_hostname("r2");
    r2.interfaces.insert(
        "Ethernet0".into(),
        NeutralInterface::new("Ethernet0")
            .with_ipv4_address("10.0.12.2/30".parse().expect("r2 eth0")),
    );
    r2.interfaces.insert(
        "Ethernet1".into(),
        NeutralInterface::new("Ethernet1")
            .with_ipv4_address("10.0.23.1/30".parse().expect("r2 eth1")),
    );
    r2.interfaces.insert(
        "Loopback0".into(),
        NeutralInterface::new("Loopback0")
            .with_ipv4_address("10.2.2.2/32".parse().expect("r2 lo0")),
    );
    let mut ospf2 = OspfProcess::new("1");
    ospf2.router_id = Some(Ipv4Addr::new(10, 2, 2, 2));
    ospf2.networks.push(OspfNetwork {
        prefix: "10.0.0.0/8".parse().expect("ospf net"),
        area: 0,
    });
    r2.routing_mut().ospf_processes.push(ospf2);
    let mut bgp2 = BgpProcess::new(65002);
    bgp2.router_id = Some(Ipv4Addr::new(10, 2, 2, 2));
    let mut nbr2 = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 0, 12, 1)));
    nbr2.remote_as = Some(65001);
    bgp2.neighbors
        .insert(IpAddr::V4(Ipv4Addr::new(10, 0, 12, 1)), nbr2);
    r2.routing_mut().bgp_processes.push(bgp2);
    devices.insert("r2".into(), NeutralDeviceConfig::from_model(r2));

    // r3: destination router
    let mut r3 = NeutralConfig::new().with_hostname("r3");
    r3.interfaces.insert(
        "Ethernet0".into(),
        NeutralInterface::new("Ethernet0")
            .with_ipv4_address("10.0.23.2/30".parse().expect("r3 eth0")),
    );
    r3.interfaces.insert(
        "Vlan20".into(),
        NeutralInterface::new("Vlan20")
            .with_ipv4_address("10.20.2.1/24".parse().expect("r3 vlan20")),
    );
    r3.interfaces.insert(
        "Loopback0".into(),
        NeutralInterface::new("Loopback0")
            .with_ipv4_address("10.3.3.3/32".parse().expect("r3 lo0")),
    );
    let mut ospf3 = OspfProcess::new("1");
    ospf3.router_id = Some(Ipv4Addr::new(10, 3, 3, 3));
    ospf3.networks.push(OspfNetwork {
        prefix: "10.0.0.0/8".parse().expect("ospf net"),
        area: 0,
    });
    r3.routing_mut().ospf_processes.push(ospf3);
    r3.routing_mut().static_routes.push(StaticRoute::new(
        "192.0.2.0/24".parse().expect("static pfx"),
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 0, 23, 1)),
        },
    ));
    devices.insert("r3".into(), NeutralDeviceConfig::from_model(r3));

    // r_iso: isolated router (for transit-cone / scoping tests)
    let mut r_iso = NeutralConfig::new().with_hostname("r_iso");
    r_iso.interfaces.insert(
        "Loopback0".into(),
        NeutralInterface::new("Loopback0")
            .with_ipv4_address("10.99.99.1/32".parse().expect("r_iso lo0")),
    );
    devices.insert("r_iso".into(), NeutralDeviceConfig::from_model(r_iso));

    l1.add_bidirectional_edge(
        NodeInterface::new("r1", "Ethernet0"),
        NodeInterface::new("r2", "Ethernet0"),
    );
    l1.add_bidirectional_edge(
        NodeInterface::new("r2", "Ethernet1"),
        NodeInterface::new("r3", "Ethernet0"),
    );

    (devices, l1)
}

mod core_api;
mod coverage_suite;
mod deep_audit;
