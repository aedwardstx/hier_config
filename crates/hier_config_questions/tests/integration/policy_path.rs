//! Integration tests for [`PolicyPathQuestion`] (Feature 2.7: Virtual Traceroute
//! & Firewall Policy-Placement Awareness).

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use hier_config_core::{Platform, Tree};
use hier_config_dataplane::{Dataplane, Flow, FlowDisposition, StartLocation, TcpFlags};
use hier_config_ir::{
    AclAction, ConsumedNodes, DEFAULT_VRF, IpPrefix, IpProtocol, Ipv4Prefix, NatDirection, NatKind,
    NatRule, NeutralConfig, NeutralDeviceConfig, NeutralInterface, PortRange, ResidualConfig,
    SecurityZone, StaticRoute, StaticRouteNextHop, ZonePolicyRule,
};
use hier_config_questions::{AnswerValue, EpistemicVerdict, PolicyHopAction, PolicyPathQuestion};
use hier_config_topology::{HostEndpoint, NetworkSnapshot};

fn v4(a: u8, b: u8, c: u8, d: u8, len: u8) -> Ipv4Prefix {
    Ipv4Prefix::new(Ipv4Addr::new(a, b, c, d), len).expect("valid IPv4 prefix")
}

fn tcp_syn(src: Ipv4Addr, dst: Ipv4Addr, src_port: u16, dst_port: u16) -> Flow {
    Flow {
        src_ip: IpAddr::V4(src),
        dst_ip: IpAddr::V4(dst),
        ip_protocol: 6,
        src_port,
        dst_port,
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags: TcpFlags::from_bits(TcpFlags::SYN),
    }
}

fn iface_v4(name: &str, a: u8, b: u8, c: u8, d: u8, len: u8) -> NeutralInterface {
    let mut iface = NeutralInterface::new(name);
    iface.l3_mut().ipv4_addresses.push(v4(a, b, c, d, len));
    iface
}

fn static_route_v4(prefix: Ipv4Prefix, next_hop: Ipv4Addr) -> StaticRoute {
    StaticRoute {
        prefix: IpPrefix::V4(prefix),
        next_hop: StaticRouteNextHop::Ip {
            address: IpAddr::V4(next_hop),
        },
        admin_distance: Some(1),
        vrf: DEFAULT_VRF.to_string(),
        tag: None,
        track_id: None,
        as_path: Vec::new(),
        color: None,
        color2: None,
        no_resolve: false,
    }
}

/// Multi-hop topology:
/// `client (192.0.2.10)` -> `fw-edge` (DNAT VIP 203.0.113.44:443 -> 198.51.100.10:8443,
/// SNAT 192.0.2.0/24 -> 10.10.0.250, zone `untrust -> dmz`) -> `fw-app` (zone `dmz -> app`,
/// permits translated 5-tuple `10.10.0.250 -> 198.51.100.10:8443`) -> `server (198.51.100.10)`.
#[test]
fn multihop_zone_firewall_and_nat_boundary_tracks_pre_and_post_nat_tuples() {
    let mut fw_edge = NeutralConfig::new();
    fw_edge
        .interfaces
        .insert("eth0".into(), iface_v4("eth0", 192, 0, 2, 1, 24));
    fw_edge
        .interfaces
        .insert("eth1".into(), iface_v4("eth1", 10, 10, 0, 1, 24));
    fw_edge.security_mut().security_zones.insert(
        "untrust".into(),
        SecurityZone::new("untrust").with_interface("eth0"),
    );
    fw_edge.security_mut().security_zones.insert(
        "dmz".into(),
        SecurityZone::new("dmz").with_interface("eth1"),
    );
    fw_edge.routing.static_routes.push(static_route_v4(
        v4(198, 51, 100, 0, 24),
        Ipv4Addr::new(10, 10, 0, 2),
    ));
    fw_edge.security_mut().nat_rules.push(NatRule {
        name: "dnat-vip-https".into(),
        direction: NatDirection::Destination,
        kind: NatKind::Static,
        match_acl: None,
        match_prefix: Some(IpPrefix::V4(v4(203, 0, 113, 44, 32))),
        translated_prefix: Some(IpPrefix::V4(v4(198, 51, 100, 10, 32))),
        ip_protocol: Some(6),
        match_port: Some(443),
        translated_port: Some(8443),
        pool_name: None,
        interface: Some("eth0".into()),
        vrf: None,
        overload: false,
        match_route_map: None,
        reversible: false,
    });
    fw_edge.security_mut().nat_rules.push(NatRule {
        name: "snat-dmz-egress".into(),
        direction: NatDirection::Source,
        kind: NatKind::Static,
        match_acl: None,
        match_prefix: Some(IpPrefix::V4(v4(192, 0, 2, 0, 24))),
        translated_prefix: Some(IpPrefix::V4(v4(10, 99, 0, 250, 32))),
        ip_protocol: None,
        match_port: None,
        translated_port: None,
        pool_name: None,
        interface: Some("eth1".into()),
        vrf: None,
        overload: false,
        match_route_map: None,
        reversible: false,
    });
    fw_edge.security_mut().zone_policies.push(Arc::new(
        ZonePolicyRule::new("edge-allow-https-vip", AclAction::Permit)
            .with_src_zone("untrust")
            .with_dst_zone("dmz")
            .with_src_prefix(IpPrefix::V4(v4(192, 0, 2, 0, 24)))
            .with_dst_prefix(IpPrefix::V4(v4(198, 51, 100, 10, 32)))
            .with_ip_protocol(IpProtocol::Tcp)
            .with_dst_port(PortRange::single(8443)),
    ));

    let mut fw_app = NeutralConfig::new();
    fw_app
        .interfaces
        .insert("eth0".into(), iface_v4("eth0", 10, 10, 0, 2, 24));
    fw_app
        .interfaces
        .insert("eth1".into(), iface_v4("eth1", 198, 51, 100, 1, 24));
    fw_app.security_mut().security_zones.insert(
        "dmz".into(),
        SecurityZone::new("dmz").with_interface("eth0"),
    );
    fw_app.security_mut().security_zones.insert(
        "app".into(),
        SecurityZone::new("app").with_interface("eth1"),
    );
    fw_app.routing.static_routes.push(static_route_v4(
        v4(10, 99, 0, 0, 24),
        Ipv4Addr::new(10, 10, 0, 1),
    ));
    fw_app.security_mut().zone_policies.push(Arc::new(
        ZonePolicyRule::new("app-allow-translated-8443", AclAction::Permit)
            .with_src_zone("dmz")
            .with_dst_zone("app")
            .with_src_prefix(IpPrefix::V4(v4(10, 99, 0, 250, 32)))
            .with_dst_prefix(IpPrefix::V4(v4(198, 51, 100, 10, 32)))
            .with_ip_protocol(IpProtocol::Tcp)
            .with_dst_port(PortRange::single(8443)),
    ));

    let snap = NetworkSnapshot::new()
        .with_device("fw-edge", NeutralDeviceConfig::from_model(fw_edge))
        .with_device("fw-app", NeutralDeviceConfig::from_model(fw_app))
        .with_host(
            HostEndpoint::new("client", "eth0")
                .with_ipv4(v4(192, 0, 2, 10, 24))
                .with_gateway_ipv4(Ipv4Addr::new(192, 0, 2, 1)),
        )
        .with_host(
            HostEndpoint::new("server", "eth0")
                .with_ipv4(v4(198, 51, 100, 10, 24))
                .with_gateway_ipv4(Ipv4Addr::new(198, 51, 100, 1)),
        );
    let dp = Dataplane::from_snapshot(&snap);

    let flow = tcp_syn(
        Ipv4Addr::new(192, 0, 2, 10),
        Ipv4Addr::new(203, 0, 113, 44),
        51_000,
        443,
    );
    let report = PolicyPathQuestion::new(StartLocation::node_vrf("client", "default"), flow)
        .with_bidirectional(true)
        .execute(&dp);

    assert_eq!(report.forward_paths.len(), 1);
    assert_eq!(
        report.forward_paths[0].disposition,
        FlowDisposition::Accepted
    );
    assert_eq!(report.epistemic_verdict, EpistemicVerdict::Proven);
    assert!(!report.asymmetric_return_risk);

    let edge_hop = report.forward_paths[0]
        .hops
        .iter()
        .find(|h| h.device == "fw-edge")
        .expect("fw-edge hop");
    assert!(edge_hop.is_enforcement_point);
    assert!(edge_hop.nat_applied());
    assert_eq!(edge_hop.ingress_zone.as_deref(), Some("untrust"));
    assert_eq!(edge_hop.egress_zone.as_deref(), Some("dmz"));
    assert_eq!(
        edge_hop.pre_nat_flow.src_ip,
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))
    );
    assert_eq!(
        edge_hop.pre_nat_flow.dst_ip,
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 44))
    );
    assert_eq!(edge_hop.pre_nat_flow.dst_port, 443);
    assert_eq!(
        edge_hop.post_nat_flow.src_ip,
        IpAddr::V4(Ipv4Addr::new(10, 99, 0, 250))
    );
    assert_eq!(
        edge_hop.post_nat_flow.dst_ip,
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10))
    );
    assert_eq!(edge_hop.post_nat_flow.dst_port, 8443);
    assert_eq!(
        edge_hop.matched_policy.as_deref(),
        Some("edge-allow-https-vip")
    );
    assert_eq!(edge_hop.policy_action, Some(PolicyHopAction::Permit));

    let app_hop = report.forward_paths[0]
        .hops
        .iter()
        .find(|h| h.device == "fw-app")
        .expect("fw-app hop");
    assert!(app_hop.is_enforcement_point);
    assert_eq!(app_hop.ingress_zone.as_deref(), Some("dmz"));
    assert_eq!(app_hop.egress_zone.as_deref(), Some("app"));
    assert_eq!(
        app_hop.pre_nat_flow.src_ip,
        IpAddr::V4(Ipv4Addr::new(10, 99, 0, 250))
    );
    assert_eq!(
        app_hop.pre_nat_flow.dst_ip,
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10))
    );
    assert_eq!(app_hop.pre_nat_flow.dst_port, 8443);
    assert_eq!(
        app_hop.matched_policy.as_deref(),
        Some("app-allow-translated-8443")
    );
}

/// Builds an ECMP diamond topology:
/// `client` -> `r-edge` --ECMP--> (`fw1`, `fw2`) -> `r-core` -> `server`.
/// When `edge_is_firewall` is true, `r-edge` also enforces a zone policy, making it a
/// single-device minimal enforcement cut set.
fn build_ecmp_diamond(edge_is_firewall: bool, asymmetric_return: bool) -> NetworkSnapshot {
    let mut r_edge = NeutralConfig::new();
    r_edge
        .interfaces
        .insert("eth0".into(), iface_v4("eth0", 192, 0, 2, 1, 24));
    r_edge
        .interfaces
        .insert("eth1".into(), iface_v4("eth1", 10, 1, 0, 1, 24));
    r_edge
        .interfaces
        .insert("eth2".into(), iface_v4("eth2", 10, 2, 0, 1, 24));
    // Equal-cost routes to 198.51.100.0/24 via fw1 and fw2.
    r_edge.routing.static_routes.push(static_route_v4(
        v4(198, 51, 100, 0, 24),
        Ipv4Addr::new(10, 1, 0, 2),
    ));
    r_edge.routing.static_routes.push(static_route_v4(
        v4(198, 51, 100, 0, 24),
        Ipv4Addr::new(10, 2, 0, 2),
    ));
    if edge_is_firewall {
        r_edge.security_mut().security_zones.insert(
            "lan".into(),
            SecurityZone::new("lan").with_interface("eth0"),
        );
        r_edge.security_mut().security_zones.insert(
            "transit".into(),
            SecurityZone::new("transit")
                .with_interface("eth1")
                .with_interface("eth2"),
        );
        r_edge.security_mut().zone_policies.push(Arc::new(
            ZonePolicyRule::new("edge-permit-https", AclAction::Permit)
                .with_src_zone("lan")
                .with_dst_zone("transit")
                .with_ip_protocol(IpProtocol::Tcp)
                .with_dst_port(PortRange::single(443)),
        ));
    }

    let make_fw = |left_net: u8, right_net: u8, rule_name: &str| {
        let mut fw = NeutralConfig::new();
        fw.interfaces
            .insert("eth0".into(), iface_v4("eth0", 10, left_net, 0, 2, 24));
        fw.interfaces
            .insert("eth1".into(), iface_v4("eth1", 10, right_net, 0, 1, 24));
        fw.security_mut().security_zones.insert(
            "trust".into(),
            SecurityZone::new("trust").with_interface("eth0"),
        );
        fw.security_mut().security_zones.insert(
            "untrust".into(),
            SecurityZone::new("untrust").with_interface("eth1"),
        );
        fw.routing.static_routes.push(static_route_v4(
            v4(198, 51, 100, 0, 24),
            Ipv4Addr::new(10, right_net, 0, 2),
        ));
        fw.routing.static_routes.push(static_route_v4(
            v4(192, 0, 2, 0, 24),
            Ipv4Addr::new(10, left_net, 0, 1),
        ));
        fw.security_mut().zone_policies.push(Arc::new(
            ZonePolicyRule::new(rule_name, AclAction::Permit)
                .with_src_zone("trust")
                .with_dst_zone("untrust")
                .with_ip_protocol(IpProtocol::Tcp)
                .with_dst_port(PortRange::single(443)),
        ));
        fw
    };

    let fw1 = make_fw(1, 11, "fw1-allow-https");
    let fw2 = make_fw(2, 12, "fw2-allow-https");

    let mut r_core = NeutralConfig::new();
    r_core
        .interfaces
        .insert("eth0".into(), iface_v4("eth0", 10, 11, 0, 2, 24));
    r_core
        .interfaces
        .insert("eth1".into(), iface_v4("eth1", 10, 12, 0, 2, 24));
    r_core
        .interfaces
        .insert("eth2".into(), iface_v4("eth2", 198, 51, 100, 1, 24));

    if asymmetric_return {
        // Return traffic ONLY goes via fw2 -> forward path through fw1 is asymmetric!
        r_core.routing.static_routes.push(static_route_v4(
            v4(192, 0, 2, 0, 24),
            Ipv4Addr::new(10, 12, 0, 1),
        ));
    } else {
        // Symmetric: forward goes only via fw1, return goes only via fw1 (no cross-asymmetry).
        r_edge.routing.static_routes.retain(|r| {
            r.next_hop
                != StaticRouteNextHop::Ip {
                    address: IpAddr::V4(Ipv4Addr::new(10, 2, 0, 2)),
                }
        });
        r_core.routing.static_routes.push(static_route_v4(
            v4(192, 0, 2, 0, 24),
            Ipv4Addr::new(10, 11, 0, 1),
        ));
    }

    NetworkSnapshot::new()
        .with_device("r-edge", NeutralDeviceConfig::from_model(r_edge))
        .with_device("fw1", NeutralDeviceConfig::from_model(fw1))
        .with_device("fw2", NeutralDeviceConfig::from_model(fw2))
        .with_device("r-core", NeutralDeviceConfig::from_model(r_core))
        .with_host(
            HostEndpoint::new("client", "eth0")
                .with_ipv4(v4(192, 0, 2, 10, 24))
                .with_gateway_ipv4(Ipv4Addr::new(192, 0, 2, 1)),
        )
        .with_host(
            HostEndpoint::new("server", "eth0")
                .with_ipv4(v4(198, 51, 100, 10, 24))
                .with_gateway_ipv4(Ipv4Addr::new(198, 51, 100, 1)),
        )
}

#[test]
fn ecmp_multipath_minimal_enforcement_cut_set() {
    let flow = tcp_syn(
        Ipv4Addr::new(192, 0, 2, 10),
        Ipv4Addr::new(198, 51, 100, 10),
        52_000,
        443,
    );

    // Case 1: r-edge is a plain router -> ECMP fans out across fw1 and fw2 -> cut set is ["fw1", "fw2"].
    let snap_disjoint = build_ecmp_diamond(false, true);
    let dp_disjoint = Dataplane::from_snapshot(&snap_disjoint);
    let report_disjoint =
        PolicyPathQuestion::new(StartLocation::node_vrf("client", "default"), flow)
            .execute(&dp_disjoint);

    assert_eq!(report_disjoint.forward_paths.len(), 2);
    assert_eq!(
        report_disjoint.minimal_enforcement_cut_set,
        vec!["fw1".to_string(), "fw2".to_string()]
    );

    // Case 2: r-edge is also a firewall -> single choke-point cut set is ["r-edge"].
    let snap_choke = build_ecmp_diamond(true, true);
    let dp_choke = Dataplane::from_snapshot(&snap_choke);
    let report_choke = PolicyPathQuestion::new(StartLocation::node_vrf("client", "default"), flow)
        .execute(&dp_choke);

    assert_eq!(report_choke.forward_paths.len(), 2);
    assert_eq!(
        report_choke.minimal_enforcement_cut_set,
        vec!["r-edge".to_string()]
    );
}

#[test]
fn stateful_asymmetric_return_path_detection() {
    let flow = tcp_syn(
        Ipv4Addr::new(192, 0, 2, 10),
        Ipv4Addr::new(198, 51, 100, 10),
        53_000,
        443,
    );

    // Asymmetric: forward ECMP traverses fw1 (and fw2), but return always routes via fw2 -> fw1 bypassed!
    let snap_asym = build_ecmp_diamond(false, true);
    let dp_asym = Dataplane::from_snapshot(&snap_asym);
    let report_asym = PolicyPathQuestion::new(StartLocation::node_vrf("client", "default"), flow)
        .with_bidirectional(true)
        .execute(&dp_asym);

    assert!(report_asym.asymmetric_return_risk);
    assert!(
        report_asym
            .bypassed_stateful_firewalls
            .contains(&"fw1".to_string())
    );

    // Symmetric: single forward path via fw1, return path also traverses fw1 -> no asymmetry risk.
    let snap_sym = build_ecmp_diamond(false, false);
    let dp_sym = Dataplane::from_snapshot(&snap_sym);
    let report_sym = PolicyPathQuestion::new(StartLocation::node_vrf("client", "default"), flow)
        .with_bidirectional(true)
        .execute(&dp_sym);

    assert!(!report_sym.asymmetric_return_risk);
    assert!(report_sym.bypassed_stateful_firewalls.is_empty());
    assert_eq!(report_sym.reverse_paths.len(), 1);
    assert_eq!(
        report_sym.reverse_paths[0].disposition,
        FlowDisposition::Accepted
    );
    let rev_fw1 = report_sym.reverse_paths[0]
        .hops
        .iter()
        .find(|h| h.device == "fw1")
        .expect("fw1 on symmetric return path");
    assert_eq!(rev_fw1.policy_action, Some(PolicyHopAction::SessionPermit));
}

#[test]
fn denied_and_blackholed_paths_render_answer_table_and_epistemic_verdict() {
    let mut fw = NeutralConfig::new();
    fw.interfaces
        .insert("eth0".into(), iface_v4("eth0", 192, 0, 2, 1, 24));
    fw.interfaces
        .insert("eth1".into(), iface_v4("eth1", 198, 51, 100, 1, 24));
    fw.security_mut().security_zones.insert(
        "trust".into(),
        SecurityZone::new("trust").with_interface("eth0"),
    );
    fw.security_mut().security_zones.insert(
        "untrust".into(),
        SecurityZone::new("untrust").with_interface("eth1"),
    );
    fw.security_mut().zone_policies.push(Arc::new(
        ZonePolicyRule::new("deny-ssh", AclAction::Deny)
            .with_src_zone("trust")
            .with_dst_zone("untrust")
            .with_ip_protocol(IpProtocol::Tcp)
            .with_dst_port(PortRange::single(22)),
    ));

    // Attach an affecting residual command on fw1 to verify EpistemicVerdict::Conditional.
    let residual_tree = Tree::from_str(
        Platform::CiscoIos,
        "policy-map type inspect global-policy\n",
    )
    .expect("parse residual tree");
    let residual = ResidualConfig::from_unconsumed(&residual_tree, &ConsumedNodes::default())
        .expect("build residual");
    let fw_dev = NeutralDeviceConfig::new(fw, residual);

    let snap = NetworkSnapshot::new()
        .with_device("fw1", fw_dev)
        .with_host(
            HostEndpoint::new("client", "eth0")
                .with_ipv4(v4(192, 0, 2, 10, 24))
                .with_gateway_ipv4(Ipv4Addr::new(192, 0, 2, 1)),
        )
        .with_host(
            HostEndpoint::new("server", "eth0")
                .with_ipv4(v4(198, 51, 100, 10, 24))
                .with_gateway_ipv4(Ipv4Addr::new(198, 51, 100, 1)),
        );
    let dp = Dataplane::from_snapshot(&snap);

    // 1. Denied by zone policy.
    let ssh_flow = tcp_syn(
        Ipv4Addr::new(192, 0, 2, 10),
        Ipv4Addr::new(198, 51, 100, 10),
        54_000,
        22,
    );
    let q_denied = PolicyPathQuestion::new(StartLocation::node_vrf("client", "default"), ssh_flow);
    let denied_report = q_denied.execute(&dp);
    assert_eq!(denied_report.forward_paths.len(), 1);
    assert_eq!(
        denied_report.forward_paths[0].disposition,
        FlowDisposition::DeniedOut
    );
    assert_eq!(
        denied_report.epistemic_verdict,
        EpistemicVerdict::Conditional
    );
    assert!(!denied_report.epistemic_reasons.is_empty());

    let fw_hop = denied_report.forward_paths[0]
        .hops
        .iter()
        .find(|h| h.device == "fw1")
        .expect("fw1 hop");
    assert!(fw_hop.is_enforcement_point);
    assert_eq!(fw_hop.matched_policy.as_deref(), Some("deny-ssh"));
    assert_eq!(fw_hop.policy_action, Some(PolicyHopAction::Deny));

    let table = q_denied.execute_table(&dp);
    assert_eq!(table.question(), "policy_path");
    let fw_row = table
        .rows()
        .iter()
        .find(|r| r.get("device").and_then(AnswerValue::as_str) == Some("fw1"))
        .expect("fw1 row in AnswerTable");
    assert_eq!(
        fw_row.get("disposition").and_then(AnswerValue::as_str),
        Some("denied_out")
    );
    assert_eq!(
        fw_row.get("matched_policy").and_then(AnswerValue::as_str),
        Some("deny-ssh")
    );
    assert_eq!(
        fw_row.get("policy_action").and_then(AnswerValue::as_str),
        Some("deny")
    );
    assert_eq!(
        fw_row
            .get("epistemic_verdict")
            .and_then(AnswerValue::as_str),
        Some("conditional")
    );

    // 2. Blackholed / NoRoute to unrouted destination.
    let blackhole_flow = tcp_syn(
        Ipv4Addr::new(192, 0, 2, 10),
        Ipv4Addr::new(203, 0, 113, 99),
        54_001,
        443,
    );
    let bh_report =
        PolicyPathQuestion::new(StartLocation::node_vrf("client", "default"), blackhole_flow)
            .execute(&dp);
    assert_eq!(bh_report.forward_paths.len(), 1);
    assert_eq!(
        bh_report.forward_paths[0].disposition,
        FlowDisposition::NoRoute
    );
    assert!(bh_report.minimal_enforcement_cut_set.is_empty());
}
