//! Integration tests for [`PolicyPathQuestion`] (Feature 2.7: Virtual Traceroute
//! & Firewall Policy-Placement Awareness).

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use crate::common::{
    add_v4, host_v4, nat_rule, row_str, snap_from_models, static_route_v4_ad,
    tcp_syn_flow as tcp_syn, v4,
};
use hier_config_core::{Platform, Tree};
use hier_config_dataplane::{Dataplane, FlowDisposition, StartLocation};
use hier_config_ir::{
    AclAction, ConsumedNodes, IpPrefix, IpProtocol, Ipv4Prefix, NatDirection, NatKind, NatRule,
    NeutralConfig, NeutralDeviceConfig, PortRange, ResidualConfig, SecurityZone, StaticRoute,
    StaticRouteNextHop, ZonePolicyRule,
};
use hier_config_questions::{EpistemicVerdict, PolicyHopAction, PolicyPathQuestion};
use hier_config_topology::NetworkSnapshot;

fn static_route_v4(prefix: Ipv4Prefix, next_hop: Ipv4Addr) -> StaticRoute {
    static_route_v4_ad(prefix, next_hop, Some(1))
}

fn add_zone(cfg: &mut NeutralConfig, name: &str, ifaces: &[&str]) {
    let mut z = SecurityZone::new(name);
    for &i in ifaces {
        z = z.with_interface(i);
    }
    cfg.security_mut().security_zones.insert(name.into(), z);
}

fn with_client_server(snap: NetworkSnapshot) -> NetworkSnapshot {
    snap.with_host(host_v4("client", "eth0", "192.0.2.10/24", "192.0.2.1"))
        .with_host(host_v4(
            "server",
            "eth0",
            "198.51.100.10/24",
            "198.51.100.1",
        ))
}

/// Multi-hop topology:
/// `client (192.0.2.10)` -> `fw-edge` (DNAT VIP 203.0.113.44:443 -> 198.51.100.10:8443,
/// SNAT 192.0.2.0/24 -> 10.10.0.250, zone `untrust -> dmz`) -> `fw-app` (zone `dmz -> app`,
/// permits translated 5-tuple `10.10.0.250 -> 198.51.100.10:8443`) -> `server (198.51.100.10)`.
#[test]
fn multihop_zone_firewall_and_nat_boundary_tracks_pre_and_post_nat_tuples() {
    let mut fw_edge = NeutralConfig::new();
    add_v4(&mut fw_edge, "eth0", "192.0.2.1/24");
    add_v4(&mut fw_edge, "eth1", "10.10.0.1/24");
    add_zone(&mut fw_edge, "untrust", &["eth0"]);
    add_zone(&mut fw_edge, "dmz", &["eth1"]);
    fw_edge.routing.static_routes.push(static_route_v4(
        v4(198, 51, 100, 0, 24),
        Ipv4Addr::new(10, 10, 0, 2),
    ));
    fw_edge.security_mut().nat_rules.extend([
        NatRule {
            ip_protocol: Some(6),
            match_port: Some(443),
            translated_port: Some(8443),
            interface: Some("eth0".into()),
            ..nat_rule(
                "dnat-vip-https",
                NatDirection::Destination,
                NatKind::Static,
                Some("203.0.113.44/32"),
                Some("198.51.100.10/32"),
            )
        },
        NatRule {
            interface: Some("eth1".into()),
            ..nat_rule(
                "snat-dmz-egress",
                NatDirection::Source,
                NatKind::Static,
                Some("192.0.2.0/24"),
                Some("10.99.0.250/32"),
            )
        },
    ]);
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
    add_v4(&mut fw_app, "eth0", "10.10.0.2/24");
    add_v4(&mut fw_app, "eth1", "198.51.100.1/24");
    add_zone(&mut fw_app, "dmz", &["eth0"]);
    add_zone(&mut fw_app, "app", &["eth1"]);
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

    let snap = with_client_server(snap_from_models([("fw-edge", fw_edge), ("fw-app", fw_app)]));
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
    for (n, c) in [
        ("eth0", "192.0.2.1/24"),
        ("eth1", "10.1.0.1/24"),
        ("eth2", "10.2.0.1/24"),
    ] {
        add_v4(&mut r_edge, n, c);
    }
    r_edge.routing.static_routes.extend([
        static_route_v4(v4(198, 51, 100, 0, 24), Ipv4Addr::new(10, 1, 0, 2)),
        static_route_v4(v4(198, 51, 100, 0, 24), Ipv4Addr::new(10, 2, 0, 2)),
    ]);
    if edge_is_firewall {
        add_zone(&mut r_edge, "lan", &["eth0"]);
        add_zone(&mut r_edge, "transit", &["eth1", "eth2"]);
        r_edge.security_mut().zone_policies.push(Arc::new(
            ZonePolicyRule::new("edge-permit-https", AclAction::Permit)
                .with_src_zone("lan")
                .with_dst_zone("transit")
                .with_ip_protocol(IpProtocol::Tcp)
                .with_dst_port(PortRange::single(443)),
        ));
    }

    let make_fw = |left: u8, right: u8, rule_name: &str| {
        let mut fw = NeutralConfig::new();
        add_v4(&mut fw, "eth0", &format!("10.{left}.0.2/24"));
        add_v4(&mut fw, "eth1", &format!("10.{right}.0.1/24"));
        add_zone(&mut fw, "trust", &["eth0"]);
        add_zone(&mut fw, "untrust", &["eth1"]);
        fw.routing.static_routes.extend([
            static_route_v4(v4(198, 51, 100, 0, 24), Ipv4Addr::new(10, right, 0, 2)),
            static_route_v4(v4(192, 0, 2, 0, 24), Ipv4Addr::new(10, left, 0, 1)),
        ]);
        fw.security_mut().zone_policies.push(Arc::new(
            ZonePolicyRule::new(rule_name, AclAction::Permit)
                .with_src_zone("trust")
                .with_dst_zone("untrust")
                .with_ip_protocol(IpProtocol::Tcp)
                .with_dst_port(PortRange::single(443)),
        ));
        fw
    };

    let (fw1, fw2) = (
        make_fw(1, 11, "fw1-allow-https"),
        make_fw(2, 12, "fw2-allow-https"),
    );
    let mut r_core = NeutralConfig::new();
    for (n, c) in [
        ("eth0", "10.11.0.2/24"),
        ("eth1", "10.12.0.2/24"),
        ("eth2", "198.51.100.1/24"),
    ] {
        add_v4(&mut r_core, n, c);
    }
    if asymmetric_return {
        r_core.routing.static_routes.push(static_route_v4(
            v4(192, 0, 2, 0, 24),
            Ipv4Addr::new(10, 12, 0, 1),
        ));
    } else {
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

    with_client_server(snap_from_models([
        ("r-edge", r_edge),
        ("fw1", fw1),
        ("fw2", fw2),
        ("r-core", r_core),
    ]))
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
    add_v4(&mut fw, "eth0", "192.0.2.1/24");
    add_v4(&mut fw, "eth1", "198.51.100.1/24");
    add_zone(&mut fw, "trust", &["eth0"]);
    add_zone(&mut fw, "untrust", &["eth1"]);
    fw.security_mut().zone_policies.push(Arc::new(
        ZonePolicyRule::new("deny-ssh", AclAction::Deny)
            .with_src_zone("trust")
            .with_dst_zone("untrust")
            .with_ip_protocol(IpProtocol::Tcp)
            .with_dst_port(PortRange::single(22)),
    ));

    let residual_tree = Tree::from_str(
        Platform::CiscoIos,
        "policy-map type inspect global-policy\n",
    )
    .expect("parse residual tree");
    let residual = ResidualConfig::from_unconsumed(&residual_tree, &ConsumedNodes::default())
        .expect("build residual");
    let snap = with_client_server(
        NetworkSnapshot::new().with_device("fw1", NeutralDeviceConfig::new(fw, residual)),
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
        .find(|r| row_str(r, "device") == Some("fw1"))
        .expect("fw1 row in AnswerTable");
    assert_eq!(row_str(fw_row, "disposition"), Some("denied_out"));
    assert_eq!(row_str(fw_row, "matched_policy"), Some("deny-ssh"));
    assert_eq!(row_str(fw_row, "policy_action"), Some("deny"));
    assert_eq!(row_str(fw_row, "epistemic_verdict"), Some("conditional"));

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
