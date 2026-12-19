//! End-to-end verification tests for `NfvChainsQuestion`, `SdWanPathsQuestion`,
//! and `assert_traffic_traverses_nfv`.
//!
//! Uses RFC 5737 documentation IP addresses.

use std::net::{IpAddr, Ipv4Addr};

use hier_config_dataplane::{Dataplane, Flow, SlaEvaluator, StartLocation, TcpFlags};
use hier_config_ir::{
    AclAction, AclLine, IpAccessList, IpPrefix, IpProtocol, Ipv4Prefix, LinkSlaMetrics,
    NeutralConfig, NeutralDeviceConfig, NeutralInterface, PortRange, SdWanOverlayConfig,
    SdWanPathPolicy, SdWanSlaClass, StaticRoute, StaticRouteNextHop, TransparentBridgeChain,
};
use hier_config_questions::{
    AnswerValue, NfvChainsQuestion, SdWanPathsQuestion, assert_traffic_traverses_nfv,
};
use hier_config_topology::{Layer1Topology, NetworkSnapshot, NodeInterface};

#[test]
fn assert_traffic_traverses_nfv_verifies_network_a_to_z_inline_inspection() {
    let mut r_a = NeutralConfig::new();
    let mut a_lo = NeutralInterface::new("Loopback0");
    a_lo.l3_mut()
        .ipv4_addresses
        .push(Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 1), 32).expect("v4"));
    r_a.interfaces.insert("Loopback0".to_string(), a_lo);
    let mut a_eth = NeutralInterface::new("Eth1");
    a_eth
        .l3_mut()
        .ipv4_addresses
        .push(Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 1), 30).expect("v4"));
    r_a.interfaces.insert("Eth1".to_string(), a_eth);
    r_a.routing.static_routes.push(StaticRoute {
        vrf: "default".to_string(),
        prefix: IpPrefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24).expect("v4")),
        next_hop: StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)),
        },
        admin_distance: None,
        tag: None,
        track_id: None,
        as_path: Vec::new(),
        color: None,
        color2: None,
        no_resolve: false,
    });

    let mut vfw = NeutralConfig::new();
    vfw.interfaces
        .insert("Eth1".to_string(), NeutralInterface::new("Eth1"));
    vfw.interfaces
        .insert("Eth2".to_string(), NeutralInterface::new("Eth2"));
    vfw.security_mut().ipv4_acls.insert(
        "INLINE_IPS".to_string(),
        IpAccessList {
            name: "INLINE_IPS".to_string(),
            lines: vec![AclLine {
                name: Some("allow-https".to_string()),
                sequence: Some(10),
                action: AclAction::Permit,
                protocol: IpProtocol::Tcp,
                src_prefix: None,
                dst_prefix: None,
                src_ports: Vec::new(),
                dst_ports: vec![PortRange::single(443)],
                tcp_flags: None,
                icmp_type: None,
                icmp_code: None,
                log: false,
                src_object_group: None,
                dst_object_group: None,
                service_object_group: None,
                dscps: Vec::new(),
                ttl: None,
                tracked: false,
                interface_match: None,
            }],
        },
    );
    vfw.switching_mut().transparent_bridges.push(
        TransparentBridgeChain::new("ips-wire", "Eth1", "Eth2").with_inline_acl("INLINE_IPS"),
    );

    let mut r_z = NeutralConfig::new();
    let mut z_eth = NeutralInterface::new("Eth1");
    z_eth
        .l3_mut()
        .ipv4_addresses
        .push(Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 2), 30).expect("v4"));
    r_z.interfaces.insert("Eth1".to_string(), z_eth);
    let mut z_lo = NeutralInterface::new("Loopback0");
    z_lo.l3_mut()
        .ipv4_addresses
        .push(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 10), 32).expect("v4"));
    r_z.interfaces.insert("Loopback0".to_string(), z_lo);

    let l1 = Layer1Topology::new()
        .with_bidirectional_edge(
            NodeInterface::new("r_a", "Eth1"),
            NodeInterface::new("ips_inline", "Eth1"),
        )
        .with_bidirectional_edge(
            NodeInterface::new("ips_inline", "Eth2"),
            NodeInterface::new("r_z", "Eth1"),
        );

    let snap = NetworkSnapshot::new()
        .with_device("r_a", NeutralDeviceConfig::from_model(r_a))
        .with_device("ips_inline", NeutralDeviceConfig::from_model(vfw))
        .with_device("r_z", NeutralDeviceConfig::from_model(r_z))
        .with_layer1(l1);

    let dp = Dataplane::from_snapshot(&snap);

    let chains = NfvChainsQuestion::new().execute(&dp);
    assert_eq!(chains.len(), 2);

    let start = StartLocation::node_vrf("r_a", "default");
    let https_flow = Flow {
        src_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)),
        ip_protocol: 6,
        src_port: 55000,
        dst_port: 443,
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags: TcpFlags::NONE,
    };
    let res = assert_traffic_traverses_nfv(&dp, &start, https_flow, "ips_inline");
    assert!(res.is_passed(), "{res}");

    let wrong_node = assert_traffic_traverses_nfv(&dp, &start, https_flow, "other_fw");
    assert!(wrong_node.is_failed());
}

#[test]
fn sdwan_paths_question_full_mesh_healthy_and_failover() {
    let sla = SdWanSlaClass::new("critical", 40, 50, 10);
    let policy = SdWanPathPolicy::new("app-critical", "critical")
        .with_match_dscp(34)
        .with_preferred_colors(["mpls"])
        .with_backup_colors(["biz-internet"]);

    let mut site_a = NeutralConfig::new();
    site_a.overlays_mut().sdwan_overlay = Some(
        SdWanOverlayConfig::new(1, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)))
            .with_tunnel_color("Gig0/0", "mpls")
            .with_tunnel_color("Gig0/1", "biz-internet")
            .with_sla_class(sla.clone())
            .with_path_policy(policy),
    );

    let mut site_b = NeutralConfig::new();
    site_b.overlays_mut().sdwan_overlay = Some(
        SdWanOverlayConfig::new(2, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)))
            .with_tunnel_color("Gig0/0", "mpls")
            .with_tunnel_color("Gig0/1", "biz-internet")
            .with_sla_class(sla),
    );

    let snap = NetworkSnapshot::new()
        .with_device("site_a", NeutralDeviceConfig::from_model(site_a))
        .with_device("site_b", NeutralDeviceConfig::from_model(site_b));
    let dp = Dataplane::from_snapshot(&snap);

    let eval_healthy = SlaEvaluator::new()
        .with_color_metrics("mpls", LinkSlaMetrics::new(15, 0, 2))
        .with_color_metrics("biz-internet", LinkSlaMetrics::new(25, 10, 5));

    let q = SdWanPathsQuestion::new()
        .with_src_nodes(vec!["site_a".to_string()])
        .with_dscp(34);
    let t_healthy = q.execute(&dp, &eval_healthy);
    assert_eq!(t_healthy.len(), 1);
    assert_eq!(
        t_healthy.rows()[0]
            .get("selected_color")
            .and_then(AnswerValue::as_str),
        Some("mpls")
    );
    assert_eq!(
        t_healthy.rows()[0]
            .get("used_backup")
            .and_then(AnswerValue::as_bool),
        Some(false)
    );

    // Degrade MPLS jitter above 10ms threshold -> switches to biz-internet.
    let eval_jitter = eval_healthy.with_color_metrics("mpls", LinkSlaMetrics::new(15, 0, 25));
    let t_failover = q.execute(&dp, &eval_jitter);
    assert_eq!(t_failover.len(), 1);
    assert_eq!(
        t_failover.rows()[0]
            .get("selected_color")
            .and_then(AnswerValue::as_str),
        Some("biz-internet")
    );
    assert_eq!(
        t_failover.rows()[0]
            .get("used_backup")
            .and_then(AnswerValue::as_bool),
        Some(true)
    );
}
