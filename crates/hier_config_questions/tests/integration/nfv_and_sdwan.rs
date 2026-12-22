//! End-to-end verification tests for `NfvChainsQuestion`, `SdWanPathsQuestion`,
//! and `assert_traffic_traverses_nfv`.
//!
//! Uses RFC 5737 documentation IP addresses.

use std::net::{IpAddr, Ipv4Addr};

use crate::common::{
    add_ipv4_acl, add_v4_many, ipv4_line, row_bool, row_str, snap_from_models, static_route_v4,
    tcp_flow, v4,
};
use hier_config_dataplane::{Dataplane, SlaEvaluator, StartLocation};
use hier_config_ir::{
    AclAction, AclLine, IpProtocol, LinkSlaMetrics, NeutralConfig, NeutralInterface, PortRange,
    SdWanOverlayConfig, SdWanPathPolicy, SdWanSlaClass, TransparentBridgeChain,
};
use hier_config_questions::{NfvChainsQuestion, SdWanPathsQuestion, assert_traffic_traverses_nfv};
use hier_config_topology::{Layer1Topology, NodeInterface};

#[test]
fn assert_traffic_traverses_nfv_verifies_network_a_to_z_inline_inspection() {
    let mut r_a = NeutralConfig::new();
    add_v4_many(
        &mut r_a,
        &[("Loopback0", "198.51.100.1/32"), ("Eth1", "192.0.2.1/30")],
    );
    r_a.routing_mut().static_routes.push(static_route_v4(
        v4(203, 0, 113, 0, 24),
        Ipv4Addr::new(192, 0, 2, 2),
    ));

    let mut vfw = NeutralConfig::new();
    for n in ["Eth1", "Eth2"] {
        vfw.interfaces
            .insert(n.to_string(), NeutralInterface::new(n));
    }
    add_ipv4_acl(
        &mut vfw,
        "INLINE_IPS",
        vec![AclLine {
            name: Some("allow-https".to_string()),
            sequence: Some(10),
            dst_ports: vec![PortRange::single(443)],
            ..ipv4_line(AclAction::Permit, IpProtocol::Tcp)
        }],
    );
    vfw.switching_mut().transparent_bridges.push(
        TransparentBridgeChain::new("ips-wire", "Eth1", "Eth2").with_inline_acl("INLINE_IPS"),
    );

    let mut r_z = NeutralConfig::new();
    add_v4_many(
        &mut r_z,
        &[("Eth1", "192.0.2.2/30"), ("Loopback0", "203.0.113.10/32")],
    );

    let l1 = Layer1Topology::new()
        .with_bidirectional_edge(
            NodeInterface::new("r_a", "Eth1"),
            NodeInterface::new("ips_inline", "Eth1"),
        )
        .with_bidirectional_edge(
            NodeInterface::new("ips_inline", "Eth2"),
            NodeInterface::new("r_z", "Eth1"),
        );

    let snap = snap_from_models([("r_a", r_a), ("ips_inline", vfw), ("r_z", r_z)]).with_layer1(l1);
    let dp = Dataplane::from_snapshot(&snap);

    assert_eq!(NfvChainsQuestion::new().execute(&dp).len(), 2);

    let start = StartLocation::node_vrf("r_a", "default");
    let https_flow = tcp_flow(
        Ipv4Addr::new(198, 51, 100, 1),
        Ipv4Addr::new(203, 0, 113, 10),
        55000,
        443,
    );
    let res = assert_traffic_traverses_nfv(&dp, &start, https_flow, "ips_inline");
    assert!(res.is_passed(), "{res}");
    assert!(assert_traffic_traverses_nfv(&dp, &start, https_flow, "other_fw").is_failed());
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

    let snap = snap_from_models([("site_a", site_a), ("site_b", site_b)]);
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
        row_str(&t_healthy.rows()[0], "selected_color"),
        Some("mpls")
    );
    assert_eq!(row_bool(&t_healthy.rows()[0], "used_backup"), Some(false));

    // Degrade MPLS jitter above 10ms threshold -> switches to biz-internet.
    let eval_jitter = eval_healthy.with_color_metrics("mpls", LinkSlaMetrics::new(15, 0, 25));
    let t_failover = q.execute(&dp, &eval_jitter);
    assert_eq!(t_failover.len(), 1);
    assert_eq!(
        row_str(&t_failover.rows()[0], "selected_color"),
        Some("biz-internet")
    );
    assert_eq!(row_bool(&t_failover.rows()[0], "used_backup"), Some(true));
}
