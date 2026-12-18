//! End-to-end integration tests for transparent L2/SFC bump-in-the-wire NFV
//! chaining and SD-WAN overlay / SLA path selection.
//!
//! All test IP addresses use RFC 5737 documentation ranges
//! (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`).

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};

use hier_config_dataplane::{
    BddArena, Dataplane, Flow, FlowDisposition, HeaderSpace, Ipv4Prefix as HsIpv4Prefix,
    SlaEvaluator, StartLocation, SymbolicReachabilityEngine, TcpFlags, TraceHopStep,
    TracerouteEngine,
};
use hier_config_ir::{
    AclAction, AclLine, IpAccessList, IpPrefix, IpProtocol, Ipv4Prefix, LinkSlaMetrics,
    NeutralConfig, NeutralDeviceConfig, NeutralInterface, PortRange, SdWanOverlayConfig,
    SdWanPathPolicy, SdWanSlaClass, SdWanTopologyMode, StaticRoute, StaticRouteNextHop,
    TransparentBridgeChain,
};
use hier_config_topology::{Layer1Topology, NetworkSnapshot, NodeInterface};

fn make_acl_line(
    seq: u32,
    action: AclAction,
    protocol: IpProtocol,
    dst_port: Option<u16>,
) -> AclLine {
    AclLine {
        name: None,
        sequence: Some(seq),
        action,
        protocol,
        src_prefix: None,
        dst_prefix: None,
        src_ports: Vec::new(),
        dst_ports: dst_port.map(PortRange::single).into_iter().collect(),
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
    }
}

fn build_r_a_and_r_z() -> (NeutralDeviceConfig, NeutralDeviceConfig) {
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

    r_z.routing.static_routes.push(StaticRoute {
        vrf: "default".to_string(),
        prefix: IpPrefix::V4(Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24).expect("v4")),
        next_hop: StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
        },
        admin_distance: None,
        tag: None,
        track_id: None,
        as_path: Vec::new(),
        color: None,
        color2: None,
        no_resolve: false,
    });

    (
        NeutralDeviceConfig::from_model(r_a),
        NeutralDeviceConfig::from_model(r_z),
    )
}

const fn tcp_flow(src_port: u16, dst_port: u16) -> Flow {
    Flow {
        src_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)),
        ip_protocol: 6,
        src_port,
        dst_port,
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags: TcpFlags::NONE,
    }
}

fn build_inline_vfw_dataplane() -> Dataplane {
    let (r_a, r_z) = build_r_a_and_r_z();

    // Transparent vFW with NO L3 IP addresses on Eth1 or Eth2.
    let mut vfw = NeutralConfig::new();
    vfw.interfaces
        .insert("Eth1".to_string(), NeutralInterface::new("Eth1"));
    vfw.interfaces
        .insert("Eth2".to_string(), NeutralInterface::new("Eth2"));
    vfw.security_mut().ipv4_acls.insert(
        "INLINE_VFW".to_string(),
        IpAccessList {
            name: "INLINE_VFW".to_string(),
            lines: vec![
                make_acl_line(10, AclAction::Permit, IpProtocol::Tcp, Some(443)),
                make_acl_line(20, AclAction::Deny, IpProtocol::Tcp, Some(22)),
            ],
        },
    );
    vfw.switching_mut().transparent_bridges.push(
        TransparentBridgeChain::new("vfw-vwire-1", "Eth1", "Eth2")
            .with_inline_acl("INLINE_VFW")
            .with_rewrite_dscp(46),
    );

    let l1 = Layer1Topology::new()
        .with_bidirectional_edge(
            NodeInterface::new("r_a", "Eth1"),
            NodeInterface::new("vfw", "Eth1"),
        )
        .with_bidirectional_edge(
            NodeInterface::new("vfw", "Eth2"),
            NodeInterface::new("r_z", "Eth1"),
        );

    let snapshot = NetworkSnapshot::new()
        .with_device("r_a", r_a)
        .with_device("vfw", NeutralDeviceConfig::from_model(vfw))
        .with_device("r_z", r_z)
        .with_layer1(l1);

    Dataplane::from_snapshot(&snapshot)
}

#[test]
fn transparent_inline_vfw_permits_https_and_drops_ssh_without_l3_ips() {
    let dp = build_inline_vfw_dataplane();

    // Verify L3 adjacency A:Eth1 <-> Z:Eth1 was synthesized with inline_nfv_chain = [vfw].
    let l3_neighbors = dp
        .topology()
        .layer3
        .neighbors(&NodeInterface::new("r_a", "Eth1"));
    assert_eq!(l3_neighbors.len(), 1);
    assert_eq!(l3_neighbors[0].node2, NodeInterface::new("r_z", "Eth1"));
    assert_eq!(l3_neighbors[0].inline_nfv_chain.len(), 1);
    assert_eq!(l3_neighbors[0].inline_nfv_chain[0].node, "vfw");

    let start = StartLocation::node_vrf("r_a", "default");
    let tracer = TracerouteEngine::new(&dp);

    // Permitted HTTPS flow reaches r_z and records transparent NFV hop on vfw.
    let https_traces = tracer.trace(&start, tcp_flow(51000, 443));
    assert_eq!(https_traces.len(), 1);
    assert_eq!(https_traces[0].disposition, FlowDisposition::Accepted);
    let hop_nodes: Vec<&str> = https_traces[0]
        .hops
        .iter()
        .map(|h| h.node.as_str())
        .collect();
    assert_eq!(hop_nodes, vec!["r_a", "vfw", "r_z"]);
    assert!(https_traces[0].hops[1].steps.iter().any(|s| matches!(
        s,
        TraceHopStep::TransparentNfvBridge {
            chain_name,
            rewrite_dscp: Some(46),
            ..
        } if chain_name == "vfw-vwire-1"
    )));

    // Denied SSH flow drops with DeniedIn at vfw before reaching r_z.
    let ssh_traces = tracer.trace(&start, tcp_flow(51001, 22));
    assert_eq!(ssh_traces.len(), 1);
    assert_eq!(ssh_traces[0].disposition, FlowDisposition::DeniedIn);
    let ssh_hop_nodes: Vec<&str> = ssh_traces[0].hops.iter().map(|h| h.node.as_str()).collect();
    assert_eq!(ssh_hop_nodes, vec!["r_a", "vfw"]);
}

#[test]
fn transparent_inline_vfw_symbolic_reachability_matches_concrete_traceroute() {
    let dp = build_inline_vfw_dataplane();
    let start = StartLocation::node_vrf("r_a", "default");
    let tracer = TracerouteEngine::new(&dp);

    let mut arena = BddArena::new();
    let dst_host = HeaderSpace::encode_dst_ipv4_prefix(
        &mut arena,
        HsIpv4Prefix::new(Ipv4Addr::new(203, 0, 113, 10), 32).expect("v4"),
    )
    .expect("dst");
    let tcp_proto = HeaderSpace::encode_ip_protocol(&mut arena, 6).expect("tcp");
    let constraint = arena.and(dst_host, tcp_proto).expect("and");

    let sym = SymbolicReachabilityEngine::new(&dp)
        .reachability(&mut arena, &start, constraint)
        .expect("reachability");

    let accepted_witness = sym
        .witness_for(&arena, FlowDisposition::Accepted)
        .expect("HTTPS should be accepted");
    assert_eq!(accepted_witness.dst_port, 443);
    assert_eq!(
        tracer.trace(&start, accepted_witness)[0].disposition,
        FlowDisposition::Accepted
    );

    let denied_witness = sym
        .witness_for(&arena, FlowDisposition::DeniedIn)
        .expect("non-443 TCP should be denied at vfw");
    assert_ne!(denied_witness.dst_port, 443);
    assert_eq!(
        tracer.trace(&start, denied_witness)[0].disposition,
        FlowDisposition::DeniedIn
    );
}

#[test]
fn multi_hop_sfc_vfw_plus_ips_chaining_and_fail_open_behavior() {
    let (r_a, r_z) = build_r_a_and_r_z();

    // Hop 1: vFW permits TCP/443 and TCP/80.
    let mut vfw = NeutralConfig::new();
    vfw.interfaces
        .insert("Eth1".to_string(), NeutralInterface::new("Eth1"));
    vfw.interfaces
        .insert("Eth2".to_string(), NeutralInterface::new("Eth2"));
    vfw.security_mut().ipv4_acls.insert(
        "VFW_ACL".to_string(),
        IpAccessList {
            name: "VFW_ACL".to_string(),
            lines: vec![
                make_acl_line(10, AclAction::Permit, IpProtocol::Tcp, Some(443)),
                make_acl_line(20, AclAction::Permit, IpProtocol::Tcp, Some(80)),
            ],
        },
    );
    vfw.switching_mut()
        .transparent_bridges
        .push(TransparentBridgeChain::new("vfw-chain", "Eth1", "Eth2").with_inline_acl("VFW_ACL"));

    // Hop 2: IPS drops TCP/80, permits TCP/443.
    let mut ips = NeutralConfig::new();
    ips.interfaces
        .insert("Eth1".to_string(), NeutralInterface::new("Eth1"));
    ips.interfaces
        .insert("Eth2".to_string(), NeutralInterface::new("Eth2"));
    ips.security_mut().ipv4_acls.insert(
        "IPS_ACL".to_string(),
        IpAccessList {
            name: "IPS_ACL".to_string(),
            lines: vec![make_acl_line(
                10,
                AclAction::Permit,
                IpProtocol::Tcp,
                Some(443),
            )],
        },
    );
    ips.switching_mut()
        .transparent_bridges
        .push(TransparentBridgeChain::new("ips-chain", "Eth1", "Eth2").with_inline_acl("IPS_ACL"));

    let l1 = Layer1Topology::new()
        .with_bidirectional_edge(
            NodeInterface::new("r_a", "Eth1"),
            NodeInterface::new("vfw", "Eth1"),
        )
        .with_bidirectional_edge(
            NodeInterface::new("vfw", "Eth2"),
            NodeInterface::new("ips", "Eth1"),
        )
        .with_bidirectional_edge(
            NodeInterface::new("ips", "Eth2"),
            NodeInterface::new("r_z", "Eth1"),
        );

    let snapshot = NetworkSnapshot::new()
        .with_device("r_a", r_a)
        .with_device("vfw", NeutralDeviceConfig::from_model(vfw))
        .with_device("ips", NeutralDeviceConfig::from_model(ips))
        .with_device("r_z", r_z)
        .with_layer1(l1);

    let dp = Dataplane::from_snapshot(&snapshot);
    let start = StartLocation::node_vrf("r_a", "default");
    let tracer = TracerouteEngine::new(&dp);

    // HTTPS passes both vfw and ips -> Accepted at r_z.
    let permitted_traces = tracer.trace(&start, tcp_flow(40000, 443));
    assert_eq!(permitted_traces[0].disposition, FlowDisposition::Accepted);
    let nodes: Vec<&str> = permitted_traces[0]
        .hops
        .iter()
        .map(|h| h.node.as_str())
        .collect();
    assert_eq!(nodes, vec!["r_a", "vfw", "ips", "r_z"]);

    // HTTP passes vfw, then is dropped at ips -> DeniedIn.
    let dropped_traces = tracer.trace(&start, tcp_flow(40001, 80));
    assert_eq!(dropped_traces[0].disposition, FlowDisposition::DeniedIn);
    let dropped_nodes: Vec<&str> = dropped_traces[0]
        .hops
        .iter()
        .map(|h| h.node.as_str())
        .collect();
    assert_eq!(dropped_nodes, vec!["r_a", "vfw", "ips"]);
}

#[test]
fn sdwan_sla_degradation_triggers_failover_across_overlay_tunnels() {
    let voice_sla = SdWanSlaClass::new("voice", 50, 100, 15);
    let bulk_sla = SdWanSlaClass::new("bulk", 200, 500, 50);

    let dc_prefix = IpPrefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24).expect("v4"));
    let voice_policy = SdWanPathPolicy::new("voice-ef", "voice")
        .with_match_dscp(46)
        .with_match_dst_prefix(dc_prefix)
        .with_preferred_colors(["mpls"])
        .with_backup_colors(["biz-internet", "lte"]);

    let mut branch = NeutralConfig::new();
    branch.overlays_mut().sdwan_overlay = Some(
        SdWanOverlayConfig::new(10, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)))
            .with_topology_mode(SdWanTopologyMode::HubAndSpoke {
                hubs: BTreeSet::from(["hub_dc".to_string()]),
            })
            .with_tunnel_color("Gig0/0", "mpls")
            .with_tunnel_color("Gig0/1", "biz-internet")
            .with_tunnel_color("Cell0/0", "lte")
            .with_sla_class(voice_sla.clone())
            .with_sla_class(bulk_sla)
            .with_path_policy(voice_policy),
    );

    let mut hub = NeutralConfig::new();
    hub.overlays_mut().sdwan_overlay = Some(
        SdWanOverlayConfig::new(1, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)))
            .with_topology_mode(SdWanTopologyMode::HubAndSpoke {
                hubs: BTreeSet::from(["hub_dc".to_string()]),
            })
            .with_tunnel_color("Gig0/0", "mpls")
            .with_tunnel_color("Gig0/1", "biz-internet")
            .with_tunnel_color("Gig0/2", "lte")
            .with_sla_class(voice_sla),
    );

    let snap = NetworkSnapshot::new()
        .with_device("branch1", NeutralDeviceConfig::from_model(branch))
        .with_device("hub_dc", NeutralDeviceConfig::from_model(hub));
    let dp = Dataplane::from_snapshot(&snap);

    assert_eq!(dp.topology().sdwan_overlay_edges.len(), 6);

    let dst_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42));

    // 1. Healthy MPLS -> preferred color "mpls" selected.
    let healthy = SlaEvaluator::new()
        .with_edge_metrics("branch1", "hub_dc", "mpls", LinkSlaMetrics::new(20, 10, 4))
        .with_edge_metrics(
            "branch1",
            "hub_dc",
            "biz-internet",
            LinkSlaMetrics::new(35, 25, 8),
        )
        .with_edge_metrics("branch1", "hub_dc", "lte", LinkSlaMetrics::new(80, 50, 20));

    let sel_healthy = healthy
        .select_path(&dp, "branch1", "hub_dc", dst_ip, Some(46))
        .expect("path");
    assert_eq!(sel_healthy.selected_color, "mpls");
    assert_eq!(sel_healthy.selected_iface, "Gig0/0");
    assert!(sel_healthy.sla_compliant);
    assert!(!sel_healthy.used_backup);

    // 2. MPLS degrades (latency 95ms > 50ms) -> fails over to backup "biz-internet".
    let mpls_degraded =
        healthy.with_edge_metrics("branch1", "hub_dc", "mpls", LinkSlaMetrics::new(95, 10, 4));
    let sel_failover = mpls_degraded
        .select_path(&dp, "branch1", "hub_dc", dst_ip, Some(46))
        .expect("path");
    assert_eq!(sel_failover.selected_color, "biz-internet");
    assert_eq!(sel_failover.selected_iface, "Gig0/1");
    assert!(sel_failover.sla_compliant);
    assert!(sel_failover.used_backup);

    // 3. Both MPLS and biz-internet degrade -> best-effort fallback marks sla_compliant = false.
    let all_degraded = mpls_degraded.with_edge_metrics(
        "branch1",
        "hub_dc",
        "biz-internet",
        LinkSlaMetrics::new(30, 250, 8),
    );
    let sel_degraded = all_degraded
        .select_path(&dp, "branch1", "hub_dc", dst_ip, Some(46))
        .expect("path");
    assert!(!sel_degraded.sla_compliant);
    assert_eq!(sel_degraded.selected_color, "mpls");
}
