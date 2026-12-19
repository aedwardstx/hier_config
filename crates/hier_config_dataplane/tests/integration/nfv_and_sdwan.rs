//! End-to-end integration tests for transparent L2/SFC bump-in-the-wire NFV
//! chaining and SD-WAN overlay / SLA path selection.
//!
//! All test IP addresses use RFC 5737 documentation ranges
//! (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`).

use std::collections::BTreeSet;
use std::net::Ipv4Addr;

use hier_config_dataplane::{
    BddArena, Dataplane, Flow, FlowDisposition, SlaEvaluator, StartLocation,
    SymbolicReachabilityEngine, TcpFlags, TraceHopStep, TracerouteEngine,
};
use hier_config_ir::{
    AclAction, AclLine, IpProtocol, LinkSlaMetrics, NeutralConfig, NeutralDeviceConfig,
    NeutralInterface, PortRange, SdWanOverlayConfig, SdWanPathPolicy, SdWanSlaClass,
    SdWanTopologyMode, TransparentBridgeChain,
};
use hier_config_topology::{Layer1Topology, NetworkSnapshot, NodeInterface};

use crate::common::{
    bdd_dst_v4, bdd_proto, dataplane_from_models, empty_acl_line, flow_with, from_model,
    insert_acl, ip_pfx, ip4, model_with_ifaces, static_ip,
};

fn make_acl_line(
    seq: u32,
    action: AclAction,
    protocol: IpProtocol,
    dst_port: Option<u16>,
) -> AclLine {
    AclLine {
        sequence: Some(seq),
        protocol,
        dst_ports: dst_port.map(PortRange::single).into_iter().collect(),
        ..empty_acl_line(action)
    }
}

fn build_r_a_and_r_z() -> (NeutralDeviceConfig, NeutralDeviceConfig) {
    let mut r_a = model_with_ifaces(
        "r_a",
        &[("Loopback0", "198.51.100.1/32"), ("Eth1", "192.0.2.1/30")],
    );
    r_a.routing.static_routes.push(static_ip(
        "default",
        "203.0.113.0/24",
        Ipv4Addr::new(192, 0, 2, 2),
    ));

    let mut r_z = model_with_ifaces(
        "r_z",
        &[("Eth1", "192.0.2.2/30"), ("Loopback0", "203.0.113.10/32")],
    );
    r_z.routing.static_routes.push(static_ip(
        "default",
        "198.51.100.0/24",
        Ipv4Addr::new(192, 0, 2, 1),
    ));
    (from_model(r_a), from_model(r_z))
}

fn make_transparent_nfv(
    acl_name: &str,
    chain_name: &str,
    rewrite_dscp: Option<u8>,
    lines: Vec<AclLine>,
) -> NeutralDeviceConfig {
    let mut cfg = NeutralConfig::new();
    for if_name in ["Eth1", "Eth2"] {
        cfg.interfaces
            .insert(if_name.to_string(), NeutralInterface::new(if_name));
    }
    insert_acl(&mut cfg, acl_name, lines);
    let mut chain =
        TransparentBridgeChain::new(chain_name, "Eth1", "Eth2").with_inline_acl(acl_name);
    if let Some(dscp) = rewrite_dscp {
        chain = chain.with_rewrite_dscp(dscp);
    }
    cfg.switching_mut().transparent_bridges.push(chain);
    from_model(cfg)
}

const fn tcp_flow(src_port: u16, dst_port: u16) -> Flow {
    flow_with(
        ip4(198, 51, 100, 1),
        ip4(203, 0, 113, 10),
        6,
        src_port,
        dst_port,
        TcpFlags::NONE,
    )
}

fn build_l1_bi(edges: &[(&str, &str, &str, &str)]) -> Layer1Topology {
    edges
        .iter()
        .fold(Layer1Topology::new(), |l1, &(a, ai, b, bi)| {
            l1.with_bidirectional_edge(NodeInterface::new(a, ai), NodeInterface::new(b, bi))
        })
}

fn build_inline_vfw_dataplane() -> Dataplane {
    let (r_a, r_z) = build_r_a_and_r_z();
    let vfw = make_transparent_nfv(
        "INLINE_VFW",
        "vfw-vwire-1",
        Some(46),
        vec![
            make_acl_line(10, AclAction::Permit, IpProtocol::Tcp, Some(443)),
            make_acl_line(20, AclAction::Deny, IpProtocol::Tcp, Some(22)),
        ],
    );
    let l1 = build_l1_bi(&[
        ("r_a", "Eth1", "vfw", "Eth1"),
        ("vfw", "Eth2", "r_z", "Eth1"),
    ]);
    let snapshot = NetworkSnapshot::new()
        .with_device("r_a", r_a)
        .with_device("vfw", vfw)
        .with_device("r_z", r_z)
        .with_layer1(l1);
    Dataplane::from_snapshot(&snapshot)
}

fn hop_nodes(trace: &hier_config_dataplane::Trace) -> Vec<&str> {
    trace.hops.iter().map(|h| h.node.as_str()).collect()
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
    assert_eq!(hop_nodes(&https_traces[0]), vec!["r_a", "vfw", "r_z"]);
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
    assert_eq!(hop_nodes(&ssh_traces[0]), vec!["r_a", "vfw"]);
}

#[test]
fn transparent_inline_vfw_symbolic_reachability_matches_concrete_traceroute() {
    let dp = build_inline_vfw_dataplane();
    let start = StartLocation::node_vrf("r_a", "default");
    let tracer = TracerouteEngine::new(&dp);

    let mut arena = BddArena::new();
    let dst_host = bdd_dst_v4(&mut arena, "203.0.113.10/32");
    let tcp_proto = bdd_proto(&mut arena, 6);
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

    let vfw = make_transparent_nfv(
        "VFW_ACL",
        "vfw-chain",
        None,
        vec![
            make_acl_line(10, AclAction::Permit, IpProtocol::Tcp, Some(443)),
            make_acl_line(20, AclAction::Permit, IpProtocol::Tcp, Some(80)),
        ],
    );
    let ips = make_transparent_nfv(
        "IPS_ACL",
        "ips-chain",
        None,
        vec![make_acl_line(
            10,
            AclAction::Permit,
            IpProtocol::Tcp,
            Some(443),
        )],
    );

    let l1 = build_l1_bi(&[
        ("r_a", "Eth1", "vfw", "Eth1"),
        ("vfw", "Eth2", "ips", "Eth1"),
        ("ips", "Eth2", "r_z", "Eth1"),
    ]);
    let snapshot = NetworkSnapshot::new()
        .with_device("r_a", r_a)
        .with_device("vfw", vfw)
        .with_device("ips", ips)
        .with_device("r_z", r_z)
        .with_layer1(l1);

    let dp = Dataplane::from_snapshot(&snapshot);
    let start = StartLocation::node_vrf("r_a", "default");
    let tracer = TracerouteEngine::new(&dp);

    // HTTPS passes both vfw and ips -> Accepted at r_z.
    let permitted_traces = tracer.trace(&start, tcp_flow(40000, 443));
    assert_eq!(permitted_traces[0].disposition, FlowDisposition::Accepted);
    assert_eq!(
        hop_nodes(&permitted_traces[0]),
        vec!["r_a", "vfw", "ips", "r_z"]
    );

    // HTTP passes vfw, then is dropped at ips -> DeniedIn.
    let dropped_traces = tracer.trace(&start, tcp_flow(40001, 80));
    assert_eq!(dropped_traces[0].disposition, FlowDisposition::DeniedIn);
    assert_eq!(hop_nodes(&dropped_traces[0]), vec!["r_a", "vfw", "ips"]);
}

#[test]
fn sdwan_sla_degradation_triggers_failover_across_overlay_tunnels() {
    let voice_sla = SdWanSlaClass::new("voice", 50, 100, 15);
    let bulk_sla = SdWanSlaClass::new("bulk", 200, 500, 50);

    let voice_policy = SdWanPathPolicy::new("voice-ef", "voice")
        .with_match_dscp(46)
        .with_match_dst_prefix(ip_pfx("203.0.113.0/24"))
        .with_preferred_colors(["mpls"])
        .with_backup_colors(["biz-internet", "lte"]);

    let mut branch = NeutralConfig::new();
    branch.overlays_mut().sdwan_overlay = Some(
        SdWanOverlayConfig::new(10, ip4(192, 0, 2, 10))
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
        SdWanOverlayConfig::new(1, ip4(192, 0, 2, 1))
            .with_topology_mode(SdWanTopologyMode::HubAndSpoke {
                hubs: BTreeSet::from(["hub_dc".to_string()]),
            })
            .with_tunnel_color("Gig0/0", "mpls")
            .with_tunnel_color("Gig0/1", "biz-internet")
            .with_tunnel_color("Gig0/2", "lte")
            .with_sla_class(voice_sla),
    );

    let dp = dataplane_from_models([("branch1", branch), ("hub_dc", hub)]);
    assert_eq!(dp.topology().sdwan_overlay_edges.len(), 6);

    let dst_ip = ip4(203, 0, 113, 42);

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
