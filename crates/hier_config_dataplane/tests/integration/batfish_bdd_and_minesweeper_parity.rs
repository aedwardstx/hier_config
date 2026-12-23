//! Upstream Batfish BDD Reachability (`bddreachability/*Test.java`) and Minesweeper
//! BGP Route-Policy (`minesweeper/*Test.java`) behavioral parity suite.
//!
//! All tests are self-contained (no `BATFISH_CORPUS_DIR` required) and verify exact
//! symbolic/concrete equivalence against `TracerouteEngine` and `evaluate_route_policy_full`.

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::sync::Arc;

use hier_config_dataplane::{
    Dataplane, FlowDisposition, ResolvedPbrAction, StartLocation, SymbolicReachabilityEngine,
    TraceHopStep, TracerouteEngine, partition_symbolic_nat, partition_symbolic_pbr,
    symbolic_preimage_ipv4, symbolic_rewrite_ipv4,
};
use hier_config_forwarding::build_return_flow;
use hier_config_ir::{
    AclAction, BgpOrigin, BgpPeerGroup, BgpProcess, DEFAULT_VRF, IpProtocol, NatDirection, NatKind,
    NeutralConfig, PbrPolicy, PortRange as IrPortRange, RoutePolicyAction, RoutePolicyStatement,
    StaticRouteNextHop, ZonePolicyRule, matches_as_path_regex,
};
use hier_config_minesweeper::{
    PrefixSpaceConstraint, RoutePolicyDirection, compare_peer_group_policies,
    compare_route_policies,
};
use hier_config_symbolic::{BddArena, BddId, Flow, HeaderSpace};

use crate::common::{
    add_as_path_list, add_pl, add_zones, attach_acl, bdd_and, bdd_and_all, bdd_dst_port,
    bdd_dst_v4, bdd_or, bdd_proto, bdd_src_v4, brc, dataplane_from_models, deny_rp, empty_acl_line,
    eval_rp, fw_two_hosts, insert_acl, insert_community_list, insert_permit_policy, insert_policy,
    insert_prefix_list, insert_vrf, ip_pfx, make_nat_rule, model_with_ifaces, pbr_entry, permit_rp,
    pl_entry, proto_port_line, router_v4, rp_stmt, src_acl_line, static_discard, static_iface,
    static_ip, static_route, sym_reach, tcp_flow_v4, tcp_port_line, v4_pfx, v4a, violated_rp,
};

fn check_witness(
    dp: &Dataplane,
    start: &StartLocation,
    arena: &BddArena,
    reach: &hier_config_dataplane::ReachabilityResult,
    disposition: FlowDisposition,
) -> Flow {
    let witness = reach
        .witness_for(arena, disposition)
        .unwrap_or_else(|| panic!("expected witness for disposition {disposition:?}"));
    let traces = TracerouteEngine::new(dp).trace(start, witness);
    assert!(
        traces.iter().any(|t| t.disposition == disposition),
        "witness {witness:?} did not reproduce {disposition:?}; got traces: {traces:?}"
    );
    witness
}

fn check_witnesses(
    dp: &Dataplane,
    start: &StartLocation,
    arena: &BddArena,
    reach: &hier_config_dataplane::ReachabilityResult,
    disps: &[FlowDisposition],
) {
    for &d in disps {
        check_witness(dp, start, arena, reach, d);
    }
}

// PART A: Batfish BDD Reachability Parity (`bddreachability/*Test.java`)

fn build_multi_hop_ecmp_dp() -> Dataplane {
    let mut r1 = router_v4(
        "r1",
        "Gi0/0=10.0.12.1/30;Gi0/1=10.0.13.1/30;Gi0/2=192.0.2.1/24",
        &[
            ("198.51.100.10/32", "10.0.12.2"),
            ("198.51.100.10/32", "10.0.13.2"),
        ],
    );
    insert_vrf(&mut r1, "tenant");
    r1.interfaces.get_mut("Gi0/2").expect("Gi0/2").l3_mut().vrf = Some("tenant".to_string());
    r1.routing_mut().static_routes.extend([
        static_route(
            "tenant",
            "198.51.100.10/32",
            StaticRouteNextHop::NextVrf {
                vrf: DEFAULT_VRF.to_string(),
            },
        ),
        static_discard("tenant", "203.0.113.0/24"),
    ]);

    let deny_telnet = || {
        vec![
            tcp_port_line(AclAction::Deny, 23),
            empty_acl_line(AclAction::Permit),
        ]
    };
    let mut r2 = router_v4(
        "r2",
        "Gi0/0=10.0.12.2/30;Gi0/1=10.0.24.1/30",
        &[("198.51.100.10/32", "10.0.24.2")],
    );
    attach_acl(&mut r2, "Gi0/0", "DENY_TELNET", true, deny_telnet());
    let mut r3 = router_v4(
        "r3",
        "Gi0/0=10.0.13.2/30;Gi0/1=10.0.34.1/30",
        &[("198.51.100.10/32", "10.0.34.2")],
    );
    attach_acl(&mut r3, "Gi0/1", "DENY_TELNET_OUT", false, deny_telnet());
    let r4 = router_v4(
        "r4",
        "Gi0/0=10.0.24.2/30;Gi0/1=10.0.34.2/30;Loopback0=198.51.100.10/32",
        &[],
    );
    dataplane_from_models([("r1", r1), ("r2", r2), ("r3", r3), ("r4", r4)])
}

/// Ported from `BDDReachabilityAnalysisTest.java`: multi-hop ACL + VRF + ECMP witness exactness.
#[test]
fn bdd_reachability_multi_hop_acl_vrf_ecmp_witness_exactness() {
    let dp = build_multi_hop_ecmp_dp();
    let start = StartLocation::node_vrf("r1", "tenant");
    let mut arena = BddArena::new();
    let query = bdd_src_v4(&mut arena, "192.0.2.0/24");
    let reach = sym_reach(&dp, &mut arena, &start, query);

    check_witnesses(
        &dp,
        &start,
        &arena,
        &reach,
        &[
            FlowDisposition::Accepted,
            FlowDisposition::DeniedIn,
            FlowDisposition::DeniedOut,
            FlowDisposition::NullRouted,
            FlowDisposition::NoRoute,
        ],
    );

    let dst_r4 = bdd_dst_v4(&mut arena, "198.51.100.10/32");
    let tcp = bdd_proto(&mut arena, 6);
    let port23 = bdd_dst_port(&mut arena, 23);
    let telnet_to_r4 = bdd_and_all(&mut arena, &[query, dst_r4, tcp, port23]);
    for (disp, exp) in [
        (FlowDisposition::Accepted, BddId::FALSE),
        (FlowDisposition::DeniedIn, telnet_to_r4),
        (FlowDisposition::DeniedOut, telnet_to_r4),
    ] {
        assert_eq!(bdd_and(&mut arena, reach.bdd_for(disp), telnet_to_r4), exp);
    }
}

fn assert_single_arp_disposition(
    n1: NeutralConfig,
    dst_prefix: &str,
    expected: FlowDisposition,
    others: &[FlowDisposition],
) {
    let dp = dataplane_from_models([("node1", n1)]);
    let start = StartLocation::node_vrf("node1", DEFAULT_VRF);
    let mut arena = BddArena::new();
    let query = bdd_dst_v4(&mut arena, dst_prefix);
    let reach = sym_reach(&dp, &mut arena, &start, query);

    assert_eq!(reach.bdd_for(expected), query);
    for &other in others {
        assert_eq!(reach.bdd_for(other), BddId::FALSE);
    }
    check_witness(&dp, &start, &arena, &reach, expected);
}

/// Ported from `BDDReachabilityAnalysisArpFailureDispositionsTest.java`: disjoint ARP dispositions.
#[test]
fn bdd_reachability_arp_failure_dispositions_disjoint_and_exact() {
    let all = [
        FlowDisposition::DeliveredToSubnet,
        FlowDisposition::ExitsNetwork,
        FlowDisposition::NeighborUnreachable,
    ];
    let iface_ip_nh = StaticRouteNextHop::InterfaceAndIp {
        interface: "iface1".into(),
        address: IpAddr::V4(v4a(192, 0, 2, 2)),
    };
    let cases = [
        (None, "192.0.2.2/32", FlowDisposition::DeliveredToSubnet),
        (
            Some(static_iface(DEFAULT_VRF, "198.51.100.3/32", "iface1")),
            "198.51.100.3/32",
            FlowDisposition::ExitsNetwork,
        ),
        (
            Some(static_route(DEFAULT_VRF, "203.0.113.5/32", iface_ip_nh)),
            "203.0.113.5/32",
            FlowDisposition::NeighborUnreachable,
        ),
    ];

    for (route, dst_prefix, expected) in cases {
        let mut n1 = model_with_ifaces("node1", &[("iface1", "192.0.2.1/30")]);
        if let Some(r) = route {
            n1.routing_mut().static_routes.push(r);
        }
        let others: Vec<_> = all.into_iter().filter(|&d| d != expected).collect();
        assert_single_arp_disposition(n1, dst_prefix, expected, &others);
    }
}

/// Ported from `BDDReachabilityAnalysisArpFailureDispositionsTest.java::dstInSubnet_dstOwned`.
#[test]
fn bdd_reachability_arp_failure_dst_in_subnet_owned_elsewhere_is_neighbor_unreachable() {
    let dp = dataplane_from_models([
        (
            "node1",
            model_with_ifaces("node1", &[("iface1", "192.0.2.1/30")]),
        ),
        (
            "node2",
            model_with_ifaces("node2", &[("Loopback0", "192.0.2.2/32")]),
        ),
    ]);
    let mut arena = BddArena::new();
    let query = bdd_dst_v4(&mut arena, "192.0.2.2/32");
    let reach = sym_reach(
        &dp,
        &mut arena,
        &StartLocation::node_vrf("node1", DEFAULT_VRF),
        query,
    );
    assert_eq!(reach.bdd_for(FlowDisposition::NeighborUnreachable), query);
}

/// Ported from `BDDReachabilityAnalysisSessionFactoryTest.java`: stateful session return traffic.
#[test]
fn bdd_reachability_stateful_firewall_session_return_traffic() {
    let mut fw = model_with_ifaces(
        "fw",
        &[("trust0", "192.0.2.1/24"), ("untrust0", "198.51.100.1/24")],
    );
    add_zones(&mut fw, &[("trust", "trust0"), ("untrust", "untrust0")]);
    fw.security_mut().zone_policies.push(Arc::new(
        ZonePolicyRule::new("allow-https", AclAction::Permit)
            .with_src_zone("trust")
            .with_dst_zone("untrust")
            .with_src_prefix(ip_pfx("192.0.2.0/24"))
            .with_dst_prefix(ip_pfx("198.51.100.0/24"))
            .with_ip_protocol(IpProtocol::Tcp)
            .with_dst_port(IrPortRange::single(443))
            .with_stateful(true),
    ));

    let dp = fw_two_hosts(
        "fw",
        fw,
        "192.0.2.10/24",
        "192.0.2.1",
        "198.51.100.10/24",
        "198.51.100.1",
    );

    let start_client = StartLocation::node_vrf("client", DEFAULT_VRF);
    let mut arena = BddArena::new();
    let src_c = bdd_src_v4(&mut arena, "192.0.2.10/32");
    let dst_s = bdd_dst_v4(&mut arena, "198.51.100.10/32");
    let tcp = bdd_proto(&mut arena, 6);
    let all_tcp = bdd_and_all(&mut arena, &[src_c, dst_s, tcp]);
    let reach = sym_reach(&dp, &mut arena, &start_client, all_tcp);

    let p443 = bdd_dst_port(&mut arena, 443);
    let p80 = bdd_dst_port(&mut arena, 80);
    let tls_bdd = bdd_and(&mut arena, all_tcp, p443);
    let web_bdd = bdd_and(&mut arena, all_tcp, p80);

    assert_eq!(reach.bdd_for(FlowDisposition::Accepted), tls_bdd);
    let den_out = reach.bdd_for(FlowDisposition::DeniedOut);
    assert_eq!(bdd_and(&mut arena, den_out, web_bdd), web_bdd);

    let engine = TracerouteEngine::new(&dp);
    let witness_https = check_witness(
        &dp,
        &start_client,
        &arena,
        &reach,
        FlowDisposition::Accepted,
    );
    let bidir = engine.trace_bidirectional(&start_client, witness_https);
    assert_eq!(bidir.len(), 1);
    assert_eq!(
        bidir[0].forward_trace.disposition,
        FlowDisposition::Accepted
    );
    assert_eq!(
        (bidir[0].sessions.len(), bidir[0].reverse_traces.len()),
        (1, 1)
    );
    assert_eq!(
        bidir[0].reverse_traces[0].disposition,
        FlowDisposition::Accepted
    );
    let fw_rev_hop = bidir[0].reverse_traces[0]
        .hops
        .iter()
        .find(|h| h.node == "fw")
        .expect("fw reverse hop");
    assert!(fw_rev_hop.steps.iter().any(|s| matches!(
        s,
        TraceHopStep::PermittedByZonePolicy {
            matched_session: true,
            ..
        }
    )));

    let unsolicited = build_return_flow(witness_https);
    let rev_only = engine.trace(&StartLocation::node_vrf("server", DEFAULT_VRF), unsolicited);
    assert_eq!(rev_only.len(), 1);
    assert_eq!(rev_only[0].disposition, FlowDisposition::DeniedOut);
}

fn build_asymmetric_return_dp() -> Dataplane {
    let r1 = router_v4(
        "r1",
        "Gi0/0=10.0.12.1/30;Gi0/1=10.0.13.1/30;Loopback0=192.0.2.1/32",
        &[("198.51.100.4/32", "10.0.12.2")],
    );
    let r2 = router_v4(
        "r2",
        "Gi0/0=10.0.12.2/30;Gi0/1=10.0.24.1/30",
        &[("198.51.100.4/32", "10.0.24.2")],
    );
    let mut r3 = router_v4(
        "r3",
        "Gi0/0=10.0.13.2/30;Gi0/1=10.0.34.1/30",
        &[("192.0.2.1/32", "10.0.13.1")],
    );
    let mut deny_8080_src = empty_acl_line(AclAction::Deny);
    deny_8080_src.protocol = IpProtocol::Tcp;
    deny_8080_src.src_ports = vec![IrPortRange::single(8080)];
    attach_acl(
        &mut r3,
        "Gi0/1",
        "RETURN_FILTER",
        true,
        vec![deny_8080_src, empty_acl_line(AclAction::Permit)],
    );
    let r4 = router_v4(
        "r4",
        "Gi0/0=10.0.24.2/30;Gi0/1=10.0.34.2/30;Loopback0=198.51.100.4/32",
        &[("192.0.2.1/32", "10.0.34.1")],
    );
    dataplane_from_models([("r1", r1), ("r2", r2), ("r3", r3), ("r4", r4)])
}

#[test]
fn bdd_bidirectional_reachability_asymmetric_return_path() {
    let dp = build_asymmetric_return_dp();
    let tracer = TracerouteEngine::new(&dp);
    let start = StartLocation::node_vrf("r1", DEFAULT_VRF);

    let ok_bidir = tracer.trace_bidirectional(
        &start,
        tcp_flow_v4(v4a(192, 0, 2, 1), v4a(198, 51, 100, 4), 50000, 443),
    );
    assert_eq!(ok_bidir.len(), 1);
    assert_eq!(
        ok_bidir[0].forward_trace.disposition,
        FlowDisposition::Accepted
    );
    assert!(
        ok_bidir[0]
            .forward_trace
            .hops
            .iter()
            .any(|h| h.node == "r2")
    );
    assert_eq!(
        ok_bidir[0].reverse_traces[0].disposition,
        FlowDisposition::Accepted
    );
    assert!(
        ok_bidir[0].reverse_traces[0]
            .hops
            .iter()
            .any(|h| h.node == "r3")
    );

    let blocked = tracer.trace_bidirectional(
        &start,
        tcp_flow_v4(v4a(192, 0, 2, 1), v4a(198, 51, 100, 4), 50001, 8080),
    );
    assert_eq!(blocked.len(), 1);
    assert_eq!(
        blocked[0].forward_trace.disposition,
        FlowDisposition::Accepted
    );
    assert_eq!(
        blocked[0].reverse_traces[0].disposition,
        FlowDisposition::DeniedIn
    );
}

fn build_snat_acl_models() -> (NeutralConfig, NeutralConfig) {
    let mut nat_gw = router_v4(
        "nat_gw",
        "inside=192.0.2.1/24;outside=10.0.12.1/30",
        &[("198.51.100.10/32", "10.0.12.2")],
    );
    nat_gw.security_mut().nat_rules.push(make_nat_rule(
        "snat-corp",
        Some("outside"),
        NatDirection::Source,
        NatKind::Static,
        Some("192.0.2.0/25"),
        Some("203.0.113.10/32"),
    ));
    let mut dst = router_v4("dst", "Gi0/0=10.0.12.2/30;Loopback0=198.51.100.10/32", &[]);
    attach_acl(
        &mut dst,
        "Gi0/0",
        "ALLOW_NATTED_ONLY",
        true,
        vec![src_acl_line(AclAction::Permit, "203.0.113.10/32")],
    );
    (nat_gw, dst)
}

/// Ported from `BDDReverseFlowTransformationFactoryImplTest.java`: SNAT/DNAT preimage pullback.
#[test]
fn bdd_reverse_flow_nat_symbolic_preimage_pullback() {
    let mut arena = BddArena::new();
    let orig_bdd = bdd_src_v4(&mut arena, "192.0.2.0/24");
    let pool = v4_pfx("203.0.113.10/32");
    let dir = NatDirection::Source;
    let rewritten = symbolic_rewrite_ipv4(&mut arena, orig_bdd, dir, pool, 32).expect("rewrite");
    let expected_post = bdd_src_v4(&mut arena, "203.0.113.10/32");
    assert_eq!(rewritten, expected_post);

    let preimage = symbolic_preimage_ipv4(&mut arena, orig_bdd, expected_post, dir, pool, 32)
        .expect("preimage");
    assert_eq!(preimage, orig_bdd);

    let outside_post = bdd_src_v4(&mut arena, "198.51.100.99/32");
    let outside_pre = symbolic_preimage_ipv4(&mut arena, orig_bdd, outside_post, dir, pool, 32)
        .expect("outside preimage");
    assert_eq!(outside_pre, BddId::FALSE);

    let (nat_gw, dst) = build_snat_acl_models();
    let all_src = bdd_src_v4(&mut arena, "192.0.2.0/24");
    let (matches, unmatched) = partition_symbolic_nat(
        &mut arena,
        &nat_gw,
        DEFAULT_VRF,
        Some("outside"),
        dir,
        all_src,
    )
    .expect("partition nat");
    assert_eq!(matches.len(), 1);
    let upper_half = bdd_src_v4(&mut arena, "192.0.2.128/25");
    assert_eq!(unmatched, upper_half);

    let dp = dataplane_from_models([("nat_gw", nat_gw), ("dst", dst)]);
    let start = StartLocation::node_vrf("nat_gw", DEFAULT_VRF);
    let dst_10 = bdd_dst_v4(&mut arena, "198.51.100.10/32");
    let query = arena.and(all_src, dst_10).expect("query");
    let reach = sym_reach(&dp, &mut arena, &start, query);

    let lower_half = bdd_src_v4(&mut arena, "192.0.2.0/25");
    assert_eq!(
        reach.bdd_for(FlowDisposition::Accepted),
        bdd_and(&mut arena, lower_half, dst_10)
    );
    assert_eq!(
        reach.bdd_for(FlowDisposition::DeniedIn),
        bdd_and(&mut arena, upper_half, dst_10)
    );
    check_witnesses(
        &dp,
        &start,
        &arena,
        &reach,
        &[FlowDisposition::Accepted, FlowDisposition::DeniedIn],
    );
}

fn build_pbr_steering_dp() -> Dataplane {
    let mut r1 = router_v4(
        "r1",
        "Gi0/0=192.0.2.1/24;Gi0/1=10.0.12.1/30;Gi0/2=10.0.13.1/30",
        &[],
    );
    insert_vrf(&mut r1, "vrf_web");
    r1.interfaces
        .get_mut("Gi0/0")
        .expect("Gi0/0")
        .security_mut()
        .pbr_policy = Some("STEER_POLICY".to_string());
    r1.interfaces.get_mut("Gi0/1").expect("Gi0/1").l3_mut().vrf = Some("vrf_web".to_string());

    for (name, proto, port) in [
        ("ACL_HTTP", IpProtocol::Tcp, Some(80)),
        ("ACL_HTTPS", IpProtocol::Tcp, Some(443)),
        ("ACL_UDP", IpProtocol::Udp, None),
    ] {
        insert_acl(
            &mut r1,
            name,
            vec![proto_port_line(AclAction::Permit, proto, port)],
        );
    }

    r1.overlays_mut().pbr_policies.insert(
        "STEER_POLICY".to_string(),
        PbrPolicy {
            name: "STEER_POLICY".to_string(),
            entries: vec![
                pbr_entry(10, "ACL_HTTP", None, Some("vrf_web"), false),
                pbr_entry(
                    20,
                    "ACL_HTTPS",
                    Some(IpAddr::V4(v4a(10, 0, 13, 2))),
                    None,
                    false,
                ),
                pbr_entry(30, "ACL_UDP", None, None, true),
            ],
        },
    );
    r1.routing_mut().static_routes.push(static_ip(
        "vrf_web",
        "198.51.100.10/32",
        v4a(10, 0, 12, 2),
    ));

    let mut r_web = router_v4(
        "r_web",
        "Gi0/0=10.0.12.2/30;Loopback0=198.51.100.10/32",
        &[],
    );
    insert_vrf(&mut r_web, "vrf_web");
    for iface in r_web.interfaces.values_mut() {
        iface.l3_mut().vrf = Some("vrf_web".to_string());
    }
    let r_tls = router_v4(
        "r_tls",
        "Gi0/0=10.0.13.2/30;Loopback0=198.51.100.10/32",
        &[],
    );
    dataplane_from_models([("r1", r1), ("r_web", r_web), ("r_tls", r_tls)])
}

/// Ported from `PacketPolicyToBddTest.java`: symbolic PBR steering & fallthrough.
#[test]
fn bdd_packet_policy_symbolic_pbr_steering_and_fallthrough() {
    let dp = build_pbr_steering_dp();
    let mut arena = BddArena::new();
    let src_10 = bdd_src_v4(&mut arena, "192.0.2.10/32");
    let dst_10 = bdd_dst_v4(&mut arena, "198.51.100.10/32");
    let base_bdd = bdd_and(&mut arena, src_10, dst_10);
    let (branches, fallback) =
        partition_symbolic_pbr(&mut arena, &dp, "r1", DEFAULT_VRF, "Gi0/0", base_bdd)
            .expect("partition pbr");
    assert_eq!(branches.len(), 3);
    assert_eq!(branches[0].0, ResolvedPbrAction::NextVrf("vrf_web".into()));
    assert!(matches!(branches[1].0, ResolvedPbrAction::Forward(_)));
    assert_eq!(branches[2].0, ResolvedPbrAction::Drop);
    assert_ne!(fallback, BddId::FALSE);

    let start = StartLocation::interface("r1", "Gi0/0");
    let reach = sym_reach(&dp, &mut arena, &start, base_bdd);

    let (tcp, udp) = (bdd_proto(&mut arena, 6), bdd_proto(&mut arena, 17));
    let (p80, p443, p22) = (
        bdd_dst_port(&mut arena, 80),
        bdd_dst_port(&mut arena, 443),
        bdd_dst_port(&mut arena, 22),
    );
    let web_bdd = bdd_and_all(&mut arena, &[base_bdd, tcp, p80]);
    let tls_bdd = bdd_and_all(&mut arena, &[base_bdd, tcp, p443]);
    let udp_bdd = bdd_and(&mut arena, base_bdd, udp);
    let ssh_bdd = bdd_and_all(&mut arena, &[base_bdd, tcp, p22]);

    assert_eq!(
        reach.bdd_for(FlowDisposition::Accepted),
        bdd_or(&mut arena, web_bdd, tls_bdd)
    );
    assert_eq!(reach.bdd_for(FlowDisposition::NullRouted), udp_bdd);
    let no_route = reach.bdd_for(FlowDisposition::NoRoute);
    assert_eq!(bdd_and(&mut arena, no_route, ssh_bdd), ssh_bdd);
    check_witnesses(
        &dp,
        &start,
        &arena,
        &reach,
        &[
            FlowDisposition::Accepted,
            FlowDisposition::NullRouted,
            FlowDisposition::NoRoute,
        ],
    );
}

#[test]
fn bdd_loop_detection_end_to_end_two_link_cycle() {
    let src = router_v4(
        "src",
        "Gi0/0=10.0.1.1/30;Gi0/1=10.0.2.1/30",
        &[
            ("192.0.2.1/32", "10.0.1.2"),
            ("198.51.100.1/32", "10.0.2.2"),
            ("203.0.113.1/32", "10.0.1.2"),
        ],
    );
    let dest = router_v4(
        "dest",
        "Gi0/0=10.0.1.2/30;Gi0/1=10.0.2.2/30;Loopback0=203.0.113.1/32",
        &[
            ("192.0.2.1/32", "10.0.2.1"),
            ("198.51.100.1/32", "10.0.1.1"),
        ],
    );
    let dp = dataplane_from_models([("src", src), ("dest", dest)]);
    let sym = SymbolicReachabilityEngine::new(&dp);
    let starts = vec![
        StartLocation::node_vrf("src", DEFAULT_VRF),
        StartLocation::node_vrf("dest", DEFAULT_VRF),
    ];
    let mut arena = BddArena::new();
    let v4_only = HeaderSpace::encode_ipv4_only(&mut arena).expect("v4");
    let loops = sym
        .loop_flows_many(&mut arena, &starts, v4_only)
        .expect("loop_flows_many");
    let p1 = bdd_dst_v4(&mut arena, "192.0.2.1/32");
    let p2 = bdd_dst_v4(&mut arena, "198.51.100.1/32");
    let expected = bdd_or(&mut arena, p1, p2);
    assert_eq!((loops[0], loops[1]), (expected, expected));

    let witness = HeaderSpace::sat_flow(&arena, loops[0]).expect("loop witness");
    let traces = TracerouteEngine::new(&dp).trace(&starts[0], witness);
    assert!(
        traces
            .iter()
            .all(|t| t.disposition == FlowDisposition::Loop)
    );
}

#[test]
fn bdd_loop_detection_no_false_positives_disjoint_acl_cycle() {
    let r1 = router_v4("r1", "Gi0/0=10.0.12.1/30", &[("192.0.2.0/24", "10.0.12.2")]);
    let mut r2 = router_v4("r2", "Gi0/0=10.0.12.2/30", &[("192.0.2.0/24", "10.0.12.1")]);
    let mut deny_cycle = empty_acl_line(AclAction::Deny);
    deny_cycle.dst_prefix = Some(v4_pfx("192.0.2.0/24"));
    attach_acl(
        &mut r2,
        "Gi0/0",
        "BLOCK_CYCLE",
        true,
        vec![deny_cycle, empty_acl_line(AclAction::Permit)],
    );

    let dp = dataplane_from_models([("r1", r1), ("r2", r2)]);
    let sym = SymbolicReachabilityEngine::new(&dp);
    let start = StartLocation::node_vrf("r1", DEFAULT_VRF);
    let mut arena = BddArena::new();
    let v4_only = HeaderSpace::encode_ipv4_only(&mut arena).expect("v4");
    assert_eq!(
        sym.loop_flows_many(&mut arena, std::slice::from_ref(&start), v4_only)
            .expect("loops")[0],
        BddId::FALSE
    );

    let query = bdd_dst_v4(&mut arena, "192.0.2.0/24");
    let reach = sym.reachability(&mut arena, &start, query).expect("reach");
    assert_eq!(reach.bdd_for(FlowDisposition::Loop), BddId::FALSE);
    assert_eq!(reach.bdd_for(FlowDisposition::DeniedIn), query);
}

#[test]
fn bdd_multipath_inconsistency_ecmp_permit_vs_deny() {
    let src = router_v4(
        "src",
        "Gi0/0=10.0.1.1/30;Gi0/1=10.0.2.1/30",
        &[
            ("198.51.100.10/32", "10.0.1.2"),
            ("198.51.100.10/32", "10.0.2.2"),
        ],
    );
    let mid1 = router_v4(
        "mid1",
        "Gi0/0=10.0.1.2/30;Gi0/1=10.0.3.1/30",
        &[("198.51.100.10/32", "10.0.3.2")],
    );
    let mut mid2 = router_v4(
        "mid2",
        "Gi0/0=10.0.2.2/30;Gi0/1=10.0.4.1/30",
        &[("198.51.100.10/32", "10.0.4.2")],
    );
    attach_acl(
        &mut mid2,
        "Gi0/0",
        "DENY_HTTPS",
        true,
        vec![
            tcp_port_line(AclAction::Deny, 443),
            empty_acl_line(AclAction::Permit),
        ],
    );
    let dst = router_v4(
        "dst",
        "Gi0/0=10.0.3.2/30;Gi0/1=10.0.4.2/30;Loopback0=198.51.100.10/32",
        &[],
    );

    let dp = dataplane_from_models([("src", src), ("mid1", mid1), ("mid2", mid2), ("dst", dst)]);
    let start = StartLocation::node_vrf("src", DEFAULT_VRF);
    let mut arena = BddArena::new();
    let query = bdd_dst_v4(&mut arena, "198.51.100.10/32");
    let reach = sym_reach(&dp, &mut arena, &start, query);
    let inconsistent = bdd_and(
        &mut arena,
        reach.bdd_for(FlowDisposition::Accepted),
        reach.bdd_for(FlowDisposition::DeniedIn),
    );
    let tcp = bdd_proto(&mut arena, 6);
    let p443 = bdd_dst_port(&mut arena, 443);
    assert_eq!(inconsistent, bdd_and_all(&mut arena, &[query, tcp, p443]));

    let witness = HeaderSpace::sat_flow(&arena, inconsistent).expect("witness");
    let traces = TracerouteEngine::new(&dp).trace(&start, witness);
    assert_eq!(traces.len(), 2);
    let disps: BTreeSet<_> = traces.iter().map(|t| t.disposition).collect();
    assert_eq!(
        disps,
        BTreeSet::from([FlowDisposition::Accepted, FlowDisposition::DeniedIn])
    );
}

#[test]
fn bdd_differential_reachability_acl_regression_and_fix() {
    let build_dp = |allow_port: u16| {
        let r1 = router_v4(
            "r1",
            "Gi0/0=10.0.12.1/30",
            &[("198.51.100.10/32", "10.0.12.2")],
        );
        let mut r2 = router_v4("r2", "Gi0/0=10.0.12.2/30;Loopback0=198.51.100.10/32", &[]);
        attach_acl(
            &mut r2,
            "Gi0/0",
            "WEB_ACL",
            true,
            vec![tcp_port_line(AclAction::Permit, allow_port)],
        );
        dataplane_from_models([("r1", r1), ("r2", r2)])
    };
    let (base_dp, delta_dp) = (build_dp(80), build_dp(443));
    let start = StartLocation::node_vrf("r1", DEFAULT_VRF);
    let mut arena = BddArena::new();
    let dst = bdd_dst_v4(&mut arena, "198.51.100.10/32");
    let tcp = bdd_proto(&mut arena, 6);
    let query = bdd_and(&mut arena, dst, tcp);
    let diff = SymbolicReachabilityEngine::differential_reachability(
        &mut arena,
        &base_dp,
        &delta_dp,
        &start,
        query,
        &[FlowDisposition::Accepted],
    )
    .expect("diff");
    assert!(diff.has_differences());
    for (witness, port, base_exp, delta_exp) in [
        (
            diff.increased_witness(&arena).expect("inc 443"),
            443,
            FlowDisposition::DeniedIn,
            FlowDisposition::Accepted,
        ),
        (
            diff.decreased_witness(&arena).expect("dec 80"),
            80,
            FlowDisposition::Accepted,
            FlowDisposition::DeniedIn,
        ),
    ] {
        assert_eq!(witness.dst_port, port);
        assert_eq!(
            TracerouteEngine::new(&base_dp).trace(&start, witness)[0].disposition,
            base_exp
        );
        assert_eq!(
            TracerouteEngine::new(&delta_dp).trace(&start, witness)[0].disposition,
            delta_exp
        );
    }
}

// PART B: Batfish Minesweeper BGP Route-Policy Parity (`minesweeper/*Test.java`)

#[test]
fn minesweeper_search_permit_all_and_deny_none() {
    let mut cfg = NeutralConfig::default();
    insert_permit_policy(&mut cfg, "PERMIT_ALL", |_| {});
    let any = brc();

    let w = permit_rp(&cfg, "PERMIT_ALL", &any, None).expect("permit-all witness");
    assert_eq!(w.action, RoutePolicyAction::Permit);
    assert_eq!(w.differences, Vec::<String>::new());
    assert_eq!(w.output_route.as_ref(), Some(&w.input_route));
    assert!(deny_rp(&cfg, "PERMIT_ALL", &any).is_none());

    let pfx = ip_pfx("192.0.2.1/32");
    let exact = brc().with_prefix(PrefixSpaceConstraint::exact(pfx));
    for (inp, out) in [(&exact, None), (&any, Some(&exact))] {
        let wp = permit_rp(&cfg, "PERMIT_ALL", inp, out).expect("prefix witness");
        assert_eq!(
            (wp.input_route.prefix, wp.output_route.expect("out").prefix),
            (pfx, pfx)
        );
    }
}

#[test]
fn minesweeper_search_prefix_range_and_mutation_clauses() {
    let mut cfg = NeutralConfig::default();
    add_pl(&mut cfg, "CUST_RANGE", "192.0.2.0/24", Some((25, 28)));
    insert_permit_policy(&mut cfg, "CUST_IN", |s| {
        s.sequence = Some(10);
        s.match_prefix_lists = vec!["CUST_RANGE".into()];
        s.set_local_preference = Some(250);
        s.set_metric = Some(50);
        s.set_tag = Some(4200);
    });

    let permit_w = permit_rp(&cfg, "CUST_IN", &brc(), None).expect("permit");
    let range = PrefixSpaceConstraint::with_range(ip_pfx("192.0.2.0/24"), 25..=28);
    assert!(range.matches(permit_w.input_route.prefix));
    let out = permit_w.output_route.as_ref().expect("output");
    assert_eq!((out.local_preference, out.med, out.tag), (250, 50, 4200));

    let mut ctx = permit_w.input_route.to_policy_context();
    assert!(eval_rp(&cfg, "CUST_IN", &mut ctx));
    assert_eq!(
        (ctx.local_preference, ctx.metric, ctx.tag),
        (250, 50, Some(4200))
    );

    let subtree = brc().with_prefix(PrefixSpaceConstraint::subtree(ip_pfx("192.0.2.0/24")));
    let deny_w = deny_rp(&cfg, "CUST_IN", &subtree).expect("deny witness");
    assert_eq!(deny_w.action, RoutePolicyAction::Deny);
    assert!(!range.matches(deny_w.input_route.prefix));

    let req = brc()
        .with_local_preference(250..=250)
        .with_med(50..=50)
        .with_tag(4200..=4200);
    assert!(violated_rp(&cfg, "CUST_IN", brc(), req).is_none());
}

#[test]
fn minesweeper_search_as_path_regex_patterns() {
    let mut cfg = NeutralConfig::default();
    for (policy_name, regex) in [
        ("MATCH_EMPTY", "^$"),
        ("MATCH_FIRST_65001", "^65001_"),
        ("MATCH_TRANSIT_65100", "_65100_"),
        ("MATCH_ORIGIN_65001", "65001$"),
    ] {
        let acl_name = format!("AS_{policy_name}");
        add_as_path_list(&mut cfg, &acl_name, regex);
        insert_permit_policy(&mut cfg, policy_name, |s| {
            s.match_as_path_lists = vec![acl_name];
        });
        let w = permit_rp(&cfg, policy_name, &brc(), None)
            .unwrap_or_else(|| panic!("expected witness for {policy_name} ({regex})"));
        assert!(matches_as_path_regex(regex, &w.input_route.as_path));
        let mut ctx = w.input_route.to_policy_context();
        assert!(eval_rp(&cfg, policy_name, &mut ctx));
    }
    assert!(
        permit_rp(
            &cfg,
            "MATCH_FIRST_65001",
            &brc().with_as_path_regex("^$"),
            None
        )
        .is_none()
    );
}

#[test]
fn minesweeper_search_as_path_prepend_and_length_bounds() {
    let mut cfg = NeutralConfig::default();
    insert_permit_policy(&mut cfg, "PREPEND_TWICE", |s| {
        s.set_as_path_prepend = vec![65000, 65000];
    });

    let input = brc().with_as_path_length(1..=2);
    assert!(
        permit_rp(
            &cfg,
            "PREPEND_TWICE",
            &input,
            Some(&brc().with_as_path_length(5..=10))
        )
        .is_none()
    );
    let w = permit_rp(
        &cfg,
        "PREPEND_TWICE",
        &input,
        Some(&brc().with_as_path_length(3..=4)),
    )
    .expect("prepend");
    let out = w.output_route.as_ref().expect("out");
    assert_eq!(&out.as_path[..2], &[65000, 65000]);
    assert_eq!(out.as_path.len(), w.input_route.as_path.len() + 2);
}

#[test]
fn minesweeper_community_add_delete_overwrite_and_match() {
    let mut cfg = NeutralConfig::default();
    insert_community_list(&mut cfg, "INTERNAL", &["65000:100"]);
    insert_permit_policy(&mut cfg, "ADD_AND_STRIP", |s| {
        s.add_communities = vec!["65000:200".into()];
        s.delete_communities = vec!["INTERNAL".into()];
    });

    let c100 = brc().with_required_community("65000:100");
    assert!(permit_rp(&cfg, "ADD_AND_STRIP", &c100, Some(&c100)).is_none());
    let clean = brc()
        .with_required_community("65000:200")
        .with_forbidden_community("65000:100");
    let out1 = permit_rp(&cfg, "ADD_AND_STRIP", &c100, Some(&clean))
        .expect("clean")
        .output_route
        .expect("out1");
    assert!(out1.communities.contains("65000:200") && !out1.communities.contains("65000:100"));

    insert_permit_policy(&mut cfg, "OVERWRITE_COMM", |s| {
        s.set_communities = vec!["65000:1".into()];
    });
    let c999 = brc().with_required_community("65000:999");
    assert!(permit_rp(&cfg, "OVERWRITE_COMM", &c999, Some(&c999)).is_none());
    let w2 = permit_rp(&cfg, "OVERWRITE_COMM", &c999, None).expect("overwrite witness");
    assert_eq!(
        w2.output_route.expect("out2").communities,
        BTreeSet::from(["65000:1".to_string()])
    );
}

#[test]
fn minesweeper_compare_equivalent_policies_and_action_diff() {
    let mut cfg = NeutralConfig::default();
    insert_prefix_list(
        &mut cfg,
        "TWO_HOSTS",
        vec![
            pl_entry(10, "192.0.2.0/32", None),
            pl_entry(20, "192.0.2.1/32", None),
        ],
    );
    add_pl(&mut cfg, "SLASH31_HOSTS", "192.0.2.0/31", Some((32, 32)));
    for (pol, pl) in [
        ("REF_EQUIV_A", "TWO_HOSTS"),
        ("REF_EQUIV_B", "SLASH31_HOSTS"),
    ] {
        insert_permit_policy(&mut cfg, pol, |s| s.match_prefix_lists = vec![pl.into()]);
    }
    insert_permit_policy(&mut cfg, "ALWAYS_PERMIT", |_| {});
    insert_policy(
        &mut cfg,
        "DENY_THEN_DEAD_PERMIT",
        vec![
            RoutePolicyStatement::new(RoutePolicyAction::Deny),
            RoutePolicyStatement::new(RoutePolicyAction::Permit),
        ],
    );

    let any = brc();
    assert!(compare_route_policies(&cfg, "REF_EQUIV_A", "REF_EQUIV_B", &any).is_none());
    let diff = compare_route_policies(&cfg, "DENY_THEN_DEAD_PERMIT", "ALWAYS_PERMIT", &any)
        .expect("action diff");
    assert_eq!(
        (diff.action_a, diff.action_b),
        (RoutePolicyAction::Deny, RoutePolicyAction::Permit)
    );
    assert!(diff.output_a.is_none() && diff.output_b.is_some());
}

#[test]
fn minesweeper_compare_attribute_mutation_differences() {
    let mut cfg = NeutralConfig::default();
    for (name, lp) in [("LP_200", 200), ("LP_100", 100)] {
        insert_permit_policy(&mut cfg, name, |s| s.set_local_preference = Some(lp));
    }
    for (name, tag) in [("TAG_0", 0), ("TAG_1", 1)] {
        insert_permit_policy(&mut cfg, name, |s| s.set_tag = Some(tag));
    }
    let any = brc();
    let check_diff = |a, b, field: &str| {
        let d = compare_route_policies(&cfg, a, b, &any).expect("diff witness");
        assert_eq!(
            (d.action_a, d.action_b),
            (RoutePolicyAction::Permit, RoutePolicyAction::Permit)
        );
        assert!(d.differences.iter().any(|s| s.contains(field)));
        (d.output_a.expect("a"), d.output_b.expect("b"))
    };
    let (lp_a, lp_b) = check_diff("LP_200", "LP_100", "local_preference");
    assert_eq!((lp_a.local_preference, lp_b.local_preference), (200, 100));
    let (tag_a, tag_b) = check_diff("TAG_0", "TAG_1", "tag");
    assert_eq!((tag_a.tag, tag_b.tag), (0, 1));
}

#[test]
fn minesweeper_transfer_bdd_chained_call_and_continue_semantics() {
    let mut cfg = NeutralConfig::default();
    insert_community_list(&mut cfg, "BLACKHOLE", &["65000:666"]);
    insert_permit_policy(&mut cfg, "SUB_ENRICH", |s| {
        s.sequence = Some(10);
        s.set_tag = Some(999);
        s.set_metric = Some(25);
        s.set_origin = Some(BgpOrigin::Incomplete);
    });
    insert_policy(
        &mut cfg,
        "CHAINED_IN",
        vec![
            rp_stmt(RoutePolicyAction::Permit, |s| {
                s.sequence = Some(10);
                s.set_local_preference = Some(200);
                s.add_communities = vec!["65000:10".into()];
                s.continue_seq = Some(20);
            }),
            rp_stmt(RoutePolicyAction::Permit, |s| {
                s.sequence = Some(20);
                s.call_policy = Some("SUB_ENRICH".into());
                s.continue_seq = Some(30);
            }),
            rp_stmt(RoutePolicyAction::Deny, |s| {
                s.sequence = Some(30);
                s.match_communities = vec!["BLACKHOLE".into()];
            }),
            rp_stmt(RoutePolicyAction::Permit, |s| s.sequence = Some(40)),
        ],
    );

    let out = permit_rp(&cfg, "CHAINED_IN", &brc(), None)
        .expect("chained")
        .output_route
        .expect("out");
    assert_eq!(
        (out.local_preference, out.tag, out.med, out.origin),
        (200, 999, 25, BgpOrigin::Incomplete)
    );
    assert!(out.communities.contains("65000:10") && !out.communities.contains("65000:666"));

    let bh_in = brc().with_required_community("65000:666");
    assert!(permit_rp(&cfg, "CHAINED_IN", &bh_in, None).is_none());
    assert_eq!(
        deny_rp(&cfg, "CHAINED_IN", &bh_in).expect("bh deny").action,
        RoutePolicyAction::Deny
    );
}

#[test]
fn minesweeper_transfer_bdd_default_deny_and_negated_match() {
    let mut cfg = NeutralConfig::default();
    add_pl(&mut cfg, "PRIVATE", "192.0.2.0/24", Some((24, 32)));
    insert_community_list(&mut cfg, "NO_EXPORT", &["65535:65281"]);
    insert_permit_policy(&mut cfg, "SAFE_EXPORT", |s| {
        s.match_not_prefix_lists = vec!["PRIVATE".into()];
        s.match_not_communities = vec!["NO_EXPORT".into()];
    });

    let priv_in = brc().with_prefix(PrefixSpaceConstraint::subtree(ip_pfx("192.0.2.0/24")));
    assert!(permit_rp(&cfg, "SAFE_EXPORT", &priv_in, None).is_none());
    assert!(deny_rp(&cfg, "SAFE_EXPORT", &priv_in).is_some());

    let pub_pfx = PrefixSpaceConstraint::exact(ip_pfx("198.51.100.0/24"));
    let no_exp = brc()
        .with_prefix(pub_pfx)
        .with_required_community("65535:65281");
    assert!(permit_rp(&cfg, "SAFE_EXPORT", &no_exp, None).is_none());

    let public_in = brc()
        .with_prefix(pub_pfx)
        .with_forbidden_community("65535:65281");
    assert_eq!(
        permit_rp(&cfg, "SAFE_EXPORT", &public_in, None)
            .expect("public")
            .action,
        RoutePolicyAction::Permit
    );
}

#[test]
fn minesweeper_compare_peer_group_policies_in_and_out() {
    let mut cfg = NeutralConfig::default();
    insert_permit_policy(&mut cfg, "IN_COMMON", |_| {});
    for (name, med) in [("OUT_PRIMARY", 10), ("OUT_BACKUP", 20)] {
        insert_permit_policy(&mut cfg, name, |s| s.set_metric = Some(med));
    }
    let mut bgp = BgpProcess::new(65000);
    for (pg_name, exp) in [("TRANSIT_A", "OUT_PRIMARY"), ("TRANSIT_B", "OUT_BACKUP")] {
        let mut pg = BgpPeerGroup::new(pg_name);
        pg.import_policy = Some("IN_COMMON".into());
        pg.export_policy = Some(exp.into());
        bgp.peer_groups.insert(pg_name.into(), pg);
    }
    cfg.routing_mut().bgp_processes.push(bgp);

    assert!(
        compare_peer_group_policies(&cfg, "TRANSIT_A", "TRANSIT_B", RoutePolicyDirection::In)
            .is_none()
    );
    let d = compare_peer_group_policies(&cfg, "TRANSIT_A", "TRANSIT_B", RoutePolicyDirection::Out)
        .expect("med diff");
    assert_eq!(
        (d.action_a, d.action_b),
        (RoutePolicyAction::Permit, RoutePolicyAction::Permit)
    );
    assert_eq!(
        (d.output_a.expect("a").med, d.output_b.expect("b").med),
        (10, 20)
    );
}
