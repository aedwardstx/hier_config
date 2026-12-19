//! Upstream Batfish BDD Reachability (`bddreachability/*Test.java`) and Minesweeper
//! BGP Route-Policy (`minesweeper/*Test.java`) behavioral parity suite.
//!
//! All tests are self-contained (no `BATFISH_CORPUS_DIR` required) and verify exact
//! symbolic/concrete equivalence against `TracerouteEngine` and `evaluate_route_policy_full`.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use hier_config_dataplane::{
    BddArena, BddId, BgpRouteConstraints, Dataplane, Flow, FlowDisposition, HeaderSpace,
    PrefixSpaceConstraint, ResolvedPbrAction, RoutePolicyDirection, SearchRoutePolicyQuery,
    StartLocation, SymbolicReachabilityEngine, TraceHopStep, TracerouteEngine, build_return_flow,
    compare_peer_group_policies, compare_route_policies, partition_symbolic_nat,
    partition_symbolic_pbr, search_route_policy, symbolic_preimage_ipv4, symbolic_rewrite_ipv4,
};
use hier_config_ir::{
    AclAction, AclLine, AsPathAccessList, AsPathAccessListEntry, BgpOrigin, BgpPeerGroup,
    BgpProcess, DEFAULT_VRF, IpProtocol, NatDirection, NatKind, NatRule, NeutralConfig,
    NeutralDeviceConfig, PbrEntry, PbrPolicy, PortRange as IrPortRange, RoutePolicyAction,
    RoutePolicyStatement, SecurityZone, StaticRouteNextHop, ZonePolicyRule,
    evaluate_route_policy_full, matches_as_path_regex,
};
use hier_config_topology::{HostEndpoint, NetworkSnapshot};

use crate::common::{
    bdd_and_all, bdd_dst_port, bdd_dst_v4, bdd_proto, bdd_src_v4, dataplane_from_models,
    empty_acl_line, insert_acl, insert_community_list, insert_policy, insert_prefix_list,
    insert_vrf, ip_pfx, model_with_ifaces, pl_entry, static_ip, static_route, tcp_flow_v4, v4_pfx,
};

fn verify_symbolic_witness_matches_traceroute(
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

fn tcp_dst_port_acl_line(action: AclAction, port: u16) -> AclLine {
    let mut line = empty_acl_line(action);
    line.protocol = IpProtocol::Tcp;
    line.dst_ports = vec![IrPortRange::single(port)];
    line
}

fn permit_proto_port_lines(proto: IpProtocol, dst_port: Option<u16>) -> Vec<AclLine> {
    let mut line = empty_acl_line(AclAction::Permit);
    line.protocol = proto;
    if let Some(p) = dst_port {
        line.dst_ports = vec![IrPortRange::single(p)];
    }
    vec![line]
}

fn eval_policy(
    cfg: &NeutralConfig,
    name: &str,
    ctx: &mut hier_config_ir::RoutePolicyContext,
) -> bool {
    evaluate_route_policy_full(
        &cfg.policy.route_policies[name],
        ctx,
        &cfg.policy.prefix_lists,
        &cfg.policy.community_lists,
        &cfg.policy.as_path_lists,
        cfg.ipv4_acls_or_empty(),
        &cfg.policy.route_policies,
    )
}

// ===========================================================================
// PART A: Batfish BDD Reachability Parity (`bddreachability/*Test.java`)
// ===========================================================================

fn build_multi_hop_ecmp_dp() -> Dataplane {
    let mut r1 = model_with_ifaces(
        "r1",
        &[
            ("Gi0/0", "10.0.12.1/30"),
            ("Gi0/1", "10.0.13.1/30"),
            ("Gi0/2", "192.0.2.1/24"),
        ],
    );
    insert_vrf(&mut r1, "tenant");
    r1.interfaces.get_mut("Gi0/2").expect("Gi0/2").l3_mut().vrf = Some("tenant".to_string());
    // Tenant VRF leaks 198.51.100.10/32 to default VRF, which has ECMP via r2 and r3.
    r1.routing.static_routes.extend([
        static_route(
            "tenant",
            "198.51.100.10/32",
            StaticRouteNextHop::NextVrf {
                vrf: DEFAULT_VRF.to_string(),
            },
        ),
        static_route("tenant", "203.0.113.0/24", StaticRouteNextHop::Discard),
        static_ip(DEFAULT_VRF, "198.51.100.10/32", Ipv4Addr::new(10, 0, 12, 2)),
        static_ip(DEFAULT_VRF, "198.51.100.10/32", Ipv4Addr::new(10, 0, 13, 2)),
    ]);

    // r2: blocks TCP/23 on ingress, forwards rest to r4
    let mut r2 = model_with_ifaces(
        "r2",
        &[("Gi0/0", "10.0.12.2/30"), ("Gi0/1", "10.0.24.1/30")],
    );
    r2.interfaces
        .get_mut("Gi0/0")
        .expect("Gi0/0")
        .security_mut()
        .ingress_ipv4_acl = Some("DENY_TELNET".to_string());
    r2.routing.static_routes.push(static_ip(
        DEFAULT_VRF,
        "198.51.100.10/32",
        Ipv4Addr::new(10, 0, 24, 2),
    ));
    insert_acl(
        &mut r2,
        "DENY_TELNET",
        vec![
            tcp_dst_port_acl_line(AclAction::Deny, 23),
            empty_acl_line(AclAction::Permit),
        ],
    );

    // r3: blocks TCP/23 on egress, forwards rest to r4
    let mut r3 = model_with_ifaces(
        "r3",
        &[("Gi0/0", "10.0.13.2/30"), ("Gi0/1", "10.0.34.1/30")],
    );
    r3.interfaces
        .get_mut("Gi0/1")
        .expect("Gi0/1")
        .security_mut()
        .egress_ipv4_acl = Some("DENY_TELNET_OUT".to_string());
    r3.routing.static_routes.push(static_ip(
        DEFAULT_VRF,
        "198.51.100.10/32",
        Ipv4Addr::new(10, 0, 34, 2),
    ));
    insert_acl(
        &mut r3,
        "DENY_TELNET_OUT",
        vec![
            tcp_dst_port_acl_line(AclAction::Deny, 23),
            empty_acl_line(AclAction::Permit),
        ],
    );

    // r4: owns loopback 198.51.100.10/32
    let r4 = model_with_ifaces(
        "r4",
        &[
            ("Gi0/0", "10.0.24.2/30"),
            ("Gi0/1", "10.0.34.2/30"),
            ("Loopback0", "198.51.100.10/32"),
        ],
    );

    dataplane_from_models([("r1", r1), ("r2", r2), ("r3", r3), ("r4", r4)])
}

/// Ported from `BDDReachabilityAnalysisTest.java`:
/// Multi-hop ACL (ingress & egress) + VRF (`NextVrf`) + ECMP + disposition exactness
/// verified 1-to-1 against `TracerouteEngine` witnesses.
#[test]
fn bdd_reachability_multi_hop_acl_vrf_ecmp_witness_exactness() {
    let dp = build_multi_hop_ecmp_dp();
    let sym = SymbolicReachabilityEngine::new(&dp);

    let start = StartLocation::node_vrf("r1", "tenant");
    let mut arena = BddArena::new();
    let query = bdd_src_v4(&mut arena, "192.0.2.0/24");
    let reach = sym
        .reachability(&mut arena, &start, query)
        .expect("reachability");

    // Verify every expected disposition produces a concrete witness matching TracerouteEngine
    for disp in [
        FlowDisposition::Accepted,
        FlowDisposition::DeniedIn,
        FlowDisposition::DeniedOut,
        FlowDisposition::NullRouted,
        FlowDisposition::NoRoute,
    ] {
        verify_symbolic_witness_matches_traceroute(&dp, &start, &arena, &reach, disp);
    }

    // Exactness: for dst=198.51.100.10/32 TCP/23, both ECMP branches drop (DeniedIn on r2, DeniedOut on r3), never Accepted
    let dst_r4 = bdd_dst_v4(&mut arena, "198.51.100.10/32");
    let tcp = bdd_proto(&mut arena, 6);
    let port23 = bdd_dst_port(&mut arena, 23);
    let telnet_to_r4 = bdd_and_all(&mut arena, &[query, dst_r4, tcp, port23]);
    assert_eq!(
        arena
            .and(reach.bdd_for(FlowDisposition::Accepted), telnet_to_r4)
            .expect("and"),
        BddId::FALSE
    );
    assert_eq!(
        arena
            .and(reach.bdd_for(FlowDisposition::DeniedIn), telnet_to_r4)
            .expect("and"),
        telnet_to_r4
    );
    assert_eq!(
        arena
            .and(reach.bdd_for(FlowDisposition::DeniedOut), telnet_to_r4)
            .expect("and"),
        telnet_to_r4
    );
}

fn assert_single_arp_disposition(
    n1: NeutralConfig,
    dst_prefix: &str,
    expected: FlowDisposition,
    others: &[FlowDisposition],
) {
    let dp = dataplane_from_models([("node1", n1)]);
    let sym = SymbolicReachabilityEngine::new(&dp);
    let start = StartLocation::node_vrf("node1", DEFAULT_VRF);
    let mut arena = BddArena::new();
    let query = bdd_dst_v4(&mut arena, dst_prefix);
    let reach = sym.reachability(&mut arena, &start, query).expect("reach");

    assert_eq!(reach.bdd_for(expected), query);
    for &other in others {
        assert_eq!(reach.bdd_for(other), BddId::FALSE);
    }
    verify_symbolic_witness_matches_traceroute(&dp, &start, &arena, &reach, expected);
}

/// Ported from `BDDReachabilityAnalysisArpFailureDispositionsTest.java`:
/// Verifies `DeliveredToSubnet`, `ExitsNetwork`, and `NeighborUnreachable` dispositions
/// are exact and pairwise disjoint on ARP-failure topologies.
#[test]
fn bdd_reachability_arp_failure_dispositions_disjoint_and_exact() {
    let all = [
        FlowDisposition::DeliveredToSubnet,
        FlowDisposition::ExitsNetwork,
        FlowDisposition::NeighborUnreachable,
    ];
    let cases = [
        // 1. dstInSubnet_dstUnowned -> DeliveredToSubnet
        (None, "192.0.2.2/32", FlowDisposition::DeliveredToSubnet),
        // 2. noNHIp_subnetNotFull_externalDstIp -> ExitsNetwork
        (
            Some(static_route(
                DEFAULT_VRF,
                "198.51.100.3/32",
                StaticRouteNextHop::Interface {
                    interface: "iface1".to_string(),
                },
            )),
            "198.51.100.3/32",
            FlowDisposition::ExitsNetwork,
        ),
        // 3. Explicit next-hop IP on connected interface with no L3 neighbor owning that IP -> NeighborUnreachable
        (
            Some(static_route(
                DEFAULT_VRF,
                "203.0.113.5/32",
                StaticRouteNextHop::InterfaceAndIp {
                    interface: "iface1".to_string(),
                    address: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)),
                },
            )),
            "203.0.113.5/32",
            FlowDisposition::NeighborUnreachable,
        ),
    ];

    for (route, dst_prefix, expected) in cases {
        let mut n1 = model_with_ifaces("node1", &[("iface1", "192.0.2.1/30")]);
        if let Some(r) = route {
            n1.routing.static_routes.push(r);
        }
        let others: Vec<_> = all.into_iter().filter(|&d| d != expected).collect();
        assert_single_arp_disposition(n1, dst_prefix, expected, &others);
    }
}

/// Ported from `BDDReachabilityAnalysisArpFailureDispositionsTest.java::dstInSubnet_dstOwned`:
/// In Batfish, if a destination IP is in a connected subnet on `node1` (unconnected to `node2`),
/// but `node2` owns that IP on a loopback, ARP fails on `node1` with `NeighborUnreachable`
/// (rather than `DeliveredToSubnet`) because the IP is owned internally elsewhere in the snapshot.
#[test]
fn bdd_reachability_arp_failure_dst_in_subnet_owned_elsewhere_is_neighbor_unreachable() {
    let n1 = model_with_ifaces("node1", &[("iface1", "192.0.2.1/30")]);
    let n2 = model_with_ifaces("node2", &[("Loopback0", "192.0.2.2/32")]);
    let dp = dataplane_from_models([("node1", n1), ("node2", n2)]);
    let sym = SymbolicReachabilityEngine::new(&dp);
    let start = StartLocation::node_vrf("node1", DEFAULT_VRF);
    let mut arena = BddArena::new();
    let query = bdd_dst_v4(&mut arena, "192.0.2.2/32");
    let reach = sym.reachability(&mut arena, &start, query).expect("reach");

    assert_eq!(reach.bdd_for(FlowDisposition::NeighborUnreachable), query);
}

/// Ported from `BDDReachabilityAnalysisSessionFactoryTest.java` &
/// `SessionScopeFibLookupSessionEdgesTest.java`:
/// Stateful firewall zone policy creates a return session on forward HTTPS permit,
/// allowing reverse traffic (`matched_session: true`) while blocking unsolicited reverse
/// traffic and non-HTTPS forward traffic.
#[test]
fn bdd_reachability_stateful_firewall_session_return_traffic() {
    let mut fw = model_with_ifaces(
        "fw",
        &[("trust0", "192.0.2.1/24"), ("untrust0", "198.51.100.1/24")],
    );
    for (zone, iface) in [("trust", "trust0"), ("untrust", "untrust0")] {
        fw.security_mut().security_zones.insert(
            zone.to_string(),
            SecurityZone::new(zone).with_interface(iface),
        );
    }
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

    let client = HostEndpoint::new("client", "eth0")
        .with_ipv4(v4_pfx("192.0.2.10/24"))
        .with_gateway_ipv4(Ipv4Addr::new(192, 0, 2, 1));
    let server = HostEndpoint::new("server", "eth0")
        .with_ipv4(v4_pfx("198.51.100.10/24"))
        .with_gateway_ipv4(Ipv4Addr::new(198, 51, 100, 1));

    let snapshot = NetworkSnapshot::new()
        .with_device("fw", NeutralDeviceConfig::from_model(fw))
        .with_host(client)
        .with_host(server);
    let dp = Dataplane::from_snapshot(&snapshot);

    // 1. Symbolic forward reachability: HTTPS Accepted, HTTP DeniedOut
    let sym = SymbolicReachabilityEngine::new(&dp);
    let start_client = StartLocation::node_vrf("client", DEFAULT_VRF);
    let mut arena = BddArena::new();
    let src_c = bdd_src_v4(&mut arena, "192.0.2.10/32");
    let dst_s = bdd_dst_v4(&mut arena, "198.51.100.10/32");
    let tcp = bdd_proto(&mut arena, 6);
    let all_tcp = bdd_and_all(&mut arena, &[src_c, dst_s, tcp]);
    let reach = sym
        .reachability(&mut arena, &start_client, all_tcp)
        .expect("reach");

    let p443 = bdd_dst_port(&mut arena, 443);
    let p80 = bdd_dst_port(&mut arena, 80);
    let tls_bdd = arena.and(all_tcp, p443).expect("and https");
    let web_bdd = arena.and(all_tcp, p80).expect("and http");

    assert_eq!(reach.bdd_for(FlowDisposition::Accepted), tls_bdd);
    assert_eq!(
        arena
            .and(reach.bdd_for(FlowDisposition::DeniedOut), web_bdd)
            .expect("and"),
        web_bdd
    );

    // 2. Concrete bidirectional trace with stateful session
    let engine = TracerouteEngine::new(&dp);
    let witness_https = verify_symbolic_witness_matches_traceroute(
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
    assert_eq!(bidir[0].sessions.len(), 1);
    assert_eq!(bidir[0].reverse_traces.len(), 1);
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

    // 3. Unsolicited reverse flow without session is DeniedOut
    let unsolicited = build_return_flow(witness_https);
    let rev_only = engine.trace(&StartLocation::node_vrf("server", DEFAULT_VRF), unsolicited);
    assert_eq!(rev_only.len(), 1);
    assert_eq!(rev_only[0].disposition, FlowDisposition::DeniedOut);
}

fn build_asymmetric_return_dp() -> Dataplane {
    let mut r1 = model_with_ifaces(
        "r1",
        &[
            ("Gi0/0", "10.0.12.1/30"),
            ("Gi0/1", "10.0.13.1/30"),
            ("Loopback0", "192.0.2.1/32"),
        ],
    );
    r1.routing.static_routes.push(static_ip(
        DEFAULT_VRF,
        "198.51.100.4/32",
        Ipv4Addr::new(10, 0, 12, 2),
    ));

    let mut r2 = model_with_ifaces(
        "r2",
        &[("Gi0/0", "10.0.12.2/30"), ("Gi0/1", "10.0.24.1/30")],
    );
    r2.routing.static_routes.push(static_ip(
        DEFAULT_VRF,
        "198.51.100.4/32",
        Ipv4Addr::new(10, 0, 24, 2),
    ));

    // r3 is on the return path only and denies return traffic with src_port=8080
    let mut r3 = model_with_ifaces(
        "r3",
        &[("Gi0/0", "10.0.13.2/30"), ("Gi0/1", "10.0.34.1/30")],
    );
    r3.interfaces
        .get_mut("Gi0/1")
        .expect("Gi0/1")
        .security_mut()
        .ingress_ipv4_acl = Some("RETURN_FILTER".to_string());
    r3.routing.static_routes.push(static_ip(
        DEFAULT_VRF,
        "192.0.2.1/32",
        Ipv4Addr::new(10, 0, 13, 1),
    ));
    let mut deny_8080_src = empty_acl_line(AclAction::Deny);
    deny_8080_src.protocol = IpProtocol::Tcp;
    deny_8080_src.src_ports = vec![IrPortRange::single(8080)];
    insert_acl(
        &mut r3,
        "RETURN_FILTER",
        vec![deny_8080_src, empty_acl_line(AclAction::Permit)],
    );

    let mut r4 = model_with_ifaces(
        "r4",
        &[
            ("Gi0/0", "10.0.24.2/30"),
            ("Gi0/1", "10.0.34.2/30"),
            ("Loopback0", "198.51.100.4/32"),
        ],
    );
    // Asymmetric return via r3!
    r4.routing.static_routes.push(static_ip(
        DEFAULT_VRF,
        "192.0.2.1/32",
        Ipv4Addr::new(10, 0, 34, 1),
    ));

    dataplane_from_models([("r1", r1), ("r2", r2), ("r3", r3), ("r4", r4)])
}

/// Ported from `BidirectionalReachabilityAnalysisTest.java`:
/// Asymmetric forward (`r1 -> r2 -> r4`) vs return (`r4 -> r3 -> r1`) routing where
/// an ACL on the return-only router `r3` blocks return traffic from TCP source port 8080
/// while permitting TCP source port 443.
#[test]
fn bdd_bidirectional_reachability_asymmetric_return_path() {
    let dp = build_asymmetric_return_dp();
    let tracer = TracerouteEngine::new(&dp);
    let start = StartLocation::node_vrf("r1", DEFAULT_VRF);

    // Port 443: forward via r2 succeeds, return via r3 succeeds
    let ok_flow = tcp_flow_v4(
        Ipv4Addr::new(192, 0, 2, 1),
        Ipv4Addr::new(198, 51, 100, 4),
        50000,
        443,
    );
    let ok_bidir = tracer.trace_bidirectional(&start, ok_flow);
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

    // Port 8080: forward via r2 succeeds, return via r3 is DeniedIn!
    let blocked_flow = tcp_flow_v4(
        Ipv4Addr::new(192, 0, 2, 1),
        Ipv4Addr::new(198, 51, 100, 4),
        50001,
        8080,
    );
    let blocked_bidir = tracer.trace_bidirectional(&start, blocked_flow);
    assert_eq!(blocked_bidir.len(), 1);
    assert_eq!(
        blocked_bidir[0].forward_trace.disposition,
        FlowDisposition::Accepted
    );
    assert_eq!(
        blocked_bidir[0].reverse_traces[0].disposition,
        FlowDisposition::DeniedIn
    );
}

fn build_snat_acl_models() -> (NeutralConfig, NeutralConfig) {
    let mut nat_gw = model_with_ifaces(
        "nat_gw",
        &[("inside", "192.0.2.1/24"), ("outside", "10.0.12.1/30")],
    );
    nat_gw.routing.static_routes.push(static_ip(
        DEFAULT_VRF,
        "198.51.100.10/32",
        Ipv4Addr::new(10, 0, 12, 2),
    ));
    nat_gw.security_mut().nat_rules.push(NatRule {
        name: "snat-corp".to_string(),
        direction: NatDirection::Source,
        kind: NatKind::Static,
        match_acl: None,
        match_prefix: Some(ip_pfx("192.0.2.0/25")),
        translated_prefix: Some(ip_pfx("203.0.113.10/32")),
        ip_protocol: None,
        match_port: None,
        translated_port: None,
        pool_name: None,
        interface: Some("outside".to_string()),
        vrf: None,
        overload: false,
        match_route_map: None,
        reversible: false,
    });

    // Downstream router permits ONLY post-SNAT IP 203.0.113.10/32
    let mut dst = model_with_ifaces(
        "dst",
        &[("Gi0/0", "10.0.12.2/30"), ("Loopback0", "198.51.100.10/32")],
    );
    dst.interfaces
        .get_mut("Gi0/0")
        .expect("Gi0/0")
        .security_mut()
        .ingress_ipv4_acl = Some("ALLOW_NATTED_ONLY".to_string());
    let mut permit_natted = empty_acl_line(AclAction::Permit);
    permit_natted.src_prefix = Some(v4_pfx("203.0.113.10/32"));
    insert_acl(&mut dst, "ALLOW_NATTED_ONLY", vec![permit_natted]);
    (nat_gw, dst)
}

/// Ported from `BDDReverseFlowTransformationFactoryImplTest.java`:
/// Verifies SNAT/DNAT symbolic preimage pullback (`symbolic_preimage_ipv4`,
/// `symbolic_rewrite_ipv4`, `partition_symbolic_nat`) and end-to-end `SymbolicReachabilityEngine`
/// through SNAT + post-SNAT ACL.
#[test]
fn bdd_reverse_flow_nat_symbolic_preimage_pullback() {
    // 1. Direct symbolic preimage & rewrite pullback check
    let mut arena = BddArena::new();
    let orig_bdd = bdd_src_v4(&mut arena, "192.0.2.0/24");
    let pool = v4_pfx("203.0.113.10/32");
    let rewritten = symbolic_rewrite_ipv4(&mut arena, orig_bdd, NatDirection::Source, pool, 32)
        .expect("rewrite");
    let expected_post = bdd_src_v4(&mut arena, "203.0.113.10/32");
    assert_eq!(rewritten, expected_post);

    // Pull back post-NAT constraint {src == 203.0.113.10} through SNAT -> recovers {src in 192.0.2.0/24}
    let preimage = symbolic_preimage_ipv4(
        &mut arena,
        orig_bdd,
        expected_post,
        NatDirection::Source,
        pool,
        32,
    )
    .expect("preimage");
    assert_eq!(preimage, orig_bdd);

    // Pull back disjoint post-NAT constraint {src == 198.51.100.99} -> FALSE (outside pool!)
    let outside_post = bdd_src_v4(&mut arena, "198.51.100.99/32");
    let outside_preimage = symbolic_preimage_ipv4(
        &mut arena,
        orig_bdd,
        outside_post,
        NatDirection::Source,
        pool,
        32,
    )
    .expect("outside preimage");
    assert_eq!(outside_preimage, BddId::FALSE);

    // 2. End-to-end SNAT + post-SNAT ACL on downstream router
    let (nat_gw, dst) = build_snat_acl_models();

    // Verify partition_symbolic_nat splits 192.0.2.0/24 into matched /25 vs unmatched upper /25
    let all_src = bdd_src_v4(&mut arena, "192.0.2.0/24");
    let (matches, unmatched) = partition_symbolic_nat(
        &mut arena,
        &nat_gw,
        DEFAULT_VRF,
        Some("outside"),
        NatDirection::Source,
        all_src,
    )
    .expect("partition nat");
    assert_eq!(matches.len(), 1);
    let upper_half = bdd_src_v4(&mut arena, "192.0.2.128/25");
    assert_eq!(unmatched, upper_half);

    let dp = dataplane_from_models([("nat_gw", nat_gw), ("dst", dst)]);
    let sym = SymbolicReachabilityEngine::new(&dp);
    let start = StartLocation::node_vrf("nat_gw", DEFAULT_VRF);
    let dst_10 = bdd_dst_v4(&mut arena, "198.51.100.10/32");
    let query = arena.and(all_src, dst_10).expect("query");
    let reach = sym.reachability(&mut arena, &start, query).expect("reach");

    let lower_half = bdd_src_v4(&mut arena, "192.0.2.0/25");
    let expected_accepted = arena.and(lower_half, dst_10).expect("acc");
    let expected_denied = arena.and(upper_half, dst_10).expect("den");

    assert_eq!(reach.bdd_for(FlowDisposition::Accepted), expected_accepted);
    assert_eq!(reach.bdd_for(FlowDisposition::DeniedIn), expected_denied);

    for disp in [FlowDisposition::Accepted, FlowDisposition::DeniedIn] {
        verify_symbolic_witness_matches_traceroute(&dp, &start, &arena, &reach, disp);
    }
}

fn build_pbr_steering_dp() -> Dataplane {
    let mut r1 = model_with_ifaces(
        "r1",
        &[
            ("Gi0/0", "192.0.2.1/24"),
            ("Gi0/1", "10.0.12.1/30"),
            ("Gi0/2", "10.0.13.1/30"),
        ],
    );
    insert_vrf(&mut r1, "vrf_web");
    r1.interfaces
        .get_mut("Gi0/0")
        .expect("Gi0/0")
        .security_mut()
        .pbr_policy = Some("STEER_POLICY".to_string());
    r1.interfaces.get_mut("Gi0/1").expect("Gi0/1").l3_mut().vrf = Some("vrf_web".to_string());

    insert_acl(
        &mut r1,
        "ACL_HTTP",
        permit_proto_port_lines(IpProtocol::Tcp, Some(80)),
    );
    insert_acl(
        &mut r1,
        "ACL_HTTPS",
        permit_proto_port_lines(IpProtocol::Tcp, Some(443)),
    );
    insert_acl(
        &mut r1,
        "ACL_UDP",
        permit_proto_port_lines(IpProtocol::Udp, None),
    );

    r1.overlays_mut().pbr_policies.insert(
        "STEER_POLICY".to_string(),
        PbrPolicy {
            name: "STEER_POLICY".to_string(),
            entries: vec![
                PbrEntry {
                    sequence: Some(10),
                    match_acl: Some("ACL_HTTP".to_string()),
                    set_next_hop: None,
                    set_next_vrf: Some("vrf_web".to_string()),
                    drop: false,
                },
                PbrEntry {
                    sequence: Some(20),
                    match_acl: Some("ACL_HTTPS".to_string()),
                    set_next_hop: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 13, 2))),
                    set_next_vrf: None,
                    drop: false,
                },
                PbrEntry {
                    sequence: Some(30),
                    match_acl: Some("ACL_UDP".to_string()),
                    set_next_hop: None,
                    set_next_vrf: None,
                    drop: true,
                },
            ],
        },
    );
    r1.routing.static_routes.push(static_ip(
        "vrf_web",
        "198.51.100.10/32",
        Ipv4Addr::new(10, 0, 12, 2),
    ));

    let mut r_web = model_with_ifaces(
        "r_web",
        &[("Gi0/0", "10.0.12.2/30"), ("Loopback0", "198.51.100.10/32")],
    );
    insert_vrf(&mut r_web, "vrf_web");
    for iface in r_web.interfaces.values_mut() {
        iface.l3_mut().vrf = Some("vrf_web".to_string());
    }

    let r_tls = model_with_ifaces(
        "r_tls",
        &[("Gi0/0", "10.0.13.2/30"), ("Loopback0", "198.51.100.10/32")],
    );

    dataplane_from_models([("r1", r1), ("r_web", r_web), ("r_tls", r_tls)])
}

/// Ported from `PacketPolicyToBddTest.java`:
/// Symbolic Policy-Based Routing (PBR) with ordered clauses:
/// - TCP/80 -> `NextVrf("vrf_web")`
/// - TCP/443 -> `NextHop(10.0.13.2)`
/// - UDP -> `Drop` (`NullRouted`)
/// - Unmatched -> fallthrough to default FIB lookup.
#[test]
fn bdd_packet_policy_symbolic_pbr_steering_and_fallthrough() {
    let dp = build_pbr_steering_dp();

    // Verify partition_symbolic_pbr directly
    let mut arena = BddArena::new();
    let src_10 = bdd_src_v4(&mut arena, "192.0.2.10/32");
    let dst_10 = bdd_dst_v4(&mut arena, "198.51.100.10/32");
    let base_bdd = arena.and(src_10, dst_10).expect("base");
    let (branches, fallback) =
        partition_symbolic_pbr(&mut arena, &dp, "r1", DEFAULT_VRF, "Gi0/0", base_bdd)
            .expect("partition pbr");
    assert_eq!(branches.len(), 3);
    assert_eq!(branches[0].0, ResolvedPbrAction::NextVrf("vrf_web".into()));
    assert!(matches!(branches[1].0, ResolvedPbrAction::Forward(_)));
    assert_eq!(branches[2].0, ResolvedPbrAction::Drop);
    assert_ne!(fallback, BddId::FALSE);

    let sym = SymbolicReachabilityEngine::new(&dp);
    let start = StartLocation::interface("r1", "Gi0/0");
    let reach = sym
        .reachability(&mut arena, &start, base_bdd)
        .expect("reach");

    // HTTP (via vrf_web) and HTTPS (via NextHop r_tls) -> Accepted
    // UDP -> NullRouted (PBR drop)
    // TCP/22 (unmatched fallback -> default VRF with no route) -> NoRoute
    let tcp = bdd_proto(&mut arena, 6);
    let udp = bdd_proto(&mut arena, 17);
    let p80 = bdd_dst_port(&mut arena, 80);
    let p443 = bdd_dst_port(&mut arena, 443);
    let p22 = bdd_dst_port(&mut arena, 22);
    let web_bdd = bdd_and_all(&mut arena, &[base_bdd, tcp, p80]);
    let tls_bdd = bdd_and_all(&mut arena, &[base_bdd, tcp, p443]);
    let udp_bdd = arena.and(base_bdd, udp).expect("udp");
    let ssh_bdd = bdd_and_all(&mut arena, &[base_bdd, tcp, p22]);

    let expected_accepted = arena.or(web_bdd, tls_bdd).expect("or");
    assert_eq!(reach.bdd_for(FlowDisposition::Accepted), expected_accepted);
    assert_eq!(reach.bdd_for(FlowDisposition::NullRouted), udp_bdd);
    assert_eq!(
        arena
            .and(reach.bdd_for(FlowDisposition::NoRoute), ssh_bdd)
            .expect("and"),
        ssh_bdd
    );

    for disp in [
        FlowDisposition::Accepted,
        FlowDisposition::NullRouted,
        FlowDisposition::NoRoute,
    ] {
        verify_symbolic_witness_matches_traceroute(&dp, &start, &arena, &reach, disp);
    }
}

/// Ported from `BDDLoopDetectionAnalysisTest.java::testDetectLoopsEndToEnd`:
/// Two routers connected by two parallel links (`LINK_1`, `LINK_2`):
/// - `src` routes `DST_PREFIX_1` via `LINK_1` and `DST_PREFIX_2` via `LINK_2`
/// - `dest` routes `DST_PREFIX_1` via `LINK_2` and `DST_PREFIX_2` via `LINK_1`
///
/// Exact symbolic loop set must equal `DST_PREFIX_1 | DST_PREFIX_2` with zero false positives.
#[test]
fn bdd_loop_detection_end_to_end_two_link_cycle() {
    let mut src = model_with_ifaces("src", &[("Gi0/0", "10.0.1.1/30"), ("Gi0/1", "10.0.2.1/30")]);
    src.routing.static_routes.extend([
        static_ip(DEFAULT_VRF, "192.0.2.1/32", Ipv4Addr::new(10, 0, 1, 2)),
        static_ip(DEFAULT_VRF, "198.51.100.1/32", Ipv4Addr::new(10, 0, 2, 2)),
        // Non-looping route from src to dest's loopback
        static_ip(DEFAULT_VRF, "203.0.113.1/32", Ipv4Addr::new(10, 0, 1, 2)),
    ]);

    let mut dest = model_with_ifaces(
        "dest",
        &[
            ("Gi0/0", "10.0.1.2/30"),
            ("Gi0/1", "10.0.2.2/30"),
            ("Loopback0", "203.0.113.1/32"),
        ],
    );
    dest.routing.static_routes.extend([
        static_ip(DEFAULT_VRF, "192.0.2.1/32", Ipv4Addr::new(10, 0, 2, 1)),
        static_ip(DEFAULT_VRF, "198.51.100.1/32", Ipv4Addr::new(10, 0, 1, 1)),
    ]);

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
    let expected_loop_bdd = arena.or(p1, p2).expect("or");

    assert_eq!(loops[0], expected_loop_bdd);
    assert_eq!(loops[1], expected_loop_bdd);

    // Concrete TracerouteEngine confirms Loop on a witness
    let witness = HeaderSpace::sat_flow(&arena, loops[0]).expect("loop witness");
    let traces = TracerouteEngine::new(&dp).trace(&starts[0], witness);
    assert!(
        traces
            .iter()
            .all(|t| t.disposition == FlowDisposition::Loop)
    );
}

/// Ported from `BDDLoopDetectionAnalysisTest.java::testNoFalsePositives`:
/// A topological routing cycle exists between `r1` and `r2`, but an ACL on `r2` drops
/// the traffic on the return edge so no packet can actually complete a loop.
#[test]
fn bdd_loop_detection_no_false_positives_disjoint_acl_cycle() {
    let mut r1 = model_with_ifaces("r1", &[("Gi0/0", "10.0.12.1/30")]);
    r1.routing.static_routes.push(static_ip(
        DEFAULT_VRF,
        "192.0.2.0/24",
        Ipv4Addr::new(10, 0, 12, 2),
    ));

    let mut r2 = model_with_ifaces("r2", &[("Gi0/0", "10.0.12.2/30")]);
    r2.interfaces
        .get_mut("Gi0/0")
        .expect("Gi0/0")
        .security_mut()
        .ingress_ipv4_acl = Some("BLOCK_CYCLE".to_string());
    // Topological cycle back to r1!
    r2.routing.static_routes.push(static_ip(
        DEFAULT_VRF,
        "192.0.2.0/24",
        Ipv4Addr::new(10, 0, 12, 1),
    ));
    let mut deny_cycle = empty_acl_line(AclAction::Deny);
    deny_cycle.dst_prefix = Some(v4_pfx("192.0.2.0/24"));
    insert_acl(
        &mut r2,
        "BLOCK_CYCLE",
        vec![deny_cycle, empty_acl_line(AclAction::Permit)],
    );

    let dp = dataplane_from_models([("r1", r1), ("r2", r2)]);
    let sym = SymbolicReachabilityEngine::new(&dp);

    let start = StartLocation::node_vrf("r1", DEFAULT_VRF);
    let mut arena = BddArena::new();
    let v4_only = HeaderSpace::encode_ipv4_only(&mut arena).expect("v4");
    let loops = sym
        .loop_flows_many(&mut arena, std::slice::from_ref(&start), v4_only)
        .expect("loops");
    assert_eq!(loops[0], BddId::FALSE);

    let query = bdd_dst_v4(&mut arena, "192.0.2.0/24");
    let reach = sym.reachability(&mut arena, &start, query).expect("reach");
    assert_eq!(reach.bdd_for(FlowDisposition::Loop), BddId::FALSE);
    assert_eq!(reach.bdd_for(FlowDisposition::DeniedIn), query);
}

/// Ported from `BDDMultipathInconsistencyTest.java`:
/// ECMP diamond where path 1 (`mid1`) permits all traffic and path 2 (`mid2`) denies TCP/443.
/// Intersecting `Accepted` and `DeniedIn` BDDs isolates the exact multipath inconsistency
/// (TCP/443), and concrete `TracerouteEngine` confirms 1 `Accepted` + 1 `DeniedIn` trace.
#[test]
fn bdd_multipath_inconsistency_ecmp_permit_vs_deny() {
    let mut src = model_with_ifaces("src", &[("Gi0/0", "10.0.1.1/30"), ("Gi0/1", "10.0.2.1/30")]);
    src.routing.static_routes.extend([
        static_ip(DEFAULT_VRF, "198.51.100.10/32", Ipv4Addr::new(10, 0, 1, 2)),
        static_ip(DEFAULT_VRF, "198.51.100.10/32", Ipv4Addr::new(10, 0, 2, 2)),
    ]);

    let mut mid1 = model_with_ifaces(
        "mid1",
        &[("Gi0/0", "10.0.1.2/30"), ("Gi0/1", "10.0.3.1/30")],
    );
    mid1.routing.static_routes.push(static_ip(
        DEFAULT_VRF,
        "198.51.100.10/32",
        Ipv4Addr::new(10, 0, 3, 2),
    ));

    let mut mid2 = model_with_ifaces(
        "mid2",
        &[("Gi0/0", "10.0.2.2/30"), ("Gi0/1", "10.0.4.1/30")],
    );
    mid2.interfaces
        .get_mut("Gi0/0")
        .expect("Gi0/0")
        .security_mut()
        .ingress_ipv4_acl = Some("DENY_HTTPS".to_string());
    mid2.routing.static_routes.push(static_ip(
        DEFAULT_VRF,
        "198.51.100.10/32",
        Ipv4Addr::new(10, 0, 4, 2),
    ));
    insert_acl(
        &mut mid2,
        "DENY_HTTPS",
        vec![
            tcp_dst_port_acl_line(AclAction::Deny, 443),
            empty_acl_line(AclAction::Permit),
        ],
    );

    let dst = model_with_ifaces(
        "dst",
        &[
            ("Gi0/0", "10.0.3.2/30"),
            ("Gi0/1", "10.0.4.2/30"),
            ("Loopback0", "198.51.100.10/32"),
        ],
    );

    let dp = dataplane_from_models([("src", src), ("mid1", mid1), ("mid2", mid2), ("dst", dst)]);
    let sym = SymbolicReachabilityEngine::new(&dp);

    let start = StartLocation::node_vrf("src", DEFAULT_VRF);
    let mut arena = BddArena::new();
    let query = bdd_dst_v4(&mut arena, "198.51.100.10/32");
    let reach = sym.reachability(&mut arena, &start, query).expect("reach");

    let inconsistent = arena
        .and(
            reach.bdd_for(FlowDisposition::Accepted),
            reach.bdd_for(FlowDisposition::DeniedIn),
        )
        .expect("and");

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

/// Ported from `BDDReachabilityAnalysisTest.java` differential semantics:
/// Comparing two snapshots where an ACL change opens TCP/443 (`increased`) and blocks
/// TCP/80 (`decreased`) yields exact differential witnesses verified on both snapshots.
#[test]
fn bdd_differential_reachability_acl_regression_and_fix() {
    let build_dp = |allow_port: u16| {
        let mut r1 = model_with_ifaces("r1", &[("Gi0/0", "10.0.12.1/30")]);
        r1.routing.static_routes.push(static_ip(
            DEFAULT_VRF,
            "198.51.100.10/32",
            Ipv4Addr::new(10, 0, 12, 2),
        ));

        let mut r2 = model_with_ifaces(
            "r2",
            &[("Gi0/0", "10.0.12.2/30"), ("Loopback0", "198.51.100.10/32")],
        );
        r2.interfaces
            .get_mut("Gi0/0")
            .expect("Gi0/0")
            .security_mut()
            .ingress_ipv4_acl = Some("WEB_ACL".to_string());
        insert_acl(
            &mut r2,
            "WEB_ACL",
            vec![tcp_dst_port_acl_line(AclAction::Permit, allow_port)],
        );
        dataplane_from_models([("r1", r1), ("r2", r2)])
    };

    let base_dp = build_dp(80);
    let delta_dp = build_dp(443);

    let start = StartLocation::node_vrf("r1", DEFAULT_VRF);
    let mut arena = BddArena::new();
    let dst = bdd_dst_v4(&mut arena, "198.51.100.10/32");
    let tcp = bdd_proto(&mut arena, 6);
    let query = arena.and(dst, tcp).expect("query");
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
    let inc_flow = diff
        .increased_witness(&arena)
        .expect("increased Accepted witness (TCP/443)");
    assert_eq!(inc_flow.dst_port, 443);
    assert_eq!(
        TracerouteEngine::new(&base_dp).trace(&start, inc_flow)[0].disposition,
        FlowDisposition::DeniedIn
    );
    assert_eq!(
        TracerouteEngine::new(&delta_dp).trace(&start, inc_flow)[0].disposition,
        FlowDisposition::Accepted
    );

    let dec_flow = diff
        .decreased_witness(&arena)
        .expect("decreased Accepted witness (TCP/80)");
    assert_eq!(dec_flow.dst_port, 80);
    assert_eq!(
        TracerouteEngine::new(&base_dp).trace(&start, dec_flow)[0].disposition,
        FlowDisposition::Accepted
    );
    assert_eq!(
        TracerouteEngine::new(&delta_dp).trace(&start, dec_flow)[0].disposition,
        FlowDisposition::DeniedIn
    );
}

// ===========================================================================
// PART B: Batfish Minesweeper BGP Route-Policy Parity (`minesweeper/*Test.java`)
// ===========================================================================

/// Ported from `SearchRoutePoliciesAnswererTest.java`:
/// `testPermitAll`, `testDenyNone`, `testInputAPrefix`, and `testOutputAPrefix`.
#[test]
fn minesweeper_search_permit_all_and_deny_none() {
    let mut cfg = NeutralConfig::default();
    insert_policy(
        &mut cfg,
        "PERMIT_ALL",
        vec![RoutePolicyStatement::new(RoutePolicyAction::Permit)],
    );
    let any = BgpRouteConstraints::new();

    // 1. PermitAll -> finds witness with zero differences
    let w = search_route_policy(&cfg, "PERMIT_ALL", &any, RoutePolicyAction::Permit, None)
        .expect("permit-all witness");
    assert_eq!(w.action, RoutePolicyAction::Permit);
    assert_eq!(w.differences, Vec::<String>::new());
    assert_eq!(w.output_route.as_ref(), Some(&w.input_route));

    // 2. DenyNone -> UNSAT
    assert!(search_route_policy(&cfg, "PERMIT_ALL", &any, RoutePolicyAction::Deny, None).is_none());

    // 3. Input exact prefix constraint 192.0.2.1/32
    let pfx = ip_pfx("192.0.2.1/32");
    let exact = BgpRouteConstraints::new().with_prefix(PrefixSpaceConstraint::exact(pfx));
    let w_in = search_route_policy(&cfg, "PERMIT_ALL", &exact, RoutePolicyAction::Permit, None)
        .expect("input prefix witness");
    assert_eq!(w_in.input_route.prefix, pfx);
    assert_eq!(w_in.output_route.as_ref().expect("out").prefix, pfx);

    // 4. Output exact prefix constraint 192.0.2.1/32 with unconstrained input
    let w_out = search_route_policy(
        &cfg,
        "PERMIT_ALL",
        &any,
        RoutePolicyAction::Permit,
        Some(&exact),
    )
    .expect("output prefix witness");
    assert_eq!(w_out.input_route.prefix, pfx);
    assert_eq!(w_out.output_route.as_ref().expect("out").prefix, pfx);
}

/// Ported from `SearchRoutePoliciesAnswererTest.java`:
/// Prefix-list range (`192.0.2.0/24 ge 25 le 28`) + local-pref / MED / tag set clauses,
/// permit & deny witness extraction, and `with_violated_output` compliance proof.
#[test]
fn minesweeper_search_prefix_range_and_mutation_clauses() {
    let mut cfg = NeutralConfig::default();
    insert_prefix_list(
        &mut cfg,
        "CUST_RANGE",
        vec![pl_entry(10, "192.0.2.0/24", Some((25, 28)))],
    );

    let mut stmt = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    stmt.sequence = Some(10);
    stmt.match_prefix_lists = vec!["CUST_RANGE".to_string()];
    stmt.set_local_preference = Some(250);
    stmt.set_metric = Some(50);
    stmt.set_tag = Some(4200);
    insert_policy(&mut cfg, "CUST_IN", vec![stmt]);

    // 1. Permit witness must be inside 192.0.2.0/24 with len in 25..=28 and carry mutations
    let permit_w = search_route_policy(
        &cfg,
        "CUST_IN",
        &BgpRouteConstraints::new(),
        RoutePolicyAction::Permit,
        None,
    )
    .expect("permit witness");
    let range = PrefixSpaceConstraint::with_range(ip_pfx("192.0.2.0/24"), 25..=28);
    assert!(range.matches(permit_w.input_route.prefix));
    let out = permit_w.output_route.as_ref().expect("output");
    assert_eq!((out.local_preference, out.med, out.tag), (250, 50, 4200));

    // Independent concrete verification
    let mut ctx = permit_w.input_route.to_policy_context();
    assert!(eval_policy(&cfg, "CUST_IN", &mut ctx));
    assert_eq!(
        (ctx.local_preference, ctx.metric, ctx.tag),
        (250, 50, Some(4200))
    );

    // 2. Deny witness within 192.0.2.0/24 subtree (e.g. /24 or /29..32)
    let subtree = BgpRouteConstraints::new()
        .with_prefix(PrefixSpaceConstraint::subtree(ip_pfx("192.0.2.0/24")));
    let deny_w = search_route_policy(&cfg, "CUST_IN", &subtree, RoutePolicyAction::Deny, None)
        .expect("deny witness");
    assert_eq!(deny_w.action, RoutePolicyAction::Deny);
    assert!(!range.matches(deny_w.input_route.prefix));

    // 3. Output compliance proof: no permitted route violates LP == 250 && MED == 50 && tag == 4200
    let required_out = BgpRouteConstraints::new()
        .with_local_preference(250..=250)
        .with_med(50..=50)
        .with_tag(4200..=4200);
    let violation = SearchRoutePolicyQuery::new(
        "CUST_IN",
        BgpRouteConstraints::new(),
        RoutePolicyAction::Permit,
    )
    .with_violated_output(required_out)
    .execute(&cfg);
    assert!(violation.is_none());
}

/// Ported from `AsPathRegexAtomicPredicatesTest.java` & `SymbolicAsPathRegexTest.java`:
/// Verifies Cisco/EOS/Junos AS-path regex semantics (`^$`, `^65001_`, `_65100_`, `65001$`)
/// and UNSAT detection on contradictory AS-path constraints.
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
        cfg.policy_mut().as_path_lists.insert(
            acl_name.clone(),
            AsPathAccessList {
                name: acl_name.clone(),
                entries: vec![AsPathAccessListEntry {
                    action: AclAction::Permit,
                    regex: regex.to_string(),
                }],
            },
        );
        let mut stmt = RoutePolicyStatement::new(RoutePolicyAction::Permit);
        stmt.match_as_path_lists = vec![acl_name];
        insert_policy(&mut cfg, policy_name, vec![stmt]);

        let w = search_route_policy(
            &cfg,
            policy_name,
            &BgpRouteConstraints::new(),
            RoutePolicyAction::Permit,
            None,
        )
        .unwrap_or_else(|| panic!("expected witness for {policy_name} ({regex})"));

        assert!(
            matches_as_path_regex(regex, &w.input_route.as_path),
            "witness as_path {:?} did not match {regex}",
            w.input_route.as_path
        );
        let mut ctx = w.input_route.to_policy_context();
        assert!(eval_policy(&cfg, policy_name, &mut ctx));
    }

    // Contradiction: requiring empty AS-path (^$) as input cannot satisfy ^65001_
    let empty_only = BgpRouteConstraints::new().with_as_path_regex("^$");
    assert!(
        search_route_policy(
            &cfg,
            "MATCH_FIRST_65001",
            &empty_only,
            RoutePolicyAction::Permit,
            None
        )
        .is_none()
    );
}

/// Ported from `AsPathRegexAtomicPredicatesTest.java::testPrependAPs` & `TransferBDDTest.java`:
/// Verifies `set_as_path_prepend` mutates output `as_path` and interacts with output
/// `as_path_length` constraints.
#[test]
fn minesweeper_search_as_path_prepend_and_length_bounds() {
    let mut cfg = NeutralConfig::default();
    let mut stmt = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    stmt.set_as_path_prepend = vec![65000, 65000];
    insert_policy(&mut cfg, "PREPEND_TWICE", vec![stmt]);

    // Input length 1..=2 -> output length is always 3..=4, so output length >= 5 is UNSAT
    let input = BgpRouteConstraints::new().with_as_path_length(1..=2);
    let out_too_long = BgpRouteConstraints::new().with_as_path_length(5..=10);
    assert!(
        search_route_policy(
            &cfg,
            "PREPEND_TWICE",
            &input,
            RoutePolicyAction::Permit,
            Some(&out_too_long)
        )
        .is_none()
    );

    // Output length 3..=4 is SAT and output starts with [65000, 65000]
    let out_expected = BgpRouteConstraints::new().with_as_path_length(3..=4);
    let w = search_route_policy(
        &cfg,
        "PREPEND_TWICE",
        &input,
        RoutePolicyAction::Permit,
        Some(&out_expected),
    )
    .expect("prepend witness");
    let out = w.output_route.as_ref().expect("out");
    assert_eq!(&out.as_path[..2], &[65000, 65000]);
    assert_eq!(out.as_path.len(), w.input_route.as_path.len() + 2);
}

/// Ported from `CommunitySetExprToBDDTest.java` & `SetCommunitiesVisitorTest.java`:
/// Verifies community match, add (union), delete (difference), and set (overwrite)
/// semantics in `search_route_policy`.
#[test]
fn minesweeper_community_add_delete_overwrite_and_match() {
    let mut cfg = NeutralConfig::default();
    insert_community_list(&mut cfg, "INTERNAL", &["65000:100"]);

    // Policy 1: add 65000:200, delete INTERNAL (65000:100)
    let mut s1 = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    s1.add_communities = vec!["65000:200".to_string()];
    s1.delete_communities = vec!["INTERNAL".to_string()];
    insert_policy(&mut cfg, "ADD_AND_STRIP", vec![s1]);

    // Even when input requires 65000:100, output NEVER contains 65000:100
    let in_with_internal = BgpRouteConstraints::new().with_required_community("65000:100");
    let out_leaked = BgpRouteConstraints::new().with_required_community("65000:100");
    assert!(
        search_route_policy(
            &cfg,
            "ADD_AND_STRIP",
            &in_with_internal,
            RoutePolicyAction::Permit,
            Some(&out_leaked)
        )
        .is_none()
    );

    // Output ALWAYS contains 65000:200 and NOT 65000:100
    let out_clean = BgpRouteConstraints::new()
        .with_required_community("65000:200")
        .with_forbidden_community("65000:100");
    let w1 = search_route_policy(
        &cfg,
        "ADD_AND_STRIP",
        &in_with_internal,
        RoutePolicyAction::Permit,
        Some(&out_clean),
    )
    .expect("clean output witness");
    let out1 = w1.output_route.as_ref().expect("out1");
    assert!(out1.communities.contains("65000:200"));
    assert!(!out1.communities.contains("65000:100"));

    // Policy 2: overwrite (set_communities) replaces existing community 65000:999 with 65000:1
    let mut s2 = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    s2.set_communities = vec!["65000:1".to_string()];
    insert_policy(&mut cfg, "OVERWRITE_COMM", vec![s2]);

    let in_999 = BgpRouteConstraints::new().with_required_community("65000:999");
    let out_999 = BgpRouteConstraints::new().with_required_community("65000:999");
    assert!(
        search_route_policy(
            &cfg,
            "OVERWRITE_COMM",
            &in_999,
            RoutePolicyAction::Permit,
            Some(&out_999)
        )
        .is_none()
    );
    let w2 = search_route_policy(
        &cfg,
        "OVERWRITE_COMM",
        &in_999,
        RoutePolicyAction::Permit,
        None,
    )
    .expect("overwrite witness");
    assert_eq!(
        w2.output_route.as_ref().expect("out2").communities,
        BTreeSet::from(["65000:1".to_string()])
    );
}

/// Ported from `CompareRoutePoliciesAnswererTest.java`:
/// `testBothPermit`, `testPermitDeny`, `testPermitDenyDeadCode`, and semantic equivalence
/// across refactored prefix-lists (`192.0.2.0/32 + 192.0.2.1/32` vs `192.0.2.0/31 ge 32 le 32`).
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
    insert_prefix_list(
        &mut cfg,
        "SLASH31_HOSTS",
        vec![pl_entry(10, "192.0.2.0/31", Some((32, 32)))],
    );

    let mut p_a = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    p_a.match_prefix_lists = vec!["TWO_HOSTS".to_string()];
    let mut p_b = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    p_b.match_prefix_lists = vec!["SLASH31_HOSTS".to_string()];

    insert_policy(&mut cfg, "REF_EQUIV_A", vec![p_a]);
    insert_policy(&mut cfg, "REF_EQUIV_B", vec![p_b]);
    insert_policy(
        &mut cfg,
        "ALWAYS_PERMIT",
        vec![RoutePolicyStatement::new(RoutePolicyAction::Permit)],
    );
    // Dead code after unconditional deny (matches Batfish `testPermitDenyDeadCode`)
    insert_policy(
        &mut cfg,
        "DENY_THEN_DEAD_PERMIT",
        vec![
            RoutePolicyStatement::new(RoutePolicyAction::Deny),
            RoutePolicyStatement::new(RoutePolicyAction::Permit),
        ],
    );

    let any = BgpRouteConstraints::new();
    // 1. Semantically equivalent refactored prefix lists -> None
    assert!(compare_route_policies(&cfg, "REF_EQUIV_A", "REF_EQUIV_B", &any).is_none());

    // 2. Action difference with dead code -> Some(diff)
    let diff = compare_route_policies(&cfg, "DENY_THEN_DEAD_PERMIT", "ALWAYS_PERMIT", &any)
        .expect("action diff witness");
    assert_eq!(diff.action_a, RoutePolicyAction::Deny);
    assert_eq!(diff.action_b, RoutePolicyAction::Permit);
    assert!(diff.output_a.is_none());
    assert!(diff.output_b.is_some());
}

/// Ported from `CompareRoutePoliciesAnswererTest.java`:
/// `testLocalPrefDifference` and `testSetTagDifference` — both policies permit,
/// but mutate attributes differently; counterexample witness pinpoints the exact diff.
#[test]
fn minesweeper_compare_attribute_mutation_differences() {
    let mut cfg = NeutralConfig::default();

    for (name, lp) in [("LP_200", 200), ("LP_100", 100)] {
        let mut s = RoutePolicyStatement::new(RoutePolicyAction::Permit);
        s.set_local_preference = Some(lp);
        insert_policy(&mut cfg, name, vec![s]);
    }
    let any = BgpRouteConstraints::new();
    let lp_diff =
        compare_route_policies(&cfg, "LP_200", "LP_100", &any).expect("local_pref diff witness");
    assert_eq!(
        (lp_diff.action_a, lp_diff.action_b),
        (RoutePolicyAction::Permit, RoutePolicyAction::Permit)
    );
    assert_eq!(lp_diff.output_a.as_ref().expect("a").local_preference, 200);
    assert_eq!(lp_diff.output_b.as_ref().expect("b").local_preference, 100);
    assert!(
        lp_diff
            .differences
            .iter()
            .any(|d| d.contains("local_preference")),
        "expected local_preference in {:?}",
        lp_diff.differences
    );

    for (name, tag) in [("TAG_0", 0), ("TAG_1", 1)] {
        let mut s = RoutePolicyStatement::new(RoutePolicyAction::Permit);
        s.set_tag = Some(tag);
        insert_policy(&mut cfg, name, vec![s]);
    }
    let tag_diff = compare_route_policies(&cfg, "TAG_0", "TAG_1", &any).expect("tag diff witness");
    assert_eq!(
        (tag_diff.action_a, tag_diff.action_b),
        (RoutePolicyAction::Permit, RoutePolicyAction::Permit)
    );
    assert_eq!(tag_diff.output_a.as_ref().expect("a").tag, 0);
    assert_eq!(tag_diff.output_b.as_ref().expect("b").tag, 1);
    assert!(
        tag_diff.differences.iter().any(|d| d.contains("tag")),
        "expected tag in {:?}",
        tag_diff.differences
    );
}

/// Ported from `TransferBDDTest.java`:
/// Chained `route-map` with `continue_seq` and `call_policy`, verifying cumulative
/// attribute mutations across clauses and subsequent `Deny` short-circuiting.
#[test]
fn minesweeper_transfer_bdd_chained_call_and_continue_semantics() {
    let mut cfg = NeutralConfig::default();
    insert_community_list(&mut cfg, "BLACKHOLE", &["65000:666"]);

    // Sub-policy called from seq 20
    let mut sub_stmt = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    sub_stmt.sequence = Some(10);
    sub_stmt.set_tag = Some(999);
    sub_stmt.set_metric = Some(25);
    sub_stmt.set_origin = Some(BgpOrigin::Incomplete);
    insert_policy(&mut cfg, "SUB_ENRICH", vec![sub_stmt]);

    // Main policy: seq 10 (LP=200, add 65000:10, continue 20) -> seq 20 (call SUB_ENRICH, continue 30)
    // -> seq 30 (deny BLACKHOLE) -> seq 40 (permit rest)
    let mut s10 = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    s10.sequence = Some(10);
    s10.set_local_preference = Some(200);
    s10.add_communities = vec!["65000:10".to_string()];
    s10.continue_seq = Some(20);

    let mut s20 = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    s20.sequence = Some(20);
    s20.call_policy = Some("SUB_ENRICH".to_string());
    s20.continue_seq = Some(30);

    let mut s30 = RoutePolicyStatement::new(RoutePolicyAction::Deny);
    s30.sequence = Some(30);
    s30.match_communities = vec!["BLACKHOLE".to_string()];

    let mut s40 = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    s40.sequence = Some(40);
    insert_policy(&mut cfg, "CHAINED_IN", vec![s10, s20, s30, s40]);

    // 1. Permitted witness carries ALL cumulative mutations from seq 10 + SUB_ENRICH
    let w = search_route_policy(
        &cfg,
        "CHAINED_IN",
        &BgpRouteConstraints::new(),
        RoutePolicyAction::Permit,
        None,
    )
    .expect("chained permit witness");
    let out = w.output_route.as_ref().expect("out");
    assert_eq!(
        (out.local_preference, out.tag, out.med, out.origin),
        (200, 999, 25, BgpOrigin::Incomplete)
    );
    assert!(out.communities.contains("65000:10"));
    assert!(!out.communities.contains("65000:666"));

    // 2. Routes carrying 65000:666 are NEVER permitted even though seq 10 & 20 matched first
    let bh_input = BgpRouteConstraints::new().with_required_community("65000:666");
    assert!(
        search_route_policy(
            &cfg,
            "CHAINED_IN",
            &bh_input,
            RoutePolicyAction::Permit,
            None
        )
        .is_none()
    );
    let bh_deny = search_route_policy(&cfg, "CHAINED_IN", &bh_input, RoutePolicyAction::Deny, None)
        .expect("blackhole deny witness");
    assert_eq!(bh_deny.action, RoutePolicyAction::Deny);
}

/// Ported from `TransferBDDTest.java`:
/// Implicit default-deny at end of policy and negated predicates (`match_not_prefix_lists`,
/// `match_not_communities`).
#[test]
fn minesweeper_transfer_bdd_default_deny_and_negated_match() {
    let mut cfg = NeutralConfig::default();
    insert_prefix_list(
        &mut cfg,
        "PRIVATE",
        vec![pl_entry(10, "192.0.2.0/24", Some((24, 32)))],
    );
    insert_community_list(&mut cfg, "NO_EXPORT", &["65535:65281"]);

    // Permit only if NOT in PRIVATE and NOT carrying NO_EXPORT; implicit default deny otherwise
    let mut stmt = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    stmt.match_not_prefix_lists = vec!["PRIVATE".to_string()];
    stmt.match_not_communities = vec!["NO_EXPORT".to_string()];
    insert_policy(&mut cfg, "SAFE_EXPORT", vec![stmt]);

    // 1. PRIVATE prefix -> implicit default deny (Permit is UNSAT)
    let priv_in = BgpRouteConstraints::new()
        .with_prefix(PrefixSpaceConstraint::subtree(ip_pfx("192.0.2.0/24")));
    assert!(
        search_route_policy(
            &cfg,
            "SAFE_EXPORT",
            &priv_in,
            RoutePolicyAction::Permit,
            None
        )
        .is_none()
    );
    assert!(
        search_route_policy(&cfg, "SAFE_EXPORT", &priv_in, RoutePolicyAction::Deny, None).is_some()
    );

    // 2. Non-PRIVATE prefix WITH NO_EXPORT -> implicit default deny (Permit is UNSAT)
    let no_exp_in = BgpRouteConstraints::new()
        .with_prefix(PrefixSpaceConstraint::exact(ip_pfx("198.51.100.0/24")))
        .with_required_community("65535:65281");
    assert!(
        search_route_policy(
            &cfg,
            "SAFE_EXPORT",
            &no_exp_in,
            RoutePolicyAction::Permit,
            None
        )
        .is_none()
    );

    // 3. Non-PRIVATE prefix WITHOUT NO_EXPORT -> Permitted
    let public_in = BgpRouteConstraints::new()
        .with_prefix(PrefixSpaceConstraint::exact(ip_pfx("198.51.100.0/24")))
        .with_forbidden_community("65535:65281");
    let w = search_route_policy(
        &cfg,
        "SAFE_EXPORT",
        &public_in,
        RoutePolicyAction::Permit,
        None,
    )
    .expect("public permitted witness");
    assert_eq!(w.action, RoutePolicyAction::Permit);
}

/// Ported from `CompareRoutePoliciesAnswererTest.java` (peer-group & direction comparison):
/// Compares two BGP peer groups where inbound policies are equivalent (`None`) while
/// outbound policies diverge on MED mutation (`Some(diff)`).
#[test]
fn minesweeper_compare_peer_group_policies_in_and_out() {
    let mut cfg = NeutralConfig::default();
    insert_policy(
        &mut cfg,
        "IN_COMMON",
        vec![RoutePolicyStatement::new(RoutePolicyAction::Permit)],
    );
    for (name, med) in [("OUT_PRIMARY", 10), ("OUT_BACKUP", 20)] {
        let mut s = RoutePolicyStatement::new(RoutePolicyAction::Permit);
        s.set_metric = Some(med);
        insert_policy(&mut cfg, name, vec![s]);
    }

    let mut bgp = BgpProcess::new(65000);
    for (pg_name, exp) in [("TRANSIT_A", "OUT_PRIMARY"), ("TRANSIT_B", "OUT_BACKUP")] {
        let mut pg = BgpPeerGroup::new(pg_name);
        pg.import_policy = Some("IN_COMMON".to_string());
        pg.export_policy = Some(exp.to_string());
        bgp.peer_groups.insert(pg_name.to_string(), pg);
    }
    cfg.routing.bgp_processes.push(bgp);

    // Inbound policies are identical -> None
    assert!(
        compare_peer_group_policies(&cfg, "TRANSIT_A", "TRANSIT_B", RoutePolicyDirection::In)
            .is_none()
    );

    // Outbound policies differ on MED (10 vs 20) -> Some(diff)
    let out_diff =
        compare_peer_group_policies(&cfg, "TRANSIT_A", "TRANSIT_B", RoutePolicyDirection::Out)
            .expect("outbound MED diff");
    assert_eq!(
        (out_diff.action_a, out_diff.action_b),
        (RoutePolicyAction::Permit, RoutePolicyAction::Permit)
    );
    assert_eq!(out_diff.output_a.as_ref().expect("a").med, 10);
    assert_eq!(out_diff.output_b.as_ref().expect("b").med, 20);
}
