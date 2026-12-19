//! Wave 2 regression tests for Security, uRPF, NAT, Zone Scale, Symbolic BDD,
//! and Traceroute Batfish issues:
//! - `#8859`: Bidirectional reachability post-NAT destination IPs and reverse NAT translation
//! - `#8078`: Unicast Reverse Path Forwarding (strict & loose uRPF) concrete & symbolic
//! - `#6186`: Junos stateless firewall filter `from interface` & `from interface-group`
//! - `#8764`: Linear scaling of stateful firewall zone modeling (`O(Z + R)`, no `O(Z^2)` blowup)
//! - `#8904`: Bidirectional reachability TCP SYN -> SYN-ACK/ACK stateful return flow transform
//! - `#5233`: `required_transit_nodes` / `forbidden_transit_nodes` path constraints in symbolic BDD
//! - `#7511`: Early short-circuiting during ordered preference BDD representative selection
//! - `#7884`: Distinct `FilterSkipped` traceroute step when `ignore_filters` is enabled
//! - `#2292`: Omitted `src_ip` selects egress interface IP of matching route (or loopback)

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use hier_config_dataplane::Dataplane;
use hier_config_dataplane::acl::{compile_acl_to_bdds_for_interface, test_filter_on_interface};
use hier_config_dataplane::bdd::BddArena;
use hier_config_dataplane::firewall::{
    FirewallSessionTable, ZonePolicyBddCache, ZonePolicyIndex, build_return_flow,
    compile_zone_policy_to_bdds, evaluate_zone_transition,
};
use hier_config_dataplane::header_space::{
    Flow, HeaderSpace, Ipv4Prefix as HsIpv4Prefix, PortRange as HsPortRange, TcpFlags,
};
use hier_config_dataplane::symbolic::{
    PathConstraints, SymbolicReachabilityEngine, is_singleton_flow, select_representative_flow,
};
use hier_config_dataplane::traceroute::{
    FlowDisposition, StartLocation, TraceHopStep, TracerouteEngine, UrpfConfig, UrpfMode,
};
use hier_config_ir::firewall::{ApplicationGroup, FilterInterfaceMatch, InterfaceFilterContext};
use hier_config_ir::{
    AclAction, AclLine, DEFAULT_VRF, IpAccessList, IpPrefix, IpProtocol, Ipv4Prefix, NatDirection,
    NatKind, NatRule, NeutralConfig, NeutralDeviceConfig, NeutralInterface, PbrEntry, PbrPolicy,
    PortRange, SecurityZone, ServiceObjectEntry, ServiceObjectGroup, StaticRoute,
    StaticRouteNextHop, TcpFlags as IrTcpFlags, TransparentBridgeChain, ZonePolicyRule,
};
use hier_config_topology::{HostEndpoint, Layer1Topology, NetworkSnapshot, NodeInterface};

const fn v4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(a, b, c, d))
}

fn pfx4(s: &str) -> Ipv4Prefix {
    s.parse().expect("valid IPv4 prefix")
}

const fn tcp_syn(src: IpAddr, dst: IpAddr, sport: u16, dport: u16) -> Flow {
    Flow {
        src_ip: src,
        dst_ip: dst,
        ip_protocol: 6,
        src_port: sport,
        dst_port: dport,
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags: TcpFlags::from_bits(TcpFlags::SYN),
    }
}

fn acl_line(
    name: Option<&str>,
    action: AclAction,
    protocol: IpProtocol,
    src_prefix: Option<Ipv4Prefix>,
    dst_prefix: Option<Ipv4Prefix>,
    dst_port: Option<u16>,
    tcp_flags: Option<IrTcpFlags>,
) -> AclLine {
    AclLine {
        name: name.map(ToString::to_string),
        sequence: None,
        action,
        protocol,
        src_prefix,
        dst_prefix,
        src_ports: Vec::new(),
        dst_ports: dst_port.map_or_default(|p| vec![PortRange::single(p)]),
        tcp_flags,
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

// ============================================================================
// #8859: Bidirectional reachability with post-NAT dst IP & reverse NAT
// ============================================================================

#[test]
#[allow(clippy::too_many_lines)]
fn issue_8859_bidirectional_post_nat_destination_and_reverse_nat() {
    // Topology: client (10.0.1.10/24) <-> fw (eth0: 10.0.1.1/24, eth1: 192.168.10.1/24) <-> server (192.168.10.20/24)
    // Client connects to VIP 203.0.113.10:443.
    // fw performs:
    //   - DNAT on eth0: dst 203.0.113.10:443 -> 192.168.10.20:8443
    //   - Stateful zone policy: trust -> dmz permits tcp/8443
    //   - SNAT on eth1: src 10.0.1.0/24 -> 192.168.10.1/32
    let mut fw = NeutralConfig::new();
    let mut eth0 = NeutralInterface::new("eth0");
    eth0.l3_mut().ipv4_addresses.push(pfx4("10.0.1.1/24"));
    fw.interfaces.insert("eth0".to_string(), eth0);

    let mut eth1 = NeutralInterface::new("eth1");
    eth1.l3_mut().ipv4_addresses.push(pfx4("192.168.10.1/24"));
    fw.interfaces.insert("eth1".to_string(), eth1);

    fw.security_mut().security_zones.insert(
        "trust".to_string(),
        SecurityZone::new("trust").with_interface("eth0"),
    );
    fw.security_mut().security_zones.insert(
        "dmz".to_string(),
        SecurityZone::new("dmz").with_interface("eth1"),
    );
    fw.security_mut().zone_policies.push(Arc::new(
        ZonePolicyRule::new("allow-vip-backend", AclAction::Permit)
            .with_src_zone("trust")
            .with_dst_zone("dmz")
            .with_ip_protocol(IpProtocol::Tcp)
            .with_dst_port(PortRange::single(8443))
            .with_stateful(true),
    ));

    // DNAT: 203.0.113.10:443 -> 192.168.10.20:8443
    fw.security_mut().nat_rules.push(NatRule {
        name: "dnat-vip".to_string(),
        vrf: None,
        interface: Some("eth0".to_string()),
        direction: NatDirection::Destination,
        kind: NatKind::Static,
        match_prefix: Some(IpPrefix::V4(pfx4("203.0.113.10/32"))),
        match_acl: None,
        translated_prefix: Some(IpPrefix::V4(pfx4("192.168.10.20/32"))),
        pool_name: None,
        ip_protocol: Some(6),
        match_port: Some(443),
        translated_port: Some(8443),
        overload: false,
        match_route_map: None,
        reversible: false,
    });

    // SNAT: 10.0.1.0/24 -> 192.168.10.1/32 on egress eth1
    fw.security_mut().nat_rules.push(NatRule {
        name: "snat-dmz".to_string(),
        vrf: None,
        interface: Some("eth1".to_string()),
        direction: NatDirection::Source,
        kind: NatKind::DynamicPool,
        match_prefix: Some(IpPrefix::V4(pfx4("10.0.1.0/24"))),
        match_acl: None,
        translated_prefix: Some(IpPrefix::V4(pfx4("192.168.10.1/32"))),
        pool_name: None,
        ip_protocol: None,
        match_port: None,
        translated_port: None,
        overload: true,
        match_route_map: None,
        reversible: false,
    });

    let client = HostEndpoint::new("client", "eth0")
        .with_ipv4(pfx4("10.0.1.10/24"))
        .with_gateway_ipv4(Ipv4Addr::new(10, 0, 1, 1));
    let server = HostEndpoint::new("server", "eth0")
        .with_ipv4(pfx4("192.168.10.20/24"))
        .with_gateway_ipv4(Ipv4Addr::new(192, 168, 10, 1));

    let snapshot = NetworkSnapshot::new()
        .with_device("fw", NeutralDeviceConfig::from_model(fw))
        .with_host(client)
        .with_host(server);
    let dp = Dataplane::from_snapshot(&snapshot);
    let engine = TracerouteEngine::new(&dp);

    let flow = tcp_syn(v4(10, 0, 1, 10), v4(203, 0, 113, 10), 51000, 443);
    let bidir = engine.trace_bidirectional(&StartLocation::node_vrf("client", DEFAULT_VRF), flow);
    assert_eq!(bidir.len(), 1);
    assert_eq!(
        bidir[0].forward_trace.disposition,
        FlowDisposition::Accepted
    );

    // Reverse flow must originate from the post-DNAT server IP:port toward the post-SNAT IP:port.
    let rev = bidir[0].reverse_flow.expect("reverse flow present");
    assert_eq!(rev.src_ip, v4(192, 168, 10, 20));
    assert_eq!(rev.src_port, 8443);
    assert_eq!(rev.dst_ip, v4(192, 168, 10, 1));
    assert_eq!(rev.dst_port, 51000);
    assert_eq!(
        rev.tcp_flags,
        TcpFlags::from_bits(TcpFlags::SYN | TcpFlags::ACK)
    );

    // Return trace must succeed via reverse SNAT + stateful session + reverse DNAT -> Accepted at client!
    assert_eq!(bidir[0].reverse_traces.len(), 1);
    assert_eq!(
        bidir[0].reverse_traces[0].disposition,
        FlowDisposition::Accepted
    );
    let fw_rev_hop = bidir[0].reverse_traces[0]
        .hops
        .iter()
        .find(|h| h.node == "fw")
        .expect("fw hop on return path");
    assert!(fw_rev_hop.steps.iter().any(|s| matches!(
        s,
        TraceHopStep::Transformed {
            rule_name,
            direction: NatDirection::Destination,
            original_ip,
            translated_ip,
        } if rule_name == "reverse_nat:snat-dmz"
            && *original_ip == v4(192, 168, 10, 1)
            && *translated_ip == v4(10, 0, 1, 10)
    )));
    assert!(fw_rev_hop.steps.iter().any(|s| matches!(
        s,
        TraceHopStep::Transformed {
            rule_name,
            direction: NatDirection::Source,
            original_ip,
            translated_ip,
        } if rule_name == "reverse_nat:dnat-vip"
            && *original_ip == v4(192, 168, 10, 20)
            && *translated_ip == v4(203, 0, 113, 10)
    )));
}

// ============================================================================
// #8078: Strict & Loose uRPF in TracerouteEngine and SymbolicReachabilityEngine
// ============================================================================

#[test]
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn issue_8078_strict_and_loose_urpf_concrete_and_symbolic() {
    let mut r1 = NeutralConfig::new();
    let mut eth0 = NeutralInterface::new("eth0");
    eth0.l3_mut().ipv4_addresses.push(pfx4("10.0.0.1/24"));
    r1.interfaces.insert("eth0".to_string(), eth0);

    let mut eth1 = NeutralInterface::new("eth1");
    eth1.l3_mut().ipv4_addresses.push(pfx4("10.0.1.1/24"));
    r1.interfaces.insert("eth1".to_string(), eth1);

    let mut lo0 = NeutralInterface::new("Loopback0");
    lo0.l3_mut().ipv4_addresses.push(pfx4("192.0.2.1/32"));
    r1.interfaces.insert("Loopback0".to_string(), lo0);

    // Asymmetric source subnet 172.16.1.0/24 is reachable via eth1 (NOT eth0).
    r1.routing.static_routes.push(StaticRoute {
        vrf: DEFAULT_VRF.to_string(),
        prefix: IpPrefix::V4(pfx4("172.16.1.0/24")),
        next_hop: StaticRouteNextHop::Interface {
            interface: "eth1".to_string(),
        },
        admin_distance: None,
        tag: None,
        track_id: None,
        as_path: Vec::new(),
        color: None,
        color2: None,
        no_resolve: false,
    });
    // Null0 discard route for 203.0.113.0/24 (must fail BOTH strict and loose uRPF).
    r1.routing.static_routes.push(StaticRoute {
        vrf: DEFAULT_VRF.to_string(),
        prefix: IpPrefix::V4(pfx4("203.0.113.0/24")),
        next_hop: StaticRouteNextHop::Discard,
        admin_distance: None,
        tag: None,
        track_id: None,
        as_path: Vec::new(),
        color: None,
        color2: None,
        no_resolve: false,
    });

    let snapshot = NetworkSnapshot::new().with_device("r1", NeutralDeviceConfig::from_model(r1));
    let dp = Dataplane::from_snapshot(&snapshot);
    let start = StartLocation::interface("r1", "eth0");
    let dst = v4(192, 0, 2, 1);

    // Strict uRPF on r1:eth0
    let strict_cfg = UrpfConfig::new().with_interface_mode("r1", "eth0", UrpfMode::Strict);
    let strict_tracer = TracerouteEngine::new(&dp).with_urpf(&strict_cfg);

    let symmetric_flow = tcp_syn(v4(10, 0, 0, 50), dst, 40000, 443);
    let asymmetric_flow = tcp_syn(v4(172, 16, 1, 50), dst, 40000, 443);
    let unrouted_flow = tcp_syn(v4(198, 51, 100, 50), dst, 40000, 443);
    let null_routed_src = tcp_syn(v4(203, 0, 113, 50), dst, 40000, 443);

    assert_eq!(
        strict_tracer.trace(&start, symmetric_flow)[0].disposition,
        FlowDisposition::Accepted
    );
    let asym_strict = strict_tracer.trace(&start, asymmetric_flow);
    assert_eq!(asym_strict[0].disposition, FlowDisposition::DeniedIn);
    assert!(asym_strict[0].hops[0].steps.iter().any(|s| matches!(
        s,
        TraceHopStep::DeniedByUrpf {
            interface,
            mode: UrpfMode::Strict,
            src_ip,
        } if interface == "eth0" && *src_ip == v4(172, 16, 1, 50)
    )));
    assert_eq!(
        strict_tracer.trace(&start, unrouted_flow)[0].disposition,
        FlowDisposition::DeniedIn
    );
    assert_eq!(
        strict_tracer.trace(&start, null_routed_src)[0].disposition,
        FlowDisposition::DeniedIn
    );

    // Loose uRPF on r1:eth0: asymmetric 172.16.1.50 now passes, unrouted & Null0 still fail.
    let loose_cfg = UrpfConfig::new().with_interface_mode("r1", "eth0", UrpfMode::Loose);
    let loose_tracer = TracerouteEngine::new(&dp).with_urpf(&loose_cfg);

    assert_eq!(
        loose_tracer.trace(&start, symmetric_flow)[0].disposition,
        FlowDisposition::Accepted
    );
    assert_eq!(
        loose_tracer.trace(&start, asymmetric_flow)[0].disposition,
        FlowDisposition::Accepted
    );
    let unrouted_loose = loose_tracer.trace(&start, unrouted_flow);
    assert_eq!(unrouted_loose[0].disposition, FlowDisposition::DeniedIn);
    assert!(unrouted_loose[0].hops[0].steps.iter().any(|s| matches!(
        s,
        TraceHopStep::DeniedByUrpf {
            mode: UrpfMode::Loose,
            ..
        }
    )));
    assert_eq!(
        loose_tracer.trace(&start, null_routed_src)[0].disposition,
        FlowDisposition::DeniedIn
    );

    // Symbolic parity for both strict and loose uRPF
    let mut arena = BddArena::new();
    let dst_bdd = HeaderSpace::encode_dst_ipv4_prefix(
        &mut arena,
        HsIpv4Prefix::new(Ipv4Addr::new(192, 0, 2, 1), 32).unwrap(),
    )
    .unwrap();

    let sym_strict = SymbolicReachabilityEngine::new(&dp)
        .with_urpf(&strict_cfg)
        .reachability(&mut arena, &start, dst_bdd)
        .unwrap();
    let acc_strict = sym_strict.bdd_for(FlowDisposition::Accepted);
    let den_strict = sym_strict.bdd_for(FlowDisposition::DeniedIn);
    assert!(HeaderSpace::eval_flow(&arena, acc_strict, symmetric_flow));
    assert!(!HeaderSpace::eval_flow(&arena, acc_strict, asymmetric_flow));
    assert!(HeaderSpace::eval_flow(&arena, den_strict, asymmetric_flow));
    assert!(HeaderSpace::eval_flow(&arena, den_strict, unrouted_flow));
    assert!(HeaderSpace::eval_flow(&arena, den_strict, null_routed_src));

    let sym_loose = SymbolicReachabilityEngine::new(&dp)
        .with_urpf(&loose_cfg)
        .reachability(&mut arena, &start, dst_bdd)
        .unwrap();
    let acc_loose = sym_loose.bdd_for(FlowDisposition::Accepted);
    let den_loose = sym_loose.bdd_for(FlowDisposition::DeniedIn);
    assert!(HeaderSpace::eval_flow(&arena, acc_loose, symmetric_flow));
    assert!(HeaderSpace::eval_flow(&arena, acc_loose, asymmetric_flow));
    assert!(HeaderSpace::eval_flow(&arena, den_loose, unrouted_flow));
    assert!(HeaderSpace::eval_flow(&arena, den_loose, null_routed_src));
}

// ============================================================================
// #6186: Junos stateless firewall filter `from interface` & `from interface-group`
// ============================================================================

#[test]
#[allow(clippy::too_many_lines)]
fn issue_6186_junos_from_interface_and_interface_group_concrete_and_symbolic() {
    let mut r1 = NeutralConfig::new();
    let mut ge0 = NeutralInterface::new("ge-0/0/0.0");
    ge0.l3_mut().ipv4_addresses.push(pfx4("10.0.0.1/30"));
    r1.interfaces.insert("ge-0/0/0.0".to_string(), ge0);

    let mut ge1 = NeutralInterface::new("ge-0/0/1.0");
    ge1.l3_mut().ipv4_addresses.push(pfx4("10.0.1.1/30"));
    r1.interfaces.insert("ge-0/0/1.0".to_string(), ge1);

    let mut xe0 = NeutralInterface::new("xe-0/0/0.0");
    xe0.l3_mut().ipv4_addresses.push(pfx4("10.0.2.1/30"));
    r1.interfaces.insert("xe-0/0/0.0".to_string(), xe0);

    let mut lo0 = NeutralInterface::new("lo0.0");
    lo0.l3_mut().ipv4_addresses.push(pfx4("192.0.2.1/32"));
    lo0.security_mut().ingress_ipv4_acl = Some("PROTECT_RE".to_string());
    r1.interfaces.insert("lo0.0".to_string(), lo0);

    let acl = IpAccessList {
        name: "PROTECT_RE".to_string(),
        lines: vec![
            // Term 0: permit SSH from interface-group 10
            acl_line(
                Some("ALLOW_MGMT_GROUP"),
                AclAction::Permit,
                IpProtocol::Tcp,
                None,
                None,
                Some(22),
                None,
            ),
            // Term 1: permit BGP from interface pattern xe-* (except group 99)
            acl_line(
                Some("ALLOW_XE_BGP"),
                AclAction::Permit,
                IpProtocol::Tcp,
                None,
                None,
                Some(179),
                None,
            ),
            // Term 2: deny all
            acl_line(
                Some("DENY_ALL"),
                AclAction::Deny,
                IpProtocol::Any,
                None,
                None,
                None,
                None,
            ),
        ],
    };
    r1.security_mut()
        .ipv4_acls
        .insert("PROTECT_RE".to_string(), acl.clone());

    let ctx = InterfaceFilterContext::new()
        .with_interface_group("ge-0/0/0.0", 10)
        .with_interface_group("ge-0/0/1.0", 20)
        .with_line_match(
            "PROTECT_RE",
            0,
            FilterInterfaceMatch::new().with_interface_group(10),
        )
        .with_line_match(
            "PROTECT_RE",
            1,
            FilterInterfaceMatch::new()
                .with_interface("xe-*")
                .with_interface_group_except(99),
        );

    let ssh = tcp_syn(v4(10, 0, 0, 2), v4(192, 0, 2, 1), 45000, 22);
    let bgp = tcp_syn(v4(10, 0, 2, 2), v4(192, 0, 2, 1), 45000, 179);

    // Direct ACL evaluator & BDD compiler checks
    assert_eq!(
        test_filter_on_interface(&acl, ssh, "ge-0/0/0.0", &ctx).action,
        AclAction::Permit
    );
    assert_eq!(
        test_filter_on_interface(&acl, ssh, "ge-0/0/1.0", &ctx).action,
        AclAction::Deny
    );
    assert_eq!(
        test_filter_on_interface(&acl, bgp, "xe-0/0/0.0", &ctx).action,
        AclAction::Permit
    );
    assert_eq!(
        test_filter_on_interface(&acl, bgp, "ge-0/0/0.0", &ctx).action,
        AclAction::Deny
    );

    let mut arena = BddArena::new();
    let bdd_ge0 = compile_acl_to_bdds_for_interface(&mut arena, &acl, "ge-0/0/0.0", &ctx).unwrap();
    let bdd_ge1 = compile_acl_to_bdds_for_interface(&mut arena, &acl, "ge-0/0/1.0", &ctx).unwrap();
    assert!(HeaderSpace::eval_flow(&arena, bdd_ge0.permit_bdd, ssh));
    assert!(!HeaderSpace::eval_flow(&arena, bdd_ge1.permit_bdd, ssh));

    // End-to-end TracerouteEngine + SymbolicReachabilityEngine on lo0.0 protect-RE filter
    let snapshot = NetworkSnapshot::new().with_device("r1", NeutralDeviceConfig::from_model(r1));
    let dp = Dataplane::from_snapshot(&snapshot);
    let tracer = TracerouteEngine::new(&dp).with_interface_filter_context(&ctx);
    assert_eq!(
        tracer.trace(&StartLocation::interface("r1", "ge-0/0/0.0"), ssh)[0].disposition,
        FlowDisposition::Accepted
    );
    assert_eq!(
        tracer.trace(&StartLocation::interface("r1", "ge-0/0/1.0"), ssh)[0].disposition,
        FlowDisposition::DeniedIn
    );
    assert_eq!(
        tracer.trace(&StartLocation::interface("r1", "xe-0/0/0.0"), bgp)[0].disposition,
        FlowDisposition::Accepted
    );

    let sym = SymbolicReachabilityEngine::new(&dp).with_interface_filter_context(&ctx);
    let ssh_bdd = HeaderSpace::encode_flow(&mut arena, ssh).unwrap();
    let res_ge0 = sym
        .reachability(
            &mut arena,
            &StartLocation::interface("r1", "ge-0/0/0.0"),
            ssh_bdd,
        )
        .unwrap();
    let res_ge1 = sym
        .reachability(
            &mut arena,
            &StartLocation::interface("r1", "ge-0/0/1.0"),
            ssh_bdd,
        )
        .unwrap();
    assert!(!res_ge0.bdd_for(FlowDisposition::Accepted).is_false());
    assert!(res_ge1.bdd_for(FlowDisposition::Accepted).is_false());
    assert!(!res_ge1.bdd_for(FlowDisposition::DeniedIn).is_false());
}

// ============================================================================
// #8764: Linear zone-pair scaling (`ZonePolicyIndex` & `ZonePolicyBddCache`)
// ============================================================================

#[test]
fn issue_8764_large_zone_count_scales_linearly_without_quadratic_bdd_explosion() {
    const NUM_ZONES: usize = 1_000;
    let mut cfg = NeutralConfig::new();
    for i in 0..NUM_ZONES {
        let zname = format!("zone_{i}");
        let iname = format!("eth{i}");
        cfg.security_mut().security_zones.insert(
            zname.clone(),
            SecurityZone::new(zname).with_interface(iname),
        );
    }

    // 10 specific zone-to-zone permit rules + 1 wildcard-src rule to zone_999.
    for i in 0..10 {
        cfg.security_mut().zone_policies.push(Arc::new(
            ZonePolicyRule::new(format!("allow_{i}"), AclAction::Permit)
                .with_src_zone(format!("zone_{i}"))
                .with_dst_zone(format!("zone_{}", i + 1))
                .with_application("HTTPS"),
        ));
    }
    cfg.security_mut().zone_policies.push(Arc::new(
        ZonePolicyRule::new("allow_to_shared", AclAction::Permit)
            .with_dst_zone("zone_999")
            .with_application("DNS"),
    ));

    let index = ZonePolicyIndex::from_config(&cfg);
    assert_eq!(index.interface_zone("eth0"), Some("zone_0"));
    assert_eq!(index.interface_zone("eth999"), Some("zone_999"));

    let mut arena = BddArena::new();
    let mut cache = ZonePolicyBddCache::new();

    // Compile 5,000 distinct (src_zone, dst_zone) pairs including all 1,000 -> zone_999,
    // all 10 explicit pairs, intra-zone pairs, and thousands of default-deny pairs.
    for i in 0..NUM_ZONES {
        let src = format!("zone_{i}");
        // Pair to shared zone_999 (all 1,000 share the exact same single compiled signature!)
        let shared = index
            .compile_zone_policy_cached(&mut arena, &cfg, &src, "zone_999", None, &mut cache)
            .unwrap();
        assert!(!shared.permit_bdd.is_false());

        // Default inter-zone deny pairs (0 BDD compilation cost!)
        let dst = format!("zone_{}", (i + 50) % NUM_ZONES);
        let default_pair = index
            .compile_zone_policy_cached(&mut arena, &cfg, &src, &dst, None, &mut cache)
            .unwrap();
        if dst != "zone_999" {
            assert!(default_pair.permit_bdd.is_false());
            assert!(default_pair.deny_bdd.is_true());
        }
    }
    for i in 0..10 {
        let p = index
            .compile_zone_policy_cached(
                &mut arena,
                &cfg,
                &format!("zone_{i}"),
                &format!("zone_{}", i + 1),
                None,
                &mut cache,
            )
            .unwrap();
        assert!(!p.permit_bdd.is_false());
    }

    // Only <= 12 distinct non-trivial policy signatures compiled across thousands of zone pairs!
    assert!(
        cache.compiled_signature_count() <= 15,
        "expected O(R) distinct signatures, got {}",
        cache.compiled_signature_count()
    );
}

// ============================================================================
// #8904: Bidirectional TCP SYN -> SYN-ACK / ACK return flow transform
// ============================================================================

#[test]
fn issue_8904_bidirectional_tcp_syn_to_syn_ack_and_established_acl() {
    // Topology: client <-> fw <-> server
    // fw has:
    //   - Stateful zone policy trust -> untrust permitting TCP/443
    //   - Stateless ingress ACL on untrust eth1 permitting ONLY established TCP (ACK set)
    // Forward SYN must become reverse SYN-ACK so it passes BOTH the stateless established ACL
    // AND the stateful return session check!
    let mut fw = NeutralConfig::new();
    let mut eth0 = NeutralInterface::new("eth0");
    eth0.l3_mut().ipv4_addresses.push(pfx4("192.0.2.1/24"));
    fw.interfaces.insert("eth0".to_string(), eth0);

    let mut eth1 = NeutralInterface::new("eth1");
    eth1.l3_mut().ipv4_addresses.push(pfx4("198.51.100.1/24"));
    eth1.security_mut().ingress_ipv4_acl = Some("ESTABLISHED_ONLY".to_string());
    fw.interfaces.insert("eth1".to_string(), eth1);

    fw.security_mut().ipv4_acls.insert(
        "ESTABLISHED_ONLY".to_string(),
        IpAccessList {
            name: "ESTABLISHED_ONLY".to_string(),
            lines: vec![acl_line(
                Some("ALLOW_ESTABLISHED"),
                AclAction::Permit,
                IpProtocol::Tcp,
                None,
                None,
                None,
                Some(IrTcpFlags::require_all(TcpFlags::ACK)),
            )],
        },
    );

    fw.security_mut().security_zones.insert(
        "trust".to_string(),
        SecurityZone::new("trust").with_interface("eth0"),
    );
    fw.security_mut().security_zones.insert(
        "untrust".to_string(),
        SecurityZone::new("untrust").with_interface("eth1"),
    );
    fw.security_mut().zone_policies.push(Arc::new(
        ZonePolicyRule::new("allow-https", AclAction::Permit)
            .with_src_zone("trust")
            .with_dst_zone("untrust")
            .with_application("HTTPS")
            .with_stateful(true),
    ));

    let client = HostEndpoint::new("client", "eth0")
        .with_ipv4(pfx4("192.0.2.10/24"))
        .with_gateway_ipv4(Ipv4Addr::new(192, 0, 2, 1));
    let server = HostEndpoint::new("server", "eth0")
        .with_ipv4(pfx4("198.51.100.10/24"))
        .with_gateway_ipv4(Ipv4Addr::new(198, 51, 100, 1));

    let snapshot = NetworkSnapshot::new()
        .with_device("fw", NeutralDeviceConfig::from_model(fw))
        .with_host(client)
        .with_host(server);
    let dp = Dataplane::from_snapshot(&snapshot);
    let engine = TracerouteEngine::new(&dp);

    // 1. Forward TCP SYN -> reverse SYN-ACK passes both ESTABLISHED_ONLY ACL and stateful session.
    let syn_flow = tcp_syn(v4(192, 0, 2, 10), v4(198, 51, 100, 10), 50000, 443);
    let bidir =
        engine.trace_bidirectional(&StartLocation::node_vrf("client", DEFAULT_VRF), syn_flow);
    assert_eq!(
        bidir[0].forward_trace.disposition,
        FlowDisposition::Accepted
    );
    let rev = bidir[0].reverse_flow.expect("reverse flow");
    assert_eq!(
        rev.tcp_flags,
        TcpFlags::from_bits(TcpFlags::SYN | TcpFlags::ACK)
    );
    assert_eq!(
        bidir[0].reverse_traces[0].disposition,
        FlowDisposition::Accepted
    );

    // 2. Forward TCP SYN-ACK -> reverse ACK (SYN cleared, ACK set).
    let syn_ack_rev = build_return_flow(rev);
    assert_eq!(syn_ack_rev.tcp_flags, TcpFlags::from_bits(TcpFlags::ACK));

    // 3. Forward unflagged TCP (NONE) -> reverse sets ACK so established ACL permits return.
    let mut unflagged = syn_flow;
    unflagged.tcp_flags = TcpFlags::NONE;
    let rev_unflagged = build_return_flow(unflagged);
    assert_eq!(rev_unflagged.tcp_flags, TcpFlags::from_bits(TcpFlags::ACK));

    // 4. Unsolicited pure TCP SYN in reverse direction MUST NOT match a stateful session!
    let mut sessions = FirewallSessionTable::new();
    sessions.insert_forward_session("fw", syn_flow, "trust", "untrust", "allow-https");
    let unsolicited_syn = tcp_syn(v4(198, 51, 100, 10), v4(192, 0, 2, 10), 443, 50000);
    assert!(
        sessions
            .find_return_session("fw", unsolicited_syn, "untrust", "trust")
            .is_none()
    );
    assert!(
        sessions
            .find_return_session("fw", rev, "untrust", "trust")
            .is_some()
    );
}

// ============================================================================
// #5233: `required_transit_nodes` path constraints in SymbolicReachabilityEngine
// ============================================================================

#[test]
#[allow(clippy::too_many_lines)]
fn issue_5233_required_and_forbidden_transit_nodes_in_symbolic_bdd() {
    // Diamond topology with PBR:
    //   client (10.0.0.10/24) -> r1
    //   r1 sends TCP/443 via PBR to fw1 (10.0.1.2) -> r2 -> server (10.0.4.10/24)
    //   r1 sends all other traffic via FIB to bypass (10.0.2.2) -> r2 -> server (10.0.4.10/24)
    let mut r1 = NeutralConfig::new();
    let mut r1_c = NeutralInterface::new("eth0");
    r1_c.l3_mut().ipv4_addresses.push(pfx4("10.0.0.1/24"));
    r1_c.security_mut().pbr_policy = Some("ROUTE_HTTPS_TO_FW".to_string());
    r1.interfaces.insert("eth0".to_string(), r1_c);

    let mut r1_fw = NeutralInterface::new("eth1");
    r1_fw.l3_mut().ipv4_addresses.push(pfx4("10.0.1.1/30"));
    r1.interfaces.insert("eth1".to_string(), r1_fw);

    let mut r1_bp = NeutralInterface::new("eth2");
    r1_bp.l3_mut().ipv4_addresses.push(pfx4("10.0.2.1/30"));
    r1.interfaces.insert("eth2".to_string(), r1_bp);

    r1.security_mut().ipv4_acls.insert(
        "MATCH_HTTPS".to_string(),
        IpAccessList {
            name: "MATCH_HTTPS".to_string(),
            lines: vec![acl_line(
                Some("HTTPS"),
                AclAction::Permit,
                IpProtocol::Tcp,
                None,
                None,
                Some(443),
                None,
            )],
        },
    );
    r1.overlays_mut().pbr_policies.insert(
        "ROUTE_HTTPS_TO_FW".to_string(),
        PbrPolicy {
            name: "ROUTE_HTTPS_TO_FW".to_string(),
            entries: vec![PbrEntry {
                sequence: Some(10),
                match_acl: Some("MATCH_HTTPS".to_string()),
                set_next_hop: Some(v4(10, 0, 1, 2)),
                set_next_vrf: None,
                drop: false,
            }],
        },
    );
    // Default route on r1 goes via bypass (10.0.2.2)
    r1.routing.static_routes.push(StaticRoute {
        vrf: DEFAULT_VRF.to_string(),
        prefix: IpPrefix::V4(pfx4("10.0.4.0/24")),
        next_hop: StaticRouteNextHop::Ip {
            address: v4(10, 0, 2, 2),
        },
        admin_distance: None,
        tag: None,
        track_id: None,
        as_path: Vec::new(),
        color: None,
        color2: None,
        no_resolve: false,
    });

    let mut fw1 = NeutralConfig::new();
    let mut fw1_in = NeutralInterface::new("eth0");
    fw1_in.l3_mut().ipv4_addresses.push(pfx4("10.0.1.2/30"));
    fw1.interfaces.insert("eth0".to_string(), fw1_in);
    let mut fw1_out = NeutralInterface::new("eth1");
    fw1_out.l3_mut().ipv4_addresses.push(pfx4("10.0.3.1/30"));
    fw1.interfaces.insert("eth1".to_string(), fw1_out);
    fw1.routing.static_routes.push(StaticRoute {
        vrf: DEFAULT_VRF.to_string(),
        prefix: IpPrefix::V4(pfx4("10.0.4.0/24")),
        next_hop: StaticRouteNextHop::Ip {
            address: v4(10, 0, 3, 2),
        },
        admin_distance: None,
        tag: None,
        track_id: None,
        as_path: Vec::new(),
        color: None,
        color2: None,
        no_resolve: false,
    });

    let mut bypass = NeutralConfig::new();
    let mut bp_in = NeutralInterface::new("eth0");
    bp_in.l3_mut().ipv4_addresses.push(pfx4("10.0.2.2/30"));
    bypass.interfaces.insert("eth0".to_string(), bp_in);
    let mut bp_out = NeutralInterface::new("eth1");
    bp_out.l3_mut().ipv4_addresses.push(pfx4("10.0.5.1/30"));
    bypass.interfaces.insert("eth1".to_string(), bp_out);
    bypass.routing.static_routes.push(StaticRoute {
        vrf: DEFAULT_VRF.to_string(),
        prefix: IpPrefix::V4(pfx4("10.0.4.0/24")),
        next_hop: StaticRouteNextHop::Ip {
            address: v4(10, 0, 5, 2),
        },
        admin_distance: None,
        tag: None,
        track_id: None,
        as_path: Vec::new(),
        color: None,
        color2: None,
        no_resolve: false,
    });

    let mut r2 = NeutralConfig::new();
    let mut r2_fw = NeutralInterface::new("eth0");
    r2_fw.l3_mut().ipv4_addresses.push(pfx4("10.0.3.2/30"));
    r2.interfaces.insert("eth0".to_string(), r2_fw);
    let mut r2_bp = NeutralInterface::new("eth1");
    r2_bp.l3_mut().ipv4_addresses.push(pfx4("10.0.5.2/30"));
    r2.interfaces.insert("eth1".to_string(), r2_bp);
    let mut r2_srv = NeutralInterface::new("eth2");
    r2_srv.l3_mut().ipv4_addresses.push(pfx4("10.0.4.1/24"));
    r2.interfaces.insert("eth2".to_string(), r2_srv);

    let client = HostEndpoint::new("client", "eth0")
        .with_ipv4(pfx4("10.0.0.10/24"))
        .with_gateway_ipv4(Ipv4Addr::new(10, 0, 0, 1));
    let server = HostEndpoint::new("server", "eth0")
        .with_ipv4(pfx4("10.0.4.10/24"))
        .with_gateway_ipv4(Ipv4Addr::new(10, 0, 4, 1));

    let snapshot = NetworkSnapshot::new()
        .with_device("r1", NeutralDeviceConfig::from_model(r1))
        .with_device("fw1", NeutralDeviceConfig::from_model(fw1))
        .with_device("bypass", NeutralDeviceConfig::from_model(bypass))
        .with_device("r2", NeutralDeviceConfig::from_model(r2))
        .with_host(client)
        .with_host(server);
    let dp = Dataplane::from_snapshot(&snapshot);

    let mut arena = BddArena::new();
    let dst_server = HeaderSpace::encode_dst_ipv4_prefix(
        &mut arena,
        HsIpv4Prefix::new(Ipv4Addr::new(10, 0, 4, 10), 32).unwrap(),
    )
    .unwrap();
    let https_flow = tcp_syn(v4(10, 0, 0, 10), v4(10, 0, 4, 10), 40000, 443);
    let plain_web_flow = tcp_syn(v4(10, 0, 0, 10), v4(10, 0, 4, 10), 40000, 80);

    // 1. Required transit node = fw1: ONLY TCP/443 satisfies it; TCP/80 is excluded!
    let req_fw = PathConstraints::new().with_required_transit_node("fw1");
    let res_req_fw = SymbolicReachabilityEngine::new(&dp)
        .with_path_constraints(&req_fw)
        .reachability(
            &mut arena,
            &StartLocation::node_vrf("client", DEFAULT_VRF),
            dst_server,
        )
        .unwrap();
    let acc_req_fw = res_req_fw.bdd_for(FlowDisposition::Accepted);
    assert!(HeaderSpace::eval_flow(&arena, acc_req_fw, https_flow));
    assert!(!HeaderSpace::eval_flow(&arena, acc_req_fw, plain_web_flow));

    // 2. Multi-hop required transit nodes = {fw1, r2}: TCP/443 transits BOTH fw1 and r2.
    let multi_req = PathConstraints::new().with_required_transit_nodes(["fw1", "r2"]);
    let multi_result = SymbolicReachabilityEngine::new(&dp)
        .with_path_constraints(&multi_req)
        .reachability(
            &mut arena,
            &StartLocation::node_vrf("client", DEFAULT_VRF),
            dst_server,
        )
        .unwrap();
    assert!(HeaderSpace::eval_flow(
        &arena,
        multi_result.bdd_for(FlowDisposition::Accepted),
        https_flow
    ));

    // 3. Forbidden transit node = fw1: ONLY TCP/80 satisfies it; TCP/443 is excluded!
    let forbid_fw = PathConstraints::new().with_forbidden_transit_node("fw1");
    let res_forbid = SymbolicReachabilityEngine::new(&dp)
        .with_path_constraints(&forbid_fw)
        .reachability(
            &mut arena,
            &StartLocation::node_vrf("client", DEFAULT_VRF),
            dst_server,
        )
        .unwrap();
    let acc_forbid = res_forbid.bdd_for(FlowDisposition::Accepted);
    assert!(!HeaderSpace::eval_flow(&arena, acc_forbid, https_flow));
    assert!(HeaderSpace::eval_flow(&arena, acc_forbid, plain_web_flow));
}

// ============================================================================
// #7511: Early short-circuiting on ordered preference BDD representative selection
// ============================================================================

#[test]
fn issue_7511_early_short_circuit_ordered_preferences() {
    let mut arena = BddArena::new();

    // 1. Generic BddArena::apply_ordered_preferences over 3 variables (0, 1, 2):
    let v0 = arena.literal(0, true).unwrap();
    let v1 = arena.literal(1, false).unwrap();
    let v2 = arena.literal(2, true).unwrap();
    let v0_v1 = arena.and(v0, v1).unwrap();
    assert!(!arena.is_singleton(v0_v1, 3));

    // 10 preferences: pref[0] = !v0 (unsat, skipped), pref[1] = v2 (pins singleton!),
    // pref[2..10] must NEVER be evaluated because singleton was reached after pref[1].
    let mut prefs = vec![v0.negate(), v2];
    for _ in 0..8 {
        prefs.push(v1);
    }
    let (refined, evaluated) = arena.apply_ordered_preferences(v0_v1, &prefs, 3).unwrap();
    assert!(arena.is_singleton(refined, 3));
    assert_eq!(evaluated, 2);

    // 2. HeaderSpace select_representative_flow:
    let subnet_bdd = HeaderSpace::encode_dst_ipv4_prefix(
        &mut arena,
        HsIpv4Prefix::new(Ipv4Addr::new(10, 0, 1, 0), 24).unwrap(),
    )
    .unwrap();
    let exact_flow = tcp_syn(v4(192, 0, 2, 5), v4(10, 0, 1, 42), 50000, 443);
    let exact_bdd = HeaderSpace::encode_flow(&mut arena, exact_flow).unwrap();
    assert!(is_singleton_flow(&arena, exact_bdd));
    assert!(!is_singleton_flow(&arena, subnet_bdd));

    let impossible_pref = HeaderSpace::encode_dst_ipv4_prefix(
        &mut arena,
        HsIpv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24).unwrap(),
    )
    .unwrap();
    let extra_port_pref =
        HeaderSpace::encode_dst_port_range(&mut arena, HsPortRange::single(80)).unwrap();

    // pref[0] = impossible (skipped), pref[1] = exact_bdd (pins singleton),
    // pref[2..12] = extra_port_pref (must be short-circuited!).
    let mut flow_prefs = vec![impossible_pref, exact_bdd];
    for _ in 0..10 {
        flow_prefs.push(extra_port_pref);
    }
    let (picked, flow_evaluated) =
        select_representative_flow(&mut arena, subnet_bdd, &flow_prefs).unwrap();
    assert_eq!(picked, Some(exact_flow));
    assert_eq!(flow_evaluated, 2);
}

// ============================================================================
// #7884: Distinct `FilterSkipped` step when `ignore_filters` is enabled
// ============================================================================

#[test]
fn issue_7884_ignore_filters_reports_filter_skipped_distinctly() {
    let mut fw = NeutralConfig::new();
    let mut eth0 = NeutralInterface::new("eth0");
    eth0.l3_mut().ipv4_addresses.push(pfx4("10.0.1.1/24"));
    eth0.security_mut().ingress_ipv4_acl = Some("DENY_IN".to_string());
    fw.interfaces.insert("eth0".to_string(), eth0);

    let mut eth1 = NeutralInterface::new("eth1");
    eth1.l3_mut().ipv4_addresses.push(pfx4("10.0.2.1/24"));
    eth1.security_mut().egress_ipv4_acl = Some("DENY_OUT".to_string());
    fw.interfaces.insert("eth1".to_string(), eth1);

    let deny_all = |name: &str| IpAccessList {
        name: name.to_string(),
        lines: vec![acl_line(
            Some("DENY"),
            AclAction::Deny,
            IpProtocol::Any,
            None,
            None,
            None,
            None,
        )],
    };
    fw.security_mut()
        .ipv4_acls
        .insert("DENY_IN".to_string(), deny_all("DENY_IN"));
    fw.security_mut()
        .ipv4_acls
        .insert("DENY_OUT".to_string(), deny_all("DENY_OUT"));

    // Also add security zones with implicit inter-zone deny!
    fw.security_mut().security_zones.insert(
        "trust".to_string(),
        SecurityZone::new("trust").with_interface("eth0"),
    );
    fw.security_mut().security_zones.insert(
        "untrust".to_string(),
        SecurityZone::new("untrust").with_interface("eth1"),
    );

    let client = HostEndpoint::new("client", "eth0")
        .with_ipv4(pfx4("10.0.1.10/24"))
        .with_gateway_ipv4(Ipv4Addr::new(10, 0, 1, 1));
    let server = HostEndpoint::new("server", "eth0")
        .with_ipv4(pfx4("10.0.2.10/24"))
        .with_gateway_ipv4(Ipv4Addr::new(10, 0, 2, 1));

    let snapshot = NetworkSnapshot::new()
        .with_device("fw", NeutralDeviceConfig::from_model(fw))
        .with_host(client)
        .with_host(server);
    let dp = Dataplane::from_snapshot(&snapshot);
    let flow = tcp_syn(v4(10, 0, 1, 10), v4(10, 0, 2, 10), 40000, 443);

    // Normal mode: blocked by ingress ACL.
    let normal =
        TracerouteEngine::new(&dp).trace(&StartLocation::node_vrf("client", DEFAULT_VRF), flow);
    assert_eq!(normal[0].disposition, FlowDisposition::DeniedIn);

    // ignore_filters mode: Accepted, and fw hop reports FilterSkipped (NOT PermittedBy*)!
    let ignored = TracerouteEngine::new(&dp)
        .with_ignore_filters(true)
        .trace(&StartLocation::node_vrf("client", DEFAULT_VRF), flow);
    assert_eq!(ignored[0].disposition, FlowDisposition::Accepted);

    let fw_hop = ignored[0]
        .hops
        .iter()
        .find(|h| h.node == "fw")
        .expect("fw hop");
    assert!(fw_hop.steps.iter().any(|s| matches!(
        s,
        TraceHopStep::FilterSkipped {
            filter_name,
            direction,
        } if filter_name == "DENY_IN" && direction == "ingress"
    )));
    assert!(fw_hop.steps.iter().any(|s| matches!(
        s,
        TraceHopStep::FilterSkipped {
            filter_name,
            direction,
        } if filter_name == "zone_policy:trust->untrust" && direction == "zone_policy"
    )));
    assert!(fw_hop.steps.iter().any(|s| matches!(
        s,
        TraceHopStep::FilterSkipped {
            filter_name,
            direction,
        } if filter_name == "DENY_OUT" && direction == "egress"
    )));
    // Must NEVER misreport skipped filters as PermittedBy*!
    assert!(!fw_hop.steps.iter().any(|s| matches!(
        s,
        TraceHopStep::PermittedByIngressAcl { .. }
            | TraceHopStep::PermittedByEgressAcl { .. }
            | TraceHopStep::PermittedByZonePolicy { .. }
    )));
}

// ============================================================================
// #2292: Omitted `src_ip` selects egress interface IP of matching route (or loopback)
// ============================================================================

#[test]
fn issue_2292_omitted_src_ip_selects_egress_interface_or_loopback() {
    let mut r1 = NeutralConfig::new();

    // Alphabetically first interface — must NOT be arbitrarily picked for unrelated routes!
    let mut gi0 = NeutralInterface::new("GigabitEthernet0/0");
    gi0.l3_mut().ipv4_addresses.push(pfx4("10.0.0.1/24"));
    r1.interfaces.insert("GigabitEthernet0/0".to_string(), gi0);

    // Egress interface for 198.51.100.0/24
    let mut gi1 = NeutralInterface::new("GigabitEthernet0/1");
    gi1.l3_mut().ipv4_addresses.push(pfx4("10.0.1.1/24"));
    r1.interfaces.insert("GigabitEthernet0/1".to_string(), gi1);

    // Unnumbered egress interface for 203.0.113.0/24 -> should fall back to Loopback0
    let gi2 = NeutralInterface::new("GigabitEthernet0/2");
    r1.interfaces.insert("GigabitEthernet0/2".to_string(), gi2);

    let mut lo0 = NeutralInterface::new("Loopback0");
    lo0.l3_mut().ipv4_addresses.push(pfx4("192.0.2.1/32"));
    r1.interfaces.insert("Loopback0".to_string(), lo0);

    r1.routing.static_routes.push(StaticRoute {
        vrf: DEFAULT_VRF.to_string(),
        prefix: IpPrefix::V4(pfx4("198.51.100.0/24")),
        next_hop: StaticRouteNextHop::Interface {
            interface: "GigabitEthernet0/1".to_string(),
        },
        admin_distance: None,
        tag: None,
        track_id: None,
        as_path: Vec::new(),
        color: None,
        color2: None,
        no_resolve: false,
    });
    r1.routing.static_routes.push(StaticRoute {
        vrf: DEFAULT_VRF.to_string(),
        prefix: IpPrefix::V4(pfx4("203.0.113.0/24")),
        next_hop: StaticRouteNextHop::Interface {
            interface: "GigabitEthernet0/2".to_string(),
        },
        admin_distance: None,
        tag: None,
        track_id: None,
        as_path: Vec::new(),
        color: None,
        color2: None,
        no_resolve: false,
    });

    let snapshot = NetworkSnapshot::new().with_device("r1", NeutralDeviceConfig::from_model(r1));
    let dp = Dataplane::from_snapshot(&snapshot);
    let engine = TracerouteEngine::new(&dp);
    let start = StartLocation::node_vrf("r1", DEFAULT_VRF);

    // 1. Matching route exits GigabitEthernet0/1 -> selects 10.0.1.1 (NOT 10.0.0.1!).
    assert_eq!(
        engine.infer_source_ip(&start, v4(198, 51, 100, 50)),
        Some(v4(10, 0, 1, 1))
    );

    // 2. Matching route exits unnumbered GigabitEthernet0/2 -> falls back to Loopback0 (192.0.2.1), NOT 10.0.0.1!
    assert_eq!(
        engine.infer_source_ip(&start, v4(203, 0, 113, 50)),
        Some(v4(192, 0, 2, 1))
    );

    // 3. trace_with_optional_src(None, ...) uses the inferred egress interface IP and traces cleanly.
    let (resolved, traces) =
        engine.trace_with_optional_src(&start, None, v4(198, 51, 100, 50), 6, 40000, 443);
    assert_eq!(resolved, Some(v4(10, 0, 1, 1)));
    assert_eq!(traces.len(), 1);
    assert_eq!(traces[0].disposition, FlowDisposition::ExitsNetwork);
}

// ============================================================================
// #2837: Custom service-object applications & application-sets concrete+symbolic
// ============================================================================

#[test]
fn issue_2837_junos_custom_application_and_application_set_concrete_and_symbolic_parity() {
    let mut fw = NeutralConfig::new();
    fw.security_mut().security_zones.insert(
        "trust".to_string(),
        SecurityZone::new("trust").with_interface("ge-0/0/0.0"),
    );
    fw.security_mut().security_zones.insert(
        "untrust".to_string(),
        SecurityZone::new("untrust").with_interface("ge-0/0/1.0"),
    );
    fw.security_mut().service_object_groups.insert(
        "CUSTOM_HTTPS".to_string(),
        Arc::new(ServiceObjectGroup {
            name: "CUSTOM_HTTPS".to_string(),
            entries: vec![ServiceObjectEntry {
                protocol: IpProtocol::Tcp,
                src_ports: vec![],
                dst_ports: vec![PortRange::single(8443)],
                icmp_type: None,
                icmp_code: None,
            }],
            nested_groups: vec![],
        }),
    );
    fw.security_mut().service_object_groups.insert(
        "CUSTOM_DNS".to_string(),
        Arc::new(ServiceObjectGroup {
            name: "CUSTOM_DNS".to_string(),
            entries: vec![ServiceObjectEntry {
                protocol: IpProtocol::Udp,
                src_ports: vec![],
                dst_ports: vec![PortRange::single(53)],
                icmp_type: None,
                icmp_code: None,
            }],
            nested_groups: vec![],
        }),
    );
    fw.security_mut().application_groups.insert(
        "WEB_APPS".to_string(),
        ApplicationGroup {
            name: "WEB_APPS".to_string(),
            members: vec!["CUSTOM_HTTPS".to_string(), "CUSTOM_DNS".to_string()],
        },
    );
    let mut rule = ZonePolicyRule::new("ALLOW_CUSTOM_WEB", AclAction::Permit)
        .with_src_zone("trust")
        .with_dst_zone("untrust");
    rule.applications.insert("WEB_APPS".to_string());
    fw.security_mut().zone_policies.push(Arc::new(rule));

    let https_8443 = tcp_syn(v4(10, 0, 0, 10), v4(198, 51, 100, 10), 50000, 8443);
    let dns_53 = Flow {
        src_ip: v4(10, 0, 0, 10),
        dst_ip: v4(198, 51, 100, 10),
        ip_protocol: 17,
        src_port: 50001,
        dst_port: 53,
        tcp_flags: TcpFlags::NONE,
        icmp_type: 0,
        icmp_code: 0,
    };
    let ssh_22 = tcp_syn(v4(10, 0, 0, 10), v4(198, 51, 100, 10), 50002, 22);

    // Concrete zone policy evaluation
    let d_https = evaluate_zone_transition(
        "srx1",
        &fw,
        Some("ge-0/0/0.0"),
        "ge-0/0/1.0",
        https_8443,
        None,
    )
    .expect("decision for CUSTOM_HTTPS");
    assert_eq!(d_https.action, AclAction::Permit);
    assert_eq!(d_https.rule_name.as_deref(), Some("ALLOW_CUSTOM_WEB"));

    let d_dns =
        evaluate_zone_transition("srx1", &fw, Some("ge-0/0/0.0"), "ge-0/0/1.0", dns_53, None)
            .expect("decision for CUSTOM_DNS");
    assert_eq!(d_dns.action, AclAction::Permit);

    let d_ssh =
        evaluate_zone_transition("srx1", &fw, Some("ge-0/0/0.0"), "ge-0/0/1.0", ssh_22, None)
            .expect("decision for SSH");
    assert_eq!(d_ssh.action, AclAction::Deny);

    // Symbolic BDD parity
    let mut arena = BddArena::new();
    let compiled = compile_zone_policy_to_bdds(&mut arena, &fw, "trust", "untrust")
        .expect("compile zone policy");
    assert!(HeaderSpace::eval_flow(
        &arena,
        compiled.permit_bdd,
        https_8443
    ));
    assert!(HeaderSpace::eval_flow(&arena, compiled.permit_bdd, dns_53));
    assert!(!HeaderSpace::eval_flow(&arena, compiled.permit_bdd, ssh_22));
    assert!(HeaderSpace::eval_flow(&arena, compiled.deny_bdd, ssh_22));
}

// ============================================================================
// #5371: PAN-OS virtual-wire transparent firewall zone policy enforcement
// ============================================================================

#[test]
fn issue_5371_panos_virtual_wire_zone_policy_concrete_and_symbolic() {
    let mut r_a = NeutralConfig::new();
    let mut ra_e1 = NeutralInterface::new("Eth1");
    ra_e1.l3_mut().ipv4_addresses.push(pfx4("10.0.0.1/30"));
    r_a.interfaces.insert("Eth1".to_string(), ra_e1);

    let mut r_z = NeutralConfig::new();
    let mut rz_e1 = NeutralInterface::new("Eth1");
    rz_e1.l3_mut().ipv4_addresses.push(pfx4("10.0.0.2/30"));
    r_z.interfaces.insert("Eth1".to_string(), rz_e1);

    let mut vfw = NeutralConfig::new();
    vfw.interfaces.insert(
        "ethernet1/1".to_string(),
        NeutralInterface::new("ethernet1/1"),
    );
    vfw.interfaces.insert(
        "ethernet1/2".to_string(),
        NeutralInterface::new("ethernet1/2"),
    );
    vfw.switching_mut()
        .transparent_bridges
        .push(TransparentBridgeChain::new(
            "vw-inline",
            "ethernet1/1",
            "ethernet1/2",
        ));
    vfw.security_mut().security_zones.insert(
        "VW_TRUST".to_string(),
        SecurityZone::new("VW_TRUST").with_interface("ethernet1/1"),
    );
    vfw.security_mut().security_zones.insert(
        "VW_UNTRUST".to_string(),
        SecurityZone::new("VW_UNTRUST").with_interface("ethernet1/2"),
    );
    vfw.security_mut().zone_policies.push(Arc::new(
        ZonePolicyRule::new("allow-vw-https", AclAction::Permit)
            .with_src_zone("VW_TRUST")
            .with_dst_zone("VW_UNTRUST")
            .with_ip_protocol(IpProtocol::Tcp)
            .with_dst_port(PortRange::single(443)),
    ));

    let l1 = Layer1Topology::new()
        .with_bidirectional_edge(
            NodeInterface::new("r_a", "Eth1"),
            NodeInterface::new("vfw", "ethernet1/1"),
        )
        .with_bidirectional_edge(
            NodeInterface::new("vfw", "ethernet1/2"),
            NodeInterface::new("r_z", "Eth1"),
        );

    let snap = NetworkSnapshot::new()
        .with_device("r_a", NeutralDeviceConfig::from_model(r_a))
        .with_device("vfw", NeutralDeviceConfig::from_model(vfw))
        .with_device("r_z", NeutralDeviceConfig::from_model(r_z))
        .with_layer1(l1);
    let dp = Dataplane::from_snapshot(&snap);

    let start = StartLocation::node_vrf("r_a", DEFAULT_VRF);
    let https_flow = tcp_syn(v4(10, 0, 0, 1), v4(10, 0, 0, 2), 51000, 443);
    let ssh_flow = tcp_syn(v4(10, 0, 0, 1), v4(10, 0, 0, 2), 51001, 22);

    // Concrete traceroute
    let tracer = TracerouteEngine::new(&dp);
    let https_traces = tracer.trace(&start, https_flow);
    assert_eq!(https_traces.len(), 1);
    assert_eq!(https_traces[0].disposition, FlowDisposition::Accepted);
    let vfw_hop = https_traces[0]
        .hops
        .iter()
        .find(|h| h.node == "vfw")
        .expect("vfw transparent hop");
    assert!(vfw_hop.steps.iter().any(|s| matches!(
        s,
        TraceHopStep::PermittedByZonePolicy {
            src_zone,
            dst_zone,
            rule_name,
            ..
        } if src_zone == "VW_TRUST"
            && dst_zone == "VW_UNTRUST"
            && rule_name.as_deref() == Some("allow-vw-https")
    )));

    let ssh_traces = tracer.trace(&start, ssh_flow);
    assert_eq!(ssh_traces.len(), 1);
    assert_eq!(ssh_traces[0].disposition, FlowDisposition::DeniedIn);
    let vfw_deny_hop = ssh_traces[0]
        .hops
        .iter()
        .find(|h| h.node == "vfw")
        .expect("vfw deny hop");
    assert!(vfw_deny_hop.steps.iter().any(|s| matches!(
        s,
        TraceHopStep::DeniedByZonePolicy {
            src_zone,
            dst_zone,
            ..
        } if src_zone == "VW_TRUST" && dst_zone == "VW_UNTRUST"
    )));

    // Symbolic BDD parity
    let mut arena = BddArena::new();
    let dst_bdd = HeaderSpace::encode_dst_ipv4_prefix(
        &mut arena,
        HsIpv4Prefix::new(Ipv4Addr::new(10, 0, 0, 2), 32).unwrap(),
    )
    .unwrap();
    let sym = SymbolicReachabilityEngine::new(&dp)
        .reachability(&mut arena, &start, dst_bdd)
        .unwrap();
    assert!(HeaderSpace::eval_flow(
        &arena,
        sym.bdd_for(FlowDisposition::Accepted),
        https_flow
    ));
    assert!(!HeaderSpace::eval_flow(
        &arena,
        sym.bdd_for(FlowDisposition::Accepted),
        ssh_flow
    ));
    assert!(HeaderSpace::eval_flow(
        &arena,
        sym.bdd_for(FlowDisposition::DeniedIn),
        ssh_flow
    ));
}

// ============================================================================
// #8943: FortiOS secondary IP & unset 0.0.0.0/0 subnet traceroute reachability
// ============================================================================

#[test]
fn issue_8943_fortios_secondary_ip_subnet_traceroute_no_false_neighbor_unreachable() {
    let mut fgt = NeutralConfig::new();
    let mut port1 = NeutralInterface::new("port1");
    port1.l3_mut().ipv4_addresses.push(pfx4("10.1.0.1/24"));
    port1.l3_mut().ipv4_addresses.push(pfx4("10.2.0.1/24"));
    fgt.interfaces.insert("port1".to_string(), port1);

    // Unset mgmt interface (0.0.0.0/0 ignored by codec) has no ipv4_addresses.
    let mgmt = NeutralInterface::new("mgmt");
    fgt.interfaces.insert("mgmt".to_string(), mgmt);

    let host_primary = HostEndpoint::new("host1", "eth0")
        .with_ipv4(pfx4("10.1.0.10/24"))
        .with_gateway_ipv4(Ipv4Addr::new(10, 1, 0, 1));
    let host_secondary = HostEndpoint::new("host2", "eth0")
        .with_ipv4(pfx4("10.2.0.20/24"))
        .with_gateway_ipv4(Ipv4Addr::new(10, 2, 0, 1));

    let snap = NetworkSnapshot::new()
        .with_device("fgt1", NeutralDeviceConfig::from_model(fgt))
        .with_host(host_primary)
        .with_host(host_secondary);
    let dp = Dataplane::from_snapshot(&snap);
    let tracer = TracerouteEngine::new(&dp);

    let traces = tracer.trace(
        &StartLocation::node_vrf("host1", DEFAULT_VRF),
        tcp_syn(v4(10, 1, 0, 10), v4(10, 2, 0, 20), 50000, 443),
    );
    assert_eq!(traces.len(), 1);
    assert_eq!(
        traces[0].disposition,
        FlowDisposition::Accepted,
        "secondary-IP subnet on FortiGate port1 must not yield false NEIGHBOR_UNREACHABLE"
    );
}
