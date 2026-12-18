//! Integration and concrete/symbolic equivalence tests for:
//! - Nested & cyclic ACL network/service object-groups (permit, deny, shadowing)
//! - Static 1:1, static prefix, dynamic pool, and interface-overload SNAT & DNAT
//! - Ingress Policy-Based Routing (next-hop override, next-VRF steering, drop, FIB fallback)
//!
//! All IP addresses belong to RFC 5737 documentation blocks (`192.0.2.0/24`,
//! `198.51.100.0/24`, `203.0.113.0/24`).

use std::net::{IpAddr, Ipv4Addr};

use hier_config_dataplane::{
    BddArena, Dataplane, Flow, FlowDisposition, HeaderSpace, Ipv4Prefix as HsIpv4Prefix,
    PortRange as HsPortRange, StartLocation, SymbolicReachabilityEngine, TcpFlags, TraceHopStep,
    TracerouteEngine, compile_acl_to_bdds_with_config, expand_object_groups,
    filter_line_reachability_with_config, test_filter_with_config,
};
use hier_config_ir::{
    AclAction, AclLine, DEFAULT_VRF, IpAccessList, IpPrefix as IrIpPrefix, IpProtocol,
    Ipv4Prefix as IrIpv4Prefix, NatDirection, NatKind, NatPool, NatRule, NetworkObjectGroup,
    NeutralConfig, NeutralDeviceConfig, NeutralInterface, NeutralVrf, PbrEntry, PbrPolicy,
    PortRange as IrPortRange, ServiceObjectEntry, ServiceObjectGroup, StaticRoute,
    StaticRouteNextHop,
};
use hier_config_topology::NetworkSnapshot;

fn v4_prefix(s: &str) -> IrIpv4Prefix {
    s.parse().expect("valid IPv4 prefix")
}

fn make_iface(name: &str, v4_addrs: &[&str]) -> NeutralInterface {
    let mut iface = NeutralInterface::new(name);
    for addr in v4_addrs {
        iface.l3_mut().ipv4_addresses.push(v4_prefix(addr));
    }
    iface
}

fn static_ip(vrf: &str, prefix: &str, nh: Ipv4Addr) -> StaticRoute {
    StaticRoute {
        vrf: vrf.to_string(),
        prefix: IrIpPrefix::V4(v4_prefix(prefix)),
        next_hop: StaticRouteNextHop::Ip {
            address: IpAddr::V4(nh),
        },
        admin_distance: None,
        tag: None,
        track_id: None,
        as_path: Vec::new(),
        color: None,
        color2: None,
        no_resolve: false,
    }
}

const fn tcp_flow(src: Ipv4Addr, dst: Ipv4Addr, dst_port: u16) -> Flow {
    Flow {
        src_ip: IpAddr::V4(src),
        dst_ip: IpAddr::V4(dst),
        ip_protocol: 6,
        src_port: 49152,
        dst_port,
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags: TcpFlags::from_bits(TcpFlags::SYN),
    }
}

const fn empty_acl_line(action: AclAction) -> AclLine {
    AclLine {
        name: None,
        sequence: None,
        action,
        protocol: IpProtocol::Any,
        src_prefix: None,
        dst_prefix: None,
        src_ports: Vec::new(),
        dst_ports: Vec::new(),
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

// ---------------------------------------------------------------------------
// 1. Nested & cyclic ACL object-groups: permit, deny, shadowing, dataplane
// ---------------------------------------------------------------------------

fn build_nested_object_group_config() -> NeutralConfig {
    let mut cfg = NeutralConfig::new();

    cfg.security_mut().network_object_groups.insert(
        "CORP_ALL".to_string(),
        std::sync::Arc::new(NetworkObjectGroup {
            name: "CORP_ALL".to_string(),
            prefixes: vec![v4_prefix("192.0.2.0/25")],
            ipv6_prefixes: Vec::new(),
            fqdns: Vec::new(),
            nested_groups: vec!["CORP_EXTRA".to_string(), "CYCLE_A".to_string()],
        }),
    );
    cfg.security_mut().network_object_groups.insert(
        "CORP_EXTRA".to_string(),
        std::sync::Arc::new(NetworkObjectGroup {
            name: "CORP_EXTRA".to_string(),
            prefixes: vec![v4_prefix("198.51.100.10/32")],
            ipv6_prefixes: Vec::new(),
            fqdns: Vec::new(),
            nested_groups: Vec::new(),
        }),
    );
    cfg.security_mut().network_object_groups.insert(
        "CYCLE_A".to_string(),
        std::sync::Arc::new(NetworkObjectGroup {
            name: "CYCLE_A".to_string(),
            prefixes: vec![v4_prefix("203.0.113.10/32")],
            ipv6_prefixes: Vec::new(),
            fqdns: Vec::new(),
            nested_groups: vec!["CYCLE_B".to_string()],
        }),
    );
    cfg.security_mut().network_object_groups.insert(
        "CYCLE_B".to_string(),
        std::sync::Arc::new(NetworkObjectGroup {
            name: "CYCLE_B".to_string(),
            prefixes: vec![v4_prefix("203.0.113.11/32")],
            ipv6_prefixes: Vec::new(),
            fqdns: Vec::new(),
            nested_groups: vec!["CYCLE_A".to_string()],
        }),
    );
    cfg.security_mut().service_object_groups.insert(
        "WEB_ALL".to_string(),
        std::sync::Arc::new(ServiceObjectGroup {
            name: "WEB_ALL".to_string(),
            entries: vec![ServiceObjectEntry {
                protocol: IpProtocol::Tcp,
                dst_ports: vec![IrPortRange::single(80)],
                ..ServiceObjectEntry::default()
            }],
            nested_groups: vec!["WEB_TLS".to_string()],
        }),
    );
    cfg.security_mut().service_object_groups.insert(
        "WEB_TLS".to_string(),
        std::sync::Arc::new(ServiceObjectGroup {
            name: "WEB_TLS".to_string(),
            entries: vec![ServiceObjectEntry {
                protocol: IpProtocol::Tcp,
                dst_ports: vec![IrPortRange::single(443)],
                ..ServiceObjectEntry::default()
            }],
            nested_groups: vec!["WEB_ALL".to_string()],
        }),
    );
    cfg
}

#[test]
fn nested_and_cyclic_object_group_acl_permit_deny_shadowing() {
    let cfg = build_nested_object_group_config();

    let mut line1 = empty_acl_line(AclAction::Permit);
    line1.name = Some("permit-corp-web".to_string());
    line1.sequence = Some(10);
    line1.src_object_group = Some("CORP_ALL".to_string());
    line1.service_object_group = Some("WEB_ALL".to_string());

    let mut line2 = empty_acl_line(AclAction::Deny);
    line2.name = Some("shadowed-host-https".to_string());
    line2.sequence = Some(20);
    line2.protocol = IpProtocol::Tcp;
    line2.src_prefix = Some(v4_prefix("192.0.2.5/32"));
    line2.dst_ports = vec![IrPortRange::single(443)];

    let mut line3 = empty_acl_line(AclAction::Permit);
    line3.sequence = Some(30);
    line3.src_object_group = Some("DOES_NOT_EXIST".to_string());

    let acl = IpAccessList {
        name: "OBJ_ACL".to_string(),
        lines: vec![line1, line2, line3],
    };

    let expanded = expand_object_groups(&cfg, &acl);
    assert_eq!(expanded.lines.len(), 9);

    let f_ok = tcp_flow(
        Ipv4Addr::new(203, 0, 113, 11),
        Ipv4Addr::new(192, 0, 2, 200),
        443,
    );
    assert_eq!(
        test_filter_with_config(&cfg, &acl, f_ok).action,
        AclAction::Permit
    );

    let f_deny = tcp_flow(
        Ipv4Addr::new(192, 0, 2, 5),
        Ipv4Addr::new(192, 0, 2, 200),
        22,
    );
    assert_eq!(
        test_filter_with_config(&cfg, &acl, f_deny).action,
        AclAction::Deny
    );

    let mut arena = BddArena::new();
    let compiled = compile_acl_to_bdds_with_config(&mut arena, &cfg, &acl).expect("compile bdd");
    assert!(HeaderSpace::eval_flow(&arena, compiled.permit_bdd, f_ok));
    assert!(HeaderSpace::eval_flow(&arena, compiled.deny_bdd, f_deny));

    let shadowed =
        filter_line_reachability_with_config(&mut arena, &cfg, &acl).expect("reachability");
    assert_eq!(shadowed.len(), 1);
    assert_eq!(
        shadowed[0].line_name.as_deref(),
        Some("shadowed-host-https")
    );
}

// ---------------------------------------------------------------------------
// 2. Static & dynamic SNAT/DNAT concrete + symbolic equivalence
// ---------------------------------------------------------------------------

fn build_r_nat() -> NeutralConfig {
    let mut r_nat = NeutralConfig::new();
    r_nat.system.hostname = Some("r_nat".to_string());
    r_nat
        .interfaces
        .insert("Gi0/0".to_string(), make_iface("Gi0/0", &["192.0.2.1/24"]));
    r_nat.interfaces.insert(
        "Gi0/1".to_string(),
        make_iface("Gi0/1", &["198.51.100.1/30"]),
    );
    r_nat.routing.static_routes.push(static_ip(
        DEFAULT_VRF,
        "203.0.113.0/24",
        Ipv4Addr::new(198, 51, 100, 2),
    ));

    let mut nat_acl_line = empty_acl_line(AclAction::Permit);
    nat_acl_line.src_prefix = Some(v4_prefix("192.0.2.64/26"));
    r_nat.security_mut().ipv4_acls.insert(
        "DYN_NAT_ACL".to_string(),
        IpAccessList {
            name: "DYN_NAT_ACL".to_string(),
            lines: vec![nat_acl_line],
        },
    );
    r_nat.security_mut().nat_pools.insert(
        "PUB_POOL".to_string(),
        NatPool {
            name: "PUB_POOL".to_string(),
            start_ip: Ipv4Addr::new(198, 51, 100, 10),
            end_ip: Ipv4Addr::new(198, 51, 100, 20),
            prefix_len: 24,
        },
    );
    r_nat.security_mut().nat_rules.extend([
        NatRule {
            name: "static_snat_host".to_string(),
            direction: NatDirection::Source,
            kind: NatKind::Static,
            match_acl: None,
            match_prefix: Some(hier_config_ir::IpPrefix::V4(v4_prefix("192.0.2.10/32"))),
            translated_prefix: Some(hier_config_ir::IpPrefix::V4(v4_prefix("198.51.100.50/32"))),
            ip_protocol: None,
            match_port: None,
            translated_port: None,
            pool_name: None,
            interface: Some("Gi0/1".to_string()),
            vrf: None,
            overload: false,
            match_route_map: None,
            reversible: false,
        },
        NatRule {
            name: "static_snat_prefix".to_string(),
            direction: NatDirection::Source,
            kind: NatKind::Static,
            match_acl: None,
            match_prefix: Some(hier_config_ir::IpPrefix::V4(v4_prefix("192.0.2.128/26"))),
            translated_prefix: Some(hier_config_ir::IpPrefix::V4(v4_prefix("198.51.100.128/26"))),
            ip_protocol: None,
            match_port: None,
            translated_port: None,
            pool_name: None,
            interface: Some("Gi0/1".to_string()),
            vrf: None,
            overload: false,
            match_route_map: None,
            reversible: false,
        },
        NatRule {
            name: "dynamic_snat_pool".to_string(),
            direction: NatDirection::Source,
            kind: NatKind::DynamicPool,
            match_acl: Some("DYN_NAT_ACL".to_string()),
            match_prefix: None,
            translated_prefix: None,
            ip_protocol: None,
            match_port: None,
            translated_port: None,
            pool_name: Some("PUB_POOL".to_string()),
            interface: Some("Gi0/1".to_string()),
            vrf: None,
            overload: true,
            match_route_map: None,
            reversible: false,
        },
        NatRule {
            name: "static_dnat_vip".to_string(),
            direction: NatDirection::Destination,
            kind: NatKind::Static,
            match_acl: None,
            match_prefix: Some(hier_config_ir::IpPrefix::V4(v4_prefix("203.0.113.200/32"))),
            translated_prefix: Some(hier_config_ir::IpPrefix::V4(v4_prefix("203.0.113.100/32"))),
            ip_protocol: None,
            match_port: None,
            translated_port: None,
            pool_name: None,
            interface: Some("Gi0/0".to_string()),
            vrf: None,
            overload: false,
            match_route_map: None,
            reversible: false,
        },
    ]);
    r_nat
}

fn build_nat_dataplane() -> Dataplane {
    let r_nat = build_r_nat();

    let mut r_dst = NeutralConfig::new();
    r_dst.system.hostname = Some("r_dst".to_string());
    let mut dst_gi0 = make_iface("Gi0/0", &["198.51.100.2/30"]);
    dst_gi0.security_mut().ingress_ipv4_acl = Some("ALLOW_NATTED".to_string());
    r_dst.interfaces.insert("Gi0/0".to_string(), dst_gi0);
    r_dst
        .interfaces
        .insert("Lo0".to_string(), make_iface("Lo0", &["203.0.113.100/32"]));

    let mut allow_static = empty_acl_line(AclAction::Permit);
    allow_static.src_prefix = Some(v4_prefix("198.51.100.50/32"));
    let mut allow_prefix_host = empty_acl_line(AclAction::Permit);
    allow_prefix_host.src_prefix = Some(v4_prefix("198.51.100.142/32"));
    let mut allow_pool = empty_acl_line(AclAction::Permit);
    allow_pool.src_prefix = Some(v4_prefix("198.51.100.10/32"));
    r_dst.security_mut().ipv4_acls.insert(
        "ALLOW_NATTED".to_string(),
        IpAccessList {
            name: "ALLOW_NATTED".to_string(),
            lines: vec![allow_static, allow_prefix_host, allow_pool],
        },
    );

    let snapshot = NetworkSnapshot::new()
        .with_device("r_nat", NeutralDeviceConfig::from_model(r_nat))
        .with_device("r_dst", NeutralDeviceConfig::from_model(r_dst));
    Dataplane::from_snapshot(&snapshot)
}

#[test]
fn static_and_dynamic_snat_dnat_concrete_and_transformed_steps() {
    let dp = build_nat_dataplane();
    let start = StartLocation::interface("r_nat", "Gi0/0");
    let engine = TracerouteEngine::new(&dp);

    let f_both = tcp_flow(
        Ipv4Addr::new(192, 0, 2, 10),
        Ipv4Addr::new(203, 0, 113, 200),
        443,
    );
    let traces = engine.trace(&start, f_both);
    assert_eq!(traces.len(), 1);
    assert_eq!(traces[0].disposition, FlowDisposition::Accepted);
    let r_nat_steps = &traces[0].hops[0].steps;
    assert!(r_nat_steps.iter().any(|s| matches!(
        s,
        TraceHopStep::Transformed {
            rule_name,
            direction: NatDirection::Destination,
            original_ip,
            translated_ip,
        } if rule_name == "static_dnat_vip"
            && *original_ip == IpAddr::V4(Ipv4Addr::new(203, 0, 113, 200))
            && *translated_ip == IpAddr::V4(Ipv4Addr::new(203, 0, 113, 100))
    )));
    assert!(r_nat_steps.iter().any(|s| matches!(
        s,
        TraceHopStep::Transformed {
            rule_name,
            direction: NatDirection::Source,
            original_ip,
            translated_ip,
        } if rule_name == "static_snat_host"
            && *original_ip == IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))
            && *translated_ip == IpAddr::V4(Ipv4Addr::new(198, 51, 100, 50))
    )));

    assert_eq!(
        engine.trace(
            &start,
            tcp_flow(
                Ipv4Addr::new(192, 0, 2, 142),
                Ipv4Addr::new(203, 0, 113, 100),
                443,
            )
        )[0]
        .disposition,
        FlowDisposition::Accepted
    );
    assert_eq!(
        engine.trace(
            &start,
            tcp_flow(
                Ipv4Addr::new(192, 0, 2, 143),
                Ipv4Addr::new(203, 0, 113, 100),
                443,
            )
        )[0]
        .disposition,
        FlowDisposition::DeniedIn
    );
    assert_eq!(
        engine.trace(
            &start,
            tcp_flow(
                Ipv4Addr::new(192, 0, 2, 70),
                Ipv4Addr::new(203, 0, 113, 100),
                443,
            )
        )[0]
        .disposition,
        FlowDisposition::Accepted
    );
}

#[test]
fn static_and_dynamic_snat_dnat_symbolic_reachability_equivalence() {
    let dp = build_nat_dataplane();
    let start = StartLocation::interface("r_nat", "Gi0/0");
    let engine = TracerouteEngine::new(&dp);

    let mut arena = BddArena::new();
    let sym = SymbolicReachabilityEngine::new(&dp);

    let src_all = HeaderSpace::encode_src_ipv4_prefix(
        &mut arena,
        HsIpv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24).expect("p"),
    )
    .expect("bdd");
    let dst_vip = HeaderSpace::encode_dst_ipv4_prefix(
        &mut arena,
        HsIpv4Prefix::new(Ipv4Addr::new(203, 0, 113, 200), 32).expect("p"),
    )
    .expect("bdd");
    let query = arena.and(src_all, dst_vip).expect("and");

    let res = sym.reachability(&mut arena, &start, query).expect("sym");
    let accepted = res.bdd_for(FlowDisposition::Accepted);
    let denied = res.bdd_for(FlowDisposition::DeniedIn);

    let w_acc = HeaderSpace::sat_flow(&arena, accepted).expect("accepted witness");
    assert_eq!(w_acc.dst_ip, IpAddr::V4(Ipv4Addr::new(203, 0, 113, 200)));
    assert_eq!(
        engine.trace(&start, w_acc)[0].disposition,
        FlowDisposition::Accepted
    );

    let w_den = HeaderSpace::sat_flow(&arena, denied).expect("denied witness");
    assert_eq!(w_den.dst_ip, IpAddr::V4(Ipv4Addr::new(203, 0, 113, 200)));
    assert_eq!(
        engine.trace(&start, w_den)[0].disposition,
        FlowDisposition::DeniedIn
    );

    let vip = Ipv4Addr::new(203, 0, 113, 200);
    assert!(HeaderSpace::eval_flow(
        &arena,
        accepted,
        tcp_flow(Ipv4Addr::new(192, 0, 2, 10), vip, 443)
    ));
    assert!(HeaderSpace::eval_flow(
        &arena,
        accepted,
        tcp_flow(Ipv4Addr::new(192, 0, 2, 142), vip, 443)
    ));
    assert!(HeaderSpace::eval_flow(
        &arena,
        denied,
        tcp_flow(Ipv4Addr::new(192, 0, 2, 143), vip, 443)
    ));
    assert!(HeaderSpace::eval_flow(
        &arena,
        accepted,
        tcp_flow(Ipv4Addr::new(192, 0, 2, 70), vip, 443)
    ));
}

// ---------------------------------------------------------------------------
// 3. Ingress PBR next-hop / VRF steering / drop / fallback overriding FIB
// ---------------------------------------------------------------------------

fn build_pbr_r1() -> NeutralConfig {
    let mut r1 = NeutralConfig::new();
    r1.system.hostname = Some("r1".to_string());
    r1.vrfs.insert(
        "ALT_VRF".to_string(),
        NeutralVrf {
            name: "ALT_VRF".to_string(),
            ..NeutralVrf::default()
        },
    );

    let mut r1_gi0 = make_iface("Gi0/0", &["192.0.2.1/24"]);
    r1_gi0.security_mut().pbr_policy = Some("PBR_POLICY".to_string());
    r1.interfaces.insert("Gi0/0".to_string(), r1_gi0);
    r1.interfaces.insert(
        "Gi0/1".to_string(),
        make_iface("Gi0/1", &["198.51.100.1/30"]),
    );
    r1.interfaces.insert(
        "Gi0/2".to_string(),
        make_iface("Gi0/2", &["198.51.100.5/30"]),
    );
    let mut r1_gi3 = make_iface("Gi0/3", &["198.51.100.9/30"]);
    r1_gi3.l3_mut().vrf = Some("ALT_VRF".to_string());
    r1.interfaces.insert("Gi0/3".to_string(), r1_gi3);

    r1.routing.static_routes.push(static_ip(
        DEFAULT_VRF,
        "203.0.113.50/32",
        Ipv4Addr::new(198, 51, 100, 2),
    ));
    r1.routing.static_routes.push(static_ip(
        "ALT_VRF",
        "203.0.113.50/32",
        Ipv4Addr::new(198, 51, 100, 10),
    ));

    let make_port_acl = |name: &str, port: u16| {
        let mut line = empty_acl_line(AclAction::Permit);
        line.protocol = IpProtocol::Tcp;
        line.dst_ports = vec![IrPortRange::single(port)];
        IpAccessList {
            name: name.to_string(),
            lines: vec![line],
        }
    };
    r1.security_mut()
        .ipv4_acls
        .insert("MATCH_HTTP".to_string(), make_port_acl("MATCH_HTTP", 80));
    r1.security_mut().ipv4_acls.insert(
        "MATCH_TELNET".to_string(),
        make_port_acl("MATCH_TELNET", 23),
    );
    r1.security_mut()
        .ipv4_acls
        .insert("MATCH_HTTPS".to_string(), make_port_acl("MATCH_HTTPS", 443));
    r1.security_mut().ipv4_acls.insert(
        "MATCH_UNREACH".to_string(),
        make_port_acl("MATCH_UNREACH", 8080),
    );

    r1.overlays_mut().pbr_policies.insert(
        "PBR_POLICY".to_string(),
        PbrPolicy {
            name: "PBR_POLICY".to_string(),
            entries: vec![
                PbrEntry {
                    sequence: Some(10),
                    match_acl: Some("MATCH_HTTP".to_string()),
                    set_next_hop: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 6))),
                    set_next_vrf: None,
                    drop: false,
                },
                PbrEntry {
                    sequence: Some(20),
                    match_acl: Some("MATCH_TELNET".to_string()),
                    set_next_hop: None,
                    set_next_vrf: None,
                    drop: true,
                },
                PbrEntry {
                    sequence: Some(30),
                    match_acl: Some("MATCH_HTTPS".to_string()),
                    set_next_hop: None,
                    set_next_vrf: Some("ALT_VRF".to_string()),
                    drop: false,
                },
                PbrEntry {
                    sequence: Some(40),
                    match_acl: Some("MATCH_UNREACH".to_string()),
                    set_next_hop: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 254))),
                    set_next_vrf: None,
                    drop: false,
                },
            ],
        },
    );
    r1
}

fn build_pbr_dataplane() -> Dataplane {
    let r1 = build_pbr_r1();

    let mut r_fib = NeutralConfig::new();
    r_fib.system.hostname = Some("r_fib".to_string());
    let mut fib_gi0 = make_iface("Gi0/0", &["198.51.100.2/30"]);
    fib_gi0.security_mut().ingress_ipv4_acl = Some("DENY_ALL".to_string());
    r_fib.interfaces.insert("Gi0/0".to_string(), fib_gi0);
    r_fib.security_mut().ipv4_acls.insert(
        "DENY_ALL".to_string(),
        IpAccessList {
            name: "DENY_ALL".to_string(),
            lines: vec![empty_acl_line(AclAction::Deny)],
        },
    );

    let mut r_pbr = NeutralConfig::new();
    r_pbr.system.hostname = Some("r_pbr".to_string());
    r_pbr.vrfs.insert(
        "ALT_VRF".to_string(),
        NeutralVrf {
            name: "ALT_VRF".to_string(),
            ..NeutralVrf::default()
        },
    );
    r_pbr.interfaces.insert(
        "Gi0/0".to_string(),
        make_iface("Gi0/0", &["198.51.100.6/30"]),
    );
    let mut r_pbr_gi1 = make_iface("Gi0/1", &["198.51.100.10/30"]);
    r_pbr_gi1.l3_mut().vrf = Some("ALT_VRF".to_string());
    r_pbr.interfaces.insert("Gi0/1".to_string(), r_pbr_gi1);
    r_pbr.routing.static_routes.push(StaticRoute {
        vrf: "ALT_VRF".to_string(),
        prefix: IrIpPrefix::V4(v4_prefix("203.0.113.50/32")),
        next_hop: StaticRouteNextHop::NextVrf {
            vrf: DEFAULT_VRF.to_string(),
        },
        admin_distance: None,
        tag: None,
        track_id: None,
        as_path: Vec::new(),
        color: None,
        color2: None,
        no_resolve: false,
    });
    r_pbr
        .interfaces
        .insert("Lo0".to_string(), make_iface("Lo0", &["203.0.113.50/32"]));

    let snapshot = NetworkSnapshot::new()
        .with_device("r1", NeutralDeviceConfig::from_model(r1))
        .with_device("r_fib", NeutralDeviceConfig::from_model(r_fib))
        .with_device("r_pbr", NeutralDeviceConfig::from_model(r_pbr));
    Dataplane::from_snapshot(&snapshot)
}

#[test]
fn pbr_next_hop_vrf_drop_and_fallback_concrete_symbolic_equivalence() {
    let dp = build_pbr_dataplane();
    let start = StartLocation::interface("r1", "Gi0/0");
    let engine = TracerouteEngine::new(&dp);

    let src = Ipv4Addr::new(192, 0, 2, 10);
    let dst = Ipv4Addr::new(203, 0, 113, 50);

    assert_eq!(
        engine.trace(&start, tcp_flow(src, dst, 80))[0].disposition,
        FlowDisposition::Accepted
    );
    assert_eq!(
        engine.trace(&start, tcp_flow(src, dst, 23))[0].disposition,
        FlowDisposition::NullRouted
    );
    assert_eq!(
        engine.trace(&start, tcp_flow(src, dst, 443))[0].disposition,
        FlowDisposition::Accepted
    );
    assert_eq!(
        engine.trace(&start, tcp_flow(src, dst, 8080))[0].disposition,
        FlowDisposition::DeniedIn
    );
    assert_eq!(
        engine.trace(&start, tcp_flow(src, dst, 22))[0].disposition,
        FlowDisposition::DeniedIn
    );

    let mut arena = BddArena::new();
    let dst_bdd =
        HeaderSpace::encode_dst_ipv4_prefix(&mut arena, HsIpv4Prefix::new(dst, 32).expect("p"))
            .expect("bdd");
    let tcp_bdd = HeaderSpace::encode_ip_protocol(&mut arena, 6).expect("tcp");
    let query = arena.and(dst_bdd, tcp_bdd).expect("and");

    let sym = SymbolicReachabilityEngine::new(&dp);
    let res = sym.reachability(&mut arena, &start, query).expect("sym");

    let p80 = HeaderSpace::encode_dst_port_range(&mut arena, HsPortRange::single(80)).expect("p80");
    let p443 =
        HeaderSpace::encode_dst_port_range(&mut arena, HsPortRange::single(443)).expect("p443");
    let p23 = HeaderSpace::encode_dst_port_range(&mut arena, HsPortRange::single(23)).expect("p23");
    let expected_accepted = arena.or(p80, p443).expect("or");
    let expected_accepted = arena.and(query, expected_accepted).expect("and");
    let expected_null = arena.and(query, p23).expect("and");

    assert_eq!(res.bdd_for(FlowDisposition::Accepted), expected_accepted);
    assert_eq!(res.bdd_for(FlowDisposition::NullRouted), expected_null);

    for (disp, witness) in res.witnesses(&arena) {
        let traces = engine.trace(&start, witness);
        assert!(
            traces.iter().any(|t| t.disposition == disp),
            "symbolic witness {witness:?} expected {disp:?}, got {traces:?}"
        );
    }
}
