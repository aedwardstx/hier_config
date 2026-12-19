//! Integration and concrete/symbolic equivalence tests for:
//! - Nested & cyclic ACL network/service object-groups (permit, deny, shadowing)
//! - Static 1:1, static prefix, dynamic pool, and interface-overload SNAT & DNAT
//! - Ingress Policy-Based Routing (next-hop override, next-VRF steering, drop, FIB fallback)

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use hier_config_dataplane::{
    BddArena, Dataplane, Flow, FlowDisposition, HeaderSpace, StartLocation,
    SymbolicReachabilityEngine, TraceHopStep, TracerouteEngine, compile_acl_to_bdds_with_config,
    expand_object_groups, filter_line_reachability_with_config, test_filter_with_config,
};
use hier_config_ir::{
    AclAction, DEFAULT_VRF, IpAccessList, IpProtocol, NatDirection, NatKind, NatPool, NatRule,
    NetworkObjectGroup, NeutralConfig, PbrEntry, PbrPolicy, PortRange as IrPortRange,
    ServiceObjectEntry, ServiceObjectGroup, StaticRouteNextHop,
};

use crate::common::{
    bdd_dst_port, bdd_dst_v4, bdd_proto, bdd_src_v4, dataplane_from_models, empty_acl_line,
    insert_acl, insert_vrf, ip_pfx, ip4, model_with_ifaces, static_ip, static_route, tcp_flow_v4,
    v4_pfx,
};

const fn tcp_flow(src: Ipv4Addr, dst: Ipv4Addr, dst_port: u16) -> Flow {
    tcp_flow_v4(src, dst, 49152, dst_port)
}

fn static_nat(name: &str, dir: NatDirection, src: &str, dst: &str, iface: &str) -> NatRule {
    NatRule {
        name: name.to_string(),
        direction: dir,
        kind: NatKind::Static,
        match_acl: None,
        match_prefix: Some(ip_pfx(src)),
        translated_prefix: Some(ip_pfx(dst)),
        ip_protocol: None,
        match_port: None,
        translated_port: None,
        pool_name: None,
        interface: Some(iface.to_string()),
        vrf: None,
        overload: false,
        match_route_map: None,
        reversible: false,
    }
}

// ---------------------------------------------------------------------------
// 1. Nested & cyclic ACL object-groups: permit, deny, shadowing, dataplane
// ---------------------------------------------------------------------------

fn build_nested_object_group_config() -> NeutralConfig {
    let mut cfg = NeutralConfig::new();
    for (name, pfx, nested) in [
        ("CORP_ALL", "192.0.2.0/25", vec!["CORP_EXTRA", "CYCLE_A"]),
        ("CORP_EXTRA", "198.51.100.10/32", vec![]),
        ("CYCLE_A", "203.0.113.10/32", vec!["CYCLE_B"]),
        ("CYCLE_B", "203.0.113.11/32", vec!["CYCLE_A"]),
    ] {
        cfg.security_mut().network_object_groups.insert(
            name.to_string(),
            Arc::new(NetworkObjectGroup {
                name: name.to_string(),
                prefixes: vec![v4_pfx(pfx)],
                ipv6_prefixes: Vec::new(),
                fqdns: Vec::new(),
                nested_groups: nested.into_iter().map(String::from).collect(),
            }),
        );
    }
    for (name, port, nested) in [("WEB_ALL", 80, "WEB_TLS"), ("WEB_TLS", 443, "WEB_ALL")] {
        cfg.security_mut().service_object_groups.insert(
            name.to_string(),
            Arc::new(ServiceObjectGroup {
                name: name.to_string(),
                entries: vec![ServiceObjectEntry {
                    protocol: IpProtocol::Tcp,
                    dst_ports: vec![IrPortRange::single(port)],
                    ..ServiceObjectEntry::default()
                }],
                nested_groups: vec![nested.to_string()],
            }),
        );
    }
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
    line2.src_prefix = Some(v4_pfx("192.0.2.5/32"));
    line2.dst_ports = vec![IrPortRange::single(443)];

    let mut line3 = empty_acl_line(AclAction::Permit);
    line3.sequence = Some(30);
    line3.src_object_group = Some("DOES_NOT_EXIST".to_string());

    let acl = IpAccessList {
        name: "OBJ_ACL".to_string(),
        lines: vec![line1, line2, line3],
    };
    assert_eq!(expand_object_groups(&cfg, &acl).lines.len(), 9);

    let f_ok = tcp_flow(
        Ipv4Addr::new(203, 0, 113, 11),
        Ipv4Addr::new(192, 0, 2, 200),
        443,
    );
    let f_deny = tcp_flow(
        Ipv4Addr::new(192, 0, 2, 5),
        Ipv4Addr::new(192, 0, 2, 200),
        22,
    );
    assert_eq!(
        test_filter_with_config(&cfg, &acl, f_ok).action,
        AclAction::Permit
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

fn build_nat_dataplane() -> Dataplane {
    let mut r_nat = model_with_ifaces(
        "r_nat",
        &[("Gi0/0", "192.0.2.1/24"), ("Gi0/1", "198.51.100.1/30")],
    );
    r_nat.routing.static_routes.push(static_ip(
        DEFAULT_VRF,
        "203.0.113.0/24",
        Ipv4Addr::new(198, 51, 100, 2),
    ));

    let mut nat_acl = empty_acl_line(AclAction::Permit);
    nat_acl.src_prefix = Some(v4_pfx("192.0.2.64/26"));
    insert_acl(&mut r_nat, "DYN_NAT_ACL", vec![nat_acl]);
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
        static_nat(
            "static_snat_host",
            NatDirection::Source,
            "192.0.2.10/32",
            "198.51.100.50/32",
            "Gi0/1",
        ),
        static_nat(
            "static_snat_prefix",
            NatDirection::Source,
            "192.0.2.128/26",
            "198.51.100.128/26",
            "Gi0/1",
        ),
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
        static_nat(
            "static_dnat_vip",
            NatDirection::Destination,
            "203.0.113.200/32",
            "203.0.113.100/32",
            "Gi0/0",
        ),
    ]);

    let mut r_dst = model_with_ifaces(
        "r_dst",
        &[("Gi0/0", "198.51.100.2/30"), ("Lo0", "203.0.113.100/32")],
    );
    r_dst
        .interfaces
        .get_mut("Gi0/0")
        .expect("Gi0/0")
        .security_mut()
        .ingress_ipv4_acl = Some("ALLOW_NATTED".to_string());
    let allow_lines = ["198.51.100.50/32", "198.51.100.142/32", "198.51.100.10/32"]
        .into_iter()
        .map(|s| {
            let mut l = empty_acl_line(AclAction::Permit);
            l.src_prefix = Some(v4_pfx(s));
            l
        })
        .collect();
    insert_acl(&mut r_dst, "ALLOW_NATTED", allow_lines);

    dataplane_from_models([("r_nat", r_nat), ("r_dst", r_dst)])
}

#[test]
fn static_and_dynamic_snat_dnat_concrete_and_transformed_steps() {
    let dp = build_nat_dataplane();
    let start = StartLocation::interface("r_nat", "Gi0/0");
    let engine = TracerouteEngine::new(&dp);

    let traces = engine.trace(
        &start,
        tcp_flow(
            Ipv4Addr::new(192, 0, 2, 10),
            Ipv4Addr::new(203, 0, 113, 200),
            443,
        ),
    );
    assert_eq!(traces.len(), 1);
    assert_eq!(traces[0].disposition, FlowDisposition::Accepted);
    let steps = &traces[0].hops[0].steps;
    for (rule, dir, orig, trans) in [
        (
            "static_dnat_vip",
            NatDirection::Destination,
            ip4(203, 0, 113, 200),
            ip4(203, 0, 113, 100),
        ),
        (
            "static_snat_host",
            NatDirection::Source,
            ip4(192, 0, 2, 10),
            ip4(198, 51, 100, 50),
        ),
    ] {
        assert!(steps.iter().any(|s| matches!(
            s,
            TraceHopStep::Transformed { rule_name, direction, original_ip, translated_ip }
                if rule_name == rule && *direction == dir && *original_ip == orig && *translated_ip == trans
        )));
    }

    for (src_last, expected) in [
        (142, FlowDisposition::Accepted),
        (143, FlowDisposition::DeniedIn),
        (70, FlowDisposition::Accepted),
    ] {
        assert_eq!(
            engine.trace(
                &start,
                tcp_flow(
                    Ipv4Addr::new(192, 0, 2, src_last),
                    Ipv4Addr::new(203, 0, 113, 100),
                    443
                )
            )[0]
            .disposition,
            expected
        );
    }
}

#[test]
fn static_and_dynamic_snat_dnat_symbolic_reachability_equivalence() {
    let dp = build_nat_dataplane();
    let start = StartLocation::interface("r_nat", "Gi0/0");
    let engine = TracerouteEngine::new(&dp);

    let mut arena = BddArena::new();
    let src_all = bdd_src_v4(&mut arena, "192.0.2.0/24");
    let dst_vip = bdd_dst_v4(&mut arena, "203.0.113.200/32");
    let query = arena.and(src_all, dst_vip).expect("and");

    let res = SymbolicReachabilityEngine::new(&dp)
        .reachability(&mut arena, &start, query)
        .expect("sym");
    let accepted = res.bdd_for(FlowDisposition::Accepted);
    let denied = res.bdd_for(FlowDisposition::DeniedIn);

    for (bdd, disp) in [
        (accepted, FlowDisposition::Accepted),
        (denied, FlowDisposition::DeniedIn),
    ] {
        let w = HeaderSpace::sat_flow(&arena, bdd).expect("witness");
        assert_eq!(w.dst_ip, ip4(203, 0, 113, 200));
        assert_eq!(engine.trace(&start, w)[0].disposition, disp);
    }

    let vip = Ipv4Addr::new(203, 0, 113, 200);
    for (src_last, bdd) in [
        (10, accepted),
        (142, accepted),
        (143, denied),
        (70, accepted),
    ] {
        assert!(HeaderSpace::eval_flow(
            &arena,
            bdd,
            tcp_flow(Ipv4Addr::new(192, 0, 2, src_last), vip, 443)
        ));
    }
}

// ---------------------------------------------------------------------------
// 3. Ingress PBR next-hop / VRF steering / drop / fallback overriding FIB
// ---------------------------------------------------------------------------

fn build_pbr_dataplane() -> Dataplane {
    let mut r1 = model_with_ifaces(
        "r1",
        &[
            ("Gi0/0", "192.0.2.1/24"),
            ("Gi0/1", "198.51.100.1/30"),
            ("Gi0/2", "198.51.100.5/30"),
            ("Gi0/3", "198.51.100.9/30"),
        ],
    );
    insert_vrf(&mut r1, "ALT_VRF");
    r1.interfaces
        .get_mut("Gi0/0")
        .expect("Gi0/0")
        .security_mut()
        .pbr_policy = Some("PBR_POLICY".to_string());
    r1.interfaces.get_mut("Gi0/3").expect("Gi0/3").l3_mut().vrf = Some("ALT_VRF".to_string());
    r1.routing.static_routes.extend([
        static_ip(
            DEFAULT_VRF,
            "203.0.113.50/32",
            Ipv4Addr::new(198, 51, 100, 2),
        ),
        static_ip(
            "ALT_VRF",
            "203.0.113.50/32",
            Ipv4Addr::new(198, 51, 100, 10),
        ),
    ]);

    for (name, port) in [
        ("MATCH_HTTP", 80),
        ("MATCH_TELNET", 23),
        ("MATCH_HTTPS", 443),
        ("MATCH_UNREACH", 8080),
    ] {
        let mut line = empty_acl_line(AclAction::Permit);
        line.protocol = IpProtocol::Tcp;
        line.dst_ports = vec![IrPortRange::single(port)];
        insert_acl(&mut r1, name, vec![line]);
    }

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

    let mut r_fib = model_with_ifaces("r_fib", &[("Gi0/0", "198.51.100.2/30")]);
    r_fib
        .interfaces
        .get_mut("Gi0/0")
        .expect("Gi0/0")
        .security_mut()
        .ingress_ipv4_acl = Some("DENY_ALL".to_string());
    insert_acl(
        &mut r_fib,
        "DENY_ALL",
        vec![empty_acl_line(AclAction::Deny)],
    );

    let mut r_pbr = model_with_ifaces(
        "r_pbr",
        &[
            ("Gi0/0", "198.51.100.6/30"),
            ("Gi0/1", "198.51.100.10/30"),
            ("Lo0", "203.0.113.50/32"),
        ],
    );
    insert_vrf(&mut r_pbr, "ALT_VRF");
    r_pbr
        .interfaces
        .get_mut("Gi0/1")
        .expect("Gi0/1")
        .l3_mut()
        .vrf = Some("ALT_VRF".to_string());
    r_pbr.routing.static_routes.push(static_route(
        "ALT_VRF",
        "203.0.113.50/32",
        StaticRouteNextHop::NextVrf {
            vrf: DEFAULT_VRF.to_string(),
        },
    ));

    dataplane_from_models([("r1", r1), ("r_fib", r_fib), ("r_pbr", r_pbr)])
}

#[test]
fn pbr_next_hop_vrf_drop_and_fallback_concrete_symbolic_equivalence() {
    let dp = build_pbr_dataplane();
    let start = StartLocation::interface("r1", "Gi0/0");
    let engine = TracerouteEngine::new(&dp);

    let src = Ipv4Addr::new(192, 0, 2, 10);
    let dst = Ipv4Addr::new(203, 0, 113, 50);

    for (port, expected) in [
        (80, FlowDisposition::Accepted),
        (23, FlowDisposition::NullRouted),
        (443, FlowDisposition::Accepted),
        (8080, FlowDisposition::DeniedIn),
        (22, FlowDisposition::DeniedIn),
    ] {
        assert_eq!(
            engine.trace(&start, tcp_flow(src, dst, port))[0].disposition,
            expected
        );
    }

    let mut arena = BddArena::new();
    let dst_bdd = bdd_dst_v4(&mut arena, "203.0.113.50/32");
    let tcp_bdd = bdd_proto(&mut arena, 6);
    let query = arena.and(dst_bdd, tcp_bdd).expect("and");

    let res = SymbolicReachabilityEngine::new(&dp)
        .reachability(&mut arena, &start, query)
        .expect("sym");
    let p80 = bdd_dst_port(&mut arena, 80);
    let p443 = bdd_dst_port(&mut arena, 443);
    let p23 = bdd_dst_port(&mut arena, 23);
    let p80_or_443 = arena.or(p80, p443).expect("or");
    assert_eq!(
        res.bdd_for(FlowDisposition::Accepted),
        arena.and(query, p80_or_443).expect("and")
    );
    assert_eq!(
        res.bdd_for(FlowDisposition::NullRouted),
        arena.and(query, p23).expect("and")
    );

    for (disp, witness) in res.witnesses(&arena) {
        let traces = engine.trace(&start, witness);
        assert!(
            traces.iter().any(|t| t.disposition == disp),
            "symbolic witness {witness:?} expected {disp:?}, got {traces:?}"
        );
    }
}
