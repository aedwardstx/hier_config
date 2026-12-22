//! Integration and concrete/symbolic equivalence tests for:
//! - Nested & cyclic ACL network/service object-groups (permit, deny, shadowing)
//! - Static 1:1, static prefix, dynamic pool, and interface-overload SNAT & DNAT
//! - Ingress Policy-Based Routing (next-hop override, next-VRF steering, drop, FIB fallback)

use std::net::Ipv4Addr;
use std::sync::Arc;

use hier_config_dataplane::{
    Dataplane, FlowDisposition, StartLocation, TraceHopStep, TracerouteEngine, expand_object_groups,
};
use hier_config_ir::{
    AclAction, DEFAULT_VRF, IpAccessList, IpProtocol, NatDirection, NatKind, NatPool,
    NetworkObjectGroup, NeutralConfig, PbrPolicy, PortRange as IrPortRange, ServiceObjectEntry,
    ServiceObjectGroup, StaticRouteNextHop,
};
use hier_config_symbolic::{
    BddArena, Flow, HeaderSpace, compile_acl_to_bdds_with_config,
    filter_line_reachability_with_config, test_filter_with_config,
};

use crate::common::{
    assert_witnesses_reproduce, attach_acl, bdd_and, bdd_dst_port, bdd_dst_v4, bdd_or, bdd_proto,
    bdd_src_v4, dataplane_from_models, empty_acl_line, eval_bdd, insert_acl, insert_vrf, ip4,
    make_nat_rule, model_with_ifaces, pbr_entry, router_v4, src_acl_line, static_ip, static_route,
    sym_reach, tcp_flow_v4, tcp_port_line, v4_pfx, v4a,
};

const fn tcp_flow(src: Ipv4Addr, dst: Ipv4Addr, dst_port: u16) -> Flow {
    tcp_flow_v4(src, dst, 49152, dst_port)
}

fn static_nat(
    name: &str,
    dir: NatDirection,
    src: &str,
    dst: &str,
    iface: &str,
) -> hier_config_ir::NatRule {
    make_nat_rule(
        name,
        Some(iface),
        dir,
        NatKind::Static,
        Some(src),
        Some(dst),
    )
}

// 1. Nested & cyclic ACL object-groups: permit, deny, shadowing, dataplane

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
    assert!(eval_bdd(&arena, compiled.permit_bdd, f_ok));
    assert!(eval_bdd(&arena, compiled.deny_bdd, f_deny));

    let shadowed =
        filter_line_reachability_with_config(&mut arena, &cfg, &acl).expect("reachability");
    assert_eq!(shadowed.len(), 1);
    assert_eq!(
        shadowed[0].line_name.as_deref(),
        Some("shadowed-host-https")
    );
}

// 2. Static & dynamic SNAT/DNAT concrete + symbolic equivalence

fn build_nat_dataplane() -> Dataplane {
    let mut r_nat = router_v4(
        "r_nat",
        "Gi0/0=192.0.2.1/24; Gi0/1=198.51.100.1/30",
        &[("203.0.113.0/24", "198.51.100.2")],
    );
    insert_acl(
        &mut r_nat,
        "DYN_NAT_ACL",
        vec![src_acl_line(AclAction::Permit, "192.0.2.64/26")],
    );
    r_nat.security_mut().nat_pools.insert(
        "PUB_POOL".into(),
        NatPool {
            name: "PUB_POOL".into(),
            start_ip: v4a(198, 51, 100, 10),
            end_ip: v4a(198, 51, 100, 20),
            prefix_len: 24,
        },
    );
    let mut dyn_snat = make_nat_rule(
        "dynamic_snat_pool",
        Some("Gi0/1"),
        NatDirection::Source,
        NatKind::DynamicPool,
        None,
        None,
    );
    dyn_snat.match_acl = Some("DYN_NAT_ACL".into());
    dyn_snat.pool_name = Some("PUB_POOL".into());
    dyn_snat.overload = true;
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
        dyn_snat,
        static_nat(
            "static_dnat_vip",
            NatDirection::Destination,
            "203.0.113.200/32",
            "203.0.113.100/32",
            "Gi0/0",
        ),
    ]);

    let mut r_dst = router_v4("r_dst", "Gi0/0=198.51.100.2/30; Lo0=203.0.113.100/32", &[]);
    let allow_lines = ["198.51.100.50/32", "198.51.100.142/32", "198.51.100.10/32"]
        .into_iter()
        .map(|s| src_acl_line(AclAction::Permit, s))
        .collect();
    attach_acl(&mut r_dst, "Gi0/0", "ALLOW_NATTED", true, allow_lines);
    dataplane_from_models([("r_nat", r_nat), ("r_dst", r_dst)])
}

#[test]
fn static_and_dynamic_snat_dnat_concrete_and_transformed_steps() {
    let dp = build_nat_dataplane();
    let start = StartLocation::interface("r_nat", "Gi0/0");
    let engine = TracerouteEngine::new(&dp);

    let traces = engine.trace(
        &start,
        tcp_flow(v4a(192, 0, 2, 10), v4a(203, 0, 113, 200), 443),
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
        let f = tcp_flow(v4a(192, 0, 2, src_last), v4a(203, 0, 113, 100), 443);
        assert_eq!(engine.trace(&start, f)[0].disposition, expected);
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

    let res = sym_reach(&dp, &mut arena, &start, query);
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

    let vip = v4a(203, 0, 113, 200);
    for (src_last, bdd) in [
        (10, accepted),
        (142, accepted),
        (143, denied),
        (70, accepted),
    ] {
        assert!(eval_bdd(
            &arena,
            bdd,
            tcp_flow(v4a(192, 0, 2, src_last), vip, 443)
        ));
    }
}

// 3. Ingress PBR next-hop / VRF steering / drop / fallback overriding FIB

fn build_pbr_dataplane() -> Dataplane {
    let r1_ifs =
        "Gi0/0=192.0.2.1/24; Gi0/1=198.51.100.1/30; Gi0/2=198.51.100.5/30; Gi0/3=198.51.100.9/30";
    let mut r1 = router_v4("r1", r1_ifs, &[("203.0.113.50/32", "198.51.100.2")]);
    insert_vrf(&mut r1, "ALT_VRF");
    r1.interfaces
        .get_mut("Gi0/0")
        .expect("Gi0/0")
        .security_mut()
        .pbr_policy = Some("PBR_POLICY".into());
    r1.interfaces.get_mut("Gi0/3").expect("Gi0/3").l3_mut().vrf = Some("ALT_VRF".into());
    r1.routing.static_routes.push(static_ip(
        "ALT_VRF",
        "203.0.113.50/32",
        v4a(198, 51, 100, 10),
    ));

    for (name, port) in [
        ("MATCH_HTTP", 80),
        ("MATCH_TELNET", 23),
        ("MATCH_HTTPS", 443),
        ("MATCH_UNREACH", 8080),
    ] {
        insert_acl(&mut r1, name, vec![tcp_port_line(AclAction::Permit, port)]);
    }
    r1.overlays_mut().pbr_policies.insert(
        "PBR_POLICY".into(),
        PbrPolicy {
            name: "PBR_POLICY".into(),
            entries: vec![
                pbr_entry(10, "MATCH_HTTP", Some(ip4(198, 51, 100, 6)), None, false),
                pbr_entry(20, "MATCH_TELNET", None, None, true),
                pbr_entry(30, "MATCH_HTTPS", None, Some("ALT_VRF"), false),
                pbr_entry(
                    40,
                    "MATCH_UNREACH",
                    Some(ip4(203, 0, 113, 254)),
                    None,
                    false,
                ),
            ],
        },
    );

    let mut r_fib = model_with_ifaces("r_fib", &[("Gi0/0", "198.51.100.2/30")]);
    attach_acl(
        &mut r_fib,
        "Gi0/0",
        "DENY_ALL",
        true,
        vec![empty_acl_line(AclAction::Deny)],
    );

    let mut r_pbr = router_v4(
        "r_pbr",
        "Gi0/0=198.51.100.6/30; Gi0/1=198.51.100.10/30; Lo0=203.0.113.50/32",
        &[],
    );
    insert_vrf(&mut r_pbr, "ALT_VRF");
    r_pbr
        .interfaces
        .get_mut("Gi0/1")
        .expect("Gi0/1")
        .l3_mut()
        .vrf = Some("ALT_VRF".into());
    r_pbr.routing.static_routes.push(static_route(
        "ALT_VRF",
        "203.0.113.50/32",
        StaticRouteNextHop::NextVrf {
            vrf: DEFAULT_VRF.into(),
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
    let query = bdd_and(&mut arena, dst_bdd, tcp_bdd);

    let res = sym_reach(&dp, &mut arena, &start, query);
    let (p80, p443, p23) = (
        bdd_dst_port(&mut arena, 80),
        bdd_dst_port(&mut arena, 443),
        bdd_dst_port(&mut arena, 23),
    );
    let p80_or_443 = bdd_or(&mut arena, p80, p443);
    assert_eq!(
        res.bdd_for(FlowDisposition::Accepted),
        bdd_and(&mut arena, query, p80_or_443)
    );
    assert_eq!(
        res.bdd_for(FlowDisposition::NullRouted),
        bdd_and(&mut arena, query, p23)
    );

    assert_witnesses_reproduce(&dp, &start, &arena, &res);
}

#[test]
#[allow(clippy::too_many_lines)]
fn pbr_bypass_tracked_failover_default_nh_tunnel_and_factored_delegation() {
    use hier_config_dataplane::{FactoredReachabilityEngine, PacketMeta, PbrRuleActionKind};
    use hier_config_ir::{
        IpPrefix, PbrEntry, PbrNextHop, PrefixList, PrefixListEntry, TrackKind, TrackObject,
        TunnelConfig,
    };
    use hier_config_route_arena::TrackEvaluator;
    use hier_config_symbolic::FddArena;
    use hier_config_topology::NetworkSnapshot;

    // r1:
    // - Gi0/0 (192.0.2.1/24): ingress LAN with PBR_ADV
    // - Gi0/1 (198.51.100.1/30) -> r_fib (198.51.100.2): normal FIB default route 0.0.0.0/0 + explicit 203.0.114.0/24
    // - Gi0/2 (198.51.100.5/30) -> r_nh1 (198.51.100.6): primary tracked PBR next-hop (track 10)
    // - Gi0/3 (198.51.100.9/30) -> r_nh2 (198.51.100.10): secondary fallback PBR next-hop (track 20)
    // - Tunnel0 (10.255.0.1/30, src 198.51.100.1 -> dst 198.51.100.2) -> r_fib Tunnel0 (10.255.0.2/30)
    let mut r1 = router_v4(
        "r1",
        "Gi0/0=192.0.2.1/24; Gi0/1=198.51.100.1/30; Gi0/2=198.51.100.5/30; Gi0/3=198.51.100.9/30; Tunnel0=10.255.0.1/30",
        &[
            ("0.0.0.0/0", "198.51.100.2"),
            ("203.0.114.0/24", "198.51.100.2"),
        ],
    );
    r1.interfaces.get_mut("Tunnel0").expect("Tunnel0").tunnel = Some(Box::new(TunnelConfig {
        source_ip: Some(ip4(198, 51, 100, 1)),
        destination_ip: Some(ip4(198, 51, 100, 2)),
        ..TunnelConfig::default()
    }));
    r1.interfaces
        .get_mut("Gi0/0")
        .expect("Gi0/0")
        .security_mut()
        .pbr_policy = Some("PBR_ADV".into());

    r1.routing.track_objects.insert(
        10,
        TrackObject::new(
            10,
            TrackKind::IpSlaReachability {
                sla_id: 10,
                target: None,
            },
        ),
    );
    r1.routing.track_objects.insert(
        20,
        TrackObject::new(
            20,
            TrackKind::IpSlaReachability {
                sla_id: 20,
                target: None,
            },
        ),
    );

    insert_acl(
        &mut r1,
        "ACL_BYPASS",
        vec![tcp_port_line(AclAction::Permit, 8080)],
    );
    insert_acl(
        &mut r1,
        "ACL_TRACK_A",
        vec![tcp_port_line(AclAction::Permit, 80)],
    );
    insert_acl(
        &mut r1,
        "ACL_TRACK_B",
        vec![tcp_port_line(AclAction::Permit, 8080)],
    );
    insert_acl(
        &mut r1,
        "ACL_TUNNEL",
        vec![tcp_port_line(AclAction::Permit, 8443)],
    );
    insert_acl(
        &mut r1,
        "ACL_DEF_NH",
        vec![tcp_port_line(AclAction::Permit, 443)],
    );

    r1.policy_mut().prefix_lists.insert_val(
        "PL_TUN_DST",
        PrefixList {
            name: "PL_TUN_DST".into(),
            entries: vec![PrefixListEntry {
                sequence: Some(10),
                action: AclAction::Permit,
                prefix: IpPrefix::V4("203.0.115.0/24".parse().unwrap()),
                min_prefix_len: None,
                max_prefix_len: Some(32),
            }],
        },
    );

    r1.overlays_mut().pbr_policies.insert(
        "PBR_ADV".into(),
        PbrPolicy {
            name: "PBR_ADV".into(),
            entries: vec![
                // seq 10: deny/bypass port 8080 -> must NOT hit seq 20 even though ACL_TRACK_B matches 8080!
                PbrEntry {
                    sequence: Some(10),
                    bypass: true,
                    match_acl: Some("ACL_BYPASS".into()),
                    ..PbrEntry::default()
                },
                // seq 20: multi-ACL (ACL_TRACK_A | ACL_TRACK_B) -> ordered tracked next-hops (nh1 track 10, nh2 track 20)
                PbrEntry {
                    sequence: Some(20),
                    match_acls: vec!["ACL_TRACK_A".into(), "ACL_TRACK_B".into()],
                    next_hops: vec![
                        PbrNextHop::new(ip4(198, 51, 100, 6)).with_track_id(10),
                        PbrNextHop::new(ip4(198, 51, 100, 10)).with_track_id(20),
                    ],
                    ..PbrEntry::default()
                },
                // seq 30: prefix-list + ACL -> set interface Tunnel0
                PbrEntry {
                    sequence: Some(30),
                    match_acl: Some("ACL_TUNNEL".into()),
                    match_prefix_lists: vec!["PL_TUN_DST".into()],
                    set_interface: Some("Tunnel0".into()),
                    ..PbrEntry::default()
                },
                // seq 40: default next-hop -> overrides 0.0.0.0/0 (e.g. 203.0.116.10), does NOT override explicit 203.0.114.0/24!
                PbrEntry {
                    sequence: Some(40),
                    match_acl: Some("ACL_DEF_NH".into()),
                    set_next_hop: Some(ip4(198, 51, 100, 6)),
                    default_next_hop: true,
                    ..PbrEntry::default()
                },
            ],
        },
    );

    let mut r_fib = router_v4(
        "r_fib",
        "Gi0/0=198.51.100.2/30; Tunnel0=10.255.0.2/30; Lo0=203.0.114.10/32; Lo1=203.0.115.10/32",
        &[],
    );
    r_fib.interfaces.get_mut("Tunnel0").expect("Tunnel0").tunnel = Some(Box::new(TunnelConfig {
        source_ip: Some(ip4(198, 51, 100, 2)),
        destination_ip: Some(ip4(198, 51, 100, 1)),
        ..TunnelConfig::default()
    }));
    // Deny TCP/8443 on physical Gi0/0 of r_fib so TCP/8443 to 203.0.115.10 ONLY succeeds if steered via Tunnel0!
    attach_acl(
        &mut r_fib,
        "Gi0/0",
        "BLOCK_8443_PHYS",
        true,
        vec![
            tcp_port_line(AclAction::Deny, 8443),
            empty_acl_line(AclAction::Permit),
        ],
    );

    let r_nh1 = router_v4(
        "r_nh1",
        "Gi0/0=198.51.100.6/30; Lo0=203.0.116.10/32; Lo1=203.0.114.10/32",
        &[],
    );
    let r_nh2 = router_v4("r_nh2", "Gi0/0=198.51.100.10/30; Lo0=203.0.116.10/32", &[]);

    let snap = NetworkSnapshot::new()
        .with_device("r1", hier_config_ir::DeviceConfig::from_neutral(r1))
        .with_device("r_fib", hier_config_ir::DeviceConfig::from_neutral(r_fib))
        .with_device("r_nh1", hier_config_ir::DeviceConfig::from_neutral(r_nh1))
        .with_device("r_nh2", hier_config_ir::DeviceConfig::from_neutral(r_nh2));

    let start = StartLocation::interface("r1", "Gi0/0");
    let src = Ipv4Addr::new(192, 0, 2, 10);

    // Case A: Both tracks UP -> port 80 uses primary r_nh1 (no failover); port 8080 hits seq 10 bypass -> r_fib!
    let dp_up = Dataplane::from_snapshot(&snap);
    let eng_up = TracerouteEngine::new(&dp_up);

    let tr_bypass = &eng_up.trace(&start, tcp_flow(src, Ipv4Addr::new(203, 0, 114, 10), 8080))[0];
    assert_eq!(tr_bypass.disposition, FlowDisposition::Accepted);
    assert_eq!(tr_bypass.hops.last().unwrap().node, "r_fib");
    assert!(tr_bypass.hops[0].steps.iter().any(|s| matches!(
        s,
        TraceHopStep::PbrMatched {
            sequence: Some(10),
            action: PbrRuleActionKind::Bypass,
            ..
        }
    )));

    let tr_primary = &eng_up.trace(&start, tcp_flow(src, Ipv4Addr::new(203, 0, 116, 10), 80))[0];
    assert_eq!(tr_primary.disposition, FlowDisposition::Accepted);
    assert_eq!(tr_primary.hops.last().unwrap().node, "r_nh1");
    assert!(tr_primary.hops[0].steps.iter().any(|s| matches!(
        s,
        TraceHopStep::PbrMatched {
            sequence: Some(20),
            action: PbrRuleActionKind::NextHop,
            failover: false,
            ..
        }
    )));

    // Tunnel0 steering via set_interface: TCP/8443 to 203.0.115.10 enters r_fib via Tunnel0 (Accepted, avoiding Gi0/0 ACL)!
    let tr_tun = &eng_up.trace(&start, tcp_flow(src, Ipv4Addr::new(203, 0, 115, 10), 8443))[0];
    assert_eq!(tr_tun.disposition, FlowDisposition::Accepted);
    assert!(tr_tun.hops[0].steps.iter().any(|s| matches!(
        s,
        TraceHopStep::PbrMatched {
            sequence: Some(30),
            action: PbrRuleActionKind::Interface,
            target: Some(t),
            ..
        } if t == "Tunnel0"
    )));

    // Default next-hop:
    // - 203.0.114.10 has explicit 203.0.114.0/24 (plen=24 > 0) -> goes to r_fib!
    // - 203.0.116.10 only matches 0.0.0.0/0 (plen=0) -> overridden by default_next_hop -> goes to r_nh1!
    let tr_def_explicit =
        &eng_up.trace(&start, tcp_flow(src, Ipv4Addr::new(203, 0, 114, 10), 443))[0];
    assert_eq!(tr_def_explicit.hops.last().unwrap().node, "r_fib");
    let tr_def_override =
        &eng_up.trace(&start, tcp_flow(src, Ipv4Addr::new(203, 0, 116, 10), 443))[0];
    assert_eq!(tr_def_override.hops.last().unwrap().node, "r_nh1");
    assert!(tr_def_override.hops[0].steps.iter().any(|s| matches!(
        s,
        TraceHopStep::PbrMatched {
            sequence: Some(40),
            action: PbrRuleActionKind::DefaultNextHop,
            ..
        }
    )));

    // Symbolic BDD 1-to-1 witness parity on dp_up (covering bypass, tracked NH, tunnel, AND default_next_hop!).
    let mut arena = BddArena::new();
    let v4_query = HeaderSpace::encode_ipv4_only(&mut arena).unwrap();
    let sym_up = sym_reach(&dp_up, &mut arena, &start, v4_query);
    assert_witnesses_reproduce(&dp_up, &start, &arena, &sym_up);

    // FactoredReachabilityEngine delegates to SymbolicReachabilityEngine when PBR is active!
    assert!(!FactoredReachabilityEngine::is_eligible(&dp_up));
    let mut fdd_arena = FddArena::new();
    let fdd_v4 = fdd_arena.encode_ipv4_only();
    let factored_res =
        FactoredReachabilityEngine::new(&dp_up).reachability(&start, fdd_arena, fdd_v4);
    assert!(
        factored_res
            .witnesses
            .contains_key(&FlowDisposition::Accepted)
    );

    // Case B: Track 10 DOWN -> fails over to r_nh2 (failover == true)!
    let dp_failover = Dataplane::from_snapshot_with_tracks(
        &snap,
        &TrackEvaluator::new().with_override(10, false),
    );
    let tr_backup = &TracerouteEngine::new(&dp_failover)
        .trace(&start, tcp_flow(src, Ipv4Addr::new(203, 0, 116, 10), 80))[0];
    assert_eq!(tr_backup.disposition, FlowDisposition::Accepted);
    assert_eq!(tr_backup.hops.last().unwrap().node, "r_nh2");
    assert!(tr_backup.hops[0].steps.iter().any(|s| matches!(
        s,
        TraceHopStep::PbrMatched {
            sequence: Some(20),
            action: PbrRuleActionKind::NextHop,
            failover: true,
            ..
        }
    )));

    // Case C: Both Track 10 and Track 20 DOWN -> falls back to normal FIB (0.0.0.0/0 -> r_fib -> NoRoute for 203.0.116.10)!
    let dp_both_down = Dataplane::from_snapshot_with_tracks(
        &snap,
        &TrackEvaluator::new()
            .with_override(10, false)
            .with_override(20, false),
    );
    let tr_fallback = &TracerouteEngine::new(&dp_both_down).trace_with_meta(
        &start,
        tcp_flow(src, Ipv4Addr::new(203, 0, 116, 10), 80),
        PacketMeta::default(),
    )[0];
    assert_eq!(tr_fallback.disposition, FlowDisposition::NoRoute);
    assert!(tr_fallback.hops[0].steps.iter().any(|s| matches!(
        s,
        TraceHopStep::PbrMatched {
            sequence: Some(20),
            fell_back_to_fib: true,
            ..
        }
    )));
}
