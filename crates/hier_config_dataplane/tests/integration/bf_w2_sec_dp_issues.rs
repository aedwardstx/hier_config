//! Wave 2 regression tests for Security, uRPF, NAT, Zone Scale, Symbolic BDD,
//! and Traceroute Batfish issues:
//! - `#8859`, `#8078`, `#6186`, `#8764`, `#8904`, `#5233`, `#7511`, `#7884`, `#2292`, `#2837`,
//!   `#5371`, `#8943`.

use std::net::Ipv4Addr;
use std::sync::Arc;

use hier_config_dataplane::Dataplane;
use hier_config_dataplane::acl::{compile_acl_to_bdds_for_interface, test_filter_on_interface};
use hier_config_dataplane::bdd::BddArena;
use hier_config_dataplane::firewall::{
    FirewallSessionTable, ZonePolicyBddCache, ZonePolicyIndex, build_return_flow,
    compile_zone_policy_to_bdds, evaluate_zone_transition,
};
use hier_config_dataplane::header_space::{HeaderSpace, TcpFlags};
use hier_config_dataplane::symbolic::{
    PathConstraints, SymbolicReachabilityEngine, is_singleton_flow, select_representative_flow,
};
use hier_config_dataplane::traceroute::{
    FlowDisposition, StartLocation, TraceHopStep, TracerouteEngine, UrpfConfig, UrpfMode,
};
use hier_config_ir::firewall::{ApplicationGroup, FilterInterfaceMatch, InterfaceFilterContext};
use hier_config_ir::{
    AclAction, AclLine, DEFAULT_VRF, IpAccessList, IpProtocol, NatDirection, NatKind, NatRule,
    NeutralConfig, NeutralDeviceConfig, NeutralInterface, PbrEntry, PbrPolicy, PortRange,
    SecurityZone, ServiceObjectEntry, ServiceObjectGroup, StaticRouteNextHop,
    TcpFlags as IrTcpFlags, TransparentBridgeChain, ZonePolicyRule,
};
use hier_config_topology::{HostEndpoint, Layer1Topology, NetworkSnapshot, NodeInterface};

use crate::common::{
    bdd_dst_port, bdd_dst_v4, dataplane_from_models, empty_acl_line, insert_acl, ip_pfx, ip4 as v4,
    make_iface, model_with_ifaces, static_ip, static_route, tcp_flow_ip as tcp_syn, udp_flow_ip,
    v4_pfx as pfx4,
};

fn acl_line(
    name: &str,
    action: AclAction,
    protocol: IpProtocol,
    dst_port: Option<u16>,
    tcp_flags: Option<IrTcpFlags>,
) -> AclLine {
    let mut line = empty_acl_line(action);
    line.name = Some(name.to_string());
    line.protocol = protocol;
    line.dst_ports = dst_port.map_or_default(|p| vec![PortRange::single(p)]);
    line.tcp_flags = tcp_flags;
    line
}

fn add_zones(cfg: &mut NeutralConfig, zones: &[(&str, &str)]) {
    for &(zone, iface) in zones {
        cfg.security_mut().security_zones.insert(
            zone.to_string(),
            SecurityZone::new(zone).with_interface(iface),
        );
    }
}

fn host_ep(name: &str, cidr: &str, gw: Ipv4Addr) -> HostEndpoint {
    HostEndpoint::new(name, "eth0")
        .with_ipv4(pfx4(cidr))
        .with_gateway_ipv4(gw)
}

fn static_iface(prefix: &str, iface: &str) -> hier_config_ir::StaticRoute {
    static_route(
        DEFAULT_VRF,
        prefix,
        StaticRouteNextHop::Interface {
            interface: iface.to_string(),
        },
    )
}

// ============================================================================
// #8859: Bidirectional reachability with post-NAT dst IP & reverse NAT
// ============================================================================

#[test]
fn issue_8859_bidirectional_post_nat_destination_and_reverse_nat() {
    let mut fw = model_with_ifaces(
        "fw",
        &[("eth0", "10.0.1.1/24"), ("eth1", "192.168.10.1/24")],
    );
    add_zones(&mut fw, &[("trust", "eth0"), ("dmz", "eth1")]);
    fw.security_mut().zone_policies.push(Arc::new(
        ZonePolicyRule::new("allow-vip-backend", AclAction::Permit)
            .with_src_zone("trust")
            .with_dst_zone("dmz")
            .with_ip_protocol(IpProtocol::Tcp)
            .with_dst_port(PortRange::single(8443))
            .with_stateful(true),
    ));

    fw.security_mut().nat_rules.extend([
        NatRule {
            name: "dnat-vip".to_string(),
            vrf: None,
            interface: Some("eth0".to_string()),
            direction: NatDirection::Destination,
            kind: NatKind::Static,
            match_prefix: Some(ip_pfx("203.0.113.10/32")),
            match_acl: None,
            translated_prefix: Some(ip_pfx("192.168.10.20/32")),
            pool_name: None,
            ip_protocol: Some(6),
            match_port: Some(443),
            translated_port: Some(8443),
            overload: false,
            match_route_map: None,
            reversible: false,
        },
        NatRule {
            name: "snat-dmz".to_string(),
            vrf: None,
            interface: Some("eth1".to_string()),
            direction: NatDirection::Source,
            kind: NatKind::DynamicPool,
            match_prefix: Some(ip_pfx("10.0.1.0/24")),
            match_acl: None,
            translated_prefix: Some(ip_pfx("192.168.10.1/32")),
            pool_name: None,
            ip_protocol: None,
            match_port: None,
            translated_port: None,
            overload: true,
            match_route_map: None,
            reversible: false,
        },
    ]);

    let snapshot = NetworkSnapshot::new()
        .with_device("fw", NeutralDeviceConfig::from_model(fw))
        .with_host(host_ep(
            "client",
            "10.0.1.10/24",
            Ipv4Addr::new(10, 0, 1, 1),
        ))
        .with_host(host_ep(
            "server",
            "192.168.10.20/24",
            Ipv4Addr::new(192, 168, 10, 1),
        ));
    let dp = Dataplane::from_snapshot(&snapshot);

    let flow = tcp_syn(v4(10, 0, 1, 10), v4(203, 0, 113, 10), 51000, 443);
    let bidir = TracerouteEngine::new(&dp)
        .trace_bidirectional(&StartLocation::node_vrf("client", DEFAULT_VRF), flow);
    assert_eq!(bidir.len(), 1);
    assert_eq!(
        bidir[0].forward_trace.disposition,
        FlowDisposition::Accepted
    );

    let rev = bidir[0].reverse_flow.expect("reverse flow present");
    assert_eq!(
        (
            rev.src_ip,
            rev.src_port,
            rev.dst_ip,
            rev.dst_port,
            rev.tcp_flags
        ),
        (
            v4(192, 168, 10, 20),
            8443,
            v4(192, 168, 10, 1),
            51000,
            TcpFlags::from_bits(TcpFlags::SYN | TcpFlags::ACK)
        )
    );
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
    for (rule, dir, orig, trans) in [
        (
            "reverse_nat:snat-dmz",
            NatDirection::Destination,
            v4(192, 168, 10, 1),
            v4(10, 0, 1, 10),
        ),
        (
            "reverse_nat:dnat-vip",
            NatDirection::Source,
            v4(192, 168, 10, 20),
            v4(203, 0, 113, 10),
        ),
    ] {
        assert!(fw_rev_hop.steps.iter().any(|s| matches!(
            s,
            TraceHopStep::Transformed { rule_name, direction, original_ip, translated_ip }
                if rule_name == rule && *direction == dir && *original_ip == orig && *translated_ip == trans
        )));
    }
}

// ============================================================================
// #8078: Strict & Loose uRPF in TracerouteEngine and SymbolicReachabilityEngine
// ============================================================================

#[test]
fn issue_8078_strict_and_loose_urpf_concrete_and_symbolic() {
    let mut r1 = model_with_ifaces(
        "r1",
        &[
            ("eth0", "10.0.0.1/24"),
            ("eth1", "10.0.1.1/24"),
            ("Loopback0", "192.0.2.1/32"),
        ],
    );
    r1.routing.static_routes.extend([
        static_iface("172.16.1.0/24", "eth1"),
        static_route(DEFAULT_VRF, "203.0.113.0/24", StaticRouteNextHop::Discard),
    ]);

    let dp = dataplane_from_models([("r1", r1)]);
    let start = StartLocation::interface("r1", "eth0");
    let dst = v4(192, 0, 2, 1);

    let sym_f = tcp_syn(v4(10, 0, 0, 50), dst, 40000, 443);
    let asym_f = tcp_syn(v4(172, 16, 1, 50), dst, 40000, 443);
    let unrouted_f = tcp_syn(v4(198, 51, 100, 50), dst, 40000, 443);
    let null_f = tcp_syn(v4(203, 0, 113, 50), dst, 40000, 443);

    // Strict uRPF on r1:eth0
    let strict_cfg = UrpfConfig::new().with_interface_mode("r1", "eth0", UrpfMode::Strict);
    let strict_tracer = TracerouteEngine::new(&dp).with_urpf(&strict_cfg);
    assert_eq!(
        strict_tracer.trace(&start, sym_f)[0].disposition,
        FlowDisposition::Accepted
    );
    let asym_strict = strict_tracer.trace(&start, asym_f);
    assert_eq!(asym_strict[0].disposition, FlowDisposition::DeniedIn);
    assert!(asym_strict[0].hops[0].steps.iter().any(|s| matches!(
        s,
        TraceHopStep::DeniedByUrpf { interface, mode: UrpfMode::Strict, src_ip }
            if interface == "eth0" && *src_ip == v4(172, 16, 1, 50)
    )));
    assert_eq!(
        strict_tracer.trace(&start, unrouted_f)[0].disposition,
        FlowDisposition::DeniedIn
    );
    assert_eq!(
        strict_tracer.trace(&start, null_f)[0].disposition,
        FlowDisposition::DeniedIn
    );

    // Loose uRPF on r1:eth0
    let loose_cfg = UrpfConfig::new().with_interface_mode("r1", "eth0", UrpfMode::Loose);
    let loose_tracer = TracerouteEngine::new(&dp).with_urpf(&loose_cfg);
    assert_eq!(
        loose_tracer.trace(&start, sym_f)[0].disposition,
        FlowDisposition::Accepted
    );
    assert_eq!(
        loose_tracer.trace(&start, asym_f)[0].disposition,
        FlowDisposition::Accepted
    );
    let unrouted_loose = loose_tracer.trace(&start, unrouted_f);
    assert_eq!(unrouted_loose[0].disposition, FlowDisposition::DeniedIn);
    assert!(unrouted_loose[0].hops[0].steps.iter().any(|s| matches!(
        s,
        TraceHopStep::DeniedByUrpf {
            mode: UrpfMode::Loose,
            ..
        }
    )));
    assert_eq!(
        loose_tracer.trace(&start, null_f)[0].disposition,
        FlowDisposition::DeniedIn
    );

    // Symbolic parity for both strict and loose uRPF
    let mut arena = BddArena::new();
    let dst_bdd = bdd_dst_v4(&mut arena, "192.0.2.1/32");
    for (cfg, asym_ok) in [(&strict_cfg, false), (&loose_cfg, true)] {
        let res = SymbolicReachabilityEngine::new(&dp)
            .with_urpf(cfg)
            .reachability(&mut arena, &start, dst_bdd)
            .unwrap();
        let acc = res.bdd_for(FlowDisposition::Accepted);
        let den = res.bdd_for(FlowDisposition::DeniedIn);
        assert!(HeaderSpace::eval_flow(&arena, acc, sym_f));
        assert_eq!(HeaderSpace::eval_flow(&arena, acc, asym_f), asym_ok);
        if !asym_ok {
            assert!(HeaderSpace::eval_flow(&arena, den, asym_f));
        }
        assert!(HeaderSpace::eval_flow(&arena, den, unrouted_f));
        assert!(HeaderSpace::eval_flow(&arena, den, null_f));
    }
}

// ============================================================================
// #6186: Junos stateless firewall filter `from interface` & `from interface-group`
// ============================================================================

#[test]
fn issue_6186_junos_from_interface_and_interface_group_concrete_and_symbolic() {
    let mut r1 = model_with_ifaces(
        "r1",
        &[
            ("ge-0/0/0.0", "10.0.0.1/30"),
            ("ge-0/0/1.0", "10.0.1.1/30"),
            ("xe-0/0/0.0", "10.0.2.1/30"),
            ("lo0.0", "192.0.2.1/32"),
        ],
    );
    r1.interfaces
        .get_mut("lo0.0")
        .expect("lo0")
        .security_mut()
        .ingress_ipv4_acl = Some("PROTECT_RE".to_string());

    let acl = IpAccessList {
        name: "PROTECT_RE".to_string(),
        lines: vec![
            acl_line(
                "ALLOW_MGMT_GROUP",
                AclAction::Permit,
                IpProtocol::Tcp,
                Some(22),
                None,
            ),
            acl_line(
                "ALLOW_XE_BGP",
                AclAction::Permit,
                IpProtocol::Tcp,
                Some(179),
                None,
            ),
            acl_line("DENY_ALL", AclAction::Deny, IpProtocol::Any, None, None),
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

    for (flow, iface, want) in [
        (ssh, "ge-0/0/0.0", AclAction::Permit),
        (ssh, "ge-0/0/1.0", AclAction::Deny),
        (bgp, "xe-0/0/0.0", AclAction::Permit),
        (bgp, "ge-0/0/0.0", AclAction::Deny),
    ] {
        assert_eq!(
            test_filter_on_interface(&acl, flow, iface, &ctx).action,
            want
        );
    }

    let mut arena = BddArena::new();
    let bdd_ge0 = compile_acl_to_bdds_for_interface(&mut arena, &acl, "ge-0/0/0.0", &ctx).unwrap();
    let bdd_ge1 = compile_acl_to_bdds_for_interface(&mut arena, &acl, "ge-0/0/1.0", &ctx).unwrap();
    assert!(HeaderSpace::eval_flow(&arena, bdd_ge0.permit_bdd, ssh));
    assert!(!HeaderSpace::eval_flow(&arena, bdd_ge1.permit_bdd, ssh));

    let dp = dataplane_from_models([("r1", r1)]);
    let tracer = TracerouteEngine::new(&dp).with_interface_filter_context(&ctx);
    for (iface, flow, want) in [
        ("ge-0/0/0.0", ssh, FlowDisposition::Accepted),
        ("ge-0/0/1.0", ssh, FlowDisposition::DeniedIn),
        ("xe-0/0/0.0", bgp, FlowDisposition::Accepted),
    ] {
        assert_eq!(
            tracer.trace(&StartLocation::interface("r1", iface), flow)[0].disposition,
            want
        );
    }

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
        cfg.security_mut().security_zones.insert(
            zname.clone(),
            SecurityZone::new(zname).with_interface(format!("eth{i}")),
        );
    }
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
    for i in 0..NUM_ZONES {
        let src = format!("zone_{i}");
        let shared = index
            .compile_zone_policy_cached(&mut arena, &cfg, &src, "zone_999", None, &mut cache)
            .unwrap();
        assert!(!shared.permit_bdd.is_false());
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
    let mut fw = model_with_ifaces(
        "fw",
        &[("eth0", "192.0.2.1/24"), ("eth1", "198.51.100.1/24")],
    );
    fw.interfaces
        .get_mut("eth1")
        .expect("eth1")
        .security_mut()
        .ingress_ipv4_acl = Some("ESTABLISHED_ONLY".to_string());
    insert_acl(
        &mut fw,
        "ESTABLISHED_ONLY",
        vec![acl_line(
            "ALLOW_ESTABLISHED",
            AclAction::Permit,
            IpProtocol::Tcp,
            None,
            Some(IrTcpFlags::require_all(TcpFlags::ACK)),
        )],
    );
    add_zones(&mut fw, &[("trust", "eth0"), ("untrust", "eth1")]);
    fw.security_mut().zone_policies.push(Arc::new(
        ZonePolicyRule::new("allow-https", AclAction::Permit)
            .with_src_zone("trust")
            .with_dst_zone("untrust")
            .with_application("HTTPS")
            .with_stateful(true),
    ));

    let snapshot = NetworkSnapshot::new()
        .with_device("fw", NeutralDeviceConfig::from_model(fw))
        .with_host(host_ep(
            "client",
            "192.0.2.10/24",
            Ipv4Addr::new(192, 0, 2, 1),
        ))
        .with_host(host_ep(
            "server",
            "198.51.100.10/24",
            Ipv4Addr::new(198, 51, 100, 1),
        ));
    let dp = Dataplane::from_snapshot(&snapshot);

    let syn_flow = tcp_syn(v4(192, 0, 2, 10), v4(198, 51, 100, 10), 50000, 443);
    let bidir = TracerouteEngine::new(&dp)
        .trace_bidirectional(&StartLocation::node_vrf("client", DEFAULT_VRF), syn_flow);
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

    assert_eq!(
        build_return_flow(rev).tcp_flags,
        TcpFlags::from_bits(TcpFlags::ACK)
    );

    let mut unflagged = syn_flow;
    unflagged.tcp_flags = TcpFlags::NONE;
    assert_eq!(
        build_return_flow(unflagged).tcp_flags,
        TcpFlags::from_bits(TcpFlags::ACK)
    );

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
fn issue_5233_required_and_forbidden_transit_nodes_in_symbolic_bdd() {
    let mut r1 = model_with_ifaces(
        "r1",
        &[
            ("eth0", "10.0.0.1/24"),
            ("eth1", "10.0.1.1/30"),
            ("eth2", "10.0.2.1/30"),
        ],
    );
    r1.interfaces
        .get_mut("eth0")
        .expect("eth0")
        .security_mut()
        .pbr_policy = Some("ROUTE_HTTPS_TO_FW".to_string());
    insert_acl(
        &mut r1,
        "MATCH_HTTPS",
        vec![acl_line(
            "HTTPS",
            AclAction::Permit,
            IpProtocol::Tcp,
            Some(443),
            None,
        )],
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
    r1.routing.static_routes.push(static_ip(
        DEFAULT_VRF,
        "10.0.4.0/24",
        Ipv4Addr::new(10, 0, 2, 2),
    ));

    let mut fw1 = model_with_ifaces("fw1", &[("eth0", "10.0.1.2/30"), ("eth1", "10.0.3.1/30")]);
    fw1.routing.static_routes.push(static_ip(
        DEFAULT_VRF,
        "10.0.4.0/24",
        Ipv4Addr::new(10, 0, 3, 2),
    ));

    let mut bypass = model_with_ifaces(
        "bypass",
        &[("eth0", "10.0.2.2/30"), ("eth1", "10.0.5.1/30")],
    );
    bypass.routing.static_routes.push(static_ip(
        DEFAULT_VRF,
        "10.0.4.0/24",
        Ipv4Addr::new(10, 0, 5, 2),
    ));

    let r2 = model_with_ifaces(
        "r2",
        &[
            ("eth0", "10.0.3.2/30"),
            ("eth1", "10.0.5.2/30"),
            ("eth2", "10.0.4.1/24"),
        ],
    );

    let snapshot = NetworkSnapshot::new()
        .with_device("r1", NeutralDeviceConfig::from_model(r1))
        .with_device("fw1", NeutralDeviceConfig::from_model(fw1))
        .with_device("bypass", NeutralDeviceConfig::from_model(bypass))
        .with_device("r2", NeutralDeviceConfig::from_model(r2))
        .with_host(host_ep(
            "client",
            "10.0.0.10/24",
            Ipv4Addr::new(10, 0, 0, 1),
        ))
        .with_host(host_ep(
            "server",
            "10.0.4.10/24",
            Ipv4Addr::new(10, 0, 4, 1),
        ));
    let dp = Dataplane::from_snapshot(&snapshot);

    let mut arena = BddArena::new();
    let dst_server = bdd_dst_v4(&mut arena, "10.0.4.10/32");
    let https_flow = tcp_syn(v4(10, 0, 0, 10), v4(10, 0, 4, 10), 40000, 443);
    let plain_web = tcp_syn(v4(10, 0, 0, 10), v4(10, 0, 4, 10), 40000, 80);
    let start = StartLocation::node_vrf("client", DEFAULT_VRF);

    for (constraints, want_https, want_http) in [
        (
            PathConstraints::new().with_required_transit_node("fw1"),
            true,
            false,
        ),
        (
            PathConstraints::new().with_required_transit_nodes(["fw1", "r2"]),
            true,
            false,
        ),
        (
            PathConstraints::new().with_forbidden_transit_node("fw1"),
            false,
            true,
        ),
    ] {
        let res = SymbolicReachabilityEngine::new(&dp)
            .with_path_constraints(&constraints)
            .reachability(&mut arena, &start, dst_server)
            .unwrap();
        let acc = res.bdd_for(FlowDisposition::Accepted);
        assert_eq!(HeaderSpace::eval_flow(&arena, acc, https_flow), want_https);
        assert_eq!(HeaderSpace::eval_flow(&arena, acc, plain_web), want_http);
    }
}

// ============================================================================
// #7511: Early short-circuiting on ordered preference BDD representative selection
// ============================================================================

#[test]
fn issue_7511_early_short_circuit_ordered_preferences() {
    let mut arena = BddArena::new();

    let v0 = arena.literal(0, true).unwrap();
    let v1 = arena.literal(1, false).unwrap();
    let v2 = arena.literal(2, true).unwrap();
    let v0_v1 = arena.and(v0, v1).unwrap();
    assert!(!arena.is_singleton(v0_v1, 3));

    let mut prefs = vec![v0.negate(), v2];
    prefs.resize(10, v1);
    let (refined, evaluated) = arena.apply_ordered_preferences(v0_v1, &prefs, 3).unwrap();
    assert!(arena.is_singleton(refined, 3));
    assert_eq!(evaluated, 2);

    let subnet_bdd = bdd_dst_v4(&mut arena, "10.0.1.0/24");
    let exact_flow = tcp_syn(v4(192, 0, 2, 5), v4(10, 0, 1, 42), 50000, 443);
    let exact_bdd = HeaderSpace::encode_flow(&mut arena, exact_flow).unwrap();
    assert!(is_singleton_flow(&arena, exact_bdd));
    assert!(!is_singleton_flow(&arena, subnet_bdd));

    let impossible_pref = bdd_dst_v4(&mut arena, "198.51.100.0/24");
    let extra_port_pref = bdd_dst_port(&mut arena, 80);
    let mut flow_prefs = vec![impossible_pref, exact_bdd];
    flow_prefs.resize(12, extra_port_pref);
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
    let mut fw = model_with_ifaces("fw", &[("eth0", "10.0.1.1/24"), ("eth1", "10.0.2.1/24")]);
    fw.interfaces
        .get_mut("eth0")
        .expect("eth0")
        .security_mut()
        .ingress_ipv4_acl = Some("DENY_IN".to_string());
    fw.interfaces
        .get_mut("eth1")
        .expect("eth1")
        .security_mut()
        .egress_ipv4_acl = Some("DENY_OUT".to_string());
    for name in ["DENY_IN", "DENY_OUT"] {
        insert_acl(
            &mut fw,
            name,
            vec![acl_line(
                "DENY",
                AclAction::Deny,
                IpProtocol::Any,
                None,
                None,
            )],
        );
    }
    add_zones(&mut fw, &[("trust", "eth0"), ("untrust", "eth1")]);

    let snapshot = NetworkSnapshot::new()
        .with_device("fw", NeutralDeviceConfig::from_model(fw))
        .with_host(host_ep(
            "client",
            "10.0.1.10/24",
            Ipv4Addr::new(10, 0, 1, 1),
        ))
        .with_host(host_ep(
            "server",
            "10.0.2.10/24",
            Ipv4Addr::new(10, 0, 2, 1),
        ));
    let dp = Dataplane::from_snapshot(&snapshot);
    let flow = tcp_syn(v4(10, 0, 1, 10), v4(10, 0, 2, 10), 40000, 443);
    let start = StartLocation::node_vrf("client", DEFAULT_VRF);

    assert_eq!(
        TracerouteEngine::new(&dp).trace(&start, flow)[0].disposition,
        FlowDisposition::DeniedIn
    );

    let ignored = TracerouteEngine::new(&dp)
        .with_ignore_filters(true)
        .trace(&start, flow);
    assert_eq!(ignored[0].disposition, FlowDisposition::Accepted);

    let fw_hop = ignored[0]
        .hops
        .iter()
        .find(|h| h.node == "fw")
        .expect("fw hop");
    for (fname, dir) in [
        ("DENY_IN", "ingress"),
        ("zone_policy:trust->untrust", "zone_policy"),
        ("DENY_OUT", "egress"),
    ] {
        assert!(fw_hop.steps.iter().any(|s| matches!(
            s,
            TraceHopStep::FilterSkipped { filter_name, direction }
                if filter_name == fname && direction == dir
        )));
    }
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
    let mut r1 = model_with_ifaces(
        "r1",
        &[
            ("GigabitEthernet0/0", "10.0.0.1/24"),
            ("GigabitEthernet0/1", "10.0.1.1/24"),
            ("Loopback0", "192.0.2.1/32"),
        ],
    );
    r1.interfaces.insert(
        "GigabitEthernet0/2".to_string(),
        NeutralInterface::new("GigabitEthernet0/2"),
    );
    r1.routing.static_routes.extend([
        static_iface("198.51.100.0/24", "GigabitEthernet0/1"),
        static_iface("203.0.113.0/24", "GigabitEthernet0/2"),
    ]);

    let dp = dataplane_from_models([("r1", r1)]);
    let engine = TracerouteEngine::new(&dp);
    let start = StartLocation::node_vrf("r1", DEFAULT_VRF);

    assert_eq!(
        engine.infer_source_ip(&start, v4(198, 51, 100, 50)),
        Some(v4(10, 0, 1, 1))
    );
    assert_eq!(
        engine.infer_source_ip(&start, v4(203, 0, 113, 50)),
        Some(v4(192, 0, 2, 1))
    );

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
    add_zones(
        &mut fw,
        &[("trust", "ge-0/0/0.0"), ("untrust", "ge-0/0/1.0")],
    );
    for (name, protocol, port) in [
        ("CUSTOM_HTTPS", IpProtocol::Tcp, 8443),
        ("CUSTOM_DNS", IpProtocol::Udp, 53),
    ] {
        fw.security_mut().service_object_groups.insert(
            name.to_string(),
            Arc::new(ServiceObjectGroup {
                name: name.to_string(),
                entries: vec![ServiceObjectEntry {
                    protocol,
                    src_ports: vec![],
                    dst_ports: vec![PortRange::single(port)],
                    icmp_type: None,
                    icmp_code: None,
                }],
                nested_groups: vec![],
            }),
        );
    }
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
    let dns_53 = udp_flow_ip(v4(10, 0, 0, 10), v4(198, 51, 100, 10), 50001, 53);
    let ssh_22 = tcp_syn(v4(10, 0, 0, 10), v4(198, 51, 100, 10), 50002, 22);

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
    assert_eq!(
        evaluate_zone_transition("srx1", &fw, Some("ge-0/0/0.0"), "ge-0/0/1.0", dns_53, None)
            .expect("decision for CUSTOM_DNS")
            .action,
        AclAction::Permit
    );
    assert_eq!(
        evaluate_zone_transition("srx1", &fw, Some("ge-0/0/0.0"), "ge-0/0/1.0", ssh_22, None)
            .expect("decision for SSH")
            .action,
        AclAction::Deny
    );

    let mut arena = BddArena::new();
    let compiled =
        compile_zone_policy_to_bdds(&mut arena, &fw, "trust", "untrust").expect("compile");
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
    let r_a = model_with_ifaces("r_a", &[("Eth1", "10.0.0.1/30")]);
    let r_z = model_with_ifaces("r_z", &[("Eth1", "10.0.0.2/30")]);

    let mut vfw = NeutralConfig::new();
    for iface in ["ethernet1/1", "ethernet1/2"] {
        vfw.interfaces
            .insert(iface.to_string(), NeutralInterface::new(iface));
    }
    vfw.switching_mut()
        .transparent_bridges
        .push(TransparentBridgeChain::new(
            "vw-inline",
            "ethernet1/1",
            "ethernet1/2",
        ));
    add_zones(
        &mut vfw,
        &[("VW_TRUST", "ethernet1/1"), ("VW_UNTRUST", "ethernet1/2")],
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

    let tracer = TracerouteEngine::new(&dp);
    let https_traces = tracer.trace(&start, https_flow);
    assert_eq!(https_traces.len(), 1);
    assert_eq!(https_traces[0].disposition, FlowDisposition::Accepted);
    let vfw_hop = https_traces[0]
        .hops
        .iter()
        .find(|h| h.node == "vfw")
        .expect("vfw hop");
    assert!(vfw_hop.steps.iter().any(|s| matches!(
        s,
        TraceHopStep::PermittedByZonePolicy { src_zone, dst_zone, rule_name, .. }
            if src_zone == "VW_TRUST" && dst_zone == "VW_UNTRUST" && rule_name.as_deref() == Some("allow-vw-https")
    )));

    let ssh_traces = tracer.trace(&start, ssh_flow);
    assert_eq!(ssh_traces.len(), 1);
    assert_eq!(ssh_traces[0].disposition, FlowDisposition::DeniedIn);
    let vfw_deny = ssh_traces[0]
        .hops
        .iter()
        .find(|h| h.node == "vfw")
        .expect("vfw deny hop");
    assert!(vfw_deny.steps.iter().any(|s| matches!(
        s,
        TraceHopStep::DeniedByZonePolicy { src_zone, dst_zone, .. }
            if src_zone == "VW_TRUST" && dst_zone == "VW_UNTRUST"
    )));

    let mut arena = BddArena::new();
    let dst_bdd = bdd_dst_v4(&mut arena, "10.0.0.2/32");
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
    fgt.interfaces.insert(
        "port1".to_string(),
        make_iface("port1", &["10.1.0.1/24", "10.2.0.1/24"]),
    );
    fgt.interfaces
        .insert("mgmt".to_string(), NeutralInterface::new("mgmt"));

    let snap = NetworkSnapshot::new()
        .with_device("fgt1", NeutralDeviceConfig::from_model(fgt))
        .with_host(host_ep("host1", "10.1.0.10/24", Ipv4Addr::new(10, 1, 0, 1)))
        .with_host(host_ep("host2", "10.2.0.20/24", Ipv4Addr::new(10, 2, 0, 1)));
    let dp = Dataplane::from_snapshot(&snap);

    let traces = TracerouteEngine::new(&dp).trace(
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
