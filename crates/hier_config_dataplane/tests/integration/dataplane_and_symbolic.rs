//! Integration and property-based tests for `hier_config_dataplane` (RIB, FIB, ACLs,
//! concrete `TracerouteEngine`, and `SymbolicReachabilityEngine`).

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use hier_config_dataplane::{
    BddArena, BddId, Dataplane, FibAction, Flow, FlowDisposition, HeaderSpace, MAX_TRACEROUTE_HOPS,
    StartLocation, SymbolicReachabilityEngine, TcpFlags, TracerouteEngine, compile_acl_to_bdds,
    compile_ipv6_acl_to_bdds, filter_line_reachability, ipv6_filter_line_reachability, test_filter,
    test_ipv6_filter,
};
use hier_config_ir::{
    AclAction, AclLine, DEFAULT_VRF, IpAccessList, IpPrefix as IrIpPrefix, IpProtocol,
    Ipv4Prefix as IrIpv4Prefix, Ipv6AccessList, Ipv6AclLine, Ipv6Prefix as IrIpv6Prefix,
    NeutralConfig, NeutralDeviceConfig, NeutralInterface, NeutralVrf, PortRange as IrPortRange,
    StaticRoute, StaticRouteNextHop, SwitchportMode, TcpFlags as IrTcpFlags,
};
use hier_config_topology::{HostEndpoint, NetworkSnapshot};
use proptest::prelude::*;

fn v4_prefix(s: &str) -> IrIpv4Prefix {
    s.parse().expect("valid IPv4 prefix")
}

fn v6_prefix(s: &str) -> IrIpv6Prefix {
    s.parse().expect("valid IPv6 prefix")
}

fn ip_prefix(s: &str) -> IrIpPrefix {
    s.parse().expect("valid IP prefix")
}

fn static_route(vrf: &str, prefix: &str, next_hop: StaticRouteNextHop) -> StaticRoute {
    StaticRoute {
        vrf: vrf.to_string(),
        prefix: ip_prefix(prefix),
        next_hop,
        admin_distance: None,
        tag: None,
        track_id: None,
        as_path: Vec::new(),
        color: None,
        color2: None,
        no_resolve: false,
    }
}

fn static_ip(vrf: &str, prefix: &str, ip: IpAddr) -> StaticRoute {
    static_route(vrf, prefix, StaticRouteNextHop::Ip { address: ip })
}

const fn make_v4_flow(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, sport: u16, dport: u16) -> Flow {
    Flow {
        src_ip: IpAddr::V4(src),
        dst_ip: IpAddr::V4(dst),
        ip_protocol: proto,
        src_port: sport,
        dst_port: dport,
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags: TcpFlags::NONE,
    }
}

const fn make_v6_flow(src: Ipv6Addr, dst: Ipv6Addr, proto: u8, sport: u16, dport: u16) -> Flow {
    Flow {
        src_ip: IpAddr::V6(src),
        dst_ip: IpAddr::V6(dst),
        ip_protocol: proto,
        src_port: sport,
        dst_port: dport,
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags: TcpFlags::NONE,
    }
}

fn make_iface(name: &str, v4: &[&str], v6: &[&str]) -> NeutralInterface {
    let mut iface = NeutralInterface::new(name);
    iface.l3_mut().ipv4_addresses = v4.iter().map(|s| v4_prefix(s)).collect();
    iface.l3_mut().ipv6_addresses = v6.iter().map(|s| v6_prefix(s)).collect();
    iface
}

fn device_with_config(model: NeutralConfig) -> NeutralDeviceConfig {
    NeutralDeviceConfig::from_model(model)
}

fn build_r1() -> NeutralConfig {
    let mut r1 = NeutralConfig::new();
    r1.system.hostname = Some("r1".to_string());
    for name in ["red", "blue"] {
        r1.vrfs.insert(
            name.to_string(),
            NeutralVrf {
                name: name.to_string(),
                ..NeutralVrf::default()
            },
        );
    }
    r1.interfaces.insert(
        "Gi0/0".to_string(),
        make_iface("Gi0/0", &["10.0.12.1/30"], &["2001:db8:12::1/64"]),
    );
    r1.interfaces.insert(
        "Gi0/1".to_string(),
        make_iface("Gi0/1", &["10.0.13.1/30"], &[]),
    );
    r1.interfaces.insert(
        "Gi0/9".to_string(),
        make_iface("Gi0/9", &["10.9.9.1/30"], &[]),
    );
    let mut red_if = make_iface("Gi0/2", &["10.50.0.1/24"], &[]);
    red_if.l3_mut().vrf = Some("red".to_string());
    r1.interfaces.insert("Gi0/2".to_string(), red_if);

    let mut blue_if = make_iface("Gi0/3", &["10.60.0.1/24"], &[]);
    blue_if.l3_mut().vrf = Some("blue".to_string());
    r1.interfaces.insert("Gi0/3".to_string(), blue_if);

    let mut shut_if = make_iface("Gi0/8", &["10.8.8.1/24"], &[]);
    shut_if.enabled = Some(false);
    r1.interfaces.insert("Gi0/8".to_string(), shut_if);

    let mut sw_if = make_iface("Gi0/7", &["10.7.7.1/24"], &[]);
    sw_if.l2_mut().mode = Some(SwitchportMode::Access);
    r1.interfaces.insert("Gi0/7".to_string(), sw_if);

    let mut high_ad_backup = static_route(DEFAULT_VRF, "10.4.4.4/32", StaticRouteNextHop::Discard);
    high_ad_backup.admin_distance = Some(200);

    r1.routing.static_routes.extend([
        static_ip(
            DEFAULT_VRF,
            "10.4.4.4/32",
            IpAddr::V4(Ipv4Addr::new(10, 0, 12, 2)),
        ),
        static_ip(
            DEFAULT_VRF,
            "10.4.4.4/32",
            IpAddr::V4(Ipv4Addr::new(10, 0, 13, 2)),
        ),
        high_ad_backup,
        static_ip(
            DEFAULT_VRF,
            "2001:db8:4::4/128",
            IpAddr::V6("2001:db8:12::2".parse().expect("v6")),
        ),
        static_ip(
            DEFAULT_VRF,
            "10.40.0.0/24",
            IpAddr::V4(Ipv4Addr::new(10, 0, 12, 2)),
        ),
        static_route(DEFAULT_VRF, "192.0.2.0/24", StaticRouteNextHop::Discard),
        static_route(
            DEFAULT_VRF,
            "198.51.100.0/24",
            StaticRouteNextHop::InterfaceAndIp {
                interface: "Gi0/0".to_string(),
                address: IpAddr::V4(Ipv4Addr::new(10, 0, 12, 99)),
            },
        ),
        static_route(
            DEFAULT_VRF,
            "203.0.113.0/24",
            StaticRouteNextHop::Interface {
                interface: "Gi0/9".to_string(),
            },
        ),
        static_route(
            DEFAULT_VRF,
            "10.88.0.0/24",
            StaticRouteNextHop::Interface {
                interface: "Gi0/8".to_string(),
            },
        ),
        static_ip(
            DEFAULT_VRF,
            "172.16.99.0/24",
            IpAddr::V4(Ipv4Addr::new(10, 0, 12, 2)),
        ),
        static_route(
            "red",
            "10.4.4.4/32",
            StaticRouteNextHop::NextVrf {
                vrf: DEFAULT_VRF.to_string(),
            },
        ),
    ]);
    r1
}

fn build_r2() -> NeutralConfig {
    let mut r2 = NeutralConfig::new();
    r2.system.hostname = Some("r2".to_string());
    let mut r2_gi0 = make_iface("Gi0/0", &["10.0.12.2/30"], &["2001:db8:12::2/64"]);
    r2_gi0.security_mut().ingress_ipv4_acl = Some("BLOCK_TELNET".to_string());
    r2.interfaces.insert("Gi0/0".to_string(), r2_gi0);
    r2.interfaces.insert(
        "Gi0/1".to_string(),
        make_iface("Gi0/1", &["10.0.24.1/30"], &["2001:db8:24::1/64"]),
    );
    r2.security_mut().ipv4_acls.insert(
        "BLOCK_TELNET".to_string(),
        IpAccessList {
            name: "BLOCK_TELNET".to_string(),
            lines: vec![
                AclLine {
                    name: Some("deny-telnet".to_string()),
                    sequence: Some(10),
                    action: AclAction::Deny,
                    protocol: IpProtocol::Tcp,
                    src_prefix: None,
                    dst_prefix: None,
                    src_ports: vec![],
                    dst_ports: vec![IrPortRange::single(23)],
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
                },
                AclLine {
                    name: Some("permit-all".to_string()),
                    sequence: Some(20),
                    action: AclAction::Permit,
                    protocol: IpProtocol::Any,
                    src_prefix: None,
                    dst_prefix: None,
                    src_ports: vec![],
                    dst_ports: vec![],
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
                },
            ],
        },
    );
    r2.routing.static_routes.extend([
        static_ip(
            DEFAULT_VRF,
            "10.4.4.4/32",
            IpAddr::V4(Ipv4Addr::new(10, 0, 24, 2)),
        ),
        static_ip(
            DEFAULT_VRF,
            "2001:db8:4::4/128",
            IpAddr::V6("2001:db8:24::2".parse().expect("v6")),
        ),
        static_ip(
            DEFAULT_VRF,
            "10.40.0.0/24",
            IpAddr::V4(Ipv4Addr::new(10, 0, 24, 2)),
        ),
        static_ip(
            DEFAULT_VRF,
            "172.16.99.0/24",
            IpAddr::V4(Ipv4Addr::new(10, 0, 12, 1)),
        ),
    ]);
    r2
}

fn build_r3() -> NeutralConfig {
    let mut r3 = NeutralConfig::new();
    r3.system.hostname = Some("r3".to_string());
    r3.interfaces.insert(
        "Gi0/0".to_string(),
        make_iface("Gi0/0", &["10.0.13.2/30"], &[]),
    );
    let mut r3_gi1 = make_iface("Gi0/1", &["10.0.34.1/30"], &[]);
    r3_gi1.security_mut().egress_ipv4_acl = Some("ONLY_HTTPS".to_string());
    r3.interfaces.insert("Gi0/1".to_string(), r3_gi1);
    r3.security_mut().ipv4_acls.insert(
        "ONLY_HTTPS".to_string(),
        IpAccessList {
            name: "ONLY_HTTPS".to_string(),
            lines: vec![AclLine {
                name: Some("permit-https".to_string()),
                sequence: Some(10),
                action: AclAction::Permit,
                protocol: IpProtocol::Tcp,
                src_prefix: None,
                dst_prefix: None,
                src_ports: vec![],
                dst_ports: vec![IrPortRange::single(443)],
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
            }],
        },
    );
    r3.routing.static_routes.push(static_ip(
        DEFAULT_VRF,
        "10.4.4.4/32",
        IpAddr::V4(Ipv4Addr::new(10, 0, 34, 2)),
    ));
    r3
}

fn build_r4() -> NeutralConfig {
    let mut r4 = NeutralConfig::new();
    r4.system.hostname = Some("r4".to_string());
    r4.interfaces.insert(
        "Gi0/0".to_string(),
        make_iface("Gi0/0", &["10.0.24.2/30"], &["2001:db8:24::2/64"]),
    );
    r4.interfaces.insert(
        "Gi0/1".to_string(),
        make_iface("Gi0/1", &["10.0.34.2/30"], &[]),
    );
    r4.interfaces.insert(
        "Gi0/2".to_string(),
        make_iface("Gi0/2", &["10.40.0.1/24"], &[]),
    );
    r4.interfaces.insert(
        "Loopback0".to_string(),
        make_iface("Loopback0", &["10.4.4.4/32"], &["2001:db8:4::4/128"]),
    );
    r4
}

fn build_rich_multi_router_snapshot() -> NetworkSnapshot {
    let h1 = HostEndpoint::new("h1", "eth0")
        .with_ipv4(v4_prefix("10.40.0.10/24"))
        .with_gateway_ipv4(Ipv4Addr::new(10, 40, 0, 1));

    NetworkSnapshot::new()
        .with_device("r1", device_with_config(build_r1()))
        .with_device("r2", device_with_config(build_r2()))
        .with_device("r3", device_with_config(build_r3()))
        .with_device("r4", device_with_config(build_r4()))
        .with_host(h1)
}

#[test]
fn ecmp_splits_and_acl_dispositions() {
    let snapshot = build_rich_multi_router_snapshot();
    let dp = Dataplane::from_snapshot(&snapshot);
    let start = StartLocation::node_vrf("r1", DEFAULT_VRF);

    // HTTPS flow to r4 loopback: permitted on both r2 and r3 -> 2 Accepted traces
    let https = make_v4_flow(
        Ipv4Addr::new(10, 0, 12, 1),
        Ipv4Addr::new(10, 4, 4, 4),
        6,
        50000,
        443,
    );
    let https_traces = dp.traceroute(&start, https);
    assert_eq!(https_traces.len(), 2);
    assert!(
        https_traces
            .iter()
            .all(|t| t.disposition == FlowDisposition::Accepted)
    );
    assert!(FlowDisposition::Accepted.is_successful());

    // HTTP flow (port 80) to r4 loopback: r2 permits (Accepted), r3 denies on egress (DeniedOut)
    let http = make_v4_flow(
        Ipv4Addr::new(10, 0, 12, 1),
        Ipv4Addr::new(10, 4, 4, 4),
        6,
        50000,
        80,
    );
    let http_disps: BTreeSet<_> = dp
        .traceroute(&start, http)
        .into_iter()
        .map(|t| t.disposition)
        .collect();
    assert_eq!(
        http_disps,
        BTreeSet::from([FlowDisposition::Accepted, FlowDisposition::DeniedOut])
    );

    // Telnet flow (port 23) to r4 loopback: r2 denies on ingress (DeniedIn), r3 denies on egress (DeniedOut)
    let telnet = make_v4_flow(
        Ipv4Addr::new(10, 0, 12, 1),
        Ipv4Addr::new(10, 4, 4, 4),
        6,
        50000,
        23,
    );
    let telnet_disps: BTreeSet<_> = dp
        .traceroute(&start, telnet)
        .into_iter()
        .map(|t| t.disposition)
        .collect();
    assert_eq!(
        telnet_disps,
        BTreeSet::from([FlowDisposition::DeniedIn, FlowDisposition::DeniedOut])
    );
}

#[test]
fn concrete_flow_dispositions() {
    let snapshot = build_rich_multi_router_snapshot();
    let dp = Dataplane::from_snapshot(&snapshot);
    let start = StartLocation::node_vrf("r1", DEFAULT_VRF);

    let cases = [
        (Ipv4Addr::new(192, 0, 2, 10), FlowDisposition::NullRouted),
        (
            Ipv4Addr::new(198, 51, 100, 5),
            FlowDisposition::NeighborUnreachable,
        ),
        (Ipv4Addr::new(203, 0, 113, 7), FlowDisposition::ExitsNetwork),
        (Ipv4Addr::new(172, 16, 99, 1), FlowDisposition::Loop),
        (Ipv4Addr::new(10, 88, 0, 5), FlowDisposition::NoRoute),
        (
            Ipv4Addr::new(10, 40, 0, 99),
            FlowDisposition::DeliveredToSubnet,
        ),
        (Ipv4Addr::new(10, 40, 0, 10), FlowDisposition::Accepted),
    ];

    for (dst, expected) in cases {
        let flow = make_v4_flow(Ipv4Addr::new(10, 0, 12, 1), dst, 6, 1234, 80);
        assert_eq!(dp.traceroute(&start, flow)[0].disposition, expected);
    }
}

#[test]
fn vrf_isolation_ipv6_and_insufficient_info() {
    let snapshot = build_rich_multi_router_snapshot();
    let dp = Dataplane::from_snapshot(&snapshot);
    let start = StartLocation::node_vrf("r1", DEFAULT_VRF);
    let blue_start = StartLocation::node_vrf("r1", "blue");
    let red_start = StartLocation::node_vrf("r1", "red");

    let to_r4 = make_v4_flow(
        Ipv4Addr::new(10, 50, 0, 1),
        Ipv4Addr::new(10, 4, 4, 4),
        6,
        50000,
        443,
    );
    assert_eq!(
        dp.traceroute(&blue_start, to_r4)[0].disposition,
        FlowDisposition::NoRoute
    );
    assert!(
        dp.traceroute(&red_start, to_r4)
            .iter()
            .all(|t| t.disposition == FlowDisposition::Accepted)
    );

    let v6_flow = make_v6_flow(
        "2001:db8:12::1".parse().expect("v6"),
        "2001:db8:4::4".parse().expect("v6"),
        6,
        12345,
        443,
    );
    assert_eq!(
        dp.traceroute(&start, v6_flow)[0].disposition,
        FlowDisposition::Accepted
    );

    let bad_node = StartLocation::node_vrf("does-not-exist", DEFAULT_VRF);
    assert_eq!(
        dp.traceroute(&bad_node, to_r4)[0].disposition,
        FlowDisposition::InsufficientInfo
    );
    let shut_start = StartLocation::interface("r1", "Gi0/8");
    assert_eq!(
        dp.traceroute(&shut_start, to_r4)[0].disposition,
        FlowDisposition::InsufficientInfo
    );
    let mismatched = Flow {
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        dst_ip: IpAddr::V6(Ipv6Addr::LOCALHOST),
        ip_protocol: 6,
        src_port: 1,
        dst_port: 80,
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags: TcpFlags::NONE,
    };
    assert_eq!(
        dp.traceroute(&start, mismatched)[0].disposition,
        FlowDisposition::InsufficientInfo
    );

    let capped = TracerouteEngine::new(&dp)
        .with_max_hops(1)
        .trace(&start, to_r4);
    assert!(
        capped
            .iter()
            .all(|t| t.disposition == FlowDisposition::Loop)
    );
    assert_eq!(MAX_TRACEROUTE_HOPS, 32);
}

#[test]
fn recursive_static_routes_and_cycle_guard() {
    let mut cfg = NeutralConfig::new();
    cfg.interfaces.insert(
        "Gi0/0".to_string(),
        make_iface("Gi0/0", &["10.0.0.1/30"], &[]),
    );
    let mut floating_primary = static_ip(
        DEFAULT_VRF,
        "10.3.0.0/24",
        IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1)),
    );
    floating_primary.admin_distance = Some(1);
    let mut floating_backup = static_ip(
        DEFAULT_VRF,
        "10.3.0.0/24",
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
    );
    floating_backup.admin_distance = Some(10);

    cfg.routing.static_routes.extend([
        static_ip(
            DEFAULT_VRF,
            "10.1.0.0/24",
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        ),
        static_ip(
            DEFAULT_VRF,
            "10.2.0.0/24",
            IpAddr::V4(Ipv4Addr::new(10, 1, 0, 1)),
        ),
        floating_primary,
        floating_backup,
        static_ip(
            DEFAULT_VRF,
            "192.0.2.0/24",
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
        ),
        static_ip(
            DEFAULT_VRF,
            "198.51.100.0/24",
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
        ),
    ]);

    let snap = NetworkSnapshot::new().with_device("r1", device_with_config(cfg));
    let dp = Dataplane::from_snapshot(&snap);
    let fib = dp.vrf_fib("r1", DEFAULT_VRF).expect("default fib");
    let rib = dp.vrf_rib("r1", DEFAULT_VRF).expect("default rib");

    assert!(!rib.is_empty());
    assert!(rib.routes_for_prefix(ip_prefix("10.2.0.0/24")).is_some());
    let expected_fwd = [FibAction::Forward {
        egress_iface: "Gi0/0".to_string(),
        arp_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))),
    }];
    assert_eq!(
        fib.lookup(IpAddr::V4(Ipv4Addr::new(10, 2, 0, 5))),
        Some(&expected_fwd[..])
    );
    assert_eq!(
        fib.lookup(IpAddr::V4(Ipv4Addr::new(10, 3, 0, 5))),
        Some(&expected_fwd[..])
    );
    assert_eq!(fib.lookup(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 5))), None);
    assert_eq!(fib.lookup(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 5))), None);
}

#[test]
fn ipv4_acl_evaluation_and_shadowed_lines() {
    let acl = IpAccessList {
        name: "TEST_SHADOW".to_string(),
        lines: vec![
            AclLine {
                name: Some("permit-10-8".to_string()),
                sequence: Some(10),
                action: AclAction::Permit,
                protocol: IpProtocol::Tcp,
                src_prefix: Some(v4_prefix("10.0.0.0/8")),
                dst_prefix: None,
                src_ports: vec![],
                dst_ports: vec![IrPortRange::new(80, 443).expect("range")],
                tcp_flags: Some(IrTcpFlags::require_all(IrTcpFlags::SYN)),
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
            },
            AclLine {
                name: Some("shadowed-http".to_string()),
                sequence: Some(20),
                action: AclAction::Deny,
                protocol: IpProtocol::Tcp,
                src_prefix: Some(v4_prefix("10.1.0.0/16")),
                dst_prefix: None,
                src_ports: vec![],
                dst_ports: vec![IrPortRange::single(80)],
                tcp_flags: Some(IrTcpFlags::require_all(IrTcpFlags::SYN)),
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
            },
            AclLine {
                name: Some("permit-ping".to_string()),
                sequence: Some(30),
                action: AclAction::Permit,
                protocol: IpProtocol::Icmp,
                src_prefix: None,
                dst_prefix: None,
                src_ports: vec![],
                dst_ports: vec![],
                tcp_flags: None,
                icmp_type: Some(8),
                icmp_code: Some(0),
                log: false,
                src_object_group: None,
                dst_object_group: None,
                service_object_group: None,
                dscps: Vec::new(),
                ttl: None,
                tracked: false,
                interface_match: None,
            },
        ],
    };

    let mut arena = BddArena::new();
    let shadowed = filter_line_reachability(&mut arena, &acl).expect("bdd");
    assert_eq!(shadowed.len(), 1);
    assert_eq!(shadowed[0].line_index, 1);
    assert_eq!(shadowed[0].line_name.as_deref(), Some("shadowed-http"));
    assert_eq!(shadowed[0].blocking_lines, vec![0]);
    assert!(!shadowed[0].independently_unmatchable);

    let compiled = compile_acl_to_bdds(&mut arena, &acl).expect("compile");
    let mut tcp_syn = make_v4_flow(
        Ipv4Addr::new(10, 1, 2, 3),
        Ipv4Addr::new(192, 0, 2, 1),
        6,
        12345,
        80,
    );
    tcp_syn.tcp_flags = TcpFlags::from_bits(TcpFlags::SYN);
    assert_eq!(test_filter(&acl, tcp_syn).matched_line, Some(0));
    assert!(HeaderSpace::eval_flow(&arena, compiled.permit_bdd, tcp_syn));

    let mut ping = make_v4_flow(
        Ipv4Addr::new(192, 168, 1, 1),
        Ipv4Addr::new(192, 0, 2, 1),
        1,
        0,
        0,
    );
    ping.icmp_type = 8;
    assert_eq!(test_filter(&acl, ping).matched_line, Some(2));
    assert!(HeaderSpace::eval_flow(&arena, compiled.permit_bdd, ping));

    let unmatched = make_v4_flow(
        Ipv4Addr::new(192, 168, 1, 1),
        Ipv4Addr::new(192, 0, 2, 1),
        17,
        1000,
        53,
    );
    assert_eq!(test_filter(&acl, unmatched).matched_line, None);
    assert!(HeaderSpace::eval_flow(&arena, compiled.deny_bdd, unmatched));
}

#[test]
fn ipv6_acl_evaluation_and_shadowed_lines() {
    let acl6 = Ipv6AccessList {
        name: "V6_FILTER".to_string(),
        lines: vec![
            Ipv6AclLine {
                name: Some("allow-all-v6".to_string()),
                sequence: Some(10),
                action: AclAction::Permit,
                protocol: IpProtocol::Any,
                src_prefix: Some(v6_prefix("2001:db8::/32")),
                dst_prefix: None,
                src_ports: vec![],
                dst_ports: vec![],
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
            },
            Ipv6AclLine {
                name: Some("shadowed-v6".to_string()),
                sequence: Some(20),
                action: AclAction::Deny,
                protocol: IpProtocol::Tcp,
                src_prefix: Some(v6_prefix("2001:db8:1::/48")),
                dst_prefix: None,
                src_ports: vec![],
                dst_ports: vec![IrPortRange::single(443)],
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
            },
        ],
    };

    let mut arena = BddArena::new();
    let shadowed6 = ipv6_filter_line_reachability(&mut arena, &acl6).expect("bdd6");
    assert_eq!(shadowed6.len(), 1);
    assert_eq!(shadowed6[0].line_index, 1);
    assert_eq!(shadowed6[0].blocking_lines, vec![0]);

    let compiled6 = compile_ipv6_acl_to_bdds(&mut arena, &acl6).expect("compile6");
    let v6_ok = make_v6_flow(
        "2001:db8:1::1".parse().expect("v6"),
        "2001:db8:2::2".parse().expect("v6"),
        6,
        1000,
        443,
    );
    assert_eq!(test_ipv6_filter(&acl6, v6_ok).action, AclAction::Permit);
    assert!(HeaderSpace::eval_flow(&arena, compiled6.permit_bdd, v6_ok));

    let v4_flow = make_v4_flow(
        Ipv4Addr::new(192, 168, 1, 1),
        Ipv4Addr::new(192, 0, 2, 1),
        17,
        1000,
        53,
    );
    assert_eq!(test_ipv6_filter(&acl6, v4_flow).action, AclAction::Deny);
}

#[test]
fn symbolic_all_packets_reachability_witnesses() {
    let ref_snap = build_rich_multi_router_snapshot();
    let ref_dp = Dataplane::from_snapshot(&ref_snap);
    let mut arena = BddArena::new();
    let start = StartLocation::node_vrf("r1", DEFAULT_VRF);

    let reach = SymbolicReachabilityEngine::new(&ref_dp)
        .reachability(&mut arena, &start, BddId::TRUE)
        .expect("reachability");
    let witnesses = reach.witnesses(&arena);

    for expected in [
        FlowDisposition::Accepted,
        FlowDisposition::DeliveredToSubnet,
        FlowDisposition::ExitsNetwork,
        FlowDisposition::DeniedIn,
        FlowDisposition::DeniedOut,
        FlowDisposition::NoRoute,
        FlowDisposition::NullRouted,
        FlowDisposition::NeighborUnreachable,
        FlowDisposition::Loop,
    ] {
        assert!(witnesses.contains_key(&expected), "missing {expected:?}");
    }

    for (expected_disp, witness_flow) in &witnesses {
        let concrete_traces = ref_dp.traceroute(&start, *witness_flow);
        assert!(
            concrete_traces
                .iter()
                .any(|t| t.disposition == *expected_disp),
            "witness {witness_flow:?} for {expected_disp:?} produced {concrete_traces:?}"
        );
    }
}

#[test]
fn two_snapshot_differential_reachability() {
    let ref_snap = build_rich_multi_router_snapshot();
    let ref_dp = Dataplane::from_snapshot(&ref_snap);

    let mut r2_cand = ref_snap.device("r2").expect("r2").clone();
    r2_cand.neutral.security_mut().ipv4_acls.insert(
        "BLOCK_TELNET".to_string(),
        IpAccessList {
            name: "BLOCK_TELNET".to_string(),
            lines: vec![
                AclLine {
                    name: Some("deny-https".to_string()),
                    sequence: Some(10),
                    action: AclAction::Deny,
                    protocol: IpProtocol::Tcp,
                    src_prefix: None,
                    dst_prefix: None,
                    src_ports: vec![],
                    dst_ports: vec![IrPortRange::single(443)],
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
                },
                AclLine {
                    name: Some("permit-all".to_string()),
                    sequence: Some(20),
                    action: AclAction::Permit,
                    protocol: IpProtocol::Any,
                    src_prefix: None,
                    dst_prefix: None,
                    src_ports: vec![],
                    dst_ports: vec![],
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
                },
            ],
        },
    );
    let cand_snap = ref_snap.with_device("r2", r2_cand);
    let cand_dp = Dataplane::from_snapshot(&cand_snap);

    let mut arena = BddArena::new();
    let start = StartLocation::node_vrf("r1", DEFAULT_VRF);
    let dst_r4 = HeaderSpace::encode_dst_ipv4_prefix(
        &mut arena,
        hier_config_dataplane::Ipv4Prefix::new(Ipv4Addr::new(10, 4, 4, 4), 32).expect("p"),
    )
    .expect("bdd");

    let no_diff = SymbolicReachabilityEngine::differential_reachability(
        &mut arena,
        &ref_dp,
        &ref_dp,
        &start,
        dst_r4,
        &[FlowDisposition::Accepted],
    )
    .expect("diff");
    assert!(!no_diff.has_differences());

    let diff = SymbolicReachabilityEngine::differential_reachability(
        &mut arena,
        &ref_dp,
        &cand_dp,
        &start,
        dst_r4,
        &[FlowDisposition::Accepted],
    )
    .expect("diff");
    assert!(diff.has_differences());
    let inc = diff
        .increased_witness(&arena)
        .expect("TCP/23 should be newly reachable");
    assert_eq!(inc.ip_protocol, 6);
    assert_eq!(inc.dst_port, 23);
    assert!(
        !ref_dp
            .traceroute(&start, inc)
            .iter()
            .any(|t| t.disposition == FlowDisposition::Accepted)
    );
    assert!(
        cand_dp
            .traceroute(&start, inc)
            .iter()
            .any(|t| t.disposition == FlowDisposition::Accepted)
    );
    assert_eq!(diff.decreased_witness(&arena), None);
    let denied_in_diff = diff
        .per_disposition_diffs
        .get(&FlowDisposition::DeniedIn)
        .expect("DeniedIn changed");
    let newly_denied = HeaderSpace::sat_flow(&arena, denied_in_diff.gained).expect("TCP/443");
    assert_eq!(newly_denied.dst_port, 443);
}

#[test]
fn host_endpoint_acls_and_ipv6_egress() {
    let mut r1 = NeutralConfig::new();
    r1.interfaces.insert(
        "Gi0/0".to_string(),
        make_iface("Gi0/0", &["10.10.0.1/24"], &["2001:db8:10::1/64"]),
    );

    let mut host = HostEndpoint::new("h1", "eth0")
        .with_ipv4(v4_prefix("10.10.0.2/24"))
        .with_ipv6(v6_prefix("2001:db8:10::2/64"))
        .with_gateway_ipv4(Ipv4Addr::new(10, 10, 0, 1))
        .with_gateway_ipv6("2001:db8:10::1".parse().expect("v6"));
    host.ingress_ipv4_acl = Some(IpAccessList {
        name: "HOST_IN".to_string(),
        lines: vec![AclLine {
            name: None,
            sequence: Some(10),
            action: AclAction::Permit,
            protocol: IpProtocol::Tcp,
            src_prefix: None,
            dst_prefix: None,
            src_ports: vec![],
            dst_ports: vec![IrPortRange::single(22)],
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
        }],
    });
    host.ingress_ipv6_acl = Some(Ipv6AccessList {
        name: "HOST_IN_V6".to_string(),
        lines: vec![Ipv6AclLine {
            name: None,
            sequence: Some(10),
            action: AclAction::Permit,
            protocol: IpProtocol::Tcp,
            src_prefix: None,
            dst_prefix: None,
            src_ports: vec![],
            dst_ports: vec![IrPortRange::single(443)],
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
        }],
    });

    let snap = NetworkSnapshot::new()
        .with_device("r1", device_with_config(r1))
        .with_host(host);
    let dp = Dataplane::from_snapshot(&snap);
    let start = StartLocation::node_vrf("r1", DEFAULT_VRF);

    let v4_ok = make_v4_flow(
        Ipv4Addr::new(10, 10, 0, 1),
        Ipv4Addr::new(10, 10, 0, 2),
        6,
        40000,
        22,
    );
    let v4_deny = make_v4_flow(
        Ipv4Addr::new(10, 10, 0, 1),
        Ipv4Addr::new(10, 10, 0, 2),
        6,
        40000,
        80,
    );
    let src6 = "2001:db8:10::1".parse().expect("v6");
    let dst6 = "2001:db8:10::2".parse().expect("v6");
    let v6_ok = make_v6_flow(src6, dst6, 6, 40000, 443);
    let v6_deny = make_v6_flow(src6, dst6, 6, 40000, 80);

    assert_eq!(
        dp.traceroute(&start, v4_ok)[0].disposition,
        FlowDisposition::Accepted
    );
    assert_eq!(
        dp.traceroute(&start, v4_deny)[0].disposition,
        FlowDisposition::DeniedIn
    );
    assert_eq!(
        dp.traceroute(&start, v6_ok)[0].disposition,
        FlowDisposition::Accepted
    );
    assert_eq!(
        dp.traceroute(&start, v6_deny)[0].disposition,
        FlowDisposition::DeniedIn
    );

    let mut arena = BddArena::new();
    let reach = SymbolicReachabilityEngine::new(&dp)
        .reachability(&mut arena, &start, BddId::TRUE)
        .expect("reach");
    for (disp, witness) in reach.witnesses(&arena) {
        let concrete = dp.traceroute(&start, witness);
        assert!(concrete.iter().any(|t| t.disposition == disp));
    }
}

fn arb_interesting_v4_dst() -> impl Strategy<Value = Ipv4Addr> {
    prop_oneof![
        Just(Ipv4Addr::new(10, 4, 4, 4)),
        Just(Ipv4Addr::new(10, 40, 0, 10)),
        Just(Ipv4Addr::new(10, 40, 0, 99)),
        Just(Ipv4Addr::new(192, 0, 2, 42)),
        Just(Ipv4Addr::new(198, 51, 100, 7)),
        Just(Ipv4Addr::new(203, 0, 113, 9)),
        Just(Ipv4Addr::new(172, 16, 99, 1)),
        Just(Ipv4Addr::new(10, 0, 12, 1)),
        any::<u32>().prop_map(Ipv4Addr::from_bits),
    ]
}

fn arb_interesting_port() -> impl Strategy<Value = u16> {
    prop_oneof![Just(22u16), Just(23), Just(80), Just(443), any::<u16>(),]
}

fn arb_interesting_proto() -> impl Strategy<Value = u8> {
    prop_oneof![Just(1u8), Just(6), Just(17), any::<u8>(),]
}

proptest! {
    #[test]
    fn prop_symbolic_and_concrete_traceroute_agree_on_every_flow(
        src_bits in any::<u32>(),
        dst_ip in arb_interesting_v4_dst(),
        ip_protocol in arb_interesting_proto(),
        src_port in arb_interesting_port(),
        dst_port in arb_interesting_port(),
        icmp_type in any::<u8>(),
        icmp_code in any::<u8>(),
        tcp_flags_bits in any::<u8>(),
    ) {
        let snapshot = build_rich_multi_router_snapshot();
        let dp = Dataplane::from_snapshot(&snapshot);
        let start = StartLocation::node_vrf("r1", DEFAULT_VRF);

        let mut arena = BddArena::new();
        let ipv4_only = HeaderSpace::encode_ipv4_only(&mut arena).expect("v4");
        let reach = SymbolicReachabilityEngine::new(&dp)
            .reachability(&mut arena, &start, ipv4_only)
            .expect("reach");

        let flow = Flow {
            src_ip: IpAddr::V4(Ipv4Addr::from_bits(src_bits)),
            dst_ip: IpAddr::V4(dst_ip),
            ip_protocol,
            src_port,
            dst_port,
            icmp_type,
            icmp_code,
            tcp_flags: TcpFlags::from_bits(tcp_flags_bits),
        };

        let concrete_disps: BTreeSet<FlowDisposition> = dp
            .traceroute(&start, flow)
            .into_iter()
            .map(|t| t.disposition)
            .collect();

        let symbolic_disps: BTreeSet<FlowDisposition> = reach
            .dispositions()
            .iter()
            .filter(|&(_, &bdd)| HeaderSpace::eval_flow(&arena, bdd, flow))
            .map(|(&disp, _)| disp)
            .collect();

        prop_assert_eq!(concrete_disps, symbolic_disps);
    }

    #[test]
    fn prop_every_symbolic_witness_reproduces_exact_disposition(
        dst_prefix_octets in (0u8..=255, 0u8..=255),
        prefix_len in 0u8..=16,
        proto_opt in proptest::option::of(arb_interesting_proto()),
        dport_opt in proptest::option::of(arb_interesting_port()),
    ) {
        let snapshot = build_rich_multi_router_snapshot();
        let dp = Dataplane::from_snapshot(&snapshot);
        let start = StartLocation::node_vrf("r1", DEFAULT_VRF);

        let mut arena = BddArena::new();
        let prefix = hier_config_dataplane::Ipv4Prefix::new(
            Ipv4Addr::new(dst_prefix_octets.0, dst_prefix_octets.1, 0, 0),
            prefix_len,
        )
        .expect("prefix");
        let mut constraint = HeaderSpace::encode_dst_ipv4_prefix(&mut arena, prefix).expect("dst");
        if let Some(proto) = proto_opt {
            let p_bdd = HeaderSpace::encode_ip_protocol(&mut arena, proto).expect("proto");
            constraint = arena.and(constraint, p_bdd).expect("and");
        }
        if let Some(dport) = dport_opt {
            let dp_bdd = HeaderSpace::encode_dst_port_range(
                &mut arena,
                hier_config_dataplane::PortRange::single(dport),
            )
            .expect("dport");
            constraint = arena.and(constraint, dp_bdd).expect("and");
        }

        let reach = SymbolicReachabilityEngine::new(&dp)
            .reachability(&mut arena, &start, constraint)
            .expect("reach");

        for (disp, witness) in reach.witnesses(&arena) {
            prop_assert!(HeaderSpace::eval_flow(&arena, constraint, witness));
            let traces = dp.traceroute(&start, witness);
            prop_assert!(
                traces.iter().any(|t| t.disposition == disp),
                "witness {:?} expected {:?}, got {:?}",
                witness,
                disp,
                traces
            );
        }
    }
}
