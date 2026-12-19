//! Integration tests for VIP / Pool load balancing: multi-backend fan-out,
//! `TrackEvaluator` health pruning, SNAT automap/pool, source-filter ACLs,
//! symbolic BDD equivalence, and F5/A10/`HAProxy` codec end-to-end parsing.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};

use hier_config_codecs::{
    LbVendor, emit_lb_config, parse_a10_slb, parse_f5_bigip_lb, parse_haproxy_lb, parse_lb_config,
};
use hier_config_dataplane::{
    BddArena, Dataplane, Flow, FlowDisposition, HeaderSpace, Ipv4Prefix as HsIpv4Prefix, PortRange,
    StartLocation, SymbolicReachabilityEngine, TcpFlags, TraceHopStep, TracerouteEngine,
    TrackEvaluator,
};
use hier_config_ir::{
    AclAction, AclLine, IpAccessList, IpProtocol, Ipv4Prefix, LbAlgorithm, LoadBalancerPool,
    NeutralConfig, NeutralDeviceConfig, NeutralInterface, PoolMember, PortRange as IrPortRange,
    SnatMode, TrackKind, TrackObject, VirtualServer,
};
use hier_config_topology::{HostEndpoint, NetworkSnapshot};

const fn v4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(a, b, c, d))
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
        tcp_flags: TcpFlags::NONE,
    }
}

fn build_lb_topology(
    snat: SnatMode,
    source_filter_acl: Option<&str>,
    backend_ingress_acl: Option<IpAccessList>,
) -> NetworkSnapshot {
    let mut lb = NeutralConfig::new();
    lb.system.hostname = Some("lb1".to_string());

    let mut ext = NeutralInterface::new("Ethernet1");
    ext.l3_mut()
        .ipv4_addresses
        .push(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 1), 24).expect("prefix"));
    lb.interfaces.insert(ext.name.clone(), ext);

    let mut int = NeutralInterface::new("Ethernet2");
    int.l3_mut()
        .ipv4_addresses
        .push(Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 1), 24).expect("prefix"));
    lb.interfaces.insert(int.name.clone(), int);

    lb.routing.track_objects.insert(
        10,
        TrackObject {
            id: 10,
            kind: TrackKind::IpSlaReachability {
                sla_id: 10,
                target: Some(v4(198, 51, 100, 11)),
            },
            default_up: true,
        },
    );
    lb.routing.track_objects.insert(
        20,
        TrackObject {
            id: 20,
            kind: TrackKind::IpSlaReachability {
                sla_id: 20,
                target: Some(v4(198, 51, 100, 12)),
            },
            default_up: true,
        },
    );

    if let Some(acl_name) = source_filter_acl {
        let allow_line = AclLine {
            name: None,
            sequence: Some(10),
            action: AclAction::Permit,
            protocol: IpProtocol::Tcp,
            src_prefix: Some(Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 25).expect("prefix")),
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
        };
        lb.security_mut().ipv4_acls.insert(
            acl_name.to_string(),
            IpAccessList {
                name: acl_name.to_string(),
                lines: vec![allow_line],
            },
        );
    }

    let mut pool = LoadBalancerPool::new("web-pool");
    pool.algorithm = LbAlgorithm::RoundRobin;
    pool.health_monitor = Some("http".to_string());
    pool.members.push(
        PoolMember::new(v4(198, 51, 100, 11), 8080)
            .with_weight(2)
            .with_track_id(10),
    );
    pool.members
        .push(PoolMember::new(v4(198, 51, 100, 12), 8080).with_track_id(20));
    lb.services_mut().lb_pools.insert(pool.name.clone(), pool);

    let mut vs = VirtualServer::new("web-vip", v4(203, 0, 113, 10), "web-pool");
    vs.vip_port = Some(443);
    vs.protocol = Some(6);
    vs.snat = snat;
    vs.source_filter_acl = source_filter_acl.map(str::to_string);
    lb.services_mut()
        .virtual_servers
        .insert(vs.name.clone(), vs);

    let mut srv1 = HostEndpoint::new("srv1", "eth0");
    srv1.ipv4_addresses
        .push(Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 11), 24).expect("prefix"));
    srv1.gateway_ipv4 = Some(Ipv4Addr::new(198, 51, 100, 1));
    srv1.ingress_ipv4_acl.clone_from(&backend_ingress_acl);

    let mut srv2 = HostEndpoint::new("srv2", "eth0");
    srv2.ipv4_addresses
        .push(Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 12), 24).expect("prefix"));
    srv2.gateway_ipv4 = Some(Ipv4Addr::new(198, 51, 100, 1));
    srv2.ingress_ipv4_acl = backend_ingress_acl;

    NetworkSnapshot::new()
        .with_device("lb1", NeutralDeviceConfig::from_model(lb))
        .with_host(srv1)
        .with_host(srv2)
}

#[test]
fn multi_backend_vip_fan_out_and_dnat() {
    let snapshot = build_lb_topology(SnatMode::None, None, None);
    let dp = Dataplane::from_snapshot(&snapshot);
    let start = StartLocation::interface("lb1", "Ethernet1");
    let flow = tcp_flow(
        Ipv4Addr::new(192, 0, 2, 10),
        Ipv4Addr::new(203, 0, 113, 10),
        443,
    );

    let traces = TracerouteEngine::new(&dp).trace(&start, flow);
    assert_eq!(traces.len(), 2, "expected 2 fan-out branches");
    assert!(
        traces
            .iter()
            .all(|t| t.disposition == FlowDisposition::Accepted)
    );

    let mut reached_members = BTreeSet::new();
    let mut final_nodes = BTreeSet::new();
    for trace in &traces {
        for hop in &trace.hops {
            for step in &hop.steps {
                if let TraceHopStep::LoadBalanced {
                    virtual_server,
                    pool,
                    vip,
                    member_ip,
                    member_port,
                    snat_ip,
                } = step
                {
                    assert_eq!(virtual_server, "web-vip");
                    assert_eq!(pool, "web-pool");
                    assert_eq!(*vip, v4(203, 0, 113, 10));
                    assert_eq!(*member_port, 8080);
                    assert_eq!(*snat_ip, None);
                    reached_members.insert(*member_ip);
                }
            }
        }
        final_nodes.insert(trace.hops.last().expect("final hop").node.clone());
    }

    assert_eq!(
        reached_members,
        BTreeSet::from([v4(198, 51, 100, 11), v4(198, 51, 100, 12)])
    );
    assert_eq!(
        final_nodes,
        BTreeSet::from(["srv1".to_string(), "srv2".to_string()])
    );
}

#[test]
fn unhealthy_member_pruning_via_track_evaluator() {
    let snapshot = build_lb_topology(SnatMode::None, None, None);
    let start = StartLocation::interface("lb1", "Ethernet1");
    let flow = tcp_flow(
        Ipv4Addr::new(192, 0, 2, 10),
        Ipv4Addr::new(203, 0, 113, 10),
        443,
    );

    // Mark track 20 (srv2) down -> only srv1 should be reached.
    let tracks_one_down = TrackEvaluator::new().with_override(20, false);
    let dp_one_down = Dataplane::from_snapshot_with_tracks(&snapshot, &tracks_one_down);
    let traces = TracerouteEngine::new(&dp_one_down).trace(&start, flow);
    assert_eq!(traces.len(), 1);
    assert_eq!(traces[0].disposition, FlowDisposition::Accepted);
    assert_eq!(traces[0].hops.last().expect("hop").node, "srv1");

    // Mark both tracks down -> zero healthy members -> NoRoute drop.
    let tracks_all_down = TrackEvaluator::new()
        .with_override(10, false)
        .with_override(20, false);
    let dp_all_down = Dataplane::from_snapshot_with_tracks(&snapshot, &tracks_all_down);
    let traces_down = TracerouteEngine::new(&dp_all_down).trace(&start, flow);
    assert_eq!(traces_down.len(), 1);
    assert_eq!(traces_down[0].disposition, FlowDisposition::NoRoute);
}

#[test]
fn snat_automap_and_snat_pool_rewrite_source_ip() {
    // Backend ingress ACL ONLY permits traffic sourced from LB's egress IP 198.51.100.1 on port 8080.
    let backend_acl = IpAccessList {
        name: "ALLOW_LB_SNAT".to_string(),
        lines: vec![AclLine {
            name: None,
            sequence: Some(10),
            action: AclAction::Permit,
            protocol: IpProtocol::Tcp,
            src_prefix: Some(Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 1), 32).expect("prefix")),
            dst_prefix: None,
            src_ports: Vec::new(),
            dst_ports: vec![IrPortRange::single(8080)],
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
    };

    let start = StartLocation::interface("lb1", "Ethernet1");
    let flow = tcp_flow(
        Ipv4Addr::new(192, 0, 2, 42),
        Ipv4Addr::new(203, 0, 113, 10),
        443,
    );

    // Without SNAT, backend ACL denies the client IP 192.0.2.42.
    let snap_no_snat = build_lb_topology(SnatMode::None, None, Some(backend_acl.clone()));
    let dp_no_snat = Dataplane::from_snapshot(&snap_no_snat);
    let traces_no_snat = TracerouteEngine::new(&dp_no_snat).trace(&start, flow);
    assert_eq!(traces_no_snat.len(), 2);
    assert!(
        traces_no_snat
            .iter()
            .all(|t| t.disposition == FlowDisposition::DeniedIn)
    );

    // With SNAT Automap, source IP becomes Ethernet2's IP (198.51.100.1) -> Accepted!
    let snap_automap = build_lb_topology(SnatMode::Automap, None, Some(backend_acl));
    let dp_automap = Dataplane::from_snapshot(&snap_automap);
    let traces_automap = TracerouteEngine::new(&dp_automap).trace(&start, flow);
    assert_eq!(traces_automap.len(), 2);
    for trace in &traces_automap {
        assert_eq!(trace.disposition, FlowDisposition::Accepted);
        let saw_snat = trace.hops.iter().any(|h| {
            h.steps.iter().any(|s| {
                matches!(
                    s,
                    TraceHopStep::LoadBalanced {
                        snat_ip: Some(ip),
                        ..
                    } if *ip == v4(198, 51, 100, 1)
                )
            })
        });
        assert!(saw_snat, "expected automap snat_ip 198.51.100.1 in trace");
    }

    // With SnatMode::Pool(198.51.100.250), verify snat_ip is recorded.
    let pool_snat_ip = v4(198, 51, 100, 250);
    let snap_pool = build_lb_topology(SnatMode::Pool(pool_snat_ip), None, None);
    let dp_pool = Dataplane::from_snapshot(&snap_pool);
    let traces_pool = TracerouteEngine::new(&dp_pool).trace(&start, flow);
    assert_eq!(traces_pool.len(), 2);
    for trace in &traces_pool {
        assert_eq!(trace.disposition, FlowDisposition::Accepted);
        let saw_pool = trace.hops.iter().any(|h| {
            h.steps.iter().any(|s| {
                matches!(
                    s,
                    TraceHopStep::LoadBalanced {
                        snat_ip: Some(ip),
                        ..
                    } if *ip == pool_snat_ip
                )
            })
        });
        assert!(saw_pool, "expected pool snat_ip in trace");
    }
}

#[test]
fn symbolic_bdd_equivalence_and_differential_failover() {
    let backend_acl = IpAccessList {
        name: "ALLOW_LB_SNAT".to_string(),
        lines: vec![AclLine {
            name: None,
            sequence: Some(10),
            action: AclAction::Permit,
            protocol: IpProtocol::Tcp,
            src_prefix: Some(Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 1), 32).expect("prefix")),
            dst_prefix: None,
            src_ports: Vec::new(),
            dst_ports: vec![IrPortRange::single(8080)],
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
    };

    let snapshot = build_lb_topology(SnatMode::Automap, Some("VIP_SRC_ACL"), Some(backend_acl));
    let dp_healthy = Dataplane::from_snapshot(&snapshot);
    let start = StartLocation::interface("lb1", "Ethernet1");

    let mut arena = BddArena::new();
    let dst_vip = HeaderSpace::encode_dst_ipv4_prefix(
        &mut arena,
        HsIpv4Prefix::new(Ipv4Addr::new(203, 0, 113, 10), 32).expect("prefix"),
    )
    .expect("dst");
    let tcp = HeaderSpace::encode_ip_protocol(&mut arena, 6).expect("tcp");
    let port_443 =
        HeaderSpace::encode_dst_port_range(&mut arena, PortRange::single(443)).expect("port");
    let src_net = HeaderSpace::encode_src_ipv4_prefix(
        &mut arena,
        HsIpv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24).expect("prefix"),
    )
    .expect("src");
    let constraint = arena.and(dst_vip, tcp).expect("and");
    let constraint = arena.and(constraint, port_443).expect("and");
    let constraint = arena.and(constraint, src_net).expect("and");

    let sym_res = SymbolicReachabilityEngine::new(&dp_healthy)
        .reachability(&mut arena, &start, constraint)
        .expect("reachability");

    // 192.0.2.0/25 should be Accepted; 192.0.2.128/25 should be DeniedIn by source_filter_acl.
    assert!(!sym_res.bdd_for(FlowDisposition::Accepted).is_false());
    assert!(!sym_res.bdd_for(FlowDisposition::DeniedIn).is_false());

    // Every concrete witness extracted from the symbolic result must match TracerouteEngine.
    for (disp, witness) in sym_res.witnesses(&arena) {
        let traces = TracerouteEngine::new(&dp_healthy).trace(&start, witness);
        assert!(
            traces.iter().any(|t| t.disposition == disp),
            "witness {witness:?} did not reproduce disposition {disp:?}; traces={traces:?}"
        );
    }

    // Differential reachability: fail both backend tracks and verify decreased_reachability.
    let tracks_down = TrackEvaluator::new()
        .with_override(10, false)
        .with_override(20, false);
    let dp_down = Dataplane::from_snapshot_with_tracks(&snapshot, &tracks_down);
    let diff = SymbolicReachabilityEngine::differential_reachability(
        &mut arena,
        &dp_healthy,
        &dp_down,
        &start,
        constraint,
        &[FlowDisposition::Accepted],
    )
    .expect("diff");
    assert!(diff.increased_reachability.is_false());
    assert!(!diff.decreased_reachability.is_false());
    let lost_flow = diff.decreased_witness(&arena).expect("lost flow witness");
    let healthy_traces = TracerouteEngine::new(&dp_healthy).trace(&start, lost_flow);
    let down_traces = TracerouteEngine::new(&dp_down).trace(&start, lost_flow);
    assert!(
        healthy_traces
            .iter()
            .any(|t| t.disposition == FlowDisposition::Accepted)
    );
    assert!(
        down_traces
            .iter()
            .all(|t| t.disposition == FlowDisposition::NoRoute)
    );
}

fn assert_vendor_lb_end_to_end(vendor: LbVendor, text: &str) {
    let mut lb = NeutralConfig::new();
    lb.system.hostname = Some("lb1".to_string());
    let mut ext = NeutralInterface::new("Ethernet1");
    ext.l3_mut()
        .ipv4_addresses
        .push(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 1), 24).expect("prefix"));
    lb.interfaces.insert(ext.name.clone(), ext);
    let mut int = NeutralInterface::new("Ethernet2");
    int.l3_mut()
        .ipv4_addresses
        .push(Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 1), 24).expect("prefix"));
    lb.interfaces.insert(int.name.clone(), int);

    parse_lb_config(vendor, text, &mut lb);
    let emitted = emit_lb_config(vendor, &lb);
    let mut reparsed = NeutralConfig::new();
    match vendor {
        LbVendor::F5Bigip => parse_f5_bigip_lb(&emitted, &mut reparsed),
        LbVendor::A10Acos => parse_a10_slb(&emitted, &mut reparsed),
        LbVendor::HaProxy => parse_haproxy_lb(&emitted, &mut reparsed),
    }
    assert_eq!(lb.lb_pools(), reparsed.lb_pools(), "vendor={vendor:?}");
    assert_eq!(
        lb.virtual_servers(),
        reparsed.virtual_servers(),
        "vendor={vendor:?}"
    );

    let mut srv1 = HostEndpoint::new("srv1", "eth0");
    srv1.ipv4_addresses
        .push(Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 11), 24).expect("prefix"));
    let mut srv2 = HostEndpoint::new("srv2", "eth0");
    srv2.ipv4_addresses
        .push(Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 12), 24).expect("prefix"));

    let snap = NetworkSnapshot::new()
        .with_device("lb1", NeutralDeviceConfig::from_model(lb))
        .with_host(srv1)
        .with_host(srv2);
    let dp = Dataplane::from_snapshot(&snap);
    let traces = TracerouteEngine::new(&dp).trace(
        &StartLocation::interface("lb1", "Ethernet1"),
        tcp_flow(
            Ipv4Addr::new(192, 0, 2, 5),
            Ipv4Addr::new(203, 0, 113, 10),
            443,
        ),
    );
    assert_eq!(traces.len(), 2, "vendor={vendor:?}");
    assert!(
        traces
            .iter()
            .all(|t| t.disposition == FlowDisposition::Accepted),
        "vendor={vendor:?}"
    );
}

#[test]
fn f5_a10_haproxy_codecs_end_to_end_dataplane() {
    let f5_text = "\
ltm pool web-pool {
    load-balancing-mode round-robin
    monitor http
    members {
        198.51.100.11:8080 {
            address 198.51.100.11
        }
        198.51.100.12:8080 {
            address 198.51.100.12
        }
    }
}
ltm virtual web-vip {
    destination 203.0.113.10:443
    ip-protocol tcp
    pool web-pool
    source-address-translation {
        type automap
    }
}
";
    let a10_text = "\
slb server srv1 198.51.100.11
slb server srv2 198.51.100.12
slb service-group web-pool tcp
    method round-robin
    health-check http
    member srv1 8080
    member srv2 8080
slb virtual-server web-vip 203.0.113.10
    port 443 tcp
        service-group web-pool
        source-nat auto
";
    let haproxy_text = "\
frontend web-vip
    bind 203.0.113.10:443
    mode tcp
    source automap
    default_backend web-pool

backend web-pool
    balance roundrobin
    option httpchk
    server srv1 198.51.100.11:8080 check
    server srv2 198.51.100.12:8080 check
";

    for (vendor, text) in [
        (LbVendor::F5Bigip, f5_text),
        (LbVendor::A10Acos, a10_text),
        (LbVendor::HaProxy, haproxy_text),
    ] {
        assert_vendor_lb_end_to_end(vendor, text);
    }
}

#[test]
fn ipv6_vip_automap_and_unroutable_member_edge_cases() {
    use hier_config_dataplane::Ipv6Prefix as HsIpv6Prefix;
    use hier_config_ir::Ipv6Prefix;
    use std::net::Ipv6Addr;

    let mut lb = NeutralConfig::new();
    lb.system.hostname = Some("lb6".to_string());

    let mut ext = NeutralInterface::new("Ethernet1");
    ext.l3_mut()
        .ipv6_addresses
        .push(Ipv6Prefix::new(Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 1), 64).expect("v6"));
    lb.interfaces.insert(ext.name.clone(), ext);

    let mut int = NeutralInterface::new("Ethernet2");
    int.l3_mut()
        .ipv6_addresses
        .push(Ipv6Prefix::new(Ipv6Addr::new(0x2001, 0xdb8, 2, 0, 0, 0, 0, 1), 64).expect("v6"));
    lb.interfaces.insert(int.name.clone(), int);

    let srv6_ip = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 2, 0, 0, 0, 0, 11));
    let unroutable_ip = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 99, 0, 0, 0, 0, 99));
    let vip6 = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 10));

    let mut pool = LoadBalancerPool::new("v6-pool");
    pool.members.push(PoolMember::new(srv6_ip, 0));
    pool.members.push(PoolMember::new(unroutable_ip, 8080));
    lb.services_mut().lb_pools.insert(pool.name.clone(), pool);

    let mut vs = VirtualServer::new("v6-vip", vip6, "v6-pool");
    vs.snat = SnatMode::Automap;
    lb.services_mut()
        .virtual_servers
        .insert(vs.name.clone(), vs);

    let mut disabled_vs = VirtualServer::new("disabled-vip", v4(203, 0, 113, 99), "missing-pool");
    disabled_vs.enabled = false;
    lb.services_mut()
        .virtual_servers
        .insert(disabled_vs.name.clone(), disabled_vs);

    let mut srv6 = HostEndpoint::new("srv6", "eth0");
    srv6.ipv6_addresses
        .push(Ipv6Prefix::new(Ipv6Addr::new(0x2001, 0xdb8, 2, 0, 0, 0, 0, 11), 64).expect("v6"));

    let snap = NetworkSnapshot::new()
        .with_device("lb6", NeutralDeviceConfig::from_model(lb))
        .with_host(srv6);
    let dp = Dataplane::from_snapshot(&snap);
    let start = StartLocation::interface("lb6", "Ethernet1");

    let flow6 = Flow {
        src_ip: IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 50)),
        dst_ip: vip6,
        ip_protocol: 6,
        src_port: 50000,
        dst_port: 443,
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags: TcpFlags::NONE,
    };

    let traces = TracerouteEngine::new(&dp).trace(&start, flow6);
    assert_eq!(traces.len(), 2);
    assert!(
        traces
            .iter()
            .any(|t| t.disposition == FlowDisposition::Accepted)
    );
    assert!(
        traces
            .iter()
            .any(|t| t.disposition == FlowDisposition::NoRoute)
    );

    // Symbolic IPv6 parity check
    let mut arena = BddArena::new();
    let dst_bdd = HeaderSpace::encode_dst_ipv6_prefix(
        &mut arena,
        HsIpv6Prefix::new(Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 10), 128).expect("v6"),
    )
    .expect("dst");
    let sym = SymbolicReachabilityEngine::new(&dp)
        .reachability(&mut arena, &start, dst_bdd)
        .expect("sym");
    assert!(!sym.bdd_for(FlowDisposition::Accepted).is_false());
    assert!(!sym.bdd_for(FlowDisposition::NoRoute).is_false());
}
