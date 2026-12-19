//! Integration tests for VIP / Pool load balancing: multi-backend fan-out,
//! `TrackEvaluator` health pruning, SNAT automap/pool, source-filter ACLs,
//! symbolic BDD equivalence, and F5/A10/`HAProxy` codec end-to-end parsing.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};

use hier_config_codecs::{
    LbVendor, emit_lb_config, parse_a10_slb, parse_f5_bigip_lb, parse_haproxy_lb, parse_lb_config,
};
use hier_config_dataplane::{
    BddArena, Dataplane, Flow, FlowDisposition, HeaderSpace, StartLocation,
    SymbolicReachabilityEngine, TcpFlags, Trace, TraceHopStep, TracerouteEngine, TrackEvaluator,
};
use hier_config_ir::{
    AclAction, AclLine, IpAccessList, IpProtocol, LbAlgorithm, LoadBalancerPool, NeutralConfig,
    PoolMember, PortRange as IrPortRange, SnatMode, TrackKind, TrackObject, VirtualServer,
};
use hier_config_topology::{HostEndpoint, NetworkSnapshot};

use crate::common::{
    bdd_and_all, bdd_dst_port, bdd_dst_v4, bdd_proto, bdd_src_v4, empty_acl_line, flow_with,
    from_model, hs_v6, insert_acl, ip4 as v4, model_with_ifaces, v4_pfx, v6_addr, v6_pfx,
};

const fn tcp_flow(src: Ipv4Addr, dst: Ipv4Addr, dst_port: u16) -> Flow {
    flow_with(
        IpAddr::V4(src),
        IpAddr::V4(dst),
        6,
        49152,
        dst_port,
        TcpFlags::NONE,
    )
}

fn allow_lb_snat_acl() -> IpAccessList {
    IpAccessList {
        name: "ALLOW_LB_SNAT".to_string(),
        lines: vec![AclLine {
            sequence: Some(10),
            protocol: IpProtocol::Tcp,
            src_prefix: Some(v4_pfx("198.51.100.1/32")),
            dst_ports: vec![IrPortRange::single(8080)],
            ..empty_acl_line(AclAction::Permit)
        }],
    }
}

fn make_backend_hosts(backend_ingress_acl: Option<IpAccessList>) -> (HostEndpoint, HostEndpoint) {
    let make = |name, cidr, acl| {
        let mut h = HostEndpoint::new(name, "eth0")
            .with_ipv4(v4_pfx(cidr))
            .with_gateway_ipv4(Ipv4Addr::new(198, 51, 100, 1));
        h.ingress_ipv4_acl = acl;
        h
    };
    (
        make("srv1", "198.51.100.11/24", backend_ingress_acl.clone()),
        make("srv2", "198.51.100.12/24", backend_ingress_acl),
    )
}

fn build_lb_topology(
    snat: SnatMode,
    source_filter_acl: Option<&str>,
    backend_ingress_acl: Option<IpAccessList>,
) -> NetworkSnapshot {
    let mut lb = model_with_ifaces(
        "lb1",
        &[
            ("Ethernet1", "203.0.113.1/24"),
            ("Ethernet2", "198.51.100.1/24"),
        ],
    );

    for (id, ip) in [(10u32, v4(198, 51, 100, 11)), (20, v4(198, 51, 100, 12))] {
        lb.routing.track_objects.insert(
            id,
            TrackObject {
                id,
                kind: TrackKind::IpSlaReachability {
                    sla_id: id,
                    target: Some(ip),
                },
                default_up: true,
            },
        );
    }

    if let Some(acl_name) = source_filter_acl {
        insert_acl(
            &mut lb,
            acl_name,
            vec![AclLine {
                sequence: Some(10),
                protocol: IpProtocol::Tcp,
                src_prefix: Some(v4_pfx("192.0.2.0/25")),
                ..empty_acl_line(AclAction::Permit)
            }],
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

    let (srv1, srv2) = make_backend_hosts(backend_ingress_acl);
    NetworkSnapshot::new()
        .with_device("lb1", from_model(lb))
        .with_host(srv1)
        .with_host(srv2)
}

fn assert_all_accepted_with_snat(traces: &[Trace], expected_snat: IpAddr) {
    assert_eq!(traces.len(), 2);
    for trace in traces {
        assert_eq!(trace.disposition, FlowDisposition::Accepted);
        let saw_snat = trace.hops.iter().any(|h| {
            h.steps.iter().any(|s| {
                matches!(
                    s,
                    TraceHopStep::LoadBalanced { snat_ip: Some(ip), .. } if *ip == expected_snat
                )
            })
        });
        assert!(saw_snat, "expected snat_ip {expected_snat} in trace");
    }
}

#[test]
fn multi_backend_vip_fan_out_and_dnat() {
    let dp = Dataplane::from_snapshot(&build_lb_topology(SnatMode::None, None, None));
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
    let dp_one_down = Dataplane::from_snapshot_with_tracks(
        &snapshot,
        &TrackEvaluator::new().with_override(20, false),
    );
    let traces = TracerouteEngine::new(&dp_one_down).trace(&start, flow);
    assert_eq!(traces.len(), 1);
    assert_eq!(traces[0].disposition, FlowDisposition::Accepted);
    assert_eq!(traces[0].hops.last().expect("hop").node, "srv1");

    // Mark both tracks down -> zero healthy members -> NoRoute drop.
    let dp_all_down = Dataplane::from_snapshot_with_tracks(
        &snapshot,
        &TrackEvaluator::new()
            .with_override(10, false)
            .with_override(20, false),
    );
    let traces_down = TracerouteEngine::new(&dp_all_down).trace(&start, flow);
    assert_eq!(traces_down.len(), 1);
    assert_eq!(traces_down[0].disposition, FlowDisposition::NoRoute);
}

#[test]
fn snat_automap_and_snat_pool_rewrite_source_ip() {
    let backend_acl = allow_lb_snat_acl();
    let start = StartLocation::interface("lb1", "Ethernet1");
    let flow = tcp_flow(
        Ipv4Addr::new(192, 0, 2, 42),
        Ipv4Addr::new(203, 0, 113, 10),
        443,
    );

    // Without SNAT, backend ACL denies the client IP 192.0.2.42.
    let dp_no_snat = Dataplane::from_snapshot(&build_lb_topology(
        SnatMode::None,
        None,
        Some(backend_acl.clone()),
    ));
    let traces_no_snat = TracerouteEngine::new(&dp_no_snat).trace(&start, flow);
    assert_eq!(traces_no_snat.len(), 2);
    assert!(
        traces_no_snat
            .iter()
            .all(|t| t.disposition == FlowDisposition::DeniedIn)
    );

    // With SNAT Automap, source IP becomes Ethernet2's IP (198.51.100.1) -> Accepted!
    let dp_automap = Dataplane::from_snapshot(&build_lb_topology(
        SnatMode::Automap,
        None,
        Some(backend_acl),
    ));
    assert_all_accepted_with_snat(
        &TracerouteEngine::new(&dp_automap).trace(&start, flow),
        v4(198, 51, 100, 1),
    );

    // With SnatMode::Pool(198.51.100.250), verify snat_ip is recorded.
    let pool_snat_ip = v4(198, 51, 100, 250);
    let dp_pool =
        Dataplane::from_snapshot(&build_lb_topology(SnatMode::Pool(pool_snat_ip), None, None));
    assert_all_accepted_with_snat(
        &TracerouteEngine::new(&dp_pool).trace(&start, flow),
        pool_snat_ip,
    );
}

#[test]
fn symbolic_bdd_equivalence_and_differential_failover() {
    let snapshot = build_lb_topology(
        SnatMode::Automap,
        Some("VIP_SRC_ACL"),
        Some(allow_lb_snat_acl()),
    );
    let dp_healthy = Dataplane::from_snapshot(&snapshot);
    let start = StartLocation::interface("lb1", "Ethernet1");

    let mut arena = BddArena::new();
    let parts = [
        bdd_dst_v4(&mut arena, "203.0.113.10/32"),
        bdd_proto(&mut arena, 6),
        bdd_dst_port(&mut arena, 443),
        bdd_src_v4(&mut arena, "192.0.2.0/24"),
    ];
    let constraint = bdd_and_all(&mut arena, &parts);

    let sym_res = SymbolicReachabilityEngine::new(&dp_healthy)
        .reachability(&mut arena, &start, constraint)
        .expect("reachability");

    // 192.0.2.0/25 should be Accepted; 192.0.2.128/25 should be DeniedIn by source_filter_acl.
    assert!(!sym_res.bdd_for(FlowDisposition::Accepted).is_false());
    assert!(!sym_res.bdd_for(FlowDisposition::DeniedIn).is_false());

    for (disp, witness) in sym_res.witnesses(&arena) {
        let traces = TracerouteEngine::new(&dp_healthy).trace(&start, witness);
        assert!(
            traces.iter().any(|t| t.disposition == disp),
            "witness {witness:?} did not reproduce disposition {disp:?}; traces={traces:?}"
        );
    }

    // Differential reachability: fail both backend tracks and verify decreased_reachability.
    let dp_down = Dataplane::from_snapshot_with_tracks(
        &snapshot,
        &TrackEvaluator::new()
            .with_override(10, false)
            .with_override(20, false),
    );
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
    assert!(
        TracerouteEngine::new(&dp_healthy)
            .trace(&start, lost_flow)
            .iter()
            .any(|t| t.disposition == FlowDisposition::Accepted)
    );
    assert!(
        TracerouteEngine::new(&dp_down)
            .trace(&start, lost_flow)
            .iter()
            .all(|t| t.disposition == FlowDisposition::NoRoute)
    );
}

fn assert_vendor_lb_end_to_end(vendor: LbVendor, text: &str) {
    let mut lb = model_with_ifaces(
        "lb1",
        &[
            ("Ethernet1", "203.0.113.1/24"),
            ("Ethernet2", "198.51.100.1/24"),
        ],
    );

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

    let (srv1, srv2) = make_backend_hosts(None);
    let snap = NetworkSnapshot::new()
        .with_device("lb1", from_model(lb))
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
    let mut lb = model_with_ifaces(
        "lb6",
        &[
            ("Ethernet1", "2001:db8:1::1/64"),
            ("Ethernet2", "2001:db8:2::1/64"),
        ],
    );

    let srv6_ip = IpAddr::V6(v6_addr("2001:db8:2::11"));
    let unroutable_ip = IpAddr::V6(v6_addr("2001:db8:99::99"));
    let vip6 = IpAddr::V6(v6_addr("2001:db8:1::10"));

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
    srv6.ipv6_addresses.push(v6_pfx("2001:db8:2::11/64"));

    let snap = NetworkSnapshot::new()
        .with_device("lb6", from_model(lb))
        .with_host(srv6);
    let dp = Dataplane::from_snapshot(&snap);
    let start = StartLocation::interface("lb6", "Ethernet1");

    let flow6 = flow_with(
        IpAddr::V6(v6_addr("2001:db8:1::50")),
        vip6,
        6,
        50000,
        443,
        TcpFlags::NONE,
    );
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

    let mut arena = BddArena::new();
    let dst_bdd =
        HeaderSpace::encode_dst_ipv6_prefix(&mut arena, hs_v6("2001:db8:1::10/128")).expect("dst");
    let sym = SymbolicReachabilityEngine::new(&dp)
        .reachability(&mut arena, &start, dst_bdd)
        .expect("sym");
    assert!(!sym.bdd_for(FlowDisposition::Accepted).is_false());
    assert!(!sym.bdd_for(FlowDisposition::NoRoute).is_false());
}
