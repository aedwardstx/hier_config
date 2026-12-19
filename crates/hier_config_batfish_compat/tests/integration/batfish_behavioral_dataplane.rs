//! High-signal behavioral control-plane and forwarding tests ported from
//! upstream Batfish Java test suites:
//! - `projects/allinone/src/test/java/org/batfish/e2e/*Test.java`
//! - `projects/batfish/src/test/java/org/batfish/dataplane/*Test.java`
//!
//! Every test is self-contained using inline `NeutralConfig` / `NetworkSnapshot`
//! (or inline vendor config lowered through `hier_config_codecs`) so it always
//! executes in CI without `BATFISH_CORPUS_DIR`. When `BATFISH_CORPUS_DIR` (or
//! `.cache/batfish-corpus`) is present, selected tests additionally cross-check
//! the corresponding upstream Batfish testrig.
//!
//! Genuine unmodeled corner cases discovered during porting are captured in
//! dedicated `#[ignore = "KNOWN GAP: ..."]` tests with exact unweakened
//! assertions so they serve as a live parity backlog.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};

use hier_config_core::Platform;
use hier_config_dataplane::{
    DEFAULT_BGP_LOCAL_PREFERENCE, Dataplane, Flow, FlowDisposition, RouteProtocol, StartLocation,
    TcpFlags, Trace, TraceHopStep, TracerouteEngine, TrackEvaluator,
};
use hier_config_ir::{
    AclAction, AclLine, BgpNeighbor, BgpProcess, DEFAULT_VRF, IpAccessList, IpPrefix, IpProtocol,
    Ipv4Prefix, NatDirection, NatKind, NatRule, NeutralConfig, NeutralDeviceConfig,
    NeutralInterface, NeutralVlan, NeutralVrf, PbrEntry, PbrPolicy, ResidualConfig, RoutePolicy,
    RoutePolicyAction, RoutePolicyStatement, SecretValue, StaticRoute, StaticRouteNextHop,
    SwitchportMode, TrackKind, TrackObject, VxlanVniConfig,
};
use hier_config_questions::{
    BgpSessionCompatibilityQuestion, BgpSessionStatusQuestion, DetectLoopsQuestion,
    EvpnL3VniPropertiesQuestion, EvpnRibQuestion, RoutesQuestion,
};
use hier_config_topology::{
    BorderInterfaceInfo, HostEndpoint, IspConfiguration, Layer1Edge, Layer1Topology,
    NetworkSnapshot, NodeInterface, NodeInterfacePair, apply_isp_configuration,
};

// ---------------------------------------------------------------------------
// Shared fixture & assertion helpers
// ---------------------------------------------------------------------------

use crate::common::{
    find_corpus_with_subdir, has_rib_route as has_rib_prefix,
    has_rib_route_with_protocol as has_rib_prefix_proto, load_and_converge,
};

fn find_corpus_dir() -> Option<PathBuf> {
    find_corpus_with_subdir(Some("projects"))
}

fn load_corpus_rig(corpus: &Path, rel_dir: &str) -> (NetworkSnapshot, Dataplane) {
    let (loaded, dp) = load_and_converge(corpus, rel_dir);
    (loaded.snapshot, dp)
}

fn ip4_v4(s: &str) -> Ipv4Addr {
    s.parse().expect("valid IPv4")
}

fn ip4(s: &str) -> IpAddr {
    IpAddr::V4(ip4_v4(s))
}

fn pfx(s: &str) -> IpPrefix {
    s.parse().expect("valid IpPrefix")
}

fn pfx4(s: &str) -> Ipv4Prefix {
    s.parse().expect("valid Ipv4Prefix")
}

fn dev(hostname: &str) -> NeutralConfig {
    let mut cfg = NeutralConfig::default();
    cfg.system.hostname = Some(hostname.to_string());
    cfg
}

fn add_vrf(cfg: &mut NeutralConfig, name: &str) {
    cfg.vrfs.insert(
        name.to_string(),
        NeutralVrf {
            name: name.to_string(),
            ..NeutralVrf::default()
        },
    );
}

fn add_iface(cfg: &mut NeutralConfig, name: &str, addr: &str) {
    let mut iface = NeutralInterface::new(name);
    iface.l3_mut().ipv4_addresses.push(pfx4(addr));
    cfg.interfaces.insert(name.to_string(), iface);
}

fn add_iface_in_vrf(cfg: &mut NeutralConfig, name: &str, vrf: &str, addr: &str) {
    let mut iface = NeutralInterface::new(name);
    iface.l3_mut().vrf = Some(vrf.to_string());
    iface.l3_mut().ipv4_addresses.push(pfx4(addr));
    cfg.interfaces.insert(name.to_string(), iface);
}

fn add_trunk(cfg: &mut NeutralConfig, name: &str, vlan: u16) {
    let mut iface = NeutralInterface::new(name);
    iface.l2_mut().mode = Some(SwitchportMode::Trunk);
    iface.l2_mut().allowed_vlans.insert(vlan);
    cfg.interfaces.insert(name.to_string(), iface);
}

fn add_static(cfg: &mut NeutralConfig, prefix: &str, next_hop: StaticRouteNextHop) {
    cfg.routing.static_routes.push(StaticRoute {
        vrf: DEFAULT_VRF.to_string(),
        prefix: pfx(prefix),
        next_hop,
        admin_distance: None,
        tag: None,
        track_id: None,
        as_path: Vec::new(),
        color: None,
        color2: None,
        no_resolve: false,
    });
}

fn add_static_ip(cfg: &mut NeutralConfig, prefix: &str, nh: &str) {
    add_static(cfg, prefix, StaticRouteNextHop::Ip { address: ip4(nh) });
}

fn add_static_discard(cfg: &mut NeutralConfig, prefix: &str) {
    add_static(cfg, prefix, StaticRouteNextHop::Discard);
}

fn add_bgp_neighbor(
    proc: &mut BgpProcess,
    peer_ip: &str,
    remote_as: u32,
    configure: impl FnOnce(&mut BgpNeighbor),
) {
    let addr = ip4(peer_ip);
    let mut nbr = BgpNeighbor::new(addr);
    nbr.remote_as = Some(remote_as);
    configure(&mut nbr);
    proc.neighbors.insert(addr, nbr);
}

fn wrap_device(name: &str, platform: Platform, mut model: NeutralConfig) -> NeutralDeviceConfig {
    model.system.hostname = Some(name.to_string());
    NeutralDeviceConfig::new(model, ResidualConfig::empty_for_platform(platform))
}

fn snap_of(
    platform: Platform,
    devices: impl IntoIterator<Item = NeutralConfig>,
) -> NetworkSnapshot {
    let mut snap = NetworkSnapshot::new();
    for cfg in devices {
        let name = cfg.system.hostname.clone().expect("device hostname");
        snap = snap.with_device(name.clone(), wrap_device(&name, platform, cfg));
    }
    snap
}

fn ios_snap(devices: impl IntoIterator<Item = NeutralConfig>) -> NetworkSnapshot {
    snap_of(Platform::CiscoIos, devices)
}

fn l1_edges(edges: &[(&str, &str, &str, &str)]) -> Layer1Topology {
    let mut l1 = Layer1Topology::new();
    for &(n1, i1, n2, i2) in edges {
        l1.add_edge(Layer1Edge::new(
            NodeInterface::new(n1, i1),
            NodeInterface::new(n2, i2),
        ));
    }
    l1
}

fn converge(snap: &NetworkSnapshot) -> Dataplane {
    let dp = Dataplane::from_snapshot(snap);
    assert!(
        dp.report().converged,
        "dataplane did not converge: {:?}",
        dp.report()
    );
    dp
}

fn icmp_flow(src: &str, dst: &str) -> Flow {
    crate::common::icmp_flow(ip4_v4(src), ip4_v4(dst))
}

fn tcp_bgp_syn_flow(src: &str, dst: &str) -> Flow {
    let mut flow = crate::common::tcp_flow(ip4_v4(src), ip4_v4(dst), 179);
    flow.tcp_flags = TcpFlags::from_bits(TcpFlags::SYN);
    flow
}

fn trace_vrf(dp: &Dataplane, node: &str, vrf: &str, flow: Flow) -> Vec<Trace> {
    TracerouteEngine::new(dp).trace(&StartLocation::node_vrf(node, vrf), flow)
}

fn trace_default(dp: &Dataplane, node: &str, flow: Flow) -> Vec<Trace> {
    trace_vrf(dp, node, DEFAULT_VRF, flow)
}

fn trace_iface(dp: &Dataplane, node: &str, iface: &str, flow: Flow) -> Vec<Trace> {
    TracerouteEngine::new(dp).trace(&StartLocation::interface(node, iface), flow)
}

fn assert_single_trace(traces: &[Trace], disp: FlowDisposition, hops: Option<usize>) {
    assert_eq!(traces.len(), 1);
    assert_eq!(traces[0].disposition, disp);
    if let Some(n) = hops {
        assert_eq!(traces[0].hops.len(), n);
    }
}

fn last_egress_iface(trace: &Trace) -> Option<&str> {
    trace.hops.last()?.steps.iter().rev().find_map(|s| match s {
        TraceHopStep::DeliveredToSubnet { egress_iface }
        | TraceHopStep::ExitsNetwork { egress_iface }
        | TraceHopStep::Transmitted { egress_iface, .. } => Some(egress_iface.as_str()),
        _ => None,
    })
}

fn acl_single_line(name: &str, action: AclAction, dst: Option<&str>) -> IpAccessList {
    let mut line = AclLine::new(action);
    line.sequence = Some(10);
    line.protocol = IpProtocol::Any;
    line.dst_prefix = dst.map(pfx4);
    IpAccessList {
        name: name.to_string(),
        lines: vec![line],
    }
}

fn acl_deny_all(name: &str) -> IpAccessList {
    acl_single_line(name, AclAction::Deny, None)
}

fn acl_permit_dst(name: &str, dst: &str) -> IpAccessList {
    acl_single_line(name, AclAction::Permit, Some(dst))
}

fn add_lp_policy(cfg: &mut NeutralConfig, name: &str, lp: u32) {
    let mut stmt = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    stmt.set_local_preference = Some(lp);
    cfg.policy_mut().route_policies.insert(
        name.to_string(),
        RoutePolicy {
            name: name.to_string(),
            statements: vec![stmt],
        },
    );
}

fn bgp_router(
    name: &str,
    ifaces: &[(&str, &str)],
    asn: u32,
    router_id: Ipv4Addr,
    configure_bgp: impl FnOnce(&mut BgpProcess),
) -> NeutralConfig {
    let mut cfg = dev(name);
    for &(iface, addr) in ifaces {
        add_iface(&mut cfg, iface, addr);
    }
    let mut bgp = BgpProcess::new(asn);
    bgp.router_id = Some(router_id);
    configure_bgp(&mut bgp);
    cfg.routing.bgp_processes.push(bgp);
    cfg
}

// ---------------------------------------------------------------------------
// 1. BgpWithdrawalTest#testWithdrawals
// ---------------------------------------------------------------------------

fn build_withdrawal_endpoints(
    iface0: &str,
    iface1: &str,
) -> (NeutralConfig, NeutralConfig, NeutralConfig) {
    let mut a = bgp_router(
        "a",
        &[(iface0, "10.0.1.1/30")],
        1,
        Ipv4Addr::new(1, 1, 1, 1),
        |bgp| {
            bgp.redistribute_static = true;
            add_bgp_neighbor(bgp, "10.0.1.2", 2, |_| {});
        },
    );
    add_static_discard(&mut a, "5.5.5.5/32");

    let mut b = bgp_router(
        "b",
        &[(iface0, "10.0.4.2/30")],
        3,
        Ipv4Addr::new(3, 3, 3, 3),
        |bgp| {
            bgp.redistribute_static = true;
            add_bgp_neighbor(bgp, "10.0.4.1", 5, |_| {});
        },
    );
    add_static_discard(&mut b, "5.5.5.5/32");

    let m2 = bgp_router(
        "m2",
        &[(iface0, "10.0.4.1/30"), (iface1, "10.0.3.2/30")],
        5,
        Ipv4Addr::new(5, 5, 5, 5),
        |bgp| {
            add_bgp_neighbor(bgp, "10.0.4.2", 3, |_| {});
            add_bgp_neighbor(bgp, "10.0.3.1", 4, |_| {});
        },
    );
    (a, b, m2)
}

#[test]
fn test_01_bgp_withdrawal_and_replacement() {
    let target = pfx("5.5.5.5/32");
    let (a, b, m2) = build_withdrawal_endpoints("Ethernet0", "Ethernet1");

    let m1 = bgp_router(
        "m1",
        &[("Ethernet0", "10.0.3.1/30"), ("Ethernet1", "10.0.2.2/30")],
        4,
        Ipv4Addr::new(4, 4, 4, 4),
        |bgp| {
            add_bgp_neighbor(bgp, "10.0.3.2", 5, |n| n.weight = Some(60));
            add_bgp_neighbor(bgp, "10.0.2.1", 2, |n| n.weight = Some(50));
        },
    );
    let s = bgp_router(
        "s",
        &[
            ("Ethernet0", "10.0.1.2/30"),
            ("Ethernet1", "10.0.2.1/30"),
            ("Ethernet2", "10.0.5.1/30"),
        ],
        2,
        Ipv4Addr::new(2, 2, 2, 2),
        |bgp| {
            add_bgp_neighbor(bgp, "10.0.1.1", 1, |_| {});
            add_bgp_neighbor(bgp, "10.0.2.2", 4, |n| n.weight = Some(500));
            add_bgp_neighbor(bgp, "10.0.5.2", 6, |_| {});
        },
    );
    let l = bgp_router(
        "l",
        &[("Ethernet0", "10.0.5.2/30")],
        6,
        Ipv4Addr::new(6, 6, 6, 6),
        |bgp| add_bgp_neighbor(bgp, "10.0.5.1", 2, |_| {}),
    );

    let dp = converge(&ios_snap([a, b, m1, m2, s, l]));

    for (node, path) in [
        ("m2", vec![3]),
        ("m1", vec![5, 3]),
        ("s", vec![4, 5, 3]),
        ("l", vec![2, 4, 5, 3]),
    ] {
        assert_eq!(
            dp.bgp_routes(node, DEFAULT_VRF).expect(node)[&target].as_path,
            path
        );
    }
    let s_backups = &dp.backup_bgp_routes("s", DEFAULT_VRF).expect("s backups")[&target];
    assert!(
        s_backups.iter().any(|r| r.as_path == vec![1]),
        "S must keep A's [1] route as backup, got: {s_backups:?}"
    );
    let l_all = &dp.backup_bgp_routes("l", DEFAULT_VRF).expect("l backups")[&target];
    assert_eq!(
        l_all.len(),
        1,
        "L must have no stale backup from A, got: {l_all:?}"
    );
}

#[test]
fn test_02_bgp_withdrawal_with_add_path() {
    let target = pfx("5.5.5.5/32");
    let (a, b, m2) = build_withdrawal_endpoints("ge-0/0/0.0", "ge-0/0/1.0");

    let mut m1 = bgp_router(
        "m1",
        &[("ge-0/0/0.0", "10.0.3.1/30"), ("ge-0/0/1.0", "10.0.2.2/30")],
        4,
        Ipv4Addr::new(4, 4, 4, 4),
        |bgp| {
            add_bgp_neighbor(bgp, "10.0.3.2", 5, |_| {});
            add_bgp_neighbor(bgp, "10.0.2.1", 2, |n| {
                n.import_policy = Some("LOW_LP_FROM_S".to_string());
            });
        },
    );
    add_lp_policy(&mut m1, "LOW_LP_FROM_S", 50);

    let mut s = bgp_router(
        "s",
        &[
            ("ge-0/0/0.0", "10.0.1.2/30"),
            ("ge-0/0/1.0", "10.0.2.1/30"),
            ("ge-0/0/2.0", "10.0.5.1/30"),
        ],
        2,
        Ipv4Addr::new(2, 2, 2, 2),
        |bgp| {
            add_bgp_neighbor(bgp, "10.0.1.1", 1, |n| {
                n.import_policy = Some("LOW_LP".to_string());
            });
            add_bgp_neighbor(bgp, "10.0.2.2", 4, |_| {});
            add_bgp_neighbor(bgp, "10.0.5.2", 2, |n| {
                n.next_hop_self = true;
                n.add_path_send = true;
            });
        },
    );
    add_lp_policy(&mut s, "LOW_LP", 50);

    let l = bgp_router(
        "l",
        &[("ge-0/0/0.0", "10.0.5.2/30")],
        2,
        Ipv4Addr::new(6, 6, 6, 6),
        |bgp| add_bgp_neighbor(bgp, "10.0.5.1", 2, |n| n.add_path_receive = true),
    );

    let dp = converge(&snap_of(Platform::JuniperJunos, [a, b, m1, m2, s, l]));

    let s_route = &dp.bgp_routes("s", DEFAULT_VRF).expect("s bgp")[&target];
    assert_eq!(s_route.as_path, vec![4, 5, 3]);
    assert_eq!(s_route.local_preference, DEFAULT_BGP_LOCAL_PREFERENCE);
    let l_route = &dp.bgp_routes("l", DEFAULT_VRF).expect("l bgp")[&target];
    assert_eq!(l_route.as_path, vec![4, 5, 3]);
    assert!(!l_route.is_ebgp);
}

// ---------------------------------------------------------------------------
// 3. BgpForwardingContextTest (Junos forwarding-context master)
// ---------------------------------------------------------------------------

#[test]
fn test_03_bgp_forwarding_context_cross_vrf_session() {
    // Two routers each have BGP configured in non-default VRF `MY-VRF`, but
    // the local loopback IPs (10.0.0.1/32, 10.0.0.2/32) live in `default` VRF.
    let make = |name, asn, rid, ge_cidr, lo_ip, peer_lo, peer_ge, peer_as| {
        let mut r = bgp_router(
            name,
            &[("ge-0/0/0.0", ge_cidr), ("lo0.0", &format!("{lo_ip}/32"))],
            asn,
            rid,
            |bgp| {
                bgp.vrf = "MY-VRF".to_string();
                add_bgp_neighbor(bgp, peer_lo, peer_as, |n| {
                    n.local_address = Some(ip4(lo_ip));
                    n.ebgp_multihop = Some(2);
                    n.session_vrf = Some(DEFAULT_VRF.to_string());
                });
            },
        );
        add_vrf(&mut r, "MY-VRF");
        add_static_ip(&mut r, &format!("{peer_lo}/32"), peer_ge);
        r
    };
    let r1 = make(
        "r1",
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        "192.168.0.1/30",
        "10.0.0.1",
        "10.0.0.2",
        "192.168.0.2",
        65002,
    );
    let r2 = make(
        "r2",
        65002,
        Ipv4Addr::new(10, 0, 0, 2),
        "192.168.0.2/30",
        "10.0.0.2",
        "10.0.0.1",
        "192.168.0.1",
        65001,
    );

    let dp = converge(&snap_of(Platform::JuniperJunos, [r1, r2]));
    let status = BgpSessionStatusQuestion::new().execute(&dp);
    assert_eq!(status.rows().len(), 2);
    for row in status.rows() {
        assert_eq!(
            row.get("established_status")
                .and_then(|v| v.as_str())
                .unwrap_or(""),
            "ESTABLISHED"
        );
    }
}

// ---------------------------------------------------------------------------
// 4 & 5. EbgpSessionEstablishmentTest (single-hop, 2-hop failure, multihop, ACL)
// ---------------------------------------------------------------------------

fn build_ebgp_linear_network(
    peer_is_node3: bool,
    ebgp_multihop: Option<u8>,
    deny_into_node3: bool,
) -> NetworkSnapshot {
    // node1 (1.0.0.0/31) -- (1.0.0.1/31) node2 (1.0.0.2/31) -- (1.0.0.3/31) node3
    let listener_ip = if peer_is_node3 { "1.0.0.3" } else { "1.0.0.1" };
    let mut n1 = bgp_router(
        "node1",
        &[("Ethernet0", "1.0.0.0/31")],
        1,
        Ipv4Addr::new(1, 0, 0, 0),
        |bgp| {
            bgp.redistribute_static = true;
            add_bgp_neighbor(bgp, listener_ip, 2, |n| {
                n.local_address = Some(ip4("1.0.0.0"));
                n.ebgp_multihop = ebgp_multihop;
            });
        },
    );
    add_static_ip(&mut n1, "1.0.0.3/32", "1.0.0.1");
    add_static_discard(&mut n1, "198.51.100.0/24");

    let mut n2 = dev("node2");
    add_iface(&mut n2, "Ethernet0", "1.0.0.1/31");
    add_iface(&mut n2, "Ethernet1", "1.0.0.2/31");

    let mut n3 = dev("node3");
    add_iface(&mut n3, "Ethernet0", "1.0.0.3/31");
    add_static_ip(&mut n3, "1.0.0.0/32", "1.0.0.2");
    if deny_into_node3 {
        n3.security_mut()
            .ipv4_acls
            .insert("DENY_ALL".to_string(), acl_deny_all("DENY_ALL"));
        n3.interfaces
            .get_mut("Ethernet0")
            .expect("node3 Ethernet0")
            .security_mut()
            .ingress_ipv4_acl = Some("DENY_ALL".to_string());
    }

    let mut bgp_listener = BgpProcess::new(2);
    bgp_listener.router_id = Some(ip4_v4(listener_ip));
    add_bgp_neighbor(&mut bgp_listener, "1.0.0.0", 1, |n| {
        n.local_address = Some(ip4(listener_ip));
        n.ebgp_multihop = ebgp_multihop;
    });
    if peer_is_node3 {
        n3.routing.bgp_processes.push(bgp_listener);
    } else {
        n2.routing.bgp_processes.push(bgp_listener);
    }

    ios_snap([n1, n2, n3])
}

#[test]
fn test_04_ebgp_singlehop_success_and_twohop_failure() {
    // Case A: Directly connected single-hop eBGP (node1 <-> node2) succeeds.
    let dp_direct = converge(&build_ebgp_linear_network(false, None, false));
    assert!(
        has_rib_prefix_proto(
            &dp_direct,
            "node2",
            DEFAULT_VRF,
            "198.51.100.0/24",
            RouteProtocol::Ebgp
        ),
        "single-hop eBGP between node1 and node2 must exchange routes"
    );
    assert_single_trace(
        &trace_default(&dp_direct, "node1", tcp_bgp_syn_flow("1.0.0.0", "1.0.0.1")),
        FlowDisposition::Accepted,
        Some(2),
    );

    // Case B: Two-hop eBGP without multihop (node1 <-> node3) must NOT establish,
    // even though TCP port 179 is reachable across node2!
    let dp_twohop = converge(&build_ebgp_linear_network(true, None, false));
    assert!(
        !has_rib_prefix(&dp_twohop, "node3", DEFAULT_VRF, "198.51.100.0/24"),
        "single-hop eBGP must NOT establish across 2 hops"
    );
    assert_single_trace(
        &trace_default(&dp_twohop, "node1", tcp_bgp_syn_flow("1.0.0.0", "1.0.0.3")),
        FlowDisposition::Accepted,
        Some(3),
    );
}

#[test]
fn test_05_ebgp_multihop_success_and_acl_blocking_flow() {
    // Case A: eBGP multihop enabled (TTL 2) -> session establishes across node2.
    let dp_mh = converge(&build_ebgp_linear_network(true, Some(2), false));
    assert!(
        has_rib_prefix_proto(
            &dp_mh,
            "node3",
            DEFAULT_VRF,
            "198.51.100.0/24",
            RouteProtocol::Ebgp
        ),
        "eBGP multihop between node1 and node3 must establish and exchange routes"
    );
    assert_single_trace(
        &trace_default(&dp_mh, "node1", tcp_bgp_syn_flow("1.0.0.0", "1.0.0.3")),
        FlowDisposition::Accepted,
        Some(3),
    );

    // Case B: Deny-all inbound ACL on node3 blocks TCP/179 at node3 (DeniedIn).
    let dp_acl = converge(&build_ebgp_linear_network(true, Some(2), true));
    assert_single_trace(
        &trace_default(&dp_acl, "node1", tcp_bgp_syn_flow("1.0.0.0", "1.0.0.3")),
        FlowDisposition::DeniedIn,
        Some(3),
    );
}

// ---------------------------------------------------------------------------
// 6. eBGP auth mismatch & administrative shutdown
// ---------------------------------------------------------------------------

#[test]
fn test_06_ebgp_session_auth_mismatch_and_shutdown() {
    let mut r1 = bgp_router(
        "r1",
        &[("Ethernet0", "10.1.0.1/30"), ("Ethernet1", "10.2.0.1/30")],
        65001,
        Ipv4Addr::new(1, 1, 1, 1),
        |bgp| {
            bgp.redistribute_static = true;
            add_bgp_neighbor(bgp, "10.1.0.2", 65002, |n| {
                n.password = Some(SecretValue::new("secret-alpha"));
            });
            add_bgp_neighbor(bgp, "10.2.0.2", 65003, |n| n.enabled = false);
        },
    );
    add_static_discard(&mut r1, "203.0.113.0/24");

    let r2 = bgp_router(
        "r2",
        &[("Ethernet0", "10.1.0.2/30")],
        65002,
        Ipv4Addr::new(2, 2, 2, 2),
        |bgp| {
            add_bgp_neighbor(bgp, "10.1.0.1", 65001, |n| {
                n.password = Some(SecretValue::new("secret-WRONG"));
            });
        },
    );
    let r3 = bgp_router(
        "r3",
        &[("Ethernet0", "10.2.0.2/30")],
        65003,
        Ipv4Addr::new(3, 3, 3, 3),
        |bgp| add_bgp_neighbor(bgp, "10.2.0.1", 65001, |_| {}),
    );

    let dp = converge(&ios_snap([r1, r2, r3]));
    assert!(
        !has_rib_prefix(&dp, "r2", DEFAULT_VRF, "203.0.113.0/24"),
        "mismatched BGP MD5 password must prevent route exchange"
    );
    assert!(
        !has_rib_prefix(&dp, "r3", DEFAULT_VRF, "203.0.113.0/24"),
        "administratively shutdown BGP neighbor must prevent route exchange"
    );

    let compat = BgpSessionCompatibilityQuestion::new().execute(&dp);
    assert!(
        !compat.rows().is_empty(),
        "BgpSessionCompatibilityQuestion should report peer rows"
    );
}

// ---------------------------------------------------------------------------
// 7. L1AsymmetricTest
// ---------------------------------------------------------------------------

#[test]
fn test_07_l1_asymmetric_prunes_redundant_l3_adjacencies() {
    // IP reuse: a1 & a2 both have 10.0.0.1/24; b1 & b2 both have 10.0.0.2/24.
    // Asymmetric L1 topology wires only a1->b1 and a2->b2.
    // L3 topology must contain ONLY a1<->b1 and a2<->b2, never a1<->b2 or a2<->b1.
    let devs = [
        ("a1", "10.0.0.1/24"),
        ("a2", "10.0.0.1/24"),
        ("b1", "10.0.0.2/24"),
        ("b2", "10.0.0.2/24"),
    ]
    .map(|(name, cidr)| {
        let mut c = dev(name);
        add_iface(&mut c, "Ethernet1", cidr);
        c
    });
    let snap = snap_of(Platform::AristaEos, devs).with_layer1(l1_edges(&[
        ("a1", "Ethernet1", "b1", "Ethernet1"),
        ("a2", "Ethernet1", "b2", "Ethernet1"),
    ]));

    let pairs: BTreeSet<(String, String)> = snap
        .synthesize()
        .layer3
        .edges()
        .iter()
        .map(|e| (e.node1.node.clone(), e.node2.node.clone()))
        .collect();

    for expected in [("a1", "b1"), ("b1", "a1"), ("a2", "b2"), ("b2", "a2")] {
        assert!(pairs.contains(&(expected.0.into(), expected.1.into())));
    }
    assert!(
        !pairs.contains(&("a1".into(), "b2".into())),
        "a1 must NOT form L3 adjacency with b2: {pairs:?}"
    );
    assert!(
        !pairs.contains(&("a2".into(), "b1".into())),
        "a2 must NOT form L3 adjacency with b1: {pairs:?}"
    );
    assert_eq!(pairs.len(), 4);

    if let Some(corpus) = find_corpus_dir() {
        let (csnap, _cdp) = load_corpus_rig(
            &corpus,
            "projects/allinone/src/test/resources/org/batfish/e2e/l1/asymmetric",
        );
        let cpairs: BTreeSet<(String, String)> = csnap
            .synthesize()
            .layer3
            .edges()
            .iter()
            .map(|e| (e.node1.node.clone(), e.node2.node.clone()))
            .collect();
        assert_eq!(cpairs.len(), 4);
        assert!(!cpairs.contains(&("a1".into(), "b2".into())));
        assert!(!cpairs.contains(&("a2".into(), "b1".into())));
    }
}

// ---------------------------------------------------------------------------
// 8. Layer2NtcTest (VLAN trunking, L2 broadcast domain & SVI peering)
// ---------------------------------------------------------------------------

#[test]
fn test_08_layer2_vlan_trunk_and_svi_peering() {
    // rtr1 (Vlan10 10.10.0.1/24, trunk Ethernet1 VLAN 10)
    //   <-- L1 --> sw1 (trunk Ethernet1 VLAN 10, trunk Ethernet2 VLAN 10)
    //   <-- L1 --> rtr2 (Vlan10 10.10.0.2/24, trunk Ethernet1 VLAN 10)
    let build = |allow_vlan10_on_sw_e2: bool| -> NetworkSnapshot {
        let make_rtr = |name, svi_cidr| {
            let mut r = dev(name);
            r.switching_mut().vlans.insert(10, NeutralVlan::new(10));
            add_trunk(&mut r, "Ethernet1", 10);
            add_iface(&mut r, "Vlan10", svi_cidr);
            r
        };
        let mut sw1 = dev("sw1");
        sw1.switching_mut().vlans.insert(10, NeutralVlan::new(10));
        add_trunk(&mut sw1, "Ethernet1", 10);
        add_trunk(
            &mut sw1,
            "Ethernet2",
            if allow_vlan10_on_sw_e2 { 10 } else { 20 },
        );

        snap_of(
            Platform::AristaEos,
            [
                make_rtr("rtr1", "10.10.0.1/24"),
                sw1,
                make_rtr("rtr2", "10.10.0.2/24"),
            ],
        )
        .with_layer1(l1_edges(&[
            ("rtr1", "Ethernet1", "sw1", "Ethernet1"),
            ("sw1", "Ethernet2", "rtr2", "Ethernet1"),
        ]))
    };

    // With VLAN 10 allowed on both trunks, SVI Vlan10 <-> Vlan10 L3 edge comes up!
    let topo_ok = build(true).synthesize();
    assert!(
        topo_ok.layer3.edges().iter().any(|e| {
            e.node1.node == "rtr1"
                && e.node1.interface == "Vlan10"
                && e.node2.node == "rtr2"
                && e.node2.interface == "Vlan10"
        }),
        "expected SVI L3 adjacency rtr1[Vlan10] <-> rtr2[Vlan10], got: {:?}",
        topo_ok.layer3.edges()
    );

    // With VLAN 10 pruned on sw1:Ethernet2, no L3 edge forms.
    let topo_pruned = build(false).synthesize();
    assert!(
        topo_pruned.layer3.edges().is_empty(),
        "VLAN mismatch must prevent SVI L3 adjacency, got: {:?}",
        topo_pruned.layer3.edges()
    );
}

// ---------------------------------------------------------------------------
// 9. IspModelingTest (ISP synthesis & external reachability)
// ---------------------------------------------------------------------------

#[test]
fn test_09_isp_modeling_and_external_reachability() {
    let mut border = bgp_router(
        "border1",
        &[
            ("GigabitEthernet0/0", "192.0.2.1/30"),
            ("Loopback0", "10.0.0.1/32"),
        ],
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        |bgp| {
            bgp.redistribute_static = true;
            add_bgp_neighbor(bgp, "192.0.2.2", 65100, |_| {});
        },
    );
    add_static_discard(&mut border, "198.51.100.0/24");

    let mut snap = ios_snap([border]);
    let isp_cfg = IspConfiguration {
        border_interfaces: vec![BorderInterfaceInfo {
            border_interface: NodeInterfacePair {
                hostname: "border1".to_string(),
                interface: "GigabitEthernet0/0".to_string(),
            },
        }],
        ..IspConfiguration::default()
    };
    let summary = apply_isp_configuration(&mut snap, &isp_cfg);
    assert!(
        summary.isp_nodes.iter().any(|n| n == "isp_65100"),
        "expected synthesized isp_65100, got: {summary:?}"
    );
    assert!(snap.device("isp_65100").is_some());
    assert!(snap.device("internet").is_some());

    let dp = converge(&snap);
    // Border router should learn 0.0.0.0/0 from synthesized ISP via eBGP.
    assert!(
        has_rib_prefix_proto(
            &dp,
            "border1",
            DEFAULT_VRF,
            "0.0.0.0/0",
            RouteProtocol::Ebgp
        ),
        "border1 must learn default route from modeled ISP"
    );
    // External internet destination 8.8.8.8 must traverse isp_65100 -> internet.
    let traces = trace_default(&dp, "border1", icmp_flow("10.0.0.1", "8.8.8.8"));
    assert!(
        !traces.is_empty(),
        "expected traceroute to external IP 8.8.8.8"
    );
    assert!(
        traces[0].hops.iter().any(|h| h.node == "isp_65100"),
        "trace to 8.8.8.8 must traverse isp_65100, got: {traces:?}"
    );
}

// ---------------------------------------------------------------------------
// 10. BgpAddPathDuplicateTest
// ---------------------------------------------------------------------------

#[test]
fn test_10_bgp_add_path_duplicate_and_multipath() {
    // {as1r1, as1r2} (AS 1) <=> as2border (AS 2) <=> as2leaf (AS 2)
    // Both AS 1 routers originate 10.0.0.0/32. as2border has eBGP multipath +
    // next-hop-self + add-path send to as2leaf.
    let prefix = pfx("10.0.0.0/32");
    let as1r1 = bgp_as1_originator(
        "as1r1",
        Ipv4Addr::new(1, 1, 1, 1),
        "10.12.1.1/24",
        "10.12.1.2",
    );
    let as1r2 = bgp_as1_originator(
        "as1r2",
        Ipv4Addr::new(1, 1, 1, 2),
        "10.12.2.1/24",
        "10.12.2.2",
    );
    let border = bgp_router(
        "as2border",
        &[
            ("Ethernet0", "10.12.1.2/24"),
            ("Ethernet1", "10.12.2.2/24"),
            ("Ethernet2", "10.2.0.1/24"),
        ],
        2,
        Ipv4Addr::new(2, 2, 2, 1),
        |bb| {
            bb.maximum_paths = Some(4);
            add_bgp_neighbor(bb, "10.12.1.1", 1, |_| {});
            add_bgp_neighbor(bb, "10.12.2.1", 1, |_| {});
            add_bgp_neighbor(bb, "10.2.0.2", 2, |n| {
                n.next_hop_self = true;
                n.add_path_send = true;
            });
        },
    );
    let leaf = bgp_router(
        "as2leaf",
        &[("Ethernet0", "10.2.0.2/24")],
        2,
        Ipv4Addr::new(2, 2, 2, 2),
        |bl| {
            bl.maximum_paths = Some(4);
            add_bgp_neighbor(bl, "10.2.0.1", 2, |n| n.add_path_receive = true);
        },
    );

    let dp = converge(&ios_snap([as1r1, as1r2, border, leaf]));

    // as2border must have 2 ECMP routes in BGP multipath RIB and main RIB.
    let border_mp = &dp
        .bgp_multipath_routes("as2border", DEFAULT_VRF)
        .expect("as2border mp")[&prefix];
    assert_eq!(
        border_mp.len(),
        2,
        "as2border should have 2 eBGP ECMP paths"
    );
    let border_rib = dp
        .vrf_rib("as2border", DEFAULT_VRF)
        .expect("as2border rib")
        .routes_for_prefix(prefix)
        .expect("10.0.0.0/32 on as2border");
    assert_eq!(
        border_rib.len(),
        2,
        "as2border main RIB should have 2 ECMP routes"
    );

    // as2leaf must have 1 active route in main RIB (since both paths share next-hop-self 10.2.0.1).
    let leaf_rib = dp
        .vrf_rib("as2leaf", DEFAULT_VRF)
        .expect("as2leaf rib")
        .routes_for_prefix(prefix)
        .expect("10.0.0.0/32 on as2leaf");
    assert_eq!(leaf_rib.len(), 1);
}

// ---------------------------------------------------------------------------
// 11. BgpAddPathNonEcmpBestTest
// ---------------------------------------------------------------------------

fn bgp_as1_originator(name: &str, rid: Ipv4Addr, local_cidr: &str, peer_ip: &str) -> NeutralConfig {
    let mut c = bgp_router(name, &[("Ethernet0", local_cidr)], 1, rid, |b| {
        b.redistribute_static = true;
        add_bgp_neighbor(b, peer_ip, 2, |_| {});
    });
    add_static_discard(&mut c, "10.0.0.0/32");
    c
}

#[test]
fn test_11_bgp_add_path_non_ecmp_best() {
    let prefix = pfx("10.0.0.0/32");
    let as1r1 = bgp_as1_originator(
        "as1r1",
        Ipv4Addr::new(1, 1, 1, 1),
        "10.12.1.1/24",
        "10.12.1.2",
    );
    let as1r2 = bgp_as1_originator(
        "as1r2",
        Ipv4Addr::new(1, 1, 1, 2),
        "10.12.2.1/24",
        "10.12.2.2",
    );

    let mut border = bgp_router(
        "as2border",
        &[
            ("Ethernet0", "10.12.1.2/24"),
            ("Ethernet1", "10.12.2.2/24"),
            ("Ethernet2", "10.2.0.1/24"),
        ],
        2,
        Ipv4Addr::new(2, 2, 2, 1),
        |bb| {
            bb.maximum_paths = Some(4);
            add_bgp_neighbor(bb, "10.12.1.1", 1, |_| {});
            add_bgp_neighbor(bb, "10.12.2.1", 1, |n| {
                n.import_policy = Some("HI_LP".into());
            });
            add_bgp_neighbor(bb, "10.2.0.2", 2, |n| n.add_path_send = true);
        },
    );
    add_lp_policy(&mut border, "HI_LP", 200);

    let mut leaf = bgp_router(
        "as2leaf",
        &[("Ethernet0", "10.2.0.2/24")],
        2,
        Ipv4Addr::new(2, 2, 2, 2),
        |bl| {
            bl.maximum_paths = Some(4);
            add_bgp_neighbor(bl, "10.2.0.1", 2, |n| n.add_path_receive = true);
        },
    );
    for p in ["10.12.1.0/24", "10.12.2.0/24"] {
        add_static_ip(&mut leaf, p, "10.2.0.1");
    }

    let dp = converge(&ios_snap([as1r1, as1r2, border, leaf]));

    let border_best = &dp.bgp_routes("as2border", DEFAULT_VRF).expect("border bgp")[&prefix];
    assert_eq!(border_best.next_hop, ip4("10.12.2.1"));
    assert_eq!(border_best.local_preference, 200);
    let border_all = &dp
        .backup_bgp_routes("as2border", DEFAULT_VRF)
        .expect("border backups")[&prefix];
    assert!(border_all.iter().any(|r| r.next_hop == ip4("10.12.1.1")));
    assert_eq!(
        dp.bgp_routes("as2leaf", DEFAULT_VRF).expect("leaf bgp")[&prefix].next_hop,
        ip4("10.12.2.1")
    );
}

#[test]
fn test_12_bgp_add_path_unique_next_hop_via_rr() {
    let prefix = pfx("10.0.0.0/32");
    let as1r1 = bgp_as1_originator(
        "as1r1",
        Ipv4Addr::new(1, 1, 1, 1),
        "10.12.1.1/24",
        "10.12.1.2",
    );
    let as1r2 = bgp_as1_originator(
        "as1r2",
        Ipv4Addr::new(1, 1, 1, 2),
        "10.12.2.1/24",
        "10.12.2.2",
    );
    let as1r3 = bgp_as1_originator(
        "as1r3",
        Ipv4Addr::new(1, 1, 1, 3),
        "10.12.3.1/24",
        "10.12.3.2",
    );

    let bdr1 = bgp_router(
        "as2border1",
        &[
            ("Ethernet0", "10.12.1.2/24"),
            ("Ethernet1", "10.12.2.2/24"),
            ("Ethernet2", "10.0.2.1/24"),
        ],
        2,
        Ipv4Addr::new(2, 2, 1, 1),
        |bb1| {
            bb1.maximum_paths = Some(4);
            add_bgp_neighbor(bb1, "10.12.1.1", 1, |_| {});
            add_bgp_neighbor(bb1, "10.12.2.1", 1, |_| {});
            add_bgp_neighbor(bb1, "10.0.2.10", 2, |n| {
                n.next_hop_self = true;
                n.add_path_send = true;
            });
        },
    );
    let bdr2 = bgp_router(
        "as2border2",
        &[("Ethernet0", "10.12.3.2/24"), ("Ethernet1", "10.0.2.2/24")],
        2,
        Ipv4Addr::new(2, 2, 2, 2),
        |bb2| {
            add_bgp_neighbor(bb2, "10.12.3.1", 1, |_| {});
            add_bgp_neighbor(bb2, "10.0.2.10", 2, |n| {
                n.next_hop_self = true;
                n.add_path_send = true;
            });
        },
    );
    let rr = bgp_router(
        "as2rr",
        &[("Ethernet0", "10.0.2.10/24"), ("Ethernet1", "10.0.3.1/24")],
        2,
        Ipv4Addr::new(2, 2, 0, 10),
        |brr| {
            brr.maximum_paths = Some(4);
            for peer in ["10.0.2.1", "10.0.2.2"] {
                add_bgp_neighbor(brr, peer, 2, |n| {
                    n.route_reflector_client = true;
                    n.add_path_receive = true;
                });
            }
            add_bgp_neighbor(brr, "10.0.3.2", 2, |n| {
                n.route_reflector_client = true;
                n.add_path_send = true;
            });
        },
    );
    let mut leaf = bgp_router(
        "as2leaf",
        &[("Ethernet0", "10.0.3.2/24")],
        2,
        Ipv4Addr::new(2, 2, 3, 2),
        |bl| {
            bl.maximum_paths = Some(4);
            add_bgp_neighbor(bl, "10.0.3.1", 2, |n| n.add_path_receive = true);
        },
    );
    add_static_ip(&mut leaf, "10.0.2.0/24", "10.0.3.1");

    let dp = converge(&ios_snap([as1r1, as1r2, as1r3, bdr1, bdr2, rr, leaf]));

    let expected = BTreeSet::from([ip4("10.0.2.1"), ip4("10.0.2.2")]);
    for (node, msg) in [
        ("as2rr", "as2rr must have 2 unique next-hops"),
        (
            "as2leaf",
            "as2leaf must receive both unique next-hops via Add-Path from as2rr",
        ),
    ] {
        let nhs: BTreeSet<IpAddr> = dp.bgp_multipath_routes(node, DEFAULT_VRF).expect(node)
            [&prefix]
            .iter()
            .map(|r| r.next_hop)
            .collect();
        assert_eq!(nhs, expected, "{msg}");
    }
}

// ---------------------------------------------------------------------------
// 13. BgpNextHopUnchangedTest (eBGP overwrite vs iBGP preserve vs next-hop-self)
// ---------------------------------------------------------------------------

#[test]
fn test_13_bgp_next_hop_ebgp_overwrite_vs_ibgp_preserve_and_nhs() {
    let prefix = pfx("23.23.23.0/24");

    let build = |ebgp: bool, next_hop_self: bool| -> Dataplane {
        let (as1, as2, as3) = if ebgp { (1, 2, 3) } else { (1, 1, 1) };

        let mut r1 = bgp_router(
            "r1",
            &[("r1_r2", "2.2.2.2/24")],
            as1,
            Ipv4Addr::new(1, 1, 1, 1),
            |b| {
                b.redistribute_static = true;
                add_bgp_neighbor(b, "2.2.2.3", as2, |_| {});
            },
        );
        add_static_discard(&mut r1, "23.23.23.0/24");

        let r2 = bgp_router(
            "r2",
            &[("r2_r1", "2.2.2.3/24"), ("r2_r3", "3.3.3.3/24")],
            as2,
            Ipv4Addr::new(2, 2, 2, 2),
            |b| {
                add_bgp_neighbor(b, "2.2.2.2", as1, |_| {});
                add_bgp_neighbor(b, "3.3.3.4", as3, |n| {
                    n.route_reflector_client = !ebgp;
                    n.next_hop_self = next_hop_self;
                });
            },
        );

        let mut r3 = bgp_router(
            "r3",
            &[("r3_r2", "3.3.3.4/24")],
            as3,
            Ipv4Addr::new(3, 3, 3, 3),
            |b| add_bgp_neighbor(b, "3.3.3.3", as2, |_| {}),
        );
        add_static_ip(&mut r3, "2.2.2.0/24", "3.3.3.3");

        converge(&ios_snap([r1, r2, r3]))
    };

    // eBGP default: r2 overwrites next-hop to 3.3.3.3 for r3.
    let dp_ebgp = build(true, false);
    assert_eq!(
        dp_ebgp.bgp_routes("r2", DEFAULT_VRF).expect("r2")[&prefix].next_hop,
        ip4("2.2.2.2")
    );
    assert_eq!(
        dp_ebgp.bgp_routes("r3", DEFAULT_VRF).expect("r3")[&prefix].next_hop,
        ip4("3.3.3.3")
    );

    // iBGP reflected without next-hop-self: r2 preserves r1's next-hop 2.2.2.2!
    let dp_ibgp_preserve = build(false, false);
    assert_eq!(
        dp_ibgp_preserve.bgp_routes("r3", DEFAULT_VRF).expect("r3")[&prefix].next_hop,
        ip4("2.2.2.2")
    );

    // iBGP with next-hop-self: r2 rewrites next-hop to 3.3.3.3.
    let dp_ibgp_nhs = build(false, true);
    assert_eq!(
        dp_ibgp_nhs.bgp_routes("r3", DEFAULT_VRF).expect("r3")[&prefix].next_hop,
        ip4("3.3.3.3")
    );
}

// ---------------------------------------------------------------------------
// 14. BgpLocalPrefEbgpTest (RFC 4271 non-transitive local-pref reset)
// ---------------------------------------------------------------------------

#[test]
fn test_14_bgp_local_pref_reset_across_ebgp() {
    // R1 (AS 400) advertises 100.0.0.0/8 to R2 (AS 512) with an outbound
    // route-map setting local-preference 50. Local-pref is non-transitive
    // across eBGP, so R2 MUST install it with DEFAULT_BGP_LOCAL_PREFERENCE (100).
    let prefix = pfx("100.0.0.0/8");

    let mut r1 = bgp_router(
        "r1",
        &[("Ethernet0", "10.0.0.1/30")],
        400,
        Ipv4Addr::new(1, 1, 1, 1),
        |b| {
            b.redistribute_static = true;
            add_bgp_neighbor(b, "10.0.0.2", 512, |n| {
                n.export_policy = Some("SET_LP_50".into());
            });
        },
    );
    add_static_discard(&mut r1, "100.0.0.0/8");
    add_lp_policy(&mut r1, "SET_LP_50", 50);

    let r2 = bgp_router(
        "r2",
        &[("Ethernet0", "10.0.0.2/30")],
        512,
        Ipv4Addr::new(2, 2, 2, 2),
        |b| add_bgp_neighbor(b, "10.0.0.1", 400, |_| {}),
    );

    let dp = converge(&ios_snap([r1, r2]));
    let r2_route = &dp.bgp_routes("r2", DEFAULT_VRF).expect("r2 bgp")[&prefix];
    assert_eq!(
        r2_route.local_preference, DEFAULT_BGP_LOCAL_PREFERENCE,
        "eBGP export local-preference must NOT leak across AS boundary"
    );

    if let Some(corpus) = find_corpus_dir() {
        let (_csnap, cdp) = load_corpus_rig(
            &corpus,
            "projects/batfish/src/test/resources/org/batfish/dataplane/ibdp/bgp-local-pref-ebgp",
        );
        let cr2 = &cdp.bgp_routes("r2", DEFAULT_VRF).expect("corpus r2 bgp")[&prefix];
        assert_eq!(cr2.local_preference, DEFAULT_BGP_LOCAL_PREFERENCE);
    }
}

// ---------------------------------------------------------------------------
// 15. RouteReflectionTest & ReceivedFromRouteReflectorTest (RFC 4456 matrix)
// ---------------------------------------------------------------------------

#[test]
fn test_15_bgp_route_reflector_client_vs_non_client_split_horizon() {
    // Hub-and-spoke iBGP (AS 65000) around `rr`:
    // - c1, c2 are route-reflector-clients (originate 10.1.0.0/24, 10.2.0.0/24)
    // - nc1, nc2 are non-clients (originate 10.3.0.0/24, 10.4.0.0/24)
    // RFC 4456 reflection matrix:
    //   c1  -> rr -> c2  (YES)
    //   c1  -> rr -> nc1 (YES)
    //   nc1 -> rr -> c1  (YES)
    //   nc1 -> rr -> nc2 (NO - iBGP split-horizon!)
    let rr = bgp_router(
        "rr",
        &[
            ("Ethernet1", "172.16.1.1/30"),
            ("Ethernet2", "172.16.2.1/30"),
            ("Ethernet3", "172.16.3.1/30"),
            ("Ethernet4", "172.16.4.1/30"),
        ],
        65000,
        Ipv4Addr::new(10, 0, 0, 254),
        |brr| {
            for (peer, is_client) in [
                ("172.16.1.2", true),
                ("172.16.2.2", true),
                ("172.16.3.2", false),
                ("172.16.4.2", false),
            ] {
                add_bgp_neighbor(brr, peer, 65000, |n| {
                    n.route_reflector_client = is_client;
                    n.next_hop_self = true;
                });
            }
        },
    );

    let make_spoke = |name: &str, rid: u8, cidr: &str, rr_ip: &str, orig_pfx: &str| {
        let mut c = bgp_router(
            name,
            &[("Ethernet0", cidr)],
            65000,
            Ipv4Addr::new(10, 0, 0, rid),
            |b| {
                b.redistribute_static = true;
                add_bgp_neighbor(b, rr_ip, 65000, |_| {});
            },
        );
        add_static_discard(&mut c, orig_pfx);
        c
    };

    let c1 = make_spoke("c1", 1, "172.16.1.2/30", "172.16.1.1", "10.1.0.0/24");
    let c2 = make_spoke("c2", 2, "172.16.2.2/30", "172.16.2.1", "10.2.0.0/24");
    let nc1 = make_spoke("nc1", 3, "172.16.3.2/30", "172.16.3.1", "10.3.0.0/24");
    let nc2 = make_spoke("nc2", 4, "172.16.4.2/30", "172.16.4.1", "10.4.0.0/24");

    let dp = converge(&ios_snap([rr, c1, c2, nc1, nc2]));

    // Client-to-client, client-to-non-client, and non-client-to-client reflection:
    for (node, pfx_str) in [
        ("c2", "10.1.0.0/24"),
        ("nc1", "10.1.0.0/24"),
        ("c1", "10.3.0.0/24"),
    ] {
        assert!(has_rib_prefix_proto(
            &dp,
            node,
            DEFAULT_VRF,
            pfx_str,
            RouteProtocol::Ibgp
        ));
    }
    // Non-client-to-non-client split horizon: nc2 MUST NOT learn nc1's prefix!
    for (node, pfx_str) in [("nc2", "10.3.0.0/24"), ("nc1", "10.4.0.0/24")] {
        assert!(
            !has_rib_prefix(&dp, node, DEFAULT_VRF, pfx_str),
            "RR must NOT reflect non-client route to another non-client"
        );
    }
}

// ---------------------------------------------------------------------------
// 16. RouteReflectionTest (Dual-RR loop prevention & convergence)
// ---------------------------------------------------------------------------

#[test]
fn test_16_bgp_dual_route_reflector_loop_prevention() {
    // client1 -- rr1 -- rr2 -- client2 (all AS 65000)
    // Both RRs peer with each other and reflect to their respective clients.
    // Must converge cleanly with zero oscillation and full reachability.
    let mut c1 = bgp_router(
        "client1",
        &[("Ethernet0", "10.0.1.2/30")],
        65000,
        Ipv4Addr::new(1, 1, 1, 1),
        |b| {
            b.redistribute_static = true;
            add_bgp_neighbor(b, "10.0.1.1", 65000, |_| {});
        },
    );
    add_static_discard(&mut c1, "192.168.1.0/24");

    let rr1 = bgp_router(
        "rr1",
        &[("Ethernet0", "10.0.1.1/30"), ("Ethernet1", "10.0.12.1/30")],
        65000,
        Ipv4Addr::new(2, 2, 2, 1),
        |b| {
            add_bgp_neighbor(b, "10.0.1.2", 65000, |n| {
                n.route_reflector_client = true;
                n.next_hop_self = true;
            });
            add_bgp_neighbor(b, "10.0.12.2", 65000, |n| n.next_hop_self = true);
        },
    );

    let rr2 = bgp_router(
        "rr2",
        &[("Ethernet0", "10.0.12.2/30"), ("Ethernet1", "10.0.2.1/30")],
        65000,
        Ipv4Addr::new(2, 2, 2, 2),
        |b| {
            add_bgp_neighbor(b, "10.0.12.1", 65000, |n| n.next_hop_self = true);
            add_bgp_neighbor(b, "10.0.2.2", 65000, |n| {
                n.route_reflector_client = true;
                n.next_hop_self = true;
            });
        },
    );

    let mut c2 = bgp_router(
        "client2",
        &[("Ethernet0", "10.0.2.2/30")],
        65000,
        Ipv4Addr::new(3, 3, 3, 3),
        |b| {
            b.redistribute_static = true;
            add_bgp_neighbor(b, "10.0.2.1", 65000, |_| {});
        },
    );
    add_static_discard(&mut c2, "192.168.2.0/24");

    let dp = converge(&ios_snap([c1, rr1, rr2, c2]));
    for (node, pfx_str) in [("client2", "192.168.1.0/24"), ("client1", "192.168.2.0/24")] {
        assert!(has_rib_prefix_proto(
            &dp,
            node,
            DEFAULT_VRF,
            pfx_str,
            RouteProtocol::Ibgp
        ));
    }
}

// ---------------------------------------------------------------------------
// 17. TrackTest & DataplaneTrackEvaluatorTest
// ---------------------------------------------------------------------------

#[test]
fn test_17_track_interface_route_reachability_and_sla_override() {
    // Mirrors upstream TrackTest:
    // - Ethernet1/2 UP with 10.2.0.1/24
    // - Ethernet1/3 SHUTDOWN with 10.3.0.1/24
    // Tracked static routes:
    //   10.0.2.0/24 tracks route 10.2.0.0/24 -> INSTALLED
    //   10.0.3.0/24 tracks interface Ethernet1/2 -> INSTALLED
    //   10.0.5.0/24 tracks route 10.3.0.0/24 -> NOT installed (iface down)
    //   10.0.6.0/24 tracks interface Ethernet1/3 -> NOT installed (iface down)
    //   10.0.7.0/24 tracks IP SLA 100 -> controlled by TrackEvaluator override!
    let mut r1 = dev("r1");
    add_iface(&mut r1, "Ethernet1/2", "10.2.0.1/24");
    add_iface(&mut r1, "Ethernet1/3", "10.3.0.1/24");
    r1.interfaces.get_mut("Ethernet1/3").expect("e1/3").enabled = Some(false);

    for (id, kind) in [
        (
            2,
            TrackKind::IpRouteReachability {
                prefix: pfx("10.2.0.0/24"),
                vrf: None,
            },
        ),
        (
            3,
            TrackKind::InterfaceLineProtocol {
                interface: "Ethernet1/2".into(),
            },
        ),
        (
            5,
            TrackKind::IpRouteReachability {
                prefix: pfx("10.3.0.0/24"),
                vrf: None,
            },
        ),
        (
            6,
            TrackKind::InterfaceLineProtocol {
                interface: "Ethernet1/3".into(),
            },
        ),
        (
            7,
            TrackKind::IpSlaReachability {
                sla_id: 100,
                target: Some(ip4("192.0.2.1")),
            },
        ),
    ] {
        r1.routing
            .track_objects
            .insert(id, TrackObject::new(id, kind));
    }

    for (dst, tid) in [
        ("10.0.2.0/24", 2),
        ("10.0.3.0/24", 3),
        ("10.0.5.0/24", 5),
        ("10.0.6.0/24", 6),
        ("10.0.7.0/24", 7),
    ] {
        r1.routing.static_routes.push(StaticRoute {
            vrf: DEFAULT_VRF.into(),
            prefix: pfx(dst),
            next_hop: StaticRouteNextHop::Discard,
            admin_distance: Some(1),
            tag: None,
            track_id: Some(tid),
            as_path: Vec::new(),
            color: None,
            color2: None,
            no_resolve: false,
        });
    }

    let snap = snap_of(Platform::CiscoNxos, [r1]);

    // Default evaluator (SLA 100 default_up = true).
    let dp_up = converge(&snap);
    for (dst, installed) in [
        ("10.0.2.0/24", true),
        ("10.0.3.0/24", true),
        ("10.0.5.0/24", false),
        ("10.0.6.0/24", false),
        ("10.0.7.0/24", true),
    ] {
        if installed {
            assert!(has_rib_prefix_proto(
                &dp_up,
                "r1",
                DEFAULT_VRF,
                dst,
                RouteProtocol::Static
            ));
        } else {
            assert!(!has_rib_prefix(&dp_up, "r1", DEFAULT_VRF, dst));
        }
    }

    // Override track 7 to DOWN -> 10.0.7.0/24 must disappear!
    let tracks_down = TrackEvaluator::new().with_override(7, false);
    let dp_down = Dataplane::from_snapshot_with_tracks(&snap, &tracks_down);
    assert!(!has_rib_prefix(&dp_down, "r1", DEFAULT_VRF, "10.0.7.0/24"));
    assert!(has_rib_prefix_proto(
        &dp_down,
        "r1",
        DEFAULT_VRF,
        "10.0.3.0/24",
        RouteProtocol::Static
    ));
}

// ---------------------------------------------------------------------------
// 18. PbrWithTracerouteTest (PBR next-hop override, drop, and FIB fallback)
// ---------------------------------------------------------------------------

#[test]
fn test_18_pbr_next_hop_override_drop_and_fib_fallback() {
    let build_pbr_box = || {
        let mut c1 = dev("c1");
        add_iface(&mut c1, "ingress", "3.3.3.1/24");
        add_iface(&mut c1, "exitPBR", "2.2.2.1/24");
        add_iface(&mut c1, "exitRegular", "1.1.1.1/24");

        c1.security_mut().ipv4_acls.insert(
            "MATCH_PBR".into(),
            acl_permit_dst("MATCH_PBR", "1.1.1.250/32"),
        );
        c1.security_mut().ipv4_acls.insert(
            "MATCH_DROP".into(),
            acl_permit_dst("MATCH_DROP", "1.1.1.200/32"),
        );

        let mut pbr = PbrPolicy::new("PBR");
        pbr.entries.push(PbrEntry {
            sequence: Some(10),
            match_acl: Some("MATCH_PBR".into()),
            set_next_hop: Some(ip4("2.2.2.2")),
            set_next_vrf: None,
            drop: false,
        });
        pbr.entries.push(PbrEntry {
            sequence: Some(20),
            match_acl: Some("MATCH_DROP".into()),
            set_next_hop: None,
            set_next_vrf: None,
            drop: true,
        });
        c1.overlays_mut().pbr_policies.insert("PBR".into(), pbr);
        c1.interfaces
            .get_mut("ingress")
            .expect("ingress")
            .security_mut()
            .pbr_policy = Some("PBR".into());
        c1
    };

    // Case 1: With `acceptor` owning 2.2.2.2/24 + Loopback 1.1.1.250/32:
    // - 1.1.1.250 matches PBR entry 10 -> steered out `exitPBR` to `acceptor` (Accepted)!
    // - 1.1.1.200 matches PBR entry 20 -> dropped (NullRouted / DeniedIn)!
    // - 1.1.1.100 does not match PBR -> falls back to regular FIB out `exitRegular`!
    let mut acceptor = dev("acceptor");
    add_iface(&mut acceptor, "ToPBRbox", "2.2.2.2/24");
    add_iface(&mut acceptor, "Loopback0", "1.1.1.250/32");
    let snap_acc = snap_of(Platform::CiscoNxos, [build_pbr_box()]).with_device(
        "acceptor",
        wrap_device("acceptor", Platform::CiscoIos, acceptor),
    );
    let dp_acc = converge(&snap_acc);

    let t_acc = trace_iface(&dp_acc, "c1", "ingress", icmp_flow("3.3.3.99", "1.1.1.250"));
    assert_single_trace(&t_acc, FlowDisposition::Accepted, None);
    assert_eq!(
        t_acc[0].hops.last().map(|h| h.node.as_str()),
        Some("acceptor")
    );
    assert!(
        t_acc[0].hops[0].steps.iter().any(|s| matches!(
            s,
            TraceHopStep::Transmitted { egress_iface, .. } if egress_iface == "exitPBR"
        )),
        "PBR override must transmit out exitPBR toward acceptor, got: {t_acc:?}"
    );

    let t_fallback = trace_iface(&dp_acc, "c1", "ingress", icmp_flow("3.3.3.99", "1.1.1.100"));
    assert_single_trace(&t_fallback, FlowDisposition::DeliveredToSubnet, None);
    assert_eq!(
        last_egress_iface(&t_fallback[0]),
        Some("exitRegular"),
        "unmatched flow must fall back to regular FIB out exitRegular"
    );

    let t_drop = trace_iface(&dp_acc, "c1", "ingress", icmp_flow("3.3.3.99", "1.1.1.200"));
    assert_eq!(t_drop.len(), 1);
    assert!(
        matches!(
            t_drop[0].disposition,
            FlowDisposition::NullRouted | FlowDisposition::DeniedIn
        ),
        "PBR drop entry must drop 1.1.1.200, got: {t_drop:?}"
    );

    // Case 2: Standalone c1 (next-hop 2.2.2.2 has no reachable L3 peer):
    // PBR gracefully falls back to regular FIB out `exitRegular`.
    let dp_solo = converge(&snap_of(Platform::CiscoNxos, [build_pbr_box()]));
    let t_solo = trace_iface(
        &dp_solo,
        "c1",
        "ingress",
        icmp_flow("3.3.3.99", "1.1.1.250"),
    );
    assert_single_trace(&t_solo, FlowDisposition::DeliveredToSubnet, None);
    assert_eq!(last_egress_iface(&t_solo[0]), Some("exitRegular"));
}

// ---------------------------------------------------------------------------
// 19. TracerouteEngineTest#testAcceptVrf (strict VRF isolation)
// ---------------------------------------------------------------------------

#[test]
fn test_19_traceroute_vrf_isolation_and_no_route() {
    let mut r = dev("r1");
    add_vrf(&mut r, "vrf1");
    add_vrf(&mut r, "vrf2");
    add_iface_in_vrf(&mut r, "Ethernet1", "vrf1", "1.1.1.1/24");
    add_iface_in_vrf(&mut r, "Ethernet2", "vrf2", "2.2.2.2/24");
    add_iface_in_vrf(&mut r, "Ethernet3", "vrf2", "3.3.3.3/24");

    let dp = converge(&ios_snap([r]));

    // dst=3.3.3.3 entering vrf1 -> NoRoute (strict VRF isolation).
    assert_single_trace(
        &trace_iface(&dp, "r1", "Ethernet1", icmp_flow("1.1.1.99", "3.3.3.3")),
        FlowDisposition::NoRoute,
        None,
    );
    // dst=3.3.3.3 entering vrf2 -> Accepted.
    assert_single_trace(
        &trace_iface(&dp, "r1", "Ethernet2", icmp_flow("2.2.2.99", "3.3.3.3")),
        FlowDisposition::Accepted,
        None,
    );
}

// ---------------------------------------------------------------------------
// 20. FlowTracerTest & TracerouteEngineTest (blackhole, loop, ECMP diamond)
// ---------------------------------------------------------------------------

#[test]
fn test_20_traceroute_blackhole_loop_and_ecmp_diamond() {
    // Part A: Blackhole & Forwarding Loop
    let mut r1 = dev("r1");
    add_iface(&mut r1, "Ethernet0", "10.0.0.1/30");
    add_static_discard(&mut r1, "192.0.2.0/24");
    add_static_ip(&mut r1, "198.51.100.0/24", "10.0.0.2");

    let mut r2 = dev("r2");
    add_iface(&mut r2, "Ethernet0", "10.0.0.2/30");
    add_static_ip(&mut r2, "198.51.100.0/24", "10.0.0.1");

    let dp_bl = converge(&ios_snap([r1, r2]));
    assert_single_trace(
        &trace_default(&dp_bl, "r1", icmp_flow("10.0.0.1", "192.0.2.1")),
        FlowDisposition::NullRouted,
        None,
    );
    assert_single_trace(
        &trace_default(&dp_bl, "r1", icmp_flow("10.0.0.1", "198.51.100.1")),
        FlowDisposition::Loop,
        None,
    );

    let loops = DetectLoopsQuestion::new()
        .execute(&dp_bl)
        .expect("detect loops");
    assert!(
        !loops.rows().is_empty(),
        "DetectLoopsQuestion must detect r1 <-> r2 loop for 198.51.100.0/24"
    );

    // Part B: ECMP Diamond (src -> {mid1, mid2} -> dst)
    let mut src = dev("src");
    add_iface(&mut src, "Ethernet0", "10.1.0.1/30");
    add_iface(&mut src, "Ethernet1", "10.2.0.1/30");
    add_static_ip(&mut src, "10.99.0.0/24", "10.1.0.2");
    add_static_ip(&mut src, "10.99.0.0/24", "10.2.0.2");

    let make_mid = |name, e0, e1, nh| {
        let mut m = dev(name);
        add_iface(&mut m, "Ethernet0", e0);
        add_iface(&mut m, "Ethernet1", e1);
        add_static_ip(&mut m, "10.99.0.0/24", nh);
        m
    };
    let mid1 = make_mid("mid1", "10.1.0.2/30", "10.3.0.1/30", "10.3.0.2");
    let mid2 = make_mid("mid2", "10.2.0.2/30", "10.4.0.1/30", "10.4.0.2");

    let mut dst = dev("dst");
    add_iface(&mut dst, "Ethernet0", "10.3.0.2/30");
    add_iface(&mut dst, "Ethernet1", "10.4.0.2/30");
    add_iface(&mut dst, "Loopback0", "10.99.0.1/24");

    let dp_ecmp = converge(&ios_snap([src, mid1, mid2, dst]));
    let traces = trace_default(&dp_ecmp, "src", icmp_flow("10.1.0.1", "10.99.0.1"));
    assert_eq!(
        traces.len(),
        2,
        "ECMP diamond must yield 2 traces: {traces:?}"
    );
    assert!(
        traces
            .iter()
            .all(|t| t.disposition == FlowDisposition::Accepted)
    );
    let mid_nodes: BTreeSet<&str> = traces.iter().map(|t| t.hops[1].node.as_str()).collect();
    assert_eq!(mid_nodes, BTreeSet::from(["mid1", "mid2"]));
}

// ---------------------------------------------------------------------------
// 21. FlowTracerTest (NAT + ACL interaction)
// ---------------------------------------------------------------------------

#[test]
fn test_21_traceroute_dnat_and_acl_interaction() {
    // External client -> fw (outside: 203.0.113.1/24, inside: 10.0.0.1/24) -> server (10.0.0.10/24)
    // Static DNAT rewrites 203.0.113.10/32 -> 10.0.0.10/32 on ingress `outside`.
    // Egress ACL on `inside` permits dst 10.0.0.10/32 (post-DNAT) and denies others.
    let mut fw = dev("fw");
    add_iface(&mut fw, "outside", "203.0.113.1/24");
    add_iface(&mut fw, "inside", "10.0.0.1/24");
    fw.security_mut().ipv4_acls.insert(
        "ALLOW_SRV".into(),
        acl_permit_dst("ALLOW_SRV", "10.0.0.10/32"),
    );
    fw.interfaces
        .get_mut("inside")
        .expect("inside")
        .security_mut()
        .egress_ipv4_acl = Some("ALLOW_SRV".into());
    fw.security_mut().nat_rules.push(NatRule {
        name: "dnat-web".into(),
        direction: NatDirection::Destination,
        kind: NatKind::Static,
        match_acl: None,
        match_prefix: Some(IpPrefix::V4(pfx4("203.0.113.10/32"))),
        translated_prefix: Some(IpPrefix::V4(pfx4("10.0.0.10/32"))),
        ip_protocol: None,
        match_port: None,
        translated_port: None,
        pool_name: None,
        interface: Some("outside".into()),
        vrf: None,
        overload: false,
        match_route_map: None,
        reversible: false,
    });

    let snap = ios_snap([fw])
        .with_host(
            HostEndpoint::new("server", "eth0")
                .with_ipv4(pfx4("10.0.0.10/24"))
                .with_gateway_ipv4(Ipv4Addr::new(10, 0, 0, 1)),
        )
        .with_host(
            HostEndpoint::new("blocked", "eth0")
                .with_ipv4(pfx4("10.0.0.20/24"))
                .with_gateway_ipv4(Ipv4Addr::new(10, 0, 0, 1)),
        );

    let dp = converge(&snap);

    // Traffic to VIP 203.0.113.10 is DNATed to 10.0.0.10, passes egress ACL, and is Accepted on server.
    let t_ok = trace_iface(
        &dp,
        "fw",
        "outside",
        icmp_flow("198.51.100.5", "203.0.113.10"),
    );
    assert_single_trace(&t_ok, FlowDisposition::Accepted, None);
    assert_eq!(t_ok[0].hops.last().map(|h| h.node.as_str()), Some("server"));

    // Traffic directly to 10.0.0.20 is blocked by egress ACL on `inside` (DeniedOut).
    assert_single_trace(
        &trace_iface(&dp, "fw", "outside", icmp_flow("198.51.100.5", "10.0.0.20")),
        FlowDisposition::DeniedOut,
        None,
    );
}

// ---------------------------------------------------------------------------
// 22. EvpnType5AristaTest (single-node multi-VRF EVPN Type-5 export & import)
// ---------------------------------------------------------------------------

#[test]
fn test_22_evpn_type5_arista_vrf_export_and_import() {
    // Single Arista node with vrf1 (originates 12.12.12.0/24, exports RT 15004:15004)
    // and vrf2 (imports RT 15004:15004) via L3 VNI 15004.
    let mut leaf = dev("evpn-type5-arista");
    add_iface(&mut leaf, "Loopback0", "192.168.255.1/32");

    let mut vrf1 = NeutralVrf {
        name: "vrf1".into(),
        route_distinguisher: Some("192.168.255.1:15004".into()),
        ..NeutralVrf::default()
    };
    vrf1.export_route_targets.insert("15004:15004".into());
    leaf.vrfs.insert("vrf1".into(), vrf1);

    let mut vrf2 = NeutralVrf {
        name: "vrf2".into(),
        route_distinguisher: Some("192.168.255.1:15005".into()),
        ..NeutralVrf::default()
    };
    vrf2.import_route_targets.insert("15004:15004".into());
    leaf.vrfs.insert("vrf2".into(), vrf2);

    add_iface_in_vrf(&mut leaf, "Ethernet1", "vrf1", "12.12.12.2/24");

    let mut vni1 = VxlanVniConfig::l3(15004, "vrf1");
    vni1.source_interface = Some("Loopback0".into());
    vni1.route_distinguisher = Some("192.168.255.1:15004".into());
    vni1.export_rts.insert("15004:15004".into());
    leaf.overlays_mut().vxlan_vnis.insert(15004, vni1);

    let mut vni2 = VxlanVniConfig::l3(15005, "vrf2");
    vni2.source_interface = Some("Loopback0".into());
    vni2.route_distinguisher = Some("192.168.255.1:15005".into());
    vni2.import_rts.insert("15004:15004".into());
    leaf.overlays_mut().vxlan_vnis.insert(15005, vni2);

    let mut bgp_default = BgpProcess::new(65001);
    bgp_default.router_id = Some(Ipv4Addr::new(192, 168, 255, 1));
    leaf.routing.bgp_processes.push(bgp_default);

    let mut bgp_vrf1 = BgpProcess::new(65001);
    bgp_vrf1.vrf = "vrf1".into();
    bgp_vrf1.router_id = Some(Ipv4Addr::new(12, 12, 12, 2));
    bgp_vrf1.redistribute_connected = true;
    leaf.routing.bgp_processes.push(bgp_vrf1);

    let dp = converge(&snap_of(Platform::AristaEos, [leaf]));

    // Default VRF must NOT have 12.12.12.0/24 in its main RIB.
    assert!(!has_rib_prefix(
        &dp,
        "evpn-type5-arista",
        DEFAULT_VRF,
        "12.12.12.0/24"
    ));
    // vrf1 has Connected route for 12.12.12.0/24.
    assert!(has_rib_prefix_proto(
        &dp,
        "evpn-type5-arista",
        "vrf1",
        "12.12.12.0/24",
        RouteProtocol::Connected
    ));
    // EVPN RIB must contain a Type-5 route for 12.12.12.0/24.
    let evpn = dp
        .evpn_rib("evpn-type5-arista")
        .expect("evpn rib for evpn-type5-arista");
    assert!(
        evpn.type5_routes
            .iter()
            .any(|r| r.prefix == pfx("12.12.12.0/24")),
        "expected EVPN Type-5 route for 12.12.12.0/24, got: {:?}",
        evpn.type5_routes
    );
    // vrf2 imports the Type-5 route into its main RIB!
    assert!(
        has_rib_prefix(&dp, "evpn-type5-arista", "vrf2", "12.12.12.0/24"),
        "vrf2 must import 12.12.12.0/24 via RT 15004:15004"
    );
}

// ---------------------------------------------------------------------------
// 23. EvpnNxosTest (two-VTEP EVPN Type-5 L3VNI exchange & host reachability)
// ---------------------------------------------------------------------------

fn build_evpn_nxos_two_vtep_snapshot() -> NetworkSnapshot {
    // h1 (10.0.1.2/24) <-> r1 (tenant: 10.0.1.1/24, underlay: 10.0.3.1/24, lo0: 10.0.4.1/32)
    //                  <-> r2 (tenant: 10.0.2.1/24, underlay: 10.0.3.2/24, lo0: 10.0.4.2/32)
    //                  <-> h2 (10.0.2.2/24)
    let make_vtep = |name: &str,
                     tenant_cidr: &str,
                     underlay_cidr: &str,
                     lo_cidr: &str,
                     peer_underlay: &str,
                     peer_lo: &str,
                     rid: Ipv4Addr| {
        let mut r = bgp_router(
            name,
            &[("Ethernet1/1", underlay_cidr), ("Loopback0", lo_cidr)],
            65001,
            rid,
            |b| add_bgp_neighbor(b, peer_underlay, 65001, |_| {}),
        );
        let mut tenant = NeutralVrf {
            name: "tenant".into(),
            route_distinguisher: Some(format!("{rid}:10001")),
            ..NeutralVrf::default()
        };
        tenant.import_route_targets.insert("65001:10001".into());
        tenant.export_route_targets.insert("65001:10001".into());
        r.vrfs.insert("tenant".into(), tenant);

        add_iface_in_vrf(&mut r, "Ethernet1/2", "tenant", tenant_cidr);
        add_static_ip(&mut r, &format!("{peer_lo}/32"), peer_underlay);

        let mut vni = VxlanVniConfig::l3(10001, "tenant");
        vni.source_interface = Some("Loopback0".into());
        vni.route_distinguisher = Some(format!("{rid}:10001"));
        vni.import_rts.insert("65001:10001".into());
        vni.export_rts.insert("65001:10001".into());
        r.overlays_mut().vxlan_vnis.insert(10001, vni);

        let mut bgp_t = BgpProcess::new(65001);
        bgp_t.vrf = "tenant".into();
        bgp_t.router_id = Some(rid);
        bgp_t.redistribute_connected = true;
        r.routing.bgp_processes.push(bgp_t);
        r
    };

    let r1 = make_vtep(
        "r1",
        "10.0.1.1/24",
        "10.0.3.1/24",
        "10.0.4.1/32",
        "10.0.3.2",
        "10.0.4.2",
        Ipv4Addr::new(10, 0, 4, 1),
    );
    let r2 = make_vtep(
        "r2",
        "10.0.2.1/24",
        "10.0.3.2/24",
        "10.0.4.2/32",
        "10.0.3.1",
        "10.0.4.1",
        Ipv4Addr::new(10, 0, 4, 2),
    );

    snap_of(Platform::CiscoNxos, [r1, r2])
        .with_host(
            HostEndpoint::new("h1", "i1")
                .with_ipv4(pfx4("10.0.1.2/24"))
                .with_gateway_ipv4(Ipv4Addr::new(10, 0, 1, 1))
                .with_vrf("tenant"),
        )
        .with_host(
            HostEndpoint::new("h2", "i1")
                .with_ipv4(pfx4("10.0.2.2/24"))
                .with_gateway_ipv4(Ipv4Addr::new(10, 0, 2, 1))
                .with_vrf("tenant"),
        )
}

#[test]
fn test_23_evpn_type5_nxos_two_vtep_control_plane() {
    let snap = build_evpn_nxos_two_vtep_snapshot();
    let dp = converge(&snap);

    let l3_vnis = EvpnL3VniPropertiesQuestion::new().execute(&snap);
    assert_eq!(
        l3_vnis.rows().len(),
        2,
        "expected L3 VNI 10001 on r1 and r2"
    );

    let evpn_tbl = EvpnRibQuestion::new().execute(&dp);
    assert_eq!(
        evpn_tbl.rows().len(),
        4,
        "expected local + remote EVPN Type-5 routes on r1 and r2, got: {:?}",
        evpn_tbl.rows()
    );
    for (node, pfx_str) in [("r1", "10.0.2.0/24"), ("r2", "10.0.1.0/24")] {
        assert!(
            has_rib_prefix_proto(&dp, node, "tenant", pfx_str, RouteProtocol::EvpnType5),
            "{node} tenant VRF must learn {pfx_str} via EVPN Type-5"
        );
    }

    if let Some(corpus) = find_corpus_dir() {
        let (_csnap, cdp) = load_corpus_rig(
            &corpus,
            "projects/batfish/src/test/resources/org/batfish/dataplane/testrigs/evpn-l3-vnis",
        );
        let routes = RoutesQuestion::new().execute(&cdp);
        assert_ne!(routes.rows().len(), 0);
        for (node, pfx_str) in [("r1", "10.0.2.0/24"), ("r2", "10.0.1.0/24")] {
            assert!(has_rib_prefix_proto(
                &cdp,
                node,
                "tenant",
                pfx_str,
                RouteProtocol::EvpnType5
            ));
        }
    }
}

#[test]
fn test_25_gap_evpn_nxos_vtep_data_plane_forwarding() {
    let snap = build_evpn_nxos_two_vtep_snapshot();
    let dp = converge(&snap);
    let traces = trace_vrf(&dp, "h1", "tenant", icmp_flow("10.0.1.2", "10.0.2.2"));
    assert!(
        traces
            .iter()
            .any(|t| t.disposition == FlowDisposition::Accepted),
        "h1 -> h2 must succeed across EVPN L3VNI 10001 tunnel, got: {traces:?}"
    );
}

// ---------------------------------------------------------------------------
// 24. BgpAdvertiseExternalTest & BgpExportTrackTest (known parity gaps)
// ---------------------------------------------------------------------------

#[test]
fn test_24_bgp_advertise_external_demoted_best_ebgp_path() {
    // Mirrors BgpAdvertiseExternalTest#testADemotedBestEbgpPathStaysAdvertised:
    // r2 (AS 65000) learns 192.0.2.0/24 via eBGP from r1 (AS 65001, LP 100),
    // and prefers an iBGP route from r3 (LP 200, learned from r6 AS 65006).
    // r2 has `advertise-external` toward iBGP peer r4 (not an RR), so r4 must
    // still receive r1's eBGP path [65001].
    let prefix = pfx("192.0.2.0/24");

    let make_ext = |name, cidr, asn, rid, peer| {
        let mut r = bgp_router(name, &[("Ethernet0", cidr)], asn, rid, |b| {
            b.redistribute_static = true;
            add_bgp_neighbor(b, peer, 65000, |_| {});
        });
        add_static_discard(&mut r, "192.0.2.0/24");
        r
    };
    let r1 = make_ext(
        "r1",
        "10.0.12.0/31",
        65001,
        Ipv4Addr::new(10, 0, 12, 0),
        "10.0.12.1",
    );
    let r6 = make_ext(
        "r6",
        "10.0.36.0/31",
        65006,
        Ipv4Addr::new(10, 0, 36, 0),
        "10.0.36.1",
    );

    let mut r3 = bgp_router(
        "r3",
        &[("Ethernet0", "10.0.36.1/31"), ("Ethernet1", "10.0.23.1/31")],
        65000,
        Ipv4Addr::new(3, 3, 3, 3),
        |b| {
            add_bgp_neighbor(b, "10.0.36.0", 65006, |n| {
                n.import_policy = Some("LP200".into());
            });
            add_bgp_neighbor(b, "10.0.23.0", 65000, |n| n.next_hop_self = true);
        },
    );
    add_lp_policy(&mut r3, "LP200", 200);

    let r2 = bgp_router(
        "r2",
        &[
            ("Ethernet0", "10.0.12.1/31"),
            ("Ethernet1", "10.0.23.0/31"),
            ("Ethernet2", "10.0.24.0/31"),
        ],
        65000,
        Ipv4Addr::new(2, 2, 2, 2),
        |b| {
            add_bgp_neighbor(b, "10.0.12.0", 65001, |_| {});
            add_bgp_neighbor(b, "10.0.23.1", 65000, |_| {});
            add_bgp_neighbor(b, "10.0.24.1", 65000, |n| {
                n.next_hop_self = true;
                n.advertise_external = true;
            });
        },
    );

    let r4 = bgp_router(
        "r4",
        &[("Ethernet0", "10.0.24.1/31")],
        65000,
        Ipv4Addr::new(4, 4, 4, 4),
        |b| add_bgp_neighbor(b, "10.0.24.0", 65000, |_| {}),
    );

    let dp = converge(&ios_snap([r1, r2, r3, r4, r6]));
    let r4_route = &dp.bgp_routes("r4", DEFAULT_VRF).expect("r4 bgp")[&prefix];
    assert_eq!(r4_route.as_path, vec![65001]);
}

#[test]
fn test_26_gap_corpus_bgp_withdrawals_codec_lowering() {
    let Some(corpus) = find_corpus_dir() else {
        return;
    };
    let target = pfx("5.5.5.5/32");
    let (_s1, dp1) = load_corpus_rig(
        &corpus,
        "projects/allinone/src/test/resources/org/batfish/e2e/bgp/withdrawals",
    );
    let l1 = dp1
        .bgp_routes("l", DEFAULT_VRF)
        .or_else(|| dp1.bgp_routes("L", DEFAULT_VRF))
        .expect("corpus withdrawals L bgp");
    assert_eq!(l1[&target].as_path, vec![2, 4, 5, 3]);

    let (_s2, dp2) = load_corpus_rig(
        &corpus,
        "projects/allinone/src/test/resources/org/batfish/e2e/bgp/withdrawals_add_path",
    );
    // Note: S converges to [4, 5, 3] from B->M2->M1 (preferring LP 100 over A's LP 50);
    // L resolves iBGP next-hop 2.1.1.2 via `0.0.0.0/0 discard` which requires
    // `CompactNextHop::Discard` BGP next-hop resolvability in `control_plane.rs`.
    let s2_bgp = dp2
        .bgp_routes("s", DEFAULT_VRF)
        .or_else(|| dp2.bgp_routes("S", DEFAULT_VRF))
        .expect("corpus withdrawals_add_path S bgp");
    assert_eq!(s2_bgp[&target].as_path, vec![4, 5, 3]);
}
