//! Integration tests for Phase 3: Dynamic IPv6 routing (`OSPFv3` + MP-BGP `ipv6 unicast`)
//! control-plane convergence, `TracerouteEngine` + `SymbolicReachabilityEngine` parity,
//! and lossless same-vendor codec round-trips for IOS, EOS, NX-OS, and Junos.

use std::net::{IpAddr, Ipv4Addr};

use hier_config_core::Platform;
use hier_config_dataplane::{
    BddArena, Dataplane, EBGP_ADMIN_DISTANCE, Flow, FlowDisposition, HeaderSpace,
    IBGP_ADMIN_DISTANCE, OSPF_ADMIN_DISTANCE, RibNextHop, RouteProtocol, StartLocation,
    SymbolicReachabilityEngine,
};
use hier_config_ir::{
    BgpIpv6Neighbor, BgpIpv6UnicastConfig, BgpProcess, DEFAULT_VRF, NeutralConfig,
    NeutralDeviceConfig, NeutralInterface, Ospfv3InterfaceConfig, Ospfv3Process, RoutePolicyAction,
    RoutePolicyStatement, StaticRouteNextHop,
};
use hier_config_topology::{Layer1Topology, NetworkSnapshot, NodeInterface};

use crate::common::{
    assert_trace_disp, bgp_route, dataplane_from_configs, dataplane_from_devices, from_model,
    hs_v6, insert_policy, insert_prefix_list, make_bgp_neighbor, model_with_ifaces, parse_device,
    pl_entry, render_platform, rib_has, rib_routes, static_route, tcp_flow_ip, v6_addr, v6_pfx,
};

fn make_v6_flow(src: &str, dst: &str) -> Flow {
    tcp_flow_ip(
        IpAddr::V6(v6_addr(src)),
        IpAddr::V6(v6_addr(dst)),
        49_152,
        443,
    )
}

fn assert_v6_hops(dp: &Dataplane, start_node: &str, src: &str, dst: &str, expected: &[&str]) {
    let trace = assert_trace_disp(
        dp,
        start_node,
        make_v6_flow(src, dst),
        FlowDisposition::Accepted,
    );
    let hops: Vec<&str> = trace.hops.iter().map(|h| h.node.as_str()).collect();
    assert_eq!(hops, expected);
}

fn assert_sym_v6_accepted(dp: &Dataplane, start: &StartLocation, src_cidr: &str, dst_cidr: &str) {
    let mut arena = BddArena::new();
    let src_bdd = HeaderSpace::encode_src_prefix(
        &mut arena,
        hier_config_dataplane::IpPrefix::V6(hs_v6(src_cidr)),
    )
    .expect("src bdd");
    let dst_bdd = HeaderSpace::encode_dst_prefix(
        &mut arena,
        hier_config_dataplane::IpPrefix::V6(hs_v6(dst_cidr)),
    )
    .expect("dst bdd");
    let query = arena.and(src_bdd, dst_bdd).expect("query bdd");
    let sym = SymbolicReachabilityEngine::new(dp)
        .reachability(&mut arena, start, query)
        .expect("symbolic IPv6 reachability should succeed");
    assert!(
        sym.dispositions().contains_key(&FlowDisposition::Accepted),
        "expected Accepted in symbolic IPv6 reachability, got {:?}",
        sym.dispositions().keys().collect::<Vec<_>>()
    );
    assert_eq!(sym.dispositions().len(), 1);
}

fn r1_r2_r3_l1() -> Layer1Topology {
    Layer1Topology::new()
        .with_bidirectional_edge(
            NodeInterface::new("r1", "GigabitEthernet0/0"),
            NodeInterface::new("r2", "GigabitEthernet0/0"),
        )
        .with_bidirectional_edge(
            NodeInterface::new("r2", "GigabitEthernet0/1"),
            NodeInterface::new("r3", "GigabitEthernet0/0"),
        )
}

type Ospfv3IfaceSpec<'a> = (&'a str, &'a [&'a str], Option<(u32, Option<u32>, bool)>);

fn build_ospfv3_router(
    hostname: &str,
    router_id: Ipv4Addr,
    ifaces: &[Ospfv3IfaceSpec<'_>],
) -> NeutralDeviceConfig {
    let mut model = NeutralConfig::new();
    model.system.hostname = Some(hostname.to_string());
    let mut proc = Ospfv3Process::new("1");
    proc.router_id = Some(router_id);
    model.routing.ospfv3_processes.push(proc);

    for &(name, addrs, ospfv3_spec) in ifaces {
        let mut iface = NeutralInterface::new(name);
        iface
            .l3_mut()
            .ipv6_addresses
            .extend(addrs.iter().map(|a| v6_pfx(a)));
        if let Some((area, cost, passive)) = ospfv3_spec {
            let mut cfg = Ospfv3InterfaceConfig::new("1", area);
            cfg.cost = cost;
            cfg.passive = passive;
            iface.protocols_mut().ospfv3 = Some(cfg);
        }
        model.interfaces.insert(name.to_string(), iface);
    }

    from_model(model)
}

fn build_bgp_v6_model(
    hostname: &str,
    ifaces: &[(&str, &str)],
    asn: u32,
    router_id: Option<Ipv4Addr>,
    networks: &[&str],
    peers: &[(&str, u32)],
) -> NeutralConfig {
    let mut model = model_with_ifaces(hostname, ifaces);
    let mut bgp = BgpProcess::new(asn);
    bgp.router_id = router_id;
    let mut activated_neighbors = Vec::new();
    for &(peer_str, remote_as) in peers {
        let v6 = v6_addr(peer_str);
        bgp.neighbors
            .insert(IpAddr::V6(v6), make_bgp_neighbor(IpAddr::V6(v6), remote_as));
        activated_neighbors.push(BgpIpv6Neighbor::new(v6));
    }
    bgp.ipv6_unicast = Some(BgpIpv6UnicastConfig {
        networks: networks.iter().map(|n| v6_pfx(n)).collect(),
        activated_neighbors,
        redistribute_connected: false,
        redistribute_static: false,
    });
    model.routing.bgp_processes.push(bgp);
    model
}

#[test]
fn multi_router_ospfv3_convergence_with_link_local_and_symbolic_parity() {
    let r1 = build_ospfv3_router(
        "r1",
        Ipv4Addr::new(1, 1, 1, 1),
        &[
            (
                "Loopback0",
                &["2001:db8:10::1/64"],
                Some((0, Some(1), true)),
            ),
            (
                "GigabitEthernet0/0",
                &["fe80::1/64"],
                Some((0, Some(10), false)),
            ),
        ],
    );
    let r2 = build_ospfv3_router(
        "r2",
        Ipv4Addr::new(2, 2, 2, 2),
        &[
            (
                "GigabitEthernet0/0",
                &["fe80::2/64"],
                Some((0, Some(10), false)),
            ),
            (
                "GigabitEthernet0/1",
                &["2001:db8:23::1/64"],
                Some((1, Some(10), false)),
            ),
        ],
    );
    let r3 = build_ospfv3_router(
        "r3",
        Ipv4Addr::new(3, 3, 3, 3),
        &[
            (
                "GigabitEthernet0/0",
                &["2001:db8:23::2/64"],
                Some((1, Some(10), false)),
            ),
            (
                "Loopback0",
                &["2001:db8:30::1/64"],
                Some((1, Some(1), true)),
            ),
        ],
    );

    let snap = NetworkSnapshot::new()
        .with_layer1(r1_r2_r3_l1())
        .with_device("r1", r1)
        .with_device("r2", r2)
        .with_device("r3", r3);

    let dp = Dataplane::from_snapshot(&snap);
    assert!(dp.report().converged, "OSPFv3 should converge");

    let routes = rib_routes(&dp, "r1", "2001:db8:30::/64");
    assert_eq!(routes.len(), 1);
    assert_eq!(routes[0].protocol, RouteProtocol::OspfInterArea);
    assert_eq!(routes[0].admin_distance, OSPF_ADMIN_DISTANCE);
    assert_eq!(
        routes[0].next_hop,
        RibNextHop::InterfaceAndIp {
            interface: "GigabitEthernet0/0".to_string(),
            address: IpAddr::V6(v6_addr("fe80::2")),
        }
    );

    assert_v6_hops(
        &dp,
        "r1",
        "2001:db8:10::1",
        "2001:db8:30::1",
        &["r1", "r2", "r3"],
    );
    assert_sym_v6_accepted(
        &dp,
        &StartLocation::node_vrf("r1", DEFAULT_VRF),
        "2001:db8:10::/64",
        "2001:db8:30::1/128",
    );
}

#[test]
fn ospfv3_redistribute_static_installs_ospf_e2() {
    let mut r1 = build_ospfv3_router(
        "r1",
        Ipv4Addr::new(1, 1, 1, 1),
        &[(
            "GigabitEthernet0/0",
            &["2001:db8:12::1/64"],
            Some((0, Some(5), false)),
        )],
    );
    r1.neutral.routing.ospfv3_processes[0].redistribute_static = true;
    r1.neutral.routing.static_routes.push(static_route(
        DEFAULT_VRF,
        "2001:db8:99::/48",
        StaticRouteNextHop::Discard,
    ));

    let r2 = build_ospfv3_router(
        "r2",
        Ipv4Addr::new(2, 2, 2, 2),
        &[(
            "GigabitEthernet0/0",
            &["2001:db8:12::2/64"],
            Some((0, Some(5), false)),
        )],
    );

    let dp = dataplane_from_devices([("r1", r1), ("r2", r2)]);
    assert!(dp.report().converged);
    let routes = rib_routes(&dp, "r2", "2001:db8:99::/48");
    assert_eq!(routes[0].protocol, RouteProtocol::OspfE2);
    assert_eq!(routes[0].admin_distance, OSPF_ADMIN_DISTANCE);
}

#[test]
fn multi_as_mp_bgp_ipv6_ebgp_ibgp_policy_and_link_local_next_hop() {
    let mut r1_model = build_bgp_v6_model(
        "r1",
        &[
            ("Loopback0", "2001:db8:100::1/48"),
            ("GigabitEthernet0/0", "fe80::1/64"),
        ],
        65001,
        Some(Ipv4Addr::new(1, 1, 1, 1)),
        &["2001:db8:100::/48", "2001:db8:200::/48"],
        &[("fe80::2", 65002)],
    );
    r1_model
        .interfaces
        .get_mut("Loopback0")
        .expect("lo0")
        .l3_mut()
        .ipv6_addresses
        .push(v6_pfx("2001:db8:200::1/48"));

    let mut r2_model = build_bgp_v6_model(
        "r2",
        &[
            ("GigabitEthernet0/0", "fe80::2/64"),
            ("GigabitEthernet0/1", "2001:db8:23::1/64"),
        ],
        65002,
        Some(Ipv4Addr::new(2, 2, 2, 2)),
        &[],
        &[("fe80::1", 65001), ("2001:db8:23::2", 65002)],
    );
    insert_prefix_list(
        &mut r2_model,
        "ALLOW_100",
        vec![pl_entry(10, "2001:db8:100::/48", None)],
    );
    let mut stmt = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    stmt.sequence = Some(10);
    stmt.match_prefix_lists.push("ALLOW_100".to_string());
    stmt.set_local_preference = Some(250);
    insert_policy(&mut r2_model, "FILTER_IN", vec![stmt]);
    let v6_nbrs = &mut r2_model.routing.bgp_processes[0]
        .ipv6_unicast
        .as_mut()
        .expect("v6")
        .activated_neighbors;
    v6_nbrs[0].route_policy_in = Some("FILTER_IN".to_string());
    v6_nbrs[1].next_hop_self = true;

    let r3_model = build_bgp_v6_model(
        "r3",
        &[
            ("GigabitEthernet0/0", "2001:db8:23::2/64"),
            ("Loopback0", "2001:db8:300::1/64"),
        ],
        65002,
        Some(Ipv4Addr::new(3, 3, 3, 3)),
        &["2001:db8:300::/64"],
        &[("2001:db8:23::1", 65002)],
    );

    let snap = NetworkSnapshot::new()
        .with_layer1(r1_r2_r3_l1())
        .with_device("r1", from_model(r1_model))
        .with_device("r2", from_model(r2_model))
        .with_device("r3", from_model(r3_model));

    let dp = Dataplane::from_snapshot(&snap);
    assert!(dp.report().converged, "MP-BGP IPv6 should converge");

    let r2_route = &rib_routes(&dp, "r2", "2001:db8:100::/48")[0];
    assert_eq!(r2_route.protocol, RouteProtocol::Ebgp);
    assert_eq!(r2_route.admin_distance, EBGP_ADMIN_DISTANCE);
    assert_eq!(
        r2_route.next_hop,
        RibNextHop::InterfaceAndIp {
            interface: "GigabitEthernet0/0".to_string(),
            address: IpAddr::V6(v6_addr("fe80::1")),
        }
    );
    assert!(
        !rib_has(&dp, "r2", "2001:db8:200::/48"),
        "p200 should be filtered by FILTER_IN"
    );

    let r2_bgp = bgp_route(&dp, "r2", "2001:db8:100::/48");
    assert_eq!(
        (r2_bgp.local_preference, r2_bgp.as_path.as_slice()),
        (250, &[65001][..])
    );

    let r3_route = &rib_routes(&dp, "r3", "2001:db8:100::/48")[0];
    assert_eq!(
        (r3_route.protocol, r3_route.admin_distance),
        (RouteProtocol::Ibgp, IBGP_ADMIN_DISTANCE)
    );
    let r3_bgp = bgp_route(&dp, "r3", "2001:db8:100::/48");
    assert_eq!(
        (r3_bgp.local_preference, r3_bgp.as_path.as_slice()),
        (250, &[65001][..])
    );

    assert_v6_hops(
        &dp,
        "r3",
        "2001:db8:300::1",
        "2001:db8:100::1",
        &["r3", "r2", "r1"],
    );
    assert_sym_v6_accepted(
        &dp,
        &StartLocation::node_vrf("r3", DEFAULT_VRF),
        "2001:db8:300::/64",
        "2001:db8:100::1/128",
    );
}

#[test]
fn mp_bgp_ipv6_as_path_loop_detection_blocks_own_as() {
    let r1 = build_bgp_v6_model(
        "r1",
        &[
            ("GigabitEthernet0/0", "2001:db8:12::1/64"),
            ("Loopback0", "2001:db8:1::1/64"),
        ],
        65001,
        None,
        &["2001:db8:1::/64"],
        &[("2001:db8:12::2", 65002)],
    );
    let r2 = build_bgp_v6_model(
        "r2",
        &[("GigabitEthernet0/0", "2001:db8:12::2/64")],
        65002,
        None,
        &[],
        &[("2001:db8:12::1", 65001)],
    );

    let dp = dataplane_from_devices([("r1", from_model(r1)), ("r2", from_model(r2))]);
    assert!(dp.report().converged);
    let r1_bgp = bgp_route(&dp, "r1", "2001:db8:1::/64");
    assert!(r1_bgp.locally_originated && r1_bgp.as_path.is_empty());
    let r2_bgp = bgp_route(&dp, "r2", "2001:db8:1::/64");
    assert!(!r2_bgp.locally_originated && r2_bgp.as_path == vec![65001]);
}

fn assert_lossless_v6_roundtrip(platform: Platform, raw: &str) -> NeutralDeviceConfig {
    let lowered = parse_device(platform, raw);
    assert!(
        lowered.residual.is_empty(),
        "expected empty residual for {platform:?}, got:\n{:?}",
        lowered
            .residual
            .tree
            .lines(lowered.residual.tree.root, false)
    );
    let rendered = render_platform(&lowered, platform);
    let re_lowered = parse_device(platform, &rendered);
    assert_eq!(
        lowered.neutral, re_lowered.neutral,
        "model mismatch after {platform:?} round-trip:\n--- rendered ---\n{rendered}"
    );
    assert!(
        re_lowered.residual.is_empty(),
        "expected empty residual after re-lowering {platform:?}"
    );
    lowered
}

fn assert_v6_bgp_nbr<'a>(
    dev: &'a NeutralDeviceConfig,
    net: Option<&str>,
    nhs: bool,
    pol_in: Option<&str>,
    pol_out: Option<&str>,
) -> &'a BgpIpv6UnicastConfig {
    let v6_bgp = dev.neutral.routing.bgp_processes[0]
        .ipv6_unicast
        .as_ref()
        .expect("BGP IPv6 unicast");
    if let Some(n) = net {
        assert_eq!(v6_bgp.networks, vec![v6_pfx(n)]);
    }
    assert_eq!(v6_bgp.activated_neighbors.len(), 1);
    let nbr = &v6_bgp.activated_neighbors[0];
    assert_eq!(nbr.next_hop_self, nhs);
    assert_eq!(nbr.route_policy_in.as_deref(), pol_in);
    assert_eq!(nbr.route_policy_out.as_deref(), pol_out);
    v6_bgp
}

#[test]
fn lossless_roundtrip_cisco_ios_ipv6_routing() {
    let raw = "\
hostname ios-v6-r1
interface GigabitEthernet0/0
 ipv6 address 2001:db8:12::1/64
 ipv6 ospf 1 area 0
 ipv6 ospf cost 10
interface Loopback0
 ipv6 address 2001:db8:1::1/64
 ipv6 ospf 1 area 0
ipv6 router ospf 1
 router-id 1.1.1.1
 passive-interface Loopback0
 redistribute static
router bgp 65001
 bgp router-id 1.1.1.1
 neighbor 2001:db8:12::2 remote-as 65002
 address-family ipv6 unicast
  network 2001:db8:1::/64
  neighbor 2001:db8:12::2 activate
  neighbor 2001:db8:12::2 next-hop-self
  neighbor 2001:db8:12::2 route-map RM_IN in
  neighbor 2001:db8:12::2 route-map RM_OUT out
  redistribute connected
  redistribute static
  exit-address-family
";
    let lowered = assert_lossless_v6_roundtrip(Platform::CiscoIos, raw);
    assert_eq!(lowered.neutral.routing.ospfv3_processes.len(), 1);
    assert_eq!(
        lowered.neutral.routing.ospfv3_processes[0].router_id,
        Some(Ipv4Addr::new(1, 1, 1, 1))
    );
    assert!(lowered.neutral.routing.ospfv3_processes[0].redistribute_static);
    let iface_cfg = lowered.neutral.interfaces["GigabitEthernet0/0"]
        .ospfv3()
        .expect("Gi0/0 OSPFv3 config");
    assert_eq!(iface_cfg.process_id, "1");
    assert_eq!(iface_cfg.area, 0);
    assert_eq!(iface_cfg.cost, Some(10));

    let v6_bgp = assert_v6_bgp_nbr(
        &lowered,
        Some("2001:db8:1::/64"),
        true,
        Some("RM_IN"),
        Some("RM_OUT"),
    );
    assert!(v6_bgp.redistribute_connected);
    assert!(v6_bgp.redistribute_static);
}

#[test]
fn lossless_roundtrip_arista_eos_ipv6_routing() {
    let raw = "\
hostname eos-v6-r1
interface Ethernet1
 ipv6 address 2001:db8:12::1/64
 ipv6 ospf 1 area 0
 ipv6 ospf cost 20
ipv6 router ospf 1
 router-id 2.2.2.2
 redistribute connected
router bgp 65002
 router-id 2.2.2.2
 neighbor 2001:db8:12::2 remote-as 65001
 address-family ipv6 unicast
  network 2001:db8:2::/64
  neighbor 2001:db8:12::2 activate
  neighbor 2001:db8:12::2 route-map EOS_IN in
";
    let lowered = assert_lossless_v6_roundtrip(Platform::AristaEos, raw);
    assert_eq!(lowered.neutral.routing.ospfv3_processes.len(), 1);
    assert!(lowered.neutral.routing.ospfv3_processes[0].redistribute_connected);
    assert_eq!(
        lowered.neutral.interfaces["Ethernet1"]
            .ospfv3()
            .and_then(|c| c.cost),
        Some(20)
    );
    assert_v6_bgp_nbr(
        &lowered,
        Some("2001:db8:2::/64"),
        false,
        Some("EOS_IN"),
        None,
    );
}

#[test]
fn lossless_roundtrip_cisco_nxos_ipv6_routing() {
    let raw = "\
hostname nxos-v6-r1
interface Ethernet1/1
 ipv6 address 2001:db8:12::1/64
 ipv6 router ospfv3 1 area 0
 ospfv3 cost 15
router ospfv3 1
 router-id 3.3.3.3
 redistribute direct
router bgp 65003
 router-id 3.3.3.3
 address-family ipv6 unicast
  network 2001:db8:3::/64
  redistribute static
 neighbor 2001:db8:12::2
  remote-as 65001
  address-family ipv6 unicast
   route-map NX_IN in
   route-map NX_OUT out
   next-hop-self
";
    let lowered = assert_lossless_v6_roundtrip(Platform::CiscoNxos, raw);
    assert_eq!(lowered.neutral.routing.ospfv3_processes.len(), 1);
    assert!(lowered.neutral.routing.ospfv3_processes[0].redistribute_connected);
    assert_eq!(
        lowered.neutral.interfaces["Ethernet1/1"]
            .ospfv3()
            .expect("NX-OS OSPFv3 iface")
            .cost,
        Some(15)
    );
    let v6_bgp = assert_v6_bgp_nbr(
        &lowered,
        Some("2001:db8:3::/64"),
        true,
        Some("NX_IN"),
        Some("NX_OUT"),
    );
    assert!(v6_bgp.redistribute_static);
}

#[test]
fn lossless_roundtrip_juniper_junos_ipv6_routing() {
    let raw = "\
set system host-name junos-v6-r1
set routing-options autonomous-system 65004
set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:12::1/64
set interfaces lo0 unit 0 family inet6 address 2001:db8:4::1/128
set protocols ospf3 router-id 4.4.4.4
set protocols ospf3 area 0.0.0.0 interface ge-0/0/0.0 metric 25
set protocols ospf3 area 0.0.0.0 interface lo0.0 passive
set protocols bgp group EBGP_V6 type external
set protocols bgp group EBGP_V6 family inet6 unicast
set protocols bgp group EBGP_V6 neighbor 2001:db8:12::2 peer-as 65001
set protocols bgp group EBGP_V6 neighbor 2001:db8:12::2 import POL_IN
set protocols bgp group EBGP_V6 neighbor 2001:db8:12::2 export POL_OUT
";
    let lowered = assert_lossless_v6_roundtrip(Platform::JuniperJunos, raw);
    assert_eq!(lowered.neutral.routing.ospfv3_processes.len(), 1);
    assert_eq!(
        lowered.neutral.routing.ospfv3_processes[0].router_id,
        Some(Ipv4Addr::new(4, 4, 4, 4))
    );
    assert_eq!(
        lowered.neutral.interfaces["ge-0/0/0.0"]
            .ospfv3()
            .and_then(|c| c.cost),
        Some(25)
    );
    assert!(
        lowered.neutral.interfaces["lo0.0"]
            .ospfv3()
            .is_some_and(|c| c.passive)
    );
    let v6_bgp = assert_v6_bgp_nbr(&lowered, None, false, Some("POL_IN"), Some("POL_OUT"));
    assert_eq!(
        v6_bgp.activated_neighbors[0].peer_ip,
        v6_addr("2001:db8:12::2")
    );
}

#[test]
fn end_to_end_ios_configs_converge_ospfv3_and_forward_ipv6_traffic() {
    let make_ios_v6 = |host, lo, eth, rid| {
        format!(
            "\
hostname {host}
interface Loopback0
 ipv6 address {lo}
 ipv6 ospf 1 area 0
interface GigabitEthernet0/0
 ipv6 address {eth}
 ipv6 ospf 1 area 0
 ipv6 ospf cost 10
ipv6 router ospf 1
 router-id {rid}
 passive-interface Loopback0
"
        )
    };
    let r1 = make_ios_v6(
        "ios-r1",
        "2001:db8:a::1/64",
        "2001:db8:ab::1/64",
        "10.0.0.1",
    );
    let r2 = make_ios_v6(
        "ios-r2",
        "2001:db8:b::1/64",
        "2001:db8:ab::2/64",
        "10.0.0.2",
    );
    let dp = dataplane_from_configs(
        Platform::CiscoIos,
        [("ios-r1", r1.as_str()), ("ios-r2", r2.as_str())],
    );
    assert!(dp.report().converged);
    assert_v6_hops(
        &dp,
        "ios-r1",
        "2001:db8:a::1",
        "2001:db8:b::1",
        &["ios-r1", "ios-r2"],
    );
}

#[test]
fn ipv4_only_snapshot_does_not_activate_ipv6_dynamic_protocols() {
    let r1 = model_with_ifaces("r1", &[("GigabitEthernet0/0", "192.0.2.1/30")]);
    let snap = NetworkSnapshot::new().with_device("r1", from_model(r1));
    assert!(!hier_config_dataplane::ipv6_routing::has_ospfv3(&snap));
    assert!(!hier_config_dataplane::ipv6_routing::has_bgp_v6(&snap));
}
