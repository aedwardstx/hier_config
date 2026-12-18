//! Integration tests for Phase 3: Dynamic IPv6 routing (`OSPFv3` + MP-BGP `ipv6 unicast`)
//! control-plane convergence, `TracerouteEngine` + `SymbolicReachabilityEngine` parity,
//! and lossless same-vendor codec round-trips for IOS, EOS, NX-OS, and Junos.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use hier_config_codecs::{lower_tree, render_tree};
use hier_config_core::{Platform, Tree};
use hier_config_dataplane::{
    BddArena, Dataplane, EBGP_ADMIN_DISTANCE, Flow, FlowDisposition, HeaderSpace,
    IBGP_ADMIN_DISTANCE, OSPF_ADMIN_DISTANCE, RibNextHop, RouteProtocol, StartLocation,
    SymbolicReachabilityEngine, TcpFlags, TracerouteEngine,
};
use hier_config_ir::{
    AclAction, BgpIpv6Neighbor, BgpIpv6UnicastConfig, BgpNeighbor, BgpProcess, DEFAULT_VRF,
    IpPrefix, Ipv6Prefix, NeutralConfig, NeutralDeviceConfig, NeutralInterface,
    Ospfv3InterfaceConfig, Ospfv3Process, PrefixList, PrefixListEntry, RenderMode, RoutePolicy,
    RoutePolicyAction, RoutePolicyStatement, StaticRoute, StaticRouteNextHop,
};
use hier_config_topology::{Layer1Topology, NetworkSnapshot, NodeInterface};

fn v6_prefix(s: &str) -> Ipv6Prefix {
    s.parse::<Ipv6Prefix>().expect("valid IPv6 prefix")
}

fn hs_v6_prefix(s: &str) -> hier_config_dataplane::IpPrefix {
    let p = v6_prefix(s);
    hier_config_dataplane::IpPrefix::V6(
        hier_config_dataplane::Ipv6Prefix::new(p.addr(), p.prefix_len()).expect("valid hs v6"),
    )
}

fn v6_addr(s: &str) -> Ipv6Addr {
    s.parse::<Ipv6Addr>().expect("valid IPv6 address")
}

fn make_v6_flow(src: &str, dst: &str) -> Flow {
    Flow {
        src_ip: IpAddr::V6(v6_addr(src)),
        dst_ip: IpAddr::V6(v6_addr(dst)),
        ip_protocol: 6,
        src_port: 49_152,
        dst_port: 443,
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags: TcpFlags::from_bits(TcpFlags::SYN),
    }
}

type Ospfv3IfaceSpec<'a> = (&'a str, Vec<&'a str>, Option<(u32, Option<u32>, bool)>);

fn build_ospfv3_router(
    hostname: &str,
    router_id: Ipv4Addr,
    ifaces: Vec<Ospfv3IfaceSpec<'_>>,
) -> NeutralDeviceConfig {
    let mut model = NeutralConfig::new();
    model.system.hostname = Some(hostname.to_string());
    let mut proc = Ospfv3Process::new("1");
    proc.router_id = Some(router_id);
    model.routing.ospfv3_processes.push(proc);

    for (name, addrs, ospfv3_spec) in ifaces {
        let mut iface = NeutralInterface::new(name);
        for a in addrs {
            iface.l3_mut().ipv6_addresses.push(v6_prefix(a));
        }
        if let Some((area, cost, passive)) = ospfv3_spec {
            let mut cfg = Ospfv3InterfaceConfig::new("1", area);
            cfg.cost = cost;
            cfg.passive = passive;
            iface.protocols_mut().ospfv3 = Some(cfg);
        }
        model.interfaces.insert(name.to_string(), iface);
    }

    NeutralDeviceConfig::from_model(model)
}

#[test]
#[allow(clippy::too_many_lines)]
fn multi_router_ospfv3_convergence_with_link_local_and_symbolic_parity() {
    // 3-router OSPFv3 topology:
    //   r1 (area 0) --fe80::1/64 <-> fe80::2/64-- r2 (ABR: area 0 & area 1) --2001:db8:23::1/64 <-> 2001:db8:23::2/64-- r3 (area 1)
    // r1 owns passive LAN 2001:db8:10::1/64 (area 0)
    // r3 owns passive LAN 2001:db8:30::1/64 (area 1)
    let r1 = build_ospfv3_router(
        "r1",
        Ipv4Addr::new(1, 1, 1, 1),
        vec![
            (
                "Loopback0",
                vec!["2001:db8:10::1/64"],
                Some((0, Some(1), true)),
            ),
            (
                "GigabitEthernet0/0",
                vec!["fe80::1/64"],
                Some((0, Some(10), false)),
            ),
        ],
    );
    let r2 = build_ospfv3_router(
        "r2",
        Ipv4Addr::new(2, 2, 2, 2),
        vec![
            (
                "GigabitEthernet0/0",
                vec!["fe80::2/64"],
                Some((0, Some(10), false)),
            ),
            (
                "GigabitEthernet0/1",
                vec!["2001:db8:23::1/64"],
                Some((1, Some(10), false)),
            ),
        ],
    );
    let r3 = build_ospfv3_router(
        "r3",
        Ipv4Addr::new(3, 3, 3, 3),
        vec![
            (
                "GigabitEthernet0/0",
                vec!["2001:db8:23::2/64"],
                Some((1, Some(10), false)),
            ),
            (
                "Loopback0",
                vec!["2001:db8:30::1/64"],
                Some((1, Some(1), true)),
            ),
        ],
    );

    let mut l1 = Layer1Topology::new();
    l1.add_bidirectional_edge(
        NodeInterface::new("r1", "GigabitEthernet0/0"),
        NodeInterface::new("r2", "GigabitEthernet0/0"),
    );
    l1.add_bidirectional_edge(
        NodeInterface::new("r2", "GigabitEthernet0/1"),
        NodeInterface::new("r3", "GigabitEthernet0/0"),
    );

    let snap = NetworkSnapshot::new()
        .with_layer1(l1)
        .with_device("r1", r1)
        .with_device("r2", r2)
        .with_device("r3", r3);

    let dp = Dataplane::from_snapshot(&snap);
    assert!(dp.report().converged, "OSPFv3 should converge");

    // Verify r1 learned r3's area-1 prefix as OspfInterArea (AD 110) with link-local InterfaceAndIp next-hop.
    let r1_rib = dp.vrf_rib("r1", DEFAULT_VRF).expect("r1 default RIB");
    let dst_prefix = IpPrefix::V6(v6_prefix("2001:db8:30::/64"));
    let routes = r1_rib
        .routes()
        .get(&dst_prefix)
        .expect("r1 should learn 2001:db8:30::/64 via OSPFv3");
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

    // Concrete IPv6 TracerouteEngine from r1 -> r3's 2001:db8:30::1.
    let start = StartLocation::node_vrf("r1", DEFAULT_VRF);
    let flow = make_v6_flow("2001:db8:10::1", "2001:db8:30::1");
    let traces = TracerouteEngine::new(&dp).trace(&start, flow);
    assert_eq!(traces.len(), 1);
    assert_eq!(traces[0].disposition, FlowDisposition::Accepted);
    let hop_nodes: Vec<&str> = traces[0].hops.iter().map(|h| h.node.as_str()).collect();
    assert_eq!(hop_nodes, vec!["r1", "r2", "r3"]);

    // SymbolicReachabilityEngine agreement on IPv6 destination 2001:db8:30::1/128.
    let mut arena = BddArena::new();
    let src_bdd = HeaderSpace::encode_src_prefix(&mut arena, hs_v6_prefix("2001:db8:10::/64"))
        .expect("src bdd");
    let dst_bdd = HeaderSpace::encode_dst_prefix(&mut arena, hs_v6_prefix("2001:db8:30::1/128"))
        .expect("dst bdd");
    let query = arena.and(src_bdd, dst_bdd).expect("query bdd");
    let sym = SymbolicReachabilityEngine::new(&dp)
        .reachability(&mut arena, &start, query)
        .expect("symbolic IPv6 reachability should succeed");
    assert!(
        sym.dispositions().contains_key(&FlowDisposition::Accepted),
        "expected Accepted in symbolic IPv6 reachability, got {:?}",
        sym.dispositions().keys().collect::<Vec<_>>()
    );
    assert_eq!(sym.dispositions().len(), 1);
}

#[test]
fn ospfv3_redistribute_static_installs_ospf_e2() {
    let mut r1 = build_ospfv3_router(
        "r1",
        Ipv4Addr::new(1, 1, 1, 1),
        vec![(
            "GigabitEthernet0/0",
            vec!["2001:db8:12::1/64"],
            Some((0, Some(5), false)),
        )],
    );
    r1.neutral.routing.ospfv3_processes[0].redistribute_static = true;
    r1.neutral.routing.static_routes.push(StaticRoute {
        vrf: DEFAULT_VRF.to_string(),
        prefix: IpPrefix::V6(v6_prefix("2001:db8:99::/48")),
        next_hop: StaticRouteNextHop::Discard,
        admin_distance: None,
        tag: None,
        track_id: None,
        as_path: Vec::new(),
        color: None,
        color2: None,
        no_resolve: false,
    });

    let r2 = build_ospfv3_router(
        "r2",
        Ipv4Addr::new(2, 2, 2, 2),
        vec![(
            "GigabitEthernet0/0",
            vec!["2001:db8:12::2/64"],
            Some((0, Some(5), false)),
        )],
    );

    let snap = NetworkSnapshot::new()
        .with_device("r1", r1)
        .with_device("r2", r2);

    let dp = Dataplane::from_snapshot(&snap);
    assert!(dp.report().converged);
    let r2_rib = dp.vrf_rib("r2", DEFAULT_VRF).expect("r2 RIB");
    let ext_prefix = IpPrefix::V6(v6_prefix("2001:db8:99::/48"));
    let routes = r2_rib
        .routes()
        .get(&ext_prefix)
        .expect("r2 should learn redistributed static IPv6 route");
    assert_eq!(routes[0].protocol, RouteProtocol::OspfE2);
    assert_eq!(routes[0].admin_distance, OSPF_ADMIN_DISTANCE);
}

#[test]
#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
fn multi_as_mp_bgp_ipv6_ebgp_ibgp_policy_and_link_local_next_hop() {
    // Multi-AS MP-BGP IPv6 topology:
    //   r1 (AS 65001) --eBGP over fe80::1/64 <-> fe80::2/64-- r2 (AS 65002) --iBGP over 2001:db8:23::1/64 <-> 2001:db8:23::2/64-- r3 (AS 65002)
    //
    // r1 advertises 2001:db8:100::/48 and 2001:db8:200::/48.
    // r2 applies inbound RoutePolicy `FILTER_IN`:
    //   - permits 2001:db8:100::/48 and sets local-preference 250
    //   - denies 2001:db8:200::/48 (implicit deny)
    // r2 sets `next-hop-self` toward iBGP peer r3 so r3 can forward to r2 without needing r1's link-local.

    // --- r1 (AS 65001) ---
    let mut r1_model = NeutralConfig::new();
    r1_model.system.hostname = Some("r1".to_string());
    let mut r1_lo0 = NeutralInterface::new("Loopback0");
    r1_lo0
        .l3_mut()
        .ipv6_addresses
        .push(v6_prefix("2001:db8:100::1/48"));
    r1_lo0
        .l3_mut()
        .ipv6_addresses
        .push(v6_prefix("2001:db8:200::1/48"));
    r1_model.interfaces.insert("Loopback0".to_string(), r1_lo0);
    let mut r1_eth0 = NeutralInterface::new("GigabitEthernet0/0");
    r1_eth0
        .l3_mut()
        .ipv6_addresses
        .push(v6_prefix("fe80::1/64"));
    r1_model
        .interfaces
        .insert("GigabitEthernet0/0".to_string(), r1_eth0);

    let mut r1_bgp = BgpProcess::new(65001);
    r1_bgp.router_id = Some(Ipv4Addr::new(1, 1, 1, 1));
    let mut r1_nbr = BgpNeighbor::new(IpAddr::V6(v6_addr("fe80::2")));
    r1_nbr.remote_as = Some(65002);
    r1_bgp.neighbors.insert(r1_nbr.peer_ip, r1_nbr);
    r1_bgp.ipv6_unicast = Some(BgpIpv6UnicastConfig {
        networks: vec![
            v6_prefix("2001:db8:100::/48"),
            v6_prefix("2001:db8:200::/48"),
        ],
        activated_neighbors: vec![BgpIpv6Neighbor::new(v6_addr("fe80::2"))],
        redistribute_connected: false,
        redistribute_static: false,
    });
    r1_model.routing.bgp_processes.push(r1_bgp);

    // --- r2 (AS 65002) ---
    let mut r2_model = NeutralConfig::new();
    r2_model.system.hostname = Some("r2".to_string());
    let mut r2_eth0 = NeutralInterface::new("GigabitEthernet0/0");
    r2_eth0
        .l3_mut()
        .ipv6_addresses
        .push(v6_prefix("fe80::2/64"));
    r2_model
        .interfaces
        .insert("GigabitEthernet0/0".to_string(), r2_eth0);
    let mut r2_eth1 = NeutralInterface::new("GigabitEthernet0/1");
    r2_eth1
        .l3_mut()
        .ipv6_addresses
        .push(v6_prefix("2001:db8:23::1/64"));
    r2_model
        .interfaces
        .insert("GigabitEthernet0/1".to_string(), r2_eth1);

    r2_model.policy_mut().prefix_lists.insert(
        "ALLOW_100".to_string(),
        PrefixList {
            name: "ALLOW_100".to_string(),
            entries: vec![PrefixListEntry {
                sequence: Some(10),
                action: AclAction::Permit,
                prefix: IpPrefix::V6(v6_prefix("2001:db8:100::/48")),
                min_prefix_len: None,
                max_prefix_len: None,
            }],
        },
    );
    let mut stmt = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    stmt.sequence = Some(10);
    stmt.match_prefix_lists.push("ALLOW_100".to_string());
    stmt.set_local_preference = Some(250);
    r2_model.policy_mut().route_policies.insert(
        "FILTER_IN".to_string(),
        RoutePolicy {
            name: "FILTER_IN".to_string(),
            statements: vec![stmt],
        },
    );

    let mut r2_bgp = BgpProcess::new(65002);
    r2_bgp.router_id = Some(Ipv4Addr::new(2, 2, 2, 2));
    let mut r2_ext_peer = BgpNeighbor::new(IpAddr::V6(v6_addr("fe80::1")));
    r2_ext_peer.remote_as = Some(65001);
    r2_bgp.neighbors.insert(r2_ext_peer.peer_ip, r2_ext_peer);
    let mut r2_int_peer = BgpNeighbor::new(IpAddr::V6(v6_addr("2001:db8:23::2")));
    r2_int_peer.remote_as = Some(65002);
    r2_bgp.neighbors.insert(r2_int_peer.peer_ip, r2_int_peer);

    let mut r2_v6_ext = BgpIpv6Neighbor::new(v6_addr("fe80::1"));
    r2_v6_ext.route_policy_in = Some("FILTER_IN".to_string());
    let mut r2_v6_int = BgpIpv6Neighbor::new(v6_addr("2001:db8:23::2"));
    r2_v6_int.next_hop_self = true;
    r2_bgp.ipv6_unicast = Some(BgpIpv6UnicastConfig {
        networks: Vec::new(),
        activated_neighbors: vec![r2_v6_ext, r2_v6_int],
        redistribute_connected: false,
        redistribute_static: false,
    });
    r2_model.routing.bgp_processes.push(r2_bgp);

    // --- r3 (AS 65002) ---
    let mut r3_model = NeutralConfig::new();
    r3_model.system.hostname = Some("r3".to_string());
    let mut r3_eth0 = NeutralInterface::new("GigabitEthernet0/0");
    r3_eth0
        .l3_mut()
        .ipv6_addresses
        .push(v6_prefix("2001:db8:23::2/64"));
    r3_model
        .interfaces
        .insert("GigabitEthernet0/0".to_string(), r3_eth0);
    let mut r3_lo0 = NeutralInterface::new("Loopback0");
    r3_lo0
        .l3_mut()
        .ipv6_addresses
        .push(v6_prefix("2001:db8:300::1/64"));
    r3_model.interfaces.insert("Loopback0".to_string(), r3_lo0);

    let mut r3_bgp = BgpProcess::new(65002);
    r3_bgp.router_id = Some(Ipv4Addr::new(3, 3, 3, 3));
    let mut r3_peer = BgpNeighbor::new(IpAddr::V6(v6_addr("2001:db8:23::1")));
    r3_peer.remote_as = Some(65002);
    r3_bgp.neighbors.insert(r3_peer.peer_ip, r3_peer);
    r3_bgp.ipv6_unicast = Some(BgpIpv6UnicastConfig {
        networks: vec![v6_prefix("2001:db8:300::/64")],
        activated_neighbors: vec![BgpIpv6Neighbor::new(v6_addr("2001:db8:23::1"))],
        redistribute_connected: false,
        redistribute_static: false,
    });
    r3_model.routing.bgp_processes.push(r3_bgp);

    let mut l1 = Layer1Topology::new();
    l1.add_bidirectional_edge(
        NodeInterface::new("r1", "GigabitEthernet0/0"),
        NodeInterface::new("r2", "GigabitEthernet0/0"),
    );
    l1.add_bidirectional_edge(
        NodeInterface::new("r2", "GigabitEthernet0/1"),
        NodeInterface::new("r3", "GigabitEthernet0/0"),
    );

    let snap = NetworkSnapshot::new()
        .with_layer1(l1)
        .with_device("r1", NeutralDeviceConfig::from_model(r1_model))
        .with_device("r2", NeutralDeviceConfig::from_model(r2_model))
        .with_device("r3", NeutralDeviceConfig::from_model(r3_model));

    let dp = Dataplane::from_snapshot(&snap);
    assert!(dp.report().converged, "MP-BGP IPv6 should converge");

    let p100 = IpPrefix::V6(v6_prefix("2001:db8:100::/48"));
    let p200 = IpPrefix::V6(v6_prefix("2001:db8:200::/48"));

    // r2 installs 2001:db8:100::/48 (eBGP, AD 20, fe80::1 bound to Gi0/0) and filters 2001:db8:200::/48.
    let r2_rib = dp.vrf_rib("r2", DEFAULT_VRF).expect("r2 RIB");
    let r2_route = &r2_rib.routes().get(&p100).expect("r2 has p100")[0];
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
        !r2_rib.routes().contains_key(&p200),
        "p200 should be filtered by FILTER_IN"
    );

    let r2_bgp_loc = dp.bgp_routes("r2", DEFAULT_VRF).expect("r2 BGP Loc-RIB");
    assert_eq!(r2_bgp_loc[&p100].local_preference, 250);
    assert_eq!(r2_bgp_loc[&p100].as_path, vec![65001]);

    // r3 learns 2001:db8:100::/48 via iBGP (AD 200) with local_preference 250 and next-hop-self.
    let r3_rib = dp.vrf_rib("r3", DEFAULT_VRF).expect("r3 RIB");
    let r3_route = &r3_rib.routes().get(&p100).expect("r3 has p100")[0];
    assert_eq!(r3_route.protocol, RouteProtocol::Ibgp);
    assert_eq!(r3_route.admin_distance, IBGP_ADMIN_DISTANCE);
    let r3_bgp_loc = dp.bgp_routes("r3", DEFAULT_VRF).expect("r3 BGP Loc-RIB");
    assert_eq!(r3_bgp_loc[&p100].local_preference, 250);
    assert_eq!(r3_bgp_loc[&p100].as_path, vec![65001]);

    // End-to-end concrete IPv6 traceroute from r3 -> r1's 2001:db8:100::1 traverses r3 -> r2 -> r1!
    let start = StartLocation::node_vrf("r3", DEFAULT_VRF);
    let flow = make_v6_flow("2001:db8:300::1", "2001:db8:100::1");
    let traces = TracerouteEngine::new(&dp).trace(&start, flow);
    assert_eq!(traces.len(), 1);
    assert_eq!(traces[0].disposition, FlowDisposition::Accepted);
    let hop_nodes: Vec<&str> = traces[0].hops.iter().map(|h| h.node.as_str()).collect();
    assert_eq!(hop_nodes, vec!["r3", "r2", "r1"]);

    // SymbolicReachabilityEngine agreement on r3 -> 2001:db8:100::1/128.
    let mut arena = BddArena::new();
    let src_bdd = HeaderSpace::encode_src_prefix(&mut arena, hs_v6_prefix("2001:db8:300::/64"))
        .expect("src bdd");
    let dst_bdd = HeaderSpace::encode_dst_prefix(&mut arena, hs_v6_prefix("2001:db8:100::1/128"))
        .expect("dst bdd");
    let query = arena.and(src_bdd, dst_bdd).expect("query bdd");
    let sym = SymbolicReachabilityEngine::new(&dp)
        .reachability(&mut arena, &start, query)
        .expect("symbolic IPv6 BGP reachability should succeed");
    assert!(sym.dispositions().contains_key(&FlowDisposition::Accepted));
    assert_eq!(sym.dispositions().len(), 1);
}

#[test]
fn mp_bgp_ipv6_as_path_loop_detection_blocks_own_as() {
    // 2-AS loop check: r1 (AS 65001) advertises 2001:db8:1::/64 to r2 (AS 65002),
    // r2 re-advertises back to r1; r1 must NOT accept its own AS 65001 back as an eBGP route.
    let mut r1_model = NeutralConfig::new();
    let mut r1_eth0 = NeutralInterface::new("GigabitEthernet0/0");
    r1_eth0
        .l3_mut()
        .ipv6_addresses
        .push(v6_prefix("2001:db8:12::1/64"));
    r1_model
        .interfaces
        .insert("GigabitEthernet0/0".to_string(), r1_eth0);
    let mut r1_lo0 = NeutralInterface::new("Loopback0");
    r1_lo0
        .l3_mut()
        .ipv6_addresses
        .push(v6_prefix("2001:db8:1::1/64"));
    r1_model.interfaces.insert("Loopback0".to_string(), r1_lo0);
    let mut r1_bgp = BgpProcess::new(65001);
    let mut n1 = BgpNeighbor::new(IpAddr::V6(v6_addr("2001:db8:12::2")));
    n1.remote_as = Some(65002);
    r1_bgp.neighbors.insert(n1.peer_ip, n1);
    r1_bgp.ipv6_unicast = Some(BgpIpv6UnicastConfig {
        networks: vec![v6_prefix("2001:db8:1::/64")],
        activated_neighbors: vec![BgpIpv6Neighbor::new(v6_addr("2001:db8:12::2"))],
        redistribute_connected: false,
        redistribute_static: false,
    });
    r1_model.routing.bgp_processes.push(r1_bgp);

    let mut r2_model = NeutralConfig::new();
    let mut r2_eth0 = NeutralInterface::new("GigabitEthernet0/0");
    r2_eth0
        .l3_mut()
        .ipv6_addresses
        .push(v6_prefix("2001:db8:12::2/64"));
    r2_model
        .interfaces
        .insert("GigabitEthernet0/0".to_string(), r2_eth0);
    let mut r2_bgp = BgpProcess::new(65002);
    let mut n2 = BgpNeighbor::new(IpAddr::V6(v6_addr("2001:db8:12::1")));
    n2.remote_as = Some(65001);
    r2_bgp.neighbors.insert(n2.peer_ip, n2);
    r2_bgp.ipv6_unicast = Some(BgpIpv6UnicastConfig {
        networks: Vec::new(),
        activated_neighbors: vec![BgpIpv6Neighbor::new(v6_addr("2001:db8:12::1"))],
        redistribute_connected: false,
        redistribute_static: false,
    });
    r2_model.routing.bgp_processes.push(r2_bgp);

    let snap = NetworkSnapshot::new()
        .with_device("r1", NeutralDeviceConfig::from_model(r1_model))
        .with_device("r2", NeutralDeviceConfig::from_model(r2_model));

    let dp = Dataplane::from_snapshot(&snap);
    assert!(dp.report().converged);
    let p1 = IpPrefix::V6(v6_prefix("2001:db8:1::/64"));
    let r1_bgp_loc = dp.bgp_routes("r1", DEFAULT_VRF).expect("r1 BGP Loc-RIB");
    assert!(r1_bgp_loc[&p1].locally_originated);
    assert_eq!(r1_bgp_loc[&p1].as_path, Vec::<u32>::new());
    let r2_bgp_loc = dp.bgp_routes("r2", DEFAULT_VRF).expect("r2 BGP Loc-RIB");
    assert!(!r2_bgp_loc[&p1].locally_originated);
    assert_eq!(r2_bgp_loc[&p1].as_path, vec![65001]);
}

fn assert_lossless_v6_roundtrip(platform: Platform, raw: &str) -> NeutralDeviceConfig {
    let tree = Tree::from_str(platform, raw).expect("parse vendor config");
    let lowered = lower_tree(&tree).expect("lower vendor config");
    assert!(
        lowered.residual.is_empty(),
        "expected empty residual for {platform:?}, got:\n{:?}",
        lowered
            .residual
            .tree
            .lines(lowered.residual.tree.root, false)
    );
    let rendered =
        render_tree(&lowered, platform, RenderMode::Strict).expect("strict render vendor config");
    let re_lowered = lower_tree(&rendered.tree).expect("re-lower rendered vendor config");
    assert_eq!(
        lowered.neutral,
        re_lowered.neutral,
        "model mismatch after {platform:?} round-trip:\n--- rendered ---\n{:?}",
        rendered.tree.lines(rendered.tree.root, false)
    );
    assert!(
        re_lowered.residual.is_empty(),
        "expected empty residual after re-lowering {platform:?}, got:\n{:?}",
        re_lowered
            .residual
            .tree
            .lines(re_lowered.residual.tree.root, false)
    );
    lowered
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

    let v6_bgp = lowered.neutral.routing.bgp_processes[0]
        .ipv6_unicast
        .as_ref()
        .expect("IOS BGP IPv6 unicast");
    assert_eq!(v6_bgp.networks, vec![v6_prefix("2001:db8:1::/64")]);
    assert_eq!(v6_bgp.activated_neighbors.len(), 1);
    assert!(v6_bgp.activated_neighbors[0].next_hop_self);
    assert_eq!(
        v6_bgp.activated_neighbors[0].route_policy_in.as_deref(),
        Some("RM_IN")
    );
    assert_eq!(
        v6_bgp.activated_neighbors[0].route_policy_out.as_deref(),
        Some("RM_OUT")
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
    let v6_bgp = lowered.neutral.routing.bgp_processes[0]
        .ipv6_unicast
        .as_ref()
        .expect("EOS BGP IPv6 unicast");
    assert_eq!(v6_bgp.networks, vec![v6_prefix("2001:db8:2::/64")]);
    assert_eq!(
        v6_bgp.activated_neighbors[0].route_policy_in.as_deref(),
        Some("EOS_IN")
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
    let iface_cfg = lowered.neutral.interfaces["Ethernet1/1"]
        .ospfv3()
        .expect("NX-OS OSPFv3 iface");
    assert_eq!(iface_cfg.cost, Some(15));
    let v6_bgp = lowered.neutral.routing.bgp_processes[0]
        .ipv6_unicast
        .as_ref()
        .expect("NX-OS BGP IPv6 unicast");
    assert_eq!(v6_bgp.networks, vec![v6_prefix("2001:db8:3::/64")]);
    assert!(v6_bgp.redistribute_static);
    assert_eq!(v6_bgp.activated_neighbors.len(), 1);
    assert!(v6_bgp.activated_neighbors[0].next_hop_self);
    assert_eq!(
        v6_bgp.activated_neighbors[0].route_policy_in.as_deref(),
        Some("NX_IN")
    );
    assert_eq!(
        v6_bgp.activated_neighbors[0].route_policy_out.as_deref(),
        Some("NX_OUT")
    );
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
    let v6_bgp = lowered.neutral.routing.bgp_processes[0]
        .ipv6_unicast
        .as_ref()
        .expect("Junos BGP IPv6 unicast");
    assert_eq!(v6_bgp.activated_neighbors.len(), 1);
    assert_eq!(
        v6_bgp.activated_neighbors[0].peer_ip,
        v6_addr("2001:db8:12::2")
    );
    assert_eq!(
        v6_bgp.activated_neighbors[0].route_policy_in.as_deref(),
        Some("POL_IN")
    );
    assert_eq!(
        v6_bgp.activated_neighbors[0].route_policy_out.as_deref(),
        Some("POL_OUT")
    );
}

#[test]
fn end_to_end_ios_configs_converge_ospfv3_and_forward_ipv6_traffic() {
    let r1_cfg = "\
hostname ios-r1
interface Loopback0
 ipv6 address 2001:db8:a::1/64
 ipv6 ospf 1 area 0
interface GigabitEthernet0/0
 ipv6 address 2001:db8:ab::1/64
 ipv6 ospf 1 area 0
 ipv6 ospf cost 10
ipv6 router ospf 1
 router-id 10.0.0.1
 passive-interface Loopback0
";
    let r2_cfg = "\
hostname ios-r2
interface Loopback0
 ipv6 address 2001:db8:b::1/64
 ipv6 ospf 1 area 0
interface GigabitEthernet0/0
 ipv6 address 2001:db8:ab::2/64
 ipv6 ospf 1 area 0
 ipv6 ospf cost 10
ipv6 router ospf 1
 router-id 10.0.0.2
 passive-interface Loopback0
";
    let r1 = lower_tree(&Tree::from_str(Platform::CiscoIos, r1_cfg).expect("parse r1"))
        .expect("lower r1");
    let r2 = lower_tree(&Tree::from_str(Platform::CiscoIos, r2_cfg).expect("parse r2"))
        .expect("lower r2");

    let snap = NetworkSnapshot::new()
        .with_device("ios-r1", r1)
        .with_device("ios-r2", r2);
    let dp = Dataplane::from_snapshot(&snap);
    assert!(dp.report().converged);

    let start = StartLocation::node_vrf("ios-r1", DEFAULT_VRF);
    let flow = make_v6_flow("2001:db8:a::1", "2001:db8:b::1");
    let traces = TracerouteEngine::new(&dp).trace(&start, flow);
    assert_eq!(traces.len(), 1);
    assert_eq!(traces[0].disposition, FlowDisposition::Accepted);
    let hop_nodes: Vec<&str> = traces[0].hops.iter().map(|h| h.node.as_str()).collect();
    assert_eq!(hop_nodes, vec!["ios-r1", "ios-r2"]);
}

#[test]
fn ipv4_only_snapshot_does_not_activate_ipv6_dynamic_protocols() {
    let mut r1 = NeutralConfig::new();
    let mut eth0 = NeutralInterface::new("GigabitEthernet0/0");
    eth0.l3_mut()
        .ipv4_addresses
        .push("192.0.2.1/30".parse().expect("valid v4"));
    r1.interfaces.insert("GigabitEthernet0/0".to_string(), eth0);
    let snap = NetworkSnapshot::new().with_device("r1", NeutralDeviceConfig::from_model(r1));
    assert!(!hier_config_dataplane::ipv6_routing::has_ospfv3(&snap));
    assert!(!hier_config_dataplane::ipv6_routing::has_bgp_v6(&snap));
}
