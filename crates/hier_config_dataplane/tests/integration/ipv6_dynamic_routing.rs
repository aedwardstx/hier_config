//! Integration tests for Phase 3: Dynamic IPv6 routing (`OSPFv3` + MP-BGP `ipv6 unicast`)
//! control-plane convergence, `TracerouteEngine` + `SymbolicReachabilityEngine` parity,
//! and lossless same-vendor codec round-trips for IOS, EOS, NX-OS, and Junos.

use std::net::{IpAddr, Ipv4Addr};

use hier_config_core::Platform;
use hier_config_dataplane::{Dataplane, FlowDisposition, StartLocation};
use hier_config_ir::{
    BgpIpv6Neighbor, BgpIpv6UnicastConfig, BgpProcess, DEFAULT_VRF, NeutralConfig,
    NeutralDeviceConfig, NeutralInterface, Ospfv3InterfaceConfig, Ospfv3Process, RoutePolicyAction,
};
use hier_config_route_arena::{
    EBGP_ADMIN_DISTANCE, IBGP_ADMIN_DISTANCE, OSPF_ADMIN_DISTANCE, RibNextHop, RouteProtocol,
};
use hier_config_symbolic::{BddArena, Flow, HeaderSpace};
use hier_config_topology::NetworkSnapshot;

use crate::common::{
    add_pl, assert_empty_residual, assert_neutral_roundtrip, assert_rib_proto_ad,
    assert_trace_hops, bgp_route, dataplane_from_configs, dataplane_from_devices, from_model,
    hs_v6, insert_policy, l1_dp, make_bgp_neighbor, model_with_ifaces, parse_device, rib_has,
    rib_routes, rp_stmt, static_discard, sym_reach, tcp_flow_ip, v4a, v6_addr, v6_pfx,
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
    assert_trace_hops(dp, start_node, make_v6_flow(src, dst), expected);
}

fn assert_sym_v6_accepted(dp: &Dataplane, start: &StartLocation, src_cidr: &str, dst_cidr: &str) {
    let mut arena = BddArena::new();
    let src_bdd = HeaderSpace::encode_src_prefix(
        &mut arena,
        hier_config_symbolic::IpPrefix::V6(hs_v6(src_cidr)),
    )
    .expect("src bdd");
    let dst_bdd = HeaderSpace::encode_dst_prefix(
        &mut arena,
        hier_config_symbolic::IpPrefix::V6(hs_v6(dst_cidr)),
    )
    .expect("dst bdd");
    let query = arena.and(src_bdd, dst_bdd).expect("query bdd");
    let sym = sym_reach(dp, &mut arena, start, query);
    assert!(
        sym.dispositions().contains_key(&FlowDisposition::Accepted),
        "expected Accepted in symbolic IPv6 reachability, got {:?}",
        sym.dispositions().keys().collect::<Vec<_>>()
    );
    assert_eq!(sym.dispositions().len(), 1);
}

const R1_R2_R3_EDGES: &[(&str, &str, &str, &str)] = &[
    ("r1", "GigabitEthernet0/0", "r2", "GigabitEthernet0/0"),
    ("r2", "GigabitEthernet0/1", "r3", "GigabitEthernet0/0"),
];

/// `spec`: semicolon-separated `"<if>=<cidr>@<area>/<cost>[!]"`. `!` = passive.
fn ospfv3_dev(host: &str, rid: Ipv4Addr, spec: &str) -> NeutralDeviceConfig {
    let mut model = NeutralConfig::new();
    model.system.hostname = Some(host.to_string());
    let mut proc = Ospfv3Process::new("1");
    proc.router_id = Some(rid);
    model.routing_mut().ospfv3_processes.push(proc);
    for part in spec.split(';').map(str::trim).filter(|p| !p.is_empty()) {
        let (name, rest) = part.split_once('=').expect("if=rest");
        let (cidr, o_spec) = rest.split_once('@').expect("cidr@area/cost");
        let passive = o_spec.ends_with('!');
        let o_spec = o_spec.trim_end_matches('!');
        let (area, cost) = o_spec.split_once('/').expect("area/cost");
        let mut iface = NeutralInterface::new(name);
        iface.l3_mut().ipv6_addresses.push(v6_pfx(cidr));
        let mut cfg = Ospfv3InterfaceConfig::new("1", area.parse().expect("area"));
        cfg.cost = Some(cost.parse().expect("cost"));
        cfg.passive = passive;
        iface.protocols_mut().ospfv3 = Some(cfg);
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
        ..BgpIpv6UnicastConfig::default()
    });
    model.routing_mut().bgp_processes.push(bgp);
    model
}

#[test]
fn multi_router_ospfv3_convergence_with_link_local_and_symbolic_parity() {
    let r1 = ospfv3_dev(
        "r1",
        v4a(1, 1, 1, 1),
        "Loopback0=2001:db8:10::1/64@0/1!; GigabitEthernet0/0=fe80::1/64@0/10",
    );
    let r2 = ospfv3_dev(
        "r2",
        v4a(2, 2, 2, 2),
        "GigabitEthernet0/0=fe80::2/64@0/10; GigabitEthernet0/1=2001:db8:23::1/64@1/10",
    );
    let r3 = ospfv3_dev(
        "r3",
        v4a(3, 3, 3, 3),
        "GigabitEthernet0/0=2001:db8:23::2/64@1/10; Loopback0=2001:db8:30::1/64@1/1!",
    );

    let dp = l1_dp([("r1", r1), ("r2", r2), ("r3", r3)], R1_R2_R3_EDGES);
    assert!(dp.report().converged, "OSPFv3 should converge");

    let routes = rib_routes(&dp, "r1", "2001:db8:30::/64");
    assert_eq!(routes.len(), 1);
    assert_rib_proto_ad(
        &dp,
        "r1",
        "2001:db8:30::/64",
        RouteProtocol::OspfInterArea,
        OSPF_ADMIN_DISTANCE,
    );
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
    let mut r1 = ospfv3_dev(
        "r1",
        v4a(1, 1, 1, 1),
        "GigabitEthernet0/0=2001:db8:12::1/64@0/5",
    );
    r1.neutral.routing_mut().ospfv3_processes[0].redistribute_static = true;
    r1.neutral
        .routing_mut()
        .static_routes
        .push(static_discard(DEFAULT_VRF, "2001:db8:99::/48"));
    let r2 = ospfv3_dev(
        "r2",
        v4a(2, 2, 2, 2),
        "GigabitEthernet0/0=2001:db8:12::2/64@0/5",
    );

    let dp = dataplane_from_devices([("r1", r1), ("r2", r2)]);
    assert!(dp.report().converged);
    assert_rib_proto_ad(
        &dp,
        "r2",
        "2001:db8:99::/48",
        RouteProtocol::OspfE2,
        OSPF_ADMIN_DISTANCE,
    );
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
    add_pl(&mut r2_model, "ALLOW_100", "2001:db8:100::/48", None);
    let stmt = rp_stmt(RoutePolicyAction::Permit, |s| {
        s.sequence = Some(10);
        s.match_prefix_lists.push("ALLOW_100".to_string());
        s.set_local_preference = Some(250);
    });
    insert_policy(&mut r2_model, "FILTER_IN", vec![stmt]);
    let v6_nbrs = &mut r2_model.routing_mut().bgp_processes[0]
        .ipv6_unicast
        .as_mut()
        .expect("v6")
        .activated_neighbors;
    v6_nbrs[0].import_policy = Some("FILTER_IN".to_string());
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

    let dp = l1_dp(
        [
            ("r1", from_model(r1_model)),
            ("r2", from_model(r2_model)),
            ("r3", from_model(r3_model)),
        ],
        R1_R2_R3_EDGES,
    );
    assert!(dp.report().converged, "MP-BGP IPv6 should converge");

    let r2_route = &rib_routes(&dp, "r2", "2001:db8:100::/48")[0];
    assert_rib_proto_ad(
        &dp,
        "r2",
        "2001:db8:100::/48",
        RouteProtocol::Ebgp,
        EBGP_ADMIN_DISTANCE,
    );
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

    assert_rib_proto_ad(
        &dp,
        "r3",
        "2001:db8:100::/48",
        RouteProtocol::Ibgp,
        IBGP_ADMIN_DISTANCE,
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
    assert_empty_residual(&lowered, &format!("{platform:?}"));
    assert_neutral_roundtrip(&lowered, platform);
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
    assert_eq!(nbr.import_policy.as_deref(), pol_in);
    assert_eq!(nbr.export_policy.as_deref(), pol_out);
    v6_bgp
}

#[test]
fn lossless_roundtrip_cisco_ios_ipv6_routing() {
    let raw = "hostname ios-v6-r1\ninterface GigabitEthernet0/0\n ipv6 address 2001:db8:12::1/64\n ipv6 ospf 1 area 0\n ipv6 ospf cost 10\n\
        interface Loopback0\n ipv6 address 2001:db8:1::1/64\n ipv6 ospf 1 area 0\n\
        ipv6 router ospf 1\n router-id 1.1.1.1\n passive-interface Loopback0\n redistribute static\n\
        router bgp 65001\n bgp router-id 1.1.1.1\n neighbor 2001:db8:12::2 remote-as 65002\n\
        \x20address-family ipv6 unicast\n  network 2001:db8:1::/64\n  neighbor 2001:db8:12::2 activate\n\
        \x20 neighbor 2001:db8:12::2 next-hop-self\n  neighbor 2001:db8:12::2 route-map RM_IN in\n\
        \x20 neighbor 2001:db8:12::2 route-map RM_OUT out\n  redistribute connected\n  redistribute static\n  exit-address-family\n";
    let lowered = assert_lossless_v6_roundtrip(Platform::CiscoIos, raw);
    let op = &lowered.neutral.routing.ospfv3_processes;
    assert_eq!(
        (op.len(), op[0].router_id, op[0].redistribute_static),
        (1, Some(v4a(1, 1, 1, 1)), true)
    );
    let ic = lowered.neutral.interfaces["GigabitEthernet0/0"]
        .ospfv3()
        .expect("Gi0/0");
    assert_eq!(
        (ic.process_id.as_str(), ic.area, ic.cost),
        ("1", 0, Some(10))
    );
    let v6_bgp = assert_v6_bgp_nbr(
        &lowered,
        Some("2001:db8:1::/64"),
        true,
        Some("RM_IN"),
        Some("RM_OUT"),
    );
    assert!(v6_bgp.redistribute_connected && v6_bgp.redistribute_static);
}

#[test]
fn lossless_roundtrip_arista_eos_ipv6_routing() {
    let raw = "hostname eos-v6-r1\ninterface Ethernet1\n ipv6 address 2001:db8:12::1/64\n ipv6 ospf 1 area 0\n ipv6 ospf cost 20\n\
        ipv6 router ospf 1\n router-id 2.2.2.2\n redistribute connected\n\
        router bgp 65002\n router-id 2.2.2.2\n neighbor 2001:db8:12::2 remote-as 65001\n\
        \x20address-family ipv6 unicast\n  network 2001:db8:2::/64\n  neighbor 2001:db8:12::2 activate\n  neighbor 2001:db8:12::2 route-map EOS_IN in\n";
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
    let raw = "hostname nxos-v6-r1\ninterface Ethernet1/1\n ipv6 address 2001:db8:12::1/64\n ipv6 router ospfv3 1 area 0\n ospfv3 cost 15\n\
        router ospfv3 1\n router-id 3.3.3.3\n redistribute direct\n\
        router bgp 65003\n router-id 3.3.3.3\n address-family ipv6 unicast\n  network 2001:db8:3::/64\n  redistribute static\n\
        \x20neighbor 2001:db8:12::2\n  remote-as 65001\n  address-family ipv6 unicast\n   route-map NX_IN in\n   route-map NX_OUT out\n   next-hop-self\n";
    let lowered = assert_lossless_v6_roundtrip(Platform::CiscoNxos, raw);
    assert_eq!(lowered.neutral.routing.ospfv3_processes.len(), 1);
    assert!(lowered.neutral.routing.ospfv3_processes[0].redistribute_connected);
    assert_eq!(
        lowered.neutral.interfaces["Ethernet1/1"]
            .ospfv3()
            .expect("NX")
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
    let raw = "set system host-name junos-v6-r1\nset routing-options autonomous-system 65004\n\
        set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:12::1/64\nset interfaces lo0 unit 0 family inet6 address 2001:db8:4::1/128\n\
        set protocols ospf3 router-id 4.4.4.4\nset protocols ospf3 area 0.0.0.0 interface ge-0/0/0.0 metric 25\nset protocols ospf3 area 0.0.0.0 interface lo0.0 passive\n\
        set protocols bgp group EBGP_V6 type external\nset protocols bgp group EBGP_V6 family inet6 unicast\n\
        set protocols bgp group EBGP_V6 neighbor 2001:db8:12::2 peer-as 65001\nset protocols bgp group EBGP_V6 neighbor 2001:db8:12::2 import POL_IN\nset protocols bgp group EBGP_V6 neighbor 2001:db8:12::2 export POL_OUT\n";
    let lowered = assert_lossless_v6_roundtrip(Platform::JuniperJunos, raw);
    assert_eq!(lowered.neutral.routing.ospfv3_processes.len(), 1);
    assert_eq!(
        lowered.neutral.routing.ospfv3_processes[0].router_id,
        Some(v4a(4, 4, 4, 4))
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
    let mk = |h, lo, eth, rid| {
        format!(
            "hostname {h}\ninterface Loopback0\n ipv6 address {lo}\n ipv6 ospf 1 area 0\n\
             interface GigabitEthernet0/0\n ipv6 address {eth}\n ipv6 ospf 1 area 0\n ipv6 ospf cost 10\n\
             ipv6 router ospf 1\n router-id {rid}\n passive-interface Loopback0\n"
        )
    };
    let r1 = mk(
        "ios-r1",
        "2001:db8:a::1/64",
        "2001:db8:ab::1/64",
        "10.0.0.1",
    );
    let r2 = mk(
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
    assert!(!hier_config_control_plane::ipv6_routing::has_ospfv3(&snap));
    assert!(!hier_config_control_plane::ipv6_routing::has_bgp_v6(&snap));
}

#[test]
fn mp_bgp_ipv6_multipath_preserves_ecmp_and_custom_admin_distances() {
    let mut r1 = build_bgp_v6_model(
        "r1",
        &[
            ("GigabitEthernet0/0", "2001:db8:12::1/64"),
            ("GigabitEthernet0/1", "2001:db8:13::1/64"),
        ],
        65001,
        Some(v4a(1, 1, 1, 1)),
        &[],
        &[("2001:db8:12::2", 65002), ("2001:db8:13::2", 65002)],
    );
    r1.routing_mut().bgp_processes[0].maximum_paths_ebgp = Some(2);
    r1.routing_mut().bgp_processes[0].distance_ebgp = Some(25);

    let r2 = build_bgp_v6_model(
        "r2",
        &[
            ("GigabitEthernet0/0", "2001:db8:12::2/64"),
            ("Loopback0", "2001:db8:99::1/64"),
        ],
        65002,
        Some(v4a(2, 2, 2, 2)),
        &["2001:db8:99::/64"],
        &[("2001:db8:12::1", 65001)],
    );
    let r3 = build_bgp_v6_model(
        "r3",
        &[
            ("GigabitEthernet0/0", "2001:db8:13::2/64"),
            ("Loopback0", "2001:db8:99::2/64"),
        ],
        65002,
        Some(v4a(3, 3, 3, 3)),
        &["2001:db8:99::/64"],
        &[("2001:db8:13::1", 65001)],
    );

    let dp = dataplane_from_devices([
        ("r1", from_model(r1)),
        ("r2", from_model(r2)),
        ("r3", from_model(r3)),
    ]);
    assert!(dp.report().converged);

    let routes = rib_routes(&dp, "r1", "2001:db8:99::/64");
    assert_eq!(
        routes.len(),
        2,
        "unified MP-BGP IPv6 multipath must preserve both ECMP next-hops: {routes:?}"
    );
    assert!(
        routes
            .iter()
            .all(|r| r.protocol == RouteProtocol::Ebgp && r.admin_distance == 25),
        "unified MP-BGP IPv6 must honor custom distance_ebgp=25: {routes:?}"
    );
}

#[test]
fn mp_bgp_ipv6_step8_igp_cost_tie_break_over_ospfv3() {
    // r1 peers via iBGP with r2 (OSPFv3 cost 50, lower RID 2.2.2.2, lower peer IP ::2)
    // and r3 (OSPFv3 cost 5, higher RID 3.3.3.3, higher peer IP ::3).
    // Step-8 IGP cost tie-breaker must select r3 over r2!
    let mut r1 = ospfv3_dev(
        "r1",
        v4a(1, 1, 1, 1),
        "Loopback0=2001:db8:ff::1/128@0/1!; GigabitEthernet0/0=2001:db8:12::1/64@0/50; GigabitEthernet0/1=2001:db8:13::1/64@0/5",
    );
    let mut r2 = ospfv3_dev(
        "r2",
        v4a(2, 2, 2, 2),
        "Loopback0=2001:db8:ff::2/128@0/1!; GigabitEthernet0/0=2001:db8:12::2/64@0/50; Loopback1=2001:db8:88::1/64@0/1!",
    );
    let mut r3 = ospfv3_dev(
        "r3",
        v4a(3, 3, 3, 3),
        "Loopback0=2001:db8:ff::3/128@0/1!; GigabitEthernet0/0=2001:db8:13::2/64@0/5; Loopback1=2001:db8:88::2/64@0/1!",
    );

    let add_ibgp = |dev: &mut NeutralDeviceConfig, rid: Ipv4Addr, nets: &[&str], peers: &[&str]| {
        let mut bgp = BgpProcess::new(65000);
        bgp.router_id = Some(rid);
        let mut activated = Vec::new();
        for &p in peers {
            let v6 = v6_addr(p);
            let mut n = make_bgp_neighbor(IpAddr::V6(v6), 65000);
            n.update_source = Some("Loopback0".to_string());
            bgp.neighbors.insert(IpAddr::V6(v6), n);
            let mut v6n = BgpIpv6Neighbor::new(v6);
            v6n.next_hop_self = true;
            activated.push(v6n);
        }
        bgp.ipv6_unicast = Some(BgpIpv6UnicastConfig {
            networks: nets.iter().map(|n| v6_pfx(n)).collect(),
            activated_neighbors: activated,
            ..BgpIpv6UnicastConfig::default()
        });
        dev.neutral.routing_mut().bgp_processes.push(bgp);
    };

    add_ibgp(
        &mut r1,
        v4a(1, 1, 1, 1),
        &[],
        &["2001:db8:ff::2", "2001:db8:ff::3"],
    );
    add_ibgp(
        &mut r2,
        v4a(2, 2, 2, 2),
        &["2001:db8:88::/64"],
        &["2001:db8:ff::1"],
    );
    add_ibgp(
        &mut r3,
        v4a(3, 3, 3, 3),
        &["2001:db8:88::/64"],
        &["2001:db8:ff::1"],
    );

    let dp = dataplane_from_devices([("r1", r1), ("r2", r2), ("r3", r3)]);
    assert!(dp.report().converged);
    let best = bgp_route(&dp, "r1", "2001:db8:88::/64");
    assert_eq!(
        best.next_hop,
        IpAddr::V6(v6_addr("2001:db8:ff::3")),
        "step-8 OSPFv3 IGP cost tie-break must pick lower-cost r3 (cost 6) over r2 (cost 51)"
    );
}

#[test]
fn mp_bgp_ipv6_allowas_in_remove_private_as_and_policy_chain() {
    let r1 = build_bgp_v6_model(
        "r1",
        &[
            ("GigabitEthernet0/0", "2001:db8:12::1/64"),
            ("Loopback0", "2001:db8:77::1/64"),
        ],
        65001,
        Some(v4a(1, 1, 1, 1)),
        &["2001:db8:77::/64"],
        &[("2001:db8:12::2", 65002)],
    );
    let mut r2 = build_bgp_v6_model(
        "r2",
        &[
            ("GigabitEthernet0/0", "2001:db8:12::2/64"),
            ("GigabitEthernet0/1", "2001:db8:23::1/64"),
            ("GigabitEthernet0/2", "2001:db8:24::1/64"),
        ],
        65002,
        Some(v4a(2, 2, 2, 2)),
        &[],
        &[
            ("2001:db8:12::1", 65001),
            ("2001:db8:23::2", 65003),
            ("2001:db8:24::2", 65001),
        ],
    );
    // r2 removes private AS (65001) on export to r3 (AS 65003).
    r2.routing_mut().bgp_processes[0]
        .ipv6_unicast
        .as_mut()
        .expect("v6")
        .activated_neighbors[1]
        .remove_private_as = true;

    let mut r3 = build_bgp_v6_model(
        "r3",
        &[("GigabitEthernet0/0", "2001:db8:23::2/64")],
        65003,
        Some(v4a(3, 3, 3, 3)),
        &[],
        &[("2001:db8:23::1", 65002)],
    );
    let stmt = rp_stmt(RoutePolicyAction::Permit, |s| {
        s.sequence = Some(10);
        s.set_local_preference = Some(333);
    });
    insert_policy(&mut r3, "CHAIN_LP", vec![stmt]);
    r3.routing_mut().bgp_processes[0]
        .ipv6_unicast
        .as_mut()
        .expect("v6")
        .activated_neighbors[0]
        .import_policy_chain = vec!["CHAIN_LP".to_string()];

    // r4 shares AS 65001 with r1 and uses `allowas-in 1` to accept 2001:db8:77::/64.
    let mut r4 = build_bgp_v6_model(
        "r4",
        &[("GigabitEthernet0/0", "2001:db8:24::2/64")],
        65001,
        Some(v4a(4, 4, 4, 4)),
        &[],
        &[("2001:db8:24::1", 65002)],
    );
    r4.routing_mut().bgp_processes[0]
        .ipv6_unicast
        .as_mut()
        .expect("v6")
        .activated_neighbors[0]
        .allowas_in = Some(1);

    let dp = dataplane_from_devices([
        ("r1", from_model(r1)),
        ("r2", from_model(r2)),
        ("r3", from_model(r3)),
        ("r4", from_model(r4)),
    ]);
    assert!(dp.report().converged);

    let r3_bgp = bgp_route(&dp, "r3", "2001:db8:77::/64");
    assert_eq!(r3_bgp.as_path, vec![65002]);
    assert_eq!(r3_bgp.local_preference, 333);

    let r4_bgp = bgp_route(&dp, "r4", "2001:db8:77::/64");
    assert_eq!(r4_bgp.as_path, vec![65002, 65001]);
}
