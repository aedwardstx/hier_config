//! Integration tests for EIGRP and RIP control-plane convergence, composite metric
//! selection, 16-hop infinity, ECMP, and Batfish administrative distance ranking.
//!
//! All IPv4 addresses strictly use RFC 5737 documentation ranges
//! (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`).

use std::net::{IpAddr, Ipv4Addr};

use hier_config_dataplane::{
    CONNECTED_ADMIN_DISTANCE, DEFAULT_STATIC_ADMIN_DISTANCE, Dataplane, EIGRP_EXTERNAL_AD,
    EIGRP_INTERNAL_AD, IBGP_ADMIN_DISTANCE, ISIS_ADMIN_DISTANCE, OSPF_ADMIN_DISTANCE, RIP_AD,
    RIP_MAX_HOPS, RibNextHop, RouteProtocol, eigrp_composite_metric,
};
use hier_config_ir::{
    BgpProcess, DEFAULT_VRF, EigrpInterfaceConfig, EigrpKValues, IsisInterfaceConfig, IsisLevel,
    IsisNetAddress, IsisProcess, NeutralConfig, NeutralDeviceConfig, NeutralInterface, RipProcess,
    StaticRouteNextHop, SwitchportMode,
};
use hier_config_topology::{Layer1Edge, Layer1Topology, NetworkSnapshot, NodeInterface};

use crate::common::{
    from_model, ip_pfx, ip4, make_bgp_neighbor, make_eigrp, make_ospf, static_route, v4_pfx,
};

fn routed_iface(
    name: &str,
    cidr: &str,
    bw_kbps: Option<u32>,
    delay_tens_usec: Option<u32>,
) -> NeutralInterface {
    let mut iface = NeutralInterface::new(name);
    iface.l2_mut().mode = Some(SwitchportMode::Routed);
    iface.l3_mut().ipv4_addresses.push(v4_pfx(cidr));
    if bw_kbps.is_some() || delay_tens_usec.is_some() {
        iface.protocols_mut().eigrp = Some(EigrpInterfaceConfig {
            asn: None,
            passive: false,
            bandwidth_kbps: bw_kbps,
            delay_tens_usec,
        });
    }
    iface
}

fn device_config(hostname: &str, mut model: NeutralConfig) -> NeutralDeviceConfig {
    model.system.hostname = Some(hostname.to_string());
    from_model(model)
}

fn l1_from_links(links: &[(&str, &str, &str, &str)]) -> Layer1Topology {
    let mut l1 = Layer1Topology::new();
    for &(a_node, a_if, b_node, b_if) in links {
        l1.add_edge(Layer1Edge::new(
            NodeInterface::new(a_node, a_if),
            NodeInterface::new(b_node, b_if),
        ));
    }
    l1
}

fn build_l1_dp(
    devices: Vec<(&str, NeutralDeviceConfig)>,
    links: &[(&str, &str, &str, &str)],
) -> Dataplane {
    let mut snap = NetworkSnapshot::new().with_layer1(l1_from_links(links));
    for (name, dev) in devices {
        snap = snap.with_device(name, dev);
    }
    Dataplane::from_snapshot(&snap)
}

fn vrf_rib<'a>(dp: &'a Dataplane, node: &str) -> &'a hier_config_dataplane::VrfRib {
    dp.vrf_rib(node, DEFAULT_VRF).expect("default VRF RIB")
}

fn eigrp_basic(ifaces: &[(&str, &str)], asn: u32, nets: &[&str]) -> NeutralConfig {
    let mut cfg = NeutralConfig::new();
    for &(name, ip) in ifaces {
        cfg.interfaces
            .insert(name.into(), routed_iface(name, ip, None, None));
    }
    cfg.routing.eigrp_processes.push(make_eigrp(asn, nets));
    cfg
}

#[test]
fn eigrp_adjacency_mismatch_as_kvalues_and_passive() {
    let r1 = eigrp_basic(
        &[
            ("GigabitEthernet0/1", "192.0.2.1/30"),
            ("GigabitEthernet0/2", "192.0.2.5/30"),
            ("GigabitEthernet0/3", "192.0.2.9/30"),
            ("GigabitEthernet0/4", "192.0.2.13/30"),
        ],
        100,
        &["192.0.2.0/24"],
    );
    // r2: mismatched AS 200
    let r2 = eigrp_basic(
        &[("GigabitEthernet0/1", "192.0.2.2/30")],
        200,
        &["192.0.2.0/24"],
    );
    // r3: mismatched K-values
    let mut r3 = eigrp_basic(
        &[("GigabitEthernet0/1", "192.0.2.6/30")],
        100,
        &["192.0.2.0/24"],
    );
    r3.routing.eigrp_processes[0].k_values = EigrpKValues::new(1, 0, 2, 0, 0);
    // r4: passive interface
    let mut r4 = eigrp_basic(
        &[("GigabitEthernet0/1", "192.0.2.10/30")],
        100,
        &["192.0.2.0/24"],
    );
    r4.routing.eigrp_processes[0]
        .passive_interfaces
        .insert("GigabitEthernet0/1".into());
    // r5: matching neighbor + passive loopback advertised into EIGRP
    let mut r5 = eigrp_basic(
        &[
            ("GigabitEthernet0/1", "192.0.2.14/30"),
            ("Loopback0", "203.0.113.5/32"),
        ],
        100,
        &["192.0.2.0/24", "203.0.113.5/32"],
    );
    r5.routing.eigrp_processes[0]
        .passive_interfaces
        .insert("Loopback0".into());

    let dp = build_l1_dp(
        vec![
            ("r1", device_config("r1", r1)),
            ("r2", device_config("r2", r2)),
            ("r3", device_config("r3", r3)),
            ("r4", device_config("r4", r4)),
            ("r5", device_config("r5", r5)),
        ],
        &[
            ("r1", "GigabitEthernet0/1", "r2", "GigabitEthernet0/1"),
            ("r1", "GigabitEthernet0/2", "r3", "GigabitEthernet0/1"),
            ("r1", "GigabitEthernet0/3", "r4", "GigabitEthernet0/1"),
            ("r1", "GigabitEthernet0/4", "r5", "GigabitEthernet0/1"),
        ],
    );
    assert!(dp.report().converged);
    assert_eq!(dp.eigrp_adjacencies().len(), 2);
    assert!(
        dp.eigrp_adjacencies()
            .iter()
            .all(|a| (a.node == "r1" && a.remote_node == "r5")
                || (a.node == "r5" && a.remote_node == "r1"))
    );

    let routes = vrf_rib(&dp, "r1")
        .routes_for_prefix(ip_pfx("203.0.113.5/32"))
        .expect("r1 has lo5 route");
    assert_eq!(routes.len(), 1);
    assert_eq!(routes[0].protocol, RouteProtocol::EigrpInternal);
    assert_eq!(routes[0].admin_distance, EIGRP_INTERNAL_AD);
}

fn eigrp_router(
    name: &str,
    ifaces: &[(&str, &str, u32, u32)],
    extra_nets: &[&str],
) -> NeutralDeviceConfig {
    let mut cfg = NeutralConfig::new();
    for &(iname, cidr, bw, delay) in ifaces {
        cfg.interfaces.insert(
            iname.into(),
            routed_iface(iname, cidr, Some(bw), Some(delay)),
        );
    }
    let mut nets = vec!["192.0.2.0/24"];
    nets.extend_from_slice(extra_nets);
    cfg.routing.eigrp_processes.push(make_eigrp(100, &nets));
    device_config(name, cfg)
}

fn build_eigrp_diamond(lower_bw: u32, lower_delay: u32) -> Dataplane {
    build_l1_dp(
        vec![
            (
                "r1",
                eigrp_router(
                    "r1",
                    &[
                        ("GigabitEthernet0/1", "192.0.2.1/30", 1_000_000, 10),
                        ("GigabitEthernet0/2", "192.0.2.5/30", lower_bw, lower_delay),
                    ],
                    &[],
                ),
            ),
            (
                "r2",
                eigrp_router(
                    "r2",
                    &[
                        ("GigabitEthernet0/1", "192.0.2.2/30", 1_000_000, 10),
                        ("GigabitEthernet0/2", "192.0.2.9/30", 1_000_000, 10),
                    ],
                    &[],
                ),
            ),
            (
                "r3",
                eigrp_router(
                    "r3",
                    &[
                        ("GigabitEthernet0/1", "192.0.2.6/30", lower_bw, lower_delay),
                        ("GigabitEthernet0/2", "192.0.2.13/30", lower_bw, lower_delay),
                    ],
                    &[],
                ),
            ),
            (
                "r4",
                eigrp_router(
                    "r4",
                    &[
                        ("GigabitEthernet0/1", "192.0.2.10/30", 1_000_000, 10),
                        ("GigabitEthernet0/2", "192.0.2.14/30", lower_bw, lower_delay),
                        ("Loopback0", "203.0.113.4/32", 1_000_000, 1),
                    ],
                    &["203.0.113.4/32"],
                ),
            ),
        ],
        &[
            ("r1", "GigabitEthernet0/1", "r2", "GigabitEthernet0/1"),
            ("r1", "GigabitEthernet0/2", "r3", "GigabitEthernet0/1"),
            ("r2", "GigabitEthernet0/2", "r4", "GigabitEthernet0/1"),
            ("r3", "GigabitEthernet0/2", "r4", "GigabitEthernet0/2"),
        ],
    )
}

#[test]
fn eigrp_composite_metric_prefers_higher_bandwidth_lower_delay_and_supports_ecmp() {
    let dp = build_eigrp_diamond(100_000, 100);
    assert!(dp.report().converged);

    let lo4 = ip_pfx("203.0.113.4/32");
    let r1_routes = vrf_rib(&dp, "r1")
        .routes_for_prefix(lo4)
        .expect("r1 route to lo4");
    assert_eq!(r1_routes.len(), 1);
    let expected_fast_metric = eigrp_composite_metric(1_000_000, 21, EigrpKValues::default());
    assert_eq!(r1_routes[0].metric, expected_fast_metric);
    assert_eq!(
        r1_routes[0].next_hop,
        RibNextHop::InterfaceAndIp {
            interface: "GigabitEthernet0/1".to_string(),
            address: ip4(192, 0, 2, 2),
        }
    );

    let dp_ecmp = build_eigrp_diamond(1_000_000, 10);
    let ecmp_routes = vrf_rib(&dp_ecmp, "r1")
        .routes_for_prefix(lo4)
        .expect("ecmp routes");
    assert_eq!(ecmp_routes.len(), 2);
}

#[test]
fn eigrp_internal_vs_external_admin_distance() {
    let r1 = eigrp_basic(
        &[
            ("GigabitEthernet0/1", "192.0.2.1/30"),
            ("GigabitEthernet0/2", "192.0.2.5/30"),
        ],
        100,
        &["192.0.2.0/24"],
    );
    let mut r2 = eigrp_basic(
        &[("GigabitEthernet0/1", "192.0.2.2/30")],
        100,
        &["192.0.2.0/24"],
    );
    for pfx in ["198.51.100.0/24", "203.0.113.0/24"] {
        r2.routing
            .static_routes
            .push(static_route(DEFAULT_VRF, pfx, StaticRouteNextHop::Discard));
    }
    r2.routing.eigrp_processes[0].redistribute_static = true;

    let r3 = eigrp_basic(
        &[
            ("GigabitEthernet0/1", "192.0.2.6/30"),
            ("Loopback0", "203.0.113.1/24"),
        ],
        100,
        &["192.0.2.0/24", "203.0.113.0/24"],
    );

    let dp = build_l1_dp(
        vec![
            ("r1", device_config("r1", r1)),
            ("r2", device_config("r2", r2)),
            ("r3", device_config("r3", r3)),
        ],
        &[
            ("r1", "GigabitEthernet0/1", "r2", "GigabitEthernet0/1"),
            ("r1", "GigabitEthernet0/2", "r3", "GigabitEthernet0/1"),
        ],
    );
    let r1_rib = vrf_rib(&dp, "r1");

    let ext_routes = r1_rib
        .routes_for_prefix(ip_pfx("198.51.100.0/24"))
        .expect("ext route");
    assert_eq!(ext_routes[0].protocol, RouteProtocol::EigrpExternal);
    assert_eq!(ext_routes[0].admin_distance, EIGRP_EXTERNAL_AD);

    let int_routes = r1_rib
        .routes_for_prefix(ip_pfx("203.0.113.0/24"))
        .expect("int route");
    assert_eq!(int_routes[0].protocol, RouteProtocol::EigrpInternal);
    assert_eq!(int_routes[0].admin_distance, EIGRP_INTERNAL_AD);
}

fn rip_node_config(name: &str, ifaces: &[(&str, &str)]) -> NeutralDeviceConfig {
    let mut cfg = NeutralConfig::new();
    for &(iname, cidr) in ifaces {
        cfg.interfaces
            .insert(iname.into(), routed_iface(iname, cidr, None, None));
    }
    let mut rip = RipProcess::new();
    rip.networks
        .extend([v4_pfx("192.0.2.0/24"), v4_pfx("203.0.113.0/24")]);
    cfg.routing.rip_processes.push(rip);
    device_config(name, cfg)
}

#[test]
fn rip_hop_count_preference() {
    let dp = build_l1_dp(
        vec![
            (
                "r1",
                rip_node_config(
                    "r1",
                    &[
                        ("GigabitEthernet0/1", "192.0.2.1/30"),
                        ("GigabitEthernet0/2", "192.0.2.5/30"),
                    ],
                ),
            ),
            (
                "r2",
                rip_node_config(
                    "r2",
                    &[
                        ("GigabitEthernet0/1", "192.0.2.2/30"),
                        ("GigabitEthernet0/2", "192.0.2.9/30"),
                    ],
                ),
            ),
            (
                "r3",
                rip_node_config(
                    "r3",
                    &[
                        ("GigabitEthernet0/1", "192.0.2.6/30"),
                        ("GigabitEthernet0/2", "192.0.2.10/30"),
                        ("Loopback0", "203.0.113.3/32"),
                    ],
                ),
            ),
        ],
        &[
            ("r1", "GigabitEthernet0/1", "r2", "GigabitEthernet0/1"),
            ("r1", "GigabitEthernet0/2", "r3", "GigabitEthernet0/1"),
            ("r2", "GigabitEthernet0/2", "r3", "GigabitEthernet0/2"),
        ],
    );
    assert!(dp.report().converged);
    let r1_routes = vrf_rib(&dp, "r1")
        .routes_for_prefix(ip_pfx("203.0.113.3/32"))
        .expect("r1 rip route");
    assert_eq!(r1_routes.len(), 1);
    assert_eq!(r1_routes[0].protocol, RouteProtocol::Rip);
    assert_eq!(r1_routes[0].admin_distance, RIP_AD);
    assert_eq!(r1_routes[0].metric, 1);
}

#[test]
fn rip_16_hop_infinity_limit() {
    // 17-router chain (n0 -- n1 -- ... -- n16): n15 reaches n0 at hop 15; n16 drops at 16 (infinity).
    let mut chain = NetworkSnapshot::new();
    let mut chain_l1 = Layer1Topology::new();
    for i in 0u8..=16 {
        let name = format!("n{i}");
        let mut ifaces: Vec<(&str, String)> = Vec::new();
        if i == 0 {
            ifaces.push(("Loopback0", "203.0.113.1/32".into()));
        }
        if i > 0 {
            ifaces.push((
                "GigabitEthernet0/0",
                format!("192.0.2.{}/30", (i - 1) * 4 + 2),
            ));
        }
        if i < 16 {
            ifaces.push(("GigabitEthernet0/1", format!("192.0.2.{}/30", i * 4 + 1)));
            chain_l1.add_edge(Layer1Edge::new(
                NodeInterface::new(&name, "GigabitEthernet0/1"),
                NodeInterface::new(format!("n{}", i + 1), "GigabitEthernet0/0"),
            ));
        }
        let refs: Vec<(&str, &str)> = ifaces.iter().map(|(k, v)| (*k, v.as_str())).collect();
        chain = chain.with_device(name.clone(), rip_node_config(&name, &refs));
    }
    let chain_dp = Dataplane::from_snapshot(&chain.with_layer1(chain_l1));
    assert!(chain_dp.report().converged);
    let target = ip_pfx("203.0.113.1/32");

    let n15_routes = vrf_rib(&chain_dp, "n15")
        .routes_for_prefix(target)
        .expect("n15 reaches target at 15 hops");
    assert_eq!(n15_routes[0].protocol, RouteProtocol::Rip);
    assert_eq!(n15_routes[0].metric, RIP_MAX_HOPS);
    assert!(
        vrf_rib(&chain_dp, "n16")
            .routes_for_prefix(target)
            .is_none()
    );
}

fn add_multi_protocol_processes(
    cfg: &mut NeutralConfig,
    router_id: Ipv4Addr,
    peer_ip: IpAddr,
    net_hex: &str,
    advertise_lo: bool,
) {
    let mut nets = vec!["192.0.2.0/24"];
    if advertise_lo {
        nets.push("203.0.113.99/32");
    }
    cfg.routing.eigrp_processes.push(make_eigrp(100, &nets));

    let ospf_nets: Vec<(&str, u32)> = nets.iter().map(|&n| (n, 0)).collect();
    let mut ospf = make_ospf(router_id, &[], &ospf_nets);
    ospf.router_id = None;
    cfg.routing.ospf_processes.push(ospf);

    let mut isis = IsisProcess::new("");
    isis.net_address = IsisNetAddress::parse(net_hex);
    isis.level = IsisLevel::Level2;
    cfg.routing.isis_processes.push(isis);

    let mut rip = RipProcess::new();
    rip.networks.extend(nets.iter().map(|n| v4_pfx(n)));
    cfg.routing.rip_processes.push(rip);

    let mut bgp = BgpProcess::new(65001);
    bgp.router_id = Some(router_id);
    if advertise_lo {
        bgp.networks.push(ip_pfx("203.0.113.99/32"));
    }
    bgp.neighbors
        .insert(peer_ip, make_bgp_neighbor(peer_ip, 65001));
    cfg.routing.bgp_processes.push(bgp);
}

#[test]
fn admin_distance_ranking_matches_batfish_standard() {
    const {
        assert!(CONNECTED_ADMIN_DISTANCE < DEFAULT_STATIC_ADMIN_DISTANCE);
        assert!(DEFAULT_STATIC_ADMIN_DISTANCE < EIGRP_INTERNAL_AD);
        assert!(EIGRP_INTERNAL_AD < OSPF_ADMIN_DISTANCE);
        assert!(OSPF_ADMIN_DISTANCE < ISIS_ADMIN_DISTANCE);
        assert!(ISIS_ADMIN_DISTANCE < RIP_AD);
        assert!(RIP_AD < EIGRP_EXTERNAL_AD);
        assert!(EIGRP_EXTERNAL_AD < IBGP_ADMIN_DISTANCE);
    }

    let make_isis_node = |ifaces: &[(&str, &str)], rid, peer, net, adv| {
        let mut cfg = NeutralConfig::new();
        for &(name, cidr) in ifaces {
            let mut iface = routed_iface(name, cidr, None, None);
            iface.protocols_mut().isis = Some(IsisInterfaceConfig::new(None));
            cfg.interfaces.insert(name.into(), iface);
        }
        add_multi_protocol_processes(&mut cfg, rid, peer, net, adv);
        cfg
    };

    let r1 = make_isis_node(
        &[("GigabitEthernet0/1", "192.0.2.1/30")],
        Ipv4Addr::new(192, 0, 2, 1),
        ip4(192, 0, 2, 2),
        "49.0001.1920.0020.0001.00",
        false,
    );
    let r2 = make_isis_node(
        &[
            ("GigabitEthernet0/1", "192.0.2.2/30"),
            ("Loopback0", "203.0.113.99/32"),
        ],
        Ipv4Addr::new(192, 0, 2, 2),
        ip4(192, 0, 2, 1),
        "49.0001.1920.0020.0002.00",
        true,
    );

    let dp = build_l1_dp(
        vec![
            ("r1", device_config("r1", r1)),
            ("r2", device_config("r2", r2)),
        ],
        &[("r1", "GigabitEthernet0/1", "r2", "GigabitEthernet0/1")],
    );
    assert!(dp.report().converged);
    let winner = vrf_rib(&dp, "r1")
        .routes_for_prefix(ip_pfx("203.0.113.99/32"))
        .expect("winning route");
    assert_eq!(winner[0].protocol, RouteProtocol::EigrpInternal);
    assert_eq!(winner[0].admin_distance, EIGRP_INTERNAL_AD);
}
