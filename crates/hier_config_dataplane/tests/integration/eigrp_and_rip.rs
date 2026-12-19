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
    BgpNeighbor, BgpProcess, DEFAULT_VRF, EigrpInterfaceConfig, EigrpKValues, EigrpNetwork,
    EigrpProcess, IpPrefix, Ipv4Prefix, IsisInterfaceConfig, IsisLevel, IsisNetAddress,
    IsisProcess, NeutralConfig, NeutralDeviceConfig, NeutralInterface, OspfNetwork, OspfProcess,
    RipProcess, StaticRoute, StaticRouteNextHop, SwitchportMode,
};
use hier_config_topology::{Layer1Edge, Layer1Topology, NetworkSnapshot, NodeInterface};

fn routed_iface(
    name: &str,
    cidr: &str,
    bw_kbps: Option<u32>,
    delay_tens_usec: Option<u32>,
) -> NeutralInterface {
    let mut iface = NeutralInterface::new(name);
    iface.l2_mut().mode = Some(SwitchportMode::Routed);
    iface
        .l3_mut()
        .ipv4_addresses
        .push(cidr.parse::<Ipv4Prefix>().expect("valid ipv4 prefix"));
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
    NeutralDeviceConfig::from_model(model)
}

fn link(a_node: &str, a_if: &str, b_node: &str, b_if: &str) -> Layer1Edge {
    Layer1Edge::new(
        NodeInterface::new(a_node, a_if),
        NodeInterface::new(b_node, b_if),
    )
}

fn vrf_rib<'a>(dp: &'a Dataplane, node: &str) -> &'a hier_config_dataplane::VrfRib {
    dp.ribs()
        .get(node)
        .and_then(|vrfs| vrfs.get(DEFAULT_VRF))
        .expect("default VRF RIB")
}

#[test]
fn eigrp_adjacency_mismatch_as_kvalues_and_passive() {
    let mut r1 = NeutralConfig::new();
    for (name, ip) in [
        ("GigabitEthernet0/1", "192.0.2.1/30"),
        ("GigabitEthernet0/2", "192.0.2.5/30"),
        ("GigabitEthernet0/3", "192.0.2.9/30"),
        ("GigabitEthernet0/4", "192.0.2.13/30"),
    ] {
        r1.interfaces
            .insert(name.into(), routed_iface(name, ip, None, None));
    }
    let mut e1 = EigrpProcess::new(100);
    e1.networks
        .push(EigrpNetwork::new("192.0.2.0/24".parse().expect("prefix")));
    r1.routing.eigrp_processes.push(e1);

    // r2: mismatched AS 200
    let mut r2 = NeutralConfig::new();
    r2.interfaces.insert(
        "GigabitEthernet0/1".into(),
        routed_iface("GigabitEthernet0/1", "192.0.2.2/30", None, None),
    );
    let mut e2 = EigrpProcess::new(200);
    e2.networks
        .push(EigrpNetwork::new("192.0.2.0/24".parse().expect("prefix")));
    r2.routing.eigrp_processes.push(e2);

    // r3: mismatched K-values
    let mut r3 = NeutralConfig::new();
    r3.interfaces.insert(
        "GigabitEthernet0/1".into(),
        routed_iface("GigabitEthernet0/1", "192.0.2.6/30", None, None),
    );
    let mut e3 = EigrpProcess::new(100);
    e3.k_values = EigrpKValues::new(1, 0, 2, 0, 0);
    e3.networks
        .push(EigrpNetwork::new("192.0.2.0/24".parse().expect("prefix")));
    r3.routing.eigrp_processes.push(e3);

    // r4: passive interface
    let mut r4 = NeutralConfig::new();
    r4.interfaces.insert(
        "GigabitEthernet0/1".into(),
        routed_iface("GigabitEthernet0/1", "192.0.2.10/30", None, None),
    );
    let mut e4 = EigrpProcess::new(100);
    e4.networks
        .push(EigrpNetwork::new("192.0.2.0/24".parse().expect("prefix")));
    e4.passive_interfaces.insert("GigabitEthernet0/1".into());
    r4.routing.eigrp_processes.push(e4);

    // r5: matching neighbor + passive loopback advertised into EIGRP
    let mut r5 = NeutralConfig::new();
    r5.interfaces.insert(
        "GigabitEthernet0/1".into(),
        routed_iface("GigabitEthernet0/1", "192.0.2.14/30", None, None),
    );
    r5.interfaces.insert(
        "Loopback0".into(),
        routed_iface("Loopback0", "203.0.113.5/32", None, None),
    );
    let mut e5 = EigrpProcess::new(100);
    e5.networks
        .push(EigrpNetwork::new("192.0.2.0/24".parse().expect("prefix")));
    e5.networks
        .push(EigrpNetwork::new("203.0.113.5/32".parse().expect("prefix")));
    e5.passive_interfaces.insert("Loopback0".into());
    r5.routing.eigrp_processes.push(e5);

    let mut l1 = Layer1Topology::new();
    l1.add_edge(link("r1", "GigabitEthernet0/1", "r2", "GigabitEthernet0/1"));
    l1.add_edge(link("r1", "GigabitEthernet0/2", "r3", "GigabitEthernet0/1"));
    l1.add_edge(link("r1", "GigabitEthernet0/3", "r4", "GigabitEthernet0/1"));
    l1.add_edge(link("r1", "GigabitEthernet0/4", "r5", "GigabitEthernet0/1"));

    let snap = NetworkSnapshot::new()
        .with_device("r1", device_config("r1", r1))
        .with_device("r2", device_config("r2", r2))
        .with_device("r3", device_config("r3", r3))
        .with_device("r4", device_config("r4", r4))
        .with_device("r5", device_config("r5", r5))
        .with_layer1(l1);

    let dp = Dataplane::from_snapshot(&snap);
    assert!(dp.report().converged);
    assert_eq!(dp.eigrp_adjacencies().len(), 2);
    assert!(
        dp.eigrp_adjacencies()
            .iter()
            .all(|a| (a.node == "r1" && a.remote_node == "r5")
                || (a.node == "r5" && a.remote_node == "r1"))
    );

    let lo5: IpPrefix = "203.0.113.5/32".parse().expect("lo5");
    let routes = vrf_rib(&dp, "r1")
        .routes_for_prefix(lo5)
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
    let mut eigrp = EigrpProcess::new(100);
    eigrp
        .networks
        .push(EigrpNetwork::new("192.0.2.0/24".parse().expect("prefix")));
    for net in extra_nets {
        eigrp
            .networks
            .push(EigrpNetwork::new(net.parse().expect("prefix")));
    }
    cfg.routing.eigrp_processes.push(eigrp);
    device_config(name, cfg)
}

fn build_eigrp_diamond(lower_bw: u32, lower_delay: u32) -> NetworkSnapshot {
    let mut l1 = Layer1Topology::new();
    l1.add_edge(link("r1", "GigabitEthernet0/1", "r2", "GigabitEthernet0/1"));
    l1.add_edge(link("r1", "GigabitEthernet0/2", "r3", "GigabitEthernet0/1"));
    l1.add_edge(link("r2", "GigabitEthernet0/2", "r4", "GigabitEthernet0/1"));
    l1.add_edge(link("r3", "GigabitEthernet0/2", "r4", "GigabitEthernet0/2"));

    NetworkSnapshot::new()
        .with_device(
            "r1",
            eigrp_router(
                "r1",
                &[
                    ("GigabitEthernet0/1", "192.0.2.1/30", 1_000_000, 10),
                    ("GigabitEthernet0/2", "192.0.2.5/30", lower_bw, lower_delay),
                ],
                &[],
            ),
        )
        .with_device(
            "r2",
            eigrp_router(
                "r2",
                &[
                    ("GigabitEthernet0/1", "192.0.2.2/30", 1_000_000, 10),
                    ("GigabitEthernet0/2", "192.0.2.9/30", 1_000_000, 10),
                ],
                &[],
            ),
        )
        .with_device(
            "r3",
            eigrp_router(
                "r3",
                &[
                    ("GigabitEthernet0/1", "192.0.2.6/30", lower_bw, lower_delay),
                    ("GigabitEthernet0/2", "192.0.2.13/30", lower_bw, lower_delay),
                ],
                &[],
            ),
        )
        .with_device(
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
        )
        .with_layer1(l1)
}

#[test]
fn eigrp_composite_metric_prefers_higher_bandwidth_lower_delay_and_supports_ecmp() {
    let snap = build_eigrp_diamond(100_000, 100);
    let dp = Dataplane::from_snapshot(&snap);
    assert!(dp.report().converged);

    let lo4: IpPrefix = "203.0.113.4/32".parse().expect("lo4");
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
            address: "192.0.2.2".parse().expect("ip"),
        }
    );

    let snap_ecmp = build_eigrp_diamond(1_000_000, 10);
    let dp_ecmp = Dataplane::from_snapshot(&snap_ecmp);
    let ecmp_routes = vrf_rib(&dp_ecmp, "r1")
        .routes_for_prefix(lo4)
        .expect("ecmp routes");
    assert_eq!(ecmp_routes.len(), 2);
}

#[test]
fn eigrp_internal_vs_external_admin_distance() {
    let mut r1 = NeutralConfig::new();
    r1.interfaces.insert(
        "GigabitEthernet0/1".into(),
        routed_iface("GigabitEthernet0/1", "192.0.2.1/30", None, None),
    );
    r1.interfaces.insert(
        "GigabitEthernet0/2".into(),
        routed_iface("GigabitEthernet0/2", "192.0.2.5/30", None, None),
    );
    let mut e1 = EigrpProcess::new(100);
    e1.networks
        .push(EigrpNetwork::new("192.0.2.0/24".parse().expect("prefix")));
    r1.routing.eigrp_processes.push(e1);

    let mut r2 = NeutralConfig::new();
    r2.interfaces.insert(
        "GigabitEthernet0/1".into(),
        routed_iface("GigabitEthernet0/1", "192.0.2.2/30", None, None),
    );
    for pfx in ["198.51.100.0/24", "203.0.113.0/24"] {
        r2.routing.static_routes.push(StaticRoute {
            vrf: DEFAULT_VRF.into(),
            prefix: pfx.parse().expect("prefix"),
            next_hop: StaticRouteNextHop::Discard,
            admin_distance: None,
            tag: None,
            track_id: None,
            as_path: Vec::new(),
            color: None,
            color2: None,
            no_resolve: false,
        });
    }
    let mut e2 = EigrpProcess::new(100);
    e2.networks
        .push(EigrpNetwork::new("192.0.2.0/24".parse().expect("prefix")));
    e2.redistribute_static = true;
    r2.routing.eigrp_processes.push(e2);

    let mut r3 = NeutralConfig::new();
    r3.interfaces.insert(
        "GigabitEthernet0/1".into(),
        routed_iface("GigabitEthernet0/1", "192.0.2.6/30", None, None),
    );
    r3.interfaces.insert(
        "Loopback0".into(),
        routed_iface("Loopback0", "203.0.113.1/24", None, None),
    );
    let mut e3 = EigrpProcess::new(100);
    e3.networks
        .push(EigrpNetwork::new("192.0.2.0/24".parse().expect("prefix")));
    e3.networks
        .push(EigrpNetwork::new("203.0.113.0/24".parse().expect("prefix")));
    r3.routing.eigrp_processes.push(e3);

    let mut l1 = Layer1Topology::new();
    l1.add_edge(link("r1", "GigabitEthernet0/1", "r2", "GigabitEthernet0/1"));
    l1.add_edge(link("r1", "GigabitEthernet0/2", "r3", "GigabitEthernet0/1"));

    let snap = NetworkSnapshot::new()
        .with_device("r1", device_config("r1", r1))
        .with_device("r2", device_config("r2", r2))
        .with_device("r3", device_config("r3", r3))
        .with_layer1(l1);

    let dp = Dataplane::from_snapshot(&snap);
    let r1_rib = vrf_rib(&dp, "r1");

    let ext_routes = r1_rib
        .routes_for_prefix("198.51.100.0/24".parse().expect("ext"))
        .expect("ext route");
    assert_eq!(ext_routes[0].protocol, RouteProtocol::EigrpExternal);
    assert_eq!(ext_routes[0].admin_distance, EIGRP_EXTERNAL_AD);

    let int_routes = r1_rib
        .routes_for_prefix("203.0.113.0/24".parse().expect("int"))
        .expect("int route");
    assert_eq!(int_routes[0].protocol, RouteProtocol::EigrpInternal);
    assert_eq!(int_routes[0].admin_distance, EIGRP_INTERNAL_AD);
}

fn rip_node_config(name: &str, ifaces: &[(&str, &str)]) -> NeutralDeviceConfig {
    let mut cfg = NeutralConfig::new();
    for (iname, cidr) in ifaces {
        cfg.interfaces
            .insert((*iname).into(), routed_iface(iname, cidr, None, None));
    }
    let mut rip = RipProcess::new();
    rip.networks.push("192.0.2.0/24".parse().expect("rip net"));
    rip.networks
        .push("203.0.113.0/24".parse().expect("rip net"));
    cfg.routing.rip_processes.push(rip);
    device_config(name, cfg)
}

#[test]
fn rip_hop_count_preference() {
    let mut l1 = Layer1Topology::new();
    l1.add_edge(link("r1", "GigabitEthernet0/1", "r2", "GigabitEthernet0/1"));
    l1.add_edge(link("r1", "GigabitEthernet0/2", "r3", "GigabitEthernet0/1"));
    l1.add_edge(link("r2", "GigabitEthernet0/2", "r3", "GigabitEthernet0/2"));

    let snap = NetworkSnapshot::new()
        .with_device(
            "r1",
            rip_node_config(
                "r1",
                &[
                    ("GigabitEthernet0/1", "192.0.2.1/30"),
                    ("GigabitEthernet0/2", "192.0.2.5/30"),
                ],
            ),
        )
        .with_device(
            "r2",
            rip_node_config(
                "r2",
                &[
                    ("GigabitEthernet0/1", "192.0.2.2/30"),
                    ("GigabitEthernet0/2", "192.0.2.9/30"),
                ],
            ),
        )
        .with_device(
            "r3",
            rip_node_config(
                "r3",
                &[
                    ("GigabitEthernet0/1", "192.0.2.6/30"),
                    ("GigabitEthernet0/2", "192.0.2.10/30"),
                    ("Loopback0", "203.0.113.3/32"),
                ],
            ),
        )
        .with_layer1(l1);

    let dp = Dataplane::from_snapshot(&snap);
    assert!(dp.report().converged);
    let r1_routes = vrf_rib(&dp, "r1")
        .routes_for_prefix("203.0.113.3/32".parse().expect("lo3"))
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
        let mut cfg = NeutralConfig::new();
        if i == 0 {
            cfg.interfaces.insert(
                "Loopback0".into(),
                routed_iface("Loopback0", "203.0.113.1/32", None, None),
            );
        }
        if i > 0 {
            let base = (i - 1) * 4;
            cfg.interfaces.insert(
                "GigabitEthernet0/0".into(),
                routed_iface(
                    "GigabitEthernet0/0",
                    &format!("192.0.2.{}/30", base + 2),
                    None,
                    None,
                ),
            );
        }
        if i < 16 {
            let base = i * 4;
            cfg.interfaces.insert(
                "GigabitEthernet0/1".into(),
                routed_iface(
                    "GigabitEthernet0/1",
                    &format!("192.0.2.{}/30", base + 1),
                    None,
                    None,
                ),
            );
            chain_l1.add_edge(link(
                &name,
                "GigabitEthernet0/1",
                &format!("n{}", i + 1),
                "GigabitEthernet0/0",
            ));
        }
        let mut rip = RipProcess::new();
        rip.networks.push("192.0.2.0/24".parse().expect("rip net"));
        rip.networks
            .push("203.0.113.0/24".parse().expect("rip net"));
        cfg.routing.rip_processes.push(rip);
        chain = chain.with_device(name.clone(), device_config(&name, cfg));
    }
    let chain_dp = Dataplane::from_snapshot(&chain.with_layer1(chain_l1));
    assert!(chain_dp.report().converged);
    let target: IpPrefix = "203.0.113.1/32".parse().expect("target");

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
    let mut eigrp = EigrpProcess::new(100);
    eigrp
        .networks
        .push(EigrpNetwork::new("192.0.2.0/24".parse().expect("prefix")));
    if advertise_lo {
        eigrp.networks.push(EigrpNetwork::new(
            "203.0.113.99/32".parse().expect("prefix"),
        ));
    }
    cfg.routing.eigrp_processes.push(eigrp);

    let mut ospf = OspfProcess::new("1");
    ospf.networks.push(OspfNetwork {
        prefix: "192.0.2.0/24".parse().expect("prefix"),
        area: 0,
    });
    if advertise_lo {
        ospf.networks.push(OspfNetwork {
            prefix: "203.0.113.99/32".parse().expect("prefix"),
            area: 0,
        });
    }
    cfg.routing.ospf_processes.push(ospf);

    let mut isis = IsisProcess::new("");
    isis.net_address = IsisNetAddress::parse(net_hex);
    isis.level = IsisLevel::Level2;
    cfg.routing.isis_processes.push(isis);

    let mut rip = RipProcess::new();
    rip.networks.push("192.0.2.0/24".parse().expect("prefix"));
    if advertise_lo {
        rip.networks
            .push("203.0.113.99/32".parse().expect("prefix"));
    }
    cfg.routing.rip_processes.push(rip);

    let mut bgp = BgpProcess::new(65001);
    bgp.router_id = Some(router_id);
    if advertise_lo {
        bgp.networks
            .push("203.0.113.99/32".parse().expect("prefix"));
    }
    let mut neighbor = BgpNeighbor::new(peer_ip);
    neighbor.remote_as = Some(65001);
    bgp.neighbors.insert(peer_ip, neighbor);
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

    let mut r1 = NeutralConfig::new();
    let mut r1_if = routed_iface("GigabitEthernet0/1", "192.0.2.1/30", None, None);
    r1_if.protocols_mut().isis = Some(IsisInterfaceConfig::new(None));
    r1.interfaces.insert("GigabitEthernet0/1".into(), r1_if);
    add_multi_protocol_processes(
        &mut r1,
        Ipv4Addr::new(192, 0, 2, 1),
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)),
        "49.0001.1920.0020.0001.00",
        false,
    );

    let mut r2 = NeutralConfig::new();
    let mut r2_if = routed_iface("GigabitEthernet0/1", "192.0.2.2/30", None, None);
    r2_if.protocols_mut().isis = Some(IsisInterfaceConfig::new(None));
    r2.interfaces.insert("GigabitEthernet0/1".into(), r2_if);
    let mut r2_lo = routed_iface("Loopback0", "203.0.113.99/32", None, None);
    r2_lo.protocols_mut().isis = Some(IsisInterfaceConfig::new(None));
    r2.interfaces.insert("Loopback0".into(), r2_lo);
    add_multi_protocol_processes(
        &mut r2,
        Ipv4Addr::new(192, 0, 2, 2),
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
        "49.0001.1920.0020.0002.00",
        true,
    );

    let mut l1 = Layer1Topology::new();
    l1.add_edge(link("r1", "GigabitEthernet0/1", "r2", "GigabitEthernet0/1"));

    let snap = NetworkSnapshot::new()
        .with_device("r1", device_config("r1", r1))
        .with_device("r2", device_config("r2", r2))
        .with_layer1(l1);

    let dp = Dataplane::from_snapshot(&snap);
    assert!(dp.report().converged);
    let winner = vrf_rib(&dp, "r1")
        .routes_for_prefix("203.0.113.99/32".parse().expect("prefix"))
        .expect("winning route");
    assert_eq!(winner[0].protocol, RouteProtocol::EigrpInternal);
    assert_eq!(winner[0].admin_distance, EIGRP_INTERNAL_AD);
}
