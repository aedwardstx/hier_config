//! Phase 1 (P0) Soundness Integration Tests (`I-01`..`I-03`, `I-05`..`I-08`).

use std::net::{IpAddr, Ipv4Addr};

use hier_config_core::Platform;
use hier_config_dataplane::Dataplane;
use hier_config_ir::{
    AclAction, AclLine, BgpNeighbor, BgpProcess, DEFAULT_VRF, InterfaceConfig, IpAccessList,
    IpProtocol, IsisInterfaceConfig, IsisLevel, IsisNetAddress, IsisProcess, NeutralConfig,
    NeutralDeviceConfig, NeutralVrf, OspfArea, OspfNetwork, OspfProcess, ResidualConfig,
    RoutePolicyAction, RoutePolicyStatement, RouteSourceProtocol, StaticRoute, StaticRouteNextHop,
    VxlanVniConfig,
};
use hier_config_route_arena::{RibNextHop, RouteProtocol};
use hier_config_topology::{Layer1Topology, NetworkSnapshot, NodeInterface};

use crate::common::{ip_pfx, ip4, make_policy, v4_pfx};

fn make_iface(name: &str, vrf: Option<&str>, cidr: &str) -> InterfaceConfig {
    let mut iface = InterfaceConfig::new(name);
    let l3 = iface.l3_mut();
    if let Some(v) = vrf {
        l3.vrf = Some(v.to_string());
    }
    l3.ipv4_addresses.push(v4_pfx(cidr));
    iface
}

fn connect_l1(l1: &mut Layer1Topology, n1: &str, if1: &str, n2: &str, if2: &str) {
    l1.add_bidirectional_edge(NodeInterface::new(n1, if1), NodeInterface::new(n2, if2));
}

fn make_static_route(vrf: &str, prefix: &str, next_hop: StaticRouteNextHop) -> StaticRoute {
    StaticRoute {
        vrf: vrf.to_string(),
        prefix: ip_pfx(prefix),
        next_hop,
        admin_distance: None,
        tag: None,
        color: None,
        color2: None,
        as_path: Vec::new(),
        track_id: None,
        no_resolve: false,
    }
}

/// I-08: Router-originated control-plane packets must carry default CS6 (`dscp = 48`)
/// and evaluate `local_output_ipv4_acl` with `PacketMeta` (`dscp`, `ttl`), and obstructed
/// probes must attach `witness_meta` + `flow_witness()`.
#[test]
fn i08_control_plane_cs6_dscp_permits_copp_and_local_output_acl() {
    let mut r1 = NeutralConfig::new();
    r1.interfaces.insert(
        "Ethernet1".to_string(),
        make_iface("Ethernet1", None, "10.0.12.1/30"),
    );
    let mut bgp1 = BgpProcess::new(65001);
    let mut n1 = BgpNeighbor::new(ip4(10, 0, 12, 2));
    n1.remote_as = Some(65002);
    bgp1.neighbors.insert(n1.peer_ip, n1);
    bgp1.networks.push(ip_pfx("192.0.2.0/24"));
    r1.routing_mut().bgp_processes.push(bgp1);
    r1.routing_mut().static_routes.push(make_static_route(
        DEFAULT_VRF,
        "192.0.2.0/24",
        StaticRouteNextHop::Discard,
    ));

    // Local-output ACL on R1 that permits ONLY DSCP CS6 (48) TCP/179 and denies everything else.
    let mut out_acl = IpAccessList {
        name: "LOCAL_OUT_CS6".to_string(),
        ..IpAccessList::default()
    };
    let mut permit_cs6 = AclLine::new(AclAction::Permit);
    permit_cs6.protocol = IpProtocol::Tcp;
    permit_cs6.dscps.push(48);
    out_acl.lines.push(permit_cs6);
    out_acl.lines.push(AclLine::new(AclAction::Deny));
    r1.security_mut()
        .ipv4_acls
        .insert("LOCAL_OUT_CS6".to_string(), out_acl);

    let mut r2 = NeutralConfig::new();
    r2.interfaces.insert(
        "Ethernet1".to_string(),
        make_iface("Ethernet1", None, "10.0.12.2/30"),
    );
    let mut bgp2 = BgpProcess::new(65002);
    let mut n2 = BgpNeighbor::new(ip4(10, 0, 12, 1));
    n2.remote_as = Some(65001);
    bgp2.neighbors.insert(n2.peer_ip, n2);
    r2.routing_mut().bgp_processes.push(bgp2);

    // CoPP ACL on R2 that ALSO permits ONLY DSCP CS6 (48) and denies DSCP 0!
    let mut copp_acl = IpAccessList {
        name: "COPP_CS6".to_string(),
        ..IpAccessList::default()
    };
    let mut copp_permit = AclLine::new(AclAction::Permit);
    copp_permit.protocol = IpProtocol::Tcp;
    copp_permit.dscps.push(48);
    copp_acl.lines.push(copp_permit);
    copp_acl.lines.push(AclLine::new(AclAction::Deny));
    r2.security_mut()
        .ipv4_acls
        .insert("COPP_CS6".to_string(), copp_acl);
    r2.management_mut().copp.host_protect_acl_v4 = Some("COPP_CS6".to_string());

    let mut r1_dev = NeutralDeviceConfig::new(r1, ResidualConfig::default());
    r1_dev
        .vendor_ext_mut(Platform::CiscoIos)
        .data_mut()
        .extra_attributes
        .insert(
            "local_output_ipv4_acl".to_string(),
            "LOCAL_OUT_CS6".to_string(),
        );

    let mut l1 = Layer1Topology::new();
    connect_l1(&mut l1, "r1", "Ethernet1", "r2", "Ethernet1");

    let snap = NetworkSnapshot::new()
        .with_device("r1", r1_dev)
        .with_device(
            "r2",
            NeutralDeviceConfig::new(r2, ResidualConfig::default()),
        )
        .with_layer1(l1);

    let dp = Dataplane::from_snapshot(&snap);
    let r2_rib = dp.vrf_rib("r2", DEFAULT_VRF).expect("r2 default RIB");
    assert!(
        r2_rib.routes_for_prefix(ip_pfx("192.0.2.0/24")).is_some(),
        "eBGP session must establish when local_output_ipv4_acl & CoPP permit DSCP CS6 (48); obstructions: {:?}",
        dp.adjacency_obstructions()
    );
}

/// I-02: Cross-VRF / `session_vrf` BGP failure must block the remote peer under its own
/// BGP VRF (`rvrf`), not the local BGP VRF (`bgp.vrf`), preventing asymmetric one-sided peering.
#[test]
fn i02_cross_vrf_bgp_failure_blocks_remote_vrf_symmetrically() {
    let mut r1 = NeutralConfig::new();
    r1.vrfs
        .insert("VRF_A".to_string(), NeutralVrf::new("VRF_A"));
    r1.interfaces.insert(
        "Ethernet1".to_string(),
        make_iface("Ethernet1", Some("VRF_A"), "10.1.2.1/30"),
    );
    let mut bgp1 = BgpProcess::new(65001);
    bgp1.vrf = "VRF_A".to_string();
    let mut n1 = BgpNeighbor::new(ip4(10, 1, 2, 2));
    n1.remote_as = Some(65002);
    bgp1.neighbors.insert(n1.peer_ip, n1);
    bgp1.networks.push(ip_pfx("198.51.100.0/24"));
    r1.routing_mut().bgp_processes.push(bgp1);
    r1.routing_mut().static_routes.push(make_static_route(
        "VRF_A",
        "198.51.100.0/24",
        StaticRouteNextHop::Discard,
    ));

    let mut r2 = NeutralConfig::new();
    r2.vrfs
        .insert("VRF_B".to_string(), NeutralVrf::new("VRF_B"));
    let mut r2_eth1 = make_iface("Ethernet1", Some("VRF_B"), "10.1.2.2/30");
    r2_eth1.security_mut().ingress_ipv4_acl = Some("BLOCK_BGP".to_string());
    r2.interfaces.insert("Ethernet1".to_string(), r2_eth1);
    let mut acl = IpAccessList {
        name: "BLOCK_BGP".to_string(),
        ..IpAccessList::default()
    };
    let mut deny_tcp = AclLine::new(AclAction::Deny);
    deny_tcp.protocol = IpProtocol::Tcp;
    acl.lines.push(deny_tcp);
    acl.lines.push(AclLine::new(AclAction::Permit));
    r2.security_mut()
        .ipv4_acls
        .insert("BLOCK_BGP".to_string(), acl);

    let mut bgp2 = BgpProcess::new(65002);
    bgp2.vrf = "VRF_B".to_string();
    let mut n2 = BgpNeighbor::new(ip4(10, 1, 2, 1));
    n2.remote_as = Some(65001);
    bgp2.neighbors.insert(n2.peer_ip, n2);
    r2.routing_mut().bgp_processes.push(bgp2);

    let mut l1 = Layer1Topology::new();
    connect_l1(&mut l1, "r1", "Ethernet1", "r2", "Ethernet1");

    let snap = NetworkSnapshot::new()
        .with_device(
            "r1",
            NeutralDeviceConfig::new(r1, ResidualConfig::default()),
        )
        .with_device(
            "r2",
            NeutralDeviceConfig::new(r2, ResidualConfig::default()),
        )
        .with_layer1(l1);

    let dp = Dataplane::from_snapshot(&snap);
    let r2_rib = dp.vrf_rib("r2", "VRF_B").expect("r2 VRF_B RIB");
    assert!(
        r2_rib
            .routes_for_prefix(ip_pfx("198.51.100.0/24"))
            .is_none(),
        "r2 VRF_B must NOT install BGP routes from r1 VRF_A when TCP/179 is blocked by ACL"
    );
}

/// I-05: `resolution_import_policy` in BGP best-path selection must populate full
/// `RoutePolicyContext` (`source_protocol`, `metric`, `tag`, `is_external_route`, Connected bypass).
#[test]
fn i05_resolution_import_policy_matches_ospf_source_protocol() {
    let mut r1 = NeutralConfig::new();
    r1.interfaces.insert(
        "Loopback0".to_string(),
        make_iface("Loopback0", None, "10.0.0.1/32"),
    );
    r1.interfaces.insert(
        "Ethernet1".to_string(),
        make_iface("Ethernet1", None, "10.0.12.1/30"),
    );
    let mut ospf1 = OspfProcess::new("1");
    ospf1.router_id = Some(Ipv4Addr::new(10, 0, 0, 1));
    ospf1.areas.insert(
        0,
        OspfArea {
            id: 0,
            stub: false,
            nssa: false,
        },
    );
    ospf1.networks.push(OspfNetwork {
        prefix: v4_pfx("10.0.0.1/32"),
        area: 0,
    });
    ospf1.networks.push(OspfNetwork {
        prefix: v4_pfx("10.0.12.0/30"),
        area: 0,
    });
    r1.routing_mut().ospf_processes.push(ospf1);

    // Policy permitting ONLY OSPF-learned routes for recursive BGP next-hop resolution.
    let mut stmt = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    stmt.match_source_protocols.push(RouteSourceProtocol::Ospf);
    let pol = make_policy("OSPF_ONLY_RES", vec![stmt]);
    r1.policy_mut()
        .route_policies
        .insert("OSPF_ONLY_RES".to_string(), pol);

    let mut bgp1 = BgpProcess::new(65001);
    bgp1.router_id = Some(Ipv4Addr::new(10, 0, 0, 1));
    bgp1.resolution_import_policy = Some("OSPF_ONLY_RES".to_string());
    let mut n1 = BgpNeighbor::new(ip4(10, 0, 0, 2));
    n1.remote_as = Some(65001);
    n1.update_source = Some("Loopback0".to_string());
    bgp1.neighbors.insert(n1.peer_ip, n1);
    r1.routing_mut().bgp_processes.push(bgp1);

    let mut r2 = NeutralConfig::new();
    r2.interfaces.insert(
        "Loopback0".to_string(),
        make_iface("Loopback0", None, "10.0.0.2/32"),
    );
    r2.interfaces.insert(
        "Ethernet1".to_string(),
        make_iface("Ethernet1", None, "10.0.12.2/30"),
    );
    let mut ospf2 = OspfProcess::new("1");
    ospf2.router_id = Some(Ipv4Addr::new(10, 0, 0, 2));
    ospf2.areas.insert(
        0,
        OspfArea {
            id: 0,
            stub: false,
            nssa: false,
        },
    );
    ospf2.networks.push(OspfNetwork {
        prefix: v4_pfx("10.0.0.2/32"),
        area: 0,
    });
    ospf2.networks.push(OspfNetwork {
        prefix: v4_pfx("10.0.12.0/30"),
        area: 0,
    });
    r2.routing_mut().ospf_processes.push(ospf2);

    let mut bgp2 = BgpProcess::new(65001);
    bgp2.router_id = Some(Ipv4Addr::new(10, 0, 0, 2));
    let mut n2 = BgpNeighbor::new(ip4(10, 0, 0, 1));
    n2.remote_as = Some(65001);
    n2.update_source = Some("Loopback0".to_string());
    bgp2.neighbors.insert(n2.peer_ip, n2);
    bgp2.networks.push(ip_pfx("203.0.113.0/24"));
    r2.routing_mut().bgp_processes.push(bgp2);
    r2.routing_mut().static_routes.push(make_static_route(
        DEFAULT_VRF,
        "203.0.113.0/24",
        StaticRouteNextHop::Discard,
    ));

    let mut l1 = Layer1Topology::new();
    connect_l1(&mut l1, "r1", "Ethernet1", "r2", "Ethernet1");

    let snap = NetworkSnapshot::new()
        .with_device(
            "r1",
            NeutralDeviceConfig::new(r1, ResidualConfig::default()),
        )
        .with_device(
            "r2",
            NeutralDeviceConfig::new(r2, ResidualConfig::default()),
        )
        .with_layer1(l1);

    let dp = Dataplane::from_snapshot(&snap);
    let r1_rib = dp.vrf_rib("r1", DEFAULT_VRF).expect("r1 default RIB");
    assert!(
        r1_rib.routes_for_prefix(ip_pfx("203.0.113.0/24")).is_some(),
        "BGP route via OSPF-resolved next-hop 10.0.0.2 must be accepted by OSPF-only resolution_import_policy"
    );
}

/// I-06a: IS-IS routes must be redistributed into BGP when `bgp.redistribute_isis == true`.
#[test]
fn i06_redistribute_isis_into_bgp() {
    // R1 --(IS-IS)-- R2 --(eBGP)-- R3
    let mut r1 = NeutralConfig::new();
    let mut lo1 = make_iface("Loopback0", None, "192.0.2.1/32");
    lo1.protocols_mut().isis = Some(IsisInterfaceConfig {
        level: Some(IsisLevel::Level2),
        passive: true,
        ..IsisInterfaceConfig::default()
    });
    r1.interfaces.insert("Loopback0".to_string(), lo1);
    let mut e1 = make_iface("Ethernet1", None, "10.0.12.1/30");
    e1.protocols_mut().isis = Some(IsisInterfaceConfig {
        level: Some(IsisLevel::Level2),
        ..IsisInterfaceConfig::default()
    });
    r1.interfaces.insert("Ethernet1".to_string(), e1);
    let mut isis1 = IsisProcess::new("CORE");
    isis1.net_address = Some(IsisNetAddress::parse("49.0001.0000.0000.0001.00").expect("NET"));
    isis1.level = IsisLevel::Level2;
    r1.routing_mut().isis_processes.push(isis1);

    let mut r2 = NeutralConfig::new();
    let mut r2_e1 = make_iface("Ethernet1", None, "10.0.12.2/30");
    r2_e1.protocols_mut().isis = Some(IsisInterfaceConfig {
        level: Some(IsisLevel::Level2),
        ..IsisInterfaceConfig::default()
    });
    r2.interfaces.insert("Ethernet1".to_string(), r2_e1);
    r2.interfaces.insert(
        "Ethernet2".to_string(),
        make_iface("Ethernet2", None, "10.0.23.1/30"),
    );
    let mut isis2 = IsisProcess::new("CORE");
    isis2.net_address = Some(IsisNetAddress::parse("49.0001.0000.0000.0002.00").expect("NET"));
    isis2.level = IsisLevel::Level2;
    r2.routing_mut().isis_processes.push(isis2);

    let mut bgp2 = BgpProcess::new(65002);
    bgp2.redistribute_isis = true;
    let mut n2 = BgpNeighbor::new(ip4(10, 0, 23, 2));
    n2.remote_as = Some(65003);
    bgp2.neighbors.insert(n2.peer_ip, n2);
    r2.routing_mut().bgp_processes.push(bgp2);

    let mut r3 = NeutralConfig::new();
    r3.interfaces.insert(
        "Ethernet1".to_string(),
        make_iface("Ethernet1", None, "10.0.23.2/30"),
    );
    let mut bgp3 = BgpProcess::new(65003);
    let mut n3 = BgpNeighbor::new(ip4(10, 0, 23, 1));
    n3.remote_as = Some(65002);
    bgp3.neighbors.insert(n3.peer_ip, n3);
    r3.routing_mut().bgp_processes.push(bgp3);

    let mut l1 = Layer1Topology::new();
    connect_l1(&mut l1, "r1", "Ethernet1", "r2", "Ethernet1");
    connect_l1(&mut l1, "r2", "Ethernet2", "r3", "Ethernet1");

    let snap = NetworkSnapshot::new()
        .with_device(
            "r1",
            NeutralDeviceConfig::new(r1, ResidualConfig::default()),
        )
        .with_device(
            "r2",
            NeutralDeviceConfig::new(r2, ResidualConfig::default()),
        )
        .with_device(
            "r3",
            NeutralDeviceConfig::new(r3, ResidualConfig::default()),
        )
        .with_layer1(l1);

    let dp = Dataplane::from_snapshot(&snap);
    let r3_rib = dp.vrf_rib("r3", DEFAULT_VRF).expect("r3 default RIB");
    let routes = r3_rib.routes_for_prefix(ip_pfx("192.0.2.1/32"));
    assert!(
        routes.is_some_and(|rs| rs.iter().any(|r| r.protocol == RouteProtocol::Ebgp)),
        "r3 must learn IS-IS route 192.0.2.1/32 redistributed into BGP by r2"
    );
}

/// I-06b: Stage 3 VXLAN probing and EVPN Type-5 installation must resolve per-VNI
/// non-default underlay VRFs via `resolve_underlay_vrf` instead of hardcoding `DEFAULT_VRF`.
#[test]
fn i06_vxlan_and_evpn_type5_use_non_default_underlay_vrf() {
    let make_leaf =
        |lo_ip: &str, eth_ip: &str, peer_eth_ip: &str, peer_lo_ip: &str, tenant_ip: &str| {
            let mut cfg = NeutralConfig::new();
            cfg.vrfs
                .insert("UNDERLAY".to_string(), NeutralVrf::new("UNDERLAY"));
            let mut tenant = NeutralVrf::new("TENANT_A");
            tenant.route_distinguisher = Some(format!("{lo_ip}:100"));
            tenant.import_route_targets.insert("65000:100".to_string());
            tenant.export_route_targets.insert("65000:100".to_string());
            cfg.vrfs.insert("TENANT_A".to_string(), tenant);

            cfg.interfaces.insert(
                "Loopback0".to_string(),
                make_iface("Loopback0", Some("UNDERLAY"), &format!("{lo_ip}/32")),
            );
            cfg.interfaces.insert(
                "Ethernet1".to_string(),
                make_iface("Ethernet1", Some("UNDERLAY"), eth_ip),
            );
            cfg.interfaces.insert(
                "Vlan100".to_string(),
                make_iface("Vlan100", Some("TENANT_A"), tenant_ip),
            );
            // Underlay static route to remote VTEP in VRF UNDERLAY (NOT in DEFAULT_VRF!)
            cfg.routing_mut().static_routes.push(make_static_route(
                "UNDERLAY",
                &format!("{peer_lo_ip}/32"),
                StaticRouteNextHop::Ip {
                    address: peer_eth_ip.parse::<IpAddr>().expect("ip"),
                },
            ));

            let mut vrf_bgp = BgpProcess::new(65000);
            vrf_bgp.vrf = "TENANT_A".to_string();
            vrf_bgp.redistribute_connected = true;
            cfg.routing_mut().bgp_processes.push(vrf_bgp);

            let mut l3vni = VxlanVniConfig::l3(50100, "TENANT_A");
            l3vni.source_interface = Some("Loopback0".to_string());
            l3vni.vtep_ip = Some(lo_ip.parse::<IpAddr>().expect("vtep ip"));
            cfg.overlays_mut().vxlan_vnis.insert(50100, l3vni);
            cfg
        };

    let leaf1 = make_leaf(
        "10.255.0.1",
        "10.0.12.1/30",
        "10.0.12.2",
        "10.255.0.2",
        "10.10.1.1/24",
    );
    let leaf2 = make_leaf(
        "10.255.0.2",
        "10.0.12.2/30",
        "10.0.12.1",
        "10.255.0.1",
        "10.10.2.1/24",
    );

    let mut l1 = Layer1Topology::new();
    connect_l1(&mut l1, "leaf1", "Ethernet1", "leaf2", "Ethernet1");

    let snap = NetworkSnapshot::new()
        .with_device(
            "leaf1",
            NeutralDeviceConfig::new(leaf1, ResidualConfig::default()),
        )
        .with_device(
            "leaf2",
            NeutralDeviceConfig::new(leaf2, ResidualConfig::default()),
        )
        .with_layer1(l1);

    let dp = Dataplane::from_snapshot(&snap);
    let leaf1_tenant = dp.vrf_rib("leaf1", "TENANT_A").expect("leaf1 TENANT_A RIB");
    assert!(
        leaf1_tenant
            .routes_for_prefix(ip_pfx("10.10.2.0/24"))
            .is_some_and(|rs| rs.iter().any(|r| r.protocol == RouteProtocol::EvpnType5)),
        "leaf1 TENANT_A must install remote EVPN Type-5 route via non-default UNDERLAY VRF; obstructions: {:?}",
        dp.adjacency_obstructions()
    );
}

/// I-07: `max_ecmp_paths` must cap Static/BGP/EVPN buckets natively in `DirectVrfRib`
/// (not just IGP buckets), and `vrf_leak` must read `PackedVrfRib` directly while
/// `DirectVrfRib` pins leaked-connected recursive next-hops.
#[test]
fn i07_max_ecmp_paths_applies_to_static_routes_in_direct_rib() {
    let mut r1 = NeutralConfig::new();
    let mut vrf = NeutralVrf::new(DEFAULT_VRF);
    vrf.max_ecmp_paths = Some(2);
    r1.vrfs.insert(DEFAULT_VRF.to_string(), vrf);

    r1.interfaces.insert(
        "Ethernet1".to_string(),
        make_iface("Ethernet1", None, "10.0.1.1/30"),
    );
    r1.interfaces.insert(
        "Ethernet2".to_string(),
        make_iface("Ethernet2", None, "10.0.2.1/30"),
    );
    r1.interfaces.insert(
        "Ethernet3".to_string(),
        make_iface("Ethernet3", None, "10.0.3.1/30"),
    );

    for (if_name, nh_ip) in [
        ("Ethernet1", ip4(10, 0, 1, 2)),
        ("Ethernet2", ip4(10, 0, 2, 2)),
        ("Ethernet3", ip4(10, 0, 3, 2)),
    ] {
        r1.routing_mut().static_routes.push(make_static_route(
            DEFAULT_VRF,
            "198.51.100.0/24",
            StaticRouteNextHop::InterfaceAndIp {
                interface: if_name.to_string(),
                address: nh_ip,
            },
        ));
    }

    let snap = NetworkSnapshot::new().with_device(
        "r1",
        NeutralDeviceConfig::new(r1, ResidualConfig::default()),
    );
    let dp = Dataplane::from_snapshot(&snap);
    let rib = dp.vrf_rib("r1", DEFAULT_VRF).expect("r1 default RIB");
    let routes = rib
        .routes_for_prefix(ip_pfx("198.51.100.0/24"))
        .expect("static route installed");
    assert_eq!(
        routes.len(),
        2,
        "vrf.max_ecmp_paths = Some(2) must cap equal-cost static routes to 2 ECMP paths, got {routes:?}"
    );
    assert!(matches!(
        routes[0].next_hop,
        RibNextHop::InterfaceAndIp { .. }
    ));
}

/// I-01: Multi-hop iBGP with `fall-over bfd` on a 3-hop filter-free backbone must probe
/// RFC 5883 multi-hop BFD (`UDP/4784`, `TTL=64`), NOT single-hop BFD (`UDP/3784`, `TTL=255`),
/// and `verify_bgp_session` must materialize non-empty `forward_traces` / `return_traces`.
#[test]
fn i01_multihop_ibgp_bfd_probes_udp_4784_and_materializes_traces() {
    // R1 (Lo0 10.0.0.1) -- R2 -- R3 (Lo0 10.0.0.3), static underlay, iBGP R1 <-> R3 with BFD.
    let mut r1 = NeutralConfig::new();
    r1.interfaces.insert(
        "Loopback0".to_string(),
        make_iface("Loopback0", None, "10.0.0.1/32"),
    );
    r1.interfaces.insert(
        "Ethernet1".to_string(),
        make_iface("Ethernet1", None, "10.0.12.1/30"),
    );
    r1.routing_mut().static_routes.push(make_static_route(
        DEFAULT_VRF,
        "10.0.0.3/32",
        StaticRouteNextHop::Ip {
            address: ip4(10, 0, 12, 2),
        },
    ));
    let mut bgp1 = BgpProcess::new(65001);
    let mut n1 = BgpNeighbor::new(ip4(10, 0, 0, 3));
    n1.remote_as = Some(65001);
    n1.update_source = Some("Loopback0".to_string());
    bgp1.neighbors.insert(n1.peer_ip, n1);
    r1.routing_mut().bgp_processes.push(bgp1);

    let mut r2 = NeutralConfig::new();
    r2.interfaces.insert(
        "Ethernet1".to_string(),
        make_iface("Ethernet1", None, "10.0.12.2/30"),
    );
    r2.interfaces.insert(
        "Ethernet2".to_string(),
        make_iface("Ethernet2", None, "10.0.23.1/30"),
    );
    r2.routing_mut().static_routes.push(make_static_route(
        DEFAULT_VRF,
        "10.0.0.1/32",
        StaticRouteNextHop::Ip {
            address: ip4(10, 0, 12, 1),
        },
    ));
    r2.routing_mut().static_routes.push(make_static_route(
        DEFAULT_VRF,
        "10.0.0.3/32",
        StaticRouteNextHop::Ip {
            address: ip4(10, 0, 23, 2),
        },
    ));

    let mut r3 = NeutralConfig::new();
    r3.interfaces.insert(
        "Loopback0".to_string(),
        make_iface("Loopback0", None, "10.0.0.3/32"),
    );
    r3.interfaces.insert(
        "Ethernet1".to_string(),
        make_iface("Ethernet1", None, "10.0.23.2/30"),
    );
    r3.routing_mut().static_routes.push(make_static_route(
        DEFAULT_VRF,
        "10.0.0.1/32",
        StaticRouteNextHop::Ip {
            address: ip4(10, 0, 23, 1),
        },
    ));
    let mut bgp3 = BgpProcess::new(65001);
    let mut n3 = BgpNeighbor::new(ip4(10, 0, 0, 1));
    n3.remote_as = Some(65001);
    n3.update_source = Some("Loopback0".to_string());
    bgp3.neighbors.insert(n3.peer_ip, n3);
    r3.routing_mut().bgp_processes.push(bgp3);

    // Enable `fall-over bfd` on R1 -> 10.0.0.3 via vendor extra attribute.
    let mut r1_dev = NeutralDeviceConfig::new(r1, ResidualConfig::default());
    r1_dev
        .vendor_ext_mut(Platform::CiscoIos)
        .data_mut()
        .extra_attributes
        .insert("bgp_bfd:10.0.0.3".to_string(), "true".to_string());

    let mut l1 = Layer1Topology::new();
    connect_l1(&mut l1, "r1", "Ethernet1", "r2", "Ethernet1");
    connect_l1(&mut l1, "r2", "Ethernet2", "r3", "Ethernet1");

    let snap = NetworkSnapshot::new()
        .with_device("r1", r1_dev)
        .with_device(
            "r2",
            NeutralDeviceConfig::new(r2, ResidualConfig::default()),
        )
        .with_device(
            "r3",
            NeutralDeviceConfig::new(r3, ResidualConfig::default()),
        )
        .with_layer1(l1);

    let dp = Dataplane::from_snapshot(&snap);
    let res = dp.verify_bgp_session("r1", DEFAULT_VRF, ip4(10, 0, 0, 3));
    assert!(
        res.established,
        "multi-hop iBGP+BFD must establish: {:?}",
        res.obstruction
    );
    assert!(
        !res.forward_traces.is_empty() && !res.return_traces.is_empty(),
        "public verify_bgp_session must materialize forward and return traces"
    );
    let bfd_check = res
        .checks
        .iter()
        .find(|c| c.name == "bfd_fate_sharing")
        .expect("bfd_fate_sharing check present");
    assert!(
        bfd_check.passed && bfd_check.detail.contains("UDP/4784"),
        "expected multi-hop BFD UDP/4784 check, got: {bfd_check:?}"
    );
}

/// I-08b: Denied control-plane probes must attach `witness_meta` (`dscp = 48`, `ttl = Some(...)`)
/// and expose `AdjacencyObstructionReport::flow_witness()`.
#[test]
fn i08_denied_control_plane_obstruction_carries_witness_meta_and_flow_witness() {
    let mut r1 = NeutralConfig::new();
    r1.interfaces.insert(
        "Ethernet1".to_string(),
        make_iface("Ethernet1", None, "10.0.12.1/30"),
    );
    let mut bgp1 = BgpProcess::new(65001);
    let mut n1 = BgpNeighbor::new(ip4(10, 0, 12, 2));
    n1.remote_as = Some(65002);
    bgp1.neighbors.insert(n1.peer_ip, n1);
    r1.routing_mut().bgp_processes.push(bgp1);

    let mut deny_all = IpAccessList {
        name: "DENY_ALL".to_string(),
        ..IpAccessList::default()
    };
    deny_all.lines.push(AclLine::new(AclAction::Deny));
    r1.security_mut()
        .ipv4_acls
        .insert("DENY_ALL".to_string(), deny_all);

    let mut r2 = NeutralConfig::new();
    r2.interfaces.insert(
        "Ethernet1".to_string(),
        make_iface("Ethernet1", None, "10.0.12.2/30"),
    );
    let mut bgp2 = BgpProcess::new(65002);
    let mut n2 = BgpNeighbor::new(ip4(10, 0, 12, 1));
    n2.remote_as = Some(65001);
    bgp2.neighbors.insert(n2.peer_ip, n2);
    r2.routing_mut().bgp_processes.push(bgp2);

    let mut r1_dev = NeutralDeviceConfig::new(r1, ResidualConfig::default());
    r1_dev
        .vendor_ext_mut(Platform::CiscoIos)
        .data_mut()
        .extra_attributes
        .insert("local_output_ipv4_acl".to_string(), "DENY_ALL".to_string());

    let mut l1 = Layer1Topology::new();
    connect_l1(&mut l1, "r1", "Ethernet1", "r2", "Ethernet1");

    let snap = NetworkSnapshot::new()
        .with_device("r1", r1_dev)
        .with_device(
            "r2",
            NeutralDeviceConfig::new(r2, ResidualConfig::default()),
        )
        .with_layer1(l1);

    let dp = Dataplane::from_snapshot(&snap);
    let obs = dp
        .adjacency_obstructions()
        .iter()
        .find(|o| o.local_node == "r1" || o.remote_node.as_deref() == Some("r1"))
        .expect("expected BGP obstruction from local_output_ipv4_acl");
    let fw = obs.flow_witness().expect("flow_witness must be Some");
    assert_eq!(
        fw.meta.dscp, 48,
        "control-plane witness must carry CS6 DSCP=48"
    );
    assert_eq!(
        fw.meta.ttl,
        Some(1),
        "single-hop eBGP witness must carry TTL=1"
    );
    assert_eq!(obs.witness_meta, Some(fw.meta));
}

/// I-07b: Packed `vrf_leak` must leak routes across VRFs via BGP Route-Targets without
/// `to_vrf_rib` unpacking and preserve `CrossVrfRouteProvenance`.
#[test]
fn i07_packed_vrf_leak_preserves_route_target_leaking_and_provenance() {
    let mut r1 = NeutralConfig::new();
    let mut vrf_a = NeutralVrf::new("VRF_A");
    vrf_a.export_route_targets.insert("65000:1".to_string());
    let mut vrf_b = NeutralVrf::new("VRF_B");
    vrf_b.import_route_targets.insert("65000:1".to_string());
    r1.vrfs.insert("VRF_A".to_string(), vrf_a);
    r1.vrfs.insert("VRF_B".to_string(), vrf_b);

    r1.interfaces.insert(
        "Ethernet1".to_string(),
        make_iface("Ethernet1", Some("VRF_A"), "10.10.1.1/24"),
    );
    r1.interfaces.insert(
        "Ethernet2".to_string(),
        make_iface("Ethernet2", Some("VRF_B"), "10.20.1.1/24"),
    );

    let snap = NetworkSnapshot::new().with_device(
        "r1",
        NeutralDeviceConfig::new(r1, ResidualConfig::default()),
    );
    let dp = Dataplane::from_snapshot(&snap);
    let vrf_b_rib = dp.vrf_rib("r1", "VRF_B").expect("r1 VRF_B RIB");
    let leaked = vrf_b_rib
        .routes_for_prefix(ip_pfx("10.10.1.0/24"))
        .expect("10.10.1.0/24 leaked from VRF_A into VRF_B");
    assert!(
        leaked
            .iter()
            .any(|r| matches!(&r.next_hop, RibNextHop::NextVrf { vrf } if vrf == "VRF_A")),
        "expected NextVrf(VRF_A) leaked route, got {leaked:?}"
    );
    assert!(
        dp.vrf_leaks().get("r1").is_some_and(|v| v
            .iter()
            .any(|p| p.source_vrf == "VRF_A" && p.target_vrf == "VRF_B")),
        "expected CrossVrfRouteProvenance for VRF_A -> VRF_B"
    );
}
