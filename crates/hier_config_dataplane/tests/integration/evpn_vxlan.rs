//! Integration tests for EVPN Type-2, Type-3, and Type-5 RIB convergence and
//! symmetric IRB L3 VNI route installation into tenant VRF RIBs.

use hier_config_dataplane::{Dataplane, EVPN_ADMIN_DISTANCE, RibNextHop, RouteProtocol};
use hier_config_ir::{
    DEFAULT_VRF, EvpnType2Route, IpPrefix, NeutralConfig, NeutralDeviceConfig, NeutralInterface,
    NeutralVrf, StaticRoute, StaticRouteNextHop, SwitchportMode, VxlanVniConfig,
};
use hier_config_topology::NetworkSnapshot;
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};

fn routed_iface(name: &str, ipv4: &str, vrf: Option<&str>) -> NeutralInterface {
    let mut iface = NeutralInterface::new(name);
    iface.l2_mut().mode = Some(SwitchportMode::Routed);
    iface.l3_mut().vrf = vrf.map(str::to_string);
    iface
        .l3_mut()
        .ipv4_addresses
        .push(ipv4.parse().expect("valid ipv4"));
    iface
}

#[allow(clippy::too_many_arguments)]
fn build_leaf(
    loopback_ip: &str,
    underlay_ip: &str,
    remote_loopback_prefix: &str,
    underlay_peer_ip: Ipv4Addr,
    tenant_subnet: &str,
    l2_rt: &str,
    l3_rt: &str,
    local_mac: Option<(&str, IpAddr)>,
) -> NeutralConfig {
    let mut cfg = NeutralConfig::new();
    cfg.vrfs.insert(
        "TENANT_A".to_string(),
        NeutralVrf {
            name: "TENANT_A".to_string(),
            description: None,
            route_distinguisher: Some(format!("{}:50001", loopback_ip.split('/').next().unwrap())),
            import_route_targets: BTreeSet::from([l3_rt.to_string()]),
            export_route_targets: BTreeSet::from([l3_rt.to_string()]),
            max_ecmp_paths: None,
            leak_policy: None,
            ipv4_routing: None,
            ipv6_routing: None,
        },
    );

    cfg.interfaces.insert(
        "Loopback1".to_string(),
        routed_iface("Loopback1", loopback_ip, None),
    );
    cfg.interfaces.insert(
        "Ethernet1".to_string(),
        routed_iface("Ethernet1", underlay_ip, None),
    );
    cfg.interfaces.insert(
        "Vlan10".to_string(),
        routed_iface("Vlan10", tenant_subnet, Some("TENANT_A")),
    );

    // Underlay reachability to remote VTEP loopback.
    cfg.routing.static_routes.push(StaticRoute {
        vrf: DEFAULT_VRF.to_string(),
        prefix: remote_loopback_prefix.parse().expect("valid prefix"),
        next_hop: StaticRouteNextHop::Ip {
            address: IpAddr::V4(underlay_peer_ip),
        },
        admin_distance: None,
        tag: None,
        track_id: None,
        as_path: Vec::new(),
        color: None,
        color2: None,
        no_resolve: false,
    });

    // L2 VNI 10010 for VLAN 10.
    let mut l2_vni = VxlanVniConfig::l2(10010, 10);
    l2_vni.source_interface = Some("Loopback1".to_string());
    l2_vni.import_rts.insert(l2_rt.to_string());
    l2_vni.export_rts.insert(l2_rt.to_string());
    cfg.overlays_mut().vxlan_vnis.insert(10010, l2_vni);

    // L3 VNI 50001 for TENANT_A symmetric IRB.
    let mut l3_vni = VxlanVniConfig::l3(50001, "TENANT_A");
    l3_vni.source_interface = Some("Loopback1".to_string());
    l3_vni.import_rts.insert(l3_rt.to_string());
    l3_vni.export_rts.insert(l3_rt.to_string());
    cfg.overlays_mut().vxlan_vnis.insert(50001, l3_vni);

    if let Some((mac, host_ip)) = local_mac {
        let vtep_ip: IpAddr = loopback_ip
            .split('/')
            .next()
            .expect("ip")
            .parse()
            .expect("valid vtep ip");
        cfg.overlays_mut()
            .local_evpn_type2_routes
            .push(EvpnType2Route {
                vni: 10010,
                mac: mac.to_string(),
                ip: Some(host_ip),
                vtep_ip,
                route_distinguisher: String::new(),
                route_targets: BTreeSet::new(),
                origin_node: String::new(),
            });
    }

    cfg
}

#[test]
fn evpn_type2_type3_and_type5_symmetric_irb_converge_across_vteps() {
    let leaf1 = build_leaf(
        "192.0.2.11/32",
        "198.51.100.1/30",
        "192.0.2.12/32",
        Ipv4Addr::new(198, 51, 100, 2),
        "203.0.113.1/25",
        "65001:10010",
        "65001:50001",
        Some((
            "00:50:56:00:00:01",
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)),
        )),
    );
    let leaf2 = build_leaf(
        "192.0.2.12/32",
        "198.51.100.2/30",
        "192.0.2.11/32",
        Ipv4Addr::new(198, 51, 100, 1),
        "203.0.113.129/25",
        "65001:10010",
        "65001:50001",
        Some((
            "00:50:56:00:00:02",
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 140)),
        )),
    );

    let snapshot = NetworkSnapshot::new()
        .with_device("leaf1", NeutralDeviceConfig::from_model(leaf1))
        .with_device("leaf2", NeutralDeviceConfig::from_model(leaf2));

    let dp = Dataplane::from_snapshot(&snapshot);
    assert!(dp.report().converged);

    // Check EVPN Type-2 MAC/IP convergence on leaf1 (has both local and remote MAC).
    let leaf1_evpn = dp.evpn_rib("leaf1").expect("leaf1 EVPN RIB");
    assert_eq!(leaf1_evpn.type2_routes.len(), 2);
    assert!(
        leaf1_evpn
            .type2_routes
            .iter()
            .any(|r| r.mac == "00:50:56:00:00:02" && r.origin_node == "leaf2")
    );

    // Check EVPN Type-3 IMET flood-list on leaf1 includes leaf2 VTEP.
    let flood = leaf1_evpn.flood_list_for_vni(10010);
    assert!(flood.contains(&IpAddr::V4(Ipv4Addr::new(192, 0, 2, 11))));
    assert!(flood.contains(&IpAddr::V4(Ipv4Addr::new(192, 0, 2, 12))));

    // Check EVPN Type-5 symmetric IRB installation into leaf1 TENANT_A VRF RIB.
    let leaf1_vrf = dp.vrf_rib("leaf1", "TENANT_A").expect("leaf1 TENANT_A RIB");
    let remote_prefix: IpPrefix = "203.0.113.128/25".parse().expect("valid prefix");
    let routes = leaf1_vrf
        .routes_for_prefix(remote_prefix)
        .expect("EVPN Type-5 route installed in TENANT_A");
    assert_eq!(routes.len(), 1);
    assert_eq!(routes[0].protocol, RouteProtocol::EvpnType5);
    assert_eq!(routes[0].admin_distance, EVPN_ADMIN_DISTANCE);
    assert_eq!(routes[0].tag, Some(50001));
    assert_eq!(
        routes[0].next_hop,
        RibNextHop::InterfaceAndIp {
            interface: "Ethernet1".to_string(),
            address: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 12)),
        }
    );
}

#[test]
fn evpn_rt_mismatch_blocks_route_import() {
    let leaf1 = build_leaf(
        "192.0.2.11/32",
        "198.51.100.1/30",
        "192.0.2.12/32",
        Ipv4Addr::new(198, 51, 100, 2),
        "203.0.113.1/25",
        "65001:10010",
        "65001:50001",
        None,
    );
    let leaf2 = build_leaf(
        "192.0.2.12/32",
        "198.51.100.2/30",
        "192.0.2.11/32",
        Ipv4Addr::new(198, 51, 100, 1),
        "203.0.113.129/25",
        "65001:99999",
        "65001:88888",
        None,
    );

    let snapshot = NetworkSnapshot::new()
        .with_device("leaf1", NeutralDeviceConfig::from_model(leaf1))
        .with_device("leaf2", NeutralDeviceConfig::from_model(leaf2));

    let dp = Dataplane::from_snapshot(&snapshot);
    let leaf1_vrf = dp.vrf_rib("leaf1", "TENANT_A").expect("leaf1 TENANT_A RIB");
    let remote_prefix: IpPrefix = "203.0.113.128/25".parse().expect("valid prefix");
    assert!(leaf1_vrf.routes_for_prefix(remote_prefix).is_none());
}

fn build_l2_vtep_snapshot(
    vtep_count: usize,
    vni_count: u32,
    base_vni: u32,
    base_vlan: u16,
) -> (NetworkSnapshot, BTreeSet<IpAddr>) {
    let mut snapshot = NetworkSnapshot::new();
    let mut expected_vtep_ips: BTreeSet<IpAddr> = BTreeSet::new();

    for idx in 1..=vtep_count {
        let oct3 = u8::try_from(idx / 256).expect("oct3");
        let oct4 = u8::try_from(idx % 256).expect("oct4");
        let vtep_ip = Ipv4Addr::new(10, 255, oct3, oct4);
        expected_vtep_ips.insert(IpAddr::V4(vtep_ip));

        let mut cfg = NeutralConfig::new();
        cfg.interfaces.insert(
            "Loopback0".to_string(),
            routed_iface("Loopback0", &format!("{vtep_ip}/32"), None),
        );

        for v in 0..vni_count {
            let vni = base_vni + v;
            let vlan = base_vlan + u16::try_from(v).expect("vlan");
            let rt = format!("65001:{vni}");
            let mut l2_vni = VxlanVniConfig::l2(vni, vlan);
            l2_vni.source_interface = Some("Loopback0".to_string());
            l2_vni.import_rts.insert(rt.clone());
            l2_vni.export_rts.insert(rt);
            cfg.overlays_mut().vxlan_vnis.insert(vni, l2_vni);
        }

        snapshot = snapshot.with_device(
            format!("vtep-{idx:03}"),
            NeutralDeviceConfig::from_model(cfg),
        );
    }

    (snapshot, expected_vtep_ips)
}

#[test]
fn compact_evpn_tables_deduplicate_100_vteps_by_10_vnis_and_unpack_exact_ribs() {
    const VTEP_COUNT: usize = 100;
    const VNI_COUNT: u32 = 10;
    const BASE_VNI: u32 = 10_000;
    const BASE_VLAN: u16 = 100;
    const EXPECTED_POOL_SIZE: usize = VTEP_COUNT * (VNI_COUNT as usize);

    let (snapshot, expected_vtep_ips) =
        build_l2_vtep_snapshot(VTEP_COUNT, VNI_COUNT, BASE_VNI, BASE_VLAN);

    let dp = Dataplane::from_snapshot(&snapshot);
    assert!(dp.report().converged);

    let compact = dp.compact_evpn_tables();
    assert_eq!(compact.devices.len(), VTEP_COUNT);
    assert_eq!(
        compact.pool_type3.len(),
        EXPECTED_POOL_SIZE,
        "expected 1,000 deduplicated pool Type-3 entries, not 100,000 cloned structs"
    );
    assert_eq!(compact.pool_type2.len(), 0);
    assert_eq!(compact.pool_type5.len(), 0);

    let compact_vtep1 = compact
        .devices
        .get("vtep-001")
        .expect("vtep-001 compact EVPN RIB");
    assert_eq!(compact_vtep1.type3_ids.len(), EXPECTED_POOL_SIZE);

    // Lazy per-device unpacking returns the exact expected EvpnRib.
    let vtep1_rib = dp.evpn_rib("vtep-001").expect("vtep-001 unpacked EVPN RIB");
    assert_eq!(vtep1_rib.type3_routes.len(), EXPECTED_POOL_SIZE);
    assert_eq!(vtep1_rib.type2_routes.len(), 0);
    assert_eq!(vtep1_rib.type5_routes.len(), 0);
    for v in 0..VNI_COUNT {
        assert_eq!(
            vtep1_rib.flood_list_for_vni(BASE_VNI + v),
            expected_vtep_ips
        );
    }

    // Full table unpacking matches per-device unpacking and covers all VTEPs.
    let all_ribs = dp.evpn_ribs();
    assert_eq!(all_ribs.len(), VTEP_COUNT);
    assert_eq!(all_ribs.get("vtep-001"), Some(vtep1_rib));
    assert_eq!(
        dp.evpn_rib("vtep-100"),
        all_ribs.get("vtep-100"),
        "evpn_rib should return exact same rib after evpn_ribs() materialization"
    );
}
