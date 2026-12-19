//! Integration tests for EVPN Type-2, Type-3, and Type-5 RIB convergence and
//! symmetric IRB L3 VNI route installation into tenant VRF RIBs.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};

use hier_config_dataplane::{Dataplane, EVPN_ADMIN_DISTANCE, RibNextHop, RouteProtocol};
use hier_config_ir::{
    DEFAULT_VRF, EvpnType2Route, NeutralConfig, NeutralDeviceConfig, NeutralInterface, NeutralVrf,
    SwitchportMode, VxlanVniConfig,
};
use hier_config_topology::NetworkSnapshot;

use crate::common::{dataplane_from_models, from_model, ip_pfx, ip4, static_ip, v4_pfx};

fn routed_iface(name: &str, ipv4: &str, vrf: Option<&str>) -> NeutralInterface {
    let mut iface = NeutralInterface::new(name);
    iface.l2_mut().mode = Some(SwitchportMode::Routed);
    iface.l3_mut().vrf = vrf.map(str::to_string);
    iface.l3_mut().ipv4_addresses.push(v4_pfx(ipv4));
    iface
}

fn add_vni(cfg: &mut NeutralConfig, mut vni: VxlanVniConfig, src_if: &str, rt: &str) {
    vni.source_interface = Some(src_if.to_string());
    vni.import_rts.insert(rt.to_string());
    vni.export_rts.insert(rt.to_string());
    cfg.overlays_mut().vxlan_vnis.insert(vni.vni, vni);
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
    let vtep_str = loopback_ip.split('/').next().expect("ip");
    cfg.vrfs.insert(
        "TENANT_A".to_string(),
        NeutralVrf {
            name: "TENANT_A".to_string(),
            route_distinguisher: Some(format!("{vtep_str}:50001")),
            import_route_targets: BTreeSet::from([l3_rt.to_string()]),
            export_route_targets: BTreeSet::from([l3_rt.to_string()]),
            ..NeutralVrf::default()
        },
    );

    for (name, ip, vrf) in [
        ("Loopback1", loopback_ip, None),
        ("Ethernet1", underlay_ip, None),
        ("Vlan10", tenant_subnet, Some("TENANT_A")),
    ] {
        cfg.interfaces
            .insert(name.to_string(), routed_iface(name, ip, vrf));
    }

    cfg.routing.static_routes.push(static_ip(
        DEFAULT_VRF,
        remote_loopback_prefix,
        underlay_peer_ip,
    ));

    add_vni(&mut cfg, VxlanVniConfig::l2(10010, 10), "Loopback1", l2_rt);
    add_vni(
        &mut cfg,
        VxlanVniConfig::l3(50001, "TENANT_A"),
        "Loopback1",
        l3_rt,
    );

    if let Some((mac, host_ip)) = local_mac {
        cfg.overlays_mut()
            .local_evpn_type2_routes
            .push(EvpnType2Route {
                vni: 10010,
                mac: mac.to_string(),
                ip: Some(host_ip),
                vtep_ip: vtep_str.parse().expect("valid vtep ip"),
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
        Some(("00:50:56:00:00:01", ip4(203, 0, 113, 10))),
    );
    let leaf2 = build_leaf(
        "192.0.2.12/32",
        "198.51.100.2/30",
        "192.0.2.11/32",
        Ipv4Addr::new(198, 51, 100, 1),
        "203.0.113.129/25",
        "65001:10010",
        "65001:50001",
        Some(("00:50:56:00:00:02", ip4(203, 0, 113, 140))),
    );

    let dp = dataplane_from_models([("leaf1", leaf1), ("leaf2", leaf2)]);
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
    assert!(flood.contains(&ip4(192, 0, 2, 11)));
    assert!(flood.contains(&ip4(192, 0, 2, 12)));

    // Check EVPN Type-5 symmetric IRB installation into leaf1 TENANT_A VRF RIB.
    let leaf1_vrf = dp.vrf_rib("leaf1", "TENANT_A").expect("leaf1 TENANT_A RIB");
    let routes = leaf1_vrf
        .routes_for_prefix(ip_pfx("203.0.113.128/25"))
        .expect("EVPN Type-5 route installed in TENANT_A");
    assert_eq!(routes.len(), 1);
    assert_eq!(routes[0].protocol, RouteProtocol::EvpnType5);
    assert_eq!(routes[0].admin_distance, EVPN_ADMIN_DISTANCE);
    assert_eq!(routes[0].tag, Some(50001));
    assert_eq!(
        routes[0].next_hop,
        RibNextHop::InterfaceAndIp {
            interface: "Ethernet1".to_string(),
            address: ip4(192, 0, 2, 12),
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

    let dp = dataplane_from_models([("leaf1", leaf1), ("leaf2", leaf2)]);
    let leaf1_vrf = dp.vrf_rib("leaf1", "TENANT_A").expect("leaf1 TENANT_A RIB");
    assert!(
        leaf1_vrf
            .routes_for_prefix(ip_pfx("203.0.113.128/25"))
            .is_none()
    );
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
            add_vni(
                &mut cfg,
                VxlanVniConfig::l2(vni, vlan),
                "Loopback0",
                &format!("65001:{vni}"),
            );
        }

        let dev: NeutralDeviceConfig = from_model(cfg);
        snapshot = snapshot.with_device(format!("vtep-{idx:03}"), dev);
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
