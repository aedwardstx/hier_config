//! Integration tests for EVPN, VXLAN, MLAG/vPC, VRRP/HSRP, and `IPsec` questions.

use hier_config_dataplane::Dataplane;
use hier_config_ir::{
    DEFAULT_VRF, EvpnType2Route, FhrpProtocol, FirstHopRedundancyGroup, MlagDomain, NeutralConfig,
    NeutralDeviceConfig, NeutralInterface, NeutralVlan, SecretValue, StaticRoute,
    StaticRouteNextHop, SwitchportMode, TunnelConfig, VxlanVniConfig,
};
use hier_config_questions::{
    AnswerValue, EvpnRibQuestion, IpsecEdgesQuestion, MlagPropertiesQuestion, RoutesQuestion,
    VrrpHsrpPropertiesQuestion, VxlanEdgesQuestion, VxlanVniPropertiesQuestion,
};
use hier_config_topology::NetworkSnapshot;
use std::collections::{BTreeMap, BTreeSet};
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

#[allow(clippy::too_many_lines)]
fn build_fabric_snapshot() -> NetworkSnapshot {
    let mut leaf1 = NeutralConfig::new();
    leaf1.switching_mut().vlans.insert(10, NeutralVlan::new(10));
    leaf1.interfaces.insert(
        "Loopback1".to_string(),
        routed_iface("Loopback1", "192.0.2.11/32", None),
    );
    leaf1.interfaces.insert(
        "Ethernet1".to_string(),
        routed_iface("Ethernet1", "198.51.100.1/30", None),
    );
    let mut l1_svi = routed_iface("Vlan10", "203.0.113.2/25", Some("TENANT_A"));
    l1_svi
        .protocols_mut()
        .fhrp_groups
        .push(FirstHopRedundancyGroup {
            protocol: FhrpProtocol::Vrrp,
            group_id: 10,
            virtual_ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)),
            priority: 150,
            preempt: true,
            virtual_mac: None,
            auth: None,
        });
    leaf1.interfaces.insert("Vlan10".to_string(), l1_svi);
    let mut l1_tun = routed_iface("Tunnel0", "198.51.100.101/30", None);
    l1_tun.tunnel = Some(Box::new(TunnelConfig {
        source_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 11))),
        destination_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 12))),
        tunnel_key: Some(7),
        ipsec_profile: Some("FABRIC-IPSEC".to_string()),
        pre_shared_key: Some(SecretValue::new("top-secret-psk")),
    }));
    leaf1.interfaces.insert("Tunnel0".to_string(), l1_tun);
    leaf1.routing.static_routes.push(StaticRoute {
        vrf: DEFAULT_VRF.to_string(),
        prefix: "192.0.2.12/32".parse().expect("prefix"),
        next_hop: StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2)),
        },
        admin_distance: None,
        tag: None,
        track_id: None,
        as_path: Vec::new(),
        color: None,
        color2: None,
        no_resolve: false,
    });

    let mut l1_vni_l2 = VxlanVniConfig::l2(10010, 10);
    l1_vni_l2.source_interface = Some("Loopback1".to_string());
    l1_vni_l2.import_rts.insert("65001:10010".to_string());
    l1_vni_l2.export_rts.insert("65001:10010".to_string());
    leaf1.overlays_mut().vxlan_vnis.insert(10010, l1_vni_l2);

    let mut l1_vni_l3 = VxlanVniConfig::l3(50001, "TENANT_A");
    l1_vni_l3.source_interface = Some("Loopback1".to_string());
    l1_vni_l3.import_rts.insert("65001:50001".to_string());
    l1_vni_l3.export_rts.insert("65001:50001".to_string());
    leaf1.overlays_mut().vxlan_vnis.insert(50001, l1_vni_l3);

    leaf1
        .overlays_mut()
        .local_evpn_type2_routes
        .push(EvpnType2Route {
            vni: 10010,
            mac: "00:50:56:00:10:01".to_string(),
            ip: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))),
            vtep_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 11)),
            route_distinguisher: "192.0.2.11:10010".to_string(),
            route_targets: BTreeSet::from(["65001:10010".to_string()]),
            origin_node: "leaf1".to_string(),
        });
    leaf1.switching_mut().mlag = Some(MlagDomain {
        domain_id: "MLAG-1".to_string(),
        local_interface: Some("Vlan4094".to_string()),
        peer_address: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2))),
        peer_link: Some("Port-Channel1000".to_string()),
        member_lags: BTreeMap::from([(10, "Port-Channel10".to_string())]),
        ..MlagDomain::default()
    });

    let mut leaf2 = NeutralConfig::new();
    leaf2.switching_mut().vlans.insert(10, NeutralVlan::new(10));
    leaf2.interfaces.insert(
        "Loopback1".to_string(),
        routed_iface("Loopback1", "192.0.2.12/32", None),
    );
    leaf2.interfaces.insert(
        "Ethernet1".to_string(),
        routed_iface("Ethernet1", "198.51.100.2/30", None),
    );
    let mut l2_svi = routed_iface("Vlan10", "203.0.113.3/25", Some("TENANT_A"));
    l2_svi
        .protocols_mut()
        .fhrp_groups
        .push(FirstHopRedundancyGroup {
            protocol: FhrpProtocol::Vrrp,
            group_id: 10,
            virtual_ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)),
            priority: 100,
            preempt: false,
            virtual_mac: None,
            auth: None,
        });
    leaf2.interfaces.insert("Vlan10".to_string(), l2_svi);
    leaf2.interfaces.insert(
        "Vlan20".to_string(),
        routed_iface("Vlan20", "203.0.113.129/25", Some("TENANT_A")),
    );
    let mut l2_tun = routed_iface("Tunnel0", "198.51.100.102/30", None);
    l2_tun.tunnel = Some(Box::new(TunnelConfig {
        source_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 12))),
        destination_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 11))),
        tunnel_key: Some(7),
        ipsec_profile: Some("FABRIC-IPSEC".to_string()),
        pre_shared_key: Some(SecretValue::new("top-secret-psk")),
    }));
    leaf2.interfaces.insert("Tunnel0".to_string(), l2_tun);
    leaf2.routing.static_routes.push(StaticRoute {
        vrf: DEFAULT_VRF.to_string(),
        prefix: "192.0.2.11/32".parse().expect("prefix"),
        next_hop: StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
        },
        admin_distance: None,
        tag: None,
        track_id: None,
        as_path: Vec::new(),
        color: None,
        color2: None,
        no_resolve: false,
    });

    let mut l2_vni_l2 = VxlanVniConfig::l2(10010, 10);
    l2_vni_l2.source_interface = Some("Loopback1".to_string());
    l2_vni_l2.import_rts.insert("65001:10010".to_string());
    l2_vni_l2.export_rts.insert("65001:10010".to_string());
    leaf2.overlays_mut().vxlan_vnis.insert(10010, l2_vni_l2);

    let mut l2_vni_l3 = VxlanVniConfig::l3(50001, "TENANT_A");
    l2_vni_l3.source_interface = Some("Loopback1".to_string());
    l2_vni_l3.import_rts.insert("65001:50001".to_string());
    l2_vni_l3.export_rts.insert("65001:50001".to_string());
    leaf2.overlays_mut().vxlan_vnis.insert(50001, l2_vni_l3);

    leaf2.switching_mut().mlag = Some(MlagDomain {
        domain_id: "MLAG-1".to_string(),
        local_interface: Some("Vlan4094".to_string()),
        peer_address: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))),
        peer_link: Some("Port-Channel1000".to_string()),
        member_lags: BTreeMap::from([(10, "Port-Channel10".to_string())]),
        ..MlagDomain::default()
    });

    NetworkSnapshot::new()
        .with_device("leaf1", NeutralDeviceConfig::from_model(leaf1))
        .with_device("leaf2", NeutralDeviceConfig::from_model(leaf2))
}

#[test]
fn evpn_and_vxlan_questions_return_expected_tables() {
    let snapshot = build_fabric_snapshot();
    let dp = Dataplane::from_snapshot(&snapshot);

    // 1. VxlanEdgesQuestion
    let vxlan_edges = VxlanEdgesQuestion::new().execute(&dp);
    assert_eq!(vxlan_edges.question(), "vxlan_edges");
    assert_eq!(vxlan_edges.rows().len(), 4);
    let filtered_vxlan = VxlanEdgesQuestion::new()
        .with_nodes(vec!["leaf1".to_string()])
        .with_vnis(vec![10010])
        .execute(&dp);
    assert_eq!(filtered_vxlan.rows().len(), 1);

    // 2. EvpnRibQuestion
    let evpn_rib = EvpnRibQuestion::new().execute(&dp);
    assert_eq!(evpn_rib.question(), "evpn_rib");
    assert!(
        evpn_rib
            .rows()
            .iter()
            .any(|r| r.get("route_type") == Some(&AnswerValue::from("type2")))
    );
    assert!(
        evpn_rib
            .rows()
            .iter()
            .any(|r| r.get("route_type") == Some(&AnswerValue::from("type3")))
    );
    assert!(
        evpn_rib
            .rows()
            .iter()
            .any(|r| r.get("route_type") == Some(&AnswerValue::from("type5")))
    );
    let only_t5 = EvpnRibQuestion::new()
        .with_nodes(vec!["leaf1".to_string()])
        .with_vnis(vec![50001])
        .with_route_types(vec!["type5".to_string()])
        .execute(&dp);
    assert_ne!(only_t5.rows(), []);

    // 3. VxlanVniPropertiesQuestion
    let vni_props = VxlanVniPropertiesQuestion::new().execute(&dp);
    assert_eq!(vni_props.question(), "vxlan_vni_properties");
    assert_eq!(vni_props.rows().len(), 4);

    // Also verify RoutesQuestion reports `evpn_type5` for symmetric IRB routes.
    let routes = RoutesQuestion::new()
        .with_nodes(vec!["leaf1".to_string()])
        .with_vrfs(vec!["TENANT_A".to_string()])
        .execute(&dp);
    assert!(
        routes
            .rows()
            .iter()
            .any(|r| r.get("protocol") == Some(&AnswerValue::from("evpn_type5")))
    );
}

#[test]
fn mlag_fhrp_and_ipsec_questions_return_expected_tables() {
    let snapshot = build_fabric_snapshot();
    let dp = Dataplane::from_snapshot(&snapshot);

    // 4. MlagPropertiesQuestion
    let mlag_props = MlagPropertiesQuestion::new().execute(&dp);
    assert_eq!(mlag_props.question(), "mlag_properties");
    assert_eq!(mlag_props.rows().len(), 2);
    let leaf1_mlag = mlag_props
        .rows()
        .iter()
        .find(|r| r.get("node") == Some(&AnswerValue::from("leaf1")))
        .expect("leaf1 mlag row");
    assert_eq!(
        leaf1_mlag.get("peer_node"),
        Some(&AnswerValue::from("leaf2"))
    );

    // 5. VrrpHsrpPropertiesQuestion
    let fhrp_props = VrrpHsrpPropertiesQuestion::new().execute(&dp);
    assert_eq!(fhrp_props.question(), "vrrp_hsrp_properties");
    assert_eq!(fhrp_props.rows().len(), 2);
    let leaf1_fhrp = fhrp_props
        .rows()
        .iter()
        .find(|r| r.get("node") == Some(&AnswerValue::from("leaf1")))
        .expect("leaf1 fhrp row");
    assert_eq!(leaf1_fhrp.get("is_active"), Some(&AnswerValue::Bool(true)));
    let leaf2_fhrp = fhrp_props
        .rows()
        .iter()
        .find(|r| r.get("node") == Some(&AnswerValue::from("leaf2")))
        .expect("leaf2 fhrp row");
    assert_eq!(leaf2_fhrp.get("is_active"), Some(&AnswerValue::Bool(false)));

    // 6. IpsecEdgesQuestion
    let ipsec_edges = IpsecEdgesQuestion::new().execute(&dp);
    assert_eq!(ipsec_edges.question(), "ipsec_edges");
    assert_eq!(ipsec_edges.rows().len(), 2);
    assert!(
        ipsec_edges
            .rows()
            .iter()
            .all(|r| r.get("is_ipsec") == Some(&AnswerValue::Bool(true)))
    );
}
