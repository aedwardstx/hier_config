//! Integration tests for EVPN, VXLAN, MLAG/vPC, VRRP/HSRP, and `IPsec` questions.

use hier_config_dataplane::Dataplane;
use hier_config_ir::{
    DEFAULT_VRF, EvpnType2Route, FhrpProtocol, FirstHopRedundancyGroup, MlagDomain, NeutralConfig,
    NeutralVlan, SecretValue, TunnelConfig, VxlanVniConfig,
};
use hier_config_questions::{
    EvpnRibQuestion, IpsecEdgesQuestion, MlagPropertiesQuestion, RoutesQuestion,
    VrrpHsrpPropertiesQuestion, VxlanEdgesQuestion, VxlanVniPropertiesQuestion,
};
use hier_config_topology::NetworkSnapshot;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};

use crate::common::{routed_iface, row_bool, row_str, snap_from_models, static_route_ip, svec};

fn build_fabric_snapshot() -> NetworkSnapshot {
    let mk_leaf = |lo_oct: u8,
                   peer_lo: u8,
                   eth_oct: u8,
                   peer_eth: u8,
                   svi_oct: u8,
                   vrrp_prio: u16,
                   preempt: bool| {
        let mut leaf = NeutralConfig::new();
        leaf.switching_mut().vlans.insert(10, NeutralVlan::new(10));
        leaf.interfaces.insert(
            "Loopback1".into(),
            routed_iface("Loopback1", &format!("192.0.2.{lo_oct}/32"), None),
        );
        leaf.interfaces.insert(
            "Ethernet1".into(),
            routed_iface("Ethernet1", &format!("198.51.100.{eth_oct}/30"), None),
        );
        let mut svi = routed_iface(
            "Vlan10",
            &format!("203.0.113.{svi_oct}/25"),
            Some("TENANT_A"),
        );
        svi.protocols_mut()
            .fhrp_groups
            .push(FirstHopRedundancyGroup {
                protocol: FhrpProtocol::Vrrp,
                group_id: 10,
                virtual_ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)),
                priority: vrrp_prio,
                preempt,
                auth: None,
                virtual_mac: None,
            });
        leaf.interfaces.insert("Vlan10".into(), svi);
        let mut tun = routed_iface("Tunnel0", &format!("198.51.100.{}/30", 100 + eth_oct), None);
        tun.tunnel = Some(Box::new(TunnelConfig {
            source_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, lo_oct))),
            destination_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, peer_lo))),
            mode: None,
            tunnel_key: Some(7),
            ipsec_profile: Some("FABRIC-IPSEC".to_string()),
            pre_shared_key: Some(SecretValue::new("top-secret-psk")),
        }));
        leaf.interfaces.insert("Tunnel0".into(), tun);
        leaf.routing.static_routes.push(static_route_ip(
            DEFAULT_VRF,
            &format!("192.0.2.{peer_lo}/32"),
            &format!("198.51.100.{peer_eth}"),
        ));
        for mut vni in [
            VxlanVniConfig::l2(10010, 10),
            VxlanVniConfig::l3(50001, "TENANT_A"),
        ] {
            let rt = format!("65001:{}", vni.vni);
            vni.source_interface = Some("Loopback1".to_string());
            vni.import_rts.insert(rt.clone());
            vni.export_rts.insert(rt);
            leaf.overlays_mut().vxlan_vnis.insert(vni.vni, vni);
        }
        leaf.switching_mut().mlag = Some(MlagDomain {
            domain_id: "MLAG-1".to_string(),
            local_interface: Some("Vlan4094".to_string()),
            peer_address: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, peer_eth))),
            peer_link: Some("Port-Channel1000".to_string()),
            member_lags: BTreeMap::from([(10, "Port-Channel10".to_string())]),
            ..MlagDomain::default()
        });
        leaf
    };

    let mut leaf1 = mk_leaf(11, 12, 1, 2, 2, 150, true);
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
    let mut leaf2 = mk_leaf(12, 11, 2, 1, 3, 100, false);
    leaf2.interfaces.insert(
        "Vlan20".into(),
        routed_iface("Vlan20", "203.0.113.129/25", Some("TENANT_A")),
    );
    snap_from_models([("leaf1", leaf1), ("leaf2", leaf2)])
}

#[test]
fn evpn_and_vxlan_questions_return_expected_tables() {
    let dp = Dataplane::from_snapshot(&build_fabric_snapshot());

    // 1. VxlanEdgesQuestion
    let vxlan_edges = VxlanEdgesQuestion::new().execute(&dp);
    assert_eq!(vxlan_edges.question(), "vxlan_edges");
    assert_eq!(vxlan_edges.rows().len(), 4);
    assert_eq!(
        VxlanEdgesQuestion::new()
            .with_nodes(svec(&["leaf1"]))
            .with_vnis(vec![10010])
            .execute(&dp)
            .rows()
            .len(),
        1
    );

    // 2. EvpnRibQuestion
    let evpn_rib = EvpnRibQuestion::new().execute(&dp);
    assert_eq!(evpn_rib.question(), "evpn_rib");
    for rt in ["type2", "type3", "type5"] {
        assert!(
            evpn_rib
                .rows()
                .iter()
                .any(|r| row_str(r, "route_type") == Some(rt))
        );
    }
    let only_t5 = EvpnRibQuestion::new()
        .with_nodes(svec(&["leaf1"]))
        .with_vnis(vec![50001])
        .with_route_types(svec(&["type5"]))
        .execute(&dp);
    assert_ne!(only_t5.rows(), []);

    // 3. VxlanVniPropertiesQuestion & RoutesQuestion evpn_type5
    let vni_props = VxlanVniPropertiesQuestion::new().execute(&dp);
    assert_eq!(vni_props.question(), "vxlan_vni_properties");
    assert_eq!(vni_props.rows().len(), 4);

    let routes = RoutesQuestion::new()
        .with_nodes(svec(&["leaf1"]))
        .with_vrfs(svec(&["TENANT_A"]))
        .execute(&dp);
    assert!(
        routes
            .rows()
            .iter()
            .any(|r| row_str(r, "protocol") == Some("evpn_type5"))
    );
}

#[test]
fn mlag_fhrp_and_ipsec_questions_return_expected_tables() {
    let dp = Dataplane::from_snapshot(&build_fabric_snapshot());

    // 4. MlagPropertiesQuestion
    let mlag_props = MlagPropertiesQuestion::new().execute(&dp);
    assert_eq!(mlag_props.question(), "mlag_properties");
    assert_eq!(mlag_props.rows().len(), 2);
    let leaf1_mlag = mlag_props
        .rows()
        .iter()
        .find(|r| row_str(r, "node") == Some("leaf1"))
        .expect("leaf1");
    assert_eq!(row_str(leaf1_mlag, "peer_node"), Some("leaf2"));

    // 5. VrrpHsrpPropertiesQuestion
    let fhrp_props = VrrpHsrpPropertiesQuestion::new().execute(&dp);
    assert_eq!(fhrp_props.question(), "vrrp_hsrp_properties");
    assert_eq!(fhrp_props.rows().len(), 2);
    for (node, active) in [("leaf1", true), ("leaf2", false)] {
        let row = fhrp_props
            .rows()
            .iter()
            .find(|r| row_str(r, "node") == Some(node))
            .expect(node);
        assert_eq!(row_bool(row, "is_active"), Some(active));
    }

    // 6. IpsecEdgesQuestion
    let ipsec_edges = IpsecEdgesQuestion::new().execute(&dp);
    assert_eq!(ipsec_edges.question(), "ipsec_edges");
    assert_eq!(ipsec_edges.rows().len(), 2);
    assert!(
        ipsec_edges
            .rows()
            .iter()
            .all(|r| row_bool(r, "is_ipsec") == Some(true))
    );
}
