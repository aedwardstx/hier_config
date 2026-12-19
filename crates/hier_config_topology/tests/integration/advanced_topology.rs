//! Integration tests for advanced L2/L3/overlay topology synthesis:
//! - VLAN tag push/pop/translate (`VlanRewrite`)
//! - MLAG / vPC peer-link domain merging
//! - VRRP / HSRP active virtual-IP owner resolution (`IpOwners`)
//! - GRE / `IPsec` tunnel overlay edges and L3 synthesis
//! - VXLAN L2 / L3 VNI overlay edges (`VxlanEdge`)

use hier_config_ir::{
    DEFAULT_VRF, FhrpProtocol, FirstHopRedundancyGroup, MlagDomain, NeutralConfig,
    NeutralDeviceConfig, NeutralInterface, NeutralVlan, SecretValue, SwitchportMode, TunnelConfig,
    VlanRewrite, VxlanVniConfig,
};
use hier_config_topology::{
    Layer1Edge, Layer1Topology, NetworkSnapshot, NodeInterface, synthesize_tunnel_edges,
    synthesize_vxlan_edges,
};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};

fn routed_iface(name: &str, ipv4: &str) -> NeutralInterface {
    let mut iface = NeutralInterface::new(name);
    iface.l2_mut().mode = Some(SwitchportMode::Routed);
    iface
        .l3_mut()
        .ipv4_addresses
        .push(ipv4.parse().expect("valid ipv4"));
    iface
}

fn trunk_iface(name: &str, allowed: &[u16]) -> NeutralInterface {
    let mut iface = NeutralInterface::new(name);
    iface.l2_mut().mode = Some(SwitchportMode::Trunk);
    iface.l2_mut().allowed_vlans = allowed.iter().copied().collect();
    iface
}

fn access_iface(name: &str, vlan: u16) -> NeutralInterface {
    let mut iface = NeutralInterface::new(name);
    iface.l2_mut().mode = Some(SwitchportMode::Access);
    iface.l2_mut().access_vlan = Some(vlan);
    iface
}

#[test]
fn vlan_rewrite_swap_push_and_pop_connect_l2_and_l3_domains() {
    // Switch A translates wire VLAN 200 <-> local VLAN 100 on Ethernet1.
    // Switch B carries wire VLAN 200 on Ethernet1, plus SVI Vlan200.
    // Switch A also has SVI Vlan100 -> they must share an L2 broadcast domain & peer at L3.
    let mut sw_a = NeutralConfig::new();
    sw_a.switching_mut()
        .vlans
        .insert(100, NeutralVlan::new(100));
    let mut a_eth1 = trunk_iface("Ethernet1", &[100]);
    a_eth1.l2_mut().vlan_rewrite = Some(VlanRewrite::Swap(200, 100));
    sw_a.interfaces.insert("Ethernet1".to_string(), a_eth1);
    sw_a.interfaces.insert(
        "Vlan100".to_string(),
        routed_iface("Vlan100", "192.0.2.1/24"),
    );

    // Also test Push(300) on Ethernet2 facing untagged Ethernet2 on sw_b.
    sw_a.switching_mut()
        .vlans
        .insert(300, NeutralVlan::new(300));
    let mut a_eth2 = trunk_iface("Ethernet2", &[300]);
    a_eth2.l2_mut().vlan_rewrite = Some(VlanRewrite::Push(300));
    sw_a.interfaces.insert("Ethernet2".to_string(), a_eth2);

    // Also test Pop on Ethernet3 facing trunk VLAN 400 on sw_b.
    sw_a.switching_mut()
        .vlans
        .insert(400, NeutralVlan::new(400));
    let mut a_eth3 = access_iface("Ethernet3", 400);
    a_eth3.l2_mut().vlan_rewrite = Some(VlanRewrite::Pop);
    sw_a.interfaces.insert("Ethernet3".to_string(), a_eth3);

    let mut sw_b = NeutralConfig::new();
    sw_b.switching_mut()
        .vlans
        .insert(200, NeutralVlan::new(200));
    sw_b.switching_mut()
        .vlans
        .insert(400, NeutralVlan::new(400));
    sw_b.interfaces
        .insert("Ethernet1".to_string(), trunk_iface("Ethernet1", &[200]));
    sw_b.interfaces.insert(
        "Vlan200".to_string(),
        routed_iface("Vlan200", "192.0.2.2/24"),
    );
    sw_b.interfaces.insert(
        "Ethernet2".to_string(),
        routed_iface("Ethernet2", "198.51.100.2/24"),
    );
    sw_b.interfaces
        .insert("Ethernet3".to_string(), trunk_iface("Ethernet3", &[400]));

    let mut l1 = Layer1Topology::new();
    l1.add_bidirectional_edge(
        NodeInterface::new("sw-a", "Ethernet1"),
        NodeInterface::new("sw-b", "Ethernet1"),
    );
    l1.add_bidirectional_edge(
        NodeInterface::new("sw-a", "Ethernet2"),
        NodeInterface::new("sw-b", "Ethernet2"),
    );
    l1.add_bidirectional_edge(
        NodeInterface::new("sw-a", "Ethernet3"),
        NodeInterface::new("sw-b", "Ethernet3"),
    );

    let snapshot = NetworkSnapshot::new()
        .with_device("sw-a", NeutralDeviceConfig::from_model(sw_a))
        .with_device("sw-b", NeutralDeviceConfig::from_model(sw_b))
        .with_layer1(l1);

    let topo = snapshot.synthesize();

    // Swap(200, 100) bridges sw-a[Vlan100] and sw-b[Vlan200] into one broadcast domain and L3 edge.
    assert!(topo.layer2.in_same_broadcast_domain(
        &NodeInterface::new("sw-a", "Vlan100"),
        &NodeInterface::new("sw-b", "Vlan200"),
    ));
    assert!(topo.layer3.contains_endpoints(
        &NodeInterface::new("sw-a", "Vlan100"),
        &NodeInterface::new("sw-b", "Vlan200"),
    ));

    // Push(300) bridges untagged sw-b[Ethernet2] to sw-a[Ethernet2] VLAN 300.
    assert!(topo.layer2.in_same_broadcast_domain(
        &NodeInterface::new("sw-a", "Ethernet2"),
        &NodeInterface::new("sw-b", "Ethernet2"),
    ));

    // Pop bridges tagged VLAN 400 on sw-b[Ethernet3] to sw-a[Ethernet3].
    assert!(topo.layer2.in_same_broadcast_domain(
        &NodeInterface::new("sw-a", "Ethernet3"),
        &NodeInterface::new("sw-b", "Ethernet3"),
    ));
}

#[test]
fn mlag_peer_link_merges_member_lag_broadcast_domains() {
    let mut leaf1 = NeutralConfig::new();
    leaf1.switching_mut().vlans.insert(10, NeutralVlan::new(10));
    let mut l1_eth1 = trunk_iface("Ethernet1", &[10]);
    l1_eth1.set_bundle_id("Port-Channel1000".to_string());
    leaf1.interfaces.insert("Ethernet1".to_string(), l1_eth1);
    leaf1.interfaces.insert(
        "Port-Channel1000".to_string(),
        trunk_iface("Port-Channel1000", &[10]),
    );
    leaf1.interfaces.insert(
        "Port-Channel10".to_string(),
        trunk_iface("Port-Channel10", &[10]),
    );
    leaf1.switching_mut().mlag = Some(MlagDomain {
        domain_id: "MLAG-PAIR-1".to_string(),
        local_interface: Some("Vlan4094".to_string()),
        peer_address: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2))),
        peer_link: Some("Port-Channel1000".to_string()),
        member_lags: BTreeMap::from([(10, "Port-Channel10".to_string())]),
        ..MlagDomain::default()
    });

    let mut leaf2 = NeutralConfig::new();
    leaf2.switching_mut().vlans.insert(10, NeutralVlan::new(10));
    let mut l2_eth1 = trunk_iface("Ethernet1", &[10]);
    l2_eth1.set_bundle_id("Port-Channel1000".to_string());
    leaf2.interfaces.insert("Ethernet1".to_string(), l2_eth1);
    leaf2.interfaces.insert(
        "Port-Channel1000".to_string(),
        trunk_iface("Port-Channel1000", &[10]),
    );
    leaf2.interfaces.insert(
        "Port-Channel10".to_string(),
        trunk_iface("Port-Channel10", &[10]),
    );
    leaf2.switching_mut().mlag = Some(MlagDomain {
        domain_id: "MLAG-PAIR-1".to_string(),
        local_interface: Some("Vlan4094".to_string()),
        peer_address: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
        peer_link: Some("Port-Channel1000".to_string()),
        member_lags: BTreeMap::from([(10, "Port-Channel10".to_string())]),
        ..MlagDomain::default()
    });

    let mut l1 = Layer1Topology::new();
    l1.add_edge(Layer1Edge::new(
        NodeInterface::new("leaf1", "Ethernet1"),
        NodeInterface::new("leaf2", "Ethernet1"),
    ));
    l1.add_edge(Layer1Edge::new(
        NodeInterface::new("leaf2", "Ethernet1"),
        NodeInterface::new("leaf1", "Ethernet1"),
    ));

    let snapshot = NetworkSnapshot::new()
        .with_device("leaf1", NeutralDeviceConfig::from_model(leaf1))
        .with_device("leaf2", NeutralDeviceConfig::from_model(leaf2))
        .with_layer1(l1);

    let topo = snapshot.synthesize();
    assert_eq!(topo.mlag_pairs.len(), 1);
    assert_eq!(topo.mlag_pairs[0].domain_id, "MLAG-PAIR-1");
    assert_eq!(
        topo.mlag_pairs[0].shared_member_lags,
        vec![(
            10,
            "Port-Channel10".to_string(),
            "Port-Channel10".to_string()
        )]
    );
    assert!(topo.layer2.in_same_broadcast_domain(
        &NodeInterface::new("leaf1", "Port-Channel10"),
        &NodeInterface::new("leaf2", "Port-Channel10"),
    ));
}

#[test]
fn fhrp_vrrp_and_hsrp_active_owner_resolution_with_priority_and_ip_tiebreak() {
    // VRRP group 10: r1 priority 120 vs r2 priority 100 -> r1 wins.
    // HSRP group 20: r1 priority 110 (198.51.100.2) vs r2 priority 110 (198.51.100.3) -> r2 wins by IP tie-break.
    let mut r1 = NeutralConfig::new();
    let mut r1_v10 = routed_iface("Vlan10", "192.0.2.2/24");
    r1_v10
        .protocols_mut()
        .fhrp_groups
        .push(FirstHopRedundancyGroup {
            protocol: FhrpProtocol::Vrrp,
            group_id: 10,
            virtual_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            priority: 120,
            preempt: true,
            virtual_mac: None,
            auth: None,
        });
    let mut r1_v20 = routed_iface("Vlan20", "198.51.100.2/24");
    r1_v20
        .protocols_mut()
        .fhrp_groups
        .push(FirstHopRedundancyGroup {
            protocol: FhrpProtocol::Hsrp,
            group_id: 20,
            virtual_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
            priority: 110,
            preempt: true,
            virtual_mac: None,
            auth: None,
        });
    r1.interfaces.insert("Vlan10".to_string(), r1_v10);
    r1.interfaces.insert("Vlan20".to_string(), r1_v20);

    let mut r2 = NeutralConfig::new();
    let mut r2_v10 = routed_iface("Vlan10", "192.0.2.3/24");
    r2_v10
        .protocols_mut()
        .fhrp_groups
        .push(FirstHopRedundancyGroup {
            protocol: FhrpProtocol::Vrrp,
            group_id: 10,
            virtual_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            priority: 100,
            preempt: false,
            virtual_mac: None,
            auth: None,
        });
    let mut r2_v20 = routed_iface("Vlan20", "198.51.100.3/24");
    r2_v20
        .protocols_mut()
        .fhrp_groups
        .push(FirstHopRedundancyGroup {
            protocol: FhrpProtocol::Hsrp,
            group_id: 20,
            virtual_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
            priority: 110,
            preempt: true,
            virtual_mac: None,
            auth: None,
        });
    r2.interfaces.insert("Vlan10".to_string(), r2_v10);
    r2.interfaces.insert("Vlan20".to_string(), r2_v20);

    let snapshot = NetworkSnapshot::new()
        .with_device("r1", NeutralDeviceConfig::from_model(r1))
        .with_device("r2", NeutralDeviceConfig::from_model(r2));

    let topo = snapshot.synthesize();
    let vrrp_owners = topo
        .ip_owners
        .owners_of(DEFAULT_VRF, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)))
        .expect("VRRP VIP owner");
    assert_eq!(
        vrrp_owners,
        &BTreeSet::from([NodeInterface::new("r1", "Vlan10")])
    );

    let hsrp_owners = topo
        .ip_owners
        .owners_of(DEFAULT_VRF, IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)))
        .expect("HSRP VIP owner");
    assert_eq!(
        hsrp_owners,
        &BTreeSet::from([NodeInterface::new("r2", "Vlan20")])
    );
}

#[test]
fn gre_and_ipsec_tunnel_overlay_edges_and_mismatch_rejection() {
    let mut r1 = NeutralConfig::new();
    r1.interfaces.insert(
        "Loopback0".to_string(),
        routed_iface("Loopback0", "192.0.2.1/32"),
    );
    let mut t1 = routed_iface("Tunnel0", "203.0.113.1/30");
    t1.tunnel = Some(Box::new(TunnelConfig {
        source_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
        destination_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2))),
        tunnel_key: Some(42),
        ipsec_profile: Some("IPSEC-PROF".to_string()),
        pre_shared_key: Some(SecretValue::new("shared-secret-key")),
    }));
    r1.interfaces.insert("Tunnel0".to_string(), t1);

    // Second tunnel with mismatched PSK must NOT form an edge.
    let mut t1_bad = routed_iface("Tunnel1", "203.0.113.5/30");
    t1_bad.tunnel = Some(Box::new(TunnelConfig {
        source_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
        destination_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2))),
        tunnel_key: Some(99),
        ipsec_profile: Some("IPSEC-PROF".to_string()),
        pre_shared_key: Some(SecretValue::new("key-a")),
    }));
    r1.interfaces.insert("Tunnel1".to_string(), t1_bad);

    let mut r2 = NeutralConfig::new();
    r2.interfaces.insert(
        "Loopback0".to_string(),
        routed_iface("Loopback0", "192.0.2.2/32"),
    );
    let mut t2 = routed_iface("Tunnel0", "203.0.113.2/30");
    t2.tunnel = Some(Box::new(TunnelConfig {
        source_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2))),
        destination_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
        tunnel_key: Some(42),
        ipsec_profile: Some("IPSEC-PROF".to_string()),
        pre_shared_key: Some(SecretValue::new("shared-secret-key")),
    }));
    r2.interfaces.insert("Tunnel0".to_string(), t2);

    let mut t2_bad = routed_iface("Tunnel1", "203.0.113.6/30");
    t2_bad.tunnel = Some(Box::new(TunnelConfig {
        source_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2))),
        destination_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
        tunnel_key: Some(99),
        ipsec_profile: Some("IPSEC-PROF".to_string()),
        pre_shared_key: Some(SecretValue::new("key-b")),
    }));
    r2.interfaces.insert("Tunnel1".to_string(), t2_bad);

    let snapshot = NetworkSnapshot::new()
        .with_device("r1", NeutralDeviceConfig::from_model(r1))
        .with_device("r2", NeutralDeviceConfig::from_model(r2));

    let tunnel_edges = synthesize_tunnel_edges(&snapshot);
    assert_eq!(tunnel_edges.len(), 2);
    assert!(
        tunnel_edges
            .iter()
            .all(|e| e.is_ipsec && e.tunnel_key == Some(42))
    );

    let topo = snapshot.synthesize();
    assert!(topo.layer3.contains_endpoints(
        &NodeInterface::new("r1", "Tunnel0"),
        &NodeInterface::new("r2", "Tunnel0"),
    ));
    assert!(!topo.layer3.contains_endpoints(
        &NodeInterface::new("r1", "Tunnel1"),
        &NodeInterface::new("r2", "Tunnel1"),
    ));
}

#[test]
fn vxlan_l2_and_l3_vni_overlay_edges_respect_rts_and_flood_lists() {
    let mut leaf1 = NeutralConfig::new();
    leaf1.interfaces.insert(
        "Loopback1".to_string(),
        routed_iface("Loopback1", "192.0.2.11/32"),
    );
    let mut vni_10010 = VxlanVniConfig::l2(10010, 10);
    vni_10010.source_interface = Some("Loopback1".to_string());
    vni_10010
        .flood_vteps
        .insert(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 12)));
    leaf1.overlays_mut().vxlan_vnis.insert(10010, vni_10010);

    let mut vni_50001 = VxlanVniConfig::l3(50001, "TENANT_A");
    vni_50001.source_interface = Some("Loopback1".to_string());
    vni_50001.import_rts.insert("65001:50001".to_string());
    vni_50001.export_rts.insert("65001:50001".to_string());
    leaf1.overlays_mut().vxlan_vnis.insert(50001, vni_50001);

    let mut leaf2 = NeutralConfig::new();
    leaf2.interfaces.insert(
        "Loopback1".to_string(),
        routed_iface("Loopback1", "192.0.2.12/32"),
    );
    let mut vni_10010_b = VxlanVniConfig::l2(10010, 10);
    vni_10010_b.source_interface = Some("Loopback1".to_string());
    vni_10010_b
        .flood_vteps
        .insert(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 11)));
    leaf2.overlays_mut().vxlan_vnis.insert(10010, vni_10010_b);

    let mut vni_50001_b = VxlanVniConfig::l3(50001, "TENANT_A");
    vni_50001_b.source_interface = Some("Loopback1".to_string());
    vni_50001_b.import_rts.insert("65001:50001".to_string());
    vni_50001_b.export_rts.insert("65001:50001".to_string());
    leaf2.overlays_mut().vxlan_vnis.insert(50001, vni_50001_b);

    let snapshot = NetworkSnapshot::new()
        .with_device("leaf1", NeutralDeviceConfig::from_model(leaf1))
        .with_device("leaf2", NeutralDeviceConfig::from_model(leaf2));

    let vxlan_edges = synthesize_vxlan_edges(&snapshot);
    assert_eq!(vxlan_edges.len(), 4);
    assert_eq!(
        vxlan_edges
            .iter()
            .filter(|e| e.vni == 10010 && !e.is_l3)
            .count(),
        2
    );
    assert_eq!(
        vxlan_edges
            .iter()
            .filter(|e| e.vni == 50001 && e.is_l3)
            .count(),
        2
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn multipoint_gre_dmvpn_tunnels_synthesize_edges_without_explicit_destination() {
    // DMVPN Hub: multipoint GRE (destination_ip = None) with IPsec protection.
    let mut hub = NeutralConfig::new();
    hub.interfaces.insert(
        "Loopback0".to_string(),
        routed_iface("Loopback0", "192.0.2.1/32"),
    );
    let mut hub_tun = routed_iface("Tunnel0", "10.255.0.1/24");
    hub_tun.tunnel = Some(Box::new(TunnelConfig {
        source_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
        destination_ip: None,
        tunnel_key: Some(100),
        ipsec_profile: Some("DMVPN-PROF".to_string()),
        pre_shared_key: Some(SecretValue::new("dmvpn-psk")),
    }));
    hub.interfaces.insert("Tunnel0".to_string(), hub_tun);

    // Phase 1 P2P Spoke pointing explicitly to Hub's underlay source IP.
    let mut spoke1 = NeutralConfig::new();
    spoke1.interfaces.insert(
        "Loopback0".to_string(),
        routed_iface("Loopback0", "192.0.2.2/32"),
    );
    let mut s1_tun = routed_iface("Tunnel0", "10.255.0.2/24");
    s1_tun.tunnel = Some(Box::new(TunnelConfig {
        source_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2))),
        destination_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
        tunnel_key: Some(100),
        ipsec_profile: Some("DMVPN-PROF".to_string()),
        pre_shared_key: Some(SecretValue::new("dmvpn-psk")),
    }));
    spoke1.interfaces.insert("Tunnel0".to_string(), s1_tun);

    // Phase 2/3 Multipoint Spoke (destination_ip = None) sharing overlay subnet 10.255.0.0/24.
    let mut spoke2 = NeutralConfig::new();
    spoke2.interfaces.insert(
        "Loopback0".to_string(),
        routed_iface("Loopback0", "192.0.2.3/32"),
    );
    let mut s2_tun = routed_iface("Tunnel0", "10.255.0.3/24");
    s2_tun.tunnel = Some(Box::new(TunnelConfig {
        source_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 3))),
        destination_ip: None,
        tunnel_key: Some(100),
        ipsec_profile: Some("DMVPN-PROF".to_string()),
        pre_shared_key: Some(SecretValue::new("dmvpn-psk")),
    }));
    spoke2.interfaces.insert("Tunnel0".to_string(), s2_tun);

    // Misconfigured multipoint spoke with mismatched PSK must NOT peer.
    let mut spoke_bad = NeutralConfig::new();
    spoke_bad.interfaces.insert(
        "Loopback0".to_string(),
        routed_iface("Loopback0", "192.0.2.4/32"),
    );
    let mut s_bad_tun = routed_iface("Tunnel0", "10.255.0.4/24");
    s_bad_tun.tunnel = Some(Box::new(TunnelConfig {
        source_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 4))),
        destination_ip: None,
        tunnel_key: Some(100),
        ipsec_profile: Some("DMVPN-PROF".to_string()),
        pre_shared_key: Some(SecretValue::new("wrong-psk")),
    }));
    spoke_bad
        .interfaces
        .insert("Tunnel0".to_string(), s_bad_tun);

    let snapshot = NetworkSnapshot::new()
        .with_device("hub", NeutralDeviceConfig::from_model(hub))
        .with_device("spoke1", NeutralDeviceConfig::from_model(spoke1))
        .with_device("spoke2", NeutralDeviceConfig::from_model(spoke2))
        .with_device("spoke-bad", NeutralDeviceConfig::from_model(spoke_bad));

    let tunnel_edges = synthesize_tunnel_edges(&snapshot);
    // hub <-> spoke1 (2 directed) + hub <-> spoke2 (2 directed) = 4 directed edges.
    assert_eq!(tunnel_edges.len(), 4, "got edges: {tunnel_edges:?}");
    assert!(tunnel_edges.iter().all(|e| {
        e.is_ipsec
            && e.tunnel_key == Some(100)
            && !e.source_ip.is_unspecified()
            && !e.destination_ip.is_unspecified()
    }));

    let topo = snapshot.synthesize();
    assert!(topo.layer3.contains_endpoints(
        &NodeInterface::new("hub", "Tunnel0"),
        &NodeInterface::new("spoke1", "Tunnel0"),
    ));
    assert!(topo.layer3.contains_endpoints(
        &NodeInterface::new("hub", "Tunnel0"),
        &NodeInterface::new("spoke2", "Tunnel0"),
    ));
    assert!(!topo.layer3.contains_endpoints(
        &NodeInterface::new("hub", "Tunnel0"),
        &NodeInterface::new("spoke-bad", "Tunnel0"),
    ));
}

#[test]
fn wildcard_zero_ikev2_keyring_and_incomplete_tunnels_handled_gracefully() {
    // Hub configured with wildcard 0.0.0.0 IKEv2 keyring peer address.
    let mut hub = NeutralConfig::new();
    hub.interfaces.insert(
        "Loopback0".to_string(),
        routed_iface("Loopback0", "198.51.100.1/32"),
    );
    let mut hub_tun = routed_iface("Tunnel0", "10.200.0.1/24");
    hub_tun.tunnel = Some(Box::new(TunnelConfig {
        source_ip: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))),
        destination_ip: Some(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
        tunnel_key: None,
        ipsec_profile: Some("IKEV2-WILD".to_string()),
        pre_shared_key: Some(SecretValue::new("wild-psk")),
    }));
    hub.interfaces.insert("Tunnel0".to_string(), hub_tun);

    // Spoke peering with the wildcard hub.
    let mut spoke = NeutralConfig::new();
    spoke.interfaces.insert(
        "Loopback0".to_string(),
        routed_iface("Loopback0", "198.51.100.2/32"),
    );
    let mut spoke_tun = routed_iface("Tunnel0", "10.200.0.2/24");
    spoke_tun.tunnel = Some(Box::new(TunnelConfig {
        source_ip: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2))),
        destination_ip: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))),
        tunnel_key: None,
        ipsec_profile: Some("IKEV2-WILD".to_string()),
        pre_shared_key: Some(SecretValue::new("wild-psk")),
    }));
    spoke.interfaces.insert("Tunnel0".to_string(), spoke_tun);

    // Router with unspecified 0.0.0.0 source and missing source tunnels must not panic.
    let mut incomplete = NeutralConfig::new();
    let mut t_zero_src = routed_iface("Tunnel0", "10.200.0.3/24");
    t_zero_src.tunnel = Some(Box::new(TunnelConfig {
        source_ip: Some(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
        destination_ip: Some(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
        tunnel_key: None,
        ipsec_profile: Some("IKEV2-WILD".to_string()),
        pre_shared_key: Some(SecretValue::new("wild-psk")),
    }));
    incomplete
        .interfaces
        .insert("Tunnel0".to_string(), t_zero_src);
    let mut t_no_src = routed_iface("Tunnel1", "10.200.0.4/24");
    t_no_src.tunnel = Some(Box::new(TunnelConfig {
        source_ip: None,
        destination_ip: None,
        tunnel_key: None,
        ipsec_profile: None,
        pre_shared_key: None,
    }));
    incomplete
        .interfaces
        .insert("Tunnel1".to_string(), t_no_src);

    let snapshot = NetworkSnapshot::new()
        .with_device("hub", NeutralDeviceConfig::from_model(hub))
        .with_device("spoke", NeutralDeviceConfig::from_model(spoke))
        .with_device("incomplete", NeutralDeviceConfig::from_model(incomplete));

    let tunnel_edges = synthesize_tunnel_edges(&snapshot);
    assert_eq!(tunnel_edges.len(), 2, "got edges: {tunnel_edges:?}");
    assert!(tunnel_edges.iter().all(|e| {
        e.is_ipsec
            && !e.source_ip.is_unspecified()
            && !e.destination_ip.is_unspecified()
            && (e.node1.node == "hub" || e.node1.node == "spoke")
    }));

    let topo = snapshot.synthesize();
    assert!(topo.layer3.contains_endpoints(
        &NodeInterface::new("hub", "Tunnel0"),
        &NodeInterface::new("spoke", "Tunnel0"),
    ));
    assert!(!topo.layer3.contains_endpoints(
        &NodeInterface::new("hub", "Tunnel0"),
        &NodeInterface::new("incomplete", "Tunnel0"),
    ));
}
