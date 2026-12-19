//! Integration tests for advanced L2/L3/overlay topology synthesis:
//! - VLAN tag push/pop/translate (`VlanRewrite`)
//! - MLAG / vPC peer-link domain merging
//! - VRRP / HSRP active virtual-IP owner resolution (`IpOwners`)
//! - GRE / `IPsec` tunnel overlay edges and L3 synthesis
//! - VXLAN L2 / L3 VNI overlay edges (`VxlanEdge`)

use crate::common::{
    access_iface, bundle_member_iface, ip4, l1_bidir, model_with_interfaces, ni,
    routed_iface1 as routed_iface, trunk_iface as common_trunk_iface,
};
use hier_config_ir::{
    DEFAULT_VRF, FhrpProtocol, FirstHopRedundancyGroup, MlagDomain, NeutralConfig,
    NeutralDeviceConfig, NeutralInterface, SecretValue, TunnelConfig, VlanRewrite, VxlanVniConfig,
};
use hier_config_topology::{NetworkSnapshot, synthesize_tunnel_edges, synthesize_vxlan_edges};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};

fn trunk_iface(name: &str, allowed: &[u16]) -> NeutralInterface {
    common_trunk_iface(name, None, allowed)
}

fn make_tunnel_iface(
    name: &str,
    cidr: &str,
    src: Option<IpAddr>,
    dst: Option<IpAddr>,
    key: Option<u32>,
    ipsec: Option<(&str, &str)>,
) -> NeutralInterface {
    let mut t = routed_iface(name, cidr);
    t.tunnel = Some(Box::new(TunnelConfig {
        source_ip: src,
        destination_ip: dst,
        tunnel_key: key,
        ipsec_profile: ipsec.map(|(p, _)| p.to_string()),
        pre_shared_key: ipsec.map(|(_, k)| SecretValue::new(k)),
    }));
    t
}

fn fhrp_iface(
    name: &str,
    cidr: &str,
    protocol: FhrpProtocol,
    group_id: u16,
    virtual_ip: IpAddr,
    priority: u16,
    preempt: bool,
) -> NeutralInterface {
    let mut iface = routed_iface(name, cidr);
    iface
        .protocols_mut()
        .fhrp_groups
        .push(FirstHopRedundancyGroup {
            protocol,
            group_id,
            virtual_ip,
            priority,
            preempt,
            virtual_mac: None,
            auth: None,
        });
    iface
}

fn snap_models(devs: impl IntoIterator<Item = (&'static str, NeutralConfig)>) -> NetworkSnapshot {
    let mut snap = NetworkSnapshot::new();
    for (name, cfg) in devs {
        snap = snap.with_device(name, NeutralDeviceConfig::from_model(cfg));
    }
    snap
}

#[test]
fn vlan_rewrite_swap_push_and_pop_connect_l2_and_l3_domains() {
    let mut a_eth1 = trunk_iface("Ethernet1", &[100]);
    a_eth1.l2_mut().vlan_rewrite = Some(VlanRewrite::Swap(200, 100));
    let mut a_eth2 = trunk_iface("Ethernet2", &[300]);
    a_eth2.l2_mut().vlan_rewrite = Some(VlanRewrite::Push(300));
    let mut a_eth3 = access_iface("Ethernet3", 400);
    a_eth3.l2_mut().vlan_rewrite = Some(VlanRewrite::Pop);

    let sw_a = model_with_interfaces(
        None,
        &[100, 300, 400],
        [
            a_eth1,
            routed_iface("Vlan100", "192.0.2.1/24"),
            a_eth2,
            a_eth3,
        ],
    );
    let sw_b = model_with_interfaces(
        None,
        &[200, 400],
        [
            trunk_iface("Ethernet1", &[200]),
            routed_iface("Vlan200", "192.0.2.2/24"),
            routed_iface("Ethernet2", "198.51.100.2/24"),
            trunk_iface("Ethernet3", &[400]),
        ],
    );

    let topo = snap_models([("sw-a", sw_a), ("sw-b", sw_b)])
        .with_layer1(l1_bidir(&[
            ("sw-a", "Ethernet1", "sw-b", "Ethernet1"),
            ("sw-a", "Ethernet2", "sw-b", "Ethernet2"),
            ("sw-a", "Ethernet3", "sw-b", "Ethernet3"),
        ]))
        .synthesize();

    assert!(
        topo.layer2
            .in_same_broadcast_domain(&ni("sw-a", "Vlan100"), &ni("sw-b", "Vlan200"))
    );
    assert!(
        topo.layer3
            .contains_endpoints(&ni("sw-a", "Vlan100"), &ni("sw-b", "Vlan200"))
    );
    assert!(
        topo.layer2
            .in_same_broadcast_domain(&ni("sw-a", "Ethernet2"), &ni("sw-b", "Ethernet2"))
    );
    assert!(
        topo.layer2
            .in_same_broadcast_domain(&ni("sw-a", "Ethernet3"), &ni("sw-b", "Ethernet3"))
    );
}

#[test]
fn mlag_peer_link_merges_member_lag_broadcast_domains() {
    let make_leaf = |peer_ip: IpAddr| {
        let mut eth1 = bundle_member_iface("Ethernet1", "Port-Channel1000");
        eth1.l2_mut().mode = Some(hier_config_ir::SwitchportMode::Trunk);
        eth1.l2_mut().allowed_vlans.insert(10);
        let mut leaf = model_with_interfaces(
            None,
            &[10],
            [
                eth1,
                trunk_iface("Port-Channel1000", &[10]),
                trunk_iface("Port-Channel10", &[10]),
            ],
        );
        leaf.switching_mut().mlag = Some(MlagDomain {
            domain_id: "MLAG-PAIR-1".to_string(),
            local_interface: Some("Vlan4094".to_string()),
            peer_address: Some(peer_ip),
            peer_link: Some("Port-Channel1000".to_string()),
            member_lags: BTreeMap::from([(10, "Port-Channel10".to_string())]),
            ..MlagDomain::default()
        });
        leaf
    };

    let topo = snap_models([
        ("leaf1", make_leaf(ip4(192, 0, 2, 2))),
        ("leaf2", make_leaf(ip4(192, 0, 2, 1))),
    ])
    .with_layer1(l1_bidir(&[("leaf1", "Ethernet1", "leaf2", "Ethernet1")]))
    .synthesize();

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
        &ni("leaf1", "Port-Channel10"),
        &ni("leaf2", "Port-Channel10")
    ));
}

#[test]
fn fhrp_vrrp_and_hsrp_active_owner_resolution_with_priority_and_ip_tiebreak() {
    let r1 = model_with_interfaces(
        None,
        &[],
        [
            fhrp_iface(
                "Vlan10",
                "192.0.2.2/24",
                FhrpProtocol::Vrrp,
                10,
                ip4(192, 0, 2, 1),
                120,
                true,
            ),
            fhrp_iface(
                "Vlan20",
                "198.51.100.2/24",
                FhrpProtocol::Hsrp,
                20,
                ip4(198, 51, 100, 1),
                110,
                true,
            ),
        ],
    );
    let r2 = model_with_interfaces(
        None,
        &[],
        [
            fhrp_iface(
                "Vlan10",
                "192.0.2.3/24",
                FhrpProtocol::Vrrp,
                10,
                ip4(192, 0, 2, 1),
                100,
                false,
            ),
            fhrp_iface(
                "Vlan20",
                "198.51.100.3/24",
                FhrpProtocol::Hsrp,
                20,
                ip4(198, 51, 100, 1),
                110,
                true,
            ),
        ],
    );

    let topo = snap_models([("r1", r1), ("r2", r2)]).synthesize();
    assert_eq!(
        topo.ip_owners.owners_of(DEFAULT_VRF, ip4(192, 0, 2, 1)),
        Some(&BTreeSet::from([ni("r1", "Vlan10")]))
    );
    assert_eq!(
        topo.ip_owners.owners_of(DEFAULT_VRF, ip4(198, 51, 100, 1)),
        Some(&BTreeSet::from([ni("r2", "Vlan20")]))
    );
}

#[test]
fn gre_and_ipsec_tunnel_overlay_edges_and_mismatch_rejection() {
    let make = |lo_cidr, src, dst, t0_cidr, t1_cidr, bad_key| {
        model_with_interfaces(
            None,
            &[],
            [
                routed_iface("Loopback0", lo_cidr),
                make_tunnel_iface(
                    "Tunnel0",
                    t0_cidr,
                    Some(src),
                    Some(dst),
                    Some(42),
                    Some(("IPSEC-PROF", "shared-secret-key")),
                ),
                make_tunnel_iface(
                    "Tunnel1",
                    t1_cidr,
                    Some(src),
                    Some(dst),
                    Some(99),
                    Some(("IPSEC-PROF", bad_key)),
                ),
            ],
        )
    };
    let snapshot = snap_models([
        (
            "r1",
            make(
                "192.0.2.1/32",
                ip4(192, 0, 2, 1),
                ip4(192, 0, 2, 2),
                "203.0.113.1/30",
                "203.0.113.5/30",
                "key-a",
            ),
        ),
        (
            "r2",
            make(
                "192.0.2.2/32",
                ip4(192, 0, 2, 2),
                ip4(192, 0, 2, 1),
                "203.0.113.2/30",
                "203.0.113.6/30",
                "key-b",
            ),
        ),
    ]);

    let tunnel_edges = synthesize_tunnel_edges(&snapshot);
    assert_eq!(tunnel_edges.len(), 2);
    assert!(
        tunnel_edges
            .iter()
            .all(|e| e.is_ipsec && e.tunnel_key == Some(42))
    );

    let topo = snapshot.synthesize();
    assert!(
        topo.layer3
            .contains_endpoints(&ni("r1", "Tunnel0"), &ni("r2", "Tunnel0"))
    );
    assert!(
        !topo
            .layer3
            .contains_endpoints(&ni("r1", "Tunnel1"), &ni("r2", "Tunnel1"))
    );
}

#[test]
fn vxlan_l2_and_l3_vni_overlay_edges_respect_rts_and_flood_lists() {
    let make_vtep = |lo_cidr, peer_vtep| {
        let mut leaf = model_with_interfaces(None, &[], [routed_iface("Loopback1", lo_cidr)]);
        let mut vni_l2 = VxlanVniConfig::l2(10010, 10);
        vni_l2.source_interface = Some("Loopback1".to_string());
        vni_l2.flood_vteps.insert(peer_vtep);
        leaf.overlays_mut().vxlan_vnis.insert(10010, vni_l2);

        let mut vni_l3 = VxlanVniConfig::l3(50001, "TENANT_A");
        vni_l3.source_interface = Some("Loopback1".to_string());
        vni_l3.import_rts.insert("65001:50001".to_string());
        vni_l3.export_rts.insert("65001:50001".to_string());
        leaf.overlays_mut().vxlan_vnis.insert(50001, vni_l3);
        leaf
    };
    let snapshot = snap_models([
        ("leaf1", make_vtep("192.0.2.11/32", ip4(192, 0, 2, 12))),
        ("leaf2", make_vtep("192.0.2.12/32", ip4(192, 0, 2, 11))),
    ]);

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
fn multipoint_gre_dmvpn_tunnels_synthesize_edges_without_explicit_destination() {
    let make_dmvpn = |lo_cidr, tun_cidr, src, dst, psk| {
        model_with_interfaces(
            None,
            &[],
            [
                routed_iface("Loopback0", lo_cidr),
                make_tunnel_iface(
                    "Tunnel0",
                    tun_cidr,
                    Some(src),
                    dst,
                    Some(100),
                    Some(("DMVPN-PROF", psk)),
                ),
            ],
        )
    };
    let snapshot = snap_models([
        (
            "hub",
            make_dmvpn(
                "192.0.2.1/32",
                "10.255.0.1/24",
                ip4(192, 0, 2, 1),
                None,
                "dmvpn-psk",
            ),
        ),
        (
            "spoke1",
            make_dmvpn(
                "192.0.2.2/32",
                "10.255.0.2/24",
                ip4(192, 0, 2, 2),
                Some(ip4(192, 0, 2, 1)),
                "dmvpn-psk",
            ),
        ),
        (
            "spoke2",
            make_dmvpn(
                "192.0.2.3/32",
                "10.255.0.3/24",
                ip4(192, 0, 2, 3),
                None,
                "dmvpn-psk",
            ),
        ),
        (
            "spoke-bad",
            make_dmvpn(
                "192.0.2.4/32",
                "10.255.0.4/24",
                ip4(192, 0, 2, 4),
                None,
                "wrong-psk",
            ),
        ),
    ]);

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
    assert!(
        topo.layer3
            .contains_endpoints(&ni("hub", "Tunnel0"), &ni("spoke1", "Tunnel0"))
    );
    assert!(
        topo.layer3
            .contains_endpoints(&ni("hub", "Tunnel0"), &ni("spoke2", "Tunnel0"))
    );
    assert!(
        !topo
            .layer3
            .contains_endpoints(&ni("hub", "Tunnel0"), &ni("spoke-bad", "Tunnel0"))
    );
}

#[test]
fn wildcard_zero_ikev2_keyring_and_incomplete_tunnels_handled_gracefully() {
    let unspec = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
    let ike = Some(("IKEV2-WILD", "wild-psk"));
    let hub = model_with_interfaces(
        None,
        &[],
        [
            routed_iface("Loopback0", "198.51.100.1/32"),
            make_tunnel_iface(
                "Tunnel0",
                "10.200.0.1/24",
                Some(ip4(198, 51, 100, 1)),
                Some(unspec),
                None,
                ike,
            ),
        ],
    );
    let spoke = model_with_interfaces(
        None,
        &[],
        [
            routed_iface("Loopback0", "198.51.100.2/32"),
            make_tunnel_iface(
                "Tunnel0",
                "10.200.0.2/24",
                Some(ip4(198, 51, 100, 2)),
                Some(ip4(198, 51, 100, 1)),
                None,
                ike,
            ),
        ],
    );
    let incomplete = model_with_interfaces(
        None,
        &[],
        [
            make_tunnel_iface(
                "Tunnel0",
                "10.200.0.3/24",
                Some(unspec),
                Some(unspec),
                None,
                ike,
            ),
            make_tunnel_iface("Tunnel1", "10.200.0.4/24", None, None, None, None),
        ],
    );

    let snapshot = snap_models([("hub", hub), ("spoke", spoke), ("incomplete", incomplete)]);
    let tunnel_edges = synthesize_tunnel_edges(&snapshot);
    assert_eq!(tunnel_edges.len(), 2, "got edges: {tunnel_edges:?}");
    assert!(tunnel_edges.iter().all(|e| {
        e.is_ipsec
            && !e.source_ip.is_unspecified()
            && !e.destination_ip.is_unspecified()
            && (e.node1.node == "hub" || e.node1.node == "spoke")
    }));

    let topo = snapshot.synthesize();
    assert!(
        topo.layer3
            .contains_endpoints(&ni("hub", "Tunnel0"), &ni("spoke", "Tunnel0"))
    );
    assert!(
        !topo
            .layer3
            .contains_endpoints(&ni("hub", "Tunnel0"), &ni("incomplete", "Tunnel0"))
    );
}
