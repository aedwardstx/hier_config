use crate::common::{
    access_iface, assert_l3_edge, dot1q_subiface, fhrp_iface, ifaces_model, ip4, l1_bidir,
    model_with_interfaces, ni, routed_iface, routed_iface1, snap_models, svi_iface, trunk_iface,
    v6,
};
use hier_config_ir::vendor_ext::{PlatformExtensionData, VendorExtension};
use hier_config_ir::{
    BgpInterfaceNeighbor, BgpProcess, DEFAULT_VRF, FhrpProtocol, IsisInterfaceConfig, MlagDomain,
    NeutralDeviceConfig, NeutralInterface, Ospfv3InterfaceConfig, SwitchportMode, TrackKind,
    TrackObject,
};
use hier_config_topology::{NetworkSnapshot, resolve_fhrp_active_owners};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};

#[test]
fn down_or_uncabled_svis_do_not_form_l3_edges_or_ip_owners() {
    // sw1 has Vlan30 with an uncabled access port Ethernet2, plus cabled Vlan10 on Ethernet1.
    // sw2 has Vlan30 with an uncabled access port Ethernet2, plus cabled Vlan10 on Ethernet1.
    let make_sw = |name: &str, ip10: &str, ip30: &str| {
        model_with_interfaces(
            Some(name),
            &[10, 30],
            [
                access_iface("Ethernet1", 10),
                access_iface("Ethernet2", 30),
                svi_iface("Vlan10", ip10),
                svi_iface("Vlan30", ip30),
            ],
        )
    };

    let topo = snap_models([
        ("sw1", make_sw("sw1", "10.0.10.1/24", "10.0.30.1/24")),
        ("sw2", make_sw("sw2", "10.0.10.2/24", "10.0.30.2/24")),
    ])
    .with_layer1(l1_bidir(&[("sw1", "Ethernet1", "sw2", "Ethernet1")]))
    .synthesize();

    assert_l3_edge(&topo.layer3, ("sw1", "Vlan10"), ("sw2", "Vlan10"), true);
    assert_l3_edge(&topo.layer3, ("sw1", "Vlan30"), ("sw2", "Vlan30"), false);
    assert!(
        topo.ip_owners
            .owners_of(DEFAULT_VRF, ip4(10, 0, 10, 1))
            .is_some()
    );
    assert!(
        topo.ip_owners
            .owners_of(DEFAULT_VRF, ip4(10, 0, 30, 1))
            .is_none(),
        "uncabled SVI IP must not appear in IpOwners"
    );
}

#[test]
fn ipv6_link_local_does_not_form_global_clique_without_l1_and_scopes_with_l1() {
    let mut snap_no_l1 = NetworkSnapshot::new();
    for i in 1u8..=10 {
        let mut eth = NeutralInterface::new("Ethernet1");
        eth.l2_mut().mode = Some(SwitchportMode::Routed);
        eth.l3_mut()
            .ipv6_addresses
            .push(v6(&format!("fe80::{i}/64")));
        snap_no_l1 = snap_no_l1.with_device(
            format!("r{i}"),
            NeutralDeviceConfig::from_model(ifaces_model([eth])),
        );
    }
    let topo_no_l1 = snap_no_l1.synthesize();
    assert!(
        topo_no_l1.layer3.is_empty(),
        "10 disconnected routers with fe80::/64 must NOT form a global clique when raw_layer1 is None"
    );

    // With L1 between r1 and r2 only, ONLY r1 <-> r2 peers on fe80::/64.
    let topo_l1 = snap_no_l1
        .with_layer1(l1_bidir(&[("r1", "Ethernet1", "r2", "Ethernet1")]))
        .synthesize();
    assert_l3_edge(
        &topo_l1.layer3,
        ("r1", "Ethernet1"),
        ("r2", "Ethernet1"),
        true,
    );
    assert_l3_edge(
        &topo_l1.layer3,
        ("r1", "Ethernet1"),
        ("r3", "Ethernet1"),
        false,
    );
    assert_eq!(topo_l1.layer3.len(), 2);
}

#[test]
fn rfc5549_ipv4_forwarding_ospfv3_isis_and_subinterface_unnumbered_l3_edges() {
    let make_router = |name: &str, lo_ip: &str, e1_ip: &str| {
        let mut lo0 = routed_iface1("Loopback0", lo_ip);
        lo0.l2_mut().mode = Some(SwitchportMode::Routed);

        // Ethernet1 has BOTH an IPv4 address AND OSPFv3 (testing that IPv4 doesn't skip auto IPv6 LL!).
        let mut e1 = routed_iface1("Ethernet1", e1_ip);
        e1.protocols_mut().ospfv3 = Some(Ospfv3InterfaceConfig {
            process_id: "1".to_string(),
            area: 0,
            cost: None,
            passive: false,
        });

        // Ethernet2 has RFC 5549 ipv4_forwarding_enabled + BGP interface neighbor (no IPv4/IPv6 addr!).
        let mut e2 = NeutralInterface::new("Ethernet2");
        e2.l2_mut().mode = Some(SwitchportMode::Routed);
        e2.l3_mut().ipv4_forwarding_enabled = true;

        // Ethernet3.100 is an 802.1Q P2P unnumbered subinterface with IS-IS.
        let e3 = NeutralInterface::new("Ethernet3");
        let mut e3_100 = NeutralInterface::new("Ethernet3.100");
        e3_100.l2_mut().native_vlan = Some(100);
        e3_100.l3_mut().unnumbered_donor = Some("Loopback0".to_string());
        e3_100.protocols_mut().isis = Some(IsisInterfaceConfig {
            process_tag: Some("1".to_string()),
            ..IsisInterfaceConfig::default()
        });

        let mut cfg = model_with_interfaces(Some(name), &[], [lo0, e1, e2, e3, e3_100]);
        let mut bgp = BgpProcess::new(65001);
        bgp.interface_neighbors.insert(
            "Ethernet2".to_string(),
            BgpInterfaceNeighbor {
                interface: "Ethernet2".to_string(),
                peer_group: None,
                remote_as: None,
                remote_as_external: true,
                extended_nexthop: true,
                enabled: None,
            },
        );
        cfg.routing_mut().bgp_processes.push(bgp);
        cfg
    };

    let topo = snap_models([
        ("r1", make_router("r1", "10.255.0.1/32", "192.0.2.1/30")),
        ("r2", make_router("r2", "10.255.0.2/32", "192.0.2.2/30")),
    ])
    .with_layer1(l1_bidir(&[
        ("r1", "Ethernet1", "r2", "Ethernet1"),
        ("r1", "Ethernet2", "r2", "Ethernet2"),
        ("r1", "Ethernet3", "r2", "Ethernet3"),
    ]))
    .synthesize();

    // Ethernet1: has BOTH IPv4 edge AND OSPFv3 auto fe80::/64 edge.
    let e1_edges: Vec<_> = topo
        .layer3
        .neighbors(&ni("r1", "Ethernet1"))
        .into_iter()
        .filter(|e| e.node2 == ni("r2", "Ethernet1"))
        .collect();
    assert!(
        e1_edges.iter().any(|e| e.ip1.is_ipv4()),
        "Ethernet1 IPv4 edge"
    );
    assert!(
        e1_edges.iter().any(|e| e.ip1.is_ipv6()),
        "Ethernet1 must also synthesize OSPFv3 link-local IPv6 edge"
    );

    // Ethernet2: RFC 5549 ipv4_forwarding_enabled + BGP interface neighbor synthesizes IPv4 + IPv6 edges.
    let e2_edges: Vec<_> = topo
        .layer3
        .neighbors(&ni("r1", "Ethernet2"))
        .into_iter()
        .filter(|e| e.node2 == ni("r2", "Ethernet2"))
        .collect();
    assert!(
        e2_edges.iter().any(|e| e.ip1.is_ipv4()),
        "RFC 5549 IPv4 edge"
    );
    assert!(
        e2_edges.iter().any(|e| e.ip1.is_ipv6()),
        "RFC 5549 IPv6 LL edge"
    );

    // Ethernet3.100: 802.1Q P2P unnumbered subinterface synthesizes IPv4 + IS-IS IPv6 LL edges.
    let sub_edges: Vec<_> = topo
        .layer3
        .neighbors(&ni("r1", "Ethernet3.100"))
        .into_iter()
        .filter(|e| e.node2 == ni("r2", "Ethernet3.100"))
        .collect();
    assert!(
        sub_edges.iter().any(|e| e.ip1.is_ipv4()),
        "subiface unnumbered IPv4 edge"
    );
    assert!(
        sub_edges.iter().any(|e| e.ip1.is_ipv6()),
        "subiface IS-IS IPv6 LL edge"
    );
}

#[test]
fn pe_ce_cross_vrf_slash31_not_suppressed_by_other_pod_same_vrf_slash31() {
    let mk_vrf = |name: &str, ip: &str, vrf: &str| {
        let mut e1 = routed_iface("Ethernet1", &[ip]);
        e1.l3_mut().vrf = Some(vrf.to_string());
        model_with_interfaces(Some(name), &[], [e1])
    };

    // Pod 1: r1 and r2 share VRF_A on 10.0.0.0/31.
    // Pod 2: pe1 (VRF_CUST) and ce1 (default) share 10.0.0.0/31 across PE-CE boundary.
    let topo = snap_models([
        ("r1", mk_vrf("r1", "10.0.0.0/31", "VRF_A")),
        ("r2", mk_vrf("r2", "10.0.0.1/31", "VRF_A")),
        ("pe1", mk_vrf("pe1", "10.0.0.0/31", "VRF_CUST")),
        ("ce1", mk_vrf("ce1", "10.0.0.1/31", DEFAULT_VRF)),
    ])
    .synthesize();

    assert_l3_edge(&topo.layer3, ("r1", "Ethernet1"), ("r2", "Ethernet1"), true);
    assert_l3_edge(
        &topo.layer3,
        ("pe1", "Ethernet1"),
        ("ce1", "Ethernet1"),
        true,
    );
}

#[test]
fn fhrp_active_gateway_all_active_and_tracked_decrements() {
    // 1. ActiveGateway (Aruba VSX / EVPN Anycast): BOTH gw1 and gw2 must be active owners!
    let ag1 = ifaces_model([fhrp_iface(
        "Ethernet1.10",
        Some("10.10.10.2/24"),
        None,
        FhrpProtocol::ActiveGateway,
        10,
        ip4(10, 10, 10, 1),
        100,
        true,
    )]);
    let ag2 = ifaces_model([fhrp_iface(
        "Ethernet1.10",
        Some("10.10.10.3/24"),
        None,
        FhrpProtocol::ActiveGateway,
        10,
        ip4(10, 10, 10, 1),
        100,
        true,
    )]);
    let ag_topo = snap_models([("gw1", ag1), ("gw2", ag2)]).synthesize();
    let ag_owners = ag_topo
        .ip_owners
        .owners_of(DEFAULT_VRF, ip4(10, 10, 10, 1))
        .expect("ActiveGateway VIP owners");
    assert_eq!(
        ag_owners,
        &BTreeSet::from([ni("gw1", "Ethernet1.10"), ni("gw2", "Ethernet1.10")])
    );

    // 2. Tracked-interface shutdown decrements priority in resolve_fhrp_active_owners!
    let mut r1_cfg = ifaces_model([
        {
            let mut wan = routed_iface1("GigabitEthernet0/0", "203.0.113.1/30");
            wan.enabled = Some(false); // tracked uplink is SHUTDOWN!
            wan
        },
        fhrp_iface(
            "GigabitEthernet0/1",
            Some("10.20.20.2/24"),
            None,
            FhrpProtocol::Hsrp,
            20,
            ip4(10, 20, 20, 1),
            120,
            true,
        ),
    ]);
    r1_cfg.routing_mut().track_objects.insert(
        1,
        TrackObject::new(
            1,
            TrackKind::InterfaceLineProtocol {
                interface: "GigabitEthernet0/0".to_string(),
            },
        ),
    );
    let mut r1_dev = NeutralDeviceConfig::from_model(r1_cfg);
    let mut ext = PlatformExtensionData::default();
    ext.interface_extra_kv.insert(
        "GigabitEthernet0/1".to_string(),
        BTreeMap::from([("fhrp_track:20".to_string(), "1:30".to_string())]),
    );
    r1_dev.vendor_ext = Some(std::sync::Arc::new(VendorExtension::CiscoIos(ext)));

    let r2_dev = NeutralDeviceConfig::from_model(ifaces_model([fhrp_iface(
        "GigabitEthernet0/1",
        Some("10.20.20.3/24"),
        None,
        FhrpProtocol::Hsrp,
        20,
        ip4(10, 20, 20, 1),
        100,
        true,
    )]));

    let snap = NetworkSnapshot::new()
        .with_device("r1", r1_dev)
        .with_device("r2", r2_dev);
    let l2 = snap.synthesize_layer2();
    let owners = resolve_fhrp_active_owners(&snap, &l2);
    assert_eq!(owners.len(), 1);
    assert_eq!(
        owners[0].active_node, "r2",
        "r1 priority 120 - 30 = 90 must lose to r2 priority 100 when tracked uplink is down"
    );
}

#[test]
fn fhrp_multi_domain_subinterface_partitioning() {
    // Multi-domain dot1q subinterfaces reuse group_id 1 on separate VLANs without colliding.
    let make_sub_gw = |name: &str, ip10: &str, ip20: &str, prio10: u16, prio20: u16| {
        let mut s10 = dot1q_subiface("Ethernet1.10", 10, ip10);
        s10.protocols_mut()
            .fhrp_groups
            .push(hier_config_ir::FirstHopRedundancyGroup {
                protocol: FhrpProtocol::Vrrp,
                group_id: 1,
                virtual_ip: ip4(10, 100, 10, 1),
                virtual_mac: None,
                priority: prio10,
                preempt: true,
                auth: None,
            });
        let mut s20 = dot1q_subiface("Ethernet1.20", 20, ip20);
        s20.protocols_mut()
            .fhrp_groups
            .push(hier_config_ir::FirstHopRedundancyGroup {
                protocol: FhrpProtocol::Vrrp,
                group_id: 1,
                virtual_ip: ip4(10, 100, 20, 1),
                virtual_mac: None,
                priority: prio20,
                preempt: true,
                auth: None,
            });
        model_with_interfaces(
            Some(name),
            &[10, 20],
            [NeutralInterface::new("Ethernet1"), s10, s20],
        )
    };
    let sub_topo = snap_models([
        (
            "gw1",
            make_sub_gw("gw1", "10.100.10.2/24", "10.100.20.2/24", 120, 90),
        ),
        (
            "gw2",
            make_sub_gw("gw2", "10.100.10.3/24", "10.100.20.3/24", 90, 120),
        ),
    ])
    .with_layer1(l1_bidir(&[("gw1", "Ethernet1", "gw2", "Ethernet1")]))
    .synthesize();
    assert_eq!(
        sub_topo
            .ip_owners
            .owners_of(DEFAULT_VRF, ip4(10, 100, 10, 1)),
        Some(&BTreeSet::from([ni("gw1", "Ethernet1.10")]))
    );
    assert_eq!(
        sub_topo
            .ip_owners
            .owners_of(DEFAULT_VRF, ip4(10, 100, 20, 1)),
        Some(&BTreeSet::from([ni("gw2", "Ethernet1.20")]))
    );
}

#[test]
fn multi_pod_mlag_does_not_cross_pair_without_l1_and_dot1q_tunnel_mlag_bridges() {
    let make_pod_leaf = |name: &str, local_ip: &str, peer_ip: IpAddr| {
        let mut po10 = NeutralInterface::new("Port-Channel10");
        po10.l2_mut().mode = Some(SwitchportMode::Dot1qTunnel);
        po10.l2_mut().access_vlan = Some(300);

        let mut cfg = model_with_interfaces(
            Some(name),
            &[300, 4094],
            [
                svi_iface("Vlan4094", local_ip),
                trunk_iface("Port-Channel1000", None, &[300, 4094]),
                po10,
            ],
        );
        cfg.switching_mut().mlag = Some(MlagDomain {
            domain_id: "10".to_string(),
            local_interface: Some("Vlan4094".to_string()),
            peer_address: Some(peer_ip),
            peer_link: Some("Port-Channel1000".to_string()),
            member_lags: BTreeMap::from([(10, "Port-Channel10".to_string())]),
            ..MlagDomain::default()
        });
        cfg
    };

    // Two separate pods BOTH using `vpc domain 10` without raw_layer1!
    let topo = snap_models([
        (
            "pod1-leaf1",
            make_pod_leaf(
                "pod1-leaf1",
                "10.255.1.1/30",
                IpAddr::V4(Ipv4Addr::new(10, 255, 1, 2)),
            ),
        ),
        (
            "pod1-leaf2",
            make_pod_leaf(
                "pod1-leaf2",
                "10.255.1.2/30",
                IpAddr::V4(Ipv4Addr::new(10, 255, 1, 1)),
            ),
        ),
        (
            "pod2-leaf1",
            make_pod_leaf(
                "pod2-leaf1",
                "10.255.2.1/30",
                IpAddr::V4(Ipv4Addr::new(10, 255, 2, 2)),
            ),
        ),
        (
            "pod2-leaf2",
            make_pod_leaf(
                "pod2-leaf2",
                "10.255.2.2/30",
                IpAddr::V4(Ipv4Addr::new(10, 255, 2, 1)),
            ),
        ),
    ])
    .synthesize();

    // Must synthesize EXACTLY 2 pairs (pod1 pair + pod2 pair), NOT 6 cross-pod pairs!
    assert_eq!(topo.mlag_pairs.len(), 2);
    assert!(
        topo.mlag_pairs
            .iter()
            .any(|p| p.node1 == "pod1-leaf1" && p.node2 == "pod1-leaf2")
    );
    assert!(
        topo.mlag_pairs
            .iter()
            .any(|p| p.node1 == "pod2-leaf1" && p.node2 == "pod2-leaf2")
    );
    // Dot1qTunnel S-VLAN 300 bridges across each pod's MLAG member LAGs, isolated between pods.
    assert!(topo.layer2.in_same_broadcast_domain(
        &ni("pod1-leaf1", "Port-Channel10"),
        &ni("pod1-leaf2", "Port-Channel10"),
    ));
    assert!(!topo.layer2.in_same_broadcast_domain(
        &ni("pod1-leaf1", "Port-Channel10"),
        &ni("pod2-leaf1", "Port-Channel10"),
    ));
}
