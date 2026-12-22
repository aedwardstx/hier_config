use crate::common::{
    access_iface, assert_l3_edge, bundle_member_iface, l1_bidir, model_with_interfaces, ni,
    snap_models, svi_iface, trunk_iface,
};
use hier_config_ir::{
    MlagDomain, NeutralInterface, StpConfig, StpMode, SwitchportMode, VlanRewrite, VxlanVniConfig,
};
use hier_config_topology::layer2::NativeVlanMismatch;
use hier_config_topology::{HostEndpoint, Layer2Edge, Layer2Node};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};

fn dot1q_tunnel_iface(name: &str, s_vlan: u16) -> NeutralInterface {
    let mut iface = NeutralInterface::new(name);
    iface.l2_mut().mode = Some(SwitchportMode::Dot1qTunnel);
    iface.l2_mut().access_vlan = Some(s_vlan);
    iface
}

#[test]
fn native_vlan_mismatch_bridges_untagged_records_diagnostic_and_isolates_tagged() {
    let sw1 = model_with_interfaces(
        Some("sw1"),
        &[10, 20],
        [
            trunk_iface("Ethernet1", Some(10), &[10, 20]),
            svi_iface("Vlan10", "10.0.10.1/24"),
            svi_iface("Vlan20", "10.0.20.1/24"),
        ],
    );
    let sw2 = model_with_interfaces(
        Some("sw2"),
        &[10, 20],
        [
            trunk_iface("Ethernet1", Some(20), &[10, 20]),
            svi_iface("Vlan10", "10.0.10.2/24"),
            svi_iface("Vlan20", "10.0.20.2/24"),
        ],
    );

    let topo = snap_models([("sw1", sw1), ("sw2", sw2)])
        .with_layer1(l1_bidir(&[("sw1", "Ethernet1", "sw2", "Ethernet1")]))
        .synthesize();

    // Real 802.1Q untagged frames bridge sw1 VLAN 10 <-> sw2 VLAN 20.
    let edges = topo.layer2.edges();
    assert!(edges.contains(&Layer2Edge::new(
        Layer2Node::new("sw1", "Ethernet1", Some(10)),
        Layer2Node::new("sw2", "Ethernet1", Some(20)),
    )));
    assert!(edges.contains(&Layer2Edge::new(
        Layer2Node::new("sw2", "Ethernet1", Some(20)),
        Layer2Node::new("sw1", "Ethernet1", Some(10)),
    )));
    // Tagged VLAN 10 on sw2 and tagged VLAN 20 on sw1 must NOT cross-bridge.
    assert!(!edges.contains(&Layer2Edge::new(
        Layer2Node::new("sw1", "Ethernet1", Some(10)),
        Layer2Node::new("sw2", "Ethernet1", Some(10)),
    )));
    assert!(!edges.contains(&Layer2Edge::new(
        Layer2Node::new("sw1", "Ethernet1", Some(20)),
        Layer2Node::new("sw2", "Ethernet1", Some(20)),
    )));
    // Structured native-VLAN mismatch diagnostic is recorded.
    assert_eq!(
        topo.layer2.native_vlan_mismatches(),
        &[NativeVlanMismatch {
            node1: ni("sw1", "Ethernet1"),
            vlan1: 10,
            node2: ni("sw2", "Ethernet1"),
            vlan2: 20,
        }]
    );
    // Same-VLAN SVIs stay isolated at L3 because their subnets differ across the mismatch.
    assert_l3_edge(&topo.layer3, ("sw1", "Vlan10"), ("sw2", "Vlan10"), false);
    assert_l3_edge(&topo.layer3, ("sw1", "Vlan20"), ("sw2", "Vlan20"), false);
}

#[test]
fn asymmetric_native_vs_tagged_vlan_does_not_falsely_bridge() {
    let sw1 = model_with_interfaces(
        Some("sw1"),
        &[10, 30],
        [
            trunk_iface("Ethernet1", Some(10), &[10, 30]),
            svi_iface("Vlan10", "10.0.10.1/24"),
            svi_iface("Vlan30", "10.0.30.1/24"),
        ],
    );
    // sw2 defaults native_vlan to 1 (excluded from allowed &[10, 30]), so VLAN 10 is tagged on sw2.
    let sw2 = model_with_interfaces(
        Some("sw2"),
        &[10, 30],
        [
            trunk_iface("Ethernet1", None, &[10, 30]),
            svi_iface("Vlan10", "10.0.10.2/24"),
            svi_iface("Vlan30", "10.0.30.2/24"),
        ],
    );

    let topo = snap_models([("sw1", sw1), ("sw2", sw2)])
        .with_layer1(l1_bidir(&[("sw1", "Ethernet1", "sw2", "Ethernet1")]))
        .synthesize();

    assert_l3_edge(&topo.layer3, ("sw1", "Vlan30"), ("sw2", "Vlan30"), true);
    assert_l3_edge(&topo.layer3, ("sw1", "Vlan10"), ("sw2", "Vlan10"), false);
}

#[test]
fn dot1q_tunnel_qinq_bridges_customer_tagged_trunks_across_provider_core() {
    let ce1 = model_with_interfaces(
        Some("ce1"),
        &[10, 20],
        [
            trunk_iface("Ethernet1", None, &[10, 20]),
            svi_iface("Vlan10", "10.10.0.1/24"),
            svi_iface("Vlan20", "10.20.0.1/24"),
        ],
    );
    let pe1 = model_with_interfaces(
        Some("pe1"),
        &[300],
        [
            dot1q_tunnel_iface("Ethernet1", 300),
            trunk_iface("Ethernet2", None, &[300]),
        ],
    );
    let pe2 = model_with_interfaces(
        Some("pe2"),
        &[300],
        [
            dot1q_tunnel_iface("Ethernet1", 300),
            trunk_iface("Ethernet2", None, &[300]),
        ],
    );
    let ce2 = model_with_interfaces(
        Some("ce2"),
        &[10, 20],
        [
            trunk_iface("Ethernet1", None, &[10, 20]),
            svi_iface("Vlan10", "10.10.0.2/24"),
            svi_iface("Vlan20", "10.20.0.2/24"),
        ],
    );

    let topo = snap_models([("ce1", ce1), ("pe1", pe1), ("pe2", pe2), ("ce2", ce2)])
        .with_layer1(l1_bidir(&[
            ("ce1", "Ethernet1", "pe1", "Ethernet1"),
            ("pe1", "Ethernet2", "pe2", "Ethernet2"),
            ("pe2", "Ethernet1", "ce2", "Ethernet1"),
        ]))
        .synthesize();

    // End-to-end customer VLAN 10 and VLAN 20 reachability preserved across S-VLAN 300.
    assert!(
        topo.layer2
            .in_same_broadcast_domain(&ni("ce1", "Vlan10"), &ni("ce2", "Vlan10"))
    );
    assert!(
        topo.layer2
            .in_same_broadcast_domain(&ni("ce1", "Vlan20"), &ni("ce2", "Vlan20"))
    );
    // Customer VLAN 10 and VLAN 20 remain isolated from each other.
    assert!(
        !topo
            .layer2
            .in_same_broadcast_domain(&ni("ce1", "Vlan10"), &ni("ce1", "Vlan20"))
    );
    assert_l3_edge(&topo.layer3, ("ce1", "Vlan10"), ("ce2", "Vlan10"), true);
    assert_l3_edge(&topo.layer3, ("ce1", "Vlan20"), ("ce2", "Vlan20"), true);
}

#[test]
fn mlag_dual_homed_access_switch_is_not_stp_blocked_while_orphan_ring_blocks() {
    let make_mlag_dist = |name: &str, prio: u16, peer_ip: IpAddr| {
        let mut cfg = model_with_interfaces(
            Some(name),
            &[10],
            [
                bundle_member_iface("Ethernet1", "Port-Channel100"),
                trunk_iface("Port-Channel100", Some(1), &[10]),
                bundle_member_iface("Ethernet2", "Port-Channel10"),
                trunk_iface("Port-Channel10", Some(1), &[10]),
                trunk_iface("Ethernet3", Some(1), &[10]),
            ],
        );
        cfg.switching_mut().stp =
            Some(StpConfig::new(StpMode::RapidPvst).with_vlan_priority(10, prio));
        cfg.switching_mut().mlag = Some(MlagDomain {
            domain_id: "10".to_string(),
            local_interface: Some("Vlan4094".to_string()),
            peer_address: Some(peer_ip),
            peer_link: Some("Port-Channel100".to_string()),
            member_lags: BTreeMap::from([(10, "Port-Channel10".to_string())]),
            ..MlagDomain::default()
        });
        cfg
    };

    // acc1 is dual-homed via MLAG Port-Channel10 to both dist1 and dist2.
    let mut acc1 = model_with_interfaces(
        Some("acc1"),
        &[10],
        [
            bundle_member_iface("Ethernet1", "Port-Channel1"),
            bundle_member_iface("Ethernet2", "Port-Channel1"),
            trunk_iface("Port-Channel1", Some(1), &[10]),
        ],
    );
    acc1.switching_mut().stp =
        Some(StpConfig::new(StpMode::RapidPvst).with_vlan_priority(10, 32768));

    // orph1 and orph2 form a non-MLAG orphan ring off dist1:Ethernet3 and dist2:Ethernet3.
    let make_orphan = |name: &str, prio: u16| {
        let mut cfg = model_with_interfaces(
            Some(name),
            &[10],
            [
                trunk_iface("Ethernet1", Some(1), &[10]),
                trunk_iface("Ethernet2", Some(1), &[10]),
            ],
        );
        cfg.switching_mut().stp =
            Some(StpConfig::new(StpMode::RapidPvst).with_vlan_priority(10, prio));
        cfg
    };

    let topo = snap_models([
        (
            "dist1",
            make_mlag_dist("dist1", 4096, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2))),
        ),
        (
            "dist2",
            make_mlag_dist("dist2", 8192, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
        ),
        ("acc1", acc1),
        ("orph1", make_orphan("orph1", 32768)),
        ("orph2", make_orphan("orph2", 36864)),
    ])
    .with_layer1(l1_bidir(&[
        ("dist1", "Ethernet1", "dist2", "Ethernet1"),
        ("acc1", "Ethernet1", "dist1", "Ethernet2"),
        ("acc1", "Ethernet2", "dist2", "Ethernet2"),
        ("dist1", "Ethernet3", "orph1", "Ethernet1"),
        ("dist2", "Ethernet3", "orph2", "Ethernet1"),
        ("orph1", "Ethernet2", "orph2", "Ethernet2"),
    ]))
    .synthesize();

    // Neither leg of the MLAG dual-homed Port-Channel is blocked by STP.
    assert!(!topo.stp.is_port_blocked(10, &ni("acc1", "Port-Channel1")));
    assert!(!topo.stp.is_port_blocked(10, &ni("dist1", "Port-Channel10")));
    assert!(!topo.stp.is_port_blocked(10, &ni("dist2", "Port-Channel10")));

    // The orphan ring MUST still have a blocked port to break the L2 loop.
    let orphan_blocked = [
        ni("orph1", "Ethernet1"),
        ni("orph1", "Ethernet2"),
        ni("orph2", "Ethernet1"),
        ni("orph2", "Ethernet2"),
        ni("dist1", "Ethernet3"),
        ni("dist2", "Ethernet3"),
    ]
    .iter()
    .filter(|ep| topo.stp.is_port_blocked(10, ep))
    .count();
    assert_eq!(orphan_blocked, 1, "orphan ring must block exactly one port");
    assert_ne!(topo.layer2.stp_blocked_edges_iter().len(), 0);
}

#[test]
fn ieee_802_1t_bandwidth_port_cost_prefers_100g_over_1g_and_mstp_groups_instances() {
    let make_bw_trunk = |name: &str, bw_kbps: u64, vlans: &[u16]| {
        let mut iface = trunk_iface(name, Some(1), vlans);
        iface.bandwidth_kbps = Some(bw_kbps);
        iface
    };

    // Triangle sw1(root) - sw2 - sw3:
    // sw1--sw3 is 1G (cost 20_000)
    // sw1--sw2 is 100G (cost 200) and sw2--sw3 is 100G (cost 200) -> 2-hop 100G path cost = 400 < 20_000!
    // Therefore sw3 must elect its 100G port to sw2 as Root and block its 1G port to sw1!
    let mut sw1 = model_with_interfaces(
        Some("sw1"),
        &[10, 11],
        [
            make_bw_trunk("Ethernet1", 100_000_000, &[10, 11]),
            make_bw_trunk("Ethernet2", 1_000_000, &[10, 11]),
        ],
    );
    sw1.switching_mut().stp = Some(
        StpConfig::new(StpMode::Mstp)
            .with_vlan_priority(10, 4096)
            .with_vlan_priority(11, 4096),
    );

    let mut sw2 = model_with_interfaces(
        Some("sw2"),
        &[10, 11],
        [
            make_bw_trunk("Ethernet1", 100_000_000, &[10, 11]),
            make_bw_trunk("Ethernet2", 100_000_000, &[10, 11]),
        ],
    );
    sw2.switching_mut().stp = Some(
        StpConfig::new(StpMode::Mstp)
            .with_vlan_priority(10, 8192)
            .with_vlan_priority(11, 8192),
    );

    let mut sw3 = model_with_interfaces(
        Some("sw3"),
        &[10, 11],
        [
            make_bw_trunk("Ethernet1", 1_000_000, &[10, 11]),
            make_bw_trunk("Ethernet2", 100_000_000, &[10, 11]),
        ],
    );
    sw3.switching_mut().stp = Some(
        StpConfig::new(StpMode::Mstp)
            .with_vlan_priority(10, 32768)
            .with_vlan_priority(11, 32768),
    );

    let topo = snap_models([("sw1", sw1), ("sw2", sw2), ("sw3", sw3)])
        .with_layer1(l1_bidir(&[
            ("sw1", "Ethernet1", "sw2", "Ethernet1"),
            ("sw2", "Ethernet2", "sw3", "Ethernet2"),
            ("sw1", "Ethernet2", "sw3", "Ethernet1"),
        ]))
        .synthesize();

    for vlan in [10u16, 11u16] {
        assert_eq!(topo.stp.root_bridge(vlan), Some("sw1"));
        let root_p = topo
            .stp
            .port_state(vlan, &ni("sw3", "Ethernet2"))
            .expect("sw3:Eth2 state");
        assert_eq!(root_p.role, hier_config_topology::StpPortRole::Root);
        assert_eq!(root_p.port_cost, 200);
        assert_eq!(root_p.path_cost, 400);
        assert!(topo.stp.is_port_blocked(vlan, &ni("sw3", "Ethernet1")));
    }
}

#[test]
fn stp_detects_and_blocks_loop_across_vlan_rewritten_trunk() {
    let make_sw = |name: &str, prio: u16, vlans: &[u16], rewrite: Option<VlanRewrite>| {
        let mut e1 = trunk_iface("Ethernet1", None, vlans);
        if let Some(rw) = rewrite {
            e1.l2_mut().vlan_rewrite = Some(rw);
        }
        let mut cfg = model_with_interfaces(
            Some(name),
            vlans,
            [e1, trunk_iface("Ethernet2", None, vlans)],
        );
        let mut stp = StpConfig::new(StpMode::RapidPvst);
        for &v in vlans {
            stp = stp.with_vlan_priority(v, prio);
        }
        cfg.switching_mut().stp = Some(stp);
        cfg
    };

    // sw1(VLAN 10) --[Swap 10<->20 on sw2:Eth1]-- sw2(VLAN 20) -- sw3(VLAN 20) --[Swap 20<->10 on sw3:Eth1]-- sw1(VLAN 10)
    // forms a cross-VLAN loop that STP must detect and break!
    let topo = snap_models([
        ("sw1", make_sw("sw1", 4096, &[10], None)),
        (
            "sw2",
            make_sw("sw2", 8192, &[20], Some(VlanRewrite::Swap(10, 20))),
        ),
        (
            "sw3",
            make_sw("sw3", 12288, &[20], Some(VlanRewrite::Swap(10, 20))),
        ),
    ])
    .with_layer1(l1_bidir(&[
        ("sw1", "Ethernet1", "sw2", "Ethernet1"),
        ("sw2", "Ethernet2", "sw3", "Ethernet2"),
        ("sw1", "Ethernet2", "sw3", "Ethernet1"),
    ]))
    .synthesize();

    let total_blocked = topo.stp.blocked_ports(10).len() + topo.stp.blocked_ports(20).len();
    assert_eq!(
        total_blocked, 1,
        "STP must break a loop spanning VLAN-rewritten trunks"
    );
}

#[test]
fn multi_vlan_csr_and_cabled_svi_operational_status() {
    let mut sw1 = model_with_interfaces(
        Some("sw1"),
        &[10, 20, 30, 40],
        [
            trunk_iface("Ethernet1", Some(10), &[10, 20]),
            access_iface("Ethernet2", 30), // uncabled!
            access_iface("Ethernet3", 40), // cabled to HostEndpoint!
            svi_iface("Vlan10", "10.0.10.1/24"),
            svi_iface("Vlan20", "10.0.20.1/24"),
            svi_iface("Vlan30", "10.0.30.1/24"),
            svi_iface("Vlan40", "10.0.40.1/24"),
            svi_iface("Vlan50", "10.0.50.1/24"),
        ],
    );
    sw1.switching_mut()
        .vlans
        .insert(50, hier_config_ir::NeutralVlan::new(50));
    sw1.overlays_mut()
        .vxlan_vnis
        .insert(10050, VxlanVniConfig::l2(10050, 50));
    let sw2 = model_with_interfaces(
        Some("sw2"),
        &[10, 20],
        [
            trunk_iface("Ethernet1", Some(10), &[10, 20]),
            svi_iface("Vlan10", "10.0.10.2/24"),
            svi_iface("Vlan20", "10.0.20.2/24"),
        ],
    );

    let host = HostEndpoint::new("srv1", "eth0").with_ipv4("10.0.40.10/24".parse().expect("v4"));
    let snap = snap_models([("sw1", sw1), ("sw2", sw2)])
        .with_host(host)
        .with_layer1(l1_bidir(&[
            ("sw1", "Ethernet1", "sw2", "Ethernet1"),
            ("sw1", "Ethernet3", "srv1", "eth0"),
        ]));
    let topo = snap.synthesize();

    // Multi-VLAN trunk returns ALL broadcast domain IDs and exact per-VLAN lookup.
    let trunk_domains = topo.layer2.broadcast_domain_ids(&ni("sw1", "Ethernet1"));
    assert_eq!(trunk_domains.len(), 2);
    let dom10 = topo
        .layer2
        .broadcast_domain_id_for_vlan(&ni("sw1", "Ethernet1"), 10)
        .expect("domain for VLAN 10");
    let dom20 = topo
        .layer2
        .broadcast_domain_id_for_vlan(&ni("sw1", "Ethernet1"), 20)
        .expect("domain for VLAN 20");
    assert_ne!(dom10, dom20);
    assert_eq!(
        topo.layer2.broadcast_domain_vlans_slice(dom10 as usize),
        &[10]
    );
    assert_eq!(
        topo.layer2.broadcast_domain_vlans_slice(dom20 as usize),
        &[20]
    );

    // Cabled SVIs (Vlan10, Vlan20), HostEndpoint SVI (Vlan40), and VXLAN VNI SVI (Vlan50) are UP.
    assert!(snap.is_svi_operationally_up(Some(&topo.layer2), &ni("sw1", "Vlan10")));
    assert!(snap.is_svi_operationally_up(Some(&topo.layer2), &ni("sw1", "Vlan20")));
    assert!(snap.is_svi_operationally_up(Some(&topo.layer2), &ni("sw1", "Vlan40")));
    assert!(snap.is_svi_operationally_up(Some(&topo.layer2), &ni("sw1", "Vlan50")));
    // Uncabled SVI (Vlan30) is DOWN when raw_layer1 is present!
    assert!(!snap.is_svi_operationally_up(Some(&topo.layer2), &ni("sw1", "Vlan30")));
}
