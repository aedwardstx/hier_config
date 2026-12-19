//! Integration tests for IEEE 802.1D / 802.1w per-VLAN STP root-bridge election,
//! alternate-port blocking, SVI L3 reachability preservation, and link failover.

use hier_config_ir::{
    DeviceRole, NeutralConfig, NeutralDeviceConfig, NeutralInterface, NeutralVlan, StpConfig,
    StpInterfaceConfig, StpMode, SwitchportMode,
};
use hier_config_topology::{
    Layer1Edge, Layer1Topology, NetworkSnapshot, NodeInterface, StpPortRole,
};
use std::collections::BTreeSet;

fn trunk_iface(name: &str, allowed: &[u16]) -> NeutralInterface {
    let mut iface = NeutralInterface::new(name);
    iface.l2_mut().mode = Some(SwitchportMode::Trunk);
    iface.l2_mut().allowed_vlans = allowed.iter().copied().collect();
    iface
}

fn has_l3_edge(
    topo: &hier_config_topology::SynthesizedTopology,
    a: &NodeInterface,
    b: &NodeInterface,
) -> bool {
    topo.layer3
        .edges()
        .iter()
        .any(|e| &e.node1 == a && &e.node2 == b)
}

fn svi_iface(name: &str, ipv4: &str) -> NeutralInterface {
    let mut iface = NeutralInterface::new(name);
    iface
        .l3_mut()
        .ipv4_addresses
        .push(ipv4.parse().expect("valid ipv4"));
    iface
}

fn build_switch(
    hostname: &str,
    stp: StpConfig,
    svi_ip: &str,
    vlans: &[u16],
) -> NeutralDeviceConfig {
    let mut model = NeutralConfig::new();
    model.system.hostname = Some(hostname.to_string());
    model.system.device_role = Some(DeviceRole::L2L3Switch);
    model.system.ip_forwarding = Some(true);
    model.switching_mut().stp = Some(stp);
    for &vid in vlans {
        model
            .switching_mut()
            .vlans
            .insert(vid, NeutralVlan::new(vid));
    }
    model
        .interfaces
        .insert("Ethernet1".to_string(), trunk_iface("Ethernet1", vlans));
    model
        .interfaces
        .insert("Ethernet2".to_string(), trunk_iface("Ethernet2", vlans));
    model
        .interfaces
        .insert("Vlan10".to_string(), svi_iface("Vlan10", svi_ip));
    NeutralDeviceConfig::from_model(model)
}

fn build_three_switch_ring() -> NetworkSnapshot {
    let sw1 = build_switch(
        "sw1",
        StpConfig::new(StpMode::RapidPvst).with_vlan_priority(10, 4096),
        "192.0.2.1/24",
        &[10],
    );
    let sw2 = build_switch(
        "sw2",
        StpConfig::new(StpMode::RapidPvst).with_vlan_priority(10, 32_768),
        "192.0.2.2/24",
        &[10],
    );
    let sw3 = build_switch(
        "sw3",
        StpConfig::new(StpMode::RapidPvst).with_vlan_priority(10, 32_768),
        "192.0.2.3/24",
        &[10],
    );

    // Physical ring:
    //   sw1[Ethernet1] <-> sw2[Ethernet1]
    //   sw1[Ethernet2] <-> sw3[Ethernet1]
    //   sw2[Ethernet2] <-> sw3[Ethernet2]
    let l1 = Layer1Topology::new()
        .with_bidirectional_edge(
            NodeInterface::new("sw1", "Ethernet1"),
            NodeInterface::new("sw2", "Ethernet1"),
        )
        .with_bidirectional_edge(
            NodeInterface::new("sw1", "Ethernet2"),
            NodeInterface::new("sw3", "Ethernet1"),
        )
        .with_bidirectional_edge(
            NodeInterface::new("sw2", "Ethernet2"),
            NodeInterface::new("sw3", "Ethernet2"),
        );

    NetworkSnapshot::new()
        .with_device("sw1", sw1)
        .with_device("sw2", sw2)
        .with_device("sw3", sw3)
        .with_layer1(l1)
}

fn assert_port_role(
    topo: &hier_config_topology::SynthesizedTopology,
    vlan: u16,
    node: &str,
    iface: &str,
    expected_role: StpPortRole,
    expected_cost: u32,
) {
    let state = topo
        .stp
        .port_state(vlan, &NodeInterface::new(node, iface))
        .expect("stp port state");
    assert_eq!(state.role, expected_role);
    assert_eq!(state.path_cost, expected_cost);
}

#[test]
fn three_switch_ring_elects_root_blocks_one_port_and_preserves_svi_l3() {
    let snapshot = build_three_switch_ring();
    let topo = snapshot.synthesize();

    // 1. Root bridge election: sw1 (priority 4096 < 32768).
    assert_eq!(topo.stp.root_bridge(10), Some("sw1"));
    let vlan10 = topo.stp.vlan(10).expect("VLAN 10 STP topology");
    assert_eq!(vlan10.root_bridge_priority, 4096);

    // 2. Exactly one alternate port is blocked: sw3[Ethernet2] (sw2 < sw3 tie-break).
    let expected_blocked = BTreeSet::from([NodeInterface::new("sw3", "Ethernet2")]);
    assert_eq!(topo.stp.blocked_ports(10), expected_blocked);
    assert!(
        topo.stp
            .is_port_blocked(10, &NodeInterface::new("sw3", "Ethernet2"))
    );
    assert!(
        !topo
            .stp
            .is_port_blocked(10, &NodeInterface::new("sw2", "Ethernet2"))
    );

    // Check individual port roles and root path costs.
    assert_port_role(&topo, 10, "sw1", "Ethernet1", StpPortRole::Designated, 0);
    assert_port_role(&topo, 10, "sw2", "Ethernet1", StpPortRole::Root, 4);
    assert_port_role(&topo, 10, "sw3", "Ethernet1", StpPortRole::Root, 4);
    assert_port_role(&topo, 10, "sw2", "Ethernet2", StpPortRole::Designated, 4);
    assert_port_role(&topo, 10, "sw3", "Ethernet2", StpPortRole::Blocked, 4);

    // 3. Layer 2 edges must be loop-free: 2 undirected links = 4 directed L2 edges (not 6!).
    assert_eq!(topo.layer2.len(), 4);
    assert!(
        !topo
            .layer2
            .edges()
            .iter()
            .any(|e| e.node1.node == "sw3" && e.node1.interface == "Ethernet2")
    );

    // 4. SVI L2 broadcast domain & L3 adjacencies remain intact across all 3 switches.
    let svi1 = NodeInterface::new("sw1", "Vlan10");
    let svi2 = NodeInterface::new("sw2", "Vlan10");
    let svi3 = NodeInterface::new("sw3", "Vlan10");
    assert!(topo.layer2.in_same_broadcast_domain(&svi1, &svi2));
    assert!(topo.layer2.in_same_broadcast_domain(&svi1, &svi3));
    assert!(topo.layer2.in_same_broadcast_domain(&svi2, &svi3));

    assert!(has_l3_edge(&topo, &svi1, &svi2));
    assert!(has_l3_edge(&topo, &svi1, &svi3));
    assert!(has_l3_edge(&topo, &svi2, &svi3));
}

#[test]
fn three_switch_ring_fails_over_cleanly_on_primary_link_shutdown() {
    let mut snapshot = build_three_switch_ring();

    // Shut down primary link sw1[Ethernet2] <-> sw3[Ethernet1].
    snapshot
        .devices_mut()
        .get_mut("sw1")
        .expect("sw1")
        .neutral
        .interfaces
        .get_mut("Ethernet2")
        .expect("sw1 e2")
        .enabled = Some(false);

    let topo = snapshot.synthesize();

    // Root bridge stays sw1, zero ports are blocked, and sw3 fails over via sw2.
    assert_eq!(topo.stp.root_bridge(10), Some("sw1"));
    assert!(topo.stp.blocked_ports(10).is_empty());

    let sw3_e2 = topo
        .stp
        .port_state(10, &NodeInterface::new("sw3", "Ethernet2"))
        .expect("sw3 e2");
    assert_eq!(sw3_e2.role, StpPortRole::Root);
    assert_eq!(sw3_e2.path_cost, 8);

    // L2 edges now include sw2[Ethernet2] <-> sw3[Ethernet2] (4 directed edges total).
    assert_eq!(topo.layer2.len(), 4);
    assert!(
        topo.layer2
            .edges()
            .iter()
            .any(|e| e.node1.node == "sw3" && e.node1.interface == "Ethernet2")
    );

    // All 3 SVIs remain mutually reachable at L2 and L3!
    let svi1 = NodeInterface::new("sw1", "Vlan10");
    let svi2 = NodeInterface::new("sw2", "Vlan10");
    let svi3 = NodeInterface::new("sw3", "Vlan10");
    assert!(has_l3_edge(&topo, &svi1, &svi2));
    assert!(has_l3_edge(&topo, &svi1, &svi3));
    assert!(has_l3_edge(&topo, &svi2, &svi3));
}

#[test]
fn per_vlan_root_election_and_tie_breakers() {
    let mut sw1 = build_switch(
        "sw1",
        StpConfig::new(StpMode::RapidPvst)
            .with_vlan_priority(10, 4096)
            .with_vlan_priority(20, 32_768)
            .with_bridge_mac("00:00:00:00:00:aa"),
        "198.51.100.1/24",
        &[10, 20],
    );
    let sw2 = build_switch(
        "sw2",
        StpConfig::new(StpMode::RapidPvst)
            .with_vlan_priority(10, 32_768)
            .with_vlan_priority(20, 4096)
            .with_bridge_mac("00:00:00:00:00:bb"),
        "198.51.100.2/24",
        &[10, 20],
    );
    let sw3 = build_switch(
        "sw3",
        StpConfig::new(StpMode::RapidPvst)
            .with_vlan_priority(10, 32_768)
            .with_vlan_priority(20, 32_768)
            .with_bridge_mac("00:00:00:00:00:cc"),
        "198.51.100.3/24",
        &[10, 20],
    );

    // Give sw1[Ethernet1] a higher port cost so VLAN 20 prefers sw1->sw3->sw2? No, cost 4 vs 4+4=8;
    // set cost = 20 on sw1[Ethernet1] so sw1's root port for VLAN 20 goes via sw3 (4+4=8 < 20).
    sw1.neutral
        .interfaces
        .get_mut("Ethernet1")
        .expect("e1")
        .protocols_mut()
        .stp = Some(StpInterfaceConfig {
        cost: Some(20),
        port_priority: Some(64),
        ..StpInterfaceConfig::default()
    });

    let l1 = Layer1Topology::new()
        .with_edge(Layer1Edge::new(
            NodeInterface::new("sw1", "Ethernet1"),
            NodeInterface::new("sw2", "Ethernet1"),
        ))
        .with_edge(Layer1Edge::new(
            NodeInterface::new("sw2", "Ethernet1"),
            NodeInterface::new("sw1", "Ethernet1"),
        ))
        .with_bidirectional_edge(
            NodeInterface::new("sw1", "Ethernet2"),
            NodeInterface::new("sw3", "Ethernet1"),
        )
        .with_bidirectional_edge(
            NodeInterface::new("sw2", "Ethernet2"),
            NodeInterface::new("sw3", "Ethernet2"),
        );

    let snapshot = NetworkSnapshot::new()
        .with_device("sw1", sw1)
        .with_device("sw2", sw2)
        .with_device("sw3", sw3)
        .with_layer1(l1);

    let topo = snapshot.synthesize();
    assert_eq!(topo.stp.root_bridge(10), Some("sw1"));
    assert_eq!(topo.stp.root_bridge(20), Some("sw2"));

    // On VLAN 20, sw1[Ethernet2] (cost 4+4=8 via sw3) beats sw1[Ethernet1] (cost 20 direct to sw2),
    // so sw1[Ethernet1] is Blocked on VLAN 20 while sw1[Ethernet2] is Root!
    assert_eq!(
        topo.stp
            .port_state(20, &NodeInterface::new("sw1", "Ethernet2"))
            .expect("sw1 e2 v20")
            .role,
        StpPortRole::Root
    );
    assert_eq!(
        topo.stp
            .port_state(20, &NodeInterface::new("sw1", "Ethernet1"))
            .expect("sw1 e1 v20")
            .role,
        StpPortRole::Blocked
    );
    assert_eq!(topo.stp.all_port_states().len(), 12);
}

#[test]
fn stp_disabled_does_not_prune_links() {
    let mut snapshot = build_three_switch_ring();
    for dev in snapshot.devices_mut().values_mut() {
        dev.neutral.switching_mut().stp = Some(StpConfig::new(StpMode::Disabled));
    }
    let topo = snapshot.synthesize();
    assert!(topo.stp.is_empty());
    // All 3 links (6 directed L2 edges) remain unpruned when STP is disabled.
    assert_eq!(topo.layer2.len(), 6);
}
