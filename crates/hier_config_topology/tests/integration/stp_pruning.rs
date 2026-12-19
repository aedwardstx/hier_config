//! Integration tests for IEEE 802.1D / 802.1w per-VLAN STP root-bridge election,
//! alternate-port blocking, SVI L3 reachability preservation, and link failover.

use crate::common::{
    assert_l2_same, assert_l3_edge, l1_bidir, model_with_interfaces, ni, snap_devs, svi_iface,
    trunk_iface as common_trunk_iface,
};
use hier_config_ir::{DeviceRole, NeutralDeviceConfig, StpConfig, StpInterfaceConfig, StpMode};
use hier_config_topology::{NetworkSnapshot, StpPortRole};
use std::collections::BTreeSet;

fn build_switch(
    hostname: &str,
    stp: StpConfig,
    svi_ip: &str,
    vlans: &[u16],
) -> NeutralDeviceConfig {
    let mut model = model_with_interfaces(
        Some(hostname),
        vlans,
        [
            common_trunk_iface("Ethernet1", None, vlans),
            common_trunk_iface("Ethernet2", None, vlans),
            svi_iface("Vlan10", svi_ip),
        ],
    );
    model.system.device_role = Some(DeviceRole::L2L3Switch);
    model.system.ip_forwarding = Some(true);
    model.switching_mut().stp = Some(stp);
    NeutralDeviceConfig::from_model(model)
}

fn ring_l1() -> hier_config_topology::Layer1Topology {
    l1_bidir(&[
        ("sw1", "Ethernet1", "sw2", "Ethernet1"),
        ("sw1", "Ethernet2", "sw3", "Ethernet1"),
        ("sw2", "Ethernet2", "sw3", "Ethernet2"),
    ])
}

fn build_three_switch_ring() -> NetworkSnapshot {
    snap_devs([
        (
            "sw1",
            build_switch(
                "sw1",
                StpConfig::new(StpMode::RapidPvst).with_vlan_priority(10, 4096),
                "192.0.2.1/24",
                &[10],
            ),
        ),
        (
            "sw2",
            build_switch(
                "sw2",
                StpConfig::new(StpMode::RapidPvst).with_vlan_priority(10, 32_768),
                "192.0.2.2/24",
                &[10],
            ),
        ),
        (
            "sw3",
            build_switch(
                "sw3",
                StpConfig::new(StpMode::RapidPvst).with_vlan_priority(10, 32_768),
                "192.0.2.3/24",
                &[10],
            ),
        ),
    ])
    .with_layer1(ring_l1())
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
        .port_state(vlan, &ni(node, iface))
        .expect("stp port state");
    assert_eq!(
        (state.role, state.path_cost),
        (expected_role, expected_cost)
    );
}

fn assert_all_svis_l3_connected(topo: &hier_config_topology::SynthesizedTopology) {
    for (a, b) in [("sw1", "sw2"), ("sw1", "sw3"), ("sw2", "sw3")] {
        assert_l3_edge(&topo.layer3, (a, "Vlan10"), (b, "Vlan10"), true);
    }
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
    assert_eq!(
        topo.stp.blocked_ports(10),
        BTreeSet::from([ni("sw3", "Ethernet2")])
    );
    assert!(topo.stp.is_port_blocked(10, &ni("sw3", "Ethernet2")));
    assert!(!topo.stp.is_port_blocked(10, &ni("sw2", "Ethernet2")));

    // Check individual port roles and root path costs.
    for (node, iface, role, cost) in [
        ("sw1", "Ethernet1", StpPortRole::Designated, 0),
        ("sw2", "Ethernet1", StpPortRole::Root, 4),
        ("sw3", "Ethernet1", StpPortRole::Root, 4),
        ("sw2", "Ethernet2", StpPortRole::Designated, 4),
        ("sw3", "Ethernet2", StpPortRole::Blocked, 4),
    ] {
        assert_port_role(&topo, 10, node, iface, role, cost);
    }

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
    for (a, b) in [("sw1", "sw2"), ("sw1", "sw3"), ("sw2", "sw3")] {
        assert_l2_same(&topo.layer2, (a, "Vlan10"), (b, "Vlan10"), true);
    }
    assert_all_svis_l3_connected(&topo);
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
    assert_port_role(&topo, 10, "sw3", "Ethernet2", StpPortRole::Root, 8);

    // L2 edges now include sw2[Ethernet2] <-> sw3[Ethernet2] (4 directed edges total).
    assert_eq!(topo.layer2.len(), 4);
    assert!(
        topo.layer2
            .edges()
            .iter()
            .any(|e| e.node1.node == "sw3" && e.node1.interface == "Ethernet2")
    );

    // All 3 SVIs remain mutually reachable at L2 and L3!
    assert_all_svis_l3_connected(&topo);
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

    let topo = snap_devs([("sw1", sw1), ("sw2", sw2), ("sw3", sw3)])
        .with_layer1(ring_l1())
        .synthesize();
    assert_eq!(topo.stp.root_bridge(10), Some("sw1"));
    assert_eq!(topo.stp.root_bridge(20), Some("sw2"));

    // On VLAN 20, sw1[Ethernet2] (cost 4+4=8 via sw3) beats sw1[Ethernet1] (cost 20 direct to sw2),
    // so sw1[Ethernet1] is Blocked on VLAN 20 while sw1[Ethernet2] is Root!
    assert_port_role(&topo, 20, "sw1", "Ethernet2", StpPortRole::Root, 8);
    assert_port_role(&topo, 20, "sw1", "Ethernet1", StpPortRole::Blocked, 8);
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
