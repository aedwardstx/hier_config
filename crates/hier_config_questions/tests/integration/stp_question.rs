//! Integration tests for [`StpTopologyQuestion`], [`assert_stp_root_bridge`],
//! and [`assert_stp_port_state`].

use hier_config_dataplane::{Dataplane, Flow, FlowDisposition, StartLocation, TcpFlags};
use hier_config_ir::{
    DEFAULT_VRF, DeviceRole, NeutralConfig, NeutralDeviceConfig, NeutralInterface, NeutralVlan,
    StpConfig, StpMode, SwitchportMode,
};
use hier_config_questions::{
    StpTopologyQuestion, TracerouteQuestion, assert_stp_port_state, assert_stp_root_bridge,
};
use hier_config_topology::{Layer1Topology, NetworkSnapshot, NodeInterface, StpPortRole};

fn build_ring_snapshot() -> NetworkSnapshot {
    let make_sw = |name: &str, prio: u16, ip: &str| {
        let mut model = NeutralConfig::new();
        model.system.hostname = Some(name.to_string());
        model.system.device_role = Some(DeviceRole::L2L3Switch);
        model.system.ip_forwarding = Some(true);
        model.switching_mut().stp =
            Some(StpConfig::new(StpMode::RapidPvst).with_vlan_priority(10, prio));
        model.switching_mut().vlans.insert(10, NeutralVlan::new(10));

        for port in ["Ethernet1", "Ethernet2"] {
            let mut iface = NeutralInterface::new(port);
            iface.l2_mut().mode = Some(SwitchportMode::Trunk);
            iface.l2_mut().allowed_vlans.insert(10);
            model.interfaces.insert(port.to_string(), iface);
        }

        let mut svi = NeutralInterface::new("Vlan10");
        svi.l3_mut()
            .ipv4_addresses
            .push(ip.parse().expect("valid ipv4"));
        model.interfaces.insert("Vlan10".to_string(), svi);
        NeutralDeviceConfig::from_model(model)
    };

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
        .with_device("sw1", make_sw("sw1", 4096, "203.0.113.1/24"))
        .with_device("sw2", make_sw("sw2", 32_768, "203.0.113.2/24"))
        .with_device("sw3", make_sw("sw3", 32_768, "203.0.113.3/24"))
        .with_layer1(l1)
}

fn tcp_flow(src: &str, dst: &str) -> Flow {
    Flow {
        src_ip: src.parse().expect("src"),
        dst_ip: dst.parse().expect("dst"),
        ip_protocol: 6,
        src_port: 12345,
        dst_port: 443,
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags: TcpFlags::default(),
    }
}

#[test]
fn stp_topology_question_and_assertions_on_ring() {
    let snapshot = build_ring_snapshot();
    let dp = Dataplane::from_snapshot(&snapshot);

    let table_snap = StpTopologyQuestion::new().execute(&snapshot);
    let table_dp = StpTopologyQuestion::new().execute_on_dataplane(&dp);
    assert_eq!(table_snap, table_dp);
    assert_eq!(table_snap.len(), 6);

    // Root bridge assertions (pass, wrong root, missing VLAN).
    assert!(assert_stp_root_bridge(&table_snap, 10, "sw1").is_passed());
    assert!(assert_stp_root_bridge(&table_snap, 10, "sw2").is_failed());
    assert!(assert_stp_root_bridge(&table_snap, 99, "sw1").is_failed());

    // Port state assertions (pass, wrong role, missing port).
    assert!(
        assert_stp_port_state(&table_snap, 10, "sw1", "Ethernet1", StpPortRole::Designated)
            .is_passed()
    );
    assert!(
        assert_stp_port_state(&table_snap, 10, "sw2", "Ethernet1", StpPortRole::Root).is_passed()
    );
    assert!(
        assert_stp_port_state(&table_snap, 10, "sw3", "Ethernet2", StpPortRole::Blocked)
            .is_passed()
    );
    assert!(
        assert_stp_port_state(&table_snap, 10, "sw3", "Ethernet2", StpPortRole::Root).is_failed()
    );
    assert!(
        assert_stp_port_state(&table_snap, 10, "sw9", "Ethernet1", StpPortRole::Root).is_failed()
    );

    // Filtered queries.
    let filtered = StpTopologyQuestion::new()
        .with_vlans(vec![10])
        .with_nodes(vec!["sw3".to_string()])
        .execute(&snapshot);
    assert_eq!(filtered.len(), 2);

    // End-to-end L3 SVI reachability over the STP-pruned ring.
    let trace_table = TracerouteQuestion::new(
        StartLocation::node_vrf("sw2", DEFAULT_VRF),
        tcp_flow("203.0.113.2", "203.0.113.3"),
    )
    .execute(&dp);
    assert_eq!(
        trace_table.rows()[0]
            .get("disposition")
            .and_then(|v| v.as_str()),
        Some(hier_config_questions::disposition_name(
            FlowDisposition::Accepted
        ))
    );
}

#[test]
fn stp_topology_question_failover_preserves_svi_reachability() {
    let mut failover_snap = build_ring_snapshot();
    failover_snap
        .devices_mut()
        .get_mut("sw1")
        .expect("sw1")
        .neutral
        .interfaces
        .get_mut("Ethernet2")
        .expect("e2")
        .enabled = Some(false);
    let failover_dp = Dataplane::from_snapshot(&failover_snap);
    let failover_table = StpTopologyQuestion::new().execute_on_dataplane(&failover_dp);
    assert!(assert_stp_root_bridge(&failover_table, 10, "sw1").is_passed());
    assert!(
        assert_stp_port_state(&failover_table, 10, "sw3", "Ethernet2", StpPortRole::Root)
            .is_passed()
    );

    // SVI L3 reachability still succeeds after failover!
    let trace_after = TracerouteQuestion::new(
        StartLocation::node_vrf("sw1", DEFAULT_VRF),
        tcp_flow("203.0.113.1", "203.0.113.3"),
    )
    .execute(&failover_dp);
    assert_eq!(
        trace_after.rows()[0]
            .get("disposition")
            .and_then(|v| v.as_str()),
        Some(hier_config_questions::disposition_name(
            FlowDisposition::Accepted
        ))
    );
}
