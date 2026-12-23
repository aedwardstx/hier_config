//! Integration tests for Plan #6 Phase 3 dataplane cache invalidation (`I-06`):
//! - `topology_inputs_equal` invalidation on `vendor_ext`, `residual.source_platform`, and `device_source().platform`
//! - `Dataplane::with_failure_overlay` incremental `try_apply_topology_delta` equivalence

use hier_config_core::Platform;
use hier_config_dataplane::Dataplane;
use hier_config_ir::{
    Ipv4Prefix, NeutralConfig, NeutralDeviceConfig, NeutralInterface, ResidualConfig,
    SwitchportMode, VtpMode,
};
use hier_config_topology::{DeviceSource, Layer1Topology, NetworkSnapshot, NodeInterface};
use std::collections::BTreeSet;

fn v4(s: &str) -> Ipv4Prefix {
    s.parse().expect("valid ipv4 prefix")
}

fn routed_iface(name: &str, ip: &str) -> NeutralInterface {
    let mut iface = NeutralInterface::new(name);
    iface.l2_mut().mode = Some(SwitchportMode::Routed);
    iface.l3_mut().ipv4_addresses.push(v4(ip));
    iface
}

fn make_device(ifaces: Vec<NeutralInterface>) -> NeutralDeviceConfig {
    let mut cfg = NeutralConfig::default();
    for iface in ifaces {
        cfg.interfaces.insert(iface.name.to_string(), iface);
    }
    NeutralDeviceConfig::new(cfg, ResidualConfig::empty())
}

#[test]
fn fork_with_snapshot_invalidates_topology_on_vendor_ext_and_platform_edits() {
    // 1. `vendor_ext.interface_peers` edit must invalidate cached topology on `fork_with_snapshot`.
    let base_peer = NetworkSnapshot::new().with_device(
        "r1",
        make_device(vec![
            routed_iface("Ethernet1", "10.0.0.1/30"),
            routed_iface("Ethernet2", "10.0.0.2/30"),
        ]),
    );
    let dp_base = Dataplane::from_snapshot(&base_peer);
    assert!(dp_base.topology().layer3.is_empty());

    let mut delta_peer = base_peer;
    let peers = &mut delta_peer
        .devices_mut()
        .get_mut("r1")
        .expect("r1")
        .vendor_ext_mut(Platform::CiscoIos)
        .data_mut()
        .interface_peers;
    peers.insert("Ethernet1".to_string(), "Ethernet2".to_string());
    peers.insert("Ethernet2".to_string(), "Ethernet1".to_string());
    let dp_peer = dp_base.fork_with_snapshot(&delta_peer);
    assert_eq!(
        dp_peer.topology().layer3.len(),
        2,
        "vendor_ext.interface_peers edit must re-synthesize L3 peer adjacency"
    );
    assert_eq!(dp_peer.topology(), &delta_peer.synthesize());

    // 2. `vendor_ext.vtp_mode` edit must invalidate cached topology (VTP Transparent requires explicit VLANs).
    let mut sw1_if = NeutralInterface::new("Ethernet1");
    sw1_if.l2_mut().mode = Some(SwitchportMode::Access);
    sw1_if.l2_mut().access_vlan = Some(10);
    let mut sw2_if = NeutralInterface::new("Ethernet1");
    sw2_if.l2_mut().mode = Some(SwitchportMode::Access);
    sw2_if.l2_mut().access_vlan = Some(10);

    let l1 = Layer1Topology::new().with_bidirectional_edge(
        NodeInterface::new("sw1", "Ethernet1"),
        NodeInterface::new("sw2", "Ethernet1"),
    );
    let base_vtp = NetworkSnapshot::new()
        .with_device("sw1", make_device(vec![sw1_if]))
        .with_device("sw2", make_device(vec![sw2_if]))
        .with_layer1(l1);
    let dp_vtp_base = Dataplane::from_snapshot(&base_vtp);
    assert!(!dp_vtp_base.topology().layer2.is_empty());

    let mut delta_vtp = base_vtp.clone();
    delta_vtp
        .devices_mut()
        .get_mut("sw1")
        .expect("sw1")
        .vendor_ext_mut(Platform::CiscoIos)
        .data_mut()
        .vtp_mode = Some(VtpMode::Transparent);
    let dp_vtp_delta = dp_vtp_base.fork_with_snapshot(&delta_vtp);
    assert_eq!(
        dp_vtp_delta.topology(),
        &delta_vtp.synthesize(),
        "vendor_ext.vtp_mode edit must invalidate cached topology"
    );
    assert!(dp_vtp_delta.topology().layer2.is_empty());

    // 3. `residual.source_platform` edit (Juniper Junos requires explicit VLANs) must invalidate cached topology.
    let mut delta_src_plat = base_vtp.clone();
    delta_src_plat
        .devices_mut()
        .get_mut("sw1")
        .expect("sw1")
        .residual
        .source_platform = Some(Platform::JuniperJunos);
    let dp_src_plat = dp_vtp_base.fork_with_snapshot(&delta_src_plat);
    assert_eq!(
        dp_src_plat.topology(),
        &delta_src_plat.synthesize(),
        "residual.source_platform edit must invalidate cached topology"
    );
    assert!(dp_src_plat.topology().layer2.is_empty());

    // 4. `device_source().platform` edit must invalidate cached topology.
    let mut delta_dev_src = base_vtp;
    delta_dev_src.set_device_source("sw1", DeviceSource::new(Platform::JuniperJunos, "sw1.cfg"));
    let dp_dev_src = dp_vtp_base.fork_with_snapshot(&delta_dev_src);
    assert_eq!(
        dp_dev_src.topology(),
        &delta_dev_src.synthesize(),
        "device_source().platform edit must invalidate cached topology"
    );
    assert!(dp_dev_src.topology().layer2.is_empty());
}

#[test]
fn with_failure_overlay_pure_l3_node_and_multi_link_matches_full_synthesis() {
    let l1 = Layer1Topology::new()
        .with_bidirectional_edge(
            NodeInterface::new("r1", "Ethernet1"),
            NodeInterface::new("r2", "Ethernet1"),
        )
        .with_bidirectional_edge(
            NodeInterface::new("r1", "Ethernet2"),
            NodeInterface::new("r3", "Ethernet1"),
        )
        .with_bidirectional_edge(
            NodeInterface::new("r2", "Ethernet2"),
            NodeInterface::new("r3", "Ethernet2"),
        );
    let snap = NetworkSnapshot::new()
        .with_device(
            "r1",
            make_device(vec![
                routed_iface("Ethernet1", "10.0.1.1/30"),
                routed_iface("Ethernet2", "10.0.2.1/30"),
                routed_iface("Loopback0", "192.0.2.1/32"),
            ]),
        )
        .with_device(
            "r2",
            make_device(vec![
                routed_iface("Ethernet1", "10.0.1.2/30"),
                routed_iface("Ethernet2", "10.0.3.1/30"),
                routed_iface("Loopback0", "192.0.2.2/32"),
            ]),
        )
        .with_device(
            "r3",
            make_device(vec![
                routed_iface("Ethernet1", "10.0.2.2/30"),
                routed_iface("Ethernet2", "10.0.3.2/30"),
                routed_iface("Loopback0", "192.0.2.3/32"),
            ]),
        )
        .with_layer1(l1);

    let dp = Dataplane::from_snapshot(&snap);

    // Pure-L3 node failure (`r2` down) uses `try_apply_topology_delta` and matches full synthesis.
    let fail_nodes = BTreeSet::from(["r2".to_string()]);
    let dp_node_fail = dp.with_failure_overlay(&fail_nodes, &BTreeSet::new());
    assert_eq!(
        dp_node_fail.topology(),
        &dp_node_fail.snapshot().synthesize()
    );
    assert_eq!(dp_node_fail.topology().layer3.len(), 2);

    // Multi-link failure (`r1-r2` and `r2-r3` down) matches full synthesis.
    let fail_edges = BTreeSet::from([
        ("r1".to_string(), "r2".to_string()),
        ("r2".to_string(), "r3".to_string()),
    ]);
    let dp_edge_fail = dp.with_failure_overlay(&BTreeSet::new(), &fail_edges);
    assert_eq!(
        dp_edge_fail.topology(),
        &dp_edge_fail.snapshot().synthesize()
    );
    assert_eq!(dp_edge_fail.topology().layer3.len(), 2);
}
