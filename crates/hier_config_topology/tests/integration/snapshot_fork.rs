use super::common::{device_with_interfaces, l1_bidir, ni, routed_iface1, snap_devs};
use hier_config_topology::{
    ForkDeactivations, HostEndpoint, Layer1Edge, NetworkSnapshot, SnapshotFork, merge_snapshots,
};

fn base() -> NetworkSnapshot {
    snap_devs([
        (
            "r1",
            device_with_interfaces(
                "r1",
                [
                    routed_iface1("GigabitEthernet0/0", "192.0.2.1/30"),
                    routed_iface1("GigabitEthernet0/1", "198.51.100.1/24"),
                ],
            ),
        ),
        (
            "r2",
            device_with_interfaces("r2", [routed_iface1("GigabitEthernet0/0", "192.0.2.2/30")]),
        ),
    ])
    .with_layer1(l1_bidir(&[(
        "r1",
        "GigabitEthernet0/0",
        "r2",
        "GigabitEthernet0/0",
    )]))
    .with_host(HostEndpoint::new("h1", "eth0"))
}

#[test]
fn deactivate_nodes_removes_devices_and_disables_hosts() {
    let spec = SnapshotFork {
        deactivate_nodes: ["R2".to_string(), "h1".to_string()].into(),
        ..SnapshotFork::default()
    };
    let forked = spec.deactivations().apply(&base()).expect("fork applies");
    assert!(forked.device("r2").is_none());
    assert!(forked.device("r1").is_some());
    assert!(!forked.host("h1").expect("host kept").enabled);
}

#[test]
fn deactivate_interfaces_disables_with_canonical_names() {
    let spec = SnapshotFork {
        deactivate_interfaces: [ni("r1", "Gi0/1")].into(),
        ..SnapshotFork::default()
    };
    let forked = spec.deactivations().apply(&base()).expect("fork applies");
    assert!(!forked.is_interface_enabled(&ni("r1", "GigabitEthernet0/1")));
    assert!(forked.is_interface_enabled(&ni("r1", "GigabitEthernet0/0")));
}

#[test]
fn deactivate_links_drops_both_directions() {
    let spec = SnapshotFork {
        deactivate_links: [Layer1Edge::new(
            ni("r2", "GigabitEthernet0/0"),
            ni("r1", "GigabitEthernet0/0"),
        )]
        .into(),
        ..SnapshotFork::default()
    };
    let forked = spec.deactivations().apply(&base()).expect("fork applies");
    let l1 = forked.raw_layer1().expect("layer1 kept");
    assert_eq!(l1.edges().len(), 0);
    assert!(forked.is_interface_enabled(&ni("r1", "GigabitEthernet0/0")));
}

#[test]
fn unknown_names_and_missing_links_are_rejected() {
    let unknown_node = SnapshotFork {
        deactivate_nodes: ["nope".to_string()].into(),
        ..SnapshotFork::default()
    };
    let err = unknown_node
        .deactivations()
        .apply(&base())
        .expect_err("unknown node");
    assert!(err.to_string().contains("nope"), "{err}");

    let unknown_iface = SnapshotFork {
        deactivate_interfaces: [ni("r1", "Gi9/9")].into(),
        ..SnapshotFork::default()
    };
    assert!(unknown_iface.deactivations().apply(&base()).is_err());

    let missing_link = SnapshotFork {
        deactivate_links: [Layer1Edge::new(
            ni("r1", "GigabitEthernet0/1"),
            ni("r2", "GigabitEthernet0/0"),
        )]
        .into(),
        ..SnapshotFork::default()
    };
    assert!(missing_link.deactivations().apply(&base()).is_err());
}

#[test]
fn composed_fork_restores_previous_deactivations() {
    let parent = SnapshotFork {
        deactivate_nodes: ["r2".to_string()].into(),
        deactivate_interfaces: [ni("r1", "GigabitEthernet0/1")].into(),
        ..SnapshotFork::default()
    }
    .deactivations();
    let child = SnapshotFork {
        restore_nodes: ["r2".to_string()].into(),
        restore_interfaces: [ni("r1", "GigabitEthernet0/1")].into(),
        deactivate_interfaces: [ni("r1", "GigabitEthernet0/0")].into(),
        ..SnapshotFork::default()
    };
    let composed = parent.compose(&child).expect("restore is valid");
    let forked = composed.apply(&base()).expect("fork applies");
    assert!(forked.device("r2").is_some());
    assert!(forked.is_interface_enabled(&ni("r1", "GigabitEthernet0/1")));
    assert!(!forked.is_interface_enabled(&ni("r1", "GigabitEthernet0/0")));

    let bad_restore = SnapshotFork {
        restore_nodes: ["r1".to_string()].into(),
        ..SnapshotFork::default()
    };
    let err = ForkDeactivations::default()
        .compose(&bad_restore)
        .expect_err("r1 was never deactivated");
    assert!(err.to_string().contains("r1"), "{err}");
}

#[test]
fn merge_snapshots_adds_and_overwrites() {
    let addition = snap_devs([
        (
            "r3",
            device_with_interfaces(
                "r3",
                [routed_iface1("GigabitEthernet0/0", "203.0.113.1/24")],
            ),
        ),
        (
            "r2",
            device_with_interfaces(
                "r2",
                [routed_iface1("GigabitEthernet0/9", "203.0.113.2/24")],
            ),
        ),
    ])
    .with_layer1(l1_bidir(&[(
        "r3",
        "GigabitEthernet0/0",
        "r2",
        "GigabitEthernet0/9",
    )]));

    let err = merge_snapshots(&base(), &addition, false).expect_err("r2 collides");
    assert!(err.to_string().contains("r2"), "{err}");

    let merged = merge_snapshots(&base(), &addition, true).expect("overwrite allowed");
    assert!(merged.device("r3").is_some());
    assert!(
        merged
            .device("r2")
            .expect("r2")
            .neutral
            .interfaces
            .contains_key("GigabitEthernet0/9")
    );
    assert_eq!(merged.raw_layer1().expect("l1").edges().len(), 4);
    assert!(merged.host("h1").is_some());
}

#[test]
fn spec_round_trips_through_json() {
    let json = r#"{
        "deactivate_nodes": ["r2"],
        "deactivate_interfaces": [{"node": "r1", "interface": "Gi0/1"}],
        "deactivate_links": [{"node1": {"node": "r1", "interface": "Gi0/0"},
                              "node2": {"node": "r2", "interface": "Gi0/0"}}],
        "add_files": "extra",
        "overwrite": true
    }"#;
    let spec: SnapshotFork = serde_json::from_str(json).expect("valid spec");
    assert!(spec.overwrite);
    assert_eq!(
        spec.add_files.as_deref(),
        Some(std::path::Path::new("extra"))
    );
    assert!(serde_json::from_str::<SnapshotFork>(r#"{"bogus": 1}"#).is_err());
}
