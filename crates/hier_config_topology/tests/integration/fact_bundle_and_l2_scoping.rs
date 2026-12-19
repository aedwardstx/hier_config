use hier_config_ir::{
    Ipv4Prefix, NeutralConfig, NeutralDeviceConfig, NeutralInterface, SwitchportMode,
};
use hier_config_topology::{
    ArpEntry, DeviceFactBundle, EndpointLocation, InterfaceOperStatus, Layer1Topology,
    Layer2Topology, LldpNeighborEntry, MacTableEntry, NetworkSnapshot, NodeInterface,
    OperationalFactBundle, canonicalize_interface_name, canonicalize_mac_address,
};
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Instant;

fn v4(s: &str) -> Ipv4Prefix {
    s.parse().expect("valid IPv4 prefix")
}

fn trunk_iface(name: &str, native: Option<u16>, allowed: &[u16]) -> NeutralInterface {
    let mut iface = NeutralInterface::new(name);
    iface.l2_mut().mode = Some(SwitchportMode::Trunk);
    iface.l2_mut().native_vlan = native;
    iface.l2_mut().allowed_vlans = allowed.iter().copied().collect();
    iface
}

fn access_iface(name: &str, vlan: u16) -> NeutralInterface {
    let mut iface = NeutralInterface::new(name);
    iface.l2_mut().mode = Some(SwitchportMode::Access);
    iface.l2_mut().access_vlan = Some(vlan);
    iface
}

fn svi_iface(name: &str, ipv4: &str) -> NeutralInterface {
    let mut iface = NeutralInterface::new(name);
    iface.l3_mut().ipv4_addresses.push(v4(ipv4));
    iface
}

fn device_with_interfaces(
    hostname: &str,
    interfaces: impl IntoIterator<Item = NeutralInterface>,
) -> NeutralDeviceConfig {
    let mut cfg = NeutralConfig::new();
    cfg.system.hostname = Some(hostname.to_string());
    for iface in interfaces {
        cfg.interfaces.insert(iface.name.clone(), iface);
    }
    NeutralDeviceConfig::from_model(cfg)
}

fn two_switch_campus_snapshot() -> NetworkSnapshot {
    let sw1 = device_with_interfaces(
        "sw1",
        [
            trunk_iface("GigabitEthernet1/0/1", Some(10), &[10]),
            trunk_iface("GigabitEthernet1/0/2", Some(10), &[10]),
            access_iface("GigabitEthernet1/0/12", 10),
            svi_iface("Vlan10", "203.0.113.1/24"),
        ],
    );
    let sw2 = device_with_interfaces(
        "sw2",
        [
            trunk_iface("Ethernet1/1", Some(10), &[10]),
            trunk_iface("Ethernet1/2", Some(10), &[10]),
            svi_iface("Vlan10", "203.0.113.2/24"),
        ],
    );
    NetworkSnapshot::new()
        .with_device("sw1", sw1)
        .with_device("sw2", sw2)
}

#[test]
fn multi_site_l2_scoping_avoids_cross_site_mesh_and_stays_fast() {
    // 100 switches across 50 independent 2-switch sites, all sharing VLAN 10,
    // with explicit L1 edges only within each site.
    let mut snapshot = NetworkSnapshot::new();
    let mut l1 = Layer1Topology::new();

    for site in 0_u16..50 {
        let sw_a = format!("site{site:02}-sw1");
        let sw_b = format!("site{site:02}-sw2");
        let third_octet = u8::try_from(site + 1).expect("site index fits u8");

        let dev_a = device_with_interfaces(
            &sw_a,
            [
                trunk_iface("GigabitEthernet1/0/1", Some(10), &[10]),
                svi_iface(
                    "Vlan10",
                    &format!("192.0.2.{}/30", (third_octet % 60) * 4 + 1),
                ),
            ],
        );
        let dev_b = device_with_interfaces(
            &sw_b,
            [
                trunk_iface("GigabitEthernet1/0/1", Some(10), &[10]),
                svi_iface(
                    "Vlan10",
                    &format!("192.0.2.{}/30", (third_octet % 60) * 4 + 2),
                ),
            ],
        );

        snapshot = snapshot.with_device(&sw_a, dev_a).with_device(&sw_b, dev_b);
        l1.add_bidirectional_edge(
            NodeInterface::new(sw_a, "Gi1/0/1"),
            NodeInterface::new(sw_b, "Gi1/0/1"),
        );
    }

    snapshot = snapshot.with_layer1(l1);

    let start = Instant::now();
    let topo = snapshot.synthesize();
    let elapsed = start.elapsed();

    // 50 undirected intra-site links => 100 directed L2 edges (NOT 4,950 * 2 = 9,900!).
    assert_eq!(topo.layer2.edges().len(), 100);
    assert_eq!(topo.layer2.broadcast_domains().len(), 50);

    // Every L2 edge must stay strictly within its own site.
    for edge in topo.layer2.edges() {
        let site1 = edge.node1.node.split('-').next().expect("site prefix");
        let site2 = edge.node2.node.split('-').next().expect("site prefix");
        assert_eq!(
            site1, site2,
            "unexpected cross-site L2 edge: {} -> {}",
            edge.node1.node, edge.node2.node
        );
        assert_eq!(edge.node1.vlan, Some(10));
        assert_eq!(edge.node2.vlan, Some(10));
    }

    // Verify canonical interface names were resolved from Gi1/0/1 -> GigabitEthernet1/0/1.
    let active_l1 = topo.layer1.expect("L1 present");
    assert_eq!(active_l1.len(), 100);
    assert!(active_l1.contains(
        &NodeInterface::new("site00-sw1", "GigabitEthernet1/0/1"),
        &NodeInterface::new("site00-sw2", "GigabitEthernet1/0/1"),
    ));

    // Must complete well under 20 ms even on 100 switches / 50 sites.
    assert!(
        elapsed.as_millis() < 20,
        "multi-site L2 synthesis took {} ms (budget < 20 ms)",
        elapsed.as_millis()
    );
}

#[test]
fn canonicalize_interface_name_covers_vendor_abbreviations() {
    let equivalent_pairs = [
        ("Gi1/0/1", "GigabitEthernet1/0/1"),
        ("GigabitEthernet 1/0/1", "gigabitethernet1/0/1"),
        ("Te1/1/1", "TenGigabitEthernet1/1/1"),
        ("Eth1/1", "Ethernet1/1"),
        ("Et1", "Ethernet1"),
        ("Po1", "Port-Channel1"),
        ("Port-channel 1", "port-channel1"),
        ("Hu0/0/0/0", "HundredGigE0/0/0/0"),
        ("Fo1/1", "FortyGigabitEthernet1/1"),
        ("Lo0", "Loopback0"),
        ("1/1", "1/1"),
        ("et-0/0/0", "ET-0/0/0"),
    ];
    for (lhs, rhs) in equivalent_pairs {
        assert_eq!(
            canonicalize_interface_name(lhs),
            canonicalize_interface_name(rhs),
            "expected {lhs} to match {rhs}"
        );
    }
    // Juniper hyphenated prefix must not collide with Ethernet.
    assert_ne!(
        canonicalize_interface_name("et-0/0/0"),
        canonicalize_interface_name("Ethernet0/0/0")
    );
}

#[test]
fn layer1_and_lag_endpoint_resolution_uses_canonical_interface_names() {
    let mut sw1_m1 = NeutralInterface::new("GigabitEthernet1/0/1");
    sw1_m1.set_bundle_id("Po1".to_string());
    let sw1 = device_with_interfaces(
        "sw1",
        [
            sw1_m1,
            trunk_iface("Port-Channel1", Some(10), &[10, 20]),
            svi_iface("Vlan20", "198.51.100.1/24"),
        ],
    );
    let sw2 = device_with_interfaces(
        "sw2",
        [
            trunk_iface("Ethernet1/1", Some(10), &[10, 20]),
            svi_iface("Vlan20", "198.51.100.2/24"),
        ],
    );

    let l1 = Layer1Topology::new().with_bidirectional_edge(
        NodeInterface::new("sw1", "Gi1/0/1"),
        NodeInterface::new("sw2", "1/1"),
    );

    let snapshot = NetworkSnapshot::new()
        .with_device("sw1", sw1)
        .with_device("sw2", sw2)
        .with_layer1(l1);

    assert_eq!(
        snapshot.resolve_interface_name("sw1", "Gi1/0/1"),
        Some("GigabitEthernet1/0/1")
    );
    assert_eq!(
        snapshot.resolve_interface_name("sw2", "1/1"),
        Some("Ethernet1/1")
    );
    assert_eq!(
        snapshot.resolve_interface_name("sw1", "po1"),
        Some("Port-Channel1")
    );

    let topo = snapshot.synthesize();
    assert!(topo.layer3.contains_endpoints(
        &NodeInterface::new("sw1", "Vlan20"),
        &NodeInterface::new("sw2", "Vlan20"),
    ));
}

#[test]
fn operational_fact_bundle_json_roundtrip_and_lldp_oper_down() {
    let mut sw1_facts = DeviceFactBundle::default();
    sw1_facts.lldp_neighbors.push(LldpNeighborEntry {
        interface: "Gi1/0/1".to_string(),
        neighbor_hostname: "SW2.example.net".to_string(),
        neighbor_interface: "Eth1/1".to_string(),
        neighbor_chassis_id: Some("00:53:00:00:00:02".to_string()),
        protocol: Some("lldp".to_string()),
    });
    sw1_facts.lldp_neighbors.push(LldpNeighborEntry {
        interface: "Gi1/0/2".to_string(),
        neighbor_hostname: "sw2".to_string(),
        neighbor_interface: "Eth1/2".to_string(),
        neighbor_chassis_id: None,
        protocol: Some("lldp".to_string()),
    });
    sw1_facts.lldp_neighbors.push(LldpNeighborEntry {
        interface: "Gi1/0/12".to_string(),
        neighbor_hostname: "unknown-ap".to_string(),
        neighbor_interface: "eth0".to_string(),
        neighbor_chassis_id: None,
        protocol: Some("lldp".to_string()),
    });
    sw1_facts.interface_status.push(InterfaceOperStatus {
        interface: "Gi1/0/2".to_string(),
        oper_up: false,
        admin_up: true,
        speed_mbps: None,
    });
    sw1_facts.interface_status.push(InterfaceOperStatus {
        interface: "Gi1/0/1".to_string(),
        oper_up: true,
        admin_up: true,
        speed_mbps: Some(1000),
    });

    let bundle = OperationalFactBundle::new().with_device("SW1.example.net", sw1_facts);
    let json = bundle.to_json().expect("serialize fact bundle");
    let parsed = OperationalFactBundle::from_json(&json).expect("deserialize fact bundle");
    assert_eq!(parsed, bundle);

    let mut snapshot = two_switch_campus_snapshot();
    let report = snapshot.apply_fact_bundle(&parsed);
    assert_eq!(report.lldp_links_added, 2);
    assert_eq!(report.lldp_entries_unresolved, 1);
    assert_eq!(report.interfaces_marked_down, 1);
    assert_eq!(report.interface_status_unresolved, 0);

    assert!(
        !snapshot
            .interface(&NodeInterface::new("sw1", "GigabitEthernet1/0/2"))
            .expect("iface exists")
            .is_enabled()
    );

    let topo = snapshot.synthesize();
    let active_l1 = topo.layer1.expect("L1 synthesized from LLDP");
    assert_eq!(active_l1.len(), 2);
    assert!(active_l1.contains(
        &NodeInterface::new("sw1", "GigabitEthernet1/0/1"),
        &NodeInterface::new("sw2", "Ethernet1/1"),
    ));
    assert!(!active_l1.contains(
        &NodeInterface::new("sw1", "GigabitEthernet1/0/2"),
        &NodeInterface::new("sw2", "Ethernet1/2"),
    ));
    assert!(topo.layer3.contains_endpoints(
        &NodeInterface::new("sw1", "Vlan10"),
        &NodeInterface::new("sw2", "Vlan10"),
    ));
}

#[test]
fn operational_fact_bundle_arp_mac_correlation_prefers_edge_ports() {
    let mut sw1_facts = DeviceFactBundle::default();
    sw1_facts.lldp_neighbors.push(LldpNeighborEntry {
        interface: "Gi1/0/1".to_string(),
        neighbor_hostname: "sw2".to_string(),
        neighbor_interface: "Eth1/1".to_string(),
        neighbor_chassis_id: None,
        protocol: Some("lldp".to_string()),
    });
    sw1_facts.mac_table.push(MacTableEntry {
        mac: "aabb.ccdd.eeff".to_string(),
        vlan: 10,
        interface: "Gi1/0/12".to_string(),
    });

    let mut sw2_facts = DeviceFactBundle::default();
    sw2_facts.arp_table.push(ArpEntry {
        ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 50)),
        mac: "AA-BB-CC-DD-EE-FF".to_string(),
        interface: "Vlan10".to_string(),
        vrf: None,
    });
    sw2_facts.arp_table.push(ArpEntry {
        ip: IpAddr::V6("2001:db8:10::50".parse::<Ipv6Addr>().expect("valid v6")),
        mac: "aa:bb:cc:dd:ee:ff".to_string(),
        interface: "Vlan10".to_string(),
        vrf: None,
    });
    sw2_facts.arp_table.push(ArpEntry {
        ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 99)),
        mac: "00:53:00:aa:bb:cc".to_string(),
        interface: "Vlan10".to_string(),
        vrf: None,
    });
    // Same host MAC also seen on sw2's inter-switch uplink Eth1/1.
    sw2_facts.mac_table.push(MacTableEntry {
        mac: "aa:bb:cc:dd:ee:ff".to_string(),
        vlan: 10,
        interface: "Eth1/1".to_string(),
    });

    let bundle = OperationalFactBundle::new()
        .with_device("sw1", sw1_facts)
        .with_device("sw2", sw2_facts);

    let mut snapshot = two_switch_campus_snapshot();
    let report = snapshot.apply_fact_bundle(&bundle);

    assert_eq!(
        canonicalize_mac_address("aabb.ccdd.eeff"),
        "aa:bb:cc:dd:ee:ff"
    );
    assert_eq!(
        canonicalize_mac_address("AA-BB-CC-DD-EE-FF"),
        "aa:bb:cc:dd:ee:ff"
    );

    let expected: BTreeSet<EndpointLocation> = [
        EndpointLocation {
            ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 50)),
            mac: "aa:bb:cc:dd:ee:ff".to_string(),
            vlan: Some(10),
            device: "sw1".to_string(),
            interface: "GigabitEthernet1/0/12".to_string(),
        },
        EndpointLocation {
            ip: IpAddr::V6("2001:db8:10::50".parse::<Ipv6Addr>().expect("valid v6")),
            mac: "aa:bb:cc:dd:ee:ff".to_string(),
            vlan: Some(10),
            device: "sw1".to_string(),
            interface: "GigabitEthernet1/0/12".to_string(),
        },
        EndpointLocation {
            ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 99)),
            mac: "00:53:00:aa:bb:cc".to_string(),
            vlan: Some(10),
            device: "sw2".to_string(),
            interface: "Vlan10".to_string(),
        },
    ]
    .into_iter()
    .collect();
    let actual: BTreeSet<EndpointLocation> =
        snapshot.endpoint_locations().iter().cloned().collect();
    assert_eq!(actual, expected);
    assert_eq!(report.endpoint_locations.len(), 3);
}

#[test]
fn apply_fact_bundle_respects_apply_oper_status_false_and_preserves_none_layer1() {
    let sw1 = device_with_interfaces(
        "sw1",
        [
            trunk_iface("GigabitEthernet1/0/1", Some(10), &[10]),
            svi_iface("Vlan10", "192.0.2.1/24"),
        ],
    );
    let sw2 = device_with_interfaces(
        "sw2",
        [
            trunk_iface("GigabitEthernet1/0/1", Some(10), &[10]),
            svi_iface("Vlan10", "192.0.2.2/24"),
        ],
    );

    let mut sw1_facts = DeviceFactBundle::default();
    sw1_facts.interface_status.push(InterfaceOperStatus {
        interface: "Gi1/0/1".to_string(),
        oper_up: false,
        admin_up: true,
        speed_mbps: None,
    });

    let bundle = OperationalFactBundle::new()
        .with_apply_oper_status(false)
        .with_device("sw1", sw1_facts);

    let mut snapshot = NetworkSnapshot::new()
        .with_device("sw1", sw1)
        .with_device("sw2", sw2);

    let report = snapshot.apply_fact_bundle(&bundle);
    assert_eq!(report.interfaces_marked_down, 0);
    assert!(
        snapshot
            .interface(&NodeInterface::new("sw1", "GigabitEthernet1/0/1"))
            .expect("iface exists")
            .is_enabled()
    );

    // Without L1 links, layer1 remains None, layer2 has no inter-device edges,
    // and layer3 preserves global shared-subnet inference.
    let topo = snapshot.synthesize();
    assert!(topo.layer1.is_none());
    assert!(topo.layer2.is_empty());
    assert!(topo.layer3.contains_endpoints(
        &NodeInterface::new("sw1", "Vlan10"),
        &NodeInterface::new("sw2", "Vlan10"),
    ));
}

#[test]
fn overlapping_subnets_across_1000_isolated_branches_synthesize_fast_with_zero_cross_site_edges() {
    let mut snapshot = NetworkSnapshot::new();

    for idx in 0_u16..1000 {
        let name = format!("branch-{idx:04}");
        let dev = device_with_interfaces(
            &name,
            [
                access_iface("GigabitEthernet1/0/1", 10),
                svi_iface("Vlan10", "192.0.2.1/24"),
            ],
        );
        snapshot = snapshot.with_device(&name, dev);
    }

    // Explicit L1 topology (even empty) activates L1/L2 broadcast-domain scoping.
    snapshot = snapshot.with_layer1(Layer1Topology::new());

    let start = Instant::now();
    let topo = snapshot.synthesize();
    let elapsed = start.elapsed();

    assert!(
        topo.layer3.is_empty(),
        "expected 0 cross-site L3 edges across isolated branches, got {}",
        topo.layer3.len()
    );
    assert_eq!(topo.layer2.broadcast_domains().len(), 1000);

    let b0_svi = NodeInterface::new("branch-0000", "Vlan10");
    let b0_lan = NodeInterface::new("branch-0000", "GigabitEthernet1/0/1");
    let b1_svi = NodeInterface::new("branch-0001", "Vlan10");
    assert_eq!(
        topo.layer2.broadcast_domain_id(&b0_svi),
        topo.layer2.broadcast_domain_id(&b0_lan)
    );
    assert_ne!(
        topo.layer2.broadcast_domain_id(&b0_svi),
        topo.layer2.broadcast_domain_id(&b1_svi)
    );
    assert!(topo.layer2.in_same_broadcast_domain(&b0_svi, &b0_lan));
    assert!(!topo.layer2.in_same_broadcast_domain(&b0_svi, &b1_svi));

    // Verify serde roundtrip preserves equality and fallback domain lookup.
    let json = serde_json::to_string(&topo.layer2).expect("serialize Layer2Topology");
    let roundtripped: Layer2Topology =
        serde_json::from_str(&json).expect("deserialize Layer2Topology");
    assert_eq!(roundtripped, topo.layer2);
    assert_eq!(
        roundtripped.broadcast_domain_id(&b0_svi),
        topo.layer2.broadcast_domain_id(&b0_svi)
    );
    assert!(roundtripped.in_same_broadcast_domain(&b0_svi, &b0_lan));
    assert!(!roundtripped.in_same_broadcast_domain(&b0_svi, &b1_svi));

    assert!(
        elapsed.as_millis() < 200,
        "1000-device overlapping-subnet synthesis took {} ms (budget < 200 ms)",
        elapsed.as_millis()
    );
}
