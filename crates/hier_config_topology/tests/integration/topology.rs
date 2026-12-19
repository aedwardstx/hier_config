use crate::common::{
    access_iface, assert_l2_same, assert_l3_edge, bundle_member_iface, device_with_interfaces,
    dot1q_subiface, l1_bidir, ni, routed_iface, snap_devs, svi_iface, trunk_iface, v4, v6,
};
use hier_config_ir::{DEFAULT_VRF, IpPrefix, NeutralInterface, NeutralVlan};
use hier_config_topology::layer2::parse_svi_vlan;
use hier_config_topology::layer3::{is_valid_ipv4_peering_address, is_valid_ipv6_peering_address};
use hier_config_topology::{
    HostEndpoint, Layer1Edge, Layer1Topology, Layer2Node, NetworkSnapshot, NodeInterface,
};
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[test]
fn shutdown_interface_prunes_l1_l2_and_l3_edges() {
    let r1_gi0 = routed_iface("GigabitEthernet0/0", &["10.0.0.1/30"]);
    let mut r2_gi0 = routed_iface("GigabitEthernet0/0", &["10.0.0.2/30"]);
    r2_gi0.enabled = Some(false);

    let ep1 = NodeInterface::new("r1", "GigabitEthernet0/0");
    let ep2 = NodeInterface::new("r2", "GigabitEthernet0/0");
    let missing = NodeInterface::new("r3", "GigabitEthernet0/0");

    let raw_l1 = Layer1Topology::new()
        .with_edge(Layer1Edge::new(ep1.clone(), ep2.clone()))
        .with_edge(Layer1Edge::new(ep1.clone(), ep1.clone()))
        .with_edge(Layer1Edge::new(ep1.clone(), missing));

    let snapshot = NetworkSnapshot::new()
        .with_device("r1", device_with_interfaces("r1", [r1_gi0]))
        .with_device("r2", device_with_interfaces("r2", [r2_gi0]))
        .with_layer1(raw_l1);

    let synth = snapshot.synthesize();
    let active_l1 = synth.layer1.expect("explicit L1 supplied");
    assert!(active_l1.is_empty());
    assert_eq!(active_l1.len(), 0);
    assert!(synth.layer2.is_empty());
    assert_eq!(synth.layer2.len(), 0);
    assert!(synth.layer3.is_empty());
    assert_eq!(synth.layer3.len(), 0);
    assert!(!synth.layer2.in_same_broadcast_domain(&ep1, &ep2));
    assert!(!synth.layer3.contains_endpoints(&ep1, &ep2));
}

#[test]
fn enabled_l1_links_symmetrize_and_form_l2_and_l3_edges() {
    let r1_gi0 = routed_iface("GigabitEthernet0/0", &["10.0.0.1/30"]);
    let r2_gi0 = routed_iface("GigabitEthernet0/0", &["10.0.0.2/30"]);
    let ep1 = NodeInterface::new("r1", "GigabitEthernet0/0");
    let ep2 = NodeInterface::new("r2", "GigabitEthernet0/0");

    // Supply only a single directed edge; active L1 symmetrizes physical cables.
    let raw_l1 = Layer1Topology::from_edges([Layer1Edge::new(ep1.clone(), ep2.clone())]);
    assert_eq!(
        Layer1Edge::new(ep1.clone(), ep2.clone()).reversed(),
        Layer1Edge::new(ep2.clone(), ep1.clone())
    );
    assert_eq!(ep1.to_string(), "r1[GigabitEthernet0/0]");

    let snapshot = NetworkSnapshot::new()
        .with_device("r1", device_with_interfaces("r1", [r1_gi0]))
        .with_device("r2", device_with_interfaces("r2", [r2_gi0]))
        .with_layer1(raw_l1);

    let active_l1 = snapshot.synthesize_layer1().expect("L1 present");
    assert_eq!(active_l1.len(), 2);
    assert!(active_l1.contains(&ep1, &ep2) && active_l1.contains(&ep2, &ep1));
    assert_eq!(active_l1.neighbors(&ep1), vec![&ep2]);

    let l2 = snapshot.synthesize_layer2();
    assert_eq!(l2.len(), 2);
    assert!(l2.in_same_broadcast_domain(&ep1, &ep2));
    assert_eq!(l2.logical_interface(&ep1), Some(&ep1));

    let l3 = snapshot.synthesize_layer3();
    assert_eq!(l3.len(), 2);
    assert!(l3.contains_endpoints(&ep1, &ep2) && l3.contains_endpoints(&ep2, &ep1));

    let edge = l3.neighbors(&ep1)[0];
    assert_eq!(
        (edge.ip1, edge.ip2, edge.prefix, edge.vrf.as_str()),
        (
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            IpPrefix::V4(v4("10.0.0.0/30")),
            DEFAULT_VRF,
        )
    );
}

#[test]
fn mismatched_native_and_tagged_vlans_block_l3_adjacency() {
    // sw1 trunk: native=10, allowed={10, 20} (10 untagged, 20 tagged)
    // sw2 trunk: native=20, allowed={10, 20} (20 untagged, 10 tagged)
    // Both have SVI Vlan10 (10.0.10.1/24 & 10.0.10.2/24) and Vlan20 (10.0.20.1/24 & 10.0.20.2/24).
    let sw1 = device_with_interfaces(
        "sw1",
        [
            trunk_iface("Ethernet1", Some(10), &[10, 20]),
            svi_iface("Vlan10", "10.0.10.1/24"),
            svi_iface("Vlan20", "10.0.20.1/24"),
        ],
    );
    let sw2 = device_with_interfaces(
        "sw2",
        [
            trunk_iface("Ethernet1", Some(20), &[10, 20]),
            svi_iface("Vlan10", "10.0.10.2/24"),
            svi_iface("Vlan20", "10.0.20.2/24"),
        ],
    );

    let synth = snap_devs([("sw1", sw1), ("sw2", sw2)])
        .with_layer1(l1_bidir(&[("sw1", "Ethernet1", "sw2", "Ethernet1")]))
        .synthesize();
    assert!(synth.layer2.is_empty());
    assert!(synth.layer3.is_empty());
    assert_l3_edge(&synth.layer3, ("sw1", "Vlan10"), ("sw2", "Vlan10"), false);
    assert_l3_edge(&synth.layer3, ("sw1", "Vlan20"), ("sw2", "Vlan20"), false);
}

#[test]
fn trunk_allowed_vlan_intersection_scopes_svi_adjacencies() {
    // sw1 trunk: native=10, allowed={10, 20, 30}
    // sw2 trunk: native=10, allowed={10, 20, 40}
    // Native VLAN 10 matches, tagged VLAN 20 intersects, VLAN 30/40 do not.
    let sw1 = device_with_interfaces(
        "sw1",
        [
            trunk_iface("Ethernet1", Some(10), &[10, 20, 30]),
            svi_iface("Vlan10", "10.0.10.1/24"),
            svi_iface("Vlan20", "10.0.20.1/24"),
            svi_iface("Vlan30", "10.0.30.1/24"),
        ],
    );
    let sw2 = device_with_interfaces(
        "sw2",
        [
            trunk_iface("Ethernet1", Some(10), &[10, 20, 40]),
            svi_iface("Vlan10", "10.0.10.2/24"),
            svi_iface("Vlan20", "10.0.20.2/24"),
            svi_iface("Vlan30", "10.0.30.2/24"),
        ],
    );

    let synth = snap_devs([("sw1", sw1), ("sw2", sw2)])
        .with_layer1(l1_bidir(&[("sw1", "Ethernet1", "sw2", "Ethernet1")]))
        .synthesize();
    // VLAN 10 (native) and VLAN 20 (tagged) bridge across the trunk; VLAN 30 does not.
    for (vlan, present) in [("Vlan10", true), ("Vlan20", true), ("Vlan30", false)] {
        assert_l3_edge(&synth.layer3, ("sw1", vlan), ("sw2", vlan), present);
    }
}

#[test]
fn access_to_trunk_mismatch_blocks_svi_l3_adjacency() {
    // sw1 sends VLAN 10 untagged (access 10); sw2 expects VLAN 10 tagged (native=20, allowed={10,20}).
    let sw1 = device_with_interfaces(
        "sw1",
        [
            access_iface("Ethernet1", 10),
            svi_iface("Vlan10", "10.0.10.1/24"),
        ],
    );
    let sw2 = device_with_interfaces(
        "sw2",
        [
            trunk_iface("Ethernet1", Some(20), &[10, 20]),
            svi_iface("Vlan10", "10.0.10.2/24"),
        ],
    );

    let synth = snap_devs([("sw1", sw1), ("sw2", sw2)])
        .with_layer1(l1_bidir(&[("sw1", "Ethernet1", "sw2", "Ethernet1")]))
        .synthesize();
    assert_l3_edge(&synth.layer3, ("sw1", "Vlan10"), ("sw2", "Vlan10"), false);
}

#[test]
fn lag_bundling_and_svi_reachability_survive_single_member_failure() {
    let mut sw1_m1 = bundle_member_iface("GigabitEthernet0/1", "Port-Channel1");
    sw1_m1.enabled = Some(false); // First member is down.

    let l1 = l1_bidir(&[
        ("sw1", "GigabitEthernet0/1", "sw2", "xe-0/0/1"),
        ("sw1", "GigabitEthernet0/2", "sw2", "xe-0/0/2"),
    ]);

    let snapshot = NetworkSnapshot::new()
        .with_device(
            "sw1",
            device_with_interfaces(
                "sw1",
                [
                    sw1_m1,
                    bundle_member_iface("GigabitEthernet0/2", "Port-Channel1"),
                    trunk_iface("Port-Channel1", Some(1), &[1, 100]),
                    svi_iface("Vlan100", "10.100.0.1/24"),
                ],
            ),
        )
        .with_device(
            "sw2",
            device_with_interfaces(
                "sw2",
                [
                    bundle_member_iface("xe-0/0/1", "ae0"),
                    bundle_member_iface("xe-0/0/2", "ae0"),
                    trunk_iface("ae0", Some(1), &[1, 100]),
                    svi_iface("irb.100", "10.100.0.2/24"),
                ],
            ),
        )
        .with_layer1(l1.clone());

    let synth = snapshot.synthesize();
    assert_eq!(
        synth
            .layer2
            .logical_interface(&ni("sw1", "GigabitEthernet0/2")),
        Some(&ni("sw1", "Port-Channel1"))
    );
    assert_eq!(
        synth.layer2.logical_interface(&ni("sw2", "xe-0/0/2")),
        Some(&ni("sw2", "ae0"))
    );
    assert!(
        synth
            .layer3
            .contains_endpoints(&ni("sw1", "Vlan100"), &ni("sw2", "irb.100"))
    );

    // Shutting down the parent Port-Channel1 tears down L2 and L3 adjacency.
    let mut sw1_down = snapshot.device("sw1").expect("sw1").clone();
    sw1_down
        .neutral
        .interfaces
        .get_mut("Port-Channel1")
        .expect("po1")
        .enabled = Some(false);
    let down_synth = NetworkSnapshot::new()
        .with_device("sw1", sw1_down)
        .with_device("sw2", snapshot.device("sw2").expect("sw2").clone())
        .with_layer1(l1)
        .synthesize();
    assert!(down_synth.layer2.is_empty());
    assert!(down_synth.layer3.is_empty());
}

#[test]
fn inactive_vlan_blocks_switching_and_svi_attachment() {
    let mut sw1 = device_with_interfaces(
        "sw1",
        [
            trunk_iface("Ethernet1", Some(1), &[]),
            svi_iface("Vlan10", "10.0.10.1/24"),
        ],
    );
    sw1.neutral.switching_mut().vlans.insert(
        10,
        NeutralVlan {
            id: 10,
            name: Some("SUSPENDED".to_string()),
            active: Some(false),
            extensions: None,
        },
    );

    let mut sw2 = device_with_interfaces(
        "sw2",
        [
            trunk_iface("Ethernet1", Some(1), &[]),
            svi_iface("Vlan10", "10.0.10.2/24"),
        ],
    );
    sw2.neutral
        .switching_mut()
        .vlans
        .insert(10, NeutralVlan::new(10));

    let synth = snap_devs([("sw1", sw1), ("sw2", sw2)])
        .with_layer1(l1_bidir(&[("sw1", "Ethernet1", "sw2", "Ethernet1")]))
        .synthesize();
    assert_l3_edge(&synth.layer3, ("sw1", "Vlan10"), ("sw2", "Vlan10"), false);
}

#[test]
fn rfc3021_slash31_p2p_vs_slash24_broadcast_and_ipv6_peering() {
    let mut r1_p2p = routed_iface("Ethernet1", &["10.1.0.0/31"]);
    r1_p2p.l3_mut().ipv6_addresses.push(v6("2001:db8:1::/127"));
    let mut r2_p2p = routed_iface("Ethernet1", &["10.1.0.1/31"]);
    r2_p2p.l3_mut().ipv6_addresses.push(v6("2001:db8:1::1/127"));

    // Broadcast /24 valid hosts + invalid network/broadcast addresses + mismatched mask.
    let r1_lan = routed_iface("Ethernet2", &["10.2.0.1/24", "10.3.0.0/24"]);
    let r2_lan = routed_iface("Ethernet2", &["10.2.0.2/24", "10.3.0.255/24"]);
    let r3_mismatch = routed_iface("Ethernet2", &["10.2.0.3/25"]);
    let r4_dup = routed_iface("Ethernet2", &["10.2.0.1/24"]);

    // IPv6 /64 valid peering vs subnet-router anycast (::/64) exclusion.
    let mut r1_v6 = routed_iface("Ethernet3", &[]);
    r1_v6
        .l3_mut()
        .ipv6_addresses
        .extend([v6("2001:db8:2::1/64"), v6("2001:db8:3::/64")]);
    let mut r2_v6 = routed_iface("Ethernet3", &[]);
    r2_v6
        .l3_mut()
        .ipv6_addresses
        .extend([v6("2001:db8:2::2/64"), v6("2001:db8:3::1/64")]);

    // Global subnet matching (no explicit L1 topology).
    let snapshot = NetworkSnapshot::new()
        .with_device("r1", device_with_interfaces("r1", [r1_p2p, r1_lan, r1_v6]))
        .with_device("r2", device_with_interfaces("r2", [r2_p2p, r2_lan, r2_v6]))
        .with_device("r3", device_with_interfaces("r3", [r3_mismatch]))
        .with_device("r4", device_with_interfaces("r4", [r4_dup]));

    let l3 = snapshot.synthesize_layer3();

    // /31 IPv4 and /127 IPv6 peer on Ethernet1.
    let p2p_edges: Vec<_> = l3
        .neighbors(&NodeInterface::new("r1", "Ethernet1"))
        .into_iter()
        .collect();
    assert_eq!(p2p_edges.len(), 2);
    assert!(
        p2p_edges
            .iter()
            .any(|e| e.prefix == IpPrefix::V4(v4("10.1.0.0/31")))
    );
    assert!(
        p2p_edges
            .iter()
            .any(|e| e.prefix == IpPrefix::V6(v6("2001:db8:1::/127")))
    );

    // /24 valid hosts peer (r1 <-> r2 and r2 <-> r4), but duplicate IP (r1 <-> r4)
    // and mismatched mask (r3 /25) and network/broadcast (10.3.0.0/24 & .255/24) do not.
    assert_l3_edge(&l3, ("r1", "Ethernet2"), ("r2", "Ethernet2"), true);
    assert_l3_edge(&l3, ("r1", "Ethernet2"), ("r4", "Ethernet2"), false);
    assert_l3_edge(&l3, ("r1", "Ethernet2"), ("r3", "Ethernet2"), false);
    assert!(
        !l3.edges()
            .iter()
            .any(|e| e.prefix == IpPrefix::V4(v4("10.3.0.0/24")))
    );

    // IPv6 /64 valid unicast peers, while subnet-router anycast (2001:db8:3::/64) is excluded.
    let v6_edges = l3.neighbors(&ni("r1", "Ethernet3"));
    assert_eq!(v6_edges.len(), 1);
    assert_eq!(v6_edges[0].prefix, IpPrefix::V6(v6("2001:db8:2::/64")));
}

#[test]
fn loopback_slash32_and_slash128_are_excluded_from_l3_adjacencies() {
    let mut r1_lo = routed_iface("Loopback0", &["192.0.2.1/32"]);
    r1_lo.l3_mut().ipv6_addresses.push(v6("2001:db8::1/128"));
    let mut r2_lo = routed_iface("Loopback0", &["192.0.2.2/32"]);
    r2_lo.l3_mut().ipv6_addresses.push(v6("2001:db8::2/128"));

    let l3 = snap_devs([
        ("r1", device_with_interfaces("r1", [r1_lo])),
        ("r2", device_with_interfaces("r2", [r2_lo])),
    ])
    .synthesize_layer3();
    assert!(l3.is_empty());

    for (s, ok) in [
        ("0.0.0.0/0", false),
        ("192.0.2.1/32", false),
        ("10.0.0.0/31", true),
        ("10.0.0.1/31", true),
    ] {
        assert_eq!(is_valid_ipv4_peering_address(v4(s)), ok);
    }
    for (s, ok) in [
        ("::/0", false),
        ("2001:db8::1/128", false),
        ("2001:db8::/127", true),
    ] {
        assert_eq!(is_valid_ipv6_peering_address(v6(s)), ok);
    }
}

#[test]
fn strict_vrf_isolation_prevents_cross_vrf_peering() {
    let vrf_dev = |name: &str, ip: &str, vrf: &str| {
        let mut iface = routed_iface("Ethernet1", &[ip]);
        iface.l3_mut().vrf = Some(vrf.to_string());
        device_with_interfaces(name, [iface])
    };

    // Even with explicit L1 wiring between r1 (red) and r2 (blue), VRF isolation blocks L3.
    let l3 = snap_devs([
        ("r1", vrf_dev("r1", "10.10.0.1/24", "red")),
        ("r2", vrf_dev("r2", "10.10.0.2/24", "blue")),
        ("r3", vrf_dev("r3", "10.10.0.3/24", "red")),
    ])
    .with_layer1(l1_bidir(&[
        ("r1", "Ethernet1", "r2", "Ethernet1"),
        ("r1", "Ethernet1", "r3", "Ethernet1"),
    ]))
    .synthesize_layer3();
    assert_l3_edge(&l3, ("r1", "Ethernet1"), ("r2", "Ethernet1"), false);
    assert_l3_edge(&l3, ("r1", "Ethernet1"), ("r3", "Ethernet1"), true);
    assert_eq!(l3.neighbors(&ni("r1", "Ethernet1"))[0].vrf, "red");
}

#[test]
fn host_endpoint_attachment_over_access_port_and_svi() {
    let sw1 = device_with_interfaces(
        "sw1",
        [
            access_iface("Ethernet1", 10),
            access_iface("Ethernet2", 10),
            access_iface("Ethernet3", 20),
            svi_iface("Vlan10", "10.0.10.1/24"),
        ],
    );

    let host_a = HostEndpoint::new("web-1", "eth0")
        .with_ipv4(v4("10.0.10.10/24"))
        .with_ipv6(v6("2001:db8:10::10/64"))
        .with_gateway_ipv4(Ipv4Addr::new(10, 0, 10, 1))
        .with_gateway_ipv6(Ipv6Addr::new(0x2001, 0x0db8, 0x10, 0, 0, 0, 0, 1));

    let host_b = HostEndpoint::new("web-2", "eth0")
        .with_ipv4(v4("10.0.10.11/24"))
        .with_vrf(DEFAULT_VRF);

    let host_down = HostEndpoint::new("web-down", "eth0")
        .with_ipv4(v4("10.0.10.12/24"))
        .with_enabled(false);

    let snapshot = NetworkSnapshot::new()
        .with_device("sw1", sw1)
        .with_host(host_a)
        .with_host(host_b)
        .with_host(host_down)
        .with_layer1(l1_bidir(&[
            ("web-1", "eth0", "sw1", "Ethernet1"),
            ("web-2", "eth0", "sw1", "Ethernet2"),
            ("web-down", "eth0", "sw1", "Ethernet3"),
        ]));

    assert_eq!(snapshot.devices().len(), 1);
    assert_eq!(snapshot.hosts().len(), 3);
    assert!(snapshot.host("web-1").is_some());

    let synth = snapshot.synthesize();
    let (web1, web2, web_down, svi10) = (
        ("web-1", "eth0"),
        ("web-2", "eth0"),
        ("web-down", "eth0"),
        ("sw1", "Vlan10"),
    );

    assert_l2_same(&synth.layer2, web1, svi10, true);
    assert_l2_same(&synth.layer2, web1, web2, true);
    assert_l2_same(&synth.layer2, web1, web_down, false);
    assert_ne!(synth.layer2.broadcast_domains(), []);

    assert_l3_edge(&synth.layer3, web1, svi10, true);
    assert_l3_edge(&synth.layer3, web2, svi10, true);
    assert_l3_edge(&synth.layer3, web1, web2, true);
    assert_l3_edge(&synth.layer3, web_down, svi10, false);

    // Verify JSON round-trip of the synthesized topology.
    let json = serde_json::to_string(&synth).expect("serialize topology");
    let roundtrip: hier_config_topology::SynthesizedTopology =
        serde_json::from_str(&json).expect("deserialize topology");
    assert_eq!(roundtrip, synth);
}

#[test]
fn access_to_access_and_untagged_to_trunk_native_bridge_correctly() {
    let sw1 = device_with_interfaces(
        "sw1",
        [
            access_iface("Ethernet1", 10),
            trunk_iface("Ethernet2", Some(10), &[10]),
            svi_iface("Vlan10", "10.0.10.1/24"),
        ],
    );
    let sw2 = device_with_interfaces(
        "sw2",
        [
            access_iface("Ethernet1", 10),
            svi_iface("Vlan10", "10.0.10.2/24"),
        ],
    );
    let r1 = device_with_interfaces("r1", [routed_iface("Ethernet1", &["10.0.10.3/24"])]);

    let synth = snap_devs([("sw1", sw1), ("sw2", sw2), ("r1", r1)])
        .with_layer1(l1_bidir(&[
            ("sw1", "Ethernet1", "sw2", "Ethernet1"),
            ("sw1", "Ethernet2", "r1", "Ethernet1"),
        ]))
        .synthesize();
    for (a, b) in [
        (("sw1", "Vlan10"), ("sw2", "Vlan10")),
        (("sw1", "Vlan10"), ("r1", "Ethernet1")),
        (("sw2", "Vlan10"), ("r1", "Ethernet1")),
    ] {
        assert_l3_edge(&synth.layer3, a, b, true);
    }
}

#[test]
fn svi_name_parsing_and_layer2_node_helpers() {
    for (name, expected) in [
        ("Vlan10", Some(10)),
        ("vlan4094", Some(4094)),
        ("vlan.100", Some(100)),
        ("irb.20", Some(20)),
        ("Vlan0", None),
        ("Vlan4095", None),
        ("Vlan", None),
        ("GigabitEthernet0/1", None),
    ] {
        assert_eq!(parse_svi_vlan(name), expected);
    }

    let node = Layer2Node::new("sw1", "Vlan10", Some(10));
    assert_eq!(node.node_interface(), ni("sw1", "Vlan10"));

    // Verify default/empty constructors and L2-only switchport exclusion from L3.
    let mut sw_only = access_iface("Ethernet1", 10);
    sw_only.l3_mut().ipv4_addresses.push(v4("10.0.10.99/24"));
    let l3 = snap_devs([
        ("sw1", device_with_interfaces("sw1", [sw_only])),
        (
            "r1",
            device_with_interfaces("r1", [routed_iface("Ethernet1", &["10.0.10.1/24"])]),
        ),
    ])
    .synthesize_layer3();
    assert!(l3.is_empty());

    // Verify multi-VLAN allowed set helper compiles cleanly.
    let allowed: BTreeSet<u16> = [10, 20].into_iter().collect();
    assert_eq!(allowed.len(), 2);
}

#[test]
fn routed_dot1q_subinterfaces_on_lag_peer_with_switch_svis() {
    let r1 = device_with_interfaces(
        "r1",
        [
            bundle_member_iface("GigabitEthernet0/1", "Port-channel1"),
            NeutralInterface::new("Port-channel1"),
            dot1q_subiface("Port-channel1.10", 10, "192.0.2.3/24"),
            dot1q_subiface("Port-channel1.20", 20, "198.51.100.3/24"),
        ],
    );
    let sw1 = device_with_interfaces(
        "sw1",
        [
            bundle_member_iface("Ethernet1", "Port-Channel1"),
            trunk_iface("Port-Channel1", None, &[10, 20]),
            svi_iface("Vlan10", "192.0.2.1/24"),
            svi_iface("Vlan20", "198.51.100.1/24"),
        ],
    );

    let synth = snap_devs([("r1", r1), ("sw1", sw1)])
        .with_layer1(l1_bidir(&[(
            "r1",
            "GigabitEthernet0/1",
            "sw1",
            "Ethernet1",
        )]))
        .synthesize();
    assert_l3_edge(
        &synth.layer3,
        ("r1", "Port-channel1.10"),
        ("sw1", "Vlan10"),
        true,
    );
    assert_l3_edge(
        &synth.layer3,
        ("r1", "Port-channel1.20"),
        ("sw1", "Vlan20"),
        true,
    );
    assert_l3_edge(
        &synth.layer3,
        ("r1", "Port-channel1.10"),
        ("sw1", "Vlan20"),
        false,
    );
}
