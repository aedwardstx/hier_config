use hier_config_ir::{
    Ipv4Prefix, Ipv6Prefix, NeutralConfig, NeutralDeviceConfig, NeutralInterface, SwitchportMode,
    TunnelConfig,
};
use hier_config_topology::{
    BroadcastDomainBoundary, Layer1Topology, NetworkSnapshot, NodeInterface,
    is_l3_boundary_interface,
};
use std::collections::{BTreeMap, BTreeSet};

fn v4(s: &str) -> Ipv4Prefix {
    s.parse().expect("valid IPv4 prefix")
}

fn v6(s: &str) -> Ipv6Prefix {
    s.parse().expect("valid IPv6 prefix")
}

fn access_iface(name: &str, vlan: u16) -> NeutralInterface {
    let mut iface = NeutralInterface::new(name);
    iface.l2_mut().mode = Some(SwitchportMode::Access);
    iface.l2_mut().access_vlan = Some(vlan);
    iface
}

fn trunk_iface(name: &str, native: Option<u16>, allowed: &[u16]) -> NeutralInterface {
    let mut iface = NeutralInterface::new(name);
    iface.l2_mut().mode = Some(SwitchportMode::Trunk);
    iface.l2_mut().native_vlan = native;
    iface.l2_mut().allowed_vlans = allowed.iter().copied().collect();
    iface
}

fn svi_iface(name: &str, ipv4: &str) -> NeutralInterface {
    let mut iface = NeutralInterface::new(name);
    iface.l3_mut().ipv4_addresses.push(v4(ipv4));
    iface
}

fn routed_iface(name: &str, ipv4: &str) -> NeutralInterface {
    let mut iface = NeutralInterface::new(name);
    iface.l2_mut().mode = Some(SwitchportMode::Routed);
    iface.l3_mut().ipv4_addresses.push(v4(ipv4));
    iface
}

fn dot1q_subiface(name: &str, vlan: u16, ipv4: &str) -> NeutralInterface {
    let mut iface = NeutralInterface::new(name);
    iface.l2_mut().native_vlan = Some(vlan);
    iface.l3_mut().ipv4_addresses.push(v4(ipv4));
    iface
}

fn loopback_iface(name: &str, ipv4: &str) -> NeutralInterface {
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

fn build_multi_site_snapshot(site_count: u8, vlans: &[u16]) -> NetworkSnapshot {
    let mut snapshot = NetworkSnapshot::new();
    let mut l1 = Layer1Topology::new();
    let mut core_ifaces = vec![loopback_iface("Loopback0", "10.254.0.254/32")];

    for site_idx in 1..=site_count {
        let site = format!("site-{site_idx:03}");
        let sw1_name = format!("{site}-sw1");
        let sw2_name = format!("{site}-sw2");
        let gw_name = format!("{site}-gw");
        let core_wan_iface = format!("GigabitEthernet0/{site_idx}");

        core_ifaces.push(routed_iface(
            &core_wan_iface,
            &format!("10.255.{site_idx}.1/30"),
        ));

        let sw1 = device_with_interfaces(
            &sw1_name,
            [
                trunk_iface("GigabitEthernet1/0/1", None, vlans),
                trunk_iface("GigabitEthernet1/0/2", None, vlans),
                access_iface("GigabitEthernet1/0/10", 10),
                access_iface("GigabitEthernet1/0/20", 20),
                access_iface("GigabitEthernet1/0/30", 30),
            ],
        );
        let sw2 = device_with_interfaces(
            &sw2_name,
            [
                trunk_iface("GigabitEthernet1/0/1", None, vlans),
                access_iface("GigabitEthernet1/0/10", 10),
                access_iface("GigabitEthernet1/0/20", 20),
                access_iface("GigabitEthernet1/0/30", 30),
            ],
        );
        let gw = device_with_interfaces(
            &gw_name,
            [
                trunk_iface("GigabitEthernet1/0/1", None, vlans),
                svi_iface("Vlan10", "10.10.0.1/24"),
                svi_iface("Vlan20", "10.20.0.1/24"),
                svi_iface("Vlan30", "10.30.0.1/24"),
                routed_iface("GigabitEthernet0/0", &format!("10.255.{site_idx}.2/30")),
                loopback_iface("Loopback0", &format!("10.254.0.{site_idx}/32")),
            ],
        );

        snapshot = snapshot
            .with_device(&sw1_name, sw1)
            .with_device(&sw2_name, sw2)
            .with_device(&gw_name, gw);

        l1.add_bidirectional_edge(
            NodeInterface::new(&sw2_name, "GigabitEthernet1/0/1"),
            NodeInterface::new(&sw1_name, "GigabitEthernet1/0/2"),
        );
        l1.add_bidirectional_edge(
            NodeInterface::new(&sw1_name, "GigabitEthernet1/0/1"),
            NodeInterface::new(&gw_name, "GigabitEthernet1/0/1"),
        );
        l1.add_bidirectional_edge(
            NodeInterface::new(&gw_name, "GigabitEthernet0/0"),
            NodeInterface::new("core-01", &core_wan_iface),
        );
    }

    snapshot
        .with_device("core-01", device_with_interfaces("core-01", core_ifaces))
        .with_layer1(l1)
}

fn index_site_vlan_boundaries<'a>(
    vlan_boundaries: &'a [&'a BroadcastDomainBoundary],
) -> BTreeMap<(String, u16), &'a BroadcastDomainBoundary> {
    let mut by_site_vlan: BTreeMap<(String, u16), &'a BroadcastDomainBoundary> = BTreeMap::new();
    for &boundary in vlan_boundaries {
        let vlan = boundary.vlan.expect("VLAN boundary has vlan ID");
        let sites_in_domain: BTreeSet<String> = boundary
            .endpoints
            .iter()
            .map(|ep| {
                let mut parts = ep.node.split('-');
                let p0 = parts.next().expect("site prefix");
                let p1 = parts.next().expect("site number");
                format!("{p0}-{p1}")
            })
            .collect();
        assert_eq!(
            sites_in_domain.len(),
            1,
            "VLAN {vlan} domain {} leaked across sites: {sites_in_domain:?}",
            boundary.domain_id
        );
        let site = sites_in_domain.into_iter().next().expect("single site");
        let prev = by_site_vlan.insert((site, vlan), boundary);
        assert!(prev.is_none(), "duplicate domain for same site and VLAN");
    }
    by_site_vlan
}

fn assert_site_vlan_boundary(
    boundary: &BroadcastDomainBoundary,
    gw_name: &str,
    vlan: u16,
    vlans: &[u16],
    gw_wan: &NodeInterface,
    core_wan: &NodeInterface,
) {
    let expected_svi = NodeInterface::new(gw_name, format!("Vlan{vlan}"));
    assert_eq!(boundary.l3_gateways, BTreeSet::from([expected_svi]));
    assert!(boundary.routed_perimeter_interfaces.contains(gw_wan));
    for &other_vlan in vlans {
        assert!(
            !boundary
                .routed_perimeter_interfaces
                .contains(&NodeInterface::new(gw_name, format!("Vlan{other_vlan}")))
        );
    }
    assert!(!boundary.endpoints.contains(gw_wan));
    assert!(!boundary.endpoints.contains(core_wan));
}

#[test]
fn multi_site_25_branches_isolate_reused_vlans_and_report_l3_boundaries() {
    const SITE_COUNT: u8 = 25;
    const VLANS: [u16; 3] = [10, 20, 30];

    let snapshot = build_multi_site_snapshot(SITE_COUNT, &VLANS);
    let topo = snapshot.synthesize();
    let boundaries = topo.layer2.broadcast_domain_boundaries(&snapshot);
    assert_eq!(boundaries.len(), topo.layer2.broadcast_domains().len());

    let vlan_boundaries: Vec<&BroadcastDomainBoundary> =
        boundaries.iter().filter(|b| b.vlan.is_some()).collect();

    // 25 sites * 3 VLANs = 75 isolated VLAN broadcast domains; 25 routed WAN P2P links.
    assert_eq!(vlan_boundaries.len(), usize::from(SITE_COUNT) * VLANS.len());
    assert_eq!(
        boundaries.iter().filter(|b| b.vlan.is_none()).count(),
        usize::from(SITE_COUNT)
    );

    let by_site_vlan = index_site_vlan_boundaries(&vlan_boundaries);
    assert_eq!(by_site_vlan.len(), usize::from(SITE_COUNT) * VLANS.len());

    for site_idx in 1..=SITE_COUNT {
        let site = format!("site-{site_idx:03}");
        let gw_name = format!("{site}-gw");
        let gw_wan = NodeInterface::new(&gw_name, "GigabitEthernet0/0");
        let core_wan = NodeInterface::new("core-01", format!("GigabitEthernet0/{site_idx}"));

        assert!(topo.layer3.contains_endpoints(&gw_wan, &core_wan));
        assert!(topo.layer3.contains_endpoints(&core_wan, &gw_wan));

        for vlan in VLANS {
            let boundary = by_site_vlan
                .get(&(site.clone(), vlan))
                .expect("site/vlan domain exists");
            assert_site_vlan_boundary(boundary, &gw_name, vlan, &VLANS, &gw_wan, &core_wan);
        }

        if site_idx < SITE_COUNT {
            let next_gw = format!("site-{:03}-gw", site_idx + 1);
            let svi_a = NodeInterface::new(&gw_name, "Vlan10");
            let svi_b = NodeInterface::new(&next_gw, "Vlan10");
            assert!(!topo.layer2.in_same_broadcast_domain(&svi_a, &svi_b));
            assert!(!topo.layer3.contains_endpoints(&svi_a, &svi_b));
        }
    }
}

#[test]
fn routed_port_vs_switchport_on_same_device_does_not_merge_vlan_domains() {
    let sw_a = device_with_interfaces(
        "sw-01",
        [
            access_iface("GigabitEthernet1/0/1", 10),
            svi_iface("Vlan10", "10.10.0.1/24"),
            routed_iface("GigabitEthernet1/0/24", "10.255.0.1/30"),
        ],
    );
    let sw_b = device_with_interfaces(
        "sw-02",
        [
            access_iface("GigabitEthernet1/0/1", 10),
            svi_iface("Vlan10", "10.10.0.2/24"),
            routed_iface("GigabitEthernet1/0/24", "10.255.0.2/30"),
        ],
    );

    let l1 = Layer1Topology::new().with_bidirectional_edge(
        NodeInterface::new("sw-01", "GigabitEthernet1/0/24"),
        NodeInterface::new("sw-02", "GigabitEthernet1/0/24"),
    );

    let snapshot = NetworkSnapshot::new()
        .with_device("sw-01", sw_a)
        .with_device("sw-02", sw_b)
        .with_layer1(l1);

    let topo = snapshot.synthesize();
    let svi_a = NodeInterface::new("sw-01", "Vlan10");
    let svi_b = NodeInterface::new("sw-02", "Vlan10");
    let routed_a = NodeInterface::new("sw-01", "GigabitEthernet1/0/24");
    let routed_b = NodeInterface::new("sw-02", "GigabitEthernet1/0/24");

    // Routed L3 link must NEVER merge the switches' VLAN 10 broadcast domains.
    assert!(!topo.layer2.in_same_broadcast_domain(&svi_a, &svi_b));
    assert!(!topo.layer3.contains_endpoints(&svi_a, &svi_b));

    // The routed L3 ports themselves DO form an L3 adjacency.
    assert!(topo.layer3.contains_endpoints(&routed_a, &routed_b));
    assert!(topo.layer3.contains_endpoints(&routed_b, &routed_a));

    let boundaries = topo.layer2.broadcast_domain_boundaries(&snapshot);
    let vlan10_domains: Vec<&BroadcastDomainBoundary> =
        boundaries.iter().filter(|b| b.vlan == Some(10)).collect();
    assert_eq!(vlan10_domains.len(), 2);

    let dom_a = vlan10_domains
        .iter()
        .find(|b| b.endpoints.contains(&svi_a))
        .expect("sw-01 VLAN 10 domain");
    assert_eq!(dom_a.l3_gateways, BTreeSet::from([svi_a]));
    assert_eq!(
        dom_a.routed_perimeter_interfaces,
        BTreeSet::from([routed_a])
    );

    let dom_b = vlan10_domains
        .iter()
        .find(|b| b.endpoints.contains(&svi_b))
        .expect("sw-02 VLAN 10 domain");
    assert_eq!(dom_b.l3_gateways, BTreeSet::from([svi_b]));
    assert_eq!(
        dom_b.routed_perimeter_interfaces,
        BTreeSet::from([routed_b])
    );
}

fn build_dot1q_subinterface_snapshot() -> NetworkSnapshot {
    let edge = device_with_interfaces(
        "edge-01",
        [
            NeutralInterface::new("GigabitEthernet0/0"),
            dot1q_subiface("Gi0/0.10", 10, "10.1.10.1/24"),
            dot1q_subiface("Gi0/0.20", 20, "10.1.20.1/24"),
            NeutralInterface::new("GigabitEthernet0/1"),
            dot1q_subiface("Gi0/1.10", 10, "10.2.10.1/24"),
            routed_iface("GigabitEthernet0/2", "10.255.0.1/30"),
        ],
    );
    let sw1 = device_with_interfaces(
        "site-001-sw1",
        [
            trunk_iface("GigabitEthernet1/0/1", None, &[10, 20]),
            access_iface("GigabitEthernet1/0/10", 10),
            svi_iface("Vlan10", "10.1.10.2/24"),
            svi_iface("Vlan20", "10.1.20.2/24"),
        ],
    );
    let sw2 = device_with_interfaces(
        "site-002-sw1",
        [
            trunk_iface("GigabitEthernet1/0/1", None, &[10]),
            access_iface("GigabitEthernet1/0/10", 10),
            svi_iface("Vlan10", "10.2.10.2/24"),
        ],
    );

    let l1 = Layer1Topology::new()
        .with_bidirectional_edge(
            NodeInterface::new("edge-01", "GigabitEthernet0/0"),
            NodeInterface::new("site-001-sw1", "GigabitEthernet1/0/1"),
        )
        .with_bidirectional_edge(
            NodeInterface::new("edge-01", "GigabitEthernet0/1"),
            NodeInterface::new("site-002-sw1", "GigabitEthernet1/0/1"),
        );

    NetworkSnapshot::new()
        .with_device("edge-01", edge)
        .with_device("site-001-sw1", sw1)
        .with_device("site-002-sw1", sw2)
        .with_layer1(l1)
}

fn assert_dot1q_site1_vlan10_boundary(site1_v10: &BroadcastDomainBoundary) {
    let sub10_a = NodeInterface::new("edge-01", "Gi0/0.10");
    let sub20_a = NodeInterface::new("edge-01", "Gi0/0.20");
    let sub10_b = NodeInterface::new("edge-01", "Gi0/1.10");
    let parent_a = NodeInterface::new("edge-01", "GigabitEthernet0/0");
    let wan = NodeInterface::new("edge-01", "GigabitEthernet0/2");
    let sw1_svi10 = NodeInterface::new("site-001-sw1", "Vlan10");

    assert_eq!(site1_v10.vlan, Some(10));
    assert_eq!(
        site1_v10.l3_gateways,
        BTreeSet::from([sub10_a.clone(), sw1_svi10])
    );
    assert!(!site1_v10.l3_gateways.contains(&parent_a));
    assert!(site1_v10.routed_perimeter_interfaces.contains(&wan));
    assert!(site1_v10.routed_perimeter_interfaces.contains(&sub20_a));
    assert!(site1_v10.routed_perimeter_interfaces.contains(&sub10_b));
    assert!(!site1_v10.routed_perimeter_interfaces.contains(&sub10_a));
    assert!(!site1_v10.routed_perimeter_interfaces.contains(&parent_a));
}

#[test]
fn routed_dot1q_subinterface_terminates_trunk_vlan_without_bridging_across_parents() {
    let snapshot = build_dot1q_subinterface_snapshot();
    let topo = snapshot.synthesize();

    let sub10_a = NodeInterface::new("edge-01", "Gi0/0.10");
    let sub20_a = NodeInterface::new("edge-01", "Gi0/0.20");
    let sub10_b = NodeInterface::new("edge-01", "Gi0/1.10");
    let sw1_svi10 = NodeInterface::new("site-001-sw1", "Vlan10");
    let sw1_svi20 = NodeInterface::new("site-001-sw1", "Vlan20");
    let sw2_svi10 = NodeInterface::new("site-002-sw1", "Vlan10");

    assert!(topo.layer2.in_same_broadcast_domain(&sub10_a, &sw1_svi10));
    assert!(topo.layer2.in_same_broadcast_domain(&sub10_b, &sw2_svi10));
    assert!(!topo.layer2.in_same_broadcast_domain(&sub10_a, &sub10_b));
    assert!(!topo.layer2.in_same_broadcast_domain(&sw1_svi10, &sw2_svi10));

    assert!(topo.layer3.contains_endpoints(&sub10_a, &sw1_svi10));
    assert!(topo.layer3.contains_endpoints(&sub20_a, &sw1_svi20));
    assert!(topo.layer3.contains_endpoints(&sub10_b, &sw2_svi10));
    assert!(!topo.layer3.contains_endpoints(&sub10_a, &sw2_svi10));
    assert!(!topo.layer3.contains_endpoints(&sub10_a, &sw1_svi20));

    let boundaries = topo.layer2.broadcast_domain_boundaries(&snapshot);
    let vlan_boundaries: Vec<&BroadcastDomainBoundary> =
        boundaries.iter().filter(|b| b.vlan.is_some()).collect();
    assert_eq!(vlan_boundaries.len(), 3);

    let site1_v10 = vlan_boundaries
        .iter()
        .find(|b| b.endpoints.contains(&sw1_svi10))
        .expect("site-001 VLAN 10 boundary");
    assert_dot1q_site1_vlan10_boundary(site1_v10);
}

#[test]
fn juniper_irb_svis_do_not_merge_across_routed_l3_link() {
    let rtr_a = device_with_interfaces(
        "site-001-rtr",
        [
            access_iface("ge-0/0/1", 10),
            svi_iface("irb.10", "10.10.0.1/24"),
            routed_iface("xe-0/0/0", "10.255.1.1/30"),
        ],
    );
    let rtr_b = device_with_interfaces(
        "site-002-rtr",
        [
            access_iface("ge-0/0/1", 10),
            svi_iface("irb.10", "10.10.0.2/24"),
            routed_iface("xe-0/0/0", "10.255.1.2/30"),
        ],
    );
    let l1 = Layer1Topology::new().with_bidirectional_edge(
        NodeInterface::new("site-001-rtr", "xe-0/0/0"),
        NodeInterface::new("site-002-rtr", "xe-0/0/0"),
    );
    let snapshot = NetworkSnapshot::new()
        .with_device("site-001-rtr", rtr_a)
        .with_device("site-002-rtr", rtr_b)
        .with_layer1(l1);

    let topo = snapshot.synthesize();
    let irb_a = NodeInterface::new("site-001-rtr", "irb.10");
    let irb_b = NodeInterface::new("site-002-rtr", "irb.10");

    assert!(!topo.layer2.in_same_broadcast_domain(&irb_a, &irb_b));
    assert!(!topo.layer3.contains_endpoints(&irb_a, &irb_b));

    let boundaries = topo.layer2.broadcast_domain_boundaries(&snapshot);
    assert_eq!(boundaries.iter().filter(|b| b.vlan == Some(10)).count(), 2);
}

#[test]
fn is_l3_boundary_interface_classifies_all_interface_types() {
    assert!(!is_l3_boundary_interface(&access_iface("Gi1/0/1", 10)));
    assert!(!is_l3_boundary_interface(&trunk_iface(
        "Gi1/0/2",
        None,
        &[10, 20]
    )));
    assert!(!is_l3_boundary_interface(&NeutralInterface::new("Gi0/0")));

    let mut unnumbered_routed = NeutralInterface::new("Gi0/1");
    unnumbered_routed.l2_mut().mode = Some(SwitchportMode::Routed);
    assert!(is_l3_boundary_interface(&unnumbered_routed));

    assert!(is_l3_boundary_interface(&routed_iface(
        "Gi0/2",
        "10.0.0.1/30"
    )));

    let mut ipv6_only = NeutralInterface::new("Gi0/3");
    ipv6_only.l3_mut().ipv6_addresses.push(v6("2001:db8::1/64"));
    assert!(is_l3_boundary_interface(&ipv6_only));

    assert!(is_l3_boundary_interface(&svi_iface(
        "Vlan10",
        "10.10.0.1/24"
    )));
    assert!(!is_l3_boundary_interface(&NeutralInterface::new("Vlan10")));
    assert!(is_l3_boundary_interface(&loopback_iface(
        "Loopback0",
        "10.254.0.1/32"
    )));
    assert!(is_l3_boundary_interface(&dot1q_subiface(
        "Gi0/0.10",
        10,
        "10.1.10.1/24"
    )));

    let mut shutdown_routed = routed_iface("Gi0/4", "10.0.0.5/30");
    shutdown_routed.enabled = Some(false);
    assert!(!is_l3_boundary_interface(&shutdown_routed));

    let mut lag_member = routed_iface("Gi0/5", "10.0.0.9/30");
    lag_member.set_bundle_id("Port-Channel1".to_string());
    assert!(!is_l3_boundary_interface(&lag_member));

    let mut tunnel = NeutralInterface::new("Tunnel0");
    tunnel.tunnel = Some(Box::new(TunnelConfig {
        source_ip: Some("10.254.0.1".parse().expect("valid IP")),
        destination_ip: Some("10.254.0.2".parse().expect("valid IP")),
        tunnel_key: None,
        ipsec_profile: None,
        pre_shared_key: None,
    }));
    assert!(is_l3_boundary_interface(&tunnel));
}
