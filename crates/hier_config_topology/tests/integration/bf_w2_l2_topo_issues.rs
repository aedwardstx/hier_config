//! Regression tests for Wave 2 Batfish L2, EVPN, Topology & Overlay issues:
//! - `#8606`: FHRP (HSRP/VRRP) group ID scoping per L2 broadcast domain & subnet
//! - `#9045`: Port-Channel member switchport mode and VLAN inheritance
//! - `#8569`: Consistent SVI operational up/down status for standard (1..=1005) and extended (1006..=4094) VLANs
//! - `#5867`: Explicit-VLAN-only L2 forwarding on Junos and Cisco `vtp mode transparent`
//! - `#2954`: Mark `IPsec`-backed tunnel interfaces operationally down when `IPsec` session fails
//! - `#4128`: Record interface parent-child dependencies even when parent is omitted
//! - `#1610`: Preserve configured ordering of DNS/NTP/AAA servers in device IR
//! - `#3543`: Fast coarse-grained reachability check for control-plane/tunnel convergence

use hier_config_core::Platform;
use hier_config_ir::VtpMode;
use hier_config_ir::{
    DEFAULT_VRF, FhrpProtocol, FirstHopRedundancyGroup, Ipv4Prefix, Ipv6Prefix, NeutralConfig,
    NeutralDeviceConfig, NeutralInterface, NeutralVlan, ResidualConfig, SecretValue,
    SwitchportMode, TunnelConfig,
};
use hier_config_topology::{
    InterfaceDependencyType, Layer1Edge, Layer1Topology, NetworkSnapshot, NodeInterface,
    failed_ipsec_tunnel_interfaces, is_ipsec_tunnel_operationally_up,
    is_underlay_ip_reachable_fast, resolve_fhrp_active_owners,
    synthesize_tunnel_edges_with_reachability,
};
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

fn device_with_platform(model: NeutralConfig, platform: Platform) -> NeutralDeviceConfig {
    let mut residual = ResidualConfig::empty();
    residual.source_platform = Some(platform);
    NeutralDeviceConfig::new(model, residual)
}

fn pfx4(s: &str) -> Ipv4Prefix {
    s.parse().expect("valid IPv4 prefix")
}

fn pfx6(s: &str) -> Ipv6Prefix {
    s.parse().expect("valid IPv6 prefix")
}

// ---------------------------------------------------------------------------
// #8606: Scope HSRP/VRRP group IDs per L2 broadcast domain & interface subnet
// ---------------------------------------------------------------------------

#[test]
fn bf_8606_fhrp_group_id_reused_on_separate_l2_domains_does_not_collide() {
    let vip6 = IpAddr::V6("fe80::1".parse::<Ipv6Addr>().expect("valid v6"));

    let mut r1 = NeutralConfig::default();
    let mut r1_e1 = NeutralInterface::new("Ethernet1");
    r1_e1.l3_mut().ipv6_addresses.push(pfx6("2001:db8:1::1/64"));
    r1_e1
        .protocols_mut()
        .fhrp_groups
        .push(FirstHopRedundancyGroup {
            protocol: FhrpProtocol::Vrrp,
            group_id: 1,
            virtual_ip: vip6,
            priority: 120,
            preempt: true,
            virtual_mac: None,
            auth: None,
        });
    let mut r1_e2 = NeutralInterface::new("Ethernet2");
    r1_e2.l3_mut().ipv6_addresses.push(pfx6("2001:db8:2::1/64"));
    r1_e2
        .protocols_mut()
        .fhrp_groups
        .push(FirstHopRedundancyGroup {
            protocol: FhrpProtocol::Vrrp,
            group_id: 1,
            virtual_ip: vip6,
            priority: 110,
            preempt: true,
            virtual_mac: None,
            auth: None,
        });
    r1.interfaces.insert(r1_e1.name.clone(), r1_e1);
    r1.interfaces.insert(r1_e2.name.clone(), r1_e2);

    let mut r2 = NeutralConfig::default();
    let mut r2_e1 = NeutralInterface::new("Ethernet1");
    r2_e1.l3_mut().ipv6_addresses.push(pfx6("2001:db8:1::2/64"));
    r2_e1
        .protocols_mut()
        .fhrp_groups
        .push(FirstHopRedundancyGroup {
            protocol: FhrpProtocol::Vrrp,
            group_id: 1,
            virtual_ip: vip6,
            priority: 100,
            preempt: true,
            virtual_mac: None,
            auth: None,
        });
    let mut r2_e2 = NeutralInterface::new("Ethernet2");
    r2_e2.l3_mut().ipv6_addresses.push(pfx6("2001:db8:2::2/64"));
    r2_e2
        .protocols_mut()
        .fhrp_groups
        .push(FirstHopRedundancyGroup {
            protocol: FhrpProtocol::Vrrp,
            group_id: 1,
            virtual_ip: vip6,
            priority: 150,
            preempt: true,
            virtual_mac: None,
            auth: None,
        });
    r2.interfaces.insert(r2_e1.name.clone(), r2_e1);
    r2.interfaces.insert(r2_e2.name.clone(), r2_e2);

    let l1 = Layer1Topology::from_edges([
        Layer1Edge::new(
            NodeInterface::new("r1", "Ethernet1"),
            NodeInterface::new("r2", "Ethernet1"),
        ),
        Layer1Edge::new(
            NodeInterface::new("r1", "Ethernet2"),
            NodeInterface::new("r2", "Ethernet2"),
        ),
    ]);

    let snap = NetworkSnapshot::new()
        .with_device("r1", NeutralDeviceConfig::from_model(r1))
        .with_device("r2", NeutralDeviceConfig::from_model(r2))
        .with_layer1(l1);
    let topo = snap.synthesize();
    let active = resolve_fhrp_active_owners(&snap, &topo.layer2);

    assert_eq!(
        active.len(),
        2,
        "two separate L2 domains must elect independently"
    );
    assert!(active.iter().any(|a| {
        a.active_node == "r1"
            && a.active_interface == "Ethernet1"
            && a.standby_endpoints == vec![NodeInterface::new("r2", "Ethernet1")]
    }));
    assert!(active.iter().any(|a| {
        a.active_node == "r2"
            && a.active_interface == "Ethernet2"
            && a.standby_endpoints == vec![NodeInterface::new("r1", "Ethernet2")]
    }));
}

#[test]
fn bf_8606_fhrp_group_id_reused_on_separate_subnets_without_l1_does_not_collide() {
    let vip6 = IpAddr::V6("fe80::1".parse::<Ipv6Addr>().expect("valid v6"));

    let mut r1 = NeutralConfig::default();
    let mut e1 = NeutralInterface::new("Ethernet1");
    e1.l3_mut().ipv6_addresses.push(pfx6("2001:db8:10::1/64"));
    e1.protocols_mut()
        .fhrp_groups
        .push(FirstHopRedundancyGroup {
            protocol: FhrpProtocol::Hsrp,
            group_id: 10,
            virtual_ip: vip6,
            priority: 120,
            preempt: true,
            virtual_mac: None,
            auth: None,
        });
    let mut e2 = NeutralInterface::new("Ethernet2");
    e2.l3_mut().ipv6_addresses.push(pfx6("2001:db8:20::1/64"));
    e2.protocols_mut()
        .fhrp_groups
        .push(FirstHopRedundancyGroup {
            protocol: FhrpProtocol::Hsrp,
            group_id: 10,
            virtual_ip: vip6,
            priority: 100,
            preempt: true,
            virtual_mac: None,
            auth: None,
        });
    r1.interfaces.insert(e1.name.clone(), e1);
    r1.interfaces.insert(e2.name.clone(), e2);

    let snap = NetworkSnapshot::new().with_device("r1", NeutralDeviceConfig::from_model(r1));
    let topo = snap.synthesize();
    let active = resolve_fhrp_active_owners(&snap, &topo.layer2);

    assert_eq!(
        active.len(),
        2,
        "separate subnets must not collide into one HSRP election"
    );
    assert!(active.iter().all(|a| a.standby_endpoints.is_empty()));
}

// ---------------------------------------------------------------------------
// #9045: Port-Channel member interfaces inherit switchport mode & VLANs
// ---------------------------------------------------------------------------

#[test]
fn bf_9045_port_channel_members_inherit_trunk_and_access_switchport_settings() {
    let mut sw = NeutralConfig::default();

    let mut po1 = NeutralInterface::new("Port-Channel1");
    po1.l2_mut().mode = Some(SwitchportMode::Trunk);
    po1.l2_mut().native_vlan = Some(10);
    po1.l2_mut().allowed_vlans = hier_config_ir::VlanSet::from([10, 20, 30]);
    sw.interfaces.insert(po1.name.clone(), po1);

    let mut eth1 = NeutralInterface::new("Ethernet1");
    eth1.set_bundle_id("Port-Channel1".to_string());
    sw.interfaces.insert(eth1.name.clone(), eth1);

    let mut po2 = NeutralInterface::new("Port-Channel2");
    po2.l2_mut().mode = Some(SwitchportMode::Access);
    po2.l2_mut().access_vlan = Some(40);
    sw.interfaces.insert(po2.name.clone(), po2);

    let mut eth2 = NeutralInterface::new("Ethernet2");
    eth2.set_bundle_id("Port-Channel2".to_string());
    sw.interfaces.insert(eth2.name.clone(), eth2);

    let snap = NetworkSnapshot::new().with_device("sw1", NeutralDeviceConfig::from_model(sw));

    let eff1 = snap
        .effective_switchport_settings(&NodeInterface::new("sw1", "Ethernet1"))
        .expect("Ethernet1 settings");
    assert_eq!(eff1.switchport_mode, Some(SwitchportMode::Trunk));
    assert_eq!(eff1.native_vlan, Some(10));
    assert_eq!(eff1.allowed_vlans, BTreeSet::from([10, 20, 30]));
    assert_eq!(eff1.inherited_from.as_deref(), Some("Port-Channel1"));

    let eff2 = snap
        .effective_switchport_settings(&NodeInterface::new("sw1", "Ethernet2"))
        .expect("Ethernet2 settings");
    assert_eq!(eff2.switchport_mode, Some(SwitchportMode::Access));
    assert_eq!(eff2.access_vlan, Some(40));
    assert_eq!(eff2.inherited_from.as_deref(), Some("Port-Channel2"));
}

// ---------------------------------------------------------------------------
// #8569: Consistent SVI operational up/down status for 1..=1005 & 1006..=4094
// ---------------------------------------------------------------------------

#[test]
fn bf_8569_svi_operational_status_consistent_for_standard_and_extended_vlans() {
    let mut sw = NeutralConfig::default();
    for vid in [10u16, 1005, 1006, 2500, 4094] {
        sw.switching_mut().vlans.insert(vid, NeutralVlan::new(vid));
        let mut svi = NeutralInterface::new(format!("Vlan{vid}"));
        svi.l2_mut().mode = Some(SwitchportMode::Routed);
        svi.l3_mut()
            .ipv4_addresses
            .push(pfx4(&format!("10.{}.{}.1/24", vid / 256, vid % 256)));
        sw.interfaces.insert(svi.name.clone(), svi);
    }
    // Mark extended VLAN 2500 inactive.
    sw.switching_mut()
        .vlans
        .get_mut(&2500)
        .expect("vlan 2500")
        .active = Some(false);

    // Trunk carrying standard (10, 1005) and extended (1006, 2500), but NOT 4094.
    let mut trunk = NeutralInterface::new("Ethernet1");
    trunk.l2_mut().mode = Some(SwitchportMode::Trunk);
    trunk.l2_mut().allowed_vlans = hier_config_ir::VlanSet::from([10, 1005, 1006, 2500]);
    sw.interfaces.insert(trunk.name.clone(), trunk);

    let snap = NetworkSnapshot::new().with_device("sw1", NeutralDeviceConfig::from_model(sw));
    let topo = snap.synthesize();

    assert!(snap.is_svi_operationally_up(Some(&topo.layer2), &NodeInterface::new("sw1", "Vlan10")));
    assert!(
        snap.is_svi_operationally_up(Some(&topo.layer2), &NodeInterface::new("sw1", "Vlan1005"))
    );
    assert!(
        snap.is_svi_operationally_up(Some(&topo.layer2), &NodeInterface::new("sw1", "Vlan1006"))
    );
    assert!(
        !snap.is_svi_operationally_up(Some(&topo.layer2), &NodeInterface::new("sw1", "Vlan2500")),
        "inactive extended VLAN SVI must be operationally down"
    );
    assert!(
        !snap.is_svi_operationally_up(Some(&topo.layer2), &NodeInterface::new("sw1", "Vlan4094")),
        "extended VLAN SVI with no active switchport must be operationally down"
    );
}

// ---------------------------------------------------------------------------
// #5867: Restrict L2 forwarding on Junos & Cisco `vtp mode transparent`
// ---------------------------------------------------------------------------

#[test]
fn bf_5867_junos_and_cisco_vtp_transparent_only_forward_defined_vlans() {
    // Junos switch with only VLAN 10 explicitly defined; trunk allows 10 and 20.
    let mut junos_sw = NeutralConfig::default();
    junos_sw
        .switching_mut()
        .vlans
        .insert(10, NeutralVlan::new(10));
    let mut j_trunk = NeutralInterface::new("ge-0/0/0");
    j_trunk.l2_mut().mode = Some(SwitchportMode::Trunk);
    j_trunk.l2_mut().allowed_vlans = hier_config_ir::VlanSet::from([10, 20]);
    junos_sw.interfaces.insert(j_trunk.name.clone(), j_trunk);
    let mut j_svi10 = NeutralInterface::new("irb.10");
    j_svi10.l2_mut().mode = Some(SwitchportMode::Routed);
    junos_sw.interfaces.insert(j_svi10.name.clone(), j_svi10);
    let mut j_svi20 = NeutralInterface::new("irb.20");
    j_svi20.l2_mut().mode = Some(SwitchportMode::Routed);
    junos_sw.interfaces.insert(j_svi20.name.clone(), j_svi20);

    // Cisco IOS switch with `vtp mode transparent` and only VLAN 10 explicitly defined.
    let mut cisco_sw = NeutralConfig::default();
    cisco_sw
        .switching_mut()
        .vlans
        .insert(10, NeutralVlan::new(10));
    let mut c_trunk = NeutralInterface::new("GigabitEthernet0/1");
    c_trunk.l2_mut().mode = Some(SwitchportMode::Trunk);
    c_trunk.l2_mut().allowed_vlans = hier_config_ir::VlanSet::from([10, 20]);
    cisco_sw.interfaces.insert(c_trunk.name.clone(), c_trunk);
    let mut c_svi10 = NeutralInterface::new("Vlan10");
    c_svi10.l2_mut().mode = Some(SwitchportMode::Routed);
    cisco_sw.interfaces.insert(c_svi10.name.clone(), c_svi10);
    let mut c_svi20 = NeutralInterface::new("Vlan20");
    c_svi20.l2_mut().mode = Some(SwitchportMode::Routed);
    cisco_sw.interfaces.insert(c_svi20.name.clone(), c_svi20);

    let l1 = Layer1Topology::from_edges([Layer1Edge::new(
        NodeInterface::new("junos1", "ge-0/0/0"),
        NodeInterface::new("cisco1", "GigabitEthernet0/1"),
    )]);

    let mut cisco_dev = device_with_platform(cisco_sw, Platform::CiscoIos);
    cisco_dev
        .vendor_ext_mut(Platform::CiscoIos)
        .data_mut()
        .vtp_mode = Some(VtpMode::Transparent);
    let snap = NetworkSnapshot::new()
        .with_device(
            "junos1",
            device_with_platform(junos_sw, Platform::JuniperJunos),
        )
        .with_device("cisco1", cisco_dev)
        .with_layer1(l1);

    assert!(snap.is_vlan_active("junos1", 10));
    assert!(!snap.is_vlan_active("junos1", 20));
    assert!(snap.is_vlan_active("cisco1", 10));
    assert!(!snap.is_vlan_active("cisco1", 20));

    let topo = snap.synthesize();
    assert!(topo.layer2.in_same_broadcast_domain(
        &NodeInterface::new("junos1", "irb.10"),
        &NodeInterface::new("cisco1", "Vlan10"),
    ));
    assert!(!topo.layer2.in_same_broadcast_domain(
        &NodeInterface::new("junos1", "irb.20"),
        &NodeInterface::new("cisco1", "Vlan20"),
    ));
}

// ---------------------------------------------------------------------------
// #2954: Mark IPsec-backed tunnel interfaces down when IPsec fails to establish
// ---------------------------------------------------------------------------

#[test]
fn bf_2954_ipsec_tunnel_marked_down_when_session_fails_to_establish() {
    let mut r1 = NeutralConfig::default();
    let mut r1_lo = NeutralInterface::new("Loopback0");
    r1_lo.l3_mut().ipv4_addresses.push(pfx4("192.0.2.1/32"));
    r1.interfaces.insert(r1_lo.name.clone(), r1_lo);

    let mut r1_tun_ok = NeutralInterface::new("Tunnel0");
    r1_tun_ok
        .l3_mut()
        .ipv4_addresses
        .push(pfx4("10.255.0.1/30"));
    r1_tun_ok.tunnel = Some(Box::new(TunnelConfig {
        source_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
        destination_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2))),
        tunnel_key: None,
        ipsec_profile: Some("PROF-OK".to_string()),
        pre_shared_key: Some(SecretValue::new("shared-key")),
    }));
    r1.interfaces.insert(r1_tun_ok.name.clone(), r1_tun_ok);

    let mut r1_tun_bad = NeutralInterface::new("Tunnel1");
    r1_tun_bad
        .l3_mut()
        .ipv4_addresses
        .push(pfx4("10.255.1.1/30"));
    r1_tun_bad.tunnel = Some(Box::new(TunnelConfig {
        source_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
        destination_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 99))),
        tunnel_key: None,
        ipsec_profile: Some("PROF-BAD".to_string()),
        pre_shared_key: Some(SecretValue::new("wrong-key")),
    }));
    r1.interfaces.insert(r1_tun_bad.name.clone(), r1_tun_bad);

    let mut r2 = NeutralConfig::default();
    let mut r2_lo = NeutralInterface::new("Loopback0");
    r2_lo.l3_mut().ipv4_addresses.push(pfx4("192.0.2.2/32"));
    r2.interfaces.insert(r2_lo.name.clone(), r2_lo);

    let mut r2_tun_ok = NeutralInterface::new("Tunnel0");
    r2_tun_ok
        .l3_mut()
        .ipv4_addresses
        .push(pfx4("10.255.0.2/30"));
    r2_tun_ok.tunnel = Some(Box::new(TunnelConfig {
        source_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2))),
        destination_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
        tunnel_key: None,
        ipsec_profile: Some("PROF-OK".to_string()),
        pre_shared_key: Some(SecretValue::new("shared-key")),
    }));
    r2.interfaces.insert(r2_tun_ok.name.clone(), r2_tun_ok);

    let snap = NetworkSnapshot::new()
        .with_device("r1", NeutralDeviceConfig::from_model(r1))
        .with_device("r2", NeutralDeviceConfig::from_model(r2));
    let topo = snap.synthesize();

    let tun0 = NodeInterface::new("r1", "Tunnel0");
    let tun1 = NodeInterface::new("r1", "Tunnel1");

    assert!(is_ipsec_tunnel_operationally_up(
        &snap,
        &topo.tunnel_edges,
        &tun0
    ));
    assert!(!is_ipsec_tunnel_operationally_up(
        &snap,
        &topo.tunnel_edges,
        &tun1
    ));
    assert_eq!(
        failed_ipsec_tunnel_interfaces(&snap, &topo.tunnel_edges),
        BTreeSet::from([tun1.clone()])
    );
    assert!(topo.down_ipsec_tunnels.contains(&tun1));
    assert!(!topo.down_ipsec_tunnels.contains(&tun0));

    // Established Tunnel0 owns 10.255.0.1; failed Tunnel1 does NOT own 10.255.1.1.
    assert!(
        topo.ip_owners
            .owners_of(DEFAULT_VRF, IpAddr::V4(Ipv4Addr::new(10, 255, 0, 1)))
            .is_some()
    );
    assert!(
        topo.ip_owners
            .owners_of(DEFAULT_VRF, IpAddr::V4(Ipv4Addr::new(10, 255, 1, 1)))
            .is_none()
    );
}

// ---------------------------------------------------------------------------
// #4128: Record interface parent-child dependencies even when parent is omitted
// ---------------------------------------------------------------------------

#[test]
fn bf_4128_omitted_parent_interface_dependencies_and_l2_binding() {
    // r1 defines `Port-Channel1.1` (VLAN 10) and member `Ethernet1` (`bundle_id = Port-Channel1`),
    // while omitting `interface Port-Channel1` entirely.
    let mut r1 = NeutralConfig::default();
    let mut po1_sub = NeutralInterface::new("Port-Channel1.1");
    po1_sub.l2_mut().native_vlan = Some(10);
    po1_sub.l3_mut().ipv4_addresses.push(pfx4("10.10.0.1/24"));
    r1.interfaces.insert(po1_sub.name.clone(), po1_sub);

    let mut r1_eth1 = NeutralInterface::new("Ethernet1");
    r1_eth1.set_bundle_id("Port-Channel1".to_string());
    r1.interfaces.insert(r1_eth1.name.clone(), r1_eth1);

    // r2 has explicit `Port-Channel1` + `Port-Channel1.1` (VLAN 10).
    let mut r2 = NeutralConfig::default();
    let r2_po1 = NeutralInterface::new("Port-Channel1");
    let mut r2_sub = NeutralInterface::new("Port-Channel1.1");
    r2_sub.l2_mut().native_vlan = Some(10);
    r2_sub.l3_mut().ipv4_addresses.push(pfx4("10.10.0.2/24"));
    r2.interfaces.insert(r2_po1.name.clone(), r2_po1);
    r2.interfaces.insert(r2_sub.name.clone(), r2_sub);

    let l1 = Layer1Topology::from_edges([Layer1Edge::new(
        NodeInterface::new("r1", "Port-Channel1"),
        NodeInterface::new("r2", "Port-Channel1"),
    )]);

    let snap = NetworkSnapshot::new()
        .with_device("r1", NeutralDeviceConfig::from_model(r1))
        .with_device("r2", NeutralDeviceConfig::from_model(r2))
        .with_layer1(l1);

    let deps = snap.interface_dependencies("r1");
    assert!(deps.iter().any(|d| {
        d.dependent == "Port-Channel1.1"
            && d.target == "Port-Channel1"
            && d.kind == InterfaceDependencyType::Bind
            && d.inferred_parent
    }));
    assert!(deps.iter().any(|d| {
        d.dependent == "Port-Channel1"
            && d.target == "Ethernet1"
            && d.kind == InterfaceDependencyType::Aggregate
            && d.inferred_parent
    }));

    let topo = snap.synthesize();
    assert!(topo.layer2.in_same_broadcast_domain(
        &NodeInterface::new("r1", "Port-Channel1.1"),
        &NodeInterface::new("r2", "Port-Channel1.1"),
    ));
    assert!(topo.layer3.contains_endpoints(
        &NodeInterface::new("r1", "Port-Channel1.1"),
        &NodeInterface::new("r2", "Port-Channel1.1"),
    ));
}

// ---------------------------------------------------------------------------
// #1610: Preserve configured ordering of DNS/NTP/AAA servers in device IR
// ---------------------------------------------------------------------------

#[test]
fn bf_1610_preserve_configured_order_of_dns_ntp_aaa_servers() {
    let mut cfg = NeutralConfig::default();
    let mgmt = cfg.management_mut();
    for addr in ["9.9.9.9", "1.1.1.1", "8.8.8.8"] {
        mgmt.time_and_naming
            .dns_servers
            .push(hier_config_ir::DnsServerEntry {
                address: addr.to_string(),
                vrf: None,
                source_iface: None,
            });
    }
    for addr in [
        "time3.example.net",
        "time1.example.net",
        "time2.example.net",
    ] {
        mgmt.time_and_naming
            .ntp_servers
            .push(hier_config_ir::NtpServerEntry {
                address: addr.to_string(),
                vrf: None,
                source_iface: None,
                prefer: false,
                key_id: None,
            });
    }
    mgmt.aaa.server_groups.insert(
        "CORP".to_string(),
        hier_config_ir::AaaServerGroup {
            name: "CORP".to_string(),
            protocol: hier_config_ir::AaaGroupProtocol::TacacsPlus,
            vrf: None,
            source_iface: None,
            servers: vec![
                hier_config_ir::AaaGroupMember {
                    host: "10.0.0.30".to_string(),
                    port: None,
                    key: None,
                    timeout_secs: None,
                    ..hier_config_ir::AaaGroupMember::default()
                },
                hier_config_ir::AaaGroupMember {
                    host: "10.0.0.10".to_string(),
                    port: None,
                    key: None,
                    timeout_secs: None,
                    ..hier_config_ir::AaaGroupMember::default()
                },
                hier_config_ir::AaaGroupMember {
                    host: "10.0.0.20".to_string(),
                    port: None,
                    key: None,
                    timeout_secs: None,
                    ..hier_config_ir::AaaGroupMember::default()
                },
            ],
        },
    );

    let json = cfg.to_json(false).expect("serialize NeutralConfig");
    let decoded: NeutralConfig = serde_json::from_str(&json).expect("deserialize NeutralConfig");
    let dmgmt = decoded.management.as_deref().expect("management");

    let dns: Vec<&str> = dmgmt
        .time_and_naming
        .dns_servers
        .iter()
        .map(|s| s.address.as_str())
        .collect();
    assert_eq!(dns, vec!["9.9.9.9", "1.1.1.1", "8.8.8.8"]);
    let ntp: Vec<&str> = dmgmt
        .time_and_naming
        .ntp_servers
        .iter()
        .map(|s| s.address.as_str())
        .collect();
    assert_eq!(
        ntp,
        vec![
            "time3.example.net",
            "time1.example.net",
            "time2.example.net"
        ]
    );
    let aaa_addrs: Vec<&str> = dmgmt.aaa.server_groups["CORP"]
        .servers
        .iter()
        .map(|s| s.host.as_str())
        .collect();
    assert_eq!(aaa_addrs, vec!["10.0.0.30", "10.0.0.10", "10.0.0.20"]);
}

// ---------------------------------------------------------------------------
// #3543: Fast coarse-grained reachability check for tunnel/session convergence
// ---------------------------------------------------------------------------

#[test]
fn bf_3543_fast_coarse_grained_reachability_filters_tunnel_convergence() {
    // r1 -- r2 -- r3 (connected underlay) and isolated r4 (unreachable underlay).
    let mut r1 = NeutralConfig::default();
    let mut r1_lo = NeutralInterface::new("Loopback0");
    r1_lo.l3_mut().ipv4_addresses.push(pfx4("192.0.2.1/32"));
    let mut r1_e0 = NeutralInterface::new("Ethernet0");
    r1_e0.l3_mut().ipv4_addresses.push(pfx4("10.0.12.1/30"));
    let mut r1_tun_r3 = NeutralInterface::new("Tunnel0");
    r1_tun_r3.tunnel = Some(Box::new(TunnelConfig {
        source_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
        destination_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 3))),
        tunnel_key: None,
        ipsec_profile: None,
        pre_shared_key: None,
    }));
    let mut r1_tun_r4 = NeutralInterface::new("Tunnel1");
    r1_tun_r4.tunnel = Some(Box::new(TunnelConfig {
        source_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
        destination_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 4))),
        tunnel_key: None,
        ipsec_profile: None,
        pre_shared_key: None,
    }));
    r1.interfaces.insert(r1_lo.name.clone(), r1_lo);
    r1.interfaces.insert(r1_e0.name.clone(), r1_e0);
    r1.interfaces.insert(r1_tun_r3.name.clone(), r1_tun_r3);
    r1.interfaces.insert(r1_tun_r4.name.clone(), r1_tun_r4);

    let mut r2 = NeutralConfig::default();
    let mut r2_e0 = NeutralInterface::new("Ethernet0");
    r2_e0.l3_mut().ipv4_addresses.push(pfx4("10.0.12.2/30"));
    let mut r2_e1 = NeutralInterface::new("Ethernet1");
    r2_e1.l3_mut().ipv4_addresses.push(pfx4("10.0.23.1/30"));
    r2.interfaces.insert(r2_e0.name.clone(), r2_e0);
    r2.interfaces.insert(r2_e1.name.clone(), r2_e1);

    let mut r3 = NeutralConfig::default();
    let mut r3_lo = NeutralInterface::new("Loopback0");
    r3_lo.l3_mut().ipv4_addresses.push(pfx4("192.0.2.3/32"));
    let mut r3_e1 = NeutralInterface::new("Ethernet1");
    r3_e1.l3_mut().ipv4_addresses.push(pfx4("10.0.23.2/30"));
    let mut r3_tun_r1 = NeutralInterface::new("Tunnel0");
    r3_tun_r1.tunnel = Some(Box::new(TunnelConfig {
        source_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 3))),
        destination_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
        tunnel_key: None,
        ipsec_profile: None,
        pre_shared_key: None,
    }));
    r3.interfaces.insert(r3_lo.name.clone(), r3_lo);
    r3.interfaces.insert(r3_e1.name.clone(), r3_e1);
    r3.interfaces.insert(r3_tun_r1.name.clone(), r3_tun_r1);

    let mut r4 = NeutralConfig::default();
    let mut r4_lo = NeutralInterface::new("Loopback0");
    r4_lo.l3_mut().ipv4_addresses.push(pfx4("192.0.2.4/32"));
    let mut r4_tun_r1 = NeutralInterface::new("Tunnel1");
    r4_tun_r1.tunnel = Some(Box::new(TunnelConfig {
        source_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 4))),
        destination_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
        tunnel_key: None,
        ipsec_profile: None,
        pre_shared_key: None,
    }));
    r4.interfaces.insert(r4_lo.name.clone(), r4_lo);
    r4.interfaces.insert(r4_tun_r1.name.clone(), r4_tun_r1);

    let snap = NetworkSnapshot::new()
        .with_device("r1", NeutralDeviceConfig::from_model(r1))
        .with_device("r2", NeutralDeviceConfig::from_model(r2))
        .with_device("r3", NeutralDeviceConfig::from_model(r3))
        .with_device("r4", NeutralDeviceConfig::from_model(r4));
    let topo = snap.synthesize();

    assert!(is_underlay_ip_reachable_fast(
        &topo.layer3,
        &topo.ip_owners,
        "r1",
        DEFAULT_VRF,
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 3)),
    ));
    assert!(!is_underlay_ip_reachable_fast(
        &topo.layer3,
        &topo.ip_owners,
        "r1",
        DEFAULT_VRF,
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 4)),
    ));

    let reachable_tunnels =
        synthesize_tunnel_edges_with_reachability(&snap, &topo.layer3, &topo.ip_owners);
    assert_eq!(
        reachable_tunnels.len(),
        2,
        "only r1<->r3 tunnel pair is underlay-reachable"
    );
    assert!(
        reachable_tunnels
            .iter()
            .all(|e| e.node1.node != "r4" && e.node2.node != "r4")
    );
}

#[test]
fn bf_4850_logical_tunnel_peer_interface_synthesizes_cross_vrf_l3_edges() {
    let mut r1 = NeutralConfig::default();
    let mut lt0 = NeutralInterface::new("lt-0/0/0.0");
    lt0.l3_mut().vrf = Some("VRF_A".to_string());
    lt0.l3_mut().ipv4_addresses.push(pfx4("10.0.0.1/30"));
    r1.interfaces.insert(lt0.name.clone(), lt0);

    let mut lt1 = NeutralInterface::new("lt-0/0/0.1");
    lt1.l3_mut().vrf = Some("VRF_B".to_string());
    lt1.l3_mut().ipv4_addresses.push(pfx4("10.0.0.2/30"));
    r1.interfaces.insert(lt1.name.clone(), lt1);

    let mut r1_dev = NeutralDeviceConfig::from_model(r1);
    let ext = r1_dev.vendor_ext_mut(Platform::JuniperJunos).data_mut();
    ext.interface_peers
        .insert("lt-0/0/0.0".to_string(), "lt-0/0/0.1".to_string());
    ext.interface_peers
        .insert("lt-0/0/0.1".to_string(), "lt-0/0/0.0".to_string());
    let snap = NetworkSnapshot::new().with_device("r1", r1_dev);
    let topo = snap.synthesize();

    let ep0 = NodeInterface::new("r1", "lt-0/0/0.0");
    let ep1 = NodeInterface::new("r1", "lt-0/0/0.1");
    assert!(
        topo.layer3.contains_endpoints(&ep0, &ep1),
        "lt-0/0/0.0 -> lt-0/0/0.1 L3 edge must be synthesized"
    );
    assert!(
        topo.layer3.contains_endpoints(&ep1, &ep0),
        "lt-0/0/0.1 -> lt-0/0/0.0 L3 edge must be synthesized"
    );
}
