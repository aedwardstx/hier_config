//! Regression tests for Wave 2 Batfish L2, EVPN, Topology & Overlay issues:
//! - `#8606`: FHRP (HSRP/VRRP) group ID scoping per L2 broadcast domain & subnet
//! - `#9045`: Port-Channel member switchport mode and VLAN inheritance
//! - `#8569`: Consistent SVI operational up/down status for standard (1..=1005) and extended (1006..=4094) VLANs
//! - `#5867`: Explicit-VLAN-only L2 forwarding on Junos and Cisco `vtp mode transparent`
//! - `#2954`: Mark `IPsec`-backed tunnel interfaces operationally down when `IPsec` session fails
//! - `#4128`: Record interface parent-child dependencies even when parent is omitted
//! - `#1610`: Preserve configured ordering of DNS/NTP/AAA servers in device IR
//! - `#3543`: Fast coarse-grained reachability check for control-plane/tunnel convergence

use crate::common::{
    access_iface, bundle_member_iface, device_with_platform, dot1q_subiface, fhrp_v6_iface, ip4,
    l1_edges, model_with_interfaces, ni, routed_iface, routed_iface1, svi_iface, trunk_iface,
    tunnel_iface, v4,
};
use hier_config_core::Platform;
use hier_config_ir::schema::VtpMode;
use hier_config_ir::{
    DEFAULT_VRF, FhrpProtocol, NeutralConfig, NeutralDeviceConfig, NeutralInterface, NeutralVlan,
    SwitchportMode,
};
use hier_config_topology::{
    InterfaceDependencyType, NetworkSnapshot, failed_ipsec_tunnel_interfaces,
    is_ipsec_tunnel_operationally_up, is_underlay_ip_reachable_fast, resolve_fhrp_active_owners,
    synthesize_tunnel_edges_with_reachability,
};
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv6Addr};

#[test]
fn bf_8606_fhrp_group_id_reused_on_separate_l2_domains_does_not_collide() {
    let vip6 = IpAddr::V6("fe80::1".parse::<Ipv6Addr>().expect("valid v6"));
    let r1 = model_with_interfaces(
        None,
        &[],
        [
            fhrp_v6_iface(
                "Ethernet1",
                "2001:db8:1::1/64",
                FhrpProtocol::Vrrp,
                1,
                vip6,
                120,
            ),
            fhrp_v6_iface(
                "Ethernet2",
                "2001:db8:2::1/64",
                FhrpProtocol::Vrrp,
                1,
                vip6,
                110,
            ),
        ],
    );
    let r2 = model_with_interfaces(
        None,
        &[],
        [
            fhrp_v6_iface(
                "Ethernet1",
                "2001:db8:1::2/64",
                FhrpProtocol::Vrrp,
                1,
                vip6,
                100,
            ),
            fhrp_v6_iface(
                "Ethernet2",
                "2001:db8:2::2/64",
                FhrpProtocol::Vrrp,
                1,
                vip6,
                150,
            ),
        ],
    );

    let snap = NetworkSnapshot::new()
        .with_device("r1", NeutralDeviceConfig::from_model(r1))
        .with_device("r2", NeutralDeviceConfig::from_model(r2))
        .with_layer1(l1_edges(&[
            ("r1", "Ethernet1", "r2", "Ethernet1"),
            ("r1", "Ethernet2", "r2", "Ethernet2"),
        ]));
    let topo = snap.synthesize();
    let active = resolve_fhrp_active_owners(&snap, &topo.layer2);

    assert_eq!(
        active.len(),
        2,
        "two separate L2 domains must elect independently"
    );
    for (node, iface, standby_node, standby_iface) in [
        ("r1", "Ethernet1", "r2", "Ethernet1"),
        ("r2", "Ethernet2", "r1", "Ethernet2"),
    ] {
        assert!(active.iter().any(|a| {
            a.active_node == node
                && a.active_interface == iface
                && a.standby_endpoints == vec![ni(standby_node, standby_iface)]
        }));
    }
}

#[test]
fn bf_8606_fhrp_group_id_reused_on_separate_subnets_without_l1_does_not_collide() {
    let vip6 = IpAddr::V6("fe80::1".parse::<Ipv6Addr>().expect("valid v6"));
    let r1 = model_with_interfaces(
        None,
        &[],
        [
            fhrp_v6_iface(
                "Ethernet1",
                "2001:db8:10::1/64",
                FhrpProtocol::Hsrp,
                10,
                vip6,
                120,
            ),
            fhrp_v6_iface(
                "Ethernet2",
                "2001:db8:20::1/64",
                FhrpProtocol::Hsrp,
                10,
                vip6,
                100,
            ),
        ],
    );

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

#[test]
fn bf_9045_port_channel_members_inherit_trunk_and_access_switchport_settings() {
    let sw = model_with_interfaces(
        None,
        &[],
        [
            trunk_iface("Port-Channel1", Some(10), &[10, 20, 30]),
            bundle_member_iface("Ethernet1", "Port-Channel1"),
            access_iface("Port-Channel2", 40),
            bundle_member_iface("Ethernet2", "Port-Channel2"),
        ],
    );
    let snap = NetworkSnapshot::new().with_device("sw1", NeutralDeviceConfig::from_model(sw));

    let eff1 = snap
        .effective_switchport_settings(&ni("sw1", "Ethernet1"))
        .expect("Ethernet1 settings");
    assert_eq!(eff1.switchport_mode, Some(SwitchportMode::Trunk));
    assert_eq!(eff1.native_vlan, Some(10));
    assert_eq!(eff1.allowed_vlans, BTreeSet::from([10, 20, 30]));
    assert_eq!(eff1.inherited_from.as_deref(), Some("Port-Channel1"));

    let eff2 = snap
        .effective_switchport_settings(&ni("sw1", "Ethernet2"))
        .expect("Ethernet2 settings");
    assert_eq!(eff2.switchport_mode, Some(SwitchportMode::Access));
    assert_eq!(eff2.access_vlan, Some(40));
    assert_eq!(eff2.inherited_from.as_deref(), Some("Port-Channel2"));
}

#[test]
fn bf_8569_svi_operational_status_consistent_for_standard_and_extended_vlans() {
    let mut sw = NeutralConfig::default();
    for vid in [10u16, 1005, 1006, 2500, 4094] {
        sw.switching_mut().vlans.insert(vid, NeutralVlan::new(vid));
        let svi = routed_iface1(
            &format!("Vlan{vid}"),
            &format!("10.{}.{}.1/24", vid / 256, vid % 256),
        );
        sw.interfaces.insert(svi.name.clone(), svi);
    }
    sw.switching_mut()
        .vlans
        .get_mut(&2500)
        .expect("vlan 2500")
        .active = false;
    sw.interfaces.insert(
        "Ethernet1".to_string(),
        trunk_iface("Ethernet1", None, &[10, 1005, 1006, 2500]),
    );

    let snap = NetworkSnapshot::new().with_device("sw1", NeutralDeviceConfig::from_model(sw));
    let topo = snap.synthesize();

    for (iface, expected_up, msg) in [
        ("Vlan10", true, "standard VLAN 10 SVI up"),
        ("Vlan1005", true, "standard VLAN 1005 SVI up"),
        ("Vlan1006", true, "extended VLAN 1006 SVI up"),
        (
            "Vlan2500",
            false,
            "inactive extended VLAN SVI must be operationally down",
        ),
        (
            "Vlan4094",
            false,
            "extended VLAN SVI with no active switchport must be operationally down",
        ),
    ] {
        assert_eq!(
            snap.is_svi_operationally_up(Some(&topo.layer2), &ni("sw1", iface)),
            expected_up,
            "{msg}"
        );
    }
}

#[test]
fn bf_5867_junos_and_cisco_vtp_transparent_only_forward_defined_vlans() {
    let junos_sw = model_with_interfaces(
        None,
        &[10],
        [
            trunk_iface("ge-0/0/0", None, &[10, 20]),
            routed_iface("irb.10", &[]),
            routed_iface("irb.20", &[]),
        ],
    );
    let cisco_sw = model_with_interfaces(
        None,
        &[10],
        [
            trunk_iface("GigabitEthernet0/1", None, &[10, 20]),
            routed_iface("Vlan10", &[]),
            routed_iface("Vlan20", &[]),
        ],
    );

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
        .with_layer1(l1_edges(&[(
            "junos1",
            "ge-0/0/0",
            "cisco1",
            "GigabitEthernet0/1",
        )]));

    for (dev, vlan, expected) in [
        ("junos1", 10, true),
        ("junos1", 20, false),
        ("cisco1", 10, true),
        ("cisco1", 20, false),
    ] {
        assert_eq!(snap.is_vlan_active(dev, vlan), expected);
    }

    let topo = snap.synthesize();
    assert!(
        topo.layer2
            .in_same_broadcast_domain(&ni("junos1", "irb.10"), &ni("cisco1", "Vlan10"))
    );
    assert!(
        !topo
            .layer2
            .in_same_broadcast_domain(&ni("junos1", "irb.20"), &ni("cisco1", "Vlan20"))
    );
}

#[test]
fn bf_2954_ipsec_tunnel_marked_down_when_session_fails_to_establish() {
    let r1 = model_with_interfaces(
        None,
        &[],
        [
            svi_iface("Loopback0", "192.0.2.1/32"),
            tunnel_iface(
                "Tunnel0",
                Some("10.255.0.1/30"),
                ip4(192, 0, 2, 1),
                ip4(192, 0, 2, 2),
                Some(("PROF-OK", "shared-key")),
            ),
            tunnel_iface(
                "Tunnel1",
                Some("10.255.1.1/30"),
                ip4(192, 0, 2, 1),
                ip4(192, 0, 2, 99),
                Some(("PROF-BAD", "wrong-key")),
            ),
        ],
    );
    let r2 = model_with_interfaces(
        None,
        &[],
        [
            svi_iface("Loopback0", "192.0.2.2/32"),
            tunnel_iface(
                "Tunnel0",
                Some("10.255.0.2/30"),
                ip4(192, 0, 2, 2),
                ip4(192, 0, 2, 1),
                Some(("PROF-OK", "shared-key")),
            ),
        ],
    );

    let snap = NetworkSnapshot::new()
        .with_device("r1", NeutralDeviceConfig::from_model(r1))
        .with_device("r2", NeutralDeviceConfig::from_model(r2));
    let topo = snap.synthesize();

    let (tun0, tun1) = (ni("r1", "Tunnel0"), ni("r1", "Tunnel1"));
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
    assert!(
        topo.ip_owners
            .owners_of(DEFAULT_VRF, ip4(10, 255, 0, 1))
            .is_some()
    );
    assert!(
        topo.ip_owners
            .owners_of(DEFAULT_VRF, ip4(10, 255, 1, 1))
            .is_none()
    );
}

#[test]
fn bf_4128_omitted_parent_interface_dependencies_and_l2_binding() {
    let r1 = model_with_interfaces(
        None,
        &[],
        [
            dot1q_subiface("Port-Channel1.1", 10, "10.10.0.1/24"),
            bundle_member_iface("Ethernet1", "Port-Channel1"),
        ],
    );
    let r2 = model_with_interfaces(
        None,
        &[],
        [
            NeutralInterface::new("Port-Channel1"),
            dot1q_subiface("Port-Channel1.1", 10, "10.10.0.2/24"),
        ],
    );

    let snap = NetworkSnapshot::new()
        .with_device("r1", NeutralDeviceConfig::from_model(r1))
        .with_device("r2", NeutralDeviceConfig::from_model(r2))
        .with_layer1(l1_edges(&[("r1", "Port-Channel1", "r2", "Port-Channel1")]));

    let deps = snap.interface_dependencies("r1");
    for (dep, target, kind) in [
        (
            "Port-Channel1.1",
            "Port-Channel1",
            InterfaceDependencyType::Bind,
        ),
        (
            "Port-Channel1",
            "Ethernet1",
            InterfaceDependencyType::Aggregate,
        ),
    ] {
        assert!(deps.iter().any(|d| {
            d.dependent == dep && d.target == target && d.kind == kind && d.inferred_parent
        }));
    }

    let topo = snap.synthesize();
    let (ep1, ep2) = (ni("r1", "Port-Channel1.1"), ni("r2", "Port-Channel1.1"));
    assert!(topo.layer2.in_same_broadcast_domain(&ep1, &ep2));
    assert!(topo.layer3.contains_endpoints(&ep1, &ep2));
}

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
            servers: ["10.0.0.30", "10.0.0.10", "10.0.0.20"]
                .into_iter()
                .map(|host| hier_config_ir::AaaGroupMember {
                    host: host.to_string(),
                    ..hier_config_ir::AaaGroupMember::default()
                })
                .collect(),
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

#[test]
fn bf_3543_fast_coarse_grained_reachability_filters_tunnel_convergence() {
    let r1 = model_with_interfaces(
        None,
        &[],
        [
            svi_iface("Loopback0", "192.0.2.1/32"),
            svi_iface("Ethernet0", "10.0.12.1/30"),
            tunnel_iface("Tunnel0", None, ip4(192, 0, 2, 1), ip4(192, 0, 2, 3), None),
            tunnel_iface("Tunnel1", None, ip4(192, 0, 2, 1), ip4(192, 0, 2, 4), None),
        ],
    );
    let r2 = model_with_interfaces(
        None,
        &[],
        [
            svi_iface("Ethernet0", "10.0.12.2/30"),
            svi_iface("Ethernet1", "10.0.23.1/30"),
        ],
    );
    let r3 = model_with_interfaces(
        None,
        &[],
        [
            svi_iface("Loopback0", "192.0.2.3/32"),
            svi_iface("Ethernet1", "10.0.23.2/30"),
            tunnel_iface("Tunnel0", None, ip4(192, 0, 2, 3), ip4(192, 0, 2, 1), None),
        ],
    );
    let r4 = model_with_interfaces(
        None,
        &[],
        [
            svi_iface("Loopback0", "192.0.2.4/32"),
            tunnel_iface("Tunnel1", None, ip4(192, 0, 2, 4), ip4(192, 0, 2, 1), None),
        ],
    );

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
        ip4(192, 0, 2, 3),
    ));
    assert!(!is_underlay_ip_reachable_fast(
        &topo.layer3,
        &topo.ip_owners,
        "r1",
        DEFAULT_VRF,
        ip4(192, 0, 2, 4),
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
    let mut lt0 = NeutralInterface::new("lt-0/0/0.0");
    lt0.l3_mut().vrf = Some("VRF_A".to_string());
    lt0.l3_mut().ipv4_addresses.push(v4("10.0.0.1/30"));
    let mut lt1 = NeutralInterface::new("lt-0/0/0.1");
    lt1.l3_mut().vrf = Some("VRF_B".to_string());
    lt1.l3_mut().ipv4_addresses.push(v4("10.0.0.2/30"));

    let mut r1_dev = NeutralDeviceConfig::from_model(model_with_interfaces(None, &[], [lt0, lt1]));
    let ext = r1_dev.vendor_ext_mut(Platform::JuniperJunos).data_mut();
    ext.interface_peers
        .insert("lt-0/0/0.0".to_string(), "lt-0/0/0.1".to_string());
    ext.interface_peers
        .insert("lt-0/0/0.1".to_string(), "lt-0/0/0.0".to_string());
    let snap = NetworkSnapshot::new().with_device("r1", r1_dev);
    let topo = snap.synthesize();

    let (ep0, ep1) = (ni("r1", "lt-0/0/0.0"), ni("r1", "lt-0/0/0.1"));
    assert!(
        topo.layer3.contains_endpoints(&ep0, &ep1),
        "lt-0/0/0.0 -> lt-0/0/0.1 L3 edge must be synthesized"
    );
    assert!(
        topo.layer3.contains_endpoints(&ep1, &ep0),
        "lt-0/0/0.1 -> lt-0/0/0.0 L3 edge must be synthesized"
    );
}
