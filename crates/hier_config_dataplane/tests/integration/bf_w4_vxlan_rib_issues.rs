//! Batfish Wave 4 regression tests for:
//! - `#9190`: VXLAN outer VTEP-to-VTEP underlay reachability verification
//!   (UDP 4789, underlay ACLs, and 50-byte IPv4 / 70-byte IPv6 MTU overhead).
//! - `#3050`: Junos non-default RIB tables (`inet.2`, `VRF.inet.123`, etc.) and
//!   `rib-groups` cross-table route leaking with `import-policy`.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use hier_config_codecs::platforms::juniper_junos::is_junos_non_default_rib_name;
use hier_config_codecs::{lower_tree, render_tree};
use hier_config_core::{Platform, Tree};
use hier_config_dataplane::evpn::{
    VXLAN_IPV4_ENCAP_OVERHEAD_BYTES, VXLAN_IPV6_ENCAP_OVERHEAD_BYTES,
    verify_vxlan_underlay_reachability, verify_vxlan_underlay_reachability_with_inner_mtu,
};
use hier_config_dataplane::{
    Dataplane, Flow, FlowDisposition, RibNextHop, StartLocation, TcpFlags, TracerouteEngine,
};
use hier_config_ir::{
    AclAction, AclLine, DEFAULT_VRF, IpAccessList, IpPrefix, IpProtocol, Ipv6Prefix, NeutralConfig,
    NeutralDeviceConfig, NeutralInterface, PortRange, RenderMode, StaticRoute, StaticRouteNextHop,
    VxlanVniConfig,
};
use hier_config_topology::NetworkSnapshot;

fn build_ipv4_leaf_spine_vxlan_snapshot(
    spine_ingress_acl: Option<IpAccessList>,
    spine_link_mtu: Option<u32>,
    include_remote_vtep_route_on_leaf1: bool,
) -> NetworkSnapshot {
    // leaf1 (VTEP 10.0.0.1/32) -- 10.1.0.0/30 -- spine -- 10.2.0.0/30 -- leaf2 (VTEP 10.0.0.2/32)
    let mut leaf1 = NeutralConfig::new();
    let mut l1_lo0 = NeutralInterface::new("Loopback0");
    l1_lo0
        .l3_mut()
        .ipv4_addresses
        .push("10.0.0.1/32".parse().expect("l1 vtep"));
    leaf1.interfaces.insert("Loopback0".into(), l1_lo0);

    let mut l1_eth1 = NeutralInterface::new("Ethernet1");
    l1_eth1
        .l3_mut()
        .ipv4_addresses
        .push("10.1.0.1/30".parse().expect("l1 eth1"));
    l1_eth1.mtu = Some(9000);
    leaf1.interfaces.insert("Ethernet1".into(), l1_eth1);

    if include_remote_vtep_route_on_leaf1 {
        leaf1.routing.static_routes.push(StaticRoute {
            vrf: DEFAULT_VRF.into(),
            prefix: "10.0.0.2/32".parse().expect("l2 vtep pfx"),
            next_hop: StaticRouteNextHop::Ip {
                address: IpAddr::V4(Ipv4Addr::new(10, 1, 0, 2)),
            },
            admin_distance: None,
            tag: None,
            track_id: None,
            as_path: Vec::new(),
            color: None,
            color2: None,
            no_resolve: false,
        });
    }
    let mut l1_vni = VxlanVniConfig::l2(10_010, 10);
    l1_vni.source_interface = Some("Loopback0".into());
    leaf1.overlays_mut().vxlan_vnis.insert(10_010, l1_vni);

    let mut spine = NeutralConfig::new();
    let mut sp_eth1 = NeutralInterface::new("Ethernet1");
    sp_eth1
        .l3_mut()
        .ipv4_addresses
        .push("10.1.0.2/30".parse().expect("sp eth1"));
    sp_eth1.mtu = spine_link_mtu;
    if let Some(acl) = spine_ingress_acl {
        sp_eth1.security_mut().ingress_ipv4_acl = Some(acl.name.clone());
        spine.security_mut().ipv4_acls.insert(acl.name.clone(), acl);
    }
    spine.interfaces.insert("Ethernet1".into(), sp_eth1);

    let mut sp_eth2 = NeutralInterface::new("Ethernet2");
    sp_eth2
        .l3_mut()
        .ipv4_addresses
        .push("10.2.0.1/30".parse().expect("sp eth2"));
    sp_eth2.mtu = spine_link_mtu;
    spine.interfaces.insert("Ethernet2".into(), sp_eth2);

    spine.routing.static_routes.push(StaticRoute {
        vrf: DEFAULT_VRF.into(),
        prefix: "10.0.0.1/32".parse().expect("l1 vtep pfx"),
        next_hop: StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 1, 0, 1)),
        },
        admin_distance: None,
        tag: None,
        track_id: None,
        as_path: Vec::new(),
        color: None,
        color2: None,
        no_resolve: false,
    });
    spine.routing.static_routes.push(StaticRoute {
        vrf: DEFAULT_VRF.into(),
        prefix: "10.0.0.2/32".parse().expect("l2 vtep pfx"),
        next_hop: StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 2, 0, 2)),
        },
        admin_distance: None,
        tag: None,
        track_id: None,
        as_path: Vec::new(),
        color: None,
        color2: None,
        no_resolve: false,
    });

    let mut leaf2 = NeutralConfig::new();
    let mut l2_lo0 = NeutralInterface::new("Loopback0");
    l2_lo0
        .l3_mut()
        .ipv4_addresses
        .push("10.0.0.2/32".parse().expect("l2 vtep"));
    leaf2.interfaces.insert("Loopback0".into(), l2_lo0);

    let mut l2_eth1 = NeutralInterface::new("Ethernet1");
    l2_eth1
        .l3_mut()
        .ipv4_addresses
        .push("10.2.0.2/30".parse().expect("l2 eth1"));
    l2_eth1.mtu = Some(9000);
    leaf2.interfaces.insert("Ethernet1".into(), l2_eth1);

    leaf2.routing.static_routes.push(StaticRoute {
        vrf: DEFAULT_VRF.into(),
        prefix: "10.0.0.1/32".parse().expect("l1 vtep pfx"),
        next_hop: StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 2, 0, 1)),
        },
        admin_distance: None,
        tag: None,
        track_id: None,
        as_path: Vec::new(),
        color: None,
        color2: None,
        no_resolve: false,
    });
    let mut l2_vni = VxlanVniConfig::l2(10_010, 10);
    l2_vni.source_interface = Some("Loopback0".into());
    leaf2.overlays_mut().vxlan_vnis.insert(10_010, l2_vni);

    NetworkSnapshot::new()
        .with_device("leaf1", NeutralDeviceConfig::from_model(leaf1))
        .with_device("spine", NeutralDeviceConfig::from_model(spine))
        .with_device("leaf2", NeutralDeviceConfig::from_model(leaf2))
}

#[test]
fn test_vxlan_9190_underlay_reachable_ipv4_clean() {
    let snapshot = build_ipv4_leaf_spine_vxlan_snapshot(None, Some(9000), true);
    let dp = Dataplane::from_snapshot(&snapshot);
    let result = verify_vxlan_underlay_reachability(&dp);

    assert_eq!(result.inner_mtu, 1500);
    assert_eq!(result.pairs.len(), 2);
    assert!(
        result.all_reachable(),
        "clean jumbo IPv4 underlay must be reachable: {:#?}",
        result.pairs
    );
    assert_eq!(result.unreachable_pairs().len(), 0);
    assert_eq!(result.acl_blocked_pairs().len(), 0);
    assert_eq!(result.mtu_violating_pairs().len(), 0);

    for pair in &result.pairs {
        assert_eq!(pair.vni, 10_010);
        assert_eq!(pair.udp_port, 4789);
        assert_eq!(pair.encap_overhead_bytes, VXLAN_IPV4_ENCAP_OVERHEAD_BYTES);
        assert_eq!(pair.required_outer_mtu, 1550);
        assert_eq!(
            pair.dispositions,
            BTreeSet::from([FlowDisposition::Accepted])
        );
        assert_eq!(
            pair.symbolic_dispositions,
            BTreeSet::from([FlowDisposition::Accepted])
        );
    }
}

#[test]
fn test_vxlan_9190_underlay_blocked_by_udp_4789_acl() {
    let acl = IpAccessList {
        name: "BLOCK_VXLAN".into(),
        lines: vec![
            AclLine {
                name: None,
                sequence: Some(10),
                action: AclAction::Deny,
                protocol: IpProtocol::Udp,
                src_prefix: None,
                dst_prefix: None,
                src_ports: Vec::new(),
                dst_ports: vec![PortRange::single(4789)],
                tcp_flags: None,
                icmp_type: None,
                icmp_code: None,
                log: false,
                src_object_group: None,
                dst_object_group: None,
                service_object_group: None,
                dscps: Vec::new(),
                ttl: None,
                tracked: false,
                interface_match: None,
            },
            AclLine {
                name: None,
                sequence: Some(20),
                action: AclAction::Permit,
                protocol: IpProtocol::Any,
                src_prefix: None,
                dst_prefix: None,
                src_ports: Vec::new(),
                dst_ports: Vec::new(),
                tcp_flags: None,
                icmp_type: None,
                icmp_code: None,
                log: false,
                src_object_group: None,
                dst_object_group: None,
                service_object_group: None,
                dscps: Vec::new(),
                ttl: None,
                tracked: false,
                interface_match: None,
            },
        ],
    };

    let snapshot = build_ipv4_leaf_spine_vxlan_snapshot(Some(acl), Some(9000), true);
    let dp = Dataplane::from_snapshot(&snapshot);
    let result = verify_vxlan_underlay_reachability(&dp);

    assert!(!result.all_reachable());
    let blocked = result.acl_blocked_pairs();
    assert_eq!(blocked.len(), 1);
    let pair = blocked[0];
    assert_eq!(pair.src_node, "leaf1");
    assert_eq!(pair.dst_node, "leaf2");
    assert!(!pair.reachable);
    assert!(pair.dispositions.contains(&FlowDisposition::DeniedIn));
    assert!(
        pair.symbolic_dispositions
            .contains(&FlowDisposition::DeniedIn)
    );
    assert_eq!(pair.blocked_by_acls.len(), 1);
    assert_eq!(pair.blocked_by_acls[0].node, "spine");
    assert_eq!(pair.blocked_by_acls[0].acl_name, "BLOCK_VXLAN");
    assert_eq!(pair.blocked_by_acls[0].direction, "ingress");
    assert_eq!(
        pair.blocked_by_acls[0].interface.as_deref(),
        Some("Ethernet1")
    );
    assert_eq!(pair.blocked_by_acls[0].matched_line, Some(0));
}

#[test]
fn test_vxlan_9190_underlay_ipv4_mtu_violation_50_byte_overhead() {
    let snapshot = build_ipv4_leaf_spine_vxlan_snapshot(None, Some(1500), true);
    let dp = Dataplane::from_snapshot(&snapshot);

    // 1500 inner + 50 outer IPv4 VXLAN overhead = 1550 > 1500 configured on spine.
    let default_check = verify_vxlan_underlay_reachability(&dp);
    assert!(!default_check.all_reachable());
    assert_eq!(default_check.mtu_violating_pairs().len(), 2);
    for pair in &default_check.pairs {
        assert!(!pair.reachable);
        assert!(
            pair.mtu_violations.iter().any(|v| {
                v.node == "spine" && v.configured_mtu == 1500 && v.required_mtu == 1550
            })
        );
    }

    // With inner MTU reduced to 1450: 1450 + 50 = 1500 <= 1500 -> clean!
    let tuned_check = verify_vxlan_underlay_reachability_with_inner_mtu(&dp, 1450);
    assert!(tuned_check.all_reachable());
    assert_eq!(tuned_check.mtu_violating_pairs().len(), 0);
}

#[test]
fn test_vxlan_9190_underlay_ipv6_70_byte_overhead_and_mtu_check() {
    let mut leaf1 = NeutralConfig::new();
    let mut l1_lo0 = NeutralInterface::new("Loopback0");
    l1_lo0
        .l3_mut()
        .ipv6_addresses
        .push("2001:db8:ffff::1/128".parse().expect("l1 v6 vtep"));
    leaf1.interfaces.insert("Loopback0".into(), l1_lo0);

    let mut l1_eth1 = NeutralInterface::new("Ethernet1");
    l1_eth1
        .l3_mut()
        .ipv6_addresses
        .push("2001:db8:1::1/64".parse().expect("l1 v6 link"));
    l1_eth1.mtu = Some(1560);
    leaf1.interfaces.insert("Ethernet1".into(), l1_eth1);

    leaf1.routing.static_routes.push(StaticRoute {
        vrf: DEFAULT_VRF.into(),
        prefix: IpPrefix::V6(
            "2001:db8:ffff::2/128"
                .parse::<Ipv6Prefix>()
                .expect("v6 pfx"),
        ),
        next_hop: StaticRouteNextHop::Ip {
            address: IpAddr::V6("2001:db8:1::2".parse::<Ipv6Addr>().expect("v6 nh")),
        },
        admin_distance: None,
        tag: None,
        track_id: None,
        as_path: Vec::new(),
        color: None,
        color2: None,
        no_resolve: false,
    });
    let mut l1_vni = VxlanVniConfig::l2(20_020, 20);
    l1_vni.source_interface = Some("Loopback0".into());
    leaf1.overlays_mut().vxlan_vnis.insert(20_020, l1_vni);

    let mut leaf2 = NeutralConfig::new();
    let mut l2_lo0 = NeutralInterface::new("Loopback0");
    l2_lo0
        .l3_mut()
        .ipv6_addresses
        .push("2001:db8:ffff::2/128".parse().expect("l2 v6 vtep"));
    leaf2.interfaces.insert("Loopback0".into(), l2_lo0);

    let mut l2_eth1 = NeutralInterface::new("Ethernet1");
    l2_eth1
        .l3_mut()
        .ipv6_addresses
        .push("2001:db8:1::2/64".parse().expect("l2 v6 link"));
    l2_eth1.mtu = Some(1560);
    leaf2.interfaces.insert("Ethernet1".into(), l2_eth1);

    leaf2.routing.static_routes.push(StaticRoute {
        vrf: DEFAULT_VRF.into(),
        prefix: IpPrefix::V6(
            "2001:db8:ffff::1/128"
                .parse::<Ipv6Prefix>()
                .expect("v6 pfx"),
        ),
        next_hop: StaticRouteNextHop::Ip {
            address: IpAddr::V6("2001:db8:1::1".parse::<Ipv6Addr>().expect("v6 nh")),
        },
        admin_distance: None,
        tag: None,
        track_id: None,
        as_path: Vec::new(),
        color: None,
        color2: None,
        no_resolve: false,
    });
    let mut l2_vni = VxlanVniConfig::l2(20_020, 20);
    l2_vni.source_interface = Some("Loopback0".into());
    leaf2.overlays_mut().vxlan_vnis.insert(20_020, l2_vni);

    let snapshot = NetworkSnapshot::new()
        .with_device("leaf1", NeutralDeviceConfig::from_model(leaf1))
        .with_device("leaf2", NeutralDeviceConfig::from_model(leaf2));
    let dp = Dataplane::from_snapshot(&snapshot);

    // 1500 inner + 70 IPv6 VXLAN overhead = 1570 > 1560 configured.
    let res = verify_vxlan_underlay_reachability(&dp);
    assert_eq!(res.pairs.len(), 2);
    assert!(!res.all_reachable());
    for pair in &res.pairs {
        assert_eq!(pair.encap_overhead_bytes, VXLAN_IPV6_ENCAP_OVERHEAD_BYTES);
        assert_eq!(pair.required_outer_mtu, 1570);
        assert_ne!(pair.mtu_violations.len(), 0);
    }

    // 1490 inner + 70 = 1560 <= 1560 -> reachable!
    let ok = verify_vxlan_underlay_reachability_with_inner_mtu(&dp, 1490);
    assert!(ok.all_reachable());
}

#[test]
fn test_vxlan_9190_underlay_missing_vtep_route_reports_no_route() {
    let snapshot = build_ipv4_leaf_spine_vxlan_snapshot(None, Some(9000), false);
    let dp = Dataplane::from_snapshot(&snapshot);
    let result = verify_vxlan_underlay_reachability(&dp);

    assert!(!result.all_reachable());
    let l1_to_l2 = result
        .pairs
        .iter()
        .find(|p| p.src_node == "leaf1" && p.dst_node == "leaf2")
        .expect("leaf1 -> leaf2 pair");
    assert!(!l1_to_l2.reachable);
    assert!(l1_to_l2.dispositions.contains(&FlowDisposition::NoRoute));
}

#[test]
fn test_junos_3050_non_default_rib_name_classifier() {
    assert!(is_junos_non_default_rib_name("inet.2"));
    assert!(is_junos_non_default_rib_name("inet6.2"));
    assert!(is_junos_non_default_rib_name("VRF_A.inet.123"));
    assert!(is_junos_non_default_rib_name("VRF_A.inet6.123"));
    assert!(!is_junos_non_default_rib_name("inet.0"));
    assert!(!is_junos_non_default_rib_name("VRF_A.inet.0"));
    assert!(!is_junos_non_default_rib_name("VRF_A"));
}

#[test]
fn test_junos_3050_non_default_rib_tables_static_routes_and_roundtrip() {
    let cfg = "\
set routing-instances VRF_A instance-type virtual-router
set routing-options rib inet.2 static route 10.2.0.0/24 next-hop 192.0.2.2
set routing-options rib inet.2 static rib-group LEAK_INET2
set routing-options rib VRF_A.inet.123 static route 10.123.0.0/24 next-hop 192.0.2.123
set routing-options rib VRF_A.inet.123 static route 10.123.0.0/24 preference 15
set routing-instances VRF_A routing-options rib inet.456 static route 10.45.0.0/24 discard
";
    let tree = Tree::from_str(Platform::JuniperJunos, cfg).expect("parse Junos config");
    let lowered = lower_tree(&tree).expect("lower Junos config");

    assert!(lowered.neutral.vrfs.contains_key("VRF_A"));
    assert!(lowered.neutral.vrfs.contains_key("inet.2"));
    assert!(lowered.neutral.vrfs.contains_key("VRF_A.inet.123"));
    assert!(lowered.neutral.vrfs.contains_key("VRF_A.inet.456"));

    assert_eq!(lowered.neutral.routing.static_routes.len(), 3);
    assert!(lowered.neutral.routing.static_routes.iter().any(|r| {
        r.vrf == "inet.2" && r.prefix == "10.2.0.0/24".parse::<IpPrefix>().expect("pfx")
    }));
    assert!(lowered.neutral.routing.static_routes.iter().any(|r| {
        r.vrf == "VRF_A.inet.123"
            && r.prefix == "10.123.0.0/24".parse::<IpPrefix>().expect("pfx")
            && r.admin_distance == Some(15)
    }));
    assert!(lowered.neutral.routing.static_routes.iter().any(|r| {
        r.vrf == "VRF_A.inet.456"
            && r.prefix == "10.45.0.0/24".parse::<IpPrefix>().expect("pfx")
            && r.next_hop == StaticRouteNextHop::Discard
    }));

    let rendered =
        render_tree(&lowered, Platform::JuniperJunos, RenderMode::Strict).expect("strict render");
    let lines = rendered.tree.lines(rendered.tree.root, false);
    assert!(
        lines
            .iter()
            .any(|l| l
                == "set routing-options rib inet.2 static route 10.2.0.0/24 next-hop 192.0.2.2"),
        "expected inet.2 static route in rendered lines: {lines:#?}"
    );
    assert!(
        lines.iter().any(|l| {
            l == "set routing-options rib VRF_A.inet.123 static route 10.123.0.0/24 next-hop 192.0.2.123"
        }),
        "expected VRF_A.inet.123 static route in rendered lines: {lines:#?}"
    );
    assert!(
        lines
            .iter()
            .any(|l| l == "set routing-options rib inet.2 static rib-group LEAK_INET2"),
        "expected lossless residual preservation of static rib-group binding: {lines:#?}"
    );
    assert!(
        !lines
            .iter()
            .any(|l| l.contains("routing-instances inet.2 instance-type")),
        "non-default RIB table must not be emitted as a virtual-router instance: {lines:#?}"
    );
}

fn assert_leaked_and_filtered_traceroute(dp: &Dataplane) {
    let tracer = TracerouteEngine::new(dp);
    let start_123 = StartLocation::node_vrf("r1", "VRF_A.inet.123");
    let allowed_flow = Flow {
        src_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(10, 10, 0, 1)),
        ip_protocol: 6,
        src_port: 12345,
        dst_port: 443,
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags: TcpFlags::from_bits(0),
    };
    let traces_allowed = tracer.trace(&start_123, allowed_flow);
    assert!(
        traces_allowed
            .iter()
            .any(|t| t.disposition == FlowDisposition::NeighborUnreachable
                || t.disposition.is_successful()),
        "leaked 10.10.0.1 must resolve via default VRF next-hop (not NoRoute): {traces_allowed:#?}"
    );

    let denied_flow = Flow {
        dst_ip: IpAddr::V4(Ipv4Addr::new(10, 99, 0, 1)),
        ..allowed_flow
    };
    let traces_denied = tracer.trace(&start_123, denied_flow);
    assert!(
        traces_denied
            .iter()
            .all(|t| t.disposition == FlowDisposition::NoRoute),
        "filtered 10.99.0.1 must be NoRoute in VRF_A.inet.123: {traces_denied:#?}"
    );
}

#[test]
fn test_junos_3050_rib_groups_cross_table_leaking_with_import_policy_dataplane() {
    let cfg = "\
set interfaces ge-0/0/0 unit 0 family inet address 192.0.2.1/24
set routing-instances VRF_A instance-type virtual-router
set policy-options policy-statement ONLY_TEN_TEN term ALLOW from route-filter 10.10.0.0/24 exact
set policy-options policy-statement ONLY_TEN_TEN term ALLOW then accept
set policy-options policy-statement ONLY_TEN_TEN term DENY then reject
set routing-options static route 10.10.0.0/24 next-hop 192.0.2.2
set routing-options static route 10.99.0.0/24 next-hop 192.0.2.2
set routing-options rib VRF_A.inet.123 static route 10.123.0.0/24 discard
set routing-options rib-groups LEAK_TO_123 import-rib [ inet.0 VRF_A.inet.123 ]
set routing-options rib-groups LEAK_TO_123 import-policy ONLY_TEN_TEN
set routing-options rib-groups LEAK_123_TO_INET2 export-rib VRF_A.inet.123
set routing-options rib-groups LEAK_123_TO_INET2 import-rib [ VRF_A.inet.123 inet.2 ]
";
    let tree = Tree::from_str(Platform::JuniperJunos, cfg).expect("parse Junos config");
    let lowered = lower_tree(&tree).expect("lower Junos config");

    // Verify rib-group lowering preserved non-default RIB names without mangling.
    let rg1 = lowered
        .vendor_ext
        .as_deref()
        .and_then(|e| e.data().rib_groups.get("LEAK_TO_123"))
        .expect("LEAK_TO_123");
    assert_eq!(rg1.source_vrf(), Some(DEFAULT_VRF));
    assert_eq!(rg1.target_vrfs(), vec!["VRF_A.inet.123"]);
    assert_eq!(rg1.import_policy.as_deref(), Some("ONLY_TEN_TEN"));

    let rg2 = lowered
        .vendor_ext
        .as_deref()
        .and_then(|e| e.data().rib_groups.get("LEAK_123_TO_INET2"))
        .expect("LEAK_123_TO_INET2");
    assert_eq!(rg2.source_vrf(), Some("VRF_A.inet.123"));
    assert_eq!(rg2.target_vrfs(), vec!["inet.2"]);

    // Verify round-trip renders non-default RIB names cleanly (not VRF_A.inet.123.inet.0).
    let rendered =
        render_tree(&lowered, Platform::JuniperJunos, RenderMode::Strict).expect("strict render");
    let lines = rendered.tree.lines(rendered.tree.root, false);
    assert!(
        lines
            .iter()
            .any(|l| l == "set routing-options rib-groups LEAK_TO_123 import-rib VRF_A.inet.123"),
        "expected non-default RIB name in rib-groups emission: {lines:#?}"
    );
    assert!(
        lines
            .iter()
            .any(|l| l == "set routing-options rib-groups LEAK_123_TO_INET2 import-rib inet.2"),
        "expected inet.2 in rib-groups emission: {lines:#?}"
    );

    // Verify end-to-end dataplane RIB leaking and traceroute across non-default RIB tables.
    let snapshot = NetworkSnapshot::new().with_device("r1", lowered);
    let dp = Dataplane::from_snapshot(&snapshot);
    assert!(dp.report().converged);

    let pfx_10_10: IpPrefix = "10.10.0.0/24".parse().expect("pfx");
    let pfx_10_99: IpPrefix = "10.99.0.0/24".parse().expect("pfx");
    let pfx_10_123: IpPrefix = "10.123.0.0/24".parse().expect("pfx");

    let rib_123 = dp
        .vrf_rib("r1", "VRF_A.inet.123")
        .expect("VRF_A.inet.123 RIB must exist");
    let leaked_10_10 = rib_123
        .routes_for_prefix(pfx_10_10)
        .expect("10.10.0.0/24 must be leaked into VRF_A.inet.123");
    assert!(
        leaked_10_10
            .iter()
            .any(|r| { matches!(&r.next_hop, RibNextHop::NextVrf { vrf } if vrf == DEFAULT_VRF) })
    );
    assert!(
        rib_123.routes_for_prefix(pfx_10_99).is_none(),
        "10.99.0.0/24 must be filtered by import-policy ONLY_TEN_TEN"
    );
    assert!(
        rib_123.routes_for_prefix(pfx_10_123).is_some(),
        "10.123.0.0/24 local static route must exist in VRF_A.inet.123"
    );

    let rib_inet2 = dp.vrf_rib("r1", "inet.2").expect("inet.2 RIB must exist");
    let leaked_123 = rib_inet2
        .routes_for_prefix(pfx_10_123)
        .expect("10.123.0.0/24 must be leaked from VRF_A.inet.123 into inet.2");
    assert!(leaked_123.iter().any(|r| {
        matches!(&r.next_hop, RibNextHop::NextVrf { vrf } if vrf == "VRF_A.inet.123")
    }));

    assert_leaked_and_filtered_traceroute(&dp);
}
