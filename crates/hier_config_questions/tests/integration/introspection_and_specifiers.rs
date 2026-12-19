//! Comprehensive unit & integration tests for Batfish specifier grammar,
//! all 6 specifier resolution questions, and all 26 introspection, diagnostic,
//! configuration-property, protocol, appliance, consistency, and outlier questions.
//!
//! All IPv4 addresses are strictly RFC 5737 (`192.0.2.0/24`, `198.51.100.0/24`,
//! `203.0.113.0/24`) and all IPv6 addresses are strictly RFC 3849 (`2001:db8::/32`).

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};

use hier_config_core::{Driver, Platform, Tree};
use hier_config_dataplane::Dataplane;
use hier_config_ir::{
    AaaLoginMethodList, AclAction, AclLine, BgpDynamicPeerRange, BgpNeighbor, BgpProcess,
    DeviceRole, IpAccessList, IpPrefix, IpProtocol, Ipv4Prefix, Ipv6AccessList, Ipv6AclLine,
    Ipv6Prefix, LbAlgorithm, LoadBalancerPool, NeutralConfig, NeutralDeviceConfig,
    NeutralInterface, NeutralVlan, NeutralVrf, OspfArea, OspfNetwork, OspfProcess, PoolMember,
    PrefixList, PrefixListEntry, ResidualConfig, RoutePolicy, RoutePolicyAction,
    RoutePolicyStatement, SecretValue, SnatMode, SnmpCommunity, StpConfig, StpMode, StructureId,
    StructureKind, StructureRef, SwitchportMode, TunnelConfig, VirtualServer, VxlanVniConfig,
};
use hier_config_questions::{
    A10VirtualServerConfigurationQuestion, AaaAuthenticationLoginQuestion, AnswerValue,
    BgpPeerConfigurationQuestion, BgpProcessConfigurationQuestion, BgpSessionStatusQuestion,
    CompareSameNameQuestion, DefinedStructuresQuestion, EvpnL3VniPropertiesQuestion,
    F5BigipVipConfigurationQuestion, FileParseStatusQuestion, InitIssuesQuestion,
    InterfaceMtuQuestion, IpsecSessionStatusQuestion, MtuComparator, NamedStructuresQuestion,
    NodePropertiesQuestion, OspfAreaConfigurationQuestion, OspfInterfaceConfigurationQuestion,
    OspfProcessConfigurationQuestion, OutliersQuestion, ParseWarningQuestion,
    ReferencedStructuresQuestion, ResolveFilterSpecifierQuestion,
    ResolveInterfaceSpecifierQuestion, ResolveIpSpecifierQuestion,
    ResolveIpsOfLocationSpecifierQuestion, ResolveLocationSpecifierQuestion,
    ResolveNodeSpecifierQuestion, SnmpCommunityClientsQuestion, SwitchedVlanPropertiesQuestion,
    UserProvidedLayer1EdgesQuestion, ViConversionStatusQuestion, ViConversionWarningQuestion,
    parse_specifier,
};
use hier_config_topology::{
    HostEndpoint, Layer1Edge, Layer1Topology, NetworkSnapshot, NodeInterface,
};

fn v4(a: u8, b: u8, c: u8, d: u8, len: u8) -> Ipv4Prefix {
    Ipv4Prefix::new(Ipv4Addr::new(a, b, c, d), len).expect("valid IPv4 prefix")
}

fn v6(s: &str) -> Ipv6Prefix {
    s.parse().expect("valid IPv6 prefix")
}

fn residual_from_lines(platform: Platform, lines: &[&str]) -> ResidualConfig {
    let driver = (*Driver::cached_for_platform(platform)).clone();
    let mut tree = Tree::new(driver);
    for line in lines {
        tree.add_child(tree.root, line, false, false)
            .expect("add residual line");
    }
    ResidualConfig {
        source_platform: Some(platform),
        tree: Box::new(tree),
        dormant_roots: std::collections::BTreeSet::new(),
    }
}

#[allow(clippy::too_many_lines)]
fn build_rich_snapshot() -> NetworkSnapshot {
    // Device 1: edge-r1 (router, Cisco IOS, has BGP, OSPF, ACLs, VLANs, L3 VNI, VIP, residual AAA/SNMP)
    let mut r1 = NeutralConfig::new();
    r1.system.hostname = Some("edge-r1".to_string());
    r1.system.device_role = Some(DeviceRole::Router);
    r1.system.ip_forwarding = Some(true);
    r1.switching_mut().stp = Some(StpConfig::new(StpMode::RapidPvst));
    r1.vrfs.insert(
        "BLUE".to_string(),
        NeutralVrf {
            name: "BLUE".to_string(),
            route_distinguisher: Some("65001:100".to_string()),
            ..NeutralVrf::default()
        },
    );
    let mut vlan10 = NeutralVlan::new(10);
    vlan10.name = Some("USERS".to_string());
    r1.switching_mut().vlans.insert(10, vlan10);

    let mut gi0 = NeutralInterface::new("GigabitEthernet0/0");
    gi0.mtu = Some(1500);
    gi0.l3_mut().ipv4_addresses.push(v4(192, 0, 2, 1, 30));
    gi0.l3_mut().ipv6_addresses.push(v6("2001:db8:1::1/64"));
    gi0.security_mut().ingress_ipv4_acl = Some("EDGE_IN".to_string());
    gi0.security_mut().egress_ipv4_acl = Some("EDGE_OUT".to_string());
    gi0.security_mut().ingress_ipv6_acl = Some("EDGE_V6_IN".to_string());
    r1.interfaces.insert("GigabitEthernet0/0".to_string(), gi0);

    let mut gi1 = NeutralInterface::new("GigabitEthernet0/1");
    gi1.l3_mut().vrf = Some("BLUE".to_string());
    gi1.mtu = Some(9000);
    gi1.l3_mut().ipv4_addresses.push(v4(198, 51, 100, 1, 24));
    gi1.l2_mut().mode = Some(SwitchportMode::Access);
    gi1.l2_mut().access_vlan = Some(10);
    r1.interfaces.insert("GigabitEthernet0/1".to_string(), gi1);

    let mut lo0 = NeutralInterface::new("Loopback0");
    lo0.l3_mut().ipv4_addresses.push(v4(203, 0, 113, 1, 32));
    r1.interfaces.insert("Loopback0".to_string(), lo0);

    let mut svi10 = NeutralInterface::new("Vlan10");
    svi10
        .l3_mut()
        .ipv4_addresses
        .push(v4(198, 51, 100, 254, 24));
    r1.interfaces.insert("Vlan10".to_string(), svi10);

    // L2 VNI for VLAN 10 and L3 VNI for VRF BLUE
    let mut l2_vni = VxlanVniConfig::l2(10010, 10);
    l2_vni.source_interface = Some("Loopback0".to_string());
    r1.overlays_mut().vxlan_vnis.insert(10010, l2_vni);

    let mut l3_vni = VxlanVniConfig::l3(50100, "BLUE");
    l3_vni.source_interface = Some("Loopback0".to_string());
    l3_vni.route_distinguisher = Some("65001:50100".to_string());
    l3_vni.import_rts.insert("65001:50100".to_string());
    l3_vni.export_rts.insert("65001:50100".to_string());
    r1.overlays_mut().vxlan_vnis.insert(50100, l3_vni);

    // ACLs, prefix-list, route-policy
    let acl_in = IpAccessList {
        name: "EDGE_IN".to_string(),
        lines: vec![AclLine {
            name: None,
            sequence: Some(10),
            action: AclAction::Permit,
            protocol: IpProtocol::Tcp,
            src_prefix: Some(v4(192, 0, 2, 0, 24)),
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
        }],
    };
    r1.security_mut()
        .ipv4_acls
        .insert("EDGE_IN".to_string(), acl_in);
    r1.security_mut().ipv4_acls.insert(
        "EDGE_OUT".to_string(),
        IpAccessList {
            name: "EDGE_OUT".to_string(),
            lines: Vec::new(),
        },
    );
    r1.security_mut().ipv6_acls.insert(
        "EDGE_V6_IN".to_string(),
        Ipv6AccessList {
            name: "EDGE_V6_IN".to_string(),
            lines: vec![Ipv6AclLine {
                name: None,
                sequence: Some(10),
                action: AclAction::Permit,
                protocol: IpProtocol::Any,
                src_prefix: Some(v6("2001:db8::/32")),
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
            }],
        },
    );
    r1.policy_mut().prefix_lists.insert(
        "PL_CORP".to_string(),
        PrefixList {
            name: "PL_CORP".to_string(),
            entries: vec![PrefixListEntry {
                sequence: Some(10),
                action: AclAction::Permit,
                prefix: IpPrefix::V4(v4(198, 51, 100, 0, 24)),
                min_prefix_len: None,
                max_prefix_len: Some(28),
            }],
        },
    );
    r1.policy_mut().route_policies.insert(
        "RM_EXPORT".to_string(),
        RoutePolicy {
            name: "RM_EXPORT".to_string(),
            statements: vec![RoutePolicyStatement::new(RoutePolicyAction::Permit)],
        },
    );
    r1.defined_structures_mut()
        .insert(StructureId::new(StructureKind::Ipv4Acl, "EDGE_IN"));
    r1.structure_references_mut().push(StructureRef {
        target: StructureId::new(StructureKind::Ipv4Acl, "EDGE_IN"),
        context: "interface GigabitEthernet0/0 ingress_ipv4_acl".to_string(),
        line_text: Some("ip access-group EDGE_IN in".to_string()),
    });
    r1.structure_references_mut().push(StructureRef {
        target: StructureId::new(StructureKind::Ipv4Acl, "MISSING_ACL"),
        context: "interface GigabitEthernet0/1 ingress_ipv4_acl".to_string(),
        line_text: Some("ip access-group MISSING_ACL in".to_string()),
    });

    // BGP on r1
    let mut bgp1 = BgpProcess::new(65001);
    bgp1.router_id = Some(Ipv4Addr::new(203, 0, 113, 1));
    bgp1.confederation_id = Some(65000);
    bgp1.confederation_peers.push(65002);
    bgp1.multipath_relax = true;
    bgp1.networks.push(IpPrefix::V4(v4(198, 51, 100, 0, 24)));
    bgp1.dynamic_peer_ranges.push(BgpDynamicPeerRange {
        listen_range: IpPrefix::V4(v4(192, 0, 2, 0, 28)),
        peer_group: "EDGE_PEERS".to_string(),
    });
    let mut nbr1 = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)));
    nbr1.remote_as = Some(65002);
    nbr1.import_policy = Some("RM_IN".to_string());
    nbr1.export_policy = Some("RM_EXPORT".to_string());
    nbr1.next_hop_self = true;
    nbr1.send_community = true;
    nbr1.password = Some(SecretValue::new("bgp-secret-key"));
    bgp1.neighbors.insert(nbr1.peer_ip, nbr1);
    r1.routing.bgp_processes.push(bgp1);

    // OSPF on r1
    let mut ospf1 = OspfProcess::new("1");
    ospf1.router_id = Some(Ipv4Addr::new(203, 0, 113, 1));
    ospf1.areas.insert(
        0,
        OspfArea {
            id: 0,
            stub: false,
            nssa: false,
        },
    );
    ospf1.areas.insert(
        10,
        OspfArea {
            id: 10,
            stub: true,
            nssa: false,
        },
    );
    ospf1.networks.push(OspfNetwork {
        prefix: v4(192, 0, 2, 0, 30),
        area: 0,
    });
    ospf1.interface_areas.insert("Loopback0".to_string(), 10);
    ospf1.passive_interfaces.insert("Loopback0".to_string());
    ospf1
        .interface_costs
        .insert("GigabitEthernet0/0".to_string(), 20);
    ospf1.redistribute_connected = true;
    r1.routing.ospf_processes.push(ospf1);

    // Load balancer VIP + pool on r1
    let mut pool = LoadBalancerPool::new("web-pool");
    pool.algorithm = LbAlgorithm::LeastConnections;
    pool.health_monitor = Some("https".to_string());
    pool.members.push(PoolMember::new(
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)),
        8443,
    ));
    r1.services_mut()
        .lb_pools
        .insert("web-pool".to_string(), pool);

    let mut vs = VirtualServer::new(
        "web-vip",
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 50)),
        "web-pool",
    );
    vs.vip_port = Some(443);
    vs.protocol = Some(6);
    vs.snat = SnatMode::Automap;
    r1.services_mut()
        .virtual_servers
        .insert("web-vip".to_string(), vs);

    r1.management_mut()
        .aaa
        .login_lists
        .push(AaaLoginMethodList {
            list_name: "default".to_string(),
            methods: vec![
                "group".to_string(),
                "tacacs+".to_string(),
                "local".to_string(),
            ],
            source_line: Some("aaa authentication login default group tacacs+ local".to_string()),
        });
    r1.management_mut()
        .aaa
        .login_lists
        .push(AaaLoginMethodList {
            list_name: "CONSOLE".to_string(),
            methods: vec!["none".to_string()],
            source_line: Some("aaa authentication login CONSOLE none".to_string()),
        });
    r1.management_mut()
        .observability
        .snmp
        .communities
        .push(SnmpCommunity {
            community: SecretValue::new("public"),
            access_mode: "ro".to_string(),
            client_filter: Some("10".to_string()),
        });
    r1.management_mut()
        .observability
        .snmp
        .communities
        .push(SnmpCommunity {
            community: SecretValue::new("private"),
            access_mode: "rw".to_string(),
            client_filter: None,
        });
    let r1_residual = residual_from_lines(
        Platform::CiscoIos,
        &[
            "aaa authentication login default group tacacs+ local",
            "aaa authentication login CONSOLE none",
            "snmp-server community public RO 10",
            "snmp-server community private RW",
        ],
    );

    // Device 2: edge-r2 (router, Arista EOS, peer of edge-r1)
    let mut r2 = NeutralConfig::new();
    r2.system.hostname = Some("edge-r2".to_string());
    r2.system.device_role = Some(DeviceRole::Router);
    r2.system.ip_forwarding = Some(true);
    r2.switching_mut().stp = Some(StpConfig::new(StpMode::RapidPvst));

    let mut r2_gi0 = NeutralInterface::new("GigabitEthernet0/0");
    r2_gi0.mtu = Some(1500);
    r2_gi0.l3_mut().ipv4_addresses.push(v4(192, 0, 2, 2, 30));
    r2.interfaces
        .insert("GigabitEthernet0/0".to_string(), r2_gi0);

    let mut r2_eth1 = NeutralInterface::new("Ethernet1");
    r2_eth1.mtu = Some(1400);
    r2_eth1.enabled = false;
    r2_eth1.l3_mut().ipv4_addresses.push(v4(203, 0, 113, 2, 30));
    r2.interfaces.insert("Ethernet1".to_string(), r2_eth1);

    // Same-name ACL (DIFFERENT from r1) and same-name PrefixList (IDENTICAL to r1)
    r2.security_mut().ipv4_acls.insert(
        "EDGE_IN".to_string(),
        IpAccessList {
            name: "EDGE_IN".to_string(),
            lines: Vec::new(),
        },
    );
    r2.policy_mut().prefix_lists.insert(
        "PL_CORP".to_string(),
        PrefixList {
            name: "PL_CORP".to_string(),
            entries: vec![PrefixListEntry {
                sequence: Some(10),
                action: AclAction::Permit,
                prefix: IpPrefix::V4(v4(198, 51, 100, 0, 24)),
                min_prefix_len: None,
                max_prefix_len: Some(28),
            }],
        },
    );

    // Reciprocal BGP on r2
    let mut bgp2 = BgpProcess::new(65002);
    bgp2.router_id = Some(Ipv4Addr::new(203, 0, 113, 2));
    bgp2.multipath_relax = true;
    let mut nbr2 = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)));
    nbr2.remote_as = Some(65001);
    nbr2.password = Some(SecretValue::new("bgp-secret-key"));
    bgp2.neighbors.insert(nbr2.peer_ip, nbr2);
    // Second neighbor with missing remote-as (NOT_COMPATIBLE)
    let nbr_bad = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 99)));
    bgp2.neighbors.insert(nbr_bad.peer_ip, nbr_bad);
    r2.routing.bgp_processes.push(bgp2);

    // Device 3: core-fw1 (firewall, Junos, outlier on ip_forwarding & stp_mode)
    let mut fw1 = NeutralConfig::new();
    fw1.system.hostname = Some("core-fw1".to_string());
    fw1.system.device_role = Some(DeviceRole::Firewall);
    fw1.system.ip_forwarding = Some(false);
    fw1.switching_mut().stp = Some(StpConfig::new(StpMode::Mstp));
    let mut fw_eth0 = NeutralInterface::new("ge-0/0/0");
    fw_eth0.mtu = Some(1500);
    fw_eth0
        .l3_mut()
        .ipv4_addresses
        .push(v4(203, 0, 113, 10, 24));
    fw1.interfaces.insert("ge-0/0/0".to_string(), fw_eth0);

    fw1.management_mut()
        .aaa
        .login_lists
        .push(AaaLoginMethodList {
            list_name: "default".to_string(),
            methods: vec!["tacplus".to_string(), "password".to_string()],
            source_line: Some("system authentication-order [ tacplus password ]".to_string()),
        });
    fw1.management_mut()
        .observability
        .snmp
        .communities
        .push(SnmpCommunity {
            community: SecretValue::new("corp-ro"),
            access_mode: "ro".to_string(),
            client_filter: Some("192.0.2.0/24".to_string()),
        });
    let fw1_residual = residual_from_lines(
        Platform::JuniperJunos,
        &[
            "system authentication-order [ tacplus password ]",
            "snmp community corp-ro authorization read-only clients 192.0.2.0/24",
        ],
    );

    // Device 4: edge-r3 (router, identical cohort props to r1/r2)
    let mut r3 = NeutralConfig::new();
    r3.system.hostname = Some("edge-r3".to_string());
    r3.system.device_role = Some(DeviceRole::Router);
    r3.system.ip_forwarding = Some(true);
    r3.switching_mut().stp = Some(StpConfig::new(StpMode::RapidPvst));
    let mut r3_eth0 = NeutralInterface::new("GigabitEthernet0/0");
    r3_eth0.mtu = Some(1500);
    r3_eth0
        .l3_mut()
        .ipv4_addresses
        .push(v4(203, 0, 113, 30, 30));
    r3.interfaces
        .insert("GigabitEthernet0/0".to_string(), r3_eth0);

    // Layer 1 edges (one active, one inactive due to r2 Ethernet1 down, one unknown endpoint)
    let l1 = Layer1Topology::new()
        .with_bidirectional_edge(
            NodeInterface::new("edge-r1", "GigabitEthernet0/0"),
            NodeInterface::new("edge-r2", "GigabitEthernet0/0"),
        )
        .with_edge(Layer1Edge::new(
            NodeInterface::new("edge-r2", "Ethernet1"),
            NodeInterface::new("edge-r3", "GigabitEthernet0/0"),
        ))
        .with_edge(Layer1Edge::new(
            NodeInterface::new("edge-r1", "GigabitEthernet0/0"),
            NodeInterface::new("ghost-node", "eth0"),
        ));

    let host = HostEndpoint::new("host1", "eth0")
        .with_ipv4(v4(198, 51, 100, 10, 24))
        .with_vrf("BLUE");

    NetworkSnapshot::new()
        .with_device("edge-r1", NeutralDeviceConfig::new(r1, r1_residual))
        .with_device("edge-r2", NeutralDeviceConfig::from_model(r2))
        .with_device("core-fw1", NeutralDeviceConfig::new(fw1, fw1_residual))
        .with_device("edge-r3", NeutralDeviceConfig::from_model(r3))
        .with_host(host)
        .with_layer1(l1)
}

// ---------------------------------------------------------------------------
// Specifier parser & 6 resolution questions tests
// ---------------------------------------------------------------------------

#[test]
fn specifier_parser_valid_expressions() {
    let valid = [
        "/.*edge.*/",
        "@enter(edge-r1[GigabitEthernet0/0])",
        "@vrf(BLUE) & @role(router)",
        "(/.*edge.*/, core-fw1) \\ edge-r3",
        "/(?i)EDGE-R[0-9]{1,2}/",
        "/^edge-r\\d+$/",
        "/edge-r[^9]+/",
        "/edge-r(1|2)/",
    ];
    for expr in valid {
        assert!(parse_specifier(expr).is_ok(), "expected valid: {expr}");
    }
}

#[test]
fn specifier_parser_invalid_expressions() {
    let invalid = [
        "",
        "   ",
        "/unclosed",
        "(edge-r1",
        "edge-r1[Gi0/0",
        "@unknown(foo)",
        "@role foo",
        "@role(router",
        "edge-r1 )",
        "/*invalid/",
        "/[unclosed/",
        "/a{5,2}/",
    ];
    for expr in invalid {
        assert!(parse_specifier(expr).is_err(), "expected error: {expr}");
    }
}

#[test]
fn resolve_node_specifier_all_operators() {
    let snap = build_rich_snapshot();

    // Regex
    let t = ResolveNodeSpecifierQuestion::new("/.*edge.*/")
        .execute(&snap)
        .expect("regex node spec");
    let nodes: Vec<&str> = t
        .rows()
        .iter()
        .filter_map(|r| r.get("node").and_then(AnswerValue::as_str))
        .collect();
    assert_eq!(nodes, vec!["edge-r1", "edge-r2", "edge-r3"]);

    // Union + difference + role
    let t2 = ResolveNodeSpecifierQuestion::new("@role(router) \\ edge-r3, @role(firewall)")
        .execute(&snap)
        .expect("role + diff + union");
    let nodes2: Vec<&str> = t2
        .rows()
        .iter()
        .filter_map(|r| r.get("node").and_then(AnswerValue::as_str))
        .collect();
    assert_eq!(nodes2, vec!["core-fw1", "edge-r1", "edge-r2"]);

    // Intersection with @vrf
    let t3 = ResolveNodeSpecifierQuestion::new("/.*edge.*/ & @vrf(BLUE)")
        .execute(&snap)
        .expect("intersection with @vrf");
    let nodes3: Vec<&str> = t3
        .rows()
        .iter()
        .filter_map(|r| r.get("node").and_then(AnswerValue::as_str))
        .collect();
    assert_eq!(nodes3, vec!["edge-r1"]);

    // @in is invalid in node specifier
    assert!(
        ResolveNodeSpecifierQuestion::new("@in(edge-r1)")
            .execute(&snap)
            .is_err()
    );
}

#[test]
fn resolve_interface_and_location_specifiers() {
    let snap = build_rich_snapshot();

    // Bracket + regex + with_nodes
    let t = ResolveInterfaceSpecifierQuestion::new("/edge-r.*/[/GigabitEthernet.*/]")
        .with_nodes("edge-r1, edge-r2")
        .execute(&snap)
        .expect("interface spec");
    let ifaces: Vec<&str> = t
        .rows()
        .iter()
        .filter_map(|r| r.get("interface").and_then(AnswerValue::as_str))
        .collect();
    assert_eq!(
        ifaces,
        vec![
            "edge-r1[GigabitEthernet0/0]",
            "edge-r1[GigabitEthernet0/1]",
            "edge-r2[GigabitEthernet0/0]",
        ]
    );

    // @vrf(BLUE) interfaces
    let t_vrf = ResolveInterfaceSpecifierQuestion::new("@vrf(BLUE)")
        .execute(&snap)
        .expect("vrf iface spec");
    let vrf_ifaces: Vec<&str> = t_vrf
        .rows()
        .iter()
        .filter_map(|r| r.get("interface").and_then(AnswerValue::as_str))
        .collect();
    assert_eq!(
        vrf_ifaces,
        vec!["edge-r1[GigabitEthernet0/1]", "host1[eth0]"]
    );

    // Location specifier with @enter and union
    let loc_t = ResolveLocationSpecifierQuestion::new(
        "@enter(edge-r1[GigabitEthernet0/0]), edge-r2[GigabitEthernet0/0]",
    )
    .execute(&snap)
    .expect("location spec");
    assert_eq!(loc_t.len(), 2);
    let locs: Vec<(&str, &str)> = loc_t
        .rows()
        .iter()
        .map(|r| {
            (
                r.get("location")
                    .and_then(AnswerValue::as_str)
                    .unwrap_or(""),
                r.get("location_type")
                    .and_then(AnswerValue::as_str)
                    .unwrap_or(""),
            )
        })
        .collect();
    assert!(locs.contains(&("@enter(edge-r1[GigabitEthernet0/0])", "interface_link")));
    assert!(locs.contains(&("edge-r2[GigabitEthernet0/0]", "interface")));

    // IPs of location specifier
    let ips_loc = ResolveIpsOfLocationSpecifierQuestion::new(
        "@enter(edge-r1[GigabitEthernet0/0]), edge-r1[Loopback0]",
    )
    .execute(&snap)
    .expect("ips of location");
    assert_eq!(ips_loc.len(), 2);
    let lo_row = ips_loc
        .rows()
        .iter()
        .find(|r| r.get("interface").and_then(AnswerValue::as_str) == Some("Loopback0"))
        .expect("Loopback0 row");
    assert_eq!(
        lo_row.get("ips"),
        Some(&AnswerValue::List(vec![AnswerValue::String(
            "203.0.113.1".to_string()
        )]))
    );
}

#[test]
fn resolve_ip_and_filter_specifiers() {
    let snap = build_rich_snapshot();

    // IP CIDR difference & intersection & range & IPv6
    let ip_t = ResolveIpSpecifierQuestion::new(
        "(192.0.2.0/30 \\ 192.0.2.2-192.0.2.3), (2001:db8:1::/64 & edge-r1)",
    )
    .execute(&snap)
    .expect("ip spec");
    let spaces: Vec<&str> = ip_t
        .rows()
        .iter()
        .filter_map(|r| r.get("ip_space").and_then(AnswerValue::as_str))
        .collect();
    assert_eq!(spaces, vec!["192.0.2.0/31", "2001:db8:1::1"]);

    // IPv6 range difference
    let v6_diff = ResolveIpSpecifierQuestion::new("2001:db8::1-2001:db8::4 \\ 2001:db8::2")
        .execute(&snap)
        .expect("v6 range diff");
    assert_eq!(v6_diff.len(), 2);

    // Filter specifier: @in, @out, regex, bracket, with_nodes
    let f_in = ResolveFilterSpecifierQuestion::new("@in(edge-r1[GigabitEthernet0/0])")
        .execute(&snap)
        .expect("filter @in");
    assert_eq!(f_in.len(), 2); // EDGE_IN (ipv4) + EDGE_V6_IN (ipv6)

    let f_out = ResolveFilterSpecifierQuestion::new("@out(edge-r1[GigabitEthernet0/0])")
        .execute(&snap)
        .expect("filter @out");
    assert_eq!(f_out.len(), 1);
    assert_eq!(
        f_out.rows()[0]
            .get("filter_name")
            .and_then(AnswerValue::as_str),
        Some("EDGE_OUT")
    );

    let f_regex = ResolveFilterSpecifierQuestion::new("/EDGE_.*/ \\ edge-r2[EDGE_IN]")
        .with_nodes("edge-r1")
        .execute(&snap)
        .expect("filter regex diff");
    assert_eq!(f_regex.len(), 3);

    // @enter invalid in filter specifier
    assert!(
        ResolveFilterSpecifierQuestion::new("@enter(edge-r1[GigabitEthernet0/0])")
            .execute(&snap)
            .is_err()
    );
}

// ---------------------------------------------------------------------------
// Diagnostics / Unknowns Ledger tests
// ---------------------------------------------------------------------------

#[test]
fn diagnostics_and_unknowns_ledger_questions() {
    let snap = build_rich_snapshot();

    // 1. FileParseStatusQuestion
    let mut custom_names = BTreeMap::new();
    custom_names.insert("edge-r1".to_string(), "routers/edge-r1.cfg".to_string());
    let fps = FileParseStatusQuestion::new()
        .with_file_names(custom_names)
        .execute(&snap);
    assert_eq!(fps.len(), 4);
    let r1_row = fps
        .rows()
        .iter()
        .find(|r| r.get("File_Name").and_then(AnswerValue::as_str) == Some("routers/edge-r1.cfg"))
        .expect("edge-r1 row");
    assert_eq!(
        r1_row.get("Status").and_then(AnswerValue::as_str),
        Some("PARTIALLY_UNRECOGNIZED")
    );
    assert_eq!(
        r1_row.get("Residual_Lines").and_then(AnswerValue::as_u64),
        Some(4)
    );
    let r2_row = fps
        .rows()
        .iter()
        .find(|r| r.get("File_Name").and_then(AnswerValue::as_str) == Some("configs/edge-r2.cfg"))
        .expect("edge-r2 row");
    assert_eq!(
        r2_row.get("Status").and_then(AnswerValue::as_str),
        Some("PASSED")
    );
    assert_eq!(
        r2_row.get("Residual_Lines").and_then(AnswerValue::as_u64),
        Some(0)
    );

    // 2. InitIssuesQuestion
    let issues = InitIssuesQuestion::new().execute(&snap);
    let issue_types: Vec<&str> = issues
        .rows()
        .iter()
        .filter_map(|r| r.get("type").and_then(AnswerValue::as_str))
        .collect();
    assert!(issue_types.contains(&"parse_warning"));
    assert!(issue_types.contains(&"undefined_reference"));
    assert!(issue_types.contains(&"layer1_unknown_endpoint"));

    // 3. ParseWarningQuestion
    let pw = ParseWarningQuestion::new()
        .with_nodes(vec!["edge-r1".to_string()])
        .execute(&snap);
    assert_eq!(pw.len(), 4);

    // 4. ViConversionStatusQuestion
    let vcs = ViConversionStatusQuestion::new().execute(&snap);
    assert_eq!(vcs.len(), 4);
    let r3_vcs = vcs
        .rows()
        .iter()
        .find(|r| r.get("node").and_then(AnswerValue::as_str) == Some("edge-r3"))
        .expect("edge-r3 vi status");
    assert_eq!(
        r3_vcs.get("status").and_then(AnswerValue::as_str),
        Some("PASS")
    );
    let r1_vcs = vcs
        .rows()
        .iter()
        .find(|r| r.get("node").and_then(AnswerValue::as_str) == Some("edge-r1"))
        .expect("edge-r1 vi status");
    assert_eq!(
        r1_vcs.get("status").and_then(AnswerValue::as_str),
        Some("PASS_WITH_WARNINGS")
    );

    // 5. ViConversionWarningQuestion
    let vcw = ViConversionWarningQuestion::new().execute(&snap);
    let warn_types: Vec<&str> = vcw
        .rows()
        .iter()
        .filter_map(|r| r.get("type").and_then(AnswerValue::as_str))
        .collect();
    assert!(warn_types.contains(&"unmodeled_residual_line"));
    assert!(warn_types.contains(&"bgp_missing_remote_as"));
}

// ---------------------------------------------------------------------------
// Structures & Node/Interface Properties tests
// ---------------------------------------------------------------------------

#[test]
fn structures_and_properties_questions() {
    let snap = build_rich_snapshot();

    // 6. DefinedStructuresQuestion
    let def = DefinedStructuresQuestion::new()
        .with_nodes(vec!["edge-r1".to_string()])
        .with_structure_types(vec!["ipv4_acl".to_string()])
        .execute(&snap);
    assert_eq!(def.len(), 2);

    // 7. ReferencedStructuresQuestion (derived StructureGraph + explicit references)
    let refs = ReferencedStructuresQuestion::new()
        .with_nodes(vec!["edge-r1".to_string()])
        .execute(&snap);
    assert!(refs.len() >= 2);
    assert!(refs.rows().iter().any(|r| {
        r.get("structure_name").and_then(AnswerValue::as_str) == Some("EDGE_IN")
            && r.get("is_defined").and_then(AnswerValue::as_bool) == Some(true)
    }));
    assert!(refs.rows().iter().any(|r| {
        r.get("structure_name").and_then(AnswerValue::as_str) == Some("MISSING_ACL")
            && r.get("is_defined").and_then(AnswerValue::as_bool) == Some(false)
    }));

    // 8. NamedStructuresQuestion
    let named = NamedStructuresQuestion::new()
        .with_structure_types(vec!["prefix_list".to_string()])
        .with_names(vec!["PL_CORP".to_string()])
        .execute(&snap);
    assert_eq!(named.len(), 2);

    // 9. NodePropertiesQuestion
    let np = NodePropertiesQuestion::new()
        .with_nodes(vec!["edge-r1".to_string()])
        .execute(&snap);
    assert_eq!(np.len(), 1);
    assert_eq!(
        np.rows()[0]
            .get("device_role")
            .and_then(AnswerValue::as_str),
        Some("router")
    );
    assert_eq!(
        np.rows()[0]
            .get("bgp_process_count")
            .and_then(AnswerValue::as_u64),
        Some(1)
    );
}

#[test]
fn interface_mtu_vlan_evpn_and_layer1_questions() {
    let snap = build_rich_snapshot();

    // 10. InterfaceMtuQuestion with all 5 comparators
    assert_eq!(MtuComparator::parse("<").expect("<"), MtuComparator::Lt);
    assert_eq!(MtuComparator::parse("<=").expect("<="), MtuComparator::Le);
    assert_eq!(MtuComparator::parse("==").expect("=="), MtuComparator::Eq);
    assert_eq!(MtuComparator::parse(">=").expect(">="), MtuComparator::Ge);
    assert_eq!(MtuComparator::parse(">").expect(">"), MtuComparator::Gt);
    assert!(MtuComparator::parse("!=").is_err());
    assert_eq!(MtuComparator::Ge.as_str(), ">=");

    let lt_1500 = InterfaceMtuQuestion::new(1500, MtuComparator::Lt).execute(&snap);
    assert_eq!(lt_1500.len(), 1);
    assert_eq!(
        lt_1500.rows()[0]
            .get("interface")
            .and_then(AnswerValue::as_str),
        Some("edge-r2[Ethernet1]")
    );

    let gt_1500 = InterfaceMtuQuestion::new(1500, MtuComparator::Gt).execute(&snap);
    assert_eq!(gt_1500.len(), 1);
    assert_eq!(
        gt_1500.rows()[0].get("mtu").and_then(AnswerValue::as_u64),
        Some(9000)
    );

    let eq_9000 = InterfaceMtuQuestion::new(9000, MtuComparator::Eq)
        .with_default_mtu(1500)
        .execute(&snap);
    assert_eq!(eq_9000.len(), 1);
}

#[test]
fn vlan_evpn_and_layer1_questions() {
    let snap = build_rich_snapshot();

    // 11. SwitchedVlanPropertiesQuestion
    let svlan = SwitchedVlanPropertiesQuestion::new()
        .with_vlans(vec![10])
        .execute(&snap);
    assert_eq!(svlan.len(), 1);
    assert_eq!(
        svlan.rows()[0].get("svi").and_then(AnswerValue::as_str),
        Some("Vlan10")
    );
    assert_eq!(
        svlan.rows()[0]
            .get("vxlan_vni")
            .and_then(AnswerValue::as_u64),
        Some(10010)
    );

    // 12. EvpnL3VniPropertiesQuestion
    let l3vni = EvpnL3VniPropertiesQuestion::new()
        .with_vnis(vec![50100])
        .execute(&snap);
    assert_eq!(l3vni.len(), 1);
    assert_eq!(
        l3vni.rows()[0].get("vtep_ip").and_then(AnswerValue::as_str),
        Some("203.0.113.1")
    );
    assert_eq!(
        l3vni.rows()[0].get("vrf").and_then(AnswerValue::as_str),
        Some("BLUE")
    );

    // 13. UserProvidedLayer1EdgesQuestion
    let l1_q = UserProvidedLayer1EdgesQuestion::new().execute(&snap);
    assert_eq!(l1_q.len(), 4);
    let active_count = l1_q
        .rows()
        .iter()
        .filter(|r| r.get("active").and_then(AnswerValue::as_bool) == Some(true))
        .count();
    assert_eq!(active_count, 2); // bidirectional edge between r1 Gi0/0 and r2 Gi0/0
}

// ---------------------------------------------------------------------------
// Protocol & Appliance Properties tests
// ---------------------------------------------------------------------------

#[test]
fn protocol_and_appliance_questions() {
    let snap = build_rich_snapshot();
    let dp = Dataplane::from_snapshot(&snap);

    // 14. BgpProcessConfigurationQuestion
    let bgp_proc = BgpProcessConfigurationQuestion::new().execute(&snap);
    assert_eq!(bgp_proc.len(), 2);

    // 15. BgpPeerConfigurationQuestion
    let bgp_peer = BgpPeerConfigurationQuestion::new()
        .with_nodes(vec!["edge-r1".to_string()])
        .execute(&snap);
    assert_eq!(bgp_peer.len(), 1);
    assert_eq!(
        bgp_peer.rows()[0]
            .get("has_password")
            .and_then(AnswerValue::as_bool),
        Some(true)
    );

    // 16. BgpSessionStatusQuestion
    let bgp_status = BgpSessionStatusQuestion::new().execute(&dp);
    assert!(bgp_status.rows().iter().any(|r| {
        r.get("node").and_then(AnswerValue::as_str) == Some("edge-r1")
            && r.get("established_status").and_then(AnswerValue::as_str) == Some("ESTABLISHED")
    }));
    assert!(bgp_status.rows().iter().any(|r| {
        r.get("node").and_then(AnswerValue::as_str) == Some("edge-r2")
            && r.get("established_status").and_then(AnswerValue::as_str) == Some("NOT_COMPATIBLE")
    }));

    // 17-19. OSPF Process / Area / Interface Configuration
    let ospf_proc = OspfProcessConfigurationQuestion::new().execute(&snap);
    assert_eq!(ospf_proc.len(), 1);

    let ospf_area = OspfAreaConfigurationQuestion::new().execute(&snap);
    assert_eq!(ospf_area.len(), 2);
    assert!(ospf_area.rows().iter().any(|r| {
        r.get("area").and_then(AnswerValue::as_str) == Some("0.0.0.10")
            && r.get("area_type").and_then(AnswerValue::as_str) == Some("STUB")
    }));

    let ospf_iface = OspfInterfaceConfigurationQuestion::new().execute(&snap);
    assert_eq!(ospf_iface.len(), 2);
    assert!(ospf_iface.rows().iter().any(|r| {
        r.get("interface").and_then(AnswerValue::as_str) == Some("edge-r1[GigabitEthernet0/0]")
            && r.get("ospf_cost").and_then(AnswerValue::as_u64) == Some(20)
    }));
}

#[test]
fn appliance_aaa_and_snmp_questions() {
    let snap = build_rich_snapshot();
    let dp = Dataplane::from_snapshot(&snap);

    // 21-22. F5 BIG-IP & A10 Virtual Server Configuration
    let f5 = F5BigipVipConfigurationQuestion::new()
        .with_vips(vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 50))])
        .execute(&dp);
    assert_eq!(f5.len(), 1);
    assert_eq!(
        f5.rows()[0]
            .get("virtual_endpoint")
            .and_then(AnswerValue::as_str),
        Some("203.0.113.50:443")
    );
    assert_eq!(
        f5.rows()[0].get("snat").and_then(AnswerValue::as_str),
        Some("automap")
    );

    let a10 = A10VirtualServerConfigurationQuestion::new().execute(&dp);
    assert_eq!(a10.len(), 1);
    assert_eq!(
        a10.rows()[0]
            .get("virtual_server_type")
            .and_then(AnswerValue::as_str),
        Some("tcp")
    );
    assert_eq!(
        a10.rows()[0]
            .get("service_group")
            .and_then(AnswerValue::as_str),
        Some("web-pool")
    );

    // 23. AaaAuthenticationLoginQuestion
    let aaa = AaaAuthenticationLoginQuestion::new().execute(&snap);
    assert_eq!(aaa.len(), 3);
    assert!(aaa.rows().iter().any(|r| {
        r.get("node").and_then(AnswerValue::as_str) == Some("edge-r1")
            && r.get("list_name").and_then(AnswerValue::as_str) == Some("CONSOLE")
            && r.get("allows_none").and_then(AnswerValue::as_bool) == Some(true)
    }));
    assert!(aaa.rows().iter().any(|r| {
        r.get("node").and_then(AnswerValue::as_str) == Some("core-fw1")
            && r.get("allows_none").and_then(AnswerValue::as_bool) == Some(false)
    }));

    // 24. SnmpCommunityClientsQuestion
    let snmp_table = SnmpCommunityClientsQuestion::new().execute(&snap);
    assert_eq!(snmp_table.len(), 3);
    assert!(snmp_table.rows().iter().any(|r| {
        r.get("community").and_then(AnswerValue::as_str) == Some("private")
            && r.get("access_mode").and_then(AnswerValue::as_str) == Some("rw")
            && r.get("unrestricted").and_then(AnswerValue::as_bool) == Some(true)
    }));
    assert!(snmp_table.rows().iter().any(|r| {
        r.get("community").and_then(AnswerValue::as_str) == Some("corp-ro")
            && r.get("client_filter").and_then(AnswerValue::as_str) == Some("192.0.2.0/24")
            && r.get("unrestricted").and_then(AnswerValue::as_bool) == Some(false)
    }));
}

#[test]
fn ipsec_session_status_established_mismatch_and_missing() {
    let mut a = NeutralConfig::new();
    let mut a_wan = NeutralInterface::new("GigabitEthernet0/0");
    a_wan.l3_mut().ipv4_addresses.push(v4(192, 0, 2, 1, 30));
    a.interfaces.insert("GigabitEthernet0/0".to_string(), a_wan);

    let mut a_tun0 = NeutralInterface::new("Tunnel0");
    a_tun0.l3_mut().ipv4_addresses.push(v4(198, 51, 100, 1, 30));
    a_tun0.tunnel = Some(Box::new(TunnelConfig {
        source_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
        destination_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2))),
        tunnel_key: None,
        ipsec_profile: Some("PROF1".to_string()),
        pre_shared_key: Some(SecretValue::new("shared-psk")),
    }));
    a.interfaces.insert("Tunnel0".to_string(), a_tun0);

    let mut a_tun1 = NeutralInterface::new("Tunnel1");
    a_tun1.tunnel = Some(Box::new(TunnelConfig {
        source_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
        destination_ip: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 99))),
        tunnel_key: None,
        ipsec_profile: Some("PROF1".to_string()),
        pre_shared_key: Some(SecretValue::new("orphan-psk")),
    }));
    a.interfaces.insert("Tunnel1".to_string(), a_tun1);

    let mut a_tun2 = NeutralInterface::new("Tunnel2");
    a_tun2.tunnel = Some(Box::new(TunnelConfig {
        source_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
        destination_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 6))),
        tunnel_key: None,
        ipsec_profile: Some("PROF1".to_string()),
        pre_shared_key: Some(SecretValue::new("psk-alpha")),
    }));
    a.interfaces.insert("Tunnel2".to_string(), a_tun2);

    let mut b = NeutralConfig::new();
    let mut b_wan = NeutralInterface::new("GigabitEthernet0/0");
    b_wan.l3_mut().ipv4_addresses.push(v4(192, 0, 2, 2, 30));
    b.interfaces.insert("GigabitEthernet0/0".to_string(), b_wan);

    let mut b_tun0 = NeutralInterface::new("Tunnel0");
    b_tun0.l3_mut().ipv4_addresses.push(v4(198, 51, 100, 2, 30));
    b_tun0.tunnel = Some(Box::new(TunnelConfig {
        source_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2))),
        destination_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
        tunnel_key: None,
        ipsec_profile: Some("PROF1".to_string()),
        pre_shared_key: Some(SecretValue::new("shared-psk")),
    }));
    b.interfaces.insert("Tunnel0".to_string(), b_tun0);

    let mut c = NeutralConfig::new();
    let mut c_tun2 = NeutralInterface::new("Tunnel2");
    c_tun2.tunnel = Some(Box::new(TunnelConfig {
        source_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 6))),
        destination_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
        tunnel_key: None,
        ipsec_profile: Some("PROF1".to_string()),
        pre_shared_key: Some(SecretValue::new("psk-beta")),
    }));
    c.interfaces.insert("Tunnel2".to_string(), c_tun2);

    let snap = NetworkSnapshot::new()
        .with_device("gw-a", NeutralDeviceConfig::from_model(a))
        .with_device("gw-b", NeutralDeviceConfig::from_model(b))
        .with_device("gw-c", NeutralDeviceConfig::from_model(c));
    let dp = Dataplane::from_snapshot(&snap);

    let res = IpsecSessionStatusQuestion::new()
        .with_nodes(vec!["gw-a".to_string()])
        .execute(&dp);
    assert_eq!(res.len(), 3);

    let status_for = |iface: &str| -> Option<&str> {
        res.rows()
            .iter()
            .find(|r| r.get("node_interface").and_then(AnswerValue::as_str) == Some(iface))
            .and_then(|r| r.get("status").and_then(AnswerValue::as_str))
    };
    assert_eq!(status_for("Tunnel0"), Some("IPSEC_SESSION_ESTABLISHED"));
    assert_eq!(status_for("Tunnel1"), Some("MISSING_END_POINT"));
    assert_eq!(status_for("Tunnel2"), Some("IKE_PHASE1_FAILED"));
}

// ---------------------------------------------------------------------------
// Consistency / Outliers tests
// ---------------------------------------------------------------------------

#[test]
fn outliers_and_compare_same_name_questions() {
    let snap = build_rich_snapshot();

    // 25. OutliersQuestion: core-fw1 deviates from 3-router majority on ip_forwarding, device_role, stp_mode
    let outliers = OutliersQuestion::new()
        .with_properties(vec![
            "ip_forwarding".to_string(),
            "device_role".to_string(),
            "stp_mode".to_string(),
        ])
        .execute(&snap);
    assert_eq!(outliers.len(), 3);
    for row in outliers.rows() {
        assert_eq!(
            row.get("node").and_then(AnswerValue::as_str),
            Some("core-fw1")
        );
        assert_eq!(
            row.get("majority_count").and_then(AnswerValue::as_u64),
            Some(3)
        );
        assert_eq!(
            row.get("cohort_size").and_then(AnswerValue::as_u64),
            Some(4)
        );
    }

    // Cohort smaller than min_cohort_size returns empty
    let high_min = OutliersQuestion::new()
        .with_min_cohort_size(10)
        .execute(&snap);
    assert!(high_min.is_empty());

    // 26. CompareSameNameQuestion: EDGE_IN differs between edge-r1 & edge-r2; PL_CORP is identical
    let all_cmp = CompareSameNameQuestion::new().execute(&snap);
    assert_eq!(all_cmp.len(), 2);

    let diff_only = CompareSameNameQuestion::new()
        .with_only_different(true)
        .execute(&snap);
    assert_eq!(diff_only.len(), 1);
    assert_eq!(
        diff_only.rows()[0]
            .get("structure_name")
            .and_then(AnswerValue::as_str),
        Some("EDGE_IN")
    );
    assert_eq!(
        diff_only.rows()[0]
            .get("consistent")
            .and_then(AnswerValue::as_bool),
        Some(false)
    );
    assert_eq!(
        diff_only.rows()[0]
            .get("equivalence_class_count")
            .and_then(AnswerValue::as_u64),
        Some(2)
    );
}

#[test]
fn specifier_edge_cases_and_set_algebra() {
    let snap = build_rich_snapshot();

    // Regex escapes, quantifiers, case-insensitivity, and character classes
    let re_cases = [
        "/\\w+-r\\d{1}/",
        "/\\D+1/",
        "/\\S+/",
        "/(?i)EDGE-R[1-2]/",
        "/edge-r1?/",
        "/edge-r[0-9]{1,}/",
        "/edge\\/none/",
        "/[a-z\\-]+/",
    ];
    for pat in re_cases {
        let _ = ResolveNodeSpecifierQuestion::new(pat)
            .execute(&snap)
            .expect("regex node eval");
    }

    // Regex parse errors
    for bad in [
        "/abc\\/", "/a{1/", "/a{x}/", "/[a-z\\/", "/(abc/", "edge-r1[",
    ] {
        assert!(parse_specifier(bad).is_err(), "expected err: {bad}");
    }

    // Wildcards & set operations across interfaces, locations, filters, and IPs
    assert!(
        !ResolveNodeSpecifierQuestion::new("*")
            .execute(&snap)
            .expect("*")
            .is_empty()
    );
    assert!(
        !ResolveNodeSpecifierQuestion::new("@enter(edge-r1[GigabitEthernet0/0])")
            .execute(&snap)
            .expect("@enter node")
            .is_empty()
    );
    assert!(
        !ResolveInterfaceSpecifierQuestion::new("* \\ (@role(firewall), edge-r3) & @role(router)")
            .execute(&snap)
            .expect("iface ops")
            .is_empty()
    );
    assert!(
        !ResolveInterfaceSpecifierQuestion::new("@enter(edge-r1[GigabitEthernet0/0])")
            .execute(&snap)
            .expect("iface @enter")
            .is_empty()
    );
    assert!(
        ResolveInterfaceSpecifierQuestion::new("@in(edge-r1)")
            .execute(&snap)
            .is_err()
    );
    assert!(
        !ResolveLocationSpecifierQuestion::new(
            "(edge-r1[GigabitEthernet0/0], edge-r2[GigabitEthernet0/0]) \\ edge-r2[GigabitEthernet0/0]",
        )
        .execute(&snap)
        .expect("loc diff")
        .is_empty()
    );
    assert!(
        !ResolveLocationSpecifierQuestion::new("edge-r1 & edge-r1[Loopback0]")
            .execute(&snap)
            .expect("loc inter")
            .is_empty()
    );
    assert!(
        !ResolveFilterSpecifierQuestion::new("* & (@role(router), @vrf(BLUE)) \\ edge-r2")
            .execute(&snap)
            .expect("filter ops")
            .is_empty()
    );

    // IPv4/IPv6 set algebra (union, intersection, difference, ranges)
    let v4_ops = ResolveIpSpecifierQuestion::new(
        "(192.0.2.1-192.0.2.10 & 192.0.2.0/28) \\ 192.0.2.5, 198.51.100.1",
    )
    .execute(&snap)
    .expect("v4 ops");
    assert!(!v4_ops.is_empty());

    let v6_ops = ResolveIpSpecifierQuestion::new(
        "(2001:db8::/126 & 2001:db8::1-2001:db8::3), 2001:db8:2::/64",
    )
    .execute(&snap)
    .expect("v6 ops");
    assert!(!v6_ops.is_empty());
}

#[test]
#[allow(clippy::too_many_lines)]
fn introspection_builder_filters_and_edge_branches() {
    let mut snap = build_rich_snapshot();

    // Add a device with trunk VLAN, NSSA OSPF area, undefined VRF, undefined LB pool,
    // UDP/ICMP/None VIPs, and Pool SNAT.
    let mut extra = NeutralConfig::new();
    extra.system.hostname = Some("extra-sw1".to_string());
    let mut v20 = NeutralVlan::new(20);
    v20.name = Some("TRUNK_VLAN".to_string());
    extra.switching_mut().vlans.insert(20, v20);

    let mut trunk = NeutralInterface::new("Ethernet1");
    trunk.l3_mut().vrf = Some("UNDEF_VRF".to_string());
    trunk.l2_mut().mode = Some(SwitchportMode::Trunk);
    trunk.l2_mut().native_vlan = Some(20);
    trunk.l2_mut().allowed_vlans.insert(20);
    extra.interfaces.insert("Ethernet1".to_string(), trunk);

    let mut ospf = OspfProcess::new("2");
    ospf.passive_interface_default = true;
    ospf.areas.insert(
        20,
        OspfArea {
            id: 20,
            stub: false,
            nssa: true,
        },
    );
    extra.routing.ospf_processes.push(ospf);

    let mut vs_udp = VirtualServer::new(
        "dns-vip",
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 60)),
        "missing-pool",
    );
    vs_udp.protocol = Some(17);
    vs_udp.snat = SnatMode::Pool(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 61)));
    extra
        .services_mut()
        .virtual_servers
        .insert("dns-vip".to_string(), vs_udp);

    let mut vs_icmp = VirtualServer::new(
        "icmp-vip",
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 62)),
        "missing-pool",
    );
    vs_icmp.protocol = Some(1);
    extra
        .services_mut()
        .virtual_servers
        .insert("icmp-vip".to_string(), vs_icmp);

    let mut vs_any = VirtualServer::new(
        "any-vip",
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 63)),
        "missing-pool",
    );
    vs_any.protocol = None;
    extra
        .services_mut()
        .virtual_servers
        .insert("any-vip".to_string(), vs_any);

    extra
        .management_mut()
        .observability
        .snmp
        .communities
        .push(SnmpCommunity {
            community: SecretValue::new("rw-comm"),
            access_mode: "rw".to_string(),
            client_filter: Some("198.51.100.0/24".to_string()),
        });
    let extra_res = residual_from_lines(
        Platform::JuniperJunos,
        &["snmp community rw-comm authorization read-write clients 198.51.100.0/24"],
    );
    snap = snap.with_device("extra-sw1", NeutralDeviceConfig::new(extra, extra_res));
    let dp = Dataplane::from_snapshot(&snap);

    // Exercise all MtuComparator variants
    for (sym, cmp) in [
        ("<", MtuComparator::Lt),
        ("<=", MtuComparator::Le),
        ("==", MtuComparator::Eq),
        (">=", MtuComparator::Ge),
        (">", MtuComparator::Gt),
    ] {
        assert_eq!(cmp.as_str(), sym);
        let _ = InterfaceMtuQuestion::new(1500, cmp)
            .with_nodes(vec!["edge-r1".to_string()])
            .execute(&snap);
    }

    // Warnings on extra-sw1: undefined_vrf + undefined_lb_pool + unmodeled_residual_line
    let vcw = ViConversionWarningQuestion::new()
        .with_nodes(vec!["extra-sw1".to_string()])
        .execute(&snap);
    assert!(vcw.len() >= 3);

    // Builder filters across remaining questions
    assert_eq!(
        FileParseStatusQuestion::new()
            .with_nodes(vec!["extra-sw1".to_string()])
            .execute(&snap)
            .len(),
        1
    );
    assert!(
        !InitIssuesQuestion::new()
            .with_nodes(vec!["edge-r1".to_string()])
            .execute(&snap)
            .is_empty()
    );
    assert_eq!(
        ViConversionStatusQuestion::new()
            .with_nodes(vec!["extra-sw1".to_string()])
            .execute(&snap)
            .len(),
        1
    );
    assert_eq!(
        SwitchedVlanPropertiesQuestion::new()
            .with_nodes(vec!["extra-sw1".to_string()])
            .execute(&snap)
            .len(),
        1
    );
    assert_eq!(
        OspfAreaConfigurationQuestion::new()
            .with_nodes(vec!["extra-sw1".to_string()])
            .execute(&snap)
            .len(),
        1
    );
    assert!(
        !BgpSessionStatusQuestion::new()
            .with_status(vec!["ESTABLISHED".to_string()])
            .execute(&dp)
            .is_empty()
    );
    assert_eq!(
        A10VirtualServerConfigurationQuestion::new()
            .with_nodes(vec!["extra-sw1".to_string()])
            .with_vips(vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 60))])
            .execute(&dp)
            .len(),
        1
    );
    assert_eq!(
        SnmpCommunityClientsQuestion::new()
            .with_nodes(vec!["extra-sw1".to_string()])
            .with_communities(vec!["rw-comm".to_string()])
            .execute(&snap)
            .len(),
        1
    );
    assert_eq!(
        UserProvidedLayer1EdgesQuestion::new()
            .with_nodes(vec!["edge-r3".to_string()])
            .execute(&snap)
            .len(),
        1
    );
    assert_eq!(
        CompareSameNameQuestion::new()
            .with_nodes(vec!["edge-r1".to_string(), "edge-r2".to_string()])
            .with_structure_types(vec!["ipv4_acl".to_string()])
            .with_names(vec!["EDGE_IN".to_string()])
            .execute(&snap)
            .len(),
        1
    );
}

#[test]
fn ipsec_session_status_shutdown_and_non_ipsec_remote() {
    let mut a = NeutralConfig::new();
    let mut t_missing = NeutralInterface::new("Tunnel0");
    t_missing.tunnel = Some(Box::new(TunnelConfig {
        source_ip: None,
        destination_ip: None,
        tunnel_key: None,
        ipsec_profile: Some("P1".to_string()),
        pre_shared_key: None,
    }));
    a.interfaces.insert("Tunnel0".to_string(), t_missing);

    let mut t_down = NeutralInterface::new("Tunnel1");
    t_down.enabled = false;
    t_down.tunnel = Some(Box::new(TunnelConfig {
        source_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))),
        destination_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 11))),
        tunnel_key: None,
        ipsec_profile: Some("P1".to_string()),
        pre_shared_key: None,
    }));
    a.interfaces.insert("Tunnel1".to_string(), t_down);

    let mut t_rem_down = NeutralInterface::new("Tunnel2");
    t_rem_down.tunnel = Some(Box::new(TunnelConfig {
        source_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 12))),
        destination_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 13))),
        tunnel_key: None,
        ipsec_profile: Some("P1".to_string()),
        pre_shared_key: None,
    }));
    a.interfaces.insert("Tunnel2".to_string(), t_rem_down);

    let mut t_rem_gre = NeutralInterface::new("Tunnel3");
    t_rem_gre.tunnel = Some(Box::new(TunnelConfig {
        source_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 14))),
        destination_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 15))),
        tunnel_key: None,
        ipsec_profile: Some("P1".to_string()),
        pre_shared_key: None,
    }));
    a.interfaces.insert("Tunnel3".to_string(), t_rem_gre);

    let mut b = NeutralConfig::new();
    let mut b_down = NeutralInterface::new("Tunnel2");
    b_down.enabled = false;
    b_down.tunnel = Some(Box::new(TunnelConfig {
        source_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 13))),
        destination_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 12))),
        tunnel_key: None,
        ipsec_profile: Some("P1".to_string()),
        pre_shared_key: None,
    }));
    b.interfaces.insert("Tunnel2".to_string(), b_down);

    let mut b_gre = NeutralInterface::new("Tunnel3");
    b_gre.tunnel = Some(Box::new(TunnelConfig {
        source_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 15))),
        destination_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 14))),
        tunnel_key: Some(42),
        ipsec_profile: None,
        pre_shared_key: None,
    }));
    b.interfaces.insert("Tunnel3".to_string(), b_gre);

    let snap = NetworkSnapshot::new()
        .with_device("a", NeutralDeviceConfig::from_model(a))
        .with_device("b", NeutralDeviceConfig::from_model(b));
    let dp = Dataplane::from_snapshot(&snap);

    let all = IpsecSessionStatusQuestion::new()
        .with_nodes(vec!["a".to_string()])
        .execute(&dp);
    assert_eq!(all.len(), 4);

    let phase2_only = IpsecSessionStatusQuestion::new()
        .with_nodes(vec!["a".to_string()])
        .with_status(vec!["IPSEC_PHASE2_FAILED".to_string()])
        .execute(&dp);
    assert_eq!(phase2_only.len(), 2);
}
