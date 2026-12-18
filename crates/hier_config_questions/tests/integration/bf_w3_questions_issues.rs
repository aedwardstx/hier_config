//! Regression tests for Wave 3 Batfish Questions & Structure Hygiene issues:
//! - #5147: `DestinationReachabilityQuestion` allowlist-complement check
//! - #8926: F5 BIG-IP trunk definitions & references in structure hygiene
//! - #8653: Cisco Catalyst `system-cpp-*` `CoPP` ACLs in `undefined_references`
//! - #5829: `interface_type` column in `InterfacePropertiesQuestion`
//! - #5053: `TestFiltersQuestion` port-without-protocol diagnostics
//! - #4187: `best_path` indicator alongside ECMP routes in `BgpRibQuestion`
//! - #3367: Routing-policy structure references across all structure types
//! - #2646: Explicit `local_interface` in `BgpPeerConfigurationQuestion`
//! - #2719: `snapshot.file_parse_statuses()` wired into `FileParseStatusQuestion`

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};

use hier_config_codecs::lower_tree;
use hier_config_core::{Driver, Platform, Tree};
use hier_config_dataplane::{
    Dataplane, Flow, FlowDisposition, IpPrefix as HsIpPrefix, Ipv4Prefix as HsIpv4Prefix,
    PortRange as HsPortRange, StartLocation, TcpFlags, TraceHopStep,
};
use hier_config_ir::{
    AclAction, AclLine, AsPathAccessList, AsPathAccessListEntry, BgpNeighbor, BgpProcess,
    CommunityList, CommunityListEntry, DEFAULT_VRF, IpAccessList, IpPrefix as IrIpPrefix,
    IpProtocol, Ipv4Prefix as IrIpv4Prefix, NeutralConfig, NeutralDeviceConfig, NeutralInterface,
    PortRange as IrPortRange, PrefixList, PrefixListEntry, ResidualConfig, RoutePolicy,
    RoutePolicyAction, RoutePolicyStatement, StaticRoute, StaticRouteNextHop, StructureId,
    StructureKind, StructureRef, TcpFlags as IrTcpFlags, TunnelConfig,
};
use hier_config_questions::{
    AnswerValue, BgpPeerConfigurationQuestion, BgpRibQuestion, BidirectionalTracerouteQuestion,
    DefinedStructuresQuestion, DestinationReachabilityQuestion, FileParseStatusQuestion,
    HeaderConstraint, InitIssuesQuestion, InterfacePropertiesQuestion, QuestionError,
    ReachabilityQuestion, ReferencedStructuresQuestion, TestFiltersQuestion, TracerouteQuestion,
    UndefinedReferencesQuestion, UnusedStructuresQuestion,
};
use hier_config_topology::{
    HostEndpoint, Layer1Edge, Layer1Topology, NetworkSnapshot, NodeInterface,
    SnapshotFileParseStatus,
};

fn named_config(hostname: &str) -> NeutralConfig {
    let mut cfg = NeutralConfig::new();
    cfg.system.hostname = Some(hostname.to_string());
    cfg
}

fn v4_iface(name: &str, ip: Ipv4Addr, plen: u8) -> NeutralInterface {
    let mut iface = NeutralInterface::new(name);
    iface
        .l3_mut()
        .ipv4_addresses
        .push(IrIpv4Prefix::new(ip, plen).expect("valid v4 prefix"));
    iface
}

// ============================================================================
// #5147: DestinationReachabilityQuestion (allowlist-complement check)
// ============================================================================

#[test]
#[allow(clippy::too_many_lines)]
fn bf_5147_destination_reachability_allowlist_complement() {
    // r1 (10.0.0.1/30) --- r2 (10.0.0.2/30, Loopback0 10.20.0.10/32)
    // Ingress ACL on r2 Gi0/0 permits ONLY TCP/443 from 10.10.0.0/24 to 10.20.0.10/32.
    let mut r1 = named_config("r1");
    r1.interfaces.insert(
        "GigabitEthernet0/0".to_string(),
        v4_iface("GigabitEthernet0/0", Ipv4Addr::new(10, 0, 0, 1), 30),
    );
    r1.interfaces.insert(
        "Loopback0".to_string(),
        v4_iface("Loopback0", Ipv4Addr::new(10, 10, 0, 1), 24),
    );
    r1.routing.static_routes.push(StaticRoute {
        vrf: DEFAULT_VRF.to_string(),
        prefix: IrIpPrefix::V4(
            IrIpv4Prefix::new(Ipv4Addr::new(10, 20, 0, 10), 32).expect("dst prefix"),
        ),
        next_hop: StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        },
        admin_distance: None,
        tag: None,
        track_id: None,
        as_path: Vec::new(),
        color: None,
        color2: None,
        no_resolve: false,
    });

    let mut r2 = named_config("r2");
    let mut r2_gi0 = v4_iface("GigabitEthernet0/0", Ipv4Addr::new(10, 0, 0, 2), 30);
    r2_gi0.security_mut().ingress_ipv4_acl = Some("PROTECT_APP".to_string());
    r2.interfaces
        .insert("GigabitEthernet0/0".to_string(), r2_gi0);
    r2.interfaces.insert(
        "Loopback0".to_string(),
        v4_iface("Loopback0", Ipv4Addr::new(10, 20, 0, 10), 32),
    );
    r2.security_mut().ipv4_acls.insert(
        "PROTECT_APP".to_string(),
        IpAccessList {
            name: "PROTECT_APP".to_string(),
            lines: vec![
                AclLine {
                    sequence: Some(10),
                    name: Some("allow-https".to_string()),
                    action: AclAction::Permit,
                    protocol: IpProtocol::Tcp,
                    src_prefix: Some(
                        IrIpv4Prefix::new(Ipv4Addr::new(10, 10, 0, 0), 24).expect("src"),
                    ),
                    dst_prefix: Some(
                        IrIpv4Prefix::new(Ipv4Addr::new(10, 20, 0, 10), 32).expect("dst"),
                    ),
                    src_ports: Vec::new(),
                    dst_ports: vec![IrPortRange::single(443)],
                    src_object_group: None,
                    dst_object_group: None,
                    service_object_group: None,
                    icmp_type: None,
                    icmp_code: None,
                    tcp_flags: None,
                    log: false,
                    dscps: Vec::new(),
                    ttl: None,
                    tracked: false,
                    interface_match: None,
                },
                AclLine {
                    sequence: Some(20),
                    name: Some("deny-all".to_string()),
                    action: AclAction::Deny,
                    protocol: IpProtocol::Any,
                    src_prefix: None,
                    dst_prefix: None,
                    src_ports: Vec::new(),
                    dst_ports: Vec::new(),
                    src_object_group: None,
                    dst_object_group: None,
                    service_object_group: None,
                    icmp_type: None,
                    icmp_code: None,
                    tcp_flags: None,
                    log: false,
                    dscps: Vec::new(),
                    ttl: None,
                    tracked: false,
                    interface_match: None,
                },
            ],
        },
    );

    let l1 = Layer1Topology::new().with_edge(Layer1Edge::new(
        NodeInterface::new("r1", "GigabitEthernet0/0"),
        NodeInterface::new("r2", "GigabitEthernet0/0"),
    ));
    let snap = NetworkSnapshot::new()
        .with_device("r1", NeutralDeviceConfig::from_model(r1))
        .with_device("r2", NeutralDeviceConfig::from_model(r2))
        .with_layer1(l1);
    let dp = Dataplane::from_snapshot(&snap);

    let mut target = HeaderConstraint::ipv4();
    target.dst_prefixes.push(HsIpPrefix::V4(
        HsIpv4Prefix::new(Ipv4Addr::new(10, 20, 0, 10), 32).expect("target"),
    ));
    let mut allowed_https = HeaderConstraint::ipv4()
        .with_ip_protocol(6)
        .with_dst_port(HsPortRange::single(443));
    allowed_https.src_prefixes.push(HsIpPrefix::V4(
        HsIpv4Prefix::new(Ipv4Addr::new(10, 10, 0, 0), 24).expect("src"),
    ));
    allowed_https.dst_prefixes.push(HsIpPrefix::V4(
        HsIpv4Prefix::new(Ipv4Addr::new(10, 20, 0, 10), 32).expect("dst"),
    ));

    // Exact allowlist matches ACL -> compliant (0 unauthorized flows).
    let compliant_q = DestinationReachabilityQuestion::new(target.clone())
        .with_start_location(StartLocation::node_vrf("r1", DEFAULT_VRF))
        .with_allowed_flow(allowed_https);
    let compliant_table = compliant_q.execute(&dp).expect("execute compliant");
    assert!(
        compliant_table.is_empty(),
        "expected zero unauthorized flows, got {:?}",
        compliant_table.rows()
    );
    assert!(compliant_q.is_compliant(&dp).expect("is_compliant"));

    // Stricter allowlist (only TCP/8443 allowed) -> detects TCP/443 as unauthorized!
    let wrong_allow = HeaderConstraint::ipv4()
        .with_ip_protocol(6)
        .with_dst_port(HsPortRange::single(8443));
    let violation_q = DestinationReachabilityQuestion::new(target)
        .with_start_location(StartLocation::node_vrf("r1", DEFAULT_VRF))
        .with_allowed_flow(wrong_allow);
    let violation_table = violation_q.execute(&dp).expect("execute violation");
    assert!(
        !violation_table.is_empty(),
        "expected unauthorized TCP/443 witness flow"
    );
    assert!(!violation_q.is_compliant(&dp).expect("is_compliant"));
    let row = &violation_table.rows()[0];
    assert_eq!(
        row.get("status").and_then(AnswerValue::as_str),
        Some("UNAUTHORIZED_REACHABLE")
    );
    assert_eq!(
        row.get("disposition").and_then(AnswerValue::as_str),
        Some("accepted")
    );
}

// ============================================================================
// #8926: F5 BIG-IP trunk definitions & references in structure hygiene
// ============================================================================

#[test]
fn bf_8926_f5_bigip_trunk_structure_hygiene() {
    let mut tree = Tree::new(Driver::for_platform(Platform::Generic));
    let t1 = tree
        .add_child(tree.root, "net trunk /Common/trunk1 {", false, false)
        .expect("t1");
    let t1_if = tree
        .add_child(t1, "interfaces {", false, false)
        .expect("t1_if");
    tree.add_child(t1_if, "1.1", false, false).expect("1.1");
    tree.add_child(t1_if, "1.2", false, false).expect("1.2");

    let t2 = tree
        .add_child(tree.root, "net trunk /Common/unused_trunk {", false, false)
        .expect("t2");
    let t2_if = tree
        .add_child(t2, "interfaces {", false, false)
        .expect("t2_if");
    tree.add_child(t2_if, "1.3", false, false).expect("1.3");

    let vlan = tree
        .add_child(tree.root, "net vlan /Common/external {", false, false)
        .expect("vlan");
    let vlan_if = tree
        .add_child(vlan, "interfaces {", false, false)
        .expect("vlan_if");
    tree.add_child(vlan_if, "/Common/trunk1 {", false, false)
        .expect("ref trunk1");
    tree.add_child(vlan_if, "/Common/ghost_trunk {", false, false)
        .expect("ref ghost_trunk");
    // Physical hardware port 1.4 must NOT trigger an undefined reference.
    tree.add_child(vlan_if, "1.4 {", false, false)
        .expect("phys 1.4");

    let model = named_config("f5-lb1");
    let device = NeutralDeviceConfig {
        neutral: model,
        vendor_ext: None,
        residual: ResidualConfig {
            source_platform: Some(Platform::Generic),
            tree: Box::new(tree),
            dormant_roots: BTreeSet::new(),
        },
        provenance: None,
    };
    let snap = NetworkSnapshot::new().with_device("f5-lb1", device);

    // Defined structures include both trunk1 and unused_trunk.
    let defined = DefinedStructuresQuestion::new().execute(&snap);
    let defined_names: Vec<&str> = defined
        .rows()
        .iter()
        .filter_map(|r| r.get("structure_name").and_then(AnswerValue::as_str))
        .collect();
    assert!(defined_names.contains(&"trunk1"));
    assert!(defined_names.contains(&"unused_trunk"));

    // Unused structures reports unused_trunk, NOT trunk1.
    let unused = UnusedStructuresQuestion::new().execute(&snap);
    let unused_names: Vec<&str> = unused
        .rows()
        .iter()
        .filter_map(|r| r.get("structure_name").and_then(AnswerValue::as_str))
        .collect();
    assert_eq!(unused_names, vec!["unused_trunk"]);

    // Undefined references reports ghost_trunk, NOT trunk1 and NOT physical port 1.4.
    let undef = UndefinedReferencesQuestion::new().execute(&snap);
    let undef_names: Vec<&str> = undef
        .rows()
        .iter()
        .filter_map(|r| r.get("structure_name").and_then(AnswerValue::as_str))
        .collect();
    assert_eq!(undef_names, vec!["ghost_trunk"]);

    // Referenced structures shows trunk1 (defined=true) and ghost_trunk (defined=false).
    let refs = ReferencedStructuresQuestion::new().execute(&snap);
    let ref_pairs: Vec<(&str, bool)> = refs
        .rows()
        .iter()
        .filter_map(|r| {
            Some((
                r.get("structure_name").and_then(AnswerValue::as_str)?,
                r.get("is_defined").and_then(AnswerValue::as_bool)?,
            ))
        })
        .collect();
    assert!(ref_pairs.contains(&("trunk1", true)));
    assert!(ref_pairs.contains(&("ghost_trunk", false)));
}

// ============================================================================
// #8653: Cisco Catalyst system-cpp-* CoPP ACLs
// ============================================================================

#[test]
fn bf_8653_catalyst_system_cpp_acls_not_undefined() {
    let mut model = named_config("cat9300");
    model.structure_references_mut().push(StructureRef {
        target: StructureId::new(StructureKind::Ipv4Acl, "system-cpp-police-data"),
        context: "control-plane:class-map".to_string(),
        line_text: Some("match access-group name system-cpp-police-data".to_string()),
    });
    model.structure_references_mut().push(StructureRef {
        target: StructureId::new(StructureKind::Ipv6Acl, "SYSTEM-CPP-DEFAULT"),
        context: "control-plane:class-map".to_string(),
        line_text: Some("match access-group name SYSTEM-CPP-DEFAULT".to_string()),
    });
    model.structure_references_mut().push(StructureRef {
        target: StructureId::new(StructureKind::Ipv4Acl, "MISSING_CUSTOM_ACL"),
        context: "interface:GigabitEthernet1/0/1".to_string(),
        line_text: Some("ip access-group MISSING_CUSTOM_ACL in".to_string()),
    });

    let snap =
        NetworkSnapshot::new().with_device("cat9300", NeutralDeviceConfig::from_model(model));

    let undef = UndefinedReferencesQuestion::new().execute(&snap);
    let undef_names: Vec<&str> = undef
        .rows()
        .iter()
        .filter_map(|r| r.get("structure_name").and_then(AnswerValue::as_str))
        .collect();
    assert_eq!(undef_names, vec!["MISSING_CUSTOM_ACL"]);

    let refs = ReferencedStructuresQuestion::new().execute(&snap);
    for row in refs.rows() {
        let name = row
            .get("structure_name")
            .and_then(AnswerValue::as_str)
            .expect("name");
        let is_def = row
            .get("is_defined")
            .and_then(AnswerValue::as_bool)
            .expect("is_defined");
        if name.to_ascii_lowercase().starts_with("system-cpp-") {
            assert!(is_def, "{name} should be recognized as system-predefined");
        } else {
            assert!(!is_def, "{name} should still be reported as undefined");
        }
    }

    let init = InitIssuesQuestion::new().execute(&snap);
    let undef_init_count = init
        .rows()
        .iter()
        .filter(|r| r.get("type").and_then(AnswerValue::as_str) == Some("undefined_reference"))
        .count();
    assert_eq!(undef_init_count, 1);
}

// ============================================================================
// #5829: interface_type column in InterfacePropertiesQuestion
// ============================================================================

#[test]
fn bf_5829_interface_properties_exposes_interface_type() {
    let mut model = named_config("sw1");
    let cases = [
        ("GigabitEthernet0/0", "physical"),
        ("Port-Channel1", "lag"),
        ("ae0", "lag"),
        ("Null0", "virtual"),
        ("Loopback0", "loopback"),
        ("lo0.0", "loopback"),
        ("Vlan100", "svi"),
        ("irb.10", "svi"),
        ("Tunnel0", "tunnel"),
        ("GigabitEthernet0/0.100", "subinterface"),
        ("ae0.10", "subinterface"),
    ];
    for (name, _) in cases {
        let mut iface = NeutralInterface::new(name);
        if name == "Tunnel0" {
            iface.tunnel = Some(Box::new(TunnelConfig::default()));
        }
        model.interfaces.insert(name.to_string(), iface);
    }

    let snap = NetworkSnapshot::new().with_device("sw1", NeutralDeviceConfig::from_model(model));
    let table = InterfacePropertiesQuestion::new().execute(&snap);

    for (name, expected_type) in cases {
        let row = table
            .rows()
            .iter()
            .find(|r| r.get("interface").and_then(AnswerValue::as_str) == Some(name))
            .unwrap_or_else(|| panic!("missing row for {name}"));
        assert_eq!(
            row.get("interface_type").and_then(AnswerValue::as_str),
            Some(expected_type),
            "interface {name} should have interface_type={expected_type}"
        );
    }
}

// ============================================================================
// #5053: TestFiltersQuestion port-without-protocol diagnostics
// ============================================================================

#[test]
fn bf_5053_test_filters_port_without_protocol_diagnostics() {
    let mut model = named_config("r1");
    model.security_mut().ipv4_acls.insert(
        "ALLOW_ALL".to_string(),
        IpAccessList {
            name: "ALLOW_ALL".to_string(),
            lines: vec![AclLine {
                sequence: Some(10),
                name: Some("permit-any".to_string()),
                action: AclAction::Permit,
                protocol: IpProtocol::Any,
                src_prefix: None,
                dst_prefix: None,
                src_ports: Vec::new(),
                dst_ports: Vec::new(),
                src_object_group: None,
                dst_object_group: None,
                service_object_group: None,
                icmp_type: None,
                icmp_code: None,
                tcp_flags: None,
                log: false,
                dscps: Vec::new(),
                ttl: None,
                tracked: false,
                interface_match: None,
            }],
        },
    );
    let snap = NetworkSnapshot::new().with_device("r1", NeutralDeviceConfig::from_model(model));

    // Port specified with ip_protocol=0 (unconstrained / non-port-bearing).
    let bad_flow = Flow {
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        ip_protocol: 0,
        src_port: 0,
        dst_port: 443,
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags: TcpFlags::default(),
    };
    let bad_q = TestFiltersQuestion::new(bad_flow);
    let err = bad_q.validate().expect_err("expected validation error");
    assert!(matches!(err, QuestionError::InvalidParameter(_)));
    let err_text = err.to_string();
    assert!(err_text.contains("TCP") && err_text.contains("UDP") && err_text.contains("SCTP"));
    assert!(bad_q.execute_checked(&snap).is_err());

    let table = bad_q.execute(&snap);
    assert_eq!(table.len(), 1);
    let diag = table.rows()[0]
        .get("diagnostic")
        .and_then(AnswerValue::as_str)
        .expect("diagnostic populated");
    assert!(diag.contains("dst_port=443") && diag.contains("TCP (6)"));

    // Valid TCP, UDP, and SCTP flows with ports pass cleanly with null diagnostic.
    for proto in [6_u8, 17_u8, 132_u8] {
        let ok_flow = Flow {
            ip_protocol: proto,
            ..bad_flow
        };
        let ok_q = TestFiltersQuestion::new(ok_flow);
        ok_q.validate().expect("port-bearing protocol valid");
        let ok_table = ok_q.execute_checked(&snap).expect("execute_checked");
        assert_eq!(
            ok_table.rows()[0].get("diagnostic"),
            Some(&AnswerValue::Null)
        );
    }

    // HeaderConstraint validation catches ports without TCP/UDP/SCTP.
    let hc_missing_proto = HeaderConstraint::ipv4().with_dst_port(HsPortRange::single(443));
    assert!(TestFiltersQuestion::validate_header_constraint(&hc_missing_proto).is_err());
    let hc_icmp_with_port = HeaderConstraint::ipv4()
        .with_ip_protocol(1)
        .with_dst_port(HsPortRange::single(443));
    assert!(TestFiltersQuestion::validate_header_constraint(&hc_icmp_with_port).is_err());
    let hc_tcp_with_port = HeaderConstraint::ipv4()
        .with_ip_protocol(6)
        .with_dst_port(HsPortRange::single(443));
    assert!(TestFiltersQuestion::validate_header_constraint(&hc_tcp_with_port).is_ok());
}

// ============================================================================
// #4187: BgpRibQuestion exposes single best_path indicator alongside ECMP
// ============================================================================

#[test]
fn bf_4187_bgp_rib_best_path_indicator_with_ecmp() {
    // r1 (AS 65001, maximum_paths=2) peers eBGP with:
    //   - r2 (AS 65002, 10.0.12.2) advertising 10.99.0.0/24
    //   - r3 (AS 65002, 10.0.13.2) advertising 10.99.0.0/24 (equal cost -> ECMP!)
    let mut r1 = named_config("r1");
    r1.interfaces.insert(
        "GigabitEthernet0/0".to_string(),
        v4_iface("GigabitEthernet0/0", Ipv4Addr::new(10, 0, 12, 1), 30),
    );
    r1.interfaces.insert(
        "GigabitEthernet0/1".to_string(),
        v4_iface("GigabitEthernet0/1", Ipv4Addr::new(10, 0, 13, 1), 30),
    );
    let mut bgp1 = BgpProcess::new(65001);
    bgp1.router_id = Some(Ipv4Addr::new(1, 1, 1, 1));
    bgp1.maximum_paths = Some(2);
    let mut n12 = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 0, 12, 2)));
    n12.remote_as = Some(65002);
    bgp1.neighbors.insert(n12.peer_ip, n12);
    let mut n13 = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 0, 13, 2)));
    n13.remote_as = Some(65002);
    bgp1.neighbors.insert(n13.peer_ip, n13);
    r1.routing.bgp_processes.push(bgp1);

    let make_peer = |name: &str, link_ip: Ipv4Addr, rid: Ipv4Addr, peer_ip: Ipv4Addr| {
        let mut cfg = named_config(name);
        cfg.interfaces.insert(
            "GigabitEthernet0/0".to_string(),
            v4_iface("GigabitEthernet0/0", link_ip, 30),
        );
        cfg.interfaces.insert(
            "Loopback0".to_string(),
            v4_iface("Loopback0", Ipv4Addr::new(10, 99, 0, 1), 24),
        );
        let mut bgp = BgpProcess::new(65002);
        bgp.router_id = Some(rid);
        bgp.networks.push(IrIpPrefix::V4(
            IrIpv4Prefix::new(Ipv4Addr::new(10, 99, 0, 0), 24).expect("net"),
        ));
        let mut nbr = BgpNeighbor::new(IpAddr::V4(peer_ip));
        nbr.remote_as = Some(65001);
        bgp.neighbors.insert(nbr.peer_ip, nbr);
        cfg.routing.bgp_processes.push(bgp);
        cfg
    };

    let r2 = make_peer(
        "r2",
        Ipv4Addr::new(10, 0, 12, 2),
        Ipv4Addr::new(2, 2, 2, 2),
        Ipv4Addr::new(10, 0, 12, 1),
    );
    let r3 = make_peer(
        "r3",
        Ipv4Addr::new(10, 0, 13, 2),
        Ipv4Addr::new(3, 3, 3, 3),
        Ipv4Addr::new(10, 0, 13, 1),
    );

    let l1 = Layer1Topology::new()
        .with_edge(Layer1Edge::new(
            NodeInterface::new("r1", "GigabitEthernet0/0"),
            NodeInterface::new("r2", "GigabitEthernet0/0"),
        ))
        .with_edge(Layer1Edge::new(
            NodeInterface::new("r1", "GigabitEthernet0/1"),
            NodeInterface::new("r3", "GigabitEthernet0/0"),
        ));
    let snap = NetworkSnapshot::new()
        .with_device("r1", NeutralDeviceConfig::from_model(r1))
        .with_device("r2", NeutralDeviceConfig::from_model(r2))
        .with_device("r3", NeutralDeviceConfig::from_model(r3))
        .with_layer1(l1);
    let dp = Dataplane::from_snapshot(&snap);

    let rib = BgpRibQuestion::new()
        .with_nodes(vec!["r1".to_string()])
        .with_prefix(IrIpPrefix::V4(
            IrIpv4Prefix::new(Ipv4Addr::new(10, 99, 0, 0), 24).expect("pfx"),
        ))
        .execute(&dp);

    let best_rows: Vec<_> = rib
        .rows()
        .iter()
        .filter(|r| r.get("status").and_then(AnswerValue::as_str) == Some("BEST"))
        .collect();
    assert_eq!(best_rows.len(), 2, "expected 2 ECMP BEST rows on r1");
    let true_count = best_rows
        .iter()
        .filter(|r| r.get("best_path").and_then(AnswerValue::as_bool) == Some(true))
        .count();
    let false_count = best_rows
        .iter()
        .filter(|r| r.get("best_path").and_then(AnswerValue::as_bool) == Some(false))
        .count();
    assert_eq!(
        true_count, 1,
        "exactly one ECMP route must have best_path=true"
    );
    assert_eq!(
        false_count, 1,
        "non-winning ECMP route must have best_path=false"
    );
}

// ============================================================================
// #3367: Routing policy structure references across all structure types
// ============================================================================

#[test]
#[allow(clippy::too_many_lines)]
fn bf_3367_route_policy_tracks_all_referenced_structure_types() {
    let mut model = named_config("r1");

    // Defined structures: PL_DEF, PL_UNUSED, ASP_DEF, CL_DEF, ACL_DEF.
    model.policy_mut().prefix_lists.insert(
        "PL_DEF".to_string(),
        PrefixList {
            name: "PL_DEF".to_string(),
            entries: vec![PrefixListEntry {
                sequence: Some(10),
                action: AclAction::Permit,
                prefix: IrIpPrefix::V4(
                    IrIpv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 8).expect("pfx"),
                ),
                min_prefix_len: None,
                max_prefix_len: None,
            }],
        },
    );
    model
        .defined_structures_mut()
        .insert(StructureId::new(StructureKind::PrefixList, "PL_DEF"));

    model.policy_mut().prefix_lists.insert(
        "PL_UNUSED".to_string(),
        PrefixList {
            name: "PL_UNUSED".to_string(),
            entries: Vec::new(),
        },
    );
    model
        .defined_structures_mut()
        .insert(StructureId::new(StructureKind::PrefixList, "PL_UNUSED"));

    model.policy_mut().as_path_lists.insert(
        "ASP_DEF".to_string(),
        AsPathAccessList {
            name: "ASP_DEF".to_string(),
            entries: vec![AsPathAccessListEntry {
                action: AclAction::Permit,
                regex: "^65001$".to_string(),
            }],
        },
    );
    model
        .defined_structures_mut()
        .insert(StructureId::new(StructureKind::AsPathAccessList, "ASP_DEF"));

    model.policy_mut().community_lists.insert(
        "CL_DEF".to_string(),
        CommunityList {
            name: "CL_DEF".to_string(),
            expanded: false,
            entries: vec![CommunityListEntry {
                action: AclAction::Permit,
                communities: vec!["65001:100".to_string()],
            }],
        },
    );
    model
        .defined_structures_mut()
        .insert(StructureId::new(StructureKind::CommunityList, "CL_DEF"));

    model.security_mut().ipv4_acls.insert(
        "ACL_DEF".to_string(),
        IpAccessList {
            name: "ACL_DEF".to_string(),
            lines: Vec::new(),
        },
    );
    model
        .defined_structures_mut()
        .insert(StructureId::new(StructureKind::Ipv4Acl, "ACL_DEF"));

    // RoutePolicy referencing defined + undefined structures of all 4 types plus literal communities.
    let mut stmt = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    stmt.match_prefix_lists = vec!["PL_DEF".to_string(), "PL_MISS".to_string()];
    stmt.match_as_path_lists = vec!["ASP_DEF".to_string(), "ASP_MISS".to_string()];
    stmt.match_communities = vec![
        "CL_DEF".to_string(),
        "CL_MISS".to_string(),
        "65001:100".to_string(),
        "no-export".to_string(),
    ];
    stmt.match_acls = vec!["ACL_DEF".to_string(), "ACL_MISS".to_string()];

    model.policy_mut().route_policies.insert(
        "EXPORT_POLICY".to_string(),
        RoutePolicy {
            name: "EXPORT_POLICY".to_string(),
            statements: vec![stmt],
        },
    );

    let snap = NetworkSnapshot::new().with_device("r1", NeutralDeviceConfig::from_model(model));

    // Undefined references must contain all 4 missing structures and NO literal communities.
    let undef = UndefinedReferencesQuestion::new().execute(&snap);
    let mut undef_pairs: Vec<(&str, &str)> = undef
        .rows()
        .iter()
        .filter_map(|r| {
            Some((
                r.get("structure_kind").and_then(AnswerValue::as_str)?,
                r.get("structure_name").and_then(AnswerValue::as_str)?,
            ))
        })
        .collect();
    undef_pairs.sort_unstable();
    assert_eq!(
        undef_pairs,
        vec![
            ("as_path_access_list", "ASP_MISS"),
            ("community_list", "CL_MISS"),
            ("ipv4_acl", "ACL_MISS"),
            ("prefix_list", "PL_MISS"),
        ]
    );

    // Unused structures must report PL_UNUSED (and EXPORT_POLICY, which is never bound to a peer),
    // while none of the 4 referenced structures (PL_DEF, ASP_DEF, CL_DEF, ACL_DEF) are reported.
    let unused = UnusedStructuresQuestion::new().execute(&snap);
    let mut unused_names: Vec<&str> = unused
        .rows()
        .iter()
        .filter_map(|r| r.get("structure_name").and_then(AnswerValue::as_str))
        .collect();
    unused_names.sort_unstable();
    assert_eq!(unused_names, vec!["EXPORT_POLICY", "PL_UNUSED"]);

    // Referenced structures includes all 4 structure types with accurate is_defined flags.
    let refs = ReferencedStructuresQuestion::new().execute(&snap);
    let ref_pairs: Vec<(&str, bool)> = refs
        .rows()
        .iter()
        .filter_map(|r| {
            Some((
                r.get("structure_name").and_then(AnswerValue::as_str)?,
                r.get("is_defined").and_then(AnswerValue::as_bool)?,
            ))
        })
        .collect();
    assert!(ref_pairs.contains(&("PL_DEF", true)));
    assert!(ref_pairs.contains(&("ASP_DEF", true)));
    assert!(ref_pairs.contains(&("CL_DEF", true)));
    assert!(ref_pairs.contains(&("ACL_DEF", true)));
    assert!(ref_pairs.contains(&("PL_MISS", false)));
    assert!(ref_pairs.contains(&("ASP_MISS", false)));
    assert!(ref_pairs.contains(&("CL_MISS", false)));
    assert!(ref_pairs.contains(&("ACL_MISS", false)));
}

// ============================================================================
// #2646: BgpPeerConfigurationQuestion explicit local_interface
// ============================================================================

#[test]
fn bf_2646_bgp_peer_configuration_local_interface_only_when_explicit() {
    let mut model = named_config("r1");
    model.interfaces.insert(
        "Loopback0".to_string(),
        v4_iface("Loopback0", Ipv4Addr::new(1, 1, 1, 1), 32),
    );
    model.interfaces.insert(
        "GigabitEthernet0/0".to_string(),
        v4_iface("GigabitEthernet0/0", Ipv4Addr::new(10, 0, 0, 1), 30),
    );

    let mut bgp = BgpProcess::new(65001);
    let mut explicit_nbr = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(2, 2, 2, 2)));
    explicit_nbr.remote_as = Some(65001);
    explicit_nbr.update_source = Some("Loopback0".to_string());
    bgp.neighbors.insert(explicit_nbr.peer_ip, explicit_nbr);

    let mut inferred_nbr = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)));
    inferred_nbr.remote_as = Some(65002);
    bgp.neighbors.insert(inferred_nbr.peer_ip, inferred_nbr);

    model.routing.bgp_processes.push(bgp);
    let snap = NetworkSnapshot::new().with_device("r1", NeutralDeviceConfig::from_model(model));

    let table = BgpPeerConfigurationQuestion::new().execute(&snap);
    assert_eq!(table.len(), 2);

    let explicit_row = table
        .rows()
        .iter()
        .find(|r| r.get("remote_ip").and_then(AnswerValue::as_str) == Some("2.2.2.2"))
        .expect("explicit peer row");
    assert_eq!(
        explicit_row
            .get("local_interface")
            .and_then(AnswerValue::as_str),
        Some("Loopback0")
    );
    assert_eq!(
        explicit_row.get("local_ip").and_then(AnswerValue::as_str),
        Some("1.1.1.1")
    );

    let inferred_row = table
        .rows()
        .iter()
        .find(|r| r.get("remote_ip").and_then(AnswerValue::as_str) == Some("10.0.0.2"))
        .expect("inferred peer row");
    assert_eq!(
        inferred_row.get("local_ip").and_then(AnswerValue::as_str),
        Some("10.0.0.1")
    );
    assert_eq!(
        inferred_row.get("local_interface"),
        Some(&AnswerValue::Null),
        "inferred peer must leave local_interface null"
    );
}

// ============================================================================
// #2719: FileParseStatusQuestion includes snapshot.file_parse_statuses()
// ============================================================================

#[test]
fn bf_2719_file_parse_status_includes_snapshot_cloud_statuses() {
    let r1 = named_config("r1");
    let mut snap = NetworkSnapshot::new().with_device("r1", NeutralDeviceConfig::from_model(r1));

    snap.record_file_parse_status(SnapshotFileParseStatus::passed(
        "aws/us-east-1/vpcs.json",
        "AWS",
        vec!["vpc-1".to_string()],
    ));
    snap.record_file_parse_status(SnapshotFileParseStatus::failed(
        "azure/malformed.json",
        "AZURE",
        "unexpected EOF while parsing JSON",
    ));

    let full = FileParseStatusQuestion::new().execute(&snap);
    assert_eq!(full.len(), 3);

    let aws_row = full
        .rows()
        .iter()
        .find(|r| {
            r.get("File_Name").and_then(AnswerValue::as_str) == Some("aws/us-east-1/vpcs.json")
        })
        .expect("AWS row");
    assert_eq!(
        aws_row.get("Status").and_then(AnswerValue::as_str),
        Some("PASSED")
    );
    assert_eq!(
        aws_row.get("File_Format").and_then(AnswerValue::as_str),
        Some("AWS")
    );
    assert_eq!(
        aws_row.get("Nodes"),
        Some(&AnswerValue::List(vec![AnswerValue::from("vpc-1")]))
    );
    assert_eq!(aws_row.get("Error_Message"), Some(&AnswerValue::Null));

    let azure_row = full
        .rows()
        .iter()
        .find(|r| r.get("File_Name").and_then(AnswerValue::as_str) == Some("azure/malformed.json"))
        .expect("Azure row");
    assert_eq!(
        azure_row.get("Status").and_then(AnswerValue::as_str),
        Some("FAILED")
    );
    assert_eq!(
        azure_row.get("File_Format").and_then(AnswerValue::as_str),
        Some("AZURE")
    );
    assert_eq!(
        azure_row.get("Error_Message").and_then(AnswerValue::as_str),
        Some("unexpected EOF while parsing JSON")
    );

    // Node filter restricts to matching cloud node rows.
    let filtered = FileParseStatusQuestion::new()
        .with_nodes(vec!["vpc-1".to_string()])
        .execute(&snap);
    assert_eq!(filtered.len(), 1);
    assert_eq!(
        filtered.rows()[0]
            .get("File_Name")
            .and_then(AnswerValue::as_str),
        Some("aws/us-east-1/vpcs.json")
    );
}

// ============================================================================
// Audit fixes: Question-layer wiring for #8904, #7884, #5233, #2292
// ============================================================================

#[test]
#[allow(clippy::too_many_lines)]
fn audit_question_wiring_for_8904_7884_5233_and_2292() {
    // Topology: client (10.0.1.10/24) <-> fw (eth0 10.0.1.1/24, eth1 10.0.2.1/24) <-> server (10.0.2.10/24)
    // fw has an established-only ingress ACL on eth1 (requires TCP ACK).
    let mut fw = named_config("fw");
    let mut eth0 = v4_iface("eth0", Ipv4Addr::new(10, 0, 1, 1), 24);
    eth0.security_mut().ingress_ipv4_acl = Some("ALLOW_TCP".to_string());
    fw.interfaces.insert("eth0".to_string(), eth0);

    let mut eth1 = v4_iface("eth1", Ipv4Addr::new(10, 0, 2, 1), 24);
    eth1.security_mut().ingress_ipv4_acl = Some("ESTABLISHED_ONLY".to_string());
    fw.interfaces.insert("eth1".to_string(), eth1);

    let mut lo0 = v4_iface("Loopback0", Ipv4Addr::new(192, 0, 2, 1), 32);
    lo0.enabled = true;
    fw.interfaces.insert("Loopback0".to_string(), lo0);

    fw.security_mut().ipv4_acls.insert(
        "ALLOW_TCP".to_string(),
        IpAccessList {
            name: "ALLOW_TCP".to_string(),
            lines: vec![AclLine {
                sequence: Some(10),
                name: Some("allow-443".to_string()),
                action: AclAction::Permit,
                protocol: IpProtocol::Tcp,
                src_prefix: None,
                dst_prefix: None,
                src_ports: Vec::new(),
                dst_ports: vec![IrPortRange::single(443)],
                src_object_group: None,
                dst_object_group: None,
                service_object_group: None,
                icmp_type: None,
                icmp_code: None,
                tcp_flags: None,
                log: false,
                dscps: Vec::new(),
                ttl: None,
                tracked: false,
                interface_match: None,
            }],
        },
    );
    fw.security_mut().ipv4_acls.insert(
        "ESTABLISHED_ONLY".to_string(),
        IpAccessList {
            name: "ESTABLISHED_ONLY".to_string(),
            lines: vec![AclLine {
                sequence: Some(10),
                name: Some("allow-ack".to_string()),
                action: AclAction::Permit,
                protocol: IpProtocol::Tcp,
                src_prefix: None,
                dst_prefix: None,
                src_ports: Vec::new(),
                dst_ports: Vec::new(),
                src_object_group: None,
                dst_object_group: None,
                service_object_group: None,
                icmp_type: None,
                icmp_code: None,
                tcp_flags: Some(IrTcpFlags::require_all(TcpFlags::ACK)),
                log: false,
                dscps: Vec::new(),
                ttl: None,
                tracked: false,
                interface_match: None,
            }],
        },
    );

    let client = HostEndpoint::new("client", "eth0")
        .with_ipv4(IrIpv4Prefix::new(Ipv4Addr::new(10, 0, 1, 10), 24).expect("client"))
        .with_gateway_ipv4(Ipv4Addr::new(10, 0, 1, 1));
    let server = HostEndpoint::new("server", "eth0")
        .with_ipv4(IrIpv4Prefix::new(Ipv4Addr::new(10, 0, 2, 10), 24).expect("server"))
        .with_gateway_ipv4(Ipv4Addr::new(10, 0, 2, 1));

    let snap = NetworkSnapshot::new()
        .with_device("fw", NeutralDeviceConfig::from_model(fw))
        .with_host(client)
        .with_host(server);
    let dp = Dataplane::from_snapshot(&snap);

    // #8904: BidirectionalTracerouteQuestion transforms unflagged TCP (TcpFlags::NONE)
    // into return ACK so ESTABLISHED_ONLY permits the reverse flow.
    let unflagged_tcp = Flow {
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 1, 10)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 2, 10)),
        ip_protocol: 6,
        src_port: 50000,
        dst_port: 443,
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags: TcpFlags::NONE,
    };
    let bidir = BidirectionalTracerouteQuestion::new(
        StartLocation::node_vrf("client", DEFAULT_VRF),
        unflagged_tcp,
    )
    .execute_bidirectional(&dp);
    assert_eq!(bidir.len(), 1);
    assert_eq!(
        bidir[0].forward_trace.disposition,
        FlowDisposition::Accepted
    );
    assert_eq!(
        bidir[0].reverse_flow.expect("reverse flow").tcp_flags,
        TcpFlags::from_bits(TcpFlags::ACK)
    );
    assert_eq!(
        bidir[0].reverse_traces[0].disposition,
        FlowDisposition::Accepted
    );

    // #7884: TracerouteQuestion & ReachabilityQuestion with_ignore_filters(true) bypass
    // ALLOW_TCP deny for port 80 and emit TraceHopStep::FilterSkipped.
    let denied_http = Flow {
        dst_port: 80,
        ..unflagged_tcp
    };
    let normal_traces =
        TracerouteQuestion::new(StartLocation::node_vrf("client", DEFAULT_VRF), denied_http)
            .execute_traces(&dp);
    assert_eq!(normal_traces[0].disposition, FlowDisposition::DeniedIn);

    let ignored_traces =
        TracerouteQuestion::new(StartLocation::node_vrf("client", DEFAULT_VRF), denied_http)
            .with_ignore_filters(true)
            .execute_traces(&dp);
    assert_eq!(ignored_traces[0].disposition, FlowDisposition::Accepted);
    assert!(ignored_traces[0].hops.iter().any(|h| {
        h.steps
            .iter()
            .any(|s| matches!(s, TraceHopStep::FilterSkipped { .. }))
    }));

    let reach_http_ignored = ReachabilityQuestion::new()
        .with_start_location(StartLocation::node_vrf("client", DEFAULT_VRF))
        .with_headers(
            HeaderConstraint::ipv4()
                .with_ip_protocol(6)
                .with_dst_port(HsPortRange::single(80)),
        )
        .with_actions(vec![FlowDisposition::Accepted])
        .with_ignore_filters(true)
        .execute(&dp)
        .expect("reachability with ignore_filters");
    assert!(!reach_http_ignored.is_empty());

    // #5233: ReachabilityQuestion enforces required_transit_node / forbidden_transit_node.
    let mut dst_server = HeaderConstraint::ipv4();
    dst_server.dst_prefixes.push(HsIpPrefix::V4(
        HsIpv4Prefix::new(Ipv4Addr::new(10, 0, 2, 10), 32).expect("server dst"),
    ));
    let reach_req_fw = ReachabilityQuestion::new()
        .with_start_location(StartLocation::node_vrf("client", DEFAULT_VRF))
        .with_headers(dst_server.clone())
        .with_actions(vec![FlowDisposition::Accepted])
        .with_required_transit_node("fw")
        .execute(&dp)
        .expect("reachability with required transit node");
    assert!(!reach_req_fw.is_empty());

    let reach_forbid_fw = ReachabilityQuestion::new()
        .with_start_location(StartLocation::node_vrf("client", DEFAULT_VRF))
        .with_headers(dst_server)
        .with_actions(vec![FlowDisposition::Accepted])
        .with_forbidden_transit_node("fw")
        .execute(&dp)
        .expect("reachability with forbidden transit node");
    assert!(reach_forbid_fw.is_empty());

    // #2292: TracerouteQuestion::from_optional_src(None) infers egress interface IP.
    let inferred_q = TracerouteQuestion::from_optional_src(
        StartLocation::node_vrf("fw", DEFAULT_VRF),
        None,
        IpAddr::V4(Ipv4Addr::new(10, 0, 2, 10)),
        6,
        40000,
        443,
    );
    let resolved = inferred_q.resolved_flow(&dp).expect("resolved flow");
    assert_eq!(resolved.src_ip, IpAddr::V4(Ipv4Addr::new(10, 0, 2, 1)));
    let inferred_table = inferred_q.execute(&dp);
    assert_eq!(inferred_table.len(), 1);
    assert_eq!(
        inferred_table.rows()[0]
            .get("disposition")
            .and_then(AnswerValue::as_str),
        Some("accepted")
    );
}

#[test]
fn issues_10400_and_5686_interface_properties_reth_bandwidth_and_snmp_trap() {
    let junos_red = "\
set chassis fabric redundancy-mode redundant
set interfaces ge-0/0/0 gigether-options redundant-parent reth0
set interfaces ge-0/0/0 no-traps
set interfaces ge-7/0/0 gigether-options redundant-parent reth0
set interfaces reth0 no-traps
set interfaces reth0 unit 0 family inet address 10.0.0.1/24
";
    let junos_inc = junos_red.replace("redundant\n", "increased-bandwidth\n");

    let dev_red = lower_tree(&Tree::from_str(Platform::JuniperJunos, junos_red).unwrap()).unwrap();
    let dev_inc = lower_tree(&Tree::from_str(Platform::JuniperJunos, &junos_inc).unwrap()).unwrap();

    let snap = NetworkSnapshot::new()
        .with_device("srx-red", dev_red)
        .with_device("srx-inc", dev_inc);
    let table = InterfacePropertiesQuestion::new().execute(&snap);

    let find_row = |node: &str, iface: &str| {
        table
            .rows()
            .iter()
            .find(|r| {
                r.get("node").and_then(AnswerValue::as_str) == Some(node)
                    && r.get("interface").and_then(AnswerValue::as_str) == Some(iface)
            })
            .unwrap_or_else(|| panic!("missing row ({node}, {iface})"))
    };

    let reth_red = find_row("srx-red", "reth0");
    assert_eq!(
        reth_red.get("interface_type").and_then(AnswerValue::as_str),
        Some("lag")
    );
    assert_eq!(
        reth_red.get("bandwidth").and_then(AnswerValue::as_i64),
        Some(1_000_000)
    );
    assert_eq!(
        reth_red
            .get("snmp_trap_link_status")
            .and_then(AnswerValue::as_bool),
        Some(false)
    );
    let ge7_red = find_row("srx-red", "ge-7/0/0");
    assert_eq!(
        ge7_red
            .get("snmp_trap_link_status")
            .and_then(AnswerValue::as_bool),
        Some(true)
    );

    let reth_inc = find_row("srx-inc", "reth0");
    assert_eq!(
        reth_inc.get("bandwidth").and_then(AnswerValue::as_i64),
        Some(2_000_000)
    );

    let ge0_red = find_row("srx-red", "ge-0/0/0");
    assert_eq!(
        ge0_red
            .get("snmp_trap_link_status")
            .and_then(AnswerValue::as_bool),
        Some(false)
    );
}
