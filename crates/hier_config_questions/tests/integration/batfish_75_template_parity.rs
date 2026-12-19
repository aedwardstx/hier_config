//! Integration tests for Wave 6 Batfish question-template parity:
//! - [`VrrpPropertiesQuestion`] (`vrrpProperties`)
//! - [`ViModelQuestion`] (`viModel`)
//! - [`TransferBddValidationQuestion`] (`transferBDDValidation`)
//! - [`BgpEdgesQuestion`] (`bgpEdges`)
//! - [`OspfEdgesQuestion`] (`ospfEdges`)
//! - [`Layer3EdgesQuestion`] (`layer3Edges`)
//! - Corpus-aware 75/75 upstream Batfish template mapping verification.

use std::any::type_name;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;

use hier_config_core::Platform;
use hier_config_dataplane::Dataplane;
use hier_config_ir::{
    AclAction, BgpNeighbor, BgpProcess, DEFAULT_VRF, FhrpProtocol, FirstHopRedundancyGroup,
    IpAccessList, Ipv4Prefix, NeutralConfig, NeutralDeviceConfig, NeutralInterface, NeutralVrf,
    OspfNetwork, OspfProcess, PrefixList, PrefixListEntry, RoutePolicy, RoutePolicyAction,
    RoutePolicyStatement, StaticRoute, StaticRouteNextHop, SwitchportMode,
};
use hier_config_questions::{
    A10VirtualServerConfigurationQuestion, AaaAuthenticationLoginQuestion, AnswerValue,
    BgpEdgesQuestion, BgpPeerConfigurationQuestion, BgpProcessConfigurationQuestion,
    BgpRibQuestion, BgpSessionCompatibilityQuestion, BgpSessionStatusQuestion,
    BidirectionalReachabilityQuestion, BidirectionalTracerouteQuestion, CompareFiltersQuestion,
    ComparePeerGroupPoliciesQuestion, CompareRoutePoliciesQuestion, DefinedStructuresQuestion,
    DetectLoopsQuestion, DifferentialReachabilityQuestion, EdgeType, EdgesQuestion,
    EigrpEdgesQuestion, EvpnL3VniPropertiesQuestion, EvpnRibQuestion,
    F5BigipVipConfigurationQuestion, FileParseStatusQuestion, FilterLineReachabilityQuestion,
    FilterTableQuestion, FindMatchingFilterLinesQuestion, InitIssuesQuestion, InterfaceMtuQuestion,
    InterfacePropertiesQuestion, IpOwnersQuestion, IpsecEdgesQuestion, IpsecSessionStatusQuestion,
    IsisEdgesQuestion, Layer3EdgesQuestion, LoopbackMultipathConsistencyQuestion,
    LpmRoutesQuestion, MlagPropertiesQuestion, MultipathConsistencyQuestion,
    NamedStructuresQuestion, NodePropertiesQuestion, OspfAreaConfigurationQuestion,
    OspfEdgesQuestion, OspfInterfaceConfigurationQuestion, OspfProcessConfigurationQuestion,
    OspfSessionCompatibilityQuestion, ParseWarningQuestion, PrefixTracerQuestion,
    ReachabilityQuestion, ReferencedStructuresQuestion, ResolveFilterSpecifierQuestion,
    ResolveInterfaceSpecifierQuestion, ResolveIpSpecifierQuestion,
    ResolveIpsOfLocationSpecifierQuestion, ResolveLocationSpecifierQuestion,
    ResolveNodeSpecifierQuestion, RoutesQuestion, SearchFiltersQuestion,
    SearchRoutePoliciesQuestion, SnmpCommunityClientsQuestion, SubnetMultipathConsistencyQuestion,
    SwitchedVlanPropertiesQuestion, TestFiltersQuestion, TestRoutePoliciesQuestion,
    TracerouteQuestion, TransferBddValidationQuestion, UndefinedReferencesQuestion,
    UnusedStructuresQuestion, UserProvidedLayer1EdgesQuestion, ViConversionStatusQuestion,
    ViConversionWarningQuestion, ViModelQuestion, VrrpHsrpPropertiesQuestion,
    VrrpPropertiesQuestion, VxlanEdgesQuestion, VxlanVniPropertiesQuestion,
};
use hier_config_topology::NetworkSnapshot;

fn routed_iface(name: &str, ipv4: &str, vrf: Option<&str>) -> NeutralInterface {
    let mut iface = NeutralInterface::new(name);
    iface.l2_mut().mode = Some(SwitchportMode::Routed);
    iface.l3_mut().vrf = vrf.map(str::to_string);
    iface
        .l3_mut()
        .ipv4_addresses
        .push(ipv4.parse().expect("valid ipv4"));
    iface
}

fn device_with_platform(model: NeutralConfig, platform: Platform) -> NeutralDeviceConfig {
    let mut dev = NeutralDeviceConfig::from_model(model);
    dev.residual.source_platform = Some(platform);
    dev
}

fn build_vrrp_snapshot() -> NetworkSnapshot {
    let mut r1 = NeutralConfig::new();
    let mut r1_vlan10 = routed_iface("Vlan10", "10.10.0.2/24", None);
    r1_vlan10
        .protocols_mut()
        .fhrp_groups
        .push(FirstHopRedundancyGroup {
            protocol: FhrpProtocol::Vrrp,
            group_id: 10,
            virtual_ip: IpAddr::V4(Ipv4Addr::new(10, 10, 0, 1)),
            priority: 150,
            preempt: true,
            virtual_mac: None,
            auth: None,
        });
    // Add an HSRP group on the same interface to prove VrrpPropertiesQuestion filters it out.
    r1_vlan10
        .protocols_mut()
        .fhrp_groups
        .push(FirstHopRedundancyGroup {
            protocol: FhrpProtocol::Hsrp,
            group_id: 99,
            virtual_ip: IpAddr::V4(Ipv4Addr::new(10, 10, 0, 254)),
            priority: 200,
            preempt: true,
            virtual_mac: None,
            auth: None,
        });
    r1.interfaces.insert("Vlan10".to_string(), r1_vlan10);

    // Shutdown VRRP interface to verify `active == false` and `exclude_shut_interfaces`.
    let mut r1_vlan20 = routed_iface("Vlan20", "10.20.0.2/24", None);
    r1_vlan20.enabled = Some(false);
    r1_vlan20
        .protocols_mut()
        .fhrp_groups
        .push(FirstHopRedundancyGroup {
            protocol: FhrpProtocol::Vrrp,
            group_id: 20,
            virtual_ip: IpAddr::V4(Ipv4Addr::new(10, 20, 0, 1)),
            priority: 120,
            preempt: false,
            virtual_mac: None,
            auth: None,
        });
    r1.interfaces.insert("Vlan20".to_string(), r1_vlan20);

    let mut r2 = NeutralConfig::new();
    let mut r2_vlan10 = routed_iface("Vlan10", "10.10.0.3/24", None);
    r2_vlan10
        .protocols_mut()
        .fhrp_groups
        .push(FirstHopRedundancyGroup {
            protocol: FhrpProtocol::Vrrp,
            group_id: 10,
            virtual_ip: IpAddr::V4(Ipv4Addr::new(10, 10, 0, 1)),
            priority: 100,
            preempt: false,
            virtual_mac: None,
            auth: None,
        });
    r2.interfaces.insert("Vlan10".to_string(), r2_vlan10);

    NetworkSnapshot::new()
        .with_device("r1", device_with_platform(r1, Platform::AristaEos))
        .with_device("r2", device_with_platform(r2, Platform::AristaEos))
}

#[allow(clippy::too_many_lines)]
fn build_multi_protocol_snapshot() -> NetworkSnapshot {
    let mut r1 = NeutralConfig::new();
    r1.system.hostname = Some("r1".to_string());
    r1.vrfs.insert(
        "CORP".to_string(),
        NeutralVrf {
            name: "CORP".to_string(),
            ..NeutralVrf::default()
        },
    );
    r1.interfaces.insert(
        "Loopback0".to_string(),
        routed_iface("Loopback0", "192.0.2.1/32", None),
    );
    r1.interfaces.insert(
        "Ethernet1".to_string(),
        routed_iface("Ethernet1", "10.0.12.1/30", None),
    );
    r1.interfaces.insert(
        "Ethernet2".to_string(),
        routed_iface("Ethernet2", "10.0.13.1/30", None),
    );

    r1.security_mut().ipv4_acls.insert(
        "EDGE_IN".to_string(),
        IpAccessList {
            name: "EDGE_IN".to_string(),
            lines: Vec::new(),
        },
    );

    r1.policy_mut().prefix_lists.insert(
        "CUSTOMER_NETS".to_string(),
        PrefixList {
            name: "CUSTOMER_NETS".to_string(),
            entries: vec![PrefixListEntry {
                sequence: Some(10),
                action: AclAction::Permit,
                prefix: "203.0.113.0/24".parse().expect("valid prefix"),
                min_prefix_len: Some(24),
                max_prefix_len: Some(28),
            }],
        },
    );

    let mut stmt10 = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    stmt10.sequence = Some(10);
    stmt10.match_prefix_lists.push("CUSTOMER_NETS".to_string());
    stmt10.set_local_preference = Some(250);
    stmt10.set_communities.push("65001:100".to_string());
    let mut stmt20 = RoutePolicyStatement::new(RoutePolicyAction::Deny);
    stmt20.sequence = Some(20);
    r1.policy_mut().route_policies.insert(
        "CUSTOMER_IN".to_string(),
        RoutePolicy {
            name: "CUSTOMER_IN".to_string(),
            statements: vec![stmt10, stmt20],
        },
    );

    let mut r1_ospf = OspfProcess::new("1");
    r1_ospf.networks.push(OspfNetwork {
        prefix: "10.0.12.0/30".parse::<Ipv4Prefix>().expect("prefix"),
        area: 0,
    });
    r1_ospf.networks.push(OspfNetwork {
        prefix: "10.0.13.0/30".parse::<Ipv4Prefix>().expect("prefix"),
        area: 1,
    });
    r1.routing.ospf_processes.push(r1_ospf);

    let mut r1_bgp = BgpProcess::new(65001);
    let mut nbr12 = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 0, 12, 2)));
    nbr12.remote_as = Some(65002);
    nbr12.import_policy = Some("CUSTOMER_IN".to_string());
    r1_bgp.neighbors.insert(nbr12.peer_ip, nbr12);

    // Administratively shutdown neighbor (must NOT appear in BgpEdgesQuestion).
    let mut nbr_shut = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 0, 13, 2)));
    nbr_shut.remote_as = Some(65003);
    nbr_shut.enabled = false;
    r1_bgp.neighbors.insert(nbr_shut.peer_ip, nbr_shut);
    r1.routing.bgp_processes.push(r1_bgp);

    r1.routing.static_routes.push(StaticRoute {
        vrf: DEFAULT_VRF.to_string(),
        prefix: "198.51.100.0/24".parse().expect("prefix"),
        next_hop: StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 0, 12, 2)),
        },
        admin_distance: None,
        tag: None,
        track_id: None,
        as_path: Vec::new(),
        color: None,
        color2: None,
        no_resolve: false,
    });

    let mut r2 = NeutralConfig::new();
    r2.system.hostname = Some("r2".to_string());
    r2.interfaces.insert(
        "Loopback0".to_string(),
        routed_iface("Loopback0", "192.0.2.2/32", None),
    );
    r2.interfaces.insert(
        "Ethernet1".to_string(),
        routed_iface("Ethernet1", "10.0.12.2/30", None),
    );
    let mut r2_ospf = OspfProcess::new("1");
    r2_ospf.networks.push(OspfNetwork {
        prefix: "10.0.12.0/30".parse::<Ipv4Prefix>().expect("prefix"),
        area: 0,
    });
    r2.routing.ospf_processes.push(r2_ospf);
    let mut r2_bgp = BgpProcess::new(65002);
    let mut nbr21 = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 0, 12, 1)));
    nbr21.remote_as = Some(65001);
    r2_bgp.neighbors.insert(nbr21.peer_ip, nbr21);
    r2.routing.bgp_processes.push(r2_bgp);

    // r3 has an OSPF area mismatch with r1 (area 2 vs area 1) so OspfEdgesQuestion excludes it.
    let mut r3 = NeutralConfig::new();
    r3.system.hostname = Some("r3".to_string());
    r3.interfaces.insert(
        "Ethernet1".to_string(),
        routed_iface("Ethernet1", "10.0.13.2/30", None),
    );
    let mut r3_ospf = OspfProcess::new("1");
    r3_ospf.networks.push(OspfNetwork {
        prefix: "10.0.13.0/30".parse::<Ipv4Prefix>().expect("prefix"),
        area: 2,
    });
    r3.routing.ospf_processes.push(r3_ospf);
    let mut r3_bgp = BgpProcess::new(65003);
    let mut nbr31 = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 0, 13, 1)));
    nbr31.remote_as = Some(65001);
    r3_bgp.neighbors.insert(nbr31.peer_ip, nbr31);
    r3.routing.bgp_processes.push(r3_bgp);

    NetworkSnapshot::new()
        .with_device("r1", device_with_platform(r1, Platform::CiscoIos))
        .with_device("r2", device_with_platform(r2, Platform::AristaEos))
        .with_device("r3", device_with_platform(r3, Platform::JuniperJunos))
}

#[test]
fn vrrp_properties_reports_vrrp_only_and_supports_filters() {
    let snapshot = build_vrrp_snapshot();

    let all = VrrpPropertiesQuestion::new().execute(&snapshot);
    assert_eq!(all.question(), "vrrp_properties");
    assert_eq!(all.len(), 3, "only VRRP groups (excluding HSRP)");

    let r1_v10 = all
        .rows()
        .iter()
        .find(|r| {
            r.get("node").and_then(AnswerValue::as_str) == Some("r1")
                && r.get("interface").and_then(AnswerValue::as_str) == Some("Vlan10")
        })
        .expect("r1 Vlan10 row");
    assert_eq!(
        r1_v10.get("group_id").and_then(AnswerValue::as_i64),
        Some(10)
    );
    assert_eq!(
        r1_v10.get("priority").and_then(AnswerValue::as_i64),
        Some(150)
    );
    assert_eq!(
        r1_v10.get("preempt").and_then(AnswerValue::as_bool),
        Some(true)
    );
    assert_eq!(
        r1_v10.get("active").and_then(AnswerValue::as_bool),
        Some(true)
    );
    assert_eq!(
        r1_v10
            .get("virtual_addresses")
            .and_then(AnswerValue::as_list),
        Some(&[AnswerValue::String("10.10.0.1".to_string())][..])
    );

    let r2_v10 = all
        .rows()
        .iter()
        .find(|r| r.get("node").and_then(AnswerValue::as_str) == Some("r2"))
        .expect("r2 Vlan10 row");
    assert_eq!(
        r2_v10.get("priority").and_then(AnswerValue::as_i64),
        Some(100)
    );
    assert_eq!(
        r2_v10.get("active").and_then(AnswerValue::as_bool),
        Some(false)
    );

    let r1_v20 = all
        .rows()
        .iter()
        .find(|r| r.get("interface").and_then(AnswerValue::as_str) == Some("Vlan20"))
        .expect("r1 Vlan20 shutdown row");
    assert_eq!(
        r1_v20.get("active").and_then(AnswerValue::as_bool),
        Some(false)
    );

    // Exclude shutdown interfaces and filter by node/interface/virtual_address.
    let no_shut = VrrpPropertiesQuestion::new()
        .with_exclude_shut_interfaces(true)
        .execute(&snapshot);
    assert_eq!(no_shut.len(), 2);

    let filtered = VrrpPropertiesQuestion::new()
        .with_nodes(vec!["r1".to_string()])
        .with_interfaces(vec!["Vlan10".to_string()])
        .with_virtual_addresses(vec![IpAddr::V4(Ipv4Addr::new(10, 10, 0, 1))])
        .execute(&snapshot);
    assert_eq!(filtered.len(), 1);
    assert_eq!(
        filtered.rows()[0].get("node").and_then(AnswerValue::as_str),
        Some("r1")
    );
}

#[test]
fn vi_model_summarizes_nodes_and_serializes_valid_model_json() {
    let snapshot = build_multi_protocol_snapshot();

    let table = ViModelQuestion::new()
        .with_nodes(vec!["r1".to_string()])
        .execute(&snapshot);
    assert_eq!(table.question(), "vi_model");
    assert_eq!(table.len(), 1);

    let row = &table.rows()[0];
    assert_eq!(row.get("node").and_then(AnswerValue::as_str), Some("r1"));
    assert_eq!(
        row.get("platform").and_then(AnswerValue::as_str),
        Some("cisco_ios")
    );
    assert_eq!(
        row.get("interface_count").and_then(AnswerValue::as_u64),
        Some(3)
    );
    assert_eq!(row.get("acl_count").and_then(AnswerValue::as_u64), Some(1));
    assert_eq!(
        row.get("static_route_count").and_then(AnswerValue::as_u64),
        Some(1)
    );
    assert_eq!(
        row.get("vrfs").and_then(AnswerValue::as_list),
        Some(
            &[
                AnswerValue::String("CORP".to_string()),
                AnswerValue::String("default".to_string()),
            ][..]
        )
    );
    assert_eq!(
        row.get("bgp_asns").and_then(AnswerValue::as_list),
        Some(&[AnswerValue::Int(65001)][..])
    );
    assert_eq!(
        row.get("ospf_areas").and_then(AnswerValue::as_list),
        Some(
            &[
                AnswerValue::String("0.0.0.0".to_string()),
                AnswerValue::String("0.0.0.1".to_string()),
            ][..]
        )
    );

    let json = row
        .get("model_json")
        .and_then(AnswerValue::as_str)
        .expect("model_json string");
    let decoded: NeutralConfig = serde_json::from_str(json).expect("valid NeutralConfig JSON");
    assert_eq!(decoded.system.hostname.as_deref(), Some("r1"));
    assert_eq!(decoded.interfaces.len(), 3);
    assert_eq!(decoded.policy.route_policies.len(), 1);

    let all_nodes = ViModelQuestion::new().execute(&snapshot);
    assert_eq!(all_nodes.len(), 3);
}

#[test]
fn transfer_bdd_validation_reports_zero_discrepancies_on_consistent_policies() {
    let snapshot = build_multi_protocol_snapshot();

    let table = TransferBddValidationQuestion::new()
        .with_nodes(vec!["r1".to_string()])
        .with_policies(vec!["CUSTOMER_IN".to_string()])
        .with_retain_all_paths(true)
        .with_seed(42)
        .execute(&snapshot);

    assert_eq!(table.question(), "transfer_bdd_validation");
    assert!(
        table.is_empty(),
        "expected zero symbolic vs concrete discrepancies, got: {:?}",
        table.rows()
    );
}

#[test]
fn bgp_edges_question_returns_established_adjacencies() {
    let snapshot = build_multi_protocol_snapshot();
    let dataplane = Dataplane::from_snapshot(&snapshot);

    // Only r1 <-> r2 is established (r1 <-> r3 is shutdown).
    let bgp = BgpEdgesQuestion::new().execute(&dataplane);
    assert_eq!(bgp.question(), "bgp_edges");
    assert_eq!(bgp.len(), 2);

    let bgp_from_snap = BgpEdgesQuestion::new()
        .with_nodes(vec!["r1".to_string()])
        .with_remote_nodes(vec!["r2".to_string()])
        .execute_snapshot(&snapshot);
    assert_eq!(bgp_from_snap.len(), 1);
    assert_eq!(
        bgp_from_snap.rows()[0]
            .get("local_as")
            .and_then(AnswerValue::as_u64),
        Some(65001)
    );
    assert_eq!(
        bgp_from_snap.rows()[0]
            .get("remote_as")
            .and_then(AnswerValue::as_u64),
        Some(65002)
    );
}

#[test]
fn ospf_edges_question_returns_established_adjacencies() {
    let snapshot = build_multi_protocol_snapshot();
    let dataplane = Dataplane::from_snapshot(&snapshot);

    // Only r1 <-> r2 (area 0) is established (r1 <-> r3 has area 1 vs area 2 mismatch).
    let ospf = OspfEdgesQuestion::new().execute(&dataplane);
    assert_eq!(ospf.question(), "ospf_edges");
    assert_eq!(ospf.len(), 2);

    let ospf_filtered = OspfEdgesQuestion::new()
        .with_nodes(vec!["r2".to_string()])
        .with_remote_nodes(vec!["r1".to_string()])
        .execute_snapshot(&snapshot);
    assert_eq!(ospf_filtered.len(), 1);
    assert_eq!(
        ospf_filtered.rows()[0]
            .get("area")
            .and_then(AnswerValue::as_u64),
        Some(0)
    );
}

#[test]
fn layer3_edges_question_delegates_and_filters() {
    let snapshot = build_multi_protocol_snapshot();
    let dataplane = Dataplane::from_snapshot(&snapshot);

    let expected_l3 = EdgesQuestion::new(EdgeType::Layer3).execute(&snapshot);
    let l3 = Layer3EdgesQuestion::new().execute(&snapshot);
    assert_eq!(l3.question(), "layer3_edges");
    assert_eq!(l3.len(), expected_l3.len());
    assert_eq!(l3.len(), 4, "r1<->r2 and r1<->r3 directed edges");

    let l3_filtered = Layer3EdgesQuestion::new()
        .with_nodes(vec!["r1".to_string()])
        .with_remote_nodes(vec!["r3".to_string()])
        .execute_dataplane(&dataplane);
    assert_eq!(l3_filtered.len(), 1);
    assert_eq!(
        l3_filtered.rows()[0]
            .get("node1")
            .and_then(AnswerValue::as_str),
        Some("r1")
    );
    assert_eq!(
        l3_filtered.rows()[0]
            .get("node2")
            .and_then(AnswerValue::as_str),
        Some("r3")
    );

    let l3_limited = Layer3EdgesQuestion::new().with_limit(2).execute(&snapshot);
    assert_eq!(l3_limited.len(), 2);
}

#[allow(clippy::too_many_lines)]
fn batfish_75_template_registry() -> BTreeMap<&'static str, &'static str> {
    BTreeMap::from([
        // Experimental (48)
        (
            "a10VirtualServerConfiguration",
            type_name::<A10VirtualServerConfigurationQuestion>(),
        ),
        (
            "bgpPeerConfiguration",
            type_name::<BgpPeerConfigurationQuestion>(),
        ),
        (
            "bgpProcessConfiguration",
            type_name::<BgpProcessConfigurationQuestion>(),
        ),
        (
            "bgpSessionCompatibility",
            type_name::<BgpSessionCompatibilityQuestion>(),
        ),
        ("bgpSessionStatus", type_name::<BgpSessionStatusQuestion>()),
        (
            "bidirectionalReachability",
            type_name::<BidirectionalReachabilityQuestion>(),
        ),
        (
            "bidirectionalTraceroute",
            type_name::<BidirectionalTracerouteQuestion>(),
        ),
        ("compareFilters", type_name::<CompareFiltersQuestion>()),
        (
            "comparePeerGroupPolicies",
            type_name::<ComparePeerGroupPoliciesQuestion>(),
        ),
        (
            "compareRoutePolicies",
            type_name::<CompareRoutePoliciesQuestion>(),
        ),
        ("detectLoops", type_name::<DetectLoopsQuestion>()),
        (
            "differentialReachability",
            type_name::<DifferentialReachabilityQuestion>(),
        ),
        (
            "evpnL3VniProperties",
            type_name::<EvpnL3VniPropertiesQuestion>(),
        ),
        (
            "f5BigipVipConfiguration",
            type_name::<F5BigipVipConfigurationQuestion>(),
        ),
        (
            "filterLineReachability",
            type_name::<FilterLineReachabilityQuestion>(),
        ),
        ("filterTable", type_name::<FilterTableQuestion>()),
        (
            "findMatchingFilterLines",
            type_name::<FindMatchingFilterLinesQuestion>(),
        ),
        ("hsrpProperties", type_name::<VrrpHsrpPropertiesQuestion>()),
        ("interfaceMtu", type_name::<InterfaceMtuQuestion>()),
        (
            "interfaceProperties",
            type_name::<InterfacePropertiesQuestion>(),
        ),
        (
            "loopbackMultipathConsistency",
            type_name::<LoopbackMultipathConsistencyQuestion>(),
        ),
        ("mlagProperties", type_name::<MlagPropertiesQuestion>()),
        (
            "multipathConsistency",
            type_name::<MultipathConsistencyQuestion>(),
        ),
        ("namedStructures", type_name::<NamedStructuresQuestion>()),
        ("nodeProperties", type_name::<NodePropertiesQuestion>()),
        (
            "ospfAreaConfiguration",
            type_name::<OspfAreaConfigurationQuestion>(),
        ),
        (
            "ospfInterfaceConfiguration",
            type_name::<OspfInterfaceConfigurationQuestion>(),
        ),
        (
            "ospfProcessConfiguration",
            type_name::<OspfProcessConfigurationQuestion>(),
        ),
        (
            "ospfSessionCompatibility",
            type_name::<OspfSessionCompatibilityQuestion>(),
        ),
        ("prefixTracer", type_name::<PrefixTracerQuestion>()),
        ("reachability", type_name::<ReachabilityQuestion>()),
        (
            "resolveFilterSpecifier",
            type_name::<ResolveFilterSpecifierQuestion>(),
        ),
        (
            "resolveInterfaceSpecifier",
            type_name::<ResolveInterfaceSpecifierQuestion>(),
        ),
        (
            "resolveIpSpecifier",
            type_name::<ResolveIpSpecifierQuestion>(),
        ),
        (
            "resolveIpsOfLocationSpecifier",
            type_name::<ResolveIpsOfLocationSpecifierQuestion>(),
        ),
        (
            "resolveLocationSpecifier",
            type_name::<ResolveLocationSpecifierQuestion>(),
        ),
        (
            "resolveNodeSpecifier",
            type_name::<ResolveNodeSpecifierQuestion>(),
        ),
        ("searchFilters", type_name::<SearchFiltersQuestion>()),
        (
            "searchRoutePolicies",
            type_name::<SearchRoutePoliciesQuestion>(),
        ),
        (
            "snmpCommunityClients",
            type_name::<SnmpCommunityClientsQuestion>(),
        ),
        (
            "subnetMultipathConsistency",
            type_name::<SubnetMultipathConsistencyQuestion>(),
        ),
        (
            "switchedVlanProperties",
            type_name::<SwitchedVlanPropertiesQuestion>(),
        ),
        (
            "testRoutePolicies",
            type_name::<TestRoutePoliciesQuestion>(),
        ),
        ("traceroute", type_name::<TracerouteQuestion>()),
        (
            "transferBDDValidation",
            type_name::<TransferBddValidationQuestion>(),
        ),
        ("viModel", type_name::<ViModelQuestion>()),
        ("vrrpProperties", type_name::<VrrpPropertiesQuestion>()),
        (
            "vxlanVniProperties",
            type_name::<VxlanVniPropertiesQuestion>(),
        ),
        // Stable (27)
        (
            "aaaAuthenticationLogin",
            type_name::<AaaAuthenticationLoginQuestion>(),
        ),
        ("bgpEdges", type_name::<BgpEdgesQuestion>()),
        ("bgpRib", type_name::<BgpRibQuestion>()),
        (
            "definedStructures",
            type_name::<DefinedStructuresQuestion>(),
        ),
        ("edges", type_name::<EdgesQuestion>()),
        ("eigrpEdges", type_name::<EigrpEdgesQuestion>()),
        ("evpnRib", type_name::<EvpnRibQuestion>()),
        ("fileParseStatus", type_name::<FileParseStatusQuestion>()),
        ("initIssues", type_name::<InitIssuesQuestion>()),
        ("ipOwners", type_name::<IpOwnersQuestion>()),
        ("ipsecEdges", type_name::<IpsecEdgesQuestion>()),
        (
            "ipsecSessionStatus",
            type_name::<IpsecSessionStatusQuestion>(),
        ),
        ("isisEdges", type_name::<IsisEdgesQuestion>()),
        ("layer1Edges", type_name::<EdgesQuestion>()),
        ("layer3Edges", type_name::<Layer3EdgesQuestion>()),
        ("lpmRoutes", type_name::<LpmRoutesQuestion>()),
        ("ospfEdges", type_name::<OspfEdgesQuestion>()),
        ("parseWarning", type_name::<ParseWarningQuestion>()),
        (
            "referencedStructures",
            type_name::<ReferencedStructuresQuestion>(),
        ),
        ("routes", type_name::<RoutesQuestion>()),
        ("testFilters", type_name::<TestFiltersQuestion>()),
        (
            "undefinedReferences",
            type_name::<UndefinedReferencesQuestion>(),
        ),
        ("unusedStructures", type_name::<UnusedStructuresQuestion>()),
        (
            "userProvidedLayer1Edges",
            type_name::<UserProvidedLayer1EdgesQuestion>(),
        ),
        (
            "viConversionStatus",
            type_name::<ViConversionStatusQuestion>(),
        ),
        (
            "viConversionWarning",
            type_name::<ViConversionWarningQuestion>(),
        ),
        ("vxlanEdges", type_name::<VxlanEdgesQuestion>()),
    ])
}

fn collect_json_template_names(dir: &Path, out: &mut BTreeSet<String>) -> std::io::Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.is_dir() {
            collect_json_template_names(&path, out)?;
        } else if path.extension().and_then(|e| e.to_str()) == Some("json")
            && let Some(stem) = path.file_stem().and_then(|s| s.to_str())
        {
            out.insert(stem.to_string());
        }
    }
    Ok(())
}

#[test]
fn all_75_upstream_batfish_templates_map_to_implemented_questions() {
    let registry = batfish_75_template_registry();
    assert_eq!(registry.len(), 75, "must map all 75 upstream templates");
    for (template, rust_type) in &registry {
        assert!(
            rust_type.starts_with("hier_config_questions::"),
            "template {template} resolved to unexpected type {rust_type}"
        );
    }

    let corpus_dir =
        Path::new("/Users/e304608/Documents/fork/hier_config/.cache/batfish-corpus/questions");
    let mut discovered = BTreeSet::new();
    let Ok(()) = collect_json_template_names(corpus_dir, &mut discovered) else {
        // Gracefully skip filesystem corpus walk when the external cache is absent or unreadable.
        return;
    };

    assert_eq!(
        discovered.len(),
        75,
        "unexpected upstream Batfish template count in corpus"
    );

    let missing: Vec<&String> = discovered
        .iter()
        .filter(|name| !registry.contains_key(name.as_str()))
        .collect();
    assert!(
        missing.is_empty(),
        "unmatched upstream Batfish templates: {missing:?}"
    );
}
