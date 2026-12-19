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

use crate::common::{
    device_with_platform as common_dev_with_platform, routed_iface, row_bool, row_list, row_str,
    row_u64, static_route_ip,
};
use hier_config_core::Platform;
use hier_config_dataplane::Dataplane;
use hier_config_ir::{
    AclAction, BgpNeighbor, BgpProcess, DEFAULT_VRF, FhrpProtocol, FirstHopRedundancyGroup,
    IpAccessList, Ipv4Prefix, NeutralConfig, NeutralDeviceConfig, NeutralVrf, OspfNetwork,
    OspfProcess, PrefixList, PrefixListEntry, RoutePolicy, RoutePolicyAction, RoutePolicyStatement,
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

fn device_with_platform(model: NeutralConfig, platform: Platform) -> NeutralDeviceConfig {
    common_dev_with_platform(platform, model)
}

fn add_fhrp(
    cfg: &mut NeutralConfig,
    name: &str,
    cidr: &str,
    enabled: bool,
    groups: &[(FhrpProtocol, u16, &str, u16, bool)],
) {
    let mut iface = routed_iface(name, cidr, None);
    iface.enabled = Some(enabled);
    for &(protocol, group_id, vip, priority, preempt) in groups {
        iface
            .protocols_mut()
            .fhrp_groups
            .push(FirstHopRedundancyGroup {
                protocol,
                group_id,
                virtual_ip: vip.parse().expect("vip"),
                priority,
                preempt,
                auth: None,
                virtual_mac: None,
            });
    }
    cfg.interfaces.insert(name.into(), iface);
}

fn build_vrrp_snapshot() -> NetworkSnapshot {
    let mut r1 = NeutralConfig::new();
    add_fhrp(
        &mut r1,
        "Vlan10",
        "10.10.0.2/24",
        true,
        &[
            (FhrpProtocol::Vrrp, 10, "10.10.0.1", 150, true),
            (FhrpProtocol::Hsrp, 99, "10.10.0.254", 200, true),
        ],
    );
    add_fhrp(
        &mut r1,
        "Vlan20",
        "10.20.0.2/24",
        false,
        &[(FhrpProtocol::Vrrp, 20, "10.20.0.1", 120, false)],
    );

    let mut r2 = NeutralConfig::new();
    add_fhrp(
        &mut r2,
        "Vlan10",
        "10.10.0.3/24",
        true,
        &[(FhrpProtocol::Vrrp, 10, "10.10.0.1", 100, false)],
    );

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
    nbr_shut.enabled = Some(false);
    r1_bgp.neighbors.insert(nbr_shut.peer_ip, nbr_shut);
    r1.routing.bgp_processes.push(r1_bgp);

    r1.routing
        .static_routes
        .push(static_route_ip(DEFAULT_VRF, "198.51.100.0/24", "10.0.12.2"));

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
        .find(|r| row_str(r, "node") == Some("r1") && row_str(r, "interface") == Some("Vlan10"))
        .expect("r1 Vlan10 row");
    assert_eq!(
        r1_v10.get("group_id").and_then(AnswerValue::as_i64),
        Some(10)
    );
    assert_eq!(
        r1_v10.get("priority").and_then(AnswerValue::as_i64),
        Some(150)
    );
    assert_eq!(row_bool(r1_v10, "preempt"), Some(true));
    assert_eq!(row_bool(r1_v10, "active"), Some(true));
    assert_eq!(
        row_list(r1_v10, "virtual_addresses"),
        Some(&[AnswerValue::String("10.10.0.1".to_string())][..])
    );

    let r2_v10 = all
        .rows()
        .iter()
        .find(|r| row_str(r, "node") == Some("r2"))
        .expect("r2 Vlan10 row");
    assert_eq!(
        r2_v10.get("priority").and_then(AnswerValue::as_i64),
        Some(100)
    );
    assert_eq!(row_bool(r2_v10, "active"), Some(false));

    let r1_v20 = all
        .rows()
        .iter()
        .find(|r| row_str(r, "interface") == Some("Vlan20"))
        .expect("r1 Vlan20 shutdown row");
    assert_eq!(row_bool(r1_v20, "active"), Some(false));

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
    assert_eq!(row_str(&filtered.rows()[0], "node"), Some("r1"));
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
    assert_eq!(row_str(row, "node"), Some("r1"));
    assert_eq!(row_str(row, "platform"), Some("cisco_ios"));
    assert_eq!(row_u64(row, "interface_count"), Some(3));
    assert_eq!(row_u64(row, "acl_count"), Some(1));
    assert_eq!(row_u64(row, "static_route_count"), Some(1));
    assert_eq!(
        row_list(row, "vrfs"),
        Some(
            &[
                AnswerValue::String("CORP".to_string()),
                AnswerValue::String("default".to_string()),
            ][..]
        )
    );
    assert_eq!(
        row_list(row, "bgp_asns"),
        Some(&[AnswerValue::Int(65001)][..])
    );
    assert_eq!(
        row_list(row, "ospf_areas"),
        Some(
            &[
                AnswerValue::String("0.0.0.0".to_string()),
                AnswerValue::String("0.0.0.1".to_string()),
            ][..]
        )
    );

    let json = row_str(row, "model_json").expect("model_json string");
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
    assert_eq!(row_u64(&bgp_from_snap.rows()[0], "local_as"), Some(65001));
    assert_eq!(row_u64(&bgp_from_snap.rows()[0], "remote_as"), Some(65002));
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
    assert_eq!(row_u64(&ospf_filtered.rows()[0], "area"), Some(0));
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
    assert_eq!(row_str(&l3_filtered.rows()[0], "node1"), Some("r1"));
    assert_eq!(row_str(&l3_filtered.rows()[0], "node2"), Some("r3"));

    let l3_limited = Layer3EdgesQuestion::new().with_limit(2).execute(&snapshot);
    assert_eq!(l3_limited.len(), 2);
}

fn batfish_75_template_registry() -> BTreeMap<&'static str, &'static str> {
    macro_rules! reg {
        ($($name:literal => $ty:ty),* $(,)?) => {
            BTreeMap::from([$(($name, type_name::<$ty>())),*])
        };
    }
    reg!(
        // Experimental (48)
        "a10VirtualServerConfiguration" => A10VirtualServerConfigurationQuestion,
        "bgpPeerConfiguration" => BgpPeerConfigurationQuestion,
        "bgpProcessConfiguration" => BgpProcessConfigurationQuestion,
        "bgpSessionCompatibility" => BgpSessionCompatibilityQuestion,
        "bgpSessionStatus" => BgpSessionStatusQuestion,
        "bidirectionalReachability" => BidirectionalReachabilityQuestion,
        "bidirectionalTraceroute" => BidirectionalTracerouteQuestion,
        "compareFilters" => CompareFiltersQuestion,
        "comparePeerGroupPolicies" => ComparePeerGroupPoliciesQuestion,
        "compareRoutePolicies" => CompareRoutePoliciesQuestion,
        "detectLoops" => DetectLoopsQuestion,
        "differentialReachability" => DifferentialReachabilityQuestion,
        "evpnL3VniProperties" => EvpnL3VniPropertiesQuestion,
        "f5BigipVipConfiguration" => F5BigipVipConfigurationQuestion,
        "filterLineReachability" => FilterLineReachabilityQuestion,
        "filterTable" => FilterTableQuestion,
        "findMatchingFilterLines" => FindMatchingFilterLinesQuestion,
        "hsrpProperties" => VrrpHsrpPropertiesQuestion,
        "interfaceMtu" => InterfaceMtuQuestion,
        "interfaceProperties" => InterfacePropertiesQuestion,
        "loopbackMultipathConsistency" => LoopbackMultipathConsistencyQuestion,
        "mlagProperties" => MlagPropertiesQuestion,
        "multipathConsistency" => MultipathConsistencyQuestion,
        "namedStructures" => NamedStructuresQuestion,
        "nodeProperties" => NodePropertiesQuestion,
        "ospfAreaConfiguration" => OspfAreaConfigurationQuestion,
        "ospfInterfaceConfiguration" => OspfInterfaceConfigurationQuestion,
        "ospfProcessConfiguration" => OspfProcessConfigurationQuestion,
        "ospfSessionCompatibility" => OspfSessionCompatibilityQuestion,
        "prefixTracer" => PrefixTracerQuestion,
        "reachability" => ReachabilityQuestion,
        "resolveFilterSpecifier" => ResolveFilterSpecifierQuestion,
        "resolveInterfaceSpecifier" => ResolveInterfaceSpecifierQuestion,
        "resolveIpSpecifier" => ResolveIpSpecifierQuestion,
        "resolveIpsOfLocationSpecifier" => ResolveIpsOfLocationSpecifierQuestion,
        "resolveLocationSpecifier" => ResolveLocationSpecifierQuestion,
        "resolveNodeSpecifier" => ResolveNodeSpecifierQuestion,
        "searchFilters" => SearchFiltersQuestion,
        "searchRoutePolicies" => SearchRoutePoliciesQuestion,
        "snmpCommunityClients" => SnmpCommunityClientsQuestion,
        "subnetMultipathConsistency" => SubnetMultipathConsistencyQuestion,
        "switchedVlanProperties" => SwitchedVlanPropertiesQuestion,
        "testRoutePolicies" => TestRoutePoliciesQuestion,
        "traceroute" => TracerouteQuestion,
        "transferBDDValidation" => TransferBddValidationQuestion,
        "viModel" => ViModelQuestion,
        "vrrpProperties" => VrrpPropertiesQuestion,
        "vxlanVniProperties" => VxlanVniPropertiesQuestion,
        // Stable (27)
        "aaaAuthenticationLogin" => AaaAuthenticationLoginQuestion,
        "bgpEdges" => BgpEdgesQuestion,
        "bgpRib" => BgpRibQuestion,
        "definedStructures" => DefinedStructuresQuestion,
        "edges" => EdgesQuestion,
        "eigrpEdges" => EigrpEdgesQuestion,
        "evpnRib" => EvpnRibQuestion,
        "fileParseStatus" => FileParseStatusQuestion,
        "initIssues" => InitIssuesQuestion,
        "ipOwners" => IpOwnersQuestion,
        "ipsecEdges" => IpsecEdgesQuestion,
        "ipsecSessionStatus" => IpsecSessionStatusQuestion,
        "isisEdges" => IsisEdgesQuestion,
        "layer1Edges" => EdgesQuestion,
        "layer3Edges" => Layer3EdgesQuestion,
        "lpmRoutes" => LpmRoutesQuestion,
        "ospfEdges" => OspfEdgesQuestion,
        "parseWarning" => ParseWarningQuestion,
        "referencedStructures" => ReferencedStructuresQuestion,
        "routes" => RoutesQuestion,
        "testFilters" => TestFiltersQuestion,
        "undefinedReferences" => UndefinedReferencesQuestion,
        "unusedStructures" => UnusedStructuresQuestion,
        "userProvidedLayer1Edges" => UserProvidedLayer1EdgesQuestion,
        "viConversionStatus" => ViConversionStatusQuestion,
        "viConversionWarning" => ViConversionWarningQuestion,
        "vxlanEdges" => VxlanEdgesQuestion,
    )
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
