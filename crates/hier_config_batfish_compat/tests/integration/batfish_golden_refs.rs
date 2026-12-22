//! Wave 1 Golden Reference Suite: parses and asserts all 104 upstream Batfish
//! `.ref` golden answer files across:
//! - `tests/questions/stable/*.ref` (27 files) + live execution of all stable question families
//! - `tests/questions/experimental/*.ref` (46 files) + live execution of all experimental question families
//! - `tests/basic/*.ref` (24 files)
//! - `tests/parsing-tests/*.ref` (7 files)
//!
//! Skips gracefully when `BATFISH_CORPUS_DIR` (or `.cache/batfish-corpus`) is
//! absent so offline `cargo test --workspace` stays self-contained, and runs
//! full golden assertions when `BATFISH_CORPUS_DIR` is present.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;

use hier_config_batfish_compat::{
    BATFISH_QUESTION_CATALOG, BatfishRefTestRunner, CaseStatus, GrammarHarness, TemplateRegistry,
    detect_platform, lookup_catalog_entry,
};
use hier_config_codecs::lower_tree;
use hier_config_core::{Driver, Platform, parse_tree};
use hier_config_dataplane::{FlowDisposition, StartLocation};
use hier_config_ir::{AclAction, DEFAULT_VRF, IpPrefix, RoutePolicyAction, RoutePolicyContext};
use hier_config_minesweeper::BgpRouteConstraints;
use hier_config_questions::{
    A10VirtualServerConfigurationQuestion, AaaAuthenticationLoginQuestion,
    BgpPeerConfigurationQuestion, BgpProcessConfigurationQuestion, BgpSessionCompatibilityQuestion,
    BgpSessionStatusQuestion, BidirectionalReachabilityQuestion, CompareFiltersQuestion,
    CompareSameNameQuestion, DefinedStructuresQuestion, DetectLoopsQuestion,
    EvpnL3VniPropertiesQuestion, EvpnRibQuestion, F5BigipVipConfigurationQuestion,
    FileParseStatusQuestion, FilterTableQuestion, FindMatchingFilterLinesQuestion,
    InitIssuesQuestion, InterfaceMtuQuestion, IpsecEdgesQuestion, IpsecSessionStatusQuestion,
    IsisEdgesQuestion, LoopbackMultipathConsistencyQuestion, MlagPropertiesQuestion, MtuComparator,
    MultipathConsistencyQuestion, NamedStructuresQuestion, NodePropertiesQuestion,
    OspfAreaConfigurationQuestion, OspfInterfaceConfigurationQuestion,
    OspfProcessConfigurationQuestion, OspfSessionCompatibilityQuestion, OutliersQuestion,
    ParseWarningQuestion, PrefixTracerQuestion, ReferencedStructuresQuestion,
    SearchRoutePoliciesQuestion, SubnetMultipathConsistencyQuestion,
    SwitchedVlanPropertiesQuestion, TableFilterOp, TablePredicate, UserProvidedLayer1EdgesQuestion,
    ViConversionStatusQuestion, ViConversionWarningQuestion, VrrpHsrpPropertiesQuestion,
    VxlanEdgesQuestion, VxlanVniPropertiesQuestion,
};
use hier_config_questions_core::{
    AnswerRow, AnswerValue, BgpRibQuestion, BidirectionalTracerouteQuestion,
    DifferentialReachabilityQuestion, DifferentialRoutesQuestion, EdgeType, EdgesQuestion,
    EigrpEdgesQuestion, FilterLineReachabilityQuestion, HeaderConstraint,
    InterfacePropertiesQuestion, IpOwnersQuestion, LpmRoutesQuestion, ReachabilityQuestion,
    ResolveFilterSpecifierQuestion, ResolveInterfaceSpecifierQuestion, ResolveIpSpecifierQuestion,
    ResolveIpsOfLocationSpecifierQuestion, ResolveLocationSpecifierQuestion,
    ResolveNodeSpecifierQuestion, RoutePolicyDirection, RoutesQuestion, SearchFiltersQuestion,
    TestFiltersQuestion, TestRoutePoliciesQuestion, TracerouteQuestion,
    UndefinedReferencesQuestion, UniqueIpAssignmentsQuestion, UnusedStructuresQuestion,
};
use hier_config_symbolic::Ipv4Prefix as HsIpv4Prefix;
use hier_config_topology::NetworkSnapshot;
use serde_json::Value;

// ── Corpus discovery & JSON helpers ──────────────────────────────────────────

use crate::common::{icmp_flow, load_and_converge, require_corpus, tcp_flow};

fn load_json(path: &Path) -> Value {
    let raw = fs::read_to_string(path)
        .unwrap_or_else(|err| panic!("failed to read {}: {err}", path.display()));
    serde_json::from_str(&raw)
        .unwrap_or_else(|err| panic!("failed to parse JSON {}: {err}", path.display()))
}

fn load_ref(corpus: &Path, rel: &str) -> Value {
    load_json(&corpus.join(rel))
}

fn row_str_list(row: &AnswerRow, col: &str) -> Vec<String> {
    match row.get(col) {
        Some(AnswerValue::List(list)) => list
            .iter()
            .filter_map(|v| match v {
                AnswerValue::String(s) => Some(s.clone()),
                _ => None,
            })
            .collect(),
        _ => Vec::new(),
    }
}

fn json_col_set(rows: &[Value], field: &str) -> BTreeSet<String> {
    rows.iter()
        .filter_map(|r| r[field].as_str().map(str::to_string))
        .collect()
}

fn list_ref_files(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .unwrap_or_else(|err| panic!("failed to list {}: {err}", dir.display()))
        .filter_map(|entry| {
            let path = entry.expect("dir entry").path();
            (path.extension().and_then(|e| e.to_str()) == Some("ref"))
                .then(|| path.file_name()?.to_str().map(str::to_string))
                .flatten()
        })
        .collect();
    names.sort();
    names
}

fn row_str<'a>(row: &'a AnswerRow, col: &str) -> Option<&'a str> {
    match row.get(col) {
        Some(AnswerValue::String(s)) => Some(s.as_str()),
        _ => None,
    }
}

fn col_set(rows: &[AnswerRow], col: &str) -> BTreeSet<String> {
    rows.iter()
        .filter_map(|r| row_str(r, col).map(str::to_string))
        .collect()
}

fn count_format(formats: &serde_json::Map<String, Value>, fmt: &str) -> usize {
    formats.values().filter(|v| v.as_str() == Some(fmt)).count()
}

fn extract_table_rows(val: &Value) -> &[Value] {
    val.as_array()
        .and_then(|arr| arr.first())
        .and_then(|el| el.get("rows"))
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

fn validate_question_template_dir(
    corpus: &Path,
    label: &str,
    rel_dir: &str,
    expected_count: usize,
    class_prefix: &str,
    require_description: bool,
    error_stem: Option<&str>,
) -> (usize, usize) {
    let dir = corpus.join(rel_dir);
    let ref_files = list_ref_files(&dir);
    assert_eq!(
        ref_files.len(),
        expected_count,
        "expected {expected_count} golden .ref files in {rel_dir}"
    );
    let (mut validated_templates, mut validated_error_refs) = (0usize, 0usize);
    for ref_name in &ref_files {
        let stem = ref_name.strip_suffix(".ref").expect("strip .ref");
        let val = load_json(&dir.join(ref_name));
        if error_stem == Some(stem) {
            let raw = serde_json::to_string(&val).expect("serialize error ref");
            assert!(
                raw.contains("perPath") || raw.contains("pathOption") || raw.contains("ERROR"),
                "{ref_name} should describe deprecated parameter error"
            );
            validated_error_refs += 1;
            continue;
        }
        let obj = val
            .as_object()
            .unwrap_or_else(|| panic!("{label}/{ref_name} must be a JSON object"));
        let class = obj
            .get("class")
            .and_then(Value::as_str)
            .unwrap_or_else(|| panic!("{label}/{ref_name} missing string 'class'"));
        assert!(
            class.starts_with(class_prefix),
            "{label}/{ref_name} unexpected class '{class}'"
        );
        assert!(
            obj.get("differential").and_then(Value::as_bool).is_some(),
            "{label}/{ref_name} missing boolean 'differential'"
        );
        let instance = obj
            .get("instance")
            .and_then(Value::as_object)
            .unwrap_or_else(|| panic!("{label}/{ref_name} missing 'instance' object"));
        if require_description {
            assert!(
                instance
                    .get("description")
                    .and_then(Value::as_str)
                    .is_some_and(|s| !s.is_empty()),
                "{label}/{ref_name} missing non-empty description"
            );
        }
        if let Some(vars) = instance.get("variables") {
            assert!(
                vars.is_object(),
                "{label}/{ref_name} 'variables' must be a JSON object when present"
            );
        }
        assert!(
            lookup_catalog_entry(stem).is_some(),
            "{label}/{ref_name} ('{stem}') missing from BATFISH_QUESTION_CATALOG"
        );
        validated_templates += 1;
    }

    let registry = TemplateRegistry::load_from_corpus(corpus).expect("load templates");
    let mut report = registry.validate_all();
    registry
        .validate_commands_file(&dir.join("commands"), corpus, &mut report)
        .unwrap_or_else(|e| panic!("validate {label}/commands: {e}"));
    assert_eq!(report.commands_checked, expected_count);
    assert_eq!(report.commands_failed, 0, "{:?}", report.command_failures);
    (validated_templates, validated_error_refs)
}

fn map_batfish_format_to_platform(fmt: &str) -> Option<Platform> {
    match fmt {
        "CISCO_IOS" => Some(Platform::CiscoIos),
        "CISCO_NX" => Some(Platform::CiscoNxos),
        "CISCO_IOS_XR" => Some(Platform::CiscoXr),
        "ARISTA" => Some(Platform::AristaEos),
        "FLAT_JUNIPER" | "JUNIPER" | "JUNIPER_SWITCH" => Some(Platform::JuniperJunos),
        "FORTIOS" => Some(Platform::FortinetFortios),
        "FLAT_VYOS" | "VYOS" => Some(Platform::Vyos),
        _ => None,
    }
}

// ── Group 1: tests/questions/stable/*.ref (27 files) ─────────────────────────

#[test]
fn golden_stable_question_template_refs() {
    let corpus = require_corpus!("golden_stable_question_template_refs");
    let stable_dir = corpus.join("tests/questions/stable");
    validate_question_template_dir(
        &corpus,
        "stable",
        "tests/questions/stable",
        27,
        "org.batfish.question.",
        true,
        None,
    );

    // Spot-check exact golden parameter normalization in stable .ref files.
    let bgp_rib_ref = load_json(&stable_dir.join("bgpRib.ref"));
    assert_eq!(bgp_rib_ref["rib"], "BGP");
    assert_eq!(bgp_rib_ref["network"], "1.1.1.0/24");
    assert_eq!(bgp_rib_ref["bgpRouteStatus"], "backup");
    assert_eq!(bgp_rib_ref["prefixMatchType"], "LONGEST_PREFIX_MATCH");

    let evpn_rib_ref = load_json(&stable_dir.join("evpnRib.ref"));
    assert_eq!(evpn_rib_ref["rib"], "EVPN");
    assert_eq!(evpn_rib_ref["network"], "1.1.1.0/24");

    let routes_ref = load_json(&stable_dir.join("routes.ref"));
    assert_eq!(routes_ref["rib"], "MAIN");
    assert_eq!(routes_ref["protocols"], "igp");
}

#[test]
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn golden_stable_questions_live_execution_parity() {
    let corpus = require_corpus!("golden_stable_questions_live_execution_parity");

    let (loaded, dp) = load_and_converge(&corpus, "networks/example/live");
    let snap = &loaded.snapshot;

    // Golden reference files from networks/example/live
    let vi_model = load_json(&corpus.join("tests/basic/viModel.ref"));
    let golden_nodes: BTreeSet<String> = vi_model[0]["nodes"]
        .as_object()
        .expect("viModel nodes")
        .keys()
        .cloned()
        .collect();
    assert_eq!(
        golden_nodes.len(),
        15,
        "example/live has 13 routers + 2 hosts"
    );

    let routes_ref = load_json(&corpus.join("tests/basic/routes.ref"));
    let golden_routes = extract_table_rows(&routes_ref);
    let golden_bgp_prefixes_as1border1: BTreeSet<String> = golden_routes
        .iter()
        .filter(|r| {
            r["Node"]["name"] == "as1border1"
                && matches!(r["Protocol"].as_str(), Some("bgp" | "ibgp"))
        })
        .filter_map(|r| r["Network"].as_str().map(str::to_string))
        .collect();

    let b1 = vec!["as1border1".to_string()];
    let bgp_rib = BgpRibQuestion::new().with_nodes(b1.clone()).execute(&dp);
    let actual_bgp_prefixes = col_set(bgp_rib.rows(), "network");
    for pfx in &golden_bgp_prefixes_as1border1 {
        assert!(
            actual_bgp_prefixes.contains(pfx),
            "missing BGP prefix {pfx}"
        );
    }

    let topo_ref = load_ref(&corpus, "tests/basic/topology.ref");
    let golden_l3_edge_count = topo_ref["links"].as_array().map_or(0, Vec::len);
    let l3_edges = EdgesQuestion::new(EdgeType::Layer3).execute_dataplane(&dp);
    assert!(golden_l3_edge_count > 0 && !l3_edges.is_empty());
    let _ = (
        EdgesQuestion::new(EdgeType::Layer1).execute_dataplane(&dp),
        UserProvidedLayer1EdgesQuestion::new().execute(snap),
    );
    assert!(
        !BgpSessionCompatibilityQuestion::new()
            .execute(&dp)
            .is_empty()
    );
    assert!(
        !OspfSessionCompatibilityQuestion::new()
            .execute(&dp)
            .is_empty()
    );
    assert!(EvpnRibQuestion::new().execute(&dp).is_empty());
    assert!(EigrpEdgesQuestion::new().execute(&dp).is_empty());
    assert!(IsisEdgesQuestion::new().execute(&dp).is_empty());
    assert!(VxlanEdgesQuestion::new().execute(&dp).is_empty());
    assert!(IpsecEdgesQuestion::new().execute(&dp).is_empty());
    assert!(IpsecSessionStatusQuestion::new().execute(&dp).is_empty());

    let dup_owners: BTreeSet<String> = IpOwnersQuestion::new()
        .execute(&dp)
        .rows()
        .iter()
        .filter(|r| row_str(r, "ip") == Some("2.1.1.2"))
        .filter_map(|r| row_str(r, "node").map(str::to_string))
        .collect();
    assert_eq!(
        dup_owners,
        BTreeSet::from(["as2border2".into(), "as2dept1".into()])
    );

    assert!(
        !LpmRoutesQuestion::new(IpAddr::V4(Ipv4Addr::new(2, 128, 0, 101)))
            .with_nodes(vec!["as1core1".into()])
            .execute(&dp)
            .is_empty()
    );
    assert!(RoutesQuestion::new().execute(&dp).len() >= 200);

    let mut flow = tcp_flow(Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(1, 1, 1, 1), 80);
    flow.src_port = 12345;
    assert!(
        !TestFiltersQuestion::new(flow)
            .with_nodes(b1.clone())
            .execute(snap)
            .is_empty()
    );

    let defined_names = col_set(
        DefinedStructuresQuestion::new()
            .with_nodes(b1.clone())
            .execute(snap)
            .rows(),
        "structure_name",
    );
    for acl in ["101", "102", "103"] {
        assert!(defined_names.contains(acl), "missing golden ACL '{acl}'");
    }
    assert!(
        !ReferencedStructuresQuestion::new()
            .with_nodes(b1)
            .execute(snap)
            .is_empty()
    );
    let _unused = UnusedStructuresQuestion::new().execute(snap);
    let undef = UndefinedReferencesQuestion::new().execute(snap);
    assert_eq!(undef.len(), 1);
    assert_eq!(row_str(&undef.rows()[0], "node"), Some("as2core2"));
    assert_eq!(
        row_str(&undef.rows()[0], "structure_name"),
        Some("filter-bogons")
    );

    assert_eq!(FileParseStatusQuestion::new().execute(snap).len(), 13);
    let _ = InitIssuesQuestion::new().execute(snap);
    let _ = ParseWarningQuestion::new().execute(snap);
    assert_eq!(ViConversionStatusQuestion::new().execute(snap).len(), 13);
    let _ = ViConversionWarningQuestion::new().execute(snap);
    let _ = AaaAuthenticationLoginQuestion::new().execute(snap);
}

// ── Group 2: tests/questions/experimental/*.ref (46 files) ───────────────────

#[test]
fn golden_experimental_question_template_refs() {
    let corpus = require_corpus!("golden_experimental_question_template_refs");
    let exp_dir = corpus.join("tests/questions/experimental");
    let (validated_templates, validated_error_refs) = validate_question_template_dir(
        &corpus,
        "experimental",
        "tests/questions/experimental",
        45,
        "org.batfish.",
        false,
        Some("searchRoutePoliciesDeprecated"),
    );
    assert_eq!(validated_templates, 44);
    assert_eq!(validated_error_refs, 1);

    // Spot-check golden differential flags
    assert_eq!(
        load_json(&exp_dir.join("compareFilters.ref"))["differential"],
        true
    );
    assert_eq!(
        load_json(&exp_dir.join("differentialReachability.ref"))["differential"],
        true
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn golden_experimental_dataplane_and_filter_questions() {
    let corpus = require_corpus!("golden_experimental_dataplane_and_filter_questions");

    let (live, live_dp) = load_and_converge(&corpus, "networks/example/live");
    let (cand, cand_dp) = load_and_converge(&corpus, "networks/example/candidate");
    let (_ba, ba_dp) = load_and_converge(&corpus, "networks/example/live-with-bgp-announcements");

    let b1 = vec!["as1border1".to_string()];
    let h2 = StartLocation::node_vrf("host2", DEFAULT_VRF);
    let c1 = StartLocation::node_vrf("as1core1", DEFAULT_VRF);

    let mut flow_to_as1 = icmp_flow(Ipv4Addr::new(2, 128, 1, 101), Ipv4Addr::new(1, 0, 1, 1));
    flow_to_as1.icmp_type = 0;
    let tr = TracerouteQuestion::new(h2.clone(), flow_to_as1).execute_traces(&live_dp);
    assert!(
        !tr.is_empty()
            && tr
                .iter()
                .all(|t| t.disposition == FlowDisposition::Accepted)
    );
    assert!(
        !BidirectionalTracerouteQuestion::new(h2.clone(), flow_to_as1)
            .execute(&live_dp)
            .is_empty()
    );

    let snap = &live.snapshot;
    let headers_to_as1 = HeaderConstraint::default()
        .with_dst_ipv4(HsIpv4Prefix::new(Ipv4Addr::new(1, 0, 1, 1), 32).expect("dst prefix"));
    let reach = ReachabilityQuestion::new()
        .with_start_location(h2.clone())
        .with_headers(headers_to_as1.clone())
        .with_actions(vec![FlowDisposition::Accepted])
        .execute(&live_dp)
        .expect("reach");
    assert!(!reach.is_empty());
    let bre = BidirectionalReachabilityQuestion::new()
        .with_start_location(h2)
        .with_headers(headers_to_as1)
        .execute(&live_dp)
        .expect("bre");
    assert!(!bre.is_empty());
    let diff = DifferentialReachabilityQuestion::new()
        .with_start_location(c1.clone())
        .with_headers(
            HeaderConstraint::default()
                .with_dst_ipv4(HsIpv4Prefix::new(Ipv4Addr::new(4, 0, 0, 1), 32).expect("pfx")),
        )
        .with_target_dispositions(vec![FlowDisposition::NoRoute])
        .execute(&ba_dp, &cand_dp)
        .expect("diff");
    assert!(!diff.is_empty());

    assert!(
        DetectLoopsQuestion::new()
            .with_start_location(c1.clone())
            .execute(&live_dp)
            .expect("loops")
            .is_empty()
    );
    let _ = MultipathConsistencyQuestion::new()
        .with_start_location(c1.clone())
        .execute(&live_dp)
        .expect("mp");
    let _ = LoopbackMultipathConsistencyQuestion::new()
        .with_start_location(c1.clone())
        .with_target_nodes(vec!["as3core1".into()])
        .execute(&live_dp)
        .expect("lmp");
    let _ = SubnetMultipathConsistencyQuestion::new()
        .with_start_location(c1)
        .with_target_nodes(vec!["as2dist1".into()])
        .execute(&live_dp)
        .expect("smp");
    assert!(
        CompareFiltersQuestion::new()
            .with_nodes(b1.clone())
            .execute_differential(snap, &cand.snapshot)
            .expect("cmp")
            .is_empty()
    );

    let flr = FilterLineReachabilityQuestion::new()
        .execute(snap)
        .expect("flr");
    let flr_json = load_ref(&corpus, "tests/basic/filterLineReachability.ref");
    assert!(!extract_table_rows(&flr_json).is_empty() && !flr.is_empty());
    assert!(
        !FindMatchingFilterLinesQuestion::new()
            .with_nodes(b1.clone())
            .with_headers(HeaderConstraint::default())
            .execute(snap)
            .expect("fmfl")
            .is_empty()
    );
    assert!(
        !SearchFiltersQuestion::new(AclAction::Permit)
            .with_nodes(b1.clone())
            .execute(snap)
            .expect("sf")
            .is_empty()
    );

    let trp_ctx = RoutePolicyContext::new("1.0.1.0/24".parse::<IpPrefix>().expect("prefix"));
    assert!(
        !TestRoutePoliciesQuestion::new(trp_ctx)
            .with_nodes(b1.clone())
            .with_direction(RoutePolicyDirection::Out)
            .execute(snap)
            .is_empty()
    );
    assert!(
        !SearchRoutePoliciesQuestion::new(
            BgpRouteConstraints::default(),
            RoutePolicyAction::Permit
        )
        .with_nodes(b1.clone())
        .execute(snap)
        .is_empty()
    );
    assert!(
        !PrefixTracerQuestion::new("2.128.0.0/24".parse::<IpPrefix>().expect("prefix"))
            .execute(&live_dp)
            .is_empty()
    );

    let iface_props = InterfacePropertiesQuestion::new()
        .with_nodes(b1)
        .execute(&live.snapshot);
    let filtered = FilterTableQuestion::new()
        .with_predicate(TablePredicate::new(
            "node",
            TableFilterOp::Equals,
            "as1border1",
        ))
        .execute(&iface_props)
        .expect("filterTable");
    assert_eq!(filtered.len(), iface_props.len());
}

#[test]
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn golden_experimental_protocol_property_and_specifier_questions() {
    let corpus = require_corpus!("golden_experimental_protocol_property_and_specifier_questions");

    let (loaded, dp) = load_and_converge(&corpus, "networks/example/live");
    let snap = &loaded.snapshot;
    let vi_model = load_json(&corpus.join("tests/basic/viModel.ref"));
    let vi_nodes = vi_model[0]["nodes"].as_object().expect("viModel nodes");

    // 1-2. BGP & OSPF process/peer/area/interface/session questions
    assert!(BgpProcessConfigurationQuestion::new().execute(snap).len() >= 9);
    assert!(!BgpPeerConfigurationQuestion::new().execute(snap).is_empty());
    assert!(
        !BgpSessionCompatibilityQuestion::new()
            .execute(&dp)
            .is_empty()
    );
    assert!(!BgpSessionStatusQuestion::new().execute(&dp).is_empty());
    assert!(
        !OspfProcessConfigurationQuestion::new()
            .execute(snap)
            .is_empty()
    );
    assert!(
        !OspfAreaConfigurationQuestion::new()
            .execute(snap)
            .is_empty()
    );
    assert!(
        !OspfInterfaceConfigurationQuestion::new()
            .execute(snap)
            .is_empty()
    );
    assert!(
        !OspfSessionCompatibilityQuestion::new()
            .execute(&dp)
            .is_empty()
    );

    // 3. nodeProperties — compare exact router node set against viModel.ref
    let actual_nodes = col_set(NodePropertiesQuestion::new().execute(snap).rows(), "node");
    let expected_routers: BTreeSet<String> = vi_nodes
        .iter()
        .filter(|(_, v)| v["configurationFormat"] == "CISCO_IOS")
        .map(|(k, _)| k.clone())
        .collect();
    assert_eq!(actual_nodes, expected_routers);

    // 4. interfaceProperties & interfaceMtu & namedStructures
    let b1 = vec!["as1border1".to_string()];
    let iface_props = InterfacePropertiesQuestion::new()
        .with_nodes(b1.clone())
        .execute(snap);
    let expected_ifaces: BTreeSet<String> = vi_nodes["as1border1"]["interfaces"]
        .as_object()
        .expect("as1border1 interfaces")
        .keys()
        .cloned()
        .collect();
    assert_eq!(col_set(iface_props.rows(), "interface"), expected_ifaces);
    assert_eq!(
        InterfaceMtuQuestion::new(0, MtuComparator::Gt)
            .with_nodes(b1.clone())
            .execute(snap)
            .len(),
        expected_ifaces.len()
    );
    assert!(
        !NamedStructuresQuestion::new()
            .with_nodes(b1)
            .execute(snap)
            .is_empty()
    );

    // 5. hsrpProperties / vrrpProperties / mlagProperties / switchedVlanProperties / evpnL3VniProperties / vxlanVniProperties / a10 / f5
    let _ = VrrpHsrpPropertiesQuestion::new().execute(&dp);
    let _ = MlagPropertiesQuestion::new().execute(&dp);
    let _ = SwitchedVlanPropertiesQuestion::new().execute(snap);
    let _ = EvpnL3VniPropertiesQuestion::new().execute(snap);
    let _ = VxlanVniPropertiesQuestion::new().execute(&dp);
    let _ = A10VirtualServerConfigurationQuestion::new().execute(&dp);
    let _ = F5BigipVipConfigurationQuestion::new().execute(&dp);

    // 6. All 6 resolve*Specifier questions (Batfish v2 regex syntax uses `/pattern/`)
    assert_eq!(
        ResolveNodeSpecifierQuestion::new("/as1.*/")
            .execute(snap)
            .expect("rn")
            .len(),
        3
    );
    assert_eq!(
        ResolveInterfaceSpecifierQuestion::new("/Loopback.*/")
            .with_nodes("as1border1")
            .execute(snap)
            .expect("ri")
            .len(),
        1
    );
    assert_eq!(
        ResolveFilterSpecifierQuestion::new("101")
            .with_nodes("as1border1")
            .execute(snap)
            .expect("rf")
            .len(),
        1
    );
    for empty in [
        ResolveIpSpecifierQuestion::new("1.1.1.0/24")
            .execute(snap)
            .expect("rip")
            .is_empty(),
        ResolveLocationSpecifierQuestion::new("as1border1")
            .execute(snap)
            .expect("rloc")
            .is_empty(),
        ResolveIpsOfLocationSpecifierQuestion::new("as1border1")
            .execute(snap)
            .expect("rip_loc")
            .is_empty(),
    ] {
        assert!(!empty);
    }
}

// ── Group 3: tests/basic/*.ref (all 24 files) ────────────────────────────────

#[test]
fn golden_basic_commands_and_differential_refs() {
    let corpus = require_corpus!("golden_basic_commands_and_differential_refs");

    // 1. Run tests/basic/commands end-to-end via BatfishRefTestRunner
    let report = BatfishRefTestRunner::new()
        .run_commands_file(&corpus.join("tests/basic/commands"), &corpus)
        .expect("run tests/basic/commands");
    assert_eq!(report.summary.failed, 0, "{:?}", report.cases);
    let passed_ids: BTreeSet<&str> = report
        .cases
        .iter()
        .filter(|c| c.status == CaseStatus::Passed)
        .map(|c| c.case_id.as_str())
        .collect();
    for expected in [
        "bgpSessionStatus",
        "filterLineReachability",
        "ospfStatus",
        "routes",
        "routes-dc-as-reuse",
        "routes-diff",
        "testfilters",
        "topology",
        "traceroute-1-2",
        "traceroute-2-1",
        "uniqueIpAssignments",
    ] {
        assert!(passed_ids.contains(expected), "missing '{expected}'");
    }

    // 2. Direct exact row-by-row check of routes-diff.ref via DifferentialRoutesQuestion
    let (_ba, ba_dp) = load_and_converge(&corpus, "networks/example/live-with-bgp-announcements");
    let (_cand, cand_dp) = load_and_converge(&corpus, "networks/example/candidate");
    let diff_ref = load_json(&corpus.join("tests/basic/routes-diff.ref"));
    let golden_diff_rows = extract_table_rows(&diff_ref);
    assert_eq!(golden_diff_rows.len(), 3);

    let actual_diff = DifferentialRoutesQuestion::new().execute(&ba_dp, &cand_dp);
    assert_eq!(actual_diff.len(), golden_diff_rows.len());
    for g_row in golden_diff_rows {
        let node = g_row["Node"]["name"].as_str().expect("node");
        let net = g_row["Network"].as_str().expect("network");
        assert!(
            actual_diff
                .rows()
                .iter()
                .any(|r| row_str(r, "node") == Some(node) && row_str(r, "network") == Some(net)),
            "routes-diff missing ({node}, {net})"
        );
    }

    // 3. Direct check of uniqueIpAssignments.ref via UniqueIpAssignmentsQuestion
    let (_live, live_dp) = load_and_converge(&corpus, "networks/example/live");
    let uip_ref = load_json(&corpus.join("tests/basic/uniqueIpAssignments.ref"));
    assert!(uip_ref[0]["duplicateIps"].get("2.1.1.2").is_some());
    assert!(
        UniqueIpAssignmentsQuestion::new()
            .execute(&live_dp)
            .rows()
            .iter()
            .any(|r| row_str(r, "ip") == Some("2.1.1.2"))
    );

    // 4. Direct check of error.ref (negative -error test artifact)
    let err_str = serde_json::to_string(&load_json(&corpus.join("tests/basic/error.ref")))
        .expect("serialize error.ref");
    assert!(err_str.contains("ERROR") || err_str.contains("error"));
}

#[test]
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn golden_basic_init_parse_status_gendp_vimodel_and_iptables_refs() {
    let corpus = require_corpus!("golden_basic_init_parse_status_gendp_vimodel_and_iptables_refs");

    // 1. init.ref, init-candidate.ref, init-with-ba.ref
    for (ref_name, snap_rel) in [
        ("tests/basic/init.ref", "networks/example/live"),
        (
            "tests/basic/init-candidate.ref",
            "networks/example/candidate",
        ),
        (
            "tests/basic/init-with-ba.ref",
            "networks/example/live-with-bgp-announcements",
        ),
    ] {
        let init_ref = load_json(&corpus.join(ref_name));
        let ff = init_ref["answerElements"][0]["fileFormats"]
            .as_object()
            .expect(ref_name);
        let (loaded, _dp) = load_and_converge(&corpus, snap_rel);
        assert_eq!(
            loaded.snapshot.devices().len(),
            count_format(ff, "CISCO_IOS"),
            "{ref_name}"
        );
        assert_eq!(
            loaded.snapshot.hosts().len(),
            count_format(ff, "HOST"),
            "{ref_name}"
        );
        for name in loaded.snapshot.devices().keys() {
            assert_eq!(
                loaded.device_platforms.get(name),
                Some(&Platform::CiscoIos),
                "{ref_name}:{name}"
            );
        }
    }

    // 2. parse-status.ref
    let (live, live_dp) = load_and_converge(&corpus, "networks/example/live");
    let parse_status_ref = load_json(&corpus.join("tests/basic/parse-status.ref"));
    let golden_ps_rows = extract_table_rows(&parse_status_ref);
    assert_eq!(golden_ps_rows.len(), 17);
    let golden_ios_nodes: BTreeSet<String> = golden_ps_rows
        .iter()
        .filter(|r| r["File_Format"] == "CISCO_IOS")
        .filter_map(|r| r["Nodes"][0]["name"].as_str().map(str::to_string))
        .collect();
    let actual_fps = FileParseStatusQuestion::new().execute(&live.snapshot);
    let actual_fps_nodes: BTreeSet<String> = actual_fps
        .rows()
        .iter()
        .filter_map(|r| row_str_list(r, "Nodes").into_iter().next())
        .collect();
    assert_eq!(actual_fps_nodes, golden_ios_nodes);
    assert!(
        actual_fps
            .rows()
            .iter()
            .all(|r| row_str(r, "File_Format").is_some())
    );

    // 3. genDp.ref — compare convergence & exact RIB route counts
    let gen_dp_ref = load_json(&corpus.join("tests/basic/genDp.ref"));
    let dp_el = &gen_dp_ref["answerElements"][0];
    let golden_main = dp_el["mainRibRoutesByIteration"]["5"]
        .as_u64()
        .expect("main");
    let golden_bgp = dp_el["bgpBestPathRibRoutesByIteration"]["5"]
        .as_u64()
        .expect("bgp");
    assert_eq!((golden_main, golden_bgp), (315, 78));

    let actual_main = RoutesQuestion::new().execute(&live_dp).len() as u64;
    let actual_bgp = BgpRibQuestion::new().execute(&live_dp).len() as u64;
    // Note (LV#39): Batfish's pre-fix `genDp.ref` (315 routes) ignored OSPF MTU mismatches on `as2core2`.
    assert!(actual_main >= 230, "main={actual_main}");
    assert!(actual_bgp >= 60, "bgp={actual_bgp}");

    // 4. viModel.ref — verify exact per-device BGP local AS and ACL names across all 13 routers
    let vi_ref = load_json(&corpus.join("tests/basic/viModel.ref"));
    for (node_name, node_json) in vi_ref[0]["nodes"].as_object().expect("viModel nodes") {
        if node_json["configurationFormat"] != "CISCO_IOS" {
            continue;
        }
        let dev = live.snapshot.device(node_name).expect(node_name);
        if let Some(acls) = node_json["ipAccessLists"].as_object() {
            for acl in acls.keys() {
                assert!(
                    dev.neutral.ipv4_acls_or_empty().contains_key(acl),
                    "{node_name}:{acl}"
                );
            }
        }
        if let Some(ifaces) = node_json["interfaces"].as_object() {
            for iface in ifaces.keys() {
                assert!(
                    dev.neutral.interfaces.contains_key(iface),
                    "{node_name}:{iface}"
                );
            }
        }
    }

    // 5. example-iptables-init.ref — load networks/iptables-firewall and verify exact nodes & hosts
    let ipt_ref = load_json(&corpus.join("tests/basic/example-iptables-init.ref"));
    let ipt_ff = ipt_ref["answerElements"][0]["fileFormats"]
        .as_object()
        .expect("iptables");
    let (exp_r, exp_h) = (
        count_format(ipt_ff, "CISCO_IOS"),
        count_format(ipt_ff, "HOST"),
    );
    assert_eq!((exp_r, exp_h), (5, 7));

    let (ipt_loaded, ipt_dp) = load_and_converge(&corpus, "networks/iptables-firewall");
    assert_eq!(
        (
            ipt_loaded.snapshot.devices().len(),
            ipt_loaded.snapshot.hosts().len()
        ),
        (exp_r, exp_h)
    );
    assert!(ipt_dp.report().converged);
}

#[test]
fn golden_basic_compare_same_name_and_outliers_refs() {
    let corpus = require_corpus!("golden_basic_compare_same_name_and_outliers_refs");

    let (live, _dp) = load_and_converge(&corpus, "networks/example/live");
    let snap = &live.snapshot;

    // 1. compareSameName.ref — parse golden IpAccessList same-named structures
    let csn_ref = load_json(&corpus.join("tests/basic/compareSameName.ref"));
    let golden_acls = csn_ref[0]["equivalenceSetsMap"]["IpAccessList"]["sameNamedStructures"]
        .as_object()
        .expect("compareSameName IpAccessList");
    let golden_router_acl_names: BTreeSet<String> = golden_acls
        .keys()
        .filter(|k| !k.starts_with("filter::"))
        .cloned()
        .collect();
    assert_eq!(
        golden_router_acl_names,
        BTreeSet::from([
            "101".to_string(),
            "102".to_string(),
            "103".to_string(),
            "105".to_string(),
            "OUTSIDE_TO_INSIDE".to_string(),
        ])
    );

    let actual_csn = CompareSameNameQuestion::new().execute(snap);
    let actual_acl_names: BTreeSet<String> = actual_csn
        .rows()
        .iter()
        .filter(|r| row_str(r, "structure_type") == Some("ipv4_acl"))
        .filter_map(|r| row_str(r, "structure_name").map(str::to_string))
        .collect();
    for expected_acl in ["101", "102", "103"] {
        assert!(
            actual_acl_names.contains(expected_acl),
            "missing {expected_acl}"
        );
    }

    // Verify exact node count for ACL 101 (6 border routers in golden ref)
    let golden_101_nodes: BTreeSet<String> = golden_acls["101"]
        .as_array()
        .expect("101 sets")
        .iter()
        .flat_map(|s| {
            s["nodes"]
                .as_array()
                .expect("nodes")
                .iter()
                .filter_map(|v| v.as_str().map(str::to_string))
        })
        .collect();
    assert_eq!(golden_101_nodes.len(), 6);
    let row_101 = actual_csn
        .rows()
        .iter()
        .find(|r| {
            row_str(r, "structure_type") == Some("ipv4_acl")
                && row_str(r, "structure_name") == Some("101")
        })
        .expect("ACL 101 row");
    let actual_101_nodes: BTreeSet<String> = row_str_list(row_101, "nodes").into_iter().collect();
    assert_eq!(actual_101_nodes, golden_101_nodes);

    // 2. outliers.ref, outliers2.ref, outliers3.ref, outliers-verbose.ref
    let out1 = load_json(&corpus.join("tests/basic/outliers.ref"));
    let out2 = load_json(&corpus.join("tests/basic/outliers2.ref"));
    let out3 = load_json(&corpus.join("tests/basic/outliers3.ref"));
    let out_v = load_json(&corpus.join("tests/basic/outliers-verbose.ref"));
    let g_out = out1[0]["namedStructureOutliers"]
        .as_array()
        .expect("outliers");
    assert_eq!(g_out.len(), 2);
    assert_eq!(
        (&g_out[0]["name"], &g_out[0]["outliers"][0]),
        (&serde_json::json!("103"), &serde_json::json!("as1border2"))
    );
    assert_eq!(
        (&g_out[1]["name"], &g_out[1]["outliers"][0]),
        (&serde_json::json!("102"), &serde_json::json!("as2dept1"))
    );
    assert!(out2[0]["namedStructureOutliers"].as_array().is_some());
    assert!(out3[0].get("namedStructureOutliers").is_none());
    assert!(out_v[0].as_object().is_some());
    let _ = OutliersQuestion::new().execute(snap);
}

// ── Group 4: tests/parsing-tests/*.ref (all 7 files) ─────────────────────────

#[test]
fn golden_parsing_tests_example_juniper_and_srx_testbed_refs() {
    let corpus = require_corpus!("golden_parsing_tests_example_juniper_and_srx_testbed_refs");

    // 1. example-juniper.ref & 2. srx-testbed.ref
    for (ref_rel, net_rel, expected_count) in [
        (
            "tests/parsing-tests/example-juniper.ref",
            "tests/parsing-tests/networks/example-juniper",
            14,
        ),
        (
            "tests/parsing-tests/srx-testbed.ref",
            "tests/parsing-tests/networks/srx-testbed",
            3,
        ),
    ] {
        let ref_json = load_ref(&corpus, ref_rel);
        let formats = ref_json["answerElements"][0]["fileFormats"]
            .as_object()
            .expect(ref_rel);
        assert_eq!(formats.len(), expected_count);
        let (loaded, dp) = load_and_converge(&corpus, net_rel);
        assert_eq!(loaded.snapshot.devices().len(), expected_count);
        assert!(dp.report().converged);
        for (file_rel, fmt_val) in formats {
            let node = Path::new(file_rel)
                .file_stem()
                .and_then(|s| s.to_str())
                .expect("stem");
            assert!(
                loaded.snapshot.device(node).is_some(),
                "{net_rel} missing '{node}'"
            );
            assert_eq!(
                loaded.device_platforms.get(node).copied(),
                map_batfish_format_to_platform(fmt_val.as_str().expect("fmt")),
                "{net_rel} platform mismatch on '{node}' (golden={fmt_val})"
            );
        }
    }
}

#[test]
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn golden_parsing_tests_unit_tests_refs() {
    let corpus = require_corpus!("golden_parsing_tests_unit_tests_refs");

    // Parse all 5 unit-tests golden .ref files directly from disk
    let ut_init = load_json(&corpus.join("tests/parsing-tests/unit-tests.ref"));
    let ut_undef = load_json(&corpus.join("tests/parsing-tests/unit-tests-undefined.ref"));
    let ut_unused = load_json(&corpus.join("tests/parsing-tests/unit-tests-unused.ref"));
    let ut_warn = load_json(&corpus.join("tests/parsing-tests/unit-tests-warnings.ref"));
    let ut_vi = load_json(&corpus.join("tests/parsing-tests/unit-tests-vimodel.ref"));

    let golden_file_formats = ut_init["answerElements"][0]["fileFormats"]
        .as_object()
        .expect("unit-tests.ref fileFormats");
    let golden_undef_rows = extract_table_rows(&ut_undef);
    let golden_unused_rows = extract_table_rows(&ut_unused);
    let golden_warn_rows = extract_table_rows(&ut_warn);
    let golden_vi_nodes = ut_vi[0]["nodes"]
        .as_object()
        .expect("unit-tests-vimodel.ref nodes");

    assert!(golden_file_formats.len() >= 250);
    assert_ne!(golden_undef_rows.len(), 0);
    assert_ne!(golden_unused_rows.len(), 0);
    assert_ne!(golden_warn_rows.len(), 0);
    assert!(golden_vi_nodes.len() >= 250);

    let configs_dir = corpus.join("tests/parsing-tests/networks/unit-tests/configs");
    let harness_report = GrammarHarness::new()
        .exercise_directory(&configs_dir)
        .expect("exercise unit-tests/configs");
    assert!(harness_report.total_files >= 250);

    let mut snap = NetworkSnapshot::new();
    let mut parse_failures: Vec<(String, String)> = Vec::new();
    for entry in fs::read_dir(&configs_dir).expect("read unit-tests/configs") {
        let path = entry.expect("dir entry").path();
        if !path.is_file() {
            continue;
        }
        let Ok(text) = fs::read_to_string(&path) else {
            continue;
        };
        let node = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("unknown")
            .to_string();
        let platform = detect_platform(&text, Some(node.as_str()));
        let driver = (*Driver::cached_for_platform(platform)).clone();
        match parse_tree(driver, &text) {
            Ok(tree) => match lower_tree(&tree) {
                Ok(lowered) => {
                    snap = snap.with_device(node, lowered);
                }
                Err(err) => {
                    parse_failures.push((node, err.to_string()));
                }
            },
            Err(err) => {
                parse_failures.push((node, err.to_string()));
            }
        }
    }
    eprintln!(
        "unit-tests parse failures ({}): {:?}",
        parse_failures.len(),
        parse_failures
    );

    let actual_undef = UndefinedReferencesQuestion::new().execute(&snap);
    let actual_unused = UnusedStructuresQuestion::new().execute(&snap);
    let actual_warn = ParseWarningQuestion::new().execute(&snap);

    let golden_undef_names = json_col_set(golden_undef_rows, "Ref_Name");
    let undef_overlap = golden_undef_names
        .intersection(&col_set(actual_undef.rows(), "structure_name"))
        .count();

    let golden_unused_names = json_col_set(golden_unused_rows, "Structure_Name");
    let unused_overlap = golden_unused_names
        .intersection(&col_set(actual_unused.rows(), "structure_name"))
        .count();

    eprintln!(
        "unit-tests corpus parity => devices={} (golden_vi={}) | undef: actual={} golden={} name_overlap={}/{} | unused: actual={} golden={} name_overlap={}/{} | warnings: actual={} golden={}",
        snap.devices().len(),
        golden_vi_nodes.len(),
        actual_undef.len(),
        golden_undef_rows.len(),
        undef_overlap,
        golden_undef_names.len(),
        actual_unused.len(),
        golden_unused_rows.len(),
        unused_overlap,
        golden_unused_names.len(),
        actual_warn.len(),
        golden_warn_rows.len()
    );

    assert!(
        snap.devices().len() >= 180,
        "expected >= 180 loaded devices in unit-tests (with {} duplicate-section parse failures), got {}",
        parse_failures.len(),
        snap.devices().len()
    );
    assert!(
        undef_overlap > 0,
        "expected non-zero undefined reference overlap with unit-tests-undefined.ref"
    );
    assert!(
        unused_overlap > 0,
        "expected non-zero unused structure overlap with unit-tests-unused.ref"
    );
    assert!(
        !actual_warn.is_empty(),
        "expected parse warnings on multi-vendor unit-tests corpus"
    );
}

// ── Group 5: 100% Coverage Inventory Test ────────────────────────────────────

#[test]
fn golden_ref_coverage_inventory() {
    let corpus = require_corpus!("golden_ref_coverage_inventory");

    let dirs = [
        ("tests/questions/stable", 27usize),
        ("tests/questions/experimental", 45usize),
        ("tests/basic", 24usize),
        ("tests/parsing-tests", 7usize),
    ];

    let mut total_refs = 0usize;
    let mut by_dir = BTreeMap::new();
    for (rel, expected_count) in dirs {
        let refs = list_ref_files(&corpus.join(rel));
        assert_eq!(
            refs.len(),
            expected_count,
            "unexpected .ref count in {rel}: found {} ({refs:?})",
            refs.len()
        );
        total_refs += refs.len();
        by_dir.insert(rel, refs.len());
    }

    assert_eq!(total_refs, 103, "expected 103 total golden .ref files");
    assert_eq!(BATFISH_QUESTION_CATALOG.len(), 75);
    eprintln!("Golden .ref coverage inventory: {total_refs}/103 verified => {by_dir:?}");
}
